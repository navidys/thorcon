// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const sys = @import("linux_syscalls.zig");
const state = @import("state.zig");
const rootfs = @import("rootfs.zig");
const Mount = rootfs.Mount;
const linux = std.os.linux;

pub const Action = enum { add, remove };

fn parse(a: std.mem.Allocator, json: []const u8) ![]const Mount {
    const value = try std.json.parseFromSliceLeaky(std.json.Value, a, json, .{});
    const entries = if (value == .object and value.object.contains("mounts")) blk: {
        const list = value.object.get("mounts").?;

        if (list != .array)
            return error.InvalidMountList;

        break :blk list;
    } else value;

    if (entries == .object) {
        const single = try a.alloc(Mount, 1);

        single[0] = try std.json.parseFromValueLeaky(Mount, a, entries, .{});

        return single;
    }

    if (entries != .array or entries.array.items.len == 0)
        return error.InvalidMountList;

    return std.json.parseFromValueLeaky([]Mount, a, entries, .{});
}

fn prepare(a: std.mem.Allocator, bundle: []const u8, entries: []const Mount, action: Action) ![]rootfs.MountConfig {
    if (action == .add) return rootfs.plan(a, bundle, entries, false);
    const items = try a.alloc(rootfs.MountConfig, entries.len);
    var seen: std.StringHashMapUnmanaged(void) = .empty;

    for (entries, 0..) |entry, i| {
        try rootfs.validateTarget(entry.destination);

        if ((try seen.getOrPut(a, entry.destination)).found_existing)
            return error.DuplicateMount;

        items[entries.len - 1 - i] = .{ .target = (try a.dupeSentinel(u8, entry.destination, 0)).ptr };
    }

    return items;
}

pub fn update(allocator: std.mem.Allocator, root: []const u8, id: []const u8, action: Action, json: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const entries = try parse(a, json);
    var dir = try state.StateDir.open(a, root, id);

    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();

    const rec = &parsed.value;

    if (rec.status != .running)
        return error.ContainerNotRunning;

    const items = try prepare(a, rec.bundle, entries, action);

    // Pin both the namespace and root before rechecking init's start time.
    const path = try std.fmt.allocPrintSentinel(a, "/proc/{d}", .{rec.pid}, 0);
    const proc_rc = linux.open(path.ptr, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(proc_rc) != .SUCCESS) return error.ProcessNotFound;
    const proc: linux.fd_t = @intCast(proc_rc);

    defer _ = linux.close(proc);

    const ns_rc = linux.openat(proc, "ns/mnt", .{ .CLOEXEC = true }, 0);
    if (linux.errno(ns_rc) != .SUCCESS) return error.OpenNamespaceFailed;
    const ns: linux.fd_t = @intCast(ns_rc);

    defer _ = linux.close(ns);

    const rootfd_rc = linux.openat(proc, "root", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    if (linux.errno(rootfd_rc) != .SUCCESS) return error.OpenRootFailed;
    const rootfd: linux.fd_t = @intCast(rootfd_rc);

    defer _ = linux.close(rootfd);

    var host: sys.Stat = undefined;
    var target: sys.Stat = undefined;

    if (sys.stat("/proc/self/ns/mnt", &host) != .SUCCESS or sys.fstat(ns, &target) != .SUCCESS)
        return error.OpenNamespaceFailed;

    if (sys.device(host) == sys.device(target) and host.ino == target.ino)
        return error.NamespaceNotIsolated;

    if (sys.stat("/proc/self/ns/pid", &host) != .SUCCESS or sys.fstatat(proc, "ns/pid", &target, 0) != .SUCCESS)
        return error.OpenNamespaceFailed;

    if (sys.device(host) == sys.device(target) and host.ino == target.ino)
        return error.NamespaceNotIsolated;

    if (try rec.refresh())
        return error.ContainerNotRunning;

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: linux.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        dir.closeInChild();
        apply(proc, ns, rootfd, items, action) catch |err| {
            std.log.err("mounts {s}: {s}", .{ @tagName(action), @errorName(err) });
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }

    try wait(pid);

    if (try rec.refresh())
        return error.ContainerNotRunning;
}

fn wait(pid: c_int) !void {
    var status: c_int = 0;

    while (true) switch (linux.errno(sys.waitpid(pid, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.WaitFailed,
    };

    if (status != 0)
        return error.MountUpdateFailed;
}

fn join(proc: linux.fd_t, path: [*:0]const u8, kind: u32) !void {
    const fd_rc = linux.openat(proc, path, .{ .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.OpenNamespaceFailed;
    const fd: linux.fd_t = @intCast(fd_rc);

    defer _ = linux.close(fd);

    if (linux.errno(linux.setns(fd, kind)) != .SUCCESS)
        return error.JoinNamespaceFailed;
}

fn apply(proc: linux.fd_t, ns: linux.fd_t, rootfd: linux.fd_t, items: []rootfs.MountConfig, action: Action) !void {
    // Resolve host sources before entering any container namespace.
    var needs_pid = false;
    var needs_ipc = false;
    var needs_net = false;
    var needs_cgroup = false;

    if (action == .add) {
        for (items) |*item| {
            // Live mounts cannot safely re-resolve a target after attachment.
            if (item.copy_up or (item.filesystem != null and item.flags & linux.MS.REMOUNT != 0))
                return error.UnsupportedLiveMountOption;

            if (item.propagation != 0)
                return error.UnsupportedLiveMountPropagation;

            if (item.filesystem) |fs| {
                const name = std.mem.span(fs);

                if (std.mem.eql(u8, name, "proc")) needs_pid = true;

                if (std.mem.eql(u8, name, "mqueue")) needs_ipc = true;

                if (std.mem.eql(u8, name, "sysfs")) needs_net = true;

                if (std.mem.eql(u8, name, "cgroup2")) needs_cgroup = true;
            } else {
                if (item.idmap_mode == .none) {
                    try rootfs.cloneBind(item);
                } else {
                    const userns = if (item.uid_mappings.len != 0)
                        try @import("namespace.zig").mountUserNamespace(item.uid_mappings, item.gid_mappings)
                    else blk: {
                        const fd = linux.openat(proc, "ns/user", .{ .CLOEXEC = true }, 0);

                        if (linux.errno(fd) != .SUCCESS)
                            return error.OpenNamespaceFailed;

                        break :blk @as(linux.fd_t, @intCast(fd));
                    };

                    defer _ = linux.close(userns);
                    try rootfs.cloneMapped(item, userns);

                    continue;
                }
                // A clone of a shared host mount must not propagate later
                // container mount changes back to its host peers.
                const attr: sys.MountAttr = .{ .propagation = linux.MS.PRIVATE };
                const scope: u32 = linux.AT.EMPTY_PATH | linux.AT.RECURSIVE;

                const rc = sys.mountSetattr(item.tree, "", scope, &attr);

                if (linux.errno(rc) != .SUCCESS)
                    return error.PrivateBindFailed;
            }
        }
    }

    const host_proc_rc = linux.open("/proc", .{ .DIRECTORY = true, .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(host_proc_rc) != .SUCCESS) return error.OpenProcFailed;
    const host_proc: linux.fd_t = @intCast(host_proc_rc);

    defer _ = linux.close(host_proc);

    if (needs_ipc)
        try join(proc, "ns/ipc", linux.CLONE.NEWIPC);

    if (needs_net)
        try join(proc, "ns/net", linux.CLONE.NEWNET);

    if (needs_cgroup)
        try join(proc, "ns/cgroup", linux.CLONE.NEWCGROUP);

    if (linux.errno(linux.setns(ns, linux.CLONE.NEWNS)) != .SUCCESS)
        return error.JoinNamespaceFailed;

    if (needs_pid) {
        // setns for a PID namespace takes effect in the next child.
        try join(proc, "ns/pid", linux.CLONE.NEWPID);
        const pid_rc = linux.fork();
        if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
        const pid: linux.pid_t = @intCast(pid_rc);

        if (pid != 0) return wait(pid);
    }

    for (items) |item| {
        change(rootfd, host_proc, item, action) catch |err| {
            std.log.err("{s} {s}: {s}", .{ @tagName(action), item.target, @errorName(err) });

            return err;
        };
    }
}

fn mountId(fd: linux.fd_t) !u64 {
    var st: linux.Statx = undefined;

    if (linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .MNT_ID = true }, &st) != 0 or
        !st.mask.MNT_ID)
        return error.MountIdUnavailable;
    return st.mnt_id;
}

// Walk through pinned directories. Never follow container-controlled
// symlinks or create missing entries inside an existing host bind.
fn openEntry(parent: linux.fd_t, name: [*:0]const u8, create: bool, file: bool, root_id: u64) !linux.fd_t {
    const flags: linux.O = .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true };
    var opened = linux.openat(parent, name, flags, 0);

    if (create and linux.errno(opened) == .NOENT) {
        if (try mountId(parent) != root_id)
            return error.MissingNestedMountPoint;

        if (file) {
            const created_rc = linux.openat(parent, name, .{ .CREAT = true, .EXCL = true, .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true }, @as(linux.mode_t, 0o644));
            if (linux.errno(created_rc) != .SUCCESS) return error.CreateMountPointFailed;
            const created: linux.fd_t = @intCast(created_rc);

            _ = linux.close(created);
        } else if (linux.errno(linux.mkdirat(parent, name, 0o755)) != .SUCCESS) return error.CreateMountPointFailed;
        opened = linux.openat(parent, name, flags, 0);
    }

    if (linux.errno(opened) != .SUCCESS) return error.OpenMountPointFailed;
    const fd: linux.fd_t = @intCast(opened);

    errdefer _ = linux.close(fd);

    var st: sys.Stat = undefined;

    if (sys.fstat(fd, &st) != .SUCCESS or linux.S.ISLNK(st.mode))
        return error.InvalidMountPoint;

    return fd;
}

fn change(rootfd: linux.fd_t, host_proc: linux.fd_t, item: rootfs.MountConfig, action: Action) !void {
    const root_id = try mountId(rootfd);
    const parent_rc = linux.dup(rootfd);
    if (linux.errno(parent_rc) != .SUCCESS) return error.OpenRootFailed;
    var parent: linux.fd_t = @intCast(parent_rc);

    defer _ = linux.close(parent);

    var buf: [4096]u8 = undefined;
    var parts = std.mem.splitScalar(u8, std.mem.span(item.target)[1..], '/');
    var name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{parts.first()}, 0);

    while (parts.next()) |next| {
        const fd = try openEntry(parent, name.ptr, action == .add, false, root_id);

        _ = linux.close(parent);
        parent = fd;
        name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{next}, 0);
    }

    if (action == .remove) {
        // Normal unmount rejects busy mounts and non-mounts. Do not use a
        // lazy detach or follow a replacement symlink at the final component.
        if (linux.errno(linux.fchdir(parent)) != .SUCCESS or linux.errno(linux.umount2(name.ptr, linux.UMOUNT_NOFOLLOW)) != .SUCCESS)
            return error.UnmountFailed;

        return;
    }

    var source: sys.Stat = undefined;

    if (item.tree >= 0 and sys.fstat(item.tree, &source) != .SUCCESS)
        return error.BindSourceFailed;

    const file = item.tree >= 0 and !linux.S.ISDIR(source.mode);
    const target = try openEntry(parent, name.ptr, true, file, root_id);

    defer _ = linux.close(target);

    if (try mountId(target) != try mountId(parent))
        return error.AlreadyMounted;

    if (item.tree >= 0) {
        const rc = linux.move_mount(item.tree, "", target, "", sys.move_between_fds);

        if (linux.errno(rc) != .SUCCESS)
            return error.BindMountFailed;
    } else {
        // Use the trusted procfs descriptor, never the container's /proc.
        if (linux.errno(linux.fchdir(host_proc)) != .SUCCESS)
            return error.OpenProcFailed;

        var path: [64]u8 = undefined;
        var mount = item;

        mount.target = (try std.fmt.bufPrintSentinel(&path, "self/fd/{d}", .{target}, 0)).ptr;
        try rootfs.mountFilesystem(mount);
    }
}

test "live mount files accept single, array and wrapped OCI entries" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const entry =
        \\{"destination":"/data","type":"bind","source":"assets","options":["ro"]}
    ;

    for ([_][]const u8{ entry, "[" ++ entry ++ "]", "{\"mounts\":[" ++ entry ++ "]}" }) |json| {
        const mounts = try prepare(a, "/bundle", try parse(a, json), .add);

        try std.testing.expectEqual(1, mounts.len);
        try std.testing.expectEqualStrings("/bundle/assets", std.mem.span(mounts[0].source.?));
        try std.testing.expect(mounts[0].flags & linux.MS.RDONLY != 0);
    }
}

test "live removal accepts destinations alone in reverse order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const entries = try parse(a,
        \\[{"destination":"/mnt"},{"destination":"/mnt/cache"}]
    );
    const items = try prepare(a, "/", entries, .remove);

    try std.testing.expectEqualStrings("/mnt/cache", std.mem.span(items[0].target));
    try std.testing.expectEqualStrings("/mnt", std.mem.span(items[1].target));
}

test "reject invalid live mount lists before namespace changes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();

    try std.testing.expectError(error.InvalidMountList, parse(a, "[]"));
    try std.testing.expectError(error.InvalidMountList, parse(a, "{\"mounts\":{}}"));

    for ([_]Action{ .add, .remove }) |action| {
        try std.testing.expectError(error.InvalidMountPoint, prepare(a, "/", &.{.{ .destination = "/../escape" }}, action));
        const entry = Mount{ .destination = "/x", .type = "tmpfs" };

        try std.testing.expectError(error.DuplicateMount, prepare(a, "/", &.{ entry, entry }, action));
    }
}
