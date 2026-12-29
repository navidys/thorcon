const std = @import("std");
const state = @import("state.zig");
const rootfs = @import("rootfs.zig");
const Mount = @import("ocispec").runtime.Mount;
const c = @import("linux_c");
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
    const proc = c.open(path.ptr, c.O_PATH | c.O_DIRECTORY | c.O_NOFOLLOW | c.O_CLOEXEC);

    if (proc < 0)
        return error.ProcessNotFound;

    defer _ = c.close(proc);

    const ns = c.openat(proc, "ns/mnt", c.O_RDONLY | c.O_CLOEXEC);

    if (ns < 0)
        return error.OpenNamespaceFailed;

    defer _ = c.close(ns);

    const rootfd = c.openat(proc, "root", c.O_PATH | c.O_DIRECTORY | c.O_CLOEXEC);

    if (rootfd < 0)
        return error.OpenRootFailed;

    defer _ = c.close(rootfd);

    var host: c.struct_stat = undefined;
    var target: c.struct_stat = undefined;

    if (c.stat("/proc/self/ns/mnt", &host) != 0 or c.fstat(ns, &target) != 0)
        return error.OpenNamespaceFailed;

    if (host.st_dev == target.st_dev and host.st_ino == target.st_ino)
        return error.NamespaceNotIsolated;

    if (c.stat("/proc/self/ns/pid", &host) != 0 or c.fstatat(proc, "ns/pid", &target, 0) != 0)
        return error.OpenNamespaceFailed;

    if (host.st_dev == target.st_dev and host.st_ino == target.st_ino)
        return error.NamespaceNotIsolated;

    if (try rec.refresh())
        return error.ContainerNotRunning;

    const pid = c.fork();

    if (pid < 0)
        return error.ForkFailed;

    if (pid == 0) {
        dir.closeInChild();
        apply(proc, ns, rootfd, items, action) catch |err| {
            std.log.err("mounts {s}: {s}", .{ @tagName(action), @errorName(err) });
            c._exit(1);
        };
        c._exit(0);
    }

    try wait(pid);

    if (try rec.refresh())
        return error.ContainerNotRunning;
}

fn wait(pid: c_int) !void {
    var status: c_int = 0;

    while (c.waitpid(pid, &status, 0) < 0) {
        if (std.c._errno().* != c.EINTR)
            return error.WaitFailed;
    }

    if (status != 0)
        return error.MountUpdateFailed;
}

fn join(proc: c_int, path: [*:0]const u8, kind: c_int) !void {
    const fd = c.openat(proc, path, c.O_RDONLY | c.O_CLOEXEC);

    if (fd < 0)
        return error.OpenNamespaceFailed;

    defer _ = c.close(fd);

    if (c.setns(fd, kind) != 0)
        return error.JoinNamespaceFailed;
}

fn apply(proc: c_int, ns: c_int, rootfd: c_int, items: []rootfs.MountConfig, action: Action) !void {
    // Resolve host sources before entering any container namespace.
    var needs_pid = false;
    var needs_ipc = false;
    var needs_net = false;
    var needs_cgroup = false;

    if (action == .add) {
        for (items) |*item| {
            // Live mounts cannot safely re-resolve a target after attachment.
            if (item.copy_up or (item.filesystem != null and item.flags & c.MS_REMOUNT != 0))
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
                try rootfs.cloneBind(item);
                // A clone of a shared host mount must not propagate later
                // container mount changes back to its host peers.
                var attr = std.mem.zeroes(c.struct_mount_attr);

                attr.propagation = c.MS_PRIVATE;
                const scope: c_uint = c.AT_EMPTY_PATH | c.AT_RECURSIVE;

                const rc = linux.syscall5(
                    .mount_setattr,
                    @intCast(item.tree),
                    @intFromPtr(""),
                    scope,
                    @intFromPtr(&attr),
                    @sizeOf(c.struct_mount_attr),
                );

                if (linux.errno(rc) != .SUCCESS)
                    return error.PrivateBindFailed;
            }
        }
    }

    const host_proc = c.open("/proc", c.O_DIRECTORY | c.O_PATH | c.O_CLOEXEC);

    if (host_proc < 0)
        return error.OpenProcFailed;

    defer _ = c.close(host_proc);

    if (needs_ipc)
        try join(proc, "ns/ipc", c.CLONE_NEWIPC);

    if (needs_net)
        try join(proc, "ns/net", c.CLONE_NEWNET);

    if (needs_cgroup)
        try join(proc, "ns/cgroup", c.CLONE_NEWCGROUP);

    if (c.setns(ns, c.CLONE_NEWNS) != 0)
        return error.JoinNamespaceFailed;

    if (needs_pid) {
        // setns for a PID namespace takes effect in the next child.
        try join(proc, "ns/pid", c.CLONE_NEWPID);
        const pid = c.fork();

        if (pid < 0)
            return error.ForkFailed;

        if (pid != 0) return wait(pid);
    }

    for (items) |item| {
        change(rootfd, host_proc, item, action) catch |err| {
            std.log.err("{s} {s}: {s}", .{ @tagName(action), item.target, @errorName(err) });

            return err;
        };
    }
}

fn mountId(fd: c_int) !u64 {
    var st: linux.Statx = undefined;

    if (linux.statx(fd, "", c.AT_EMPTY_PATH, .{ .MNT_ID = true }, &st) != 0 or
        !st.mask.MNT_ID)
        return error.MountIdUnavailable;
    return st.mnt_id;
}

// Walk through pinned directories. Never follow container-controlled
// symlinks or create missing entries inside an existing host bind.
fn openEntry(parent: c_int, name: [*:0]const u8, create: bool, file: bool, root_id: u64) !c_int {
    const flags = c.O_PATH | c.O_NOFOLLOW | c.O_CLOEXEC;
    var fd = c.openat(parent, name, flags);

    if (fd < 0 and create and std.c._errno().* == c.ENOENT) {
        if (try mountId(parent) != root_id)
            return error.MissingNestedMountPoint;

        if (file) {
            const created = c.openat(parent, name, c.O_CREAT | c.O_EXCL | c.O_WRONLY | c.O_CLOEXEC | c.O_NOFOLLOW, @as(c.mode_t, 0o644));

            if (created < 0)
                return error.CreateMountPointFailed;

            _ = c.close(created);
        } else if (c.mkdirat(parent, name, 0o755) != 0) return error.CreateMountPointFailed;
        fd = c.openat(parent, name, flags);
    }

    if (fd < 0)
        return error.OpenMountPointFailed;

    errdefer _ = c.close(fd);

    var st: c.struct_stat = undefined;

    if (c.fstat(fd, &st) != 0 or st.st_mode & c.S_IFMT == c.S_IFLNK)
        return error.InvalidMountPoint;

    return fd;
}

fn change(rootfd: c_int, host_proc: c_int, item: rootfs.MountConfig, action: Action) !void {
    const root_id = try mountId(rootfd);
    var parent = c.dup(rootfd);

    if (parent < 0)
        return error.OpenRootFailed;

    defer _ = c.close(parent);

    var buf: [4096]u8 = undefined;
    var parts = std.mem.splitScalar(u8, std.mem.span(item.target)[1..], '/');
    var name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{parts.first()}, 0);

    while (parts.next()) |next| {
        const fd = try openEntry(parent, name.ptr, action == .add, false, root_id);

        _ = c.close(parent);
        parent = fd;
        name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{next}, 0);
    }

    if (action == .remove) {
        // Normal unmount rejects busy mounts and non-mounts. Do not use a
        // lazy detach or follow a replacement symlink at the final component.
        if (c.fchdir(parent) != 0 or c.umount2(name.ptr, c.UMOUNT_NOFOLLOW) != 0)
            return error.UnmountFailed;

        return;
    }

    var source: c.struct_stat = undefined;

    if (item.tree >= 0 and c.fstat(item.tree, &source) != 0)
        return error.BindSourceFailed;

    const file = item.tree >= 0 and source.st_mode & c.S_IFMT != c.S_IFDIR;
    const target = try openEntry(parent, name.ptr, true, file, root_id);

    defer _ = c.close(target);

    if (try mountId(target) != try mountId(parent))
        return error.AlreadyMounted;

    if (item.tree >= 0) {
        const flags: c_uint = c.MOVE_MOUNT_F_EMPTY_PATH | c.MOVE_MOUNT_T_EMPTY_PATH;

        const rc = linux.syscall5(
            .move_mount,
            @intCast(item.tree),
            @intFromPtr(""),
            @intCast(target),
            @intFromPtr(""),
            flags,
        );

        if (linux.errno(rc) != .SUCCESS)
            return error.BindMountFailed;
    } else {
        // Use the trusted procfs descriptor, never the container's /proc.
        if (c.fchdir(host_proc) != 0)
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
        try std.testing.expect(mounts[0].flags & c.MS_RDONLY != 0);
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
