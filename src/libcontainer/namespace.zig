// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Thorcon: Linux namespace creation for the OCI runtime.
//
// Caller must be single-threaded when createPaused() is called. The raw
// clone syscalls have fork-like semantics but do not run libc's atfork hooks.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const idmap = @import("idmap.zig");
const builtin = @import("builtin");
const linux = std.os.linux;

pub const TimeNamespace = struct {
    const Offset = struct {
        secs: i64,
        nanosecs: u32,
    };

    monotonic: ?Offset = null,
    boottime: ?Offset = null,

    pub fn parse(offsets: ?std.json.ArrayHashMap(@import("ocispec").runtime.LinuxTimeOffsets)) !TimeNamespace {
        var result = TimeNamespace{};
        const values = offsets orelse return result;
        var it = values.map.iterator();

        while (it.next()) |entry| {
            const name = entry.key_ptr.*;
            const value = entry.value_ptr.*;
            const nanos = value.nanosecs orelse 0;

            if (nanos < 0 or nanos >= std.time.ns_per_s)
                return error.InvalidTimeOffset;

            const offset = Offset{ .secs = value.secs orelse 0, .nanosecs = @intCast(nanos) };

            if (std.mem.eql(u8, name, "monotonic")) {
                result.monotonic = offset;
            } else if (std.mem.eql(u8, name, "boottime")) {
                result.boottime = offset;
            } else return error.UnsupportedTimeClock;
        }

        return result;
    }

    // unshare changes time_for_children only. Offsets become immutable
    // when the first child enters the namespace.
    fn prepare(self: TimeNamespace) !void {
        const rc = linux.unshare(linux.CLONE.NEWTIME);
        if (linux.errno(rc) != .SUCCESS) {
            std.log.err("unshare(CLONE_NEWTIME) failed: errno={t}", .{linux.errno(rc)});
            return error.TimeNamespaceFailed;
        }

        var buf: [80]u8 = undefined;

        inline for (.{ "monotonic", "boottime" }) |clock| {
            if (@field(self, clock)) |offset| {
                const line = try std.fmt.bufPrint(&buf, "{s} {d} {d}\n", .{ clock, offset.secs, offset.nanosecs });

                try writeProcFile("/proc/self/timens_offsets", line);
            }
        }
    }
};

const Kind = @import("ocispec").runtime.LinuxNamespaceType;
const Paths = std.enums.EnumArray(Kind, ?[]const u8);
const Handles = std.enums.EnumArray(Kind, linux.fd_t);
pub const order = [_]Kind{ .User, .Network, .Ipc, .Uts, .Cgroup, .Time, .Pid, .Mount };

fn flag(kind: Kind) u32 {
    return switch (kind) {
        .User => linux.CLONE.NEWUSER,
        .Network => linux.CLONE.NEWNET,
        .Ipc => linux.CLONE.NEWIPC,
        .Uts => linux.CLONE.NEWUTS,
        .Cgroup => linux.CLONE.NEWCGROUP,
        .Time => linux.CLONE.NEWTIME,
        .Pid => linux.CLONE.NEWPID,
        .Mount => linux.CLONE.NEWNS,
    };
}

pub fn validatePath(path: []const u8) !void {
    if (path.len == 0 or path[0] != '/' or path.len >= 4096 or
        std.mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidNamespacePath;
}

// Open all targets in the original mount namespace. A named namespace
// bind mount and a /proc/PID/ns link both resolve to an nsfs descriptor.
fn openTargets(paths: Paths) !Handles {
    var handles = Handles.initFill(-1);

    errdefer closeTargets(handles);

    for (order) |kind| {
        const path = paths.get(kind) orelse continue;

        try validatePath(path);
        var buf: [4096]u8 = undefined;
        const name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{path}, 0);
        const rc = linux.open(name.ptr, .{ .CLOEXEC = true, .NONBLOCK = true, .NOCTTY = true }, 0);

        if (linux.errno(rc) != .SUCCESS) {
            std.log.err("open {s} namespace {s}: errno={t}", .{ @tagName(kind), path, linux.errno(rc) });

            return error.OpenNamespaceFailed;
        }
        const fd: linux.fd_t = @intCast(rc);
        handles.set(kind, fd);

        var fs: sys.Statfs = undefined;

        if (linux.errno(sys.fstatfs(fd, &fs)) != .SUCCESS or fs.f_type != sys.NSFS_MAGIC or
            linux.ioctl(fd, sys.NS_GET_NSTYPE, 0) != flag(kind))
            return error.WrongNamespaceType;
    }

    return handles;
}

fn closeTargets(handles: Handles) void {
    for (order) |kind| {
        const fd = handles.get(kind);

        if (fd >= 0) _ = linux.close(fd);
    }
}

fn joinTargets(handles: Handles, mount_only: bool) !void {
    for (order) |kind| {
        const fd = handles.get(kind);

        if (fd < 0 or (kind == .Mount) != mount_only) continue;

        const err = linux.errno(linux.setns(fd, flag(kind)));
        if (err != .SUCCESS) {
            std.log.err("setns({s}): errno={t}", .{ @tagName(kind), err });

            return error.JoinNamespaceFailed;
        }
    }
}

fn groupsLocked() !bool {
    const rc = linux.open("/proc/self/setgroups", .{ .CLOEXEC = true }, 0);

    if (linux.errno(rc) != .SUCCESS)
        return error.ReadSetgroupsFailed;

    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var buf: [16]u8 = undefined;
    const n = linux.read(fd, @ptrCast(&buf), buf.len);

    if (linux.errno(n) != .SUCCESS or n == 0)
        return error.ReadSetgroupsFailed;

    const mode = std.mem.trim(u8, buf[0..n], "\n");

    if (std.mem.eql(u8, mode, "deny")) return true;

    if (std.mem.eql(u8, mode, "allow")) return false;

    return error.ReadSetgroupsFailed;
}

pub const NamespaceConfig = struct {
    host_env: std.process.Environ = .empty,
    join: Paths = Paths.initFill(null),
    time: ?TimeNamespace = null,
    new_user: bool = false,
    uid_map: []const idmap.Entry = &.{},
    gid_map: []const idmap.Entry = &.{},
    new_uts: bool = true,
    new_ipc: bool = true,
    new_mount: bool = true,
    new_pid: bool = true,
    new_network: bool = false,
    new_cgroup: bool = false,

    // Used only when creating a UTS namespace.
    // runtime.zig validates explicit OCI hostnames when UTS is inherited.
    hostname: []const u8 = "thorcon",
    domainname: ?[]const u8 = null,
};

pub const SpawnResult = union(enum) {
    parent: linux.pid_t,
    child: struct { groups_locked: bool },
};

pub const NamespaceError = error{
    CloneFailed,
    NamespaceJoinFailed,
    ConflictingNamespace,
    IntermediateSetupFailed,
    TimeNamespaceSetupFailed,
    IntermediateWaitFailed,
    InvalidUTSConfiguration,
    InvalidSynchronizationDescriptors,
    HostnameFailed,
    DomainnameFailed,
    CgroupNamespaceFailed,
    LoopbackSetupFailed,
    ChildReleaseFailed,
    HostnameTooLong,
};

const uts_name_max = 64;
const setup_failure_exit: c_int = 125;
const release_token: u8 = 1;

/// Spawn a direct child in the requested namespaces, without changing the
/// runtime parent's namespaces.
///
/// Parent: closes ready_read_fd, returns the child's host-visible PID.
/// Child: closes ready_write_fd, blocks until it receives byte 1, closes
/// ready_read_fd, completes cgroup, loopback and UTS setup, then returns .child.
///
/// On a returned error both descriptors remain owned by the caller.
/// A child-side error terminates the child; it does not return into the
/// runtime's parent-side cleanup code.
pub fn createPaused(
    config: NamespaceConfig,
    ready_read_fd: linux.fd_t,
    ready_write_fd: linux.fd_t,
) NamespaceError!SpawnResult {
    try validateConfig(config);

    if (ready_read_fd < 0 or ready_write_fd < 0 or
        ready_read_fd == ready_write_fd)
    {
        return error.InvalidSynchronizationDescriptors;
    }

    var locked = config.new_user and linux.geteuid() != 0 and config.gid_map.len <= 1;
    const pid = try spawnViaIntermediate(namespaceFlags(config), config, &locked);

    if (pid != 0) {
        _ = linux.close(ready_read_fd);

        return .{ .parent = pid };
    }

    // Only the child enters this branch. Never return an error to the
    // caller here: it would execute the host runtime's cleanup logic.
    _ = linux.close(ready_write_fd);
    waitForParent(ready_read_fd) catch |err| childFailure(err);

    // The parent has completed any requested cgroup attachment.
    // Creating the namespace before attachment would select the wrong
    // cgroup root.
    setupCgroupNamespace(config) catch |err| childFailure(err);

    // The child still has CAP_NET_ADMIN in its newly created namespace.
    // Never change interfaces in a joined or inherited namespace.
    if (config.new_network) setupLoopback() catch |err| childFailure(err);

    if (config.new_uts) {
        setupUTS(config) catch |err| childFailure(err);
    }

    return .{ .child = .{ .groups_locked = locked } };
}

fn validateConfig(config: NamespaceConfig) NamespaceError!void {
    for (order) |kind| {
        if (config.join.get(kind) == null) continue;
        const create = switch (kind) {
            .User => config.new_user or config.uid_map.len != 0 or config.gid_map.len != 0,
            .Time => config.time != null,
            .Cgroup => config.new_cgroup,
            else => namespaceFlags(config) & @as(usize, flag(kind)) != 0,
        };

        if (create)
            return error.ConflictingNamespace;
    }

    if (!config.new_uts) {
        // Do not alter the inherited UTS namespace. The default hostname
        // is a runtime fallback, not an explicit OCI hostname.
        if (config.domainname != null or
            !std.mem.eql(u8, config.hostname, "thorcon"))
        {
            return error.InvalidUTSConfiguration;
        }

        return;
    }

    if (!validUTSName(config.hostname))
        return error.InvalidUTSConfiguration;

    if (config.domainname) |domainname| {
        if (!validUTSName(domainname))
            return error.InvalidUTSConfiguration;
    }
}

fn validUTSName(name: []const u8) bool {
    return name.len <= uts_name_max and
        std.mem.indexOfScalar(u8, name, 0) == null;
}

/// Deliberately exclude CLONE_NEWCGROUP. The child creates it only after
/// receiving confirmation that the parent attached it to its cgroup.
fn namespaceFlags(config: NamespaceConfig) usize {
    var flags: usize = 0;

    if (config.new_uts)
        flags |= linux.CLONE.NEWUTS;

    if (config.new_ipc)
        flags |= linux.CLONE.NEWIPC;

    if (config.new_mount)
        flags |= linux.CLONE.NEWNS;

    if (config.new_pid)
        flags |= linux.CLONE.NEWPID;

    if (config.new_network)
        flags |= linux.CLONE.NEWNET;

    return flags;
}

fn writeProcFile(path: [*:0]const u8, value: []const u8) !void {
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);

    if (linux.errno(rc) != .SUCCESS)
        return error.OpenProcFileFailed;

    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    if (linux.write(fd, value.ptr, value.len) != value.len)
        return error.WriteProcFileFailed;
}

fn signalMapping(fd: linux.fd_t) !void {
    const token: u8 = 1;

    if (linux.sendto(fd, @ptrCast(&token), 1, linux.MSG.NOSIGNAL, null, 0) != 1)
        return error.MappingSyncFailed;
}

fn enterUserNamespace(config: NamespaceConfig, fd: linux.fd_t) !void {
    const uid = linux.geteuid();
    const gid = linux.getegid();

    const rc = linux.unshare(linux.CLONE.NEWUSER);
    if (linux.errno(rc) != .SUCCESS) {
        std.log.err("unshare(CLONE_NEWUSER) failed: errno={t}", .{linux.errno(rc)});
        return error.UserNamespaceFailed;
    }

    var buf: [64]u8 = undefined;

    if (uid != 0 and config.uid_map.len <= 1)
        try writeProcFile("/proc/self/uid_map", try std.fmt.bufPrint(&buf, "0 {d} 1\n", .{uid}));

    if (uid != 0 and config.gid_map.len <= 1) {
        try writeProcFile("/proc/self/setgroups", "deny");
        try writeProcFile("/proc/self/gid_map", try std.fmt.bufPrint(&buf, "0 {d} 1\n", .{gid}));
    }

    if (fd >= 0) {
        try signalMapping(fd);
        try waitForParent(fd);
    }

    // A privileged launcher may itself be outside the installed ranges.
    // Enter mapped root before touching the bundle or creating tmpfs nodes.
    if (uid == 0) {
        if (linux.errno(linux.setgroups(0, &.{})) != .SUCCESS or
            linux.errno(linux.setresgid(0, 0, 0)) != .SUCCESS or
            linux.errno(linux.setresuid(0, 0, 0)) != .SUCCESS)
            return error.UserNamespaceFailed;
    }
}

// The privileged parent writes each complete map in one procfs write.
fn writeIdMap(pid: linux.pid_t, name: []const u8, entries: []const idmap.Entry, fallback: u32) !void {
    var path: [64]u8 = undefined;
    const target = try std.fmt.bufPrintSentinel(&path, "/proc/{d}/{s}", .{ pid, name }, 0);
    var data: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&data);

    if (entries.len == 0) {
        try writer.print("0 {d} 1\n", .{fallback});
    } else {
        for (entries) |entry| {
            try writer.print("{d} {d} {d}\n", .{ entry.containerID, entry.hostID, entry.size });
        }
    }

    try writeProcFile(target, writer.buffered());
}

fn installMappings(config: NamespaceConfig, pid: linux.pid_t, fd: linux.fd_t) !void {
    defer _ = linux.close(fd);

    var token: u8 = 0;

    if (linux.read(fd, @ptrCast(&token), 1) != 1 or token != 1)
        return error.MappingSyncFailed;

    if (linux.geteuid() == 0) {
        try writeIdMap(pid, "uid_map", config.uid_map, linux.geteuid());
        try writeIdMap(pid, "gid_map", config.gid_map, linux.getegid());

        return signalMapping(fd);
    }

    if (config.uid_map.len > 1)
        try idmap.installWithEnv("/usr/bin/newuidmap", pid, config.uid_map, config.host_env);

    if (config.gid_map.len > 1)
        try idmap.installWithEnv("/usr/bin/newgidmap", pid, config.gid_map, config.host_env);

    try signalMapping(fd);
}

// Keep the intermediate in the host PID namespace to publish a host PID.
fn spawnViaIntermediate(flags: usize, config: NamespaceConfig, locked: *bool) NamespaceError!linux.pid_t {
    // Have the kernel publish init's PID directly into shared memory.
    // Even if the intermediate dies immediately after clone, the runtime
    // still owns and can reap the paused init.
    const size = @sizeOf(linux.pid_t);
    const mapping = linux.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);

    if (linux.errno(mapping) != .SUCCESS)
        return error.IntermediateSetupFailed;

    defer _ = linux.munmap(@ptrFromInt(mapping), size);

    const init_pid: *volatile linux.pid_t = @ptrFromInt(mapping);

    var channel = [2]linux.fd_t{ -1, -1 };

    if (config.new_user and (linux.geteuid() == 0 or config.uid_map.len > 1 or config.gid_map.len > 1)) {
        if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &channel)) != .SUCCESS)
            return error.IntermediateSetupFailed;
    }

    const fork_rc = linux.fork();

    if (linux.errno(fork_rc) != .SUCCESS) {
        for (channel) |fd| if (fd >= 0) {
            _ = linux.close(fd);
        };

        return error.IntermediateSetupFailed;
    }

    const intermediate: linux.pid_t = @intCast(fork_rc);
    if (intermediate == 0) {
        if (channel[0] >= 0) _ = linux.close(channel[0]);
        // Only the intermediate changes namespaces. PID setns selects
        // the namespace of its next child, preserving the host PID handoff.
        const targets = openTargets(config.join) catch |err| {
            std.log.err("open namespace targets: {s}", .{@errorName(err)});
            init_pid.* = -3;
            linux.exit_group(setup_failure_exit);
        };
        joinTargets(targets, false) catch {
            init_pid.* = -3;
            linux.exit_group(setup_failure_exit);
        };

        if (config.join.get(.User) != null) {
            locked.* = groupsLocked() catch {
                init_pid.* = -3;
                linux.exit_group(setup_failure_exit);
            };
        }

        if (config.new_user) enterUserNamespace(config, channel[1]) catch |err| {
            std.log.err("user namespace setup failed: {s}", .{@errorName(err)});
            init_pid.* = -1;
            linux.exit_group(setup_failure_exit);
        };

        if (config.time) |time| time.prepare() catch |err| {
            std.log.err("time namespace setup failed: {s}", .{@errorName(err)});
            init_pid.* = -2;
            linux.exit_group(setup_failure_exit);
        };

        // All procfs writes must finish before switching the mount view.
        joinTargets(targets, true) catch {
            init_pid.* = -3;
            linux.exit_group(setup_failure_exit);
        };
        closeTargets(targets);
        const pid = spawnInit(flags, init_pid) catch linux.exit_group(setup_failure_exit);

        if (pid != 0) linux.exit_group(0);

        return 0;
    }

    if (channel[0] >= 0) {
        _ = linux.close(channel[1]);
        // Closing the socket on error aborts the blocked intermediate.
        installMappings(config, intermediate, channel[0]) catch |err| {
            std.log.err("install ID mappings: {s}", .{@errorName(err)});
        };
    }

    while (true) {
        switch (linux.errno(sys.waitpid(intermediate, null, 0))) {
            .SUCCESS => break,
            .INTR => continue,
            else => {
                if (init_pid.* > 0) return init_pid.*;

                return error.IntermediateWaitFailed;
            },
        }
    }

    if (init_pid.* == -3)
        return error.NamespaceJoinFailed;

    if (init_pid.* == -2)
        return error.TimeNamespaceSetupFailed;

    if (init_pid.* == -1)
        return error.IntermediateSetupFailed;

    if (init_pid.* <= 0)
        return error.CloneFailed;

    return init_pid.*;
}

fn spawnInit(namespace_flags: usize, init_pid: *volatile linux.pid_t) NamespaceError!linux.pid_t {
    // CLONE_PARENT makes init a direct child of the runtime and inherits
    // the intermediate's SIGCHLD exit signal. clone3 requires zero here.
    const flags = namespace_flags | linux.CLONE.PARENT | linux.CLONE.PARENT_SETTID;
    const args = sys.CloneArgs{
        .flags = @intCast(flags),
        .parent_tid = @intFromPtr(init_pid),
    };

    // clone3 creates the namespaces in the child, atomically at birth.
    // With neither CLONE_VM nor a custom stack, both processes continue
    // on their own copy of the calling stack.
    var result = linux.syscall2(
        .clone3,
        @intFromPtr(&args),
        @sizeOf(sys.CloneArgs),
    );

    // On x86-64 only, support older kernels without clone3.
    // Do not retry on EPERM/EACCES or other errors.
    if (comptime builtin.cpu.arch == .x86_64) {
        if (linux.errno(result) == .NOSYS) {
            result = linux.syscall5(
                .clone,
                flags,
                0, // child stack: retain the copied parent stack
                @intFromPtr(init_pid), // parent_tid
                0, // child_tid
                0, // TLS
            );
        }
    }

    const err = linux.errno(result);

    if (err != .SUCCESS) {
        std.log.err("namespace clone failed: errno={t}", .{err});

        return error.CloneFailed;
    }

    return @intCast(result);
}

/// Parent must write exactly one release byte with value 1.
fn waitForParent(fd: linux.fd_t) NamespaceError!void {
    defer _ = linux.close(fd);

    var token: u8 = 0;

    while (true) {
        const result = linux.read(fd, @ptrCast(&token), 1);

        if (result == 1) {
            if (token != release_token)
                return error.ChildReleaseFailed;

            return;
        }

        switch (linux.errno(result)) {
            .INTR => continue,
            .SUCCESS => {}, // EOF
            else => |err| std.log.err("namespace release read failed: errno={t}", .{err}),
        }

        return error.ChildReleaseFailed;
    }
}

fn setupUTS(config: NamespaceConfig) NamespaceError!void {
    if (config.hostname.len > linux.HOST_NAME_MAX)
        return error.HostnameTooLong;

    const rc = linux.syscall2(
        .sethostname,
        @intFromPtr(config.hostname.ptr),
        config.hostname.len,
    );

    const set_hostname_rc = linux.errno(rc);
    if (set_hostname_rc != .SUCCESS) {
        std.log.err("sethostname failed: errno={t}", .{set_hostname_rc});

        return error.HostnameFailed;
    }

    std.log.debug("container hostname: {s}", .{config.hostname});

    if (config.domainname) |domainname| {
        const err = linux.errno(linux.syscall2(.setdomainname, @intFromPtr(domainname.ptr), domainname.len));
        if (err != .SUCCESS) {
            std.log.err("setdomainname failed: errno={t}", .{err});

            return error.DomainnameFailed;
        }

        std.log.debug("container domainname: {s}", .{domainname});
    }
}

fn setupLoopback() NamespaceError!void {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);

    if (linux.errno(rc) != .SUCCESS) return loopbackFailure("socket", linux.errno(rc));
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var req = std.mem.zeroes(linux.ifreq);
    @memcpy(req.ifrn.name[0..2], "lo");

    const get_err = linux.errno(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req)));
    if (get_err != .SUCCESS)
        return loopbackFailure("SIOCGIFFLAGS", get_err);

    if (req.ifru.flags.UP) return;
    req.ifru.flags.UP = true;

    const set_err = linux.errno(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&req)));
    if (set_err != .SUCCESS)
        return loopbackFailure("SIOCSIFFLAGS", set_err);
}

fn loopbackFailure(operation: []const u8, err: linux.E) NamespaceError {
    std.log.err("loopback {s} failed: errno={t}", .{ operation, err });

    return error.LoopbackSetupFailed;
}

fn setupCgroupNamespace(config: NamespaceConfig) NamespaceError!void {
    if (!config.new_cgroup)
        return;

    const err = linux.errno(linux.unshare(linux.CLONE.NEWCGROUP));
    if (err != .SUCCESS) {
        std.log.err("unshare(CLONE_NEWCGROUP) failed: errno={t}", .{err});

        return error.CgroupNamespaceFailed;
    }

    std.log.debug("container cgroup namespace created", .{});
}

fn childFailure(err: NamespaceError) noreturn {
    std.log.err("container namespace setup failed: {s}", .{@errorName(err)});
    linux.exit_group(setup_failure_exit);
}

test "namespace flags exclude cgroup namespace" {
    const flags = namespaceFlags(.{
        .new_uts = true,
        .new_ipc = true,
        .new_mount = true,
        .new_pid = true,
        .new_network = true,
        .new_cgroup = true,
    });
    const expected: usize = linux.CLONE.NEWUTS | linux.CLONE.NEWIPC |
        linux.CLONE.NEWNS | linux.CLONE.NEWPID | linux.CLONE.NEWNET;

    try std.testing.expectEqual(expected, flags);
    try std.testing.expect((flags & linux.CLONE.NEWCGROUP) == 0);
}

test "UTS names are validated before cloning" {
    try validateConfig(.{});
    try validateConfig(.{ .new_uts = false });
    try validateConfig(.{ .domainname = "example.internal" });

    try std.testing.expectError(error.InvalidUTSConfiguration, validateConfig(.{
        .hostname = "bad\x00hostname",
    }));
    try std.testing.expectError(error.InvalidUTSConfiguration, validateConfig(.{
        .hostname = &@as([65]u8, @splat('a')),
    }));
    try std.testing.expectError(error.InvalidUTSConfiguration, validateConfig(.{
        .new_uts = false,
        .domainname = "example.internal",
    }));
}

test "namespace release rejects EOF and invalid tokens" {
    for ([_]?u8{ null, 0 }) |token| {
        var pipe: [2]linux.fd_t = undefined;
        try std.testing.expectEqual(0, linux.pipe(&pipe));
        if (token) |byte| try std.testing.expectEqual(1, linux.write(pipe[1], @ptrCast(&byte), 1));
        _ = linux.close(pipe[1]);
        try std.testing.expectError(error.ChildReleaseFailed, waitForParent(pipe[0]));
    }
}

test "intermediate leaves paused init directly waitable by runtime" {
    var release: [2]linux.fd_t = undefined;

    try std.testing.expectEqual(0, linux.pipe(&release));
    const runtime_pid = linux.getpid();
    const result = try createPaused(.{
        .new_pid = false,
        .new_mount = false,
        .new_ipc = false,
        .new_uts = false,
    }, release[0], release[1]);
    switch (result) {
        .child => linux.exit_group(if (linux.getppid() == runtime_pid) 42 else 1),
        .parent => |pid| {
            defer _ = linux.close(release[1]);

            var status: c_int = undefined;

            try std.testing.expectEqual(0, sys.waitpid(pid, &status, linux.W.NOHANG));
            try std.testing.expectEqual(1, linux.write(release[1], @ptrCast(&release_token), 1));
            try std.testing.expectEqual(@as(usize, @intCast(pid)), sys.waitpid(pid, &status, 0));
            try std.testing.expectEqual(42 << 8, status);
        },
    }
}

test "namespace targets must be absolute, typed namespace handles" {
    for ([_][]const u8{ "", "netns/demo", "/tmp/net\x00ns", &@as([4096]u8, @splat('/')) }) |bad| {
        try std.testing.expectError(error.InvalidNamespacePath, validatePath(bad));
    }

    var paths = Paths.initFill(null);
    paths.set(.Network, "/proc/self/ns/net");
    const handles = try openTargets(paths);

    defer closeTargets(handles);
    try std.testing.expect(handles.get(.Network) >= 0);
    paths.set(.Network, "/proc/self/ns/ipc");
    try std.testing.expectError(error.WrongNamespaceType, openTargets(paths));
    paths.set(.Network, "/dev/null");
    try std.testing.expectError(error.WrongNamespaceType, openTargets(paths));
}

test "loopback comes up in an isolated network namespace" {
    const fork_rc = linux.fork();

    if (linux.errno(fork_rc) != .SUCCESS)
        return error.ForkFailed;

    const pid: linux.pid_t = @intCast(fork_rc);
    if (pid == 0) {
        switch (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNET))) {
            .SUCCESS => {},
            .PERM, .INVAL, .NOSYS => linux.exit_group(77),
            else => linux.exit_group(1),
        }

        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);

        if (linux.errno(rc) != .SUCCESS) linux.exit_group(4);
        const fd: linux.fd_t = @intCast(rc);
        var req = std.mem.zeroes(linux.ifreq);
        @memcpy(req.ifrn.name[0..2], "lo");
        // Some runners permit unshare but deny network administration.
        // Probe permission with unchanged flags before testing activation.
        if (linux.errno(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req))) != .SUCCESS) linux.exit_group(6);

        switch (linux.errno(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&req)))) {
            .SUCCESS => {},
            .PERM, .ACCES => linux.exit_group(77),
            else => linux.exit_group(7),
        }
        setupLoopback() catch linux.exit_group(2);
        setupLoopback() catch linux.exit_group(3);

        if (linux.errno(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req))) != .SUCCESS or !req.ifru.flags.UP or !req.ifru.flags.LOOPBACK)
            linux.exit_group(5);

        linux.exit_group(0);
    }

    var status: c_int = undefined;

    while (true) switch (linux.errno(sys.waitpid(pid, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.WaitFailed,
    };

    if (status == 77 << 8)
        return error.SkipZigTest;

    try std.testing.expectEqual(0, status);
}

// Pin a user namespace without requiring that its maps include UID or GID 0.
// Closing the socket releases the helper on both success and failure.
pub fn mountUserNamespace(uids: []const idmap.Entry, gids: []const idmap.Entry) !linux.fd_t {
    if (linux.geteuid() != 0)
        return error.UnprivilegedMountMapping;
    var pair: [2]linux.fd_t = undefined;

    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &pair)) != .SUCCESS)
        return error.MappingSyncFailed;

    const rc = linux.fork();
    if (rc == 0) {
        _ = linux.close(pair[0]);

        if (linux.errno(linux.unshare(linux.CLONE.NEWUSER)) != .SUCCESS)
            linux.exit_group(1);

        signalMapping(pair[1]) catch linux.exit_group(1);

        var token: u8 = 0;

        while (linux.errno(linux.read(pair[1], @ptrCast(&token), 1)) == .INTR) {}

        linux.exit_group(0);
    }

    _ = linux.close(pair[1]);

    defer {
        _ = linux.close(pair[0]);

        if (linux.errno(rc) == .SUCCESS) {
            while (linux.errno(sys.waitpid(@intCast(rc), null, 0)) == .INTR) {}
        }
    }

    if (linux.errno(rc) != .SUCCESS)
        return error.UserNamespaceFailed;

    const pid: linux.pid_t = @intCast(rc);
    var token: u8 = 0;

    if (linux.read(pair[0], @ptrCast(&token), 1) != 1 or token != 1)
        return error.UserNamespaceFailed;

    try writeIdMap(pid, "uid_map", uids, linux.geteuid());
    try writeIdMap(pid, "gid_map", gids, linux.getegid());

    var buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&buf, "/proc/{d}/ns/user", .{pid}, 0);
    const fd = linux.open(path, .{ .CLOEXEC = true }, 0);

    if (linux.errno(fd) != .SUCCESS)
        return error.UserNamespaceFailed;

    return @intCast(fd);
}
