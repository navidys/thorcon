// Thorcon: Linux namespace creation for the OCI runtime.
//
// Caller must be single-threaded when createPaused() is called. The raw
// clone syscalls have fork-like semantics but do not run libc's atfork hooks.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const idmap = @import("idmap.zig");
const builtin = @import("builtin");
const linux = std.os.linux;

const c = @import("linux_c");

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
        if (sys.result(linux.unshare(@intCast(c.CLONE_NEWTIME))) != 0)
            return error.TimeNamespaceFailed;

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
const Handles = std.enums.EnumArray(Kind, c_int);
pub const order = [_]Kind{ .User, .Network, .Ipc, .Uts, .Cgroup, .Time, .Pid, .Mount };

fn flag(kind: Kind) c_int {
    return switch (kind) {
        .User => c.CLONE_NEWUSER,
        .Network => c.CLONE_NEWNET,
        .Ipc => c.CLONE_NEWIPC,
        .Uts => c.CLONE_NEWUTS,
        .Cgroup => c.CLONE_NEWCGROUP,
        .Time => c.CLONE_NEWTIME,
        .Pid => c.CLONE_NEWPID,
        .Mount => c.CLONE_NEWNS,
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
        const fd = sys.result(linux.open(name.ptr, .{ .CLOEXEC = true, .NONBLOCK = true, .NOCTTY = true }, 0));

        if (fd < 0) {
            std.log.err("open {s} namespace {s}: errno={d}", .{ @tagName(kind), path, std.c._errno().* });

            return error.OpenNamespaceFailed;
        }
        handles.set(kind, fd);

        var fs: c.struct_statfs = undefined;

        if (sys.result(sys.fstatfs(fd, &fs)) != 0 or fs.f_type != 0x6e736673 or sys.result(linux.ioctl(fd, c.NS_GET_NSTYPE, 0)) != flag(kind))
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

        if (sys.result(linux.setns(fd, @intCast(flag(kind)))) != 0) {
            std.log.err("setns({s}): errno={d}", .{ @tagName(kind), std.c._errno().* });

            return error.JoinNamespaceFailed;
        }
    }
}

fn groupsLocked() !bool {
    const fd = sys.result(linux.open("/proc/self/setgroups", .{ .CLOEXEC = true }, 0));

    if (fd < 0)
        return error.ReadSetgroupsFailed;

    defer _ = linux.close(fd);

    var buf: [16]u8 = undefined;
    const n = sys.count(linux.read(fd, @ptrCast(&buf), buf.len));

    if (n <= 0)
        return error.ReadSetgroupsFailed;

    const mode = std.mem.trim(u8, buf[0..@intCast(n)], "\n");

    if (std.mem.eql(u8, mode, "deny")) return true;

    if (std.mem.eql(u8, mode, "allow")) return false;

    return error.ReadSetgroupsFailed;
}

pub const NamespaceConfig = struct {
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
    parent: c.pid_t,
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

// Linux clone_args version 0 (64-byte ABI). All optional fields are zero.
// No CLONE_VM, CLONE_FILES, CLONE_THREAD or CLONE_SIGHAND: the child
// has its own address space and descriptor table, like fork().
const CloneArgs = extern struct {
    flags: u64 = 0,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = 0,
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
};

comptime {
    if (@sizeOf(CloneArgs) != 64)
        @compileError("Unexpected clone_args version 0 layout");
}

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
    ready_read_fd: c_int,
    ready_write_fd: c_int,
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
            else => namespaceFlags(config) & @as(usize, @intCast(flag(kind))) != 0,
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
        flags |= c.CLONE_NEWUTS;

    if (config.new_ipc)
        flags |= c.CLONE_NEWIPC;

    if (config.new_mount)
        flags |= c.CLONE_NEWNS;

    if (config.new_pid)
        flags |= c.CLONE_NEWPID;

    if (config.new_network)
        flags |= c.CLONE_NEWNET;

    return flags;
}

fn writeProcFile(path: [*:0]const u8, value: []const u8) !void {
    const fd = sys.result(linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0));

    if (fd < 0)
        return error.OpenProcFileFailed;

    defer _ = linux.close(fd);

    if (sys.count(linux.write(fd, value.ptr, value.len)) != value.len)
        return error.WriteProcFileFailed;
}

fn signalMapping(fd: c_int) !void {
    const token: u8 = 1;

    if (sys.count(linux.sendto(fd, @ptrCast(&token), 1, c.MSG_NOSIGNAL, null, 0)) != 1)
        return error.MappingSyncFailed;
}

fn enterUserNamespace(config: NamespaceConfig, fd: c_int) !void {
    const uid = linux.geteuid();
    const gid = linux.getegid();

    if (sys.result(linux.unshare(@intCast(c.CLONE_NEWUSER))) != 0)
        return error.UserNamespaceFailed;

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
        if (sys.result(linux.setgroups(0, &.{})) != 0 or sys.result(linux.setresgid(0, 0, 0)) != 0 or sys.result(linux.setresuid(0, 0, 0)) != 0)
            return error.UserNamespaceFailed;
    }
}

// The privileged parent writes each complete map in one procfs write.
fn writeIdMap(pid: c.pid_t, name: []const u8, entries: []const idmap.Entry, fallback: u32) !void {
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

fn installMappings(config: NamespaceConfig, pid: c.pid_t, fd: c_int) !void {
    defer _ = linux.close(fd);

    var token: u8 = 0;

    if (sys.count(linux.read(fd, @ptrCast(&token), 1)) != 1 or token != 1)
        return error.MappingSyncFailed;

    if (linux.geteuid() == 0) {
        try writeIdMap(pid, "uid_map", config.uid_map, linux.geteuid());
        try writeIdMap(pid, "gid_map", config.gid_map, linux.getegid());

        return signalMapping(fd);
    }

    if (config.uid_map.len > 1)
        try idmap.install("/usr/bin/newuidmap", pid, config.uid_map);

    if (config.gid_map.len > 1)
        try idmap.install("/usr/bin/newgidmap", pid, config.gid_map);

    try signalMapping(fd);
}

// Keep the intermediate in the host PID namespace to publish a host PID.
fn spawnViaIntermediate(flags: usize, config: NamespaceConfig, locked: *bool) NamespaceError!c.pid_t {
    // Have the kernel publish init's PID directly into shared memory.
    // Even if the intermediate dies immediately after clone, the runtime
    // still owns and can reap the paused init.
    const size = @sizeOf(c.pid_t);
    const mapping = linux.mmap(null, size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);

    if (linux.errno(mapping) != .SUCCESS)
        return error.IntermediateSetupFailed;

    defer _ = linux.munmap(@ptrFromInt(mapping), size);

    const init_pid: *volatile c.pid_t = @ptrFromInt(mapping);

    var channel = [2]c_int{ -1, -1 };

    if (config.new_user and (linux.geteuid() == 0 or config.uid_map.len > 1 or config.gid_map.len > 1)) {
        if (sys.result(linux.socketpair(c.AF_UNIX, c.SOCK_STREAM | c.SOCK_CLOEXEC, 0, &channel)) != 0)
            return error.IntermediateSetupFailed;
    }

    const intermediate = sys.result(linux.fork());

    if (intermediate < 0) {
        for (channel) |fd| if (fd >= 0) {
            _ = linux.close(fd);
        };

        return error.IntermediateSetupFailed;
    }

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
            std.log.err("user namespace setup failed: {s}, errno={d}", .{ @errorName(err), std.c._errno().* });
            init_pid.* = -1;
            linux.exit_group(setup_failure_exit);
        };

        if (config.time) |time| time.prepare() catch |err| {
            std.log.err("time namespace setup failed: {s}, errno={d}", .{ @errorName(err), std.c._errno().* });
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

    while (sys.result(sys.waitpid(intermediate, null, 0)) < 0) {
        if (std.c._errno().* == c.EINTR) continue;

        if (init_pid.* > 0) return init_pid.*;

        return error.IntermediateWaitFailed;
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

fn spawnInit(namespace_flags: usize, init_pid: *volatile c.pid_t) NamespaceError!c.pid_t {
    // CLONE_PARENT makes init a direct child of the runtime and inherits
    // the intermediate's SIGCHLD exit signal. clone3 requires zero here.
    const flags = namespace_flags | c.CLONE_PARENT | c.CLONE_PARENT_SETTID;
    const args = CloneArgs{
        .flags = @intCast(flags),
        .parent_tid = @intFromPtr(init_pid),
    };

    // clone3 creates the namespaces in the child, atomically at birth.
    // With neither CLONE_VM nor a custom stack, both processes continue
    // on their own copy of the calling stack.
    var result = linux.syscall2(
        .clone3,
        @intFromPtr(&args),
        @sizeOf(CloneArgs),
    );

    // Native Linux syscalls return negative errno, not libc's -1.
    // On x86-64 only, support older kernels without clone3.
    // Do not retry on EPERM/EACCES or other errors.
    if (comptime builtin.cpu.arch == .x86_64) {
        if (syscallErrno(result) == c.ENOSYS) {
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

    const err = syscallErrno(result);

    if (err != 0) {
        std.log.err("namespace clone failed: errno={d}", .{err});

        return error.CloneFailed;
    }

    return @intCast(result);
}

fn syscallErrno(result: usize) c_int {
    const signed: isize = @bitCast(result);

    if (signed < 0 and signed >= -4095)
        return @intCast(-signed);

    return 0;
}

/// Parent must write exactly one release byte with value 1.
fn waitForParent(fd: c_int) NamespaceError!void {
    defer _ = linux.close(fd);

    var token: u8 = 0;

    while (true) {
        const result = sys.count(linux.read(fd, @ptrCast(&token), 1));

        if (result == 1) {
            if (token != release_token)
                return error.ChildReleaseFailed;

            return;
        }

        if (result < 0) {
            const err = std.c._errno().*;

            if (err == c.EINTR)
                continue;

            std.log.err("namespace release read failed: errno={d}", .{err});
        }

        // EOF: the parent failed or closed its release descriptor.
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
        if (sys.result(linux.syscall2(.setdomainname, @intFromPtr(domainname.ptr), domainname.len)) != 0) {
            const err = std.c._errno().*;
            std.log.err("setdomainname failed: errno={d}", .{err});

            return error.DomainnameFailed;
        }

        std.log.debug("container domainname: {s}", .{domainname});
    }
}

fn setupLoopback() NamespaceError!void {
    const fd = sys.result(linux.socket(c.AF_INET, c.SOCK_DGRAM | c.SOCK_CLOEXEC, 0));

    if (fd < 0) return loopbackFailure("socket");
    defer _ = linux.close(fd);

    var req = std.mem.zeroes(linux.ifreq);
    @memcpy(req.ifrn.name[0..2], "lo");

    if (sys.result(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req))) < 0)
        return loopbackFailure("SIOCGIFFLAGS");

    if (req.ifru.flags.UP) return;
    req.ifru.flags.UP = true;

    if (sys.result(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&req))) < 0)
        return loopbackFailure("SIOCSIFFLAGS");
}

fn loopbackFailure(operation: []const u8) NamespaceError {
    std.log.err("loopback {s} failed: errno={d}", .{ operation, std.c._errno().* });

    return error.LoopbackSetupFailed;
}

fn setupCgroupNamespace(config: NamespaceConfig) NamespaceError!void {
    if (!config.new_cgroup)
        return;

    if (sys.result(linux.unshare(@intCast(c.CLONE_NEWCGROUP))) != 0) {
        const err = std.c._errno().*;
        std.log.err("unshare(CLONE_NEWCGROUP) failed: errno={d}", .{err});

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
    const expected: usize = c.CLONE_NEWUTS | c.CLONE_NEWIPC |
        c.CLONE_NEWNS | c.CLONE_NEWPID | c.CLONE_NEWNET;

    try std.testing.expectEqual(expected, flags);
    try std.testing.expect((flags & c.CLONE_NEWCGROUP) == 0);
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

test "raw syscall errno decoding" {
    try std.testing.expectEqual(@as(c_int, 0), syscallErrno(0));
    try std.testing.expectEqual(@as(c_int, 0), syscallErrno(1234));
    try std.testing.expectEqual(@as(c_int, c.ENOSYS), syscallErrno(
        @bitCast(-@as(isize, c.ENOSYS)),
    ));
}

test "intermediate leaves paused init directly waitable by runtime" {
    var release: [2]c_int = undefined;

    try std.testing.expectEqual(0, sys.result(linux.pipe(&release)));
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

            try std.testing.expectEqual(0, sys.result(sys.waitpid(pid, &status, c.WNOHANG)));
            try std.testing.expectEqual(1, sys.count(linux.write(release[1], @ptrCast(&release_token), 1)));
            try std.testing.expectEqual(pid, sys.result(sys.waitpid(pid, &status, 0)));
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
    const pid = sys.result(linux.fork());

    if (pid < 0)
        return error.ForkFailed;

    if (pid == 0) {
        if (sys.result(linux.unshare(@intCast(c.CLONE_NEWUSER | c.CLONE_NEWNET))) != 0) {
            const err = std.c._errno().*;

            if (err == c.EPERM or err == c.EINVAL or err == c.ENOSYS)
                linux.exit_group(77);

            linux.exit_group(1);
        }

        const fd = sys.result(linux.socket(c.AF_INET, c.SOCK_DGRAM | c.SOCK_CLOEXEC, 0));

        if (fd < 0) linux.exit_group(4);
        var req = std.mem.zeroes(linux.ifreq);
        @memcpy(req.ifrn.name[0..2], "lo");
        // Some runners permit unshare but deny network administration.
        // Probe permission with unchanged flags before testing activation.
        if (sys.result(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req))) < 0) linux.exit_group(6);

        if (sys.result(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&req))) < 0) {
            const err = std.c._errno().*;

            if (err == c.EPERM or err == c.EACCES) linux.exit_group(77);
            linux.exit_group(7);
        }
        setupLoopback() catch linux.exit_group(2);
        setupLoopback() catch linux.exit_group(3);

        if (sys.result(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&req))) < 0 or !req.ifru.flags.UP or !req.ifru.flags.LOOPBACK)
            linux.exit_group(5);

        linux.exit_group(0);
    }

    var status: c_int = undefined;

    while (sys.result(sys.waitpid(pid, &status, 0)) < 0) {
        if (std.c._errno().* != c.EINTR)
            return error.WaitFailed;
    }

    if (status == 77 << 8)
        return error.SkipZigTest;

    try std.testing.expectEqual(0, status);
}
