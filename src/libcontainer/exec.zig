// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// src/libcontainer/exec.zig — Linux exec, Zig 0.17.1.
// Foreground commands with optional input or PTY, and detached commands.
// Inherit the container process environment and effective credentials.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const idmap = @import("idmap.zig");
const linux = std.os.linux;
const affinity = @import("cpu_affinity.zig");
const rlimit = @import("rlimit.zig");
const state = @import("state.zig");
const process = @import("process.zig");
const terminal = @import("terminal.zig");

const oci = @import("ocispec").runtime;

pub const ExecConfig = struct {
    spec: ?oci.Process = null,
    extra_caps: u64 = 0,
    no_new_privs: bool = false,
    pid_file: ?[]const u8 = null,
    pidfd_socket: ?[]const u8 = null,
    console_socket: ?[]const u8 = null,
    preserve_fds: u32 = 0,
    container_id: []const u8,
    state_root: []const u8 = state.default_root,
    argv: [*:null]?[*:0]u8,
    cwd: [*:0]const u8 = "/",
    user: ?[]const u8 = null,
    env: []const []const u8 = &.{},
    interactive: bool = false,
    tty: bool = false,
    detach: bool = false,

    // A detached monitor adopts the final process. Standalone detached
    // commands keep their own stage supervisor.
    fn publishPid(self: ExecConfig) bool {
        return self.pid_file != null or self.pidfd_socket != null;
    }

    fn monitored(self: ExecConfig) bool {
        return self.detach and (self.pid_file != null or self.console_socket != null);
    }

    fn noNewPrivileges(self: ExecConfig, inherited: bool) bool {
        if (self.no_new_privs) return true;

        if (self.spec) |spec| return spec.noNewPrivileges orelse inherited;

        return inherited;
    }
};

/// The process document and all C strings live in the caller's arena.
pub fn fromProcess(a: std.mem.Allocator, id: []const u8, data: []const u8) !ExecConfig {
    const cfg = @import("config.zig");
    var tree = try std.json.parseFromSliceLeaky(std.json.Value, a, data, .{});

    if (tree != .object)
        return error.InvalidExecConfiguration;

    _ = try cfg.normalizeIoPriority(a, &tree);

    if (tree.object.getPtr("capabilities")) |caps| {
        if (caps.* == .object) {
            inline for (@typeInfo(oci.LinuxCapabilities).@"struct".field_names) |key| {
                if (!caps.object.contains(key))
                    try caps.object.put(a, key, .null);
            }
        }
    }

    const normalized = try std.json.Stringify.valueAlloc(a, tree, .{});
    const spec = try std.json.parseFromSliceLeaky(oci.Process, a, normalized, .{});
    const args = spec.args orelse return error.MissingExecCommand;

    if (args.len == 0 or args[0].len == 0)
        return error.MissingExecCommand;

    for (args) |arg| try cfg.validateString(arg);
    try cfg.validateString(spec.cwd);
    try cfg.validateProcessSettings(spec);

    if (spec.commandLine != null or spec.user.username != null)
        return error.UnsupportedLinuxProcessField;

    if (spec.cwd.len == 0 or spec.cwd[0] != '/')
        return error.InvalidWorkingDirectory;

    for (spec.user.additionalGids orelse &.{}) |gid| {
        if (gid == std.math.maxInt(u32))
            return error.InvalidExecUser;
    }

    if (spec.user.uid == std.math.maxInt(u32) or spec.user.gid == std.math.maxInt(u32))
        return error.InvalidExecUser;

    if (spec.user.umask) |mask|
        if (mask > 0o777)
            return error.InvalidExecConfiguration;
    return .{
        .spec = spec,
        .container_id = id,
        .argv = (try cfg.makeCStringArray(a, args)).ptr,
        .env = spec.env orelse &.{},
        .cwd = try a.dupeSentinel(u8, spec.cwd, 0),
        .tty = spec.terminal orelse false,
    };
}

const Identity = struct {
    uid: linux.uid_t,
    gid: linux.gid_t,
    groups: []linux.gid_t,
};

const ExecUser = struct {
    uid: linux.uid_t,
    gid: ?linux.gid_t,

    fn parse(value: []const u8) !ExecUser {
        var parts = std.mem.splitScalar(u8, value, ':');
        const uid = try parseId(linux.uid_t, parts.first());
        const gid = if (parts.next()) |part|
            try parseId(linux.gid_t, part)
        else
            null;

        if (parts.next() != null)
            return error.InvalidExecUser;

        return .{ .uid = uid, .gid = gid };
    }

    fn parseId(comptime T: type, value: []const u8) !T {
        if (value.len == 0)
            return error.InvalidExecUser;

        for (value) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidExecUser;
        const id = std.fmt.parseInt(T, value, 10) catch return error.InvalidExecUser;
        // Linux treats (uid_t)-1 and (gid_t)-1 as "leave unchanged".
        if (id == std.math.maxInt(T))
            return error.InvalidExecUser;

        return id;
    }

    fn apply(self: ExecUser, identity: *Identity) void {
        identity.uid = self.uid;

        if (self.gid) |gid| identity.gid = gid;
        identity.groups = identity.groups[0..0];
    }
};

test "exec user overrides numeric IDs and drops inherited supplementary groups" {
    var groups = [_]linux.gid_t{ 10, 20 };
    var id = Identity{ .uid = 0, .gid = 42, .groups = &groups };
    (try ExecUser.parse("1000")).apply(&id);
    try std.testing.expectEqual(1000, id.uid);
    try std.testing.expectEqual(42, id.gid);
    try std.testing.expectEqual(0, id.groups.len);
    (try ExecUser.parse("0:1001")).apply(&id);
    try std.testing.expectEqual(0, id.uid);
    try std.testing.expectEqual(1001, id.gid);
}

test "exec user rejects malformed, reserved and overflowing IDs" {
    for ([_][]const u8{ "", ":1", "1:", "1:2:3", "root", "-1", "+1", "1_0", "1: 2", "4294967295", "1:4294967295", "4294967296" }) |value| {
        try std.testing.expectError(error.InvalidExecUser, ExecUser.parse(value));
    }
}

const Target = struct {
    pidfd: linux.fd_t = -1,
    procfd: linux.fd_t = -1,
    rootfd: linux.fd_t = -1,
    cgfd: linux.fd_t = -1,
    no_new_privileges: bool,
    seccomp: ?@import("seccomp.zig").Program = null,
    label_proc: linux.fd_t = -1,
    apparmor_command: ?[]const u8 = null,
    mapped_user: bool = false,
    uid_map: []const idmap.Entry = &.{},
    gid_map: []const idmap.Entry = &.{},
    groups_locked: bool = false,
    ns_flags: u32 = linux.CLONE.NEWNS | linux.CLONE.NEWPID | linux.CLONE.NEWIPC,
    identity: Identity = undefined,
    capabilities: @import("capabilities.zig").Sets = .{},
    rlimits: []const rlimit.Limit = &.{},
    envp: [*:null]?[*:0]u8 = undefined,

    fn deinit(self: *Target) void {
        closeFd(&self.label_proc);
        closeFd(&self.pidfd);
        closeFd(&self.procfd);
        closeFd(&self.rootfd);
        closeFd(&self.cgfd);
    }
};

/// The host parent never joins the target namespaces. The stage is an
/// isolated supervisor; setns(CLONE_NEWPID) applies to its next child.
pub fn run(allocator: std.mem.Allocator, config: ExecConfig) !u8 {
    try process.validatePreservedFds(config.preserve_fds);

    if (config.argv[0] == null or config.argv[0].?[0] == 0 or config.cwd[0] != '/')
        return error.InvalidExecConfiguration;

    const external = config.monitored();

    if (config.pidfd_socket) |path|
        try terminal.validatePidfdSocket(path);

    if (config.pid_file) |path| {
        if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null)
            return error.InvalidPidFile;
    }

    if (config.console_socket != null and (!config.detach or !config.tty))
        return error.InvalidExecConfiguration;

    if (config.detach and (config.interactive or (config.tty and config.console_socket == null)))
        return error.DetachIncompatibleWithInteractiveOrTty;

    var overrides = try environmentOverrides(allocator, config.env);

    defer overrides.deinit(allocator);

    const user = if (config.user) |value|
        try ExecUser.parse(value)
    else
        null;

    for ([_]linux.fd_t{ 0, 1, 2 }) |fd| {
        if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) != .SUCCESS)
            return error.InvalidStdio;
    }

    var term: linux.termios = undefined;
    const stdin_tty = config.interactive and linux.errno(linux.tcgetattr(0, &term)) == .SUCCESS;
    if (config.tty and config.interactive and !stdin_tty)
        return error.ExecTtyInputRequiresTerminal;

    if (config.interactive and !config.tty) {
        if (stdin_tty)
            return error.ExecTtyRequired;

        // Do not pass a host directory, device or socket into the
        // workload. Only explicitly requested pipe/file input is accepted.
        var info: sys.Stat = undefined;

        if (linux.errno(linux.statx(0, "", linux.AT.EMPTY_PATH | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info)) != .SUCCESS)
            return error.InvalidStdio;

        const kind = info.mode & linux.S.IFMT;

        if (kind != linux.S.IFIFO and kind != linux.S.IFREG)
            return error.ExecInputNotSupported;
    }

    var arena = std.heap.ArenaAllocator.init(allocator);

    defer arena.deinit();

    const a = arena.allocator();

    const placement = try affinity.Affinity.init(a, if (config.spec) |spec| spec.execCPUAffinity else null);
    var signals = try Signals.init();

    defer signals.deinit();

    var stage_pid: ?c_int = null;

    defer if (stage_pid) |pid| cancelAndReap(pid);

    // In detached mode this CLOEXEC pipe carries only the startup status.
    var output = try makePipe();

    defer closePair(&output);

    var errors: [2]linux.fd_t = if (config.detach)
        .{ -1, -1 }
    else
        try makePipe();

    defer closePair(&errors);

    if (!config.detach) {
        try nonblocking(output[0]);
        try nonblocking(errors[0]);
    }

    // Socketpair avoids SIGPIPE if the stage dies before release.
    var gate: [2]linux.fd_t = .{ -1, -1 };

    _ = try checked(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &gate), "exec release socketpair", error.PipeFailed);

    defer closePair(&gate);
    // Internal fd handoff channel; not the container's primary console
    // socket. Each exec gets its own fresh master/slave pair.
    var tty_channel: [2]linux.fd_t = .{ -1, -1 };

    defer closePair(&tty_channel);

    var tty_size = terminal.hostWindowSize();

    if (config.spec) |spec| {
        if (spec.consoleSize) |size| {
            if (size.width > 65535 or size.height > 65535)
                return error.InvalidConsoleSize;

            if (size.width != 0) tty_size.cols = @intCast(size.width);

            if (size.height != 0) tty_size.rows = @intCast(size.height);
        }
    }

    const host_devpts: ?u64 = if (config.tty)
        try terminal.hostDevptsDevice()
    else
        null;

    if (config.console_socket) |path| {
        const console = try terminal.ChildConsole.connect(path, tty_size, 30_000);

        tty_channel[1] = console.fd;
    } else if (config.tty) {
        _ = try checked(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, &tty_channel), "exec PTY socketpair", error.PipeFailed);
    }
    const host_pid = linux.getpid();

    {
        // Protect the identity lookup and cgroup attachment with the
        // existing state lock. Never hold it while waiting on the command.
        var dir = try state.StateDir.open(a, config.state_root, config.container_id);

        defer dir.deinit();

        var parsed = try dir.loadFresh();

        defer parsed.deinit();

        const rec = &parsed.value;

        if (rec.status != .running)
            return error.ContainerNotRunning;

        var target = try openTarget(a, rec, &overrides, config.spec, config.tty);

        defer target.deinit();

        const ceiling = target.capabilities.bounding & target.capabilities.permitted;

        if (config.spec) |spec| {
            const groups: []u32 = spec.user.additionalGids orelse &.{};

            if (target.groups_locked and groups.len != 0)
                return error.UnsupportedRootlessCredentials;

            if (target.mapped_user) {
                if (!idmap.contains(target.uid_map, spec.user.uid) or !idmap.contains(target.gid_map, spec.user.gid))
                    return error.UnsupportedRootlessCredentials;

                for (groups) |gid| {
                    if (!idmap.contains(target.gid_map, gid))
                        return error.UnsupportedRootlessCredentials;
                }
            }
            target.identity = .{ .uid = spec.user.uid, .gid = spec.user.gid, .groups = groups };
            const requested = try @import("capabilities.zig").Sets.fromSpec(spec.capabilities);

            inline for (@typeInfo(@TypeOf(requested)).@"struct".field_names) |name| {
                @field(target.capabilities, name) &= @field(requested, name);
            }

            if (spec.rlimits) |limits| target.rlimits = limits;
            target.envp = try parseEnvironment(a, "", &overrides, config.tty);
        }

        if (user) |override| {
            if (target.mapped_user and (!idmap.contains(target.uid_map, override.uid) or
                !idmap.contains(target.gid_map, override.gid orelse target.identity.gid)))
                return error.UnsupportedRootlessCredentials;
            override.apply(&target.identity);
            target.capabilities = .{};
        }

        if (config.extra_caps != 0) {
            if (config.extra_caps & ~ceiling != 0)
                return error.CapabilityOutsideBoundingSet;

            inline for (@typeInfo(@TypeOf(target.capabilities)).@"struct".field_names) |name| {
                @field(target.capabilities, name) |= config.extra_caps;
            }
        }

        const pid: linux.pid_t = @intCast(try checked(linux.fork(), "fork exec stage", error.ForkFailed));

        if (pid == 0) {
            dir.closeInChild();
            signals.closeInChild();
            closeFd(&gate[1]);
            closeFd(&output[0]);
            closeFd(&errors[0]);
            closeFd(&tty_channel[0]);
            stage(config, &target, &overrides, gate[0], output[1], errors[1], host_pid, tty_channel[1], tty_size, host_devpts);
        }

        stage_pid = pid;
        closeFd(&tty_channel[1]);
        closeFd(&gate[0]);
        closeFd(&output[1]);
        closeFd(&errors[1]);
        // Verify that the PID1 pidfd is still live immediately before
        // placing the stage in the existing container cgroup.
        try ensureAlive(target.pidfd);

        // The stage is blocked on the release socket. Its final child
        // inherits the OOM adjustment and the post-cgroup CPU mask.
        try affinity.apply(pid, placement.initial);

        if (target.cgfd >= 0)
            try attach(target.cgfd, pid);

        try affinity.apply(pid, placement.final);

        if (config.spec) |spec| {
            if (spec.oomScoreAdj) |score|
                try @import("runtime.zig").setOomScoreAdj(pid, score);
        }

        try ensureAlive(target.pidfd);
        try release(gate[1]);

        if (config.publishPid()) {
            // The stage still sees host PIDs. Publish the final child's PID
            // before releasing it, so conmon can track even a short command.
            var child: linux.pid_t = 0;

            if (linux.recvfrom(gate[1], @ptrCast(&child), @sizeOf(linux.pid_t), linux.MSG.WAITALL, null, null) != @sizeOf(linux.pid_t) or child <= 0)
                return error.ExecChildFailed;

            if (config.pidfd_socket) |socket|
                try terminal.sendPidfd(socket, child, 30_000);

            if (config.pid_file) |pid_path| {
                const path = try a.dupeSentinel(u8, pid_path, 0);

                try @import("runtime.zig").writePidFile(a, path, child);
            }

            try release(gate[1]);
        }
        closeFd(&gate[1]);
    }

    if (config.detach) {
        const status = try detachedStatus(output[0]);

        if (external) {
            while (true) switch (linux.errno(sys.waitpid(stage_pid.?, null, 0))) {
                .SUCCESS => break,
                .INTR => continue,
                else => return error.ExecChildFailed,
            };
            stage_pid = null;
        } else if (status == 0) stage_pid = null; // The stage now supervises independently.
        if (status == 126 or status == 127)
            std.log.err("cannot execute {s} (status {d})", .{ config.argv[0].?, status });

        return status;
    }

    if (config.tty)
        return superviseTty(stage_pid.?, &stage_pid, &signals, &output[0], &errors[0], &tty_channel[0], config.interactive, config.spec == null or config.spec.?.consoleSize == null);

    // Non-TTY stdout/stderr remain separate pipes.
    const code = try supervise(stage_pid.?, &stage_pid, &signals, &output[0], &errors[0]);

    return code;
}

fn openTarget(a: std.mem.Allocator, rec: *state.Record, overrides: *const Environment, spec: ?oci.Process, tty: bool) !Target {
    var t: Target = .{ .rlimits = rec.rlimits, .no_new_privileges = rec.no_new_privileges };

    errdefer t.deinit();

    const raw = linux.syscall2(.pidfd_open, @intCast(rec.pid), 0);

    _ = try checked(raw, "pidfd_open", error.ProcessNotFound);

    t.pidfd = @intCast(raw);
    try ensureAlive(t.pidfd);

    if (try rec.refresh())
        return error.ContainerNotRunning;

    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buf, "/proc/{d}", .{rec.pid}, 0);

    t.procfd = @intCast(try checked(linux.open(path.ptr, .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0), "open container proc directory", error.ProcessNotFound));

    try checkFs(t.procfd, sys.PROC_SUPER_MAGIC);

    const unprivileged = linux.geteuid() != 0;

    t.mapped_user = unprivileged or rec.joined_user or rec.new_user;
    const same_user = try sameNamespace(t.procfd, "ns/user", "/proc/self/ns/user");

    if (t.mapped_user == same_user)
        return error.UnsupportedUserNamespace;

    if (t.mapped_user) {
        t.uid_map = try idmap.parseProc(a, try readProc(a, t.procfd, "uid_map"), if (rec.joined_user or !unprivileged) null else linux.geteuid());
        t.gid_map = try idmap.parseProc(a, try readProc(a, t.procfd, "gid_map"), if (rec.joined_user or !unprivileged) null else linux.getegid());
        const groups = try readProc(a, t.procfd, "setgroups");

        t.groups_locked = std.mem.eql(u8, std.mem.trim(u8, groups, "\n"), "deny");
        t.ns_flags |= linux.CLONE.NEWUSER;
    }
    // Inherited namespaces belong to the host user namespace.
    if (!try sameNamespace(t.procfd, "ns/uts", "/proc/self/ns/uts"))
        t.ns_flags |= linux.CLONE.NEWUTS;

    if (!try sameNamespace(t.procfd, "ns/net", "/proc/self/ns/net"))
        t.ns_flags |= linux.CLONE.NEWNET;

    if (!try sameNamespace(t.procfd, "ns/cgroup", "/proc/self/ns/cgroup"))
        t.ns_flags |= linux.CLONE.NEWCGROUP;

    // Hosts without CONFIG_TIME_NS expose no time namespace link.
    switch (linux.errno(linux.access("/proc/self/ns/time", linux.F_OK))) {
        .SUCCESS => {
            if (!try sameNamespace(t.procfd, "ns/time", "/proc/self/ns/time"))
                t.ns_flags |= linux.CLONE.NEWTIME;
        },
        .NOENT => {},
        else => return error.ReadTargetFailed,
    }

    if (try sameNamespace(t.procfd, "ns/mnt", "/proc/self/ns/mnt") or
        try sameNamespace(t.procfd, "ns/pid", "/proc/self/ns/pid"))
        return error.NamespaceNotIsolated;

    t.rootfd = @intCast(try checked(linux.openat(t.procfd, "root", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0), "open container root", error.OpenRootFailed));

    const status = try readProc(a, t.procfd, "status");

    t.identity = try parseIdentity(a, status);
    // Never restore privileges that init dropped after startup.
    inline for (.{ "bounding", "permitted", "effective", "inheritable", "ambient" }, .{ "CapBnd:", "CapPrm:", "CapEff:", "CapInh:", "CapAmb:" }) |name, label| {
        const current = try std.fmt.parseInt(u64, try field(status, label), 16);
        @field(t.capabilities, name) = @field(rec.capabilities, name) & current;
    }
    // Joining namespaces cannot reproduce filters stacked by the workload.
    const mode = try field(status, "Seccomp:");

    if (rec.seccomp) |filter| {
        if (!std.mem.eql(u8, mode, "2") or !std.mem.eql(u8, try field(status, "Seccomp_filters:"), "1"))
            return error.ExecSeccompUnsupported;

        t.seccomp = filter;
    } else if (!std.mem.eql(u8, mode, "0")) return error.ExecSeccompUnsupported;
    // Pin host procfs before entering the target mount namespace.
    const host_proc: linux.fd_t = @intCast(try checked(linux.open("/proc/self", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0), "open host proc", error.ReadTargetFailed));

    defer _ = linux.close(host_proc);

    const host_label = try readLabel(a, host_proc);
    const target_label = try readLabel(a, t.procfd);

    const requested = if (spec) |doc| doc.selinuxLabel else null;
    const profile = if (spec) |doc| doc.apparmorProfile else null;
    const apparmor = profile != null and profile.?.len != 0;
    const selinux = requested != null and requested.?.len != 0;

    if (apparmor and selinux)
        return error.ConflictingSecurityLabels;

    if (apparmor) {
        try @import("config.zig").validateString(profile.?);

        if (linux.errno(linux.access("/proc/self/attr/apparmor/exec", linux.F_OK)) != .SUCCESS)
            return error.ExecLsmUnsupported;

        t.apparmor_command = try std.fmt.allocPrint(a, "exec {s}", .{profile.?});
    }

    if (selinux) {
        try @import("config.zig").validateString(requested.?);

        if (linux.errno(linux.access("/sys/fs/selinux/enforce", linux.F_OK)) != .SUCCESS)
            return error.ExecLsmUnsupported;
    }

    if (selinux or apparmor) {
        t.label_proc = @intCast(try checked(linux.open("/proc", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0), "open host proc", error.ReadTargetFailed));

        try checkFs(t.label_proc, sys.PROC_SUPER_MAGIC);
    } else if (host_label) |label| {
        if (target_label == null or !std.mem.eql(u8, label, target_label.?))
            return error.ExecLsmUnsupported;
    } else if (target_label != null) {
        return error.ExecLsmUnsupported;
    }

    const ns_pids = try field(status, "NSpid:");
    var numbers = std.mem.tokenizeAny(u8, ns_pids, " \t");
    var last: []const u8 = "";

    while (numbers.next()) |number| last = number;

    if (!rec.joined_pid and !std.mem.eql(u8, last, "1"))
        return error.InvalidContainerInit;

    // Do not inherit the host environment; snapshot the running init's
    // original environment. /proc/PID/environ is NUL-delimited.
    if (!t.mapped_user and spec == null)
        t.envp = try parseEnvironment(a, try readProc(a, t.procfd, "environ"), overrides, tty);

    if (t.mapped_user) {
        t.identity.uid = try idmap.containerId(t.uid_map, t.identity.uid);
        t.identity.gid = try idmap.containerId(t.gid_map, t.identity.gid);

        if (!t.groups_locked) {
            for (t.identity.groups) |*group| group.* = try idmap.containerId(t.gid_map, group.*);
        }
    }

    if (rec.cgroup_path) |cgpath| {
        t.cgfd = try @import("cgroup.zig").openVerified(a, cgpath, rec.id, rec.cgroup_inode, rec.pid);

        if (try @import("cgroup.zig").freezeRequested(t.cgfd))
            return error.ContainerPaused;
    } else if (rec.cgroup_manager != .none and !(unprivileged and rec.cgroup_manager == null)) {
        // Only legacy unmanaged rootless records lack a manager field.
        return error.MissingCgroup;
    }

    if (try rec.refresh())
        return error.ContainerNotRunning;

    try ensureAlive(t.pidfd);

    return t;
}

fn stage(
    config: ExecConfig,
    target: *Target,
    overrides: *const Environment,
    gate: linux.fd_t,
    out: linux.fd_t,
    errout: linux.fd_t,
    host_pid: c_int,
    tty_socket: linux.fd_t,
    tty_size: terminal.WindowSize,
    host_devpts: ?u64,
) noreturn {
    // This process never executes user code. It remains outside the
    // target PID namespace and supervises the actual exec child.
    prctl(.SET_PDEATHSIG, @backingInt(linux.SIG.KILL)) catch |err| childFail("stage parent death signal", err);

    if (linux.getppid() != host_pid) linux.exit_group(125);

    _ = childChecked(linux.setsid(), "setsid exec stage");

    if (!config.detach) {
        _ = childChecked(linux.dup2(out, 1), "exec stdout");
        _ = childChecked(linux.dup2(errout, 2), "exec stderr");

        _ = linux.close(out);
        _ = linux.close(errout);
    }

    // Even interactive PTY exec must not pass host stdin to the child.
    if (!config.monitored() and (!config.interactive or config.tty)) {
        const flags: linux.O = .{ .ACCMODE = if (config.detach) .RDWR else .RDONLY, .CLOEXEC = true };
        const fd: linux.fd_t = @intCast(childChecked(linux.open("/dev/null", flags, 0), "open /dev/null"));
        _ = childChecked(linux.dup2(fd, 0), "exec stdin");
        _ = linux.close(fd);
    }
    receiveRelease(gate) catch |err| childFail("exec cgroup release", err);

    if (!config.publishPid()) _ = linux.close(gate);

    if (config.detach)
        prctl(.SET_PDEATHSIG, 0) catch |err| childFail("detach exec stage", err);

    closeFd(&target.cgfd);

    // Join the verified namespaces atomically, including the user
    // namespace that owns the container's other namespaces.
    _ = childChecked(linux.setns(target.pidfd, target.ns_flags), "setns(container pidfd)");

    closeFd(&target.pidfd);

    // A mapped nonzero UID owns init's environ. Read through the pinned
    // proc directory once we have privileges in its user namespace.
    if (target.mapped_user and config.spec == null) {
        // The stage exits via _exit after supervising the command.
        var env_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        const a = env_arena.allocator();
        const env = readProc(a, target.procfd, "environ") catch |err| childFail("read init environment", err);

        target.envp = parseEnvironment(a, env, overrides, config.tty) catch |err| childFail("parse init environment", err);
    }
    closeFd(&target.procfd);

    // The namespace change alone does not select PID1's filesystem root.
    _ = childChecked(linux.fchdir(target.rootfd), "fchdir container root");
    _ = childChecked(linux.chroot("."), "chroot");
    _ = childChecked(linux.chdir("/"), "chdir /");

    closeFd(&target.rootfd);

    // Allocate in the container's devpts, never the host's. Unlike
    // create, exec does not bind-mount the new slave over /dev/console.
    var pty: ?terminal.PtyPair = null;

    if (config.tty) {
        pty = terminal.PtyPair.open(.{
            .uid = target.identity.uid,
            .gid = target.identity.gid,
        }, tty_size, host_devpts) catch |err| {
            std.log.err("exec PTY allocation: {s}", .{@errorName(err)});
            linux.exit_group(125);
        };
    }

    var signals = Signals.init() catch |err| childFail("exec stage signal monitor", err);
    var life = makePipe() catch |err| childFail("exec lifecycle pipe", err);
    const pid: linux.pid_t = @intCast(childChecked(linux.fork(), "fork command in PID namespace"));

    if (pid == 0) {
        signals.closeInChild();
        closeFd(&life[1]);

        if (config.publishPid()) {
            _ = linux.close(gate);
            receiveRelease(life[0]) catch linux.exit_group(125);
        }

        if (pty) |*pair| {
            // The final child, inside the PID namespace, must become
            // the session leader and acquire the controlling terminal.
            pair.attachControllingTerminal() catch |err| childFail("exec controlling terminal", err);
            terminal.sendPtyMaster(tty_socket, pair.master, 30_000) catch |err| childFail("exec PTY handoff", err);
            pair.redirectStdio() catch |err| childFail("exec PTY redirect", err);
            pair.deinit();
        }

        if (tty_socket >= 0) _ = linux.close(tty_socket);
        workload(config, target, life[0], if (config.detach) out else -1);
    }

    if (config.publishPid()) {
        // Block the workload until the host has published its PID.
        if (linux.sendto(gate, @ptrCast(&pid), @sizeOf(linux.pid_t), linux.MSG.NOSIGNAL, null, 0) != @sizeOf(linux.pid_t)) {
            cancelAndReap(pid);
            linux.exit_group(125);
        }
        receiveRelease(gate) catch linux.exit_group(125);
        sendStatus(life[1], 1);
        _ = linux.close(gate);
    }

    if (config.monitored()) linux.exit_group(0);

    if (config.detach) _ = linux.close(out);
    // The supervisor owns neither end of the PTY nor the handoff socket.
    // Keeping a slave open here would suppress the master's EOF.
    if (pty) |*pair| pair.deinit();

    if (tty_socket >= 0) _ = linux.close(tty_socket);
    closeFd(&life[0]);
    // Do not retain stdout/stderr writers in the supervisor. Its
    // diagnostics may still be sent before this point.
    _ = linux.close(0);
    _ = linux.close(1);
    _ = linux.close(2);
    var child: ?c_int = pid;
    var no_out: linux.fd_t = -1;
    var no_err: linux.fd_t = -1;
    const code = supervise(pid, &child, &signals, &no_out, &no_err) catch {
        if (child) |p| cancelAndReap(p);
        linux.exit_group(125);
    };
    closeFd(&life[1]);
    signals.deinit();
    linux.exit_group(code);
}

fn workload(config: ExecConfig, target: *const Target, life_fd: linux.fd_t, startup: linux.fd_t) noreturn {
    if (target.label_proc >= 0) {
        const label = target.apparmor_command orelse config.spec.?.selinuxLabel.?;
        const path: [*:0]const u8 = if (target.apparmor_command != null)
            "thread-self/attr/apparmor/exec"
        else
            "thread-self/attr/exec";

        const fd: linux.fd_t = @intCast(childChecked(linux.openat(target.label_proc, path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0), "open exec security label"));
        if (childChecked(linux.write(fd, label.ptr, label.len), "set exec security label") != label.len) childFail("set exec security label", error.ShortWrite);

        _ = linux.close(fd);
        _ = linux.close(target.label_proc);
    }

    if (config.spec) |spec| {
        @import("scheduler.zig").apply(spec.scheduler) catch linux.exit_group(125);
        @import("io_priority.zig").apply(spec.ioPriority) catch linux.exit_group(125);
    }

    rlimit.apply(target.rlimits) catch |err| childFail("apply exec rlimits", err);

    const id = target.identity;
    const nnp = config.noNewPrivileges(target.no_new_privileges);

    if (!nnp) {
        if (target.seccomp) |filter| {
            const protect_err = process.protectDescriptors(config.preserve_fds);
            if (protect_err != .SUCCESS) {
                std.log.err("protect exec descriptors: errno={t}", .{protect_err});
                linux.exit_group(125);
            }

            filter.install() catch |err| childFail("install exec seccomp", err);
        }
    }
    target.capabilities.prepare(id.uid) catch |err| childFail("prepare exec capabilities", err);

    if (!target.groups_locked) _ = childChecked(linux.setgroups(id.groups.len, id.groups.ptr), "setgroups");
    _ = childChecked(linux.setresgid(id.gid, id.gid, id.gid), "setresgid");
    _ = childChecked(linux.setresuid(id.uid, id.uid, id.uid), "setresuid");
    target.capabilities.apply(id.uid) catch |err| childFail("apply exec capabilities", err);

    if (nnp)
        prctl(.SET_NO_NEW_PRIVS, 1) catch |err| childFail("exec no_new_privs", err);

    if (config.spec) |spec| {
        if (spec.user.umask) |mask| _ = linux.syscall1(.umask, mask);
    }

    if (!config.monitored()) {
        // set*id can clear PR_SET_PDEATHSIG; set it after credential changes.
        // A parent outside this PID namespace appears as PPID 0, so use a
        // lifeline pipe to detect death between fork and this prctl call.
        prctl(.SET_PDEATHSIG, @backingInt(linux.SIG.KILL)) catch |err| childFail("exec parent death signal", err);
        var pfd: linux.pollfd = .{ .fd = life_fd, .events = linux.POLL.IN, .revents = 0 };

        if (linux.poll(@ptrCast(&pfd), 1, 0) != 0) linux.exit_group(125);
    }
    _ = linux.close(life_fd);

    const proc = process.ProcessConfig{
        .descriptors_protected = target.seccomp != null and !nnp,
        .preserve_fds = config.preserve_fds,
        .path = config.argv[0].?,
        .argv = config.argv,
        .envp = target.envp,
        .cwd = config.cwd,
    };
    process.prepare(proc) catch |e| {
        std.log.err("exec process preparation: {s}", .{@errorName(e)});
        linux.exit_group(125);
    };
    if (nnp) {
        if (target.seccomp) |filter|
            filter.install() catch |err| childFail("install exec seccomp", err);
    }

    if (config.detach) {
        // Keep host stderr for setup diagnostics only. stdin is already /dev/null.
        if (!config.monitored()) {
            _ = childChecked(linux.dup2(0, 1), "detach stdout");
            _ = childChecked(linux.dup2(0, 2), "detach stderr");
        }

        sendStatus(startup, 0);
    }
    const err = process.execvp(proc);
    const exit_code: u8 = if (err == .NOENT) 127 else 126;
    if (config.detach) sendStatus(startup, exit_code);
    std.log.err("execvp({s}): errno={t}", .{ proc.path, err });
    linux.exit_group(exit_code);
}

fn sendStatus(fd: linux.fd_t, code: u8) void {
    while (true) {
        const n = linux.write(fd, @ptrCast(&code), 1);
        if (n == 1) return;
        if (linux.errno(n) != .INTR) linux.exit_group(125);
    }
}

// EOF before the ready byte means setup failed. After that byte, execvp
// closes the writer on success or sends the failure status on return.
fn detachedStatus(fd: linux.fd_t) !u8 {
    var ready = false;

    while (true) {
        var code: u8 = undefined;
        const n = linux.read(fd, @ptrCast(&code), 1);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.ReadExecStatusFailed,
        }

        if (n == 0) return if (ready) 0 else 125;

        if (code != 0) return code;
        ready = true;
    }
}

test "detached startup distinguishes setup failure, exec success and exec failure" {
    for ([_][]const u8{ &.{}, &.{0}, &.{ 0, 126 }, &.{ 0, 127 } }, [_]u8{ 125, 0, 126, 127 }) |bytes, expected| {
        var pipe = try makePipe();

        defer closePair(&pipe);

        for (bytes) |byte| sendStatus(pipe[1], byte);
        closeFd(&pipe[1]);
        try std.testing.expectEqual(expected, try detachedStatus(pipe[0]));
    }
}

fn parseIdentity(a: std.mem.Allocator, status: []const u8) !Identity {
    const uid = try effectiveId(linux.uid_t, try field(status, "Uid:"));
    const gid = try effectiveId(linux.gid_t, try field(status, "Gid:"));
    var groups: std.ArrayList(linux.gid_t) = .empty;
    var tokens = std.mem.tokenizeAny(u8, try field(status, "Groups:"), " \t");

    while (tokens.next()) |value| {
        const g = try std.fmt.parseInt(linux.gid_t, value, 10);

        if (g == std.math.maxInt(linux.gid_t))
            return error.InvalidProcIdentity;

        try groups.append(a, g);
    }

    return .{ .uid = uid, .gid = gid, .groups = try groups.toOwnedSlice(a) };
}

fn effectiveId(comptime T: type, bytes: []const u8) !T {
    var tokens = std.mem.tokenizeAny(u8, bytes, " \t");

    _ = tokens.next() orelse return error.InvalidProcIdentity;
    const effective = try std.fmt.parseInt(T, tokens.next() orelse return error.InvalidProcIdentity, 10);

    if (effective == std.math.maxInt(T))
        return error.InvalidProcIdentity;

    return effective;
}

fn field(status: []const u8, name: []const u8) ![]const u8 {
    var lines = std.mem.splitScalar(u8, status, '\n');

    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, name))
            return std.mem.trim(u8, line[name.len..], " \t\r");
    }

    return error.InvalidProcIdentity;
}

const Environment = std.StringArrayHashMapUnmanaged([]const u8);

fn environmentOverrides(a: std.mem.Allocator, entries: []const []const u8) !Environment {
    var result: Environment = .empty;

    errdefer result.deinit(a);

    for (entries) |entry| {
        const sep = std.mem.indexOfScalar(u8, entry, '=') orelse return error.InvalidEnvironment;

        if (sep == 0 or std.mem.indexOfScalar(u8, entry, 0) != null)
            return error.InvalidEnvironment;

        try result.put(a, entry[0..sep], entry);
    }

    return result;
}

fn parseEnvironment(a: std.mem.Allocator, bytes: []const u8, overrides: *const Environment, tty: bool) ![*:null]?[*:0]u8 {
    var items: std.ArrayList(?[*:0]u8) = .empty;
    var needs_term = tty and !overrides.contains("TERM");
    var it = std.mem.splitScalar(u8, bytes, 0);

    while (it.next()) |entry| {
        if (entry.len == 0) continue;
        const sep = std.mem.indexOfScalar(u8, entry, '=') orelse return error.InvalidEnvironment;

        if (std.mem.eql(u8, entry[0..sep], "TERM"))
            needs_term = false;

        // Remove every inherited copy so getenv and execvp see the override.
        if (overrides.contains(entry[0..sep])) continue;
        try items.append(a, (try a.dupeSentinel(u8, entry, 0)).ptr);
    }

    for (overrides.values()) |entry| {
        try items.append(a, (try a.dupeSentinel(u8, entry, 0)).ptr);
    }

    if (needs_term)
        try items.append(a, (try a.dupeSentinel(u8, "TERM=xterm", 0)).ptr);

    const result = try a.allocSentinel(?[*:0]u8, items.items.len, null);
    @memcpy(result, items.items);

    return result.ptr;
}

fn readProc(a: std.mem.Allocator, dir: linux.fd_t, name: [*:0]const u8) ![]u8 {
    const fd: linux.fd_t = @intCast(try checked(linux.openat(dir, name, .{ .CLOEXEC = true, .NOFOLLOW = true }, 0), "open proc/cgroup file", error.ReadTargetFailed));

    defer _ = linux.close(fd);

    var data: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;

    while (true) {
        const n = linux.read(fd, @ptrCast(&buf), buf.len);

        if (n == 0) break;

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| return failed("read proc/cgroup file", err, error.ReadTargetFailed),
        }

        if (data.items.len + n > 1024 * 1024)
            return error.TargetDataTooLarge;

        try data.appendSlice(a, buf[0..n]);
    }

    return data.toOwnedSlice(a);
}

fn readLabel(a: std.mem.Allocator, dir: linux.fd_t) !?[]const u8 {
    const rc = linux.openat(dir, "attr/current", .{ .CLOEXEC = true, .NOFOLLOW = true }, 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOENT, .INVAL, .OPNOTSUPP => return null,
        else => return error.ReadTargetFailed,
    }
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var buf: [8192]u8 = undefined;

    while (true) {
        const n = linux.read(fd, @ptrCast(&buf), buf.len);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            .INVAL, .OPNOTSUPP => return null,
            else => return error.ReadTargetFailed,
        }

        if (n == buf.len)
            return error.TargetDataTooLarge;

        return try a.dupe(u8, buf[0..n]);
    }
}

fn checkFs(fd: linux.fd_t, magic: c_long) !void {
    var fs: sys.Statfs = undefined;

    if (linux.errno(sys.fstatfs(fd, &fs)) != .SUCCESS or fs.f_type != magic)
        return error.InvalidFilesystem;
}

fn sameNamespace(dir: linux.fd_t, name: [*:0]const u8, self: [*:0]const u8) !bool {
    var lhs: sys.Stat = undefined;
    var rhs: sys.Stat = undefined;

    _ = try checked(linux.statx(dir, name, linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &lhs), "stat target namespace", error.ReadTargetFailed);
    _ = try checked(linux.statx(linux.AT.FDCWD, self, linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &rhs), "stat host namespace", error.ReadTargetFailed);

    return sys.device(lhs) == sys.device(rhs) and lhs.ino == rhs.ino;
}

fn ensureAlive(fd: linux.fd_t) !void {
    var p: linux.pollfd = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };

    while (true) {
        const n = linux.poll(@ptrCast(&p), 1, 0);

        if (n == 0) return;

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| return failed("poll pidfd", err, error.ReadTargetFailed),
        }

        return error.ProcessNotFound;
    }
}

fn attach(fd: linux.fd_t, pid: c_int) !void {
    const procs: linux.fd_t = @intCast(try checked(linux.openat(fd, "cgroup.procs", .{ .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0), "open cgroup.procs", error.CgroupAttachFailed));

    defer _ = linux.close(procs);

    var buf: [32]u8 = undefined;
    const value = try std.fmt.bufPrint(&buf, "{d}\n", .{pid});

    while (true) {
        const n = linux.write(procs, value.ptr, value.len);

        switch (linux.errno(n)) {
            .SUCCESS => if (n == value.len) return else return error.CgroupAttachFailed,
            .INTR => continue,
            else => |err| return failed("write cgroup.procs", err, error.CgroupAttachFailed),
        }
    }
}

fn release(fd: linux.fd_t) !void {
    const token: u8 = 1;

    while (true) {
        const n = linux.sendto(fd, @ptrCast(&token), 1, linux.MSG.NOSIGNAL, null, 0);

        if (n == 1) return;

        if (linux.errno(n) == .INTR) continue;

        return error.ChildReleaseFailed;
    }
}

fn receiveRelease(fd: linux.fd_t) !void {
    var token: u8 = 0;

    while (true) {
        const n = linux.read(fd, @ptrCast(&token), 1);

        if (n == 1 and token == 1) return;

        if (linux.errno(n) == .INTR) continue;

        return error.ChildReleaseFailed;
    }
}

fn makePipe() ![2]linux.fd_t {
    var fds: [2]linux.fd_t = undefined;

    _ = try checked(linux.pipe2(&fds, .{ .CLOEXEC = true }), "pipe2", error.PipeFailed);

    return fds;
}

const monitor = @import("monitor.zig");
const Signals = monitor.Monitor;
const nonblocking = monitor.nonblocking;
const drain = monitor.drain;
const superviseTty = monitor.superviseTty;

fn supervise(pid: c_int, owned: *?c_int, signals: *Signals, out: *linux.fd_t, errout: *linux.fd_t) !u8 {
    while (true) {
        var status: c_int = 0;
        const n = sys.waitpid(pid, &status, linux.W.NOHANG);

        if (n == pid) {
            owned.* = null;
            // Do not wait indefinitely for descendants that inherited
            // the output pipe. Drain only data already available.
            try drain(out, 1, 64);
            try drain(errout, 2, 64);

            return decodeStatus(status);
        }

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| {
                if (err == .CHILD) owned.* = null;
                return failed("waitpid exec", err, error.WaitFailed);
            },
        }

        var fds = [_]linux.pollfd{
            .{ .fd = signals.signal_fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = out.*, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = errout.*, .events = linux.POLL.IN, .revents = 0 },
        };
        const ready = linux.poll(&fds, fds.len, 100);

        switch (linux.errno(ready)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| return failed("poll exec", err, error.WaitFailed),
        }

        if (fds[0].revents != 0)
            try signals.forward(pid, -1);

        if (fds[1].revents != 0)
            try drain(out, 1, 16);

        if (fds[2].revents != 0)
            try drain(errout, 2, 16);
    }
}

fn decodeStatus(status: c_int) u8 {
    const sig = status & 0x7f;

    if (sig == 0) return @intCast((status >> 8) & 0xff);

    return @intCast(128 + sig);
}

fn prctl(option: linux.PR, arg: usize) !void {
    const raw = linux.prctl(@backingInt(option), arg, 0, 0, 0);

    _ = try checked(raw, "prctl", error.CapabilityFailed);
}

fn cancelAndReap(pid: c_int) void {
    // Only call for a child whose wait status has not been consumed.
    while (true) {
        const n = sys.waitpid(pid, null, linux.W.NOHANG);

        if (n == pid) return;

        if (n == 0) break;

        if (linux.errno(n) != .INTR) return;
    }
    _ = linux.kill(pid, .KILL);

    while (linux.errno(sys.waitpid(pid, null, 0)) == .INTR) {}
}

fn closeFd(fd: *linux.fd_t) void {
    if (fd.* >= 0) _ = linux.close(fd.*);
    fd.* = -1;
}

fn closePair(fds: *[2]linux.fd_t) void {
    closeFd(&fds[0]);
    closeFd(&fds[1]);
}

fn checked(rc: usize, op: []const u8, failure: anyerror) !usize {
    const err = linux.errno(rc);
    if (err != .SUCCESS) return failed(op, err, failure);
    return rc;
}

fn failed(op: []const u8, err: linux.E, failure: anyerror) anyerror {
    std.log.err("{s}: errno={t}", .{ op, err });
    return failure;
}

fn childChecked(rc: usize, op: []const u8) usize {
    const err = linux.errno(rc);
    if (err != .SUCCESS) {
        std.log.err("{s}: errno={t}", .{ op, err });
        linux.exit_group(125);
    }
    return rc;
}

fn childFail(op: []const u8, err: anyerror) noreturn {
    std.log.err("{s} failed: {s}", .{ op, @errorName(err) });
    linux.exit_group(125);
}

test "effective credentials and status parsing" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const id = try parseIdentity(arena.allocator(), "Uid:\t0\t1000\t0\t1000\nGid:\t0\t1001\t0\t1001\nGroups:\t10 20\n");

    try std.testing.expectEqual(@as(linux.uid_t, 1000), id.uid);
    try std.testing.expectEqual(@as(linux.gid_t, 1001), id.gid);
    try std.testing.expectEqualSlices(linux.gid_t, &.{ 10, 20 }, id.groups);
    try std.testing.expectEqual(@as(u8, 143), decodeStatus(15));
    try std.testing.expectEqual(@as(u8, 42), decodeStatus(42 << 8));
}

test "exec environment replaces duplicates and preserves empty values and equals signs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const overrides = try environmentOverrides(a, &.{ "PATH=/first", "EMPTY=", "PATH=/last", "TOKEN=a=b" });
    const env = try parseEnvironment(a, "PATH=/bin\x00PATH_EXT=keep\x00PATH=/other\x00", &overrides, false);
    const expected = [_][]const u8{ "PATH_EXT=keep", "PATH=/last", "EMPTY=", "TOKEN=a=b" };

    for (expected, 0..) |entry, i| try std.testing.expectEqualStrings(entry, std.mem.span(env[i].?));
    try std.testing.expect(env[expected.len] == null);
}

test "exec environment requires a nonempty key and explicit value" {
    for ([_][]const u8{ "", "KEY", "=value", "KEY=a\x00b" }) |entry| {
        try std.testing.expectError(error.InvalidEnvironment, environmentOverrides(std.testing.allocator, &.{ "A=1", entry }));
    }
}

test "exec rejects incomplete identities and reserved group IDs" {
    const a = std.testing.allocator;

    for ([_][]const u8{
        "Uid: 0\nGid: 0 0\nGroups:",
        "Uid: 0 0\nGroups:",
        "Uid: 0 0\nGid: 0 0\nGroups: 4294967295",
    }) |status| try std.testing.expectError(error.InvalidProcIdentity, parseIdentity(a, status));
}

test "invalid exec arguments fail before accessing the container" {
    const a = std.testing.allocator;
    var arg = "sh".*;
    var argv = [_:null]?[*:0]u8{&arg};
    var cfg = ExecConfig{ .container_id = "demo", .argv = &argv, .cwd = "relative" };

    try std.testing.expectError(error.InvalidExecConfiguration, run(a, cfg));
    cfg.cwd = "/";
    cfg.detach = true;
    cfg.tty = true;
    try std.testing.expectError(error.DetachIncompatibleWithInteractiveOrTty, run(a, cfg));
    cfg.tty = false;
    cfg.interactive = true;
    try std.testing.expectError(error.DetachIncompatibleWithInteractiveOrTty, run(a, cfg));
    cfg.interactive = false;
    cfg.env = &.{"MISSING_VALUE"};
    try std.testing.expectError(error.InvalidEnvironment, run(a, cfg));
    cfg.env = &.{"KEY=value"};
    cfg.user = "1000:";
    try std.testing.expectError(error.InvalidExecUser, run(a, cfg));
}

test "OCI exec process preserves arguments, terminal and numeric identity" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const cfg = try fromProcess(a, "demo",
        \\{"terminal":true,"user":{"uid":42,"gid":7},"args":["/bin/sh","-c",""],"env":["A=B"],"cwd":"/tmp","capabilities":{"bounding":["CAP_CHOWN"]}}
    );
    try std.testing.expect(cfg.tty);
    try std.testing.expectEqual(42, cfg.spec.?.user.uid);
    try std.testing.expectEqualStrings("/tmp", std.mem.span(cfg.cwd));
    try std.testing.expectEqualStrings("", std.mem.span(cfg.argv[2].?));
    try std.testing.expect(cfg.argv[3] == null);
    try std.testing.expectEqualStrings("A=B", cfg.env[0]);
    try std.testing.expect(!cfg.monitored());
    var detached = cfg;

    detached.detach = true;
    try std.testing.expectError(error.DetachIncompatibleWithInteractiveOrTty, run(a, detached));
    try std.testing.expectError(error.MissingExecCommand, fromProcess(a, "demo",
        \\{"user":{"uid":0,"gid":0},"args":[],"cwd":"/"}
    ));
}

test "exec inherits noNewPrivileges unless the process or CLI overrides it" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = try fromProcess(arena.allocator(), "demo",
        \\{"user":{"uid":0,"gid":0},"args":["sh"],"cwd":"/","noNewPrivileges":false}
    );
    try std.testing.expect(!cfg.noNewPrivileges(true));
    cfg.no_new_privs = true;
    try std.testing.expect(cfg.noNewPrivileges(false));
    cfg.no_new_privs = false;
    cfg.spec.?.noNewPrivileges = true;
    try std.testing.expect(cfg.noNewPrivileges(false));
    cfg.spec.?.noNewPrivileges = null;
    try std.testing.expect(cfg.noNewPrivileges(true));
    try std.testing.expect(!cfg.noNewPrivileges(false));
    cfg.spec = null;
    try std.testing.expect(cfg.noNewPrivileges(true));
    try std.testing.expect(!cfg.noNewPrivileges(false));
    cfg.no_new_privs = true;
    try std.testing.expect(cfg.noNewPrivileges(false));
}

test "OCI exec validates scheduler and OOM score and defaults I/O priority" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const prefix =
        \\{"user":{"uid":0,"gid":0},"args":["true"],"cwd":"/",
    ;
    const cfg = try fromProcess(a, "demo", prefix ++
        \\"ioPriority":{"class":"IOPRIO_CLASS_BE"}}
    );
    try std.testing.expectEqual(0, cfg.spec.?.ioPriority.?.priority);
    try std.testing.expectError(error.InvalidOomScoreAdj, fromProcess(a, "demo", prefix ++
        \\"oomScoreAdj":1001}
    ));
    try std.testing.expectError(error.InvalidSchedulerPriority, fromProcess(a, "demo", prefix ++
        \\"scheduler":{"policy":"SCHED_FIFO","priority":0}}
    ));
}

test "missing security label is optional" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expect(try readLabel(std.testing.allocator, tmp.dir.handle) == null);
}

test "detached status distinguishes read failure from EOF" {
    var pipe = try makePipe();
    defer closePair(&pipe);
    try std.testing.expectError(error.ReadExecStatusFailed, detachedStatus(pipe[1]));
}

test "PTY defaults TERM only when absent from the merged environment" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const empty: Environment = .empty;
    const overrides = try environmentOverrides(a, &.{"TERM="});
    const plain = try parseEnvironment(a, "", &empty, false);
    try std.testing.expect(plain[0] == null);
    const tty = try parseEnvironment(a, "", &empty, true);
    try std.testing.expectEqualStrings("TERM=xterm", std.mem.span(tty[0].?));
    const inherited = try parseEnvironment(a, "TERM=vt100", &empty, true);
    try std.testing.expectEqualStrings("TERM=vt100", std.mem.span(inherited[0].?));
    const explicit = try parseEnvironment(a, "TERM=vt100", &overrides, true);
    try std.testing.expectEqualStrings("TERM=", std.mem.span(explicit[0].?));
    try std.testing.expect(tty[1] == null and inherited[1] == null and explicit[1] == null);
}
