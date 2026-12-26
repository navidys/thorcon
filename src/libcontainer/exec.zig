// src/libcontainer/exec.zig — Linux exec, Zig 0.16.x, libc.
// Foreground commands with optional input or PTY, and detached commands.
// Inherit PID-1 environment and effective credentials.
const std = @import("std");
const idmap = @import("idmap.zig");
const linux = std.os.linux;
const rlimit = @import("rlimit.zig");
const state = @import("state.zig");
const process = @import("process.zig");
const terminal = @import("terminal.zig");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("fcntl.h");
    @cInclude("signal.h");
    @cInclude("sched.h");
    @cInclude("poll.h");
    @cInclude("sys/signalfd.h");
    @cInclude("sys/wait.h");
    @cInclude("sys/stat.h");
    @cInclude("sys/vfs.h");
    @cInclude("sys/socket.h");
    @cInclude("sys/prctl.h");
    @cInclude("grp.h");
    @cInclude("stdlib.h");
    @cInclude("errno.h");
});
const libc = struct {
    extern "c" fn execvp(file: [*:0]const u8, argv: [*:null]?[*:0]u8) c_int;
};

pub const ExecConfig = struct {
    container_id: []const u8,
    state_root: []const u8 = state.default_root,
    argv: [*:null]?[*:0]u8,
    cwd: [*:0]const u8 = "/",
    user: ?[]const u8 = null,
    env: []const []const u8 = &.{},
    interactive: bool = false,
    tty: bool = false,
    detach: bool = false,
};

const Identity = struct {
    uid: c.uid_t,
    gid: c.gid_t,
    groups: []c.gid_t,
};

const ExecUser = struct {
    uid: c.uid_t,
    gid: ?c.gid_t,

    fn parse(value: []const u8) !ExecUser {
        var parts = std.mem.splitScalar(u8, value, ':');
        const uid = try parseId(c.uid_t, parts.first());
        const gid = if (parts.next()) |part| try parseId(c.gid_t, part) else null;

        if (parts.next() != null) return error.InvalidExecUser;
        return .{ .uid = uid, .gid = gid };
    }

    fn parseId(comptime T: type, value: []const u8) !T {
        if (value.len == 0) return error.InvalidExecUser;

        for (value) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidExecUser;
        const id = std.fmt.parseInt(T, value, 10) catch return error.InvalidExecUser;
        // Linux treats (uid_t)-1 and (gid_t)-1 as "leave unchanged".
        if (id == std.math.maxInt(T)) return error.InvalidExecUser;
        return id;
    }

    fn apply(self: ExecUser, identity: *Identity) void {
        identity.uid = self.uid;

        if (self.gid) |gid| identity.gid = gid;
        identity.groups = identity.groups[0..0];
    }
};

test "exec user overrides numeric IDs and drops inherited supplementary groups" {
    var groups = [_]c.gid_t{ 10, 20 };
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
    pidfd: c_int = -1,
    procfd: c_int = -1,
    rootfd: c_int = -1,
    cgfd: c_int = -1,
    rootless: bool = false,
    uid_map: []const idmap.Entry = &.{},
    gid_map: []const idmap.Entry = &.{},
    groups_locked: bool = false,
    ns_flags: c_int = c.CLONE_NEWNS | c.CLONE_NEWPID | c.CLONE_NEWIPC,
    identity: Identity = undefined,
    rlimits: []const rlimit.Limit = &.{},
    envp: [*:null]?[*:0]u8 = undefined,

    fn deinit(self: *Target) void {
        closeFd(&self.pidfd);
        closeFd(&self.procfd);
        closeFd(&self.rootfd);
        closeFd(&self.cgfd);
    }
};

/// The host parent never joins the target namespaces. The stage is an
/// isolated supervisor; setns(CLONE_NEWPID) applies to its next child.
pub fn run(allocator: std.mem.Allocator, config: ExecConfig) !u8 {
    if (config.argv[0] == null or config.argv[0].?[0] == 0 or config.cwd[0] != '/')
        return error.InvalidExecConfiguration;

    if (config.detach and (config.interactive or config.tty))
        return error.DetachIncompatibleWithInteractiveOrTty;
    var overrides = try environmentOverrides(allocator, config.env);
    defer overrides.deinit(allocator);
    const user = if (config.user) |value| try ExecUser.parse(value) else null;

    for ([_]c_int{ 0, 1, 2 }) |fd| {
        if (c.fcntl(fd, c.F_GETFD) < 0) return error.InvalidStdio;
    }

    if (config.tty and config.interactive and c.isatty(0) != 1)
        return error.ExecTtyInputRequiresTerminal;

    if (config.interactive and !config.tty) {
        if (c.isatty(0) == 1) return error.ExecTtyRequired;
        // Do not pass a host directory, device or socket into the
        // workload. Only explicitly requested pipe/file input is accepted.
        var info: c.struct_stat = undefined;

        if (c.fstat(0, &info) != 0) return error.InvalidStdio;
        const kind = info.st_mode & c.S_IFMT;

        if (kind != c.S_IFIFO and kind != c.S_IFREG)
            return error.ExecInputNotSupported;
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var signals = try Signals.init();
    defer signals.deinit();
    var stage_pid: ?c_int = null;
    defer if (stage_pid) |pid| cancelAndReap(pid);

    // In detached mode this CLOEXEC pipe carries only the startup status.
    var output = try makePipe();
    defer closePair(&output);
    var errors: [2]c_int = if (config.detach) .{ -1, -1 } else try makePipe();
    defer closePair(&errors);

    if (!config.detach) {
        try nonblocking(output[0]);
        try nonblocking(errors[0]);
    }

    // Socketpair avoids SIGPIPE if the stage dies before release.
    var gate: [2]c_int = .{ -1, -1 };

    if (c.socketpair(c.AF_UNIX, c.SOCK_STREAM | c.SOCK_CLOEXEC, 0, &gate) != 0)
        return failed("exec release socketpair", error.PipeFailed);
    defer closePair(&gate);
    // Internal fd handoff channel; not the container's primary console
    // socket. Each exec gets its own fresh master/slave pair.
    var tty_channel: [2]c_int = .{ -1, -1 };
    defer closePair(&tty_channel);
    const tty_size = terminal.hostWindowSize();
    const host_devpts: ?u64 = if (config.tty) try terminal.hostDevptsDevice() else null;

    if (config.tty and c.socketpair(c.AF_UNIX, c.SOCK_SEQPACKET | c.SOCK_CLOEXEC | c.SOCK_NONBLOCK, 0, &tty_channel) != 0)
        return failed("exec PTY socketpair", error.PipeFailed);
    const host_pid = c.getpid();

    {
        // Protect the identity lookup and cgroup attachment with the
        // existing state lock. Never hold it while waiting on the command.
        var dir = try state.StateDir.open(a, config.state_root, config.container_id);
        defer dir.deinit();
        var parsed = try dir.loadFresh();
        defer parsed.deinit();
        const rec = &parsed.value;

        if (rec.status != .running) return error.ContainerNotRunning;

        var target = try openTarget(a, rec, &overrides);
        defer target.deinit();

        if (user) |override| {
            if (target.rootless and (!idmap.contains(target.uid_map, override.uid) or
                !idmap.contains(target.gid_map, override.gid orelse target.identity.gid)))
                return error.UnsupportedRootlessCredentials;
            override.apply(&target.identity);
        }

        const pid = c.fork();

        if (pid < 0) return failed("fork exec stage", error.ForkFailed);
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

        if (target.cgfd >= 0) try attach(target.cgfd, pid);
        try ensureAlive(target.pidfd);
        try release(gate[1]);
        closeFd(&gate[1]);
    }

    if (config.detach) {
        const status = try detachedStatus(output[0]);

        if (status == 0) stage_pid = null; // The stage now supervises independently.
        if (status == 126 or status == 127)
            std.log.err("cannot execute {s} (status {d})", .{ config.argv[0].?, status });
        return status;
    }

    if (config.tty)
        return superviseTty(stage_pid.?, &stage_pid, &signals, &output[0], &errors[0], &tty_channel[0], config.interactive);

    // Non-TTY stdout/stderr remain separate pipes.
    const code = try supervise(stage_pid.?, &stage_pid, &signals, &output[0], &errors[0]);
    return code;
}

fn openTarget(a: std.mem.Allocator, rec: *state.Record, overrides: *const Environment) !Target {
    var t: Target = .{ .rlimits = rec.rlimits };
    errdefer t.deinit();

    const raw = linux.syscall2(.pidfd_open, @intCast(rec.pid), 0);

    if (sysErrno(raw) != 0) return rawFailed("pidfd_open", raw, error.ProcessNotFound);
    t.pidfd = @intCast(raw);
    try ensureAlive(t.pidfd);

    if (try rec.refresh()) return error.ContainerNotRunning;

    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&path_buf, "/proc/{d}", .{rec.pid});
    t.procfd = c.open(path.ptr, c.O_PATH | c.O_DIRECTORY | c.O_NOFOLLOW | c.O_CLOEXEC);

    if (t.procfd < 0) return failed("open container proc directory", error.ProcessNotFound);
    try checkFs(t.procfd, 0x9fa0); // PROC_SUPER_MAGIC

    t.rootless = c.geteuid() != 0;
    const same_user = try sameNamespace(t.procfd, "ns/user", "/proc/self/ns/user");

    if (t.rootless == same_user) return error.UnsupportedUserNamespace;

    if (t.rootless) {
        if (rec.cgroup_path != null and rec.cgroup_manager != .systemd) return error.UnsupportedUserNamespace;
        t.uid_map = try idmap.parseProc(a, try readProc(a, t.procfd, "uid_map"), c.geteuid());
        t.gid_map = try idmap.parseProc(a, try readProc(a, t.procfd, "gid_map"), c.getegid());
        const groups = try readProc(a, t.procfd, "setgroups");
        t.groups_locked = std.mem.eql(u8, std.mem.trim(u8, groups, "\n"), "deny");
        t.ns_flags |= c.CLONE_NEWUSER;
    }
    // Inherited namespaces belong to the host user namespace.
    if (!try sameNamespace(t.procfd, "ns/uts", "/proc/self/ns/uts")) t.ns_flags |= c.CLONE_NEWUTS;
    if (!try sameNamespace(t.procfd, "ns/net", "/proc/self/ns/net")) t.ns_flags |= c.CLONE_NEWNET;
    if (!try sameNamespace(t.procfd, "ns/cgroup", "/proc/self/ns/cgroup")) t.ns_flags |= c.CLONE_NEWCGROUP;

    // Hosts without CONFIG_TIME_NS expose no time namespace link.
    if (c.access("/proc/self/ns/time", c.F_OK) == 0) {
        if (!try sameNamespace(t.procfd, "ns/time", "/proc/self/ns/time")) t.ns_flags |= c.CLONE_NEWTIME;
    } else if (std.c._errno().* != c.ENOENT) return error.ReadTargetFailed;

    if (try sameNamespace(t.procfd, "ns/mnt", "/proc/self/ns/mnt") or
        try sameNamespace(t.procfd, "ns/pid", "/proc/self/ns/pid"))
        return error.NamespaceNotIsolated;

    t.rootfd = c.openat(t.procfd, "root", c.O_PATH | c.O_DIRECTORY | c.O_CLOEXEC);

    if (t.rootfd < 0) return failed("open container root", error.OpenRootFailed);

    const status = try readProc(a, t.procfd, "status");
    t.identity = try parseIdentity(a, status);
    // Joining namespaces does not copy a target's seccomp filter.
    // Refuse already-filtered workloads rather than silently bypassing it.
    if (!std.mem.eql(u8, try field(status, "Seccomp:"), "0"))
        return error.ExecSeccompUnsupported;
    // This first implementation cannot reconstruct an OCI LSM transition.
    // Reject a visibly different security label instead of bypassing it.
    const host_proc = c.open("/proc/self", c.O_PATH | c.O_DIRECTORY | c.O_CLOEXEC);

    if (host_proc < 0) return error.ReadTargetFailed;
    defer _ = c.close(host_proc);
    const host_label = try readLabel(a, host_proc);
    const target_label = try readLabel(a, t.procfd);

    if (host_label) |label| {
        if (target_label == null or !std.mem.eql(u8, label, target_label.?))
            return error.ExecLsmUnsupported;
    } else if (target_label != null) {
        return error.ExecLsmUnsupported;
    }

    const ns_pids = try field(status, "NSpid:");
    var numbers = std.mem.tokenizeAny(u8, ns_pids, " \t");
    var last: []const u8 = "";

    while (numbers.next()) |number| last = number;

    if (!std.mem.eql(u8, last, "1")) return error.InvalidContainerInit;
    // Do not inherit the host environment; snapshot the running init's
    // original environment. /proc/PID/environ is NUL-delimited.
    if (!t.rootless) t.envp = try parseEnvironment(a, try readProc(a, t.procfd, "environ"), overrides);

    if (t.rootless) {
        t.identity.uid = try idmap.containerId(t.uid_map, t.identity.uid);
        t.identity.gid = try idmap.containerId(t.gid_map, t.identity.gid);

        if (!t.groups_locked) {
            for (t.identity.groups) |*group| group.* = try idmap.containerId(t.gid_map, group.*);
        }
    }

    if (!t.rootless or rec.cgroup_manager == .systemd) {
        const cgpath = rec.cgroup_path orelse return error.MissingCgroup;
        t.cgfd = try @import("cgroup.zig").openVerified(a, cgpath, rec.id, rec.pid);

        if (try @import("cgroup.zig").freezeRequested(t.cgfd)) return error.ContainerPaused;
    }

    if (try rec.refresh()) return error.ContainerNotRunning;
    try ensureAlive(t.pidfd);
    return t;
}

fn stage(
    config: ExecConfig,
    target: *Target,
    overrides: *const Environment,
    gate: c_int,
    out: c_int,
    errout: c_int,
    host_pid: c_int,
    tty_socket: c_int,
    tty_size: terminal.WindowSize,
    host_devpts: ?u64,
) noreturn {
    // This process never executes user code. It remains outside the
    // target PID namespace and supervises the actual exec child.
    prctl(c.PR_SET_PDEATHSIG, c.SIGKILL) catch childFail("stage parent death signal", 125);

    if (c.getppid() != host_pid) c._exit(125);
    if (c.setsid() < 0) childFail("setsid exec stage", 125);

    if (!config.detach) {
        if (c.dup2(out, 1) < 0 or c.dup2(errout, 2) < 0)
            childFail("exec stdio", 125);
        _ = c.close(out);
        _ = c.close(errout);
    }

    // Even interactive PTY exec must not pass host stdin to the child.
    if (!config.interactive or config.tty) {
        const mode: c_int = if (config.detach) c.O_RDWR else c.O_RDONLY;
        const fd = c.open("/dev/null", mode | c.O_CLOEXEC);

        if (fd < 0 or c.dup2(fd, 0) < 0) childFail("exec stdin", 125);
        _ = c.close(fd);
    }
    receiveRelease(gate) catch childFail("exec cgroup release", 125);
    _ = c.close(gate);

    if (config.detach)
        prctl(c.PR_SET_PDEATHSIG, 0) catch childFail("detach exec stage", 125);
    closeFd(&target.cgfd);

    // Join the verified namespaces atomically, including the user
    // namespace that owns the rootless container's other namespaces.
    if (c.setns(target.pidfd, target.ns_flags) != 0)
        childFail("setns(container pidfd)", 125);
    closeFd(&target.pidfd);

    // A mapped nonzero UID owns init's environ. Read through the pinned
    // proc directory once we have privileges in its user namespace.
    if (target.rootless) {
        // The stage exits via _exit after supervising the command.
        var env_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        const a = env_arena.allocator();
        const env = readProc(a, target.procfd, "environ") catch childFail("read init environment", 125);
        target.envp = parseEnvironment(a, env, overrides) catch childFail("parse init environment", 125);
    }
    closeFd(&target.procfd);

    // The namespace change alone does not select PID1's filesystem root.
    if (c.fchdir(target.rootfd) != 0 or c.chroot(".") != 0 or c.chdir("/") != 0)
        childFail("enter container root", 125);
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
            c._exit(125);
        };
    }

    var signals = Signals.init() catch childFail("exec stage signal monitor", 125);
    var life = makePipe() catch childFail("exec lifecycle pipe", 125);
    const pid = c.fork();

    if (pid < 0) childFail("fork command in PID namespace", 125);
    if (pid == 0) {
        signals.closeInChild();
        closeFd(&life[1]);

        if (pty) |*pair| {
            // The final child, inside the PID namespace, must become
            // the session leader and acquire the controlling terminal.
            pair.attachControllingTerminal() catch childFail("exec controlling terminal", 125);
            terminal.sendPtyMaster(tty_socket, pair.master, 30_000) catch
                childFail("exec PTY handoff", 125);
            pair.redirectStdio() catch childFail("exec PTY redirect", 125);
            pair.deinit();
        }

        if (tty_socket >= 0) _ = c.close(tty_socket);
        workload(config, target, life[0], if (config.detach) out else -1);
    }

    if (config.detach) _ = c.close(out);
    // The supervisor owns neither end of the PTY nor the handoff socket.
    // Keeping a slave open here would suppress the master's EOF.
    if (pty) |*pair| pair.deinit();
    if (tty_socket >= 0) _ = c.close(tty_socket);
    closeFd(&life[0]);
    // Do not retain stdout/stderr writers in the supervisor. Its
    // diagnostics may still be sent before this point.
    _ = c.close(0);
    _ = c.close(1);
    _ = c.close(2);
    var child: ?c_int = pid;
    var no_out: c_int = -1;
    var no_err: c_int = -1;
    const code = supervise(pid, &child, &signals, &no_out, &no_err) catch {
        if (child) |p| cancelAndReap(p);
        c._exit(125);
    };
    closeFd(&life[1]);
    signals.deinit();
    c._exit(code);
}

fn workload(config: ExecConfig, target: *const Target, life_fd: c_int, startup: c_int) noreturn {
    rlimit.apply(target.rlimits) catch childFail("apply exec rlimits", 125);

    // Fail closed rather than add host privilege to an exec command.
    // Drop all bounding/ambient/permitted/effective capabilities.
    // This is intentionally stricter than normal OCI process capabilities.
    dropBounding() catch childFail("drop exec capability bounding set", 125);
    const id = target.identity;

    if ((!target.groups_locked and c.setgroups(id.groups.len, id.groups.ptr) != 0) or
        c.setresgid(id.gid, id.gid, id.gid) != 0 or
        c.setresuid(id.uid, id.uid, id.uid) != 0)
        childFail("set exec credentials", 125);
    clearCapabilities() catch childFail("clear exec capabilities", 125);
    prctl(c.PR_SET_NO_NEW_PRIVS, 1) catch childFail("exec no_new_privs", 125);

    // set*id can clear PR_SET_PDEATHSIG; set it after credential changes.
    // A parent outside this PID namespace appears as PPID 0, so use a
    // lifeline pipe to detect death between fork and this prctl call.
    prctl(c.PR_SET_PDEATHSIG, c.SIGKILL) catch childFail("exec parent death signal", 125);
    var pfd: c.struct_pollfd = .{ .fd = life_fd, .events = c.POLLIN, .revents = 0 };

    if (c.poll(&pfd, 1, 0) != 0) c._exit(125);
    _ = c.close(life_fd);

    const proc = process.ProcessConfig{
        .path = config.argv[0].?,
        .argv = config.argv,
        .envp = target.envp,
        .cwd = config.cwd,
    };
    process.prepare(proc) catch |e| {
        std.log.err("exec process preparation: {s}", .{@errorName(e)});
        c._exit(125);
    };
    std.c.environ = proc.envp;
    // Set a conservative terminal type only if PID1 did not specify one.
    if (config.tty and c.setenv("TERM", "xterm", 0) != 0)
        childFail("setenv(TERM)", 125);

    if (config.detach) {
        // Keep host stderr for setup diagnostics only. stdin is already /dev/null.
        if (c.dup2(0, 1) < 0 or c.dup2(0, 2) < 0) childFail("detach stdio", 125);
        sendStatus(startup, 0);
    }
    _ = libc.execvp(proc.path, proc.argv);
    const e = std.c._errno().*;

    if (config.detach) sendStatus(startup, if (e == c.ENOENT) 127 else 126);
    std.log.err("execvp({s}): errno={d}", .{ proc.path, e });
    c._exit(if (e == c.ENOENT) 127 else 126);
}

fn sendStatus(fd: c_int, code: u8) void {
    while (c.write(fd, &code, 1) != 1) {
        if (std.c._errno().* != c.EINTR) c._exit(125);
    }
}

// EOF before the ready byte means setup failed. After that byte, execvp
// closes the writer on success or sends the failure status on return.
fn detachedStatus(fd: c_int) !u8 {
    var ready = false;

    while (true) {
        var code: u8 = undefined;
        const n = c.read(fd, &code, 1);

        if (n < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            return error.ReadExecStatusFailed;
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
    const uid = try effectiveId(c.uid_t, try field(status, "Uid:"));
    const gid = try effectiveId(c.gid_t, try field(status, "Gid:"));
    var groups: std.ArrayList(c.gid_t) = .empty;
    var tokens = std.mem.tokenizeAny(u8, try field(status, "Groups:"), " \t");

    while (tokens.next()) |value| {
        const g = try std.fmt.parseInt(c.gid_t, value, 10);

        if (g == std.math.maxInt(c.gid_t)) return error.InvalidProcIdentity;
        try groups.append(a, g);
    }
    return .{ .uid = uid, .gid = gid, .groups = try groups.toOwnedSlice(a) };
}

fn effectiveId(comptime T: type, bytes: []const u8) !T {
    var tokens = std.mem.tokenizeAny(u8, bytes, " \t");
    _ = tokens.next() orelse return error.InvalidProcIdentity;
    const effective = try std.fmt.parseInt(T, tokens.next() orelse return error.InvalidProcIdentity, 10);

    if (effective == std.math.maxInt(T)) return error.InvalidProcIdentity;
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

        if (sep == 0 or std.mem.indexOfScalar(u8, entry, 0) != null) return error.InvalidEnvironment;
        try result.put(a, entry[0..sep], entry);
    }
    return result;
}

fn parseEnvironment(a: std.mem.Allocator, bytes: []const u8, overrides: *const Environment) ![*:null]?[*:0]u8 {
    var items: std.ArrayList(?[*:0]u8) = .empty;
    var it = std.mem.splitScalar(u8, bytes, 0);

    while (it.next()) |entry| {
        if (entry.len == 0) continue;
        const sep = std.mem.indexOfScalar(u8, entry, '=') orelse return error.InvalidEnvironment;
        // Remove every inherited copy so getenv and execvp see the override.
        if (overrides.contains(entry[0..sep])) continue;
        try items.append(a, (try a.dupeZ(u8, entry)).ptr);
    }

    for (overrides.values()) |entry| {
        try items.append(a, (try a.dupeZ(u8, entry)).ptr);
    }
    const result = try a.allocSentinel(?[*:0]u8, items.items.len, null);
    @memcpy(result, items.items);
    return result.ptr;
}

fn readProc(a: std.mem.Allocator, dir: c_int, name: [*:0]const u8) ![]u8 {
    const fd = c.openat(dir, name, c.O_RDONLY | c.O_CLOEXEC | c.O_NOFOLLOW);

    if (fd < 0) return failed("open proc/cgroup file", error.ReadTargetFailed);
    defer _ = c.close(fd);
    var data: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;

    while (true) {
        const n = c.read(fd, &buf, buf.len);

        if (n == 0) break;
        if (n < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            return failed("read proc/cgroup file", error.ReadTargetFailed);
        }
        const len: usize = @intCast(n);

        if (data.items.len + len > 1024 * 1024) return error.TargetDataTooLarge;
        try data.appendSlice(a, buf[0..len]);
    }
    return data.toOwnedSlice(a);
}

fn readLabel(a: std.mem.Allocator, dir: c_int) !?[]const u8 {
    const fd = c.openat(dir, "attr/current", c.O_RDONLY | c.O_CLOEXEC | c.O_NOFOLLOW);

    if (fd < 0) {
        const e = std.c._errno().*;

        if (e == c.ENOENT or e == c.EINVAL or e == c.EOPNOTSUPP) return null;
        return error.ReadTargetFailed;
    }
    defer _ = c.close(fd);
    var buf: [8192]u8 = undefined;

    while (true) {
        const n = c.read(fd, &buf, buf.len);

        if (n < 0) {
            const e = std.c._errno().*;

            if (e == c.EINTR) continue;
            if (e == c.EINVAL or e == c.EOPNOTSUPP) return null;
            return error.ReadTargetFailed;
        }

        if (n == @as(isize, buf.len)) return error.TargetDataTooLarge;
        return try a.dupe(u8, buf[0..@intCast(n)]);
    }
}

fn checkFs(fd: c_int, magic: c_long) !void {
    var fs: c.struct_statfs = undefined;

    if (c.fstatfs(fd, &fs) != 0 or fs.f_type != magic) return error.InvalidFilesystem;
}

fn sameNamespace(dir: c_int, name: [*:0]const u8, self: [*:0]const u8) !bool {
    var lhs: c.struct_stat = undefined;
    var rhs: c.struct_stat = undefined;

    if (c.fstatat(dir, name, &lhs, 0) != 0 or c.stat(self, &rhs) != 0)
        return failed("stat namespace", error.ReadTargetFailed);
    return lhs.st_dev == rhs.st_dev and lhs.st_ino == rhs.st_ino;
}

fn ensureAlive(fd: c_int) !void {
    var p: c.struct_pollfd = .{ .fd = fd, .events = c.POLLIN, .revents = 0 };

    while (true) {
        const n = c.poll(&p, 1, 0);

        if (n == 0) return;
        if (n < 0 and std.c._errno().* == c.EINTR) continue;
        if (n < 0) return failed("poll pidfd", error.ReadTargetFailed);
        return error.ProcessNotFound;
    }
}

fn attach(fd: c_int, pid: c_int) !void {
    const procs = c.openat(fd, "cgroup.procs", c.O_WRONLY | c.O_CLOEXEC | c.O_NOFOLLOW);

    if (procs < 0) return failed("open cgroup.procs", error.CgroupAttachFailed);
    defer _ = c.close(procs);
    var buf: [32]u8 = undefined;
    const value = try std.fmt.bufPrint(&buf, "{d}\n", .{pid});

    while (true) {
        const n = c.write(procs, value.ptr, value.len);

        if (n == @as(isize, @intCast(value.len))) return;
        if (n < 0 and std.c._errno().* == c.EINTR) continue;
        return failed("write cgroup.procs", error.CgroupAttachFailed);
    }
}

fn release(fd: c_int) !void {
    const token: u8 = 1;

    while (true) {
        const n = c.send(fd, &token, 1, c.MSG_NOSIGNAL);

        if (n == 1) return;
        if (n < 0 and std.c._errno().* == c.EINTR) continue;
        return error.ChildReleaseFailed;
    }
}

fn receiveRelease(fd: c_int) !void {
    var token: u8 = 0;

    while (true) {
        const n = c.read(fd, &token, 1);

        if (n == 1 and token == 1) return;
        if (n < 0 and std.c._errno().* == c.EINTR) continue;
        return error.ChildReleaseFailed;
    }
}

fn makePipe() ![2]c_int {
    var fds: [2]c_int = undefined;

    if (c.pipe2(&fds, c.O_CLOEXEC) != 0) return failed("pipe2", error.PipeFailed);
    return fds;
}

fn nonblocking(fd: c_int) !void {
    const flags = c.fcntl(fd, c.F_GETFL);

    if (flags < 0 or c.fcntl(fd, c.F_SETFL, flags | c.O_NONBLOCK) < 0)
        return failed("fcntl O_NONBLOCK", error.PipeFailed);
}

const Signals = struct {
    fd: c_int,
    old: c.sigset_t,

    fn init() !Signals {
        var set: c.sigset_t = undefined;
        var old: c.sigset_t = undefined;

        if (c.sigemptyset(&set) != 0) return error.SignalSetupFailed;

        for ([_]c_int{ c.SIGCHLD, c.SIGINT, c.SIGTERM, c.SIGHUP, c.SIGQUIT, c.SIGUSR1, c.SIGUSR2, c.SIGPIPE, c.SIGWINCH }) |sig| {
            if (c.sigaddset(&set, sig) != 0) return error.SignalSetupFailed;
        }

        if (c.sigprocmask(c.SIG_BLOCK, &set, &old) != 0) return error.SignalSetupFailed;
        errdefer _ = c.sigprocmask(c.SIG_SETMASK, &old, null);
        const fd = c.signalfd(-1, &set, c.SFD_CLOEXEC | c.SFD_NONBLOCK);

        if (fd < 0) return failed("signalfd", error.SignalSetupFailed);
        return .{ .fd = fd, .old = old };
    }

    fn deinit(self: *Signals) void {
        closeFd(&self.fd);
        _ = c.sigprocmask(c.SIG_SETMASK, &self.old, null);
    }

    fn closeInChild(self: *Signals) void {
        closeFd(&self.fd);
        // Keep signals blocked until the next monitor or process.prepare.
    }

    fn forward(self: *Signals, pid: c_int, master: c_int) !void {
        while (true) {
            var info: c.struct_signalfd_siginfo = undefined;
            const n = c.read(self.fd, &info, @sizeOf(c.struct_signalfd_siginfo));

            if (n < 0) {
                if (std.c._errno().* == c.EINTR) continue;
                if (std.c._errno().* == c.EAGAIN) return;
                return error.SignalReadFailed;
            }

            if (n != @sizeOf(c.struct_signalfd_siginfo)) return error.SignalReadFailed;
            const sig: c_int = @intCast(info.ssi_signo);

            if (sig == c.SIGCHLD or sig == c.SIGPIPE) continue;
            if (sig == c.SIGWINCH) {
                // TIOCSWINSZ generates SIGWINCH for the actual foreground
                // process group of the slave. Do not signal the stage.
                if (master >= 0)
                    terminal.resizeMaster(master, terminal.hostWindowSize()) catch {};
                continue;
            }
            // pid is our unreaped direct child; it cannot be recycled.
            if (c.kill(pid, sig) != 0 and std.c._errno().* != c.ESRCH)
                return failed("forward exec signal", error.SignalForwardFailed);
        }
    }
};

fn supervise(pid: c_int, owned: *?c_int, signals: *Signals, out: *c_int, errout: *c_int) !u8 {
    while (true) {
        var status: c_int = 0;
        const n = c.waitpid(pid, &status, c.WNOHANG);

        if (n == pid) {
            owned.* = null;
            // Do not wait indefinitely for descendants that inherited
            // the output pipe. Drain only data already available.
            try drain(out, 1, 64);
            try drain(errout, 2, 64);
            return decodeStatus(status);
        }

        if (n < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            if (std.c._errno().* == c.ECHILD) owned.* = null;
            return failed("waitpid exec", error.WaitFailed);
        }
        var fds = [_]c.struct_pollfd{
            .{ .fd = signals.fd, .events = c.POLLIN, .revents = 0 },
            .{ .fd = out.*, .events = c.POLLIN, .revents = 0 },
            .{ .fd = errout.*, .events = c.POLLIN, .revents = 0 },
        };
        const ready = c.poll(&fds, fds.len, 100);

        if (ready < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            return failed("poll exec", error.WaitFailed);
        }

        if (fds[0].revents != 0) try signals.forward(pid, -1);
        if (fds[1].revents != 0) try drain(out, 1, 16);
        if (fds[2].revents != 0) try drain(errout, 2, 16);
    }
}

/// Host-side interactive relay. Only the master is visible here; host
/// terminal descriptors are never inherited by the workload. The setup
/// pipes remain separate until the child redirects into the new slave.
fn superviseTty(
    pid: c_int,
    owned: *?c_int,
    signals: *Signals,
    out: *c_int,
    errout: *c_int,
    handoff: *c_int,
    interactive: bool,
) !u8 {
    var master: c_int = -1;
    defer closeFd(&master);
    var raw: terminal.RawTerminal = .{};
    defer raw.deinit();

    // One bounded input buffer. The PTY is nonblocking; partial writes
    // are retried when POLLOUT fires instead of dropping keypresses.
    var input: [4096]u8 = undefined;
    var first: usize = 0;
    var end: usize = 0;

    while (true) {
        var status: c_int = 0;
        const n = c.waitpid(pid, &status, c.WNOHANG);

        if (n == pid) {
            owned.* = null;
            // Fast commands may exit before the host reads SCM_RIGHTS.
            // Collect a queued master and drain buffered final output.
            try acceptPty(handoff, &master);
            try drain(out, 1, 64);
            try drain(errout, 2, 64);
            try drainPty(&master, 64);
            return decodeStatus(status);
        }

        if (n < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            if (std.c._errno().* == c.ECHILD) owned.* = null;
            return failed("waitpid interactive exec", error.WaitFailed);
        }

        const can_read = interactive and master >= 0 and first == end;
        const master_events: c_short = @as(c_short, c.POLLIN) |
            (if (first < end) @as(c_short, c.POLLOUT) else 0);
        var fds = [_]c.struct_pollfd{
            .{ .fd = signals.fd, .events = c.POLLIN, .revents = 0 },
            .{ .fd = out.*, .events = c.POLLIN, .revents = 0 },
            .{ .fd = errout.*, .events = c.POLLIN, .revents = 0 },
            .{ .fd = handoff.*, .events = c.POLLIN, .revents = 0 },
            .{ .fd = master, .events = master_events, .revents = 0 },
            .{ .fd = if (can_read) 0 else -1, .events = c.POLLIN, .revents = 0 },
        };

        if (c.poll(&fds, fds.len, 100) < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            return failed("poll interactive exec", error.WaitFailed);
        }

        if (fds[0].revents != 0) try signals.forward(pid, master);
        if (fds[1].revents != 0) try drain(out, 1, 16);
        if (fds[2].revents != 0) try drain(errout, 2, 16);

        if (fds[3].revents != 0) {
            try acceptPty(handoff, &master);

            if (master >= 0) {
                if (interactive) try raw.activate();
                // The host may have resized between fork and handoff.
                terminal.resizeMaster(master, terminal.hostWindowSize()) catch {};
            }
        }

        if (master >= 0 and (fds[4].revents & (c.POLLIN | c.POLLHUP | c.POLLERR)) != 0)
            try drainPty(&master, 16);

        if (master >= 0 and (fds[4].revents & c.POLLNVAL) != 0)
            return error.InvalidPtyDescriptor;

        if (master >= 0 and can_read and fds[5].revents != 0) {
            if ((fds[5].revents & (c.POLLHUP | c.POLLERR | c.POLLNVAL)) != 0 and
                (fds[5].revents & c.POLLIN) == 0)
                return error.HostTerminalClosed;
            const count = c.read(0, &input, input.len);

            if (count == 0) return error.HostTerminalClosed;
            if (count < 0) {
                const e = std.c._errno().*;

                if (e != c.EINTR and e != c.EAGAIN) return error.ReadInputFailed;
            } else {
                first = 0;
                end = @intCast(count);
            }
        }

        if (master >= 0 and first < end) {
            const count = c.write(master, input[first..end].ptr, end - first);

            if (count > 0) {
                first += @intCast(count);
            } else if (count < 0) {
                const e = std.c._errno().*;

                if (e == c.EIO) {
                    closeFd(&master);
                    first = end;
                } else if (e != c.EINTR and e != c.EAGAIN) {
                    return error.WriteInputFailed;
                }
            }
        }
        // The workload may explicitly close all slave descriptors before
        // exiting. Restore the user's terminal as soon as the master ends.
        if (master < 0) raw.deinit();
    }
}

fn acceptPty(handoff: *c_int, master: *c_int) !void {
    if (handoff.* < 0) return;
    const received = terminal.receivePtyMaster(handoff.*) catch |err| switch (err) {
        error.WouldBlock => return,
        else => return err,
    };
    closeFd(handoff);

    if (received) |fd| {
        if (master.* >= 0) {
            _ = c.close(fd);
            return error.InvalidPtyDescriptor;
        }
        master.* = fd;
        try nonblocking(master.*);
    }
}

/// Linux PTY masters report EIO (rather than zero) after the last slave
/// closes. Both are normal end-of-stream, not container execution errors.
fn drainPty(master: *c_int, iterations: usize) !void {
    if (master.* < 0) return;
    var buf: [8192]u8 = undefined;

    for (0..iterations) |_| {
        const n = c.read(master.*, &buf, buf.len);

        if (n == 0) {
            closeFd(master);
            return;
        }

        if (n < 0) {
            const e = std.c._errno().*;

            if (e == c.EINTR) continue;
            if (e == c.EAGAIN) return;
            if (e == c.EIO) {
                closeFd(master);
                return;
            }
            return error.ReadOutputFailed;
        }
        const count: usize = @intCast(n);
        var offset: usize = 0;

        while (offset < count) {
            const written = c.write(1, buf[offset..count].ptr, count - offset);

            if (written < 0 and std.c._errno().* == c.EINTR) continue;
            if (written <= 0) return error.WriteOutputFailed;
            offset += @intCast(written);
        }
    }
}

fn drain(fd: *c_int, destination: c_int, iterations: usize) !void {
    if (fd.* < 0) return;
    var buf: [8192]u8 = undefined;

    for (0..iterations) |_| {
        const n = c.read(fd.*, &buf, buf.len);

        if (n == 0) {
            closeFd(fd);
            return;
        }

        if (n < 0) {
            if (std.c._errno().* == c.EINTR) continue;
            if (std.c._errno().* == c.EAGAIN) return;
            return error.ReadOutputFailed;
        }
        const size: usize = @intCast(n);
        var offset: usize = 0;

        while (offset < size) {
            const written = c.write(destination, buf[offset..size].ptr, size - offset);

            if (written < 0 and std.c._errno().* == c.EINTR) continue;
            if (written <= 0) return error.WriteOutputFailed;
            offset += @intCast(written);
        }
    }
}

fn decodeStatus(status: c_int) u8 {
    const sig = status & 0x7f;

    if (sig == 0) return @intCast((status >> 8) & 0xff);
    return @intCast(128 + sig);
}

fn prctl(option: usize, arg: usize) !void {
    const raw = linux.syscall5(.prctl, option, arg, 0, 0, 0);

    if (sysErrno(raw) != 0) return rawFailed("prctl", raw, error.CapabilityFailed);
}

fn dropBounding() !void {
    var cap: usize = 0;

    while (cap < 64) : (cap += 1) {
        const raw = linux.syscall5(.prctl, c.PR_CAPBSET_READ, cap, 0, 0, 0);
        const e = sysErrno(raw);

        if (e == c.EINVAL) break;
        if (e != 0) return rawFailed("PR_CAPBSET_READ", raw, error.CapabilityFailed);
        if (raw != 0) try prctl(c.PR_CAPBSET_DROP, cap);
    }
}

fn clearCapabilities() !void {
    const Header = extern struct { version: u32, pid: c_int };
    const Data = extern struct { effective: u32, permitted: u32, inheritable: u32 };
    var header: Header = .{ .version = 0x20080522, .pid = 0 };
    var data: [2]Data = @splat(.{ .effective = 0, .permitted = 0, .inheritable = 0 });
    const raw = linux.syscall2(.capset, @intFromPtr(&header), @intFromPtr(&data));

    if (sysErrno(raw) != 0) return rawFailed("capset", raw, error.CapabilityFailed);
}

fn cancelAndReap(pid: c_int) void {
    // Only call for a child whose wait status has not been consumed.
    while (true) {
        const n = c.waitpid(pid, null, c.WNOHANG);

        if (n == pid) return;
        if (n == 0) break;
        if (std.c._errno().* != c.EINTR) return;
    }
    _ = c.kill(pid, c.SIGKILL);

    while (c.waitpid(pid, null, 0) < 0) {
        if (std.c._errno().* != c.EINTR) break;
    }
}

fn closeFd(fd: *c_int) void {
    if (fd.* >= 0) _ = c.close(fd.*);
    fd.* = -1;
}

fn closePair(fds: *[2]c_int) void {
    closeFd(&fds[0]);
    closeFd(&fds[1]);
}

fn sysErrno(raw: usize) c_int {
    const signed: isize = @bitCast(raw);

    if (signed < 0 and signed >= -4095) return @intCast(-signed);
    return 0;
}

fn rawFailed(op: []const u8, raw: usize, e: anyerror) anyerror {
    std.log.err("{s}: errno={d}", .{ op, sysErrno(raw) });
    return e;
}

fn failed(op: []const u8, e: anyerror) anyerror {
    const eno = std.c._errno().*;
    std.log.err("{s}: errno={d}", .{ op, eno });
    return e;
}

fn childFail(op: []const u8, code: c_int) noreturn {
    const eno = std.c._errno().*;
    std.log.err("{s} failed (errno={d})", .{ op, eno });
    c._exit(code);
}

test "effective credentials and status parsing" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const id = try parseIdentity(arena.allocator(), "Uid:\t0\t1000\t0\t1000\nGid:\t0\t1001\t0\t1001\nGroups:\t10 20\n");
    try std.testing.expectEqual(@as(c.uid_t, 1000), id.uid);
    try std.testing.expectEqual(@as(c.gid_t, 1001), id.gid);
    try std.testing.expectEqualSlices(c.gid_t, &.{ 10, 20 }, id.groups);
    try std.testing.expectEqual(@as(u8, 143), decodeStatus(15));
    try std.testing.expectEqual(@as(u8, 42), decodeStatus(42 << 8));
}

test "exec environment replaces duplicates and preserves empty values and equals signs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const overrides = try environmentOverrides(a, &.{ "PATH=/first", "EMPTY=", "PATH=/last", "TOKEN=a=b" });
    const env = try parseEnvironment(a, "PATH=/bin\x00PATH_EXT=keep\x00PATH=/other\x00", &overrides);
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
