// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Thorcon container process lifecycle (Linux / Zig 0.17.1).
//
// prepare(): called during OCI create, inside the container child, after
// rootfs preparation and credential changes.
// execAfterStart(): called only after the start gate accepts a request.
// Both functions must run in the isolated, single-threaded child.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const sync = @import("sync.zig");
const linux = std.os.linux;

pub const ProcessConfig = struct {
    descriptors_protected: bool = false,
    late_seccomp: ?@import("seccomp.zig").Program = null,
    preserve_fds: u32 = 0,
    // Usually OCI process.args[0]. May be absolute, relative, or a name
    // to resolve through the OCI process.env PATH.
    path: [*:0]const u8,
    argv: [*:null]?[*:0]u8,
    envp: [*:null]?[*:0]u8,
    cwd: [*:0]const u8 = "/",
};

pub const ProcessError = error{
    InvalidExecutable,
    InvalidArguments,
    InvalidWorkingDirectory,
    ChangeDirectoryFailed,
    SignalDispositionFailed,
    SignalMaskFailed,
    FileDescriptorSetupFailed,
};

const exit_not_executable: c_int = 126;
const exit_not_found: c_int = 127;

/// Prepare the process without running its application.
/// Return failures to init.prepare()/runtime rather than calling _exit()
/// so the create readiness protocol can report initialization errors.
pub fn prepare(config: ProcessConfig) ProcessError!void {
    try validate(config);
    try prepareContext(config.cwd, if (config.descriptors_protected) null else config.preserve_fds);
}

pub fn prepareContext(cwd: [*:0]const u8, preserve_fds: ?u32) ProcessError!void {
    // Run this after pivot_root and dropping to the requested UID/GID
    // so relative paths and directory permissions are container-local.
    const err = linux.errno(linux.chdir(cwd));
    if (err != .SUCCESS) {
        std.log.err("chdir({s}) failed: errno={t}", .{ cwd, err });

        return error.ChangeDirectoryFailed;
    }

    // Mark all other inherited descriptors CLOEXEC, without closing the
    // create readiness socket or the start-gate listener prematurely.
    const fd_errno = if (preserve_fds) |count|
        protectDescriptors(count)
    else
        linux.E.SUCCESS;

    if (fd_errno != .SUCCESS) {
        std.log.err("close_range(CLOEXEC) failed: errno={t}", .{fd_errno});

        return error.FileDescriptorSetupFailed;
    }

    try resetSignalDispositions();
    try resetSignalMask();
}

/// Called after sync.StartGate.waitForStart() returns a ticket.
/// Never fork: successful exec replaces this process, including PID 1
/// when the container uses a new PID namespace.
pub fn execAfterStart(
    config: ProcessConfig,
    ticket: *sync.ExecTicket,
) noreturn {
    // The accepted ticket must remain open until exec or explicit error.
    // An early filter may deny close_range. In that case all internal
    // descriptors were protected before loading it and accept4 uses CLOEXEC.
    const fd_errno = if (config.descriptors_protected)
        linux.E.SUCCESS
    else
        protectDescriptors(config.preserve_fds);

    if (fd_errno != .SUCCESS) {
        failStart(config, ticket, "close_range(CLOEXEC)", fd_errno, exit_not_executable);
    }

    std.log.debug(
        "Executing container process: {s}, pid={d}",
        .{ config.path, linux.getpid() },
    );

    if (config.late_seccomp) |filter| {
        filter.install() catch failStart(config, ticket, "seccomp", .PERM, exit_not_executable);
    }
    const err = execvp(config);
    failStart(config, ticket, "execvp", err, execExitCode(err));
}

const gnu = @import("builtin").target.abi == .gnu;

/// Search only the supplied environment. An empty PATH component means cwd.
pub fn execvp(config: ProcessConfig) linux.E {
    const name = std.mem.span(config.path);

    if (name.len == 0) return .NOENT;
    if (std.mem.indexOfScalar(u8, name, '/') != null) return execute(config, config.path);
    if (name.len > linux.NAME_MAX) return .NAMETOOLONG;

    var path: []const u8 = if (gnu) "/bin:/usr/bin" else "/usr/local/bin:/bin:/usr/bin";
    var i: usize = 0;

    while (config.envp[i]) |entry| : (i += 1) {
        const value = std.mem.span(entry);

        if (std.mem.startsWith(u8, value, "PATH=")) {
            path = value[5..];
            break;
        }
    }

    var buf: [linux.PATH_MAX]u8 = undefined;
    var dirs = std.mem.splitScalar(u8, path, ':');
    var denied = false;

    while (dirs.next()) |dir| {
        var candidate = config.path;

        if (dir.len != 0) {
            const full_path = std.fmt.bufPrintSentinel(&buf, "{s}/{s}", .{ dir, name }, 0) catch continue;
            candidate = full_path.ptr;
        }

        switch (execute(config, candidate)) {
            .ACCES => denied = true,
            .NOENT, .NOTDIR => continue,
            .STALE, .NODEV, .TIMEDOUT => |err| if (!gnu) return err,
            else => |err| return err,
        }
    }

    return if (denied) .ACCES else .NOENT;
}

fn execute(config: ProcessConfig, path: [*:0]const u8) linux.E {
    const err = linux.errno(linux.execve(path, @ptrCast(config.argv), @ptrCast(config.envp)));

    // glibc retries executable text without a shebang through /bin/sh.
    if (!gnu or err != .NOEXEC) return err;

    const args = std.mem.span(config.argv);
    const allocator = std.heap.page_allocator;
    const shell = allocator.allocSentinel(?[*:0]const u8, args.len + 1, null) catch return .NOMEM;
    defer allocator.free(shell);

    shell[0] = "/bin/sh";
    shell[1] = path;

    for (args[1..], 2..) |arg, index|
        shell[index] = arg;

    return linux.errno(linux.execve("/bin/sh", shell.ptr, @ptrCast(config.envp)));
}

fn validate(config: ProcessConfig) ProcessError!void {
    if (config.path[0] == 0)
        return error.InvalidExecutable;

    // OCI requires at least one entry in process.args on Linux.
    if (config.argv[0] == null)
        return error.InvalidArguments;

    // OCI requires an absolute working directory within the container.
    if (config.cwd[0] != '/')
        return error.InvalidWorkingDirectory;
}

/// Validate before opening state directories or internal sockets. A missing
/// inherited FD must never be filled by a runtime descriptor.
pub fn validatePreservedFds(count: u32) !void {
    if (count > std.math.maxInt(linux.fd_t) - 2)
        return error.InvalidPreserveFds;

    for (0..count) |i| {
        const fd: linux.fd_t = @intCast(3 + i);
        const flags = linux.fcntl(fd, linux.F.GETFD, 0);

        if (linux.errno(flags) != .SUCCESS or flags & linux.FD_CLOEXEC != 0)
            return error.InvalidPreserveFds;
    }
}

/// Keep stdio and the requested inherited range. Protect everything above
/// it, including the readiness socket and start ticket, until exec.
pub fn protectDescriptors(count: u32) linux.E {
    if (count > std.math.maxInt(linux.fd_t) - 2) return .INVAL;

    // close_range takes unsigned bounds, including UINT_MAX for the last fd.
    const result = linux.close_range(@bitCast(3 + count), -1, .{
        .UNSHARE = false,
        .CLOEXEC = true,
    });

    return linux.errno(result);
}

fn resetSignalDispositions() ProcessError!void {
    // exec resets caught handlers but *preserves* ignored dispositions.
    // Reset both categories, including inherited SIGPIPE/SIGCHLD ignores.
    var sig: c_int = 1;

    while (sig < linux.NSIG) : (sig += 1) {
        if (sig == @backingInt(linux.SIG.KILL) or sig == @backingInt(linux.SIG.STOP))
            continue;

        const action = linux.Sigaction{
            .handler = .{ .handler = linux.SIG.DFL },
            .mask = linux.sigemptyset(),
            .flags = 0,
        };
        const err = linux.errno(linux.sigaction(@fromBackingInt(@intCast(sig)), &action, null));
        if (err != .SUCCESS) {
            if (err == .INVAL)
                continue;

            std.log.err("signal({d}, SIG_DFL) failed: errno={t}", .{ sig, err });

            return error.SignalDispositionFailed;
        }
    }
}

fn resetSignalMask() ProcessError!void {
    const mask = linux.sigemptyset();

    // exec preserves the signal mask; clear the host monitor's inherited
    // signalfd-related blocks before the container application starts.
    const err = linux.errno(linux.sigprocmask(linux.SIG.SETMASK, &mask, null));
    if (err != .SUCCESS) {
        std.log.err("sigprocmask failed: errno={t}", .{err});

        return error.SignalMaskFailed;
    }
}

fn execExitCode(err: linux.E) c_int {
    return if (err == .NOENT) exit_not_found else exit_not_executable;
}

fn failStart(
    config: ProcessConfig,
    ticket: *sync.ExecTicket,
    operation: []const u8,
    err: linux.E,
    code: c_int,
) noreturn {
    // The sync protocol uses its exec_failed message for a failure after
    // the start acknowledgement, including descriptor preparation.
    // reportExecFailure closes the ticket even if sending fails.
    ticket.reportExecFailure(@backingInt(err)) catch |report_err| {
        std.log.warn("could not notify start client: {s}", .{@errorName(report_err)});
    };

    std.log.err(
        "{s}({s}) failed: errno={t}",
        .{ operation, config.path, err },
    );

    // Do not return into the host runtime cleanup path.
    linux.exit_group(code);
}

test "validate executable, arguments and absolute cwd" {
    var arg0 = "sh".*;
    var argv = [_:null]?[*:0]u8{&arg0};
    var envp = [_:null]?[*:0]u8{};

    var config = ProcessConfig{
        .path = "sh",
        .argv = &argv,
        .envp = &envp,
        .cwd = "/",
    };

    try validate(config);

    config.cwd = "relative";
    try std.testing.expectError(error.InvalidWorkingDirectory, validate(config));
    config.cwd = "/";

    config.path = "";
    try std.testing.expectError(error.InvalidExecutable, validate(config));
    config.path = "sh";

    argv[0] = null;
    try std.testing.expectError(error.InvalidArguments, validate(config));
}

test "standard execution failure exit codes" {
    try std.testing.expectEqual(@as(c_int, 127), execExitCode(.NOENT));
    try std.testing.expectEqual(@as(c_int, 126), execExitCode(.ACCES));
    try std.testing.expectEqual(@as(c_int, 126), execExitCode(.NOEXEC));
}

test "only requested consecutive descriptors survive exec" {
    try std.testing.expectError(error.InvalidPreserveFds, validatePreservedFds(std.math.maxInt(u32)));
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: linux.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        if (linux.errno(linux.dup2(1, 3)) != .SUCCESS or linux.errno(linux.dup2(1, 5)) != .SUCCESS) linux.exit_group(1);
        _ = linux.close(4);

        if (validatePreservedFds(2)) |_| linux.exit_group(2) else |_| {}
        if (linux.errno(linux.dup2(1, 4)) != .SUCCESS) linux.exit_group(3);
        validatePreservedFds(2) catch linux.exit_group(4);

        if (protectDescriptors(2) != .SUCCESS) linux.exit_group(5);
        var name = "sh".*;
        var flag = "-c".*;
        var script = "test \"$PROBE\" = passed && test -e /proc/self/fd/3 && test -e /proc/self/fd/4 && test ! -e /proc/self/fd/5".*;
        var argv = [_:null]?[*:0]u8{ &name, &flag, &script };
        var path = "PATH=/dev/null:/bin".*;
        var probe = "PROBE=passed".*;
        var envp = [_:null]?[*:0]u8{ &path, &probe };
        _ = execvp(.{ .path = &name, .argv = &argv, .envp = &envp });
        linux.exit_group(6);
    }

    try expectChildSuccess(pid);
}

fn expectChildSuccess(pid: linux.pid_t) !void {
    var status: c_int = undefined;

    while (true) switch (linux.errno(sys.waitpid(pid, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.WaitFailed,
    };

    try std.testing.expectEqual(0, status);
}

test "descriptor protection rejects overflowing ranges before close_range" {
    try std.testing.expectEqual(linux.E.INVAL, protectDescriptors(std.math.maxInt(u32)));
}

test "execvp uses only the supplied PATH and remembers access failures" {
    const pid = linux.fork();
    if (linux.errno(pid) != .SUCCESS) return error.ForkFailed;
    if (pid != 0) return expectChildSuccess(@intCast(pid));

    var name = "sh".*;
    var flag = "-c".*;
    var script = "exit 10".*;
    var argv = [_:null]?[*:0]u8{ &name, &flag, &script };
    var path = "PATH=/dev/null".*;
    var envp = [_:null]?[*:0]u8{&path};
    var cfg = ProcessConfig{ .path = &name, .argv = &argv, .envp = &envp };
    if (execvp(cfg) != .NOENT) linux.exit_group(1);
    var denied = "PATH=/dev:/dev/null".*;
    envp[0] = &denied;
    cfg.path = "null";
    if (execvp(cfg) != .ACCES) linux.exit_group(2);
    cfg.path = "/dev/null/sh";
    if (execvp(cfg) != .NOTDIR) linux.exit_group(3);
    linux.exit_group(0);
}
