// Thorcon container process lifecycle (Linux / Zig 0.16.x, link libc).
//
// prepare(): called during OCI create, inside the container child, after
// rootfs preparation and credential changes.
// execAfterStart(): called only after the start gate accepts a request.
// Both functions must run in the isolated, single-threaded child.
const std = @import("std");
const sync = @import("sync.zig");
const linux = std.os.linux;

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("signal.h");
    @cInclude("errno.h");
});

// ABI-equivalent declaration. Keep Zig's sentinel pointer types rather
// than casting away const or relying on translated char ** types.
const libc = struct {
    extern "c" fn execvp(
        file: [*:0]const u8,
        argv: [*:null]?[*:0]u8,
    ) c_int;
};

pub const ProcessConfig = struct {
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

const close_range_cloexec: usize = 1 << 2;
const exit_not_executable: c_int = 126;
const exit_not_found: c_int = 127;

/// Prepare the process without running its application.
/// Return failures to init.prepare()/runtime rather than calling _exit()
/// so the create readiness protocol can report initialization errors.
pub fn prepare(config: ProcessConfig) ProcessError!void {
    try validate(config);
    try prepareContext(config.cwd);
}

pub fn prepareContext(cwd: [*:0]const u8) ProcessError!void {
    // Run this after pivot_root and dropping to the requested UID/GID
    // so relative paths and directory permissions are container-local.
    if (c.chdir(cwd) != 0) {
        const err = std.c._errno().*;
        std.log.err("chdir({s}) failed: errno={d}", .{ cwd, err });
        return error.ChangeDirectoryFailed;
    }

    // The runtime supports descriptors 0, 1 and 2 only for the payload.
    // Mark all other inherited descriptors CLOEXEC, without closing the
    // create readiness socket or the start-gate listener prematurely.
    const fd_errno = protectDescriptors();

    if (fd_errno != 0) {
        std.log.err("close_range(CLOEXEC) failed: errno={d}", .{fd_errno});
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
    // Reapply CLOEXEC in case any new descriptors were opened during setup.
    const fd_errno = protectDescriptors();

    if (fd_errno != 0) {
        failStart(config, ticket, "close_range(CLOEXEC)", fd_errno, exit_not_executable);
    }

    // execvp searches PATH using the caller's environ. Install exactly
    // the OCI envp, NOT the host runtime's environment. This changes
    // only the private address space of the container child.
    //
    // Do not use execvpe here: glibc execvpe searches the *caller's*
    // PATH instead of the PATH in its explicit envp argument.
    std.c.environ = config.envp;

    std.log.debug(
        "Executing container process: {s}, pid={d}",
        .{ config.path, c.getpid() },
    );

    // execvp ultimately uses execve, preserving this PID. It also gives
    // OCI args[0] execvp-compatible search semantics, including normal
    // libc handling of ENOEXEC scripts.
    _ = libc.execvp(config.path, config.argv);

    // A successful exec never returns. Capture errno before logging,
    // sending packets, or performing any other libc operation.
    const err = std.c._errno().*;
    failStart(config, ticket, "execvp", err, execExitCode(err));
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

/// Set FD_CLOEXEC on every descriptor >= 3, preserving stdin/out/err.
/// Linux 5.11+ supports CLOSE_RANGE_CLOEXEC. Fail closed if unavailable
/// rather than accidentally passing a host directory or socket to the
/// container payload. The current runtime has no --preserve-fds feature.
///
/// Returns 0 on success, otherwise the positive Linux errno.
fn protectDescriptors() c_int {
    const result = linux.syscall3(
        .close_range,
        3,
        @as(usize, std.math.maxInt(c_uint)),
        close_range_cloexec,
    );
    const signed: isize = @bitCast(result);

    if (signed < 0 and signed >= -4095)
        return @intCast(-signed);
    return 0;
}

fn resetSignalDispositions() ProcessError!void {
    // exec resets caught handlers but *preserves* ignored dispositions.
    // Reset both categories, including inherited SIGPIPE/SIGCHLD ignores.
    var sig: c_int = 1;

    while (sig < c.NSIG) : (sig += 1) {
        if (sig == c.SIGKILL or sig == c.SIGSTOP)
            continue;

        if (c.signal(sig, c.SIG_DFL) == c.SIG_ERR) {
            const err = std.c._errno().*;
            // Reserved glibc thread signals can return EINVAL.
            if (err == c.EINVAL)
                continue;

            std.log.err("signal({d}, SIG_DFL) failed: errno={d}", .{ sig, err });
            return error.SignalDispositionFailed;
        }
    }
}

fn resetSignalMask() ProcessError!void {
    var mask: c.sigset_t = undefined;

    if (c.sigemptyset(&mask) != 0) {
        const err = std.c._errno().*;
        std.log.err("sigemptyset failed: errno={d}", .{err});
        return error.SignalMaskFailed;
    }

    // exec preserves the signal mask; clear the host monitor's inherited
    // signalfd-related blocks before the container application starts.
    if (c.sigprocmask(c.SIG_SETMASK, &mask, null) != 0) {
        const err = std.c._errno().*;
        std.log.err("sigprocmask failed: errno={d}", .{err});
        return error.SignalMaskFailed;
    }
}

fn execExitCode(err: c_int) c_int {
    return if (err == c.ENOENT) exit_not_found else exit_not_executable;
}

fn failStart(
    config: ProcessConfig,
    ticket: *sync.ExecTicket,
    operation: []const u8,
    err: c_int,
    code: c_int,
) noreturn {
    // The sync protocol uses its exec_failed message for a failure after
    // the start acknowledgement, including descriptor preparation.
    // reportExecFailure closes the ticket even if sending fails.
    ticket.reportExecFailure(err) catch |report_err| {
        std.log.warn("could not notify start client: {s}", .{@errorName(report_err)});
    };

    std.log.err(
        "{s}({s}) failed: errno={d}",
        .{ operation, config.path, err },
    );

    // Do not return into the host runtime cleanup path.
    c._exit(code);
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
    try std.testing.expectEqual(@as(c_int, 127), execExitCode(c.ENOENT));
    try std.testing.expectEqual(@as(c_int, 126), execExitCode(c.EACCES));
    try std.testing.expectEqual(@as(c_int, 126), execExitCode(c.ENOEXEC));
}
