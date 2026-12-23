const std = @import("std");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("signal.h");
    @cInclude("errno.h");
});

pub const ProcessConfig = struct {
    path: [*:0]const u8,
    argv: [*:null]?[*:0]u8,
    envp: [*:null]?[*:0]u8,
    cwd: [*:0]const u8 = "/",
};

pub fn run(config: ProcessConfig) noreturn {
    if (c.chdir(config.cwd) != 0) {
        logErrno("chdir");
        c._exit(126);
    }

    resetSignalDispositions();
    resetSignalMask();

    std.log.debug(
        "execve: path={s}, pid={d}",
        .{ config.path, c.getpid() },
    );

    _ = c.execve(
        config.path,
        config.argv,
        config.envp,
    );

    const err = std.c._errno().*;

    std.log.err(
        "execve({s}) failed: errno={d}",
        .{ config.path, err },
    );

    c._exit(if (err == c.ENOENT) 127 else 126);
}

fn resetSignalDispositions() void {
    var sig: c_int = 1;

    while (sig < c.NSIG) : (sig += 1) {
        if (sig == c.SIGKILL or sig == c.SIGSTOP)
            continue;

        if (c.signal(sig, c.SIG_DFL) == c.SIG_ERR) {
            if (std.c._errno().* == c.EINVAL)
                continue;

            logErrno("signal");
            c._exit(126);
        }
    }
}

fn resetSignalMask() void {
    var mask: c.sigset_t = undefined;

    _ = c.sigemptyset(&mask);

    if (c.sigprocmask(
        c.SIG_SETMASK,
        &mask,
        null,
    ) != 0) {
        logErrno("sigprocmask");
        c._exit(126);
    }
}

fn logErrno(operation: []const u8) void {
    std.log.err(
        "{s} failed: errno={d}",
        .{ operation, std.c._errno().* },
    );
}
