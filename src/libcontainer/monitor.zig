const std = @import("std");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("signal.h");
    @cInclude("sys/signalfd.h");
    @cInclude("sys/wait.h");
    @cInclude("errno.h");
});

pub const MonitorError = error{
    SignalMaskFailed,
    SignalFdFailed,
    SignalReadFailed,
    WaitFailed,
    InvalidPid,
};

pub const Monitor = struct {
    signal_fd: c_int,
    original_mask: c.sigset_t,

    const Self = @This();

    pub fn init() MonitorError!Self {
        var mask: c.sigset_t = undefined;
        var original_mask: c.sigset_t = undefined;

        _ = c.sigemptyset(&mask);

        const signals = [_]c_int{
            c.SIGCHLD,
            c.SIGTERM,
            c.SIGINT,
            c.SIGQUIT,
            c.SIGHUP,
            c.SIGUSR1,
            c.SIGUSR2,
        };

        for (signals) |sig| {
            _ = c.sigaddset(&mask, sig);
        }

        if (c.sigprocmask(
            c.SIG_BLOCK,
            &mask,
            &original_mask,
        ) != 0) {
            logErrno("sigprocmask");
            return error.SignalMaskFailed;
        }

        errdefer {
            _ = c.sigprocmask(
                c.SIG_SETMASK,
                &original_mask,
                null,
            );
        }

        const fd = c.signalfd(
            -1,
            &mask,
            c.SFD_CLOEXEC,
        );

        if (fd < 0) {
            logErrno("signalfd");
            return error.SignalFdFailed;
        }

        return .{
            .signal_fd = fd,
            .original_mask = original_mask,
        };
    }

    pub fn deinit(self: *Self) void {
        _ = c.close(self.signal_fd);

        _ = c.sigprocmask(
            c.SIG_SETMASK,
            &self.original_mask,
            null,
        );

        self.* = undefined;
    }

    // Called only by the container child.
    //
    // The host monitor's signal descriptor must
    // not remain open inside the container.
    pub fn closeInChild(self: *const Self) void {
        _ = c.close(self.signal_fd);
    }

    pub fn wait(
        self: *Self,
        pid: c.pid_t,
    ) MonitorError!u8 {
        if (pid <= 0)
            return error.InvalidPid;

        while (true) {
            // Always check process state before
            // blocking on the signal descriptor.
            if (try checkExit(pid)) |code| {
                return code;
            }

            const info = try self.readSignal();

            const sig: c_int =
                @intCast(info.ssi_signo);

            switch (sig) {
                c.SIGCHLD => {
                    // Recheck the container status
                    // at the top of the loop.
                    continue;
                },

                else => {
                    forwardSignal(pid, sig);
                },
            }
        }
    }

    fn readSignal(
        self: *Self,
    ) MonitorError!c.struct_signalfd_siginfo {
        var info: c.struct_signalfd_siginfo = undefined;

        while (true) {
            const count = c.read(
                self.signal_fd,
                &info,
                @sizeOf(c.struct_signalfd_siginfo),
            );

            if (count < 0) {
                if (std.c._errno().* == c.EINTR)
                    continue;

                logErrno("read(signalfd)");
                return error.SignalReadFailed;
            }

            if (count !=
                @sizeOf(c.struct_signalfd_siginfo))
            {
                return error.SignalReadFailed;
            }

            return info;
        }
    }
};

fn checkExit(pid: c.pid_t) MonitorError!?u8 {
    while (true) {
        var status: c_int = 0;

        const result = c.waitpid(
            pid,
            &status,
            c.WNOHANG,
        );

        if (result == 0)
            return null;

        if (result < 0) {
            if (std.c._errno().* == c.EINTR)
                continue;

            logErrno("waitpid");
            return error.WaitFailed;
        }

        return decodeExitStatus(status);
    }
}

fn forwardSignal(pid: c.pid_t, sig: c_int) void {
    std.log.debug(
        "forward signal={d} to container pid={d}",
        .{ sig, pid },
    );

    if (c.kill(pid, sig) != 0) {
        if (std.c._errno().* != c.ESRCH) {
            logErrno("kill");
        }
    }
}

pub fn terminateAndReap(pid: c.pid_t) void {
    if (pid <= 0)
        return;

    _ = c.kill(pid, c.SIGKILL);

    while (true) {
        const result = c.waitpid(pid, null, 0);

        if (result >= 0)
            return;

        if (std.c._errno().* != c.EINTR)
            return;
    }
}

fn decodeExitStatus(status: c_int) u8 {
    const sig = status & 0x7f;

    if (sig == 0) {
        return @intCast(
            (status >> 8) & 0xff,
        );
    }

    return @intCast(128 + sig);
}

fn logErrno(operation: []const u8) void {
    std.log.err(
        "{s} failed: errno={d}",
        .{ operation, std.c._errno().* },
    );
}

test "wait status distinguishes normal exits, signals and core dumps" {
    try std.testing.expectEqual(0, decodeExitStatus(0));
    try std.testing.expectEqual(42, decodeExitStatus(42 << 8));
    try std.testing.expectEqual(143, decodeExitStatus(c.SIGTERM));
    try std.testing.expectEqual(139, decodeExitStatus(c.SIGSEGV | 0x80));
}
