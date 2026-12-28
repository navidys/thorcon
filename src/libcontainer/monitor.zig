const std = @import("std");

const terminal = @import("terminal.zig");
const c = @import("linux_c");

pub const MonitorError = error{
    SignalMaskFailed,
    SignalFdFailed,
    SignalReadFailed,
    WaitFailed,
    InvalidPid,
};

pub const Monitor = struct {
    signal_fd: c_int,
    handoff: c_int = -1,
    original_mask: c.sigset_t,

    const Self = @This();

    pub fn init() MonitorError!Self {
        var mask: c.sigset_t = undefined;
        var original_mask: c.sigset_t = undefined;

        _ = c.sigemptyset(&mask);

        const signals = [_]c_int{
            c.SIGCHLD,
            c.SIGWINCH,
            c.SIGPIPE,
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
        if (self.handoff >= 0) _ = c.close(self.handoff);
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
        if (self.handoff >= 0) _ = c.close(self.handoff);
        _ = c.close(self.signal_fd);
    }

    pub fn forward(self: *Self, pid: c_int, master: c_int) MonitorError!void {
        const info = try self.readSignal();
        const sig: c_int = @intCast(info.ssi_signo);

        switch (sig) {
            c.SIGCHLD, c.SIGPIPE => {},
            c.SIGWINCH => {
                if (master >= 0)
                    terminal.resizeMaster(master, terminal.hostWindowSize()) catch {};
            },
            else => forwardSignal(pid, sig),
        }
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

            try self.forward(pid, -1);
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

pub fn nonblocking(fd: c_int) !void {
    const flags = c.fcntl(fd, c.F_GETFL);

    if (flags < 0 or c.fcntl(fd, c.F_SETFL, flags | c.O_NONBLOCK) < 0)
        return failed("fcntl O_NONBLOCK", error.PipeFailed);
}

/// Host-side interactive relay. Only the master is visible here; host
/// terminal descriptors are never inherited by the workload. The setup
/// pipes remain separate until the child redirects into the new slave.
pub fn superviseTty(
    pid: c_int,
    owned: *?c_int,
    signals: *Monitor,
    out: *c_int,
    errout: *c_int,
    handoff: *c_int,
    interactive: bool,
    resize_on_handoff: bool,
) !u8 {
    var read_input = interactive;
    const host_tty = c.isatty(0) == 1;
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

            return decodeExitStatus(status);
        }

        if (n < 0) {
            if (std.c._errno().* == c.EINTR) continue;

            if (std.c._errno().* == c.ECHILD) owned.* = null;

            return failed("waitpid terminal workload", error.WaitFailed);
        }

        const can_read = read_input and master >= 0 and first == end;
        const master_events: c_short = @as(c_short, c.POLLIN) |
            (if (first < end) @as(c_short, c.POLLOUT) else 0);
        var fds = [_]c.struct_pollfd{
            .{ .fd = signals.signal_fd, .events = c.POLLIN, .revents = 0 },
            .{ .fd = out.*, .events = c.POLLIN, .revents = 0 },
            .{ .fd = errout.*, .events = c.POLLIN, .revents = 0 },
            .{ .fd = handoff.*, .events = c.POLLIN, .revents = 0 },
            .{ .fd = master, .events = master_events, .revents = 0 },
            .{ .fd = if (can_read)
                0
            else
                -1, .events = c.POLLIN, .revents = 0 },
        };

        if (c.poll(&fds, fds.len, 100) < 0) {
            if (std.c._errno().* == c.EINTR) continue;

            return failed("poll terminal workload", error.WaitFailed);
        }

        if (fds[0].revents != 0)
            try signals.forward(pid, master);

        if (fds[1].revents != 0)
            try drain(out, 1, 16);

        if (fds[2].revents != 0)
            try drain(errout, 2, 16);

        if (fds[3].revents != 0) {
            try acceptPty(handoff, &master);

            if (master >= 0) {
                if (interactive and host_tty)
                    try raw.activate();

                // The host may have resized between fork and handoff.

                if (resize_on_handoff)
                    terminal.resizeMaster(master, terminal.hostWindowSize()) catch {};
            }
        }

        if (master >= 0 and (fds[4].revents & (c.POLLIN | c.POLLHUP | c.POLLERR)) != 0)
            try drainPty(&master, 16);

        if (master >= 0 and (fds[4].revents & c.POLLNVAL) != 0)
            return error.InvalidPtyDescriptor;

        if (master >= 0 and can_read and fds[5].revents != 0) {
            const count = c.read(0, &input, input.len);

            if (count == 0) {
                // A pipe cannot half-close a PTY. Send a cooked EOF once
                // and keep draining output until the workload exits.
                read_input = false;
                input[0] = 4;
                first = 0;
                end = 1;
            } else if (count < 0) {
                const e = std.c._errno().*;

                if (e != c.EINTR and e != c.EAGAIN)
                    return error.ReadInputFailed;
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

            if (written <= 0)
                return error.WriteOutputFailed;

            offset += @intCast(written);
        }
    }
}

pub fn drain(fd: *c_int, destination: c_int, iterations: usize) !void {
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

            if (written <= 0)
                return error.WriteOutputFailed;

            offset += @intCast(written);
        }
    }
}

fn closeFd(fd: *c_int) void {
    if (fd.* >= 0) _ = c.close(fd.*);
    fd.* = -1;
}

fn failed(op: []const u8, e: anyerror) anyerror {
    const eno = std.c._errno().*;
    std.log.err("{s}: errno={d}", .{ op, eno });

    return e;
}
