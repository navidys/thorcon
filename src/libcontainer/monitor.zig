// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;

const terminal = @import("terminal.zig");

pub const MonitorError = error{
    SignalMaskFailed,
    SignalFdFailed,
    SignalReadFailed,
    WaitFailed,
    InvalidPid,
};

pub const Monitor = struct {
    signal_fd: linux.fd_t,
    handoff: linux.fd_t = -1,
    original_mask: linux.sigset_t,

    const Self = @This();

    pub fn init() MonitorError!Self {
        var mask = linux.sigemptyset();
        var original_mask: linux.sigset_t = undefined;

        const signals = [_]linux.SIG{ .CHLD, .WINCH, .PIPE, .TERM, .INT, .QUIT, .HUP, .USR1, .USR2 };
        for (signals) |sig| linux.sigaddset(&mask, sig);

        const mask_err = linux.errno(linux.sigprocmask(linux.SIG.BLOCK, &mask, &original_mask));
        if (mask_err != .SUCCESS) {
            logErrno("sigprocmask", mask_err);

            return error.SignalMaskFailed;
        }

        errdefer {
            _ = linux.sigprocmask(
                linux.SIG.SETMASK,
                &original_mask,
                null,
            );
        }

        const fd = linux.signalfd(-1, &mask, linux.SFD.CLOEXEC);
        const fd_err = linux.errno(fd);
        if (fd_err != .SUCCESS) {
            logErrno("signalfd", fd_err);

            return error.SignalFdFailed;
        }

        return .{
            .signal_fd = @intCast(fd),
            .original_mask = original_mask,
        };
    }

    pub fn deinit(self: *Self) void {
        if (self.handoff >= 0) _ = linux.close(self.handoff);
        _ = linux.close(self.signal_fd);

        _ = linux.sigprocmask(
            linux.SIG.SETMASK,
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
        if (self.handoff >= 0) _ = linux.close(self.handoff);
        _ = linux.close(self.signal_fd);
    }

    pub fn forward(self: *Self, pid: c_int, master: linux.fd_t) MonitorError!void {
        const info = try self.readSignal();
        const sig: linux.SIG = @fromBackingInt(info.signo);

        switch (sig) {
            .CHLD, .PIPE => {},
            .WINCH => {
                if (master >= 0)
                    terminal.resizeMaster(master, terminal.hostWindowSize()) catch {};
            },
            else => forwardSignal(pid, sig),
        }
    }

    pub fn wait(
        self: *Self,
        pid: linux.pid_t,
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
    ) MonitorError!linux.signalfd_siginfo {
        var info: linux.signalfd_siginfo = undefined;

        while (true) {
            const count = linux.read(self.signal_fd, @ptrCast(&info), @sizeOf(linux.signalfd_siginfo));

            switch (linux.errno(count)) {
                .SUCCESS => {},
                .INTR => continue,
                else => |err| {
                    logErrno("read(signalfd)", err);
                    return error.SignalReadFailed;
                },
            }
            if (count != @sizeOf(linux.signalfd_siginfo)) return error.SignalReadFailed;

            return info;
        }
    }
};

fn checkExit(pid: linux.pid_t) MonitorError!?u8 {
    while (true) {
        var status: c_int = 0;

        const result = sys.waitpid(pid, &status, linux.W.NOHANG);

        switch (linux.errno(result)) {
            .SUCCESS => return if (result == 0) null else decodeExitStatus(status),
            .INTR => continue,
            else => |err| {
                logErrno("waitpid", err);
                return error.WaitFailed;
            },
        }
    }
}

fn forwardSignal(pid: linux.pid_t, sig: linux.SIG) void {
    std.log.debug(
        "forward signal={d} to container pid={d}",
        .{ @backingInt(sig), pid },
    );

    switch (linux.errno(linux.kill(pid, sig))) {
        .SUCCESS, .SRCH => {},
        else => |err| logErrno("kill", err),
    }
}

pub fn terminateAndReap(pid: linux.pid_t) void {
    if (pid <= 0)
        return;

    _ = linux.kill(pid, .KILL);

    while (linux.errno(sys.waitpid(pid, null, 0)) == .INTR) {}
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

fn logErrno(operation: []const u8, err: linux.E) void {
    std.log.err("{s} failed: errno={t}", .{ operation, err });
}

test "wait status distinguishes normal exits, signals and core dumps" {
    try std.testing.expectEqual(0, decodeExitStatus(0));
    try std.testing.expectEqual(42, decodeExitStatus(42 << 8));
    try std.testing.expectEqual(143, decodeExitStatus(@backingInt(linux.SIG.TERM)));
    try std.testing.expectEqual(139, decodeExitStatus(@backingInt(linux.SIG.SEGV) | 0x80));
}

pub fn nonblocking(fd: linux.fd_t) !void {
    const flags = linux.fcntl(fd, linux.F.GETFL, 0);

    const get_err = linux.errno(flags);
    if (get_err != .SUCCESS) {
        logErrno("fcntl F_GETFL", get_err);
        return error.PipeFailed;
    }

    const set_err = linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | sys.openBits(.{ .NONBLOCK = true })));
    if (set_err != .SUCCESS) {
        logErrno("fcntl O_NONBLOCK", set_err);
        return error.PipeFailed;
    }
}

/// Host-side interactive relay. Only the master is visible here; host
/// terminal descriptors are never inherited by the workload. The setup
/// pipes remain separate until the child redirects into the new slave.
pub fn superviseTty(
    pid: c_int,
    owned: *?c_int,
    signals: *Monitor,
    out: *linux.fd_t,
    errout: *linux.fd_t,
    handoff: *linux.fd_t,
    interactive: bool,
    resize_on_handoff: bool,
) !u8 {
    var read_input = interactive;
    var term: linux.termios = undefined;
    const host_tty = linux.errno(linux.tcgetattr(0, &term)) == .SUCCESS;
    var master: linux.fd_t = -1;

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
        const n = sys.waitpid(pid, &status, linux.W.NOHANG);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| {
                if (err == .CHILD) owned.* = null;
                logErrno("waitpid terminal workload", err);
                return error.WaitFailed;
            },
        }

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

        const can_read = read_input and master >= 0 and first == end;
        var master_events: i16 = linux.POLL.IN;
        if (first < end) master_events |= linux.POLL.OUT;
        var fds = [_]linux.pollfd{
            .{ .fd = signals.signal_fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = out.*, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = errout.*, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = handoff.*, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = master, .events = master_events, .revents = 0 },
            .{ .fd = if (can_read)
                0
            else
                -1, .events = linux.POLL.IN, .revents = 0 },
        };

        switch (linux.errno(linux.poll(&fds, fds.len, 100))) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| {
                logErrno("poll terminal workload", err);
                return error.WaitFailed;
            },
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

        if (master >= 0 and (fds[4].revents & (linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR)) != 0)
            try drainPty(&master, 16);

        if (master >= 0 and (fds[4].revents & linux.POLL.NVAL) != 0)
            return error.InvalidPtyDescriptor;

        if (master >= 0 and can_read and fds[5].revents != 0) {
            const count = linux.read(0, @ptrCast(&input), input.len);

            switch (linux.errno(count)) {
                .SUCCESS => if (count == 0) {
                    // A pipe cannot half-close a PTY. Send a cooked EOF once
                    // and keep draining output until the workload exits.
                    read_input = false;
                    input[0] = 4;
                    first = 0;
                    end = 1;
                } else {
                    first = 0;
                    end = count;
                },
                .INTR, .AGAIN => {},
                else => return error.ReadInputFailed,
            }
        }

        if (master >= 0 and first < end) {
            const count = linux.write(master, input[first..end].ptr, end - first);

            switch (linux.errno(count)) {
                .SUCCESS => first += count,
                .INTR, .AGAIN => {},
                .IO => {
                    closeFd(&master);
                    first = end;
                },
                else => return error.WriteInputFailed,
            }
        }
        // The workload may explicitly close all slave descriptors before
        // exiting. Restore the user's terminal as soon as the master ends.
        if (master < 0) raw.deinit();
    }
}

fn acceptPty(handoff: *linux.fd_t, master: *linux.fd_t) !void {
    if (handoff.* < 0) return;
    const received = terminal.receivePtyMaster(handoff.*) catch |err| switch (err) {
        error.WouldBlock => return,
        else => return err,
    };
    closeFd(handoff);

    if (received) |fd| {
        if (master.* >= 0) {
            _ = linux.close(fd);

            return error.InvalidPtyDescriptor;
        }
        master.* = fd;
        try nonblocking(master.*);
    }
}

/// Linux PTY masters report EIO (rather than zero) after the last slave
/// closes. Both are normal end-of-stream, not container execution errors.
fn drainPty(master: *linux.fd_t, iterations: usize) !void {
    return drainOutput(master, 1, iterations, .pty);
}

pub fn drain(fd: *linux.fd_t, destination: linux.fd_t, iterations: usize) !void {
    return drainOutput(fd, destination, iterations, .pipe);
}

fn drainOutput(fd: *linux.fd_t, destination: linux.fd_t, iterations: usize, source: enum { pipe, pty }) !void {
    if (fd.* < 0) return;
    var buf: [8192]u8 = undefined;

    for (0..iterations) |_| {
        const n = linux.read(fd.*, &buf, buf.len);
        switch (linux.errno(n)) {
            .SUCCESS => if (n == 0) return closeFd(fd),
            .INTR => continue,
            .AGAIN => return,
            // Linux reports EIO when the last PTY slave closes.
            .IO => if (source == .pty) return closeFd(fd) else return error.ReadOutputFailed,
            else => return error.ReadOutputFailed,
        }

        var offset: usize = 0;
        while (offset < n) {
            const written = linux.write(destination, buf[offset..n].ptr, n - offset);
            switch (linux.errno(written)) {
                .SUCCESS => if (written == 0) return error.WriteOutputFailed,
                .INTR => continue,
                else => return error.WriteOutputFailed,
            }
            offset += written;
        }
    }
}

fn closeFd(fd: *linux.fd_t) void {
    if (fd.* >= 0) _ = linux.close(fd.*);
    fd.* = -1;
}

test "drain keeps an empty nonblocking pipe open until EOF" {
    var input: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(0, linux.pipe(&input));
    defer closeFd(&input[0]);
    defer closeFd(&input[1]);
    try nonblocking(input[0]);
    try drain(&input[0], -1, 1);
    try std.testing.expect(input[0] >= 0);

    var output: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(0, linux.pipe(&output));
    defer closeFd(&output[0]);
    defer closeFd(&output[1]);
    try std.testing.expectEqual(3, linux.write(input[1], "end", 3));
    closeFd(&input[1]);
    try drain(&input[0], output[1], 2);
    try std.testing.expectEqual(-1, input[0]);
    closeFd(&output[1]);
    var buf: [3]u8 = undefined;
    try std.testing.expectEqual(3, linux.read(output[0], &buf, buf.len));
    try std.testing.expectEqualStrings("end", &buf);
}
