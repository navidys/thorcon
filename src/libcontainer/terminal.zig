// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Linux OCI console handoff.
// A host-side manager listens on a Unix stream socket and receives one
// PTY master via SCM_RIGHTS. It must retain and drain that master.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;

pub const WindowSize = struct {
    rows: u16 = 24,
    cols: u16 = 80,
};

pub const Owner = struct {
    uid: linux.uid_t,
    gid: linux.gid_t,
};

pub const TerminalError = error{
    InvalidConsoleSocket,
    SocketFailed,
    ConnectFailed,
    Timeout,
    PollFailed,
    ClockFailed,
    OpenPtyFailed,
    InvalidDevpts,
    PtyUnlockFailed,
    PtyPeerFailed,
    OwnerFailed,
    InvalidConsoleTarget,
    ConsoleMountFailed,
    SessionFailed,
    SizeFailed,
    StdioFailed,
    SendFailed,
    ReceiveFailed,
    WouldBlock,
    HostTerminalFailed,
    SharedDevpts,
};

pub fn validateSocketPath(path: []const u8) TerminalError!void {
    const capacity = @sizeOf(@FieldType(linux.sockaddr.un, "path"));

    if (path.len == 0 or path[0] != '/' or path.len >= capacity or
        std.mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidConsoleSocket;
}

pub fn validatePidfdSocket(path: []const u8) !void {
    validateSocketPath(path) catch return error.InvalidPidfdSocket;
}

/// The caller keeps the workload blocked until the host sends its pidfd.
pub fn sendPidfd(path: []const u8, pid: c_int, timeout_ms: u32) !void {
    const raw = linux.syscall2(.pidfd_open, @intCast(pid), 0);

    if (linux.errno(raw) != .SUCCESS) {
        std.log.err("pidfd_open failed: {t}", .{linux.errno(raw)});

        return error.PidfdOpenFailed;
    }

    const fd: linux.fd_t = @intCast(raw);

    defer _ = linux.close(fd);

    var socket = try ChildConsole.connect(path, .{}, timeout_ms);

    defer socket.deinit();
    try socket.sendDescriptor(fd, 'P');
}

const rights_offset = std.mem.alignForward(usize, @sizeOf(linux.cmsghdr), linux.cmsg_align);

fn rightsSpace(comptime count: usize) usize {
    return rights_offset + std.mem.alignForward(usize, count * @sizeOf(linux.fd_t), linux.cmsg_align);
}

fn encodeRights(control: []align(linux.cmsg_align) u8, descriptors: []const linux.fd_t) void {
    const data = std.mem.sliceAsBytes(descriptors);
    const header: *linux.cmsghdr = @ptrCast(control.ptr);
    header.* = .{
        .len = rights_offset + data.len,
        .level = linux.SOL.SOCKET,
        .type = linux.SCM.RIGHTS,
    };
    @memcpy(control[rights_offset..][0..data.len], data);
}

pub const ChildConsole = struct {
    fd: linux.fd_t,
    size: WindowSize,
    timeout_ms: u32,

    /// Connect in the host mount namespace, before creating the child.
    pub fn connect(path: []const u8, size: WindowSize, timeout_ms: u32) TerminalError!ChildConsole {
        try validateSocketPath(path);
        const deadline = try Deadline.init(timeout_ms);
        const fd: linux.fd_t = @intCast(try checked(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0), "socket(AF_UNIX)", error.SocketFailed));

        errdefer _ = linux.close(fd);

        var addr: linux.sockaddr.un = .{ .path = @splat(0) };
        @memcpy(addr.path[0..path.len], path);
        const len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);

        switch (linux.errno(linux.connect(fd, @ptrCast(&addr), len))) {
            .SUCCESS => {},
            .INPROGRESS => {
                try waitWritable(fd, deadline);
                var so_error: c_int = 0;
                var optlen: linux.socklen_t = @sizeOf(c_int);

                _ = try checked(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, std.mem.asBytes(&so_error), &optlen), "getsockopt(SO_ERROR)", error.ConnectFailed);

                if (so_error != 0) {
                    std.log.err("connect(AF_UNIX): errno={d}", .{so_error});

                    return error.ConnectFailed;
                }
            },
            else => |err| return failed("connect(AF_UNIX)", error.ConnectFailed, err),
        }

        return .{ .fd = fd, .size = size, .timeout_ms = timeout_ms };
    }

    /// Called independently in parent and child; closes only that copy.
    pub fn deinit(self: *ChildConsole) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
    }

    /// Child only, after selecting the root and before dropping privileges.
    /// A joined mount tree keeps its existing console and must have private devpts.
    pub fn prepareInChild(self: *ChildConsole, owner: Owner, host_pts: ?u64) TerminalError!void {
        defer self.deinit();

        var pty = try PtyPair.open(owner, self.size, host_pts);

        defer pty.deinit();

        // Only the primary console is mounted onto /dev/console.
        if (host_pts == null)
            try bindConsole(pty.slave);

        try pty.attachControllingTerminal();
        try self.sendDescriptor(pty.master, 'T');
        try pty.redirectStdio();
    }

    fn sendDescriptor(self: *ChildConsole, descriptor: linux.fd_t, tag: u8) TerminalError!void {
        var control: [rightsSpace(1)]u8 align(linux.cmsg_align) = @splat(0);
        encodeRights(&control, &.{descriptor});

        // A stream ancillary message must include at least one data byte.
        const payload = [_]u8{tag};
        const iov = [_]std.posix.iovec_const{.{ .base = &payload, .len = payload.len }};
        const message = linux.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = iov.len,
            .control = &control,
            .controllen = control.len,
            .flags = 0,
        };

        const deadline = try Deadline.init(self.timeout_ms);

        while (true) {
            try waitWritable(self.fd, deadline);
            const n = linux.sendmsg(self.fd, &message, linux.MSG.NOSIGNAL);

            if (n == 1) return;

            switch (linux.errno(n)) {
                .SUCCESS => return error.SendFailed,
                .INTR, .AGAIN => continue,
                else => |err| return failed("sendmsg(SCM_RIGHTS)", error.SendFailed, err),
            }
        }
    }
};

/// Allocate a new PTY in the CURRENT root/mount namespace. For exec,
/// call only after entering the target root. The pair never bind-mounts
/// /dev/console, and the master never becomes a workload descriptor.
pub const PtyPair = struct {
    master: linux.fd_t = -1,
    slave: linux.fd_t = -1,

    pub fn open(owner: Owner, size: WindowSize, forbidden_dev: ?u64) TerminalError!PtyPair {
        var pair: PtyPair = .{};

        errdefer pair.deinit();

        pair.master = @intCast(try checked(linux.open("/dev/pts/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0), "open(/dev/pts/ptmx)", error.OpenPtyFailed));

        var fs: sys.Statfs = undefined;

        _ = try checked(sys.fstatfs(pair.master, &fs), "fstatfs(devpts)", error.InvalidDevpts);

        if (fs.f_type != sys.DEVPTS_SUPER_MAGIC)
            return error.InvalidDevpts;

        // Extra safeguard for exec: reject the host's devpts instance.
        if (forbidden_dev) |device| {
            var info: sys.Stat = undefined;

            _ = try checked(linux.statx(pair.master, "", linux.AT.EMPTY_PATH | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info), "fstat(ptmx)", error.InvalidDevpts);

            if (@as(u64, @intCast(sys.device(info))) == device)
                return error.SharedDevpts;
        }

        var unlocked: c_int = 0;

        _ = try ioctl(pair.master, linux.T.IOCSPTLCK, @intFromPtr(&unlocked), error.PtyUnlockFailed);
        pair.slave = @intCast(try ioctl(pair.master, linux.T.IOCGPTPEER, sys.openBits(.{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }), error.PtyPeerFailed));

        _ = try checked(linux.fchown(pair.slave, owner.uid, owner.gid), "fchown(pty slave)", error.OwnerFailed);

        _ = try checked(linux.fchmod(pair.slave, 0o620), "fchmod(pty slave)", error.OwnerFailed);

        try resizeMaster(pair.master, size);

        return pair;
    }

    pub fn attachControllingTerminal(self: *const PtyPair) TerminalError!void {
        // For exec, run in the final workload child (not its supervisor).
        if (linux.getsid(0) != linux.getpid())
            _ = try checked(linux.setsid(), "setsid", error.SessionFailed);

        _ = try ioctl(self.slave, linux.T.IOCSCTTY, 0, error.SessionFailed);

        const pgid: linux.pid_t = @intCast(try checked(linux.getpgid(0), "getpgid", error.SessionFailed));
        _ = try checked(linux.tcsetpgrp(self.slave, &pgid), "tcsetpgrp(pty slave)", error.SessionFailed);
    }

    pub fn redirectStdio(self: *const PtyPair) TerminalError!void {
        for ([_]linux.fd_t{ 0, 1, 2 }) |fd| {
            _ = try checked(linux.dup2(self.slave, fd), "dup2(pty)", error.StdioFailed);
        }
    }

    pub fn deinit(self: *PtyPair) void {
        if (self.master >= 0) _ = linux.close(self.master);

        if (self.slave >= 0) _ = linux.close(self.slave);
        self.master = -1;
        self.slave = -1;
    }
};

/// Host-side devpts filesystem device. Compare after entering the
/// container to avoid accidentally allocating a PTY in the host instance.
pub fn hostDevptsDevice() TerminalError!u64 {
    var info: sys.Stat = undefined;

    _ = try checked(linux.statx(linux.AT.FDCWD, "/dev/pts/ptmx", linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info), "stat(host devpts)", error.InvalidDevpts);

    return @intCast(sys.device(info));
}

/// Use the same fd-passing protocol as create's external console socket.
/// Ownership of the socket and master remains with the caller.
pub fn sendPtyMaster(socket_fd: linux.fd_t, master: linux.fd_t, timeout_ms: u32) TerminalError!void {
    var handoff = ChildConsole{ .fd = socket_fd, .size = .{}, .timeout_ms = timeout_ms };

    try handoff.sendDescriptor(master, 'T');
}

/// Host-side receive on the trusted internal Unix socketpair. Returns
/// null on EOF, WouldBlock if not yet ready. Received fd is CLOEXEC.
pub fn receivePtyMaster(socket_fd: linux.fd_t) TerminalError!?linux.fd_t {
    const master = try receiveDescriptor(socket_fd, 'T') orelse return null;
    errdefer _ = linux.close(master);
    var term: linux.termios = undefined;
    if (linux.errno(linux.tcgetattr(master, &term)) != .SUCCESS)
        return error.ReceiveFailed;
    return master;
}

fn receiveDescriptor(socket_fd: linux.fd_t, tag: u8) TerminalError!?linux.fd_t {
    var control: [rightsSpace(4)]u8 align(linux.cmsg_align) = @splat(0);
    var payload: [1]u8 = undefined;
    var iov = [_]std.posix.iovec{.{ .base = &payload, .len = payload.len }};
    var msg = linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = iov.len,
        .control = &control,
        .controllen = control.len,
        .flags = 0,
    };

    const n = linux.recvmsg(socket_fd, &msg, linux.MSG.CMSG_CLOEXEC | linux.MSG.DONTWAIT);

    switch (linux.errno(n)) {
        .SUCCESS => {},
        .INTR, .AGAIN => return error.WouldBlock,
        else => |err| return failed("recvmsg(pty master)", error.ReceiveFailed, err),
    }

    const truncated = msg.flags & (linux.MSG.CTRUNC | linux.MSG.TRUNC) != 0;
    if (n == 0 and msg.controllen == 0 and !truncated) return null;

    // Even an empty or truncated packet may have installed descriptors.
    const fd = try takeDescriptor(control[0..msg.controllen]);
    errdefer _ = linux.close(fd);
    if (truncated or n != 1 or payload[0] != tag) return error.ReceiveFailed;
    return fd;
}

/// Consume kernel-provided control data. Only one SCM_RIGHTS descriptor is valid.
fn takeDescriptor(control: []align(linux.cmsg_align) const u8) TerminalError!linux.fd_t {
    var received: ?linux.fd_t = null;
    errdefer if (received) |fd| {
        _ = linux.close(fd);
    };
    var pos: usize = 0;
    var invalid = false;
    while (pos < control.len) {
        const remaining = control[pos..];
        if (remaining.len < rights_offset) return error.ReceiveFailed;
        const header: *const linux.cmsghdr = @ptrCast(@alignCast(remaining.ptr));
        if (header.len < rights_offset or header.len > remaining.len) return error.ReceiveFailed;
        if (header.level == linux.SOL.SOCKET and header.type == linux.SCM.RIGHTS) {
            const data = remaining[rights_offset..header.len];
            if (data.len != @sizeOf(linux.fd_t)) invalid = true;
            var offset: usize = 0;
            while (offset + @sizeOf(linux.fd_t) <= data.len) : (offset += @sizeOf(linux.fd_t)) {
                var fd: linux.fd_t = undefined;
                @memcpy(std.mem.asBytes(&fd), data[offset..][0..@sizeOf(linux.fd_t)]);
                if (received == null) {
                    received = fd;
                } else {
                    _ = linux.close(fd);
                    invalid = true;
                }
            }
        } else {
            invalid = true;
        }
        pos += std.mem.alignForward(usize, header.len, linux.cmsg_align);
    }
    if (invalid) return error.ReceiveFailed;
    return received orelse error.ReceiveFailed;
}

/// Query the host terminal dimensions. Non-TTY output defaults to 24x80.
pub fn hostWindowSize() WindowSize {
    for ([_]linux.fd_t{ 0, 1, 2 }) |fd| {
        var ws: std.posix.winsize = undefined;
        const rc = linux.ioctl(fd, linux.T.IOCGWINSZ, @intFromPtr(&ws));

        if (rc == 0 and ws.row != 0 and ws.col != 0)
            return .{ .rows = ws.row, .cols = ws.col };
    }

    return .{};
}

pub fn resizeMaster(master: linux.fd_t, size: WindowSize) TerminalError!void {
    const ws = std.posix.winsize{
        .row = size.rows,
        .col = size.cols,
        .xpixel = 0,
        .ypixel = 0,
    };
    _ = try ioctl(master, linux.T.IOCSWINSZ, @intFromPtr(&ws), error.SizeFailed);
}

/// Raw mode belongs to the HOST terminal only. The isolated slave has
/// its own cooked line discipline, so Ctrl-C and Ctrl-Z reach the actual
/// container foreground process group. Restore on ordinary/error exits.
pub const RawTerminal = struct {
    saved: ?linux.termios = null,

    pub fn activate(self: *RawTerminal) TerminalError!void {
        if (self.saved != null) return;
        var current: linux.termios = undefined;

        _ = try checked(linux.tcgetattr(0, &current), "tcgetattr(host stdin)", error.HostTerminalFailed);

        // Do not put a background host job into raw mode.
        var foreground: linux.pid_t = undefined;

        if (linux.tcgetpgrp(0, &foreground) == 0 and foreground != linux.getpgid(0))
            return error.HostTerminalFailed;

        var raw = current;
        inline for (.{ "IGNBRK", "BRKINT", "PARMRK", "ISTRIP", "INLCR", "IGNCR", "ICRNL", "IXON" }) |flag|
            @field(raw.iflag, flag) = false;
        raw.oflag.OPOST = false;
        inline for (.{ "ECHO", "ECHONL", "ICANON", "ISIG", "IEXTEN" }) |flag|
            @field(raw.lflag, flag) = false;
        raw.cflag.PARENB = false;
        raw.cflag.CSIZE = .CS8;
        raw.cc[@backingInt(linux.V.MIN)] = 1;
        raw.cc[@backingInt(linux.V.TIME)] = 0;

        while (true) switch (linux.errno(linux.tcsetattr(0, .NOW, &raw))) {
            .SUCCESS => break,
            .INTR => continue,
            else => |err| return failed("tcsetattr(raw)", error.HostTerminalFailed, err),
        };

        self.saved = current;
    }

    pub fn deinit(self: *RawTerminal) void {
        if (self.saved) |*current| {
            while (true) switch (linux.errno(linux.tcsetattr(0, .NOW, current))) {
                .SUCCESS => break,
                .INTR => continue,
                else => |err| {
                    std.log.warn("could not restore host terminal: errno={t}", .{err});
                    break;
                },
            };
        }
        self.saved = null;
    }
};

fn bindConsole(slave: linux.fd_t) TerminalError!void {
    // Require procfs, because the bind uses pinned descriptor paths.
    const proc: linux.fd_t = @intCast(try checked(linux.open("/proc/self/fd", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0), "open(/proc/self/fd)", error.ConsoleMountFailed));

    defer _ = linux.close(proc);

    var fs: sys.Statfs = undefined;

    if (linux.errno(sys.fstatfs(proc, &fs)) != .SUCCESS or fs.f_type != sys.PROC_SUPER_MAGIC)
        return error.ConsoleMountFailed;

    var target_rc = linux.open("/dev/console", .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);

    if (linux.errno(target_rc) == .NOENT) {
        const created: linux.fd_t = @intCast(try checked(linux.open("/dev/console", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, @as(linux.mode_t, 0o600)), "create /dev/console", error.InvalidConsoleTarget));

        _ = linux.close(created);
        target_rc = linux.open("/dev/console", .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    }

    const target: linux.fd_t = @intCast(try checked(target_rc, "open /dev/console", error.InvalidConsoleTarget));

    defer _ = linux.close(target);

    var info: sys.Stat = undefined;

    _ = try checked(linux.statx(target, "", linux.AT.EMPTY_PATH | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info), "fstat(/dev/console)", error.InvalidConsoleTarget);

    if (!linux.S.ISREG(info.mode) and !linux.S.ISCHR(info.mode))
        return error.InvalidConsoleTarget;

    var source_buf: [64]u8 = undefined;
    var dest_buf: [64]u8 = undefined;
    const source = std.fmt.bufPrintSentinel(&source_buf, "/proc/self/fd/{d}", .{slave}, 0) catch
        return error.ConsoleMountFailed;
    const dest = std.fmt.bufPrintSentinel(&dest_buf, "/proc/self/fd/{d}", .{target}, 0) catch
        return error.ConsoleMountFailed;

    _ = try checked(linux.mount(source.ptr, dest.ptr, null, linux.MS.BIND, 0), "bind mount /dev/console", error.ConsoleMountFailed);
}

// Use raw Linux ioctl to avoid C variadic parameter translation issues.
fn ioctl(fd: linux.fd_t, request: u32, arg: usize, err: TerminalError) TerminalError!usize {
    const rc = linux.ioctl(fd, request, arg);
    const code = linux.errno(rc);
    if (code != .SUCCESS) {
        std.log.err("ioctl(0x{x}) failed: errno={t}", .{ request, code });

        return err;
    }

    return rc;
}

const Deadline = struct {
    end_ms: i64,

    fn init(timeout_ms: u32) TerminalError!Deadline {
        return .{ .end_ms = (try nowMs()) + @as(i64, timeout_ms) };
    }

    fn nowMs() TerminalError!i64 {
        var ts: linux.timespec = undefined;

        _ = try checked(linux.clock_gettime(.MONOTONIC, &ts), "clock_gettime", error.ClockFailed);

        return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
    }
};

fn waitWritable(fd: linux.fd_t, deadline: Deadline) TerminalError!void {
    while (true) {
        const remaining = deadline.end_ms - try Deadline.nowMs();

        if (remaining <= 0)
            return error.Timeout;

        var pfd: linux.pollfd = .{ .fd = fd, .events = linux.POLL.OUT, .revents = 0 };
        const timeout: c_int = @intCast(@min(remaining, std.math.maxInt(c_int)));
        const n = linux.poll(@ptrCast(&pfd), 1, timeout);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| return failed("poll(AF_UNIX)", error.PollFailed, err),
        }
        if (n == 0) continue;
        if ((pfd.revents & linux.POLL.NVAL) != 0)
            return error.PollFailed;

        // On HUP/ERR, sendmsg/getsockopt reports the actual error.
        if ((pfd.revents & (linux.POLL.OUT | linux.POLL.ERR | linux.POLL.HUP)) != 0)
            return;
    }
}

fn checked(rc: usize, operation: []const u8, err: TerminalError) TerminalError!usize {
    const code = linux.errno(rc);
    if (code != .SUCCESS) return failed(operation, err, code);
    return rc;
}

fn failed(operation: []const u8, err: TerminalError, code: linux.E) TerminalError {
    std.log.err("{s} failed: errno={t}", .{ operation, code });

    return err;
}

test "console socket pathname validation" {
    try validateSocketPath("/run/thorcon/console.sock");
    try validatePidfdSocket("/run/thorcon/pidfd.sock");
    try std.testing.expectError(error.InvalidPidfdSocket, validatePidfdSocket("relative.sock"));
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath(""));
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath("relative.sock"));
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath("/run/a\x00b"));
    try validateSocketPath("/" ++ @as([106]u8, @splat('a')));
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath("/" ++ @as([107]u8, @splat('a'))));
}

test "exec PTY descriptor handoff and window size" {
    var channel: [2]linux.fd_t = undefined;

    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &channel)) != .SUCCESS)
        return error.TestSocketFailed;

    defer _ = linux.close(channel[0]);
    defer _ = linux.close(channel[1]);
    try std.testing.expectError(error.WouldBlock, receivePtyMaster(channel[1]));
    // The host may expose only /dev/ptmx to unprivileged users. Allocate
    // a real pair without requiring a container's private devpts mount.
    var pair: PtyPair = .{};

    defer pair.deinit();
    pair.master = @intCast(try checked(linux.open("/dev/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }, 0), "open(/dev/ptmx)", error.OpenPtyFailed));

    var unlocked: c_int = 0;

    _ = try ioctl(pair.master, linux.T.IOCSPTLCK, @intFromPtr(&unlocked), error.PtyUnlockFailed);
    pair.slave = @intCast(try ioctl(pair.master, linux.T.IOCGPTPEER, sys.openBits(.{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }), error.PtyPeerFailed));
    try sendPtyMaster(channel[0], pair.master, 1000);
    const fd = (try receivePtyMaster(channel[1])) orelse return error.TestMissingPty;

    defer _ = linux.close(fd);
    const fd_flags = linux.fcntl(fd, linux.F.GETFD, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd_flags));
    try std.testing.expect(fd_flags & linux.FD_CLOEXEC != 0);

    _ = linux.close(pair.master);
    pair.master = -1;
    try resizeMaster(fd, .{ .rows = 31, .cols = 97 });
    var ws: std.posix.winsize = undefined;

    _ = try ioctl(pair.slave, linux.T.IOCGWINSZ, @intFromPtr(&ws), error.SizeFailed);
    try std.testing.expectEqual(@as(u16, 31), ws.row);
    try std.testing.expectEqual(@as(u16, 97), ws.col);
    try std.testing.expectEqual(0, ws.xpixel);
    try std.testing.expectEqual(0, ws.ypixel);

    const text = "thorcon-pty";

    try std.testing.expectEqual(text.len, linux.write(pair.slave, text.ptr, text.len));
    var pfd: linux.pollfd = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };

    try std.testing.expectEqual(1, linux.poll(@ptrCast(&pfd), 1, 1000));
    var received: [64]u8 = undefined;
    const n = linux.read(fd, &received, received.len);

    try std.testing.expectEqual(text.len, n);
    try std.testing.expectEqualStrings(text, received[0..n]);
}

test "pidfd handoff over a stream preserves the process handle" {
    var channel: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &channel));
    defer _ = linux.close(channel[0]);
    defer _ = linux.close(channel[1]);
    const rc = linux.pidfd_open(linux.getpid(), 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOSYS, .PERM => return error.SkipZigTest,
        else => return error.PidfdOpenFailed,
    }
    const original: linux.fd_t = @intCast(rc);
    defer _ = linux.close(original);
    var sender = ChildConsole{ .fd = channel[0], .size = .{}, .timeout_ms = 1000 };
    try sender.sendDescriptor(original, 'P');
    const received = try receiveDescriptor(channel[1], 'P') orelse return error.MissingPidfd;
    defer _ = linux.close(received);
    try std.testing.expectEqual(0, linux.pidfd_send_signal(received, @fromBackingInt(0), null, 0));
}

test "invalid ancillary lengths are rejected" {
    var control: [rightsSpace(1)]u8 align(linux.cmsg_align) = @splat(0);
    const header: *linux.cmsghdr = @ptrCast(&control);
    header.len = rights_offset - 1;
    try std.testing.expectError(error.ReceiveFailed, takeDescriptor(&control));
    header.len = control.len + 1;
    try std.testing.expectError(error.ReceiveFailed, takeDescriptor(&control));
}

test "rejected PTY packets release every received descriptor" {
    var channel: [2]linux.fd_t = undefined;
    try std.testing.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &channel));
    defer _ = linux.close(channel[0]);
    defer _ = linux.close(channel[1]);

    // A pipe reaches EOF only after all copies of its writer have closed.
    inline for (.{ 1, 2, 6, 1, 1, 1 }, .{ "T", "T", "T", "P", "TT", "" }) |count, payload| {
        var pipe: [2]linux.fd_t = undefined;
        try std.testing.expectEqual(0, linux.pipe2(&pipe, .{ .NONBLOCK = true, .CLOEXEC = true }));
        defer _ = linux.close(pipe[0]);
        var control: [rightsSpace(count)]u8 align(linux.cmsg_align) = @splat(0);
        const descriptors: [count]linux.fd_t = @splat(pipe[1]);
        encodeRights(&control, &descriptors);
        const iov = [_]std.posix.iovec_const{.{ .base = payload, .len = payload.len }};
        const msg = linux.msghdr_const{
            .name = null,
            .namelen = 0,
            .iov = &iov,
            .iovlen = 1,
            .control = &control,
            .controllen = control.len,
            .flags = 0,
        };
        const sent = linux.sendmsg(channel[0], &msg, linux.MSG.NOSIGNAL);
        _ = linux.close(pipe[1]);
        try std.testing.expectEqual(payload.len, sent);
        try std.testing.expectError(error.ReceiveFailed, receivePtyMaster(channel[1]));
        var byte: [1]u8 = undefined;
        try std.testing.expectEqual(0, linux.read(pipe[0], &byte, 1));
    }
}

test "SCM_RIGHTS length excludes trailing alignment padding" {
    const fd: linux.fd_t = 7;
    var control: [rightsSpace(1)]u8 align(linux.cmsg_align) = @splat(0);
    encodeRights(&control, &.{fd});
    const header: *const linux.cmsghdr = @ptrCast(&control);
    try std.testing.expectEqual(@sizeOf(linux.cmsghdr) + @sizeOf(linux.fd_t), header.len);
    try std.testing.expectEqual(std.mem.alignForward(usize, header.len, linux.cmsg_align), control.len);
    try std.testing.expectEqual(linux.SOL.SOCKET, header.level);
    try std.testing.expectEqual(linux.SCM.RIGHTS, header.type);
}
