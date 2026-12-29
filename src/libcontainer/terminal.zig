// Linux OCI console handoff (Zig 0.17.1, link libc).
// A host-side manager listens on a Unix stream socket and receives one
// PTY master via SCM_RIGHTS. It must retain and drain that master.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;

const c = @import("linux_c");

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

const devpts_magic = 0x1cd1;
const proc_magic = 0x9fa0;
const tiocgptpeer = 0x5441; // Linux TIOCGPTPEER, x86_64.

pub fn validateSocketPath(path: []const u8) TerminalError!void {
    const addr = std.mem.zeroes(c.struct_sockaddr_un);

    if (path.len == 0 or path[0] != '/' or path.len >= addr.sun_path.len or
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

        var addr = std.mem.zeroes(c.struct_sockaddr_un);

        addr.sun_family = linux.AF.UNIX;
        @memcpy(std.mem.asBytes(&addr.sun_path)[0..path.len], path);
        const len: linux.socklen_t = @intCast(@offsetOf(c.struct_sockaddr_un, "sun_path") + path.len + 1);

        switch (linux.errno(linux.connect(fd, @ptrCast(&addr), len))) {
            .SUCCESS => {},
            .INPROGRESS => {
                try waitWritable(fd, deadline);
                var so_error: c_int = 0;
                var optlen: linux.socklen_t = @sizeOf(c_int);

                _ = try checked(linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&so_error), &optlen), "getsockopt(SO_ERROR)", error.ConnectFailed);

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
        // Linux CMSG_ALIGN uses sizeof(size_t), including on x86_64.
        const alignment = @sizeOf(usize);
        const offset = comptime std.mem.alignForward(usize, @sizeOf(c.struct_cmsghdr), alignment);
        const control_size = comptime (offset + std.mem.alignForward(usize, @sizeOf(linux.fd_t), alignment));
        var control: [control_size]u8 align(@alignOf(c.struct_cmsghdr)) = @splat(0);
        const header: *c.struct_cmsghdr = @ptrCast(&control);

        header.cmsg_len = offset + @sizeOf(linux.fd_t);
        header.cmsg_level = linux.SOL.SOCKET;
        header.cmsg_type = linux.SCM.RIGHTS;
        @memcpy(control[offset..][0..@sizeOf(linux.fd_t)], std.mem.asBytes(&descriptor));

        // A stream ancillary message must include at least one data byte.
        var payload = [_]u8{tag};
        var iov: c.struct_iovec = .{ .iov_base = &payload, .iov_len = payload.len };
        var message = std.mem.zeroes(c.struct_msghdr);

        message.msg_iov = &iov;
        message.msg_iovlen = 1;
        message.msg_control = &control;
        message.msg_controllen = control.len;

        const deadline = try Deadline.init(self.timeout_ms);

        while (true) {
            try waitWritable(self.fd, deadline);
            const n = linux.sendmsg(self.fd, @ptrCast(&message), linux.MSG.NOSIGNAL);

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

        if (fs.f_type != devpts_magic)
            return error.InvalidDevpts;

        // Extra safeguard for exec: reject the host's devpts instance.
        if (forbidden_dev) |device| {
            var info: sys.Stat = undefined;

            _ = try checked(linux.statx(pair.master, "", linux.AT.EMPTY_PATH | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info), "fstat(ptmx)", error.InvalidDevpts);

            if (@as(u64, @intCast(sys.device(info))) == device)
                return error.SharedDevpts;
        }

        var unlocked: c_int = 0;

        _ = try ioctl(pair.master, c.TIOCSPTLCK, @intFromPtr(&unlocked), error.PtyUnlockFailed);
        pair.slave = @intCast(try ioctl(pair.master, tiocgptpeer, sys.openBits(.{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }), error.PtyPeerFailed));

        _ = try checked(linux.fchown(pair.slave, owner.uid, owner.gid), "fchown(pty slave)", error.OwnerFailed);

        _ = try checked(linux.fchmod(pair.slave, 0o620), "fchmod(pty slave)", error.OwnerFailed);

        try resizeMaster(pair.master, size);

        return pair;
    }

    pub fn attachControllingTerminal(self: *const PtyPair) TerminalError!void {
        // For exec, run in the final workload child (not its supervisor).
        if (linux.getsid(0) != linux.getpid())
            _ = try checked(linux.setsid(), "setsid", error.SessionFailed);

        _ = try ioctl(self.slave, c.TIOCSCTTY, 0, error.SessionFailed);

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
    const alignment = @sizeOf(usize);
    const offset = comptime std.mem.alignForward(usize, @sizeOf(c.struct_cmsghdr), alignment);
    const capacity = 4 * @sizeOf(linux.fd_t);
    const control_size = comptime (offset + std.mem.alignForward(usize, capacity, alignment));
    var control: [control_size]u8 align(@alignOf(c.struct_cmsghdr)) = @splat(0);
    var payload: [1]u8 = undefined;
    var iov: c.struct_iovec = .{ .iov_base = &payload, .iov_len = payload.len };
    var msg = std.mem.zeroes(c.struct_msghdr);

    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = &control;
    msg.msg_controllen = control.len;

    const n = linux.recvmsg(socket_fd, @ptrCast(&msg), linux.MSG.CMSG_CLOEXEC | linux.MSG.DONTWAIT);

    switch (linux.errno(n)) {
        .SUCCESS => {},
        .INTR, .AGAIN => return error.WouldBlock,
        else => |err| return failed("recvmsg(pty master)", error.ReceiveFailed, err),
    }

    if (n == 0) return null;

    if (msg.msg_controllen < offset)
        return error.ReceiveFailed;

    // The internal peer sends exactly one SCM_RIGHTS control message.
    // Close all returned descriptors if a malformed message is observed.
    const header: *const c.struct_cmsghdr = @ptrCast(&control);

    if (header.cmsg_level != linux.SOL.SOCKET or header.cmsg_type != linux.SCM.RIGHTS or
        header.cmsg_len < offset or header.cmsg_len > msg.msg_controllen)
        return error.ReceiveFailed;
    const bytes = header.cmsg_len - offset;
    const count = bytes / @sizeOf(linux.fd_t);

    if (count != 1 or bytes != @sizeOf(linux.fd_t) or n != 1 or payload[0] != 'T' or
        (msg.msg_flags & (linux.MSG.CTRUNC | linux.MSG.TRUNC)) != 0)
    {
        for (0..count) |i| {
            var descriptor: linux.fd_t = undefined;
            @memcpy(std.mem.asBytes(&descriptor), control[offset + i * @sizeOf(linux.fd_t) ..][0..@sizeOf(linux.fd_t)]);
            _ = linux.close(descriptor);
        }

        return error.ReceiveFailed;
    }

    var master: linux.fd_t = undefined;
    @memcpy(std.mem.asBytes(&master), control[offset..][0..@sizeOf(linux.fd_t)]);

    var term: linux.termios = undefined;
    if (linux.errno(linux.tcgetattr(master, &term)) != .SUCCESS) {
        _ = linux.close(master);

        return error.ReceiveFailed;
    }

    return master;
}

/// Query the host terminal dimensions. Non-TTY output defaults to 24x80.
pub fn hostWindowSize() WindowSize {
    for ([_]linux.fd_t{ 0, 1, 2 }) |fd| {
        var ws = std.mem.zeroes(c.struct_winsize);
        const rc = linux.syscall3(.ioctl, @intCast(fd), c.TIOCGWINSZ, @intFromPtr(&ws));

        if (rc == 0 and ws.ws_row != 0 and ws.ws_col != 0)
            return .{ .rows = ws.ws_row, .cols = ws.ws_col };
    }

    return .{};
}

pub fn resizeMaster(master: linux.fd_t, size: WindowSize) TerminalError!void {
    var ws = std.mem.zeroes(c.struct_winsize);

    ws.ws_row = size.rows;
    ws.ws_col = size.cols;
    _ = try ioctl(master, c.TIOCSWINSZ, @intFromPtr(&ws), error.SizeFailed);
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

    if (linux.errno(sys.fstatfs(proc, &fs)) != .SUCCESS or fs.f_type != proc_magic)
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
fn ioctl(fd: linux.fd_t, request: usize, arg: usize, err: TerminalError) TerminalError!usize {
    const rc = linux.syscall3(.ioctl, @intCast(fd), request, arg);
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

    _ = try ioctl(pair.master, c.TIOCSPTLCK, @intFromPtr(&unlocked), error.PtyUnlockFailed);
    pair.slave = @intCast(try ioctl(pair.master, tiocgptpeer, sys.openBits(.{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }), error.PtyPeerFailed));
    try sendPtyMaster(channel[0], pair.master, 1000);
    const fd = (try receivePtyMaster(channel[1])) orelse return error.TestMissingPty;

    defer _ = linux.close(fd);

    _ = linux.close(pair.master);
    pair.master = -1;
    try resizeMaster(fd, .{ .rows = 31, .cols = 97 });
    var ws = std.mem.zeroes(c.struct_winsize);

    _ = try ioctl(pair.slave, c.TIOCGWINSZ, @intFromPtr(&ws), error.SizeFailed);
    try std.testing.expectEqual(@as(u16, 31), ws.ws_row);
    try std.testing.expectEqual(@as(u16, 97), ws.ws_col);

    const text = "thorcon-pty";

    try std.testing.expectEqual(text.len, linux.write(pair.slave, text.ptr, text.len));
    var pfd: linux.pollfd = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };

    try std.testing.expectEqual(1, linux.poll(@ptrCast(&pfd), 1, 1000));
    var received: [64]u8 = undefined;
    const n = linux.read(fd, @ptrCast(&received), received.len);

    try std.testing.expectEqual(text.len, n);
    try std.testing.expectEqualStrings(text, received[0..n]);
}
