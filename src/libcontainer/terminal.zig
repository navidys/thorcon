// Linux OCI console handoff (Zig 0.17.1, link libc).
// A host-side manager listens on a Unix stream socket and receives one
// PTY master via SCM_RIGHTS. It must retain and drain that master.
const std = @import("std");
const linux = std.os.linux;

const c = @import("linux_c");

// Avoid glibc's transparent-union sockaddr translation in translate-c.
const libc = struct {
    extern "c" fn connect(fd: c_int, addr: *const c.struct_sockaddr_un, len: c.socklen_t) c_int;
};

pub const WindowSize = struct {
    rows: u16 = 24,
    cols: u16 = 80,
};

pub const Owner = struct {
    uid: c.uid_t,
    gid: c.gid_t,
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

    const fd: c_int = @intCast(raw);

    defer _ = c.close(fd);

    var socket = try ChildConsole.connect(path, .{}, timeout_ms);

    defer socket.deinit();
    try socket.sendDescriptor(fd, 'P');
}

pub const ChildConsole = struct {
    fd: c_int,
    size: WindowSize,
    timeout_ms: u32,

    /// Connect in the host mount namespace, before creating the child.
    pub fn connect(path: []const u8, size: WindowSize, timeout_ms: u32) TerminalError!ChildConsole {
        try validateSocketPath(path);
        const deadline = try Deadline.init(timeout_ms);
        const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM | c.SOCK_CLOEXEC | c.SOCK_NONBLOCK, 0);

        if (fd < 0) return failed("socket(AF_UNIX)", error.SocketFailed);
        errdefer _ = c.close(fd);

        var addr = std.mem.zeroes(c.struct_sockaddr_un);

        addr.sun_family = c.AF_UNIX;
        @memcpy(std.mem.asBytes(&addr.sun_path)[0..path.len], path);
        const len: c.socklen_t = @intCast(@offsetOf(c.struct_sockaddr_un, "sun_path") + path.len + 1);

        if (libc.connect(fd, &addr, len) != 0) {
            const err = std.c._errno().*;

            if (err != c.EINPROGRESS)
                return failed("connect(AF_UNIX)", error.ConnectFailed);

            try waitWritable(fd, deadline);
            var so_error: c_int = 0;
            var optlen: c.socklen_t = @sizeOf(c_int);

            if (c.getsockopt(fd, c.SOL_SOCKET, c.SO_ERROR, &so_error, &optlen) != 0)
                return failed("getsockopt(SO_ERROR)", error.ConnectFailed);

            if (so_error != 0) {
                std.log.err("connect(AF_UNIX): errno={d}", .{so_error});

                return error.ConnectFailed;
            }
        }

        return .{ .fd = fd, .size = size, .timeout_ms = timeout_ms };
    }

    /// Called independently in parent and child; closes only that copy.
    pub fn deinit(self: *ChildConsole) void {
        if (self.fd >= 0) {
            _ = c.close(self.fd);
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

    fn sendDescriptor(self: *ChildConsole, descriptor: c_int, tag: u8) TerminalError!void {
        // Linux CMSG_ALIGN uses sizeof(size_t), including on x86_64.
        const alignment = @sizeOf(usize);
        const offset = comptime std.mem.alignForward(usize, @sizeOf(c.struct_cmsghdr), alignment);
        const control_size = comptime (offset + std.mem.alignForward(usize, @sizeOf(c_int), alignment));
        var control: [control_size]u8 align(@alignOf(c.struct_cmsghdr)) = @splat(0);
        const header: *c.struct_cmsghdr = @ptrCast(&control);

        header.cmsg_len = offset + @sizeOf(c_int);
        header.cmsg_level = c.SOL_SOCKET;
        header.cmsg_type = c.SCM_RIGHTS;
        @memcpy(control[offset..][0..@sizeOf(c_int)], std.mem.asBytes(&descriptor));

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
            const n = c.sendmsg(self.fd, &message, c.MSG_NOSIGNAL);

            if (n == 1) return;

            if (n < 0) {
                const err = std.c._errno().*;

                if (err == c.EINTR or err == c.EAGAIN) continue;

                return failed("sendmsg(SCM_RIGHTS)", error.SendFailed);
            }

            return error.SendFailed;
        }
    }
};

/// Allocate a new PTY in the CURRENT root/mount namespace. For exec,
/// call only after entering the target root. The pair never bind-mounts
/// /dev/console, and the master never becomes a workload descriptor.
pub const PtyPair = struct {
    master: c_int = -1,
    slave: c_int = -1,

    pub fn open(owner: Owner, size: WindowSize, forbidden_dev: ?u64) TerminalError!PtyPair {
        var pair: PtyPair = .{};

        errdefer pair.deinit();

        pair.master = c.open("/dev/pts/ptmx", c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC | c.O_NOFOLLOW);

        if (pair.master < 0)
            return failed("open(/dev/pts/ptmx)", error.OpenPtyFailed);

        var fs: c.struct_statfs = undefined;

        if (c.fstatfs(pair.master, &fs) != 0)
            return failed("fstatfs(devpts)", error.InvalidDevpts);

        if (fs.f_type != devpts_magic)
            return error.InvalidDevpts;

        // Extra safeguard for exec: reject the host's devpts instance.
        if (forbidden_dev) |device| {
            var info: c.struct_stat = undefined;

            if (c.fstat(pair.master, &info) != 0)
                return failed("fstat(ptmx)", error.InvalidDevpts);

            if (@as(u64, @intCast(info.st_dev)) == device)
                return error.SharedDevpts;
        }

        var unlocked: c_int = 0;

        _ = try ioctl(pair.master, c.TIOCSPTLCK, @intFromPtr(&unlocked), error.PtyUnlockFailed);
        pair.slave = @intCast(try ioctl(pair.master, tiocgptpeer, @intCast(c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC), error.PtyPeerFailed));

        if (c.fchown(pair.slave, owner.uid, owner.gid) != 0)
            return failed("fchown(pty slave)", error.OwnerFailed);

        if (c.fchmod(pair.slave, 0o620) != 0)
            return failed("fchmod(pty slave)", error.OwnerFailed);

        try resizeMaster(pair.master, size);

        return pair;
    }

    pub fn attachControllingTerminal(self: *const PtyPair) TerminalError!void {
        // For exec, run in the final workload child (not its supervisor).
        if (c.getsid(0) != c.getpid() and c.setsid() < 0)
            return failed("setsid", error.SessionFailed);

        _ = try ioctl(self.slave, c.TIOCSCTTY, 0, error.SessionFailed);

        if (c.tcsetpgrp(self.slave, c.getpgrp()) != 0)
            return failed("tcsetpgrp(pty slave)", error.SessionFailed);
    }

    pub fn redirectStdio(self: *const PtyPair) TerminalError!void {
        for ([_]c_int{ 0, 1, 2 }) |fd| {
            if (c.dup2(self.slave, fd) < 0)
                return failed("dup2(pty)", error.StdioFailed);
        }
    }

    pub fn deinit(self: *PtyPair) void {
        if (self.master >= 0) _ = c.close(self.master);

        if (self.slave >= 0) _ = c.close(self.slave);
        self.master = -1;
        self.slave = -1;
    }
};

/// Host-side devpts filesystem device. Compare after entering the
/// container to avoid accidentally allocating a PTY in the host instance.
pub fn hostDevptsDevice() TerminalError!u64 {
    var info: c.struct_stat = undefined;

    if (c.stat("/dev/pts/ptmx", &info) != 0)
        return failed("stat(host devpts)", error.InvalidDevpts);

    return @intCast(info.st_dev);
}

/// Use the same fd-passing protocol as create's external console socket.
/// Ownership of the socket and master remains with the caller.
pub fn sendPtyMaster(socket_fd: c_int, master: c_int, timeout_ms: u32) TerminalError!void {
    var handoff = ChildConsole{ .fd = socket_fd, .size = .{}, .timeout_ms = timeout_ms };

    try handoff.sendDescriptor(master, 'T');
}

/// Host-side receive on the trusted internal Unix socketpair. Returns
/// null on EOF, WouldBlock if not yet ready. Received fd is CLOEXEC.
pub fn receivePtyMaster(socket_fd: c_int) TerminalError!?c_int {
    const alignment = @sizeOf(usize);
    const offset = comptime std.mem.alignForward(usize, @sizeOf(c.struct_cmsghdr), alignment);
    const capacity = 4 * @sizeOf(c_int);
    const control_size = comptime (offset + std.mem.alignForward(usize, capacity, alignment));
    var control: [control_size]u8 align(@alignOf(c.struct_cmsghdr)) = @splat(0);
    var payload: [1]u8 = undefined;
    var iov: c.struct_iovec = .{ .iov_base = &payload, .iov_len = payload.len };
    var msg = std.mem.zeroes(c.struct_msghdr);

    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = &control;
    msg.msg_controllen = control.len;

    const n = c.recvmsg(socket_fd, &msg, c.MSG_CMSG_CLOEXEC | c.MSG_DONTWAIT);

    if (n < 0) {
        const err = std.c._errno().*;

        if (err == c.EINTR or err == c.EAGAIN)
            return error.WouldBlock;

        return failed("recvmsg(pty master)", error.ReceiveFailed);
    }

    if (n == 0) return null;

    if (msg.msg_controllen < offset)
        return error.ReceiveFailed;

    // The internal peer sends exactly one SCM_RIGHTS control message.
    // Close all returned descriptors if a malformed message is observed.
    const header: *const c.struct_cmsghdr = @ptrCast(&control);

    if (header.cmsg_level != c.SOL_SOCKET or header.cmsg_type != c.SCM_RIGHTS or
        header.cmsg_len < offset or header.cmsg_len > msg.msg_controllen)
        return error.ReceiveFailed;
    const bytes = header.cmsg_len - offset;
    const count = bytes / @sizeOf(c_int);

    if (count != 1 or bytes != @sizeOf(c_int) or n != 1 or payload[0] != 'T' or
        (msg.msg_flags & (c.MSG_CTRUNC | c.MSG_TRUNC)) != 0)
    {
        for (0..count) |i| {
            var descriptor: c_int = undefined;
            @memcpy(std.mem.asBytes(&descriptor), control[offset + i * @sizeOf(c_int) ..][0..@sizeOf(c_int)]);
            _ = c.close(descriptor);
        }

        return error.ReceiveFailed;
    }

    var master: c_int = undefined;
    @memcpy(std.mem.asBytes(&master), control[offset..][0..@sizeOf(c_int)]);

    if (c.isatty(master) != 1) {
        _ = c.close(master);

        return error.ReceiveFailed;
    }

    return master;
}

/// Query the host terminal dimensions. Non-TTY output defaults to 24x80.
pub fn hostWindowSize() WindowSize {
    for ([_]c_int{ 0, 1, 2 }) |fd| {
        var ws = std.mem.zeroes(c.struct_winsize);
        const rc = linux.syscall3(.ioctl, @intCast(fd), c.TIOCGWINSZ, @intFromPtr(&ws));

        if (rc == 0 and ws.ws_row != 0 and ws.ws_col != 0)
            return .{ .rows = ws.ws_row, .cols = ws.ws_col };
    }

    return .{};
}

pub fn resizeMaster(master: c_int, size: WindowSize) TerminalError!void {
    var ws = std.mem.zeroes(c.struct_winsize);

    ws.ws_row = size.rows;
    ws.ws_col = size.cols;
    _ = try ioctl(master, c.TIOCSWINSZ, @intFromPtr(&ws), error.SizeFailed);
}

/// Raw mode belongs to the HOST terminal only. The isolated slave has
/// its own cooked line discipline, so Ctrl-C and Ctrl-Z reach the actual
/// container foreground process group. Restore on ordinary/error exits.
pub const RawTerminal = struct {
    saved: ?c.struct_termios = null,

    pub fn activate(self: *RawTerminal) TerminalError!void {
        if (self.saved != null) return;
        var current: c.struct_termios = undefined;

        if (c.tcgetattr(0, &current) != 0)
            return failed("tcgetattr(host stdin)", error.HostTerminalFailed);

        // Do not put a background host job into raw mode.
        const foreground = c.tcgetpgrp(0);

        if (foreground >= 0 and foreground != c.getpgrp())
            return error.HostTerminalFailed;

        var raw = current;
        c.cfmakeraw(&raw);

        while (c.tcsetattr(0, c.TCSANOW, &raw) != 0) {
            if (std.c._errno().* == c.EINTR) continue;

            return failed("tcsetattr(raw)", error.HostTerminalFailed);
        }
        self.saved = current;
    }

    pub fn deinit(self: *RawTerminal) void {
        if (self.saved) |*current| {
            while (c.tcsetattr(0, c.TCSANOW, current) != 0) {
                if (std.c._errno().* == c.EINTR) continue;
                std.log.warn("could not restore host terminal: errno={d}", .{std.c._errno().*});

                break;
            }
        }
        self.saved = null;
    }
};

fn bindConsole(slave: c_int) TerminalError!void {
    // Require procfs, because the bind uses pinned descriptor paths.
    const proc = c.open("/proc/self/fd", c.O_PATH | c.O_DIRECTORY | c.O_CLOEXEC);

    if (proc < 0)
        return failed("open(/proc/self/fd)", error.ConsoleMountFailed);

    defer _ = c.close(proc);

    var fs: c.struct_statfs = undefined;

    if (c.fstatfs(proc, &fs) != 0 or fs.f_type != proc_magic)
        return error.ConsoleMountFailed;

    var target = c.open("/dev/console", c.O_PATH | c.O_NOFOLLOW | c.O_CLOEXEC);

    if (target < 0 and std.c._errno().* == c.ENOENT) {
        const created = c.open("/dev/console", c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_NOFOLLOW | c.O_CLOEXEC, @as(c.mode_t, 0o600));

        if (created < 0)
            return failed("create /dev/console", error.InvalidConsoleTarget);

        _ = c.close(created);
        target = c.open("/dev/console", c.O_PATH | c.O_NOFOLLOW | c.O_CLOEXEC);
    }

    if (target < 0)
        return failed("open /dev/console", error.InvalidConsoleTarget);

    defer _ = c.close(target);

    var info: c.struct_stat = undefined;

    if (c.fstat(target, &info) != 0)
        return failed("fstat(/dev/console)", error.InvalidConsoleTarget);

    const kind = info.st_mode & c.S_IFMT;

    if (kind != c.S_IFREG and kind != c.S_IFCHR)
        return error.InvalidConsoleTarget;

    var source_buf: [64]u8 = undefined;
    var dest_buf: [64]u8 = undefined;
    const source = std.fmt.bufPrintSentinel(&source_buf, "/proc/self/fd/{d}", .{slave}, 0) catch
        return error.ConsoleMountFailed;
    const dest = std.fmt.bufPrintSentinel(&dest_buf, "/proc/self/fd/{d}", .{target}, 0) catch
        return error.ConsoleMountFailed;

    if (c.mount(source.ptr, dest.ptr, null, c.MS_BIND, null) != 0)
        return failed("bind mount /dev/console", error.ConsoleMountFailed);
}

// Use raw Linux ioctl to avoid C variadic parameter translation issues.
fn ioctl(fd: c_int, request: usize, arg: usize, err: TerminalError) TerminalError!usize {
    const rc = linux.syscall3(.ioctl, @intCast(fd), request, arg);
    const signed: isize = @bitCast(rc);

    if (signed < 0 and signed >= -4095) {
        std.log.err("ioctl(0x{x}) failed: errno={d}", .{ request, -signed });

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
        var ts: c.struct_timespec = undefined;

        if (c.clock_gettime(c.CLOCK_MONOTONIC, &ts) != 0)
            return failed("clock_gettime", error.ClockFailed);

        return @as(i64, ts.tv_sec) * 1000 + @divTrunc(@as(i64, ts.tv_nsec), 1_000_000);
    }
};

fn waitWritable(fd: c_int, deadline: Deadline) TerminalError!void {
    while (true) {
        const remaining = deadline.end_ms - try Deadline.nowMs();

        if (remaining <= 0)
            return error.Timeout;

        var pfd: c.struct_pollfd = .{ .fd = fd, .events = c.POLLOUT, .revents = 0 };
        const timeout: c_int = @intCast(@min(remaining, std.math.maxInt(c_int)));
        const n = c.poll(&pfd, 1, timeout);

        if (n > 0) {
            if ((pfd.revents & c.POLLNVAL) != 0)
                return error.PollFailed;

            // On HUP/ERR, sendmsg/getsockopt reports the actual error.
            if ((pfd.revents & (c.POLLOUT | c.POLLERR | c.POLLHUP)) != 0)
                return;

            continue;
        }

        if (n == 0) continue;

        if (std.c._errno().* == c.EINTR) continue;

        return failed("poll(AF_UNIX)", error.PollFailed);
    }
}

fn failed(operation: []const u8, err: TerminalError) TerminalError {
    const errno_value = std.c._errno().*;
    std.log.err("{s} failed: errno={d}", .{ operation, errno_value });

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
    var channel: [2]c_int = undefined;

    if (c.socketpair(c.AF_UNIX, c.SOCK_SEQPACKET | c.SOCK_CLOEXEC, 0, &channel) != 0)
        return error.TestSocketFailed;

    defer _ = c.close(channel[0]);
    defer _ = c.close(channel[1]);

    // The host may expose only /dev/ptmx to unprivileged users. Allocate
    // a real pair without requiring a container's private devpts mount.
    var pair: PtyPair = .{};

    defer pair.deinit();
    pair.master = c.open("/dev/ptmx", c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC);

    if (pair.master < 0)
        return error.OpenPtyFailed;

    var unlocked: c_int = 0;

    _ = try ioctl(pair.master, c.TIOCSPTLCK, @intFromPtr(&unlocked), error.PtyUnlockFailed);
    pair.slave = @intCast(try ioctl(pair.master, tiocgptpeer, @intCast(c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC), error.PtyPeerFailed));
    try sendPtyMaster(channel[0], pair.master, 1000);
    const fd = (try receivePtyMaster(channel[1])) orelse return error.TestMissingPty;

    defer _ = c.close(fd);

    _ = c.close(pair.master);
    pair.master = -1;
    try resizeMaster(fd, .{ .rows = 31, .cols = 97 });
    var ws = std.mem.zeroes(c.struct_winsize);

    _ = try ioctl(pair.slave, c.TIOCGWINSZ, @intFromPtr(&ws), error.SizeFailed);
    try std.testing.expectEqual(@as(u16, 31), ws.ws_row);
    try std.testing.expectEqual(@as(u16, 97), ws.ws_col);

    const text = "thorcon-pty";

    try std.testing.expectEqual(@as(isize, text.len), c.write(pair.slave, text.ptr, text.len));
    var pfd: c.struct_pollfd = .{ .fd = fd, .events = c.POLLIN, .revents = 0 };

    try std.testing.expect(c.poll(&pfd, 1, 1000) == 1);
    var received: [64]u8 = undefined;
    const n = c.read(fd, &received, received.len);

    try std.testing.expect(n > 0);
    try std.testing.expectEqualStrings(text, received[0..@intCast(n)]);
}
