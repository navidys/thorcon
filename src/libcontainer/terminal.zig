// Linux OCI console handoff (Zig 0.16.x, link libc).
// A host-side manager listens on a Unix stream socket and receives one
// PTY master via SCM_RIGHTS. It must retain and drain that master.
const std = @import("std");
const linux = std.os.linux;

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("fcntl.h");
    @cInclude("errno.h");
    @cInclude("sys/socket.h");
    @cInclude("sys/un.h");
    @cInclude("sys/stat.h");
    @cInclude("sys/vfs.h");
    @cInclude("sys/mount.h");
    @cInclude("sys/ioctl.h");
    @cInclude("poll.h");
    @cInclude("time.h");
});

// Avoid glibc's transparent-union sockaddr translation in @cImport.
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

pub const ChildConsole = struct {
    fd: c_int,
    size: WindowSize,
    timeout_ms: u32,

    /// Connect in the host mount namespace, before creating the child.
    pub fn connect(path: []const u8, size: WindowSize, timeout_ms: u32) TerminalError!ChildConsole {
        try validateSocketPath(path);
        const deadline = try Deadline.init(timeout_ms);
        const fd = c.socket(c.AF_UNIX, c.SOCK_STREAM | c.SOCK_CLOEXEC | c.SOCK_NONBLOCK, 0);
        if (fd < 0) return failed("socket(console)", error.SocketFailed);
        errdefer _ = c.close(fd);

        var addr = std.mem.zeroes(c.struct_sockaddr_un);
        addr.sun_family = c.AF_UNIX;
        @memcpy(std.mem.asBytes(&addr.sun_path)[0..path.len], path);
        const len: c.socklen_t = @intCast(@offsetOf(c.struct_sockaddr_un, "sun_path") + path.len + 1);

        if (libc.connect(fd, &addr, len) != 0) {
            const err = std.c._errno().*;
            if (err != c.EINPROGRESS)
                return failed("connect(console)", error.ConnectFailed);
            try waitWritable(fd, deadline);
            var so_error: c_int = 0;
            var optlen: c.socklen_t = @sizeOf(c_int);
            if (c.getsockopt(fd, c.SOL_SOCKET, c.SO_ERROR, &so_error, &optlen) != 0)
                return failed("getsockopt(SO_ERROR)", error.ConnectFailed);
            if (so_error != 0) {
                std.log.err("connect(console): errno={d}", .{so_error});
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

    /// Child only, AFTER pivot_root and BEFORE dropping privileges.
    /// Requires a private devpts instance and a private /dev mount.
    pub fn prepareInChild(self: *ChildConsole, owner: Owner) TerminalError!void {
        defer self.deinit();

        // Open the container's devpts allocator explicitly. Never open
        // the host /dev/ptmx or use a host-generated slave pathname.
        const master = c.open("/dev/pts/ptmx", c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC | c.O_NOFOLLOW);
        if (master < 0) return failed("open(/dev/pts/ptmx)", error.OpenPtyFailed);
        defer _ = c.close(master);

        var fs: c.struct_statfs = undefined;
        if (c.fstatfs(master, &fs) != 0)
            return failed("fstatfs(devpts)", error.InvalidDevpts);
        if (fs.f_type != devpts_magic) return error.InvalidDevpts;

        // Unlock the slave and obtain it directly from the kernel.
        var unlocked: c_int = 0;
        _ = try ioctl(master, c.TIOCSPTLCK, @intFromPtr(&unlocked), error.PtyUnlockFailed);
        const slave: c_int = @intCast(try ioctl(master, tiocgptpeer, @intCast(c.O_RDWR | c.O_NOCTTY | c.O_CLOEXEC), error.PtyPeerFailed));
        defer _ = c.close(slave);

        if (c.fchown(slave, owner.uid, owner.gid) != 0)
            return failed("fchown(pty slave)", error.OwnerFailed);
        if (c.fchmod(slave, 0o620) != 0)
            return failed("fchmod(pty slave)", error.OwnerFailed);

        try bindConsole(slave);

        // Detached runtime may already have called setsid().
        if (c.getsid(0) != c.getpid() and c.setsid() < 0)
            return failed("setsid", error.SessionFailed);
        _ = try ioctl(slave, c.TIOCSCTTY, 0, error.SessionFailed);

        var winsize = std.mem.zeroes(c.struct_winsize);
        winsize.ws_row = self.size.rows;
        winsize.ws_col = self.size.cols;
        _ = try ioctl(slave, c.TIOCSWINSZ, @intFromPtr(&winsize), error.SizeFailed);

        // Send while privileged and before redirecting diagnostics.
        try self.sendMaster(master);

        for ([_]c_int{ 0, 1, 2 }) |fd| {
            if (c.dup2(slave, fd) < 0) return failed("dup2(pty)", error.StdioFailed);
        }
        // The runtime validates that all three stdio FDs exist before
        // allocation, so master/slave cannot alias any of 0, 1, 2.
    }

    fn sendMaster(self: *ChildConsole, master: c_int) TerminalError!void {
        // Linux CMSG_ALIGN uses sizeof(size_t), including on x86_64.
        const alignment = @sizeOf(usize);
        const offset = comptime std.mem.alignForward(
            usize,
            @sizeOf(c.struct_cmsghdr),
            alignment,
        );

        const control_size = comptime (offset + std.mem.alignForward(
            usize,
            @sizeOf(c_int),
            alignment,
        ));

        var control: [control_size]u8 align(@alignOf(c.struct_cmsghdr)) = @splat(0);

        const header: *c.struct_cmsghdr = @ptrCast(&control);

        header.cmsg_len = offset + @sizeOf(c_int);
        header.cmsg_level = c.SOL_SOCKET;
        header.cmsg_type = c.SCM_RIGHTS;
        @memcpy(control[offset..][0..@sizeOf(c_int)], std.mem.asBytes(&master));

        // A stream ancillary message must include at least one data byte.
        var payload = [_]u8{'T'};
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

fn bindConsole(slave: c_int) TerminalError!void {
    // Require procfs, because the bind uses pinned descriptor paths.
    const proc = c.open("/proc/self/fd", c.O_PATH | c.O_DIRECTORY | c.O_CLOEXEC);
    if (proc < 0) return failed("open(/proc/self/fd)", error.ConsoleMountFailed);
    defer _ = c.close(proc);
    var fs: c.struct_statfs = undefined;
    if (c.fstatfs(proc, &fs) != 0 or fs.f_type != proc_magic)
        return error.ConsoleMountFailed;

    var target = c.open("/dev/console", c.O_PATH | c.O_NOFOLLOW | c.O_CLOEXEC);
    if (target < 0 and std.c._errno().* == c.ENOENT) {
        const created = c.open("/dev/console", c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_NOFOLLOW | c.O_CLOEXEC, @as(c.mode_t, 0o600));
        if (created < 0) return failed("create /dev/console", error.InvalidConsoleTarget);
        _ = c.close(created);
        target = c.open("/dev/console", c.O_PATH | c.O_NOFOLLOW | c.O_CLOEXEC);
    }
    if (target < 0) return failed("open /dev/console", error.InvalidConsoleTarget);
    defer _ = c.close(target);

    var info: c.struct_stat = undefined;
    if (c.fstat(target, &info) != 0)
        return failed("fstat(/dev/console)", error.InvalidConsoleTarget);
    const kind = info.st_mode & c.S_IFMT;
    if (kind != c.S_IFREG and kind != c.S_IFCHR)
        return error.InvalidConsoleTarget;

    var source_buf: [64]u8 = undefined;
    var dest_buf: [64]u8 = undefined;
    const source = std.fmt.bufPrintZ(&source_buf, "/proc/self/fd/{d}", .{slave}) catch
        return error.ConsoleMountFailed;
    const dest = std.fmt.bufPrintZ(&dest_buf, "/proc/self/fd/{d}", .{target}) catch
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
        if (remaining <= 0) return error.Timeout;
        var pfd: c.struct_pollfd = .{ .fd = fd, .events = c.POLLOUT, .revents = 0 };
        const timeout: c_int = @intCast(@min(remaining, std.math.maxInt(c_int)));
        const n = c.poll(&pfd, 1, timeout);
        if (n > 0) {
            if ((pfd.revents & c.POLLNVAL) != 0) return error.PollFailed;
            // On HUP/ERR, sendmsg/getsockopt reports the actual error.
            if ((pfd.revents & (c.POLLOUT | c.POLLERR | c.POLLHUP)) != 0) return;
            continue;
        }
        if (n == 0) continue;
        if (std.c._errno().* == c.EINTR) continue;
        return failed("poll(console)", error.PollFailed);
    }
}

fn failed(operation: []const u8, err: TerminalError) TerminalError {
    const errno_value = std.c._errno().*;
    std.log.err("{s} failed: errno={d}", .{ operation, errno_value });
    return err;
}

test "console socket pathname validation" {
    try validateSocketPath("/run/thorcon/console.sock");
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath(""));
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath("relative.sock"));
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath("/run/a\x00b"));
    try std.testing.expectError(error.InvalidConsoleSocket, validateSocketPath("/" ++ ("a" ** 107)));
}
