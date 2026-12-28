// Thorcon two-phase create/start synchronization.
// Linux, Zig 0.17.1; link libc (-lc).
//
// Runtime owns state transitions, cancellation, waitpid, and cgroup cleanup.
// Create the start listener in the host BEFORE clone3/pivot_root.
// Its inherited descriptor remains usable after the child's rootfs switch.
const std = @import("std");

const c = @import("linux_c");

// Explicit ABI-equivalent declarations avoid differences in translated
// glibc sockaddr argument unions. These pointers have the same C ABI.
const libc = struct {
    extern "c" fn bind(
        c_int,
        *const c.struct_sockaddr_un,
        c.socklen_t,
    ) c_int;

    extern "c" fn connect(
        c_int,
        *const c.struct_sockaddr_un,
        c.socklen_t,
    ) c_int;

    extern "c" fn accept4(
        c_int,
        ?*c.struct_sockaddr,
        ?*c.socklen_t,
        c_int,
    ) c_int;
};

pub const socket_name = "start.sock";
pub const default_create_timeout_ms: u32 = 30_000;
pub const default_start_timeout_ms: u32 = 30_000;
const peer_timeout_ms: u32 = 5_000;

pub const SyncError = error{
    InvalidPath,
    PathTooLong,
    InvalidDescriptor,
    ClockFailed,
    SocketFailed,
    SocketExists,
    BindFailed,
    ListenFailed,
    ConnectFailed,
    AcceptFailed,
    StartUnavailable,
    StartBusy,
    StartOutcomeUnknown,
    Timeout,
    PollFailed,
    PeerClosed,
    PeerDisconnected,
    ProtocolError,
    SendFailed,
    ReceiveFailed,
    RemoveFailed,
    NotSocket,
};

const Kind = enum(u8) {
    ready = 1,
    create_failed = 2,
    commit = 3,
    start = 4,
    accepted = 5,
    exec_failed = 6,
    missing_process = 7,
    namespaces_ready = 8,
    hooks_done = 9,
    container_hooks_done = 10,
    start_hooks = 11,
    start_hooks_done = 12,
    start_hooks_failed = 13,
};

const Packet = struct {
    kind: Kind,
    detail: i32 = 0,
};

// Fixed wire format: 1 byte message kind + 4 bytes signed detail,
// little endian. SOCK_SEQPACKET preserves message boundaries.
const packet_size = 5;

const Deadline = struct {
    end_ms: ?u64,

    fn init(timeout_ms: ?u32) SyncError!Deadline {
        return .{ .end_ms = if (timeout_ms) |ms|
            (try nowMs()) + @as(u64, ms)
        else
            null };
    }

    fn remaining(self: Deadline) SyncError!c_int {
        const end = self.end_ms orelse return -1;
        const now = try nowMs();

        if (now >= end) return 0;

        return @intCast(@min(end - now, @as(u64, std.math.maxInt(c_int))));
    }

    fn limit(self: Deadline, timeout_ms: u32) SyncError!Deadline {
        const local = (try nowMs()) + @as(u64, timeout_ms);

        return .{ .end_ms = if (self.end_ms) |end|
            @min(end, local)
        else
            local };
    }
};

fn nowMs() SyncError!u64 {
    var ts: c.struct_timespec = undefined;

    if (c.clock_gettime(c.CLOCK_MONOTONIC, &ts) != 0)
        return fail("clock_gettime", std.c._errno().*, error.ClockFailed);

    return @as(u64, @intCast(ts.tv_sec)) * 1000 +
        @as(u64, @intCast(ts.tv_nsec)) / 1_000_000;
}

fn closeFd(fd: *c_int) void {
    if (fd.* >= 0) _ = c.close(fd.*);
    fd.* = -1;
}

pub fn waitReadable(fd: c_int, timeout_ms: u32) SyncError!void {
    try waitEvent(fd, c.POLLIN, try Deadline.init(timeout_ms));
}

fn waitEvent(fd: c_int, events: c_short, deadline: Deadline) SyncError!void {
    if (fd < 0)
        return error.InvalidDescriptor;

    while (true) {
        var pfd: c.struct_pollfd = .{ .fd = fd, .events = events, .revents = 0 };
        const timeout = try deadline.remaining();

        if (timeout == 0)
            return error.Timeout;

        const rc = c.poll(&pfd, 1, timeout);

        if (rc < 0) {
            const err = std.c._errno().*;

            if (err == c.EINTR) continue;

            return fail("poll sync socket", err, error.PollFailed);
        }

        if (rc == 0) continue;

        if ((pfd.revents & @as(c_short, c.POLLNVAL)) != 0)
            return error.InvalidDescriptor;

        // Read/write once on HUP/ERR to expose EOF or the real errno.
        if ((pfd.revents & (events | @as(c_short, c.POLLHUP) | @as(c_short, c.POLLERR))) != 0)
            return;
    }
}

fn sendPacket(fd: c_int, packet: Packet, deadline: Deadline) SyncError!void {
    var bytes: [packet_size]u8 = undefined;

    bytes[0] = @backingInt(packet.kind);
    std.mem.writeInt(i32, bytes[1..5], packet.detail, .little);

    while (true) {
        try waitEvent(fd, @as(c_short, c.POLLOUT), deadline);
        const n = c.send(fd, &bytes, bytes.len, c.MSG_NOSIGNAL);

        if (n < 0) {
            const err = std.c._errno().*;

            if (err == c.EINTR or err == c.EAGAIN or err == c.EWOULDBLOCK)
                continue;

            if (err == c.EPIPE or err == c.ECONNRESET or err == c.ENOTCONN)
                return error.PeerDisconnected;

            return fail("send sync packet", err, error.SendFailed);
        }

        if (n != packet_size)
            return error.ProtocolError;

        return;
    }
}

fn recvPacket(fd: c_int, deadline: Deadline) SyncError!?Packet {
    var bytes: [packet_size]u8 = undefined;

    while (true) {
        try waitEvent(fd, @as(c_short, c.POLLIN), deadline);
        // MSG_TRUNC detects messages exceeding the expected packet size.
        const n = c.recv(fd, &bytes, bytes.len, c.MSG_TRUNC);

        if (n < 0) {
            const err = std.c._errno().*;

            if (err == c.EINTR or err == c.EAGAIN or err == c.EWOULDBLOCK)
                continue;

            if (err == c.ECONNRESET or err == c.ENOTCONN)
                return error.PeerDisconnected;

            return fail("recv sync packet", err, error.ReceiveFailed);
        }

        if (n == 0) return null;

        if (n != packet_size)
            return error.ProtocolError;

        const kind: Kind = switch (bytes[0]) {
            1 => .ready,
            2 => .create_failed,
            3 => .commit,
            4 => .start,
            5 => .accepted,
            6 => .exec_failed,
            7 => .missing_process,
            8 => .namespaces_ready,
            9 => .hooks_done,
            10 => .container_hooks_done,
            11 => .start_hooks,
            12 => .start_hooks_done,
            13 => .start_hooks_failed,
            else => return error.ProtocolError,
        };
        const detail = std.mem.readInt(i32, bytes[1..5], .little);

        if (kind != .create_failed and kind != .exec_failed and kind != .hooks_done and kind != .commit and detail != 0)
            return error.ProtocolError;

        return .{ .kind = kind, .detail = detail };
    }
}

// --------------------------------------------------------------------
// Phase 1: create readiness and commit.
// This is separate from namespace.createPaused()'s cgroup release gate.
// --------------------------------------------------------------------

pub const ReadyResult = union(enum) {
    ready: void,
    failed: i32, // child-provided setup stage or error code
};

pub const ReadyPair = struct {
    parent_fd: c_int,
    child_fd: c_int,

    pub fn init() SyncError!ReadyPair {
        var fds: [2]c_int = undefined;

        if (c.socketpair(c.AF_UNIX, c.SOCK_SEQPACKET | c.SOCK_CLOEXEC | c.SOCK_NONBLOCK, 0, &fds) != 0)
            return fail("socketpair readiness", std.c._errno().*, error.SocketFailed);

        return .{ .parent_fd = fds[0], .child_fd = fds[1] };
    }

    // Call immediately in the appropriate clone3 branch.
    pub fn parentCloseChild(self: *ReadyPair) void {
        closeFd(&self.child_fd);
    }

    pub fn childCloseParent(self: *ReadyPair) void {
        closeFd(&self.parent_fd);
    }

    pub fn deinit(self: *ReadyPair) void {
        closeFd(&self.parent_fd);
        closeFd(&self.child_fd);
    }

    // Each hook has its own optional timeout. EOF also releases init
    // if the runtime exits while executing a hook.
    pub fn waitForHooks(self: *const ReadyPair) SyncError!c_int {
        try sendPacket(self.child_fd, .{ .kind = .namespaces_ready }, try Deadline.init(peer_timeout_ms));
        const packet = (try recvPacket(self.child_fd, try Deadline.init(null))) orelse return error.PeerClosed;

        if (packet.kind != .hooks_done or packet.detail <= 0)
            return error.ProtocolError;

        return packet.detail;
    }

    pub fn waitForNamespaces(self: *const ReadyPair, timeout_ms: u32) SyncError!void {
        const packet = (try recvPacket(self.parent_fd, try Deadline.init(timeout_ms))) orelse return error.PeerClosed;

        if (packet.kind != .namespaces_ready)
            return error.ProtocolError;
    }

    pub fn finishHooks(self: *const ReadyPair, pid: c_int) SyncError!void {
        try sendPacket(self.parent_fd, .{ .kind = .hooks_done, .detail = pid }, try Deadline.init(peer_timeout_ms));
    }

    pub fn containerHooksDone(self: *const ReadyPair) SyncError!void {
        try sendPacket(self.child_fd, .{ .kind = .container_hooks_done }, try Deadline.init(peer_timeout_ms));
    }

    pub fn waitContainerHooks(self: *const ReadyPair) !void {
        const packet = (try recvPacket(self.parent_fd, try Deadline.init(null))) orelse return error.PeerClosed;

        if (packet.kind == .create_failed)
            return error.CreateContainerHookFailed;

        if (packet.kind != .container_hooks_done)
            return error.ProtocolError;
    }

    // Parent: wait for namespaces/rootfs/security preparation.
    // On timeout or failure, runtime must cancel and reap the child.
    pub fn waitReady(self: *const ReadyPair, timeout_ms: u32) SyncError!ReadyResult {
        const deadline = try Deadline.init(timeout_ms);
        const packet = (try recvPacket(self.parent_fd, deadline)) orelse
            return error.PeerClosed;
        return switch (packet.kind) {
            .ready => .{ .ready = {} },
            .create_failed => .{ .failed = packet.detail },
            else => error.ProtocolError,
        };
    }

    // Parent: call only AFTER persisting state=created successfully.
    pub fn commit(self: *const ReadyPair, timeout_ms: u32, pid: c_int) SyncError!void {
        try sendPacket(self.parent_fd, .{ .kind = .commit, .detail = pid }, try Deadline.init(timeout_ms));
    }

    // Child: report failure before exiting, when possible.
    pub fn reportFailure(self: *const ReadyPair, detail: i32) SyncError!void {
        try sendPacket(self.child_fd, .{ .kind = .create_failed, .detail = detail }, try Deadline.init(peer_timeout_ms));
    }

    // Child: report readiness then wait for the parent to commit its state.
    // EOF means create was aborted; child must exit, not enter the start gate.
    pub fn readyAndWaitCommit(self: *const ReadyPair, timeout_ms: u32) SyncError!u32 {
        const deadline = try Deadline.init(timeout_ms);

        try sendPacket(self.child_fd, .{ .kind = .ready }, deadline);
        const packet = (try recvPacket(self.child_fd, deadline)) orelse
            return error.PeerClosed;

        if (packet.kind != .commit or packet.detail <= 0)
            return error.ProtocolError;

        // PID in the runtime namespace for the startContainer state.
        return @intCast(packet.detail);
    }
};

// --------------------------------------------------------------------
// Phase 2: start gate. Unlike a pipe, its filesystem address can be
// discovered by a later, independent CLI invocation.
// --------------------------------------------------------------------

pub const StartOutcome = union(enum) {
    // ACK was received, then the CLOEXEC status connection closed.
    // This is consistent with successful exec, but a crash/kill after ACK
    // and before exec can also close it. The runtime must check liveness.
    exec_channel_closed: void,
    missing_process: void,
    start_hooks_failed: void,
    exec_failed: i32, // errno captured immediately after failed execve()
};

pub const ExecTicket = struct {
    // This accepted socket is close-on-exec. Do not close or clear CLOEXEC
    // before invoking execve, otherwise the host may see premature EOF.
    fd: c_int,

    pub fn deinit(self: *ExecTicket) void {
        closeFd(&self.fd);
    }

    pub fn beginHooks(self: *ExecTicket) SyncError!void {
        try sendPacket(self.fd, .{ .kind = .start_hooks }, try Deadline.init(peer_timeout_ms));
    }

    pub fn finishHooks(self: *ExecTicket, success: bool) SyncError!void {
        try sendPacket(self.fd, .{ .kind = if (success)
            .start_hooks_done
        else
            .start_hooks_failed }, try Deadline.init(peer_timeout_ms));
    }

    pub fn reportMissingProcess(self: *ExecTicket) SyncError!void {
        defer self.deinit();
        try sendPacket(self.fd, .{ .kind = .missing_process }, try Deadline.init(peer_timeout_ms));
    }

    // Use only on the exec error path, before _exit().
    // No allocations or filesystem access are needed.
    pub fn reportExecFailure(self: *ExecTicket, err: c_int) SyncError!void {
        defer self.deinit();
        try sendPacket(self.fd, .{ .kind = .exec_failed, .detail = err }, try Deadline.init(peer_timeout_ms));
    }
};

pub const StartGate = struct {
    fd: c_int,

    // Must run in the host namespace before clone3/pivot_root.
    // path must be within the runtime's private StateDir (mode 0700).
    // Never unlink an existing address here: that could destroy a live gate.
    pub fn create(path: []const u8) SyncError!StartGate {
        const addr = try makeAddress(path);
        const fd = try makeSocket();

        errdefer _ = c.close(fd);

        if (libc.bind(fd, &addr, addressLength()) != 0) {
            const err = std.c._errno().*;

            if (err == c.EADDRINUSE)
                return error.SocketExists;

            return fail("bind start socket", err, error.BindFailed);
        }

        // Only remove our own, newly bound socket on a listen failure.
        errdefer removeSocket(path) catch {};

        if (c.listen(fd, 8) != 0)
            return fail("listen start socket", std.c._errno().*, error.ListenFailed);

        return .{ .fd = fd };
    }

    // Parent closes its copy after clone3; child retains the listener.
    // Does NOT unlink the socket pathname.
    pub fn deinit(self: *StartGate) void {
        closeFd(&self.fd);
    }

    // Child waits after create readiness/commit and after closing host FDs.
    // null means wait indefinitely for thorcon start. Invalid or disconnected
    // clients are discarded; a peer has at most 5 seconds to send a request.
    // On an accepted start, close the listener (one-shot) and return a ticket.
    pub fn waitForStart(self: *StartGate, timeout_ms: ?u32) SyncError!ExecTicket {
        if (self.fd < 0)
            return error.InvalidDescriptor;

        const deadline = try Deadline.init(timeout_ms);

        while (true) {
            try waitEvent(self.fd, @as(c_short, c.POLLIN), deadline);
            const peer = libc.accept4(
                self.fd,
                null,
                null,
                c.SOCK_CLOEXEC | c.SOCK_NONBLOCK,
            );

            if (peer < 0) {
                const err = std.c._errno().*;

                if (err == c.EINTR or err == c.EAGAIN or err == c.EWOULDBLOCK or
                    err == c.ECONNABORTED) continue;

                return fail("accept start socket", err, error.AcceptFailed);
            }

            var keep_peer = false;

            defer {
                if (!keep_peer) _ = c.close(peer);
            }

            const peer_deadline = try deadline.limit(peer_timeout_ms);
            const packet_or_eof = recvPacket(peer, peer_deadline) catch |err| switch (err) {
                error.Timeout, error.ProtocolError, error.PeerDisconnected => continue,
                else => return err,
            };

            const packet = packet_or_eof orelse continue;

            if (packet.kind != .start) continue;

            // ACK is sent before committing to exec. A client that has already
            // disconnected does not consume the one-shot gate.
            sendPacket(peer, .{ .kind = .accepted }, peer_deadline) catch |err| switch (err) {
                error.Timeout, error.PeerDisconnected => continue,
                else => return err,
            };

            keep_peer = true;
            self.deinit();

            return .{ .fd = peer };
        }
    }
};

// Host: connect to the persistent gate and request start.
// Caller must hold the StateDir lock and verify state=created first.
// If communication fails after sending the request, start may have committed;
// do not blindly retry or delete the container in that case.
pub fn start(path: []const u8, timeout_ms: u32) SyncError!StartOutcome {
    const deadline = try Deadline.init(timeout_ms);
    const addr = try makeAddress(path);
    const fd = try makeSocket();

    defer _ = c.close(fd);

    try connectSocket(fd, &addr, deadline);
    try sendPacket(fd, .{ .kind = .start }, deadline);

    const ack = (recvPacket(fd, deadline) catch |err| {
        std.log.err("start acknowledgement uncertain: {s}", .{@errorName(err)});

        return error.StartOutcomeUnknown;
    }) orelse return error.StartOutcomeUnknown;

    if (ack.kind != .accepted)
        return error.StartOutcomeUnknown;

    // Wait for the CLOEXEC closure, or an explicit exec failure packet.
    var result = recvPacket(fd, deadline) catch |err| {
        std.log.err("start execution result uncertain: {s}", .{@errorName(err)});

        return error.StartOutcomeUnknown;
    };

    // Hook timeouts are enforced by init. EOF during this phase cannot
    // signify successful workload exec. Restart the exec deadline afterward.
    if (result != null and result.?.kind == .start_hooks) {
        const end = (recvPacket(fd, .{ .end_ms = null }) catch return error.StartOutcomeUnknown) orelse return error.StartOutcomeUnknown;

        if (end.kind == .start_hooks_failed) return .start_hooks_failed;

        if (end.kind != .start_hooks_done)
            return error.StartOutcomeUnknown;

        result = recvPacket(fd, try Deadline.init(timeout_ms)) catch return error.StartOutcomeUnknown;
    }

    if (result) |packet| {
        if (packet.kind == .missing_process) return .missing_process;

        if (packet.kind == .exec_failed)
            return .{ .exec_failed = packet.detail };

        return error.StartOutcomeUnknown;
    }

    return .{ .exec_channel_closed = {} };
}

fn makeSocket() SyncError!c_int {
    const fd = c.socket(c.AF_UNIX, c.SOCK_SEQPACKET | c.SOCK_CLOEXEC | c.SOCK_NONBLOCK, 0);

    if (fd < 0)
        return fail("socket", std.c._errno().*, error.SocketFailed);

    return fd;
}

fn makeAddress(path: []const u8) SyncError!c.struct_sockaddr_un {
    if (path.len == 0 or path[0] != '/' or
        std.mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidPath;

    var addr = std.mem.zeroes(c.struct_sockaddr_un);
    const path_bytes = std.mem.asBytes(&addr.sun_path);
    // Linux sun_path has 108 bytes, including the terminating NUL.
    if (path.len >= path_bytes.len)
        return error.PathTooLong;

    addr.sun_family = @intCast(c.AF_UNIX);
    @memcpy(path_bytes[0..path.len], path);

    return addr;
}

fn addressLength() c.socklen_t {
    return @intCast(@sizeOf(c.struct_sockaddr_un));
}

fn connectSocket(fd: c_int, addr: *const c.struct_sockaddr_un, deadline: Deadline) SyncError!void {
    if (libc.connect(fd, addr, addressLength()) == 0) return;
    const err = std.c._errno().*;
    switch (err) {
        c.ENOENT, c.ECONNREFUSED => return error.StartUnavailable,
        c.EAGAIN => return error.StartBusy, // local listen backlog full
        c.EINPROGRESS => {},
        else => return fail("connect start socket", err, error.ConnectFailed),
    }

    try waitEvent(fd, @as(c_short, c.POLLOUT), deadline);
    var socket_err: c_int = 0;
    var len: c.socklen_t = @intCast(@sizeOf(c_int));

    if (c.getsockopt(fd, c.SOL_SOCKET, c.SO_ERROR, &socket_err, &len) != 0)
        return fail("getsockopt SO_ERROR", std.c._errno().*, error.ConnectFailed);

    switch (socket_err) {
        0 => return,
        c.ENOENT, c.ECONNREFUSED => return error.StartUnavailable,
        c.EAGAIN => return error.StartBusy,
        else => return fail("connect start socket", socket_err, error.ConnectFailed),
    }
}

// Host-side cleanup only. The child must not resolve host paths after
// pivot_root. Caller must hold the state lock and establish that the gate
// was consumed or the failed/stopped child was terminated. Never use this
// to remove a gate that still belongs to a created container.
pub fn removeSocket(path: []const u8) SyncError!void {
    _ = try makeAddress(path);
    var buffer: [108]u8 = undefined;
    const path_z = std.fmt.bufPrintSentinel(&buffer, "{s}", .{path}, 0) catch
        return error.PathTooLong;

    var info: c.struct_stat = undefined;

    if (c.lstat(path_z.ptr, &info) != 0) {
        const err = std.c._errno().*;

        if (err == c.ENOENT) return;

        return fail("lstat start socket", err, error.RemoveFailed);
    }

    if ((info.st_mode & @as(c.mode_t, @intCast(c.S_IFMT))) !=
        @as(c.mode_t, @intCast(c.S_IFSOCK)))
        return error.NotSocket;

    if (c.unlink(path_z.ptr) != 0) {
        const err = std.c._errno().*;

        if (err == c.ENOENT) return;

        return fail("unlink start socket", err, error.RemoveFailed);
    }
}

fn fail(operation: []const u8, err: c_int, result: SyncError) SyncError {
    std.log.err("{s} failed: errno={d}", .{ operation, err });

    return result;
}

// --------------------------------------------------------------------
// Tests (ordinary Linux user; no container privileges required).
// Run: zig test src/libcontainer/sync.zig -lc
// --------------------------------------------------------------------

test "socket address validation" {
    try std.testing.expectError(error.InvalidPath, makeAddress("relative"));
    try std.testing.expectError(error.InvalidPath, makeAddress("/tmp/a\x00b"));
    var long_path: [108]u8 = @splat('a');

    long_path[0] = '/';
    try std.testing.expectError(error.PathTooLong, makeAddress(&long_path));
    const addr = try makeAddress("/tmp/thorcon.sock");

    try std.testing.expectEqual(@as(c.sa_family_t, c.AF_UNIX), addr.sun_family);
}

test "ready notification and commit" {
    var pair = try ReadyPair.init();

    defer pair.deinit();

    const deadline = try Deadline.init(1000);

    try sendPacket(pair.child_fd, .{ .kind = .ready }, deadline);
    const result = try pair.waitReady(1000);
    switch (result) {
        .ready => {},
        .failed => return error.UnexpectedCreateFailure,
    }

    try pair.commit(1000, 123);
    const packet = (try recvPacket(pair.child_fd, deadline)) orelse
        return error.UnexpectedEof;
    try std.testing.expectEqual(Kind.commit, packet.kind);
}

test "create failure and parent disconnect" {
    var pair = try ReadyPair.init();

    defer pair.deinit();

    try pair.reportFailure(101);
    const result = try pair.waitReady(1000);
    switch (result) {
        .failed => |detail| try std.testing.expectEqual(@as(i32, 101), detail),
        .ready => return error.UnexpectedReady,
    }

    closeFd(&pair.parent_fd);
    try std.testing.expectError(error.PeerDisconnected, pair.reportFailure(102));
}

test "readiness timeout" {
    var pair = try ReadyPair.init();

    defer pair.deinit();
    try std.testing.expectError(error.Timeout, pair.waitReady(5));
}

fn testStartGate(expected: std.meta.Tag(StartOutcome)) !void {
    // mkdtemp creates a private directory, avoiding global socket collisions.
    var dir = "/tmp/thorcon-sync-XXXXXX".*;

    if (c.mkdtemp(&dir) == null)
        return error.TestDirectoryFailed;

    defer _ = c.rmdir(&dir);

    var buf: [108]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&buf, "{s}/start.sock", .{dir[0..dir.len]}, 0);
    var gate = try StartGate.create(path);

    defer gate.deinit();
    defer removeSocket(path) catch {};

    const pid = c.fork();

    if (pid < 0)
        return error.ForkFailed;

    if (pid == 0) {
        var ticket = gate.waitForStart(3000) catch c._exit(1);

        if (expected == .missing_process) {
            ticket.reportMissingProcess() catch c._exit(2);
            c._exit(0);
        }

        if (expected == .start_hooks_failed) {
            ticket.beginHooks() catch c._exit(2);
            ticket.finishHooks(false) catch c._exit(2);
            c._exit(0);
        }

        if (expected == .exec_channel_closed) {
            // No explicit success message. exec closes the inherited ticket.
            var arg0 = "/bin/true".*;
            var argv = [_:null]?[*:0]u8{&arg0};

            _ = c.execv("/bin/true", @ptrCast(&argv));
            const err = std.c._errno().*;
            ticket.reportExecFailure(err) catch c._exit(2);
            c._exit(3);
        }
        ticket.reportExecFailure(c.ENOENT) catch c._exit(2);
        c._exit(0);
    }

    gate.deinit();
    var reaped = false;

    defer {
        if (!reaped) {
            _ = c.kill(pid, c.SIGKILL);

            while (c.waitpid(pid, null, 0) < 0 and std.c._errno().* == c.EINTR) {}
        }
    }

    const result = try start(path, 3000);

    try std.testing.expectEqual(expected, std.meta.activeTag(result));
    switch (result) {
        .exec_failed => |err| {
            try std.testing.expectEqual(@as(i32, c.ENOENT), err);
        },
        .exec_channel_closed, .missing_process, .start_hooks_failed => {},
    }

    var status: c_int = 0;

    while (true) {
        if (c.waitpid(pid, &status, 0) == pid) break;

        if (std.c._errno().* != c.EINTR)
            return error.WaitFailed;
    }
    reaped = true;
    try std.testing.expectEqual(@as(c_int, 0), status);
}

test "start gate reports explicit exec failure" {
    try testStartGate(.exec_failed);
}

test "start gate closes on successful exec" {
    try testStartGate(.exec_channel_closed);
}

test "start gate reports a missing OCI process" {
    try testStartGate(.missing_process);
}

test "start gate reports hook failure separately from exec" {
    try testStartGate(.start_hooks_failed);
}
