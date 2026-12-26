// A transient scope owns the paused init. Its delegated child holds the
// workload. The manager removes the scope when its last process exits.
const std = @import("std");
const c = @cImport({
    @cInclude("unistd.h");
    @cInclude("errno.h");
    @cInclude("fcntl.h");
    @cInclude("sys/wait.h");
    @cInclude("sys/vfs.h");
});

pub const Bus = enum { system, user };

fn startScope(bus: Bus, unit: [*:0]const u8, pid: c.pid_t) !void {
    var buf: [24]u8 = undefined;
    const number = try std.fmt.bufPrintZ(&buf, "{d}", .{pid});
    const argv = [_:null]?[*:0]const u8{
        "/usr/bin/busctl",
        if (bus == .user) "--user" else "--system",
        "--quiet",
        "--timeout=5s",
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
        unit,
        "fail",
        "3",
        "Slice",
        "s",
        "thorcon.slice",
        "Delegate",
        "b",
        "true",
        "PIDs",
        "au",
        "1",
        number.ptr,
        "0",
    };
    const child = c.fork();

    if (child < 0) return error.ScopeHelperForkFailed;
    if (child == 0) {
        _ = c.execv(argv[0].?, @ptrCast(&argv));
        c._exit(127);
    }

    var status: c_int = undefined;

    while (c.waitpid(child, &status, 0) < 0) {
        if (std.c._errno().* != c.EINTR) return error.ScopeHelperWaitFailed;
    }

    if (status != 0) return switch (bus) {
        .user => error.UserManagerUnavailable,
        .system => error.SystemManagerUnavailable,
    };
}

fn membership(pid: c.pid_t, buf: []u8) ![]const u8 {
    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&path_buf, "/proc/{d}/cgroup", .{pid});
    const fd = c.open(path.ptr, c.O_RDONLY | c.O_CLOEXEC);

    if (fd < 0) return error.ReadMembershipFailed;
    defer _ = c.close(fd);
    const n = c.read(fd, buf.ptr, buf.len);

    if (n <= 0 or n == buf.len) return error.ReadMembershipFailed;
    var lines = std.mem.tokenizeScalar(u8, buf[0..@intCast(n)], '\n');

    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::/")) return line[3..];
    }
    return error.CgroupV2Required;
}

fn scopePath(path: []const u8, unit: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    var parts = std.mem.splitScalar(u8, path[1..], '/');

    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, "..") or std.mem.eql(u8, part, ".")) return false;
    }
    const parent = std.fs.path.dirname(path) orelse return false;
    return std.mem.eql(u8, std.fs.path.basename(parent), "thorcon.slice") and
        std.mem.eql(u8, std.fs.path.basename(path), unit);
}

pub fn delegate(bus: Bus, pid: c.pid_t, buffer: []u8) ![:0]const u8 {
    var unit_buf: [64]u8 = undefined;
    const unit = try std.fmt.bufPrintZ(&unit_buf, "thorcon-{d}.scope", .{pid});
    var original: [4096]u8 = undefined;
    var current: [4096]u8 = undefined;
    const before = try membership(pid, &original);
    startScope(bus, unit.ptr, pid) catch |err| {
        if (!std.mem.eql(u8, before, try membership(pid, &current))) return error.UnexpectedCgroup;
        return err;
    };

    // StartTransientUnit queues a job. Wait for actual membership before
    // touching the subtree, never infer the manager's prefix from a UID.
    for (0..500) |_| {
        const path = try membership(pid, &current);

        if (scopePath(path, unit)) {
            const dir = try std.fmt.bufPrintZ(buffer, "/sys/fs/cgroup{s}", .{path});
            var info: c.struct_statfs = undefined;

            if (c.statfs(dir.ptr, &info) != 0 or info.f_type != 0x63677270)
                return error.CgroupV2Required;

            if (c.access(dir.ptr, c.W_OK) == 0) return dir;
        }
        _ = c.usleep(10_000);
    }
    return error.ScopeDelegationTimeout;
}

test "only use the requested transient scope inside thorcon.slice" {
    const unit = "thorcon-42.scope";
    try std.testing.expect(scopePath("/user.slice/user@1000.service/thorcon.slice/thorcon-42.scope", unit));
    try std.testing.expect(!scopePath("/other.slice/thorcon-42.scope", unit));
    try std.testing.expect(!scopePath("/../thorcon.slice/thorcon-42.scope", unit));
    try std.testing.expect(!scopePath("/thorcon.slice/thorcon-43.scope", unit));
}
