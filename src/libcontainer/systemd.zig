// A transient scope owns the paused init. Its delegated child holds the
// workload. The manager removes the scope when its last process exits.
const std = @import("std");
const c = @import("linux_c");

pub const Bus = enum { system, user };

pub const Scope = struct {
    slice: []const u8,
    prefix: []const u8,
    name: []const u8,

    pub fn parse(path: []const u8) !Scope {
        var fields = std.mem.splitScalar(u8, path, ':');
        const slice = fields.first();
        const prefix = fields.next() orelse return error.UnsupportedSystemdCgroupPath;
        const name = fields.next() orelse return error.UnsupportedSystemdCgroupPath;
        if (fields.next() != null or slice.len > 255 or !std.mem.endsWith(u8, slice, ".slice") or
            slice.len <= ".slice".len or prefix.len + name.len + "-.scope".len > 255)
            return error.UnsupportedSystemdCgroupPath;
        for ([_][]const u8{ slice, prefix, name }) |part| {
            if (part.len == 0 or !std.ascii.isAlphanumeric(part[0])) return error.UnsupportedSystemdCgroupPath;
            for (part) |ch| {
                if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.')
                    return error.UnsupportedSystemdCgroupPath;
            }
        }
        return .{ .slice = slice, .prefix = prefix, .name = name };
    }
};

fn startScope(bus: Bus, slice: [*:0]const u8, unit: [*:0]const u8, pid: c.pid_t) !void {
    var buf: [24]u8 = undefined;
    const number = try std.fmt.bufPrintSentinel(&buf, "{d}", .{pid}, 0);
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
        slice,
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
        if (@import("process.zig").protectDescriptors(0) != 0) c._exit(125);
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
    const path = try std.fmt.bufPrintSentinel(&path_buf, "/proc/{d}/cgroup", .{pid}, 0);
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

fn scopePath(path: []const u8, slice: []const u8, unit: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    var parts = std.mem.splitScalar(u8, path[1..], '/');

    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, "..") or std.mem.eql(u8, part, ".")) return false;
    }
    const parent = std.fs.path.dirname(path) orelse return false;
    return std.mem.eql(u8, std.fs.path.basename(parent), slice) and
        std.mem.eql(u8, std.fs.path.basename(path), unit);
}

pub fn delegate(bus: Bus, pid: c.pid_t, requested: ?Scope, buffer: []u8) ![:0]const u8 {
    var slice_buf: [256]u8 = undefined;
    var unit_buf: [256]u8 = undefined;
    const slice = try std.fmt.bufPrintSentinel(&slice_buf, "{s}", .{if (requested) |scope| scope.slice else "thorcon.slice"}, 0);
    const unit = if (requested) |scope|
        try std.fmt.bufPrintSentinel(&unit_buf, "{s}-{s}.scope", .{ scope.prefix, scope.name }, 0)
    else
        try std.fmt.bufPrintSentinel(&unit_buf, "thorcon-{d}.scope", .{pid}, 0);
    var original: [4096]u8 = undefined;
    var current: [4096]u8 = undefined;
    const before = try membership(pid, &original);
    startScope(bus, slice.ptr, unit.ptr, pid) catch |err| {
        if (!std.mem.eql(u8, before, try membership(pid, &current))) return error.UnexpectedCgroup;
        return err;
    };

    // StartTransientUnit queues a job. Wait for actual membership before
    // touching the subtree, never infer the manager's prefix from a UID.
    for (0..500) |_| {
        const path = try membership(pid, &current);

        if (scopePath(path, slice, unit)) {
            const dir = try std.fmt.bufPrintSentinel(buffer, "/sys/fs/cgroup{s}", .{path}, 0);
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
    try std.testing.expect(scopePath("/user.slice/user@1000.service/thorcon.slice/thorcon-42.scope", "thorcon.slice", unit));
    try std.testing.expect(!scopePath("/other.slice/thorcon-42.scope", "thorcon.slice", unit));
    try std.testing.expect(!scopePath("/../thorcon.slice/thorcon-42.scope", "thorcon.slice", unit));
    try std.testing.expect(!scopePath("/thorcon.slice/thorcon-43.scope", "thorcon.slice", unit));
}

test "Podman systemd scope and invalid cgroup paths" {
    const scope = try Scope.parse("machine.slice:libpod:abcdef");
    try std.testing.expect(scopePath("/machine.slice/libpod-abcdef.scope", scope.slice, "libpod-abcdef.scope"));
    for ([_][]const u8{ "/thorcon/demo", "machine.slice::id", "machine.slice:libpod:../id", "bad:libpod:id", "machine.slice:libpod:id:extra" }) |bad|
        try std.testing.expectError(error.UnsupportedSystemdCgroupPath, Scope.parse(bad));
}
