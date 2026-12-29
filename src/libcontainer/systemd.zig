// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// A transient scope owns the paused init. Its delegated child holds the
// workload. The manager removes the scope when its last process exits.
const membership = @import("cgroup.zig").membership;
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;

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
            if (part.len == 0 or !std.ascii.isAlphanumeric(part[0]))
                return error.UnsupportedSystemdCgroupPath;

            for (part) |ch| {
                if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.')
                    return error.UnsupportedSystemdCgroupPath;
            }
        }

        return .{ .slice = slice, .prefix = prefix, .name = name };
    }
};

fn startScope(
    bus: Bus,
    slice: [*:0]const u8,
    unit: [*:0]const u8,
    pid: linux.pid_t,
    host_env: std.process.Environ,
) !void {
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
    const child_rc = linux.fork();
    if (linux.errno(child_rc) != .SUCCESS) return error.ScopeHelperForkFailed;
    const child: linux.pid_t = @intCast(child_rc);

    if (child == 0) {
        if (@import("process.zig").protectDescriptors(0) != .SUCCESS)
            linux.exit_group(125);

        _ = linux.execve(argv[0].?, @ptrCast(&argv), host_env.block.slice.ptr);
        linux.exit_group(127);
    }

    var status: c_int = undefined;

    while (true) switch (linux.errno(sys.waitpid(child, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.ScopeHelperWaitFailed,
    };

    if (status != 0) return switch (bus) {
        .user => error.UserManagerUnavailable,
        .system => error.SystemManagerUnavailable,
    };
}

fn scopePath(path: []const u8, slice: []const u8, unit: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    var parts = std.mem.splitScalar(u8, path[1..], '/');

    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, "..") or std.mem.eql(u8, part, "."))
            return false;
    }

    const parent = std.fs.path.dirname(path) orelse return false;

    return std.mem.eql(u8, std.fs.path.basename(parent), slice) and
        std.mem.eql(u8, std.fs.path.basename(path), unit);
}

pub fn delegate(bus: Bus, pid: linux.pid_t, requested: ?Scope, buffer: []u8) ![:0]const u8 {
    return delegateWithEnv(bus, pid, requested, buffer, .empty);
}

pub fn delegateWithEnv(
    bus: Bus,
    pid: linux.pid_t,
    requested: ?Scope,
    buffer: []u8,
    host_env: std.process.Environ,
) ![:0]const u8 {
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
    startScope(bus, slice.ptr, unit.ptr, pid, host_env) catch |err| {
        if (!std.mem.eql(u8, before, try membership(pid, &current)))
            return error.UnexpectedCgroup;

        return err;
    };

    // StartTransientUnit queues a job. Wait for actual membership before
    // touching the subtree, never infer the manager's prefix from a UID.
    for (0..500) |_| {
        const path = try membership(pid, &current);

        if (scopePath(path, slice, unit)) {
            const dir = try std.fmt.bufPrintSentinel(buffer, "/sys/fs/cgroup{s}", .{path}, 0);
            var info: sys.Statfs = undefined;

            if (linux.errno(sys.statfs(dir.ptr, &info)) != .SUCCESS or info.f_type != sys.CGROUP2_SUPER_MAGIC)
                return error.CgroupV2Required;

            if (linux.errno(linux.access(dir.ptr, linux.W_OK)) == .SUCCESS) return dir;
        }
        _ = linux.nanosleep(&.{ .sec = 0, .nsec = 10_000_000 }, null);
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
