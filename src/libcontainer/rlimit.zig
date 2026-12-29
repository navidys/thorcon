// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Linux per-process resource limits from OCI process.rlimits.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const oci = @import("ocispec").runtime;

pub const Limit = oci.PosixRlimit;

fn resource(kind: oci.PosixRlimitType) std.posix.rlimit_resource {
    return switch (kind) {
        .RlimitCpu => .CPU,
        .RlimitFsize => .FSIZE,
        .RlimitData => .DATA,
        .RlimitStack => .STACK,
        .RlimitCore => .CORE,
        .RlimitRss => .RSS,
        .RlimitNproc => .NPROC,
        .RlimitNofile => .NOFILE,
        .RlimitMemlock => .MEMLOCK,
        .RlimitAs => .AS,
        .RlimitLocks => .LOCKS,
        .RlimitSigpending => .SIGPENDING,
        .RlimitMsgqueue => .MSGQUEUE,
        .RlimitNice => .NICE,
        .RlimitRtprio => .RTPRIO,
        .RlimitRttime => .RTTIME,
    };
}

pub fn validate(limits: []const Limit) !void {
    var seen = std.EnumSet(oci.PosixRlimitType).empty;

    for (limits) |limit| {
        if (limit.soft > limit.hard)
            return error.InvalidRlimit;

        if (seen.contains(limit.type))
            return error.DuplicateRlimit;

        seen.insert(limit.type);
    }
}

/// Call only in the final child before dropping credentials. Lowering a
/// hard limit can be irreversible, so validate the entire list first.
pub fn apply(limits: []const Limit) !void {
    try validate(limits);

    for (limits) |limit| {
        const kind = resource(limit.type);
        std.posix.setrlimit(kind, .{ .cur = limit.soft, .max = limit.hard }) catch |err| {
            std.log.err("setrlimit(RLIMIT_{s}, soft={d}, hard={d}) failed: {s}", .{
                @tagName(kind), limit.soft, limit.hard, @errorName(err),
            });

            return err;
        };
    }
}

test "rlimits accept zero and infinity, reject duplicates and invalid bounds" {
    const core = Limit{ .type = .RlimitCore, .soft = 0, .hard = 0 };
    const unlimited = std.math.maxInt(u64);

    try apply(&.{});
    try validate(&.{ core, .{ .type = .RlimitCpu, .soft = unlimited, .hard = unlimited } });
    try std.testing.expectError(error.DuplicateRlimit, validate(&.{ core, core }));
    try std.testing.expectError(error.InvalidRlimit, validate(&.{.{ .type = .RlimitNofile, .soft = 32, .hard = 16 }}));
}

test "every OCI limit maps to a distinct Linux resource" {
    const kinds = std.enums.values(oci.PosixRlimitType);

    for (kinds, 0..) |kind, i| {
        for (kinds[0..i]) |previous| {
            try std.testing.expect(resource(kind) != resource(previous));
        }
    }
}

test "applying limits in a child leaves the runtime limits unchanged" {
    const before = try std.posix.getrlimit(.NOFILE);
    const hard = @min(256, before.max);
    const soft = hard / 2;
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: linux.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        apply(&.{
            .{ .type = .RlimitNofile, .soft = soft, .hard = hard },
            .{ .type = .RlimitCore, .soft = 0, .hard = 0 },
        }) catch linux.exit_group(1);
        const files = std.posix.getrlimit(.NOFILE) catch linux.exit_group(2);
        const core = std.posix.getrlimit(.CORE) catch linux.exit_group(3);

        if (files.cur != soft or files.max != hard or core.cur != 0 or core.max != 0)
            linux.exit_group(4);

        linux.exit_group(0);
    }

    var status: c_int = undefined;

    while (true) switch (linux.errno(sys.waitpid(pid, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.WaitFailed,
    };

    try std.testing.expectEqual(0, status);
    try std.testing.expectEqualDeep(before, try std.posix.getrlimit(.NOFILE));
}
