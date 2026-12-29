// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const oci = @import("ocispec").runtime;

fn attributes(spec: oci.Scheduler) !linux.sched_attr {
    const nice = spec.nice orelse 0;
    const priority = spec.priority orelse 0;
    const realtime = spec.policy == .SchedFifo or spec.policy == .SchedRr;
    const deadline = spec.policy == .SchedDeadline;

    if (nice < -20 or nice > 19 or (nice != 0 and spec.policy != .SchedOther and spec.policy != .SchedBatch))
        return error.InvalidSchedulerNice;

    if (if (realtime) priority < 1 or priority > 99 else priority != 0)
        return error.InvalidSchedulerPriority;

    var attr = linux.sched_attr{
        .policy = switch (spec.policy) {
            .SchedOther => 0,
            .SchedFifo => 1,
            .SchedRr => 2,
            .SchedBatch => 3,
            .SchedIdle => 5,
            .SchedDeadline => 6,
            .SchedIso => return error.UnsupportedSchedulerPolicy,
        },
        .nice = @bitCast(nice),
        .priority = @intCast(priority),
        .runtime = spec.runtime orelse 0,
        .deadline = spec.deadline orelse 0,
        .period = spec.period orelse 0,
    };

    if (deadline) {
        if (attr.runtime == 0 or attr.runtime > attr.deadline or (attr.period != 0 and attr.deadline > attr.period))
            return error.InvalidSchedulerDeadline;
    } else if (attr.runtime != 0 or attr.deadline != 0 or attr.period != 0) return error.InvalidSchedulerDeadline;

    for (spec.flags orelse &.{}) |flag| {
        const bit: u64 = switch (flag) {
            .SchedResetOnFork => 0x01,
            .SchedFlagReclaim => 0x02,
            .SchedFlagDLOverrun => 0x04,
            .SchedFlagKeepPolicy => 0x08,
            .SchedFlagKeepParams => 0x10,
            // OCI supplies no utilization bounds for these flags.
            .SchedFlagUtilClampMin, .SchedFlagUtilClampMax => return error.UnsupportedSchedulerFlag,
        };

        if (!deadline and (flag == .SchedFlagReclaim or flag == .SchedFlagDLOverrun))
            return error.InvalidSchedulerFlag;

        attr.flags |= bit;
    }

    return attr;
}

pub fn validate(spec: ?oci.Scheduler) !void {
    if (spec) |value|
        _ = try attributes(value);
}

pub fn apply(spec: ?oci.Scheduler) !void {
    const attr = try attributes(spec orelse return);
    const result = linux.sched_setattr(0, &attr, 0);

    if (linux.errno(result) != .SUCCESS) {
        std.log.err("sched_setattr failed: {t}", .{linux.errno(result)});

        return error.SchedulerFailed;
    }
}

test "scheduler validates policy-specific fields and preserves signed nice" {
    const attr = try attributes(.{ .policy = .SchedBatch, .nice = -5 });

    try std.testing.expectEqual(-5, @as(i32, @bitCast(attr.nice)));
    try std.testing.expectError(error.InvalidSchedulerPriority, validate(.{ .policy = .SchedFifo }));
    try std.testing.expectError(error.InvalidSchedulerNice, validate(.{ .policy = .SchedOther, .nice = 20 }));
    try std.testing.expectError(error.InvalidSchedulerDeadline, validate(.{ .policy = .SchedDeadline, .runtime = 3000, .deadline = 2000 }));
    try std.testing.expectError(error.UnsupportedSchedulerPolicy, validate(.{ .policy = .SchedIso }));
}
