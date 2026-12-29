// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const oci = @import("ocispec").runtime;

fn encode(spec: oci.LinuxIOPriority) !usize {
    if (spec.priority < 0 or spec.priority > 7)
        return error.InvalidIoPriority;

    const class: usize = switch (spec.class) {
        .IoprioClassRt => 1,
        .IoprioClassBe => 2,
        .IoprioClassIdle => 3,
    };

    return (class << 13) | @as(usize, @intCast(spec.priority));
}

pub fn validate(spec: ?oci.LinuxIOPriority) !void {
    if (spec) |value|
        _ = try encode(value);
}

pub fn apply(spec: ?oci.LinuxIOPriority) !void {
    const priority = try encode(spec orelse return);
    // IOPRIO_WHO_PROCESS, current thread.
    const result = linux.syscall3(.ioprio_set, 1, 0, priority);

    if (linux.errno(result) != .SUCCESS) {
        std.log.err("ioprio_set failed: {t}", .{linux.errno(result)});

        return error.IoPriorityFailed;
    }
}

test "I/O priorities are class and level encoded" {
    try std.testing.expectEqual(0x4003, try encode(.{ .class = .IoprioClassBe, .priority = 3 }));
    try std.testing.expectError(error.InvalidIoPriority, encode(.{ .class = .IoprioClassRt, .priority = 8 }));
}
