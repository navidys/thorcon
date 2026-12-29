// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const oci = @import("ocispec").runtime;
const resources = @import("resources.zig");

// A variable-sized kernel CPU mask, including systems above CPU_SETSIZE.
const word_bits = @bitSizeOf(usize);

fn parse(value: []const u8, mask: ?[]usize) !usize {
    var parts = std.mem.splitScalar(u8, value, ',');
    var words: usize = 0;

    while (parts.next()) |part| {
        const range = try resources.range(std.mem.trim(u8, part, " "));

        if (range.last >= 8192)
            return error.InvalidCpuSet;

        words = @max(words, range.last / word_bits + 1);

        if (mask) |set| {
            for (range.first..range.last + 1) |cpu| {
                set[cpu / word_bits] |= @as(usize, 1) << @intCast(cpu % word_bits);
            }
        }
    }

    return words;
}

fn setFor(a: std.mem.Allocator, cpus: ?[]const u8) ![]const usize {
    const value = cpus orelse return &.{};

    if (value.len == 0) return &.{};

    const mask = try a.alloc(usize, try parse(value, null));

    @memset(mask, 0);
    _ = try parse(value, mask);

    return mask;
}

pub const Affinity = struct {
    initial: []const usize = &.{},
    final: []const usize = &.{},

    pub fn init(arena: std.mem.Allocator, config: ?oci.ExecCPUAffinity) !Affinity {
        const spec = config orelse return .{};

        return .{ .initial = try setFor(arena, spec.initial), .final = try setFor(arena, spec.final) };
    }
};

pub fn apply(pid: linux.pid_t, mask: []const usize) !void {
    if (mask.len == 0) return;

    const result = linux.syscall3(.sched_setaffinity, @intCast(pid), mask.len * @sizeOf(usize), @intFromPtr(mask.ptr));

    if (linux.errno(result) != .SUCCESS) {
        std.log.err("sched_setaffinity failed: {t}", .{linux.errno(result)});

        return error.CpuAffinityFailed;
    }
}

test "CPU lists include ranges and empty final affinity leaves placement unchanged" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const affinity = try Affinity.init(a, .{ .initial = "0-2, 5,1024", .final = "" });

    try std.testing.expectEqual(39, affinity.initial[0]);
    try std.testing.expectEqual(1, affinity.initial[1024 / word_bits]);
    try std.testing.expectEqual(0, affinity.final.len);
    try std.testing.expectError(error.InvalidCpuSet, setFor(a, "2-1"));
    try std.testing.expectError(error.InvalidCpuSet, setFor(a, "4294967295"));
}
