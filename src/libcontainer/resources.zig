const std = @import("std");

// Map the OCI shares range onto cgroup v2's 1..10000 weight range.
pub fn cpuWeight(shares: u64) !u64 {
    if (shares < 2 or shares > 262144) return error.InvalidCpuShares;
    return 1 + (shares - 2) * 9999 / 262142;
}

fn index(value: []const u8) !u32 {
    if (value.len == 0) return error.InvalidCpuSet;

    for (value) |ch| {
        if (!std.ascii.isDigit(ch)) return error.InvalidCpuSet;
    }

    return std.fmt.parseUnsigned(u32, value, 10) catch error.InvalidCpuSet;
}

const Range = struct { first: u32, last: u32 };

fn range(value: []const u8) !Range {
    var parts = std.mem.splitScalar(u8, value, '-');
    const first = try index(parts.next().?);
    const last = if (parts.next()) |end| try index(end) else first;

    if (last < first or parts.next() != null) return error.InvalidCpuSet;
    return .{ .first = first, .last = last };
}

pub fn validateSet(value: []const u8) !void {
    var parts = std.mem.splitScalar(u8, value, ',');

    while (parts.next()) |part| {
        _ = try range(part);
    }
}

// A wholly disjoint mask can cause the kernel to inherit the parent's
// entire set. Require at least one usable CPU or memory node.
pub fn intersects(requested: []const u8, effective: []const u8) !bool {
    var parts = std.mem.splitScalar(u8, requested, ',');

    while (parts.next()) |part| {
        const a = try range(part);
        var available = std.mem.splitScalar(u8, std.mem.trim(u8, effective, " \n"), ',');

        while (available.next()) |item| {
            const b = try range(item);

            if (a.first <= b.last and b.first <= a.last) return true;
        }
    }

    return false;
}

test "CPU shares and cpuset ranges" {
    try std.testing.expectEqual(1, try cpuWeight(2));
    try std.testing.expectEqual(39, try cpuWeight(1024));
    try std.testing.expectEqual(10000, try cpuWeight(262144));
    try std.testing.expectError(error.InvalidCpuShares, cpuWeight(1));
    try std.testing.expectError(error.InvalidCpuShares, cpuWeight(262145));
    try validateSet("0-2,5,8-11");
    try std.testing.expect(try intersects("0-2,5", "4-7\n"));
    try std.testing.expect(!try intersects("8-11", "0-2,5"));

    for ([_][]const u8{ "", "0,", "2-1", "-1", "1--2", "1-3-4", "1_2", "4294967296" }) |bad| {
        try std.testing.expectError(error.InvalidCpuSet, validateSet(bad));
    }
}

const oci = @import("ocispec").runtime;

fn bytes(value: i64) !u64 {
    if (value < 0) return error.InvalidResourceLimit;
    return @intCast(value);
}

fn parseBytes(value: []const u8) !u64 {
    if (value.len == 0) return error.InvalidResourceLimit;

    for (value) |ch| {
        if (!std.ascii.isDigit(ch)) return error.InvalidResourceLimit;
    }

    return std.fmt.parseUnsigned(u64, value, 10) catch error.InvalidResourceLimit;
}

/// Translate OCI memory+swap totals into the separate cgroup v2 budgets.
/// Only known memory controls are accepted from the unified map.
pub fn applyMemory(limits: anytype, resources: oci.LinuxResources) !void {
    const memory = resources.memory orelse oci.LinuxMemory{};

    if (memory.kernel != null or memory.kernelTCP != null or memory.swappiness != null or
        (memory.disableOOMKiller orelse false) or !(memory.useHierarchy orelse true))
        return error.UnsupportedMemoryLimit;

    limits.check_before_update = memory.checkBeforeUpdate orelse false;

    if (memory.limit) |limit| {
        if (limit != -1) limits.memory_max = try bytes(limit);
    }

    if (memory.reservation) |reservation| limits.memory_low = try bytes(reservation);

    if (resources.unified) |unified| {
        var it = unified.map.iterator();

        while (it.next()) |entry| {
            const key = entry.key_ptr.*;
            const value = entry.value_ptr.*;
            const unlimited = std.mem.eql(u8, value, "max");

            if (std.mem.eql(u8, key, "memory.min")) {
                limits.memory_min = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.high")) {
                limits.memory_high_unlimited = unlimited;

                if (!unlimited) limits.memory_high = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.swap.high")) {
                limits.memory_swap_high_unlimited = unlimited;

                if (!unlimited) limits.memory_swap_high = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.oom.group")) {
                if (!std.mem.eql(u8, value, "0") and !std.mem.eql(u8, value, "1"))
                    return error.InvalidOomGroup;
                limits.memory_oom_group = value[0] == '1';
            } else if (std.mem.eql(u8, key, "memory.low")) {
                if (memory.reservation != null) return error.ConflictingMemoryLimit;
                limits.memory_low = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.max")) {
                if (memory.limit != null) return error.ConflictingMemoryLimit;
                limits.memory_max_unlimited = unlimited;

                if (!unlimited) limits.memory_max = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.swap.max")) {
                if (memory.swap != null) return error.ConflictingMemoryLimit;
                limits.memory_swap_unlimited = unlimited;

                if (!unlimited) limits.memory_swap_max = try parseBytes(value);
            } else return error.UnsupportedUnifiedControl;
        }
    }

    if (memory.swap) |total| {
        if (total == -1) {
            limits.memory_swap_unlimited = true;
        } else {
            const budget = try bytes(total);
            const ram = limits.memory_max orelse return error.SwapRequiresMemoryLimit;

            if (budget < ram) return error.InvalidMemorySwap;
            limits.memory_swap_max = budget - ram;
        }
    }

    if (limits.memory_max) |limit| {
        if ((limits.memory_low orelse 0) > limit) return error.InvalidMemoryReservation;
    }
}
