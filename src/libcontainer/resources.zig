// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");

// Map the OCI shares range onto cgroup v2's 1..10000 weight range.
pub fn cpuWeight(shares: u64) !u64 {
    if (shares < 2 or shares > 262144)
        return error.InvalidCpuShares;

    return 1 + (shares - 2) * 9999 / 262142;
}

fn index(value: []const u8) !u32 {
    if (value.len == 0)
        return error.InvalidCpuSet;

    for (value) |ch| {
        if (!std.ascii.isDigit(ch))
            return error.InvalidCpuSet;
    }

    return std.fmt.parseUnsigned(u32, value, 10) catch error.InvalidCpuSet;
}

const Range = struct { first: u32, last: u32 };

pub fn range(value: []const u8) !Range {
    var parts = std.mem.splitScalar(u8, value, '-');
    const first = try index(parts.next().?);
    const last = if (parts.next()) |end| try index(end) else first;

    if (last < first or parts.next() != null)
        return error.InvalidCpuSet;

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
    if (value < 0)
        return error.InvalidResourceLimit;

    return @intCast(value);
}

fn parseBytes(value: []const u8) !u64 {
    if (value.len == 0)
        return error.InvalidResourceLimit;

    for (value) |ch| {
        if (!std.ascii.isDigit(ch))
            return error.InvalidResourceLimit;
    }

    return std.fmt.parseUnsigned(u64, value, 10) catch error.InvalidResourceLimit;
}

/// Translate OCI memory+swap totals into the separate cgroup v2 budgets.
/// Handle typed memory overrides here so combined budgets remain consistent.
pub fn applyMemory(limits: anytype, resources: oci.LinuxResources) !void {
    const memory = resources.memory orelse oci.LinuxMemory{};

    if (memory.kernel != null or memory.kernelTCP != null or memory.swappiness != null or
        (memory.disableOOMKiller orelse false) or !(memory.useHierarchy orelse true))
        return error.UnsupportedMemoryLimit;

    limits.check_before_update = memory.checkBeforeUpdate orelse false;

    if (memory.limit) |limit| {
        if (limit != -1) limits.memory_max = try bytes(limit);
    }

    if (memory.reservation) |reservation|
        limits.memory_low = try bytes(reservation);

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

                if (!unlimited)
                    limits.memory_swap_high = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.oom.group")) {
                if (!std.mem.eql(u8, value, "0") and !std.mem.eql(u8, value, "1"))
                    return error.InvalidOomGroup;

                limits.memory_oom_group = value[0] == '1';
            } else if (std.mem.eql(u8, key, "memory.low")) {
                if (memory.reservation != null)
                    return error.ConflictingMemoryLimit;

                limits.memory_low = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.max")) {
                if (memory.limit != null)
                    return error.ConflictingMemoryLimit;

                limits.memory_max_unlimited = unlimited;

                if (!unlimited) limits.memory_max = try parseBytes(value);
            } else if (std.mem.eql(u8, key, "memory.swap.max")) {
                if (memory.swap != null)
                    return error.ConflictingMemoryLimit;

                limits.memory_swap_unlimited = unlimited;

                if (!unlimited)
                    limits.memory_swap_max = try parseBytes(value);
            } else _ = try controller(key);
        }
    }

    if (memory.swap) |total| {
        if (total == -1) {
            limits.memory_swap_unlimited = true;
        } else {
            const budget = try bytes(total);
            const ram = limits.memory_max orelse return error.SwapRequiresMemoryLimit;

            if (budget < ram)
                return error.InvalidMemorySwap;

            limits.memory_swap_max = budget - ram;
        }
    }

    if (limits.memory_max) |limit| {
        if ((limits.memory_low orelse 0) > limit)
            return error.InvalidMemoryReservation;
    }
}

// Map OCI blkio weights (10..1000) to the cgroup v2 io.weight scale.
pub fn ioWeight(weight: u16) !u64 {
    if (weight < 10 or weight > 1000)
        return error.InvalidIoWeight;

    return 1 + @as(u64, weight - 10) * 9999 / 990;
}

pub const throttles = .{
    .{ "throttleReadBpsDevice", "rbps" },
    .{ "throttleWriteBpsDevice", "wbps" },
    .{ "throttleReadIOPSDevice", "riops" },
    .{ "throttleWriteIOPSDevice", "wiops" },
};

fn validateDevices(devices: anytype) !void {
    for (devices, 0..) |device, i| {
        if (device.major < 0 or device.major > 4095 or device.minor < 0 or device.minor > 1048575)
            return error.InvalidBlockDevice;

        for (devices[0..i]) |prev| {
            if (prev.major == device.major and prev.minor == device.minor)
                return error.DuplicateBlockDevice;
        }
    }
}

pub fn validatePageSize(size: []const u8) !void {
    if (size.len < 3 or size.len > 22 or size[0] == '0' or size[size.len - 1] != 'B' or
        std.mem.indexOfScalar(u8, "KMGTPE", size[size.len - 2]) == null)
        return error.InvalidHugepageSize;

    _ = parseBytes(size[0 .. size.len - 2]) catch return error.InvalidHugepageSize;
}

pub fn validateRdma(name: []const u8, limit: oci.LinuxRdma) !void {
    if (name.len == 0 or name.len >= 64 or (limit.hcaHandles == null and limit.hcaObjects == null))
        return error.InvalidRdmaLimit;

    for (name) |ch| {
        if (ch <= ' ' or ch >= 127 or ch == '=' or ch == '/')
            return error.InvalidRdmaDevice;
    }
}

// The slices and map borrow the parsed spec for the lifetime of launch.
pub fn applyDevices(limits: anytype, resources: oci.LinuxResources) !void {
    if (resources.blockIO) |io| {
        if (io.leafWeight != null)
            return error.UnsupportedLeafWeight;

        var requested = io.weight != null;

        if (io.weight) |weight|
            _ = try ioWeight(weight);

        if (io.weightDevice) |devices| {
            try validateDevices(devices);

            for (devices) |device| {
                if (device.leafWeight != null)
                    return error.UnsupportedLeafWeight;

                _ = try ioWeight(device.weight orelse return error.InvalidIoWeight);
                requested = true;
            }
        }

        inline for (throttles) |field| {
            if (@field(io, field[0])) |devices| {
                try validateDevices(devices);

                for (devices) |device| {
                    if (device.rate == 0)
                        return error.InvalidIoRate;

                    requested = true;
                }
            }
        }

        if (requested) limits.block_io = io;
    }

    if (resources.hugepageLimits) |pages| {
        for (pages, 0..) |page, i| {
            try validatePageSize(page.pageSize);

            for (pages[0..i]) |prev| {
                if (std.mem.eql(u8, prev.pageSize, page.pageSize))
                    return error.DuplicateHugepageSize;
            }
        }
        limits.hugepages = pages;
    }

    if (resources.rdma) |rdma| {
        var it = rdma.map.iterator();

        while (it.next()) |entry| {
            try validateRdma(entry.key_ptr.*, entry.value_ptr.*);
        }

        if (rdma.map.count() != 0) limits.rdma = rdma;
    }
}

pub fn typedMemory(key: []const u8) bool {
    for ([_][]const u8{ "memory.min", "memory.low", "memory.high", "memory.max", "memory.swap.high", "memory.swap.max", "memory.oom.group" }) |name| {
        if (std.mem.eql(u8, key, name)) return true;
    }

    return false;
}

// Permit controller files only. Never expose process migration, subtree
// management, freezing or killing through a resource map.
pub fn controller(key: []const u8) ![]const u8 {
    const dot = std.mem.indexOfScalar(u8, key, '.') orelse return error.UnsupportedUnifiedControl;

    if (dot == 0 or dot + 1 == key.len or key.len > 255 or std.mem.indexOf(u8, key, "..") != null)
        return error.UnsupportedUnifiedControl;

    for (key) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '.' and ch != '-')
            return error.UnsupportedUnifiedControl;
    }

    const name = key[0..dot];

    if (std.mem.eql(u8, name, "cgroup") and !std.mem.eql(u8, key, "cgroup.max.depth") and
        !std.mem.eql(u8, key, "cgroup.max.descendants"))
        return error.UnsupportedUnifiedControl;
    return name;
}

pub fn applyUnified(limits: anytype, resources: oci.LinuxResources) !void {
    const rules = resources.devices orelse &.{};
    const devices = @import("devices.zig");

    try devices.validate(rules);
    limits.device_rules = if (devices.requiresFilter(rules))
        rules
    else
        &.{};

    const unified = resources.unified orelse return;
    var it = unified.map.iterator();

    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const value = entry.value_ptr.*;
        const name = try controller(key);

        if (value.len == 0 or std.mem.indexOfScalar(u8, value, 0) != null)
            return error.InvalidUnifiedValue;

        if (typedMemory(key)) continue;
        const eq = std.mem.eql;
        const cpu = resources.cpu orelse oci.LinuxCpu{};

        if ((eq(u8, key, "cpu.max") and (cpu.quota != null or cpu.period != null)) or
            (eq(u8, key, "cpu.max.burst") and cpu.burst != null) or
            (eq(u8, key, "cpu.idle") and cpu.idle != null) or
            ((eq(u8, key, "cpu.weight") or eq(u8, key, "cpu.weight.nice")) and cpu.shares != null) or
            (eq(u8, key, "cpuset.cpus") and cpu.cpus != null) or
            (eq(u8, key, "cpuset.mems") and cpu.mems != null) or
            (eq(u8, key, "pids.max") and resources.pids != null) or
            (eq(u8, key, "rdma.max") and limits.rdma != null))
            return error.ConflictingUnifiedControl;

        if (limits.block_io) |io| {
            if ((eq(u8, key, "io.weight") or eq(u8, key, "io.bfq.weight")) and
                (io.weight != null or io.weightDevice != null))
                return error.ConflictingUnifiedControl;

            if (eq(u8, key, "io.max")) {
                inline for (throttles) |field| {
                    if (@field(io, field[0]) != null)
                        return error.ConflictingUnifiedControl;
                }
            }
        }

        if (eq(u8, name, "hugetlb")) {
            var parts = std.mem.splitScalar(u8, key, '.');

            _ = parts.next();
            const size = parts.next().?;

            for (limits.hugepages) |page| {
                if (eq(u8, size, page.pageSize))
                    return error.ConflictingUnifiedControl;
            }
        }

        if (eq(u8, key, "cpuset.cpus") or eq(u8, key, "cpuset.mems"))
            try validateSet(value);

        limits.unified = unified;
    }
}
