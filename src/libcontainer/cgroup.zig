// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const oci = @import("ocispec").runtime;
const resource = @import("resources.zig");
const std = @import("std");

const linux = std.os.linux;
const sys = @import("linux_syscalls.zig");

const directory_flags: linux.O = .{ .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true };
const read_flags: linux.O = .{ .CLOEXEC = true, .NOFOLLOW = true };
const write_flags: linux.O = .{ .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true };

const max_path = 4096;

pub const CgroupError = error{
    InvalidContainerId,
    InvalidConfiguration,
    MemoryLimitBelowUsage,
    PathTooLong,
    OutOfMemory,
    CreateFailed,
    AlreadyExists,
    OpenFailed,
    ReadFailed,
    WriteFailed,
    IoWeightUnsupported,
    AttachFailed,
    ControllerUnavailable,
    DeviceFilterFailed,
    DeviceFilterPermissionDenied,
    CgroupBusy,
    DestroyFailed,
    InvalidEvents,
};

pub const Manager = enum {
    auto,
    cgroupfs,
    systemd,
    none,

    pub fn select(self: Manager, rootless: bool) !Manager {
        return switch (self) {
            .auto => if (rootless) .systemd else .cgroupfs,
            .cgroupfs => .cgroupfs,
            .systemd => .systemd,
            .none => if (rootless) .none else error.InvalidCgroupManager,
        };
    }
};

pub const ResourceConfig = struct {
    device_rules: []const oci.LinuxDeviceCgroup = &.{},
    unified: ?std.json.ArrayHashMap([]const u8) = null,
    cpu_weight: ?u64 = null,
    cpu_burst: ?u64 = null,
    cpu_idle: ?u1 = null,
    cpus: ?[]const u8 = null,
    mems: ?[]const u8 = null,
    cpu_quota: ?u64 = null,
    cpu_period: u64 = 100_000,
    memory_max: ?u64 = null,
    memory_min: ?u64 = null,
    memory_low: ?u64 = null,
    memory_high: ?u64 = null,
    memory_oom_group: ?bool = null,
    memory_swap_high: ?u64 = null,
    memory_max_unlimited: bool = false,
    memory_high_unlimited: bool = false,
    memory_swap_high_unlimited: bool = false,
    memory_swap_unlimited: bool = false,
    check_before_update: bool = false,
    memory_swap_max: ?u64 = null,
    pids_max: ?u64 = null,
    io_max: ?[]const u8 = null,
    block_io: ?oci.LinuxBlockIo = null,
    hugepages: []const oci.LinuxHugepageLimit = &.{},
    rdma: ?std.json.ArrayHashMap(oci.LinuxRdma) = null,

    fn needsCpu(self: ResourceConfig) bool {
        return self.cpu_quota != null or self.cpu_weight != null or self.cpu_burst != null or self.cpu_idle != null;
    }

    pub fn needsCpuset(self: ResourceConfig) bool {
        return self.cpus != null or self.mems != null;
    }

    fn needsMemory(self: ResourceConfig) bool {
        return self.memory_max != null or self.memory_min != null or self.memory_low != null or
            self.memory_high != null or self.memory_oom_group != null or self.memory_swap_high != null or
            self.memory_swap_max != null or self.memory_swap_unlimited or self.memory_max_unlimited or
            self.memory_high_unlimited or self.memory_swap_high_unlimited;
    }

    pub fn hasLimits(self: ResourceConfig) bool {
        return self.device_rules.len != 0 or self.needsControllers();
    }

    // Device filters attach directly to a leaf without enabling controllers.
    fn needsControllers(self: ResourceConfig) bool {
        return self.unified != null or self.needsCpu() or self.needsCpuset() or self.needsMemory() or
            self.pids_max != null or self.io_max != null or self.block_io != null or
            self.hugepages.len != 0 or self.rdma != null;
    }
};

// Null means unchanged. A signed -1 explicitly removes a hard limit.
pub const Update = struct {
    weight: ?u16 = null,
    period: ?u64 = null,
    quota: ?i64 = null,
    shares: ?u64 = null,
    cpus: ?[]const u8 = null,
    mems: ?[]const u8 = null,
    memory: ?i64 = null,
    reservation: ?i64 = null,
    swap: ?i64 = null,
    pids: ?i64 = null,

    pub fn validate(self: Update) !void {
        if (std.meta.eql(self, Update{}))
            return error.MissingResourceUpdate;

        if (self.weight) |n|
            _ = try resource.ioWeight(n);

        if (self.shares) |n|
            _ = try resource.cpuWeight(n);

        if (self.period) |n|
            if (n < 1000 or n > 1000000)
                return error.InvalidCpuPeriod;

        if (self.quota) |n|
            if (n != -1 and n < 1000)
                return error.InvalidCpuQuota;

        if (self.cpus) |set|
            try resource.validateSet(set);

        if (self.mems) |set|
            try resource.validateSet(set);

        if ((self.memory orelse 0) < -1 or (self.swap orelse 0) < -1 or (self.reservation orelse 0) < 0 or
            (self.pids orelse 0) < -1)
            return error.InvalidResourceLimit;

        if (self.memory) |ram|
            try self.validateMemory(ram);
    }

    fn validateMemory(self: Update, ram: i64) !void {
        if (ram >= 0 and (self.reservation orelse 0) > ram)
            return error.InvalidMemoryReservation;

        if (self.swap) |total| {
            if (total == -1) return;

            if (ram == -1)
                return error.SwapRequiresMemoryLimit;

            if (total < ram)
                return error.InvalidMemorySwap;
        }
    }

    fn number(a: std.mem.Allocator, n: anytype) ![]const u8 {
        if (n == -1) return "max";

        return std.fmt.allocPrint(a, "{d}", .{n});
    }

    fn cpuMax(self: Update, a: std.mem.Allocator, current: []const u8) ![]const u8 {
        var fields = std.mem.tokenizeAny(u8, current, " \n");
        const quota = fields.next() orelse return error.InvalidCpuQuota;
        const period = fields.next() orelse return error.InvalidCpuPeriod;
        var quota_buf: [20]u8 = undefined;
        var period_buf: [20]u8 = undefined;
        const new_quota = if (self.quota) |n|
            if (n == -1) "max" else try std.fmt.bufPrint(&quota_buf, "{d}", .{n})
        else
            quota;

        const new_period = if (self.period) |n|
            try std.fmt.bufPrint(&period_buf, "{d}", .{n})
        else
            period;

        return std.fmt.allocPrint(a, "{s} {s}", .{ new_quota, new_period });
    }

    pub fn apply(self: Update, allocator: std.mem.Allocator, fd: linux.fd_t) !void {
        try self.validate();
        var arena = std.heap.ArenaAllocator.init(allocator);

        defer arena.deinit();

        const a = arena.allocator();
        // Resolve every control through the pinned, verified leaf, even if
        // another process renames or replaces the original cgroup path.
        const leaf = try std.fmt.allocPrint(a, "/proc/self/fd/{d}", .{fd});
        const parent = try std.fmt.allocPrint(a, "{s}/..", .{leaf});
        var changes: std.json.ArrayHashMap([]const u8) = .{};
        const plan = &changes.map;

        if (self.period != null or self.quota != null)
            try plan.put(a, "cpu.max", "");

        if (self.shares) |n|
            try plan.put(a, "cpu.weight", try number(a, try resource.cpuWeight(n)));

        if (self.weight) |n|
            try plan.put(a, "io.weight", try number(a, try resource.ioWeight(n)));

        if (self.mems) |set|
            try plan.put(a, "cpuset.mems", set);

        if (self.cpus) |set|
            try plan.put(a, "cpuset.cpus", set);

        if (self.pids) |n|
            try plan.put(a, "pids.max", try number(a, n));

        if (self.reservation) |n|
            try plan.put(a, "memory.low", try number(a, n));

        if (self.swap) |n|
            try plan.put(a, "memory.swap.max", try number(a, n));

        if (self.memory) |n|
            try plan.put(a, "memory.max", try number(a, n));

        // A container created without limits may need new controllers.
        var missing: std.json.ArrayHashMap([]const u8) = .{};

        for (plan.keys()) |key| {
            const name = try a.dupeSentinel(u8, key, 0);

            if (linux.faccessat(fd, name.ptr, linux.F_OK, 0) != 0)
                try missing.map.put(a, key, "");
        }

        if (missing.map.count() != 0)
            try enableControllers(parent, .{ .unified = missing });

        var buf: [4096]u8 = undefined;

        if (plan.getPtr("cpu.max")) |value|
            value.* = try self.cpuMax(a, try readFile(leaf, "cpu.max", &buf));

        if (self.reservation != null or (self.swap orelse -1) >= 0) {
            const ram = self.memory orelse blk: {
                const current = std.mem.trim(u8, try readFile(leaf, "memory.max", &buf), " \n");
                break :blk if (std.mem.eql(u8, current, "max")) @as(i64, -1) else try std.fmt.parseInt(i64, current, 10);
            };
            try self.validateMemory(ram);

            if (self.swap) |total| {
                if (total >= 0)
                    plan.getPtr("memory.swap.max").?.* = try number(a, total - ram);
            }
        }

        inline for (.{ "cpuset.cpus", "cpuset.mems" }) |name| {
            if (plan.get(name)) |set| {
                // Check the parent to allow moving off the current CPU set.
                const effective = try readFile(parent, name ++ ".effective", &buf);

                if (!try resource.intersects(set, effective))
                    return error.InvalidCpuSet;
            }
        }

        if (self.weight) |n| {
            if (linux.faccessat(fd, "io.bfq.weight", linux.F_OK, 0) == 0) {
                if (linux.faccessat(fd, "io.weight", linux.F_OK, 0) != 0)
                    _ = plan.orderedRemove("io.weight");

                // Keep memory.max last since lowering it may trigger OOM.
                const limit = plan.get("memory.max");

                _ = plan.orderedRemove("memory.max");
                try plan.put(a, "io.bfq.weight", try number(a, n));

                if (limit) |value|
                    try plan.put(a, "memory.max", value);
            }
        }

        // Preflight every file before changing a limit. Kernel writes are
        // independent, so restore earlier values if a later write fails.
        const old = try a.alloc([]const u8, plan.count());

        for (plan.keys(), old) |key, *saved| {
            const raw = try readFile(leaf, key, &buf);

            if (raw.len == buf.len)
                return error.ReadFailed;

            var value = std.mem.trimEnd(u8, raw, "\n");

            if (std.mem.startsWith(u8, key, "io.")) {
                var lines = std.mem.splitScalar(u8, value, '\n');

                value = lines.first();

                if (std.mem.startsWith(u8, value, "default "))
                    value = value["default ".len..];
            }
            saved.* = if (value.len == 0)
                "\n"
            else
                try a.dupe(u8, value);
        }

        var done: usize = 0;

        errdefer while (done > 0) {
            done -= 1;
            writeFile(leaf, plan.keys()[done], old[done]) catch |err|
                std.log.err("failed to restore {s}: {s}", .{ plan.keys()[done], @errorName(err) });
        };

        for (plan.keys(), plan.values()) |key, value| {
            try writeFile(leaf, key, value);
            done += 1;
        }
    }
};

test "live changes preserve the other CPU bandwidth field" {
    const a = std.testing.allocator;
    const quota = try (Update{ .quota = 50000 }).cpuMax(a, "max 200000\n");

    defer a.free(quota);
    try std.testing.expectEqualStrings("50000 200000", quota);
    const period = try (Update{ .period = 75000 }).cpuMax(a, quota);

    defer a.free(period);
    try std.testing.expectEqualStrings("50000 75000", period);
    const unlimited = try (Update{ .quota = -1 }).cpuMax(a, period);

    defer a.free(unlimited);
    try std.testing.expectEqualStrings("max 75000", unlimited);
}

test "live resource validation rejects invalid requests before writing" {
    try std.testing.expectError(error.MissingResourceUpdate, (Update{}).validate());
    try std.testing.expectError(error.InvalidCpuPeriod, (Update{ .period = 999 }).validate());
    try std.testing.expectError(error.InvalidCpuQuota, (Update{ .quota = 0 }).validate());
    try std.testing.expectError(error.InvalidResourceLimit, (Update{ .pids = -2 }).validate());
    try std.testing.expectError(error.InvalidMemorySwap, (Update{ .memory = 512, .swap = 256 }).validate());
    try std.testing.expectError(error.SwapRequiresMemoryLimit, (Update{ .memory = -1, .swap = 512 }).validate());
    try std.testing.expectError(error.InvalidMemoryReservation, (Update{ .memory = 100, .reservation = 101 }).validate());
    try (Update{ .memory = -1, .swap = -1, .quota = -1, .pids = -1 }).validate();
}

pub const Cgroup = struct {
    allocator: std.mem.Allocator,
    path: [:0]u8,
    container_id: [:0]u8,
    parent_fd: linux.fd_t,

    const Self = @This();

    // Release allocated memory.
    // Does not remove the cgroup directory.
    pub fn deinit(self: *Cgroup) void {
        _ = linux.close(self.parent_fd);

        self.allocator.free(self.container_id);
        self.allocator.free(self.path);

        self.* = undefined;
    }

    // Configure container resource limits.
    pub fn configure(
        self: *Self,
        config: ResourceConfig,
    ) CgroupError!void {
        try self.configureControls(config);
        try self.configureDevices(config.device_rules);
    }

    pub fn configureControls(self: *Self, config: ResourceConfig) CgroupError!void {
        var buffer: [128]u8 = undefined;

        if (config.memory_max) |limit| {
            if (config.check_before_update) {
                const current = try self.readControl("memory.current", &buffer);
                const usage = std.fmt.parseUnsigned(u64, std.mem.trim(u8, current, " \n"), 10) catch return error.ReadFailed;

                if (limit < usage)
                    return error.MemoryLimitBelowUsage;
            }
        }

        if (config.cpu_quota) |quota| {
            if (quota == 0 or config.cpu_period == 0)
                return error.InvalidConfiguration;

            const value = std.fmt.bufPrint(
                &buffer,
                "{d} {d}",
                .{ quota, config.cpu_period },
            ) catch return error.InvalidConfiguration;

            try self.writeControl("cpu.max", value);
        }

        if (config.cpu_burst) |burst|
            try self.writeNumber("cpu.max.burst", burst);

        if (config.cpu_weight) |weight|
            try self.writeNumber("cpu.weight", weight);

        if (config.cpu_idle) |idle|
            try self.writeNumber("cpu.idle", idle);

        if (config.mems) |mems|
            try self.writeSet("cpuset.mems", mems);

        if (config.cpus) |cpus|
            try self.writeSet("cpuset.cpus", cpus);

        if (config.memory_min) |limit|
            try self.writeNumber("memory.min", limit);

        if (config.memory_low) |limit|
            try self.writeNumber("memory.low", limit);

        if (config.memory_high_unlimited) {
            try self.writeControl("memory.high", "max");
        } else if (config.memory_high) |limit| {
            try self.writeNumber("memory.high", limit);
        }

        if (config.memory_oom_group) |group|
            try self.writeNumber("memory.oom.group", @intFromBool(group));

        if (config.memory_swap_high_unlimited) {
            try self.writeControl("memory.swap.high", "max");
        } else if (config.memory_swap_high) |limit| {
            try self.writeNumber("memory.swap.high", limit);
        }

        if (config.memory_swap_unlimited) {
            try self.writeControl("memory.swap.max", "max");
        } else if (config.memory_swap_max) |limit| {
            try self.writeNumber("memory.swap.max", limit);
        }

        if (config.memory_max_unlimited) {
            try self.writeControl("memory.max", "max");
        } else if (config.memory_max) |limit| {
            try self.writeNumber("memory.max", limit);
        }

        if (config.pids_max) |limit| {
            const value = std.fmt.bufPrint(
                &buffer,
                "{d}",
                .{limit},
            ) catch return error.InvalidConfiguration;

            try self.writeControl("pids.max", value);
        }

        if (config.io_max) |limit| {
            try self.writeControl("io.max", limit);
        }

        if (config.block_io) |io|
            try self.configureIo(io);

        for (config.hugepages) |page| {
            try self.configureHugepage(page);
        }

        if (config.rdma) |rdma| {
            var it = rdma.map.iterator();

            while (it.next()) |entry| {
                const name = entry.key_ptr.*;
                const limit = entry.value_ptr.*;
                resource.validateRdma(name, limit) catch return error.InvalidConfiguration;
                var line = std.Io.Writer.fixed(&buffer);
                line.writeAll(name) catch return error.InvalidConfiguration;

                if (limit.hcaHandles) |n|
                    line.print(" hca_handle={d}", .{n}) catch return error.InvalidConfiguration;

                if (limit.hcaObjects) |n|
                    line.print(" hca_object={d}", .{n}) catch return error.InvalidConfiguration;

                try self.writeControl("rdma.max", line.buffered());
            }
        }

        if (config.unified) |unified| {
            var it = unified.map.iterator();

            while (it.next()) |entry| {
                const key = entry.key_ptr.*;
                const value = entry.value_ptr.*;

                _ = resource.controller(key) catch return error.InvalidConfiguration;

                if (resource.typedMemory(key)) continue;

                if (std.mem.eql(u8, key, "cpuset.cpus")) {
                    try self.writeSet("cpuset.cpus", value);
                } else if (std.mem.eql(u8, key, "cpuset.mems")) {
                    try self.writeSet("cpuset.mems", value);
                } else {
                    var lines = std.mem.tokenizeScalar(u8, value, '\n');

                    if (lines.peek() == null)
                        return error.InvalidConfiguration;

                    while (lines.next()) |line| try self.writeControl(key, line);
                }
            }
        }
    }

    pub fn configureDevices(self: *Self, rules: []const oci.LinuxDeviceCgroup) CgroupError!void {
        return self.configureDevicesWithFallback(rules, false);
    }

    pub fn configureDevicesWithFallback(self: *Self, rules: []const oci.LinuxDeviceCgroup, rootless: bool) CgroupError!void {
        if (rules.len == 0) return;

        const fd = try openAt(self.parent_fd, self.container_id.ptr, directory_flags);

        defer _ = linux.close(fd);

        const devices = @import("devices.zig");
        devices.attach(fd, rules) catch |err| {
            if (devices.canInherit(rootless, rules, err)) {
                std.log.warn("rootless BPF permission denied: skipping the OCI blanket device deny rule, only inherited device restrictions apply", .{});

                return;
            }
            std.log.err("cannot enforce device rules via cgroup BPF: {s}", .{@errorName(err)});

            if (err == error.PermissionDenied)
                return error.DeviceFilterPermissionDenied;

            return error.DeviceFilterFailed;
        };
    }

    fn configureIo(self: *Self, io: oci.LinuxBlockIo) CgroupError!void {
        var buffer: [128]u8 = undefined;

        if (io.weight) |weight| {
            const value = resource.ioWeight(weight) catch return error.InvalidConfiguration;
            const generic = try self.hasControl("io.weight");
            const bfq = try self.hasControl("io.bfq.weight");

            if (!generic and !bfq)
                return error.IoWeightUnsupported;

            if (generic)
                try self.writeNumber("io.weight", value);

            if (bfq)
                try self.writeNumber("io.bfq.weight", weight);
        }

        if (io.weightDevice) |devices| {
            for (devices) |device| {
                const value = resource.ioWeight(device.weight orelse return error.InvalidConfiguration) catch return error.InvalidConfiguration;
                const line = std.fmt.bufPrint(&buffer, "{d}:{d} {d}", .{ device.major, device.minor, value }) catch return error.InvalidConfiguration;

                if (try self.hasControl("io.weight")) {
                    if (self.writeControl("io.weight", line)) |_| {
                        continue;
                    } else |err| {
                        if (err != error.IoWeightUnsupported) return err;
                    }
                }

                // BFQ uses the original blkio scale on devices without iocost.
                if (!try self.hasControl("io.bfq.weight"))
                    return error.IoWeightUnsupported;

                const bfq = std.fmt.bufPrint(&buffer, "{d}:{d} {d}", .{ device.major, device.minor, device.weight.? }) catch return error.InvalidConfiguration;

                try self.writeControl("io.bfq.weight", bfq);
            }
        }

        // io.max updates only the named key, one device per write.
        inline for (resource.throttles) |field| {
            if (@field(io, field[0])) |devices| {
                for (devices) |device| {
                    const line = std.fmt.bufPrint(&buffer, "{d}:{d} " ++ field[1] ++ "={d}", .{ device.major, device.minor, device.rate }) catch return error.InvalidConfiguration;

                    try self.writeControl("io.max", line);
                }
            }
        }
    }

    fn hasControl(self: *Self, name: []const u8) CgroupError!bool {
        var path: [max_path]u8 = undefined;
        const target = std.fmt.bufPrintSentinel(&path, "{s}/{s}", .{ self.path, name }, 0) catch return error.PathTooLong;

        return switch (linux.errno(linux.access(target.ptr, linux.F_OK))) {
            .SUCCESS => true,
            .NOENT => false,
            else => error.OpenFailed,
        };
    }

    fn configureHugepage(self: *Self, page: oci.LinuxHugepageLimit) CgroupError!void {
        resource.validatePageSize(page.pageSize) catch return error.InvalidConfiguration;
        var buf: [64]u8 = undefined;
        const reserved = std.fmt.bufPrint(&buf, "hugetlb.{s}.rsvd.max", .{page.pageSize}) catch return error.InvalidConfiguration;
        // Fall back to usage accounting only on kernels without reservations.
        if (try self.hasControl(reserved))
            return self.writeNumber(reserved, page.limit);

        const usage = std.fmt.bufPrint(&buf, "hugetlb.{s}.max", .{page.pageSize}) catch return error.InvalidConfiguration;

        try self.writeNumber(usage, page.limit);
    }

    // Attach a process using its host PID.
    pub fn attach(
        self: *Self,
        pid: linux.pid_t,
    ) CgroupError!void {
        if (pid <= 0)
            return error.AttachFailed;

        var buffer: [32]u8 = undefined;

        const value = std.fmt.bufPrint(
            &buffer,
            "{d}",
            .{pid},
        ) catch return error.AttachFailed;

        self.writeControl(
            "cgroup.procs",
            value,
        ) catch |err| {
            std.log.err(
                "attach pid {d} to {s}: {s}",
                .{ pid, self.path, @errorName(err) },
            );

            return error.AttachFailed;
        };

        std.log.debug(
            "attached pid {d} to {s}",
            .{ pid, self.path },
        );
    }

    // Determine whether the cgroup or its descendants
    // contain live processes.
    pub fn isPopulated(
        self: *Self,
    ) CgroupError!bool {
        var buffer: [512]u8 = undefined;

        const content = try self.readControl(
            "cgroup.events",
            &buffer,
        );

        var lines = std.mem.tokenizeScalar(
            u8,
            content,
            '\n',
        );

        while (lines.next()) |line| {
            if (std.mem.eql(u8, line, "populated 0"))
                return false;

            if (std.mem.eql(u8, line, "populated 1"))
                return true;
        }

        return error.InvalidEvents;
    }

    // Remove an empty container cgroup.
    pub fn destroy(self: *Cgroup) CgroupError!void {
        std.log.debug(
            "destroy cgroup: {s}, parent_fd={d}",
            .{ self.path, self.parent_fd },
        );

        const rc = linux.unlinkat(
            self.parent_fd,
            self.container_id.ptr,
            linux.AT.REMOVEDIR,
        );

        const err = linux.errno(rc);

        // systemd may already have collected the empty scope.
        if (err == .NOENT) return;

        if (err != .SUCCESS) {
            std.log.err("unlinkat({s}) failed: errno={t}", .{ self.path, err });

            return switch (err) {
                .BUSY, .NOTEMPTY => error.CgroupBusy,
                else => error.DestroyFailed,
            };
        }

        std.log.debug(
            "cgroup removed: {s}",
            .{self.path},
        );
    }

    // Write a cgroup control file.
    fn writeNumber(self: *Self, name: []const u8, number: u64) CgroupError!void {
        var buf: [20]u8 = undefined;

        try self.writeControl(name, std.fmt.bufPrint(&buf, "{d}", .{number}) catch return error.InvalidConfiguration);
    }

    fn writeSet(self: *Self, comptime name: []const u8, value: []const u8) CgroupError!void {
        var buf: [4096]u8 = undefined;
        const effective = try self.readControl(name ++ ".effective", &buf);
        const usable = resource.intersects(value, effective) catch return error.InvalidConfiguration;

        if (!usable)
            return error.InvalidConfiguration;

        try self.writeControl(name, value);
    }

    pub fn writeControl(
        self: *Self,
        name: []const u8,
        value: []const u8,
    ) CgroupError!void {
        try writeFile(self.path, name, value);
    }

    // Read a cgroup control file.
    pub fn readControl(
        self: *Self,
        name: []const u8,
        buffer: []u8,
    ) CgroupError![]const u8 {
        return readFile(self.path, name, buffer);
    }
};

// Create a container cgroup.
pub fn create(
    allocator: std.mem.Allocator,
    parent: []const u8,
    container_id: []const u8,
) CgroupError!Cgroup {
    if (!validContainerId(container_id)) {
        return error.InvalidContainerId;
    }

    const clean_parent = std.mem.trimEnd(
        u8,
        parent,
        "/",
    );

    var parent_buffer: [max_path]u8 = undefined;

    const parent_z = std.fmt.bufPrintSentinel(&parent_buffer, "{s}", .{clean_parent}, 0) catch return error.PathTooLong;

    // Open the parent cgroup directory.
    const parent_fd = try openLogged(parent_z.ptr, .{ .DIRECTORY = true, .CLOEXEC = true });

    errdefer _ = linux.close(parent_fd);

    const id_z = allocator.dupeSentinel(u8, container_id, 0) catch return error.CreateFailed;

    errdefer allocator.free(id_z);

    var path_buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrint(
        &path_buffer,
        "{s}/{s}",
        .{ clean_parent, container_id },
    ) catch return error.PathTooLong;

    const owned_path = allocator.dupeSentinel(u8, path, 0) catch return error.CreateFailed;

    errdefer allocator.free(owned_path);

    // Create relative to the parent descriptor.
    const mkdir_err = linux.errno(linux.mkdirat(parent_fd, id_z.ptr, 0o755));

    if (mkdir_err != .SUCCESS) {
        std.log.err("mkdirat({s}) failed: errno={t}", .{ owned_path, mkdir_err });

        return error.CreateFailed;
    }

    std.log.debug(
        "created cgroup: {s}, parent_fd={d}",
        .{ owned_path, parent_fd },
    );

    return Cgroup{
        .allocator = allocator,
        .path = owned_path,
        .container_id = id_z,
        .parent_fd = parent_fd,
    };
}

const mount_root = "/sys/fs/cgroup";

fn openLogged(path: [*:0]const u8, flags: linux.O) CgroupError!linux.fd_t {
    const rc = linux.open(path, flags, 0);
    const err = linux.errno(rc);

    if (err != .SUCCESS) {
        std.log.err("open({s}) failed: errno={t}", .{ path, err });

        return error.OpenFailed;
    }

    return @intCast(rc);
}

fn openAt(dir: linux.fd_t, path: [*:0]const u8, flags: linux.O) CgroupError!linux.fd_t {
    const rc = linux.openat(dir, path, flags, 0);

    if (linux.errno(rc) != .SUCCESS)
        return error.OpenFailed;

    return @intCast(rc);
}

pub fn membership(pid: linux.pid_t, buf: []u8) ![]const u8 {
    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buf, "/proc/{d}/cgroup", .{pid}, 0);
    const fd = openAt(linux.AT.FDCWD, path.ptr, .{ .CLOEXEC = true }) catch return error.ReadMembershipFailed;

    defer _ = linux.close(fd);

    const n = linux.read(fd, buf.ptr, buf.len);

    if (linux.errno(n) != .SUCCESS or n == 0 or n == buf.len)
        return error.ReadMembershipFailed;

    var lines = std.mem.tokenizeScalar(u8, buf[0..n], '\n');

    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "0::/")) return line[3..];
    }

    return error.CgroupV2Required;
}

// Work only inside a contiguous delegation owned by the caller. When
// controllers are needed, a populated leaf cannot enable them (cgroup v2's
// no-internal-process rule). Look for the nearest empty delegated ancestor.
pub fn delegatedParent(buf: []u8, limits: ResourceConfig) ![]const u8 {
    var raw: [max_path]u8 = undefined;
    const member = try membership(linux.getpid(), &raw);

    if (!validMembership(member))
        return error.InvalidCgroupPath;

    var path: []const u8 = try std.fmt.bufPrint(buf, "{s}{s}", .{ mount_root, if (member.len == 1) "" else member });

    while (true) {
        var storage: [max_path]u8 = undefined;
        const z = try std.fmt.bufPrintSentinel(&storage, "{s}", .{path}, 0);
        const fd = openAt(linux.AT.FDCWD, z.ptr, directory_flags) catch return error.CgroupNotDelegated;

        defer _ = linux.close(fd);
        _ = try directoryInode(fd);

        for ([_][*:0]const u8{ ".", "cgroup.procs", "cgroup.subtree_control" }) |name| {
            var st: linux.Statx = undefined;
            const rc = linux.statx(fd, name, linux.AT.SYMLINK_NOFOLLOW, .{ .UID = true, .MODE = true }, &st);

            if (linux.errno(rc) != .SUCCESS or !st.mask.UID or !st.mask.MODE or
                st.uid != linux.geteuid() or st.mode & 0o200 == 0)
                return error.CgroupNotDelegated;
        }

        if (!limits.needsControllers() or path.len == mount_root.len)
            return path;

        const procs = try openAt(fd, "cgroup.procs", read_flags);

        defer _ = linux.close(procs);

        var byte: [1]u8 = undefined;
        const n = linux.read(procs, &byte, byte.len);

        if (linux.errno(n) != .SUCCESS)
            return error.ReadFailed;

        if (n == 0) return path;
        path = std.fs.path.dirname(path) orelse return error.InvalidCgroupPath;
    }
}

fn validMembership(path: []const u8) bool {
    if (std.mem.eql(u8, path, "/")) return true;

    if (path.len == 0 or path[0] != '/') return false;
    var parts = std.mem.splitScalar(u8, path[1..], '/');

    while (parts.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, ".."))
            return false;
    }

    return true;
}

fn below(path: []const u8, base: []const u8) bool {
    return path.len > base.len and path[base.len] == '/' and std.mem.startsWith(u8, path, base);
}

// Relative OCI paths start at the delegation. Absolute paths are relative
// to the mount and must name a descendant of that same delegation.
pub fn resolveDelegated(buf: []u8, base: []const u8, id: []const u8, configured: ?[]const u8) ![]const u8 {
    const raw = configured orelse id;
    const path = if (std.mem.startsWith(u8, raw, "/"))
        try std.fmt.bufPrint(buf, "{s}{s}", .{ mount_root, raw })
    else
        try std.fmt.bufPrint(buf, "{s}/{s}", .{ base, raw });

    if (!below(path, base))
        return error.InvalidCgroupPath;

    var parts = std.mem.splitScalar(u8, path[base.len + 1 ..], '/');

    while (parts.next()) |part| {
        if (!validContainerId(part))
            return error.InvalidCgroupPath;
    }

    return path;
}

test "delegated cgroupfs confines OCI paths to the caller's subtree" {
    const base = mount_root ++ "/user.slice/user@1000.service";
    var buf: [max_path]u8 = undefined;

    try std.testing.expectEqualStrings(base ++ "/demo", try resolveDelegated(&buf, base, "demo", null));
    try std.testing.expectEqualStrings(base ++ "/team/job", try resolveDelegated(&buf, base, "demo", "team/job"));
    try std.testing.expectEqualStrings(base ++ "/job", try resolveDelegated(&buf, base, "demo", "/user.slice/user@1000.service/job"));

    for ([_][]const u8{ "", "../escape", "/other", "/user.slice/user@1000.service2/job", "group//job", "group/.", "a:b:c" }) |bad|
        try std.testing.expectError(error.InvalidCgroupPath, resolveDelegated(&buf, base, "demo", bad));
    try std.testing.expect(!validMembership("/../outside"));
    const devices_only = ResourceConfig{ .device_rules = &.{.{ .allow = false }} };

    try std.testing.expect(devices_only.hasLimits());
    try std.testing.expect(!devices_only.needsControllers());
    try std.testing.expectError(error.InvalidCgroupPath, prepareSubtree(base, mount_root, .{}));
}

// Both /team/job and team/job are relative to the cgroupfs mount.
// The last component is always created exclusively for this container.
pub fn resolvePath(buf: []u8, parent: []const u8, id: []const u8, configured: ?[]const u8) ![]const u8 {
    const path = if (configured) |raw| blk: {
        const relative = if (std.mem.startsWith(u8, raw, "/"))
            raw[1..]
        else
            raw;

        break :blk std.fmt.bufPrint(buf, "{s}/{s}", .{ mount_root, relative }) catch return error.PathTooLong;
    } else std.fmt.bufPrint(buf, "{s}/{s}", .{ std.mem.trimEnd(u8, parent, "/"), id }) catch return error.PathTooLong;

    if (!std.mem.startsWith(u8, path, mount_root ++ "/"))
        return error.InvalidCgroupPath;

    var parts = std.mem.splitScalar(u8, path[mount_root.len + 1 ..], '/');

    while (parts.next()) |part| {
        if (!validContainerId(part))
            return error.InvalidCgroupPath;
    }

    return path;
}

// Ancestors may be shared with other containers. Only the leaf is owned.
pub fn prepareParent(parent: []const u8, limits: ResourceConfig) !void {
    return prepareSubtree(mount_root, parent, limits);
}

pub fn prepareSubtree(base: []const u8, parent: []const u8, limits: ResourceConfig) !void {
    if (!std.mem.eql(u8, parent, base) and !below(parent, base))
        return error.InvalidCgroupPath;

    if (!std.mem.eql(u8, parent, mount_root) and !std.mem.startsWith(u8, parent, mount_root ++ "/"))
        return error.InvalidCgroupPath;

    var end: usize = base.len;

    while (true) {
        const current = parent[0..end];

        if (end != base.len) {
            if (!validContainerId(std.fs.path.basename(current)))
                return error.InvalidCgroupPath;

            try createParent(current);
        }

        var buffer: [max_path]u8 = undefined;
        const z = try std.fmt.bufPrintSentinel(&buffer, "{s}", .{current}, 0);
        const fd = try openAt(linux.AT.FDCWD, z.ptr, directory_flags);

        defer _ = linux.close(fd);
        _ = try directoryInode(fd);
        try enableControllers(current, limits);

        if (end == parent.len) break;
        end = std.mem.indexOfScalarPos(u8, parent, end + 1, '/') orelse parent.len;
    }
}

pub fn createParent(
    parent: []const u8,
) CgroupError!void {
    var buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrintSentinel(&buffer, "{s}", .{parent}, 0) catch return error.PathTooLong;

    const err = linux.errno(linux.mkdir(path.ptr, 0o755));

    if (err != .SUCCESS and err != .EXIST) {
        std.log.err("mkdir({s}) failed: errno={t}", .{ path, err });

        return error.CreateFailed;
    }
}

// A delegated scope must move init to the leaf before enabling controllers.
pub fn enableControllers(parent: []const u8, limits: ResourceConfig) CgroupError!void {
    if (!limits.needsControllers()) return;
    var buffer: [4096]u8 = undefined;
    const available = try readFile(parent, "cgroup.controllers", &buffer);
    var command: [4096]u8 = undefined;
    var writer = std.Io.Writer.fixed(&command);
    const controllers = .{
        .{ "cpu", limits.needsCpu() },
        .{ "cpuset", limits.needsCpuset() },
        .{ "memory", limits.needsMemory() },
        .{ "pids", limits.pids_max != null },
        .{ "io", limits.block_io != null or limits.io_max != null },
        .{ "hugetlb", limits.hugepages.len != 0 },
        .{ "rdma", limits.rdma != null },
    };

    inline for (controllers) |controller| {
        if (controller[1]) {
            if (!containsController(available, controller[0])) {
                std.log.err("{s} controller unavailable under {s}", .{ controller[0], parent });

                return error.ControllerUnavailable;
            }

            if (writer.end != 0)
                writer.writeByte(' ') catch return error.InvalidConfiguration;

            writer.writeAll("+" ++ controller[0]) catch return error.InvalidConfiguration;
        }
    }

    if (limits.unified) |unified| {
        var it = unified.map.iterator();

        while (it.next()) |entry| {
            const name = resource.controller(entry.key_ptr.*) catch return error.InvalidConfiguration;

            if (std.mem.eql(u8, name, "cgroup")) continue;

            if (!containsController(available, name)) {
                std.log.err("{s} controller unavailable under {s}", .{ name, parent });

                return error.ControllerUnavailable;
            }

            var tokens = std.mem.tokenizeScalar(u8, writer.buffered(), ' ');
            const enabled = while (tokens.next()) |token| {
                if (std.mem.eql(u8, token[1..], name)) break true;
            } else false;

            if (enabled) continue;

            if (writer.end != 0)
                writer.writeByte(' ') catch return error.InvalidConfiguration;

            writer.print("+{s}", .{name}) catch return error.InvalidConfiguration;
        }
    }

    if (writer.end == 0) return;
    try writeFile(parent, "cgroup.subtree_control", writer.buffered());
}

test "manager selection preserves rootful ownership and rootless isolation" {
    try std.testing.expectEqual(Manager.cgroupfs, try Manager.auto.select(false));
    try std.testing.expectEqual(Manager.systemd, try Manager.auto.select(true));
    try std.testing.expectEqual(Manager.none, try Manager.none.select(true));
    try std.testing.expectEqual(Manager.cgroupfs, try Manager.cgroupfs.select(true));
    try std.testing.expectError(error.InvalidCgroupManager, Manager.none.select(false));
    try std.testing.expectEqual(Manager.systemd, try Manager.systemd.select(false));
}

// Check controller availability.
fn containsController(
    available: []const u8,
    controller: []const u8,
) bool {
    var tokens = std.mem.tokenizeAny(
        u8,
        available,
        " \t\n",
    );

    while (tokens.next()) |token| {
        if (std.mem.eql(u8, token, controller))
            return true;
    }

    return false;
}

// Validate container IDs to prevent path traversal.
fn validContainerId(id: []const u8) bool {
    if (id.len == 0 or id.len > 255)
        return false;

    if (std.mem.eql(u8, id, ".") or
        std.mem.eql(u8, id, ".."))
        return false;

    for (id) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and
            ch != '-' and
            ch != '_' and
            ch != '.')
            return false;
    }

    return true;
}

// Write a cgroup filesystem control file.
fn writeFile(
    directory: []const u8,
    name: []const u8,
    value: []const u8,
) CgroupError!void {
    var buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrintSentinel(&buffer, "{s}/{s}", .{ directory, name }, 0) catch return error.PathTooLong;

    const fd = try openLogged(path.ptr, write_flags);

    defer _ = linux.close(fd);

    while (true) {
        const written = linux.write(
            fd,
            value.ptr,
            value.len,
        );

        const err = linux.errno(written);

        if (err != .SUCCESS) {
            if (err == .INTR)
                continue;

            if (err == .OPNOTSUPP and (std.mem.eql(u8, name, "io.weight") or std.mem.eql(u8, name, "io.bfq.weight")))
                return error.IoWeightUnsupported;

            std.log.err(
                "write({s}) failed: errno={t}",
                .{ path, err },
            );

            return error.WriteFailed;
        }

        if (written != value.len)
            return error.WriteFailed;

        break;
    }
}

// Read a cgroup filesystem control file.
fn readFile(
    directory: []const u8,
    name: []const u8,
    output: []u8,
) CgroupError![]const u8 {
    var buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrintSentinel(&buffer, "{s}/{s}", .{ directory, name }, 0) catch return error.PathTooLong;

    const fd = try openLogged(path.ptr, .{ .CLOEXEC = true });

    defer _ = linux.close(fd);

    var offset: usize = 0;

    while (offset < output.len) {
        const count = linux.read(
            fd,
            output[offset..].ptr,
            output.len - offset,
        );

        const err = linux.errno(count);

        if (err != .SUCCESS) {
            if (err == .INTR)
                continue;

            std.log.err(
                "read({s}) failed: errno={t}",
                .{ path, err },
            );

            return error.ReadFailed;
        }

        if (count == 0)
            break;

        offset += count;
    }

    return output[0..offset];
}

pub fn directoryInode(fd: linux.fd_t) !u64 {
    var fs: sys.Statfs = undefined;

    if (linux.errno(sys.fstatfs(fd, &fs)) != .SUCCESS or fs.f_type != sys.CGROUP2_SUPER_MAGIC)
        return error.InvalidFilesystem;

    var st: linux.Statx = undefined;
    const rc = linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &st);

    if (linux.errno(rc) != .SUCCESS or !st.mask.INO)
        return error.InvalidCgroupPath;

    return st.ino;
}

pub fn verifyIdentity(fd: linux.fd_t, path: []const u8, id: []const u8, inode: ?u64) !void {
    const actual = try directoryInode(fd);

    if (inode) |expected| {
        if (actual != expected)
            return error.InvalidCgroupPath;
    } else if (!std.mem.eql(u8, std.fs.path.basename(path), id)) {
        // Older records and systemd scopes use the container ID as the leaf.
        return error.InvalidCgroupPath;
    }
}

// Pin the verified directory for the entire operation, including rollback.
pub fn openVerified(a: std.mem.Allocator, path: []const u8, id: []const u8, inode: ?u64, pid: u32) !linux.fd_t {
    const z = try a.dupeSentinel(u8, path, 0);

    defer a.free(z);

    const fd = openAt(linux.AT.FDCWD, z.ptr, directory_flags) catch return error.OpenCgroupFailed;

    errdefer _ = linux.close(fd);

    try verifyIdentity(fd, path, id, inode);

    const procs = try openAt(fd, "cgroup.procs", read_flags);

    defer _ = linux.close(procs);

    if (!try containsPid(procs, pid))
        return error.ContainerCgroupMismatch;

    return fd;
}

fn containsPid(procs: linux.fd_t, pid: u32) !bool {
    var buf: [4096]u8 = undefined;
    var used: usize = 0;

    while (true) {
        const n = linux.read(procs, buf[used..].ptr, buf.len - used);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.ReadFailed,
        }

        if (n == 0)
            return used != 0 and try std.fmt.parseInt(u32, buf[0..used], 10) == pid;

        var rest = buf[0 .. used + n];

        while (std.mem.indexOfScalar(u8, rest, '\n')) |end| {
            const member = try std.fmt.parseInt(u32, rest[0..end], 10);

            if (member == pid) return true;

            rest = rest[end + 1 ..];
        }

        // Preserve a PID split across reads. A decimal u32 has at most ten digits.
        if (rest.len > 10)
            return error.Overflow;

        std.mem.copyForwards(u8, buf[0..rest.len], rest);
        used = rest.len;
    }
}

fn readAt(dir: linux.fd_t, name: [*:0]const u8, buf: []u8) ![]const u8 {
    const fd = try openAt(dir, name, read_flags);

    defer _ = linux.close(fd);

    while (true) {
        const n = linux.read(fd, buf.ptr, buf.len);

        switch (linux.errno(n)) {
            .SUCCESS => return if (n == 0) error.ReadFailed else buf[0..n],
            .INTR => continue,
            else => return error.ReadFailed,
        }
    }
}

pub fn freezeRequested(dir: linux.fd_t) !bool {
    var buf: [8]u8 = undefined;
    const value = std.mem.trimEnd(u8, try readAt(dir, "cgroup.freeze", &buf), "\n");

    if (std.mem.eql(u8, value, "1")) return true;

    if (std.mem.eql(u8, value, "0")) return false;

    return error.InvalidEvents;
}

pub fn requestFreeze(dir: linux.fd_t, frozen: bool) !void {
    const fd = try openAt(dir, "cgroup.freeze", write_flags);

    defer _ = linux.close(fd);

    const value = if (frozen) "1" else "0";

    while (true) {
        const written = linux.write(fd, value, 1);

        if (written == 1) return;

        if (linux.errno(written) != .INTR)
            return error.WriteFailed;
    }
}

pub fn waitFrozen(dir: linux.fd_t, frozen: bool, timeout_ms: u32) !void {
    var remaining = timeout_ms;

    while (true) {
        var buf: [512]u8 = undefined;
        const events = try readAt(dir, "cgroup.events", &buf);
        var lines = std.mem.tokenizeScalar(u8, events, '\n');

        const current = while (lines.next()) |line| {
            if (std.mem.eql(u8, line, "frozen 1")) break true;

            if (std.mem.eql(u8, line, "frozen 0")) break false;
        } else return error.InvalidEvents;

        if (current == frozen) return;

        if (remaining == 0)
            return error.FreezerTimeout;

        const delay: u32 = @min(remaining, 10);

        var duration: linux.timespec = .{ .sec = 0, .nsec = @intCast(delay * std.time.ns_per_ms) };
        var rest: linux.timespec = undefined;

        while (true) {
            switch (linux.errno(linux.nanosleep(&duration, &rest))) {
                .SUCCESS => break,
                .INTR => duration = rest,
                else => return error.FreezerSleepFailed,
            }
        }

        remaining -= delay;
    }
}

test "cgroup.procs matches complete PIDs across reads and at EOF" {
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    const dir = tmp.dir.handle;
    var split: [4102]u8 = undefined;
    for (0..2047) |i| @memcpy(split[i * 2 ..][0..2], "1\n");
    @memcpy(split[4094..], "12345\n6\n");

    const cases = [_]struct { data: []const u8, found: bool }{
        .{ .data = "", .found = false },
        .{ .data = "1234\n123456\n", .found = false },
        .{ .data = "1\n12345", .found = true },
        .{ .data = &split, .found = true },
    };

    for (cases) |case| {
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cgroup.procs", .data = case.data });
        const fd = try openAt(dir, "cgroup.procs", read_flags);

        defer _ = linux.close(fd);

        try std.testing.expectEqual(case.found, try containsPid(fd, 12345));
    }

    try std.testing.expectError(error.ReadFailed, containsPid(dir, 12345));
}

test "cgroup identity rejects ordinary directories" {
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    try std.testing.expectError(error.InvalidFilesystem, directoryInode(tmp.dir.handle));
}

test "cgroup v2 identity matches the inode of the mounted directory" {
    if (linux.access(mount_root ++ "/cgroup.controllers", linux.F_OK) != 0)
        return error.SkipZigTest;

    const fd = try openAt(linux.AT.FDCWD, mount_root, directory_flags);

    defer _ = linux.close(fd);

    const stat = try std.Io.Dir.cwd().statFile(std.testing.io, mount_root, .{});
    try std.testing.expectEqual(stat.inode, try directoryInode(fd));
}

test "control reads distinguish missing files, empty files and failed reads" {
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    const fd = tmp.dir.handle;
    var buf: [8]u8 = undefined;

    try std.testing.expectError(error.OpenFailed, freezeRequested(fd));
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cgroup.freeze", .data = "" });
    try std.testing.expectError(error.ReadFailed, freezeRequested(fd));

    // Opening a directory succeeds, but read returns EISDIR.
    try std.testing.expectError(error.ReadFailed, readAt(fd, ".", &buf));
}

test "freezer waits for kernel confirmation independently of requested state" {
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    const io = std.testing.io;
    const fd = tmp.dir.handle;

    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.freeze", .data = "0\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.events", .data = "populated 1\nfrozen 0\n" });
    try requestFreeze(fd, true);
    try std.testing.expect(try freezeRequested(fd));
    try std.testing.expectError(error.FreezerTimeout, waitFrozen(fd, true, 1));

    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.events", .data = "populated 1\nfrozen 1\n" });
    try waitFrozen(fd, true, 0);
    try requestFreeze(fd, false);
    try std.testing.expect(!try freezeRequested(fd));
    try std.testing.expectError(error.FreezerTimeout, waitFrozen(fd, false, 0));

    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.events", .data = "populated 1\n" });
    try std.testing.expectError(error.InvalidEvents, waitFrozen(fd, false, 0));
}

test "resource configuration writes control values and rejects invalid CPU limits" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    const path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", a);

    defer a.free(path);

    const id = try a.dupeSentinel(u8, "demo", 0);

    defer a.free(id);

    var group = Cgroup{ .allocator = a, .path = path, .container_id = id, .parent_fd = -1 };

    try std.testing.expectError(error.InvalidConfiguration, group.configure(.{ .cpu_quota = 0 }));
    try std.testing.expectError(error.InvalidConfiguration, group.configure(.{ .cpu_quota = 1, .cpu_period = 0 }));

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cpuset.cpus.effective", .data = "0-7\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cpuset.mems.effective", .data = "0\n" });
    try std.testing.expectError(error.InvalidConfiguration, group.configure(.{ .cpus = "8" }));
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "memory.current", .data = "4096\n" });
    try std.testing.expectError(error.MemoryLimitBelowUsage, group.configure(.{
        .memory_max = 4095,
        .check_before_update = true,
    }));
    const names = [_][]const u8{ "cpu.max", "cpu.weight", "cpu.max.burst", "cpu.idle", "cpuset.cpus", "cpuset.mems", "memory.max", "memory.high", "memory.swap.max", "pids.max" };

    for (names) |name| try tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = "" });

    try group.configure(.{
        .cpu_quota = 50000,
        .cpu_weight = 39,
        .cpu_burst = 5000,
        .cpu_idle = 1,
        .cpus = "1-3,5",
        .mems = "0",
        .memory_max = 4096,
        .check_before_update = true,
        .memory_high = 2048,
        .memory_swap_max = 0,
        .pids_max = 12,
    });
    var buffer: [128]u8 = undefined;

    for (names, [_][]const u8{ "50000 100000", "39", "5000", "1", "1-3,5", "0", "4096", "2048", "0", "12" }) |name, expected| {
        try std.testing.expectEqualStrings(expected, try group.readControl(name, &buffer));
    }
}

test "I/O weights and throttles, hugepage reservation fallback, and RDMA controls" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    const path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", a);

    defer a.free(path);

    const id = try a.dupeSentinel(u8, "demo", 0);

    defer a.free(id);

    var group = Cgroup{ .allocator = a, .path = path, .container_id = id, .parent_fd = -1 };
    const names = [_][]const u8{ "io.weight", "io.max", "hugetlb.2MB.rsvd.max", "hugetlb.2MB.max", "hugetlb.1GB.max", "rdma.max", "cgroup.subtree_control" };

    for (names) |name| try tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = "" });

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cgroup.controllers", .data = "io hugetlb rdma\n" });
    var rdma: std.json.ArrayHashMap(oci.LinuxRdma) = .{};

    defer rdma.map.deinit(a);
    try rdma.map.put(a, "mlx5_0", .{ .hcaHandles = 2, .hcaObjects = 100 });
    var pages = [_]oci.LinuxHugepageLimit{
        .{ .pageSize = "2MB", .limit = 4194304 },
        .{ .pageSize = "1GB", .limit = 0 },
    };
    var weights = [_]oci.LinuxWeightDevice{.{ .major = 8, .minor = 0, .weight = 1000 }};
    var rates = [_]oci.LinuxThrottleDevice{.{ .major = 8, .minor = 0, .rate = 300 }};
    var limits: ResourceConfig = .{};

    try resource.applyDevices(&limits, .{
        .blockIO = .{ .weightDevice = &weights, .throttleWriteIOPSDevice = &rates },
        .hugepageLimits = &pages,
        .rdma = rdma,
    });
    try enableControllers(path, limits);
    try group.configure(limits);
    var buf: [128]u8 = undefined;

    for (names, [_][]const u8{ "8:0 10000", "8:0 wiops=300", "4194304", "", "0", "mlx5_0 hca_handle=2 hca_object=100", "+io +hugetlb +rdma" }) |name, expected| {
        try std.testing.expectEqualStrings(expected, try group.readControl(name, &buf));
    }
}

test "reject invalid I/O, hugepage and RDMA requests" {
    var limits: ResourceConfig = .{};

    try std.testing.expectEqual(1, try resource.ioWeight(10));
    try std.testing.expectError(error.InvalidIoWeight, resource.ioWeight(1001));
    try std.testing.expectError(error.UnsupportedLeafWeight, resource.applyDevices(&limits, .{ .blockIO = .{ .leafWeight = 10 } }));
    var rates = [_]oci.LinuxThrottleDevice{.{ .major = -1, .minor = 0, .rate = 1 }};

    try std.testing.expectError(error.InvalidBlockDevice, resource.applyDevices(&limits, .{ .blockIO = .{ .throttleReadBpsDevice = &rates } }));
    rates[0].major = 8;
    rates[0].rate = 0;
    try std.testing.expectError(error.InvalidIoRate, resource.applyDevices(&limits, .{ .blockIO = .{ .throttleReadBpsDevice = &rates } }));
    try std.testing.expectError(error.InvalidHugepageSize, resource.validatePageSize("../2MB"));
    try std.testing.expectError(error.InvalidRdmaDevice, resource.validateRdma("x hca_handle=2", .{ .hcaObjects = 1 }));
    try std.testing.expectError(error.InvalidRdmaLimit, resource.validateRdma("mlx5_0", .{}));
}

test "unified controllers are enabled once and cannot change membership or escape the leaf" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    const path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", a);

    defer a.free(path);

    const id = try a.dupeSentinel(u8, "demo", 0);

    defer a.free(id);

    var group = Cgroup{ .allocator = a, .path = path, .container_id = id, .parent_fd = -1 };
    var map: std.json.ArrayHashMap([]const u8) = .{};

    defer map.map.deinit(a);

    var limits: ResourceConfig = .{};

    for ([_][]const u8{ "../pids.max", "cpu./x", "cpu.max\x00", "cgroup.procs", "cgroup.kill", "cgroup.subtree_control", "cpu +io.max" }) |key| {
        try std.testing.expectError(error.UnsupportedUnifiedControl, resource.controller(key));
    }

    try map.map.put(a, "pids.max", "24");
    try std.testing.expectError(error.ConflictingUnifiedControl, resource.applyUnified(&limits, .{ .unified = map, .pids = .{ .limit = 12 } }));
    try map.map.put(a, "cgroup.max.depth", "2");
    try map.map.put(a, "future.control", "7");
    try map.map.put(a, "future.other", "9");
    try resource.applyUnified(&limits, .{ .unified = map });
    try std.testing.expect(limits.hasLimits());
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cgroup.controllers", .data = "pids future\n" });
    const files = [_][]const u8{ "pids.max", "cgroup.max.depth", "future.control", "future.other", "cgroup.subtree_control" };

    for (files) |file| try tmp.dir.writeFile(std.testing.io, .{ .sub_path = file, .data = "" });

    try enableControllers(path, limits);
    try group.configure(limits);
    var buf: [64]u8 = undefined;

    for (files, [_][]const u8{ "24", "2", "7", "9", "+pids +future" }) |file, expected| {
        try std.testing.expectEqualStrings(expected, try group.readControl(file, &buf));
    }
}

test "cgroupfs resolves OCI paths and rejects unsafe components" {
    var buf: [4096]u8 = undefined;
    const parent = mount_root ++ "/thorcon";

    try std.testing.expectError(error.InvalidCgroupPath, resolvePath(&buf, mount_root ++ "/../escape", "demo", null));
    try std.testing.expectEqualStrings(parent ++ "/demo", try resolvePath(&buf, parent, "demo", null));
    try std.testing.expectEqualStrings(mount_root ++ "/cgrouptest", try resolvePath(&buf, parent, "demo", "/cgrouptest"));
    try std.testing.expectEqualStrings(mount_root ++ "/team/job", try resolvePath(&buf, parent, "demo", "team/job"));

    for ([_][]const u8{ "", "/", ".", "../job", "/team/../job", "a//b", "a/", "//job", "a\x00b" }) |path| {
        try std.testing.expectError(error.InvalidCgroupPath, resolvePath(&buf, parent, "demo", path));
    }
}
