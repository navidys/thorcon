// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const oci = @import("ocispec").runtime;
const sys = @import("linux_syscalls.zig");
const Data = linux.cap_user_data_t;

// The OCI enum is alphabetical. Linux assigns stable numeric bit positions.
fn number(cap: oci.Capability) u6 {
    return switch (cap) {
        .AuditControl => linux.CAP.AUDIT_CONTROL,
        .AuditRead => linux.CAP.AUDIT_READ,
        .AuditWrite => linux.CAP.AUDIT_WRITE,
        .BlockSuspend => linux.CAP.BLOCK_SUSPEND,
        .Bpf => linux.CAP.BPF,
        .CheckpointRestore => linux.CAP.CHECKPOINT_RESTORE,
        .Chown => linux.CAP.CHOWN,
        .DacOverride => linux.CAP.DAC_OVERRIDE,
        .DacReadSearch => linux.CAP.DAC_READ_SEARCH,
        .Fowner => linux.CAP.FOWNER,
        .Fsetid => linux.CAP.FSETID,
        .IpcLock => linux.CAP.IPC_LOCK,
        .IpcOwner => linux.CAP.IPC_OWNER,
        .Kill => linux.CAP.KILL,
        .Lease => linux.CAP.LEASE,
        .LinuxImmutable => linux.CAP.LINUX_IMMUTABLE,
        .MacAdmin => linux.CAP.MAC_ADMIN,
        .MacOverride => linux.CAP.MAC_OVERRIDE,
        .Mknod => linux.CAP.MKNOD,
        .NetAdmin => linux.CAP.NET_ADMIN,
        .NetBindService => linux.CAP.NET_BIND_SERVICE,
        .NetBroadcast => linux.CAP.NET_BROADCAST,
        .NetRaw => linux.CAP.NET_RAW,
        .Perfmon => linux.CAP.PERFMON,
        .Setgid => linux.CAP.SETGID,
        .Setfcap => linux.CAP.SETFCAP,
        .Setpcap => linux.CAP.SETPCAP,
        .Setuid => linux.CAP.SETUID,
        .SysAdmin => linux.CAP.SYS_ADMIN,
        .SysBoot => linux.CAP.SYS_BOOT,
        .SysChroot => linux.CAP.SYS_CHROOT,
        .SysModule => linux.CAP.SYS_MODULE,
        .SysNice => linux.CAP.SYS_NICE,
        .SysPacct => linux.CAP.SYS_PACCT,
        .SysPtrace => linux.CAP.SYS_PTRACE,
        .SysRawio => linux.CAP.SYS_RAWIO,
        .SysResource => linux.CAP.SYS_RESOURCE,
        .SysTime => linux.CAP.SYS_TIME,
        .SysTtyConfig => linux.CAP.SYS_TTY_CONFIG,
        .Syslog => linux.CAP.SYSLOG,
        .WakeAlarm => linux.CAP.WAKE_ALARM,
    };
}

fn mask(caps: ?[]const oci.Capability) u64 {
    var bits: u64 = 0;

    for (caps orelse &.{}) |cap| bits |= @as(u64, 1) << number(cap);

    return bits;
}

pub fn parseNames(arena: std.mem.Allocator, names: []const []const u8) !u64 {
    var bits: u64 = 0;

    for (names) |name| {
        const full = if (std.mem.startsWith(u8, name, "CAP_"))
            name
        else
            try std.fmt.allocPrint(arena, "CAP_{s}", .{name});

        const json = try std.json.Stringify.valueAlloc(arena, full, .{});
        const cap = std.json.parseFromSliceLeaky(oci.Capability, arena, json, .{}) catch return error.InvalidCapability;

        bits |= @as(u64, 1) << number(cap);
    }

    return bits;
}

pub const Sets = struct {
    bounding: u64 = 0,
    effective: u64 = 0,
    permitted: u64 = 0,
    inheritable: u64 = 0,
    ambient: u64 = 0,

    pub fn fromSpec(input: ?oci.LinuxCapabilities) !Sets {
        const caps = input orelse return .{};
        var sets: Sets = .{};

        inline for (@typeInfo(Sets).@"struct".field_names) |name| {
            @field(sets, name) = mask(@field(caps, name));
        }

        if (sets.effective & ~sets.permitted != 0)
            return error.InvalidEffectiveCapabilities;

        if (sets.ambient & ~(sets.inheritable & sets.permitted) != 0)
            return error.InvalidAmbientCapabilities;

        return sets;
    }

    // Before changing credentials, while CAP_SETPCAP is still effective.
    pub fn prepare(self: Sets, uid: u32) !void {
        var present: u64 = 0;
        const requested = self.bounding | self.permitted | self.inheritable;

        for (0..64) |index| {
            const result = linux.prctl(@backingInt(linux.PR.CAPBSET_READ), index, 0, 0, 0);

            if (linux.errno(result) == .INVAL) {
                if (requested >> @intCast(index) != 0)
                    return error.UnsupportedCapability;

                break;
            }

            try check("PR_CAPBSET_READ", result);

            if (result != 0) present |= @as(u64, 1) << @intCast(index);
        }

        if (self.bounding & ~present != 0)
            return error.CapabilityOutsideBoundingSet;

        try control(.CAP_AMBIENT, linux.PR.CAP_AMBIENT_CLEAR_ALL, 0);

        // Inheritable additions are constrained by the original bounding set.
        var header: sys.CapHeader = .{};
        var data: [2]Data = undefined;

        try check("capget", linux.syscall2(.capget, @intFromPtr(&header), @intFromPtr(&data)));

        for (&data, 0..) |*word, i| {
            word.inheritable = @truncate(self.inheritable >> @intCast(i * 32));
        }

        try set(&data);

        var drop = present & ~self.bounding;

        while (drop != 0) : (drop &= drop - 1) {
            try control(.CAPBSET_DROP, @ctz(drop), 0);
        }

        if (uid != 0 and self.permitted != 0)
            try control(.SET_KEEPCAPS, 1, 0);
    }

    // After setgroups/setgid/setuid, before the start gate and execve.
    pub fn apply(self: Sets, uid: u32) !void {
        if (uid != 0 and self.permitted != 0)
            try control(.SET_KEEPCAPS, 0, 0);

        var data: [2]Data = undefined;

        for (&data, 0..) |*word, i| {
            const shift: u6 = @intCast(i * 32);
            word.* = .{
                .effective = @truncate(self.effective >> shift),
                .permitted = @truncate(self.permitted >> shift),
                .inheritable = @truncate(self.inheritable >> shift),
            };
        }

        try set(&data);

        var ambient = self.ambient;

        while (ambient != 0) : (ambient &= ambient - 1) {
            try control(.CAP_AMBIENT, linux.PR.CAP_AMBIENT_RAISE, @ctz(ambient));
        }
    }
};

fn set(data: *const [2]Data) !void {
    const header: sys.CapHeader = .{};

    try check("capset", linux.syscall2(.capset, @intFromPtr(&header), @intFromPtr(data)));
}

fn control(op: linux.PR, arg: usize, value: usize) !void {
    try check(@tagName(op), linux.prctl(@backingInt(op), arg, value, 0, 0));
}

fn check(op: []const u8, result: usize) !void {
    const err = linux.errno(result);

    if (err != .SUCCESS) {
        std.log.err("{s} failed: {s}", .{ op, @tagName(err) });

        return error.CapabilityFailed;
    }
}

test "OCI capability names cover Linux bits in both ABI words" {
    var all: u64 = 0;

    inline for (std.meta.tags(oci.Capability)) |cap| {
        const bit = @as(u64, 1) << number(cap);
        try std.testing.expect(all & bit == 0);

        all |= bit;
    }

    try std.testing.expectEqual((@as(u64, 1) << 41) - 1, all);
    try std.testing.expectEqual(@as(u64, 0x10000000020), mask(&.{ .Kill, .CheckpointRestore, .Kill }));
    try std.testing.expectEqual(@as(u64, 0x20000420), mask(&.{ .AuditWrite, .Kill, .NetBindService }));
}

test "capabilities default to empty and validate effective and ambient subsets" {
    try std.testing.expectEqual(Sets{}, try Sets.fromSpec(null));

    var kill = [_]oci.Capability{.Kill};
    var caps = oci.LinuxCapabilities{
        .bounding = &kill,
        .effective = &kill,
        .inheritable = null,
        .permitted = null,
        .ambient = null,
    };

    try std.testing.expectError(error.InvalidEffectiveCapabilities, Sets.fromSpec(caps));

    caps.permitted = &kill;
    caps.ambient = &kill;
    try std.testing.expectError(error.InvalidAmbientCapabilities, Sets.fromSpec(caps));

    caps.inheritable = &kill;
    try std.testing.expectEqual(32, (try Sets.fromSpec(caps)).ambient);

    caps.effective = null;
    caps.permitted = null;
    try std.testing.expectError(error.InvalidAmbientCapabilities, Sets.fromSpec(caps));
}

test "exec capability names accept optional prefix and reject unknown capabilities" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();

    try std.testing.expectEqual(32, try parseNames(a, &.{ "CAP_KILL", "KILL" }));
    try std.testing.expectError(error.InvalidCapability, parseNames(a, &.{"UNKNOWN"}));
}
