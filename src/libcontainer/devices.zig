// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// OCI device permissions are applied in order to the requested access bits.
const std = @import("std");
const linux = std.os.linux;
const bpf = linux.BPF;
const Insn = bpf.Insn;
const Rule = @import("ocispec").runtime.LinuxDeviceCgroup;

pub const defaults = [_]Rule{
    .{ .allow = true, .type = .C, .access = "m" },
    .{ .allow = true, .type = .B, .access = "m" },
    .{ .allow = true, .type = .C, .major = 1, .minor = 3, .access = "rwm" }, // null
    .{ .allow = true, .type = .C, .major = 1, .minor = 5, .access = "rwm" }, // zero
    .{ .allow = true, .type = .C, .major = 1, .minor = 7, .access = "rwm" }, // full
    .{ .allow = true, .type = .C, .major = 1, .minor = 8, .access = "rwm" }, // random
    .{ .allow = true, .type = .C, .major = 1, .minor = 9, .access = "rwm" }, // urandom
    .{ .allow = true, .type = .C, .major = 5, .minor = 0, .access = "rwm" }, // tty
    .{ .allow = true, .type = .C, .major = 5, .minor = 1, .access = "rwm" }, // console
    .{ .allow = true, .type = .C, .major = 5, .minor = 2, .access = "rwm" }, // ptmx
    .{ .allow = true, .type = .C, .major = 136, .access = "rwm" }, // PTY slaves
    .{ .allow = true, .type = .C, .major = 10, .minor = 200, .access = "rwm" }, // tun
};

// The filter starts with zero denied bits. Allow rules alone cannot
// restrict access or override a filter inherited from an ancestor.
pub fn requiresFilter(rules: []const Rule) bool {
    for (rules) |rule| if (!rule.allow) return true;

    return false;
}

test "only policies containing a denial need a local device filter" {
    try std.testing.expect(!requiresFilter(&.{}));
    try std.testing.expect(!requiresFilter(&defaults));
    try std.testing.expect(requiresFilter(&.{.{ .allow = false, .access = "rwm" }}));
    try std.testing.expect(requiresFilter(&.{
        .{ .allow = true, .type = .C, .access = "m" },
        .{ .allow = false, .type = .C, .major = 1, .minor = 3, .access = "w" },
    }));
}

// Only the single unqualified rule emitted by rootless Podman qualifies.
// OCI does not identify which caller supplied an identical rule.
pub fn canInherit(rootless: bool, rules: []const Rule, err: anyerror) bool {
    if (!rootless or err != error.PermissionDenied or rules.len != 1)
        return false;

    const rule = rules[0];

    return !rule.allow and rule.type == null and rule.major == null and rule.minor == null and
        std.mem.eql(u8, rule.access orelse return false, "rwm");
}

test "device inheritance excludes targeted policies and other BPF failures" {
    const deny: Rule = .{ .allow = false, .access = "rwm" };

    try std.testing.expect(!canInherit(false, &.{deny}, error.PermissionDenied));
    try std.testing.expect(canInherit(true, &.{deny}, error.PermissionDenied));
    try std.testing.expect(!canInherit(true, &.{deny}, error.InvalidProgram));
    try std.testing.expect(!canInherit(true, &.{ deny, defaults[0] }, error.PermissionDenied));
    try std.testing.expect(!canInherit(true, &.{.{ .allow = false, .access = "rw" }}, error.PermissionDenied));
    try std.testing.expect(!canInherit(true, &.{.{ .allow = false, .type = .C, .access = "rwm" }}, error.PermissionDenied));
    try std.testing.expect(!canInherit(true, &.{.{ .allow = false, .major = 1, .access = "rwm" }}, error.PermissionDenied));
}

fn blanketDeny(rule: Rule) bool {
    return !rule.allow and (rule.type orelse .A) == .A and
        (rule.major orelse -1) == -1 and (rule.minor orelse -1) == -1 and
        (permissions(rule) catch return false) == 7;
}

fn permissions(rule: Rule) !i32 {
    var mask: i32 = 0;

    for (rule.access orelse "rwm") |ch| {
        mask |= switch (ch) {
            'm' => @as(i32, 1),
            'r' => @as(i32, 2),
            'w' => @as(i32, 4),
            else => return error.InvalidDeviceAccess,
        };
    }

    if (mask == 0)
        return error.InvalidDeviceAccess;

    return mask;
}

pub fn validate(rules: []const Rule) !void {
    if (rules.len > 1020)
        return error.TooManyDeviceRules;

    for (rules) |rule| {
        if (rule.type == .P)
            return error.InvalidDeviceType;

        if (rule.major) |n| {
            if (n < -1 or n > 4095)
                return error.InvalidDeviceNumber;
        }

        if (rule.minor) |n| {
            if (n < -1 or n > 1048575)
                return error.InvalidDeviceNumber;
        }

        _ = try permissions(rule);
    }
}

fn compile(buf: []Insn, rules: []const Rule) ![]const Insn {
    try validate(rules);
    // bpf_cgroup_dev_ctx: access_type, major, minor. Track denied bits in r0.
    buf[0] = Insn.ldx(.word, .r2, .r1, 0);
    buf[1] = Insn.mov(.r3, .r2);
    buf[2] = Insn.alu_and(.r2, 0xffff);
    buf[3] = Insn.rsh(.r3, 16);
    buf[4] = Insn.ldx(.word, .r4, .r1, 4);
    buf[5] = Insn.ldx(.word, .r5, .r1, 8);
    buf[6] = Insn.mov(.r0, 0);
    var n: usize = 7;

    // Compute the bits outside the default permissions once per request.
    // A blanket denial adds only those bits, so it cannot undo a targeted
    // denial or reopen a device. All other rules retain their OCI order.
    for (rules) |rule| {
        if (!blanketDeny(rule)) continue;
        buf[6] = Insn.mov(.r0, 7);
        n = try emitRules(buf, n, &defaults);
        buf[n] = Insn.mov(.r6, .r0);
        buf[n + 1] = Insn.mov(.r0, 0);
        n += 2;

        break;
    }

    n = try emitRules(buf, n, rules);
    buf[n] = Insn.alu_and(.r0, .r3);
    buf[n + 1] = Insn.jeq(.r0, 0, 2);
    buf[n + 2] = Insn.mov(.r0, 0);
    buf[n + 3] = Insn.exit();
    buf[n + 4] = Insn.mov(.r0, 1);
    buf[n + 5] = Insn.exit();

    return buf[0 .. n + 6];
}

fn emitRules(buf: []Insn, offset: usize, rules: []const Rule) !usize {
    var n = offset;

    for (rules) |rule| {
        if (blanketDeny(rule)) {
            buf[n] = Insn.alu_or(.r0, .r6);
            n += 1;

            continue;
        }

        const start = n;
        const kind: i32 = switch (rule.type orelse .A) {
            .A => 0,
            .B => 1,
            .C, .U => 2,
            .P => unreachable,
        };

        if (kind != 0) {
            buf[n] = Insn.jne(.r2, kind, 0);
            n += 1;
        }

        if ((rule.major orelse -1) >= 0) {
            buf[n] = Insn.jne(.r4, @as(i32, @intCast(rule.major.?)), 0);
            n += 1;
        }

        if ((rule.minor orelse -1) >= 0) {
            buf[n] = Insn.jne(.r5, @as(i32, @intCast(rule.minor.?)), 0);
            n += 1;
        }

        // A mismatched selector skips this rule's permission change.
        for (start..n) |i| buf[i].off = @intCast(n - i);
        const mask = try permissions(rule);

        buf[n] = if (rule.allow)
            Insn.alu_and(.r0, 7 ^ mask)
        else
            Insn.alu_or(.r0, mask);

        n += 1;
    }

    return n;
}

// The cgroup holds the attachment after close and releases it on removal.
pub fn attach(fd: linux.fd_t, rules: []const Rule) !void {
    var buffer: [4096 + 4 * defaults.len + 2]Insn = undefined;
    const program = try compile(&buffer, rules);
    const prog_fd = try bpf.prog_load(.cgroup_device, program, null, "GPL", 0, 0);

    defer _ = linux.close(prog_fd);

    var attr = bpf.Attr{ .prog_attach = .{
        .target_fd = fd,
        .attach_bpf_fd = prog_fd,
        .attach_type = @backingInt(bpf.AttachType.cgroup_device),
        .attach_flags = bpf.F_ALLOW_MULTI,
        .replace_bpf_fd = 0,
    } };
    const result = linux.bpf(.prog_attach, &attr, @sizeOf(bpf.ProgAttachAttr));

    switch (linux.errno(result)) {
        .SUCCESS => {},
        .PERM, .ACCES => return error.PermissionDenied,
        else => |err| {
            std.log.err("BPF_PROG_ATTACH failed: {s}", .{@tagName(err)});

            return error.DeviceAttachFailed;
        },
    }
}

test "device rules reject unsupported types, malformed permissions and numbers" {
    try std.testing.expectError(error.InvalidDeviceType, validate(&.{.{ .allow = false, .type = .P }}));
    try std.testing.expectError(error.InvalidDeviceAccess, validate(&.{.{ .allow = true, .access = "rx" }}));
    try std.testing.expectError(error.InvalidDeviceAccess, validate(&.{.{ .allow = false, .access = "" }}));
    try std.testing.expectError(error.InvalidDeviceNumber, validate(&.{.{ .allow = true, .minor = -2 }}));
    try std.testing.expectError(error.InvalidDeviceNumber, validate(&.{.{ .allow = false, .major = 4096 }}));
}

test "ordered device rules skip mismatched selectors and change only matching bits" {
    var buf: [128]Insn = undefined;
    const code = try compile(&buf, &.{
        .{ .allow = false },
        .{ .allow = true, .type = .C, .major = 1, .minor = 5, .access = "rw" },
        .{ .allow = false, .type = .U, .major = 1, .minor = -1, .access = "w" },
    });
    const expected = [_]Insn{
        Insn.alu_or(.r0, .r6),
        Insn.jne(.r2, 2, 3),
        Insn.jne(.r4, 1, 2),
        Insn.jne(.r5, 5, 1),
        Insn.alu_and(.r0, 1),
        Insn.jne(.r2, 2, 2),
        Insn.jne(.r4, 1, 1),
        Insn.alu_or(.r0, 4),
    };
    try std.testing.expectEqualSlices(Insn, &expected, code[code.len - 6 - expected.len .. code.len - 6]);
}

test "only a full wildcard denial preserves default devices" {
    try std.testing.expect(blanketDeny(.{ .allow = false }));
    try std.testing.expect(blanketDeny(.{ .allow = false, .type = .A, .major = -1, .minor = -1, .access = "mwr" }));
    try std.testing.expect(!blanketDeny(.{ .allow = true }));
    try std.testing.expect(!blanketDeny(.{ .allow = false, .type = .C }));
    try std.testing.expect(!blanketDeny(.{ .allow = false, .major = 1 }));
    try std.testing.expect(!blanketDeny(.{ .allow = false, .minor = 3 }));
    try std.testing.expect(!blanketDeny(.{ .allow = false, .access = "rw" }));
}

test "explicit null denial remains ordered across repeated blanket rules" {
    var buf: [128]Insn = undefined;
    const code = try compile(&buf, &.{
        .{ .allow = false },
        .{ .allow = false, .type = .C, .major = 1, .minor = 3, .access = "w" },
        .{ .allow = false },
    });
    const expected = [_]Insn{
        Insn.mov(.r6, .r0),
        Insn.mov(.r0, 0),
        Insn.alu_or(.r0, .r6),
        Insn.jne(.r2, 2, 3),
        Insn.jne(.r4, 1, 2),
        Insn.jne(.r5, 3, 1),
        Insn.alu_or(.r0, 4),
        Insn.alu_or(.r0, .r6),
    };
    try std.testing.expectEqualSlices(Insn, &expected, code[code.len - 6 - expected.len .. code.len - 6]);
}
