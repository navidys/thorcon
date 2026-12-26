// OCI device permissions are applied in order to the requested access bits.
const std = @import("std");
const linux = std.os.linux;
const bpf = linux.BPF;
const Insn = bpf.Insn;
const Rule = @import("ocispec").runtime.LinuxDeviceCgroup;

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

    if (mask == 0) return error.InvalidDeviceAccess;
    return mask;
}

pub fn validate(rules: []const Rule) !void {
    if (rules.len > 1020) return error.TooManyDeviceRules;

    for (rules) |rule| {
        if (rule.type == .P) return error.InvalidDeviceType;
        if (rule.major) |n| {
            if (n < -1 or n > 4095) return error.InvalidDeviceNumber;
        }

        if (rule.minor) |n| {
            if (n < -1 or n > 1048575) return error.InvalidDeviceNumber;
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

    for (rules) |rule| {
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
        buf[n] = if (rule.allow) Insn.alu_and(.r0, 7 ^ mask) else Insn.alu_or(.r0, mask);
        n += 1;
    }

    buf[n] = Insn.alu_and(.r0, .r3);
    buf[n + 1] = Insn.jeq(.r0, 0, 2);
    buf[n + 2] = Insn.mov(.r0, 0);
    buf[n + 3] = Insn.exit();
    buf[n + 4] = Insn.mov(.r0, 1);
    buf[n + 5] = Insn.exit();
    return buf[0 .. n + 6];
}

// The cgroup holds the attachment after close and releases it on removal.
pub fn attach(fd: c_int, rules: []const Rule) !void {
    var buffer: [4096]Insn = undefined;
    const program = try compile(&buffer, rules);
    const prog_fd = try bpf.prog_load(.cgroup_device, program, null, "GPL", 0, 0);
    defer _ = linux.close(prog_fd);
    var attr = bpf.Attr{ .prog_attach = .{
        .target_fd = fd,
        .attach_bpf_fd = prog_fd,
        .attach_type = @intFromEnum(bpf.AttachType.cgroup_device),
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
    var buf: [64]Insn = undefined;
    const code = try compile(&buf, &.{
        .{ .allow = false },
        .{ .allow = true, .type = .C, .major = 1, .minor = 5, .access = "rw" },
        .{ .allow = false, .type = .U, .major = 1, .minor = -1, .access = "w" },
    });
    const expected = [_]Insn{
        Insn.alu_or(.r0, 7),
        Insn.jne(.r2, 2, 3),
        Insn.jne(.r4, 1, 2),
        Insn.jne(.r5, 5, 1),
        Insn.alu_and(.r0, 1),
        Insn.jne(.r2, 2, 2),
        Insn.jne(.r4, 1, 1),
        Insn.alu_or(.r0, 4),
    };
    try std.testing.expectEqualSlices(Insn, &expected, code[7 .. code.len - 6]);
}
