// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const oci = @import("ocispec").runtime;
const c = @import("seccomp_c");

pub fn libraryVersion(buf: []u8) ![]const u8 {
    const lib = c.seccomp_version()[0];

    return std.fmt.bufPrint(buf, "{d}.{d}.{d}", .{ lib.major, lib.minor, lib.micro });
}

pub const Compiler = struct {
    ctx: c.scmp_filter_ctx,
    default_action: u32,

    pub fn init(default_action: u32) !Compiler {
        const ctx = c.seccomp_init(default_action) orelse return error.SeccompInitFailed;

        return .{ .ctx = ctx, .default_action = default_action };
    }

    pub fn deinit(self: *Compiler) void {
        c.seccomp_release(self.ctx);
    }

    pub fn addArchitecture(self: *Compiler, arch: oci.LinuxSeccompArch) !void {
        var name: [32]u8 = undefined;
        const lower = std.ascii.lowerString(&name, @tagName(arch)["ScmpArch".len..]);

        name[lower.len] = 0;
        const token = c.seccomp_arch_resolve_name(&name);

        if (token == 0)
            return error.InvalidSeccompArchitecture;

        const rc = c.seccomp_arch_add(self.ctx, token);

        if (rc != 0 and rc != -@as(c_int, @backingInt(linux.E.EXIST)))
            return error.InvalidSeccompArchitecture;
    }

    pub fn addRule(
        self: *Compiler,
        allocator: std.mem.Allocator,
        names: []const []const u8,
        verdict: u32,
        args: []const oci.LinuxSeccompArg,
    ) !void {
        var comparisons: [6]c.struct_scmp_arg_cmp = undefined;

        for (args, 0..) |arg, i| {
            comparisons[i] = .{
                .arg = @intCast(arg.index),
                .op = switch (arg.op) {
                    .ScmpCmpNe => c.SCMP_CMP_NE,
                    .ScmpCmpLt => c.SCMP_CMP_LT,
                    .ScmpCmpLe => c.SCMP_CMP_LE,
                    .ScmpCmpEq => c.SCMP_CMP_EQ,
                    .ScmpCmpGe => c.SCMP_CMP_GE,
                    .ScmpCmpGt => c.SCMP_CMP_GT,
                    .ScmpCmpMaskedEq => c.SCMP_CMP_MASKED_EQ,
                },
                .datum_a = arg.value,
                .datum_b = arg.valueTwo orelse 0,
            };
        }

        for (names) |name| {
            const z = try allocator.dupeSentinel(u8, name, 0);

            defer allocator.free(z);

            const nr = c.seccomp_syscall_resolve_name(z.ptr);

            if (nr == -1)
                return error.InvalidSeccompSyscall;

            if (verdict == self.default_action) continue;

            if (c.seccomp_rule_add_array(self.ctx, verdict, nr, @intCast(args.len), &comparisons) != 0)
                return error.InvalidSeccompRule;
        }
    }

    /// The caller owns the exported instructions independently of the context.
    pub fn finish(self: *Compiler, allocator: std.mem.Allocator) ![]u64 {
        if (comptime !@hasDecl(c, "seccomp_export_bpf_mem"))
            return exportViaFd(allocator, self.ctx);

        var bytes: usize = 0;

        if (c.seccomp_export_bpf_mem(self.ctx, null, &bytes) != 0 or bytes == 0 or bytes % 8 != 0 or bytes / 8 > linux.BPF.MAXINSNS)
            return error.InvalidSeccompProgram;

        const words = try allocator.alloc(u64, bytes / 8);

        errdefer allocator.free(words);

        if (c.seccomp_export_bpf_mem(self.ctx, words.ptr, &bytes) != 0 or bytes != words.len * 8)
            return error.SeccompExportFailed;

        return words;
    }
};

// Older distribution headers expose only the descriptor-based export API.
fn exportViaFd(allocator: std.mem.Allocator, ctx: c.scmp_filter_ctx) ![]u64 {
    const fd_rc = linux.memfd_create("thorcon-seccomp", linux.MFD.CLOEXEC);
    if (linux.errno(fd_rc) != .SUCCESS) return error.SeccompExportFailed;
    const fd: linux.fd_t = @intCast(fd_rc);

    defer _ = linux.close(fd);

    if (c.seccomp_export_bpf(ctx, fd) != 0)
        return error.SeccompExportFailed;

    const size = linux.lseek(fd, 0, linux.SEEK.END);

    if (linux.errno(size) != .SUCCESS or size == 0 or @rem(size, 8) != 0 or size > linux.BPF.MAXINSNS * 8)
        return error.InvalidSeccompProgram;

    const words = try allocator.alloc(u64, @intCast(@divExact(size, 8)));

    errdefer allocator.free(words);

    const data = std.mem.sliceAsBytes(words);
    var offset: usize = 0;

    while (offset < data.len) {
        const n = linux.pread(fd, data[offset..].ptr, data.len - offset, @intCast(offset));

        const read_err = linux.errno(n);
        if (read_err == .INTR) continue;

        if (read_err != .SUCCESS or n == 0)
            return error.SeccompExportFailed;

        offset += n;
    }

    return words;
}

test "descriptor export preserves the libseccomp program" {
    const ctx = c.seccomp_init(linux.SECCOMP.RET.ALLOW) orelse return error.SeccompInitFailed;

    defer c.seccomp_release(ctx);

    const words = try exportViaFd(std.testing.allocator, ctx);

    defer std.testing.allocator.free(words);
    try std.testing.expect(words.len > 0);

    if (comptime @hasDecl(c, "seccomp_export_bpf_mem")) {
        var expected: [linux.BPF.MAXINSNS]u64 = undefined;
        var bytes: usize = @sizeOf(@TypeOf(expected));

        try std.testing.expectEqual(0, c.seccomp_export_bpf_mem(ctx, &expected, &bytes));
        try std.testing.expectEqualSlices(u64, expected[0 .. bytes / 8], words);
    }
}
