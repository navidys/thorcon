const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const sc = linux.SECCOMP;
const c = @import("seccomp_c");
const oci = @import("ocispec").runtime;

const allowed_flags: u32 = sc.FILTER_FLAG.LOG | sc.FILTER_FLAG.TSYNC | sc.FILTER_FLAG.SPEC_ALLOW;

pub fn libraryVersion(buf: []u8) ![]const u8 {
    const lib = c.seccomp_version()[0];

    return std.fmt.bufPrint(buf, "{d}.{d}.{d}", .{ lib.major, lib.minor, lib.micro });
}

// One native-endian word per classic BPF instruction. Keep the exact program
// in private state so exec never trusts a mutable bundle or recompiles rules.
pub const Program = struct {
    instructions: []const u64,
    flags: u32,

    pub fn install(self: Program) !void {
        if (self.instructions.len == 0 or self.instructions.len > linux.BPF.MAXINSNS or self.flags & ~allowed_flags != 0)
            return error.InvalidSeccompProgram;

        const filter = sys.SockFprog{
            .len = @intCast(self.instructions.len),
            .filter = self.instructions.ptr,
        };
        // seccomp_load would implicitly set no_new_privs. Only the OCI
        // process configuration controls that bit. TSYNC can return a TID.
        const result = linux.seccomp(sc.SET_MODE_FILTER, self.flags, &filter);

        if (result != 0) {
            std.log.err("seccomp installation failed: result={d}", .{@as(isize, @bitCast(result))});

            return error.SeccompInstallFailed;
        }
    }
};

fn action(kind: oci.LinuxSeccompAction, data: ?u32) !u32 {
    const value: u32 = data orelse @backingInt(linux.E.PERM);

    if (value > sc.RET.DATA)
        return error.InvalidSeccompData;

    return switch (kind) {
        .ScmpActAllow => sc.RET.ALLOW,
        .ScmpActKill, .ScmpActKillThread => sc.RET.KILL_THREAD,
        .ScmpActKillProcess => sc.RET.KILL_PROCESS,
        .ScmpActTrap => sc.RET.TRAP,
        .ScmpActErrno => if (value == 0 or value > 4095) error.InvalidSeccompData else sc.RET.ERRNO | value,
        .ScmpActTrace => sc.RET.TRACE | value,
        .ScmpActLog => sc.RET.LOG,
        .ScmpActNotify => error.SeccompNotifyUnsupported,
    };
}

fn flagValue(flag: oci.LinuxSeccompFilterFlag) !u32 {
    return switch (flag) {
        .SeccompFilterFlagLog => @as(u32, sc.FILTER_FLAG.LOG),
        .SeccompFilterFlagTsync => @as(u32, sc.FILTER_FLAG.TSYNC),
        .SeccompFilterFlagSpecAllow => @as(u32, sc.FILTER_FLAG.SPEC_ALLOW),
        .SeccompFilterFlagWaitKillableRecv => return error.SeccompNotifyUnsupported,
    };
}

pub const supported_actions = blk: {
    var values: []const oci.LinuxSeccompAction = &.{};

    for (std.meta.tags(oci.LinuxSeccompAction)) |kind| {
        _ = action(kind, null) catch continue;
        values = values ++ .{kind};
    }
    break :blk values;
};

pub const supported_flags = blk: {
    var values: []const oci.LinuxSeccompFilterFlag = &.{};

    for (std.meta.tags(oci.LinuxSeccompFilterFlag)) |flag| {
        _ = flagValue(flag) catch continue;
        values = values ++ .{flag};
    }
    break :blk values;
};

pub fn compile(allocator: std.mem.Allocator, profile: oci.LinuxSeccomp) !Program {
    if (profile.listenerPath != null or profile.listenerMetadata != null)
        return error.SeccompNotifyUnsupported;

    var flags: u32 = 0;

    for (profile.flags orelse &.{}) |flag| {
        flags |= try flagValue(flag);
    }

    const default = try action(profile.defaultAction, profile.defaultErrnoRet);
    const ctx = c.seccomp_init(default) orelse return error.SeccompInitFailed;

    defer c.seccomp_release(ctx);

    for (profile.architectures orelse &.{}) |arch| {
        var name: [32]u8 = undefined;
        const lower = std.ascii.lowerString(&name, @tagName(arch)["ScmpArch".len..]);

        name[lower.len] = 0;
        const token = c.seccomp_arch_resolve_name(&name);

        if (token == 0)
            return error.InvalidSeccompArchitecture;

        const rc = c.seccomp_arch_add(ctx, token);

        if (rc != 0 and rc != -@as(c_int, @backingInt(linux.E.EXIST)))
            return error.InvalidSeccompArchitecture;
    }

    for (profile.syscalls orelse &.{}) |rule| {
        const verdict = try action(rule.action, rule.errnoRet);
        const args = rule.args orelse &.{};
        var comparisons: [6]c.struct_scmp_arg_cmp = undefined;

        if (args.len > comparisons.len or rule.names.len == 0)
            return error.InvalidSeccompRule;

        for (args, 0..) |arg, i| {
            if (arg.index >= 6)
                return error.InvalidSeccompArgument;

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

        for (rule.names) |name| {
            if (std.mem.indexOfScalar(u8, name, 0) != null)
                return error.InvalidSeccompSyscall;

            const z = try allocator.dupeSentinel(u8, name, 0);

            defer allocator.free(z);

            const nr = c.seccomp_syscall_resolve_name(z.ptr);

            if (nr == -1)
                return error.InvalidSeccompSyscall;

            if (verdict == default) continue;

            if (c.seccomp_rule_add_array(ctx, verdict, nr, @intCast(args.len), &comparisons) != 0)
                return error.InvalidSeccompRule;
        }
    }

    if (comptime !@hasDecl(c, "seccomp_export_bpf_mem"))
        return exportViaFd(allocator, ctx, flags);

    var bytes: usize = 0;

    if (c.seccomp_export_bpf_mem(ctx, null, &bytes) != 0 or bytes == 0 or bytes % 8 != 0 or bytes / 8 > linux.BPF.MAXINSNS)
        return error.InvalidSeccompProgram;

    const words = try allocator.alloc(u64, bytes / 8);

    errdefer allocator.free(words);

    if (c.seccomp_export_bpf_mem(ctx, words.ptr, &bytes) != 0 or bytes != words.len * 8)
        return error.SeccompExportFailed;

    return .{ .instructions = words, .flags = flags };
}

test "kernel enforces persisted seccomp syscall and masked argument rules" {
    const a = std.testing.allocator;
    const profile = try std.json.parseFromSlice(oci.LinuxSeccomp, a,
        \\{"defaultAction":"SCMP_ACT_ALLOW","flags":["SECCOMP_FILTER_FLAG_TSYNC"],
        \\ "syscalls":[{"names":["getppid"],"action":"SCMP_ACT_ERRNO","errnoRet":42},
        \\ {"names":["getpgid"],"action":"SCMP_ACT_ERRNO","errnoRet":43,
        \\ "args":[{"index":0,"value":255,"valueTwo":7,"op":"SCMP_CMP_MASKED_EQ"}]}]}
    , .{});
    defer profile.deinit();

    const program = try compile(a, profile.value);

    defer a.free(program.instructions);

    const bytes = try std.json.Stringify.valueAlloc(a, program, .{});

    defer a.free(bytes);

    const saved = try std.json.parseFromSlice(Program, a, bytes, .{});

    defer saved.deinit();
    try std.testing.expectEqualSlices(u64, program.instructions, saved.value.instructions);
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: linux.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS)
            linux.exit_group(1);

        saved.value.install() catch linux.exit_group(2);

        if (@as(isize, @bitCast(linux.syscall0(.getppid))) != -42)
            linux.exit_group(3);

        if (@as(isize, @bitCast(linux.syscall1(.getpgid, 263))) != -43)
            linux.exit_group(4);

        if (linux.errno(linux.syscall1(.getpgid, 0)) != .SUCCESS)
            linux.exit_group(5);

        linux.exit_group(0);
    }

    var status: c_int = undefined;

    while (true) switch (linux.errno(sys.waitpid(pid, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.WaitFailed,
    };

    try std.testing.expectEqual(0, status);
}

test "unsupported and invalid filters fail closed" {
    const a = std.testing.allocator;

    try std.testing.expectError(error.SeccompNotifyUnsupported, compile(a, .{ .defaultAction = .ScmpActNotify }));
    try std.testing.expectError(error.InvalidSeccompData, compile(a, .{ .defaultAction = .ScmpActErrno, .defaultErrnoRet = 65536 }));
    const profile = try std.json.parseFromSlice(oci.LinuxSeccomp, a,
        \\{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["unknown_syscall"],
        \\ "action":"SCMP_ACT_ERRNO","args":[{"index":6,"value":1,"op":"SCMP_CMP_EQ"}]}]}
    , .{});
    defer profile.deinit();
    try std.testing.expectError(error.InvalidSeccompArgument, compile(a, profile.value));
    profile.value.syscalls.?[0].args.?[0].index = 0;
    try std.testing.expectError(error.InvalidSeccompSyscall, compile(a, profile.value));
}

// Older distribution headers expose only the descriptor-based export API.
fn exportViaFd(allocator: std.mem.Allocator, ctx: c.scmp_filter_ctx, flags: u32) !Program {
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

    return .{ .instructions = words, .flags = flags };
}

test "descriptor export preserves the libseccomp program" {
    const ctx = c.seccomp_init(sc.RET.ALLOW) orelse return error.SeccompInitFailed;

    defer c.seccomp_release(ctx);

    const program = try exportViaFd(std.testing.allocator, ctx, 0);

    defer std.testing.allocator.free(program.instructions);
    try std.testing.expect(program.instructions.len > 0);

    if (comptime @hasDecl(c, "seccomp_export_bpf_mem")) {
        var expected: [linux.BPF.MAXINSNS]u64 = undefined;
        var bytes: usize = @sizeOf(@TypeOf(expected));

        try std.testing.expectEqual(0, c.seccomp_export_bpf_mem(ctx, &expected, &bytes));
        try std.testing.expectEqualSlices(u64, expected[0 .. bytes / 8], program.instructions);
    }
}

test "errno action defaults to EPERM and preserves the action bits" {
    const expected: u32 = sc.RET.ERRNO | @as(u32, @backingInt(linux.E.PERM));
    try std.testing.expectEqual(expected, try action(.ScmpActErrno, null));
    try std.testing.expectEqual(@as(u32, sc.RET.ERRNO | 4095), try action(.ScmpActErrno, 4095));
}
