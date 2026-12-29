// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const sc = linux.SECCOMP;
const backend = @import("seccomp/libseccomp.zig");
const oci = @import("ocispec").runtime;

const allowed_flags: u32 = sc.FILTER_FLAG.LOG | sc.FILTER_FLAG.TSYNC | sc.FILTER_FLAG.SPEC_ALLOW;

pub const libraryVersion = backend.libraryVersion;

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
    var compiler = try backend.Compiler.init(default);

    defer compiler.deinit();

    for (profile.architectures orelse &.{}) |arch| {
        try compiler.addArchitecture(arch);
    }

    for (profile.syscalls orelse &.{}) |rule| {
        const verdict = try action(rule.action, rule.errnoRet);
        const args = rule.args orelse &.{};

        if (args.len > 6 or rule.names.len == 0)
            return error.InvalidSeccompRule;

        for (args) |arg| {
            if (arg.index >= 6)
                return error.InvalidSeccompArgument;
        }

        for (rule.names) |name| {
            if (std.mem.indexOfScalar(u8, name, 0) != null)
                return error.InvalidSeccompSyscall;
        }

        try compiler.addRule(allocator, rule.names, verdict, args);
    }

    return .{
        .instructions = try compiler.finish(allocator),
        .flags = flags,
    };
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
    try std.testing.expectEqual(program.flags, saved.value.flags);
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

    // Even redundant rules must resolve every syscall name.
    profile.value.syscalls.?[0].action = .ScmpActAllow;
    try std.testing.expectError(error.InvalidSeccompSyscall, compile(a, profile.value));
}

test "errno action defaults to EPERM and preserves the action bits" {
    const expected: u32 = sc.RET.ERRNO | @as(u32, @backingInt(linux.E.PERM));
    try std.testing.expectEqual(expected, try action(.ScmpActErrno, null));
    try std.testing.expectEqual(@as(u32, sc.RET.ERRNO | 4095), try action(.ScmpActErrno, 4095));
}

test "seccomp rejects empty syscall lists and embedded NUL bytes" {
    const allocator = std.testing.allocator;
    var names = [_][]const u8{"getpid\x00suffix"};
    var rules = [_]oci.LinuxSyscall{.{
        .names = &names,
        .action = .ScmpActErrno,
    }};
    const profile = oci.LinuxSeccomp{
        .defaultAction = .ScmpActAllow,
        .syscalls = &rules,
    };

    try std.testing.expectError(error.InvalidSeccompSyscall, compile(allocator, profile));

    rules[0].names = &.{};
    try std.testing.expectError(error.InvalidSeccompRule, compile(allocator, profile));
}
