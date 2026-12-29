// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const sys = @import("linux_syscalls.zig");
const Hook = @import("ocispec").runtime.Hook;
const config = @import("config.zig");
const state = @import("state.zig");
const process = @import("process.zig");
const sync = @import("sync.zig");
const linux = std.os.linux;

pub const Stage = enum { prestart, createRuntime, createContainer, startContainer, poststart, poststop };

pub fn poststop(allocator: std.mem.Allocator, list: []const Hook, input: state.OciState) void {
    return poststopWithEnv(allocator, list, input, .empty);
}

pub fn poststopWithEnv(
    allocator: std.mem.Allocator,
    list: []const Hook,
    input: state.OciState,
    host_env: std.process.Environ,
) void {
    if (list.len == 0) return;
    execute(allocator, list, input, .poststop, null, host_env) catch |err| {
        std.log.warn("cannot prepare poststop hooks: {s}", .{@errorName(err)});
    };
}

pub fn poststart(allocator: std.mem.Allocator, list: []const Hook, input: state.OciState) !void {
    return poststartWithEnv(allocator, list, input, .empty);
}

pub fn poststartWithEnv(
    allocator: std.mem.Allocator,
    list: []const Hook,
    input: state.OciState,
    host_env: std.process.Environ,
) !void {
    try execute(allocator, list, input, .poststart, null, host_env);
}

pub fn startContainer(list: []const Hook, input: state.OciState) !void {
    // Never pass the runtime environment across the root switch.
    try execute(std.heap.page_allocator, list, input, .startContainer, null, .empty);
}

// Both host-side stages run at the same pre-pivot synchronization point.
pub const RuntimeCreate = struct {
    host_env: std.process.Environ = .empty,
    prestart: []const Hook = &.{},
    create_runtime: []const Hook = &.{},

    pub fn enabled(self: RuntimeCreate) bool {
        return self.prestart.len != 0 or self.create_runtime.len != 0;
    }

    pub fn invoke(self: RuntimeCreate, allocator: std.mem.Allocator, input: state.OciState) !void {
        if (self.prestart.len != 0) {
            // Legacy prestart expects "created" before the actual create commit.
            var legacy = input;

            legacy.status = .created;
            try execute(allocator, self.prestart, legacy, .prestart, null, self.host_env);
        }

        if (self.create_runtime.len != 0)
            try createRuntimeWithEnv(allocator, self.create_runtime, input, self.host_env);
    }
};

pub fn createRuntime(allocator: std.mem.Allocator, hooks: []const Hook, input: state.OciState) !void {
    return createRuntimeWithEnv(allocator, hooks, input, .empty);
}

pub fn createRuntimeWithEnv(
    allocator: std.mem.Allocator,
    hooks: []const Hook,
    input: state.OciState,
    host_env: std.process.Environ,
) !void {
    return execute(allocator, hooks, input, .createRuntime, null, host_env);
}

pub const Container = struct {
    host_env: std.process.Environ = .empty,
    list: []const Hook,
    files: []const linux.fd_t,
    input: state.OciState,
    ready: *const sync.ReadyPair,

    pub fn invoke(self: Container) !void {
        var input = self.input;

        input.pid = @intCast(try self.ready.waitForHooks());
        try execute(std.heap.page_allocator, self.list, input, .createContainer, self.files, self.host_env);
        try self.ready.containerHooksDone();
    }
};

// Resolve executables before joining or creating any container namespaces.
pub fn openFiles(a: std.mem.Allocator, list: []const Hook) ![]linux.fd_t {
    const files = try a.alloc(linux.fd_t, list.len);
    var count: usize = 0;

    errdefer closeFiles(a, files, count);

    for (list, files) |hook, *fd| {
        const path = try a.dupeSentinel(u8, hook.path, 0);

        defer a.free(path);
        const opened = linux.open(path.ptr, .{ .PATH = true, .CLOEXEC = true }, 0);

        if (linux.errno(opened) != .SUCCESS)
            return error.OpenContainerHookFailed;
        fd.* = @intCast(opened);
        count += 1;
    }

    return files;
}

pub fn closeFiles(a: std.mem.Allocator, files: []linux.fd_t, count: usize) void {
    for (files[0..count]) |fd| _ = linux.close(fd);
    a.free(files);
}

fn execute(
    allocator: std.mem.Allocator,
    hooks: []const Hook,
    input: state.OciState,
    stage: Stage,
    files: ?[]const linux.fd_t,
    host_env: std.process.Environ,
) !void {
    // OCI 1.3 changed poststart failure from warn-and-continue to fatal.
    const warn_only = if (stage == .poststart) blk: {
        const version = try std.SemanticVersion.parse(input.ociVersion);
        break :blk version.major == 1 and version.minor < 3;
    } else stage == .poststop;
    const json = try std.json.Stringify.valueAlloc(allocator, input, .{ .emit_null_optional_fields = false });

    defer allocator.free(json);

    for (hooks, 0..) |hook, index| {
        const cwd = if (stage == .startContainer) "/" else input.bundle;
        const file = if (files) |fds| fds[index] else null;

        run(allocator, hook, cwd, json, file, host_env) catch |err| {
            std.log.warn("{s} hook {d} ({s}) failed: {s}", .{ @tagName(stage), index, hook.path, @errorName(err) });

            if (warn_only) continue;

            return err;
        };
    }
}

fn run(
    allocator: std.mem.Allocator,
    hook: Hook,
    working_dir: []const u8,
    json: []const u8,
    executable: ?linux.fd_t,
    host_env: std.process.Environ,
) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const path = try a.dupeSentinel(u8, hook.path, 0);
    const cwd = try a.dupeSentinel(u8, working_dir, 0);
    const args: []const []const u8 = hook.args orelse &.{};
    const argv = try config.makeCStringArray(a, if (args.len == 0) &.{hook.path} else args);
    const envp: [*:null]const ?[*:0]const u8 = if (hook.env) |env|
        @ptrCast((try config.makeCStringArray(a, env)).ptr)
    else
        host_env.block.slice.ptr;

    // A separate anonymous file per hook avoids blocking on a full pipe
    // when a hook ignores stdin or the annotations are large.
    const fd_rc = linux.memfd_create("oci-state", linux.MFD.CLOEXEC);
    if (linux.errno(fd_rc) != .SUCCESS) return error.HookInputFailed;
    const fd: linux.fd_t = @intCast(fd_rc);

    defer _ = linux.close(fd);

    var remaining = json;

    while (remaining.len != 0) {
        const n = linux.write(fd, remaining.ptr, remaining.len);

        const write_err = linux.errno(n);
        if (write_err == .INTR) continue;

        if (write_err != .SUCCESS or n == 0)
            return error.HookInputFailed;

        remaining = remaining[n..];
    }

    if (linux.errno(linux.lseek(fd, 0, linux.SEEK.SET)) != .SUCCESS)
        return error.HookInputFailed;

    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.HookForkFailed;
    const pid: linux.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        if (linux.errno(linux.setpgid(0, 0)) != .SUCCESS or linux.errno(linux.dup2(fd, 0)) != .SUCCESS or linux.errno(linux.fcntl(0, linux.F.SETFD, 0)) != .SUCCESS)
            linux.exit_group(126);

        process.prepareContext(cwd, 0) catch linux.exit_group(126);

        if (executable) |file| {
            const exec_rc = linux.execveat(file, "", @ptrCast(argv.ptr), envp, .{ .SYMLINK_NOFOLLOW = false, .EMPTY_PATH = true });
            // A shebang interpreter needs the script descriptor after exec.
            if (linux.errno(exec_rc) == .NOENT and linux.errno(linux.fcntl(file, linux.F.SETFD, 0)) == .SUCCESS)
                _ = linux.execveat(file, "", @ptrCast(argv.ptr), envp, .{ .SYMLINK_NOFOLLOW = false, .EMPTY_PATH = true });
        } else _ = linux.execve(path.ptr, @ptrCast(argv.ptr), envp);
        linux.exit_group(127);
    }

    const status = wait(pid, hook.timeout) catch |err| {
        _ = linux.kill(-pid, .KILL);
        _ = linux.kill(pid, .KILL);
        _ = reap(pid) catch {};

        return err;
    };

    if (status != 0) {
        std.log.warn("hook {s} exited with code {d}, signal {d}", .{ hook.path, (status >> 8) & 255, status & 127 });

        return error.HookFailed;
    }
}

fn wait(pid: c_int, timeout: ?i64) !c_int {
    if (timeout) |seconds| {
        const rc = linux.pidfd_open(pid, 0);

        if (linux.errno(rc) != .SUCCESS)
            return error.HookWaitFailed;

        const fd: linux.fd_t = @intCast(rc);

        defer _ = linux.close(fd);

        sync.waitReadable(fd, @intCast(seconds * 1000)) catch |err| switch (err) {
            error.Timeout => return error.HookTimeout,
            else => return err,
        };
    }

    return reap(pid);
}

fn reap(pid: c_int) !c_int {
    var status: c_int = 0;

    while (true) switch (linux.errno(sys.waitpid(pid, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.HookWaitFailed,
    };

    return status;
}

test "createRuntime supplies OCI state, argv and environment to each hook" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var buffer: [4096]u8 = undefined;
    const bundle = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];
    const input = state.OciState{ .ociVersion = "1.1.0", .id = "demo", .status = .creating, .pid = 123, .bundle = bundle };
    var args = [_][]const u8{
        "sh",   "-c",
        \\[ "$CHECK" = yes ] && [ "$1" = demo ] && cat > first
        ,
        "hook", "demo",
    };
    var env = [_][]const u8{"CHECK=yes"};
    const hook = Hook{ .path = "/bin/sh", .args = &args, .env = &env, .timeout = 5 };
    var next = [_][]const u8{ "sh", "-c", "test -s first && cat > second" };

    try createRuntime(a, &.{ hook, .{ .path = "/bin/sh", .args = &next } }, input);

    for ([_][]const u8{ "first", "second" }) |name| {
        const data = try tmp.dir.readFileAlloc(std.testing.io, name, a, .unlimited);

        defer a.free(data);

        const parsed = try std.json.parseFromSlice(state.OciState, a, data, .{});

        defer parsed.deinit();
        try std.testing.expectEqualDeep(input, parsed.value);
    }
}

test "hook failure and timeout abort execution" {
    const a = std.testing.allocator;

    try std.testing.expectError(error.HookFailed, run(a, .{ .path = "/bin/false" }, "/", "{}", null, .empty));
    var args = [_][]const u8{ "sleep", "10" };

    try std.testing.expectError(error.HookTimeout, run(a, .{ .path = "/bin/sleep", .args = &args, .timeout = 1 }, "/", "{}", null, .empty));
}

test "createContainer waits for createRuntime and uses the runtime PID and pinned executable" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var buffer: [4096]u8 = undefined;
    const bundle = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];
    var pair = try sync.ReadyPair.init();

    defer pair.deinit();

    var input = state.OciState{ .ociVersion = "1.1.0", .id = "demo", .status = .creating, .pid = 0, .bundle = bundle };
    var args = [_][]const u8{ "sh", "-c", "test -s runtime && cat > container" };
    var list = [_]Hook{.{ .path = "/bin/sh", .args = &args, .timeout = 5 }};
    const files = try openFiles(a, &list);

    defer closeFiles(a, files, files.len);
    list[0].path = "/unavailable-in-container";
    const stage = Container{ .list = &list, .files = files, .input = input, .ready = &pair };
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.ForkFailed;
    const pid: linux.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        pair.childCloseParent();
        stage.invoke() catch linux.exit_group(1);
        linux.exit_group(0);
    }
    pair.parentCloseChild();
    errdefer {
        pair.deinit();
        _ = reap(pid) catch {};
    }

    try pair.waitForNamespaces(5000);
    input.pid = @intCast(pid);
    var runtime_args = [_][]const u8{ "sh", "-c", "cat > runtime" };

    try createRuntime(a, &.{.{ .path = "/bin/sh", .args = &runtime_args }}, input);
    try pair.finishHooks(pid);
    try pair.waitContainerHooks();
    try std.testing.expectEqual(0, try reap(pid));
    const data = try tmp.dir.readFileAlloc(std.testing.io, "container", a, .unlimited);

    defer a.free(data);

    const parsed = try std.json.parseFromSlice(state.OciState, a, data, .{});

    defer parsed.deinit();
    try std.testing.expectEqualDeep(input, parsed.value);
}

test "createContainer stops at the first failing executable" {
    const a = std.testing.allocator;
    const input = state.OciState{ .ociVersion = "1.1.0", .id = "test", .status = .creating, .pid = 12, .bundle = "/" };
    const list = [_]Hook{ .{ .path = "/bin/false" }, .{ .path = "/bin/true" } };
    const files = try openFiles(a, &list);

    defer closeFiles(a, files, files.len);
    try std.testing.expectError(error.HookFailed, execute(a, &list, input, .createContainer, files, .empty));
}

test "startContainer uses the container root and keeps the host bundle in state" {
    const input = state.OciState{ .ociVersion = "1.1.0", .id = "demo", .status = .created, .pid = 123, .bundle = "/missing-host-bundle" };
    var args = [_][]const u8{
        "sh", "-c",
        \\[ "$PWD" = / ] && [ "$CHECK" = yes ] && grep -q /missing-host-bundle
    };
    var env = [_][]const u8{"CHECK=yes"};

    try startContainer(&.{.{ .path = "/bin/sh", .args = &args, .env = &env }}, input);
    try std.testing.expectError(error.HookFailed, startContainer(&.{.{ .path = "/bin/false" }}, input));
}

test "poststart continues after failure through OCI 1.2 and stops at failure from 1.3" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var buffer: [4096]u8 = undefined;
    const bundle = buffer[0..try tmp.dir.realPath(std.testing.io, &buffer)];
    var input = state.OciState{ .ociVersion = "1.2.1", .id = "demo", .status = .running, .pid = 123, .bundle = bundle };
    var args = [_][]const u8{ "sh", "-c", "cat >> received" };
    const list = [_]Hook{ .{ .path = "/bin/false" }, .{ .path = "/bin/sh", .args = &args } };

    try poststart(a, &list, input);
    input.ociVersion = "1.3.0";
    try std.testing.expectError(error.HookFailed, poststart(a, &list, input));
    const data = try tmp.dir.readFileAlloc(std.testing.io, "received", a, .unlimited);

    defer a.free(data);

    const parsed = try std.json.parseFromSlice(state.OciState, a, data, .{});

    defer parsed.deinit();
    input.ociVersion = "1.2.1";
    try std.testing.expectEqualDeep(input, parsed.value);
}

test "prestart runs alone or before createRuntime and failure stops both lists" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var path: [4096]u8 = undefined;
    const bundle = path[0..try tmp.dir.realPath(std.testing.io, &path)];
    const input = state.OciState{ .ociVersion = "1.2.1", .id = "demo", .status = .creating, .pid = 123, .bundle = bundle };
    var early = [_][]const u8{ "sh", "-c", "cat > prestart && printf P >> order" };
    var late = [_][]const u8{ "sh", "-c", "cat > createRuntime && printf R >> order" };
    const hook = Hook{ .path = "/bin/sh", .args = &early };
    var stages = RuntimeCreate{ .prestart = &.{hook} };

    try std.testing.expect(stages.enabled());
    try stages.invoke(a, input);
    stages.create_runtime = &.{.{ .path = "/bin/sh", .args = &late }};
    try stages.invoke(a, input);
    stages.prestart = &.{ .{ .path = "/bin/false" }, hook };
    try std.testing.expectError(error.HookFailed, stages.invoke(a, input));
    const order = try tmp.dir.readFileAlloc(std.testing.io, "order", a, .unlimited);

    defer a.free(order);
    try std.testing.expectEqualStrings("PPR", order);

    for ([_][]const u8{ "prestart", "createRuntime" }, [_]state.Status{ .created, .creating }) |name, status| {
        const data = try tmp.dir.readFileAlloc(std.testing.io, name, a, .unlimited);

        defer a.free(data);

        const parsed = try std.json.parseFromSlice(state.OciState, a, data, .{});

        defer parsed.deinit();

        var expected = input;

        expected.status = status;
        try std.testing.expectEqualDeep(expected, parsed.value);
    }
}

test "only omitted host hook environments inherit the caller's variables" {
    const input = state.OciState{
        .ociVersion = "1.1.0",
        .id = "demo",
        .status = .creating,
        .pid = 123,
        .bundle = "/",
    };
    const host_env: std.process.Environ = .{ .block = .{ .slice = &.{"HOST_ONLY=yes"} } };
    var inherit = [_][]const u8{ "sh", "-c", "test \"$HOST_ONLY\" = yes" };
    var empty = [_][]const u8{ "sh", "-c", "test -z \"$HOST_ONLY\"" };
    var explicit = [_][]const u8{ "sh", "-c", "test -z \"$HOST_ONLY\" && test \"$HOOK_ONLY\" = yes" };
    var env = [_][]const u8{"HOOK_ONLY=yes"};

    try createRuntimeWithEnv(std.testing.allocator, &.{
        .{ .path = "/bin/sh", .args = &inherit },
        .{ .path = "/bin/sh", .args = &empty, .env = &.{} },
        .{ .path = "/bin/sh", .args = &explicit, .env = &env },
    }, input, host_env);

    try startContainer(&.{.{ .path = "/bin/sh", .args = &empty }}, input);
}
