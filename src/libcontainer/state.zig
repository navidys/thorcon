// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Thorcon: persistent host-side OCI container state.
// Linux, Zig 0.17.1, link libc (-lc).
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;

pub const default_root = "/run/thorcon";
pub const oci_version = "1.1.0";
const max_state_bytes = 192 * 1024;

// YYYY-MM-DDTHH:MM:SSZ plus the C terminator.
pub const created_at_buffer_size: usize = 21;
pub const created_at_display_width: usize = created_at_buffer_size - 1;
// Final second of year 9999, to keep the UTC display fixed-width.
const max_created_at: i64 = 253_402_300_799;

pub const Status = enum {
    creating,
    created,
    running,
    paused,
    stopped,
};

// Public OCI state. PID is the host-visible (runtime namespace) PID.
pub const OciState = struct {
    ociVersion: []const u8,
    id: []const u8,
    status: Status,
    pid: u32,
    bundle: []const u8,
    annotations: ?std.json.ArrayHashMap([]const u8) = null,
};

// Private on-disk record. Strings are borrowed by this value; a parsed
// record owns its allocations through std.json.Parsed(Record).
pub const Record = struct {
    ociVersion: []const u8 = oci_version,
    id: []const u8,
    status: Status = .creating,
    pid: u32 = 0,
    bundle: []const u8,
    annotations: ?std.json.ArrayHashMap([]const u8) = null,

    // Wall-clock Unix epoch seconds (UTC), captured once when the
    // container record is initialized. Null means an older record did
    // not store creation time. Never backfill it from a restarted PID
    // or from state.json modification time.
    created_at: ?i64 = null,

    // /proc/PID/stat field 22, in clock ticks since boot.
    pid_start_time: ?u64 = null,
    capabilities: @import("capabilities.zig").Sets = .{},
    // Older records predate this field and always enabled no_new_privs for exec.
    no_new_privileges: bool = true,
    seccomp: ?@import("seccomp.zig").Program = null,
    joined_pid: bool = false,
    joined_user: bool = false,
    new_user: bool = false,
    cgroup_path: ?[]const u8 = null,
    cgroup_inode: ?u64 = null,
    cgroup_manager: ?@import("cgroup.zig").Manager = null,
    // Separate start and delete commands use the hooks approved at create time.
    poststart: []const @import("ocispec").runtime.Hook = &.{},
    poststop: []const @import("ocispec").runtime.Hook = &.{},
    // Preserve create-time limits for exec, including custom config paths.
    rlimits: []const @import("rlimit.zig").Limit = &.{},
    exit_code: ?u8 = null,

    pub fn init(id: []const u8, bundle: []const u8) !Record {
        var record: Record = .{ .id = id, .bundle = bundle };

        try record.validate();
        record.created_at = try creationTimeNow();

        return record;
    }

    pub fn validate(self: *const Record) !void {
        try validateId(self.id);
        try @import("config.zig").validateHooks(self.poststart);
        try @import("config.zig").validateHooks(self.poststop);

        if (!validAbsolutePath(self.bundle))
            return error.InvalidBundlePath;

        if (self.cgroup_path) |path| {
            if (!validAbsolutePath(path))
                return error.InvalidCgroupPath;
        }

        if (self.ociVersion.len == 0)
            return error.InvalidState;

        if (self.created_at) |timestamp| {
            if (!validCreatedAt(timestamp))
                return error.InvalidCreatedAt;
        }
        switch (self.status) {
            .created, .running, .paused => {
                if (self.pid == 0 or self.pid > std.math.maxInt(c_int) or
                    self.pid_start_time == null)
                    return error.InvalidState;
            },
            .creating, .stopped => {
                if (self.pid != 0 or self.pid_start_time != null)
                    return error.InvalidState;
            },
        }

        if (self.status != .stopped and self.exit_code != null)
            return error.InvalidState;
    }

    // Call in the host only, after receiving child readiness.
    pub fn markCreated(self: *Record, pid: c_int) !void {
        if (self.status != .creating)
            return error.InvalidTransition;

        if (pid <= 0)
            return error.InvalidPid;

        const identity = (try readProcIdentity(@intCast(pid))) orelse
            return error.ProcessNotFound;

        if (!identity.alive())
            return error.ProcessNotFound;

        self.pid = @intCast(pid);
        self.pid_start_time = identity.start_time;
        self.status = .created;
    }

    // Call only after the start/exec handshake reports success.
    // A short-lived workload may already have stopped by this point.
    pub fn markRunning(self: *Record) !void {
        if (self.status != .created)
            return error.InvalidTransition;

        if (try self.refresh()) return;
        self.status = .running;
    }

    // Caller must have established that the process terminated.
    // For detached processes the exit code may not be available.
    pub fn markStopped(self: *Record, exit_code: ?u8) void {
        self.status = .stopped;
        self.pid = 0;
        self.pid_start_time = null;
        self.exit_code = exit_code;
    }

    // Returns true when stale live state was converted to stopped.
    // Missing processes, zombies, and reused PIDs are not running.
    // Permission/read errors are propagated rather than treated as death.
    pub fn refresh(self: *Record) !bool {
        try self.validate();

        if (self.status != .created and self.status != .running and self.status != .paused)
            return false;

        if (try readProcIdentity(self.pid)) |identity| {
            if (identity.alive() and
                identity.start_time == self.pid_start_time.?)
                return false;
        }
        self.markStopped(null);

        return true;
    }

    pub fn ociState(self: *const Record) OciState {
        return .{
            .ociVersion = self.ociVersion,
            .id = self.id,
            .status = self.status,
            .pid = self.pid,
            .bundle = self.bundle,
            .annotations = self.annotations,
        };
    }

    pub fn json(self: *const Record, allocator: std.mem.Allocator) ![]u8 {
        return std.json.Stringify.valueAlloc(
            allocator,
            self.ociState(),
            .{ .whitespace = .indent_2, .emit_null_optional_fields = false },
        );
    }
};

// Owns a locked host-side directory. This is not a container rootfs FD.
// Keep it open across load/modify/save. All CLI operations must honor it.
pub const StateDir = struct {
    fd: linux.fd_t,
    allocator: std.mem.Allocator,
    id: [:0]u8,
    path: [:0]u8,

    // Reserve a unique ID. Never adopt an existing state directory.
    // The trusted root's immediate parent must already exist.
    pub fn reserve(
        allocator: std.mem.Allocator,
        root: []const u8,
        id: []const u8,
    ) !StateDir {
        try validateId(id);
        const root_fd = try openRoot(allocator, root, true);

        defer _ = linux.close(root_fd);

        const id_z = try allocator.dupeSentinel(u8, id, 0);

        defer allocator.free(id_z);

        switch (linux.errno(linux.mkdirat(root_fd, id_z.ptr, 0o700))) {
            .SUCCESS => {},
            .EXIST => return error.ContainerAlreadyExists,
            else => |err| return fail("mkdirat state", err, error.CreateStateFailed),
        }
        errdefer _ = linux.unlinkat(root_fd, id_z.ptr, linux.AT.REMOVEDIR);

        return openAt(allocator, root_fd, root, id);
    }

    pub fn open(
        allocator: std.mem.Allocator,
        root: []const u8,
        id: []const u8,
    ) !StateDir {
        try validateId(id);
        const root_fd = try openRoot(allocator, root, false);

        defer _ = linux.close(root_fd);

        return openAt(allocator, root_fd, root, id);
    }

    fn openAt(
        allocator: std.mem.Allocator,
        root_fd: linux.fd_t,
        root: []const u8,
        id: []const u8,
    ) !StateDir {
        const id_z = try allocator.dupeSentinel(u8, id, 0);

        errdefer allocator.free(id_z);

        const path = try std.fs.path.join(allocator, &.{ root, id });

        defer allocator.free(path);

        const path_z = try allocator.dupeSentinel(u8, path, 0);

        errdefer allocator.free(path_z);

        const rc = linux.openat(root_fd, id_z.ptr, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);

        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .NOENT => return error.ContainerNotFound,
            else => |err| return fail("open state directory", err, error.OpenStateFailed),
        }
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        try checkPrivateDir(fd);
        try lockDir(fd);

        return .{ .fd = fd, .allocator = allocator, .id = id_z, .path = path_z };
    }

    // In the cloned child, close ONLY this inherited copy. Do not call
    // flock(LOCK_UN): it would also release the parent's shared OFD lock.
    pub fn closeInChild(self: *StateDir) void {
        _ = linux.close(self.fd);
        self.fd = -1;
    }

    pub fn deinit(self: *StateDir) void {
        if (self.fd >= 0) _ = linux.close(self.fd);
        self.allocator.free(self.id);
        self.allocator.free(self.path);
        self.* = undefined;
    }

    // e.g. use to obtain the host path for a future start socket.
    // Caller owns the returned sentinel slice.
    pub fn filePath(self: *const StateDir, name: []const u8) ![:0]u8 {
        try validateId(name);
        const path = try std.fs.path.join(self.allocator, &.{ self.path, name });

        defer self.allocator.free(path);

        return self.allocator.dupeSentinel(u8, path, 0);
    }

    // Atomic replacement, with per-container lock already held.
    pub fn save(self: *const StateDir, record: *const Record) !void {
        try record.validate();

        if (!std.mem.eql(u8, self.id, record.id))
            return error.StateIdMismatch;

        const bytes = try std.json.Stringify.valueAlloc(
            self.allocator,
            record.*,
            .{ .whitespace = .indent_2 },
        );
        defer self.allocator.free(bytes);

        if (bytes.len > max_state_bytes)
            return error.StateTooLarge;

        // Remove a temporary file left by an interrupted writer.
        switch (linux.errno(linux.unlinkat(self.fd, "state.json.tmp", 0))) {
            .SUCCESS, .NOENT => {},
            else => |err| return fail("unlink state temp", err, error.WriteStateFailed),
        }

        const rc = linux.openat(self.fd, "state.json.tmp", .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, @as(linux.mode_t, 0o600));
        const open_err = linux.errno(rc);
        if (open_err != .SUCCESS) return fail("open state temp", open_err, error.WriteStateFailed);
        const fd: linux.fd_t = @intCast(rc);

        defer _ = linux.close(fd);

        var renamed = false;

        defer {
            if (!renamed) _ = linux.unlinkat(self.fd, "state.json.tmp", 0);
        }

        try writeAll(fd, bytes);
        try syncFd(fd);

        const code = linux.errno(linux.renameat(self.fd, "state.json.tmp", self.fd, "state.json"));
        if (code != .SUCCESS) return fail("rename state", code, error.WriteStateFailed);

        renamed = true;
        // If this fails after rename, the replacement may already be visible.
        try syncFd(self.fd);
    }

    // Caller must call parsed.deinit(). The input buffer is freed before
    // returning, so allocate all parsed strings independently.
    pub fn load(self: *const StateDir) !std.json.Parsed(Record) {
        const rc = linux.openat(self.fd, "state.json", .{ .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0);

        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .NOENT => return error.StateNotReady,
            else => |err| return fail("open state.json", err, error.ReadStateFailed),
        }
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);

        var info: sys.Stat = undefined;

        const code = linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info));
        if (code != .SUCCESS) return fail("fstat state.json", code, error.ReadStateFailed);

        if (!linux.S.ISREG(info.mode) or
            info.uid != linux.geteuid() or (info.mode & 0o077) != 0)
            return error.InvalidStateFile;

        const buffer = try self.allocator.alloc(u8, max_state_bytes + 1);

        defer self.allocator.free(buffer);

        const bytes = try readInto(fd, buffer);

        if (bytes.len > max_state_bytes)
            return error.StateTooLarge;

        const parsed = try std.json.parseFromSlice(
            Record,
            self.allocator,
            bytes,
            .{ .allocate = .alloc_always },
        );
        errdefer parsed.deinit();
        try parsed.value.validate();

        if (!std.mem.eql(u8, parsed.value.id, self.id))
            return error.StateIdMismatch;

        return parsed;
    }

    pub fn loadFresh(self: *const StateDir) !std.json.Parsed(Record) {
        var parsed = try self.load();

        errdefer parsed.deinit();

        if (try parsed.value.refresh())
            try self.save(&parsed.value);

        return parsed;
    }
};

fn openRoot(allocator: std.mem.Allocator, root: []const u8, create: bool) !linux.fd_t {
    if (!validAbsolutePath(root) or std.mem.eql(u8, root, "/"))
        return error.InvalidStateRoot;

    // Root and its ancestors are trusted runtime configuration.
    const clean_root = std.mem.trimEnd(u8, root, "/");

    if (clean_root.len == 0)
        return error.InvalidStateRoot;

    const root_z = try allocator.dupeSentinel(u8, clean_root, 0);

    defer allocator.free(root_z);

    if (create) {
        switch (linux.errno(linux.mkdir(root_z.ptr, 0o700))) {
            .SUCCESS, .EXIST => {},
            else => |err| return fail("mkdir state root", err, error.CreateStateFailed),
        }
    }

    const rc = linux.open(root_z.ptr, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);

    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOENT => return error.ContainerNotFound,
        else => |err| return fail("open state root", err, error.OpenStateFailed),
    }
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    try checkPrivateDir(fd);

    return fd;
}

fn checkPrivateDir(fd: linux.fd_t) !void {
    var info: sys.Stat = undefined;

    const code = linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info));
    if (code != .SUCCESS) return fail("fstat state directory", code, error.OpenStateFailed);

    if (info.uid != linux.geteuid() or (info.mode & 0o077) != 0)
        return error.InsecureStateDirectory;
}

fn lockDir(fd: linux.fd_t) !void {
    while (true) switch (linux.errno(linux.flock(fd, std.posix.LOCK.EX))) {
        .SUCCESS => return,
        .INTR => continue,
        else => |err| return fail("flock state", err, error.LockStateFailed),
    };
}

pub fn validateId(id: []const u8) !void {
    if (id.len == 0 or id.len > 255 or
        std.mem.eql(u8, id, ".") or std.mem.eql(u8, id, ".."))
        return error.InvalidContainerId;

    for (id) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.')
            return error.InvalidContainerId;
    }
}

fn validAbsolutePath(path: []const u8) bool {
    return path.len > 0 and path[0] == '/' and
        std.mem.indexOfScalar(u8, path, 0) == null;
}

const ProcIdentity = struct {
    state: u8,
    start_time: u64,

    fn alive(self: ProcIdentity) bool {
        return self.state != 'Z' and self.state != 'X' and self.state != 'x';
    }
};

// comm (field 2) can contain spaces and parentheses. Find its final ')'
// before splitting fields 3 onward; starttime is field 22.
fn parseProcStat(bytes: []const u8) !ProcIdentity {
    const end_comm = std.mem.lastIndexOfScalar(u8, bytes, ')') orelse
        return error.InvalidProcStat;
    var tokens = std.mem.tokenizeAny(u8, bytes[end_comm + 1 ..], " \t\r\n");
    const process_state = tokens.next() orelse return error.InvalidProcStat;

    if (process_state.len != 1)
        return error.InvalidProcStat;

    var field: usize = 4;

    while (field < 22) : (field += 1) {
        _ = tokens.next() orelse return error.InvalidProcStat;
    }

    const start = tokens.next() orelse return error.InvalidProcStat;

    return .{
        .state = process_state[0],
        .start_time = std.fmt.parseInt(u64, start, 10) catch
            return error.InvalidProcStat,
    };
}

fn readProcIdentity(pid: u32) !?ProcIdentity {
    if (pid == 0 or pid > std.math.maxInt(c_int))
        return error.InvalidPid;

    var path_buffer: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buffer, "/proc/{d}/stat", .{pid}, 0);
    const rc = linux.open(path.ptr, .{ .CLOEXEC = true }, 0);

    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOENT, .SRCH => return null,
        else => |err| return fail("open proc stat", err, error.ReadProcFailed),
    }
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);

    var buffer: [4096]u8 = undefined;
    var offset: usize = 0;

    while (offset < buffer.len) {
        const n = linux.read(fd, buffer[offset..].ptr, buffer.len - offset);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            .NOENT, .SRCH => return null,
            else => |err| return fail("read proc stat", err, error.ReadProcFailed),
        }

        if (n == 0) break;
        offset += n;
    }

    if (offset == 0) return null;

    if (offset == buffer.len)
        return error.InvalidProcStat;

    return try parseProcStat(buffer[0..offset]);
}

fn readInto(fd: linux.fd_t, buffer: []u8) ![]u8 {
    var offset: usize = 0;

    while (offset < buffer.len) {
        const n = linux.read(fd, buffer[offset..].ptr, buffer.len - offset);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| return fail("read state", err, error.ReadStateFailed),
        }

        if (n == 0) break;
        offset += n;
    }

    return buffer[0..offset];
}

fn writeAll(fd: linux.fd_t, bytes: []const u8) !void {
    var offset: usize = 0;

    while (offset < bytes.len) {
        const n = linux.write(fd, bytes[offset..].ptr, bytes.len - offset);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| return fail("write state", err, error.WriteStateFailed),
        }

        if (n == 0)
            return error.WriteStateFailed;

        offset += n;
    }
}

fn syncFd(fd: linux.fd_t) !void {
    while (true) switch (linux.errno(linux.fsync(fd))) {
        .SUCCESS => return,
        .INTR => continue,
        else => |err| return fail("fsync state", err, error.WriteStateFailed),
    };
}

fn creationTimeNow() !i64 {
    var now: linux.timespec = undefined;

    const code = linux.errno(linux.clock_gettime(.REALTIME, &now));
    if (code != .SUCCESS) return fail("clock_gettime(CLOCK_REALTIME)", code, error.ClockFailed);

    const timestamp = std.math.cast(i64, now.sec) orelse
        return error.InvalidCreatedAt;

    if (!validCreatedAt(timestamp))
        return error.InvalidCreatedAt;

    return timestamp;
}

fn validCreatedAt(timestamp: i64) bool {
    return timestamp >= 0 and timestamp <= max_created_at;
}

/// Format an optional Unix epoch timestamp as RFC 3339 UTC.
/// The returned slice borrows buffer, or is "-" for a legacy record.
/// No memory allocation and no dependency on the container's timezone.
pub fn formatCreatedAt(timestamp: ?i64, buffer: []u8) ![]const u8 {
    const value = timestamp orelse return "-";

    if (!validCreatedAt(value))
        return error.InvalidCreatedAt;

    if (buffer.len < created_at_buffer_size)
        return error.BufferTooSmall;

    const epoch = std.time.epoch.EpochSeconds{ .secs = @intCast(value) };
    const year = epoch.getEpochDay().calculateYearDay();
    const date = year.calculateMonthDay();
    const day = epoch.getDaySeconds();
    return try std.fmt.bufPrintSentinel(buffer, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year.year,             date.month.numeric(),     date.day_index + 1,
        day.getHoursIntoDay(), day.getMinutesIntoHour(), day.getSecondsIntoMinute(),
    }, 0);
}

fn fail(operation: []const u8, err: linux.E, result: anyerror) anyerror {
    std.log.err("{s} failed: errno={t}", .{ operation, err });

    return result;
}

// Run: zig test state.zig -lc
test "ID validation" {
    try validateId("cnt01");

    for ([_][]const u8{ "", ".", "..", "../cnt01", "a/b", "a\x00b" }) |id| {
        try std.testing.expectError(error.InvalidContainerId, validateId(id));
    }
}

test "proc stat with spaces and parentheses in comm" {
    const identity = try parseProcStat(
        "123 (some ) name) S 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 123456 23",
    );
    try std.testing.expectEqual(@as(u64, 123456), identity.start_time);
    try std.testing.expect(identity.alive());
}

test "live host process identity" {
    const identity = (try readProcIdentity(@intCast(linux.getpid()))) orelse
        return error.ProcessNotFound;
    try std.testing.expect(identity.alive());
}

test "record transitions and OCI JSON" {
    var record = try Record.init("cnt01", "/tmp/bundle");

    try std.testing.expectError(error.InvalidTransition, record.markRunning());
    try record.markCreated(linux.getpid());
    try record.markRunning();
    try std.testing.expectEqual(Status.running, record.status);
    try std.testing.expect(!(try record.refresh()));

    const allocator = std.testing.allocator;
    const json = try record.json(allocator);

    defer allocator.free(json);

    const parsed = try std.json.parseFromSlice(OciState, allocator, json, .{});

    defer parsed.deinit();
    try std.testing.expectEqualStrings("cnt01", parsed.value.id);
    try std.testing.expectEqual(Status.running, parsed.value.status);

    record.status = .paused;
    try std.testing.expect(!(try record.refresh()));
    try std.testing.expectEqual(Status.paused, record.ociState().status);
    record.markStopped(42);
    try std.testing.expectEqual(@as(u32, 0), record.pid);
    try std.testing.expectEqual(@as(?u8, 42), record.exit_code);
}

test "stale PID identity is stopped" {
    var record = try Record.init("cnt01", "/tmp/bundle");

    try record.markCreated(linux.getpid());
    record.pid_start_time = record.pid_start_time.? ^ 1;
    try std.testing.expect(try record.refresh());
    try std.testing.expectEqual(Status.stopped, record.status);
    try std.testing.expect(record.exit_code == null);
}

test "state reservation distinguishes missing, duplicate and uninitialized containers" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &path);
    const root = try std.fs.path.join(a, &.{ path[0..len], "state" });
    defer a.free(root);

    try std.testing.expectError(error.ContainerNotFound, StateDir.open(a, root, "demo"));
    var dir = try StateDir.reserve(a, root, "demo");
    defer dir.deinit();
    try std.testing.expectError(error.ContainerAlreadyExists, StateDir.reserve(a, root, "demo"));
    try std.testing.expectError(error.StateNotReady, dir.load());

    var record = try Record.init("demo", "/tmp/bundle");
    try dir.save(&record);
    try record.markCreated(linux.getpid());
    try dir.save(&record);
    const saved = try dir.load();
    defer saved.deinit();
    try std.testing.expectEqual(Status.created, saved.value.status);
}
