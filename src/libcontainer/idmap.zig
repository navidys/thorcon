// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const identity = @import("identity.zig");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
pub const Entry = @import("ocispec").runtime.LinuxIdMapping;

const max_entries = 340;

// Rootless Podman runs the OCI runtime as UID 0 in a user namespace.
// Return the parent UID for the runtime directory fallback, or null for host root.
pub fn rootlessUid() !?u32 {
    const uid = linux.geteuid();

    if (uid != 0) return uid;

    const fd_rc = linux.open("/proc/self/uid_map", .{ .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.ReadUidMapFailed;
    const fd: linux.fd_t = @intCast(fd_rc);

    defer _ = linux.close(fd);

    var buf: [max_entries * 40]u8 = undefined;
    var used: usize = 0;

    while (used < buf.len) {
        const n = linux.read(fd, buf[used..].ptr, buf.len - used);

        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => return error.ReadUidMapFailed,
        }

        if (n == 0) return mappedRootUid(buf[0..used]);
        used += n;
    }

    return error.UnsupportedIdMapping;
}

fn mappedRootUid(data: []const u8) !?u32 {
    const allocator = std.heap.page_allocator;
    const entries = try parseProc(allocator, data, null);

    defer allocator.free(entries);

    for (entries) |entry| {
        if (entry.containerID != 0) continue;

        if (entry.hostID == 0 and entry.size == std.math.maxInt(u32))
            return null;

        return entry.hostID;
    }

    return error.UnsupportedIdMapping;
}

test "distinguish host root from mapped root" {
    try std.testing.expectEqual(@as(?u32, null), try mappedRootUid("0 0 4294967295\n"));
    try std.testing.expectEqual(@as(?u32, 1000), try mappedRootUid(" 0 1000 1\n 1 100000 65536\n"));
    try std.testing.expectEqual(@as(?u32, 0), try mappedRootUid("0 0 65536\n"));
    try std.testing.expectError(error.UnsupportedIdMapping, mappedRootUid("1 100000 65536\n"));
}

fn overlaps(a: u32, len: u32, b: u32, other_len: u32) bool {
    return a < b + other_len and b < a + len;
}

// Container root must be the caller, so the intermediate can access
// the caller-owned bundle. The helpers authorize all additional ranges.
pub fn validate(entries: []const Entry, caller: u32) !void {
    try validateRanges(entries, caller);
}

// An existing namespace can map root to a different UID or a larger
// range. Always check the ranges before translating process credentials.
pub fn validateRanges(entries: []const Entry, caller: ?u32) !void {
    if (entries.len == 0 or entries.len > max_entries)
        return error.UnsupportedIdMapping;

    var root = false;

    for (entries, 0..) |entry, i| {
        if (entry.size == 0 or entry.containerID > std.math.maxInt(u32) - entry.size or
            entry.hostID > std.math.maxInt(u32) - entry.size)
            return error.UnsupportedIdMapping;

        if (entry.containerID == 0 and caller != null) {
            if (entry.hostID != caller.? or entry.size != 1)
                return error.UnsupportedIdMapping;

            root = true;
        }

        for (entries[0..i]) |prev| {
            if (overlaps(entry.containerID, entry.size, prev.containerID, prev.size) or
                overlaps(entry.hostID, entry.size, prev.hostID, prev.size))
                return error.UnsupportedIdMapping;
        }
    }

    if (caller != null and !root)
        return error.UnsupportedIdMapping;
}

pub fn contains(entries: []const Entry, id: u32) bool {
    if (entries.len == 0) return id == 0;

    for (entries) |entry| {
        if (id >= entry.containerID and id - entry.containerID < entry.size)
            return true;
    }

    return false;
}

pub fn containerId(entries: []const Entry, host: u32) !u32 {
    for (entries) |entry| {
        if (host >= entry.hostID and host - entry.hostID < entry.size)
            return entry.containerID + (host - entry.hostID);
    }

    return error.UnmappedIdentity;
}

pub fn parseProc(a: std.mem.Allocator, data: []const u8, caller: ?u32) ![]Entry {
    var entries: std.ArrayList(Entry) = .empty;

    defer entries.deinit(a);

    var lines = std.mem.tokenizeScalar(u8, data, '\n');

    while (lines.next()) |line| {
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        var values: [3]u32 = undefined;

        for (&values) |*value| {
            value.* = try std.fmt.parseInt(u32, fields.next() orelse return error.UnsupportedIdMapping, 10);
        }

        if (fields.next() != null or entries.items.len == max_entries)
            return error.UnsupportedIdMapping;

        try entries.append(a, .{ .containerID = values[0], .hostID = values[1], .size = values[2] });
    }

    try validateRanges(entries.items, caller);

    return entries.toOwnedSlice(a);
}

pub fn subordinate(io: std.Io, a: std.mem.Allocator, path: []const u8) !Entry {
    const uid = linux.geteuid();
    const name = try identity.usernameForUid(io, a, uid);

    defer if (name) |value| a.free(value);

    return subordinateFor(io, a, path, uid, name);
}

pub fn subordinateFor(
    io: std.Io,
    a: std.mem.Allocator,
    path: []const u8,
    uid: linux.uid_t,
    name: ?[]const u8,
) !Entry {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(16 * 1024 * 1024));

    defer a.free(data);

    var buf: [16]u8 = undefined;

    return findRange(data, name, try std.fmt.bufPrint(&buf, "{d}", .{uid}));
}

fn findRange(data: []const u8, username: ?[]const u8, uid: []const u8) !Entry {
    var lines = std.mem.tokenizeAny(u8, data, "\r\n");

    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ':');
        const owner = fields.first();

        if (!std.mem.eql(u8, owner, uid) and (username == null or !std.mem.eql(u8, owner, username.?)))
            continue;

        const start = try std.fmt.parseInt(u32, fields.next() orelse return error.InvalidSubid, 10);
        const count = try std.fmt.parseInt(u32, fields.next() orelse return error.InvalidSubid, 10);

        if (fields.next() != null)
            return error.InvalidSubid;

        return .{ .containerID = 1, .hostID = start, .size = count };
    }

    return error.NoSubordinateRange;
}

// Run in the host user namespace while the intermediate waits. No shell
// or PATH lookup. A failed helper must never fall back to a smaller map.
pub fn install(helper: [*:0]const u8, pid: linux.pid_t, entries: []const Entry) !void {
    return installWithEnv(helper, pid, entries, .empty);
}

pub fn installWithEnv(
    helper: [*:0]const u8,
    pid: linux.pid_t,
    entries: []const Entry,
    host_env: std.process.Environ,
) !void {
    if (entries.len == 0 or entries.len > max_entries)
        return error.UnsupportedIdMapping;

    var storage: [1 + 3 * max_entries][12]u8 = undefined;
    var argv: [storage.len + 2]?[*:0]const u8 = undefined;

    argv[0] = helper;
    argv[1] = (try std.fmt.bufPrintSentinel(&storage[0], "{d}", .{pid}, 0)).ptr;
    var n: usize = 2;

    for (entries) |entry| {
        for ([_]u32{ entry.containerID, entry.hostID, entry.size }) |value| {
            argv[n] = (try std.fmt.bufPrintSentinel(&storage[n - 1], "{d}", .{value}, 0)).ptr;
            n += 1;
        }
    }
    argv[n] = null;

    const child_rc = linux.fork();
    if (linux.errno(child_rc) != .SUCCESS) return error.MappingHelperForkFailed;
    const child: linux.pid_t = @intCast(child_rc);

    if (child == 0) {
        if (@import("process.zig").protectDescriptors(0) != .SUCCESS)
            linux.exit_group(125);

        _ = linux.execve(helper, @ptrCast(&argv), host_env.block.slice.ptr);
        linux.exit_group(127);
    }

    var status: c_int = undefined;

    while (true) switch (linux.errno(sys.waitpid(child, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.MappingHelperWaitFailed,
    };

    if (status != 0)
        return error.MappingHelperFailed;
}

test "validate and translate kernel ID maps" {
    const a = std.testing.allocator;
    const entries = try parseProc(a, "0 1000 1\n 1 100000 65536\n", 1000);

    defer a.free(entries);
    try std.testing.expectEqual(65536, try containerId(entries, 165535));
    try std.testing.expect(!contains(entries, 65537));
    try std.testing.expectError(error.UnmappedIdentity, containerId(entries, 165536));

    for ([_][]const u8{ "0 1001 1", "0 1000 1\n1 1000 2", "0 1000 1\n1 2000 0", "0 1000 1\n1 4294967294 2", "0 1000 1\n1 2000 2\n2 4000 1" }) |bad| {
        try std.testing.expectError(error.UnsupportedIdMapping, parseProc(a, bad, 1000));
    }
}

test "subordinate ID files accept names and numeric user IDs" {
    const data = "other:100000:32\n1000:200000:64\n";

    try std.testing.expectEqual(200000, (try findRange(data, "demo", "1000")).hostID);
    try std.testing.expectEqual(32, (try findRange(data, "other", "1001")).size);
    try std.testing.expectError(error.NoSubordinateRange, findRange(data, "missing", "1002"));
}

test "subordinate ranges preserve file order and allow unresolved numeric owners" {
    const data = "demo:100000:32\n1000:200000:64\n";

    try std.testing.expectEqual(100000, (try findRange(data, "demo", "1000")).hostID);
    try std.testing.expectEqual(200000, (try findRange(data, null, "1000")).hostID);
    try std.testing.expectError(error.NoSubordinateRange, findRange(data, null, "1001"));
    try std.testing.expectError(error.InvalidSubid, findRange("1000:1", null, "1000"));
    try std.testing.expectError(error.Overflow, findRange("1000:4294967296:1", null, "1000"));
}
