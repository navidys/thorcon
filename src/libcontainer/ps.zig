// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const state = @import("state.zig");
const Io = std.Io;

pub const Row = struct {
    pid: u32,
    host_pid: u32,
    uid: u32,
    state: []const u8,
    command: []const u8,

    fn lessThan(_: void, a: Row, b: Row) bool {
        return a.pid < b.pid;
    }
};

// The caller owns the snapshot and its strings through the supplied arena.
pub fn collect(arena: std.mem.Allocator, io: Io, root: []const u8, id: []const u8) ![]Row {
    var dir = try state.StateDir.open(arena, root, id);

    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();

    const rec = &parsed.value;

    if (rec.status != .running and rec.status != .paused)
        return error.ContainerNotRunning;

    const proc = try Io.Dir.openDirAbsolute(io, "/proc", .{ .iterate = true });

    defer proc.close(io);

    var buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrint(&buf, "{d}/ns/pid", .{rec.pid});
    const ns = (try proc.statFile(io, path, .{})).inode;

    if (ns == (try proc.statFile(io, "self/ns/pid", .{})).inode)
        return error.NamespaceNotIsolated;

    const rows = try snapshot(arena, io, proc, ns);

    if (try rec.refresh())
        return error.ContainerNotRunning;

    if (rows.len == 0 or rows[0].pid != 1 or rows[0].host_pid != rec.pid)
        return error.InvalidContainerInit;

    return rows;
}

fn snapshot(a: std.mem.Allocator, io: Io, proc: Io.Dir, ns: Io.File.INode) ![]Row {
    var rows: std.ArrayList(Row) = .empty;
    var iter = proc.iterate();

    while (try iter.next(io)) |entry| {
        const pid = std.fmt.parseInt(u32, entry.name, 10) catch continue;
        // Pin this /proc directory so PID reuse cannot change the process
        // between checking its namespace and reading its status.
        const row = readRow(a, io, proc, entry.name, pid, ns) catch |err| switch (err) {
            error.FileNotFound, error.AccessDenied => continue,
            else => return err,
        };

        if (row) |r|
            try rows.append(a, r);
    }
    std.mem.sort(Row, rows.items, {}, Row.lessThan);

    return rows.toOwnedSlice(a);
}

fn readRow(a: std.mem.Allocator, io: Io, proc: Io.Dir, name: []const u8, pid: u32, ns: Io.File.INode) !?Row {
    const dir = try proc.openDir(io, name, .{});

    defer dir.close(io);

    if ((try dir.statFile(io, "ns/pid", .{})).inode != ns) return null;
    const file = try dir.openFile(io, "status", .{});

    defer file.close(io);

    var buf: [4096]u8 = undefined;
    var reader = file.readerStreaming(io, &buf);
    const status = try reader.interface.allocRemaining(a, .limited(1024 * 1024));

    return try parseStatus(a, pid, status);
}

fn field(status: []const u8, key: []const u8) ![]const u8 {
    var lines = std.mem.splitScalar(u8, status, '\n');

    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, key))
            return std.mem.trimStart(u8, line[key.len..], " \t");
    }

    return error.InvalidProcStatus;
}

fn parseStatus(a: std.mem.Allocator, host: u32, status: []const u8) !Row {
    var ids = std.mem.tokenizeAny(u8, try field(status, "Uid:"), " \t");

    _ = ids.next();
    const uid = try std.fmt.parseInt(u32, ids.next() orelse return error.InvalidProcStatus, 10);
    var pids = std.mem.tokenizeAny(u8, try field(status, "NSpid:"), " \t");
    var pid: u32 = 0;

    while (pids.next()) |value| pid = try std.fmt.parseInt(u32, value, 10);
    const st = try field(status, "State:");

    if (pid == 0 or st.len == 0 or !std.ascii.isAlphabetic(st[0]))
        return error.InvalidProcStatus;

    const command = try a.dupe(u8, try field(status, "Name:"));
    // Process names are user-controlled and may contain terminal escapes.
    for (command) |*ch| {
        if (ch.* < 32 or ch.* == 127) ch.* = '?';
    }

    if (!std.unicode.utf8ValidateSlice(command)) {
        for (command) |*ch| {
            if (ch.* >= 128) ch.* = '?';
        }
    }

    return .{ .pid = pid, .host_pid = host, .uid = uid, .state = st[0..1], .command = command };
}

test "process status uses innermost PID and effective UID and strips terminal escapes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const row = try parseStatus(arena.allocator(), 99, "Name:\tsh\x1b\nUid:\t0 1000 0 0\nNSpid:\t99 12 3\nState:\tS (sleeping)\n");

    try std.testing.expectEqual(3, row.pid);
    try std.testing.expectEqual(1000, row.uid);
    try std.testing.expectEqualStrings("sh?", row.command);
    try std.testing.expectEqualStrings("S", row.state);
}

test "live proc snapshot includes the current process only in its namespace" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const io = std.testing.io;
    const proc = try Io.Dir.openDirAbsolute(io, "/proc", .{ .iterate = true });

    defer proc.close(io);

    const ns = (try proc.statFile(io, "self/ns/pid", .{})).inode;
    const rows = try snapshot(arena.allocator(), io, proc, ns);

    for (rows) |row| {
        if (row.host_pid == std.os.linux.getpid()) break;
    } else return error.MissingSelf;
    try std.testing.expectEqual(0, (try snapshot(arena.allocator(), io, proc, 0)).len);
}
