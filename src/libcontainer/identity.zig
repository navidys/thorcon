// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;

/// The caller owns the returned name. Numeric subordinate IDs need no name.
pub fn usernameForUid(io: std.Io, allocator: std.mem.Allocator, uid: linux.uid_t) !?[]u8 {
    if (@import("identity_options").use_libc) {
        const user = std.c.getpwuid(uid) orelse return null;
        const name = user.name orelse return null;

        return try allocator.dupe(u8, std.mem.span(name));
    }

    return localUsername(io, allocator, "/etc/passwd", uid);
}

fn localUsername(io: std.Io, allocator: std.mem.Allocator, path: []const u8, uid: linux.uid_t) !?[]u8 {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(16 * 1024 * 1024)) catch |err| switch (err) {
        error.FileNotFound, error.AccessDenied => return null,
        else => return err,
    };
    defer allocator.free(data);

    const name = findUsername(data, uid) orelse return null;

    return try allocator.dupe(u8, name);
}

fn parseId(field: []const u8) ?u32 {
    for (field) |ch| {
        if (!std.ascii.isDigit(ch)) return null;
    }

    return std.fmt.parseInt(u32, field, 10) catch null;
}

fn findUsername(data: []const u8, uid: linux.uid_t) ?[]const u8 {
    var lines = std.mem.tokenizeScalar(u8, data, '\n');

    while (lines.next()) |line| {
        if (line[0] == '#' or std.mem.indexOfScalar(u8, line, 0) != null)
            continue;

        var fields = std.mem.splitScalar(u8, line, ':');
        const name = fields.first();

        if (name.len == 0 or name[0] == '+' or name[0] == '-')
            continue;

        _ = fields.next() orelse continue;
        const id = parseId(fields.next() orelse continue) orelse continue;

        if (id != uid) continue;

        _ = parseId(fields.next() orelse continue) orelse continue;
        // GECOS, home and shell may each be empty.
        if (std.mem.countScalar(u8, fields.rest(), ':') == 2)
            return name;
    }

    return null;
}

test "local identity skips malformed records and selects the first matching UID" {
    const data =
        \\#comment:x:1000:1000::/:
        \\:x:1000:1000::/:
        \\bad:x:1_000:1000::/:
        \\overflow:x:4294968296:1000::/:
        \\badgid:x:1000:-1::/:
        \\short:x:1000:1000
        \\extra:x:1000:1000::/::unexpected
        \\root:x:0:0:root:/root:/bin/sh
        \\demo:x:1000:1000::/home/demo:/bin/sh
        \\alias:x:1000:1000::/:
    ;

    try std.testing.expectEqualStrings("root", findUsername(data, 0).?);
    try std.testing.expectEqualStrings("demo", findUsername(data, 1000).?);
    try std.testing.expect(findUsername(data, 1001) == null);
}

test "missing passwd file leaves numeric identity available" {
    const name = try localUsername(std.testing.io, std.testing.allocator, "/proc/self/no-such-passwd", 1000);

    try std.testing.expect(name == null);
}
