// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Runtime diagnostics use a host descriptor inherited across fork and closed
// on exec. Keep this path independent of allocators and stdio locks.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const Level = std.log.Level;
const Format = enum { text, json };
const max_message = 4096;
const max_record = max_message * 6 + 128;

var destination: linux.fd_t = 2;
var format: Format = .text;
var threshold: Level = .info;
var lifecycle_enabled = false;

/// Keep normal CLI use quiet unless the caller requests diagnostics.
pub fn lifecycle(action: []const u8, id: []const u8) void {
    if (lifecycle_enabled)
        std.log.info("{s} container {s}", .{ action, id });
}

fn parseLevel(name: []const u8) !Level {
    if (std.mem.eql(u8, name, "error")) return .err;

    if (std.mem.eql(u8, name, "warning") or std.mem.eql(u8, name, "warn"))
        return .warn;

    if (std.mem.eql(u8, name, "info")) return .info;

    if (std.mem.eql(u8, name, "debug")) return .debug;

    return error.InvalidLogLevel;
}

pub fn configure(path: ?[]const u8, kind: ?[]const u8, level: ?[]const u8, debug: bool) !void {
    format = std.meta.stringToEnum(Format, kind orelse "text") orelse return error.InvalidLogFormat;
    threshold = try parseLevel(level orelse "info");

    if (debug) threshold = .debug;
    lifecycle_enabled = debug or level != null or kind != null or path != null;
    const name = path orelse return;

    if (name.len == 0 or std.mem.indexOfScalar(u8, name, 0) != null)
        return error.InvalidLogPath;

    var buf: [4096]u8 = undefined;
    const z = std.fmt.bufPrintSentinel(&buf, "{s}", .{name}, 0) catch return error.InvalidLogPath;
    const flags: linux.O = .{ .ACCMODE = .WRONLY, .APPEND = true, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true, .NOCTTY = true };
    const opened = linux.open(z.ptr, flags, @as(linux.mode_t, 0o600));

    const open_err = linux.errno(opened);
    if (open_err != .SUCCESS) {
        std.log.err("open log {s} failed: errno={t}", .{ name, open_err });

        return error.OpenLogFailed;
    }
    const fd: linux.fd_t = @intCast(opened);
    defer if (fd < 3) {
        _ = linux.close(fd);
    };
    errdefer if (fd >= 3) {
        _ = linux.close(fd);
    };
    var st: sys.Stat = undefined;

    if (sys.fstat(fd, &st) != .SUCCESS or !linux.S.ISREG(st.mode) or st.nlink != 1)
        return error.InvalidLogTarget;

    // Never accidentally turn a closed stdin/stdout/stderr into the log file.
    if (fd >= 3) {
        destination = fd;
    } else {
        const dup = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
        if (linux.errno(dup) != .SUCCESS) {
            destination = 2;
            return error.OpenLogFailed;
        }
        destination = @intCast(dup);
    }
}

pub fn deinit() void {
    if (destination != 2) _ = linux.close(destination);
    destination = 2;
    format = .text;
    threshold = .info;
    lifecycle_enabled = false;
}

pub fn diagnostic(diag: anytype, err: anyerror) error{CliDiagnosticReported} {
    var buf: [2048]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buf);
    diag.report(&writer, err) catch {
        std.log.err("{s}", .{@errorName(err)});

        return error.CliDiagnosticReported;
    };
    std.log.err("{s}", .{std.mem.trimEnd(u8, writer.buffered(), "\n")});

    return error.CliDiagnosticReported;
}

fn timestamp(buf: []u8) []const u8 {
    var now: linux.timespec = undefined;

    if (linux.clock_gettime(.REALTIME, &now) != 0 or now.sec < 0)
        return "1970-01-01T00:00:00Z";

    const epoch = std.time.epoch.EpochSeconds{ .secs = @intCast(now.sec) };
    const year = epoch.getEpochDay().calculateYearDay();
    const date = year.calculateMonthDay();
    const day = epoch.getDaySeconds();

    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>9}Z", .{
        year.year,                date.month.numeric(),       date.day_index + 1,           day.getHoursIntoDay(),
        day.getMinutesIntoHour(), day.getSecondsIntoMinute(), @as(u32, @intCast(now.nsec)),
    }) catch "1970-01-01T00:00:00Z";
}

fn render(writer: *std.Io.Writer, kind: Format, level: Level, msg: []const u8, time: []const u8) !void {
    const name: []const u8 = switch (level) {
        .err => "error",
        .warn => "warning",
        .info => "info",
        .debug => "debug",
    };

    if (kind == .json) {
        try std.json.Stringify.value(.{ .level = name, .msg = msg, .time = time }, .{}, writer);
    } else {
        if (time.len != 0)
            try writer.print("{s} ", .{time});

        try writer.print("{s}: ", .{name});

        for (msg) |byte| {
            switch (byte) {
                '\n' => try writer.writeAll("\\n"),
                '\r' => try writer.writeAll("\\r"),
                else => try writer.writeByte(byte),
            }
        }
    }

    try writer.writeByte('\n');
}

pub fn logFn(comptime level: Level, comptime scope: @EnumLiteral(), comptime fmt: []const u8, args: anytype) void {
    if (@backingInt(level) > @backingInt(threshold)) return;

    var message: [max_message]u8 = undefined;
    var text = std.Io.Writer.fixed(&message);
    const prefix = if (scope == .default)
        ""
    else
        "(" ++ @tagName(scope) ++ ") ";

    text.print(prefix ++ fmt, args) catch {
        const suffix = "... [truncated]";

        text.end = @min(text.end, message.len - suffix.len);
        text.writeAll(suffix) catch return;
    };
    // Linux paths can contain arbitrary bytes, including broken UTF-8.
    const msg = text.buffered();

    if (!std.unicode.utf8ValidateSlice(msg)) {
        for (msg) |*byte| {
            if (byte.* >= 128) byte.* = '?';
        }
    }

    var clock: [32]u8 = undefined;
    const time = if (format == .json or destination != 2)
        timestamp(&clock)
    else
        "";

    var buf: [max_record]u8 = undefined;
    var record = std.Io.Writer.fixed(&buf);
    render(&record, format, level, msg, time) catch return;
    const line = record.buffered();
    var offset: usize = 0;

    while (offset < line.len) {
        const n = linux.write(destination, line[offset..].ptr, line.len - offset);

        const write_err = linux.errno(n);
        if (write_err == .INTR) continue;

        if (write_err != .SUCCESS or n == 0) {
            // A full or unavailable log must not hide a runtime failure.
            if (destination != 2 and level == .err)
                _ = linux.write(2, line.ptr, line.len);

            break;
        }
        offset += n;
    }
}

test "JSON diagnostics are a single record with unambiguous level, timestamp and message" {
    var bytes: [512]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);
    const msg = "path: \"a\\b\"\n\r\x00\tλ";
    const time = "2026-01-01T01:02:03.123456789Z";

    try render(&writer, .json, .warn, msg, time);
    try std.testing.expectEqual(1, std.mem.count(u8, writer.buffered(), "\n"));
    const record = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, writer.buffered(), .{});

    defer record.deinit();
    try std.testing.expectEqualStrings(msg, record.value.object.get("msg").?.string);
    try std.testing.expectEqualStrings(time, record.value.object.get("time").?.string);
    try std.testing.expectEqualStrings("warning", record.value.object.get("level").?.string);
}

test "text diagnostics keep stderr prefix and escape line breaks" {
    var bytes: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&bytes);

    try render(&writer, .text, .err, "one\ntwo", "");
    try std.testing.expectEqualStrings("error: one\\ntwo\n", writer.buffered());
}

test "log configuration validates inputs and debug overrides the threshold" {
    defer deinit();
    try std.testing.expectError(error.InvalidLogFormat, configure(null, "xml", null, false));
    try std.testing.expectError(error.InvalidLogLevel, configure(null, null, "typo", false));
    try std.testing.expectError(error.InvalidLogPath, configure("", null, null, false));
    try configure(null, "json", "warning", false);
    try std.testing.expectEqual(Level.warn, threshold);
    try configure(null, "text", "error", true);
    try std.testing.expectEqual(Level.debug, threshold);
}
