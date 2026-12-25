const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("errno.h");
});

pub const Format = enum {
    table,
    json,
};

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-f, --format <str>  select one of: table or json (default: "table")
        \\-h, --help          display help and exit.
        \\
    );

    // Here we pass the partially parsed argument iterator.
    var diag = clap.Diagnostic{};
    var res = clap.parseEx(
        clap.Help,
        &params,
        clap.parsers.default,
        iter,
        .{
            .diagnostic = &diag,
            .allocator = allocator,
        },
    ) catch |err| {
        try diag.reportToFile(init.io, .stderr(), err);
        return err;
    };
    defer res.deinit();

    if (res.args.help != 0) {
        return try usage(init.io);
    }

    // validate argument
    const root_dir = main_args.args.root orelse libcontainer.state.default_root;
    const format = try parseFormat(res.args.format);

    const rows = try libcontainer.runtime.collect(allocator, root_dir);
    defer libcontainer.runtime.freeRows(allocator, rows);

    // All state locks have been released by runtime.collect(). A slow stdout
    // consumer must not block create/start/kill/state/delete.
    switch (format) {
        .table => try printTable(rows),
        .json => {
            const json = try std.json.Stringify.valueAlloc(
                allocator,
                rows,
                .{ .whitespace = .indent_2 },
            );
            defer allocator.free(json);
            try writeAll(json);
            try writeAll("\n");
        },
    }
}

fn printTable(rows: []const libcontainer.runtime.ContainerInfo) !void {
    var id_width: usize = "ID".len;
    var pid_width: usize = "PID".len;
    var status_width: usize = "STATUS".len;
    var pid_buf: [16]u8 = undefined;
    var created_buf: [libcontainer.state.created_at_buffer_size]u8 = undefined;

    for (rows) |row| {
        id_width = @max(id_width, row.id.len);
        const pid = try std.fmt.bufPrint(&pid_buf, "{d}", .{row.pid});
        pid_width = @max(pid_width, pid.len);
        status_width = @max(status_width, @tagName(row.status).len);
    }

    try writeColumn("ID", id_width);
    try writeColumn("PID", pid_width);
    try writeColumn("STATUS", status_width);
    try writeColumn("CREATED (UTC)", libcontainer.state.created_at_display_width);
    try writeAll("BUNDLE\n");

    for (rows) |row| {
        const pid = try std.fmt.bufPrint(&pid_buf, "{d}", .{row.pid});
        try writeColumn(row.id, id_width);
        try writeColumn(pid, pid_width);
        try writeColumn(@tagName(row.status), status_width);
        const created = try libcontainer.state.formatCreatedAt(row.created_at, &created_buf);
        try writeColumn(created, libcontainer.state.created_at_display_width);
        try writePath(row.bundle);
        try writeAll("\n");
    }
}

fn writeColumn(text: []const u8, width: usize) !void {
    try writeAll(text);
    // At least two spaces between columns.
    var remaining = (width -| text.len) + 2;
    const spaces = " " ** 64;
    while (remaining > 0) {
        const n = @min(remaining, spaces.len);
        try writeAll(spaces[0..n]);
        remaining -= n;
    }
}

/// Escape ASCII controls in bundle paths to keep table output on one
/// line and avoid emitting terminal escape sequences from path names.
/// JSON output is handled by std.json.Stringify.
fn writePath(path: []const u8) !void {
    var start: usize = 0;
    const hex = "0123456789abcdef";
    for (path, 0..) |byte, i| {
        if (byte < 0x20 or byte == 0x7f) {
            try writeAll(path[start..i]);
            const escaped = [_]u8{ '\\', 'x', hex[byte >> 4], hex[byte & 0x0f] };
            try writeAll(&escaped);
            start = i + 1;
        }
    }
    try writeAll(path[start..]);
}

fn writeAll(bytes: []const u8) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const n = c.write(c.STDOUT_FILENO, bytes[offset..].ptr, bytes.len - offset);
        if (n < 0) {
            const err = std.c._errno().*;
            if (err == c.EINTR)
                continue;
            return error.WriteFailed;
        }
        if (n == 0)
            return error.WriteFailed;
        offset += @intCast(n);
    }
}

pub fn parseFormat(value: ?[]const u8) !Format {
    const text = value orelse "table";

    if (std.mem.eql(u8, text, "table"))
        return .table;
    if (std.mem.eql(u8, text, "json"))
        return .json;

    return error.InvalidFormat;
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] list [OPTION...]
        \\
        \\  -f, --format=FORMAT    table (default) or json
        \\  -h, --help             display help and exit
        \\
    );
}

test "list format defaults to table and rejects unknown formats" {
    try std.testing.expectEqual(Format.table, try parseFormat(null));
    try std.testing.expectEqual(Format.json, try parseFormat("json"));
    try std.testing.expectError(error.InvalidFormat, parseFormat("yaml"));
}
