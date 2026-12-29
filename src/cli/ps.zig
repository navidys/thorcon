// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-f, --format <str>   table or json.
        \\-h, --help          display help and exit.
        \\<str>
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
        return libcontainer.logger.diagnostic(diag, err);
    };
    defer res.deinit();

    if (res.args.help != 0) {
        return try usage(init.io);
    }

    const root_dir = main_args.args.root orelse libcontainer.state.default_root;
    const container_name = res.positionals[0] orelse return error.MissingContainerName;
    const format = try @import("list.zig").parseFormat(res.args.format);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const rows = try libcontainer.ps.collect(arena.allocator(), init.io, root_dir, container_name);
    var buffer: [4096]u8 = undefined;
    var writer = std.Io.File.stdout().writer(init.io, &buffer);
    const out = &writer.interface;
    switch (format) {
        .table => {
            try out.writeAll("PID      HOST PID   UID        STATE  COMMAND\n");
            for (rows) |row| {
                try out.print("{d:<8} {d:<10} {d:<10} {s:<6} {s}\n", .{ row.pid, row.host_pid, row.uid, row.state, row.command });
            }
        },
        .json => {
            try std.json.Stringify.value(rows, .{ .whitespace = .indent_2 }, out);
            try out.writeByte('\n');
        },
    }
    try out.flush();
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] ps [OPTION...] CONTAINER
        \\
        \\  -f, --format=FORMAT    table (default) or json
        \\  -h, --help             display help and exit
        \\
    );
}
