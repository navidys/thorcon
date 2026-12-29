// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !void {
    const params = comptime clap.parseParamsComptime(
        \\-h, --help    display help and exit.
        \\<str>
        \\<str>
        \\<str>
        \\
    );
    var diag = clap.Diagnostic{};
    var res = clap.parseEx(clap.Help, &params, clap.parsers.default, iter, .{
        .diagnostic = &diag,
        .allocator = init.gpa,
        .terminating_positional = 2,
    }) catch |err| {
        return libcontainer.logger.diagnostic(diag, err);
    };

    defer res.deinit();
    if (res.args.help != 0) return usage(init.io);

    const action = std.meta.stringToEnum(libcontainer.mounts.Action, res.positionals[0] orelse return error.MissingMountAction) orelse return error.InvalidMountAction;
    const id = res.positionals[1] orelse return error.MissingContainerName;
    const path = res.positionals[2] orelse return error.MissingMountFile;

    if (iter.next() != null) return error.UnexpectedArgument;

    const file = try std.Io.Dir.cwd().openFile(init.io, path, .{});

    defer file.close(init.io);

    var buf: [4096]u8 = undefined;
    var reader = file.readerStreaming(init.io, &buf);
    const json = try reader.interface.allocRemaining(init.gpa, .limited(1024 * 1024));

    defer init.gpa.free(json);

    const root = main_args.args.root orelse libcontainer.state.default_root;

    try libcontainer.mounts.update(init.gpa, root, id, action, json);
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] mounts [add|remove] CONTAINER FILE
        \\
        \\  add       apply entries in order (relative sources use the bundle)
        \\  remove    unmount destinations in reverse order
        \\
        \\  FILE contains an OCI mount, an array of mounts, or {"mounts": [...]}.
        \\
        \\  example: {"type":"bind","source":"/srv/data","destination":"/data","options":["ro"]}
        \\  removal only needs {"destination":"/data"}.
        \\
        \\  -h, --help    display help and exit
        \\
    );
}
