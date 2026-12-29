// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

const Action = enum { pause, @"resume" };

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype, comptime action: Action) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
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
        return try usage(init.io, action);
    }

    const root_dir = main_args.args.root orelse libcontainer.state.default_root;
    const container_name = res.positionals[0] orelse return error.MissingContainerName;
    const change = switch (action) {
        .pause => libcontainer.runtime.pause,
        .@"resume" => libcontainer.runtime.@"resume",
    };
    try change(
        allocator,
        root_dir,
        container_name,
    );
}

fn usage(io: std.Io, comptime action: Action) !void {
    try std.Io.File.stdout().writeStreamingAll(io, "Usage: thorcon [OPTION...] " ++ @tagName(action) ++ " CONTAINER\n" ++
        \\
        \\  -h, --help    display help and exit
        \\
    );
}
