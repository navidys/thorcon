// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, _: anytype) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-b, --bundle <str>  path to the root of the bundle dir
        \\-f, --config <str>  destination file
        \\    --rootless      spec for rootless container
        \\    --subids        include delegated UID/GID ranges with --rootless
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
        return libcontainer.logger.diagnostic(diag, err);
    };
    defer res.deinit();

    if (res.args.help != 0) {
        return try usage(init.io);
    }

    const arena = init.arena.allocator();
    const bundle = res.args.bundle orelse ".";
    if (bundle.len == 0) return error.InvalidBundlePath;

    const bundle_path = if (std.fs.path.isAbsolute(bundle))
        bundle
    else
        try std.fs.path.resolve(arena, &.{ try std.process.currentPathAlloc(init.io, arena), bundle });

    try libcontainer.spec.generateWithMappings(init.io, arena, bundle_path, res.args.config, res.args.rootless != 0, res.args.subids != 0);
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] spec [OPTION...]
        \\
        \\  -b, --bundle=DIR     path to the root of the bundle dir (default ".")
        \\  -f, --config=PATH    destination file
        \\      --rootless       spec for the rootless case
        \\      --subids         include delegated UID/GID ranges with --rootless
        \\  -h, --help           display help and exit
        \\
    );
}
