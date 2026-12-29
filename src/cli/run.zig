// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype, manager: libcontainer.cgroup.Manager) !u8 {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-b, --bundle <str>  path to the root of the bundle dir
        \\-d, --detach        detach from the parent
        \\  --no-pivot        do not use pivot_root
        \\  --pid-file <str>  where to write the PID of the container
        \\  --pidfd-socket <str>  send the process pidfd to a Unix socket
        \\  --keep            do not delete the container after it exits
        \\  --console-socket <str> path to a socket that will receive the ptmx end of the tty
        \\-f, --config <str>  override the config file name
        \\    --preserve-fds <u32>  pass additional FDs to the container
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
        try usage(init.io);
        return 0;
    }

    var config = try @import("create.zig").loadConfig(init, main_args, res, manager);
    config.detach = res.args.detach != 0;
    config.keep = res.args.keep != 0;
    return libcontainer.runtime.run(allocator, config);
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] run [OPTION...] CONTAINER
        \\
        \\  -b, --bundle=DIR             path to the root of the bundle dir (default ".")
        \\  -f, --config=PATH            override the config file name
        \\      --console-socket=SOCK    path to a socket that will receive the ptmx end of the tty
        \\  -d, --detach                 detach from the parent
        \\      --keep                   do not delete the container after it exits
        \\      --no-pivot               do not use pivot_root
        \\      --pid-file=FILE          where to write the PID of the container
        \\      --pidfd-socket=SOCK      send the process pidfd to an absolute Unix socket path
        \\      --preserve-fds=N         pass additional FDs to the container
        \\  -h, --help                   display help and exit
        \\
    );
}
