// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype, manager: libcontainer.cgroup.Manager) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-b, --bundle <str>  path to the root of the bundle dir
        \\  --no-pivot        do not use pivot_root
        \\  --pid-file <str>  where to write the PID of the container
        \\  --pidfd-socket <str>  send the process pidfd to a Unix socket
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
        return try usage(init.io);
    }

    const config = try loadConfig(init, main_args, res, manager);
    try libcontainer.runtime.create(allocator, config);
}

/// Shared create/run options. The configuration borrows the CLI arguments
/// and uses the process arena for bundle and OCI allocations.
pub fn loadConfig(init: std.process.Init, main_args: anytype, res: anytype, manager: libcontainer.cgroup.Manager) !libcontainer.runtime.RuntimeConfig {
    const id = res.positionals[0] orelse return error.MissingContainerName;
    const arena = init.arena.allocator();
    const bundle = try std.Io.Dir.cwd().realPathFileAlloc(init.io, res.args.bundle orelse ".", arena);

    return .{
        .host_env = init.minimal.environ,
        .preserve_fds = res.args.@"preserve-fds" orelse 0,
        .container_id = id,
        .cgroup_manager = manager,
        .spec = try libcontainer.config.Config.load(arena, bundle, res.args.config),
        .pid_file = res.args.@"pid-file",
        .pidfd_socket = res.args.@"pidfd-socket",
        .no_pivot = res.args.@"no-pivot" != 0,
        .state_root = main_args.args.root orelse libcontainer.state.default_root,
        .console_socket = res.args.@"console-socket",
    };
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] create [OPTION...] CONTAINER
        \\
        \\  -b, --bundle=DIR             path to the root of the bundle dir (default ".")
        \\  -f, --config=PATH            override the config file name
        \\      --console-socket=SOCK    path to a socket that will receive the ptmx end of the tty
        \\      --no-pivot               do not use pivot_root
        \\      --pid-file=FILE          where to write the PID of the container
        \\      --pidfd-socket=SOCK      send the process pidfd to an absolute Unix socket path
        \\      --preserve-fds=N         pass additional FDs to the container
        \\  -h, --help                   display help and exit
        \\
    );
}
