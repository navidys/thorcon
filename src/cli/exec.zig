const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !u8 {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-d, --detach         run in the background without stdin or a TTY.
        \\-e, --env <str>...   set KEY=VALUE for this command (repeatable).
        \\-i, --interactive    forward stdin (use -it for terminal input).
        \\-t, --tty            allocate a dedicated PTY.
        \\-u, --user <str>     run as numeric UID[:GID].
        \\    --cwd <str>      working directory inside the container.
        \\    --preserve-fds <u32>       pass additional FDs to the container
        \\-h, --help           display help and exit.
        \\<str>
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
            .terminating_positional = 1,
        },
    ) catch |err| {
        try diag.reportToFile(init.io, .stderr(), err);
        return err;
    };
    defer res.deinit();

    if (res.args.help != 0) {
        try usage(init.io);

        return 0;
    }

    // validate argument
    const root_dir = main_args.args.root orelse
        libcontainer.state.default_root;
    const container_name = res.positionals[0] orelse
        return error.MissingContainerName;
    const container_cmd = res.positionals[1] orelse
        return error.MissingExecCommand;

    if (container_name.len == 0) return error.MissingContainerName;
    if (container_cmd.len == 0) return error.MissingExecCommand;

    const cwd = res.args.cwd orelse "/";
    if (cwd.len == 0 or cwd[0] != '/')
        return error.InvalidWorkingDirectory;

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var args: std.ArrayList(?[*:0]u8) = .empty;
    try args.append(a, (try a.dupeSentinel(u8, container_cmd, 0)).ptr);

    // Keep every remaining command argument, including -c, -la,
    // --help, -- and empty strings. Do not parse them with clap.
    while (iter.next()) |arg| {
        try args.append(a, (try a.dupeSentinel(u8, arg, 0)).ptr);
    }

    // argv is a null-sentinel slice of mutable C string pointers.
    // allocator.allocSentinel writes the final null automatically.
    const argv = try a.allocSentinel(?[*:0]u8, args.items.len, null);
    @memcpy(argv, args.items);

    const cwd_z = try a.dupeSentinel(u8, cwd, 0);

    // Detached commands return their startup status.
    return try libcontainer.runtime.exec(allocator, .{
        .preserve_fds = res.args.@"preserve-fds" orelse 0,
        .container_id = container_name,
        .state_root = root_dir,
        .argv = argv.ptr,
        .cwd = cwd_z.ptr,
        .user = res.args.user,
        .env = res.args.env,
        .interactive = res.args.interactive != 0,
        .detach = res.args.detach != 0,
        .tty = res.args.tty != 0,
    });
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] exec [OPTION...] CONTAINER COMMAND [ARG...]
        \\
        \\      --cwd=CWD           current working directory
        \\  -d, --detach            run in background with stdio on /dev/null (incompatible with -i and -t)
        \\  -e, --env=KEY=VALUE     set a variable for this command (repeatable, last value wins)
        \\  -i, --interactive       forward stdin (use -it for terminal input)
        \\  -t, --tty               allocate a dedicated PTY
        \\  -u, --user=UID[:GID]    set numeric IDs (default GID from PID 1), clear supplementary groups
        \\      --preserve-fds=N    pass additional FDs to the container
        \\  -h, --help              display help and exit
        \\
    );
}
