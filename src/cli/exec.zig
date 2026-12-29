// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !u8 {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-p, --process <str>   OCI process JSON file, or - for stdin
        \\    --cap <str>...   add a capability within container limits
        \\    --pid-file <str>  write the exec PID
        \\    --pidfd-socket <str>  send the process pidfd to a Unix socket
        \\    --console-socket <str> hand off the PTY master
        \\-d, --detach         run in the background
        \\-e, --env <str>...   set KEY=VALUE for this command (repeatable).
        \\-i, --interactive    forward stdin (use -it for terminal input).
        \\-t, --tty            allocate a dedicated PTY.
        \\-u, --user <str>     run as numeric UID[:GID].
        \\    --cwd <str>      working directory inside the container.
        \\    --no-new-privs    enable Linux no_new_privs for this command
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
        return libcontainer.logger.diagnostic(diag, err);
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
    const a = init.arena.allocator();
    const extra_caps = try libcontainer.capabilities.parseNames(a, res.args.cap);

    if (res.args.process) |path| {
        if (res.positionals[1] != null or res.args.user != null or res.args.cwd != null or
            res.args.env.len != 0)
            return error.InvalidExecConfiguration;
        const from_stdin = std.mem.eql(u8, path, "-");

        if (from_stdin and res.args.interactive != 0) return error.InvalidExecConfiguration;

        const file = if (from_stdin) std.Io.File.stdin() else try std.Io.Dir.cwd().openFile(init.io, path, .{});
        defer if (!from_stdin) file.close(init.io);
        var buf: [4096]u8 = undefined;
        var reader = file.readerStreaming(init.io, &buf);
        const data = try reader.interface.allocRemaining(a, .limited(4 * 1024 * 1024));
        var cfg = try libcontainer.exec.fromProcess(a, container_name, data);
        cfg.state_root = root_dir;
        cfg.extra_caps = extra_caps;
        cfg.interactive = res.args.interactive != 0;
        cfg.tty = cfg.tty or res.args.tty != 0;
        cfg.no_new_privs = res.args.@"no-new-privs" != 0;
        cfg.detach = res.args.detach != 0;
        cfg.pid_file = res.args.@"pid-file";
        cfg.pidfd_socket = res.args.@"pidfd-socket";
        cfg.console_socket = res.args.@"console-socket";
        cfg.preserve_fds = res.args.@"preserve-fds" orelse 0;
        return libcontainer.runtime.exec(allocator, cfg);
    }
    const container_cmd = res.positionals[1] orelse
        return error.MissingExecCommand;

    if (container_name.len == 0) return error.MissingContainerName;
    if (container_cmd.len == 0) return error.MissingExecCommand;

    const cwd = res.args.cwd orelse "/";
    if (cwd.len == 0 or cwd[0] != '/')
        return error.InvalidWorkingDirectory;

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
        .extra_caps = extra_caps,
        .pid_file = res.args.@"pid-file",
        .pidfd_socket = res.args.@"pidfd-socket",
        .console_socket = res.args.@"console-socket",
        .state_root = root_dir,
        .argv = argv.ptr,
        .cwd = cwd_z.ptr,
        .user = res.args.user,
        .env = res.args.env,
        .interactive = res.args.interactive != 0,
        .no_new_privs = res.args.@"no-new-privs" != 0,
        .detach = res.args.detach != 0,
        .tty = res.args.tty != 0,
    });
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] exec [OPTION...] CONTAINER COMMAND [ARG...]
        \\       thorcon [OPTION...] exec [OPTION...] --process=FILE CONTAINER
        \\
        \\  -p, --process=FILE           OCI process JSON file or - for stdin
        \\      --cap=CAP                add a capability within container limits (repeatable)
        \\      --pid-file=FILE          write the command PID
        \\      --pidfd-socket=SOCK      send the process pidfd to an absolute Unix socket path
        \\      --console-socket=SOCK    send the detached terminal to an OCI monitor
        \\      --cwd=CWD                current working directory
        \\  -d, --detach                 run in background (a detached TTY needs --console-socket)
        \\  -e, --env=KEY=VALUE          set a variable for this command (repeatable, last value wins)
        \\  -i, --interactive            forward stdin (use -it for terminal input)
        \\  -t, --tty                    allocate a dedicated PTY
        \\  -u, --user=UID[:GID]         set numeric IDs (default GID from PID 1), clear supplementary groups
        \\      --no-new-privs           enable Linux no_new_privs for this command
        \\      --preserve-fds=N         pass additional FDs to the container
        \\  -h, --help                   display help and exit
        \\
    );
}
