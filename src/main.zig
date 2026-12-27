const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");
const create = @import("cli/create.zig");
const start = @import("cli/start.zig");
const state = @import("cli/state.zig");
const delete = @import("cli/delete.zig");
const kill = @import("cli/kill.zig");
const list = @import("cli/list.zig");
const mounts = @import("cli/mounts.zig");
const exec = @import("cli/exec.zig");
const pause = @import("cli/pause.zig");
const ps = @import("cli/ps.zig");
const run = @import("cli/run.zig");
const spec = @import("cli/spec.zig");

const VERSION: []const u8 = "0.3.0-dev";

const SubCommands = enum {
    help,
    create,
    start,
    state,
    delete,
    kill,
    list,
    mounts,
    exec,
    pause,
    @"resume",
    ps,
    run,
    spec,
};

const main_parsers = .{
    .command = clap.parsers.enumeration(SubCommands),
    .PATH = clap.parsers.string,
};

// The parameters for `main`. Parameters for the subcommands are specified further down.
const main_params = clap.parseParamsComptime(
    \\-r, --root <PATH>   rootdir
    \\-h, --help          display this help and exit.
    \\-v, --version       display version and exit.
    \\-d, --debug         enable debug.
    \\<command>
    \\
);

const MainArgs = clap.ResultEx(clap.Help, &main_params, main_parsers);

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    var iter = try init.minimal.args.iterateAllocator(allocator);
    defer iter.deinit();

    _ = iter.next();

    var diag = clap.Diagnostic{};

    var res = clap.parseEx(clap.Help, &main_params, main_parsers, &iter, .{
        .diagnostic = &diag,
        .allocator = allocator,
        .terminating_positional = 0,
    }) catch |err| {
        try diag.reportToFile(init.io, .stderr(), err);
        return err;
    };
    defer res.deinit();

    if (res.args.help != 0)
        return usage(init.io);

    if (res.args.version != 0) {
        std.log.info("version: {s}", .{VERSION});

        return;
    }

    const command = res.positionals[0] orelse return error.MissingCommand;
    if (res.args.root == null) {
        if (try libcontainer.idmap.rootlessUid()) |uid| {
            const arena = init.arena.allocator();
            const runtime_dir = init.environ_map.get("XDG_RUNTIME_DIR") orelse
                try std.fmt.allocPrint(arena, "/run/user/{d}", .{uid});
            res.args.root = try std.fs.path.join(arena, &.{ runtime_dir, "thorcon" });
        }
    }

    switch (command) {
        .help => return usage(init.io),
        .create => try create.exec(init, &iter, res),
        .start => try start.exec(init, &iter, res),
        .state => try state.exec(init, &iter, res),
        .delete => try delete.exec(init, &iter, res),
        .kill => try kill.exec(init, &iter, res),
        .list => try list.exec(init, &iter, res),
        .mounts => try mounts.exec(init, &iter, res),
        .pause => try pause.exec(init, &iter, res, .pause),
        .@"resume" => try pause.exec(init, &iter, res, .@"resume"),
        .ps => try ps.exec(init, &iter, res),
        .exec => {
            const exit_code = try exec.exec(init, &iter, res);
            std.process.exit(exit_code);
        },
        .run => std.process.exit(try run.exec(init, &iter, res)),
        .spec => try spec.exec(init, &iter, res),
    }
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] COMMAND [OPTION...]
        \\
        \\COMMANDS:
        \\        create   - create a container
        \\        delete   - remove definition for a container
        \\        exec     - exec a command in a running container
        \\        kill     - send a signal to the container init process
        \\        list     - list known containers
        \\        mounts   - add or remove mounts in a running container
        \\        pause    - freeze all processes in a container
        \\        ps       - show processes in a container
        \\        resume   - resume all processes in a paused container
        \\        run      - run a container
        \\        spec     - generate a configuration file
        \\        start    - start a container
        \\        state    - output the state of a container
        \\
        \\  -d, --debug            enable debug
        \\  -r, --root=DIR         container state directory
        \\  -v, --version          display version and exit
        \\  -h, --help             display help and exit
        \\
    );
}

test {
    std.testing.refAllDecls(@This());
    _ = kill;
    _ = list;
}
