// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");
const features = @import("cli/features.zig");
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
const update = @import("cli/update.zig");

const logger = libcontainer.logger;
pub const std_options: std.Options = .{ .log_level = .debug, .logFn = logger.logFn };

const VERSION = @import("build_options").version;

const SubCommands = enum {
    help,
    features,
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
    update,
};

const main_parsers = .{
    .command = clap.parsers.enumeration(SubCommands),
    .str = clap.parsers.string,
    .PATH = clap.parsers.string,
};

// The parameters for `main`. Parameters for the subcommands are specified further down.
const main_params = clap.parseParamsComptime(
    \\    --cgroup-manager <str>... auto, cgroupfs, systemd, none or disabled
    \\    --systemd-cgroup use systemd cgroups
    \\-r, --root <PATH>   rootdir
    \\-h, --help          display this help and exit.
    \\-v, --version       display version and exit.
    \\    --log <PATH>    append runtime diagnostics to a file
    \\    --log-format <str>   text or json
    \\    --log-level <str>    error, warning, info or debug
    \\-d, --debug         enable debug.
    \\<command>
    \\
);

// clap discards the partial result on error. Recover only options before
// the failed argument, stopping at the command boundary.
fn configureDiagnostic(args: std.process.Args.Iterator) !void {
    var iter = args;
    var stream = clap.streaming.Clap(clap.Help, std.process.Args.Iterator){ .params = &main_params, .iter = &iter };
    var path: ?[]const u8 = null;
    var kind: ?[]const u8 = null;

    while (stream.next() catch null) |arg| {
        const name = arg.param.names.long orelse break;

        if (std.mem.eql(u8, name, "log")) path = arg.value;

        if (std.mem.eql(u8, name, "log-format")) kind = arg.value;
    }
    try logger.configure(path, kind, null, false);
}

pub fn main(init: std.process.Init) u8 {
    defer logger.deinit();
    dispatch(init) catch |err| {
        if (err != error.CliDiagnosticReported) std.log.err("{s}", .{@errorName(err)});

        return 1;
    };

    return 0;
}

fn dispatch(init: std.process.Init) !void {
    const allocator = init.gpa;
    var iter = try init.minimal.args.iterateAllocator(allocator);
    defer iter.deinit();

    _ = iter.next();

    const global_args = iter;
    var diag = clap.Diagnostic{};

    var res = clap.parseEx(clap.Help, &main_params, main_parsers, &iter, .{
        .diagnostic = &diag,
        .allocator = allocator,
        .terminating_positional = 0,
    }) catch |err| {
        try configureDiagnostic(global_args);

        return logger.diagnostic(diag, err);
    };
    defer res.deinit();
    try logger.configure(res.args.log, res.args.@"log-format", res.args.@"log-level", res.args.debug != 0);

    if (res.args.help != 0)
        return usage(init.io);

    if (res.args.version != 0) {
        try std.Io.File.stdout().writeStreamingAll(init.io, "version: " ++ VERSION ++ "\n");

        return;
    }

    const command = res.positionals[0] orelse return error.MissingCommand;
    std.log.debug("command: {s}", .{@tagName(command)});

    const manager = try resolveManager(res.args.@"systemd-cgroup" != 0, res.args.@"cgroup-manager");
    if (command != .features and res.args.root == null) {
        if (try libcontainer.idmap.rootlessUid()) |uid| {
            const arena = init.arena.allocator();
            const runtime_dir = init.environ_map.get("XDG_RUNTIME_DIR") orelse
                try std.fmt.allocPrint(arena, "/run/user/{d}", .{uid});
            res.args.root = try std.fs.path.join(arena, &.{ runtime_dir, "thorcon" });
        }
    }

    switch (command) {
        .features => try features.exec(init, &iter, VERSION),
        .help => return usage(init.io),
        .create => try create.exec(init, &iter, res, manager),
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
        .run => std.process.exit(try run.exec(init, &iter, res, manager)),
        .spec => try spec.exec(init, &iter, res),
        .update => try update.exec(init, &iter, res, manager),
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
        \\        features - report OCI runtime features as JSON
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
        \\        update   - update container resource constraints
        \\
        \\      --cgroup-manager=MODE  auto (default), cgroupfs, systemd, none (alias: disabled)
        \\      --systemd-cgroup       equivalent to --cgroup-manager=systemd
        \\      --log=PATH             append runtime diagnostics to PATH (default stderr)
        \\      --log-format=FORMAT    text (default) or json
        \\      --log-level=LEVEL      error, warning, info (default) or debug
        \\  -d, --debug                override the log level with debug
        \\  -r, --root=DIR             container state directory
        \\  -v, --version              display version and exit
        \\  -h, --help                 display help and exit
        \\
    );
}

test {
    std.testing.refAllDecls(@This());
    _ = kill;
    _ = update;
    _ = list;
}

const Manager = libcontainer.cgroup.Manager;

fn resolveManager(systemd: bool, values: []const []const u8) !Manager {
    var selected: ?Manager = if (systemd) .systemd else null;
    for (values) |value| {
        const next: Manager = if (std.mem.eql(u8, value, "disabled")) .none else std.meta.stringToEnum(Manager, value) orelse return error.InvalidCgroupManager;
        if (selected != null and selected != next) return error.ConflictingCgroupManagers;
        selected = next;
    }
    return selected orelse .auto;
}

test "global cgroup manager defaults, alias and conflicts" {
    try std.testing.expectEqual(Manager.auto, try resolveManager(false, &.{}));
    try std.testing.expectEqual(Manager.systemd, try resolveManager(true, &.{}));
    try std.testing.expectEqual(Manager.systemd, try resolveManager(true, &.{"systemd"}));
    try std.testing.expectEqual(Manager.none, try resolveManager(false, &.{"none"}));
    try std.testing.expectEqual(Manager.none, try resolveManager(false, &.{ "disabled", "none" }));
    try std.testing.expectError(error.ConflictingCgroupManagers, resolveManager(true, &.{"disabled"}));
    try std.testing.expectError(error.ConflictingCgroupManagers, resolveManager(true, &.{"cgroupfs"}));
    try std.testing.expectError(error.ConflictingCgroupManagers, resolveManager(false, &.{ "auto", "systemd" }));
    try std.testing.expectError(error.InvalidCgroupManager, resolveManager(false, &.{"invalid"}));
}
