const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-b, --bundle <str>  path to the root of the bundle dir
        \\  --console-socket <str> path to a socket that will receive the ptmx end of the tty
        \\-f, --config <str>  override the config file name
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
        try diag.reportToFile(init.io, .stderr(), err);
        return err;
    };
    defer res.deinit();

    if (res.args.help != 0) {
        return try usage(init.io);
    }

    // validate argument
    const container_name = res.positionals[0] orelse return error.MissingContainerName;
    const bundlePath = res.args.bundle orelse ".";

    const runtimeConfig = try libcontainer.config.Config.load(init.arena.allocator(), bundlePath, res.args.config);

    const c_container_id = try allocator.dupeZ(u8, container_name);
    defer allocator.free(c_container_id);

    const root_dir = main_args.args.root orelse libcontainer.state.default_root;

    const runconfig = libcontainer.runtime.RuntimeConfig{
        .container_id = c_container_id,
        .cgroup_parent = "/sys/fs/cgroup/thorcon/",
        .spec = runtimeConfig,
        .state_root = root_dir,
        .console_socket = res.args.@"console-socket",
    };

    try libcontainer.runtime.create(
        allocator,
        runconfig,
    );
}

fn usage(io: std.Io) !void {
    var buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &buffer);
    const stdout = &stdout_writer.interface;

    try stdout.print("Usage: thorcon [OPTION...] create [OPTION...] CONTAINER\n\n", .{});
    try stdout.print("  -b, --bundle=DIR             {s}\n", .{"path to the root of the bundle dir (default \".\")"});
    try stdout.print("      --console-socket=SOCK    {s}\n", .{"path to a socket that will receive the ptmx end of the tty"});
    try stdout.print("  -f, --config=PATH            {s}\n", .{"override the config file name"});
    try stdout.print("  -h, --help                   {s}\n\n", .{"display help and exit"});
    try stdout.flush();
}
