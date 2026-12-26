const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-b, --bundle <str>  path to the root of the bundle dir
        \\  --no-pivot        do not use pivot_root
        \\  --console-socket <str> path to a socket that will receive the ptmx end of the tty
        \\  --cgroup-manager <str> auto, cgroupfs, systemd or none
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
    const bundle = res.args.bundle orelse ".";
    const arena = init.arena.allocator();
    const bundlePath = try std.Io.Dir.cwd().realPathFileAlloc(init.io, bundle, arena);

    const runtimeConfig = try libcontainer.config.Config.load(init.arena.allocator(), bundlePath, res.args.config);

    const c_container_id = try allocator.dupeZ(u8, container_name);
    defer allocator.free(c_container_id);

    const root_dir = main_args.args.root orelse libcontainer.state.default_root;

    const runconfig = libcontainer.runtime.RuntimeConfig{
        .container_id = c_container_id,
        .cgroup_manager = std.meta.stringToEnum(libcontainer.cgroup.Manager, res.args.@"cgroup-manager" orelse "auto") orelse
            return error.InvalidCgroupManager,
        .spec = runtimeConfig,
        .no_pivot = res.args.@"no-pivot" != 0,
        .state_root = root_dir,
        .console_socket = res.args.@"console-socket",
    };

    try libcontainer.runtime.create(
        allocator,
        runconfig,
    );
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] create [OPTION...] CONTAINER
        \\
        \\  -b, --bundle=DIR             path to the root of the bundle dir (default ".")
        \\      --no-pivot               do not use pivot_root
        \\      --console-socket=SOCK    path to a socket that will receive the ptmx end of the tty
        \\      --cgroup-manager=MODE    auto (default), cgroupfs (root), systemd or none (rootless)
        \\  -f, --config=PATH            override the config file name
        \\  -h, --help                   display help and exit
        \\
    );
}
