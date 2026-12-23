const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

const VERSION: []const u8 = "0.1.0-dev";

pub fn main(init: std.process.Init) !void {
    // The parameters for `main`. Parameters for the subcommands are specified further down.
    const params = comptime clap.parseParamsComptime(
        \\-b, --bundle  <str> container bundle
        \\-f, --config  <str> override the config file name
        \\-h, --help          display this help and exit.
        \\-v, --version       display version and exit.
        \\-d, --debug         enable debug.
        \\<str>
        \\
    );

    const allocator = init.gpa;

    var diag = clap.Diagnostic{};
    var res = clap.parse(clap.Help, &params, clap.parsers.default, init.minimal.args, .{
        .diagnostic = &diag,
        .allocator = allocator,
    }) catch |err| {
        // Report useful error and exit.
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

    // validate argument
    const containerName = res.positionals[0] orelse return error.MissingContainerName;

    const bundlePath = res.args.bundle orelse ".";

    const runtimeConfig = try libcontainer.config.Config.load(init.gpa, bundlePath, res.args.config);

    const c_container_id = try allocator.dupeZ(u8, containerName);
    defer allocator.free(c_container_id);

    const config = libcontainer.runtime.RuntimeConfig{
        .container_id = c_container_id,
        .cgroup_parent = "/sys/fs/cgroup/thorcon/",
        .spec = runtimeConfig,
    };

    const exit_code = try libcontainer.runtime.run(
        allocator,
        config,
    );

    std.process.exit(exit_code);
}

fn usage(io: std.Io) !void {
    var buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &buffer);
    const stdout = &stdout_writer.interface;

    try stdout.print("Usage: thorcon [OPTION...] CONTAINER\n\n", .{});
    try stdout.print("Options:\n", .{});
    try stdout.print("  -b, --bundle=DIR             {s}\n", .{"container bundle"});
    try stdout.print("  -f, --config=FILENAME        {s}\n", .{"override the config file name"});
    try stdout.print("  -d, --debug\n", .{});
    try stdout.print("  -h, --help\n", .{});
    try stdout.print("  -v, --version\n", .{});
    try stdout.flush();
}
