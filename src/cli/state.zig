const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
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

    const root_dir = main_args.args.root orelse libcontainer.state.default_root;
    const container_name = res.positionals[0] orelse return error.MissingContainerName;
    const cntstate = try libcontainer.runtime.queryState(
        allocator,
        root_dir,
        container_name,
    );

    defer allocator.free(cntstate);

    var buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(init.io, &buffer);
    const stdout = &stdout_writer.interface;

    try stdout.print("{s}\n", .{cntstate});
    try stdout.flush();
}

fn usage(io: std.Io) !void {
    var buffer: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &buffer);
    const stdout = &stdout_writer.interface;

    try stdout.print("Usage: thorcon [OPTION...] state CONTAINER\n\n", .{});
    try stdout.print("  -h, --help                   {s}\n\n", .{"display help and exit"});
    try stdout.flush();
}
