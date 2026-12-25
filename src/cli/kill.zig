const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("signal.h");
    @cInclude("unistd.h");
    @cInclude("errno.h");
});

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype) !void {
    const allocator = init.gpa;

    // The parameters for the subcommand.
    const params = comptime clap.parseParamsComptime(
        \\-h, --help          display help and exit.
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
    const kill_signal = res.positionals[1] orelse "TERM";
    const send_signal = try resolveSignal(kill_signal);

    try libcontainer.runtime.kill(
        allocator,
        root_dir,
        container_name,
        send_signal,
    );
}

fn usage(io: std.Io) !void {
    try std.Io.File.stdout().writeStreamingAll(io,
        \\Usage: thorcon [OPTION...] kill CONTAINER [SIGNAL]
        \\
        \\  -h, --help             display help and exit
        \\
    );
}

const Signal = struct {
    name: []const u8,
    number: c_int,
};

pub fn resolveSignal(
    signal_item: ?[]const u8,
) !c_int {
    return parseSignal(signal_item orelse "TERM");
}

const signals = [_]Signal{
    .{ .name = "HUP", .number = c.SIGHUP },
    .{ .name = "INT", .number = c.SIGINT },
    .{ .name = "QUIT", .number = c.SIGQUIT },
    .{ .name = "ILL", .number = c.SIGILL },
    .{ .name = "TRAP", .number = c.SIGTRAP },
    .{ .name = "ABRT", .number = c.SIGABRT },
    .{ .name = "IOT", .number = c.SIGABRT },
    .{ .name = "BUS", .number = c.SIGBUS },
    .{ .name = "FPE", .number = c.SIGFPE },
    .{ .name = "KILL", .number = c.SIGKILL },
    .{ .name = "USR1", .number = c.SIGUSR1 },
    .{ .name = "SEGV", .number = c.SIGSEGV },
    .{ .name = "USR2", .number = c.SIGUSR2 },
    .{ .name = "PIPE", .number = c.SIGPIPE },
    .{ .name = "ALRM", .number = c.SIGALRM },
    .{ .name = "TERM", .number = c.SIGTERM },
    .{ .name = "CHLD", .number = c.SIGCHLD },
    .{ .name = "CLD", .number = c.SIGCHLD },
    .{ .name = "CONT", .number = c.SIGCONT },
    .{ .name = "STOP", .number = c.SIGSTOP },
    .{ .name = "TSTP", .number = c.SIGTSTP },
    .{ .name = "TTIN", .number = c.SIGTTIN },
    .{ .name = "TTOU", .number = c.SIGTTOU },
    .{ .name = "URG", .number = c.SIGURG },
    .{ .name = "XCPU", .number = c.SIGXCPU },
    .{ .name = "XFSZ", .number = c.SIGXFSZ },
    .{ .name = "VTALRM", .number = c.SIGVTALRM },
    .{ .name = "PROF", .number = c.SIGPROF },
    .{ .name = "WINCH", .number = c.SIGWINCH },
    .{ .name = "IO", .number = c.SIGIO },
    .{ .name = "POLL", .number = c.SIGIO },
    .{ .name = "SYS", .number = c.SIGSYS },
};

/// Accept ordinary Linux names, with or without SIG, case-insensitively,
/// and decimal numbers in the same range accepted by runtime.killAt().
/// Signal 0 is intentionally rejected: this command delivers a signal,
/// not a process-existence probe.
pub fn parseSignal(value: []const u8) !c_int {
    if (value.len == 0)
        return error.InvalidSignal;

    if (std.ascii.isDigit(value[0])) {
        for (value) |ch| {
            if (!std.ascii.isDigit(ch))
                return error.InvalidSignal;
        }
        const number = std.fmt.parseInt(c_int, value, 10) catch
            return error.InvalidSignal;

        if (number <= 0 or number >= c.NSIG)
            return error.InvalidSignal;

        return number;
    }

    const name = if (value.len >= 3 and
        std.ascii.eqlIgnoreCase(value[0..3], "SIG"))
        value[3..]
    else
        value;

    for (signals) |signal| {
        if (std.ascii.eqlIgnoreCase(name, signal.name))
            return signal.number;
    }

    // These names are architecture-dependent; include them when the
    // Linux headers expose them. Real-time signals use numeric form.
    if (comptime @hasDecl(c, "SIGSTKFLT")) {
        if (std.ascii.eqlIgnoreCase(name, "STKFLT"))
            return c.SIGSTKFLT;
    }
    if (comptime @hasDecl(c, "SIGPWR")) {
        if (std.ascii.eqlIgnoreCase(name, "PWR"))
            return c.SIGPWR;
    }

    return error.InvalidSignal;
}

test "signals accept defaults, aliases and numbers" {
    try std.testing.expectEqual(c.SIGTERM, try resolveSignal(null));
    try std.testing.expectEqual(c.SIGINT, try parseSignal("sigInt"));
    try std.testing.expectEqual(c.SIGKILL, try parseSignal("9"));
    try std.testing.expectEqual(c.SIGABRT, try parseSignal("iot"));
}

test "reject malformed or out-of-range signals" {
    for ([_][]const u8{ "", "0", "-1", "9x", "999999999999", "65", "SIGUNKNOWN" }) |value|
        try std.testing.expectError(error.InvalidSignal, parseSignal(value));
}
