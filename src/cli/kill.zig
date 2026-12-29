// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");

const linux = std.os.linux;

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
        return libcontainer.logger.diagnostic(diag, err);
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
        \\  -h, --help    display help and exit
        \\
    );
}

pub fn resolveSignal(
    signal_item: ?[]const u8,
) !c_int {
    return parseSignal(signal_item orelse "TERM");
}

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

        if (number <= 0 or number >= linux.NSIG)
            return error.InvalidSignal;

        return number;
    }

    const name = if (value.len >= 3 and
        std.ascii.eqlIgnoreCase(value[0..3], "SIG"))
        value[3..]
    else
        value;

    // Linux aliases are declarations, not enum fields.
    if (std.ascii.eqlIgnoreCase(name, "IOT")) return @backingInt(linux.SIG.ABRT);
    if (std.ascii.eqlIgnoreCase(name, "CLD")) return @backingInt(linux.SIG.CHLD);
    if (std.ascii.eqlIgnoreCase(name, "POLL")) return @backingInt(linux.SIG.IO);

    inline for (std.enums.values(linux.SIG)) |sig| {
        const tag = @tagName(sig);
        // Zig 0.17 names the MIPS file-size signal XFZ.
        const spelling = if (comptime std.mem.eql(u8, tag, "XFZ")) "XFSZ" else tag;
        if (std.ascii.eqlIgnoreCase(name, spelling)) return @intCast(@backingInt(sig));
    }

    return error.InvalidSignal;
}

test "signals accept defaults, aliases and numbers" {
    try std.testing.expectEqual(@as(c_int, @backingInt(linux.SIG.TERM)), try resolveSignal(null));
    try std.testing.expectEqual(@as(c_int, @backingInt(linux.SIG.INT)), try parseSignal("sigInt"));
    try std.testing.expectEqual(@as(c_int, @backingInt(linux.SIG.KILL)), try parseSignal("9"));
    try std.testing.expectEqual(@as(c_int, @backingInt(linux.SIG.ABRT)), try parseSignal("iot"));
    try std.testing.expectEqual(@as(c_int, @backingInt(linux.SIG.CHLD)), try parseSignal("SIGCLD"));
    try std.testing.expectEqual(@as(c_int, @backingInt(linux.SIG.IO)), try parseSignal("poll"));
    try std.testing.expectEqual(linux.NSIG - 1, try parseSignal(std.fmt.comptimePrint("{d}", .{linux.NSIG - 1})));
}

test "reject malformed or out-of-range signals" {
    for ([_][]const u8{ "", "0", "-1", "9x", "999999999999", std.fmt.comptimePrint("{d}", .{linux.NSIG}), "SIGUNKNOWN" }) |value|
        try std.testing.expectError(error.InvalidSignal, parseSignal(value));
}
