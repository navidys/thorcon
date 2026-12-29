// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const clap = @import("clap");
const libcontainer = @import("libcontainer");
const Update = libcontainer.cgroup.Update;

const params = clap.parseParamsComptime(
    \\-r, --resources <str>          OCI resources JSON file, or - for stdin
    \\    --blkio-weight <u16>       I/O weight (10..1000)
    \\    --cpu-period <u64>         CFS period in microseconds (1000..1000000)
    \\    --cpu-quota <i64>          CFS quota in microseconds (-1 for unlimited)
    \\    --cpu-shares <u64>         CPU shares (2..262144)
    \\    --cpu-share <u64>          alias for --cpu-shares
    \\    --cpuset-cpus <str>        allowed CPUs (e.g. 0-2,4)
    \\    --cpuset-mems <str>        allowed memory nodes (e.g. 0-1)
    \\    --memory <str>             memory limit (-1 for unlimited)
    \\    --memory-reservation <str> memory protection (memory.low)
    \\    --memory-swap <str>        memory plus swap (-1 for unlimited)
    \\    --pids-limit <i64>         process limit (-1 for unlimited)
    \\    --cpu-rt-period <u64>      unsupported on cgroup v2
    \\    --cpu-rt-runtime <i64>     unsupported on cgroup v2
    \\    --l3-cache-schema <str>    unsupported Intel RDT option
    \\    --mem-bw-schema <str>      unsupported Intel RDT option
    \\-h, --help                     display help and exit
    \\<str>...
);

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, main_args: anytype, _: libcontainer.cgroup.Manager) !void {
    var diag = clap.Diagnostic{};
    var res = clap.parseEx(clap.Help, &params, clap.parsers.default, iter, .{
        .diagnostic = &diag,
        .allocator = init.gpa,
    }) catch |err| {
        return libcontainer.logger.diagnostic(diag, err);
    };
    defer res.deinit();
    const args = res.args;

    if (args.help != 0) {
        try std.Io.File.stdout().writeStreamingAll(init.io,
            \\Usage: thorcon [OPTION...] update [OPTION...] CONTAINER
            \\Use either --resources or individual flags. Memory accepts bytes, 256M, 512MiB or 1G.
            \\
            \\
        );

        return clap.helpToFile(init.io, .stdout(), clap.Help, &params, .{});
    }
    const ids = res.positionals[0];

    if (ids.len == 0) return error.MissingContainerName;

    if (ids.len != 1) return error.UnexpectedArgument;
    const id = ids[0];

    if (args.@"cpu-rt-period" != null or args.@"cpu-rt-runtime" != null) return error.UnsupportedCpuLimit;

    if (args.@"l3-cache-schema" != null or args.@"mem-bw-schema" != null) return error.UnsupportedIntelRdtLimit;

    if (args.@"cpu-share" != null and args.@"cpu-shares" != null) return error.ConflictingCpuShares;
    var limits = Update{
        .weight = args.@"blkio-weight",
        .period = args.@"cpu-period",
        .quota = args.@"cpu-quota",
        .shares = args.@"cpu-shares" orelse args.@"cpu-share",
        .cpus = args.@"cpuset-cpus",
        .mems = args.@"cpuset-mems",
        .memory = try memorySize(args.memory),
        .reservation = try memorySize(args.@"memory-reservation"),
        .swap = try memorySize(args.@"memory-swap"),
        .pids = args.@"pids-limit",
    };

    if (args.resources) |path| {
        if (!std.meta.eql(limits, Update{})) return error.ConflictingResourceOptions;
        const stdin = std.mem.eql(u8, path, "-");
        const file = if (stdin) std.Io.File.stdin() else try std.Io.Dir.cwd().openFile(init.io, path, .{});
        defer if (!stdin) file.close(init.io);
        var buf: [4096]u8 = undefined;
        var reader = file.readerStreaming(init.io, &buf);
        const a = init.arena.allocator();
        const data = try reader.interface.allocRemaining(a, .limited(1024 * 1024));
        limits = try parseResources(a, data);
    }
    try libcontainer.runtime.update(init.gpa, main_args.args.root orelse libcontainer.state.default_root, id, limits);
}

// Parse only the live-update subset. Reject unknown controls instead of
// silently accepting constraints that will not be enforced.
fn parseResources(arena: std.mem.Allocator, data: []const u8) !Update {
    const Document = struct {
        cpu: ?struct {
            period: ?u64 = null,
            quota: ?i64 = null,
            shares: ?u64 = null,
            cpus: ?[]const u8 = null,
            mems: ?[]const u8 = null,
        } = null,
        memory: ?struct { limit: ?i64 = null, reservation: ?i64 = null, swap: ?i64 = null } = null,
        blockIO: ?struct { weight: ?u16 = null } = null,
        pids: ?struct { limit: i64 } = null,
    };
    const doc = try std.json.parseFromSliceLeaky(Document, arena, data, .{});
    const cpu: @TypeOf(doc.cpu.?) = doc.cpu orelse .{};
    const memory: @TypeOf(doc.memory.?) = doc.memory orelse .{};

    return .{
        .weight = if (doc.blockIO) |io| io.weight else null,
        .period = cpu.period,
        .quota = cpu.quota,
        .shares = cpu.shares,
        .cpus = cpu.cpus,
        .mems = cpu.mems,
        .memory = memory.limit,
        .reservation = memory.reservation,
        .swap = memory.swap,
        .pids = if (doc.pids) |pids| pids.limit else null,
    };
}

fn memorySize(input: ?[]const u8) !?i64 {
    const value = input orelse return null;

    if (std.mem.eql(u8, value, "-1")) return -1;
    var end: usize = 0;

    while (end < value.len and std.ascii.isDigit(value[end])) end += 1;
    const n = std.fmt.parseUnsigned(i64, value[0..end], 10) catch return error.InvalidMemorySize;
    const suffix = value[end..];

    if (suffix.len == 0 or std.ascii.eqlIgnoreCase(suffix, "b")) return n;

    if (suffix.len > 1 and !std.ascii.eqlIgnoreCase(suffix[1..], "b") and !std.ascii.eqlIgnoreCase(suffix[1..], "ib"))
        return error.InvalidMemorySize;
    const power = std.mem.indexOfScalar(u8, "kmgtpe", std.ascii.toLower(suffix[0])) orelse return error.InvalidMemorySize;

    return std.math.mul(i64, n, @as(i64, 1) << @intCast(10 * (power + 1))) catch error.InvalidMemorySize;
}

test "update memory sizes use binary units and reject overflow" {
    try std.testing.expectEqual(256 * 1024 * 1024, (try memorySize("256MiB")).?);
    try std.testing.expectEqual(1024, (try memorySize("1k")).?);
    try std.testing.expectEqual(-1, (try memorySize("-1")).?);

    for ([_][]const u8{ "", "-2", "1MBx", "8EiB" }) |bad|
        try std.testing.expectError(error.InvalidMemorySize, memorySize(bad));
}

test "resources JSON preserves omitted fields and rejects unknown limits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const limits = try parseResources(a,
        \\{"cpu":{"period":50000},"memory":{"swap":-1},"pids":{"limit":20},"blockIO":{"weight":100}}
    );
    try std.testing.expect(limits.quota == null and limits.memory == null);
    try std.testing.expect(limits.period == 50000 and limits.swap == -1 and limits.pids == 20 and limits.weight == 100);
    try std.testing.expectError(error.UnknownField, parseResources(a, "{\"cpu\":{\"other\":12}}"));
}
