// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const ocispec = @import("ocispec");
const resource = @import("resources.zig");
const cgroup = @import("cgroup.zig");
const rootfs_mounts = @import("rootfs.zig");
const creds = @import("credentials.zig");
const Allocator = std.mem.Allocator;
pub const Spec = ocispec.runtime.Spec;

pub const config_spec_file = "config.json";

pub const ConfigError = error{
    InvalidCapability,
    InvalidRlimit,
    InvalidOomScoreAdj,
    InvalidBundlePath,
    InvalidOciVersion,
    InvalidRootfsPath,
    MissingProcess,
    MissingProcessArgs,
    InvalidProcessArgs,
    InvalidWorkingDirectory,
    InvalidEnvironment,
    InvalidString,
};

pub const Config = struct {
    arena: Allocator,

    parsed: std.json.Parsed(Spec),

    bundle_path: [:0]const u8,
    config_path: [:0]const u8,
    rootfs_path: [:0]const u8,
    mounts: []rootfs_mounts.MountConfig,

    process_path: [:0]const u8,
    cwd: [:0]const u8,

    argv: [:null]?[*:0]u8,
    envp: [:null]?[*:0]u8,

    const Self = @This();

    /// Load config.json from an OCI bundle.
    ///
    /// bundle_path must be an absolute host path.
    pub fn load(
        allocator: Allocator,
        bundle_path: []const u8,
        config_path: ?[]const u8,
    ) !Self {
        if (bundle_path.len == 0 or
            !std.fs.path.isAbsolute(bundle_path))
        {
            return error.InvalidBundlePath;
        }

        try validateString(bundle_path);

        const bundle = try allocator.dupeSentinel(u8, bundle_path, 0);

        const runtime_spec = config_path orelse try joinPath(allocator, bundle, config_spec_file);

        const runspec = try allocator.dupeSentinel(u8, runtime_spec, 0);

        std.log.debug(
            "loading OCI configuration: {s}",
            .{runtime_spec},
        );

        var entries: ?[]rootfs_mounts.Mount = null;
        const parsed = try loadSpec(allocator, runtime_spec, &entries);

        errdefer parsed.deinit();

        const oci_spec = &parsed.value;

        try validate(oci_spec);

        const rootfs_path = try resolveRootfs(
            allocator,
            bundle,
            oci_spec.root.path,
        );

        var shared_mount = false;

        if (oci_spec.linux) |linux| {
            for (linux.namespaces orelse &.{}) |ns| {
                if (ns.type == .Mount and ns.path != null)
                    shared_mount = true;
            }
        }

        if (shared_mount and (rootfsPropagation(oci_spec) != null or
            maskedPaths(oci_spec).len != 0 or readonlyPaths(oci_spec).len != 0))
            return error.MountsInJoinedNamespace;

        const proc = oci_spec.process;
        const args: []const []const u8 = if (proc) |entry|
            entry.args.?
        else
            &.{};

        const env: []const []const u8 = if (proc) |entry|
            entry.env orelse &.{}
        else
            &.{};

        const argv = try makeCStringArray(allocator, args);
        const envp = try makeCStringArray(allocator, env);
        const process_path = try allocator.dupeSentinel(u8, if (proc != null) args[0] else "", 0);
        const cwd = try allocator.dupeSentinel(u8, if (proc) |entry| entry.cwd else "/", 0);
        const terminal_enabled = if (proc) |entry|
            entry.terminal orelse false
        else
            false;

        return .{
            .arena = allocator,
            .parsed = parsed,

            .bundle_path = bundle,
            .config_path = runspec,
            .rootfs_path = rootfs_path,
            .mounts = if (shared_mount)
                &.{}
            else
                try rootfs_mounts.plan(allocator, bundle, entries, terminal_enabled),

            .process_path = process_path,
            .cwd = cwd,

            .argv = argv,
            .envp = envp,
        };
    }

    /// Release parsed JSON and runtime-specific
    /// configuration allocations.
    pub fn deinit(self: *Self) void {
        self.parsed.deinit();
        self.arena.deinit();

        self.* = undefined;
    }

    /// Return the original OCI specification.
    pub fn spec(self: *const Self) *const Spec {
        return &self.parsed.value;
    }

    pub fn hostname(self: *const Self) ?[]const u8 {
        return self.spec().hostname;
    }

    pub fn domainname(self: *const Self) ?[]const u8 {
        return self.spec().domainname;
    }

    pub fn readonlyRootfs(
        self: *const Self,
    ) bool {
        return self.spec().root.readonly orelse false;
    }

    pub fn terminal(self: *const Self) bool {
        const proc = self.spec().process orelse
            return false;

        return proc.terminal orelse false;
    }

    pub fn namespaceIsEnabled(self: *const Self, nstype: ocispec.runtime.LinuxNamespaceType) bool {
        const linux = self.spec().linux orelse
            return false;

        const namespaces = linux.namespaces orelse
            return false;

        for (namespaces) |ns| {
            if (ns.type == nstype)
                return true;
        }

        return false;
    }

    pub fn cgroupLimits(self: *const Self) !cgroup.ResourceConfig {
        var limits: cgroup.ResourceConfig = .{};

        const linux = self.spec().linux orelse
            return limits;

        const resources = linux.resources orelse
            return limits;

        if (resources.network != null)
            return error.UnsupportedNetworkLimit;

        if (resources.intelRdt != null)
            return error.UnsupportedIntelRdtLimit;

        // CPU controller
        if (resources.cpu) |cpu| {
            if (cpu.period != null and cpu.quota == null)
                return error.UnsupportedCpuLimit;

            if (cpu.quota) |quota| {
                if (quota == 0)
                    return error.InvalidCpuQuota;

                limits.cpu_quota = try parseLimit(quota);
            }

            if (cpu.period) |period| {
                if (period < 1_000 or period > 1_000_000)
                    return error.InvalidCpuPeriod;

                limits.cpu_period = period;
            }

            if (cpu.realtimeRuntime != null or cpu.realtimePeriod != null)
                return error.UnsupportedCpuLimit;

            if (cpu.shares) |shares|
                limits.cpu_weight = try resource.cpuWeight(shares);

            if (cpu.burst) |burst| {
                if (limits.cpu_quota) |quota| {
                    if (burst > quota)
                        return error.InvalidCpuBurst;
                }
                limits.cpu_burst = burst;
            }

            if (cpu.idle) |idle| {
                if (idle != 0 and idle != 1)
                    return error.InvalidCpuIdle;

                limits.cpu_idle = @intCast(idle);
            }

            if (cpu.cpus) |cpus| {
                try resource.validateSet(cpus);
                limits.cpus = cpus;
            }

            if (cpu.mems) |mems| {
                try resource.validateSet(mems);
                limits.mems = mems;
            }
        }

        try resource.applyMemory(&limits, resources);
        try resource.applyDevices(&limits, resources);
        try resource.applyUnified(&limits, resources);

        // PIDs controller
        if (resources.pids) |pids| {
            limits.pids_max = try parseLimit(pids.limit);
        }

        return limits;
    }

    pub fn credentials(
        self: *const Self,
    ) creds.CredentialsConfig {
        const proc = self.spec().process orelse return .{};
        const user = proc.user;

        return .{
            .uid = user.uid,
            .gid = user.gid,
            .additional_gids = user.additionalGids orelse &.{},
        };
    }

    pub fn noNewPrivileges(
        self: *const Self,
    ) bool {
        const proc = self.spec().process orelse
            return false;

        return proc.noNewPrivileges orelse false;
    }
};

fn loadSpec(allocator: Allocator, path: []const u8, entries: *?[]rootfs_mounts.Mount) !std.json.Parsed(Spec) {
    var threaded = std.Io.Threaded.init(allocator, .{});

    defer threaded.deinit();

    const data = try std.Io.Dir.cwd().readFileAlloc(threaded.io(), path, allocator, .unlimited);

    defer allocator.free(data);

    const parsed = try parseSpec(allocator, data);
    errdefer parsed.deinit();

    if (parsed.value.mounts != null) {
        const wire = try std.json.parseFromSliceLeaky(
            struct { mounts: []rootfs_mounts.Mount },
            parsed.arena.allocator(),
            data,
            .{ .allocate = .alloc_always, .ignore_unknown_fields = true },
        );

        entries.* = wire.mounts;
    }

    return parsed;
}

fn parseSpec(allocator: Allocator, data: []const u8) !std.json.Parsed(Spec) {
    var parsed = try parseOciSpec(allocator, data);

    errdefer parsed.deinit();

    // ocispec 0.6 uses snake_case hook fields. Only execute hooks
    // configured under the OCI spelling, and keep them in the spec arena.
    if (parsed.value.hooks) |*hooks| {
        const Wire = struct { hooks: struct {
            createRuntime: ?[]ocispec.runtime.Hook = null,
            createContainer: ?[]ocispec.runtime.Hook = null,
            startContainer: ?[]ocispec.runtime.Hook = null,
        } };
        const wire = try std.json.parseFromSliceLeaky(Wire, parsed.arena.allocator(), data, .{
            .allocate = .alloc_always,
            .ignore_unknown_fields = true,
        });
        hooks.create_runtime = wire.hooks.createRuntime;
        hooks.create_container = wire.hooks.createContainer;
        hooks.start_container = wire.hooks.startContainer;
    }

    // ocispec 0.5.0 defaults root.readonly to true. Only an explicit
    // true in the original OCI document should request a read-only root.
    if (parsed.value.root.readonly orelse false) {
        const RootOptions = struct {
            root: struct { readonly: bool = false },
        };
        const options = try std.json.parseFromSlice(RootOptions, allocator, data, .{ .ignore_unknown_fields = true });

        defer options.deinit();
        parsed.value.root.readonly = options.value.root.readonly;
    }

    return parsed;
}

fn normalizeFifos(a: Allocator, tree: *std.json.Value) !bool {
    const linux = tree.object.getPtr("linux") orelse return false;

    if (linux.* != .object) return false;
    const list = linux.object.getPtr("devices") orelse return false;

    if (list.* != .array) return false;
    var changed = false;

    for (list.array.items) |*entry| {
        if (entry.* != .object) continue;
        const kind = entry.object.get("type") orelse continue;

        if (kind != .string or !std.mem.eql(u8, kind.string, "p"))
            continue;

        inline for (.{ "major", "minor" }) |key| {
            if (!entry.object.contains(key)) {
                try entry.object.put(a, key, .{ .integer = 0 });
                changed = true;
            }
        }
    }

    return changed;
}

// OCI allows an omitted I/O priority level. The bindings require a value.
pub fn normalizeIoPriority(a: Allocator, proc: *std.json.Value) !bool {
    const io = proc.object.getPtr("ioPriority") orelse return false;

    if (io.* != .object or io.object.contains("priority")) return false;
    try io.object.put(a, "priority", .{ .integer = 0 });

    return true;
}

fn parseOciSpec(allocator: Allocator, data: []const u8) !std.json.Parsed(Spec) {
    const options: std.json.ParseOptions = .{ .allocate = .alloc_always, .ignore_unknown_fields = true };

    return std.json.parseFromSlice(Spec, allocator, data, options) catch |err| {
        if (err != error.MissingField and err != error.SyntaxError)
            return err;

        // ocispec 0.5.0 declares each set nullable but requires all five
        // keys. Normalize only missing capability sets in the same input.
        var tree = try std.json.parseFromSlice(std.json.Value, allocator, data, .{});

        defer tree.deinit();

        if (tree.value != .object) return err;
        // ocispec 0.6 requires both numbers even for FIFOs, where OCI
        // allows them to be omitted. Normalize only those entries.
        if (err == error.MissingField) {
            const scratch = tree.arena.allocator();

            if (try normalizeFifos(scratch, &tree.value)) {
                const normalized = try std.json.Stringify.valueAlloc(scratch, tree.value, .{});

                return parseOciSpec(allocator, normalized);
            }
        }

        const proc = tree.value.object.getPtr("process") orelse return err;

        if (proc.* != .object) return err;
        const scratch = tree.arena.allocator();

        if (err == error.MissingField and try normalizeIoPriority(scratch, proc)) {
            const normalized = try std.json.Stringify.valueAlloc(scratch, tree.value, .{});

            return parseOciSpec(allocator, normalized);
        }

        // The OCI enum parser reports unknown limit names as SyntaxError.
        if (proc.object.get("rlimits")) |limits| {
            const json = try std.json.Stringify.valueAlloc(scratch, limits, .{});

            _ = std.json.parseFromSliceLeaky(?[]const ocispec.runtime.PosixRlimit, scratch, json, options) catch |cause| switch (cause) {
                error.SyntaxError => return error.InvalidRlimit,
                else => return cause,
            };
        }

        const caps = proc.object.getPtr("capabilities") orelse return err;

        if (caps.* != .object) return err;

        inline for (@typeInfo(ocispec.runtime.LinuxCapabilities).@"struct".field_names) |name| {
            if (!caps.object.contains(name))
                try caps.object.put(scratch, name, .null);
        }

        // ocispec reports unknown names as SyntaxError. Confirm the error
        // comes from capabilities before relabeling it.
        const sets = try std.json.Stringify.valueAlloc(scratch, caps.*, .{});

        _ = std.json.parseFromSliceLeaky(ocispec.runtime.LinuxCapabilities, scratch, sets, options) catch |cause| switch (cause) {
            error.SyntaxError => return error.InvalidCapability,
            else => return cause,
        };

        if (err == error.SyntaxError) return err;
        const normalized = try std.json.Stringify.valueAlloc(scratch, tree.value, .{});

        return std.json.parseFromSlice(Spec, allocator, normalized, options);
    };
}

pub fn rootfsPropagation(spec: *const Spec) ?rootfs_mounts.Propagation {
    const linux = spec.linux orelse return null;

    return linux.rootfsPropagation;
}

pub fn maskedPaths(spec: *const Spec) []const []const u8 {
    const linux = spec.linux orelse return &.{};

    return linux.maskedPaths orelse &.{};
}

pub fn readonlyPaths(spec: *const Spec) []const []const u8 {
    const linux = spec.linux orelse return &.{};

    return linux.readonlyPaths orelse &.{};
}

pub fn validateHooks(list: []const ocispec.runtime.Hook) !void {
    for (list) |hook| {
        try validateString(hook.path);

        if (!std.fs.path.isAbsolute(hook.path))
            return error.InvalidHookPath;

        if (hook.timeout) |seconds| {
            if (seconds <= 0 or seconds > std.math.maxInt(u32) / 1000)
                return error.InvalidHookTimeout;
        }

        for (hook.args orelse &.{}) |arg| try validateString(arg);

        for (hook.env orelse &.{}) |entry| {
            try validateString(entry);

            if ((std.mem.indexOfScalar(u8, entry, '=') orelse 0) == 0)
                return error.InvalidEnvironment;
        }
    }
}

pub fn deviceNodes(spec: *const Spec) []const ocispec.runtime.LinuxDevice {
    const linux = spec.linux orelse return &.{};

    return linux.devices orelse &.{};
}

pub fn validateProcessSettings(proc: ocispec.runtime.Process) !void {
    if (proc.oomScoreAdj) |score| {
        if (score < -1000 or score > 1000)
            return error.InvalidOomScoreAdj;
    }

    try @import("rlimit.zig").validate(proc.rlimits orelse &.{});
    try @import("scheduler.zig").validate(proc.scheduler);
    try @import("io_priority.zig").validate(proc.ioPriority);
}

fn validate(spec: *const Spec) !void {
    try @import("devnodes.zig").validate(deviceNodes(spec));

    if (spec.hooks) |hooks| {
        try validateHooks(hooks.prestart orelse &.{});
        try validateHooks(hooks.create_runtime orelse &.{});
        try validateHooks(hooks.create_container orelse &.{});
        try validateHooks(hooks.start_container orelse &.{});
        try validateHooks(hooks.poststart orelse &.{});
        try validateHooks(hooks.poststop orelse &.{});
    }
    _ = std.SemanticVersion.parse(spec.ociVersion) catch return error.InvalidOciVersion;

    if (spec.root.path.len == 0)
        return error.InvalidRootfsPath;

    try validateString(spec.root.path);

    for (maskedPaths(spec)) |path| try rootfs_mounts.validateTarget(path);

    for (readonlyPaths(spec)) |path| try rootfs_mounts.validateTarget(path);

    if (spec.hostname) |name|
        try validateString(name);

    // A process is optional until start. Validate it whenever supplied.
    const proc = spec.process orelse return;

    try validateProcessSettings(proc);

    const args = proc.args orelse
        return error.MissingProcessArgs;

    if (args.len == 0)
        return error.MissingProcessArgs;

    if (args[0].len == 0)
        return error.InvalidProcessArgs;

    for (args) |arg| {
        try validateString(arg);
    }

    if (proc.cwd.len == 0 or
        !std.fs.path.isAbsolute(proc.cwd))
    {
        return error.InvalidWorkingDirectory;
    }

    try validateString(proc.cwd);

    if (proc.env) |env| {
        for (env) |entry| {
            try validateString(entry);

            const separator =
                std.mem.indexOfScalar(
                    u8,
                    entry,
                    '=',
                ) orelse
                return error.InvalidEnvironment;

            if (separator == 0)
                return error.InvalidEnvironment;
        }
    }
}

pub fn validateString(value: []const u8) !void {
    if (std.mem.indexOfScalar(
        u8,
        value,
        0,
    ) != null) {
        return error.InvalidString;
    }
}

fn resolveRootfs(
    allocator: Allocator,
    bundle: []const u8,
    rootfs: []const u8,
) ![:0]const u8 {
    if (std.fs.path.isAbsolute(rootfs)) {
        return allocator.dupeSentinel(u8, rootfs, 0);
    }

    return joinPath(
        allocator,
        bundle,
        rootfs,
    );
}

pub fn joinPath(
    allocator: Allocator,
    base: []const u8,
    path: []const u8,
) ![:0]const u8 {
    const joined = try std.fs.path.join(
        allocator,
        &.{ base, path },
    );

    defer allocator.free(joined);

    return allocator.dupeSentinel(u8, joined, 0);
}

/// Convert Zig strings into a null-terminated
/// C pointer array suitable for execve().
///
/// The allocations belong to Config.arena.
pub fn makeCStringArray(
    allocator: Allocator,
    values: []const []const u8,
) ![:null]?[*:0]u8 {
    const result = try allocator.allocSentinel(
        ?[*:0]u8,
        values.len,
        null,
    );

    for (values, 0..) |value, i| {
        const str = try allocator.dupeSentinel(u8, value, 0);

        result[i] = str.ptr;
    }

    return result;
}

fn parseLimit(value: i64) !?u64 {
    if (value == -1)
        return null;

    if (value < 0)
        return error.InvalidResourceLimit;

    return @intCast(value);
}

test "relative rootfs resolves against the bundle and absolute paths stay absolute" {
    const a = std.testing.allocator;
    const relative = try resolveRootfs(a, "/bundles/demo", "rootfs");

    defer a.free(relative);
    try std.testing.expectEqualStrings("/bundles/demo/rootfs", relative);
    const absolute = try resolveRootfs(a, "/bundles/demo", "/srv/rootfs");

    defer a.free(absolute);
    try std.testing.expectEqualStrings("/srv/rootfs", absolute);
}

test "bundle loading resolves paths, credentials, argv, environment and limits" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = try Config.load(arena.allocator(), "/bundle", "src/libcontainer/testdata/bundle.json");

    defer cfg.parsed.deinit();
    try std.testing.expectEqualStrings("/bundle/rootfs", cfg.rootfs_path);
    try std.testing.expectEqualStrings("/bin/sh", cfg.process_path);
    try std.testing.expectEqualStrings("-c", std.mem.span(cfg.argv[1].?));
    try std.testing.expect(cfg.argv[cfg.argv.len] == null);
    try std.testing.expectEqualStrings("EMPTY=", std.mem.span(cfg.envp[1].?));
    try std.testing.expect(cfg.envp[cfg.envp.len] == null);
    try std.testing.expectEqual(1001, cfg.credentials().uid);
    try std.testing.expectEqual(1002, cfg.credentials().gid);
    const limits = try cfg.cgroupLimits();

    try std.testing.expectEqual(50000, limits.cpu_quota.?);
    try std.testing.expectEqual(1048576, limits.memory_max.?);
    try std.testing.expectEqual(32, limits.pids_max.?);
    try std.testing.expectEqual(39, limits.cpu_weight.?);
    try std.testing.expectEqual(5000, limits.cpu_burst.?);
    try std.testing.expectEqual(0, limits.cpu_idle.?);
    try std.testing.expectEqualStrings("0-2,4", limits.cpus.?);
    try std.testing.expectEqualStrings("0", limits.mems.?);
    const cpu = &cfg.parsed.value.linux.?.resources.?.cpu.?;

    cpu.burst = 50001;
    try std.testing.expectError(error.InvalidCpuBurst, cfg.cgroupLimits());
    cpu.burst = null;
    cpu.idle = -1;
    try std.testing.expectError(error.InvalidCpuIdle, cfg.cgroupLimits());
    cpu.idle = 1;
    cpu.period = 999;
    try std.testing.expectError(error.InvalidCpuPeriod, cfg.cgroupLimits());
}

test "process validation accepts PATH lookup and relative executable paths" {
    var parsed = try Spec.initFromFile(std.testing.allocator, "src/libcontainer/testdata/bundle.json");

    defer parsed.deinit();

    var spec = parsed.value;
    var args = [_][]const u8{"sh"};
    spec.process.?.args = &args;
    try validate(&spec);
    args[0] = "./bin/sh";
    try validate(&spec);
    args[0] = "";
    try std.testing.expectError(error.InvalidProcessArgs, validate(&spec));
}

test "invalid bundle paths, process settings and resource limits" {
    const a = std.testing.allocator;

    try std.testing.expectError(error.InvalidBundlePath, Config.load(a, "relative", null));
    try std.testing.expectError(error.InvalidString, validateString("a\x00b"));
    try std.testing.expectEqual(null, try parseLimit(-1));
    try std.testing.expectError(error.InvalidResourceLimit, parseLimit(-2));

    var parsed = try Spec.initFromFile(a, "src/libcontainer/testdata/bundle.json");

    defer parsed.deinit();

    var spec = parsed.value;
    spec.process.?.cwd = "relative";
    try std.testing.expectError(error.InvalidWorkingDirectory, validate(&spec));
    spec.process.?.cwd = "/";
    var env = [_][]const u8{"=bad"};
    spec.process.?.env = &env;
    try std.testing.expectError(error.InvalidEnvironment, validate(&spec));
    spec.process.?.args = null;
    try std.testing.expectError(error.MissingProcessArgs, validate(&spec));
    spec.process = null;
    try validate(&spec);
}

test "memory reservation, combined swap budgets and cgroup v2 validation" {
    var cfg: cgroup.ResourceConfig = .{};

    try resource.applyMemory(&cfg, .{ .memory = .{ .reservation = 4096 } });
    try std.testing.expect(cfg.hasLimits());
    try std.testing.expectEqual(4096, cfg.memory_low.?);

    cfg = .{};
    try resource.applyMemory(&cfg, .{ .memory = .{ .limit = 8192, .swap = 8192 } });
    try std.testing.expectEqual(0, cfg.memory_swap_max.?);

    cfg = .{};
    try resource.applyMemory(&cfg, .{ .memory = .{ .limit = 8192, .swap = 12288 } });
    try std.testing.expectEqual(4096, cfg.memory_swap_max.?);

    cfg = .{};
    try resource.applyMemory(&cfg, .{ .memory = .{ .swap = -1 } });
    try std.testing.expect(cfg.memory_swap_unlimited);

    const Memory = ocispec.runtime.LinuxMemory;

    for ([_]Memory{
        .{ .kernel = 4096 },           .{ .kernelTCP = 4096 },     .{ .swappiness = 50 },
        .{ .disableOOMKiller = true }, .{ .useHierarchy = false },
    }) |memory| {
        cfg = .{};
        try std.testing.expectError(error.UnsupportedMemoryLimit, resource.applyMemory(&cfg, .{ .memory = memory }));
    }

    cfg = .{};
    try std.testing.expectError(error.SwapRequiresMemoryLimit, resource.applyMemory(&cfg, .{ .memory = .{ .swap = 100 } }));
    try std.testing.expectError(error.InvalidResourceLimit, resource.applyMemory(&cfg, .{ .memory = .{ .swap = -2 } }));
    try std.testing.expectError(error.InvalidResourceLimit, resource.applyMemory(&cfg, .{ .memory = .{ .reservation = -1 } }));
    try std.testing.expectError(error.InvalidMemorySwap, resource.applyMemory(&cfg, .{ .memory = .{ .limit = 100, .swap = 90 } }));
    try std.testing.expectError(error.InvalidMemoryReservation, resource.applyMemory(&cfg, .{ .memory = .{ .limit = 100, .reservation = 110 } }));
}

test "unified memory settings reject conflicts and invalid keys" {
    var unified: std.json.ArrayHashMap([]const u8) = .{};
    const a = std.testing.allocator;

    defer unified.map.deinit(a);

    var limits: cgroup.ResourceConfig = .{};

    try unified.map.put(a, "memory.high", "max");
    try resource.applyMemory(&limits, .{ .unified = unified });
    try std.testing.expect(limits.memory_high_unlimited and limits.hasLimits());

    unified.map.clearRetainingCapacity();
    try unified.map.put(a, "memory.low", "4096");
    try std.testing.expectError(error.ConflictingMemoryLimit, resource.applyMemory(&limits, .{
        .unified = unified,
        .memory = .{ .reservation = 8192 },
    }));

    unified.map.clearRetainingCapacity();
    try unified.map.put(a, "memory.oom.group", "2");
    try std.testing.expectError(error.InvalidOomGroup, resource.applyMemory(&limits, .{ .unified = unified }));

    unified.map.clearRetainingCapacity();
    try unified.map.put(a, "../memory.max", "0");
    try std.testing.expectError(error.UnsupportedUnifiedControl, resource.applyMemory(&limits, .{ .unified = unified }));
}

test "OCI root is writable by default and respects explicit readonly settings" {
    const cases = [_]struct { json: []const u8, readonly: bool }{
        .{ .json = "{\"root\":{\"path\":\"rootfs\"}}", .readonly = false },
        .{ .json = "{\"root\":{\"path\":\"rootfs\",\"readonly\":false}}", .readonly = false },
        .{ .json = "{\"root\":{\"path\":\"rootfs\",\"readonly\":true}}", .readonly = true },
    };

    for (cases) |case| {
        const parsed = try parseSpec(std.testing.allocator, case.json);

        defer parsed.deinit();
        try std.testing.expectEqual(case.readonly, parsed.value.root.readonly.?);
    }
}

test "masked paths require absolute safe container targets even without a process" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"linux":{"maskedPaths":["/secret","/secret/file"]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    const paths = parsed.value.linux.?.maskedPaths.?;

    try std.testing.expectEqualStrings("/secret/file", maskedPaths(&parsed.value)[1]);

    for ([_][]const u8{ "relative", "/", "/../outside", "/dir/../file", "/file\x00suffix" }) |path| {
        paths[0] = path;
        try std.testing.expectError(error.InvalidMountPoint, validate(&parsed.value));
    }
}

test "readonly paths accept nested targets and reject unsafe paths" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"linux":{"readonlyPaths":["/data","/data/file"]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    try std.testing.expectEqualStrings("/data/file", readonlyPaths(&parsed.value)[1]);

    for ([_][]const u8{ "relative", "/", "/data/../file", "/file\x00suffix" }) |path| {
        parsed.value.linux.?.readonlyPaths.?[0] = path;
        try std.testing.expectError(error.InvalidMountPoint, validate(&parsed.value));
    }
}

test "root propagation honors all OCI modes and distinguishes omission" {
    const absent = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"linux":{}}
    );
    defer absent.deinit();
    try std.testing.expect(rootfsPropagation(&absent.value) == null);

    const modes = [_]rootfs_mounts.Propagation{ .Private, .Slave, .Shared, .Unbindable };

    for (modes, [_][]const u8{ "private", "slave", "shared", "unbindable" }) |mode, name| {
        var buf: [128]u8 = undefined;
        const json = try std.fmt.bufPrint(&buf, "{{\"root\":{{}},\"linux\":{{\"rootfsPropagation\":\"{s}\"}}}}", .{name});
        const parsed = try parseSpec(std.testing.allocator, json);

        defer parsed.deinit();
        try std.testing.expectEqual(mode, rootfsPropagation(&parsed.value).?);
    }
}

test "unknown annotations are accepted and malformed OCI versions fail before launch" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"ociVersion":"1.3.0","root":{"path":"rootfs"},"annotations":{"org.unknown":""}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);

    for ([_][]const u8{ "invalid", "1.3", "1.03.0", "" }) |version| {
        parsed.value.ociVersion = version;
        try std.testing.expectError(error.InvalidOciVersion, validate(&parsed.value));
    }
}

test "unknown capability names are distinguished from JSON syntax errors" {
    try std.testing.expectError(error.InvalidCapability, parseSpec(std.testing.allocator,
        \\{"root":{},"process":{"capabilities":{"bounding":["CAP_CHOWN","CAP_TEST"]}}}
    ));
    try std.testing.expectError(error.SyntaxError, parseSpec(std.testing.allocator,
        \\{"root":{},"process":{"capabilities":{"bounding":["CAP_CHOWN",]}}}
    ));
}

test "unknown rlimit names are distinguished from JSON syntax errors" {
    try std.testing.expectError(error.InvalidRlimit, parseSpec(std.testing.allocator,
        \\{"root":{},"process":{"rlimits":[{"type":"RLIMIT_TEST","soft":1024,"hard":1024}]}}
    ));
    try std.testing.expectError(error.SyntaxError, parseSpec(std.testing.allocator,
        \\{"root":{},"process":{"rlimits":[{"type":"RLIMIT_NOFILE","soft":1024,"hard":1024},]}}
    ));
}

test "OCI OOM score adjustment accepts the Linux range including zero" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = try Config.load(arena.allocator(), "/bundle", "src/libcontainer/testdata/bundle.json");

    defer cfg.parsed.deinit();

    const spec = &cfg.parsed.value;

    for ([_]i32{ -1000, 0, 500, 1000 }) |score| {
        spec.process.?.oomScoreAdj = score;
        try validate(spec);
    }

    for ([_]i32{ -1001, 1001 }) |score| {
        spec.process.?.oomScoreAdj = score;
        try std.testing.expectError(error.InvalidOomScoreAdj, validate(spec));
    }
}

test "OCI createRuntime uses camel case and validates hook configuration" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"hooks":{"createRuntime":[{"path":"/bin/true","timeout":1}]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    const hook = &parsed.value.hooks.?.create_runtime.?[0];

    hook.timeout = 0;
    try std.testing.expectError(error.InvalidHookTimeout, validate(&parsed.value));
    hook.timeout = null;
    hook.path = "relative";
    try std.testing.expectError(error.InvalidHookPath, validate(&parsed.value));
}

test "OCI createContainer hooks are parsed and validated without createRuntime" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"hooks":{"createContainer":[{"path":"/bin/true","timeout":1}]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    const hook = &parsed.value.hooks.?.create_container.?[0];

    try std.testing.expectEqualStrings("/bin/true", hook.path);
    hook.timeout = -1;
    try std.testing.expectError(error.InvalidHookTimeout, validate(&parsed.value));
}

test "OCI startContainer hooks are parsed and validated independently" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"hooks":{"startContainer":[{"path":"/bin/check","timeout":2}]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    const hook = &parsed.value.hooks.?.start_container.?[0];

    try std.testing.expectEqualStrings("/bin/check", hook.path);
    hook.path = "relative";
    try std.testing.expectError(error.InvalidHookPath, validate(&parsed.value));
}

test "poststart paths and timeouts are validated at create time" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"hooks":{"poststart":[{"path":"/bin/check","timeout":1}]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    const hook = &parsed.value.hooks.?.poststart.?[0];

    hook.timeout = 0;
    try std.testing.expectError(error.InvalidHookTimeout, validate(&parsed.value));
    hook.timeout = null;
    hook.path = "relative";
    try std.testing.expectError(error.InvalidHookPath, validate(&parsed.value));
}

test "poststop validates executable paths at create time" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"hooks":{"poststop":[{"path":"relative"}]}}
    );
    defer parsed.deinit();
    try std.testing.expectError(error.InvalidHookPath, validate(&parsed.value));
}

test "prestart is accepted independently and validated at create time" {
    var parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"hooks":{"prestart":[{"path":"/bin/check","timeout":2}]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    const hook = &parsed.value.hooks.?.prestart.?[0];

    hook.path = "relative";
    try std.testing.expectError(error.InvalidHookPath, validate(&parsed.value));
}

test "only FIFO devices can omit major and minor numbers" {
    const parsed = try parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"linux":{"devices":[{"path":"/dev/test3","type":"p","fileMode":432}]}}
    );
    defer parsed.deinit();
    try validate(&parsed.value);
    const fifo = deviceNodes(&parsed.value)[0];

    try std.testing.expectEqual(0o660, fifo.fileMode.?);
    try std.testing.expectEqual(0, fifo.major);
    try std.testing.expectEqual(0, fifo.minor);
    try std.testing.expectError(error.MissingField, parseSpec(std.testing.allocator,
        \\{"root":{"path":"rootfs"},"linux":{"devices":[{"path":"/dev/test1","type":"c"}]}}
    ));
}
