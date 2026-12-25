const std = @import("std");
const ocispec = @import("ocispec");
const cgroup = @import("cgroup.zig");
const rootfs_mounts = @import("rootfs.zig");
const creds = @import("credentials.zig");

const Allocator = std.mem.Allocator;

pub const Spec = ocispec.runtime.Spec;

pub const ConfigError = error{
    InvalidBundlePath,
    InvalidRootfsPath,
    MissingProcess,
    MissingProcessArgs,
    InvalidProcessArgs,
    InvalidWorkingDirectory,
    InvalidEnvironment,
    InvalidString,
    UnsupportedExecutablePath,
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

        const bundle = try allocator.dupeZ(
            u8,
            bundle_path,
        );

        const runtime_spec = config_path orelse try joinPath(allocator, bundle, "config.json");

        const runspec = try allocator.dupeZ(
            u8,
            runtime_spec,
        );

        std.log.debug(
            "loading OCI configuration: {s}",
            .{runtime_spec},
        );

        const parsed = try Spec.initFromFile(
            allocator,
            runtime_spec,
        );

        errdefer parsed.deinit();

        const oci_spec = &parsed.value;

        try validate(oci_spec);

        const rootfs_path = try resolveRootfs(
            allocator,
            bundle,
            oci_spec.root.path,
        );

        const proc = oci_spec.process.?;
        const args = proc.args.?;

        const argv = try makeCStringArray(
            allocator,
            args,
        );

        const env: []const []const u8 =
            if (proc.env) |entries|
                entries
            else
                &.{};

        const envp = try makeCStringArray(
            allocator,
            env,
        );

        const process_path = try allocator.dupeZ(
            u8,
            args[0],
        );

        const cwd = try allocator.dupeZ(
            u8,
            proc.cwd,
        );

        return .{
            .arena = allocator,
            .parsed = parsed,

            .bundle_path = bundle,
            .config_path = runspec,
            .rootfs_path = rootfs_path,
            .mounts = try rootfs_mounts.plan(allocator, bundle, oci_spec.mounts, proc.terminal orelse false),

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

        // CPU controller
        if (resources.cpu) |cpu| {
            if (cpu.quota) |quota| {
                limits.cpu_quota = try parseLimit(quota);
            }

            if (cpu.period) |period| {
                if (period < 1_000 or period > 1_000_000)
                    return error.InvalidCpuPeriod;

                limits.cpu_period = period;
            }
        }

        // Memory controller
        if (resources.memory) |memory| {
            if (memory.limit) |limit| {
                limits.memory_max = try parseLimit(limit);
            }
        }

        // PIDs controller
        if (resources.pids) |pids| {
            limits.pids_max = try parseLimit(pids.limit);
        }

        return limits;
    }

    pub fn credentials(
        self: *const Self,
    ) creds.CredentialsConfig {
        const user = self.spec().process.?.user;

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

fn validate(spec: *const Spec) !void {
    if (spec.root.path.len == 0)
        return error.InvalidRootfsPath;

    try validateString(spec.root.path);

    const proc = spec.process orelse
        return error.MissingProcess;

    const args = proc.args orelse
        return error.MissingProcessArgs;

    if (args.len == 0)
        return error.MissingProcessArgs;

    if (args[0].len == 0)
        return error.InvalidProcessArgs;

    // Current process.zig uses execve() directly.
    // PATH-based executable lookup is not yet supported.
    if (!std.fs.path.isAbsolute(args[0]))
        return error.UnsupportedExecutablePath;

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

    if (spec.hostname) |name| {
        try validateString(name);
    }
}

fn validateString(value: []const u8) !void {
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
        return allocator.dupeZ(u8, rootfs);
    }

    return joinPath(
        allocator,
        bundle,
        rootfs,
    );
}

fn joinPath(
    allocator: Allocator,
    base: []const u8,
    path: []const u8,
) ![:0]const u8 {
    const joined = try std.fs.path.join(
        allocator,
        &.{ base, path },
    );

    defer allocator.free(joined);

    return allocator.dupeZ(u8, joined);
}

/// Convert Zig strings into a null-terminated
/// C pointer array suitable for execve().
///
/// The allocations belong to Config.arena.
fn makeCStringArray(
    allocator: Allocator,
    values: []const []const u8,
) ![:null]?[*:0]u8 {
    const result = try allocator.allocSentinel(
        ?[*:0]u8,
        values.len,
        null,
    );

    for (values, 0..) |value, i| {
        const str = try allocator.dupeZ(
            u8,
            value,
        );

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
