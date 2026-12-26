const std = @import("std");
const config = @import("config.zig");
const ocispec = @import("ocispec");
const Allocator = std.mem.Allocator;

pub fn generate(io: std.Io, allocator: Allocator, bundle_dir: []const u8, spec_file: ?[]const u8, rootless: bool) !void {
    if (bundle_dir.len == 0 or
        !std.fs.path.isAbsolute(bundle_dir))
    {
        return error.InvalidBundlePath;
    }

    try config.validateString(bundle_dir);

    if (rootless) return error.RootlessSpecUnsupported;

    const path = spec_file orelse
        try config.joinPath(allocator, bundle_dir, config.config_spec_file);

    defer if (spec_file == null) allocator.free(path);

    try config.validateString(path);

    // process args and env
    var args = [_][]const u8{"sh"};
    var env = [_][]const u8{ "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM=xterm" };

    // process rlimit
    var rlimits = [_]ocispec.runtime.PosixRlimit{
        .{ .type = ocispec.runtime.PosixRlimitType.RlimitNofile, .hard = 1024, .soft = 1024 },
    };

    // process capabilities
    var cap_common = [_]ocispec.runtime.Capability{
        ocispec.runtime.Capability.AuditWrite,
        ocispec.runtime.Capability.Kill,
        ocispec.runtime.Capability.NetBindService,
    };

    var cap_empty = [_]ocispec.runtime.Capability{};

    const capablities = ocispec.runtime.LinuxCapabilities{
        .bounding = &cap_common,
        .effective = &cap_common,
        .inheritable = &cap_empty,
        .permitted = &cap_common,
        .ambient = &cap_common,
    };

    // mounts
    var dev_options = [_][]const u8{ "nosuid", "strictatime", "mode=755", "size=65536k" };
    // TODO dev pts option for rootless
    var dev_pts_options = [_][]const u8{ "nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5" };
    var dev_shm_options = [_][]const u8{ "nosuid", "noexec", "nodev", "mode=1777", "size=65536k" };
    var dev_mqueue_options = [_][]const u8{ "nosuid", "noexec", "nodev" };
    var sys_options = [_][]const u8{ "nosuid", "noexec", "nodev", "ro" };
    var sysfs_cgroup_options = [_][]const u8{ "nosuid", "noexec", "nodev", "relatime", "ro" };
    var mounts = [_]ocispec.runtime.Mount{
        .{ .destination = "/proc", .type = "proc", .source = "proc" },
        .{ .destination = "/dev", .type = "tmpfs", .source = "tmpfs", .options = &dev_options },
        .{ .destination = "/dev/pts", .type = "devpts", .source = "devpts", .options = &dev_pts_options },
        .{ .destination = "/dev/shm", .type = "tmpfs", .source = "shm", .options = &dev_shm_options },
        .{ .destination = "/dev/mqueue", .type = "mqueue", .source = "mqueue", .options = &dev_mqueue_options },
        .{ .destination = "/sys", .type = "sysfs", .source = "sysfs", .options = &sys_options },
        .{ .destination = "/sys/fs/cgroup", .type = "syscgroupfs", .source = "cgroup", .options = &sysfs_cgroup_options },
    };

    // linux namespace
    // TODO user namespace for rootless
    var namespaces = [_]ocispec.runtime.LinuxNamespace{
        .{ .type = .Pid },
        .{ .type = .Network },
        .{ .type = .Ipc },
        .{ .type = .Uts },
        .{ .type = .Cgroup },
        .{ .type = .Mount },
    };

    // linux resources
    var resource_devices = [_]ocispec.runtime.LinuxDeviceCgroup{.{ .allow = false, .access = "rwm" }};

    // readonly paths
    var readonly_paths = [_][]const u8{
        "/proc/bus",
        "/proc/fs",
        "/proc/irq",
        "/proc/sys",
        "/proc/sysrq-trigger",
    };

    // masked_paths
    var masked_paths = [_][]const u8{
        "/proc/acpi",
        "/proc/asound",
        "/proc/kcore",
        "/proc/keys",
        "/proc/latency_stats",
        "/proc/timer_list",
        "/proc/timer_stats",
        "/proc/sched_debug",
        "/sys/firmware",
        "/proc/scsi",
    };

    // spec file
    const spec = ocispec.runtime.Spec{
        .ociVersion = "1.0.0",
        .process = .{
            .terminal = true,
            .user = .{ .uid = 0, .gid = 0 },
            .args = &args,
            .cwd = "/",
            .env = &env,
            .noNewPrivileges = true,
            .rlimits = &rlimits,
            .capabilities = capablities,
        },
        .root = .{},
        .hostname = "thorcon",
        .mounts = &mounts,
        .linux = .{
            .resources = .{ .devices = &resource_devices },
            .namespaces = &namespaces,
            .readonlyPaths = &readonly_paths,
            .maskedPaths = &masked_paths,
        },
    };

    // write spec file
    const json = try spec.toStringPretty(allocator);
    defer allocator.free(json);

    const file = try std.Io.Dir.cwd().createFile(io, path, .{ .exclusive = true });
    defer file.close(io);

    try file.writeStreamingAll(io, json);
    try file.writeStreamingAll(io, "\n");
}
