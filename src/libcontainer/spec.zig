const std = @import("std");
const idmap = @import("idmap.zig");
const config = @import("config.zig");
const ocispec = @import("ocispec");
const Allocator = std.mem.Allocator;

pub fn generate(io: std.Io, allocator: Allocator, bundle_dir: []const u8, spec_file: ?[]const u8, rootless: bool) !void {
    return generateWithMappings(io, allocator, bundle_dir, spec_file, rootless, false);
}

pub fn generateWithMappings(io: std.Io, allocator: Allocator, bundle_dir: []const u8, spec_file: ?[]const u8, rootless: bool, subids: bool) !void {
    if (subids and !rootless) return error.SubidsRequireRootless;
    if (bundle_dir.len == 0 or
        !std.fs.path.isAbsolute(bundle_dir))
    {
        return error.InvalidBundlePath;
    }

    try config.validateString(bundle_dir);

    const path = spec_file orelse
        try std.fs.path.join(allocator, &.{ bundle_dir, config.config_spec_file });

    defer if (spec_file == null) allocator.free(path);

    try config.validateString(path);

    // process args and env
    var args = [_][]const u8{"/bin/sh"};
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

    const capabilities = ocispec.runtime.LinuxCapabilities{
        .bounding = &cap_common,
        .effective = &cap_common,
        .inheritable = &cap_empty,
        .permitted = &cap_common,
        .ambient = &cap_common,
    };

    // mounts
    var dev_options = [_][]const u8{ "nosuid", "strictatime", "mode=755", "size=65536k" };
    var dev_pts_options = [_][]const u8{ "nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620", "gid=5" };
    const pts_options: [][]const u8 = if (rootless) dev_pts_options[0 .. dev_pts_options.len - 1] else &dev_pts_options;

    var dev_shm_options = [_][]const u8{ "nosuid", "noexec", "nodev", "mode=1777", "size=65536k" };
    var dev_mqueue_options = [_][]const u8{ "nosuid", "noexec", "nodev" };
    var sys_options = [_][]const u8{ "nosuid", "noexec", "nodev", "ro" };
    var sysfs_cgroup_options = [_][]const u8{ "nosuid", "noexec", "nodev", "relatime", "ro" };
    var mounts = [_]ocispec.runtime.Mount{
        .{ .destination = "/proc", .type = "proc", .source = "proc" },
        .{ .destination = "/dev", .type = "tmpfs", .source = "tmpfs", .options = &dev_options },
        .{ .destination = "/dev/pts", .type = "devpts", .source = "devpts", .options = pts_options },
        .{ .destination = "/dev/shm", .type = "tmpfs", .source = "shm", .options = &dev_shm_options },
        .{ .destination = "/dev/mqueue", .type = "mqueue", .source = "mqueue", .options = &dev_mqueue_options },
        .{ .destination = "/sys", .type = "sysfs", .source = "sysfs", .options = &sys_options },
        .{ .destination = "/sys/fs/cgroup", .type = "cgroup", .source = "cgroup", .options = &sysfs_cgroup_options },
    };

    // linux namespace
    var uid_map: [2]idmap.Entry = undefined;
    var gid_map: [2]idmap.Entry = undefined;
    uid_map[0] = .{ .containerID = 0, .hostID = std.os.linux.geteuid(), .size = 1 };
    gid_map[0] = .{ .containerID = 0, .hostID = std.os.linux.getegid(), .size = 1 };

    if (subids) {
        uid_map[1] = try idmap.subordinate(io, allocator, "/etc/subuid");
        gid_map[1] = try idmap.subordinate(io, allocator, "/etc/subgid");
        try idmap.validate(&uid_map, uid_map[0].hostID);
        try idmap.validate(&gid_map, gid_map[0].hostID);
    }
    const count: usize = if (subids) 2 else 1;
    var namespace_options = [_]ocispec.runtime.LinuxNamespace{
        .{ .type = .Pid },
        .{ .type = .Network },
        .{ .type = .Ipc },
        .{ .type = .Uts },
        .{ .type = .Cgroup },
        .{ .type = .Mount },
        .{ .type = .User },
    };

    const namespaces = if (rootless) &namespace_options else namespace_options[0 .. namespace_options.len - 1];

    // linux resources
    var resource_devices = [_]ocispec.runtime.LinuxDeviceCgroup{
        .{ .allow = false, .access = "rwm" },
        .{ .allow = true, .type = .C, .major = 1, .minor = 3, .access = "rwm" }, // null
        .{ .allow = true, .type = .C, .major = 1, .minor = 5, .access = "rwm" }, // zero
        .{ .allow = true, .type = .C, .major = 1, .minor = 7, .access = "rwm" }, // full
        .{ .allow = true, .type = .C, .major = 1, .minor = 8, .access = "rwm" }, // random
        .{ .allow = true, .type = .C, .major = 1, .minor = 9, .access = "rwm" }, // urandom
        .{ .allow = true, .type = .C, .major = 5, .minor = 0, .access = "rwm" }, // tty
        .{ .allow = true, .type = .C, .major = 5, .minor = 1, .access = "rwm" }, // console
        .{ .allow = true, .type = .C, .major = 5, .minor = 2, .access = "rwm" }, // ptmx
        .{ .allow = true, .type = .C, .major = 136, .access = "rw" }, // PTY slaves
    };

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
            .capabilities = capabilities,
        },
        .root = .{},
        .hostname = "thorcon",
        .mounts = &mounts,
        .linux = .{
            .uidMappings = if (rootless) uid_map[0..count] else null,
            .gidMappings = if (rootless) gid_map[0..count] else null,
            .resources = if (rootless) null else .{ .devices = &resource_devices },
            .namespaces = namespaces,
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
