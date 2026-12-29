// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const sys = @import("linux_syscalls.zig");

const rootfs = @import("rootfs.zig");
const process = @import("process.zig");
const rlimit = @import("rlimit.zig");
const credentials = @import("credentials.zig");
const terminal = @import("terminal.zig");

pub const InitConfig = struct {
    scheduler: ?@import("ocispec").runtime.Scheduler = null,
    io_priority: ?@import("ocispec").runtime.LinuxIOPriority = null,
    rootfs_path: [*:0]const u8,
    mounts: []rootfs.MountConfig,
    device_nodes: []const @import("devnodes.zig").Device = &.{},
    propagation: rootfs.Propagation = .Private,
    masked_paths: []const []const u8 = &.{},
    readonly_paths: []const []const u8 = &.{},
    readonly: bool,
    rootless: bool = false,
    new_user: bool = false,
    no_pivot: bool = false,
    container_hooks: ?@import("hooks.zig").Container = null,
    shared_mount: bool = false,
    inherit_mount: bool = false,
    host_pts: ?u64 = null,
    groups_locked: bool = false,
    process: ?process.ProcessConfig,
    credentials: credentials.CredentialsConfig,
    capabilities: @import("capabilities.zig").Sets = .{},
    no_new_privileges: bool = false,
    seccomp: ?@import("seccomp.zig").Program = null,
    rlimits: []const rlimit.Limit = &.{},

    // Optional host console connection inherited from runtime.zig.
    // Null preserves the existing non-terminal stdio path.
    console: ?*terminal.ChildConsole = null,
};

fn consoleOwner(creds: credentials.CredentialsConfig) terminal.Owner {
    return .{ .uid = @intCast(creds.uid), .gid = @intCast(creds.gid) };
}

/// Runs during OCI create, in the isolated child, before the start gate.
pub fn prepare(config: InitConfig) !void {
    std.log.debug("container initialization: pid={d}", .{linux.getpid()});

    // Joined roots are already selected. Inherited mounts need a local
    // root change only. Neither case may alter the shared mount table.
    if (config.shared_mount or config.inherit_mount) {
        if (config.inherit_mount and linux.errno(linux.chroot(config.rootfs_path)) != .SUCCESS)
            return error.ChrootFailed;

        var fs: sys.Statfs = undefined;

        if (linux.errno(linux.chdir("/")) != .SUCCESS or linux.errno(sys.statfs("/", &fs)) != .SUCCESS)
            return error.JoinedRootFailed;

        if (config.readonly and (fs.f_flags & sys.ST_RDONLY) == 0)
            return error.JoinedRootWritable;
    } else {
        try rootfs.setupWithOptions(config.rootfs_path, config.mounts, .{
            .readonly = config.readonly,
            .propagation = config.propagation,
            .masked_paths = config.masked_paths,
            .readonly_paths = config.readonly_paths,
            .rootless = config.rootless or config.new_user,
            .no_pivot = config.no_pivot,
            .container_hooks = config.container_hooks,
            .device_nodes = config.device_nodes,
        });
    }

    // 2. Allocate PTY, bind its slave to /dev/console, establish
    //    the controlling terminal and pass the master to the host.
    //    Must occur before changing UID/GID or dropping capabilities.
    if (config.console) |console| {
        try console.prepareInChild(consoleOwner(config.credentials), config.host_pts);
    }

    try rlimit.apply(config.rlimits);
    try @import("scheduler.zig").apply(config.scheduler);
    try @import("io_priority.zig").apply(config.io_priority);

    // 3. Switch to the OCI process credentials.
    if (config.no_new_privileges) {
        if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS)
            return error.NoNewPrivilegesFailed;
    }
    // Without no_new_privs the kernel requires CAP_SYS_ADMIN to attach.
    if (!config.no_new_privileges) {
        if (config.seccomp) |filter| {
            if (process.protectDescriptors(if (config.process) |proc| proc.preserve_fds else 0) != .SUCCESS)
                return error.FileDescriptorSetupFailed;

            try filter.install();
        }
    }

    try config.capabilities.prepare(config.credentials.uid);
    try credentials.applyMapped(config.credentials, config.groups_locked);
    try config.capabilities.apply(config.credentials.uid);

    // 4. Set cwd under the requested credentials, reset signals,
    //    and protect all internal descriptors with CLOEXEC.
    if (config.process) |proc| {
        try process.prepare(proc);
    } else {
        try process.prepareContext("/", if (config.seccomp != null and !config.no_new_privileges) null else 0);
    }
}

/// Legacy direct-exec entry point retained for older callers.
/// The create/start lifecycle instead calls prepare() and
/// process.execAfterStart() in runtime.zig.
pub fn run(config: InitConfig) noreturn {
    std.log.debug("container execution: pid={d}", .{linux.getpid()});
    process.run(config.process orelse linux.exit_group(125));
}

test "console ownership uses the process UID and primary GID" {
    const owner = consoleOwner(.{ .uid = 1001, .gid = 2002, .additional_gids = &.{3003} });

    try std.testing.expectEqual(1001, owner.uid);
    try std.testing.expectEqual(2002, owner.gid);
}
