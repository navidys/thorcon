// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Thorcon OCI lifecycle runtime, Zig 0.17.1 / Linux.
//
// Uses the supplied config.zig, namespace.zig, cgroup.zig and monitor.zig,
// plus state.zig and sync.zig. Requires init.prepare() and
// process.execAfterStart() (see integration instructions).
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const ocispec = @import("ocispec");

const logger = @import("logger.zig");
const monitor = @import("monitor.zig");
const idmap = @import("idmap.zig");
const namespace = @import("namespace.zig");
const cgroup = @import("cgroup.zig");
const sysctl = @import("sysctl.zig");
const systemd = @import("systemd.zig");
const init = @import("init.zig");
const process = @import("process.zig");
const runconfig = @import("config.zig");
const state = @import("state.zig");
const hook_runner = @import("hooks.zig");
const sync = @import("sync.zig");
const terminal = @import("terminal.zig");
const exec_process = @import("exec.zig");

pub const RuntimeConfig = struct {
    /// Borrowed by helpers and hooks only. Never saved in container state.
    host_env: std.process.Environ = .empty,
    preserve_fds: u32 = 0,
    // Host path relative to the caller, independent of the OCI bundle.
    pid_file: ?[]const u8 = null,
    pidfd_socket: ?[]const u8 = null,
    no_pivot: bool = false,
    // run only. Detached runs retain state for explicit deletion.
    detach: bool = false,
    keep: bool = false,
    container_id: []const u8,
    cgroup_manager: cgroup.Manager = .auto,
    cgroup_parent: []const u8 = "/sys/fs/cgroup/thorcon",

    // Borrowed: the caller retains ownership and deinitializes it.
    spec: runconfig.Config,

    // Optional OCI PTY master recipient. The caller must start a
    // console manager listening at this host AF_UNIX socket first.
    console_socket: ?[]const u8 = null,
    console_size: ?terminal.WindowSize = null,

    state_root: []const u8 = state.default_root,
    create_timeout_ms: u32 = sync.default_create_timeout_ms,
    start_timeout_ms: u32 = sync.default_start_timeout_ms,
};

pub const ContainerInfo = struct {
    id: []const u8,
    pid: u32,
    status: state.Status,
    bundle: []const u8,
    created_at: ?i64 = null,

    fn deinit(self: ContainerInfo, allocator: std.mem.Allocator) void {
        allocator.free(self.id);
        allocator.free(self.bundle);
    }
};

pub const RuntimeError = error{
    CgroupCreationFailed,
    CgroupConfigurationFailed,
    NamespaceCreationFailed,
    CgroupAttachFailed,
    WaitFailed,
    PipeFailed,
    ChildReleaseFailed,
    MonitorFailed,
    InvalidContainerState,
    InvalidConfiguration,
    OomScoreAdjFailed,
    UnsupportedNamespace,
    MountNamespaceNotIsolated,
    PidNamespaceNotIsolated,
    HostNamespaceChanged,
    ConsoleSocketRequired,
    LogSetupFailed,
    PidFileFailed,
    ContainerInitializationFailed,
    ContainerExecutionFailed,
    CleanupFailed,
    CgroupBusy,
    SignalFailed,
    InvalidSignal,
    ProcessNotFound,
    PidfdUnavailable,
    StartOutcomeUnknown,
};

pub const CollectError = error{
    InvalidStateRoot,
    InsecureStateDirectory,
    OpenStateFailed,
    ReadDirectoryFailed,
};

const pending_name = "start.pending";
const log_name = "container.log";
const Mode = enum { create, foreground, detached };

// ------------------------------------------------------------------
// Public lifecycle API.
// The inferred error sets preserve errors returned by state/sync/config,
// including allocation and JSON errors, rather than hiding diagnostics.
// ------------------------------------------------------------------

pub const ExecConfig = exec_process.ExecConfig;

/// Run an additional foreground command in an already-running container.
/// This does not change the recorded PID 1 or its OCI lifecycle state.
pub fn exec(allocator: std.mem.Allocator, config: ExecConfig) !u8 {
    logger.lifecycle("exec in", config.container_id);

    return exec_process.run(allocator, config);
}

pub fn create(allocator: std.mem.Allocator, config: RuntimeConfig) !void {
    logger.lifecycle("create", config.container_id);

    return launchDetached(allocator, config, .create);
}

fn launchDetached(allocator: std.mem.Allocator, config: RuntimeConfig, mode: Mode) !void {
    const launch = try validateLaunch(config, mode);
    var dir = try state.StateDir.reserve(
        allocator,
        config.state_root,
        config.container_id,
    );
    defer dir.deinit();

    _ = try launchLocked(allocator, config, launch, &dir, mode, null);
}

pub fn update(allocator: std.mem.Allocator, root: []const u8, id: []const u8, limits: cgroup.Update) !void {
    logger.lifecycle("update", id);

    try limits.validate();
    var dir = try state.StateDir.open(allocator, root, id);

    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();

    const rec = &parsed.value;

    if (rec.status != .created and rec.status != .running and rec.status != .paused)
        return error.ContainerNotRunning;

    const path = rec.cgroup_path orelse return error.ManagedCgroupRequired;
    const fd = try cgroup.openVerified(allocator, path, rec.id, rec.cgroup_inode, rec.pid);

    defer _ = std.os.linux.close(fd);

    if (try rec.refresh())
        return error.ContainerNotRunning;

    try limits.apply(allocator, fd);
}

pub fn pause(allocator: std.mem.Allocator, root: []const u8, id: []const u8) !void {
    logger.lifecycle("pause", id);

    try setPaused(allocator, root, id, true);
}

pub fn @"resume"(allocator: std.mem.Allocator, root: []const u8, id: []const u8) !void {
    logger.lifecycle("resume", id);

    try setPaused(allocator, root, id, false);
}

fn setPaused(allocator: std.mem.Allocator, root: []const u8, id: []const u8, paused: bool) !void {
    var dir = try state.StateDir.open(allocator, root, id);

    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();

    const rec = &parsed.value;

    if (rec.status != .running and rec.status != .paused)
        return error.ContainerNotRunning;

    const path = rec.cgroup_path orelse return error.RootlessCgroupUnsupported;
    const fd = try cgroup.openVerified(allocator, path, rec.id, rec.cgroup_inode, rec.pid);

    defer _ = std.os.linux.close(fd);

    if (try rec.refresh())
        return error.ContainerNotRunning;

    // Remember the local request separately from the effective frozen state,
    // which can also reflect an ancestor cgroup.
    const before = try cgroup.freezeRequested(fd);

    if (before != paused)
        try cgroup.requestFreeze(fd, paused);

    errdefer if (before != paused) {
        cgroup.requestFreeze(fd, before) catch |err|
            std.log.err("restore cgroup.freeze: {s}", .{@errorName(err)});
    };
    try cgroup.waitFrozen(fd, paused, 5000);

    if (try rec.refresh())
        return error.ContainerNotRunning;

    rec.status = if (paused) .paused else .running;
    try dir.save(rec);
}

pub fn start(allocator: std.mem.Allocator, root_dir: []const u8, container_id: []const u8) !void {
    return startAt(allocator, root_dir, container_id, sync.default_start_timeout_ms);
}

pub fn startAt(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
    timeout_ms: u32,
) !void {
    return startAtWithEnv(allocator, state_root, container_id, timeout_ms, .empty);
}

pub fn startWithEnv(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
    host_env: std.process.Environ,
) !void {
    return startAtWithEnv(allocator, state_root, container_id, sync.default_start_timeout_ms, host_env);
}

pub fn startAtWithEnv(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
    timeout_ms: u32,
    host_env: std.process.Environ,
) !void {
    logger.lifecycle("start", container_id);

    var dir = try state.StateDir.open(allocator, state_root, container_id);

    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();
    try startLocked(allocator, &dir, &parsed.value, timeout_ms, host_env);
}

pub fn run(allocator: std.mem.Allocator, config: RuntimeConfig) !u8 {
    logger.lifecycle("run", config.container_id);

    if (config.detach) {
        try launchDetached(allocator, config, .detached);

        return 0;
    }

    const launch = try validateLaunch(config, .foreground);

    // Block monitoring signals before spawning the child.
    var mon = monitor.Monitor.init() catch |err| {
        return reported("monitor initialization", err, error.MonitorFailed);
    };
    defer mon.deinit();

    var dir = try state.StateDir.reserve(
        allocator,
        config.state_root,
        config.container_id,
    );
    defer dir.deinit();

    // Combined create + start, serialized under a single state lock.
    const pid = try launchLocked(allocator, config, launch, &dir, .foreground, &mon);

    var reaped = false;

    defer {
        if (!reaped) {
            if (cancelChild(pid)) {
                finishForeground(allocator, &dir, null, false, config.host_env) catch |err| {
                    std.log.err("foreground rollback failed: {s}", .{@errorName(err)});
                };
            }
        }
    }

    // Release the lock while waiting so state/kill can run concurrently.
    // Keep our original directory FD, so a deleted/recreated ID cannot
    // cause this instance to update the replacement container's state.
    try unlockDir(dir.fd);

    var owned: ?c_int = pid;
    var out: std.os.linux.fd_t = -1;
    var errout: std.os.linux.fd_t = -1;
    const code = (if (mon.handoff >= 0)
        monitor.superviseTty(pid, &owned, &mon, &out, &errout, &mon.handoff, true, true)
    else
        mon.wait(pid)) catch |err| {
        return reported("container wait", err, error.MonitorFailed);
    };
    reaped = true;

    finishForeground(allocator, &dir, code, config.keep, config.host_env) catch |err| {
        // Do not replace the workload's exit code with a cleanup error.
        // If cleanup failed, stopped state is retained for delete.
        std.log.err("container cleanup failed: {s}", .{@errorName(err)});
    };

    std.log.debug("container {s} exited with code {d}", .{ config.container_id, code });

    return code;
}

pub fn queryState(allocator: std.mem.Allocator, root_dir: []const u8, container_id: []const u8) ![]u8 {
    return queryStateAt(allocator, root_dir, container_id);
}

pub fn queryStateAt(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
) ![]u8 {
    var dir = try state.StateDir.open(allocator, state_root, container_id);

    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();

    return parsed.value.json(allocator); // caller frees result
}

// Only signal a live created/running container. A pidfd avoids signaling
// an unrelated process if a numeric PID is recycled after validation.
pub fn kill(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    container_id: []const u8,
    signal_number: c_int,
) !void {
    return killAt(allocator, root_dir, container_id, signal_number);
}

pub fn killAt(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
    signal_number: c_int,
) !void {
    logger.lifecycle("signal", container_id);

    if (signal_number <= 0 or signal_number >= std.os.linux.NSIG)
        return error.InvalidSignal;

    var dir = try state.StateDir.open(allocator, state_root, container_id);

    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();
    try signalLocked(&dir, &parsed.value, signal_number, false);
}

fn signalLocked(dir: *state.StateDir, rec: *state.Record, signal_number: c_int, wait: bool) !void {
    if (rec.status != .created and rec.status != .running and rec.status != .paused)
        return error.InvalidContainerState;

    const opened = std.os.linux.pidfd_open(@intCast(rec.pid), 0);

    switch (std.os.linux.errno(opened)) {
        .SUCCESS => {},
        .NOSYS => return error.PidfdUnavailable,
        .SRCH => return error.ProcessNotFound,
        else => |err| return errnoReported("pidfd_open", err, error.SignalFailed),
    }

    const pidfd: std.os.linux.fd_t = @intCast(opened);

    defer _ = std.os.linux.close(pidfd);

    // Revalidate identity after obtaining the stable handle.
    if (try rec.refresh()) {
        try dir.save(rec);

        return error.ProcessNotFound;
    }

    const rc = std.os.linux.pidfd_send_signal(pidfd, @fromBackingInt(@intCast(signal_number)), null, 0);

    switch (std.os.linux.errno(rc)) {
        .SUCCESS => {},
        .NOSYS => return error.PidfdUnavailable,
        .SRCH => return error.ProcessNotFound,
        else => |err| return errnoReported("pidfd_send_signal", err, error.SignalFailed),
    }

    if (wait) {
        // Detached init is not our child. Wait on the same verified pidfd.
        var event = std.os.linux.pollfd{ .fd = pidfd, .events = std.os.linux.POLL.IN };
        const result = std.os.linux.poll(@ptrCast(&event), 1, 5000);

        const poll_err = std.os.linux.errno(result);
        if (poll_err != .SUCCESS) return errnoReported("poll pidfd", poll_err, error.SignalFailed);

        if (result == 0)
            return error.ContainerStopTimeout;

        if (event.revents & (std.os.linux.POLL.IN | std.os.linux.POLL.HUP) == 0)
            return error.SignalFailed;
    }
}

// Deliberately stopped-only: do not kill live containers implicitly.
pub fn delete(allocator: std.mem.Allocator, root_dir: []const u8, container_id: []const u8) !void {
    return deleteAt(allocator, root_dir, container_id);
}

pub fn deleteAt(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
) !void {
    return deleteWithForce(allocator, state_root, container_id, false);
}

pub fn deleteWithForce(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
    force: bool,
) !void {
    return deleteWithEnv(allocator, state_root, container_id, force, .empty);
}

pub fn deleteWithEnv(
    allocator: std.mem.Allocator,
    state_root: []const u8,
    container_id: []const u8,
    force: bool,
    host_env: std.process.Environ,
) !void {
    logger.lifecycle("delete", container_id);

    var dir = state.StateDir.open(allocator, state_root, container_id) catch |err| {
        if (force and err == error.ContainerNotFound) return;

        return err;
    };
    defer dir.deinit();

    var parsed = try dir.loadFresh();

    defer parsed.deinit();

    // Keep the state lock across signal, exit confirmation and removal.
    if (force and parsed.value.status != .stopped) {
        signalLocked(&dir, &parsed.value, @backingInt(std.os.linux.SIG.KILL), true) catch |err| switch (err) {
            error.ProcessNotFound => {},
            else => return err,
        };

        if (try parsed.value.refresh())
            try dir.save(&parsed.value);
    }

    try deleteLocked(allocator, &dir, &parsed.value, host_env);
}

pub fn freeRows(allocator: std.mem.Allocator, rows: []ContainerInfo) void {
    for (rows) |row| row.deinit(allocator);
    allocator.free(rows);
}

pub fn collect(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
) ![]ContainerInfo {
    var rows: std.ArrayList(ContainerInfo) = .empty;

    errdefer {
        for (rows.items) |row| row.deinit(allocator);
        rows.deinit(allocator);
    }

    if (root_dir.len == 0 or root_dir[0] != '/' or
        std.mem.indexOfScalar(u8, root_dir, 0) != null)
    {
        return error.InvalidStateRoot;
    }

    const clean_root = std.mem.trimEnd(u8, root_dir, "/");

    if (clean_root.len == 0)
        return error.InvalidStateRoot;

    const root_z = try allocator.dupeSentinel(u8, clean_root, 0);

    defer allocator.free(root_z);

    const opened = std.os.linux.open(root_z.ptr, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);

    switch (std.os.linux.errno(opened)) {
        .SUCCESS => {},
        .NOENT => return rows.toOwnedSlice(allocator),
        else => |err| return collectFailed("open state root", err, error.OpenStateFailed),
    }
    const root_fd: std.os.linux.fd_t = @intCast(opened);

    defer _ = std.os.linux.close(root_fd);

    // Match StateDir.open()'s private root ownership policy.
    var root_stat: sys.Stat = undefined;

    const stat_err = statFd(root_fd, &root_stat);
    if (stat_err != .SUCCESS) return collectFailed("fstat state root", stat_err, error.OpenStateFailed);

    if (root_stat.uid != std.os.linux.geteuid() or
        (root_stat.mode & 0o077) != 0)
    {
        return error.InsecureStateDirectory;
    }

    var entries: sys.DirIterator = .{ .fd = root_fd };
    while (entries.next() catch return collectFailed("getdents64 state root", entries.last_error, error.ReadDirectoryFailed)) |name_z| {
        const id = std.mem.span(name_z);

        // Skip "." / ".." and any name that isn't a valid Thorcon ID.
        state.validateId(id) catch continue;

        // Do not rely on d_type (which may be DT_UNKNOWN). Never follow
        // symlinks, and ignore ordinary files under the runtime root.
        var info: sys.Stat = undefined;

        switch (std.os.linux.errno(std.os.linux.statx(root_fd, name_z, std.os.linux.AT.SYMLINK_NOFOLLOW | std.os.linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info))) {
            .SUCCESS => {},
            .NOENT => continue,
            else => |err| return collectFailed("fstatat container directory", err, error.ReadDirectoryFailed),
        }

        if (!std.os.linux.S.ISDIR(info.mode))
            continue;

        if (try readContainer(allocator, clean_root, id)) |row| {
            rows.append(allocator, row) catch |err| {
                row.deinit(allocator);

                return err;
            };
        }
    }

    // Stable output regardless of filesystem enumeration order.
    std.mem.sort(ContainerInfo, rows.items, {}, lessThan);

    return rows.toOwnedSlice(allocator);
}

fn readContainer(
    allocator: std.mem.Allocator,
    root_dir: []const u8,
    id: []const u8,
) !?ContainerInfo {
    var dir = state.StateDir.open(allocator, root_dir, id) catch |err| switch (err) {
        error.ContainerNotFound => return null,
        else => return err,
    };
    defer dir.deinit();

    // This persists running/created -> stopped if the recorded process
    // disappeared, became a zombie, or its PID was reused.
    const parsed = dir.loadFresh() catch |err| switch (err) {
        error.StateNotReady => return null,
        else => return err,
    };
    defer parsed.deinit();

    const record = &parsed.value;
    const owned_id = try allocator.dupe(u8, record.id);

    errdefer allocator.free(owned_id);

    const owned_bundle = try allocator.dupe(u8, record.bundle);

    return .{
        .id = owned_id,
        .pid = record.pid,
        .status = record.status,
        .bundle = owned_bundle,
        .created_at = record.created_at,
    };
}

fn lessThan(_: void, a: ContainerInfo, b: ContainerInfo) bool {
    return std.mem.lessThan(u8, a.id, b.id);
}

fn collectFailed(operation: []const u8, err: std.os.linux.E, result: CollectError) CollectError {
    std.log.err("{s} failed: errno={t}", .{ operation, err });

    return result;
}

// ------------------------------------------------------------------
// Create and start internals.
// ------------------------------------------------------------------

const Launch = struct {
    scope: ?systemd.Scope = null,
    rootless: bool,
    ns: namespace.NamespaceConfig,
    manager: cgroup.Manager,
    limits: cgroup.ResourceConfig,
    capabilities: @import("capabilities.zig").Sets,

    fn canInheritCgroup(self: *const Launch, requested: cgroup.Manager) bool {
        return self.rootless and requested == .auto and self.scope == null and !self.limits.hasLimits();
    }
};

fn validateLaunch(config: RuntimeConfig, mode: Mode) !Launch {
    try process.validatePreservedFds(config.preserve_fds);
    const launch = try validateConfig(config, mode);

    if (!launch.ns.new_user and launch.ns.join.get(.User) == null and std.os.linux.geteuid() != 0)
        return error.UserNamespaceRequired;

    return launch;
}

fn isVirtualMount(kind: []const u8, destination: []const u8) bool {
    const virtual = [_][2][]const u8{
        .{ "proc", "/proc" },
        .{ "sysfs", "/sys" },
        .{ "tmpfs", "/dev" },
        .{ "devpts", "/dev/pts" },
        .{ "tmpfs", "/dev/shm" },
        .{ "mqueue", "/dev/mqueue" },
        .{ "cgroup", "/sys/fs/cgroup" },
        .{ "cgroup2", "/sys/fs/cgroup" },
    };

    for (virtual) |entry| {
        if (std.mem.eql(u8, kind, entry[0]) and std.mem.eql(u8, destination, entry[1]))
            return true;
    }

    return false;
}

fn validateConfig(config: RuntimeConfig, mode: Mode) !Launch {
    const uid = std.os.linux.geteuid();

    return validateConfigFor(config, mode, if (uid != 0) .unprivileged else if (try idmap.rootlessUid() != null) .mapped_root else .host_root);
}

const Caller = enum { host_root, mapped_root, unprivileged };

fn validateConfigFor(config: RuntimeConfig, mode: Mode, caller: Caller) !Launch {
    try state.validateId(config.container_id);
    _ = try state.Record.init(config.container_id, config.spec.bundle_path);

    if (config.pidfd_socket) |path|
        try terminal.validatePidfdSocket(path);

    if (config.pid_file) |path| {
        if (path.len == 0)
            return error.InvalidConfiguration;

        try runconfig.validateString(path);
    }

    if (config.cgroup_parent.len == 0 or config.cgroup_parent[0] != '/' or
        std.mem.indexOfScalar(u8, config.cgroup_parent, 0) != null)
        return error.InvalidConfiguration;

    if (config.create_timeout_ms == 0 or config.start_timeout_ms == 0)
        return error.InvalidConfiguration;

    // Ensure the persistent AF_UNIX pathname fits Linux sun_path.
    const root = std.mem.trimEnd(u8, config.state_root, "/");

    if (root.len == 0 or root[0] != '/' or
        std.mem.indexOfScalar(u8, root, 0) != null or
        root.len + config.container_id.len + sync.socket_name.len + 2 >= 108)
        return error.InvalidConfiguration;

    const oci = config.spec.spec();

    if (mode != .create and oci.process == null)
        return error.MissingProcess;

    var ns = namespace.NamespaceConfig{
        .host_env = config.host_env,
        .new_uts = false,
        .new_ipc = false,
        .new_mount = false,
        .new_pid = false,
    };
    var seen = std.enums.EnumSet(ocispec.runtime.LinuxNamespaceType).empty;

    if (oci.linux) |linux| {
        for (linux.namespaces orelse &.{}) |entry| {
            if (seen.contains(entry.type)) {
                if (entry.type == .Time)
                    return error.DuplicateTimeNamespace;

                return error.DuplicateNamespace;
            }
            seen.insert(entry.type);

            if (entry.path) |path| {
                try namespace.validatePath(path);
                ns.join.set(entry.type, path);

                continue;
            }

            switch (entry.type) {
                .Mount => ns.new_mount = true,
                .Pid => ns.new_pid = true,
                .Network => ns.new_network = true,
                .Ipc => ns.new_ipc = true,
                .Cgroup => ns.new_cgroup = true,
                .User => ns.new_user = true,
                .Uts => ns.new_uts = true,
                .Time => ns.time = try namespace.TimeNamespace.parse(linux.timeOffsets),
            }
        }

        if (linux.timeOffsets != null and ns.time == null)
            return error.TimeNamespaceRequired;
    }

    // Inherited and joined mount namespaces share a mount table. Only a
    // process-local chroot is safe here. Never mount over host paths.
    if (!ns.new_mount) {
        if (runconfig.deviceNodes(oci).len != 0 or runconfig.rootfsPropagation(oci) != null or runconfig.maskedPaths(oci).len != 0 or
            runconfig.readonlyPaths(oci).len != 0 or (!seen.contains(.Mount) and config.spec.terminal()))
            return error.MountNamespaceRequired;

        if (oci.mounts) |mounts| {
            for (mounts) |mount| {
                const kind = mount.type orelse return error.MountNamespaceRequired;

                if (!isVirtualMount(kind, mount.destination))
                    return error.MountNamespaceRequired;
            }

            if (mounts.len != 0)
                std.log.warn("shared mount namespace, skipping standard virtual mounts", .{});
        }
    }

    if (ns.new_uts) {
        ns.hostname = config.spec.hostname() orelse "thorcon";
        ns.domainname = config.spec.domainname();
    } else if (config.spec.hostname() != null or config.spec.domainname() != null) {
        if (ns.join.get(.Uts) == null)
            return error.UnsupportedNamespace;

        std.log.warn("preserving hostname and domain name of joined UTS namespace", .{});
    }

    if (oci.linux) |linux|
        try sysctl.configure(linux.sysctl, &ns);

    // Detached terminal mode needs an independent receiver to retain
    // the PTY master after the create CLI exits.
    if (config.console_socket) |path| {
        if (!config.spec.terminal())
            return error.InvalidConfiguration;

        try terminal.validateSocketPath(path);
    } else if (mode != .foreground and config.spec.terminal()) {
        return error.ConsoleSocketRequired;
    }

    if (config.console_size != null and config.console_socket == null)
        return error.InvalidConfiguration;

    // Mapped root already has a user namespace and can install nested mappings.
    const needs_mapping = caller == .unprivileged and (ns.new_user or ns.join.get(.User) != null);
    const rootless = caller == .mapped_root or needs_mapping;
    const manager = try config.cgroup_manager.select(rootless);
    var scope: ?systemd.Scope = null;

    if (oci.linux) |linux| {
        if (ns.new_user) {
            if (linux.uidMappings) |entries| {
                try idmap.validateRanges(entries, if (needs_mapping) std.os.linux.geteuid() else null);
                ns.uid_map = entries;
            }

            if (linux.gidMappings) |entries| {
                try idmap.validateRanges(entries, if (needs_mapping) std.os.linux.getegid() else null);
                ns.gid_map = entries;
            }

            const creds = config.spec.credentials();

            if (!idmap.contains(ns.uid_map, creds.uid) or !idmap.contains(ns.gid_map, creds.gid))
                return error.UnsupportedRootlessCredentials;

            for (creds.additional_gids) |gid| {
                if ((needs_mapping and ns.gid_map.len <= 1) or !idmap.contains(ns.gid_map, gid))
                    return error.UnsupportedRootlessCredentials;
            }
        } else if (linux.uidMappings != null or linux.gidMappings != null) {
            return error.UnsupportedNamespace;
        }

        if (linux.cgroupsPath) |path| {
            if (manager == .none)
                return error.RootlessCgroupUnsupported;

            if (manager == .systemd) {
                scope = systemd.Scope.parse(path) catch |err| {
                    if (rootless)
                        return error.RootlessCgroupUnsupported;

                    return err;
                };
            }
        }

        if (manager == .none) {
            if (linux.resources) |resources| {
                inline for (@typeInfo(@TypeOf(resources)).@"struct".field_names) |name| {
                    if (@field(resources, name) != null) {
                        std.log.warn("none mode cannot enforce linux.resources.{s}", .{name});

                        return error.RootlessCgroupUnsupported;
                    }
                }
            }
        }

        if (manager == .cgroupfs and !rootless) {
            var buf: [4095]u8 = undefined;

            _ = try cgroup.resolvePath(&buf, config.cgroup_parent, config.container_id, linux.cgroupsPath);
        }
    }

    // Prevent host-only descriptors from accidentally occupying 0/1/2.
    for ([_]std.os.linux.fd_t{ 0, 1, 2 }) |fd| {
        if (std.os.linux.errno(std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0)) != .SUCCESS)
            return error.LogSetupFailed;
    }

    return .{
        .ns = ns,
        .scope = scope,
        .rootless = rootless,
        .manager = manager,
        .limits = try config.spec.cgroupLimits(),
        .capabilities = try @import("capabilities.zig").Sets.fromSpec(if (oci.process) |proc| proc.capabilities else null),
    };
}

fn launchLocked(
    allocator: std.mem.Allocator,
    config: RuntimeConfig,
    launch: Launch,
    dir: *state.StateDir,
    mode: Mode,
    mon: ?*monitor.Monitor,
) !c_int {
    var rec = try state.Record.init(config.container_id, config.spec.bundle_path);

    defer if (rec.seccomp) |filter| allocator.free(filter.instructions);

    const spec = config.spec.spec();
    const runtime_hooks: hook_runner.RuntimeCreate = if (spec.hooks) |h| .{
        .host_env = config.host_env,
        .prestart = h.prestart orelse &.{},
        .create_runtime = h.create_runtime orelse &.{},
    } else .{};
    // Rollback can delete the container before init reaches the created state.
    rec.poststop = if (spec.hooks) |h| h.poststop orelse &.{} else &.{};
    rec.poststart = if (spec.hooks) |h|
        h.poststart orelse &.{}
    else
        &.{};

    if (rec.poststart.len != 0 or rec.poststop.len != 0) {
        rec.ociVersion = spec.ociVersion;
        rec.annotations = spec.annotations;
    }
    rec.capabilities = launch.capabilities;
    rec.no_new_privileges = config.spec.noNewPrivileges();

    if (config.spec.spec().process) |proc|
        rec.rlimits = proc.rlimits orelse &.{};

    const manager = launch.manager;
    const ns_config = launch.ns;
    const joined_user = ns_config.join.get(.User) != null;
    const rootless = launch.rootless;

    rec.joined_pid = !ns_config.new_pid;
    rec.joined_user = joined_user;
    rec.new_user = ns_config.new_user;
    const limits = launch.limits;

    rec.cgroup_manager = manager;

    // The optional cgroup lives until rollback has completed.
    var cg_opt: ?cgroup.Cgroup = null;

    defer if (cg_opt) |*cg| cg.deinit();

    var child_pid: ?c_int = null;
    var keep = false;

    defer {
        if (!keep) {
            const stopped = if (child_pid) |pid|
                cancelChild(pid)
            else
                true;

            if (stopped) {
                rec.markStopped(null);

                if (cg_opt) |*cg| {
                    if (cg.destroy()) |_| {
                        rec.cgroup_path = null;
                        rec.cgroup_inode = null;
                    } else |err| {
                        std.log.err("cgroup rollback failed: {s}", .{@errorName(err)});
                    }
                }
                // Persist stopped state so a failed cleanup can be retried.
                dir.save(&rec) catch |err| {
                    std.log.err("cannot save rollback state: {s}", .{@errorName(err)});
                };

                if (rec.cgroup_path == null) {
                    deleteLocked(allocator, dir, &rec, config.host_env) catch |err| {
                        std.log.err("state rollback failed: {s}", .{@errorName(err)});
                    };
                }
            } else {
                std.log.err("cannot confirm child termination; retaining resources for recovery", .{});
            }
        }
    }

    if (spec.linux) |settings| {
        if (settings.seccomp) |profile|
            rec.seccomp = try @import("seccomp.zig").compile(allocator, profile);
    }

    try dir.save(&rec);

    if (manager == .cgroupfs) {
        const configured = if (config.spec.spec().linux) |linux|
            linux.cgroupsPath
        else
            null;

        var buf: [4095]u8 = undefined;
        var base_buf: [4096]u8 = undefined;
        const base = if (rootless)
            try cgroup.delegatedParent(&base_buf, limits)
        else
            null;

        const path = if (base) |delegation|
            try cgroup.resolveDelegated(&buf, delegation, config.container_id, configured)
        else
            try cgroup.resolvePath(&buf, config.cgroup_parent, config.container_id, configured);

        const parent = std.fs.path.dirname(path) orelse return error.InvalidCgroupPath;

        if (base) |delegation|
            try cgroup.prepareSubtree(delegation, parent, limits)
        else
            try cgroup.prepareParent(parent, limits);

        cg_opt = cgroup.create(allocator, parent, std.fs.path.basename(path)) catch |err|
            return reported("cgroup creation", err, error.CgroupCreationFailed);
        const cg = &cg_opt.?;

        rec.cgroup_path = cg.path;
        const opened = std.os.linux.openat(cg.parent_fd, cg.container_id.ptr, .{ .DIRECTORY = true, .CLOEXEC = true, .NOFOLLOW = true }, 0);

        if (std.os.linux.errno(opened) != .SUCCESS)
            return error.CgroupCreationFailed;
        const fd: std.os.linux.fd_t = @intCast(opened);
        defer _ = std.os.linux.close(fd);
        rec.cgroup_inode = try cgroup.directoryInode(fd);
        try dir.save(&rec);
        cg.configureControls(limits) catch |err|
            return reported("cgroup resource limits", err, error.CgroupConfigurationFailed);
    }

    const socket_path = try dir.filePath(sync.socket_name);

    defer allocator.free(socket_path);

    var gate = try sync.StartGate.create(socket_path);

    defer gate.deinit();

    var ready = try sync.ReadyPair.init();

    defer ready.deinit();

    // Preserve namespace.createPaused(read_fd, write_fd)'s contract.
    // A Unix socketpair behaves like a pipe for read(), but send() with
    // MSG_NOSIGNAL avoids SIGPIPE if the child exits before release.
    var release: [2]std.os.linux.fd_t = undefined;

    const pair_err = std.os.linux.errno(std.os.linux.socketpair(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM | std.os.linux.SOCK.CLOEXEC, 0, &release));
    if (pair_err != .SUCCESS) return errnoReported("cgroup release socketpair", pair_err, error.PipeFailed);

    defer closeFd(&release[0]);
    defer closeFd(&release[1]);

    // Detached create cannot retain the invoking CLI's terminal/stdio.
    var log_fd: std.os.linux.fd_t = -1;

    defer closeFd(&log_fd);

    var null_fd: std.os.linux.fd_t = -1;

    defer closeFd(&null_fd);

    if (mode != .foreground) {
        log_fd = try checkedFd(std.os.linux.openat(dir.fd, log_name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, @as(std.os.linux.mode_t, 0o600)), "open container log", error.LogSetupFailed);

        null_fd = try checkedFd(std.os.linux.open("/dev/null", .{ .CLOEXEC = true }, 0), "open /dev/null", error.LogSetupFailed);
    }

    // Connect to the console manager in the host mount namespace.
    // The child inherits the connected socket, allocates its private
    // PTY after rootfs setup, and sends the master using SCM_RIGHTS.
    var console: ?terminal.ChildConsole = null;

    defer if (console) |*con| con.deinit();

    if (config.console_socket) |path| {
        console = try terminal.ChildConsole.connect(
            path,
            config.console_size orelse .{},
            config.create_timeout_ms,
        );
    } else if (mode == .foreground and config.spec.terminal()) {
        // The child creates its PTY in the container's private devpts.
        // Only the monitor retains the receiving end of this socketpair.
        var pair: [2]std.os.linux.fd_t = undefined;

        if (std.os.linux.errno(std.os.linux.socketpair(std.os.linux.AF.UNIX, std.os.linux.SOCK.SEQPACKET | std.os.linux.SOCK.CLOEXEC | std.os.linux.SOCK.NONBLOCK, 0, &pair)) != .SUCCESS)
            return error.SocketFailed;

        mon.?.handoff = pair[0];
        console = .{
            .fd = pair[1],
            .size = terminal.hostWindowSize(),
            .timeout_ms = config.create_timeout_ms,
        };
    }

    // Save the original host mount namespace identity. Check after clone,
    // before release: rootfs setup must never run in the runtime namespace.
    const host_mount = try namespaceIdentity("/proc/self/ns/mnt");
    const shared_mount = ns_config.join.get(.Mount) != null;
    const expected_root = if (shared_mount)
        try namespaceIdentity(config.spec.rootfs_path)
    else
        null;

    const host_pts = if (shared_mount and console != null)
        try terminal.hostDevptsDevice()
    else
        null;

    const container_hooks: []const ocispec.runtime.Hook = if (spec.hooks) |h|
        h.create_container orelse &.{}
    else
        &.{};

    const files = try hook_runner.openFiles(allocator, container_hooks);

    defer hook_runner.closeFiles(allocator, files, files.len);

    var input = rec.ociState();

    input.ociVersion = spec.ociVersion;
    input.annotations = spec.annotations;
    const stage: ?hook_runner.Container = if (container_hooks.len == 0) null else .{
        .list = container_hooks,
        .files = files,
        .input = input,
        .ready = &ready,
        .host_env = config.host_env,
    };

    const settings = if (spec.linux) |linux| linux.sysctl else null;
    var sysctl_proc = try sysctl.openProc(settings);

    defer closeFd(&sysctl_proc);

    // The launcher still has privileges over the source filesystem here.
    const mounts = config.spec.mounts;
    defer for (mounts) |*m| {
        if (m.idmap_mode != .none)
            closeFd(&m.tree);
    };

    for (mounts) |*m| {
        if (m.idmap_mode == .none)
            continue;
        const userns = if (m.uid_mappings.len != 0)
            try namespace.mountUserNamespace(m.uid_mappings, m.gid_mappings)
        else if (ns_config.new_user)
            try namespace.mountUserNamespace(ns_config.uid_map, ns_config.gid_map)
        else if (ns_config.join.get(.User)) |path| blk: {
            const fd = std.os.linux.open(try allocator.dupeSentinel(u8, path, 0), .{ .CLOEXEC = true }, 0);

            if (std.os.linux.errno(fd) != .SUCCESS)
                return error.UserNamespaceFailed;

            break :blk @as(std.os.linux.fd_t, @intCast(fd));
        } else return error.MissingMountMapping;

        defer _ = std.os.linux.close(userns);

        try @import("rootfs.zig").cloneMapped(m, userns);
    }

    const result = namespace.createPaused(ns_config, release[0], release[1]) catch |err|
        return reported("namespace creation", err, error.NamespaceCreationFailed);

    switch (result) {
        .child => |child| {
            // createPaused already owns/closes both release descriptors.
            if (mon) |m| m.closeInChild();
            dir.closeInChild();
            ready.childCloseParent();

            if (cg_opt) |cg| _ = std.os.linux.close(cg.parent_fd);

            // Preserve detached setup diagnostics in container.log.
            // init.prepare() will replace these descriptors with the PTY
            // slave if a console was requested.
            if (mode != .foreground) {
                if (std.os.linux.getsid(0) != std.os.linux.getpid() and std.os.linux.errno(std.os.linux.setsid()) != .SUCCESS)
                    childError(&ready, "setsid", 102);

                // Keep explicit file redirection for create callers that
                // collect workload output after the start command returns.
                var stdout_stat: sys.Stat = undefined;
                const redirected = mode == .create and statFd(1, &stdout_stat) == .SUCCESS and
                    std.os.linux.S.ISREG(stdout_stat.mode);

                if (std.os.linux.errno(std.os.linux.dup2(null_fd, 0)) != .SUCCESS or (!redirected and std.os.linux.errno(std.os.linux.dup2(log_fd, 1)) != .SUCCESS) or
                    std.os.linux.errno(std.os.linux.dup2(log_fd, 2)) != .SUCCESS)
                    childError(&ready, "redirect stdio", 103);
                closeFd(&null_fd);
                closeFd(&log_fd);
            }

            if (sysctl_proc >= 0) {
                sysctl.apply(sysctl_proc, settings.?) catch childError(&ready, "sysctl", 107);
                closeFd(&sysctl_proc);
            }

            if (stage) |container| {
                if (!ns_config.new_mount)
                    container.invoke() catch childError(&ready, "createContainer", 106);
            } else if (runtime_hooks.enabled()) {
                _ = ready.waitForHooks() catch std.os.linux.exit_group(125);
            }

            if (expected_root) |root| {
                const actual = namespaceIdentity("/") catch childError(&ready, "joined root", 105);

                if (!sameNamespace(root, actual)) {
                    // A joined namespace may still expose the bundle under its original path.
                    if (std.os.linux.errno(std.os.linux.chroot(config.spec.rootfs_path)) != .SUCCESS or std.os.linux.errno(std.os.linux.chdir("/")) != .SUCCESS)
                        childError(&ready, "select joined root", 105);

                    const selected = namespaceIdentity("/") catch childError(&ready, "verify joined root", 105);

                    if (!sameNamespace(root, selected))
                        childError(&ready, "joined root does not match OCI root", 105);
                }
            }

            const init_config = init.InitConfig{
                .scheduler = if (spec.process) |proc|
                    proc.scheduler
                else
                    null,
                .io_priority = if (spec.process) |proc|
                    proc.ioPriority
                else
                    null,
                .container_hooks = if (ns_config.new_mount)
                    stage
                else
                    null,
                .rootfs_path = config.spec.rootfs_path,
                .no_pivot = config.no_pivot,
                .mounts = config.spec.mounts,
                .device_nodes = runconfig.deviceNodes(spec),
                .propagation = runconfig.rootfsPropagation(config.spec.spec()) orelse .Private,
                .masked_paths = runconfig.maskedPaths(config.spec.spec()),
                .readonly_paths = runconfig.readonlyPaths(config.spec.spec()),
                .readonly = config.spec.readonlyRootfs(),
                .process = if (config.spec.spec().process != null) .{
                    .descriptors_protected = rec.seccomp != null and !rec.no_new_privileges,
                    .late_seccomp = if (rec.no_new_privileges)
                        rec.seccomp
                    else
                        null,
                    .preserve_fds = config.preserve_fds,
                    .path = config.spec.process_path,
                    .argv = config.spec.argv,
                    .envp = config.spec.envp,
                    .cwd = config.spec.cwd,
                } else null,
                .credentials = config.spec.credentials(),
                .rlimits = rec.rlimits,
                .capabilities = launch.capabilities,
                .seccomp = rec.seccomp,
                .no_new_privileges = rec.no_new_privileges,
                .rootless = rootless or joined_user,
                .new_user = ns_config.new_user,
                .groups_locked = child.groups_locked,
                .shared_mount = shared_mount,
                .inherit_mount = !ns_config.new_mount and !shared_mount,
                .host_pts = host_pts,
                .console = if (console) |*con| con else null,
            };

            init.prepare(init_config) catch |err| {
                std.log.err("container preparation failed: {s}", .{@errorName(err)});
                childError(&ready, "container preparation", 101);
            };

            std.log.debug("Waiting for create commit", .{});

            input.pid = ready.readyAndWaitCommit(config.create_timeout_ms) catch |err| {
                std.log.err("create commit failed: {s}", .{@errorName(err)});
                std.os.linux.exit_group(125);
            };
            ready.deinit();

            var ticket = gate.waitForStart(null) catch |err| {
                std.log.err("start gate failed: {s}", .{@errorName(err)});
                std.os.linux.exit_group(125);
            };

            std.log.debug("Start command received", .{});

            const payload = init_config.process orelse {
                ticket.reportMissingProcess() catch std.os.linux.exit_group(125);
                std.os.linux.exit_group(125);
            };
            const start_hooks: []const ocispec.runtime.Hook = if (spec.hooks) |h|
                h.start_container orelse &.{}
            else
                &.{};

            if (start_hooks.len != 0) {
                input.status = .created;
                ticket.beginHooks() catch std.os.linux.exit_group(125);
                hook_runner.startContainer(start_hooks, input) catch {
                    ticket.finishHooks(false) catch {};
                    std.os.linux.exit_group(125);
                };
                ticket.finishHooks(true) catch std.os.linux.exit_group(125);
            }
            process.execAfterStart(payload, &ticket);
        },
        .parent => |pid| {
            for (mounts) |*m| {
                if (m.idmap_mode != .none)
                    closeFd(&m.tree);
            }

            // createPaused already closed the parent's read endpoint.
            release[0] = -1;
            child_pid = pid;
            ready.parentCloseChild();

            // The child has its own copy of the connected socket.
            // Never retain the console connection in the host runtime.
            if (console) |*con| con.deinit();

            gate.deinit();
            closeFd(&null_fd);
            closeFd(&log_fd);

            closeFd(&sysctl_proc);
            try verifyIsolation(pid, host_mount, ns_config);

            if (manager == .systemd) {
                var buf: [4096]u8 = undefined;
                const bus: systemd.Bus = if (rootless)
                    .user
                else
                    .system;

                const scope = systemd.delegateWithEnv(bus, pid, launch.scope, &buf, config.host_env) catch |err| fallback: {
                    // Never discard an explicit request or limits. After
                    // placement, any setup failure rolls back the launch.
                    if (err != error.UserManagerUnavailable or !launch.canInheritCgroup(config.cgroup_manager))
                        return err;

                    std.log.warn("no systemd user manager, inheriting caller cgroup", .{});
                    rec.cgroup_manager = .none;
                    break :fallback null;
                };

                if (scope) |parent| {
                    cg_opt = try cgroup.create(allocator, parent, config.container_id);
                    const cg = &cg_opt.?;

                    rec.cgroup_path = cg.path;
                    try dir.save(&rec);
                    try cg.attach(pid);
                    try cgroup.enableControllers(parent, limits);
                    try cg.configureControls(limits);
                }
            } else if (cg_opt) |*cg| {
                cg.attach(pid) catch |err|
                    return reported("cgroup attachment", err, error.CgroupAttachFailed);
            }

            // Use the host procfs while init is paused, independent of OCI mounts.
            if (config.spec.spec().process) |proc| {
                if (proc.oomScoreAdj) |score|
                    try setOomScoreAdj(pid, score);
            }

            try releaseChild(release[1]);
            closeFd(&release[1]);

            if (runtime_hooks.enabled() or stage != null) {
                try ready.waitForNamespaces(config.create_timeout_ms);
                input.pid = @intCast(pid);
                try runtime_hooks.invoke(allocator, input);
                try ready.finishHooks(pid);

                if (stage != null)
                    try ready.waitContainerHooks();
            }

            switch (try ready.waitReady(config.create_timeout_ms)) {
                .ready => {},
                .failed => |detail| {
                    std.log.err("child setup failed: stage={d}", .{detail});

                    return error.ContainerInitializationFailed;
                },
            }

            // Init needs mknod for the standard /dev nodes. At READY it is
            // blocked on COMMIT and cannot execute the workload yet.
            if (cg_opt) |*cg| {
                try cg.configureDevicesWithFallback(limits.device_rules, rootless);
            }

            try rec.markCreated(pid);
            try dir.save(&rec);

            if (config.pidfd_socket) |socket|
                try terminal.sendPidfd(socket, pid, config.create_timeout_ms);

            try ready.commit(config.create_timeout_ms, pid);
            ready.deinit();

            const pid_path = if (config.pid_file) |path|
                try allocator.dupeSentinel(u8, path, 0)
            else
                null;

            defer if (pid_path) |path| allocator.free(path);

            if (pid_path) |path|
                try writePidFile(allocator, path, pid);

            errdefer if (pid_path) |path| {
                _ = std.os.linux.unlink(path.ptr);
            };

            if (mode != .create)
                try startLocked(allocator, dir, &rec, config.start_timeout_ms, config.host_env);

            keep = true;

            return pid;
        },
    }
}

pub fn setOomScoreAdj(pid: c_int, score: i32) !void {
    var path_buf: [64]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&path_buf, "/proc/{d}/oom_score_adj", .{pid}, 0);
    const fd: std.os.linux.fd_t = try checkedFd(std.os.linux.open(path.ptr, .{ .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true }, 0), "open oom_score_adj", error.OomScoreAdjFailed);

    defer _ = std.os.linux.close(fd);

    var buf: [16]u8 = undefined;
    const value = try std.fmt.bufPrint(&buf, "{d}", .{score});

    while (true) {
        const n = std.os.linux.write(fd, value.ptr, value.len);

        switch (std.os.linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue,
            else => |err| return errnoReported("write oom_score_adj", err, error.OomScoreAdjFailed),
        }

        if (n != value.len)
            return error.OomScoreAdjFailed;

        return;
    }
}

// Podman reuses the PID file on restart. Only replace a private, caller-owned
// regular file containing a decimal PID that no longer exists.
fn replaceStalePidFile(tmp: [*:0]const u8, path: [*:0]const u8) !void {
    const opened = std.os.linux.open(path, .{ .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true, .NOCTTY = true }, 0);

    if (std.os.linux.errno(opened) != .SUCCESS)
        return error.PidFileAlreadyExists;
    const fd: std.os.linux.fd_t = @intCast(opened);
    defer _ = std.os.linux.close(fd);

    var info: sys.Stat = undefined;

    if (statFd(fd, &info) != .SUCCESS or !std.os.linux.S.ISREG(info.mode) or
        info.uid != std.os.linux.geteuid() or info.nlink != 1 or info.mode & 0o077 != 0 or
        info.size < 1 or info.size > 10 or std.os.linux.errno(std.os.linux.flock(fd, std.posix.LOCK.EX | std.posix.LOCK.NB)) != .SUCCESS)
        return error.PidFileAlreadyExists;

    var buf: [11]u8 = undefined;
    const n = std.os.linux.read(fd, @ptrCast(&buf), buf.len);

    if (n != info.size)
        return error.PidFileAlreadyExists;

    const digits = buf[0..n];

    for (digits) |ch| if (!std.ascii.isDigit(ch)) return error.PidFileAlreadyExists;
    const old_pid = std.fmt.parseInt(std.os.linux.pid_t, digits, 10) catch return error.PidFileAlreadyExists;

    if (old_pid <= 0 or std.os.linux.errno(std.os.linux.kill(old_pid, @fromBackingInt(0))) != .SRCH)
        return error.PidFileAlreadyExists;

    // Another publisher may have replaced the file before we acquired the lock.
    var current: sys.Stat = undefined;

    const stat_rc = std.os.linux.statx(
        std.os.linux.AT.FDCWD,
        path,
        std.os.linux.AT.SYMLINK_NOFOLLOW | std.os.linux.AT.NO_AUTOMOUNT,
        .BASIC_STATS,
        &current,
    );
    if (std.os.linux.errno(stat_rc) != .SUCCESS or sys.device(current) != sys.device(info) or current.ino != info.ino)
        return error.PidFileAlreadyExists;

    const rename_err = std.os.linux.errno(std.os.linux.rename(tmp, path));
    if (rename_err != .SUCCESS) return errnoReported("replace PID file", rename_err, error.PidFileFailed);
}

// Publish only a complete decimal PID from a temporary file in the same directory.
pub fn writePidFile(allocator: std.mem.Allocator, path: [:0]const u8, pid: c_int) !void {
    const tmp = try std.fmt.allocPrintSentinel(allocator, "{s}.XXXXXX", .{path}, 0);

    defer allocator.free(tmp);

    const fd: std.os.linux.fd_t = try checkedFd(sys.createTemp(tmp, .file), "create PID file", error.PidFileFailed);

    defer _ = std.os.linux.unlink(tmp.ptr);
    defer _ = std.os.linux.close(fd);

    var buf: [16]u8 = undefined;
    const digits = try std.fmt.bufPrint(&buf, "{d}", .{pid});
    const written = std.os.linux.write(fd, digits.ptr, digits.len);

    const write_err = std.os.linux.errno(written);
    if (write_err != .SUCCESS) return errnoReported("write PID file", write_err, error.PidFileFailed);

    if (written != digits.len)
        return error.PidFileFailed;

    switch (std.os.linux.errno(std.os.linux.link(tmp.ptr, path.ptr))) {
        .SUCCESS => {},
        .EXIST => return replaceStalePidFile(tmp.ptr, path.ptr),
        else => |err| return errnoReported("publish PID file", err, error.PidFileFailed),
    }
}

fn startLocked(
    allocator: std.mem.Allocator,
    dir: *state.StateDir,
    rec: *state.Record,
    timeout_ms: u32,
    host_env: std.process.Environ,
) !void {
    if (rec.status != .created)
        return error.InvalidContainerState;

    const path = try dir.filePath(sync.socket_name);

    defer allocator.free(path);

    // Persist an intent marker BEFORE attempting start. If acknowledgement
    // is lost or state saving fails after exec, do not allow a blind retry.
    const opened = std.os.linux.openat(dir.fd, pending_name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true }, @as(std.os.linux.mode_t, 0o600));

    switch (std.os.linux.errno(opened)) {
        .SUCCESS => {},
        .EXIST => return error.StartOutcomeUnknown,
        else => |err| return errnoReported("create start intent", err, error.CleanupFailed),
    }
    const intent: std.os.linux.fd_t = @intCast(opened);
    _ = std.os.linux.close(intent);

    const outcome = sync.start(path, timeout_ms) catch |err| {
        if (err != error.StartOutcomeUnknown) {
            unlinkKnown(dir.fd, pending_name) catch |cleanup_err| {
                std.log.err("start intent cleanup failed: {s}", .{@errorName(cleanup_err)});
            };
        }

        return err;
    };

    switch (outcome) {
        .exec_channel_closed => {
            // EOF is the normal close-on-exec notification. The state module
            // checks liveness again (a very short-lived workload may be stopped).
            // Capture the exec event even if a short-lived process has
            // already exited when markRunning checks its identity.
            var input = rec.ociState();

            input.status = .running;
            const poststart = rec.poststart;

            rec.poststart = &.{};
            try rec.markRunning();
            try dir.save(rec);
            try sync.removeSocket(path);
            try unlinkKnown(dir.fd, pending_name);

            if (poststart.len != 0) {
                // A runtime hook may query this container through thorcon state.
                try unlockDir(dir.fd);
                const result = hook_runner.poststartWithEnv(allocator, poststart, input, host_env);

                try lockDir(dir.fd);
                result catch |err| {
                    std.log.err("poststart failed: {s}", .{@errorName(err)});

                    if (rec.status != .stopped) {
                        signalLocked(dir, rec, @backingInt(std.os.linux.SIG.KILL), true) catch |cause| switch (cause) {
                            error.ProcessNotFound => {},
                            else => return cause,
                        };

                        if (try rec.refresh())
                            try dir.save(rec);
                    }

                    return error.PoststartHookFailed;
                };
            }
        },
        .start_hooks_failed => {
            try sync.removeSocket(path);

            return error.StartContainerHookFailed;
        },
        .missing_process => {
            try sync.removeSocket(path);

            return error.MissingProcess;
        },
        .exec_failed => |err| {
            std.log.err("execve failed: errno={d}", .{err});
            try sync.removeSocket(path);
            // The child may not yet have completed _exit; keep the intent
            // and let loadFresh/kill/delete reconcile its observed liveness.
            return error.ContainerExecutionFailed;
        },
    }
}

// ------------------------------------------------------------------
// Host-only monitoring and resource cleanup.
// ------------------------------------------------------------------

fn finishForeground(
    allocator: std.mem.Allocator,
    dir: *state.StateDir,
    exit_code: ?u8,
    keep: bool,
    host_env: std.process.Environ,
) !void {
    try lockDir(dir.fd);
    defer unlockDir(dir.fd) catch {};

    // A concurrent delete may already have removed this ORIGINAL directory.
    // Do not reopen by ID, which could resolve to a replacement container.
    var parsed = dir.load() catch |err| switch (err) {
        error.StateNotReady => return,
        else => return err,
    };
    defer parsed.deinit();
    parsed.value.markStopped(exit_code);
    try dir.save(&parsed.value);

    if (!keep)
        try deleteLocked(allocator, dir, &parsed.value, host_env);
}

fn deleteLocked(
    allocator: std.mem.Allocator,
    dir: *state.StateDir,
    rec: *state.Record,
    host_env: std.process.Environ,
) !void {
    if (rec.status != .stopped)
        return error.InvalidContainerState;

    if (rec.cgroup_path) |path| {
        try removeCgroup(allocator, path, rec.id, rec.cgroup_inode);
        rec.cgroup_inode = null;
        rec.cgroup_path = null;
        // Persist deletion before deleting the rest of the state.
        try dir.save(rec);
    }

    const socket_path = try dir.filePath(sync.socket_name);

    defer allocator.free(socket_path);
    try sync.removeSocket(socket_path);
    try unlinkKnown(dir.fd, pending_name);
    try unlinkKnown(dir.fd, log_name);
    try unlinkKnown(dir.fd, "state.json.tmp");
    try unlinkKnown(dir.fd, "state.json");

    // Only remove the now-empty owned state directory. No recursive delete.
    const err = std.os.linux.errno(std.os.linux.rmdir(dir.path.ptr));
    if (err != .SUCCESS) {
        // Preserve a usable state record if an unexpected file remains.
        dir.save(rec) catch |save_err| {
            std.log.err("cannot restore stopped state: {s}", .{@errorName(save_err)});
        };

        return errnoReported("remove state directory", err, error.CleanupFailed);
    }

    hook_runner.poststopWithEnv(allocator, rec.poststop, rec.ociState(), host_env);
}

fn removeCgroup(
    allocator: std.mem.Allocator,
    path: []const u8,
    id: []const u8,
    inode: ?u64,
) !void {
    const path_z = try allocator.dupeSentinel(u8, path, 0);

    defer allocator.free(path_z);

    const opened = std.os.linux.open(path_z.ptr, .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);

    switch (std.os.linux.errno(opened)) {
        .SUCCESS => {},
        .NOENT => return,
        else => |err| return errnoReported("open container cgroup", err, error.CleanupFailed),
    }
    const fd: std.os.linux.fd_t = @intCast(opened);
    defer _ = std.os.linux.close(fd);
    try cgroup.verifyIdentity(fd, path, id, inode);

    switch (std.os.linux.errno(std.os.linux.rmdir(path_z.ptr))) {
        .SUCCESS, .NOENT => {},
        .BUSY, .NOTEMPTY => |err| return errnoReported("cgroup still populated or contains child cgroups", err, error.CgroupBusy),
        else => |err| return errnoReported("rmdir container cgroup", err, error.CleanupFailed),
    }
}

fn unlinkKnown(fd: std.os.linux.fd_t, name: [*:0]const u8) !void {
    switch (std.os.linux.errno(std.os.linux.unlinkat(fd, name, 0))) {
        .SUCCESS, .NOENT => {},
        else => |err| return errnoReported("unlink state artifact", err, error.CleanupFailed),
    }
}

// Cancel only our own unreaped direct child. Never signal a PID after
// waitpid says it is no longer our child.
fn cancelChild(pid: c_int) bool {
    if (pid <= 0) return false;
    while (true) {
        const rc = sys.waitpid(pid, null, std.os.linux.W.NOHANG);

        switch (std.os.linux.errno(rc)) {
            .SUCCESS => if (rc == 0) break else return true,
            .INTR => continue,
            .CHILD => return true,
            else => |err| {
                std.log.err("waitpid before cancellation failed: errno={t}", .{err});
                return false;
            },
        }
    }

    switch (std.os.linux.errno(std.os.linux.kill(pid, .KILL))) {
        .SUCCESS, .SRCH => {},
        else => |err| {
            std.log.err("cancel child failed: errno={t}", .{err});
            return false;
        },
    }

    while (true) switch (std.os.linux.errno(sys.waitpid(pid, null, 0))) {
        .SUCCESS, .CHILD => return true,
        .INTR => continue,
        else => return false,
    };
}

fn releaseChild(fd: std.os.linux.fd_t) !void {
    const token: u8 = 1;

    while (true) {
        const n = std.os.linux.sendto(fd, @ptrCast(&token), 1, std.os.linux.MSG.NOSIGNAL, null, 0);

        switch (std.os.linux.errno(n)) {
            .SUCCESS => if (n == 1) return else return error.ChildReleaseFailed,
            .INTR => continue,
            else => |err| return errnoReported("release cgroup-attached child", err, error.ChildReleaseFailed),
        }
    }
}

fn childError(ready: *const sync.ReadyPair, stage: []const u8, code: i32) noreturn {
    std.log.err("child initialization failed: {s}", .{stage});
    ready.reportFailure(code) catch {};
    std.os.linux.exit_group(125);
}

fn closeFd(fd: *std.os.linux.fd_t) void {
    if (fd.* >= 0) _ = std.os.linux.close(fd.*);
    fd.* = -1;
}

fn lockDir(fd: std.os.linux.fd_t) !void {
    while (true) switch (std.os.linux.errno(std.os.linux.flock(fd, std.posix.LOCK.EX))) {
        .SUCCESS => return,
        .INTR => continue,
        else => |err| return errnoReported("lock state directory", err, error.CleanupFailed),
    };
}

fn unlockDir(fd: std.os.linux.fd_t) !void {
    const err = std.os.linux.errno(std.os.linux.flock(fd, std.posix.LOCK.UN));
    if (err != .SUCCESS) return errnoReported("unlock state directory", err, error.CleanupFailed);
}

const NsIdentity = struct { device: u64, inode: u64 };

fn namespaceIdentity(path: [*:0]const u8) !NsIdentity {
    var info: sys.Stat = undefined;
    // stat follows the procfs namespace magic link.
    const err = std.os.linux.errno(std.os.linux.statx(std.os.linux.AT.FDCWD, path, std.os.linux.AT.NO_AUTOMOUNT, .BASIC_STATS, &info));
    if (err != .SUCCESS) return errnoReported("stat namespace", err, error.NamespaceCreationFailed);

    return .{ .device = @intCast(sys.device(info)), .inode = @intCast(info.ino) };
}

fn sameNamespace(a: NsIdentity, b: NsIdentity) bool {
    return a.device == b.device and a.inode == b.inode;
}

fn verifyIsolation(pid: c_int, original_mount: NsIdentity, ns: namespace.NamespaceConfig) !void {
    if (pid <= 0)
        return error.NamespaceCreationFailed;

    const current = try namespaceIdentity("/proc/self/ns/mnt");

    if (!sameNamespace(original_mount, current))
        return error.HostNamespaceChanged;

    var buffer: [128]u8 = undefined;
    const child_mount = try std.fmt.bufPrintSentinel(&buffer, "/proc/{d}/ns/mnt", .{pid}, 0);

    const inherit_mount = !ns.new_mount and ns.join.get(.Mount) == null;

    if (sameNamespace(current, try namespaceIdentity(child_mount.ptr)) != inherit_mount)
        return error.MountNamespaceNotIsolated;

    const host_pid = try namespaceIdentity("/proc/self/ns/pid");
    const child_pid = try std.fmt.bufPrintSentinel(&buffer, "/proc/{d}/ns/pid", .{pid}, 0);

    const inherit_pid = !ns.new_pid and ns.join.get(.Pid) == null;

    if (sameNamespace(host_pid, try namespaceIdentity(child_pid.ptr)) != inherit_pid)
        return error.PidNamespaceNotIsolated;
}

fn reported(operation: []const u8, err: anyerror, result: RuntimeError) RuntimeError {
    std.log.err("{s} failed: {s}", .{ operation, @errorName(err) });

    return result;
}

fn statFd(fd: std.os.linux.fd_t, info: *sys.Stat) std.os.linux.E {
    const linux = std.os.linux;
    return linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, info));
}

fn checkedFd(rc: usize, operation: []const u8, failure: RuntimeError) RuntimeError!std.os.linux.fd_t {
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return errnoReported(operation, err, failure);
    return @intCast(rc);
}

fn errnoReported(operation: []const u8, err: std.os.linux.E, result: RuntimeError) RuntimeError {
    std.log.err("{s} failed: errno={t}", .{ operation, err });

    return result;
}

test "isolation check rejects a process in the runtime mount namespace" {
    const host = try namespaceIdentity("/proc/self/ns/mnt");

    try std.testing.expectError(error.MountNamespaceNotIsolated, verifyIsolation(std.os.linux.getpid(), host, .{}));
    try std.testing.expectError(error.NamespaceCreationFailed, verifyIsolation(0, host, .{}));
    try std.testing.expectError(error.PidNamespaceNotIsolated, verifyIsolation(std.os.linux.getpid(), host, .{ .new_mount = false }));
    try verifyIsolation(std.os.linux.getpid(), host, .{ .new_mount = false, .new_pid = false });
}

test "runtime validation requires isolation, timeouts and a detached console" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = RuntimeConfig{
        .container_id = "demo",
        .spec = try runconfig.Config.load(arena.allocator(), "/bundle", "src/libcontainer/testdata/bundle.json"),
    };
    defer cfg.spec.parsed.deinit();

    const ns = (try validateConfig(cfg, .foreground)).ns;

    try std.testing.expect(ns.new_pid and ns.new_mount and ns.new_ipc);
    try std.testing.expectError(error.ConsoleSocketRequired, validateConfig(cfg, .detached));
    cfg.console_socket = "/tmp/console.sock";
    _ = try validateConfig(cfg, .detached);
    cfg.start_timeout_ms = 0;
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(cfg, .foreground));
    cfg.start_timeout_ms = 1000;
    cfg.spec.parsed.value.linux.?.namespaces = null;
    try std.testing.expectError(error.MountNamespaceRequired, validateConfig(cfg, .foreground));
    cfg.spec.parsed.value.process.?.terminal = false;
    cfg.console_socket = null;
    cfg.spec.parsed.value.mounts = null;
    const inherited = (try validateConfig(cfg, .create)).ns;

    try std.testing.expect(!inherited.new_pid and !inherited.new_mount and !inherited.new_ipc);
    cfg.spec.parsed.value.hostname = "forbidden";
    try std.testing.expectError(error.UnsupportedNamespace, validateConfig(cfg, .create));
}

test "rootless Podman requests a user scope and a PID limit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = RuntimeConfig{
        .container_id = "demo",
        .spec = try runconfig.Config.load(arena.allocator(), "/bundle", "src/libcontainer/testdata/bundle.json"),
    };
    const linux = &cfg.spec.parsed.value.linux.?;

    linux.cgroupsPath = "user.slice:libpod:demo";
    linux.resources = .{ .pids = .{ .limit = 2048 } };
    const launch = try validateConfigFor(cfg, .foreground, .mapped_root);

    try std.testing.expectEqual(cgroup.Manager.systemd, launch.manager);
    try std.testing.expectEqualStrings("user.slice", launch.scope.?.slice);
    try std.testing.expectEqualStrings("libpod", launch.scope.?.prefix);
    try std.testing.expectEqualStrings("demo", launch.scope.?.name);
    try std.testing.expectEqual(2048, launch.limits.pids_max.?);
    try std.testing.expect(!launch.canInheritCgroup(.auto));
    cfg.cgroup_manager = .none;
    try std.testing.expectError(error.RootlessCgroupUnsupported, validateConfigFor(cfg, .foreground, .mapped_root));
    cfg.cgroup_manager = .auto;
    linux.cgroupsPath = null;
    const limited = try validateConfigFor(cfg, .foreground, .mapped_root);

    try std.testing.expect(!limited.canInheritCgroup(.auto));
    linux.resources = null;
    const automatic = try validateConfigFor(cfg, .foreground, .mapped_root);

    try std.testing.expect(automatic.canInheritCgroup(.auto));
    try std.testing.expect(!automatic.canInheritCgroup(.systemd));
    linux.cgroupsPath = "user.slice:libpod:demo";
    const named = try validateConfigFor(cfg, .foreground, .mapped_root);

    try std.testing.expect(!named.canInheritCgroup(.auto));
}

test "rootful managers share resource validation and respect scope ownership" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = RuntimeConfig{
        .container_id = "demo",
        .spec = try runconfig.Config.load(arena.allocator(), "/bundle", "src/libcontainer/testdata/bundle.json"),
    };
    defer cfg.spec.parsed.deinit();

    const linux = &cfg.spec.parsed.value.linux.?;
    const original = linux.resources;

    const mapped = try validateConfigFor(cfg, .foreground, .mapped_root);

    try std.testing.expect(mapped.rootless and !mapped.ns.new_user);
    try std.testing.expectEqual(cgroup.Manager.systemd, mapped.manager);

    for ([_]cgroup.Manager{ .auto, .cgroupfs, .systemd }) |manager| {
        cfg.cgroup_manager = manager;
        linux.resources = original;
        const launch = try validateConfig(cfg, .foreground);

        try std.testing.expectEqual(if (manager == .auto) cgroup.Manager.cgroupfs else manager, launch.manager);
        try std.testing.expectEqual(50000, launch.limits.cpu_quota.?);
        linux.resources = .{ .network = .{ .classID = 1 } };
        try std.testing.expectError(error.UnsupportedNetworkLimit, validateConfig(cfg, .foreground));
        linux.resources = .{ .intelRdt = .{} };
        try std.testing.expectError(error.UnsupportedIntelRdtLimit, validateConfig(cfg, .foreground));
        linux.resources = .{ .cpu = .{ .period = 100000 } };
        try std.testing.expectError(error.UnsupportedCpuLimit, validateConfig(cfg, .foreground));
        linux.resources = .{ .cpu = .{ .quota = 0 } };
        try std.testing.expectError(error.InvalidCpuQuota, validateConfig(cfg, .foreground));
        linux.resources = .{ .memory = .{ .swappiness = 10 } };
        try std.testing.expectError(error.UnsupportedMemoryLimit, validateConfig(cfg, .foreground));
    }

    linux.resources = original;
    cfg.cgroup_manager = .systemd;
    linux.cgroupsPath = "machine.slice:libpod:demo";
    const requested = (try validateConfig(cfg, .foreground)).scope.?;

    try std.testing.expectEqualStrings("libpod", requested.prefix);
    try std.testing.expectEqualStrings("demo", requested.name);
    linux.cgroupsPath = "/thorcon/demo";
    try std.testing.expectError(error.UnsupportedSystemdCgroupPath, validateConfig(cfg, .foreground));
    cfg.cgroup_manager = .cgroupfs;
    _ = try validateConfig(cfg, .foreground);
    linux.cgroupsPath = "/cgrouptest";
    _ = try validateConfig(cfg, .foreground);
    linux.resources = .{ .blockIO = .{ .leafWeight = 300 } };
    try std.testing.expectError(error.UnsupportedLeafWeight, validateConfig(cfg, .foreground));
}

test "state queries and sorted container listing reflect only saved records" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &path);
    const root = try std.fs.path.join(a, &.{ path[0..len], "state" });

    defer a.free(root);

    const empty = try collect(a, root);

    defer freeRows(a, empty);
    try std.testing.expectEqual(0, empty.len);

    for ([_][]const u8{ "zulu", "alpha", "pending" }) |id| {
        var dir = try state.StateDir.reserve(a, root, id);

        defer dir.deinit();

        if (std.mem.eql(u8, id, "pending")) continue;
        var rec = try state.Record.init(id, "/bundle");
        rec.markStopped(0);
        try dir.save(&rec);
    }

    const rows = try collect(a, root);

    defer freeRows(a, rows);
    try std.testing.expectEqual(2, rows.len);
    try std.testing.expectEqualStrings("alpha", rows[0].id);
    try std.testing.expectEqualStrings("zulu", rows[1].id);
    try std.testing.expectEqual(state.Status.stopped, rows[0].status);

    const json = try queryState(a, root, "alpha");

    defer a.free(json);

    const parsed = try std.json.parseFromSlice(state.OciState, a, json, .{});

    defer parsed.deinit();
    try std.testing.expectEqualStrings("alpha", parsed.value.id);
    try std.testing.expectError(error.ContainerNotRunning, pause(a, root, "alpha"));
    try std.testing.expectError(error.ContainerNotRunning, update(a, root, "alpha", .{ .pids = 32 }));
    try std.testing.expectError(error.InvalidContainerState, killAt(a, root, "alpha", @backingInt(std.os.linux.SIG.TERM)));
    try delete(a, root, "alpha");
    try std.testing.expectError(error.ContainerNotFound, queryState(a, root, "alpha"));
}

test "invalid state roots and signals fail before lookup" {
    const a = std.testing.allocator;

    for ([_][]const u8{ "", "relative", "///", "/bad\x00root" }) |path|
        try std.testing.expectError(error.InvalidStateRoot, collect(a, path));

    for ([_]c_int{ -1, 0, std.os.linux.NSIG }) |sig|
        try std.testing.expectError(error.InvalidSignal, killAt(a, "/", "demo", sig));
}

test "privileged user namespaces accept shifted UID and GID ranges" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = RuntimeConfig{
        .container_id = "mapped",
        .spec = try runconfig.Config.load(arena.allocator(), "/bundle", "src/libcontainer/testdata/bundle.json"),
    };
    const linux = &cfg.spec.parsed.value.linux.?;
    var namespaces = [_]ocispec.runtime.LinuxNamespace{
        .{ .type = .User }, .{ .type = .Pid }, .{ .type = .Mount }, .{ .type = .Ipc }, .{ .type = .Uts },
    };
    linux.namespaces = &namespaces;
    var uid = [_]idmap.Entry{.{ .containerID = 0, .hostID = 1000, .size = 2000 }};
    var gid = [_]idmap.Entry{.{ .containerID = 0, .hostID = 1000, .size = 3000 }};

    linux.uidMappings = &uid;
    linux.gidMappings = &gid;
    const launch = try validateConfigFor(cfg, .foreground, .host_root);

    try std.testing.expectEqual(cgroup.Manager.cgroupfs, launch.manager);
    try std.testing.expectEqual(2000, launch.ns.uid_map[0].size);
    try std.testing.expectEqual(3000, launch.ns.gid_map[0].size);
    try std.testing.expectError(error.UnsupportedIdMapping, validateConfigFor(cfg, .foreground, .unprivileged));
    uid[0].size = 0;
    try std.testing.expectError(error.UnsupportedIdMapping, validateConfigFor(cfg, .foreground, .host_root));
}

test "rootless spec maps only the caller and rejects unsupported requests" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var buffer: [4096]u8 = undefined;
    const bundle = buffer[0..try tmp.dir.realPath(io, &buffer)];

    try @import("spec.zig").generate(io, std.testing.allocator, bundle, null, true);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var cfg = RuntimeConfig{
        .container_id = "rootless",
        .spec = try runconfig.Config.load(arena.allocator(), bundle, null),
    };
    defer cfg.spec.parsed.deinit();

    const ns = (try validateConfigFor(cfg, .foreground, .unprivileged)).ns;

    try std.testing.expect(ns.new_user and ns.new_mount and ns.new_pid);
    const linux = &cfg.spec.parsed.value.linux.?;

    try std.testing.expectEqual(std.os.linux.geteuid(), linux.uidMappings.?[0].hostID);
    try std.testing.expectEqual(std.os.linux.getegid(), linux.gidMappings.?[0].hostID);
    linux.uidMappings.?[0].size = 2;
    try std.testing.expectError(error.UnsupportedIdMapping, validateConfigFor(cfg, .foreground, .unprivileged));
    linux.uidMappings.?[0].size = 1;
    linux.cgroupsPath = "/other";
    try std.testing.expectError(error.RootlessCgroupUnsupported, validateConfigFor(cfg, .foreground, .unprivileged));
    linux.cgroupsPath = null;
    var devices = [_]ocispec.runtime.LinuxDeviceCgroup{.{ .allow = false, .access = "rwm" }};

    linux.resources = .{ .devices = &devices };
    _ = try validateConfigFor(cfg, .foreground, .unprivileged);
    linux.resources = .{
        .cpu = .{ .quota = 50000, .period = 100000 },
        .memory = .{ .limit = 67108864 },
        .pids = .{ .limit = 32 },
    };
    _ = try validateConfigFor(cfg, .foreground, .unprivileged);
    cfg.cgroup_manager = .none;
    try std.testing.expectError(error.RootlessCgroupUnsupported, validateConfigFor(cfg, .foreground, .unprivileged));
    cfg.cgroup_manager = .systemd;
    linux.resources.?.cpu = .{ .shares = 100, .burst = 0, .idle = 1, .cpus = "0", .mems = "0" };
    _ = try validateConfigFor(cfg, .foreground, .unprivileged);
    linux.resources.?.cpu.?.realtimeRuntime = 100;
    try std.testing.expectError(error.UnsupportedCpuLimit, validateConfigFor(cfg, .foreground, .unprivileged));
    linux.resources.?.cpu = null;
    linux.resources.?.memory.?.reservation = 4096;
    linux.resources.?.memory.?.swap = 67108864;
    _ = try validateConfigFor(cfg, .foreground, .unprivileged);
    linux.resources.?.memory.?.swappiness = 100;
    try std.testing.expectError(error.UnsupportedMemoryLimit, validateConfigFor(cfg, .foreground, .unprivileged));
    linux.resources = null;
    cfg.spec.parsed.value.process.?.user.uid = 1;
    try std.testing.expectError(error.UnsupportedRootlessCredentials, validateConfigFor(cfg, .foreground, .unprivileged));
}

test "OCI time isolation is opt-in and offsets require a new time namespace" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    var cfg = RuntimeConfig{
        .container_id = "clock",
        .spec = try runconfig.Config.load(a, "/bundle", "src/libcontainer/testdata/bundle.json"),
    };
    defer cfg.spec.parsed.deinit();

    const linux = &cfg.spec.parsed.value.linux.?;

    try std.testing.expect((try validateConfig(cfg, .foreground)).ns.time == null);

    linux.timeOffsets = .{};
    const offsets = &linux.timeOffsets.?.map;

    try offsets.put(a, "monotonic", .{ .secs = -1, .nanosecs = 999_999_999 });
    try std.testing.expectError(error.TimeNamespaceRequired, validateConfig(cfg, .foreground));

    const original = linux.namespaces.?;
    const entries = try a.alloc(ocispec.runtime.LinuxNamespace, original.len + 2);
    @memcpy(entries[0..original.len], original);
    entries[original.len] = .{ .type = .Time };
    linux.namespaces = entries[0 .. original.len + 1];
    try offsets.put(a, "boottime", .{ .secs = 30 });
    const time = (try validateConfig(cfg, .foreground)).ns.time.?;

    try std.testing.expectEqual(-1, time.monotonic.?.secs);
    try std.testing.expectEqual(999_999_999, time.monotonic.?.nanosecs);
    try std.testing.expectEqual(0, time.boottime.?.nanosecs);

    for ([_]i64{ -1, 1_000_000_000 }) |bad| {
        try offsets.put(a, "boottime", .{ .nanosecs = bad });
        try std.testing.expectError(error.InvalidTimeOffset, validateConfig(cfg, .foreground));
    }
    offsets.clearRetainingCapacity();
    try offsets.put(a, "realtime", .{ .secs = 1 });
    try std.testing.expectError(error.UnsupportedTimeClock, validateConfig(cfg, .foreground));

    linux.timeOffsets = null;
    try std.testing.expect((try validateConfig(cfg, .foreground)).ns.time != null);
    entries[original.len + 1] = .{ .type = .Time };
    linux.namespaces = entries;
    try std.testing.expectError(error.DuplicateTimeNamespace, validateConfig(cfg, .foreground));
}

test "namespace paths replace creation and duplicate entries are rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    var cfg = RuntimeConfig{
        .container_id = "join",
        .spec = try runconfig.Config.load(a, "/bundle", "src/libcontainer/testdata/bundle.json"),
    };
    defer cfg.spec.parsed.deinit();

    const linux = &cfg.spec.parsed.value.linux.?;
    var entries = [_]ocispec.runtime.LinuxNamespace{
        .{ .type = .Pid },     .{ .type = .Mount },   .{ .type = .Ipc }, .{ .type = .Uts },
        .{ .type = .Network }, .{ .type = .Network },
    };
    linux.namespaces = entries[0..5];
    try std.testing.expect((try validateConfig(cfg, .foreground)).ns.new_network);
    entries[4].path = "/run/netns/demo";
    const ns = (try validateConfig(cfg, .foreground)).ns;

    try std.testing.expect(!ns.new_network);
    try std.testing.expectEqualStrings("/run/netns/demo", ns.join.get(.Network).?);
    entries[1].path = "/proc/123/ns/mnt";
    entries[3].path = "/proc/123/ns/uts";
    cfg.spec.parsed.value.hostname = "ignored";
    const joined = (try validateConfig(cfg, .foreground)).ns;

    try std.testing.expect(!joined.new_mount and !joined.new_uts);
    try std.testing.expectEqualStrings(entries[1].path.?, joined.join.get(.Mount).?);
    try std.testing.expectEqualStrings(entries[3].path.?, joined.join.get(.Uts).?);
    linux.namespaces = &entries;
    try std.testing.expectError(error.DuplicateNamespace, validateConfig(cfg, .foreground));
}

test "only forced deletion terminates a created init and removes its state" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &path);
    const root = try std.fs.path.join(a, &.{ path[0..len], "state" });

    defer a.free(root);

    const fork_rc = std.os.linux.fork();
    if (std.os.linux.errno(fork_rc) != .SUCCESS) return error.ForkFailed;
    const pid: std.os.linux.pid_t = @intCast(fork_rc);

    if (pid == 0) {
        _ = std.os.linux.pause();
        std.os.linux.exit_group(1);
    }
    defer _ = cancelChild(pid);

    {
        var dir = try state.StateDir.reserve(a, root, "demo");

        defer dir.deinit();

        var rec = try state.Record.init("demo", "/bundle");

        try rec.markCreated(pid);
        try dir.save(&rec);
    }

    try std.testing.expectError(error.InvalidContainerState, delete(a, root, "demo"));
    try deleteWithForce(a, root, "demo", true);
    try std.testing.expectError(error.ContainerNotFound, queryState(a, root, "demo"));
    var status: c_int = 0;

    try std.testing.expectEqual(@as(usize, @intCast(pid)), sys.waitpid(pid, &status, std.os.linux.W.NOHANG));
    try std.testing.expectEqual(@as(c_int, @backingInt(std.os.linux.SIG.KILL)), status & 0x7f);
}

test "PID file replaces a reaped PID but protects a live PID and symlinks" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var path: [4096]u8 = undefined;
    const len = try tmp.dir.realPath(std.testing.io, &path);
    const file = try std.fmt.allocPrintSentinel(a, "{s}/init.pid", .{path[0..len]}, 0);

    defer a.free(file);

    const fork_rc = std.os.linux.fork();
    if (std.os.linux.errno(fork_rc) != .SUCCESS) return error.ForkFailed;
    const child: std.os.linux.pid_t = @intCast(fork_rc);

    if (child == 0) std.os.linux.exit_group(0);

    while (true) switch (std.os.linux.errno(sys.waitpid(child, null, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.WaitFailed,
    };

    try writePidFile(a, file, child);
    try writePidFile(a, file, std.os.linux.getpid());
    try std.testing.expectError(error.PidFileAlreadyExists, writePidFile(a, file, 67890));
    const contents = try tmp.dir.readFileAlloc(std.testing.io, "init.pid", a, .limited(16));

    defer a.free(contents);

    var buf: [16]u8 = undefined;

    try std.testing.expectEqualStrings(try std.fmt.bufPrint(&buf, "{d}", .{std.os.linux.getpid()}), contents);
    try std.testing.expectEqual(0, std.os.linux.unlink(file.ptr));
    try std.testing.expectEqual(0, std.os.linux.symlink("missing", file.ptr));
    try std.testing.expectError(error.PidFileAlreadyExists, writePidFile(a, file, 67890));
}

test "poststop runs after deletion, continues on failure and does not repeat" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    var path: [4096]u8 = undefined;
    const bundle = path[0..try tmp.dir.realPath(std.testing.io, &path)];
    const root = try std.fs.path.join(a, &.{ bundle, "state" });

    defer a.free(root);
    {
        var dir = try state.StateDir.reserve(a, root, "demo");

        defer dir.deinit();

        var rec = try state.Record.init("demo", bundle);

        rec.ociVersion = "1.3.0";
        var args = [_][]const u8{ "sh", "-c", "test ! -e state/demo && cat >> received" };

        rec.poststop = &.{ .{ .path = "/bin/false" }, .{ .path = "/bin/sh", .args = &args, .timeout = 5 } };
        rec.markStopped(0);
        try dir.save(&rec);
    }

    try delete(a, root, "demo");
    try deleteWithForce(a, root, "demo", true);
    const data = try tmp.dir.readFileAlloc(std.testing.io, "received", a, .unlimited);

    defer a.free(data);

    const parsed = try std.json.parseFromSlice(state.OciState, a, data, .{});

    defer parsed.deinit();
    try std.testing.expectEqualDeep(state.OciState{
        .ociVersion = "1.3.0",
        .id = "demo",
        .status = .stopped,
        .pid = 0,
        .bundle = bundle,
    }, parsed.value);
}

test "cancellation rejects process groups and recognizes a reaped child" {
    try std.testing.expect(!cancelChild(0));
    try std.testing.expect(!cancelChild(-1));
    const rc = std.os.linux.fork();
    if (std.os.linux.errno(rc) != .SUCCESS) return error.ForkFailed;
    if (rc == 0) std.os.linux.exit_group(0);
    const pid: std.os.linux.pid_t = @intCast(rc);
    try std.testing.expect(cancelChild(pid));
    try std.testing.expectEqual(std.os.linux.E.CHILD, std.os.linux.errno(sys.waitpid(pid, null, std.os.linux.W.NOHANG)));
    try std.testing.expect(cancelChild(pid));
}

test "directory iteration and temporary file creation preserve native errors" {
    var entries: sys.DirIterator = .{ .fd = -1 };
    try std.testing.expectError(error.ReadDirectoryFailed, entries.next());
    try std.testing.expectEqual(std.os.linux.E.BADF, entries.last_error);

    var template = "/dev/null/pid.XXXXXX".*;
    try std.testing.expectEqual(std.os.linux.E.NOTDIR, std.os.linux.errno(sys.createTemp(&template, .file)));
}
