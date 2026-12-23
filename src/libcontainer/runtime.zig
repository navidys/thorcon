const std = @import("std");
const ocispec = @import("ocispec");
const monitor = @import("monitor.zig");
const namespace = @import("namespace.zig");
const cgroup = @import("cgroup.zig");
const init = @import("init.zig");
const runconfig = @import("config.zig");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("sys/wait.h");
    @cInclude("errno.h");
    @cInclude("fcntl.h");
});

pub const RuntimeConfig = struct {
    container_id: []const u8,
    cgroup_parent: []const u8 = "/sys/fs/cgroup/thorcon",
    spec: runconfig.Config,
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
};

pub fn run(
    allocator: std.mem.Allocator,
    config: RuntimeConfig,
) RuntimeError!u8 {
    // 1. Create cgroup.
    std.log.debug("cgroup create parent", .{});
    cgroup.createParent(config.cgroup_parent) catch {
        return error.CgroupCreationFailed;
    };

    std.log.debug("cgroup enable parent controllers", .{});

    cgroup.enableParentControllers(config.cgroup_parent) catch |err| {
        std.debug.print(
            "thorcon: parent controller initialization failed: {s}\n",
            .{@errorName(err)},
        );

        return error.CgroupConfigurationFailed;
    };

    std.log.debug("cgroup create", .{});

    var cg = cgroup.create(
        allocator,
        config.cgroup_parent,
        config.container_id,
    ) catch return error.CgroupCreationFailed;

    defer cg.deinit();

    const climits = config.spec.cgroupLimits() catch |err| {
        std.log.err(
            "invalid cgroup resource configuration: {s}",
            .{@errorName(err)},
        );

        return error.CgroupConfigurationFailed;
    };
    // 2. Configure resource limits.
    std.log.debug("configure resource limits", .{});
    cg.configure(climits) catch {
        cg.destroy() catch {};
        return error.CgroupConfigurationFailed;
    };

    // 3. Create a synchronization pipe.
    std.log.debug("create a synchronization pipe", .{});
    var pipe_fds: [2]c_int = undefined;

    if (c.pipe2(&pipe_fds, c.O_CLOEXEC) != 0) {
        cg.destroy() catch {};
        return error.PipeFailed;
    }

    const ns_config = namespace.NamespaceConfig{
        .new_uts = config.spec.namespaceIsEnabled(ocispec.runtime.LinuxNamespaceType.Uts),
        .new_ipc = config.spec.namespaceIsEnabled(ocispec.runtime.LinuxNamespaceType.Ipc),
        .new_mount = config.spec.namespaceIsEnabled(ocispec.runtime.LinuxNamespaceType.Mount),
        .new_pid = config.spec.namespaceIsEnabled(ocispec.runtime.LinuxNamespaceType.Pid),
        .new_network = config.spec.namespaceIsEnabled(ocispec.runtime.LinuxNamespaceType.Network),
        .hostname = config.spec.hostname() orelse "thorcon",
    };

    // 4. Create namespaces and a paused child.
    var mon = monitor.Monitor.init() catch {
        return error.MonitorFailed;
    };

    defer mon.deinit();

    std.log.debug("create namespaces and a paused child", .{});

    const result = namespace.createPaused(
        ns_config,
        pipe_fds[0],
        pipe_fds[1],
    ) catch {
        _ = c.close(pipe_fds[0]);
        _ = c.close(pipe_fds[1]);

        return error.NamespaceCreationFailed;
    };

    switch (result) {
        .child => {
            // Close the inherited host signal descriptor.
            mon.closeInChild();

            init.run(.{
                .rootfs_path = config.spec.rootfs_path,
                .process = .{
                    .path = config.spec.process_path,
                    .argv = config.spec.argv,
                    .envp = config.spec.envp,
                    .cwd = config.spec.cwd,
                },
                .credentials = config.spec.credentials(),
            });
        },

        .parent => |pid| {
            var reaped = false;

            defer {
                if (!reaped) {
                    monitor.terminateAndReap(pid);
                }
            }

            // Attach the paused child to its cgroup.
            cg.attach(pid) catch {
                _ = c.close(pipe_fds[1]);

                return error.CgroupAttachFailed;
            };

            // Allow container initialization to continue.
            const token: u8 = 1;

            while (true) {
                const written = c.write(
                    pipe_fds[1],
                    &token,
                    1,
                );

                if (written == 1)
                    break;

                if (written < 0 and
                    std.c._errno().* == c.EINTR)
                {
                    continue;
                }

                _ = c.close(pipe_fds[1]);

                return error.ChildReleaseFailed;
            }

            _ = c.close(pipe_fds[1]);

            // Monitor the container from the host.
            const exit_code = mon.wait(pid) catch {
                return error.MonitorFailed;
            };

            reaped = true;

            cg.destroy() catch {};

            std.log.debug(
                "container {s} exited with code {d}",
                .{ config.container_id, exit_code },
            );

            return exit_code;
        },
    }
}
