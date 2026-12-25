const std = @import("std");

const rootfs = @import("rootfs.zig");
const process = @import("process.zig");
const credentials = @import("credentials.zig");

const c = @cImport({
    @cInclude("unistd.h");
});

pub const InitConfig = struct {
    rootfs_path: [*:0]const u8,
    process: process.ProcessConfig,
    credentials: credentials.CredentialsConfig,
};

pub fn prepare(config: InitConfig) !void {
    try rootfs.setup(config.rootfs_path);
    try process.prepare(config.process);
    try credentials.apply(config.credentials);
}

pub fn run(config: InitConfig) noreturn {
    std.log.debug(
        "container initialization: pid={d}",
        .{c.getpid()},
    );

    // Stage 1: filesystem initialization.
    // TODO: all the mounts properly from config
    //rootfs.setup(config.rootfs_path) catch |err| {
    //    std.log.err(
    //        "rootfs setup failed: {s}",
    //       .{@errorName(err)},
    //    );

    //    c._exit(125);
    //};

    // Stage 2: console initialization.
    // TODO: console.setup();

    // Stage 3: resource limits.
    // TODO: rlimit.apply();

    // Stage 4: prepare capabilities for UID change.
    // TODO: capabilities.prepare();

    // Stage 5: configure UID, GID and groups.
    //credentials.apply(config.credentials) catch |err| {
    //    std.log.err(
    //        "credentials setup failed: {s}",
    //        .{@errorName(err)},
    //    );
    //
    //    c._exit(125);
    //};

    // Stage 6: finalize capabilities.
    // TODO: capabilities.apply();

    // Stage 7: security restrictions.
    // TODO: security.applyNoNewPrivileges();
    // TODO: security.applySeccomp();

    // Stage 8: inherited descriptor cleanup.
    // TODO: close unwanted file descriptors.

    // Stage 8: execute workload as PID 1.
    process.run(config.process);
}
