// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

pub const capabilities = @import("capabilities.zig");
pub const cgroup = @import("cgroup.zig");
pub const config = @import("config.zig");
pub const cpu_affinity = @import("cpu_affinity.zig");
pub const credentials = @import("credentials.zig");
pub const devices = @import("devices.zig");
pub const devnodes = @import("devnodes.zig");
pub const exec = @import("exec.zig");
pub const features = @import("features.zig");
pub const hooks = @import("hooks.zig");
pub const idmap = @import("idmap.zig");
pub const init = @import("init.zig");
pub const io_priority = @import("io_priority.zig");
pub const logger = @import("logger.zig");
pub const monitor = @import("monitor.zig");
pub const mounts = @import("mounts.zig");
pub const namespace = @import("namespace.zig");
pub const process = @import("process.zig");
pub const ps = @import("ps.zig");
pub const resources = @import("resources.zig");
pub const rlimit = @import("rlimit.zig");
pub const rootfs = @import("rootfs.zig");
pub const runtime = @import("runtime.zig");
pub const scheduler = @import("scheduler.zig");
pub const seccomp = @import("seccomp.zig");
pub const spec = @import("spec.zig");
pub const state = @import("state.zig");
pub const sync = @import("sync.zig");
pub const sysctl = @import("sysctl.zig");
pub const systemd = @import("systemd.zig");
pub const terminal = @import("terminal.zig");
pub const tmpcopyup = @import("tmpcopyup.zig");

test "library modules and runtime exec configuration" {
    const testing = @import("std").testing;
    testing.refAllDecls(@This());
    try testing.expect(runtime.ExecConfig == exec.ExecConfig);
}
