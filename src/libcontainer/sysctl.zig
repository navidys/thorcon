// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const NamespaceConfig = @import("namespace.zig").NamespaceConfig;
const Settings = std.json.ArrayHashMap([]const u8);
const max_path = 4096;

const ipc_keys = [_][]const u8{
    "kernel/msgmax", "kernel/msgmnb", "kernel/msgmni", "kernel/sem",
    "kernel/shmall", "kernel/shmmax", "kernel/shmmni", "kernel/shm_rmid_forced",
};

fn pathFor(buf: *[max_path]u8, key: []const u8) ![:0]const u8 {
    if (key.len == 0 or key.len >= buf.len or !std.ascii.isAlphanumeric(key[0]))
        return error.InvalidSysctlKey;

    const path = buf[0..key.len];
    @memcpy(path, key);
    buf[key.len] = 0;

    // Accept dotted OCI names and slash-separated proc paths. In the
    // latter form an interface name may contain a literal dot.
    if (std.mem.indexOfScalar(u8, key, '/') == null)
        std.mem.replaceScalar(u8, path, '.', '/');

    var parts = std.mem.splitScalar(u8, path, '/');

    while (parts.next()) |part| {
        if (part.len == 0 or part.len > 255 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, ".."))
            return error.InvalidSysctlKey;

        for (part) |ch| {
            if (!std.ascii.isAlphanumeric(ch) and ch != '_' and ch != '-' and ch != '.')
                return error.InvalidSysctlKey;
        }
    }

    return buf[0..key.len :0];
}

fn isIpcKey(path: []const u8) bool {
    for (ipc_keys) |key| {
        if (std.mem.eql(u8, path, key)) return true;
    }

    return false;
}

fn validateEntry(path: []const u8, value: []const u8, ns: NamespaceConfig) !void {
    if (value.len == 0 or value.len >= 4096)
        return error.InvalidSysctlValue;

    for (value) |ch| {
        if (ch == 0 or ch == '\n' or ch == '\r')
            return error.InvalidSysctlValue;
    }

    if (std.mem.startsWith(u8, path, "net/ipv4/") or std.mem.startsWith(u8, path, "net/ipv6/") or
        std.mem.startsWith(u8, path, "net/core/"))
    {
        if (!ns.new_network)
            return error.SysctlRequiresNewNetworkNamespace;

        return;
    }

    if (std.mem.eql(u8, path, "kernel/domainname")) {
        if (!ns.new_uts)
            return error.SysctlRequiresNewUtsNamespace;

        if (value.len > 64)
            return error.InvalidSysctlValue;

        if (ns.domainname) |domain| {
            if (!std.mem.eql(u8, domain, value))
                return error.ConflictingDomainname;
        }

        return;
    }

    if (std.mem.startsWith(u8, path, "fs/mqueue/") or isIpcKey(path)) {
        if (!ns.new_ipc)
            return error.SysctlRequiresNewIpcNamespace;

        return;
    }

    return error.UnsupportedSysctl;
}

pub fn configure(settings: ?Settings, ns: *NamespaceConfig) !void {
    const entries = settings orelse return;
    var buf: [max_path]u8 = undefined;
    var it = entries.map.iterator();

    while (it.next()) |entry| {
        const key = entry.key_ptr.*;
        const path = try pathFor(&buf, key);

        if (!std.mem.eql(u8, path, key) and entries.map.contains(path))
            return error.DuplicateSysctl;

        try validateEntry(path, entry.value_ptr.*, ns.*);
    }

    // setdomainname works in a new rootless UTS namespace even when the
    // procfs domainname file is owned by unmapped host root.
    if (domainName(entries)) |domain| ns.domainname = domain;
}

fn domainName(entries: Settings) ?[]const u8 {
    return entries.map.get("kernel.domainname") orelse entries.map.get("kernel/domainname");
}

// Pin the runtime's procfs before setns. Resolve individual files only
// after clone so the kernel selects the child's namespace-specific tables.
pub fn openProc(settings: ?Settings) !linux.fd_t {
    const entries = settings orelse return -1;

    if (entries.map.count() == 0 or (entries.map.count() == 1 and domainName(entries) != null))
        return -1;

    const fd_rc = linux.open("/proc", .{ .PATH = true, .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.OpenSysctlFailed;
    const fd: linux.fd_t = @intCast(fd_rc);

    errdefer _ = linux.close(fd);

    var fs: sys.Statfs = undefined;

    if (linux.errno(sys.fstatfs(fd, &fs)) != .SUCCESS or fs.f_type != sys.PROC_SUPER_MAGIC)
        return error.InvalidProcfs;

    return fd;
}

fn write(proc: linux.fd_t, name: []const u8, value: []const u8) !void {
    var buf: [max_path]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&buf, "sys/{s}", .{name}, 0);
    const how = sys.OpenHow{
        .flags = sys.openBits(.{ .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true }),
        .resolve = sys.RESOLVE.BENEATH | sys.RESOLVE.NO_SYMLINKS | sys.RESOLVE.NO_XDEV,
    };
    const result = sys.openat2(proc, path.ptr, &how);
    const err = linux.errno(result);

    if (err != .SUCCESS) {
        std.log.err("open /proc/{s} failed: errno={t}", .{ path, err });

        return error.OpenSysctlFailed;
    }

    const fd: linux.fd_t = @intCast(result);

    defer _ = linux.close(fd);

    while (true) {
        const n = linux.write(fd, value.ptr, value.len);

        const write_err = linux.errno(n);
        if (write_err == .INTR) continue;
        if (n != value.len) {
            std.log.err("write /proc/{s} failed: errno={t}", .{ path, if (write_err == .SUCCESS) linux.E.IO else write_err });

            return error.WriteSysctlFailed;
        }

        return;
    }
}

pub fn apply(proc: linux.fd_t, settings: Settings) !void {
    // Changing ip_forward can reset other IPv4 settings.
    const forward = "net/ipv4/ip_forward";

    if (settings.map.get("net.ipv4.ip_forward") orelse settings.map.get(forward)) |value|
        try write(proc, forward, value);

    var buf: [max_path]u8 = undefined;
    var it = settings.map.iterator();

    while (it.next()) |entry| {
        const path = try pathFor(&buf, entry.key_ptr.*);

        if (std.mem.eql(u8, path, forward) or std.mem.eql(u8, path, "kernel/domainname"))
            continue;

        try write(proc, path, entry.value_ptr.*);
    }
}

test "sysctl keys use relative procfs paths with no traversal or aliases" {
    var buf: [max_path]u8 = undefined;

    try std.testing.expectEqualStrings("net/ipv4/ip_forward", try pathFor(&buf, "net.ipv4.ip_forward"));
    try std.testing.expectEqualStrings("net/ipv4/conf/eth0.1/rp_filter", try pathFor(&buf, "net/ipv4/conf/eth0.1/rp_filter"));

    for ([_][]const u8{ "", "/net/ipv4", "net..ipv4", "net/ipv4/../kernel", "net/ipv4//x", "net.ipv4.", "net.ipv4.x\x00y", "kernel.sem\n" }) |key| {
        try std.testing.expectError(error.InvalidSysctlKey, pathFor(&buf, key));
    }

    var ns = NamespaceConfig{ .new_network = true };
    var entries: Settings = .{};
    const a = std.testing.allocator;

    defer entries.map.deinit(a);
    try entries.map.put(a, "net/ipv4/ip_forward", "1");
    try entries.map.put(a, "net.ipv4.ip_forward", "0");
    try std.testing.expectError(error.DuplicateSysctl, configure(entries, &ns));
}

test "sysctls require a newly created namespace, including when joining by path" {
    var ns = NamespaceConfig{ .new_network = false, .new_ipc = false, .new_uts = false };

    for (0..2) |_| {
        try std.testing.expectError(error.SysctlRequiresNewNetworkNamespace, validateEntry("net/ipv6/conf/all/forwarding", "1", ns));
        try std.testing.expectError(error.SysctlRequiresNewIpcNamespace, validateEntry("kernel/sem", "250 32000 32 128", ns));
        try std.testing.expectError(error.SysctlRequiresNewIpcNamespace, validateEntry("fs/mqueue/msg_max", "12", ns));
        try std.testing.expectError(error.SysctlRequiresNewUtsNamespace, validateEntry("kernel/domainname", "example", ns));
        ns.join.set(.Network, "/proc/self/ns/net");
        ns.join.set(.Ipc, "/proc/self/ns/ipc");
        ns.join.set(.Uts, "/proc/self/ns/uts");
    }
}

test "sysctls reject global controls and invalid values even with private namespaces" {
    const ns = NamespaceConfig{ .new_network = true };

    for ([_][]const u8{ "kernel/core_pattern", "kernel/hostname", "kernel/modules_disabled", "vm/swappiness", "fs/file-max", "kernel/sem_extra" }) |key| {
        try std.testing.expectError(error.UnsupportedSysctl, validateEntry(key, "1", ns));
    }

    for ([_][]const u8{ "", "1\n2", "1\x00", "1\r" }) |value| {
        try std.testing.expectError(error.InvalidSysctlValue, validateEntry("kernel/msgmax", value, ns));
    }

    for (ipc_keys) |key| try validateEntry(key, "1", ns);

    try validateEntry("net/ipv4/ip_unprivileged_port_start", "0", ns);
    try validateEntry("net/ipv6/conf/all/disable_ipv6", "1", ns);
    try validateEntry("net/core/somaxconn", "4096", ns);
    try validateEntry("fs/mqueue/msg_max", "8", ns);
}

test "domainname uses UTS setup and detects conflicting OCI fields" {
    var ns = NamespaceConfig{};
    var entries: Settings = .{};
    const a = std.testing.allocator;

    defer entries.map.deinit(a);
    try std.testing.expectEqual(-1, try openProc(entries));
    try entries.map.put(a, "kernel.domainname", "example.test");
    try configure(entries, &ns);
    try std.testing.expectEqualStrings("example.test", ns.domainname.?);
    try std.testing.expectEqual(-1, try openProc(entries));
    ns.domainname = "other.test";
    try std.testing.expectError(error.ConflictingDomainname, configure(entries, &ns));
}
