// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const oci = @import("ocispec").runtime;
const seccomp = @import("seccomp.zig");

/// Describe the build independently of host permissions, kernel and state.
pub fn json(allocator: std.mem.Allocator, version: []const u8, commit: []const u8) ![]u8 {
    const disabled = .{ .enabled = false };
    var buf: [32]u8 = undefined;
    const lib_version = try seccomp.libraryVersion(&buf);

    return std.json.Stringify.valueAlloc(allocator, .{
        .ociVersionMin = "1.0.0",
        .ociVersionMax = "1.3.0",
        .hooks = std.meta.tags(@import("hooks.zig").Stage),
        .mountOptions = @import("rootfs.zig").mount_options,
        .linux = .{
            .namespaces = @import("namespace.zig").order,
            .capabilities = std.meta.tags(oci.Capability),
            .cgroup = .{ .v1 = false, .v2 = true, .systemd = true, .systemdUser = true, .rdma = true },
            .seccomp = .{
                .enabled = true,
                .actions = seccomp.supported_actions,
                .operators = std.meta.tags(oci.LinuxSeccompOperator),
                .archs = std.meta.tags(oci.LinuxSeccompArch),
                .knownFlags = std.meta.tags(oci.LinuxSeccompFilterFlag),
                .supportedFlags = seccomp.supported_flags,
            },
            .apparmor = disabled,
            // Exec labels alone do not provide container-wide SELinux support.
            .selinux = disabled,
            .intelRdt = disabled,
            .mountExtensions = .{ .idmap = .{ .enabled = true } },
            .netDevices = disabled,
            .memoryPolicy = .{ .modes = [_][]const u8{}, .flags = [_][]const u8{} },
        },
        // Annotations pass through to OCI hooks. Thorcon interprets no keys.
        .potentiallyUnsafeConfigAnnotations = [_][]const u8{},
        .annotations = .{
            .@"io.github.seccomp.libseccomp.version" = lib_version,
            .@"io.github.thorcon.version" = version,
            .@"io.github.thorcon.commit" = commit,
        },
    }, .{ .whitespace = .indent_2 });
}

fn contains(list: std.json.Value, name: []const u8) bool {
    for (list.array.items) |item| {
        if (std.mem.eql(u8, item.string, name)) return true;
    }

    return false;
}

test "OCI feature report uses wire names and the supplied build version" {
    const a = std.testing.allocator;
    const bytes = try json(a, "1.2.3-test", "abc1234");

    defer a.free(bytes);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, bytes, .{});

    defer parsed.deinit();

    const report = parsed.value.object;
    const testing = std.testing;

    try testing.expectEqualStrings("1.0.0", report.get("ociVersionMin").?.string);
    try testing.expectEqualStrings("1.3.0", report.get("ociVersionMax").?.string);
    try testing.expectEqualStrings("1.2.3-test", report.get("annotations").?.object.get("io.github.thorcon.version").?.string);
    try testing.expectEqualStrings("abc1234", report.get("annotations").?.object.get("io.github.thorcon.commit").?.string);
    try testing.expectEqual(0, report.get("potentiallyUnsafeConfigAnnotations").?.array.items.len);
    const hooks = report.get("hooks").?;

    try testing.expectEqual(6, hooks.array.items.len);
    try testing.expect(contains(hooks, "startContainer"));
    try testing.expect(contains(report.get("mountOptions").?, "rprivate"));
    const linux = report.get("linux").?.object;

    try testing.expect(linux.get("mountExtensions").?.object.get("idmap").?.object.get("enabled").?.bool);
    try testing.expect(contains(report.get("mountOptions").?, "idmap"));
    try testing.expect(contains(report.get("mountOptions").?, "ridmap"));
    try testing.expect(contains(linux.get("namespaces").?, "network"));
    try testing.expect(contains(linux.get("capabilities").?, "CAP_SYS_ADMIN"));

    const cgroup = linux.get("cgroup").?.object;
    try testing.expect(!cgroup.get("v1").?.bool and cgroup.get("v2").?.bool);
    try testing.expect(!linux.get("selinux").?.object.get("enabled").?.bool);

    const policy = linux.get("memoryPolicy").?.object;
    try testing.expectEqual(0, policy.get("modes").?.array.items.len);
    try testing.expectEqual(0, policy.get("flags").?.array.items.len);
}

test "seccomp report distinguishes recognized flags from enforceable rules" {
    const a = std.testing.allocator;
    const bytes = try json(a, "dev", "unknown");

    defer a.free(bytes);

    const parsed = try std.json.parseFromSlice(std.json.Value, a, bytes, .{});

    defer parsed.deinit();

    const filter = parsed.value.object.get("linux").?.object.get("seccomp").?.object;

    try std.testing.expect(filter.get("enabled").?.bool);
    try std.testing.expect(contains(filter.get("actions").?, "SCMP_ACT_ERRNO"));
    try std.testing.expect(!contains(filter.get("actions").?, "SCMP_ACT_NOTIFY"));
    try std.testing.expect(contains(filter.get("operators").?, "SCMP_CMP_MASKED_EQ"));
    try std.testing.expect(contains(filter.get("archs").?, "SCMP_ARCH_AARCH64"));
    try std.testing.expect(contains(filter.get("supportedFlags").?, "SECCOMP_FILTER_FLAG_TSYNC"));
    const wait = "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV";

    try std.testing.expect(contains(filter.get("knownFlags").?, wait));
    try std.testing.expect(!contains(filter.get("supportedFlags").?, wait));
}
