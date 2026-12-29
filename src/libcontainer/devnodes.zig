// OCI linux.devices creates filesystem entries, independently of cgroup access rules.
const std = @import("std");
const c = @import("linux_c");
const rootfs = @import("rootfs.zig");
const linux = std.os.linux;
pub const Device = @import("ocispec").runtime.LinuxDevice;

fn kind(d: Device) c.mode_t {
    return switch (d.type) {
        .C, .U => c.S_IFCHR,
        .B => c.S_IFBLK,
        .P => c.S_IFIFO,
        .A => unreachable,
    };
}

fn number(d: Device) c.dev_t {
    return if (d.type == .P)
        0
    else
        c.thorcon_makedev(@intCast(d.major), @intCast(d.minor));
}

pub fn validate(list: []const Device) !void {
    for (list, 0..) |d, i| {
        try rootfs.validateTarget(d.path);

        if (d.type == .A or (d.type != .P and
            (d.major < 0 or d.major > 0xfff or d.minor < 0 or d.minor > 0xfffff)))
            return error.InvalidDevice;

        if ((d.fileMode orelse 0) > 0o7777 or d.uid == std.math.maxInt(u32) or d.gid == std.math.maxInt(u32))
            return error.InvalidDevice;

        for (list[0..i]) |prev| {
            if (std.mem.eql(u8, prev.path, d.path))
                return error.DuplicateDevice;
        }
    }
}

fn matches(d: Device, st: c.struct_stat) bool {
    if (st.st_mode & c.S_IFMT != kind(d) or st.st_rdev != number(d))
        return false;

    if (d.fileMode) |mode|
        if (st.st_mode & 0o7777 != mode) return false;

    if (d.uid) |uid|
        if (st.st_uid != uid) return false;

    if (d.gid) |gid|
        if (st.st_gid != gid) return false;

    return true;
}

pub const Node = struct {
    device: Device,
    tree: c_int = -1,

    // Pin and inspect the actual mount, never chmod or chown a host device.
    pub fn pin(self: *Node, source: [*:0]const u8) !void {
        const tree = linux.syscall3(
            .open_tree,
            @as(usize, @bitCast(@as(isize, c.AT_FDCWD))),
            @intFromPtr(source),
            @as(c_uint, c.OPEN_TREE_CLONE | c.O_CLOEXEC),
        );

        if (linux.errno(tree) != .SUCCESS)
            return error.RootlessDeviceUnavailable;

        self.tree = @intCast(tree);
        var st: c.struct_stat = undefined;

        if (c.fstat(self.tree, &st) != 0 or !matches(self.device, st))
            return error.RootlessDeviceMismatch;
    }

    pub fn install(self: Node) !void {
        const root = c.open("/", c.O_PATH | c.O_DIRECTORY | c.O_CLOEXEC);

        if (root < 0)
            return error.DeviceCreationFailed;

        defer _ = c.close(root);
        try self.installAt(root);
    }

    fn installAt(self: Node, root: c_int) !void {
        const d = self.device;
        var buf: [4096]u8 = undefined;
        var parts = std.mem.splitScalar(u8, d.path[1..], '/');
        var dir = root;

        defer if (dir != root) {
            _ = c.close(dir);
        };
        var part = parts.next().?;

        while (parts.next()) |next| {
            const name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{part}, 0);

            if (c.mkdirat(dir, name.ptr, 0o755) != 0 and std.c._errno().* != c.EEXIST)
                return error.DeviceCreationFailed;

            const child = c.openat(dir, name.ptr, c.O_DIRECTORY | c.O_NOFOLLOW | c.O_PATH | c.O_CLOEXEC);

            if (child < 0)
                return error.InvalidDevicePath;

            if (dir != root) _ = c.close(dir);
            dir = child;
            part = next;
        }

        const name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{part}, 0);
        var st: c.struct_stat = undefined;

        if (c.fstatat(dir, name.ptr, &st, c.AT_SYMLINK_NOFOLLOW) == 0) {
            if (!matches(d, st))
                return error.DeviceMismatch;

            return;
        }

        if (std.c._errno().* != c.ENOENT)
            return error.DeviceCreationFailed;

        if (self.tree >= 0) {
            const fd = c.openat(dir, name.ptr, c.O_CREAT | c.O_EXCL | c.O_CLOEXEC | c.O_WRONLY, @as(c.mode_t, 0o600));

            if (fd < 0)
                return error.DeviceCreationFailed;

            defer _ = c.close(fd);

            const empty: [*:0]const u8 = "";

            const rc = linux.syscall5(
                .move_mount,
                @intCast(self.tree),
                @intFromPtr(empty),
                @intCast(fd),
                @intFromPtr(empty),
                @as(c_uint, c.MOVE_MOUNT_F_EMPTY_PATH | c.MOVE_MOUNT_T_EMPTY_PATH),
            );

            if (linux.errno(rc) != .SUCCESS)
                return error.MountFailed;

            return;
        }

        // Init is single-threaded. Restore its umask before executing hooks.
        const previous = c.umask(0);

        defer _ = c.umask(previous);

        const mode = d.fileMode orelse 0o666;

        if (c.mknodat(dir, name.ptr, kind(d) | mode, number(d)) != 0)
            return error.DeviceCreationFailed;

        if (d.uid != null or d.gid != null) {
            if (c.fchownat(dir, name.ptr, d.uid orelse std.math.maxInt(u32), d.gid orelse std.math.maxInt(u32), c.AT_SYMLINK_NOFOLLOW) != 0)
                return error.DeviceOwnershipFailed;
        }

        if (c.fstatat(dir, name.ptr, &st, c.AT_SYMLINK_NOFOLLOW) != 0 or !matches(d, st))
            return error.DeviceMismatch;
    }
};

test "device validation rejects invalid numbers, types, duplicate and unsafe paths" {
    var d = Device{ .path = "/dev/test", .type = .B, .major = 8, .minor = 666 };

    try validate(&.{d});
    try std.testing.expectEqual(c.thorcon_makedev(8, 666), number(d));
    try std.testing.expectEqual(@as(c.mode_t, c.S_IFBLK), kind(d));
    try std.testing.expectError(error.DuplicateDevice, validate(&.{ d, d }));
    d.minor = 1 << 20;
    try std.testing.expectError(error.InvalidDevice, validate(&.{d}));
    d.minor = 1;
    d.major = -1;
    try std.testing.expectError(error.InvalidDevice, validate(&.{d}));
    d.major = 1;
    d.type = .A;
    try std.testing.expectError(error.InvalidDevice, validate(&.{d}));
    d.type = .U;
    try std.testing.expectEqual(@as(c.mode_t, c.S_IFCHR), kind(d));

    for ([_][]const u8{ "dev/test", "/dev/../file", "/dev/./test", "/dev/test\x00x" }) |path| {
        d.path = path;
        try std.testing.expectError(error.InvalidMountPoint, validate(&.{d}));
    }
}

test "FIFO creation respects mode and ownership and rejects conflicting entries and symlinks" {
    var tmp = std.testing.tmpDir(.{});

    defer tmp.cleanup();

    const fd = tmp.dir.handle;
    var node = Node{ .device = .{
        .path = "/dev/nested/test3",
        .type = .P,
        .major = 8,
        .minor = 666,
        .fileMode = 0o660,
        .uid = c.geteuid(),
        .gid = c.getegid(),
    } };
    try node.installAt(fd);
    try node.installAt(fd);
    var st: c.struct_stat = undefined;

    try std.testing.expectEqual(0, c.fstatat(fd, "dev/nested/test3", &st, c.AT_SYMLINK_NOFOLLOW));
    try std.testing.expectEqual(@as(c.mode_t, c.S_IFIFO | 0o660), st.st_mode);
    node.device.fileMode = 0o600;
    try std.testing.expectError(error.DeviceMismatch, node.installAt(fd));
    try std.testing.expectEqual(0, c.symlinkat("dev", fd, "alias"));
    node.device.path = "/alias/test";
    try std.testing.expectError(error.InvalidDevicePath, node.installAt(fd));
    node.device.path = "/alias";
    try std.testing.expectError(error.DeviceMismatch, node.installAt(fd));
}
