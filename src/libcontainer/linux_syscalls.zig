// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Linux syscall helpers shared by the container runtime.
const linux = @import("std").os.linux;
const builtin = @import("builtin");

// Filesystem identifiers from linux/magic.h for statfs.f_type.
pub const CGROUP2_SUPER_MAGIC = 0x63677270;
pub const DEVPTS_SUPER_MAGIC = 0x1cd1;
pub const NSFS_MAGIC = 0x6e736673;
pub const PROC_SUPER_MAGIC = 0x9fa0;
pub const TMPFS_MAGIC = 0x01021994;

/// Linux clone3(2) version 0. Later fields are omitted.
pub const CloneArgs = extern struct {
    flags: u64 = 0,
    pidfd: u64 = 0,
    child_tid: u64 = 0,
    parent_tid: u64 = 0,
    exit_signal: u64 = 0,
    stack: u64 = 0,
    stack_size: u64 = 0,
    tls: u64 = 0,
};

/// Linux capability ABI v3. Zig 0.17.1 uses usize for the kernel's int PID.
pub const CapHeader = extern struct {
    version: u32 = 0x20080522,
    pid: linux.pid_t = 0,
};

/// Linux sock_fprog points to a sequence of 8-byte classic BPF instructions.
pub const SockFprog = extern struct {
    len: u16,
    filter: [*]const u64,
};

comptime {
    if (@sizeOf(CloneArgs) != 64 or @offsetOf(CloneArgs, "parent_tid") != 24)
        @compileError("Unexpected clone_args version 0 layout");

    if (@sizeOf(CapHeader) != 8 or @offsetOf(CapHeader, "pid") != 4)
        @compileError("Unexpected capability header layout");

    if (@offsetOf(SockFprog, "filter") != @sizeOf(usize) or @sizeOf(SockFprog) != 2 * @sizeOf(usize))
        @compileError("Unexpected sock_fprog layout");
}

// Match the raw syscall ABI. Some 32-bit targets only expose statfs64,
// while x32 uses the same statfs syscall as x86_64.
const use_statfs64 = !@hasField(linux.SYS, "statfs");
const StatfsWord = if (builtin.cpu.arch == .x86_64 or @sizeOf(usize) == 8) i64 else u32;

pub const Statfs = if (builtin.cpu.arch.isMips())
    MipsStatfs
else if (builtin.cpu.arch == .s390x)
    GenericStatfs(u32, u64, 5)
else
    GenericStatfs(StatfsWord, if (use_statfs64) u64 else StatfsWord, 4);

fn GenericStatfs(comptime Word: type, comptime Count: type, comptime spare: usize) type {
    return extern struct {
        f_type: Word,
        f_bsize: Word,
        f_blocks: Count,
        f_bfree: Count,
        f_bavail: Count,
        f_files: Count,
        f_ffree: Count,
        f_fsid: [2]i32,
        f_namelen: Word,
        f_frsize: Word,
        f_flags: Word,
        f_spare: [spare]Word,
    };
}

// MIPS places f_frsize before the counters and f_bavail after f_ffree.
const MipsStatfs = extern struct {
    f_type: c_long,
    f_bsize: c_long,
    f_frsize: c_long,
    f_blocks: c_long,
    f_bfree: c_long,
    f_files: c_long,
    f_ffree: c_long,
    f_bavail: c_long,
    f_fsid: [2]i32,
    f_namelen: c_long,
    f_flags: c_long,
    f_spare: [5]c_long,
};

/// Linux mount_setattr(2) version 0. Unspecified fields must be zero.
pub const MountAttr = extern struct {
    attr_set: u64 = 0,
    attr_clr: u64 = 0,
    propagation: u64 = 0,
    userns_fd: u64 = 0,
};

/// Linux openat2(2) version 0. Non-creating opens require a zero mode.
pub const OpenHow = extern struct {
    flags: u64 = 0,
    mode: u64 = 0,
    resolve: u64 = 0,
};

// Linux statfs.f_flags and openat2 resolve bits missing from std.os.linux.
pub const ST_RDONLY = 1;
pub const RESOLVE = struct {
    pub const NO_XDEV = 0x01;
    pub const NO_MAGICLINKS = 0x02;
    pub const NO_SYMLINKS = 0x04;
    pub const BENEATH = 0x08;
    pub const IN_ROOT = 0x10;
};

/// Use the target's open flag layout for interfaces taking an integer mask.
pub fn openBits(flags: linux.O) u32 {
    return @bitCast(flags);
}

// Linux UAPI bits missing from std.os.linux (linux/mount.h and linux/nsfs.h).
pub const MS_NOSYMFOLLOW = 1 << 8;
pub const OPEN_TREE_CLONE: u32 = 1;
pub const NS_GET_NSTYPE = linux.IOCTL.IO(0xb7, 3);

// mount_setattr uses a different flag layout from mount.
pub const MOUNT_ATTR = struct {
    pub const RDONLY = 1 << @bitOffsetOf(linux.MOUNT_ATTR, "RDONLY");
    pub const NOATIME = 1 << @bitOffsetOf(linux.MOUNT_ATTR, "NOATIME");
    pub const STRICTATIME = 1 << @bitOffsetOf(linux.MOUNT_ATTR, "STRICTATIME");
    pub const NODIRATIME = 1 << @bitOffsetOf(linux.MOUNT_ATTR, "NODIRATIME");
    pub const NOSYMFOLLOW = 1 << @bitOffsetOf(linux.MOUNT_ATTR, "NOSYMFOLLOW");
    pub const IDMAP: u64 = 0x00100000;
    // Clearing atime requires the entire field, including the reserved bit.
    pub const ATIME = 0x70;
};

pub const move_from_fd = linux.MOVE_MOUNT{
    .F_SYMLINKS = false,
    .F_AUTOMOUNTS = false,
    .F_EMPTY_PATH = true,
    .T_SYMLINKS = false,
    .T_AUTOMOUNTS = false,
    .T_EMPTY_PATH = false,
    .SET_GROUP = false,
};
pub const move_between_fds = blk: {
    var flags = move_from_fd;
    flags.T_EMPTY_PATH = true;
    break :blk flags;
};

pub const clone_tree_flags = OPEN_TREE_CLONE | openBits(.{ .CLOEXEC = true });

// These wrappers return raw syscall results for linux.errno().
pub fn statfs(path: [*:0]const u8, stats: *Statfs) usize {
    if (use_statfs64)
        return linux.syscall3(.statfs64, @intFromPtr(path), @sizeOf(Statfs), @intFromPtr(stats));

    return linux.syscall2(.statfs, @intFromPtr(path), @intFromPtr(stats));
}

pub fn fstatfs(fd: linux.fd_t, stats: *Statfs) usize {
    const descriptor: usize = @bitCast(@as(isize, fd));

    if (use_statfs64)
        return linux.syscall3(.fstatfs64, descriptor, @sizeOf(Statfs), @intFromPtr(stats));

    return linux.syscall2(.fstatfs, descriptor, @intFromPtr(stats));
}

pub fn openat2(dir: linux.fd_t, path: [*:0]const u8, how: *const OpenHow) usize {
    return linux.syscall4(
        .openat2,
        @bitCast(@as(isize, dir)),
        @intFromPtr(path),
        @intFromPtr(how),
        @sizeOf(OpenHow),
    );
}

pub fn openTree(dir: linux.fd_t, path: [*:0]const u8, flags: u32) usize {
    return linux.syscall3(
        .open_tree,
        @bitCast(@as(isize, dir)),
        @intFromPtr(path),
        flags,
    );
}

pub fn mountSetattr(dir: linux.fd_t, path: [*:0]const u8, flags: u32, attr: *const MountAttr) usize {
    return linux.syscall5(
        .mount_setattr,
        @bitCast(@as(isize, dir)),
        @intFromPtr(path),
        flags,
        @intFromPtr(attr),
        @sizeOf(MountAttr),
    );
}

pub fn waitpid(pid: linux.pid_t, status: ?*i32, flags: u32) usize {
    var ignored: i32 = undefined;
    return linux.waitpid(pid, status orelse &ignored, flags);
}

pub const Stat = linux.Statx;

pub fn fstatat(dir: linux.fd_t, path: [*:0]const u8, info: *Stat, flags: u32) linux.E {
    return linux.errno(linux.statx(dir, path, flags | linux.AT.NO_AUTOMOUNT, .BASIC_STATS, info));
}

pub fn fstat(fd: linux.fd_t, info: *Stat) linux.E {
    return fstatat(fd, "", info, linux.AT.EMPTY_PATH);
}

pub fn stat(path: [*:0]const u8, info: *Stat) linux.E {
    return fstatat(linux.AT.FDCWD, path, info, 0);
}

pub fn lstat(path: [*:0]const u8, info: *Stat) linux.E {
    return fstatat(linux.AT.FDCWD, path, info, linux.AT.SYMLINK_NOFOLLOW);
}

// Linux dev_t encoding, including the high bits used by userspace.
pub fn makeDev(major: u64, minor: u64) u64 {
    return (minor & 0xff) | ((major & 0xfff) << 8) |
        ((minor & 0xffffff00) << 12) | ((major & 0xfffff000) << 32);
}

pub fn device(info: Stat) u64 {
    return makeDev(info.dev_major, info.dev_minor);
}

/// Borrows the directory descriptor. Names are valid until the next call.
pub const DirIterator = struct {
    fd: linux.fd_t,
    buf: [4096]u8 align(@alignOf(linux.dirent64)) = undefined,
    pos: usize = 0,
    end: usize = 0,
    last_error: linux.E = .SUCCESS,

    pub fn next(self: *DirIterator) error{ReadDirectoryFailed}!?[*:0]const u8 {
        while (self.pos == self.end) {
            const rc = linux.getdents64(self.fd, &self.buf, self.buf.len);
            switch (linux.errno(rc)) {
                .INTR => continue,
                .SUCCESS => if (rc == 0) return null,
                else => |err| {
                    self.last_error = err;
                    return error.ReadDirectoryFailed;
                },
            }
            self.pos = 0;
            self.end = rc;
        }
        const entry: *const linux.dirent64 = @ptrCast(@alignCast(&self.buf[self.pos]));
        self.pos += entry.reclen;
        return @ptrCast(&entry.name);
    }
};

/// Replace the final six Xs and create the entry exclusively. Returns the
/// raw syscall result for linux.errno() (a file descriptor or zero on success).
pub fn createTemp(template: [:0]u8, kind: enum { file, directory }) usize {
    const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    const suffix = template[template.len - 6 ..];
    for (0..100) |_| {
        var filled: usize = 0;
        while (filled < suffix.len) {
            const rc = linux.getrandom(suffix[filled..].ptr, suffix.len - filled, 0);
            switch (linux.errno(rc)) {
                .INTR => continue,
                .SUCCESS => filled += rc,
                else => return rc,
            }
        }
        for (suffix) |*byte| byte.* = alphabet[byte.* & 63];
        const rc = switch (kind) {
            .file => linux.open(template.ptr, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600),
            .directory => linux.mkdir(template.ptr, 0o700),
        };
        if (linux.errno(rc) != .EXIST) return rc;
    }
    return @bitCast(-@as(isize, @backingInt(linux.E.EXIST)));
}

test "metadata helpers return native errors for missing paths and invalid descriptors" {
    const std = @import("std");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var info: Stat = undefined;
    try std.testing.expectEqual(linux.E.NOENT, fstatat(tmp.dir.handle, "missing", &info, 0));
    try std.testing.expectEqual(linux.E.BADF, fstat(-1, &info));
    try std.testing.expectEqual(linux.E.SUCCESS, fstat(tmp.dir.handle, &info));
}

test "openat2 accepts a directory and rejects escape with RESOLVE_BENEATH" {
    const std = @import("std");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const how = OpenHow{
        .flags = openBits(.{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }),
        .resolve = RESOLVE.BENEATH,
    };
    const opened = openat2(tmp.dir.handle, ".", &how);
    switch (linux.errno(opened)) {
        .NOSYS, .PERM => return error.SkipZigTest,
        .SUCCESS => {},
        else => return error.OpenDirectoryFailed,
    }
    defer _ = linux.close(@intCast(opened));

    const parent = openat2(tmp.dir.handle, "..", &how);
    if (linux.errno(parent) == .SUCCESS) _ = linux.close(@intCast(parent));
    try std.testing.expectEqual(linux.E.XDEV, linux.errno(parent));
}

test "mount_setattr version 0 layout and defaults" {
    const std = @import("std");
    try std.testing.expectEqual(32, @sizeOf(MountAttr));
    const attr: MountAttr = .{ .propagation = linux.MS.PRIVATE };
    const expected = [_]u64{ 0, 0, linux.MS.PRIVATE, 0 };
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&attr));
}

test "statfs and fstatfs agree on procfs type and mount flags" {
    const std = @import("std");
    const opened = linux.open("/proc", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(opened));
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);

    var path_info: Statfs = undefined;
    var fd_info: Statfs = undefined;
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(statfs("/proc", &path_info)));
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fstatfs(fd, &fd_info)));
    try std.testing.expectEqual(PROC_SUPER_MAGIC, path_info.f_type);
    try std.testing.expectEqual(path_info.f_type, fd_info.f_type);
    try std.testing.expectEqual(path_info.f_flags, fd_info.f_flags);
    try std.testing.expect(path_info.f_bsize > 0);
    try std.testing.expectEqual(linux.E.BADF, linux.errno(fstatfs(-1, &fd_info)));
}

test "Linux statfs layouts match kernel sizes and flag offsets" {
    const std = @import("std");

    inline for (.{
        .{ GenericStatfs(i64, i64, 4), 120, 56, 80 },
        .{ GenericStatfs(u32, u32, 4), 64, 28, 44 },
        .{ GenericStatfs(u32, u64, 4), std.mem.alignForward(usize, 84, @alignOf(u64)), 48, 64 },
        .{ GenericStatfs(u32, u64, 5), 88, 48, 64 },
        .{ MipsStatfs, 15 * @sizeOf(c_long) + 8, 8 * @sizeOf(c_long), 9 * @sizeOf(c_long) + 8 },
    }) |layout| {
        const T = layout[0];

        try std.testing.expectEqual(layout[1], @sizeOf(T));
        try std.testing.expectEqual(layout[2], @offsetOf(T, "f_fsid"));
        try std.testing.expectEqual(layout[3], @offsetOf(T, "f_flags"));
    }
}

test "openat2 version 0 layout and defaults" {
    const std = @import("std");
    try std.testing.expectEqual(24, @sizeOf(OpenHow));
    const how: OpenHow = .{ .flags = 1, .resolve = RESOLVE.BENEATH };
    const expected = [_]u64{ 1, 0, RESOLVE.BENEATH };
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&expected), std.mem.asBytes(&how));
}
