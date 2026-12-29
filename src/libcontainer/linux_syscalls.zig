// Linux syscall helpers shared by the container runtime.
const linux = @import("std").os.linux;
const c = @import("linux_c");

// Use the target headers for the kernel's filesystem statistics layout.
pub const Statfs = c.struct_statfs;

// These wrappers return raw syscall results for linux.errno().
pub fn fstatfs(fd: linux.fd_t, stats: *Statfs) usize {
    return linux.syscall2(.fstatfs, @bitCast(@as(isize, fd)), @intFromPtr(stats));
}

pub fn openat2(dir: c_int, path: [*:0]const u8, how: *const c.struct_open_how) usize {
    return linux.syscall4(
        .openat2,
        @bitCast(@as(isize, dir)),
        @intFromPtr(path),
        @intFromPtr(how),
        @sizeOf(c.struct_open_how),
    );
}

pub fn openTree(dir: c_int, path: [*:0]const u8, flags: c_uint) usize {
    return linux.syscall3(
        .open_tree,
        @bitCast(@as(isize, dir)),
        @intFromPtr(path),
        flags,
    );
}

pub fn mountSetattr(dir: c_int, path: [*:0]const u8, flags: c_uint, attr: *const c.struct_mount_attr) usize {
    return linux.syscall5(
        .mount_setattr,
        @bitCast(@as(isize, dir)),
        @intFromPtr(path),
        flags,
        @intFromPtr(attr),
        @sizeOf(c.struct_mount_attr),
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
