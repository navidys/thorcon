// Linux calls without matching typed wrappers in Zig 0.17.1.
// Return the raw result for linux.errno(), including on failure.
const linux = @import("std").os.linux;
const c = @import("linux_c");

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
