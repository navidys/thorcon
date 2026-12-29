// Copy only from the covered directory into a fresh, private tmpfs.
const std = @import("std");
const c = @import("linux_c");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const dir_flags = c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW | c.O_CLOEXEC;
const failed = error.TmpCopyUpFailed;
const CopyError = error{ TmpCopyUpFailed, TmpCopyUpTooDeep, UnsupportedTmpCopyUpEntry };

pub fn openDirectory(path: [*:0]const u8) !c_int {
    const fd = c.open(path, dir_flags);

    if (fd < 0) return failed;

    return fd;
}

pub fn populate(source: c_int, target: [*:0]const u8) !void {
    const dest = try openDirectory(target);

    defer _ = c.close(dest);

    var fs: c.struct_statfs = undefined;

    if (c.fstatfs(dest, &fs) != 0 or fs.f_type != 0x01021994)
        return failed;

    var buf: [16384]u8 = undefined;

    try copyDirectory(source, dest, &buf, 0);
}

fn copyDirectory(src: c_int, dst: c_int, buf: []u8, depth: usize) CopyError!void {
    if (depth >= 128)
        return error.TmpCopyUpTooDeep;

    const fd = c.openat(src, ".", dir_flags);

    if (fd < 0) return failed;
    const dir = c.fdopendir(fd) orelse {
        _ = c.close(fd);

        return failed;
    };
    defer _ = c.closedir(dir);

    while (true) {
        std.c._errno().* = 0;
        const entry: ?*c.struct_dirent = c.readdir(dir);
        const item = entry orelse {
            if (std.c._errno().* != 0) return failed;

            break;
        };
        const name: [*:0]const u8 = @ptrCast(&item.d_name);

        if (std.mem.eql(u8, std.mem.span(name), ".") or std.mem.eql(u8, std.mem.span(name), ".."))
            continue;

        try copyEntry(src, dst, name, buf, depth);
    }
}

fn copyEntry(src: c_int, dst: c_int, name: [*:0]const u8, buf: []u8, depth: usize) CopyError!void {
    var st: c.struct_stat = undefined;

    if (c.fstatat(src, name, &st, c.AT_SYMLINK_NOFOLLOW) != 0)
        return failed;

    const kind = st.st_mode & c.S_IFMT;

    if (kind == c.S_IFLNK) {
        const n = c.readlinkat(src, name, buf.ptr, buf.len);

        if (n <= 0 or n >= buf.len) return failed;
        buf[@intCast(n)] = 0;

        if (c.symlinkat(@ptrCast(buf.ptr), dst, name) != 0 or
            c.fchownat(dst, name, st.st_uid, st.st_gid, c.AT_SYMLINK_NOFOLLOW) != 0) return failed;

        return;
    }

    if (kind != c.S_IFREG and kind != c.S_IFDIR)
        return error.UnsupportedTmpCopyUpEntry;

    const how = c.struct_open_how{
        .flags = c.O_RDONLY | c.O_NOFOLLOW | c.O_NONBLOCK | c.O_CLOEXEC,
        .resolve = c.RESOLVE_BENEATH | c.RESOLVE_NO_XDEV | c.RESOLVE_NO_SYMLINKS,
    };
    const raw = sys.openat2(src, name, &how);

    if (linux.errno(raw) != .SUCCESS)
        return failed;

    const input: c_int = @intCast(raw);

    defer _ = c.close(input);

    if (c.fstat(input, &st) != 0 or st.st_mode & c.S_IFMT != kind)
        return failed;

    const output = if (kind == c.S_IFDIR) blk: {
        if (c.mkdirat(dst, name, 0o700) != 0) return failed;
        break :blk c.openat(dst, name, dir_flags);
    } else c.openat(dst, name, c.O_WRONLY | c.O_CREAT | c.O_EXCL | c.O_CLOEXEC | c.O_NOFOLLOW, @as(c.mode_t, 0o600));

    if (output < 0) return failed;
    defer _ = c.close(output);

    if (kind == c.S_IFDIR) {
        try copyDirectory(input, output, buf, depth + 1);
    } else {
        while (true) {
            const n = c.read(input, buf.ptr, buf.len);

            if (n < 0 and std.c._errno().* == c.EINTR) continue;

            if (n < 0) return failed;

            if (n == 0) break;
            var offset: usize = 0;

            while (offset < n) {
                const count = c.write(output, buf[offset..].ptr, @as(usize, @intCast(n)) - offset);

                if (count < 0 and std.c._errno().* == c.EINTR) continue;

                if (count <= 0) return failed;
                offset += @intCast(count);
            }
        }
    }

    if (c.fchown(output, st.st_uid, st.st_gid) != 0 or c.fchmod(output, st.st_mode & 0o7777) != 0)
        return failed;
}
