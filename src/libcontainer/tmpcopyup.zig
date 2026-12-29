// Copy only from the covered directory into a fresh, private tmpfs.
const std = @import("std");
const c = @import("linux_c");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const dir_flags: linux.O = .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
const failed = error.TmpCopyUpFailed;
const CopyError = error{ TmpCopyUpFailed, TmpCopyUpTooDeep, UnsupportedTmpCopyUpEntry };

pub fn openDirectory(path: [*:0]const u8) !c_int {
    const fd = sys.result(linux.open(path, dir_flags, 0));

    if (fd < 0) return failed;

    return fd;
}

pub fn populate(source: c_int, target: [*:0]const u8) !void {
    const dest = try openDirectory(target);

    defer _ = linux.close(dest);

    var fs: c.struct_statfs = undefined;

    if (sys.result(sys.fstatfs(dest, &fs)) != 0 or fs.f_type != 0x01021994)
        return failed;

    var buf: [16384]u8 = undefined;

    try copyDirectory(source, dest, &buf, 0);
}

fn copyDirectory(src: c_int, dst: c_int, buf: []u8, depth: usize) CopyError!void {
    if (depth >= 128)
        return error.TmpCopyUpTooDeep;

    const fd = sys.result(linux.openat(src, ".", dir_flags, 0));

    if (fd < 0) return failed;
    defer _ = linux.close(fd);

    var entries: sys.DirIterator = .{ .fd = fd };
    while (entries.next() catch return failed) |name| {
        if (std.mem.eql(u8, std.mem.span(name), ".") or std.mem.eql(u8, std.mem.span(name), ".."))
            continue;

        try copyEntry(src, dst, name, buf, depth);
    }
}

fn copyEntry(src: c_int, dst: c_int, name: [*:0]const u8, buf: []u8, depth: usize) CopyError!void {
    var st: sys.Stat = undefined;

    if (sys.fstatat(src, name, &st, c.AT_SYMLINK_NOFOLLOW) != 0)
        return failed;

    const kind = st.mode & c.S_IFMT;

    if (kind == c.S_IFLNK) {
        const n = sys.count(linux.readlinkat(src, name, buf.ptr, buf.len));

        if (n <= 0 or n >= buf.len) return failed;
        buf[@intCast(n)] = 0;

        if (sys.result(linux.symlinkat(@ptrCast(buf.ptr), dst, name)) != 0 or
            sys.result(linux.fchownat(dst, name, st.uid, st.gid, c.AT_SYMLINK_NOFOLLOW)) != 0) return failed;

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

    defer _ = linux.close(input);

    if (sys.fstat(input, &st) != 0 or st.mode & c.S_IFMT != kind)
        return failed;

    const output = if (kind == c.S_IFDIR) blk: {
        if (sys.result(linux.mkdirat(dst, name, 0o700)) != 0) return failed;
        break :blk sys.result(linux.openat(dst, name, dir_flags, 0));
    } else sys.result(linux.openat(dst, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, @as(c.mode_t, 0o600)));

    if (output < 0) return failed;
    defer _ = linux.close(output);

    if (kind == c.S_IFDIR) {
        try copyDirectory(input, output, buf, depth + 1);
    } else {
        while (true) {
            const n = sys.count(linux.read(input, buf.ptr, buf.len));

            if (n < 0 and std.c._errno().* == c.EINTR) continue;

            if (n < 0) return failed;

            if (n == 0) break;
            var offset: usize = 0;

            while (offset < n) {
                const count = sys.count(linux.write(output, buf[offset..].ptr, @as(usize, @intCast(n)) - offset));

                if (count < 0 and std.c._errno().* == c.EINTR) continue;

                if (count <= 0) return failed;
                offset += @intCast(count);
            }
        }
    }

    if (sys.result(linux.fchown(output, st.uid, st.gid)) != 0 or sys.result(linux.fchmod(output, st.mode & 0o7777)) != 0)
        return failed;
}
