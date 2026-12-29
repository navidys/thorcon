// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

// Copy only from the covered directory into a fresh, private tmpfs.
const std = @import("std");
const sys = @import("linux_syscalls.zig");
const linux = std.os.linux;
const dir_flags: linux.O = .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };
const failed = error.TmpCopyUpFailed;
const CopyError = error{ TmpCopyUpFailed, TmpCopyUpTooDeep, UnsupportedTmpCopyUpEntry };

pub fn openDirectory(path: [*:0]const u8) !linux.fd_t {
    const fd_rc = linux.open(path, dir_flags, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return failed;
    const fd: linux.fd_t = @intCast(fd_rc);

    return fd;
}

pub fn populate(source: linux.fd_t, target: [*:0]const u8) !void {
    const dest = try openDirectory(target);

    defer _ = linux.close(dest);

    var fs: sys.Statfs = undefined;

    if (linux.errno(sys.fstatfs(dest, &fs)) != .SUCCESS or fs.f_type != sys.TMPFS_MAGIC)
        return failed;

    var buf: [16384]u8 = undefined;

    try copyDirectory(source, dest, &buf, 0);
}

fn copyDirectory(src: linux.fd_t, dst: linux.fd_t, buf: []u8, depth: usize) CopyError!void {
    if (depth >= 128)
        return error.TmpCopyUpTooDeep;

    const fd_rc = linux.openat(src, ".", dir_flags, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return failed;
    const fd: linux.fd_t = @intCast(fd_rc);
    defer _ = linux.close(fd);

    var entries: sys.DirIterator = .{ .fd = fd };
    while (entries.next() catch return failed) |name| {
        if (std.mem.eql(u8, std.mem.span(name), ".") or std.mem.eql(u8, std.mem.span(name), ".."))
            continue;

        try copyEntry(src, dst, name, buf, depth);
    }
}

fn copyEntry(src: linux.fd_t, dst: linux.fd_t, name: [*:0]const u8, buf: []u8, depth: usize) CopyError!void {
    var st: sys.Stat = undefined;

    if (sys.fstatat(src, name, &st, linux.AT.SYMLINK_NOFOLLOW) != .SUCCESS)
        return failed;

    const kind = st.mode & linux.S.IFMT;

    if (kind == linux.S.IFLNK) {
        const n = linux.readlinkat(src, name, buf.ptr, buf.len);

        if (linux.errno(n) != .SUCCESS or n == 0 or n >= buf.len) return failed;
        buf[n] = 0;

        if (linux.errno(linux.symlinkat(@ptrCast(buf.ptr), dst, name)) != .SUCCESS or
            linux.errno(linux.fchownat(dst, name, st.uid, st.gid, linux.AT.SYMLINK_NOFOLLOW)) != .SUCCESS) return failed;

        return;
    }

    if (kind != linux.S.IFREG and kind != linux.S.IFDIR)
        return error.UnsupportedTmpCopyUpEntry;

    const how = sys.OpenHow{
        .flags = sys.openBits(.{ .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }),
        .resolve = sys.RESOLVE.BENEATH | sys.RESOLVE.NO_XDEV | sys.RESOLVE.NO_SYMLINKS,
    };
    const raw = sys.openat2(src, name, &how);

    if (linux.errno(raw) != .SUCCESS)
        return failed;

    const input: linux.fd_t = @intCast(raw);

    defer _ = linux.close(input);

    if (sys.fstat(input, &st) != .SUCCESS or st.mode & linux.S.IFMT != kind)
        return failed;

    const output_rc = if (kind == linux.S.IFDIR) blk: {
        if (linux.errno(linux.mkdirat(dst, name, 0o700)) != .SUCCESS) return failed;
        break :blk linux.openat(dst, name, dir_flags, 0);
    } else linux.openat(dst, name, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, @as(linux.mode_t, 0o600));

    if (linux.errno(output_rc) != .SUCCESS) return failed;
    const output: linux.fd_t = @intCast(output_rc);
    defer _ = linux.close(output);

    if (kind == linux.S.IFDIR) {
        try copyDirectory(input, output, buf, depth + 1);
    } else {
        while (true) {
            const n = linux.read(input, buf.ptr, buf.len);

            const read_err = linux.errno(n);
            if (read_err == .INTR) continue;

            if (read_err != .SUCCESS) return failed;

            if (n == 0) break;
            var offset: usize = 0;

            while (offset < n) {
                const count = linux.write(output, buf[offset..].ptr, n - offset);

                const write_err = linux.errno(count);
                if (write_err == .INTR) continue;

                if (write_err != .SUCCESS or count == 0) return failed;
                offset += count;
            }
        }
    }

    if (linux.errno(linux.fchown(output, st.uid, st.gid)) != .SUCCESS or linux.errno(linux.fchmod(output, st.mode & 0o7777)) != .SUCCESS)
        return failed;
}
