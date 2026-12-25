const std = @import("std");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("sys/mount.h");
    @cInclude("sys/stat.h");
    @cInclude("sys/sysmacros.h");
    @cInclude("sys/types.h");
    @cInclude("errno.h");
});

extern "c" fn pivot_root(
    new_root: [*:0]const u8,
    put_old: [*:0]const u8,
) c_int;

pub const RootfsError = error{
    MountFailed,
    UnmountFailed,
    MkdirFailed,
    ChdirFailed,
    PivotRootFailed,
    RemoveFailed,
    DeviceCreationFailed,
    SymlinkFailed,
    InvalidMountPoint,
};

pub const MountConfig = struct {
    source: ?[*:0]const u8 = null,
    target: [*:0]const u8,
    filesystem: ?[*:0]const u8 = null,
    flags: c_ulong = 0,
    data: ?[*:0]const u8 = null,
};

pub fn setup(
    rootfs_path: [*:0]const u8,
) RootfsError!void {
    std.log.debug(
        "setup rootfs: {s}",
        .{rootfs_path},
    );

    // 1. Prevent mount propagation to the host.
    try mountFilesystem(.{
        .target = "/",
        .flags = c.MS_REC | c.MS_PRIVATE,
    });

    // 2. Make rootfs a mount point.
    try mountFilesystem(.{
        .source = rootfs_path,
        .target = rootfs_path,
        .flags = c.MS_BIND | c.MS_REC,
    });

    // 3. Enter the new root filesystem.
    try changeDirectory(rootfs_path);

    // 4. Prepare the old-root directory.
    try makeDirectory(".oldroot", 0o700);

    // 5. Switch to the container root filesystem.
    if (pivot_root(".", ".oldroot") != 0) {
        logErrno("pivot_root", rootfs_path);
        return error.PivotRootFailed;
    }

    // 6. Change working directory to the new root.
    try changeDirectory("/");

    // 7. Detach the old host root filesystem.
    if (c.umount2("/.oldroot", c.MNT_DETACH) != 0) {
        logErrno("umount2", "/.oldroot");
        return error.UnmountFailed;
    }

    // 8. Remove the old-root directory.
    if (c.rmdir("/.oldroot") != 0) {
        logErrno("rmdir", "/.oldroot");
        return error.RemoveFailed;
    }

    // 9. Prepare container mount points.
    try prepareDirectories();

    // 10. Mount virtual filesystems.
    try mountProc();
    try mountSys();
    try mountCgroup();
    try mountDev();
    try mountDevPts();
    try mountDevShm();
    try mountDevMqueue();
    try mountRun();
    try mountTmp();

    // 11. Create standard devices and symlinks.
    try createDevices();
    try createDeviceLinks();

    // 12. Setup mtab
    try setupMtab();

    std.log.debug("container rootfs ready", .{});
}

// --------------------------------------------------
// Directory preparation
// --------------------------------------------------

fn prepareDirectories() RootfsError!void {
    try makeDirectory("/proc", 0o555);
    try makeDirectory("/sys", 0o555);
    try makeDirectory("/dev", 0o755);
    try makeDirectory("/run", 0o755);
    try makeDirectory("/tmp", 0o1777);
}

fn makeDirectory(
    path: [*:0]const u8,
    mode: c.mode_t,
) RootfsError!void {
    if (c.mkdir(path, mode) == 0)
        return;

    const err = std.c._errno().*;

    if (err == c.EEXIST) {
        var info: c.struct_stat = undefined;

        if (c.lstat(path, &info) != 0) {
            logErrno("lstat", path);
            return error.MkdirFailed;
        }

        if ((info.st_mode & c.S_IFMT) != c.S_IFDIR)
            return error.InvalidMountPoint;

        return;
    }

    logErrno("mkdir", path);
    return error.MkdirFailed;
}

fn changeDirectory(
    path: [*:0]const u8,
) RootfsError!void {
    if (c.chdir(path) != 0) {
        logErrno("chdir", path);
        return error.ChdirFailed;
    }
}

// --------------------------------------------------
// Generic mount operation
// --------------------------------------------------

pub fn mountFilesystem(
    config: MountConfig,
) RootfsError!void {
    std.log.debug(
        "mount filesystem: {s}",
        .{config.target},
    );

    const data: ?*const anyopaque =
        if (config.data) |value|
            @ptrCast(value)
        else
            null;

    if (c.mount(
        config.source,
        config.target,
        config.filesystem,
        config.flags,
        data,
    ) != 0) {
        logErrno("mount", config.target);
        return error.MountFailed;
    }
}

// --------------------------------------------------
// /proc
// --------------------------------------------------

fn mountProc() RootfsError!void {
    try mountFilesystem(.{
        .source = "proc",
        .target = "/proc",
        .filesystem = "proc",
        .flags = c.MS_NOSUID |
            c.MS_NODEV |
            c.MS_NOEXEC,
    });
}

// --------------------------------------------------
// //sys/fs/cgroup
// --------------------------------------------------

fn mountCgroup() RootfsError!void {
    try mountFilesystem(.{
        .source = "cgroup2",
        .target = "/sys/fs/cgroup",
        .filesystem = "cgroup2",
        .flags = c.MS_RDONLY |
            c.MS_NOSUID |
            c.MS_NODEV |
            c.MS_NOEXEC,
    });
}

// --------------------------------------------------
// /sys
// --------------------------------------------------

fn mountSys() RootfsError!void {
    try mountFilesystem(.{
        .source = "sysfs",
        .target = "/sys",
        .filesystem = "sysfs",
        .flags = c.MS_RDONLY |
            c.MS_NOSUID |
            c.MS_NODEV |
            c.MS_NOEXEC,
    });
}

// --------------------------------------------------
// /dev
// --------------------------------------------------

fn mountDev() RootfsError!void {
    try mountFilesystem(.{
        .source = "tmpfs",
        .target = "/dev",
        .filesystem = "tmpfs",
        .flags = c.MS_NOSUID |
            c.MS_NOEXEC,
        .data = "mode=0755,size=65536k",
    });

    // These directories must be created AFTER
    // mounting tmpfs on /dev.
    try makeDirectory("/dev/pts", 0o755);
    try makeDirectory("/dev/shm", 0o1777);
    try makeDirectory("/dev/mqueue", 0o755);
}

// --------------------------------------------------
// /dev/pts
// --------------------------------------------------

fn mountDevPts() RootfsError!void {
    try mountFilesystem(.{
        .source = "devpts",
        .target = "/dev/pts",
        .filesystem = "devpts",
        .flags = c.MS_NOSUID |
            c.MS_NOEXEC,
        .data = "newinstance,ptmxmode=0666,mode=0620,gid=5",
    });
}

// --------------------------------------------------
// /dev/shm
// --------------------------------------------------

fn mountDevShm() RootfsError!void {
    try mountFilesystem(.{
        .source = "shm",
        .target = "/dev/shm",
        .filesystem = "tmpfs",
        .flags = c.MS_NOSUID |
            c.MS_NODEV |
            c.MS_NOEXEC,
        .data = "mode=1777,size=65536k",
    });
}

// --------------------------------------------------
// /dev/mqueue
// --------------------------------------------------

fn mountDevMqueue() RootfsError!void {
    try mountFilesystem(.{
        .source = "mqueue",
        .target = "/dev/mqueue",
        .filesystem = "mqueue",
        .flags = c.MS_NOSUID |
            c.MS_NODEV |
            c.MS_NOEXEC,
    });
}

// --------------------------------------------------
// /run
// --------------------------------------------------

fn mountRun() RootfsError!void {
    try mountFilesystem(.{
        .source = "tmpfs",
        .target = "/run",
        .filesystem = "tmpfs",
        .flags = c.MS_NOSUID |
            c.MS_NODEV,
        .data = "mode=0755,size=65536k",
    });
}

// --------------------------------------------------
// /tmp
// --------------------------------------------------

fn mountTmp() RootfsError!void {
    try mountFilesystem(.{
        .source = "tmpfs",
        .target = "/tmp",
        .filesystem = "tmpfs",
        .flags = c.MS_NOSUID |
            c.MS_NODEV,
        .data = "mode=1777,size=65536k",
    });
}

// --------------------------------------------------
// /etc/mtab
// --------------------------------------------------
fn setupMtab() RootfsError!void {
    const path = "/etc/mtab";
    const target = "/proc/self/mounts";

    var info: c.struct_stat = undefined;

    if (c.lstat(path, &info) == 0) {
        // Preserve an existing file or symbolic link.
        return;
    }

    if (std.c._errno().* != c.ENOENT) {
        logErrno("lstat", path);
        return error.SymlinkFailed;
    }

    try makeDirectory("/etc", 0o755);

    if (c.symlink(target, path) != 0) {
        logErrno("symlink", path);
        return error.SymlinkFailed;
    }

    std.log.debug("created /etc/mtab", .{});
}

// --------------------------------------------------
// Standard character devices
// --------------------------------------------------

const Device = struct {
    path: [*:0]const u8,
    major: u32,
    minor: u32,
    mode: c.mode_t = 0o666,
};

fn createDevices() RootfsError!void {
    const devices = [_]Device{
        .{
            .path = "/dev/null",
            .major = 1,
            .minor = 3,
        },
        .{
            .path = "/dev/zero",
            .major = 1,
            .minor = 5,
        },
        .{
            .path = "/dev/full",
            .major = 1,
            .minor = 7,
        },
        .{
            .path = "/dev/random",
            .major = 1,
            .minor = 8,
        },
        .{
            .path = "/dev/urandom",
            .major = 1,
            .minor = 9,
        },
        .{
            .path = "/dev/tty",
            .major = 5,
            .minor = 0,
        },
    };

    for (devices) |device| {
        try createDevice(device);
    }
}

fn createDevice(device: Device) RootfsError!void {
    const dev = c.gnu_dev_makedev(
        device.major,
        device.minor,
    );

    const mode: c.mode_t =
        @as(c.mode_t, @intCast(c.S_IFCHR)) |
        device.mode;

    if (c.mknod(device.path, mode, dev) != 0) {
        logErrno("mknod", device.path);
        return error.DeviceCreationFailed;
    }

    if (c.chmod(device.path, device.mode) != 0) {
        logErrno("chmod", device.path);
        return error.DeviceCreationFailed;
    }
}

// --------------------------------------------------
// Standard device symbolic links
// --------------------------------------------------

fn createDeviceLinks() RootfsError!void {
    try createSymlink(
        "pts/ptmx",
        "/dev/ptmx",
    );

    try createSymlink(
        "/proc/self/fd",
        "/dev/fd",
    );

    try createSymlink(
        "/proc/self/fd/0",
        "/dev/stdin",
    );

    try createSymlink(
        "/proc/self/fd/1",
        "/dev/stdout",
    );

    try createSymlink(
        "/proc/self/fd/2",
        "/dev/stderr",
    );
}

fn createSymlink(
    target: [*:0]const u8,
    link_path: [*:0]const u8,
) RootfsError!void {
    if (c.symlink(target, link_path) != 0) {
        logErrno("symlink", link_path);
        return error.SymlinkFailed;
    }
}

// --------------------------------------------------
// Error diagnostics
// --------------------------------------------------

fn logErrno(
    operation: []const u8,
    path: [*:0]const u8,
) void {
    const err = std.c._errno().*;

    std.log.err(
        "{s}({s}) failed: errno={d}",
        .{ operation, path, err },
    );
}
