const std = @import("std");

const c = @import("linux_c");
const sys = @import("linux_syscalls.zig");
const devnodes = @import("devnodes.zig");
const linux = std.os.linux;

pub const RootfsError = error{
    MountFailed,
    UnmountFailed,
    MkdirFailed,
    ChdirFailed,
    PivotRootFailed,
    ChrootFailed,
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
    recursive: bool = false,
    changed: c_ulong = 0,
    subtree: c_ulong = 0,
    subtree_changed: c_ulong = 0,
    copy_up: bool = false,
    propagation: c_ulong = 0,
    tree: c_int = -1,
    default_devpts: bool = false,
};

const Mount = @import("ocispec").runtime.Mount;

const defaults = [_]MountConfig{
    .{ .source = "proc", .target = "/proc", .filesystem = "proc", .flags = restricted },
    .{ .source = "sysfs", .target = "/sys", .filesystem = "sysfs", .flags = restricted | c.MS_RDONLY },
    .{ .source = "cgroup2", .target = "/sys/fs/cgroup", .filesystem = "cgroup2", .flags = restricted | c.MS_RDONLY },
    .{ .source = "tmpfs", .target = "/dev", .filesystem = "tmpfs", .flags = c.MS_NOSUID | c.MS_NOEXEC, .data = "mode=0755,size=65536k" },
    .{ .source = "devpts", .target = "/dev/pts", .filesystem = "devpts", .flags = c.MS_NOSUID | c.MS_NOEXEC, .default_devpts = true },
    .{ .source = "shm", .target = "/dev/shm", .filesystem = "tmpfs", .flags = restricted, .data = "mode=1777,size=65536k" },
    .{ .source = "mqueue", .target = "/dev/mqueue", .filesystem = "mqueue", .flags = restricted },
    .{ .source = "tmpfs", .target = "/run", .filesystem = "tmpfs", .flags = c.MS_NOSUID | c.MS_NODEV, .data = "mode=0755,size=65536k" },
    .{ .source = "tmpfs", .target = "/tmp", .filesystem = "tmpfs", .flags = c.MS_NOSUID | c.MS_NODEV, .data = "mode=1777,size=65536k" },
};
const restricted = c.MS_NOSUID | c.MS_NODEV | c.MS_NOEXEC;

fn eq(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn validString(s: []const u8) bool {
    return s.len != 0 and std.mem.indexOfScalar(u8, s, 0) == null;
}

pub fn validateTarget(path: []const u8) !void {
    if (!validString(path) or path[0] != '/' or path.len >= 4096)
        return error.InvalidMountPoint;

    if (eq(path, "/.oldroot") or std.mem.startsWith(u8, path, "/.oldroot/"))
        return error.InvalidMountPoint;

    var parts = std.mem.splitScalar(u8, path[1..], '/');

    while (parts.next()) |part| {
        if (part.len == 0 or eq(part, ".") or eq(part, ".."))
            return error.InvalidMountPoint;
    }
}

const atime_mask: c_ulong = c.MS_STRICTATIME | c.MS_RELATIME | c.MS_NOATIME;
const bind_mask: c_ulong = restricted | c.MS_RDONLY | c.MS_NOSYMFOLLOW | c.MS_NODIRATIME | atime_mask;
const Flag = struct { set: []const u8, clear: []const u8 = "", mask: c_ulong };
const flags = [_]Flag{
    .{ .set = "ro", .clear = "rw", .mask = c.MS_RDONLY },
    .{ .set = "nosuid", .clear = "suid", .mask = c.MS_NOSUID },
    .{ .set = "nodev", .clear = "dev", .mask = c.MS_NODEV },
    .{ .set = "noexec", .clear = "exec", .mask = c.MS_NOEXEC },
    .{ .set = "sync", .clear = "async", .mask = c.MS_SYNCHRONOUS },
    .{ .set = "nodiratime", .clear = "diratime", .mask = c.MS_NODIRATIME },
    .{ .set = "lazytime", .clear = "nolazytime", .mask = c.MS_LAZYTIME },
    .{ .set = "nosymfollow", .clear = "symfollow", .mask = c.MS_NOSYMFOLLOW },
    .{ .set = "silent", .clear = "loud", .mask = c.MS_SILENT },
    .{ .set = "mand", .clear = "nomand", .mask = c.MS_MANDLOCK },
    .{ .set = "iversion", .clear = "noiversion", .mask = c.MS_I_VERSION },
    .{ .set = "dirsync", .mask = c.MS_DIRSYNC },
    .{ .set = "remount", .mask = c.MS_REMOUNT },
};

const propagation_names = .{ "private", "shared", "slave", "unbindable" };

pub const mount_options = [_][]const u8{
    "async",
    "atime",
    "bind",
    "defaults",
    "dev",
    "diratime",
    "dirsync",
    "exec",
    "iversion",
    "lazytime",
    "loud",
    "mand",
    "noatime",
    "nodev",
    "nodiratime",
    "noexec",
    "noiversion",
    "nolazytime",
    "nomand",
    "norelatime",
    "nostrictatime",
    "nosuid",
    "nosymfollow",
    "private",
    "ratime",
    "rbind",
    "rdev",
    "rdiratime",
    "relatime",
    "remount",
    "rexec",
    "rnoatime",
    "rnodev",
    "rnodiratime",
    "rnoexec",
    "rnorelatime",
    "rnostrictatime",
    "rnosuid",
    "rnosymfollow",
    "ro",
    "rprivate",
    "rrelatime",
    "rro",
    "rrw",
    "rshared",
    "rslave",
    "rstrictatime",
    "rsuid",
    "rsymfollow",
    "runbindable",
    "rw",
    "shared",
    "silent",
    "slave",
    "strictatime",
    "suid",
    "symfollow",
    "sync",
    "tmpcopyup",
    "unbindable",
};

fn changeFlag(m: *MountConfig, mask: c_ulong, value: c_ulong, recursive: bool) void {
    m.flags = (m.flags & ~mask) | value;
    m.changed |= mask;

    if (recursive) {
        m.subtree = (m.subtree & ~mask) | value;
        m.subtree_changed |= mask;
    }
}

fn parseFlag(m: *MountConfig, name: []const u8, recursive: bool) bool {
    for (flags) |flag| {
        if (recursive and flag.mask & bind_mask == 0) continue;
        const set = eq(name, flag.set);

        if (!set and (flag.clear.len == 0 or !eq(name, flag.clear)))
            continue;

        changeFlag(m, flag.mask, if (set) flag.mask else 0, recursive);

        return true;
    }

    const value: c_ulong = if (eq(name, "noatime"))
        c.MS_NOATIME
    else if (eq(name, "strictatime") or eq(name, "norelatime"))
        c.MS_STRICTATIME
    else if (eq(name, "atime") or eq(name, "relatime") or eq(name, "nostrictatime"))
        c.MS_RELATIME
    else
        return false;

    changeFlag(m, atime_mask, value, recursive);

    return true;
}

fn parseMount(a: std.mem.Allocator, bundle: []const u8, m: Mount) !MountConfig {
    try validateTarget(m.destination);
    const kind = m.type orelse "bind";
    const source = m.source orelse kind;

    if (!validString(source) or !validString(kind))
        return error.InvalidMount;

    var result = MountConfig{ .target = (try a.dupeSentinel(u8, m.destination, 0)).ptr };
    var bind = eq(kind, "bind");

    for (m.options orelse &.{}) |opt| {
        if (eq(opt, "bind") or eq(opt, "rbind")) bind = true;
    }

    var private_pts = false;
    var data: std.ArrayList(u8) = .empty;
    options: for (m.options orelse &.{}) |opt| {
        if (!validString(opt) or std.mem.indexOfScalar(u8, opt, ',') != null)
            return error.InvalidMountOption;

        if (eq(opt, "defaults")) continue;

        if (eq(opt, "bind") or eq(opt, "rbind")) {
            result.recursive = eq(opt, "rbind");

            continue;
        }

        const recursive = opt[0] == 'r';
        const mode = if (recursive) opt[1..] else opt;

        inline for (propagation_names, .{ c.MS_PRIVATE, c.MS_SHARED, c.MS_SLAVE, c.MS_UNBINDABLE }) |name, flag| {
            if (eq(mode, name)) {
                result.propagation = flag;

                if (recursive) result.propagation |= c.MS_REC;
                continue :options;
            }
        }

        // A bind reuses its source filesystem, so tmpfs creation options have no effect.
        if (bind and (std.mem.startsWith(u8, opt, "mode=") or std.mem.startsWith(u8, opt, "size=")))
            continue;

        if (parseFlag(&result, opt, false) or (recursive and parseFlag(&result, mode, true)))
            continue;

        if (eq(opt, "tmpcopyup")) {
            if (bind or !eq(kind, "tmpfs"))
                return error.InvalidMountOption;

            result.copy_up = true;

            continue;
        }

        if (eq(opt, "newinstance")) private_pts = true;

        if (data.items.len != 0)
            try data.append(a, ',');

        try data.appendSlice(a, opt);
    }

    if (bind) {
        if (m.source == null or data.items.len != 0 or result.flags & ~(bind_mask | c.MS_REMOUNT | c.MS_SILENT) != 0)
            return error.UnsupportedBindMount;

        result.source = if (source[0] == '/')
            (try a.dupeSentinel(u8, source, 0)).ptr
        else
            (try std.fs.path.joinZ(a, &.{ bundle, source })).ptr;
    } else {
        const fs = if (eq(kind, "cgroup")) "cgroup2" else kind;

        if (!eq(fs, "tmpfs") and !eq(fs, "proc") and !eq(fs, "sysfs") and !eq(fs, "devpts") and !eq(fs, "mqueue") and !eq(fs, "cgroup2"))
            return error.UnsupportedFilesystem;

        if (eq(fs, "devpts") and !private_pts)
            return error.PrivateDevptsRequired;

        if (eq(fs, "proc")) result.flags |= restricted;

        if (eq(fs, "sysfs") or eq(fs, "cgroup2"))
            result.flags |= restricted | c.MS_RDONLY;

        result.source = (try a.dupeSentinel(u8, source, 0)).ptr;
        result.filesystem = (try a.dupeSentinel(u8, fs, 0)).ptr;

        if (data.items.len != 0)
            result.data = (try a.dupeSentinel(u8, data.items, 0)).ptr;
    }

    if (eq(m.destination, "/dev") and (bind or !eq(kind, "tmpfs") or result.flags & (c.MS_NODEV | c.MS_RDONLY) != 0))
        return error.PrivateDevRequired;

    return result;
}

// Build all strings and validate the entire list before creating namespaces.
pub fn plan(a: std.mem.Allocator, bundle: []const u8, mounts: ?[]const Mount, console: bool) ![]MountConfig {
    const entries = mounts orelse return a.dupe(MountConfig, &defaults);
    const result = try a.alloc(MountConfig, entries.len);
    var dev = false;
    var pts = false;

    for (entries, 0..) |entry, i| {
        const dest = entry.destination;

        result[i] = try parseMount(a, bundle, entry);

        for (result[0..i]) |prev| {
            const parent = std.mem.span(prev.target);

            if (eq(dest, parent))
                return error.DuplicateMount;

            // Never create mount points inside a host bind.
            if (prev.filesystem == null and std.mem.startsWith(u8, dest, parent) and dest.len > parent.len and dest[parent.len] == '/')
                return error.NestedBindTarget;
        }

        if (eq(dest, "/dev")) dev = true;

        if (eq(dest, "/dev/pts"))
            pts = dev and result[i].filesystem != null and eq(std.mem.span(result[i].filesystem.?), "devpts");

        if (console and eq(dest, "/dev/console"))
            return error.InvalidMountPoint;
    }

    if (console and !pts)
        return error.PrivateDevptsRequired;

    return result;
}

// Clone host bind sources before switching roots. Detached mount descriptors
// remain usable after the old root has been unmounted.
pub fn cloneBind(m: *MountConfig) !void {
    var opts: c_uint = c.OPEN_TREE_CLONE | c.O_CLOEXEC;

    if (m.recursive) opts |= c.AT_RECURSIVE;

    const fd = sys.openTree(c.AT_FDCWD, m.source.?, opts);
    const err = linux.errno(fd);

    if (err != .SUCCESS) {
        std.log.err("open_tree({s}) failed: errno={t}", .{ m.source.?, err });

        return error.BindSourceFailed;
    }

    m.tree = @intCast(fd);

    // Recursive options include the root. Later non-recursive overrides
    // only affect the root of this detached tree.
    try bindAttributes(m.tree, m.subtree, m.subtree_changed, c.AT_RECURSIVE);
    const local = (m.changed | m.flags) & (~m.subtree_changed | (m.flags ^ m.subtree));

    try bindAttributes(m.tree, m.flags, local, 0);
}

fn bindAttributes(fd: c_int, value: c_ulong, changed: c_ulong, scope: c_uint) !void {
    if (changed & bind_mask == 0) return;
    var attr = std.mem.zeroes(c.struct_mount_attr);
    const low = restricted | c.MS_RDONLY;

    attr.attr_set = value & changed & low;
    attr.attr_clr = ~value & changed & low;

    if (changed & atime_mask != 0) {
        attr.attr_clr |= c.MOUNT_ATTR__ATIME;

        if (value & c.MS_STRICTATIME != 0)
            attr.attr_set |= c.MOUNT_ATTR_STRICTATIME;

        if (value & c.MS_NOATIME != 0)
            attr.attr_set |= c.MOUNT_ATTR_NOATIME;
    }

    inline for (.{ c.MS_NODIRATIME, c.MS_NOSYMFOLLOW }, .{ c.MOUNT_ATTR_NODIRATIME, c.MOUNT_ATTR_NOSYMFOLLOW }) |ms, bit| {
        if (changed & ms != 0) {
            if (value & ms != 0)
                attr.attr_set |= bit
            else
                attr.attr_clr |= bit;
        }
    }

    try applyAttributes(fd, "", @as(c_uint, c.AT_EMPTY_PATH) | scope, attr);
}

fn setAttributes(fd: c_int, path: [*:0]const u8, opts: c_uint, mask: u64) !void {
    var attr = std.mem.zeroes(c.struct_mount_attr);

    attr.attr_set = mask;
    try applyAttributes(fd, path, opts, attr);
}

fn applyAttributes(fd: c_int, path: [*:0]const u8, opts: c_uint, attr: c.struct_mount_attr) !void {
    const err = linux.errno(sys.mountSetattr(fd, path, opts, &attr));

    if (err != .SUCCESS) {
        std.log.err("mount_setattr({s}) failed: errno={t}", .{ path, err });

        return error.MountFailed;
    }
}

fn applyMount(m: MountConfig) !void {
    var file = false;

    if (m.tree >= 0) {
        var stat: sys.Stat = undefined;

        if (sys.fstat(m.tree, &stat) != .SUCCESS)
            return error.BindSourceFailed;

        file = stat.mode & c.S_IFMT != c.S_IFDIR;
    }
    // Reject symlinks in every component, including the final target.
    var path: [4096]u8 = undefined;
    const dest = std.mem.span(m.target);
    @memcpy(path[0..dest.len], dest);

    for (1..dest.len) |i| {
        if (path[i] != '/') continue;
        path[i] = 0;
        try makeDirectory(path[0..i :0].ptr, 0o755);
        path[i] = '/';
    }

    if (file) {
        const fd = linux.open(m.target, .{ .CREAT = true, .EXCL = true, .ACCMODE = .WRONLY, .CLOEXEC = true, .NOFOLLOW = true }, @as(c.mode_t, 0o644));

        if (linux.errno(fd) == .SUCCESS) {
            _ = linux.close(@intCast(fd));
        } else {
            var st: sys.Stat = undefined;

            if (linux.errno(fd) != .EXIST or sys.lstat(m.target, &st) != .SUCCESS or st.mode & c.S_IFMT != c.S_IFREG)
                return error.InvalidMountPoint;
        }
    } else try makeDirectory(m.target, 0o755);

    if (m.tree >= 0) {
        try attachBind(m);
    } else {
        const copy = @import("tmpcopyup.zig");
        const source = if (m.copy_up)
            try copy.openDirectory(m.target)
        else
            -1;

        defer if (source >= 0) {
            _ = linux.close(source);
        };
        // Only remount a filesystem we just created, never the host source.
        var initial = m;

        initial.flags &= ~@as(c_ulong, c.MS_REMOUNT);

        if (m.copy_up) initial.flags &= ~@as(c_ulong, c.MS_RDONLY);
        try mountFilesystem(initial);

        if (m.copy_up)
            try copy.populate(source, m.target);

        if (m.flags & c.MS_REMOUNT != 0) {
            try mountFilesystem(m);
        } else if (m.copy_up and m.flags & c.MS_RDONLY != 0) {
            try setAttributes(c.AT_FDCWD, m.target, 0, c.MOUNT_ATTR_RDONLY);
        }
    }

    if (m.propagation != 0)
        try mountFilesystem(.{ .target = m.target, .flags = m.propagation });
}

fn attachBind(m: MountConfig) !void {
    // Allocate the final mount in OCI order. The pinned tree was cloned
    // before pivot_root and already carries the requested restrictions.
    var opts: c_uint = c.OPEN_TREE_CLONE | c.O_CLOEXEC | c.AT_EMPTY_PATH;

    if (m.recursive) opts |= c.AT_RECURSIVE;
    const fd = sys.openTree(m.tree, "", opts);

    if (linux.errno(fd) != .SUCCESS)
        return error.BindSourceFailed;

    const tree: c_int = @intCast(fd);

    defer _ = linux.close(tree);

    const move_flags: linux.MOVE_MOUNT = @bitCast(@as(u32, c.MOVE_MOUNT_F_EMPTY_PATH));
    const err = linux.errno(linux.move_mount(tree, "", c.AT_FDCWD, m.target, move_flags));

    if (err != .SUCCESS) {
        std.log.err("move_mount({s}) failed: errno={t}", .{ m.target, err });

        return error.MountFailed;
    }
}

pub const Propagation = @import("ocispec").runtime.LinuxRootfsPropagationType;

fn propagationFlag(mode: Propagation) c_ulong {
    return switch (mode) {
        .Private => c.MS_PRIVATE,
        .Slave => c.MS_SLAVE,
        .Shared => c.MS_SHARED,
        .Unbindable => c.MS_UNBINDABLE,
    };
}

fn applyMounts(mounts: []MountConfig, device_mounts: []const MountConfig, nodes: []const devnodes.Node, rootless: bool) !void {
    // Create mtab before host binds so setup cannot write into a bound /etc.
    for (mounts) |m| {
        if (eq(std.mem.span(m.target), "/proc") and m.filesystem != null and eq(std.mem.span(m.filesystem.?), "proc")) {
            if (!rootless or linux.errno(linux.access("/etc", c.W_OK)) == .SUCCESS)
                try setupMtab();

            break;
        }
    }

    for (mounts) |m| {
        try applyMount(m);

        if (eq(std.mem.span(m.target), "/dev")) {
            if (rootless) {
                for (device_mounts) |device| {
                    if (device.tree >= 0)
                        try applyMount(device);
                }
            } else try createDevices(nodes);
            try createDeviceLinks();
        }
    }

    for (nodes) |node| try node.install();
}

// The helper shares init's mount namespace but has its own filesystem
// root. Keep absolute mount targets confined without switching init's root.
fn mountBeforeHooks(mounts: []MountConfig, device_mounts: []const MountConfig, nodes: []const devnodes.Node, rootless: bool) !void {
    const pid_rc = linux.fork();
    if (linux.errno(pid_rc) != .SUCCESS) return error.MountFailed;
    const pid: linux.pid_t = @intCast(pid_rc);

    if (pid == 0) {
        if (linux.errno(linux.chroot(".")) != .SUCCESS or linux.errno(linux.chdir("/")) != .SUCCESS) linux.exit_group(1);
        applyMounts(mounts, device_mounts, nodes, rootless) catch |err| {
            std.log.err("prepare mounts before createContainer: {s}", .{@errorName(err)});
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }

    var status: c_int = 0;

    while (true) switch (linux.errno(sys.waitpid(pid, &status, 0))) {
        .SUCCESS => break,
        .INTR => continue,
        else => return error.MountFailed,
    };

    if (status != 0)
        return error.MountFailed;
}

pub const SetupOptions = struct {
    propagation: Propagation = .Private,
    masked_paths: []const []const u8 = &.{},
    readonly_paths: []const []const u8 = &.{},
    readonly: bool,
    rootless: bool,
    device_nodes: []const devnodes.Device = &.{},
    no_pivot: bool = false,
    container_hooks: ?@import("hooks.zig").Container = null,
};

pub fn setup(
    rootfs_path: [*:0]const u8,
    mounts: []MountConfig,
    readonly: bool,
    rootless: bool,
) !void {
    return setupWithOptions(rootfs_path, mounts, .{ .readonly = readonly, .rootless = rootless });
}

pub fn setupWithOptions(rootfs_path: [*:0]const u8, mounts: []MountConfig, options: SetupOptions) !void {
    const rootless = options.rootless;
    std.log.debug(
        "setup rootfs: {s}",
        .{rootfs_path},
    );

    // Block outward propagation before changing any mounts. A slave must
    // retain its upstream relationship, which MS_PRIVATE would sever.
    const initial: Propagation = if (options.propagation == .Slave)
        .Slave
    else
        .Private;

    try mountFilesystem(.{
        .target = "/",
        .flags = @as(c_ulong, c.MS_REC) | propagationFlag(initial),
    });

    defer for (mounts) |*m| {
        if (m.tree >= 0) _ = linux.close(m.tree);
        m.tree = -1;
    };

    for (mounts) |*m| {
        if (m.default_devpts) {
            m.data = if (rootless)
                "newinstance,ptmxmode=0666,mode=0620"
            else
                "newinstance,ptmxmode=0666,mode=0620,gid=5";
        }

        if (m.filesystem == null)
            try cloneBind(m);
    }

    const nodes = try std.heap.page_allocator.alloc(devnodes.Node, options.device_nodes.len);

    defer std.heap.page_allocator.free(nodes);

    for (nodes, options.device_nodes) |*node, d| node.* = .{ .device = d };
    defer for (nodes) |node| {
        if (node.tree >= 0) _ = linux.close(node.tree);
    };

    for (nodes) |*node| {
        const d = node.device;

        for (mounts) |mount| {
            const target = std.mem.span(mount.target);

            if (eq(d.path, target))
                return error.InvalidDevicePath;

            if (std.mem.startsWith(u8, d.path, target) and d.path[target.len] == '/') {
                // Never create a device inside a host bind or kernel filesystem.
                if (mount.filesystem == null or !eq(std.mem.span(mount.filesystem.?), "tmpfs"))
                    return error.InvalidDevicePath;
            }
        }

        for (devices) |standard| {
            if (eq(d.path, std.mem.span(standard.path)) and
                ((d.type != .C and d.type != .U) or d.major != standard.major or d.minor != standard.minor))
                return error.DeviceMismatch;
        }

        if (rootless and d.type != .P) {
            var path: [4096]u8 = undefined;
            const source = try std.fmt.bufPrintSentinel(&path, "{s}", .{d.path}, 0);
            const host = for (devices) |standard| {
                if ((d.type == .C or d.type == .U) and d.major == standard.major and d.minor == standard.minor)
                    break standard.path;
            } else source.ptr;
            try node.pin(host);
        }
    }

    // Pin host devices before switching roots. User namespaces cannot mknod.
    var device_mounts: [devices.len]MountConfig = @splat(.{ .target = "" });

    defer for (device_mounts) |m| {
        if (m.tree >= 0) _ = linux.close(m.tree);
    };

    if (rootless) for (mounts) |mount| {
        if (!eq(std.mem.span(mount.target), "/dev")) continue;

        for (devices, &device_mounts) |device, *m| {
            if (configured(nodes, device.path)) continue;
            m.* = .{ .source = device.path, .target = device.path };
            try cloneBind(m);
        }
    };

    // The old mount tree cannot be cloned once detached. Prepare one
    // detached null mount per possible file target while it is reachable.
    const masks = try std.heap.page_allocator.alloc(c_int, options.masked_paths.len);

    defer std.heap.page_allocator.free(masks);
    @memset(masks, -1);
    defer for (masks) |fd| {
        if (fd >= 0) _ = linux.close(fd);
    };

    if (masks.len != 0) {
        const null_fd = try openNullDevice();

        defer _ = linux.close(null_fd);

        for (masks) |*mask| {
            const clone = sys.openTree(null_fd, "", c.OPEN_TREE_CLONE | c.O_CLOEXEC | c.AT_EMPTY_PATH);
            const err = linux.errno(clone);

            if (err != .SUCCESS) {
                std.log.err("open_tree(/dev/null) failed: errno={t}", .{err});

                return error.BindSourceFailed;
            }
            mask.* = @intCast(clone);
        }
    }

    // 2. Make rootfs a mount point.
    try mountFilesystem(.{
        .source = rootfs_path,
        .target = rootfs_path,
        .flags = c.MS_BIND | c.MS_REC,
    });

    // 3. Enter the new root filesystem.
    try changeDirectory(rootfs_path);

    if (options.container_hooks) |stage| {
        if (mounts.len != 0 or nodes.len != 0)
            try mountBeforeHooks(mounts, &device_mounts, nodes, rootless);

        try stage.invoke();
    }

    // A mapped root may have no write access to the supplied rootfs.
    // Stack the old mount on the new root and retain it until proc/sys setup.
    var old_root: linux.fd_t = -1;
    if (rootless and !options.no_pivot) {
        const opened = linux.open("/", .{ .DIRECTORY = true, .PATH = true, .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return error.PivotRootFailed;
        old_root = @intCast(opened);
    }

    defer if (old_root >= 0) {
        _ = linux.close(old_root);
    };

    if (options.no_pivot) {
        // Move the private bind mount over / before changing the process
        // root. Both "." and the new root refer to the same mount.
        try mountFilesystem(.{ .source = ".", .target = "/", .flags = c.MS_MOVE });

        const chroot_err = linux.errno(linux.chroot("."));
        if (chroot_err != .SUCCESS) {
            logErrno("chroot", rootfs_path, chroot_err);

            return error.ChrootFailed;
        }
    } else if (rootless) {
        if (linux.errno(linux.syscall2(.pivot_root, @intFromPtr("."), @intFromPtr("."))) != .SUCCESS)
            return error.PivotRootFailed;
    } else {
        try makeDirectory(".oldroot", 0o700);

        const pivot_err = linux.errno(linux.syscall2(.pivot_root, @intFromPtr("."), @intFromPtr(".oldroot")));
        if (pivot_err != .SUCCESS) {
            logErrno("pivot_root", rootfs_path, pivot_err);

            return error.PivotRootFailed;
        }
    }

    // chroot does not change the working directory.
    try changeDirectory("/");

    // User namespaces require visible procfs and sysfs mounts during setup.
    if (!options.no_pivot and !rootless)
        try detachOldRoot();

    if (options.container_hooks == null)
        try applyMounts(mounts, &device_mounts, nodes, rootless);

    if (old_root >= 0) {
        if (linux.errno(linux.fchdir(old_root)) != .SUCCESS or linux.errno(linux.umount2(".", c.MNT_DETACH)) != .SUCCESS)
            return error.UnmountFailed;

        try changeDirectory("/");
    }

    for (options.masked_paths, masks) |path, mask| try protectPath(path, .{ .mask = mask });

    for (options.readonly_paths) |path| try protectPath(path, .readonly);

    if (options.readonly)
        try setAttributes(c.AT_FDCWD, "/", 0, c.MOUNT_ATTR_RDONLY);

    // Apply only to the final root, after pivot_root or MS_MOVE. A shared
    // root now forms a peer group independent of the host.
    try mountFilesystem(.{ .target = "/", .flags = propagationFlag(options.propagation) });
    std.log.debug("container rootfs ready", .{});
}

fn openNullDevice() !c_int {
    const fd_rc = linux.open("/dev/null", .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.InvalidNullDevice;
    const fd: linux.fd_t = @intCast(fd_rc);

    errdefer _ = linux.close(fd);

    var info: sys.Stat = undefined;

    if (sys.fstat(fd, &info) != .SUCCESS or info.mode & c.S_IFMT != c.S_IFCHR or
        sys.makeDev(info.rdev_major, info.rdev_minor) != sys.makeDev(1, 3))
        return error.InvalidNullDevice;
    return fd;
}

fn emptyDirectoryMount() !c_int {
    const opened = linux.fsopen("tmpfs", .{ .CLOEXEC = true });

    if (linux.errno(opened) != .SUCCESS)
        return error.MountFailed;

    const fs: c_int = @intCast(opened);

    defer _ = linux.close(fs);

    if (linux.errno(linux.fsconfig(fs, .CREATE, null, null, 0)) != .SUCCESS)
        return error.MountFailed;

    const attrs: linux.MOUNT_ATTR = @bitCast(@as(u32, restricted | c.MS_RDONLY));
    const tree = linux.fsmount(fs, .{ .CLOEXEC = true }, attrs);

    if (linux.errno(tree) != .SUCCESS)
        return error.MountFailed;

    return @intCast(tree);
}

const PathProtection = union(enum) { mask: c_int, readonly };

fn readonlyMount(fd: c_int, directory: bool) !c_int {
    // Restrict a detached clone, including nested mounts, before attaching
    // it. Never change the attributes of the containing filesystem.
    const scope: c_uint = if (directory) c.AT_RECURSIVE else 0;
    const opts = @as(c_uint, c.OPEN_TREE_CLONE | c.O_CLOEXEC | c.AT_EMPTY_PATH) | scope;
    const clone = sys.openTree(fd, "", opts);

    if (linux.errno(clone) != .SUCCESS)
        return error.BindSourceFailed;

    const tree: c_int = @intCast(clone);

    errdefer _ = linux.close(tree);
    try setAttributes(tree, "", @as(c_uint, c.AT_EMPTY_PATH) | scope, c.MOUNT_ATTR_RDONLY);

    return tree;
}

fn protectPath(path: []const u8, protection: PathProtection) !void {
    try validateTarget(path);
    var buf: [4096]u8 = undefined;
    const target = try std.fmt.bufPrintSentinel(&buf, "{s}", .{path}, 0);
    // Resolve inside the final container root, then mount on the pinned
    // inode. Never follow a procfs magic link or reopen a renamed target.
    const how = c.struct_open_how{
        .flags = c.O_PATH | c.O_CLOEXEC,
        .resolve = c.RESOLVE_IN_ROOT | c.RESOLVE_NO_MAGICLINKS,
    };
    const opened = sys.openat2(c.AT_FDCWD, target.ptr, &how);

    switch (linux.errno(opened)) {
        .SUCCESS => {},
        // A masked ancestor can already have hidden this entry.
        .NOENT => return,
        else => |err| {
            std.log.err("open protected path({s}) failed: errno={t}", .{ target, err });

            return error.InvalidMountPoint;
        },
    }

    const fd: c_int = @intCast(opened);

    defer _ = linux.close(fd);

    var info: sys.Stat = undefined;

    if (sys.fstat(fd, &info) != .SUCCESS)
        return error.InvalidMountPoint;

    const directory = info.mode & c.S_IFMT == c.S_IFDIR;
    const tree = switch (protection) {
        .mask => |null_fd| if (directory) try emptyDirectoryMount() else null_fd,
        .readonly => try readonlyMount(fd, directory),
    };
    defer if (directory or protection == .readonly) {
        _ = linux.close(tree);
    };
    const move_flags: linux.MOVE_MOUNT = @bitCast(@as(u32, c.MOVE_MOUNT_F_EMPTY_PATH | c.MOVE_MOUNT_T_EMPTY_PATH));
    const err = linux.errno(linux.move_mount(tree, "", fd, "", move_flags));

    if (err != .SUCCESS) {
        std.log.err("protect path({s}) failed: errno={t}", .{ target, err });

        return error.MountFailed;
    }
}

fn detachOldRoot() !void {
    const unmount_err = linux.errno(linux.umount2("/.oldroot", c.MNT_DETACH));
    if (unmount_err != .SUCCESS) {
        logErrno("umount2", "/.oldroot", unmount_err);

        return error.UnmountFailed;
    }

    const remove_err = linux.errno(linux.rmdir("/.oldroot"));
    if (remove_err != .SUCCESS) {
        logErrno("rmdir", "/.oldroot", remove_err);

        return error.RemoveFailed;
    }
}

fn makeDirectory(
    path: [*:0]const u8,
    mode: c.mode_t,
) RootfsError!void {
    // A parent mount such as /sys can already be read-only.
    var info: sys.Stat = undefined;

    const stat_err = sys.lstat(path, &info);
    if (stat_err == .SUCCESS) {
        if ((info.mode & c.S_IFMT) != c.S_IFDIR)
            return error.InvalidMountPoint;

        return;
    }

    if (stat_err != .NOENT) {
        logErrno("lstat", path, stat_err);

        return error.MkdirFailed;
    }

    const mkdir_err = linux.errno(linux.mkdir(path, mode));
    if (mkdir_err == .SUCCESS) return;
    logErrno("mkdir", path, mkdir_err);

    return error.MkdirFailed;
}

fn changeDirectory(
    path: [*:0]const u8,
) RootfsError!void {
    const err = linux.errno(linux.chdir(path));
    if (err != .SUCCESS) {
        logErrno("chdir", path, err);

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

    const err = linux.errno(linux.mount(config.source, config.target, config.filesystem, @intCast(config.flags), @intFromPtr(data)));
    if (err != .SUCCESS) {
        logErrno("mount", config.target, err);

        return error.MountFailed;
    }
}

// --------------------------------------------------
// /etc/mtab
// --------------------------------------------------
fn setupMtab() RootfsError!void {
    const path = "/etc/mtab";
    const target = "/proc/self/mounts";

    var info: sys.Stat = undefined;

    const stat_err = sys.lstat(path, &info);
    if (stat_err == .SUCCESS) {
        // Preserve an existing file or symbolic link.
        return;
    }

    if (stat_err != .NOENT) {
        logErrno("lstat", path, stat_err);

        return error.SymlinkFailed;
    }

    try makeDirectory("/etc", 0o755);

    const link_err = linux.errno(linux.symlink(target, path));
    if (link_err != .SUCCESS) {
        logErrno("symlink", path, link_err);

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

fn configured(nodes: []const devnodes.Node, path: [*:0]const u8) bool {
    for (nodes) |node| if (eq(node.device.path, std.mem.span(path))) return true;

    return false;
}

fn createDevices(nodes: []const devnodes.Node) RootfsError!void {
    for (devices) |device| {
        if (configured(nodes, device.path)) continue;
        try createDevice(device);
    }
}

fn createDevice(device: Device) RootfsError!void {
    const dev = sys.makeDev(
        device.major,
        device.minor,
    );

    const mode: c.mode_t =
        @as(c.mode_t, @intCast(c.S_IFCHR)) |
        device.mode;

    const create_err = linux.errno(linux.mknod(device.path, mode, @intCast(dev)));
    if (create_err != .SUCCESS) {
        logErrno("mknod", device.path, create_err);

        return error.DeviceCreationFailed;
    }

    const mode_err = linux.errno(linux.chmod(device.path, device.mode));
    if (mode_err != .SUCCESS) {
        logErrno("chmod", device.path, mode_err);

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
    const err = linux.errno(linux.symlink(target, link_path));
    if (err != .SUCCESS) {
        logErrno("symlink", link_path, err);

        return error.SymlinkFailed;
    }
}

// --------------------------------------------------
// Error diagnostics
// --------------------------------------------------

fn logErrno(
    operation: []const u8,
    path: [*:0]const u8,
    err: linux.E,
) void {
    std.log.err(
        "{s}({s}) failed: errno={t}",
        .{ operation, path, err },
    );
}

test "sample OCI configuration retains mount order, flags and filesystem data" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    const parsed = try @import("ocispec").runtime.Spec.initFromFile(a, "src/libcontainer/testdata/bundle.json");

    defer parsed.deinit();

    const mounts = try plan(a, "/bundle", parsed.value.mounts, true);

    try std.testing.expectEqual(parsed.value.mounts.?.len, mounts.len);

    for (parsed.value.mounts.?, mounts) |entry, m| {
        try std.testing.expectEqualStrings(entry.destination, std.mem.span(m.target));
    }

    try std.testing.expect(mounts[1].flags & c.MS_STRICTATIME != 0);
    try std.testing.expectEqualStrings("mode=755,size=65536k", std.mem.span(mounts[1].data.?));
    try std.testing.expectEqualStrings("cgroup2", std.mem.span(mounts[6].filesystem.?));
    try std.testing.expect(mounts[6].flags & c.MS_RDONLY != 0);
}

test "omitted mounts retain defaults and empty mounts are explicit" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();

    try std.testing.expectEqual(defaults.len, (try plan(a, "/", null, false)).len);
    try std.testing.expectEqual(0, (try plan(a, "/", &.{}, false)).len);
    try std.testing.expectError(error.PrivateDevptsRequired, plan(a, "/", &.{}, true));
}

test "propagation is separate from filesystem data and bind recursion" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    var options = [_][]const u8{ "mode=755", "size=1k", "strictatime", "rshared" };
    const tmp = try parseMount(arena.allocator(), "/", .{ .destination = "/tmp", .type = "tmpfs", .options = &options });

    try std.testing.expectEqualStrings("mode=755,size=1k", std.mem.span(tmp.data.?));
    try std.testing.expectEqual(c.MS_SHARED | c.MS_REC, tmp.propagation);
    const bind = try parseMount(arena.allocator(), "/", .{ .destination = "/data", .source = "/etc", .options = &options });

    try std.testing.expect(!bind.recursive and bind.data == null);
    try std.testing.expectEqual(c.MS_STRICTATIME, bind.flags);
    try std.testing.expectEqual(tmp.propagation, bind.propagation);
}

test "bundle relative binds and unsafe mount targets" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    var options = [_][]const u8{ "rbind", "ro", "nosuid" };
    const bind = Mount{ .destination = "/data", .source = "assets", .options = &options };
    const m = try parseMount(a, "/bundle", bind);

    try std.testing.expectEqualStrings("/bundle/assets", std.mem.span(m.source.?));
    try std.testing.expect(m.recursive);
    try std.testing.expectEqual(c.MS_RDONLY | c.MS_NOSUID, m.flags);
    try std.testing.expectError(error.NestedBindTarget, plan(a, "/", &.{ bind, .{ .type = "tmpfs", .destination = "/data/sub" } }, false));

    for ([_][]const u8{ "/", "relative", "/dev/../tmp", "/a/./b", "/a//b", "/a\x00b" }) |path| {
        try std.testing.expectError(error.InvalidMountPoint, validateTarget(path));
    }

    try std.testing.expectError(error.PrivateDevptsRequired, parseMount(a, "/", .{ .destination = "/dev/pts", .type = "devpts" }));
}

test "all advertised mount options parse without leaking into filesystem data" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();
    try std.testing.expectEqual(60, mount_options.len);

    for (mount_options, 0..) |name, index| {
        if (index != 0)
            try std.testing.expect(std.mem.lessThan(u8, mount_options[index - 1], name));

        var options = [_][]const u8{name};
        const m = try parseMount(arena.allocator(), "/", .{
            .destination = "/mnt",
            .source = "/src",
            .type = "tmpfs",
            .options = &options,
        });
        try std.testing.expect(m.data == null);
        try std.testing.expectEqual(eq(name, "tmpcopyup"), m.copy_up);
    }
}

test "recursive mount options are independent of bind recursion and local overrides" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);

    defer arena.deinit();

    const a = arena.allocator();
    var options = [_][]const u8{ "rbind", "rro", "rw", "rnoexec", "rexec", "nosuid", "rnosymfollow", "symfollow", "rstrictatime", "relatime" };
    const m = try parseMount(a, "/", .{ .destination = "/dest", .source = "/src", .options = &options });

    try std.testing.expect(m.recursive);
    try std.testing.expectEqual(c.MS_NOSUID | c.MS_RELATIME, m.flags);
    try std.testing.expectEqual(c.MS_RDONLY | c.MS_NOSYMFOLLOW | c.MS_STRICTATIME, m.subtree);
    try std.testing.expect(m.subtree_changed & c.MS_NOEXEC != 0);
    try std.testing.expect(m.subtree_changed & c.MS_NOSUID == 0);
    var copy = [_][]const u8{"tmpcopyup"};

    try std.testing.expectError(error.InvalidMountOption, parseMount(a, "/", .{ .destination = "/dest", .source = "/src", .options = &copy }));
    try std.testing.expectError(error.InvalidMountOption, parseMount(a, "/", .{ .destination = "/proc", .type = "proc", .options = &copy }));
}
