const resource = @import("resources.zig");
const std = @import("std");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("fcntl.h");
    @cInclude("sys/stat.h");
    @cInclude("sys/types.h");
    @cInclude("errno.h");
    @cInclude("stdio.h");
    @cInclude("sys/vfs.h");
});

const max_path = 4096;

pub const CgroupError = error{
    InvalidContainerId,
    InvalidConfiguration,
    MemoryLimitBelowUsage,
    PathTooLong,
    OutOfMemory,
    CreateFailed,
    AlreadyExists,
    OpenFailed,
    ReadFailed,
    WriteFailed,
    AttachFailed,
    ControllerUnavailable,
    CgroupBusy,
    DestroyFailed,
    InvalidEvents,
};

pub const Manager = enum {
    auto,
    cgroupfs,
    systemd,
    none,

    pub fn select(self: Manager, rootless: bool) !Manager {
        return switch (self) {
            .auto => if (rootless) .systemd else .cgroupfs,
            .cgroupfs => if (rootless) error.InvalidCgroupManager else .cgroupfs,
            .systemd, .none => if (rootless) self else error.InvalidCgroupManager,
        };
    }
};

pub const ResourceConfig = struct {
    cpu_weight: ?u64 = null,
    cpu_burst: ?u64 = null,
    cpu_idle: ?u1 = null,
    cpus: ?[]const u8 = null,
    mems: ?[]const u8 = null,
    cpu_quota: ?u64 = null,
    cpu_period: u64 = 100_000,
    memory_max: ?u64 = null,
    memory_min: ?u64 = null,
    memory_low: ?u64 = null,
    memory_high: ?u64 = null,
    memory_oom_group: ?bool = null,
    memory_swap_high: ?u64 = null,
    memory_max_unlimited: bool = false,
    memory_high_unlimited: bool = false,
    memory_swap_high_unlimited: bool = false,
    memory_swap_unlimited: bool = false,
    check_before_update: bool = false,
    memory_swap_max: ?u64 = null,
    pids_max: ?u64 = null,
    io_max: ?[]const u8 = null,

    fn needsCpu(self: ResourceConfig) bool {
        return self.cpu_quota != null or self.cpu_weight != null or self.cpu_burst != null or self.cpu_idle != null;
    }

    pub fn needsCpuset(self: ResourceConfig) bool {
        return self.cpus != null or self.mems != null;
    }

    fn needsMemory(self: ResourceConfig) bool {
        return self.memory_max != null or self.memory_min != null or self.memory_low != null or
            self.memory_high != null or self.memory_oom_group != null or self.memory_swap_high != null or
            self.memory_swap_max != null or self.memory_swap_unlimited or self.memory_max_unlimited or
            self.memory_high_unlimited or self.memory_swap_high_unlimited;
    }

    pub fn hasLimits(self: ResourceConfig) bool {
        return self.needsCpu() or self.needsCpuset() or self.needsMemory() or
            self.pids_max != null or self.io_max != null;
    }
};

pub const Cgroup = struct {
    allocator: std.mem.Allocator,
    path: [:0]u8,
    container_id: [:0]u8,
    parent_fd: c_int,

    const Self = @This();

    // Release allocated memory.
    // Does not remove the cgroup directory.
    pub fn deinit(self: *Cgroup) void {
        _ = c.close(self.parent_fd);

        self.allocator.free(self.container_id);
        self.allocator.free(self.path);

        self.* = undefined;
    }

    // Configure container resource limits.
    pub fn configure(
        self: *Self,
        config: ResourceConfig,
    ) CgroupError!void {
        var buffer: [128]u8 = undefined;

        if (config.memory_max) |limit| {
            if (config.check_before_update) {
                const current = try self.readControl("memory.current", &buffer);
                const usage = std.fmt.parseUnsigned(u64, std.mem.trim(u8, current, " \n"), 10) catch return error.ReadFailed;

                if (limit < usage) return error.MemoryLimitBelowUsage;
            }
        }

        if (config.cpu_quota) |quota| {
            if (quota == 0 or config.cpu_period == 0)
                return error.InvalidConfiguration;

            const value = std.fmt.bufPrint(
                &buffer,
                "{d} {d}",
                .{ quota, config.cpu_period },
            ) catch return error.InvalidConfiguration;

            try self.writeControl("cpu.max", value);
        }

        if (config.cpu_burst) |burst| try self.writeNumber("cpu.max.burst", burst);

        if (config.cpu_weight) |weight| try self.writeNumber("cpu.weight", weight);

        if (config.cpu_idle) |idle| try self.writeNumber("cpu.idle", idle);

        if (config.mems) |mems| try self.writeSet("cpuset.mems", mems);

        if (config.cpus) |cpus| try self.writeSet("cpuset.cpus", cpus);

        if (config.memory_min) |limit| try self.writeNumber("memory.min", limit);

        if (config.memory_low) |limit| try self.writeNumber("memory.low", limit);

        if (config.memory_high_unlimited) {
            try self.writeControl("memory.high", "max");
        } else if (config.memory_high) |limit| {
            try self.writeNumber("memory.high", limit);
        }

        if (config.memory_oom_group) |group| try self.writeNumber("memory.oom.group", @intFromBool(group));

        if (config.memory_swap_high_unlimited) {
            try self.writeControl("memory.swap.high", "max");
        } else if (config.memory_swap_high) |limit| {
            try self.writeNumber("memory.swap.high", limit);
        }

        if (config.memory_swap_unlimited) {
            try self.writeControl("memory.swap.max", "max");
        } else if (config.memory_swap_max) |limit| {
            try self.writeNumber("memory.swap.max", limit);
        }

        if (config.memory_max_unlimited) {
            try self.writeControl("memory.max", "max");
        } else if (config.memory_max) |limit| {
            try self.writeNumber("memory.max", limit);
        }

        if (config.pids_max) |limit| {
            const value = std.fmt.bufPrint(
                &buffer,
                "{d}",
                .{limit},
            ) catch return error.InvalidConfiguration;

            try self.writeControl("pids.max", value);
        }

        if (config.io_max) |limit| {
            try self.writeControl("io.max", limit);
        }
    }

    // Attach a process using its host PID.
    pub fn attach(
        self: *Self,
        pid: c.pid_t,
    ) CgroupError!void {
        if (pid <= 0)
            return error.AttachFailed;

        var buffer: [32]u8 = undefined;

        const value = std.fmt.bufPrint(
            &buffer,
            "{d}",
            .{pid},
        ) catch return error.AttachFailed;

        self.writeControl(
            "cgroup.procs",
            value,
        ) catch |err| {
            std.log.err(
                "attach pid {d} to {s}: {s}",
                .{ pid, self.path, @errorName(err) },
            );

            return error.AttachFailed;
        };

        std.log.debug(
            "attached pid {d} to {s}",
            .{ pid, self.path },
        );
    }

    // Determine whether the cgroup or its descendants
    // contain live processes.
    pub fn isPopulated(
        self: *Self,
    ) CgroupError!bool {
        var buffer: [512]u8 = undefined;

        const content = try self.readControl(
            "cgroup.events",
            &buffer,
        );

        var lines = std.mem.tokenizeScalar(
            u8,
            content,
            '\n',
        );

        while (lines.next()) |line| {
            if (std.mem.eql(u8, line, "populated 0"))
                return false;

            if (std.mem.eql(u8, line, "populated 1"))
                return true;
        }

        return error.InvalidEvents;
    }

    // Remove an empty container cgroup.
    pub fn destroy(self: *Cgroup) CgroupError!void {
        std.log.debug(
            "destroy cgroup: {s}, parent_fd={d}",
            .{ self.path, self.parent_fd },
        );

        const rc = c.unlinkat(
            self.parent_fd,
            self.container_id.ptr,
            c.AT_REMOVEDIR,
        );

        if (rc != 0) {
            const err = std.c._errno().*;

            // systemd may already have collected the empty scope.
            if (err == c.ENOENT) return;
            std.log.err(
                "unlinkat({s}) failed: errno={d}",
                .{ self.path, err },
            );

            switch (err) {
                c.EBUSY, c.ENOTEMPTY => return error.CgroupBusy,

                else => return error.DestroyFailed,
            }
        }

        std.log.debug(
            "cgroup removed: {s}",
            .{self.path},
        );
    }

    // Write a cgroup control file.
    fn writeNumber(self: *Self, name: []const u8, number: u64) CgroupError!void {
        var buf: [20]u8 = undefined;
        try self.writeControl(name, std.fmt.bufPrint(&buf, "{d}", .{number}) catch return error.InvalidConfiguration);
    }

    fn writeSet(self: *Self, comptime name: []const u8, value: []const u8) CgroupError!void {
        var buf: [4096]u8 = undefined;
        const effective = try self.readControl(name ++ ".effective", &buf);
        const usable = resource.intersects(value, effective) catch return error.InvalidConfiguration;

        if (!usable) return error.InvalidConfiguration;
        try self.writeControl(name, value);
    }

    pub fn writeControl(
        self: *Self,
        name: []const u8,
        value: []const u8,
    ) CgroupError!void {
        try writeFile(self.path, name, value);
    }

    // Read a cgroup control file.
    pub fn readControl(
        self: *Self,
        name: []const u8,
        buffer: []u8,
    ) CgroupError![]const u8 {
        return readFile(self.path, name, buffer);
    }
};

// Create a container cgroup.
pub fn create(
    allocator: std.mem.Allocator,
    parent: []const u8,
    container_id: []const u8,
) CgroupError!Cgroup {
    if (!validContainerId(container_id)) {
        return error.InvalidContainerId;
    }

    const clean_parent = std.mem.trimEnd(
        u8,
        parent,
        "/",
    );

    var parent_buffer: [max_path]u8 = undefined;

    const parent_z = std.fmt.bufPrintZ(
        &parent_buffer,
        "{s}",
        .{clean_parent},
    ) catch return error.PathTooLong;

    // Open the parent cgroup directory.
    const parent_fd = c.open(
        parent_z.ptr,
        c.O_RDONLY |
            c.O_DIRECTORY |
            c.O_CLOEXEC,
    );

    if (parent_fd < 0) {
        std.log.err(
            "open parent {s} failed: errno={d}",
            .{ parent_z, std.c._errno().* },
        );

        return error.OpenFailed;
    }

    errdefer _ = c.close(parent_fd);

    const id_z = allocator.dupeZ(
        u8,
        container_id,
    ) catch return error.CreateFailed;

    errdefer allocator.free(id_z);

    var path_buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrint(
        &path_buffer,
        "{s}/{s}",
        .{ clean_parent, container_id },
    ) catch return error.PathTooLong;

    const owned_path = allocator.dupeZ(
        u8,
        path,
    ) catch return error.CreateFailed;

    errdefer allocator.free(owned_path);

    // Create relative to the parent descriptor.
    if (c.mkdirat(parent_fd, id_z.ptr, 0o755) != 0) {
        std.log.err(
            "mkdirat({s}) failed: errno={d}",
            .{ owned_path, std.c._errno().* },
        );

        return error.CreateFailed;
    }

    std.log.debug(
        "created cgroup: {s}, parent_fd={d}",
        .{ owned_path, parent_fd },
    );

    return Cgroup{
        .allocator = allocator,
        .path = owned_path,
        .container_id = id_z,
        .parent_fd = parent_fd,
    };
}

// Create the Thorcon parent cgroup.
// Its immediate ancestor must already exist.
pub fn createParent(
    parent: []const u8,
) CgroupError!void {
    var buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrintZ(
        &buffer,
        "{s}",
        .{parent},
    ) catch return error.PathTooLong;

    if (c.mkdir(path.ptr, 0o755) != 0) {
        const err = std.c._errno().*;

        if (err == c.EEXIST)
            return;

        std.log.err(
            "mkdir({s}) failed: errno={d}",
            .{ path, err },
        );

        return error.CreateFailed;
    }
}

// Enable controllers for child cgroups.
pub fn enableParentControllers(
    parent: []const u8,
) CgroupError!void {
    var buffer: [4096]u8 = undefined;

    const available = try readFile(
        parent,
        "cgroup.controllers",
        &buffer,
    );

    const required = [_][]const u8{
        "cpu",
        "memory",
        "pids",
        "io",
    };

    for (required) |controller| {
        if (!containsController(
            available,
            controller,
        )) {
            std.log.err(
                "controller unavailable: {s}",
                .{controller},
            );

            return error.ControllerUnavailable;
        }
    }

    try writeFile(
        parent,
        "cgroup.subtree_control",
        "+cpu +memory +pids +io",
    );
}

pub fn enableCpuset(parent: []const u8) CgroupError!void {
    var buffer: [4096]u8 = undefined;
    const available = try readFile(parent, "cgroup.controllers", &buffer);

    if (!containsController(available, "cpuset")) {
        std.log.err("cpuset controller unavailable under {s}", .{parent});
        return error.ControllerUnavailable;
    }

    try writeFile(parent, "cgroup.subtree_control", "+cpuset");
}

// The caller has moved init out of the delegated scope root, so the
// cgroup v2 no-internal-process rule now allows enabling controllers.
pub fn enableDelegated(parent: []const u8, limits: ResourceConfig) !void {
    if (limits.needsCpuset()) try enableCpuset(parent);

    if (limits.needsCpu()) try writeFile(parent, "cgroup.subtree_control", "+cpu");
    if (limits.needsMemory()) try writeFile(parent, "cgroup.subtree_control", "+memory");
    if (limits.pids_max != null) try writeFile(parent, "cgroup.subtree_control", "+pids");
}

test "manager selection preserves rootful ownership and rootless isolation" {
    try std.testing.expectEqual(Manager.cgroupfs, try Manager.auto.select(false));
    try std.testing.expectEqual(Manager.systemd, try Manager.auto.select(true));
    try std.testing.expectEqual(Manager.none, try Manager.none.select(true));
    try std.testing.expectError(error.InvalidCgroupManager, Manager.cgroupfs.select(true));
    try std.testing.expectError(error.InvalidCgroupManager, Manager.none.select(false));
    try std.testing.expectError(error.InvalidCgroupManager, Manager.systemd.select(false));
}

// Check controller availability.
fn containsController(
    available: []const u8,
    controller: []const u8,
) bool {
    var tokens = std.mem.tokenizeAny(
        u8,
        available,
        " \t\n",
    );

    while (tokens.next()) |token| {
        if (std.mem.eql(u8, token, controller))
            return true;
    }

    return false;
}

// Validate container IDs to prevent path traversal.
fn validContainerId(id: []const u8) bool {
    if (id.len == 0 or id.len > 255)
        return false;

    if (std.mem.eql(u8, id, ".") or
        std.mem.eql(u8, id, ".."))
        return false;

    for (id) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and
            ch != '-' and
            ch != '_' and
            ch != '.')
            return false;
    }

    return true;
}

// Write a cgroup filesystem control file.
fn writeFile(
    directory: []const u8,
    name: []const u8,
    value: []const u8,
) CgroupError!void {
    var buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrintZ(
        &buffer,
        "{s}/{s}",
        .{ directory, name },
    ) catch return error.PathTooLong;

    const fd = c.open(
        path.ptr,
        c.O_WRONLY | c.O_CLOEXEC,
    );

    if (fd < 0) {
        const err = std.c._errno().*;

        std.log.err(
            "open({s}) failed: errno={d}",
            .{ path, err },
        );

        return error.OpenFailed;
    }

    defer _ = c.close(fd);

    while (true) {
        const written = c.write(
            fd,
            value.ptr,
            value.len,
        );

        if (written < 0) {
            const err = std.c._errno().*;

            if (err == c.EINTR)
                continue;

            std.log.err(
                "write({s}) failed: errno={d}",
                .{ path, err },
            );

            return error.WriteFailed;
        }

        if (@as(usize, @intCast(written)) != value.len)
            return error.WriteFailed;

        break;
    }
}

// Read a cgroup filesystem control file.
fn readFile(
    directory: []const u8,
    name: []const u8,
    output: []u8,
) CgroupError![]const u8 {
    var buffer: [max_path]u8 = undefined;

    const path = std.fmt.bufPrintZ(
        &buffer,
        "{s}/{s}",
        .{ directory, name },
    ) catch return error.PathTooLong;

    const fd = c.open(
        path.ptr,
        c.O_RDONLY | c.O_CLOEXEC,
    );

    if (fd < 0) {
        const err = std.c._errno().*;

        std.log.err(
            "open({s}) failed: errno={d}",
            .{ path, err },
        );

        return error.OpenFailed;
    }

    defer _ = c.close(fd);

    var offset: usize = 0;

    while (offset < output.len) {
        const count = c.read(
            fd,
            output[offset..].ptr,
            output.len - offset,
        );

        if (count < 0) {
            const err = std.c._errno().*;

            if (err == c.EINTR)
                continue;

            std.log.err(
                "read({s}) failed: errno={d}",
                .{ path, err },
            );

            return error.ReadFailed;
        }

        if (count == 0)
            break;

        offset += @intCast(count);
    }

    return output[0..offset];
}

// Pin the verified directory for the entire operation, including rollback.
pub fn openVerified(a: std.mem.Allocator, path: []const u8, id: []const u8, pid: u32) !c_int {
    if (!std.mem.eql(u8, std.fs.path.basename(path), id))
        return error.InvalidCgroupPath;

    const z = try a.dupeZ(u8, path);

    defer a.free(z);

    const fd = c.open(z.ptr, c.O_RDONLY | c.O_DIRECTORY | c.O_NOFOLLOW | c.O_CLOEXEC);

    if (fd < 0) return error.OpenCgroupFailed;
    errdefer _ = c.close(fd);

    var fs: c.struct_statfs = undefined;

    if (c.fstatfs(fd, &fs) != 0 or fs.f_type != 0x63677270)
        return error.InvalidFilesystem;

    const procs = c.openat(fd, "cgroup.procs", c.O_RDONLY | c.O_NOFOLLOW | c.O_CLOEXEC);

    if (procs < 0) return error.OpenFailed;

    const stream = c.fdopen(procs, "r") orelse {
        _ = c.close(procs);
        return error.OpenFailed;
    };
    defer _ = c.fclose(stream);

    var line: [32]u8 = undefined;

    while (c.fgets(&line, line.len, stream) != null) {
        const member = try std.fmt.parseInt(u32, std.mem.trimEnd(u8, std.mem.sliceTo(&line, 0), "\n"), 10);

        if (member == pid) return fd;
    }

    if (c.ferror(stream) != 0) return error.ReadFailed;

    return error.ContainerCgroupMismatch;
}

fn readAt(dir: c_int, name: [*:0]const u8, buf: []u8) ![]const u8 {
    const fd = c.openat(dir, name, c.O_RDONLY | c.O_CLOEXEC | c.O_NOFOLLOW);

    if (fd < 0) return error.OpenFailed;
    defer _ = c.close(fd);

    while (true) {
        const n = c.read(fd, buf.ptr, buf.len);

        if (n > 0) return buf[0..@intCast(n)];
        if (n < 0 and std.c._errno().* == c.EINTR) continue;
        return error.ReadFailed;
    }
}

pub fn freezeRequested(dir: c_int) !bool {
    var buf: [8]u8 = undefined;
    const value = std.mem.trimEnd(u8, try readAt(dir, "cgroup.freeze", &buf), "\n");

    if (std.mem.eql(u8, value, "1")) return true;
    if (std.mem.eql(u8, value, "0")) return false;

    return error.InvalidEvents;
}

pub fn requestFreeze(dir: c_int, frozen: bool) !void {
    const fd = c.openat(dir, "cgroup.freeze", c.O_WRONLY | c.O_CLOEXEC | c.O_NOFOLLOW);

    if (fd < 0) return error.OpenFailed;
    defer _ = c.close(fd);

    const byte: u8 = if (frozen) '1' else '0';

    while (c.write(fd, &byte, 1) != 1) {
        if (std.c._errno().* != c.EINTR) return error.WriteFailed;
    }
}

pub fn waitFrozen(dir: c_int, frozen: bool, timeout_ms: u32) !void {
    var remaining = timeout_ms;

    while (true) {
        var buf: [512]u8 = undefined;
        const events = try readAt(dir, "cgroup.events", &buf);
        var lines = std.mem.tokenizeScalar(u8, events, '\n');

        const current = while (lines.next()) |line| {
            if (std.mem.eql(u8, line, "frozen 1")) break true;
            if (std.mem.eql(u8, line, "frozen 0")) break false;
        } else return error.InvalidEvents;

        if (current == frozen) return;
        if (remaining == 0) return error.FreezerTimeout;

        const delay: u32 = @min(remaining, 10);
        _ = c.usleep(delay * 1000);
        remaining -= delay;
    }
}

test "freezer waits for kernel confirmation independently of requested state" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = std.testing.io;
    const fd = tmp.dir.handle;

    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.freeze", .data = "0\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.events", .data = "populated 1\nfrozen 0\n" });
    try requestFreeze(fd, true);
    try std.testing.expect(try freezeRequested(fd));
    try std.testing.expectError(error.FreezerTimeout, waitFrozen(fd, true, 1));

    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.events", .data = "populated 1\nfrozen 1\n" });
    try waitFrozen(fd, true, 0);
    try requestFreeze(fd, false);
    try std.testing.expect(!try freezeRequested(fd));
    try std.testing.expectError(error.FreezerTimeout, waitFrozen(fd, false, 0));

    try tmp.dir.writeFile(io, .{ .sub_path = "cgroup.events", .data = "populated 1\n" });
    try std.testing.expectError(error.InvalidEvents, waitFrozen(fd, false, 0));
}

test "resource configuration writes control values and rejects invalid CPU limits" {
    const a = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const path = try tmp.dir.realPathFileAlloc(std.testing.io, ".", a);
    defer a.free(path);

    const id = try a.dupeZ(u8, "demo");
    defer a.free(id);
    var group = Cgroup{ .allocator = a, .path = path, .container_id = id, .parent_fd = -1 };
    try std.testing.expectError(error.InvalidConfiguration, group.configure(.{ .cpu_quota = 0 }));
    try std.testing.expectError(error.InvalidConfiguration, group.configure(.{ .cpu_quota = 1, .cpu_period = 0 }));

    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cpuset.cpus.effective", .data = "0-7\n" });
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "cpuset.mems.effective", .data = "0\n" });
    try std.testing.expectError(error.InvalidConfiguration, group.configure(.{ .cpus = "8" }));
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "memory.current", .data = "4096\n" });
    try std.testing.expectError(error.MemoryLimitBelowUsage, group.configure(.{
        .memory_max = 4095,
        .check_before_update = true,
    }));
    const names = [_][]const u8{ "cpu.max", "cpu.weight", "cpu.max.burst", "cpu.idle", "cpuset.cpus", "cpuset.mems", "memory.max", "memory.high", "memory.swap.max", "pids.max" };

    for (names) |name| try tmp.dir.writeFile(std.testing.io, .{ .sub_path = name, .data = "" });

    try group.configure(.{
        .cpu_quota = 50000,
        .cpu_weight = 39,
        .cpu_burst = 5000,
        .cpu_idle = 1,
        .cpus = "1-3,5",
        .mems = "0",
        .memory_max = 4096,
        .check_before_update = true,
        .memory_high = 2048,
        .memory_swap_max = 0,
        .pids_max = 12,
    });
    var buffer: [128]u8 = undefined;

    for (names, [_][]const u8{ "50000 100000", "39", "5000", "1", "1-3,5", "0", "4096", "2048", "0", "12" }) |name, expected| {
        try std.testing.expectEqualStrings(expected, try group.readControl(name, &buffer));
    }
}
