const std = @import("std");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("unistd.h");
    @cInclude("fcntl.h");
    @cInclude("sys/stat.h");
    @cInclude("sys/types.h");
    @cInclude("errno.h");
});

const max_path = 4096;

pub const CgroupError = error{
    InvalidContainerId,
    InvalidConfiguration,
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

pub const ResourceConfig = struct {
    cpu_quota: ?u64 = null,
    cpu_period: u64 = 100_000,
    memory_max: ?u64 = null,
    memory_high: ?u64 = null,
    memory_swap_max: ?u64 = null,
    pids_max: ?u64 = null,
    io_max: ?[]const u8 = null,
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

        if (config.memory_max) |limit| {
            const value = std.fmt.bufPrint(
                &buffer,
                "{d}",
                .{limit},
            ) catch return error.InvalidConfiguration;

            try self.writeControl("memory.max", value);
        }

        if (config.memory_high) |limit| {
            const value = std.fmt.bufPrint(
                &buffer,
                "{d}",
                .{limit},
            ) catch return error.InvalidConfiguration;

            try self.writeControl("memory.high", value);
        }

        if (config.memory_swap_max) |limit| {
            const value = std.fmt.bufPrint(
                &buffer,
                "{d}",
                .{limit},
            ) catch return error.InvalidConfiguration;

            try self.writeControl(
                "memory.swap.max",
                value,
            );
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
