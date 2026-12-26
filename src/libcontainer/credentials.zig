const std = @import("std");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");

    @cInclude("unistd.h");
    @cInclude("sys/types.h");
    @cInclude("sys/stat.h");
    @cInclude("grp.h");
    @cInclude("errno.h");
});

pub const CredentialsError = error{
    InvalidUID,
    InvalidGID,
    InvalidUmask,
    SetGroupsFailed,
    SetGIDFailed,
    SetUIDFailed,
};

pub const CredentialsConfig = struct {
    uid: u32 = 0,
    gid: u32 = 0,

    additional_gids: []const u32 = &.{},

    umask: ?u32 = null,
};

pub fn apply(
    config: CredentialsConfig,
) CredentialsError!void {
    return applyMapped(config, false);
}

pub fn applyMapped(config: CredentialsConfig, groups_locked: bool) CredentialsError!void {
    try validate(config);

    std.log.debug(
        "setting credentials: uid={d}, gid={d}",
        .{ config.uid, config.gid },
    );

    // Supplementary groups must be configured
    // before dropping privileges.
    if (!groups_locked) {
        try setSupplementaryGroups(config.additional_gids);
    } else if (config.additional_gids.len != 0) return error.SetGroupsFailed;

    // Set real, effective and saved GID.
    try setGID(config.gid);

    // Set real, effective and saved UID.
    try setUID(config.uid);

    if (config.umask) |mask| {
        _ = c.umask(@intCast(mask));
    }

    std.log.debug(
        "credentials applied: uid={d}, gid={d}",
        .{ c.getuid(), c.getgid() },
    );
}

fn setSupplementaryGroups(
    groups: []const u32,
) CredentialsError!void {
    // Linux gid_t is u32 on the target platform.
    const ptr: [*c]const c.gid_t =
        if (groups.len == 0)
            null
        else
            groups.ptr;

    if (c.setgroups(groups.len, ptr) != 0) {
        logErrno("setgroups");
        return error.SetGroupsFailed;
    }

    std.log.debug(
        "supplementary groups configured: {d}",
        .{groups.len},
    );
}

fn setGID(gid: u32) CredentialsError!void {
    const id: c.gid_t = @intCast(gid);

    if (c.setresgid(id, id, id) != 0) {
        logErrno("setresgid");
        return error.SetGIDFailed;
    }
}

fn setUID(uid: u32) CredentialsError!void {
    const id: c.uid_t = @intCast(uid);

    if (c.setresuid(id, id, id) != 0) {
        logErrno("setresuid");
        return error.SetUIDFailed;
    }
}

fn validate(
    config: CredentialsConfig,
) CredentialsError!void {
    // Linux reserves (uid_t)-1 and (gid_t)-1
    // as special syscall arguments.
    if (config.uid == std.math.maxInt(u32))
        return error.InvalidUID;

    if (config.gid == std.math.maxInt(u32))
        return error.InvalidGID;

    for (config.additional_gids) |gid| {
        if (gid == std.math.maxInt(u32))
            return error.InvalidGID;
    }

    if (config.umask) |mask| {
        if (mask > 0o777)
            return error.InvalidUmask;
    }
}

fn logErrno(operation: []const u8) void {
    std.log.err(
        "{s} failed: errno={d}",
        .{ operation, std.c._errno().* },
    );
}

test "credential validation rejects reserved IDs and out-of-range umasks" {
    const reserved = std.math.maxInt(u32);
    try validate(.{ .uid = 0, .gid = 0, .additional_gids = &.{ 10, 20 }, .umask = 0o777 });
    try std.testing.expectError(error.InvalidUID, validate(.{ .uid = reserved }));
    try std.testing.expectError(error.InvalidGID, validate(.{ .gid = reserved }));
    try std.testing.expectError(error.InvalidGID, validate(.{ .additional_gids = &.{ 10, reserved } }));
    try std.testing.expectError(error.InvalidUmask, validate(.{ .umask = 0o1000 }));
}
