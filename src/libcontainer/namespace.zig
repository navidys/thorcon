const std = @import("std");

const c = @cImport({
    @cDefine("_GNU_SOURCE", "1");
    @cInclude("sched.h");
    @cInclude("unistd.h");
    @cInclude("signal.h");
    @cInclude("sys/types.h");
    @cInclude("errno.h");
});

pub const NamespaceConfig = struct {
    new_uts: bool = true,
    new_ipc: bool = true,
    new_mount: bool = true,
    new_pid: bool = true,
    new_network: bool = false,

    hostname: []const u8 = "thorcon",
    domainname: ?[]const u8 = null,
};

pub const SpawnResult = union(enum) {
    parent: c.pid_t,
    child: void,
};

pub const NamespaceError = error{
    UnshareFailed,
    ForkFailed,
    HostnameFailed,
    DomainnameFailed,
    InvalidUTSConfiguration,
};

/// Create namespaces and fork a child which waits for the parent.
///
/// Parent:
///   Returns child PID in the parent's PID namespace.
///
/// Child:
///   Blocks on ready_fd until the parent writes one byte.
pub fn createPaused(
    config: NamespaceConfig,
    ready_read_fd: c_int,
    ready_write_fd: c_int,
) NamespaceError!SpawnResult {
    var flags: c_int = 0;

    if (config.new_uts) {
        flags |= c.CLONE_NEWUTS;
    }

    if (config.new_ipc) {
        flags |= c.CLONE_NEWIPC;
    }

    if (config.new_mount) {
        flags |= c.CLONE_NEWNS;
    }

    if (config.new_pid) {
        flags |= c.CLONE_NEWPID;
    }

    if (config.new_network) {
        flags |= c.CLONE_NEWNET;
    }

    // Create namespaces. The PID namespace applies to
    // subsequently created children.
    if (c.unshare(flags) != 0) {
        return error.UnshareFailed;
    }

    // Set hostname inside the new UTS namespace.
    if (config.new_uts) {
        try setupUTS(config);
    }

    const pid = c.fork();

    if (pid < 0) {
        return error.ForkFailed;
    }

    if (pid == 0) {
        // Child process.
        //
        // Close inherited descriptors and wait for the parent
        // to attach this process to its cgroup.
        _ = c.close(ready_write_fd);
        waitForParent(ready_read_fd);

        return .child;
    }

    // Parent process.
    _ = c.close(ready_read_fd);
    return .{ .parent = pid };
}

/// Wait until the parent releases the child.
///
/// A single byte with value 1 indicates success.
fn waitForParent(fd: c_int) void {
    var token: u8 = 0;

    while (true) {
        const result = c.read(fd, &token, 1);

        if (result == 1) {
            break;
        }

        if (result < 0) {
            if (c.__errno_location().* == c.EINTR) {
                continue;
            }
        }

        // EOF or an unexpected result means the parent failed.
        c._exit(1);
    }

    _ = c.close(fd);

    if (token != 1) {
        c._exit(1);
    }
}

fn setupUTS(config: NamespaceConfig) NamespaceError!void {
    if (c.sethostname(
        config.hostname.ptr,
        config.hostname.len,
    ) != 0) {
        std.log.err(
            "sethostname({s}) failed: errno={d}",
            .{ config.hostname, std.c._errno().* },
        );

        return error.HostnameFailed;
    }

    std.log.debug(
        "container hostname: {s}",
        .{config.hostname},
    );

    if (config.domainname) |domainname| {
        if (c.setdomainname(
            domainname.ptr,
            domainname.len,
        ) != 0) {
            std.log.err(
                "setdomainname({s}) failed: errno={d}",
                .{ domainname, std.c._errno().* },
            );

            return error.DomainnameFailed;
        }

        std.log.debug(
            "container domainname: {s}",
            .{domainname},
        );
    }
}
