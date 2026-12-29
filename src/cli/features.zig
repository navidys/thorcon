// SPDX-FileCopyrightText: 2026 Navid Yaghoobi
// SPDX-License-Identifier: MIT

const std = @import("std");
const features = @import("libcontainer").features;

pub fn exec(init: std.process.Init, iter: *std.process.Args.Iterator, version: []const u8) !void {
    const stdout = std.Io.File.stdout();
    if (iter.next()) |arg| {
        if (iter.next() != null or !(std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")))
            return error.UnexpectedArgument;
        return stdout.writeStreamingAll(init.io, "Usage: thorcon features\n\nPrint OCI runtime features as JSON.\n");
    }
    const json = try features.json(init.gpa, version, @import("build_options").commit);
    defer init.gpa.free(json);
    try stdout.writeStreamingAll(init.io, json);
    try stdout.writeStreamingAll(init.io, "\n");
}
