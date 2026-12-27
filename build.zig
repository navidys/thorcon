const std = @import("std");

// Although this function looks imperative, note that its job is to
// declaratively construct a build graph that will be executed by an external
// runner.
pub fn build(b: *std.Build) void {
    if (comptime !checkVersion())
        @compileError("Please! Update zig toolchain >= 0.14!");

    const qtarget = std.Target.Query{
        .cpu_arch = .x86_64,
        .os_tag = .linux,
        .abi = .gnu,
    };

    const target = b.standardTargetOptions(.{ .default_target = qtarget });
    const optimize = b.standardOptimizeOption(.{});

    const ocispec = b.dependency("ocispec", .{});

    const lib_mod = b.createModule(.{
        // `root_source_file` is the Zig "entry point" of the module. If a module
        // only contains e.g. external object files, you can make this `null`.
        // In this case the main source file is merely a path, however, in more
        // complicated build scripts, this could be a generated file.
        .root_source_file = b.path("src/libcontainer/lib.zig"),
        //.target = b.resolveTargetQuery(target),
        .target = target,
        .optimize = optimize,
    });

    lib_mod.addImport("ocispec", ocispec.module("ocispec"));

    const libcontainer = b.addLibrary(.{
        .linkage = .static,
        .name = "libcontainer",
        .root_module = lib_mod,
    });

    b.installArtifact(libcontainer);

    const exe = b.addExecutable(.{ .name = "thorcon", .root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .link_libc = true,
        .target = target,
        .optimize = optimize,
    }) });

    //exe.root_module.linkLibC();

    const clap = b.dependency("clap", .{});

    exe.root_module.addImport("clap", clap.module("clap"));
    exe.root_module.addImport("libcontainer", lib_mod);
    b.installArtifact(exe);

    // step check formatting
    const fmt_step = b.step("fmt", "Check formatting");

    const fmt = b.addFmt(.{
        .paths = &.{
            "src/",
            "build.zig",
            "build.zig.zon",
        },
        .check = true,
    });

    fmt_step.dependOn(&fmt.step);

    // Creates a step for unit testing. This only builds the test executable
    // but does not run it.
    const libcontainer_unit_tests = b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/libcontainer/lib.zig"),
        .link_libc = true,
        .target = target,
        .optimize = optimize,
    }) });

    libcontainer_unit_tests.root_module.addImport("ocispec", ocispec.module("ocispec"));
    // Zig 0.16 cannot translate glibc's fortified fcntl inline wrappers.
    // Import the libc declarations directly for the Zig bindings.
    if (optimize == .ReleaseSafe) {
        for ([_]*std.Build.Module{ lib_mod, libcontainer_unit_tests.root_module }) |mod| {
            mod.addCMacro("_FORTIFY_SOURCE", "0");
        }
    }

    const run_libcontainer_unit_tests = b.addRunArtifact(libcontainer_unit_tests);

    const exe_unit_tests = b.addTest(.{ .root_module = exe.root_module });
    const run_exe_unit_tests = b.addRunArtifact(exe_unit_tests);

    // Similar to creating the run step earlier, this exposes a `test` step to
    // the `zig build --help` menu, providing a way for the user to request
    // running the unit tests.
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_libcontainer_unit_tests.step);
    test_step.dependOn(&run_exe_unit_tests.step);

    // kcov needs LLVM line tables. Keep the normal build backend unchanged.
    const cov_step = b.step("cov", "Measure test hits against the Thorcon executable");
    const coverage_exe = b.addExecutable(.{
        .name = "thorcon",
        .root_module = exe.root_module,
        .use_llvm = true,
    });
    const cov_run = b.addSystemCommand(&.{"python3"});
    cov_run.addFileArg(b.path("tools/line_coverage.py"));
    cov_run.addArtifactArg(coverage_exe);
    for ([_]*std.Build.Step.Compile{ libcontainer_unit_tests, exe_unit_tests }) |tests| {
        cov_run.addArtifactArg(b.addTest(.{
            .root_module = tests.root_module,
            .use_llvm = true,
        }));
    }
    cov_step.dependOn(&cov_run.step);
}

fn checkVersion() bool {
    const builtin = @import("builtin");
    if (!@hasDecl(builtin, "zig_version")) {
        return false;
    }

    const needed_version = std.SemanticVersion.parse("0.16.0") catch unreachable;
    const version = builtin.zig_version;
    const order = version.order(needed_version);
    return order != .lt;
}
