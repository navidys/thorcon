const std = @import("std");

const MIN_ZIG_VERSION = "0.17.1";
const LinuxAbi = enum { gnu, musl };

// Although this function looks imperative, note that its job is to
// declaratively construct a build graph that will be executed by an external
// runner.
pub fn build(b: *std.Build) void {
    if (comptime !checkVersion())
        @compileError("Please! Update zig toolchain >= " ++ MIN_ZIG_VERSION ++ "!");

    const system_seccomp = b.option(bool, "system-seccomp", "Use the distribution libseccomp (native Linux GNU only)") orelse false;
    const cpu_arch = b.option(std.Target.Cpu.Arch, "cpu_arch", "Linux CPU architecture (defaults to the host architecture)");
    const abi = b.option(LinuxAbi, "abi", "Linux C ABI (musl by default, gnu with system-seccomp)");
    var query = b.standardTargetOptionsQueryOnly(.{ .default_target = .{
        .cpu_arch = cpu_arch orelse b.graph.host.result.cpu.arch,
        .os_tag = .linux,
    } });
    if (abi) |value| {
        const selected: std.Target.Abi = switch (value) {
            .gnu => .gnu,
            .musl => .musl,
        };
        if (query.abi != null and query.abi != selected) {
            std.log.err("Target ABI conflicts with -Dabi={s}. Use -Dtarget alone to specify the full target.", .{@tagName(value)});
            std.process.exit(1);
        }
        query.abi = selected;
    } else if (query.abi == null) {
        query.abi = if (system_seccomp) .gnu else .musl;
    }

    if (system_seccomp) {
        const host = b.graph.host.result;

        if (host.os.tag != .linux or host.abi != .gnu or query.abi != .gnu or query.cpu_arch != host.cpu.arch or query.os_tag != .linux) {
            std.log.err("system libseccomp requires native Linux and -Dabi=gnu", .{});
            std.process.exit(1);
        }
    }

    const target = if (system_seccomp) b.graph.host else b.resolveTargetQuery(query);
    if (target.result.os.tag != .linux) {
        std.log.err("Thorcon requires a Linux target", .{});
        std.process.exit(1);
    }
    if (cpu_arch) |arch| {
        if (target.result.cpu.arch != arch) {
            std.log.err("Target conflicts with -Dcpu_arch={s}. Use -Dtarget alone to specify the full target.", .{@tagName(arch)});
            std.process.exit(1);
        }
    }
    const optimize = b.standardOptimizeOption(.{});

    const ocispec = b.dependency("ocispec", .{});

    const lib_mod = b.createModule(.{
        // `root_source_file` is the Zig "entry point" of the module. If a module
        // only contains e.g. external object files, you can make this `null`.
        // In this case the main source file is merely a path, however, in more
        // complicated build scripts, this could be a generated file.
        .root_source_file = b.path("src/libcontainer/lib.zig"),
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

    const options = b.addOptions();
    const version = b.option([]const u8, "version", "Override the Thorcon version from build.zig.zon") orelse @import("build.zig.zon").version;
    options.addOption([]const u8, "version", version);
    const commit = b.option([]const u8, "commit", "Override the Thorcon Git commit") orelse gitCommit(b);
    options.addOption([]const u8, "commit", commit);
    exe.root_module.addOptions("build_options", options);

    const clap = b.dependency("clap", .{});

    exe.root_module.addImport("clap", clap.module("clap"));
    exe.root_module.addImport("libcontainer", lib_mod);
    b.installArtifact(exe);

    // step check formatting
    const fmt_step = b.step("fmt", "Check formatting");

    const fmt = b.addFmt(.{
        .paths = &.{
            b.path("src/"),
            b.path("build.zig"),
            b.path("build.zig.zon"),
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

    // Keep the fallback in sync with Statfs in linux_syscalls.zig.
    const arch_tag = target.result.cpu.arch;

    if (target.result.ptrBitWidth() != 64 or (arch_tag != .x86_64 and arch_tag != .aarch64)) {
        const fallback = b.addTranslateC(.{
            .root_source_file = b.path("src/linux.h"),
            .target = target,
            .optimize = optimize,
        });
        const linux_c = fallback.createModule();

        lib_mod.addImport("linux_c", linux_c);
        libcontainer_unit_tests.root_module.addImport("linux_c", linux_c);
    }

    const translate = b.addTranslateC(.{
        .root_source_file = b.path("src/libseccomp.h"),
        .target = target,
        .optimize = optimize,
    });

    if (system_seccomp) {
        lib_mod.linkSystemLibrary("seccomp", .{});
        libcontainer_unit_tests.root_module.linkSystemLibrary("seccomp", .{});
    } else {
        const seccomp = b.lazyDependency("libseccomp", .{}) orelse return;
        b.getInstallStep().dependOn(&b.addInstallFile(seccomp.path("LICENSE"), "share/licenses/libseccomp/LICENSE").step);
        const filter = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
        filter.addIncludePath(seccomp.path("include"));
        const headers = b.addWriteFiles();
        _ = headers.add("configure.h", "#define HAVE_LINUX_SECCOMP_H 1\n");
        filter.addIncludePath(headers.getDirectory());
        filter.addCSourceFiles(.{ .root = seccomp.path("src"), .files = &.{
            "api.c",
            "arch-aarch64.c",
            "arch-arm.c",
            "arch-loongarch64.c",
            "arch-m68k.c",
            "arch-mips.c",
            "arch-mips64.c",
            "arch-mips64n32.c",
            "arch-parisc.c",
            "arch-parisc64.c",
            "arch-ppc.c",
            "arch-ppc64.c",
            "arch-riscv64.c",
            "arch-s390.c",
            "arch-s390x.c",
            "arch-sh.c",
            "arch-x32.c",
            "arch-x86.c",
            "arch-x86_64.c",
            "arch.c",
            "db.c",
            "gen_bpf.c",
            "gen_pfc.c",
            "hash.c",
            "helper.c",
            "syscalls.c",
            "syscalls.perf.c",
            "system.c",
        } });
        const library = b.addLibrary(.{ .name = "seccomp", .linkage = .static, .root_module = filter });
        lib_mod.linkLibrary(library);
        libcontainer_unit_tests.root_module.linkLibrary(library);

        translate.addIncludePath(seccomp.path("include"));
    }
    const bindings = translate.createModule();
    lib_mod.addImport("seccomp_c", bindings);
    libcontainer_unit_tests.root_module.addImport("seccomp_c", bindings);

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

fn gitCommit(b: *std.Build) []const u8 {
    // Never pick up a parent repository when building a source archive.
    return switch (b.runFallible(&.{ "git", "--git-dir", b.root.joinString(b.allocator, ".git") catch return "unknown", "rev-parse", "--verify", "HEAD" }, .{ .stderr_behavior = .ignore })) {
        .success => |out| std.mem.trim(u8, out, " \r\n"),
        else => "unknown",
    };
}

fn checkVersion() bool {
    const builtin = @import("builtin");
    if (!@hasDecl(builtin, "zig_version")) {
        return false;
    }

    const needed_version = std.SemanticVersion.parse(MIN_ZIG_VERSION) catch unreachable;
    const version = builtin.zig_version;
    const order = version.order(needed_version);
    return order != .lt;
}
