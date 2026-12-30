# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Run as a regular user after zig build. Requires cc with static libc."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import select
import subprocess
import termios
import tempfile
import time

thorcon = Path(__file__).resolve().parents[1] / "zig-out/bin/thorcon"
probe = r"""
#include <stdio.h>
#include <sys/ioctl.h>
#include <string.h>
#include <stdlib.h>
#include <sys/statvfs.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>

int main(int argc, char **argv) {
    struct rlimit files, core;
    if (getrlimit(RLIMIT_NOFILE, &files) || files.rlim_cur != 128 || files.rlim_max != 256 ||
        getrlimit(RLIMIT_CORE, &core) || core.rlim_cur || core.rlim_max)
        return 6;
    if (argc > 1 && !strcmp(argv[1], "caps")) {
        char line[256];
        FILE *status = fopen("/proc/self/status", "r");
        if (!status) return 9;
        while (fgets(line, sizeof(line), status))
            if (!strncmp(line, "Cap", 3)) fputs(line, stdout);
        fclose(status);
        return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "exit")) {
        puts("finished");
        return 37;
    }
    if (argc > 1 && !strcmp(argv[1], "tty")) {
        struct winsize size;
        char buf[32];
        if (!isatty(0) || !isatty(1) || !isatty(2) || tcgetpgrp(0) != getpgrp() ||
            ioctl(0, TIOCGWINSZ, &size))
            return 7;
        printf("ready %d %d\n", size.ws_row, size.ws_col);
        fflush(stdout);
        if (!fgets(buf, sizeof(buf), stdin) || ioctl(0, TIOCGWINSZ, &size))
            return 8;
        fprintf(stderr, "received %d %d %s", size.ws_row, size.ws_col, buf);
        return 37;
    }
    if (argc > 1 && !strcmp(argv[1], "hold")) {
        sleep(30);
        return 0;
    }
    if (argc > 1) {
        struct stat ns;
        struct timespec mono, boot;
        if (stat("/proc/self/ns/time", &ns) ||
            clock_gettime(CLOCK_MONOTONIC, &mono) ||
            clock_gettime(CLOCK_BOOTTIME, &boot))
            return 3;
        printf("%lu %ld %ld\n", ns.st_ino, mono.tv_sec, boot.tv_sec);
        return 0;
    }
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 1;
    if (access("/.oldroot", F_OK) == 0 || access("/dev/null", W_OK))
        return 2;
    struct stat root;
    struct statvfs fs;
    const char *expected = getenv("EXPECTED_ROOT_INODE");
    if (!expected || stat("/", &root) || root.st_ino != strtoull(expected, NULL, 10))
        return 4;
    if (statvfs("/", &fs) || !(fs.f_flag & ST_RDONLY))
        return 5;
    if (getpid() == 1)
        sleep(30);
    else
        printf("%d %d %d %d\n", getpid(), getuid(), getgid(), getgroups(0, NULL));
    return 0;
}
"""


def test_rootless(bundle, subids, manager, no_bus, time_ns, no_pivot):
    env = {**os.environ, "XDG_RUNTIME_DIR": str(bundle)}
    if no_bus:
        env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + str(bundle / "missing-bus")
    elif "DBUS_SESSION_BUS_ADDRESS" not in env and "XDG_RUNTIME_DIR" in os.environ:
        env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + os.environ["XDG_RUNTIME_DIR"] + "/bus"

    def run(*args):
        return subprocess.check_output(
            [thorcon, *args], cwd=bundle, text=True, timeout=10,
            env=env,
        )

    rootfs = bundle / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    subprocess.run(["cc", "-static", "-x", "c", "-", "-o", rootfs / "probe"],
                   input=probe, text=True, check=True)
    run("spec", "--rootless", *(["--subids"] if subids else []))
    path = bundle / "config.json"
    spec = json.loads(path.read_text())
    assert "timeOffsets" not in spec["linux"]
    assert all(ns["type"] != "time" for ns in spec["linux"]["namespaces"])
    if time_ns:
        spec["linux"]["namespaces"].append({"type": "time"})
        spec["linux"]["timeOffsets"] = {
            "monotonic": {"secs": 120, "nanosecs": 250000000},
            "boottime": {"secs": 240},
        }
    spec["process"].update(terminal=False, args=["/probe"])
    spec["process"]["rlimits"] = [
        {"type": "RLIMIT_NOFILE", "soft": 128, "hard": 256},
        {"type": "RLIMIT_CORE", "soft": 0, "hard": 0},
    ]
    spec["process"]["env"].append(f"EXPECTED_ROOT_INODE={rootfs.stat().st_ino}")
    if subids:
        spec["process"]["user"] = {"uid": 10, "gid": 11, "additionalGids": [12, 13]}
    device = os.environ.get("THORCON_TEST_DEVICE")
    if manager == "systemd" or no_bus:
        spec["linux"]["resources"] = {
            "cpu": {"quota": 50000, "period": 100000, "shares": 1024, "burst": 5000, "idle": 0},
            "memory": {"limit": 67108864, "reservation": 16777216,
                       "swap": 100663296, "checkBeforeUpdate": True},
            "unified": {"memory.min": "4096", "memory.high": "50331648",
                        "memory.swap.high": "25165824", "memory.oom.group": "1",
                        "cgroup.max.depth": "2", "cpu.uclamp.max": "75.00"},
            "pids": {"limit": 32},
            "blockIO": {"weight": 100},
        }
        if device:
            major, minor = map(int, device.split(":"))
            target = {"major": major, "minor": minor}
            io = spec["linux"]["resources"]["blockIO"]
            io["weightDevice"] = [dict(target, weight=1000)]
            for key, rate in [("ReadBps", 10485760), ("WriteBps", 20971520),
                              ("ReadIOPS", 300), ("WriteIOPS", 400)]:
                io[f"throttle{key}Device"] = [dict(target, rate=rate)]
    path.write_text(json.dumps(spec))
    if no_bus:
        # No manager may silently discard requested limits.
        for request in ("none", "auto", "systemd"):
            result = subprocess.run(
                [thorcon, "--cgroup-manager", request, "create", "demo"],
                cwd=bundle, env=env, capture_output=True, text=True, timeout=10,
            )
            expected = "RootlessCgroupUnsupported" if request == "none" else "UserManagerUnavailable"
            assert result.returncode and expected in result.stderr, result.stderr
            assert not (bundle / "thorcon/demo").exists()
        for single in ({"unified": {"pids.max": "12"}},
                       {"devices": [{"allow": False, "type": "b", "access": "rwm"}]},
                       {"blockIO": {"weight": 100}},
                       {"hugepageLimits": [{"pageSize": "2MB", "limit": 0}]},
                       {"rdma": {"mlx5_0": {"hcaHandles": 2}}},
                       {"cpu": {"shares": 1024}}, {"memory": {"reservation": 4096}},
                       {"unified": {"memory.oom.group": "1"}}):
            spec["linux"]["resources"] = single
            path.write_text(json.dumps(spec))
            result = subprocess.run([thorcon, "--cgroup-manager", "auto", "create", "demo"],
                                    cwd=bundle, env=env, capture_output=True, text=True, timeout=10)
            assert result.returncode and "UserManagerUnavailable" in result.stderr, result.stderr
            assert not (bundle / "thorcon/demo").exists()
        del spec["linux"]["resources"]
        path.write_text(json.dumps(spec))
    if no_pivot:
        # A dangling symlink makes the pivot_root staging directory unusable.
        (rootfs / ".oldroot").symlink_to("unused")
    def cleanup(name="demo"):
        if json.loads(run("state", name))["status"] != "stopped":
            run("kill", name, "KILL")
            for _ in range(100):
                if json.loads(run("state", name))["status"] == "stopped":
                    break
                time.sleep(0.02)
        run("delete", name)

    global_options = ["--cgroup-manager", manager]
    options = []
    if no_pivot:
        options.append("--no-pivot")
    def masks(status):
        return {name: int(value, 16) for name, value in
                (line.split() for line in status.splitlines() if line.startswith("Cap"))}

    empty = dict.fromkeys(("CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"), 0)
    spec["process"]["args"] = ["/probe", "caps"]
    path.write_text(json.dumps(spec))
    defaults = {**empty, "CapBnd:": 0x20000420}
    if not subids:
        defaults.update({"CapEff:": 0x20000420, "CapPrm:": 0x20000420})
    assert masks(run(*global_options, "run", *options, "demo")) == defaults
    spec["process"].pop("capabilities", None)
    path.write_text(json.dumps(spec))
    assert masks(run(*global_options, "run", *options, "demo")) == empty
    spec["process"]["capabilities"] = {"bounding": ["CAP_KILL"], "permitted": ["CAP_KILL"],
                                       "effective": ["CAP_KILL"]}
    path.write_text(json.dumps(spec))
    kill = 1 << 5
    partial = {**empty, "CapBnd:": kill}
    if not subids:
        partial.update({"CapEff:": kill, "CapPrm:": kill})
    assert masks(run(*global_options, "run", *options, "demo")) == partial
    # Include a capability in the upper word and a nonzero ambient set.
    names = ["CAP_KILL", "CAP_AUDIT_READ"]
    expected_caps = dict.fromkeys(empty, kill | (1 << 37))
    spec["process"]["capabilities"] = dict.fromkeys(
        ("bounding", "effective", "permitted", "ambient", "inheritable"), names)
    spec["process"].update(terminal=True, args=["/probe", "tty"])
    path.write_text(json.dumps(spec))
    command = [thorcon, *global_options, "run", *options, "demo"]
    def controlling_terminal():
        os.setsid()
        fcntl.ioctl(0, termios.TIOCSCTTY, 0)

    master, slave = os.openpty()
    try:
        original = termios.tcgetattr(slave)
        termios.tcsetwinsize(slave, (32, 90))
        with subprocess.Popen(command, cwd=bundle, env=env, stdin=slave,
                              stdout=slave, preexec_fn=controlling_terminal) as proc:
            def expect(marker):
                output = b""
                deadline = time.monotonic() + 10
                while marker not in output:
                    remaining = max(0, deadline - time.monotonic())
                    assert select.select([master], [], [], remaining)[0], output
                    output += os.read(master, 4096)

            try:
                expect(b"ready 32 90")
                assert not termios.tcgetattr(slave)[3] & (termios.ICANON | termios.ECHO)
                # The kernel sends SIGWINCH to Thorcon's foreground group.
                termios.tcsetwinsize(master, (40, 110))
                os.write(master, b"hello\n")
                expect(b"received 40 110 hello")
                assert proc.wait(timeout=10) == 37
            finally:
                if proc.poll() is None:
                    proc.kill()
        assert termios.tcgetattr(slave) == original
    finally:
        os.close(master)
        os.close(slave)
    result = subprocess.run(command, cwd=bundle, env=env, input=b"piped\n",
                            stdout=subprocess.PIPE, timeout=10)
    assert result.returncode == 37 and b"piped" in result.stdout, result
    spec["process"]["terminal"] = False
    spec["process"]["args"] = ["/probe", "exit"]
    path.write_text(json.dumps(spec))
    for flags in ([], ["--keep"]):
        result = subprocess.run(
            [thorcon, *global_options, "run", *options, *flags, "demo"], cwd=bundle, env=env,
            stdout=subprocess.PIPE, text=True, timeout=10,
        )
        assert result.returncode == 37 and result.stdout == "finished\n", result
        if flags:
            assert json.loads(run("state", "demo"))["status"] == "stopped"
            saved = json.loads((bundle / "thorcon/demo/state.json").read_text())
            assert saved["exit_code"] == 37
            cleanup()
        assert not (bundle / "thorcon/demo").exists()

    spec["process"]["args"] = ["/probe"]
    path.write_text(json.dumps(spec))
    run(*global_options, "run", "--detach", *options, "demo")
    try:
        assert json.loads(run("state", "demo"))["status"] == "running"
    finally:
        cleanup()

    run(*global_options, "create", *options, "demo")
    try:
        state = json.loads(run("state", "demo"))
        assert state["status"] == "created"
        proc = Path("/proc") / str(state["pid"])
        assert masks((proc / "status").read_text()) == expected_caps
        if manager == "none" and not subids:
            # Reuse the donor's user namespace and its owned namespaces.
            joined = json.loads(path.read_text())
            for key in ("uidMappings", "gidMappings", "timeOffsets", "maskedPaths", "readonlyPaths", "rootfsPropagation"):
                joined["linux"].pop(key, None)
            joined.pop("hostname", None)
            joined["mounts"] = []
            joined["process"]["args"] = ["/probe", "hold"]
            names = {"network": "net", "mount": "mnt"}
            for ns in joined["linux"]["namespaces"]:
                ns["path"] = str(proc / "ns" / names.get(ns["type"], ns["type"]))
            join_path = bundle / "join.json"
            join_path.write_text(json.dumps(joined))
            bad = json.loads(join_path.read_text())
            network = next(ns for ns in bad["linux"]["namespaces"] if ns["type"] == "network")
            network["path"] = str(proc / "ns/ipc")
            join_path.write_text(json.dumps(bad))
            result = subprocess.run([thorcon, *global_options, "create", *options, "-f", str(join_path), "joined"],
                                    cwd=bundle, env=env, text=True, capture_output=True, timeout=10)
            assert result.returncode and "WrongNamespaceType" in result.stderr, result.stderr
            assert not (bundle / "thorcon/joined").exists()
            join_path.write_text(json.dumps(joined))
            run(*global_options, "create", *options, "-f", str(join_path), "joined")
            try:
                other = json.loads(run("state", "joined"))
                assert other["pid"] != state["pid"]
                for ns in joined["linux"]["namespaces"]:
                    target = Path(ns["path"])
                    assert target.samefile(Path("/proc") / str(other["pid"]) / "ns" / target.name)
                run("start", "joined")
                assert int(run("exec", "joined", "/probe").split()[0]) > 1
            finally:
                cleanup("joined")
            assert json.loads(run("state", "demo"))["status"] == "created"
        # Exec must use the saved limits even after the bundle is edited.
        del spec["process"]["rlimits"]
        del spec["process"]["capabilities"]
        path.write_text(json.dumps(spec))
        if no_pivot:
            assert (rootfs / ".oldroot").is_symlink()
        for kind, host in [("uid", os.geteuid()), ("gid", os.getegid())]:
            mappings = spec["linux"][kind + "Mappings"]
            assert len(mappings) == (2 if subids else 1)
            expected = [(m["containerID"], m["hostID"], m["size"]) for m in mappings]
            assert expected[0] == (0, host, 1)
            lines = (proc / (kind + "_map")).read_text().splitlines()
            assert [tuple(map(int, line.split())) for line in lines] == expected
        saved = json.loads((bundle / "thorcon/demo/state.json").read_text())
        active = saved["cgroup_manager"]
        if no_bus:
            assert active == "none"
        if manager != "auto":
            assert active == manager
        if active == "systemd":
            leaf = Path(saved["cgroup_path"])
            controllers = (leaf.parent / "cgroup.controllers").read_text().split()
            assert leaf.parent.parent.name == "thorcon.slice"
            assert str(state["pid"]) in (leaf / "cgroup.procs").read_text().split()
            if manager == "systemd":
                weights = (leaf / "io.weight").read_text().splitlines()
                assert "default 910" in weights, weights
                if device:
                    if f"{device} 10000" not in weights:
                        bfq = (leaf / "io.bfq.weight").read_text().splitlines()
                        assert f"{device} 1000" in bfq, bfq
                    rates = (leaf / "io.max").read_text().splitlines()
                    line = next(row for row in rates if row.startswith(device + " "))
                    assert {"rbps=10485760", "wbps=20971520", "riops=300", "wiops=400"} <= set(line.split()), line
                for name, value in [("cpu.max", "50000 100000"), ("cpu.weight", "39"),
                                    ("cpu.max.burst", "5000"), ("cpu.idle", "0"),
                                    ("memory.max", "67108864"), ("memory.low", "16777216"),
                                    ("memory.min", "4096"), ("memory.high", "50331648"),
                                    ("memory.swap.max", "33554432"), ("memory.swap.high", "25165824"),
                                    ("memory.oom.group", "1"), ("pids.max", "32"),
                                    ("cgroup.max.depth", "2"), ("cpu.uclamp.max", "75.00")]:
                    assert (leaf / name).read_text().strip() == value
        else:
            assert active == "none" and not saved.get("cgroup_path")
            assert (proc / "cgroup").read_text() == Path("/proc/self/cgroup").read_text()
        run("start", "demo")
        if active == "systemd":
            run("pause", "demo")
            assert (leaf / "cgroup.freeze").read_text().strip() == "1"
            run("resume", "demo")
            assert (leaf / "cgroup.freeze").read_text().strip() == "0"
        assert json.loads(run("state", "demo"))["status"] == "running"
        assert masks(run("exec", "demo", "/probe", "caps")) == expected_caps
        assert masks(run("exec", "--user", "0:0", "demo", "/probe", "caps")) == empty
        pid, uid, gid, groups = map(int, run("exec", "demo", "/probe").split())
        assert pid > 1
        tty_output = run("exec", "-t", "demo", "/probe")
        assert list(map(int, tty_output.split()))[1:] == [uid, gid, groups]
        host_time = Path("/proc/self/ns/time")
        if time_ns:
            inode = (proc / "ns/time").stat().st_ino
            assert inode != host_time.stat().st_ino
            lines = (proc / "timens_offsets").read_text().splitlines()
            assert [line.split() for line in lines] == [
                ["monotonic", "120", "250000000"], ["boottime", "240", "0"]]
            before = time.monotonic()
            exec_inode, mono, boot = map(int, run("exec", "demo", "/probe", "time").split())
            assert inode == exec_inode
            assert before + 119 <= mono <= time.monotonic() + 121
            assert abs(boot - time.clock_gettime(time.CLOCK_BOOTTIME) - 240) < 3
        elif host_time.exists():
            assert host_time.samefile(proc / "ns/time")
        if subids:
            assert (uid, gid, groups) == (10, 11, 2)
            override = run("exec", "--user", "42:43", "demo", "/probe")
            assert list(map(int, override.split()))[1:] == [42, 43, 0]
        else:
            assert (uid, gid) == (0, 0)
    finally:
        cleanup()
    if active == "systemd":
        for _ in range(100):
            if not leaf.parent.exists():
                break
            time.sleep(0.02)
        assert not leaf.parent.exists()
        if manager == "systemd":
            # A user manager can delegate cgroups without granting BPF privileges.
            spec["linux"]["resources"] = {
                "devices": [{"allow": False, "type": "c", "major": 1, "minor": 5, "access": "w"}]
            }
            path.write_text(json.dumps(spec))
            result = subprocess.run([thorcon, *global_options, "create", *options, "demo"], cwd=bundle,
                                    env=env, capture_output=True, text=True, timeout=10)
            if result.returncode:
                assert "DeviceFilterPermissionDenied" in result.stderr, result.stderr
                assert not (bundle / "thorcon/demo").exists()
            else:
                cleanup()
        for controller, resources in [
            ("cpuset", {"cpu": {"cpus": "0", "mems": "0"}}),
            ("hugetlb", {"hugepageLimits": [{"pageSize": "2MB", "limit": 0}]}),
            ("rdma", {"rdma": {"mlx5_0": {"hcaHandles": 2}}}),
        ]:
            if manager != "systemd" or controller in controllers:
                continue
            spec["linux"]["resources"] = resources
            path.write_text(json.dumps(spec))
            result = subprocess.run([thorcon, *global_options, "create", *options, "demo"], cwd=bundle,
                                    env=env, capture_output=True, text=True, timeout=10)
            assert result.returncode and f"{controller} controller unavailable" in result.stderr, result.stderr
            assert not (bundle / "thorcon/demo").exists()


if __name__ == "__main__":
    if not os.geteuid():
        raise SystemExit("Run this test as a regular user")
    parser = argparse.ArgumentParser()
    parser.add_argument("--subids", action="store_true",
                        help="also test delegated ranges of at least 43 IDs")
    parser.add_argument("--manager", choices=["auto", "systemd", "none"], default="auto")
    parser.add_argument("--no-bus", action="store_true",
                        help="test automatic fallback and rejected limits without a user bus")
    parser.add_argument("--time", action="store_true",
                        help="exercise OCI time namespaces and clock offsets")
    parser.add_argument("--no-pivot", action="store_true",
                        help="exercise chroot instead of pivot_root")
    args = parser.parse_args()
    if args.no_bus and args.manager != "auto":
        parser.error("--no-bus requires --manager auto")
    for subids in ([False, True] if args.subids else [False]):
        with tempfile.TemporaryDirectory() as directory:
            test_rootless(Path(directory), subids, args.manager, args.no_bus, args.time, args.no_pivot)
