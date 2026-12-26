"""Run as a regular user after zig build. Requires cc with static libc."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

thorcon = Path(__file__).resolve().parents[1] / "zig-out/bin/thorcon"
probe = r"""
#include <stdio.h>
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
    if manager == "systemd" or no_bus:
        spec["linux"]["resources"] = {
            "cpu": {"quota": 50000, "period": 100000},
            "memory": {"limit": 67108864},
            "pids": {"limit": 32},
        }
    path.write_text(json.dumps(spec))
    if no_bus:
        # No manager may silently discard requested limits.
        for request in ("none", "auto", "systemd"):
            result = subprocess.run(
                [thorcon, "create", "--cgroup-manager", request, "demo"],
                cwd=bundle, env=env, capture_output=True, text=True, timeout=10,
            )
            expected = "RootlessCgroupUnsupported" if request == "none" else "UserManagerUnavailable"
            assert result.returncode and expected in result.stderr, result.stderr
            assert not (bundle / "thorcon/demo").exists()
        del spec["linux"]["resources"]
        path.write_text(json.dumps(spec))
    if no_pivot:
        # A dangling symlink makes the pivot_root staging directory unusable.
        (rootfs / ".oldroot").symlink_to("unused")
    run("create", "--cgroup-manager", manager, *(["--no-pivot"] if no_pivot else []), "demo")
    try:
        state = json.loads(run("state", "demo"))
        assert state["status"] == "created"
        proc = Path("/proc") / str(state["pid"])
        # Exec must use the saved limits even after the bundle is edited.
        del spec["process"]["rlimits"]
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
            assert leaf.parent.parent.name == "thorcon.slice"
            assert str(state["pid"]) in (leaf / "cgroup.procs").read_text().split()
            if manager == "systemd":
                for name, value in [("cpu.max", "50000 100000"),
                                    ("memory.max", "67108864"), ("pids.max", "32")]:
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
        pid, uid, gid, groups = map(int, run("exec", "demo", "/probe").split())
        assert pid > 1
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
        if json.loads(run("state", "demo"))["status"] != "stopped":
            run("kill", "demo", "KILL")
            for _ in range(100):
                if json.loads(run("state", "demo"))["status"] == "stopped":
                    break
                time.sleep(0.02)
        run("delete", "demo")
    if active == "systemd":
        for _ in range(100):
            if not leaf.parent.exists():
                break
            time.sleep(0.02)
        assert not leaf.parent.exists()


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
