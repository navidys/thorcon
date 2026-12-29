# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Run as root after zig build on cgroup v2 with cc and static libc."""

import json
import os
from pathlib import Path
import subprocess
import tempfile


def check(bundle):
    binary = Path(__file__).resolve().parents[1] / "zig-out/bin/thorcon"
    cli = [binary, "--root", bundle / "state", "--cgroup-manager=cgroupfs"]

    def run(*args, data=None, error=None):
        result = subprocess.run([*cli, *args], cwd=bundle, input=data, text=True,
                                capture_output=True, timeout=10)
        if error:
            assert result.returncode and error in result.stderr, result.stderr
        else:
            assert result.returncode == 0, result.stderr

    root = bundle / "rootfs"
    root.mkdir()
    subprocess.run(["cc", "-static", "-x", "c", "-", "-o", root / "hold"],
                   input="#include <unistd.h>\nint main(void){sleep(60);}", text=True, check=True)
    run("spec")
    path = bundle / "config.json"
    spec = json.loads(path.read_text())
    spec["process"].update(terminal=False, args=["/hold"], cwd="/")
    parent = Path("/sys/fs/cgroup") / ("thorcon-update-" + bundle.name)
    parent.mkdir()
    leaf = parent / "demo"
    spec["linux"]["cgroupsPath"] = parent.name + "/demo"
    spec["linux"].pop("resources", None)
    path.write_text(json.dumps(spec))

    def read(name):
        return (leaf / name).read_text().strip()

    try:
        run("create", "demo")
        try:
            run("update", "--cpu-period", "50000", "demo")
            assert read("cpu.max") == "max 50000"
            run("start", "demo")
            run("update", "--cpu-quota", "20000", "--cpu-shares", "1024",
                "--memory", "128M", "--memory-reservation", "16MiB", "--memory-swap", "192M",
                "--pids-limit", "32", "--blkio-weight", "100", "demo")
            assert read("cpu.max") == "20000 50000"
            assert read("cpu.weight") == "39"
            assert read("memory.max") == str(128 << 20)
            assert read("memory.swap.max") == str(64 << 20)
            assert read("memory.low") == str(16 << 20)
            assert read("pids.max") == "32"
            assert "default 910" in read("io.weight")
            run("update", "--memory-swap", "1M", "--pids-limit", "16", "demo",
                error="InvalidMemorySwap")
            assert read("pids.max") == "32"
            # A rejected pids.max write must restore the preceding CPU change.
            run("update", "--cpu-quota", "30000", "--pids-limit", str(2**63 - 1),
                "demo", error="WriteFailed")
            assert read("cpu.max") == "20000 50000"
            assert read("pids.max") == "32"
            run("pause", "demo")
            run("update", "-r", "-", "demo", data='{"cpu":{"period":100000},"memory":{"swap":268435456}}')
            assert read("cpu.max") == "20000 100000"
            assert read("memory.swap.max") == str(128 << 20)
            run("resume", "demo")
            changes = bundle / "resources.json"
            changes.write_text('{"cpu":{"quota":-1},"memory":{"limit":-1,"swap":-1},"pids":{"limit":-1}}')
            run("update", "--resources", changes, "demo")
            assert read("cpu.max") == "max 100000"
            assert all(read(name) == "max" for name in ["memory.max", "memory.swap.max", "pids.max"])
            assert read("cpu.weight") == "39"
            if "cpuset" in (parent / "cgroup.controllers").read_text().split():
                cpu = str(min(os.sched_getaffinity(0)))
                run("update", "--cpuset-cpus", cpu, "demo")
                assert read("cpuset.cpus") == cpu
            run("update", "--cpu-share", "1024", "-r", changes, "demo", error="ConflictingResourceOptions")
        finally:
            run("delete", "--force", "demo")
    finally:
        parent.rmdir()


if __name__ == "__main__":
    if os.geteuid():
        raise SystemExit("Run as root")
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
