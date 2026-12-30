# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Run after zig build, as a regular user or as root in a private mount namespace."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

PROBE = r"""
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/statvfs.h>
#include <sys/stat.h>

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "hold")) {
        sleep(30);
        return 0;
    }
    struct statvfs fs;
    FILE *file = fopen("/copy/link", "r");
    if (!file || fgetc(file) != 'A' || fseek(file, 0, SEEK_END) || ftell(file) != 50000) return 1;
    if (statvfs("/copy", &fs) || !(fs.f_flag & ST_RDONLY)) return 2;
    if (statvfs("/bound", &fs) || (fs.f_flag & ST_RDONLY)) return 3;
    if (access("/bound/link", F_OK) == 0 || errno != ELOOP) return 4;
    if (argc > 1) {
        struct stat st;
        if (stat("/mapped/marker", &st) || st.st_uid != 1234 || st.st_gid != 2345) return 7;
        if (stat("/mapped/nested/marker", &st) || st.st_uid != 1234 || st.st_gid != 2345) return 8;
        if (stat("/single/nested/marker", &st) || st.st_uid || st.st_gid) return 9;
        if (access("/bound/nested/marker", F_OK) != 0) return 6;
        if (statvfs("/bound/nested", &fs) || !(fs.f_flag & ST_RDONLY)) return 5;
    }
    return 0;
}
"""


def check(bundle):
    binary = Path(__file__).resolve().parents[1] / "zig-out/bin/thorcon"
    rootless = os.geteuid() != 0
    manager = "none" if rootless else "cgroupfs"
    cli = [binary, "--root", bundle / "state", "--cgroup-manager", manager]
    subprocess.run([*cli, "spec", *(["--rootless"] if rootless else [])], cwd=bundle, check=True)
    root = bundle / "rootfs"
    (root / "copy/sub").mkdir(parents=True)
    (root / "copy/sub/file").write_bytes(b"A" * 50000)
    (root / "copy/link").symlink_to("sub/file")
    src = bundle / "source"
    (src / "nested").mkdir(parents=True)
    (src / "link").symlink_to("nested")
    subprocess.run(["cc", "-static", "-x", "c", "-", "-o", root / "probe"],
                   input=PROBE, text=True, check=True)
    config = bundle / "config.json"
    spec = json.loads(config.read_text())
    spec["process"].update(terminal=False, args=["/probe"] if rootless else ["/probe", "nested"])
    spec["linux"].pop("resources", None)
    spec["linux"].update(maskedPaths=[], readonlyPaths=[])
    spec["mounts"] = [
        dict(destination="/copy", type="tmpfs", source="tmpfs", options=["tmpcopyup", "ro", "mode=755"]),
        dict(destination="/bound", type="bind", source=str(src),
             options=["rbind", "rro", "rw", "rnosymfollow", "rnoexec"]),
        dict(destination="/scratch", type="tmpfs", source="tmpfs", options=["remount", "nodev", "silent"]),
    ]
    if not rootless:
        (src / "marker").touch()
        for target, option in [("/mapped", "ridmap"), ("/single", "idmap")]:
            spec["mounts"].append(dict(
                destination=target, type="bind", source=str(src), options=["rbind", option, "ro"],
                uidMappings=[dict(containerID=0, hostID=1234, size=1)],
                gidMappings=[dict(containerID=0, hostID=2345, size=1)]))
    config.write_text(json.dumps(spec))
    nested = src / "nested"
    if not rootless:
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", nested], check=True)
    try:
        if not rootless:
            (nested / "marker").touch()
        subprocess.run([*cli, "run", "demo"], cwd=bundle, check=True, timeout=15)
        if not rootless:
            spec["process"]["args"] = ["/probe", "hold"]
            config.write_text(json.dumps(spec))
            (root / "live").mkdir()
            live = bundle / "live.json"
            live.write_text(json.dumps({**spec["mounts"][-1], "destination": "/live", "options": ["bind", "idmap"]}))

            def invoke(*args):
                return subprocess.check_output([*cli, *args], cwd=bundle, timeout=15)

            invoke("run", "--detach", "live")
            try:
                pid = json.loads(invoke("state", "live"))["pid"]
                marker = Path(f"/proc/{pid}/root/live/marker")
                invoke("mounts", "add", "live", live)
                assert (marker.stat().st_uid, marker.stat().st_gid) == (1234, 2345)
                invoke("mounts", "remove", "live", live)
                assert not marker.exists()
            finally:
                invoke("delete", "--force", "live")
            for marker in [src / "marker", nested / "marker"]:
                assert marker.stat().st_uid == marker.stat().st_gid == 0
        else:
            spec["mounts"][1]["options"].append("idmap")
            config.write_text(json.dumps(spec))
            result = subprocess.run([*cli, "run", "unprivileged"], cwd=bundle,
                                    capture_output=True, text=True, timeout=15)
            assert result.returncode and "UnprivilegedMountMapping" in result.stderr, result.stderr
        assert not os.statvfs(nested).f_flag & os.ST_RDONLY
    finally:
        if not rootless:
            subprocess.run(["umount", nested], check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
