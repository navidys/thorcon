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
#include <unistd.h>
#include <sys/statvfs.h>

int main(int argc, char **argv) {
    struct statvfs fs;
    FILE *file = fopen("/copy/link", "r");
    if (!file || fgetc(file) != 'A' || fseek(file, 0, SEEK_END) || ftell(file) != 50000) return 1;
    if (statvfs("/copy", &fs) || !(fs.f_flag & ST_RDONLY)) return 2;
    if (statvfs("/bound", &fs) || (fs.f_flag & ST_RDONLY)) return 3;
    if (access("/bound/link", F_OK) == 0 || errno != ELOOP) return 4;
    if (argc > 1) {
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
    config.write_text(json.dumps(spec))
    nested = src / "nested"
    if not rootless:
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", nested], check=True)
    try:
        if not rootless:
            (nested / "marker").touch()
        subprocess.run([*cli, "run", "demo"], cwd=bundle, check=True, timeout=15)
        assert not os.statvfs(nested).f_flag & os.ST_RDONLY
    finally:
        if not rootless:
            subprocess.run(["umount", nested], check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
