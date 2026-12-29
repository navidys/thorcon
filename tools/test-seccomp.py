# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Check rootless init and exec with a static syscall probe after zig build."""

import json
from pathlib import Path
import subprocess
import tempfile
import time

THORCON = Path(__file__).resolve().parents[1] / "zig-out/bin/thorcon"

PROBE = r"""
#include <errno.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (syscall(SYS_getppid) != -1 || errno != 42) return 1;
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != argv[1][0] - '0') return 2;
    if (argc == 3) {
        FILE *marker = fopen("/passed", "w");
        if (!marker) return 3;
        fclose(marker);
        sleep(30);
    }
    return 0;
}
"""


def check(bundle, nnp):
    def run(*args):
        subprocess.run([THORCON, "--root", bundle / "state", "--cgroup-manager=none", *args],
                       cwd=bundle, check=True, timeout=10)

    run("spec", "--rootless")
    path = bundle / "config.json"
    config = json.loads(path.read_text())
    flag = str(int(nnp))
    config["process"].update(terminal=False, args=["/probe", flag, "hold"],
                             cwd="/", noNewPrivileges=nnp)
    config["root"]["readonly"] = False
    config["mounts"] = []
    config["linux"].pop("maskedPaths", None)
    config["linux"].pop("readonlyPaths", None)
    config["linux"]["seccomp"] = {
        "defaultAction": "SCMP_ACT_ALLOW",
        "syscalls": [{"names": ["getppid"], "action": "SCMP_ACT_ERRNO", "errnoRet": 42}],
    }
    path.write_text(json.dumps(config))
    run("create", "test")
    try:
        del config["linux"]["seccomp"]
        path.write_text(json.dumps(config))
        run("start", "test")
        for _ in range(100):
            if (bundle / "rootfs/passed").exists():
                break
            time.sleep(0.02)
        else:
            raise AssertionError("init did not observe the expected filter and no_new_privs")
        run("exec", "test", "/probe", flag)
    finally:
        run("delete", "--force", "test")


if __name__ == "__main__":
    for enabled in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "rootfs").mkdir()
            subprocess.run(["cc", "-static", "-x", "c", "-", "-o", root / "rootfs/probe"],
                           input=PROBE, text=True, check=True)
            check(root, enabled)
