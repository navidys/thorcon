# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Exercise isolated OCI sysctls with a static probe after zig build."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

PROBE = r"""
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i += 2) {
        char buf[128];
        FILE *f = fopen(argv[i], "r");
        if (!f || !fgets(buf, sizeof(buf), f)) return 1;
        fclose(f);
        buf[strcspn(buf, "\n")] = 0;
        if (strcmp(buf, argv[i+1])) {
            fprintf(stderr, "%s: expected %s, got %s\n", argv[i], argv[i+1], buf);
            return 2;
        }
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
    root.mkdir()
    subprocess.run(["cc", "-static", "-x", "c", "-", "-o", root / "probe"],
                   input=PROBE, text=True, check=True)
    config = bundle / "config.json"
    spec = json.loads(config.read_text())
    spec["process"]["terminal"] = False
    spec["linux"].pop("resources", None)
    spec["mounts"] = [m for m in spec["mounts"] if m["destination"] == "/proc"]
    spec["linux"]["maskedPaths"] = []
    spec["linux"]["readonlyPaths"] = ["/proc/sys"]

    def run(settings, expected_error=None):
        spec["linux"]["sysctl"] = settings
        args = ["/probe"]
        for key, value in settings.items():
            args.extend(["/proc/sys/" + key.replace(".", "/"), value])
        spec["process"]["args"] = args
        config.write_text(json.dumps(spec))
        result = subprocess.run([*cli, "run", "demo"], cwd=bundle, capture_output=True,
                                text=True, timeout=12)
        if expected_error:
            assert result.returncode and expected_error in result.stderr, result.stderr
        else:
            assert result.returncode == 0, result.stderr
        assert not (bundle / "state/demo").exists()

    settings = {"net.ipv4.ip_forward": "0", "net.core.somaxconn": "1234",
                "kernel.msgmax": "4096", "fs.mqueue.msg_max": "8", "kernel.domainname": "thorcon.test"}
    host = {Path("/proc/sys") / k.replace(".", "/") for k in settings}
    before = {path: path.read_text() for path in host}
    for forwarding in ("0", "1"):
        settings["net.ipv4.ip_forward"] = forwarding
        run(settings)
        assert before == {path: path.read_text() for path in host}

    run({"net.ipv4.thorcon_missing_key": "1"}, "open /proc/sys/net/ipv4/thorcon_missing_key failed")
    run({"net.ipv4.ip_forward": "invalid"}, "write /proc/sys/net/ipv4/ip_forward failed")
    run({"kernel.core_pattern": Path("/proc/sys/kernel/core_pattern").read_text().rstrip("\n")},
        "UnsupportedSysctl")
    spec["linux"]["namespaces"] = [ns for ns in spec["linux"]["namespaces"] if ns["type"] != "network"]
    run({"net.ipv4.ip_forward": before[Path("/proc/sys/net/ipv4/ip_forward")].strip()},
        "SysctlRequiresNewNetworkNamespace")
    assert before == {path: path.read_text() for path in host}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
