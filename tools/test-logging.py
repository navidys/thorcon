# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Check runtime logging after zig build. Run as a regular user or root."""

from datetime import datetime
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

BINARY = Path(__file__).resolve().parents[1] / "zig-out/bin/thorcon"
PROBE = r"""
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    for (int fd = 3; fd < 1024; fd++)
        if (fcntl(fd, F_GETFD) != -1) return 77;
    if (argc > 1) { sleep(60); return 0; }
    puts("workload output");
    fputs("workload error\n", stderr);
    return 37;
}
"""


def check(bundle):
    rootless = os.geteuid() != 0
    cli = [BINARY, "--root", bundle / "state", "--cgroup-manager", "none" if rootless else "cgroupfs"]

    def run(*args, code=0):
        res = subprocess.run([*cli, *args], cwd=bundle, capture_output=True, text=True, timeout=12)
        assert res.returncode == code, (args, res.returncode, res.stdout, res.stderr)
        return res

    path = bundle / "runtime.log"
    opts = ["--log", path, "--log-format=json"]

    def records():
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        for row in rows:
            assert row["level"] in ("error", "warning", "info", "debug")
            assert row["time"].endswith("Z")
            datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
            assert "workload" not in row["msg"]
        return rows

    assert run("start", code=1).stderr == "error: MissingContainerName\n"
    assert not run(*opts, "--log-level=error", "start", code=1).stderr
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [r["msg"] for r in records()] == ["MissingContainerName"]
    bad = '--bad"\\\narg'
    for args in [(bad,), ("update", bad)]:
        assert not run(*opts, "--log-level=error", *args, code=1).stderr
        assert bad in records()[-1]["msg"]
    assert len(records()) == 3
    assert json.loads(run("--log-format=json", "state", code=1).stderr)["level"] == "error"
    assert "InvalidLogLevel" in run("--log-level=oops", "features", code=1).stderr
    assert "InvalidLogFormat" in run("--log-format=oops", "features", code=1).stderr
    assert "mountOptions" in json.loads(run(*opts, "--debug", "features").stdout)
    assert records()[-1]["level"] == "debug"
    link = bundle / "link"
    link.symlink_to(path)
    run("--log", link, "features", code=1)
    os.mkfifo(bundle / "fifo")
    run("--log=fifo", "features", code=1)
    run("--log=.", "features", code=1)
    run("--log=text.log", "start", code=1)
    assert "error: MissingContainerName" in (bundle / "text.log").read_text()

    run("spec", *(["--rootless"] if rootless else []))
    root = bundle / "rootfs"
    root.mkdir()
    subprocess.run(["cc", "-static", "-x", "c", "-", "-o", root / "probe"],
                   input=PROBE, text=True, check=True)
    config = bundle / "config.json"
    spec = json.loads(config.read_text())
    spec["linux"].pop("resources", None)
    spec["process"].update(terminal=False, args=["/probe"], env=["SECRET=hidden-value"])
    config.write_text(json.dumps(spec))

    def check_output(*args):
        res = run(*opts, "--log-level=error", "--debug", *args, code=37)
        assert res.stdout == "workload output\n" and res.stderr == "workload error\n", res

    check_output("run", "demo")
    assert any("container initialization" in r["msg"] for r in records())
    assert any(r["level"] == "info" and r["msg"] == "run container demo" for r in records())
    count = len(records())
    run(*opts, "--log-level=warning", "run", "demo", code=37)
    assert all(r["level"] in ("warning", "error") for r in records()[count:])
    spec["process"]["args"].append("hold")
    config.write_text(json.dumps(spec))
    run(*opts, "create", "demo")
    try:
        run(*opts, "start", "demo")
        check_output("exec", "demo", "/probe")
        assert not run(*opts, "exec", "demo", "/nonexistent", code=127).stderr
        assert any("execvp" in r["msg"] for r in records())
    finally:
        run(*opts, "delete", "--force", "demo")
    assert "hidden-value" not in path.read_text()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
