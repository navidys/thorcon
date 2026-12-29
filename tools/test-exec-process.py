# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Exercise OCI process files as a regular user or root after zig build."""

import json
import os
from pathlib import Path
import socket
import select
import subprocess
import tempfile
import time

BINARY = Path(__file__).resolve().parents[1] / "zig-out/bin/thorcon"
PROBE = r"""
#define _GNU_SOURCE
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (getenv("THORCON_HOST_ONLY")) return 90;
    if (argc == 1) return 1;
    if (!strcmp(argv[1], "hook")) return 0;
    if (!strcmp(argv[1], "hold")) {
        if (sched_getscheduler(0) != SCHED_BATCH || getpriority(PRIO_PROCESS,0) != 2 ||
            syscall(SYS_ioprio_get, 1, 0) != (2<<13)+4) return 2;
        FILE *f = fopen("/ready", "w");
        if (!f) return 3;
        fclose(f);
        sleep(90);
        return 0;
    }
    if (!strcmp(argv[1], "input")) return getchar() == 'Q' ? 0 : 4;
    if (!strcmp(argv[1], "tty")) {
        struct winsize size;
        if (!isatty(0) || ioctl(0, TIOCGWINSZ, &size)) return 5;
        printf("%d %d\n", size.ws_row, size.ws_col);
        return 0;
    }
    if (!strcmp(argv[1], "cap")) {
        char line[512];
        FILE *f = fopen("/proc/self/status", "r");
        if (!f) return 6;
        while (fgets(line, sizeof(line), f)) {
            unsigned long long caps;
            if (sscanf(line, "CapEff: %llx", &caps) == 1) return (caps & (1ULL<<5)) ? 0 : 7;
        }
        return 8;
    }
    if (!strcmp(argv[1], "detach")) {
        FILE *f = fopen(argv[2], "w");
        if (!f) return 9;
        fclose(f);
        sleep(2);
        return 0;
    }
    int score;
    FILE *f = fopen("/proc/self/oom_score_adj", "r");
    if (!f || fscanf(f, "%d", &score) != 1) return 10;
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set)) return 11;
    printf("%d %d %ld %d %d %d %s %o\n", sched_getscheduler(0), getpriority(PRIO_PROCESS,0),
        syscall(SYS_ioprio_get, 1, 0), sched_getcpu(), CPU_COUNT(&set), score, getenv("CHECK"), umask(0));
    return 37;
}
"""


def check(bundle):
    rootless = os.geteuid() != 0
    manager = "none" if rootless else "cgroupfs"
    cli = [BINARY, "--root", bundle / "state", "--cgroup-manager", manager]

    def run(*args, data=None, code=0):
        result = subprocess.run([*cli, *args], cwd=bundle, input=data, text=True,
                                env=dict(os.environ, THORCON_HOST_ONLY=args[0]),
                                capture_output=True, timeout=10)
        assert result.returncode == code, (args, result.returncode, result.stdout, result.stderr)
        return result.stdout.strip()

    def wait(path):
        for _ in range(150):
            if path.exists():
                return
            time.sleep(.02)
        raise AssertionError(path)

    root = bundle / "rootfs"
    root.mkdir()
    subprocess.run(["cc", "-static", "-x", "c", "-", "-o", root / "probe"],
                   input=PROBE, text=True, check=True)
    run("spec", *(["--rootless"] if rootless else []))
    path = bundle / "config.json"
    spec = json.loads(path.read_text())
    spec["root"]["readonly"] = False
    spec["process"].update(terminal=False, args=["/probe", "hold"], cwd="/",
                           scheduler={"policy": "SCHED_BATCH", "nice": 2},
                           ioPriority={"class": "IOPRIO_CLASS_BE", "priority": 4})
    spec["linux"].pop("resources", None)
    # Each host hook inherits the environment of the invoking CLI command.
    spec["hooks"] = {
        stage: [dict(path="/bin/sh", args=["sh", "-c", f'echo "$THORCON_HOST_ONLY" > {stage}'])]
        for stage in ("createRuntime", "poststart", "poststop")
    }
    spec["hooks"]["startContainer"] = [dict(path="/probe", args=["probe", "hook"])]
    path.write_text(json.dumps(spec))
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.settimeout(5)
    addr = str(bundle / "pidfd.sock")
    listener.bind(addr)
    listener.listen()

    def check_pidfd(pid=None):
        with listener.accept()[0] as peer:
            peer.settimeout(5)
            _, fds, _, _ = socket.recv_fds(peer, 16, 1)
        assert len(fds) == 1
        fd = fds[0]
        try:
            assert os.readlink(f"/proc/self/fd/{fd}") == "anon_inode:[pidfd]"
            if pid is None:
                assert select.select([fd], [], [], 5)[0]
            else:
                assert f"Pid:\t{pid}" in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
        finally:
            os.close(fd)

    initfile = bundle / "init.pid"
    run("create", "--pidfd-socket", addr, "--pid-file", initfile, "demo")
    try:
        check_pidfd(int(initfile.read_text()))
        run("start", "demo")
        wait(root / "ready")
        assert (bundle / "createRuntime").read_text().strip() == "create"
        assert (bundle / "poststart").read_text().strip() == "start"
        proc = bundle / "process.json"
        base = dict(args=["/probe", "check"], cwd="/", user=dict(uid=0, gid=0, umask=23),
                    env=["CHECK=ok"], noNewPrivileges=True)
        cpus = sorted(os.sched_getaffinity(0))
        doc = dict(base, scheduler={"policy": "SCHED_BATCH", "nice": 5},
                   ioPriority={"class": "IOPRIO_CLASS_BE", "priority": 6},
                   oomScoreAdj=321, execCPUAffinity={"initial": str(cpus[0]), "final": str(cpus[-1])})
        proc.write_text(json.dumps(doc))
        expected = f"3 5 16390 {cpus[-1]} 1 321 ok 27"
        output = run("exec", "--pidfd-socket", addr, "--process", proc, "demo", code=37)
        check_pidfd()
        run("exec", "--pidfd-socket", bundle / "missing", "demo", "/probe", "detach", "/unexpected", code=1)
        assert not (root / "unexpected").exists()
        assert output == expected, output
        assert run("exec", "-p", "-", "demo", data=json.dumps(doc), code=37) == expected
        proc.write_text(json.dumps(dict(base, args=["/probe", "input"])))
        run("exec", "-i", "-p", proc, "demo", data="Q")
        proc.write_text(json.dumps(dict(base, terminal=True, consoleSize=dict(height=27, width=93),
                                        args=["/probe", "tty"])))
        tty = run("exec", "-p", proc, "demo")
        assert tty == "27 93", repr(tty)
        run("exec", "--user", "0:0", "--cap", "CAP_KILL", "demo", "/probe", "cap")
        for marker in ("detached", "monitored"):
            proc.write_text(json.dumps(dict(base, args=["/probe", "detach", "/" + marker])))
            pidfile = bundle / "exec.pid"
            opts = ["--pid-file", pidfile] if marker == "monitored" else []
            subprocess.run([*cli, "exec", "-d", "--pidfd-socket", addr, "-p", proc, *opts, "demo"], cwd=bundle,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, check=True, timeout=10)
            wait(root / marker)
            check_pidfd(int(pidfile.read_text()) if opts else None)
            if opts:
                pid = int(pidfile.read_text())
                assert Path(f"/proc/{pid}/cmdline").read_bytes().startswith(b"/probe\0detach\0")
    finally:
        run("delete", "--force", "demo")

    assert (bundle / "poststop").read_text().strip() == "delete"
    run("run", "-d", "--pidfd-socket", addr, "--pid-file", initfile, "second")
    try:
        check_pidfd(int(initfile.read_text()))
        assert (bundle / "poststart").read_text().strip() == "run"
    finally:
        run("delete", "--force", "second")
        listener.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(directory))
