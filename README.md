![License](https://img.shields.io/badge/license-MIT-blue)
![Build](https://github.com/navidys/thorcon/workflows/build/badge.svg)
[![codecov](https://codecov.io/gh/navidys/thorcon/branch/main/graph/badge.svg)](https://codecov.io/gh/navidys/thorcon)
![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/navidys/thorcon)
[![awesome](https://awesome.re/mentioned-badge.svg)](https://github.com/zigcc/awesome-zig)

<p align="center">
  <img src="docs/thorcon-logo.png" width="450">
</p>

# thorcon
Thor Container Runtime (**thorcon**) is a Linux container runtime written in Zig.
The project is inspired from [crun](https://github.com/containers/crun) and [youki](https://github.com/youki-dev/youki)

`NOTE:` we are in early phase of development and feel free to contribute.
check available [commands](#commands) and [features](#features-and-roadmap) (feel free to contribute)

* [**Quick start**](#quick-start)
* [**Design and implementation**](#design-and-implementation)
* [**Getting started**](#getting-started)
  * [Requirements](#requirements)
  * [Build](#build)
  * [Tutorial](#tutorial)
* [**Commands**](#commands)
* [**Features and roadmap**](#features-and-roadmap)

thorcon can be faster and use less memory than some other runtimes, following is a simple benchmark of the a container from creation to delete:

|  Runtime | Time (mean ± σ) | 	Range (min … max) | Version   |
| -------- | --------------- | ------------------ | --------- |
| crun     | 506.1 ± 184.7   | 237.0 ± 1405.3     | 1.32      |
| thorcon  | 527.2 ± 227.8   | 197.6 ± 1308.1     | 0.3.0-dev |
| youki    | 930.4 ± 791.6   | 216.1 ± 4938.3     | 0.9.0     |
| runc     | 948.7 ± 452.6   | 404.0 ± 3398.0     | 1.6.1     |
  <details>
  <summary>Details about the benchmark</summary>

  - A command used for the benchmark
    ```cconsole
    hyperfine --prepare 'sudo sync; echo 3 | sudo tee /proc/sys/vm/drop_caches' --warmup 10 --min-runs 100 'sudo ./bin/thorcon create -b <bundle dir> cnt1 && sudo ./bin/thorcon start cnt1 && sudo ./bin/thorcon delete -f cnt1'
    ```

  - Environment
    ```cconsole
    Kernel-Release    7.3.10-300.fc45.x86_64
    Kernel-Version    #1 SMP PREEMPT_DYNAMIC Sat Dec 19 19:48:28 UTC 2026
    Architecture      x86_64
    Operating System  Fedora Linux 45 (Workstation Edition)
    Cores             8
    Total Memory      15882
    ```
  </details>

## Quick start
```cconsole
$ make
$ podman run --runtime /workspaces/thorcon/thorcon -it busybox /bin/sh
```

## Design and implementation
<p align="center">
  <img src="docs/thorcon.svg">
</p>

## Getting started

### Requirements

* Zig version >= 0.17.1

### Dependencies

#### Fedora
```
$ sudo dnf install -y zig git-core libseccomp libseccomp-devel
```

#### Ubuntu
```
$ sudo apt-get install -y make git libseccomp2 libseccomp-dev
```

### Build

```cconsole
$ git clone https://github.com/navidys/thorcon.git
$ cd thorcon/
$ make build
$ ./bin/thorcon --help
```

by default thorcon using libseccomp bundled, if you want to use system libseccomp:
```cconsole
$ make build SYSTEM_SECCOMP=1
```

### Tutorial

Lets try to run a container that executes sleep 30 with thorcon. You may need root permission.

1. prepare container bundle directory

```cconsole
$ mkdir -p /tmp/busybox01/rootfs
$ cd /tmp/busybox01
$ podman export $(podman create busybox) | tar -C rootfs -xvf -
$ cd $OLDPWD
```

2. generate and prepare container config file

```
./bin/thorcon spec -b /tmp/busybox01/
```

edit /tmp/busybox01/config.json and modify process section to run sleep 30
```
  "process": {
    "terminal": false,
    ...
    "args": [
      "sleep", "30"
    ],

  ...
  }
```

3. Run the container in the foreground.

```cconsole
$ ./bin/thorcon run -b /tmp/busybox01 cnt01
```

You can also create and start the container separately.

```cconsole
$ ./bin/thorcon create -b /tmp/busybox01 cnt01
$ ./bin/thorcon start cnt01
```

## Commands

```cconsole
Usage: thorcon [OPTION...] COMMAND [OPTION...]

COMMANDS:
        create   - create a container
        delete   - remove definition for a container
        exec     - exec a command in a running container
        features - report OCI runtime features as JSON
        kill     - send a signal to the container init process
        list     - list known containers
        mounts   - add or remove mounts in a running container
        pause    - freeze all processes in a container
        ps       - show processes in a container
        resume   - resume all processes in a paused container
        run      - run a container
        spec     - generate a configuration file
        start    - start a container
        state    - output the state of a container
        update   - update container resource constraints

      --cgroup-manager=MODE  auto (default), cgroupfs, systemd or none
      --systemd-cgroup       equivalent to --cgroup-manager=systemd
  -d, --debug                enable debug
  -r, --root=DIR             container state directory
  -v, --version              display version and exit
  -h, --help                 display help and exit
```

## Features and roadmap

| Feature | Description | State |
|---|---|---|
| chroot | Use `chroot` with the `--no-pivot` option | ✅ |
| pivot_root | Switch to the container's root filesystem | ✅ |
| Mounts | Mount files and directories inside containers | ✅ |
| Live mounts | Add and remove mounts in running containers | ✅ |
| Namespaces | Isolate Linux system resources | ✅ |
| Namespace joining | Join existing Linux namespaces | ✅ |
| Time namespaces | Configure container-specific clock offsets | ✅ |
| Cgroups v2 | Manage and enforce container resource constraints | ✅ |
| Systemd cgroup driver | Manage cgroups through systemd | ✅ |
| Cgroupfs driver | Manage cgroups directly through cgroupfs | ✅ |
| UID/GID mappings | Map container user and group IDs to host IDs | ✅ |
| Rootless containers | Run containers without root privileges | ✅ |
| Subordinate IDs | Support `newuidmap` and `newgidmap` | ✅ |
| Resource limits | Configure process resource limits (`rlimit`) | ✅ |
| Resource updates | Update resource constraints on running containers | ✅ |
| Linux capabilities | Configure process capabilities | ✅ |
| OCI lifecycle hooks | Support all six OCI lifecycle hook stages | ✅ |
| Seccomp | Filter system calls for init and exec processes | ✅ |
| No new privileges | Prevent privilege escalation through execution | ✅ |
| Device management | Create devices and enforce device access rules where permitted | ✅ |
| Sysctl | Configure namespaced kernel parameters | ✅ |
| CPU affinity | Configure CPU affinity for exec processes | ✅ |
| Process scheduling | Configure scheduling policies and priorities | 🟡 |
| I/O priority | Configure process I/O scheduling priorities | ✅ |
| OOM score adjustment | Configure process OOM killer preference | ✅ |
| Terminal support | Allocate and manage pseudo-terminals | ✅ |
| PID file descriptors | Transfer process descriptors through Unix sockets | ✅ |
| OCI feature discovery | Report supported features using `thorcon features` | ✅ |
| SELinux | Apply SELinux process and mount security contexts | 🟡 |
| AppArmor | Apply AppArmor security profiles | 🟡 |
| OCI compliance | Implement the OCI Runtime Specification | 🟡 |
| Podman integration | Run containers through Podman | 🟡 |
| Docker integration | Run containers through Docker | ❓ |
| ID-mapped mounts | Translate filesystem ownership per mount | ⬜ |
| CRIU integration | Checkpoint and restore containers | ⬜ |

## License
Licensed under the [MIT License](https://github.com/navidys/thorcon/blob/main/LICENSE)
