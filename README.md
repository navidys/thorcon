![License](https://img.shields.io/badge/license-MIT-blue)
![Build](https://github.com/navidys/thorcon/workflows/build/badge.svg)
[![codecov](https://codecov.io/gh/navidys/thorcon/branch/main/graph/badge.svg)](https://codecov.io/gh/navidys/thorcon)
![GitHub release (latest SemVer)](https://img.shields.io/github/v/release/navidys/thorcon)
[![awesome](https://awesome.re/mentioned-badge.svg)](https://github.com/zigcc/awesome-zig)

# thorcon
Thor Container Runtime (**thorcon**) is a Linux container runtime written in Zig.
The project is inspired from [crun](https://github.com/containers/crun) and [youki](https://github.com/youki-dev/youki)

`NOTE:` we are in early phase of development and feel free to contribute.
check available [commands](#commands) and [features](#features-and-roadmap) (feel free to contribute)


## Design and implementation
<p align="center">
  <img src="docs/thorcon.svg">
</p>

## Development Environment

* Fedora latest and rawhide
* Zig version >= 0.17.1

## Build

```cconsole
$ make build
```

## Tutorial

Lets try to run a container that executes sleep 30 with thorcon. You may need root permission.

1. prepare container bundle directory

```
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

```
./bin/thorcon run -b /tmp/busybox01 cnt01
```

You can also create and start the container separately.

```
./bin/thorcon create -b /tmp/busybox01 cnt01
./bin/thorcon start cnt01
```

## Commands

```
Usage: thorcon [OPTION...] COMMAND [OPTION...]

COMMANDS:
        create   - create a container
        delete   - remove definition for a container
        exec     - exec a command in a running container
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

      --cgroup-manager=MODE  auto (default), cgroupfs, systemd or none
      --systemd-cgroup       equivalent to --cgroup-manager=systemd
  -d, --debug                enable debug
  -r, --root=DIR             container state directory
  -v, --version              display version and exit
  -h, --help                 display help and exit
```

Use `thorcon --systemd-cgroup create NAME` or `thorcon --cgroup-manager=systemd create NAME` to select systemd.
Both flags are global and must precede the command name.
If you specify a manager more than once, the values must agree.

Use `--preserve-fds=N` after `create`, `run`, or `exec` to pass N consecutive open file descriptors starting at FD 3. The default is zero. For example, `thorcon run --preserve-fds=1 demo 3<input.txt` makes the file available on FD 3. For a separate `create` and `start`, supply the descriptors at creation.

### Rootless Podman and device filters

Use Podman's systemd manager when available.

```sh
podman --cgroup-manager=systemd --runtime "$PWD/bin/thorcon" run --rm -it busybox /bin/sh
```

Rootless Podman also works with cgroupfs without an extra runtime flag.

```sh
podman --cgroup-manager=cgroupfs --runtime "$PWD/bin/thorcon" run --rm -it busybox /bin/sh
```

Thorcon attempts to install the eBPF filter first. If the kernel denies permission
in rootless mode and the sole device rule is `{"allow":false,"access":"rwm"}`,
Thorcon logs a warning and continues with the parent cgroup's device restrictions.
Podman may capture the warning.

**This can allow access to additional devices.** OCI does not identify the rule's
origin, so the same fallback applies to an identical rule supplied by another caller.
Rootful containers, targeted denials, and multi-rule policies containing denials
still require enforcement. Other filter errors stop startup.

## Features and roadmap

| Feature               | Description                                           | State |
| --------------------- | ----------------------------------------------------- | ----- |
| chroot                | Use chroot instead of pivot_root                      | ✅    |
| pivot_root            | Change the root directory                             | ✅    |
| Mounts                | Mount files and directory to container                | ✅    |
| Namespaces            | Isolation of various resources                        | ✅    |
| Cgroups v2            | Improved version of v1                                | ✅    |
| Systemd cgroup driver | Setting up a cgroup using systemd                     | ✅    |
| UID/GID mapping       | UIDs and GIDs are mapped to the host in rootless mode | ✅    |
| Rootless              | Running a container without root privileges           | ✅    |
| Resource limits       | Process resource limit (rlimit)                       | ✅    |
| Namespace join        | Joining existing namespaces during creation           | ✅    |
| Capabilities          | Configure Linux capabilities                          | ✅    |
| Hooks                 | Add custom processing during container creation       |       |
| Seccomp               | Filtering system calls                                |       |
| Compliance            | Compliance with OCI Runtime Spec	                    | 49/58 [compliance](docs/OCI_runtime_compliance.md) |
| CRIU Integration      | Functionality to checkpoint/restore containers        |       |
| Podman                | Running via Podman                                    |       |
| Docker                | Running via Docker                                    |       |


## License
Licensed under the [MIT License](https://github.com/navidys/thorcon/blob/main/LICENSE)
