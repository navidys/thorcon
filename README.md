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

* Fedora latest
* Zig version >= 0.16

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

`run` returns the container’s exit code and removes its state on exit. Use `--keep` to retain the stopped state or `--detach` to return after startup. In both cases, use `thorcon delete cnt01` after the container stops.

For an interactive BusyBox shell, set `process.terminal` to `true` and `process.args` to `["/bin/sh"]` in `config.json`. Run the same foreground command. Thorcon allocates a PTY, forwards input and output, tracks terminal size changes, and restores your terminal on exit. With `--console-socket`, the external receiver handles the PTY instead. Detached terminal containers require this receiver.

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


  -r, --root=DIR         container state directory
  -d, --debug            enable debug
  -h, --help             display help and exit
  -v, --version          display version and exit

```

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
| Namespace join        | Joining existing namespaces during creation           |       |
| Capabilities          | Configure Linux capabilities                          |       |
| Seccomp               | Filtering system calls                                |       |
| Hooks                 | Add custom processing during container creation       |       |
| Compliance            | Compliance with OCI Runtime Spec	                    |       |
| CRIU Integration      | Functionality to checkpoint/restore containers        |       |
| Podman                | Running via Podman                                    |       |
| Docker                | Running via Docker                                    |       |


## License
Licensed under the [MIT License](https://github.com/navidys/thorcon/blob/main/LICENSE)
