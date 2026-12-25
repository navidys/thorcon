![License](https://img.shields.io/badge/license-MIT-blue)
![Build](https://github.com/navidys/thorcon/workflows/build/badge.svg)

# thorcon
Thor Container Runtime (**thorcon**) is a Linux container runtime written in Zig

`NOTE:` we are in early phase of development and feel free to contribute.
check available [commands](#commands) and [features](#features) (feel free to contribute)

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

2. prepare container config file

Copy sample [config.json](docs/config.json) under /tmp/busybox01/
Edit config.json and modify process section to run sleep 30
```
  "process": {
    ...
    "args": [
      "sleep", "30"
    ],

  ...
  }
```

3. run and start the container
```
./bin/thorcon create -b /tmp/busybox01 cnt01
./bin/thorcon start -b /tmp/busybox01 cnt01
./bin/thorcon ps cnt01
./bin/thorcon ps --format json cnt01
./bin/thorcon exec -i -t cnt01 /bin/sh
```

### Pause and resume

```sh
./bin/thorcon pause cnt01
./bin/thorcon state cnt01
./bin/thorcon resume cnt01
```

Pausing uses the cgroup v2 freezer and waits for the kernel to confirm the
freeze. While paused, the container remains visible in `list`, `state` and
`ps`. Resume it before starting another `exec` command.

## Commands

```
Usage: thorcon [OPTION...] COMMAND [OPTION...]

COMMANDS:
        create   - create a container
        delete   - remove definition for a container
        exec     - exec a command in a running container
        kill     - send a signal to the container init process
        list     - list known containers
        pause    - freeze all processes in a container
        ps       - show processes in a container
        resume   - resume all processes in a paused container
        start    - start a container
        state    - output the state of a container


  -r, --root=DIR         container state directory
  -d, --debug            enable debug
  -h, --help             display help and exit
  -v, --version          display version and exit

```

## Features and roadmap

| Feature               | Description                                     | State |
| --------------------- | ----------------------------------------------  | ----- |
| pivot_root            | Change the root directory                       | ✅    |
| Mounts                | Mount files and directory to container          | 🔶    |
| Namespaces            | Isolation of various resources                  | ✅    |
| Cgroups v2            | Improved version of v1                          | 🔶    |
| Systemd cgroup driver | Setting up a cgroup using systemd               |       |
| Seccomp               | Filtering system calls                          |       |
| Hooks                 | Add custom processing during container creation |       |
| Rootless              | Running a container without root privileges     |       |
| Compliance            | Compliance with OCI Runtime Spec	              |       |
| CRIU Integration      | Functionality to checkpoint/restore containers  |       |
| Podman                | Running via Podman                              |       |
| Docker                | Running via Docker                              |       |


## License
Licensed under the [MIT License](https://github.com/navidys/thorcon/blob/main/LICENSE)
