<!--
SPDX-FileCopyrightText: 2026 Navid Yaghoobi
SPDX-License-Identifier: MIT
-->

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
| Docker integration | Run containers through Docker |  |
| ID-mapped mounts | Translate ownership on privileged bind mounts with `idmap` or `ridmap` | ✅ |
| CRIU integration | Checkpoint and restore containers |  |
