# Thorcon vs crun vs youki vs runc

This comparison covers the Thorcon source and the other Linux runtimes. It draws on CLI help, generated OCI specifications, reported features, and upstream implementations.

| Runtime | Version | Language |
|---|---|---|
| Thorcon | 0.3.0-dev | Zig |
| crun | 1.32 | C |
| youki | 0.9.0 | Rust |
| runc | 1.6.1 | Go |

✅ Supported · ❌ Unsupported · 🟡 Partial, conditional or implementation-dependent · — Unverified

The tables describe runtime capabilities. Build options, kernel support, permissions and cgroup delegation can affect availability. This comparison does not establish OCI compliance or provide a security audit.

## 1. Container lifecycle

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| `create` | ✅ | ✅ | ✅ | ✅ |
| `start` | ✅ | ✅ | ✅ | ✅ |
| `run` | ✅ | ✅ | ✅ | ✅ |
| `exec` | ✅ | ✅ | ✅ | ✅ |
| `kill` | ✅ | ✅ | ✅ | ✅ |
| `delete` | ✅ | ✅ | ✅ | ✅ |
| `delete --force` | ✅ | ✅ | ✅ | ✅ |
| `state` | ✅ | ✅ | ✅ | ✅ |
| `list` | ✅ | ✅ | ✅ | ✅ |
| `ps` | ✅ | ✅ | ✅ | ✅ |
| `pause` | ✅ | ✅ | ✅ | ✅ |
| `resume` | ✅ | ✅ | ✅ | ✅ |
| `spec` | ✅ | ✅ | ✅ | ✅ |
| `update` resource limits | ❌ | ✅ | ✅ | ✅ |
| `events` | ❌ | ❌ | ✅ | ✅ |
| `features` | ❌ | ✅ | ✅ | ✅ |
| `mounts` add/remove | ✅ | ✅ | ❌ | ❌ |
| `checkpoint` | ❌ | ✅ | 🟡 | ✅ |
| `restore` | ❌ | ✅ | ❌ | ✅ |
| `info` | ❌ | ❌ | ✅ | ❌ |
| Shell completion command | ❌ | ❌ | ✅ | ❌ |


## 2. Generated OCI specification defaults

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Root filesystem path | `rootfs` | `rootfs` | `rootfs` | `rootfs` |
| Read-only root filesystem | ✅ | ✅ | ✅ | ✅ |
| Terminal enabled | ✅ | ✅ | ✅ | ✅ |
| `noNewPrivileges` enabled | ✅ | ✅ | ✅ | ✅ |
| Private PID namespace | ✅ | ✅ | ✅ | ✅ |
| Private mount namespace | ✅ | ✅ | ✅ | ✅ |
| Private IPC namespace | ✅ | ✅ | ✅ | ✅ |
| Private UTS namespace | ✅ | ✅ | ✅ | ✅ |
| Private cgroup namespace | ✅ | ✅ | ✅ | ✅ |
| Private network namespace | ✅ | ✅ | ✅ | ✅ |
| Private network namespace in rootless spec | ✅ | ✅ | ❌ | ❌ |
| User namespace in rootless spec | ✅ | ✅ | ✅ | ✅ |
| Explicit single UID mapping in rootless spec | ✅ | ❌ | ✅ | ✅ |
| `spec --rootless --subids` | ✅ | ❌ | ❌ | ❌ |


## 3. Namespace support

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| PID namespace | ✅ | ✅ | ✅ | ✅ |
| Mount namespace | ✅ | ✅ | ✅ | ✅ |
| Network namespace | ✅ | ✅ | ✅ | ✅ |
| IPC namespace | ✅ | ✅ | ✅ | ✅ |
| UTS namespace | ✅ | ✅ | ✅ | ✅ |
| User namespace | ✅ | ✅ | ✅ | ✅ |
| Cgroup namespace | ✅ | ✅ | ✅ | ✅ |
| Time namespace | ✅ | ✅ | ✅ | ✅ |
| Time namespace offsets | ✅ | ✅ | — | ✅ |
| Join existing namespaces | ✅ | ✅ | ✅ | ✅ |
| Inherit caller namespaces | ✅ | ✅ | ✅ | ✅ |
| Custom hostname | ✅ | ✅ | ✅ | ✅ |
| Custom domain name | ✅ | ✅ | ✅ | ✅ |
| Automatic loopback activation | ✅ | ✅ | ❌ | ✅ |


## 4. Rootless containers and ID mappings

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Rootless execution | ✅ | ✅ | ✅ | ✅ |
| Single UID/GID mapping | ✅ | ✅ | ✅ | ✅ |
| Multiple UID/GID mappings | ✅ | ✅ | ✅ | ✅ |
| Subordinate UID/GID ranges | ✅ | ✅ | ✅ | ✅ |
| `newuidmap` and `newgidmap` | ✅ | ✅ | ✅ | ✅ |
| Existing user namespace support | ✅ | ✅ | ✅ | ✅ |
| Numeric process UID/GID | ✅ | ✅ | ✅ | ✅ |
| Supplementary groups | ✅ | ✅ | ✅ | ✅ |
| Rootless supplementary groups | 🟡 | 🟡 | 🟡 | 🟡 |
| Explicit keep-original-groups annotation | ❌ | ✅ | ❌ | ❌ |
| Rootless state under `XDG_RUNTIME_DIR` | ✅ | ✅ | ✅ | ✅ |


## 5. Cgroup management

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Cgroup v1 | ❌ | ✅ | ✅ | ✅ |
| Cgroup v2 | ✅ | ✅ | ✅ | ✅ |
| cgroupfs manager | ✅ | ✅ | ✅ | ✅ |
| Systemd manager | ✅ | ✅ | ✅ | ✅ |
| Systemd user delegation | ✅ | ✅ | ✅ | ✅ |
| Rootful default manager | cgroupfs | cgroupfs | cgroupfs | cgroupfs |
| Rootless default manager | systemd | cgroupfs | Conditional systemd | cgroupfs |
| Rootless delegated cgroupfs | ✅ | ✅ | ✅ | ✅ |
| Automatic manager selection | ✅ | 🟡 | 🟡 | 🟡 |
| Conditional rootless fallback | ✅ | ✅ | ✅ | ✅ |
| Explicit unmanaged mode | `none`, `disabled` | `disabled` | ❌ | ❌ |
| Global `--systemd-cgroup` | ✅ | ✅ | ✅ | ✅ |
| Global `--cgroup-manager` | ✅ | ✅ | ❌ | ✅ |
| OCI systemd cgroup paths | ✅ | ✅ | ✅ | ✅ |
| OCI cgroupfs absolute paths | ✅ | ✅ | ✅ | ✅ |
| OCI cgroupfs relative paths | ✅ | ✅ | ✅ | ✅ |
| Cgroup freeze/unfreeze | ✅ | ✅ | ✅ | ✅ |
| Live resource updates | ❌ | ✅ | ✅ | ✅ |


## 6. Resource management

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| CPU quota and period | ✅ | ✅ | ✅ | ✅ |
| CPU shares/weight | ✅ | ✅ | ✅ | ✅ |
| CPU affinity through cpuset | ✅ | ✅ | ✅ | ✅ |
| NUMA memory nodes | ✅ | ✅ | ✅ | ✅ |
| Memory limits | ✅ | ✅ | ✅ | ✅ |
| Memory reservation | ✅ | ✅ | ✅ | ✅ |
| Memory swap limits | ✅ | ✅ | ✅ | ✅ |
| PID limits | ✅ | ✅ | ✅ | ✅ |
| Block I/O limits | ✅ | ✅ | ✅ | ✅ |
| I/O weight | ✅ | ✅ | ✅ | ✅ |
| Hugepage limits | ✅ | ✅ | ✅ | ✅ |
| RDMA controller | ✅ | ✅ | ❌ | ✅ |
| Unified cgroup v2 settings | ✅ | ✅ | ✅ | ✅ |
| Device access rules | ✅ | ✅ | ✅ | ✅ |
| Process `rlimits` | ✅ | ✅ | ✅ | ✅ |
| OOM score adjustment | ✅ | ✅ | ✅ | ✅ |
| Runtime resource statistics command | ❌ | ❌ | ✅ | ✅ |
| Intel RDT | ❌ | 🟡 | — | ✅ |


## 7. Device filtering and eBPF

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Cgroup v2 eBPF device filtering | ✅ | ✅ | ✅ | ✅ |
| Rootful deny-rule enforcement | Strict | Strict | Strict | Strict |
| Rootless blanket-deny permission failure | Warn and continue | Generally continue | Backend-dependent | Best effort |
| Rootless targeted deny failure | Strict | Generally continue | Backend-dependent | Best effort |
| Allow-only rules | Skip unnecessary filter | Tolerate failure | Attempt enforcement | Conditional |
| Inherited parent restrictions | ✅ | ✅ | ✅ | ✅ |

## 8. Filesystem and mounts

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| `pivot_root` | ✅ | ✅ | ✅ | ✅ |
| `--no-pivot` | ✅ | ✅ | ✅ | ✅ |
| `chroot` fallback | ✅ | ✅ | ✅ | ✅ |
| Read-only rootfs | ✅ | ✅ | ✅ | ✅ |
| Bind mounts | ✅ | ✅ | ✅ | ✅ |
| Recursive bind mounts | ✅ | ✅ | ✅ | ✅ |
| Mount propagation | ✅ | ✅ | ✅ | ✅ |
| `tmpfs` | ✅ | ✅ | ✅ | ✅ |
| `procfs` | ✅ | ✅ | ✅ | ✅ |
| `sysfs` | ✅ | ✅ | ✅ | ✅ |
| `devpts` | ✅ | ✅ | ✅ | ✅ |
| Masked paths | ✅ | ✅ | ✅ | ✅ |
| Read-only paths | ✅ | ✅ | ✅ | ✅ |
| Standard `/dev` devices | ✅ | ✅ | ✅ | ✅ |
| ID-mapped mounts | ❌ | ✅ | ❌ | ✅ |
| Add mounts to a running container via CLI | ✅ | ✅ | ❌ | ❌ |
| Remove mounts from a running container via CLI | ✅ | ✅ | ❌ | ❌ |

## 9. Process execution and terminal handling

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Foreground execution | ✅ | ✅ | ✅ | ✅ |
| Detached execution | ✅ | ✅ | ✅ | ✅ |
| Interactive execution | ✅ | ✅ | ✅ | ✅ |
| PTY allocation | ✅ | ✅ | ✅ | ✅ |
| Console socket handoff | ✅ | ✅ | ✅ | ✅ |
| Terminal resize | ✅ | ✅ | ✅ | ✅ |
| PID file support | ✅ | ✅ | ✅ | ✅ |
| PID file reuse on restart | ✅ | ✅ | — | ✅ |
| `exec --process` | 🟡 | ✅ | ✅ | ✅ |
| `exec --user` | ✅ | ✅ | ✅ | ✅ |
| `exec --env` | ✅ | ✅ | ✅ | ✅ |
| `exec --cwd` | ✅ | ✅ | ✅ | ✅ |
| `exec --no-new-privs` | ✅ | ✅ | ✅ | ✅ |
| `exec --cap` | ❌ | ✅ | ✅ | ✅ |
| `--preserve-fds` | ✅ | ✅ | ✅ | ✅ |
| `--pidfd-socket` | ❌ | ❌ | ❌ | ✅ |
| Exit status propagation | ✅ | ✅ | ✅ | ✅ |
| Signal forwarding | ✅ | ✅ | ✅ | ✅ |
| `run --keep` | ✅ | ✅ | ✅ | ✅ |

Thorcon's `exec --process` implementation targets the detached OCI monitor workflow used by Podman. It requires `--detach` and `--pid-file`, plus `--console-socket` for terminal processes.

## 10. Security and process isolation

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Linux capabilities | ✅ | ✅ | ✅ | ✅ |
| Bounding capabilities | ✅ | ✅ | ✅ | ✅ |
| Effective capabilities | ✅ | ✅ | ✅ | ✅ |
| Permitted capabilities | ✅ | ✅ | ✅ | ✅ |
| Inheritable capabilities | ✅ | ✅ | ✅ | ✅ |
| Ambient capabilities | ✅ | ✅ | ✅ | ✅ |
| OCI `noNewPrivileges` | ✅ | ✅ | ✅ | ✅ |
| Configurable rootless `noNewPrivileges` | ✅ | ✅ | ✅ | ✅ |
| Process umask | ✅ | ✅ | ✅ | ✅ |
| SELinux process labels | 🟡 | ✅ | ❌ | ✅ |
| AppArmor profiles | ❌ | ✅ | ✅ | ✅ |
| OCI sysctl configuration | ❌ | ✅ | ✅ | ✅ |
| Per-process scheduling configuration | ❌ | ✅ | — | ✅ |

### 10.1. Seccomp

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Enforce OCI `linux.seccomp` profiles | ❌ | ✅ | 🟡 | ✅ |
| Default action and per-syscall rules | ❌ | ✅ | 🟡 | ✅ |
| Filter by syscall arguments | ❌ | ✅ | 🟡 | ✅ |
| Architecture-specific filtering | ❌ | ✅ | 🟡 | ✅ |
| User notification (`SCMP_ACT_NOTIFY`) | ❌ | ✅ | 🟡 | ✅ |
| Report seccomp support through `features` | ❌ | ✅ | ❌ | ✅ |

Thorcon does not install OCI syscall filters. Its [exec implementation](../src/libcontainer/exec.zig)
returns `ExecSeccompUnsupported` when the container's init process already has seccomp enabled.
Joining the container's namespaces does not copy that filter to the new process.

The installed crun and runc binaries report seccomp enabled and advertise the notification action.
[Youki implements filtering](https://github.com/youki-dev/youki/blob/main/crates/libcontainer/src/seccomp/mod.rs)
when built with libseccomp support. Its [feature reporter](https://github.com/youki-dev/youki/blob/main/crates/youki/src/commands/features.rs)
omits seccomp details, so support in the installed youki binary remains unverified.

### 10.2. OCI lifecycle hooks

| Hook stage | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| `prestart` (deprecated) | ❌ | ✅ | ✅ | ✅ |
| `createRuntime` | ❌ | ✅ | ✅ | ✅ |
| `createContainer` | ❌ | ✅ | ✅ | ✅ |
| `startContainer` | ❌ | ✅ | ✅ | ✅ |
| `poststart` | ❌ | ✅ | ✅ | ✅ |
| `poststop` | ❌ | ✅ | ✅ | ✅ |

The installed crun, youki and runc binaries advertise all six stages through `features`.
Thorcon does not execute OCI hooks. The [OCI hook specification](https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-platform-hooks)
defines when each hook runs and which namespace it uses.

## 11. Networking

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Private network namespace | ✅ | ✅ | ✅ | ✅ |
| Join existing network namespace | ✅ | ✅ | ✅ | ✅ |
| Inherit host networking when requested | ✅ | ✅ | ✅ | ✅ |
| Automatic loopback activation | ✅ | ✅ | ❌ | ✅ |
| Rootless spec isolates networking by default | ✅ | ✅ | ❌ | ❌ |
| Automatic external connectivity | ❌ | ❌ | ❌ | ❌ |
| Built-in port publishing | ❌ | ❌ | ❌ | ❌ |
| Built-in DNS service | ❌ | ❌ | ❌ | ❌ |

## 12. Logging and observability

| Feature or behaviour | Thorcon | crun | youki | runc |
|---|---|---|---|---|
| Debug option | ✅ | ✅ | ✅ | ✅ |
| Configurable log destination | ❌ | ✅ | ✅ | ✅ |
| JSON logging | ❌ | ✅ | ✅ | ✅ |
| Configurable log levels | ❌ | ✅ | ✅ | ✅ |
| OCI feature discovery | ❌ | ✅ | ✅ | ✅ |
| Resource statistics | ❌ | ❌ | ✅ | ✅ |
| OOM event monitoring CLI | ❌ | ❌ | 🟡 | ✅ |

## 13. Development priorities

These priorities reflect the scope of this comparison.

| Priority | Feature | Benefit |
|---|---|---|
| P0 | OCI seccomp enforcement for init and exec | Apply requested syscall restrictions throughout the container lifecycle |
| P0 | OCI lifecycle hooks | Run configured integrations at the correct stages and in the required namespaces |
| P0 | Complete SELinux support | Stronger isolation and Fedora/Podman compatibility |
| P0 | OCI sysctl configuration | Better compatibility with container managers |
| P0 | Complete OCI exec process configuration | Improved Podman and Docker interoperability |
| P0 | `features` command | Standard runtime capability discovery |
| P1 | `update` command | Modify running container resource limits |
| P1 | AppArmor support | Ubuntu and Debian compatibility |
| P1 | ID-mapped mounts | Improved rootless filesystem support |
| P1 | Structured logging and `--log-format` | Container manager integration and diagnostics |
| P1 | `events` command | Resource statistics and monitoring |
| P1 | `--pidfd-socket` | Modern process supervisor integration |
| P2 | `exec --cap` | More flexible process execution |
| P2 | Keep-original-groups annotation | Rootless Podman device access |
| P2 | CRIU checkpoint and restore | Container migration and recovery |
| P2 | Process scheduling and I/O priority | Broader OCI specification coverage |
