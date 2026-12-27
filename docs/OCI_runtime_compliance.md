# OCI runtime compliance validation

Based on [opencontainers runtime tools](https://github.com/opencontainers/runtime-tools) compliance check tool.

| Validation                                    | State |
| --------------------------------------------  | ----- |
| config_updates_without_affect                 | ✅    |
| create                                        | ✅    |
| default                                       | ✅    |
| delete                                        | ✅    |
| delete_only_create_resources                  | ✅    |
| delete_resources                              | ✅    |
| hooks                                         |       |
| hooks_stding                                  |       |
| hostname                                      | ✅    |
| kill                                          | ✅    |
| kill_no_effect                                | ✅    |
| killsig                                       | ✅    |
| linux_cgroups_blkio                           | ✅    |
| linux_cgroups_cpus                            | ✅    |
| linux_cgroups_devices                         | ✅    |
| linux_cgroups_hugelb                          | ✅    |
| linux_cgroups_memory                          | ✅    |
| linux_cgroups_network                         | ✅    |
| linux_cgroups_pids                            | ✅    |
| linux_cgroups_relative_blkio                  | ✅    |
| linux_cgroups_relative_cpus                   | ✅    |
| linux_cgroups_relative_devices                | ✅    |
| linux_cgroups_relative_hugelb                 | ✅    |
| linux_cgroups_relative_memory                 | ✅    |
| linux_cgroups_relative_network                | ✅    |
| linux_cgroups_relative_pids                   | ✅    |
| linux_devices                                 | ✅    |
| linux_masked_paths                            | ✅    |
| linux_mount_label                             | ✅    |
| linux_ns_itype                                | ✅    |
| linux_ns_nopath                               | ✅    |
| linux_ns_path                                 | ✅    |
| linux_ns_path_type                            | ✅    |
| linux_process_apparmor_profile                | ✅    |
| linux_readonly_paths                          | ✅    |
| linux_rootfs_propagation                      | ✅    |
| linux_seccomp                                 |       |
| linux_sysctl                                  | ✅    |
| linux_uid_mappings                            | ✅    |
| misc_props                                    | ✅    |
| mounts                                        | ✅    |
| pidfile                                       | ✅    |
| poststart                                     |       |
| poststart_fail                                |       |
| poststop                                      |       |
| poststop_fail                                 |       |
| prestart                                      |       |
| prestart_fail                                 |       |
| process                                       | ✅    |
| process_capabilities                          | ✅    |
| process_capabilities_fail                     | ✅    |
| process_oom_score_adj                         |       |
| process_rlimits                               | ✅    |
| process_rlimits_fail                          | ✅    |
| process_user                                  | ✅    |
| root_readonly_true                            | ✅    |
| start                                         | ✅    |
| state                                         | ✅    |
