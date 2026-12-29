#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

ROOT=$(git rev-parse --show-toplevel)
RUNTIME=${1:-$ROOT}/bin/thorcon
PATTERN=${2:-.}
OCI_TEST_PATH=tests/oci-runtime-tests/src/github.com/opencontainers/runtime-tools
OCI_TEST_DIR="$ROOT/$OCI_TEST_PATH"

test_cases=(
    "config_updates_without_affect/config_updates_without_affect.t"
    "create/create.t"
    "default/default.t"
    "delete/delete.t"
    "hooks/hooks.t"
    "hooks_stdin/hooks_stdin.t"
    "hostname/hostname.t"
    "kill/kill.t"
    "kill_no_effect/kill_no_effect.t"
    "killsig/killsig.t"
    "linux_devices/linux_devices.t"
    "linux_masked_paths/linux_masked_paths.t"
    "linux_mount_label/linux_mount_label.t"
    "linux_ns_itype/linux_ns_itype.t"
    "linux_ns_nopath/linux_ns_nopath.t"
    "linux_ns_path/linux_ns_path.t"
    "linux_ns_path_type/linux_ns_path_type.t"
    "linux_process_apparmor_profile/linux_process_apparmor_profile.t"
    "linux_readonly_paths/linux_readonly_paths.t"
    "linux_rootfs_propagation/linux_rootfs_propagation.t"
    "linux_seccomp/linux_seccomp.t"
    "linux_sysctl/linux_sysctl.t"
    "linux_uid_mappings/linux_uid_mappings.t"
    "misc_props/misc_props.t"
    "mounts/mounts.t"
    "pidfile/pidfile.t"
    "poststart/poststart.t"
    "poststart_fail/poststart_fail.t"
    "poststop/poststop.t"
    "poststop_fail/poststop_fail.t"
    "prestart/prestart.t"
    "prestart_fail/prestart_fail.t"
    "process/process.t"
    "process_capabilities/process_capabilities.t"
    "process_capabilities_fail/process_capabilities_fail.t"
    "process_oom_score_adj/process_oom_score_adj.t"
    "process_rlimits/process_rlimits.t"
    "process_rlimits_fail/process_rlimits_fail.t"
    "process_user/process_user.t"
    "root_readonly_true/root_readonly_true.t"
    "start/start.t"
    "state/state.t"
    # following are for cgroup v1
    # "delete_only_create_resources/delete_only_create_resources.t"
    # "delete_resources/delete_resources.t"
    # "linux_cgroups_blkio/linux_cgroups_blkio.t"
    # "linux_cgroups_cpus/linux_cgroups_cpus.t"
    # "linux_cgroups_devices/linux_cgroups_devices.t"
    # "linux_cgroups_hugelb/linux_cgroups_hugelb.t"
    # "linux_cgroups_memory/linux_cgroups_memory.t"
    # "linux_cgroups_network/linux_cgroups_network.t"
    # "linux_cgroups_pids/linux_cgroups_pids.t"
    # "linux_cgroups_relative_blkio/linux_cgroups_relative_blkio.t"
    # "linux_cgroups_relative_cpus/linux_cgroups_relative_cpus.t"
    # "linux_cgroups_relative_devices/linux_cgroups_relative_devices.t"
    # "linux_cgroups_relative_hugelb/linux_cgroups_relative_hugelb.t"
    # "linux_cgroups_relative_memory/linux_cgroups_relative_memory.t"
    # "linux_cgroups_relative_network/linux_cgroups_relative_network.t"
    # "linux_cgroups_relative_pids/linux_cgroups_relative_pids.t"
)

if [[ ! -e ${RUNTIME} ]]; then
  if ! which ${RUNTIME} ; then
    echo "${RUNTIME} not found"
    exit 1
  fi
fi

CUR_DIR=$(pwd)
if [[ ! -f "$OCI_TEST_DIR/Makefile" ]]; then
  git -C "$ROOT" submodule update --init -- "$OCI_TEST_PATH" || exit 1
fi
cd "${OCI_TEST_DIR}" || exit 1

for case in "${test_cases[@]}"; do
  if [[ ! -x runtimetest || ! -x "${OCI_TEST_DIR}/validation/$case" ]]; then
    GO111MODULE=auto GOPATH="${ROOT}/tests/oci-runtime-tests" make runtimetest validation-executables || exit 1
    break
  fi
done

run_validation() (
  set -e
  test_bin="$OCI_TEST_DIR/validation/$1"
  # At bd3b0bd misc_props uses /runtimetest for its annotation case, but
  # RuntimeLifecycleValidate does not copy it into the extracted bundle.
  if [[ $1 == misc_props/misc_props.t ]]; then
    archive="rootfs-$(go env GOARCH).tar"
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    gzip -dc "$archive.gz" > "$work/$archive"
    tar -rf "$work/$archive" runtimetest
    gzip -1 "$work/$archive"
    cd "$work"
  elif [[ -n $hook_patch && ${OCI_ORIGINAL_HOOKS:-0} != 1 ]]; then
    # bd3b0bd emits zero TAP checks for these fixtures. Build a patched
    # copy while retaining the pinned validation sources and executables.
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    patch --silent --batch --fuzz=0 -o "$work/hooks.go" "validation/${1%.t}.go" < "$hook_patch"
    test_bin="$work/hooks.t"
    GO111MODULE=on go build -mod=vendor -o "$test_bin" "$work/hooks.go"
  elif [[ $1 == pidfile/pidfile.t && ${OCI_ORIGINAL_PIDFILE:-0} != 1 ]]; then
    # bd3b0bd checks the PID before start, then expects a live process
    # to kill in PreDelete. Keep the PID assertions and cleanup intact.
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    sed 's/SetProcessArgs(\[\]string{"true"})/SetProcessArgs([]string{"sleep", "30"})/' \
      validation/pidfile/pidfile.go > "$work/pidfile.go"
    grep -Fq 'SetProcessArgs([]string{"sleep", "30"})' "$work/pidfile.go"
    test_bin="$work/pidfile.t"
    GO111MODULE=on go build -mod=vendor -o "$test_bin" "$work/pidfile.go"
  elif [[ $1 == start/start.t && ${OCI_ORIGINAL_START:-0} != 1 ]]; then
    # bd3b0bd checks for success even though OCI requires start to fail
    # without a process. Scope the correction to that assertion only.
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    sed '/specerror.StartWithProcUnsetGenError/s/SpecErrorOK(t, err == nil,/SpecErrorOK(t, err != nil,/' \
      validation/start/start.go > "$work/start.go"
    grep -Fq 'SpecErrorOK(t, err != nil, specerror.NewError(specerror.StartWithProcUnsetGenError,' "$work/start.go"
    test_bin="$work/start.t"
    GO111MODULE=on go build -mod=vendor -o "$test_bin" "$work/start.go"
  elif [[ $1 == process_rlimits/process_rlimits.t && ${OCI_ORIGINAL_RLIMITS:-0} != 1 ]]; then
    # Go raises its own soft NOFILE limit before main (go.dev/issue/46279).
    # Disable only that adjustment in this probe, preserving the inherited
    # limits and all runtime-tools assertions. Leave GOROOT untouched.
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    source_file="$(go env GOROOT)/src/syscall/rlimit.go"
    grep -Eq '^[[:space:]]+setrlimit\(RLIMIT_NOFILE, &nlim\)$' "$source_file"
    sed '/^[[:space:]]*setrlimit(RLIMIT_NOFILE, \&nlim)$/d' "$source_file" > "$work/rlimit.go"
    printf '{"Replace":{"%s":"%s"}}\n' "$source_file" "$work/rlimit.go" > "$work/overlay.json"
    CGO_ENABLED=0 GO111MODULE=on go build -mod=vendor -overlay="$work/overlay.json" \
      -o "$work/runtimetest" ./cmd/runtimetest
    archive="rootfs-$(go env GOARCH).tar.gz"
    ln -s "$OCI_TEST_DIR/$archive" "$work/$archive"
    cd "$work"
  fi
  sudo RUNTIME="$RUNTIME" "$test_bin"
)

for case in "${test_cases[@]}"; do
  if [ "${PATTERN}" != "." ] && [[ ! $case =~ ${PATTERN} ]]; then
    continue
  fi

  echo "Running $case"
  hook_patch=
  case "$case" in
    hooks/hooks.t) hook_patch="$ROOT/tools/oci_hooks.patch" ;;
    prestart/prestart.t|prestart_fail/prestart_fail.t|poststart/poststart.t|poststart_fail/poststart_fail.t|poststop/poststop.t|poststop_fail/poststop_fail.t)
      hook_patch="$ROOT/tools/oci_hooks/${case%%/*}.patch" ;;
  esac
  if [[ -n $hook_patch && ${OCI_ORIGINAL_HOOKS:-0} != 1 ]]; then
    echo "  Corrected OCI 1.3 hook fixture (set OCI_ORIGINAL_HOOKS=1 for upstream)"
  elif [[ $case == pidfile/pidfile.t && ${OCI_ORIGINAL_PIDFILE:-0} != 1 ]]; then
    echo "  Adapted pidfile workload: sleep 30 (set OCI_ORIGINAL_PIDFILE=1 for upstream)"
  elif [[ $case == start/start.t && ${OCI_ORIGINAL_START:-0} != 1 ]]; then
    echo "  Corrected missing-process assertion (set OCI_ORIGINAL_START=1 for upstream)"
  elif [[ $case == process_rlimits/process_rlimits.t && ${OCI_ORIGINAL_RLIMITS:-0} != 1 ]]; then
    echo "  Probe preserves inherited NOFILE limits (set OCI_ORIGINAL_RLIMITS=1 for upstream)"
  fi
  logfile="${ROOT}/log/$case.log"
  mkdir -p "$(dirname $logfile)"
  run_validation "$case" >"$logfile" 2>&1
  if [[ $? -ne 0 ]] || grep -q '^not ok' "$logfile"; then
    cat "$logfile"

    cd ${CUR_DIR}
    exit 1
  fi
  if [[ -n $hook_patch || $case == hooks_stdin/hooks_stdin.t ]]; then
    count=$(grep -c '^ok [0-9]' "$logfile" || true)
    if [[ $count == 0 ]] || ! grep -Fxq "1..$count" "$logfile"; then
      cat "$logfile"
      echo "$case: missing or incomplete TAP assertions" >&2
      exit 1
    fi
  fi
  sleep 1
done

cd ${CUR_DIR}
