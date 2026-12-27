#!/bin/bash
RUNTIME_TOOL_DIR=$1
VALIDATION_ITEM=$2
LOG_FILE=/tmp/oci_runtime_tools.log
VALIDATION_ITEMS="config_updates_without_affect \
create default \
delete delete_only_create_resources delete_resources \
hooks hooks_stdin \
hostname kill kill_no_effect killsig \
linux_cgroups_blkio linux_cgroups_cpus \
linux_cgroups_devices linux_cgroups_hugetlb \
linux_cgroups_memory linux_cgroups_network linux_cgroups_pids \
linux_cgroups_relative_blkio linux_cgroups_relative_cpus \
linux_cgroups_relative_devices linux_cgroups_relative_hugetlb \
linux_cgroups_relative_memory linux_cgroups_relative_network linux_cgroups_relative_pids \
linux_devices linux_masked_paths linux_mount_label \
linux_ns_itype linux_ns_nopath linux_ns_path linux_ns_path_type \
linux_process_apparmor_profile \
linux_readonly_paths linux_rootfs_propagation \
linux_seccomp linux_sysctl linux_uid_mappings \
misc_props mounts pidfile \
poststart poststart_fail poststop poststop_fail prestart prestart_fail \
process process_capabilities process_capabilities_fail \
process_oom_score_adj process_rlimits process_rlimits_fail process_user \
root_readonly_true start state"

> ${LOG_FILE}

if [ "${RUNTIME_TOOL_DIR}" == "" ] || [ ! -d "${RUNTIME_TOOL_DIR}" ] ; then
    echo "runtime tools directory not found"
    exit 1
fi

CUR_DIR=$(pwd)
cd ${RUNTIME_TOOL_DIR}

if [ "${VALIDATION_ITEM}" != "" ] ; then
    sudo RUNTIME=thorcon ./validation/${VALIDATION_ITEM}/${VALIDATION_ITEM}.t
else
    for item in ${VALIDATION_ITEMS}
    do
        echo "======= ${item} =======" >> ${LOG_FILE}
        sudo RUNTIME=thorcon ./validation/${item}/${item}.t | tee -a ${LOG_FILE}
    done
fi

cd ${CUR_DIR}


