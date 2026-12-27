#!/bin/bash
RUNTIME_TOOL_DIR=$1
VALIDATION_ITEM=$2
VALIDATION_ITEMS="create \
delete \
hostname \
kill \
kill_no_effect \
killsig \
linux_masked_paths \
linux_readonly_paths \
linux_rootfs_propagation \
linux_uid_mappings\
misc_props \
pidfile \
start \
state
"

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
        echo "======= ${item} ======="
        sudo RUNTIME=thorcon ./validation/${item}/${item}.t
    done
fi

cd ${CUR_DIR}
