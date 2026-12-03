#!/bin/sh

# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

# Start Filebeat after aligning its registry with the current logs volume.
#
# Filebeat 7.10 identifies a file by its inode and the device number of the volume holding it.
# The device number of a persistent volume can change when it is attached to a replacement pod,
# which makes Filebeat consider the files as new and replay them. Rewrite the device number
# stored in the registry to the current one so Filebeat resumes instead of replaying.
#
# All arguments are passed to Filebeat. A failure to fix the registry is logged but never
# prevents Filebeat from starting.

set -u

FILEBEAT_BIN="${FILEBEAT_BIN:-/usr/share/filebeat/bin/filebeat}"
FILEBEAT_LOGS_DIR="${FILEBEAT_LOGS_DIR:-/var/ossec/logs}"
FILEBEAT_REGISTRY_DIR="${FILEBEAT_REGISTRY_DIR:-/var/lib/filebeat/registry/filebeat}"
FILEBEAT_START_DELAY="${FILEBEAT_START_DELAY:-1}"

log() {
    echo "filebeat-start: $*" >&2
}

fix_registry_file() {
    file="$1"
    dev="$2"
    tmp="$(mktemp)" || return 1
    if sed -E \
        -e "s/(native::[0-9]+)-[0-9]+/\1-${dev}/g" \
        -e "s/\"device\":[0-9]+/\"device\":${dev}/g" \
        "${file}" >"${tmp}" && ! cmp -s "${file}" "${tmp}"; then
        # Write in place to keep the owner and permissions of the registry file.
        if cat "${tmp}" >"${file}"; then
            log "updated device number to ${dev} in ${file}"
        else
            log "failed to update ${file}"
        fi
    fi
    rm -f "${tmp}"
}

fix_registry() {
    dev="$(stat -c %d "${FILEBEAT_LOGS_DIR}")" || {
        log "cannot get the device number of ${FILEBEAT_LOGS_DIR}, leaving the registry untouched"
        return 0
    }
    for file in "${FILEBEAT_REGISTRY_DIR}"/*.json; do
        [ -f "${file}" ] || continue
        [ "${file##*/}" = "meta.json" ] && continue
        fix_registry_file "${file}" "${dev}"
    done
}

fix_registry

sleep "${FILEBEAT_START_DELAY}"
exec "${FILEBEAT_BIN}" "$@"
