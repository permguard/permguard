#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The binaries of a release and the group each is in, and whether a target holds all of them.
#
#   scripts/release-groups.sh packages <group|all>               the packages, one on each line
#   scripts/release-groups.sh binaries <group|all>               the binaries they make
#   scripts/release-groups.sh check <group|all> <directory>...   each holds them, and nothing else
#
# A release builds each target by one job for each group, side by side. The groups are made by what
# the binaries compile, since what two of one job share is compiled once: `policy-servers` carry the
# policy languages and `other-servers` do not. This table is the only place that says who is where:
# the jobs, `scripts/build-cross.sh` and the job that publishes read it, and the conformance suite
# holds it to what is released.
#
# A directory is a target, `<os>_<arch>`. `check` names each one that lacks a group, or a binary of
# it, and exits 1.
set -euo pipefail

usage="usage: scripts/release-groups.sh packages|binaries <group|all>, or check <group|all> <directory>..."

# group  package  binary
table() {
    cat <<'GROUPS'
command-line    permguard-cli                     permguard
policy-servers  permguard-all-in-one              permguard-all-in-one
policy-servers  permguard-control-plane-server    permguard-control-plane
policy-servers  permguard-data-plane-server       permguard-data-plane
other-servers   permguard-authority-plane-server  permguard-authority-plane
other-servers   permguard-platform-plane-server   permguard-platform-plane
other-servers   permguard-audit-plane-server      permguard-audit-plane
other-servers   permguard-inventory-plane-server  permguard-inventory-plane
GROUPS
}

# One column of the rows of a group, or of every group.
column() {
    table | awk -v group="$1" -v column="$2" 'group == "all" || $1 == group { print $column }'
}

what="${1:?${usage}}"
group="${2:?${usage}}"
groups="$(table | awk '!seen[$1]++ { print $1 }')"
if [ "${group}" = all ]; then
    asked="${groups}"
elif grep -qxF -e "${group}" <<<"${groups}"; then
    asked="${group}"
else
    echo "no group \`${group}\`: all, $(paste -sd ',' - <<<"${groups}" | sed 's/,/, /g')" >&2
    exit 2
fi

case "${what}" in
    packages) column "${group}" 2 ;;
    binaries) column "${group}" 3 ;;
    check)
        shift 2
        : "${1:?${usage}}"
        whole=1
        for directory in "$@"; do
            target="$(basename "${directory}")"
            for of in ${asked}; do
                binaries="$(column "${of}" 3 | tr '\n' ' ')"
                lacking=""
                for binary in ${binaries}; do
                    path="${directory}/${binary}"
                    if [ ! -s "${path}" ] || [ ! -x "${path}" ]; then
                        lacking="${lacking}${binary} "
                    fi
                done
                if [ "${lacking}" = "${binaries}" ]; then
                    printf '%s: the group %s is missing: %s\n' "${target}" "${of}" "${lacking% }" >&2
                    whole=0
                elif [ -n "${lacking}" ]; then
                    printf '%s: missing, empty or not executable, of the group %s: %s\n' \
                        "${target}" "${of}" "${lacking% }" >&2
                    whole=0
                fi
            done
            for path in "${directory}"/*; do
                [ -e "${path}" ] || continue
                if ! grep -qxF -e "$(basename "${path}")" <<<"$(column "${group}" 3)"; then
                    printf '%s: not of the group %s: %s\n' "${target}" "${group}" "$(basename "${path}")" >&2
                    whole=0
                fi
            done
        done
        [ "${whole}" -eq 1 ] || exit 1
        count="$(column "${group}" 3 | wc -l)"
        printf 'ok: %s binaries for %s target%s, group %s\n' \
            "$((count * $#))" "$#" "$([ $# -eq 1 ] || printf s)" "${group}"
        ;;
    *)
        echo "${usage}" >&2
        exit 2
        ;;
esac
