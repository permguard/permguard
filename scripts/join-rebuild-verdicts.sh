#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Joins the verdicts of the independent rebuild, one for each target, into the one a release carries.
#
#   scripts/join-rebuild-verdicts.sh <verdicts-directory> <verdict-file>
#
# The directory holds `<os>_<arch>.txt` for each target, as `scripts/compare-rebuild.sh` wrote it.
# The joined verdict ends with `reproducible: yes` only when each of the four targets sent a verdict
# that compares binaries of that target and says yes. One that is missing, empty or about another
# target is a no, and is named: a job that died before it compared proves nothing.
#
# Exits 0 on a yes and 3 on a no, as `scripts/compare-rebuild.sh` does.
set -euo pipefail

verdicts="${1:?usage: scripts/join-rebuild-verdicts.sh <verdicts> <verdict>}"
verdict="${2:?usage: scripts/join-rebuild-verdicts.sh <verdicts> <verdict>}"

# The targets a release publishes for Linux and Windows.
targets=(linux_amd64 linux_arm64 windows_amd64 windows_arm64)

matched=1
{
    printf 'independent rebuild of the Linux and Windows binaries, compared with what shipped\n'
    printf 'commit %s, tag %s\n' "${GITHUB_SHA:-unknown}" "${GITHUB_REF_NAME:-unknown}"
    for target in "${targets[@]}"; do
        printf '\n%s\n' "${target}"
        sent="${verdicts}/${target}.txt"
        if [ ! -s "${sent}" ]; then
            printf 'MISSING   no comparison of this target arrived\n'
            matched=0
            continue
        fi
        # What it found, without what every verdict says and this one says once.
        sed -e '/^independent rebuild /d' -e '/^commit /d' -e '/^not compared: /d' \
            -e '/^reproducible: /d' -e '/^$/d' "${sent}"
        if ! grep -qx 'reproducible: yes' "${sent}"; then
            matched=0
        elif ! grep -q "^match .* ${target}/" "${sent}"; then
            printf 'MISSING   the comparison that arrived names no binary of this target\n'
            matched=0
        fi
    done
    printf '\nnot compared: the macOS binaries, built on Apple hardware by another job\n'
    if [ "${matched}" -eq 1 ]; then
        printf 'reproducible: yes\n'
    else
        printf 'reproducible: no — this release does not claim to be reproducible\n'
    fi
} > "${verdict}"

cat "${verdict}"
[ "${matched}" -eq 1 ] || exit 3
