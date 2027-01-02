#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Builds the Linux and Windows release binaries and stages them for GoReleaser.
#
#   scripts/build-cross.sh <output-directory> [target [group]]
#
# Eight binaries for four targets, cross-compiled with `cargo zigbuild` from one Linux runner, staged
# as <output>/<os>_<arch>/<binary> — the layout `.goreleaser.yaml` imports as prebuilt. A Windows
# binary is staged without `.exe`; GoReleaser adds it in the archive. Told a target, it builds that
# one alone; told a group of `scripts/release-groups.sh` too, the binaries of that group alone.
#
# One command for each binary: a command that names two packages builds the crates they share once,
# with the features either of them asks for, and ships in each what the other needs (ISO-001). They
# share one target directory, so what two binaries build alike is compiled once. The commands are
# written out, not looped over, because `build_graphs` of the conformance suite reads them here.
#
# The release workflow runs this twice on separate runners: in `cross-binaries`, by one job for each
# group of a target, whose output is what ships, and in `reproducible-rebuild`, by one job for each
# target, whose output is only compared against it. The same script is what makes the comparison
# mean anything. The version comes from the tag (`GITHUB_REF_NAME`) and the commit from
# `GITHUB_SHA`, the only inputs that differ per release.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

usage="usage: scripts/build-cross.sh <output-directory> [target [group]]"
output="${1:?${usage}}"
# The target named, or every one below; the group named, or every binary.
only="${2:-}"
group="${3:-all}"
if [ $# -gt 3 ]; then
    echo "${usage}" >&2
    exit 2
fi
packages="$(./scripts/release-groups.sh packages "${group}")"
builds() { grep -qxF -e "$1" <<<"${packages}"; }
# The tag, unless the caller stamped a version already — CI stamps none, so the lab's binaries
# report the workspace version as they always did.
export PERMGUARD_BUILD_VERSION="${PERMGUARD_BUILD_VERSION-${GITHUB_REF_NAME#v}}"
export PERMGUARD_BUILD_COMMIT="${GITHUB_SHA}"

binaries=()
for binary in $(./scripts/release-groups.sh binaries "${group}"); do
    binaries+=("${binary}")
done

built=0
# target  os_arch  extension
while read -r target staged extension; do
    if [ -n "${only}" ] && [ "${only}" != "${target}" ]; then
        continue
    fi
    builds permguard-cli && cargo zigbuild --release --locked --target "${target}" --package permguard-cli
    builds permguard-all-in-one && cargo zigbuild --release --locked --target "${target}" --package permguard-all-in-one
    builds permguard-control-plane-server && cargo zigbuild --release --locked --target "${target}" --package permguard-control-plane-server
    builds permguard-data-plane-server && cargo zigbuild --release --locked --target "${target}" --package permguard-data-plane-server
    builds permguard-authority-plane-server && cargo zigbuild --release --locked --target "${target}" --package permguard-authority-plane-server
    builds permguard-platform-plane-server && cargo zigbuild --release --locked --target "${target}" --package permguard-platform-plane-server
    builds permguard-audit-plane-server && cargo zigbuild --release --locked --target "${target}" --package permguard-audit-plane-server
    builds permguard-inventory-plane-server && cargo zigbuild --release --locked --target "${target}" --package permguard-inventory-plane-server
    mkdir -p "${output}/${staged}"
    for binary in "${binaries[@]}"; do
        cp "target/${target}/release/${binary}${extension}" "${output}/${staged}/${binary}"
    done
    # The Windows linker stamps the build time into the binary, and nothing else differs between
    # two builds of one commit: zeroed here, so the independent rebuild can confirm what shipped.
    if [ -n "${extension}" ]; then
        python3 scripts/pe-epoch.py "${binaries[@]/#/${output}/${staged}/}"
    fi
    chmod +x "${output}/${staged}"/*
    ./scripts/release-groups.sh check "${group}" "${output}/${staged}"
    built=$((built + 1))
done <<'TARGETS'
x86_64-unknown-linux-musl linux_amd64
aarch64-unknown-linux-musl linux_arm64
x86_64-pc-windows-gnu windows_amd64 .exe
aarch64-pc-windows-gnullvm windows_arm64 .exe
TARGETS

if [ "${built}" -eq 0 ]; then
    echo "no target \`${only}\` here" >&2
    exit 2
fi
