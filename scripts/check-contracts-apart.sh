#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

#
# A contract's file is read only by the builds that select it (ISO-011): `permguard-contracts`
# built once for each contract, in a workspace of its own that holds the files of that contract and
# those it imports, and no other.
#
#   alone      the package builds with that contract's feature, and misses no other file
#   beside     the files of every other contract put there afterwards build nothing again
#   its own    a change of one of its files builds it again, and a file taken away is refused,
#              by its name
#
# A contract is a feature of the package, and its files are the folder of the same name below
# `contracts/proto`. `descriptors`, which describes every contract, is the one that reads them all.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROTO="${ROOT}/contracts/proto"
PACKAGE="crates/permguard-contracts"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target/contracts-apart}"

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
COPY="${WORK}/contracts/proto"

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

# The package in a workspace where it is the only member, at the versions of the repository's.
mkdir -p "${WORK}/crates"
cp -R "${ROOT}/${PACKAGE}" "${WORK}/${PACKAGE}"
cp "${ROOT}/Cargo.lock" "${WORK}/Cargo.lock"
awk -v member="    \"${PACKAGE}\"," '
    /^members = \[/ { print; print member; inside = 1; next }
    inside && /^\]/ { inside = 0 }
    !inside
' "${ROOT}/Cargo.toml" > "${WORK}/Cargo.toml"

contracts="$(awk '
    /^\[/ { features = ($0 == "[features]"); next }
    features && /^[a-z_]+ = / && $1 != "serde" && $1 != "descriptors" { print $1 }
' "${ROOT}/${PACKAGE}/Cargo.toml")"
[ -n "${contracts}" ] || fail "no contract is a feature of ${PACKAGE}"

# Builds the package with the feature $1, its words in `output`.
build() {
    output="$(cd "${WORK}" && cargo build --color never --verbose --features "$1" 2>&1)"
}

# The files below $1 that are imported and not there, `google/protobuf` being protoc's own.
missing_imports() {
    find "$1" -name '*.proto' -exec sed -n 's/^import .*"\(.*\)";.*/\1/p' {} + | sort -u |
        while read -r file; do
            case "${file}" in google/protobuf/*) continue ;; esac
            [ -f "${COPY}/${file}" ] || printf '%s\n' "${file}"
        done
}

for contract in ${contracts}; do
    folder="$(cd "${PROTO}" && find . -type d -name "${contract}" | sed 's|^\./||')"
    [ -n "${folder}" ] && [ -d "${PROTO}/${folder}" ] ||
        fail "the contract \`${contract}\` has no folder of its name below contracts/proto"

    rm -rf "${COPY}"
    mkdir -p "$(dirname "${COPY}/${folder}")"
    cp -R "${PROTO}/${folder}" "${COPY}/${folder}"
    while imports="$(missing_imports "${COPY}")" && [ -n "${imports}" ]; do
        for file in ${imports}; do
            mkdir -p "$(dirname "${COPY}/${file}")"
            cp "${PROTO}/${file}" "${COPY}/${file}"
        done
    done
    own="$(cd "${COPY}" && find . -name '*.proto' | sed 's|^\./||' | sort)"

    if ! build "${contract}"; then
        printf '%s\n' "${output}" >&2
        fail "\`${contract}\` does not build without the files of the other contracts"
    fi

    for file in $(cd "${PROTO}" && find . -name '*.proto' | sed 's|^\./||'); do
        if [ ! -f "${COPY}/${file}" ]; then
            mkdir -p "$(dirname "${COPY}/${file}")"
            cp "${PROTO}/${file}" "${COPY}/${file}"
        fi
    done
    build "${contract}" || fail "\`${contract}\` does not build beside the other contracts"
    grep -q 'Fresh permguard-contracts ' <<< "${output}" ||
        fail "a change of another contract builds \`${contract}\` again"

    for file in ${own}; do
        printf '\n// Changed.\n' >> "${COPY}/${file}"
        build "${contract}" || fail "\`${contract}\` does not build after a change of ${file}"
        if grep -q 'Fresh permguard-contracts ' <<< "${output}"; then
            fail "a change of ${file} does not build \`${contract}\` again"
        fi
        mv "${COPY}/${file}" "${WORK}/taken"
        if build "${contract}"; then
            fail "\`${contract}\` builds without ${file}"
        fi
        if ! grep -q "a contract is not at .*${file}" <<< "${output}"; then
            printf '%s\n' "${output}" >&2
            fail "\`${contract}\` without ${file} does not say which file is missing"
        fi
        mv "${WORK}/taken" "${COPY}/${file}"
    done
    printf '    %s: %s\n' "${contract}" "$(tr '\n' ' ' <<< "${own}")"
done

printf 'ok: each contract is read only by the builds that select it\n'
