#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Runs every coverage-guided fuzz target for a fixed budget.
#
#   scripts/fuzz.sh <seconds-per-target> [--shard <n>/<shards> | target ...]
#   scripts/fuzz.sh list [--shard <n>/<shards>]       the targets, one on each line
#
# The targets are the `[[bin]]`s of fuzz/Cargo.toml, or the ones named, or the share of a shard: the
# list is dealt one target at a time to shards counted from 0, so that jobs side by side run every
# target once. `fuzz_budget` of the conformance suite holds each workflow's shards to its limit.
# Each runs with `-max_len`
# set to the largest input crates/permguard-conformance/boundaries.json lets any decoder it covers
# accept, so a target never spends its budget on inputs no deployment would read; a target the
# registry does not name runs at 64 KiB. Pull requests run a short budget, the nightly job a long
# one. Needs the nightly fuzz/rust-toolchain.toml pins and cargo-fuzz; a crash fails the run and
# leaves its input under fuzz/artifacts/<target>/.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

usage="usage: scripts/fuzz.sh <seconds-per-target>|list [--shard <n>/<shards> | target ...]"
budget="${1:?${usage}}"
shift

# AddressSanitizer's bookkeeping, bounded. By default it keeps a 30-frame stack trace of every
# allocation and a large quarantine of freed memory, and neither shrinks: a decoder that allocates
# per input grows the fuzzer's resident set by about 100 MB a second while its live heap stays
# under 40 MB, until libFuzzer reports an out-of-memory that is no bug at all. A 16 MB quarantine
# still catches a use after free, and four frames still say where it was allocated. A single
# oversized allocation is still caught: libFuzzer's malloc limit follows `-rss_limit_mb`.
export ASAN_OPTIONS="${ASAN_OPTIONS:-quarantine_size_mb=16:malloc_context_size=4}"

registry="crates/permguard-conformance/boundaries.json"

# The pinned nightly, named explicitly: run from the root, cargo would otherwise take the root's.
toolchain="$(sed -n 's/^channel = "\(.*\)"$/\1/p' fuzz/rust-toolchain.toml)"
if [ -z "${toolchain}" ]; then
    echo "cannot read the fuzz toolchain from fuzz/rust-toolchain.toml" >&2
    exit 1
fi
shard=0
shards=1
if [ "${1:-}" = --shard ]; then
    if [ "$#" -ne 2 ] || ! [[ "$2" =~ ^(0|[1-9][0-9]*)/([1-9][0-9]*)$ ]]; then
        echo "${usage}" >&2
        exit 2
    fi
    shard="${BASH_REMATCH[1]}"
    shards="${BASH_REMATCH[2]}"
    shift 2
fi
if [ "$#" -gt 0 ]; then
    targets=("$@")
else
    targets=()
    at=0
    while IFS= read -r target; do
        if [ "$((at % shards))" -eq "${shard}" ]; then
            targets+=("${target}")
        fi
        at=$((at + 1))
    done < <(sed -n 's/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml | grep -v '^permguard-fuzz$')
    if [ "${#targets[@]}" -eq 0 ]; then
        echo "shard ${shard}/${shards} of ${at} targets holds none" >&2
        exit 2
    fi
fi
if [ "${budget}" = list ]; then
    printf '%s\n' "${targets[@]}"
    exit 0
fi

failed=()
for target in "${targets[@]}"; do
    max_len="$(jq --arg target "${target}" \
        '[.boundaries[] | select(.fuzz == $target) | .max_input_bytes] | max // 65536' \
        "${registry}")"
    printf 'fuzz: %s for %ss, max_len %s\n' "${target}" "${budget}" "${max_len}"
    # Every target runs even after one fails: a crash in one decoder says nothing about the others.
    if ! cargo +"${toolchain}" fuzz run "${target}" -- \
        -max_total_time="${budget}" \
        -max_len="${max_len}" \
        -rss_limit_mb=2048; then
        failed+=("${target}")
    fi
done

if [ "${#failed[@]}" -gt 0 ]; then
    printf 'error: these fuzz targets failed: %s\n' "${failed[*]}" >&2
    exit 1
fi
printf 'ok: %s fuzz targets ran for %ss each\n' "${#targets[@]}" "${budget}"
