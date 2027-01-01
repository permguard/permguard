#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

#
# Builds and tests the reference application that embeds the whole native composition,
# `fixtures/embedded-native`, once per named profile, outside the repository's workspace.
#
# The application names `permguard-embedded` with no default feature, a feature per language and
# one per capability of the Data Plane. It is a workspace of its own, so Cargo resolves each
# profile for it alone: nothing another member selects can be unified into what it links.
#
# For every profile, read from `cargo tree` with no colour, since a coloured repeat marker is not
# the marker this strips and a package would be counted twice:
#
#   what it links     no server, Plane server adapter, listener, transport, telemetry exporter,
#                     generated contract or argument parser; no engine it did not select; the
#                     round over the Host's tasks only with `sync`; and the one network client
#                     every Host needs since IAM Community, `permguard-outbound` over REST and
#                     TLS, which reads the Platform Plane and reaches the partition's Audit and
#                     Inventory Plane (`authority-refresh`, `shared-planes`)
#   how much          no more packages than the profile's budget: the count measured when the
#                     profile was last settled, with a margin of about five in a hundred
#   what it does      the fixture's tests of that profile pass, and at least one ran
#
# The fixture's lockfile is the workspace's, copied before each run: a profile is proven with the
# versions the repository ships, and there is no second lockfile to keep.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURE="${ROOT}/fixtures/embedded-native"
MANIFEST="${FIXTURE}/Cargo.toml"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target/native-fixture}"

# What no profile of the application links, by library name as `cargo tree` prints it.
NEVER="permguard_server permguard_transport permguard_telemetry permguard_data_plane_server
permguard_control_plane_server permguard_authority_plane_server permguard_all_in_one
permguard_control_plane permguard_authority_plane permguard_contracts permguard_client permguard_cli
axum tonic tower_http opentelemetry clap"

# What each selection brings.
brings() {
    case "$1" in
        (cedar) printf 'permguard_language_cedar cedar_policy\n' ;;
        (rego) printf 'permguard_language_rego regorus\n' ;;
        (sync) printf 'permguard_sync\n' ;;
        (decision-evidence) printf 'permguard_decisions permguard_stream\n' ;;
        (event-evidence) printf 'permguard_events permguard_stream\n' ;;
    esac
}

# Everything a selection can bring: what a profile that did not select it may not link. The engines
# of evidence are the three no application links unless it keeps that evidence itself.
SELECTABLE="permguard_language_cedar permguard_language_rego cedar_policy regorus permguard_sync
permguard_decisions permguard_events permguard_stream"

# What every profile links: the composition the application asked for, and what its Host reads the
# Platform Plane with and reaches the shared Planes with, over TLS.
ALWAYS="permguard_embedded permguard_data_plane permguard_host permguard_runtime permguard_std
permguard_mirror permguard_evaluator permguard_outbound permguard_peer_client permguard_tls hyper
rustls"

budget_of() {
    case "$1" in
        ("") printf '%s\n' "${BUDGET_NONE}" ;;
        (cedar | cedar,decision-evidence | cedar,event-evidence) printf '%s\n' "${BUDGET_CEDAR}" ;;
        (cedar,sync,decision-evidence,event-evidence) printf '%s\n' "${BUDGET_FULL}" ;;
    esac
}

# The most packages a profile may link, the application counted: measured on 2026-12-18 at
# 139, 206 and 207 (136, 203 and 204 resolved for Linux). IAM Community grew each profile by the
# X.509 parser every Host reads its credentials with, `x509-parser` and its ASN.1 and time crates,
# and by the Platform Plane's client every Host needs, over hyper and rustls; on
# 2026-11-17 they were 83, 156 and 157. One evidence alone is within the budget of a language:
# on 2027-01-01 either is 210, with 141, 208 and 212 for the three others.
BUDGET_NONE=146
BUDGET_CEDAR=216
BUDGET_FULL=217

check() {
    local selection="$1"
    local name="${selection:-no language}"
    printf '==> the native application built with `%s`\n' "${name}"

    cp "${ROOT}/Cargo.lock" "${FIXTURE}/Cargo.lock"

    local linked
    linked="$(cargo tree --color never --manifest-path "${MANIFEST}" --no-default-features \
        --features "${selection}" --edges normal,build --prefix none --format '{lib}' |
        sed 's/ (\*)$//' | sort -u)"

    local allowed="${ALWAYS}"
    local selected
    for selected in ${selection//,/ }; do
        allowed="${allowed} $(brings "${selected}")"
    done
    allowed="${allowed//$'\n'/ }"
    local forbidden="${NEVER}"
    local package
    for package in ${SELECTABLE}; do
        case " ${allowed} " in
            (*" ${package} "*) ;;
            (*) forbidden="${forbidden} ${package}" ;;
        esac
    done

    # Read from a string and never from a pipe: `grep -q` stops at the match, and under `pipefail`
    # the writer it stops would make a library that is there read as absent.
    local failed=0
    for package in ${forbidden}; do
        if grep -qx "${package}" <<<"${linked}"; then
            printf 'error: built with `%s`, the application links %s\n' "${name}" "${package}" >&2
            failed=1
        fi
    done
    for package in ${allowed}; do
        if ! grep -qx "${package}" <<<"${linked}"; then
            printf 'error: built with `%s`, the application does not link %s\n' "${name}" "${package}" >&2
            failed=1
        fi
    done
    local count budget
    count="$(printf '%s\n' "${linked}" | grep -c .)"
    budget="$(budget_of "${selection}")"
    printf '    %s packages, of a budget of %s\n' "${count}" "${budget}"
    if [ "${count}" -gt "${budget}" ]; then
        printf 'error: built with `%s`, the application links %s packages, past its budget of %s\n' \
            "${name}" "${count}" "${budget}" >&2
        failed=1
    fi
    if [ "${failed}" -ne 0 ]; then
        exit 1
    fi

    local output
    if ! output="$(cargo test --manifest-path "${MANIFEST}" --no-default-features \
        --features "${selection}" 2>&1)"; then
        printf '%s\n' "${output}" >&2
        printf 'error: the profile `%s` failed\n' "${name}" >&2
        exit 1
    fi
    # A profile that ran nothing proved nothing.
    if ! grep -Eq '^test result: ok\. [1-9][0-9]* passed' <<<"${output}"; then
        printf '%s\n' "${output}" >&2
        printf 'error: the profile `%s` ran no test\n' "${name}" >&2
        exit 1
    fi
}

for selection in "" cedar "cedar,decision-evidence" "cedar,event-evidence" \
    "cedar,sync,decision-evidence,event-evidence"; do
    check "${selection}"
done

printf 'ok: the native application links and decides what each profile selects\n'
