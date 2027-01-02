#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

#
# Runs the packages whose features select what a build carries, in every profile, each resolved
# on its own: the policy languages, the client library's surfaces and transports, the two
# evidence models, the headless runtime with the offline package it links, the reference
# applications, the embedded Data Plane's, the evaluator's and the native composition's, which are
# built outside the workspace, every server and tool, and every library alone.
#
# The workspace's tests run with every feature, which is one profile: all three languages,
# evaluating. A language is a feature of the catalogue and evaluating is another, so a build may
# carry one language, and may validate without evaluating, as the Control Plane's does. Cargo
# unifies features across whatever is built together, so those profiles are proven only by building
# them apart, which is what this does:
#
#   the catalogue, validating        every language, no `evaluate`: the Control Plane's profile
#   the catalogue, one language      validating, then evaluating: its golden vectors and corpora
#                                    pass with neither of the other engines in the build
#   each engine package              by itself, validating, then evaluating
#   the embedded Data Plane          built with no language, and with each one alone
#   each server and each tool        the binary by itself, and its module over the kit alone
#   each library                     by itself, with none of its features
#
# A profile fails when it does not compile, when a test of it fails, or when it runs no test.

# With no argument every profile runs, one after another. Named groups run only theirs, which is
# how the pipeline runs them side by side: `languages`, `planes`, `runtime`, `fixtures`,
# `servers`, `libraries`.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

run() {
    local name="$1"
    shift
    printf '==> %s\n' "${name}"
    local output
    if ! output="$(cargo test --locked "$@" 2>&1)"; then
        printf '%s\n' "${output}" >&2
        printf 'error: the profile `%s` failed\n' "${name}" >&2
        exit 1
    fi
    # A profile that ran nothing proved nothing: every one of these has tests of its own.
    if ! grep -Eq '^test result: ok\. [1-9][0-9]* passed' <<<"${output}"; then
        printf '%s\n' "${output}" >&2
        printf 'error: the profile `%s` ran no test\n' "${name}" >&2
        exit 1
    fi
}

groups="languages planes runtime fixtures servers libraries"
for group in "$@"; do
    case " ${groups} " in
        *" ${group} "*) ;;
        *)
            printf 'error: no group `%s`: one of %s\n' "${group}" "${groups}" >&2
            exit 64
            ;;
    esac
done

# Whether the group named runs: every one when none was asked for.
want() {
    [ "$#" -eq 1 ] || return 1
    [ -z "${selected}" ] && return 0
    case " ${selected} " in *" $1 "*) return 0 ;; *) return 1 ;; esac
}
selected="$*"

if want languages; then
run "the catalogue, validating" -p permguard-languages
for language in cedar rego dogwood; do
    run "the catalogue, ${language} alone, validating" \
        -p permguard-languages --no-default-features --features "${language}"
    run "the catalogue, ${language} alone, evaluating" \
        -p permguard-languages --no-default-features --features "${language},evaluate"
    run "permguard-language-${language}, validating" -p "permguard-language-${language}"
    run "permguard-language-${language}, evaluating" \
        -p "permguard-language-${language}" --features evaluate
done

fi

if want planes; then
# The embedded Data Plane selects its languages too, none by default. Its tests always decide in
# every language, so what is proven here is that each selection compiles by itself; what it links
# is `dependency_direction.rs`'s to prove.
# So are its capabilities: the evaluator alone with no feature, then the local ledger, the round,
# each evidence, and every combination of them.
for selection in "" cedar rego dogwood local-ledger sync decision-evidence event-evidence \
    "sync,decision-evidence" "sync,event-evidence" "decision-evidence,event-evidence" \
    "sync,decision-evidence,event-evidence" "cedar,rego,dogwood,sync,decision-evidence,event-evidence"; do
    printf '==> permguard-data-plane built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-data-plane --no-default-features --features "${selection}"
done

# The client library: nothing by default, a feature per surface and per transport. Every surface
# over one transport alone, then each surface by itself over both, which it answers with its own
# Plane's contract alone; its tests run with them all.
surfaces="catalog,notp,decisions,events,pdp,temporal,host,authority"
for selection in "" "http,${surfaces}" "grpc,${surfaces}"; do
    printf '==> permguard-client built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-client --no-default-features --features "${selection}"
done
for surface in catalog notp decisions events pdp temporal host authority audit inventory; do
    printf '==> permguard-client, `%s` alone\n' "${surface}"
    cargo check --locked -p permguard-client --no-default-features --features "http,grpc,${surface}"
done
run "permguard-client, every surface over both transports" -p permguard-client

# How a peer is spoken to, which the client and every Host stand on: each transport alone, then with
# the tokens asked over it.
for selection in "" http grpc resolve http,authority grpc,authority; do
    printf '==> permguard-peer-client built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-peer-client --no-default-features --features "${selection}"
done
run "permguard-peer-client, over both transports" -p permguard-peer-client

# What a server Host and an embedding application ask of other servers: each names its own transports.
for selection in "" authority-refresh registration registration,svid shared-planes; do
    printf '==> permguard-outbound built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-outbound --no-default-features --features "${selection}"
done
run "permguard-outbound, every call" -p permguard-outbound

# The memberships of a Host, a part that reaches nobody, then with the member's half of a session.
for selection in "" dial; do
    printf '==> permguard-membership built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-membership --no-default-features --features "${selection}"
done
run "permguard-membership, both halves" -p permguard-membership

# The evidence models: the normative record, chain and envelope with no feature, then each runtime
# half alone: the registration with the Host's stream engine and, for the event history, what the
# temporal path keeps beside it (the decision log keeps no storage of its own). Their tests run
# with every half.
for build in permguard-decisions: permguard-decisions:stream \
    permguard-events: permguard-events:storage permguard-events:stream; do
    package="${build%%:*}"
    selection="${build#*:}"
    printf '==> %s built with `%s`\n' "${package}" "${selection}"
    cargo check --locked -p "${package}" --no-default-features --features "${selection}"
done
for package in permguard-decisions permguard-events; do
    run "${package}, the model with its storage and its registration" -p "${package}"
done
# A decision record's answer from an evaluator's, with the model and no Host.
printf '==> permguard-decisions built with `evaluator`\n'
cargo check --locked -p permguard-decisions --no-default-features --features evaluator

fi

if want runtime; then
# Offline volume administration: a remote custody is an adapter a build selects. Without one, the
# package builds with no network client and refuses that custody by name, which its test proves;
# the headless runtime links it that way, and its own tests start a Host with no server.
run "permguard-offline, no remote custody" -p permguard-offline
printf '==> permguard-offline built with `kms`\n'
cargo check --locked -p permguard-offline --features kms
run "permguard-runtime, headless" -p permguard-runtime

# The Data Plane embedded over a Host composed for it: by itself, with each language and with the
# adapters that reach outside the process, each alone; its tests start a Host from a configuration
# file.
for selection in "" cedar rego dogwood sync decision-evidence event-evidence \
    "sync,decision-evidence,event-evidence" authority-refresh membership shared-planes \
    kms pkcs11 audit-plane inventory-plane; do
    printf '==> permguard-embedded built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-embedded --no-default-features --features "${selection}"
done
run "permguard-embedded, a Host composed for the application" -p permguard-embedded
run "permguard-evaluation-worker, the dedicated worker" -p permguard-evaluation-worker

fi

if want fixtures; then
# The embedded Data Plane as an application outside this workspace links it: every named profile
# resolved, built and tested for that application alone.
./scripts/check-embedded-fixture.sh

# The evaluator alone as an application outside this workspace links it: no language, each
# language, and each evidence model beside it, with no Host anywhere in the build.
./scripts/check-evaluator-fixture.sh

# The whole native composition as an application outside this workspace links it: a Host with no
# listener, a language, and the Data Plane's capabilities named or refused by name.
./scripts/check-native-fixture.sh

# The server kit: by itself, then with each thing a program owns beside it.
for selection in "" cli signals authority-refresh otel kms pkcs11 database \
    "cli,signals,authority-refresh,otel,kms"; do
    printf '==> permguard-server built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-server --no-default-features --features "${selection}"
done

# The command line as a library: with no language, each one, the Authority Plane's offline commands,
# and what Permguard Admin embeds; the official binary is `cli-bin`, its default.
for selection in "" cedar rego dogwood authority-plane "cedar,dogwood,rego,volume-restore"; do
    printf '==> permguard-cli, its library built with `%s`\n' "${selection}"
    cargo check --locked -p permguard-cli --no-default-features --features "${selection}" --lib
done

# A server assembled outside this workspace from the kit: a Plane the workspace does not know
# beside an open-source one.
./scripts/check-external-plane-fixture.sh

fi

# The workspace's packages of one kind of target: a package added is built without being listed.
packages_with() {
    cargo metadata --no-deps --format-version 1 --locked |
        jq -er --arg kind "$1" '.packages[] | select(any(.targets[]; .kind | index($kind))) | .name' |
        sort
}

if want servers; then
# Every program by itself, with the features its own package selects: a server that compiles only
# because another one beside it turns a feature on fails here.
programs="$(packages_with bin)"
for package in ${programs}; do
    printf '==> %s, its program alone\n' "${package}"
    cargo check --locked -p "${package}" --bins
done
# Each Plane's server as a library: its module over the kit alone, with no program's features.
modules="$(packages_with lib | grep -- '-plane-server$')"
for package in ${modules}; do
    printf '==> %s, its module over the kit alone\n' "${package}"
    cargo check --locked -p "${package}" --no-default-features --lib
done

fi

if want libraries; then
# Every library by itself, with none of its features: what a program outside the workspace links
# before it selects anything. The servers' are of the group above.
libraries="$(packages_with lib | grep -v -- '-plane-server$')"
for package in ${libraries}; do
    printf '==> %s, alone\n' "${package}"
    cargo check --locked -p "${package}" --no-default-features --lib
done
# The adapters a program selects one at a time.
for adapter in audit keys metrics provision pseudonym secrets storage; do
    printf '==> permguard-std built with `%s`\n' "${adapter}"
    cargo check --locked -p permguard-std --no-default-features --features "${adapter}" --lib
done

fi

printf 'ok: every profile%s compiles and passes its tests on its own\n' "${selected:+ of ${selected}}"
