#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# A whole tour of Permguard from the command line, on a disposable all-in-one in Docker that runs
# every Plane of a development partition, the Platform Plane first:
#
#   scripts/cli-tour.sh            the tour, then everything it made removed
#   KEEP=1 scripts/cli-tour.sh     the container and the workspace kept, to go on by hand
#
#   1. the all-in-one started              5. a zone, a ledger, the policies applied
#   2. the administrator, its certificate  6. decisions asked with billing's token
#   3. its rights, then a service account  7. the decisions read back from the Control Plane
#   4. its access key and its token        8. everything removed (unless KEEP=1)
#
# Every call starts at the Platform Plane (`req1-iam-community.md` Platform Plane): the CLI reads
# there which Authority Plane to ask its token of, proving both under the anchor, the local
# authority the all-in-one made. Needs Docker, an all-in-one image of this checkout (IMAGE; built
# with `docker build --build-arg PACKAGE=permguard-all-in-one --build-arg BIN=permguard-all-in-one
# -t permguard/all-in-one:local .`) and its `permguard` CLI (PG; `cargo build -p permguard-cli`).
# The policies are this repository's examples/basics (EXAMPLE names another workspace). The
# addresses the Platform Plane publishes are `localhost` at each Plane's own port, 5443 to 11443,
# so nothing else may hold them, a lab included.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${IMAGE:-permguard/all-in-one:local}"
PG="${PG:-${ROOT}/target/debug/permguard}"
EXAMPLE="${EXAMPLE:-${ROOT}/examples/basics}"
NAME="${NAME:-permguard-tour}"
# A template with X's: GNU mktemp needs at least three, BSD mktemp takes them too (BUG-0332).
TMP="${TMPDIR:-/tmp}"
WORK="${WORK:-$(mktemp -d "${TMP%/}/permguard-tour.XXXXXX")}"
# The development partition: what the all-in-one attests its Planes as.
PARTITION=permguard://localhost/global/local
PLATFORM="${PARTITION}/platform-plane"
CONTROL_PLANE="${PARTITION}/control-plane/local"
DATA_PLANE="${PARTITION}/data-plane/local"
ADMINISTRATOR="${PARTITION}/authority-plane/tenants/administration/identity/administrator"
BILLING="${PARTITION}/authority-plane/tenants/application/service-account/billing"

step() { printf '\n== %s\n' "$*"; }
cleanup() {
    [ "${KEEP:-0}" = 1 ] && { echo "kept: container ${NAME}, workspace ${WORK}"; return; }
    docker rm -f "${NAME}" >/dev/null 2>&1 || true
    docker volume rm "${NAME}" >/dev/null 2>&1 || true
    rm -rf "${WORK}"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------------------------
step "1. the all-in-one, every Plane of the partition, in Docker"
mkdir -p "${WORK}/config"
# The shipped development configuration with TLS on every listener, bound on every interface of
# the container and keeping its volume at its mount.
sed -e 's/127\.0\.0\.1:/0.0.0.0:/' -e 's|^working_dir: .*|working_dir: /var/lib/permguard|' \
    "${ROOT}/crates/permguard-all-in-one/config.local-tls.yml" >"${WORK}/config/config.yml"
# Every tour starts from a new volume: what an interrupted run left, its container or its volume
# with its administrator, is removed first, as the run's own cleanup would have (BUG-0332).
docker rm -f "${NAME}" >/dev/null 2>&1 || true
docker volume rm "${NAME}" >/dev/null 2>&1 || true
docker volume create "${NAME}" >/dev/null
ports=()
for port in 5443 5444 5445 6443 7443 8443 9443 10443 11443; do ports+=(-p "127.0.0.1:${port}:${port}"); done
docker create --name "${NAME}" -v "${NAME}:/var/lib/permguard" "${ports[@]}" \
    "${IMAGE}" /etc/permguard/config.yml >/dev/null
docker cp "${WORK}/config/." "${NAME}:/etc/permguard"
docker start "${NAME}" >/dev/null
# The local authority the Host made as it started: the anchor of the Platform and Authority
# Planes' credentials, and what every listener's certificate chains to.
for _ in $(seq 1 60); do docker cp "${NAME}:/var/lib/permguard/tls/ca.pem" "${WORK}/ca.pem" 2>/dev/null && break; sleep 1; done
for _ in $(seq 1 60); do "${PG}" --tls-ca-file "${WORK}/ca.pem" discover https://localhost:5443 >/dev/null 2>&1 && break; sleep 1; done
"${PG}" --tls-ca-file "${WORK}/ca.pem" discover https://localhost:5443
# What every command below names: the Platform Plane, proved under the anchor.
PLATFORM_FLAGS=(--platform-endpoint https://localhost:11443 --platform "${PLATFORM}"
    --platform-anchor "${WORK}/ca.pem" --tls-ca-file "${WORK}/ca.pem")
"${PG}" "${PLATFORM_FLAGS[@]}" platform show

# ---------------------------------------------------------------------------------------------
step "2. the administrator the local authority attests, with its certificate"
# The development Authority Plane gave it, at its first start, what `authority rights bootstrap`
# gives (`req1-iam-community.md` What goes away): its certificate is its credential.
for file in administrator.pem administrator.key; do
    for _ in $(seq 1 60); do docker cp "${NAME}:/var/lib/permguard/tls/${file}" "${WORK}/${file}" 2>/dev/null && break; sleep 1; done
done
chmod 0600 "${WORK}/administrator.key"
admin() {
    "${PG}" "${PLATFORM_FLAGS[@]}" --credential-cert "${WORK}/administrator.pem" \
        --credential-key "${WORK}/administrator.key" "$@"
}
admin authority whoami

# ---------------------------------------------------------------------------------------------
step "3. its rights toward the Control Plane, then a service account of the tenant application"
admin authority rights set "${ADMINISTRATOR}" --resource "${CONTROL_PLANE}" \
    --scope "zone-manager@plane/control/*" \
    --scope "ledger-manager,ledger-pusher,evidence-reader@plane/control/tenant/application/profile/native/*"
admin authority service-accounts create billing --tenant application --description "the billing service"
admin authority rights set "${BILLING}" --resource "${PARTITION}/data-plane/" \
    --scope "evaluator@plane/data/tenant/application/profile/native/*"
admin authority rights list

# ---------------------------------------------------------------------------------------------
step "4. its access key, the secret written once and never printed, and a token for the Data Plane"
admin authority keys create billing --tenant application --secret-out "${WORK}/billing.key"
"${PG}" "${PLATFORM_FLAGS[@]}" --secret-key-file "${WORK}/billing.key" \
    authority token --resource "${DATA_PLANE}" --out "${WORK}/billing.jwt"
admin authority tokens list --tenant application --account billing

# ---------------------------------------------------------------------------------------------
step "5. a zone, a ledger, and the basics workspace's policies applied to it"
control() { admin --control-plane "${CONTROL_PLANE}" --control-endpoint https://localhost:6443 "$@"; }
control zones create tour
control ledgers create --zone tour basics
# The Host identity the workspace pins its remote to: its first fingerprint, which a rotation
# keeps. A remote pinned to none is refused `identity_unpinned`.
IDENTITY="$(admin --host-endpoint https://localhost:5444 -o json host identity show |
    sed -n 's/^ *"first_fingerprint": *"\(sha256:[0-9a-f]*\)".*/\1/p')"
[ -n "${IDENTITY}" ] || { echo "error: the Host identity could not be read" >&2; exit 1; }
echo "the Host identity: ${IDENTITY}"
# The example's files only: a `.permguard/` left by an earlier run of it is not copied.
mkdir -p "${WORK}/basics"
(cd "${EXAMPLE}" && tar --exclude ./.permguard -cf - .) | (cd "${WORK}/basics" && tar -xf -)
ws() { admin -w "${WORK}/basics" "$@"; }
ws init basics --language cedar,rego
# The remote names the Control Plane by its identifier; `--url` is where it answers here.
ws remote add origin "${CONTROL_PLANE}" --url https://localhost:6443 --identity "${IDENTITY}"
ws validate
ws test
ws checkout origin/tenants/application/profile/native/zones/tour/ledgers/basics
ws plan
ws apply -m "the basics policies"
ws verify
ws history
ws status

# ---------------------------------------------------------------------------------------------
step "6. decisions, with billing's token, once the Data Plane mirrored the ledger"
check() {
    "${PG}" -w "${WORK}/basics" --tls-ca-file "${WORK}/ca.pem" --token-file "${WORK}/billing.jwt" \
        --data-plane "${DATA_PLANE}" --data-endpoint https://localhost:7443 check "$@"
}
for _ in $(seq 1 30); do check -f requests/permit.json >/dev/null 2>&1 && break; sleep 2; done
check -f requests/permit.json
check -f requests/deny.json
check -f requests/gateway-permit.json

# ---------------------------------------------------------------------------------------------
step "7. the decisions, read back from the Control Plane"
sleep 5
control decisions list --zone tour --ledger basics
control decisions list --zone tour --ledger basics --decision deny

step "done"
