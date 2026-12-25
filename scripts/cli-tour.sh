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
#   1. the all-in-one started                    5. a zone, a ledger, the policies applied
#   2. the administrator, its certificate        6. decisions asked as billing
#   3. its permissions, then billing's identity  7. the decisions read back from the Control Plane
#   4. billing's certificate, and its token      8. everything removed (unless KEEP=1)
#
# Every call starts at the Platform Plane (`req1-iam-community.md` Platform Plane): the CLI reads
# there which Authority Plane to ask its token of, proving both under the anchor, the local
# authority the all-in-one made. Needs Docker, an all-in-one image of this checkout (IMAGE; built
# with `docker build --build-arg PACKAGE=permguard-all-in-one --build-arg BIN=permguard-all-in-one
# -t permguard/all-in-one:local .`) and its `permguard` CLI (PG; `cargo build -p permguard-cli`).
# The policies are this repository's examples/basics (EXAMPLE names another workspace). The
# addresses the Platform Plane publishes are `localhost` at each Plane's own port, 5443 to 11443,
# so nothing else may hold them, a lab included. Billing's certificate is made with `openssl`, as
# its CA would issue it: Permguard makes and keeps no credential of any identity.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${IMAGE:-permguard/all-in-one:local}"
PG="${PG:-${ROOT}/target/debug/permguard}"
EXAMPLE="${EXAMPLE:-${ROOT}/examples/basics}"
NAME="${NAME:-permguard-tour}"
# A template with X's: GNU mktemp needs at least three, BSD mktemp takes them too (BUG-0332).
TMP="${TMPDIR:-/tmp}"
WORK="${WORK:-$(mktemp -d "${TMP%/}/permguard-tour.XXXXXX")}"
# The development partition: what the all-in-one attests its Planes as, all of the tenant
# `platform`, each Plane that is an instance named `default`, its Control, Data, Audit and Inventory
# Plane; its people and workloads are in the identity pool `default`.
PARTITION=permguard://cluster.local/global/local-region/platform
PLATFORM="${PARTITION}/platform-plane"
CONTROL_PLANE="${PARTITION}/control-plane/default"
DATA_PLANE="${PARTITION}/data-plane/default"
ADMINISTRATOR="${PARTITION}/identity-pool/default/identity/administrator"
BILLING="${PARTITION}/identity-pool/default/workload/billing"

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
# the container and keeping its volume at its mount. Off the loopback the Operations API asks for
# a certificate, `client_auth: credential`, which the administrator's commands show.
sed -e 's/127\.0\.0\.1:/0.0.0.0:/' -e 's|^working_dir: .*|working_dir: /var/lib/permguard|' \
    "${ROOT}/crates/permguard-all-in-one/config.local-tls.yml" |
    awk '/^admin:/ { admin = 1 }
         admin && /^    key: / { print; print "    client_auth: credential"; admin = 0; next }
         { print }' >"${WORK}/config/config.yml"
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
"${PG}" --tls-ca-file "${WORK}/ca.pem" discover https://localhost:5443 | tee "${WORK}/discovery.txt"
# The Host's identifier, what a `host` command asks its token for (`--host`).
HOST="${PARTITION}/host/$(sed -n 's/^  host: *\([0-9a-f-]*\)$/\1/p' "${WORK}/discovery.txt" | head -n 1)"
# What every command below names: the Platform Plane, proved under the anchor.
PLATFORM_FLAGS=(--platform-endpoint https://localhost:11443 --platform "${PLATFORM}"
    --platform-anchor "${WORK}/ca.pem" --tls-ca-file "${WORK}/ca.pem")
"${PG}" "${PLATFORM_FLAGS[@]}" platform show

# ---------------------------------------------------------------------------------------------
step "2. the administrator the local authority attests, with its certificate"
# The development Authority Plane gave it, at its first start, what `authority bootstrap` gives
# one (`req1-iam-community.md` What goes away): its certificate is its credential.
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
step "3. its permissions toward the Control Plane and the Host, then billing, a workload of type application"
# ADMINISTRATOR, the identity `administrator`, holds `authority-admin` toward the Authority Plane.
echo "the administrator: ${ADMINISTRATOR}"
admin authority identities permissions attach administrator \
    --resource "${PARTITION}/host/" --permission "operator@host"
native="plane/control/tenant/platform/profile/native/*"
admin authority identities permissions attach administrator \
    --resource "${CONTROL_PLANE}" --permission "zone-manager@plane/control/*" \
    --permission "ledger-manager@${native}" --permission "ledger-pusher@${native}" \
    --permission "evidence-reader@${native}"
# Billing is proved by the platform's local CA, the Identity Source `local`, of type
# `administration`, which vouches for an identity of either type: its identity, of type
# `application`, names its subject, the certificate's SAN URI, and Permguard makes no credential
# for it. Every command below is of the tenant `platform`, the default of `--tenant`.
admin authority identities create billing --type application --source local \
    --subject "${BILLING}" --description "the billing service"
admin authority identities permissions attach billing \
    --resource "${PARTITION}/data-plane/" \
    --permission "evaluator@plane/data/tenant/platform/profile/native/*"
admin authority identities list

# ---------------------------------------------------------------------------------------------
step "4. billing's certificate, as the local CA issues it, and its token for the Data Plane"
for _ in $(seq 1 60); do docker cp "${NAME}:/var/lib/permguard/tls/ca.key" "${WORK}/ca.key" 2>/dev/null && break; sleep 1; done
chmod 0600 "${WORK}/ca.key"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${WORK}/billing.key"
chmod 0600 "${WORK}/billing.key"
openssl req -new -key "${WORK}/billing.key" -subj "/CN=billing" -out "${WORK}/billing.csr"
printf 'subjectAltName=URI:%s\nextendedKeyUsage=clientAuth\n' "${BILLING}" >"${WORK}/billing.ext"
openssl x509 -req -in "${WORK}/billing.csr" -CA "${WORK}/ca.pem" -CAkey "${WORK}/ca.key" \
    -CAcreateserial -days 1 -extfile "${WORK}/billing.ext" -out "${WORK}/billing.pem"
rm -f "${WORK}/ca.key"
billing() {
    "${PG}" "${PLATFORM_FLAGS[@]}" --credential-cert "${WORK}/billing.pem" \
        --credential-key "${WORK}/billing.key" "$@"
}
billing authority whoami --resource "${DATA_PLANE}"
billing authority token --resource "${DATA_PLANE}" --out "${WORK}/billing.jwt"
admin authority tokens list --identity billing

# ---------------------------------------------------------------------------------------------
step "5. a zone, a ledger, and the basics workspace's policies applied to it"
control() { admin --control-plane "${CONTROL_PLANE}" --control-endpoint https://localhost:6443 "$@"; }
control zones create tour
control ledgers create --zone tour basics
# The Host identity the workspace pins its remote to: its first fingerprint, which a rotation
# keeps. A remote pinned to none is refused `identity_unpinned`.
IDENTITY="$(admin --host-endpoint https://localhost:5444 -o json host identity show --host "${HOST}" |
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
ws checkout origin/tenants/platform/profile/native/zones/tour/ledgers/basics
ws plan
ws apply -m "the basics policies"
ws verify
ws history
ws status

# ---------------------------------------------------------------------------------------------
step "6. decisions, as billing by its certificate, once the Data Plane mirrored the ledger"
check() {
    billing -w "${WORK}/basics" --data-plane "${DATA_PLANE}" --data-endpoint https://localhost:7443 \
        check "$@"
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
