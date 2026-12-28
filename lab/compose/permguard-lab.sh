#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The Compose lab's authority and its checks (TD-3), run inside the lab's network by the lab image.
#
#   permguard-lab ca                        the lab's certificate authority: made once, then it
#                                           signs the requests the lab's Hosts and tools make
#   permguard-lab serve <binary> <config>   one Host: its volume claimed, its identity made, a key
#                                           and a certificate for the Host and for each of its
#                                           Planes, the first administrator bootstrapped where
#                                           the Authority Plane runs, then served
#   permguard-lab import <binary> <config>  the stopped Host's volume moved to the `postgresql-s3`
#                                           backend its configuration names
#   permguard-lab offline <binary> <config> the offline commands on that backend, the Host stopped
#   permguard-lab spire token|entries      the SPIFFE profile's registrations: the agent's join
#                                           token, then an entry for each space SPIRE attests
#   permguard-lab permissions               as the administrator, once the Authority Plane serves:
#                                           the permissions of the Hosts and Planes, the
#                                           administrator's own, the lab's two applications
#   permguard-lab catalog <profile>         as the administrator, once the Control Plane serves:
#                                           the zones, ledgers and policies a profile serves, each
#                                           Data Plane's rows
#   permguard-lab enroll <profile>          every Data Plane of a profile granted by its exact
#                                           identifier at its Control Plane; each joins at start
#   permguard-lab assert <profile> [phase]  what the profile must prove; `e2e` is the end to end
#                                           every profile runs (`scripts/compose-lab.sh`)
#   permguard-lab pg <command>              the CLI as the lab's administrator, by its certificate
#
# A lab is an isolated test authority, and only a lab does what this script does. Its authority is
# the domain's CA (`req1-iam-community.md` Credentials): it signs, for the partition
# `permguard://cluster.local/global/local-region`, the requests a Host of the lab makes for itself
# and for each of its Planes, each key made on the Host's own volume and never leaving it, and
# those the lab's tools make for the people and the application they act as. A deployment's CA
# checks what it signs; the lab's signs what its own Hosts ask.
#
# Every Host is reached by its Compose service name: no loopback alias, no host network, no fixed
# host port. The partition's Platform Plane is the only Plane a Host's configuration names; the
# Authority, Audit and Inventory Planes come from its document, and the infrastructure's Identity
# Source, the lab's CA, `local`. The operator acts as the lab's administrator,
# `…/platform/identity-pool/default/identity/administrator`, of type `administration`, by its
# certificate: Permguard keeps no secret of any identity, and every caller proves itself with a
# certificate.
set -euo pipefail

lab="${LAB_DIR:-/lab}"
pki="${lab}/pki"
state="${lab}/state"
requests="${LAB_REQUESTS:-/lab-requests}"
volume=/var/lib/permguard/volume
credentials=/var/lib/permguard/credentials
examples="${LAB_EXAMPLES:-/opt/permguard/examples}"
templates="${LAB_TEMPLATES:-/opt/permguard/lab}"

# The lab's trust domain and partition, Community's defaults (`req1-iam-community.md` Workload
# identifiers): the org `cluster.local`, the partition `global`, the region `local-region`, and the
# tenant `platform`, the only one Community runs Planes, Hosts and principals under. Every
# identifier below is under it: the Control, Audit and Inventory Planes named `default`, as every
# shipped configuration names them, each Data Plane by the service that runs it, and the people, workloads and applications in the identity pool
# `default`, each of the type its identity record gives it. A SPIFFE ID is the identifier's path
# under the trust domain, `spiffe://cluster.local/global/local-region/platform/<kind>/<name>`.
org=cluster.local
partition="permguard://${org}/global/local-region/platform"
spiffe_partition="spiffe://${org}/global/local-region/platform"
platform_plane="${partition}/platform-plane"
authority_plane="${partition}/authority-plane"
audit_plane="${partition}/audit-plane/default"
inventory_plane="${partition}/inventory-plane/default"
control_plane="${partition}/control-plane/default"
pool="${partition}/identity-pool/default"
administrator="${pool}/identity/administrator"
lab_client="${pool}/workload/lab-client"
lab_app="${pool}/application/lab-app"

# The CLI keeps its configuration under HOME, which the lab's user does not have.
export HOME="${HOME:-/tmp}"
[ -w "${HOME}" ] || export HOME=/tmp

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
step() { printf '\n== %s\n' "$*" >&2; }
fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

# A timing objective of bench/slo.json not met (`11-architecture-deployment-conformance.md`, Compose
# and labs): it fails the lab where the objectives bind, LAB_TIMING=binding, the default and Linux's;
# with LAB_TIMING=measured, the macOS runner's, whose engine runs nested in a virtual machine on a
# shared host, it is said in the log and, in GitHub Actions, as a warning on the run, and the lab
# goes on.
objective_missed() {
    case "${LAB_TIMING:-binding}" in
    binding) fail "$*" ;;
    measured)
        log "measured, not binding on this runner (LAB_TIMING=measured): $*"
        [ -z "${GITHUB_ACTIONS:-}" ] || printf '::warning title=A timing objective, measured only::%s\n' "$*"
        ;;
    *) fail "LAB_TIMING is binding or measured, not ${LAB_TIMING}" ;;
    esac
}

# Runs a step once per lab: a marker under the lab's state, written when the step succeeded.
once() {
    local marker="${state}/$1.done"
    shift
    [ -f "${marker}" ] && return 0
    "$@"
    touch "${marker}"
}

# ---------------------------------------------------------------------------------------------
# ca
# ---------------------------------------------------------------------------------------------

# A certificate for the request `name`, by the lab's authority whose files are in `dir`: the
# subjectAltName and extended key usage the request names, CA:FALSE, its issuer's key named.
sign() { # dir, name
    local dir="$1" name="$2" ext
    ext="$(mktemp)"
    printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
        "$(cat "${requests}/${name}.san")" "$(cat "${requests}/${name}.eku")" >"${ext}"
    openssl x509 -req -in "${requests}/${name}.csr" -CA "${dir}/ca.crt" -CAkey "${dir}/ca.key" \
        -CAcreateserial -days 30 -extfile "${ext}" -out "${requests}/${name}.crt.tmp" 2>/dev/null
    rm -f "${ext}"
    mv "${requests}/${name}.crt.tmp" "${requests}/${name}.crt"
}

# The lab's authority, a long-running service. Its key stays in its own volume, owner-only, which no
# other service mounts; its certificate is the anchor every Host and client proves the Platform and
# Authority Planes under, and the Identity Source `local` the Authority Plane holds for the partition
# (`bootstrap.yaml`). The SPIFFE profile's SPIRE server signs under a root of its own, made here too.
cmd_ca() {
    local dir=/var/lib/permguard name
    mkdir -p "${pki}" "${state}" "${lab}/spire"
    if [ ! -s "${dir}/ca.key" ]; then
        (
            umask 077
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 \
                -subj "/O=${org}/CN=${org} credential CA" \
                -addext "subjectAltName=URI:permguard://${org}" \
                -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
                -addext "keyUsage=critical,keyCertSign,cRLSign" \
                -addext "subjectKeyIdentifier=hash" \
                -keyout "${dir}/ca.key.tmp" -out "${dir}/ca.crt" 2>/dev/null
            mv "${dir}/ca.key.tmp" "${dir}/ca.key"
            # The SPIRE server's upstream root: a fixed root (`req1-iam-community.md` The bundle),
            # under which SPIRE signs its own intermediates.
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 \
                -subj "/O=${org}/CN=${org} SPIFFE root" \
                -addext "subjectAltName=URI:spiffe://${org}" \
                -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
                -addext "keyUsage=critical,keyCertSign,cRLSign" \
                -addext "subjectKeyIdentifier=hash" \
                -keyout "${dir}/spire-root.key" -out "${dir}/spire-root.crt" 2>/dev/null
        )
        log "the lab's authority made its CA and the SPIFFE root"
    fi
    install -m 0644 "${dir}/ca.crt" "${pki}/ca.crt"
    install -m 0644 "${dir}/spire-root.crt" "${lab}/spire/root.crt"
    # The SPIRE server reads it by the lab's group, which no other user of the lab holds.
    install -m 0640 "${dir}/spire-root.key" "${lab}/spire/root.key"
    # The bootstrap bundle (`req1-iam-community.md` The contract of an Authority Plane), of the
    # tenant `platform`: the lab's CA as the Identity Source `local` of type `administration`, the
    # identities of the Hosts and of each Plane, admitting it, every Control Plane, `default`
    # included, by the one prefix `control-planes` (D-019), whose permissions the administrator
    # gives at runtime, and the first administrator, a person of type
    # `administration` proved by its certificate, given `authority-admin`.
    {
        printf 'version: 1\ntenant: platform\nidentity_sources:\n  - name: local\n    type: administration\n    kind: x509\n'
        printf '    anchor:\n      pem: |\n'
        sed 's/^/        /' "${dir}/ca.crt"
        printf 'identities:\n'
        printf '  - { name: hosts, identifier: "%s/host/", sources: [ local ] }\n' "${partition}"
        printf '  - { name: control-planes, identifier: "%s/control-plane/", sources: [ local ] }\n' "${partition}"
        printf '  - { name: data-planes, identifier: "%s/data-plane/", sources: [ local ] }\n' "${partition}"
        # The shared Planes' exact identities; the prefix `control-planes` covers every Control
        # Plane, `default` included, and no Control Plane has an exact one.
        for plane in "authority-plane ${authority_plane}" "audit-plane ${audit_plane}" "inventory-plane ${inventory_plane}"; do
            printf '  - { name: %s, identifier: "%s", subject: "%s", sources: [ local ] }\n' \
                "${plane%% *}" "${plane#* }" "${plane#* }"
        done
        printf '  - name: administrator\n    type: administration\n    identifier: "%s"\n    subject: "%s"\n    sources: [ local ]\n' \
            "${administrator}" "${administrator}"
        printf '    permissions:\n      - resource: "%s"\n        assignments: [ "authority-admin@plane/authority" ]\n' \
            "${authority_plane}"
    } >"${pki}/bootstrap.yaml"
    chmod 0644 "${pki}/bootstrap.yaml"
    [ "${LAB_BACKEND:-files}" != postgresql-s3 ] || backend "${dir}"
    [ "${LAB_EGRESS:-0}" != 1 ] || egress "${dir}"
    touch "${pki}/ready"
    log "the lab's authority signs the requests under ${requests}"
    while :; do
        for csr in "${requests}"/*.csr; do
            [ -e "${csr}" ] || continue
            name="$(basename "${csr}" .csr)"
            [ -e "${requests}/${name}.crt" ] || [ ! -s "${requests}/${name}.san" ] ||
                [ ! -s "${requests}/${name}.eku" ] || {
                sign "${dir}" "${name}" &&
                    log "signed ${name}: $(cat "${requests}/${name}.san")"
            }
        done
        sleep 1
    done
}

# The `postgresql-s3` backend: the database's and the bucket's server certificates, by their DNS
# names, the database's password, the bucket's secret, the key-encryption key that seals a Host's
# keys there and the Host's own pseudonymisation key, one for every instance; and a bucket for each
# Host on the backend, the Control Plane's and the Authority Plane's.
backend() { # the authority's directory
    local out="${lab}/backend" server
    [ ! -f "${out}/kek" ] || return 0
    (
        umask 077
        mkdir -p "${out}" "${lab}/s3/permguard" "${lab}/s3/authority"
        for server in lab-postgres lab-s3; do
            openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=${org}/CN=${server}" \
                -keyout "${out}/${server}.key" -out "${requests}/${server}.csr" 2>/dev/null
            printf 'DNS:%s' "${server}" >"${requests}/${server}.san"
            printf 'serverAuth' >"${requests}/${server}.eku"
            sign "$1" "${server}"
            mv "${requests}/${server}.crt" "${out}/${server}.crt"
            rm -f "${requests}/${server}".*
        done
        head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"${out}/postgres-password"
        head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"${out}/s3-secret"
        head -c 32 /dev/urandom >"${out}/kek"
        head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"${out}/audit-pseudonym"
    )
    log "the lab's authority wrote the postgresql-s3 backend's certificates and secrets"
}

# Standard input in base64url, unpadded, as a JWK and a thumbprint write it.
b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }

# A key in `key` and a server certificate in `crt` for the DNS name `host`, signed by the CA whose
# files are in `dir`, as `sign` signs a request.
server_certificate() { # dir, host, key, crt
    local name="egress-$2"
    (
        umask 077
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=${org}/CN=$2" \
            -keyout "$3" -out "${requests}/${name}.csr" 2>/dev/null
    )
    printf 'DNS:%s' "$2" >"${requests}/${name}.san"
    printf 'serverAuth' >"${requests}/${name}.eku"
    sign "$1" "${name}"
    install -m 0644 "${requests}/${name}.crt" "$4"
    rm -f "${requests}/${name}".*
}

# The egress path (`docker-compose.lab.egress.yml`, `req4-egress-proxy-otlp-tls.md`): two issuers of
# JWTs, `idp.outside.test` beyond the forward proxy and `idp.inside.test` on the lab's side of it,
# both served over HTTPS under a CA of the issuers' own, not the lab's, which the Authority Plane
# trusts only as their sources' `tls.anchor` (`req3-oidc-private-issuers.md`). Each publishes a
# discovery document and a JWKS of one ES256 key, whose private half stays here; the outside one
# also answers as a second issuer, `…/by-name`, for the `resolve: proxy` phase. Beside them, the
# collector's certificate under the lab's CA, and the proxy's Basic credentials: the password the
# Authority Plane reads from its secret store, and the hash the proxy checks it against.
egress() { # the authority's directory
    local out="${lab}/egress" ca="$1/idp" entry idp host xy x y
    [ ! -f "${out}/ready" ] || return 0
    mkdir -p "${out}" "${ca}"
    if [ ! -s "${ca}/ca.key" ]; then
        (
            umask 077
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 90 \
                -subj "/O=${org}/CN=${org} issuers' CA" \
                -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
                -addext "keyUsage=critical,keyCertSign,cRLSign" \
                -addext "subjectKeyIdentifier=hash" \
                -keyout "${ca}/ca.key.tmp" -out "${ca}/ca.crt" 2>/dev/null
            mv "${ca}/ca.key.tmp" "${ca}/ca.key"
        )
    fi
    install -m 0644 "${ca}/ca.crt" "${out}/idp-ca.crt"
    for entry in "idp-outside idp.outside.test" "idp-inside idp.inside.test"; do
        idp="${entry%% *}"
        host="${entry#* }"
        mkdir -p "${out}/${idp}/www/.well-known"
        server_certificate "${ca}" "${host}" "${out}/${idp}/server.key" "${out}/${idp}/server.crt"
        (
            umask 077
            openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "${ca}/${idp}-signing.key"
        )
        # The public point of a P-256 key, the last 64 bytes of its DER: x, then y.
        xy="$(mktemp)"
        openssl pkey -in "${ca}/${idp}-signing.key" -pubout -outform DER | tail -c 64 >"${xy}"
        x="$(head -c 32 "${xy}" | b64url)"
        y="$(tail -c 32 "${xy}" | b64url)"
        rm -f "${xy}"
        printf '%s-1' "${idp}" >"${out}/${idp}/kid"
        jq -n --arg kid "${idp}-1" --arg x "${x}" --arg y "${y}" \
            '{keys: [{kty: "EC", crv: "P-256", kid: $kid, use: "sig", alg: "ES256", x: $x, y: $y}]}' \
            >"${out}/${idp}/www/jwks.json"
        # RFC 7638: what the Authority Plane shows each key it holds by.
        printf '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' "${x}" "${y}" |
            openssl dgst -sha256 -binary | b64url >"${out}/${idp}/thumbprint"
        jq -n --arg issuer "https://${host}" --arg jwks "https://${host}/jwks.json" \
            '{issuer: $issuer, jwks_uri: $jwks}' >"${out}/${idp}/www/.well-known/openid-configuration"
    done
    mkdir -p "${out}/idp-outside/www/by-name/.well-known"
    jq -n '{issuer: "https://idp.outside.test/by-name", jwks_uri: "https://idp.outside.test/jwks.json"}' \
        >"${out}/idp-outside/www/by-name/.well-known/openid-configuration"
    # The issuers' documents are read by nginx's own user.
    find "${out}" -type d -exec chmod 0755 {} +
    find "${out}" -path '*/www/*' -type f -exec chmod 0644 {} +
    server_certificate "$1" otel-collector "${out}/otel-collector.key" "${out}/otel-collector.crt"
    (
        umask 077
        head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' >"${out}/proxy-password"
    )
    # The proxy's user reads the hash by the lab's group.
    printf 'permguard:%s\n' "$(openssl passwd -apr1 -stdin <"${out}/proxy-password")" >"${out}/proxy.htpasswd"
    chmod 0640 "${out}/proxy.htpasswd"
    touch "${out}/ready"
    log "the lab's authority wrote the issuers' CA and documents, the collector's certificate and the proxy's credentials"
}

# A key and a certificate of the lab's authority for `name` in `dir`: the key made here, mode
# 0600, never leaving it; the request signed by the lab's authority with the subjectAltName `san`
# and the extended key usage `eku`. Kept while it is valid for a week more.
issue_own() { # dir, name, san, eku
    local dir="$1" name="$2" san="$3" eku="$4" id deadline
    if [ -s "${dir}/${name}.crt" ] &&
        openssl x509 -in "${dir}/${name}.crt" -noout -checkend 604800 >/dev/null 2>&1 &&
        [ "$(openssl x509 -in "${dir}/${name}.crt" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' ')" = \
            "$(tr -d ' ' <<<"${san}")" ]; then
        return 0
    fi
    mkdir -p "${dir}"
    chmod 0700 "${dir}"
    (
        umask 077
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=${org}/CN=${name}" \
            -keyout "${dir}/${name}.key" -out "${dir}/${name}.csr" 2>/dev/null
    )
    id="${LAB_HOST:-lab}-${name}-$(date +%s)-${RANDOM}"
    printf '%s' "${san}" >"${requests}/${id}.san"
    printf '%s' "${eku}" >"${requests}/${id}.eku"
    cp "${dir}/${name}.csr" "${requests}/${id}.csr.tmp"
    mv "${requests}/${id}.csr.tmp" "${requests}/${id}.csr"
    deadline=$((SECONDS + 120))
    until [ -s "${requests}/${id}.crt" ]; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the lab's authority did not sign ${name} (${san})"
        sleep 1
    done
    cp "${requests}/${id}.crt" "${dir}/${name}.crt"
    chmod 0644 "${dir}/${name}.crt"
    rm -f "${requests}/${id}".* "${dir}/${name}.csr"
}

# ---------------------------------------------------------------------------------------------
# serve
# ---------------------------------------------------------------------------------------------

# The spaces `host` runs besides its own, one per line: the credential's file name, the Plane's
# identifier and the DNS names its listeners answer to.
spaces_of() { # host
    case "$1" in
    platform-plane) echo "platform-plane ${platform_plane} DNS:platform-plane" ;;
    authority-plane) echo "authority-plane ${authority_plane} DNS:authority-plane" ;;
    audit-plane) echo "audit-plane ${audit_plane} DNS:audit-plane" ;;
    inventory-plane) echo "inventory-plane ${inventory_plane} DNS:inventory-plane" ;;
    control-plane)
        echo "control-plane ${control_plane} DNS:control-plane,DNS:control-plane-1,DNS:control-plane-2"
        ;;
    all-in-one)
        echo "platform-plane ${platform_plane} DNS:all-in-one-platform"
        echo "authority-plane ${authority_plane} DNS:all-in-one-authority"
        echo "audit-plane ${audit_plane} DNS:all-in-one-audit"
        echo "inventory-plane ${inventory_plane} DNS:all-in-one-inventory"
        echo "control-plane ${control_plane} DNS:all-in-one"
        echo "data-plane ${partition}/data-plane/all-in-one DNS:all-in-one"
        ;;
    *) echo "data-plane $(data_plane_of "$1") DNS:$1" ;;
    esac
}

# The Data Plane a lab service runs: `…/data-plane/<service>`.
data_plane_of() { printf '%s/data-plane/%s' "${partition}" "$1"; }

# The Host's id, made by `host identity provision` on its volume or in its database: kept beside
# the volume once read, since provisioning prints it only the first time. A second instance of a
# shared Host reads the one the first wrote under the lab's requests.
host_id() { # binary, config
    local kept=/var/lib/permguard/host_id shared="${requests}/hosts/${LAB_HOST}.host_id" made deadline
    if [ -s "${kept}" ]; then
        cat "${kept}"
        return
    fi
    if [ "${PERMGUARD_STORAGE_BACKEND:-files}" = postgresql-s3 ]; then
        made="$(permguard -o json host identity provision --if-missing --server-config "$2")" ||
            fail "${LAB_HOST}: the identity could not be made in the database"
    else
        made="$(permguard -o json host identity provision --if-missing --volume "${volume}")" ||
            fail "${LAB_HOST}: the identity could not be made on the volume"
    fi
    mkdir -p "$(dirname "${shared}")"
    if jq -er '.host_id' >/dev/null 2>&1 <<<"${made}"; then
        jq -r '.host_id' <<<"${made}" >"${kept}"
        cp "${kept}" "${shared}.tmp" && mv "${shared}.tmp" "${shared}"
    else
        deadline=$((SECONDS + 120))
        until [ -s "${shared}" ]; do
            [ "${SECONDS}" -lt "${deadline}" ] || fail "${LAB_HOST}: no instance said which Host it is"
            sleep 1
        done
        cp "${shared}" "${kept}"
    fi
    cat "${kept}"
}

# The listeners' environment of `host`: where clients reach the Data Plane's listener, by the
# service's name.
listener_env() {
    case "$1" in
    platform-plane | authority-plane | audit-plane | inventory-plane | control-plane* | all-in-one) ;;
    *)
        export "PERMGUARD_DATA_HTTP_PUBLIC_URL=https://$1:7443"
        export "PERMGUARD_DATA_GRPC_PUBLIC_URL=https://$1:7443"
        ;;
    esac
}

# The `postgresql-s3` backend's secrets the lab's authority wrote, installed as files of this
# instance, beside its configuration: the database's password, the bucket's secret, the KEK, and
# the Host's pseudonymisation key, the same in every instance, as one Secret mounted in each.
backend_secrets() {
    local secrets="${volume}/operations/secrets" name
    mkdir -p "${secrets}"
    chmod 0700 "${volume}" "${volume}/operations" "${secrets}"
    for name in postgres-password s3-secret kek audit-pseudonym; do
        install -m 0600 "${lab}/backend/${name}" "${secrets}/${name}"
    done
}

# The egress path's proxy password, installed in the Authority Plane's secret store before its
# first start reads it: `egress-proxy-password`, which its `password_ref` names.
egress_secret() {
    local secrets="${volume}/operations/secrets"
    install -d -m 0700 "${volume}/operations" "${secrets}"
    install -m 0600 "${lab}/egress/proxy-password" "${secrets}/egress-proxy-password"
}

# `import <binary> <config>`: the stopped Host's volume moved into the `postgresql-s3` backend its
# configuration names (iteration 03, WP-28.1), offline, between its last start on files and its
# first on the backend, as an operator runs it.
cmd_import() {
    local binary="$1" config="$2" host="${LAB_HOST:?the service name, LAB_HOST}" imported
    [ "${PERMGUARD_STORAGE_BACKEND:-files}" = postgresql-s3 ] ||
        fail "the import's configuration names no postgresql-s3 backend"
    listener_env "${host}"
    imported="$(permguard -o json migrate import --volume "${volume}" --server-config "${config}")" ||
        fail "${host}: the import of its volume failed"
    jq -e '.stores | length > 0' >/dev/null <<<"${imported}" || fail "${host}: the import said nothing"
    log "${host}: its volume imported into postgresql-s3, deployment $(jq -r '.deployment' <<<"${imported}"):" \
        "$(jq -r '[.stores[] | select(.records > 0) | "\(.store) \(.records)"] | join(", ")' <<<"${imported}")"
}

# `offline <binary> <config>`: what an operator does on the `postgresql-s3` backend with the Host
# stopped (iteration 03, WP-28.1): the trails copied out of the database and the bucket and checked
# by the server binary's own verification, then the decision store's cursor root rotated.
cmd_offline() {
    local binary="$1" config="$2" host="${LAB_HOST:?the service name, LAB_HOST}" copy copied rotated
    [ "${PERMGUARD_STORAGE_BACKEND:-files}" = postgresql-s3 ] ||
        fail "the offline commands' configuration names no postgresql-s3 backend"
    listener_env "${host}"
    copy="$(mktemp -d)/audit"
    copied="$(permguard -o json host audit copy --server-config "${config}" --out "${copy}")" ||
        fail "${host}: its trails were not copied"
    jq -e '.trails > 0' >/dev/null <<<"${copied}" || fail "${host}: no trail was copied: ${copied}"
    "${binary}" audit verify --directory "${copy}/trails" --keys "${copy}/host.operations.keys.json" >&2 ||
        fail "${host}: the trails copied out of postgresql-s3 do not verify"
    log "${host}: $(jq -r '.trails' <<<"${copied}") trails copied out of postgresql-s3 verify under its operations keys"
    rotated="$(permguard -o json evidence rotate-cursor-root --store decisions --server-config "${config}")" ||
        fail "${host}: the decision store's cursor root did not rotate"
    log "${host}: the decision store's cursor root rotated: $(jq -r '.rotated' <<<"${rotated}")"
}

# The bootstrap bundle, applied once, offline, every replica stopped (`req1-iam-community.md`
# Manage identities and permissions, `bootstrap`): the lab's CA as the source `local`, the
# identities of the Hosts and Planes, and the first administrator. The Authority Plane's space
# exists once it has started: it starts once, with no source and no identity, and stops, as an
# operator's first start of it does.
bootstrap_administrator() { # binary, config
    local marker=/var/lib/permguard/.lab-bootstrap where=(--server-config "$2") pid deadline
    [ ! -f "${marker}" ] || return 0
    [ "${PERMGUARD_STORAGE_BACKEND:-files}" = postgresql-s3 ] || where+=(--volume "${volume}")
    "$1" "$2" >/dev/null 2>&1 &
    pid=$!
    deadline=$((SECONDS + 120))
    until curl -fsS -o /dev/null http://localhost:5443/.well-known/server-configuration 2>/dev/null; do
        kill -0 "${pid}" 2>/dev/null || fail "${LAB_HOST}: the Authority Plane's first start failed"
        [ "${SECONDS}" -lt "${deadline}" ] || fail "${LAB_HOST}: the Authority Plane's first start never served"
        sleep 1
    done
    kill -TERM "${pid}"
    wait "${pid}" || true
    permguard -o json authority bootstrap "${where[@]}" --file "${pki}/bootstrap.yaml" >/dev/null ||
        fail "${LAB_HOST}: the bootstrap bundle was not applied"
    touch "${marker}"
    log "${LAB_HOST}: the bootstrap bundle applied: ${administrator}, proved by local"
}

# `serve <binary> <config>`: what a Pod's init containers and its server are, in one container.
# The claim moves forward on every start (TD-1); the Host's identity is made once; the Host and
# each of its Planes make their own key and get their certificate from the lab's authority; where
# the Authority Plane runs, its first administrator is bootstrapped before its first start.
cmd_serve() {
    local binary="$1" config="$2" host="${LAB_HOST:?the service name, LAB_HOST}" id name identifier dns
    local deadline=$((SECONDS + 120))
    until [ -s "${pki}/ready" ] || [ -f "${pki}/ready" ]; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the lab's authority is not ready"
        sleep 1
    done
    listener_env "${host}"
    if [ "${PERMGUARD_STORAGE_BACKEND:-files}" = postgresql-s3 ]; then
        backend_secrets
    else
        "${binary}" volume claim --volume "${volume}" --next --create
        # Before an import, the Host on files keeps its keys sealed under the key-encryption key
        # it keeps on the backend after it, and reads the backend's secrets as the import does.
        [ ! -d "${lab}/backend" ] || backend_secrets
    fi
    [ "${LAB_EGRESS:-0}" != 1 ] || egress_secret
    # The Operations API's server certificate, by the service's DNS name: a configuration names it,
    # so it is there before the configuration is read to make the identity.
    local names="DNS:${host}"
    [ "${host}" != control-plane ] || names="${names},DNS:control-plane-1,DNS:control-plane-2"
    issue_own "${credentials}" admin "${names}" serverAuth
    id="$(host_id "${binary}" "${config}")"
    if [ "${LAB_SPIFFE:-0}" = 1 ]; then
        serve_spiffe "${id}"
    else
        issue_own "${credentials}" host "URI:${partition}/host/${id}" clientAuth
        while read -r name identifier dns; do
            issue_own "${credentials}" "${name}" "URI:${identifier},${dns}" serverAuth,clientAuth
        done < <(spaces_of "${host}")
    fi
    log "${host}: the Host ${partition}/host/${id}, its Planes: $(spaces_of "${host}" | cut -d' ' -f2 | tr '\n' ' ')"
    case "${host}" in authority-plane | all-in-one) bootstrap_administrator "${binary}" "${config}" ;; esac
    # WP-28.7: the Control Plane's instances a member names besides its memberships' address, by
    # the Host they serve, which discovery states.
    if [ -n "${LAB_COORDINATOR_ENDPOINTS:-}" ]; then
        local coordinator
        coordinator="$(curl -fsS http://control-plane:5443/.well-known/server-configuration |
            jq -er '.host_id')" || fail "${host}: the Control Plane states no Host id"
        export "PERMGUARD_HOST_COORDINATOR_ENDPOINTS=${coordinator} ${LAB_COORDINATOR_ENDPOINTS}"
        log "${host}: reaches ${coordinator} at ${LAB_COORDINATOR_ENDPOINTS}"
    fi
    # The infrastructure's sources the Platform Plane names, when the profile names more than the
    # lab's CA (`LAB_INFRASTRUCTURE`, `name:kind` each): its configuration rendered with them.
    if [ -n "${LAB_INFRASTRUCTURE:-}" ]; then
        local rendered sources="" source
        rendered="/var/lib/permguard/$(basename "${config}")"
        for source in ${LAB_INFRASTRUCTURE}; do
            # A `\n` awk reads as the line's end.
            sources="${sources}      - { name: ${source%%:*}, kind: ${source##*:} }\n"
        done
        awk -v sources="${sources}" '
            /^    sources:$/ { print; printf "%s", sources; skip = 1; next }
            skip && /^      - / { next }
            { skip = 0; print }
        ' "${config}" >"${rendered}"
        config="${rendered}"
        log "${host}: the infrastructure's sources ${LAB_INFRASTRUCTURE}"
    fi
    # The server refuses a `PERMGUARD_` name it does not know; the lab's own are not prefixed.
    unset LAB_HOST LAB_DIR LAB_EXAMPLES LAB_TEMPLATES LAB_COORDINATOR_ENDPOINTS LAB_REQUESTS LAB_SPIFFE \
        LAB_INFRASTRUCTURE LAB_EGRESS
    exec "${binary}" "${config}"
}

# The SPIFFE profile's Host: no certificate of its own for the Host and the Data Plane, whose SVIDs
# the SPIRE agent gives; the Host's SPIFFE ID named once its identity is made, and both registered
# at the SPIRE server (`permguard-lab spire`) and mapped by the Authority Plane (`permguard-lab
# catalog`) before it starts. Its decision interface keeps a server certificate of the lab's
# authority.
serve_spiffe() { # host id
    local id="$1" deadline=$((SECONDS + 300))
    mkdir -p "${requests}/spiffe"
    printf '%s' "${id}" >"${requests}/spiffe/host_id.tmp"
    mv "${requests}/spiffe/host_id.tmp" "${requests}/spiffe/host_id"
    export "PERMGUARD_CREDENTIAL_SPIFFE_ID=${spiffe_partition}/host/${id}"
    issue_own "${credentials}" public "URI:$(data_plane_of "${LAB_HOST}"),DNS:${LAB_HOST}" serverAuth
    until [ -f "${requests}/spiffe/mapped" ]; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "${LAB_HOST}: its SVIDs were never registered and mapped"
        sleep 2
    done
}

# ---------------------------------------------------------------------------------------------
# spire
# ---------------------------------------------------------------------------------------------

# The SPIFFE profile's registrations, at the SPIRE server's admin socket: `token`, the agent's join
# token and the server's bundle, before the agent starts; `entries`, once the SPIFFE Host's identity
# is made, an entry for its own space and one for its Data Plane, each matched by the Unix user the
# Host runs as.
cmd_spire() {
    local agent="spiffe://${org}/agent/lab" out="${lab}/spire" deadline id
    deadline=$((SECONDS + 120))
    until spire-server healthcheck >/dev/null 2>&1; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the SPIRE server never became healthy"
        sleep 1
    done
    case "${1:?token or entries}" in
    token)
        # Read by the agent by the lab's group.
        (umask 027 && spire-server token generate -spiffeID "${agent}" -ttl 600 -output json |
            jq -er '.value' >"${out}/join-token")
        spire-server bundle show -format pem >"${out}/bundle.pem.tmp"
        mv "${out}/bundle.pem.tmp" "${out}/bundle.pem"
        log "the SPIRE agent's join token and the server's bundle are written"
        ;;
    entries)
        deadline=$((SECONDS + 600))
        until [ -s "${requests}/spiffe/host_id" ]; do
            [ "${SECONDS}" -lt "${deadline}" ] || fail "the SPIFFE Host never made its identity"
            sleep 2
        done
        id="$(cat "${requests}/spiffe/host_id")"
        for spiffe_id in "${spiffe_partition}/host/${id}" "${spiffe_partition}/data-plane/data-plane"; do
            if [ "$(spire-server entry show -spiffeID "${spiffe_id}" -output json | jq '.entries // [] | length')" = 0 ]; then
                spire-server entry create -parentID "${agent}" -spiffeID "${spiffe_id}" \
                    -selector "unix:uid:65532" -x509SVIDTTL 3600 >/dev/null
            fi
            log "registered ${spiffe_id}"
        done
        touch "${requests}/spiffe/registered"
        ;;
    *) fail "no spire step $1" ;;
    esac
}

# ---------------------------------------------------------------------------------------------
# the operator
# ---------------------------------------------------------------------------------------------

# The one lab profile among COMPOSE_PROFILES' comma-separated names: `observability` may stand beside
# it, a second lab profile may not.
profile_of() {
    local found="" name
    for name in ${1//,/ }; do
        case "${name}" in
        all-in-one | split-plane | multi-data-plane | multi-group | temporal-replicas)
            [ -z "${found}" ] || fail "two lab profiles at once: ${found} and ${name}"
            found="${name}"
            ;;
        esac
    done
    [ -n "${found}" ] ||
        fail "no lab profile in '${1}': start the lab with COMPOSE_PROFILES=<profile>, one of all-in-one, split-plane, multi-data-plane, multi-group, temporal-replicas"
    echo "${found}"
}

# The Host that runs the Control Plane in `profile`.
coordinator_of() {
    case "$1" in
    all-in-one) echo all-in-one ;;
    *) echo control-plane ;;
    esac
}

# The Data Planes of `profile`, each `<service>:<zone>`.
data_planes_of() {
    case "$1" in
    all-in-one) echo "all-in-one:acme" ;;
    split-plane) echo "data-plane:acme" ;;
    multi-data-plane) echo "data-plane-a:acme data-plane-b:acme" ;;
    multi-group) echo "data-plane-acme:acme data-plane-beta:beta" ;;
    temporal-replicas) echo "temporal-a:acme temporal-b:acme" ;;
    *) fail "no profile ${1}" ;;
    esac
}

# Every Host of `profile`, by service name.
hosts_of() {
    case "$1" in
    all-in-one) echo all-in-one ;;
    *) echo "platform-plane authority-plane audit-plane inventory-plane control-plane $(for entry in $(data_planes_of "$1"); do printf '%s ' "${entry%%:*}"; done)" ;;
    esac
}

# Where the decision interface of the Data Plane `service` runs answers.
dp_endpoint() { printf 'https://%s:7443' "$1"; }

# Where the partition's Platform Plane and the Control Plane answer: their own Hosts, or the
# all-in-one, under the names its Planes' certificates carry.
platform_address() { getent hosts platform-plane >/dev/null 2>&1 && echo platform-plane || echo all-in-one-platform; }
control_address() { getent hosts control-plane >/dev/null 2>&1 && echo control-plane || echo all-in-one; }

# The CLI with nothing but the lab's anchor and the partition's Platform Plane: every token is asked
# of the Authority Plane its document names, every Plane proved under the anchor, JSON out.
pg_base() {
    permguard -o json --tls-ca-file "${pki}/ca.crt" --platform "${platform_plane}" \
        --platform-endpoint "https://$(platform_address):11443" \
        --platform-anchor "${pki}/ca.crt" "$@"
}

# The operator: the lab's administrator, by its certificate, which the lab's authority signed for
# a key the lab's tools made.
pg() {
    pg_base --credential-cert "${state}/people/administrator.crt" \
        --credential-key "${state}/people/administrator.key" "$@"
}

# The administrator's certificate, once.
administrator_certificate() {
    issue_own "${state}/people" administrator "URI:${administrator}" clientAuth
}

# The Control Plane, as the administrator, at `control-plane` or the instance LAB_CP names.
cp_cli() {
    pg --control-plane "${control_plane}" --control-endpoint "https://${LAB_CP:-$(control_address)}:6443" "$@"
}

# A Host's id, as its discovery states it, and its identifier.
host_id_of() {
    curl -fsS "http://$1:5443/.well-known/server-configuration" | jq -er '.host_id'
}
host_identifier_of() { printf '%s/host/%s' "${partition}" "$(host_id_of "$1")"; }

# The Operations API of `host`, about the Host itself or one of its spaces.
on_host() { # host, command…
    local host="$1"
    shift
    pg --host-endpoint "https://${host}:5444" "$@" --host "$(host_identifier_of "${host}")"
}
on_space() { # host, space, command…
    local host="$1" space="$2"
    shift 2
    pg --host-endpoint "https://${host}:5444" "$@" --space "${space}"
}

# The space of the Control Plane, on the coordinator, and of `service`'s Data Plane.
on_control() { on_space "${LAB_COORDINATOR:-control-plane}" "${control_plane}" "$@"; }
on_data() { # service, command…
    local service="$1"
    shift
    on_space "${service}" "$(data_plane_of "${service}")" "$@"
}

# Waits until `host` answers discovery and its Operations API accepts connections.
wait_up() {
    local host="$1" deadline=$((SECONDS + ${2:-300}))
    until curl -fsS -o /dev/null "http://${host}:5443/.well-known/server-configuration" 2>/dev/null &&
        (: <"/dev/tcp/${host}/5444") 2>/dev/null; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "${host} did not come up"
        sleep 2
    done
}

# Waits until the Authority Plane answers the administrator.
wait_authority() {
    local deadline=$((SECONDS + 300)) answer
    until answer="$(pg authority whoami 2>&1)"; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the Authority Plane does not answer its administrator: ${answer}"
        sleep 3
    done
}

# Waits until the Control Plane answers the administrator, each of its instances when it runs two
# (`docker-compose.lab.replicas.yml`): one judges a token once it holds the Authority Plane's key
# set and status list, which it reads after it starts.
wait_control() {
    local deadline=$((SECONDS + 600)) answer instance instances=("$(control_address)")
    ! getent hosts control-plane-2 >/dev/null 2>&1 || instances=(control-plane-1 control-plane-2)
    for instance in "${instances[@]}"; do
        until answer="$(LAB_CP="${instance}" cp_cli zones list 2>&1)"; do
            [ "${SECONDS}" -lt "${deadline}" ] || fail "${instance} does not answer its administrator: ${answer}"
            sleep 3
        done
    done
}

# The type of the identity of `identifier` (`req1-iam-community.md` Tenants): none for a Host's or
# a Plane's; in the identity pool, `administration` for the lab's administrator and its platform
# application `lab-app`, `application` for every other person and workload, which work inside the
# tenant's zones only.
type_of() {
    case "$1" in
    "${administrator}" | "${lab_app}") echo administration ;;
    */identity-pool/*) echo application ;;
    *) echo "" ;;
    esac
}

# The name of the identity whose identifier is `identifier` itself, made first when the Authority
# Plane holds none (`req1-iam-community.md` Manage identities and permissions): exact, its subject
# its identifier, as the lab's CA writes it, or a prefix, `<kind>s`; admitting `source`, the lab's
# CA when left out; of the type `type_of` gives it. Every identity of the lab is of the tenant
# `platform`, the default of `--tenant`.
identity_of() { # identifier, [source, [subject]]
    local identifier="$1" source="${2:-local}" subject="${3:-$1}" name last type typed=()
    type="$(type_of "${identifier}")"
    [ -z "${type}" ] || typed=(--type "${type}")
    name="$(pg authority identities list --identifier "${identifier}" |
        jq -r --arg id "${identifier}" '[.[].identities[] | select(.identifier == $id) | .name][0] // empty')"
    if [ -z "${name}" ]; then
        last="${identifier%/}"
        last="${last##*/}"
        if [ "${identifier%/}" != "${identifier}" ]; then
            name="${last}s"
            pg authority identities create "${name}" ${typed[@]+"${typed[@]}"} --source "${source}" \
                --identifier "${identifier}" >/dev/null || fail "the identity ${identifier} was not made"
        else
            name="${last}"
            pg authority identities create "${name}" ${typed[@]+"${typed[@]}"} --source "${source}" \
                --subject "${subject}" >/dev/null || fail "the identity ${identifier} was not made"
        fi
    fi
    printf '%s' "${name}"
}

# Attaches each `<permission>@<selector>` toward `destination` to the identity of `identifier`,
# beside what it holds there: one assignment each.
give() { # identifier, destination, permission…
    local identifier="$1" resource="$2" name permission permissions=()
    shift 2
    name="$(identity_of "${identifier}")"
    for permission in "$@"; do permissions+=(--permission "${permission}"); done
    pg authority identities permissions attach "${name}" \
        --resource "${resource}" "${permissions[@]}" >/dev/null ||
        fail "${identifier} was not given $* toward ${resource}"
}

# The member permissions of the specification's Identities and permissions: every Host enrolls at
# the Audit and Inventory Planes and at the Control Plane; every Plane's space registers at the
# Audit Plane; the Control Planes, the Audit and the Inventory Plane report keys and read the
# revocations at the Authority Plane. And the administrator's own beyond the Authority Plane. The
# identities themselves came with the bootstrap bundle.
member_permissions() {
    local native="plane/control/tenant/platform/profile/native/*"
    give "${partition}/host/" "${control_plane}" "hosts.enroll@plane/control/*"
    give "${partition}/host/" "${audit_plane}" "host-member@plane/audit/*"
    give "${partition}/host/" "${inventory_plane}" "host-member@plane/inventory/*"
    give "${partition}/control-plane/" "${audit_plane}" "audit-member@plane/audit/*"
    give "${partition}/control-plane/" "${authority_plane}" "key-reporter@plane/authority"
    give "${partition}/data-plane/" "${audit_plane}" "audit-member@plane/audit/*"
    give "${authority_plane}" "${audit_plane}" "audit-member@plane/audit/*"
    give "${inventory_plane}" "${audit_plane}" "audit-member@plane/audit/*"
    give "${inventory_plane}" "${authority_plane}" "key-reporter@plane/authority"
    give "${audit_plane}" "${authority_plane}" "key-reporter@plane/authority"
    log "the member permissions: every Host, Control Plane, Data Plane and shared Plane"
    give "${administrator}" "${control_plane}" "zone-manager@plane/control/*" \
        "membership-manager@plane/control/tenant/platform/*" "operator@plane/control/tenant/platform/*" \
        "membership-manager@plane/data/tenant/platform/*" "operator@plane/data/tenant/platform/*" \
        "ledger-manager@${native}" "ledger-pusher@${native}" "evidence-reader@${native}"
    give "${administrator}" "${partition}/data-plane/" "operator@plane/data/*"
    give "${administrator}" "${partition}/host/" "operator@host"
    give "${administrator}" "${audit_plane}" "auditor@plane/audit/*"
    give "${administrator}" "${inventory_plane}" "inventory-reader@plane/inventory/*"
    log "the administrator: zones, ledgers, memberships, the Hosts, the audit and the inventory"
}

# The lab's two applications (TA-5), each proved by a certificate of the lab's CA, which Permguard
# never holds the key of: `lab-client`, a workload of type `application`; and `lab-app`, an
# application of the platform, of type `administration`. Their tokens are bound to their
# certificates.
applications() {
    issue_own "${state}/people" lab-client "URI:${lab_client}" clientAuth
    give "${lab_client}" "${partition}/data-plane/" \
        "evaluator@plane/data/tenant/platform/profile/native/*" \
        "event-producer@plane/data/tenant/platform/profile/native/*"
    issue_own "${state}/people" lab-app "URI:${lab_app}" clientAuth
    give "${lab_app}" "${partition}/data-plane/" "evaluator@plane/data/tenant/platform/profile/native/*"
    log "lab-client and lab-app, each by its certificate: decisions on every Data Plane"
}

zone_id() { cp_cli zones list | jq -er --arg name "$1" '.zones[] | select(.name == $name) | .id'; }
ledger_id() { cp_cli ledgers list --zone "$1" | jq -er --arg name "$2" '.ledgers[] | select(.name == $name) | .id'; }

# The Host identity a workspace pins its remote to: the coordinator's first fingerprint, which a
# rotation keeps (WP-42.3).
pinned_identity() { on_host "${LAB_COORDINATOR:-control-plane}" host identity show | jq -er '.first_fingerprint'; }

# A zone, a ledger in it, and an example's policies applied to it through a workspace whose remote
# names the Control Plane by its identifier.
ledger_with() {
    local zone="$1" ledger="$2" example="$3" languages="$4" workspace
    zone_id "${zone}" >/dev/null 2>&1 || cp_cli zones create "${zone}" >/dev/null
    ledger_id "${zone}" "${ledger}" >/dev/null 2>&1 || cp_cli ledgers create "${ledger}" --zone "${zone}" >/dev/null
    workspace="$(mktemp -d)"
    cp -R "${examples}/${example}/." "${workspace}"
    rm -rf "${workspace}/.permguard"
    if [ -f "${workspace}/manifest.yml" ]; then
        pg -w "${workspace}" init >/dev/null
    else
        pg -w "${workspace}" init "${ledger}" --language "${languages}" >/dev/null
    fi
    pg -w "${workspace}" remote add origin "${control_plane}" \
        --url "https://${LAB_CP:-$(control_address)}:6443" --identity "$(pinned_identity)" >/dev/null
    pg -w "${workspace}" checkout "origin/tenants/platform/profile/native/zones/${zone}/ledgers/${ledger}" >/dev/null
    pg -w "${workspace}" apply -m "the lab's ${example} policies" >/dev/null
    rm -rf "${workspace}"
    log "${zone}/${ledger}: the ${example} policies are applied"
}

# The temporal replicas' one static file, rendered once the ledger they import exists: the
# subscription names it by id, which only the catalog knows.
render_temporal() {
    local zone ledger
    zone="$(zone_id acme)"
    ledger="$(ledger_id acme agent-governance)"
    sed -e "s/@ZONE_ID@/${zone}/" -e "s/@LEDGER_ID@/${ledger}/" \
        "${templates}/data-plane-temporal.yml" >"${state}/data-plane-temporal.yml.tmp"
    mv "${state}/data-plane-temporal.yml.tmp" "${state}/data-plane-temporal.yml"
    log "the temporal replicas' configuration names ${zone}/${ledger}"
}

# Each Data Plane's own exact identity (`req1-iam-community.md` Identities and permissions, One
# cluster): toward its one Control Plane `data-plane-member` on its zone's two membership
# selectors, and toward the Audit Plane `audit-member`, which the longest match keeps. On the
# SPIFFE path, the Data Plane its SVID proves admits `local-spire`, its subject the SPIFFE ID.
data_plane_rows() { # profile
    local entry service zone id
    [ "$1" != all-in-one ] || return 0
    for entry in $(data_planes_of "$1"); do
        service="${entry%%:*}"
        zone="$(zone_id "${entry##*:}")"
        id="$(data_plane_of "${service}")"
        give "${id}" "${control_plane}" \
            "data-plane-member@plane/control/tenant/platform/profile/native/zone/${zone}/*" \
            "data-plane-member@plane/data/tenant/platform/profile/native/zone/${zone}/*"
        give "${id}" "${audit_plane}" "audit-member@plane/audit/*"
        log "${id}: data-plane-member on zone ${entry##*:} toward ${control_plane}"
    done
}

# The SPIFFE profile's Identity Source at the Authority Plane, `local-spire`: the SPIRE server's
# fixed root and the rule that maps a SPIFFE ID to its identifier. The Platform Plane names it
# beside `local` among the infrastructure's sources; the Hosts' identity admits it, and the Data
# Plane its SVID proves is an identity of its own admitting it alone, so `local` keeps every other.
spiffe_source() {
    local id deadline=$((SECONDS + 600)) file="${state}/local-spire.yml"
    until [ -f "${requests}/spiffe/registered" ]; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the SPIFFE Host's SVIDs were never registered"
        sleep 2
    done
    id="$(cat "${requests}/spiffe/host_id")"
    cp "${lab}/spire/root.crt" "${state}/spire-root.crt"
    cat >"${file}" <<EOF
name: local-spire
kind: spiffe
trust_domain: ${org}
anchor: { file: ./spire-root.crt }
map:
  - spiffe: spiffe://${org}/global/{region}/platform/{kind}/{name}
    permguard: permguard://${org}/global/{region}/platform/{kind}/{name}
EOF
    pg authority identity-sources get local-spire --type administration >/dev/null 2>&1 ||
        pg authority identity-sources create --file "${file}" --type administration >/dev/null ||
        fail "local-spire was not created"
    pg authority identities update hosts --source local --source local-spire >/dev/null ||
        fail "the Hosts' identity does not admit local-spire"
    identity_of "$(data_plane_of data-plane)" local-spire \
        "${spiffe_partition}/data-plane/data-plane" >/dev/null
    touch "${requests}/spiffe/mapped"
    log "local-spire proves ${partition}/host/${id} and $(data_plane_of data-plane) by their SVIDs"
}

# One `oidc` Identity Source of type `application` of the egress path, `name`, whose issuer is
# `issuer`: its JWKS read from the issuer's discovery document under the issuers' CA alone, its
# `tls.anchor`; `jwks.max_age` of ten minutes, so the fetcher reads it again every five minutes,
# its shortest wait (`MIN_JWKS_REFRESH`), and the last one read still serves five more. Its create
# reads the JWKS once, which must have answered: the answer, kept under the lab's state, says why
# it did not.
oidc_source() { # name, issuer
    local name="$1" issuer="$2" file="${state}/$1.yml" answer
    cp "${lab}/egress/idp-ca.crt" "${state}/idp-ca.crt"
    cat >"${file}" <<EOF
name: ${name}
kind: oidc
issuer: ${issuer}
audience: https://authority-plane:8443/authority/v1/token
jwks: { max_age: 10m }
algorithms: [ ES256 ]
tls:
  anchor: { file: ./idp-ca.crt }
map:
  - subject: "{name}"
    permguard: ${pool}/workload/{name}
EOF
    if ! pg authority identity-sources get "${name}" --type application >/dev/null 2>&1; then
        answer="$(pg authority identity-sources create --file "${file}" --type application)" ||
            fail "${name} was not created"
        printf '%s\n' "${answer}" >"${state}/${name}-created.json"
        jq -e '.["jwks"] | .fresh and (.keys | length) == 1' >/dev/null <<<"${answer}" ||
            fail "${name}: its JWKS was not read at its create: $(jq -c '.["jwks"]' <<<"${answer}")"
    fi
    log "${name}: the issuer ${issuer}, its JWKS read at its create"
}

# The egress path's two sources, once the proxy and both issuers serve: `outside-idp`, beyond the
# proxy, and `inside-idp`, which `bypass` reaches directly.
egress_sources() {
    local deadline=$((SECONDS + 120))
    until (: <"/dev/tcp/egress-proxy/3128") 2>/dev/null; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the egress proxy does not accept connections"
        sleep 2
    done
    oidc_source outside-idp https://idp.outside.test
    oidc_source inside-idp https://idp.inside.test
}

# `permissions`, once the Authority Plane serves, before any other Host starts: the
# administrator's certificate, the member permissions every Host and Plane enrolls and registers
# under, the administrator's own, and the lab's applications.
cmd_permissions() {
    mkdir -p "${state}/people"
    administrator_certificate
    wait_authority
    once member-permissions member_permissions
    once applications applications
}

# `catalog`, once the Control Plane serves: the zones, the ledgers and their policies, each Data
# Plane's own identity, and, on the SPIFFE path, the Identity Source that maps its SVIDs; on the
# egress path, the two `oidc` sources whose issuers lie beyond the proxy and past it.
cmd_catalog() {
    local profile
    profile="$(profile_of "${1:-}")"
    export LAB_COORDINATOR
    LAB_COORDINATOR="$(coordinator_of "${profile}")"
    [ "${LAB_SPIFFE:-0}" != 1 ] || once spiffe-source spiffe_source
    [ "${LAB_EGRESS:-0}" != 1 ] || once egress-sources egress_sources
    wait_up "${LAB_COORDINATOR}"
    wait_control
    case "${profile}" in
    temporal-replicas)
        once "ledger-acme-agent-governance" ledger_with acme agent-governance dogwood-session-access dogwood
        render_temporal
        ;;
    multi-group)
        once "ledger-acme-main" ledger_with acme main basics cedar,rego
        once "ledger-beta-main" ledger_with beta main basics cedar,rego
        ;;
    *)
        once "ledger-acme-main" ledger_with acme main basics cedar,rego
        ;;
    esac
    once data-plane-rows data_plane_rows "${profile}"
}

# ---------------------------------------------------------------------------------------------
# enroll
# ---------------------------------------------------------------------------------------------

# One membership task, as a grant gives it.
task() { # id, type, provider role, consumer role, selector, resource type
    jq -nc --arg id "$1" --arg type "$2" --arg provider "$3" --arg consumer "$4" \
        --arg selector "$5" --arg resource "$6" \
        '{version: 1, task_id: $id, type: $type, provider_role: $provider, consumer_role: $consumer,
          selector: $selector, resource_types: [$resource], required: true,
          limits: {max_body_bytes: 1048576, max_concurrency: 4, max_rate_per_minute: 600,
                   max_batch_records: 1000, retention_seconds: 86400},
          assurance_requirements: []}'
}

# The members the Control Plane holds for `identifier`, active.
active_members() { # identifier
    on_control host members list |
        jq --arg id "$1" '[.members[] | select(.member.identifier == $id and .status == "active")] | length'
}

# A grant at the Control Plane for `member`'s exact identifier, its `selector` and `tasks`, approved
# automatically for one instance; the member's Host joins by itself, at start (`req1-iam-community.md`
# Memberships: once per prefix, no invitation, no pin).
grant() { # member identifier, selector, tasks
    local identifier="$1" selector="$2" tasks="$3" file
    if on_control host members grants list |
        jq -e --arg prefix "${identifier}" --arg selector "${selector}" \
            '.grants | any(.prefix == $prefix and .selector == $selector and .status == "active")' >/dev/null; then
        log "${identifier}: already granted ${selector}"
        return
    fi
    file="$(mktemp)"
    printf '%s\n' "${tasks}" >"${file}"
    on_control host members grants create --prefix "${identifier}" --selector "${selector}" \
        --tasks "${file}" --approval automatic --auto-approve-limit 2 --expires 2099-01-01T00:00:00Z \
        --min-assurance development >/dev/null || fail "${identifier}: no grant for ${selector}"
    rm -f "${file}"
    log "${identifier}: granted ${selector}"
}

# A Data Plane's two grants: the policy it mirrors is in the Control Plane's tree; the zone's keys
# it is given, its pseudonyms and its ledger's decision commitments, and the evidence it ships, in
# its own; a membership's tasks stay inside one Plane's tree.
grant_data_plane() { # service, zone, temporal
    local identifier zone ledger control data shipped
    identifier="$(data_plane_of "$1")"
    zone="$(zone_id "$2")"
    ledger="$(ledger_id "$2" "$([ "$3" = temporal ] && echo agent-governance || echo main)")"
    control="plane/control/tenant/platform/profile/native/zone/${zone}/*"
    data="plane/data/tenant/platform/profile/native/zone/${zone}/*"
    grant "${identifier}" "${control}" "[$(task policy-mirror policy.mirror coordinator member "${control}" policy)]"
    shipped="$(task zone-pseudonyms zone.secrets coordinator member "${data}" audit.pseudonym)"
    shipped="${shipped},$(task ledger-tags zone.secrets coordinator member \
        "plane/data/tenant/platform/profile/native/zone/${zone}/ledger/${ledger}" decision.commitment)"
    shipped="${shipped},$(task decisions-ship decisions.ship member coordinator "${data}" decision)"
    if [ "$3" = temporal ]; then
        shipped="${shipped},$(task events-ship events.ship member coordinator "${data}" event)"
        shipped="${shipped},$(task events-import events.import coordinator member "${data}" event)"
    fi
    grant "${identifier}" "${data}" "[${shipped}]"
}

cmd_enroll() {
    local profile temporal=none entry deadline service
    profile="$(profile_of "${1:-}")"
    export LAB_COORDINATOR
    LAB_COORDINATOR="$(coordinator_of "${profile}")"
    [ "${profile}" = all-in-one ] && {
        log "the all-in-one serves its own catalog: nothing to enroll"
        return
    }
    [ "${profile}" = temporal-replicas ] && temporal=temporal
    for entry in $(data_planes_of "${profile}"); do
        grant_data_plane "${entry%%:*}" "${entry##*:}" "${temporal}"
    done
    for entry in $(data_planes_of "${profile}"); do
        service="${entry%%:*}"
        deadline=$((SECONDS + 300))
        until [ "$(active_members "$(data_plane_of "${service}")")" -ge 2 ]; do
            [ "${SECONDS}" -lt "${deadline}" ] || fail "${service} did not join its Control Plane"
            sleep 3
        done
        log "$(data_plane_of "${service}"): joined at start, two memberships active"
    done
}

# ---------------------------------------------------------------------------------------------
# assert
# ---------------------------------------------------------------------------------------------

# A token of lab-client for the Data Plane of `service`, asked at the Authority Plane the Platform
# Plane names with its certificate, bound to it, and kept five minutes: prints its file. A token
# names one destination, and travels beside the certificate it is bound to.
token_for() { # service
    local dir="${state}/tokens" file
    file="${dir}/lab-client-$1.jwt"
    if [ -f "${file}" ] && [ -z "$(find "${file}" -mmin +5)" ]; then
        echo "${file}"
        return
    fi
    mkdir -p "${dir}"
    chmod 0700 "${dir}"
    rm -f "${file}"
    as_lab_client authority token --resource "$(dp_identifier "$1")" --out "${file}" >/dev/null ||
        fail "the Authority Plane issued lab-client no token for $1"
    echo "${file}"
}

# The CLI as lab-client, by its certificate.
as_lab_client() {
    pg_base --credential-cert "${state}/people/lab-client.crt" \
        --credential-key "${state}/people/lab-client.key" "$@"
}

# The Data Plane's identifier of a lab service.
dp_identifier() { data_plane_of "$1"; }

# A decision from the Data Plane of `service` on `zone/ledger` for one of the `basics` example's
# requests: the CLI's answer, whatever it is. `token` is a token file of lab-client's, given with
# the certificate it is bound to, `app` for lab-app's certificate, `none` for no credential;
# lab-client's token when left out.
decide() { # service, zone, ledger, request, [token]
    local service="$1" zone="$2" ledger="$3" request="$4" token="${5:-}" credential=()
    case "${token}" in
    "") token="$(token_for "${service}")" ;;
    none) ;;
    app) credential=(--credential-cert "${state}/people/lab-app.crt" --credential-key "${state}/people/lab-app.key") ;;
    esac
    case "${token}" in
    "" | none | app) ;;
    *)
        credential=(--token-file "${token}" --credential-cert "${state}/people/lab-client.crt"
            --credential-key "${state}/people/lab-client.key")
        ;;
    esac
    pg_base ${credential[@]+"${credential[@]}"} --data-plane "$(dp_identifier "${service}")" \
        --data-endpoint "$(dp_endpoint "${service}")" check --ignore-workspace \
        -f "${examples}/basics/requests/${request}" --zone "${zone}" --ledger "${ledger}" 2>&1 || true
}

# Waits until `service` serves `zone/ledger`: its mirror verified and loaded the ledger.
wait_serving() {
    local service="$1" zone="$2" ledger="$3" deadline=$((SECONDS + ${4:-240})) answer
    while :; do
        answer="$(decide "${service}" "${zone}" "${ledger}" permit.json)"
        jq -e '.evaluated == true' >/dev/null 2>&1 <<<"${answer}" && return
        [ "${SECONDS}" -lt "${deadline}" ] || fail "${service} does not serve ${zone}/${ledger}: ${answer}"
        sleep 3
    done
}

# `service` answers `request` on `zone/ledger` with `expected` (true or false); prints the id.
expect_decision() { # service, zone, ledger, request, expected, [token]
    local answer
    answer="$(decide "$1" "$2" "$3" "$4" "${6:-}")"
    jq -e --argjson expected "$5" '.evaluated == true and .decision == $expected' >/dev/null <<<"${answer}" ||
        fail "$1: $2/$3 $4 is not $5: ${answer}"
    jq -er '.id' <<<"${answer}"
}

# `service` decides nothing on `zone/ledger`, a ledger its memberships do not cover: it refuses,
# whatever the code. Prints the code.
expect_not_served() {
    local answer
    answer="$(decide "$1" "$2" "$3" permit.json)"
    jq -e '.evaluated != true and (.code | type == "string")' >/dev/null 2>&1 <<<"${answer}" ||
        fail "$1 answered for $2/$3, which its memberships do not cover: ${answer}"
    jq -r '.code' <<<"${answer}"
}

# The resource of `zone/ledger`'s decision stream: what both ends of `decisions.ship` name it by.
decisions_resource() {
    printf 'plane/data/tenant/platform/profile/native/zone/%s/ledger/%s' "$(zone_id "$1")" "$(ledger_id "$1" "$2")"
}

# A Host's id as the streams name a producer: the UUID's hex, without its dashes.
producer_of() { host_id_of "$1" | tr -d '-'; }

# The frontier of the decision stream `resource` at the Data Plane of `service`.
frontier() { # service, resource
    on_data "$1" host streams frontier data decisions --resource "$2"
}

# Waits until every run `service` wrote on `resource` is sealed and acknowledged through its last
# record: nothing it recorded is left on it unshipped. Prints the records it holds.
wait_shipped() {
    local service="$1" resource="$2" deadline=$((SECONDS + ${3:-240})) answer
    while :; do
        answer="$(frontier "${service}" "${resource}")"
        if jq -e '[.producer[] | select(.last_seq > 0)] | length > 0 and
                  all(.sealed == .last_seq and .acknowledged == .last_seq)' >/dev/null <<<"${answer}"; then
            jq '[.producer[].last_seq] | add' <<<"${answer}"
            return
        fi
        [ "${SECONDS}" -lt "${deadline}" ] || fail "${service} still holds unshipped records: ${answer}"
        sleep 5
    done
}

# What the Control Plane acknowledged of the runs `service` produced on `resource`, as the producer
# holds its acknowledgements: a token toward a Control Plane carries no read of a Data Plane's
# streams there (`req1-iam-community.md` Identities and permissions, Effective details).
held_from() { # service, resource
    frontier "$1" "$2" | jq '[.producer[].acknowledged] | add // 0'
}

# The records `service` produced on `resource`, every run of it.
recorded_on() { frontier "$1" "$2" | jq '[.producer[].last_seq] | add // 0'; }

now_ms() { date +%s%3N; }

# The key set `suffix` of `host` (`<plane_id>.data.attest`, `host.operations`): its name. The
# key sets are the Host's custody, read and rotated under its own token.
ring_of() { # host, suffix
    on_host "$1" host keys list | jq -er --arg suffix "$2" '[.rings[].ring | select(endswith($suffix))][0]'
}
ring_epoch() { # host, suffix
    on_host "$1" host keys show "$(ring_of "$1" "$2")" | jq -er '.epoch'
}

# The payload of the token in `file`, read without verifying.
payload_of() {
    cut -d. -f2 "$1" | tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' | base64 -d 2>/dev/null
}

# The `jti` and `kid` of a token, read without verifying.
jti_of() {
    cut -d. -f2 "$1" | tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' |
        base64 -d 2>/dev/null | jq -er '.jti'
}
kid_of() {
    cut -d. -f1 <<<"$1" | tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' |
        base64 -d 2>/dev/null | jq -r '.kid' 2>/dev/null || true
}

cmd_assert() {
    local profile="${1:?the profile}" phase="${2:-}"
    export LAB_COORDINATOR
    LAB_COORDINATOR="$(coordinator_of "${profile}")"
    case "${profile}:${phase}" in
    *:e2e | *:) assert_e2e "${profile}" ;;
    all-in-one:rotation) assert_all_in_one_rotation ;;
    all-in-one:authority) assert_authority all-in-one ;;
    all-in-one:freshness) assert_freshness all-in-one acme main ;;
    all-in-one:tail-wait) assert_tail_wait all-in-one ;;
    split-plane:spiffe) assert_spiffe ;;
    split-plane:egress) assert_egress ;;
    split-plane:egress-proxy-stopped) assert_egress_proxy_stopped ;;
    split-plane:egress-resolve-proxy) assert_egress_resolve_proxy ;;
    split-plane:before-import | split-plane:imported) assert_import "${phase}" ;;
    split-plane:replicas) assert_replicas ;;
    split-plane:drill-*)
        phase="${phase#drill-}"
        "drill_${phase//-/_}"
        ;;
    split-plane:backup | split-plane:restore | split-plane:fence | split-plane:restored) drill_restore "${phase}" ;;
    multi-data-plane:tokens) assert_tokens ;;
    multi-data-plane:latency) assert_latency ;;
    multi-data-plane:freshness) assert_freshness data-plane-a acme main ;;
    multi-data-plane:rotation) assert_tokens_rotation ;;
    multi-data-plane:offline) assert_tokens_offline ;;
    multi-data-plane:ship-*)
        phase="${phase#ship-}"
        "ship_${phase//-/_}"
        ;;
    multi-group:groups) assert_multi_group ;;
    temporal-replicas:converge | temporal-replicas:failover) assert_temporal "${phase}" ;;
    *) fail "no phase ${phase} of ${profile}" ;;
    esac
    printf '\nproved: %s%s\n' "${profile}" "${phase:+ (${phase})}"
}

# The end to end every profile proves (`req1-iam-community.md` CL Elsewhere, Lab): each Plane
# proved by its identifier, who the operator and the applications are, the grants and the joins,
# the Audit Plane hearing every Host with nothing quarantined, the Inventory Plane seeing each, the
# decisions answered by the tokens of the Authority Plane and read back at the Control Plane.
assert_e2e() {
    local profile="$1" entry service zone host answer
    local services=() hosts
    for entry in $(data_planes_of "${profile}"); do services+=("${entry%%:*}"); done
    hosts="$(hosts_of "${profile}")"

    step "${profile}: the Platform Plane names the partition's Planes, each proved by its identifier"
    pg platform show | jq -e --arg a "${authority_plane}" --arg u "${audit_plane}" --arg i "${inventory_plane}" \
        '.authority.identifier == $a and .audit.identifier == $u and .inventory.identifier == $i' >/dev/null ||
        fail "the Platform Plane does not name the lab's Authority, Audit and Inventory Planes"
    for service in "${services[@]}"; do
        # Its status is the Planes' readiness, which a Data Plane holds back until its mirrors are
        # in: what is proved here is who answers.
        answer="$(pg --control-plane "${control_plane}" --control-endpoint "https://$(control_address):6443" \
            --data-plane "$(dp_identifier "${service}")" --data-endpoint "$(dp_endpoint "${service}")" inspect)" || true
        printf '%s\n' "${answer}" >"${state}/inspect-${service}.json"
        for identifier in "${platform_plane}" "${control_plane}" "$(dp_identifier "${service}")"; do
            jq -e --arg id "${identifier}" '[.planes[] | select(.proves == $id)] | length == 1' >/dev/null <<<"${answer}" ||
                fail "inspect does not report ${identifier} proved: ${answer}"
        done
    done
    log "inspect proves the Platform, Control and Data Planes by their identifiers; the Authority, Audit and Inventory Planes are proved by each command below before it sends anything"

    step "${profile}: who the operator and the applications are"
    pg authority whoami | jq -e --arg sub "${administrator}" '.subject == $sub' >/dev/null ||
        fail "whoami does not name the administrator"
    # An application holds no permission at the Authority Plane: it is named by the token it is
    # issued, bound to its certificate.
    local claims
    mkdir -p "${state}/tokens"
    chmod 0700 "${state}/tokens"
    as_lab_client authority token \
        --resource "$(dp_identifier "${services[0]}")" --out "${state}/tokens/whoami-client.jwt" >/dev/null ||
        fail "lab-client gets no token"
    claims="$(payload_of "${state}/tokens/whoami-client.jwt")"
    jq -e --arg sub "${lab_client}" '.sub == $sub and .permguard_tenant == {"id": "platform", "type": "application"} and .permguard_identity_source.name == "local" and (.cnf | length == 1)' \
        >/dev/null <<<"${claims}" || fail "lab-client's token does not name it, bound to its certificate: ${claims}"
    pg_base --credential-cert "${state}/people/lab-app.crt" --credential-key "${state}/people/lab-app.key" \
        authority token --resource "$(dp_identifier "${services[0]}")" --out "${state}/tokens/whoami-app.jwt" >/dev/null ||
        fail "lab-app gets no token"
    claims="$(payload_of "${state}/tokens/whoami-app.jwt")"
    jq -e --arg sub "${lab_app}" '.sub == $sub and .permguard_tenant == {"id": "platform", "type": "administration"} and .permguard_identity_source.name == "local" and (.cnf | length == 1)' \
        >/dev/null <<<"${claims}" || fail "lab-app's token does not name it, bound to its certificate: ${claims}"
    rm -f "${state}/tokens/whoami-client.jwt" "${state}/tokens/whoami-app.jwt"
    log "the administrator by its certificate (whoami); lab-client and lab-app each by its certificate, its token bound to it"

    if [ "${profile}" != all-in-one ]; then
        step "${profile}: each Data Plane granted by its exact identifier, joined at start"
        for service in "${services[@]}"; do
            [ "$(active_members "$(dp_identifier "${service}")")" -ge 2 ] ||
                fail "$(dp_identifier "${service}") holds no two active memberships"
            on_control host members grants list |
                jq -e --arg prefix "$(dp_identifier "${service}")" \
                    '[.grants[] | select(.prefix == $prefix and .status == "active")] | length == 2' >/dev/null ||
                fail "$(dp_identifier "${service}") is not granted twice by its exact identifier"
        done
        log "every Data Plane: two grants by its exact identifier, two memberships active"
    fi

    step "${profile}: decisions by the Authority Plane's tokens, on every Data Plane"
    for entry in $(data_planes_of "${profile}"); do
        service="${entry%%:*}"
        zone="${entry##*:}"
        [ "${profile}" != temporal-replicas ] || continue
        wait_serving "${service}" "${zone}" main
        expect_decision "${service}" "${zone}" main permit.json true >/dev/null
        expect_decision "${service}" "${zone}" main deny.json false >/dev/null
        expect_decision "${service}" "${zone}" main permit.json true app >/dev/null
        answer="$(decide "${service}" "${zone}" main permit.json none)"
        jq -e '.evaluated == true' >/dev/null 2>&1 <<<"${answer}" &&
            fail "${service} decided with no credential: ${answer}"
        log "${service}: a permit and a deny with lab-client's token, a permit with lab-app's; none without"
    done
    if [ "${profile}" = temporal-replicas ]; then
        assert_temporal converge
    fi

    if [ "${profile}" != temporal-replicas ]; then
        step "${profile}: the decisions, read back at the Control Plane"
        for entry in $(data_planes_of "${profile}"); do
            service="${entry%%:*}"
            zone="${entry##*:}"
            wait_shipped "${service}" "$(decisions_resource "${zone}" main)" >/dev/null
            answer="$(cp_cli decisions list --zone "${zone}" --ledger main)"
            jq -e '[.records[]? // .decisions[]?] | length > 0' >/dev/null <<<"${answer}" ||
                fail "the Control Plane holds no decision of ${zone}/main: ${answer}"
        done
        log "every Data Plane's decisions are held by the Control Plane, and read there"
    fi

    step "${profile}: every Host ships its trails to the Audit Plane, nothing quarantined"
    local deadline=$((SECONDS + 300))
    while :; do
        answer="$(pg audit hosts)"
        local missing=""
        for host in ${hosts}; do
            jq -e --arg id "$(host_id_of "${host}")" \
                '[.hosts[] | select(.host_id == $id and .state == "live")] | length == 1' >/dev/null <<<"${answer}" ||
                missing="${missing} ${host}"
        done
        [ -n "${missing}" ] || break
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the Audit Plane does not hear${missing} live: ${answer}"
        sleep 5
    done
    jq -e '[.hosts[] | (.gaps | length) + (.forks | length)] | add == 0' >/dev/null <<<"${answer}" ||
        fail "the Audit Plane reports a gap or a fork: ${answer}"
    printf '%s\n' "${answer}" >"${state}/audit-hosts.json"
    local quarantined
    quarantined="$(curl -fsS "http://$([ "${profile}" = all-in-one ] && echo all-in-one || echo audit-plane):5443/metrics" |
        awk '$1 == "permguard_audit_quarantine_bytes" { print $2 }')"
    [ "${quarantined:-missing}" = 0 ] || fail "the Audit Plane's quarantine holds ${quarantined:-no metric} bytes"
    log "the Audit Plane hears every Host live: no gap, no fork, nothing quarantined (permguard_audit_quarantine_bytes 0)"

    step "${profile}: the Inventory Plane sees every Host and every space"
    deadline=$((SECONDS + 300))
    while :; do
        answer="$(pg inventory show)"
        missing=""
        for host in ${hosts}; do
            jq -e --arg id "$(host_id_of "${host}")" '[.. | strings] | index($id) != null' >/dev/null <<<"${answer}" ||
                missing="${missing} ${host}"
        done
        for service in "${services[@]}"; do
            jq -e --arg id "$(dp_identifier "${service}")" '[.. | strings] | index($id) != null' >/dev/null <<<"${answer}" ||
                missing="${missing} $(dp_identifier "${service}")"
        done
        [ -n "${missing}" ] || break
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the Inventory Plane does not show${missing}: ${answer}"
        sleep 5
    done
    printf '%s\n' "${answer}" >"${state}/inventory.json"
    log "the Inventory Plane shows every Host and the Data Planes they run"
}

# ---------------------------------------------------------------------------------------------
# all-in-one phases
# ---------------------------------------------------------------------------------------------

# Across key rotations (BUG-0195): the keys replaced every two minutes
# (`docker-compose.lab.rotation.yml`), a decision every round is sealed and acknowledged by the
# Host's own Control Plane within its bound, and the Host never reports `degraded: shipping`. The
# Data Plane's `attest` set must rise by three epochs: three keys prepublished, and so activated.
assert_all_in_one_rotation() {
    local minutes="${LAB_ROTATION_MINUTES:-8}" resource first epoch deadline
    step "all-in-one: decisions across key rotations, ${minutes} minutes"
    wait_serving all-in-one acme main
    resource="$(decisions_resource acme main)"
    first="$(ring_epoch all-in-one .data.attest)"
    deadline=$((SECONDS + minutes * 60))
    while [ "${SECONDS}" -lt "${deadline}" ]; do
        expect_decision all-in-one acme main permit.json true >/dev/null
        wait_shipped all-in-one "${resource}" 120 >/dev/null
        on_host all-in-one host status |
            jq -e '[.degraded[]? | select(.capability == "shipping")] | length == 0' >/dev/null ||
            fail "all-in-one reports degraded: shipping"
        sleep 15
    done
    epoch="$(ring_epoch all-in-one .data.attest)"
    [ "${epoch}" -ge $((first + 3)) ] ||
        fail "the Data Plane's attest set went from epoch ${first} to ${epoch}: the keys did not rotate"
    log "every decision shipped while the Data Plane's attest set went from epoch ${first} to ${epoch}"
}

# The Authority Plane's identities and tokens (`req1-iam-community.md` Identities and permissions,
# A tenant's workloads): a workload of type `application`, proved by a certificate of the
# lab's CA, decides by its permissions alone, gets no token for a destination it has none toward,
# and none once suspended; a revoked token is refused; the `tokens` key set rotates and a token
# signed before still verifies.
assert_authority() { # the Data Plane's service
    local service="$1" reader answer jti
    reader="${pool}/workload/reader"
    step "authority: a workload of type application, its certificate and its permissions"
    issue_own "${state}/people" reader "URI:${reader}" clientAuth
    give "${reader}" "${partition}/data-plane/" "evaluator@plane/data/tenant/platform/profile/native/*"
    as_reader() {
        pg_base --credential-cert "${state}/people/reader.crt" --credential-key "${state}/people/reader.key" "$@"
    }
    rm -rf "${HOME}/.permguard/cli/tokens"
    answer="$(as_reader --data-plane "$(dp_identifier "${service}")" \
        --data-endpoint "$(dp_endpoint "${service}")" check --ignore-workspace \
        -f "${examples}/basics/requests/permit.json" --zone acme --ledger main 2>&1 || true)"
    jq -e '.evaluated == true' >/dev/null 2>&1 <<<"${answer}" || fail "reader does not decide: ${answer}"
    answer="$(as_reader authority token --resource "${control_plane}" --out "${state}/reader-cp.jwt" 2>&1 || true)"
    grep -q 'invalid_target' <<<"${answer}" || fail "reader got a token for a destination it has none for: ${answer}"
    log "reader decides by its permissions, and gets no token for the Control Plane (invalid_target)"
    pg authority identities suspend reader >/dev/null
    rm -rf "${HOME}/.permguard/cli/tokens"
    answer="$(as_reader authority token --resource "$(dp_identifier "${service}")" \
        --out "${state}/reader.jwt" 2>&1 || true)"
    grep -Eq 'invalid_client|unauthenticated' <<<"${answer}" || fail "a suspended reader still gets a token: ${answer}"
    pg authority identities resume reader >/dev/null
    pg authority identities delete reader >/dev/null
    log "suspended, it gets no token; deleted, its certificate proves nothing more"

    step "authority: a revoked token is refused once the Plane holds the list that says so"
    local revoked="${state}/tokens/revoked.jwt" started=${SECONDS}
    cp "$(token_for "${service}")" "${revoked}"
    rm -f "${state}/tokens/lab-client-${service}.jwt"
    jti="$(jti_of "${revoked}")"
    pg authority tokens revoke "${jti}" >/dev/null
    while :; do
        answer="$(decide "${service}" acme main permit.json "${revoked}")"
        grep -q "unauthenticated" <<<"${answer}" && break
        [ $((SECONDS - started)) -lt 240 ] || fail "${service} still decides on the token revoked ${jti}: ${answer}"
        sleep 5
    done
    rm -f "${revoked}"
    expect_decision "${service}" acme main permit.json true >/dev/null
    log "${jti} is refused $((SECONDS - started))s after its revocation, and a new token decides"
    assert_tokens_key_rotation "${service}"
}

# The Authority Plane rotates its `tokens` key set: its new key is published ahead, five minutes in
# the lab, and every Plane takes it when it meets its `kid`; the retiring key stays in the set while
# it overlaps, so a token signed before the rotation still decides.
assert_tokens_key_rotation() { # services…
    local before after epoch ring started authority_host="authority-plane" service
    [ "${LAB_COORDINATOR}" != all-in-one ] || authority_host=all-in-one
    step "rotation: the Authority Plane rotates its tokens key set, every Plane follows"
    rm -f "${state}/tokens/lab-client-$1.jwt"
    before="${state}/tokens/before-rotation.jwt"
    cp "$(token_for "$1")" "${before}"
    ring="$(ring_of "${authority_host}" .authority.tokens)"
    epoch="$(ring_epoch "${authority_host}" .authority.tokens)"
    on_host "${authority_host}" host keys rotate "${ring}" --expected-epoch "${epoch}" >/dev/null ||
        fail "the Authority Plane did not rotate ${ring}"
    started=${SECONDS}
    while :; do
        rm -f "${state}/tokens/lab-client-$1.jwt"
        after="$(token_for "$1")"
        [ "$(kid_of "$(cat "${after}")")" != "$(kid_of "$(cat "${before}")")" ] && break
        [ $((SECONDS - started)) -lt 600 ] || fail "${ring} still signs under its old key"
        sleep 10
    done
    log "${ring} went from epoch ${epoch}: its new key signs $((SECONDS - started))s after the rotation"
    for service in "$@"; do
        expect_decision "${service}" acme main permit.json true "$(token_for "${service}")" >/dev/null
    done
    expect_decision "$1" acme main permit.json true "${before}" >/dev/null
    rm -f "${before}"
    log "a token signed under the new key decides on $*; one signed under the retiring key still does"
}

# The tail's wait (iteration 04, WP-33.1): a read of the Control Plane's decisions, from the end of
# what it holds and asking to wait, answers with a decision made meanwhile as soon as its batch is
# acknowledged, not at the end of its wait.
assert_tail_wait() { # the Data Plane's service
    local service="$1" token header base next answer decided took reading out="${state}/tail-wait.json"
    step "tail wait: a read waiting on the Control Plane answers with a decision made meanwhile"
    mkdir -p "${state}/tokens"
    chmod 0700 "${state}/tokens"
    token="${state}/tokens/administrator-cp.jwt"
    rm -f "${token}"
    pg authority token --resource "${control_plane}" --out "${token}" >/dev/null ||
        fail "the Authority Plane issued the administrator no token for the Control Plane"
    header="${state}/tokens/tail.header"
    (umask 077 && printf 'authorization: Bearer %s\n' "$(cat "${token}")" >"${header}")
    base="https://$(control_address):6443/decisions/v1/zones/acme/ledgers/main/records?tenant=platform"
    tail_read() {
        curl -sS --cacert "${pki}/ca.crt" --cert "${state}/people/administrator.crt" \
            --key "${state}/people/administrator.key" -H "@${header}" "$1"
    }
    wait_serving "${service}" acme main
    next=""
    while :; do
        answer="$(tail_read "${base}&limit_records=1000${next:+&from=${next}}")"
        next="$(jq -er '.next' <<<"${answer}")" || fail "the decisions did not read: ${answer}"
        [ "$(jq -r '.more' <<<"${answer}")" = true ] || break
    done
    tail_read "${base}&from=${next}&wait_ms=20000" >"${out}" &
    reading=$!
    sleep 1
    expect_decision "${service}" acme main deny.json false >/dev/null
    decided="$(now_ms)"
    wait "${reading}" || fail "the waiting read failed"
    took=$(($(now_ms) - decided))
    rm -f "${header}"
    jq -e '.records | length > 0' "${out}" >/dev/null || fail "the waiting read answered no record: $(cat "${out}")"
    log "the waiting read answered $(jq '.records | length' "${out}") record(s) ${took} ms after the decision"
    [ "${took}" -lt 5000 ] || fail "the waiting read answered ${took} ms after the decision: the ingest did not wake it"
}

# Evidence freshness (iteration 04, WP-30.1): how long a decision recorded on `service` waits before
# the Control Plane acknowledges it durably, from the decision's answer to the acknowledgement. The
# samples are spaced at random. Prints p50, p95 and the worst; with LAB_FRESHNESS_P99_MS the worst
# sample is held to it. A sample waits at most LAB_FRESHNESS_TIMEOUT seconds, 120 by default.
assert_freshness() { # service, zone, ledger
    local service="$1" zone="$2" ledger="$3" resource producer
    local samples="${LAB_FRESHNESS_SAMPLES:-6}" timeout_ms=$((${LAB_FRESHNESS_TIMEOUT:-120} * 1000))
    local objective="${LAB_FRESHNESS_P99_MS:-}" out="${state}/freshness-${service}.txt" n target started waited count p50 p95 worst
    step "freshness: decisions on ${service}, acknowledged by the Control Plane, ${samples} samples"
    wait_serving "${service}" "${zone}" "${ledger}"
    resource="$(decisions_resource "${zone}" "${ledger}")"
    producer="$(producer_of "${service}")"
    : >"${out}"
    for n in $(seq 1 "${samples}"); do
        sleep "$((RANDOM % 7)).$((RANDOM % 10))"
        expect_decision "${service}" "${zone}" "${ledger}" deny.json false >/dev/null
        started="$(now_ms)"
        target="$(recorded_on "${service}" "${resource}")"
        while [ "$(held_from "${service}" "${resource}")" -lt "${target}" ]; do
            waited=$(($(now_ms) - started))
            [ "${waited}" -lt "${timeout_ms}" ] ||
                fail "the Control Plane did not acknowledge ${service}'s record ${target} within ${waited} ms"
            sleep 0.1
        done
        waited=$(($(now_ms) - started))
        echo "${waited}" >>"${out}"
        log "sample ${n}: acknowledged ${waited} ms after the decision"
    done
    count="$(wc -l <"${out}" | tr -d ' ')"
    sort -n "${out}" >"${out}.sorted"
    p50="$(awk -v n="${count}" 'NR == int(n * 0.50) + 1' "${out}.sorted")"
    p95="$(awk -v n="${count}" 'NR == int(n * 0.95) + 1' "${out}.sorted")"
    worst="$(tail -n 1 "${out}.sorted")"
    log "evidence freshness ${service} → the Control Plane: p50 ${p50} ms, p95 ${p95} ms, worst ${worst} ms over ${count} samples${objective:+; objective ${objective} ms}"
    [ -z "${objective}" ] || [ "${worst}" -le "${objective}" ] ||
        objective_missed "evidence freshness ${service}: the worst sample, ${worst} ms, passes the ${objective} ms objective"
}

# ---------------------------------------------------------------------------------------------
# split-plane phases
# ---------------------------------------------------------------------------------------------

# The SPIFFE variant (`docker-compose.lab.spiffe.yml`): the Data Plane's Host and its Data Plane are
# proved by X.509-SVIDs from the Workload API, mapped by local-spire, and work as any other.
assert_spiffe() {
    local shown
    step "spiffe: the Host and its Data Plane proved by their SVIDs"
    shown="$(on_host data-plane host credential show)"
    jq -e '[.credentials[] | select(.kind == "svid")] | length == 2' >/dev/null <<<"${shown}" ||
        fail "the SPIFFE Host's two spaces are not attested by SVIDs: ${shown}"
    jq -e --arg dp "$(dp_identifier data-plane)" '[.credentials[] | select(.identifier == $dp and .kind == "svid")] | length == 1' \
        >/dev/null <<<"${shown}" || fail "the Data Plane is not $(dp_identifier data-plane) by its SVID: ${shown}"
    pg authority identity-sources list --type administration |
        jq -e '[.[] | select(.name == "local-spire" and .kind == "spiffe")] | length == 1' \
        >/dev/null || fail "the Authority Plane holds no local-spire"
    printf '%s\n' "${shown}" >"${state}/spiffe-credentials.json"
    log "the Host and $(dp_identifier data-plane) are their SVIDs' mapped identifiers, proved by local-spire"
}

# The egress path (`docker-compose.lab.egress.yml`): the JWKS in force of the source `name`, as the
# Authority Plane shows it.
egress_jwks() { # name
    pg authority identity-sources get "$1" --type application | jq -c '.["jwks"]'
}

# The source `name` holds its issuer's key, `idp` serving it at `host`: its JWKS fresh, read from
# the URL the issuer's discovery document names, its one key the issuer's by its `kid` and its
# thumbprint. Prints the JWKS.
expect_issuer_key() { # name, idp, host
    local jwks
    jwks="$(egress_jwks "$1")"
    jq -e --arg url "https://$3/jwks.json" --arg kid "$(cat "${lab}/egress/$2/kid")" \
        --arg thumbprint "$(cat "${lab}/egress/$2/thumbprint")" \
        '.fresh and .from_discovery and .url == $url and .fetched_at != null and (.keys | length) == 1
         and .keys[0].kid == $kid and .keys[0].thumbprint == $thumbprint' >/dev/null <<<"${jwks}" ||
        fail "$1 does not hold the key of $3, fresh: ${jwks}"
    printf '%s\n' "${jwks}"
}

# Each source holds its issuer's key: `outside-idp`'s read through the proxy, `inside-idp`'s past
# it. Which way each read went is the proxy's log, which `scripts/compose-lab.sh` reads.
assert_egress() {
    step "egress: each oidc source holds its issuer's key"
    expect_issuer_key outside-idp idp-outside idp.outside.test >"${state}/egress-outside-idp.json"
    expect_issuer_key inside-idp idp-inside idp.inside.test >"${state}/egress-inside-idp.json"
    log "outside-idp and inside-idp hold their issuers' keys, read at $(jq -r '.fetched_at' \
        "${state}/egress-outside-idp.json") and $(jq -r '.fetched_at' "${state}/egress-inside-idp.json")"
}

# The failed fetches the source `name` keeps, as the Authority Plane shows them: `[]` when none.
egress_failed() { # name
    pg authority identity-sources get "$1" --type application | jq -c '.["fetch_failed"] // []'
}

# The proxy stopped at `LAB_EGRESS_STOPPED_AT`, by the Authority Plane's clock: `inside-idp`'s JWKS
# is read again after it, on the fetcher's schedule, within its five minutes and a margin, and it
# keeps no failed fetch; `outside-idp`'s has not been read since, the one it holds still serves
# until its `max_age`, and its read, tried and failed, is kept on it as `fetch_failed` since the
# proxy stopped, naming the proxy and never its password (SEC-072). The warning in the Authority
# Plane's log, `scripts/compose-lab.sh` reads too.
assert_egress_proxy_stopped() {
    local stopped="${LAB_EGRESS_STOPPED_AT:?when the proxy stopped}" deadline=$((SECONDS + 420))
    local inside outside failed
    step "egress: the proxy stopped, inside-idp read again past it, outside-idp not, its failed read kept on it"
    until inside="$(egress_jwks inside-idp)" &&
        jq -e --argjson at "${stopped}" '.fresh and .fetched_at > $at' >/dev/null <<<"${inside}"; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "inside-idp was not read again after the proxy stopped: ${inside}"
        sleep 10
    done
    until failed="$(egress_failed outside-idp)" &&
        jq -e --argjson at "${stopped}" \
            'length == 1 and (.[0].url | startswith("https://idp.outside.test/")) and .[0].at >= $at' \
            >/dev/null <<<"${failed}"; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "outside-idp keeps no failed read since the proxy stopped: ${failed}"
        sleep 10
    done
    # SEC-072: the tenant reads that the platform's egress failed, never the proxy's name, its
    # port or an address of the lab's networks; the Authority Plane's log says those.
    jq -e '.[0].reason | endswith(": not read: the platform'"'"'s egress failed")' >/dev/null <<<"${failed}" ||
        fail "outside-idp's failed read does not say the platform's egress failed it: ${failed}"
    jq -e '.[0].reason | (contains("egress-proxy") or contains("3128")
        or contains("10.231.78.") or contains("10.231.79.")) | not' >/dev/null <<<"${failed}" ||
        fail "outside-idp's failed read names the proxy or an address it resolved: ${failed}"
    ! grep -qF -- "$(cat "${lab}/egress/proxy-password")" <<<"${failed}" ||
        fail "outside-idp's failed read names the proxy's password"
    [ "$(egress_failed inside-idp)" = "[]" ] ||
        fail "inside-idp, read past the proxy, keeps a failed read: $(egress_failed inside-idp)"
    outside="$(egress_jwks outside-idp)"
    jq -e --argjson at "${stopped}" '.fresh and .fetched_at <= $at and (.keys | length) == 1' \
        >/dev/null <<<"${outside}" ||
        fail "outside-idp was read with its proxy stopped, or no longer serves its last JWKS: ${outside}"
    printf '%s\n%s\n%s\n' "${inside}" "${outside}" "${failed}" >"${state}/egress-proxy-stopped.json"
    log "inside-idp read at $(jq -r '.fetched_at' <<<"${inside}"), after the proxy stopped at ${stopped};" \
        "outside-idp last read at $(jq -r '.fetched_at' <<<"${outside}"), serving until $(jq -r '.serves_until' <<<"${outside}");" \
        "its read failed since $(jq -r '.[0].at' <<<"${failed}"): $(jq -r '.[0].reason' <<<"${failed}")"
}

# `resolve: proxy` (`LAB_EGRESS_RESOLVE=proxy`): a third source, `outside-by-name`, of the second
# issuer the outside one answers as; its create reads its JWKS through the proxy by the issuer's
# name, which the Authority Plane did not resolve. The `CONNECT` by name is the proxy's log.
assert_egress_resolve_proxy() {
    step "egress: resolve: proxy, a source read through the proxy by its issuer's name"
    oidc_source outside-by-name https://idp.outside.test/by-name
    expect_issuer_key outside-by-name idp-outside idp.outside.test >"${state}/egress-outside-by-name.json"
}

# The import of the Control Plane's volume (iteration 03, WP-28.1), around `BACKEND=import`:
#   before-import  on files: the Control Plane's Host, kept under the lab's state
#   imported       on postgresql-s3: the same Host, served from the database and the bucket
assert_import() {
    local kept="${state}/import" identity
    identity="$(on_host control-plane host identity show | jq -c '{host_id, fingerprint}')"
    case "$1" in
    before-import)
        mkdir -p "${kept}"
        printf '%s\n' "${identity}" >"${kept}/identity"
        log "the Control Plane on files is $(jq -r '.host_id' <<<"${identity}")"
        ;;
    imported)
        [ "${identity}" = "$(cat "${kept}/identity")" ] ||
            fail "the Control Plane served from postgresql-s3 is ${identity}, not $(cat "${kept}/identity")"
        log "the Control Plane served from postgresql-s3 is the Host it was on files, $(jq -r '.host_id' <<<"${identity}")"
        ;;
    esac
}

# Two Control Plane instances behind one address (iteration 03, WP-28.6), each reached by its own
# name: one Host, one catalog.
assert_replicas() {
    local instance identity seen="" zones
    step "split-plane: two Control Plane instances, one Host"
    for instance in control-plane-1 control-plane-2; do
        identity="$(pg --host-endpoint "https://${instance}:5444" host identity show \
            --host "$(host_identifier_of "${instance}")" | jq -c '{host_id, fingerprint}')" ||
            fail "${instance} did not answer its identity"
        [ -z "${seen}" ] || [ "${identity}" = "${seen}" ] || fail "${instance} is ${identity}, not ${seen}"
        seen="${identity}"
    done
    log "both instances are the Host $(jq -r '.host_id' <<<"${seen}")"
    step "split-plane: a zone made through one instance, read through the other"
    LAB_CP=control-plane-2 cp_cli zones create replicated >/dev/null || fail "control-plane-2 did not make the zone"
    zones="$(LAB_CP=control-plane-1 cp_cli zones list)" || fail "control-plane-1 did not list the zones"
    jq -e '[.zones[].name] | index("replicated") != null and index("acme") != null' <<<"${zones}" >/dev/null ||
        fail "control-plane-1 does not hold the zone control-plane-2 made"
    log "the zone made through control-plane-2 is read through control-plane-1 at once"
}

# ---------------------------------------------------------------------------------------------
# drills (iteration 03, WP-29.1)
# ---------------------------------------------------------------------------------------------

# The resilience drills of the two Control Plane instances on postgresql-s3, each a phase of the
# split-plane profile, run by `DRILLS=1 BACKEND=postgresql-s3 scripts/compose-lab.sh split-plane`,
# which stops, pauses and kills the servers between them. The Authority Plane is a Host of its own,
# on the same database server: the database down, it issues no token either. What each drill finds
# is logged as evidence, and kept under the lab's state, `drill/`, for the phase that checks it.
drill_dir="${state}/drill"
drill_instances=(control-plane-1 control-plane-2)

# The administrator's token for the Control Plane, issued while the database answers, for the
# changes a drill asks of a Control Plane while it does not: what refuses them is then the Plane.
drill_admin_token() {
    local file="${drill_dir}/admin.jwt"
    mkdir -p "${drill_dir}"
    rm -f "${file}"
    pg authority token --resource "${control_plane}" --out "${file}" >/dev/null ||
        fail "the Authority Plane issued the administrator no token"
    echo "${file}"
}

# A change of the catalog through `instance`, as the administrator by its certificate, which asks
# the Authority Plane for its token: its answer, and whether it was made. One credential per
# configuration: the certificate is the CLI's, the token it obtains with it.
drill_change() { # instance, zone
    LAB_CP="$1" cp_cli zones create "$2" 2>&1
}

# Whether `instance` is ready, as a load balancer asks it: `ready` or `not ready`.
drill_state() {
    local code
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://$1:5443/readyz" 2>/dev/null)" || true
    case "${code}" in
    200) echo ready ;;
    *) echo "not ready (${code:-no answer})" ;;
    esac
}

# Waits up to `seconds` for every instance to be `ready` or not: answers the seconds it took.
drill_readiness() { # ready|not, seconds
    local deadline=$((SECONDS + $2)) started=${SECONDS} instance state
    for instance in "${drill_instances[@]}"; do
        while :; do
            state="$(drill_state "${instance}")"
            case "$1:${state}" in
            ready:ready | not:not*) break ;;
            esac
            [ "${SECONDS}" -lt "${deadline}" ] || fail "${instance} is ${state} $2 s on"
            sleep 1
        done
    done
    echo $((SECONDS - started))
}

# A change of the catalog keeps being made, within `seconds`: the database answers again.
drill_changes_again() { # seconds, zone prefix
    local deadline=$((SECONDS + $1)) instance answer
    for instance in "${drill_instances[@]}"; do
        until answer="$(drill_change "${instance}" "$2-${instance}-$(date +%s%N | cut -c1-13)")"; do
            [ "${SECONDS}" -lt "${deadline}" ] ||
                fail "${instance} makes no change $1 s after the drill: $(tr -d '\n' <<<"${answer}" | cut -c1-200)"
            sleep 2
        done
    done
}

# Runs a command with its output in `file`, stopped past `seconds`: its status, 124 when stopped.
within() { # seconds, file, command...
    local limit="$1" file="$2" waited=0 pid
    shift 2
    "$@" >"${file}" 2>&1 &
    pid=$!
    while kill -0 "${pid}" 2>/dev/null; do
        if [ "${waited}" -ge "${limit}" ]; then
            kill "${pid}" 2>/dev/null
            wait "${pid}" 2>/dev/null
            return 124
        fi
        sleep 1
        waited=$((waited + 1))
    done
    wait "${pid}"
}

# before: the administrator is issued a token while the database answers, and every instance's
# state.
drill_before() {
    rm -rf "${drill_dir}"
    mkdir -p "${drill_dir}"
    drill_admin_token >/dev/null
    cp "$(token_for data-plane)" "${drill_dir}/lab-client.jwt"
    local instance
    for instance in "${drill_instances[@]}"; do log "${instance} is $(drill_state "${instance}")"; done
}

# The database stopped: the Data Plane decides on what it holds; each instance refuses a change, and
# the Authority Plane issues no token, rather than answer from a copy in memory (E28).
drill_database_down() {
    local instance answer started
    step "drill: the database stopped"
    expect_decision data-plane acme main permit.json true "${drill_dir}/lab-client.jwt" >/dev/null
    expect_decision data-plane acme main deny.json false "${drill_dir}/lab-client.jwt" >/dev/null
    log "the Data Plane decides on the ledger it mirrored, by a token it was given before"
    for instance in "${drill_instances[@]}"; do
        started=${SECONDS}
        if answer="$(drill_change "${instance}" "drill-down-${instance}")"; then
            fail "${instance} made a change with the database stopped: ${answer}"
        fi
        log "${instance} refuses a change in $((SECONDS - started)) s: $(tr -d '\n' <<<"${answer}" | cut -c1-200)"
    done
    if answer="$(as_lab_client authority token \
        --resource "$(dp_identifier data-plane)" --out "${drill_dir}/down.jwt" 2>&1)"; then
        fail "the Authority Plane issued a token with the database stopped"
    fi
    log "the Authority Plane issues no token: $(tr -d '\n' <<<"${answer}" | cut -c1-200)"
    log "every instance is not ready $(drill_readiness not 30) s on (E28)"
}

# The database back: every instance makes a change again within a minute.
drill_database_back() {
    step "drill: the database back"
    local started=${SECONDS}
    log "every instance is ready $(drill_readiness ready 120) s after the database answered"
    drill_changes_again 120 drill-back
    log "every instance makes a change again, $((SECONDS - started)) s after the database answered"
}

# The database answering nothing, paused or cut from the network: a change is refused within a
# bound, readiness is held, and decisions go on.
drill_database_unanswering() {
    local instance started code
    step "drill: the database answers nothing"
    expect_decision data-plane acme main permit.json true "${drill_dir}/lab-client.jwt" >/dev/null
    log "the Data Plane decides on the ledger it mirrored"
    for instance in "${drill_instances[@]}"; do
        started=${SECONDS}
        code=0
        within 300 "${drill_dir}/cut-${instance}.out" drill_change "${instance}" "drill-cut-${instance}" || code=$?
        [ "${code}" != 124 ] || fail "${instance} held a change past 300 s"
        [ "${code}" != 0 ] ||
            fail "${instance} made a change with the database answering nothing: $(cat "${drill_dir}/cut-${instance}.out")"
        log "${instance} refuses a change in $((SECONDS - started)) s: $(tr -d '\n' <"${drill_dir}/cut-${instance}.out" | cut -c1-200)"
    done
    log "every instance is not ready $(drill_readiness not 60) s on (E28)"
}

# A push of the basics example's policies to the ledger `ledger` of acme through control-plane-1.
drill_push() { # ledger
    local workspace status=0 LAB_CP="control-plane-1"
    ledger_id acme "$1" >/dev/null 2>&1 || cp_cli ledgers create "$1" --zone acme >/dev/null 2>&1 || return 1
    workspace="$(mktemp -d)"
    cp -R "${examples}/basics/." "${workspace}"
    rm -rf "${workspace}/.permguard"
    pg -w "${workspace}" init >/dev/null 2>&1 || status=1
    [ "${status}" = 0 ] && pg -w "${workspace}" remote add origin "${control_plane}" \
        --url https://control-plane-1:6443 --identity "$(pinned_identity)" >/dev/null 2>&1 || status=1
    [ "${status}" = 0 ] && pg -w "${workspace}" checkout \
        "origin/tenants/platform/profile/native/zones/acme/ledgers/$1" >/dev/null 2>&1 || status=1
    [ "${status}" = 0 ] && { pg -w "${workspace}" apply -m "a drill's push" 2>&1 || status=1; }
    rm -rf "${workspace}"
    return "${status}"
}

# S3 stopped: a push of a ledger's policies is refused, decisions go on.
drill_s3_down() {
    local answer
    step "drill: S3 stopped"
    expect_decision data-plane acme main permit.json true "${drill_dir}/lab-client.jwt" >/dev/null
    if answer="$(drill_push drill-s3 2>&1)"; then fail "a push was taken with S3 stopped: ${answer}"; fi
    log "a push is refused with S3 stopped: $(tr -d '\n' <<<"${answer}" | tail -c 200)"
}

# S3 back: the push is taken, and the Authority Plane, whose state is on S3 too, issues tokens again.
drill_s3_back() {
    local deadline=$((SECONDS + 120))
    step "drill: S3 back"
    until drill_push drill-s3 >/dev/null 2>&1; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "no push is taken two minutes after S3 answered"
        sleep 3
    done
    log "a push is taken again once S3 answers"
    until rm -f "${drill_dir}/admin.jwt" &&
        pg authority token --resource "${control_plane}" --out "${drill_dir}/admin.jwt" >/dev/null 2>&1; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "the Authority Plane issues no token two minutes after S3 answered"
        sleep 3
    done
    log "the Authority Plane issues tokens again once S3 answers"
}

# The Control Plane's `attest` key set as `instance` holds it: its epoch, digest and key ids.
drill_ring() {
    local ring
    ring="$(ring_of "$1" .control.attest 2>/dev/null)" || return 0
    on_host "$1" host keys show "${ring}" 2>/dev/null | jq -c '{epoch, digest, kids: [.keys[].kid]}'
}

# For `seconds`, rotations of the Control Plane's `attest` set through control-plane-2, which the
# drill kills on the way: each one it answered is recorded.
drill_churn() {
    local seconds="${1:-30}" deadline ring epoch
    step "drill: rotations through control-plane-2, killed on the way"
    : >"${drill_dir}/rotated"
    # The pools find the connections the drills before broke one check at a time: the instances
    # and the Authority Plane answer again within a minute, and the churn starts once they do.
    deadline=$((SECONDS + 60))
    until ring="$(ring_of control-plane-1 .control.attest 2>/dev/null)" &&
        drill_ring control-plane-1 >"${drill_dir}/ring-before" && [ -s "${drill_dir}/ring-before" ]; do
        [ "${SECONDS}" -lt "${deadline}" ] || fail "control-plane-1 shows no attest set a minute after the drills"
        sleep 2
    done
    deadline=$((SECONDS + seconds))
    while [ "${SECONDS}" -lt "${deadline}" ]; do
        if epoch="$(on_host control-plane-2 host keys show "${ring}" 2>/dev/null | jq -er '.epoch')" &&
            on_host control-plane-2 host keys rotate "${ring}" --expected-epoch "${epoch}" >/dev/null 2>&1; then
            echo "${epoch}" >>"${drill_dir}/rotated"
        fi
        sleep 2
    done
    log "$(wc -l <"${drill_dir}/rotated" | tr -d ' ') rotations answered"
}

# No key doubled: both instances hold one ring, every key once, an epoch per rotation answered.
drill_churn_check() {
    local one other before rotated advanced
    step "drill: no key doubled"
    one="$(drill_ring control-plane-1)"
    other="$(drill_ring control-plane-2)"
    [ -n "${one}" ] && [ "${one}" = "${other}" ] || fail "the instances hold the attest set apart: ${one} and ${other}"
    jq -e '(.kids | length) == (.kids | unique | length)' <<<"${one}" >/dev/null || fail "the attest set holds a key twice: ${one}"
    before="$(jq -r '.epoch' "${drill_dir}/ring-before")"
    rotated="$(wc -l <"${drill_dir}/rotated" | tr -d ' ')"
    advanced=$(($(jq -r '.epoch' <<<"${one}") - before))
    [ "${advanced}" -ge "${rotated}" ] && [ "${advanced}" -le $((rotated + 1)) ] ||
        fail "the attest set moved ${advanced} epochs for ${rotated} rotations answered"
    log "one ring on both instances, every key once, ${advanced} epochs for ${rotated} rotations answered"
}

# Concurrent: two rotations of one epoch, one on each instance, of which one is made; revocations
# at the Authority Plane at once, every one kept. A ring rotated once waits for its successor to
# take over, so the race runs on the rings the churn left alone, each its own round; the identity
# rotates by its own call.
drill_concurrent() {
    local ring rings epoch made instance n jti rounds=0
    step "drill: concurrent rotations on both instances, revocations at once"
    rings="$(on_host control-plane-1 host keys list |
        jq -r '[.rings[].ring | select((endswith(".control.attest") or . == "host.identity") | not)][:2][]')"
    [ -n "${rings}" ] || fail "control-plane-1 holds no ring but the one the churn rotated"
    for ring in ${rings}; do
        epoch="$(on_host control-plane-1 host keys show "${ring}" | jq -er '.epoch')"
        rm -f "${drill_dir}"/race-*
        for instance in "${drill_instances[@]}"; do
            (on_host "${instance}" host keys rotate "${ring}" --expected-epoch "${epoch}" >"${drill_dir}/race-${instance}" 2>&1 &&
                echo made >>"${drill_dir}/race-${instance}") &
        done
        wait
        made="$(cat "${drill_dir}"/race-* | grep -cx made || true)"
        [ "${made}" = 1 ] ||
            fail "two rotations of ${ring} at epoch ${epoch} made ${made}: $(cat "${drill_dir}"/race-* | tr -d '\n' | cut -c1-300)"
        [ "$(on_host control-plane-1 host keys show "${ring}" | jq -c '{epoch, digest}')" = \
            "$(on_host control-plane-2 host keys show "${ring}" | jq -c '{epoch, digest}')" ] ||
            fail "the instances hold ${ring} apart after the race"
        rounds=$((rounds + 1))
    done
    log "${rounds} rings, each rotated twice at one epoch on two instances: one made, one ring on both"
    : >"${drill_dir}/concurrent"
    for n in $(seq 1 10); do
        as_lab_client authority token --resource "$(dp_identifier data-plane)" \
            --out "${drill_dir}/concurrent-${n}.jwt" >/dev/null || fail "no token ${n}"
        rm -rf "${HOME}/.permguard/cli/tokens"
        jti_of "${drill_dir}/concurrent-${n}.jwt" >>"${drill_dir}/concurrent"
    done
    while read -r jti; do
        (pg authority tokens revoke "${jti}" >"${drill_dir}/revoke-${jti}" 2>&1 && echo made >>"${drill_dir}/revoke-${jti}") &
    done <"${drill_dir}/concurrent"
    wait
    local invalid
    invalid="$(pg authority tokens list --identity lab-client --status invalid | jq -r '.. | .jti? // empty')"
    while read -r jti; do
        grep -qx made "${drill_dir}/revoke-${jti}" || fail "the revocation of ${jti} was refused: $(cat "${drill_dir}/revoke-${jti}")"
        grep -qx "${jti}" <<<"${invalid}" || fail "the revocation of ${jti}, answered with nine others at once, is lost"
    done <"${drill_dir}/concurrent"
    log "ten revocations at once: all ten answered and kept"
}

# A short load: tokens issued and decisions answered by several clients at once, each its own
# workload of type `application` with a certificate, the errors counted and the time measured.
drill_load() {
    local workers=6 each=20 started elapsed failed worker
    step "drill: load"
    for worker in $(seq 1 "${workers}"); do
        issue_own "${drill_dir}" "load-${worker}" \
            "URI:${pool}/workload/drill-load-${worker}" clientAuth
        give "${pool}/workload/drill-load-${worker}" \
            "${partition}/data-plane/" "evaluator@plane/data/tenant/platform/profile/native/*"
    done
    started=${SECONDS}
    for worker in $(seq 1 "${workers}"); do
        (
            local i failures=0 slowed=0 answer
            : >"${drill_dir}/load-refused-${worker}"
            for i in $(seq 1 "${each}"); do
                while :; do
                    rm -f "${drill_dir}/load-${worker}.jwt"
                    answer="$(HOME="${drill_dir}/home-${worker}" pg_base \
                        --credential-cert "${drill_dir}/load-${worker}.crt" \
                        --credential-key "${drill_dir}/load-${worker}.key" authority token \
                        --resource "$(dp_identifier data-plane)" --out "${drill_dir}/load-${worker}.jwt" 2>&1)" && break
                    # The bound of concurrent work answers `slow_down`: asked again a second on, as a
                    # client is told to.
                    if grep -q '"slow_down"' <<<"${answer}"; then
                        slowed=$((slowed + 1))
                        sleep 1
                        continue
                    fi
                    failures=$((failures + 1))
                    tr -d '\n' <<<"${answer}" | cut -c1-200 >>"${drill_dir}/load-refused-${worker}"
                    break
                done
            done
            echo "${failures}" >"${drill_dir}/load-tokens-${worker}"
            echo "${slowed}" >"${drill_dir}/load-slowed-${worker}"
        ) &
    done
    wait
    elapsed=$((SECONDS - started))
    failed="$(cat "${drill_dir}"/load-tokens-* | awk '{ sum += $1 } END { print sum + 0 }')"
    [ "${failed}" = 0 ] ||
        fail "${failed} of $((workers * each)) tokens failed under load: $(sort "${drill_dir}"/load-refused-* | uniq -c | head -n 3)"
    local slowed
    slowed="$(cat "${drill_dir}"/load-slowed-* | awk '{ sum += $1 } END { print sum + 0 }')"
    log "$((workers * each)) tokens by ${workers} clients at once in ${elapsed} s, none failed; ${slowed} answered slow_down by the bound of concurrent work and asked again"
    started=${SECONDS}
    for worker in $(seq 1 "${workers}"); do
        (
            local i failures=0 answer
            for i in $(seq 1 "${each}"); do
                answer="$(pg_base --token-file "${drill_dir}/load-${worker}.jwt" \
                    --credential-cert "${drill_dir}/load-${worker}.crt" \
                    --credential-key "${drill_dir}/load-${worker}.key" \
                    --data-plane "$(dp_identifier data-plane)" --data-endpoint "$(dp_endpoint data-plane)" \
                    check --ignore-workspace -f "${examples}/basics/requests/permit.json" \
                    --zone acme --ledger main 2>&1 || true)"
                jq -e '.evaluated == true and .decision == true' >/dev/null 2>&1 <<<"${answer}" || failures=$((failures + 1))
            done
            echo "${failures}" >"${drill_dir}/load-decisions-${worker}"
        ) &
    done
    wait
    elapsed=$((SECONDS - started))
    failed="$(cat "${drill_dir}"/load-decisions-* | awk '{ sum += $1 } END { print sum + 0 }')"
    [ "${failed}" = 0 ] || fail "${failed} of $((workers * each)) decisions failed under load"
    log "$((workers * each)) decisions by ${workers} clients at once in ${elapsed} s, none failed"
}

# The restore drill (WP-7.7, `scripts/drill-restore.sh`), in four phases on the split-plane lab:
#
#   backup    online: an application-consistent backup of the Data Plane's volume, mounted read-only
#             at /drill/data-plane, then decisions the backup does not hold, shipped
#   restore   offline, the Data Plane stopped and its volume mounted: the volume lost, the snapshot
#             verified and put back, the lost Host fenced, the snapshot restored in `dr` mode
#   fence     the restored Host's memberships fenced on the Control Plane before it starts (P9)
#   restored  online again: the same Host, serving its ledger, shipping again, memberships active
drill_restore() {
    local phase="$1" drill="${state}/drill" resource dp
    resource="$(decisions_resource acme main)"
    dp="$(dp_identifier data-plane)"
    case "${phase}" in
    backup)
        step "restore drill: an application-consistent backup of the Data Plane"
        rm -rf "${drill}"
        mkdir -p "${drill}"
        local prepared identity snapshot_id
        identity="$(on_host data-plane host identity show)"
        jq -er '.host_id' <<<"${identity}" >"${drill}/host_id"
        jq -er '.fingerprint' <<<"${identity}" >"${drill}/pin"
        prepared="$(on_host data-plane host backup prepare --token-out "${drill}/backup.token")"
        jq -er '.manifest' <<<"${prepared}" >"${drill}/manifest.txt"
        cp -a /drill/data-plane/volume "${drill}/snapshot"
        snapshot_id="drill:$(date -u +%Y%m%dT%H%M%SZ)"
        on_host data-plane host backup finalize --backup-token-file "${drill}/backup.token" \
            --snapshot-id "${snapshot_id}" | jq -e '.state == "finalized"' >/dev/null || fail "the backup was not finalized"
        rm -f "${drill}/backup.token"
        on_data data-plane host streams runs data decisions --resource "${resource}" | jq -c '[.runs[].run]' >"${drill}/snapshot_runs"
        on_host data-plane host keys bundle export --resource host --out "${drill}/bundle.json" >/dev/null
        log "backup ${snapshot_id} finalized; the manifest, the bundle and the pin kept beside it"
        step "restore drill: decisions the backup does not hold"
        expect_decision data-plane acme main permit.json true >/dev/null
        expect_decision data-plane acme main deny.json false >/dev/null
        wait_shipped data-plane "${resource}" >"${drill}/recorded_before_loss"
        log "the Data Plane recorded and shipped $(cat "${drill}/recorded_before_loss") records before its volume is lost"
        ;;
    restore)
        step "restore drill: the volume lost, the snapshot verified and put back"
        [ -f "${drill}/manifest.txt" ] || fail "no backup: run the backup phase first"
        find "${volume}" -mindepth 1 -delete
        cp -a "${drill}/snapshot/." "${volume}/"
        permguard -o json backup verify --volume "${volume}" --manifest "${drill}/manifest.txt" \
            --bundle "${drill}/bundle.json" --pin "$(cat "${drill}/pin")" |
            jq -e '.consistency == "application_consistent"' >/dev/null || fail "the snapshot does not verify against its manifest"
        log "the snapshot verifies: application-consistent, under the pinned identity"
        step "restore drill: the lost Host fenced, the snapshot restored in dr mode"
        permguard-data-plane volume claim --volume "${volume}" --next >/dev/null
        listener_env data-plane
        local config=/opt/permguard/lab/data-plane.yml restored secrets="${volume}/operations/secrets" wrong="${drill}/wrong-key.yml" refused
        head -c 32 /dev/urandom >"${secrets}/backup-recovery-wrong"
        sed 's/recovery_key: backup-recovery,/recovery_key: backup-recovery-wrong,/' "${config}" >"${wrong}"
        if refused="$(permguard -o json restore plan --mode dr --reason "the wrong key" \
            --out "${drill}/wrong.plan" --volume "${volume}" --server-config "${wrong}" 2>&1)"; then
            fail "a restore under another recovery key was planned: ${refused}"
        fi
        grep -q 'recovery_key_mismatch' <<<"${refused}" || fail "the wrong key was refused otherwise: ${refused}"
        rm -f "${secrets}/backup-recovery-wrong" "${wrong}"
        log "another recovery key is refused before anything is written (recovery_key_mismatch)"
        permguard -o json restore plan --mode dr --reason "the restore drill" --out "${drill}/restore.plan" \
            --volume "${volume}" --server-config "${config}" >/dev/null
        restored="$(permguard -o json restore run --mode dr --confirm-file "${drill}/restore.plan" \
            --volume "${volume}" --server-config "${config}")"
        jq -e --arg host "$(cat "${drill}/host_id")" '.mode == "dr" and .host_id == $host' >/dev/null <<<"${restored}" ||
            fail "the dr restore did not keep the Host: ${restored}"
        jq -c '{previous_boot_id, plan_id, runs_rolled_over: .streams.runs_rolled_over}' <<<"${restored}" >"${drill}/restored.json"
        log "restored in dr mode as the same Host"
        ;;
    fence)
        step "restore drill: the restored Host's memberships fenced on the Control Plane"
        local memberships fenced=0 membership
        memberships="$(on_control host members list |
            jq -c --arg id "${dp}" '[.members[] | select(.member.identifier == $id) | {id: .membership_id, revision, epoch}]')"
        jq -e 'length == 2' >/dev/null <<<"${memberships}" || fail "the Control Plane does not hold two memberships of ${dp}: ${memberships}"
        while read -r membership; do
            on_control host members fence "$(jq -r .id <<<"${membership}")" \
                --expected-revision "$(jq -r .revision <<<"${membership}")" \
                --reason "the restore drill: the Host was restored in dr mode" |
                jq -e --argjson epoch "$(jq .epoch <<<"${membership}")" '.epoch == $epoch + 1' >/dev/null ||
                fail "the membership ${membership} was not fenced"
            fenced=$((fenced + 1))
        done < <(jq -c '.[]' <<<"${memberships}")
        log "${fenced} memberships fenced, each at its next epoch"
        ;;
    restored)
        step "restore drill: the same Host, serving and shipping again"
        local identity producer held
        identity="$(on_host data-plane host identity show)"
        jq -e --arg host "$(cat "${drill}/host_id")" '.host_id == $host' >/dev/null <<<"${identity}" ||
            fail "the restored Host is not the Host that was backed up: ${identity}"
        wait_serving data-plane acme main
        expect_decision data-plane acme main permit.json true >/dev/null
        wait_shipped data-plane "${resource}" 300 >/dev/null
        producer="$(producer_of data-plane)"
        held="$(held_from data-plane "${resource}")"
        [ "${held}" -gt "$(cat "${drill}/recorded_before_loss")" ] ||
            fail "the Control Plane holds ${held} records of ${producer}, no more than before the loss"
        [ "$(active_members "${dp}")" -ge 2 ] || fail "a membership of the restored Host is not active"
        jq -n --arg host "$(cat "${drill}/host_id")" --argjson held "${held}" \
            --argjson before "$(cat "${drill}/recorded_before_loss")" --slurpfile restored "${drill}/restored.json" \
            '{host_id: $host, previous_boot_id: $restored[0].previous_boot_id, plan_id: $restored[0].plan_id,
              runs_rolled_over: $restored[0].runs_rolled_over, recorded_before_loss: $before,
              held_by_coordinator: $held, shipping: "resumed"}' >"${drill}/result.json"
        log "shipping resumed: ${held} records held in all, both memberships active"
        ;;
    *) fail "no restore drill phase ${phase}" ;;
    esac
}

# ---------------------------------------------------------------------------------------------
# multi-data-plane phases
# ---------------------------------------------------------------------------------------------

# A token names one destination (`req1-iam-community.md` Identities and permissions, One
# destination): each Data Plane decides on a token asked for it, refuses one asked for the other,
# and refuses the administrator, whose permissions give it no decision there.
assert_tokens() {
    local answer jti revoked="${state}/tokens/revoked.jwt" started
    step "tokens: each Data Plane decides on its own token, and refuses the other's"
    expect_decision data-plane-a acme main permit.json true >/dev/null
    expect_decision data-plane-b acme main permit.json true >/dev/null
    answer="$(decide data-plane-b acme main permit.json "$(token_for data-plane-a)")"
    grep -q "unauthenticated" <<<"${answer}" || fail "data-plane-b decided on a token for data-plane-a: ${answer}"
    log "a token for data-plane-a is refused at data-plane-b: its aud is not that Plane"
    answer="$(pg --data-plane "$(dp_identifier data-plane-a)" --data-endpoint "$(dp_endpoint data-plane-a)" \
        check --ignore-workspace -f "${examples}/basics/requests/permit.json" --zone acme --ledger main 2>&1 || true)"
    jq -e '.evaluated == true' >/dev/null 2>&1 <<<"${answer}" && fail "the administrator decided on data-plane-a: ${answer}"
    log "the administrator holds no decision on a Data Plane: refused"

    step "tokens: a revoked token is refused once the Data Plane holds the list that says so"
    started=${SECONDS}
    cp "$(token_for data-plane-a)" "${revoked}"
    rm -f "${state}/tokens/lab-client-data-plane-a.jwt"
    jti="$(jti_of "${revoked}")"
    pg authority tokens revoke "${jti}" >/dev/null
    while :; do
        answer="$(decide data-plane-a acme main permit.json "${revoked}")"
        grep -q "unauthenticated" <<<"${answer}" && break
        [ $((SECONDS - started)) -lt 240 ] || fail "data-plane-a still decides on the token revoked ${jti}: ${answer}"
        sleep 5
    done
    rm -f "${revoked}"
    log "data-plane-a refuses ${jti} $((SECONDS - started))s after its revocation"
    expect_decision data-plane-a acme main permit.json true >/dev/null
    log "and decides again on a new token"
}

# WP-14.1: the evaluation latency on a member, its token verified on every request, against the
# TS-5 objective for its decision log (`required`, `LAB_P99_OBJECTIVE_MS`): one connection, many
# decisions, as a client with a pool sees it.
assert_latency() {
    step "latency: decisions on a member, token verification on, within the TS-5 objective"
    local token header request zone ledger objective="${LAB_P99_OBJECTIVE_MS:?the objective, from bench/slo.json}"
    token="$(token_for data-plane-a)"
    header="${state}/tokens/latency.header"
    (umask 077 && printf 'authorization: Bearer %s\n' "$(cat "${token}")" >"${header}")
    zone="$(zone_id acme)"
    ledger="$(ledger_id acme main)"
    request="$(jq -c --arg zone "${zone}" --arg ledger "${ledger}" '. + {zone: $zone, ledger: $ledger}' \
        "${examples}/basics/requests/permit.json")"
    local args=() n count p50 p99
    for n in $(seq 1 400); do
        args+=(--cacert "${pki}/ca.crt" --cert "${state}/people/lab-client.crt"
            --key "${state}/people/lab-client.key" -o /dev/null -w '%{http_code} %{time_total}\n'
            -H "@${header}" -H 'content-type: application/json' --data "${request}"
            "$(dp_endpoint data-plane-a)/access/v1/evaluation")
        [ "${n}" -lt 400 ] && args+=(--next)
    done
    curl -sS "${args[@]}" >"${state}/latency.txt"
    rm -f "${header}"
    [ "$(grep -vc '^200 ' "${state}/latency.txt")" = 0 ] ||
        fail "not every decision was answered 200: $(sort "${state}/latency.txt" | cut -d' ' -f1 | uniq -c | tr '\n' ' ')"
    count="$(wc -l <"${state}/latency.txt" | tr -d ' ')"
    cut -d' ' -f2 "${state}/latency.txt" | sort -n >"${state}/latency.sorted"
    p50="$(awk -v n="${count}" 'NR == int(n * 0.50) + 1 { printf "%.1f", $1 * 1000 }' "${state}/latency.sorted")"
    p99="$(awk -v n="${count}" 'NR == int(n * 0.99) + 1 { printf "%.1f", $1 * 1000 }' "${state}/latency.sorted")"
    log "${count} decisions on data-plane-a with lab-client's token, decision log required: p50 ${p50} ms, p99 ${p99} ms; objective p99 ${objective} ms"
    awk -v p="${p99}" -v o="${objective}" 'BEGIN { exit !(p <= o) }' ||
        objective_missed "evaluation latency on data-plane-a: p99 ${p99} ms passes the ${objective} ms objective"
}

assert_tokens_rotation() { assert_tokens_key_rotation data-plane-a data-plane-b; }

# WP-12.6: with the Control Plane stopped, a member still decides by the tokens and lists it holds.
assert_tokens_offline() {
    step "tokens: the Control Plane stopped, a member decides on what it holds"
    local token="${state}/tokens/lab-client-data-plane-b.jwt"
    [ -f "${token}" ] || fail "no token of lab-client was kept before the Control Plane stopped"
    ! (: <"/dev/tcp/control-plane/5444") 2>/dev/null || fail "the Control Plane still answers"
    expect_decision data-plane-b acme main permit.json true "${token}" >/dev/null
    log "data-plane-b decides on lab-client's token and its mirror, its Control Plane stopped"
}

# The shipping drills (iteration 04, WP-35.1): the coordinator stopped, cut from the network,
# frozen, killed in the middle of a burst and restored from a snapshot; a member killed in the
# middle of a burst; a burst from both members at once. The runner does to the servers what each
# drill names; these phases decide, and prove that every decision a member answered is recorded
# and held by the Control Plane, measuring how long after the fault ended.
ship_dir="${state}/ship"
ship_members=(data-plane-a data-plane-b)

ship_before() {
    local host resource
    rm -rf "${ship_dir}"
    mkdir -p "${ship_dir}"
    resource="$(decisions_resource acme main)"
    echo "${resource}" >"${ship_dir}/resource"
    for host in "${ship_members[@]}"; do
        token_for "${host}" >/dev/null
        wait_serving "${host}" acme main
        producer_of "${host}" >"${ship_dir}/producer-${host}"
        recorded_on "${host}" "${resource}" >"${ship_dir}/base-${host}"
        echo 0 >"${ship_dir}/answered-${host}"
    done
    log "before the drills: $(for host in "${ship_members[@]}"; do printf '%s recorded %s; ' "${host}" "$(cat "${ship_dir}/base-${host}")"; done)"
}

ship_decide() {
    local hosts="${SHIP_HOSTS:?the members}" count="${SHIP_COUNT:-20}" workers="${SHIP_WORKERS:-1}"
    local host worker answered started took
    started="$(now_ms)"
    for host in ${hosts}; do
        for worker in $(seq 1 "${workers}"); do
            (
                made=0
                for _ in $(seq 1 "$((count / workers))"); do
                    decide "${host}" acme main deny.json "${state}/tokens/lab-client-${host}.jwt" |
                        jq -e '.evaluated == true' >/dev/null 2>&1 || break
                    made=$((made + 1))
                done
                echo "${made}" >"${ship_dir}/made-${host}-${worker}"
            ) &
        done
    done
    wait
    took=$(($(now_ms) - started))
    for host in ${hosts}; do
        answered=0
        for worker in $(seq 1 "${workers}"); do
            answered=$((answered + $(cat "${ship_dir}/made-${host}-${worker}")))
            rm -f "${ship_dir}/made-${host}-${worker}"
        done
        echo $(($(cat "${ship_dir}/answered-${host}") + answered)) >"${ship_dir}/answered-${host}"
        log "${host}: ${answered} of ${count} decisions answered in ${took} ms"
        [ "${SHIP_CUT:-0}" != 1 ] || [ "${answered}" -lt "${count}" ] || fail "${host} answered the whole burst: the kill came after it"
    done
}

ship_drained() {
    local label="${SHIP_LABEL:?the drill}" bound_ms=$((${SHIP_BOUND:-120} * 1000))
    local resource host producer target recorded held started waited since
    resource="$(cat "${ship_dir}/resource")"
    started="$(now_ms)"
    for host in "${ship_members[@]}"; do
        producer="$(cat "${ship_dir}/producer-${host}")"
        target=$(($(cat "${ship_dir}/base-${host}") + $(cat "${ship_dir}/answered-${host}")))
        while :; do
            recorded="$(recorded_on "${host}" "${resource}" 2>/dev/null)" || recorded=-1
            held="$(held_from "${host}" "${resource}" 2>/dev/null)" || held=-1
            [ "${recorded}" -ge "${target}" ] && [ "${held}" = "${recorded}" ] && break
            waited=$(($(now_ms) - started))
            [ "${waited}" -lt "${bound_ms}" ] ||
                fail "${label}: ${host} answered ${target}, recorded ${recorded}, the Control Plane holds ${held}, ${waited} ms on"
            sleep 0.2
        done
    done
    waited=$(($(now_ms) - started))
    since=$(($(now_ms) - ${SHIP_SINCE_MS:-${started}}))
    printf '%s|%s|%s\n' "${label}" "${since}" \
        "$(for host in "${ship_members[@]}"; do printf '%s %s ' "${host}" "$(cat "${ship_dir}/answered-${host}")"; done)" \
        >>"${ship_dir}/results"
    log "${label}: every decision answered is recorded and held by the Control Plane ${since} ms after the fault was lifted (the check itself ${waited} ms)"
}

ship_report() {
    step "shipping drills: what each recorded"
    local label waited answered
    while IFS='|' read -r label waited answered; do
        log "${label}: held ${waited} ms after the fault was lifted (answered since the start: ${answered})"
    done <"${ship_dir}/results"
}

# ---------------------------------------------------------------------------------------------
# multi-group and temporal-replicas phases
# ---------------------------------------------------------------------------------------------

assert_multi_group() {
    step "multi-group: each group serves its zone, and only it"
    wait_serving data-plane-acme acme main
    wait_serving data-plane-beta beta main
    local refused
    refused="$(expect_not_served data-plane-acme beta main)"
    refused="${refused}, $(expect_not_served data-plane-beta acme main)"
    log "data-plane-acme answers acme and not beta; data-plane-beta the reverse (refused: ${refused})"
    step "multi-group: each group's memberships reach its zone and nothing else"
    local group id
    for group in acme beta; do
        id="$(zone_id "${group}")"
        on_control host members list |
            jq -e --arg dp "$(dp_identifier "data-plane-${group}")" --arg id "${id}" \
                '[.members[] | select(.member.identifier == $dp)] as $held |
                 ($held | length) == 2 and
                 ($held | all(.selector | startswith("plane/control/tenant/platform/profile/native/zone/\($id)/") or startswith("plane/data/tenant/platform/profile/native/zone/\($id)/")))' >/dev/null ||
            fail "data-plane-${group}'s memberships reach beyond zone ${group} (${id})"
        log "data-plane-${group}: both memberships inside zone ${group}"
    done
}

# One Dogwood occurrence of the example to `service`'s temporal interface: the fixture's document
# with the event id `id` and the instant now, or `document` as given. Prints the answer.
submit() { # service, fixture, id
    jq --arg id "$3" '.event.data.event_id = $id | .event.data.occurred_at = (now | todate)' \
        "${examples}/dogwood-session-access/$2" | submit_document "$1"
}

as_user() { # user, fixture, id
    jq --arg user "$1" --arg id "$3" \
        '.event.data.event_id = $id | .event.data.occurred_at = (now | todate)
         | .event.data.principal = "Drupe::OAuthUser::\"\($user)\""
         | .event.data.logged.input.user = $user
         | .event.data.request_context.input.user = $user' \
        "${examples}/dogwood-session-access/$2"
}

# The document on standard input, to `service`'s temporal interface, with lab-client's token for
# that Data Plane, beside the certificate it is bound to on its mutual TLS listener, read from a
# file only the lab reads.
submit_document() { # service
    local token header
    token="$(token_for "$1")"
    header="${token}.header"
    (umask 077 && printf 'authorization: Bearer %s\n' "$(cat "${token}")" >"${header}")
    curl -sS --cacert "${pki}/ca.crt" --cert "${state}/people/lab-client.crt" \
        --key "${state}/people/lab-client.key" -H "@${header}" -X POST "$(dp_endpoint "$1")/temporal/v1alpha1/events" \
        -H 'content-type: application/json' --data-binary @-
}

wait_serving_temporal() { # service, session
    local deadline=$((SECONDS + 240)) attempt=0 answer
    while :; do
        attempt=$((attempt + 1))
        answer="$(as_user "probe-$2" requests/2-read-inside-window.json "$2-probe-$1-${attempt}" | submit_document "$1")"
        jq -e '.outcome == "decided"' >/dev/null 2>&1 <<<"${answer}" && return
        [ "${SECONDS}" -lt "${deadline}" ] || fail "$1 does not serve the temporal ledger: ${answer}"
        sleep 2
    done
}

convergence_bound="${LAB_CONVERGENCE_SECONDS:-240}"

assert_temporal() {
    local phase="${1:-converge}" session answer started attempt
    case "${phase}" in
    converge)
        session="lab-$(date +%s)"
        echo "${session}" >"${state}/temporal-session"
        step "temporal-replicas: an occurrence on one replica decides on the other"
        wait_serving_temporal temporal-a "${session}"
        wait_serving_temporal temporal-b "${session}"
        answer="$(submit temporal-b requests/1-read-before-login.json "${session}-read-before-login")"
        jq -e '.outcome == "decided" and .decision == false' >/dev/null <<<"${answer}" || fail "temporal-b answered alice's first read with ${answer}"
        answer="$(submit temporal-a events/1-login-request.json "${session}-login-request")"
        jq -e '.outcome == "decided"' >/dev/null <<<"${answer}" || fail "temporal-a: ${answer}"
        answer="$(submit temporal-a events/2-login-response.json "${session}-login-response")"
        jq -e '.outcome == "accepted"' >/dev/null <<<"${answer}" || fail "temporal-a: ${answer}"
        log "temporal-a recorded alice's login"
        started=${SECONDS}
        attempt=0
        while :; do
            attempt=$((attempt + 1))
            answer="$(submit temporal-b requests/2-read-inside-window.json "${session}-read-${attempt}")"
            jq -e '.outcome == "decided" and .decision == true' >/dev/null <<<"${answer}" && break
            [ $((SECONDS - started)) -lt "${convergence_bound}" ] ||
                fail "alice's login on temporal-a did not decide on temporal-b within ${convergence_bound}s: ${answer}"
            sleep 5
        done
        log "temporal-b permits alice's read on the login temporal-a recorded, $((SECONDS - started))s later (bound ${convergence_bound}s)"

        step "temporal-replicas: after convergence an equal occurrence is no conflict and a conflict blocks"
        # The same login, byte for byte, accepted by both replicas; and one login id carrying a
        # different occurrence on each. Recorded on temporal-a in that order, so once temporal-b
        # sees the conflict it has imported the equal one too.
        local equal="equal-${session}" conflict="conflict-${session}" document
        document="$(as_user "${equal}" events/2-login-response.json "${session}-equal-login")"
        for host in temporal-a temporal-b; do
            answer="$(submit_document "${host}" <<<"${document}")"
            jq -e '.outcome == "accepted"' >/dev/null <<<"${answer}" || fail "${host}: ${answer}"
        done
        document="$(as_user "${conflict}" events/2-login-response.json "${session}-conflict-login")"
        answer="$(submit_document temporal-a <<<"${document}")"
        jq -e '.outcome == "accepted"' >/dev/null <<<"${answer}" || fail "temporal-a: ${answer}"
        answer="$(jq '.event.data.logged.input.server = "s2" | .event.data.request_context.input.server = "s2"' \
            <<<"${document}" | submit_document temporal-b)"
        jq -e '.outcome == "accepted"' >/dev/null <<<"${answer}" ||
            fail "temporal-b refused its own occurrence before it imported the other: ${answer}"
        log "both replicas accepted the equal login; each accepted its own occurrence under one id"
        # The control: before the import, temporal-b's own occurrence permits its user, so the
        # denial below is the conflict's and not its document's.
        answer="$(as_user "${conflict}" requests/2-read-inside-window.json "${session}-conflict-read-0" |
            submit_document temporal-b)"
        jq -e '.outcome == "decided" and .decision == true' >/dev/null <<<"${answer}" ||
            fail "temporal-b's own login does not count before the import: ${answer}"
        started=${SECONDS}
        attempt=0
        while :; do
            attempt=$((attempt + 1))
            answer="$(as_user "${conflict}" requests/2-read-inside-window.json "${session}-conflict-read-${attempt}" |
                submit_document temporal-b)"
            jq -e '.outcome == "decided" and .decision == false' >/dev/null <<<"${answer}" && break
            [ $((SECONDS - started)) -lt "${convergence_bound}" ] ||
                fail "the conflicting login still counts on temporal-b after ${convergence_bound}s: ${answer}"
            sleep 5
        done
        log "the conflicting login is quarantined on temporal-b once it imported temporal-a's, $((SECONDS - started))s later"
        answer="$(as_user "${equal}" requests/2-read-inside-window.json "${session}-equal-read" | submit_document temporal-b)"
        jq -e '.outcome == "decided" and .decision == true' >/dev/null <<<"${answer}" ||
            fail "the equal login no longer counts on temporal-b after the import: ${answer}"
        # What this proves is that the equal login is not a conflict and still counts; that it
        # counts once needs a count-sensitive observable no example policy has (status.md).
        log "the equal login, held by both replicas, is no conflict and still counts: temporal-b permits its user"
        ;;
    failover)
        session="$(cat "${state}/temporal-session")"
        step "temporal-replicas: temporal-a stopped, temporal-b decides on its history alone"
        answer="$(submit temporal-b requests/2-read-inside-window.json "${session}-read-failover")"
        jq -e '.outcome == "decided" and .decision == true' >/dev/null <<<"${answer}" ||
            fail "temporal-b no longer permits alice's read with temporal-a stopped: ${answer}"
        answer="$(submit temporal-b requests/4-read-other-user.json "${session}-read-bob")"
        jq -e '.outcome == "decided" and .decision == false' >/dev/null <<<"${answer}" || fail "temporal-b permitted bob on alice's login: ${answer}"
        log "temporal-b still permits alice and denies bob, with temporal-a stopped"
        ;;
    *) fail "no phase ${phase}" ;;
    esac
}

command="${1:-}"
shift || true
case "${command}" in
ca) cmd_ca "$@" ;;
serve) cmd_serve "$@" ;;
import) cmd_import "$@" ;;
offline) cmd_offline "$@" ;;
spire) cmd_spire "$@" ;;
permissions) cmd_permissions "$@" ;;
catalog) cmd_catalog "$@" ;;
enroll) cmd_enroll "$@" ;;
assert) cmd_assert "$@" ;;
pg) pg "$@" ;;
*)
    sed -n '5,25p' "$0" >&2
    exit 64
    ;;
esac
