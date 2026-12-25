#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The credentials a chart end-to-end run gives its workloads (`req1-iam-community.md` Credentials,
# Run a Plane with its credential), sourced by `scripts/chart-*-e2e.sh`: one authority, the
# domain's CA of the run, and a certificate per workload whose one URI SAN is its identifier,
# beside the DNS names it is reached by, each as the `kubernetes.io/tls` Secret the chart mounts
# (`tls.crt`, `tls.key`, `ca.crt`). Every certificate names its issuer's key and its own (RFC 5280,
# section 4.2.1), so a strict verifier accepts it. Development material: the keys are files.
#
#   source scripts/chart-pki.sh
#   pki_init "${work}"
#   pki_issue "${work}" platform-plane "URI:permguard://cluster.local/global/local-region/platform/platform-plane,DNS:pg-permguard-platform-plane" serverAuth,clientAuth
#   pki_secret "${namespace}" platform-plane "${work}" platform-plane

# The run's authority, `ca.crt` and `ca.key` in `$1`.
pki_init() {
    (
        cd "$1"
        umask 077
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
            -subj "/O=permguard-e2e/CN=permguard-e2e credential CA" \
            -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
            -addext "keyUsage=critical,keyCertSign,cRLSign" \
            -addext "subjectKeyIdentifier=hash" \
            -keyout ca.key -out ca.crt 2>/dev/null
    )
}

# `$2.crt` and `$2.key` in `$1`, the subjectAltName `$3`, the extended key usage `$4`.
pki_issue() {
    (
        cd "$1"
        umask 077
        openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=permguard-e2e/CN=$2" \
            -keyout "$2.key" -out "$2.csr" 2>/dev/null
        printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
            "$3" "$4" >"$2.ext"
        openssl x509 -req -in "$2.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
            -extfile "$2.ext" -out "$2.crt" 2>/dev/null
        rm -f "$2.csr" "$2.ext"
    )
}

# The Secret `$2` in the namespace `$1`, of `$4` in `$3`: its certificate, its key and the CA.
pki_secret() {
    kubectl --namespace "$1" create secret generic "$2" --type kubernetes.io/tls \
        --from-file=tls.crt="$3/$4.crt" --from-file=tls.key="$3/$4.key" \
        --from-file=ca.crt="$3/ca.crt" >/dev/null
}

# The Secret `$2` in the namespace `$1` holding only the CA of `$3`: the platform anchor.
pki_anchor() {
    kubectl --namespace "$1" create secret generic "$2" --from-file=ca.crt="$3/ca.crt" >/dev/null
}
