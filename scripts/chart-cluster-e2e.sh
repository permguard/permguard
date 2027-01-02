#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The chart as a partition (`req1-iam-community.md` Platform Plane, Memberships), on kind: the
# Platform Plane, the Authority, the Audit and the Inventory Plane, one Control Plane, and
# two Data Planes in two groups that join it at start, each Plane and each Host attested by an
# authority this script mints (`scripts/chart-pki.sh`). Each step is named as it runs:
#
#   the chart's bootstrap bundle applied offline: the run's authority, the infrastructure's source,
#     the cluster's identities bound to it, and the administrator, proved by a certificate
#   every Host reads its platform record from the release's Platform Plane, proved under the anchor
#   each Host attested by its own host_id, issued once its identity is made
#   the chart's bootstrap bundle applied again, its groups' identities among them, as an administrator
#   the catalog holds a ledger in each group's zone, its policies applied
#   each group granted by the membership its ConfigMap states; each replica joins at start
#   a workload's token, bound to its certificate, decides on every member, its permissions alone
#   no token decides nothing on a member
#   a revoked token is refused once the member holds the list that says so
#   the evaluation latency on a member, token verification on, within the TS-5 objective
#   every Host of the release, each Plane's own, registers at the Audit Plane and ships there
#   the Authority Plane's workload turned off and on, and rolled back both ways, finds its volume and
#     its Host again, and the release uninstalled and installed again finds every one (ISO-018)
#
#   scripts/chart-cluster-e2e.sh
#
# Every Host runs `development`: from `production` a credential's key is refused as a file a
# Secret mounts, readable by the Pod's group, and is kept in an HSM or a KMS this cluster has none
# of. The images are `permguard/{authority,control,data,platform,audit,inventory}-plane:e2e`, each the
# Plane's own server, built from the lab image, `LAB_IMAGE`, `permguard/lab:e2e` unless stated
# (`docker build -f lab/compose/Dockerfile -t permguard/lab:e2e .`), which is read and never changed.
# The operator acts from a pod of that image, where the addresses the Platform Plane publishes answer.
# Every identity is proved by a certificate of the run's authority: Permguard keeps no secret of any.
# It needs docker, kind, kubectl, helm 4, jq, openssl and curl: Helm 3 does not roll back to a
# revision whose claim was kept meanwhile.
#
# The cluster is this run's own: one of its name that exists already is refused, never taken or
# deleted, and the one the run made is deleted at the end unless KEEP=1. `CLUSTER` names another,
# `permguard-cluster-e2e-<suffix>`.
set -euo pipefail

cluster="${CLUSTER:-permguard-cluster-e2e}"
lab_image="${LAB_IMAGE:-permguard/lab:e2e}"
namespace=pg
release=pg
partition=permguard://cluster.local/global/local-region/platform
platform="${partition}/platform-plane"
control_plane="${partition}/control-plane/billing"
administrator="${partition}/identity-pool/default/identity/administrator"
for tool in docker kind kubectl helm jq openssl curl; do
    command -v "${tool}" >/dev/null || { echo "chart-cluster-e2e: ${tool} is required" >&2; exit 2; }
done
# A cluster of somebody else is never touched: only a name of this script's, and only when it is free.
case "${cluster}" in
    permguard-cluster-e2e | permguard-cluster-e2e-*) ;;
    *) echo "chart-cluster-e2e: CLUSTER is ${cluster}: name it permguard-cluster-e2e-<suffix>" >&2; exit 2 ;;
esac
clusters="$(kind get clusters 2>/dev/null)" || { echo "chart-cluster-e2e: kind does not list its clusters: is docker running?" >&2; exit 2; }
if grep -qxF "${cluster}" <<<"${clusters}"; then
    echo "chart-cluster-e2e: the cluster ${cluster} exists already, and this run takes or deletes none it did not make: delete it (kind delete cluster --name ${cluster}), or name another with CLUSTER" >&2
    exit 2
fi
case "$(helm version --template '{{.Version}}')" in
    v3.*) echo "chart-cluster-e2e: helm 4 is required: Helm 3 rolls back to no revision whose claim was kept" >&2; exit 2 ;;
esac
cd "$(git rev-parse --show-toplevel)"
# shellcheck source=scripts/chart-pki.sh
source scripts/chart-pki.sh
step() { printf '\n== %s\n' "$*"; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

work="$(mktemp -d)"
created=false
forwards=()
stop_forwards() {
    for pid in ${forwards[@]+"${forwards[@]}"}; do
        kill "${pid}" 2>/dev/null || true
        wait "${pid}" 2>/dev/null || true
    done
    forwards=()
}
cleanup() {
    local status=$?
    stop_forwards
    if [ "${created}" = true ]; then
        # A run that failed says what its pods said before the cluster goes.
        if [ "${status}" != 0 ]; then
            kubectl --namespace "${namespace}" get pods -o wide >&2 2>/dev/null || true
            for pod in $(kubectl --namespace "${namespace}" get pods -o name 2>/dev/null); do
                echo "--- ${pod}" >&2
                kubectl --namespace "${namespace}" logs "${pod}" --all-containers --tail 25 >&2 2>/dev/null || true
            done
        fi
        if [ "${KEEP:-0}" = "1" ]; then
            echo "kept: the cluster ${cluster} and ${work}, its kubeconfig among the files"
            return
        fi
        kind delete cluster --name "${cluster}" >/dev/null 2>&1 || true
    fi
    rm -rf "${work}"
}
trap cleanup EXIT

step "images"
# Each Plane its own server, as the chart deploys it: one that runs another Plane's settings, or
# needs another Plane beside it, fails here.
for plane in authority-plane control-plane data-plane platform-plane audit-plane inventory-plane; do
    printf 'FROM %s\nUSER root\nRUN cp /usr/local/bin/permguard-%s /usr/local/bin/permguard\nUSER 65532:65532\nENTRYPOINT ["/usr/local/bin/permguard"]\nCMD ["/etc/permguard/config.yml"]\n' "${lab_image}" "${plane}" |
        docker build -q -t "permguard/${plane}:e2e" - >/dev/null
    log "permguard/${plane}:e2e"
done

step "a disposable cluster, ${cluster}"
# Beside the run's other files, so a creation that fails leaves none behind.
export KUBECONFIG="${work}/kubeconfig"
# Its own from here on: a creation that fails leaves nothing, and one that is not this run's is not
# deleted by it.
kind create cluster --name "${cluster}" --wait 120s
created=true
for image in permguard/authority-plane:e2e permguard/control-plane:e2e permguard/data-plane:e2e \
    permguard/platform-plane:e2e permguard/audit-plane:e2e permguard/inventory-plane:e2e "${lab_image}"; do
    kind load docker-image "${image}" --name "${cluster}"
done
kubectl create namespace "${namespace}"
k() { kubectl --namespace "${namespace}" "$@"; }

step "the run's authority, and each Plane's credential"
pki_init "${work}"
attest() { # name, identifier, DNS name
    pki_issue "${work}" "$1" "URI:$2,DNS:$3,DNS:localhost,IP:127.0.0.1" serverAuth,clientAuth
    pki_secret "${namespace}" "$1" "${work}" "$1"
}
attest platform-plane "${platform}" "${release}-permguard-platform-plane"
attest authority-plane "${partition}/authority-plane" "${release}-permguard-authority-plane"
attest control-plane "${control_plane}" "${release}-permguard-control-plane"
attest audit-plane "${partition}/audit-plane/default" "${release}-permguard-audit-plane"
attest inventory-plane "${partition}/inventory-plane/default" "${release}-permguard-inventory-plane"
# Each group's Data Plane, its replica 0 by its ordinal.
for group in eu us; do
    pki_issue "${work}" "data-${group}" "URI:${partition}/data-plane/${group},DNS:localhost" serverAuth,clientAuth
    k create secret generic "data-${group}" --from-file=0.crt="${work}/data-${group}.crt" \
        --from-file=0.key="${work}/data-${group}.key" --from-file=ca.crt="${work}/ca.crt" >/dev/null
done
pki_anchor "${namespace}" platform-anchor "${work}"
# The public listeners' certificates, by the DNS names the callers reach them by.
pki_issue "${work}" public "DNS:${release}-permguard-control-plane-host,DNS:${release}-permguard-inventory-plane,DNS:${release}-permguard-data-plane-eu,DNS:${release}-permguard-data-plane-us,DNS:localhost,IP:127.0.0.1" serverAuth
pki_secret "${namespace}" public "${work}" public
# The groups' Operations API, which a member needs to join and follow its tasks, by each replica's
# name under its group's headless Service.
dp_names=""
for group in eu us; do
    headless="${release}-permguard-data-plane-${group}-headless"
    dp_names="${dp_names}${dp_names:+,}DNS:*.${headless}.${namespace}.svc.cluster.local,DNS:*.${headless}"
done
pki_issue "${work}" data-plane-host "${dp_names}" serverAuth,clientAuth
pki_secret "${namespace}" data-plane-host "${work}" data-plane-host
log "secrets platform-plane, authority-plane, control-plane, audit-plane, inventory-plane, data-eu, data-us, public, data-plane-host"

# The Hosts' own credentials name their host_id, made at their first start: none before it.
hosts_attested=false
groups_attested=false
# The bootstrap bundle names the first administrator until `bootstrap` has made them: after it,
# the bundle applied again leaves their identity as the run has made it.
bootstrapped=false
# Off, the partition's Authority Plane is still named where it answered: nothing of another Plane's
# configuration moves with it.
authority_runs=true
values() { # acme zone id, beta zone id
    local host_control="" host_shared="" host_data=""
    if [ "${hosts_attested}" = true ]; then
        host_control="host: { secretName: host-control-plane }, "
        host_shared=true
    fi
    if [ "${groups_attested}" = true ]; then
        host_data="host: { secretName: host-data-GROUP }, "
    fi
    shared() { # plane, space
        if [ -n "${host_shared}" ]; then
            printf '{ host: { secretName: host-%s }, %s: { secretName: %s } }' "$1" "$2" "$1"
        else
            printf '{ %s: { secretName: %s } }' "$2" "$1"
        fi
    }
    local administrator_values="administrator: { name: administrator, source: e2e }"
    [ "${bootstrapped}" = true ] && administrator_values=""
    local authority_url=""
    [ "${authority_runs}" = true ] || authority_url="https://${release}-permguard-authority-plane:8443"
    cat <<EOF
developmentMode: true
autogenerate: true
image: { registry: "", pullPolicy: Never, tag: e2e }
persistence: { enabled: true, size: 128Mi }
platform:
  identifier: ${platform}
  anchor: { secretName: platform-anchor }
authorityPlane:
  enabled: ${authority_runs}
  repository: permguard/authority-plane
  assurance: { profile: development }
  # Its listener serves its credential, proved under the anchor.
  credentials: $(shared authority-plane authority)
  ${administrator_values}
platformPlane:
  enabled: true
  repository: permguard/platform-plane
  assurance: { profile: development }
  credentials: $(shared platform-plane platform)
  authority: { url: "${authority_url}" }
  # The run's authority proves every Host and Plane, and the administrator.
  infrastructure:
    sources:
      - name: e2e
        kind: x509
        anchor: { pem: $(jq -Rs . <"${work}/ca.crt") }
auditPlane:
  enabled: true
  repository: permguard/audit-plane
  assurance: { profile: development }
  # Its credential too: an auditor proves the Audit Plane by it.
  tls: { secretName: audit-plane }
  credentials: $(shared audit-plane audit)
inventoryPlane:
  enabled: true
  repository: permguard/inventory-plane
  assurance: { profile: development }
  tls: { secretName: public }
  credentials: $(shared inventory-plane inventory)
controlPlane:
  repository: permguard/control-plane
  identifier: ${control_plane}
  assurance: { profile: development }
  # Its public listener presents its credential: a client proves the Control Plane it names by it.
  tls: { secretName: control-plane }
  credentials: { ${host_control}control: { secretName: control-plane } }
  hostListener: { enabled: true, tls: { secretName: public } }
  extraConfig:
    operations:
      keys: { enabled: "true", publish_ahead: 5m, rotate_every: 1h, retain: 1d }
      secrets: { provider: directory }
      audit: { pseudonym: { enabled: true, key_ref: audit-pseudonym, key_version: "v1" } }
    controlPlane:
      keys: { enabled: "true" }
dataPlane:
  enabled: $([ -n "${1:-}" ] && echo true || echo false)
  repository: permguard/data-plane
  # TLS on the decision listener: a bearer token is never sent in the clear.
  tls: { secretName: public }
  hostListener: { enabled: true, tls: { secretName: data-plane-host } }
  extraConfig:
    operations:
      keys: { enabled: "true", publish_ahead: 5m, rotate_every: 1h, retain: 1d }
      secrets: { provider: directory }
      audit: { pseudonym: { enabled: true, key_ref: audit-pseudonym, key_version: "v1" } }
    dataPlane:
      mirrors: { enabled: "true", interval: "15s" }
      # The run's workload has a certificate and no DPoP key: the listener asks for the certificate
      # its token is bound to.
      public:
        http: { tls: { client_auth: credential } }
        grpc: { tls: { client_auth: credential } }
  groups:
    - name: eu
      identifier: ${partition}/data-plane/eu
      selector: plane/data/tenant/platform/profile/native/zone/${1:-none}/*
      replicas: 1
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: true, size: 64Mi }
      credentials: { ${host_data//GROUP/eu}data: { secretName: data-eu } }
    - name: us
      identifier: ${partition}/data-plane/us
      selector: plane/data/tenant/platform/profile/native/zone/${2:-none}/*
      replicas: 1
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: true, size: 64Mi }
      credentials: { ${host_data//GROUP/us}data: { secretName: data-us } }
EOF
}
values >"${work}/values.yaml"

step "the partition's Platform, Authority, Audit and Inventory Planes, and the Control Plane"
helm install "${release}" charts/permguard --namespace "${namespace}" --values "${work}/values.yaml" --wait --timeout 6m
cp="${release}-permguard-control-plane"
ap="${release}-permguard-authority-plane"
for workload in "${ap}" "${cp}"; do k rollout status "deployment/${workload}" --timeout 300s; done

forward() { # target, local port, remote port
    # A port another process holds would answer for this cluster: refused rather than reused.
    if (: <"/dev/tcp/127.0.0.1/$2") 2>/dev/null; then
        fail "port $2 is already taken on this computer"
    fi
    # kubectl itself in the background, so its pid is the one stopped at the end.
    kubectl --namespace "${namespace}" port-forward "$1" "$2:$3" >/dev/null 2>&1 &
    forwards+=("$!")
    for _ in $(seq 1 60); do (: <"/dev/tcp/127.0.0.1/$2") 2>/dev/null && return; sleep 1; done
    fail "no port-forward to $1"
}
# The host_id a Host's discovery publishes, through a port-forward to its operations surface. A pod
# that runs may not listen yet, and kubectl ends a forward its pod refused: each try has its own.
port=25443
host_id_of() { # a pod or a service
    local host_id="" deadline=$((SECONDS + 120))
    while [ -z "${host_id}" ]; do
        # Said, never left empty: two that are missing would be taken for the same one.
        [ "${SECONDS}" -lt "${deadline}" ] || fail "$1 publishes no host_id"
        forward "$1" "${port}" 5443
        host_id="$(curl -fsS "http://127.0.0.1:${port}/.well-known/server-configuration" 2>/dev/null | jq -er '.host_id')" || host_id=""
        kill "${forwards[${#forwards[@]}-1]}" 2>/dev/null || true
        # Gone before the next one takes its port: a caller's `$(…)` keeps no count of them.
        wait "${forwards[${#forwards[@]}-1]}" 2>/dev/null || true
        [ -n "${host_id}" ] || sleep 2
    done
    printf '%s\n' "${host_id}"
}

step "the chart's bootstrap bundle applied offline: the run's authority, the cluster's identities and the administrator"
# The Authority Plane issues no token before `bootstrap` (SEC-061): the bundle the chart renders,
# applied once on its volume, every replica stopped, from a pod of the lab image that mounts it.
k get configmap "${release}-permguard-bootstrap" -o jsonpath='{.data.bootstrap\.yaml}' >"${work}/bootstrap.yaml"
grep -q "identity/administrator" "${work}/bootstrap.yaml" || fail "the bundle names no administrator"
k create configmap bootstrap-bundle --from-file=bootstrap.yaml="${work}/bootstrap.yaml" >/dev/null
k scale "deployment/${ap}" --replicas 0
k wait --for=delete pod -l "app.kubernetes.io/component=authority-plane" --timeout 180s >/dev/null
# The pod the chart's notes describe: what the Authority Plane's server container mounts, its
# volume, its configuration, its credentials and the platform's anchor, and the bundle, with no
# Service links as in the chart's pods; the command reads the Authority Plane's identifier from its
# credential and `platform.anchor` from that configuration.
overrides="$(k get "deployment/${ap}" -o json | jq -c --arg image "${lab_image}" '
    .spec.template.spec as $pod
    | ($pod.containers[] | select(.name == "authority-plane")) as $server
    | {spec: {securityContext: $pod.securityContext, enableServiceLinks: $pod.enableServiceLinks,
        containers: [{name: "bootstrap", image: $image,
            command: ["permguard", "authority", "bootstrap", "--volume", "/var/lib/permguard/volume",
                "--server-config", "/etc/permguard/config.yml", "--file", "/bundle/bootstrap.yaml"],
            volumeMounts: ($server.volumeMounts + [{name: "bundle", mountPath: "/bundle", readOnly: true}])}],
        volumes: ($pod.volumes + [{name: "bundle", configMap: {name: "bootstrap-bundle"}}])}}')"
k run bootstrap --image "${lab_image}" --image-pull-policy Never --restart Never --overrides "${overrides}" >/dev/null
k wait --for=jsonpath='{.status.phase}'=Succeeded pod/bootstrap --timeout 180s >/dev/null ||
    fail "bootstrap did not apply the bundle: $(k logs pod/bootstrap 2>&1 | tail -5)"
k delete pod/bootstrap configmap/bootstrap-bundle >/dev/null
k scale "deployment/${ap}" --replicas 1
k rollout status "deployment/${ap}" --timeout 300s
bootstrapped=true
values >"${work}/values.yaml"
log "the bundle applied: the source e2e, the cluster's identities admitting it, and the administrator"

step "the operator: the administrator, by a certificate the run's authority issues, working from a pod of the cluster"
pki_issue "${work}" administrator "URI:${administrator}" clientAuth
k run operator --image "${lab_image}" --image-pull-policy Never --restart Never \
    --overrides '{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65532},"containers":[{"name":"operator","image":"'"${lab_image}"'","command":["sleep","7200"],"volumeMounts":[{"name":"anchor","mountPath":"/anchor","readOnly":true}]}],"volumes":[{"name":"anchor","secret":{"secretName":"platform-anchor"}}]}}' >/dev/null
k wait --for=condition=Ready pod/operator --timeout 180s >/dev/null
k exec operator -- mkdir -p /tmp/work
k cp "${work}/administrator.crt" operator:/tmp/work/administrator.pem >/dev/null
for file in administrator.key ca.crt bootstrap.yaml; do k cp "${work}/${file}" "operator:/tmp/work/${file}" >/dev/null; done
# The CLI's working directory is /tmp/work, or the workspace `workdir` names.
base() {
    k exec -i operator -- permguard -o json -w "${workdir:-/tmp/work}" --tls-ca-file /anchor/ca.crt \
        --platform-endpoint "https://${release}-permguard-platform-plane:11443" --platform "${platform}" \
        --platform-anchor /anchor/ca.crt "$@"
}
pg() { base --credential-cert /tmp/work/administrator.pem --credential-key /tmp/work/administrator.key "$@"; }

step "every Host reads its platform record from the release's Platform Plane, proved under the anchor"
pg platform show | jq -e --arg a "${partition}/audit-plane/default" '.audit.identifier == $a' >/dev/null ||
    fail "the Platform Plane does not name the release's Audit Plane"
pg platform show | jq -e '.infrastructure.sources == [{"name": "e2e", "kind": "x509"}]' >/dev/null ||
    fail "the Platform Plane does not name the run's authority as the infrastructure's source"
for component in authority-plane control-plane audit-plane inventory-plane; do
    k rollout status "deployment/${release}-permguard-${component}" --timeout 300s
done
log "the Platform Plane names the release's Authority, Audit and Inventory Planes; every Host is ready on its record"
for _ in $(seq 30); do pg authority whoami >/dev/null 2>&1 && break; sleep 2; done
pg authority whoami | jq -e --arg id "${administrator}" '.subject == $id' >/dev/null ||
    fail "the administrator's certificate is not taken: $(pg authority whoami 2>&1 | tr -d '\n' | cut -c1-200)"
log "the administrator is proved by the source e2e"

step "each Host attested by its own host_id, issued once its identity is made"
for component in authority-plane control-plane platform-plane audit-plane inventory-plane; do
    host_id="$(host_id_of "deployment/${release}-permguard-${component}")"
    pki_issue "${work}" "host-${component}" "URI:${partition}/host/${host_id}" clientAuth
    pki_secret "${namespace}" "host-${component}" "${work}" "host-${component}"
    log "${component}: host ${host_id}"
done
hosts_attested=true
values >"${work}/values.yaml"
# Each Plane over one claim is replaced, not surged (D-WP35-19): after an upgrade, every new pod
# rolled out, and the Authority Plane answering again, before anything is asked of it.
settle() {
    local component
    for component in platform-plane authority-plane control-plane audit-plane inventory-plane; do
        k rollout status "deployment/${release}-permguard-${component}" --timeout 300s >/dev/null
    done
    for _ in $(seq 60); do pg authority whoami >/dev/null 2>&1 && return; sleep 2; done
    fail "the Authority Plane does not answer after the upgrade"
}
helm upgrade "${release}" charts/permguard --namespace "${namespace}" --values "${work}/values.yaml" --wait --timeout 6m
settle

step "the administrator's permissions toward the Control Plane and the Hosts"
pg authority identities permissions attach administrator --resource "${control_plane}" \
    --permission "zone-manager@plane/control/*" \
    --permission "membership-manager@plane/control/tenant/platform/*" \
    --permission "operator@plane/control/tenant/platform/*" \
    --permission "membership-manager@plane/data/tenant/platform/*" \
    --permission "operator@plane/data/tenant/platform/*" \
    --permission "ledger-manager@plane/control/tenant/platform/profile/native/*" \
    --permission "ledger-pusher@plane/control/tenant/platform/profile/native/*" >/dev/null
pg authority identities permissions attach administrator --resource "${partition}/host/" \
    --permission "operator@host" >/dev/null
pg authority identities permissions attach administrator --resource "${partition}/audit-plane/default" \
    --permission "auditor@plane/audit/*" >/dev/null
log "the administrator manages zones, ledgers and memberships, reads the Hosts, and audits them"

step "the catalog holds a ledger in each group's zone, its policies applied"
control() { pg --control-plane "${control_plane}" --control-endpoint "https://${cp}:6443" "$@"; }
host_api="https://${cp}-host:5444"
identity="$(pg --host-endpoint "${host_api}" host identity show --host "${partition}/host/$(host_id_of "deployment/${cp}")" | jq -er '.first_fingerprint')"
k exec operator -- mkdir -p /tmp/work/workspaces
for name in acme beta; do
    control zones create "${name}" >/dev/null
    control ledgers create main --zone "${name}" >/dev/null
    workspace="${work}/workspace-${name}"
    mkdir -p "${workspace}"
    cp -R examples/basics/. "${workspace}"
    rm -rf "${workspace}/.permguard" "${workspace}/rego"
    # The Cedar partition alone, its interface named: a Rego partition carries a schema, which the
    # sample's does not.
    cat >"${workspace}/manifest.yml" <<'MANIFEST'
metadata: { kind: policy, name: basics, description: The basics' Cedar partition. }
runtimes:
  cedar:
    language: { name: cedar, constraint: ">=4.0.0" }
    engine: { name: permguard, constraint: ">=0.1.0 <0.2.0" }
partitions:
  cedar:
    runtime: cedar
    interfaces: [permguard.api.pdp.native.v1]
    schema: true
    input: { type: permguard.cedar.entities.v1, required: false }
profiles:
  default: { type: permguard.api.pdp.native.v1, partitions: [cedar] }
MANIFEST
    k cp "${workspace}" "operator:/tmp/work/workspaces/${name}" >/dev/null
    ws() { workdir="/tmp/work/workspaces/${name}" pg "$@"; }
    ws init >/dev/null
    ws remote add origin "${control_plane}" --url "https://${cp}:6443" --identity "${identity}" >/dev/null
    ws checkout "origin/tenants/platform/profile/native/zones/${name}/ledgers/main" >/dev/null
    ws apply -m "the e2e's basics policies" >/dev/null
done
zone="$(control zones list | jq -er '.zones[] | select(.name == "acme") | .id')"
beta="$(control zones list | jq -er '.zones[] | select(.name == "beta") | .id')"
ledger="$(control ledgers list --zone acme | jq -er '.ledgers[] | select(.name == "main") | .id')"
log "acme/main (${zone}/${ledger}) and beta/main applied"

step "the chart's bootstrap bundle applied again, its groups' identities among them, as an administrator"
values "${zone}" "${beta}" >"${work}/values.yaml"
helm upgrade "${release}" charts/permguard --namespace "${namespace}" --values "${work}/values.yaml" --timeout 6m >/dev/null
settle
k get configmap "${release}-permguard-bootstrap" -o jsonpath='{.data.bootstrap\.yaml}' >"${work}/bootstrap.yaml"
k cp "${work}/bootstrap.yaml" operator:/tmp/work/bootstrap.yaml >/dev/null
pg authority identity-sources apply --file /tmp/work/bootstrap.yaml --type administration >/dev/null
pg authority identities apply --file /tmp/work/bootstrap.yaml >/dev/null
log "the bundle's $(grep -c '^- identifier:' "${work}/bootstrap.yaml") identities applied"

step "each group granted by the membership its ConfigMap states; each replica joins at start"
for group in eu us; do
    membership="$(k get configmap "${release}-permguard-data-plane-${group}-membership" -o json)"
    for kind in control data; do
        selector="$(jq -r --arg kind "${kind}" '.data[$kind + ".selector"] // empty' <<<"${membership}")"
        [ -n "${selector}" ] || continue
        jq -r --arg kind "${kind}" '.data[$kind + ".tasks.json"]' <<<"${membership}" >"${work}/${group}-${kind}-tasks.json"
        k cp "${work}/${group}-${kind}-tasks.json" "operator:/tmp/work/${group}-${kind}-tasks.json" >/dev/null
        pg --host-endpoint "${host_api}" host members grants create \
            --prefix "${partition}/data-plane/${group}" --selector "${selector}" \
            --tasks "/tmp/work/${group}-${kind}-tasks.json" --approval automatic \
            --auto-approve-limit 1 --expires 2099-01-01T00:00:00Z --min-assurance development \
            --space "${control_plane}" >/dev/null
    done
    # The replica's Host attested by its host_id, by its ordinal, once its identity is made: once
    # the upgrade that enabled the group has made its pod, and it runs.
    for _ in $(seq 150); do k get pod "${release}-permguard-data-plane-${group}-0" >/dev/null 2>&1 && break; sleep 2; done
    k wait --for=jsonpath='{.status.phase}'=Running "pod/${release}-permguard-data-plane-${group}-0" --timeout 300s >/dev/null
    host_id="$(host_id_of "pod/${release}-permguard-data-plane-${group}-0")"
    pki_issue "${work}" "host-data-${group}" "URI:${partition}/host/${host_id}" clientAuth
    k create secret generic "host-data-${group}" --from-file=0.crt="${work}/host-data-${group}.crt" \
        --from-file=0.key="${work}/host-data-${group}.key" --from-file=ca.crt="${work}/ca.crt" >/dev/null
    log "${group}: granted, host ${host_id}"
done
groups_attested=true
values "${zone}" "${beta}" >"${work}/values.yaml"
helm upgrade "${release}" charts/permguard --namespace "${namespace}" --values "${work}/values.yaml" --timeout 6m >/dev/null
settle
k delete pod "${release}-permguard-data-plane-eu-0" "${release}-permguard-data-plane-us-0" --wait=false >/dev/null
deadline=$((SECONDS + 300))
until [ "$(pg --host-endpoint "${host_api}" host members list --space "${control_plane}" 2>/dev/null | jq '[.members[] | select(.status == "active")] | length')" -ge 2 ]; do
    [ "${SECONDS}" -lt "${deadline}" ] || fail "the replicas did not join"
    sleep 3
done
log "eu-0 and us-0 joined, active"

step "a workload's token, bound to its certificate, decides on every member, its permissions alone"
# An application's automation is a workload of the pool, of type `application`, proved by its
# certificate: Permguard holds no secret of it.
workload="${partition}/identity-pool/default/workload/e2e"
pg authority identities create e2e --type application --source e2e --subject "${workload}" >/dev/null
pg authority identities permissions attach e2e --resource "${partition}/data-plane/" \
    --permission "evaluator@plane/data/tenant/platform/profile/native/*" >/dev/null
pki_issue "${work}" e2e "URI:${workload}" clientAuth
k cp "${work}/e2e.crt" operator:/tmp/work/e2e.pem >/dev/null
k cp "${work}/e2e.key" operator:/tmp/work/e2e.key >/dev/null
token_for() { # group, file
    # The command writes a token over no file that is there.
    k exec operator -- rm -f "/tmp/work/$1.jwt"
    k exec operator -- permguard -o json -w /tmp/work --tls-ca-file /anchor/ca.crt \
        --platform-endpoint "https://${release}-permguard-platform-plane:11443" --platform "${platform}" \
        --platform-anchor /anchor/ca.crt --credential-cert /tmp/work/e2e.pem --credential-key /tmp/work/e2e.key \
        authority token --resource "${partition}/data-plane/$1" --out "/tmp/work/$1.jwt" >/dev/null
    k cp "operator:/tmp/work/$1.jwt" "$2" >/dev/null
}
forward "pod/${release}-permguard-data-plane-eu-0" 27443 7443
forward "pod/${release}-permguard-data-plane-us-0" 27444 7443
request="$(jq -c --arg zone "${zone}" --arg ledger "${ledger}" '. + {zone: $zone, ledger: $ledger}' examples/basics/requests/permit.json)"
decide() { # port, token file or none
    local bearer=()
    [ "$2" != none ] && bearer=(-H "authorization: Bearer $(cat "$2")")
    # The certificate the token is bound to, presented on the connection that carries it.
    curl -sS --cacert "${work}/ca.crt" --cert "${work}/e2e.crt" --key "${work}/e2e.key" \
        ${bearer[@]+"${bearer[@]}"} -H 'content-type: application/json' \
        --data "${request}" "https://localhost:$1/access/v1/evaluation" || true
}
token_for eu "${work}/eu.jwt"
deadline=$((SECONDS + 240))
until jq -e '.decision == true' >/dev/null 2>&1 <<<"$(decide 27443 "${work}/eu.jwt")"; do
    [ "${SECONDS}" -lt "${deadline}" ] || fail "eu-0 does not decide on the token: $(decide 27443 "${work}/eu.jwt")"
    sleep 3
done
token_for us "${work}/us.jwt"
request="$(jq -c --arg zone "${beta}" '. + {zone: $zone, ledger: "main"}' examples/basics/requests/permit.json)"
deadline=$((SECONDS + 240))
until jq -e '.decision == true' >/dev/null 2>&1 <<<"$(decide 27444 "${work}/us.jwt")"; do
    [ "${SECONDS}" -lt "${deadline}" ] || fail "us-0 does not decide on the token: $(decide 27444 "${work}/us.jwt")"
    sleep 3
done
request="$(jq -c --arg zone "${zone}" --arg ledger "${ledger}" '. + {zone: $zone, ledger: $ledger}' examples/basics/requests/permit.json)"
log "eu-0 and us-0 decide, each on a token for itself, verified under the keys it fetched from the Authority Plane"

step "no token decides nothing on a member"
answer="$(decide 27443 none)"
jq -e '.decision == true' >/dev/null 2>&1 <<<"${answer}" && fail "eu-0 decided with no token: ${answer}"
log "eu-0 refuses a request with no token"

step "the evaluation latency on a member, token verification on, within the TS-5 objective"
header="${work}/eu.header"
(umask 077 && printf 'authorization: Bearer %s\n' "$(cat "${work}/eu.jwt")" >"${header}")
# One connection, many requests: what a client with a pool sees, not a handshake per decision.
urls=()
# Every option is stated again after `--next`, which resets them, the output and its timing included.
for _ in $(seq 1 400); do urls+=(-o /dev/null -w '%{http_code} %{time_total}\n' --cacert "${work}/ca.crt" --cert "${work}/e2e.crt" --key "${work}/e2e.key" -H "@${header}" -H 'content-type: application/json' --data "${request}" https://localhost:27443/access/v1/evaluation --next); done
curl -sS "${urls[@]::${#urls[@]}-1}" >"${work}/latency"
[ "$(grep -vc '^200 ' "${work}/latency")" = 0 ] ||
    fail "not every decision was answered 200: $(cut -d' ' -f1 "${work}/latency" | sort | uniq -c | tr '\n' ' ')"
cut -d' ' -f2 "${work}/latency" | sort -n >"${work}/latency.sorted"
count="$(wc -l <"${work}/latency.sorted" | tr -d ' ')"
p50="$(awk -v n="${count}" 'NR == int(n * 0.50) + 1 { printf "%.1f", $1 * 1000 }' "${work}/latency.sorted")"
p99="$(awk -v n="${count}" 'NR == int(n * 0.99) + 1 { printf "%.1f", $1 * 1000 }' "${work}/latency.sorted")"
objective="$(jq -r '.p99_ms.disabled' bench/slo.json)"
log "${count} decisions on eu-0 with its token: p50 ${p50} ms, p99 ${p99} ms; objective p99 ${objective} ms"
awk -v p="${p99}" -v o="${objective}" 'BEGIN { exit !(p <= o) }' || fail "p99 ${p99} ms passes the ${objective} ms objective"

step "a revoked token is refused once the member holds the list that says so"
claims_of() { # token file
    cut -d. -f2 "$1" | tr '_-' '/+' | awk '{ while (length($0) % 4) $0 = $0 "="; print }' | base64 -d 2>/dev/null
}
jti="$(claims_of "${work}/eu.jwt" | jq -er '.jti')"
pg authority tokens revoke "${jti}" >/dev/null
started=${SECONDS}
until grep -q unauthenticated <<<"$(decide 27443 "${work}/eu.jwt")"; do
    [ $((SECONDS - started)) -lt 240 ] || fail "eu-0 still decides on the revoked ${jti}"
    sleep 5
done
log "eu-0 refuses ${jti} $((SECONDS - started)) s after its revocation"

step "every Host, each Plane's own, registers at the Audit Plane and ships its trail there"
hosts() { # every Host of the release, by what runs it
    local component group host_id
    for component in platform-plane authority-plane control-plane audit-plane inventory-plane; do
        host_id="$(host_id_of "deployment/${release}-permguard-${component}")"
        printf '%s %s\n' "${component}" "${host_id}"
    done
    for group in eu us; do
        host_id="$(host_id_of "pod/${release}-permguard-data-plane-${group}-0")"
        printf '%s %s\n' "data-plane-${group}-0" "${host_id}"
    done
}
hosts >"${work}/hosts"
# A Host's contact is a batch or a heartbeat, each taken under its registration alone: one without
# `operations.keys` registers nowhere, and is not listed.
silent() {
    local live
    live="$(pg audit hosts 2>/dev/null | jq -r '.hosts[] | select(.state == "live") | .host_id')" || live=""
    while read -r runs host_id; do
        grep -qxF "${host_id}" <<<"${live}" || printf '%s ' "${runs}"
    done <"${work}/hosts"
}
deadline=$((SECONDS + 300))
until [ -z "$(silent)" ]; do
    [ "${SECONDS}" -lt "${deadline}" ] || fail "the Audit Plane hears nothing of: $(silent)($(pg audit hosts 2>&1 | tr -d '\n' | cut -c1-300))"
    sleep 5
done
log "the Audit Plane holds the $(wc -l <"${work}/hosts" | tr -d ' ') Hosts of the release, each live"

step "the Authority Plane's workload turned off and on finds its volume and its Host again"
claims() { # every claim of the release, by its name and its uid: one made again has another
    k get pvc --selector "app.kubernetes.io/instance=${release}" -o json |
        jq -cS '[.items[] | {(.metadata.name): .metadata.uid}] | add'
}
same() { # what happened
    local now
    now="$(claims)"
    [ "${now}" = "${claimed}" ] || fail "after $1 the release's claims are ${now}, not ${claimed}"
    hosts >"${work}/hosts.now"
    diff "${work}/hosts" "${work}/hosts.now" >&2 || fail "after $1 a Host is another one"
    log "after $1: the same claims, and every Host the one it was"
}
revision() { helm history "${release}" --namespace "${namespace}" --output json | jq -er '.[-1].revision'; }
without_authority() { # what happened
    for _ in $(seq 90); do [ -z "$(k get pod --selector app.kubernetes.io/component=authority-plane -o name)" ] && break; sleep 2; done
    [ -z "$(k get pod,deployment --selector app.kubernetes.io/component=authority-plane -o name)" ] ||
        fail "after $1 the Authority Plane still runs"
    [ "$(claims)" = "${claimed}" ] || fail "$1 took a claim of the release: $(claims), not ${claimed}"
    log "after $1: no Authority Plane, and its claim is there"
}
claimed="$(claims)"
jq -e --arg claim "${ap}" 'has($claim) and length == 7' <<<"${claimed}" >/dev/null ||
    fail "the release's claims are not one of each Host: ${claimed}"
authority_runs=false
values "${zone}" "${beta}" >"${work}/values.yaml"
helm upgrade "${release}" charts/permguard --namespace "${namespace}" --values "${work}/values.yaml" --timeout 6m >/dev/null
off="$(revision)"
without_authority "the workload turned off"
authority_runs=true
values "${zone}" "${beta}" >"${work}/values.yaml"
helm upgrade "${release}" charts/permguard --namespace "${namespace}" --values "${work}/values.yaml" --timeout 6m >/dev/null
on="$(revision)"
# It answers the administrator: the identities are on the volume it took back.
settle
same "the workload turned on again"

step "a rollback to a revision without it leaves its volume, and one to a revision with it takes it back"
helm rollback "${release}" "${off}" --namespace "${namespace}" --timeout 6m >/dev/null
without_authority "a rollback to the revision without it"
helm rollback "${release}" "${on}" --namespace "${namespace}" --timeout 6m >/dev/null
settle
same "a rollback to the revision with it"

step "the release uninstalled leaves every volume, and installed again takes each back"
stop_forwards
helm uninstall "${release}" --namespace "${namespace}" --wait --timeout 6m >/dev/null
for _ in $(seq 90); do [ -z "$(k get pod --selector "app.kubernetes.io/instance=${release}" -o name)" ] && break; sleep 2; done
[ -z "$(k get pod,deployment,statefulset --selector "app.kubernetes.io/instance=${release}" -o name)" ] ||
    fail "the release uninstalled still runs: $(k get pod,deployment,statefulset --selector "app.kubernetes.io/instance=${release}" -o name | tr '\n' ' ')"
[ "$(claims)" = "${claimed}" ] || fail "the uninstall took a claim of the release: $(claims), not ${claimed}"
log "after the uninstall: nothing runs, and every claim is there"
helm install "${release}" charts/permguard --namespace "${namespace}" --values "${work}/values.yaml" --timeout 6m >/dev/null
settle
for group in eu us; do k rollout status "statefulset/${release}-permguard-data-plane-${group}" --timeout 300s >/dev/null; done
same "the release uninstalled and installed again"
# What the volumes hold serves: the member decides on a new token, under the policies it had.
forward "pod/${release}-permguard-data-plane-eu-0" 27445 7443
token_for eu "${work}/eu.jwt"
deadline=$((SECONDS + 240))
until jq -e '.decision == true' >/dev/null 2>&1 <<<"$(decide 27445 "${work}/eu.jwt")"; do
    [ "${SECONDS}" -lt "${deadline}" ] || fail "eu-0 does not decide after the reinstall: $(decide 27445 "${work}/eu.jwt")"
    sleep 3
done
log "eu-0 decides again, on a token of the same Authority Plane"

printf '\nok: chart-cluster-e2e\n'
