#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The drain controller on a real cluster (TD-2), on kind.
#
#   scripts/chart-reclaim-e2e.sh [data-plane image] [control-plane image] [cli image] [platform image] \
#       [authority-plane image]
#
# Defaults `permguard/{data-plane,control-plane,cli,platform-plane,authority-plane}:e2e`, built from
# the repository's Dockerfile with PACKAGE and BIN, and the operator's shell, `OPERATOR_IMAGE`, an
# image of `lab/compose/Dockerfile`, `permguard/lab:e2e` unless stated. The partition's Platform
# Plane, its Authority Plane and a control plane, each in a workload of its own, their credentials
# signed by an authority this script mints (`scripts/chart-pki.sh`), and one
# group of two replicas that keep evidence, each with its Operations API and its public listener
# over TLS from Secrets this script mints, and the drain controller's CronJob every minute, acting
# as the workload `reclaim` of type `administration`. Every CLI call starts at the Platform Plane,
# from a pod of the cluster: the address it publishes for the Authority Plane is that of its
# Service. The group scales `2 → 1`, and each step is named as it runs:
#
#   the chart's bootstrap bundle applied offline, as the chart's notes say: the run's authority,
#     the infrastructure's source, and the administrator, proved by a certificate
#   the workload `reclaim` of type `administration`, an automated operator proved by its
#     certificate (D-962), given by the chart's bundle the reads of the memberships and the streams
#     toward the Control Plane the group follows, its certificate a Secret
#   the controller creates a fenced drain Job for the retained claim
#   the drain Job claims a new generation, recovers and prints a signed drain receipt
#   a receipt the coordinator cannot vouch for keeps the claim (it holds no membership of the replica)
#   a forced timeout never deletes an evidence claim (the Job held by an unschedulable Pod until
#     its deadline ends it; the controller keeps the claim and the Job)
#
# Every identity is proved by a certificate of the run's authority: Permguard keeps no secret of
# any. It needs docker, kind, kubectl, helm, jq and openssl. The cluster is deleted at the end
# unless KEEP=1.
set -euo pipefail

data_plane="${1:-permguard/data-plane:e2e}"
control_plane="${2:-permguard/control-plane:e2e}"
cli="${3:-permguard/cli:e2e}"
platform_image="${4:-permguard/platform-plane:e2e}"
authority_plane="${5:-permguard/authority-plane:e2e}"
operator_image="${OPERATOR_IMAGE:-permguard/lab:e2e}"
partition=permguard://cluster.local/global/local-region/platform
cluster="${CLUSTER:-permguard-reclaim}"
namespace=permguard
release=pg
group=e2e
workload="${release}-permguard-data-plane-${group}"
claim="state-${workload}-1"
job="${workload}-drain-1"

for tool in docker kind kubectl helm jq openssl; do
    command -v "${tool}" >/dev/null || { echo "chart-reclaim-e2e: ${tool} is required" >&2; exit 2; }
done
cd "$(git rev-parse --show-toplevel)"
# shellcheck source=scripts/chart-pki.sh
source scripts/chart-pki.sh

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
k() { kubectl --namespace "${namespace}" "$@"; }
# A log read whole before it is searched: `grep -q` on a pipe would end `kubectl logs` early, and
# under `pipefail` a match would read as a failure.
log_of() { k logs "$@" 2>/dev/null || true; }

cleanup() {
    if [ "${KEEP:-0}" != "1" ]; then kind delete cluster --name "${cluster}" >/dev/null 2>&1 || true; rm -f "${TMPDIR:-/tmp}/kubeconfig-${cluster}"; fi
}
trap cleanup EXIT

step "a disposable cluster, ${cluster}"
# The disposable cluster's own kubeconfig: the caller's, and its current context, are left as they are.
export KUBECONFIG="${TMPDIR:-/tmp}/kubeconfig-${cluster}"
echo "kubeconfig ${KUBECONFIG}"
kind delete cluster --name "${cluster}" >/dev/null 2>&1 || true
kind create cluster --name "${cluster}" --wait 120s
for image in "${data_plane}" "${control_plane}" "${cli}" "${platform_image}" \
    "${authority_plane}" "${operator_image}"; do
    kind load docker-image "${image}" --name "${cluster}"
done
k create namespace "${namespace}" >/dev/null 2>&1 || kubectl create namespace "${namespace}"

step "a private authority, the Planes' credentials, the listeners' certificates"
pki="$(mktemp -d)"
pki_init "${pki}"
issue() { # name, subject (unused: the SANs say who), SANs, usage
    pki_issue "${pki}" "$1" "$3" "$4"
    pki_secret "${namespace}" "$1" "${pki}" "$1"
}
issue platform-plane "${release}-permguard-platform-plane" \
    "URI:${partition}/platform-plane,DNS:${release}-permguard-platform-plane" "serverAuth,clientAuth"
issue authority-plane "${release}-permguard-authority-plane" \
    "URI:${partition}/authority-plane,DNS:${release}-permguard-authority-plane" "serverAuth,clientAuth"
# The Control Plane trusts, and is proved to, another Host: the authority its own volume would make
# is known to no other.
issue control-plane "${release}-permguard-control-plane" \
    "URI:${partition}/control-plane/default,DNS:${release}-permguard-control-plane" "serverAuth,clientAuth"
pki_anchor "${namespace}" platform-anchor "${pki}"
issue control-plane-host "${release}-permguard-control-plane-host" \
    "DNS:${release}-permguard-control-plane-host,DNS:${release}-permguard-control-plane-host.${namespace}.svc,DNS:${release}-permguard-control-plane-host.${namespace}.svc.cluster.local" \
    "serverAuth,clientAuth"
issue data-plane-host "${workload}" \
    "DNS:*.${workload}-headless.${namespace}.svc.cluster.local,DNS:*.${workload}-headless" \
    "serverAuth,clientAuth"
# The public listeners: the control plane's, and the group's, which fetches the Authority Plane's
# keys and lists itself.
issue control-plane-tls "${release}-permguard-control-plane" \
    "DNS:${release}-permguard-control-plane,DNS:${release}-permguard-control-plane.${namespace}.svc,DNS:${release}-permguard-control-plane.${namespace}.svc.cluster.local,IP:127.0.0.1" \
    "serverAuth"
issue data-plane-tls "${workload}" \
    "DNS:${workload},DNS:${workload}.${namespace}.svc,DNS:*.${workload}-headless.${namespace}.svc.cluster.local,DNS:*.${workload}-headless" \
    "serverAuth"
# What the drain controller verifies the coordinator and the Authority Plane against.
k create secret generic reclaim-ca --from-file=ca.crt="${pki}/ca.crt" >/dev/null

values="$(mktemp)"
cat >"${values}" <<EOF
developmentMode: true
autogenerate: true
image: { registry: "", pullPolicy: IfNotPresent, tag: e2e }
# The Authority Plane's volume outlives a stop: \`bootstrap\` applies the bundle to it offline.
persistence: { enabled: true, size: 128Mi }
# The development partition's Platform Plane, served by this release: it names its
# Authority Plane, and the Audit and Inventory Planes this run does not start.
platform:
  identifier: ${partition}/platform-plane
  anchor: { secretName: platform-anchor }
# The first administrator, proved by a certificate of the run's authority.
authorityPlane:
  repository: "${authority_plane%:*}"
  assurance: { profile: development }
  # Its listener serves this credential, proved under the anchor.
  credentials: { authority: { secretName: authority-plane } }
  administrator: { name: administrator, source: e2e }
platformPlane:
  enabled: true
  repository: "${platform_image%:*}"
  assurance: { profile: development }
  credentials: { platform: { secretName: platform-plane } }
  # The run's authority proves the Hosts and Planes, the administrator and the drain controller.
  infrastructure:
    sources:
      - name: e2e
        kind: x509
        anchor: { pem: $(jq -Rs . <"${pki}/ca.crt") }
  audit: { peer: "https://audit.permguard-e2e.invalid:5445", url: "https://audit.permguard-e2e.invalid:9443" }
  inventory: { peer: "https://inventory.permguard-e2e.invalid:5445", url: "https://inventory.permguard-e2e.invalid:10443" }
controlPlane:
  repository: "${control_plane%:*}"
  identifier: ${partition}/control-plane/default
  assurance: { profile: development }
  credentials: { control: { secretName: control-plane } }
  tls: { secretName: control-plane-tls }
  hostListener: { enabled: true, tls: { secretName: control-plane-host } }
dataPlane:
  repository: "${data_plane%:*}"
  tls: { secretName: data-plane-tls }
  hostListener: { enabled: true, tls: { secretName: data-plane-host } }
  # Enabled once its key is a Secret, below.
  drainController:
    enabled: false
    repository: "${cli%:*}"
    schedule: "* * * * *"
    jobDeadlineSeconds: 90
    credential: { secretName: reclaim-key }
    tls: { secretName: reclaim-ca }
  groups:
    - name: ${group}
      selector: plane/data/*
      replicas: 2
      assurance: { profile: development }
      evidence: { mode: required }
      persistence: { enabled: true, size: 64Mi }
      extraConfig:
        operations:
          keys: { enabled: "true", publish_ahead: 5m, rotate_every: 1h, retain: 1d }
          secrets: { provider: directory }
          audit: { pseudonym: { enabled: true, key_ref: audit-pseudonym, key_version: "v1" } }
EOF

step "an Authority Plane, a control plane and a group of two replicas that keep evidence"
# The replicas keep evidence and this run gives them no membership, so they never record a decision
# and hold their readiness, as they must (fail closed): the run waits for the Planes it acts through
# to be ready, and for the replicas to run.
helm install "${release}" charts/permguard --namespace "${namespace}" --values "${values}" --timeout 6m
k rollout status "deployment/${release}-permguard-platform-plane" --timeout 300s
k rollout status "deployment/${release}-permguard-authority-plane" --timeout 300s
k rollout status "deployment/${release}-permguard-control-plane" --timeout 300s
k wait --for=jsonpath='{.status.phase}'=Running "pod/${workload}-0" "pod/${workload}-1" --timeout 300s >/dev/null

step "the chart's bootstrap bundle applied offline, as the chart's notes say"
# The Authority Plane issues no token before \`bootstrap\` (SEC-061): the bundle the chart renders,
# applied once on its volume, every replica stopped, from a pod that mounts it.
ap="${release}-permguard-authority-plane"
k get configmap "${release}-permguard-bootstrap" -o jsonpath='{.data.bootstrap\.yaml}' >"${pki}/bootstrap.yaml"
k create configmap bootstrap-bundle --from-file=bootstrap.yaml="${pki}/bootstrap.yaml" >/dev/null
k scale "deployment/${ap}" --replicas 0
k wait --for=delete pod -l "app.kubernetes.io/instance=${release},app.kubernetes.io/component=authority-plane" --timeout 180s >/dev/null
# The pod the chart's notes describe: what the Authority Plane's server container mounts, its
# volume, its configuration, its credentials and the platform's anchor, and the bundle, with no
# Service links as in the chart's pods; the command reads the Authority Plane's identifier from its
# credential and \`platform.anchor\` from that configuration.
overrides="$(k get "deployment/${ap}" -o json | jq -c --arg image "${operator_image}" '
    .spec.template.spec as $pod
    | ($pod.containers[] | select(.name == "authority-plane")) as $server
    | {spec: {securityContext: $pod.securityContext, enableServiceLinks: $pod.enableServiceLinks,
        containers: [{name: "bootstrap", image: $image,
            command: ["permguard", "authority", "bootstrap", "--volume", "/var/lib/permguard/volume",
                "--server-config", "/etc/permguard/config.yml", "--file", "/bundle/bootstrap.yaml"],
            volumeMounts: ($server.volumeMounts + [{name: "bundle", mountPath: "/bundle", readOnly: true}])}],
        volumes: ($pod.volumes + [{name: "bundle", configMap: {name: "bootstrap-bundle"}}])}}')"
k run bootstrap --image "${operator_image}" --image-pull-policy IfNotPresent --restart Never --overrides "${overrides}" >/dev/null
k wait --for=jsonpath='{.status.phase}'=Succeeded pod/bootstrap --timeout 180s >/dev/null ||
    fail "bootstrap did not apply the bundle: $(k logs pod/bootstrap 2>&1 | tail -5)"
k delete pod/bootstrap configmap/bootstrap-bundle >/dev/null
k scale "deployment/${ap}" --replicas 1
k rollout status "deployment/${ap}" --timeout 300s
echo "the bundle applied: the source e2e and the administrator"

step "the workload reclaim of type administration, proved by its certificate, given the reads it needs"
# The operator works from a pod of the cluster, where the address the Platform Plane publishes for
# the Authority Plane, its Service, answers.
pki_issue "${pki}" administrator "URI:${partition}/identity-pool/default/identity/administrator" clientAuth
k run operator --image "${operator_image}" --image-pull-policy IfNotPresent --restart Never \
    --overrides '{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65532},"containers":[{"name":"operator","image":"'"${operator_image}"'","command":["sleep","3600"],"volumeMounts":[{"name":"anchor","mountPath":"/anchor","readOnly":true}]}],"volumes":[{"name":"anchor","secret":{"secretName":"platform-anchor"}}]}}' >/dev/null
k wait --for=condition=Ready pod/operator --timeout 180s >/dev/null
k cp "${pki}/administrator.crt" operator:/tmp/administrator.pem >/dev/null
k cp "${pki}/administrator.key" operator:/tmp/administrator.key >/dev/null
as_admin() {
    k exec operator -- permguard --workdir /tmp --tls-ca-file /anchor/ca.crt \
        --platform-endpoint "https://${release}-permguard-platform-plane:11443" \
        --platform "${partition}/platform-plane" --platform-anchor /anchor/ca.crt \
        --credential-cert /tmp/administrator.pem --credential-key /tmp/administrator.key authority "$@"
}
for _ in $(seq 30); do as_admin whoami >/dev/null 2>&1 && break; sleep 2; done
reclaim="${partition}/identity-pool/default/workload/reclaim"
pki_issue "${pki}" reclaim "URI:${reclaim}" clientAuth
pki_secret "${namespace}" reclaim-key "${pki}" reclaim
helm upgrade "${release}" charts/permguard --namespace "${namespace}" --values "${values}" \
    --set dataPlane.drainController.enabled=true --timeout 6m
k get cronjob "${workload}-reclaim" >/dev/null || fail "no drain controller after the upgrade"
# The identity the chart's bundle states for it, toward the group's Control Plane, proved by the
# run's authority, the infrastructure's source.
k get configmap "${release}-permguard-bootstrap" -o jsonpath='{.data.bootstrap\.yaml}' >"${pki}/bootstrap.yaml"
grep -q "workload/reclaim" "${pki}/bootstrap.yaml" || fail "the bundle names no drain controller"
k cp "${pki}/bootstrap.yaml" operator:/tmp/bootstrap.yaml >/dev/null
as_admin identities apply --file /tmp/bootstrap.yaml >/dev/null
echo "the drain controller acts as reclaim"

step "the controller creates a fenced drain Job for the retained claim"
k scale "statefulset/${workload}" --replicas 1
k wait --for=delete "pod/${workload}-1" --timeout 180s
for _ in $(seq 60); do k get job "${job}" >/dev/null 2>&1 && break; sleep 5; done
k get job "${job}" >/dev/null || fail "no drain Job ${job} after five minutes"
echo "drain Job ${job} created"

step "the drain Job claims a new generation, recovers and prints a signed drain receipt"
k wait --for=condition=Complete "job/${job}" --timeout 300s || {
    k logs "job/${job}" --all-containers >&2 || true
    fail "the drain Job did not complete"
}
claimed="$(log_of "job/${job}" -c claim)"
grep "is claimed at generation" <<<"${claimed}" || fail "the Job claimed no generation"
grep -q '^{"drain_receipt"' <<<"$(log_of "job/${job}" -c data-plane)" || fail "the Job printed no receipt"
echo "the receipt is printed"

step "a receipt the coordinator cannot vouch for keeps the claim"
# The coordinator holds no membership of this replica: nothing pins the identity the receipt names.
for _ in $(seq 24); do
    pass="$(k get pods -l app.kubernetes.io/component=drain-controller --sort-by=.metadata.creationTimestamp -o name | tail -1)"
    [ -n "${pass}" ] && grep -q "\"claim\":\"${claim}\".*\"outcome\":\"kept\"" <<<"$(log_of "${pass}")" && break
    sleep 5
done
reported="$(log_of "${pass}" | grep "\"claim\":\"${claim}\"" || true)"
[ -n "${reported}" ] || fail "the controller reported nothing for ${claim}"
echo "${reported}"
kept="$(grep "\"outcome\":\"kept\"" <<<"${reported}" || true)"
grep -q "holds no membership" <<<"${kept}" ||
    fail "the controller did not keep ${claim} for the missing membership"
k get pvc "${claim}" >/dev/null || fail "${claim} was deleted"
echo "${claim} kept"

step "a forced timeout never deletes an evidence claim"
# The next drain Job cannot be scheduled: its deadline ends it, which is a forced timeout.
k delete job "${job}" --wait=true >/dev/null
template="$(k get configmap "${workload}-drain-job" -o jsonpath='{.data.job\.json}')"
held="$(jq -c '.spec.template.spec.nodeSelector = {"permguard.com/none": "true"}' <<<"${template}")"
k create configmap "${workload}-drain-job" --from-literal=job.json="${held}" --dry-run=client -o yaml | k apply -f - >/dev/null
for _ in $(seq 60); do k get job "${job}" >/dev/null 2>&1 && break; sleep 5; done
k wait --for=condition=Failed "job/${job}" --timeout 300s >/dev/null || fail "the held Job did not fail"
reason="$(k get job "${job}" -o jsonpath='{.status.conditions[?(@.type=="Failed")].reason}')"
echo "the drain Job failed: ${reason}"
[ "${reason}" = "DeadlineExceeded" ] || fail "the Job failed for ${reason}, not its deadline"
for _ in $(seq 24); do
    pass="$(k get pods -l app.kubernetes.io/component=drain-controller --sort-by=.metadata.creationTimestamp -o name | tail -1)"
    grep -q "DeadlineExceeded" <<<"$(log_of "${pass}")" && break
    sleep 5
done
reported="$(log_of "${pass}" | grep "\"claim\":\"${claim}\"" || true)"
echo "${reported}"
grep -q "never authorizes" <<<"${reported}" || fail "the controller did not report the forced timeout"
k get pvc "${claim}" >/dev/null || fail "${claim} was deleted after a forced timeout"
k get job "${job}" >/dev/null || fail "the failed Job was deleted"
echo "${claim} and the failed Job kept"

printf '\nok: chart-reclaim-e2e\n'
