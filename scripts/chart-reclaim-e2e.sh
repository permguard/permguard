#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The drain controller on a real cluster (TD-2), on kind.
#
#   scripts/chart-reclaim-e2e.sh [data-plane image] [control-plane image] [cli image] [platform image]
#
# Defaults `permguard/{data-plane,control-plane,cli,platform-plane}:e2e`, built from the
# repository's Dockerfile with PACKAGE and BIN, and the operator's shell, `permguard/lab:local`
# (`lab/compose/Dockerfile`). The partition's Platform Plane, a control plane running the Authority
# Plane, its attestation signed by an authority this script mints (`scripts/chart-pki.sh`), and one
# group of two replicas that keep evidence, each with its Host listener and its public listener
# over TLS from Secrets this script mints, and the drain controller's CronJob every minute, acting
# as the service account `reclaim`. Every CLI call starts at the Platform Plane, from a pod of the
# cluster: the address it publishes for the Authority Plane is the control plane's Service. The
# group scales `2 → 1`, and each step is named as it runs:
#
#   admin's key read out of the control plane's volume, as the chart's notes say
#   the service account `reclaim` of `administration`, an automated operator proved by its
#   certificate (D-962), attested by the run's authority, given the reads of the memberships and the
#   streams toward the Control Plane the group follows, its certificate a Secret
#   the controller creates a fenced drain Job for the retained claim
#   the drain Job claims a new generation, recovers and prints a signed drain receipt
#   a receipt the coordinator cannot vouch for keeps the claim (it holds no membership of the replica)
#   a forced timeout never deletes an evidence claim (the Job held by an unschedulable Pod until
#     its deadline ends it; the controller keeps the claim and the Job)
#
# It needs docker, kind, kubectl, helm, jq and openssl, and pulls busybox for the ephemeral
# container that reads admin's key. The cluster is deleted at the end unless KEEP=1.
set -euo pipefail

data_plane="${1:-permguard/data-plane:e2e}"
control_plane="${2:-permguard/control-plane:e2e}"
cli="${3:-permguard/cli:e2e}"
platform_image="${4:-permguard/platform-plane:e2e}"
operator_image="${OPERATOR_IMAGE:-permguard/lab:local}"
partition=permguard://localhost/global/local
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
for image in "${data_plane}" "${control_plane}" "${cli}" "${platform_image}" "${operator_image}"; do
    kind load docker-image "${image}" --name "${cluster}"
done
k create namespace "${namespace}" >/dev/null 2>&1 || kubectl create namespace "${namespace}"

step "a private authority, the Platform and Authority Planes' attestations, the listeners' certificates"
pki="$(mktemp -d)"
pki_init "${pki}"
issue() { # name, subject (unused: the SANs say who), SANs, usage
    pki_issue "${pki}" "$1" "$3" "$4"
    pki_secret "${namespace}" "$1" "${pki}" "$1"
}
issue platform-plane "${release}-permguard-platform-plane" \
    "URI:${partition}/platform-plane,DNS:${release}-permguard-platform-plane" "serverAuth,clientAuth"
issue authority-plane "${release}-permguard-control-plane" \
    "URI:${partition}/authority-plane,DNS:${release}-permguard-control-plane" "serverAuth,clientAuth"
pki_anchor "${namespace}" platform-anchor "${pki}"
issue control-plane-host "${release}-permguard-control-plane-host" \
    "DNS:${release}-permguard-control-plane-host,DNS:${release}-permguard-control-plane-host.${namespace}.svc,DNS:${release}-permguard-control-plane-host.${namespace}.svc.cluster.local" \
    "serverAuth,clientAuth"
issue data-plane-host "${workload}" \
    "DNS:*.${workload}-headless.${namespace}.svc.cluster.local,DNS:*.${workload}-headless" \
    "serverAuth,clientAuth"
# The public listeners: the control plane's names its Authority Plane, reached here through a
# port-forward on 127.0.0.1; the group's, which fetches the Authority Plane's keys and lists itself.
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
# The development partition's Platform Plane, served by this release: it names the control plane's
# Authority Plane; the Audit and Inventory Planes this run does not start.
platform:
  identifier: ${partition}/platform-plane
  anchor: { secretName: platform-anchor }
platformPlane:
  enabled: true
  repository: "${platform_image%:*}"
  assurance: { profile: development }
  attestations: { platform: { secretName: platform-plane } }
  audit: { peer: "https://audit.permguard-e2e.invalid:5445", url: "https://audit.permguard-e2e.invalid:9443" }
  inventory: { peer: "https://inventory.permguard-e2e.invalid:5445", url: "https://inventory.permguard-e2e.invalid:10443" }
controlPlane:
  repository: "${control_plane%:*}"
  identifier: ${partition}/control-plane/local
  assurance: { profile: development }
  # Its Authority Plane's listener serves this attestation, proved under the anchor.
  attestations: { authority: { secretName: authority-plane } }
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

step "a control plane and a group of two replicas that keep evidence"
# The replicas keep evidence and this run gives them no membership, so they never record a decision
# and hold their readiness, as they must (fail closed): the run waits for the Planes it acts through
# to be ready, and for the replicas to run.
helm install "${release}" charts/permguard --namespace "${namespace}" --values "${values}" --timeout 6m
k rollout status "deployment/${release}-permguard-platform-plane" --timeout 300s
k rollout status "deployment/${release}-permguard-control-plane" --timeout 300s
k wait --for=jsonpath='{.status.phase}'=Running "pod/${workload}-0" "pod/${workload}-1" --timeout 300s >/dev/null

step "admin's key read out of the control plane's volume, as the chart's notes say"
pod="$(k get pod -l "app.kubernetes.io/instance=${release},app.kubernetes.io/component=control-plane" -o jsonpath='{.items[0].metadata.name}')"
k patch pod "${pod}" --subresource ephemeralcontainers --type strategic -p '{"spec":{"ephemeralContainers":[{"name":"admin-key","image":"busybox:1.36","command":["sleep","600"],"securityContext":{"runAsNonRoot":true,"runAsUser":65532,"runAsGroup":65532,"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},"volumeMounts":[{"name":"state","mountPath":"/v"}]}]}}' >/dev/null
k wait pod "${pod}" --for=jsonpath='{.status.ephemeralContainerStatuses[0].state.running}' --timeout=180s >/dev/null
(umask 077; k exec "${pod}" -c admin-key -- sh -c 'cat /v/volume/spaces/*/data/admin.key' >"${pki}/admin.key")
k exec "${pod}" -c admin-key -- sh -c 'rm /v/volume/spaces/*/data/admin.key'
grep -q '^access_key: pgak_' "${pki}/admin.key" || fail "the volume held no key for admin"
echo "admin's key read and removed from the volume"

step "the service account reclaim of administration, proved by its certificate, given the reads it needs"
# The operator works from a pod of the cluster, where the address the Platform Plane publishes for
# the Authority Plane, the control plane's Service, answers.
k run operator --image "${operator_image}" --image-pull-policy IfNotPresent --restart Never \
    --overrides '{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":65532},"containers":[{"name":"operator","image":"'"${operator_image}"'","command":["sleep","3600"],"volumeMounts":[{"name":"anchor","mountPath":"/anchor","readOnly":true}]}],"volumes":[{"name":"anchor","secret":{"secretName":"platform-anchor"}}]}}' >/dev/null
k wait --for=condition=Ready pod/operator --timeout 180s >/dev/null
k cp "${pki}/admin.key" operator:/tmp/admin.key >/dev/null
as_admin() {
    k exec operator -- permguard --workdir /tmp --tls-ca-file /anchor/ca.crt \
        --platform-endpoint "https://${release}-permguard-platform-plane:11443" \
        --platform "${partition}/platform-plane" --platform-anchor /anchor/ca.crt \
        --access-key "$(sed -n 's/^access_key: //p' "${pki}/admin.key")" \
        --secret-key-file /tmp/admin.key authority "$@"
}
for _ in $(seq 30); do as_admin whoami >/dev/null 2>&1 && break; sleep 2; done
reclaim="${partition}/authority-plane/tenants/administration/service-account/reclaim"
as_admin service-accounts create reclaim --tenant administration --description "the drain controller"
# The run's authority attests the controller's certificate, never an access key (D-962).
cat >"${pki}/reclaim-ca.yml" <<EOF
id: e2e-operators
format: x509
anchor: { file: ./ca.crt }
prefixes:
  - ${reclaim}
EOF
k cp "${pki}/ca.crt" operator:/tmp/ca.crt >/dev/null
k cp "${pki}/reclaim-ca.yml" operator:/tmp/reclaim-ca.yml >/dev/null
as_admin attestations set --file /tmp/reclaim-ca.yml >/dev/null
# The row the chart's `<release>-member-rights` states for it, toward the group's Control Plane.
as_admin rights set "${reclaim}" --resource "${partition}/control-plane/local" \
    --scope "membership.read@plane/control/*" \
    --scope "membership.read,streams.read@plane/data/*"
pki_issue "${pki}" reclaim "URI:${reclaim}" clientAuth
pki_secret "${namespace}" reclaim-key "${pki}" reclaim
helm upgrade "${release}" charts/permguard --namespace "${namespace}" --values "${values}" \
    --set dataPlane.drainController.enabled=true --timeout 6m
k get cronjob "${workload}-reclaim" >/dev/null || fail "no drain controller after the upgrade"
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
grep "\"outcome\":\"kept\"" <<<"${reported}" | grep -q "holds no membership" ||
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
