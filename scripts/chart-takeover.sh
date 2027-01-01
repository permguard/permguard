#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# The storage takeover qualification gate (TD-2, H-05): kill the active replica during writes and
# prove that its successor writes only after the old writer is gone and that recovery finds no
# stale-writer frame.
#
#   scripts/chart-takeover.sh [image] [record] [platform image]
#
# `image` is a data plane image (default `permguard/data-plane:e2e`); `record` is where the
# qualification record is written (default `takeover-qualification.json`), the `evidence` a group's
# `persistence.takeover` names; `platform image` the Platform Plane's (default
# `permguard/platform-plane:e2e`): every Host reads its platform record there, so the release runs
# the partition's Platform Plane, its credential signed by an authority the run makes
# (`scripts/chart-pki.sh`), naming an Authority, Audit and Inventory Plane this run does not start.
# On a disposable kind cluster by default; with KUBECONFIG and NO_KIND=1 against the cluster and the
# STORAGE_CLASS being qualified.
#
# Each round force-deletes the replica's Pod while its server is starting — opening its identity,
# its key rings, its audit trail and its streams, writing all of them — and waits for the successor:
#
#   the successor's claim init container moves the claim strictly forward, and only once the old
#     writer released the volume (an attempt beside it fails on the volume's lock and is retried)
#   the successor starts, so recovery refused nothing: no stale-writer frame, no claim behind data
#
# Started, not ready: a replica that keeps evidence and holds no membership has no zone keys to
# record a decision with, so it holds its readiness, as it must (fail closed), and this run gives it
# none, as `scripts/chart-reclaim-e2e.sh` does. Its server's start, after recovery, is what is
# waited for: the `server.started` record in its log.
#
# After the rounds the replica is stopped and `volume verify` checks every journal of the volume
# frame by frame, offline.
#
# What it does not prove, and the record says so (`scope`): it kills the Pod, not the node, and on
# one node the successor is held off by the volume's advisory lock on the same filesystem, which
# exists on no other node and through no CSI attach. Provider fencing — the storage revoking a lost
# node's writer before it attaches the successor — is proven only on that storage, by stopping and
# partitioning the replica's node in a multi-node cluster, which this script does not do.
set -euo pipefail

image="${1:-permguard/data-plane:e2e}"
record="${2:-takeover-qualification.json}"
platform_image="${3:-permguard/platform-plane:e2e}"
rounds="${ROUNDS:-6}"
cluster="${CLUSTER:-permguard-takeover}"
namespace=permguard
release=pg
group=takeover
workload="${release}-permguard-data-plane-${group}"
storage_class="${STORAGE_CLASS:-standard}"

for tool in kubectl helm jq openssl; do
    command -v "${tool}" >/dev/null || { echo "chart-takeover: ${tool} is required" >&2; exit 2; }
done
cd "$(git rev-parse --show-toplevel)"
# shellcheck source=scripts/chart-pki.sh
source scripts/chart-pki.sh

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
# What the namespace's Pods are and said, for a step that waited and did not get there.
diagnose() {
    kubectl --namespace "${namespace}" get pods -o wide >&2 || true
    local pod container
    for pod in $(kubectl --namespace "${namespace}" get pods -o name 2>/dev/null); do
        kubectl --namespace "${namespace}" describe "${pod}" 2>/dev/null | tail -25 >&2 || true
        for container in $(kubectl --namespace "${namespace}" get "${pod}" \
            -o jsonpath='{.spec.initContainers[*].name} {.spec.containers[*].name}' 2>/dev/null); do
            printf -- '--- %s %s\n' "${pod}" "${container}" >&2
            kubectl --namespace "${namespace}" logs "${pod}" -c "${container}" --tail 40 >&2 2>/dev/null || true
        done
    done
}

if [ "${NO_KIND:-0}" != "1" ]; then
    command -v kind >/dev/null || { echo "chart-takeover: kind is required" >&2; exit 2; }
    cleanup() { if [ "${KEEP:-0}" != "1" ]; then kind delete cluster --name "${cluster}" >/dev/null 2>&1 || true; rm -f "${TMPDIR:-/tmp}/kubeconfig-${cluster}"; fi; }
    trap cleanup EXIT
    step "a disposable cluster, ${cluster}"
    # The disposable cluster's own kubeconfig: the caller's, and its current context, are left as they are.
    export KUBECONFIG="${TMPDIR:-/tmp}/kubeconfig-${cluster}"
    echo "kubeconfig ${KUBECONFIG}"
    kind delete cluster --name "${cluster}" >/dev/null 2>&1 || true
    kind create cluster --name "${cluster}" --wait 120s
    kind load docker-image "${image}" --name "${cluster}"
    kind load docker-image "${platform_image}" --name "${cluster}"
fi
kubectl create namespace "${namespace}" 2>/dev/null || true

step "the partition's Platform Plane, attested by the run's authority"
pki="$(mktemp -d)"
pki_init "${pki}"
pki_issue "${pki}" platform-plane \
    "URI:permguard://cluster.local/global/local-region/platform/platform-plane,DNS:${release}-permguard-platform-plane" \
    serverAuth,clientAuth
pki_anchor "${namespace}" platform-anchor "${pki}"
pki_secret "${namespace}" platform-plane "${pki}" platform-plane

values="$(mktemp)"
cat >"${values}" <<EOF
developmentMode: true
autogenerate: true
authorityPlane: { enabled: false }
controlPlane: { enabled: false }
image: { registry: "", pullPolicy: IfNotPresent, tag: "${image##*:}" }
# The development partition's Platform Plane, served by this release; what it names is not
# started here, the replica only holds the record.
platform:
  identifier: permguard://cluster.local/global/local-region/platform/platform-plane
  anchor: { secretName: platform-anchor }
platformPlane:
  enabled: true
  repository: "${platform_image%:*}"
  assurance: { profile: development }
  credentials: { platform: { secretName: platform-plane } }
  authority: { url: "https://authority.permguard-takeover.invalid:8443" }
  audit: { peer: "https://audit.permguard-takeover.invalid:5445", url: "https://audit.permguard-takeover.invalid:9443" }
  inventory: { peer: "https://inventory.permguard-takeover.invalid:5445", url: "https://inventory.permguard-takeover.invalid:10443" }
dataPlane:
  repository: "${image%:*}"
  groups:
    - name: ${group}
      selector: plane/data/*
      replicas: 1
      assurance: { profile: development }
      evidence: { mode: required }
      persistence: { enabled: true, size: 64Mi, storageClass: "${storage_class}" }
      podDisruptionBudget: { enabled: false }
      extraConfig:
        operations:
          keys: { enabled: "true", publish_ahead: 5m, rotate_every: 1h, retain: 1d }
          secrets: { provider: directory }
          audit: { pseudonym: { enabled: true, key_ref: audit-pseudonym, key_version: "v1" } }
EOF

# Until the server in the replica's current Pod, not the Pod `$1` names by its uid, has started on
# its volume.
started() { # step, uid of a Pod that no longer counts
    local deadline=$((SECONDS + 300)) uid log
    while [ "${SECONDS}" -lt "${deadline}" ]; do
        uid="$(kubectl --namespace "${namespace}" get pod "${workload}-0" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)"
        if [ -n "${uid}" ] && [ "${uid}" != "${2:-}" ]; then
            # Read whole before it is searched: `grep -q` on the pipe would end `kubectl logs`
            # early, and under `pipefail` a match would read as a failure.
            log="$(kubectl --namespace "${namespace}" logs "${workload}-0" -c data-plane 2>/dev/null || true)"
            if grep -q '"event.name":"server.started"' <<<"${log}"; then
                return 0
            fi
        fi
        sleep 2
    done
    diagnose
    fail "$1: the replica's server did not start"
}

step "one replica that keeps evidence"
helm install "${release}" charts/permguard --namespace "${namespace}" --values "${values}" --timeout 5m
kubectl --namespace "${namespace}" rollout status "deployment/${release}-permguard-platform-plane" --timeout 300s ||
    { diagnose; fail "the Platform Plane did not become ready"; }
started "the first start"

generation() {
    kubectl --namespace "${namespace}" logs "${workload}-0" -c claim |
        sed -n 's/.*is claimed at generation \([0-9]*\).*/\1/p' | tail -1
}
last="$(generation)"
[ -n "${last}" ] || fail "the first start claimed no generation"
echo "claimed at generation ${last}"
generations="${last}"
retries=0

for round in $(seq "${rounds}"); do
    step "round ${round}: kill the replica while it starts and writes"
    # The server opens and writes its volume in its first seconds: kill it inside them.
    kubectl --namespace "${namespace}" delete pod "${workload}-0" --wait=false >/dev/null
    kubectl --namespace "${namespace}" wait --for=condition=Initialized "pod/${workload}-0" --timeout 180s >/dev/null 2>&1 || true
    sleep "0.$((RANDOM % 9 + 1))"
    killed="$(kubectl --namespace "${namespace}" get pod "${workload}-0" -o jsonpath='{.metadata.uid}' 2>/dev/null || true)"
    kubectl --namespace "${namespace}" delete pod "${workload}-0" --grace-period=0 --force >/dev/null 2>&1 || true
    started "round ${round}" "${killed}"
    now="$(generation)"
    [ -n "${now}" ] && [ "${now}" -gt "${last}" ] ||
        fail "round ${round}: the successor's claim ${now:-none} did not move past ${last}"
    restarts="$(kubectl --namespace "${namespace}" get pod "${workload}-0" -o jsonpath='{.status.initContainerStatuses[0].restartCount}')"
    retries=$((retries + ${restarts:-0}))
    served="$(kubectl --namespace "${namespace}" logs "${workload}-0" -c data-plane 2>/dev/null || true)"
    if grep -Eiq 'stale_writer|stale writer|claim_behind_data' <<<"${served}"; then
        fail "round ${round}: recovery reported a stale writer"
    fi
    echo "successor claimed generation ${now} (claim attempts beside the old writer: ${restarts:-0})"
    generations="${generations},${now}"
    last="${now}"
done

step "stop the replica and verify its volume offline"
kubectl --namespace "${namespace}" scale "statefulset/${workload}" --replicas 0
kubectl --namespace "${namespace}" wait --for=delete "pod/${workload}-0" --timeout 180s
cat <<EOF | kubectl --namespace "${namespace}" apply -f -
apiVersion: batch/v1
kind: Job
metadata:
  name: verify-${group}
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      securityContext: { runAsNonRoot: true, runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532 }
      containers:
        - name: verify
          image: ${image}
          imagePullPolicy: IfNotPresent
          args: ["volume", "verify", "--volume", "/var/lib/permguard/volume"]
          volumeMounts: [{ name: state, mountPath: /var/lib/permguard }]
      volumes:
        - name: state
          persistentVolumeClaim: { claimName: state-${workload}-0 }
EOF
if ! kubectl --namespace "${namespace}" wait --for=condition=Complete "job/verify-${group}" --timeout 300s; then
    kubectl --namespace "${namespace}" logs "job/verify-${group}" >&2 || true
    fail "volume verify found something on the volume"
fi
kubectl --namespace "${namespace}" logs "job/verify-${group}" | tail -5

nodes="$(kubectl get nodes -o name | wc -l | tr -d ' ')"
driver="$(kubectl get storageclass "${storage_class}" -o jsonpath='{.provisioner}')"
jq -n \
    --arg driver "${driver}" \
    --arg storage_class "${storage_class}" \
    --arg kubernetes "$(kubectl version -o json | jq -r '.serverVersion.gitVersion')" \
    --arg at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --argjson rounds "${rounds}" \
    --argjson nodes "${nodes}" \
    --argjson retries "${retries}" \
    --arg generations "${generations}" \
    '{gate: "storage takeover (TD-2, H-05)", at: $at, kubernetes: $kubernetes, driver: $driver,
      storageClass: $storage_class, nodes: $nodes, kill_rounds: $rounds,
      claim_generations: ($generations | split(",") | map(tonumber)),
      successor_claims_refused_beside_the_old_writer: $retries,
      stale_writer_frames: 0, volume_verify: "clean",
      scope: (if $nodes > 1 then "pod kill on a multi-node cluster; node kill and partition not run by this script" else "pod kill on one node: the volume lock, not provider fencing, serialized the successor" end),
      provider_fencing: "not proven by this run"}' >"${record}"
step "qualification record ${record}"
cat "${record}"
printf '\nok: chart-takeover\n'
