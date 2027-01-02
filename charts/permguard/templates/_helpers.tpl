{{/*
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
*/}}

{{- define "permguard.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "permguard.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "permguard.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Labels on every object. */}}
{{- define "permguard.labels" -}}
helm.sh/chart: {{ include "permguard.chart" . }}
app.kubernetes.io/name: {{ include "permguard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: permguard
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* The labels a selector matches on: only the ones that never change for a running release. */}}
{{- define "permguard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "permguard.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "permguard.componentLabels" -}}
{{ include "permguard.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "permguard.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "permguard.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
An image reference: by its digest when `digest` names one (TD-4: what was verified is what runs),
else with the chart's appVersion as the tag unless one is set.
*/}}
{{- define "permguard.image" -}}
{{- $registry := .root.Values.image.registry -}}
{{- $name := .repository -}}
{{- if $registry -}}
{{- $name = printf "%s/%s" $registry .repository -}}
{{- end -}}
{{- if .digest -}}
{{- printf "%s@%s" $name .digest -}}
{{- else -}}
{{- printf "%s:%s" $name (default .root.Chart.AppVersion .root.Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/*
The `verify-image` init container (TD-4), first in every Permguard Pod when `imageVerification` is
on: `gh attestation verify` of the digest the Pod runs, under the release's provenance policy. Takes
the `permguard.image` dict, with an optional `name` for a second image the Pod runs; renders a list
item, or nothing.
*/}}
{{- define "permguard.verifyImage" -}}
{{- $iv := .root.Values.imageVerification -}}
{{- if $iv.enabled }}
- name: {{ .name | default "verify-image" }}
  image: {{ $iv.verifier.image }}
  imagePullPolicy: IfNotPresent
  args:
    - attestation # `gh attestation verify`, gh's own command for the image's build attestation
    - verify
    - {{ printf "oci://%s" (include "permguard.image" .) | quote }}
    - --repo
    - {{ $iv.repository | quote }}
    - --signer-workflow
    - {{ $iv.signerWorkflow | quote }}
    - --source-ref
    - {{ default (printf "refs/tags/v%s" .root.Chart.AppVersion) $iv.sourceRef | quote }}
    - --deny-self-hosted-runners
  env:
    - name: GH_TOKEN
      valueFrom:
        secretKeyRef:
          name: {{ $iv.tokenSecret.name }}
          key: {{ $iv.tokenSecret.key }}
    - name: HOME
      value: /tmp
    - name: GH_NO_UPDATE_NOTIFIER
      value: "1"
  securityContext:
    {{- toYaml .root.Values.securityContext | nindent 4 }}
  resources:
    {{- toYaml $iv.verifier.resources | nindent 4 }}
  volumeMounts:
    - name: verify-image-home
      mountPath: /tmp
{{- end }}
{{- end -}}

{{/* The verifier's writable home, beside a read-only root filesystem: a list item, or nothing. */}}
{{- define "permguard.verifyImageVolume" -}}
{{- if .Values.imageVerification.enabled }}
- name: verify-image-home
  emptyDir:
    sizeLimit: 16Mi
{{- end }}
{{- end -}}

{{/*
The probes. Both point at the Server Host operations port (still named `telemetry` in the stable
chart values), never at the public one: probing the port that faces the world means a load
balancer's health check and a client's request share a connection limit, and the first thing that
fails under load is the check that says whether anything is wrong.
*/}}
{{- define "permguard.probes" -}}
{{- $probes := .root.Values.probes -}}
livenessProbe:
  httpGet:
    path: {{ $probes.liveness.path }}
    port: telemetry
  initialDelaySeconds: {{ $probes.liveness.initialDelaySeconds }}
  periodSeconds: {{ $probes.liveness.periodSeconds }}
  timeoutSeconds: {{ $probes.liveness.timeoutSeconds }}
  failureThreshold: {{ $probes.liveness.failureThreshold }}
readinessProbe:
  httpGet:
    path: {{ $probes.readiness.path }}
    port: telemetry
  initialDelaySeconds: {{ $probes.readiness.initialDelaySeconds }}
  periodSeconds: {{ $probes.readiness.periodSeconds }}
  timeoutSeconds: {{ $probes.readiness.timeoutSeconds }}
  failureThreshold: {{ $probes.readiness.failureThreshold }}
{{- if $probes.startup.enabled }}
startupProbe:
  httpGet:
    path: {{ $probes.startup.path }}
    port: telemetry
  periodSeconds: {{ $probes.startup.periodSeconds }}
  failureThreshold: {{ $probes.startup.failureThreshold }}
{{- end }}
{{- end -}}

{{/* The scrape annotations, for a Prometheus that reads them rather than a ServiceMonitor. */}}
{{- define "permguard.metricsAnnotations" -}}
{{- if .root.Values.metrics.annotations }}
prometheus.io/scrape: "true"
prometheus.io/path: /metrics
prometheus.io/port: {{ .telemetryPort | quote }}
{{- end }}
{{- end -}}

{{/*
Whether a component keeps its state in a volume of its own, per replica.

# Why this is a switch and not a deduction

A volume per replica means a StatefulSet, and a Deployment cannot become a StatefulSet in place:
Kubernetes rejects the change, so an operator upgrading a release would have to delete the workload
and recreate it. Deducing the kind from "temporal and replicated" would make that happen to
somebody who only edited a replica count, which is not a decision a chart should take on their
behalf. So it is opted into, and `checks.yaml` refuses the combinations that need it without it.
*/}}
{{- define "permguard.perReplica" -}}
{{- if include "permguard.persists" (dict "root" .root "plane" .plane) -}}
{{- if .root.Values.persistence.perReplica }}true{{ end -}}
{{- end -}}
{{- end -}}

{{/*
The workload kind a component is deployed as.

A StatefulSet exactly when each replica needs its own volume: it is what gives a pod a stable name
and a claim that follows it across a reschedule. Everything else is a Deployment, because a
StatefulSet's ordered, one-at-a-time rollout is a cost with nothing to buy for a plane whose
replicas are interchangeable.
*/}}
{{- define "permguard.workloadKind" -}}
{{- if include "permguard.perReplica" (dict "root" .root "plane" .plane) -}}
StatefulSet
{{- else -}}
Deployment
{{- end -}}
{{- end -}}

{{/*
Whether one component keeps its state on a PersistentVolume.

`persistence.enabled` is the default for every component, and a component may override it —
because one switch cannot express what a real installation needs: a control plane holds authority
and wants a volume, while a replicated data plane is a mirror and must NOT share one with its own
replicas. Takes `(dict "root" $ "plane" $plane)`, answers "true" or "".
*/}}
{{- define "permguard.persists" -}}
{{- $plane := .plane -}}
{{- $default := .root.Values.persistence.enabled -}}
{{- if and $plane $plane.persistence (kindIs "bool" $plane.persistence.enabled) -}}
{{- if $plane.persistence.enabled }}true{{ end -}}
{{- else -}}
{{- if $default }}true{{ end -}}
{{- end -}}
{{- end -}}

{{/*
The claim of a workload that keeps its state on one volume: the one place a single workload's
claim is written, the all-in-one's too. Takes `(dict "root" $ "component" …)`.

Kept, as the claims of a data plane group are by their StatefulSet: it holds the Host's keys, its
state and its trail, so Helm deletes it in no upgrade that turns its workload off, in no rollback to
a revision of 0.4.5 or later without it and in no uninstall of one. Its deletion is an operation of
its own. The workload turned on again, or the release installed again under its name, takes it back.

An upgrade and a rollback read the annotation of the live claim (`update`, pkg/kube/client.go of Helm
4.3.3), so one 0.4.4 made is safe in the upgrade once it is annotated by hand. An uninstall reads that
of the manifest stored with the release (`filterManifestsToKeep`, pkg/action/resource_policy.go), so
after a rollback to 0.4.4 it deletes the claim.
*/}}
{{- define "permguard.claim" -}}
{{- $root := .root -}}
{{- $name := printf "%s-%s" (include "permguard.fullname" $root) .component -}}
{{- include "permguard.checkKept" (dict "root" $root "kind" "PersistentVolumeClaim" "name" $name "holds" "the keys, the state and the trail of the Host that wrote it") -}}
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: {{ $name }}
  labels:
    {{- include "permguard.componentLabels" (dict "root" $root "component" .component) | nindent 4 }}
  annotations:
    helm.sh/resource-policy: keep
spec:
  accessModes:
    {{- toYaml $root.Values.persistence.accessModes | nindent 4 }}
  {{- with $root.Values.persistence.storageClass }}
  storageClassName: {{ . }}
  {{- end }}
  resources:
    requests:
      storage: {{ $root.Values.persistence.size }}
{{- end -}}

{{/*
Labels without the versions: what a Pod template and a claim template carry. The chart's version
changes at every release, and on a Pod it would replace each one of the release where nothing of it
changed; its image says which Permguard it runs. Takes the labels as YAML.
*/}}
{{- define "permguard.unversioned" -}}
{{- toYaml (omit (fromYaml .) "helm.sh/chart" "app.kubernetes.io/version") -}}
{{- end -}}

{{/*
The labels of a StatefulSet's claim template, which Kubernetes lets no update change: those of the
workload without the versions, which the next chart would change, and those the StatefulSet was made
with once it runs, whatever they are. Takes `(dict "root" $ "name" … "labels" …)`, the labels as YAML.
*/}}
{{- define "permguard.claimTemplateLabels" -}}
{{- $labels := include "permguard.unversioned" .labels | fromYaml -}}
{{- with (lookup "apps/v1" "StatefulSet" .root.Release.Namespace .name) -}}
{{- $labels = (index .spec.volumeClaimTemplates 0).metadata.labels -}}
{{- end -}}
{{- toYaml $labels -}}
{{- end -}}

{{/*
What the chart keeps when a release goes is taken back by the release of its name and namespace
alone: Helm adopts an object whose ownership annotations name the release, and stops at any other
with a message about metadata. Said here first, with what to do. A render that reads no cluster
(`helm template`, a GitOps tool) finds nothing. Takes
`(dict "root" $ "kind" … "name" … "holds" …)`; renders nothing, or refuses.
*/}}
{{- define "permguard.checkKept" -}}
{{- $release := .root.Release -}}
{{- with (lookup "v1" .kind $release.Namespace .name) -}}
{{- $annotations := .metadata.annotations | default dict -}}
{{- $owner := get $annotations "meta.helm.sh/release-name" -}}
{{- $namespace := get $annotations "meta.helm.sh/release-namespace" -}}
{{- if not (and (eq (toString $owner) $release.Name) (eq (toString $namespace) $release.Namespace)) -}}
{{- $object := printf "%s/%s" (lower $.kind) $.name -}}
{{- fail (printf "%s exists in the namespace %s, and %s, not this release, %s: it holds %s. Install under the name of the release it belongs to, give this release's objects another name (fullnameOverride), or hand it over, once nothing uses it: kubectl --namespace %s annotate --overwrite %s meta.helm.sh/release-name=%s meta.helm.sh/release-namespace=%s && kubectl --namespace %s label --overwrite %s app.kubernetes.io/managed-by=Helm" $object $release.Namespace (ternary (printf "the release %s of the namespace %s owns it" $owner $namespace) "no release owns it" (ne (toString $owner) "")) $release.Name $.holds $release.Namespace $object $release.Name $release.Namespace $release.Namespace $object) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
The single workloads this release runs, each Plane's own and the all-in-one: `{"<values key>":
"<component>"}` as JSON, `component` what its objects are named after. The one list every template
renders and checks them from; the Data Plane's groups are `permguard.dataPlaneGroups`.

`authorityPlane.enabled` says beside the all-in-one whether that process runs the Authority Plane,
so no workload of its own is rendered there.
*/}}
{{- define "permguard.workloads" -}}
{{- $workloads := dict -}}
{{- range $label, $component := dict "controlPlane" "control-plane" "authorityPlane" "authority-plane" "platformPlane" "platform-plane" "auditPlane" "audit-plane" "inventoryPlane" "inventory-plane" "allInOne" "all-in-one" -}}
{{- if and (get $.Values $label).enabled (not (and (eq $label "authorityPlane") $.Values.allInOne.enabled)) -}}
{{- $_ := set $workloads $label $component -}}
{{- end -}}
{{- end -}}
{{- $workloads | toJson -}}
{{- end -}}

{{/*
The spaces of a single workload, each proved by a credential of its own: its Host's, and that of
each Plane it runs. Takes `(dict "root" $ "label" …)`, its values key; answers `{"spaces": […]}` as
JSON.
*/}}
{{- define "permguard.spaces" -}}
{{- $planes := list (trimSuffix "Plane" .label) -}}
{{- if eq .label "allInOne" -}}
{{- $planes = (include "permguard.allInOnePlanes" .root | fromJson).planes -}}
{{- end -}}
{{- dict "spaces" (prepend $planes "host") | toJson -}}
{{- end -}}

{{/*
A section of an `extraConfig` the chart reads, given as null or as anything that holds no settings:
refused by its name, in each workload that runs and in each group of the Data Plane. A null one
would hide what the chart states there, and no template reads below it: Helm would stop on the
first, with a message about a type. `$sections` is each section the templates read, `/` between its
keys, for a ring's name holds a dot; what is above one is a section too. Renders nothing, or
refuses.
*/}}
{{- define "permguard.refuseNoSection" -}}
{{- $sections := "operations/backup operations/keys/kms operations/keys/pkcs11 operations/keys/rings/host.identity operations/keys/rings/host.operations operations/keys/rings/authority.tokens operations/secrets host/otel/tls storage/postgresql storage/s3 runtime decisions/log events/pull experimental/dogwood objectives dataPlane/decisions/log dataPlane/events/pull controlPlane/decisions controlPlane/events authorityPlane/public/http authorityPlane/egress/proxy platformPlane auditPlane inventoryPlane" -}}
{{- $units := list -}}
{{- range $label := list "allInOne" "controlPlane" "dataPlane" "authorityPlane" "platformPlane" "auditPlane" "inventoryPlane" -}}
{{- if (get $.Values $label).enabled -}}
{{- $units = append $units (dict "label" $label "extraConfig" (get $.Values $label).extraConfig) -}}
{{- end -}}
{{- end -}}
{{- if .Values.dataPlane.enabled -}}
{{- range $group := (.Values.dataPlane.groups | default list) -}}
{{- $units = append $units (dict "label" (printf "dataPlane.groups[%s]" $group.name) "extraConfig" $group.extraConfig) -}}
{{- end -}}
{{- end -}}
{{- range $unit := $units -}}
{{- range $section := splitList " " $sections -}}
{{- $at := $unit.extraConfig | default dict -}}
{{- $named := printf "%s.extraConfig" $unit.label -}}
{{- range $key := splitList "/" $section -}}
{{- $named = printf "%s.%s" $named $key -}}
{{- if hasKey $at $key -}}
{{- $at = get $at $key -}}
{{- if not (kindIs "map" $at) -}}
{{- $is := ternary "null" (ternary "a list" "a value" (kindIs "slice" $at)) (kindIs "invalid" $at) -}}
{{- fail (printf "%s is %s, where a section of settings goes: leave it out, or state them." $named $is) -}}
{{- end -}}
{{- else -}}
{{- $at = dict -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
What the values of 0.4.4 said in Control's place, now that the Authority Plane is a workload of its
own: each refused with the value that takes its place, never read there. First the values of 0.4.4
kept whole by `helm upgrade --reuse-values`, which hold neither this chart's defaults nor a value
anybody can move. Where no Control Plane's workload runs, beside the all-in-one for one, they were
read by nobody before, and still are.
*/}}
{{- define "permguard.refuseMoved" -}}
{{- if not (hasKey .Values.authorityPlane "ports") -}}
{{- fail "authorityPlane states none of this chart's defaults: `helm upgrade --reuse-values` keeps the values of the chart before. Upgrade with --reset-then-reuse-values, or with the release's own values file." -}}
{{- end -}}
{{- $control := .Values.controlPlane -}}
{{- if $control.enabled -}}
{{- $why := "the Authority Plane runs in a workload of its own, not in the Control Plane's" -}}
{{- $credential := dig "credentials" "authority" dict $control | default dict -}}
{{- if or $credential.secretName $credential.key -}}
{{- fail (printf "controlPlane.credentials.authority is now authorityPlane.credentials.authority: %s. Move it there, and give that workload's Host a credential too, authorityPlane.credentials.host." $why) -}}
{{- end -}}
{{- if get $control.ports "authority" -}}
{{- fail (printf "controlPlane.ports.authority is now authorityPlane.ports.http and authorityPlane.ports.grpc: %s." $why) -}}
{{- end -}}
{{- if dig "custody" "tokens" "" ($control.assurance | default dict) -}}
{{- fail (printf "controlPlane.assurance.custody.tokens is now authorityPlane.assurance.custody.tokens: %s, and the ring `authority.tokens` is kept there." $why) -}}
{{- end -}}
{{- $extra := $control.extraConfig | default dict -}}
{{- if hasKey $extra "authorityPlane" -}}
{{- fail (printf "controlPlane.extraConfig.authorityPlane is now authorityPlane.extraConfig.authorityPlane: %s." $why) -}}
{{- end -}}
{{- if dig "operations" "keys" "rings" "authority.tokens" "" $extra -}}
{{- fail (printf "controlPlane.extraConfig.operations.keys.rings names `authority.tokens`, which is now of authorityPlane.extraConfig.operations.keys.rings: %s." $why) -}}
{{- end -}}
{{- range $e := ($control.extraEnv | default list) -}}
{{- if or (hasPrefix "PERMGUARD_AUTHORITY_" (toString $e.name)) (eq (toString $e.name) "PERMGUARD_KEYS_TOKENS_CUSTODY") -}}
{{- fail (printf "controlPlane.extraEnv sets %s, which is now of authorityPlane.extraEnv: %s." $e.name $why) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Where a component tells the world to reach it.

A pod binds `0.0.0.0` — it has to, or it answers only itself — and `0.0.0.0` is not an address
anything can dial. So the discovery documents must publish something else, and in a cluster the
something else is the Service: stable, resolvable from every namespace, and named after the
release, which is why only a template can write it.

`publicUrl` overrides it, for the deployment reached through an Ingress or a load balancer
under its own hostname. Nothing is derived from `Host` or `X-Forwarded-*`: a header a caller
controls must not decide what this deployment publishes about itself.
*/}}
{{- define "permguard.publicUrl" -}}
{{- $component := .component -}}
{{- $root := .root -}}
{{- $plane := .plane | default (ternary $root.Values.controlPlane $root.Values.dataPlane (eq $component "control-plane")) -}}
{{- if $plane.publicUrl -}}
{{ $plane.publicUrl | trimSuffix "/" }}
{{- else -}}
{{- /* The Platform and Authority Planes are reached over https only; any other as the TLS its values render. */ -}}
{{- $tls := include "permguard.listenerTls" (dict "root" $root "tls" $plane.tls "kind" $component) | fromYaml -}}
{{ include "permguard.listenerScheme" (dict "tls" $tls "credential" (has $component (list "platform-plane" "authority-plane"))) }}://{{ include "permguard.fullname" $root }}-{{ $component }}:{{ $plane.ports.http }}
{{- end -}}
{{- end -}}

{{/*
The scheme a listener is reached at, which its `public_url` and every URL naming it say
(`req1-iam-community.md` What a Plane checks: `public_url` is `https://` and the listener's address;
D-731). `https` when the listener serves TLS, its Plane's credential (`credential`) or the `cert` of
its rendered TLS, and when TLS is terminated in front of it (`terminated_upstream`): a client dials
TLS either way, and a DPoP proof's `htu` names the URL it dials. `http` only for a listener in the
clear, which `checks.yaml` refuses for every Plane listener. Takes `(dict "tls" … "credential" …)`,
`tls` the answer of `permguard.listenerTls`.
*/}}
{{- define "permguard.listenerScheme" -}}
{{- if or .credential (not (empty .tls)) }}https{{ else }}http{{ end -}}
{{- end -}}

{{/*
The TLS block of a public listener (WP-2.11), from a component's `tls` values: the mounted Secret's
certificate and key, or the declaration that an ingress or a sidecar terminates TLS in front of it.
Empty in neither case, which `checks.yaml` refuses outside `developmentMode`.
*/}}
{{- define "permguard.publicTls" -}}
{{- if .secretName }}
cert: /etc/permguard-tls/tls.crt
key: /etc/permguard-tls/tls.key
{{- else if .terminatedUpstream }}
terminated_upstream: true
{{- end }}
{{- end }}

{{/*
What every Host of the release declares of its storage, backups and service objectives (TS-5), as
configuration: `hostControls.storage` is the `storage` section, `hostControls.backup` the
`operations.backup` section and `hostControls.objectives` the `objectives` section. A unit's
`extraConfig` is merged over it.
*/}}
{{- define "permguard.hostControlsConfig" -}}
{{- $controls := .Values.hostControls | default dict }}
{{- $config := dict }}
{{- with $controls.storage }}{{- $_ := set $config "storage" (deepCopy .) }}{{- end }}
{{- with $controls.backup }}{{- $_ := set $config "operations" (dict "backup" (deepCopy .)) }}{{- end }}
{{- with $controls.objectives }}{{- $_ := set $config "objectives" (deepCopy .) }}{{- end }}
{{- toYaml $config }}
{{- end }}

{{/*
What every Host of the release exports of its traces (`req4-egress-proxy-otlp-tls.md` Part 1), as
configuration: `tracing` as `host.otel`, under the configuration's own names, the values stated
only. Nothing while `tracing.enabled` is off, so the server's default, no export, holds. A unit's
`extraConfig` is merged over it.
*/}}
{{- define "permguard.tracingConfig" -}}
{{- $tracing := .Values.tracing | default dict }}
{{- if $tracing.enabled }}
{{- $otel := dict "enabled" "true" }}
{{- with $tracing.endpoint }}{{- $_ := set $otel "endpoint" (toString .) }}{{- end }}
{{- if not (kindIs "invalid" $tracing.sampleRate) }}{{- $_ := set $otel "sample_rate" (toString $tracing.sampleRate) }}{{- end }}
{{- $tls := dict }}
{{- range $key := list "ca" "cert" "key" }}
{{- with get ($tracing.tls | default dict) $key }}{{- $_ := set $tls $key (toString .) }}{{- end }}
{{- end }}
{{- with $tls }}{{- $_ := set $otel "tls" . }}{{- end }}
{{- with $tracing.headersRef }}{{- $_ := set $otel "headers_ref" (toString .) }}{{- end }}
{{- toYaml (dict "host" (dict "otel" $otel)) }}
{{- end }}
{{- end }}

{{/*
Where the Authority Plane's trust fetcher may go (`req4-egress-proxy-otlp-tls.md` Part 2), as the
`egress` member of its `authorityPlane` section: `authorityPlane.egress.allow`, and the forward
proxy of `authorityPlane.egress.proxy` under the configuration's own names, the values stated only.
Answers `{"egress": …}` as YAML, empty when nothing is stated.
*/}}
{{- define "permguard.authorityEgress" -}}
{{- $values := .Values.authorityPlane.egress | default dict }}
{{- $egress := dict }}
{{- with $values.allow }}{{- $_ := set $egress "allow" (deepCopy .) }}{{- end }}
{{- $stated := $values.proxy | default dict }}
{{- $proxy := dict }}
{{- range $key, $name := dict "url" "url" "ca" "ca" "user" "user" "passwordRef" "password_ref" "resolve" "resolve" }}
{{- with get $stated $key }}{{- $_ := set $proxy $name (toString .) }}{{- end }}
{{- end }}
{{- with $stated.bypass }}{{- $_ := set $proxy "bypass" (deepCopy .) }}{{- end }}
{{- with $proxy }}{{- $_ := set $egress "proxy" . }}{{- end }}
{{- with $egress }}{{- toYaml (dict "egress" .) }}{{- end }}
{{- end }}

{{/*
The `storage` section of a Host's configuration on the `postgresql-s3` backend (iteration 03,
WP-28.1), from the workload's `storage`: the values stated, under the configuration's own names;
nothing on `files`. Takes the plane's `storage`.
*/}}
{{- define "permguard.storageConfig" -}}
{{- $storage := . | default dict -}}
{{- if eq (toString ($storage.backend | default "files")) "postgresql-s3" -}}
{{- $postgresql := dict -}}
{{- range $key, $name := dict "host" "host" "port" "port" "database" "database" "user" "user" "passwordRef" "password_ref" "schema" "schema" "ca" "ca" -}}
{{- with get ($storage.postgresql | default dict) $key }}{{ $_ := set $postgresql $name . }}{{ end -}}
{{- end -}}
{{- $s3 := dict -}}
{{- range $key, $name := dict "endpoint" "endpoint" "region" "region" "bucket" "bucket" "prefix" "prefix" "accessKey" "access_key" "secretRef" "secret_ref" "encryption" "encryption" "ca" "ca" -}}
{{- with get ($storage.s3 | default dict) $key }}{{ $_ := set $s3 $name . }}{{ end -}}
{{- end -}}
{{- toYaml (dict "storage" (dict "backend" "postgresql-s3" "postgresql" $postgresql "s3" $s3)) -}}
{{- end -}}
{{- end }}

{{/*
Whether a unit's Host makes its identity offline, before its first start: every profile but
`development` (TS-10). Takes `(dict "assurance" $unit.assurance)`; answers "true" or nothing.
*/}}
{{- define "permguard.provisionsIdentity" -}}
{{- if ne (toString (dig "profile" "production" (.assurance | default dict))) "development" }}true{{ end }}
{{- end }}

{{/*
The init container that makes a Host's identity where `production` requires it made offline
(TS-10, `1-architecture/11` The Host identity under `production`): the release's command line,
on a volume that has no identity, in the custody the Host's own configuration names, its witness
printed to this container's log; on a volume that has one, it changes and prints nothing. Takes
`(dict "root" $ "resources" … "extraEnv" … "extraVolumeMounts" … "publicTls" bool "hostTls" bool)`;
runs after the claim. It mounts what the server mounts, since it checks the configuration the
server starts with, its TLS material included. Under `imageVerification` the command line's image
is verified first, by its own `verify-cli` (TD-4).
*/}}
{{- define "permguard.identityInit" -}}
{{- $cli := dict "root" .root "repository" .root.Values.cli.repository "digest" .root.Values.cli.digest "name" "verify-cli" }}
{{- with include "permguard.verifyImage" $cli | trim }}
{{ . }}
{{- end }}
- name: identity
  image: {{ include "permguard.image" $cli }}
  imagePullPolicy: {{ .root.Values.image.pullPolicy }}
  {{- if .shared }}
  # On `postgresql-s3` the identity is the database's, the same for every instance (WP-28.5).
  args: ["host", "identity", "provision", "--if-missing", "--server-config", "/etc/permguard/config.yml"]
  {{- else }}
  args: ["host", "identity", "provision", "--if-missing", "--volume", "/var/lib/permguard/volume", "--server-config", "/etc/permguard/config.yml"]
  {{- end }}
  {{- with .extraEnv }}
  env:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  securityContext:
    {{- toYaml .root.Values.securityContext | nindent 4 }}
  resources:
    {{- toYaml .resources | nindent 4 }}
  volumeMounts:
    - name: config
      mountPath: /etc/permguard
      readOnly: true
    - name: state
      mountPath: /var/lib/permguard
    - name: tmp
      mountPath: /tmp
    {{- if .publicTls }}
    - name: public-tls
      mountPath: /etc/permguard-tls
      readOnly: true
    {{- end }}
    {{- if .hostTls }}
    - name: host-tls
      mountPath: /etc/permguard-host-tls
      readOnly: true
    {{- end }}
    {{- include "permguard.platformAnchorMount" .root | nindent 4 }}
    {{- with .credentials }}
    {{- include "permguard.credentialMounts" . | nindent 4 }}
    {{- end }}
    {{- with .extraVolumeMounts }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
{{- end }}

{{/*
The all-in-one's Authority Plane's listener (`2-security/8`): REST and gRPC on one port, under `tls` when given,
published as `publicUrl`, the URL every token names as its issuer, so discovery leads a client to
the Service rather than to the pod's `0.0.0.0`.
*/}}
{{- define "permguard.authorityListener" -}}
{{- $http := dict "enabled" true "addr" (printf "0.0.0.0:%d" (int .port)) "public_url" .publicUrl }}
{{- $grpc := dict "enabled" true "addr" (printf "0.0.0.0:%d" (int .port)) }}
{{- with .tls }}
{{- $_ := set $http "tls" . }}
{{- $_ := set $grpc "tls" . }}
{{- end }}
{{- toYaml (dict "public" (dict "http" $http "grpc" $grpc)) }}
{{- end -}}

{{/*
What every token of the Authority Plane this release runs names as its issuer, and the Platform Plane
publishes for it: `authorityPlane.publicUrl`, else the Service of its workload, or the all-in-one's
on its authority port.
*/}}
{{- define "permguard.authorityUrl" -}}
{{- if and .Values.allInOne.enabled (not .Values.authorityPlane.publicUrl) -}}
{{ include "permguard.serviceUrl" (dict "root" . "name" "all-in-one" "port" .Values.allInOne.ports.authority) }}
{{- else -}}
{{ include "permguard.publicUrl" (dict "root" . "component" "authority-plane" "plane" .Values.authorityPlane) }}
{{- end -}}
{{- end -}}

{{/*
The TLS of a listener the Hosts reach over https only, the Authority Plane's and the Audit and
Inventory Planes' (`req1-iam-community.md` Platform Plane: every address is https; Who the server
is: the Authority Plane's listener serves its own credential): the Plane's credential when it is
stated with its key file (`credential`, the Authority Plane's), else the component's `tls`
Secret, else, under `autogenerate`, the development credential of `kind` the Host writes
(`tls/<kind>.pem`). Takes `(dict "root" $ "tls" $values "kind" … "credential" $a)`; answers
YAML, empty when none.
*/}}
{{- define "permguard.listenerTls" -}}
{{- $tls := include "permguard.publicTls" .tls | fromYaml -}}
{{- $a := .credential | default dict -}}
{{- if and $a.secretName (not $a.key) -}}
{{- $dir := printf "/etc/permguard-credentials/%s" (trimSuffix "-plane" .kind) -}}
{{- toYaml (dict "cert" (printf "%s/tls.crt" $dir) "key" (printf "%s/tls.key" $dir)) -}}
{{- else if $tls -}}
{{- toYaml $tls -}}
{{- else if .root.Values.autogenerate -}}
{{- toYaml (dict "cert" (printf "tls/%s.pem" .kind) "key" (printf "tls/%s.key" .kind)) -}}
{{- end -}}
{{- end -}}


{{/*
Where the Platform Plane's anchor is mounted, in every Pod that reads the platform record.
*/}}
{{- define "permguard.platformAnchorPath" -}}
{{- if include "permguard.developmentLocal" . -}}
tls/ca.pem
{{- else -}}
/etc/permguard-platform/{{ .Values.platform.anchor.key }}
{{- end -}}
{{- end -}}

{{/*
The `platform` section of every workload's configuration (`req1-iam-community.md` Platform Plane,
Configure): the one value naming the partition's Platform Plane, its identifier and the anchor its
credential is proved under. No workload names its Authority, Audit or Inventory Plane.
*/}}
{{- define "permguard.platformConfig" -}}
{{- toYaml (dict "platform" (dict "url" (include "permguard.platformUrl" .) "identifier" .Values.platform.identifier "anchor" (include "permguard.platformAnchorPath" .))) }}
{{- end -}}

{{/*
`permguard://<org>/<partition>/<region>/platform` of `platform.identifier`: where this release
names the partition's shared Planes it runs, and the identities of its bootstrap bundle, every one
under the tenant `platform`.
*/}}
{{- define "permguard.partitionBase" -}}
{{- trimSuffix "/platform-plane" (toString .Values.platform.identifier) -}}
{{- end -}}

{{/*
A UUID v7 (`req1-iam-community.md` Names): the time of the render in milliseconds, then the random
bits of a UUID v4, laid out as RFC 9562 lays out a version 7, in its one spelling.
*/}}
{{- define "permguard.uuidV7" -}}
{{- $millis := printf "%012x" ((now).UnixMilli) -}}
{{- $random := uuidv4 | replace "-" "" -}}
{{- printf "%s-%s-7%s-%s-%s" (substr 0 8 $millis) (substr 8 12 $millis) (substr 13 16 $random) (substr 16 20 $random) (substr 20 32 $random) -}}
{{- end -}}

{{/*
Whether `.` is a name (`req1-iam-community.md` Names): a UUID v7 in its one spelling, lower case,
8-4-4-4-12, version 7, RFC variant; or a chosen name, `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63
characters, ending with a letter or a digit, never shaped as a UUID and never `tenants`. Answers
`true` or nothing.
*/}}
{{- define "permguard.isName" -}}
{{- $name := toString . -}}
{{- if regexMatch "^.{8}-.{4}-.{4}-.{4}-.{12}$" $name -}}
{{- if regexMatch "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" $name }}true{{ end -}}
{{- else if and (regexMatch "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" $name) (ne $name "tenants") }}true{{ end -}}
{{- end -}}

{{/*
What a refusal of a name says it must be.
*/}}
{{- define "permguard.nameForm" -}}
a name is a UUID v7 in lower case, or a chosen name, [a-z0-9] then [a-z0-9-], 1 to 63 characters, ending with a letter or a digit, never shaped as a UUID and never tenants.
{{- end -}}

{{/*
The names of the Planes this release runs that are instances (`req1-iam-community.md` Names): the
Control, Audit and Inventory Plane, each the last segment of its identifier. Each is its values'
(`controlPlane.identifier`'s last segment when stated, else `<plane>.name`), the one this release
kept at its first install in `<release>-names` when they leave it empty, else, at an install only,
a UUID v7 generated now and kept from then on: no upgrade changes it, and an upgrade that finds a
name neither stated nor kept fails (WP-11). A name stated that is not the one kept is refused: a
Plane is never renamed. Worked out once per render, so every template reads the same names.
Answers `{"control-plane", "audit-plane", "inventory-plane"}` as JSON.
*/}}
{{- define "permguard.planeNames" -}}
{{- if not (hasKey .Values "permguardPlaneNames") -}}
{{- $kept := dig "data" dict (lookup "v1" "ConfigMap" .Release.Namespace (printf "%s-names" (include "permguard.fullname" .)) | default dict) -}}
{{- $stated := dict
      "control-plane" (ternary (regexFind "[^/]+$" (toString .Values.controlPlane.identifier)) (toString .Values.controlPlane.name) (ne (toString .Values.controlPlane.identifier) ""))
      "audit-plane" (toString .Values.auditPlane.name)
      "inventory-plane" (toString .Values.inventoryPlane.name) -}}
{{- $names := dict -}}
{{- range $kind, $name := $stated -}}
{{- $held := toString (get $kept $kind) -}}
{{- if and $held $name (ne $held $name) -}}
{{- fail (printf "the %s of this release is named %q, kept in %s-names since its first install, and the values name it %q: a Plane is never renamed, another name is another Plane. Leave its name empty, or state %q." $kind $held (include "permguard.fullname" $) $name $held) -}}
{{- end -}}
{{- if and (not $held) (not $name) $.Release.IsUpgrade -}}
{{- $value := get (dict "control-plane" "controlPlane.name" "audit-plane" "auditPlane.name" "inventory-plane" "inventoryPlane.name") $kind -}}
{{- fail (printf "on this upgrade the %s of this release has no name: %s is empty and %s-names keeps none, deleted or unread by a renderer that never sees the cluster (helm template, a GitOps tool). A name is generated at the first install only, and a new one renames the Plane. State %s, the name the Plane runs with." $kind $value (include "permguard.fullname" $) $value) -}}
{{- end -}}
{{- $_ := set $names $kind ($held | default $name | default (include "permguard.uuidV7" $)) -}}
{{- end -}}
{{- $_ := set .Values "permguardPlaneNames" $names -}}
{{- end -}}
{{- get .Values "permguardPlaneNames" | toJson -}}
{{- end -}}

{{/*
This release's Control Plane's identifier: `controlPlane.identifier`, else
`<org>/<partition>/<region>/platform` of `platform.identifier` and the Control Plane's name.
*/}}
{{- define "permguard.controlPlaneIdentifier" -}}
{{- .Values.controlPlane.identifier | default (printf "%s/control-plane/%s" (include "permguard.partitionBase" .) (get (include "permguard.planeNames" . | fromJson) "control-plane")) -}}
{{- end -}}

{{/*
The identity pool `default` of the tenant `platform` where the Authority Plane the Platform Plane
names is, `permguard://<org>/<partition>/<region>/platform/identity-pool/default`: where the
bootstrap bundle's people and automated operators are.
*/}}
{{- define "permguard.platformPool" -}}
{{- $authority := (include "permguard.platformNames" . | fromJson).authority.identifier -}}
{{- printf "%s/identity-pool/default" (trimSuffix "/authority-plane" $authority) -}}
{{- end -}}

{{/*
The drain controller's identifier (D-962): a workload of the platform, of type `administration`,
`reclaim` unless stated, the one URI SAN of its certificate.
*/}}
{{- define "permguard.drainControllerIdentifier" -}}
{{- .Values.dataPlane.drainController.identifier | default (printf "%s/workload/reclaim" (include "permguard.platformPool" .)) -}}
{{- end -}}

{{/*
A Service of this release, `<scheme>://<fullname>-<name>:<port>`: how one Plane names another this
release runs. Takes `(dict "root" $ "name" … "port" … "tls" …)`, `tls` the listener's rendered TLS
(`permguard.listenerTls`), left out for a listener that serves its Plane's credential: the Peer API,
the Platform Plane's and the Authority Plane's.
*/}}
{{- define "permguard.serviceUrl" -}}
{{- $scheme := include "permguard.listenerScheme" (dict "tls" .tls "credential" (not (hasKey . "tls"))) -}}
{{- if include "permguard.developmentLocal" .root -}}
{{ $scheme }}://{{ has .name (list "audit-plane" "inventory-plane") | ternary (printf "%s.localhost" .name) "localhost" }}:{{ int .port }}
{{- else -}}
{{ $scheme }}://{{ include "permguard.fullname" .root }}-{{ .name }}:{{ int .port }}
{{- end -}}
{{- end -}}

{{/*
An all-in-one that runs the Platform Plane, under `autogenerate` with no anchor stated: every Plane
in one process, each proved by the development credential its Host writes, signed by the volume's
local authority and naming `localhost`, `audit-plane.localhost` and `inventory-plane.localhost` for
the two Planes its Peer API tells apart by name. It names its Planes there, as the shipped
development configurations do, and proves them under that authority, `tls/ca.pem` on its volume:
reached from outside by a port-forward, never by another Host.
*/}}
{{- define "permguard.developmentLocal" -}}
{{- if and .Values.allInOne.enabled .Values.autogenerate (not .Values.platform.anchor.secretName) (include "permguard.runsPlatform" .) }}true{{ end -}}
{{- end -}}

{{/*
What a development rendering, `developmentMode` with `autogenerate`, composes for a Host so that a
fresh install publishes, mirrors and records decisions, each as the Docker all-in-one sets it
(`crates/permguard-all-in-one/config.docker-tls.yml`):

| Kind           | Composed beside the signing rings, `operations.keys`, every Host's                       |
| -------------- | ---------------------------------------------------------------------------------------- |
| `controlPlane` | the store of what its groups ship, `decisions`                                           |
| `dataPlane`    | the mirror of its memberships' `policy.mirror` tasks; the pseudonyms its records need    |
| `allInOne`     | of the Planes it runs: the in-process mirror, the decision log on its volume             |
| every other    | nothing: the Platform, the Authority, the Audit and the Inventory Plane                  |

Without the rings a Host registers nowhere and ships no audit trail, its own or its Plane's; an
Authority Plane signs no token, a Control Plane serves no git-like store, so no workspace adds it
as a remote or publishes to it, and a Data Plane joins no Control Plane and does not start with a
decision log. Without `mirrors` a Data Plane serves no ledger. A decision log names its subjects
by pseudonyms, `operations.audit.pseudonym` under a key of the `directory` secret store, which the
first start writes under `autogenerate`, and a Host refuses a log without them: a group gets them
when it records decisions (`records`), the all-in-one with its log. The all-in-one records only
where its volume persists (`persists`), as `checks.yaml` requires of any decision log. Booleans
are strings, so an `extraConfig` of `"false"` turns each off: `mergeOverwrite` keeps `true` over a
boolean `false`. Nothing is composed outside development: a deployment above it states its own
signing-key lifecycle, custody, secret store and decision log, which no default can know.
Takes `(dict "root" $ "kind" … "persists" … "records" …)`; answers YAML, empty outside
development. A unit's `extraConfig` is merged over it.
*/}}
{{- define "permguard.developmentConfig" -}}
{{- if and .root.Values.developmentMode .root.Values.autogenerate -}}
{{- $ring := dict "enabled" "true" "publish_ahead" "5m" "rotate_every" "1h" "retain" "1d" -}}
{{- $mirrors := dict "enabled" "true" "interval" "15s" "timeout" "1m" "parallelism" "4" -}}
{{- $pseudonyms := dict
      "secrets" (dict "provider" "directory")
      "audit" (dict "pseudonym" (dict "enabled" "true" "key_ref" "audit-pseudonym" "key_version" "v1"))
-}}
{{- $log := dict
      "enabled" "true"
      "mode" "required"
      "spool" (dict "bytes" "64M" "age" "24h")
      "sample" (dict "permits" "1.0")
      "include" (dict "subject_properties" list "resource_properties" list "context" list)
-}}
{{- $operations := dict "keys" $ring -}}
{{- $config := dict -}}
{{- if eq .kind "controlPlane" -}}
{{- $config = dict "controlPlane" (dict "decisions" (dict "enabled" "true")) -}}
{{- else if eq .kind "dataPlane" -}}
{{- $config = dict "dataPlane" (dict "mirrors" $mirrors) -}}
{{- if .records -}}
{{- $operations = merge $operations $pseudonyms -}}
{{- end -}}
{{- else if eq .kind "allInOne" -}}
{{- $planes := (include "permguard.allInOnePlanes" .root | fromJson).planes -}}
{{- if and .persists (has "control" $planes) -}}
{{- $_ := set $config "controlPlane" (dict "decisions" (dict "enabled" "true")) -}}
{{- end -}}
{{- if has "data" $planes -}}
{{- $_ := set $config "dataPlane" (dict "mirrors" $mirrors) -}}
{{- if .persists -}}
{{- $operations = merge $operations $pseudonyms -}}
{{- $_ := set $config.dataPlane "decisions" (dict "log" $log) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $_ := set $config "operations" $operations -}}
{{- toYaml $config -}}
{{- end -}}
{{- end -}}

{{/*
The Planes the all-in-one runs, `runtime.planes`, as its server reads them: its `extraEnv`'s
`PERMGUARD_RUNTIME_PLANES` over `extraConfig.runtime.planes`, over every Plane, Permguard's
Authority Plane among them unless the partition's is elsewhere. The one list of them: its
configuration, its environment, its credentials, its ports, its Services and what this release
publishes are all rendered from it. Answers `{"planes": […], "where": …}` as JSON, `where` the
value that states them, empty when none does.
*/}}
{{- define "permguard.allInOnePlanes" -}}
{{- $planes := list "platform" "audit" "control" "data" "inventory" -}}
{{- if .Values.authorityPlane.enabled -}}
{{- $planes = list "platform" "authority" "audit" "control" "data" "inventory" -}}
{{- end -}}
{{- $stated := dig "runtime" "planes" "" (.Values.allInOne.extraConfig | default dict) -}}
{{- $where := ternary "allInOne.extraConfig.runtime.planes" "" (not (empty $stated)) -}}
{{- range $e := (.Values.allInOne.extraEnv | default list) -}}
{{- if and (eq (toString $e.name) "PERMGUARD_RUNTIME_PLANES") $e.value -}}
{{- $stated = $e.value -}}
{{- $where = "allInOne.extraEnv PERMGUARD_RUNTIME_PLANES" -}}
{{- end -}}
{{- end -}}
{{- if $stated -}}
{{- $planes = list -}}
{{- range $name := splitList "," (ternary (join "," $stated) (toString $stated) (kindIs "slice" $stated)) -}}
{{- with trim $name }}{{ $planes = append $planes . }}{{ end -}}
{{- end -}}
{{- end -}}
{{- dict "planes" ($planes | uniq) "where" $where | toJson -}}
{{- end -}}

{{/*
The listeners of the Planes the all-in-one runs, one each: `{"ports": [{"plane", "name", "port"}]}`
as JSON, `name` the port's in its Pod and its Services.
*/}}
{{- define "permguard.allInOnePorts" -}}
{{- $ports := .Values.allInOne.ports -}}
{{- $listeners := dict
      "platform" (dict "name" "platform" "port" $ports.platform)
      "authority" (dict "name" "authority" "port" $ports.authority)
      "audit" (dict "name" "audit" "port" $ports.audit)
      "inventory" (dict "name" "inventory" "port" $ports.inventory)
      "control" (dict "name" "control-http" "port" $ports.controlHttp)
      "data" (dict "name" "data-http" "port" $ports.dataHttp) -}}
{{- $out := list -}}
{{- range $plane := (include "permguard.allInOnePlanes" . | fromJson).planes -}}
{{- with get $listeners $plane }}{{ $out = append $out (merge (dict "plane" $plane) .) }}{{ end -}}
{{- end -}}
{{- dict "ports" $out | toJson -}}
{{- end -}}

{{/*
Whether the all-in-one's Host serves a Peer API: where the Hosts of the partition join a Control
Plane, ship to an Audit Plane and report to an Inventory Plane. Nobody dials the others there.
*/}}
{{- define "permguard.allInOnePeer" -}}
{{- $planes := (include "permguard.allInOnePlanes" . | fromJson).planes -}}
{{- if or (has "control" $planes) (has "audit" $planes) (has "inventory" $planes) }}true{{ end -}}
{{- end -}}

{{/*
Whether this release runs the partition's Platform Plane: its own workload, or the all-in-one's.
*/}}
{{- define "permguard.runsPlatform" -}}
{{- if ternary (has "platform" (include "permguard.allInOnePlanes" . | fromJson).planes) .Values.platformPlane.enabled .Values.allInOne.enabled }}true{{ end -}}
{{- end -}}

{{/*
Whether this release runs Permguard's Authority Plane (`authorityPlane.enabled`): in a workload of
its own, or in the all-in-one. Otherwise the partition's is the one `platformPlane.authority`
names, of another release or of another product.
*/}}
{{- define "permguard.runsAuthority" -}}
{{- if .Values.authorityPlane.enabled }}true{{ end -}}
{{- end -}}

{{/*
Whether the Authority Plane this release runs keeps its state in a `postgresql-s3` store of its own,
`authorityPlane.storage`, rather than on its workload's volume: then
`authority bootstrap` is given no `--volume`.
*/}}
{{- define "permguard.authorityShared" -}}
{{- if and (not .Values.allInOne.enabled) (eq (toString (dig "backend" "files" (.Values.authorityPlane.storage | default dict))) "postgresql-s3") }}true{{ end -}}
{{- end -}}

{{/*
The infrastructure's sources (`req1-iam-community.md` The infrastructure's sources):
`platformPlane.infrastructure.sources` as stated, else under `autogenerate` the development CA's,
`{ name: local, kind: x509 }`. Answers `{"sources": […]}` as JSON.
*/}}
{{- define "permguard.infrastructureSources" -}}
{{- $sources := dig "infrastructure" "sources" list .Values.platformPlane | default list -}}
{{- if and (not $sources) .Values.autogenerate -}}
{{- $sources = list (dict "name" "local" "kind" "x509") -}}
{{- end -}}
{{- dict "sources" $sources | toJson -}}
{{- end -}}

{{/*
How the bootstrap bundle proves an exact identity: by the first `spiffe` infrastructure source,
its subject the SPIFFE ID `platformPlane.infrastructure.svids` gives its identifier, when it gives
one; else by the first `x509` infrastructure source, its subject its identifier, the one URI SAN
of the chart's credentials. Takes `(dict "root" $ "identifier" …)`; answers `{"kind": …,
"source": …, "subject": …}` as JSON, `source` empty when no source is of that kind.
*/}}
{{- define "permguard.exactProof" -}}
{{- $svid := toString (get (dig "infrastructure" "svids" dict .root.Values.platformPlane | default dict) .identifier) -}}
{{- $kind := ternary "spiffe" "x509" (ne $svid "") -}}
{{- $source := "" -}}
{{- range (include "permguard.infrastructureSources" .root | fromJson).sources -}}
{{- if and (not $source) (eq (toString .kind) $kind) -}}
{{- $source = .name -}}
{{- end -}}
{{- end -}}
{{- dict "kind" $kind "source" $source "subject" (ternary $svid .identifier (eq $kind "spiffe")) | toJson -}}
{{- end -}}

{{/*
The Platform Plane every Host reads: `platform.url`, or this release's own at its Service.
*/}}
{{- define "permguard.platformUrl" -}}
{{- if .Values.platform.url -}}
{{ .Values.platform.url }}
{{- else if not (include "permguard.runsPlatform" .) -}}
{{- else if .Values.allInOne.enabled -}}
{{ include "permguard.serviceUrl" (dict "root" . "name" "platform-plane" "port" .Values.allInOne.ports.platform) }}
{{- else -}}
{{ include "permguard.serviceUrl" (dict "root" . "name" "platform-plane" "port" .Values.platformPlane.ports.http) }}
{{- end -}}
{{- end -}}

{{/*
What this release's Platform Plane names (`req1-iam-community.md` Platform Plane): the Authority,
Audit and Inventory Plane, each identifier `<org>/<partition>/<region>` of `platform.identifier`,
its kind and, for the Audit and Inventory Plane, its name (`permguard.planeNames`) unless stated,
each address this release's Service of that Plane unless stated; the Authority Plane's, where this
release runs it, `permguard.authorityUrl`, which `permguard.checkIssuer` lets nothing contradict.
Answers `{"authority": {…}, "audit": {…}, "inventory": {…}}` as JSON, an address empty when this
release runs no such Plane and none is stated (`checks.yaml` refuses it).
*/}}
{{- define "permguard.platformNames" -}}
{{- $base := include "permguard.partitionBase" . -}}
{{- $pp := .Values.platformPlane -}}
{{- $inProcess := ternary (include "permguard.allInOnePlanes" . | fromJson).planes list .Values.allInOne.enabled -}}
{{- $names := dict -}}
{{- $_ := set $names "authority" (dict
      "identifier" ($pp.authority.identifier | default (printf "%s/authority-plane" $base))
      "url" (ternary (include "permguard.authorityUrl" .) $pp.authority.url (eq (include "permguard.runsAuthority" .) "true"))) -}}
{{- range $kind, $values := dict "audit" .Values.auditPlane "inventory" .Values.inventoryPlane -}}
{{- $named := get $pp $kind -}}
{{- $url := "" -}}
{{- $peer := "" -}}
{{- if has $kind $inProcess -}}
{{- $tls := include "permguard.listenerTls" (dict "root" $ "tls" $.Values.allInOne.tls "kind" (printf "%s-plane" $kind)) | fromYaml -}}
{{- $url = include "permguard.serviceUrl" (dict "root" $ "name" (printf "%s-plane" $kind) "port" (get $.Values.allInOne.ports $kind) "tls" $tls) -}}
{{- $peer = include "permguard.serviceUrl" (dict "root" $ "name" (printf "%s-plane" $kind) "port" $.Values.allInOne.ports.peer) -}}
{{- else if $values.enabled -}}
{{- $tls := include "permguard.listenerTls" (dict "root" $ "tls" $values.tls "kind" (printf "%s-plane" $kind)) | fromYaml -}}
{{- $url = include "permguard.serviceUrl" (dict "root" $ "name" (printf "%s-plane" $kind) "port" $values.ports.http "tls" $tls) -}}
{{- $peer = include "permguard.serviceUrl" (dict "root" $ "name" (printf "%s-plane" $kind) "port" $values.ports.peer) -}}
{{- end -}}
{{- $_ := set $names $kind (dict
      "identifier" ($named.identifier | default (printf "%s/%s-plane/%s" $base $kind (get (include "permguard.planeNames" $ | fromJson) (printf "%s-plane" $kind))))
      "peer" ($named.peer | default $peer)
      "url" ($named.url | default $url)
      "history" ($named.history | default list)) -}}
{{- end -}}
{{- $names | toJson -}}
{{- end -}}

{{/*
The configuration section of a space's credential: `host` is the Host's own, top level; every
other is its Plane's section.
*/}}
{{- define "permguard.credentialSection" -}}
{{- get (dict "host" "" "platform" "platformPlane" "authority" "authorityPlane" "audit" "auditPlane" "inventory" "inventoryPlane" "control" "controlPlane" "data" "dataPlane") . -}}
{{- end -}}

{{/*
A workload's credentials (`req1-iam-community.md` Run a Plane with its credential), each from
its Secret, mounted at `/etc/permguard-credentials/<space>/`: `{"credentials": [{"space",
"section", "secretName", "dir", "cert", "key", "chain"}]}` as JSON, one per space of `spaces` whose
Secret is stated. `ordinal`, when stated (a group's replicas, each a Host of its own), names each
replica's files, `<ordinal>.crt` and `<ordinal>.key`, and replaces `{ordinal}` in its custody key:
`$(POD_INDEX)` in a replica, `__ORDINAL__` in a drain Job, which its controller fills in. Takes
`(dict "credentials" $a "spaces" list "ordinal" "")`.
*/}}
{{- define "permguard.credentials" -}}
{{- $out := list -}}
{{- range $space := .spaces -}}
{{- $a := get ($.credentials | default dict) $space | default dict -}}
{{- if $a.secretName -}}
{{- $dir := printf "/etc/permguard-credentials/%s" $space -}}
{{- $file := $.ordinal | default "tls" -}}
{{- $key := printf "%s/%s.key" $dir $file -}}
{{- with $a.key }}{{ $key = replace "{ordinal}" ($.ordinal | default "{ordinal}") (toString .) }}{{ end -}}
{{- $out = append $out (dict
      "space" $space
      "section" (include "permguard.credentialSection" $space)
      "secretName" $a.secretName
      "dir" $dir
      "cert" (printf "%s/%s.crt" $dir $file)
      "key" $key
      "chain" (printf "%s/ca.crt" $dir)) -}}
{{- end -}}
{{- end -}}
{{- dict "credentials" $out | toJson -}}
{{- end -}}

{{/*
The credentials of a workload whose replicas share one configuration file, as configuration:
`credential` for the Host, `<section>.credential` for each Plane. Takes the dict of
`permguard.credentials`; answers YAML.
*/}}
{{- define "permguard.credentialConfig" -}}
{{- $config := dict -}}
{{- range $a := (include "permguard.credentials" . | fromJson).credentials -}}
{{- $files := dict "cert" $a.cert "key" $a.key "chain" $a.chain -}}
{{- if $a.section -}}
{{- $_ := set $config $a.section (dict "credential" $files) -}}
{{- else -}}
{{- $_ := set $config "credential" $files -}}
{{- end -}}
{{- end -}}
{{- toYaml $config -}}
{{- end -}}

{{/*
The credentials of a group's replicas, each its own by its ordinal, as the environment the Host
reads over its file (`PERMGUARD_CREDENTIAL_*`, `PERMGUARD_DATA_CREDENTIAL_*`): a list of EnvVar,
after `POD_INDEX`.
*/}}
{{- define "permguard.credentialEnv" -}}
{{- range $a := (include "permguard.credentials" . | fromJson).credentials }}
{{- $prefix := ternary "PERMGUARD_CREDENTIAL" (printf "PERMGUARD_%s_CREDENTIAL" (upper $a.space)) (eq $a.space "host") }}
- name: {{ $prefix }}_CERT
  value: {{ $a.cert | quote }}
- name: {{ $prefix }}_KEY
  value: {{ $a.key | quote }}
- name: {{ $prefix }}_CHAIN
  value: {{ $a.chain | quote }}
{{- end }}
{{- end -}}

{{/* The credentials' Secrets, as a Pod's volumes: list items, or nothing. */}}
{{- define "permguard.credentialVolumes" -}}
{{- range $a := (include "permguard.credentials" . | fromJson).credentials }}
- name: credential-{{ $a.space }}
  secret:
    secretName: {{ $a.secretName }}
    # Readable by the server's group only (fsGroup): 0440, in decimal.
    defaultMode: 288
{{- end }}
{{- end -}}

{{/* The credentials' Secrets, as the server container's mounts: list items, or nothing. */}}
{{- define "permguard.credentialMounts" -}}
{{- range $a := (include "permguard.credentials" . | fromJson).credentials }}
- name: credential-{{ $a.space }}
  mountPath: {{ $a.dir }}
  readOnly: true
{{- end }}
{{- end -}}

{{/*
The Host's Peer API (`req1-iam-community.md` APIs): one listener for every space of the Host that
other Hosts reach, published at the component's Service. Takes `(dict "root" $ "name" … "port" …)`;
answers YAML.
*/}}
{{- define "permguard.peerConfig" -}}
{{- toYaml (dict "peer" (dict "addr" (printf "0.0.0.0:%d" (int .port)) "public_url" (include "permguard.serviceUrl" .))) -}}
{{- end -}}

{{/*
The Platform Plane's anchor, as a Pod's volume and as its server container's mount.
*/}}
{{- define "permguard.platformAnchorVolume" -}}
{{- if not (include "permguard.developmentLocal" .) }}
- name: platform-anchor
  secret:
    secretName: {{ .Values.platform.anchor.secretName }}
    # Readable by the server's group only (fsGroup): 0440, in decimal.
    defaultMode: 288
{{- end }}
{{- end -}}

{{- define "permguard.platformAnchorMount" -}}
{{- if not (include "permguard.developmentLocal" .) }}
- name: platform-anchor
  mountPath: /etc/permguard-platform
  readOnly: true
{{- end }}
{{- end -}}
