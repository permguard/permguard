{{/*
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
*/}}
{{/*
The checks of `checks.yaml` that judge one workload, each given the workload it judges:
`(dict "root" $ "label" … "plane" …)`, `label` the workload's key in the values and `plane` what
the values say there. Each renders nothing, or refuses and names the value.
*/}}

{{/*
Whether a workload's Host can keep its state in the shared `postgresql-s3` store: one whose server
carries the backend and runs no Data Plane, which stays on its volume. The Platform Plane's server
carries none, and the chart's all-in-one runs a Data Plane. Takes the workload's label; answers
"true" or nothing.
*/}}
{{- define "permguard.takesSharedStore" -}}
{{- if has . (list "authorityPlane" "controlPlane" "auditPlane" "inventoryPlane") }}true{{ end -}}
{{- end -}}

{{/*
The backend a workload's values state, `files` unless stated.
*/}}
{{- define "permguard.storageBackend" -}}
{{- if include "permguard.takesSharedStore" .label -}}
{{- toString (dig "backend" "files" (.plane.storage | default dict)) -}}
{{- else -}}
files
{{- end -}}
{{- end -}}

{{/*
Who writes a workload's state: one process on a volume, several only on `postgresql-s3`.
*/}}
{{- define "permguard.checkWriters" -}}
{{- $label := .label }}
{{- $plane := .plane }}
{{- $stated := include "permguard.storageBackend" . }}
{{- $shared := eq $stated "postgresql-s3" }}
{{- $autoscaling := $plane.autoscaling | default dict }}
{{- if and $autoscaling.enabled (ne $label "controlPlane") }}
{{- fail (printf "%s.autoscaling.enabled is true, and the chart renders no autoscaler for this workload: only controlPlane and the Data Plane groups have one. Remove it, and state %s.replicaCount." $label $label) }}
{{- end }}
{{- /*
The backend is stated once, in the workload's `storage.backend` (BUG-0386). The replica guard, the
volume and the `identity` init container follow that value, while the server takes
`extraConfig.storage.backend` over it and `PERMGUARD_STORAGE_BACKEND` over both: another backend
stated there would run the process on a backend this chart did not shape it for.
*/ -}}
{{- $configured := toString (dig "storage" "backend" "" ($plane.extraConfig | default dict)) }}
{{- if include "permguard.takesSharedStore" $label }}
{{- if and $configured (ne $configured $stated) }}
{{- fail (printf "%s.extraConfig.storage.backend is %s and %s.storage.backend is %s: the server runs on the first, the chart shapes the plane for the second. State the backend once, in %s.storage.backend." $label $configured $label $stated $label) }}
{{- end }}
{{- range $e := ($plane.extraEnv | default list) }}
{{- if and (eq (toString $e.name) "PERMGUARD_STORAGE_BACKEND") (ne (trim (toString ($e.value | default ""))) $stated) }}
{{- fail (printf "%s.extraEnv sets PERMGUARD_STORAGE_BACKEND to %q and %s.storage.backend is %s: the server runs on the first, the chart shapes the plane for the second. State the backend once, in %s.storage.backend." $label (toString ($e.value | default "")) $label $stated $label) }}
{{- end }}
{{- end }}
{{- else }}
{{- $elsewhere := dict "storage.backend" (toString (dig "storage" "backend" "" $plane)) }}
{{- /* An all-in-one whose `runtime.planes` names no Data Plane may run on the shared store: its server judges it. */ -}}
{{- if or (ne $label "allInOne") (has "data" (include "permguard.allInOnePlanes" .root | fromJson).planes) }}
{{- $_ := set $elsewhere "extraConfig.storage.backend" $configured }}
{{- range $e := ($plane.extraEnv | default list) }}
{{- if eq (toString $e.name) "PERMGUARD_STORAGE_BACKEND" }}
{{- $_ := set $elsewhere "extraEnv PERMGUARD_STORAGE_BACKEND" (trim (toString ($e.value | default ""))) }}
{{- end }}
{{- end }}
{{- end }}
{{- range $where, $backend := $elsewhere }}
{{- if not (has $backend (list "" "files")) }}
{{- fail (printf "%s.%s is %s, and %s: its state is on its volume. Remove it, and keep the volume with %s.persistence.enabled." $label $where $backend (ternary "the all-in-one runs a Data Plane, which has no other backend than `files`" "the Platform Plane's server has no other backend than `files`" (eq $label "allInOne")) $label) }}
{{- end }}
{{- end }}
{{- end }}
{{- /*
Several instances share their secrets: what `autogenerate` mints is one instance's own, and the
database, which records the material a secret's version was first seen with, refuses another's.
They come from one Secret mounted in every instance.
*/ -}}
{{- if and $shared .root.Values.autogenerate (or (gt (int $plane.replicaCount) 1) $autoscaling.enabled) }}
{{- fail (printf "%s on postgresql-s3 with several replicas and autogenerate=true: each instance would mint its own secrets, which the others refuse. Mount one Secret in every instance and set autogenerate=false" $label) }}
{{- end }}
{{- if not $shared }}
{{- $authority := "a control plane's catalog, refs and key ring have one maintaining process: replicas either fight over one volume or diverge behind one Service. Keep it at 1, or keep its state on `postgresql-s3` (controlPlane.storage.backend)." }}
{{- if gt (int $plane.replicaCount) 1 }}
{{- if has $label (list "controlPlane" "allInOne") }}
{{- fail (printf "%s.replicaCount=%v: %s" $label $plane.replicaCount $authority) }}
{{- end }}
{{- fail (printf "%s.replicaCount=%v on a volume: a volume has one writer. Keep it at 1, or keep its state on postgresql-s3 (%s.storage.backend)." $label $plane.replicaCount $label) }}
{{- end }}
{{- if and $autoscaling.enabled (gt (int $autoscaling.maxReplicas) 1) }}
{{- fail (printf "%s.autoscaling scales to %v replicas: %s" $label $autoscaling.maxReplicas $authority) }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
Where a workload keeps its state, and that its identity outlives its Pod.

On the `postgresql-s3` backend (iteration 03, WP-28.1) its state is the database's and the
bucket's, so it keeps no volume. Above `development` its identity is made offline in the database
by the `identity` init container, the same for every instance (WP-28.5).

Refused here before the server refuses it at start (BUG-0385): a volume, a connection stated in
part, a bucket reached by `http://` outside `developmentMode`, an encryption that is not `managed`,
`kms:<key>` or, under `developmentMode`, `none`, and no secret store to resolve `passwordRef` and
`secretRef` from. A key in the `development` custody is refused with the other custody checks of
`checks.yaml`. The endpoint, the encryption and the secret store are read as the server reads them:
the environment over the configuration, `extraConfig` over the values. The server alone checks that
a bucket or a database reached in the clear under `developmentMode` is on a loopback address.
*/}}
{{- define "permguard.checkState" -}}
{{- $root := .root }}
{{- $label := .label }}
{{- $plane := .plane }}
{{- $storage := $plane.storage | default dict }}
{{- $backend := include "permguard.storageBackend" . | default "files" }}
{{- $persists := include "permguard.persists" (dict "root" $root "plane" $plane) }}
{{- if eq $backend "postgresql-s3" }}
{{- if $persists }}
{{- fail (printf "%s.storage.backend=postgresql-s3 keeps the Host's state in the database and the bucket, and no volume: set %s.persistence.enabled=false." $label $label) }}
{{- end }}
{{- range $key := list "host" "database" "user" }}
{{- if not (get ($storage.postgresql | default dict) $key) }}
{{- fail (printf "%s.storage.backend=postgresql-s3 needs %s.storage.postgresql.%s." $label $label $key) }}
{{- end }}
{{- end }}
{{- range $key := list "endpoint" "region" "bucket" "accessKey" "secretRef" }}
{{- if not (get ($storage.s3 | default dict) $key) }}
{{- fail (printf "%s.storage.backend=postgresql-s3 needs %s.storage.s3.%s." $label $label $key) }}
{{- end }}
{{- end }}
{{- $env := dict }}
{{- range $e := ($plane.extraEnv | default list) }}
{{- $_ := set $env (toString $e.name) (trim (toString ($e.value | default ""))) }}
{{- end }}
{{- $config := mergeOverwrite (include "permguard.storageConfig" $storage | fromYaml) (deepCopy ($plane.extraConfig | default dict)) }}
{{- $endpoint := get $env "PERMGUARD_STORAGE_S3_ENDPOINT" | default (trim (toString (dig "storage" "s3" "endpoint" "" $config))) }}
{{- if not (regexMatch "^https?://." $endpoint) }}
{{- fail (printf "%s.storage.s3.endpoint is %q: the bucket is reached at `https://host:port`." $label $endpoint) }}
{{- end }}
{{- if and (hasPrefix "http://" $endpoint) (not $root.Values.developmentMode) }}
{{- fail (printf "%s.storage.s3.endpoint is %q: a bucket is reached in the clear only under developmentMode, and only on a loopback address. Use `https://host:port`." $label $endpoint) }}
{{- end }}
{{- $encryption := get $env "PERMGUARD_STORAGE_S3_ENCRYPTION" | default (trim (toString (dig "storage" "s3" "encryption" "" $config))) | default "managed" }}
{{- if and (eq $encryption "none") (not $root.Values.developmentMode) }}
{{- fail (printf "%s.storage.s3.encryption is `none`: a bucket keeps what it is given unencrypted only under developmentMode. Use `managed` or `kms:<key>`." $label) }}
{{- end }}
{{- if not (or (has $encryption (list "managed" "none")) (regexMatch "^kms:.+" $encryption)) }}
{{- fail (printf "%s.storage.s3.encryption is %q: `managed`, `kms:<key>` or, under developmentMode, `none`." $label $encryption) }}
{{- end }}
{{- $secrets := get $env "PERMGUARD_SECRETS_PROVIDER" | default (trim (toString (dig "operations" "secrets" "provider" "" $config))) }}
{{- if has $secrets (list "" "none") }}
{{- fail (printf "%s.storage.backend=postgresql-s3 resolves passwordRef and secretRef from the Host's secret store, and none is configured: set %s.extraConfig.operations.secrets (provider `directory`, its directory a Secret mounted through %s.extraVolumes)." $label $label $label) }}
{{- end }}
{{- else if ne $backend "files" }}
{{- fail (printf "%s.storage.backend=%s is no backend: `files` or `postgresql-s3`." $label $backend) }}
{{- end }}
{{- /*
The Host identity under `production` (TS-10): made offline once, and the Host started on its witness
only, so the identity must outlive its Pod. A Host on an emptyDir would make a new one in every Pod,
whose witness nobody could record before it starts. A group is refused that already, by the evidence
it records from `production`.
*/ -}}
{{- if and (include "permguard.provisionsIdentity" (dict "assurance" $plane.assurance)) (not $persists) (ne $backend "postgresql-s3") }}
{{- fail (printf "%s: from `production` the Host starts only on the witness of an identity made offline, which must outlive its Pod: set persistence.enabled (or %s.persistence.enabled)." $label $label) }}
{{- end }}
{{- end -}}

{{/*
Two Hosts never share a store: each keeps its identity, its keys and its Plane's state in a schema
and under a prefix of its own. On one schema the second finds the first's identity and takes it for
its own; under one prefix, or under a prefix inside another's, each finds objects that are not its
own. Compared as the server resolves them: the environment over the configuration, `extraConfig`
over the values, no schema for the one the role's search path gives, `public` unless it says
otherwise, and no prefix for the bucket's root. What a variable takes from a Secret (`valueFrom`) is
not in the values, so what it is part of, the schema of a database or the prefix of a bucket, is left
to the server; the other is judged all the same.
*/}}
{{- define "permguard.checkStores" -}}
{{- $stores := list }}
{{- range $unit := (include "permguard.configUnits" $ | fromJson).units }}
{{- if eq $unit.backend "postgresql-s3" }}
{{- $storage := dig "storage" dict (mergeOverwrite (include "permguard.storageConfig" (get $.Values $unit.label).storage | fromYaml) (deepCopy $unit.extraConfig)) }}
{{- $env := dict }}
{{- range $e := $unit.extraEnv }}
{{- $_ := set $env (toString $e.name) (ternary "valueFrom" (trim (toString ($e.value | default ""))) (hasKey $e "valueFrom")) }}
{{- end }}
{{- $at := dict }}
{{- $unread := list }}
{{- range $setting := list "postgresql.host" "postgresql.port" "postgresql.database" "postgresql.schema" "s3.endpoint" "s3.bucket" "s3.prefix" }}
{{- $keys := splitList "." $setting }}
{{- $stated := trim (toString (dig (index $keys 0) (index $keys 1) "" $storage)) }}
{{- $_ := set $at $setting (get $env (printf "PERMGUARD_STORAGE_%s" (upper $setting | replace "." "_")) | default $stated) }}
{{- if eq (get $at $setting) "valueFrom" }}{{ $unread = append $unread (index $keys 0) }}{{ end }}
{{- end }}
{{- $endpoint := lower (get $at "s3.endpoint") | trimSuffix "/" }}
{{- if not (regexMatch ":[0-9]+$" $endpoint) }}{{ $endpoint = printf "%s:%s" $endpoint (ternary "80" "443" (hasPrefix "http://" $endpoint)) }}{{ end }}
{{- $stores = append $stores (dict
      "label" $unit.label
      "unread" $unread
      "schema" (get $at "postgresql.schema" | default "public")
      "database" (printf "%s:%s/%s" (lower (get $at "postgresql.host")) (get $at "postgresql.port" | default "5432") (get $at "postgresql.database"))
      "bucket" (printf "%s/%s" $endpoint (get $at "s3.bucket"))
      "prefix" (get $at "s3.prefix" | trimSuffix "/")) }}
{{- end }}
{{- end }}
{{- range $at, $one := $stores }}
{{- range $other := slice $stores (add1 $at) }}
{{- $unread := concat $one.unread $other.unread | default list }}
{{- if and (not (has "postgresql" $unread)) (eq $one.database $other.database) (eq $one.schema $other.schema) }}
{{- fail (printf "%s.storage.postgresql and %s.storage.postgresql name one schema, %s of %s: each Host keeps its identity and its state in a schema of its own. State another %s.storage.postgresql.schema, or another database." $one.label $other.label $one.schema $one.database $other.label) }}
{{- end }}
{{- $inside := or (not $one.prefix) (not $other.prefix) (hasPrefix (printf "%s/" $one.prefix) (printf "%s/" $other.prefix)) (hasPrefix (printf "%s/" $other.prefix) (printf "%s/" $one.prefix)) }}
{{- if and (not (has "s3" $unread)) (eq $one.bucket $other.bucket) $inside }}
{{- fail (printf "%s.storage.s3.prefix is %q and %s.storage.s3.prefix is %q, in one bucket, %s: each Host keeps its objects under a prefix of its own, neither the other's nor inside it, and an empty one is the whole bucket. State two apart, as `control/` and `authority/`, or another bucket." $one.label $one.prefix $other.label $other.prefix $one.bucket) }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
The Planes the all-in-one names: each one of Permguard's, and its Authority Plane as
`authorityPlane.enabled` says, which the identities, the published addresses and the notes of this
release go by too.
*/}}
{{- define "permguard.checkAllInOnePlanes" -}}
{{- $named := include "permguard.allInOnePlanes" . | fromJson }}
{{- range $e := (.Values.allInOne.extraEnv | default list) }}
{{- if and (eq (toString $e.name) "PERMGUARD_RUNTIME_PLANES") (hasKey $e "valueFrom") }}
{{- fail "allInOne.extraEnv takes PERMGUARD_RUNTIME_PLANES from elsewhere (valueFrom): the chart gives the all-in-one the credentials, the ports and the Services of the Planes it runs, so it reads them. State its value." }}
{{- end }}
{{- end }}
{{- $known := list "platform" "authority" "audit" "control" "data" "inventory" }}
{{- range $plane := $named.planes }}
{{- if not (has $plane $known) }}
{{- fail (printf "%s names `%s`, which is no Plane: %s." $named.where $plane (join ", " $known)) }}
{{- end }}
{{- end }}
{{- if and .Values.authorityPlane.enabled (not (has "authority" $named.planes)) }}
{{- fail (printf "%s names no `authority`, and authorityPlane.enabled says this release runs the partition's Authority Plane: name it there, or, where another release or product runs it, set authorityPlane.enabled=false and platformPlane.authority.url." $named.where) }}
{{- end }}
{{- if and (not .Values.authorityPlane.enabled) (has "authority" $named.planes) }}
{{- fail (printf "%s names `authority`, and authorityPlane.enabled=false says another release or product runs the partition's Authority Plane: remove it there, or set authorityPlane.enabled=true." $named.where) }}
{{- end }}
{{- end -}}

{{/*
What a Plane's values say when nobody states them, of those that are not empty: a value of one is
stated when it says another thing. `chart.rs` holds them to `values.yaml`. YAML, by Plane.
*/}}
{{- define "permguard.planeDefaults" -}}
controlPlane:
  repository: control-plane
  replicaCount: 1
  assurance: { profile: production }
  storage: { backend: files, postgresql: { port: 5432 } }
  ports: { http: 6443, grpc: 6443, telemetry: 5443, peer: 5445 }
  hostListener: { port: 5444 }
  service: { type: ClusterIP }
  resources: { requests: { cpu: 50m, memory: 64Mi }, limits: { memory: 256Mi } }
  podDisruptionBudget: { enabled: true, budget: minAvailable, value: 1 }
  autoscaling: { minReplicas: 2, maxReplicas: 6, targetCPUUtilizationPercentage: 70 }
authorityPlane:
  repository: authority-plane
  replicaCount: 1
  assurance: { profile: production }
  storage: { backend: files, postgresql: { port: 5432 } }
  ports: { http: 8443, grpc: 8443, telemetry: 5443 }
  hostListener: { port: 5444 }
  service: { type: ClusterIP }
  resources: { requests: { cpu: 50m, memory: 64Mi }, limits: { memory: 256Mi } }
  podDisruptionBudget: { enabled: true, budget: minAvailable, value: 1 }
platformPlane:
  repository: platform-plane
  replicaCount: 1
  assurance: { profile: production }
  ports: { http: 11443, telemetry: 5443 }
  service: { type: ClusterIP }
  resources: { requests: { cpu: 20m, memory: 32Mi }, limits: { memory: 128Mi } }
  podDisruptionBudget: { enabled: true, budget: minAvailable, value: 1 }
auditPlane:
  repository: audit-plane
  replicaCount: 1
  assurance: { profile: production }
  storage: { backend: files, postgresql: { port: 5432 } }
  ports: { http: 9443, grpc: 9443, peer: 5445, telemetry: 5443 }
  hostListener: { port: 5444 }
  service: { type: ClusterIP }
  resources: { requests: { cpu: 50m, memory: 64Mi }, limits: { memory: 256Mi } }
  podDisruptionBudget: { enabled: true, budget: minAvailable, value: 1 }
inventoryPlane:
  repository: inventory-plane
  replicaCount: 1
  assurance: { profile: production }
  storage: { backend: files, postgresql: { port: 5432 } }
  ports: { http: 10443, grpc: 10443, peer: 5445, telemetry: 5443 }
  hostListener: { port: 5444 }
  service: { type: ClusterIP }
  resources: { requests: { cpu: 50m, memory: 64Mi }, limits: { memory: 256Mi } }
  podDisruptionBudget: { enabled: true, budget: minAvailable, value: 1 }
dataPlane:
  repository: data-plane
  groupDefaults:
    replicas: 3
    autoscaling: { minReplicas: 3, maxReplicas: 12, targetCPUUtilizationPercentage: 70, scaleDownStabilizationSeconds: 1200 }
    service: { enabled: true, type: ClusterIP }
    evidence: { mode: required }
    persistence: { enabled: true, retention: { whenScaled: Retain, whenDeleted: Retain } }
    assurance: { profile: production }
    podDisruptionBudget: { enabled: true, budget: maxUnavailable, value: 1 }
    shutdown: { timeoutSeconds: 30, drainTimeoutSeconds: 25, deregisterDelaySeconds: 3 }
  ports: { http: 7443, grpc: 7443, telemetry: 5443 }
  hostListener: { port: 5444 }
  drainController: { schedule: "*/5 * * * *", repository: cli, jobDeadlineSeconds: 600 }
  resources: { requests: { cpu: 100m, memory: 64Mi }, limits: { memory: 256Mi } }
{{- end -}}

{{/*
The values of `value`, at `path`, that say another thing than `default`, each by its path and never
by what it says. Takes `(dict "path" "controlPlane" "value" $values "default" $defaults)`; answers
`{"paths": […]}` as JSON.
*/}}
{{- define "permguard.stated" -}}
{{- $paths := list -}}
{{- $default := .default -}}
{{- if kindIs "map" .value -}}
{{- range $key, $value := .value -}}
{{- $of := "" -}}
{{- if and (kindIs "map" $default) (hasKey $default $key) }}{{ $of = get $default $key }}{{ end -}}
{{- $paths = concat $paths (include "permguard.stated" (dict "path" (printf "%s.%s" $.path $key) "value" $value "default" $of) | fromJson).paths -}}
{{- end -}}
{{- else if $default -}}
{{- if ne (toString .value) (toString $default) }}{{ $paths = append $paths .path }}{{ end -}}
{{- else if .value -}}
{{- $paths = append $paths .path -}}
{{- end -}}
{{- /* `concat` of nothing with nothing is null, which the next one refuses. */ -}}
{{- dict "paths" ($paths | default list) | toJson -}}
{{- end -}}

{{/*
What a Plane's own values say beside the all-in-one: its one workload is described by `allInOne`, so
anything of `controlPlane`, `dataPlane` or a shared Plane's values that describes a workload would be
read by nobody, and the operator who stated a storage, a credential or a port there would believe it
in force. Each is refused, by its path. What is the partition's or the Plane's, and not its
workload's, is read there too: the names, what the Platform Plane publishes, and the Authority
Plane's address, egress and first administrator. An image's `digest` is taken and not read: a
deployment states the digests of a release as one list, every image's.
*/}}
{{- define "permguard.checkAllInOneValues" -}}
{{- $read := dict
      "controlPlane" (list "name" "identifier")
      "authorityPlane" (list "publicUrl" "egress" "administrator" "identitySources")
      "platformPlane" (list "infrastructure" "authority" "audit" "inventory")
      "auditPlane" (list "name")
      "inventoryPlane" (list "name")
      "dataPlane" list }}
{{- $defaults := include "permguard.planeDefaults" . | fromYaml }}
{{- $unread := list }}
{{- range $plane, $keys := $read }}
{{- $values := get $.Values $plane }}
{{- range $key := concat (list "enabled" "digest") $keys }}{{ $values = omit $values $key }}{{ end }}
{{- with $values.drainController }}{{ $values = merge (dict "drainController" (omit . "digest")) (omit $values "drainController") }}{{ end }}
{{- $unread = concat $unread (include "permguard.stated" (dict "path" $plane "value" $values "default" (get $defaults $plane)) | fromJson).paths }}
{{- end }}
{{- with $unread }}
{{- fail (printf "allInOne.enabled=true, and its one workload reads none of %s: the all-in-one is described by `allInOne`, its credentials, ports, TLS, resources and volume there, and a Plane's settings in allInOne.extraConfig. Move them there, or remove them." (join ", " .)) }}
{{- end }}
{{- end -}}

{{/*
The variables of one workload that set another Plane's settings: a server registers its own Planes'
alone and refuses to start on any other, and the all-in-one would read none of a Plane it does not
run. The prefixes are those of each Plane's keys (`permguard_core::planes::settings`), and what
Permguard's clients read, which every server passes over, is no setting. Takes
`(dict "unit" $unit "planes" $planes)`, `planes` those the workload runs.
*/}}
{{- define "permguard.checkVariables" -}}
{{- $unit := .unit }}
{{- $planes := .planes }}
{{- $prefixes := dict
      "authority" (list "PERMGUARD_AUTHORITY_")
      "control" (list "PERMGUARD_CONTROL_")
      "data" (list "PERMGUARD_DATA_")
      "platform" (list "PERMGUARD_PLATFORM_PLANE_")
      "audit" (list "PERMGUARD_AUDIT_PLANE_" "PERMGUARD_AUDIT_RECOVERY")
      "inventory" (list "PERMGUARD_INVENTORY_PLANE_") }}
{{- $clients := list "PERMGUARD_AUTHORITY_TLS_CA_FILE" "PERMGUARD_AUTHORITY_TLS_SERVER_NAME" "PERMGUARD_CONTROL_PLANE" "PERMGUARD_CONTROL_PLANE_ENDPOINT" "PERMGUARD_DATA_PLANE" "PERMGUARD_DATA_PLANE_ENDPOINT" }}
{{- range $e := ($unit.extraEnv | default list) }}
{{- $name := toString $e.name }}
{{- range $plane, $of := $prefixes }}
{{- range $prefix := $of }}
{{- if and (hasPrefix $prefix $name) (not (has $name $clients)) (not (has $plane $planes)) }}
{{- fail (printf "%s.extraEnv sets %s, a setting of the Plane `%s`, and this workload runs %s: its server does not take it. Remove it here, and state it where that Plane runs." $unit.label $name $plane (join ", " $planes)) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
A Data Plane group's backend: its server registers no other than `files` and refuses to start, and
each of its replicas keeps what it mirrors and records on its volume. Takes the group's unit.
*/}}
{{- define "permguard.checkGroupBackend" -}}
{{- $unit := .unit }}
{{- $stated := dict "extraConfig.storage.backend" (toString (dig "storage" "backend" "" ($unit.extraConfig | default dict))) }}
{{- range $e := ($unit.extraEnv | default list) }}
{{- if eq (toString $e.name) "PERMGUARD_STORAGE_BACKEND" }}
{{- $_ := set $stated "extraEnv PERMGUARD_STORAGE_BACKEND" (ternary "taken from elsewhere (valueFrom)" (trim (toString ($e.value | default ""))) (hasKey $e "valueFrom")) }}
{{- end }}
{{- end }}
{{- range $where, $backend := $stated }}
{{- if not (has $backend (list "" "files")) }}
{{- fail (printf "%s.%s is %s, and a Data Plane's server has no other backend than `files`: each replica keeps its state on its volume. Remove it." $unit.label $where $backend) }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
One issuer. The Authority Plane this release runs names `permguard.authorityUrl` in every token, and
the partition's record names it to every Host: two addresses, and every Host refuses every token. So
`platformPlane.authority.url` is the other release's or product's, or that same one, and the
listener's own `public_url`, where this release publishes the record, is never another.
*/}}
{{- define "permguard.checkIssuer" -}}
{{- if include "permguard.runsAuthority" . }}
{{- $url := include "permguard.authorityUrl" . }}
{{- with .Values.platformPlane.authority.url }}
{{- if ne (trimSuffix "/" (toString .)) $url }}
{{- fail (printf "platformPlane.authority.url is %q, and this release runs the partition's Authority Plane, whose every token names %q as its issuer: no Host would accept one. State the address in authorityPlane.publicUrl, which both take, or, where another release or product runs the Authority Plane, set authorityPlane.enabled=false." . $url) }}
{{- end }}
{{- end }}
{{- if include "permguard.runsPlatform" . }}
{{- $label := ternary "allInOne" "authorityPlane" .Values.allInOne.enabled }}
{{- $unit := get .Values $label }}
{{- $stated := dict (printf "%s.extraConfig.authorityPlane.public.http.public_url" $label) (dig "authorityPlane" "public" "http" "public_url" "" ($unit.extraConfig | default dict)) }}
{{- range $e := ($unit.extraEnv | default list) }}
{{- if eq (toString $e.name) "PERMGUARD_AUTHORITY_HTTP_PUBLIC_URL" }}
{{- $_ := set $stated (printf "%s.extraEnv PERMGUARD_AUTHORITY_HTTP_PUBLIC_URL" $label) (ternary "a value of elsewhere (valueFrom)" $e.value (hasKey $e "valueFrom")) }}
{{- end }}
{{- end }}
{{- range $where, $at := $stated }}
{{- if and $at (ne (trimSuffix "/" (toString $at)) $url) }}
{{- fail (printf "%s is %q, the issuer of every token, and the Platform Plane this release runs names %q to every Host: no Host would accept one. State the address in authorityPlane.publicUrl, which both take." $where (toString $at) $url) }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}
