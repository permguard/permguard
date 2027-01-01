{{/*
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
*/}}
{{/*
The configuration each single workload's Host starts with: what its ConfigMap holds and what its
Pod template hashes, so a Pod is replaced when its own file changes, and by no other workload's.

A file names other Planes in three places, and its server reads it at start alone, so a change there
does replace its Pod:

| Workload           | Names                                                                |
| ------------------ | -------------------------------------------------------------------- |
| every one          | the Platform Plane (`permguard.platformConfig`)                      |
| the Platform Plane | the Authority, Audit and Inventory Plane (`permguard.platformNames`) |
| a Data Plane group | the Control Plane it follows (`permguard.groupControl`)              |

Every other Host reads where the Authority, Audit and Inventory Plane are in the Platform Plane's
document, again at every `platform.refresh`, and follows a new address with no restart.
*/}}

{{/*
The Platform Plane publishes the infrastructure's sources by name and kind only: `{"sources": […]}`
as JSON.
*/}}
{{- define "permguard.publishedSources" -}}
{{- $published := list -}}
{{- range (include "permguard.infrastructureSources" . | fromJson).sources -}}
{{- $published = append $published (dict "name" .name "kind" .kind) -}}
{{- end -}}
{{- dict "sources" $published | toJson -}}
{{- end -}}

{{/*
A single workload's, a Host of one Plane: the Control Plane, and the partition's shared Planes,
Platform, Authority, Audit and Inventory (`req1-iam-community.md` Platform Plane, Authority Plane,
Audit Plane, Inventory Plane). Takes `(dict "root" $ "label" … "component" …)`, a key and its value
of `permguard.workloads`; answers YAML.
*/}}
{{- define "permguard.workloadConfig" -}}
{{- $root := .root }}
{{- $label := .label }}
{{- $component := .component }}
{{- $plane := get $root.Values $label }}
{{- /*
The names of the Planes that are instances (`permguard.planeNames`): under `autogenerate` the Host
issues each its development credential, and names it by its section's `name`.
*/ -}}
{{- $planeNames := include "permguard.planeNames" $root | fromJson }}
{{- $config := dict
      "development_mode" $root.Values.developmentMode
      "autogenerate" $root.Values.autogenerate
      "working_dir" "/var/lib/permguard/volume"
      "log" (dict "level" $root.Values.logging.level "format" $root.Values.logging.format)
      "host" (dict "addr" (printf "0.0.0.0:%d" (int $plane.ports.telemetry)))
}}
{{- /*
A pod binds every interface and publishes its Service. Those are two different addresses and
the chart states both: without the second, every discovery document this deployment serves
would name `0.0.0.0`, and every client that followed a link would go nowhere.
*/ -}}
{{- $publicUrl := include "permguard.publicUrl" (dict "root" $root "component" $component "plane" $plane) }}
{{- $_ := set $config "runtime" (dict "planes" (list (trimSuffix "-plane" $component))) }}
{{- if eq $component "platform-plane" }}
{{- /*
The Platform Plane: one listener, serving its credential, and what it names. Its own
identifier, from its credential, gives the org and the partition every Plane it names is of.
*/ -}}
{{- $names := include "permguard.platformNames" $root | fromJson }}
{{- $_ := set $config "platformPlane" (dict
      "public" (dict "http" (dict "addr" (printf "0.0.0.0:%d" (int $plane.ports.http)) "public_url" $publicUrl))
      "infrastructure" (include "permguard.publishedSources" $root | fromJson)
      "authority" $names.authority
      "audit" $names.audit
      "inventory" $names.inventory) }}
{{- else }}
{{- $http := dict "enabled" true "addr" (printf "0.0.0.0:%d" (int $plane.ports.http)) "public_url" $publicUrl }}
{{- $grpc := dict "enabled" true "addr" (printf "0.0.0.0:%d" (int $plane.ports.grpc)) }}
{{- /* The Authority Plane's listener serves its own credential where its key is a file. */ -}}
{{- $tls := include "permguard.listenerTls" (dict "root" $root "tls" $plane.tls "kind" $component "credential" (ternary (get $plane.credentials "authority") dict (eq $component "authority-plane"))) | fromYaml }}
{{- with $tls }}
{{- $_ := set $http "tls" . }}
{{- $_ := set $grpc "tls" . }}
{{- end }}
{{- $_ := set $config $label (dict "public" (dict "http" $http "grpc" $grpc)) }}
{{- if and $root.Values.autogenerate (hasKey $planeNames $component) }}
{{- $_ := set (get $config $label) "name" (get $planeNames $component) }}
{{- end }}
{{- with $plane.tls.trustedProxies }}
{{- $_ := set $config "public" (dict "trusted_proxies" .) }}
{{- end }}
{{- if eq $component "authority-plane" }}
{{- /* Where its trust fetcher may go: `authorityPlane.egress`. */ -}}
{{- $config = mergeOverwrite $config (dict "authorityPlane" (include "permguard.authorityEgress" $root | fromYaml)) }}
{{- end }}
{{- /*
The Host's Peer API: where the Hosts of the partition join, register, ship and report. None on
the Authority Plane's Host, which no other dials there.
*/ -}}
{{- with $plane.ports.peer }}
{{- $config = mergeOverwrite $config (include "permguard.peerConfig" (dict "root" $root "name" $component "port" .) | fromYaml) }}
{{- end }}
{{- end }}
{{- $config = mergeOverwrite $config (include "permguard.platformConfig" $root | fromYaml) }}
{{- $config = mergeOverwrite $config (include "permguard.credentialConfig" (dict "credentials" $plane.credentials "spaces" (include "permguard.spaces" (dict "root" $root "label" $label) | fromJson).spaces) | fromYaml) }}
{{- with (include "permguard.storageConfig" $plane.storage | fromYaml) }}
{{- $config = mergeOverwrite $config . }}
{{- end }}
{{- $config = mergeOverwrite $config (include "permguard.developmentConfig" (dict "root" $root "kind" $label) | fromYaml) }}
{{- $merged := mergeOverwrite $config (deepCopy ($plane.extraConfig | default dict)) }}
{{- $merged = mergeOverwrite (include "permguard.hostControlsConfig" $root | fromYaml) $merged }}
{{- $merged = mergeOverwrite (include "permguard.tracingConfig" $root | fromYaml) $merged }}
{{- $merged = mergeOverwrite $merged (include "permguard.assuranceConfig" (include "permguard.planeAssurance" $plane | fromJson) | fromYaml) }}
{{- with (include "permguard.hostListenerConfig" (dict "listener" ($plane.hostListener | default dict) "publicUrl" (printf "https://%s-%s-host:%d" (include "permguard.fullname" $root) $component (int (dig "port" 5444 ($plane.hostListener | default dict))))) | fromYaml) }}
{{- $merged = mergeOverwrite $merged . }}
{{- end }}
{{- toYaml $merged }}
{{- end -}}

{{/*
The all-in-one's. Answers YAML.
*/}}
{{- define "permguard.allInOneConfig" -}}
{{- $aio := .Values.allInOne }}
{{- /*
The names of the Planes that are instances (`permguard.planeNames`): under `autogenerate` the Host
issues each its development credential, and names it by its section's `name`.
*/ -}}
{{- $planeNames := include "permguard.planeNames" . | fromJson }}
{{- /*
Every Plane in one process, each in its own space: the Platform Plane, which names the
Authority, Audit and Inventory Plane this process runs, at this release's Services. Each section
is rendered where `runtime.planes` names its Plane.
*/ -}}
{{- $planes := (include "permguard.allInOnePlanes" . | fromJson).planes }}
{{- $config := dict
      "development_mode" .Values.developmentMode
      "autogenerate" .Values.autogenerate
      "working_dir" "/var/lib/permguard/volume"
      "log" (dict "level" .Values.logging.level "format" .Values.logging.format)
      "host" (dict "addr" (printf "0.0.0.0:%d" (int $aio.ports.telemetry)))
}}
{{- $_ := set $config "runtime" (dict "planes" $planes) }}
{{- range $section, $port := dict "controlPlane" $aio.ports.controlHttp "dataPlane" $aio.ports.dataHttp "auditPlane" $aio.ports.audit "inventoryPlane" $aio.ports.inventory }}
{{- if has (trimSuffix "Plane" $section) $planes }}
{{- $http := dict "enabled" true "addr" (printf "0.0.0.0:%d" (int $port)) }}
{{- $grpc := dict "enabled" true "addr" (printf "0.0.0.0:%d" (int $port)) }}
{{- $tls := include "permguard.listenerTls" (dict "root" $ "tls" $aio.tls "kind" (printf "%s-plane" (trimSuffix "Plane" $section))) | fromYaml }}
{{- if eq $section "auditPlane" }}
{{- $_ := set $http "public_url" (include "permguard.serviceUrl" (dict "root" $ "name" "audit-plane" "port" $port "tls" $tls)) }}
{{- else if eq $section "inventoryPlane" }}
{{- $_ := set $http "public_url" (include "permguard.serviceUrl" (dict "root" $ "name" "inventory-plane" "port" $port "tls" $tls)) }}
{{- else }}
{{- /*
The Control and Data Planes at the all-in-one's Service, `localhost` when reached by a
port-forward: what a DPoP proof's `htu` names and discovery publishes, never `0.0.0.0`.
*/ -}}
{{- $host := ternary "localhost" (printf "%s-all-in-one" (include "permguard.fullname" $)) (eq (include "permguard.developmentLocal" $) "true") }}
{{- $url := printf "%s://%s:%d" (include "permguard.listenerScheme" (dict "tls" $tls)) $host (int $port) }}
{{- $_ := set $http "public_url" $url }}
{{- $_ := set $grpc "public_url" $url }}
{{- end }}
{{- with $tls }}
{{- $_ := set $http "tls" . }}
{{- $_ := set $grpc "tls" . }}
{{- end }}
{{- $_ := set $config $section (dict "public" (dict "http" $http "grpc" $grpc)) }}
{{- if $.Values.autogenerate }}
{{- /* Its Data Plane `default`, as the Docker all-in-one names it; the others by their names. */ -}}
{{- $_ := set (get $config $section) "name" (get (merge (dict "dataPlane" "default") (dict "controlPlane" (get $planeNames "control-plane") "auditPlane" (get $planeNames "audit-plane") "inventoryPlane" (get $planeNames "inventory-plane"))) $section) }}
{{- end }}
{{- end }}
{{- end }}
{{- with $aio.tls.trustedProxies }}
{{- $_ := set $config "public" (dict "trusted_proxies" .) }}
{{- end }}
{{- if has "platform" $planes }}
{{- $names := include "permguard.platformNames" . | fromJson }}
{{- $_ := set $config "platformPlane" (dict
      "public" (dict "http" (dict "addr" (printf "0.0.0.0:%d" (int $aio.ports.platform)) "public_url" (include "permguard.serviceUrl" (dict "root" . "name" "platform-plane" "port" $aio.ports.platform))))
      "infrastructure" (include "permguard.publishedSources" . | fromJson)
      "authority" $names.authority
      "audit" $names.audit
      "inventory" $names.inventory) }}
{{- end }}
{{- if has "authority" $planes }}
{{- $authority := include "permguard.authorityListener" (dict "port" $aio.ports.authority "tls" (include "permguard.listenerTls" (dict "root" . "tls" $aio.tls "kind" "authority-plane" "credential" $aio.credentials.authority) | fromYaml) "publicUrl" (include "permguard.authorityUrl" .)) | fromYaml }}
{{- $_ := set $config "authorityPlane" (mergeOverwrite $authority (include "permguard.authorityEgress" . | fromYaml)) }}
{{- end }}
{{- if include "permguard.allInOnePeer" . }}
{{- $config = mergeOverwrite $config (include "permguard.peerConfig" (dict "root" . "name" "all-in-one" "port" $aio.ports.peer) | fromYaml) }}
{{- end }}
{{- $config = mergeOverwrite $config (include "permguard.platformConfig" . | fromYaml) }}
{{- $config = mergeOverwrite $config (include "permguard.credentialConfig" (dict "credentials" $aio.credentials "spaces" (include "permguard.spaces" (dict "root" . "label" "allInOne") | fromJson).spaces) | fromYaml) }}
{{- $config = mergeOverwrite $config (include "permguard.developmentConfig" (dict "root" . "kind" "allInOne" "persists" (include "permguard.persists" (dict "root" . "plane" $aio))) | fromYaml) }}
{{- $merged := mergeOverwrite $config (deepCopy ($aio.extraConfig | default dict)) }}
{{- $merged = mergeOverwrite (include "permguard.hostControlsConfig" . | fromYaml) $merged }}
{{- $merged = mergeOverwrite (include "permguard.tracingConfig" . | fromYaml) $merged }}
{{- $merged = mergeOverwrite $merged (include "permguard.assuranceConfig" (include "permguard.planeAssurance" $aio | fromJson) | fromYaml) }}
{{- with (include "permguard.hostListenerConfig" (dict "listener" $aio.hostListener "publicUrl" (printf "https://%s-all-in-one-host:%d" (include "permguard.fullname" .) (int $aio.hostListener.port))) | fromYaml) }}
{{- $merged = mergeOverwrite $merged . }}
{{- end }}
{{- toYaml $merged }}
{{- end -}}
