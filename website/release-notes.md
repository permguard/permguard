---
pageClass: pg-page-concepts
title: Release notes
description: "Identities, Identity Sources and Permissions: what this release brings, and what to prepare before installing it."
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-doc-hero--overview">
  <div class="pgx-kicker">Release notes</div>
  <h1>Identities, Identity Sources and Permissions.</h1>
  <p>This release rebuilds the Authority Plane's management around three concepts: an Identity Source authenticates, an identity is who, a permission is what. The token keeps its meaning.</p>
</div>

Permguard keeps no secret of any identity: every caller proves itself with what its own source issued it, a certificate, a SPIFFE SVID or a JWT of an issuer, and every token is bound to its caller's key.
The Authority Plane's store is laid out again as if first, so this release is one breaking release: nothing of an earlier Authority Plane is read, converted or kept as a fallback.
Every route, method, command, operation, refusal code, setting and variable it renames is refused under its earlier name, never aliased; the [Changelog](https://github.com/permguard/permguard/blob/main/CHANGELOG.md) lists each earlier name beside the new one.

## What it brings

| Area                    | In this release                                                                                                                                                  |
| ----------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Identity Sources        | The CAs, SPIFFE trust domains and issuers of JWTs that vouch for callers, `x509`, `spiffe` and `oidc`, each of one tenant with its mapping rules                 |
| Identities              | Who a caller is: a Permguard ID or a prefix, the Identity Sources it admits, and the permissions attached to it for each destination                             |
| Permissions             | Permguard's catalogue, read-only, a versioned document of the contract, `contracts/permissions.json`                                                             |
| No secret               | No identity has a credential Permguard made or keeps; `/token` admits a certificate or an SVID over mutual TLS, or a JWT as a client assertion with a DPoP proof |
| Workloads               | A tenant's automation is a workload of the tenant, `…/authority-plane/tenants/<tenant>/workload/<name>`, its token carrying its tenant                           |
| The first administrator | `permguard authority bootstrap --file <bundle>`, offline, a person proved by a certificate; run again, it recovers a lost administrator                          |
| The credential          | What a Host, a Plane or a client proves itself with: `credential:`, `PERMGUARD_CREDENTIAL_*`, the chart's `credentials:`                                         |
| The infrastructure      | `platformPlane.infrastructure.sources` names the Identity Sources that prove the partition's Hosts and Planes, and nothing else proves them                      |
| The contract            | A runtime level every Plane and client needs, and a management level Permguard Admin and the CLI use; another product's Authority Plane plugs in unchanged       |
| The API                 | Every resource under its tenant, `/authority/v1/tenants/{tenant}/…`, every action a `:verb` method, the same over REST and gRPC                                  |
| Clients                 | The CLI takes a JWT of an `oidc` source as its credential; the six SDKs share one open `Credential`                                                              |

## Before you install

- Recreate the Authority Plane's store empty: a database, a volume or a bucket that holds an earlier Authority Plane's state is refused at start, and the refusal says to recreate it.
- Name the infrastructure's Identity Sources in the Platform Plane's configuration, `platformPlane.infrastructure.sources`, and give every Host and Plane a credential of one of their kinds: see [Platform Plane](/platform-plane#infrastructure-sources).
- Write each Host's and each Plane's own credential under `credential:`, its files under `/etc/permguard/credentials/`, or the `PERMGUARD_CREDENTIAL_*` variables; with the Helm chart, under `credentials:` in its values, which it mounts at `/etc/permguard-credentials/<space>/`; an earlier name is refused at start, naming it.
- Give the Authority Plane its first administrator offline, with the bootstrap bundle, before it issues any token: see [Authority commands](/command-line/authority); the Helm chart renders the bundle of its release.
- Give every workload that held a secret a certificate, an SVID or a JWT of an `oidc` source, and create its identity: see [Authority Plane](/authority-plane).
- Move application code to the SDKs' `Credential`, read from the `PERMGUARD_CREDENTIAL_*` variables: see [SDKs](/data-plane/sdks).
