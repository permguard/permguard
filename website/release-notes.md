---
pageClass: pg-page-concepts
title: Release notes
description: "The identity and access release: a first setup, what it brings, and every command, flag and setting it removes."
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-doc-hero--overview">
  <div class="pgx-kicker">Release notes</div>
  <h1>A first setup.</h1>
  <p>This release changes who a caller is, how it proves it, what a Plane trusts and how Hosts work together. It is installed from scratch.</p>
</div>

This release replaces how Permguard names, proves and trusts every caller, so it is one breaking release.
Nothing of an earlier installation is read, converted or kept as a fallback: install it on empty volumes and an empty database, and its first start is its first setup.
The [Changelog](https://github.com/permguard/permguard/blob/main/CHANGELOG.md) lists every change in detail.

## What it brings

| Area        | In this release                                                                                                                      |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| Discovery   | The [Platform Plane](/platform-plane) names the partition's Authority, Audit and Inventory Plane; every Host and client starts there |
| Identity    | Every caller has an identifier, `permguard://{org}/{partition}/{region}/{kind}/{name}`, proved by a certificate or a SPIFFE SVID     |
| Rights      | A table by identifier and destination, with built-in roles, changed at runtime with `permguard authority rights`                     |
| Authorities | The CAs and SPIFFE trust domains that attest identifiers, changed at runtime with `permguard authority attestations`                 |
| Tokens      | One token per destination, bound to the caller's key by mutual TLS or DPoP, carrying `authorization_details`                         |
| Tenants     | `administration` and `application`, a tenant on every zone, the resource profile `profile/native` in every selector                  |
| Hosts       | A space per Plane; Hosts enroll and spaces register their keys; Data Planes join at start inside a grant                             |
| Audit       | Every Host ships its trails to the partition's [Audit Plane](/audit-plane) and reports to its [Inventory Plane](/inventory-plane)    |
| Fences      | `permguard tenants fence` suspends or deletes a tenant on its Control Plane and its Data Planes                                      |
| Restore     | `permguard restore reconcile` replays every security change from the Audit Plane after a restore                                     |
| Clients     | The CLI and the six SDKs read a credential from files, get their token and renew it themselves                                       |

## What it removes

Every form below is refused with the form that replaces it in the message; none is kept as an alias.

| Removed                                                                        | Use instead                                                                                |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------ |
| `authority scopes get`, `authority scopes set`                                 | `authority rights get`, `authority rights set`                                             |
| `authority service-accounts create --scope`                                    | `authority service-accounts create --tenant`, then `authority rights set`                  |
| `--authority-endpoint`, `auth.client.authority_endpoint`                       | `--platform-endpoint`, `auth.client.platform_endpoint`, with `auth.client.platform_anchor` |
| `--endpoint`                                                                   | `--control-endpoint`, beside `control-plane.identifier`                                    |
| `remote add <name> <url>`, `<remote>/<zone>/<ledger>`                          | `remote add <name> <identifier> [--url]`, references with the tenant and `profile/native`  |
| `host identity pin add`, `list`, `remove`; `--pin-fingerprint`                 | Nothing: Hosts call each other with tokens and prove themselves by their attestations      |
| `host members invite create`, `list`, `revoke`; `host members join`            | `host members grants`; a Data Plane joins at start                                         |
| `host audit checkpoints --membership`                                          | `audit trails`, `records`, `export` and `query` at the Audit Plane                         |
| The membership task `audit.checkpoints`                                        | `audit.ship`, the Host's job toward the Audit Plane                                        |
| `authority`, `audit`, `inventory` in a Host's configuration                    | `platform` (`url`, `identifier`, `anchor`)                                                 |
| `rights` and `attestation` under `authorityPlane`                              | `permguard authority rights`, `permguard authority attestations`                           |
| `client_ca`, `allow`, `crl` on a listener; `client_auth: required`, `optional` | `client_auth: none` or `attestation`                                                       |
| The chart's `dataPlane.groups[].join` and its invitation Secret                | Grants at the Control Plane                                                                |
| `operations.audit.checkpoints.max_lag`                                         | `operations.audit.ship.max_lag`                                                            |
| `objectives.checkpoint_export_lag`                                             | `objectives.audit_ingestion_lag`, `audit_acknowledgement_lag`, `audit_silence`             |
| The development client certificate `tls/client.pem`                            | The development `administrator` and `developer` identities                                 |
| Selectors `plane/<plane>/zone/…`                                               | `plane/<plane>/tenant/<tenant>/profile/native/zone/…`                                      |
| Tokens with `sub` `sa:<name>`, `aud` `permguard` and `permguard_scopes`        | `sub` an identifier, `aud` one Plane, `authorization_details`                              |
| A volume laid out by Plane kind, `data/` and `planes/`                         | A volume by space, `spaces/<plane_id>/`, started empty                                     |
| `migrate plan`, `run`, `status`, `rollback`; the server binary's `migrate`     | Nothing: nothing migrates in a first setup; `migrate import` stays                         |

## Before you install

- Issue a certificate for every Host and every Plane from your CA, with the identifier as its URI SAN, or give each workload a SPIFFE SVID: see [Authority Plane](/authority-plane).
- Run the Platform Plane first, then the Authority, Audit and Inventory Planes, then the Hosts of the Control and Data Planes: see [Platform Plane](/platform-plane).
- Give the first administrator its rights offline with `permguard authority rights bootstrap`, then everything else at runtime: see [Authority](/command-line/authority).
- Move scripts that fetched a token by hand to a credential the CLI or an SDK reads itself: see [SDKs](/data-plane/sdks).
