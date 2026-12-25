---
pageClass: pg-page-concepts
title: Release notes
description: "Permguard IDs: one grammar for every identifier, the tenant platform, identity pools and the principal's type, and what to prepare before installing it."
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-doc-hero--overview">
  <div class="pgx-kicker">Release notes</div>
  <h1>One grammar for every name.</h1>
  <p>This release names every Plane, Host, person, workload and application with one Permguard ID that carries its tenant. It is installed from scratch.</p>
</div>

Every identifier moves to one grammar, `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`, the tenant its fourth segment.
What a caller may do does not change: every capability, check, command and API stays, spelled in the new grammar.
An identifier, a selector or a reference of an earlier release is refused when it is read, `invalid_argument`, and never converted, so this release is one breaking release: every store and every workspace is made again.
The [Changelog](https://github.com/permguard/permguard/blob/main/CHANGELOG.md) lists each earlier spelling beside the new one.

## What it brings

| Area                     | In this release                                                                                                                                                        |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Permguard IDs            | One grammar for every caller: a Plane or a Host of the tenant `platform`, `…/eu-west-1/platform/data-plane/billing-dp-01`, `…/platform/host/<host_id>`                 |
| The tenant `platform`    | Community's one tenant: it runs the Planes and Hosts, holds the zones, and is taken whenever `--tenant` or a request's `tenant` is left out                            |
| Other tenants            | Named by an Account ID, 16 digits, in zones, selectors, references and every `--tenant`                                                                                |
| Identity pools           | A person, a workload or an application is an object of its tenant's pool `default`: `…/platform/identity-pool/default/identity/lucia`                                  |
| The principal's type     | `administration` or `application`, on each identity's record, given by `identities create --type` and never changed; every check reads it as it read the tenant before |
| Typed Identity Sources   | A source of `platform` is of type `administration` or `application`, `identity-sources create --type`; one of type `application` vouches only for that type            |
| Tokens                   | `permguard_tenant`, `{ id, type }`, on the token of every person, workload and application, its type read from the identity's record                                   |
| The first Control Plane  | A tenant's first Control Plane has no name, `…/platform/control-plane`; each further one keeps its own, `…/platform/control-plane/billing`                             |
| Selectors and references | `plane/control/tenant/platform/profile/native/…`; `…/platform/control-plane/tenants/platform/profile/native/zones/<zone>/ledgers/<ledger>`                             |
| Community's defaults     | The organisation `cluster.local`, the partition `global`, the region `local-region`, the tenant `platform`, the Data Plane `default` and the identity pool `default`   |
| SPIFFE IDs               | The lab's SVIDs carry the Permguard ID's path under the trust domain: `spiffe://{org}/global/local-region/platform/{kind}/{name}`                                      |

## Before you install

- Make every store again: a volume, a bucket or a database that holds an earlier release's state is refused at start, and the refusal says to make it again; the Authority Plane's store, its layout at version 2, too.
- Write every identifier of your configurations in the new grammar, the Platform Plane's, each Host's and each Plane's, and the chart's values: an identifier of an earlier release is refused at start, naming it.
- Issue every Host's and every Plane's certificate again with its new Permguard ID as its URI SAN, and map every SVID to it: a credential that names an identifier of an earlier release proves nothing.
- Give the Authority Plane its first administrator with a bootstrap bundle of this release, which states the type of each source and each identity: see [Authority commands](/command-line/authority#bootstrap).
- Create each identity in a pool with its `--type`, and each Identity Source of `platform` with its own: see [Authority Plane](/authority-plane#identities).
- Clone every workspace again: a workspace of an earlier release is refused, and the refusal shows the new form of its reference.
- Name the tenant `platform`, or leave `--tenant` out, in every script; in application code, leave the request's `tenant` out or name `platform`: see [SDKs](/data-plane/sdks).
