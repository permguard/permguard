---
pageClass: pg-page-concepts
title: Zones & Ledgers
description: Create, list, rename, archive, delete, export and import zones and ledgers with the permguard CLI.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>The catalog, from a terminal.</h1>
  <p>A zone is the isolation boundary everything else lives inside; a ledger is a named container of policy inside a zone.</p>
</div>

The `zones` and `ledgers` commands manage the catalog of the Control Plane `control-plane.identifier` names (`--control-plane`), its token asked for that identifier.
Every zone belongs to one tenant, given when it is created and never changed; every command takes `--tenant` beside the zone, `platform` when left out.
Every command takes a zone or a ledger by its name or by its id, and an id never changes when a name does.
[Zones & Ledgers](../how-it-works/zones-and-ledgers) explains the model; this page is the commands.

## Rules every catalog command shares

| Rule         | Meaning                                                                                                                                    |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| tenant       | `--tenant` names the zone's tenant: `platform` when left out, or an Account ID of 16 digits; any other value is refused `invalid_argument` |
| zone names   | lowercase `a-z`, `0-9`, `-` and `_`, unique within their tenant                                                                            |
| ledger names | unique within their zone                                                                                                                   |
| revisions    | `--expected-revision <N>` makes a change against that revision; another one on the server refuses it as `revision_conflict`                |
| default      | without `--expected-revision`, the change is made against the revision a read just before answers                                          |
| paging       | `zones list` pages by `--page-size <N>` (1 to 1000) and `--page-token`; `ledgers list` by `--page <N>` and `--size <N>`                    |
| archives     | an export is written to a new file, readable by its owner only                                                                             |

A zone is named by its id in every selector that reaches it, `plane/control/tenant/<tenant>/profile/native/zone/<zone id>/*`: a name given to `--zone` is resolved to its id before any permission is checked.
A principal of type `application` sees and changes only its own tenant's zones, and one naming another tenant is refused `tenant_forbidden`.

## zones

Manages zones: creating, renaming, deleting and importing one is a platform operation, `zones.write`.

```sh
permguard zones create [OPTIONS] <NAME>
permguard zones list [OPTIONS]
permguard zones get [OPTIONS] <ZONE>
permguard zones update [OPTIONS] --name <NAME> <ZONE>
permguard zones delete [OPTIONS] <ZONE>
permguard zones export [OPTIONS] --out <FILE> <ZONE>
permguard zones import [OPTIONS] --as <ZONE> --mode <MODE> --bundle <FILE> --pin <PIN> <FILE>
```

| Command        | What it does                                                                                       | Asks                            |
| -------------- | -------------------------------------------------------------------------------------------------- | ------------------------------- |
| `zones create` | creates a zone in the tenant `--tenant` names, and prints its id and tenant                        | `zones.write`                   |
| `zones list`   | lists the zones, every one or a page at a time, with their tenant; `--tenant` keeps one tenant's   | `catalog.read`                  |
| `zones get`    | shows one zone                                                                                     | `catalog.read`                  |
| `zones update` | renames a zone with `--name`; the id never changes                                                 | `zones.write`                   |
| `zones delete` | deletes a zone; refused while it still holds ledgers                                               | `zones.write`                   |
| `zones export` | exports every ledger of a zone: the signed archive the plane's Host answers                        | `catalog.read`                  |
| `zones import` | imports an archive another Host exported into an existing zone, every ledger under its source name | `zones.write` and `policy.push` |

```sh
permguard zones create delivery
permguard zones create payroll --tenant 1048293746102938
permguard zones list --page-size 50
permguard zones list --tenant platform -o json | jq '.zones[].name'
permguard zones update delivery --name delivery-eu
permguard zones export delivery --out delivery.export
```

`zones create` with a `--tenant` that is neither `platform` nor an Account ID is refused `invalid_argument`.
On a Control Plane where a tenant was deleted, `zones create` under that tenant is refused `tenant_deleted`; [Server Operations](./operations#tenants-fence) shows how a tenant is fenced and deleted.

```json
{
  "action": "created",
  "id": "01a28328-ee3d-770a-b4d0-0c3ff52f00e2",
  "name": "payroll",
  "tenant": "1048293746102938",
  "created_at": "2026-12-17T08:40:27Z",
  "updated_at": "2026-12-17T08:40:27Z",
  "revision": 1
}
```

## ledgers

Manages the ledgers of a zone; every command names the zone with `--zone` and its tenant with `--tenant`, except `import`, which names the zone in `--as`.

```sh
permguard ledgers create [OPTIONS] --zone <ZONE> <NAME>
permguard ledgers list [OPTIONS] --zone <ZONE>
permguard ledgers get [OPTIONS] --zone <ZONE> <LEDGER>
permguard ledgers update [OPTIONS] --zone <ZONE> --name <NAME> <LEDGER>
permguard ledgers archive [OPTIONS] --zone <ZONE> <LEDGER>
permguard ledgers restore [OPTIONS] --zone <ZONE> <LEDGER>
permguard ledgers delete [OPTIONS] --zone <ZONE> <LEDGER>
permguard ledgers export [OPTIONS] --zone <ZONE> --out <FILE> <LEDGER>
permguard ledgers import [OPTIONS] --as <ZONE/NAME> --mode <MODE> --bundle <FILE> --pin <PIN> <FILE>
```

| Command           | What it does                                                                                              | Asks                            |
| ----------------- | --------------------------------------------------------------------------------------------------------- | ------------------------------- |
| `ledgers create`  | creates a ledger inside a zone                                                                            | `catalog.write`                 |
| `ledgers list`    | lists a zone's ledgers, every one or a page at a time                                                     | `catalog.read`                  |
| `ledgers get`     | shows one ledger                                                                                          | `catalog.read`                  |
| `ledgers update`  | renames a ledger with `--name`; the id never changes                                                      | `catalog.write`                 |
| `ledgers archive` | archives a ledger: it stays readable and mirrored, and takes no push until restored                       | `catalog.write`                 |
| `ledgers restore` | restores an archived ledger: it takes pushes again                                                        | `catalog.write`                 |
| `ledgers delete`  | deletes a ledger                                                                                          | `catalog.write`                 |
| `ledgers export`  | exports a ledger: the signed archive the plane's Host answers                                             | `catalog.read`                  |
| `ledgers import`  | imports a one-ledger archive another Host exported, as `<zone>/<name>`: the zone exists, the name is free | `zones.write` and `policy.push` |

Each operation is asked on the zone, `plane/control/tenant/<tenant>/profile/native/zone/<zone id>/*`: the permissions `ledger-reader`, `ledger-pusher` and `ledger-manager` give them inside a tenant (see [Authority](./authority#permissions)).

```sh
permguard ledgers create --zone delivery release-pipeline
permguard ledgers create --tenant 1048293746102938 --zone payroll main
permguard ledgers list --zone delivery -o json | jq '.ledgers[].id'
permguard ledgers archive --zone delivery release-pipeline --expected-revision 3
permguard ledgers restore --zone delivery release-pipeline
permguard ledgers export --zone delivery release-pipeline --out release.export
```

## Moving ledgers between Hosts

An export is the signed archive the source plane's Host answers.
An import names that Host's keys bundle and identity pin, and lands the archive in one of two modes.

| Flag              | Meaning                                                                                             |
| ----------------- | --------------------------------------------------------------------------------------------------- |
| `<FILE>`          | the archive file an export wrote                                                                    |
| `--as`            | `zones import`: the existing zone to import into; `ledgers import`: `<zone>/<name>`, where it lands |
| `--mode archive`  | keeps the archive as foreign evidence, never served                                                 |
| `--mode re-home`  | creates new ledgers under this Host, serving once an operator pushes a head                         |
| `--bundle <FILE>` | the source Host's keys bundle: `{"manifest": "<base64url>", "items": ["<base64url>", …]}`           |
| `--pin <PIN>`     | the source Host's identity pin                                                                      |

```sh
permguard ledgers import release.export --as delivery/release \
  --mode re-home --bundle source.bundle --pin sha256:…
permguard zones import delivery.export --as evidence \
  --mode archive --bundle source.bundle --pin sha256:…
```

`permguard host keys bundle export` writes a bundle in the shape `--bundle` reads; see [Server Operations](./operations#host-keys).

A re-home stopped before its ledgers were filled, by a crash or a refusal, is resumed by the same import run again: a ledger it created and did not fill is filled, and one it filled keeps its name taken.
Until then `ledgers list` and `ledgers get` mark such a ledger `import incomplete`, `"import_incomplete": true` under `-o json`, and it serves no pull and takes no push: each is refused `import_incomplete`.

A re-homed ledger keeps the source's history: check it out and it starts from the head the source's ref named, with that history in `permguard history`.
Its first `permguard apply`, an unchanged tree included, continues that history, and the ledger serves from then on.

```sh
permguard checkout origin/tenants/platform/profile/native/zones/delivery/ledgers/release
permguard history
permguard apply -m "re-homed from the source Host"
```

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./workspaces"><span>Previous</span><strong><b aria-hidden="true">←</b> Workspaces &amp; Policies</strong></a>
  <a class="pgx-pager__next" href="./decisions"><span>Next</span><strong>Decisions &amp; Evidence <b aria-hidden="true">→</b></strong></a>
</nav>
