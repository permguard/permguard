---
pageClass: pg-page-concepts
title: Server, Host and Planes
description: One Permguard Server is one Host plus the Planes you deploy, each Plane with one job, each in a space of its own.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero">
  <div class="pgx-kicker">Architecture</div>
  <h1>One Host. One job per plane.</h1>
  <p>A Permguard Server is one Host and the Planes you choose to run, together in one process or apart.</p>
</div>

## The idea

A Permguard Server is one running program: one [Host](./glossary#host) and the Planes you deploy.
The Host gives every Plane the same base functions, identity, keys, signing, audit and storage, and keeps them apart for each Plane in a [space](./glossary#space) of its own.
A Plane owns one job, and six Planes make a partition.
The [Platform Plane](./glossary#platform-plane) names the shared Planes, the [Authority Plane](./glossary#authority-plane) admits callers, the [Audit Plane](./glossary#audit-plane) keeps the audit trails and the [Inventory Plane](./glossary#inventory-plane) shows what runs where.
The [Control Plane](./glossary#control-plane) publishes policy and the [Data Plane](./glossary#data-plane) decides.

<div class="pgx-system-map" role="img" aria-label="One Permguard Server contains one Host, with its discovery listener on port 5443, its Operations API on 5444 and its Peer API on 5445, and the Planes it runs, each in its own space: the shared Planes, one per partition, the Platform, Authority, Audit and Inventory Planes; the Control Plane on port 6443; and the Data Plane on 7443.">
  <div class="pgx-system-map__frame">
    <div class="pgx-system-map__label"><strong>Permguard Server</strong><span>one Host · the planes you deploy</span></div>
    <div class="pgx-system-map__host"><small>HOST · :5443 · :5444 · :5445</small><strong>Identity · Keys · Spaces · Audit · Memberships</strong></div>
    <div class="pgx-system-map__bus" aria-hidden="true"></div>
    <div class="pgx-system-map__planes">
      <article><small>SHARED PLANES</small><strong>Name · Admit · Record</strong><span>platform · authority · audit · inventory</span></article>
      <article><small>CONTROL PLANE · :6443</small><strong>Govern</strong><span>policies · decision logs · events</span></article>
      <article><small>DATA PLANE · :7443</small><strong>Decide</strong><span>beside the workload</span></article>
    </div>
  </div>
</div>

### Six Planes

Every Plane has an identifier, the name it proves with its certificate, and its own standard port.
Every Plane, like every Host, is of the [tenant](./glossary#tenant) `platform`, the fourth part of its identifier.

| Plane           |    Port | Its job                                                    | Identifier                                                                |
| --------------- | ------: | ---------------------------------------------------------- | ------------------------------------------------------------------------- |
| Platform Plane  | `11443` | names the partition's Authority, Audit and Inventory Plane | `permguard://acme.com/global/eu-west-1/platform/platform-plane`           |
| Authority Plane |  `8443` | turns a credential into a token; keeps the identities      | `permguard://acme.com/global/eu-west-1/platform/authority-plane`          |
| Audit Plane     |  `9443` | keeps the audit trails of every Host and space             | `permguard://acme.com/global/eu-west-1/platform/audit-plane/default`      |
| Inventory Plane | `10443` | shows what every Host runs                                 | `permguard://acme.com/global/eu-west-1/platform/inventory-plane/default`  |
| Control Plane   |  `6443` | policies, decision logs, events, memberships               | `permguard://acme.com/global/eu-west-1/platform/control-plane/billing`    |
| Data Plane      |  `7443` | decisions, beside the workload                             | `permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01` |

The first four are shared: one of each serves the whole partition, every cluster and every region.
The Platform and Authority Plane are singletons, named by their kind alone; every other Plane, like every Host, always has a name, the last part of its identifier.
A name is a UUID v7 or one you choose, such as `billing`, and the shipped configurations name each Plane `default`.
Every Host and every client starts at the Platform Plane, which says which Authority, Audit and Inventory Plane to use: no Host names them in its own configuration.
There are as many Control and Data Planes as you need, each by its own name, `…/platform/control-plane/billing`; a Control Plane and the Data Planes that follow it make a [cluster](./glossary#cluster).

Run every Plane in one process, all-in-one, or split them so that each process runs one Host with the Planes you choose.
The ports stay the same either way.

### Spaces

A Host runs each Plane in its own space: its keys, its audit trail and its streams, named by a plane id the Host assigns.
Two Planes never share a key or a trail, even two Control Planes on one Host.
The space `host` is the Host's own: its identity and operations keys and its own audit trail.

Which spaces a Host runs comes from its configuration, read at start into its space registry, `host/spaces.cbor` on a volume.
A start whose configuration names other spaces than the registry holds is refused, and a space is removed only offline, with [`permguard host spaces remove`](../command-line/operations#host-spaces-remove).

### The Host's listeners

| Listener                |   Port | Who reaches it                                                                          |
| ----------------------- | -----: | --------------------------------------------------------------------------------------- |
| Discovery               | `5443` | anyone: health, readiness, version, metrics                                             |
| Operations API, `admin` | `5444` | operators, on a private network: configuration, keys, memberships, backups              |
| Peer API, `peer`        | `5445` | other Hosts: joins, key registrations, task sessions, audit shipping, inventory reports |

A call to the Operations API carries a token for what it is about: `--host` for the Host's own material, `--space` for one space's memberships and grants.
A Host whose spaces only open connections, such as one that runs Data Planes, needs no Peer API reachable from outside.

### How a Host takes part

A Host [enrolls](./glossary#enrollment) at each Control Plane its Data Planes follow, and at the Audit and Inventory Planes, with its own token: it registers its identity key, and does so again at each start, which changes nothing at a Plane that holds it.
Each space then [registers its keys](./glossary#key-registration) there with its own token, so whatever it signs can be checked.
A Data Plane joins its Control Plane at start, inside a [grant](./glossary#grant), and the [membership](./glossary#membership) that results pulls the policies and ships the decision logs.
The Host is never a member of the Audit or Inventory Plane: shipping its trails, `audit.ship`, and reporting what it runs, `inventory.report`, are its own jobs.

### Restore and clone

A restore runs offline, from a snapshot, in one of three modes ([`permguard restore`](../command-line/operations#restore)).
`dr` brings back the same Host, and its Authority and Control Planes serve again only once `permguard restore reconcile` has replayed, from the Audit Plane, every security change made after the snapshot.
`clone` makes a new Host from the copy, which starts none of the copied spaces.
`forensic` is never served: only the offline tools read the volume.

## In practice

Ask the Platform Plane which shared Planes the partition uses.
It answers without a token, and the CLI checks that the answer comes from the identifier it named:

```sh
permguard platform show -o json
```

```json
{
  "version": 1,
  "platform": "permguard://cluster.local/global/local-region/platform/platform-plane",
  "org": "cluster.local",
  "partition": "global",
  "authority": {
    "identifier": "permguard://cluster.local/global/local-region/platform/authority-plane",
    "url": "https://localhost:8443",
    "issuer": "https://localhost:8443"
  },
  "audit": {
    "identifier": "permguard://cluster.local/global/local-region/platform/audit-plane/default",
    "peer": "https://audit-plane.localhost:5445",
    "url": "https://audit-plane.localhost:9443",
    "history": []
  },
  "inventory": {
    "identifier": "permguard://cluster.local/global/local-region/platform/inventory-plane/default",
    "peer": "https://inventory-plane.localhost:5445",
    "url": "https://inventory-plane.localhost:10443",
    "history": []
  },
  "digest": "sha256:…"
}
```

`peer` is where Hosts ship and report, `url` is where readers read.
`permguard inspect` then reports, for each configured Plane, the identifier its certificate proves.

## Why it matters

<div class="pgx-principles">
  <article><span>Developers</span><h3>One place to start.</h3><p>Name the Platform Plane once: it tells every client and every Host where the shared Planes are.</p></article>
  <article><span>Platform &amp; IT</span><h3>Together or apart.</h3><p>Run every Plane in one process or split them by Plane, and each keeps its standard port and its own space.</p></article>
  <article><span>Security &amp; CISO</span><h3>Every Plane apart, every trail shipped.</h3><p>Each Plane signs with its own keys, and every Host ships the trails of its spaces to the one Audit Plane of the partition.</p></article>
</div>

## Go deeper

<div class="pgx-link-grid">
  <a href="../platform-plane"><strong>Platform Plane</strong><span>where every Host and client starts</span></a>
  <a href="../authority-plane"><strong>Authority Plane</strong><span>who may call Permguard itself</span></a>
  <a href="../audit-plane"><strong>Audit Plane</strong><span>the trails of every Host</span></a>
  <a href="../inventory-plane"><strong>Inventory Plane</strong><span>what every Host runs</span></a>
  <a href="../control-plane"><strong>Control Plane</strong><span>zones · ledgers · signed policy</span></a>
  <a href="../data-plane"><strong>Data Plane</strong><span>decides beside the workload</span></a>
</div>

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./evidence"><span>Previous</span><strong><b aria-hidden="true">←</b> Verifiable Evidence</strong></a>
  <a class="pgx-pager__next" href="./bring-your-own-data-plane"><span>Next</span><strong>Bring Your Own Data Plane <b aria-hidden="true">→</b></strong></a>
</nav>
