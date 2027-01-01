---
pageClass: pg-page-concepts
title: Command Line
description: "One CLI from authoring to evidence: workspaces, zones and ledgers, decisions, the Authority Plane and Server operations."
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-doc-hero--overview pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>One CLI, authoring to evidence.</h1>
  <p>The <code>permguard</code> command line writes and tests policy on your machine, publishes it, asks for decisions, reads the evidence and operates the Servers.</p>
</div>

This section is the reference for `permguard`, the Permguard command line.
Every command and flag on these pages is the one its `--help` prints, and every command answers `-h` the same way at every depth.
Each command reaches exactly one target, and a flag that names another target is refused rather than followed.

## Where each command goes

<div class="pgx-cli-map" role="img" aria-label="The permguard CLI reaches six targets: the local workspace; the Control Plane, port 6443, for zones, ledgers, tenant fences, publishing and evidence reads; the Data Plane, port 7443, for decisions; the partition's shared Planes, the Platform Plane on 11443 that names the Authority Plane on 8443, the Audit Plane on 9443 and the Inventory Plane on 10443; a Host's Operations API for host, gc, evidence anchors and reclaim; and, offline, a stopped Server's volume for restore, migrate and the first administrator.">
  <div class="pgx-cli-map__cli"><small>PERMGUARD CLI</small><strong>permguard</strong><span>one command · one target · no fallback</span></div>
  <div class="pgx-cli-map__bus" aria-hidden="true"></div>
  <div class="pgx-cli-map__targets">
    <article><small>LOCAL · -w</small><strong>Workspace</strong><span>init · validate · test · plan · status · objects</span></article>
    <article class="pgx-cli-map__accent"><small>CONTROL PLANE · 6443</small><strong>Publish and read</strong><span>zones · ledgers · tenants · apply · pull · decisions · events</span></article>
    <article><small>DATA PLANE · 7443</small><strong>Decide</strong><span>check · test --remote</span></article>
    <article><small>SHARED PLANES · 11443 · 8443 · 9443 · 10443</small><strong>Platform, Authority, Audit, Inventory</strong><span>platform · authority · audit · inventory</span></article>
    <article><small>OPERATIONS API · 5444</small><strong>Operate a Host</strong><span>host · evidence · gc · reclaim</span></article>
    <article class="pgx-cli-map__offline"><small>OFFLINE · --volume</small><strong>A stopped Server</strong><span>restore · migrate · backup verify</span></article>
  </div>
</div>

A Plane is named by its identifier, such as `permguard://acme.com/global/eu-west-1/platform/control-plane/billing`, and where it is reached is resolved from that identifier unless an endpoint overrides it: see [Configuration](./command-line/configuration).
Every token is asked of the Authority Plane the Platform Plane names, for the identifier of the Plane the command talks to, and the CLI proves that Plane by its certificate's URI SAN before it sends anything.
`inspect` probes the Platform Plane, the Control Plane and the Data Plane and reports the identifier each proves, and `discover` starts from any address you give it.

## The command families

<div class="pgx-cards pgx-cards--3">
  <article class="pgx-card pgx-card--accent"><span>Workspace</span><h3>Author and publish</h3><p>Write policy as files, prove it offline, then publish it as a signed commit.</p><p class="pgx-cli-family"><code>init</code><code>validate</code><code>test</code><code>plan</code><code>apply</code><code>pull</code></p></article>
  <article class="pgx-card"><span>Catalog</span><h3>Zones and ledgers</h3><p>Create, rename, archive, export and import the containers policy lives in.</p><p class="pgx-cli-family"><code>zones</code><code>ledgers</code></p></article>
  <article class="pgx-card"><span>Evidence</span><h3>Decide and prove</h3><p>Ask for a decision, then read, follow, export and verify what was recorded.</p><p class="pgx-cli-family"><code>check</code><code>decisions</code><code>events</code><code>evidence</code></p></article>
  <article class="pgx-card"><span>Authority</span><h3>Who may call</h3><p>The Identity Sources that prove callers, the identities and the permissions attached to them, the permission catalogue, the first administrator, the tokens and the revocations.</p><p class="pgx-cli-family"><code>authority</code></p></article>
  <article class="pgx-card"><span>Operations</span><h3>Run the Servers</h3><p>Find and inspect the Planes; read the Platform, Audit and Inventory Planes; manage a Host's grants, members, keys, audit, streams and backups; fence a tenant.</p><p class="pgx-cli-family"><code>discover</code><code>inspect</code><code>platform</code><code>audit</code><code>inventory</code><code>host</code><code>tenants</code><code>gc</code></p></article>
  <article class="pgx-card"><span>Offline</span><h3>Repair a volume</h3><p>Restore, reconcile, migrate or verify a stopped Server's volume, and give the Authority Plane its first administrator.</p><p class="pgx-cli-family"><code>restore</code><code>migrate</code><code>backup</code></p></article>
</div>

## Install it

Install the CLI from [Install](./how-it-works/install#permguard-cli), then confirm the release with `permguard version`.
[Getting Started](./how-it-works/getting-started) runs one policy from a new workspace to a decision.

```sh
permguard version
permguard completion zsh > "${fpath[1]}/_permguard"
```

## In this section

<div class="pgx-link-grid">
  <a href="./command-line/configuration"><strong>Configuration</strong><span>flags · environment · config file · exit codes</span></a>
  <a href="./command-line/workspaces"><strong>Workspaces &amp; Policies</strong><span>init → test → plan → apply</span></a>
  <a href="./command-line/zones-and-ledgers"><strong>Zones &amp; Ledgers</strong><span>create · archive · export · import</span></a>
  <a href="./command-line/decisions"><strong>Decisions &amp; Evidence</strong><span>check · read · export · verify</span></a>
  <a href="./command-line/authority"><strong>Authority</strong><span>identity sources · identities · permissions · tokens · revocations</span></a>
  <a href="./command-line/operations"><strong>Server Operations</strong><span>platform · host · tenants · restore</span></a>
</div>

<nav class="pgx-pager pgx-pager--next-only" aria-label="Documentation pages">
  <a class="pgx-pager__next" href="./command-line/configuration"><span>Next</span><strong>Configuration <b aria-hidden="true">→</b></strong></a>
</nav>
