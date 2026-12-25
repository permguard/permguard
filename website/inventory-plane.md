---
layout: page
pageClass: pg-page-concepts
title: Inventory Plane
description: What every Host runs. Every Host of the partition reports its spaces, their endpoints and the tenants they serve, and administrators read the whole partition from one API, advisory only.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<script setup>
import { withBase } from 'vitepress'
</script>

<main class="pgx-page">
  <section class="pgx-hero pgx-hero--center">
    <div class="pgx-kicker">Inventory Plane · :10443</div>
    <h1>What every Host runs.</h1>
    <p>Every Host of the partition reports what it runs: its spaces, where each answers, its memberships and the tenants each serves. Administrators read the whole partition from one API. It informs, and never decides.</p>
    <div class="pgx-hero-visual">
      <div class="pgx-hero-visual__art" role="img" aria-label="Every Host sends the Inventory Plane, with its own token, a report of its spaces, their endpoints, memberships and tenants, at start and at every change, and a heartbeat when nothing changed. The Inventory Plane on port 10443 keeps each Host's last report and liveness, reads each cluster from the memberships the spaces report, flags an identifier that follows two Control Planes, and sums each tenant's usage; it is advisory, and no authorization reads it. Administrators, under inventory.read, read the partition by region, the infrastructure serving a tenant, and one Host.">
        <svg class="pgx-hv pgx-hv--wide" viewBox="0 0 1040 380" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-in-wide-flow" gradientUnits="userSpaceOnUse" x1="220" y1="0" x2="790" y2="0"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--identity" d="M230 150 H360"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-in-wide-flow)" d="M360 200 H230"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-in-wide-flow)" d="M125 236 V344 H905 V330"/>
            <path class="pgx-hv__flow pgx-hv__flow--evidence" d="M680 130 H790"/>
          </g>
          <text class="pgx-hv__m" x="295" y="140" text-anchor="middle">1 · report</text>
          <text class="pgx-hv__m" x="295" y="222" text-anchor="middle">2 · acknowledged</text>
          <text class="pgx-hv__m" x="520" y="366" text-anchor="middle">3 · the partition, drawn from every report</text>
          <text class="pgx-hv__m" x="735" y="120" text-anchor="middle">inventory.read</text>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="20" y="110" width="210" height="126" rx="14"/>
            <text class="pgx-hv__k" x="125" y="136" text-anchor="middle">EVERY HOST</text>
            <text class="pgx-hv__p" x="125" y="166" text-anchor="middle">its spaces</text>
            <text class="pgx-hv__p" x="125" y="190" text-anchor="middle">their memberships</text>
            <text class="pgx-hv__p" x="125" y="214" text-anchor="middle">the tenants served</text>
          </g>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="360" y="30" width="320" height="250" rx="18"/>
            <text class="pgx-hv__k" x="520" y="62" text-anchor="middle">INVENTORY PLANE · :10443</text>
            <rect class="pgx-hv__pod" x="388" y="82" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="104">Hosts and spaces</text>
            <text class="pgx-hv__m" x="406" y="123">last report: live, stale, dead</text>
            <rect class="pgx-hv__pod" x="388" y="144" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="166">Clusters and tenants</text>
            <text class="pgx-hv__m" x="406" y="185">from memberships; usage by tenant</text>
            <rect class="pgx-hv__pdp" x="388" y="206" width="264" height="56" rx="10"/>
            <text class="pgx-hv__d" x="406" y="230">ADVISORY ONLY</text>
            <text class="pgx-hv__m" x="406" y="249">no authorization ever reads it</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="790" y="40" width="230" height="290" rx="16"/>
            <text class="pgx-hv__m" x="806" y="64">administrators read</text>
            <rect class="pgx-hv__pod" x="806" y="88" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="114">The partition</text><text class="pgx-hv__m" x="822" y="136">by region and cluster</text>
            <rect class="pgx-hv__pod" x="806" y="164" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="190">A tenant</text><text class="pgx-hv__m" x="822" y="212">its Planes, its usage</text>
            <rect class="pgx-hv__pod" x="806" y="240" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="266">One Host</text><text class="pgx-hv__m" x="822" y="288">its report, its state</text>
          </g>
        </svg>
        <svg class="pgx-hv pgx-hv--compact" viewBox="0 0 360 690" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-in-compact-flow" gradientUnits="userSpaceOnUse" x1="0" y1="140" x2="0" y2="450"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--identity" d="M140 140 V180"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-in-compact-flow)" d="M220 180 V140"/>
            <path class="pgx-hv__flow pgx-hv__flow--evidence" d="M180 420 V452"/>
          </g>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="16" y="14" width="328" height="126" rx="14"/>
            <text class="pgx-hv__k" x="180" y="40" text-anchor="middle">EVERY HOST</text>
            <text class="pgx-hv__p" x="180" y="66" text-anchor="middle">its spaces</text>
            <text class="pgx-hv__p" x="180" y="90" text-anchor="middle">their memberships</text>
            <text class="pgx-hv__p" x="180" y="114" text-anchor="middle">the tenants served</text>
          </g>
          <text class="pgx-hv__m" x="132" y="166" text-anchor="end">report</text>
          <text class="pgx-hv__m" x="228" y="166">ack</text>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="16" y="180" width="328" height="240" rx="18"/>
            <text class="pgx-hv__k" x="180" y="210" text-anchor="middle">INVENTORY PLANE · :10443</text>
            <rect class="pgx-hv__pod" x="36" y="228" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="250">Hosts and spaces</text>
            <text class="pgx-hv__m" x="54" y="270">live, stale or dead</text>
            <rect class="pgx-hv__pod" x="36" y="290" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="312">Clusters and tenants</text>
            <text class="pgx-hv__m" x="54" y="332">usage by tenant</text>
            <rect class="pgx-hv__pdp" x="36" y="352" width="288" height="52" rx="10"/>
            <text class="pgx-hv__d" x="54" y="374">ADVISORY ONLY</text>
            <text class="pgx-hv__m" x="54" y="394">no authorization reads it</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="16" y="452" width="328" height="214" rx="16"/>
            <text class="pgx-hv__m" x="32" y="478">administrators read</text>
            <rect class="pgx-hv__pod" x="32" y="494" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="521">The partition · by region</text>
            <rect class="pgx-hv__pod" x="32" y="548" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="575">A tenant · its usage</text>
            <rect class="pgx-hv__pod" x="32" y="602" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="629">One Host · its state</text>
          </g>
        </svg>
      </div>
      <dl class="pgx-legend">
        <div data-term="idp"><dt>Every Host</dt><dd>Reports with its own token at start and at every change, and sends a heartbeat when nothing changed.</dd></div>
        <div data-term="cp"><dt>Inventory Plane</dt><dd>One per partition, the one the <a :href="withBase('/platform-plane')">Platform Plane</a> names: it receives the reports of every Host, from any region.</dd></div>
        <div data-term="pdp"><dt>Advisory</dt><dd>Eventually consistent, and never a source for authorization, revocation, uniqueness or liveness.</dd></div>
      </dl>
    </div>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The idea</div><h2>What is observed, not what is configured.</h2></div><p>The Platform Plane says which Planes the partition is meant to use. The Inventory Plane says what is actually running, and where.</p></div>
    <div class="pgx-principles">
      <article><span>Report</span><h3>Every Host, by itself.</h3><p>A Host reports with <code>inventory.report</code>, a job of the Host, with its own token: no membership, and no Control Plane relaying for it.</p></article>
      <article><span>Draw</span><h3>The partition, from one API.</h3><p>By region, each cluster, Host and space, where each answers, and the tenants each serves, with their zones when it holds any.</p></article>
      <article><span>Inform</span><h3>Never decide.</h3><p>Nothing reads it to authorize, revoke or bill. It shows a moved Data Plane or a silent Host; it never proves either.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">In practice</div><h2>Report, then read.</h2></div><p>A Host reports by itself; an administrator reads.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="A Host enrolls at the Inventory Plane with its own token, then reports what it runs at start and at every change, or sends a heartbeat. An administrator holding inventory.read reads the partition, a tenant or one Host.">
      <article><small>HOST · ENROLL</small><strong>Its identity key</strong><span>with its own token, <code>hosts.enroll</code></span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>HOST · REPORT</small><strong>What it runs, or a heartbeat</strong><span><code>inventory.report</code>, every 60 seconds</span></article><i>→</i>
      <article><small>ADMINISTRATOR · READ</small><strong>The partition, drawn</strong><span>under <code>inventory.read</code></span></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>The permissions it needs</b><span>Every Host as <code>host-member</code> toward the Inventory Plane; an administrator as <code>inventory-reader</code>, a platform permission.</span></div>

```bash
permguard authority identities permissions attach hosts \
  --resource permguard://acme.com/global/eu-west-1/platform/inventory-plane/default \
  --permission "host-member@plane/inventory/*"
permguard authority identities permissions attach mario \
  --resource permguard://acme.com/global/eu-west-1/platform/inventory-plane/default \
  --permission "inventory-reader@plane/inventory/*"
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Read it</b><span>The partition, one region of it, the infrastructure serving a tenant, or one Host by its <code>host_id</code>.</span></div>

```bash
permguard inventory show
permguard inventory show --region eu-west-1
permguard inventory show --tenant platform -o json
permguard inventory host 01a26437-4af8-7cdf-a862-9ef8d58f9abf
```

</div>
    </div>
    <p class="pgx-anatomy__note">The command line proves the Inventory Plane's credential, <code>…/inventory-plane/default</code>, under the platform anchor before it sends anything. In development the all-in-one gives every Host its permissions at its first start.</p>
  </section>

  <section class="pgx-section" id="report">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The report</div><h2>A Host, its spaces, their tenants.</h2></div><p>Sent whole at start and at every change; at every <code>inventory.report_interval</code> with no change, a heartbeat with the digest of the report it stands for.</p></div>
    <div class="vp-doc pgx-anatomy">

```json
{
  "host": "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
  "host_id": "01a26437-4af8-7cdf-a862-9ef8d58f9abf",
  "boot_id": "0198f2aa-0000-7000-8000-0000000000b1",
  "claim_generation": 4,
  "sequence": 118,
  "peer": "https://h-01a26437.acme.internal:5445",
  "spaces": [
    {
      "plane_id": "0198f2aa-0000-7000-8000-000000000002",
      "identifier": "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
      "endpoint": "https://dp01.billing.acme.internal:7443",
      "state": "ready",
      "tenants": [ { "tenant": "platform", "zones": [ "0198f2aa-0000-7000-8000-000000000010" ], "usage": { "bytes": 18874368, "decisions": 41250, "events": 3120 } } ],
      "memberships": [ { "with": "permguard://acme.com/global/eu-west-1/platform/control-plane/billing", "state": "active" } ]
    }
  ]
}
```

| Rule      | What it means                                                                                                              |
| --------- | -------------------------------------------------------------------------------------------------------------------------- |
| Bound     | `host` and `host_id` must be the token's `sub` and its registered Host, or the report is refused                           |
| Ordered   | Per Host: a higher generation wins, then a higher `sequence` of one boot; the same report sent again changes nothing       |
| Tenants   | Each space lists the tenants it serves: a Control Plane's, those of its zones; a Data Plane's, those its memberships reach |
| Usage     | Per tenant and space: `bytes` at rest, and counters of `decisions` and `events`, summed by tenant between reports          |
| Endpoints | The Host's `peer` and each space's `endpoint`, its `public_url`; never the Operations API                                  |

</div>
    <p class="pgx-anatomy__note">An address in a report says where, never who: whoever answers there still proves its identifier. The shared Planes, the Platform, Authority, Audit and Inventory Planes, show under their region, never under a tenant.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="reads">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Reads</div><h2>Administrators only.</h2></div><p>Every read is <code>inventory.read</code>, a platform operation, toward the Inventory Plane on port <code>10443</code>: a principal of type <code>application</code> never sees where its zones run.</p></div>
    <div class="vp-doc pgx-anatomy">

| API                                  | CLI                         | What it answers                                                                                    |
| ------------------------------------ | --------------------------- | -------------------------------------------------------------------------------------------------- |
| `GET /inventory/v1/partition`        | `inventory show [--region]` | the partition by region, cluster, Host and space                                                   |
| `GET /inventory/v1/tenants/{tenant}` | `inventory show --tenant`   | the Control and Data Planes that hold or serve the tenant's zones, their Hosts, the tenant's usage |
| `GET /inventory/v1/hosts/{host_id}`  | `inventory host <host_id>`  | one Host's last report, its endpoints, its last contact, its state, and its platform standing      |

```json
{
  "partition": "global",
  "regions": [
    {
      "region": "local",
      "shared": [
        { "identifier": "permguard://cluster.local/global/local-region/platform/authority-plane", "hosts": [ "01a27eec-d520-728c-a2fc-cc3c6983ec39" ] },
        { "identifier": "permguard://cluster.local/global/local-region/platform/platform-plane", "hosts": [ "01a27eec-d520-728c-a2fc-cc3c6983ec39" ] }
      ],
      "clusters": [
        {
          "control_plane": "permguard://cluster.local/global/local-region/platform/control-plane/default",
          "tenants": [],
          "spaces": [
            {
              "identifier": "permguard://cluster.local/global/local-region/platform/control-plane/default",
              "host_id": "01a27eec-d520-728c-a2fc-cc3c6983ec39",
              "plane_id": "01a27eec-d520-7373-9048-e42dbef46c6d",
              "endpoint": "https://localhost:6443",
              "state": "ready",
              "tenants": []
            }
          ]
        }
      ]
    }
  ],
  "splits": []
}
```

</div>
    <p class="pgx-anatomy__note"><code>permguard inventory show -o json</code> on a development all-in-one, shortened: two of its four shared Planes and one of its two clusters. Each space reports the <code>endpoint</code> its listener names, its <code>public_url</code>, over TLS like every Plane listener.</p>
  </section>

  <section class="pgx-section" id="liveness">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Liveness and clusters</div><h2>What it notices.</h2></div><p>It keeps, per Host, its last contact, and reads each cluster from the memberships the spaces report. It guesses neither.</p></div>
    <div class="pgx-analogy" role="table" aria-label="What the Inventory Plane flags">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">It shows</span><span role="columnheader">When</span><span role="columnheader">Setting</span></div>
      <div role="row"><strong role="cell"><code>live</code></strong><span role="cell">A report or a heartbeat within three intervals.</span><span role="cell"><code>inventory.report_interval</code>, 60 s</span></div>
      <div role="row"><strong role="cell"><code>stale</code></strong><span role="cell">Three intervals without one.</span><span role="cell">three intervals</span></div>
      <div role="row"><strong role="cell"><code>dead</code></strong><span role="cell">No contact for longer: it stays listed with its last report, and its next contact makes it live again.</span><span role="cell"><code>inventory.host_dead_after</code>, 15 min</span></div>
      <div role="row"><strong role="cell"><code>cluster_split</code></strong><span role="cell">An identifier whose spaces report memberships with two Control Planes: expected while a Data Plane moves, gone once it reports the new one only.</span><span role="cell">listed in <code>splits</code></span></div>
    </div>
    <p class="pgx-anatomy__note">A cluster is a Control Plane and the Data Planes that follow it. One Host that runs Planes of two clusters shows under both, and the replicas of one Plane are the spaces, on any Host, that report the same identifier. It stores on <code>files</code> or <code>postgresql-s3</code>, as the <a :href="withBase('/audit-plane#storage')">Audit Plane</a> does, and changes the same way, by the <a :href="withBase('/platform-plane#changing')">Platform Plane</a>, with no handover: each Host sends its next report whole to the new one.</p>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Why it matters</div><h2>The map, without a second source of truth.</h2></div><p>What each role gets from one place every Host reports to.</p></div>
    <div class="pgx-principles">
      <article><span>Developers</span><h3>Nothing to register.</h3><p>No step announces a new Plane: its Host reports it at start, with the endpoint it serves.</p></article>
      <article><span>Platform &amp; IT</span><h3>The whole partition, drawn.</h3><p>Every region, cluster, Host and space, which Hosts went quiet, and each tenant's usage, from one API.</p></article>
      <article><span>Security &amp; CISO</span><h3>Advisory by design.</h3><p>A report changes no permission and no membership. Authorization, revocation and uniqueness stay with the Authority Plane and the memberships.</p></article>
    </div>
  </section>

  <section class="pgx-section" id="faq">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Questions</div><h2>What people ask first.</h2></div><p>Straight answers.</p></div>
    <div class="pgx-faq">
      <details><summary>Is it the same as the Platform Plane?</summary><p>No. The Platform Plane says which Planes the partition is configured to use. The Inventory Plane says what is observed running. Neither replaces the other.</p></details>
      <details><summary>Can a tenant see where its zones run?</summary><p>No. <code>inventory.read</code> is a platform operation: only a principal of type <code>administration</code> reads it.</p></details>
      <details><summary>Can I bill from its usage?</summary><p>Its counters are advisory: they show each tenant's usage to administrators, and nothing in Permguard reads them to allow or refuse.</p></details>
      <details><summary>What if it is down?</summary><p>Nothing waits on it. Hosts keep reporting when it is back, and every decision, membership and shipment goes on.</p></details>
      <details><summary>Where does it run?</summary><p>One per partition, on port <code>10443</code> for reads and its Host's Peer API, <code>5445</code>, for reports; in the all-in-one in development, or on a Host of its own.</p></details>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Go deeper</div><h2>The ideas behind it.</h2></div><p>Each one in plain words.</p></div>
    <div class="pgx-cards pgx-cards--2">
      <a class="pgx-card" :href="withBase('/platform-plane')"><span>Plane</span><h3>Platform Plane</h3><p>What the partition is configured to use.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/audit-plane')"><span>Plane</span><h3>Audit Plane</h3><p>Where every Host ships its trails.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/control-plane#memberships')"><span>Plane</span><h3>Control Plane</h3><p>Memberships make the clusters it draws.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card pgx-card--accent" :href="withBase('/how-it-works/architecture')"><span>Concept</span><h3>Server, Host &amp; Planes</h3><p>Where every Plane runs.</p><b aria-hidden="true">→</b></a>
    </div>
  </section>
</main>
