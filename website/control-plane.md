---
layout: page
pageClass: pg-page-concepts
title: Control Plane
description: The center of Permguard. Policies, every version kept and the one in force signed; the decision logs and events every Data Plane sends back.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<script setup>
import { withBase } from 'vitepress'
</script>

<main class="pgx-page">
  <section class="pgx-hero pgx-hero--center">
    <div class="pgx-kicker">Control Plane · :6443</div>
    <h1>The center of Permguard.</h1>
    <p>Everything Permguard governs and everything it produces meets here: your policies, every version kept and the one in force signed, and the decision logs and events that every Data Plane sends back.</p>
    <div class="pgx-hero-visual">
      <div class="pgx-hero-visual__art" role="img" aria-label="A workspace or a CI pipeline publishes a policy change to the Control Plane on port 6443. The Control Plane keeps the catalog of zones and ledgers, every version ever published, and a signed head naming the version in force. Data Planes in every cluster mirror that exact version, verify its signature, and decide with it; their decision records come back to the Control Plane.">
        <svg class="pgx-hv pgx-hv--wide" viewBox="0 0 1040 380" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-cp-wide-flow" gradientUnits="userSpaceOnUse" x1="190" y1="0" x2="800" y2="0"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-cp-wide-flow)" d="M200 176 H330"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-cp-wide-flow)" d="M710 176 H750 V108 H800"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-cp-wide-flow)" d="M710 176 H800"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-cp-wide-flow)" d="M710 176 H750 V244 H800"/>
            <path class="pgx-hv__flow pgx-hv__flow--evidence" d="M910 290 V336 H520 V300"/>
          </g>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="20" y="132" width="180" height="88" rx="14"/>
            <text class="pgx-hv__k" x="110" y="160" text-anchor="middle">YOU PUBLISH</text>
            <text class="pgx-hv__s" x="110" y="184" text-anchor="middle">a workspace</text>
            <text class="pgx-hv__m" x="110" y="204" text-anchor="middle">laptop · CI pipeline</text>
          </g>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="330" y="40" width="380" height="260" rx="18"/>
            <text class="pgx-hv__k" x="520" y="72" text-anchor="middle">CONTROL PLANE · :6443</text>
            <rect class="pgx-hv__pod" x="360" y="92" width="320" height="52" rx="10"/>
            <text class="pgx-hv__p" x="380" y="114">Zones &amp; ledgers</text>
            <text class="pgx-hv__m" x="380" y="133">the catalog: where everything belongs</text>
            <rect class="pgx-hv__pod" x="360" y="154" width="320" height="52" rx="10"/>
            <text class="pgx-hv__p" x="380" y="176">Policies, every version</text>
            <text class="pgx-hv__m" x="380" y="195">kept for good · the one in force signed</text>
            <rect class="pgx-hv__pdp" x="360" y="216" width="320" height="56" rx="10"/>
            <text class="pgx-hv__d" x="380" y="240">DECISION LOGS · EVENTS</text>
            <text class="pgx-hv__m" x="380" y="259">sent back by every Data Plane, verified, kept</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="790" y="40" width="230" height="250" rx="16"/>
            <text class="pgx-hv__m" x="806" y="64">Data Planes · every cluster</text>
            <rect class="pgx-hv__pod" x="806" y="88" width="132" height="40" rx="8"/><text class="pgx-hv__p" x="872" y="113" text-anchor="middle">eu-west</text>
            <rect class="pgx-hv__pdp" x="946" y="88" width="58" height="40" rx="8"/><text class="pgx-hv__d" x="975" y="113" text-anchor="middle">PDP</text>
            <rect class="pgx-hv__pod" x="806" y="156" width="132" height="40" rx="8"/><text class="pgx-hv__p" x="872" y="181" text-anchor="middle">us-east</text>
            <rect class="pgx-hv__pdp pgx-hv__pdp--3" x="946" y="156" width="58" height="40" rx="8"/><text class="pgx-hv__d" x="975" y="181" text-anchor="middle">PDP</text>
            <rect class="pgx-hv__pod" x="806" y="224" width="132" height="40" rx="8"/><text class="pgx-hv__p" x="872" y="249" text-anchor="middle">edge</text>
            <rect class="pgx-hv__pdp pgx-hv__pdp--5" x="946" y="224" width="58" height="40" rx="8"/><text class="pgx-hv__d" x="975" y="249" text-anchor="middle">PDP</text>
          </g>
          <text class="pgx-hv__m" x="265" y="166" text-anchor="middle">apply</text>
          <text class="pgx-hv__m" x="776" y="98" text-anchor="middle">mirror</text>
          <text class="pgx-hv__m" x="715" y="360" text-anchor="middle">decision records come back, signed</text>
        </svg>
        <svg class="pgx-hv pgx-hv--compact" viewBox="0 0 360 640" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-cp-compact-flow" gradientUnits="userSpaceOnUse" x1="0" y1="90" x2="0" y2="400"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-cp-compact-flow)" d="M180 90 V122"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-cp-compact-flow)" d="M180 382 V414"/>
          </g>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="60" y="14" width="240" height="76" rx="14"/>
            <text class="pgx-hv__k" x="180" y="40" text-anchor="middle">YOU PUBLISH</text>
            <text class="pgx-hv__s" x="180" y="62" text-anchor="middle">a workspace</text>
            <text class="pgx-hv__m" x="180" y="80" text-anchor="middle">laptop · CI pipeline</text>
          </g>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="16" y="122" width="328" height="260" rx="18"/>
            <text class="pgx-hv__k" x="180" y="152" text-anchor="middle">CONTROL PLANE · :6443</text>
            <rect class="pgx-hv__pod" x="36" y="170" width="288" height="54" rx="10"/>
            <text class="pgx-hv__p" x="54" y="193">Zones &amp; ledgers</text>
            <text class="pgx-hv__m" x="54" y="213">where everything belongs</text>
            <rect class="pgx-hv__pod" x="36" y="234" width="288" height="54" rx="10"/>
            <text class="pgx-hv__p" x="54" y="257">Policies, every version</text>
            <text class="pgx-hv__m" x="54" y="277">kept · the one in force signed</text>
            <rect class="pgx-hv__pdp" x="36" y="298" width="288" height="62" rx="10"/>
            <text class="pgx-hv__d" x="54" y="323">DECISION LOGS · EVENTS</text>
            <text class="pgx-hv__m" x="54" y="345">sent back, verified, kept</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="16" y="414" width="328" height="196" rx="16"/>
            <text class="pgx-hv__m" x="32" y="440">Data Planes · mirror &amp; verify</text>
            <rect class="pgx-hv__pod" x="32" y="456" width="216" height="38" rx="8"/><text class="pgx-hv__p" x="140" y="481" text-anchor="middle">eu-west</text>
            <rect class="pgx-hv__pdp" x="256" y="456" width="72" height="38" rx="8"/><text class="pgx-hv__d" x="292" y="481" text-anchor="middle">PDP</text>
            <rect class="pgx-hv__pod" x="32" y="504" width="216" height="38" rx="8"/><text class="pgx-hv__p" x="140" y="529" text-anchor="middle">us-east</text>
            <rect class="pgx-hv__pdp pgx-hv__pdp--3" x="256" y="504" width="72" height="38" rx="8"/><text class="pgx-hv__d" x="292" y="529" text-anchor="middle">PDP</text>
            <rect class="pgx-hv__pod" x="32" y="552" width="216" height="38" rx="8"/><text class="pgx-hv__p" x="140" y="577" text-anchor="middle">edge</text>
            <rect class="pgx-hv__pdp pgx-hv__pdp--5" x="256" y="552" width="72" height="38" rx="8"/><text class="pgx-hv__d" x="292" y="577" text-anchor="middle">PDP</text>
          </g>
          <text class="pgx-hv__m" x="180" y="630" text-anchor="middle">decision records come back, signed</text>
        </svg>
      </div>
      <dl class="pgx-legend">
        <div data-term="idp"><dt><a :href="withBase('/how-it-works/policy-storage')">Workspace</a></dt><dd>Your policy files on disk, versioned like code.</dd></div>
        <div data-term="cp"><dt><a :href="withBase('/how-it-works/glossary#control-plane')">Control Plane</a></dt><dd>Keeps every policy version, signs the one in force, and receives the decision logs and events.</dd></div>
        <div data-term="pdp"><dt><a :href="withBase('/how-it-works/glossary#pdp')">PDP</a></dt><dd>The Data Plane: decides with the version it verified.</dd></div>
      </dl>
    </div>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The idea</div><h2>One place for everything.</h2></div><p>The Control Plane never decides anything. Rules go out from here; decisions and events come back here.</p></div>
    <div class="pgx-principles">
      <article><span>Organize</span><h3>Zones and ledgers.</h3><p>A <a :href="withBase('/how-it-works/glossary#zone')">zone</a> is a security boundary: a product, a team, a customer. A <a :href="withBase('/how-it-works/glossary#ledger')">ledger</a> holds one set of policies, the way a repository holds code.</p></article>
      <article><span>Policies</span><h3>Every version, signed.</h3><p>Publishing never overwrites: each version is kept as it was, and a <a :href="withBase('/how-it-works/glossary#signed-head')">signed head</a> names the one in force. A Data Plane checks that signature before it uses a single rule.</p></article>
      <article><span>Decision logs &amp; events</span><h3>Everything that happened.</h3><p>Every Data Plane sends its signed <a :href="withBase('/how-it-works/glossary#evidence')">decision records</a> back here, where they are verified and kept; events for history-based rules are stored here too. Read them, verify them, export them.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">In practice</div><h2>Change a rule, the way you change code.</h2></div><p>Three steps, from your laptop or a pipeline to every cluster.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="You apply a change from a workspace. The Control Plane validates it, stores it as a new version and signs it. Every Data Plane mirrors that exact version, verifies it, and decides with it.">
      <article><small>YOU · APPLY</small><strong>Publish a change</strong><span>from a workspace or a pipeline</span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>CONTROL PLANE · SIGN</small><strong>Check, keep, sign</strong><span>a new version, never an overwrite</span></article><i>→</i>
      <article><small>DATA PLANES · MIRROR</small><strong>Verify, then decide</strong><span>with exactly that version</span></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>From a workspace</b><span>Name the Control Plane once, by its identifier, pick the ledger by its reference, then apply each change with a message, as you would commit code.</span></div>

```bash
permguard remote add origin permguard://acme.com/global/eu-west-1/control-plane/billing
permguard checkout origin/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline
permguard apply -m "readers may read documents"
```

</div>
    </div>
    <p class="pgx-anatomy__note">The CLI resolves the identifier to an address, or takes the remote's <code>--url</code>, and believes whoever answers only once its credential proves that identifier. The whole round, from an empty folder to a first decision, is in <a :href="withBase('/how-it-works/getting-started')">Getting Started</a>.</p>
  </section>

  <section class="pgx-section" id="tenants">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Tenants and zones</div><h2>Every zone has a tenant.</h2></div><p>A zone belongs to one tenant, given when it is created and never changed. Everything the Control Plane holds is named, and kept, under it.</p></div>
    <div class="pgx-principles">
      <article><span>Tenant</span><h3><code>application</code> by default.</h3><p>A zone is the tenant <code>application</code>'s unless created under another, a UUID. A zone is never <code>administration</code>'s: that tenant runs the platform.</p></article>
      <article><span>Profile</span><h3>Always <code>native</code>.</h3><p>Below the tenant, every zone and ledger sits in the resource profile <code>profile/native</code>, the only one. Another profile, or none where a zone follows, is refused.</p></article>
      <article><span>Reach</span><h3>Each sees its own.</h3><p>A principal of <code>application</code> lists and reaches its own tenant's zones only; <code>administration</code> reaches every tenant's.</p></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Zones and ledgers</b><span>Creating a zone is <code>zones.write</code>, a platform operation of <code>zone-manager</code>; a ledger, <code>catalog.write</code> inside the zone.</span></div>

```bash
permguard zones create delivery
permguard zones list --tenant application
permguard ledgers create --zone delivery release-pipeline
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>How they are named</b><span>A reference names a ledger by the Control Plane that holds it; a selector names what a permission reaches, a zone by its id.</span></div>

```text
permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline
plane/control/tenant/application/profile/native/zone/<zone id>/*
plane/data/tenant/application/profile/native/zone/<zone id>/*
```

</div>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint" id="fences">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Tenant fences</div><h2>Stop a tenant, everywhere it is served.</h2></div><p>A fence on the Control Plane reaches every Data Plane that serves the tenant, with the policies, and each replica acknowledges it.</p></div>
    <div class="pgx-analogy" role="table" aria-label="The states of a tenant fence">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">State</span><span role="columnheader">What the Control Plane and its Data Planes serve of the tenant</span><span role="columnheader">Then</span></div>
      <div role="row"><strong role="cell"><code>open</code></strong><span role="cell">What the tokens allow.</span><span role="cell">to <code>suspended</code> or <code>deleting</code></span></div>
      <div role="row"><strong role="cell"><code>suspended</code></strong><span role="cell">Reads by <code>administration</code>, audit reads, garbage collection and the fence itself; anything else is refused <code>tenant_fenced</code>.</span><span role="cell">back to <code>open</code>, or <code>deleting</code></span></div>
      <div role="row"><strong role="cell"><code>deleting</code></strong><span role="cell">The deletion only: holds released, ledgers and zones deleted, each Data Plane cleaning up and acknowledging.</span><span role="cell">final, left only by <code>gc tenant run</code></span></div>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Fence, and watch it hold</b><span>Under <code>tenants.fence</code>, toward the Control Plane the CLI names. <code>status</code> lists every replica that has not acknowledged yet.</span></div>

```bash
permguard tenants fence application --state suspended
permguard tenants fence status application
permguard tenants fence application --state open --expected-revision 3
```

</div>
    </div>
    <p class="pgx-anatomy__note">A fence is checked against the resource each call names, whatever a token's selector covers. A replica that has not acknowledged a deletion is excluded by <code>tenants fence exclude</code>, on a barrier: <code>stopped</code>, stated by the operator and, under dual control, approved by another principal with <code>tenants fence approve</code>; or <code>expired</code>, its last mirror round older than its <code>expire_after</code>. A Data Plane cut off from its Control Plane serves the tenant at most until its mirrors expire.</p>
  </section>

  <section class="pgx-section" id="memberships">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Grants and memberships</div><h2>Data Planes join at start.</h2></div><p>A grant admits every Data Plane under an identifier prefix. Each joins with its own token, without an invitation, and its tasks run only as far as every layer allows.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="An administrator makes a grant on the Control Plane's space for an identifier prefix, inside a selector, with its tasks. Each Data Plane's Host joins at start with a token the Authority Plane gives it toward that Control Plane. Its tasks then run: it pulls policies and ships its decision logs, each only when its token holds that task's operation.">
      <article><small>ADMINISTRATOR · GRANT</small><strong>A prefix, a selector, tasks</strong><span><code>host members grants create</code></span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>DATA PLANE · JOIN</small><strong>At start, with its token</strong><span>toward its own Control Plane only</span></article><i>→</i>
      <article><small>TASKS · RUN</small><strong>Mirror policies, ship logs</strong><span>each an operation its token holds</span></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Two grants per zone</b><span>One for each Plane tree: the Data Planes pull the zone's ledgers in one, and push their decision logs in the other. A grant asks <code>members.grant</code> toward the Control Plane's space.</span></div>

```bash
permguard host members grants --space permguard://acme.com/global/eu-west-1/control-plane/billing \
  create --prefix permguard://acme.com/global/eu-west-1/data-plane/ \
  --selector "plane/control/tenant/application/profile/native/zone/<zone id>/*" \
  --tasks mirror.json --approval automatic --auto-approve-limit 4 --expires 2027-12-31T00:00:00Z
permguard host members grants --space permguard://acme.com/global/eu-west-1/control-plane/billing \
  create --prefix permguard://acme.com/global/eu-west-1/data-plane/ \
  --selector "plane/data/tenant/application/profile/native/zone/<zone id>/*" \
  --tasks ship.json --approval automatic --auto-approve-limit 4 --expires 2027-12-31T00:00:00Z
permguard host members list --space permguard://acme.com/global/eu-west-1/control-plane/billing
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>A task file</b><span><code>mirror.json</code>: the Data Planes pull the zone's ledgers from the Control Plane. <code>ship.json</code> is the same with <code>decisions.ship</code>, the sides the other way round, on <code>plane/data/…</code>.</span></div>

```json
[
  {
    "version": 1,
    "task_id": "policy-mirror",
    "type": "policy.mirror",
    "provider_role": "coordinator",
    "consumer_role": "member",
    "selector": "plane/control/tenant/application/profile/native/zone/<zone id>/*",
    "resource_types": ["policy"],
    "required": true,
    "limits": {
      "max_body_bytes": 1048576,
      "max_concurrency": 4,
      "max_rate_per_minute": 600,
      "max_batch_records": 1000,
      "retention_seconds": 86400
    },
    "assurance_requirements": []
  }
]
```

</div>
    </div>
    <div class="pgx-principles">
      <article><span>Identity first</span><h3>Who may join is the Authority Plane's.</h3><p>Each Data Plane's own identity holds <code>data-plane-member</code> toward one Control Plane: a Data Plane of <code>payments</code> gets no token to join <code>billing</code>, whatever a grant says.</p></article>
      <article><span>Tasks</span><h3>Every task is an operation.</h3><p><code>policy.mirror</code>, <code>decisions.ship</code>, <code>events.ship</code>, <code>events.import</code>, <code>zone.secrets</code>: a task's session opens only when the member's token holds that operation on its selector.</p></article>
      <article><span>Narrowed</span><h3>Every layer at once.</h3><p>What a member may do is its token's scopes, its grant, its membership and its task, all at once. Revoking or narrowing a grant reaches everything under it at the next check.</p></article>
    </div>
    <p class="pgx-anatomy__note">A Data Plane's Host joins at start and asks again every minute while no grant admits it. An automatic grant is bounded by <code>--auto-approve-limit</code> and <code>--expires</code>; a join beyond the limit waits for a manual approval.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="moving">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Moving a Data Plane</div><h2>Another cluster, the same identifier.</h2></div><p>No identifier names a cluster, so a Data Plane keeps its own when it moves. What moves is its permissions toward a Control Plane, its memberships and its mirrors, in this order.</p></div>
    <div class="vp-doc pgx-anatomy">

| Step | Who                   | What                                                                                                                                                                  |
| ---: | --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|    1 | An operator           | Stops sending it decisions, waits until its Host has shipped everything to the old Control Plane, and stops it                                                        |
|    2 | An administrator      | `authority identities permissions detach <data plane> --tenant administration --resource <old Control Plane>`: its tokens there are revoked, and the move recorded    |
|    3 | The old cluster       | `host members revoke plan` and `run`, `--space <old Control Plane>`, for each membership naming the Data Plane itself                                                 |
|    4 | An administrator      | `authority identities permissions attach <data plane> --tenant administration --resource <new Control Plane> --permission … --barrier stopped` or `--barrier expired` |
|    5 | An operator           | Changes `control.url` and `control.identifier` of its space and starts it: it drops everything of the old cluster                                                     |
|    6 | The Data Plane's Host | Joins the new Control Plane at start, inside a grant there                                                                                                            |

</div>
    <p class="pgx-anatomy__note">The barrier comes before the new permissions, so the old and the new cluster are never served at once: <code>stopped</code>, every replica stopped, stated by the operator and recorded; or <code>expired</code>, once enough time has passed that no replica can still serve the old one. Without a barrier that holds the change is refused <code>barrier_unmet</code>. The Inventory Plane may show the Data Plane as <code>cluster_split</code> until it reports the new Control Plane only.</p>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">An analogy</div><h2>Think of a publisher's archive.</h2></div><p>Four things you already know, and what each one is here.</p></div>
    <div class="pgx-analogy" role="table" aria-label="A publisher's archive compared with the Control Plane">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">At the publisher</span><span role="columnheader">What it does</span><span role="columnheader">In the Control Plane</span></div>
      <div role="row"><strong role="cell">The catalogue</strong><span role="cell">Which books exist, and on which shelf.</span><a role="cell" :href="withBase('/how-it-works/zones-and-ledgers')">Zones and ledgers</a></div>
      <div role="row"><strong role="cell">The archive</strong><span role="cell">Every edition ever printed, kept as it was.</span><a role="cell" :href="withBase('/how-it-works/policy-storage')">Every version, immutable</a></div>
      <div role="row"><strong role="cell">The seal</strong><span role="cell">Says which edition is the official one.</span><a role="cell" :href="withBase('/how-it-works/glossary#signed-head')">The signed head</a></div>
      <div role="row"><strong role="cell">The bookshops</strong><span role="cell">Receive the sealed edition, and check the seal before they sell it.</span><a role="cell" :href="withBase('/data-plane')">The Data Planes</a></div>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Why it matters</div><h2>Rules with a history and an owner.</h2></div><p>What each role gets from one place that publishes every rule.</p></div>
    <div class="pgx-principles">
      <article><span>Developers</span><h3>Policies ship like code.</h3><p>Write them in files, test them offline, plan and apply. No rule is hidden in a handler, and no deploy is needed to change one.</p></article>
      <article><span>Platform &amp; IT</span><h3>One source for every cluster.</h3><p>Every Data Plane, in every region, receives the same signed version. If the Control Plane is down, they keep deciding with what they already hold.</p></article>
      <article><span>Security &amp; CISO</span><h3>Know what was in force, always.</h3><p>Every version is kept and signed, and every decision names the exact version that made it. Show an auditor the rule that applied on any day.</p></article>
    </div>
  </section>

  <section class="pgx-section" id="faq">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Questions</div><h2>What people ask first.</h2></div><p>Straight answers.</p></div>
    <div class="pgx-faq">
      <details><summary>Does the Control Plane decide anything?</summary><p>No. It publishes policy and keeps the decision logs and events that come back. Decisions are made by the <a :href="withBase('/data-plane')">Data Plane</a>, with the version the Control Plane signed.</p></details>
      <details><summary>What happens if it is down?</summary><p>New versions wait until it is back. Every Data Plane keeps deciding with the version it already mirrored and verified.</p></details>
      <details><summary>Can a published version be changed?</summary><p>No. A change is always a new version; the old one stays as it was, so the history cannot be rewritten.</p></details>
      <details><summary>Which Data Planes may follow it?</summary><p>Those of its own org and partition, from any region, that its grants admit and whose identities give them a token toward it. A Data Plane follows one Control Plane only.</p></details>
      <details><summary>Can a tenant see another tenant's zones?</summary><p>No. A principal of the tenant <code>application</code> lists and reaches its own zones only, at the Control Plane and at every Data Plane.</p></details>
      <details><summary>Which policy languages does it hold?</summary><p>Cedar and Rego, side by side in the same ledger. See <a :href="withBase('/how-it-works/policy-languages')">Policy as Code</a>.</p></details>
      <details><summary>Where does it run?</summary><p>On port <code>6443</code>, for HTTP and gRPC alike: in the all-in-one image beside the other planes, or on its own. See <a :href="withBase('/how-it-works/container-images')">Containers</a>.</p></details>
    </div>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Go deeper</div><h2>The ideas behind it.</h2></div><p>Each one in plain words.</p></div>
    <div class="pgx-cards pgx-cards--2">
      <a class="pgx-card" :href="withBase('/how-it-works/zones-and-ledgers')"><span>Concept</span><h3>Zones &amp; Ledgers</h3><p>The boundaries your rules live in.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/how-it-works/policy-storage')"><span>Concept</span><h3>Git-like Versioning</h3><p>Why a version never changes.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/how-it-works/policy-lifecycle')"><span>Concept</span><h3>Policy Delivery</h3><p>From your workspace to every Data Plane.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card pgx-card--accent" :href="withBase('/data-plane')"><span>Plane</span><h3>Data Plane</h3><p>Where the published version decides.</p><b aria-hidden="true">→</b></a>
    </div>
  </section>
</main>
