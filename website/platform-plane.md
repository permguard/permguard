---
layout: page
pageClass: pg-page-concepts
title: Platform Plane
description: Where every Host and client starts. The Platform Plane names the partition's Authority, Audit and Inventory Plane, and publishes them read only, without a token, proved by its credential.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<script setup>
import { withBase } from 'vitepress'
</script>

<main class="pgx-page">
  <section class="pgx-hero pgx-hero--center">
    <div class="pgx-kicker">Platform Plane · :11443</div>
    <h1>Where everything starts.</h1>
    <p>Every Host and every client starts here. The Platform Plane names the partition's one Authority Plane, one Audit Plane and one Inventory Plane, and publishes them, read only, to whoever asks.</p>
    <div class="pgx-hero-visual">
      <div class="pgx-hero-visual__art" role="img" aria-label="Every Host, the command line and the SDKs read the Platform Plane's document on port 11443, without a token. The Platform Plane serves one document, from its configuration only, and proves it by its credential under the platform anchor. The document names the Authority Plane on port 8443, the Audit Plane on port 9443 and the Inventory Plane on port 10443; each is then reached, its own credential proved as the identifier named.">
        <svg class="pgx-hv pgx-hv--wide" viewBox="0 0 1040 380" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-pp-wide-flow" gradientUnits="userSpaceOnUse" x1="220" y1="0" x2="790" y2="0"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--identity" d="M230 150 H360"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-pp-wide-flow)" d="M360 200 H230"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-pp-wide-flow)" d="M125 236 V344 H905 V330"/>
            <path class="pgx-hv__flow pgx-hv__flow--evidence" d="M680 130 H790"/>
          </g>
          <text class="pgx-hv__m" x="295" y="140" text-anchor="middle">1 · read, no token</text>
          <text class="pgx-hv__m" x="295" y="222" text-anchor="middle">2 · the document</text>
          <text class="pgx-hv__m" x="520" y="366" text-anchor="middle">3 · each Plane reached, its credential proved</text>
          <text class="pgx-hv__m" x="735" y="120" text-anchor="middle">names</text>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="20" y="110" width="210" height="126" rx="14"/>
            <text class="pgx-hv__k" x="125" y="136" text-anchor="middle">WHO STARTS HERE</text>
            <text class="pgx-hv__p" x="125" y="166" text-anchor="middle">every Host</text>
            <text class="pgx-hv__p" x="125" y="190" text-anchor="middle">the command line</text>
            <text class="pgx-hv__p" x="125" y="214" text-anchor="middle">the SDKs</text>
          </g>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="360" y="30" width="320" height="250" rx="18"/>
            <text class="pgx-hv__k" x="520" y="62" text-anchor="middle">PLATFORM PLANE · :11443</text>
            <rect class="pgx-hv__pod" x="388" y="82" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="104">One document</text>
            <text class="pgx-hv__m" x="406" y="123">the same at two paths, no token</text>
            <rect class="pgx-hv__pod" x="388" y="144" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="166">Configuration only</text>
            <text class="pgx-hv__m" x="406" y="185">no storage, no secret, read only</text>
            <rect class="pgx-hv__pdp" x="388" y="206" width="264" height="56" rx="10"/>
            <text class="pgx-hv__d" x="406" y="230">PROVED BY CREDENTIAL</text>
            <text class="pgx-hv__m" x="406" y="249">under platform.anchor</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="790" y="40" width="230" height="290" rx="16"/>
            <text class="pgx-hv__m" x="806" y="64">the Planes it names</text>
            <rect class="pgx-hv__pod" x="806" y="88" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="114">Authority Plane</text><text class="pgx-hv__m" x="822" y="136">:8443 · tokens</text>
            <rect class="pgx-hv__pod" x="806" y="164" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="190">Audit Plane</text><text class="pgx-hv__m" x="822" y="212">:9443 · trails</text>
            <rect class="pgx-hv__pod" x="806" y="240" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="266">Inventory Plane</text><text class="pgx-hv__m" x="822" y="288">:10443 · reports</text>
          </g>
        </svg>
        <svg class="pgx-hv pgx-hv--compact" viewBox="0 0 360 690" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-pp-compact-flow" gradientUnits="userSpaceOnUse" x1="0" y1="140" x2="0" y2="450"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--identity" d="M140 140 V180"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-pp-compact-flow)" d="M220 180 V140"/>
            <path class="pgx-hv__flow pgx-hv__flow--evidence" d="M180 420 V452"/>
          </g>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="16" y="14" width="328" height="126" rx="14"/>
            <text class="pgx-hv__k" x="180" y="40" text-anchor="middle">WHO STARTS HERE</text>
            <text class="pgx-hv__p" x="180" y="66" text-anchor="middle">every Host</text>
            <text class="pgx-hv__p" x="180" y="90" text-anchor="middle">the command line</text>
            <text class="pgx-hv__p" x="180" y="114" text-anchor="middle">the SDKs</text>
          </g>
          <text class="pgx-hv__m" x="132" y="166" text-anchor="end">read</text>
          <text class="pgx-hv__m" x="228" y="166">document</text>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="16" y="180" width="328" height="240" rx="18"/>
            <text class="pgx-hv__k" x="180" y="210" text-anchor="middle">PLATFORM PLANE · :11443</text>
            <rect class="pgx-hv__pod" x="36" y="228" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="250">One document</text>
            <text class="pgx-hv__m" x="54" y="270">no token to read it</text>
            <rect class="pgx-hv__pod" x="36" y="290" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="312">Configuration only</text>
            <text class="pgx-hv__m" x="54" y="332">no storage, no secret</text>
            <rect class="pgx-hv__pdp" x="36" y="352" width="288" height="52" rx="10"/>
            <text class="pgx-hv__d" x="54" y="374">PROVED BY CREDENTIAL</text>
            <text class="pgx-hv__m" x="54" y="394">under platform.anchor</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="16" y="452" width="328" height="214" rx="16"/>
            <text class="pgx-hv__m" x="32" y="478">the Planes it names</text>
            <rect class="pgx-hv__pod" x="32" y="494" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="521">Authority Plane · :8443</text>
            <rect class="pgx-hv__pod" x="32" y="548" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="575">Audit Plane · :9443</text>
            <rect class="pgx-hv__pod" x="32" y="602" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="629">Inventory Plane · :10443</text>
          </g>
        </svg>
      </div>
      <dl class="pgx-legend">
        <div data-term="idp"><dt>Who starts here</dt><dd>Every Host, for all the spaces it runs, and the command line and the SDKs, before they hold any token.</dd></div>
        <div data-term="cp"><dt>Platform Plane</dt><dd>Publishes, read only, which Authority, Audit and Inventory Plane the partition uses.</dd></div>
        <div data-term="pdp"><dt>Its credential</dt><dd>A certificate naming <code>…/platform-plane</code>, checked under the platform anchor before the document is believed.</dd></div>
      </dl>
    </div>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The idea</div><h2>Discovery, and nothing more.</h2></div><p>It says where to go. It grants nothing, decides nothing, and no decision ever waits on it.</p></div>
    <div class="pgx-principles">
      <article><span>Name</span><h3>One set for the partition.</h3><p>One Platform Plane per partition, such as <code>…/global/eu-west-1/platform/platform-plane</code>, names one Authority, one Audit and one Inventory Plane, used by every cluster and every Host, in every region.</p></article>
      <article><span>Prove</span><h3>No token, still proved.</h3><p>It is read before anything holds a token, so it is served without one. Its listener shows its credential, and a reader checks it under the platform anchor, the one certificate it trusts.</p></article>
      <article><span>Stay light</span><h3>Configuration only.</h3><p>What it publishes is its configuration, read at start. It needs no other Plane, no storage and no membership, and offers no API that changes anything.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">In practice</div><h2>Read it, then go where it says.</h2></div><p>Three steps, at a Host's start and before a client's first token.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="A Host or a client reads the Platform Plane's document without a token. It checks the Platform Plane's credential under the platform anchor. Then it reaches each Plane the document names, and checks that Plane's credential too.">
      <article><small>HOST OR CLIENT · READ</small><strong>Ask for the document</strong><span><code>/.well-known/permguard-platform</code></span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>CREDENTIAL · CHECK</small><strong>It is the Platform Plane</strong><span>its identifier, under the anchor</span></article><i>→</i>
      <article><small>EACH PLANE · REACH</small><strong>Go where it says</strong><span>each proved as the identifier named</span></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>From the command line</b><span>Read it, without a token, to see which Planes the partition uses.</span></div>

```bash
permguard --platform-endpoint https://platform.acme.com:11443 \
  --platform-anchor acme-ca.pem platform show -o json
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>On every Host</b><span>The one place a Host's configuration names infrastructure it shares: never its Authority, Audit or Inventory Plane, which a start refuses.</span></div>

```yaml
platform:
  url: "https://platform.acme.com:11443"
  identifier: "permguard://acme.com/global/eu-west-1/platform/platform-plane"
  # the CA certificate the Platform Plane's and the Authority Plane's credentials chain to
  anchor: /etc/permguard/credentials/chain.pem
```

</div>
    </div>
    <p class="pgx-anatomy__note">The command line takes the same three settings, <code>auth.client.platform_endpoint</code>, <code>auth.client.platform</code> and <code>auth.client.platform_anchor</code>; the <a :href="withBase('/data-plane/sdks')">SDKs</a> read <code>PERMGUARD_PLATFORM_ENDPOINT</code>.</p>
  </section>

  <section class="pgx-section" id="document">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The document</div><h2>The same at two paths.</h2></div><p><code>GET /.well-known/permguard-platform</code> and <code>GET /platform/v1</code>, on its one HTTPS listener. Health, readiness and version answer as on every Plane.</p></div>
    <div class="vp-doc pgx-anatomy">

```json
{
  "version": 1,
  "platform": "permguard://acme.com/global/eu-west-1/platform/platform-plane",
  "org": "acme.com",
  "partition": "global",
  "infrastructure": { "sources": [{ "name": "acme-ca", "kind": "x509" }, { "name": "acme-spire", "kind": "spiffe" }] },
  "authority": { "identifier": "permguard://acme.com/global/eu-west-1/platform/authority-plane", "url": "https://ap.acme.com:8443", "issuer": "https://ap.acme.com:8443" },
  "audit": { "identifier": "permguard://acme.com/global/eu-west-1/platform/audit-plane/default", "peer": "https://audit.acme.internal:5445", "url": "https://audit.acme.com:9443", "history": [] },
  "inventory": { "identifier": "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default", "peer": "https://inventory.acme.internal:5445", "url": "https://inventory.acme.com:10443", "history": [] },
  "digest": "sha256:…"
}
```

| Field                    | What it says                                                                                      |
| ------------------------ | ------------------------------------------------------------------------------------------------- |
| `platform`               | its own identifier, read from its credential: it gives the org and the partition, never a setting |
| `infrastructure.sources` | the Identity Sources that prove the partition's Hosts and Planes, by name and kind only           |
| `issuer`                 | the issuer every token of the Authority Plane carries: a Plane accepts no other                   |
| `peer`                   | where Hosts ship to the Audit Plane and report to the Inventory Plane: their Peer API             |
| `url`                    | where readers read: their public listener                                                         |
| `history`                | the Audit or Inventory Planes that came before, newest first, each with its identifier and `url`  |
| `digest`                 | the SHA-256 of the document without it, so a Host tells a change from a refresh                   |

</div>
    <p class="pgx-anatomy__note">It is a projection of named fields, never the file: no key, credential, database string, secret reference or Operations API address is ever in it.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="configure">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Configure</div><h2>The only place that names them.</h2></div><p>The Platform Plane's own configuration names the three shared Planes, each by identifier and address, all of its own org and partition, and the Identity Sources of the infrastructure. Anything else is refused at start.</p></div>
    <div class="vp-doc pgx-anatomy">

```yaml
platformPlane:
  credential:
    cert: /etc/permguard/credentials/platform-plane.pem
    key: /etc/permguard/credentials/platform-plane.key
    chain: /etc/permguard/credentials/chain.pem
  public:
    http: { addr: 0.0.0.0:11443, public_url: "https://platform.acme.com:11443" }
  # the Identity Sources that prove the partition's Hosts and Planes
  infrastructure:
    sources:
      - { name: acme-ca, kind: x509 }
      - { name: acme-spire, kind: spiffe }
  # the partition's Authority Plane, Permguard's or another product's, named the same way
  authority:
    identifier: "permguard://acme.com/global/eu-west-1/platform/authority-plane"
    url: "https://ap.acme.com:8443"
  audit:
    identifier: "permguard://acme.com/global/eu-west-1/platform/audit-plane/default"
    peer: "https://audit.acme.internal:5445"
    url: "https://audit.acme.com:9443"
    history: []
  inventory:
    identifier: "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default"
    peer: "https://inventory.acme.internal:5445"
    url: "https://inventory.acme.com:10443"
    history: []
```

</div>
    <p class="pgx-anatomy__note">A change is a deployment: the process restarts with the new file. It starts alone, before anything else; on a Host that also runs the Authority, Audit or Inventory Plane it serves first, and the others read it there. In development the all-in-one runs it first of its Planes, at <code>https://localhost:11443</code>, as <code>permguard://cluster.local/global/local-region/platform/platform-plane</code>.</p>
  </section>

  <section class="pgx-section" id="infrastructure-sources">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The infrastructure's sources</div><h2>What proves a Host, named once.</h2></div><p>Registration, membership, shipping to the Audit Plane, reports to the Inventory Plane and ledger sync are proved by a workload credential, never a secret, from the sources the platform names.</p></div>
    <div class="vp-doc pgx-anatomy">

| Kind     | What it is                                                                      | What Permguard holds of it                                   |
| -------- | ------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `x509`   | a private CA, or an organisation's own PKI, its chain through any intermediates | its CA certificates and its CRLs, given or read from a `url` |
| `spiffe` | a SPIFFE trust domain                                                           | its bundle, from its endpoint or a fixed root                |

</div>
    <div class="pgx-principles">
      <article><span>Required</span><h3>At least one.</h3><p>Each by its name at the Authority Plane, an Identity Source of the tenant <code>platform</code> and of type <code>administration</code>, and its kind, <code>x509</code> or <code>spiffe</code>. Absent, the Platform Plane refuses to start; under <code>autogenerate</code> it is the development CA's, <code>{ name: local, kind: x509 }</code>.</p></article>
      <article><span>Admitted</span><h3>Only these prove the infrastructure.</h3><p>Every identity that covers a Host or a Plane admits only these sources, and the Authority Plane refuses one that admits another, <code>infrastructure_mismatch</code>. At <code>/token</code> a Host proved any other way gets no token.</p></article>
      <article><span>Checked</span><h3>A Host refuses the wrong kind.</h3><p>A Host whose credential, its own or a space's, is of a kind none of them has, a certificate where every one is <code>spiffe</code> or an SVID where every one is <code>x509</code>, refuses to start, naming the setting.</p></article>
    </div>
    <p class="pgx-anatomy__note">The document carries their names and kinds only: the CA certificates, the bundles and the mapping rules are the Identity Sources', at the <a :href="withBase('/authority-plane#identity-sources')">Authority Plane</a>. The Platform Plane, the Authority Plane and the Hosts that run them are the trust root: they prove themselves by a certificate under the platform anchor, never an SVID, whatever the sources; when its CA is not among them, their exact identities admit the built-in source <code>anchor</code>. To move from one source to another, add the new one first, to this configuration and to the identities, renew every Host's credential, and only then remove the old one. An application, the command line and Permguard Admin prove themselves with any source their identity admits, a JWT of an <code>oidc</code> source among them.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="hosts">
    <div class="pgx-section-head"><div><div class="pgx-kicker">On every Host</div><h2>Read once, kept, refreshed.</h2></div><p>A Host reads it for every space it runs, and keeps the last valid document as its platform record.</p></div>
    <div class="pgx-analogy" role="table" aria-label="How a Host uses the Platform Plane's document">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">When</span><span role="columnheader">What the Host does</span><span role="columnheader">If it fails</span></div>
      <div role="row"><strong role="cell">At start</strong><span role="cell">Proves the Platform Plane under its anchor, checks the document, then reaches each Plane it names, each proved as named.</span><span role="cell">Not ready until it holds one valid document</span></div>
      <div role="row"><strong role="cell">Every 5 minutes</strong><span role="cell">Reads it again, <code>platform.refresh</code>: a new address for the same Plane applies at once.</span><span role="cell">Keeps the record it holds</span></div>
      <div role="row"><strong role="cell">A new Audit or Inventory Plane</strong><span role="cell">Follows it only as the succession its <code>history</code> declares.</span><span role="cell">Reports <code>platform_changed</code>, keeps its record</span></div>
      <div role="row"><strong role="cell">Platform Plane down</strong><span role="cell">Keeps working with its record, and restarts with it: decisions, memberships, shipping and reports go on.</span><span role="cell">Reports it unreachable</span></div>
    </div>
    <p class="pgx-anatomy__note">A document that names another Authority Plane is another installation, and is never followed. A Host on a volume keeps its record in <code>host/platform.cbor</code>; a shared Host on PostgreSQL and S3 keeps it in its shared state.</p>
  </section>

  <section class="pgx-section" id="changing">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Changing a shared Plane</div><h2>One procedure, for the whole partition.</h2></div><p>The Audit or Inventory Plane changes, for a recovery or a move, by one deployment of the Platform Plane's configuration. Nothing is done on any Host. The Authority Plane is never changed.</p></div>
    <div class="vp-doc pgx-anatomy">

| Step | Who                 | What happens                                                                                                                                                   |
| ---: | ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|    1 | The operator        | Deploys the new Audit Plane with an identifier of its own, a name under its kind, such as `…/platform/audit-plane/2027`                                        |
|    2 | The operator        | Attaches the permissions toward it that the old one's identities hold, `audit-member` and `host-member`: they issue nothing yet                                |
|    3 | The operator        | Deploys the Platform Plane's configuration naming the new one, the old one moved to the head of `audit.history`                                                |
|    4 | The Authority Plane | Records the succession: no write token toward the old one from then, none toward the new one before a cutover barrier, a token's life and its clock tolerances |
|    5 | Every Host          | Follows at its next refresh: hands each trail over from the last checkpoint the old one acknowledged, and ships from there                                     |

</div>
    <p class="pgx-anatomy__note">So at most one Audit Plane accepts writes at any time, and nothing is lost: what the old one had not acknowledged is spooled on the Host and shipped to the new one. The old one stays, read only, for as long as its trails are kept, and the document's <code>history</code> tells readers where it is. The Inventory Plane changes the same way, with no handover: each Host sends its next report whole to the new one.</p>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Why it matters</div><h2>One entry point, nothing to copy.</h2></div><p>What each role gets from one document every Host reads.</p></div>
    <div class="pgx-principles">
      <article><span>Developers</span><h3>One address to know.</h3><p>The CLI and the SDKs need the Platform Plane's address, and find the Authority Plane and its issuer there.</p></article>
      <article><span>Platform &amp; IT</span><h3>Move a shared Plane once.</h3><p>No Host names its Authority, Audit or Inventory Plane, so changing one is one deployment, followed by every Host within its refresh.</p></article>
      <article><span>Security &amp; CISO</span><h3>An address says where, never who.</h3><p>Every Plane it names is believed only once its own credential proves the identifier named, under one anchor every Host holds.</p></article>
    </div>
  </section>

  <section class="pgx-section" id="faq">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Questions</div><h2>What people ask first.</h2></div><p>Straight answers.</p></div>
    <div class="pgx-faq">
      <details><summary>Is it an orchestrator?</summary><p>No. It registers, starts and deletes no Plane, holds no tenant and decides nothing. It publishes what its configuration says.</p></details>
      <details><summary>Why is it served without a token?</summary><p>Because it tells a Host or a client where the Authority Plane is, before either holds a token. Its credential proves who answers, and the document grants nothing.</p></details>
      <details><summary>Does a decision depend on it?</summary><p>No. A Host that holds its record keeps working while the Platform Plane is down, and no decision ever asks it anything.</p></details>
      <details><summary>Does it hold secrets?</summary><p>No. It has no storage of its own, and its document names Planes and their public addresses only.</p></details>
      <details><summary>Where does it run?</summary><p>On port <code>11443</code>, one per partition: first of the Planes of the all-in-one in development, or on a Host of its own.</p></details>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Go deeper</div><h2>The Planes it names.</h2></div><p>Each one in plain words.</p></div>
    <div class="pgx-cards pgx-cards--2">
      <a class="pgx-card pgx-card--accent" :href="withBase('/authority-plane')"><span>Plane</span><h3>Authority Plane</h3><p>Identities, Identity Sources, permissions and tokens.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/audit-plane')"><span>Plane</span><h3>Audit Plane</h3><p>Where every Host ships its trails.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/inventory-plane')"><span>Plane</span><h3>Inventory Plane</h3><p>What every Host reports it runs.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/how-it-works/architecture')"><span>Concept</span><h3>Server, Host &amp; Planes</h3><p>Where every Plane runs.</p><b aria-hidden="true">→</b></a>
    </div>
  </section>
</main>
