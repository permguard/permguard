---
layout: page
pageClass: pg-page-concepts
title: Authority Plane
description: Who may call Permguard. Every caller proves who it is with its own credential, and gets a short token for one Plane, bound to its key, which that Plane checks on its own.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<script setup>
import { withBase } from 'vitepress'
</script>

<main class="pgx-page">
  <section class="pgx-hero pgx-hero--center">
    <div class="pgx-kicker">Authority Plane · :8443</div>
    <h1>Who may call Permguard.</h1>
    <p>Every Host, Plane, application and person proves who it is with its own credential. The Authority Plane turns that credential into a short token for one Plane, bound to the caller's key, and that Plane checks it on its own.</p>
    <div class="pgx-hero-visual">
      <div class="pgx-hero-visual__art" role="img" aria-label="A caller, such as a Host, a Plane, an application, a person or a service account, presents its credential to the Authority Plane on port 8443: a certificate, a SPIFFE SVID or an access key. The Authority Plane checks it against the authorities it trusts, reads the caller's rights for the Plane it asks for, and returns a short token for that one Plane, bound to the caller's key. The caller presents the token, with proof of its key, to that Plane: a Control, Audit, Inventory or Data Plane, which checks it itself with the keys and revocation lists the Authority Plane publishes.">
        <svg class="pgx-hv pgx-hv--wide" viewBox="0 0 1040 380" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-ap-wide-flow" gradientUnits="userSpaceOnUse" x1="220" y1="0" x2="790" y2="0"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--identity" d="M230 150 H360"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-ap-wide-flow)" d="M360 200 H230"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-ap-wide-flow)" d="M125 236 V344 H905 V330"/>
            <path class="pgx-hv__flow pgx-hv__flow--evidence" d="M680 130 H790"/>
          </g>
          <text class="pgx-hv__m" x="295" y="140" text-anchor="middle">1 · credential</text>
          <text class="pgx-hv__m" x="295" y="222" text-anchor="middle">2 · token</text>
          <text class="pgx-hv__m" x="520" y="366" text-anchor="middle">3 · every call: the token, and proof of the key</text>
          <text class="pgx-hv__m" x="735" y="120" text-anchor="middle">keys · revocations</text>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="20" y="110" width="210" height="126" rx="14"/>
            <text class="pgx-hv__k" x="125" y="136" text-anchor="middle">A CALLER</text>
            <text class="pgx-hv__p" x="125" y="162" text-anchor="middle">a Host or a Plane</text>
            <text class="pgx-hv__p" x="125" y="184" text-anchor="middle">an application</text>
            <text class="pgx-hv__p" x="125" y="206" text-anchor="middle">a person, the CLI</text>
            <text class="pgx-hv__p" x="125" y="228" text-anchor="middle">a service account</text>
          </g>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="360" y="30" width="320" height="250" rx="18"/>
            <text class="pgx-hv__k" x="520" y="62" text-anchor="middle">AUTHORITY PLANE · :8443</text>
            <rect class="pgx-hv__pod" x="388" y="82" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="104">Authorities</text>
            <text class="pgx-hv__m" x="406" y="123">who may vouch for which names</text>
            <rect class="pgx-hv__pod" x="388" y="144" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="166">Rights</text>
            <text class="pgx-hv__m" x="406" y="185">roles, toward each destination</text>
            <rect class="pgx-hv__pdp" x="388" y="206" width="264" height="56" rx="10"/>
            <text class="pgx-hv__d" x="406" y="230">A TOKEN FOR ONE PLANE</text>
            <text class="pgx-hv__m" x="406" y="249">bound to the caller's key</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="790" y="40" width="230" height="290" rx="16"/>
            <text class="pgx-hv__m" x="806" y="64">each checks the token itself</text>
            <rect class="pgx-hv__pod" x="806" y="88" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="114">Control Plane</text><text class="pgx-hv__m" x="822" y="136">:6443</text>
            <rect class="pgx-hv__pod" x="806" y="164" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="190">Audit · Inventory</text><text class="pgx-hv__m" x="822" y="212">:9443 · :10443</text>
            <rect class="pgx-hv__pdp" x="806" y="240" width="198" height="64" rx="10"/>
            <text class="pgx-hv__p" x="822" y="266">Data Plane</text><text class="pgx-hv__m" x="822" y="288">:7443</text>
          </g>
        </svg>
        <svg class="pgx-hv pgx-hv--compact" viewBox="0 0 360 690" aria-hidden="true" focusable="false">
          <defs>
            <linearGradient id="pgx-ap-compact-flow" gradientUnits="userSpaceOnUse" x1="0" y1="140" x2="0" y2="450"><stop offset="0" stop-color="#f05c80"/><stop offset="1" stop-color="#cc34df"/></linearGradient>
          </defs>
          <g class="pgx-hv__flows">
            <path class="pgx-hv__flow pgx-hv__flow--identity" d="M140 140 V180"/>
            <path class="pgx-hv__flow pgx-hv__flow--policy" stroke="url(#pgx-ap-compact-flow)" d="M220 180 V140"/>
            <path class="pgx-hv__flow pgx-hv__flow--evidence" d="M180 420 V452"/>
          </g>
          <g class="pgx-hv__node pgx-hv__node--idp">
            <rect x="16" y="14" width="328" height="126" rx="14"/>
            <text class="pgx-hv__k" x="180" y="40" text-anchor="middle">A CALLER</text>
            <text class="pgx-hv__p" x="180" y="66" text-anchor="middle">a Host · a Plane</text>
            <text class="pgx-hv__p" x="180" y="90" text-anchor="middle">an application · a person</text>
            <text class="pgx-hv__p" x="180" y="114" text-anchor="middle">a service account</text>
          </g>
          <text class="pgx-hv__m" x="132" y="166" text-anchor="end">credential</text>
          <text class="pgx-hv__m" x="228" y="166">token</text>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="16" y="180" width="328" height="240" rx="18"/>
            <text class="pgx-hv__k" x="180" y="210" text-anchor="middle">AUTHORITY PLANE · :8443</text>
            <rect class="pgx-hv__pod" x="36" y="228" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="250">Authorities</text>
            <text class="pgx-hv__m" x="54" y="270">who vouches for which names</text>
            <rect class="pgx-hv__pod" x="36" y="290" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="312">Rights</text>
            <text class="pgx-hv__m" x="54" y="332">roles, per destination</text>
            <rect class="pgx-hv__pdp" x="36" y="352" width="288" height="52" rx="10"/>
            <text class="pgx-hv__d" x="54" y="374">A TOKEN FOR ONE PLANE</text>
            <text class="pgx-hv__m" x="54" y="394">bound to the caller's key</text>
          </g>
          <g class="pgx-hv__cluster">
            <rect class="pgx-hv__frame" x="16" y="452" width="328" height="214" rx="16"/>
            <text class="pgx-hv__m" x="32" y="478">each checks the token itself</text>
            <rect class="pgx-hv__pod" x="32" y="494" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="521">Control Plane · :6443</text>
            <rect class="pgx-hv__pod" x="32" y="548" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="575">Audit · Inventory · :9443 · :10443</text>
            <rect class="pgx-hv__pdp" x="32" y="602" width="296" height="44" rx="10"/><text class="pgx-hv__p" x="48" y="629">Data Plane · :7443</text>
          </g>
        </svg>
      </div>
      <dl class="pgx-legend">
        <div data-term="idp"><dt>A caller</dt><dd>A Host, a Plane, an application, a person or a service account, each named by its own identifier.</dd></div>
        <div data-term="cp"><dt><a :href="withBase('/how-it-works/glossary#authority-plane')">Authority Plane</a></dt><dd>Checks the credential, reads the caller's rights, and signs a token for the one Plane asked.</dd></div>
        <div data-term="pdp"><dt>Every Plane</dt><dd>Checks the token and the caller's key itself, without asking the Authority Plane each time.</dd></div>
      </dl>
    </div>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The idea</div><h2>Identity is not permission.</h2></div><p>An authority says who a caller is. The Authority Plane's rights say what it may do, and toward which Plane.</p></div>
    <div class="pgx-principles">
      <article><span>Prove</span><h3>One name, one credential.</h3><p>Every caller has a <code>permguard://</code> identifier, such as <code>…/data-plane/billing-dp-01</code>, and proves it with a certificate, a SPIFFE SVID or, for a service account, an access key.</p></article>
      <article><span>Limit</span><h3>Rights per destination.</h3><p>One table gives each identifier roles on selectors, Plane by Plane. A token carries only what its one destination allows.</p></article>
      <article><span>Bind</span><h3>A token is useless alone.</h3><p>A caller's token is bound to its key, by mutual TLS or by DPoP. A copied token, or a certificate without its private key, reaches nothing.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint" id="who-proves-what">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Who proves what</div><h2>A credential for every caller.</h2></div><p>The credential gives an identity only at the token endpoint. After that, every Plane sees the token alone.</p></div>
    <div class="vp-doc pgx-anatomy">

| Caller                         | Proves who it is with                             | Vouched for by                              |
| ------------------------------ | ------------------------------------------------- | ------------------------------------------- |
| A Host, a Plane                | an X.509 certificate, or a SPIFFE X.509-SVID      | the domain's CA, or a SPIFFE trust domain   |
| An application, through an SDK | a certificate or an SVID                          | the domain's CA, or a SPIFFE trust domain   |
| A person, with the CLI         | a certificate                                     | the domain's CA                             |
| A service account              | an access key and its secret, on TLS listeners    | the Authority Plane itself                  |
| An automated operator          | a service account proved by a certificate or SVID | the domain's CA, or a SPIFFE trust domain   |

```text
permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
permguard://acme.com/global/eu-west-1/application/orders
permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario
permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing
```

</div>
    <p class="pgx-anatomy__note">A certificate's URI SAN is its identifier; a SPIFFE ID is mapped to one by the authority that trusts it. A Host or a Plane never uses an access key. An access key yields a bearer token and nothing else, so it reaches TLS listeners only, never one that runs mutual TLS. In <code>production</code> no access key holds an administrative operation, <code>admin</code>'s included: an automated operator, such as the chart's drain controller, is a service account of <code>administration</code> proved by a certificate or an SVID, and only its exact entry may name the narrow administrative operations it needs.</p>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">In practice</div><h2>A credential in, a token out.</h2></div><p>Three steps, every time a caller talks to a Plane.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="A caller presents its certificate, SVID or access key to the Authority Plane, asking a token for one Plane. The Authority Plane returns a short token carrying the caller's rights for that Plane, bound to its key. The caller presents the token to that Plane with proof of its key, and the Plane allows what the token allows.">
      <article><small>CALLER · CREDENTIAL</small><strong>Ask a token for one Plane</strong><span>with a certificate, an SVID or an access key</span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>AUTHORITY PLANE · ISSUE</small><strong>A token for that Plane</strong><span>its rights there, bound to its key</span></article><i>→</i>
      <article><small>THAT PLANE · CHECK</small><strong>Allow what the token allows</strong><span>and only with the key</span></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>From the command line</b><span>Name the Platform Plane, which names the Authority Plane, the authority that attests both, and your certificate and its key: the CLI asks each token for the Plane a command talks to, and renews it by itself.</span></div>

```bash
permguard config set auth.client.platform_endpoint https://platform.acme.com:11443
permguard config set auth.client.platform_anchor ~/.permguard/acme-ca.pem
permguard config set credential.cert ~/.permguard/mario.pem
permguard config set credential.key ~/.permguard/mario.key
permguard authority whoami
permguard authority whoami --resource permguard://acme.com/global/eu-west-1/control-plane/billing
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>With an access key</b><span>A service account of a tenant, its rights in the table, and its key file, readable by you alone, in place of the certificate: one credential per configuration.</span></div>

```bash
permguard authority service-accounts create ci --tenant application
permguard authority rights set \
  permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/ci \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing \
  --scope "ledger-reader@plane/control/tenant/application/profile/native/*"
permguard authority keys create ci --tenant application --secret-out ~/.permguard/ci.key
permguard config set auth.client.secret_file ~/.permguard/ci.key
```

</div>
    </div>
    <p class="pgx-anatomy__note">In development the all-in-one's local CA, <code>tls/ca.pem</code> on its volume, is the authority <code>local</code>, and attests two people: <code>…/tenants/administration/identity/administrator</code>, given the Authority Plane's rights as <code>authority rights bootstrap</code> gives them, and <code>…/tenants/application/identity/developer</code>, given every zone role of the tenant <code>application</code>; their certificates are <code>tls/administrator.pem</code> and <code>tls/developer.pem</code>. Applications use the <a :href="withBase('/data-plane/sdks')">SDKs</a>, which read the same credentials from the environment.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="rights">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Rights</div><h2>One table, by identifier and destination.</h2></div><p>An entry is keyed by an identifier, or by a prefix ending with <code>/</code>. For each destination it may ask a token for, it gives roles on selectors.</p></div>
    <div class="vp-doc pgx-anatomy">

| Identifier or prefix                      | Destination (`resource`)  | Roles for that destination                                                                                                                              |
| ----------------------------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `…/tenants/administration/identity/mario` | `…/authority-plane`       | `authority-admin@plane/authority`                                                                                                                       |
| `…/tenants/administration/identity/mario` | `…/control-plane/billing` | `zone-manager@plane/control/*`, `membership-manager@plane/control/tenant/application/*`                                                                 |
| `…/tenants/application/identity/lucia`    | `…/control-plane/billing` | `ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*`                                                                        |
| `…/data-plane/billing-dp-01`              | `…/control-plane/billing` | `data-plane-member@plane/control/tenant/application/profile/native/zone/<zone id>/*`, the same on `plane/data/tenant/application/profile/native/zone/…` |
| `…/data-plane/billing-dp-01`              | `…/audit-plane`           | `audit-member@plane/audit/*`                                                                                                                            |
| `…/host/`                                 | `…/audit-plane`           | `host-member@plane/audit/*`                                                                                                                             |
| `…/host/`                                 | `…/inventory-plane`       | `host-member@plane/inventory/*`                                                                                                                         |
| `…/application/orders`                    | `…/data-plane/`           | `evaluator@plane/data/tenant/application/profile/native/zone/<zone id>/*`                                                                               |

</div>
    <div class="pgx-principles">
      <article><span>Longest match</span><h3>One entry applies, alone.</h3><p>The entry with the longest matching identifier or prefix decides; entries never add up. Among its destinations, the longest that covers the one asked applies.</p></article>
      <article><span>One destination</span><h3>A token for one Plane.</h3><p>A caller asks with <code>resource</code>; a destination its entry does not give is refused <code>invalid_target</code>. The token's <code>aud</code> is that Plane, and no other Plane accepts it.</p></article>
      <article><span>Members</span><h3>Hosts and Planes hold member roles.</h3><p>An entry that covers a Host or a Plane takes only <code>data-plane-member</code>, <code>audit-member</code>, <code>host-member</code> and <code>key-reporter</code>. A Data Plane's own entry names one Control Plane at most.</p></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Change it at runtime</b><span>The table lives in the Authority Plane's state, never in a file. Every change raises its revision and revokes the tokens whose rights it changes.</span></div>

```bash
permguard authority rights set \
  permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing \
  --scope "ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*"
permguard authority rights explain permguard://acme.com/global/eu-west-1/application/orders \
  --resource permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
permguard authority rights export --out rights.yaml
permguard authority rights apply --file rights.yaml --prune --dry-run
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>The first administrator</b><span>Offline, every replica of the Authority Plane stopped: a person with a certificate, and the authority that attests it, so no bearer key ever administers.</span></div>

```bash
permguard authority rights bootstrap --volume /var/lib/permguard --authority acme-ca.yml \
  --identifier permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario
```

</div>
    </div>
    <p class="pgx-anatomy__note">A removal that would let a shorter entry give more is refused <code>rights_widening</code> unless <code>--allow-widen</code> is given, and a change that would leave no attested administrator with <code>rights.write</code> is refused <code>rights_lockout</code>: <code>bootstrap</code> is the way back.</p>
  </section>

  <section class="pgx-section" id="roles">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Roles</div><h2>Named sets of operations.</h2></div><p>A scope is <code>&lt;roles&gt;@&lt;selector&gt;</code>. Roles are built in and stop at the Authority Plane: a token carries operations, never a role.</p></div>
    <div class="vp-doc pgx-anatomy">

| Role                 | Operations                                                                                                                                                                                                      | Class    |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
| `ledger-reader`      | `catalog.read`                                                                                                                                                                                                  | zone     |
| `ledger-pusher`      | `catalog.read`, `policy.push`                                                                                                                                                                                   | zone     |
| `ledger-manager`     | `catalog.read`, `catalog.write`                                                                                                                                                                                 | zone     |
| `evidence-reader`    | `evidence.read`                                                                                                                                                                                                 | zone     |
| `evaluator`          | `decision.evaluate`                                                                                                                                                                                             | zone     |
| `event-producer`     | `event.submit`                                                                                                                                                                                                  | zone     |
| `auditor`            | `audit.read`                                                                                                                                                                                                    | zone     |
| `data-plane-member`  | `members.join`, `policy.mirror`, `events.import`, `zone.secrets`, `decisions.ship`, `events.ship`                                                                                                               | member   |
| `audit-member`       | `members.join`, `audit.ship`                                                                                                                                                                                    | member   |
| `host-member`        | `hosts.enroll`, `members.join`, `audit.ship`, `inventory.report`                                                                                                                                                | member   |
| `key-reporter`       | `keys.report`                                                                                                                                                                                                   | member   |
| `zone-manager`       | `zones.write`, `tenants.fence`, `catalog.read`                                                                                                                                                                  | platform |
| `membership-manager` | `members.grant`, `members.approve`, `members.revoke`                                                                                                                                                            | platform |
| `authority-admin`    | `rights.read`, `rights.write`, `attestations.read`, `attestations.write`, `accounts.read`, `accounts.write`, `tokens.read`, `tokens.revoke`                                                                     | platform |
| `inventory-reader`   | `inventory.read`                                                                                                                                                                                                | platform |
| `operator`           | `lifecycle.read`, `config.read`, `keys.read`, `keys.admin`, `identity.read`, `identity.admin`, `membership.read`, `membership.admin`, `streams.read`, `audit.read`, `backup.read`, `backup.manage`, `gc.manage` | platform |
| `platform-admin`     | every operation of `zone-manager`, `membership-manager`, `authority-admin`, `inventory-reader` and `operator`                                                                                                   | platform |

```bash
permguard authority roles list
permguard authority roles get data-plane-member
```

</div>
    <p class="pgx-anatomy__note">An operation may stand for a role that holds only it: <code>hosts.enroll@plane/control/*</code> is how a Host is let enroll at a Control Plane, since no role gives exactly that.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="authorities">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Authorities</div><h2>Who may vouch for which names.</h2></div><p>The CAs and SPIFFE trust domains the Authority Plane trusts live in its state, each with the identifier prefixes it may attest. Nothing is mounted and nothing restarts.</p></div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>A CA</b><span>Only its certificate is sent, never its key. A prefix delegates a namespace: a Data Plane created under it later needs no change here.</span></div>

```yaml
# acme-ca.yml
id: acme-ca
format: x509
anchor: { file: ./acme-ca.pem }
crl: { url: https://pki.acme.com/acme-ca.crl }
prefixes:
  - permguard://acme.com/global/eu-west-1/
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Set it, and read them back</b><span>An identifier is attested by the one authority whose prefix is the longest that covers it.</span></div>

```bash
permguard authority attestations set --file acme-ca.yml
permguard authority attestations set --file acme-spire.yml
permguard authority attestations list
permguard authority attestations disable acme-spire
```

</div>
    </div>
    <p class="pgx-anatomy__note">A SPIFFE authority, <code>format: spiffe</code>, names its <code>trust_domain</code>, its bundle endpoint and a <code>map</code> from SPIFFE IDs to Permguard identifiers. An authority is <code>active</code>, <code>disabled</code> or <code>retired</code>; a disabled one keeps its prefixes, so what they cover is refused rather than attested by a shorter one, and releasing them needs <code>--allow-widen</code>.</p>
  </section>

  <section class="pgx-section" id="tokens">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Tokens</div><h2>For one Plane, bound to one key.</h2></div><p>A JSON Web Token for OAuth 2.0 (RFC 9068), signed with the Authority Plane's own keys. Ten minutes for a workload, an hour for a person or the CLI, and asked again with the credential, never at an API.</p></div>
    <div class="vp-doc pgx-anatomy">

| Listener                     | Token                          | Sent as                                                      |
| ---------------------------- | ------------------------------ | ------------------------------------------------------------ |
| TLS                          | `cnf.jkt`, `token_type` `DPoP` | `Authorization: DPoP <token>` and a DPoP proof per request   |
| Mutual TLS (`credential`)    | `cnf.x5t#S256`, `Bearer`       | `Authorization: Bearer <token>`, beside the same certificate |
| TLS, a service account's key | no `cnf`, `Bearer`             | `Authorization: Bearer <token>`                              |

```json
{
  "sub": "permguard://acme.com/global/eu-west-1/application/orders",
  "aud": "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
  "authorization_details": [
    {
      "type": "https://permguard.com/authorization-details/scope",
      "selector": "plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*",
      "actions": ["decision.evaluate"]
    }
  ],
  "permguard_attestation": { "authority": "acme-ca", "owner": "platform", "method": "tls_client_auth" },
  "cnf": { "x5t#S256": "Ytr0dUp1U5Ma_4qbVy4yQhYBwY3mpM4A4lbumZSfZPQ" }
}
```

</div>
    <div class="pgx-principles">
      <article><span>One audience</span><h3><code>resource</code> in, <code>aud</code> out.</h3><p>The caller names the Plane by its identifier (RFC 8707). A Plane refuses a token whose <code>aud</code> is not itself, so a token received is never replayed elsewhere.</p></article>
      <article><span>One confirmation</span><h3>The listener decides.</h3><p>A mutual TLS listener matches the certificate on the connection to <code>cnf.x5t#S256</code> (RFC 8705); a TLS listener checks a DPoP proof against <code>cnf.jkt</code> (RFC 9449). No token carries both.</p></article>
      <article><span>Permissions</span><h3><code>authorization_details</code> only.</h3><p>One element per selector with its operations (RFC 9396). A Plane allows an operation only when one element holds both it and a selector that covers the resource; <code>scope</code> is never read.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint" id="tenants">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Tenants</div><h2>Two tenants, kept apart.</h2></div><p>Every person and service account belongs to one tenant, named in its identifier. A partition has two, fixed at its first start.</p></div>
    <div class="pgx-analogy" role="table" aria-label="The two tenants of a partition">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">Tenant</span><span role="columnheader">Who is in it, and what they do</span><span role="columnheader">What they see</span></div>
      <div role="row"><strong role="cell"><code>administration</code></strong><span role="cell">Whoever runs the platform: zones, rights, accounts, tokens, Hosts, memberships, keys, backups, the inventory.</span><span role="cell">Every zone, and the whole infrastructure</span></div>
      <div role="row"><strong role="cell"><code>application</code></strong><span role="cell">The application tenant: only zone roles, inside its own zones; ledgers, policies, decisions, events, evidence, their audit.</span><span role="cell">Its own zones, never the infrastructure</span></div>
    </div>
    <div class="vp-doc pgx-anatomy">

```json
{ "permguard_tenant": { "id": "application", "type": "application" } }
```

</div>
    <p class="pgx-anatomy__note">A principal's token carries <code>permguard_tenant</code>, and every Plane checks it at every call: a principal of type <code>application</code> reaches only resources of its own tenant, and anything else is refused <code>tenant_forbidden</code>. A Host's, a Plane's or a platform application's token carries no tenant, and its scopes alone decide.</p>
  </section>

  <section class="pgx-section" id="dual-control">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Dual control</div><h2>A second person, where it counts.</h2></div><p>Under <code>regulated</code>, <code>operations.dual_control</code> holds every change of an authority, and a moved Data Plane's <code>stopped</code> barrier, until another principal approves it.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="A change held by dual control is asked without a plan and refused plan_approvals_missing, naming the plan. Another principal, holding the change's operation, reads and approves the plan. The planner runs the same change again with the plan, which is consumed and recorded.">
      <article><small>PLANNER · ASK</small><strong>Refused, a plan named</strong><span><code>plan_approvals_missing</code></span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>ANOTHER PRINCIPAL · APPROVE</small><strong>Read it, approve it</strong><span>never the planner, once each</span></article><i>→</i>
      <article><small>PLANNER · APPLY</small><strong>The same change, with <code>--plan</code></strong><span>consumed and recorded</span></article>
    </div>
    <div class="vp-doc pgx-anatomy">

```bash
permguard authority attestations set --file acme-ca.yml
permguard authority plans get <plan>
permguard authority plans approve <plan>
permguard authority attestations set --file acme-ca.yml --plan <plan>
```

</div>
  </section>

  <section class="pgx-section pgx-section--tint" id="revocation">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Revocation</div><h2>Every token, traced to its source.</h2></div><p>The Authority Plane keeps, for every token, the authority, the identifier and the key behind it, so one event marks them all in its status lists.</p></div>
    <div class="pgx-analogy" role="table" aria-label="What a revocation reaches">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">Event</span><span role="columnheader">What happens</span><span role="columnheader">How</span></div>
      <div role="row"><strong role="cell">Rights changed</strong><span role="cell">The tokens of every identifier whose rights it changes are revoked; new ones carry the new rights.</span><span role="cell"><code>authority rights set</code>, <code>delete</code></span></div>
      <div role="row"><strong role="cell">Authority disabled or retired</strong><span role="cell">Every token issued under it is revoked.</span><span role="cell"><code>authority attestations disable</code>, <code>retire</code></span></div>
      <div role="row"><strong role="cell">Certificate revoked</strong><span role="cell">No new token for it or its key; its tokens are revoked.</span><span role="cell">the authority's CRL</span></div>
      <div role="row"><strong role="cell">Token or key</strong><span role="cell">One token, or every token of an access key.</span><span role="cell"><code>authority tokens revoke</code>, <code>keys delete</code></span></div>
      <div role="row"><strong role="cell">A Host compromised</strong><span role="cell">Its tokens are revoked, it gets no new one, and the Planes that hold its registrations refuse every key it registered.</span><span role="cell">the Authority Plane's <code>RevokeHost</code></span></div>
    </div>
    <p class="pgx-anatomy__note">Revoking a Host, <code>POST /authority/v1/revocations/hosts</code> with its identifier, takes <code>tokens.revoke</code> on <code>plane/authority</code> and cannot be undone; <code>GET /authority/v1/revocations</code> lists the revocations. The Control, Audit and Inventory Planes read the revoked Hosts, and the Control and Audit Planes report the keys those Hosts registered (<code>keys.report</code>), which the Authority Plane then denies. Every Plane reads the status lists every 30 seconds by default.</p>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Why it matters</div><h2>Least privilege, for machines too.</h2></div><p>What each role gets from one authority for every caller.</p></div>
    <div class="pgx-principles">
      <article><span>Developers</span><h3>A credential, and nothing else.</h3><p>The CLI and the SDKs get and renew their tokens by themselves, from a certificate, an SVID or a key file. No token lives in a script.</p></article>
      <article><span>Platform &amp; IT</span><h3>Change trust without a deploy.</h3><p>Authorities and rights change through the Authority Plane's API, and take effect without a file edited or a process restarted.</p></article>
      <article><span>Security &amp; CISO</span><h3>Every call, attributable and bound.</h3><p>Each caller has its own identifier and narrow rights per Plane, and its token is useless without its key. Every change of rights or authorities is a recorded security mutation.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint" id="faq">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Questions</div><h2>What people ask first.</h2></div><p>Straight answers.</p></div>
    <div class="pgx-faq">
      <details><summary>Does it replace my Identity Provider?</summary><p>No. Your users keep signing in where they do today. The Authority Plane governs the callers of Permguard itself: its Hosts and Planes, your applications, and the people and tools that administer it.</p></details>
      <details><summary>Does it decide what my users may do?</summary><p>No. That is the <a :href="withBase('/data-plane')">Data Plane</a>, with your policies. The Authority Plane only says who may call Permguard, and to do what.</p></details>
      <details><summary>Where does a caller find the Authority Plane?</summary><p>At the <a :href="withBase('/platform-plane')">Platform Plane</a>, which names it, with the issuer its tokens carry. A Plane accepts only tokens of that issuer.</p></details>
      <details><summary>What if a token is copied?</summary><p>A workload's token is bound to its key: on a mutual TLS listener the certificate on the connection must match it, on a TLS listener a DPoP proof signed with the key. A copy used without the key is refused.</p></details>
      <details><summary>What if the Authority Plane is down?</summary><p>No new token is issued; tokens already held work until they expire, and Data Planes keep deciding from the policies they hold. Run it in two replicas over one PostgreSQL database.</p></details>
      <details><summary>Can my SIEM see the refusals?</summary><p>Yes. Every refused token request and every refused token is one JSON line on standard output, with its reason. See <a :href="withBase('/authority-plane/refusals')">Refusals &amp; SIEM</a>.</p></details>
      <details><summary>Where does it run?</summary><p>On port <code>8443</code>, one per partition, used by every cluster: in the all-in-one image beside the other Planes, or on its own Host, as production recommends. See <a :href="withBase('/how-it-works/container-images')">Containers</a>.</p></details>
    </div>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Go deeper</div><h2>The ideas behind it.</h2></div><p>Each one in plain words.</p></div>
    <div class="pgx-cards pgx-cards--2">
      <a class="pgx-card" :href="withBase('/platform-plane')"><span>Plane</span><h3>Platform Plane</h3><p>Names the Authority Plane every caller asks.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/authority-plane/refusals')"><span>Reference</span><h3>Refusals &amp; SIEM</h3><p>Every refusal and its code.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/data-plane/sdks')"><span>Reference</span><h3>SDKs</h3><p>Credentials and tokens from application code.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card pgx-card--accent" :href="withBase('/control-plane')"><span>Plane</span><h3>Control Plane</h3><p>Zones, tenants and memberships.</p><b aria-hidden="true">→</b></a>
    </div>
  </section>
</main>
