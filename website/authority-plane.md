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
      <div class="pgx-hero-visual__art" role="img" aria-label="A caller, such as a Host, a Plane, an application, a person or a workload, presents its credential to the Authority Plane on port 8443: a certificate, a SPIFFE SVID or a JWT of an issuer. The Authority Plane checks it by the Identity Source that vouches for it, finds the identity it proves, reads the permissions attached to that identity for the Plane it asks for, and returns a short token for that one Plane, bound to the caller's key. The caller presents the token, with proof of its key, to that Plane: a Control, Audit, Inventory or Data Plane, which checks it itself with the keys and revocation lists the Authority Plane publishes.">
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
            <text class="pgx-hv__p" x="125" y="228" text-anchor="middle">a workload</text>
          </g>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="360" y="30" width="320" height="250" rx="18"/>
            <text class="pgx-hv__k" x="520" y="62" text-anchor="middle">AUTHORITY PLANE · :8443</text>
            <rect class="pgx-hv__pod" x="388" y="82" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="104">Identity Sources</text>
            <text class="pgx-hv__m" x="406" y="123">who vouches for a caller</text>
            <rect class="pgx-hv__pod" x="388" y="144" width="264" height="52" rx="10"/>
            <text class="pgx-hv__p" x="406" y="166">Identities</text>
            <text class="pgx-hv__m" x="406" y="185">permissions, toward each destination</text>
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
            <text class="pgx-hv__p" x="180" y="114" text-anchor="middle">a workload</text>
          </g>
          <text class="pgx-hv__m" x="132" y="166" text-anchor="end">credential</text>
          <text class="pgx-hv__m" x="228" y="166">token</text>
          <g class="pgx-hv__node pgx-hv__node--cp">
            <rect x="16" y="180" width="328" height="240" rx="18"/>
            <text class="pgx-hv__k" x="180" y="210" text-anchor="middle">AUTHORITY PLANE · :8443</text>
            <rect class="pgx-hv__pod" x="36" y="228" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="250">Identity Sources</text>
            <text class="pgx-hv__m" x="54" y="270">who vouches for a caller</text>
            <rect class="pgx-hv__pod" x="36" y="290" width="288" height="52" rx="10"/>
            <text class="pgx-hv__p" x="54" y="312">Identities</text>
            <text class="pgx-hv__m" x="54" y="332">permissions, per destination</text>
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
        <div data-term="idp"><dt>A caller</dt><dd>A Host, a Plane, an application, a person or a workload, each named by its own identifier.</dd></div>
        <div data-term="cp"><dt><a :href="withBase('/how-it-works/glossary#authority-plane')">Authority Plane</a></dt><dd>Checks the credential by its Identity Source, reads the permissions of the identity it proves, and signs a token for the one Plane asked.</dd></div>
        <div data-term="pdp"><dt>Every Plane</dt><dd>Checks the token and the caller's key itself, without asking the Authority Plane each time.</dd></div>
      </dl>
    </div>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The idea</div><h2>Identity is not permission.</h2></div><p>An Identity Source says who a caller is. The permissions attached to the identity it proves say what the caller may do, and toward which Plane.</p></div>
    <div class="pgx-principles">
      <article><span>Prove</span><h3>One name, one credential.</h3><p>Every caller has a <code>permguard://</code> identifier, such as <code>…/data-plane/billing-dp-01</code>, and proves it with what its source issued it: a certificate, a SPIFFE SVID or a JWT of an issuer. Permguard keeps no secret of any identity.</p></article>
      <article><span>Limit</span><h3>Permissions per destination.</h3><p>An identity holds permissions of Permguard's catalogue on selectors, Plane by Plane. A token carries only what its one destination allows.</p></article>
      <article><span>Bind</span><h3>A token is useless alone.</h3><p>Every token is bound to its caller's key, by mutual TLS or by DPoP. A copied token, or a certificate without its private key, reaches nothing.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint" id="who-proves-what">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Who proves what</div><h2>A credential for every caller.</h2></div><p>The credential gives an identity only at the token endpoint. After that, every Plane sees the token alone.</p></div>
    <div class="vp-doc pgx-anatomy">

| Caller                         | Proves who it is with                         | Identity Source                                          |
| ------------------------------ | --------------------------------------------- | -------------------------------------------------------- |
| A Host, a Plane                | an X.509 certificate, or a SPIFFE X.509-SVID  | an `x509` or `spiffe` source the Platform Plane names    |
| An application, through an SDK | a certificate, an SVID, or a JWT of an issuer | an `x509`, `spiffe` or `oidc` source its identity admits |
| A person, with the CLI         | a certificate, or a JWT of an issuer          | an `x509` or `oidc` source                               |
| A tenant's workload            | a certificate, an SVID, or a JWT of an issuer | an `x509`, `spiffe` or `oidc` source                     |

```text
permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders
permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario
permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing
```

</div>
    <p class="pgx-anatomy__note">A certificate's URI SAN is its identifier, or a name the source's rules map to one; a SPIFFE ID and a JWT's claim are mapped to one by the source that verifies them. A Host or a Plane never uses a JWT: its identity admits only the sources the <a :href="withBase('/platform-plane#infrastructure-sources')">Platform Plane</a> names for the infrastructure. A JWT has no certificate to show, so it reaches TLS listeners only, never one that runs mutual TLS. In <code>production</code> a token obtained with a JWT holds no administrative operation: an automated operator, such as the chart's drain controller, is a workload of type <code>administration</code> proved by its certificate or its SVID, and only its exact identity may hold the narrow administrative operations it needs.</p>
  </section>

  <section class="pgx-section">
    <div class="pgx-section-head"><div><div class="pgx-kicker">In practice</div><h2>A credential in, a token out.</h2></div><p>Three steps, every time a caller talks to a Plane.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="A caller presents its certificate, SVID or JWT to the Authority Plane, asking a token for one Plane. The Authority Plane returns a short token carrying the permissions of the caller's identity for that Plane, bound to its key. The caller presents the token to that Plane with proof of its key, and the Plane allows what the token allows.">
      <article><small>CALLER · CREDENTIAL</small><strong>Ask a token for one Plane</strong><span>with a certificate, an SVID or a JWT</span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>AUTHORITY PLANE · ISSUE</small><strong>A token for that Plane</strong><span>its permissions there, bound to its key</span></article><i>→</i>
      <article><small>THAT PLANE · CHECK</small><strong>Allow what the token allows</strong><span>and only with the key</span></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>From the command line</b><span>Name the Platform Plane, which names the Authority Plane, the CA certificate both credentials chain to, and your certificate and its key: the CLI asks each token for the Plane a command talks to, and renews it by itself.</span></div>

```bash
permguard config set auth.client.platform_endpoint https://platform.acme.com:11443
permguard config set auth.client.platform_anchor ~/.permguard/acme-ca.pem
permguard config set credential.cert ~/.permguard/mario.pem
permguard config set credential.key ~/.permguard/mario.key
permguard authority whoami
permguard authority whoami --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>With a JWT of an issuer</b><span>A pipeline of a tenant, a workload its organisation's issuer proves: the file the issuer's agent keeps fresh, read again for every token, in place of the certificate. One credential per configuration.</span></div>

```bash
permguard authority identities create billing --type application --source corp-idp --subject pipeline/billing
permguard authority identities permissions attach billing \
  --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing \
  --permission "ledger-reader@plane/control/tenant/platform/profile/native/*"
permguard config set credential.jwt.file /run/ci/permguard.jwt
```

</div>
    </div>
    <p class="pgx-anatomy__note">In development the all-in-one's local CA, <code>tls/ca.pem</code> on its volume, is the <code>x509</code> Identity Source <code>local</code>, and two people's identities admit it: <code>…/platform/identity-pool/default/identity/administrator</code>, of type <code>administration</code>, given what <code>authority bootstrap</code> gives the first administrator, and <code>…/platform/identity-pool/default/identity/developer</code>, of type <code>application</code>, given every zone permission of the tenant <code>platform</code>; their certificates are <code>tls/administrator.pem</code> and <code>tls/developer.pem</code>. Applications use the <a :href="withBase('/data-plane/sdks')">SDKs</a>, which read the same credentials from the environment.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="identity-sources">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Identity Sources</div><h2>Who vouches for a caller.</h2></div><p>The CAs, SPIFFE trust domains and issuers of JWTs the Authority Plane trusts live in its state, each a source of one tenant, with the rules that map what it proves to a Permguard ID. A source of <code>platform</code> also has a type. Nothing is mounted and nothing restarts.</p></div>
    <div class="vp-doc pgx-anatomy">

| Kind     | What it is                                                     | What Permguard holds of it                            | At `/token`                                        |
| -------- | -------------------------------------------------------------- | ----------------------------------------------------- | -------------------------------------------------- |
| `x509`   | a private CA, or an organisation's own PKI                     | its CA certificates and their CRLs, never a key       | a certificate, over mutual TLS (`tls_client_auth`) |
| `spiffe` | a SPIFFE trust domain                                          | its bundle, from its endpoint or a fixed root         | an X.509-SVID, over mutual TLS (`tls_client_auth`) |
| `oidc`   | an issuer of JWTs, such as an organisation's identity provider | its JWKS, read from its URL or its discovery document | a JWT as a client assertion, with a DPoP proof     |

</div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>A CA</b><span>Only its certificate is sent, never its key. Without <code>map</code>, the certificate's one URI SAN is the Permguard ID; an organisation's own PKI maps the URI or the DNS name it writes instead.</span></div>

```yaml
# acme-ca.yml
name: acme-ca
kind: x509
anchor: { file: ./acme-ca.pem }
crl:
  - { url: https://pki.acme.com/acme-ca.crl }
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>An issuer of JWTs</b><span>Its issuer, the audience its JWTs name for this Authority Plane, the algorithms admitted, and the rules from a claim's value to a Permguard ID. Its JWKS is fetched and refreshed; past <code>max_age</code> without a good fetch, no token is issued under it. An issuer served under a private CA names that CA as <code>tls.anchor</code>, and the source's fetches trust it alone.</span></div>

```yaml
# corp-idp.yml
name: corp-idp
kind: oidc
issuer: https://idp.acme.com
audience: https://ap.acme.com:8443/authority/v1/token
algorithms: [ ES256, RS256 ]
map:
  - subject: "user/{name}"
    permguard: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}
  - subject: "pipeline/{name}"
    permguard: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/{name}
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Create them, and read them back</b><span>Each in the tenant <code>platform</code>, by its name, with its type: one of type <code>administration</code> vouches for any identity, a Host and a Plane included; one of type <code>application</code> only for an identity of type <code>application</code>. Every command but <code>list</code> names the type it acts on.</span></div>

```bash
permguard authority identity-sources create --file acme-ca.yml --type administration
permguard authority identity-sources create --file corp-idp.yml --type application
permguard authority identity-sources list
permguard authority identity-sources disable acme-spire --type administration
```

</div>
    </div>
    <p class="pgx-anatomy__note">A SPIFFE source, <code>kind: spiffe</code>, names its <code>trust_domain</code>, its bundle endpoint and a <code>map</code> from SPIFFE IDs to Permguard IDs. Its identifier is <code>…/platform/identity-pool/default/identity-source/acme-ca</code>, and its type never changes. A source is <code>active</code>, <code>disabled</code> or <code>retired</code>: a disabled one proves nothing, and the identities that admit it keep it, so what only it proved is refused, never proved by another source. A change that would leave no administrator proved by an <code>active</code> <code>x509</code> source is refused <code>admin_lockout</code>.</p>
  </section>

  <section class="pgx-section" id="identities">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Identities</div><h2>Who, exact or a prefix.</h2></div><p>An identity is a resource of its tenant: a Permguard ID, or a prefix of them ending with <code>/</code>, the Identity Sources it admits, its state, and the permissions attached to it, each for one destination. A person's, a workload's or an application's also has a type.</p></div>
    <div class="vp-doc pgx-anatomy">

| Identity        | Type             | Identifier or prefix                         | Sources admitted        |
| --------------- | ---------------- | -------------------------------------------- | ----------------------- |
| `mario`         | `administration` | `…/identity-pool/default/identity/mario`     | `acme-ca`               |
| `lucia`         | `application`    | `…/identity-pool/default/identity/lucia`     | `acme-ca`               |
| `billing-dp-01` | none, a Plane    | `…/platform/data-plane/billing-dp-01`        | `acme-ca`               |
| `hosts`         | none, the Hosts  | `…/platform/host/`                           | `acme-ca`, `acme-spire` |
| `orders`        | `administration` | `…/identity-pool/default/application/orders` | `acme-ca`               |

| Identity        | Destination (`resource`)    | Permissions for that destination                                                                              |
| --------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `mario`         | `…/authority-plane`         | `authority-admin@plane/authority`                                                                             |
| `mario`         | `…/control-plane/billing`   | `zone-manager@plane/control/*`, `membership-manager@plane/control/tenant/platform/*`                          |
| `lucia`         | `…/control-plane/billing`   | `ledger-manager@plane/control/tenant/platform/profile/native/*`, `ledger-pusher@` the same                    |
| `billing-dp-01` | `…/control-plane/billing`   | `data-plane-member@plane/control/tenant/platform/profile/native/zone/<zone id>/*`, the same on `plane/data/…` |
| `billing-dp-01` | `…/audit-plane/default`     | `audit-member@plane/audit/*`                                                                                  |
| `hosts`         | `…/audit-plane/default`     | `host-member@plane/audit/*`                                                                                   |
| `hosts`         | `…/inventory-plane/default` | `host-member@plane/inventory/*`                                                                               |
| `orders`        | `…/data-plane/`             | `evaluator@plane/data/tenant/platform/profile/native/zone/<zone id>/*`                                        |

</div>
    <div class="pgx-principles">
      <article><span>Longest match</span><h3>One identity applies, alone.</h3><p>The identity with the longest matching identifier or prefix decides, and must admit the source that proved the caller: identities never add up, and no shorter one is tried in its place. Among its destinations, the longest that covers the one asked applies.</p></article>
      <article><span>One destination</span><h3>A token for one Plane.</h3><p>A caller asks with <code>resource</code>; a destination its identity does not give is refused <code>invalid_target</code>. The token's <code>aud</code> is that Plane, and no other Plane accepts it.</p></article>
      <article><span>Members</span><h3>Hosts and Planes hold member permissions.</h3><p>An identity that covers a Host or a Plane takes only <code>data-plane-member</code>, <code>audit-member</code>, <code>host-member</code> and <code>key-reporter</code>. A Data Plane's own identity names one Control Plane at most.</p></article>
    </div>
    <div class="vp-doc pgx-anatomy">
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>Change them at runtime</b><span>Identities live in the Authority Plane's state, never in a file. Creating one returns the identity, never a credential: its source issued that. <code>--tenant</code> is <code>platform</code> when left out, and <code>--type</code>, <code>administration</code> or <code>application</code>, is given to every identity in a pool, never to a Host's or a Plane's, and never changes. Every change raises the revision and revokes the tokens whose permissions it changes.</span></div>

```bash
permguard authority identities create lucia --type application --source acme-ca \
  --subject permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia
permguard authority identities permissions attach lucia \
  --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing \
  --permission "ledger-manager@plane/control/tenant/platform/profile/native/*" \
  --permission "ledger-pusher@plane/control/tenant/platform/profile/native/*"
permguard authority identities explain orders \
  --resource permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
permguard authority identities export --out platform-identities.yaml
permguard authority identities apply --file platform-identities.yaml --prune --dry-run
```

</div>
      <div class="pgx-anatomy__row"><div class="pgx-anatomy__label"><b>The first administrator</b><span>Offline, every replica of the Authority Plane stopped: the bootstrap bundle, with a person proved by a certificate of an <code>x509</code> source it carries. Run again, it recovers a lost administrator.</span></div>

```bash
permguard authority bootstrap --volume /var/lib/permguard --server-config /etc/permguard/config.yml --file bootstrap.yaml
```

</div>
    </div>
    <p class="pgx-anatomy__note">A first start makes no identity and writes no credential: until <code>bootstrap</code> runs, the Authority Plane serves its discovery, keys and status lists and issues no token. A removal that would let a shorter identity give more is refused <code>assignment_widening</code> unless <code>--allow-widen</code> is given, and a change that would leave no administrator with <code>identities.write</code> is refused <code>admin_lockout</code>: <code>bootstrap</code> is the way back.</p>
  </section>

  <section class="pgx-section pgx-section--tint" id="permissions">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Permissions</div><h2>Named sets of operations.</h2></div><p>An assignment is <code>&lt;permission&gt;@&lt;selector&gt;</code>. Permissions are Permguard's catalogue, read-only, and stop at the Authority Plane: a token carries operations, never a permission.</p></div>
    <div class="vp-doc pgx-anatomy">

| Permission           | Operations                                                                                                                                                                                                      | Class    |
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
| `authority-admin`    | `identities.read`, `identities.write`, `identity-sources.read`, `identity-sources.write`, `permissions.read`, `tokens.read`, `tokens.revoke`                                                                    | platform |
| `inventory-reader`   | `inventory.read`                                                                                                                                                                                                | platform |
| `operator`           | `lifecycle.read`, `config.read`, `keys.read`, `keys.admin`, `identity.read`, `identity.admin`, `membership.read`, `membership.admin`, `streams.read`, `audit.read`, `backup.read`, `backup.manage`, `gc.manage` | platform |
| `platform-admin`     | every operation of `zone-manager`, `membership-manager`, `authority-admin`, `inventory-reader` and `operator`                                                                                                   | platform |

```bash
permguard authority permissions list
permguard authority permissions get data-plane-member
permguard authority permissions holders evaluator --tenant platform
```

</div>
    <p class="pgx-anatomy__note">An operation may stand for a permission that holds only it: <code>hosts.enroll@plane/control/*</code> is how a Host is let enroll at a Control Plane, since no permission gives exactly that. The catalogue is a versioned document of the contract, <code>contracts/permissions.json</code>, served at <code>/authority/v1/permissions</code>, so an Authority Plane that is not Permguard's writes the same <code>authorization_details</code>.</p>
  </section>

  <section class="pgx-section" id="tokens">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Tokens</div><h2>For one Plane, bound to one key.</h2></div><p>A JSON Web Token for OAuth 2.0 (RFC 9068), signed with the Authority Plane's own keys. Ten minutes for a workload, an hour for a person or the CLI, and asked again with the credential, never at an API.</p></div>
    <div class="vp-doc pgx-anatomy">

| Listener                  | Token                          | Sent as                                                      |
| ------------------------- | ------------------------------ | ------------------------------------------------------------ |
| TLS                       | `cnf.jkt`, `token_type` `DPoP` | `Authorization: DPoP <token>` and a DPoP proof per request   |
| Mutual TLS (`credential`) | `cnf.x5t#S256`, `Bearer`       | `Authorization: Bearer <token>`, beside the same certificate |

```json
{
  "sub": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
  "aud": "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
  "authorization_details": [
    {
      "type": "https://permguard.com/authorization-details/scope",
      "selector": "plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*",
      "actions": ["decision.evaluate"]
    }
  ],
  "permguard_tenant": { "id": "platform", "type": "administration" },
  "permguard_identity_source": { "name": "acme-ca", "tenant": "platform", "method": "tls_client_auth" },
  "cnf": { "x5t#S256": "Ytr0dUp1U5Ma_4qbVy4yQhYBwY3mpM4A4lbumZSfZPQ" }
}
```

</div>
    <div class="pgx-principles">
      <article><span>One audience</span><h3><code>resource</code> in, <code>aud</code> out.</h3><p>The caller names the Plane by its identifier (RFC 8707). A Plane refuses a token whose <code>aud</code> is not itself, so a token received is never replayed elsewhere.</p></article>
      <article><span>One confirmation</span><h3>The listener decides.</h3><p>A mutual TLS listener matches the certificate on the connection to <code>cnf.x5t#S256</code> (RFC 8705); a TLS listener checks a DPoP proof against <code>cnf.jkt</code> (RFC 9449). No token carries both, and none carries neither.</p></article>
      <article><span>Permissions</span><h3><code>authorization_details</code> only.</h3><p>One element per selector with its operations (RFC 9396). A Plane allows an operation only when one element holds both it and a selector that covers the resource; <code>scope</code> is never read.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint" id="tenants">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Tenants and types</div><h2>One tenant, two types, kept apart.</h2></div><p>Every person, workload and application of a tenant is an object of its identity pool, <code>…/platform/identity-pool/default/…</code>, named in its identifier, and so is every Identity Source it holds. Community has one tenant, <code>platform</code>, there from the first start; its principals are told apart by the type on their identity.</p></div>
    <div class="pgx-analogy" role="table" aria-label="The two types of a principal of the tenant platform">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">Type</span><span role="columnheader">Who has it, and what they do</span><span role="columnheader">What they see</span></div>
      <div role="row"><strong role="cell"><code>administration</code></strong><span role="cell">Whoever runs the platform: zones, identities, Identity Sources, tokens, Hosts, memberships, keys, backups, the inventory.</span><span role="cell">Every zone, and the whole infrastructure</span></div>
      <div role="row"><strong role="cell"><code>application</code></strong><span role="cell">The people and automation of the tenant's zones: only zone permissions, inside them; ledgers, policies, decisions, events, evidence, their audit.</span><span role="cell">Its own tenant's zones, never the infrastructure</span></div>
    </div>
    <div class="vp-doc pgx-anatomy">

```json
{ "permguard_tenant": { "id": "platform", "type": "application" } }
```

</div>
    <p class="pgx-anatomy__note">The token of a person, a workload or an application carries <code>permguard_tenant</code>, the tenant of its identifier and the type of its identity, and every Plane checks it at every call: a principal of type <code>application</code> reaches only resources of its own tenant, and anything else is refused <code>tenant_forbidden</code>. A Host's or a Plane's token carries no tenant, and its permissions alone decide. Only a person or a workload of type <code>administration</code> reads a suspended tenant; an application never does, whatever its type.</p>
  </section>

  <section class="pgx-section" id="dual-control">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Dual control</div><h2>A second person, where it counts.</h2></div><p>Under <code>regulated</code>, <code>operations.dual_control</code> holds every change of an Identity Source, and a moved Data Plane's <code>stopped</code> barrier, until another principal approves it.</p></div>
    <div class="pgx-discovery pgx-discovery--decision" role="img" aria-label="A change held by dual control is asked without a plan and refused plan_approvals_missing, naming the plan. Another principal, holding the change's operation, reads and approves the plan. The planner runs the same change again with the plan, which is consumed and recorded.">
      <article><small>PLANNER · ASK</small><strong>Refused, a plan named</strong><span><code>plan_approvals_missing</code></span></article><i>→</i>
      <article class="pgx-discovery__accent"><small>ANOTHER PRINCIPAL · APPROVE</small><strong>Read it, approve it</strong><span>never the planner, once each</span></article><i>→</i>
      <article><small>PLANNER · APPLY</small><strong>The same change, with <code>--plan</code></strong><span>consumed and recorded</span></article>
    </div>
    <div class="vp-doc pgx-anatomy">

```bash
permguard authority identity-sources update --file acme-ca.yml --type administration
permguard authority plans get <plan>
permguard authority plans approve <plan>
permguard authority identity-sources update --file acme-ca.yml --type administration --plan <plan>
```

</div>
  </section>

  <section class="pgx-section pgx-section--tint" id="revocation">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Revocation</div><h2>Every token, traced to its source.</h2></div><p>The Authority Plane keeps, for every token, the Identity Source, the identifier and the key behind it, so one event marks them all in its status lists.</p></div>
    <div class="pgx-analogy" role="table" aria-label="What a revocation reaches">
      <div class="pgx-analogy__head" role="row"><span role="columnheader">Event</span><span role="columnheader">What happens</span><span role="columnheader">How</span></div>
      <div role="row"><strong role="cell">Permissions changed</strong><span role="cell">The tokens of every identifier whose effective permissions it changes are revoked; new ones carry the new permissions.</span><span role="cell"><code>authority identities permissions attach</code>, <code>detach</code></span></div>
      <div role="row"><strong role="cell">Identity suspended or deleted</strong><span role="cell">Every token it had is revoked, and it gets no new one.</span><span role="cell"><code>authority identities suspend</code>, <code>delete</code></span></div>
      <div role="row"><strong role="cell">Identity Source disabled or retired</strong><span role="cell">Every token issued under it is revoked.</span><span role="cell"><code>authority identity-sources disable</code>, <code>retire</code></span></div>
      <div role="row"><strong role="cell">Certificate revoked, or a key gone</strong><span role="cell">No new token for it, nor for its key in another certificate; their tokens are revoked.</span><span role="cell">the source's CRL, bundle or JWKS</span></div>
      <div role="row"><strong role="cell">One token</strong><span role="cell">That token, at once, at every Plane's next read of the status list.</span><span role="cell"><code>authority tokens revoke</code></span></div>
      <div role="row"><strong role="cell">A Host compromised</strong><span role="cell">Its tokens are revoked, it gets no new one, and the Planes that hold its registrations refuse every key it registered.</span><span role="cell"><code>authority revocations revoke-host</code></span></div>
    </div>
    <p class="pgx-anatomy__note">Revoking a Host takes <code>tokens.revoke</code> on <code>plane/authority</code> and cannot be undone; <code>authority revocations list</code> shows the Hosts revoked and the keys denied. Over the API they are <code>POST /authority/v1/revocations/hosts</code>, with the Host's identifier, and <code>GET /authority/v1/revocations</code>. The Control, Audit and Inventory Planes read the revoked Hosts, and the Control and Audit Planes report the keys those Hosts registered (<code>keys.report</code>), which the Authority Plane then denies. An Authority Plane that starts with new state has revoked no Host: carry them from the old one with <code>authority revocations export</code> and <code>apply</code>. Every Plane reads the status lists every 30 seconds by default.</p>
    <p class="pgx-anatomy__note">A CRL denies the key of every certificate it names that the Authority Plane gave a token, however long ago, until that certificate ends; a denied key stays denied. Every CRL a source of the tenant holds counts, whichever of its sources proves the certificate, those of a source disabled or retired included; deleting a retired source removes its CRLs. So renew a certificate with a new key: when a CA revokes the old certificate at a renewal that keeps the key, the new one gets no token either.</p>
  </section>

  <section class="pgx-section" id="another-product">
    <div class="pgx-section-head"><div><div class="pgx-kicker">The contract</div><h2>Permguard's, or another product's.</h2></div><p>Every Plane and client reaches the Authority Plane through a written contract in two levels, so the one that answers may be Permguard's or one of another product.</p></div>
    <div class="pgx-principles">
      <article><span>Runtime</span><h3>What every Plane needs.</h3><p>Discovery and the OAuth metadata, <code>/token</code> with Permguard's token and DPoP, <code>/keys</code>, the status lists, the published Identity Sources and the revocations. Every Authority Plane serves it.</p></article>
      <article><span>Management</span><h3>What Admin and the CLI use.</h3><p>Identities, Identity Sources, permissions, tokens and plans. Optional: without it, discovery names where identities are managed, and the CLI and Permguard Admin send nothing.</p></article>
      <article><span>Extension</span><h3>Built on the Permguard Host.</h3><p>Another product composes the Authority Plane over backends of its own and a kind of Identity Source of its own, and nothing in Permguard or Permguard Admin changes. See the <a :href="withBase('/authority-plane/another-product')">guide</a>.</p></article>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Why it matters</div><h2>Least privilege, for machines too.</h2></div><p>What each role gets from one authority for every caller.</p></div>
    <div class="pgx-principles">
      <article><span>Developers</span><h3>A credential, and nothing else.</h3><p>The CLI and the SDKs get and renew their tokens by themselves, from a certificate, an SVID or a JWT their issuer writes. No token lives in a script.</p></article>
      <article><span>Platform &amp; IT</span><h3>Change trust without a deploy.</h3><p>Identity Sources, identities and their permissions change through the Authority Plane's API, and take effect without a file edited or a process restarted.</p></article>
      <article><span>Security &amp; CISO</span><h3>Every call, attributable and bound.</h3><p>Each caller has its own identifier and narrow permissions per Plane, Permguard keeps no secret of it, and its token is useless without its key. Every change of an identity or a source is a recorded security mutation.</p></article>
    </div>
  </section>

  <section class="pgx-section" id="faq">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Questions</div><h2>What people ask first.</h2></div><p>Straight answers.</p></div>
    <div class="pgx-faq">
      <details><summary>Does it replace my Identity Provider?</summary><p>No. Your users keep signing in where they do today, and your identity provider can be an Identity Source of kind <code>oidc</code>: the Authority Plane verifies the JWTs it issues, and keeps none of its secrets. The Authority Plane governs the callers of Permguard itself: its Hosts and Planes, your applications, and the people and tools that administer it.</p></details>
      <details><summary>Does it decide what my users may do?</summary><p>No. That is the <a :href="withBase('/data-plane')">Data Plane</a>, with your policies. The Authority Plane only says who may call Permguard, and to do what.</p></details>
      <details><summary>Where does a caller find the Authority Plane?</summary><p>At the <a :href="withBase('/platform-plane')">Platform Plane</a>, which names it, with the issuer its tokens carry. A Plane accepts only tokens of that issuer.</p></details>
      <details><summary>What if a token is copied?</summary><p>Every token is bound to its caller's key: on a mutual TLS listener the certificate on the connection must match it, on a TLS listener a DPoP proof signed with the key. A copy used without the key is refused.</p></details>
      <details><summary>What if the Authority Plane is down?</summary><p>No new token is issued; tokens already held work until they expire, and Data Planes keep deciding from the policies they hold. Run it in two replicas over one PostgreSQL database.</p></details>
      <details><summary>Can my SIEM see the refusals?</summary><p>Yes. Every refused token request and every refused token is one JSON line on standard output, with its reason. See <a :href="withBase('/authority-plane/refusals')">Refusals &amp; SIEM</a>.</p></details>
      <details><summary>Where does it run?</summary><p>On port <code>8443</code>, one per partition, used by every cluster: in the all-in-one image beside the other Planes, or on its own Host, as production recommends. See <a :href="withBase('/how-it-works/container-images')">Containers</a>.</p></details>
    </div>
  </section>

  <section class="pgx-section pgx-section--tint">
    <div class="pgx-section-head"><div><div class="pgx-kicker">Go deeper</div><h2>The ideas behind it.</h2></div><p>Each one in plain words.</p></div>
    <div class="pgx-cards pgx-cards--2">
      <a class="pgx-card" :href="withBase('/platform-plane')"><span>Plane</span><h3>Platform Plane</h3><p>Names the Authority Plane every caller asks, and the infrastructure's sources.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/authority-plane/refusals')"><span>Reference</span><h3>Refusals &amp; SIEM</h3><p>Every refusal and its code.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/data-plane/sdks')"><span>Reference</span><h3>SDKs</h3><p>Credentials and tokens from application code.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/command-line/authority')"><span>Reference</span><h3>Authority commands</h3><p>Identity Sources, identities, permissions and the first administrator.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card" :href="withBase('/authority-plane/another-product')"><span>Guide</span><h3>An Authority Plane of another product</h3><p>Backends and a kind of source of your own, on the Permguard Host.</p><b aria-hidden="true">→</b></a>
      <a class="pgx-card pgx-card--accent" :href="withBase('/control-plane')"><span>Plane</span><h3>Control Plane</h3><p>Zones, tenants and memberships.</p><b aria-hidden="true">→</b></a>
    </div>
  </section>
</main>
