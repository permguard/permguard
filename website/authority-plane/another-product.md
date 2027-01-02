---
pageClass: pg-page-concepts
title: An Authority Plane of another product
description: Build an Authority Plane of your own product on the Permguard Host, with backends of your own for its identities, Identity Sources and permissions and a kind of Identity Source of your own, so Permguard and Permguard Admin use it unchanged.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Authority Plane · Guide</div>
  <h1>An Authority Plane of your own.</h1>
  <p>Keep identities where your product keeps them, verify the credentials your product issues, and let every Permguard Plane, the command line and Permguard Admin take tokens from it, unchanged.</p>
</div>

A partition names one Authority Plane, and every Plane, client and tool reaches it through a written contract.
The Authority Plane that answers may be Permguard's or one of another product: the Platform Plane names both the same way, `platformPlane.authority` with its `identifier` and `url`, and no setting says which.

Such an Authority Plane is built as Permguard's own Planes are, on the Permguard Host.
It is the same Authority Plane, its `/token`, its checks and its contract, composed over backends your build gives for three ports, and over the kinds of Identity Source it serves, yours beside `x509`, `spiffe` and `oidc`.
Your product writes its backends and its configuration, and nothing in Permguard or Permguard Admin changes.

The reference is a test of Permguard, `crates/permguard-authority-plane-server/tests/composition.rs`, its backends, its kind and its composition in `tests/support/mod.rs` beside it: a crate apart from the Authority Plane's that brings backends of its own and a kind of its own, composes them, serves, and is asked for tokens.
Each step below is a part of it; run it with `cargo test -p permguard-authority-plane-server --test composition`.

## What it serves

| Level      | What an Authority Plane exposes                                                                                                                | Who needs it                            |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| Runtime    | discovery and the OAuth metadata; `/token` with Permguard's token: `aud` per destination, `authorization_details`, `cnf.jkt` or `cnf.x5t#S256` | every Plane and client                  |
| Runtime    | `/keys`, the status lists, the published Identity Sources                                                                                      | every Plane and Host                    |
| Runtime    | `/revocations`, `…/keys`, `…/hosts`                                                                                                            | the Control, Audit and Inventory Planes |
| Management | identities, Identity Sources, permissions, tokens, plans                                                                                       | Permguard Admin and the CLI; optional   |

Composed on the Permguard Host, your Authority Plane serves both levels as Permguard's does, from your backends.
`/token` admits a credential only through a source its identity admits, whichever Authority Plane answers: tenant containment, the longest match, one destination per token and the token's form are the contract too, never a choice of the implementation.

## 1. A crate of your own

Your product's crate depends on the Authority Plane and the server kit, and on nothing of Permguard it would change:

| Crate                              | What your crate takes from it                                                                   |
| ---------------------------------- | ----------------------------------------------------------------------------------------------- |
| `permguard-authority-plane`        | the three ports and `Backends`, the `IdentitySourceKind` trait, `Identity` and `IdentitySource` |
| `permguard-authority-plane-server` | `module_with(Backends)`, the Authority Plane as a module of the Permguard Host                  |
| `permguard-authority-contract`     | the runtime contract's types, and Permguard's permission catalogue                              |
| `permguard-server`                 | `PlaneServer`, which serves a module with its listeners, trail, health, readiness and metrics   |
| `permguard-core`                   | identifiers, tenants and the credential presented at `/token`                                   |
| `permguard-host-core`              | a certificate chain checked against an anchor                                                   |

## 2. Backends for the three ports

The Authority Plane reads and writes its governed state through three ports, public traits of `permguard-authority-plane`:

| Port                     | What it holds                                                           | Its methods                                                                                                                     |
| ------------------------ | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| `IdentityDirectory`      | the identities, each whole with its assignments                         | `revision`, `tenant_revision`, `all`, `of_tenant`, `get`, `covering`, `change`, `past_one_change`, `operation`, `remove_tenant` |
| `IdentitySourceRegistry` | the Identity Sources, with their settings and the material they fetched | `revision`, `tenant_revision`, `all`, `of_tenant`, `get`, `change`, `past_one_change`, `operation`, `remove_tenant`             |
| `PermissionCatalog`      | the permission catalogue, read-only                                     | `version`, `permissions`, `permission`                                                                                          |

The tokens, the status lists, the revocations and the plans stay in the Authority Plane's own store, whatever your backends.

```rust
use permguard_authority_contract::permissions::{Permission, catalog};
use permguard_authority_plane::ports::{BackendError, PermissionCatalog};

/// Permguard's permission catalogue, read-only, as the contract's document holds it.
struct Catalog;

impl PermissionCatalog for Catalog {
    fn version(&self) -> Result<String, BackendError> {
        Ok(catalog().version.clone())
    }

    fn permissions(&self) -> Result<Vec<Permission>, BackendError> {
        Ok(catalog().permissions.clone())
    }

    fn permission(&self, name: &str) -> Result<Option<Permission>, BackendError> {
        Ok(catalog().permissions.iter().find(|p| p.name == name).cloned())
    }
}
```

A directory and a registry follow the same rules, which the test's in-memory `Memory` keeps:

| Rule                  | What it means                                                                                                                                                                                                              |
| --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| One revision          | every read answers at one revision; `revision` is the whole state's, `tenant_revision` each tenant's                                                                                                                       |
| Every change, checked | `change` writes and removes in one change what the Authority Plane already checked, and raises the revision and the revision of every tenant it touches                                                                    |
| Refused whole         | `past_one_change` answers what a change weighs when your store would not write it at once, none when it bounds no change: the Authority Plane refuses it before anything is written, and an export it could not apply back |
| Retried once          | `change` records the revision its `Applying` operation produced, and `operation` answers it, so a retry after a timeout applies once                                                                                       |
| The longest match     | `covering(identifier)` answers every identity whose identifier or prefix covers it; the Authority Plane picks the longest                                                                                                  |
| A tenant deleted      | `remove_tenant` removes what the tenant held, once its deletion reaches the Authority Plane                                                                                                                                |
| Changed elsewhere     | a backend whose state changes outside the Authority Plane needs a change feed that raises the revision and revokes the tokens a change narrows: Community offers none                                                      |

The permission catalogue is Permguard's, `contracts/permissions.json`, a versioned document of the contract: a catalogue of your own still writes `authorization_details` every Plane reads.
Every assignment is read against the catalogue your backend serves, when it is attached or applied, when a change is checked and at `/token`: a permission it adds, a set of registered operations, resolves into those operations, and one it does not hold is `permission_unknown`.
The test's catalogue adds `ledger-browser`, `catalog.read`, and the token it issues toward a Control Plane carries what that permission gives.

## 3. A kind of Identity Source

A kind verifies a credential into a subject; the Authority Plane maps the subject to a Permguard ID by the source's rules, finds the identity of the longest match, checks that it admits the source, and issues the token as for any kind.

| Method            | What it answers                                                                                                                                          |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kind`            | its name, `[a-z0-9-]`, which a source's `kind` names and discovery declares                                                                              |
| `settings_schema` | the JSON Schema (2020-12) of a source's settings, which discovery declares and Permguard Admin draws its form from                                       |
| `methods`         | the client authentications its credentials come in by at `/token`, `tls_client_auth` or `private_key_jwt`, as the metadata lists them                    |
| `rule_forms`      | the forms of subject its credentials prove, `Spiffe`, `Uri`, `Dns` or `Subject`, and so the rules a source of it maps by; a rule of another is refused   |
| `client_id`       | what a `client_id` sent beside its credential names: `PermguardId`, the Permguard ID its subject maps to, or `Verified`, a name its `verify` holds       |
| `roots`           | the roots a token it proved records, by their SHA-256 or a key's thumbprint, so a root taken out revokes it; `None` for credentials chained to no root   |
| `terms`           | what a source of it holds beside its CA certificates that no other source may, `<setting>:<value>`, such as an issuer with its audience                  |
| `anchors`         | the CA certificates, DER, a credential of a source chains to: no other source holds one, nor a source of another tenant a CA of their chain             |
| `check`           | refuses settings the schema cannot, before they are written, naming what is wrong and never a secret                                                     |
| `reads`           | whether a credential presented at `/token` is of the form it verifies                                                                                    |
| `names`           | whether a credential names a source before it is verified, as a JWT's `iss` names its issuer's; every source of the kind unless the kind says otherwise  |
| `precheck`        | the slow part, once a request, before the token's transaction                                                                                            |
| `verify`          | in the token's transaction, under the state read there: the subjects the credential proves, never a Permguard ID; a source not `active` verifies nothing |

The test's kind, `example`, trusts the CA of an issuer named in a source's settings, and proves a client `example:<name>` that shows a certificate the CA signed for `example://idp/<name>`:

```rust
use std::collections::BTreeSet;

use permguard_authority_contract::published::RuleForm;
use permguard_authority_plane::identity_sources::{
    ClientId, IdentitySource, IdentitySourceKind, Settings, SourceState, Subject, Verified,
};
use permguard_core::extension::{CertificateProof, Presented, Unproved};

impl IdentitySourceKind for Example {
    fn kind(&self) -> &'static str {
        "example"
    }

    fn settings_schema(&self) -> &serde_json::Value {
        &self.schema // { "type": "object", "properties": { "issuer": …, "map": … }, "required": ["issuer"] }
    }

    fn methods(&self) -> &'static [&'static str] {
        &["tls_client_auth"]
    }

    fn rule_forms(&self) -> &'static [RuleForm] {
        &[RuleForm::Uri]
    }

    fn client_id(&self) -> ClientId {
        ClientId::Verified // `example:<name>`, which `verify` holds the certificate to
    }

    fn roots(&self, _source: &IdentitySource) -> Option<BTreeSet<String>> {
        Some(BTreeSet::from([permguard_host_core::x509::sha256_hex(&self.anchor)])) // the root its tokens record
    }

    fn terms(&self, _source: &IdentitySource) -> Vec<String> {
        Vec::new() // its sources hold nothing but their issuer and rules
    }

    fn anchors(&self, _source: &IdentitySource) -> Vec<Vec<u8>> {
        Vec::new() // its CA is the kind's, not a source's
    }

    fn check(&self, settings: &Settings) -> Result<(), String> {
        match settings.get("issuer") {
            Some(serde_json::Value::String(issuer)) if issuer.starts_with("https://") => Ok(()),
            _ => Err("an `example` source names its `issuer`, an https URL".to_owned()),
        }
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        credential.client_id.starts_with("example:") && !credential.chain.is_empty()
    }

    fn precheck(&self, _credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
        Ok(())
    }

    fn verify(&self, source: &IdentitySource, credential: &Presented<'_>, now: u64) -> Result<Verified, Unproved> {
        if source.state != SourceState::Active {
            return Err(Unproved::InvalidClient);
        }
        let name = credential.client_id.strip_prefix("example:").ok_or(Unproved::InvalidClient)?;
        let subject = format!("example://idp/{name}");
        let named = permguard_host_core::x509::verify_named(credential.chain, std::slice::from_ref(&self.anchor), None, now)
            .map_err(|_| Unproved::InvalidClient)?;
        if !named.uris.contains(&subject) {
            return Err(Unproved::InvalidClient);
        }
        let proof = named.proof();
        Ok(Verified {
            method: "tls_client_auth",
            subjects: vec![Subject { form: RuleForm::Uri, value: subject }],
            certificate: Some(CertificateProof {
                thumbprint: proof.certificate,
                key: proof.key,
                anchor: proof.anchor,
                serial: proof.serial,
            }),
            not_after: Some(proof.not_after),
            asserted: None,
        })
    }
}
```

A credential that comes over mutual TLS names the certificate the handshake proved, `certificate`, so the token is bound to it, `cnf.x5t#S256`, and a revocation of that certificate, its key or its anchor reaches the tokens issued on it.
`not_after` is when the credential ends: no token outlives it.
A kind whose credential is a JWT fills `asserted` with the key that signed it, its issuer, its `jti` and when it is forgotten: the Authority Plane spends the `jti` once its issuer's, whichever source admits it, as for an `oidc` source.
`verify` answers `Unproved::InvalidClient` for a credential that is not its source's, and `Unproved::Refused` with the reason the trail records for one that is and fails.
Every refusal is `invalid_client` on the wire and names no source.

## 4. Compose it on the Permguard Host

`Backends` gathers the three ports and the kinds your build serves beside Community's; `module_with` makes the Authority Plane of them, and your binary serves it as any Plane of the Permguard Host:

```rust
use std::sync::Arc;

use permguard_authority_plane::ports::Backends;
use permguard_core::{ProductIdentity, brand, build};
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

let memory = Arc::new(Memory::default());
let backends = Backends {
    identities: memory.clone(),
    identity_sources: memory,
    permissions: Arc::new(Catalog),
    kinds: vec![Arc::new(Example::named("example", issuer_ca_der))],
};
let app = PlaneServer::new(
    ProductIdentity::new(
        "example-authority-plane",
        "Example Authority Plane",
        brand::PERMGUARD_TAGLINE,
        "An Authority Plane composed of backends of its own",
        brand::PERMGUARD_ART,
    ),
    build_settings(build::VERSION),
)
.with_plane(
    permguard_authority_plane_server::module_with(backends),
    addresses_for_plane("authority").expect("the Authority Plane's addresses"),
)
.compose()
// every Host reads the Platform Plane's document, and the Authority Plane's keys, with it
.with_authority_client();
let config = app.config(path)?;
app.serve_until(&config, path, shutdown).await?;
```

A kind served twice, Community's names included, refuses the start: `the Identity Source kind \`x509\` is served twice`.
`module()` is the same Authority Plane over Permguard's own backend, its local store on a volume or on `postgresql-s3`.

## 5. Configure it and name it

Your Authority Plane is a space of the Permguard Host: its configuration is an Authority Plane's, with its listener, its credential, the Platform Plane it follows, and no identity, permission or Identity Source, which live in your backends.

```yaml
runtime:
  planes: [authority]
platform:
  url: "https://platform.acme.com:11443"
  identifier: "permguard://acme.com/global/eu-west-1/platform/platform-plane"
  anchor: /etc/permguard/credentials/chain.pem
credential:
  cert: /etc/permguard/credentials/host.pem
  key: /etc/permguard/credentials/host.key
  chain: /etc/permguard/credentials/chain.pem
authorityPlane:
  credential:
    cert: /etc/permguard/credentials/authority-plane.pem
    key: /etc/permguard/credentials/authority-plane.key
    chain: /etc/permguard/credentials/chain.pem
  public:
    http:
      addr: 0.0.0.0:8443
      public_url: "https://ap.acme.com:8443"
      tls:
        cert: /etc/permguard/credentials/authority-plane.pem
        key: /etc/permguard/credentials/authority-plane.key
```

| Where                | What to do                                                                                                                                                                 |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Its credential       | a certificate under `platform.anchor`, as every Authority Plane's: the trust root proves itself by a certificate, never by an SVID                                         |
| The Platform Plane   | `platformPlane.authority`, `{ identifier, url }`, names it; the issuer the Platform Plane publishes is its `url`, the `iss` its tokens carry                               |
| The Helm chart       | `authorityPlane.enabled: false` runs no Permguard Authority Plane, and renders the bootstrap bundle, the ConfigMap `<fullname>-bootstrap`, for yours to import             |
| The bootstrap bundle | the infrastructure's Identity Sources, the Host and Plane identities admitting only them, each Data Plane's exact identity and the first administrator: import it your way |
| The tenants          | read where Permguard's are, Community's one tenant `platform`; an identifier of a tenant they do not hold is refused, `tenant_unknown`                                     |
| The audit trail      | ships to the Audit Plane the Platform Plane names, as every space's does on the Permguard Host: every token issued and refused, every change of an identity or a source    |
| Restore              | yours: `restore reconcile` covers only an Authority Plane Permguard runs                                                                                                   |

Every other Plane follows the Platform Plane, unchanged.

## 6. Check it

Discovery, `GET /.well-known/server-configuration`, declares what your Authority Plane serves, and nothing about it is read from anywhere else:

```json
{
  "plane": "authority-plane",
  "contract": { "version": "1.0", "levels": ["runtime", "management"] },
  "identity_source_kinds": [
    { "kind": "x509", "settings_schema": { "…": "…" } },
    { "kind": "spiffe", "settings_schema": { "…": "…" } },
    { "kind": "oidc", "settings_schema": { "…": "…" } },
    { "kind": "example", "settings_schema": { "required": ["issuer"], "…": "…" } }
  ]
}
```

Permguard Admin draws a source of your kind from its schema, and `permguard authority identity-sources create` takes one as it takes any kind: its `name`, its `kind` and its settings.

At `/token` a credential of your kind proves an identity that admits your source:

```bash
curl --cert lucia.pem --key lucia.key -d grant_type=client_credentials -d client_id=example:lucia \
  https://ap.acme.com:8443/authority/v1/token
```

| Asked with                                                 | Answer                                                                                                                                                |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| lucia's certificate, her identity admitting `example-idp`  | `200`, a token: `sub` her Permguard ID, `permguard_identity_source` `example-idp` of `platform` by `tls_client_auth` with her subject, `cnf.x5t#S256` |
| mario's certificate, his identity admitting another source | `401`, `invalid_client`                                                                                                                               |
| lucia's name on mario's certificate                        | `401`, `invalid_client`                                                                                                                               |

An Authority Plane that leaves the management level out says so in discovery, `contract.levels` without `management` and `contract.managed_at` the `https` link where your identities are managed: Permguard Admin then shows each entry of its Authority Plane section as *Managed in* that link and writes nothing, and the CLI answers each management command `management_external`, naming the link, and sends nothing.

In your own CI, the external Authority Plane profile of `permguard-conformance` checks the runtime contract against your URL, with Permguard's DPoP vectors, given a credential your Authority Plane admits and an identity with one assignment toward a destination of the profile.
The command is built from Permguard's repository, and carries the vectors in itself:

```bash
cargo install --locked --git https://github.com/permguard/permguard permguard-conformance
permguard-conformance authority-plane --url https://ap.acme.com:8443 \
  --credential-cert lucia.pem --credential-key lucia.key \
  --resource permguard://acme.com/global/eu-west-1/platform/authority-plane \
  --tls-ca-file acme-ca.pem
```

| Option              | What it is                                                                                                 |
| ------------------- | ---------------------------------------------------------------------------------------------------------- |
| `--url`             | your Authority Plane's origin, `https://host[:port]`                                                       |
| `--credential-cert` | a certificate a source of your Authority Plane vouches for; `--credential-chain` for its chain             |
| `--credential-key`  | its private key, PEM                                                                                       |
| `--client-id`       | the Permguard ID it proves, when no `permguard://` URI SAN names it, as for a certificate of your own PKI  |
| `--resource`        | the destination of that identity's assignment: the profile asks a token for it                             |
| `--tls-ca-file`     | the CA your certificate is checked under, when it is not one of the system's                               |
| `--tls-server-name` | the name your certificate is checked against, when it is not the URL's host                                |

Each check prints one line, `ok` or `FAILED`, with what it found or why:

| Check                          | What it asks                                                                                                    |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------- |
| discovery, metadata            | the documents of the contract's version, the same issuer and token endpoint, the DPoP algorithms of the vectors |
| keys                           | the `tokens` and `trust` key sets, each bound by the Host identity your Authority Plane presents                |
| token, the nonce               | a proof without a nonce refused `use_dpop_nonce`, with the nonce                                                |
| token, bound to a proof        | a `DPoP` token for the destination, `cnf.jkt` the proof's key, signed by a key of `tokens`                      |
| token, bound to a certificate  | without a proof, a `Bearer` token bound to the certificate, `cnf.x5t#S256`                                      |
| token, without a `client_id`   | the certificate alone: a `DPoP` token whose `sub` is the Permguard ID it proves, the source's rules naming it   |
| token, another `client_id`     | `invalid_client` for a prefix that covers that Permguard ID and for an identifier it covers                     |
| status list, published sources | the token's status list and the published sources, verified as a Plane verifies them                            |
| revocations                    | `/revocations`, `…/hosts` and `…/keys` served, `401` without a token                                            |
| admission                      | `invalid_client` without a certificate, under another identity's name, with a client secret or a header         |
| DPoP vector `<name>`           | each vector a token request can carry, sent now, answered as the vector says                                    |

At `/token` a certificate's `client_id` is optional: when sent, it is the Permguard ID the source's rules map the certificate to, else `invalid_client`.
The profile knows that Permguard ID before it asks, from `--client-id` or the certificate's `permguard://` URI SAN, and never takes it from your Authority Plane's answer.

It exits `0` when every check passes, `1` when one fails, and `2` when it cannot run, a certificate that names no Permguard ID without `--client-id` among them.

## Go deeper

- [Authority Plane](/authority-plane): Identity Sources, identities, permissions and tokens.
- [Platform Plane](/platform-plane): where the partition names its Authority Plane and the infrastructure's sources.
- [Authority commands](/command-line/authority): what the CLI asks of the management level.
