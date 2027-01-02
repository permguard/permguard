<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Permguard

[![ci](https://github.com/permguard/permguard/actions/workflows/ci.yml/badge.svg)](https://github.com/permguard/permguard/actions/workflows/ci.yml)
[![integration](https://github.com/permguard/permguard/actions/workflows/integration.yml/badge.svg)](https://github.com/permguard/permguard/actions/workflows/integration.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/permguard/main/assets/readme/hero.png?v=2" alt="Permguard. Policy as code. Decisions as evidence. Authorization policy, versioned like code and shipped like code." width="820">
</p>

<p align="center">
  <a href="https://permguard.com"><b>Website</b></a> ·
  <a href="https://docs.permguard.com/"><b>Documentation</b></a> ·
  <a href="#five-minutes"><b>Five minutes</b></a>
</p>

**Authorization policy, versioned like code and shipped like code.**

Permguard keeps your policies in a content-addressed, Git-like ledger.
It distributes signed versions over a protocol built for it, and answers *can this subject do this to this?* either from its own Data Plane, or from **inside your process, at zero network cost**.
Every answer names the exact policies and commit that decided it, and can be kept as signed evidence.

## How it works

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/permguard/main/assets/readme/flow.png" alt="Five steps. Author: Cedar and Rego, tested offline with permguard test. Publish: content-addressed, under a signed head, with permguard apply. Mirror: the Data Plane verifies it first, over NOTP. Decide: near the workload, failing closed, with permguard check. Prove: every answer names its policies, with permguard decisions. Author once, decide close to the workload." width="820">
</p>

You write policy in a workspace, test it offline, and `apply` it like code.
The Control Plane keeps it as an immutable commit under a signed head.
Every Data Plane mirrors it, verifies the head before using it, and decides next to the workload.
When nothing permits, the answer is deny, and every answer leaves evidence you can verify later.

## One Server, independent planes

```text
one of each per partition: every Host and client starts at the Platform Plane
  Platform Plane     11443   names the three below, read only, without a token
  Authority Plane     8443   a certificate, an SVID or a JWT of an issuer in, a token for one destination out
  Audit Plane         9443   every Host ships its trails here, read by tenant
  Inventory Plane    10443   every Host reports what it runs, read by administrators

any number, each with a name
  Control Plane       6443   zones, ledgers, signed heads, NOTP, the decisions its Data Planes ship
  Data Plane          7443   mirror, verify, compile, evaluate, record decisions

every Host: 5443 discovery and health · 5444 Operations API (admin) · 5445 Peer API (peer)
  space host          its identity and operations keys, its own audit trail
  space <plane_id>    one per Plane it runs: keys, streams, audit trails, memberships
```

A **Permguard Server** is one process with exactly one **Host** and the **Planes** it runs, each in a **space** of its own.
The Host owns trust and operations: identity, authorization, keys and secrets, audit, membership, streams, storage and lifecycle.
A Plane owns one business domain, and asks the Host to sign, audit, stream and store for it, in its own space, instead of building its own key manager, audit trail or persistence path.

| Kind            |    Port | What it does                                                                                              |
| --------------- | ------: | --------------------------------------------------------------------------------------------------------- |
| Server Host     |  `5443` | discovery, health, readiness, version and metrics                                                         |
| Operations API  |  `5444` | `admin`: operators, on a private network; keys, memberships and grants, audit, backups, holds             |
| Peer API        |  `5445` | `peer`: other Hosts; enrollment, key registration, joins, task sessions, `audit.ship`, `inventory.report` |
| Platform Plane  | `11443` | names the partition's Authority, Audit and Inventory Plane, read only                                     |
| Authority Plane |  `8443` | Identity Sources, identities, permissions, and the tokens every Plane verifies                            |
| Audit Plane     |  `9443` | the trails of every Host and space of the partition, kept, verified and read by tenant                    |
| Inventory Plane | `10443` | what every Host runs, by region, cluster, Host and space; advisory only                                   |
| Control Plane   |  `6443` | zones, ledgers, signed heads, NOTP, tenant fences, decision and event stores                              |
| Data Plane      |  `7443` | mirror, verify, compile, evaluate, record decisions                                                       |

The kind owns the port.
HTTP and gRPC share it, the Platform Plane serving HTTP alone, and TLS changes the scheme, never the number.
Run every Plane in one process, or split them so that each Host serves the Planes you choose and owns its own volume.
A Host whose spaces open every connection themselves, as a Data Plane's do, needs no Peer API.

<details>
<summary><b>What the Host owns, and why it matters</b></summary>

- **Identity.** A stable `host_id`, named `permguard://<org>/<partition>/<region>/platform/host/<host_id>`, with proof of possession, succession and rotation, kept in signed key rings.
- **Spaces.** Every Plane runs in its own space, `spaces/<plane_id>/` on the volume: two Planes never share keys, streams or audit trails, even two of one kind.
- **Authorization.** Every call decides by the caller's token for this destination: its `authorization_details`, operations on a selector; absence of an allow is deny.
- **Keys and secrets.** Rings per purpose, published ahead of use, rotated and retained; custody in files, an HSM or a KMS.
- **Audit.** Trails per class and resource, hash-chained, with signed checkpoints, kept until the partition's Audit Plane acknowledges them.
- **Membership.** A Data Plane follows the one Control Plane its configuration names: its Host enrolls there, its space registers its keys, and it joins at start inside a grant, with its own token.
  A membership covers one tree, so a Data Plane that mirrors policies (`policy.mirror`, `plane/control/…`) and ships decisions (`decisions.ship`, `plane/data/…`) holds two.
- **Streams.** Decisions and events leave as signed, ordered batches with acknowledgements, retention and recovery.
- **Storage and lifecycle.** Files are the canonical backend, with one writer per volume, fsync ordering, application-consistent backup and offline restore; the Control, Authority, Audit and Inventory Planes also run on PostgreSQL and S3 (`postgresql-s3`).
- **Assurance.** A deployment declares `development`, `production` or `regulated`, and publishes every relaxation it takes.

The all-in-one mirrors its own Control Plane in-process, and ships its Data Plane's decisions and events to it the same way, verified under its own `data.attest` ring, so the Control Plane's reads answer what it decided.

</details>

### Who may call it: the Authority Plane

Every caller is named by an identifier, a Permguard ID, `permguard://<org>/<partition>/<region>/<tenant>/<kind>[/<name>]`: a Plane or a Host of the tenant `platform`, such as `…/platform/control-plane/<name>`, `…/platform/data-plane/<name>` or `…/platform/host/<host_id>`.
A singleton, such as `…/platform/platform-plane` or `…/platform/authority-plane`, is never named; every other Plane and Host always is, by a UUID v7 or a chosen name, `default` for the Planes the shipped configurations run.
A person, a workload or an application is an object of its tenant's identity pool `default`: `…/<tenant>/identity-pool/default/identity/<name>`, `…/workload/<name>` or `…/application/<name>`.
It proves who it is at `POST /authority/v1/token` with what its own source issued it: a certificate, an X.509-SVID, or a JWT of an issuer presented as a client assertion with a DPoP proof.
The Identity Sources that vouch for callers, CAs (`x509`), SPIFFE trust domains (`spiffe`) and issuers of JWTs (`oidc`), each of one tenant with the rules that map what it proves to a Permguard ID, and in `platform` of one type, are managed at runtime with `permguard authority identity-sources`.

Who a caller is, and what it may do, is its identity, kept by the Authority Plane and managed at runtime with `permguard authority identities`: a Permguard ID or a prefix of them, the Identity Sources it admits, and the permissions of Permguard's read-only catalogue attached to it, each on a selector, for each destination it may ask a token for; the longest match applies alone.
A token is for one destination, `aud`, and carries that destination's operations only; every token is bound to its caller's key, by its certificate on a mutual TLS listener or by a DPoP proof on a TLS one.
Permguard keeps no secret of any identity, and no first start makes one: in `production` a token obtained with a JWT holds no administrative operation, which only a certificate or an SVID reaches.
Every Plane checks the token itself, offline, against the keys and the status lists the Authority Plane publishes, so a revoked token reaches every Plane at its next refresh of those lists.

One tenant exists from the first start, `platform`, and `--tenant` names it when left out; another tenant is named by an Account ID, 16 digits.
Each person, workload and application of `platform` carries a `type` on its identity's record: `administration`, whoever runs the platform, or `application`, whose principals work only inside the tenant's zones.
Every zone belongs to one tenant, `platform` unless created under another, and a selector names a Plane, a tenant, then on the Control and Data Planes the resource profile `native` and a zone: `plane/control/tenant/platform/profile/native/zone/<zone id>/*`.
The development Authority Plane registers the volume's CA, `tls/ca.pem`, as the `x509` Identity Source `local` of type `administration`, the infrastructure's source under `autogenerate`, and makes two people's identities that admit it: `…/platform/identity-pool/default/identity/administrator`, of type `administration`, given what `authority bootstrap` gives, `authority-admin@plane/authority`, and `…/platform/identity-pool/default/identity/developer`, of type `application`, given every zone permission of `platform`.
It also makes the identities every Host and Plane of the development partition needs at the Authority, Audit and Inventory Planes, with their permissions, so a development start takes no step of its own.
A production Authority Plane starts with none of this: its first administrator comes from `permguard authority bootstrap --file <bundle>`, offline, a person proved by a certificate.

## Where decisions run

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/permguard/main/assets/readme/where.png" alt="Three places to decide. The Permguard Data Plane, as a sidecar or remote service over HTTP and gRPC, the secure default. Your own data plane, embedded or at the edge, consuming the same signed ledger over NOTP and verifying it before use. Offline in the CLI, with permguard test and no server. One signed ledger, the same engines, the same answer." width="820">
</p>

**Bring your own data plane.**
The objects are self-describing and the engines are a library.
Run Permguard's Data Plane, or pull the ledger and evaluate **in your own process**: no PDP hop, no network on the decision path, the same manifest, the same engines, the same answer.
`permguard test` is that path in the CLI: it decides a workspace off disk, before anything is pushed anywhere.

## Why this is not another policy server

**Policy is a repository, not a blob.**
`init`, `validate`, `plan`, `apply`, `pull`, `history`: a workspace on disk, with commits, trees and blobs, all content-addressed.
A decision does not cite "the policy that was live"; it cites the **exact commit** and the **identity of the policy** that decided, and those identities survive a rename.
You can check out the state a decision was made against, months later, and ask the question again.

**One question, many engines.**
A ledger holds **partitions**, Cedar here and Rego there, and a **profile** says which of them answer.
`admin` consults the org chart *and* the guardrails; `pipeline` consults the rules for machines and loads nothing else.
An explicit deny from any partition beats a permit from another, so "who is entitled" and "is it safe right now" can be written by different people, in different languages, and still compose.

**NOTP, not "an API".**
Policy distribution is content-addressed transfer with negotiation: send what the other side is missing, and nothing else, over HTTP or gRPC, with a **signed head** at the end of it.
A Data Plane refuses a ledger whose head it cannot verify, and refuses one whose engine range it is outside.
An engine interpreting the same policies differently is a silent authorization bypass, not a compatibility note.

**Decisions are evidence.**
Every decision can be recorded with the commit, the policy identity, the reason, and **keyed commitments** over what the caller supplied: proof of the inputs without keeping them.
The record is durable on the plane's volume before the answer is given, shipped to the Control Plane as signed, hash-chained batches, and verifiable afterwards by somebody who does not trust the plane that wrote it.
A caller can also ask for the response itself to be signed.

**An interface Permguard owns.**
`permguard.api.pdp.native.v1` is Permguard's native policy decision interface, designed for profile-based decisions evaluated across one or more heterogeneous policy partitions.
It is not an implementation of, nor a compatibility claim for, anybody else's authorization API.
The shape will look familiar, a subject, an action, a resource and a context in, a decision and a reason out, because that is the obvious shape for the question.
What owning it buys is that the parts nobody else specifies are specified *here*, in [`crates/permguard-language-core/src/request.rs`](crates/permguard-language-core/src/request.rs), and can change when Permguard needs them to.

### Supported policy languages

| Language                                                     | Runtime                        | Decides from                          | Status       |
| ------------------------------------------------------------ | ------------------------------ | ------------------------------------- | ------------ |
| [Cedar](https://www.cedarpolicy.com)                         | `cedar` (`cedar-policy` 4.x)   | the request                           | stable       |
| [Rego](https://www.openpolicyagent.org/docs/policy-language) | `rego` (`regorus`)             | the request                           | stable       |
| [Dogwood](https://github.com/dogwood-policy/dogwood)         | `dogwood` (`dogwood-language`) | the request **and** a durable history | experimental |

A language is a **build**, not a deployment action: all three are compiled in.
What a deployment chooses is whether a ledger naming a runtime will be *served*, and the experimental one is gated.

<details>
<summary><b>Experimental: Dogwood, and deciding from what has happened</b></summary>

Cedar and Rego answer *may this subject do this to this?* from the request in front of them.
[Dogwood](https://github.com/dogwood-policy/dogwood) is Cedar plus **history**: a policy may ask what has happened recently, with `formerly`, `since` and aggregations over a window, as well as what is being asked now.

```cedar
@id("read_only_after_login")
permit (principal, action == Drupe::Action::"Read", resource)
when temporal {
  formerly within 1h Drupe::Action::"Login"::response{ input.user: context.input.user }
};
```

Answering that takes a durable history, so Dogwood is served through a second interface, `permguard.api.pdp.temporal.v1alpha1`.
An occurrence is recorded into a hash-chained journal, made durable, observed, and only then decided against.
Upstream supplies the language, its lowering to Cedar, validation and the per-request authorizer, and is explicit that its included interpreter is a **reference** implementation rather than a production one.
Permguard supplies what a deployment needs around it: the policy lifecycle, multi-tenancy, a durable and bounded event history, provenance, replication, limits and operational safety.

It is **experimental**, and gated by two switches that must both be set:

```yaml
experimental:
  dogwood:
    enabled: "true"        # this deployment accepts a contract that is not yet stable

dataPlane:
  events:
    enabled: "true"        # this plane keeps a durable event history, on the Host's stream
```

Setting one and not the other refuses to start, by name.
`v1alpha1` is honest: the wire and replication shapes may still change, and the switch is what makes accepting that a decision rather than a default that moved.

Working configurations ship as `config.local-experimental-tls.yml` beside the all-in-one, every Plane over TLS with its credential, and as `config.local-experimental.yml` beside the Control Plane and Data Plane crates.
[`examples/dogwood-session-access`](examples/dogwood-session-access) is a whole ledger: schemas, policies, and a test that asserts the verdicts its README claims.
The contract is documented under [Temporal Authorization](https://docs.permguard.com/how-it-works/temporal-authorization).

</details>

## Install

```sh
brew trust permguard/tap      # once: Homebrew 7 loads casks only from trusted taps
brew install permguard/tap/permguard-cli
permguard --help
```

<details>
<summary>From this checkout instead</summary>

```sh
cargo install --path crates/permguard-cli --bin permguard --force
export PATH="$HOME/.cargo/bin:$PATH"
```

It needs Rust `1.97`+, `cargo`, and `task` or `make`.
Docker Compose runs the observability lab, `jq` the JSON examples, and `k6` only the load tests.

</details>

<details>
<summary>Verify a release before running it</summary>

Every archive, package and image of a release carries SLSA Build L3 provenance from one builder, the reusable workflow `.github/workflows/release-build.yml`.
A release is published only after the provenance of every file names that builder and the tagged commit as the source; images are verified the same way as soon as they are pushed.
Check a download against the same policy, naming the commit the tag pointed at when it was released (`provenance-files.txt` in the release names it): a tag can be moved, a commit digest cannot.

```sh
gh attestation verify permguard_cli_Linux_x86_64.tar.gz \
  --repo permguard/permguard \
  --signer-workflow permguard/permguard/.github/workflows/release-build.yml \
  --source-ref refs/tags/v<version> \
  --source-digest <commit> \
  --deny-self-hosted-runners
gh attestation verify oci://ghcr.io/permguard/permguard/data-plane:<version> \
  --repo permguard/permguard \
  --signer-workflow permguard/permguard/.github/workflows/release-build.yml \
  --source-ref refs/tags/v<version> \
  --source-digest <commit> \
  --deny-self-hosted-runners
```

Releases up to `0.1.6` were attested by `release-pipeline.yml`; name that file as `--signer-workflow` to verify them.
`provenance-files.txt` and `provenance-images.txt` in the release list the builder and source of every artifact.
`reproducibility.txt` holds the verdict of an independent rebuild of the Linux and Windows binaries; a release claims to be reproducible only when it ends with `reproducible: yes`.
`evidence-manifest.json` pins every file of the release by its SHA-256 to the tagged commit and says whether the exit gate's evidence is complete: the benchmark, the serving gate, both drills, the release fuzz budget, the traceability report, the reproducibility verdict, the provenance and the SBOMs.
It is attested by `release-pipeline.yml`; `scripts/verify-evidence.sh <directory> permguard/permguard v<version>` checks that build attestation for that tag and for the commit the manifest names, hashes every file again and fails on anything missing, changed, unnamed or incomplete.
For container images, see [ops/container-verification.md](ops/container-verification.md).

</details>

## Ask a Server what it hosts

Nothing is agreed out of band.
A client is handed **one Server Host URL** and reads the rest off it: which planes are present, where to push policy, where to ask for a decision, which keys sign what, and what each interface offers.
All the endpoints below are up after `task run-as-tls:all`, the first command of [Five minutes](#five-minutes), and answer under the development volume's CA, `.volume/all-in-one-tls/tls/ca.pem`; `permguard --tls-ca-file .volume/all-in-one-tls/tls/ca.pem discover https://localhost:5443` walks the same chain for you.

| Document                                                           | Question it answers                               |
| ------------------------------------------------------------------ | ------------------------------------------------- |
| `/.well-known/server-configuration` on the Server Host (`:5443`)   | which Host, in which state, hosting which planes  |
| `/.well-known/permguard-platform` on the Platform Plane (`:11443`) | which Authority, Audit and Inventory Plane, where |
| `/.well-known/server-configuration` on a plane (`:6443`, `:7443`)  | who is this plane, what keys, which interfaces    |
| `/.well-known/permguard-pdp-v1-configuration`                      | what `permguard.api.pdp.native.v1` offers here    |

Every plane document but the Platform Plane's answers over gRPC as well, the same JSON: the Server Host's registry names each plane's `grpc_endpoint` beside its document, so a client that speaks one transport alone finds every plane, and `permguard discover` follows a plane served over gRPC alone.

### The Server Host: which planes this process hosts

```sh
curl -s --cacert .volume/all-in-one-tls/tls/ca.pem https://localhost:5443/.well-known/server-configuration | jq
```

```json
{
  "host_id": "01a28361-0f90-7a06-b0eb-709cd7013c42",
  "state": "serving",
  "planes": {
    "control-plane": {
      "state": "serving",
      "server_configuration": "https://localhost:6443/.well-known/server-configuration",
      "grpc_endpoint": "https://localhost:6443"
    },
    "data-plane": {
      "state": "serving",
      "server_configuration": "https://localhost:7443/.well-known/server-configuration",
      "grpc_endpoint": "https://localhost:7443"
    }
  },
  "assurance": {
    "profile": "development",
    "enforcement": "local",
    "added_controls": [],
    "relaxations": ["authz.public", "authz.public_write", "custody.plaintext", "grpc.transport_parity_partial"]
  },
  "jwks_uri": "https://127.0.0.1:5444/host/v1/keys/host.operations"
}
```

`planes` names the Authority, Audit and Inventory Planes the same way; the document also lists every listener with its class and what it demands of its clients, whether the Host serves peer sessions, and its storage qualification, left out here for brevity.
`assurance` is the part a reviewer reads first: the profile this deployment runs under, and every relaxation it takes, published rather than implied.
`authz.public` is the development configuration's `host.authz.public`: anybody without a credential may read and write ledgers and push policies (`catalog.read`, `catalog.write`, `policy.push`, `evidence.read` on `plane/control/*`) and ask for decisions (`decision.evaluate` on `plane/data/*`); a production configuration declares none.

### The Platform Plane: which shared Planes the partition uses

```sh
curl -s --cacert .volume/all-in-one-tls/tls/ca.pem https://localhost:11443/.well-known/permguard-platform | jq
```

```json
{
  "version": 1,
  "platform": "permguard://cluster.local/global/local-region/platform/platform-plane",
  "org": "cluster.local",
  "partition": "global",
  "authority": { "identifier": "permguard://cluster.local/global/local-region/platform/authority-plane", "url": "https://localhost:8443", "issuer": "https://localhost:8443" },
  "audit": { "identifier": "permguard://cluster.local/global/local-region/platform/audit-plane/default", "peer": "https://audit-plane.localhost:5445", "url": "https://audit-plane.localhost:9443", "history": [] },
  "inventory": { "identifier": "permguard://cluster.local/global/local-region/platform/inventory-plane/default", "peer": "https://inventory-plane.localhost:5445", "url": "https://inventory-plane.localhost:10443", "history": [] },
  "digest": "sha256:…"
}
```

It is the one place that names the partition's Authority, Audit and Inventory Plane, from its own configuration; no Host and no client names them anywhere else.
It is served without a token and proves who it is by its certificate, whose URI SAN is its identifier: every Host checks it under `platform.anchor`, and the CLI under `auth.client.platform_anchor`, before it trusts a word.
`peer` is where Hosts ship and report, `url` where readers read; `permguard platform show` prints the same.
A name under `localhost`, `audit-plane.localhost` here, is dialled where the system's resolver puts it, and on `127.0.0.1`, then `::1`, on a system that has no address for it (RFC 6761); the server's certificate is still checked against the name.

### The Control Plane: where policy is published

```sh
curl -s --cacert .volume/all-in-one-tls/tls/ca.pem https://localhost:6443/.well-known/server-configuration | jq
```

```json
{
  "plane": "control-plane",
  "state": "serving",
  "transports": { "http": true, "grpc": true },
  "jwks_uri": "https://localhost:6443/control-plane/v1/keys",
  "notp": {
    "media_type": "application/vnd.permguard.notp.v1+cbor",
    "compression": "deflate",
    "ref_endpoint": "https://localhost:6443/notp/v1/zones/{zone}/ledgers/{ledger}/refs/{ref}",
    "push_negotiation_endpoint": "https://localhost:6443/notp/v1/zones/{zone}/ledgers/{ledger}/push/negotiate",
    "push_commit_endpoint": "https://localhost:6443/notp/v1/zones/{zone}/ledgers/{ledger}/push/commit",
    "pull_negotiation_endpoint": "https://localhost:6443/notp/v1/zones/{zone}/ledgers/{ledger}/pull/negotiate",
    "object_upload_endpoint": "https://localhost:6443/notp/v1/zones/{zone}/ledgers/{ledger}/objects",
    "object_fetch_endpoint": "https://localhost:6443/notp/v1/zones/{zone}/ledgers/{ledger}/objects/fetch"
  },
  "zones_endpoint": "https://localhost:6443/catalog/v1/zones",
  "ledgers_endpoint": "https://localhost:6443/catalog/v1/zones/{zone}/ledgers",
  "streams_endpoint": "https://localhost:6443/streams/v1",
  "memberships": {
    "coordinator": [
      { "kind": "control", "tasks": ["policy.mirror", "decisions.ship", "events.ship", "events.import"] }
    ]
  },
  "interfaces": {
    "permguard.api.decisions.native.v1": {
      "configuration": "https://localhost:6443/.well-known/permguard-decisions-native-v1-configuration",
      "stage": "v1"
    }
  }
}
```

That `notp` block is the whole distribution protocol, discovered rather than agreed in advance: the media type, the compression, and the endpoints for negotiating a push, uploading only the objects the other side is missing, committing a ref, and pulling back.
`jwks_uri` is where the keys that sign a head statement are published, which is what lets a mirror refuse a ledger it cannot verify.

### The Data Plane: where decisions are made

```sh
curl -s --cacert .volume/all-in-one-tls/tls/ca.pem https://localhost:7443/.well-known/server-configuration | jq
```

```json
{
  "plane": "data-plane",
  "state": "serving",
  "jwks_uri": "https://localhost:7443/data-plane/v1/keys",
  "streams_endpoint": "https://localhost:7443/streams/v1",
  "memberships": {
    "member": [
      { "kind": "control", "cardinality": "unique", "tasks": ["policy.mirror", "decisions.ship", "events.ship"] }
    ]
  },
  "interfaces": {
    "permguard.api.pdp.native.v1": {
      "configuration": "https://localhost:7443/.well-known/permguard-pdp-v1-configuration",
      "stage": "v1"
    }
  },
  "languages": [
    {
      "name": "cedar",
      "descriptor_digest": "sha256:…",
      "experimental": false,
      "served": true,
      "conformance": {
        "gate": "permguard.language.conformance.v1",
        "production_ready": true,
        "open": []
      }
    }
  ]
}
```

A plane says who it is, what it signs with, and **which interfaces it exposes**, each with its stage and its own configuration.
`languages` lists every runtime the build carries, whether this deployment serves it, and its conformance gate: from `production` up a runtime with an open item is not served.
Follow the link and the interface describes itself:

```sh
curl -s --cacert .volume/all-in-one-tls/tls/ca.pem https://localhost:7443/.well-known/permguard-pdp-v1-configuration | jq
```

```json
{
  "interface": "permguard.api.pdp.native.v1",
  "version": "0.1.0",
  "component": "data-plane",
  "state": "serving",
  "stage": "v1",
  "pdp": "https://localhost:7443",
  "endpoints": {
    "evaluation": "https://localhost:7443/access/v1/evaluation",
    "evaluations": "https://localhost:7443/access/v1/evaluations"
  },
  "capabilities": [
    "urn:permguard:pdp:v1:store-in-payload",
    "urn:permguard:pdp:v1:profile-selection",
    "urn:permguard:pdp:v1:partition-inputs",
    "urn:permguard:pdp:v1:principal",
    "urn:permguard:pdp:v1:structured-reasons",
    "urn:permguard:pdp:v1:boxcarring",
    "urn:permguard:pdp:v1:signed-response"
  ],
  "store_scope": { "in": "payload", "zone": "required", "ledger": "required", "profile": "optional" },
  "limits": { "max_evaluations": 64 },
  "response_signing": { "state": "optional", "validity_seconds": 300, "clock_skew_seconds": 30 }
}
```

`endpoints` are the routes actually mounted: they come from the same constants the router does, so the document cannot advertise a path the plane does not answer.
`store_scope` states what a caller would otherwise have to read prose to learn: `zone` and `ledger` travel in the body, `profile` is optional.

`capabilities` are promises, so each one is implemented here, tested here, and answered identically over HTTP and gRPC.
Nothing is listed because it is planned, and nothing that is only half-true: a caller that configures itself from this document and is then refused by the same server has been lied to.

A **generic** client walks that chain: plane, then interface, then endpoints.
Permguard's own CLI does not: it is a versioned client for `permguard.api.pdp.native.v1` and links against the same constants the server mounts its routes from, so the two cannot drift.
Both arrive at the same endpoints.

Below discovery sit two more layers, in the ledger rather than on the wire: a **profile** names which partitions answer a request, and each **partition** declares the input contract a request may hand it.
The examples are about those.

A plane parses a request into many times its bytes, so the memory to provision follows the request bytes it holds in flight, not the requests alone.
`limits.body_bytes` (1 MiB) bounds one body, `limits.concurrent_requests` (256) how many are served at once, and `limits.inflight_body_bytes` (16 MiB, never less than one body) how many body bytes the requests of authenticated callers hold together: past it a request declaring its length is refused `overloaded`, and the frames of one that does not wait for room.
Callers let through and not known, as those of a token endpoint or of a public grant, never take from it: they have a share beside it, a quarter as large and never less than one body, where the frames of their bodies wait for room whatever length they declare.
On a surface that can authenticate nobody, the share is as large as the whole.
A refused request is answered at once and holds nothing: the rest of its body is read and thrown away for 5 s at most, for 64 requests at a time, and otherwise its HTTP/1.1 connection is closed after the answer and its HTTP/2 stream ended with it.
A caller nobody knows still holds one of the request slots while its body comes, until `limits.header_timeout` passes without a byte of it and until `limits.request_timeout` in any case.
A decision or event tail that waits for its next record holds a request slot while it waits: each of the two streams lets at most a quarter of `limits.concurrent_requests` wait, so half of the Control Plane's slots stay for everything else, and a wait ends 5 s before `limits.request_timeout`, at most 25 s, which discovery announces as `max_wait_ms`.
Work that waits on a disk, on S3, on PostgreSQL or on a Vault never runs on an async worker: every surface runs its store calls, the Control Plane's catalog and policy transfers included, in pools of `PERMGUARD_MAX_BLOCKING` (64) at once, and a full pool refuses at once, `overloaded` (503), as the surface's own budget does, rather than queue behind work it cannot bound; a request's PostgreSQL statements end at `limits.request_timeout` (30 s).
A server's runtime lends blocking threads for every one of those pools at once, the Data Plane's evaluation slots and a reserve of 64 besides, never fewer than 512, so a pool with a free slot never waits for a thread.
One address holds at most `limits.connections_per_peer` (512) of the connection pool, an IPv6 caller counted by its /64 and an IPv4-mapped address as the IPv4 address it carries, `limits.peer_exempt` freeing a known address or range; an HTTP/2 connection with no stream open for five minutes is closed with GOAWAY, a stream that stays open, a watch, untouched.
Provision for `inflight_body_bytes`, and the share beside it, times the parse amplification `scripts/sec/stress-payload.sh` measures, some ninety for JSON; on Linux the data plane's binaries allocate with jemalloc, whose background threads return the memory of a burst to the system once the plane is idle.

## Five minutes

### 1. A workspace is a directory

A workspace holds exactly four things: the manifest, the partition folders it declares, `.permguardignore` and `.permguard/`.
Anything else, such as a `.cedar` file beside the partitions, a `documents.cedr` inside one, or a folder nobody declared, is refused by every command until it is moved into a partition, removed, or listed in `.permguardignore`.
A policy in a folder nobody compiles is a policy nobody enforces, and the author who put it there believes otherwise.

`init` and `clone` write a `.permguardignore` for the usual neighbours (`README.md`, `/requests/`, `/tests/`, `.git/`).
It reads like `.gitignore`: a name matches at any depth, a path with a `/` in it, or starting with one, is anchored to the root and matches whole segments, and it is a starting point, not a rule.
A name entry that would hide a policy inside a declared partition, an entry that hides a declared partition whole, and a symbolic link nobody excused are refused by name: a link is never followed.
What an operating system drops on its own, a file named `.DS_Store`, `Thumbs.db` or `desktop.ini`, is never read and needs no entry; a folder with such a name is an ordinary folder.
`checkout` of another ledger refuses while the tree holds changes not applied to the one it tracks, and, on a clean tree, replaces the manifest and the partitions with the other ledger's, like `git checkout`, not like a merge.
An empty ledger is an empty workspace: `init` gives it a shape again and keeps the binding.

`examples/basics/manifest.yml` says what this ledger is, what it holds, and how it may be asked:

```yaml
runtimes:
  cedar:
    language: { name: cedar, constraint: ">=4.0.0" }
    engine:   { name: permguard, constraint: ">=0.1.0 <0.2.0" }
  rego:
    language: { name: rego, constraint: ">=1.0.0" }
    engine:   { name: permguard, constraint: ">=0.1.0 <0.2.0" }

partitions:
  cedar:
    runtime: cedar
    schema: true                                     # and every policy type-checks against it
    input: { type: permguard.cedar.entities.v1, required: false }   # what a request may hand it
  rego:
    runtime: rego
    schema: false

profiles:
  default: { type: permguard.api.pdp.native.v1, partitions: [cedar, rego] }  # both answer
  gateway: { type: permguard.api.pdp.native.v1, partitions: [rego] }         # only the machine rules
```

Beside it, the policies.
Cedar:

```cedar
@alias("document-readers")
permit (
    principal in Group::"finance",
    action == Action::"read",
    resource
);

@alias("document-owners")
permit (
    principal,
    action == Action::"write",
    resource
) when { resource.owner == principal };
```

`@alias` is a handle for people.
What a decision cites is the **identity** Permguard derives and keeps across renames, so the audit trail still names the same policy after somebody tidies the file.

And Rego, in the same ledger, answering under its own profile:

```rego
# METADATA
# custom:
#   alias: gateway-access
package gateway.access

import rego.v1

default allow := false

allow if {
    input.subject.properties.role == "admin"
    input.action.name in {"create", "update", "delete"}
}
```

### 2. Ask it, with no server anywhere

```sh
permguard -w examples/basics validate    # parses, type-checks against the schema, derives identities
permguard -w examples/basics test        # and does it decide what you meant?
```

```text
  ok    a member of the finance group may read a document                   [default] permit by document-readers, gateway-access
  ok    writing a document somebody else owns is refused                    [default] deny, nothing permitted it
  ok    the gateway profile answers with Rego alone                         [gateway] permit by gateway-access
  ok    the same request under the default profile leaves the Cedar schema  [default] not evaluated
  ok    three questions in one request, and the batch is their conjunction  [gateway] deny — read=permit(gateway-access) create=permit(gateway-access) purge=deny

  asked these sources, compiled here

5 case(s), 5 passed, 0 failed.
```

The same engines a Data Plane uses, the same routing, the same resolution, compiled from the working tree.
This is the "bring your own data plane" path, and it is also your test suite.

<details>
<summary>Run it through the Taskfile instead</summary>

```sh
task cli -- -w examples/basics validate
task cli -- -w examples/basics test
```

</details>

### 3. Now publish it and ask a real PDP

Start every Plane in one process, over TLS, each listener serving the certificate whose URI SAN is its Plane's identifier:

```sh
task run-as-tls:all     # Platform :11443, Authority :8443, Audit :9443, Inventory :10443, Control :6443, Data :7443, Host :5443 and :5444
```

Its first start writes a development volume under `.volume/all-in-one-tls/`: a local CA, `tls/ca.pem`, which the Authority Plane registers as the Identity Source `local`, and the certificates of the two people it proves, an administrator and a developer.
In another terminal, from the checkout, tell the CLI where the partition starts and which Planes it talks to, once:

```sh
v=$PWD/.volume/all-in-one-tls
id=permguard://cluster.local/global/local-region/platform
permguard config set auth.client.platform $id/platform-plane
permguard config set auth.client.platform_endpoint https://localhost:11443
permguard config set auth.client.platform_anchor $v/tls/ca.pem    # the CA the Platform and Authority Planes chain to
permguard config set tls.ca_file $v/tls/ca.pem                    # what signed every Plane's certificate
permguard config set control-plane.identifier $id/control-plane/default
permguard config set data-plane.identifier $id/data-plane/default
permguard config resolve add $id/control-plane/default https://localhost:6443
permguard config resolve add $id/data-plane/default https://localhost:7443
```

The CLI names every Plane by its identifier, never by its address: it asks each token for that identifier, and refuses a Plane whose certificate names another before it sends anything.
An address comes from a `permguard config resolve` entry, `--control-endpoint` or `--data-endpoint`, or by default from the identifier itself, `https://<org>:<the kind's port>`.
The development partition's org, `cluster.local`, is not a name your system resolves, so `platform_endpoint` and the two `resolve` entries say where its Planes listen.
The Authority, Audit and Inventory Planes are the ones the Platform Plane names, proved under `auth.client.platform_anchor`.

The administrator creates a zone, once it has attached the permission to its own identity:

```sh
permguard config set credential.cert $v/tls/administrator.pem
permguard config set credential.key $v/tls/administrator.key
permguard authority identities permissions attach administrator \
  --resource $id/control-plane/default --permission "zone-manager@plane/control/*"
permguard zones create acme              # a zone of the tenant `platform`
```

The developer, whose identity of type `application` already holds every zone permission of `platform`, does the rest:

```sh
permguard config set credential.cert $v/tls/developer.pem
permguard config set credential.key $v/tls/developer.key
permguard ledgers create main-ledger --zone acme

permguard -w examples/basics init basics --language cedar,rego   # the example ships the sources; this tracks them
permguard -w examples/basics remote add origin $id/control-plane/default
permguard -w examples/basics checkout origin/tenants/platform/profile/native/zones/acme/ledgers/main-ledger
permguard -w examples/basics plan
permguard -w examples/basics apply -m "lab policies"
```

At its first contact a remote proves its identifier and shows its Host identity, which `checkout` asks you to pin; `--accept-identity <fingerprint>` names it where no terminal can answer.
`permguard authority whoami` prints who a token names and what it carries, `permguard inspect` what each Plane proves, and `permguard platform show` which Authority, Audit and Inventory Plane the partition uses.

The Data Plane mirrors it within a round, every 15 seconds here, verifies the signed head, compiles each partition once, and serves:

```sh
permguard -w examples/basics check -f requests/permit.json
permguard -w examples/basics --data-endpoint grpcs://localhost:7443 check -f requests/permit.json
permguard -w examples/basics test --remote   # the same cases, against the plane
```

Straight at the API, on the endpoint the discovery document named, with no credential, as `authz.public` allows in development:

```sh
curl -s --cacert $v/tls/ca.pem -X POST https://localhost:7443/access/v1/evaluation \
  -H 'content-type: application/json' -H 'x-request-id: lab-1' \
  -d "$(jq '. + {zone: "acme", ledger: "main-ledger"}' examples/basics/requests/permit.json)" | jq
```

Every command above also runs as `task cli -- <arguments>`, which builds the CLI from this checkout first.

### 4. What a request looks like

```json
{
  "subject":  { "type": "User", "id": "alice" },
  "action":   { "name": "read", "properties": { "risk": "high" } },
  "resource": { "type": "Document", "id": "budget-2026" },
  "context":  { "environment": "production" },

  "partition_inputs": {
    "cedar": {
      "type": "permguard.cedar.entities.v1",
      "data": [ { "uid": { "type": "Group", "id": "finance" } } ]
    }
  }
}
```

`subject`, `action`, `resource` and `context` reach **every** partition of the profile.
`partition_inputs` reaches **one**, by the partition's own name, because an entity store is written in Cedar's shape, a Rego document in JSON, and two Cedar partitions with different schemas hold different worlds.
The **ledger** decides what each partition accepts; the `type` in the request is checked against that and never obeyed, so a caller can never pick the parser for bytes it also supplies.

An action's properties reach Rego at `input.action.properties`.
Cedar cannot carry attributes on an action at all, so Permguard projects them into `context.action`, and refuses a caller who writes that key.
One request, two readings, nothing for a caller to keep in step.

The zone and the ledger travel beside it, and so does the zone's tenant, `tenant`, `platform` when left out: a Data Plane looks the zone up among that tenant's alone.

### 5. Read the decisions back, and verify them

```sh
permguard decisions list --zone acme --ledger main-ledger
permguard decisions tail --zone acme --ledger main-ledger --follow
permguard decisions get  <decision-id> --zone acme --ledger main-ledger

# and check the chain and the signatures, with the plane's published keys
curl -s --cacert $v/tls/ca.pem https://localhost:7443/data-plane/v1/keys -o data-plane-keys.json
permguard decisions list --zone acme --ledger main-ledger --verify --keys data-plane-keys.json
```

They are read at the Control Plane, which received them from the Data Plane over `decisions.ship`.
A zone of a tenant other than `platform` is read with `--tenant` beside `--zone`, as `check` asks it: only that tenant's decisions are read.

The `decision id` a caller gets back is the one the record carries: an answer and its evidence are joined by an identifier, not by a timestamp and a guess.
Each line also names the data plane that answered, its member id and its name, resolved by the Control Plane from the Host id the record carries; the record itself is untouched, so what the data plane signed is what a reader verifies.

A record's subject is a pseudonym, made at the data plane under its zone's `audit.pseudonym` key, and its inputs are commitments under its ledger's key.
The marker that governs a record names both keys by version and by fingerprint, and a run whose keys change is marked again before its next record.
`decisions list`, `export` and `get` print the keys of each decision's governing marker beside it, in the terminal and in JSON.
Two pseudonyms, or two commitments, compare exactly when their markers name the same fingerprint: a version label alone is not enough, since two Hosts keying with different material may both call their key `v1`, and a rotation changes both.

Data planes whose records must be correlated therefore share the zone's keys: they are members of one coordinator, which delivers the keys over each membership's `zone.secrets` task.
A member needs no root of its own: its decision log starts before the keys arrive, records nothing and holds the plane's readiness until they do, and takes them within a pass of the zone keys, every 60 seconds, without a restart.
No setting names a root: each Control Plane's space mints a zone root per tenant, kept in that tenant's secrets, `spaces/<plane_id>/secrets/tenants/<tenant>/zone-root/` on a volume and sealed in its rows on `postgresql-s3`, and goes with the tenant when it is deleted.
A Data Plane beside its Control Plane on one Host keys with that space's roots only what no coordinator delivered to it, so a member's pseudonyms compare with its coordinator's in either case.

## Examples

| Example                                                              | Domain                   | What it shows                                                                                                                     |
| -------------------------------------------------------------------- | ------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| [`examples/basics`](examples/basics)                                 | users, groups, documents | the platform end to end: apply, mirror, decide, read the decisions back, verify them, and two workspaces pushing at each other    |
| [`examples/release-pipeline`](examples/release-pipeline)             | software delivery        | a realistic set of controls (team ownership, machine identities, separation of duties, incident-only rollback) and their evidence |
| [`examples/dogwood-session-access`](examples/dogwood-session-access) | session access           | the **temporal** interface: a policy that decides on what has already happened, and the durable history it reads                  |

Each example has its own README, written for somebody who has never used Permguard, with the commands and the decisions they produce.
Copy one into a scratch directory and take it apart:

```sh
mkdir -p playground/basics && cd playground/basics
task cp:basics          # or: task cp:rspipe, task cp:dogwood
```

The Dogwood one needs a plane with the temporal interface on:

```sh
task run:experimental        # every Plane in one process over TLS, the temporal interface on
```

<details>
<summary><b>Inside an example</b></summary>

```text
examples/release-pipeline/
|-- manifest.yml            three partitions, two pdp profiles, one input contract each
|-- admin-cedar/            the org chart: teams, ownership, roles (schema, type-checked)
|   `-- model.cedarschema
|-- admin-rego/             the guardrails: deny only, and a JSON Schema over their own input
|   `-- guardrails.regoschema
|-- pipeline-rego/          what CI, the signer and the controller may do
|-- requests/*.json         twenty-three decision requests, refusals included
`-- tests/release.yml       what this workspace claims its own policies decide
```

Two of the three partitions run Rego.
A profile compiles the partitions it names and nothing else, so `pipeline` never loads the guardrails and `admin` never loads the rules for machines.
Each partition declares what a request may hand it: the org chart is **required**, the guardrails' list is optional, and the pipeline rules accept nothing, and the suite asserts every way a caller can get that wrong.

`lab/` at the repository root is something else: the configuration of the Compose lab below.

</details>

## Reference

<details>
<summary><b>Run commands</b></summary>

Use `task`:

```sh
task build                         # build the workspace
task run:all                       # every Plane in one process, each over TLS with its credential
task run-as-tls:all                # the same, the Host's discovery, health and metrics listener over TLS too
task run-as-mtls:all               # the same, the Control and Data Planes under mutual TLS
task run:experimental              # every Plane in one process over TLS, the temporal interface on
task run:platform                  # one Plane alone; also run:authority, run:audit, run:control, run:data, run:inventory
```

Use `make`:

```sh
make build
make run-all
make run-as-tls-all
make run-as-mtls-all
make run-platform                  # also run-authority, run-audit, run-control, run-data, run-inventory
```

Use Cargo directly for the runtime binaries:

```sh
cargo run -p permguard-all-in-one --bin permguard-all-in-one -- crates/permguard-all-in-one/config.local-tls.yml
cargo run -p permguard-platform-plane-server --bin permguard-platform-plane -- crates/permguard-platform-plane/config.local.yml
cargo run -p permguard-authority-plane-server --bin permguard-authority-plane -- crates/permguard-authority-plane/config.local.yml
cargo run -p permguard-audit-plane-server --bin permguard-audit-plane -- crates/permguard-audit-plane/config.local.yml
cargo run -p permguard-inventory-plane-server --bin permguard-inventory-plane -- crates/permguard-inventory-plane/config.local.yml
cargo run -p permguard-control-plane-server --bin permguard-control-plane -- crates/permguard-control-plane/config.local.yml
cargo run -p permguard-data-plane-server --bin permguard-data-plane -- crates/permguard-data-plane/config.local.yml
```

Each Plane's own `config.local.yml` runs it alone, and run together they are six Hosts on one machine, which cannot all listen on `5443`.
Each moves the Host's ports by ten for each row of the [ports table](#one-server-independent-planes): Platform `5443`, Authority `5453`, Audit `5463`, Inventory `5473`, Control `5483` and Data `5493`, with an Operations or Peer API it binds on the next two, `5484` and `5485` for the Control Plane.
Every variant of a Plane's file, `-tls`, `-mtls` or `-experimental`, keeps that Plane's port, and the all-in-one, the Docker templates and every `config.template.yml` keep `5443`.

`task run:all` serves every Plane over TLS with the development credential its first start writes under `.volume/all-in-one/`, and the Host's discovery, health and metrics listener, `:5443`, in the clear on the loopback; `task run-as-tls:all`, which the [Five minutes](#five-minutes) run, serves that one over TLS too, on a volume of its own, `.volume/all-in-one-tls/`.
Every Host reads its partition at start from the Platform Plane its `platform` section names, `url`, `identifier` and `anchor`, never the Authority, Audit or Inventory Plane from its own file; the all-in-one runs its own Platform Plane first.
The all-in-one mirrors its own Control Plane in-process and serves at once, and ships its decisions and events to that Control Plane the same way, so `permguard decisions list` and `permguard events list` read them within seconds.
It is a member of that Control Plane through its Operations API, `admin`, or its Peer API, `peer`: every shipped all-in-one file binds one, and one that binds neither ships nothing.
A Data Plane run on its own follows the Control Plane its `dataPlane.control` names, by the `url` of that Control Plane's Peer API and its `identifier`, which whoever answers must prove.
It mirrors nothing until a grant admits it there: `permguard host members grants create --space <Control Plane identifier>` gives one to an identifier prefix, the Data Plane's own identity holds `data-plane-member` toward that Control Plane and the identity of the prefix `…/host/` `hosts.enroll@plane/control/*` toward it, and its Host joins by itself at start.
The autogenerated certificates name only `localhost` and `127.0.0.1`: Hosts on other machines present certificates issued for the names they are reached by, each with its identifier as its URI SAN.

Server commands accept a config file and optional overrides:

```sh
cargo run -p permguard-control-plane-server --bin permguard-control-plane -- \
  crates/permguard-control-plane/config.local.yml \
  --telemetry-addr 127.0.0.1:5483 \
  --admin-addr 127.0.0.1:5484 \
  --log-level debug \
  --log-format terminal
```

A server reads its settings from the configuration file, then from `PERMGUARD_*` environment variables, then from these flags.
The shipped configurations name every Plane that is an instance `default` (`controlPlane.name`, `dataPlane.name`, `auditPlane.name`, `inventoryPlane.name`); under `autogenerate` a Plane left unnamed is given a UUID v7 once, kept with its state.
Each plane listens at the address of its own section (`platformPlane.public`, `authorityPlane.public`, `auditPlane.public`, `inventoryPlane.public`, `controlPlane.public`, `dataPlane.public`), the Operations API at `admin` and the Peer API at `peer`; `--public-http-addr` and `--public-grpc-addr` set the process's own public listener, which only a composition serving a plane there uses, and the first-party servers refuse them by name rather than accept an address nothing listens on.
A Host runs several Control Planes when `controlPlane` is a list of such mappings, one entry per Plane, each with its own `credential` and `public` listeners: each answers as its own identifier and keeps its own zones, ledgers and audit trails in its own space, `spaces/<plane_id>/`.
An environment variable named like a setting the server does not have stops the start by name, so a misspelt setting is never ignored.
The variables Permguard's own clients read, the CLI's, the SDKs' and the bench's, are passed over, so one shell or CI environment can serve a server and the clients that talk to it.

Each server crate ships `config.local.yml` and `config.template.yml`, every setting documented, beside its `Cargo.toml`; `permguard-all-in-one`, `permguard-control-plane` and `permguard-data-plane` ship the whole set, and `permguard-authority-plane` adds `config.local-tls.yml` and `config.docker-tls.yml`.

| Configuration                       | For                                                                       |
| ----------------------------------- | ------------------------------------------------------------------------- |
| `config.local.yml`                  | a laptop, every Plane over TLS, the Host listener clear on loopback       |
| `config.local-tls.yml`              | a laptop, every listener over TLS, the Host listener included             |
| `config.local-mtls.yml`             | a laptop, the Control and Data Planes under mutual TLS                    |
| `config.local-experimental-tls.yml` | a laptop, the all-in-one over TLS with the temporal interface on          |
| `config.local-experimental.yml`     | a laptop, a Control or Data Plane alone with the temporal interface on    |
| `config.docker-*.yml`               | the container images, TLS and mutual TLS                                  |
| `config.template.yml`               | every setting, documented                                                 |

The Helm chart, `charts/permguard/`, deploys the Platform, Authority, Audit and Inventory Planes, the Control Plane and the Data Plane groups, or the all-in-one, each enabled on its own.
Every workload runs one Plane on a Host of its own, with its own credentials, volume, Service and NetworkPolicy, but the all-in-one, whose one Host runs them all.
One `platform` value, its `url`, `identifier` and `anchor`, serves every workload, and each workload's credentials are Secrets, or SVIDs from the SPIFFE Workload API.
The Control, Audit and Inventory Plane are named by `controlPlane.name`, `auditPlane.name` and `inventoryPlane.name`, `default` as shipped.
Left empty, a name is a UUID v7 the chart generates at the first install and keeps in the ConfigMap `<fullname>-names`, which every upgrade reads back and an uninstall leaves in place: no upgrade renames a Plane, and a name stated that is not the one kept is refused.
The workloads of the Platform Plane and of the Authority Plane take Secrets alone, and so does the all-in-one: the SVIDs of every other Host are mapped by what it publishes, so each starts from `platform.anchor` and never waits on itself.
`platformPlane.infrastructure.sources` names the Identity Sources, `x509` or `spiffe`, that prove the partition's Hosts and Planes, and the chart refuses a workload whose credential is of a kind none of them has, as its Host refuses to start on it.
No value holds an identity: the chart renders the bootstrap bundle its Hosts and Planes need, in the ConfigMap `<fullname>-bootstrap`, which `permguard authority bootstrap` applies once, offline, and the two `apply`s again when the release changes; `task check:chart` checks it.
Each of the single workloads keeps its state on its own volume or, for the Authority, Control, Audit and Inventory Plane, in its `storage`, a PostgreSQL database and an S3 bucket, and the chart refuses at render what its server refuses of either at start.
Two workloads in one database state a `schema` each, and in one bucket a `prefix` each, neither inside the other's: the chart refuses two Hosts on one of them.
From 0.4.5 no upgrade, no rollback between its own revisions and no uninstall deletes a volume: each holds its Host's keys, its state and its trail.
A claim 0.4.4 made is kept only once it says so: before the upgrade, run `kubectl annotate pvc <name> helm.sh/resource-policy=keep` on each, and turn no workload off in that same upgrade.
A rollback to 0.4.4 undoes it, and an uninstall then deletes the volumes of the single workloads.
Helm 3 does not roll back to a revision whose volume was kept meanwhile: turn the workload on again with an upgrade.
The Authority Plane of a release of 0.4.4 moves by hand, in steps before and after the upgrade: the [changelog](CHANGELOG.md) gives their order.
`kubectl get pvc --selector app.kubernetes.io/instance=<release>` lists what a release left, and `kubectl delete pvc` deletes it.
The same release, installed again in its namespace, takes its volumes back, and a release of another name is refused them with the commands that hand them over.
`authorityPlane.enabled: false` runs no Authority Plane, in a workload of its own or in the all-in-one: the release takes its tokens at the one `platformPlane.authority` names, of another release or of another product, which imports the bundle.
`tracing` exports every Host's traces over OTLP, `host.otel` of its configuration, and `authorityPlane.egress` names where the Authority Plane's trust fetcher may go, its `allow` list and its forward `proxy`; the chart refuses what each Host refuses of them at start.
Under `developmentMode` with `autogenerate`, the chart composes what `config.docker-tls.yml` composes, so a fresh install publishes, mirrors and records decisions with no other value.
That is the signing rings of every Host, the Data Plane's mirror, and the decision log with the pseudonyms its records name subjects by; the all-in-one records decisions when `persistence.enabled` keeps its volume.
Each is turned off by an `extraConfig` of `"false"`, and nothing of it is composed outside development, where a deployment states its own keys, secrets and decision log.
A Host with no `operations.keys` registers nowhere, and its audit trail never reaches the Audit Plane: above `development` the chart refuses such a workload, or Data Plane group, and names the value to state.
A Data Plane's listener proves a caller's key by DPoP; `client_auth: credential` in its `extraConfig` makes it prove the certificate a token is bound to instead, of a private CA as of SPIFFE.
The all-in-one names each Plane at the port it listens on inside the Pod, and a token's DPoP proof names the URL the caller dials: forward each port to itself, or set `allInOne.ports`.

</details>

<details>
<summary><b>Production storage, backups and service objectives</b></summary>

From the `production` profile a Host proves its storage, its backups and its objectives before it is Ready, and refuses to start otherwise.
Below it, every shortfall is logged with its code and the Host starts.

| Check at Bootstrap                                                                                         | Refused with                                                           |
| ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| the process runs as a dedicated non-root user, core dumps disabled and read back                           | `storage_run_as_root`, `storage_core_dumps`                            |
| every volume entry is the process's own, directories `0700`, files `0600`, no link, nothing mounted inside | `storage_owner`, `storage_mode`, `storage_link`, `storage_path_escape` |
| the filesystem probe passes and the volume's tuple is qualified with its encryption mechanism and evidence | `storage_probe_*`, `storage_unqualified`, `storage_qualification_*`    |
| the backups have a recovery key, an encryption profile, a retention and a tested destruction procedure     | `backup_policy_incomplete`, `recovery_key_mismatch`                    |
| every service objective is declared and consistent with the bounds that act on it                          | `objectives_incomplete`, `objectives_inconsistent`                     |

`storage.qualified`, `operations.backup` and `objectives` are documented in each `config.template.yml`; the chart takes them as `hostControls`.
From `production` the volume runs only on a qualified tuple: `storage.compatibility_mode` relaxes nothing there.
A restore resolves the recovery key itself and checks it against the one the snapshot's manifest binds, before it writes anything.
From `production` a backup must be finalized within `objectives.backup_interval` of the last one, or of the volume's creation, or readiness is held.
Discovery publishes the storage qualification with its evidence id, and the objectives with their validation state, never a provider's detail or a secret.
Readiness is held while a measured lag or headroom is past four fifths of its objective.

</details>

<details>
<summary><b>CLI workflow</b></summary>

Name the partition and the Planes once, with the credential to act with: a certificate (`credential.cert`, `credential.key`, `credential.chain`), an SVID (`credential.spiffe.socket`), or a JWT of an `oidc` source in a file (`credential.jwt.file`), never two at once.

```sh
permguard config set auth.client.platform permguard://cluster.local/global/local-region/platform/platform-plane
permguard config set auth.client.platform_anchor <ca.pem>
permguard config set tls.ca_file <ca.pem>
permguard config set control-plane.identifier permguard://cluster.local/global/local-region/platform/control-plane/default
permguard config set data-plane.identifier permguard://cluster.local/global/local-region/platform/data-plane/default
permguard config resolve add permguard://cluster.local/global/local-region/platform/control-plane/default https://localhost:6443
permguard config resolve list
permguard config show
```

Identity Sources, identities and permissions, at the Authority Plane the Platform Plane names:

```sh
permguard authority whoami --resource <identifier>
permguard authority bootstrap --volume <dir> --server-config <file> --file <bundle>   # offline, every replica stopped
permguard authority identity-sources list
permguard authority identity-sources create --file <source.yml> --type <type>       # administration or application, in the tenant platform
permguard authority identities list
permguard authority identities create <name> --type <type> --source <source> --subject <subject>
permguard authority identities permissions attach <name> --resource <destination> --permission "<permission>@<selector>"
permguard authority identities explain <name> --resource <destination>
permguard authority permissions list
```

Create and manage remote state:

```sh
permguard zones create acme
permguard zones list
permguard zones get acme
permguard ledgers create --zone acme main-ledger
permguard ledgers list --zone acme
permguard ledgers get --zone acme main-ledger
```

Author and publish policies:

```sh
mkdir my-policies
permguard -w my-policies init my-policies --language cedar
permguard -w my-policies remote add origin permguard://cluster.local/global/local-region/platform/control-plane/default
permguard -w my-policies checkout origin/tenants/platform/profile/native/zones/acme/ledgers/main-ledger
permguard -w my-policies refresh
permguard -w my-policies validate
permguard -w my-policies plan
permguard -w my-policies apply -m "update policies"
permguard -w my-policies status
permguard -w my-policies history
permguard -w my-policies verify
permguard clone permguard://cluster.local/global/local-region/platform/control-plane/default/tenants/platform/profile/native/zones/acme/ledgers/main-ledger
```

Inspect local objects:

```sh
permguard -w my-policies objects list
permguard -w my-policies objects list --tracked
permguard -w my-policies objects prune --dry-run
permguard -w my-policies objects cat <digest> --human
```

Ask for authorization:

```sh
permguard -w my-policies check --subject User:alice --action read --resource Document:budget
permguard -w my-policies check -f request.json
cat request.json | permguard -w my-policies check -f -
permguard check -f request.json --zone acme --ledger main-ledger -o json
```

Read and verify decision records, and the events of the temporal interface:

```sh
permguard decisions list --zone acme --ledger main-ledger
permguard decisions tail --zone acme --ledger main-ledger --follow
permguard decisions get <decision-id> --zone acme --ledger main-ledger
permguard decisions export --zone acme --ledger main-ledger -o json
permguard decisions list --zone acme --ledger main-ledger --verify --keys data-plane-keys.json
permguard events --help
```

Look at the partition and a running Server:

```sh
permguard platform show                    # the Authority, Audit and Inventory Plane the Platform Plane names
permguard inspect                          # what each Plane proves, and whether it accepts work
permguard discover https://localhost:5443  # walk the discovery chain: process, planes, interfaces
permguard audit trails --tenant platform
permguard audit hosts                      # each Host that ships, live, stale or dead
permguard inventory show                   # the partition by region, cluster, Host and space
permguard completion zsh                   # shell completions
```

Operate a Host, through its Operations API (`--host-endpoint`, `admin`, `5444`), each call about a space (`--space <identifier>`) or the Host itself (`--host <identifier>`):

```sh
permguard host members grants --help   # who may join a Control Plane's space: a prefix, a selector, tasks, approval
permguard host members --help    # the memberships of the space --space names
permguard host streams --help    # the streams the Host produces and consumes
permguard host status --help     # the phase of the Host, every Plane and every service
permguard host credential --help      # each space's credential: identifier, credential, source, expiry
permguard host authority trust --help  # the Authority Plane's Host identity this Host trusts
permguard host spaces remove --help    # a space removed offline, every instance stopped, confirmed by its identifier
permguard host identity --help   # the Host identity; provisioning and emergency reset are offline
permguard host grants --help     # the Host's recovery principal, offline
permguard host holds --help      # legal and incident holds that keep ledgers from garbage collection
permguard host keys --help       # the key rings: keys, rotation, revocation and the verification bundle
permguard host audit --help      # the Host's audit trails: records, signed checkpoints and exports
permguard host config --help     # the effective configuration and its revisions
permguard host plans --help      # plan receipts, and the approvals dual control requires
permguard host backup --help     # application-consistent backups: prepare, finalize or abort, list
permguard tenants fence --help   # fence a tenant on a Control Plane: open, suspended, deleting
permguard gc tenant --help       # a deleted tenant's data on a Control Plane, leaving its tombstone
permguard gc objects --help      # the Control Plane's object sweep on demand: plan, then run
permguard evidence --help        # a ledger's retained evidence anchors, through the Operations API (`admin`)
permguard backup verify --help   # a snapshot checked offline against its signed manifest
permguard restore plan --help    # restore a stopped Host's volume from a snapshot: plan, then run
permguard restore reconcile --help     # replay the security mutations past a dr snapshot from the Audit Plane
permguard migrate import --help  # a stopped volume moved into PostgreSQL and S3
permguard database --help        # the backend's tables against this build's versions: status, plan, migrate
```

A tenant named by an Account ID is deleted in steps, never by one call, and `platform` never is: fenced `deleting` on each Control Plane that holds its zones, its identities' permissions detached and its Identity Sources retired, its ledgers and zones deleted, each Data Plane replica cleaning up and acknowledging (`tenants fence status`), its grants revoked, then `gc tenant` on the Authority Plane's space and on each Control Plane's, which leaves a tombstone; its audit trails stay.
A restored Authority or Control Plane serves only once `restore reconcile` has replayed, from the space's trails at the Audit Plane, every security mutation past the snapshot: identities, Identity Sources, grants, zones, fences.

</details>

<details>
<summary><b>Compose lab</b></summary>

The lab runs a partition as Compose profiles, on Linux and macOS, each checked by its own gate: `lab/README.md` says what each step does.
Its own script makes a local CA and a certificate for every Host and every Plane, the Plane's identifier as its URI SAN.
The Platform Plane starts first, then the Authority Plane, its first administrator bootstrapped offline, then the Audit and Inventory Planes, then the Control and Data Planes' Hosts: each enrolls, its spaces register their keys, and every Data Plane joins its Control Plane at start inside a grant.
`SPIFFE=1` runs the split-plane profile on the SPIFFE path, the Data Plane's Host and its Data Plane presenting X.509-SVIDs from a SPIRE agent instead of certificate files.

```sh
task lab:up                       # or: make lab-up; PROFILE=<profile> picks one
task lab:where                    # where each service listens, and the lab's CA
task lab:test                     # the gate: every profile on fresh volumes, or PROFILE=<profile>
```

Every Plane is reached by its service name inside the lab's network, and the Platform Plane's document names them so: a client on the host cannot follow it.
Act as the lab's administrator from the `lab` service, `docker compose -f docker-compose.lab.yml run --rm lab pg <command>`, for example `… pg authority whoami`; `task lab:where` prints the ports published on the host's loopback for Grafana and the metrics.

Add Prometheus, Grafana and Loki beside a profile, or alone for planes running on the host:

```sh
task lab:observability            # or: make lab-observability
```

Follow logs and stop the lab:

```sh
task lab:logs
task lab:logs SERVICE=<service>
task lab:down
task lab:clean
```

</details>

<details>
<summary><b>Load testing</b></summary>

Every release publishes `permguard-benchmark.json`, the release benchmark of its own binaries, and passes the serving gate before it is published.
[`bench/README.md`](bench/README.md) says what both measure and how to read your own capacity off a report:

```sh
task bench:release STORAGE="local NVMe"   # the release benchmark on this machine
```

A Data Plane never reaches the network from a decision: a call it tried would be refused and counted in `permguard_decision_path_egress_total`, which reads zero on a correct plane.

Start the benchmark server, then run a k6 profile:

```sh
task bench:server
task bench:peak            # or: bench:ladder, bench:shed, bench:grpc, bench:tls, bench:hold
```

Those measure the transport with nothing behind it.
Two measure the product:

```sh
task bench:decide      # a stateless decision; needs a Data Plane mirroring a ledger
task bench:temporal    # an occurrence: recorded, decided, and under overlap; needs task run:experimental (TLS)
```

Send k6 metrics to the observability lab:

```sh
task lab:observability
task bench:grafana
```

</details>

<details>
<summary><b>Workspace layout</b></summary>

The dependency direction is composition, then planes, then Host contracts and codecs, then core primitives.
The Host never depends on a concrete plane, and a Plane's server links no Plane but its own; the Control Plane's binary alone may serve the Authority Plane beside it.
`task check:layers` gives every crate its layer and refuses a link upward, or across, that is not a recorded composition.
It then resolves every server, library and binary as it is built, and refuses a crate or a feature that is not in that build's list.

| Crate                                   | Layer       | Purpose                                                                                                           |
| --------------------------------------- | ----------- | ----------------------------------------------------------------------------------------------------------------- |
| `permguard-core`                        | contracts   | Stable traits, identifiers, errors, canonical codecs and crypto primitives.                                       |
| `permguard-authority-contract`          | contracts   | The Authority Plane's contract: claims, discovery, metadata, published sources, permissions, management documents.|
| `permguard-host`                        | Host        | Identity, spaces, authorization, keys and secrets, audit, membership, lifecycle, Operations API.                  |
| `permguard-host-core`                   | Host        | What the Host shares with a program that runs none: storage, published identities, keys, certificates and tokens. |
| `permguard-canonical`                   | codecs      | Canonical forms with no I/O: strict JCS, the Merkle root, RFC 3339 instants.                                      |
| `permguard-stream`                      | codecs      | The Host stream engine: signed batches, acknowledgements, cursors, retention and recovery.                        |
| `permguard-objects`                     | codecs      | Canonical policy objects, digests, manifests and signed head statements.                                          |
| `permguard-notp`                        | codecs      | Negotiated Object Transfer Protocol messages and codecs.                                                          |
| `permguard-contracts`                   | codecs      | The messages and gRPC stubs of `contracts/proto`, generated once: a feature per contract and side.                |
| `permguard-mirror`                      | codecs      | The verified local mirror of a ledger: store, proof, checkpoint, layout and state. No network.                    |
| `permguard-sync`                        | codecs      | The round over a Host's `policy.mirror` tasks, each ledger pulled into its mirror. Client-neutral.                |
| `permguard-decisions`                   | codecs      | Decision evidence: the record, chain and signed batch with no Host; its stream as a feature.                      |
| `permguard-events`                      | codecs      | Event evidence for the temporal interface: the model with no Host; its index and stream as features.              |
| `permguard-language-core`               | languages   | What a language is: roles, artifacts, descriptors, the request model and the shared evaluation path.              |
| `permguard-evaluator`                   | languages   | The decision alone: an engine registered, policies compiled, a question answered. No Host, store or server.       |
| `permguard-language-cedar`              | languages   | Cedar, through the official `cedar-policy` crate.                                                                 |
| `permguard-language-rego`               | languages   | Rego, through the `regorus` interpreter.                                                                          |
| `permguard-language-dogwood`            | languages   | Dogwood, the temporal governance language, through `dogwood-language`.                                            |
| `permguard-languages`                   | languages   | The language catalogue a build carries, one feature each, with its gates, descriptors and worker.                 |
| `permguard-platform-plane`              | planes      | Platform Plane domain: the document naming the partition's Authority, Audit and Inventory Plane.                  |
| `permguard-platform-plane-server`       | planes      | Platform Plane served: its two read-only routes, its module and the `permguard-platform-plane` binary.            |
| `permguard-authority-plane`             | planes      | Authority Plane domain: Identity Sources, identities, permissions, tokens and status lists.                       |
| `permguard-authority-plane-server`      | planes      | Authority Plane served: its HTTP and gRPC routes, its module and the `permguard-authority-plane` binary.          |
| `permguard-audit-plane`                 | planes      | Audit Plane domain: every Host's trails, kept, verified, read by tenant, and each Host's liveness.                |
| `permguard-audit-plane-server`          | planes      | Audit Plane served: its HTTP and gRPC reads, its module and the `permguard-audit-plane` binary.                   |
| `permguard-inventory-plane`             | planes      | Inventory Plane domain: what every Host reports it runs, read by administrators, advisory only.                   |
| `permguard-inventory-plane-server`      | planes      | Inventory Plane served: its HTTP and gRPC reads, its module and the `permguard-inventory-plane` binary.           |
| `permguard-control-plane`               | planes      | Control Plane domain: catalog, ledger store and NOTP, decision and event stores; serves nothing.                  |
| `permguard-control-plane-server`        | planes      | Control Plane served: its HTTP and gRPC routes, its module and the `permguard-control-plane` binary.              |
| `permguard-data-plane`                  | planes      | Data Plane domain: the evaluator, and as features the local ledger, the round, each evidence log.                 |
| `permguard-data-plane-server`           | planes      | Data Plane served: its HTTP and gRPC routes, its module and the `permguard-data-plane` binary.                    |
| `permguard-authority-plane-postgres-s3` | planes      | The Authority Plane on `postgresql-s3`: the stores and tables it adds to the Host's, its import, its layout.      |
| `permguard-control-plane-postgres-s3`   | planes      | The Control Plane on `postgresql-s3`: its catalog and fences, its ledgers and archives in the bucket, its import. |
| `permguard-audit-plane-postgres-s3`     | planes      | The Audit Plane on `postgresql-s3`: the tables it adds to the Host's.                                             |
| `permguard-inventory-plane-postgres-s3` | planes      | The Inventory Plane on `postgresql-s3`: the tables it adds to the Host's.                                         |
| `permguard-peer-client`                 | clients     | How a peer is spoken to: endpoint, TLS, credentials, DPoP, REST and gRPC, tokens. No Host, no surface.            |
| `permguard-client`                      | clients     | What a program asks of its servers: a feature for each surface, with its own Plane's contract, over REST or gRPC. |
| `permguard-offline`                     | composition | Offline volume administration the server and the command line share: configuration, keys, custody.                |
| `permguard-runtime`                     | composition | The Host's headless runtime: its composition and its own services.                                                |
| `permguard-membership`                  | composition | The memberships of a Host, a part of it, and how a member reaches the Control Plane it follows.                   |
| `permguard-membership-server`           | composition | The routes of the memberships on the two APIs of a Host, which the Planes that hold one bring.                    |
| `permguard-stream-server`               | composition | The reads of a Host's streams served on its Operations API, which the Planes with streams bring.                  |
| `permguard-evaluation-worker`           | composition | The dedicated supervised evaluation worker an embedded Data Plane may name.                                       |
| `permguard-outbound`                    | composition | What a Host asks of other servers: its trust, its record, its registrations, reports and trails.                  |
| `permguard-embedded`                    | composition | The Data Plane embedded over a Host the headless runtime composes for it, with the capabilities named.            |
| `permguard-server`                      | composition | The server kit: composition, listeners, Plane registration; a binary selects the command line and signals.        |
| `permguard-all-in-one`                  | composition | Runs every enabled plane behind one Host, in one process.                                                         |
| `permguard-tls`                         | support     | What a TLS listener and a TLS client share: algorithms, material, binding.                                        |
| `permguard-owner-only`                  | support     | Owner-only files on Windows: the one crate allowed to call the Win32 security API.                                |
| `permguard-transport`                   | support     | HTTP, gRPC, TLS, mutual TLS, revocation, reload and graceful shutdown.                                            |
| `permguard-telemetry`                   | support     | Liveness, readiness and metrics.                                                                                  |
| `permguard-std`                         | support     | Default implementations behind feature flags.                                                                     |
| `permguard-postgres`                    | support     | The PostgreSQL driver of the `postgresql-s3` backend: connections, TLS, unit of work, leases.                     |
| `permguard-database`                    | support     | The versions of each owner's tables: migrations, checksums, the check at start, `permguard database`.             |
| `permguard-host-postgres`               | support     | The Host's stores on PostgreSQL and the Host's tables; each Plane keeps its own in its crate.                     |
| `permguard-host-postgres-s3`            | support     | The Host on `postgresql-s3`: opened, claimed, backed up, imported and restored, with the Planes a binary names.   |
| `permguard-membership-postgres`         | support     | The memberships on `postgresql-s3`, for the Planes that need them: entries, task sessions, secrets, hints.        |
| `permguard-stream-postgres-s3`          | support     | The streams on `postgresql-s3`, for the Planes that need them: what each consumer received, relayed.              |
| `permguard-s3`                          | support     | A bounded, signed S3 client over a connection of its own: no Host, no Plane.                                      |
| `permguard-net`                         | support     | Every address of a host tried, each within its share of one bound. A leaf the three HTTP clients share.           |
| `permguard-cli`                         | clients     | `permguard`, built under `cli-bin`, and the library Permguard Admin embeds with the languages it names.           |
| `permguard-conformance`                 | tests       | REST/gRPC parity, fault injection, the `kill -9` crash harness and the untrusted-boundary registry.               |

Four compositions are built from these packages, each linking only what it selects; every one is proven by a fixture outside the workspace, under `fixtures/`.

| Composition | What an application names                                      | What it is                                                     |
| ----------- | -------------------------------------------------------------- | -------------------------------------------------------------- |
| evaluator   | `permguard-evaluator` with `cedar` or `rego`                   | the decision alone: no Host, store, ledger, log or server      |
| Data Plane  | `permguard-data-plane` with the capabilities it uses           | the evaluator, a verified ledger, the round, each evidence log |
| embedded    | `permguard-embedded` with a language and capabilities          | the Data Plane over a Host composed for it, with no listener   |
| server      | `permguard-server` and a Plane's server package                | the Planes served, and what a program owns beside them         |

`permguard-evaluator`, `permguard-data-plane`, `permguard-embedded` and `permguard-server` have no default feature and no `full` one: a build that names nothing links nothing but the decision.
A package that builds a binary keeps that binary's selections on by default, so it builds as it always did: `bin` in each Plane's server package and `cli-bin` in `permguard-cli`, which a program that links the library turns off with `default-features = false`.
`permguard-languages` carries every language by default, `permguard-evaluation-worker` too, and `permguard-client` has a `full` feature for a program that speaks every surface.
Dogwood is no feature of the evaluator: it decides against a history, so its package validates a policy and the Data Plane, with `event-evidence`, decides with it.

```toml
# The decision alone, with Cedar.
permguard-evaluator = { path = "crates/permguard-evaluator", features = ["cedar"] }
# With a record of each decision, and no Host.
permguard-decisions = { path = "crates/permguard-decisions", features = ["evaluator"] }

# The Data Plane in a process of your own: a verified local ledger, the round and the decision log.
permguard-embedded = { path = "crates/permguard-embedded", features = ["cedar", "sync", "decision-evidence"] }

# A server of your own from the kit, with the Data Plane's module registered beside your Planes.
permguard-server = { path = "crates/permguard-server" }
permguard-data-plane-server = { path = "crates/permguard-data-plane-server", default-features = false }
```

The crates are not published: a path or a git dependency on this repository at one tag is how they are named.
The evaluator's sources name no thread, file, socket, process or wall clock, which a gate reads from their text, the language contracts' with them; it reads the monotonic clock in two named places, to measure an evaluation and to tell whether a deadline its caller set has passed.
A deadline does change an answer, to `deadline_exceeded`; the evaluator's own `Evaluator` sets none.
A browser build is future work, open and not started: the evaluator with no engine does not build for `wasm32-unknown-unknown` today, since the object model's cryptography links `getrandom` with no browser backend.

</details>

## Development

```sh
task check                   # lint, structural checks and tests
task test                    # workspace tests
task test PKG=permguard-cli  # one crate
task lint                    # clippy with warnings denied
task coverage                # coverage gate
```

Structural checks:

```sh
task check:core-deps
task check:layers
task check:seams
task check:systems
task check:headers
task check:vocabulary
task check:identifiers
task check:planes
task check:boundaries
task check:metrics
task check:literals
```

Equivalent Make targets are available: `make check`, `make test`, `make lint`, `make coverage`.

<details>
<summary><b>Conformance harness</b></summary>

`crates/permguard-conformance` holds what every plane proves the same way, and `task check` runs it.
Its parity runner serves a plane's REST router and gRPC routes on real sockets and drives the same operation through the production client on each, requiring the same answer or the same `{class, code}`.
Its fault hooks let a test fail an fsync, fill a disk or jump a clock; `src/fault.rs` shows how a test asks for each.
Its crash harness kills a child appending to the storage library's journal, or publishing through it, with `SIGKILL`, then reopens what it left; `PERMGUARD_CRASH_ROUNDS` raises the round count.

`crates/permguard-conformance/boundaries.json` registers every decoder of untrusted input, with its bound and its fuzz target.
`task check:boundaries` fails when a decoder is exported, renamed or removed without the registry changing with it, so a change to a decoder updates both in the same commit.
The fuzz targets run for a short budget on every pull request and a long one nightly; `task fuzz SECONDS=60` runs them locally with a nightly toolchain, `cargo install cargo-fuzz` and `jq`.

`crates/permguard-conformance/vocabulary.json` lists the names the CHANGELOG records as replaced, and the lines where a word keeps another meaning, each with its reason.
`task check:vocabulary` fails on a tracked file that names one outside the CHANGELOG, and on an allowed entry that allows nothing any more.

`task check:identifiers` reads every crate's syntax tree and fails where a crate other than `permguard-id`, outside its tests, writes a Permguard ID with `format!`, tests its scheme with `starts_with`, or splits one on `/`: an identifier is built by `PermguardId`'s constructors and read by its accessors, in one place.
`crates/permguard-conformance/identifiers.json` allows a template of one, a mapping rule's, each with its reason.

`task check:planes` reads the sources, the build scripts, the features and the migrations of the crates every server links, and of the capabilities.
It fails where one names a Plane: its kind, its ring, its section, its task, its table, its metric or its contract.
`crates/permguard-conformance/plane_names.json` counts, file by file, what names Planes on purpose, the words that mean something else there, and what is still to go, with the package that removes it: one name more than its count fails the check.

`task check:metrics` reads every crate's syntax tree for the metrics it declares and the code that records each one, and fails on a metric declared that nothing records, and on a metric the Helm chart's alerts, the lab's Prometheus rules or its Grafana dashboards read that the server never records.
`task check:literals` reads every Rust string literal of the workspace as the compiler does and fails on one that holds a run of eight spaces or more between two words of prose, what a lost line continuation leaves; a row of columns and a label aligned with its value are no prose.

</details>

See the organization-wide [contribution rules](https://github.com/permguard/.github/blob/main/CONTRIBUTING.md) and this repository's [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

| Area                | Guide                                                                                               |
| ------------------- | --------------------------------------------------------------------------------------------------- |
| Architecture        | [Server, Host and Planes](https://docs.permguard.com/how-it-works/architecture)                     |
| Getting started     | [Getting Started](https://docs.permguard.com/how-it-works/getting-started)                          |
| Policy              | [Policy Lifecycle](https://docs.permguard.com/how-it-works/policy-lifecycle)                        |
| Decisions           | [Decision Lifecycle](https://docs.permguard.com/how-it-works/decision-lifecycle)                    |
| Evidence            | [Evidence](https://docs.permguard.com/how-it-works/evidence)                                        |
| Your own data plane | [Bring Your Own Data Plane](https://docs.permguard.com/how-it-works/bring-your-own-data-plane)      |
| Who may call        | [Authority Plane](https://docs.permguard.com/how-it-works/authority-plane)                          |
| Tokens              | [Access Tokens](https://docs.permguard.com/how-it-works/access-tokens)                              |
| Your own authority  | [An Authority Plane of another product](https://docs.permguard.com/authority-plane/another-product) |
| Operations          | [Verify released container images](ops/container-verification.md)                                   |

## Part of a bigger picture

Permguard is the Policy Decision Point of the [Permguard organization](https://github.com/permguard).

## License

Apache-2.0.
See [LICENSE](LICENSE).
