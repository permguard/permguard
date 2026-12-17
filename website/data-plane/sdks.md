---
pageClass: pg-page-concepts
title: SDKs
description: Ask a Data Plane from application code, in Python, Go, Java, .NET, Node.js and Rust. Each SDK reads its credential from the environment, gets and renews the token for the Data Plane you name, and sends the tenant beside the zone.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Data Plane</div>
  <h1>Ask from your own code.</h1>
  <p>Six SDKs, one shape: name the Data Plane, let the SDK read its credential and get its token, and ask. Any failure is a no.</p>
</div>

An enforcement point asks a Data Plane whether a subject may perform an action on a resource, and obeys the answer.
The SDKs are how application code asks, over HTTP or gRPC, with the same request and the same answer on both.
Each one reads a credential from the environment, gets the token for the Data Plane you name from the Authority Plane, renews it, and proves on every call that it holds the token's key.

## Install

| SDK     | Install                                      | Needs               |
| ------- | -------------------------------------------- | ------------------- |
| Python  | `pip install permguard`                      | Python 3.8 or newer |
| Go      | `go get github.com/permguard/sdk-go`         | Go 1.23.5 or newer  |
| Java    | `com.permguard.pep:permguard`, Maven Central | Java 17 or newer    |
| .NET    | `dotnet add package Permguard`               | .NET 8              |
| Node.js | `npm install @permguard/permguard`           | Node.js 20 or newer |
| Rust    | `cargo add permguard`, and `tokio`           | Rust 1.85 or newer  |

## In development

The development all-in-one serves its Data Plane in the clear, `grpc://localhost:7443`, and its configuration lets anyone ask for a decision, so the client needs no credential.
This is the running example of [Getting Started](/how-it-works/getting-started).

<!--@include: ../snippets/sdk-check.md-->

A credential is never sent in the clear: an SDK given one refuses an `http://` or `grpc://` endpoint.

## In production

A Data Plane admits a call only with a token of its partition's Authority Plane, issued for that Data Plane, whose rights give `decision.evaluate` on the zone asked.
The client below names the Data Plane by its identifier, takes the one credential the environment names, and sends the tenant beside the zone.

<!--@include: ../snippets/sdk-credentials.md-->

| SDK     | The Data Plane                      | The credential            | The tenant                 | Prove the Data Plane       |
| ------- | ----------------------------------- | ------------------------- | -------------------------- | -------------------------- |
| Python  | `resource=`                         | `Credentials.from_env()`  | `EvaluateRequest(tenant=)` | `expect_identifier=True`   |
| Go      | `WithResource`                      | `CredentialsFromEnv()`    | `EvaluateRequest.Tenant`   | `WithExpectIdentifier()`   |
| Java    | `Client.Options.builder().resource` | `Credentials.fromEnv()`   | `.tenant(...)`             | `.expectIdentifier(true)`  |
| .NET    | `ClientOptions.Resource`            | `Credentials.FromEnv()`   | `EvaluateRequest.Tenant`   | `ExpectIdentifier = true`  |
| Node.js | `resource`                          | `Credentials.fromEnv()`   | `tenant`                   | `expectIdentifier: true`   |
| Rust    | `with_resource`                     | `Credentials::from_env()` | `EvaluateRequest.tenant`   | `with_expect_identifier()` |

## The credential, from the environment

These are the only variables an SDK reads, the same in all six.
`from_env` takes the one credential they name, and refuses none or more than one with the code `usage`.

| Variable                                            | What it names                                                                       |
| --------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `PERMGUARD_PLATFORM_ENDPOINT`                       | the Platform Plane, where the SDK reads which Authority Plane to ask and its issuer |
| `PERMGUARD_TLS_CERT_FILE`, `PERMGUARD_TLS_KEY_FILE` | a certificate whose one URI SAN is the application's identifier, and its key        |
| `SPIFFE_ENDPOINT_SOCKET`                            | the SPIFFE Workload API, which gives the application its X.509-SVID                 |
| `PERMGUARD_SECRET_KEY_FILE`                         | a service account's key file, as `permguard authority keys create` wrote it         |

```bash
PERMGUARD_PLATFORM_ENDPOINT=https://platform.acme.com:11443
PERMGUARD_TLS_CERT_FILE=/etc/orders/permguard/orders.pem
PERMGUARD_TLS_KEY_FILE=/etc/orders/permguard/orders.key
```

In code, each SDK also builds a credential from files you name, from a socket and a SPIFFE ID when the socket gives more than one SVID, or from a token you got elsewhere.
A given token is never renewed: it must be an access key's bearer for that one Data Plane, sent to a TLS listener only.

Files are read again when they change, and an SVID once half its validity has passed: a new certificate gets a new token, shown on a new connection.

## Key files are checked

A secret key file or a private key is read only as the Permguard CLI reads its own: the reader's file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret.
Any other is refused, and the refusal says which `chmod` to run.

On Windows the owner-only rule is the file's access list.
The Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it.
The Go, Node.js, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.

## The token

The SDK asks the token for the `resource` you give it, the Data Plane's identifier, at the Authority Plane the Platform Plane names.
It reads the Platform Plane's document when it first needs a token and again every five minutes, and holds the token until a third of its lifetime is left.
It never takes the destination from what a server says, and holds a token only when it is the one it asked: its destination, its issuer, its type and its key.
Anything else is refused `unauthenticated` and never sent.

A certificate or an SVID is always offered on the wire, and the token takes the profile of the listener, which the TLS handshake tells:

| Credential          | Listener in TLS                                         | Listener in mutual TLS                                             |
| ------------------- | ------------------------------------------------------- | ------------------------------------------------------------------ |
| Certificate or SVID | `cnf.jkt`, `Authorization: DPoP`, a DPoP proof per call | `cnf.x5t#S256`, `Authorization: Bearer`, the same certificate      |
| Access key          | a bearer token                                          | refused before anything is sent, `tls_client_certificate_required` |
| Given token         | a bearer token, as given                                | refused, `tls_client_certificate_required`                         |

A DPoP proof carries the nonce its connection's replica gave.
Refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
When the Authority Plane binds every token, as its `regulated` profile does, an access key's token is bound to a key the SDK makes and keeps in memory.

## Which Data Plane answered

A client trusts a server by its DNS name, under the system's authorities or the PEM file you give it.
Where a decision must be proved to come from that Data Plane, ask the SDK to check that the server's certificate names `resource` as its one URI SAN, the Data Plane's attestation.
Any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The Python SDK checks it over `https://` only, since its gRPC library shows no client the peer certificate: over `grpcs://` the option is refused, `usage`.

## The tenant beside the zone

Every zone belongs to a tenant, and a decision request names it beside the zone: `tenant`, `application` when left out, `administration` or a UUID otherwise.
The Data Plane looks for the zone among that tenant's alone, and the token must give `decision.evaluate` on a selector that covers it, such as `plane/data/tenant/<tenant>/profile/native/zone/<zone id>/*`.

## When the answer is no answer

A deny is a successful answer whose decision is false.
Everything else is a refusal with a stable class and code, the same on HTTP and gRPC and in every SDK:

| Class         | Code                              | When                                                                                                         |
| ------------- | --------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `unavailable` | `connect_failed`                  | the server was never reached: a refused connection, a name that does not resolve, a TLS handshake that fails |
| `unavailable` | `timeout`                         | the call's timeout passed                                                                                    |
| `unavailable` | `ledger_expired`                  | the Data Plane's mirror of the zone is older than its `expire_after`                                         |
| `conflict`    | `identity_mismatch`               | the server's certificate names another identifier than `resource`                                            |
| `validation`  | `tls_client_certificate_required` | a mutual TLS listener, and a credential with no certificate                                                  |
| `validation`  | `usage`                           | no credential, or more than one, in the environment; a credential toward a plaintext endpoint                |

Treat every refusal as a no, as the examples above do: fail closed.

## Identifiers and selectors

Each SDK reads and writes Permguard's names in their one canonical form, with the shared vectors of the Permguard contracts: identifiers such as `permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01`, ledger references, and selectors such as `plane/data/tenant/application/profile/native/zone/<zone id>/*`.
Another spelling, another resource profile than `native`, none where a zone follows, or `profile/*` is refused, never normalised.

## Go deeper

- [Data Plane](/data-plane): what it decides with, and where it runs.
- [Authority Plane](/authority-plane): identifiers, rights and the token's profiles.
- [Platform Plane](/platform-plane): the document every SDK reads first.
- [Getting Started](/how-it-works/getting-started): from an empty folder to the first answer.
