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

The development all-in-one of [Getting Started](/how-it-works/getting-started) serves its Data Plane over TLS, `grpcs://localhost:7443`, under the local authority its first start wrote, copied to `/tmp/permguard-tls/ca.pem`.
Its configuration lets anyone ask for a decision, so the client needs no credential, only that authority.

<!--@include: ../snippets/sdk-check.md-->

A credential is never sent in the clear: an SDK given one refuses an `http://` or `grpc://` endpoint.

## In production

A Data Plane admits a call only with a token of its partition's Authority Plane, issued for that Data Plane, whose identity's permissions give `decision.evaluate` on the zone asked.
The client below names the Data Plane by its identifier, takes the one credential the environment names, and sends the tenant beside the zone.

<!--@include: ../snippets/sdk-credentials.md-->

| SDK     | The Data Plane                      | The credential           | The tenant                 | Prove the Data Plane       |
| ------- | ----------------------------------- | ------------------------ | -------------------------- | -------------------------- |
| Python  | `resource=`                         | `Credential.from_env()`  | `EvaluateRequest(tenant=)` | `expect_identifier=True`   |
| Go      | `WithResource`                      | `CredentialFromEnv()`    | `EvaluateRequest.Tenant`   | `WithExpectIdentifier()`   |
| Java    | `Client.Options.builder().resource` | `Credential.fromEnv()`   | `.tenant(...)`             | `.expectIdentifier(true)`  |
| .NET    | `ClientOptions.Resource`            | `Credential.FromEnv()`   | `EvaluateRequest.Tenant`   | `ExpectIdentifier = true`  |
| Node.js | `resource`                          | `Credential.fromEnv()`   | `tenant`                   | `expectIdentifier: true`   |
| Rust    | `with_resource`                     | `credential::from_env()` | `EvaluateRequest.tenant`   | `with_expect_identifier()` |

## The credential, from the environment

These are the only variables an SDK reads, the same in all six, and the same names a Host and the command line read for their own credential.
`from_env` takes the one credential they name, and refuses none or more than one with the code `usage`, naming the variables.

| Variable                                                | What it names                                                                                                        |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `PERMGUARD_PLATFORM_ENDPOINT`                           | the Platform Plane, where the SDK reads which Authority Plane to ask and its issuer                                  |
| `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY` | a certificate of an `x509` Identity Source the application's identity admits, and its key                            |
| `PERMGUARD_CREDENTIAL_CHAIN`                            | with the certificate, the intermediates up to the source's CA, when there are any                                    |
| `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`                    | the SPIFFE Workload API, which gives the application its X.509-SVID                                                  |
| `PERMGUARD_CREDENTIAL_SPIFFE_ID`                        | with the socket, the SPIFFE ID to take when it gives more than one SVID                                              |
| `PERMGUARD_CREDENTIAL_JWT_FILE`                         | a file holding one JWT of an `oidc` Identity Source, read again for each token, which the issuer's agent keeps fresh |

```bash
PERMGUARD_PLATFORM_ENDPOINT=https://platform.acme.com:11443
PERMGUARD_CREDENTIAL_CERT=/etc/orders/permguard/orders.pem
PERMGUARD_CREDENTIAL_KEY=/etc/orders/permguard/orders.key
```

`SPIFFE_ENDPOINT_SOCKET` alone is no credential: an application on a machine that runs a SPIFFE agent keeps the credential its environment names.

## The credential, in code

The credential is one open abstraction of each SDK, `Credential` (`ICredential` in .NET), an interface, a trait or an abstract class in the language's idiom, the same shape in the six.
The client asks it two things: the certificate to show on the connection, if any, and a token for `resource`, bound as the listener asks.

| Built in    | Python                                          | What it is                                                                                                                                         |
| ----------- | ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Certificate | `Credential.from_files(cert=…, key=…, chain=…)` | a certificate with its key, `chain` optional; the files are read again when they change                                                            |
| SPIFFE      | `Credential.from_spiffe(socket=…, spiffe_id=…)` | an X.509-SVID from the Workload API, the socket `SPIFFE_ENDPOINT_SOCKET` names when none is given; `spiffe_id` when the socket gives more than one |
| JWT         | `Credential.from_jwt_file(path)`                | a JWT of an `oidc` source in a file, read when the credential is made and again for each token                                                     |
| JWT         | `Credential.from_jwt_provider(provider)`        | a function of the application that returns a fresh JWT of an `oidc` source                                                                         |
| Token given | `Credential.from_token(token, key=…, cert=…)`   | a token you got elsewhere, with the key it is bound to, and its certificate when it is bound to one; never renewed                                 |
| From env    | `Credential.from_env()`                         | the one credential the variables above name                                                                                                        |

Each SDK writes them in its own idiom, and the client takes the credential as one of its options:

| SDK     | The abstraction                 | The built-ins                                                                                                                                                                           | Given to the client                      |
| ------- | ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| Python  | `Credential`, an abstract class | `Credential.from_env()`, `from_files`, `from_spiffe`, `from_jwt_file`, `from_jwt_provider`, `from_token`                                                                                | `Client(…, credential=…)`                |
| Go      | `Credential`, an interface      | `CredentialFromEnv()`, `CredentialFromFiles`, `CredentialFromSPIFFE`, `CredentialFromJWTFile`, `CredentialFromJWTProvider`, `CredentialFromToken`, `CredentialFromTokenWithCertificate` | `WithCredential(…)`                      |
| Java    | `Credential`, an interface      | `Credential.fromEnv()`, `fromFiles`, `fromSpiffe`, `fromJwtFile`, `fromJwtProvider`, `fromToken`                                                                                        | `Client.Options.builder().credential(…)` |
| .NET    | `ICredential`, an interface     | `Credential.FromEnv()`, `FromFiles`, `FromSpiffe`, `FromJwtFile`, `FromJwtProvider`, `FromToken`                                                                                        | `ClientOptions.Credential`               |
| Node.js | `Credential`, an interface      | `Credential.fromEnv()`, `fromFiles`, `fromSpiffe`, `fromJwtFile`, `fromJwtProvider`, `fromToken`, each answering at once; the credential's own methods are `async`                      | `credential`                             |
| Rust    | `Credential`, a trait           | `credential::from_env()`, `from_files`, `from_spiffe`, `from_jwt_file`, `from_jwt_provider`, `from_token`, `from_token_with_certificate`                                                | `ClientOptions::with_credential(…)`      |

A credential of your own, for another kind of Identity Source, implements the same abstraction in a package of yours, and the SDK takes it as it takes a built-in one, with no change to the SDK.

A JWT is presented at the Authority Plane as a client assertion, with a DPoP proof of a key the SDK makes in memory, so its token is bound to that key.
A given token comes with the key it is bound to: a DPoP token with the private key of its `cnf.jkt`, or a certificate-bound one with its certificate and key.

Files are read again when they change, and an SVID once half its validity has passed: a new certificate gets a new token, shown on a new connection.
While what is read holds no certificate and its key, a file halfway through a replacement, a key that is not its certificate's, or an SVID the Workload API does not give, the certificate held keeps serving until it expires, and never after.

## Key files are checked

A private key or a JWT file is read only as the Permguard CLI reads its own: the reader's file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret.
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
| JWT                 | `cnf.jkt`, `Authorization: DPoP`, a DPoP proof per call | refused before anything is sent, `tls_client_certificate_required` |
| Given DPoP token    | as given, with a DPoP proof by its key                  | refused before anything is sent, `tls_client_certificate_required` |
| Given bound token   | refused: it needs its certificate on mutual TLS         | as given, beside its certificate                                   |

A DPoP proof carries the nonce its connection's replica gave.
Refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Every token is bound to a key: the Authority Plane issues none without one, and a Plane refuses a token that carries none.

## Which Data Plane answered

A client trusts a server by its DNS name, under the system's trusted CAs or the PEM file you give it.
Where a decision must be proved to come from that Data Plane, ask the SDK to check that the server's certificate names `resource` as its one URI SAN, the Data Plane's credential.
Any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The Python SDK checks it over `https://` only, since its gRPC library shows no client the peer certificate: over `grpcs://` the option is refused, `usage`.

## The tenant beside the zone

Every zone belongs to a tenant, and a decision request names it beside the zone: `tenant`, `platform` when left out, an Account ID of 16 digits otherwise.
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

Each SDK reads and writes Permguard's names in their one canonical form, with the shared vectors of the Permguard contracts: identifiers such as `permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01`, ledger references, and selectors such as `plane/data/tenant/platform/profile/native/zone/<zone id>/*`.
Another spelling, another resource profile than `native`, none where a zone follows, or `profile/*` is refused, never normalised.

## Go deeper

- [Data Plane](/data-plane): what it decides with, and where it runs.
- [Authority Plane](/authority-plane): identities, Identity Sources, permissions and the token's profiles.
- [Platform Plane](/platform-plane): the document every SDK reads first.
- [Getting Started](/how-it-works/getting-started): from an empty folder to the first answer.
