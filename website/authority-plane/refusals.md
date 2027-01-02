---
pageClass: pg-page-concepts
title: Refusals & SIEM
description: Every refusal the Authority Plane and the Planes answer, with its stable code, and how to send the token refusals to a SIEM from JSON logs on standard output.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Authority Plane</div>
  <h1>Refusals in your SIEM.</h1>
  <p>Every refusal has a stable code, and every refused token request and every refused token is one JSON line on standard output, ready for the collector you already run.</p>
</div>

A SIEM is the system your security team watches: it gathers the logs of many products and raises an alert when a pattern looks like an attack.
Permguard needs nothing installed for it.
The Authority Plane refuses a token request, and a Plane refuses a token, telling the caller no more than the standard error.
The reason, the client and the address go to the log, where your security tooling reads them.

## At the token endpoint

`POST /authority/v1/token` answers a refusal as OAuth 2.0 does, with `error` and `error_description`, and never says why a credential failed.

| `error`                         | HTTP | When the token endpoint answers it                                                                                          |
| ------------------------------- | ---: | --------------------------------------------------------------------------------------------------------------------------- |
| `invalid_request`               |  400 | the request is malformed: a parameter missing or not of its form                                                            |
| `invalid_client`                |  401 | the credential does not verify by an `active` Identity Source its identity admits, or a JWT is refused at a step of its own |
| `invalid_scope`                 |  400 | `scope` asks an operation the identity's permissions do not give for that destination                                       |
| `invalid_target`                |  400 | `resource` is not a destination of the caller's identity (RFC 8707)                                                         |
| `invalid_authorization_details` |  400 | `authorization_details` is malformed, of another `type`, or beyond the identity's permissions (RFC 9396)                    |
| `unsupported_grant_type`        |  400 | a grant other than `client_credentials`                                                                                     |
| `tenant_unknown`                |  400 | a principal of a tenant the Authority Plane does not hold                                                                   |
| `tenant_forbidden`              |  403 | an element outside the caller's tenant: the stored assignments broke tenant containment, and the refusal is recorded        |
| `tenant_fenced`                 |  403 | a principal of a tenant that is suspended or being deleted                                                                  |
| `use_dpop_nonce`                |  400 | the DPoP proof lacks the replica's current nonce: sign again with the `DPoP-Nonce` given, once                              |
| `invalid_dpop_proof`            |  400 | the DPoP proof does not verify, or a request proves no key: no token is issued without one                                  |
| `dpop_proof_replayed`           |  400 | a DPoP proof this replica has already seen                                                                                  |
| `slow_down`                     |  429 | too many requests from one client this minute                                                                               |
| `rate_limited`                  |  429 | an `oidc` source holds too many client assertions unexpired, or an `x509` source too many certificates: ask again later     |
| `temporarily_unavailable`       |  503 | the Authority Plane cannot issue now                                                                                        |

A Plane answers a DPoP proof it refuses with `401`, the same codes, and a `WWW-Authenticate: DPoP` challenge; on `use_dpop_nonce` it also gives a fresh `DPoP-Nonce`, and the client signs again with it, once.

A JWT of an `oidc` source refused at one of its steps is answered `invalid_client` too, naming no source, so a caller learns nothing of the sources or their keys; the log and the Authority Plane's trail record the step's reason:

| Reason                | The JWT presented                                                                                         |
| --------------------- | --------------------------------------------------------------------------------------------------------- |
| `assertion_malformed` | is no compact JWS, or lacks `iss`, `aud`, `exp`, `jti` or the source's claim                              |
| `issuer_unknown`      | names an `iss` no `active` `oidc` source holds                                                            |
| `jwks_stale`          | is of a source whose JWKS is past its `max_age` without a good fetch                                      |
| `assertion_signature` | names a key the JWKS in force lacks, or its signature does not verify                                     |
| `assertion_audience`  | names another `aud` than the source's `audience`                                                          |
| `assertion_expired`   | has expired, or its `exp` lies further ahead than the source's `max_lifetime`                             |
| `assertion_replayed`  | carries a `jti` already admitted for its issuer, whichever source admitted it: a JWT is spent at `/token` |

## A source near its bound of certificates

The Authority Plane records each certificate of an `x509` source it gives a token, until that certificate ends, so a CRL read later denies its key.
A source records at most 100000.
At that number a certificate it has not recorded yet is answered `rate_limited`, `429`; those it has recorded, and every other source, are served.

`permguard_authority_certificates_recorded` is the most one source records, measured every minute: raise an alert at 80000.
The log names the source once when it reaches 80 %, `authority.certificates_near_bound`, and again at each request refused at the bound, `authority.certificates_saturated`.

A record ends when its certificate does, so a source holds one for each certificate its CAs issued that is still valid:

- **Before the bound, issue certificates that end sooner.**
  One of ninety days renewed every day leaves ninety records for one workload; one of a day, one or two.
- **Before the bound, give a part of the workloads a CA of their own**, in a source of its own: each source has its own bound.
- **At the bound, retire the source and create another with the same CA.**
  The new source starts from no record, and the identities get tokens again once they admit it.
  The retired one keeps its records until they end, and a CRL of the CA still denies their keys.

## A change past what a Host reads

The Authority Plane publishes, in one signed document, every Identity Source that an identity of Hosts or of Planes admits, with its CA certificates and its CRLs, and every Host verifies its peers by it.
A Host reads at most 4096 sources and 1 MiB of it, 1048576 bytes.
One source may hold 16 CRLs of 256 KiB, so one that proves the infrastructure meets this limit before its own.
The document carries a CRL in base64 twice: a revoked certificate takes some 70 bytes of it, or 95 with a reason, when its serial number has 20 octets, so some eleven to fifteen thousand of them fill it.

A change that would pass the limit is refused `invalid_argument`, `400`, and nothing of it is written: a source, or an identity that admits one.
The refusal says how large the document would be, the limit and the way out.
A CRL the Authority Plane fetches and that would pass it is not kept: the one held stays in force until its bound, and `permguard authority identity-sources get` shows why in `fetch_failed`.
It revokes all the same: the key of each certificate it lists that got a token is denied, and the tokens of that certificate end.
A certificate this Authority Plane never gave a token is judged by the CRL held, so one that only the new CRL lists may still get a first token: the next fetch of that CRL ends it and denies its key.
A change that makes the document smaller is never refused for it.

- **Give the Hosts and the Planes a CA of their own**, in a source of its own: its CRL lists their certificates alone.
  A source that no identity of theirs admits is not published, and may hold 16 full CRLs: see what its request weighs, below.
- **Publish shorter CRLs**, or fewer: a certificate that has ended leaves the next CRL, so certificates that end sooner make it shorter.

## What a tenant's Identity Sources weigh together

Each source has its bounds, and a tenant holds up to 64 of them.
What they weigh together has none of its own: a CRL that has grown is never refused for the sources beside it.
Two limits still meet that weight, in one request and in one change, and one meets each source by itself, in its record.

**One request is read up to `limits.body_bytes`**, 1048576 bytes unless the Authority Plane's configuration says otherwise.
A create, an update or an `apply` past it is refused `body_too_large`, `413` over HTTP and `INVALID_ARGUMENT` over gRPC, and the refusal names the setting.
A source with its 16 CRLs of 256 KiB each makes a request of some 5.8 MB, so it takes a `limits.body_bytes` of 6291456, 6 MiB, or more.
`limits.inflight_body_bytes`, 16777216 unless it is set, is what the requests of authenticated callers hold together while they are read: a server does not start with one below `limits.body_bytes`, and several large requests at once need more of it.

**An `export` that its own `apply` would not take back is refused** `export_too_large`, and no file is written.
The refusal says what the document weighs and the value of `limits.body_bytes` that takes it: set it, restart the Authority Plane and export again.
`permguard authority … --file` reads 64 MiB, 67108864 bytes, and leaves the rest to the Authority Plane.

**One source is recorded whole in the audit trail, up to 30720 bytes, 30 KiB**, its CA certificates with it and each CRL by its digest and its dates.
A source past it is refused `invalid_argument`, `400`, before anything is written, dry run included: the refusal says how large the record would be and what weighs in it.
A certificate takes some 2000 bytes of it with an RSA key of 4096 bits, and some 700 with an elliptic-curve key of 256: fourteen anchors of the first kind and five CRLs, each with the certificate of its `issuer`, pass it.
Divide such a source in two, or give it CAs with elliptic-curve keys.

**One change is written up to 16777216 bytes, 16 MiB, when the Authority Plane keeps its state on a volume.**
No setting raises it, and PostgreSQL has no such limit.
A change past it, such as an `apply` with `--prune` that retires many heavy sources, is refused `invalid_argument` before anything of it is written, dry run included.
Make it in two: apply a file that still holds some of the sources to retire, then the file without them.

## On every Plane

The management and Plane APIs answer a refusal with its `class`, `code` and `message`, the same codes over HTTP and gRPC, as `contracts/codes.json` registers them.
These are the codes of identities, Identity Sources, permissions, tenants and memberships.

| Code                        | HTTP | gRPC                  | When                                                                                                                                                                                       |
| --------------------------- | ---: | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `tenant_forbidden`          |  403 | `PERMISSION_DENIED`   | a principal of type `application` reaches outside its tenant, or is given a permission its tenant may not hold; an identity of a type its tenant does not admit                            |
| `tenant_unknown`            |  400 | `INVALID_ARGUMENT`    | a tenant the Authority Plane does not hold, when an identity is written or at `/token`                                                                                                     |
| `tenant_fenced`             |  403 | `PERMISSION_DENIED`   | a call about a tenant its fence does not serve                                                                                                                                             |
| `tenant_deleted`            |  409 | `FAILED_PRECONDITION` | `zones create` under a tenant whose tombstone the Control Plane holds                                                                                                                      |
| `fence_transition`          |  409 | `FAILED_PRECONDITION` | a fence change other than `open` and `suspended` to each other, or either to `deleting`                                                                                                    |
| `deletion_incomplete`       |  409 | `FAILED_PRECONDITION` | `gc tenant run` before every participant replica is cleaned or excluded, or while a zone or a hold is left                                                                                 |
| `permission_unknown`        |  400 | `INVALID_ARGUMENT`    | a permission or an operation the catalogue does not define                                                                                                                                 |
| `permission_forbidden`      |  403 | `PERMISSION_DENIED`   | an identity that covers a Host or a Plane given a permission other than a member permission                                                                                                |
| `subject_outside_source`    |  400 | `INVALID_ARGUMENT`    | an exact identity whose subject its source does not map to its Permguard ID                                                                                                                |
| `owner_forbidden`           |  403 | `PERMISSION_DENIED`   | a change of an identity of a tenant the giver does not manage                                                                                                                              |
| `assignment_ceiling`        |  403 | `PERMISSION_DENIED`   | a gift beyond what the giver's own identity holds                                                                                                                                          |
| `admin_lockout`             |  409 | `FAILED_PRECONDITION` | a change that would leave no administrator proved by an `active` `x509` source with `identities.write` on `plane/authority`                                                                |
| `assignment_widening`       |  409 | `FAILED_PRECONDITION` | a removal that would let a shorter identity or destination give more, without `--allow-widen`                                                                                              |
| `cluster_conflict`          |  409 | `FAILED_PRECONDITION` | a second Control Plane destination for a Data Plane's identity                                                                                                                             |
| `barrier_unmet`             |  409 | `FAILED_PRECONDITION` | a moved Data Plane's new Control Plane, or a fence exclusion, without a barrier that holds                                                                                                 |
| `export_too_large`          |  409 | `FAILED_PRECONDITION` | an `export` that its own `apply` would not take back: see What a tenant's Identity Sources weigh together, above                                                                           |
| `plan_approvals_missing`    |  409 | `FAILED_PRECONDITION` | a change dual control holds, asked without an approved plan: the plan is named                                                                                                             |
| `identity_source_forbidden` |  403 | `PERMISSION_DENIED`   | a tenant's Identity Source whose rules map outside that tenant's identity pool; a source of type `application` toward an identity of type `administration`, a Host or a Plane              |
| `trust_widening`            |  409 | `FAILED_PRECONDITION` | a removal that would let a source the removed identity did not admit prove what it covered, without `--allow-widen`                                                                        |
| `infrastructure_mismatch`   |  400 | `INVALID_ARGUMENT`    | a shared Plane other than the one the Platform Plane names, or one in its `history` asked to write; an identity of a Host or a Plane that admits a source the Platform Plane does not name |
| `idempotency_conflict`      |  409 | `FAILED_PRECONDITION` | an idempotency key used again with another request                                                                                                                                         |
| `invalid_selector`          |  400 | `INVALID_ARGUMENT`    | a selector without its tenant or `profile/native`, or with another profile                                                                                                                 |
| `grant_outside_lineage`     |  400 | `INVALID_ARGUMENT`    | a grant or a request outside its parent grant                                                                                                                                              |
| `registration_clone`        |  409 | `FAILED_PRECONDITION` | a key registration under another boot beside a live session: two copies of one volume                                                                                                      |
| `registration_stale`        |  409 | `FAILED_PRECONDITION` | a key registration that skips or forks the history, or a lower generation                                                                                                                  |
| `restore_not_reconciled`    |  503 | `UNAVAILABLE`         | a restored Plane asked to serve before `restore reconcile`                                                                                                                                 |
| `ledger_expired`            |  503 | `UNAVAILABLE`         | a Data Plane's mirror of the zone is older than `dataPlane.mirrors.expire_after`                                                                                                           |

A token that does not verify is answered `401`, `unauthenticated`, and an operation its token does not hold `403`, `forbidden`: the reason goes to the log, never to the caller.
Two codes are no answer at all: a Host stops at start with `spaces_mismatch` when its configuration names other spaces than its registry, and reports `platform_changed` in its health and to the Inventory Plane when its Platform Plane publishes a document it does not follow.

The SDKs and the CLI add their own, raised before anything is sent: `identity_mismatch` when a server's certificate names another identifier than the one expected, `tls_client_certificate_required` when a listener runs mutual TLS and the credential has no certificate to show, a JWT or a DPoP token given, and `connect_failed` when a server was never reached.
The CLI answers a management command `management_external`, exit 64, naming where the identities are managed, when the Authority Plane's discovery declares no management level.

## Logs as JSON

A Server writes its log to standard output.
`PERMGUARD_LOG_FORMAT=json`, or `log: { format: json }` in the configuration file, makes it one JSON object per line, every field at the top level.

```sh
docker run -d --name permguard \
  -e PERMGUARD_LOG_FORMAT=json \
  -p 5443:5443 -p 6443:6443 -p 7443:7443 -p 8443:8443 \
  -v "$PWD/permguard.yml:/etc/permguard/config.yml:ro" \
  ghcr.io/permguard/permguard/all-in-one:${VERSION}
```

Ship standard output with the collector your platform already runs: a Kubernetes log agent, a Docker logging driver, or an OpenTelemetry Collector reading container logs.
Filter on `event.name` to keep only what the SIEM needs.

## The token refusals in the log

`authority.token_refused` is written by the Authority Plane for every token request it refuses.

```json
{"timestamp":"2026-12-10T15:10:06.757135Z","level":"INFO","message":"a token request was refused","event.name":"authority.token_refused","component":"authority-plane","reason":"invalid_client","client_id":"permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders","source":"127.0.0.1","target":"permguard_authority_plane::authority","spans":[{"request.id":"d160201add7c01b9","name":"request"}]}
```

| Field        | What it holds                                                                     |
| ------------ | --------------------------------------------------------------------------------- |
| `reason`     | the `error` answered, from the table above, or the step's reason of a JWT refused |
| `client_id`  | the identifier the caller named, when it has the form of one; `unknown` else      |
| `source`     | the caller's address, as the listener saw it or as a trusted proxy forwarded it   |
| `request.id` | the request's id, which the answer carries back in `X-Request-Id`                 |

`authz.token_refused` is written by a Plane, and by the Host, for every token it refuses.

```json
{"timestamp":"2026-12-10T15:10:06.812143Z","level":"INFO","message":"an access token was refused","event.name":"authz.token_refused","component":"host","step":2,"reason":"its key is not in the held authority.tokens set","kid":"","iss":"","sub":"","client_id":"","jti":"","target":"permguard_host::authz::access_tokens","spans":[{"request.id":"032b77e100780c20","name":"request"}]}
```

| Field             | What it holds                                                                                 |
| ----------------- | --------------------------------------------------------------------------------------------- |
| `step`            | the verification step that refused it, below                                                  |
| `reason`          | why, in a few words                                                                           |
| `kid` `iss`       | the key and the issuer the token names, empty when it does not read                           |
| `sub` `client_id` | the identifier the token names, and the client it was issued to                               |
| `jti` `exp`       | the token's id, which `permguard authority tokens list` shows, and its expiry when it has one |

| Step | What it checks                                                                                     |
| ---: | -------------------------------------------------------------------------------------------------- |
| 1    | the token's form: a compact JWS whose header and claims read                                       |
| 2    | an access token, signed with a key of the Authority Plane's `tokens` set this Plane holds          |
| 3    | the signature                                                                                      |
| 4    | the issuer, an `aud` that is this Plane, a `sub` that is an identifier, and its `permguard_tenant` |
| 5    | its times                                                                                          |
| 6    | its status list: revoked, and the list's own freshness                                             |
| 7    | its key: the certificate on a mutual TLS connection for `cnf.x5t#S256`, a DPoP proof for `cnf.jkt` |

`authz.dpop_refused` is written for a DPoP proof refused, with its `error.code`.
Neither line carries a private key, a JWT, a proof or a token.

## Alerts worth raising

| Pattern                                                       | What it may mean                                                       |
| ------------------------------------------------------------- | ---------------------------------------------------------------------- |
| many `invalid_client` from one `source`                       | someone presenting stolen certificates or forged JWTs                  |
| `invalid_client` for one `client_id` from an unknown `source` | a credential leaked, or a client moved: check with its owner           |
| `tenant_forbidden` at the token endpoint                      | stored assignments that broke tenant containment: read the audit trail |
| `slow_down` from one `source`                                 | a client in a loop, or a flood                                         |
| `authz.token_refused` at step 7                               | a token used without the key it is bound to: a copy                    |
| `authz.token_refused` at step 4, another audience             | a token sent to a Plane it was not issued for                          |
| `authz.token_refused` at step 6, `revoked`                    | a revoked client still trying                                          |
| `authz.dpop_refused` with `dpop_proof_replayed`               | a DPoP proof sent twice: a replayed request                            |

## The audit trail keeps no address

The audit trail records every refused token request too, with its client and reason, and without the address.
That is by design: the trail is evidence of who did what, kept for years, and an address is network data that belongs to the log, its retention and its access rules.
The address is in the log line, for the SIEM.
