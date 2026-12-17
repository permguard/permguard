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

| `error`                         | HTTP | When the token endpoint answers it                                                                              |
| ------------------------------- | ---: | --------------------------------------------------------------------------------------------------------------- |
| `invalid_request`               |  400 | the request is malformed: a parameter missing or not of its form                                                |
| `invalid_client`                |  401 | the credential does not verify: an unknown or wrong key, or a certificate no `active` authority attests         |
| `invalid_scope`                 |  400 | `scope` asks an operation the rights do not give for that destination                                           |
| `invalid_target`                |  400 | `resource` is not a destination of the caller's entry (RFC 8707)                                                |
| `invalid_authorization_details` |  400 | `authorization_details` is malformed, of another `type`, or beyond the rights (RFC 9396)                        |
| `unsupported_grant_type`        |  400 | a grant other than `client_credentials`                                                                         |
| `tenant_unknown`                |  400 | a principal of a tenant the Authority Plane does not hold                                                       |
| `tenant_forbidden`              |  403 | an element outside the caller's tenant: the stored rights broke tenant containment, and the refusal is recorded |
| `tenant_fenced`                 |  403 | a principal of a tenant that is suspended or being deleted                                                      |
| `use_dpop_nonce`                |  400 | the DPoP proof lacks the replica's current nonce: sign again with the `DPoP-Nonce` given, once                  |
| `invalid_dpop_proof`            |  400 | the DPoP proof does not verify                                                                                  |
| `dpop_proof_replayed`           |  400 | a DPoP proof this replica has already seen                                                                      |
| `slow_down`                     |  429 | too many requests from one client this minute                                                                   |
| `temporarily_unavailable`       |  503 | the Authority Plane cannot issue now                                                                            |

A Plane answers a DPoP proof it refuses with `401`, the same codes, and a `WWW-Authenticate: DPoP` challenge; on `use_dpop_nonce` it also gives a fresh `DPoP-Nonce`, and the client signs again with it, once.

## On every Plane

The management and Plane APIs answer a refusal with its `class`, `code` and `message`, the same codes over HTTP and gRPC, as `contracts/codes.json` registers them.
These are the codes of identities, rights, tenants and memberships.

| Code                      | HTTP | gRPC                  | When                                                                                                                                             |
| ------------------------- | ---: | --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `tenant_forbidden`        |  403 | `PERMISSION_DENIED`   | a principal of type `application` reaches outside its tenant, or is given a role its tenant may not hold; `zones create --tenant administration` |
| `tenant_unknown`          |  400 | `INVALID_ARGUMENT`    | a tenant the Authority Plane does not hold, at `rights set` or at `/token`                                                                       |
| `tenant_fenced`           |  403 | `PERMISSION_DENIED`   | a call about a tenant its fence does not serve                                                                                                   |
| `tenant_deleted`          |  409 | `FAILED_PRECONDITION` | `zones create` under a tenant whose tombstone the Control Plane holds                                                                            |
| `fence_transition`        |  409 | `FAILED_PRECONDITION` | a fence change other than `open` and `suspended` to each other, or either to `deleting`                                                          |
| `deletion_incomplete`     |  409 | `FAILED_PRECONDITION` | `gc tenant run` before every participant replica is cleaned or excluded, or while a zone or a hold is left                                       |
| `role_unknown`            |  400 | `INVALID_ARGUMENT`    | a role or an operation the Authority Plane does not define                                                                                       |
| `role_forbidden`          |  403 | `PERMISSION_DENIED`   | an entry that covers a Host or a Plane given a role other than a member role                                                                     |
| `owner_forbidden`         |  403 | `PERMISSION_DENIED`   | a rights change on an entry of an owner the giver does not manage                                                                                |
| `rights_ceiling`          |  403 | `PERMISSION_DENIED`   | a gift beyond what the giver's own entry holds                                                                                                   |
| `rights_lockout`          |  409 | `FAILED_PRECONDITION` | a change that would leave no attested administrator with `rights.write` on `plane/authority`                                                     |
| `rights_widening`         |  409 | `FAILED_PRECONDITION` | a removal that would let a shorter entry give more, without `--allow-widen`                                                                      |
| `cluster_conflict`        |  409 | `FAILED_PRECONDITION` | a second Control Plane destination for a Data Plane's entry                                                                                      |
| `barrier_unmet`           |  409 | `FAILED_PRECONDITION` | a moved Data Plane's new Control Plane, or a fence exclusion, without a barrier that holds                                                       |
| `plan_approvals_missing`  |  409 | `FAILED_PRECONDITION` | a change dual control holds, asked without an approved plan: the plan is named                                                                   |
| `authority_forbidden`     |  403 | `PERMISSION_DENIED`   | a tenant's authority given a prefix outside that tenant's identifiers                                                                            |
| `trust_widening`          |  409 | `FAILED_PRECONDITION` | retiring or narrowing an authority would let a shorter one attest what it covered, without `--allow-widen`                                       |
| `infrastructure_mismatch` |  400 | `INVALID_ARGUMENT`    | a shared Plane other than the one the Platform Plane names, or one in its `history` asked to write                                               |
| `idempotency_conflict`    |  409 | `FAILED_PRECONDITION` | an idempotency key used again with another request                                                                                               |
| `invalid_selector`        |  400 | `INVALID_ARGUMENT`    | a selector without its tenant or `profile/native`, or with another profile                                                                       |
| `grant_outside_lineage`   |  400 | `INVALID_ARGUMENT`    | a grant or a request outside its parent grant                                                                                                    |
| `registration_clone`      |  409 | `FAILED_PRECONDITION` | a key registration under another boot beside a live session: two copies of one volume                                                            |
| `registration_stale`      |  409 | `FAILED_PRECONDITION` | a key registration that skips or forks the history, or a lower generation                                                                        |
| `restore_not_reconciled`  |  503 | `UNAVAILABLE`         | a restored Plane asked to serve before `restore reconcile`                                                                                       |
| `ledger_expired`          |  503 | `UNAVAILABLE`         | a Data Plane's mirror of the zone is older than `dataPlane.mirrors.expire_after`                                                                 |

A token that does not verify is answered `401`, `unauthenticated`, and an operation its token does not hold `403`, `forbidden`: the reason goes to the log, never to the caller.
Two codes are no answer at all: a Host stops at start with `spaces_mismatch` when its configuration names other spaces than its registry, and reports `platform_changed` in its health and to the Inventory Plane when its Platform Plane publishes a document it does not follow.

The SDKs and the CLI add their own, raised before anything is sent: `identity_mismatch` when a server's certificate names another identifier than the one expected, `tls_client_certificate_required` when a listener runs mutual TLS and the credential is an access key, and `connect_failed` when a server was never reached.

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
{"timestamp":"2026-12-10T15:10:06.757135Z","level":"INFO","message":"a token request was refused","event.name":"authority.token_refused","component":"authority-plane","reason":"invalid_client","client_id":"pgak_AAAAAAAAAAAAAAAAAAAA","source":"127.0.0.1","target":"permguard_authority_plane::authority","spans":[{"request.id":"d160201add7c01b9","name":"request"}]}
```

| Field        | What it holds                                                                                  |
| ------------ | ---------------------------------------------------------------------------------------------- |
| `reason`     | the `error` answered, from the table above                                                     |
| `client_id`  | the access key or the identifier the caller named, when it has the form of one; `unknown` else |
| `source`     | the caller's address, as the listener saw it or as a trusted proxy forwarded it                |
| `request.id` | the request's id, which the answer carries back in `X-Request-Id`                              |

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
|    1 | the token's form: a compact JWS whose header and claims read                                       |
|    2 | an access token, signed with a key of the Authority Plane's `tokens` set this Plane holds          |
|    3 | the signature                                                                                      |
|    4 | the issuer, an `aud` that is this Plane, a `sub` that is an identifier, and its `permguard_tenant` |
|    5 | its times                                                                                          |
|    6 | its status list: revoked or suspended, and the list's own freshness                                |
|    7 | its key: the certificate on a mutual TLS connection for `cnf.x5t#S256`, a DPoP proof for `cnf.jkt` |

`authz.dpop_refused` is written for a DPoP proof refused, with its `error.code`.
Neither line carries a secret key, a proof or a token.

## Alerts worth raising

| Pattern                                                       | What it may mean                                                  |
| ------------------------------------------------------------- | ----------------------------------------------------------------- |
| many `invalid_client` from one `source`                       | someone guessing secret keys or presenting stolen certificates    |
| `invalid_client` for one `client_id` from an unknown `source` | a key leaked, or a client moved: check with its owner             |
| `tenant_forbidden` at the token endpoint                      | stored rights that broke tenant containment: read the audit trail |
| `slow_down` from one `source`                                 | a client in a loop, or a flood                                    |
| `authz.token_refused` at step 7                               | a token used without the key it is bound to: a copy               |
| `authz.token_refused` at step 4, another audience             | a token sent to a Plane it was not issued for                     |
| `authz.token_refused` at step 6, `revoked or suspended`       | a revoked client still trying                                     |
| `authz.dpop_refused` with `dpop_proof_replayed`               | a DPoP proof sent twice: a replayed request                       |

## The audit trail keeps no address

The audit trail records every refused token request too, with its client and reason, and without the address.
That is by design: the trail is evidence of who did what, kept for years, and an address is network data that belongs to the log, its retention and its access rules.
The address is in the log line, for the SIEM.
