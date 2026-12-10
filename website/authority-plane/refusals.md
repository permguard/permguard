---
pageClass: pg-page-concepts
title: Refusals & SIEM
description: Send the Authority Plane's and the Planes' token refusals to a SIEM, from JSON logs on standard output, and the alerts worth raising on them.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Authority Plane</div>
  <h1>Refusals in your SIEM.</h1>
  <p>Every refused token request and every refused token is one JSON line on standard output, ready for the collector you already run.</p>
</div>

A SIEM is the system your security team watches: it gathers the logs of many products and raises an alert when a pattern looks like an attack.
Permguard needs nothing installed for it.
The Authority Plane refuses a token request, and a Plane refuses a token, telling the caller no more than the standard error.
The reason, the client and the address go to the log, where your security tooling reads them.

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

## The two refusals

`authority.token_refused` is written by the Authority Plane for every token request it refuses.

```json
{"timestamp":"2026-12-10T15:10:06.757135Z","level":"INFO","message":"a token request was refused","event.name":"authority.token_refused","component":"authority-plane","reason":"invalid_client","client_id":"pgak_AAAAAAAAAAAAAAAAAAAA","source":"127.0.0.1","target":"permguard_authority_plane::authority","spans":[{"request.id":"d160201add7c01b9","name":"request"}]}
```

| Field        | What it holds                                                                                        |
| ------------ | ---------------------------------------------------------------------------------------------------- |
| `reason`     | the OAuth 2.0 error: `invalid_client`, `invalid_request`, `invalid_scope`, `slow_down`, and the rest |
| `client_id`  | the access key the caller named, when it has the form of one; `unknown` otherwise                    |
| `source`     | the caller's address, as the listener saw it or as a trusted proxy forwarded it                      |
| `request.id` | the request's id, which the answer carries back in `X-Request-Id`                                    |

`authz.token_refused` is written by a Plane, and by the Host, for every token it refuses.

```json
{"timestamp":"2026-12-10T15:10:06.812143Z","level":"INFO","message":"an access token was refused","event.name":"authz.token_refused","component":"host","step":2,"reason":"its key is not in the held authority.tokens set","kid":"","iss":"","sub":"","client_id":"","jti":"","target":"permguard_host::authz::access_tokens","spans":[{"request.id":"032b77e100780c20","name":"request"}]}
```

| Field             | What it holds                                                                                 |
| ----------------- | --------------------------------------------------------------------------------------------- |
| `step`            | the verification step that refused it, 1 to 7; 7 is a certificate-bound token's check         |
| `reason`          | why, in a few words                                                                           |
| `kid` `iss`       | the key and the issuer the token names, empty when it does not read                           |
| `sub` `client_id` | the identity and the access key the token names                                               |
| `jti` `exp`       | the token's id, which `permguard authority tokens list` shows, and its expiry when it has one |

Neither line carries a secret key or a token.

## Alerts worth raising

| Pattern                                                       | What it may mean                                            |
| ------------------------------------------------------------- | ----------------------------------------------------------- |
| many `invalid_client` from one `source`                       | someone guessing secret keys: block the address             |
| `invalid_client` for one `client_id` from an unknown `source` | a key leaked, or a client moved: check with its owner       |
| `invalid_client` under `regulated` with a valid key           | a client asking without its certificate                     |
| `slow_down` from one `source`                                 | a client in a loop, or a flood                              |
| `authz.token_refused` at step 7                               | a token used without the certificate it is bound to: a copy |
| `authz.token_refused` at step 6, `revoked or suspended`       | a revoked client still trying                               |

## The audit trail keeps no address

The audit trail records every refused token request too, with its client and reason, and without the address.
That is by design: the trail is evidence of who did what, kept for years, and an address is network data that belongs to the log, its retention and its access rules.
The address is in the log line, for the SIEM.
