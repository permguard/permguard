---
pageClass: pg-page-concepts
title: Authority
description: Rights, roles, trusted authorities, service accounts, access keys and tokens on the Authority Plane, with the permguard authority commands.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>Rights, authorities and tokens.</h1>
  <p>The <code>authority</code> commands manage who may call Permguard and what each caller may do: the rights table, the authorities that attest identifiers, service accounts and their access keys, and the tokens.</p>
</div>

The `authority` commands talk to the Authority Plane the Platform Plane names, at the address it publishes, port 8443 in the shipped configurations.
Before anything is sent, the Authority Plane's certificate must name its identifier as its URI SAN: under `auth.client.platform_anchor` its chain is proved under the anchor, otherwise its DNS name is checked as well.
A secret is never printed: it is written once, to a new file only its owner reads.
[Authority Plane](../authority-plane) explains the model; this page is the commands.

## Connecting

| Flag                                 | Environment                                | Meaning                                                                 |
| ------------------------------------ | ------------------------------------------ | ----------------------------------------------------------------------- |
| `--platform-endpoint <URL>`          | `PERMGUARD_PLATFORM_ENDPOINT`              | where the Platform Plane is reached, which names the Authority Plane    |
| `--platform <IDENTIFIER>`            | `PERMGUARD_PLATFORM`                       | the Platform Plane's identifier, `…/platform-plane`                     |
| `--platform-anchor <FILE>`           | `PERMGUARD_PLATFORM_ANCHOR`                | the authority that attests the Platform Plane and the Authority Plane   |
| `--authority-tls-ca-file <FILE>`     | `PERMGUARD_AUTHORITY_TLS_CA_FILE`          | the CA the Authority Plane's DNS certificate is checked against         |
| `--authority-tls-server-name <NAME>` | `PERMGUARD_AUTHORITY_TLS_SERVER_NAME`      | the name its certificate is checked against, when it is not the host's  |
| `--tls-cert-file`, `--tls-key-file`  | `PERMGUARD_TLS_CERT_FILE`, `…KEY_FILE`     | an attestation: the credential at `/token`, and the certificate on mTLS |
| `--spiffe-socket <SOCKET>`           | `PERMGUARD_SPIFFE_SOCKET`                  | an X.509-SVID from the SPIFFE Workload API, used only when named        |
| `--access-key`, `--secret-key-file`  | `PERMGUARD_ACCESS_KEY`, `…SECRET_KEY_FILE` | a service account's access key: TLS listeners only                      |
| `--token-file <FILE>`                | `PERMGUARD_TOKEN_FILE`                     | a bearer token to use as it is, instead of obtaining one                |

One credential at a time: two configured together are refused.
`--authority-endpoint` is removed: the Platform Plane names the Authority Plane.
The CLI keeps the tokens it obtains in `tokens/` beside its configuration and renews them a minute before they expire; a token a Plane refuses, revoked by a rights change for instance, is dropped and asked again once, and the request sent once more.

The same settings live in the configuration file under `auth.client.*`, `tls.*` and `auth.token_file`; see [Configuration](./configuration#tls-and-credentials).

## rights

The rights table, keyed by identifier or prefix: each entry gives roles on selectors toward its destinations.

```sh
permguard authority rights list [OPTIONS]
permguard authority rights get [OPTIONS] <IDENTIFIER>
permguard authority rights set [OPTIONS] --resource <DESTINATION> --scope <ROLES@SELECTOR> <IDENTIFIER>
permguard authority rights delete [OPTIONS] <IDENTIFIER>
permguard authority rights explain [OPTIONS] --resource <DESTINATION> <IDENTIFIER>
permguard authority rights export [OPTIONS] --out <FILE>
permguard authority rights apply [OPTIONS] --file <FILE>
permguard authority rights bootstrap [OPTIONS] --identifier <IDENTIFIER>
```

| Command     | What it does                                                                               |
| ----------- | ------------------------------------------------------------------------------------------ |
| `list`      | every entry, each destination with its scopes, and the table's revision                    |
| `get`       | the entry whose key is exactly the one given                                               |
| `set`       | replaces the scopes of one destination of an entry, made when absent                       |
| `delete`    | removes one destination, or the whole entry, printing what applies after it                |
| `explain`   | which entry and destination apply to an identifier, and what a token would carry           |
| `export`    | writes the table but the built-in `admin` entry, with its revision, to a new file          |
| `apply`     | applies a file `export` wrote, in one change, against its revision                         |
| `bootstrap` | offline, every replica stopped: gives the first administrator the Authority Plane's rights |

| Flag                         | Meaning                                                                                           |
| ---------------------------- | ------------------------------------------------------------------------------------------------- |
| `--resource <DESTINATION>`   | a Plane's or a Host's identifier, or a prefix of them ending with `/`                             |
| `--scope <ROLES@SELECTOR>`   | `set`: roles comma separated, on a selector; repeated for each selector                           |
| `--expected-revision <N>`    | the revision of the entry's owner the change is made against                                      |
| `--barrier stopped\|expired` | `set`: the barrier a moved Data Plane gets its new Control Plane through                          |
| `--expire-after <DURATION>`  | `set` with `--barrier expired`: the Data Plane's `dataPlane.mirrors.expire_after`, such as `1h`   |
| `--max-session <DURATION>`   | `set` with `--barrier expired`: the longest session lease at the old Control Plane; an hour unset |
| `--plan <PLAN>`              | `set --barrier stopped` under `operations.dual_control`: the plan another principal approved      |
| `--allow-widen`              | `delete`, `apply`: a removal that lets a shorter entry or destination give more                   |
| `--prune`, `--dry-run`       | `apply`: remove the entries the file lacks; print the difference and apply nothing                |
| `--authority <FILE>`         | `bootstrap`: the authority that attests the administrator, as `attestations set` reads it         |

```sh
permguard authority rights set permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing \
  --scope "ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*"
permguard authority rights explain permguard://acme.com/global/eu-west-1/application/orders \
  --resource permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
permguard authority rights bootstrap --volume /var/lib/permguard --authority acme-ca.yml \
  --identifier permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario
```

`authority scopes get` and `set` are removed: `rights get` and `rights set` on the account's identifier, `…/authority-plane/tenants/<tenant>/service-account/<name>`, replace them.

## roles

The built-in roles, each with its operations and class; none is written.

```sh
permguard authority roles list [OPTIONS]
permguard authority roles get [OPTIONS] <ROLE>
```

## plans

A change `operations.dual_control` holds (`regulated`) is planned and refused `plan_approvals_missing`, naming the plan; a principal other than the planner reads and approves it, and the planner runs the same change again with `--plan <plan>`.

```sh
permguard authority plans get [OPTIONS] <PLAN>
permguard authority plans approve [OPTIONS] <PLAN>
```

## attestations

The authorities trusted to attest identifiers, the platform's or one tenant's: a CA certificate or a SPIFFE trust domain, each with its prefixes.

```sh
permguard authority attestations list [OPTIONS]
permguard authority attestations get [OPTIONS] <ID>
permguard authority attestations set [OPTIONS] --file <FILE>
permguard authority attestations disable [OPTIONS] <ID>
permguard authority attestations enable [OPTIONS] <ID>
permguard authority attestations retire [OPTIONS] <ID>
permguard authority attestations export [OPTIONS] --out <FILE>
permguard authority attestations apply [OPTIONS] --file <FILE>
```

| Flag                      | Meaning                                                                           |
| ------------------------- | --------------------------------------------------------------------------------- |
| `--tenant <TENANT>`       | the tenant owning the authority; the platform's when absent                       |
| `--file <FILE>`           | `set`: one authority; `apply`: a file `export` wrote                              |
| `--expected-revision <N>` | the owner's revision the change is made against                                   |
| `--allow-widen`           | a change that lets a shorter authority attest what a prefix taken away covered    |
| `--release`               | `retire`: releases its prefixes                                                   |
| `--plan <PLAN>`           | every change under `operations.dual_control`: the plan another principal approved |

```sh
permguard authority attestations set --file acme-ca.yml --expected-revision 6
permguard authority attestations list
```

## service-accounts

Lists, shows, creates, updates, suspends, resumes and deletes a tenant's service accounts; their rights are entries of the rights table.

```sh
permguard authority service-accounts list [OPTIONS]
permguard authority service-accounts get [OPTIONS] --tenant <TENANT> <NAME>
permguard authority service-accounts create [OPTIONS] --tenant <TENANT> <NAME>
permguard authority service-accounts update [OPTIONS] --tenant <TENANT> --description <DESCRIPTION> <NAME>
permguard authority service-accounts suspend [OPTIONS] --tenant <TENANT> <NAME>
permguard authority service-accounts resume [OPTIONS] --tenant <TENANT> <NAME>
permguard authority service-accounts delete [OPTIONS] --tenant <TENANT> <NAME>
```

`--tenant` is required but on `list`, which shows every tenant's the caller reads unless it names one; `create --scope` is removed: give the account its rights with `rights set`.

```sh
permguard authority service-accounts create billing --tenant application
permguard authority rights set permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing \
  --resource permguard://acme.com/global/eu-west-1/data-plane/ \
  --scope "evaluator@plane/data/tenant/application/profile/native/zone/<zone id>/*"
```

## keys

Lists, creates and deletes an account's access keys; a secret is written once to a new file, never printed.

```sh
permguard authority keys list [OPTIONS] --tenant <TENANT> <NAME>
permguard authority keys create [OPTIONS] --tenant <TENANT> --secret-out <FILE> <NAME>
permguard authority keys delete [OPTIONS] --tenant <TENANT> <NAME> <ACCESS_KEY>
```

```sh
permguard authority keys create billing --tenant application --secret-out billing.key --expires 2027-01-01T00:00:00Z
```

## Tokens

`whoami` shows the token in use toward a destination and the roles of the caller's own entry behind it; `token` writes a token to a file, or forgets or revokes the one kept; `tokens` lists and revokes the tokens issued.

```sh
permguard authority whoami [OPTIONS] [--resource <IDENTIFIER>]
permguard authority token [OPTIONS] [--resource <IDENTIFIER>] --out <FILE>
permguard authority token forget [OPTIONS]
permguard authority token revoke [OPTIONS]
permguard authority tokens list [OPTIONS]
permguard authority tokens revoke [OPTIONS] <JTI>
```

| Flag                      | Meaning                                                                                   |
| ------------------------- | ----------------------------------------------------------------------------------------- |
| `--resource <IDENTIFIER>` | `whoami`, `token`: the destination, a Plane's or a Host's identifier; the Authority Plane |
| `--scope <SCOPE>`         | `token`: the operations asked, narrowing what the rights give                             |
| `--lifetime <SECONDS>`    | `token`: within the profile's maximum                                                     |
| `--tenant`, `--account`   | `tokens list`: only the tokens of this tenant's account                                   |
| `--status <STATUS>`       | `tokens list`: only `valid`, `invalid` or `suspended` tokens                              |

```sh
permguard authority whoami --resource permguard://acme.com/global/eu-west-1/control-plane/billing
permguard authority token --resource permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01 --lifetime 600 --out token.jwt
permguard authority tokens list --tenant application --account billing
```

A bearer may always revoke its own token.

## admin-key

Makes a new access key for `admin`, `…/tenants/administration/service-account/admin`, offline, the server stopped: the way in when every key is lost.

```sh
permguard authority admin-key [OPTIONS] --secret-out <FILE>
```

```sh
permguard authority admin-key --volume /var/lib/permguard --secret-out admin.key
```

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./decisions"><span>Previous</span><strong><b aria-hidden="true">←</b> Decisions &amp; Evidence</strong></a>
  <a class="pgx-pager__next" href="./operations"><span>Next</span><strong>Server Operations <b aria-hidden="true">→</b></strong></a>
</nav>
