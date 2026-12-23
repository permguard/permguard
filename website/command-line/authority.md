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
Before anything is sent, the Authority Plane's certificate must name its identifier, `…/authority-plane`, as its URI SAN: under `auth.client.platform_anchor` its chain is proved under the anchor, otherwise its DNS name is checked as well.
Every command asks its token for the Authority Plane itself, and each one asks an operation on `plane/authority`, the whole Authority Plane, or on `plane/authority/tenant/<tenant>`, one tenant's entries, accounts and authorities.
A secret is never printed: it is written once, to a new file only its owner reads.
[Authority Plane](../authority-plane) explains the model; this page is the commands.

## Connecting

| Flag                                    | Environment                                | Meaning                                                                |
| --------------------------------------- | ------------------------------------------ | ---------------------------------------------------------------------- |
| `--platform-endpoint <URL>`             | `PERMGUARD_PLATFORM_ENDPOINT`              | where the Platform Plane is reached, which names the Authority Plane   |
| `--platform <IDENTIFIER>`               | `PERMGUARD_PLATFORM`                       | the Platform Plane's identifier, `…/platform-plane`                    |
| `--platform-anchor <FILE>`              | `PERMGUARD_PLATFORM_ANCHOR`                | the authority that attests the Platform Plane and the Authority Plane  |
| `--authority-tls-ca-file <FILE>`        | `PERMGUARD_AUTHORITY_TLS_CA_FILE`          | the CA the Authority Plane's DNS certificate is checked against        |
| `--authority-tls-server-name <NAME>`    | `PERMGUARD_AUTHORITY_TLS_SERVER_NAME`      | the name its certificate is checked against, when it is not the host's |
| `--credential-cert`, `--credential-key` | `PERMGUARD_CREDENTIAL_CERT`, `…KEY_FILE`   | a credential: the credential at `/token`, and the certificate on mTLS  |
| `--credential-spiffe-socket <SOCKET>`   | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`       | an X.509-SVID from the SPIFFE Workload API, used only when named       |
| `--credential-spiffe-id <SPIFFE_ID>`    | `PERMGUARD_CREDENTIAL_SPIFFE_ID`           | the SVID taken, when the socket gives more than one                    |
| `--credential-jwt-file <FILE>`          | `PERMGUARD_CREDENTIAL_JWT_FILE`            | a JWT of an `oidc` source, read for every token: TLS listeners only    |
| `--access-key`, `--secret-key-file`     | `PERMGUARD_ACCESS_KEY`, `…SECRET_KEY_FILE` | a service account's access key: TLS listeners only                     |
| `--token-file <FILE>`                   | `PERMGUARD_TOKEN_FILE`                     | a token given, never renewed, sent with the key it is bound to         |
| `--token-key-file <FILE>`               | `PERMGUARD_TOKEN_KEY_FILE`                 | the private key of that token's `cnf.jkt`: TLS listeners only          |

One credential at a time: two configured together are refused.
The CLI keeps the tokens it obtains in `tokens/` beside its configuration and renews them a minute before they expire; a token a Plane refuses, revoked by a rights change for instance, is dropped and asked again once, and the request sent once more.

A token given bound to a certificate, `cnf.x5t#S256`, is given with that certificate, `--credential-cert` and `--credential-key`, and the two are one credential.

The same settings live in the configuration file under `auth.client.*`, `tls.*`, `auth.token_file` and `auth.token_key_file`; see [Configuration](./configuration#tls-and-credentials).

## rights

The rights table, keyed by identifier or prefix: each entry gives roles on selectors, `<roles>@<selector>`, toward its destinations.
A token carries only what the entry gives toward the destination it was asked for, the roles resolved into operations.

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

| Command     | What it does                                                                               | Asks                                  |
| ----------- | ------------------------------------------------------------------------------------------ | ------------------------------------- |
| `list`      | every entry, each destination with its scopes, and the table's revision                    | `rights.read`                         |
| `get`       | the entry whose key is exactly the one given                                               | `rights.read`                         |
| `set`       | replaces the scopes of one destination of an entry, made when absent                       | `rights.write`                        |
| `delete`    | removes one destination, or the whole entry, printing what applies after it                | `rights.write`                        |
| `explain`   | which entry and destination apply to an identifier, and what a token would carry           | `rights.read`                         |
| `export`    | writes the table but the built-in `admin` entry, with its revision, to a new file          | `rights.read`                         |
| `apply`     | applies a file `export` wrote, in one change, against its revision                         | `rights.write`                        |
| `bootstrap` | offline, every replica stopped: gives the first administrator the Authority Plane's rights | none: `--volume` or `--server-config` |

| Flag                          | Meaning                                                                                                |
| ----------------------------- | ------------------------------------------------------------------------------------------------------ |
| `--identifier <ID-OR-PREFIX>` | `list`: only the entries that match it, longest first                                                  |
| `--resource <DESTINATION>`    | a Plane's or a Host's identifier, or a prefix of them ending with `/`                                  |
| `--scope <ROLES@SELECTOR>`    | `set`: roles comma separated, on a selector; repeated for each selector                                |
| `--expected-revision <N>`     | the revision of the entry's owner the change is made against                                           |
| `--barrier stopped\|expired`  | `set`: the barrier a moved Data Plane gets its new Control Plane through                               |
| `--expire-after <DURATION>`   | `set` with `--barrier expired`: the Data Plane's `dataPlane.mirrors.expire_after`, such as `1h`        |
| `--max-session <DURATION>`    | `set` with `--barrier expired`: the longest session lease at the old Control Plane; an hour unset      |
| `--plan <PLAN>`               | `set --barrier stopped` under `operations.dual_control`: the plan another principal approved           |
| `--allow-widen`               | `delete`, `apply`: a removal that lets a shorter entry or destination give more                        |
| `--prune`, `--dry-run`        | `apply`: remove the entries the file lacks; print the difference and apply nothing                     |
| `--identifier <IDENTIFIER>`   | `bootstrap`: the identity given the rights, `…/authority-plane/tenants/administration/identity/<name>` |
| `--authority <FILE>`          | `bootstrap`: the authority that attests the administrator, as `attestations set` reads it              |

```sh
permguard authority rights set permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing \
  --scope "ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*"
permguard authority rights set permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01 \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing \
  --scope "data-plane-member@plane/control/tenant/application/profile/native/zone/<zone id>/*" \
  --scope "data-plane-member@plane/data/tenant/application/profile/native/zone/<zone id>/*"
permguard authority rights explain permguard://acme.com/global/eu-west-1/application/orders \
  --resource permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
permguard authority rights bootstrap --volume /var/lib/permguard --authority acme-ca.yml \
  --identifier permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario
```

| Rule             | What the Authority Plane does                                                                                                                                                        |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| longest match    | the entry with the longest matching identifier or prefix applies, alone; its longest destination that covers `resource` applies                                                      |
| owner            | an entry under `…/tenants/<t>/` or `…/application/tenants/<t>/` is t's, any other the platform's; a change of an owner the caller does not manage is refused `owner_forbidden`       |
| tenant bound     | an entry of a tenant of type `application` holds only zone roles inside that tenant; any other is refused `tenant_forbidden`                                                         |
| Hosts and Planes | an entry that covers a Host or a Plane holds only member roles, refused `role_forbidden` otherwise                                                                                   |
| one cluster      | only a Data Plane's exact entry names its Control Plane, one at most, `cluster_conflict` otherwise; a moved one gets its new one only through `--barrier`, `barrier_unmet` otherwise |
| widening         | a removal that lets a shorter entry or destination give more is refused `rights_widening` unless `--allow-widen`                                                                     |
| never locked out | a change that leaves no attested administrator identity with `rights.write` on `plane/authority` is refused `rights_lockout`                                                         |
| revocation       | every change raises the revision and revokes the tokens of every identifier whose rights it changes, and says how many                                                               |

`bootstrap` accepts only a person of `administration`, never a service account; with `--authority` it also sets the authority that attests that person, so the first certificate is trusted before any API is reachable.
Run again, it is the way back when every administrator, or the authority that attests them, is lost.
A service account's rights are an entry like any other, keyed by its identifier, `…/authority-plane/tenants/<tenant>/service-account/<name>`.

## roles

The built-in roles, each with its operations and class; none is written, and a token never carries a role, only the operations it resolves into.

```sh
permguard authority roles list [OPTIONS]
permguard authority roles get [OPTIONS] <ROLE>
```

Both ask `rights.read`.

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

An operation's name may stand for a role that holds only it, such as `hosts.enroll@plane/control/*`.

## plans

A change `operations.dual_control` holds (`regulated`) is planned and refused `plan_approvals_missing`, naming the plan; a principal other than the planner reads and approves it, and the planner runs the same change again with `--plan <plan>`.
Dual control holds `rights set --barrier stopped` and every change of `attestations`.

```sh
permguard authority plans get [OPTIONS] <PLAN>
permguard authority plans approve [OPTIONS] <PLAN>
```

`get` prints the change the plan holds, its planner and its approvals; `approve` asks the operation of the change on its owner, `rights.write` or `attestations.write`, and is refused to the planner.

## credentials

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

| Command   | What it does                                                                                 | Asks                 |
| --------- | -------------------------------------------------------------------------------------------- | -------------------- |
| `list`    | the authorities of one owner, or every owner's for a platform caller naming none             | `attestations.read`  |
| `get`     | one authority, with its owner's revision                                                     | `attestations.read`  |
| `set`     | sets one authority, new or replaced, from a file whose anchor, CRL and first bundle are sent | `attestations.write` |
| `disable` | the authority attests nothing and keeps its prefixes                                         | `attestations.write` |
| `enable`  | makes a disabled authority active again                                                      | `attestations.write` |
| `retire`  | retires an authority for good: its `id` is never used again                                  | `attestations.write` |
| `export`  | writes one owner's authorities, their certificates whole, to a new file                      | `attestations.read`  |
| `apply`   | sets every authority of an exported file, against its revision                               | `attestations.write` |

| Flag                      | Meaning                                                                                 |
| ------------------------- | --------------------------------------------------------------------------------------- |
| `--tenant <TENANT>`       | the tenant owning the authority; the platform's when absent                             |
| `--file <FILE>`           | `set`: one authority; `apply`: a file `export` wrote                                    |
| `--expected-revision <N>` | the owner's revision the change is made against                                         |
| `--allow-widen`           | a change that lets a shorter authority attest what a prefix taken away covered          |
| `--release`               | `retire`: releases its prefixes                                                         |
| `--prune`, `--dry-run`    | `apply`: retire, never delete, an authority of the owner the file lacks; change nothing |
| `--plan <PLAN>`           | every change under `operations.dual_control`: the plan another principal approved       |

The file `set` reads names `id`, `format` and `prefixes`; an `x509` authority adds `anchor: { file }` and an optional `crl`, a `spiffe` one `trust_domain`, a `bundle` or a fixed root as `anchor`, and its `map`.
The CLI reads the anchor file and sends its content, so the Authority Plane keeps the certificates, never a path.
An anchor whose name constraints name a URI subtree is refused, `invalid_argument`: TLS clients that verify with rustls-webpki, the CLI among them, would refuse every listener serving a credential under it.
Limit the CA to the organisation's domain with a DNS subtree, `nameConstraints=critical,permitted;DNS:acme.com`, and the identifiers it attests with its prefixes.

```yaml
id: acme-ca
format: x509
anchor: { file: ./acme-ca.pem }
crl: { url: https://pki.acme.com/acme-ca.crl }
prefixes:
  - permguard://acme.com/global/eu-west-1/
```

```sh
permguard authority attestations set --file acme-ca.yml --expected-revision 6
permguard authority attestations list
permguard authority attestations retire legacy-ca --release --allow-widen
```

An identifier is attested by the one authority whose prefix is the longest that covers it.
A tenant's authority attests only that tenant's people, service accounts and applications, refused `authority_forbidden` otherwise.
Letting a shorter authority attest what a removed prefix covered is refused `trust_widening` unless `--allow-widen` is given.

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

`list` and `get` ask `accounts.read`, every other command `accounts.write`, on `plane/authority/tenant/<tenant>`.
`--tenant` is required but on `list`, which shows every tenant's the caller reads unless it names one.
`create` takes an optional `--description`, and the account gets its rights from `rights set` on its identifier.
`suspend` stops the account obtaining tokens and refuses every token it holds; `delete` removes it, its keys and every token of it, and `admin` is never deleted.

```sh
permguard authority service-accounts create billing --tenant application --description "billing service"
permguard authority rights set permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing \
  --resource permguard://acme.com/global/eu-west-1/data-plane/ \
  --scope "evaluator@plane/data/tenant/application/profile/native/zone/<zone id>/*"
```

An automated operator, such as the chart's drain controller, is a service account of `administration` proved by a certificate, never an access key.

## keys

Lists, creates and deletes an account's access keys; a secret is written once to a new file, never printed.

```sh
permguard authority keys list [OPTIONS] --tenant <TENANT> <NAME>
permguard authority keys create [OPTIONS] --tenant <TENANT> --secret-out <FILE> <NAME>
permguard authority keys delete [OPTIONS] --tenant <TENANT> <NAME> <ACCESS_KEY>
```

`list` asks `accounts.read`, `create` and `delete` `accounts.write`; deleting a key revokes every token it obtained.
`create` takes `--expires`, an RFC 3339 instant; a key without it never expires.

```sh
permguard authority keys create billing --tenant application --secret-out billing.key --expires 2027-01-01T00:00:00Z
```

An access key obtains a bearer token, for TLS listeners only.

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

| Flag                      | Meaning                                                                                               |
| ------------------------- | ----------------------------------------------------------------------------------------------------- |
| `--resource <IDENTIFIER>` | `whoami`, `token`: the destination, a Plane's or a Host's identifier; the Authority Plane when absent |
| `--scope <SCOPE>`         | `token`: the operations asked, narrowing what the rights give                                         |
| `--lifetime <SECONDS>`    | `token`: within the profile's maximum; an hour when absent                                            |
| `--tenant`, `--account`   | `tokens list`: only the tokens of this tenant's account                                               |
| `--status <STATUS>`       | `tokens list`: only `valid`, `invalid` or `suspended` tokens                                          |

```sh
permguard authority whoami --resource permguard://acme.com/global/eu-west-1/control-plane/billing
permguard authority token --resource permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01 --lifetime 600 --out token.jwt
permguard authority tokens list --tenant application --account billing
```

`whoami` needs no right of its own: it reads the caller's own entry.
A person, a service account or an application whose entry gives it nothing toward the Authority Plane gets there a token of one element, `authority.whoami`, which reads that entry and reaches no other route; an identifier with no entry gets `invalid_target`.
It prints the subject, `sub`, the tenant with its type, the authority and method that attested the caller, the destination, the scopes of the caller's entry and the operations the token carries; `-o json` adds the elements of `authorization_details`, the entry, the token's `jti`, issuer and times, and where it is kept.
The development administrator, toward the Authority Plane:

```text
sub:        permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator
tenant:     administration, type administration
attested:   local, tls_client_auth
resource:   permguard://localhost/global/local/authority-plane
scopes:     authority-admin@plane/authority
operations: accounts.read, accounts.write, attestations.read, attestations.write, rights.read, rights.write, tokens.read, tokens.revoke
```

A workload, a Host or a Plane has no tenant: `tenant` then reads `none: a workload`.
`tokens list` asks `tokens.read`, `tokens revoke` `tokens.revoke`; a bearer may always revoke its own token with `token revoke`.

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
