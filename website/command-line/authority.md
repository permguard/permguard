---
pageClass: pg-page-concepts
title: Authority
description: Identity Sources, identities and their permissions, the permission catalogue, the first administrator and tokens on the Authority Plane, with the permguard authority commands.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>Identities, sources and tokens.</h1>
  <p>The <code>authority</code> commands manage who may call Permguard and what each caller may do: the Identity Sources that prove callers, the identities and the permissions attached to them, the permission catalogue, the first administrator and the tokens.</p>
</div>

The `authority` commands talk to the Authority Plane the Platform Plane names, at the address it publishes, port 8443 in the shipped configurations.
Before anything is sent, the Authority Plane's certificate must name its identifier, `…/authority-plane`, as its URI SAN: under `auth.client.platform_anchor` its chain is proved under the anchor, otherwise its DNS name is checked as well.
Every command asks its token for the Authority Plane itself, and each one asks an operation on `plane/authority`, the whole Authority Plane, or on `plane/authority/tenant/<tenant>`, one tenant's identities and Identity Sources.
Permguard keeps no secret of any identity: no command makes or prints a credential, and what proves an identity is what its source issued it, a certificate, an SVID or a JWT.
[Authority Plane](../authority-plane) explains the model; this page is the commands.

## Connecting

| Flag                                    | Environment                                             | Meaning                                                                                |
| --------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------------------- |
| `--platform-endpoint <URL>`             | `PERMGUARD_PLATFORM_ENDPOINT`                           | where the Platform Plane is reached, which names the Authority Plane                   |
| `--platform <IDENTIFIER>`               | `PERMGUARD_PLATFORM`                                    | the Platform Plane's identifier, `…/platform-plane`                                    |
| `--platform-anchor <FILE>`              | `PERMGUARD_PLATFORM_ANCHOR`                             | the CA certificate the Platform Plane's and the Authority Plane's credentials chain to |
| `--authority-tls-ca-file <FILE>`        | `PERMGUARD_AUTHORITY_TLS_CA_FILE`                       | the CA the Authority Plane's DNS certificate is checked against                        |
| `--authority-tls-server-name <NAME>`    | `PERMGUARD_AUTHORITY_TLS_SERVER_NAME`                   | the name its certificate is checked against, when it is not the host's                 |
| `--credential-cert`, `--credential-key` | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY` | a certificate: the credential at `/token`, and the certificate on mTLS                 |
| `--credential-chain <FILE>`             | `PERMGUARD_CREDENTIAL_CHAIN`                            | the intermediates up to the source's CA, sent after the certificate, optional          |
| `--credential-spiffe-socket <SOCKET>`   | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`                    | an X.509-SVID from the SPIFFE Workload API, used only when named                       |
| `--credential-spiffe-id <SPIFFE_ID>`    | `PERMGUARD_CREDENTIAL_SPIFFE_ID`                        | the SVID taken, when the socket gives more than one                                    |
| `--credential-jwt-file <FILE>`          | `PERMGUARD_CREDENTIAL_JWT_FILE`                         | a JWT of an `oidc` source, read again for every token: TLS listeners only              |
| `--token-file <FILE>`                   | `PERMGUARD_TOKEN_FILE`                                  | a token given, never renewed, sent with the key it is bound to                         |
| `--token-key-file <FILE>`               | `PERMGUARD_TOKEN_KEY_FILE`                              | the private key of that token's `cnf.jkt`: TLS listeners only                          |

One credential at a time: a certificate, an SVID, a JWT or a token given; two configured together are refused.
The CLI keeps the tokens it obtains in `tokens/` beside its configuration and renews them a minute before they expire; a token a Plane refuses, revoked by a change of its identity's permissions for instance, is dropped and asked again once, and the request sent once more.

A token given bound to a certificate, `cnf.x5t#S256`, is given with that certificate, `--credential-cert` and `--credential-key`, and the two are one credential.

The same settings live in the configuration file under `auth.client.*`, `tls.*`, `credential.*`, `auth.token_file` and `auth.token_key_file`; see [Configuration](./configuration#tls-and-credentials).

## Managed elsewhere

The Authority Plane's contract has two levels: the runtime, which every Authority Plane serves, and the management, which an Authority Plane may leave out.
Of these commands `token` is runtime, `token forget` local and `bootstrap` offline; every other needs the management level, `whoami` and `token revoke` included.
Before a management command, the CLI reads the Authority Plane's discovery document: when its `contract.levels` holds no `management`, the command sends nothing and answers that it is managed elsewhere, naming the link discovery gives, `contract.managed_at`, with the code `management_external`, exit 64.

## identity-sources

The Identity Sources of a tenant, each what proves a caller: an `x509` source, a CA, private or of an organisation's own PKI; a `spiffe` source, a SPIFFE trust domain; an `oidc` source, an issuer of JWTs; and any other kind the Authority Plane's discovery declares.

```sh
permguard authority identity-sources list [OPTIONS]
permguard authority identity-sources get [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identity-sources create [OPTIONS] --tenant <TENANT> --file <FILE>
permguard authority identity-sources update [OPTIONS] --tenant <TENANT> --file <FILE>
permguard authority identity-sources disable [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identity-sources enable [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identity-sources retire [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identity-sources export [OPTIONS] --tenant <TENANT> --out <FILE>
permguard authority identity-sources apply [OPTIONS] --tenant <TENANT> --file <FILE>
```

| Command   | What it does                                                                                                          | Asks                     |
| --------- | --------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| `list`    | the sources of one tenant, or of every tenant the caller manages, each with its tenant                                | `identity-sources.read`  |
| `get`     | one source, every setting, and for an `oidc` source the JWKS in force, each key with when it was fetched              | `identity-sources.read`  |
| `create`  | creates a source from a file whose anchor, CRL and bundle files are read and sent; a name its tenant holds is refused | `identity-sources.write` |
| `update`  | replaces the source the file names; its `kind` never changes                                                          | `identity-sources.write` |
| `disable` | the source proves nothing, and the identities that admit it keep it, so what only it proved is refused                | `identity-sources.write` |
| `enable`  | makes a disabled source active again                                                                                  | `identity-sources.write` |
| `retire`  | disables a source for good: its tenant never uses its name again                                                      | `identity-sources.write` |
| `export`  | writes the tenant's sources, their certificates whole, with the tenant's revision, to a new file                      | `identity-sources.read`  |
| `apply`   | sets each source of an exported file, its state included, in one change against its revision                          | `identity-sources.write` |

| Flag                      | Meaning                                                                                                   |
| ------------------------- | --------------------------------------------------------------------------------------------------------- |
| `--tenant <TENANT>`       | the tenant whose sources the command acts on; required by every command but `list`                        |
| `--file <FILE>`           | `create`, `update`: one source; `apply`: a file `export` wrote                                            |
| `--out <FILE>`            | `export`: the new file the sources are written to                                                         |
| `--expected-revision <N>` | the tenant's revision the change is made against                                                          |
| `--prune`, `--dry-run`    | `apply`: retire, never delete, a source of the tenant the file lacks; print the difference, apply nothing |
| `--plan <PLAN>`           | every change under `operations.dual_control`: the plan another principal approved                         |

A source file names `name`, `kind` and the settings of its kind, which the Authority Plane's discovery declares as a JSON Schema; `create` refuses a kind it does not serve, `invalid_argument`.
The CLI reads every file the source names, its anchor, a CRL given as a file, a bundle's first root, and sends its content, so the Authority Plane keeps the certificates, never a path.

| Kind     | Settings                                                                                                                                                                              |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `x509`   | `anchor`, 1 to 16 CA certificates; `crl`, one entry for each CA of its chains, `{ url }` or `{ file }`; `map`, rules from a SAN URI (`uri:`) or a DNS name (`dns:`) to a Permguard ID |
| `spiffe` | `trust_domain`; `bundle`, its endpoint `{ url }` or a fixed root; `map`, rules from a SPIFFE ID (`spiffe:`) to a Permguard ID                                                         |
| `oidc`   | `issuer`; `audience`; `jwks`, its `url` and `max_age`; `algorithms`; `claim`; `max_lifetime`; `map`, rules from the claim's value (`subject:`) to a Permguard ID                      |

An `x509` source without `map` takes the certificate's one SAN URI as the Permguard ID, as a CA that writes Permguard's identifiers does:

```yaml
# acme-ca.yml
name: acme-ca
kind: x509
# one or more CA certificates: a CA rotates by adding its new one first
anchor: { file: ./acme-ca.pem }
crl:
  - { url: https://pki.acme.com/acme-ca.crl }
```

An issuer of JWTs, whose JWKS URL is read from its discovery document when `jwks.url` is left out:

```yaml
# corp-idp.yml
name: corp-idp
kind: oidc
issuer: https://idp.acme.com
audience: https://ap.acme.com:8443/authority/v1/token
jwks: { max_age: 24h }
algorithms: [ ES256, RS256 ]
map:
  - subject: "user/{name}"
    permguard: permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/{name}
  - subject: "pipeline/{name}"
    permguard: permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/workload/{name}
```

```sh
permguard authority identity-sources create --file acme-ca.yml --tenant administration
permguard authority identity-sources create --file corp-idp.yml --tenant administration
permguard authority identity-sources update --file acme-ca.yml --tenant administration --expected-revision 6
permguard authority identity-sources export --tenant administration --out administration-sources.yaml
permguard authority identity-sources retire legacy-ca --tenant administration
```

Every `authority` command but `whoami` prints its answer as JSON, in the terminal as with `-o json`, or as YAML with `-o yaml`.

```text
$ permguard authority identity-sources list --tenant administration
[
  {
    "tenant": "administration",
    "name": "acme-ca",
    "kind": "x509",
    "state": "active",
    "anchor": { "pem": "-----BEGIN CERTIFICATE-----\nMIIB8DCC…" },
    "crl": [ { "url": "https://pki.acme.com/acme-ca.crl" } ]
  },
  {
    "tenant": "administration",
    "name": "corp-idp",
    "kind": "oidc",
    "state": "active",
    …
  }
]
```

A source belongs to the tenant of its route, fixed when it is created, and two tenants may each have one of the same name.
A tenant's source maps only identifiers inside its tenant, refused `identity_source_forbidden` otherwise, and only that tenant's identities admit it.
One CA certificate, one trust domain or one issuer is one source of a tenant at most, `conflict`.
An anchor whose name constraints name a URI subtree is refused, `invalid_argument`: the CLI, as every TLS client that implements no URI subtree, would refuse every listener serving a credential under it.
Limit the CA to the organisation's domain with a DNS subtree, `nameConstraints=critical,permitted;DNS:acme.com`, and the identifiers it proves with the identities that admit it.
A change that would leave no administrator proved by an `active` `x509` source is refused `admin_lockout`, and every change revokes the tokens of every identifier whose source or mapped identifier it changes.
The command line has no `delete`: the API removes a retired source no identity admits.

## identities

The identities of a tenant: each a Permguard ID, or a prefix of them ending with `/`, the Identity Sources it admits, its state and the permissions attached to it.
Creating one makes no credential: Permguard records the subject and the Permguard ID it maps to, and the holder proves it at `/token` with what its source issued it.

```sh
permguard authority identities list [OPTIONS]
permguard authority identities get [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identities create [OPTIONS] --tenant <TENANT> --source <SOURCE> (--subject <SUBJECT> | --identifier <PREFIX>) <NAME>
permguard authority identities update [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identities suspend [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identities resume [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identities delete [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identities explain [OPTIONS] --tenant <TENANT> --resource <DESTINATION> <NAME>
permguard authority identities export [OPTIONS] --tenant <TENANT> --out <FILE>
permguard authority identities apply [OPTIONS] --tenant <TENANT> --file <FILE>
```

| Command   | What it does                                                                                                                   | Asks               |
| --------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------ |
| `list`    | the identities of one tenant, or of every tenant the caller manages, each with its identifier, sources, state and assignments  | `identities.read`  |
| `get`     | one identity: its identifier, subject, sources, state, and its assignments by destination, each with its id                    | `identities.read`  |
| `create`  | creates an identity, exact by its subject or a prefix, its input by the kind of its source                                     | `identities.write` |
| `update`  | changes the description, and the sources a prefix identity admits; never the identifier, the subject or an exact one's source  | `identities.write` |
| `suspend` | the identity gets no token, and every token it had is revoked                                                                  | `identities.write` |
| `resume`  | makes a suspended identity active again                                                                                        | `identities.write` |
| `delete`  | removes the identity and its assignments, revokes every token it had, and prints what applies after it                         | `identities.write` |
| `explain` | which destination of the identity covers `--resource`, and the permissions and operations a token would carry; changes nothing | `identities.read`  |
| `export`  | writes the tenant's identities, with their assignments and the tenant's revision, to a new file; no credential                 | `identities.read`  |
| `apply`   | applies a file `export` wrote, in one change against its revision: an identity in the file replaces the live one whole         | `identities.write` |

| Flag                       | Meaning                                                                                                                                                                              |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--tenant <TENANT>`        | the identity's tenant; required by every command but `list`                                                                                                                          |
| `--source <SOURCE>`        | `create`, `update`: a source the identity admits, its tenant's or `administration`'s, or `administration/<name>`; repeated for a prefix's; `list`: only the identities that admit it |
| `--subject <SUBJECT>`      | `create`: an exact identity's subject, a SAN URI or DNS name, a SPIFFE ID or an `oidc` claim's value, which its source maps                                                          |
| `--identifier <PREFIX>`    | `create`: a prefix identity's prefix, ending with `/`; `list`: only the identities that cover it, longest first                                                                      |
| `--description <TEXT>`     | `create`, `update`: what the identity is for                                                                                                                                         |
| `--resource <DESTINATION>` | `explain`: the destination asked                                                                                                                                                     |
| `--out <FILE>`             | `export`: the new file the identities are written to                                                                                                                                 |
| `--expected-revision <N>`  | the tenant's revision the change is made against                                                                                                                                     |
| `--allow-widen`            | `delete`, `apply`: a removal that lets a shorter identity or destination give more                                                                                                   |
| `--prune`, `--dry-run`     | `apply`: remove the identities of the tenant the file lacks; print the difference and apply nothing                                                                                  |

```sh
permguard authority identities create lucia --tenant application --source acme-ca \
  --subject permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia
permguard authority identities create billing-dp-01 --tenant administration --source acme-ca \
  --subject permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
permguard authority identities create hosts --tenant administration --source acme-ca --source acme-spire \
  --identifier permguard://acme.com/global/eu-west-1/host/
permguard authority identities export --tenant administration --out administration-identities.yaml
permguard authority identities apply --tenant administration --file administration-identities.yaml --prune --dry-run
```

```text
$ permguard authority identities explain billing --tenant application \
    --resource permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
{
  "identity": "billing",
  "identifier": "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/workload/billing",
  "destination": "permguard://acme.com/global/eu-west-1/data-plane/",
  "permissions": [
    "evaluator@plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*"
  ],
  "authorization_details": [
    {
      "type": "https://permguard.com/authorization-details/scope",
      "selector": "plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*",
      "actions": [ "decision.evaluate" ]
    }
  ]
}

$ permguard authority identities list --tenant administration --identifier permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
[
  {
    "tenant": "administration",
    "revision": 44,
    "identities": [
      {
        "name": "billing-dp-01",
        "identifier": "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
        "sources": [ "acme-ca" ],
        "state": "active",
        "assignments": 3,
        "longest_match": true
      },
      {
        "name": "data-planes",
        "identifier": "permguard://acme.com/global/eu-west-1/data-plane/",
        "sources": [ "acme-ca" ],
        "state": "active",
        "assignments": 1
      }
    ]
  }
]
```

A tenant's automation, run by no person, is a workload of the tenant, `…/authority-plane/tenants/<tenant>/workload/<name>`, beside its people, `…/authority-plane/tenants/<tenant>/identity/<name>`: its token carries its tenant, so the tenant's fences and suspension hold for it.
A pipeline proved by the JWTs an issuer gives it is created as any identity, its subject the value of the issuer's claim:

```sh
permguard authority identities create billing --tenant application --source corp-idp --subject pipeline/billing
permguard authority identities permissions attach billing --tenant application \
  --resource permguard://acme.com/global/eu-west-1/data-plane/ \
  --permission "evaluator@plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*"
```

An automated operator, such as the chart's drain controller, is a workload of `administration` proved by its certificate or its SVID, never a JWT, and only its exact identity may be given the narrow administrative operations its command performs.

### identities permissions

The assignments of one identity: each a permission of the catalogue, or an operation standing for itself, on a selector, `<permission>@<selector>`, toward one destination, with its id.
A token carries only what the identity's assignments give toward the destination it was asked for, the permissions resolved into operations.

```sh
permguard authority identities permissions list [OPTIONS] --tenant <TENANT> <NAME>
permguard authority identities permissions attach [OPTIONS] --tenant <TENANT> --resource <DESTINATION> --permission <PERMISSION@SELECTOR> <NAME>
permguard authority identities permissions detach [OPTIONS] --tenant <TENANT> <NAME> (<ASSIGNMENT-ID> | --resource <DESTINATION>)
```

| Command  | What it does                                                                                                        | Asks               |
| -------- | ------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `list`   | the identity's assignments by destination, each with its id                                                         | `identities.read`  |
| `attach` | gives, toward `--resource`, each `--permission` on its selector, one assignment each; one already held is a success | `identities.write` |
| `detach` | removes one assignment by its id, or with `--resource` every assignment toward that destination                     | `identities.write` |

| Flag                                 | Meaning                                                                                              |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `--resource <DESTINATION>`           | a Plane's or a Host's identifier, or a prefix of them ending with `/`                                |
| `--permission <PERMISSION@SELECTOR>` | `attach`: one permission, or one operation, on a selector; repeated for each                         |
| `--expected-revision <N>`            | the tenant's revision the change is made against                                                     |
| `--barrier stopped\|expired`         | `attach`: the barrier a moved Data Plane gets its new Control Plane through                          |
| `--expire-after <DURATION>`          | `attach` with `--barrier expired`: the Data Plane's `dataPlane.mirrors.expire_after`, such as `1h`   |
| `--max-session <DURATION>`           | `attach` with `--barrier expired`: the longest session lease at the old Control Plane; an hour unset |
| `--plan <PLAN>`                      | `attach --barrier stopped` under `operations.dual_control`: the plan another principal approved      |
| `--allow-widen`                      | `detach`: a removal that lets a shorter identity or destination give more                            |

```sh
permguard authority identities permissions attach lucia --tenant application \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing \
  --permission "ledger-manager@plane/control/tenant/application/profile/native/*" \
  --permission "ledger-pusher@plane/control/tenant/application/profile/native/*"
permguard authority identities permissions attach billing-dp-01 --tenant administration \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing \
  --permission "data-plane-member@plane/control/tenant/application/profile/native/zone/<zone id>/*" \
  --permission "data-plane-member@plane/data/tenant/application/profile/native/zone/<zone id>/*"
permguard authority identities permissions detach billing-dp-01 --tenant administration \
  --resource permguard://acme.com/global/eu-west-1/control-plane/billing
```

The first `attach` answers the assignments it made, each with its id, the operations they give toward the destination, and how far the change went:

```json
{
  "answer": {
    "operation_id": "61b963a2dfaf2076941b96ca3bd4d53a",
    "state": "committed",
    "revision": 44,
    "tokens_revoked": 2,
    "propagation": "bounded",
    "bounded_at": "2026-12-23T20:19:39Z",
    "witnessed": false
  },
  "identity": "lucia",
  "identifier": "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia",
  "resource": "permguard://acme.com/global/eu-west-1/control-plane/billing",
  "assignments": [
    { "id": "0198f2b1-0000-7000-8000-000000000021", "assignment": "ledger-manager@plane/control/tenant/application/profile/native/*" },
    { "id": "0198f2b1-0000-7000-8000-000000000022", "assignment": "ledger-pusher@plane/control/tenant/application/profile/native/*" }
  ],
  "operations": [ "catalog.read", "catalog.write", "policy.push" ]
}
```

| Rule             | What the Authority Plane does                                                                                                                                                                        |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| longest match    | the identity with the longest matching identifier or prefix applies, alone; its longest destination that covers `resource` applies                                                                   |
| admitted source  | a credential proves an identity only through a source it admits; an exact identity's subject must lie inside its source, `subject_outside_source` otherwise                                          |
| owner            | an identity under `…/tenants/<t>/` or `…/application/tenants/<t>/` is t's, any other the platform's; a change of a tenant the caller does not manage is refused `owner_forbidden`                    |
| tenant bound     | an identity of a tenant of type `application` holds only zone permissions inside that tenant; any other is refused `tenant_forbidden`                                                                |
| Hosts and Planes | an identity that covers a Host or a Plane holds only member permissions, refused `permission_forbidden` otherwise, and admits only the infrastructure's sources, `infrastructure_mismatch` otherwise |
| one cluster      | only a Data Plane's exact identity names its Control Plane, one at most, `cluster_conflict` otherwise; a moved one gets its new one only through `--barrier`, `barrier_unmet` otherwise              |
| ceiling          | a giver other than the platform's root gives only what its own assignments hold, `assignment_ceiling` otherwise                                                                                      |
| widening         | a removal that lets a shorter identity or destination give more is refused `assignment_widening`, or `trust_widening` for a source, unless `--allow-widen`                                           |
| never locked out | a change that leaves no person of `administration` with `identities.write` on `plane/authority`, admitting an `active` `x509` source, is refused `admin_lockout`: `bootstrap` is the way back        |
| revocation       | every change raises the revision and revokes the tokens of every identifier whose effective permissions it changes, and says how many                                                                |

```text
$ permguard authority identities permissions attach lucia --tenant application \
    --resource permguard://acme.com/global/eu-west-1/control-plane/billing --permission "zone-manager@plane/control/*"
error: `catalog.read` on `plane/control/*` is not a permission the tenant `application` may hold: a principal of a tenant of type application holds only zone permissions, inside its tenant (tenant_forbidden)

$ permguard authority identities delete mario --tenant administration
error: no identity would keep identities.write: the way back is `permguard authority bootstrap` (admin_lockout)
```

## permissions

The permission catalogue, Permguard's own and read-only, a versioned document of the Authority Plane's contract: each permission with its operations and class.
No command writes it, an unknown permission is refused `permission_unknown`, and a token never carries a permission, only the operations it resolves into.

```sh
permguard authority permissions list [OPTIONS]
permguard authority permissions get [OPTIONS] <PERMISSION>
permguard authority permissions holders [OPTIONS] [--tenant <TENANT>] <PERMISSION>
```

All three ask `permissions.read`; `holders` lists the identities whose assignments name the permission, only of the tenants the caller manages.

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

An operation's name may stand for itself where no permission gives exactly it, such as `hosts.enroll@plane/control/*`.

## bootstrap

Applies the bootstrap bundle to a stopped Authority Plane's state, offline, every replica stopped: the first administrator and the source that proves them, and the Identity Sources and identities the cluster needs itself.

```sh
permguard authority bootstrap [OPTIONS] (--volume <DIR> | --server-config <FILE>) --file <BUNDLE>
```

| Flag                     | Meaning                                                                        |
| ------------------------ | ------------------------------------------------------------------------------ |
| `--volume <DIR>`         | the stopped Authority Plane's volume, its `working_dir`                        |
| `--server-config <FILE>` | on `postgresql-s3`, the stopped server's configuration, in place of `--volume` |
| `--file <BUNDLE>`        | the bundle, in the format `identity-sources apply` and `identities apply` read |

The bundle holds `identity_sources` and `identities`, each new or replaced whole, applied in one change.
It holds at least one person under `…/authority-plane/tenants/administration/identity/`, proved by an `x509` source of the bundle with the certificate its subject names, given `authority-admin@plane/authority` toward `…/authority-plane`; a bundle whose administrators are proved otherwise is refused, `invalid_argument`, and no workload is made an administrator.
Each source of the bundle is `administration`'s: a retired one is refused, a disabled one made active again, and every check of `apply` runs but the lockout.
Run again with a bundle that holds only an administrator and its source, it is the way back when every administrator, or the source that proves them, is lost.
Each run raises the revisions it changes and is recorded in the audit.
Until it runs, the Authority Plane serves discovery, its keys and its status lists and issues no token.
The Helm chart renders its release's bundle; an Authority Plane of another product imports it its own way.

In development no bundle is needed: the volume's CA, `tls/ca.pem`, is the `x509` Identity Source `local`, also the infrastructure's source under `autogenerate`, and the first start makes two people that admit it.
They are `…/tenants/administration/identity/administrator`, given what `bootstrap` gives, `authority-admin@plane/authority`, and `…/tenants/application/identity/developer`, given every zone permission of the tenant `application`; their certificates are `tls/administrator.pem` and `tls/developer.pem`, beside their keys.

```yaml
# bootstrap.yaml
version: 1
tenant: administration
identity_sources:
  - name: acme-ca
    kind: x509
    anchor: { pem: "-----BEGIN CERTIFICATE-----\nMIIB8DCC…" }
identities:
  - name: mario
    identifier: permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario
    subject: permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario
    sources: [ acme-ca ]
    permissions:
      - resource: permguard://acme.com/global/eu-west-1/authority-plane
        assignments: [ "authority-admin@plane/authority" ]
```

```sh
permguard authority bootstrap --volume /var/lib/permguard --file bootstrap.yaml
permguard authority bootstrap --server-config /etc/permguard/authority-plane.yml --file bootstrap.yaml
```

## plans

A change `operations.dual_control` holds (`regulated`) is planned and refused `plan_approvals_missing`, naming the plan; a principal other than the planner reads and approves it, and the planner runs the same change again with `--plan <plan>`.
Dual control holds `identities permissions attach --barrier stopped` and every change of `identity-sources`.

```sh
permguard authority plans get [OPTIONS] <PLAN>
permguard authority plans approve [OPTIONS] <PLAN>
```

`get` prints the change the plan holds, its planner and its approvals; `approve` asks the operation of the change on its tenant, `identities.write` or `identity-sources.write`, and is refused to the planner.

## Tokens

`whoami` shows the token in use toward a destination and the permissions of the caller's own identity behind it; `token` writes a token to a file, or forgets or revokes the one kept; `tokens` lists and revokes the tokens issued.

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
| `--lifetime <SECONDS>`    | `token`: shorter than the Authority Plane's lifetime, never longer                                    |
| `--tenant`, `--identity`  | `tokens list`: only the tokens of this identity, those whose `sub` it is the longest match for        |
| `--status <STATUS>`       | `tokens list`: only `valid`, `invalid` or `suspended` tokens                                          |

```sh
permguard authority whoami --resource permguard://acme.com/global/eu-west-1/control-plane/billing
permguard authority token --resource permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01 --lifetime 600 --out token.jwt
permguard authority tokens list --tenant application --identity billing
```

`whoami` needs no permission of its own: it reads the caller's own identity.
A person, a workload or an application whose assignments give it nothing toward the Authority Plane gets there a token of one element, `authority.whoami`, which reads that identity and reaches no other route; a Host or a Plane gets none.
It prints the subject, `sub`, the tenant with its type, the source and method that proved the caller, the destination, the permissions of the caller's identity toward it and the operations the token carries; `-o json` adds the elements of `authorization_details`, the identity, the token's `jti`, issuer and times, where it came from, `token_from`, `client` for the one the CLI obtained or `token file` for one given, and where it is kept.
The development administrator, toward the Authority Plane:

```text
sub:         permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator
tenant:      administration, type administration
source:      local, tls_client_auth
resource:    permguard://localhost/global/local/authority-plane
permissions: authority-admin@plane/authority
operations:  identities.read, identities.write, identity-sources.read, identity-sources.write, permissions.read, tokens.read, tokens.revoke
```

A pipeline with the JWT its issuer gives it, whose assignments give it nothing there:

```text
sub:         permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/workload/billing
tenant:      application, type application
source:      corp-idp, private_key_jwt
resource:    permguard://acme.com/global/eu-west-1/authority-plane
permissions: none: permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/workload/billing gives nothing here
operations:  authority.whoami
```

A workload that is no principal of a tenant, a Host or a Plane has no tenant: `tenant` then reads `none: a workload`.
`tokens list` asks `tokens.read`, `tokens revoke` `tokens.revoke`; a caller may always revoke its own token with `token revoke`.

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./decisions"><span>Previous</span><strong><b aria-hidden="true">←</b> Decisions &amp; Evidence</strong></a>
  <a class="pgx-pager__next" href="./operations"><span>Next</span><strong>Server Operations <b aria-hidden="true">→</b></strong></a>
</nav>
