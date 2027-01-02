---
pageClass: pg-page-concepts
title: Authority
description: Identity Sources, identities and their permissions, the permission catalogue, the first administrator, tokens and revocations on the Authority Plane, with the permguard authority commands.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>Identities, sources and tokens.</h1>
  <p>The <code>authority</code> commands manage who may call Permguard and what each caller may do: the Identity Sources that prove callers, the identities and the permissions attached to them, the permission catalogue, the first administrator, the tokens and the revocations.</p>
</div>

The `authority` commands talk to the Authority Plane the Platform Plane names, at the address it publishes, port 8443 in the shipped configurations.
Before anything is sent, the Authority Plane's certificate must name its identifier, `…/authority-plane`, as its URI SAN: under `auth.client.platform_anchor` its chain is proved under the anchor, otherwise its DNS name is checked as well.
Every command asks its token for the Authority Plane itself, and each one asks an operation on `plane/authority`, the whole Authority Plane, or on `plane/authority/tenant/<tenant>`, one tenant's identities and Identity Sources, of type `application` alone for `platform`.
Every command takes `--tenant`, `platform` when left out, the one tenant Community's Authority Plane holds; a person, a workload, an application and an Identity Source of `platform` also has a type, `administration` or `application`.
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
permguard authority identity-sources get [OPTIONS] [--type <TYPE>] <NAME>
permguard authority identity-sources create [OPTIONS] [--type <TYPE>] --file <FILE>
permguard authority identity-sources update [OPTIONS] [--type <TYPE>] --file <FILE>
permguard authority identity-sources disable [OPTIONS] [--type <TYPE>] <NAME>
permguard authority identity-sources enable [OPTIONS] [--type <TYPE>] <NAME>
permguard authority identity-sources retire [OPTIONS] [--type <TYPE>] <NAME>
permguard authority identity-sources export [OPTIONS] [--type <TYPE>] --out <FILE>
permguard authority identity-sources apply [OPTIONS] [--type <TYPE>] --file <FILE>
```

| Command   | What it does                                                                                                                                                                 | Asks                     |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| `list`    | the sources of one tenant, or of every tenant the caller manages, each with its tenant and, in `platform`, its type                                                          | `identity-sources.read`  |
| `get`     | one source, every setting, and for an `oidc` source the JWKS in force, each key with when it was fetched                                                                     | `identity-sources.read`  |
| `create`  | creates a source of the type `--type` names, for good, from a file whose anchor, CRL and bundle files are read and sent; a name its tenant holds, of either type, is refused | `identity-sources.write` |
| `update`  | replaces the source the file names; its `kind` and its type never change                                                                                                     | `identity-sources.write` |
| `disable` | the source proves nothing, and the identities that admit it keep it, so what only it proved is refused                                                                       | `identity-sources.write` |
| `enable`  | makes a disabled source active again                                                                                                                                         | `identity-sources.write` |
| `retire`  | disables a source for good: its tenant never uses its name again                                                                                                             | `identity-sources.write` |
| `export`  | writes the sources of the tenant, and in `platform` of one type, their certificates whole, with the tenant's revision, to a new file                                         | `identity-sources.read`  |
| `apply`   | sets each source of an exported file, its state included, in one change against its revision                                                                                 | `identity-sources.write` |

| Flag                      | Meaning                                                                                                                                                                                             |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--tenant <TENANT>`       | the tenant whose sources the command acts on, `platform` when left out, or an Account ID; `list` without it shows every tenant the caller manages                                                   |
| `--type <TYPE>`           | `administration` or `application`, the type of `platform`'s sources the command acts on: required with `platform` by every command but `list`, refused for another tenant, whose sources carry none |
| `--file <FILE>`           | `create`, `update`: one source; `apply`: a file `export` wrote                                                                                                                                      |
| `--out <FILE>`            | `export`: the new file the sources are written to                                                                                                                                                   |
| `--expected-revision <N>` | the tenant's revision the change is made against                                                                                                                                                    |
| `--prune`, `--dry-run`    | `apply`: retire, never delete, a source of the tenant and type the file lacks; print the difference, apply nothing                                                                                  |
| `--plan <PLAN>`           | every change under `operations.dual_control`: the plan another principal approved                                                                                                                   |

A source file names `name`, `kind` and the settings of its kind, which the Authority Plane's discovery declares as a JSON Schema; `create` refuses a kind it does not serve, `invalid_argument`.
The CLI reads every file the source names, its anchor, a CRL given as a file and its issuer, a bundle's first root, an `oidc` source's `tls.anchor`, and sends its content, so the Authority Plane keeps the certificates, never a path.

| Kind     | Settings                                                                                                                                                                                                                                                                   |
| -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `x509`   | `anchor`, 1 to 16 CA certificates; `crl`, at most 16, one entry for each CA of its chains, `{ url }` or `{ file }`, signed by an anchor or by the intermediate its `issuer: { file }` names; `map`, rules from a SAN URI (`uri:`) or a DNS name (`dns:`) to a Permguard ID |
| `spiffe` | `trust_domain`; `bundle`, its endpoint `{ url }` or a fixed root; `map`, rules from a SPIFFE ID (`spiffe:`) to a Permguard ID                                                                                                                                              |
| `oidc`   | `issuer`; `audience`; `jwks`, its `url` and `max_age`; `tls.anchor`, 1 to 16 CA certificates its issuer is served under; `algorithms`; `claim`; `max_lifetime`; `map`, rules from the claim's value (`subject:`) to a Permguard ID                                         |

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
    permguard: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}
  - subject: "pipeline/{name}"
    permguard: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/{name}
```

An issuer served under a private CA names that CA as `tls.anchor`, as an `x509` source names its anchor, with `{ file }` or `{ pem }`:

```yaml
# corp-idp.yml
name: corp-idp
kind: oidc
issuer: https://keycloak.corp.internal/realms/acme
audience: https://ap.acme.com:8443/authority/v1/token
algorithms: [ RS256 ]
# the CA certificates the issuer is served under, in place of the platform's roots
tls:
  anchor: { file: ./corp-ca.pem }
map:
  - subject: "{name}"
    permguard: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}
```

The source's discovery document and its JWKS are then verified under those certificates alone, never under the platform's roots, and no other source's fetches trust them.
The verification is complete: the chain, each certificate's validity, its key usage, and the server's name against the URL's host.
Each certificate must be a CA within its validity, or the create or the update is refused `invalid_argument`, and the source is left as it was.
An anchor that expires after it was accepted fails the source's fetches: the last good JWKS serves until `jwks.max_age`, then no token is issued under the source.
Changing or removing the anchor reads the JWKS again under the new trust.
The anchor opens no address: an issuer at a private address still needs `authorityPlane.egress.allow`, as [Where the fetches go](#where-the-fetches-go) says.
No setting turns certificate verification off.

```sh
permguard authority identity-sources create --file acme-ca.yml --type administration
permguard authority identity-sources create --file corp-idp.yml --type application
permguard authority identity-sources update --file acme-ca.yml --type administration --expected-revision 6
permguard authority identity-sources export --type administration --out administration-sources.yaml
permguard authority identity-sources retire legacy-ca --type administration
```

In the terminal each command prints the form shown on this page; `-o json` prints the Authority Plane's answer itself, and `-o yaml` the same as YAML.
A change prints one line, with the revision it left and the tokens it revoked; an `export` prints nothing, its file being the answer.
An `export` whose file the Authority Plane would not take back with `apply` is refused, and no file is written: [what a tenant's Identity Sources weigh together](../authority-plane/refusals.md#what-a-tenant-s-identity-sources-weigh-together) says the setting to raise.
A create or an update of an `oidc` source that holds no JWKS yet reads its JWKS once, after the change is committed, and its line says what it read, or why it read nothing yet; a failing read never fails the change, and the Authority Plane reads the JWKS again on its schedule.
A create revokes no token, so its line names the JWKS in their place.

```text
$ permguard authority identity-sources create --file corp-idp.yml --type application
identity source corp-idp created; revision 8; jwks fresh: 2 keys, fetched 2026-12-23T10:00:00Z, serves until 2026-12-24T10:00:00Z
$ permguard authority identity-sources update --file acme-ca.yml --type administration --expected-revision 8
identity source acme-ca updated; revision 9; tokens revoked: 0
$ permguard authority identity-sources list
TENANT platform  REVISION 9
NAME        TYPE            KIND    STATE    TRUST                        RULES  IDENTITIES
acme-ca     administration  x509    active   sha256:4f1c…                 -      3
acme-spire  administration  spiffe  active   https://spire.acme.com:8443  3      2
legacy-ca   administration  x509    retired  sha256:9b02…                 -      0
corp-idp    application     oidc    active   https://idp.acme.com         2      1
```

`list` prints a table for each tenant, under the tenant's revision, with the type of each source of `platform`.
TRUST is an `oidc` source's issuer, a `spiffe` source's bundle endpoint, or the SHA-256 of the CA certificate an `x509` source anchors on; RULES counts its `map`, and IDENTITIES the identities, of every tenant, that admit it.
`list` also warns, on the error stream whatever the output, of every two sources it lists that hold together what one source alone may, as an earlier release could store them; without `--tenant` that is every tenant's, both sources named by their identifiers:

```text
warning: the Identity Sources permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity-source/corp-pki and permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity-source/team-ca hold together what one source alone may (chain): disable or change one of them
```

`get` prints every setting of the source, and for an `oidc` source the JWKS in force:

```text
$ permguard authority identity-sources get corp-idp --type application
name:          corp-idp
type:          application
kind:          oidc
state:         active
issuer:        https://idp.acme.com
audience:      https://ap.acme.com:8443/authority/v1/token
jwks:          https://idp.acme.com/keys
algorithms:    ES256, RS256
claim:         sub
max_lifetime:  10m
max_age:       24h
rules:         2
keys:          k-2026-12  EC P-256  sha256:0f3a…  fresh
               k-2026-11  RSA       sha256:7c21…  fresh
fetched:       2026-12-23T10:00:00Z, serves until 2026-12-24T10:00:00Z
identities:    1
```

An `oidc` source that names a `tls.anchor` prints it as `tls.anchor:`, the SHA-256 of each certificate, as an `x509` source prints its `anchor:`.
A `spiffe` source whose last bundle read was refused prints why, and since when, as `refused:`, while the bundle it holds serves.
A source whose fetches fail prints each, its address, why and since when, as `fetch_failed:`, while the material it holds serves; the next fetch of that address read clears it, as [Where the fetches go](#where-the-fetches-go) says.

`apply` prints a line for each source it adds (`+`), changes (`~`) or retires (`-`), then what it applied, or `nothing applied (--dry-run)`.

A source belongs to the tenant of its route and, in `platform`, to its type, both fixed when it is created; its identifier is `…/<tenant>/identity-pool/default/identity-source/<name>`.
A name is its tenant's once, whatever the type, and two tenants may each have one of the same name.
A tenant's source maps only identifiers inside its tenant's identity pool, refused `identity_source_forbidden` otherwise.
In `platform`, a source of type `administration` vouches for an identity of either type, a Host and a Plane; one of type `application` only for an identity of type `application`, never for one of type `administration`, a Host or a Plane, `identity_source_forbidden` otherwise.
A source of type `administration` is managed on `plane/authority` alone; one of type `application` on `plane/authority/tenant/platform` too.
A CA certificate, a trust domain, and an issuer with its audience each belong to one source: a second source holding one, of the same tenant and type or of another, is refused `conflict`, naming the setting and nothing of the other source; two sources may share an issuer with different audiences.
The CAs of one chain belong to the sources of one tenant and type: a source whose anchor, or whose bundle's root, issued a CA another's source holds, or was issued by one, is refused `conflict` too.
Only direct issuance between the certificates sources hold is seen: an anchor two levels below another's, with the CA between them held by no source, is admitted, and `/token` refuses `invalid_client` a credential both sources map unless its `client_id` names one.
A bundle the fetcher reads is judged the same way: one whose root another source holds, or of whose chain another's source holds a CA, is not kept, the bundle held serves, and the source keeps why, naming no other source.
`platform`'s sources of type `administration` come first, then those of type `application`, then another tenant's: a source holding what one before it holds is never `active`, and a source refused for what a later `active` source holds names that source, by its identifier, to a caller who may read it, so the platform administrator can `disable` it before writing again; Permguard never changes another's source itself.
An anchor whose name constraints name a URI subtree is refused, `invalid_argument`: the CLI, as every TLS client that implements no URI subtree, would refuse every listener serving a credential under it.
Limit the CA to the organisation's domain with a DNS subtree, `nameConstraints=critical,permitted;DNS:acme.com`, and the identifiers it proves with the identities that admit it.
A change that would leave no administrator proved by an `active` `x509` source is refused `admin_lockout`, and every change revokes the tokens of every identifier whose source or mapped identifier it changes.
The command line has no `delete`: the API removes a retired source no identity admits.

### Where the fetches go

The Authority Plane reads what its sources name over the network: a `spiffe` source's bundle, the CRLs an `x509` source names by `url`, an `oidc` source's discovery document and JWKS.
Each fetch is `https` only, but in `development`, sends no credential, follows no redirect, takes at most 10 seconds and reads at most 1 MiB.
A destination that resolves to an address that is not public unicast is refused unless `authorityPlane.egress.allow` lists it, so a source is never a way into the operator's network.
Such an address is a loopback, private, shared or link-local one, the cloud metadata address among them.
None of it needs SPIFFE: an `x509` source of a private CA or of an organisation's own PKI, and an `oidc` issuer under its `tls.anchor`, are fetched the same way.

A fetch that fails, its answer refused, unreachable or past its bounds, or what it read not kept, touches its own source only: the material it holds serves until its bound, then no token is issued under it.
The source keeps the failure, `fetch_failed`, its address, why and since when it failed for that reason, naming no other tenant's source and no credential; `get` answers it from every instance of the Authority Plane.
Its reason, and that of a create or an update whose JWKS was not read, names the address the source gives and what failed: refused by the egress rules, not resolved, no connection, no answer in time, its TLS, its status, what it answered, or the platform's egress.
It never names the operator's egress proxy or an address a name resolved to: the warning `authority.fetch_failed` says those, in the log.
It is recorded once for each reason, so a fetch failing again on its schedule writes nothing, and the next fetch of that address kept, or its material read again unchanged, clears it.
`permguard_authority_fetch_failures_total` counts every failed fetch by `material`, `bundle`, `crl`, `discovery` or `jwks`, and the log says each as `authority.fetch_failed`.

Where the Server reaches the Internet only through a forward proxy, `authorityPlane.egress.proxy` names it in the Server's configuration, and every fetch goes through it by HTTP `CONNECT`.
Nothing else of Permguard uses the proxy, and `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` are never read.

```yaml
authorityPlane:
  egress:
    allow: [ 10.20.0.0/16 ]
    proxy:
      url: http://proxy.corp.internal:3128
      user: permguard
      password_ref: egress-proxy-password
      bypass: [ .svc.cluster.local, 10.20.0.0/16 ]
```

| Key                                        | Variable                                        | Default or meaning                                                                      |
| ------------------------------------------ | ----------------------------------------------- | --------------------------------------------------------------------------------------- |
| `authorityPlane.egress.allow`              | `PERMGUARD_AUTHORITY_EGRESS_ALLOW`              | the ranges beyond the public network a fetch may reach, such as `10.20.0.0/16`          |
| `authorityPlane.egress.proxy.url`          | `PERMGUARD_AUTHORITY_EGRESS_PROXY_URL`          | the proxy, `http://host:port` or `https://host:port`; none when left out                |
| `authorityPlane.egress.proxy.ca`           | `PERMGUARD_AUTHORITY_EGRESS_PROXY_CA`           | the CA certificates an `https://` proxy is verified under; the platform's roots without |
| `authorityPlane.egress.proxy.user`         | `PERMGUARD_AUTHORITY_EGRESS_PROXY_USER`         | the user of the proxy's Basic credentials, given with `password_ref`                    |
| `authorityPlane.egress.proxy.password_ref` | `PERMGUARD_AUTHORITY_EGRESS_PROXY_PASSWORD_REF` | a secret reference to their password                                                    |
| `authorityPlane.egress.proxy.bypass`       | `PERMGUARD_AUTHORITY_EGRESS_PROXY_BYPASS`       | the destinations reached directly: a name, a `.suffix` or a range                       |
| `authorityPlane.egress.proxy.resolve`      | `PERMGUARD_AUTHORITY_EGRESS_PROXY_RESOLVE`      | `local`, the default: the Server resolves a name; `proxy`: the proxy does               |

The destination's TLS is verified inside the tunnel exactly as without a proxy, under the platform's roots, a `spiffe` bundle or an `oidc` source's `tls.anchor`.
The proxy never sees the session, and a proxy that intercepts TLS fails every fetch.
With `resolve: local` the Server resolves the destination, checks every address against the egress rules before `CONNECT`, and `CONNECT` names the address it checked, so the proxy cannot reach an address the Server did not check.
A `502`, `503` or `504` from the proxy moves the fetch to the next checked address; any other answer, a `403` or a `407` included, fails it with the proxy's status.
`user` and `password_ref` are sent as `Proxy-Authorization: Basic` on `CONNECT` alone, never to the destination; `password_ref` names a secret of the Server's secret store, read once at start and never logged.
An `https://` proxy is spoken to over TLS, verified under `ca` when given; an `http://` proxy is spoken to in the clear before the tunnel, the usual case.

`bypass` reaches a destination directly, as without a proxy, still under the egress rules: a name equal to the URL's host, a `.suffix` every name ending with it matches, or a range that holds every address the name resolves to.
A cluster's own sources, such as an internal Keycloak or a SPIRE bundle endpoint on `*.svc.cluster.local`, stay reachable beside an issuer outside it.
`resolve: proxy` is for a Server that cannot resolve external names: `CONNECT` carries the name, and the proxy's own allow list judges it, which the Server logs at `warn` when it starts, as `authority.egress_proxy_resolves` naming the proxy.
A destination named by an address is still checked by the egress rules, and `bypass` then takes names and suffixes only: a range is refused at start.
In the Helm chart, `authorityPlane.egress` sets these keys on the workload that runs the Authority Plane, `passwordRef` for `password_ref`.

## identities

The identities of a tenant: each a Permguard ID, or a prefix of them ending with `/`, the Identity Sources it admits, its state and the permissions attached to it.
Creating one makes no credential: Permguard records the subject and the Permguard ID it maps to, and the holder proves it at `/token` with what its source issued it.

```sh
permguard authority identities list [OPTIONS]
permguard authority identities get [OPTIONS] <NAME>
permguard authority identities create [OPTIONS] [--type <TYPE>] --source <SOURCE> (--subject <SUBJECT> | --identifier <PREFIX>) <NAME>
permguard authority identities update [OPTIONS] <NAME>
permguard authority identities suspend [OPTIONS] <NAME>
permguard authority identities resume [OPTIONS] <NAME>
permguard authority identities delete [OPTIONS] <NAME>
permguard authority identities explain [OPTIONS] --resource <DESTINATION> <NAME>
permguard authority identities export [OPTIONS] --out <FILE>
permguard authority identities apply [OPTIONS] --file <FILE>
```

| Command   | What it does                                                                                                                            | Asks               |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `list`    | the identities of one tenant, or of every tenant the caller manages, each with its type, identifier, sources, state and assignments     | `identities.read`  |
| `get`     | one identity: its type, identifier, subject, sources, state, and its assignments by destination, each with its id                       | `identities.read`  |
| `create`  | creates an identity, exact by its subject or a prefix, its input by the kind of its source                                              | `identities.write` |
| `update`  | changes the description, and the sources a prefix identity admits; never the type, the identifier, the subject or an exact one's source | `identities.write` |
| `suspend` | the identity gets no token, and every token it had is revoked                                                                           | `identities.write` |
| `resume`  | makes a suspended identity active again                                                                                                 | `identities.write` |
| `delete`  | removes the identity and its assignments, revokes every token it had, and prints what applies after it                                  | `identities.write` |
| `explain` | which destination of the identity covers `--resource`, and the permissions and operations a token would carry; changes nothing          | `identities.read`  |
| `export`  | writes the tenant's identities, with their assignments and the tenant's revision, to a new file; no credential                          | `identities.read`  |
| `apply`   | applies a file `export` wrote, in one change against its revision: an identity in the file replaces the live one whole                  | `identities.write` |

| Flag                       | Meaning                                                                                                                                                                                                                                             |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--tenant <TENANT>`        | the identity's tenant, `platform` when left out, or an Account ID; `list` without it shows every tenant the caller manages                                                                                                                          |
| `--type <TYPE>`            | `create`: `administration` or `application`, required for an identity in an identity pool, exact or a prefix, refused for a Host's or a Plane's; never changed                                                                                      |
| `--source <SOURCE>`        | `create`, `update`: a source the identity admits, its own tenant's by name, or one of `platform`'s by its identifier, `…/platform/identity-pool/default/identity-source/<name>`; repeated for a prefix's; `list`: only the identities that admit it |
| `--subject <SUBJECT>`      | `create`: an exact identity's subject, a SAN URI or DNS name, a SPIFFE ID or an `oidc` claim's value, which its source maps                                                                                                                         |
| `--identifier <PREFIX>`    | `create`: a prefix identity's prefix, ending with `/`; `list`: only the identities that cover it, longest first                                                                                                                                     |
| `--description <TEXT>`     | `create`, `update`: what the identity is for                                                                                                                                                                                                        |
| `--resource <DESTINATION>` | `explain`: the destination asked                                                                                                                                                                                                                    |
| `--out <FILE>`             | `export`: the new file the identities are written to                                                                                                                                                                                                |
| `--expected-revision <N>`  | the tenant's revision the change is made against                                                                                                                                                                                                    |
| `--allow-widen`            | `delete`, `apply`: a removal that lets a shorter identity or destination give more                                                                                                                                                                  |
| `--prune`, `--dry-run`     | `apply`: remove the identities of the tenant the file lacks; print the difference and apply nothing                                                                                                                                                 |

```sh
permguard authority identities create lucia --type application --source acme-ca \
  --subject permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia
permguard authority identities create billing-dp-01 --source acme-ca \
  --subject permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
permguard authority identities create hosts --source acme-ca --source acme-spire \
  --identifier permguard://acme.com/global/eu-west-1/platform/host/
permguard authority identities export --out platform-identities.yaml
permguard authority identities apply --file platform-identities.yaml --prune --dry-run
```

```text
$ permguard authority identities explain orders \
    --resource permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
identity:     orders  permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders
destination:  permguard://acme.com/global/eu-west-1/platform/data-plane/  longest destination
permissions:  evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*
operations:   decision.evaluate

$ permguard authority identities list --identifier permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
TENANT platform  REVISION 44
NAME           TYPE  IDENTIFIER                                                               SOURCES  STATE   ASSIGNMENTS
billing-dp-01  -     permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01  acme-ca  active  3            longest match
data-planes    -     permguard://acme.com/global/eu-west-1/platform/data-plane/               acme-ca  active  1
```

`list` prints a table for each tenant, under the tenant's revision, its TYPE `-` for a Host's or a Plane's identity, and with `--identifier` marks the identity that applies, the longest match.
`get` prints the identity's type, identifier, subject, sources and state, then its assignments by destination, each with its id.
`create`, `update`, `suspend`, `resume` and `delete` print one line, such as `identity orders created; revision 45; tokens revoked: 0`.
`delete` and `apply` print first a line for each destination of an identity they add (`+`), change (`~`) or remove (`-`), with the assignments before and after when a shorter identity applies in its place; `apply --dry-run` ends with `nothing applied (--dry-run)`:

```text
$ permguard authority identities apply --file platform-identities.yaml --prune --dry-run
+ billing-dp-03  permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-03                     →  permguard://acme.com/global/eu-west-1/platform/control-plane/billing  data-plane-member@…
- legacy         permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/legacy  →  permguard://acme.com/global/eu-west-1/platform/data-plane/            evaluator@…
nothing applied (--dry-run)
```

A tenant's automation, run by no person, is a workload of the tenant, `…/<tenant>/identity-pool/default/workload/<name>`, beside its people, `…/<tenant>/identity-pool/default/identity/<name>`: its token carries its tenant and its type, so the tenant's fences and suspension hold for it.
A pipeline proved by the JWTs an issuer gives it is created as any identity, its subject the value of the issuer's claim:

```sh
permguard authority identities create billing --type application --source corp-idp --subject pipeline/billing
permguard authority identities permissions attach billing \
  --resource permguard://acme.com/global/eu-west-1/platform/data-plane/ \
  --permission "evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*"
```

An automated operator, such as the chart's drain controller, is a workload of type `administration` proved by its certificate or its SVID, never a JWT, and only its exact identity may be given the narrow administrative operations its command performs.

### identities permissions

The assignments of one identity: each a permission of the catalogue, or an operation standing for itself, on a selector, `<permission>@<selector>`, toward one destination, with its id.
A token carries only what the identity's assignments give toward the destination it was asked for, the permissions resolved into operations.

```sh
permguard authority identities permissions list [OPTIONS] <NAME>
permguard authority identities permissions attach [OPTIONS] --resource <DESTINATION> --permission <PERMISSION@SELECTOR> <NAME>
permguard authority identities permissions detach [OPTIONS] <NAME> (<ASSIGNMENT-ID> | --resource <DESTINATION>)
```

| Command  | What it does                                                                                                        | Asks               |
| -------- | ------------------------------------------------------------------------------------------------------------------- | ------------------ |
| `list`   | the identity's assignments by destination, each with its id                                                         | `identities.read`  |
| `attach` | gives, toward `--resource`, each `--permission` on its selector, one assignment each; one already held is a success | `identities.write` |
| `detach` | removes one assignment by its id, or with `--resource` every assignment toward that destination                     | `identities.write` |

| Flag                                 | Meaning                                                                                              |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| `--tenant <TENANT>`                  | the identity's tenant, `platform` when left out, or an Account ID                                    |
| `--resource <DESTINATION>`           | a Plane's or a Host's identifier, or a prefix of them ending with `/`                                |
| `--permission <PERMISSION@SELECTOR>` | `attach`: one permission, or one operation, on a selector; repeated for each                         |
| `--expected-revision <N>`            | the tenant's revision the change is made against                                                     |
| `--barrier stopped\|expired`         | `attach`: the barrier a moved Data Plane gets its new Control Plane through                          |
| `--expire-after <DURATION>`          | `attach` with `--barrier expired`: the Data Plane's `dataPlane.mirrors.expire_after`, such as `1h`   |
| `--max-session <DURATION>`           | `attach` with `--barrier expired`: the longest session lease at the old Control Plane; an hour unset |
| `--plan <PLAN>`                      | `attach --barrier stopped` under `operations.dual_control`: the plan another principal approved      |
| `--allow-widen`                      | `detach`: a removal that lets a shorter identity or destination give more                            |

```sh
permguard authority identities permissions attach lucia \
  --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing \
  --permission "ledger-manager@plane/control/tenant/platform/profile/native/*" \
  --permission "ledger-pusher@plane/control/tenant/platform/profile/native/*"
permguard authority identities permissions attach billing-dp-01 \
  --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing \
  --permission "data-plane-member@plane/control/tenant/platform/profile/native/zone/<zone id>/*" \
  --permission "data-plane-member@plane/data/tenant/platform/profile/native/zone/<zone id>/*"
permguard authority identities permissions detach billing-dp-01 \
  --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing
```

The first `attach` prints the assignments the identity holds toward the destination, each with its id, the operations they give there, the revision and the tokens revoked:

```text
identity:     lucia  permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia
resource:     permguard://acme.com/global/eu-west-1/platform/control-plane/billing
assignments:  0198f2b1-0000-7000-8000-000000000021  ledger-manager@plane/control/tenant/platform/profile/native/*
              0198f2b1-0000-7000-8000-000000000022  ledger-pusher@plane/control/tenant/platform/profile/native/*
operations:   catalog.read, catalog.write, policy.push
revision:     44
revoked:      2 tokens
```

`list` prints the same lines for every destination of the identity, and `detach` a line for each destination it removes, then `assignments of lucia detached; revision 45; tokens revoked: 2`.

| Rule             | What the Authority Plane does                                                                                                                                                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| longest match    | the identity with the longest matching identifier or prefix applies, alone; where two of `platform`, one of each type, share it, the one that admits the proving source, of the source's type when both do; its longest destination that covers `resource` applies |
| admitted source  | a credential proves an identity only through a source it admits; an exact identity's subject must lie inside its source, `subject_outside_source` otherwise                                                                                                        |
| owner            | an identity under `…/<t>/identity-pool/` is t's, any other, a Host's or a Plane's, the platform's; a change of a tenant, or in `platform` of a type, the caller does not manage is refused `owner_forbidden`                                                       |
| tenant bound     | an identity of type `application` holds only zone permissions inside its tenant, and a tenant admits only its own types, `platform` both and an Account ID `application`; any other is refused `tenant_forbidden`                                                  |
| Hosts and Planes | an identity that covers a Host or a Plane holds only member permissions, refused `permission_forbidden` otherwise, and admits only the infrastructure's sources, `infrastructure_mismatch` otherwise                                                               |
| one cluster      | only a Data Plane's exact identity names its Control Plane, one at most, `cluster_conflict` otherwise; a moved one gets its new one only through `--barrier`, `barrier_unmet` otherwise                                                                            |
| ceiling          | a giver other than the platform's root gives only what its own assignments hold, `assignment_ceiling` otherwise                                                                                                                                                    |
| widening         | a removal that lets a shorter identity or destination give more is refused `assignment_widening`, or `trust_widening` for a source, unless `--allow-widen`                                                                                                         |
| never locked out | a change that leaves no person of type `administration` with `identities.write` on `plane/authority`, admitting an `active` `x509` source, is refused `admin_lockout`: `bootstrap` is the way back                                                                 |
| revocation       | every change raises the revision and revokes the tokens of every identifier whose effective permissions it changes, and says how many                                                                                                                              |

```text
$ permguard authority identities permissions attach lucia \
    --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing --permission "zone-manager@plane/control/*"
error: zone-manager is a platform permission: a principal of type application holds only zone permissions, inside its tenant (tenant_forbidden)

$ permguard authority identities delete mario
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
`list` prints the catalogue's version, `VERSION 1.0`, then a permission a line with its class and operations; `get` one permission with what it is for; `holders` a line for each assignment that names it, with its tenant, identity, identifier and destination.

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
permguard authority bootstrap [OPTIONS] (--volume <DIR> [--server-config <FILE>] | --server-config <FILE>) --file <BUNDLE>
```

| Flag                     | Meaning                                                                                                                                                                      |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--volume <DIR>`         | the stopped Authority Plane's volume, its `working_dir`                                                                                                                      |
| `--server-config <FILE>` | the stopped server's configuration: beside `--volume`, what the Authority Plane's credential and `platform.anchor` are read from; on `postgresql-s3`, in place of `--volume` |
| `--file <BUNDLE>`        | the bundle, in the format `identity-sources apply` and `identities apply` read                                                                                               |

The bundle holds `identity_sources` and `identities`, each new or replaced whole, applied in one change.
When the release changes, `identity-sources apply` and `identities apply` read the same bundle, each its own part, and refuse a file without it or with any other field.
It holds the tenant `platform` and at least one person of type `administration` under `…/platform/identity-pool/default/identity/`, proved by an `x509` source of the bundle with the certificate its subject names, given `authority-admin@plane/authority` toward `…/authority-plane`; a bundle whose administrators are proved otherwise is refused, `invalid_argument`, and no workload is made an administrator.
Each source of the bundle, and each identity in a pool, states its type, `administration`, and nothing takes it by default; a retired source is refused, a disabled one made active again, and every check of `apply` runs but the lockout.
Run again with a bundle that holds only an administrator and its source, it is the way back when every administrator, or the source that proves them, is lost.
Each run raises the revisions it changes and is recorded in the audit.
Until it runs, the Authority Plane serves discovery, its keys and its status lists and issues no token.
The Helm chart renders its release's bundle; an Authority Plane of another product imports it its own way.

In development no bundle is needed: the volume's CA, `tls/ca.pem`, is the `x509` Identity Source `local`, also the infrastructure's source under `autogenerate`, and the first start makes two people that admit it.
They are `…/platform/identity-pool/default/identity/administrator`, of type `administration`, given what `bootstrap` gives, `authority-admin@plane/authority`, and `…/platform/identity-pool/default/identity/developer`, of type `application`, given every zone permission of the tenant `platform`; their certificates are `tls/administrator.pem` and `tls/developer.pem`, beside their keys.

```yaml
# bootstrap.yaml
version: 1
tenant: platform
identity_sources:
  - name: acme-ca
    type: administration
    kind: x509
    anchor: { pem: "-----BEGIN CERTIFICATE-----\nMIIB8DCC…" }
identities:
  - name: mario
    type: administration
    identifier: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario
    subject: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario
    sources: [ acme-ca ]
    permissions:
      - resource: permguard://acme.com/global/eu-west-1/platform/authority-plane
        assignments: [ "authority-admin@plane/authority" ]
```

The Authority Plane's identifier is read from its own credential, and `platform.anchor`, which the source `anchor` holds exactly, from its configuration.
On a volume whose credential is not the one provisioning left there, as in the Helm chart, name the configuration beside the volume; without it, `anchor` is refused.

```sh
permguard authority bootstrap --volume /var/lib/permguard --server-config /etc/permguard/config.yml --file bootstrap.yaml
permguard authority bootstrap --server-config /etc/permguard/authority-plane.yml --file bootstrap.yaml
```

## plans

A change `operations.dual_control` holds (`regulated`) is planned and refused `plan_approvals_missing`, naming the plan; a principal other than the planner reads and approves it, and the planner runs the same change again with `--plan <plan>`.
Dual control holds `identities permissions attach --barrier stopped` and every change of `identity-sources`.

```sh
permguard authority plans get [OPTIONS] <PLAN>
permguard authority plans approve [OPTIONS] <PLAN>
```

`get` prints the change the plan holds, its planner, when it expires and its approvals, each with its principal and time; `approve` prints the same, with its approval among them, and asks the operation of the change on its tenant, and in `platform` its type, `identities.write` or `identity-sources.write`, and is refused to the planner.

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

| Flag                      | Meaning                                                                                                                                   |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `--resource <IDENTIFIER>` | `whoami`, `token`: the destination, a Plane's or a Host's identifier; the Authority Plane when absent                                     |
| `--lifetime <SECONDS>`    | `token`: shorter than the Authority Plane's lifetime, never longer                                                                        |
| `--tenant`, `--identity`  | `tokens list`: only the tokens of this identity, of `platform` when `--tenant` is left out, those whose `sub` it is the longest match for |
| `--status <STATUS>`       | `tokens list`: only `valid` or `invalid` tokens                                                                                           |

```sh
permguard authority whoami --resource permguard://acme.com/global/eu-west-1/platform/control-plane/billing
permguard authority token --resource permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --lifetime 600 --out token.jwt
permguard authority tokens list --identity billing
```

`whoami` needs no permission of its own: it reads the caller's own identity.
A person, a workload or an application whose assignments give it nothing toward the Authority Plane gets there a token of one element, `authority.whoami`, which reads that identity and reaches no other route; a Host or a Plane gets none.
It prints the subject, `sub`, the tenant with its type, the source and method that proved the caller, the destination, the permissions of the caller's identity toward it and the operations the token carries; `-o json` adds the elements of `authorization_details`, the identity, the token's `jti`, issuer and times, where it came from, `token_from`, `client` for the one the CLI obtained or `token file` for one given, and where it is kept.
The development administrator, toward the Authority Plane:

```text
sub:         permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/administrator
tenant:      platform, type administration
source:      local, tls_client_auth
resource:    permguard://cluster.local/global/local-region/platform/authority-plane
permissions: authority-admin@plane/authority
operations:  identities.read, identities.write, identity-sources.read, identity-sources.write, permissions.read, tokens.read, tokens.revoke
```

A pipeline with the JWT its issuer gives it, whose assignments give it nothing there:

```text
sub:         permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing
tenant:      platform, type application
source:      corp-idp, private_key_jwt
resource:    permguard://acme.com/global/eu-west-1/platform/authority-plane
permissions: none: permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing gives nothing here
operations:  authority.whoami
```

A Host or a Plane, no object of an identity pool, has no tenant claim: `tenant` then reads `none: a Host or a Plane`.
`tokens list` asks `tokens.read`, `tokens revoke` `tokens.revoke`; a caller may always revoke its own token with `token revoke`.
`tokens list` prints a token a line, never the token itself: its `jti`, subject, destination, the Identity Source that proved it, its status and when it expires.
`tokens revoke` and `token revoke` print `token <jti> revoked; revision …; tokens revoked: 1`, and `token --out` where it wrote the token and when it expires.

## Revocations

`revocations` lists the Hosts revoked and the keys denied, revokes a Host that is compromised, and carries the revoked Hosts to another Authority Plane.

```sh
permguard authority revocations list [OPTIONS]
permguard authority revocations revoke-host [OPTIONS] <IDENTIFIER>
permguard authority revocations export [OPTIONS] --out <FILE>
permguard authority revocations apply [OPTIONS] --file <FILE>
```

```sh
permguard authority revocations revoke-host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf
permguard authority revocations list
```

**Nothing undoes `revoke-host`, and it asks no confirmation.**
The Host never gets a token again, and every token it had is revoked; the Planes that hold its registrations refuse every key it registered and report them, and the Authority Plane denies those too.
A Host that takes its place needs an identity and keys of its own.
It prints one line:

```text
host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf revoked; revision 46; tokens revoked: 3
```

A Host revoked already is answered as such, `host … revoked already; nothing changed`, and the command exits `0`: after an answer that was lost, run it again.
With `-o json`, `answer.state` is then `unchanged`.

`list` prints a line for each Host and each key, and `no revocations` when there are none:

```text
KIND  REVOKED                                                                                   CAUSE                               AT
host  permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf  -                                   2026-12-23T10:00:00Z
key   NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs                                               certificate 05 of platform/acme-ca  2026-12-23T10:05:00Z
```

A key's cause is the certificate that the CRL of an Identity Source revoked, with its serial, or the revoked Host that registered the key.
`list` asks `tokens.read` and `revoke-host` `tokens.revoke`, both on `plane/authority`, which `authority-admin@plane/authority` gives.

### Carry the revoked Hosts to another Authority Plane

An Authority Plane that starts with new state, as one moved to a server of its own does, has revoked no Host: it gives a token to every Host the old one had revoked.
Export the revoked Hosts as the last thing before the old one stops, and apply them to the new one before the other Planes use it.

```sh
permguard authority revocations export --out revoked-hosts.yaml
permguard authority revocations apply --file revoked-hosts.yaml --dry-run
permguard authority revocations apply --file revoked-hosts.yaml
```

`export` writes a new file and prints nothing; `-o json` says how many Hosts it holds.
The file states the trust domain, the partition, the Authority Plane and its revision, how many Hosts follow, and each Host with when it was revoked:

```yaml
version: 1
trust_domain: acme.com
partition: global
authority_plane: permguard://acme.com/global/eu-west-1/platform/authority-plane
revision: 46
count: 1
hosts:
- identifier: permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf
  revoked_at: 2026-12-23T10:00:00Z
```

`apply` revokes each Host of the file that is not revoked there, and prints how many:

```text
revoked:         1
already revoked: 0
refused:         0
```

**Nothing undoes `apply`, and it asks no confirmation**; `--dry-run` says how many Hosts it would revoke, and revokes none.
The two Authority Planes have the same trust domain and partition: a file of another, or one that is not whole, is refused before anything is revoked, exit `64`.
A Host that is refused is named with why, the others are revoked, and the command exits `2`, `revocations_refused`.
A run that stops prints `not sent:` with how many Hosts are left, and then why it stopped: run it again, and it revokes only those.

The keys denied are not in the file, and `export` warns of how many there are.
A Control or Audit Plane that kept its state reports the keys of a revoked Host again by itself, within `revocation.refresh`, once the Host is revoked there and the Plane has `key-reporter@plane/authority`.
Where that state is new too, and for a key that a CRL had denied, revoke the certificates at their CA: the new Authority Plane then refuses them by the CRL of its Identity Source.

`export` and `apply --dry-run` ask `tokens.read`, and `apply` `tokens.read` and `tokens.revoke`, on `plane/authority`.

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./decisions"><span>Previous</span><strong><b aria-hidden="true">←</b> Decisions &amp; Evidence</strong></a>
  <a class="pgx-pager__next" href="./operations"><span>Next</span><strong>Server Operations <b aria-hidden="true">→</b></strong></a>
</nav>
