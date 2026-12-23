---
pageClass: pg-page-concepts
title: Configuration
description: Global flags, environment variables, the configuration file, where each Plane is reached and how it is proved, credentials and the token cache, output formats and exit codes of the permguard CLI.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>Configure once, override anywhere.</h1>
  <p>Every command reads the same settings: where each Plane is reached, the TLS material, the credentials and the output format.</p>
</div>

A setting comes from the first layer that states it: a flag, then an environment variable, then the configuration file, then the default compiled in.
The global flags below are accepted by every command, before or after its name.
The last two sections say what a command prints and the status it exits with, which is what a script depends on.

## Where a value comes from

<div class="pgx-cli-steps" role="img" aria-label="A setting is read from the first layer that states it: a flag, then a PERMGUARD environment variable, then the configuration file at ~/.permguard/cli/config.yml, then the compiled default.">
  <article class="pgx-cli-steps__accent"><b>01</b><strong>Flag</strong><span>what you typed: always wins</span></article>
  <article><b>02</b><strong>Environment</strong><span><code>PERMGUARD_*</code> for a deployment or a CI job</span></article>
  <article><b>03</b><strong>Configuration file</strong><span>your own context, once</span></article>
  <article><b>04</b><strong>Default</strong><span>compiled in; no Plane has one</span></article>
</div>

`permguard config show` lists every setting, its value and the layer it came from.
A Plane is named by its identifier, with no default: `control-plane.identifier` and `data-plane.identifier`, and the Platform Plane, which names the Authority, Audit and Inventory Plane.
Where a Plane is reached is resolved from its identifier, unless an endpoint overrides it; the Operations API, the TLS files and the credentials have no default either, and a command that needs one of them refuses to run without it, naming the setting.

```text
error: no control-plane.identifier is configured: the Plane a command talks to is named by its identifier, with no default; pass --control-plane, set PERMGUARD_CONTROL_PLANE, or run `permguard config set control-plane.identifier <identifier>`
```

## Global flags

| Flag                                  | Environment                           | What it sets                                                                                     |
| ------------------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `-o, --output <OUTPUT>`               |                                       | `terminal` (default), `json` or `yaml`                                                           |
| `-v, --verbose`                       |                                       | narrates what is being done, on stderr                                                           |
| `-w, --workdir <DIR>`                 |                                       | the directory relative paths are resolved against; `.` by default                                |
| `--config <FILE>`                     | `PERMGUARD_CONFIG`                    | the configuration file, instead of `~/.permguard/cli/config.yml`                                 |
| `--control-plane <IDENTIFIER>`        | `PERMGUARD_CONTROL_PLANE`             | the Control Plane a command talks to: its token's resource, proved by the Plane                  |
| `--control-endpoint <URL>`            | `PERMGUARD_CONTROL_PLANE_ENDPOINT`    | where the Control Plane is reached, overriding resolution                                        |
| `--data-plane <IDENTIFIER>`           | `PERMGUARD_DATA_PLANE`                | the Data Plane a command talks to: its token's resource, proved by the Plane                     |
| `--data-endpoint <URL>`               | `PERMGUARD_DATA_PLANE_ENDPOINT`       | where the Data Plane is reached, overriding resolution                                           |
| `--platform <IDENTIFIER>`             | `PERMGUARD_PLATFORM`                  | the Platform Plane's identifier, `…/platform-plane`                                              |
| `--platform-endpoint <URL>`           | `PERMGUARD_PLATFORM_ENDPOINT`         | where the Platform Plane is reached, which names the Authority, Audit and Inventory Plane        |
| `--platform-anchor <FILE>`            | `PERMGUARD_PLATFORM_ANCHOR`           | the authority that attests the Platform Plane and the Authority Plane                            |
| `--credential-spiffe-socket <SOCKET>` | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`  | the SPIFFE Workload API whose X.509-SVID is the credential, used only when named                 |
| `--credential-spiffe-id <SPIFFE_ID>`  | `PERMGUARD_CREDENTIAL_SPIFFE_ID`      | the SVID taken, when the socket gives more than one                                              |
| `--credential-jwt-file <FILE>`        | `PERMGUARD_CREDENTIAL_JWT_FILE`       | a file holding one JWT of an `oidc` source, the credential: read again for every token           |
| `--host-endpoint <URL>`               | `PERMGUARD_HOST_ENDPOINT`             | where a Host's Operations API is reached: `admin`, port `5444` in the shipped templates          |
| `--volume <DIR>`                      |                                       | a Server Host's volume, its `working_dir`, for the offline commands: server stopped              |
| `--token-file <FILE>`                 | `PERMGUARD_TOKEN_FILE`                | a token given, readable by its owner only, sent over verified TLS only with its key              |
| `--token-key-file <FILE>`             | `PERMGUARD_TOKEN_KEY_FILE`            | the private key of that token's `cnf.jkt`, readable by its owner only                            |
| `--access-key <KEY>`                  | `PERMGUARD_ACCESS_KEY`                | the access key the CLI obtains its tokens with                                                   |
| `--secret-key-file <FILE>`            | `PERMGUARD_SECRET_KEY_FILE`           | the file holding that key's secret key, readable by its owner only                               |
| `--authority-tls-ca-file <FILE>`      | `PERMGUARD_AUTHORITY_TLS_CA_FILE`     | the CA the Authority Plane is checked against, when it is not the Planes'                        |
| `--authority-tls-server-name <NAME>`  | `PERMGUARD_AUTHORITY_TLS_SERVER_NAME` | the name the Authority Plane's certificate is checked against, when not its host                 |
| `--tls-ca-file <FILE>`                | `PERMGUARD_TLS_CA_FILE`               | the CA an endpoint's certificate is checked against (PEM)                                        |
| `--credential-cert <FILE>`            | `PERMGUARD_CREDENTIAL_CERT`           | a certificate: the credential at `/token`, and the certificate on mutual TLS (PEM)               |
| `--credential-key <FILE>`             | `PERMGUARD_CREDENTIAL_KEY`            | the private key of that credential (PEM)                                                         |
| `--credential-chain <FILE>`           | `PERMGUARD_CREDENTIAL_CHAIN`          | the intermediate certificates sent after that certificate (PEM), optional                        |
| `--tls-server-name <NAME>`            | `PERMGUARD_TLS_SERVER_NAME`           | the name the certificate is checked against, when it is not the endpoint's host                  |
| `--tls-skip-verify`                   | `PERMGUARD_TLS_SKIP_VERIFY`           | skips the DNS check of a server certificate, never the proof of its identifier: development only |
| `-V, --version`                       |                                       | prints the CLI's version and build                                                               |
| `--accept-identity <FINGERPRINT>`     |                                       | the Host identity to pin on a first contact with a remote that has none                          |

A relative path to a TLS file or a token file is resolved against `--workdir` when a flag or a variable gives it, and against the file's own directory when the configuration file does.

A commit `apply` makes names its author: `PERMGUARD_AUTHOR` when it is set, otherwise the login name, `USER` on Linux and macOS and `USERNAME` on Windows.

## Targets

Each command reaches one target, and a flag that names another target is refused as a usage error: a command never falls back from one Plane or Host to another.

| Target           | Selected by                                       | Commands                                                                                        |
| ---------------- | ------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| local            | nothing; `-w` names the workspace                 | `init` `refresh` `validate` `test` `plan` `status` `history` `objects`                          |
| local            | nothing                                           | `version` `completion` `config` `discover`                                                      |
| Control Plane    | the workspace's remote, by its identifier         | `remote` `clone` `checkout` `pull` `apply` `verify`                                             |
| Control Plane    | `control-plane.identifier` (`--control-plane`)    | `zones` `ledgers` `tenants` `decisions` `events`                                                |
| Data Plane       | `data-plane.identifier` (`--data-plane`)          | `check` `test --remote`                                                                         |
| every Plane      | the Platform, Control and Data Plane configured   | `inspect`                                                                                       |
| Platform Plane   | `--platform-endpoint` or `--platform`             | `platform`, and every command that asks a token                                                 |
| Authority Plane  | the one the Platform Plane names                  | `authority`                                                                                     |
| Audit, Inventory | the one the Platform Plane names                  | `audit`, `inventory`                                                                            |
| Operations API   | `--host-endpoint`, a token for `--host`/`--space` | `host` online, `evidence anchors`, `gc`, `reclaim`                                              |
| volume           | `--volume` or `--server-config`, server stopped   | `restore` `migrate` `backup` `authority admin-key` `authority rights bootstrap`, `host` offline |

A command that talks to a workspace remote refuses `--control-plane` and `--control-endpoint`: the remote names its own Control Plane, and `remote` changes it.
`decisions` and `events` read the evidence through the Control Plane, not the Data Plane.
Which `host` subcommands work online and which offline is listed on [Server Operations](./operations#host).

With `-v` the CLI says where each Plane is reached and why:

```text
· control-plane.identifier = permguard://acme.com/global/eu-west-1/control-plane/billing [flag]
· permguard://acme.com/global/eu-west-1/control-plane/billing is reached at https://localhost:6443 [entry permguard://acme.com/global/eu-west-1/control-plane/billing]
· its server must prove permguard://acme.com/global/eu-west-1/control-plane/billing
```

## Who answers

Before it sends anything, the CLI proves the Plane it reached: the server certificate's one URI SAN must be the identifier the command names, the Control or Data Plane's, a workspace remote's, or the one the Platform Plane names for the Authority, Audit and Inventory Plane.
Its DNS name is checked as well, under `--tls-ca-file` or the platform store; a DNS name alone is never enough.
Under `auth.client.platform_anchor` the Platform, Authority and Audit Planes are proved under the anchor instead of their DNS names, and a workspace remote also gives its first-contact proof (see [Workspaces & Policies](./workspaces#the-host-identity-a-remote-is-pinned-to)).
A Plane whose certificate names another identifier, or none, is refused in the handshake, `identity_mismatch`, exit 64: nothing was sent to it.
Every Plane's listener therefore serves its credential, as the shipped TLS configurations do.
A Host's Operations API is not a Plane, and is checked by its DNS name only.

Under `auth.client.platform_anchor` a Plane reached in the clear, `http://` or `grpc://`, is refused before anything is sent, `tls_expected`, exit 64, the message naming the address: the anchor asks every Plane to prove its identifier, which only TLS can.
Without the anchor, a development workspace may reach a Plane in the clear, which has no certificate to prove, and the CLI sends it no credential.
A command that has one configured is refused there rather than send it, and so is one under `--tls-skip-verify`, which would hand it to whoever answered:

```text
error: a bearer token is sent only over verified TLS: this endpoint is in the clear; use https:// or grpcs://, or drop --token-file
```

`--tls-skip-verify` skips the DNS check of a server certificate, never the proof of its identifier, and is for development only.

## TLS and credentials

Against TLS, give the CA the endpoints' certificates chain to, and for mutual TLS a credential, a certificate and its key; the key can also be named by reference in the configuration, `credential.key_ref` as `env:NAME` or `file:PATH`.

```sh
permguard --platform-endpoint https://platform.acme.com:11443 --platform-anchor ca.pem \
  --control-plane permguard://acme.com/global/eu-west-1/control-plane/billing \
  --tls-ca-file ca.pem --credential-cert mario.pem --credential-key mario.key \
  zones list
```

A command authenticates with one credential:

| Credential          | Given by                                                                                                      | What the CLI does                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| a certificate       | `--credential-cert` and `--credential-key`, `--credential-chain` when it has intermediates, or `credential.*` | obtains a token bound to the certificate, for the Plane each command talks to   |
| an SVID             | `--credential-spiffe-socket`, and `--credential-spiffe-id` when there are more                                | the same, with the X.509-SVID the Workload API gives                            |
| a JWT               | `--credential-jwt-file`, or `credential.jwt.file`                                                             | obtains a token bound by DPoP to a key it keeps, for TLS listeners only         |
| an access key       | `--secret-key-file` (and `--access-key`)                                                                      | obtains a bearer token, for TLS listeners only                                  |
| a token given       | `--token-file` with `--token-key-file`, or with the certificate of its `cnf.x5t#S256`                         | sends it with its key's proofs, or beside its certificate on mTLS; never renews |

One credential at a time: two configured together are refused, naming both.

```text
error: one credential per configuration: an access key and a certificate are configured together; keep one
```

An SVID is used only when `credential.spiffe.socket` names the Workload API: `SPIFFE_ENDPOINT_SOCKET` alone never changes the CLI's credential.
A CLI with an SVID is the workload the authority's mapping names, and its rights are that identifier's.
With a JWT the CLI reads `credential.jwt.file` again each time it asks a token, so the agent that writes it keeps it fresh; a JWT is spent at the token endpoint, and one already used is refused, which the CLI reports as a JWT to replace.
It binds the token with DPoP to an EC P-256 key it makes when it first asks one, kept owner-only in `tokens/jwt-key.pem` beside the tokens it binds.
An access key reaches no listener that asks for a client certificate: the CLI says so, and names the settings of a certificate.

A token is asked of the Authority Plane the Platform Plane names, at the address the Platform Plane publishes, for the identifier of the Plane a command talks to, the token's `resource`.
The Platform Plane is reached at `auth.client.platform_endpoint`, or resolved from `auth.client.platform` as any Plane is.

A kept token lives under `~/.permguard/cli/tokens/`, in a file only its owner reads, and is reused until a minute before it expires, or until half its lifetime is left when it lives less than two minutes.
`auth.client.scope` (`PERMGUARD_CLIENT_SCOPE`) narrows the operations the token asks for, never widens them; unset, it asks for every operation the rights give toward that destination.
A token a Plane refuses, revoked by a rights change for instance, is dropped, asked again once, and the request sent once more; a second refusal is the answer.
`permguard authority token forget` drops the kept token, and `permguard authority token revoke` revokes it on every Plane: see [Authority](./authority#tokens).

```sh
permguard --platform-endpoint https://platform.acme.com:11443 --secret-key-file ./billing.key \
  --data-plane permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01 \
  check -f request.json --zone <zone-id> --ledger <ledger-id>
```

## The configuration file

The file is `~/.permguard/cli/config.yml`, or the one `--config` or `PERMGUARD_CONFIG` names.
The `config` commands read and write it; they never contact a server.

```sh
permguard config show [OPTIONS]
permguard config get [OPTIONS] <KEY>
permguard config set [OPTIONS] <KEY> <VALUE>
permguard config reset [OPTIONS] [KEY]
```

| Command        | What it does                                                         |
| -------------- | -------------------------------------------------------------------- |
| `config show`  | shows every setting, its value, and which layer that value came from |
| `config get`   | prints one setting's value, and nothing else                         |
| `config set`   | writes one setting into the configuration file                       |
| `config reset` | takes a setting back out of the file; every setting when no key      |

```sh
permguard config set control-plane.identifier permguard://acme.com/global/eu-west-1/control-plane/billing
permguard config set auth.client.platform_endpoint https://platform.acme.com:11443
permguard config show -o json | jq '.settings[].origin'
```

These are the keys the file holds:

| Key                             | Environment                               | Default | What it is                                                                       |
| ------------------------------- | ----------------------------------------- | ------- | -------------------------------------------------------------------------------- |
| `control-plane.identifier`      | `PERMGUARD_CONTROL_PLANE`                 |         | the Control Plane a command talks to, by identifier                              |
| `control-plane.endpoint`        | `PERMGUARD_CONTROL_PLANE_ENDPOINT`        |         | where the Control Plane is reached, overriding resolution                        |
| `data-plane.identifier`         | `PERMGUARD_DATA_PLANE`                    |         | the Data Plane a command talks to, by identifier                                 |
| `data-plane.endpoint`           | `PERMGUARD_DATA_PLANE_ENDPOINT`           |         | where the Data Plane is reached, overriding resolution                           |
| `host.endpoint`                 | `PERMGUARD_HOST_ENDPOINT`                 |         | where a Host's Operations API is reached                                         |
| `tls.ca_file`                   | `PERMGUARD_TLS_CA_FILE`                   |         | the CA an endpoint's certificate is checked against (PEM)                        |
| `credential.cert`               | `PERMGUARD_CREDENTIAL_CERT`               |         | a certificate: the credential at `/token`, and the certificate on mutual TLS     |
| `credential.key`                | `PERMGUARD_CREDENTIAL_KEY`                |         | the private key of that credential (PEM)                                         |
| `credential.chain`              | `PERMGUARD_CREDENTIAL_CHAIN`              |         | the intermediates sent after that certificate (PEM), optional                    |
| `credential.key_ref`            | `PERMGUARD_CREDENTIAL_KEY_REF`            |         | that key by reference instead: `env:NAME` or `file:PATH`                         |
| `tls.server_name`               | `PERMGUARD_TLS_SERVER_NAME`               |         | the name a certificate is checked against, when not its host                     |
| `workspace.one_policy_per_file` | `PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE` | `false` | whether `validate` refuses a file holding more than one policy                   |
| `auth.token_file`               | `PERMGUARD_TOKEN_FILE`                    |         | a token given, never renewed, readable by its owner only                         |
| `auth.token_key_file`           | `PERMGUARD_TOKEN_KEY_FILE`                |         | the private key of that token's `cnf.jkt` (PEM), readable by its owner only      |
| `auth.client.access_key`        | `PERMGUARD_ACCESS_KEY`                    |         | the access key the CLI obtains its tokens with                                   |
| `auth.client.secret_file`       | `PERMGUARD_SECRET_KEY_FILE`               |         | the file holding that key's secret key, readable by its owner only               |
| `credential.spiffe.socket`      | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`      |         | the SPIFFE Workload API whose SVID is the credential                             |
| `credential.spiffe.id`          | `PERMGUARD_CREDENTIAL_SPIFFE_ID`          |         | the SVID taken, when the socket gives more than one                              |
| `credential.jwt.file`           | `PERMGUARD_CREDENTIAL_JWT_FILE`           |         | the file holding one JWT of an `oidc` source, readable by its owner only         |
| `auth.client.platform`          | `PERMGUARD_PLATFORM`                      |         | the Platform Plane's identifier                                                  |
| `auth.client.platform_endpoint` | `PERMGUARD_PLATFORM_ENDPOINT`             |         | where the Platform Plane is reached                                              |
| `auth.client.platform_anchor`   | `PERMGUARD_PLATFORM_ANCHOR`               |         | the authority that attests the Platform Plane and the Authority Plane            |
| `auth.client.tls_ca_file`       | `PERMGUARD_AUTHORITY_TLS_CA_FILE`         |         | the CA the Authority Plane's DNS certificate is checked against                  |
| `auth.client.tls_server_name`   | `PERMGUARD_AUTHORITY_TLS_SERVER_NAME`     |         | the name the Authority Plane's certificate is checked against, when not its host |
| `auth.client.scope`             | `PERMGUARD_CLIENT_SCOPE`                  |         | the operations a token asks for, narrowing what the rights give                  |

## Where a Plane is reached

An identifier says which Plane answers; where it is reached is resolved from it, and the first of these that applies wins:

| Order | Where the address comes from                                                 | Example                                                            |
| ----: | ---------------------------------------------------------------------------- | ------------------------------------------------------------------ |
|     1 | an endpoint given for the run, or a workspace remote's own `--url`           | `--control-endpoint https://cp.billing.acme.internal:6443`         |
|     2 | the longest resolution entry of the configuration that covers the identifier | `permguard://acme.com/global/` → `https://permguard.acme.internal` |
|     3 | the default, `https://<org>:<port>`, with the port of the Plane's kind       | `https://acme.com:6443`                                            |

The kind owns the port: an entry whose URL has no port, and the default, take the kind's.
The CLI reaches these six kinds:

| Kind              |    Port |
| ----------------- | ------: |
| `authority-plane` |  `8443` |
| `control-plane`   |  `6443` |
| `data-plane`      |  `7443` |
| `audit-plane`     |  `9443` |
| `inventory-plane` | `10443` |
| `platform-plane`  | `11443` |

```sh
permguard config resolve add [OPTIONS] <KEY> <URL>
permguard config resolve list [OPTIONS]
permguard config resolve remove [OPTIONS] <KEY>
```

| Command          | What it does                                                                               |
| ---------------- | ------------------------------------------------------------------------------------------ |
| `resolve add`    | adds an entry, replacing one with the same key: an identifier, or a prefix ending with `/` |
| `resolve list`   | lists the entries, longest key first                                                       |
| `resolve remove` | removes an entry, by the key `add` was given                                               |

A key is matched segment by segment, as every prefix is; `*` and a key not in its canonical form are refused.
The entries live in the CLI's configuration file, and `config show` lists them after the settings.

```sh
permguard config resolve add permguard://acme.com/global/ https://permguard.acme.internal
permguard config resolve add permguard://acme.com/global/eu-west-1/control-plane/billing https://localhost:6443
permguard config resolve list
```

```text
permguard://acme.com/global/eu-west-1/control-plane/billing  https://localhost:6443
permguard://acme.com/global/                                 https://permguard.acme.internal
```

An entry, a DNS answer or a gateway decides only where the CLI connects: whatever answers there must still prove the identifier, so a wrong address makes a command fail, never trust another Plane.
In a network where the org's name already reaches the Planes, no entry is needed.

## Output

`-o terminal` is written for people; `-o json` and `-o yaml` render the same report for a script.
The report goes to standard output; the narration of `-v` and every failure go to standard error, so a pipe receives only the report.

```sh
permguard zones list -o json | jq '.zones[].name'
permguard history -o json | jq '.commits[].commit'
```

A failure carries a class, a stable code and a message.
In the terminal it reads `error: <message> (<code>)`; under `-o json` or `-o yaml` it is one document with the fields `class`, `code` and `message`.
A refusal for authentication or authorization, `unauthenticated` or `forbidden`, has no class, as on the wire: only `code` and `message`.

## Exit codes

| Exit | Meaning                                                                                                           |
| ---: | ----------------------------------------------------------------------------------------------------------------- |
|    0 | success; a `deny` from `check` is an answer and exits 0                                                           |
|    2 | the command ran and its subject did not pass: a failed test, a verification that does not hold, a Plane not ready |
|   64 | usage: the command line, or something it named, is wrong                                                          |
|   65 | data error: a local object damaged at rest, or a ledger file this platform cannot hold                            |
|   69 | unavailable: the target did not answer, or refused for now; retrying later is reasonable                          |
|   70 | internal: the command failed for a reason of its own                                                              |

`--help` and `--version` exit 0; a command line the parser refuses exits 64.
`inspect` exits 69 when no Plane answered, and 64 when one refused this client or proved another identifier.
`backup verify` exits 2 when a snapshot is only `crash_consistent`, and `inspect` exits 2 when a Plane answered but is not ready.
`objects list`, `objects prune` and `objects cat` exit 65 with `object_corrupt` when the workspace holds an object damaged at rest.
`clone`, `checkout` and `pull` on Windows exit 65 with `name_unportable` when the ledger holds a file whose name Windows reserves for a device, such as `lpt9.cedar`: nothing is written, and the policy's alias is renamed from a Linux or macOS checkout.

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="../command-line"><span>Previous</span><strong><b aria-hidden="true">←</b> Command Line</strong></a>
  <a class="pgx-pager__next" href="./workspaces"><span>Next</span><strong>Workspaces &amp; Policies <b aria-hidden="true">→</b></strong></a>
</nav>
