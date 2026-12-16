---
pageClass: pg-page-concepts
title: Configuration
description: Global flags, environment variables, the configuration file, the token cache, output formats and exit codes of the permguard CLI.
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
  <article><b>04</b><strong>Default</strong><span>a local development runtime</span></article>
</div>

`permguard config show` lists every setting, its value and the layer it came from.
A Plane is named by its identifier, with no default: `control-plane.identifier` and `data-plane.identifier`, and the Platform Plane, which names the Authority, Audit and Inventory Plane.
Where a Plane is reached is resolved from its identifier, unless an endpoint overrides it; the Host listener, the TLS files and the credentials have no default either, and a command that needs one of them refuses to run without it.

## Global flags

| Flag                                 | Environment                           | What it sets                                                                                     |
| ------------------------------------ | ------------------------------------- | ------------------------------------------------------------------------------------------------ |
| `-o, --output <OUTPUT>`              |                                       | `terminal` (default), `json` or `yaml`                                                           |
| `-v, --verbose`                      |                                       | narrates what is being done, on stderr                                                           |
| `-w, --workdir <DIR>`                |                                       | the directory relative paths are resolved against; `.` by default                                |
| `--config <FILE>`                    | `PERMGUARD_CONFIG`                    | the configuration file, instead of `~/.permguard/cli/config.yml`                                 |
| `--control-plane <IDENTIFIER>`       | `PERMGUARD_CONTROL_PLANE`             | the Control Plane a command talks to: its token's resource, proved by the Plane                  |
| `--control-endpoint <URL>`           | `PERMGUARD_CONTROL_PLANE_ENDPOINT`    | where the Control Plane is reached, overriding resolution                                        |
| `--data-plane <IDENTIFIER>`          | `PERMGUARD_DATA_PLANE`                | the Data Plane a command talks to: its token's resource, proved by the Plane                     |
| `--data-endpoint <URL>`              | `PERMGUARD_DATA_PLANE_ENDPOINT`       | where the Data Plane is reached, overriding resolution                                           |
| `--platform <IDENTIFIER>`            | `PERMGUARD_PLATFORM`                  | the Platform Plane's identifier, `…/platform-plane`                                              |
| `--platform-endpoint <URL>`          | `PERMGUARD_PLATFORM_ENDPOINT`         | where the Platform Plane is reached, which names the Authority, Audit and Inventory Plane        |
| `--platform-anchor <FILE>`           | `PERMGUARD_PLATFORM_ANCHOR`           | the authority that attests the Platform Plane and the Authority Plane                            |
| `--spiffe-socket <SOCKET>`           | `PERMGUARD_SPIFFE_SOCKET`             | the SPIFFE Workload API whose X.509-SVID is the credential, used only when named                 |
| `--spiffe-id <SPIFFE_ID>`            | `PERMGUARD_SPIFFE_ID`                 | the SVID taken, when the socket gives more than one                                              |
| `--host-endpoint <URL>`              | `PERMGUARD_HOST_ENDPOINT`             | where the Host listener is reached                                                               |
| `--volume <DIR>`                     |                                       | a Server Host's volume, its `working_dir`, for the offline commands: server stopped              |
| `--token-file <FILE>`                | `PERMGUARD_TOKEN_FILE`                | a bearer token file, readable by its owner only, sent over verified TLS only                     |
| `--access-key <KEY>`                 | `PERMGUARD_ACCESS_KEY`                | the access key the CLI obtains its tokens with                                                   |
| `--secret-key-file <FILE>`           | `PERMGUARD_SECRET_KEY_FILE`           | the file holding that key's secret key, readable by its owner only                               |
| `--authority-tls-ca-file <FILE>`     | `PERMGUARD_AUTHORITY_TLS_CA_FILE`     | the CA the Authority Plane is checked against, when it is not the Planes'                        |
| `--authority-tls-server-name <NAME>` | `PERMGUARD_AUTHORITY_TLS_SERVER_NAME` | the name the Authority Plane's certificate is checked against, when not its host                 |
| `--tls-ca-file <FILE>`               | `PERMGUARD_TLS_CA_FILE`               | the CA an endpoint's certificate is checked against (PEM)                                        |
| `--tls-cert-file <FILE>`             | `PERMGUARD_TLS_CERT_FILE`             | an attestation: the credential at `/token`, and the certificate on mutual TLS (PEM)              |
| `--tls-key-file <FILE>`              | `PERMGUARD_TLS_KEY_FILE`              | the private key of that attestation (PEM)                                                        |
| `--tls-server-name <NAME>`           | `PERMGUARD_TLS_SERVER_NAME`           | the name the certificate is checked against, when it is not the endpoint's host                  |
| `--tls-skip-verify`                  | `PERMGUARD_TLS_SKIP_VERIFY`           | skips the DNS check of a server certificate, never the proof of its identifier: development only |
| `-V, --version`                      |                                       | prints the CLI's version and build                                                               |
| `--accept-identity <FINGERPRINT>`    |                                       | the Host identity to pin on a first contact with a remote that has none                          |

A relative path to a TLS file or a token file is resolved against `--workdir` when a flag or a variable gives it, and against the file's own directory when the configuration file does.

A commit `apply` makes names its author: `PERMGUARD_AUTHOR` when it is set, otherwise the login name, `USER` on Linux and macOS and `USERNAME` on Windows.

## Targets

Each command reaches one target, and a flag that names another target is refused as a usage error: a command never falls back from one Plane or Host to another.

| Target           | Selected by                                     | Commands                                                                        |
| ---------------- | ----------------------------------------------- | ------------------------------------------------------------------------------- |
| local            | nothing; `-w` names the workspace               | `init` `refresh` `validate` `test` `plan` `status` `history` `objects`          |
| local            | nothing                                         | `version` `completion` `config` `discover`                                      |
| Control Plane    | the workspace's remote, `--control-plane`       | `zones` `ledgers` `tenants` `remote` `clone` `checkout` `pull` `apply` `verify` |
| Control Plane    | `--control-plane`                               | `decisions` `events`                                                            |
| Data Plane       | `--data-plane`                                  | `check` `test --remote`                                                         |
| every Plane      | `--control-plane`, `--data-plane`, `--platform` | `inspect`                                                                       |
| Platform Plane   | `--platform-endpoint`, `--platform`             | `platform`, and every command that asks a token                                 |
| Authority Plane  | the one the Platform Plane names                | `authority`                                                                     |
| Audit, Inventory | the one the Platform Plane names                | `audit`, `inventory`                                                            |
| Host listener    | `--host-endpoint`                               | `host` (online), `evidence`, `gc`, `reclaim`                                    |
| volume           | `--volume`, the server stopped                  | `restore` `migrate` `backup` `authority admin-key`, `host` offline commands     |

`decisions` and `events` read the evidence through the Control Plane endpoint, not the Data Plane's.
Which `host` subcommands work online and which offline is listed on [Server Operations](./operations#host).

## Who answers

Before it sends anything, the CLI proves the Plane it reached: the server certificate's URI SAN must be the identifier the command names, the Control or Data Plane's, a workspace remote's, or the one the Platform Plane names for the Authority, Audit and Inventory Plane.
Its DNS name is checked as well, under `--tls-ca-file` or the platform store; a DNS name alone is never enough, and `--tls-skip-verify` never skips the identifier.
Under `auth.client.platform_anchor` the Platform Plane and the Authority Plane are proved under the anchor instead of their DNS names, and a workspace remote also gives its first-contact proof.
A Plane whose certificate names another identifier is refused in the handshake, `identity_mismatch`, exit 64: nothing was sent to it.
Every Plane's listener therefore serves its attestation, as the shipped TLS configurations do; a Plane reached in plain `http://` proves nothing and is sent no credential.

## TLS and credentials

Against TLS, give the CA, and for mutual TLS an attestation, a certificate and its key; the key can also be named by reference in the configuration, `tls.key_ref` as `env:NAME` or `file:PATH`.

```sh
permguard --control-endpoint https://permguard.example:6443 \
  --tls-ca-file ca.pem --tls-cert-file operator.pem --tls-key-file operator.key \
  zones list
```

A command authenticates in one of two ways:

| Credential          | Given by                                 | What the CLI does                                                             |
| ------------------- | ---------------------------------------- | ----------------------------------------------------------------------------- |
| a bearer token file | `--token-file`, or `auth.token_file`     | sends the token as it is; the file is readable by its owner only              |
| an attestation      | `--tls-cert-file` and `--tls-key-file`   | obtains a token bound to the certificate, for the Plane each command talks to |
| an SVID             | `--spiffe-socket`                        | the same, with the X.509-SVID the Workload API gives                          |
| an access key       | `--secret-key-file` (and `--access-key`) | obtains a bearer token, for TLS listeners only                                |

One credential at a time: two configured together are refused.
A token is asked of the Authority Plane the Platform Plane names (`--platform-endpoint`), for the identifier of the Plane a command talks to.

A kept token lives under `~/.permguard/cli/tokens/`, in a file only its owner reads, and is reused until a minute before it expires, or until half its lifetime is left when it lives less than two minutes.
`auth.client.scope` (`PERMGUARD_CLIENT_SCOPE`) narrows the operations the token asks for; unset, it asks for all of the account's.
A token a Plane refuses, revoked by a rights change for instance, is dropped, asked again once, and the request sent once more; a second refusal is the answer.
`permguard authority token forget` drops the kept token, and `permguard authority token revoke` revokes it on every Plane: see [Authority](./authority#tokens).

```sh
permguard --platform-endpoint https://platform.example:11443 --secret-key-file ./billing.key \
  --data-plane permguard://example.com/global/eu-west-1/data-plane/billing-dp-01 \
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

`config resolve add <key> <url>`, `list` and `remove <key>` keep where the Planes an identifier, or a prefix ending with `/`, covers are reached; the longest entry that matches wins, an address without a port takes the kind's, and `config show` lists them.
With no entry, a Plane is reached at `https://<org>:<port>`, the port of its kind: 8443, 6443, 7443, 9443, 10443 and 11443 for the Authority, Control, Data, Audit, Inventory and Platform Plane.

```sh
permguard config resolve add permguard://acme.com/global/ https://permguard.acme.internal
permguard config resolve list
```

These are the keys the file holds:

| Key                             | Environment                               | Default | What it is                                                                       |
| ------------------------------- | ----------------------------------------- | ------- | -------------------------------------------------------------------------------- |
| `control-plane.identifier`      | `PERMGUARD_CONTROL_PLANE`                 |         | the Control Plane a command talks to, by identifier                              |
| `control-plane.endpoint`        | `PERMGUARD_CONTROL_PLANE_ENDPOINT`        |         | where the Control Plane is reached, overriding resolution                        |
| `data-plane.identifier`         | `PERMGUARD_DATA_PLANE`                    |         | the Data Plane a command talks to, by identifier                                 |
| `data-plane.endpoint`           | `PERMGUARD_DATA_PLANE_ENDPOINT`           |         | where the Data Plane is reached, overriding resolution                           |
| `host.endpoint`                 | `PERMGUARD_HOST_ENDPOINT`                 |         | where the Host listener is reached                                               |
| `tls.ca_file`                   | `PERMGUARD_TLS_CA_FILE`                   |         | the CA an endpoint's certificate is checked against (PEM)                        |
| `tls.cert_file`                 | `PERMGUARD_TLS_CERT_FILE`                 |         | the operator's client certificate, for mutual TLS (PEM)                          |
| `tls.key_file`                  | `PERMGUARD_TLS_KEY_FILE`                  |         | the private key of that certificate (PEM)                                        |
| `tls.key_ref`                   | `PERMGUARD_TLS_KEY_REF`                   |         | that key by reference instead: `env:NAME` or `file:PATH`                         |
| `tls.server_name`               | `PERMGUARD_TLS_SERVER_NAME`               |         | the name a certificate is checked against, when not its host                     |
| `workspace.one_policy_per_file` | `PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE` | `false` | whether `validate` refuses a file holding more than one policy                   |
| `auth.token_file`               | `PERMGUARD_TOKEN_FILE`                    |         | the operator's bearer token file, readable by its owner only                     |
| `auth.client.access_key`        | `PERMGUARD_ACCESS_KEY`                    |         | the access key the CLI obtains its tokens with                                   |
| `auth.client.secret_file`       | `PERMGUARD_SECRET_KEY_FILE`               |         | the file holding that key's secret key, readable by its owner only               |
| `auth.client.spiffe.socket`     | `PERMGUARD_SPIFFE_SOCKET`                 |         | the SPIFFE Workload API whose SVID is the credential                             |
| `auth.client.spiffe.id`         | `PERMGUARD_SPIFFE_ID`                     |         | the SVID taken, when the socket gives more than one                              |
| `auth.client.platform`          | `PERMGUARD_PLATFORM`                      |         | the Platform Plane's identifier                                                  |
| `auth.client.platform_endpoint` | `PERMGUARD_PLATFORM_ENDPOINT`             |         | where the Platform Plane is reached                                              |
| `auth.client.platform_anchor`   | `PERMGUARD_PLATFORM_ANCHOR`               |         | the authority that attests the Platform Plane and the Authority Plane            |
| `auth.client.tls_ca_file`       | `PERMGUARD_AUTHORITY_TLS_CA_FILE`         |         | the CA the Authority Plane's DNS certificate is checked against                  |
| `auth.client.tls_server_name`   | `PERMGUARD_AUTHORITY_TLS_SERVER_NAME`     |         | the name the Authority Plane's certificate is checked against, when not its host |
| `auth.client.scope`             | `PERMGUARD_CLIENT_SCOPE`                  |         | the operations a token asks for, narrowing the account's                         |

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
