---
pageClass: pg-page-concepts
title: Server Operations
description: Discover and inspect the Planes, operate a Server Host through its listener, and restore, migrate and verify a stopped Server's volume with the permguard CLI.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>Run and repair the Servers.</h1>
  <p>Find the Planes, operate a Server Host through its listener, and work on a stopped Server's volume offline.</p>
</div>

These are the operator's commands.
`discover` and `inspect` find out what is running; the `host` family works on a Server Host through its listener at `--host-endpoint`, or offline on its volume at `--volume`.
`migrate` works only on a stopped Server's volume, `backup verify` and `restore` on its volume or on its database and bucket, and `gc` and `reclaim` free storage through the Host listener.
A Control Plane that keeps its state in PostgreSQL and S3 has no volume: its offline commands take its configuration instead, as [PostgreSQL and S3](#postgresql-and-s3) says.

## version

Reports this CLI's version and the build it came from; `-V` and `--version` say the same.

```sh
permguard version [OPTIONS]
```

```sh
permguard version -o json
```

## completion

Prints shell completions for `bash`, `elvish`, `fish`, `powershell` or `zsh`; add them to your shell's configuration to complete commands and flags.

```sh
permguard completion [OPTIONS] <SHELL>
```

```sh
permguard completion zsh > "${fpath[1]}/_permguard"
permguard completion bash >> ~/.bashrc
```

## discover

Walks the discovery chain from one address: the process, each Plane, each interface.

```sh
permguard discover [OPTIONS] <URL>
```

| Argument or flag      | Meaning                                                        |
| --------------------- | -------------------------------------------------------------- |
| `<URL>`               | the address to start from, `scheme://host:port`, HTTP or HTTPS |
| `--timeout <SECONDS>` | how long to wait for one request; 5 by default                 |

```sh
permguard discover http://127.0.0.1:5443
permguard discover https://control.example:6443 -o json
```

## inspect

Reports what each Permguard Plane is, and whether it is willing to be sent work.
It asks each Plane the CLI is configured with, by its identifier and the address it resolves to: the Platform Plane, the Control Plane and the Data Plane.
For each it reports the identifier it proves: its certificate's URI SAN over TLS, and for a Control Plane its first-contact proof too; one that proves another identifier is refused, `identity_mismatch`.

```sh
permguard inspect [OPTIONS]
```

| Flag                  | Meaning                                        |
| --------------------- | ---------------------------------------------- |
| `--timeout <SECONDS>` | how long to wait for one request; 5 by default |

```sh
permguard inspect
```

`inspect` exits 0 when every Plane is ready, 2 when a Plane answered and is not ready, 64 when one refused this client or proved another identifier, and 69 when none answered.

## host

Works on a Server Host: its identity, keys, members, audit, streams and plans, and offline its volume.
Most subcommands reach the Host listener; the ones marked volume work offline, on a stopped Server's volume named by `--volume`.

| Subcommand                             | Reaches       | What it governs                                                    |
| -------------------------------------- | ------------- | ------------------------------------------------------------------ |
| `host status`, `host config`           | Host listener | the phase of the Host, every Plane and service; its configuration  |
| `host identity show` `verify` `rotate` | Host listener | the Host identity and its key                                      |
| `host identity provision` `reset`      | volume        | provisioning and emergency reset                                   |
| `host grants`                          | volume        | the Host's one recovery principal                                  |
| `host members`                         | Host listener | membership enrollment, approval and lifecycle                      |
| `host keys`                            | Host listener | key rings, rotation, revocation and the verification bundle        |
| `host audit`                           | Host listener | audit trails, signed checkpoints and exports                       |
| `host audit copy`                      | configuration | the trails a stopped server keeps in PostgreSQL and S3, copied     |
| `host streams`                         | Host listener | the streams the Host produces and consumes                         |
| `host plans`                           | Host listener | plan receipts and the countersignature dual control requires       |
| `host backup`                          | Host listener | application-consistent backups                                     |
| `host holds`                           | volume        | legal and incident holds that keep ledgers from garbage collection |
| `host authority trust`                 | Host listener | the Authority Plane's Host identity this Host trusts               |
| `host attestation show`                | Host listener | each space's attestation                                           |
| `host spaces remove`                   | volume        | a space removed, every instance of the Host stopped                |

Every `host` subcommand also takes `--server-config <FILE>`: the server's configuration file, read with the environment as the server reads them, which says where the volume's keys are kept and how they are opened.
Without it they are the `development` custody's plaintext files.

A call through the Operations API carries a token for what it is about, given anywhere after `host`:

| Flag                   | Names                                                                    | Taken by                                                                                    |
| ---------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------- |
| `--host <IDENTIFIER>`  | the Host itself, `permguard://<org>/<partition>/<region>/host/<host_id>` | `identity`, `keys`, `config`, `status`, `plans`, `backup`, `authority trust`, `attestation` |
| `--space <IDENTIFIER>` | a space, by its Plane's identifier                                       | `members`, `streams`, `audit`, `imports`, `keys`                                            |

The token is asked for that destination; with neither, the Host's own material is used, the configured certificate of its recovery principal or a token file.
The offline subcommands take neither.

## Plan, then run

What cannot be undone happens in two steps.

<div class="pgx-cli-steps" role="img" aria-label="A destructive operation in two steps: plan writes what would change to a new owner-only file and changes nothing; where dual control requires it, a second principal approves the plan with host plans approve; run then carries out exactly that plan from its confirm file.">
  <article><b>01</b><strong>Plan</strong><span><code>… plan --out &lt;file&gt;</code>: nothing changes</span></article>
  <article class="pgx-cli-steps__warm"><b>02</b><strong>Approve</strong><span><code>host plans approve</code> where dual control requires it</span></article>
  <article class="pgx-cli-steps__accent"><b>03</b><strong>Run</strong><span><code>… run --confirm-file &lt;file&gt;</code></span></article>
</div>

`host identity reset`, `host members revoke`, `host keys revoke`, `restore`, `migrate` and `gc objects` work this way.
The plan is written to a new file only its owner reads, and `restore`, `migrate` and `host identity reset` refuse a run when the volume moved since its plan.
A principal never approves its own plan.

## PostgreSQL and S3

A Control Plane, with the Authority Plane beside it, can keep its state in a PostgreSQL database and an S3 bucket instead of a volume: `storage.backend: postgresql-s3` in its configuration, or `PERMGUARD_STORAGE_BACKEND`.
Several instances then serve behind one address, and any of them answers any request.
A Data Plane keeps its own volume, as always.

Before the first start the operator creates the database, a user that may create tables in it, or in the schema `storage.postgresql.schema` names, which must exist, and the bucket.

The database and the bucket are named under `storage.postgresql` and `storage.s3`, each key also as the variable beside it.
A connection in the clear is accepted only under `development_mode`, and only to `localhost` or a loopback IP address written as one.

| Key                               | Variable                                    | Default or meaning                                                                   |
| --------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------ |
| `storage.postgresql.host`         | `PERMGUARD_STORAGE_POSTGRESQL_HOST`         | required                                                                             |
| `storage.postgresql.port`         | `PERMGUARD_STORAGE_POSTGRESQL_PORT`         | `5432`                                                                               |
| `storage.postgresql.database`     | `PERMGUARD_STORAGE_POSTGRESQL_DATABASE`     | required                                                                             |
| `storage.postgresql.user`         | `PERMGUARD_STORAGE_POSTGRESQL_USER`         | required: the role the process connects as                                           |
| `storage.postgresql.password_ref` | `PERMGUARD_STORAGE_POSTGRESQL_PASSWORD_REF` | a secret reference to the role's password                                            |
| `storage.postgresql.schema`       | `PERMGUARD_STORAGE_POSTGRESQL_SCHEMA`       | the schema the tables live in, which must exist                                      |
| `storage.postgresql.ca`           | `PERMGUARD_STORAGE_POSTGRESQL_CA`           | the roots the database's certificate is verified against                             |
| `storage.postgresql.pool`         | `PERMGUARD_STORAGE_POSTGRESQL_POOL`         | `16`: the connections kept open at most                                              |
| `storage.postgresql.tls`          | `PERMGUARD_STORAGE_POSTGRESQL_TLS`          | `verified`; `disabled` only in development, to a loopback address                    |
| `storage.s3.endpoint`             | `PERMGUARD_STORAGE_S3_ENDPOINT`             | required, `https://host:port`; `http://` only in development, to a loopback address  |
| `storage.s3.region`               | `PERMGUARD_STORAGE_S3_REGION`               | required: the region the signatures name                                             |
| `storage.s3.bucket`               | `PERMGUARD_STORAGE_S3_BUCKET`               | required                                                                             |
| `storage.s3.prefix`               | `PERMGUARD_STORAGE_S3_PREFIX`               | what every key of the bucket starts with                                             |
| `storage.s3.access_key`           | `PERMGUARD_STORAGE_S3_ACCESS_KEY`           | required: the access key id                                                          |
| `storage.s3.secret_ref`           | `PERMGUARD_STORAGE_S3_SECRET_REF`           | required: a secret reference to the secret access key                                |
| `storage.s3.session_token_ref`    | `PERMGUARD_STORAGE_S3_SESSION_TOKEN_REF`    | a secret reference to the session token of temporary credentials                     |
| `storage.s3.ca`                   | `PERMGUARD_STORAGE_S3_CA`                   | the roots the object store's certificate is verified against                         |
| `storage.s3.encryption`           | `PERMGUARD_STORAGE_S3_ENCRYPTION`           | `managed`, with the bucket's keys; `kms:<key>`; `none` only under `development_mode` |

Permguard creates and upgrades its own tables at start, one instance at a time; a database whose tables are newer than the server refuses the start and is not changed.

An instance is ready only while the database and the bucket answer.
While either does not, it makes no change and issues no token, and a Data Plane goes on deciding with what it holds.

The commands that work on a stopped server take its configuration, `--server-config <FILE>`, in place of `--volume`:

| Task                                     | Command                                                                             |
| ---------------------------------------- | ----------------------------------------------------------------------------------- |
| make the identity before the first start | `host identity provision --if-missing`: once in the database, for every instance    |
| commit the recovery principal            | `host grants bootstrap --fingerprint <FINGERPRINT>`                                 |
| move a volume into the backend           | `migrate import`, the server stopped                                                |
| verify the audit trails apart            | `host audit copy --out <DIRECTORY>`, then the server's `audit verify` on the copy   |
| rotate an evidence store's cursor root   | `evidence rotate-cursor-root --store decisions` or `events`, every instance stopped |
| restore the database and the bucket      | `restore plan` and `restore run`, every instance stopped                            |
| verify a restored database and bucket    | `backup verify --manifest <FILE> --bundle <FILE> --pin <PIN>`                       |

Given with `--volume` too, they still act on the database: the server reads no volume.
`migrate`, `host holds`, `host identity reset` and the other commands that read or write a volume answer `storage_backend_unsupported`, and leave the volume they are given as it was.
`host backup` works on every instance alike: its barrier holds the changes of every instance, and its manifest binds every row of the database and every object of the bucket, and the recovery key.
The database's and the bucket's own mechanisms take the snapshot between `prepare` and `finalize`, and a restore checks the recovery key the backup bound.
After a `forensic` restore, the commands that write refuse the backend.

A Data Plane reaches the instances of its Control Plane at the endpoints its configuration names, `host.coordinator_endpoints`, or `PERMGUARD_HOST_COORDINATOR_ENDPOINTS`: one line `<host_id> <endpoint> ...` per Control Plane, each endpoint `https://<host>:<port>`.
A session opens on the endpoint that answered last, and on the next when its connection cannot be opened; whichever answers proves the same pinned identity.
An endpoint where another Host answers is not passed over: the session is refused, and the refusal names that endpoint as one that did not prove the Control Plane's identity, so the entry is corrected or removed.

## host status and config

`host status` prints the phase of the Host, every Plane and every service, with reasons, and the assurance profile with its added controls and relaxations.
`host config show --effective` prints the configuration the Host runs with, each value with the layer it came from, secrets masked.

```sh
permguard host status [OPTIONS]
permguard host config show [OPTIONS] --effective
```

```sh
permguard --host-endpoint grpcs://host.example:9443 host status -o json
permguard host config show --effective -o yaml
```

## host identity

The Host identity: its id, subject, epoch and fingerprints.

```sh
permguard host identity show [OPTIONS]
permguard host identity verify [OPTIONS] --identifier <IDENTIFIER> <URL>
permguard host identity rotate [OPTIONS] --expected-epoch <EXPECTED_EPOCH>
permguard host identity provision [OPTIONS]
permguard host identity reset plan [OPTIONS] --reason <REASON> --out <FILE>
permguard host identity reset run [OPTIONS]
```

| Command      | What it does                                                                                           |
| ------------ | ------------------------------------------------------------------------------------------------------ |
| `show`       | prints the identity; the witness is printed at provisioning only                                       |
| `verify`     | proves the Control Plane at a Peer API as the identifier named and prints the Host identity it binds   |
| `rotate`     | rotates the identity key to the next epoch: the current key signs the succession                       |
| `provision`  | offline: required before the first start from the `production` profile up; written once                |
| `reset plan` | offline, in an emergency only: every live membership and what the reset does to it, written to `--out` |
| `reset run`  | offline: runs the reset the plan in `--confirm-file` describes, refused when the volume moved since    |

| Flag                          | Meaning                                                                                 |
| ----------------------------- | --------------------------------------------------------------------------------------- |
| `--identifier <IDENTIFIER>`   | `verify`: the Control Plane expected at the address                                     |
| `--fingerprint <FINGERPRINT>` | `verify`: the Host identity's epoch-1 fingerprint expected, refused when another        |
| `--expected-epoch <N>`        | `rotate`: the epoch `show` printed; a rotation from another is refused                  |
| `--suite <SUITE>`             | `provision`: the identity key's suite; `pg-ed25519-sha256-v1` by default                |
| `--if-missing`                | `provision`: provisions only a volume with no identity yet, what an init container runs |
| `--reason <REASON>`           | `reset plan`: why, kept in the plan                                                     |

```sh
permguard host identity show
permguard host identity rotate --expected-epoch 1
permguard host identity verify https://cp.billing.example:5445 --identifier permguard://acme.com/global/eu-west-1/control-plane/billing
permguard host identity provision --volume /var/lib/permguard
permguard host identity provision --if-missing --server-config /etc/permguard/server.yaml
```

`provision` prints the witness to keep outside the volume and give the server as `host.identity.witness`.

## host grants

Commits the Host's one recovery principal, offline, by the SHA-256 fingerprint of its certificate.
That certificate holds the per-Host operations on its own Host API.

```sh
permguard host grants bootstrap [OPTIONS] --fingerprint <FINGERPRINT>
```

| Flag                          | Meaning                                                              |
| ----------------------------- | -------------------------------------------------------------------- |
| `--fingerprint <FINGERPRINT>` | the certificate fingerprint, 64 hex characters, optionally `sha256:` |

```sh
permguard host grants bootstrap --volume /var/lib/permguard --fingerprint sha256:ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12
```

It is written once: a second bootstrap naming the same fingerprint is the first, one naming another is refused.

## host authority trust

Gives, or confirms, the Authority Plane's Host identity a Host trusts: one command.
A Host trusts the first Host identity of the Authority Plane it sees and follows a succession that identity signs; any other is refused, and so are its tokens, until it is confirmed here.
A new installation of the Authority Plane needs it; a `dr` keeps the Host identity and does not.

```sh
permguard host authority trust [OPTIONS] --host <IDENTIFIER> --identity <FINGERPRINT>
```

| Flag                       | Meaning                                                                                         |
| -------------------------- | ----------------------------------------------------------------------------------------------- |
| `--host <IDENTIFIER>`      | the Host whose trust changes: the Host the command reaches must be it                           |
| `--identity <FINGERPRINT>` | the first fingerprint of the Authority Plane's Host identity, as `host identity show` prints it |
| `--reason <REASON>`        | why, kept in the audit                                                                          |
| `--wait <DURATION>`        | under dual control, how long to wait for the approval, 15 minutes unless given                  |

```sh
permguard host authority trust --host permguard://acme.com/global/eu-west-1/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --identity sha256:21fe…
```

Under `identity.admin` on the Host, recorded in its trail.
Without dual control it acts at once.
Under `operations.dual_control` (`regulated`) it records a plan, names it, and waits, at most `--wait` and never past the plan's expiry, until another operator holding `identity.admin` approves it with `host plans approve <plan>`; then the trust takes effect.
Out of time it exits 69, `plan_approvals_missing`, nothing trusted, and the same command run again resumes the same plan.
`host authority trust plan` and `run` are removed, and naming either is refused with the one command.

## host spaces remove

Removes a space of the Host by its plane id, with its files or rows: the only step that removes a space.

```sh
permguard host spaces remove [OPTIONS] --space <PLANE_ID> [--confirm <IDENTIFIER>]
```

| Flag                     | Meaning                                                                 |
| ------------------------ | ----------------------------------------------------------------------- |
| `--space <PLANE_ID>`     | the space removed, by its plane id, as `host attestation show` lists it |
| `--confirm <IDENTIFIER>` | the space's identifier, the confirmation a terminal would ask for       |
| `--volume <DIR>`         | the stopped Host's volume, held under its lock                          |
| `--server-config <FILE>` | on `postgresql-s3`: the backend, held under the Host's lease            |

```sh
permguard host spaces remove --volume /var/lib/permguard --space 0198f2aa-0000-7000-8000-000000000002
permguard host spaces remove --server-config /etc/permguard/config.yml --space 0198f2aa-0000-7000-8000-000000000002 \
  --confirm permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01
```

Offline, every instance of the Host stopped: on `postgresql-s3` it is refused while an instance holds the Host's lease.
The space is confirmed by its identifier, typed at the terminal or given with `--confirm`; without either it is refused.
The removal is a security mutation recorded in the Host's trail, which `restore reconcile` replays.
A space keeps its identifier for life: to change its kind or identifier, remove it, then name the new one in the configuration, and the next start adds it.
A start whose configuration names other spaces than the registry holds is still refused, `spaces_mismatch`.

## host members

Grants and the memberships' lifecycle on the Operations API: a Control Plane's operator grants an identifier prefix, each Data Plane under it joins by itself, and the coordinator approves.
A Data Plane's Host joins at start the Control Plane its `dataPlane.control` names: the session shows the Data Plane's attestation and carries its token, the Control Plane proves its identifier by its attestation and first-contact proof, and the space gets one membership under each grant there that admits it.
There is nothing to run on the member: the join is asked again every minute, so a grant made after the start is joined without a restart.

```sh
permguard host members grants --space <IDENTIFIER> create [OPTIONS] --prefix <PREFIX> --selector <SELECTOR> --tasks <FILE> --approval <APPROVAL>
permguard host members grants --space <IDENTIFIER> list [OPTIONS]
permguard host members grants --space <IDENTIFIER> get [OPTIONS] <ID>
permguard host members grants --space <IDENTIFIER> suspend [OPTIONS] <ID>
permguard host members grants --space <IDENTIFIER> resume [OPTIONS] <ID>
permguard host members grants --space <IDENTIFIER> revoke [OPTIONS] <ID>
permguard host members pending [OPTIONS]
permguard host members approve [OPTIONS] --expected-revision <EXPECTED_REVISION> <ID>
permguard host members reject [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host members record [OPTIONS] --expected-revision <EXPECTED_REVISION> <ID>
permguard host members list [OPTIONS]
permguard host members get [OPTIONS] <ID>
permguard host members sync [OPTIONS] <ID>
permguard host members suspend [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host members resume [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host members fence [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host members revoke plan [OPTIONS] --reason <REASON> --out <FILE> <ID>
permguard host members revoke run [OPTIONS] --confirm-file <FILE> <ID>
permguard host members sessions [OPTIONS] [ID]
permguard host members verify [OPTIONS] <ID>
permguard host members control replace [OPTIONS] --reason <REASON>
permguard host members control release [OPTIONS] --reason <REASON>
```

| Command                              | What it does                                                                                    |
| ------------------------------------ | ----------------------------------------------------------------------------------------------- |
| `grants create`                      | makes a grant: the instances under a prefix may join, inside its selector, with its tasks       |
| `grants list`, `grants get`          | lists the space's grants a page at a time; gets one                                             |
| `grants suspend`, `resume`, `revoke` | stops a grant and everything under it until resumed; ends it for good, its memberships revoked  |
| `pending`                            | lists pending memberships                                                                       |
| `approve`, `reject`                  | approves, and optionally narrows, or rejects a pending membership                               |
| `record`                             | renames a member or changes its groups                                                          |
| `list`, `get`                        | lists memberships, each with the grant it was made under; gets one                              |
| `sync`                               | on the member: fetches the coordinator's manifests, activating an approved membership           |
| `suspend`, `resume`, `fence`         | suspends or resumes a membership; fences it and all its sessions                                |
| `revoke plan`, `revoke run`          | revokes a membership in two steps                                                               |
| `sessions`                           | lists live task sessions, for one member or for all                                             |
| `verify`                             | proves a member now, or schedules its next inbound proof                                        |
| `control replace`                    | on the member: moves to the Control Plane its configuration names now, once its streams shipped |
| `control release`                    | on the member: ends every `control` membership it holds, its coordinator asked                  |

| Flag                               | Meaning                                                                                       |
| ---------------------------------- | --------------------------------------------------------------------------------------------- |
| `--space <IDENTIFIER>`             | every subcommand: the space whose side answers, its token asked for it; required by `grants`  |
| `--prefix <PREFIX>`                | `grants create`: whom it admits, a prefix ending with `/` or one identifier                   |
| `--selector <SELECTOR>`            | `grants create`: what its members may reach, in the native form                               |
| `--tasks <FILE>`                   | `grants create`: a closed JSON array of membership tasks                                      |
| `--approval <APPROVAL>`            | `grants create`: `automatic`, within `--auto-approve-limit`, or `manual`                      |
| `--auto-approve-limit <N>`         | `grants create`: the joins approved at once, shared by every grant under it                   |
| `--max-instances <N>`              | `grants create`: a join beyond it is refused outright                                         |
| `--max-depth <N>`                  | `grants create`: the levels of grants its lineage may hold, 1 by default: no grant of a grant |
| `--expires <EXPIRES>`              | `grants create`: its expiry, RFC 3339; required with `automatic`                              |
| `--min-assurance <PROFILE>`        | `grants create`: the least assurance a member's Host declares, read again at every lease      |
| `--parent <ID>`                    | `grants create`: the grant it is made under, one of yours                                     |
| `--status <STATUS>`                | `grants list`: `active`, `suspended`, `revoked` or `expired`                                  |
| `--name <NAME>`, `--group <GROUP>` | `approve`, `record`: the member's name; a group, repeated for several                         |
| `--narrow <FILE>`                  | `approve`: a closed JSON `NarrowView` file                                                    |
| `--lease-policy <FILE>`            | `approve`: a closed JSON `LeasePolicy` file, the default policy without it                    |
| `--assurance-result <FILE>`        | `approve`: a closed JSON `AssuranceOffer` file                                                |
| `--expected-revision <N>`          | the membership's, or the grant's, revision the operator read                                  |
| `--reason <REASON>`                | the accountable reason for the transition                                                     |
| `--drain-timeout <SECONDS>`        | `control replace`: how long the streams may take to ship, 60 unless given                     |
| `--abandon-unshipped`              | `control replace`: revoke with a stream still behind, its records kept                        |

```sh
SPACE=permguard://acme.com/global/eu-west-1/control-plane/billing
permguard host members grants --space $SPACE create --prefix permguard://acme.com/global/eu-west-1/data-plane/ \
  --selector "plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*" \
  --tasks ship.json --approval automatic --auto-approve-limit 4 --expires 2027-12-31T00:00:00Z
permguard host members pending --space $SPACE
permguard host members approve 0198f2aa-0000-7000-8000-000000000002 --space $SPACE --expected-revision 1
permguard host members revoke plan 0198f2aa-0000-7000-8000-000000000002 --reason retired --out revoke.json
permguard host members revoke run 0198f2aa-0000-7000-8000-000000000002 --confirm-file revoke.json
permguard host members sessions --space permguard://acme.com/global/eu-west-1/control-plane/billing
permguard host members control replace --space permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01 --reason "move to us-east"
```

A grant with no parent lies inside the selector of its maker's own `members.grant`; one made under a parent keeps within it on every dimension: tasks, selector, prefix, expiry, approval, assurance, limits and depth, refused `grant_outside_lineage` otherwise.
What a grant allows is the intersection of its whole lineage, read again at every join, lease and session: a grant suspended, revoked or expired stops every grant and membership under it at its next check.
`host members invite` and `host members join` are removed, and naming either is refused with what replaces it, as `host identity pin` and `--pin-fingerprint` are.

`--space` names the space whose side answers, the coordinator's for its memberships and grants, the member's for `sync` and `control`; its token is asked for it.
Moving a Data Plane to another cluster, the old cluster's administrator revokes the memberships of its identifier with `revoke plan` and `revoke run --space <old Control Plane>`, and confirms with `sessions --space <old Control Plane>` that none of its replicas holds a session there.

A `decisions.ship` or `events.ship` task needs a `max_body_bytes` of at least 374643 bytes, what one batch may take: the largest ring statement it travels with, its envelope and signature, and one record at the 256 KiB its stream allows.
`grants create` and `approve` refuse a smaller one, exit `64`, naming the task, the value and that floor, before anything is signed.

The tasks that mirror policies, ship decisions and events, import events and deliver zone keys are of the `control` kind: a member holds them with one coordinator, under the same Authority Plane, and a join that would add a second is refused `membership_conflict`.
`control replace` waits until every stream has shipped, revokes the coordinator in force and joins the one the configuration names now; one that cannot ship in time is refused `control_not_drained` and changes nothing.

On a member, `list` and `get` show each task of a live membership in `task_leases`, as the last lease this Host kept for it stands, with `lease_expires_at` and `grace_until`.
A task is `unleased` until a session leases it, `live` while its lease runs, `grace` once the lease expired and until the offline grace the coordinator signed (`offline_grace_seconds`) ends, then `offline`.
What an `offline` `policy.mirror` task mirrors is not served, and `host status` names every required task that is `offline` under `degraded` until a session leases it again.

The Host reports `join` degraded while a Data Plane it runs holds no membership at the Control Plane it follows, naming why.
A join that fails on a certificate logs `host.join_retry` with a `hint` naming the side whose certificate was refused and what to renew.

## host keys

The Host's key rings: their keys, epochs and bindings, rotation, revocation and the verification bundle.

```sh
permguard host keys list [OPTIONS]
permguard host keys show [OPTIONS] <RING>
permguard host keys rotate [OPTIONS] --expected-epoch <EXPECTED_EPOCH> <RING>
permguard host keys revoke plan [OPTIONS] --reason <REASON> --out <FILE> <RING> <KID>
permguard host keys revoke run [OPTIONS] --confirm-file <FILE> <RING>
permguard host keys bundle export [OPTIONS] --resource <RESOURCE> --out <FILE>
```

| Command         | What it does                                                                                         |
| --------------- | ---------------------------------------------------------------------------------------------------- |
| `list`          | lists the key rings the Host composes, with their epochs and key counts                              |
| `show`          | prints one ring's public keys, epoch and binding, and beside them where each key stands              |
| `rotate`        | rotates a ring: its next key is prepublished, then activated                                         |
| `revoke plan`   | plans a key's revocation, a terminal compromise transition, and writes its private confirmation file |
| `revoke run`    | runs a planned key revocation                                                                        |
| `bundle export` | writes a resource's signed verification bundle, every page at one frontier, to a new owner-only file |

| Flag                         | Meaning                                                          |
| ---------------------------- | ---------------------------------------------------------------- |
| `--expected-epoch <N>`       | the ring's epoch the operator read; a ring that moved is refused |
| `--reason <REASON>`          | `revoke plan`: why the key is revoked                            |
| `--compromised-at <INSTANT>` | `revoke plan`: since when the key is held compromised, RFC 3339  |
| `--resource <RESOURCE>`      | `bundle export`: the resource, in the Host API's grammar         |

```sh
permguard host keys list
permguard host keys show host.operations
permguard host keys rotate host.operations --expected-epoch 3
permguard host keys revoke plan 0198f2aa-0000-7000-8000-000000000002.data.attest 9f2c… --reason compromise --compromised-at 2026-10-01T00:00:00Z --out revoke.json
permguard host keys bundle export --resource plane/control/tenant/application/profile/native/zone/z1 --out bundle.json
```

The bundle is the shape `ledgers import --bundle` and `backup verify --bundle` read.

A Host ring's token is asked for `--host`, a space's set's for that space, `--space <IDENTIFIER>`.

`show` prints the published set as a peer reads it, its `keys` carrying no state, and beside it `states`, read under `keys.read`.
`states` lists each key `prepublished`, `active`, `retired-public` or `revoked` with when it changed, and for a prepublished key `due_at`, when it falls due to take over; archived keys are counted.
A prepublished key takes over once `due_at` passes, and each space registers it again at the coordinators it registers at, as the next registration in its chain.
A caller without `keys.read` gets the published set alone, `states` `null`, and a warning.

## host audit

The Host's audit trails: records, signed checkpoints and fixed-frontier exports.

```sh
permguard host audit query [OPTIONS] --class <CLASS> --resource <RESOURCE>
permguard host audit checkpoints [OPTIONS] --class <CLASS> --resource <RESOURCE>
permguard host audit export [OPTIONS] --class <CLASS> --resource <RESOURCE> --out <FILE>
permguard host audit copy [OPTIONS] --out <DIRECTORY>
```

| Command       | What it does                                                                                               |
| ------------- | ---------------------------------------------------------------------------------------------------------- |
| `query`       | prints one page of a trail's records, its gaps and the cursor of the next page                             |
| `checkpoints` | prints a trail's signed checkpoints and the keys that cover them                                           |
| `export`      | writes a trail's export, every page at one frontier with its verification metadata, to a new file          |
| `copy`        | offline: copies the trails a stopped server keeps in PostgreSQL and S3, and their keys, to a new directory |

| Flag                    | Meaning                                                                     |
| ----------------------- | --------------------------------------------------------------------------- |
| `--class <CLASS>`       | the trail's class: `security`, `operations` or `access`                     |
| `--resource <RESOURCE>` | the trail's resource, in the Host API's grammar, such as `host`             |
| `--from`, `--to`        | `query`: the earliest and latest record time, RFC 3339, inclusive           |
| `--cursor`, `--limit`   | `query`: where the page starts; how many records, 1 to 1000                 |
| `--period <YYYY-MM-DD>` | `checkpoints`: one UTC day; every day when left out                         |
| `--frontier <N>`        | `export`: the sequence the export stops before; the trail's next by default |

```sh
permguard host audit query --class security --resource host
permguard host audit checkpoints --class security --resource host --period 2026-10-01 -o json
permguard host audit export --class security --resource host --out audit.json
permguard host audit copy --server-config /etc/permguard/server.yaml --out ./audit-copy
```

`copy` is for a server with no volume: `permguard-control-plane audit verify --directory ./audit-copy/trails --keys ./audit-copy/host.operations.keys.json` then verifies the copy.
The keys come from the database too, so an independent verification takes them from an export kept apart.

## host streams

The streams the Host produces and consumes, read through the Host listener.

```sh
permguard host streams list [OPTIONS]
permguard host streams frontier [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host streams signers [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host streams runs [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host streams subscriptions [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host streams gaps [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host streams anchors [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
```

| Command         | What it prints                                                                           |
| --------------- | ---------------------------------------------------------------------------------------- |
| `list`          | the declared streams, each resource's state and the retention class                      |
| `frontier`      | the producer's and the consumers' frontiers of one stream                                |
| `signers`       | the key spans each run of one stream is signed under                                     |
| `runs`          | each run, open or ended, how far it was sealed and acknowledged, and what it still holds |
| `subscriptions` | who one stream is shipped to and how far each subscription acknowledged                  |
| `gaps`          | the durable gaps: each run whose prefix retention deleted                                |
| `anchors`       | the retained prefix anchors of one stream                                                |

`<PLANE>` and `<STREAM_TYPE>` are named as `host streams list` names them, and `--resource` is in the Host API's grammar, such as `plane/data/tenant/<tenant>/profile/native/zone/<zone>/ledger/<ledger>`.

```sh
permguard host streams list
permguard host streams frontier data decisions --resource plane/data/tenant/application/profile/native/zone/z1/ledger/l1
permguard host streams gaps data events --resource plane/data/tenant/application/profile/native/zone/z1/ledger/l1 -o json
```

## host plans

The plan receipts of two-step changes, and the countersignature dual control requires.

```sh
permguard host plans list [OPTIONS]
permguard host plans approve [OPTIONS] <PLAN_ID>
```

| Flag                | Meaning                                                        |
| ------------------- | -------------------------------------------------------------- |
| `--status <STATUS>` | `list`: only plans `pending`, `ready`, `consumed` or `expired` |

```sh
permguard host plans list --status pending -o json
permguard host plans approve 0123456789abcdef0123456789abcdef
```

`list` shows the plans whose operation the caller may do, with their approvals.

## host backup

Application-consistent backups through the Host listener.

```sh
permguard host backup prepare [OPTIONS] --token-out <FILE>
permguard host backup finalize [OPTIONS] --backup-token-file <FILE> --snapshot-id <SNAPSHOT_ID>
permguard host backup abort [OPTIONS] --backup-token-file <FILE>
permguard host backup list [OPTIONS]
```

| Command    | What it does                                                                                                    |
| ---------- | --------------------------------------------------------------------------------------------------------------- |
| `prepare`  | mutations stop, the state is inventoried, the signed manifest printed, the snapshot token written to a new file |
| `finalize` | records the storage driver's snapshot of a prepared backup, and resumes mutations                               |
| `abort`    | aborts a prepared backup, and resumes mutations                                                                 |
| `list`     | lists the backups this Host knows, each with its manifest                                                       |

```sh
permguard host backup prepare --token-out backup.token
permguard host backup finalize --backup-token-file backup.token --snapshot-id snap-2026-10-25
```

`--backup-token-file` is the file `prepare` wrote, not `--token-file`, the bearer the command line authenticates with.

A prepared backup never holds a credential's cut-off: revoking a token, deleting an access key, suspending or deleting an account and changing its scopes still apply.
One that does makes `finalize` refuse the backup and abort it, since its snapshot may not hold the cut-off: prepare it again.

## host holds

Legal and incident holds that keep a ledger, or every ledger of a zone, from garbage collection, or a batch the Audit Plane quarantined past its retention; offline, on a stopped server's volume.

```sh
permguard host holds add [OPTIONS] --resource <RESOURCE> --owner <OWNER> --reason <REASON> <--expires-at <INSTANT>|--review-at <INSTANT>>
permguard host holds list [OPTIONS]
permguard host holds release [OPTIONS] <ID>
permguard host holds verify [OPTIONS]
```

| Flag                     | Meaning                                                                                                                                                                                                                                                                |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--resource <RESOURCE>`  | `plane/control/tenant/<tenant>/profile/native/zone/<id>/ledger/<id>`, or `plane/control/tenant/<tenant>/profile/native/zone/<id>` for a whole zone, or `plane/audit/quarantine/<host_id>/sha256:<hex>` for a quarantined batch, as `permguard audit hosts` prints them |
| `--owner <OWNER>`        | who answers for the hold                                                                                                                                                                                                                                               |
| `--reason <REASON>`      | why the hold is taken                                                                                                                                                                                                                                                  |
| `--expires-at <INSTANT>` | when the hold stops keeping, RFC 3339                                                                                                                                                                                                                                  |
| `--review-at <INSTANT>`  | when the hold is due for review, RFC 3339; it keeps past it                                                                                                                                                                                                            |

```sh
permguard host holds add --volume ./volume --resource plane/control/tenant/application/profile/native/zone/01a0…/ledger/01a1… --owner legal@acme --reason "litigation 2026-17" --review-at 2027-01-01T00:00:00Z
permguard host holds list --volume ./volume
```

`list` shows each hold as `active`, `review_due` or `expired`; `release` returns what it kept to the garbage collection's rules.
A hold removed or changed outside `add` and `release`, as its index and the security trail recorded it, makes `list` refuse naming it, exit `65`, and the garbage collection keep everything; `verify` names every such hold and exits `2`.

## backup verify

Checks a snapshot at `--volume`, or the database and the bucket a stopped Server's `--server-config` names, restored from a snapshot, against its signed manifest, offline.

```sh
permguard backup verify [OPTIONS] --manifest <FILE> --bundle <FILE> --pin <PIN>
```

| Flag                | Meaning                                                                                                           |
| ------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `--manifest <FILE>` | the snapshot's manifest: its COSE_Sign1 bytes, or their base64url text as `host backup prepare` prints them       |
| `--bundle <FILE>`   | the Host's verification bundle, as `host keys bundle export --resource host` writes it, kept outside the snapshot |
| `--pin <PIN>`       | the Host identity's fingerprint the operator pinned                                                               |

```sh
permguard backup verify --volume /mnt/snapshot --manifest manifest.cose --bundle bundle.json --pin sha256:ab12…
permguard backup verify --server-config restored.yml --manifest manifest.txt --bundle bundle.json --pin sha256:ab12…
```

It reports `consistent` when every file, row and object is the one the manifest binds, and `crash_consistent`, exit 2, when any differs.

## restore

Restores a Server Host's volume from a snapshot, offline, or the database and the bucket of a Server that keeps its state in PostgreSQL and S3.

```sh
permguard restore plan [OPTIONS] --mode <MODE> --reason <REASON> --out <FILE>
permguard restore run [OPTIONS] --mode <MODE>
```

| Mode       | What it does                                                                                                        |
| ---------- | ------------------------------------------------------------------------------------------------------------------- |
| `dr`       | keeps the Host and every space and starts a new incarnation; its Authority and Control Planes serve once reconciled |
| `forensic` | is never served: no space serves                                                                                    |
| `clone`    | makes a new Host, which starts none of the snapshot's spaces                                                        |

```sh
permguard restore plan --volume /var/lib/permguard --mode dr --reason "region lost" --out restore.plan
permguard restore run --volume /var/lib/permguard --mode dr --confirm-file restore.plan
```

`plan` proves the fence, scans the volume, every space under `spaces/` and each space's `tenants/` directories, lists the spaces the Host holds and opens its keys; `run` is refused when the volume or its claim moved since, or when its `--mode` is not the plan's.
A server started on the volume after the plan, or an offline command that opened its identity, moves it: raise the claim again with `volume claim` and plan again.
A `dr` restore revokes every key of `authority.tokens`: the Host lost may have issued tokens, or revoked some, after the snapshot, so every access token issued before the restore is refused and clients obtain new ones with their access keys.
It also retires the Authority Plane's status lists, so no list entry is drawn twice, and leaves the Authority and Control Planes not ready, answering `restore_not_reconciled`, until `restore reconcile` has applied the security mutations past the snapshot.
A `clone` restore removes the snapshot's spaces from the Host's registry and its volume: the new Host's Planes start in new spaces.

On PostgreSQL and S3, `--server-config` names the restored database and bucket, and no `--volume` is given.
The fence is the Host's lease: `plan` takes it, refused while an instance holds it, and keeps it until the run, for at most the plan's ten minutes.
`run` is refused when an instance held the lease or started since the plan: stop every instance and plan again.
A `dr` restore rolls no producer run over there, since a Data Plane keeps its runs on its own volume.
A `clone` restore removes every row of the snapshot's spaces and their objects in the bucket.

## migrate

Migrates a stopped server's volume to the current layout, offline, one subsystem at a time.

```sh
permguard migrate plan [OPTIONS] --subsystem <SUBSYSTEM> --backup <BACKUP> --out <FILE>
permguard migrate run [OPTIONS]
permguard migrate status [OPTIONS]
permguard migrate rollback [OPTIONS] --subsystem <SUBSYSTEM>
permguard migrate import [OPTIONS]
```

| Command    | What it does                                                                                   |
| ---------- | ---------------------------------------------------------------------------------------------- |
| `plan`     | plans one subsystem's migration with the external backup taken before it                       |
| `run`      | runs the migration the plan in `--confirm-file` describes                                      |
| `status`   | lists every subsystem on the volume: its version, generation and where its migration stands    |
| `rollback` | returns a committed migration to its old generation, when the new one is as the commit left it |
| `import`   | moves a stopped server's volume into the PostgreSQL and S3 backend its `--server-config` names |

| Flag                      | Meaning                                                                                                                          |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `--subsystem <SUBSYSTEM>` | `plan`: `keys` or `audit`; `decisions` and `events` are refused, their stores are gone; `rollback`: as `migrate status` names it |
| `--backup <BACKUP>`       | the external backup taken before the migration, as the operator names it                                                         |
| `--legacy <LOCATION>`     | where legacy data moved: `<ring>=<directory>` for `keys`, repeated; a directory for `audit`                                      |

```sh
permguard migrate status --volume /var/lib/permguard
permguard migrate plan --volume /var/lib/permguard --subsystem audit --backup snap-2026-10-25 --out migrate.plan
permguard migrate run --volume /var/lib/permguard --confirm-file migrate.plan
permguard migrate import --volume /var/lib/permguard --server-config /etc/permguard/server.yaml
```

The server that imported starts on the backend as the same Host: its identity, keys, memberships, catalog and ledgers come with it.

## gc

Runs the Control Plane's object sweep on demand, through the Host listener: what no ref, transfer, hold or grace keeps.

```sh
permguard gc objects plan [OPTIONS] --out <FILE>
permguard gc objects run [OPTIONS] --confirm-file <FILE>
```

| Flag                   | Meaning                                                                    |
| ---------------------- | -------------------------------------------------------------------------- |
| `--space <IDENTIFIER>` | the Control Plane's space collected, its token asked for it                |
| `--tenant <TENANT>`    | `plan`: the tenant of `--zone`, `application` when left out, or a UUID     |
| `--zone <ZONE>`        | `plan`: only this zone, by id                                              |
| `--ledger <LEDGER>`    | `plan`: only this ledger of the zone, by id                                |

```sh
permguard gc --space permguard://acme.com/global/eu-west-1/control-plane/billing objects plan --zone 0198f3bb-0000-7000-8000-000000000002 --out gc.plan
permguard gc objects run --confirm-file gc.plan
```

`plan` changes nothing and prints the candidates, their bytes, and what is kept and why.
`run` is bounded, serialized with the background pass, and audited even when it removes nothing; it prints what was removed and kept, and the receipt.

`gc tenant` deletes a tenant's data on the Control Plane, the last step of deleting a tenant, under `gc.manage` on `plane/control/tenant/<tenant>/*`.

```sh
permguard gc tenant plan --tenant <TENANT> --out <FILE>
permguard gc tenant run --confirm-file <FILE>
```

```sh
permguard gc tenant plan --space permguard://acme.com/global/eu-west-1/control-plane/billing --tenant 0198f2aa-0000-7000-8000-000000000077 --out tenant.plan
permguard gc tenant run --space permguard://acme.com/global/eu-west-1/control-plane/billing --confirm-file tenant.plan
```

Both are refused `deletion_incomplete` unless the tenant is fenced `deleting`, its fence is in force, every participant replica is cleaned or excluded (`tenants fence status`), and the tenant holds no zone and no hold.
The fixed tenants `administration` and `application` are never deleted.

Toward the Authority Plane's space, `--space <authority-plane>` on both, under `gc.manage` on `plane/authority/tenant/<tenant>`, the same commands revoke every token of the tenant and delete its service accounts.
They are refused `deletion_incomplete` while a rights entry still names the tenant, so they run last, once its grants and memberships are revoked and the member scopes that name it removed.

```sh
permguard gc tenant plan --tenant 0198f2aa-0000-7000-8000-000000000077 --space permguard://acme.com/global/eu-west-1/authority-plane --out credentials.plan
permguard gc tenant run --space permguard://acme.com/global/eu-west-1/authority-plane --confirm-file credentials.plan
```
`run` checks every condition again in the catalog's own transaction, leaves the tenant's tombstone, a security mutation that keeps the fence's last generation and every participant's record and refuses every zone created under the tenant from then (`tenant_deleted`), then removes what its deleted zones left and the runs it received.

## reclaim

Reclaims the storage of Data Plane replicas removed from a group, once each is drained: one pass, on Kubernetes.

```sh
permguard reclaim [--space <IDENTIFIER>] run [OPTIONS] --selector <SELECTOR> --job-template <FILE>
```

| Flag                       | Meaning                                                                                 |
| -------------------------- | --------------------------------------------------------------------------------------- |
| `--space <IDENTIFIER>`     | the coordinator's space, the Control Plane the group follows: the token is asked for it |
| `--selector <SELECTOR>`    | the label selector of the group's workloads and their claims                            |
| `--job-template <FILE>`    | the drain Job manifest, JSON, with `__CLAIM__`, `__JOB__` and `__ORDINAL__` to fill in  |
| `--namespace <NAMESPACE>`  | the namespace; the ServiceAccount's own when absent                                     |
| `--kube-api <URL>`         | the Kubernetes API, when not the cluster this runs in                                   |
| `--kube-token-file <FILE>` | the bearer token for `--kube-api`                                                       |
| `--kube-ca <FILE>`         | the CA `--kube-api` is verified against                                                 |

```sh
permguard --host-endpoint https://pg-permguard-control-plane-host:5444 \
  --tls-cert-file reclaim.crt --tls-key-file reclaim.key \
  reclaim --space permguard://acme.com/global/eu-west-1/control-plane/main run \
  --selector app.kubernetes.io/instance=pg,app.kubernetes.io/component=data-plane,permguard.com/group=billing \
  --job-template /etc/permguard-reclaim/job.json
```

The controller is an automated operator: a service account of `administration` proved by its certificate, never an access key.
Its rights entry names `membership.read` and `members.revoke` on the groups it drains, and `streams.read` on their Data Plane selector, toward the Control Plane they follow.

Each removed replica's storage is drained first, and deleted only on proof.

<nav class="pgx-pager pgx-pager--previous-only" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./authority"><span>Previous</span><strong><b aria-hidden="true">←</b> Authority</strong></a>
</nav>
