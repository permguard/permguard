---
pageClass: pg-page-concepts
title: Server Operations
description: Discover and inspect the Planes, read the Platform, Audit and Inventory Planes, operate a Server Host through its Operations API, fence a tenant, and restore, reconcile, migrate and verify a stopped Server's volume with the permguard CLI.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>Run and repair the Servers.</h1>
  <p>Find the Planes, read the partition's shared Planes, operate a Server Host through its Operations API, and work on a stopped Server's volume offline.</p>
</div>

These are the operator's commands.
`discover` and `inspect` find out what is running; `platform`, `audit` and `inventory` read the partition's shared Planes, the ones the Platform Plane names.
The `host` family works on a Server Host through its Operations API at `--host-endpoint`, or offline on its volume at `--volume`; `tenants fence` fences a tenant on a Control Plane.
`migrate` works only on a stopped Server's volume, `backup verify` and `restore` on its volume or on its database and bucket, and `gc` and `reclaim` free storage through the Operations API.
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

Every link is followed over HTTP or HTTPS, or over gRPC for a Plane served over gRPC alone, under the same TLS flags as `inspect`, and no token is ever sent.
The credential, `--credential-cert` and `--credential-key` or `PERMGUARD_CREDENTIAL_CERT` and `PERMGUARD_CREDENTIAL_KEY`, is shown to every listener that asks for a client certificate, `client_auth: credential`, whichever host a document names it on.
A Plane or an interface whose listener asks for a client certificate, when none is given, answered: it is reported as asking for one, `asks_client_certificate`, never as unreachable.

`discover` exits 0 when every link was read, 64 when the address is not one it walks or a listener asks for a client certificate and none is given, and 69 when a link did not answer.

## inspect

Reports what each Permguard Plane is, and whether it is willing to be sent work.
It asks each Plane the CLI is configured with, by its identifier and the address it resolves to: the Platform Plane first, then the Control Plane and the Data Plane.
For each it reports the identifier it proves: its certificate's URI SAN over TLS, and for a Control Plane its first-contact proof too; one that proves another identifier is refused, `identity_mismatch`, and one reached in the clear is reported unproved.

```sh
permguard inspect [OPTIONS]
```

| Flag                  | Meaning                                        |
| --------------------- | ---------------------------------------------- |
| `--timeout <SECONDS>` | how long to wait for one request; 5 by default |

```sh
permguard inspect
```

The credential is shown to every Plane whose listener asks for a client certificate; one that asks and is shown none answered, and is reported `refused`, `tls_client_certificate_required`.

`inspect` exits 0 when every Plane is ready, 2 when a Plane answered and is not ready, 64 when one refused this client or proved another identifier, and 69 when none answered.

## platform

Reads the Platform Plane's document: the Authority, Audit and Inventory Plane the partition uses, each with its identifier and address.
Every Host and every client starts there; the document is served without a token, and the Platform Plane proves its identifier, `…/platform-plane`, by its credential.

```sh
permguard platform show [OPTIONS]
```

```sh
permguard --platform-endpoint https://platform.acme.com:11443 --platform-anchor ca.pem platform show -o json
```

A captured answer, from an all-in-one whose ports were moved:

```json
{
  "audit": {
    "history": [],
    "identifier": "permguard://cluster.local/global/local-region/platform/audit-plane/default",
    "peer": "https://audit-plane.localhost:25445",
    "url": "https://audit-plane.localhost:29443"
  },
  "authority": {
    "identifier": "permguard://cluster.local/global/local-region/platform/authority-plane",
    "issuer": "https://localhost:28443",
    "url": "https://localhost:28443"
  },
  "digest": "sha256:3de92e7e6f590fda65005534b4d1fc6144c5ff6cb2b40f746d773c9569e2d24d",
  "inventory": {
    "history": [],
    "identifier": "permguard://cluster.local/global/local-region/platform/inventory-plane/default",
    "peer": "https://inventory-plane.localhost:25445",
    "url": "https://inventory-plane.localhost:30543"
  },
  "org": "cluster.local",
  "partition": "global",
  "platform": "permguard://cluster.local/global/local-region/platform/platform-plane",
  "version": 1
}
```

`url` is where readers reach a Plane, `peer` where Hosts ship and report, and `history` the Audit or Inventory Planes that came before, read only.

## audit

Reads the partition's Audit Plane, the one the Platform Plane names: a tenant's trails, the records in them, and each Host's liveness.
Every read asks `audit.read`, toward `…/platform/audit-plane/<name>` (`default` as shipped): on `plane/audit/tenant/<tenant>/*` for one tenant's trails, on `plane/audit/*` for `audit hosts`.

```sh
permguard audit trails [OPTIONS]
permguard audit records [OPTIONS] --trail <TRAIL>
permguard audit export [OPTIONS] --trail <TRAIL> --out <OUT>
permguard audit query [OPTIONS]
permguard audit hosts [OPTIONS] [HOST_ID]
```

| Command   | What it answers                                                                                                                           |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `trails`  | the tenant's trails: Host, space, class, resource, digest, last sequence and checkpoint                                                   |
| `records` | one page of a trail, in order                                                                                                             |
| `export`  | the whole trail with its checkpoints, which verifies on its own, written to a new file                                                    |
| `query`   | the records of every trail of the tenant that match, by time, then trail and sequence                                                     |
| `hosts`   | each Host that ships here, or one: its trails, last contact, state (`live`, `stale`, `dead`), gaps and forks, and what is missing of them |

| Flag                        | Meaning                                                                                                                                         |
| --------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `--tenant <TENANT>`         | `platform` when left out, or an Account ID; under `platform`, the platform's own records too where the caller's permission covers `plane/audit` |
| `--trail <TRAIL>`           | `records`, `export`: the trail's digest, as `audit trails` gives it                                                                             |
| `--zone <ZONE>`             | `records`, `query`: only the records that name this zone, by id: a view that does not verify alone                                              |
| `--host <HOST>`             | `query`: only the trails of this Host                                                                                                           |
| `--space <SPACE>`           | `query`: only the trails this space wrote, by its plane id                                                                                      |
| `--class <CLASS>`           | `query`: `security`, `operations` or `access`                                                                                                   |
| `--from`, `--to`            | `records`, `query`: the earliest and latest record time, seconds since the epoch, inclusive                                                     |
| `--cursor`, `--limit`       | `records`, `query`: where the page starts; records a page carries, 1 to 1000, 100 by default                                                    |
| `--page-token <PAGE_TOKEN>` | `trails`, `hosts`: the page after the one that answered this token                                                                              |

```sh
permguard audit trails
permguard audit query --zone 0198f2aa-0000-7000-8000-000000000010 --from 1797096425
permguard audit export --tenant platform --trail sha256:0123…cdef --out host-trail.json
permguard audit hosts 01a26437-4af8-7cdf-a862-9ef8d58f9abf
```

A tenant's trails are read whole, with their seals, so what a reader gets verifies; a query across trails is a view, and each record it returns names its trail and sequence, which that trail's `export` verifies.
A Host's own trails, and a Plane's that touched no tenant, are `platform`'s, read only by a caller whose permission covers `plane/audit` itself, such as `auditor@plane/audit/*`; a principal of type `application` never reads them.

`audit hosts` shows what is missing of a Host's trails in these members of `-o json`:

| Member           | What it lists                                                                                                                                         |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `gaps`, `forks`  | the batches refused and kept in the quarantine, the first of each gap or fork: records before them are missing, or differ                             |
| `behind`         | each trail the Host stated further than it is kept, or ending in another record than the one kept there; `unreadable` when the Host could not read it |
| `audit_rollback` | each trail the Host reported this Audit Plane keeping less of than it acknowledged                                                                    |
| `stated`         | when the Host last stated the trails of each of its spaces; a space it never stated is not listed                                                     |

A gap names the last record the Host sent past it, `through_seq` and `through_record`: what is kept later covers the gap once it holds that very record.
What a Host stated of a trail stands until a later heartbeat states that trail again: a heartbeat that leaves a trail out takes nothing back.
After a restore, what it stated of a space before is replaced whole by the first heartbeat that states the space again, once it is reconciled or its risk accepted.

## inventory

Reads the partition's Inventory Plane, the one the Platform Plane names: what every Host reports it runs.
Every read asks `inventory.read`, a platform operation, toward `…/platform/inventory-plane/<name>` (`default` as shipped): on `plane/inventory/*`, or on `plane/inventory/tenant/<tenant>/*` for one tenant.
The Inventory is advisory: no authorization reads it.

```sh
permguard inventory show [OPTIONS]
permguard inventory host [OPTIONS] <HOST_ID>
```

| Command                            | What it answers                                                                                  |
| ---------------------------------- | ------------------------------------------------------------------------------------------------ |
| `inventory show`                   | the partition by region, cluster, Host and space; `--region` keeps one region                    |
| `inventory show --tenant <TENANT>` | the Control and Data Planes that hold or serve the tenant's zones, their Hosts, and its usage    |
| `inventory host`                   | one Host's last report, its endpoints, its last contact and its state: `live`, `stale` or `dead` |

```sh
permguard inventory show --region eu-west-1
permguard inventory show --tenant platform -o json
permguard inventory host 01a26437-4af8-7cdf-a862-9ef8d58f9abf
```

## host

Works on a Server Host: its identity, keys, members, audit, streams and plans, and offline its volume.
Most subcommands reach the Host's Operations API at `--host-endpoint`; the ones marked volume work offline, on a stopped Server's volume named by `--volume`, or on its database and bucket named by `--server-config`.

| Subcommand                             | Reaches        | Token for | What it governs                                                    |
| -------------------------------------- | -------------- | --------- | ------------------------------------------------------------------ |
| `host status`, `host config`           | Operations API | `--host`  | the phase of the Host, every Plane and service; its configuration  |
| `host identity show` `verify` `rotate` | Operations API | `--host`  | the Host identity and its key                                      |
| `host identity provision` `reset`      | volume         |           | provisioning and emergency reset                                   |
| `host grants bootstrap`                | volume         |           | the Host's one recovery principal                                  |
| `host members`                         | Operations API | either    | grants, and the memberships' approval and lifecycle                |
| `host members control`                 | Operations API | `--host`  | the Control Plane a member follows, replaced or released           |
| `host keys`                            | Operations API | either    | key rings, rotation, revocation and the verification bundle        |
| `host audit`                           | Operations API | `--space` | audit trails, signed checkpoints and exports                       |
| `host audit copy`                      | configuration  |           | the trails a stopped server keeps in PostgreSQL and S3, copied     |
| `host streams`                         | Operations API | `--space` | the streams the Host produces and consumes                         |
| `host imports`                         | Operations API | either    | the gaps of the history a Data Plane imports                       |
| `host plans`                           | Operations API | `--host`  | plan receipts and the countersignature dual control requires       |
| `host backup`                          | Operations API | `--host`  | application-consistent backups                                     |
| `host holds`                           | volume         |           | legal and incident holds that keep ledgers from garbage collection |
| `host authority trust`                 | Operations API | `--host`  | the Authority Plane's Host identity this Host trusts               |
| `host credential show`                 | Operations API | `--host`  | each space's credential                                            |
| `host spaces remove`                   | volume         |           | a space removed, every instance of the Host stopped                |

Each section below names the operation its commands ask, on the Host or on the space the token is for.

Every `host` subcommand also takes `--server-config <FILE>`: the server's configuration file, read with the environment as the server reads them, which says where the volume's keys are kept and how they are opened.
Without it they are the `development` custody's plaintext files.

A call through the Operations API carries a token for what it is about, named by an option of `host` given anywhere after it, one at most but for `members control replace`:

| Option                 | Names                                                                             | Taken by                                                                                                                      |
| ---------------------- | --------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `--host <IDENTIFIER>`  | the Host itself, `permguard://<org>/<partition>/<region>/platform/host/<host_id>` | `identity`, `keys`, `streams list`, `config`, `status`, `plans`, `backup`, `authority trust`, `credential`, `members control` |
| `--space <IDENTIFIER>` | a space, by its Plane's identifier                                                | `members` but `control`, `streams` but `list`, `audit`, `keys` but `list`                                                     |
| either                 | the space that coordinates a membership, or the Host of its member                | `members list`, `pending`, `get`, `sync`, `sessions`, `verify`, `revoke`                                                      |
| either                 | the Data Plane that imports, or the Host that runs it                             | `imports`                                                                                                                     |

The token is asked for that destination, and the operation is asked there; with neither, the Host's own material is used, the configured certificate of its recovery principal or a token file.
A credential that obtains its tokens, an SVID or a JWT, has no destination to ask one for there, and is refused before anything is sent, naming `--host` and `--space`.
`keys list` and `streams list` list everything the Host keeps, its own: `--host`.
Any other command about a space refuses `--host`, one about the Host refuses `--space`, and the offline subcommands refuse both; `members control replace` takes the two, its token the Host's; `host spaces remove` alone takes `--space` as a plane id.

## Plan, then run

What cannot be undone happens in two steps.

<div class="pgx-cli-steps" role="img" aria-label="A destructive operation in two steps: plan writes what would change to a new owner-only file and changes nothing; where dual control requires it, a second principal approves the plan with host plans approve; run then carries out exactly that plan from its confirm file.">
  <article><b>01</b><strong>Plan</strong><span><code>… plan --out &lt;file&gt;</code>: nothing changes</span></article>
  <article class="pgx-cli-steps__warm"><b>02</b><strong>Approve</strong><span><code>host plans approve</code> where dual control requires it</span></article>
  <article class="pgx-cli-steps__accent"><b>03</b><strong>Run</strong><span><code>… run --confirm-file &lt;file&gt;</code></span></article>
</div>

`host identity reset`, `host members revoke`, `host keys revoke`, `restore`, `gc objects` and `gc tenant` work this way.
The plan is written to a new file only its owner reads, and `restore` and `host identity reset` refuse a run when the volume moved since its plan.
A principal never approves its own plan.

## PostgreSQL and S3

A Control Plane, with the Authority Plane beside it, can keep its state in a PostgreSQL database and an S3 bucket instead of a volume: `storage.backend: postgresql-s3` in its configuration, or `PERMGUARD_STORAGE_BACKEND`.
Several instances then serve behind one address, and any of them answers any request.
A Data Plane keeps its own volume, as always.

The database is PostgreSQL 13 or later: an older server is refused when a connection opens, with its version in the refusal.
From PostgreSQL 14 on, the server also notices that an instance was lost while one of its statements waits; 13 notices it once the statement has ended.
A pooler that shares one connection between transactions, as PgBouncer does in its transaction mode, is not supported: an instance sets what it needs on a connection when it opens it, holds locks across transactions and listens for changes, and all three belong to one session.
Connect the instances to the server itself.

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
| `storage.postgresql.schema`       | `PERMGUARD_STORAGE_POSTGRESQL_SCHEMA`       | the schema of the tables, which must exist; else the one the database gives the role |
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

A start checks the tables of the Host and of the Planes the server runs, and of no other its binary carries.
With a Control Plane come those of the memberships and of the streams, which no other Plane keeps here.
Those are the Planes `runtime.planes` names, every one the binary carries when it is left out; an Authority, Audit or Inventory Plane given no listener, or whose listeners are all `enabled: false`, is dormant and has no tables.
Under the `development` profile it creates and upgrades them, one instance at a time; under any other it refuses tables behind the build, and an operator brings them up to date with `permguard database migrate`.
A database whose tables are newer than the server refuses the start and is not changed.

An instance is ready only while the database and the bucket answer.
While either does not, it makes no change and issues no token, and a Data Plane goes on deciding with what it holds.

The commands that work on a stopped server take its configuration, `--server-config <FILE>`, in place of `--volume`:

| Task                                     | Command                                                                             |
| ---------------------------------------- | ----------------------------------------------------------------------------------- |
| make the identity before the first start | `host identity provision --if-missing`: once in the database, for every instance    |
| commit the recovery principal            | `host grants bootstrap --fingerprint <FINGERPRINT>`                                 |
| move a volume into the backend           | `migrate import`, the server stopped                                                |
| bring the tables to this build's         | `database status`, `database plan`, then `database migrate --backup <NAME>`         |
| verify the audit trails apart            | `host audit copy --out <DIRECTORY>`, then the server's `audit verify` on the copy   |
| rotate an evidence store's cursor root   | `evidence rotate-cursor-root --store decisions` or `events`, every instance stopped |
| restore the database and the bucket      | `restore plan` and `restore run`, every instance stopped                            |
| verify a restored database and bucket    | `backup verify --manifest <FILE> --bundle <FILE> --pin <PIN>`                       |

The configuration names the Planes its server runs in `runtime.planes`, as every shipped one that can use this backend does: a command that does not find it there is refused, exit `64`, before it connects.
It works on the tables of those Planes alone.
A name in `runtime.planes` that the command line does not know, a Plane of another product or one misspelt, is in a warning and in `planes_not_known` of the JSON answer, and refuses nothing.
A restore and a reconcile cover every space of the Host, so they are refused while the database keeps a space of a Plane the configuration does not serve.
They are refused before any table is made; only where the Host's own tables are not at this build's yet, and `storage.postgresql.migrations` is `auto`, are those and the tables of the Planes served brought to it first.

Given with `--volume` too, they still act on the database: the server reads no volume.
`host holds`, `host identity reset` and the other commands that read or write a volume answer `storage_backend_unsupported`, and leave the volume they are given as it was.
`host backup` works on every instance alike: its barrier holds the changes of every instance, and its manifest binds every row of the database and every object of the bucket, and the recovery key.
The database's and the bucket's own mechanisms take the snapshot between `prepare` and `finalize`, and a restore checks the recovery key the backup bound.
After a `forensic` restore, the commands that write refuse the backend.

A Data Plane reaches the instances of its Control Plane at the endpoints its configuration names, `host.coordinator_endpoints`, or `PERMGUARD_HOST_COORDINATOR_ENDPOINTS`: one line `<host_id> <endpoint> ...` per Control Plane, each endpoint `https://<host>:<port>`.
A session opens on the endpoint that answered last, and on the next when its connection cannot be opened; whichever answers must prove the Control Plane's identifier.
An endpoint where another Host answers is not passed over: the session is refused, and the refusal names that endpoint as one that did not prove the coordinator's identifier, so the entry is corrected or removed.

## Traces over OTLP

A Server exports its traces over OTLP/gRPC to the collector `host.otel.endpoint` names, once `host.otel.enabled` turns the export on.
Spans leave from a background queue: a collector that is down or refuses costs dropped spans, counted, and never a slower or failing request.

| Key                     | Variable                     | Default or meaning                                                                            |
| ----------------------- | ---------------------------- | --------------------------------------------------------------------------------------------- |
| `host.otel.enabled`     | `PERMGUARD_OTEL_ENABLED`     | `false`: no span leaves                                                                       |
| `host.otel.endpoint`    | `PERMGUARD_OTEL_ENDPOINT`    | `http://127.0.0.1:4317`; `https://host:port` for a collector over TLS                         |
| `host.otel.sample_rate` | `PERMGUARD_OTEL_SAMPLE_RATE` | `1.0`: the share of traces kept, `0.0` to `1.0`                                               |
| `host.otel.tls.ca`      | `PERMGUARD_OTEL_TLS_CA`      | 1 to 16 CA certificates in PEM that verify the collector, alone; the platform's roots without |
| `host.otel.tls.cert`    | `PERMGUARD_OTEL_TLS_CERT`    | a client certificate chain in PEM, for a collector that asks one                              |
| `host.otel.tls.key`     | `PERMGUARD_OTEL_TLS_KEY`     | the private key of `tls.cert`, given with it                                                  |
| `host.otel.headers_ref` | `PERMGUARD_OTEL_HEADERS_REF` | a secret reference to the headers sent to the collector                                       |

An `https://` collector is spoken to over TLS and its certificate is verified against the endpoint's host name; no setting turns verification off.
With `tls.ca` it is verified under those CA certificates alone, never also under the platform's roots, so a collector under a private CA or an organisation's own PKI needs no public certificate and no SPIFFE.
`tls.cert` and `tls.key` are given together or not at all, and a key that is not the certificate's is refused at start.
`tls` beside an `http://` endpoint is refused at start, since it would be ignored.

`headers_ref` names a secret of the Host's secret store, `operations.secrets`, holding `key=value` pairs separated by commas, as `OTEL_EXPORTER_OTLP_HEADERS` writes them, such as a collector's token.
It is read once at start and never logged; it is refused beside `OTEL_EXPORTER_OTLP_HEADERS` or `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, since which one wins would be a guess.

```yaml
host:
  otel:
    enabled: "true"
    endpoint: "https://otel-collector.observability.svc:4317"
    tls:
      ca: /etc/permguard/trust/collector-ca.pem
      cert: /etc/permguard/trust/collector-client.pem
      key: /etc/permguard/trust/collector-client.key
    headers_ref: otel-collector-headers
```

The `regulated` assurance profile refuses at start an `http://` collector whose host is not a loopback address or `localhost`, the control `otel.tls_beyond_loopback`; `production` and `development` accept a collector in the clear anywhere.
In the Helm chart the `tracing` value sets these keys for every Host of the release, and its files are mounted through each workload's `extraVolumes`.

## host status and config

`host status` prints the phase of the Host, every Plane and every service, with reasons, and the assurance profile with its added controls and relaxations.
`host config show --effective` prints the configuration the Host runs with, each value with the layer it came from, secrets masked.
Both are about the Host, its token asked for `--host`, under `lifecycle.read` and `config.read`.

```sh
permguard host --host <IDENTIFIER> status [OPTIONS]
permguard host --host <IDENTIFIER> config show [OPTIONS] --effective
```

```sh
permguard --host-endpoint https://host.acme.internal:5444 host status \
  --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf -o json
permguard host config show --effective -o yaml
```

A Host that cannot ship its audit trails whole says so under `degraded`:

| Degradation        | What it means                                                                         | What to do                                                                                 |
| ------------------ | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `audit_shipping`   | an objective past `operations.audit.ship.max_lag`, or a trail that cannot be measured | reach the Audit Plane again; the reason names what stands behind                           |
| `audit_rollback`   | the Audit Plane keeps less of a trail than it acknowledged                            | the loss is reported, never rebuilt: put back the Audit Plane's or the Host's lost records |
| `audit_unreadable` | a trail lost records or cannot be read, and ships no further                          | put back each day file as it was, from a backup                                            |
| `audit_ship`       | no pass can run, so nothing ships: the acknowledgements or the trails do not read     | stop the Host, then put `host/shipped.cbor` back from a backup or remove it                |

The gauges `permguard_audit_ship_trails_behind`, `permguard_audit_ship_trails_waiting`, `permguard_audit_ship_trails_rolled_back` and `permguard_audit_ship_trails_unreadable` count the trails not caught up, waiting for their handover to a new Audit Plane, rolled back and unreadable.
`host/shipped.cbor` keeps, on a volume, what the Audit Plane acknowledged: with it removed, every trail is sent again from its start, and the Audit Plane acknowledges again what it keeps.
Meanwhile no audit day that is not acknowledged is deleted.

## host identity

The Host identity: its id, subject, epoch and fingerprints.
`show`, `verify` and `rotate` reach the Operations API, their token asked for `--host`, under `identity.read`, and `identity.admin` for `rotate`; `provision` and `reset` work offline, on the volume, and take neither `--host` nor `--space`.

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
| `--fingerprint <FINGERPRINT>` | `verify`: the Host identity's first fingerprint, given out of band; another is refused  |
| `--expected-epoch <N>`        | `rotate`: the epoch `show` printed; a rotation from another is refused                  |
| `--suite <SUITE>`             | `provision`: the identity key's suite; `pg-ed25519-sha256-v1` by default                |
| `--if-missing`                | `provision`: provisions only a volume with no identity yet, what an init container runs |
| `--reason <REASON>`           | `reset plan`: why, kept in the plan                                                     |

```sh
permguard host identity show
permguard host identity rotate --expected-epoch 1
permguard host identity verify https://cp.billing.example:5445 --identifier permguard://acme.com/global/eu-west-1/platform/control-plane/billing
permguard host identity provision --volume /var/lib/permguard
permguard host identity provision --if-missing --server-config /etc/permguard/server.yaml
```

`provision` prints the witness to keep outside the volume and give the server as `host.identity.witness`.
`verify` opens a `prove` session to the address with this Host's own token: the server's credential and its first-contact proof must name the identifier, under the Identity Sources the Authority Plane publishes, and nothing is pinned.

## host grants

Commits the Host's one recovery principal, offline, by the SHA-256 fingerprint of its certificate.
That certificate holds the per-Host operations on its own Operations API.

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
permguard host --host <IDENTIFIER> authority trust [OPTIONS] --identity <FINGERPRINT>
```

| Flag                       | Meaning                                                                                                                       |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `--host <IDENTIFIER>`      | the Host whose trust changes, required: the Host the command reaches must be it                                               |
| `--identity <FINGERPRINT>` | the first fingerprint of the Authority Plane's Host identity, as `host identity show` prints it on the Authority Plane's Host |
| `--reason <REASON>`        | why, kept in the audit                                                                                                        |
| `--wait <DURATION>`        | under dual control, how long to wait for the approval, such as `30s`, `15m` or `2h`; 15 minutes unless given                  |

```sh
permguard host authority trust --host permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf --identity sha256:21fe…
```

Under `identity.admin` on the Host, recorded in its trail.
Without dual control it acts at once.
Under `operations.dual_control` (`regulated`) it records a plan, names it, and waits, at most `--wait` and never past the plan's expiry, until another operator holding `identity.admin` approves it with `host plans approve <plan>`; then the trust takes effect.
Out of time it exits 69, `plan_approvals_missing`, nothing trusted, and the same command run again resumes the same plan.

## host spaces remove

Removes a space of the Host by its plane id, with its files or rows: the only step that removes a space.

```sh
permguard host --space <PLANE_ID> spaces remove [OPTIONS] [--confirm <IDENTIFIER>]
```

| Flag                     | Meaning                                                                |
| ------------------------ | ---------------------------------------------------------------------- |
| `--space <PLANE_ID>`     | the space removed, by its plane id, as `host credential show` lists it |
| `--confirm <IDENTIFIER>` | the space's identifier, the confirmation a terminal would ask for      |
| `--volume <DIR>`         | the stopped Host's volume, held under its lock                         |
| `--server-config <FILE>` | on `postgresql-s3`: the backend, held under the Host's lease           |

```sh
permguard host spaces remove --volume /var/lib/permguard --space 0198f2aa-0000-7000-8000-000000000002
permguard host spaces remove --server-config /etc/permguard/config.yml --space 0198f2aa-0000-7000-8000-000000000002 \
  --confirm permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01
```

Offline, every instance of the Host stopped: on `postgresql-s3` it is refused while an instance holds the Host's lease.
The space is confirmed by its identifier, typed at the terminal or given with `--confirm`; without either it is refused.
The removal is a security mutation recorded in the Host's trail, which `restore reconcile` replays.
On a volume the last space of a Plane takes its layout with it, `host/layout/<subsystem>/`, so a server that runs the other Planes alone starts on the volume.

The Host keeps the highest epoch each key set of the space had reached, and the revision of an Authority Plane's Identity Sources, and a space added since publishes above them: every Host that knew the first refuses a lower one as a rollback.
A space whose key sets or Identity Sources do not read is not removed, with nothing changed: the Host could not number what comes after it.

On a volume, a removal stopped half way, by a crash or a disk that failed, is finished by the same command or by the next start.
When the space had left the registry, the command removes what was left of it, its keys first, and answers its `plane_id` with no `identifier`.

On `postgresql-s3` the space's rows, its private keys among them, go in the transaction that takes it out of the registry, so a removal stopped before that changed nothing.
Its objects in the bucket go after, and the answer counts them in `objects`.
A removal stopped between the two is finished by the same command alone, never by a start: no row names those objects any longer.
Objects below a plane id whose removal the Host never recorded are left as they are, and the command is refused.

v0.4.4 removed a space's files before it took the space out of the registry, and finished no removal it was stopped in: from then on the Host refused every change.
When the registry still names such a space, a start of this version refuses the volume and names the command that finishes the removal; that command removes the space, and no other space is removed before it.
When the registry names it no more, the next start, or the command, finishes the removal by itself.

A space keeps its identifier for life: to change its kind or identifier, remove it, then name the new one in the configuration, and the next start adds it.
A start whose configuration still names the space removed adds it again, as a new, empty space.

What it answers under `-o json`, from a captured run, and the refusal of a second run:

```json
{
  "plane_id": "01a28323-9d18-7d1f-81a6-dd825575e0d1",
  "identifier": "permguard://cluster.local/global/local-region/platform/data-plane/default"
}
```

```json
{"class":"validation","code":"usage","message":"the Host's registry holds no space 01a28323-9d18-7d1f-81a6-dd825575e0d1"}
```

## host credential show

Lists each space's credential, the credential the Host and each Plane it runs prove who they are with: the Host's first, then each space by its plane id.

```sh
permguard host --host <IDENTIFIER> credential show [OPTIONS]
```

For each it prints the identifier, the kind, the issuer, the expiry and the certificate's `x5t#S256`: the kind is `files`, with the custody that holds the key when it is no file, or `svid`, with its SPIFFE ID, and the issuer is its certificate's issuer.
It asks `identity.read` on the Host.

```sh
permguard --host-endpoint https://localhost:5444 host credential show -o json
```

## host members

Grants and the memberships' lifecycle on the Operations API: a Control Plane's operator grants an identifier prefix, each Data Plane under it joins by itself, and the coordinator approves.
A Data Plane's Host joins at start the Control Plane its `dataPlane.control` names: the session shows the Data Plane's credential and carries its token, the Control Plane proves its identifier by its credential and first-contact proof, and the space gets one membership under each grant there that admits it.
There is nothing to run on the member: the join is asked again every minute, so a grant made after the start is joined without a restart.
Who may join is the Authority Plane's: the permission `data-plane-member` attached to the Data Plane's own identity, toward that Control Plane (see [Authority](./authority#identities-permissions)); a grant narrows it, never widens it.

```sh
permguard host --space <IDENTIFIER> members grants create [OPTIONS] --prefix <PREFIX> --selector <SELECTOR> --tasks <FILE> --approval <APPROVAL>
permguard host --space <IDENTIFIER> members grants list [OPTIONS]
permguard host --space <IDENTIFIER> members grants get [OPTIONS] <ID>
permguard host --space <IDENTIFIER> members grants suspend [OPTIONS] <ID>
permguard host --space <IDENTIFIER> members grants resume [OPTIONS] <ID>
permguard host --space <IDENTIFIER> members grants revoke [OPTIONS] <ID>
permguard host (--space|--host) <IDENTIFIER> members pending [OPTIONS]
permguard host --space <IDENTIFIER> members approve [OPTIONS] --expected-revision <EXPECTED_REVISION> <ID>
permguard host --space <IDENTIFIER> members reject [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host --space <IDENTIFIER> members record [OPTIONS] --expected-revision <EXPECTED_REVISION> <ID>
permguard host (--space|--host) <IDENTIFIER> members list [OPTIONS]
permguard host (--space|--host) <IDENTIFIER> members get [OPTIONS] <ID>
permguard host --host <IDENTIFIER> members sync [OPTIONS] <ID>
permguard host --space <IDENTIFIER> members suspend [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host --space <IDENTIFIER> members resume [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host --space <IDENTIFIER> members fence [OPTIONS] --expected-revision <EXPECTED_REVISION> --reason <REASON> <ID>
permguard host (--space|--host) <IDENTIFIER> members revoke plan [OPTIONS] --reason <REASON> --out <FILE> <ID>
permguard host (--space|--host) <IDENTIFIER> members revoke run [OPTIONS] --confirm-file <FILE> <ID>
permguard host (--space|--host) <IDENTIFIER> members sessions [OPTIONS] [ID]
permguard host (--space|--host) <IDENTIFIER> members verify [OPTIONS] <ID>
permguard host --host <IDENTIFIER> members control replace [OPTIONS] [--space <IDENTIFIER>] --reason <REASON>
permguard host --host <IDENTIFIER> members control release [OPTIONS] --reason <REASON>
```

| Command                              | What it does                                                                                    | Asks               |
| ------------------------------------ | ----------------------------------------------------------------------------------------------- | ------------------ |
| `grants create`                      | makes a grant: the instances under a prefix may join, inside its selector, with its tasks       | `members.grant`    |
| `grants list`, `grants get`          | lists the space's grants a page at a time; gets one                                             | `membership.read`  |
| `grants suspend`, `resume`, `revoke` | stops a grant and everything under it until resumed; ends it for good, its memberships revoked  | `members.revoke`   |
| `pending`                            | lists pending memberships                                                                       | `membership.read`  |
| `approve`, `reject`                  | approves, and optionally narrows, or rejects a pending membership                               | `members.approve`  |
| `record`                             | renames a member or changes its groups                                                          | `membership.admin` |
| `list`, `get`                        | lists memberships, each with the grant it was made under; gets one                              | `membership.read`  |
| `sync`                               | on the member: fetches the coordinator's manifests, activating an approved membership           | `membership.admin` |
| `suspend`, `resume`, `fence`         | suspends or resumes a membership; fences it and all its sessions                                | `members.revoke`   |
| `revoke plan`, `revoke run`          | revokes a membership in two steps, at its coordinator                                           | `members.revoke`   |
| `revoke plan`, `revoke run`          | on the member: ends one membership of its Host in two steps, its coordinator asked              | `membership.admin` |
| `sessions`                           | lists live task sessions, for one member or for all                                             | `membership.read`  |
| `verify`                             | proves a member now, or schedules its next inbound proof                                        | `membership.read`  |
| `control replace`                    | on the member: moves to the Control Plane its configuration names now, once its streams shipped | `membership.admin` |
| `control release`                    | on the member: ends every `control` membership of its Host, each coordinator asked              | `membership.admin` |

Each operation is asked on the space's selector, and what runs on the member on the Host; the permission `membership-manager` gives `members.grant`, `members.approve` and `members.revoke`.

| Flag                               | Meaning                                                                                                   |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `--space <IDENTIFIER>`             | the coordinating space, its token asked for it; required by `grants`                                      |
| `--space <IDENTIFIER>`             | `control replace`: the space whose Control Plane is left, wanted when several spaces follow one           |
| `--host <IDENTIFIER>`              | `control replace`, `control release`: the Host, its token asked for it                                    |
| `--host <IDENTIFIER>`              | `list`, `pending`, `get`, `sync`, `sessions`, `verify`, `revoke`: the member's Host                       |
| `--prefix <PREFIX>`                | `grants create`: whom it admits, a prefix ending with `/` or one identifier                               |
| `--selector <SELECTOR>`            | `grants create`: what its members may reach, in the native form, with the tenant                          |
| `--tasks <FILE>`                   | `grants create`: a closed JSON array of membership tasks                                                  |
| `--approval <APPROVAL>`            | `grants create`: `automatic`, within `--auto-approve-limit`, or `manual`                                  |
| `--auto-approve-limit <N>`         | `grants create`: the joins approved at once, shared by every grant under it                               |
| `--max-instances <N>`              | `grants create`: a join beyond it is refused outright                                                     |
| `--max-depth <N>`                  | `grants create`: the levels of grants its lineage may hold, 1 by default: no grant of a grant             |
| `--expires <EXPIRES>`              | `grants create`: its expiry, RFC 3339; required with `automatic`                                          |
| `--min-assurance <PROFILE>`        | `grants create`: the least assurance a member's Host declares, `development`, `production` or `regulated` |
| `--parent <ID>`                    | `grants create`: the grant it is made under, one of yours                                                 |
| `--status <STATUS>`                | `grants list`: `active`, `suspended`, `revoked` or `expired`                                              |
| `--page-size`, `--page-token`      | `grants list`: 100 grants a page unless given, at most 1 000; the page after `next_page_token`            |
| `--name <NAME>`, `--group <GROUP>` | `approve`, `record`: the member's name; a group, repeated for several                                     |
| `--narrow <FILE>`                  | `approve`: a closed JSON `NarrowView` file                                                                |
| `--lease-policy <FILE>`            | `approve`: a closed JSON `LeasePolicy` file, the default policy without it                                |
| `--assurance-result <FILE>`        | `approve`: a closed JSON `AssuranceOffer` file                                                            |
| `--expected-revision <N>`          | the membership's, or the grant's, revision the operator read                                              |
| `--reason <REASON>`                | the accountable reason for the transition                                                                 |
| `--drain-timeout <SECONDS>`        | `control replace`: how long the streams may take to ship, 60 unless given, at most 3600                   |
| `--abandon-unshipped`              | `control replace`: revoke with a stream still behind, its records kept                                    |

```sh
SPACE=permguard://acme.com/global/eu-west-1/platform/control-plane/billing
permguard host --space $SPACE members grants create --prefix permguard://acme.com/global/eu-west-1/platform/data-plane/ \
  --selector "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*" \
  --tasks mirror.json --approval automatic --auto-approve-limit 4 --expires 2027-12-31T00:00:00Z
permguard host --space $SPACE members grants create --prefix permguard://acme.com/global/eu-west-1/platform/data-plane/ \
  --selector "plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*" \
  --tasks ship.json --approval automatic --auto-approve-limit 4 --expires 2027-12-31T00:00:00Z
permguard host --space $SPACE members list
permguard host --space $SPACE members approve 0198f2aa-0000-7000-8000-000000000002 --expected-revision 1
permguard host --space $SPACE members revoke plan 0198f2aa-0000-7000-8000-000000000002 --reason retired --out revoke.json
permguard host --space $SPACE members revoke run 0198f2aa-0000-7000-8000-000000000002 --confirm-file revoke.json
HOST=permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf
permguard host --host $HOST members get 0198f2aa-0000-7000-8000-000000000002
permguard host --host $HOST members sync 0198f2aa-0000-7000-8000-000000000002
permguard host --host $HOST members revoke plan 0198f2aa-0000-7000-8000-000000000002 --reason retired --out revoke.json
permguard host --host $HOST members revoke run 0198f2aa-0000-7000-8000-000000000002 --confirm-file revoke.json
permguard host --host $HOST members control replace --reason "move to us-east"
permguard host --host $HOST members control replace --space permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --reason "move to us-east"
```

A Data Plane holds two memberships with its Control Plane, one per tree: `policy.mirror` on the `plane/control/…` selector pulls the ledgers, `decisions.ship` on the `plane/data/…` selector pushes the decision logs.
Every selector names the tenant and the profile, `plane/<plane>/tenant/<tenant>/profile/native/zone/<zone id>/*`, and so does each task's in the `--tasks` file.

A grant with no parent lies inside the selector of its maker's own `members.grant`; one made under a parent keeps within it on every dimension: tasks, selector, prefix, expiry, approval, assurance, limits and depth, refused `grant_outside_lineage` otherwise.
What a grant allows is the intersection of its whole lineage, read again at every join, lease and session: a grant suspended, revoked or expired stops every grant and membership under it at its next check.

A membership is held on two sides, and each answers a token of its own: its coordinator's one for the space, `--space`, its member's one for the Host, `--host`.
On the member, `list`, `pending`, `get`, `sessions` and `verify` ask `membership.read` on the Host, and `sync`, which only a member runs, `membership.admin`; at the coordinator the first five ask `membership.read` on the membership's selector.
On a Host of several spaces, `list`, `pending` and `sessions` without an id under `--host` answer the memberships every space holds as a member, each naming its space under `member`, and none that a space coordinates.
`grants`, `approve`, `reject`, `record`, `suspend`, `resume` and `fence` are the coordinator's alone: they take `--space`, and refuse `--host`.
Which coordinator a member follows is its Host's own: `control replace` and `control release` ask `membership.admin` on the Host, with `--host`, and a token for a space is refused.
`control release` ends the `control` memberships of every space of the Host.
One it cannot end keeps no other in force: the release is then refused, naming each that is not known to have ended, with its status and why, and each that ended; asked again, it ends what is left.
One that ended by itself meanwhile, revoked at its Control Plane or by another call, is over and refuses nothing.
One that ended and could not be recorded, a disk full, is named among those not known to have ended, with the status it has now.
`control replace` does the same with the memberships of the Control Plane it leaves, and joins the new one once none of them is in force.
Each membership it holds is its Host's too: `revoke plan` and `revoke run` with `--host` end one, of any kind, its coordinator asked first, and recorded `orphaned` here when that one does not acknowledge.
At the coordinator the same commands ask `members.revoke` on the membership's selector, with `--space`: neither permission is accepted on the other side.
`control replace` moves one space: on a Host where several follow a Control Plane, `--space` beside `--host` names it, refused `invalid_argument` with their identifiers without it.
Moving a Data Plane to another cluster, the old cluster's administrator revokes the memberships of its identifier with `revoke plan` and `revoke run` under `--space <old Control Plane>`, and confirms with `sessions` under that space that none of its replicas holds a session there.

A `decisions.ship` or `events.ship` task needs a `max_body_bytes` of at least 374643 bytes, what one batch may take: the largest ring statement it travels with, its envelope and signature, and one record at the 256 KiB its stream allows.
`grants create` and `approve` refuse a smaller one, exit `64`, naming the task, the value and that floor, before anything is signed.

The tasks that mirror policies, ship decisions and events, import events and deliver zone keys are of the `control` kind: a space holds them with one coordinator, the Control Plane its configuration names, and a join that would add a second is refused `membership_conflict`; two spaces of one Host may follow two Control Planes.
`control replace` waits until every stream of the space has shipped, revokes the coordinator in force and joins the one the configuration names now; one that cannot ship in time is refused `control_not_drained` and changes nothing.

On a member, `list` and `get` show each task of a live membership in `task_leases`, as the last lease this Host kept for it stands, with `lease_expires_at` and `grace_until`.
A task is `unleased` until a session leases it, `live` while its lease runs, `grace` once the lease expired and until the offline grace the coordinator signed (`offline_grace_seconds`) ends, then `offline`.
What an `offline` `policy.mirror` task mirrors is not served, and `host status` names every required task that is `offline` under `degraded` until a session leases it again.

The Host reports `join` degraded while a Data Plane it runs holds no membership at the Control Plane it follows, naming why.
A join that fails on a certificate logs `host.join_retry` with a `hint` naming the side whose certificate was refused and what to renew.

## host keys

The Host's key rings: their keys, epochs and bindings, rotation, revocation and the verification bundle.
The Host's own ring, `host.operations`, is asked for `--host`; a space's key set, `<plane_id>.<kind>`, for that space, `--space <IDENTIFIER>`.
Reading asks `keys.read`, rotating and revoking `keys.admin`.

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

| Flag                         | Meaning                                                                                   |
| ---------------------------- | ----------------------------------------------------------------------------------------- |
| `<RING>`                     | `host.operations`, or a space's set, `<plane_id>.<kind>`, such as `….control.attest`      |
| `--expected-epoch <N>`       | `rotate`, `revoke plan`: the ring's epoch the operator read; a ring that moved is refused |
| `--reason <REASON>`          | `revoke plan`: why the key is revoked                                                     |
| `--compromised-at <INSTANT>` | `revoke plan`: since when the key is held compromised, RFC 3339                           |
| `--resource <RESOURCE>`      | `bundle export`: the resource, in the Operations API's grammar                            |

```sh
permguard host keys list
permguard host keys show host.operations
permguard host keys rotate host.operations --expected-epoch 3
permguard host keys revoke plan 0198f2aa-0000-7000-8000-000000000002.data.attest 9f2c… --reason compromise --compromised-at 2026-10-01T00:00:00Z --out revoke.json
permguard host keys bundle export --resource plane/control/tenant/platform/profile/native/zone/z1 --out bundle.json
```

The bundle is the shape `ledgers import --bundle` and `backup verify --bundle` read.

`show` prints the published set as a peer reads it, its `keys` carrying no state, and beside it `states`, read under `keys.read`.
`states` lists each key `prepublished`, `active`, `retired-public` or `revoked` with when it changed, and for a prepublished key `due_at`, when it falls due to take over; archived keys are counted.
A prepublished key takes over once `due_at` passes, and each space registers it again at the coordinators it registers at, as the next registration in its chain.
A caller without `keys.read` gets the published set alone, `states` `null`, and a warning.

## host audit

The Host's audit trails: records, signed checkpoints and fixed-frontier exports, as the Host keeps them before and after it ships them to the Audit Plane.
Online, the token is asked for the space `--space` names, under `audit.read`, and `audit.checkpoint` for `checkpoint`; `copy` works offline.

```sh
permguard host --space <IDENTIFIER> audit query [OPTIONS] --class <CLASS> --resource <RESOURCE>
permguard host --space <IDENTIFIER> audit checkpoints [OPTIONS] --class <CLASS> --resource <RESOURCE>
permguard host --space <IDENTIFIER> audit checkpoint [OPTIONS] --class <CLASS> --resource <RESOURCE>
permguard host --space <IDENTIFIER> audit export [OPTIONS] --class <CLASS> --resource <RESOURCE> --out <FILE>
permguard host audit copy [OPTIONS] --out <DIRECTORY>
```

| Command       | What it does                                                                                               |
| ------------- | ---------------------------------------------------------------------------------------------------------- |
| `query`       | prints one page of a trail's records, its gaps and the cursor of the next page                             |
| `checkpoints` | prints a trail's signed checkpoints and the keys that cover them                                           |
| `checkpoint`  | checkpoints a trail now, up to its last record, and prints the checkpoint                                  |
| `export`      | writes a trail's export, every page at one frontier with its verification metadata, to a new file          |
| `copy`        | offline: copies the trails a stopped server keeps in PostgreSQL and S3, and their keys, to a new directory |

| Flag                    | Meaning                                                                                              |
| ----------------------- | ---------------------------------------------------------------------------------------------------- |
| `--class <CLASS>`       | the trail's class: `security`, `operations` or `access`                                              |
| `--resource <RESOURCE>` | the trail's resource, in the Operations API's grammar, such as `host`                                |
| `--from`, `--to`        | `query`: the earliest and latest record time, RFC 3339, inclusive                                    |
| `--cursor`, `--limit`   | `query`: where the page starts; how many records, 1 to 1000                                          |
| `--period <YYYY-MM-DD>` | `checkpoints`: one UTC day; every day when left out                                                  |
| `--out`                 | `checkpoints`: a new directory, one file per checkpoint; `checkpoint`: a new file, its COSE envelope |
| `--frontier <N>`        | `export`: the sequence the export stops before; the trail's next by default                          |

```sh
permguard host audit query --class security --resource host
permguard host audit checkpoints --class security --resource host --period 2026-10-01 -o json
permguard host audit checkpoint --class security --resource host --out held.cose
permguard host audit export --class security --resource host --out audit.json
permguard host audit copy --server-config /etc/permguard/server.yaml --out ./audit-copy
```

`copy` is for a server with no volume: `permguard-control-plane audit verify --directory ./audit-copy/trails --keys ./audit-copy/host.operations.keys.json` then verifies the copy.
The keys come from the database too, so an independent verification takes them from an export kept apart.
A checkpoint kept apart is what `audit verify --checkpoint` proves the trail from.
The partition's Audit Plane holds the same trails as shipped; [`audit`](#audit) reads them there.

## host streams

The streams the Host produces and consumes, read through the Operations API, under `streams.read`.
`list` names every stream of the Host, its token asked for the Host `--host` names; the others are about one stream, their token asked for the space `--space` names.
`frontier` and `runs` are also read under `frontier.read`, which reads where each run stands and no record.

```sh
permguard host --host <IDENTIFIER> streams list [OPTIONS]
permguard host --space <IDENTIFIER> streams frontier [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host --space <IDENTIFIER> streams signers [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host --space <IDENTIFIER> streams runs [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host --space <IDENTIFIER> streams subscriptions [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host --space <IDENTIFIER> streams gaps [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
permguard host --space <IDENTIFIER> streams anchors [OPTIONS] --resource <RESOURCE> <PLANE> <STREAM_TYPE>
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

`<PLANE>` and `<STREAM_TYPE>` are named as `host streams list` names them, and `--resource` is in the Operations API's grammar, such as `plane/data/tenant/<tenant>/profile/native/zone/<zone>/ledger/<ledger>`.

```sh
permguard host streams list
permguard host streams frontier data decisions --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1
permguard host streams gaps data events --resource plane/data/tenant/platform/profile/native/zone/z1/ledger/l1 -o json
```

### A stream that ships nothing more

A subscription `paused` with `reason: unverifiable` has a next batch its Control Plane cannot verify.
Sealed by a key a rotation has just made active, it ships by itself once the space's registration carries the key.
Sealed by a key the space never held, as 0.4.4 left on a Host of several Data Planes, it never does: the Host is `degraded: evidence_shipping`, naming the membership, the batch and its key.

A stream that cannot be read at all, a file of it damaged, is named there too, `cannot be read or carried now`, with why, and as `host.stream.unread` in the log: the others go on shipping, and each pass tries it again.
It ships again once the file is put back as it was, from a backup; joining again does not mend it.
Until then `members control replace` is refused, with `--abandon-unshipped` too, and `members control release`, which waits for no stream, is how the space leaves its Control Plane: it joins the one its configuration names by itself, and the other streams go on under the new membership.

For a batch that is never verified the way out is at the Control Plane: that membership is revoked, and the space joins again by itself.

```sh
permguard host --space <CONTROL_PLANE> members revoke plan <MEMBERSHIP> --reason "ships nothing more" --out revoke.json
permguard host --space <CONTROL_PLANE> members revoke run <MEMBERSHIP> --confirm-file revoke.json
```

Every task of the membership stops until then, not its shipping alone:

- It delivers the zone keys, so every decision the Data Plane records is refused `unavailable`, `the zone's pseudonym key is not held by this Host`, from when the Host learns of the revocation until the space has joined again.
- One that also mirrors policies loses its mirrors at once, and decisions on their ledgers are refused `ledger_not_mirrored` until they are mirrored again.
- The join is asked every minute, and an `automatic` grant with room left admits it at once. Under a `manual` one the refusals last until `members approve`.
- The new membership has none of what an operator gave the ended one: its name, its groups and its narrowing are given again.

Decisions then go on by themselves, and what was recorded and never acknowledged, decisions answered up to the first refusal included, is sealed again under the Data Plane's own keys and reaches the Control Plane.
The batches as they were sealed first stay on the Host until it has reached it: no collection deletes what waits.

A Data Plane server that comes to run a Control Plane too offers that one its streams from what they still hold: what was deleted before then, the Control Plane it follows had acknowledged.
`host.stream.run_started_late` at INFO names the run, how many records were deleted and where the reading starts; nothing is lost and nothing is `degraded` for it.

On a server that runs a Control Plane beside the Data Plane, what is recorded while no membership exists at all goes to that Control Plane alone, which holds it where it holds the ledger and refuses it where it does not.
A collection, hourly and at each start, deletes it from the Data Plane once `operations.streams.acknowledged_retention` has passed since that one was done with it, `0s` by default, and a membership joined later is sent what is left.
Set it longer, before the join, to keep it longer.
A membership's shipping task that is not `required` holds no deletion back either: what is deleted once the server's own Control Plane is done with it, and before the membership's had it, is not sent to that one, and what is left of the run reaches it in the next run.
`host.stream.run_unshipped` in the log says at every start how many records a membership is not sent, and whether that server's own Control Plane had refused them, which means nobody has them; `host streams list` counts them at any time, `collected` beside the stream's resource.
The Host is not `degraded` for them: the setting deleted them, and nothing brings them back.
A record a Control Plane should have had and never got, deleted before it was carried or refused by it, does keep the Host `degraded: evidence_shipping`.

## host imports

The history a Host imports from its coordinator for `shared` consistency, and its gaps.

```sh
permguard host (--space|--host) <IDENTIFIER> imports gaps accept [OPTIONS] --resource <RESOURCE> --origin <ORIGIN> --run <RUN> --reason <REASON>
```

| Flag                    | Meaning                                                                                   |
| ----------------------- | ----------------------------------------------------------------------------------------- |
| `--resource <RESOURCE>` | the ledger, `plane/data/tenant/<tenant>/profile/native/zone/<zone id>/ledger/<ledger id>` |
| `--origin <ORIGIN>`     | the origin Host, its UUID as `host.membership.import_gap` logs it, or 32 hex digits       |
| `--run <RUN>`           | the origin's run, 32 hex digits                                                           |
| `--reason <REASON>`     | why the missing history may be decided without, recorded in the audit trail               |

`gaps accept` accepts the open gaps of one origin's run over one ledger, under `membership.admin`: on the ledger with the Data Plane's token, `--space`, or on the Host with its own, `--host`.
`shared-bounded` then decides again without the missing history.
The gaps stay on the record, marked when and by whom, the acceptance is audited `host.imports.gap_accepted`, and the run is still not imported past them.

```sh
permguard host --space permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 imports gaps accept \
  --resource plane/data/tenant/platform/profile/native/zone/01a0…/ledger/01a1… \
  --origin 0198… --run fb70… --reason "history before 2026-11 is not needed"
```

## host plans

The plan receipts of two-step changes, and the countersignature dual control requires, asked for `--host`.

```sh
permguard host --host <IDENTIFIER> plans list [OPTIONS]
permguard host --host <IDENTIFIER> plans approve [OPTIONS] <PLAN_ID>
```

| Flag                | Meaning                                                        |
| ------------------- | -------------------------------------------------------------- |
| `--status <STATUS>` | `list`: only plans `pending`, `ready`, `consumed` or `expired` |

```sh
permguard host plans list --status pending -o json
permguard host plans approve 0123456789abcdef0123456789abcdef
```

`list` shows the plans whose operation the caller may do, with their approvals: `gc.manage`, `identity.admin`, `keys.admin` or `membership.admin`.
`approve` asks the plan's own operation, and a principal never approves its own plan.

## host backup

Application-consistent backups through the Operations API, the token asked for `--host`: `prepare`, `finalize` and `abort` under `backup.manage`, `list` under `backup.read`.

```sh
permguard host --host <IDENTIFIER> backup prepare [OPTIONS] --token-out <FILE>
permguard host --host <IDENTIFIER> backup finalize [OPTIONS] --backup-token-file <FILE> --snapshot-id <SNAPSHOT_ID>
permguard host --host <IDENTIFIER> backup abort [OPTIONS] --backup-token-file <FILE>
permguard host --host <IDENTIFIER> backup list [OPTIONS]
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

`--backup-token-file` is the file `prepare` wrote, not `--token-file`, the token given the command line authenticates with.

A prepared backup never holds a credential's cut-off: revoking a token, suspending or deleting an identity, and disabling or retiring an Identity Source still apply.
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
permguard host holds add --volume ./volume --resource plane/control/tenant/platform/profile/native/zone/01a0…/ledger/01a1… --owner legal@acme --reason "litigation 2026-17" --review-at 2027-01-01T00:00:00Z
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

It reports `application_consistent` when every file, row and object is the one the manifest binds, and `crash_consistent`, exit 2, when any differs.
These are the words of `-o json`; the terminal writes them with a hyphen, `Snapshot application-consistent`.

While a backup is taken, the members of a Host stay at work, and the Host goes on writing what it needs to answer them.
None of it grants anything, so the command lists it beside the verdict and it is no difference.

| Written after the manifest was signed                              | Listed as   |
| ------------------------------------------------------------------ | ----------- |
| a member's last session and progress, and the answers it was given | `refreshed` |
| the receipts of the zone keys                                      | `refreshed` |
| the last mirror round of a Data Plane                              | `refreshed` |
| how far a received stream came, and the keys that signed it        | `refreshed` |
| the decisions, events and statements that arrived                  | `started`   |
| how far a Data Plane's own stream came, and who acknowledged it    | `refreshed` |
| the fences of its Control Plane that a Data Plane holds            | `refreshed` |
| the decisions and events a Data Plane sealed                       | `started`   |

One that does not read as what its name says it is, a mirror round from before the backup started, and whatever the manifest binds and the snapshot does not hold are differences.
A change of a membership, of its limits or of its tasks is always a difference.
So is a stream its Control Plane refused, one that forked, and one a membership left.

No key set changes while a backup is taken, and nothing of a stream is deleted: what fell due is done once the backup ends.
On a volume, a `host backup prepare` asked while a stream is being collected waits for it up to 30 seconds, and is refused when it has not ended: ask again.
On `postgresql-s3` that collection goes on to its end, and the command names what it deleted since: take the backup again.

The fence of a tenant is always a difference too, because it says which Data Planes a deletion waits for.
The Control Plane writes it when a Data Plane mirrors a tenant for the first time, or acknowledges a fence that changed.
When that happens while a backup is taken, the command reports `crash_consistent` and names a file below `data/fences/tenants/`, or a row of `permguard_fences`: take the backup again.

What a Host holds of an Authority Plane it does not run is a difference as well, because it names the Host identity it trusts.
The Host writes it again when the Authority Plane's key sets change, or its Identity Sources, which are signed again at least every 15 minutes.
The command then names `host/authority/keys.json`, or the row of `permguard_held_keys`: take the backup again.

Four more writers do not wait for a backup, and what they write is another state, never a later one of the same: each is a difference.

| While the backup is taken                                    | The command names                          |
| ------------------------------------------------------------ | ------------------------------------------ |
| a Data Plane mirrors what a push changed                     | files below its space's `data/tenants/`    |
| a Data Plane records a temporal event                        | files below its space's `data/temporal/`   |
| a Data Plane imports the events of another (`events.import`) | files below its space's `streams/events/`  |
| a day of an audit trail goes, past its retention             | the day's files, or its rows, as `missing` |

Take the backup again when no policy is being pushed and the Data Plane receives no temporal event.

## restore

Restores a Server Host's volume from a snapshot, offline, or the database and the bucket of a Server that keeps its state in PostgreSQL and S3.

```sh
permguard restore plan [OPTIONS] --mode <MODE> --reason <REASON> --out <FILE>
permguard restore run [OPTIONS] --mode <MODE>
permguard restore reconcile [OPTIONS]
permguard restore reconcile approve [OPTIONS] --operator <NAME> <PLAN>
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
A `dr` restore revokes every key of `authority.tokens`: the Host lost may have issued tokens, or revoked some, after the snapshot, so every access token issued before the restore is refused and clients obtain new ones with their credentials.
It revokes every key of `authority.trust` too, for one of them may have been rotated away since, and both key sets open with a new key.
It also retires the Authority Plane's status lists, so no list entry is drawn twice, and leaves the Authority and Control Planes not ready, answering `restore_not_reconciled`, until `restore reconcile` has applied the security mutations past the snapshot.
A `clone` restore removes the snapshot's spaces from the Host's registry and its volume, then resets the Host's identity: the new Host's Planes start in new spaces.
It spends its plan before it changes anything, and records each step it completes.
A `clone` stopped by a crash once its plan was spent is completed by `restore run --mode clone` with the same `--confirm-file`, which does only the steps left and is recorded as a resumption.
Until then the server refuses to start, and every other restore is refused.

On PostgreSQL and S3, `--server-config` names the restored database and bucket, and no `--volume` is given.
The fence is the Host's lease: `plan` takes it, refused while an instance holds it, and keeps it until the run, for at most the plan's ten minutes.
`run` is refused when an instance held the lease or started since the plan: stop every instance and plan again.
A `dr` restore rolls no producer run over there, since a Data Plane keeps its runs on its own volume.
A `clone` restore removes every row of the snapshot's spaces and their objects in the bucket.

#### What the other Hosts hold of a restored Authority Plane

Each Host keeps the epoch of the Authority Plane's two key sets and the revision of its Identity Sources, and refuses a lower one as a rollback.
What the Authority Plane published after the snapshot is lost with the storage, so a `dr` restore raises all three to the instant of the restore, in milliseconds since 1970, or to what the snapshot holds where that is higher.
The Hosts then take its new keys and its Identity Sources at their next pass, with nothing to do on them.

`run` names the instant as `published above`, `published_above` under `-o json`, and the keys it revoked in `token_keys_revoked` and `trust_keys_revoked`.

The instant is the clock of the machine that runs the restore.
Where it reads a time before an earlier `dr` restore of the same Authority Plane, the numbers stay below what the Hosts hold and they go on refusing: their log says `a rollback`, and every call with a token answers `503`.
Correct the clock, then plan and run the restore again.

### restore reconcile

After a `dr` restore, `reconcile` replays, for each space left awaiting it, the security mutations made past the snapshot, such as a permission attached at the Authority Plane or a zone created at a Control Plane.
It reads them, in order, from the space's trails at the Audit Plane the Platform Plane names, and at each one in its history, verified by their seals with the Host's keys, and applies each once.
It runs with the server stopped, on the volume or, with `--server-config`, on the database and the bucket, where it holds the Host's lease as the fence while it runs.

| Flag                     | Meaning                                                                                                    |
| ------------------------ | ---------------------------------------------------------------------------------------------------------- |
| `--keys <FILE>`          | a `host.operations` key document kept apart from the volume, for seals signed after the snapshot; repeated |
| `--accept-risk <REASON>` | settle a space whose completeness cannot be proved as `risk_accepted`, saying why, in at most 512 bytes    |
| `--operator <NAME>`      | who accepts the risk, recorded with it; `approve`: who approves it, never the operator who planned it      |

| Outcome              | The space                                                                                         |
| -------------------- | ------------------------------------------------------------------------------------------------- |
| `reconciled`         | every number past the snapshot proved and applied: its Plane serves at its next start             |
| not ready            | a record this version has no decoder for, or a change that could not be applied: run it again     |
| `recovery_uncertain` | the Audit Plane is gone, or does not prove it holds every change made: `--accept-risk` settles it |
| `risk_accepted`      | serving on the operator's confirmation, recorded with the name, never shown as reconciled         |
| `risk_planned`       | under `regulated`, still not serving: another operator approves the plan named in `plan`          |

A space is `recovery_uncertain`, the trail and the number named, when the Audit Plane shows that something may be missing, and neither it nor the snapshot holds the very record it goes to:

- a trail kept less far than the Host stated it, or that the Host could not read;
- a trail the Host reported in `audit_rollback`, or one with a gap in the quarantine;
- a trail that ends before the record an earlier settlement judged, at the Audit Plane that showed it: that Audit Plane was itself restored from before it;
- a record at a number the snapshot reached, which neither its trails nor a settlement it records holds: it is of another history;
- an Audit Plane before the active one that does not answer, when the snapshot still named it as the active one, or it became so after the snapshot: what it alone holds is not known;
- a trail whose export fails or does not read: the numbers after what was read are not known;
- a number missing, two records at one place, or a record or a seal that does not verify: a seal no given key verifies may need the keys kept apart, with `--keys`;
- a trail not shown to be the snapshot's: it holds neither the last checkpoint of the snapshot nor the last record both would hold;
- a trail with a fork in the quarantine: the Host wrote other records than the ones kept, and they are not held;
- a security mutation past the last seal of its trail, which nothing signed proves whole;
- a space the Host never stated to the active Audit Plane;
- a space whose audit trails, or the acknowledgements of the Host, `restore run` could not read: its output says so.

A snapshot that goes further than the Audit Plane is no such case: a Host writes and seals a last time as it stops, so a copy of its stopped volume holds records nothing shipped.
The space is `reconciled`, and the restored Host ships them once it starts.

Each settlement, `reconciled` or `risk_accepted`, records the last record it judged of each trail it read and verified.
It is the last one a seal covers or, of a trail with no seal yet and no security mutation, the last one held.
A backup taken after it carries that: at the next `dr` restore what a trail holds up to there is judged already, while the Audit Plane still holds the same record at that place.
What a settlement proved, or gave up, up to there is not judged again.
Records past it that no seal covers and that carry no security mutation leave the space in no doubt: a Host stopped or lost before its next seal leaves them.
A trail that was not read or did not verify then, and a record past the one judged that is sealed or carries a security mutation, are judged as if for the first time.

What the Audit Plane still lacks is found again at each later restore, and the risk is asked again:

- a record it acknowledged, or showed an earlier settlement, and no longer holds;
- a trail it keeps less far than the Host stated it;
- a number no seal ever covered.

Back up the Host once its spaces are settled, before it starts: once it ships, the first known limit below may leave a later restore `recovery_uncertain`.

An Audit Plane that does not answer is named in `not_answering`, and one before the active one is a warning too, also when the space is `reconciled` without it.
When the list of the Audit Planes itself cannot be read, none was asked: `not_answering` is absent, and `why` says what stopped it.

A space is not ready only for what a later run may settle: with the version that wrote the record, or once the cause named is gone.

The Authority Plane's space carries `not_known_again` once it is settled: what neither the snapshot nor the trail holds.
It is every certificate that got its first token after the snapshot, which the Authority Plane does not know again until that certificate gets another token.
A CRL that lists such a certificate refuses it as before; its key is not denied under another certificate, so a CA that certifies again a key it revoked would have it admitted.

- Give a new key to whoever had a certificate revoked since the snapshot.
- Revoke a Host, rather than its certificate alone, with [`permguard authority revocations revoke-host`](./authority#revocations).

`restore run` records what the snapshot knew of each trail, and `reconcile` judges by that: a restore run by a version that did not record it leaves every space `recovery_uncertain`.
A restored Host started by mistake before `reconcile` serves nothing of these spaces, and neither ships their trails to the Audit Plane nor states them: stop it and run `reconcile`.

The trails are read with the configured credential, which holds `audit.read` on `plane/audit/*`: a token of the Audit Plane, never one of the Plane being restored.
A restored Authority Plane issues no token until it is reconciled, so its own trails are read with the recovery principal's certificate, which the Audit Plane admits for that read alone.

```sh
permguard restore reconcile --volume /var/lib/permguard
permguard restore reconcile --volume ./volume --keys host-operations.json -o json
permguard restore reconcile --volume ./volume --accept-risk "the Audit Plane was lost" --operator mario
permguard restore reconcile approve 01a26437-4af8-7cdf-a862-9ef8d58f9abf --volume ./volume --operator lucia
```

A captured answer under `-o json`, after a `dr` of a Host with a change past the snapshot at its Control Plane:

```json
[
  {
    "plane_id": "00000000-0000-0000-0000-000000000000",
    "identifier": "host/01a28323-9d18-714f-b2c8-f87866a768e0",
    "state": "reconciled",
    "replayed": 0
  },
  {
    "plane_id": "01a28323-9d18-753e-87c2-42b5ab3f1201",
    "identifier": "permguard://cluster.local/global/local-region/platform/control-plane/default",
    "state": "reconciled",
    "watermark": "0.10",
    "replayed": 1
  },
  {
    "plane_id": "01a28323-9d18-7f58-8eb0-287edc65209c",
    "identifier": "permguard://cluster.local/global/local-region/platform/authority-plane",
    "state": "reconciled",
    "watermark": "0.9",
    "replayed": 0,
    "not_known_again": "a certificate that got its first token after the snapshot is not known again until it gets another one: a CRL that lists it refuses it as before, but its key is not denied under another certificate; give a new key to whoever had a certificate revoked since the snapshot, and revoke a Host with `permguard authority revocations revoke-host`"
  }
]
```

#### Accepting the risk

Run `restore reconcile` without the flag first, and read what it says of each space.
`--accept-risk` settles every uncertain space at once, under the one reason given: use it once each finding is one you accept.

`--accept-risk` gives up only what is not proved.

- Every number before the first one not proved is applied, in order; `proved` names the last of them, and the space goes on from it in a new epoch.
- Past it, a record that takes access away is applied when a seal of the Host's covers it: it is named in `applied_past`, and it counts in `replayed`.
- Every other number is named in `not_applied` with what it recorded: do it again where it is still wanted.

| Record past the last number proved    | What is applied of it                                                     |
| ------------------------------------- | ------------------------------------------------------------------------- |
| A token, a key or a Host revoked      | the revocation                                                            |
| An identity suspended or removed      | the suspension; removed, it is suspended, so it still refuses             |
| An identity changed                   | the permissions and the sources it lost, never one it gained              |
| An Identity Source disabled, retired  | the same                                                                  |
| An Identity Source changed            | it is disabled, or loses the key material withdrawn from it: set it again |
| A tenant suspended, deleted           | the suspension; deleted, it is left `deleting`: delete it again           |
| A membership suspended, held, revoked | the same                                                                  |
| Anything else                         | nothing: what is created, granted, opened, moved or resumed               |

A suspension or a removal of an identity the restored Plane does not hold suspends the one that holds the same key, and the answer names it: the key is what was refused.
Where two identities of `platform` share the key, one of each type, only the one of the refused type is suspended.
A removal whose record does not say the type suspends both.
When none holds the key, a suspended identity is written so, with nothing it was given.
Where another identity holds its name, it is written as `<name>-suspended`, and the answer says so: delete it once the key is no longer to be refused, with `--allow-widen` where a prefix then speaks for it.
A revocation is applied whoever it is of: when it leaves the Authority Plane without an administrator, `permguard authority bootstrap` makes one, offline.

What was found is recorded beside the reason given, never in its place, in `finding`, a code, and in `why`, its words:

| `finding`                 | What stands in the way                                                  |
| ------------------------- | ----------------------------------------------------------------------- |
| `audit_plane_unavailable` | the Audit Plane, or an export of it, did not answer: `why` names which  |
| `audit_rollback`          | the Audit Plane keeps less than it acknowledged, or showed before       |
| `trail_behind`            | a trail is kept less far than the Host stated it, or was never stated   |
| `trail_gap`               | a trail misses records                                                  |
| `trail_forked`            | two records at one place, or one of another history than the snapshot's |
| `trail_unverified`        | a record or a seal does not verify                                      |
| `trail_not_shown`         | a trail is not shown to be the snapshot's                               |
| `snapshot_unknown`        | `restore run` could not read the space's trails, or did not record them |
| `number_missing`          | a number is in no trail                                                 |
| `number_unsealed`         | a number is past the last seal of its trail                             |

Under `regulated`, `--accept-risk` settles nothing: it records a plan with the space, the finding, the last number proved and the reason, which `restore reconcile` with no flag shows.
Another operator approves it with `restore reconcile approve <plan> --operator <name>`, which judges the space again before it is settled.
A space proved by then is `reconciled`; when the finding or the last number proved is no longer the plan's, the approval is refused with `risk_plan_stale`: plan it again.

A captured answer under `-o json`, of a Control Plane one of whose trails is no longer at the Audit Plane:

```json
[
  {
    "plane_id": "00000000-0000-0000-0000-000000000000",
    "identifier": "host/01a2c5ef-7798-758e-b886-b1b9537a5174",
    "state": "reconciled",
    "replayed": 0
  },
  {
    "plane_id": "01a2c5ef-7798-78ed-bf97-efb4782443c3",
    "identifier": "permguard://cluster.local/global/local-region/platform/control-plane/default",
    "state": "risk_accepted",
    "watermark": "1.1",
    "replayed": 3,
    "finding": "audit_rollback",
    "proved": "0.4",
    "why": "audit_rollback: the Audit Plane no longer holds the record 4 of `security:zone/00000000-0000-7000-8000-000000000001`, which it acknowledged to the Host",
    "reason": "a disk was lost"
  }
]
```

#### Known limit: a restored trail the Audit Plane keeps further than the backup stops shipping

A space restored `dr` goes on writing each trail from the backup's last record.
Where the Audit Plane keeps records past that one, the mutations `reconcile` replayed among them, the restored Host's next record is another one at the same sequence, and every batch from there on is refused as a fork.

- `permguard audit hosts` shows the trail in `forks` and `behind`, the Host's log says `host.audit_ship_refused` with `stream_forked`, and `permguard_audit_ship_trails_behind` stays above zero.
- The security mutations of that space no longer leave the Host, whichever of its trails holds them, for they leave in the order of their numbers.
- The Host's volume, or its database and bucket, then holds the only copy of the mutations made since the restore: a later restore of that space is `recovery_uncertain`, and `--accept-risk` settles it without them.

Keep the volume and the backup from before the restore, and back up the restored Host often: nothing starts such a trail anew yet.

#### Known limit: a backup older than the Host's last registration

A Host registers its keys again at each start, key rotation and renewed credential, and each registration names the one before it.
Where the original Host registered after the backup, the restored one names an older registration, and the Audit Plane refuses it at every pass with `registration_stale`: none of its trails ships.

- The Host's log says `registration_stale`, and `permguard audit hosts` shows the Host `stale`, then `dead`.
- A Control Plane that holds a later registration of the Host refuses it the same way, and goes on with the keys it holds.
- On `postgresql-s3` the lease generation goes back with the database, and a registration below the one held is refused too.
- A backup from before a `host identity rotate` is refused one step sooner, when the Host enrolls: `the enrollment names an identity epoch before the one enrolled`.
- A copy of a Host that was stopped, and not started since, is not affected.

Its records stay on its volume, or in its database and bucket, as above: nothing registers such a Host again yet.

## migrate

Moves a stopped server's volume into the PostgreSQL and S3 backend its `--server-config` names, offline.
Nothing converts a volume's layout: this release is a first setup and reads nothing of before, so a volume laid out by a version the server does not read is refused at its start.

```sh
permguard migrate import [OPTIONS]
```

| Command  | What it does                                                                                   |
| -------- | ---------------------------------------------------------------------------------------------- |
| `import` | moves a stopped server's volume into the PostgreSQL and S3 backend its `--server-config` names |

```sh
permguard migrate import --volume /var/lib/permguard --server-config /etc/permguard/server.yaml
```

The server that imported starts on the backend as the same Host: its identity, keys, memberships, catalog and ledgers come with it.
The import works on the tables of the Planes the configuration serves, which it names in `runtime.planes`: where an operator makes them, run `database migrate` first.
A volume that holds a space of a Plane the configuration does not serve is refused with status `64`, before anything is written, except a Data Plane's.
What a Data Plane keeps stays on its volume, and what an Audit Plane or an Inventory Plane keeps is not carried, so each of the last two starts empty on the backend: the import warns of each, and lists them in `left` of its JSON answer.
It does the same for the streams a Plane that runs in no space received, when the configuration serves no Control Plane: only with one are streams carried.

## database

Reads and migrates the tables of the PostgreSQL and S3 backend its `--server-config` names, offline.
The Host, each Plane, the memberships and the streams keep their own tables, each at its own version: an owner is one of them.
The three commands work on those of the Host and of the Planes the configuration serves, which it names in `runtime.planes`, and on those of the memberships and of the streams when it serves the Control Plane.
They say which others they left alone, `not_served` in JSON.
Under the `development` profile a start brings them to the build's versions; under any other the start refuses tables behind, and an operator runs `database migrate`.
`storage.postgresql.migrations` says `auto` or `manual` explicitly; `auto` is refused above `development`.

```sh
permguard database status [OPTIONS]
permguard database plan [OPTIONS]
permguard database migrate [OPTIONS] (--backup <NAME> | --no-backup)
```

| Command   | What it does                                                                                     |
| --------- | ------------------------------------------------------------------------------------------------ |
| `status`  | each owner's version, what is missing, changed or newer; exits 2 when one is not at the build's  |
| `plan`    | the statements `migrate` would run, owner by owner; changes nothing                              |
| `migrate` | brings every owner to the build's version, the Host first; `--no-backup` in development alone    |

```sh
permguard database status --server-config /etc/permguard/server.yaml
permguard database migrate --server-config /etc/permguard/server.yaml --backup before-upgrade
```

The backup's name is recorded beside each version applied.
Nothing is migrated when an owner's tables were changed, are newer than the build's, or were set up by another release.

Tables another release set up are told by their first step: nothing converts them, and `status` says so.
For the Host's, a database of Permguard 0.4.4 or earlier, a start, `database migrate` and every command that opens the backend are refused, and nothing is changed.
Export the ledgers with the release that wrote it, then start this one on an empty schema, `storage.postgresql.schema`, and an empty prefix of the bucket, `storage.s3.prefix`.

## tenants fence

Fences a tenant on the Control Plane `control-plane.identifier` names, and reads its fence; the Control Plane sends it to its Data Planes with their mirrors.
Every command asks `tenants.fence` on `plane/control/tenant/<tenant>/*`, which `zone-manager` gives, and is served whatever state the tenant is in.

```sh
permguard tenants fence [OPTIONS] --state <STATE> <TENANT>
permguard tenants fence status [OPTIONS] <TENANT>
permguard tenants fence exclude [OPTIONS] --data-plane <IDENTIFIER> --barrier <BARRIER> <TENANT>
permguard tenants fence approve [OPTIONS] <TENANT> <PLAN>
```

| State       | What the Control Plane and its Data Planes serve of the tenant                                                                            |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `open`      | what the tokens allow                                                                                                                     |
| `suspended` | reads by a person or a workload of type `administration`, audit reads, `gc` and `tenants fence`; anything else is refused `tenant_fenced` |
| `deleting`  | the deletion sequence only: holds released, ledgers and zones deleted, the Data Planes' cleanup, `gc tenant`                              |

`open` and `suspended` go to each other, and either to `deleting`, which is final; any other change is refused `fence_transition`.
Each change raises the fence's generation, and `--expected-revision <N>` makes it against the generation read, refused `revision_conflict` when another came first.
Each Data Plane replica acknowledges the generation in its next mirror round.

| Command   | What it does                                                                                                        |
| --------- | ------------------------------------------------------------------------------------------------------------------- |
| `fence`   | sets the tenant's state: `open`, `suspended` or `deleting`                                                          |
| `status`  | the state, the generation, whether it is in force, and each participant replica with the generation it acknowledged |
| `exclude` | under `deleting` only: takes a replica that has not acknowledged its cleanup out of the deletion                    |
| `approve` | approves another principal's planned `stopped` exclusion, under `operations.dual_control`, never one's own plan     |

| Flag                        | Meaning                                                                                          |
| --------------------------- | ------------------------------------------------------------------------------------------------ |
| `--state <STATE>`           | `fence`: `open`, `suspended` or `deleting`                                                       |
| `--expected-revision <N>`   | `fence`: the generation the change is made against                                               |
| `--data-plane <IDENTIFIER>` | `exclude`: the Data Plane's identifier                                                           |
| `--host <HOST_ID>`          | `exclude`: one replica's Host; every pending replica of the Data Plane when left out             |
| `--barrier <BARRIER>`       | `exclude`: `stopped` or `expired`, the barrier that keeps the replica from serving the tenant    |
| `--plan <PLAN>`             | `exclude --barrier stopped` under `operations.dual_control`: the plan another principal approved |

```sh
permguard tenants fence 1048293746102938 --state deleting
permguard tenants fence status 1048293746102938 -o json
permguard tenants fence exclude 1048293746102938 \
  --data-plane permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 --barrier expired
```

`status` under `-o json`, once the one replica of the tenant's Data Plane cleaned up after the zone was deleted:

```json
{
  "fence": {
    "tenant": "1048293746102938",
    "state": "deleting",
    "generation": 1,
    "in_force": true,
    "deletion": "out_of_service",
    "participants": [
      {
        "data_plane": "permguard://cluster.local/global/local-region/platform/data-plane/default",
        "host_id": "01a28323-9d18-714f-b2c8-f87866a768e0",
        "plane_id": "01a28323-9d18-7d1f-81a6-dd825575e0d1",
        "acknowledged_generation": 1,
        "cleanup": "cleaned"
      }
    ]
  }
}
```

A participant is every replica that has mirrored a zone of the tenant, or held a session of a membership that covers it; it stays listed until it is cleaned or excluded, whatever happens to its memberships.
`stopped` is the replica stopped, as the operator states it, recorded with the name; `expired` holds once its last mirror round is older, on the Control Plane's clock, than the `expire_after` it reported plus `time.max_clock_skew`.
After a `dr` restore, `expired` counts from no sooner than the moment `restore reconcile` settled the Control Plane's space: the replica may have run rounds with the lost Control Plane after the snapshot.
An exclusion revokes no membership.
Under `operations.dual_control` (`regulated`) a `stopped` exclusion asked without `--plan` is planned and refused `plan_approvals_missing`, naming the plan; another principal holding `tenants.fence` approves it with `tenants fence approve`, and the same exclusion runs again with `--plan`.

The restored Control Plane knows nothing else of what came after the snapshot, so look at two things before excluding a replica or deleting a tenant there.
If the `dataPlane.mirrors.expire_after` of a Data Plane was made longer after the snapshot, wait that long after the reconcile, or stop the replica and exclude it as `stopped`.
If a Data Plane began to mirror the tenant after the snapshot, `status` does not list it until its next mirror round: wait for that round, or stop it.

Deleting a tenant runs in this order: fence it `deleting`, detach the assignments that name it but the member assignments of the Data Planes' identities, retire its Identity Sources, release its holds, delete its ledgers and zones, wait until `status` shows every replica cleaned or excluded, revoke the grants and memberships that name it, then `gc tenant` on each Control Plane and, last, on the Authority Plane.

## gc

Runs garbage collection on demand, through a Host's Operations API: planned, then run from the plan.
The token is asked for the space `--space` names, under `gc.manage`.

```sh
permguard gc --space <IDENTIFIER> objects plan [OPTIONS] --out <FILE>
permguard gc --space <IDENTIFIER> objects run [OPTIONS] --confirm-file <FILE>
permguard gc --space <IDENTIFIER> tenant plan [OPTIONS] --tenant <TENANT> --out <FILE>
permguard gc --space <IDENTIFIER> tenant run [OPTIONS] --confirm-file <FILE>
```

`gc objects` is the Control Plane's object sweep: what no ref, transfer, hold or grace keeps.

| Flag                   | Meaning                                                                                                                              |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `--space <IDENTIFIER>` | the Control Plane's space collected, its token asked for it                                                                          |
| `--tenant <TENANT>`    | `objects plan`: the tenant of `--zone`, `platform` when left out, or an Account ID; `tenant plan`: the tenant deleted, an Account ID |
| `--zone <ZONE>`        | `objects plan`: only this zone, by id                                                                                                |
| `--ledger <LEDGER>`    | `objects plan`: only this ledger of the zone, by id                                                                                  |

```sh
permguard gc --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing objects plan --zone 0198f3bb-0000-7000-8000-000000000002 --out gc.plan
permguard gc --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing objects run --confirm-file gc.plan
```

`plan` changes nothing and prints the candidates, their bytes, and what is kept and why.
`run` is bounded, serialized with the background pass, and audited even when it removes nothing; it prints what was removed and kept, and the receipt.

`gc tenant` deletes a tenant's data on the Control Plane, the last step of deleting a tenant, under `gc.manage` on `plane/control/tenant/<tenant>/*`.

```sh
permguard gc tenant plan --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing --tenant 1048293746102938 --out tenant.plan
permguard gc tenant run --space permguard://acme.com/global/eu-west-1/platform/control-plane/billing --confirm-file tenant.plan
```

Both are refused `deletion_incomplete` unless the tenant is fenced `deleting`, its fence is in force, every participant replica is cleaned or excluded (`tenants fence status`), and the tenant holds no zone and no hold.
The tenant `platform` is never deleted: `gc tenant plan --tenant platform` is refused `invalid_argument`.
`run` checks every condition again in the catalog's own transaction, leaves the tenant's tombstone, a security mutation that keeps the fence's last generation and every participant's record and refuses every zone created under the tenant from then, then removes what its deleted zones left and the runs it received.

```json
{"class":"conflict","code":"tenant_deleted","message":"the tenant `1048293746102938` was deleted on this Control Plane: no zone is created under it again"}
```

Toward the Authority Plane's space, `--space <authority-plane>` on both, under `gc.manage` on `plane/authority/tenant/<tenant>`, the same commands revoke every token of the tenant and delete its identities and its retired Identity Sources.
They are refused `deletion_incomplete` while an assignment still names the tenant or one of its Identity Sources is not retired, so they run last, once its grants and memberships are revoked and the member assignments that name it detached:

```json
{"class":"conflict","code":"deletion_incomplete","message":"the gc job `tenant` planned nothing: assignments still name the tenant: permguard://cluster.local/global/local-region/platform/data-plane/default; detach them, and the member assignments of the Data Planes' identities, first"}
```

```sh
permguard gc tenant plan --tenant 1048293746102938 --space permguard://acme.com/global/eu-west-1/platform/authority-plane --out credentials.plan
permguard gc tenant run --space permguard://acme.com/global/eu-west-1/platform/authority-plane --confirm-file credentials.plan
```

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
| `--kube-token-file <FILE>` | the token for `--kube-api`                                                              |
| `--kube-ca <FILE>`         | the CA `--kube-api` is verified against                                                 |

```sh
permguard --host-endpoint https://pg-permguard-control-plane-host:5444 \
  --credential-cert reclaim.crt --credential-key reclaim.key \
  reclaim --space permguard://acme.com/global/eu-west-1/platform/control-plane/default run \
  --selector app.kubernetes.io/instance=pg,app.kubernetes.io/component=data-plane,permguard.com/group=billing \
  --job-template /etc/permguard-reclaim/job.json
```

The controller is an automated operator: a workload of type `administration`, `…/platform/identity-pool/default/workload/reclaim`, proved by its certificate, never by a JWT.
Its token is asked for the Control Plane the group follows, `--space`: it reads the group's memberships there under `membership.read`, and the frontier of their streams under `frontier.read`, which reads no record, the operations its own identity's assignments name.

Each removed replica's storage is drained first, and deleted only on proof.

<nav class="pgx-pager pgx-pager--previous-only" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./authority"><span>Previous</span><strong><b aria-hidden="true">←</b> Authority</strong></a>
</nav>
