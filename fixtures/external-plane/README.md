<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# A host built from the server kit

This workspace is a server assembled outside the Permguard repository, the way another repository assembles one.
It is also the template a new Nitro host starts from: a REME engine, an STS, a portal backend.
It registers a Plane of its own, `fixture`, beside the open-source Data Plane, through public interfaces alone.

`scripts/check-external-plane-fixture.sh` resolves, builds and tests it on every run of `scripts/test-profiles.sh`.

## What a host writes, and what it inherits

| The host writes                                | The kit gives it                                               |
| ---------------------------------------------- | -------------------------------------------------------------- |
| a `PlaneModule`: id, routes, background tasks  | listeners, TLS, admission, ordered start, drain and stop       |
| its section's keys, with `plane_setting_keys!` | layered configuration: file, environment, command line         |
| a typed business section, a `ConfigSection`    | parsing and validation before anything binds                   |
| a ring of its own and its custody rule         | the ring opened, rotated, journaled and published              |
| an artifact signed under that ring             | the protected header and the signature                         |
| what it keeps of its own                       | opened in its space, handed back to its routes and tasks alone |
| a table of its own, on `postgresql-s3`         | made and versioned beside the Host's, in its backups           |
| a stream of its own, sealed under that ring    | the stream run, shown and verified as Permguard's are          |
| an audit schema and the actions it registers   | the Host's audit trail, sealed, refusing undeclared actions    |
| the operations its routes authorize            | the caller authenticated; tokens and public grants decided     |
| the contract of a task of its own              | the task granted, approved and leased as Permguard's are       |
| an OpenAPI document of its routes              | a caller without standing refused before a route reads it      |
| nothing                                        | discovery and key routes, health, metrics, the Authority Plane |

## The files

| File                     | What it holds                                                               |
| ------------------------ | --------------------------------------------------------------------------- |
| `src/lib.rs`             | the Plane's module, its operation, its background task, and the edition     |
| `src/settings.rs`        | the Plane's listener keys and section, and its typed business settings      |
| `src/evidence.rs`        | its ring, the receipt it signs under it, and its audit schema               |
| `src/receipts.rs`        | what it keeps of its own, a count of its receipts on the volume             |
| `src/table.rs`           | the same count on `postgresql-s3`, in a table of its own                    |
| `src/journal.rs`         | a stream of its own, `fixture/receipts`, a line for each receipt            |
| `src/reports.rs`         | the contract of its own task, `fixture.report`, and what answers it         |
| `src/routes.rs`          | its business routes, authorized, beside the discovery routes the kit writes |
| `contracts/fixture.json` | its routes as OpenAPI, each with who may ask it                             |
| `migrations/`            | the steps of its table, never edited once released                          |
| `tests/edition.rs`       | the whole server served, asked, and stopped, from a program that owns it    |
| `tests/table.rs`         | its Plane served from `postgresql-s3`, its table read back                  |

## Starting a new host from it

1. Copy this workspace into the new repository and rename `fixture` to the Plane's id, `reme` for instance.
   The id names everything the Plane owns: `runtime.planes`, its section `remePlane:`, its settings `PERMGUARD_REME_*`, its rings `reme.<purpose>`, its audit actions `reme.<verb>`, its operations `reme.<verb>` and its tasks `reme.<verb>`.
   The Host refuses a ring, an action, an operation or a task that is not named under the Plane.
2. Depend on the kit by tag rather than by path: `permguard-server`, `permguard-core` and `permguard-host` from the Permguard repository.
3. Write the business routes in `src/routes.rs`, and a `PlaneTask` for each piece of background work.
   State each route in the OpenAPI document `PlaneModule::contracts` hands in: its `x-permguard-endpoint` names the Plane, the credential it takes, the operation and the resource.
   The credential is `access token`, or one the transport lets anyone ask under: `no`, and `certificate`, `peer session` and `recovery certificate`, whose proof the route's handler asks for itself.
   A route or a gRPC service no document states stops the Plane's start, and the refusal names it; so does an operation that states no credential, one of another name, or another Plane.
   A gRPC method without an HTTP twin is stated in the document's `x-grpc-unmapped-rpcs`, with an `x-permguard-endpoint` of its own.
   The start knows a gRPC service by its name alone: a method of it no document states is not served, and answers `UNIMPLEMENTED`.
   State each custom method your handler reads from a parameter, `{name}:verb`: the server cannot see one you leave out.
   An identifier may hold a colon, so when `{name}` is stated alone with the same HTTP method, a verb no document states is asked under what you stated of `{name}`.
   Name the routes a client reads before the Plane is ready, its public keys say, in `PlaneModule::open_routes`: every other one answers `plane_not_ready` until then.
4. Declare in `PlaneModule::declaration` which rings the Plane keeps, what it signs under them, which public keys it reads, which audit schema it records under and which operations its routes authorize.
   A handle the Plane did not declare is refused.
   `Declaration::keeps_ring` names the ring, `reme.<purpose>`, and the custody it is opened under: `RingCustody::Default` takes the Host's, `RingCustody::Credential` also refuses, under `regulated`, any but a PKCS#11 token or a KMS.
   When the Plane's configuration turns its signing off, it declares `Declaration::turns_ring_off` in its place, and the signer is `None`.
   A Plane that signs under a ring and declares neither does not start, and the refusal names the ring.
   A task of its own is a static `Contract`: its name, its version, which role provides it, the kind of membership a grant of it makes, if any, and the ring of the provider that seals a stream the task ships.
   `Declaration::task` declares the side the Plane takes, and `Registration::serve_task` hands the Host what answers its messages, as `src/reports.rs` does.
   Bring `permguard_membership_server::surface()` in `PlaneModule::host_surfaces`: a task is granted in a membership, and a Host without them runs none.
   Every coordinator of the same server can then grant the task and approve it; a server without the Plane refuses it as `task_unserved`, naming it.
   The kit has no client yet for the member's side of such a task: only a coordinator's side is answered.
5. Open what the Plane keeps of its own in `PlaneModule::open`: it is called when the Host holds its storage, once for each space the Plane runs in, and before anything is served.
   `Opening::data` says where on the volume, a directory a backup takes; on `postgresql-s3`, `Opening::backend` carries the handles the backend's adapters made.
   There its tables are its own too, as `src/table.rs` shows: a `Schema` under the Plane's id, handed to the backend with `permguard_host_postgres_s3::open_with`, whose `Plane::kind` is `None` for a Plane that runs in no space.
   A Plane whose Host holds memberships, as this one does for its task, names `memberships` among its `needs`, and its binary links what keeps them, `permguard-membership-postgres`; one that receives streams does the same with `streams` and `permguard-stream-postgres-s3`.
   The Host records their version under that id, checks it at every start and takes the tables in its backups; it names no Plane and reads none of them.
   A development server that generates its material there selects its Planes with `runtime.planes`: left out, a credential is made for every Plane of Permguard, and their names are asked for.
   Its routes and tasks read it back by its type, with `PlaneContext::state`; no other Plane reaches it, and an error stops the start, naming the Plane.
6. Open each stream of its own there too, with `PlaneStreams` of `permguard-stream`, as `src/journal.rs` does, and declare it with `Declaration::stream`.
   A stream's batch `typ`, its record domain, its ring and its task are named under the Plane, `reme.<name>`, and the engine refuses any that is not.
   The start is refused when the Plane opens a stream it does not declare, or seals one under a key set it does not declare.
   The engine keeps what a Host writes on files alone: on `postgresql-s3` a Plane writes no stream, and declares none.
   A Plane that runs in no space keeps its streams in the Host's.
   Bring `permguard_stream_server::surface()` in `PlaneModule::host_surfaces`, and `GET /host/v1/streams` shows them beside Permguard's.
   Give the engine's check of them in `PlaneModule::stream_verifier`: the binary's `streams verify` reads a copy of one with it, and a binary none of whose Planes gives one has no such command.
7. Compose the edition with the Planes it needs: its own, and any open-source Plane reused as it is.
8. Give the binary a `main` that runs the edition with the kit's default features, which add the command line and the process's signals:

```rust
#[tokio::main]
async fn main() -> std::process::ExitCode {
    edition(Default::default())
        .with_process_signals()
        .with_authority_client()
        .run()
        .await
}
```

## Configuring it

The Plane's listeners are read from its own section, and its business settings from a typed section beside it:

```yaml
fixturePlane:
  public:
    http:
      addr: 0.0.0.0:9443
      tls:
        cert: certs/fixture.pem
        key: certs/fixture.key
    grpc: 0.0.0.0:9444
fixture:
  greeting: hello
operations:
  keys:
    enabled: true
    publish_ahead: 5m
    rotate_every: 1h
    retain: 2h
```

Every key of the section is also a setting, so `PERMGUARD_FIXTURE_HTTP_ADDR=0.0.0.0:9443` in the environment does what the file does.
`operations.keys.enabled` turns on the Host's own ring, which signs the start of each run of a stream: a Host without it keeps no stream, and this Plane then hands out no receipt.
A section the Plane does not own is refused, and so is a business section that does not validate, before anything binds.

## Authorizing its routes

A route the Plane does not leave open names an operation of its own, and asks the Host before it does anything:

```rust
pub const ISSUE_RECEIPT: PlaneOperation = PlaneOperation::new("fixture.receipt.issue", Class::Write);

async fn receipt(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    let principal = match served.authorization.authorize_by(
        &actor,
        ISSUE_RECEIPT.name,
        &Resource::plane("fixture"),
    ) { /* a denial answers its own status */ };
    // ...
}
```

`ActorOf` is the caller the surface authenticated, and the Plane's registration hands the `Authorization`.
The operation applies under `plane/fixture` alone, never on the Host or another Plane.
A caller is let in by a token one of whose `authorization_details` holds the operation on a selector that covers `plane/fixture`, or by a public grant of this Host:

```yaml
host:
  authz:
    public:
      - operations: [fixture.receipt.issue]
        selector: plane/fixture
```

The class decides what a public grant may name, as it does for Permguard's own operations: an `Administrative` operation never, a `Write` one under the `development` profile only, nothing under `regulated`.
A public grant of an operation no Plane of this binary declares stops the start.

An Authority Plane in the same binary lets an assignment name the operations its Planes declare.
An Authority Plane in another process learns them from its own configuration:

```yaml
authorityPlane:
  operations: [fixture.receipt.issue]
```

## Trusting the partition's Authority Plane

A host names no Authority Plane of its own: it names the partition's Platform Plane, which names the Authority Plane, and verifies tokens against that one alone.

```yaml
platform:
  url: https://platform.example.com:11443
  identifier: permguard://example.com/global/eu-west-1/platform/platform-plane
  anchor: certs/anchor.pem
```

`with_authority_client()` reads the Platform Plane's document into the Host's platform record, then fetches the key sets and status lists of the Authority Plane it names, each server proved under `anchor`.
`authority` in a host's configuration is refused at start, naming `platform`.

## Running the check

```bash
scripts/check-external-plane-fixture.sh
```

It refuses a build that links what the kit and a Plane's module do not bring, a command-line parser or an OTLP exporter for instance, and one past its package budget.
