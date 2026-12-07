<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# A host built from the server kit

This workspace is a server assembled outside the Permguard repository, the way another repository assembles one.
It is also the template a new Nitro host starts from: a REME engine, an STS, a portal backend.
It registers a Plane of its own, `fixture`, beside the open-source Data Plane, through public interfaces alone.

`scripts/check-external-plane-fixture.sh` resolves, builds and tests it on every run of `scripts/test-profiles.sh`.

## What a host writes, and what it inherits

| The host writes                                | The kit gives it                                            |
| ---------------------------------------------- | ----------------------------------------------------------- |
| a `PlaneModule`: id, routes, background tasks  | listeners, TLS, admission, ordered start, drain and stop    |
| its section's keys, with `plane_setting_keys!` | layered configuration: file, environment, command line      |
| a typed business section, a `ConfigSection`    | parsing and validation before anything binds                |
| an artifact signed under a ring of its own     | the ring opened, rotated and published; the JWS header      |
| an audit schema and the actions it registers   | the Host's audit trail, sealed, refusing undeclared actions |
| nothing                                        | discovery, health, metrics, the volume, the Authority Plane |

## The files

| File               | What it holds                                                                   |
| ------------------ | ------------------------------------------------------------------------------- |
| `src/lib.rs`       | the Plane's module, its background task, and the edition that composes it       |
| `src/settings.rs`  | the Plane's listener keys and section, and its typed business settings          |
| `src/evidence.rs`  | the receipt it signs under `fixture.attest`, and its audit schema               |
| `src/routes.rs`    | its business routes, and the discovery document and key set every Plane answers |
| `tests/edition.rs` | the whole server served, asked, and stopped, from a program that owns it        |

## Starting a new host from it

1. Copy this workspace into the new repository and rename `fixture` to the Plane's id, `reme` for instance.
   The id names everything the Plane owns: `runtime.planes`, its section `remePlane:`, its settings `PERMGUARD_REME_*`, its rings `reme.<purpose>` and its audit actions `reme.<verb>`.
   The Host refuses a ring or an action that is not named under the Plane.
2. Depend on the kit by tag rather than by path: `permguard-server`, `permguard-core` and `permguard-host` from the Permguard repository.
3. Write the business routes in `src/routes.rs`, and a `PlaneTask` for each piece of background work.
4. Declare in `PlaneModule::declaration` what the Plane signs, which public keys it reads and which audit schema it records under.
   A handle the Plane did not declare is refused.
5. Compose the edition with the Planes it needs: its own, and any open-source Plane reused as it is.
6. Give the binary a `main` that runs the edition with the kit's default features, which add the command line and the process's signals:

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
```

Every key of the section is also a setting, so `PERMGUARD_FIXTURE_HTTP_ADDR=0.0.0.0:9443` in the environment does what the file does.
A section the Plane does not own is refused, and so is a business section that does not validate, before anything binds.

## Trusting an Authority Plane elsewhere

A host that runs no Authority Plane of its own verifies tokens against the issuer `authority.url` names:

```yaml
authority:
  url: https://sts.example
  external: true
```

With `external: true` the Authority Plane of this binary stays dormant whatever its listeners say, and keys and status lists are fetched from the issuer.
The start refuses `external` without `url`, and `external` beside `authority` selected in `runtime.planes`: one issuer is trusted.
Leave `external` out and the binary runs its own.

## Running the check

```bash
scripts/check-external-plane-fixture.sh
```

It refuses a build that links what the kit and a Plane's module do not bring, a command-line parser or an OTLP exporter for instance, and one past its package budget.
