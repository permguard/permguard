<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The Compose lab

The lab runs one Permguard partition in Docker Compose, `permguard://cluster.local/global/local-region/platform`, from the binaries of this checkout.
It is a test authority on its own network: the development profile, never a template for a deployment.

## What it starts

Every split profile starts in the order the platform needs, each step waiting on the one before it to answer:

| Step | Service                          | What it is                                                                                            |
| ---: | -------------------------------- | ----------------------------------------------------------------------------------------------------- |
|    1 | `lab-ca`                         | The lab's CA, the domain's CA of the partition: its key in a volume no other service mounts           |
|    2 | `platform-plane`                 | The Platform Plane, alone on its Host: it names the Authority, Audit and Inventory Plane              |
|    3 | `authority-plane`                | The Authority Plane, alone on its Host, its first administrator bootstrapped offline before it serves |
|    4 | `lab-permissions`                | The administrator: the permissions of the Hosts and Planes, its own, the two applications             |
|    5 | `audit-plane`, `inventory-plane` | The Audit and Inventory Planes, each on its Host                                                      |
|    6 | `control-plane`                  | The Control Plane's Host, `…/control-plane/default`, the partition's first                            |
|    7 | `lab-catalog`                    | The administrator: the zones, ledgers and policies, each Data Plane's own identity                    |
|    8 | the Data Planes                  | Each Data Plane's Host, `…/data-plane/<service>`                                                      |
|    9 | `lab-enroll`                     | The administrator grants each Data Plane at its Control Plane; each joins at start                    |

The all-in-one profile runs every Plane in one Host instead, the Platform Plane first.

| Profile             | The Control and Data Planes                                      |
| ------------------- | ---------------------------------------------------------------- |
| `all-in-one`        | One Host running every Plane of the partition                    |
| `split-plane`       | One Control Plane, one Data Plane                                |
| `multi-data-plane`  | Two Data Planes on one ledger                                    |
| `multi-group`       | Two Data Planes, each its own zone                               |
| `temporal-replicas` | Two temporal Data Planes, each importing what the other recorded |

## Who proves what

Each Host makes its identity with `permguard host identity provision`, then a key for itself and for each Plane it runs, on its own volume.
It sends each request to `lab-ca`, which signs a certificate whose one URI SAN is the identifier, `…/host/<host_id>` for the Host and the Plane's for each Plane, beside the DNS name its listeners answer to.
No key leaves the Host that made it.
A Host names only the Platform Plane, its `url`, `identifier` and `anchor` (the lab's CA): it reads the Authority, Audit and Inventory Plane from its document and proves each by its credential.
The Platform Plane names the lab's CA as the infrastructure's Identity Source, `local`, of kind `x509`.

The Authority Plane gets the lab's CA once, offline, after a first start that lays its state out and stops: the bootstrap bundle, `pki/bootstrap.yaml`, carries the source `local`, the identities of the Hosts and Planes admitting it, and the first administrator, a person proved by a certificate of `local`.

```bash
permguard authority bootstrap --volume <its volume> --server-config <its configuration> --file bootstrap.yaml   # on files
permguard authority bootstrap --server-config <its configuration> --file bootstrap.yaml                          # on PostgreSQL and S3
```

Everything after goes through its API, as that administrator, with its certificate: the permissions the Hosts, the Planes and the administrator itself hold toward the Control Plane, the Audit and the Inventory Plane, the zones and ledgers, each Data Plane's exact identity toward its Control Plane, and the grants.
Permguard keeps no secret of any of them: every caller proves itself with a certificate of the lab's CA.
Two applications decide on the Data Planes: `lab-client`, `…/identity-pool/default/workload/lab-client`, of type `application`, and `lab-app`, `…/identity-pool/default/application/lab-app`, of type `administration`, each with a certificate.
The Data Planes' listeners are mutual TLS, `client_auth: credential`: each application shows its certificate, and its token is bound to it, so a token file `lab-client` keeps is given with that certificate.

## Running it

```bash
scripts/compose-lab.sh                    # every profile, its end to end and its checks, then removed
scripts/compose-lab.sh split-plane        # one profile
task lab:up PROFILE=split-plane           # one profile, left running
docker compose -f docker-compose.lab.yml run --rm lab pg authority whoami   # the administrator's CLI
task lab:clean                            # everything removed, volumes included
```

Every Plane is reached by its service name on the lab's network, and the Platform Plane's document names them so: a client on the host cannot follow it, so a command runs in the `lab` service, as the administrator, as above.

Every profile proves the same end to end (`permguard-lab assert <profile> e2e`), then its own checks:

- `permguard inspect` proves the Platform, Control and Data Planes by their identifiers; every other command proves the Plane it reaches before it sends anything.
- `permguard authority whoami` names the administrator; `lab-client` and `lab-app` are named by the tokens the Authority Plane issues them, each bound to its certificate's key.
- Each Data Plane holds two grants by its exact identifier and two active memberships.
- Each Data Plane decides with `lab-client`'s token and with `lab-app`'s, and refuses a call with no credential.
- The decisions are read back at the Control Plane.
- `permguard audit hosts` hears every Host live, with no gap and no fork, and the Audit Plane's quarantine is empty.
- `permguard inventory show` shows every Host and the Data Planes they run.

The variants, each a Compose file added to `docker-compose.lab.yml`:

| Variable                | File                                                    | What changes                                                                            |
| ----------------------- | ------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `SPIFFE=1`              | `docker-compose.lab.spiffe.yml`                         | The Data Plane's Host proved by X.509-SVIDs from a SPIRE agent, mapped by `local-spire` |
| `EGRESS=1`              | `docker-compose.lab.egress.yml`                         | The Authority Plane's fetches through a forward proxy, its spans to a collector on TLS  |
| `BACKEND=postgresql-s3` | `docker-compose.lab.postgresql-s3.yml`, `.replicas.yml` | The Control and Authority Planes on PostgreSQL and S3, two Control Plane instances      |
| `BACKEND=import`        | `docker-compose.lab.import.yml`                         | The Control Plane on files, then its volume imported into PostgreSQL and S3             |
| `ROTATION=1`            | `docker-compose.lab.rotation.yml`                       | The all-in-one's keys replaced every two minutes                                        |

`DRILLS=1` runs the resilience drills on PostgreSQL and S3, `SHIP_DRILLS=1` the shipping drills on the multi-data-plane, and `scripts/drill-restore.sh` the restore drill.

## SPIFFE

With `SPIFFE=1` the split-plane profile adds a SPIRE server, signing under a fixed root the lab's CA makes, and a SPIRE agent with the Unix workload attestor.
The Data Plane's Host reads two SVIDs from the Workload API, `unix:///run/spire/sockets/agent.sock`: `spiffe://cluster.local/global/local-region/platform/host/<host_id>` for its own space, named once its identity is made, and `spiffe://cluster.local/global/local-region/platform/data-plane/data-plane` for its Data Plane.
The Identity Source `local-spire`, of kind `spiffe` and type `administration`, holds the root and the rule `spiffe://cluster.local/global/{region}/platform/{kind}/{name}` → `permguard://cluster.local/global/{region}/platform/{kind}/{name}`.
The Platform Plane names it among the infrastructure's sources beside `local`, through `LAB_INFRASTRUCTURE`, which `docker-compose.lab.spiffe.yml` sets: without it in the Platform Plane's record, a Host proved by an SVID refuses to start.
The Hosts' identity admits it beside `local`, and the Data Plane has an exact identity of its own admitting it alone, its subject the SPIFFE ID.

## Egress

With `EGRESS=1` the split-plane profile's Authority Plane reaches what lies outside its network through a forward proxy alone (`req4-egress-proxy-otlp-tls.md`), and no certificate in it comes from SPIFFE.

| Service          | Networks                           | What it is                                                                                  |
| ---------------- | ---------------------------------- | ------------------------------------------------------------------------------------------- |
| `egress-proxy`   | the lab's, `egress-outside`        | Squid: `CONNECT` to port 443 of `egress-outside` alone, for the Basic user `permguard`      |
| `idp-outside`    | `egress-outside`, `10.231.79.10`   | The issuer `https://idp.outside.test`, and `…/by-name`: a discovery document and a JWKS     |
| `idp-inside`     | `egress-inside`                    | The issuer `https://idp.inside.test`, reached directly through `bypass: .inside.test`       |
| `otel-collector` | the lab's                          | OTLP over gRPC on TLS, its certificate from the lab's CA, every span printed                |

The Authority Plane joins the lab's network and `egress-inside`, never `egress-outside`: it resolves `idp.outside.test` to `10.231.79.10` itself, through `extra_hosts`, checks it against `authorityPlane.egress.allow` and names it on `CONNECT`, and it has no route to it.
Both issuers serve under a CA of their own that the lab's CA makes beside it, which their `oidc` sources, `outside-idp` and `inside-idp`, of type `application`, trust as `tls.anchor` alone.
The proxy's password is in the Authority Plane's secret store, `egress-proxy-password`, and every setting is given by its `PERMGUARD_AUTHORITY_EGRESS_*` and `PERMGUARD_OTEL_*` name.

`scripts/compose-lab.sh` proves, after the end to end:

- each source holds its issuer's key, by its `kid` and thumbprint, read from the URL its discovery document names;
- the Authority Plane's Host has no route to the outside issuer, and reaches the inside one;
- the proxy's log has a tunnel for `permguard` to `10.231.79.10:443`, and none to the inside issuer;
- the collector printed spans of the service `permguard`;
- with the proxy stopped, `inside-idp` is read again on the fetcher's schedule, within five minutes, keeping no failed fetch, while `outside-idp`'s read fails, kept on it as `fetch_failed` since the proxy stopped, its reason saying the platform's egress failed and naming neither the proxy, its port, an address of the lab's networks nor its password, and said as `authority.fetch_failed` in the Authority Plane's log, which names the proxy, and the JWKS it read last still serves;
- with the Authority Plane started again under `resolve: proxy`, it says so at `warn`, and a third source, `outside-by-name`, is read through a tunnel to `idp.outside.test:443`, a name the proxy resolved.

The logs each proof reads are kept under `target/compose-lab`, `split-plane-egress.*`.

## Observability

`COMPOSE_PROFILES=<profile>,observability` adds Prometheus, Loki, Promtail, Tempo and Grafana, on the host's loopback.
Prometheus finds every Host of the lab by its service name; `task lab:where` prints the addresses.
