<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html) as described in
[compatibility policy](docs/compatibility.md).

Release notes on GitHub are generated from commit subjects. This file is the other half: what changed
for somebody *running* Permguard — a setting that moved, an exit status that gained a meaning, a
default that is no longer the same. Nothing enforces it: write the bullets under *Unreleased* while
the change is fresh, and `scripts/prepare-release.sh` gives them their version number when a release
is cut.

## [Unreleased]

### Added

- **`permguard authority revocations list` and `revoke-host`.**
  The first prints the Hosts revoked and the keys denied, each with its cause and when; the second revokes a compromised Host, until now a call to the API alone.
  Nothing undoes it, and it asks no confirmation.
  A Host revoked already is answered as such, exit `0`: after a lost answer, run it again.
  They ask `tokens.read` and `tokens.revoke` on `plane/authority`, as the API does.
- **`permguard authority revocations export` and `apply` carry the revoked Hosts to another Authority Plane.**
  An Authority Plane that starts with new state gives a token to every Host the old one had revoked, until they are revoked there too.
  `export` writes them to a new file; `apply` revokes each one that is not revoked already, and `--dry-run` says how many.
  A file of another trust domain or partition, or one that is not whole, is refused before anything is revoked; a run that stopped is completed by running it again; a Host refused is exit `2`, `revocations_refused`.
  The keys denied are not in the file, and a warning says how many there are.
- **For Rust callers, the Authority Plane's client reads the revocations and revokes a Host.**
  `permguard_client::authority::Management` has `revocations` and `revoke_host`, over REST and gRPC; a type of yours that implements the trait adds the two.
  `HostRevoked`, what the second answers, is in `permguard_authority_contract::revocations`, and no more in `permguard_authority_plane::authority`.

### Changed

- **A database of 0.4.4 or earlier is not read: a server on `postgresql-s3` starts on an empty schema and an empty prefix.**
  Each owner keeps its own tables from its own first step: the Host's no longer hold those of the memberships and of the streams, which only a server of the Control Plane has.
  A start, `permguard database migrate` and every offline command that opens the backend refuse a database an earlier release set up, and change nothing in it; `permguard database status` and `plan` say so, with exit status `2`.
  Before the upgrade, **export the ledgers with the release that wrote it**, for nothing converts it; then state an empty `storage.postgresql.schema` and an empty `storage.s3.prefix`.
  A backup of such a database is restored with the release that made it.
- **On `postgresql-s3`, a server older than PostgreSQL 13 is refused when a connection opens, with its version.**
  Before, a start on PostgreSQL 12 stopped at `function gen_random_uuid() does not exist`, perhaps with some tables made.
  The documentation states the oldest version, and that a pooler in transaction mode is not supported.
- **A Plane that serves a route no contract states does not start.**
  Before, such a route was served, and only its own handler decided who may ask it.
  Every route of the shipped Planes, of the Operations API and of the Peer API is stated, so nothing changes for them.
  A Plane written outside this repository hands in its OpenAPI documents with `PlaneModule::contracts`, and builds its routes with `permguard_server::plane::Routes`.
  What it answers before it is ready beside its health, version and discovery, its public keys say, it names with `PlaneModule::open_routes`.
  Otherwise its start fails with `the <plane> serves what no contract states, so nothing says who may ask it: GET /<path>`.
  The start also fails, naming the operation, when a document the Plane brings states no credential for it, one the server does not know, or a Plane other than its own.
  A gRPC service is known at the start by its name alone: it starts when a document states one of its methods, and a method no document states is answered `UNIMPLEMENTED` whoever calls it.
  A custom method, `{name}:verb`, that a handler reads and no document states cannot be seen: it is asked under what the document states of `{name}`.
- **The Helm chart checks the Platform, Audit and Inventory Plane as it checks the Control Plane.**
  Before, a wrong value of theirs rendered, and the Pod restarted for ever or lost its identity with its `emptyDir`.
  An Audit or Inventory Plane on `postgresql-s3` is refused at render without its database, its bucket, its secret store or a custody that seals its keys, with a volume beside it, and under a backend that is none.
  From `production` the Platform, Audit and Inventory Plane are refused without a volume: set `persistence.enabled`, or `<plane>.persistence.enabled`.
  `<plane>.hostListener.enabled` asks for its Secret in every workload, and a backend is stated in `<workload>.storage.backend` alone.
  The Platform Plane and an all-in-one that runs a Data Plane keep their state on their volume, so another backend than `files` stated for them is refused.
  `hostControls.storage.backend`, `.postgresql` and `.s3` are refused: they stated one store for every Host of the release.
- **The Helm chart's all-in-one runs the Planes its configuration names.**
  Its environment named all six, so `authorityPlane.enabled: false` published the Authority Plane elsewhere and still ran one, and `allInOne.extraConfig.runtime.planes` was not read.
  Its credentials, its ports, its Services, its NetworkPolicy and what its Platform Plane publishes are those of these Planes too.
  A list that contradicts `authorityPlane.enabled`, that names no Plane, or whose `extraConfig` states the section of a Plane it does not run is refused.
- **The Helm chart refuses a store the all-in-one would not use.**
  `allInOne` describes its one workload, and a `storage.backend` of `postgresql-s3` stated for a Plane of its own beside it was ignored in silence, with the state on the all-in-one's volume.
  Every other value of a Plane's workload is still passed over there, so one values file serves both shapes, and the notes of the release name the `extraConfig`, the `extraEnv` and the `assurance` that are not in force.
  `authorityPlane.publicUrl`, new in this version, is the issuer of its Authority Plane too.
- **A change of one Plane in the Helm chart, or of the chart's version alone, restarts no other workload than one that reads it at its start**: the Platform Plane, another Plane's address; a Data Plane group, that of the Control Plane it follows; every workload, the Platform Plane's.
- **The Helm chart's development install composes the signing rings of every Host.**
  Only the Control Plane, the Authority Plane and the all-in-one had `operations.keys`; the Platform, the Audit and the Inventory Plane, and every Data Plane group, had none.
  Such a Host registers nowhere, so its audit trail never reached the Audit Plane, and a group joined no Control Plane unless its values stated the rings.
  Above development nothing is composed, as before.
- **The Helm chart refuses a workload above `development` whose audit trail would go nowhere.**
  A workload, or a Data Plane group, whose Host has no `operations.keys` rendered, and only a warning at its start said that it registers nowhere and ships no trail.
  The render now stops and names the value: state `operations.keys.enabled: "true"`, with `publish_ahead`, `rotate_every` and `retain`, in the `extraConfig` of every workload, `dataPlane.extraConfig` for every group.
  An upgrade is refused before anything changes in the cluster.
  `values-production.yaml` states them for the Control Plane and the Data Plane groups too, which had none there.
  A server started without the chart keeps the warning alone.
- **The Helm chart keeps the volume of every single workload, as it keeps those of the Data Plane groups.**
  Before, an uninstall deleted the claim of the Control, Platform, Audit and Inventory Plane and of the all-in-one, with the keys, the state and the trail in it, and so did an upgrade that turned the workload off.
  Each carries `helm.sh/resource-policy: keep` now, and with `persistence.perReplica` its StatefulSet says `Retain`.
  From a release of this version on, no such upgrade, no rollback between its own revisions and no uninstall deletes them: list them with `kubectl get pvc --selector app.kubernetes.io/instance=<release>`, and delete them with `kubectl delete pvc` once nothing needs them.
  The same release installed again in its namespace takes them back, and a release of another name is refused them, and the names kept in `<fullname>-names`, with the commands that hand them over.
  A claim 0.4.4 made has no annotation until this version is applied, so annotate it before the upgrade, and turn no workload off in that same upgrade: `kubectl annotate pvc <name> helm.sh/resource-policy=keep`.
  After a rollback to 0.4.4 an uninstall deletes the claims again, annotated by hand or not: Helm reads the manifest it stored.
  Helm 3 does not roll back to a revision whose claim was kept meanwhile, and says `no PersistentVolumeClaim with the name "…" found`: turn the workload on again with an upgrade there.
- **An upgrade of the Helm chart no longer changes the claim template of a StatefulSet.**
  The template carried the chart's version among its labels, and Kubernetes refuses an update of it, so an upgrade to another version failed for every Data Plane group that keeps a volume and for `persistence.perReplica`, with `updates to statefulset spec for fields other than … are forbidden`.
  A new StatefulSet's names no version, and one that runs keeps the labels it was made with.
  A tool that renders the chart without the cluster, as `helm template` does, cannot read them: for a release made by 0.4.4 or earlier delete the StatefulSet once with `kubectl delete statefulset <name> --cascade=orphan`, which leaves its Pods and its claims, and apply the new one.
- **The Helm chart gives the Authority Plane a workload of its own.**
  Before, it ran in the Control Plane's Pod, under that Host's identity and on its volume.
  `authorityPlane` has its own credentials, `authorityPlane.credentials.host` and `.authority`, its own TLS, storage, volume, Service, `<fullname>-authority-plane`, NetworkPolicy and disruption budget, and the image `authority-plane`.
  `authorityPlane.enabled`, true by default, now runs a workload, so a release of Data Planes alone that read nothing of it gains one: where the partition's Authority Plane runs elsewhere, set it false.
  The address every token names as its issuer moves with it: `authorityPlane.publicUrl` states it, for an issuer that outlives a Service's name.
  A release that runs the Authority Plane publishes no other: a different `platformPlane.authority.url`, which made every Host refuse every token, is refused.
  What the values said in the Control Plane's place is refused by its name, with where it goes: `controlPlane.credentials.authority`, `controlPlane.ports.authority`, `controlPlane.assurance.custody.tokens`, `controlPlane.extraConfig.authorityPlane`, the ring `authority.tokens` of `controlPlane.extraConfig.operations.keys.rings`, and `PERMGUARD_AUTHORITY_*` and `PERMGUARD_KEYS_TOKENS_CUSTODY` in `controlPlane.extraEnv`.
  Where no Control Plane's workload runs, beside the all-in-one for one, they are passed over, as before.
  `helm upgrade --reuse-values` holds none of the new defaults and is refused: upgrade with `--reset-then-reuse-values`, or with the release's own values file.
  The Authority Plane signs under its own Host's keys: outside development state them in `authorityPlane.extraConfig.operations.keys`, as `values-production.yaml` does, or it signs no token.
  An autoscaled Control Plane no longer scales the Authority Plane with it: on `storage.backend: postgresql-s3` state `authorityPlane.replicaCount`.
- **An upgrade of a Helm release of 0.4.4 that ran the Authority Plane takes steps of its own, before and after it.**
  The Authority Plane starts empty, and its state moves by hand: **export it first, with 0.4.4 running**, for nothing reads it afterwards.
  The Control Plane and the all-in-one keep their volume, and with it their Host's identity, the ledgers, the grants and the memberships.
  1. With 0.4.4 running, export the Identity Sources and the identities, of `platform` and of each tenant, then the audit trails, and last the revoked Hosts.
  2. Annotate the claims of 0.4.4 with `helm.sh/resource-policy=keep`, and turn no workload off in this upgrade.
  3. Stop the Control Plane, or the all-in-one, and copy its volume: it is the only way back.
  4. Take the Authority Plane off that volume with this version's `permguard host spaces remove`, never with that of 0.4.4: this one keeps what the next Authority Plane of that Host publishes above.
  5. Upgrade with `--reset-then-reuse-values` or the release's own values file, and **neither `--wait` nor `--atomic`**, `--rollback-on-failure` in Helm 4: the new Authority Plane waits for a credential issued with the `host_id` it makes, and the second would roll the release back.
  6. Run `permguard authority bootstrap`, apply the exports without their `revision:`, and at once the revoked Hosts.
  7. On every Host that keeps its state, `permguard host --host <Host> authority trust --identity sha256:<fingerprint>`, with the fingerprint of the new Authority Plane's Host: until then that Host accepts no token.
     The all-in-one keeps its Host's identity, so neither it nor a Host that follows it takes this step.

  On `storage.backend: postgresql-s3` no database of 0.4.4 is read: each workload states a new `schema` and a new `prefix`, and what the Control Plane held is exported and imported too.
  The notes of the upgrade say these steps where the release that ran can be read, and `helm upgrade --dry-run=server` prints them before anything is applied.
  The whole procedure, with the commands and the way back from each step, is on [docs.permguard.com](https://docs.permguard.com).
- **The Helm chart refuses what two workloads would share, and what a workload's server does not take.**
  Two Hosts on one PostgreSQL schema, or on one prefix of a bucket or one inside the other's, are refused at render, wherever the values, `extraConfig` or `extraEnv` say so: an upgrade that gives the Authority Plane the Control Plane's database states a `schema` and a `prefix` for it.
  A workload other than the all-in-one runs its own Plane alone: another one named in its `runtime.planes` is refused, and so is a section of another Plane in its `extraConfig`, or a variable of another Plane in its `extraEnv`.
  A Data Plane group that states a backend other than `files` is refused, as its server refuses to start on it.
  `authorityPlane.tls` beside an `authorityPlane.credentials.authority` whose key is a file of its Secret is refused: the listener serves that credential, and nothing read the other.
  `autoscaling.enabled` of the Platform, Audit and Inventory Plane, which left the count to an autoscaler nobody made, is refused: state `replicaCount`.
- **The Helm chart's Control Plane may take an SVID.**
  It no longer runs the partition's Authority Plane, so its Host and itself may be proved by the SPIFFE Workload API, and where every source of the infrastructure is `spiffe` they must be, or an `x509` source is named.
  Nothing else asks for SPIFFE.
- **For a gRPC method a document writes in `x-grpc-unmapped-rpcs`, the entry says who may ask it.**
  Each carries an `x-permguard-endpoint`, as an operation does.
- **A membership's task a server does not know is refused as not served, by its name.**
  Before, a grant that named one was refused `invalid_argument`, and a record that named one was refused as malformed, whoever wrote it.
  A grant, an approval, a join or a revision in force that names a task neither Permguard's own nor one a Plane of the server brings is now refused `task_unserved`, naming the task; a text that is no task's name is still `invalid_argument`.
  A signed task that names as its provider the role its contract has consume it is refused `task_unserved` too.
  A member records the other memberships of the same join, and a revision that ends a membership is still taken.
  In `contracts/openapi/host.json` a task's `type` is a name with a pattern, before a closed list.
- **For Rust callers, the tasks of a membership come from the Planes a server runs.**
  A Plane declares its side of a contract with `Declaration::task`, in place of `handles_task` and `uses_task`; a task of its own is named `<plane>.<verb>`, and any other is refused when the Plane registers.
  `TaskType` is a name; `Task` says which role provides it; `permguard_host::tasks::contracts::Contracts` takes the place of `Capabilities`.
  What serves a task states its contract, `permguard_decisions::stream::DECISIONS_SHIP` and its like, and the memberships state Permguard's five in `permguard_host::membership::contracts`.
  A Host built by hand is given the contracts it knows with `Host::builder().contracts(..)`, those of `permguard_host::membership::contracts::contracts()` for the memberships of Permguard; without them it registers no Plane that declares a task of Permguard.
  A contract names no key set any more: what serves the task says it beside the contract, with `Contract::signed_under`.
  A descriptor whose ring is not the one its task is signed under is refused as before.
  A Plane that provides a task declares it with `Declaration::provides_task`, which states both: a Data Plane beside a Control Plane that declares `policy.mirror` with `Declaration::task` alone finds no ring to verify its copies under, and does not mirror it.
  The start is refused when that ring is not the one of the stream the task ships.
  No signed record changes: those in force read, sign and verify as before.
- **For Rust callers, an audit engine is opened with the actions it records.**
  `audit::Engine::open`, `Mutations::open_offline` and what a shared backend opens offline take the registry.
  `audit::REGISTRY` holds the Host's own actions, and `permguard_host::membership::registry()` adds those of the memberships.
  An engine refuses an action its registry does not hold.
  A shared backend gives the memberships' store and the secrets of the spaces among its handles, as `permguard_host::membership::store::SharedMembers` and `permguard_host::secrets::SharedSecrets`, and not as fields of `backend::Shared`.
- **A shared backend that keeps no task sessions does not start a Host that answers memberships.**
  Before, each process kept its own, so two instances could serve one member at once with no clone alarm, and a task's `concurrency` counted one process.
  `postgresql-s3` keeps them, so nothing changes for it: this is for a backend written outside this repository, whose start fails with `the shared backend keeps no task sessions`.
- **For Rust callers, the Host asks its memberships through what they answer it.**
  A key bundle is built from `keys::bundle::BundledPeers`, a peer is proved by `identity::prover::PeerProver`, and a reset of the identity settles what `api::reset::ResetPart` holds.
  `keys::bundle::Source` has `peers` in place of `memberships`, `ProvedPeer` is in `permguard_host::identity::prover`, and `peer_address` is `permguard_core::peer`'s alone.
- **For Rust callers, what the Operations API is asked and answers is beneath the Host, and `permguard-client` links no Host.**
  The plain values of `permguard_host::api` and the report of `permguard_host::gc` are in `permguard_host_core::operations`: `host`, `membership` and `streams`.
  `permguard_host::api::config::effective` takes the place of `Effective::of`.
  No document changes: each field is written as it was.
- **For Rust callers, a Host is composed of parts, and its memberships are one.**
  A part is a `permguard_host::composition::HostPart`: it opens over what the Planes opened, answers the Host's facade, and runs beside the server.
  `Composition::with_host_part` takes the place of `with_peer_connector`: how a member reaches its Control Plane is the argument of `permguard_membership::MembershipsPart::reaching`, and of `Embedded::with_membership_reaching` for a Host inside an application.
  A Host runs one part of each name: one brought by two Planes is the same `Arc` of each, and two different ones refuse the start.
  A `PlaneModule` names what its Plane brings to the Host in `host_surfaces`, which has no default: each `HostSurface` is a part, its routes on the Host's two APIs and the contracts that state them, `permguard_stream_server::surface()` the reads of the streams, `permguard_membership_server::surface()` the memberships, and an empty list brings none.
  They are there when the configuration runs that Plane, and only then, as `App::with_plane_part` and `Composition::with_plane_part` have it: a server with several Planes linked answers for those it runs.
  A Plane that coordinates registrations does not start on a Host no part of which takes them: the Control Plane needs the `memberships`.
  A Host without the memberships serves its own API on both listeners: their routes and services are not there, nor is the PeerChannel on the Peer API.
  It knows no contract of a task, so a Plane that takes part in Permguard's is declared there with `Declaration::without_tasks`, as an embedded Data Plane is in a build with no memberships.
  `host_api::routes` and `host_api::peer_routes` take a `Served` and answer what every Host does; what a part answers is added to them, `permguard_membership_server::routes` and `peer_routes` among it.
  The calls of the memberships are `permguard_host::api::members::MembershipsApi`'s, and no longer `HostApi`'s.
  What a Host follows is asked of any part: `authz::bootstrap::Joined` is `Coordinators`, and `inventory::SpaceMemberships` is `Followed`.
  A service of the Host reads it with `ServerContext::host_handles`, where each `with_host_handles` adds one handle more; a Plane reads none of them.
  On `postgresql-s3`, `backend::Shared::host_handle` finds what the Host, its parts and its offline commands alone use, the connection and the memberships of every space among them: a Plane finds neither there with `Shared::handle` nor among its context's extensions, where `ShippedState` and `ShipLag` are no longer either.
  A part runs its own mutations through `permguard_host::api::PartApi`, which the composition hands it.
  A part is trusted as the Host is: whoever composes the binary chooses it, and a Plane that brings one reaches what the part is handed.
  A Control Plane finds where it hands its registrations with `Registration::registration_slot`.
  `EvidenceDrain` and `print_receipt` are in `permguard_runtime::drain`.
  A Host that writes streams and runs no part that reads them signs no drain receipt: it could not say what its volume still holds.
- **For Rust callers, a Host that would forget a membership with another Host does not start.**
  A Host no part of which reads its memberships looks at what each of its spaces keeps of them, on a volume or on `postgresql-s3`, and refuses the start over one that has not ended, or over an entry it cannot read.
  The refusal names the space, the first membership and both ways out: start it again with what reads them, or end them first, with a build that does, by `permguard host members revoke`.
  A membership that ended, and one of a Host with itself, refuse nothing.
  A part says that it reads them with `HostPart::reads_sides`; on a backend of your own, `permguard_host::standing::SharedEntries` among `backend::Shared::host_handles` hands over what its spaces keep.
  Every server of this release whose spaces keep memberships reads them, so nothing changes for it.
- **The memberships and the streams of a Host have contracts of their own.**
  Over gRPC the memberships, their grants, `VerifyIdentity` and the channel between two Hosts are in `permguard.membership.v1`, and the reads of the streams in `permguard.stream.v1`, as `StreamService`; before, each was in `permguard.host.v1`.
  A gRPC client of them takes its stubs again from `contracts/proto/permguard/membership/v1/membership.proto` and `contracts/proto/permguard/stream/v1/stream.proto`, and the former names answer `UNIMPLEMENTED`.
  Over REST nothing changes, neither a path nor a field: `contracts/openapi/membership.json` and `streams.json` state what `host.json` stated.
- **A member and its coordinator are updated together.**
  The channel between them has another name, so a Data Plane of one version opens no session with a Control Plane of the other, whichever of the two is updated first.
  The member says it, in `host.join_refused`, `sync.server_refused` and `host.membership.ship_failed`, each time it asks; the coordinator logs nothing, for it answers a call it does not know.
  A member of this version is told `peer_sessions_unserveable`: ``the endpoint `https://…` did not prove the coordinator `permguard://…`, and a session moves to the next endpoint only when one cannot connect: it serves no `permguard.membership.v1.PeerSessionService`: it holds no memberships, or it runs another version of Permguard, and a member and its coordinator are updated together``.
  A member of 0.4.4 says `internal`: ``the endpoint `https://…` did not prove the Control Plane `permguard://…`, and a session moves to the next endpoint only when one cannot connect: ``, with nothing after it.
  Update the coordinator first: a member that keeps running decides from the copies it holds, as it does while its coordinator is away.
  One that is updated first starts again without its coordinator's latest fences, and answers every decision `unavailable` until the coordinator is updated too.
  Once both are of this version a member opens its sessions again by itself: no membership is joined, approved or granted anew, and what it recorded meanwhile is shipped.
- **The Authority, Audit, Inventory and Platform Plane's servers hold no memberships.**
  Their spaces follow no Control Plane and admit no member: the routes and the services of the memberships are not there, nor is the PeerChannel on their Peer API.
  `host identity verify` goes with them, `POST /host/v1/identity/verify` and `MembershipService/VerifyIdentity`: `404` over REST and `UNIMPLEMENTED` over gRPC, where it was refused with `peer_client_unconfigured`.
  They write no stream and keep none, so `/host/v1/streams…` and `permguard.stream.v1.StreamService` are not there either: `404` over REST and `UNIMPLEMENTED` over gRPC, where each read was refused as `unavailable`.
  The Control Plane's and the Data Plane's answer as before, and so does the all-in-one that runs one of the two.
- **An application whose Data Plane follows a Control Plane needs the feature `membership` of `permguard-embedded`.**
  Without it a configuration with `dataPlane.control` is refused as it is read, naming the feature: that build holds no memberships, and would never join that Control Plane.
  It was refused once the Host was open, over a certificate it does not have.
- **For Rust callers, the memberships of a Host are a crate, `permguard-membership`.**
  `permguard_membership::part()` is the part, under the feature `dial`, and `permguard_membership::MembershipsPart` the one a program makes for itself.
  `permguard-membership-server` is its routes on the Host's two APIs: a Plane that holds a membership brings both with `permguard_membership_server::surface()`, as the Control Plane and the Data Plane do.
  `permguard_membership::dial` takes the place of `permguard_outbound::peer` and `permguard_membership::run` that of `shipping`, `zone`, `dormancy`, `join`, `imports` and `memberships` of `permguard_runtime` and `permguard_server`; what was `memberships` is `run::member`.
  The Host, its runtime, `permguard-outbound` and the server kit link neither: `permguard_server::plane::memberships_and_streams()` is gone.
- **For Rust callers, a Plane declares the key sets it keeps.**
  `Declaration::keeps_ring` names a ring, `<plane>.<purpose>`, and the custody rule it is opened under; a ring a Plane only signs under is no longer opened.
  A Plane written outside this repository that signs under a ring of its own adds that line, or `Declaration::turns_ring_off` when its configuration turns the ring off, and its signer is then `None`.
  A Plane that signs under a ring and declares neither does not start, and the refusal names the ring.
  Only the Plane a ring is named under keeps it and signs under it; `host.operations` still signs the export manifest alone.
  `App` and `Composition` take no factory of the Control Plane's or the Data Plane's signing keys any more.
  The names, the custody rules and the refusals of Permguard's own rings do not change.
- **For Rust callers, a Plane opens what it keeps of its own.**
  `PlaneModule::open` is called once for each space the Plane runs in, when the Host holds its storage and before anything is served; the Plane's routes and tasks read what it answers with `PlaneContext::state`.
  `PlaneContext::catalog`, `App::with_catalog_factory` and `Composition::with_catalog_factory` are gone: the Control Plane opens its own catalog, `permguard_control_plane::open`.
  The catalog itself is the Control Plane's: `permguard_core::Catalog`, its errors and what a write is held to are `permguard_control_plane::catalog`'s, and `permguard_std::catalog::FileCatalog` is `permguard_control_plane::catalog::files::FileCatalog`.
  `permguard-std` has no `catalog` feature any more; zones, ledgers, how one is referred to and the rule of their names stay in `permguard_core::catalog`.
  A build of the `permguard-cli` library without its `volume-restore` feature links no Control Plane, so `host holds add` on a zone or a ledger is refused there, where nothing can say whether it exists.
  The `permguard` binary carries the feature, and nothing changes in it.
- **For Rust callers, a Plane opens the streams it writes and keeps, and one written outside this repository may have its own.**
  A Plane declares each with `Declaration::stream`, which takes its descriptor, and opens it in `PlaneModule::open` with `permguard_stream::engine::open::PlaneStreams`; the Host ships, collects and shows what it is handed.
  `PlaneModule::streams` and `Declaration::produces_stream` are gone.
  The batch `typ`, the record domain, the ring and the task of a stream of another repository's Plane are named under that Plane, `<plane>.<name>`; those of Permguard's Planes stay the registered ones, and any other is refused.
  `StreamDescriptor` has a field more, `stream`: the name `<plane>/<type>` the stream is opened, shipped and read under; `identity` stays what discovery publishes.
  What a Plane hands over is a `permguard_host::streams::Served`: its producers and its consumers, each read by the Operations API through `Inspect`, and `Reads` puts several together.
  `Descriptor::task` of `permguard-stream` is the task that ships the stream as its provider signs it, a `SignedTask`, before the name of a task.
  The start is refused when a Plane opens a stream it does not declare, one on the side it does not declare, one twice, or one under a key set it does not declare.
  A Plane that opens a producer of a stream it declares as consumed, or the other way round, declares the other side too with `Declaration::keeps_stream_side`.
  A Plane that runs in no space reads what it keeps itself, never what another Plane does: `HostBuilder::plane_streams` takes the place of `HostBuilder::streams`, and names the Plane.
  The streams of a Plane that runs in a space are handed with `HostBuilder::space_streams` alone.
  `permguard-runtime` links neither `permguard-stream`, `permguard-decisions` nor `permguard-events`.
  A Plane that runs in no space keeps its streams below its own name, `spaces/<nil>/streams/<plane>/<type>/<version>`, so two such Planes may each have a stream of one type; those of a Plane with a space stay where they are.
  A stream has one producer and one consumer open at a time on a Host, whatever engine opens them; a second is refused, before only within one engine, and two of them lost records that had been answered.
  A build that leaves out the decision log or the events opens none of their streams, and `GET /host/v1/streams` no longer lists them there; the shipped binaries carry both, and list what they listed.
  No signed batch, run or file changes.
- **For Rust callers, what the Control and the Data Plane read from their sections beyond flat settings is theirs.**
  `permguard_server::plane::control_plane_section` and `data_plane_section` are `permguard_control_plane::plane::section` and `permguard_data_plane::plane::section`.
- **A server that carries no stream has no `streams` command.**
  The Authority, Audit, Inventory and Platform servers refuse `streams verify` as they refuse any command they do not know, with status `2`; no volume of theirs ever held a stream.
  The Control Plane, the Data Plane and the all-in-one servers keep it, and check the streams they checked, with the same report and exit status.
  A binary built from the kit has it when one of its Planes gives `PlaneModule::stream_verifier`, whose check reads a copy of that Plane's streams; `App::with_stream_verifiers` takes the checks of a program that composes its own `App`, and `App::parse_from` reads a command line handed to it.
  `permguard-server` links neither `permguard-stream`, `permguard-decisions` nor `permguard-events`.
- **For Rust callers, a Plane declares its part in what a Host does as a whole.**
  `Declaration::storage` says what its space holds past a backup's barrier and whether a restore for disaster recovery leaves it awaiting `restore reconcile`.
  `Declaration::holds_tenants` says which tenants the Host reports for it, `Declaration::spools` which gauge and bounds `spool_headroom` is judged by, and `Declaration::keeps_files_alone` that it runs on no shared backend.
  A Plane that has no space and declares what the Host holds in one is refused when it registers.
  `backup::Backups::open`, `backup::inventory`, `backup::verify` and `restore::awaiting` take the rules of the Planes the process knows; a space of any other is read strictly.
  `StorageRules::documents` names the documents it publishes to other Hosts under a number each of them keeps, and `Registration::published_above` answers the number a space removed had reached.
- **For Rust callers, a Plane that runs in no space may keep tables on `postgresql-s3`.**
  `permguard_host_postgres_s3::Plane` is `Owner`, what keeps tables there beside the Host, and `owners` is `schemas`; its `of` is `OwnerOf::Plane`, whose `kind` is `None` for such a Plane and `Some` of the kind it was before.
  Its `dormant` says when the Plane, though selected, has nothing to serve, `never_dormant` for one that always has, and its `needs` names the capabilities it keeps state with; `served` answers the owners a configuration serves, which `open_with` opens.
  An import that carries nothing of it says what it leaves below the Host's space, `spaces/<nil>/data/<plane>/`.
  `Owner::left` says what else a volume keeps there of an owner that is not served, and `import::volume` takes every owner the program links, to ask them.
  `PlaneStreams::open` no longer needs the store of received streams, `ConsumerRuns`, of a Plane that receives none: `consumer` asks the backend for it, and is refused without it.
- **For Rust callers, the memberships and the streams are no longer the Host's on `postgresql-s3`.**
  What keeps them there is in two packages of their own, `permguard-membership-postgres` and `permguard-stream-postgres-s3`, and a binary hands each one's `OWNER` to `open_with` beside the Planes that name it in `needs`.
  A backend opened without them gives no memberships, task sessions, secrets of the spaces, hints nor received streams, and a Plane that asks for one does not start.
  `Owner::published` says the number each document of its space was last published at, which a removal of the space keeps; `None` for an owner that publishes none.
  `Owner::stores` answers `Stores`, what the Planes are given apart from what the Host keeps to itself, and may fail.
  `Unpaused` has the field `left_out`, the tables that say what runs now and that no backup's manifest binds, and `SharedBackups::new` takes the owners.
  Its field `in_part` names the tables of which some rows alone are written past a backup's barrier, each an `InPart` that says of a row, and of when the backup started, whether it is one: `&[]` for an owner that has none.
  `import::Import` has the field `actions`, the registry the volume's journal is opened with, `permguard_cli::backend::PLANES` is `OWNERS`, and `PostgresRuns` is in `permguard-stream-postgres-s3`.
  `permguard migrate import` prints what it carried owner by owner, in the order of their tables.
- **A server on `postgresql-s3` makes, checks and migrates the tables of the Planes it runs alone.**
  Before, it did those of every Plane its binary carries: an all-in-one server that runs the Control Plane made the tables of the Authority, Audit and Inventory Planes too.
  A Plane that `runtime.planes` leaves out, or that has no listener and is dormant, has no tables made; tables an earlier start made for it stay as they are, and are not read.
- **An Authority, Audit or Inventory Plane whose listeners are all turned off is dormant.**
  Before, one with an address beside `enabled: false` was taken for one that listens: the Inventory Plane with its HTTP listener off, or any of the three with its gRPC listener off, was given a space, or its start was refused for what a served Plane needs, and nothing was reached at it.
  With `autogenerate`, a Platform Plane beside one that is dormant so is no longer refused for a name that Plane does not state.
- **An offline command on `postgresql-s3` reads which Planes the server runs, and is refused when the configuration does not say.**
  `permguard database`, `host identity provision`, `host grants bootstrap`, `host spaces remove`, `host audit copy`, `authority bootstrap`, `evidence rotate-cursor-root`, `migrate import`, `backup verify` and `restore` need `runtime.planes` in the file `--server-config` names, and are refused without it with status `64`, before they connect.
  A server still runs every Plane its binary carries when it is left out.
  The Control Plane's shipped configurations now name `control` there, as those of the other Planes name theirs; to run the Authority Plane beside it, add `authority` to that list.
  The commands work on the tables of those Planes, and `permguard database` names the others in `not_served`.
  A name in `runtime.planes` that the command line does not know is another product's Plane or one misspelt: each of these commands names it in a warning on the standard error and in `planes_not_known` of its JSON answer, and refuses nothing for it; `restore reconcile`, whose answer is a list, has the warning alone.
  `restore plan`, `restore run` and `restore reconcile` are refused, as usage, while the database keeps a space of a Plane the configuration does not serve; before, every Plane's stores were open to them.
  They are refused before any table is made, unless the Host's own tables are not at this build's yet: under `storage.postgresql.migrations: auto` those, and the ones of the Planes served, are then brought to it first.
  `restore reconcile` is refused so, with exit status `64`, also when no space awaits it: before, it answered that every one is settled.
  `migrate import` names in `left` the streams a Plane that runs in no space received, when no Plane the configuration serves needs streams.
  `migrate import` is refused in the same way a volume that holds a space of such a Plane, before it connects; it makes and asks for the tables of what the configuration serves alone, so the tables `database migrate` made are enough for it.
  `authority bootstrap` with a configuration that does not serve the Authority Plane, and `evidence rotate-cursor-root` with one that does not serve the Control Plane, say so and exit with status `64`.
- **`permguard migrate import` says what it leaves on the volume.**
  Each space of an Audit Plane, an Inventory Plane or a Data Plane, whose state it does not carry, and the held status lists that do not verify, are named in a warning on the standard error and in `left` of the JSON answer.
  Before, the command said nothing: `storage.import_left` was an event no output of it showed, and a space of a Data Plane was not among them.
  For Rust callers, `permguard_host_postgres_s3::import::Imported` has the field `left`.
- **A refusal of tables behind this build's names the command there is.**
  A start or an offline command on `postgresql-s3` says `permguard database plan` and `permguard database migrate --backup <name>`; before, it said `migrate plan` and `migrate run`, which `permguard` does not have.
  For Rust callers, `schema::check`, `schema::check_all`, `schema::write_plan` and `Mode::resolve` of `permguard-database` take a `schema::Command`, the words of the caller's own command: `command::COMMAND` for a binary that runs its `migrate`, `permguard_host_postgres::database::COMMAND` for Permguard's.
- **A database another release set up is told as one.**
  Its first migration is compared before any other, so it is no longer refused as one a newer release migrated, and the refusal says what to do: `the database was set up by Permguard 0.4.4 or earlier, and this release does not read it`.
  `permguard database status` says `set up by another release`, and answers `set_up_otherwise: true` in JSON, where `missing`, `changed` and `newer` are then absent; its exit status is `2`, as for any tables that are not the build's.
  For Rust callers, `permguard_database::schema::Refusal` has the case `SetUpOtherwise`, which `Changed` was before for a first migration, and `Status` the field `set_up_otherwise`.
- **A database of 0.1.35 to 0.1.39 is refused before anything is written.**
  Those releases recorded their versions in a table of their own, `permguard_schema`: a start read the database as empty, added the table of versions, then failed on the first table that was there.
- **Each released binary is built with what it asks for, and nothing another one does.**
  Before, one command built all eight, and the crates they share were compiled once, with the features any of them asked for.
  So the Control Plane's binary carried the evaluation of policies, which it never does.
  It is about a tenth smaller, and the other seven keep their size; no setting, route or command of any changes.
- **`reproducibility.txt` of a release says what it found of each target apart.**
  The Linux and Windows binaries are rebuilt by one job for each of the four targets, and the release claims to be reproducible only when each of them compared its own binaries and they matched.
  A target whose rebuild died, and sent nothing, is a `MISSING` line under its name and a `reproducible: no`.
  The last line is the one to read, as before.
- **The Authority Plane records each certificate of an `x509` source it gives a token, until the certificate ends.**
  It keeps the certificate's digest, the digest of its CA's public key, its serial number and its key's thumbprint, on a volume and on `postgresql-s3`, and no name of a person.
  A source records at most 100 000 certificates not ended; past that, a certificate not recorded yet is refused `rate_limited`, `429`, until records end, and the log says `authority.certificates_saturated` with the source.
  `permguard_authority_certificates_recorded` is the most one source records, and the log says `authority.certificates_near_bound` once when a source reaches 80 % of its bound.
- **The Authority Plane's store is laid out at version 3, and one of version 2 is refused at start.**
  A store of version 2 records no certificate, so it would deny none of their keys, in silence.
  On a volume, keep the volume: with the server stopped, remove the Authority Plane's space alone with this release's `permguard host spaces remove --space <plane_id>`, and start again.
  The Host's identity, the ledgers, the memberships and the evidence stay; the first start lays the Authority Plane's store out, empty.
  Before the upgrade, export the Identity Sources, the identities and, with this release's `permguard authority revocations export`, the revoked Hosts; after it, apply the three.
  On `postgresql-s3`, start on a new database and a new bucket prefix.
- **A CRL denies the key of a certificate that got a token, though every token of it has ended.**
  Before, only a live token's key was denied, so a key revoked an hour after its last token got a new one with a new certificate.
  A CRL counts for the certificates of the CA that signed it, which is its public key: a CA of the same name is another, and one renewed with its key is the same, whichever source of the tenant holds either.
  Every CRL a source of the tenant holds counts, for a new token as for the denial, those of a source disabled or retired included: an operator who moves a CA to another source and retires the old one keeps what its CRL revoked.
  `DELETE` of a retired source removes its CRLs with it.
  Every key a CRL denies is denied in one change, however many they are; a record of the trail, `authority.revocation.recorded`, carries up to 250 of them, all under one `security_number`.
  A CA that revokes the old certificate at each renewal, and renews with the same key, now locks its workload out: renew with a new key.
- **`restore reconcile` says which certificates a restored Authority Plane does not know again.**
  A certificate that got its first token after the snapshot is not known until it gets another one: a CRL that lists it refuses it as before, and its key is not denied under another certificate.
  The Authority Plane's space says so in `not_known_again`, with what to do: give a new key to whoever had a certificate revoked since the snapshot, and revoke a Host with `permguard authority revocations revoke-host`.
- **A server whose `limits.body_bytes` is above its `limits.inflight_body_bytes` does not start.**
  Before, the second was silently read as the first.
  The default of the second is 16 MiB: whoever set a body larger than that sets the second too, to the same value or more.
- **An `export` that its own `apply` would not take back is refused, `export_too_large`, and writes no file.**
  Until now `permguard authority identity-sources export` and `identities export` wrote a document past `limits.body_bytes`, 1 MiB by default, and only its `apply` said so.
  The refusal says what the document weighs and the value of `limits.body_bytes` that takes it: set it on the Authority Plane, restart it, and export again.
  A source with 16 CRLs of 256 KiB takes a `limits.body_bytes` of 6291456.
  No create, update or `apply` is refused that was not.
- **For Rust callers, a backend says what it would not write in one change.**
  `IdentityDirectory` and `IdentitySourceRegistry` each have `past_one_change`: a backend that bounds no change answers `Ok(None)`.
- **A change refused because every Host would read too much says the way out.**
  Sixteen full CRLs on a source that proves Hosts or Planes pass the 1 MiB a Host reads: the refusal names what counts towards it, and to give the Hosts and the Planes a CA of their own.
- **For Rust callers, the library of `permguard-cli` links the Authority Plane only where a program asks for it.**
  `permguard authority bootstrap` is under the feature `authority-plane`, which `volume-restore`, `shared-backend` and `cli-bin` bring with them: the `permguard` binary, and a program that selects one of them, have the command as before.
  A program that selects none of them names the feature, or has no such command; every other `authority` command is there without it.
  Without the feature, `backup verify` reads the space of an Authority Plane by the strict rule, as it does a Control Plane's without `volume-restore`.

### Fixed

- **On PostgreSQL 13, CRLs that list many thousands of certificates are written about four times as fast.**
  A token asked while they are written waits for them, and past 60 seconds it is refused: with the largest CRLs a source may have, a slow database reached that.
- **After a restore, a replica that may still serve a tenant is no longer excluded as `expired`.**
  `permguard tenants fence exclude --barrier expired` read the replica's last mirror round alone, and a Control Plane restored for disaster recovery holds the rounds of its snapshot: a Data Plane that went on mirroring from the lost one could be excluded, and the tenant deleted, while it still decided from its mirrors.
  The barrier now counts from no sooner than the moment `restore reconcile` settled the Control Plane's space, on a volume and on `postgresql-s3`, and answers `barrier_unmet` with when it holds.
  Two things past the snapshot cannot be known there, and `website/command-line/operations.md` says what to look at: a longer `dataPlane.mirrors.expire_after`, and a Data Plane that began to mirror the tenant.
  For Rust callers, `permguard_host::restore::Restored` is made with `Restored::of` and has the field `generation`, and the Control Plane's `Fences` has the field `restored`.
- **What a Data Plane records and ships while a backup is taken is no difference of the backup.**
  A Data Plane goes on deciding: it seals what it recorded, ships it, notes what was acknowledged, and keeps the fences its Control Plane confirms at each round, and `backup verify` said `crash_consistent` for each.
  They are listed as `refreshed` and `started` now, when they read as what their names say; a stream that forked, that its Control Plane refused or that a membership left is still a difference.
  The `permguard` binary links the Data Plane's own declaration for it, with the feature `volume-restore`.
- **No stream is collected while a backup is taken.**
  The hourly collection deleted batches past their retention under the barrier, so the snapshot did not hold what the manifest binds.
  It waits for the backup to end and runs within 30 seconds of it, and on a volume a backup asked while it deletes waits for it, up to 30 seconds.
- **On `postgresql-s3`, no key set changes while a backup is taken, as on a volume.**
  A rotation that fell due was done under the barrier there.
  For Rust callers, `Mutations::barrier` is gone: `BarrierView::of` reads the barrier of every backend.
- **On `postgresql-s3`, a task session opened or closed while a backup is taken no longer makes `backup verify` say `crash_consistent`.**
  A session says which member is connected now and means nothing in a restored database, so no manifest binds the sessions.
- **The chart names a section of an `extraConfig` given as null.**
  `controlPlane.extraConfig.operations: null`, which a values file writes with the key and nothing under it, stopped the rendering with `interface conversion: interface {} is nil`, and `operations.backup: null` with a sentence about `hostControls`, whose backup policy the null had hidden.
  The chart now refuses it by its name, `controlPlane.extraConfig.operations is null, where a section of settings goes: leave it out, or state them.`, in each workload that runs and in each group of the Data Plane; a list or a value in a section's place is refused the same way.
  It concerns the sections the chart reads: a null setting still states nothing.
- **A Host asks the Audit Plane to register a space only once the Host itself is registered there.**
  A Host without `operations.keys` registers nowhere; its Plane's space was sent all the same once a minute, and refused each time with `a space registers only on a Host registered here first`.
  `host.registration_keyless` says at the start what is off, and that no trail of such a Host ships.
  In `host.registration_refused`, `at` is now the Plane that refused, and `space`, new, the space it refused; before, `at` was the space for a registration and the Plane for an enrollment.
- **A backup of a Host whose members are at work verifies as `application_consistent`, on a volume and on `postgresql-s3`.**
  A Control Plane goes on answering its members while a backup is taken: it keeps their last session and progress, the receipts of the zone keys and the answers it gave, the last mirror round of each Data Plane, and the decisions and events they ship.
  Each one written after the manifest was signed made `backup verify` say `crash_consistent`, exit `2`.
  None of them grants anything, so one that changed or is new is listed as `refreshed`, or as `started` when it is a batch that arrived, when it reads as what its name says it is and, for a mirror round, when it is not from before the backup started.
  One that does not read, or that the manifest binds and the snapshot does not hold, is still a difference, and so is any change of a membership, of its limits or of its tasks.
  The fence of a tenant stays a difference: a Control Plane writes it when a Data Plane mirrors a tenant for the first time or acknowledges a fence that changed, and a backup taken across that is taken again.
- **A verification a member satisfies while a backup is taken is consumed at its next session.**
  Its document was removed under the barrier, so the snapshot did not hold what the manifest binds.
- **`permguard host spaces remove` leaves a volume the Host's other Planes start on.**
  Before, the layout of the Authority Plane stayed after its space, and a server without that Plane refused the volume: `the volume lays out authority, which this build does not know`.
  The layout goes with the last space that uses it, and a volume with a layout this build does not know is refused before anything is removed.
- **A removal of a space stopped half way is finished.**
  Before, neither a start nor the command finished it, and the Host refused every later change, `an earlier mutation may have been applied and is unresolved until the next start`.
  The next start or the same command finishes it; the space leaves the registry before its files go, so what is left of it, its private keys first, is removed by its plane id.
  The command then answers the `plane_id` with no `identifier`.
  The target of the audit record `host.spaces.removed` is now the plane id; the record `host.spaces.removal.recorded` beside it still names the identifier.
- **A removal of a space that v0.4.4 left half way is finished too.**
  That version removed the space's files before it wrote the registry, and neither its start nor its command finished a removal stopped half way: the Host refused every change from then on.
  While the registry names the space, a start of this version refuses the volume and names the command, `permguard host spaces remove`, that finishes the removal; once it names it no more, the start finishes it.
- **On `postgresql-s3`, a space removed takes its private keys with it.**
  Before, `permguard host spaces remove`, its replay by `restore reconcile` and a `clone` restore left the keys of the space's rings in `permguard_key_slots`, as the custody had stored them, and the rings' records in the tables `permguard_ring_*`: both are keyed by the ring's name, which holds the plane id, and the removal looked for a column `plane_id`.
  They now go in the transaction that removes the space.
  What a retired Host's rings left as evidence, `permguard_ring_evidence`, stays.
  A database of 0.4.4, which this version does not read, still holds the keys of every space removed from it: drop its schema once nothing needs it.
- **On `postgresql-s3`, the objects of a space removed go once its removal is committed.**
  Before, they went first, and a crash between the two left a space whose rows named objects that were gone.
  A removal stopped before its objects went is finished by the same command, which answers the `plane_id` and how many `objects` it removed; so does the removal itself.
- **An Authority Plane added after one was removed is taken by every Host that knew the first.**
  Every Host keeps the epoch of each key set of its Authority Plane and the revision of its Identity Sources, by the Host that publishes them, and refuses a lower one as a rollback and the same one with other content.
  A new Authority Plane on a Host that had removed one began both again from the start, so those Hosts, its own first, refused its keys and its Identity Sources, and answered `503` to every token it signed.
  The Host now keeps, with the registry of its spaces, the highest number each of them reached, and a space added since publishes above it.
  They are in `host/spaces.cbor` on a volume, in the table `permguard_floors` on `postgresql-s3`, and in the record of the removal as `published`, which `restore reconcile` replays.
  A space whose key sets or whose Identity Sources do not read is not removed, for what comes after it could not be numbered: restore the volume or the database first.
  0.4.4 keeps no such number, so remove the space with this version.
- **An Authority Plane restored for disaster recovery is taken by every Host that knew it past the snapshot.**
  `restore run --mode dr` brought back the epochs of its two key sets and the revision of its Identity Sources as the snapshot had them.
  A Host that had taken a rotation or a change of an Identity Source since refused them as a rollback, and answered `503` to every token until each number had passed what it held.
  A `dr` now raises the three numbers to the instant of the restore, in milliseconds, or keeps the snapshot's where higher, and both key sets open with a new key: the keys of `authority.trust` are revoked as those of `authority.tokens` were.
  The answer has `trust_keys_revoked` and `published_above`.
  Where the clock of the restore reads a time before an earlier one, the Hosts go on refusing: correct it and restore again.
- **A Control, Audit or Inventory Plane whose state is new under its identifier takes the Hosts that knew it.**
  Removed and added again, or started on another database, it holds no Host and no registration, and refuses one that continues what a Host remembers: `forbidden`, the space's Host is not enrolled there, or `registration_stale`.
  A Host enrolled at each of them once for its life, so it was refused at every attempt from then on, and the Plane added had no members and took no trail.
  A Host now enrolls at each start, which changes nothing at a Plane that knows it, and when a registration that continues one is refused it enrolls and registers as at a first join, `host.registered_anew` in its log.
  A Plane takes that only where it holds no registration of the space, so a fork of one it holds is still refused.
  A Host that is running does it at its next start, or when it next registers a key.
- **Every key of a revoked Host is denied, however many it registered.**
  A Host registers a new key at each renewal of a credential, and its keys were reported to the Authority Plane in one request.
  Past 1024 of them, or past the `limits.body_bytes` of the Authority Plane, the request was refused at every pass and none of the keys was denied: `the keys of a revoked Host are not reported yet`.
  They go in as many requests as they need.
- **The keys of a revoked Host are reported again to an Authority Plane that does not deny them.**
  A Control or Audit Plane reported them once, and an Authority Plane that started with new state since never denied them: such a key got a token.
  They are reported again while the Authority Plane lists the Host as revoked and one of its keys not as denied.
  A revoked Host that had registered no key is no longer reported, which was refused, and logged, at every pass.
- **`permguard restore reconcile` no longer replays a change that failed.**
  A security change is written to the trail before it is made, with the number it takes once it is, and the next change takes that number when it fails.
  Before, a `host spaces remove` stopped half way and then another change made `restore reconcile` say `trail_forked`, and the failed one alone was applied to the restored Host.
  A change whose record says it failed is passed over; where no seal covers that record yet, the space is uncertain at that number, `number_unsealed`.
- **A caller the server does not know no longer holds the request bytes of those it knows.**
  Before, a request took its declared length from `limits.inflight_body_bytes` before its caller was known, and a refusal waited for the whole body: two callers with no token that declared 8 MiB and sent nothing were enough for every other request to be refused `overloaded` where a body may be that large, and sixteen with the limits as they ship.
  A refused request is answered at once now and holds neither bytes nor a request slot, and its body is read and thrown away for 5 s at most, 64 of them at a time.
  A caller let through and not known, as at a token endpoint, is charged to a share of its own, a quarter of `limits.inflight_body_bytes` beside it and never less than one body: provision the memory for it.
  With the surface full, a caller whose credential does not verify hears `401` where it heard `503`, and a body declared past `limits.body_bytes` is refused from its head, so a client that waits for `100 Continue` sends none of it.
- **A file a command writes with `--out` is whole on the disk before the command says so, and a failed one leaves nothing.**
  No command asked the disk before it answered, so a power cut could leave an empty or a partial file after a success; `restore plan` and `host identity reset plan` left a partial one after a full disk.
  Every `--out` goes through one writer now: the name is taken first, before the command asks for anything, and the whole file takes its place once it is flushed.
  A disk that refuses it is exit `69` with the path and the system's reason, and neither the file nor a temporary stays; a file that exists is refused as before, exit `64`, by `zones export`, `ledgers export` and the two plans too before they ask or hold anything.
  A command stopped half way may leave an empty file, which every command that reads one refuses, and a temporary named `.tmp-…` beside it.
- **A certificate whose serial number is written longer than DER allows no longer escapes its CRL.**
  A CRL names a certificate by the octets of its serial number, so a CA that wrote `00 05` for `05` gave a certificate no CRL found.
  Such a certificate is refused at `/token`, and such a CRL when it is given or read; a serial number of more than 20 octets, and one for the sign, is refused too (RFC 5280, 4.1.2.2).
- **On `postgresql-s3`, a change of the Authority Plane is made while tokens are being asked for.**
  Before, one client asking for tokens without a pause was enough for a change to be refused `mutation_unrecorded`, and a source could not be disabled, nor given a CRL, meanwhile.
  A change now waits for the tokens under way, then reads and is made once; the tokens asked after it wait for it, as they always did on a volume.
  A token is issued wholly before a change or wholly after it, as before.
  A change, or a token, that waits longer than half of `limits.request_timeout` is refused, `503`, and nothing of it is done: ask again.
  In one database the Authority Planes of several spaces wait for each other.
- **On `postgresql-s3`, tokens asked for at the same time do not run again for each other.**
  Before, two that overlapped conflicted in PostgreSQL though neither was wrong, and one was made again: a few clients asking without a pause waited for seconds, and a token that lost 16 times was refused.
  Each now draws from a status list no other token holds, and waits only for what it must agree on with another: a `jti`, or how much its Identity Source has room for.
  Two deployments in one database, a schema each, never wait for each other's tokens.
  No refusal is weaker: a `jti` is spent once, and a source never holds more than its bound.
- **A change too heavy for a volume is refused for what it is.**
  A change of a tenant's Identity Sources or identities is one record of 16 MiB at most on a volume: three Identity Sources, each with every CRL it may hold, pass it when `apply --prune` retires them together.
  Before, it was answered `mutation_unrecorded`, as if it might have been made, after its records were written in the trail.
  It is now refused `invalid_argument`, its dry run alike, with what it weighs and the bound, before anything is written: make it in two.
- **`permguard authority … --file` reads what `export` wrote, whatever it weighs.**
  A document past 1 MiB was refused by the command itself; it now reads 64 MiB, and the Authority Plane judges the rest.
- **Over gRPC, `limits.body_bytes` is what one request of the Authority Plane takes.**
  Set above 4 MiB, it was followed over HTTP alone.
- **A tenant's deletion on the Authority Plane is one operation.**
  An identity of the tenant made while `gc tenant run` worked could lose its row with no record while its token stayed valid, and a source made active meanwhile went with the retired ones.
  What is made meanwhile is now deleted with the tenant and recorded, or comes after and stays; a source or an assignment that blocks the deletion refuses it, `deletion_incomplete`, at whatever moment it was made.
- **On `postgresql-s3`, a token revoked with its tenant stays revoked for as long as a Plane may accept it.**
  A Plane accepts a token a minute past its expiry; deleting the tenant again in that minute forgot the token, and its status list then read it valid.
- **On `postgresql-s3`, a node that is lost stops no other for more than half a minute.**
  What its connections held, the turn of a change or of a token among it, stayed held until the database server's own keepalive noticed, two hours later by default on Linux, and every Authority Plane of the database refused changes, or tokens, meanwhile.
  Every connection now asks the server to watch its client, as a connection that holds a scope did.
  A process that is stopped, and not lost, gives back the turn a request of its own holds after `limits.request_timeout`.
- **A JWT is never taken twice at its very end.**
  `/token` judged a client assertion by the time the request came, and forgot its `jti` by the time of whichever instance cleaned up.
  A request that waited, or an instance whose clock is behind, could take the same JWT again in its last seconds, or one that had ended while the request waited.
  The time is now read when the token is issued, and a `jti` is kept a minute past its end.
- **A request far past `limits.body_bytes` is answered so, not as an outage.**
  Past 4 MiB the server closes the connection on a body it does not read, and a client of Permguard over HTTP reported `transport_failed`.
  It now asks first, `Expect: 100-continue`, and reads the refusal, which names the setting, as over gRPC.
- **`restore reconcile` says what holds the changes it could not make.**
  Before, it said that a backup held them also when the database did not answer.
- **What is revoked or spent is kept as long as a clock that is behind can ask for it.**
  The tokens of a deleted tenant are kept two minutes past their expiry, and were kept one: a Plane whose clock is a minute behind could accept one of them, revoked, in its last seconds.
  The `jti` of a JWT is kept past its end for a minute, for the minute of time a server may not have kept, and for `time.max_clock_skew`: a server started again under a clock set back that far could take the JWT a second time.
- **Two instances on one PostgreSQL wait for each other, whether or not their configuration names the schema.**
  One that left `storage.postgresql.schema` out and one that named the schema the database gives the first took different locks on the same tables: one JWT presented to both at once could get two tokens.
  The locks are named by the schema the database resolves, and the `jti` of a JWT is spent once whatever lock is held.
  Where `storage.postgresql.schema` is left out the locks have other names than before: stop every instance of the earlier version before the first of this one starts.
- **A fetched CRL there is no room for revokes what it lists.**
  A CRL that would take the document every Host reads past 1 MiB, or its source past its audit record, was dropped whole: a stolen key it revoked went on getting tokens until the CRL held reached its bound.
  It is still not kept, and `permguard authority identity-sources get` still says why in `fetch_failed`; but the key of each certificate it lists that got a token is denied, and its tokens end.
  A certificate that never got a token is judged by the CRL held: make room, as the refusal says.
- **An Identity Source too large for its audit record is refused for what it is.**
  The audit trail holds a source whole, up to 30720 bytes: one with fourteen anchors with RSA keys of 4096 bits and five CRLs, each with its `issuer`, was answered `unavailable`, which a client tries again, and its dry run was accepted.
  It is `invalid_argument`, dry run included: the refusal says what weighs and the way out, two sources or CAs with elliptic-curve keys.
- **A list of Identity Sources is read over gRPC whatever their CRLs weigh.**
  Before, the client read at most 4 MiB over gRPC, and one source with 16 full CRLs is larger: `permguard authority identity-sources list` failed on it, and over REST it did not.
  A page now ends before its sources pass 32 MiB, so it may hold fewer than `page_size`: read on until `next_page_token` is empty, as the command does.
- **A Host with several Data Planes seals the decisions and events of each under that Plane's own `data.attest`.**
  Before, all were sealed under the key set of the first one, and a Control Plane, which checks a batch under the keys the Plane that ships it registered, refused those of the others.
  It concerns a Host that runs more than one Data Plane and ships their evidence to other Hosts: on 0.4.4 what all but one of them recorded never arrived, and the Host's log said `host.stream.unverifiable` at each attempt.
  Upgrading seals what is recorded from then on, and does not free a stream already stuck: its first batch stays sealed by the other key set, the ones after it wait behind it, and a decision log that must record refuses decisions once its spool is full.
  For each Data Plane named under `degraded: evidence_shipping` after the upgrade, revoke its membership that ships the evidence at its Control Plane, `permguard host members revoke plan` and `run` with `--space` that Control Plane; it joins again by itself, within the grant that admitted it, or waits for its approval.
  That stops the membership's other tasks too: it delivers the zone keys, so once the Host learns of the revocation every decision the Data Plane records is refused `unavailable` until the space has joined again, and the join is asked every minute (12 seconds in one run of the end to end test).
  A membership that also mirrors policies loses its mirrors at once, and decisions on their ledgers are refused `ledger_not_mirrored` until they are mirrored again.
  Under a manual grant the refusals last until somebody approves, and the name, the groups and the narrowing of the ended membership are given again.
  Revoke one Data Plane at a time, when the service can bear it, with who approves at hand.
  What waited is then sealed again under the Plane's own keys and reaches the Control Plane, nothing of it lost; the batches as they were sealed first stay on the Host.
- **A stream whose next batch the Control Plane cannot verify is shown.**
  `permguard host streams subscriptions` answers `state: paused` with `reason: unverifiable`, before `active` with none, until another answer comes.
  When the key is one the space never held, so that no registration will carry it, the Host is `degraded: evidence_shipping` too, naming the batch, its key and what to do.
- **A batch sealed by a key its Plane's key set never held stops nothing after it.**
  A Host of several Data Planes that crashed on 0.4.4 between a batch and the record of its signer would, once upgraded, have sealed nothing more of that stream: the start went on, and a decision log that must record refused every decision.
  The batch stays as it is, no signer is recorded for it, and `host.stream.signer_unknown` says so in the Host's log.
  It is refused wherever it is read, as before: by the Control Plane, and by `streams verify` under the Plane's keys.
  After a batch whose signer is recorded, `host streams signers` shows that signer for it too; nothing is verified by what it shows.
- **Each entry of a `controlPlane` or a `dataPlane` list keeps and imports evidence by its own settings.**
  Before, with the section written as a list, of one entry too, these were read from the Host's own configuration, which holds none of an entry's.
  `controlPlane.decisions.accept`: an entry's ceiling was not applied, and its store kept what each producer recorded in clear; now a batch that carries more is answered `unverifiable` and nothing of it is kept, as with one Control Plane.
  The Host's log says why, `host.stream.not_admitted`.
  Records already kept stay as they are.
  `dataPlane.events.pull.ledgers`: an entry's ledgers were not imported; now they are.
  `dataPlane.events.pull.mode: shared-bounded` with its `max_staleness`: an entry's history was imported once a minute, so a bound below that refused decisions `history_stale`; now the Host imports for all of them every half of the tightest bound.
  `operations.streams.acknowledged_retention`, how long an acknowledged batch is kept, is one for the Host: it applied to every entry and still does.
  A Host whose section is a mapping is not affected.
- **An offline command reads a `controlPlane` or a `dataPlane` given as a list.**
  Before, every `permguard` command that takes `--server-config` refused such a configuration, with status `64` and ``reading the `controlPlane` section``, though its server starts with it.
  Now each entry is read as the server reads it, and an empty list, or a list of a Plane a Host runs one of, is still refused.
  A credential key of an entry held by a PKCS#11 token or a KMS is found too, by these commands and by the start of a server, when nothing else in the configuration names that custody.
- **The credential key of any Plane may be held by a PKCS#11 token or a KMS that nothing else names.**
  Before, the token or the KMS was opened for the key of the Host and of an Authority, a Control or a Data Plane: a `platformPlane`, an `auditPlane`, an `inventoryPlane` or a Plane of another product whose `credential.key` names one was refused, unless a ring used that custody too.
- **A database that accepts the connection and does not answer no longer holds a server or a command.**
  On `postgresql-s3`, a start, a request, the readiness check or an offline command that met one waited without end: only the TCP connection had a limit, and a proxy that is up before its database takes it at once.
  Once the readiness check waited so, the server stayed unready after the database was back.
  The whole opening of a connection now ends within 10 seconds, over every address of the host together: the name, TLS and the sign-in included.
  The failure says `connecting: the database accepted the connection and did not answer in 10s`; with several addresses, what each one did; and when the name took most of that time to be resolved, that it did.
  What Permguard asks the database of its own, outside a caller's statements, ends within the same time, and the connection is then closed.
- **A change whose commit the database did not answer is told as possibly made.**
  Before, on `postgresql-s3`, a connection that ended at the commit was told outside a mutation as `connection closed`, and a mutation that a database shut down meanwhile ended was told as not made; both may have been kept.
  The failure now says `the database did not answer the commit, and may have kept what the unit of work did`, then what ended the connection, and the commit is never asked again.
  What a server says as it ends a connection is told too, where it could be lost behind `connection closed`, and a connection ended so is given to nobody else.
  For Rust callers, `permguard_postgres::SqlError` has the case `Unanswered`.
- **A database that refuses TLS is never spoken to in the clear.**
  With `storage.postgresql.tls: verified`, the default, a server that answered the request for TLS with a refusal was spoken to in clear text all the same: the user's name was sent, and its password was proved, or sent when that server asked for it in clear.
  Anyone on the way could answer so, and releases up to 0.4.4 accept it.
  The connection is now refused, as one whose certificate does not verify is.
  A deployment whose database serves no TLS ran in the clear under that setting, and no longer starts until the database serves it.
- **An embedded Data Plane reports no address of its own.**
  Before, an address its file named, over TLS, was reported to the Inventory Plane as where the Plane is reached, though an embedded Host binds no listener.
  A `public_url` stated in the Plane's section, where the application itself serves it, is reported as before, and now without an address beside it too; the Host's own `peer` follows the same rule.
- **The objectives of a Data Plane given in a list are judged by its own entry.**
  Before, `objectives.mirror_staleness`, `evidence_shipping_lag` and `spool_headroom` were judged against `dataPlane.mirrors.stale_after` and `dataPlane.decisions.log.spool` of the Host's own configuration, which holds none of an entry's.
  Now the start judges them against the entry that alarms last, so `operations.objectives.validation` in discovery can change, and from `production` a start whose entries do not fit their objectives is refused `objectives_inconsistent`.
  `spool_headroom` is measured for each Data Plane against the bytes its own entry allows, so readiness is held when the spool of any of them runs out of it; the metric and its labels do not change.
- **A restore takes a volume on which a Plane that runs in no space keeps data.**
  Before, `spaces/<nil>` was read as no space's directory, and the restore was refused.
  A restore for disaster recovery still refuses, before it changes anything, a volume that holds producer runs of such a Plane: `permguard restore` does not know that Plane and cannot roll them over.
- **A caller without standing is refused before the handler on every spelling of a route.**
  A ref of several segments, `GET /notp/v1/zones/<zone>/ledgers/<ledger>/refs/<a>/<b>`, a custom method with its colon percent-encoded, and a `HEAD` on a route that answers `GET` passed the first of the two checks, and only the handler refused them.
  Nobody was let in: a caller with no credential is answered `401`, as before.
- **A server that fails to start stops what it had started.**
  Its services stop in the reverse of the order they started, then the storage is released, then the audit sink, within `shutdown.timeout` of the failure, and `service.stop` and `server.stop` are recorded.
  The Host's own tasks then have one second to end, and a Plane that failed has ten for each piece of its own background work, before the rest is released.
  Before, it exited on top of them: a shared store or an audit writer was left as a crash leaves it.
  What was not released in time is logged as `server.start_release_incomplete`; the exit status is the failed start's, as before.
- **A Plane that fails partway through its start closes the listeners it had already bound.**
  An optional Plane with separate HTTP and gRPC addresses kept the first listener open when the second could not bind, answering `plane_not_ready` for as long as the server ran.
- **For Rust callers, a Host that ended or did not start no longer charges what is written below its volume to its quota.**
  Before, a process that outlives its Host kept that volume's quota, with the directory open, and a write there could still be refused by it.
  `permguard_host_core::storage::gate::install` answers what holds the charge, and dropping it ends it, in place of `uninstall`.
- **For Rust callers, a Host that ended or did not start keeps no audit trail and no signing key open.**
  The audit trails, the ring `host.operations` that seals them and what holds their retention to the Audit Plane held each other, so their files, their keys and the trails' writing thread stayed until the process ended.
  `audit::Engine::seal_no_more` gives the signer back, and `ShippedFloor` takes the acknowledgements alone.
- **For Rust callers, a Host that ended or did not start releases its clock.**
  The clock kept whoever records its anomalies, and the trails it records to read the clock, so their files stayed open until the process ended.
  `permguard_host::time::TimeGuard::observe` takes an observer by reference and hears it only while its owner keeps it.
- **A Data Plane of a `dataPlane` list mirrors the Control Plane of its own process when its entry turns mirrors on.**
  Before, the process was asked, which holds the settings of no entry, so that Data Plane mirrored nothing of the Control Plane beside it.
- **A start that fails before the server runs ends what it had started before it returns.**
  Before, its background tasks were asked to end and not waited for, and the work one had handed to a thread went on with the volume in its hands, so the next start in the same process could find it held.
  They now have one second together, and each one still running then is named in the `server.tasks_left` warning; the failure reported stays the same.
- **The audit records of a stop share `shutdown.timeout`, and one that is not written makes the drain incomplete.**
  Before, an audit store that stopped answering held the process past the budget, until the orchestrator killed it.
  It keeps no service running either: every service stops and the storage is released while the records are written, in their order.
  The process now exits with status `75` at the end of the budget, and `server.drain_incomplete` names each record not written: `audit: service.stop of <service> unrecorded` or `audit: server.stop unrecorded`, with the reason.
  A `service.stop` record the sink refused was only logged, and the stop was reported clean.
- **A task still running when a stop is over makes it an incomplete drain.**
  The certificate reload listener and the recovery principal's timer end with the server on every way out, a failed start among them.
  A task of the Host that does not end within `shutdown.timeout` is logged as `server.tasks_left`, and the process exits with status `75`.
- **A Host asked to stop ships what its Audit Plane has not acknowledged before its last heartbeat.**
  Before, it stated records written since its last `audit.ship` and never sent them, up to one `audit.ship_interval` of them: `permguard audit hosts` showed those trails `behind` until the Host started again.
  A `dr` restore in place of that Host was then `recovery_uncertain` with `trail_behind`, and `--accept-risk` was asked after a planned stop that lost nothing.
  The last heartbeat now states each trail as the last pass read it; one the Audit Plane did not take whole is still stated, and shown `behind`, and `host.audit_ship_left` says so in the Host's log.
  Shipping and the heartbeat share the time that `shutdown.drain_timeout` leaves of `shutdown.timeout`, as the heartbeat did: no batch leaves past half of it, and an Audit Plane that does not answer holds the stop no longer than before.
  On `postgresql-s3` the instance that stops gives up the job that ships, so another takes it at its next turn, no longer at the end of its lease.
- **Ordinary records the Audit Plane holds under no seal no longer put a settled space in doubt at its next restore.**
  A Host stopped or lost before its next seal leaves the Audit Plane ordinary records no seal ever covers: those of at most one `audit.checkpoint_interval`, an hour by default.
  Before, once a restored Host had been started, each later restore of such a space was `recovery_uncertain` with `trail_not_shown`, and `--accept-risk` was asked again.
  Such records past the one a settlement judged are now no doubt; one that carries a security mutation, or that a seal covers, is asked as before.
  Of a trail the Audit Plane holds with no seal at all and no security mutation, a settlement now records the last record held, which it did not record before.
  The restore marker and the backups keep their format: a settlement recorded by an earlier version is read as it is, and a trail with no seal then is asked once more, then recorded.
  An earlier version reads what this one records, and stays as strict as it was.
- **`scripts/check-external-plane-fixture.sh` fails when the test of the external Plane's table did not run.**
  Before, only its first run was refused when it tested nothing.
- **A server makes development material only for the Planes it runs.**
  With `autogenerate` and no `runtime.planes`, a server of one Plane wrote a credential and kept a name for every Plane of Permguard, and on `postgresql-s3`, where no volume keeps a name, it asked for the names of Planes it does not contain: `permguard-control-plane` did not start without `auditPlane.name`.
  Now the Planes the build carries and the configuration selects get a credential and a name, and no other; one the configuration leaves dormant gets none.
  What a volume of an earlier version keeps for other Planes stays there and is read no more: no identity is attested for a Plane that does not run on the server.
  For Rust callers, the function `with_provisioner` takes, and `permguard_std::provision::prepare`, are handed the spaces the process runs, each a `permguard_host::credential::HostedSpace`; `permguard_host::credential::Space` has two fields more, `development_host` and `development_people`.
- **`host members control replace` and `control release` work with a token.**
  Both are asked under `membership.admin` on the Host, and the command line could only ask for a space's token, which carries nothing on the Host: every token was refused, and only the Host's certificate ran them.
  They now take `--host`, as what is the Host's own does; with neither option the certificate runs them as before.
  `release` ends the `control` memberships of every space of the Host, and refuses `--space` before anything is sent, with status `64`.
  One it cannot end keeps no other in force: it goes through every space, then is refused with the code of the first that did not end, naming each that is not known to have ended, with its status and why, and each that ended; before, it stopped there and named none.
  One that ended by itself meanwhile, revoked at its Control Plane or ended by another call, is over and refuses nothing.
  One that ended and could not be recorded is not: the call is refused as `mutation_unrecorded`, naming it with the status it has now, and a replace joins nothing; before, the release answered success for it, and the replace went on to join.
  `replace` does the same with the memberships of the Control Plane it leaves, and joins the new one only once none is in force; before, it stopped at the first it could not end and did not say which had ended.
  `replace` takes `--space` beside `--host`, and needs it when several spaces of the Host follow a Control Plane: without it, or with one that follows none, it is refused `invalid_argument`, naming those that do.
  It waits for the streams of that space alone; before, another space's unshipped records held it.
  `ReplaceControl` has a field more, `space`, optional, over REST and gRPC.
- **Every run an ended membership left behind is carried to the Control Plane, not the latest alone.**
  A stream that ships nothing more begins a run at each revision of its membership, and only the last of them was carried once the membership was revoked: the records of the ones before stayed on the Host.
  Now each run with records its Control Plane neither acknowledged nor refused is carried into the run of the membership the space joins next; one wholly acknowledged is not.
  What one revocation leaves is carried the oldest first.
  A second one in the middle of a carry loses no record, but the part its own run had taken by then is carried after what the first had left.
  What is recorded in the run still open after its membership ended, until the space joins again, is carried too, whatever that run had to carry at that moment: before, one acknowledged whole or still empty was left where it was, and only a WARN said so.
  A run its Control Plane acknowledged whole is no longer named at WARN, or under `degraded`, as one that ships nothing.
  One with records its Control Plane refused, as it did not hold their ledger, still is, with how many it refused.
  A stream forked, or one that cannot be read, no longer keeps the others of an ended membership from being carried: what of each waits is marked at once, and a forked one's once its successor is approved.
  Nor does it keep the others from shipping, or from a collection: before, no stream shipped until that one could be read.
  It is named alone, with why, by `host.stream.unread` at WARN and under `degraded: evidence_shipping`, every pass tries it again, and a drain or a `control replace` is refused while there is one.
  A manifest that drops the ship task leaves its runs as the end of the membership does, each marked with what its Control Plane had: before, only the open one was, and the others were named as never shipped once the membership ended.
  Where the manifest gives that task another id, the new one ships those runs from there, each record once: before, it asked for their first batch again, and the stream shipped nothing more once a collection had deleted it.
  A restart at any point goes on where it stopped, and a carry an earlier version left half done is finished as it is.
  The record being carried when the process stopped is there once: a copy names where it was carried from, and the carry goes on after the one it finds among the last 4096 records of the stream; before, it was carried again.
  A membership revoked under an earlier version has left the acknowledgements of its earlier runs behind, so the one run it had marked is carried, as before.
- **What waits for a carry is never deleted, on a server that runs a Control Plane beside the Data Plane either.**
  There each record is offered to the Control Plane of the same server too, and once the membership had ended that one alone decided what a collection deletes, every hour and at each start: records the Control Plane the space follows had never had were deleted, and their run was named carried.
  Now a collection stops at what a carry has done, and the server's own Control Plane takes no part in a carry.
  Where that one refuses the records, as it does not hold their ledger, those recorded until the space joins again wait with the others, and are carried after them.
  A record an earlier version deleted before it was carried is never counted as carried: `host.stream.run_unshipped` at WARN, and `degraded: evidence_shipping`, name its run and how many are gone.
  What such a server records while no membership exists at all follows `operations.streams.acknowledged_retention`, `0s` by default: once its own Control Plane is done with it a collection may delete it, and the first membership is sent what is left.
  How many it is not sent, and of which run, is kept on the volume before the carry goes past them, wherever a stop cuts it, and such a run is never taken for one its Control Plane acknowledged.
  `host.stream.run_unshipped` says it at WARN once per start, apart for those the server's own Control Plane had refused, which nobody has, and `host streams list` counts them in a field it gains, `collected`, over REST and gRPC.
  The Host is not `degraded` for them: the setting deleted them and nothing brings them back, and a state nobody can end would hide the next one.
  Set it longer to keep it longer.
  A membership's shipping task that is not `required` holds no deletion back, so there too a record could go before the Control Plane the space follows had it: its run was then counted as acknowledged by that one, and the subscription stopped at the gap, `ack_behind`.
  Such records are now counted and logged the same way, their run is never named acknowledged, and what is left of it is carried into the next run, which that Control Plane takes.
  A stream an identity reset left behind counts what waited for a carry in each of its runs, in `host.stream.retired_unshipped` and as `retired` in `host streams list`: before, its newest run alone, and nothing of it once the server's own Control Plane had it.
- **A record carried from the other branch of a fork is read.**
  A tenant view leaves out a carried copy where it holds the place the copy names, and looked at its run and sequence alone.
  Where a run forked and the Control Plane holds one branch, the records carried from the other name places it holds another record at: they were received, and `decisions list`, `events list`, an export and a lookup by id never showed them.
  A copy is now left out only where the record held there is the same one, its place aside.
- **A reader that comes late to a stream reads it from what is left.**
  Where the first records of a run had been acknowledged and deleted, a subscription newer than the run asked for the first one at every pass, and the stream shipped nothing more to it, with nothing on health.
  Two cases led there: a Data Plane server that comes to run a Control Plane too, whose task toward its own started on a run already collected, and a membership ignored while the server ran one and in force again after it.
  Now a run its Control Plane acknowledged whole, or that was carried into the run of another membership, is done, and any other is read from the first record left; `host.stream.run_started_late` at INFO says where it starts.
  Only the server's own Control Plane is given a run from past its beginning, in the same process: one reached over the network refuses such a batch `out_of_order`, as before.
- **On a Host of several spaces, a change to a membership is answered as done once it is.**
  Where one server runs a Control Plane and a Data Plane, or several of either, `host members approve`, `reject`, `record`, `suspend`, `resume`, `fence` and `revoke run` changed the membership and then answered `invalid_argument`, asking for the space that `--space` had named.
  They now answer the membership's new state and revision.
- **Ending a membership on its member asks `membership.admin` on the Host, and works with a token.**
  `host members revoke plan` and `revoke run`, `POST /host/v1/members/{id}/revoke/plan` and `/run`, asked `members.revoke` on the Host where the Host holds the membership as a member: a permission no token carries there, so no token could end one, and the health message that names these commands led nowhere.
  They now ask there what `host members control release`, which ends the same memberships, asks: `membership.admin` on the Host, with `--host`.
  At the coordinator nothing changes: `members.revoke` on the membership's selector, with `--space`.
  Who gains: a token for the Host with `membership.admin`, and the Host's recovery certificate, end one membership their Host holds as a member, of any kind; neither ends one the Host coordinates.
  Who loses: a caller without a credential, where `host.authz.public[]` grants `members.revoke` on `host`. Only the `development` profile accepts such a grant; it let anybody end the memberships this Host follows and allows nothing now, so a server configured with it, or with `members.revoke` on any selector outside `plane/control` and `plane/data`, is refused at start with a message that says why: remove it.
  On a Host that holds both sides of one membership, the side a call is about is the one its caller may act on, whatever order its spaces are in.
- **A server of several spaces names on its health each membership whose Control Plane changed identity.**
  `host status` and `/health` name, under `degraded: evidence_shipping`, the memberships that ship nothing because their Control Plane answers as another Host; on a server with more than one space that keeps memberships they named none.
  They now name those of every space.
- **`host members list`, `pending`, `get`, `sync`, `sessions` and `verify` take `--host` on a member.**
  The Operations API answers them on the member's side under a token for its Host, and the command refused `--host`: with a credential that obtains its tokens none of them could be run on a member.
  They now take `--space` at the coordinator or `--host` on the member, as `host members revoke`.
  `grants`, `approve`, `reject`, `record`, `suspend`, `resume` and `fence`, the coordinator's alone, still refuse `--host`, naming the command and `--space`.
- **On a server of several spaces, a token for the Host lists the memberships every space holds as a member.**
  `GET /host/v1/members`, and `host members list`, `pending` and `sessions` without an id under `--host`, were refused `invalid_argument` naming the spaces, while `get` gave each membership by its id under the same permission, `membership.read` on the Host.
  They now answer them all, in the order of their ids, each naming its space under `member`.
  None that a space coordinates is among them: a token for that space lists those, as before.
- **`host imports gaps accept` takes `--host` too.**
  The Operations API accepts the gaps on the ledger, with a token for the Data Plane that imports it, or on the Host, with a token for the Host, and the command refused `--host`.
- **An audit action a Plane registers itself keeps the number of the change it records.**
  A Plane written outside this repository declares an action with `plane_id`, `security_epoch` and `security_number`, and the record of the change's outcome carried none of them on a volume: they were written for the actions of Permguard alone.
  They are now written for every action that declares them.
  Every record of Permguard's own actions is as before.
- **On PostgreSQL, the record of a rotation or a reset of the Host carries the number it took.**
  `host.identity.rotated`, `host.identity.reset` and `host.keys.rotated` take the next number of the Host's `security_seq`, and on PostgreSQL their outcome record carried neither the space nor the number, so a restore found a number missing that no record could supply.
  The record now carries `plane_id`, `security_epoch` and `security_number`, as on a volume.
- **A stop ships what the Host owes even when its listener does not drain.**
  Before, an error of the Operations API's listener ended the drain before the decisions and events were shipped.
  The stop says every error and everything left behind, and exits with status `75` as before.
- **A gap in the Host's own access trail is marked in it, as in every other.**
  Access records queue for the trail, and what the queue cannot take is dropped, counted and marked by `audit.access_dropped`.
  Before, the mark of the Host's own trail was refused as one of the Data Plane's and counted as a record lost, and the gap of a Data Plane beside another of its kind was marked in the Host's `plane/data` trail, without the Plane's id.
  Each is now marked in the trail that has the gap, with the component and the Plane of the records it stands for, and a reader of the trail is told of it.
- **What the Peer API refuses is recorded under `peer-api`.**
  Before, its records carried `component="operations-api"`, the name of the other listener, for a refusal over REST and over gRPC, and for a REST call shed by a full store pool.
- **A CRL revokes by its CA and its serial number, not by the serial number alone.**
  Of two CAs of one `x509` source, each with a certificate of one number, the CRL of the first ended the tokens of the second's certificate and denied its key for good.
- **A CRL of the second of two anchors of one name revokes what it lists.**
  A CA that renews its key under its own name is two anchors of one name while it rotates: a CRL signed by the one listed second refused its certificates at `/token`, but ended no token and denied no key.

## [0.4.4] - 2026-12-30

### Changed

- **A server on the `postgresql-s3` backend checks and migrates only the Host's tables and those of the Planes its binary can serve.**
  Before, every server checked, and under the `development` profile created, the tables of every Plane, so each standalone binary linked all of them.
  A start still refuses tables at another version than its build's, and never reads another Plane's; the all-in-one serves every Plane, and checks every owner as before.
  `permguard database status`, `plan` and `migrate` still cover every owner: beside a standalone server in development, they report the tables of the Planes it does not serve as not yet created.
  A backup still binds every row of the deployment's schema and every object of its prefix, whoever owns them.
- **The key that seals the Host's audit-query cursors on `postgresql-s3` is the Host's, in a table of its own, `permguard_audit_cursor_roots`, by the Host's identity.**
  Before, the Control Plane's tables kept it, so a server without one could not have had it.
  From the `production` profile up, run `permguard database migrate` before the first start: the Host's tables and the Control Plane's each move one version.
  A cursor of an audit query answered before the upgrade is refused once, and the query starts again.
- **`permguard migrate import` warns `storage.import_left` for each space of an Audit Plane or an Inventory Plane on the volume, whose state it does not carry.**
  Before, it left them behind and said nothing.
- **Every Plane and the Host's own APIs log a refusal at one level.**
  A refusal of class `internal` or `unavailable` is logged at `error`, every other at `debug`, a call turned away for its credential or its grant among them.
  Before, the Host's own failures were logged at `warn`, and the Audit, Authority and Inventory Planes logged no call turned away at all.
  A request refused because the surface or its store pool is full is logged at `debug` too, as `surface.shed` says the flood once: a full store pool still logged `api.failed` for each.
  The events keep their names, `api.failed`, `api.refused` and `api.denied`, `authz.denied` in the Data Plane, and no answer changes.
- **For Rust callers, what a Plane and the client both name has one definition.**
  `permguard_core::Refusal` is what every facade answers in place of its payload, before one `Refusal` in each Plane, and `permguard_server::wire` renders it over HTTP and gRPC for a Plane that names its component.
  The documents of the Authority Plane's management level are `permguard_authority_contract::management`, no longer `permguard_client::authority`, which keeps the calls and what each is asked with.
  The client's catalog answers `permguard_core::catalog::Zone` and `Ledger`, their tenant and their state typed, and `get_ledger` a `ServedLedger`, the ledger with the members that serve it.
  A revision or a default ref an older Control Plane leaves out reads as `1` and `main`, before as `0` and an empty text; a ledger in a state the client does not know is refused with `decode_failed`, before shown as it came.
  In an exported file, an Identity Source of `platform` has its `kind` before its `type`.
- **For Rust callers, a Host, a zone and a ledger are named by an id of their own type: `HostId`, `ZoneId` and `LedgerId` of `permguard-id`.**
  Before, each was a `String` or a `[u8; 16]`, and one could be passed where another was expected.
  A `ZoneId` and a `LedgerId` are read with `parse` and written with `Display`; a `HostId` has two spellings and says which, `hyphenated()` or `hex()`, `parse_hyphenated` or `parse_hex`, and a document's field names it with `permguard_id::host_id`.
  No document, file, table or key changes: what was written before reads as before.
  A stored or answered id that does not parse is refused as the damaged record it is, in place of being carried on as text; the client answers `decode_failed`.
  `Uuid` of `permguard-id` is the one that reads, writes and mints a UUID, `permguard_core::time` the one that reads and writes a date; the helpers of `permguard-host`, `permguard-canonical`, `permguard-events` and `permguard-language-core` that did it apart are gone.
  `permguard_core::planes::discovery::PlaneId` is `PlaneName`: `PlaneId` is a space's id alone, `permguard_host::spaces::PlaneId`.
- **A policy workspace whose `.permguard` records no ids for the ledger it tracks is refused before a push or a pull, and says to check the ledger out again.**
  Before, the call was made and its answer failed to verify.
  An id in that file edited into what is no id does not parse.
- **A directory or a row named by no id, where the Host keeps its streams and the Inventory Plane its Hosts, is said, no longer passed over in silence.**
  It is logged as `host.storage.misnamed` with its path or key, never deleted and never counted, and the rest goes on.
  What is only right about everything refuses instead: an export of the imported streams, the reads of the one ledger it lies under, the removal of a cluster's data, and a Host's drain receipt.

### Fixed

- **For Rust callers, `TlsOptions::client_config` of `permguard-client` checks the server's certificate against `server_name` itself.**
  Before, it ignored the name, which the client's own connections asked for in the handshake: a caller that gave the configuration to another connector, asking for the URL's host, was refused a certificate of the right name and accepted one of the wrong name.
  A name that does not parse is refused before anything connects.
- **A time is read only as RFC 3339 writes it, each field in its width and with no sign of its own.**
  Before, `2026-12-29T+9:30:00Z` or an offset of `++1:+1` read as a time.
- **A Host restored as a clone on `postgresql-s3` seals its audit-query cursors under a key of its own.**
  Before, the key stayed sealed for the identity the clone was copied from, and could not be opened under the clone's.
- **A Host whose Audit Plane is away no longer spends memory and CPU in proportion to what it has not shipped.**
  Before, each pass of `audit.ship`, and the measure of its lag every 15 seconds, read every record and seal not acknowledged into memory: the longer the Audit Plane was away, the more each one took.
  A pass now reads one batch at a time, just before it leaves, and nothing at all of a trail whose shipper has no registration at the Audit Plane yet.
  Once the Audit Plane is back, the backlog leaves in passes of at most 64 batches that follow one another at once, each trail in its turn; the order of the records, of the seals and of `security_seq` across trails is as before.
  A record that carries a `security_seq` now also waits while another `security` trail of its space lost records or cannot be read, since a lower number may be in it: before, the numbers it had lost were taken for none.
- **A trail that lost records or cannot be read is said by the Host, and stops nothing else.**
  A Host that no longer holds the records after the last one acknowledged sends the ones it holds after them, once: the Audit Plane refuses them as a gap and keeps them in its quarantine, and the Host is `degraded: audit_rollback` and states the loss in every heartbeat.
  Any trail that lost records, or that cannot be read, makes the Host `degraded: audit_unreadable`, with each trail and why, counted in the new gauge `permguard_audit_ship_trails_unreadable` and logged once; the ordinary records of the other trails ship and the heartbeats leave meanwhile.
  The records of that space that carry a `security_seq` wait until every record lost is back, since the Audit Plane takes the numbers of a space in order; no day that holds one of them is deleted meanwhile, so the space's trails grow.
  The remedy is to put each day file back as it was, from a backup of the volume; nothing accepts the loss instead yet.
  A trail whose `META.cbor` does not read holds back the numbers of its own space, never those of another; the trails the Audit Plane writes on its own Host, which are never shipped, hold back none.
  The heartbeat states a trail the Host cannot read as `unreadable`, and `permguard audit hosts` shows it `behind` until a heartbeat that reads it states it again.
  Before, one such trail stopped the heartbeats of a Host with nothing else to ship, and one whose `META.cbor` did not read stopped every trail.
- **A Host whose acknowledgements do not read says what to do.**
  When `host/shipped.cbor` is damaged no pass runs, and the Host is `degraded: audit_ship`: stop it, then put the file back from a backup or remove it, after which every trail is sent again from its start and the Audit Plane acknowledges again what it keeps.
  Before, everything stopped shipping with only a line in the log.
- **A security mutation leaves the Host under a seal.**
  A pass of `audit.ship` first seals each trail that holds a record with a `security_seq` past its last seal, once a pass, so the record and the seal that proves it leave together; when the signing key cannot be reached the records still ship, and the next pass seals them.
  The seal of a pass does not read the day again when this process wrote or read all of it: on a day of 100,000 records it takes some 9 ms, not 600; the hourly seal and the one at the stop still read the whole day.
  Each such seal is a checkpoint file of some 430 bytes, at most one a trail a pass, and no checkpoint is ever deleted: a trail that takes a mutation in every pass gains 1,440 files a day at the default interval of 60 seconds, and under `regulated`, where a mutation asks for a pass within a second, up to 86,400, 37 MB of them and about 350 MB on a disk of 4 KiB blocks.
  Under `regulated`, a mutation is witnessed only once the Audit Plane acknowledged a seal over it.
  Before, a mutation waited for the hourly seal, and `restore reconcile` dropped in silence those the Audit Plane held without one: up to an hour of revocations.
- **`restore reconcile` never answers `reconciled` when the Audit Plane shows that a trail is short.**
  A `security` trail of the space that the Audit Plane keeps less of than the Host stated, that the Host could not read, that the Host reported in `audit_rollback`, or that has a gap in the quarantine, leaves the space `recovery_uncertain`, naming the trail, unless the Audit Plane or the snapshot holds the very record the trail was said to go to; for a gap, the last record the Host sent past it.
  So does a trail with a fork in the quarantine, for what the Host wrote from there on is not held: a mutation made between two restores from one backup is no longer passed over because another record stands at its sequence.
  The Host states the digest of the last record of each trail for this, in its heartbeat, and `permguard audit hosts` shows a trail `behind` when the record kept there is another one; `host_last_record` and a gap's `through_record` name them.
  So does a mutation past the last seal of its trail, named with its number, and a space whose trails the Host never stated to the active Audit Plane.
  Before, the numbers of such a space ended early with no hole, and it was `reconciled` without its later mutations, revocations included.
  The recovery export of a restored Authority Plane carries this in a new member, `completeness`, over REST and gRPC: the `gaps`, `forks`, `behind` and `audit_rollback` of that space alone, and `stated_at`, when the Host last stated its trails; a Host's view carries the same for each space in `stated`.
  A batch refused before this version is kept in the quarantine without its space: its gap counts against every space of its Host, and `restore reconcile` then needs `--accept-risk`.
  An Audit Plane that does not send it, as one of an earlier version, leaves the Authority Plane `recovery_uncertain`; one that cannot compute it refuses the export.
- **A Host that stops with nothing left to ship is not shown behind.**
  Its last heartbeat states what it held before it records that its `audit.ship` sessions ended: before, `permguard audit hosts` showed the Host's own `security:host` one record behind after every graceful stop.
- **What the Audit Plane knows missing of a Host is not erased by the Host's next heartbeat.**
  It keeps what was last stated of each trail until a heartbeat states that trail again, and a Host restored and not yet reconciled neither ships the trails of the spaces that wait nor states them.
  Once such a space is reconciled, or its risk accepted, the next heartbeat states it with the time of the restore, and replaces all that was stated of it before.
  A heartbeat now follows each pass that leaves nothing to ship, not only one that had nothing to ship: a Host that wrote a record at every interval never stated its trails, so a restore of it could not be proved whole.
  Each trail is stated as the pass read it, so what the Host wrote while the pass ran does not show it `behind` with nothing missing.
  Before, a restored Host started by mistake before `restore reconcile` stated its older trails as whole, or shipped records of its own that covered what was missing, and the space was then `reconciled` without it.
  Such a Host also sealed what was restored to it, which left `restore reconcile` answering not ready for good: `restore run` now records in its marker the last checkpoint and the last record the snapshot held of each trail, and `restore reconcile` reads them there.
  A Host restored by an earlier version and not reconciled yet has no such record: its spaces are `recovery_uncertain`, and need `--accept-risk`; an earlier version does not read the marker of this one.
- **Upgrade the Audit Plane before the Hosts that ship to it.**
  An Audit Plane of an earlier version refuses every heartbeat of a Host of this one that holds a record, since each states the digest of its last record, and every heartbeat of a restored Host, which says when it was restored.
  It still takes the batches, but shows a Host with nothing to ship `stale`, then `dead`, and what it knows missing of any Host is no longer brought up to date.
- **A Host restored as `dr` from a copy of its stopped volume is reconciled.**
  A Host writes and seals a last time as it stops, so such a copy goes further than the Audit Plane: `restore reconcile` proves the two are one trail by the last record both hold, its sequence and its digest, and the restored Host ships the rest once it starts.
  Before, the space was not ready for good, for a checkpoint the Audit Plane did not hold and the Host could not ship.
- **`restore reconcile` leaves no space without a way out.**
  A missing number, a fork, a record or a seal that does not verify, or a trail not shown to be the snapshot's makes its space `recovery_uncertain`, the reason named, so `--accept-risk` settles it: before, it was not ready, though nothing the operator could do changed the answer.
  Not ready is left to a record this version has no decoder for, to a change that could not be applied, and to a space whose own trail, `security:plane/<plane>` or the Host's `security:host`, does not read on the restored Host: an epoch opened there and not seen would be opened twice.
  The trail's files are put back as they stood before the damage, or the snapshot is restored again.
  Each is said of its space alone, and the others are settled.
- **A command that could not write its answer fails, with exit status 70.**
  `permguard objects cat`, `reclaim run` and the help ended as a success when the output refused the bytes: on a full disk, a redirected object was a file cut short.
  A reader that closes the pipe early, `| head`, is still no failure.
- **`restore reconcile --accept-risk` keeps what is proved, and records what was found.**
  The security mutations before the first one not proved are applied, in order, in the operation that settles the space, and the first record of the epoch it opens names the last of them.
  Past that one, only what takes access away is applied, and only when a seal of the Host's covers its record: a token, a key, a Host or a membership revoked, an identity or a tenant suspended, an Identity Source disabled.
  Each is named, in `applied_past`, in the answer.
  A suspension or a removal of an identity the restored Plane does not hold suspends the one of the same type that holds the same key, and names it: the key is what was refused.
  When none holds it, a suspended identity is written so, as `<name>-suspended` where another holds its name.
  Every other number is named, in `not_applied`, in the answer and in `host.restore.risk_accepted`.
  Before, accepting a risk applied nothing past the snapshot, though the Audit Plane held and proved it: a revocation made since the backup was undone.
- **What `restore reconcile` found of a space is recorded beside the operator's reason.**
  It is a code, such as `trail_forked` or `number_missing`, and its words: `finding` and `why` in the answer, `finding` and `found` in the restore's marker, in `host.restore.risk_planned` and in `host.restore.risk_accepted`.
  Before, only the answer said it, and the records held the operator's reason alone.
  `--accept-risk` takes at most 512 bytes and `--operator` at most 128, refused before anything is done: before, a longer one failed the settlement as it was recorded.
- **`restore reconcile approve` judges the space again.**
  A space the Audit Plane proves by then is `reconciled`; one where the finding or the last number proved is no longer the plan's is refused with `risk_plan_stale`, and planned again.
  A plan recorded by an earlier version says neither, and is refused the same way.
  `restore reconcile` with no flag shows the plan that awaits approval, who made it and why.
- **A `restore reconcile` stopped by a crash leaves nothing under way.**
  The next one, or the next start of the server, first finishes or gives up what it had begun.
  Before, on a volume, the operation left open refused the next `restore reconcile` of that space and every later security mutation of it.
- **A restored Authority Plane is reconciled whatever changed since the backup.**
  Two security mutations of one kind past the snapshot, two Hosts revoked for example, are both applied: before, the second was refused with "this operation already changed the table", and the space was never ready.
- **`host.restore.risk_accepted` stands in the trail of the space it opens the epoch of.**
  A later `dr` restore of that space crosses from the epoch given up to the one opened by reading it there, only where the Audit Plane took that record: a trail it refuses, the first of the known limits, leaves that restore `recovery_uncertain`, and `--accept-risk` is asked again.
  Before, it stood in the Host's own trail for every space, so the later restore missed that number and asked for `--accept-risk` again; it still does for a risk accepted by an earlier version.
- **`restore reconcile` never passes over a record of another history.**
  A backup taken after an accepted risk goes on in a new epoch, while the Audit Plane may keep the records that were given up: a record at a number the snapshot reached, which neither its trails nor a settlement it records holds, is `trail_forked`, nothing after it is proved in any trail, and it is named.
  Before, such a number was taken as already in the snapshot: the space was `reconciled`, and a revocation among those records was lost with no word of it.
- **What a `restore reconcile` judged is not in doubt at the next restore.**
  Each settlement, `reconciled` or `risk_accepted`, records the last sealed record it judged of each trail it read and verified and the Audit Plane that showed it, and every backup taken after it carries that.
  A later `dr` restore takes what a trail holds up to there as judged already, while the Audit Plane still holds the same record at that place: the mutations replayed are proved once, and the ones given up are not asked again.
  What the Audit Plane still lacks is found and asked again at each restore: a record it acknowledged and no longer holds, a trail kept less far than the Host stated it, or a number never sealed.
  An Audit Plane that answers and no longer reaches the record it showed was itself restored from before it: the space is `recovery_uncertain`, with `audit_rollback`.
  A trail not read or not verified at the settlement, and a record sealed only after it, are judged then as if for the first time.
  The first of the known limits still holds: once the restored Host ships into a trail the Audit Plane keeps further, the fork leaves a later restore `recovery_uncertain`.
- **An Audit Plane that does not answer `restore reconcile` is named.**
  It is in `not_answering` in the answer, and one before the active one is a warning too.
  When the list of the Audit Planes itself cannot be read, `not_answering` is absent, and `why` says what stopped it.
  Where the snapshot still named it as the active one, or it became so after the snapshot, the space is `recovery_uncertain`: before, a revocation shipped only to a Plane since succeeded and gone was lost, and the space was `reconciled`.
- **What `restore reconcile` could not read is said trail by trail.**
  An export that fails or does not parse, or an Audit Plane before the active one that is gone, no longer hides what was read elsewhere: the rest is judged, and the numbers after what was read are said to be not known.
  Before, one failure answered `audit_plane_unavailable` for every space, and accepting the risk gave up everything.
- **A space proved after a stopped `--accept-risk` goes on past the epoch that run opened.**
  The first record of the next epoch, `host.restore.epoch_opened`, names the last number held: it is no accepted risk and carries no reason.
  Before, the next change took a number of the epoch given up, and the Audit Plane refused the trail.
- **Material a restored Authority Plane drops leaves its version behind.**
  A trust bundle or a revocation list withdrawn past the snapshot is dropped, and nothing older than it is taken again.
- **An earlier version does not read what this one wrote of a restore.**
  It refuses the marker of a `dr` restore, and an Identity Source that dropped a revocation list: go on with this version.
  It has no decoder for `host.restore.epoch_opened`: where a trail of a space holds one past the snapshot, its `restore reconcile` answers `not_ready` for that space, and `--accept-risk` does not settle it.
- **An audit trail that does not say what it is of stops no `dr` restore.**
  Its space is restored without what the snapshot knew of its trails, `restore run` says so, and it is `recovery_uncertain`: before, a damaged `META.cbor` of one trail refused the whole restore.
  A damaged `host/shipped.cbor` is still refused by the scan of the volume, unless the damage hides what the file is; every space is then restored the same way.
- **A batch refused at every pass fills the quarantine no longer.**
  The Audit Plane keeps the first batch of a Host's for each fork or gap, and refuses the later ones the same way without keeping them; the entry of a gap names the last record the longest of them held, `through_seq` and `through_record`.
  Two lives of a Host restored twice from one backup are two pieces of evidence, though they fork at one sequence: each fork is told by the record refused.
  Before, each pass left another one, until the Host was over its quota and every batch of it was refused.
- **One trail that cannot be read stops the sealing of no other.**
  A pass of `audit.ship` and the stop of the process go on past it, and end only when the signing key does not answer.
- **`permguard audit hosts` names the right trail for a gap or a fork in a trail the Audit Plane keeps nothing of.**
  The quarantine keeps the space that shipped each batch: before, the digest was computed as if the Host itself had written it.
- **A trail whose lag cannot be measured counts against the audit objectives.**
  From the second measure in a row that fails, `audit_ingestion_lag` and `audit_acknowledgement_lag` hold readiness, and `degraded: audit_shipping` stays, naming it; the other trails and the silence of the Audit Plane are measured all the same.
  One measure that fails leaves the verdict before it standing, and a Host that has none yet is not made ready by it.
  Before, one such trail stopped every measure, and the last verdict stood, a release included.
  A trail with nothing acknowledged is measured from its first record kept, also after retention deleted the ones before it.
- **After a change of Audit Plane, one trail that cannot be read no longer holds back the others.**
  They are handed over, and the Host registers again at once only for key epochs it did not ask for yet: before, it registered again about every second, for ever.
- **Two security mutations that ended together no longer stop a trail from shipping.**
  On files, their outcome records were written in the order of their random operation ids, so a higher `security_seq` could come before a lower one in one trail, which then never left the Host.
  They are now written in the order of their numbers.
- **A trail more than 1,000 checkpoints behind ships again.**
  Before, once an Audit Plane had been away for some 41 days at one checkpoint an hour, the trail stayed behind for good.

### Known limits

- **A trail restored `dr` stops shipping when the Audit Plane keeps it further than the backup.**
  The restored Host goes on from the backup's last record, so what it writes next is another record at a sequence the Audit Plane keeps already: every batch from there on is refused with `stream_forked`, and `permguard audit hosts` shows the trail in `forks` and `behind`.
  The security mutations of that space no longer leave the Host, whichever of its trails holds them, and its volume holds the only copy of those made since the restore: keep the volume and the backup from before the restore.
  The Command Line page of the operations says what to look at, under `restore reconcile`.
- **A Host restored `dr` from a backup older than its last registration ships nothing.**
  A Host registers again at each start, key rotation and renewed credential, and each registration names the one before it: the restored Host names the one its backup holds, and the Audit Plane refuses it with `registration_stale` once the original Host registered after the backup.
  A copy of a Host that was stopped, and not started since, is not affected.
  The Command Line page of the operations says what to look at, under `restore reconcile`.

## [0.4.3] - 2026-12-29

### Added

- **The OTLP trace exporter speaks TLS to an `https://` collector, verified under `host.otel.tls.ca` alone when given, else under the platform's roots; nothing turns verification off (SEC-071).**
  Before, an `https://` endpoint was accepted and every span dropped, the exporter having no TLS at all.
  `host.otel.tls.ca` holds one to 16 CA certificates in PEM, each a CA; the collector's certificate is verified against the endpoint's host name.
  `host.otel.tls.cert` and `host.otel.tls.key` present a client certificate to a collector that asks for one: given together, read as the Host's own TLS key is read, the key refused at start when it is not the certificate's.
  `host.otel.headers_ref` names the collector's headers, `key=value` pairs separated by commas as `OTEL_EXPORTER_OTLP_HEADERS` writes them, resolved from the Host's secret store once at start and never logged; it is refused beside `OTEL_EXPORTER_OTLP_HEADERS` or `OTEL_EXPORTER_OTLP_TRACES_HEADERS`, since which one wins would be a guess.
  Their environment names are `PERMGUARD_OTEL_TLS_CA`, `PERMGUARD_OTEL_TLS_CERT`, `PERMGUARD_OTEL_TLS_KEY` and `PERMGUARD_OTEL_HEADERS_REF`.
  A collector that is down or refuses still costs dropped spans, counted, and never a slower or failing request.
- **The Authority Plane's trust fetcher reaches bundle endpoints, CRLs, discovery documents and JWKS through the operator's forward proxy, by HTTP `CONNECT`: `authorityPlane.egress.proxy`, off unless stated (SEC-070).**
  Before, every fetch connected straight to its destination, so where Hosts reach the Internet only through a proxy no source outside the network, a public identity provider's included, could be read.
  `url` names the proxy, `http://host:port` spoken to in the clear before the tunnel, or `https://host:port` spoken to over TLS, verified under `ca` when given, else under the platform's roots; a URL that names a user is refused.
  `user` and `password_ref`, given together, send `Proxy-Authorization: Basic` on `CONNECT` alone, never inside the tunnel; `password_ref` is a secret reference, resolved from the Host's secret store once at start and never logged.
  The destination's TLS is verified end to end inside the tunnel under the trust it has without a proxy, the platform's roots, a `spiffe` bundle or an `oidc` source's `tls.anchor`, so a proxy that intercepts TLS fails every fetch.
  With `resolve: local`, the default, the Host resolves the destination, checks every address against the egress rules before `CONNECT`, and `CONNECT` names the address it checked, never the name.
  A 502, 503 or 504 from the proxy moves the fetch to the next checked address, and any other answer fails it with the proxy's status; the proxy's answer is bounded to 5 seconds and 8 KiB, within the fetch's 10 seconds.
  `resolve: proxy`, for a Host that cannot resolve external names, sends the name on `CONNECT` and lets the proxy's own allow list judge it, an address named as such still checked by the egress rules; it is said at `warn` at start.
  `bypass` lists the destinations reached directly, still under the egress rules: a name, a `.suffix`, or a range that holds every address the name resolves to; a range is refused at start with `resolve: proxy`.
  `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` are never read: only these settings, or `PERMGUARD_AUTHORITY_EGRESS_PROXY_URL`, `_CA`, `_USER`, `_PASSWORD_REF`, `_BYPASS` and `_RESOLVE`, choose a proxy.
  Nothing else of Permguard goes through it.
- **A fetch of an Identity Source's trust material that fails is kept on its source and counted, not only logged: `fetch_failed`, by the address it reads, and `permguard_authority_fetch_failures_total` by `material` (SEC-072).**
  Before, a failing fetch, a forward proxy stopped or refusing included, was seen only as `authority.fetch_failed` in one instance's log.
  A fetch whose answer is refused, unreachable or past its bounds, or whose material is read and not kept, is recorded on its source with the address, why and since when it failed for that reason, as a change of the source in its tenant's trail; the reason names no source of another tenant and no credential, and is kept to 1 KiB.
  It is recorded once for each reason: a fetch failing again on its schedule writes nothing, and another reason is recorded again.
  `GET …/identity-sources/{name}` and `GetIdentitySource` answer it as `fetch_failed`, from every instance of the Authority Plane, and `identity-sources get` prints each as `fetch_failed:`; the material held serves meanwhile, until its bound, as before.
  The next fetch of that address kept, or its material held read again unchanged, clears it.
  A bundle refused for One CA, one source is such a failure: it is kept as `fetch_failed` of its endpoint beside `refused_material`.
  `permguard_authority_fetch_failures_total` counts every failed fetch by `material`, `bundle`, `crl`, `discovery` or `jwks`; the warning `authority.fetch_failed` stays.
  Why the JWKS a create or an update of an `oidc` source read was not stored, its `jwks.not_fetched`, now says the refusal's message alone, never its internal detail, which the log alone carries, as `authority.fetch_unkept`.
- **The Helm chart's `tracing` value renders every Host's `host.otel`, and `authorityPlane.egress` the Authority Plane's `allow` list and forward `proxy`; the chart refuses at install what each Host refuses of them at start.**

### Changed

- **The reason a tenant reads of a failed fetch of trust material, in `fetch_failed` and in a create's or an update's `jwks.not_fetched`, names the address its source gives and what failed, by its kind, and never the operator's egress proxy or an address a name resolved to (SEC-072).**
  Before, it said the proxy's URL, the addresses the Host resolved and tried, each with its error, and the range the egress rules refused, such as `10.20.0.7 is private (RFC 1918)`: the operator's network, told to a tenant.
  A reason now says one of: refused by the egress rules, with which rule; its host was not resolved; no address of its host accepted a connection; no complete answer within 10s; its TLS, with what the handshake or the source's `tls.anchor` says; the status it answered; its answer, with why it is refused; or the platform's egress, which failed, refused it, or reached no address of its host.
  What the destination itself answered, its status, its TLS and why its answer is refused, is said whole, as before.
  The warning `authority.fetch_failed` carries all of it for the operator, the proxy, its answers and the addresses tried, as `error`, beside the tenant's `reason`, and a create's or an update's fetch of a JWKS that fails now says it too.
- **Under the `regulated` profile a Host refuses to start when it exports traces to a plain `http://` collector whose host is not a loopback address or `localhost`: the control `otel.tls_beyond_loopback`.**
  `production` and `development` accept such a collector as before, for a deployment that runs one without TLS; `otel.tls` beside an `http://` endpoint is refused in every profile, since it would be ignored.
- **A request's PostgreSQL statements end at `limits.request_timeout`, 30 seconds, past which no caller waits for the answer: a statement still running then, behind another session's row lock for one, is cancelled and its unit of work rolled back.**
  Before, a statement waited with no bound, keeping its thread and its connection long after the request was answered, and enough of them emptied the pool.
  The bound is set as the unit's `statement_timeout` when it begins, once its scope is taken: a scope is still waited for its `scope_wait` and refused with its own message, as before.
  A cancelled statement, SQLSTATE `57014`, is answered `unavailable` (503), never run again, and the message names `limits.request_timeout`.
  Background work, migrations, `permguard database` and a scope held across units take no bound.
- **The Control Plane, its catalog and policy transfers included, the Authority, Audit and Inventory Planes, the Operations API and the Peer API run their store calls in a pool of their own each, `PERMGUARD_MAX_BLOCKING` (64) at once, and a full pool refuses at once, `overloaded` (503), rather than queue behind work it cannot bound.**
  Before, they ran in the process's shared blocking threads, or on an async worker, as the Control Plane's catalog and policy transfers and the Audit Plane's gRPC reads did: a slow disk, S3, PostgreSQL or Vault held threads every other surface of the process needed.
  A slow S3 behind a push or a fetch no longer stalls a Data Plane decision of the same all-in-one.
  The Authority Plane's token endpoint answers a full pool `temporarily_unavailable` (503).
  The Control Plane's decision and event reads answer it as their store's `unavailable` (503).
  On a coordinator, a peer session's frames are handled in the Peer API's pool: a frame that finds it full is answered `unavailable`, which a member retries as it does any transient refusal, and the channel ends.
  A flood of refusals is logged once at `warn` when it starts, `surface.shed`, and once at `info` when a second has passed without one, `surface.shed_ended`, with the pool's name and how many were refused; each refusal is counted in `permguard_store_pool_refused_total`.
- **A server's runtime lends as many blocking threads as every pool it can hold at once, plus a reserve of 64, never fewer than 512: the Data Plane's evaluation slots, its two pools and the six store pools, `PERMGUARD_MAX_BLOCKING` each (D-004).**
  Before, it lent 512 whatever the configuration: at the defaults the pools alone could ask for more than that, so a pool with permits free could still wait, unseen, for a thread another pool held, and a larger `PERMGUARD_MAX_BLOCKING` only made that wait longer.
  At the defaults a server now lends the Host's cores plus 576 threads; a pool that is never made, as on a process that does not serve its surface, takes none of them.
  Every binary builds its runtime from its configuration, after reading it, so `PERMGUARD_MAX_BLOCKING` sizes the runtime it runs on.
- **Shedding is logged once when it starts and once when it ends, with its count, instead of once for every request refused: `surface.shed` at `warn` with the bound reached, then `surface.shed_ended` at `info` with `shed` and `lasted_ms` once a second has passed without a refusal.**
  This holds for a surface's request budget, `bound="requests"`, its bytes in flight, `bound="request_bytes"`, and each store pool, by `pool`.
  Before, a flood of refusals wrote one line each, enough to fill a disk or a log pipeline; every refusal is still counted in the surface's metrics by its 503.
- **An HTTP/2 connection with no stream open for 5 minutes is closed with GOAWAY, so a client that answers the pings and never opens a stream no longer holds its connection, and its share of `limits.connections_per_peer`, for ever.**
  A client so closed reconnects, as it does past `connection_lifetime`.
  A stream that stays open, a watch among them, keeps its connection however long it lasts; HTTP/1 keeps its idle bound as before.
  The bound is fixed, not a setting.
- **`limits.connections_per_peer` counts an IPv6 peer by its /64, and an IPv4-mapped IPv6 address as the IPv4 address it maps.**
  Before, each IPv6 address counted alone, so one host holding a /64 could open the per-peer cap from as many addresses as it liked; IPv4 addresses still count one by one.
  An exemption is still read against the peer's own address, and `transport.peer_saturated` names the group counted as `peer.counted_as`.
- **The answer to a Host's background calls, the revocations watch of a coordinating Plane, the registration and audit-ship pass and the deliveries to a shared Audit or Inventory Plane, is refused past 1 MiB, as malformed, where 64 MiB was read before; every other call keeps its 64 MiB.**
  The revocations watch asks its pages 250 revocations at a time, where it asked 1000, so a page of revocations each as long as one may be still fits.
- **The token endpoint refuses, `invalid_client`, a certificate whose serial number is longer than the 20 octets RFC 5280 allows a CA to make it, beside the sign octet DER may put before them, from an X.509 or a SPIFFE Identity Source.**
  A key a revocation denies is listed with its certificate's serial, so this bounds how long a revocation, and a page of them, may be.

### Fixed

- **A Host asked to stop is not ready at once, and a shared Audit Plane that does not answer no longer holds the stop: what the stop says to it is cut at the time the drain does not use, `shutdown.timeout` less `shutdown.drain_timeout`.**
  Before, readiness stayed true, and the `shutdown.timeout` clock did not start, until this boot's `audit.ship` sessions had been ended at the Audit Plane, which waited with no bound; an orchestrator then killed the process past its grace, with nothing drained.
  The cut is logged at `warn`, `server.closing_cut`, and the drain goes on within its own budget; the sessions end at their tokens' expiry, as after a crash.
  The release that seals the trail and frees the store always keeps at least the one second `shutdown.timeout` must leave past `shutdown.drain_timeout`: after a close that used its whole time, the drain gives up to that second of its own, so a slow close and a drain that uses all its time do not make the stop incomplete.
  A delivery to a shared Audit or Inventory Plane runs as blocking work, off the async workers, and the process exits within its budget without waiting for a call the stop gave up on.
- **A synchronous call's timeout bounds the whole exchange, the answer included: a peer that sends one byte every few seconds fails the call at its deadline, as a timeout, instead of keeping it open for hours.**
  Each address it resolves to still gets the whole timeout to connect.
- **Vault Transit custody sends four requests at once and holds at most 16 more waiting, refusing the next at once, `the KMS client is busy`; a caller waits for its answer 20 seconds at most, and a request whose caller has gone, or whose wait has passed, is dropped before it is sent.**
  Before, one request was sent at a time from a queue without bound, and a caller waited with no deadline, so behind a slow Vault the backlog never drained.
- **The Authority refresh, the S3 client and Vault Transit custody give each address a name resolves to 5 seconds to connect, and try the next, instead of spending their whole bound on a first address that drops packets.**
  Before, the Authority refresh spent its 5 seconds there and its status lists expired, tokens then refused.
- **The Authority refresh's retries, of the key set and lists and of the platform document, and a member space's join retries are spread by 20% either way, as the trust fetcher's are, so Hosts that restarted together no longer retry together.**
  A wait after success keeps its exact cadence.
- **The Authority Plane's records of issued and refused tokens and its other reads and writes, the Operations API's calls, the Control Plane's event reads and a member's first contact run in their store pool, never on an async worker.**
  Before, each of these still called its store on the worker that served the request, after the pool or beside it, so a slow store held a worker every other request of the process needed.
  A token request that finds the pool full is refused `temporarily_unavailable` (503), as before, and its refusal is recorded in the pool if a slot is free by then; otherwise it is logged `authority.token_unrecorded` at `warn`.
  A check of the workspace now fails when a handler, or a helper handed its facade, calls the store outside the pool.
  The Control Plane's key set, `/control-plane/v1/keys`, is read in its store pool too: on PostgreSQL its ring reads its journal again from the database once its reading is 5 seconds old, and a full pool answers `overloaded` (503).
- **A Host proved by an X.509-SVID, or by a certificate an external PKI names by its own names, waits at start for the published Identity Sources that map its identifier, 60 seconds at most, instead of stopping when the Authority Plane or the Platform Plane does not answer yet.**
  The read, and the Platform Plane's document when the Host holds no platform record, is asked again while it fails, after a pause that doubles from 100 ms up to 2 s, as the first SVID is waited for.
  Each answer is checked against the time it is read at, not the time the Host started; every space of the Host shares the one read.
  The first failure is logged once at `warn`, `host.identity_sources_unread`; past the bound the Host refuses to start as before, naming the last answer.
- **The Authority Plane's trust fetcher asks again from 1 second for a bundle, a CRL, a discovery document or a JWKS its source has never held, as after the source is created, instead of waiting a minute and then up to an hour.**
  While the source holds no material for that fetch, a failure is retried after 1 s, doubling up to 30 s, with the same 20% jitter, until the material is held.
  Once it is held, a failure waits from a minute up to an hour as before, so a source that holds its material never hammers its endpoint.
  A fetch the egress rules refuse, or whose answer its checks refuse when it is kept, such as a bundle holding another source's CA, a bundle whose `spiffe_sequence` goes back or a CRL no anchor of its source signed, keeps the slower schedule even with nothing held: trying again soon changes neither.
  An answer the platform could not store, its state unavailable or not committing, is a failure, asked again from 1 s.
  A failure of the platform's egress proxy is not one of those: it is asked again from 1 s too.
- **A Host proved by an X.509-SVID keeps serving the SVID it holds while the SPIRE agent does not renew it, until the SVID's `not_after`, and no TLS handshake, first-contact proof or outbound connection waits on the agent any more.**
  Before, each of the three asked the agent itself once the SVID was past half its validity, the handshake under a lock held across the ask for up to 10 s, and a proof or a connection failed when the ask failed although the SVID held was still valid.
  A Host now reads each space's SVID once, per Workload API socket and SPIFFE ID, and keeps the Workload API's `FetchX509SVID` stream open in the background, taking each SVID the agent pushes on it; when the stream fails it is opened again after 1 s, doubling up to 30 s, and the first failure while an SVID is held is logged once at `warn`, `client.svid_renewal_failed`, with when the SVID held ends.
  A handshake reads only the SVID of the space whose name the caller asks, so one space's agent never holds another's handshake; a name no space holds reads each space's SVID held, without waiting on any agent, so a DNS name an SVID gains at a rotation is served at once.
  An agent that keeps the stream open but pushes no new SVID is asked anew once the SVID held is past two thirds of its validity, SPIRE rotating at half: the stream is dropped and opened again on the same 1 s to 30 s schedule, logged in the same once-per-episode warning.
  Past its `not_after`, with no new SVID, the space shows no credential on the Peer API, logged once as `transport.credential_unshown`, and its proofs and outbound connections fail, as before for an expired certificate; before, the handshake still showed the expired SVID.
  The first SVID is still waited for 30 s at start, and the stream ends with the last of its readers, as when a Host stops.
- **A Host's outbound credential caught mid-rotation, a certificate or key file missing or cut short, or a certificate written before its key, keeps the pair it holds while that pair is valid, instead of failing the connection.**
  This holds for a key file and for a key the Host's custody holds, and is what the Peer API's own listener already did: the new pair is taken at the first connection once the certificate and its key agree again.
  The first failure is logged once at `warn`, `client.credential_not_reloaded`, with when the pair held ends, and the recovery at `info`, `client.credential_reloaded`; a pair held past its `not_after` is never used, and the read fails as before.

## [0.4.2] - 2026-12-27

### Added

- **An Identity Source of kind `oidc` may name the CA certificates its issuer is served under, `tls.anchor.pem`: its discovery document and its JWKS are then verified under them alone, never under the platform's roots, and no other source's fetches trust them (SEC-069).**
  The shape is the `x509` kind's `anchor`, one to 16 CA certificates in PEM, each a CA within its validity when the anchor is given or changed; anything else is refused `invalid_argument`, the source left as it was.
  `permguard authority identity-sources create` and `update` read `tls: { anchor: { file } }` and send the file's content, and `get` prints `tls.anchor:`, the SHA-256 of each certificate.
  The server's certificate is verified in full under the anchor, its name against the URL's host included; an anchor that expires once accepted fails the source's fetches, so its last good JWKS serves until `jwks.max_age` (SEC-065), and changing or removing the anchor reads the JWKS again under the new trust.
  An anchor opens no address: an issuer at a private address still needs `authorityPlane.egress.allow`, and no setting turns certificate verification off.
  A private CA added to the platform's roots for one issuer, through `SSL_CERT_FILE` or the image's store, can move to that source's `tls.anchor`, so that no other source trusts it.

### Fixed

- **The Authority Plane's trust fetcher tries every address an issuer's or a bundle endpoint's name resolves to, in the resolver's order, not only the first.**
  Each address is given 3 seconds to accept the connection, within the fetch's 10, so an IPv6 address first on a network without IPv6 egress, or a first address that is down, no longer stops the fetch.
  Every address is still checked against `authorityPlane.egress.allow` before any is tried, and one the rules refuse still refuses the whole fetch.
  Once an address accepts the connection, a TLS or HTTP failure is the fetch's own and no other address is tried; when none connects, the failure names each address tried.
- **A Host proved by an X.509-SVID waits for it at start, 30 seconds at most, instead of stopping when the SPIRE agent has not synced its entry yet.**
  The Workload API's stream is read on until a message gives the SVID the space names, or one SVID when it names none, and a refusal (`no identity issued`) or a failed connection is asked again after a short pause.
  Past 30 seconds the Host refuses to start as before, naming the SPIFFE ID and the Workload API's last answer; the CLI and the Rust client library wait the same way for their first SVID.
  A renewal, once half the SVID's validity has passed, never waits.

## [0.4.1] - 2026-12-26

### Added

- **`permguard-id`, the crate of Permguard IDs: the one parser, the constructors and the types every crate reads an identifier with, re-exported as `permguard_core::identifier`.**
  `PermguardId` and `PermguardIdPrefix` are valid by construction, compare by their canonical text and are read and written by serde as it; `Name::generate_v7` makes a name.
- **`task check:identifiers`, in `task check` and the CI's `checks` job: outside `crates/permguard-id` and test code, no crate writes a Permguard ID with `format!`, tests its scheme with `starts_with` or splits one on `/`.**
  It reads every crate's syntax tree; an exception is listed with its reason in `crates/permguard-conformance/identifiers.json`.
  A constant holding an identifier's start counts as the scheme wherever a `format!` expands it, and a split of a value typed `PermguardId`, `PermguardIdPrefix` or `Subject` counts whatever its name.
- **The Authority Plane's runtime contract is a crate of its own, `permguard-authority-contract`, and its permissions a document, `contracts/permissions.json`.**
  The crate holds what every Plane and client reads from the Authority Plane: the token's claims and `authorization_details` element, the token answer, the OAuth metadata, the discovery document, the key sets' document, the status lists, the published document of the sources and the revocations; it depends on no crate of the Authority Plane (ARCH-013).
  The permission catalogue, version `1.0`, holds the built-in roles with their names, classes and operations unchanged, and what each is for; the Authority Plane reads it in place of code.
- `permguard-authority-plane-server` offers `module_with(Backends)` beside `module()`: the Authority Plane over the backends of its three ports a build gives, and the Identity Source kinds it serves beside `x509`, `spiffe` and `oidc`, each declared in the discovery document with the schema of its settings; a kind served twice refuses the start.
  `/token` proves a caller through a kind composed in as through Community's, and the identities of the given directory admit it.
  A kind declares the forms of subject its sources' rules map and what a `client_id` sent with its credential names; every assignment is read against the given `PermissionCatalog`, so a permission it adds resolves at `/token`.
- **An Identity Source of kind `oidc`: an issuer of JWTs, whose JWTs are presented at `/token` as client assertions.**
  Its settings are its `issuer`, the `audience` its JWTs name, its `jwks` URL, read from the issuer's discovery document when left out, with `max_age` (24 hours), the `algorithms` it admits, never `none` or an `HS*`, the `claim` mapped (`sub`), `max_lifetime` (10 minutes, at most one hour) and 1 to 64 `subject` rules, each literal text and up to four `{name}`; discovery declares their schema.
  The JWKS is read through the trust fetcher under `authorityPlane.egress.allow`, refreshed on its `Cache-Control` `max-age` between 5 minutes and one hour and once for a `kid` it lacks, at most once a minute; past `jwks.max_age` without a good fetch no token is issued under the source, and a key the JWKS no longer holds revokes every token its JWTs obtained.
  `/token` takes `client_assertion_type` jwt-bearer and `client_assertion` with a DPoP proof (`private_key_jwt`, listed in the metadata), checks them in ten ordered steps, answers every refusal `invalid_client` naming no source and records its reason (`issuer_unknown`, `assertion_malformed`, `assertion_audience`, `assertion_expired`, `assertion_replayed`, `assertion_signature`, `jwks_stale`); each `jti` is spent once its issuer's across replicas in the token's transaction, whichever source of whichever tenant admits it, a source holding 100 000 unexpired ones refused `rate_limited` while the other sources of its issuer are served; a JWT its sources map to two Permguard IDs, `client_id` naming none, is refused, as a certificate is.
  The token is bound to the proof's key and lives as its caller's do; in `production` it holds no `Administrative` operation, `members.grant`, `members.approve`, `members.revoke` or `policy.push`.
  No identity of a Host or a Plane admits an `oidc` source.
- A create or an update of an `oidc` Identity Source that leaves it `active` holding no JWKS, as a create does and an update of its issuer, its JWKS URL or its algorithms, reads its JWKS once after the change is committed, within 10 seconds, through the trust fetcher and its egress rules, and keeps it as the fetcher keeps one.
  The answer carries it, `jwks` in `IdentitySourceAnswer` and `IdentitySourceResponse`, `fresh` with its keys, or `not_fetched` with the reason: a failing read never fails the change, and the fetcher reads the JWKS again on its schedule.
  The command line prints it, `identity source corp-idp created; revision 8; jwks fresh: 2 keys, fetched …, serves until …`, or `jwks not fetched yet: <reason>`.
- The command line takes a JWT of an `oidc` source as its credential: `credential.jwt.file`, `--credential-jwt-file`, `PERMGUARD_CREDENTIAL_JWT_FILE`, a file read again for every token, owner-only as a secret key file, its tokens bound by DPoP to an EC P-256 key kept owner-only in `tokens/jwt-key.pem`; `permguard_client::token_source::Credential::Jwt` is the client's.
- A token given to the command line, `--token-file`, is given with the key it is bound to: `--token-key-file` (`auth.token_key_file`, `PERMGUARD_TOKEN_KEY_FILE`), the private key of its `cnf.jkt`, whose proofs go with it toward TLS listeners, or the certificate of its `cnf.x5t#S256`, `--credential-cert` and `--credential-key`, shown beside it on mTLS and counted as the same credential; without either it is refused; `permguard_client::token_source::Given` is the client's.
- **The infrastructure's sources: `platformPlane.infrastructure.sources`, the Identity Sources of `administration`, `x509` or `spiffe`, that prove the partition's Hosts and Planes.**
  The Platform Plane refuses to start without them, a source without a name or a kind, a name twice or another kind, naming the setting; under `autogenerate` they are the development CA's, `{ name: local, kind: x509 }`.
  Its document and every Host's platform record carry them as `infrastructure.sources`, names and kinds only, inside the digest; a change of them is followed at once.
  A Host whose credential, its own or a space's, is of a kind none of them has refuses to start, naming the setting: against the record it holds, and at its first start once it has read the first document; a Host that runs the Platform Plane or the Authority Plane proves every space by a certificate under `platform.anchor` and is not checked.
  The Authority Plane refuses an identity that covers a Host or a Plane and admits a source the platform record does not name (`infrastructure_mismatch`), and the source `anchor`, the trust root's, admitted by any identity but the exact `…/platform-plane`, `…/authority-plane` and `…/host/<host_id>`.
- The Helm chart renders the bootstrap bundle of its release, the ConfigMap `<fullname>-bootstrap`, in the format `identity-sources apply` and `identities apply` read: the prefix identities of the Hosts and of each Plane kind admitting the infrastructure's sources, an exact identity of each Plane, data plane group and the drain controller, the trust root's `anchor` source and exact identities when `platformPlane.infrastructure.anchor` states them, and the first administrator, `authorityPlane.administrator`, with the sources `authorityPlane.identitySources` adds.
- `authorityPlane.enabled: false` in the Helm chart runs no Authority Plane, beside the control plane or in the all-in-one: the release takes its tokens at the one `platformPlane.authority` names, which imports the bundle.
  The chart refuses at render the infrastructure's sources the Platform Plane refuses, and a workload's credential of a kind none of them has.
- The documentation guides an Authority Plane of another product, `website/authority-plane/another-product.md`, through the composition test `crates/permguard-authority-plane-server/tests/composition.rs`, step by step: backends of its own for the three ports, a kind of Identity Source of its own, `module_with`, its configuration and the Platform Plane that names it, and how its discovery and `/token` are checked.
  The documentation site's Authority Plane, Platform Plane, SDKs, command line and release notes describe Identity Sources, identities, permissions, the infrastructure's sources and the credential.
- PostgreSQL: the table `permguard_authority_assertions` holds the spent `jti`s by issuer, in migration `0001`; on a volume they are `assertion.spend` transitions of the space's `lists/` journal, labels 20 and 21 of `contracts/cbor/authority.json`, so deleting a tenant forgets none.
- **`permguard authority bootstrap (--volume <dir> [--server-config <file>] | --server-config <file>) --file <bundle>` applies the bootstrap bundle offline, every replica stopped.**
  The bundle is the format `identity-sources apply` and `identities apply` read, the chart's; its first administrator is a person proved by an `x509` source of the bundle; run again, it recovers a lost administrator.
  Beside `--volume`, `--server-config` names the stopped server's configuration, whose Authority Plane credential the Plane's identifier is read from and whose `platform.anchor` the source `anchor` holds; the Helm chart's notes and its end-to-end scripts run it from a pod that mounts what the Authority Plane's server mounts.
- **A management command reads the Authority Plane's discovery first.**
  Toward one that declares no management it sends nothing, its token included, and answers `management_external`, exit `64`, naming where its identities, Identity Sources and permissions are managed; a contract of another major version is refused naming both.
- The command line's extension point withholds a command, `Extensions::withhold("authority identities")`, gone from the help, the completion and the parser, and replaces one, `Extensions::replace(path, command, handler)`, which keeps its path; a path the command line does not have, one named twice or a replacement named otherwise stops the program before it parses, exit `70`.
- **The external Authority Plane profile, `permguard-conformance authority-plane --url <url>`: the runtime contract checked against an Authority Plane by its URL, from outside Permguard, in another product's CI.**
  Given a certificate the Authority Plane admits and the destination of its identity's assignment, it reads discovery and the OAuth metadata, verifies the key sets, the token's status list and the published sources as a Plane does, asks tokens bound to a proof's key and to the certificate, asks one with no `client_id`, which must be the Permguard ID the certificate proves, and refuses `invalid_client` a `client_id` that covers that Permguard ID or that it covers, checks the revocations are served and the admission refuses `invalid_client`, and sends every DPoP vector a token request can carry, each answered as the vector says.
  The Permguard ID is `--client-id` or the certificate's `permguard://` URI SAN, never the Authority Plane's answer: a certificate an external PKI names by its own names is given `--client-id`.
  It prints a line a check and exits `0` when all pass, `1` when one fails; it passes against Permguard's own Authority Plane by its URL.
- `task check:vocabulary` (`make check-vocabulary`), in `task check` and in CI: no tracked file names a name this file lists as replaced, outside it, but where `crates/permguard-conformance/vocabulary.json` allows a word that keeps another meaning, each with its reason.
- The operation `frontier.read`, of class read on a Plane's tree: it reads where each run of a stream stands, `GET /host/v1/streams/{plane}/{stream_type}/frontier` and `EvidenceService/GetStreamFrontier`, and no record, signer, subscription, gap or anchor, which `streams.read` alone reads.
  The drain controller's assignments, the Helm chart's included, name `frontier.read` toward its group's Control Plane in place of `streams.read`.
- `permguard_cli::token::read_jwt`: a program that embeds the CLI reads a `credential.jwt.file` the one way `--credential-jwt-file` reads it, and refuses the same files.
- `permguard_cli::proof::first_contact(address, tls, expected, narrator, platform)`: a program that embeds the CLI proves a Control Plane at its first contact as a workspace remote is proved, under the Platform Plane's record and anchor `platform` gives, asked only once the proof checks out by itself; it answers the identifier and the Host identity to pin, `Proved`, or `Unproved` saying why, never a secret.

### Changed

- **Every identifier is a Permguard ID: `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`, the tenant `platform` or an Account ID.**
  This is a breaking release: an identifier, a selector or a workspace reference written before it is refused at parse time, `invalid_argument`, and is never read, converted or kept as a fallback.
  Every store starts again at a new format version, so a volume, a PostgreSQL and S3 store, a workspace and a lab of before are made again.
  The spellings it replaced:

| Before                                                                                                           | After                                                                                                                            |
| ---------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `permguard://{org}/{partition}/{region}/{kind}[/{name}]`, the kind the fourth segment                            | `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`, the tenant the fourth                    |
| a Plane or a Host, `…/{region}/{kind}[/{name}]`                                                                  | `…/{region}/platform/{kind}[/{name}]`                                                                                            |
| a Control Plane always named, `…/control-plane/{name}`                                                           | always named, `…/platform/control-plane/{name}`, `default` as shipped; one prefix, `…/platform/control-plane/`, covers every one |
| `…/authority-plane/tenants/administration/{principal}/{name}`                                                    | `…/platform/identity-pool/default/{principal}/{name}`, of type `administration`                                                  |
| `…/authority-plane/tenants/application/{principal}/{name}`                                                       | `…/platform/identity-pool/default/{principal}/{name}`, of type `application`                                                     |
| a tenant's application, `…/application/tenants/{tenant}/{name}`                                                  | `…/{tenant}/identity-pool/default/application/{name}`, of type `application`                                                     |
| a platform application, `…/application/{name}`                                                                   | `…/platform/identity-pool/default/application/{name}`, of type `administration`                                                  |
| the tenants `administration` and `application`                                                                   | the tenant `platform`                                                                                                            |
| a UUID tenant                                                                                                    | an Account ID, 16 digits, the first not 0                                                                                        |
| a tenant's type, from the tenant directory                                                                       | a principal's `type`, from its identity's record                                                                                 |
| the Identity Sources `administration/acme-ca`, `application/acme-ca`                                             | `acme-ca`, of type `administration` or `application`                                                                             |
| `--tenant`, `application` when left out; `--tenant administration` for the platform's records                    | `--tenant`, `platform` when left out                                                                                             |
| `plane/<plane>/tenant/application/…`; `plane/<plane>/tenant/*`, every tenant but `administration`                | `plane/<plane>/tenant/platform/…`; `plane/<plane>/tenant/*`, every tenant, `platform` included                                   |
| Community's region `default`, Data Plane `local`, `permguard://cluster.local/global/default/control-plane/local` | `local-region`, Data Plane `default`, `permguard://cluster.local/global/local-region/platform/control-plane/default`             |
| the lab's org and trust domain `permguard.lab`, region `local`, Control Plane `control-plane/main`               | `cluster.local`, `local-region`, the Control Plane `default`                                                                     |
| an Audit or Inventory Plane named only as a successor, `…/audit-plane`, `…/inventory-plane`                      | always named, `…/platform/audit-plane/{name}`, `…/platform/inventory-plane/{name}`, `default` as shipped                         |
| the lab's SPIFFE IDs `spiffe://{org}/{region}/{kind}/{name}`                                                     | `spiffe://{org}/global/local-region/platform/{kind}/{name}`                                                                      |
| `host/FORMAT` 1, the Authority Plane's manifest 1, the workspace format 2                                        | 2, 2 and 3: a store or a workspace of before is made again                                                                       |

- **The shipped defaults are Community's: `cluster.local`, `global`, `local-region`, the tenant `platform`, the Control, Data, Audit and Inventory Plane `default`, the identity pool `default`.**
  The all-in-one configurations, the Helm chart's values and checks, the scripts, the Compose lab, the examples and the fixtures name the partition `permguard://cluster.local/global/local-region/platform`, or `permguard://acme.com/global/eu-west-1/platform` where an example names acme.
  The development people are `…/platform/identity-pool/default/identity/administrator`, of type `administration`, and `…/identity/developer`, of type `application`.
- **The Helm chart's bootstrap bundle is of the tenant `platform`: every Identity Source of type `administration`, the drain controller and the administrator in the identity pool `default`, of type `administration`.**
  `values.schema.json` refuses an identifier of another grammar or another tenant before any template runs, and a drain controller other than a workload of the platform's pool is refused.
  It names no Control Plane exactly: every one is named, and the prefix `control-planes`, `…/platform/control-plane/`, covers each.
  Apply the bundle with `permguard authority identity-sources apply --file bootstrap.yaml --type administration`, then `permguard authority identities apply --file bootstrap.yaml`.
- **The Compose lab's trust domain is `cluster.local`, its SPIFFE IDs `spiffe://cluster.local/global/local-region/platform/{kind}/{name}`.**
  The Identity Source `local-spire` maps `spiffe://cluster.local/global/{region}/platform/{kind}/{name}` to `permguard://cluster.local/global/{region}/platform/{kind}/{name}`.
  `lab-client` is a workload of type `application` and `lab-app` an application of the platform of type `administration`; each token's `permguard_tenant` says so.
- **A Plane is a singleton or an instance: the Platform and Authority Plane are never named, every other Plane and every Host always is.**
  A name is a UUID v7 in lower case, the default for a name Permguard makes, or a chosen name, `[a-z0-9]` then `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a digit, never shaped as a UUID and never `tenants`.
  An unnamed Control, Audit or Inventory Plane identifier is refused where it is read, never completed with a name.
  The configurations name each Plane by `<plane>.name`, `default` as shipped.
- **The Helm chart names its Control, Audit and Inventory Plane: `controlPlane.name`, `auditPlane.name`, `inventoryPlane.name`, `default` as shipped.**
  Left empty, a name is a UUID v7 the chart generates at the first install and keeps in the ConfigMap `<fullname>-names`, `helm.sh/resource-policy: keep`, which every upgrade reads back: no upgrade renames a Plane, and a name stated that is not the one kept is refused at render.
  An upgrade that finds a name neither stated nor kept, the ConfigMap deleted or a renderer that never reads the cluster (`helm template`, Argo CD, Flux), fails the render rather than generate another: there, state every name.
  `controlPlane.identifier`, when stated, is `…/platform/control-plane/<name>`; left empty, it is the platform's base and `controlPlane.name`.
- **An identity of type `application` whose key lies strictly below an identity of type `administration`, such as `…/platform/identity-pool/default/workload/deployer` below `…/platform/identity-pool/default/workload/`, is created only by a giver that manages type `administration`.**
  It would take that identifier from the administrators' identity by the longest match; any other giver is refused `owner_forbidden`.
- **The Authority Plane's API refuses a tenant, a name, an identifier or a subject with whitespace around it, `invalid_argument`, `tenant_unknown` or `not_found`, instead of trimming it.**
  `DELETE …/tenants/%20platform/identities/%20mario` no longer deletes `platform/mario`: what a request names is what is acted on.
- **Under `autogenerate`, the development Authority Plane names the Audit and Inventory Planes in its seeded identities as the Host names them, `auditPlane.name` and `inventoryPlane.name` or the name the volume keeps, and a development Platform Plane whose record names another is refused at start.**
  Before, the seeded identities always named `…/audit-plane/default` and `…/inventory-plane/default`, so a Plane of another name never became ready; a Plane run beside the Platform Plane with no name, which a start would name with a UUID v7, is refused too: state its name as the record does.
- **The Authority Plane's Identity Sources replace its authorities.**
  A source is one tenant's, named `[a-z0-9-]`: an `x509` source holds a CA's certificates, private or of an external PKI, one CRL for each CA of its chains, and its rules, `dns:` and `uri:`, from a certificate's SAN to a Permguard ID; a `spiffe` source holds a trust domain's bundle or a fixed root and its `spiffe:` rules.
  A source holds no prefix: which identifiers it proves is the identities' to say; a tenant's source maps only inside its tenant (`identity_source_forbidden`), one CA certificate or trust domain is one source of a tenant (`conflict`), and a change that would leave no administrator proved by an `active` `x509` source is refused (`admin_lockout`).
  A certificate is checked against the CRL of every CA of its chain, a delta or an indirect CRL refused, and a chain through a CA whose CRL the source does not hold refused; of its SAN URIs and DNS names exactly one is mapped, by exactly one rule.
  `/authority/v1/tenants/{tenant}/identity-sources` takes `POST` to create, `PATCH` on `{name}` to update, `DELETE` for a retired source, `{name}:disable`, `:enable`, `:retire`, `:export` and `:apply`; `PUT` is gone, and a prefix is refused.
  The published document is `GET /authority/v1/identity-sources`, `typ` `identity-sources+jwt`, each source by tenant and name with its rules and the identities of Hosts and Planes that admit it.
  It is signed again at once, under a later `revision`, when a source or an identity changes, so an identity created after its source is named beside it in the next document; its `revision` is the sources' and the identities' revisions together.
  The audit actions are `authority.identity_sources.created`, `updated`, `disabled`, `enabled`, `retired`, `deleted`, `applied`, `fetched` and `recorded`, in place of `authority.attestation.*`.
- **A certificate an external PKI names by its own names gets a token without `client_id`: the PKI need not know Permguard's identifiers.**
  At `/token` a certificate's `client_id` is optional, as a client assertion's is: the rules of the Identity Source that verifies it map it to its Permguard ID, and a `client_id`, when sent, must be that Permguard ID, else `invalid_client`; a certificate two sources map to two Permguard IDs needs a `client_id` naming one.
  The command line and the client library send a `client_id` only for a certificate with a `permguard://` URI SAN, and an SVID's SPIFFE ID; `permguard_client::credentials::Certificate::client_id` is `None` for any other.
  A Host, a Control Plane and a Data Plane may hold such a certificate too: each takes at start the identifier the published Identity Sources map its names to, as for an SVID, and asks its tokens as that identifier; a Host that runs the Platform Plane or the Authority Plane still proves every space by a certificate whose URI SAN is its identifier (SEC-050).
- The permission catalogue says what `authority-admin` is for, Identity Sources, identities and the permissions attached to them, and tokens, and what `platform-admin` is, every operation of `zone-manager`, `membership-manager`, `authority-admin`, `inventory-reader` and `operator`; neither names a service account or a credential.
- The Authority Plane's operations follow the concepts they govern: `identities.read` and `identities.write`, attaching and detaching permissions included, `identity-sources.read` and `identity-sources.write`, and `permissions.read`, which reads the permission catalogue; all `Administrative`.
  They replace `accounts.read`, `accounts.write`, `rights.read`, `rights.write`, `attestations.read` and `attestations.write`, and `authority-admin` and `platform-admin` hold the new ones, `permissions.read` among them.
  An assignment or a grant that names an old operation names one the Authority Plane does not know.
- The stable codes of the Authority Plane's refusals follow the same names: `permission_unknown`, `permission_forbidden`, `admin_lockout`, `assignment_widening`, `assignment_ceiling` and `identity_source_forbidden` replace `role_unknown`, `role_forbidden`, `rights_lockout`, `rights_widening`, `rights_ceiling` and `authority_forbidden`; `subject_outside_source` is registered for an identity whose subject lies outside its source.
- The Authority Plane's discovery document, `/.well-known/server-configuration`, declares the contract it serves: `contract` with its `version` and `levels`, `grant_types_supported`, and `identity_source_kinds`, each kind with the JSON Schema (2020-12) of a source's settings.
  It no longer lists `capabilities`, `service_accounts_endpoint` and `attestations_endpoint`: a reader that looked for the management endpoints reads `contract.levels`.
  The document is `AuthorityPlaneConfiguration` in `contracts/openapi/authority.json`, and `AuthorizationServerMetadata` there names every member of the OAuth metadata.
- A Host that runs the Platform Plane or the Authority Plane now refuses at start an X.509-SVID for any space it serves, its own included, and names the certificate to give instead (SEC-050).
  Such a Host read the mapping of its SVIDs from itself before it listened: it started only while the published authorities it held were in force, and once stopped for more than an hour it never started again.
  Give its spaces certificates under `platform.anchor`, or let `autogenerate` write the development ones, and keep SVIDs for the Hosts that run neither Plane.
  The Helm chart refuses the same values at render.
- What a Host, a Plane or a client proves itself with is its credential, under that name everywhere.
  The configuration's `attestation:` sections are `credential:`, the Host's, each Plane's (`dataPlane.credential:`) and `platformPlane.credential:`; a listener that admits callers by their certificates says `client_auth: credential`.
  The variables are `PERMGUARD_CREDENTIAL_CERT`, `_KEY`, `_CHAIN`, `_SPIFFE_SOCKET` and `_SPIFFE_ID` for the Host, and `PERMGUARD_<PLANE>_CREDENTIAL_*` for a Plane.
  The command line names its own the same way: `credential.cert`, `credential.key`, `credential.chain`, `credential.key_ref`, `credential.spiffe.socket` and `credential.spiffe.id`, the flags `--credential-cert`, `--credential-key`, `--credential-chain`, `--credential-spiffe-socket` and `--credential-spiffe-id`, and the variables `PERMGUARD_CREDENTIAL_*`; `credential.chain` is new, the intermediates sent after the certificate.
  `tls.ca_file`, `tls.server_name` and `tls.skip_verify` stay.
  `permguard host credential show` lists `SPACE IDENTIFIER KIND ISSUER EXPIRES X5T#S256`, and `GET /host/v1/credentials` and `IdentityService.ListCredentials` answer `kind` (`files` or `svid`) and `issuer` (its certificate's issuer).
  The expiry metric is `permguard_credential_expiry_timestamp_seconds`, its alert `PermguardCredentialExpiringSoon`, and the Helm chart's values are `credentials:`, mounted under `/etc/permguard-credentials/<space>/`.
  The log events `host.registration_unattested` and `notp.unattested`, a space that registers nowhere and a Control Plane that proves no identifier at first contact for want of a credential they can sign with, are `host.registration_without_credential` and `notp.without_credential`.
  A registration's field 9 is `credential_key`, the thumbprint of the credential's key beside the identity key's `host_key`, and its credential countersignature's kid is `credential`.
  In the libraries, `permguard_client::credentials::CertificateCredential` is a client's certificate credential, in files or an SVID, `Certificate` the certificate, its chain and its key it shows, and `permguard_host::first_contact::SigningCredential` the credential a space signs its first-contact and registration proofs with.
  Any other name, an `attestation` section or key, a `PERMGUARD_ATTESTATION_*` variable, `client_auth: attestation`, or a command line's `tls.cert_file`, is refused at start as unknown, naming it.
- The Authority Plane's store is at version 1, written as if first: on a volume, below its space's `data/`, `lists/` and `trust/` for the space's own state and `tenants/<tenant>/identity-sources/`, `identities/` and `tokens/` for each tenant's, an identity kept whole with its assignments, and the layout manifest `host/layout/authority/MANIFEST`; on `postgresql-s3`, its one migration `0001`, `tenant` beside `plane_id` in the key of every row of a tenant's data, and the same manifest in the bucket below the Host's prefix.
  A store of an earlier release is refused at start and never read, converted or kept as a fallback: a database whose Authority Plane tables another release set up is refused when the backend opens, and a volume or a bucket that holds the Authority Plane's state without the manifest at version 1 when the Authority Plane starts.
  The refusal says to recreate the store; recreate it empty, its first start lays it out.
  Deleting a tenant at the Authority Plane removes its identities' and its retired Identity Sources' data whole, its `tenants/<tenant>/` on a volume.
  The offline commands that write the Authority Plane's state, `restore reconcile` and the import of a volume into `postgresql-s3` refuse such a store the same way.
- **The Authority Plane's API has one layout: every resource under its tenant, every action a `:verb` method.**
  `/authority/v1/tenants/{tenant}/identities`, `GET` and `POST`; `…/identities/{name}`, `GET`, `PATCH` and `DELETE`; `…/{name}:suspend` and `:resume`; `…/{name}:explain?resource=…`; `…/{name}/permissions`, `GET`, `POST` to attach and `DELETE ?resource=…` to detach a destination, and `…/permissions/{id}`, `DELETE`; `…/{name}/tokens`; `…/identities:export` and `:apply`.
  `/authority/v1/tenants/{tenant}/identity-sources` and its actions as above; `/authority/v1/permissions`, `…/{name}` and `…/{name}/holders`; a token is revoked at `POST /authority/v1/tokens/{jti}:revoke`; the tenant `-` lists every tenant the caller manages.
  A creation answers `201`, with the identity or the source, never a credential.
  `GET …/identities:whoami[?resource=…]` and `IdentityService.Whoami` answer the caller's own identity, explained toward a destination, the Authority Plane when left out: any bearer reads its own without `identities.read`, the token that reads only its own identity included, and never another's.
  Over gRPC, `TokenService`, `IdentitySourceService` (its `GetPublished` the signed document, open as the keys are), `IdentityService` (`AttachPermission`, `DetachPermission`, `ListAssignments`, `ListIdentityTokens` among its methods), `PermissionService`, `PlanService`, now served, and `RevocationService`, each answering what its route answers; an Identity Source's settings travel as one JSON object, `settings_json`.
  `TokenSummary` and the token's view name the source that proved it `identity_source`, field 7, and a key denied names its source `identity_source` too, `Revocation` field 4; `ListTokensRequest` reserves fields 1 and 3, an identity's tokens being `ListIdentityTokens`.
  `/authority/v1/attestations`, `/authority/v1/service-accounts`, `…/tenants/{tenant}/service-accounts…`, `/authority/v1/rights…`, `/authority/v1/roles…` and `/authority/v1/tokens/{jti}/revoke` answer `404`, and `AttestationService`, `ServiceAccountService`, `RightsService`, `RolesService` and `TokenService.GetAuthorities` are gone.
- A Plane composed on the Permguard Host declares the layout it keeps on a volume, and a start serves a volume whose layouts are those of the Planes it runs at the version each reads.
- **The Authority Plane manages identities.**
  An identity is a resource of its tenant, named there: a Permguard ID, or a prefix of them ending with `/`, the Identity Sources it admits, exactly one for an exact identity, its state and the permissions attached to it.
  An identity of a certificate source names its subject, which its source must map to its Permguard ID, else `subject_outside_source`; Permguard makes no key and no certificate for it.
  An assignment gives one permission of the catalogue, or one operation, on one selector toward one destination, `<permission>@<selector>`, each with its id; a comma list of permissions is refused.
  `/token` issues a token only when the identity of the longest match for the Permguard ID a credential proves admits the source that proved it, both `active`; any other is `invalid_client` and no shorter identity is tried (SEC-053).
  The token's claim `permguard_attestation` is `permguard_identity_source`, with `name`, `tenant`, `method` and, when it is not `sub`, the `subject` the source's rules mapped; every token records the source that proved it, `<tenant>/<name>`.
  The rights table and `authority rights bootstrap` give way to identities, their assignments and the bootstrap bundle.
  The audit actions are `authority.identities.*`, each change recorded whole as `authority.identities.recorded`.
- **A Host proves a peer by the published Identity Sources as the identities admit them.**
  The identity that applies to the identifier a Host expects, the longest the document names, admits one or more sources, a CA beside a SPIFFE trust domain among them, and a peer is proved by any of them that is `active`: by a certificate whose SAN URI is the identifier, or whose SAN URI or DNS name the source's rules map to it, or by an SVID whose SPIFFE ID they map to it; a shorter identity's sources are never tried in its place.
  A space proved by an SVID takes the identifier its source's rules give its SPIFFE ID only when the identity that covers it admits that source.
  What a Host keeps of the published document, in `host/authority/keys.json` and in PostgreSQL, is named `identity_sources`: one kept before reads as none, and the key sets and the Authority Plane's Host identity are taken again at first contact, as the first setup of this release does.
  The log events are `authz.identity_sources_held` and `authz.identity_sources_conflict`.
- **The client library speaks the Authority Plane's two levels: `authority::client` its runtime, `authority::management` its management.**
  The management calls are per tenant, `/authority/v1/tenants/{tenant}/identity-sources` and `…/identities` with their `permissions`, `tokens`, `:explain`, `:export` and `:apply`, `/authority/v1/permissions` with its `holders`, `/authority/v1/tokens` with `{jti}:revoke`, and the plans; an Identity Source carries its kind's settings as they are written, so a kind the Authority Plane declares is carried unchanged.
  Both levels answer the same over REST and over gRPC, the management level through `IdentitySourceService`, `IdentityService`, `PermissionService`, `TokenService` and `PlanService`.
- The command line's `permguard authority` groups follow the client: `identity-sources list · get · create · update · disable · enable · retire · export · apply`, `identities list · get · create · update · suspend · resume · delete · explain · export · apply` with `identities permissions list · attach · detach`, `permissions list · get · holders`, and `tokens list --tenant <t> --identity <name>`.
  Without `--tenant`, `list` lists every tenant the caller manages.
  A source file is the source's `name`, `kind` and settings, each `{ file }` it names read and sent; `whoami` prints `source:` and `permissions:`, read from the caller's own identity at `…/identities:whoami`.
  `identities permissions detach <name> --tenant <t>` removes one assignment by the id given after the name, or with `--resource` every one toward that destination.
  `whoami -o json` says where its token came from as `token_from`, `client` or `token file`, beside `identity_source`, the Identity Source and method that proved the caller.
  A command of the service accounts, of the rights or of the attestations is an unknown command, exit `64`, sent nowhere.
- **The `permguard authority` commands print for a person; `-o json` prints the Authority Plane's answer, as before.**
  `identity-sources list` and `identities list` print a table for each tenant under `TENANT <tenant>  REVISION <n>`, the sources with their TRUST, RULES and IDENTITIES, the identities with the longest match marked; `get`, `explain`, `permissions list` and `attach` print `label:  value` lines, `attach` ending with `revision:` and `revoked:`.
  A change of a source or an identity prints one line, `identity source acme-ca updated; revision 7; tokens revoked: 0`; `delete`, `detach` and `apply` print a line for each change, `+`, `~` or `-`, then that line, or `nothing applied (--dry-run)`; an `export` prints nothing.
  The catalogue, its holders, the tokens, the plans and `bootstrap` print the same way.
  `identity-sources list` and `get` answer the identities, of every tenant, that admit each source, `identities`, over REST and gRPC.
- `permguard_client::token_source::Credentials` is `Credential`: what a client proves who it is with, one, a certificate or a JWT.
- Creating an identity or an Identity Source with the same request again is a success that changes nothing: the tenant's revision stays and no token is revoked; another identity or source under the name is `conflict`.
- **The Compose lab and `scripts/cli-tour.sh` run on certificates.**
  The lab's CA is the Identity Source `local` and the infrastructure's source; its first administrator comes from `pki/bootstrap.yaml`, applied by `permguard authority bootstrap --file` before the Authority Plane first serves, and its step `lab-permissions` attaches the permissions of the Hosts, the Planes and the two applications.
  Its Data Planes' listeners are mutual TLS, `client_auth: credential`: `lab-client`, a workload of `application`, and `lab-app` decide by their certificates, their tokens bound to them.
  With `SPIFFE=1` the Platform Plane names `local-spire` beside `local` among the infrastructure's sources, and the Data Plane its SVID proves is an exact identity admitting `local-spire`, its subject the SPIFFE ID.
  The tour gives billing, a workload of `application`, a certificate the all-in-one's CA issues and an identity that admits that CA.
- **The published `identity-sources` document carries only what a Host uses, as `/token` would admit it.**
  It publishes the Identity Sources of `administration` that an identity of a Host or a Plane admits, never a tenant's, which stays behind `identity-sources.read` of its tenant; each identity with its identifier or prefix, an exact one's `subject` and its state, and a Host proves a peer server, or maps its own SVID or certificate, only through an `active` identity that, exact, names the subject proved.
  Anchors and CRLs are published written again from their DER, never as the PEM text sent.
  An `x509` source holds at most 16 CRLs of at most 256 KiB each, a tenant at most 64 sources, and a change of a source, of an identity or of what the fetcher reads that would take the document past 1 MiB or 4 096 sources is refused when it is written, never failing the publication after it.
- **A CRL is held only signed by a CA of its source.**
  An anchor signs it, or the intermediate its entry's `issuer` names, the issuing CA's certificate and the CAs up to an anchor, which chains to an anchor; a CRL nothing the source holds signed is refused when given and when read.
- **A source's security record names each CRL by its digest, so a source with its CRLs at their bound is written and recorded.**
  The record carries each CRL, given or read, as the SHA-256 of its DER with its `thisUpdate` and `nextUpdate`, never its bytes, and its certificates whole as before; `restore reconcile` takes each CRL back from the source the restored state holds, a read one it lacks is read again by the fetcher, and a given one it lacks leaves the source `disabled` without it, logged `authority.restore_crl_lost`, until its tenant gives it again.
  A record of the Authority Plane's journals on a volume takes what one frame of a Host's journal carries, 16 MiB, so the file backend refuses no change the PostgreSQL backend keeps.
- **A source holds its certificates and CRLs in one form, whatever line ends or wrapping they were sent with.**
  Each PEM block a source is given is decoded and written again from its DER, its base64 in lines of 64 characters ended by a line feed, so the source a `restore reconcile` replay rebuilds is the one held, on every platform, and the same certificates sent with other line ends change nothing; a block whose body is not base64, or a text with no whole block, is refused `invalid_argument`.
  The development Authority Plane's `local` source is seeded in that form too, and two sources are compared in it: an `apply`, its `--dry-run` and a repeated `create` of the same certificates in another armour, or of a source held before this form, report no change and raise no revision.
- **The trust fetcher reaches public unicast addresses only.**
  Beside loopback, private, link-local and unspecified, it refuses `100.64.0.0/10`, `198.18.0.0/15`, `192.0.0.0/24`, `0.0.0.0/8`, `240.0.0.0/4`, multicast and documentation ranges, and judges an IPv6 address that carries an IPv4 one, mapped, compatible, NAT64 or 6to4, by that address; `authorityPlane.egress.allow` stays the way in.
- **`/token` admits as the infrastructure's sources and the trust root say.**
  The tenant's state is answered only for a credential an identity admitted; a Host or a Plane is proved only by a source the platform record in force names, `anchor` for the trust root; an SVID never proves the trust root, nor a person, and an identity that names or covers people, or a trust root's exact identity, admits no `spiffe` source.
  `anchor` holds the CA certificates of `platform.anchor` and no other: `permguard authority bootstrap` reads them from `--server-config`.
  The token form's body and its client assertion are held zeroized.
- An `oidc` source is verified through its kind as every kind is: a kind whose credential is a JWT, Community's or one composed in, names the sources of its issuer and fills `Verified::asserted`, and the Authority Plane spends its `jti`; `Unproved::Refused` carries the reason a source gave.

- **The Host's `admin` listener is called by its specification's name, the Operations API, wherever it was the Host API: the command line's help and errors, the contracts' descriptions, the documentation and the code.**
  `/host/v1` and `permguard.host.v1` are unchanged; `task check:vocabulary` refuses `Host API` outside this file.
  What names that listener alone is renamed with it: the listener reported in discovery and `GET /host/v1/status` is `operations-api`, of class `operations` (were `host-api` and `host`), the `component` of its records is `operations-api`, and its log events are `operations_api.listening`, `operations_api.disabled`, `operations_api.stopped_listening` and `operations_api.replay_opened` (were `host_api.*`): a dashboard or an alert that matched the old values matches the new ones.
  A Host started with `admin.addr` or `peer.addr` and no Operations API composed says `the composition built no Operations API` or `no Peer API`.
  The start's refusals, the command line's help and errors, the contracts' descriptions and the documentation call it the Operations API (`admin`) where they said the Host listener, a name left to the `host` listener alone; the Helm chart's values keep the key `hostListener` for it.

### Removed

- The Helm chart's `<fullname>-member-rights` and its `rights.sh`, and `controlPlane.authority.enabled`: the bootstrap bundle and `authorityPlane.enabled` take their place.
- **Permguard holds no secret of any identity, and issues no token without a key.**
  The built-in source `permguard`, service accounts, their access keys and secret keys, the built-in `admin`, its `admin.key` written at the first start, `authority recover` and the offline `authority admin-key` are gone, and with them `client_secret_basic` and `client_secret_post` at `/token`.
  An `Authorization` header or a `client_secret` at `/token` is `invalid_client`, answered with the `Mutual-TLS` challenge: a client proves itself by its certificate, its SVID or a JWT of an `oidc` source.
  Every token carries its key, `cnf.x5t#S256` for the certificate the handshake proved or `cnf.jkt` for a DPoP proof's key; a request that proves neither gets none, `invalid_dpop_proof`, and a Plane refuses a token without `cnf`.
  The command line's `--access-key` and `--secret-key-file`, its settings `auth.client.access_key` and `auth.client.secret_file`, the variables `PERMGUARD_ACCESS_KEY` and `PERMGUARD_SECRET_KEY_FILE`, `authority keys` and `authority token --scope` are gone; `authority token` asks with the credential configured.
  A token's record and the Authority Plane's `tokens` table hold no `access_key`, the access-key routes and RPCs are removed, and `TokenSummary` field 4 is reserved.
  The offline `bootstrap` is the one way to the first administrator and the way back when every administrator is lost: it takes only a person of `administration` proved by an `x509` source of its bundle, and no token is issued before it but under `autogenerate`.
  The last administrator the lockout rule keeps is one proved by an `x509` source.
- **A tenant's automation is a workload.**
  The principal segment of a tenant's identifier is `identity` or `workload`, `…/authority-plane/tenants/<tenant>/workload/<name>`; `service-account` and any other segment are refused, and `contracts/vectors/identifiers.json` says so.
  A workload's token carries its tenant, stays inside it and follows its fences and its suspension as a person's does.

- The token status `suspended`: nothing ever set it, as a suspended identity's tokens are revoked.
  `authority tokens list --status`, `GET /authority/v1/tokens?status=` and `ListTokensRequest.status` take `valid` or `invalid`, and refuse `suspended` as any other word; a token's record holds `0` or `1`, and a Plane refuses a token whose list entry is anything but `0`, `revoked`.
- **No shipped configuration serves a Plane in the clear.**
  `config.docker.yml` and `config.lab.yml` of the all-in-one, the Control Plane and the Data Plane are gone: a Docker container runs `config.docker-tls.yml` or `config.docker-mtls.yml`, as the getting-started does, and a laptop `config.local.yml`, which `config.lab.yml` repeated.
  A Plane listener in the clear refuses every token off the loopback, and the command line reaches every Plane at `https://`: through the clear files no zone could be created, and the command line failed `plaintext_expected`.

### Fixed

- A Host's credential `chain`, its own or a space's, is sent after its certificate wherever the credential is shown: at `/token`, on every TLS handshake of registration, membership, shipping to the Audit Plane, reports to the Inventory Plane and ledger sync, by the Peer API, which serves the Control, Audit and Inventory Planes' credentials, and in a Control Plane's first-contact proof.
  It was read and never sent, so a certificate an external PKI issued through an intermediate was refused at `/token` and by every peer.
- A Host whose space is configured with an SVID where the platform's `infrastructure.sources` names no `spiffe` source is refused at its start naming the setting: against the platform record it holds before the SVID is read, and at its first start when the SVID maps to no identity of the infrastructure.
- `permguard authority identities apply` reads the bootstrap bundle, as `identity-sources apply` does, each its own part: it refused the bundle's `identity_sources`, so the Helm chart's bundle could not be applied again when the release changed.
  Both refuse a file without their part, and any field but `version`, `tenant`, `revision`, `identity_sources` and `identities`: `identity-sources apply` ignored an unknown field, a misspelt `revision` among them.
- A volume released by a process is free at once: the lock on `host/LOCK` is released before its descriptor is closed.
  A child another thread was starting held a copy of the descriptor until it ran its program, and with it the lock, so a claim right after a release could be refused as held by another process.
- Toward a Control Plane, `frontier.read` on a selector of the Data Plane's tree fits the destination, as a member's operations and the grant operations do: the frontier of the streams the group's members ship there is read there, and no record of them.
  The Authority Plane refused the drain controller's assignment toward its group's Control Plane, `invalid_selector`, so the Helm chart's bundle with `dataPlane.drainController` and a group that keeps a volume could not be bootstrapped or applied, and `/token` would have left the operation out of its token.
- The Audit and the Inventory Plane serve on an SVID: each takes the identifier of its space, which its Host maps from its credential at start, as every other Plane but the trust root's does.
  Both read their identifier from their certificate's URI SAN and served nothing when their credential was an X.509-SVID or a certificate an external PKI names by its own names, and the Inventory Plane refused to start on one, so an infrastructure of SVIDs alone kept a certificate source for those two Planes.
- `/token` judges the infrastructure's sources before a platform record is held: until the Authority Plane holds one, `anchor` alone proves the trust root and no other source a Host or a Plane, answered `temporarily_unavailable`.
  Any source of `administration` proved a Host or a Plane while no record was held.
- A Host proves a peer server, and maps its own SVID or external PKI's names, only by a source the platform record it holds names among `infrastructure.sources`, or by `anchor`: a source the platform drops vouches for no server from the record that drops it, as `/token` already refused it.
- **One CA, one trust domain, and one issuer with its audience belong to one source of one tenant.**
  Registering, updating or applying a source that holds a CA certificate, a trust domain, or an `oidc` issuer with its audience another source holds, of any tenant, `administration` included, is refused `conflict`, naming the setting; two tenants still share an issuer with different audiences.
  A CA certificate that issued, or was issued by, a CA a source of another tenant holds is refused the same way, a root of a `spiffe` source's bundle included: the CAs of one chain belong to the sources of one tenant.
  `administration`'s sources come first: a tenant's source never holds what one of them holds, and once disabled holds nothing against them.
  A write of `administration`'s source that a tenant's source stands in the way of is refused naming that source and its tenant to a caller that may read that tenant's sources, `identity-sources.read`, and another source to any other caller; the operator disables the tenant's source, and nothing changes it on its own.
  Any other refusal names the source of the writer's own tenant, never another tenant or what it holds.
  At `/token`, a source of a tenant never takes nor refuses an SVID or certificate that `administration`'s maps outside every tenant, to a Host, a Plane or a platform application, or into another tenant; the two-IDs refusal applies to every credential whose `client_id` is not a Permguard ID, an SVID's SPIFFE ID included.
  Only direct issuance between the CA certificates sources hold is refused at the write: an anchor two levels below another tenant's, the CA between them held by no source, is admitted, and `/token` refuses `invalid_client` a credential both tenants' sources map unless its `client_id` names one.
- **The trust fetcher judges a `spiffe` source's bundle by One CA, one source, as a write of it is.**
  A bundle whose root another source holds, or of whose chain another tenant's source holds a CA, is not kept: the bundle held serves, the fetch fails as any refused material does, and the source keeps why and since when, recorded in its tenant's trail as every change of it, answered as `refused_material` by `GetIdentitySource` and `GET …/identity-sources/{name}`, and printed as `refused:` by `identity-sources get`; the reason names no source of another tenant.
  The same refusal read again records nothing more, and the next bundle kept, or the one held read again, clears it.
  A source written with no bundle, reading it from an endpoint its tenant controls, stored whatever roots the endpoint served, `administration`'s included.
- **Two Identity Sources holding together what one source alone may are found without a write.**
  `ListIdentitySources` and `GET …/identity-sources` answer them on the first page, `overlaps`, each pair once with both sources, `<tenant>/<name>`, and what they share, `trust_domain`, `issuer`, `certificate` or `chain`: across tenants only to a caller listing every tenant, who reads them all.
  `identity-sources list` warns of each on the error stream, whatever the output, and the Authority Plane logs each at start, `authority.identity_sources_overlap`, and starts.
  Such a pair surfaced only when a write of either was refused `conflict`.
- The JWT the command line reads from `credential.jwt.file` is wiped from memory once used, and so is every secret a `permguard_client::tls::Secret` holds once its last clone is dropped.
  The file was read into a buffer that grew as it read, leaving copies of the JWT behind, and the text taken from it was copied again before it was wiped.
- The Audit Plane refuses to start on a credential whose certificate names the identifier of another kind, as the Inventory Plane does; an SVID, or a certificate an external PKI names by its own names, is mapped at start by its Host.
- `/token` before a platform record is held answers that "no source proves another Host or Plane yet: retry once the platform record is written"; the sentence had lost its verb.
- The bound of 100 000 unexpired `jti`s is counted per Identity Source, as SEC-064 states, on a volume and on `postgresql-s3`: one tenant's source of a shared issuer no longer fills the issuer for every other tenant; a `jti` is still spent once per issuer.
  A JWT a full source verifies is refused `rate_limited`, whatever another source of its issuer that does not verify it says.
  `permguard_authority_assertions` gains `source`, and its index is `(plane_id, source, until)`; the journal's `assertion.spend` names the source in label 14.
- A composed kind of Identity Source, `IdentitySourceKind`, states the roots in force of a source, `roots`, and what of it no other source may hold, `terms`: a token a composed kind proved is no longer revoked at every start and every change of another source.
- The Helm chart's CI values, `ci/identities.yaml`, name the infrastructure's source the chart requires, so every shape the CI renders renders again; the chart's tests judge every bootstrap bundle they render as `authority bootstrap` does.
- No pod of the Helm chart takes Service links, `enableServiceLinks: false`: every Plane's, the all-in-one's, each Data Plane group's, the drain controller's and the drain Job's.
  Under a release named `permguard` Kubernetes handed each pod a `PERMGUARD_<SERVICE>_PORT` and `_SERVICE_HOST` for every Service of the release, and the server, which refuses at start a `PERMGUARD_*` variable that is not one of its settings, never started.
- The Helm chart's all-in-one with persistence is replaced on an upgrade, `strategy: Recreate`, as a Plane over one claim already was: its new pod waited for ever on the volume's lock, held by the pod it was to replace.
- `permguard discover` shows the credential, `--credential-cert` and `--credential-key` or `PERMGUARD_CREDENTIAL_CERT` and `PERMGUARD_CREDENTIAL_KEY`, to every listener of the walk that asks for a client certificate, over HTTPS and over gRPC.
  It showed it to the start address's host and port alone, so a Plane the process document links to on a listener with `client_auth: credential`, a Data Plane as a cluster runs it, was reported unreachable and the walk exited `69` with the credential given.
  Without a credential such a Plane or interface answered: it is reported `asks_client_certificate`, never unreachable, and the walk exits `64`, the operator's to fix, as every command does before such a listener.
- `config.local.yml` of the all-in-one, the Control Plane and the Data Plane, and `config.local-experimental.yml` of the Control Plane and the Data Plane, serve every Plane over TLS with the development credential the first start writes, as the other Planes' local files already did; the Host's discovery, health and metrics listener stays in the clear on the loopback, and `config.local-tls.yml` serves it over TLS too.
  `task run:all`, `task run:control` and `task run:data` served the Control and Data Planes in the clear, where the command line, which reaches them at `https://localhost:6443` and `:7443`, failed `plaintext_expected`: the documented route now runs, and the inventory reports each space's `endpoint`.
  The benchmarks reach the Planes at `https://localhost`, the volume's CA trusted for the run.
- A Host's first start logs no error: the audit sweep at start waits for the `host.operations` ring's first key, which the key service's startup pass makes, rather than log `audit.checkpoint_unsealed` for a seal no key could make yet; it then seals what the start recorded.

- Every shipped configuration names where its Control and Data Plane listeners are reached, `public_url`: the Docker, local and template files of the all-in-one, the Control Plane and the Data Plane, and the Helm chart's all-in-one, `https://<release>-all-in-one:6443` and `:7443`, `localhost` under `developmentLocal`.
  A DPoP proof names the URL its client dialed, `https://localhost:6443`, and the Plane compared it with `https://0.0.0.0:6443` or `http://127.0.0.1:6443`, its bound address: every token-bound call to the documented Docker all-in-one, `zones create` the first, was refused `invalid_dpop_proof`, and discovery published an address nothing dials.
- The Docker all-in-one file, `config.docker-tls.yml`, serves the Operations API on the container's loopback, `127.0.0.1:5444`, and `config.template.yml` on every interface with `client_auth: credential`.
  A served Host is a member through that listener: without it the Data Plane shipped no decision and no event to the Control Plane beside it, `registration.unserved` at start, and `permguard decisions list` read none.
- A zone named by a name that names none is `not_found` to a caller holding the operation on every native resource of the call's tenant, `…/tenant/<tenant>/profile/native/*`, as the documented `ledger-manager` is: `ledgers create --zone nowhere` answered it `forbidden`.
  A caller of one zone, or of another tenant, is still answered as for a zone it is not granted.
- The SDK pages check the getting-started's Data Plane over TLS, `grpcs://localhost:7443`, under the local authority it wrote; they named `grpc://`, which that all-in-one does not serve.
  `authority identities create --help` names a source by its bare name, `--source acme-ca`, its tenant's or else `administration`'s, as the specification's example does; the getting-started says it is the first `checkout` that asks to pin the Control Plane's Host identity.
- The Helm chart renders no Plane listener in the clear under `developmentMode`: a listener whose `tls` names no Secret and no upstream termination serves the development credential the Host writes under `autogenerate`, `tls/<kind>.pem`, and publishes `https://`, the Control and Data Planes' included.
  Without `autogenerate`, `helm template` and `helm install` refuse such a values file, naming `<unit>.tls.secretName`, `<unit>.tls.terminatedUpstream` and `autogenerate`; a `tls` that names both a Secret and an upstream termination is refused under `developmentMode` too.
  It rendered the Control Plane, the Data Plane and the all-in-one's Control and Data Planes in the clear, `http://`, which every token-bound call beyond the loopback was refused on.
- Each Plane's own `config.local.yml` binds its Host on a port of its own, so the six Planes run alone on one machine start side by side: Platform `5443`, Authority `5453`, Audit `5463`, Inventory `5473`, Control `5483` and Data `5493`, every variant of a Plane's file the same.
  Every one of them bound `127.0.0.1:5443` but the Audit Plane's, so the second Plane started beside `task run:platform` stopped with its address in use; the Platform Plane's file names the Audit and Inventory Planes' Peer APIs on their Hosts' ports, `5465` and `5475`.
- The decision log's alerts and dashboards read only what the server records.
  `permguard_decisions_unshipped_records`, `_sequence`, `_acked_sequence`, `_shipped_total`, `_dropped_total` and `_discontinuities_total` were the removed decision spool's, declared and never recorded: the Helm chart's `PermguardDecisionLogBacklogGrowing`, `DroppedRecords`, `Discontinuity` and `BatchRejected` never fired, and are gone with `metrics.prometheusRule.decisionLog`.
  A stalled shipment is `PermguardEvidenceShippingStalled`, on `permguard_stream_shipping_stalled_seconds`, and the lab's dashboards read the stall, the evidence's freshness, the shipping rounds, the runs dropped and the spool.
- `permguard_decisions_spool_bytes` is recorded: the bytes the fullest decision stream holds unacknowledged by its required subscriptions, measured with its pressure.
  The `spool_headroom` objective compared `log.spool.bytes` with it, and read nothing.
- `permguard_authz_cache_evictions_total` counts every entry the decision cache evicts to stay inside its bounds; it read `0` whatever was evicted.
- `task check:metrics`, in `task check`, fails when an alert of the Helm chart or of the lab, or a lab dashboard, reads a metric the server never records, or when the server declares one it never records.
- A Data Plane's Host started fresh registers at the Control Plane it follows, and joins it, as soon as it can prove it, within seconds of its start.
  Its first registering pass ran before it held the Identity Sources the Control Plane's credential is proved under, was refused `tls_handshake_failed`, and was made again an `audit.ship_interval` later: the join at start had waited its minute by then, and was refused `forbidden` and asked again a minute after, so the Compose lab's `split-plane` Data Plane joined two minutes after its start.
  The Authority Plane's keys and Identity Sources are now fetched as soon as the first platform record is held, not five seconds after, and the pass runs again at once when the Identity Sources are held or change, as it does when a key set rotates.
- The Authority Plane's contract gives a token's `status` as `valid` or `invalid`, the values it writes: `contracts/openapi/authority.json` still allowed `suspended`, which nothing sets since a suspended identity's tokens are revoked.
- The Audit and Inventory Planes' own `config.local.yml` bind the Peer API two ports above their Host, `5465` and `5475`, where the Platform Plane's local file publishes them.
  They bound none, so every other Host run from its local file, the Platform Plane's first, was refused `connection_refused` at each registration, trail shipment and report there.
- The CLI's refusal of a JWT file that holds no JWT reads "…, of base64url": the message had lost its line continuation and showed fourteen spaces inside it.
  `task check:literals`, in `task check`, fails on a Rust string literal of the workspace that keeps a broken line continuation in its prose: a line joined to the one before with its indentation, a run of eight spaces or more between two words, or a lost `\`, a line break written in the source and the next line's indentation of eight spaces or more.
- The contracts, the error-code registry, the traceability index and map, and the Host's sources name the Host's contract by its blueprint path, `7-contracts/8-contract-operations-peer-apis.md`, and the identity and membership documents' `#operations-and-peer-apis` sections.
  They named the contract and the sections by their former Host API names, which the blueprint no longer has.
- The Helm chart publishes a listener behind `tls.terminatedUpstream` at `https://`, as the all-in-one did: a split Control Plane and each Data Plane group published `http://`, which no client behind the terminator dials and a DPoP proof's `htu` does not name.
  One helper says every listener's scheme, the published `public_url`, the Audit and Inventory Planes' addresses and the Authority Plane's.
- The chart's bootstrap bundle gives `permguard authority bootstrap` no `--volume` for an Authority Plane on `postgresql-s3`, as `NOTES.txt` says: it has no volume.
- The Helm chart under `developmentMode` with `autogenerate` composes what the Docker all-in-one does, so a fresh install publishes, mirrors and records decisions: the Control Plane's signing ring, `operations.keys`, and its store of shipped decisions; the Data Plane's mirror, the all-in-one's of its own Control Plane and each group's of its memberships; the all-in-one's decision log, when its volume persists, and the pseudonyms of every decision log.
  Without them `remote add` was `route_unknown`, the Data Plane answered `ledger_not_served`, `decisions list` was `route_unknown`, and a group recording decisions refused to start; an `extraConfig` of `"false"` turns each off, and nothing is composed outside development.
  `NOTES.txt` and `allInOne.ports` say that a port-forward keeps each port to itself, since a token's DPoP proof names the URL the caller dials.
- Every connection Permguard opens dials `localhost` and a name under it, `audit-plane.localhost` among them, where the system's resolver puts it, and on `127.0.0.1` then `::1` when the system has no address for it (RFC 6761).
  A network that names a container `<plane>.localhost`, as a lab cluster's does, still reaches that container; the server's certificate is still checked against the name.
  One function, `permguard_core::resolve`, decides for the REST and gRPC clients, the Peer API sessions and the trust refresh.
  It decides as well for the trust fetcher, the Vault Transit custody, the S3 and PostgreSQL backends and the conformance profile.
  Windows' resolver answers a name under `localhost` with "No such host is known".
  On Windows a Host or the CLI could not reach the Audit and Inventory Planes the shipped configurations publish there.
- A token covering the tenant's native resources is answered `ledger_not_served` (404) on a ledger the Data Plane does not mirror yet, as the anonymous caller of a public grant is.
  Right after `apply` it was refused `forbidden`, "carries no scope for `decision.evaluate`", which reads as a missing permission, until the mirror held the ledger.
  A token scoped narrower still gets `forbidden`, the same for a ledger the Plane does not serve as for one it serves outside the scope.

### Upgrade

- From a pre-release of this version, built from `main` before its tag, two Identity Sources may hold together what one source alone may now: a CA certificate, a CA of one chain across two tenants, a trust domain, or an issuer with its audience, written before the rule judged them, or a bundle the fetcher kept before it judged its roots.
  Nothing is refused or changed for it: the Authority Plane starts and logs each pair, `authority.identity_sources_overlap`, and `permguard authority identity-sources list` without `--tenant` warns of each.
  Disable or change one source of each pair, a tenant's before `administration`'s; until then a write of either is refused `conflict`, the offline `authority bootstrap` included.

## [0.1.40] - 2026-12-20

**A first setup.**
This release changes who a caller is, how it proves it, what a Plane trusts, how Hosts work together and where their files are, so it is one breaking release.
Nothing of an earlier installation is read, converted or kept as a fallback: install it on empty volumes and an empty database, and its first start is its first setup.
The Platform Plane names the partition's Authority, Audit and Inventory Plane; every caller has an identifier, proved by a certificate or a SPIFFE SVID, or an access key for a service account; rights are a table by identifier and destination, changed at runtime; every token is for one Plane and bound to its caller's key; Hosts enroll, their spaces register their keys, Data Planes join at start inside a grant, and every Host ships its trails to the Audit Plane and reports to the Inventory Plane.
The documentation's [release notes](https://docs.permguard.com/release-notes) say what to prepare before installing it.

### Added

- **The `postgresql-s3` backend's tables are versioned by owner, and production migrates only when an operator says so.**
  The Host and each Plane keep their own tables and migrations, each at its own version in `schema_migrations`, keyed by scope.
  Under the `development` profile a start brings them to the build's versions; under any other it refuses tables behind and names `permguard database migrate`.
  `storage.postgresql.migrations` (`PERMGUARD_STORAGE_POSTGRESQL_MIGRATIONS`) says `auto` or `manual`; `auto` above `development` is refused.
  `permguard database status`, `plan` and `migrate --backup <name>` read the versions, print the statements a run would execute, and run them, the backup's name recorded beside each version.
- **A build that embeds the server kit can label its own metrics.**
  `permguard_core::metric_label!` declares a label with its closed vocabulary, as Permguard's own labels are declared: a value outside it is recorded as `other` and counted in `permguard_metric_label_values_refused_total` under `label="other"`.
  The label is checked when the build compiles: one of Permguard's own names, a name P10 forbids because it would hold an identifier, an empty vocabulary, a repeated value or `other` listed does not compile.
  Permguard's telemetry schema, `permguard_telemetry_schema_info`, is unchanged.
- **A program can be the CLI with commands of its own.**
  `permguard_cli::shell::run_with(args, Extensions)` runs the CLI with the `clap` commands a program adds: parsed by the same parser, listed in the same help and run by the program's handler, whose failure is reported as the CLI reports its own.
  A command whose name or alias the CLI already answers to is refused, exit `70`, whatever the command line; `shell::run` is unchanged.
  `Extensions::title` names the program in the banner of every help and of `version`, on the line where the CLI says what it is; a title that is empty or not one line is refused, exit `70`.
  A handler is given the command's `Invocation`: its matches, the `-o` format and `emit`, which writes a `Report` as the CLI's own commands write theirs, so an added command answers in the terminal, JSON and YAML alike; `shell::{OutputFormat, Report, printable}` and `style` are public for it.
- **A Plane can verify the tokens it issued itself.**
  `PlaneModule::own_token_paths` names the paths where a caller's token is the Plane's own to verify, a security token service's API, not the Authority Plane's: the boundary hands `Authorization` and `DPoP` to the route unread, the actor anonymous to it, and the route verifies them and refuses what it cannot verify.
  Every other path is judged as before, and a token in the clear is refused on those paths too.

### Removed

Every form below is refused, with the form that replaces it in the message; none stays as an alias.

- `permguard authority scopes get` and `set`: `authority rights get` and `set`.
- `permguard authority service-accounts create --scope`: `create --tenant`, then `authority rights set`.
- `--authority-endpoint` and `auth.client.authority_endpoint`: `--platform-endpoint`, `auth.client.platform_endpoint` and `auth.client.platform_anchor`; the Platform Plane names the Authority Plane.
- `--endpoint`, the alias of `--control-endpoint`.
- `remote add <name> <url>` and `<remote>/<zone>/<ledger>`: `remote add <name> <identifier> [--url <url>]` and references with the tenant and `profile/native`.
- `host identity pin add`, `list` and `remove`, and `--pin-fingerprint`: Hosts call each other with tokens and prove themselves by their attestations.
- `host members invite create`, `list` and `revoke`, and `host members join`: `host members grants`, and a Data Plane's join at start.
- `host audit checkpoints --membership`, and the membership task `audit.checkpoints`: `audit.ship`, the Host's job toward the Audit Plane, and the `permguard audit` reads.
- `authority`, `audit` and `inventory` in a Host's configuration: `platform` (`url`, `identifier`, `anchor`).
- `rights` and `attestation` under `authorityPlane`: `permguard authority rights` and `permguard authority attestations`, at runtime.
- A listener's `client_ca`, `allow` and `crl`, `admin.allow`, and `client_auth: required` or `optional`: `client_auth: none` or `attestation`.
- The chart's `dataPlane.groups[].join` and its invitation Secret: grants at the Control Plane.
- `operations.audit.checkpoints.max_lag` (`PERMGUARD_AUDIT_CHECKPOINTS_MAX_LAG`): `operations.audit.ship.max_lag`.
- `objectives.checkpoint_export_lag`: `objectives.audit_ingestion_lag`, `objectives.audit_acknowledgement_lag` and `objectives.audit_silence`.
- The development client certificate `tls/client.pem`: the development identities `administrator` and `developer`, attested by the local authority.
- Selectors `plane/<plane>/zone/…`: `plane/<plane>/tenant/<tenant>/profile/native/zone/…`.
- Tokens with `sub` `sa:<name>`, `aud` `permguard` and `permguard_scopes`: `sub` an identifier, `aud` one Plane, `authorization_details`.
- A volume laid out by Plane kind, `data/` and `planes/`: a volume by space, `spaces/<plane_id>/`, started empty.
- The migrations of the key rings and of the JSON-lines audit chain of before: the server binary's `migrate keys` and `migrate audit`, the `audit-legacy` layout and `audit verify` of a JSON-lines chain; nothing replaces them, since nothing of before is read.
- The format migrations: `permguard migrate plan`, `run`, `status` and `rollback`, the server binary's `migrate status`, `recover`, `rollback` and `finalize`, and the engine under them, its generations, migration intents and commits, crash points and plan receipts (`migrate`, `host.migrate.planned`); nothing replaces them, since nothing migrates in a first setup, and a release that changes a format brings its own migration.
  `permguard migrate import` stays, and so does each subsystem's layout version, `host/layout/<subsystem>/MANIFEST`, now its subsystem, its version and when it was laid out: a start refuses a volume laid out at a version its build does not read, or by a subsystem it does not know.
- `operations.audit.directory` (`PERMGUARD_AUDIT_DIRECTORY`) and `operations.keys.directory` (`PERMGUARD_KEYS_DIRECTORY`), which only located a chain or a ring of before: none, the Host's trails and rings are under `host/`.
- `config.local-experimental.yml` of `permguard-all-in-one`, which served the Control and Data Planes in the clear: `config.local-experimental-tls.yml`, every Plane over TLS with its attestation, which `task run:experimental` starts.
- The `file` audit sink, `operations.audit.sink: file` (`PERMGUARD_AUDIT_SINK`), and `directory`, its alias: refused at start, naming what replaces it; the Host's trails on the volume hold every record whatever the sink is, and `tracing`, the default, also writes each record to the log stream.
  No shipped template, lab file or chart names it any more, and the production chart values no longer set the Control Plane's refused `keys.directory`.
- Realms, the issuers a server once hosted beside its own, never composed by any build: `realms`, `realms_from` and every setting of a realm, its trusted attesters included; the Authority Plane issues every token.
  `permguard_keys_active` loses its `issuer` label, labelled by `role` alone.
- A `kid` that is a key's bare thumbprint: a signed artifact names its key as the key is published, `<ring>:<thumbprint>`, and nothing else selects it; the shared golden vectors of `contracts/vectors/evidence.json` name `data.attest:<thumbprint>`.
- The CLI's verification of the JWS proof entries of before in `decisions` and `events` reads and archives: a proof entry is a batch a Host sealed, `host-batch-v1`, and an entry of any other format fails the verification.

### Changed

- **`authority whoami` reads the caller's own entry whatever its destinations.**
  A person, a service account or an application whose entry gives it nothing toward the Authority Plane gets there, asking nothing, a token of one element, `authority.whoami` on `plane/authority` (`plane/authority/tenant/<tenant>` for a tenant's), which no role or right gives and no route asks: it reads that entry, `whoami`, and is refused on every other route, its own revocation included.
  A Host or a Plane gets none, and an identifier with no entry still gets `invalid_target`.
  `GET /authority/v1/rights/explain` and `ExplainRight` answer an entry none of whose destinations covers the resource with an empty `destination` and nothing a token would carry, in place of `not_found`.

- **A CA that constrains URI names is refused where it is configured.**
  `authority attestations set` and `apply` (`invalid_argument`), `platform.anchor`, `auth.client.platform_anchor`, a SPIFFE bundle's root and `--tls-ca-file` refuse a CA whose name constraints name a URI subtree, naming the DNS form to use: TLS clients that verify with rustls-webpki, the CLI among them, refuse every certificate with a URI SAN under one (`NameConstraintViolation`), so no listener serving an attestation could be reached.
  Limit the domain's CA with `nameConstraints=critical,permitted;DNS:<domain>`; its authority's prefixes limit the identifiers it attests.

- **The membership commands ask their operation on the membership's selector, with a token for the space.**
  `host members list`, `get`, `sessions` and `verify` ask `membership.read`, `approve` and `reject` `members.approve`, `suspend`, `resume`, `fence` and `revoke plan|run` `members.revoke`, and `record` and `sync` `membership.admin`, each on the selector of a membership the space coordinates.
  `membership.admin` on the Host alone no longer reaches a coordinated membership; a membership the Host follows as a member stays the Host's own.
  Every member command takes `--space <identifier>`, the Control Plane's space the token is asked for, so a Host of several Control Planes answers each.

- **Every change of the memberships a Control Plane coordinates is a security mutation.**
  A grant made, suspended, resumed or revoked, an enrollment, an approval, a rejection, a suspension, a resumption, a fence, a revocation, a rename and a Host recorded revoked each take the next number of the Control Plane space's `security_seq`, and one `host.membership.recorded` record carries every journal entry the change wrote, whole.
  `restore reconcile` writes them back into the restored space's memberships, on a volume and on PostgreSQL, so a `dr` never brings back a grant or a membership suspended or revoked after the snapshot.

- **A plan, an approval and a retry are kept under the caller's issuer.**
  A plan receipt (label 12), a plan approval (label 5) and an operator approval of a membership (label 8) name the Authority Plane that vouched for the principal, and a plan is run, and a request retried, only by the same pair (`iss`, `sub`).

- **A member's keys are the keys its registration registered: ring pins and re-pins are gone.**
  A Control Plane verifies a member's shipped batches and the origins it signs into an `events.import` checkpoint with the keys the member space's key registrations registered there: a rotation is the space's next registration in the chain, sent within a second of the ring activating its key, and a batch its new key signs verifies once that registration is acknowledged, while one the replaced key sealed still verifies.
  A batch under a key no registration of the space holds, a revoked attestation key's or a revoked Host's, is answered `unverifiable`, and the member ships it again after a backoff rather than pausing until the membership moves.
  A member verifies what its Control Plane signs, manifests, leases, head statements and import checkpoints, under the `host.operations` and `control.attest` sets the session's first-contact proof presents, each bound to the Host identity the proof proves.
  A Data Plane's join at start waits, at most a minute, for its space's registration at the Control Plane it follows, which opens no session before it (`host.join_unregistered` at WARN when it joins without one).
  A manifest pins no ring, an enrollment presents no ring statement, and the `repin` and `cutover` task messages, the stream's pending cutover, a ring's held activation and `host status`'s `keys.<ring>.activation` are removed: a prepublished key takes over when it falls due.

- **A backup's finalize receipt on PostgreSQL and S3 names its audit record.**
  Its `audit.seq` and `audit.digest` are set, as on a volume, where they were `null`.

- **A member runs only the tasks its token holds, and a Data Plane that moves drops its old cluster.**
  A task type is an operation: a task's session opens, and each lease is signed, only under a token whose `authorization_details` hold that operation on the task's selector, whatever the grant and the membership say; the token is asked again at every lease, so a Data Plane whose rights lose a zone loses its tasks there at its next token.
  `audit.checkpoints` is no operation, so no token holds it and its session never opens: a member's checkpoints stay on its volume until `audit.ship` replaces the task.
  A Data Plane's space whose `dataPlane.control.identifier` names another Control Plane than the one its memberships follow drops, at start and before it serves or joins, everything of the old cluster: its mirrors and their fences, its `ZONE_KEYS` and zone keys, its other data under `data/tenants/`, its secrets and the history its consumers received; its memberships there end on it as `orphaned`.
  `host members revoke plan|run` and `host members sessions` take `--space`, the space whose side answers.

- **Grants replace invitations: a Data Plane's Host joins its Control Plane at start.**
  A Control Plane's operator grants an identifier prefix with `permguard host members grants --space <identifier> create --prefix … --selector … --tasks … --approval automatic|manual`, under `members.grant` on the grant's whole selector; `grants list`, `get`, `suspend`, `resume` and `revoke` follow, on `GET|POST /host/v1/members/grants…` and `permguard.host.v1.GrantService`.
  A grant under another (`--parent`) keeps within it on every dimension, `grant_outside_lineage` otherwise; `--max-depth` is 1 by default, no grant of a grant; `--auto-approve-limit` and `--max-instances` are shared by every grant under a parent.
  What a grant allows is the intersection of its lineage, read again at every join, lease and session: a lease ends no later than every grant above it, and a grant suspended, revoked or expired stops everything under it.
  Each Data Plane's Host joins, at start and every minute after, the Control Plane its `dataPlane.control` names, with its space's token: one membership under each grant that admits it, approved at once inside an automatic grant's limit, else pending; `host status` reports `join` degraded while a space holds none.
  `host members invite create|list|revoke`, `host members join`, `POST /host/v1/members/invites`, `POST /host/v1/memberships/join`, the `CreateInvite`, `ListInvites`, `DeleteInvite` and `JoinMembership` RPCs, the codes `invite_unknown` and `invite_token_shown`, and `host.join` (`PERMGUARD_HOST_JOIN_INVITATION_FILE`, `_NAME`, `_GROUPS`) are removed, each refused naming what replaces it; the chart's `dataPlane.groups[].join` goes with them.
  `host members control replace` takes no invitation: it joins the Control Plane the configuration names now.
  A member's view names the grant its membership was made under, `grant_id`.

- **Hosts call each other with a token: the pins between Hosts are gone.**
  A membership session on the PeerChannel carries the access token of the Data Plane it acts for, toward the Control Plane its `dataPlane.control` names, on a connection that shows the Data Plane's attestation; the Control Plane resolves the member from the token's `sub` and the key registration it holds for that space, and answers with its first-contact proof, which binds its identifier to its Host identity.
  The hello, challenge and proof handshake is removed, and so are `host identity pin add|list|remove`, `--pin-fingerprint`, `host.peers` (`PERMGUARD_HOST_PEERS`), `host.join.pin_fingerprint` (`PERMGUARD_HOST_JOIN_PIN_FINGERPRINT`) and `invite create --coordinator-address`: each is refused, naming what replaces it.
  `host members join` and `host members control replace` take no address: the coordinator is the Control Plane the Data Plane follows, `--space` naming the Data Plane on a Host that runs several.
  `host identity verify <url> --identifier <identifier>` proves the Control Plane at a Peer API and prints the Host identity it binds; `--fingerprint` compares it.
  A membership's manifest names each side's space, its identifier and plane id beside its Host, and a lease names both plane ids; a session reaches only the memberships of its own space, a lease request under another boot than the space's registration is refused as a clone, and another boot of a space beside a live session is refused `registration_clone`.
  PostgreSQL migration 42 drops `permguard_seen_peers` and keys the open task sessions by the member's space.

- **`restore reconcile` brings a Server restored as `dr` back into service.**
  It reads, at the Audit Plane the Platform Plane names and at each one of its history, every trail of each space the restore left awaiting, verifies them by their seals with the Host's keys, and replays the security mutations past the snapshot in `security_seq` order; the Authority and Control Planes serve once their space is `reconciled`.
  A missing number, a fork, a trail without the snapshot's checkpoint or a record no registered type decodes leaves that space not ready, and the other spaces are still settled; an Audit Plane restored or unreachable leaves it `recovery_uncertain`, which only `--accept-risk` with `--operator` settles, as `risk_accepted`, never as reconciled, and refused under `regulated`.
  A Control Plane's zones created, renamed and deleted, its tenants' fences and a deleted tenant's tombstone are each recorded whole in the trail and replayed, as the Authority Plane's rights, authorities, accounts and revocations are.
  A key document given with `--keys` counts only the keys a binding of the Host's identity attests: `host keys export` now carries the ring's `bindings`.
  The Host's own space is replayed too, without making the Host wait: a fingerprint trusted with `host authority trust` and a key revoked after the snapshot are trusted and revoked again; a ring rotated or the identity rotated or reset after it cannot be replayed, and the report names each under `unreplayable` so the operator rotates again.
  It runs on a volume and, with `--server-config`, on PostgreSQL and S3, under the Host's lease.

- **`restore plan` and `restore run` work on a Server that keeps its state in PostgreSQL and S3.**
  With `--server-config` naming that backend they restore its database and its bucket, as they restore a volume, where they answered `storage_backend_unsupported`.
  The fence is the Host's lease: the plan takes it under a holder of its own, refused while an instance holds it, binds its generation and keeps it until the run; the run is refused when an instance held the lease or started since the plan.
  `dr`, `forensic` and `clone` keep their meaning: a `clone` removes every row and object of the snapshot's spaces, and after a `forensic` restore the offline commands that write refuse the backend.

- **`development_mode` is refused under the `production` and `regulated` assurance profiles.**
  It turns refusals into acceptances (an unencrypted or plain-HTTP bucket, PostgreSQL without TLS on loopback, keys retained less than the audit, a key published inside the cache horizon), and under a profile that promises them discovery published that profile with none drawn and no relaxation named.
  The process now refuses to start, naming both settings: set `assurance.profile: development` for a local run, as every shipped `config.local*.yml` already does.
  The Helm chart refuses `developmentMode` for any unit above `development` at render, where it refused only `regulated`.
  A process in development mode says so once at start, `server.development_mode` at WARN.

- **Peer sessions are served by the Peer API's own listener; `admin.peer_sessions` is removed.**
  A Host serves membership sessions whenever `peer.addr` is configured, whatever its Operations API (`admin`) is: none, plain TLS on a development loopback, or mutual TLS.
  The PeerChannel still requires a client certificate and a TLS 1.3 channel binding on its own connection.
  `admin.peer_sessions` (`PERMGUARD_ADMIN_PEER_SESSIONS`) is refused at start, naming `peer.addr`; discovery's `peer_sessions` says `no_listener` when no Peer API is configured, and nothing else.
  `peer.addr` written as a host alone, such as `0.0.0.0`, listens on port `5445`.

- **The memberships keep the Management APIs contract.**
  `GET /host/v1/members` and `MembershipService.ListMembers` are paginated by membership id: `page_size`, 100 when absent and at most 1 000, `page_token`, and `next_page_token` in the answer; `host members list` reads every page, or one with `--page-size` and `--page-token`.
  `approve`, `reject`, `suspend`, `resume`, `fence`, `record`, `appraise` and `revoke/run`, and each `control` membership a replace or a release ends, answer `answer`, how far the change went (`operation_id`, `state`, `revision`, `tokens_revoked`, `propagation`, `witnessed`), in place of `receipt`.

- **A membership records the Authority Plane it trusts by its issuer alone.**
  The cluster audience `permguard` is gone from the membership record (CBOR label 2), from `MembershipAuthority` and from the Host's trust: a token names its one destination in `aud`.

- **A principal holds at most its share of a coordinator's peer sessions.**
  Each principal, the token's (`iss`, `sub`), holds at most 256 open sessions on a Host, every principal together at most 4 096: past its share a session is refused `principal_bound_exceeded`, past the Host's capacity `unavailable`, recorded and counted, the second also in `permguard_host_peer_sessions_saturation_total`.

### Fixed

- **The Audit and Inventory Planes serve their discovery documents.**
  `GET /.well-known/server-configuration` on each, and `permguard.audit.v1.AuditPlane` and `permguard.inventory.v1.InventoryPlane` (`GetInfo`, `GetHealth`, `GetServerConfiguration`) over gRPC, answer the Plane, its phase, the identifier its attestation proves, its transports and where its reads are, so the Host's registry links to a document that answers and `permguard discover` reaches both Planes over either transport.
  They were `404`, and `discover` reported both unreachable.

- **The Platform Plane serves its discovery document, and the Host's registry lists it.**
  `GET /.well-known/server-configuration` on its listener answers the Plane, its phase, the identifier its attestation proves, its transports (HTTP alone) and where its document is, and `permguard discover` reaches it from the Host's registry or from its own address.
  It was `404`, and the registry left it out.

- **A ledger a Data Plane serves for the first time is decided at once for a caller whose grant covers it.**
  The gate remembered for two seconds that a ledger's mirror was not there, so a caller granted on the ledger's tree was refused `forbidden` (gRPC `PERMISSION_DENIED`) right after the ledger was first served; it now remembers only a mirror it found.

- **On `postgresql-s3`, the units of work of one process take a scope in the order they asked for it.**
  A trail written by many requests at once no longer leaves one waiting behind every later one until `scope_wait` refuses it `unavailable`; under a saturated host one did.

- **The all-in-one image exposes every port it serves.**
  `EXPOSE` names the Platform, Audit and Inventory Planes' `11443`, `9443` and `10443`, and the Operations and Peer APIs' `5444` and `5445`, beside `5443`, `6443`, `7443` and `8443`.

- **The release benchmark runs on the target flow.**
  `permguard-bench` starts every Plane, the Platform Plane first, gives the development administrator `zone-manager`, creates the zone, and applies the dataset as the developer through a remote named by the Control Plane's identifier, checked out in the native reference form.

- **A Data Plane joins its Control Plane at start beside a Control Plane of its own Host, and its grants can be read.**
  A Data Plane of a `dataPlane` list never joined: the Control Plane each entry follows was read from the process's configuration, which names none; it is read from the entry's own, and the Host logs `host.join_state` when a space comes to hold a membership at the Control Plane it follows, or holds none any more.
  A Data Plane's space on a Host that also runs a Control Plane was refused `membership_conflict`; only a Control Plane's space follows none now, as `control replace` checks too.
  A session on a member's registration was refused `unavailable`, its `host.session.established` record naming facts the action did not declare; it declares the member's `host_id` and `plane_id`.
  `membership-manager` and `membership.read` on `plane/data/…` toward a Control Plane are accepted, where the grants of `decisions.ship` and `events.ship` select, and are carried in its tokens; `grants list` and `get` ask `membership.read` on the grant's selector, not on the Host, and `GET /host/v1/members/grants` is no longer admitted as `GET /host/v1/members/{id}`: a literal route wins over a template.

- **A ledger the Data Plane has not mirrored yet is refused `ledger_not_mirrored`, not `ledger_empty`.**
  A ledger a coordinator lists and no round had mirrored, its pulls refused or abandoned, was refused `ledger_empty` ("the ledger has no history yet") while it had history on its coordinator.
  It is now refused `ledger_not_mirrored`, `unavailable` and retryable like `ledger_empty`, until a round verifies a head of it.
  `ledger_empty` now means mirrored and genuinely empty: it is answered only once a round's coordinator answered that the ledger has no history (BUG-0435).
- **A mirror whose checkpoint does not parse is repaired at the next round.**
  A mirror's `refs/main` overwritten with garbage, truncated or emptied kept its ledger refused `ledger_damaged` for good, new commits included: every round failed reading it before it pulled anything.
  The next round now writes it again from the mirror's journal, the state last verified, and goes on from there, so a head below it is still refused as a rollback and another head at its counter as equivocation (`sync.checkpoint_repaired` at WARN).
  A mirror whose journal holds no state is pulled as one never verified, bound to the authority and the `control.attest` set its task session's first-contact proof presents, and stays refused `ledger_damaged` until that pull replaces the file (`sync.checkpoint_unreadable` at WARN).
  A round that could not repair a damaged mirror, its pull failed or past its deadline, now reports it damaged and names it in the plane's readiness, instead of logging that what it holds is still served, and a checkpoint that does not parse is read as damaged, never as an empty ledger (BUG-0431).
- **A Windows pull of a ledger holding a file named after a device exits 65, not 64.**
  `clone`, `checkout` and `pull` on Windows refused a ledger that holds a file such as `lpt9.cedar`, applied by a release that still accepted such an alias, with exit `64` (usage), although the command line was right and the operator could not fix it from there.
  The refusal now exits `65` (`EX_DATAERR`) with the code `name_unportable`, names the ledger, the file and the alias it is named after and what to do, and writes nothing.
  A regression test applies an alias `lpt9` as such a release did and clones and pulls the ledger as Windows does, on every platform and on Windows itself (BUG-0427).
- **A ledger a re-home created and did not fill is shown incomplete, and serves nothing until it is filled.**
  A re-home stopped between creating a ledger and keeping the source's heads as its roots left a ledger that `ledgers get` and `ledgers list` showed `active`, as a completed import, and a push into it started a new history that left the imported one behind.
  `GetLedger` and `ListLedgers` now answer such a ledger with `import_incomplete: true`, over REST and gRPC, told from one read of its roots, and the CLI marks it `import incomplete` and tells the operator to run the same import again, which fills it.
  Until then a ref, a pull, a fetch and a push of it are refused `409 import_incomplete` (BUG-0390).
- **An ended run's batches removed right after a rollover are found, though its successor has sealed nothing yet.**
  Right after a `dr` restore, while the successor run held no record, removing the ended run's batches still passed `streams verify`, exit `0`, and a Host started on that volume sealed the run again over whatever its journal then held: nothing later was sealed to prove the run had been.
  A successor's run statement, signed under `host.operations`, now names how far its predecessor was sealed when it opened, `predecessor_sealed_seq`; batches that no longer reach it are a finding of `streams verify` naming the run, exit `2`, and the Host refuses to seal that range again, reports the stream corrupt on `/health` and keeps the run sealed through that sequence in `host streams runs`.
  `streams verify` also checks that a run's journal ends at the sequence and record digest its successor's statement names, and with `--run-keys`, the producer's `host.operations` keys, it verifies every run statement, so a statement rewritten by a holder of the volume is found.
  A successor written by an earlier release names no sealed watermark, and its stream verifies as before.
  Readers of earlier releases elsewhere never decode the new label, because a run statement never leaves the producer's volume: a member ships its batches with their ring statement, and `host streams runs` answers watermarks, so coordinators and members upgrade in any order.
  An earlier release's Host, `restore` or `streams verify` run on a volume holding such a successor refuses it rather than passing it, which is the downgrade the upgrade rules already forbid (BUG-0116).
- **A member records its decisions under the zone keys its coordinator delivered, so its pseudonyms compare with the coordinator's.**
  A Data Plane with the decision log on refused to start without `operations.secrets.coordinator_root_ref`, and one holding a root of its own kept keying with it after its coordinator delivered the zone's keys over `zone.secrets`: two Data Planes of one coordinator wrote different pseudonyms, and different fingerprints, for one subject.
  The decision log no longer needs a root: it reads the zone keys the Host holds at each use, records nothing and holds the plane's readiness until they are delivered, and takes a key received or rotated later without a restart.
  A Host holding a root keys with it only the purposes no coordinator delivered to it.
  A run whose keys change is marked again before its next record, and `decisions list` and `get` name each decision by the keys of the marker that governs it, the last of its run at or before it; records and markers written before verify as they did (BUG-0344).
- **A start refused on `postgresql-s3` exits with its refusal, not a panic.**
  A start refused after the backend was opened, a key-encryption key that does not resolve or no longer matches among others, ended in exit 101 and a panic of the `postgres` driver whose message was withheld: the database's readiness connection was closed inside the runtime.
  Every connection is now closed apart, and the start exits 1 naming what refused it, as on `files` (BUG-0368).
- **A `postgresql-s3` instance stopped while members ship exits once it has drained.**
  Its notification listeners looked at their stop only after half a second with no notification, which steady shipping never leaves: the process logged `server.drained` and went on running for minutes.
  A listener now stops after the notification it is handling (BUG-0432).
- **An instance on `postgresql-s3` that holds readiness for its backend makes no change and issues no token.**
  With the bucket down, readiness was held as `degraded: storage_backend` while zones, ledgers and service accounts were still created and access tokens still issued: nothing on those paths read the hold.
  While the database or the bucket does not answer, every change is now refused `unavailable` before it begins, as under a barrier, and every token request `temporarily_unavailable`; an operation that cuts a credential off is still applied, as a barrier lets it through (BUG-0383).
- **A push or a pull that meets a database or a bucket that does not answer exits `69`, not `70`.**
  On `postgresql-s3`, `apply` and `pull` were answered `internal`, `catalog_failed` or `notp_failed`, exit `70`, while the instance itself reported the outage as `degraded: storage_backend`.
  A database or a bucket that does not answer is now answered `unavailable`, exit `69`, which a retry later serves; a store that answered and failed is still `internal` (BUG-0452).
- **A database that accepts and never answers no longer stops an instance from answering on every listener.**
  On `postgresql-s3`, with PostgreSQL frozen, or a scope held elsewhere during a push or a pull, the work waiting on the database held the runtime's workers: `/healthz`, `/readyz` and every Plane listener stopped answering until the database did.
  Every wait on the database, its statements, the pool, the queue and the pauses between attempts, now moves the runtime off the worker it holds: liveness keeps answering `200` and readiness `503` for as long as the database does not answer (BUG-0382).
- **Instances on `postgresql-s3` that serve Host API requests together lose no audit record.**
  Every instance appends to one trail row: under load an append lost the serialization race sixteen times and gave up, and a serialization failure inside the trail's own unit was taken for the work's refusal and dropped the record, with `audit.record_unwritten` and `degraded: audit`.
  A trail held alone now takes its turn under the trail's scope instead of racing for its row, and work that refuses after a statement the database could not serialize is run again with its unit (BUG-0433).
- **A new deployment refused a populated bucket prefix is refused at every start.**
  It was told new only by the start that minted its id, so its second start, or a CLI command, took a prefix holding another deployment's objects, logged `storage.prefix_adopted`, and refused the owner from then on.
  The database now records whether the deployment has claimed a prefix (schema version 23; a deployment kept from an earlier build counts as having claimed one): one that has not adopts nothing, at every start, until the prefix is emptied or another is named (BUG-0483).
- **The sessions an instance killed left open no longer suspend a member or hold its task's concurrency.**
  On `postgresql-s3` a session row outlived an instance killed without closing it until its lease ended, an hour: a member restarted then was taken for a clone and every membership suspended, and a task at its `max_concurrency` refused every new session (`task_busy`).
  Every instance now holds a presence in the database while it runs, which the database lets go when its connection ends; the sessions of an instance that no longer holds it meet no incarnation, count against no concurrency, are not listed by `host members sessions`, and are removed by the next open (BUG-0405, BUG-0406).
- **A decision stream a failed write stopped is refused, not measured as if it could record.**
  One append that failed stops the stream, until a restart unless the write was refused for want of space (below): its journal is not reopened on what may be only the page cache.
  Its pressure measure answered as if it could still record; it is now refused, `store_unavailable`, said by `decisions.pressure_unknown`, so the plane's readiness is held as below (BUG-0430).
- **A decision stream a full volume stopped resumes once the volume has room, without a restart.**
  One append refused for a full volume or a quota stopped the stream until the process started again, so every decision was refused `decision_unrecordable` long after the space came back.
  The journal now cuts what a write refused for want of space left and keeps its handle, so nothing is left to recover, and the stream is retried a full-jitter backoff apart, 100 ms doubling to 30 s, from the plane's measure and from its appends.
  It resumes once its journal has room for the write it refused, `host.stream.write_refused` at WARN when it stops and `host.stream.resumed` at INFO when it resumes, and the readiness it held is released at the next measure.
  The next record takes the sequence and the `prev` that follow the last durable one, and the decision log writes again the marker the refused write held; a failed flush, or a write that failed for another reason, still stops the stream until a restart.
  A volume full before the first decision is handled the same way: a stream whose `RUN_OPEN` or STATE could not be written refuses its decisions and holds the readiness, its run opens once when there is room, and a `RUN_OPEN` already durable is never written again, which left the volume refusing to open with two runs (BUG-0430).
- **A data plane that records no decision is not ready.**
  A plane whose every decision stream refused its decisions, past `spool.bytes` or `spool.age` with its coordinator down, or unmeasurable, answered `ready` while it refused every decision, so a balancer kept sending it requests.
  Readiness is now held while every stream it writes refuses, a stopped one among them, the Host's line naming `decisions.recordable` and the reason, `decisions.unrecordable` at WARN, and released at the first measure that finds one recording again, `decisions.recordable` at INFO (BUG-0417).
- **`host status` and `inspect` name what a plane serves without.**
  A data plane refusing a lost coordinator's ledgers `ledger_expired` said so only in its own `/health`: `host status` listed the Host's degraded capabilities alone, and `inspect` printed none.
  `host status` now lists in `degraded` the Host's capabilities, then every plane's and service's; `inspect` prints each as a `degraded:` line and adds them to its JSON as `degraded` (BUG-0426).
- **A required task `mirrors.tasks` leaves out is named as what the plane waits for.**
  A coordinator whose required `policy.mirror` task the file leaves out is still awaited, as its signed manifest says, but the plane in load blamed it for not answering, and the refusal of a contested ledger advised leaving a task out without saying it keeps the plane in load.
  The reason now says the required task is left out and how to end the wait, following it again or ending its membership, and the contested refusal names the two ways out that leave the plane ready, an alias in `mirrors.aliases` or a `mirrors.tasks` entry whose `zones` and `ledgers` leave the ledger out of all but one task (BUG-0424).
- **A member stops serving a coordinator's policies past the offline grace that coordinator signed.**
  The lease policy's `offline_grace_seconds`, "how long a member keeps serving unreached", was never applied: a data plane cut off from its coordinator served its mirrors for as long as `mirrors.expire_after` allowed, by default forever, and nothing said the task was offline.
  Once the last lease a member kept for a `policy.mirror` task has expired and the grace counted from its issue has passed, the round marks the task's mirrors, `sync.mirror_lapsed` at WARN: their ledgers are refused `ledger_expired`, naming the grace, they count as unservable for readiness, and the round that leases the task again serves them again.
  The default grace is 86400 seconds; a task this Host never leased, or leased under another incarnation, is not bounded by it (BUG-0437).
- **`host members approve --lease-policy <FILE>` sets the lease policy the manifest signs.**
  The contract's `ApproveMemberBody.lease_policy` had no flag, so every membership approved from the command line signed the default policy and its offline grace could not be chosen; the flag takes a closed JSON `LeasePolicy` file, and without it the default is signed as before (BUG-0437).
- **A member shows where each task stands by its lease, and `host status` names a required task offline.**
  Nothing an operator could read said whether a task was leased, in its offline grace or past it: the membership view had no such field and `host status` stayed clean while one task of several was offline.
  On a member, `host members get` and `list` now carry `task_leases`, each task of a live membership `unleased`, `live`, `grace` or `offline` with `lease_expires_at` and `grace_until`, on REST and gRPC (`Member.task_leases`), judged as the lapse of its mirrors is.
  `host status` lists every required task of an active membership that is `offline` under `degraded`, as `membership.<membership_id>.<task_id>`, naming since when and the signed grace, until a session leases it again (BUG-0437).
- **An append under way while the decision spool is measured stays counted against `spool.bytes`.**
  A measure reset the bytes appended since the last one to zero, and an append still under way while the measure read the journal was counted by neither, so concurrent decisions could overshoot the bound by what was in flight.
  The log now counts the bytes each append charges and those whose append ended, and a measure keeps what was charged after the appends it could read had settled (BUG-0119).
- **A held key activation names the memberships it waits for.**
  A prepublished key of a pinned ring past its window waits until every membership holds its pin, and only an INFO line without names said so.
  `host status` now lists `keys.<ring>.activation` under `degraded` with the epoch, when it fell due and the memberships that have not pinned it, and `host.keys.activation_held` carries them in `memberships`; the entry clears once the key takes over (BUG-0439).
- **`host keys show` says where each key of a ring stands.**
  The ring's view was its published set alone, bare JWKs, so an operator could not tell the active key from a prepublished one past its time, nor see a retired or revoked key.
  `GET /host/v1/keys/{ring}/states`, `KeyService.GetKeyRingStates` under `keys.read`, answers each key `prepublished`, `active`, `retired-public` or `revoked` with its times, a prepublished key's `due_at`, the archived keys counted, and the held activation with the memberships it waits for.
  `host keys show` prints it as `states` beside the published set, which, like its digest, carries no state and is what peers verify as before; a caller without `keys.read` gets the set and a warning (BUG-0439).
- **A Host running both Planes reads its first decisions once.**
  The local `decisions.ship` task, first to cover a stream whose first run no membership fenced, rolled that run over and carried its records into its own run, while it reads every run, so its Control Plane, `decisions list`, `decisions export` and Permguard Admin showed each of those decisions twice.
  The local task no longer carries a run it reads itself; a membership's task still carries one, as before (BUG-0408).
- **`decisions verify` and `events verify` name a decision or an event held twice.**
  The copies releases 0.1.34 to 0.1.39 carried name no original, so a volume holding one still reads that decision twice, and the offline verification counted both as included without a word.
  Nothing in such a copy proves it one, a decision's `id` being kept when a temporal occurrence is decided again, so no record is dropped.
  The verification now lists, under `duplicated`, each decision by its `id` and each event by its `event_id` held at more than one place identical but for its run, sequence and predecessor, with every place; it still holds, each record being proven by its own batch (BUG-0408).
- **A member restored `dr` from a backup taken while it shipped ships again.**
  A coordinator holding more of the run the restore ended than the snapshot kept, the case the restore's rollover exists for, stopped the subscription `ack_ahead`, and nothing of the stream, the successors included, shipped again.
  The restore now names the runs it ends, and such an answer counts the run as shipped, logged `host.stream.restore_ended_run_ahead` at WARN, so the successors ship; an answer past any other run is still `ack_ahead` (BUG-0410).
- **`check --context` is read as `check -f` reads a request.**
  The inline context was parsed by a reader that keeps the last of a member named twice, so `--context '{"time":"no","time":"ok"}'` was decided on `ok` while the same context in a request file was refused.
  A member named twice in `--context` now exits 64 naming its path, `context.time`, and a fraction that rounds to a whole double is refused `value_unrepresentable`, as with `-f` (BUG-0420).
- **`decisions verify --file` refuses a JSON archive that names a member twice.**
  A repeated `decision`, `truncated`, `format` or `scope_binding` was read last-wins and the archive verified, while its YAML form was refused.
  The JSON form is now refused too, exit 64, `decision_export_malformed`, naming the member; `events verify --file` reads its archive the same way (BUG-0366).
- **`decisions verify --file` refuses an archive that declares more records held.**
  An archive whose summary says `more: true` is not a whole snapshot, and is now refused `decision_export_truncated`, exit 64, as one that says `truncated: true` is (BUG-0377).
- **`decisions signers` takes only what it honours.**
  It accepted the options of `decisions list`, `--from`, `--limit`, `--zone` and `--ledger` among them, and ignored them.
  It now takes `--pdp`, `--instance`, `--from-seq` and `--until-seq` alone; any other option is refused, exit 64, and its help lists only these four (BUG-0378).
- **`config set auth.client.authority_endpoint` checks the endpoint.**
  A value every authenticated command then refused, a bad scheme, user information, a port out of range, a query or a fragment, was stored with exit 0.
  It is now refused, exit 64, naming the key, and a bad value already stored is refused by the command that reads it naming the key and the configuration file, or the flag or the variable that gave it (BUG-0371).
- **`config get` and `config show` report the flags of their invocation.**
  `--authority-endpoint`, `--access-key`, `--secret-key-file`, `--token-file`, `--authority-tls-ca-file`, `--tls-server-name`, `--tls-ca-file`, `--tls-cert-file` and `--tls-key-file` were ignored there, so the value reported was not the one a command with the same flags uses.
  Each is now reported as the value, marked `flag` (BUG-0372).
- **`host members invite create` refuses a coordinator address a member cannot join.**
  A numeric host that is not an IPv4 address, such as `999.1.1.1`, `127.1` or `1.2.3.4.5`, and a DNS label longer than 63 bytes were written into the invitation, and the member's join failed saying the coordinator had refused it.
  They are now refused at `invite create`, exit 64, and a handoff carrying such an address is refused at the join as the handoff's (BUG-0370).
- **An `objectives.evidence_freshness` under its floor names the floor.**
  `50ms` and `0s` were refused as "outside 0s to 3600s"; the refusal now says "outside 100ms to 3600s", and the other objectives keep their whole-second bounds (BUG-0415).
- **A `grpcs://` endpoint that never answers its handshake fails in time.**
  A listener that accepted the connection and never answered the TLS handshake, a frozen Data Plane among them, held `check`, `zones list` and `decisions list` over `grpcs://` for good: the connect bound covered the TCP connect alone.
  The bound now covers the TLS handshake too, so such a call fails within it, `unavailable`, exit 69 (BUG-0444).
- **A gRPC connection that fails is named as over HTTP.**
  A name that did not resolve or a port nothing listened on was reported over `grpc://` and `grpcs://` as a bare `dns error` or `tcp connect error` under `unavailable`, and a connection closed or reset as `internal`, exit 70.
  They are now `resolve_failed`, `connection_refused`, `transport_failed` or `malformed_response` with the endpoint named, class `unavailable`, exit 69, as over HTTP (BUG-0449, BUG-0493).
- **A client identity that cannot be used is named over `grpcs://`.**
  A certificate and a key that do not belong together, or a file holding no certificate or no key, was reported as `transport error`; it is now named as over `https://` (BUG-0450).
- **An Authority Plane endpoint at a plain listener is named whole over `grpcs://`.**
  The token request read the diagnosis as the token endpoint's own `error: description`, so its code was "`grpcs" and its class `unavailable`; it is now `plaintext_expected`, `validation`, exit 64, the URL named (BUG-0369).
- **The Authority Plane has its own TLS server name.**
  `--tls-server-name` names the certificate of the Planes and the Host, and was not applied to the Authority Plane, which could not be reached under a name its certificate does not carry.
  `--authority-tls-server-name`, `PERMGUARD_AUTHORITY_TLS_SERVER_NAME` or `auth.client.tls_server_name` now names it, checked as `tls.server_name` is (BUG-0494).
- **`decisions --pdp` alone names a route it takes, and why the Host listener cannot be used.**
  Without `--instance`, the refusal sent the operator to `--host-endpoint`, which `decisions` refuses, and hid the cause, such as a secret key refused over a plain Authority Plane.
  It now names `PERMGUARD_HOST_ENDPOINT` and `permguard config set host.endpoint <URL>` when no Host listener is configured, and carries the cause, with its class and code, when one is configured but cannot be used (BUG-0354).
- **A followed decision tail waits out a surface that cannot serve now.**
  Over REST it ended on a `503` whose code was not `unavailable`, `plane_not_ready` or `store_unavailable`, and on any `502`, `503` or `429` without a Permguard body; it now reads again, as the event tail does (BUG-0465).
- **A short-lived kept token is reused across commands.**
  The command line kept its token until a minute before it expired, so a token of a minute or less was obtained again by every command; it is now kept until the margin it was obtained with, half its lifetime when that is shorter (BUG-0466).
- **A refused token file ends a followed tail at once.**
  A followed tail with `--token-file` said another token was obtained, then sent the same refused token again; a token file has no other, so its refusal now ends the tail (BUG-0467).
- **An instant past year 9999 is refused however it is spelt.**
  An event read's `since` or `until_time` valid as written but carried past `9999-12-31T23:59:59Z` by its offset or a leap second compared as a five-digit year, before every record, and answered the whole ledger with `200`.
  Every RFC 3339 instant Permguard reads is now within the years 0000 to 9999, so such a value is `400 invalid_argument`, as `10000-01-01T00:00:00Z` already was (BUG-0350).
- **A damaged object the head names is listed as reached.**
  `objects list` listed a blob damaged at rest, which the tracked head or the staged snapshot names, as reached by neither, an orphan; it is now reached as before and `corrupt` by its kind alone (BUG-0353).
- **`ledgers get` shows a re-homed ledger's provenance.**
  The source Host, zone and ledger, the export's time, the manifest digest and the heads the ledger continues are now printed in every format, over HTTP and gRPC (BUG-0375).
- **An alias Windows reads as a device is refused where it is declared.**
  `con`, `prn`, `aux`, `nul`, `com1` to `com9` and `lpt1` to `lpt9`, in any case and with any extension, were accepted as aliases, and the file a workspace names after the alias made the ledger one no Windows checkout could clone or pull.
  `validate`, `apply` and the Control Plane now refuse such an alias, naming it, and a Windows pull of a ledger that already holds one stops before writing anything, naming the file and what to do (BUG-0427).
- **A commit names its author on Windows.**
  The author was `PERMGUARD_AUTHOR` or `USER`, which Windows does not set, so every commit made there was `unknown`; `USERNAME` is now read after them, and `website/command-line/configuration.md` documents the order (BUG-0428).
- **An account granted one ledger can check it out and clone it.**
  `checkout` and `clone` read the zone's own record before the ledger, which needs `catalog.read` on the zone, so an account granted the one ledger, the scope a pull is authorized under, was refused `403` before any ledger route.
  They now read the ledger alone, over REST and gRPC, which names its zone's id (BUG-0485).
- **`**/` before a name in `.permguardignore` meets the guard of a name entry.**
  `**/tests` and `**/*.cedar` passed `validate` while hiding a partition's policies, which the next `apply` deleted from the ledger; `**/x` now reads as `x`, as `.gitignore` reads it, and is refused alike, naming the policy and the entry (BUG-0374).
- **A pull that cannot finish leaves the working tree as it was.**
  A write that failed part way, a read-only file on Windows among the causes, left the files written before it, which `status` and `plan` then offered as the author's own changes.
  Every file the pull touches is now read first and put back when a write fails, and the refusal says the tree is as it was (BUG-0429).
- **A clone that was stopped is named as one, not as a destination that is not empty.**
  A clone interrupted by Ctrl-C or SIGTERM left a half-made destination, and the same clone was then refused because the folder was not empty.
  A clone now marks its destination until it finishes, and a destination holding that mark is refused with what happened and what to do: remove the folder and clone again (BUG-0373).
- **A required schema that fails its own check is named with its refusal.**
  A partition's schema that did not parse was reported only as "the sources hold none", which hid the parser's message, and the build stopped before naming any other problem.
  The schema's own refusal is now listed beside the others, and "hold none" is said only when no schema file is there (BUG-0376).
- **An un-aliased policy deleted here and edited on the remote is a conflict.**
  An un-aliased policy is named by its text, so an edit on the remote reads as a removal and an addition: `pull` wrote the remote's version under its new name and exited `0`, undoing the author's deletion in silence.
  `pull` now refuses, exit `64`, naming the deleted file and the remote's addition beside it; `--resolved` keeps the deletion and leaves the addition out, which the next `apply` removes from the ledger (BUG-0363).
- **`pull` refuses a policy the workspace's `.permguardignore` hides.**
  A policy another author published under a path an anchored entry such as `/cedar/drafts/` hides was written, then read as the author's deletion, and the next `apply` removed it from the ledger.
  `pull` and `clone` now refuse it, exit `64`, naming the path and the entry, `--resolved` or not, and write nothing (BUG-0364).
- **`permguard test` reads `event.type` as the plane does.**
  The offline runner never read it: a request or history event of a type the plane refuses `event_type_unsupported` was decided, and on a version 2 partition every valid version 2 occurrence failed `event_malformed`.
  An occurrence is now checked in the plane's order: a registered type, its data read as that version, then the version each addressed partition accepts (BUG-0367).
- **A storage connection value refused from the configuration file is named by its key there.**
  On `postgresql-s3`, a refused `storage.s3.endpoint`, `storage.s3.encryption` or `storage.postgresql.tls` was reported only by its `PERMGUARD_STORAGE_*` variable, which the operator never set.
  It is now named as every other value the file sets, `storage.s3.endpoint` in the configuration file and the variable beside it, a value from the environment keeps the variable's name, and a missing one names both (BUG-0379).
- **A connection in the clear on `postgresql-s3` is accepted only to a loopback address.**
  The check read text: a host name starting `127.`, such as `127.example.invalid`, and an endpoint whose host followed user information, `http://localhost:1@10.0.0.1`, passed as loopback.
  Only `localhost` and a loopback IP address written as one are now loopback, for the storage connections and for the binds the same check judges (BUG-0358).
- **The configuration templates name both storage backends and every storage key.**
  They said `files` was the one backend of the build; they now list every `storage.postgresql` and `storage.s3` key with its default, and the operations page lists each with its variable (BUG-0359).
- **The shipped configurations that grant `evidence.read` publicly say so.**
  Seven of them said the decision and event reads were not granted while their public grant held `evidence.read`: the comment now says that any caller without a credential reads them there, and that a production configuration must not grant it (BUG-0380).
- **`host imports gaps accept` takes the origin as `host.membership.import_gap` logs it.**
  The warning logs the origin as UUID text, which the command refused as not 32 hex digits, and it did not name the ledger.
  The origin is now accepted as UUID text or as 32 hex digits, over REST, gRPC and the CLI, the warning names the ledger as `resource`, and `host.imports.gap_accepted` logs the origin as the warning does (BUG-0352).
- **A collection stopped part way counts what it removed.**
  A sweep that lost its transfer hold, or whose removal failed, after removing objects logged "this ledger was left exactly as it was", and `gc.sweep` and the removal metrics counted none of them.
  What it removed is now counted in the pass, the metrics and `gc.ledger_swept`, and `gc.ledger_failed` says the collection stopped part way (BUG-0486).
- **An Authority Plane trusted elsewhere binds and publishes nothing.**
  With `authority.external: true` and `runtime.planes` left out, the build's own Authority Plane, which stays dormant, still bound its listener, answered `404` to every path, ran its services and was published by discovery.
  It is now treated as a Plane not selected: no listener, no service, no discovery entry over HTTP or gRPC; `runtime.planes` naming `authority` beside it is still refused at start (BUG-0463).
- **A malformed `authority.operations` entry stops every start.**
  An entry that is not `<plane>.<verb>` stopped the start only when the process served its own Authority Plane; it is now refused first, whatever Planes the process runs (BUG-0464).
- **The directories a startup check creates are owner-only.**
  The stream check of a Control Plane with the decision or event store on created `data` and `data/streams` before the creation mask was narrowed, and the `production` hardening check then refused them as reachable by the group or others.
  The directories the Host's storage creates are now owner-only whatever the process's mask (BUG-0489).
- **`decisions list` names the member that decided.**
  The Control Plane consumes `decisions.ship` and `events.ship` and provides neither, and only a Plane that provided a task named its members, so `member` and `member_name` were empty on every record a member shipped.
  A Plane now names the members of a task it declared on either side (BUG-0425).
- **The verification bundle is served under `keys.read` on the resource asked for.**
  The route's contract named `host` as its only target, so a caller needed `keys.read` on the Host beside the one on its Plane, zone or ledger, over REST and gRPC, and a Plane-scoped grant was refused `forbidden` for its own Plane.
  The target is now the Host or a Plane, zone or ledger, as the audit and stream routes', and `contracts/endpoints.csv` says so (BUG-0391).
- **The backup routes' contract lists `storage_backend_unsupported`.**
  On `postgresql-s3` the four backup routes answer `409` with that code, which `contracts/openapi/host.json` listed for none of them; each now lists it (BUG-0384).
- **A public grant limited to a resource type says nothing about the zones it does not reach.**
  The first stage of a lookup by name ignored a grant's type: with `catalog.read` on `plane/control/*` typed `plane`, `ledgers list --zone` answered an anonymous caller `200` and an empty list for a zone that exists and `401` for one that does not.
  The first stage now reads the type as the grant itself does, so both are refused alike (BUG-0392).
- **A trail whose creation stopped before its `META.cbor` is removed at the next start.**
  A Host killed between a trail's directory and its `META.cbor` left a directory that `audit verify` failed and that refused the offline identity reset until a record was written to it.
  A start now removes a trail directory that holds nothing, or only a temporary file; one holding anything else is still reported (BUG-0356).
- **`scripts/cli-tour.sh` runs on the current release.**
  It defaulted to the `0.1.26` image, which refuses the tour's configuration, and the workspace's remote was pinned to no Host identity, which `checkout` refuses.
  It now defaults to `0.1.39` and pins the remote to the identity the Host's operator reads with `host identity show` (BUG-0332).
- **The chart refuses on `postgresql-s3` what the Control Plane refuses at start.**
  It rendered a bucket reached by `http://` outside `developmentMode`, an `s3.encryption` other than `managed`, `kms:<key>` or, under `developmentMode`, `none`, no secret store for `passwordRef` and `secretRef`, and keys in the `development` custody, the default under the `development` profile; the Pod then failed at every start.
  `helm template` now refuses each, naming the value, read as the server reads it, the environment over `extraConfig` over the values; `values.yaml` states the secret store and the custody the backend needs (BUG-0385).
- **The chart takes the Control Plane's backend from one value.**
  A `storage.backend` in `controlPlane.extraConfig`, or `PERMGUARD_STORAGE_BACKEND` in `controlPlane.extraEnv`, ran the server on another backend than `controlPlane.storage.backend`, which the replica guard, the volume and the `identity` init container follow: `postgresql-s3` there and `files` in either rendered three replicas, each with its own catalog on its own `emptyDir`.
  A backend stated there that differs from `controlPlane.storage.backend` is now refused (BUG-0386).
- **A stream's garbage collection deletes everything due at each pass.**
  One pass deleted at most 1024 batch files of a stream, once an hour, while a member shipping continuously makes one batch a decision: at one decision a second about 2,600 acknowledged batch files stayed behind every hour, on the member and, past the retention, on the coordinator.
  A pass now goes on in steps of at most 1024 batch files, each under the stream's lock alone and each its own `host.stream.pruned` record, until a step deletes fewer (BUG-0412).
- **A decision or event page with a proof costs what the page holds.**
  Each batch a proof page covered listed and sorted every batch file of its run, so a page slowed as the run grew and `decisions export -o json` took the square of the run's batches: 21.9 s for 6,005 single-record batches.
  A page now reads the batch names of each run once, and keeps only those covering its records (BUG-0413).
- **A mirror task signed one session mirrors.**
  The member kept a watch open on every `policy.mirror` task it followed, so on a task signed `max_concurrency: 1` the watch held the only session and the coordinator refused each round's session `task_busy`: a fresh data plane never mirrored, and one that mirrored once, after a coordinator restart, kept deciding on that mirror while its policies changed.
  A task signed fewer than two sessions is no longer watched, its rounds alone keep it current at `mirrors.interval`, and the skip is logged once at DEBUG (`sync.watch_skipped`) (BUG-0434).
- **A mirror keeps each task's messages within its signed rate.**
  Mirror rounds spent messages at `mirrors.interval` whatever the task's signed `max_rate_per_minute`, so the coordinator refused them `rate_limited`: at 1 a minute no round completed, at 5 more than half failed.
  Every message of a mirror task, its sessions together, now takes a token of a bucket filled at that rate, as the shipper does for `decisions.ship`, and a `rate_limited` answer holds the task's next message for a second (BUG-0435).
- **A round the coordinator refused is not reported as a coordinator that did not answer.**
  A listing refused with a coordinator's code, `task_busy` or `rate_limited`, was logged `sync.server_unreachable` and counted among the coordinators that did not answer.
  It is now logged `sync.server_refused` with its code, counted apart in `sync.round` (`refused`), named in the `sync` service's backoff reason, and the plane's readiness says the coordinator refused the round.
  The coordinator, which logged nothing of a message it refused over the task's rate, now logs each at WARN (`host.task_message_refused`) (BUG-0434, BUG-0435).
- **A coordinator's own outage no longer makes its members dormant.**
  Dormancy counted the time since the coordinator last issued a lease, its own downtime included, so a coordinator down longer than a membership's `dormant_after_seconds` suspended the membership at its first pass after the start, and refused the lease of a member that had dialed it throughout: the member stopped mirroring until an operator resumed it.
  The outage that preceded the start, from the clock's high-water mark the previous process left to the start, is no longer counted as silence: back from it, a member has its threshold again, and one that never opens a session is suspended a threshold of running time later.
  A member whose `policy.mirror` membership is suspended no longer logs that it serves nothing while it serves the mirrors it holds (`sync.no_task`) (BUG-0438).
- **A member restarted behind a cut path is not taken for a clone.**
  When the path to the coordinator died without a close, the coordinator kept the member's sessions until its keep-alive dropped the connection, about 40 s, and a member restarted in that window, on another endpoint, met them: the clone alarm suspended every membership until an operator resumed each.
  The coordinator now refuses such a lease `task_busy`, which the member retries, for as long as its listener can take to drop a connection gone without a close (the 30 s keep-alive interval plus `limits.header_timeout`), and logs `host.membership.clone_suspected` once; an incarnation still meeting a live session after that is a clone, alarmed and suspended as before (BUG-0411).
- **A coordinator endpoint where another Host answers is named as such.**
  An entry of `host.coordinator_endpoints` reaching another Host, which refused the session, was reported as the coordinator refusing it, and the round as a coordinator that did not answer, though the coordinator never saw the attempt.
  A refusal, or another Host's identity, before the endpoint proved the coordinator's identity is now said as that endpoint's: "the endpoint `<endpoint>` did not prove the coordinator's identity, and a session moves to the next endpoint only when one cannot connect".
  The session still does not pass over such an endpoint, as decided for the endpoint list: the entry is to be corrected or removed (BUG-0436).
- **A push whose head statement cannot be cached is answered as the push it was.**
  A Control Plane that could not write a ref's statement cache, `signatures/`, moved the ref and answered the push `500 notp_failed`, `apply` exiting `70` for a change that landed, and failed every read signing a new statement the same way, so `verify`, `pull` and member mirrors stopped following the ledger while the plane reported ready.
  The statement signed for the push or the read is now answered whether or not the cache takes it, and each failed write is logged at ERROR (`control.statement_uncached`).
  A second push before the cache can be written leaves the ref's reads refused, since a statement is signed again only one push past the one signed last: the plane's readiness now names such a ref on its `ledgers` requirement, and a push once the cache can be written ends it (BUG-0447).
- **A member's lease no longer spoils a backup taken under the barrier.**
  A member Host rewrote its task lease, `host/members/leases/<membership>/<task>.cose`, at every session its mirror rounds opened, backup barrier or not, so a snapshot of an idle member taken inside the barrier verified only crash-consistent (`backup verify` exit `2`).
  A lease granted while the barrier holds is now kept in memory, read from there, and written once the barrier lowers, as the key rings' maintenance waits (BUG-0475).
- **A re-home stopped before its objects landed is resumed by the same import.**
  A server stopped during `ledgers import --mode re-home` or `zones import --mode re-home` left a ledger created, `active`, with none of the imported history, and running the import again was refused `name_taken`, since each run of the CLI names a new request id and only the same id resumed it.
  An import of the same archive now resumes a ledger its re-home created and did not fill, one whose provenance names this archive and its source ledger and whose imported heads are not all kept as roots, and logs it at WARN (`zone.import_resumed`); a ledger the import filled, or one it did not create, keeps the name taken (BUG-0390).
- **A `shared-bounded` member no longer refuses decisions while it imports the history it vouches for.**
  A member kept the coordinator's new checkpoint, and the instant it verified it, before importing the batches the checkpoint names, so every decision taken during the import read a checkpoint ahead of the history and was refused `history_stale` ("names an origin's run through … and this Host holds it through …") with a staleness of seconds; under steady traffic from another member a quarter to a half of the decisions were refused.
  The checkpoint is now kept once every run it names is held through it, a run a gap holds back aside; until then the one kept before stands, the history it names held, and ages as the staleness gauge reports (BUG-0404).
- **A zone renamed onto a deleted zone's name no longer lets a stale revision change its ledgers.**
  A ledger deleted under `<zone>/<ledger>` left its revision marked on that path, but a zone renamed onto the zone's name kept its own ledgers' revisions, so a change carrying the revision read from the deleted ledger, addressed by the names, archived, renamed or deleted the renamed zone's ledger of the same name.
  A zone's rename now raises each of its ledgers above the revision any ledger reached under its new path, as a ledger created there starts, on the file and PostgreSQL catalogs; such a change is `revision_conflict` (BUG-0146).
- **A member that starts importing a run the coordinator pruned whole decides on it.**
  A run started past its beginning, where the coordinator's checkpoint says the rest chains from, holds no batch until the origin ships again, and the consumer listed a run's resource only from a batch or an anchor, so `shared-bounded` read the run as held through 0 and refused every decision `history_stale` until the origin shipped another batch.
  The runs of a ledger now list such a run, held through the sequence before its start (BUG-0128).
- **A member whose coordinator answers as another Host says it on its health.**
  After a coordinator's identity reset, a member's sync logged `host.membership.coordinator_changed` at WARN, but its health stayed `serving` while the membership shipped nothing, until the operator ended it.
  A live membership with a `decisions.ship` or `events.ship` task whose coordinator answered the last sync as another Host, or under a key no pin names, is now named on `degraded: evidence_shipping` with its tasks and the way out, `permguard host members revoke plan` and `revoke run`; it is restored once the coordinator answers again or the membership is ended (BUG-0164).
- **`task lab:where` prints only addresses that answer.**
  It printed Grafana, Prometheus and Loki whether or not the observability profile ran, so a lab without it named addresses that refused every connection; each is now printed only while its service runs, by `task lab:where` and `make lab-where` alike (BUG-0032).
- **A join refused on the Hosts' trust says so on every retry.**
  When the coordinator refuses the member's client certificate after the TLS 1.3 handshake, the member can see only a request cancelled by the connection closing beneath it; that `host.join_retry` logged an empty `hint`, and now names the coordinator's `admin.tls.client_ca` as the broken-pipe one does (BUG-0337).
- **The Compose lab's host command line gets its token.**
  The README's command line named the planes' server name only, so the Authority Plane, reached on the host's loopback, was checked against `127.0.0.1` and refused the handshake; it now passes `--authority-tls-server-name control-plane`, and `task lab:where` and `make lab-where` alike print that flag beside the Authority Plane's address (BUG-0341).
- **A volume a startup check creates is its owner's alone, and `volume verify` says when it is not.**
  The Control Plane's decision store is opened before the volume is claimed, and on a fresh volume it created the volume itself with the standard library: on Windows every directory and file below took the access list of the folder it was made in, `Users` included, and on Unix its directories took the process's umask, so the start's own hardening reported them as `storage_mode`, and refused them from `production`.
  The storage library now creates every directory owner-only on both systems, on Windows by an access list the outermost one it creates holds alone and everything below it inherits, and the decision store creates its directories through it.
  `volume verify` also walks the volume as the start's hardening does and reports an entry others can reach, a link or a foreign file kind as a finding, without judging who owns it, as it may be run by another user than the server's (BUG-0324).
- **An export's `until` is a bound this server sealed for that read, or it is refused.**
  The `high_watermark` a decision or event read answered was a frontier any client could write or take from another ledger, and a read echoing it as `until` trusted it as given: a bound another ledger's export captured could leave `more` true for ever.
  It is now `w1.<payload>.<mac>`, sealed with the read's cursor key and bound to its API, resource and filter set; an `until` without that shape is `invalid_argument`, and one this server did not seal for exactly this read is `forged`, over REST and gRPC alike (BUG-0490).
- **A Dogwood partition reports its validator's warnings, as a Cedar partition does.**
  A Dogwood partition is validated by Cedar's strict validator over its lowered set, and its errors were shown while its warnings were dropped: a policy that can never apply, or a string holding a right-to-left override, validated with no warning, and `regulated` served it.
  The warning check is now asked of every artifact a partition carries, by `permguard validate`, push acceptance and load alike; a Dogwood partition's Cedar warnings carry the codes a Cedar partition reports, such as `cedar.impossible_policy`, each naming its policy, a dialect's carry `dogwood.provider`, `dogwood.temporal` or `dogwood.warning`, and `regulated` refuses them (BUG-0381).
- **A Host running both Planes ships to its coordinator what it recorded before a membership covered it, or while one was re-joined.**
  The records its local task's run held when a membership first covered the stream, and those a membership that ended never had acknowledged, stayed on the Host: carried on a data-only member, they were not on a Host running both Planes, whose own Control Plane would have read each one twice, so its coordinator never received them while health said nothing.
  They are now carried as on a data-only member, and each copy names where it was first written in a new `carried_from` member of the record's stream (`stream.carried_from`, `stream.producer.carried_from` for events), its ids and body unchanged; the decision and event views of a Control Plane read a copy only where they do not hold the original, so the coordinator reads the copy, the Host's own Control Plane the original, and a read of one run still returns every record of it.
  A run that is still not shipped, stated at WARN as before, now also makes the Host `degraded: evidence_shipping`, naming the stream, the run and its record count (BUG-0115, BUG-0398).
- **Decision shipping survives either side rotating its Host identity.**
  A rotation has the next key maintenance issue each ring's binding again, for the same set and epoch, under the new identity, while the other side's pin still held the old binding: after a member rotated, every batch it shipped was answered `unverifiable` and its subscription stayed paused, and a coordinator that rotated never revised its memberships for its rings bound again.
  The member's re-pin pass, which each shipping round runs first, now also asks for a pinned set that was bound again, and the coordinator takes the new binding in place, with no retiring set and no cutover; the coordinator's own pass revises its memberships for its rings bound again, as it does for a new epoch (BUG-0442).
- **A coordinator that restarted is not announced as restored at every pass.**
  A run acknowledged whole under an earlier coordinator incarnation was named for a probe even when none of its batches was left to probe it with, so nothing was ever sent, the incarnation it was acknowledged under never moved, and the member logged `host.stream.coordinator_restored` every minute for as long as it ran.
  Only a run with a batch left to probe is named now, the finding of another incarnation is logged at DEBUG (`host.stream.coordinator_probed`), since a restart answers under a new one too, and `host.stream.coordinator_restored` stays at WARN where a coordinator answers below what it had acknowledged (BUG-0476).
- **An idle member resends to a restored coordinator on the next pass.**
  Once a probe finds the coordinator answering under another incarnation, the ship sessions the task kept from earlier rounds, opened under the one before, are dropped, so the round ships on a session of the new one rather than waiting for the old one to fail (BUG-0186).
- **A subscription a member stops itself is said so.**
  A subscription stopped `unshippable`, its batch over the task's signed bound, logged nothing, and `host status` named every held stream as "shipping refused by the coordinator", although no coordinator refused anything.
  The stop is logged `host.stream.subscription_stopped` at ERROR with the membership, task, stream, the batch's size and records and the task's bounds; `degraded: evidence_shipping` now reads "streams not shipped", and an `unshippable` entry says this member stopped it (BUG-0441).
- **A ship task too small to carry one batch is refused before it is signed.**
  An invitation, a join and an approval took a `decisions.ship` or `events.ship` task with `max_body_bytes: 512`, and the membership turned `active` and never shipped a decision.
  They now refuse a ship task below 372237 bytes `400 invalid_argument`, naming the task, the value and the floor: the largest ring statement a batch travels with, 4096 bytes for its envelope, signature and framing, and one record at its stream's 256 KiB bound, base64url.
  The approval checks the tasks as requested as well as a narrowing, and `control replace` checks its invitation as a join does; a manifest already signed is not checked again, and the `unshippable` stop stays the backstop (BUG-0441).
- **A member re-pins a moved ring and cuts over an activated key before it ships.**
  Shipping runs about 200 ms after a decision is recorded, while the re-pin of a published `data.attest` key and the cutover to an activated one waited for the membership pass, once a minute: each rotation answered shipments `unverifiable`, paused the subscription and turned the Host `degraded: evidence_shipping` until that pass.
  Every shipping round now re-pins a ring the coordinator pins at an older epoch and sends a cutover that is due before it ships, as the pass did before continuous shipping; nothing is sent when nothing moved (BUG-0409).
- **A member's batches stay within the task's signed `max_batch_records`.**
  The coordinator signs `max_batch_records` into each ship task, "the most records a batch carries", and the member sealed batches to the stream's own bound of 1000 records instead, so a burst under `max_batch_records: 2` shipped as one batch of 11.
  The member now seals the batches it ships under a task to that task's bound, a batch already sealed for a wider one stops the subscription `unshippable` as one over its `max_body_bytes` does, and the coordinator refuses a batch over the bound `batch_rejected`, keeping nothing of it (`host.stream.batch_over_bound` at WARN).
  A stream shipped under two tasks is sealed for the one that asks first, so tasks sharing a stream should sign the same bound (BUG-0399).
- **A damaged mirror object is fetched again from the coordinator.**
  An object of the mirror whose bytes no longer match its digest kept the ledger refused `ledger_damaged` for good: the pull negotiated from what the checkpoint named, counted the object as held and never asked for it.
  The pull now removes it, negotiates again with nothing claimed as held, and fetches what is missing, once per object, and fetches an object gone from the store the same way; a coordinator that moved meanwhile leaves it to the next round, and an object still damaged or missing stops the pull.
  While a mirror present on the volume cannot be read for serving, the plane's degraded reason names it as refused `ledger_damaged`, instead of counting it among the ledgers that serve what they last verified (BUG-0431).
- **An offline command given a `postgresql-s3` server configuration never acts on the volume it is also given.**
  `host holds add|release|list|verify` and `host identity reset plan|run` with `--volume` and a `--server-config` naming `postgresql-s3` acted on the directory, where that server never looks, and reported success.
  They now answer `storage_backend_unsupported` and leave the volume as it was; `host identity provision` and `host grants bootstrap` act on the database, as they did without `--volume` (BUG-0347).
- **A catalog change the storage refuses below its floor or past its quota is answered as not made, and stops no later change.**
  The storage gate refuses such a write before writing anything, and the catalog took the refusal for a write that may have landed: answered `500 mutation_unrecorded`, its intent left open, and every later catalog change refused until a restart, while `/readyz` answered 200.
  It is now answered `503 unavailable`, "nothing was changed", closed as failed, and the next change is served once the space returns; a deletion refused at its index takes its tombstone back, so no member is told a live ledger was deleted (BUG-0345).
- **An event submission after a carried run is answered, and a wedged ledger no longer stops every decision.**
  When the stream engine carried a ledger's event run into a fenced run (`host.stream.run_carried`), the carried copies took ordinals no submission was handed, and the next submission to that ledger waited for their turn for ever: `408` after 30 s, its blocking permit held, and after 64 of them every decision on every ledger answered `load_at_capacity` and the process no longer stopped on SIGTERM.
  On an all-in-one this followed its first events with the default configuration.
  The ledger now names those ordinals to its sequencer, which passes over them, and the next submission is answered at once (BUG-0407).
  No submission waits for its turn longer than `limits.request_timeout`: past it the occurrence, already durable, is refused `history_unorderable`, its history marked for replay, and a retry answers it; `temporal.turn_abandoned` is logged at WARN.
- **A task limit or lease bound above 2^63 - 1 is refused, and stops no later mutation.**
  A value from `9223372036854775808` up to the `uint64` maximum passed validation and failed only when the record was signed, after its mutation intent was opened: the invitation or approval answered `mutation_unrecorded`, and every later Host and catalog mutation was refused until a restart.
  Each task limit and lease bound is now refused above `9223372036854775807`, `invalid_argument` naming it, before anything is journaled; `host.json` and `host.proto` state that maximum (BUG-0361).
- **A member mirrors a change of any size over its `policy.mirror` task.**
  A fetch answer over the 448 KiB a task message carries was refused by the coordinator (`host.membership.task_answer_oversized`) at every round, so a change of about 2000 policies never reached a member, and a ledger whose first commit was that large stayed `ledger_empty` there.
  The coordinator now answers a fetch over the task within the task's bound, the longest prefix of the objects asked, and the member asks the rest again; an object that alone is larger than one answer is refused naming its size (BUG-0443).
- **A member follows every ledger of a task, however many it covers.**
  A `policy.mirror` listing is answered in pages, each within the task message bound and at most 4096 ledgers, and the member asks the next page after the last ledger it was given (a new optional `after` in the listing request); the ledgers it mirrors are named to the coordinator in parts a request carries.
  A zone of about 2200 ledgers with long names no longer freezes every ledger of the task (BUG-0446), and a ledger past the first 4096 of a coordinator, a zone created later included, is now mirrored and served, by a member and by an all-in-one (BUG-0448).
  A coordinator that predates paging refuses the next page: the round logs `sync.listing_incomplete` at WARN, is reported `partial`, and the coordinator is named degraded on a plane that serves.
- **A member names on `host status` the ledgers a round left behind.**
  A coordinator that answered while some of its ledgers failed to mirror was reported satisfied, `degraded: []`; a plane that serves now names it degraded with how many failed, until a round mirrors them all.
- **A catalog change on PostgreSQL costs one count, not a read per zone.**
  After every change the holdings gauges listed the ledgers of every zone, one database unit of work per zone: at 150 zones a zone create took 13 s.
  The catalog now counts its zones and ledgers in one query (BUG-0484).
- **A member stops serving a ledger its restored coordinator no longer holds, and follows it again through the membership's re-anchor.**
  After a `dr` restore of the coordinator to an older snapshot, a member mirror that held a later commit refused every head the coordinator signed (`rollback`, `equivocation`) while it went on deciding on the lost commit, reported ready and not degraded.
  A mirror whose coordinator presents a history it does not continue is now marked diverged: its decisions are refused with `ledger_diverged` (unavailable), its coordinator is named degraded (or awaited) on `/health` and `host status` with the refusal, the mirror reports `diverged` in its progress, and the round logs `sync.mirror_diverged` at ERROR.
  The coordinator's first revision of the membership after the restore (`host members fence`, as for BUG-0199) re-anchors it: the mirror takes the head the coordinator signs now in place of its checkpoint, logs `sync.mirror_reanchored` at WARN when the head changes, and serves again (BUG-0445).
- **A ref store changed behind the Control Plane is not signed, and a head that does not descend from the one held is refused.**
  One write to the ledger's refs (a PostgreSQL row, an S3 object) could move a ledger back to an old commit at a new counter, and the Control Plane signed it as the next head that every client and member accepted.
  The Control Plane now signs a ref state only when it continues the last statement it signed (the same state, or one counter more whose previous state is the signed one and whose head descends from the signed head); otherwise it refuses with an internal error and logs `control.ref_unsigned` at ERROR.
  A pull, on a workspace and on a member mirror, refuses a newer head whose closure does not hold the head held, as `not a descendant` (BUG-0481).
- **A Cedar policy chains at most 128 operators along one path, refused where it is pushed.**
  `a || b || c …` nests one node per operator without a bracket, which the nesting bound did not count: a chain of tens of thousands of terms aborted the server that accepted the push, and again after every restart, and a chain of a thousand made every decision of its ledger indeterminate on the Data Plane while `permguard test` passed it.
  `validate`, `test`, the push and the load now refuse a policy whose `||`, `&&`, `+`, `-` and `*` chain past 128 along one path, naming the bound; what they accept evaluates the same on every thread.
  A long list of alternatives is a set: `[User::"a", User::"b"].contains(principal)`.
- **A Rego chain of rules through computed names is measured across packages.**
  Rules of two packages reading each other by a computed name (`data.pb[k]` in one, `data.pa[k]` in the other) passed `validate` and the push, and their first decision aborted the server.
  Every rule of such a cycle now counts toward the chain of at most 64 rules, whichever packages hold them.
- **`permguard test` refuses a padded profile as the plane does.**
  A profile with whitespace around it (`"gateway "`) was looked up and answered `profile_unknown` offline, while the Data Plane refuses it with `invalid_argument`; `test` now refuses it with `invalid_argument` too, whether the case or the request names it.
- **An allow list that names no peer is refused at start.**
  `admin.allow`, `public.tls.allow` and a plane listener's `tls.allow` written as `[]`, or with an entry that is empty or only whitespace (`- ""`), reached the listener as no list, which answers every certificate the client CA signed.
  The start is now refused naming the key and the entry (`dataPlane.public.http.tls.allow[0]`), and an allow setting in the environment made only of blank lines is refused the same way.
- **A plane's TLS block reads `min_version: 1.3` unquoted, as `public.tls` does.**
  YAML reads an unquoted `1.3` as a number, which a plane section refused with `data did not match any variant of untagged enum EndpointSection`; it is now read as the version, and what is wrong inside a plane endpoint is said by key (`unknown field`, `tls.min_version is a TLS version`).
- **`host.peers` and `host.coordinator_endpoints` refuse a value holding a space or a line break.**
  The file layer carries them as lines of words, so a `host_id` or an endpoint holding a space or a newline became one more endpoint, coordinator or pin than the file has; the start is now refused naming the key (`host.coordinator_endpoints[0].endpoints[0]`).
- **The configuration layers are merged setting by setting before anything is read.**
  A TLS block split across the file and the environment (the certificate in one, the key in the other) was refused as half a pair; the layers are now merged first, the later layer winning each setting it states, and the block is read once.
  A file value that the environment or the command line overrides is no longer parsed, so a stale value under an override no longer stops the start.
- **A plane's own startup refusals name a file value by its key.**
  A refusal from a plane's startup check, for example of its TLS settings, named only the environment variable even when the configuration file set the value; it now names the file and the key the operator wrote, as the other refusals do.
- **A revocation list the client authority did not sign is refused.**
  A list from another authority (another environment's, a rotated authority's, or one with the same name) was loaded, logged as a successful reload, and then refused every client certificate at the handshake.
  It is now refused at start naming the file, and a reload keeps the material in use and logs `transport.tls_reload_failed`; the peer client checks the list it is given the same way.
- **An oversized request is answered `body_too_large` over both transports.**
  Over gRPC a body past `limits.body_bytes` broke off inside the service and was answered `UNKNOWN` `length limit exceeded` (the CLI said `internal`, exit 70); it is now answered `INVALID_ARGUMENT` with class `validation` and code `body_too_large`, naming the bound.
  Over HTTP a body declared past the bound was refused before it was read and the connection closed with the body still arriving, so a client still sending saw a reset connection (`transport_failed`, exit 69); a body up to 4 MiB is now read off and discarded, for at most 5 seconds, before the refusal is sent.
- **A `limits.header_bytes` below 8k is refused at start.**
  hyper's HTTP/1 server cannot bound a request head below 8 KiB and panicked on every connection, so every plane listener served nothing while the process logged `listening`; the start is now refused naming the setting and the minimum.
- **The Control Plane's catalog routes hold `limits.body_bytes`.**
  The plane's surface raises its body ceiling to what a NOTP batch needs (`notp.max_batch_bytes` plus 64 KiB), and the catalog routes read bodies up to that ceiling; a zone or ledger body past `limits.body_bytes` is now refused `413 body_too_large` naming it.
  An import carries a ledger archive and keeps the plane's protocol ceiling, as NOTP, decisions and events do.
- **A connection that sends nothing is closed after `limits.header_timeout`.**
  Before the first request the server reads the protocol preface with no timer of its own, so a socket that sent nothing held its connection slot for good, and a few hundred of them from two addresses filled the pool and took the readiness probe and the token endpoint with it.
  Every surface now closes a connection that sends no byte within `limits.header_timeout` (10 seconds by default) of its handshake.
- **An offline run refuses a plan receipt of another Host identity.**
  Only the Host API compared a receipt's Host identity with its own, so a second `host identity reset plan` made before a reset reset, offline, the identity provisioned in its place (same epoch, same memberships); `reset run`, `restore run` and `migrate run` now refuse it as the Host API does, `plan_unknown`, "the receipt names another Host identity than this one: plan again".
- **An offline reset and a `clone` restore retire every key ring the volume holds.**
  They retired only the rings their configuration enabled: `authority.tokens` never, so the reset Host or the clone kept signing tokens with the old Host's key and accepted every token issued before; and a reset completed without `--server-config` left `control.attest` and `data.attest` signing under the new identity.
  Every ring the volume holds is now retired, each starting from a new key at the next start, and every access token issued before the reset is refused from then on; the reset's report lists the rings retired and says so.
  A ring that does not open under the default custody makes the completion say to pass `--server-config`.
- **A key made offline for `admin` is recorded in the audit trail.**
  `permguard authority admin-key` leaves a mark for the next start to record, but the registry declared no fact for that record, so it was refused and dropped in silence after the mark was removed.
  The record now carries the key's identifier as `access_key_id`, the mark stays until the record is written, and a record that cannot be written is logged as `authority.admin_key.offline_unrecorded` and tried again at the next start.
- **`restore run` is refused after a start under the claim its plan proved.**
  `restore plan` refuses a volume a start or an offline open already recorded a boot on under the current claim, but `run` did not check it again: a server started after the plan, under the same claim, was restored over, and the marker named the snapshot's boot as the previous incarnation.
  The plan now binds the boot its own open recorded, and `run` refuses with "a start or an offline open recorded a boot on the volume … since the plan: raise it again with `volume claim` and plan again"; a refused run leaves that boot in place, so it can run again under the same plan.
- **A crash during a key rotation no longer leaves a ring binding twice in every bundle.**
  A server stopped after a new epoch's binding was journaled and before `binding.cose` was rewritten opened on the binding before, and issued the new epoch's again: in the same second the two are the same bytes, so `host keys bundle export` carried one item twice and `backup verify` and `ledgers import` refused every bundle of that Host, "an item appears twice".
  A ring now holds the binding kept for its journal's last `bound` entry, the view counting only where none is kept, and a bundle carries a binding journaled twice once, which makes a Host it already happened to verify again.
- **A `dr` restore refuses every access token the Host lost issued.**
  Tokens are verified by their signature and status list, so a token issued after the snapshot kept working on the restored Host, whose Authority neither listed nor could revoke it, and a token revoked after the snapshot was accepted again.
  `restore run --mode dr` now revokes every published key of `authority.tokens`, the prepublished one included, which the Host lost may have activated; a new key signs from the next start, the report lists the keys revoked, and clients obtain new tokens with their access keys.
- **`admin` always keeps an access key that never expires.**
  `authority keys delete` counted a key made with `--expires` as `admin`'s live key, so `admin` could be left with only that one and, once it expired, locked out until an offline `admin-key`.
  The delete is now refused unless `admin` keeps another live key with no expiry, "make another without `--expires` first".
- **A prepared backup no longer holds a credential's cut-off.**
  `host backup prepare` holds every mutation for up to ten minutes, so revoking a token (a bearer's own included), deleting an access key, suspending or deleting an account and `scopes set --revoke-tokens` were refused `unavailable`, while the same key kept obtaining tokens.
  Those operations now pass the barrier; one that does makes `host backup finalize` refuse the backup, `conflict`, and abort it, since its snapshot may not hold the cut-off: prepare it again.
- **A waiting tail read stops at a token revoked or an account suspended meanwhile.**
  A decision or event read with `wait_ms` (`decisions tail --follow`, `events tail --follow`) authorized its scopes again at every reading but not the token, so it still delivered the next record after its token was revoked or its account suspended, while a plain read was already refused.
  Every evidence read now reads the token's standing in its status list again at each reading, and a token ended since it was verified is answered `401`, "the access token is not valid".
- **Waiting tail reads keep within the Control Plane's request bounds.**
  The reads waiting for their next record could number 256 per stream, the whole default `limits.concurrent_requests`, so 256 held tails refused every other request of the Control Plane, catalog changes and pushes included, `overloaded`; and a wait ran to 25 s whatever `limits.request_timeout` said, so under a timeout of 10 s a caught-up tail was answered `408` and `tail --follow` ended.
  Decisions and events now each let at most a quarter of `limits.concurrent_requests` wait, past which a read is answered at once with what it holds, and a wait ends 5 s before `limits.request_timeout`, at most 25 s; the discovery documents announce that bound as `max_wait_ms`.
- **A token of a key rotated in is not refused while a remote Plane fetches the key.**
  After the active `authority.tokens` key was revoked, a Control Plane or Data Plane in another process answered the first token of the new key `401`, "the access token is not valid", and the key fetch it triggered was bounded to once a minute for the whole Host, so one token naming an unknown key held every new token refused for up to a minute.
  Such a token is now not judged until the key set fetched for it is held: the request waits up to two seconds, then `503` with `Retry-After`, never `401`; the fetch is bounded once a minute per key, and a key missing from the set fetched since is refused `401` as before.
- **An Authority Plane listener with a client CA stays readable by the Planes that verify its tokens.**
  A Host verifying the tokens in another process fetches the key set and the status lists with no certificate and no token, so a listener with a client CA refused it: under `client_auth: required` at the handshake, under `optional` with `401`; that Host then refused every token, or kept honouring a revoked one until its held list expired.
  Under `optional` the key set and the status lists (`/authority/v1/keys`, `/authority/v1/status-lists`, and `GetKeys`, `ListStatusLists` and `GetStatusList` over gRPC) are now open to a caller with neither, like the discovery documents, and every other route still asks for a certificate or a token; an Authority Plane listener that requires a client certificate is refused at start, naming its `client_auth`.
- **An import's `request_id` names one import across the zones, and a plain change's id is never taken for a re-home.**
  An archive kept under one `request_id` in one zone did not stop the same id from keeping a second archive, or re-homing a ledger, in another zone.
  A re-home journalled each ledger under `{id}#{index}`, an id a plain catalog change can name, so a ledger created with the id `cc#0` made an archive import under `cc` fail `409 request_id_reused`, saying it had "already re-homed" a ledger, and refused a re-home under `cc` `request_id_reused` too.
  An import now asks every zone's archives before it keeps an archive or creates a ledger, and is answered `409 request_id_reused` when another zone keeps one under its id, without that archive named.
  A re-home journals each ledger under a key no `request_id` can be, so `cc` and `cc#0` are two requests, and a re-home an earlier release journalled is still answered to its retry inside the replay window (BUG-0187, BUG-0349).
- **A hold lifted together with its index line no longer passes every check.**
  The holds' index, `host/holds/INDEX.json`, sits beside the holds unsigned, so whoever could write a stopped volume could remove a hold, or move its expiry into the past, and rewrite the index to match: `host holds list`, `host holds verify` and `audit verify` exited `0` and the garbage collection swept the ledger, while the security trail still held the hold's `host.hold.added` record and no `host.hold.released`.
  The holds are now also read against the security trail: a hold it records added and not released that is not held, or that is held with another resource, deadline or content than its add recorded, makes `list` refuse naming it, exit `65`, `verify` report it, exit `2` (`holds_unverified`), and the garbage collection sweep nothing (`holds_unreadable`).
  A `host.hold.added` record now also carries the hold's `expires_at` or `review_at` and the SHA-256 `digest` of the hold as written, never its owner or reason; a hold whose add an earlier release recorded is checked for its presence and its resource (BUG-0365).

### Security

- **Since 0.1.35, Rego partition schemas read `.` as ECMA-262, and some answers changed.**
  Release 0.1.35 moved to `jsonschema` 0.61 and said nothing of it: in a `pattern`, `patternProperties` or `propertyNames`, `.` no longer matches a line terminator, `\n`, `\r`, U+2028 or U+2029, even under `(?s)`, and an inline flag such as `(?i)` ends with its group.
  A deny-list such as `not: {pattern: "(?si)drop.*table"}` admits `DROP\nTABLE` since 0.1.35, so a request it refused before can be permitted, and `^.{1,64}$` refuses a value ending in `\r` that it admitted.
  Look in the `*.regoschema` files for `.` and inline flags in patterns: write `[\s\S]` where any character is meant, and a flag before the group it governs.
  Rolling back to 0.1.34 or earlier restores the old reading in silence (BUG-0397).

## [0.1.39] - 2026-12-10

### Added

- **The Control Plane presents its Host and its signing ring: `GET /control-plane/v1/ring-statement`, `GitLikeStore/GetRingStatement`.**
  Open as the key ring is, both answer the Host's presentation and the statement of its `control.attest` ring, the same canonical CBOR on both transports, never cached; `503 identity_unavailable` when no Host identity presents it.
  A Server presents its Host whether or not its Host API has a listener: the Docker image's configuration, which names no `admin` address, answers it too.
  A client that pins the Host identity's first fingerprint verifies the key ring through them before it trusts a head statement, following an identity rotation through its chain and a ring rotation through its binding.
- **A member holds one `control` coordinator.**
  `policy.mirror`, `decisions.ship`, `events.ship`, `events.import` and `zone.secrets` are tasks of the `control` kind: a member's live `control` memberships name one coordinator and grant no task type twice over overlapping selectors.
  A join that would break this is refused `membership_conflict` before the enrollment is sent, and a Host running a Control Plane joins no remote `control` coordinator.
- **`permguard host members control replace` moves a member to another coordinator, and `control release` ends its `control` memberships.**
  A replace checks the new invitation as a join would (`--invitation`, `--pin-fingerprint`), ships until every stream is acknowledged, revokes the coordinator in force, then joins the new one; one that cannot drain within `--drain-timeout` is refused `control_not_drained` and changes nothing, unless `--abandon-unshipped` is given, which keeps the records in the trail and audits their count.
  Both take `--reason`, run over REST and gRPC under `membership.admin`, and a release ends a membership whose coordinator does not acknowledge as `orphaned`.
- **One Authority Plane per `control` relationship.**
  Every invitation carries the coordinator's issuer and audience; a `control` membership whose member trusts another is refused `authority_mismatch` at join, enrollment and approval, and a difference found later reports `degraded: authority_mismatch` on both Hosts without stopping any task.
- **A member reports where it is reached.**
  It sends its Host API and telemetry URLs at enrollment and at every fetch, as its own discovery publishes them: the advertised URL, else the bound address, and none for a wildcard bind; the coordinator keeps them in memory, labelled member-reported, and never dials them.
  The membership view gains `kind`, `control_state`, `coordinator_address`, `authority`, `authority_mismatch` and `member_endpoints`.
- **Documentation: Refusals & SIEM, under the Authority Plane.**
  How to send `authority.token_refused` and `authz.token_refused` to a SIEM from JSON logs on standard output, their fields, and the alerts worth raising; the Authority Plane's questions now say that people's second factor comes from the organization's identity provider and that a copied certificate-bound token is refused.
- **Discovery names the membership kinds.**
  Each plane document carries `memberships`, the kinds the plane takes part in as member and as coordinator, and the process document carries `local_memberships` for the planes enabled in it.

### Changed

- **A member enrolled before with several `control` coordinators follows one of them.**
  The coordinator in force is the Host's own Control Plane, else that of the live `control` membership with the lowest id; the others are ignored, taking no mirrors, shipping, zone keys or imports, and the Host reports `degraded: membership_conflict` naming each until its operator ends it, with `control release` or a revocation.
  Its decisions and events are no longer shipped twice.
- **Zone keys follow the membership receipts without a restart.**
  A zone added after the start, or a coordinator replaced, takes effect at the next zone pass; keys of one purpose from several coordinators are reported as `membership_conflict`.
- **A bucket prefix belongs to one deployment.**
  The prefix holds a `deployment` object naming the deployment's id, and a start that finds another id is refused.
  A deployment kept from an earlier build adopts its prefix, logged `storage.prefix_adopted`; a new deployment refuses a prefix that already holds objects without that object.

### Fixed

- **A token is asked over gRPC on a listener with optional mutual TLS.**
  `TokenService/IssueToken` was refused as anonymous there, as only the REST token path was exempt; both now are.
- **A scope holder that vanished no longer holds its scope for hours on PostgreSQL.**
  Its connection keeps server-side keepalives (10 s idle, 5 s interval, 3 probes) and, from PostgreSQL 14, a connection check every 5 s; a wait for a scope is bounded at 60 s, 30 s behind a queue, and its refusal names the server process holding it.
- **The collection of a ledger's objects stops when it lost its transfer hold**, asking for it before every batch of at most 64 removals; the next pass decides again.
- **The coordinator answers `gone` to evidence of a zone its catalog never created**, keeps nothing of it, and logs `stream.ingest_zone_unknown`.

### Security

- **A token asked with a client certificate is bound to it (RFC 8705).**
  The Authority Plane writes the certificate's `x5t#S256` into the token's `cnf`, from the certificate its own TLS handshake verified, never from a proxy's header; a Plane admits the token only on a connection presenting the same certificate, else `401 invalid_token`, on REST and gRPC alike.
  Under `regulated` a token request without a client certificate is refused `invalid_client`, and a token without `cnf` is refused; `development` and `production` still admit unbound tokens.
  The command line keeps a token apart for every certificate it is asked with, and so does Permguard Admin.
- **The command line pins the Host identity a remote's ledgers are verified from.**
  `clone`, `checkout`, `pull`, `apply` and `verify` read the key ring only through `GetRingStatement`, verified from the fingerprint the workspace pinned, and bind every pull to that ring's authority, epoch and key-set digest: a server serving keys of its own is refused before anything is fetched.
  `remote add --identity` pins a remote, and a first contact without a pin shows the fingerprint and asks at a terminal; a script names it with the global `--accept-identity`, and a run with neither is refused `identity_unpinned`.
  A ring rotation and an identity rotation are followed with no question; after an identity reset the remote is refused `identity_mismatch` until `remote trust <name> --identity <fingerprint>` pins it again.
  A workspace that tracked a remote before this release is asked once, as on a first contact.
- **A token lives one hour at most under `production`, as under `regulated`.**
  A `requested_lifetime` above 3600 seconds is refused `invalid_request` from `production` up; `development` keeps 24 hours.
  A client that asked for longer tokens under `production` asks for one hour, or none, and renews.
- **`regulated` keeps `control.attest` and `data.attest` in a PKCS#11 token or a KMS.**
  The two rings take the Host's custody, `operations.keys.custody`; a `regulated` Host that opens either with `file` custody refuses to start naming the ring, and the chart refuses to render it.
  A KMS is allowed for them: they sign head statements and sealed batches outside a decision's wait.
- **A pull verifies a head statement only under the `control.attest` set it names.**
  The key ring a server answers must digest to the statement's `key_set_digest` at its epoch, and the ring may neither go back nor fork at one epoch against the checkpoint, on every pull, `push` and `verify`, not only a member's.
- **The token endpoint spends no Argon2id work on an access key it does not hold, and logs every refusal with its source.**
  `authority.token_refused` names the reason, the access key the request named and the source address, so a refusing source can be blocked at the network; the audit record still names no address.
- **Behind an ingress or a sidecar, a public listener reads its client from the proxies the deployment names.**
  `public.trusted_proxies` (`PERMGUARD_PUBLIC_TRUSTED_PROXIES`, CIDR networks) lists them: a connection from one of them has its client read from `Forwarded` or `X-Forwarded-For`, the right-most hop the list does not name, and from any other peer those headers are ignored.
  The two headers are read on their own, and a request whose two name different clients is the proxy's own.
  A cleartext connection now carries its address too, so every per-source bound and log sees one client per client, not one per proxy.
  From `production` up, `tls.terminated_upstream` without the list refuses to start, and the chart refuses `terminatedUpstream` without `tls.trustedProxies`; a sidecar sets `127.0.0.1/32` and `::1/128`.

## [0.1.37] - 2026-12-07

### Added

- **`authority.external: true` runs an all-in-one on an Authority Plane elsewhere.**
  With `authority.url` naming the issuer, this binary's own Authority Plane stays dormant whatever its listeners say, and the key set and status lists are fetched from the issuer.
  The start is refused when `authority.url` is missing, and when `runtime.planes` also selects `authority`; leave `external` out and nothing changes.
- **A Plane built outside this repository is a Host's like the first-party ones.**
  It reads its listeners from a configuration section of its own, signs under a key ring named after it, records audit actions named and rooted under it, and authorizes its routes with operations of its own, `<plane>.<verb>`, which apply under `plane/<plane>` alone.
  `fixtures/external-plane` is the template, and its `README.md` the guide.
- **`host.authz.public` may name an operation a Plane of this binary declares**, under the rules of Permguard's own: an administrative one never, a write one under `development` only, nothing under `regulated`.
  An operation no Plane of the binary declares still stops the start.
- **`authority.operations` lists the operations of Planes that run in other processes**, which this Authority Plane then lets an account's scopes name; the Planes beside it are known without it.
  A name that is not `<plane>.<verb>` under a Plane of its own stops the start.

### Changed

- **The listener report lists the Authority Plane's listeners** beside the Control and Data Planes', as discovery always did.

### Security

- **`serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).**
  A `RawValue` read from an untrusted map could carry more than one JSON value, and a crafted `RawValue` could nest past the depth limit and overflow the stack; the lockfile takes the fixed release so the advisory gate passes.

## [0.1.36] - 2026-12-07

### Fixed

- **A refused client certificate over gRPCS is the operator's to fix on Windows too.**
  There the listener's reset can reach the client as `operation was canceled`, which was reported as `internal` with exit `70`; it is now diagnosed like any connection failure, and answered `tls_client_certificate_required` with exit `64`.

## [0.1.35] - 2026-12-06

### Changed

- **The command line keeps its configuration in its own folder, `~/.permguard/cli/`.**
  The default file is now `~/.permguard/cli/config.yml` and kept tokens are under `~/.permguard/cli/tokens/`, beside Permguard Admin's `~/.permguard/admin/` and Desktop's `~/.permguard/desktop/`.
  Nothing is migrated: the old `~/.permguard/config.yml` is no longer read, so set its values again with `permguard config set`, then remove it and `~/.permguard/tokens/` by hand.
  `--config` and `PERMGUARD_CONFIG` are unchanged.
- **Decisions and events ship as soon as they are recorded.**
  A member Data Plane used to send its decision and event batches to its coordinator at its membership pass, once a minute, so a decision reached the Control Plane, and Permguard Admin, 0 to 60 seconds after it was answered; a Host running both Planes sent them to itself every 2 seconds.
  Now every durable append wakes one shipper per Host, which sends after a linger of 200 ms what is due, on ship sessions it keeps open across batches within the lease's signed `max_concurrency`, and within each task's signed `max_rate_per_minute` (a token bucket shared by the task's streams, in turn).
  The membership pass ships nothing any more: it asks the shipper to reconcile.
  The wire, the batches and their acknowledgements are unchanged: a member of this release ships to an older coordinator, and an older member still ships at its pass.
- **A deferral backs off from 100 ms to 30 s**, with full jitter, instead of 1 s to 5 minutes, and a session ended by the membership's state syncs the membership at once.

- **A shipping stall is judged from 30 seconds**, a reconnection and a watch pass, instead of 75: a record no longer waits for a pass, so `objectives.evidence_shipping_lag` is useful from 38s.
- **`decisions tail --follow` and `events tail --follow` wait on the control plane** when it announces `tail-wait`, instead of asking again every second: a decision is printed as soon as its batch is acknowledged.
- **A push to a ledger waits while that ledger is swept.**
  The garbage collection held a ledger's transfer sessions on a store of its own, so a push negotiated during a sweep was not kept out: an object it had been told was present could be removed before its commit, which was then refused for the missing object and had to be pushed again.
  A ledger now has one store for the life of the process, and a push, a collection, an export, an import and the check at load go through it.
- **Two imports of one archive name, one over REST and one over gRPC, keep one archive.**
  The name and the request id of an archive were checked free and the archive kept afterwards, under a lock each transport had its own copy of.
  The archives' store now checks and keeps in one step: the second import is answered `conflict`, or the archive the same `request_id` already kept.
- **A ledger refused for its layout is served again once it is repaired, without a restart.**
  A store that found a ledger's `FORMAT` wrong remembered the refusal for as long as it lived.
  Only a layout found right is remembered.
- **The log record `gc.temporaries_not_swept` names its ledger by its ids.**
  Its `ledger` field is `<zone id>/<ledger id>`, where it was the ledger's directory.
- **A plan is run once, and an approval is decided on the plan as it stands.**
  Approvals of one plan that arrived together were each checked against the plan before any of them was recorded, so all were recorded, more than the plan requires and more than one from a principal; the count of approving principals was not inflated by it.
  Two runs of one receipt could both spend it.
  The plan's store now decides an approval in the step that records it and refuses a plan already spent, whichever process asks: the second run of a garbage-collection receipt is answered `plan_expired` and sweeps nothing.
- **An audit trail that never held a record is no longer reported lost.**
  A trail was named in `host/audit/index` before its directory existed. A Host that stopped between the two, or that could not create the directory and was restarted, found at its next start a trail the index named and the volume lacked: it recorded `host.audit.trail_lost`, and `audit verify` failed on that trail for good.
  The directory is now created first, named second, and written to third; a start that stops midway leaves nothing to report.
- **An identity reset that stopped midway can be completed.**
  A reset that stopped after it had marked itself under way left its operation open in the mutation journal, and the journal takes no other operation while one is open: `permguard host identity reset run` answered that the journal was unavailable, and the Host, whose identity does not open while a reset is under way, did not start again.
  The reset run again now resolves the stopped operation first, from what the volume holds of it, and then completes.
- **A bootstrap commitment that does not read refuses the start.**
  `host/authz/bootstrap.cbor` damaged at rest was read as no commitment: the Host started with no recovery principal, and said nothing. The start, and `permguard host grants bootstrap`, now refuse naming the file.
- **Two log fields changed.**
  `host.clock_mark_ahead` carries `remedy`, what to do when the mark itself is wrong, with the file's path in it, in place of `path`. `host.identity_keys_unnamed` carries `epochs`, the epochs no succession names, in place of the file names in `keys`.
- **A plan made before an identity reset runs nothing after it.**
  A receipt names the Host identity it was made for. A run step now refuses, as a plan that is not held, a receipt that names another identity than the Host's: the plan of a reset whose consumption was lost can no longer reset the identity provisioned in its place.
- **A Host whose recovery cannot finish answers not ready.**
  When a store cannot say whether it applied an operation a crash left open, the recovery stops, as before, and the readiness probe now answers not ready, with what the store said, until a recovery ends. Before, a Plane refused changes and went on answering ready.
  A ledger's creation left open in a zone deleted since no longer stops the Control Plane's recovery at every start: it is recorded failed.
- **Two releases of one hold end it once.**
  The second is answered that the hold is not held, and no index entry is rewritten from a read another release has made stale.
- **A start stops when a domain cannot say whether it applied an operation a crash left open.**
  Recovery asks each domain about every such operation. A domain whose state did not read, a file, a directory or a record the operating system refused, was taken as showing no trace of the operation, which was then recorded as failed although it may have been applied, and a retry applied it again.
  The operation now stays open, nothing is recorded of it, the log says `host.mutations_recovery_stopped` with the domain and the reason, and the server does not serve that domain; the next start asks again.
  This holds for the catalog, the refs of a ledger, the holds, the backups, a restore, an identity reset and a membership verification.
- **A change of an account and the tokens it ends are one step, and a token is issued inside it.**
  A token issued just as its account was suspended, its key deleted or its scopes narrowed could be recorded valid after the change had already ended the account's tokens, and a suspension and a resumption that crossed could leave the tokens in the order opposite to the account's; either lasted until the next start.
  The Authority Plane's stores are now one subsystem: a token's account is read again and the token recorded while no change of that account is between its two writes, and changes reach the tokens in the order they reached the account.
- **Two changes of one service account that arrive together are both applied.**
  Each change is applied to the account as it stands at that moment, where the second used to be written over the first from an older copy of the account, which could bring back a key the first had deleted.
  `expected_revision` is judged against the account as it stands when the change is applied, so a change that names a revision another change has moved past is answered `conflict`; a change that names none is never refused for a revision.
  Every refusal of a change, `admin`'s last live key and the limit of live keys among them, is decided on the account as it stands then.
- **A change of an account reaches its tokens even when the Authority Plane stops in the middle of it.**
  A suspension, a resumption, a deletion, a narrowing of scopes and a deleted key write the account first and its tokens second; a process that died between the two left the tokens valid.
  The Authority Plane now completes the tokens from the accounts at every start, before it serves, logs `authority.tokens_completed` and records `authority.tokens.completed` in the audit trail with how many it ended and how many it suspended; it does not serve when it cannot.
  The same pass ends the tokens of a key that `authority admin-key` removed to make room for a new one, which used to stay valid until they expired.

### Added

- **Evidence freshness, measured and optionally an objective.**
  `permguard_stream_ship_freshness_seconds` measures the wait from an append to its acknowledgement, beside `permguard_stream_ship_sessions` and `permguard_stream_ship_rounds_total{outcome}`.
  `objectives.evidence_freshness` (100ms to 1h) declares a p99: while the last five minutes pass it the Host is `degraded: freshness`, never non-ready; it is never required, and under twice `operations.streams.ship_linger` it is inconsistent, refused from `production`.
  The alert `PermguardEvidenceLate` fires when the p99 passes `metrics.prometheusRule.shipping.freshnessP99Seconds`, 2 by default, for ten minutes.
- **A tail read waits for its next record.**
  `wait_ms` on a decision or event read with no `until` (REST, and `wait_ms` on gRPC's `Read` and `ListRecords`) holds the read until a record of its scope is acknowledged or the wait ends, at most `max_wait_ms`, 25 s; beside `until` it is refused with `invalid_argument`.
  The discovery documents announce it: `tail-wait` among the capabilities, `wait_ms` among the read parameters, `max_wait_ms` among the limits.
  On `postgresql-s3` an instance tells the others over a database notification, sent by a thread of its own so a member's acknowledgement never waits on it, and a read waiting on one is woken by a batch another acknowledged.
  A waiting read is authorized again at every reading, reads again at most every 100 ms however many batches arrive, and answers at once when a filtered scan reaches its bound (`more` true); once the Host drains, every waiting read answers within 250 ms.
  A tail answered at once with nothing, by a control plane with no room for one more waiting read, waits a second before it asks again.
- **`operations.streams.ship_linger`** (`PERMGUARD_STREAM_SHIP_LINGER`, default `200ms`, at most `5s`): how long the shipper waits after an append before it ships, so what is appended meanwhile leaves in the same batch; `0s` ships at once.
  A coordinator that wants fewer, larger batches signs a lower `max_rate_per_minute` instead.

- **`storage.backend` names where a process keeps its state.**
  `files`, the default, keeps it on the volume, as before; the setting is also read from `PERMGUARD_STORAGE_BACKEND`.
  `postgresql-s3` keeps a Control Plane's state, and its Authority Plane's, in a PostgreSQL database and an S3 bucket, named under `storage.postgresql` and `storage.s3` (`PERMGUARD_STORAGE_POSTGRESQL_*`, `PERMGUARD_STORAGE_S3_*`), with no volume; a Data Plane keeps its volume and is refused on it.
  Where a process keeps no volume, a backup, a restore, `volume claim`, `volume verify` and `migrate plan` answer `storage_backend_unsupported` and change nothing.
- **Several Control Plane instances behind one address.**
  On `postgresql-s3` the instances serve one catalog, one Host identity and one set of memberships, and any of them answers any request; the work that must run once runs under a lease.
  The chart runs several replicas, `controlPlane.replicaCount` or `autoscaling`, on that backend only, and refuses `autogenerate` with them: the instances share the Host's own secrets from one Secret.
- **Readiness follows the backend.**
  An instance on `postgresql-s3` asks the database and the bucket every 5 seconds whether they answer, and holds readiness, `degraded: storage_backend`, while either does not: it then makes no change and issues no token.
- **Offline commands on `postgresql-s3`.**
  `permguard migrate import` moves a stopped server's volume into the backend, and the server starts there as the same Host.
  `permguard host audit copy --out <DIRECTORY>` copies the trails out of the database and the bucket for `audit verify`, and `permguard evidence rotate-cursor-root` rotates an evidence store's cursor root.
  `host identity provision --if-missing` and `host grants bootstrap` take the server's configuration, `--server-config`, in place of `--volume`.
- **A Data Plane names the endpoints of its Control Plane's instances.**
  `host.coordinator_endpoints`, or `PERMGUARD_HOST_COORDINATOR_ENDPOINTS`, one `<host_id> <endpoint> ...` line per coordinator.
  A session opens on the endpoint that answered last, and on the next when its connection cannot be opened; the pinned identity is proven on whichever answers.

## [0.1.34] - 2026-11-20

### Changed

- **A Data Plane's refusals are remembered per engine build and authority, and its quarantine is configurable and audited.**
  A ledger blocked by the load gate stays blocked for the commit and the engine build that refused it, so an upgraded plane tries it again; a block written before is retried once.
  A compiled partition is cached under the authority of the head statement it serves, so a program compiled under one Host's authority is never served under another's.
  A profile's quarantine is held per ledger commit, engine build and authority, so a new commit starts afresh; `dataPlane.authz.quarantine.overruns` (1 to 100, default 3) and `cooldown` (1s to 1h, default 30s) configure it, and each opening and closing is audited (`authz.quarantine_opened`, `authz.quarantine_closed`).
- **Cedar's validator and schema warnings are reported with stable codes, and `regulated` refuses them.**
  A partition whose schema or strict validation drew only warnings, such as a policy that can never apply (`cedar.impossible_policy`), a confusable identifier, or a schema declaration shadowing a builtin, was accepted everywhere and the warnings discarded.
  `permguard validate` now lists each by partition, code and policy, such as `[cedar.impossible_policy] policy app/never.cedar`, and still validates; a Control Plane logs them at push (`catalog.partition_warnings`) and a Data Plane at load (`authz.partition_warnings`), by code and policy only.
  Under the `regulated` assurance profile a warning is an error: the push is refused `partition_rejected` and the load `ledger_incompatible`, naming every warning by its code.
  The codes are `cedar.mixed_script_string`, `cedar.bidi_chars_in_string`, `cedar.bidi_chars_in_identifier`, `cedar.mixed_script_identifier`, `cedar.confusable_identifier`, `cedar.impossible_policy`, `cedar.schema_shadows_builtin` and `cedar.schema_shadows_entity`; a warning a newer Cedar adds is `cedar.warning` or `cedar.schema_warning`, never dropped.
- **A policy deep enough to overflow an engine's stack is refused where it is pushed.**
  A Dogwood policy nests at most 32 levels, Cedar's bound counted the same way, checked before the parser runs, and its parse and lowering run on a stack segment sized for it: a policy with a thousand nested parentheses aborted the server that accepted the push.
  A Rego partition's rules depend on each other in a chain of at most 64 rules: a longer chain, accepted before, aborted the first decision that walked it.
- **Rego: a module writes only its own package, and `allow`/`deny` are boolean rules.**
  A rule whose head lands inside another module's package (`guard.allow` beside `package app.guard`) is refused naming both policies, so a decision always cites the policy whose rules produced it.
  An `allow` or `deny` defined as a set (`deny contains msg`) or a function is refused at `validate` and push, instead of making every decision of the ledger fail.
- **A mirror whose end the Host knows is no longer served at once, whatever `mirrors.reap_grace`.**
  A coordinator's listing without a ledger still makes it a candidate reaped only after the grace, since an absence may be transient.
  What the Host knows of its own ends a mirror in the round that learns it: the membership it was followed under was revoked, rejected, expired or orphaned (a suspended one keeps serving), `mirrors.tasks` or `mirrors.local` no longer follows its task or ledger, a mistyped entry included, or its coordinator lists a ledger of the same zone and name under another id, a deleted ledger recreated, which is then served with no contest.
- **A snapshot binds what the backup barrier holds, and the Authority Plane's state.**
  The inventory now covers `planes/`, so the Authority Plane's accounts, tokens and first administrator's key are verified: a changed accounts journal, a removed `tokens/` or a missing `admin.key` is a difference; a manifest made before keeps verifying on the roots it bound.
  The journals of the stores the barrier holds (grants, key rings, identity, holds, memberships, the catalog, the Authority Plane's accounts) must match the inventory exactly: a grant journal holding frames past it is a difference, where it was taken for a grown prefix.
  The clock's high-water mark (`host/state/CLOCK`), refreshed every minute, is reported `refreshed` and no longer makes an idle Host's snapshot crash-consistent.
  The key rings' background maintenance waits for the barrier to lower, and a push (negotiation and upload) or an archive-mode `ledgers import` is refused before anything is written.
- **An event behind its history is applied in its place, never answered `409 event_out_of_order`.**
  A late event inside `allowed_lateness` was recorded and used, yet answered `409` as if refused, and anyone who could post an event dated ahead within `clock_skew` kept every on-time read of its history undecided.
  Now the occurrence's history is rebuilt from the journal up to its own place in the order, the occurrence is decided, or accepted, on exactly what precedes it, and the history is rebuilt whole before the next one; `event_out_of_order` is no longer answered.
  An identical retry of a recorded event is answered as it was the first time, also once `allowed_lateness` has passed, instead of `400 event_too_late`.
- **An event's record is at most 256K, said by the configuration and answered `413 event_too_large`.**
  `dataPlane.events.max_record_bytes` defaulted to `1M` while the Host's event stream carries records of up to 256K, so an event between the two was accepted, then failed forever with `503 journal_unavailable`, which clients retry.
  The default is now `256K`, and a larger value is refused when the configuration is read: a configuration setting `1M`, as the shipped ones did, must lower it.
  An event whose record is larger is refused alone, before it joins the batch it would share with concurrent submissions, with `413 event_too_large` (`INVALID_ARGUMENT` over gRPC), and never fails the submissions written beside it.
- **A request body past `limits.body_bytes` is answered with the JSON error body.**
  The surface answered a bare `413` with a line of text; it now answers `413 body_too_large` with a `WireError` over HTTP, and `INVALID_ARGUMENT` with the class and code over gRPC.
- **The Control Plane's event store is kept in `data/event-store` by default, out of the legacy event history.**
  The default `controlPlane.events.directory` was `data/events/store`, inside `dataPlane.events.directory` (`data/events`), so every restart took the store for a drained legacy history it refused to archive, and `migrate finalize --subsystem events-legacy` could remove it.
  With the directory left at its default, a store found at `data/events/store` is moved to `data/event-store` at start, and by `migrate events`, in one rename on the volume (`events.store_relocated`); a store at both places is left as it is and said (`events.store_duplicated`).
  A configuration that names `data/events/store` explicitly keeps it there.
- **`migrate finalize` removes only what the migration recorded.**
  A file written into the old generation's directory after the commit, or one changed there, makes `migrate finalize` refuse, naming it, instead of removing it with the old generation; for the legacy event history every start says so too (`events.legacy_finalize_blocked`).
- **A migration's `INTENT` and `COMMIT` hold up to 64 MiB of digests, and are never written past it.**
  Archiving a legacy event history of more than about 6000 files wrote a layout record no build could read, after which no start and no `migrate` command could open the volume; the records now take a few hundred thousand files, and a migration whose records would not fit is refused before anything is written.
- **From the `production` profile, the legacy event warning names what keeps the history from being archived.**
  A drained history outside the volume, or holding a file that is not the history's, is reported with that refusal, as below `production`; `migrate events` is named only for a history it would archive.
- **A Host stream read for a ledger the stream does not hold answers `404 ledger_not_held`, and `evidence anchors` exits `64`.**
  `frontier`, `records`, `signers`, `subscriptions`, `gaps` and `anchors` of a served stream, over REST and gRPC, answered an empty read for ids that name nothing or are swapped; they now answer `not_found`/`ledger_not_held`, and `permguard host streams …` exits `64`.
  `permguard evidence anchors` and `gc objects plan --zone/--ledger` take ids (UUIDs) and refuse a name, exit `64`, pointing at `zones list` and `ledgers list`; `evidence anchors` answers a ledger none of the Host's streams holds as `ledger_not_held`, exit `64`, never as a served ledger with no anchors.
- **`host members invite create --help` shows selectors the command accepts, and says a membership covers one plane.**
  A member that mirrors policies (`plane/control/...`) and ships decisions or events (`plane/data/...`) holds two memberships; the README says so too.
- **`scripts/verify-evidence.sh` binds the manifest to the commit it names.**
  A manifest whose `commit` is not a full commit id is refused, and the attestation is verified with `--source-digest <commit>`, so a manifest naming a commit the release pipeline did not build from exits `1`; `scripts/evidence-manifest.sh` refuses anything but a full commit id, exit `64`.
- **`--keys` repeats and reads a `keys export`, and a verification passes only when everything it checked holds.**
  `decisions verify`, `events verify` and `--verify` on the reads take one `--keys` file per producer, each the `keys export` of its `data.attest` ring or a JWKS, read by the parser `streams verify` uses: a batch an archived (retained) key signed verifies, with nothing merged by hand.
  A batch signed by a key none of the files carries is reported as such and now fails the check, exit `2`: a script that passed `dp-0.jwks` alone for three producers no longer passes.
- **A batch signed after its key's compromise fails verification.**
  `streams verify`, `decisions verify`, `events verify` and `--verify` judge a batch signed by a revoked key by when it was signed: before the key's `compromised_at`, or before its revocation when none is recorded, it stands and is noted; at or after it, it fails, exit `2`, named by the key, its revocation and its compromise, unless a later batch of the same run signed by a key not compromised chains over it, the rule the audit checkpoints already follow.
- **`streams verify` reports a damaged `STATE`, `ANCHOR` or `PRUNED` as a finding, exit `2`, and goes on.**
  A view file whose checksum does not match ended the check with exit `1` and hid every other result; it is now a finding naming the file, beside what the batches, the chain and the records show.
  Exit `1` is kept for a directory or a key document that cannot be read.
- **`dataPlane.events.pull.ledgers[]` names its ledgers by ids, and the settings that did nothing are refused.**
  The history a shared mode imports and the decisions that read it are keyed by the ledger's ids, so an entry naming its zone or ledger by name imported nothing, said nowhere, and `shared-bounded` refused every decision; such an entry is now refused at start, naming it, and the chart refuses it at render. Write the ids `permguard ledgers get` shows.
  `ledgers[].event_types` is refused as not applied, since the Host imports each ledger's whole history, and `events.pull.interval` (`PERMGUARD_EVENTS_PULL_INTERVAL`) is retired, since nothing polls; both were accepted and inert. The shipped configuration comments show the form that works.
- **`inspect` reports a plane that refuses the operator as `refused`, and exits `64`; with no plane answering it exits `69`, not `1`.**
  A gate denial (`401`/`403`, `unauthenticated`/`forbidden` over gRPC) or a certificate or scheme refused at the handshake makes the plane `refused`, reachable, with the refusal's code as its reason, over REST and gRPC alike; the summary says how many refused, and the report carries `refused`.
  No plane answering exits `69`, as every other command whose target does not answer: a script that read `1` as "down" reads `69`.
- **A request id in flight answers `request_in_flight`, retryable, not `request_id_reused`.**
  The same request id arriving while its first request is still being processed is refused `503 request_in_flight` (`UNAVAILABLE` over gRPC; the command line exits `69`), on the catalog, the Host API, the Authority Plane and a push; retried once the first has answered, it learns that answer.
  `request_id_reused` keeps meaning one thing: the id names another change.
- **A damaged object of the local store no longer stops `objects list` and `objects prune`, and exits `65`.**
  `objects list` lists every object, the damaged one as `corrupt`; `objects prune` keeps damaged objects, reports them under `corrupt` and still prunes the rest, unless a damaged tree or commit hides what it reaches, when it removes nothing.
  `list`, `prune` and `cat` of a damaged object exit `65` with `object_corrupt`, where they exited `64`.
- **A certificate refused at the TLS handshake, or a scheme that does not match the listener, exits `64` on every transport.**
  A missing client certificate (`tls_client_certificate_required`), one the listener refuses or revokes, or a server certificate the client does not trust (`tls_handshake_failed`), and every other `tls_*` code, are the operator's to fix: they exit `64` with the class `validation`, over HTTPS and gRPCS alike, where they exited `69`, or `70` with `operation was canceled` and `transport error` over gRPCS.
  `grpc://` at a TLS listener answers `tls_expected` and names `grpcs://`, as `http://` does with `https://`, where it exited `70` with `h2 protocol error`; `remote add` reads it too.
  `https://` or `grpcs://` at a plain listener answers the new `plaintext_expected`, "answered in plain HTTP, not TLS: reach it as http:// instead" (or `grpc://`), where it printed `received corrupt message of type InvalidContentType`.
  `discover` reports its start address's transport failure with its code.
  A listener that does not answer still exits `69`: a script that retried on `69` after a refused certificate now stops at once.
- **Public grants are bounded by the assurance profile.**
  `host.authz.public` refuses every administrative operation, whatever the profile: `keys.admin`, `identity.admin`, `membership.admin`, `backup.manage` and `gc.manage` join `accounts.*` and `tokens.*`, so an anonymous caller can no longer be given the Host's key rotation, identity rotation, memberships, backups or collection.
  From `production` upward a public grant naming `catalog.write`, `policy.push` or `event.submit` refuses to start, and under `regulated` any public grant does; the message names the entry.
  A configuration that starts today with such a grant under `production` no longer starts: move the callers to a token, or state `assurance.profile: development` on a developer's machine.
  A public grant that stands is published in the assurance block as the relaxation `authz.public`, and `authz.public_write` when it names a write; its start line is now a warning.

- **A data plane that can answer no request is not ready.**
  While it holds no mirror it can answer from — no coordinator has answered yet and the volume holds none, or every mirror is unverified or past `mirrors.expire_after` — the plane holds the process's readiness, and releases it once a synchronization makes one servable; a coordinator answering with nothing to mirror never holds it.
  `mirrors.ready_without_mirrors: "true"` keeps such a plane ready.
- **What holds readiness is said on `/health` and by `permguard inspect`**: the Host's line carries `readiness held by <what>: <why>` (an objective's margin, mirrors), and `inspect` reports it instead of "starting up, or draining".
- **A plane that fails to start stops the duties it already started**: they are listed `failed`, never `running` beside a `failed` plane, and do no further mirroring or shipping.

- **A server starts in an environment its clients share.**
  The `PERMGUARD_*` variables of the CLI, the SDKs (`PERMGUARD_PDP_URL`) and the bench are passed over by name; a misspelt or retired name of a server setting still stops the start by name.
- **A value refused from the configuration file names the file and its YAML key**, `log.level` in the configuration file … (`PERMGUARD_LOG_LEVEL`), not only an environment variable the operator never set; a value from the environment is still named by its variable.
- **`warm.bytes` lowered alone starts, at any size.**
  The partition's warm-state default now follows the zone's bound, as the zone's follows the Host's; a bound that is set and exceeds the one above it is refused naming both keys.
- **`--public-http-addr`, `--public-grpc-addr` and `PERMGUARD_PUBLIC_*_ADDR` are refused where no plane listens on the process's public address**, which is every first-party server: each plane listens at its own section's address. They were accepted and reported in force while nothing listened there.
- The chart's `values.yaml` no longer shows the retired `decisions.log.commitment`; a test builds the configuration of every shipped `config.*.yml`, so a setting retired later cannot leave one behind.

- **A retried `apply` is the same request, however much later it comes.**
  The commit an apply sends is kept in `.permguard/pending/<ref>` until it is answered, and sent again while the tree, the parent, the author and the message are unchanged: a retry after a lost answer is answered with the head the first one committed, where it was answered "someone applied before you".
- **`verify` names the head it walked.**
  The local-closure line names the workspace's own head, never the remote's it may not hold, and a workspace behind the remote is told so, with both heads and counters, in the terminal and in JSON (`local_head`, `local_counter`, `behind`).
- **A commit message cannot forge a `history` record.**
  Every line of a message is indented, in `history` and in `objects cat`, and control characters in the message and the author are shown escaped.

- **One endpoint grammar, everywhere an endpoint is read.**
  The flag, the environment, `config set`, `remote add` and `clone` read endpoints through one parser: schemes `http`, `https`, `grpc` and `grpcs` in any case; a written port from 1 to 65535 (`:99999` and `:0` are refused, where `:99999` used to dial the scheme's default port); userinfo, a query and a fragment refused; a trailing `/` read as no path, on gRPC endpoints too.
  A value `config set` accepts is one every command uses, and a remote URL ending in `/` behaves as the one without it.
- **`remote add` accepts only a control plane**, over HTTP and gRPC, and names the plane it found otherwise; a gRPC discovery failure is never an empty message.
- **`apply`, `pull`, `verify`, `checkout`, `clone` and `remote add` refuse a control-plane endpoint named for the run.**
  They talk to the workspace's remote or to the URL they are given; `--control-endpoint` or `PERMGUARD_CONTROL_PLANE_ENDPOINT` naming another endpoint is refused, exit 64, instead of being accepted and ignored.
  The configured `control-plane.endpoint` stays the catalog commands' default, and the fallback of a workspace whose remote names no URL.

- **A workspace `check` asks its ledger by identity.**
  Inside a checkout, `check` sends the tracked zone and ledger ids, so a renamed ledger keeps answering and a new ledger under the old name never does.
- **`init` over an existing manifest reports the manifest in force**, its own name and languages, and refuses a name or `--language` that contradicts it, exit 64; it no longer announces arguments it did not apply.
- **`apply` reports the ref it moved**, `dev` on a workspace tracking `@dev`, where it always said `main`; a checkout of a ref the ledger does not hold yet says so instead of calling the ledger empty.
- **`verify` tells a ledger that is gone from a ref that is missing**: a deleted ledger, or another one recreated under its names, is named as such, where it said the ref was missing.

- **`pull`, `plan` and `status` compare the whole snapshot three ways: base, local and incoming.**
  The manifest, schemas and artifacts are merged like policies: a manifest unchanged here since the checkpoint takes the remote's change on `pull`, so the next `apply` no longer reverts it; changed on both sides, `pull` refuses and names it.
  A policy or artifact deleted here is a pending deletion `pull` keeps, instead of writing it back; deleted here and changed on the remote is a conflict that writes nothing.
  With no tracked head the base is empty: `plan` and `status` report the manifest and every schema or artifact as pending, and the plan is empty only when `apply` would publish nothing.
  Other non-policy changes are reported by their path (`cedar/schema.cedarschema`), not as a generic `<partition>/schema`.
  An empty folder is no longer part of the snapshot, so a clone no longer shows a phantom change and two workspaces of one content no longer trade empty commits.

- **A policy is never hidden in silence by `.permguardignore`, a link or a folder name.**
  A path entry (one with a `/` in it, or starting with one) is anchored to the root and matches whole segments: `cedar/doc` no longer excuses `cedar/documents.cedar`.
  `init` and `clone` write `/tests/` and `/requests/`, anchored, and a name entry that would hide a policy inside a declared partition (`tests/` hiding `cedar/tests/x.cedar`) is refused by `validate`, `plan` and `apply`, naming the file and the entry; a fresh clone's `apply` can no longer delete such a policy from the ledger.
  An entry that hides a declared partition whole is refused, naming both.
  A symbolic link in the workspace is refused by name unless `.permguardignore` excuses it; it is never followed or read either way.
  Only a file named `.DS_Store`, `Thumbs.db` or `desktop.ini` is OS noise; a folder with such a name is walked like any other.
  An existing workspace whose `.permguardignore` lists `tests/` or `requests/` keeps working until a partition holds a folder of that name; anchor the entries to be safe.

- **A request naming a member twice is refused by `check` and `test` too.**
  The data plane already refused it; `permguard check -f` now exits 64 and `permguard test` fails the case, naming the path (`subject.properties.role`), instead of evaluating or sending the copy a JSON reader keeps, and the plane's refusal names the path as well.
- **A manifest repeating a key under `runtimes:`, `partitions:` or `profiles:` is refused**, naming the key, instead of the second entry silently replacing the first.
- **An empty profile is no longer the default one.**
  `"profile": ""` is looked up as stated and refused `profile_unknown`, which names the profiles the ledger declares; `permguard check --profile ""` exits 64. Only an absent profile is `default`.

- **A name with whitespace around it is refused before anything is decided.**
  `zone`, `ledger`, `profile`, `subject.type`, `subject.id`, `resource.type`, `resource.id`, `action.name` and `principal` with leading or trailing whitespace (space, tab, newline, carriage return, vertical tab, NBSP) answer `400 invalid_argument` naming the field, over HTTP and gRPC, in `permguard check` and in `permguard test` alike; before, `"admin "` was decided as `admin` and `"gateway "` answered by the `gateway` profile.
  A temporal event's `event_id`, `kind`, `action` and `occurred_at` follow the same rule, so an event is recorded, indexed and echoed under the same bytes.
  Whitespace inside a name, and its case, stay significant. A PEP that pads its names has a bug, and is now told.

- **Host API reads refuse a query they cannot read.**
  An unknown, a repeated, an empty or a valueless query parameter answers `400 invalid_argument` naming it, on every Host API read that takes a query; before, it was dropped, the first value kept or the empty one read as absent.
  The refusal is given only to a caller holding the route's grant: anyone else is refused `401` or `403` as before, and learns nothing of the query.
  `GET /temporal/v1alpha1/zones/{zone}/ledgers/{ledger}/signers` refuses the same, where it kept the last of a repeated bound.
- **A Host API mutation without `request_id` answers `request_id_required` over REST**, as the contract says and gRPC answers; it answered `invalid_argument` "missing field".
- **An evaluation's `request_id` that is empty is refused, over HTTP and gRPC alike.**
  Two evaluations named `""` were accepted over HTTP while two named `"a"` were refused, and gRPC read `""` as no name; `Evaluation.request_id` is now `optional` in `pdp.proto`, wire compatible, and names are compared as they are echoed, untrimmed.

### Security

- **A `client_auth: optional` listener serves nobody as anonymous.**
  It admitted a connection with neither a certificate nor a bearer token as `anonymous`, so `host.authz.public` applied to it: with the development grants `GET /v1/zones` answered `200` with no credential, while a valid but unmapped certificate was refused `401`.
  Such a request is now `401` with the `Mutual-TLS` and `Bearer` challenges, as the listener promised; the probes, the `/.well-known/` discovery documents and a token endpoint's client-authenticating path stay open, and a listener with `client_auth: required`, or without a client CA, is unchanged.
- **A decision answered to nobody authenticated records no `actor`.**
  Every native and temporal decision answered to a caller with no credential recorded the pseudonym of the reserved `anonymous` principal as its actor, indistinguishable from an authenticated caller's; the record now has no `actor` there, as its contract says, and an authenticated caller is still recorded as its pseudonymised principal.
- **A hold removed or edited on the volume, outside a release, is no longer lost silently.**
  The holds keep an index, `host/holds/INDEX.json`, with the SHA-256 of every hold's file, written by the operation that adds or releases it.
  A hold the index records whose file is gone or changed makes the holds unreadable: `host holds list` refuses naming it, exit `65`, and the garbage collection sweeps nothing (`holds_unreadable`); a file the index lacks still keeps what it names.
  The new `permguard host holds verify` checks the files against the index and exits `2` on any disagreement (`holds_unverified`).
  A volume written before the index is indexed by the server's first start, which logs `host.holds_indexed` when it holds any hold.
- **`host holds add` refuses a zone or ledger the catalog does not hold.**
  A hold on a mistyped id, or on a real ledger under another zone's id, was added and listed `active` while the garbage collection held nothing; it is now refused, exit `64`, naming the id, before anything is written.
- **A number written with more digits than a double holds no longer crosses a threshold by rounding.**
  `4.9999999999999999` rounds to the double `5.0`, so it reached a policy as the integer `5` and passed `context.amount >= 5`, over REST and gRPC alike.
  Whole is now read from the literal's digits: `5.0`, `5e0` and `50e-1` are still `5`, and a literal that is not whole but whose nearest double is, such as `4.9999999999999999` or `1e-400`, is refused `400 value_unrepresentable` on REST, by `permguard check -f` (exit `64`) before either transport carries it, and by `permguard test`.
  A gRPC client of its own has already rounded the number into the double it sends.
- **A reload whose revocation list names a client certificate ends the connections it authenticated.**
  Until now the list was checked at the handshake only, so a client already connected kept everything its certificate authenticated, REST, gRPC and peer sessions alike, for as long as it kept the connection busy; with `limits.connection_lifetime` unset, that was forever.
  Every listener with `client_ca` now verifies its open connections again at each reload, on SIGHUP or when its watcher sees the files change, and ends at once those whose certificate the list in force revokes.
  `transport.tls_reloaded` carries `connections.revoked`, and a reload that ended any logs `transport.connections_revoked` at WARN.
- **A trail deleted whole no longer passes `audit verify`.**
  The volume keeps an index of its trails in `host/audit/index`, written before each trail's directory exists; a volume written by an earlier build has its trails adopted at the next start.
  `audit verify` fails on a trail the index names and the volume lacks, and on a volume with a Host identity and no `security:host` trail; a volume that keeps no index is said to have none.
  A Host that starts and finds an indexed trail gone logs `audit.trail_lost` at ERROR and records `host.audit.trail_lost` in `security:host`; the trail it recreates afterwards keeps `audit verify` failing, since what it held is gone.
- **`audit verify` without `--keys` verifies the checkpoints sealed before an identity reset.**
  It reads the volume's own `host.operations` ring and every ring a reset retired under `host/keys/retired/<host_id>/`, and says under each trail which keys signed it and from which ring.
  Keys kept apart for `--keys` must include the retired ring's: `keys export --directory host/keys/retired/<host_id>/host.operations`.
- **Every `audit` log line carries the record's phase and outcome.**
  `audit.phase` (`intent`, `applied`, `failed`, `reconciled`, absent for a simple observation) and `audit.outcome` (`ok`, `refused`, `failed`, `indeterminate`) are the trail's own, so a log consumer tells a refused or racing approval from a granted one.
- **An ended day that nothing seals fails `audit verify`, also when it is a trail's last day.**
  The last day file of a trail is reported unsealed only while it is today (UTC) or a checkpoint up to its last record covers it; before, a quiet trail's ended day could lose its seal and have its records rewritten undetected.
  A Host stopping gracefully now checkpoints every trail up to its last record (`audit.sealed_on_stop`), so a volume stopped overnight still verifies.
- **A Host identity always has its provisioning record.**
  A first start refused after it provisioned the identity, and before its audit opened, left the identity with no `host.identity.provisioned` record for good; the next start now writes it, with the warning `host.identity_provisioning_recorded_late`.
- **A legacy audit migration refused for a stray file leaves nothing building.**
  What the refused build wrote is removed with its intent, so moving the file out and migrating again works, at start or with `migrate audit`, without `migrate recover`.
- **An audit trail can be checkpointed on demand.**
  `POST /host/v1/audit/{class}/checkpoints`, `EvidenceService/CheckpointAudit` and `permguard host audit checkpoint --class <c> --resource <r> [--out FILE]` sign the trail up to its last record (`YYYY-MM-DD.<seq>.cose`), so the current day no longer rests on the hash chain alone; `--out` writes the envelope that `audit verify --checkpoint` reads.
  It is under the new operation `audit.checkpoint`, administrative and never public; `audit.read` does not grant it.
  `audit verify` no longer prints `keys: independent` bare when no checkpoint signature was checked, and names under each trail the records held by the hash chain alone.
- **A mutation's receipt names its audit record.**
  `receipt.audit` names the trail as the audit routes do (`security:host`, it said `host`) and carries the `seq` and `digest` of the operation's intent record, which `GET /host/v1/audit/security/records` answers; they stay `null` only for an operation reconciled after a restart.
- **A trail whose `META.cbor` is missing is said to be missing.**
  The sweep logged `not canonical CBOR: truncated input` for it; it now logs `its META.cbor is missing`.

- **Narrowing an account's scopes revokes the tokens that held what it removes.**
  `PUT /authority/v1/service-accounts/{name}/scopes` and `permguard authority scopes set` revoke, with no flag, every live token of the account holding an operation the new scopes no longer grant where it holds it, and answer how many in `tokens_revoked`; `revoke_tokens` and `--revoke-tokens` still revoke every live token of the account.
  Before, a token kept what it carried until it expired unless the flag was given.
- **Resuming a suspended account no longer brings its old tokens back.**
  The tokens it held when suspended are `INVALID` once it resumes; it obtains new ones.
- **Wrong secrets no longer use up an access key's token budget.**
  The 60 tokens a minute of an access key count only requests that proved its secret; refused proofs count against their source's 300 a minute, so anybody who knows an access key can no longer keep its account from obtaining tokens.
- **A bearer revokes its own token on every shipped binary.**
  `POST /authority/v1/tokens/{jti}/revoke`, `TokenService/RevokeToken` and `permguard authority token revoke` refused a token without `tokens.revoke` before the handler's own-token rule ran; the route's contract now marks it `own_token`, and another token's `jti` is still `tokens.revoke`'s.

- **A tenant view's decisions verify only through batches of their own stream.**
  `decisions verify --file` and `decisions list --verify` on a tenant view counted a record as included through any signed batch whose root its path reached; a record now counts only through a batch of its own producer and run covering its sequence, so one member can no longer vouch for records in another member's stream.
  A record that appears twice is counted once and the copy refused, and the report names each record it cannot account for under `refused`.
- **A decision archive bound by ids is checked against the ledger its batches sign.**
  An archive whose `scope_binding` names a zone or ledger by id verified whatever ledger its records were of; the ids are now compared with the resource the proving batches sign, the names with the records, markers included, and the refusal names the binding and the first record or batch outside it.

### Fixed

- **A re-homed ledger continues its imported history.**
  A ledger's provenance now names each source ref and the head it named at the export (`heads`, REST and gRPC).
  `permguard checkout` of a re-homed ledger that no push has given a ref yet starts from that head, its files and `permguard history` the source's, and the first `permguard apply`, even of an unchanged tree, continues it: the ledger serves from then on, under this Host's head statement.
  A ledger re-homed before this release checks out empty as before; its imported objects stay kept.
- **A member's key ring may rotate again before its previous rotation's old spans are acknowledged.**
  The coordinator refused a second re-pin while the first one's grace was open, so a ring rotating faster than the shipping caught up (for example `rotate_every: 2m`) stopped shipping decisions after its second rotation.
  It now accepts it when the current set still holds every retiring key, and that set retires in place of the older one.
- **What a member records before its first membership ships reaches the coordinator.**
  When the first membership's subscription fences a stream whose open run no membership fenced, and no local task reads it, the producer carries that run's records into the fenced successor before anything else, each rewritten for its new place by the Plane that wrote it (decisions and events keep their ids), so the coordinator receives every record once instead of none (`host.stream.run_carried`).
  The carry resumes after a restart, the member's temporal journal does not count a carried event twice, and a run that is still left behind is stated at WARN as before (BUG-0115).
- **A member that joins after the coordinator pruned an origin's run imports it from what is held, and a gap can be accepted.**
  The coordinator's signed import checkpoint names, for a run whose prefix it deleted, the digest its first retained batch chains from (`checkpoint_run.anchor`), and a member holding nothing of the run starts it there instead of recording a gap that never closed; `shared-bounded` decides on it.
  An operator holding `membership.admin` accepts the open gaps of one origin's run over one ledger with `permguard host imports gaps accept` (`POST /host/v1/imports/gaps/accept`, `MembershipService/AcceptImportGaps`) and a reason: the gaps stay on the record marked when and by whom, the acceptance is audited `host.imports.gap_accepted`, and `shared-bounded` decides again; its refusal now names that command (BUG-0128).
- **A coordinator restored from an older snapshot re-anchors its members' chains.**
  After a `dr` restore, the coordinator's first revision of each membership it held (a `host members fence`, a suspension, a re-pin) names the restore in a new manifest field (`restore`) and leaps its epoch 2^20 past the one it revises; the member accepts it in place of the exact successor once it verifies under the coordinator's pinned identity, records `host.membership.reanchored` in its `security` trail, and its paused subscriptions resume.
  A hold for review of an epoch the snapshot lost ends with the re-anchor, and a chain that diverged without one is refused naming the divergence rather than `not the successor` alone (BUG-0199).
- **A write past the Host's storage quota is refused, whichever crate writes it.**
  The composition installs the volume's quota in a gate of the storage write primitives: every immutable file, view and journal frame written below the volume reserves its bytes and files first, and a write past `storage.quotas.host` is refused `QuotaExceeded`, one below the emergency floor `BelowFloor`, writing nothing; writes below `host/audit/` are charged as maintenance, and the minute remeasure corrects what `std::fs` writers add.
  `storage.quotas.planes` is now refused at start: a Plane keeps no directory of its own on the volume, so its quota could be neither measured nor enforced (BUG-0062).
- **On Windows the volume and the command line's secret files are their owner's alone.**
  A volume the Host creates gets a protected access list granting the current user alone, inherited by everything below it, and `volume verify` and the start's inspection report `storage_mode` for any entry whose list grants anybody but its owner, `SYSTEM` and the Administrators (BUG-0324).
  The command line restricts its token, secret, cache and `--out` files the same way when it writes them, and refuses to read a token or a secret file granted to others, naming who and the `icacls` line that restricts it (BUG-0325).
  A volume created before keeps its inherited list and is reported until it is restricted: `icacls <volume> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"`.
  The Win32 calls live in the new `permguard-owner-only` crate, the only one allowed `unsafe`.
- **A surface bounds the request bytes it holds in flight, and the data plane returns a burst's memory.**
  `limits.inflight_body_bytes` (`PERMGUARD_LIMITS_INFLIGHT_BODY_BYTES`, default 16 MiB, never less than one `body_bytes`) bounds the body bytes of every request in flight together: a request declaring its length is charged it before its body is read and refused `overloaded` past the budget, one that does not (gRPC) is charged frame by frame, and both release it with their answer; the probes and the streaming routes are exempt.
  On Linux `permguard-data-plane` and the all-in-one allocate with jemalloc and start its background threads, so RSS falls back after a burst instead of staying at its high-water mark (BUG-0056).
- **A decision run's marker names its keys by fingerprint, not by a version label alone.**
  `commitments.key_fingerprint` and a new `pseudonyms {alg, key_version, key_fingerprint}` name the commitment key and the zone's pseudonym key: hex of the first 16 bytes of HMAC-SHA256 under the key of `permguard.key-fingerprint.v1\n`, which reveals nothing of it.
  `decisions list`, `export` and `get` print both beside each decision, in the terminal and in JSON; two pseudonyms compare exactly when their runs name the same fingerprint, and a marker written before carries neither and still verifies (BUG-0344).
- **A ledger its Control Plane deleted is no longer served for `mirrors.reap_grace`.**
  A member's `list_ledgers` now names the ledgers it mirrors under the task, and the coordinator answers, beside the listing, those it deleted, from their tombstones and under the session's resource only; their mirrors are removed in that round, by name and by id, whatever the grace, which stays for a coordinator that merely left a ledger out.
  Either side may predate the change: a coordinator that refuses the new body is asked again without it, and a member that sends none gets the listing alone.
  A contest between two mirrors of one authority no longer suggests `mirrors.aliases`, which cannot settle it (BUG-0192).
- **A dual-control approval stops counting once it lapses.**
  An approval stands for `operations.dual_control.approval_ttl` (`PERMGUARD_DUAL_CONTROL_APPROVAL_TTL`, default 1h, at most the plan's day) and, when it was made with an access token, while that token is `VALID` in its status list; a list the Host does not hold reads as not standing.
  A run whose approvals lapsed is refused `plan_approvals_missing` naming the lapse, `host plans list` shows the plan `pending` and each approval `lapsed` (REST and gRPC), and the approver may approve again; offline commands bound an approval by the ttl alone (BUG-0099).
- **A snapshot taken inside the barrier is no longer reported crash-consistent because the audit opened a trail.**
  The access audit is written asynchronously, so a resource's first record after the prepare could open a trail, its index entry and its day before the storage driver copied the volume, and `host backup verify` named them `not in the manifest`.
  A file the inventory does not bind is now reported as `started` when a writer the barrier does not pause started it: a journal segment, a CBOR sequence or an audit trail's files, outside the stores the barrier holds; any other is still a difference.
- **A Data Plane joining its IAM Host outside Kubernetes is told which authority each side must trust.**
  A join refused because the two Hosts' autogenerated authorities did not trust each other retried forever on `invalid peer certificate: BadSignature` or `DecryptError`, and no page said which authority each side checks.
  `host.join_retry` now carries a `hint` naming the side that refused and the `admin.tls.client_ca` to change, and the README says that the member checks the coordinator under its own `admin.tls.client_ca` and the coordinator the member under its own (BUG-0337).
- **The Compose lab can be driven from the host again.**
  Since a certificate grants nothing on its own, a client on the host needs a token of the lab's Authority Plane, whose 8443 no profile published.
  The coordinators publish 8443 on the host's loopback, `task lab:where` prints the Authority Plane's address and how to copy `admin`'s key, and the README's Compose lab section gives the working command line (BUG-0341).
- **A coordinator's copies of its members' audit checkpoints can be read back and verified.**
  WP-5.9 kept each member's sealed checkpoints on the coordinator, and nothing read them back; the kept file was a storage view named `.cose`, which `audit verify --checkpoint` refused until its header was stripped by hand.
  `GET /host/v1/audit/{class}/checkpoints` takes `membership`, and gRPC `ListAuditCheckpoints` its `membership` field, to answer the checkpoints the coordinator keeps of that member's trail, under `audit.read` on the trail's resource; `permguard host audit checkpoints --membership <id> --out <dir>` writes each as the envelope `audit verify --checkpoint` reads, and a coordinator now keeps the envelope itself (BUG-0155).
- **An idle member resends to a coordinator restored from a snapshot.**
  A member learned of a restored coordinator only on a ship session, and opened one only for a stream with unacknowledged records, so a stream the old incarnation had acknowledged in full was never resent.
  A ship task with nothing due now opens one session per pass, and every stream acknowledged under another coordinator incarnation is probed with its last retained batch and resent, logged as `host.stream.coordinator_restored` (BUG-0186).
- **A stream whose ended run lost its batches is found offline and never sealed again.**
  Removing an ended run's batch files passed `streams verify`, and the producer sealed the run again over altered records; a current run's lost batches moved its STATE watermark back.
  `streams verify` now reports a run the seal passed whose batches do not reach its last record, exit 2, and the seal refuses such a range, or a current run whose batches fall short of STATE, as corruption rather than sealing it again (BUG-0116).
- **`permguard decisions` reads a producer's only instance when `--pdp` is named alone.**
  `--pdp` without `--instance` exited 64; it now reads the producer's only instance the Host listener's decision consumer holds, and with several, or none, the refusal names them, or says how to list them when no Host listener is reached (BUG-0040).
- **A re-homed ledger keeps the history it imported: the object sweep no longer removes it.**
  A `re-home` import landed the source ledger's objects and copied no ref, so once `storage.gc.grace` passed the object sweep removed them all, or all but what a later push shared by content.
  The import now keeps the source's heads as roots of the ledger, under `roots/`, and the sweep keeps everything a root reaches while the ledger exists (BUG-0185).
- **A member's rewritten audit trail is recorded in the coordinator's `security` trail and shown in its member view.**
  A checkpoint that does not continue the trail the coordinator keeps was refused `fork` with one ERROR line and nothing else.
  The coordinator now records `host.audit_checkpoint_forked` in its `security` trail, naming the membership, the task, the trail and both digests, and `host members get` shows it under `audit_forks` (REST and gRPC) (BUG-0154).
- **A stream's seal passes over an ended run with no record.**
  Once a run was sealed through its end, the seal moved to the next run even when that run had ended empty, as a `dr` restore followed by `host members fence` leaves one, and stopped there: nothing answered afterwards was sealed or shipped until a restart. The seal now moves to the first run with a record to seal (BUG-0191).
- **A stream the coordinator refuses is logged when its subscription stops.**
  A producer whose subscription the coordinator stopped, on a fork, a gone or closed stream, or an acknowledgement ahead or behind, went on journaling with nothing said beyond the Host's degraded `evidence_shipping`; it now logs `host.stream.subscription_stopped` at ERROR with the code and the stream (BUG-0027).
- **A shared temporal decision refused because of an import gap says `history_incomplete`, and no longer promises a resolution that does not exist.**
  A run held through less than the checkpoint because of a gap was refused `history_stale`, which suggests waiting; it is now `history_incomplete`.
  The refusal and the `host.membership.import_gap` warning no longer say a snapshot or a change of the required origins resolves the gap: neither does, and a gap stays open (BUG-0128, in part).
- **A shared temporal decision reads only the origins the coordinator's verified checkpoint names.**
  After a coordinator suspended a member, or found it forking, the other members verified a checkpoint that no longer named it and still decided on the history they had imported from it.
  A shared decision's frontier and window now leave out every origin the last verified checkpoint does not name, and the Data Plane logs `temporal.origin_left_out` once per origin (BUG-0137).
- **A `shared-bounded` member imports as often as its staleness bound needs, and the staleness gauge never reads fresh before the first verification.**
  The Host verified a coordinator's checkpoint only on its one-minute membership pass, so the default `events.pull.max_staleness` of 10 seconds refused about fifty seconds of every minute with `history_stale`, with nothing behind.
  A `shared-bounded` member now imports on its own pass, every half of its bound within 2 seconds and a minute, and a bound below 4 seconds is warned at start (`host.import_bound_unmet`) (BUG-0130).
  `permguard_temporal_import_staleness_seconds` read `0` while the plane had never verified a checkpoint and refused every decision; it now reads the plane's age, at least past the bound it refuses on (BUG-0196).
- **`permguard pull` refuses an un-aliased policy both sides edited, instead of writing the remote's version beside it.**
  An un-aliased policy is named by its text, so an edit here and an edit on the remote left two ids for one policy: the pull wrote the remote's version beside the author's file, exited 0, and the next `apply` held both.
  The pull now refuses, naming the file as changed here and on the remote, and writes nothing; `pull --resolved` writes the remote's version beside it to fold the change into, or the policy can be given an `@alias` (BUG-0233).
- **The client certificate an mTLS development profile generates acts, and a certificate that maps to nobody is told what would map it.**
  Since certificates stopped granting anything on their own, the `client.pem` a `*-mtls` profile writes was refused `401` on every closed route.
  A development volume the server provisions (`autogenerate: true`, the `development` profile) now commits that certificate as its bootstrap principal when the volume commits none, logged as `authz.bootstrap_development`; above `development` the bootstrap stays an operator's, `permguard host grants bootstrap`.
  A certificate that maps to no principal is refused naming both ways in: the bootstrap commitment, or an access token of the Authority Plane (BUG-0066).
- **A member's stream cutover is sent even when its next key is already prepublished, and a paused shipment says why.**
  A member sent the cutover of a newly active key only while its ring held no key waiting to take over; a ring that prepublished its next key before the pass, as frequent rotations and the hourly default both do, never sent it, so the old pin never retired, the next re-pin was refused `membership_transition_refused`, and the decision log stopped shipping.
  The cutover is now sent once the active key is one the current pin published (BUG-0104).
  A shipment the coordinator cannot verify is logged at WARN as `host.stream.unverifiable` with its stream and epoch, and `host streams subscriptions` gives a paused subscription its reason, `unverifiable at membership epoch N`.
  A legacy decision spool's discontinuity also starts the successor's signer manifest afresh, so its first batch is no longer refused as a regression, after a restart as well (BUG-0061).
- **Revoking a ring's active key answers the ring's epoch after the run, and a coordinator re-pins its memberships at once.**
  A revocation with no waiting successor commits the revocation and the replacement's activation; its receipt named the first of the two epochs, so a client chaining on the receipt's revision was refused `409 revision_mismatch`.
  The receipt, a retry and a recovery now answer the epoch the ring is left at (BUG-0091).
  A revocation also wakes the re-pin pass: the memberships the Host coordinates are revised as soon as it commits, not at the next minute, so a `policy.mirror` member pins the replacement `control.attest` key at its next session instead of refusing every new head for up to a minute (BUG-0223).
- **The emergency floor holds readiness in a running server, and the volume's usage is published.**
  `storage.floors` was checked only by the start probe: once serving, a Host kept answering ready while its volume filled past the floor.
  The Host now opens its quota at start and judges the floor every 5 seconds; below the floor plus one journal write readiness is held, the Host reports `degraded: storage_floor` with the code `storage_free_bytes`, and it is released once space returns.
  The gauges `permguard_storage_free_bytes`, `permguard_storage_floor_bytes`, `permguard_storage_floor_ready`, `permguard_storage_used_bytes` and `permguard_storage_quota_bytes` publish the state, the volume measured again once a minute when the Host has a quota; a volume at or past `storage.quotas.host` is logged once per crossing, coded `storage_quota_exceeded`.
  A write past the Host quota is not refused yet: no writer is charged to it.
  The start now refuses `storage.quotas.<scope>.inodes: "0"` and a quota for a Plane that does not exist, such as `storage.quotas.planes.ghostplane`.
- **A member's `spool.bytes` and `spool.age` are held to one record, however fast decisions come.**
  The decision path read a measure of the stream up to ten seconds old, so with the coordinator down a member went on recording until about five to eight times `spool.bytes` was owed.
  The producer's measure now reports the unacknowledged bytes and the oldest unacknowledged batch; the log adds what it appended since and measures again as soon as either bound may be crossed, so at most one record lies past it.
- **`host config show --effective` says what the event stream's `max_bytes` and `segment_bytes` do not do.**
  On the Host event stream `max_bytes` bounds the records no required subscription has acknowledged, so with no membership the history is kept whatever it says, and `segment_bytes` sizes only the legacy journals; each setting now carries a `note` saying so (REST and gRPC), the start logs `config.setting_limited` when either is set, and the shipped templates say it beside them.
- **A restarted Authority Plane signs every status list past what it signed before.**
  Each change signed moves a list's `iat` one second past the last, so a burst of revocations ran it ahead of the clock by as many seconds, and the fixed lead a restarted process used dated its first list before one members already held, which they refused as a rollback.
  The highest `iat` signed of each list is now kept on the volume (`lists-signed.json`) before the list leaves the process, and a restart signs past it; a list whose mark cannot be kept is not signed.
- **A token naming a status list opened since the last fetch is served, not refused.**
  A Host verifying a remote Authority Plane's tokens refused one whose list it did not hold yet, `401 invalid_token`, until its next scheduled refresh, 15 to 30 seconds later: the first token of a new Authority Plane and every list rollover.
  Such a token now wakes the refresh at once, at most once per list in five seconds, and the request waits up to two seconds for it; still not held, it is answered `503` with `Retry-After: 1`, `UNAVAILABLE` over gRPC, never `401`.
- **Every documentation URL the product ships reaches a page.**
  The chart's alert runbooks pointed at pages the documentation site never built (`/observability`, `/decision-logs`, `/data-plane-mirrors`, `/authorization-check`); they now point at the operations commands, the evidence, Data Plane and Authority Plane pages, and a conformance test fails when a URL in the chart, the READMEs or a shipped configuration names no page the site builds.
- **The development and Docker configurations let the README read decisions back.**
  Evidence reads take `evidence.read`, which no shipped configuration granted, so `permguard decisions list` in the README and `examples/basics` was refused `unauthenticated`; the all-in-one's development, Docker and lab configurations now grant it on `plane/control/*` beside the catalog operations, and a test holds every shipped configuration that opens the catalog to it.
- **A change carrying a revision read from a deleted or renamed zone or ledger is never applied to the one that took its name.**
  A record created under a name another record held started again at revision 1, so `--expected-revision` read from the old record matched the new one.
  The catalog now keeps, beside each index, the highest revision each name reached (`names.json`); a record created or renamed under a name starts above it, so the stale revision is a `revision_conflict`.
  Without `--expected-revision`, `zones` and `ledgers` `update`, `archive`, `restore` and `delete` send the change for the record they read, by its ids.
- **An archive import is answered by its `request_id`.**
  A retry of an archive import that succeeded was refused `409 name_taken`, the same `request_id` with another name kept a second archive, and an empty one was accepted.
  An archive now keeps the request that imported it: a retry of the same request is answered with the archive, the same id asking another import is `409 request_id_reused`, and an empty or overlong `request_id` is `400` for `archive` and `re-home`, over REST and gRPC.
- **`migrate plan` and `migrate run` refuse a `--legacy` location that is not a directory.**
  A mistyped or missing location was planned, then run as "nothing to migrate", exit `0`, spending the plan and leaving the real legacy data unmigrated; it is now refused, exit `64`, naming it, for `keys`, `audit` and `decisions`.
- **`decisions export -o json|yaml` refuses `--since` and `--decision` instead of ignoring them.**
  The archive held every decision of its scope whatever the filters said, while the terminal form applied them; an archive is the whole signed snapshot `decisions verify --file` checks, so the filters are now refused there, exit `64`, and the terminal report still applies them.
- **The decision evidence contract says what the reads answer.**
  `evidence-decisions.json` claimed `proof` took `1` or `yes` and that `limit_records` won over `limit`; the server refuses both, and the contract now says so. Both reads document `404`, `stream_unknown` or `scope_unknown`, and `503`, and a test checks every documented value and status against the router.
- **`decisions signers` asked for a ledger says why and how to name a run.**
  The signer manifest is per producer run, as `decisions list` prints them (`pdp`, `instance`); a Host run named that way is answered from the consumer.
- **A request routed during `shutdown.deregister_delay` is served.**
  The Planes entered Draining before the delay, so every domain route answered `503 plane_not_ready` while the listeners stayed open for nothing.
  They now keep accepting work through the delay and enter Draining when intake stops; `/readyz` and each Plane's gRPC health answer not ready from the start of the delay.
- **The Control Plane is ready only once its ledgers and its signing key verify.**
  A ledger's `FORMAT` and refs were checked on its first request, so a Control Plane holding an incompatible or damaged ledger answered ready and failed that request.
  Before the Plane reports ready, every ledger of the catalog must carry this build's `FORMAT`, or hold nothing yet, and every ref must read and name a head the store holds; where the git-like store is served, `control.attest` must have an active key.
  What does not verify keeps the Plane in `load`, named under `ledgers` or `control.attest` (`control.ledgers_unverified` at WARN); the check runs again every minute, so a repair makes it ready without a restart, and a ledger damaged later is reported as degraded.
- **A member with a short `evidence_shipping_lag` no longer drops out of readiness on every ship pass.**
  A member ships once per 60s membership pass, so a record waiting for the next pass was counted as a stall, and an objective under about 75s made a healthy member `degraded: shipping` and not ready between passes.
  A stream is now stalled, and the objective's hold applies, only past 75s, one ship pass and one watch pass, whatever the objective; an objective whose margin is below that is said at start (`host.objective_below_ship_pass`): declare at least 94s.
- **The Dogwood session example denies a read after a logout.**
  `examples/dogwood-session-access` wrote "no logout since the login" as a second conjunct, `formerly within 1h Login… && !Logout…`, which tests only the occurrence being decided, a read, so a logout never ended the session; its policy is now `!Logout… since within 1h Login…`, with a case and a fixture for the logout, and How it works shows the same.
- **A version 2 Dogwood event refused for a field names `fields.…`, the member the caller sent.**
  A mistyped field, a top-level field the build cannot carry and a contradicted pin were named `logged.…` or `request_context.…`, bags a version 2 occurrence does not have and may not send.
- **A member can end a membership whose coordinator no longer acknowledges it.**
  `host members revoke plan` and `revoke run` on a member Host, for a membership it holds as a member, ask the coordinator to revoke it, and when the coordinator does not acknowledge, unreachable or answering as another Host after its own identity reset, end it on the member as `orphaned`: its subscriptions are dropped and a new membership to the coordinator's new identity takes its streams. A member whose coordinator answers as another Host, or under a key no pin names, is refused `session_refused` (class `conflict`) naming a possible reset and these commands, and logs `host.membership.coordinator_changed` at WARN at every pass.
- **A signed-response request whose digest cannot be taken is the caller's to fix.**
  A request carrying `request_nonce` whose canonical form cannot be taken, an integer past ±2^53 in its context or properties, is refused `400 value_unrepresentable`, naming why, before anything is decided or recorded, where it was refused `503 response_signing_unavailable` as though the plane could not sign.
- **PDP discovery offers signed responses only where a caller can be authenticated.**
  On a listener that authenticates nobody, no verified client certificate and no bearer token it accepts and verifies, every signed request is refused `401`, so the native discovery document no longer lists `urn:permguard:pdp:v1:signed-response` there and publishes `response_signing.state: disabled`, over REST and gRPC.
- **An empty `request_nonce` is refused over gRPC as over REST.**
  `request_nonce` is a proto3 `optional` field in `permguard.data.v1` (wire-compatible): a nonce present and empty is refused `invalid_argument` over gRPC as over REST, where gRPC took it for none and answered unsigned; an absent one asks for nothing.
- **The code registry says how every produced code travels.**
  `response_signing_unavailable` is registered as a refusal of class `unavailable`, and `conflict`, `interface_retired`, and the stream acknowledgements `closed`, `fork`, `gone` and `unverifiable`, which paths produce, are no longer registered `unused`; a conformance test now fails when a code registered `unused` is produced by any source. The native PDP contract declares `401` and `403` on both evaluation routes.
- **A request head is bounded in fields too, `limits.header_fields`, the same on HTTP/1.1 and HTTP/2.**
  The 100-field bound that refused an HTTP/1.1 head of more fields with a bare `431`, while HTTP/2 served it, was hyper's undocumented default; it is now the setting `limits.header_fields` (`PERMGUARD_LIMITS_HEADER_FIELDS`, default 100), applied to both protocols. HTTP/2 answers a head past it `431` with the surface's error body, class `validation`, code `header_fields_exceeded` (`INVALID_ARGUMENT` over gRPC); HTTP/1.1's parser answers a bare `431` before any request exists (owner decision of 2026-11-19).
- **What a retired identity left unshipped is stated at every start and listed.**
  A stream an identity reset retired left on the volume with records no subscription acknowledged can never ship, as its memberships ended with the identity and its batches name it: every start logs it at WARN (`host.stream.retired_unshipped`, with the stream, the resource, the retired `host_id` and the record count), and `host streams list` shows the resource `retired`; the Host stays serving (owner decision of 2026-11-19). The retired journals are only read.
- **An online identity reset seals and closes the streams before it retires their rings.**
  Every decision and event record appended is sealed while the rings that sign it are active, and the streams take nothing more until the server restarts under the new identity: under `decisions.log.mode: required` a decision is refused `decision_unrecordable`, where it was answered and journaled into a run nothing could seal any more. Streams that cannot be sealed refuse the reset, the identity unchanged. The shutdown drain after a reset no longer needs the retired identity: it ships nothing and marks what is behind.
- **Under dual control, an offline-planned identity reset needs two approvals.**
  `host identity reset plan` authenticates nobody, so its planner, `cli`, counts for no one: the plan requires one approval more than its operation does, each by a distinct holder of `identity.admin`, so no one holder approves and runs it alone; the plan's output says why.
- **`scripts/cli-tour.sh` starts on Linux, and every tour starts from a new volume.**
  Its working directory's `mktemp` template had no `X`, which GNU `mktemp` refuses; and a container or volume an interrupted run left behind, with its administrator, is now removed before the tour starts, where the tour reused it and failed at its second step.
- **`ops/administrative-surface.md` names today's paths and authorization.**
  The catalog is `/catalog/v1/zones`; every route decides by the caller's Authority Plane token and its scopes, administered with `permguard authority`; the only offline commands are the ways back in, `host grants bootstrap` and `authority admin-key`.
- **A Host starts again after an identity reset, with its configuration unchanged.**
  The audit pseudonym key and the zone keys derive from the `host_id`, which a reset changes, so the next start refused them as a key changed under the same `key_version` / `zone_key_version`; a key witness is now the Host's (`<version>@<host_id>` in `operations/state/audit-pseudonym-versions` and beside the decision spool), the new Host records its own under the configured versions, and a witness written by an earlier release is adopted when it matches, or attributed to the retired identity when the volume holds one. Without a reset, a key changed under its version is still refused.
- **`host identity reset plan` and `reset run` work without `--server-config`, as their help says.**
  An offline command checks every setting it reads but no longer requires a listen address, which it never binds; a refusal names `--server-config` only when it was given, and the configuration read from the environment otherwise.
- **`host identity show` prints the fingerprint a join pins, after a rotation as before it.**
  `GET /host/v1/identity` and gRPC `GetIdentity` gain `first_fingerprint`, the epoch-1 key's, which `host members join --pin-fingerprint`, `host identity verify --fingerprint` and an invitation handoff name; `fingerprint` is the current key's everywhere, the verification answer (`POST /host/v1/identity/verify`, gRPC `VerifyIdentity`) included, which gains `first_fingerprint` for the pin it proved and used to call it `fingerprint`. A join whose pin is not the handoff's names the fingerprint it expects.
- **A member Host running both Planes ships its decisions and events to its coordinator again.**
  Since 0.1.12 the local ship task fenced every run first and a `decisions.ship` or `events.ship` membership shipped nothing; a membership's task now takes the stream's runs from the local task, and the local task reads every run, whatever fences it, so the coordinator and the Host's own Control Plane both receive every record (DEC-0034 option A). The local task also ships the run opened before its first pass, which it used to leave behind.
- **A member that re-joins with the same ship task ships again.**
  A run fenced by a membership that ended, revoked, rejected or expired, is rolled over at the next pass of a live ship task covering the stream, where it held the stream for good and nothing was shipped or reported; a stream whose open run another live membership holds is named on health, `degraded: evidence_shipping`, and logged at WARN (`host.stream.run_held`).
- **Records no membership will ship are stated.**
  A run written before any membership covered the stream, fenced by the local task, or by a membership that ended, is logged at WARN (`host.stream.run_unshipped`) with its record count and the reason, once per run and process: its batches name the fence they were sealed under, so they are kept on the member and never sent under another membership's name.
- **A member adopts a revocation, a suspension or a resumption within one pass.**
  Every pass, a member asks its coordinators for the manifests of its pending, active and suspended memberships, so what an operator decides on the coordinator is held on the member with no `host members sync` on the member, and a resumed membership ships again at the same pass; `host.membership.synced` is logged when one moved.
- **The reason of a membership change is recorded.**
  The `reason` given to reject, suspend, resume, fence, plan a revocation or revoke a membership is a fact of its audit record, where it was accepted and kept nowhere; a reason shaped like a token, a key or a proof is refused `400 invalid_argument`.
- **A join asking for a member name another live member Host holds is refused `member_name_taken`.**
  The joining Host gets class `conflict` with code `member_name_taken`, over the command line (exit `64`) and in `host.join_refused`, as an approval or a rename does, where it got `enrollment_refused` with nothing about the name; every other enrollment refusal keeps `enrollment_refused`.
- **A coordinator address is `https://<host>:<port>` and nothing else.**
  `host members invite create --coordinator-address`, and the coordinator address a handoff carries, refuse a path, a query, a fragment, user info, a missing or empty host, a missing port or one outside 1 to 65535, and a host that is neither a DNS name nor an IP address (an IPv6 one in brackets); the command exits `64` before an invitation is created, and `host.join` refuses such a handoff at start naming the address, where the join was tried and reported as the coordinator refusing.
- **A `zone.secrets` member is alive while it is reachable, and receives a new root version within one pass.**
  Every pass, a member asks its coordinator the root version it delivers at, on a session that carries no key: a member whose only task is `zone.secrets` is no longer suspended for dormancy minutes after receiving its keys, and a root moved to a new version reaches every member at its next pass instead of waiting for a new manifest. The member view's `zone_receipts[].behind` (REST and gRPC) says when a member's keys are older than the root.
- **A `zone.secrets` task that could never deliver is refused when it is offered.**
  An invitation or approval of one whose selector names neither a zone nor a ledger by ids, or whose `resource_types` are not exactly the purpose its resource takes, `*` included, is refused `400 invalid_argument`; a Host holding no coordinator root neither invites for it nor approves it (`task_unserved`); and the coordinator logs why it refused a member's key request.
- **`check` refuses an answer that is not a decision.**
  A `200` whose body has no `decision`, or one that is not a boolean, exits `70` with `decode_failed` and prints no decision, where it was printed as a deny with exit `0`; under `-o json` and `-o yaml` the refusal document is printed.
- **`check` in a workspace says when the document names only another zone or only another ledger.**
  The warning that a named store is overridden by the workspace's is given for a half-named store too, on stderr, where the half was dropped in silence.
- **The offline building commands need no configuration file.**
  `validate`, `refresh`, `plan`, `status`, `test` and `apply` run with no home directory, on the default or `PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE`, and do not read the configuration file when the variable is set; a file that is there and does not read is still refused, since its other settings would be ignored in silence.
- **Every command's description in a `Commands:` list is one sentence.**
  What more a command has to say is in its own `--help`, before its examples; a test refuses a description of more than one sentence or past 110 characters.
- **Under `-o json` or `-o yaml`, a command line the parser refuses is a document too.**
  An invalid value, an unknown flag, a missing argument or subcommand prints the `{class, code, message}` document every other refusal prints, wherever `-o` is written, where it printed clap's text; without `-o`, and for `--help` and `--version`, nothing changes.
- **What the parser says is coloured by the stream it is written to.**
  A refusal on standard error is coloured when standard error is a terminal, never because standard output is; `NO_COLOR`, `CLICOLOR_FORCE` and `CLICOLOR=0` are honoured.
- **`completion` ends cleanly when its reader stops early**, as `| head -n 1` does, where it exited `70` on the closed pipe.
- **`decisions get` and `decisions signers` refuse `--verify`, `--keys`, `--decision` and `--since`**, which they shared with `decisions list` and ignored, so a `--verify` never reports a check that was not made.
- **A clone URL or a ledger reference with a query or a fragment is refused.**
  `clone http://…/shop/orders?view=1`, `…#top` and `checkout origin/shop/orders?view=1` name the query or fragment and exit `64`, where the ledger was recorded, and a folder created, as `orders?view=1`; a zone or ledger must be a name the catalog accepts, or an id.
- **`permguard test` answers as the plane would.**
  A case decided by a policy without an alias passes, the policy named by its id, where it was reported as drift; an identity the workspace does not hold still is. A history event whose `store` names another zone, ledger or profile than the request's is refused as the plane refuses or ignores it, `ledger_not_served` or `profile_unknown`, naming the event's file, where it was used to permit; and every refusal of a history event names its file.
- **`permguard test --remote` refuses what it cannot ask, and stops on a plane nobody reaches.**
  A case that decides against a temporal profile is refused by name with `64` before anything is sent, where every Dogwood case failed with `payload_malformed: unknown field store`; run it offline. A data plane that does not answer stops the run with `69` naming it, where every case failed and the summary claimed it was asked.
- **`permguard test` takes a case path that is absolute.**
  A file or folder inside the workspace, named absolutely or relative to `-w`, runs; one outside is refused naming the workspace, where an absolute path was refused as "a store path".
- **A Cedar comment stays with the policy it was written for.**
  A comment on the line of a policy's `;` is that policy's, where it became the next policy's first line; the comments after a file's last policy are the last policy's, where they were dropped; and a file `clone` writes ends with a newline. A single-policy file round-trips through `apply` and `clone` as written, and `plan` reports an edit of a note as an update of the policy it is on. A policy with such a comment is one update after the upgrade, its id unchanged; every other policy keeps its bytes and digest.
- **`pull` lands a remote edit in a CRLF workspace.**
  A policy or a schema a Windows checkout wrote with CRLF endings is compared as the build reads it, and the incoming text is written in the file's own line endings, where the pull stopped with "the policy to advance is not where the last build read it" or reported a conflict; a real local edit is still a conflict.
- **A repeated policy or alias in one file is named once.**
  The same policy three times in one file is one problem, "appears more than once in it"; an alias declared twice in one file names the file once; across two files, both are named as before. With `workspace.one_policy_per_file`, the second policy is placed at its first annotation or keyword, past any comment, and its column counts characters.
- **A `.permguardignore` pattern excludes what `.gitignore` would.**
  `*`, `?`, `**` and character classes are read as `.gitignore` reads them, so `cedar/drafts/*.cedar`, `*.cedar`, `cedar/drop.*` and `**/drop.cedar` keep their files out of the build, where they matched nothing and a draft meant to stay out was compiled, pushed and enforced; name and folder entries are unchanged. A negated entry (`!…`) and a pattern that does not compile are refused, naming the line.
- **A UTF-8 byte order mark no longer breaks a workspace file.**
  The manifest, policies and schemas, `.permguardignore`, test cases, requests and events, and `check -f` (a file or standard input) read a file that starts with one as the same file without it, so a Windows editor's files validate, test and decide; a policy has the same id and digest with or without it.
- **`init` writes only a workspace its own `validate` accepts.**
  Any name is written as itself, quoted, where `team: billing` or `#c` wrote a manifest that did not parse; a language named twice is one partition; and a language it cannot write a valid manifest for, `dogwood` today, is refused with exit `64` and nothing written, where it printed `Initialized.`. A directory that already holds a manifest is adopted as before.
- **The command line's configuration file refuses a key no setting reads.**
  A misspelled key such as `controlPlane.endpont` or `tls.caFIle` was ignored and the command went to the default endpoint; now every unknown key is named and the command exits `64`, before anything is asked of a plane, `config show` included.
- **`PERMGUARD_TLS_SKIP_VERIFY` is read by the commands that use TLS, and names itself.**
  `version`, `completion`, `config` and every command over plain HTTP run whatever it says; a TLS command refuses a value other than `true`, `false`, `1` or `0`, or an empty one, naming the variable, where every command exited `64` naming `--tls-skip-verify`. `1` and `0` are now accepted.
- **A TLS server name no certificate can carry is refused where it is given.**
  `config set tls.server_name` refuses it and leaves the file unchanged; `--tls-server-name`, `PERMGUARD_TLS_SERVER_NAME` and the file's `tls.serverName` are refused naming their source with `64`, where every TLS command exited `69`.
- **A `host` command with no Host endpoint says so.**
  It names `--host-endpoint`, `PERMGUARD_HOST_ENDPOINT` and `permguard config set host.endpoint`, where it reported an empty endpoint that did not parse; the same holds for any endpoint nothing configures, and the help no longer says no command takes `--host-endpoint`.
- **`discover --timeout 0` and `inspect --timeout 0` are refused** naming `--timeout`, where they silently waited one second.
- **An event read's `since` and `until_time` are instants.**
  Any RFC 3339 instant is accepted and compared in UTC, so `2026-10-20T17:27:13+02:00` and `2026-10-20T15:27:13Z` select the same records, over REST and gRPC; anything else, `yesterday` or a bare date, is refused `400 invalid_argument` naming the parameter, where it answered `200` with an empty or a full page. `permguard events list --since/--until` refuse it before sending, as `decisions list --since` does.
- **The event discovery document publishes the filter names the read takes.**
  `filters` names `event_type`, which a read repeats to ask for several types, where it named `event_types`, which every read refused; the list is the one the read itself checks against.
- **`events verify` and `events list --verify` by zone and ledger name verify what the same read by ids verifies.**
  The names are resolved to the ids the records carry, from the workspace or the catalog, before the records are checked; a read the catalog does not answer is checked as typed, so a read by ids is unchanged.
- **A coordinator with connected members drains in moments.**
  On a stop, every listener now ends its long-lived peer channels, a member's `policy.mirror` watch among them, with `UNAVAILABLE`, which the member reads as "open it again later"; the drain no longer waits for them until `shutdown.drain_timeout`, so the process exits `0` and releases the volume lock at once instead of exiting `75` after the whole budget.
  When the drain budget is spent before the shipping pass runs, the streams behind are still marked `unshipped` for the next start, and the reason says the pass never ran, rather than "before any stream was shipped".
- **A connection that withholds its request body no longer holds the request budget, and the probes always answer.**
  A body that stops arriving is cut after `limits.header_timeout` without a new part, not after the whole `request_timeout`; and `/health`, `/healthz`, `/readyz`, `/livez` and the gRPC health check answer outside `limits.concurrent_requests`, so a surface whose budget is held is still seen alive and asked whether it is ready.
- **A catalog change that changes nothing moves no revision.**
  A rename of a zone or a ledger to the name it has, a restore of an active ledger and an archive of an archived one, at the revision expected, are answered with the record as it is: the revision and `updated_at` stay, the trail records nothing applied, and a client holding that revision can still change it.
- **A catalog change's `request_id` is at most 128 bytes.**
  As the Host API bounds it; a longer one, or one carrying a control character, is refused `400 invalid_argument` before anything is recorded, where an id over 256 KiB was answered `503` "corruption". The catalog contract and the proto state the bound.
- **`zones list` and `ledgers list` report a page as a page.**
  `--size` alone answers `page: 0`, and an empty page says it is one instead of calling the catalog or the zone empty.
- **An unknown query parameter is refused naming the request.**
  A catalog delete was told its parameter "is not a parameter of this read".
- **Workspace commands report a plane's answer as every other command does.**
  `pull`, `verify`, `clone`, `checkout`, `apply` and `remote add` turned every remote failure into `validation`/`usage`, exit 64: an unreachable plane now exits 69 with class `unavailable`, a denial at the gate carries its code (`unauthenticated`, `forbidden`) and no class, and a plane's refusal its own class and code, over REST and gRPC alike; messages no longer carry a `(class/code)` suffix.
- **`--tls-skip-verify` is refused over `grpcs://` only.**
  A plain `grpc://` endpoint has no certificate to verify, and the flag is accepted there as over `http://`.
- **The client's token is cached beside the configuration file the command reads.**
  `tokens/` next to the file `--config` or `PERMGUARD_CONFIG` names, `~/.permguard/tokens/` with the default one, so a command run with another configuration keeps nothing under the home directory.
- **A client certificate with more than one Common Name is matched by no `cn:` entry.**
  The allow list read the first Common Name only, so `CN=local-operator, CN=intruder` passed where `CN=intruder, CN=local-operator` did not; such a certificate is now named by its `dn:` or `sha256:` alone.
- **A listener that declares its own TLS terminator admits bearer tokens.**
  `tls.terminated_upstream: true` in a listener's own block, as the template shows, was checked at start and ignored by the bearer rule, which read only `public.tls.terminated_upstream`; either form now admits a token over that cleartext socket.
- **The rule between a client certificate and a bearer token is written down.**
  A request presenting a bearer token is decided by it whatever certificate the connection carries: a token that does not verify is refused `401 invalid_token`, a valid one acts as its account, and the audit record names its principal.
- **A null `dataPlane.mirrors.servers` is refused as retired.**
  `servers: ~` and `servers:` started as if the key were absent; they now stop the start with the retirement message, as a list does, and an unknown field under `dataPlane` no longer offers `servers` among the valid ones.
- **A refused boolean setting names every spelling it reads.**
  `true`, `yes`, `on` and `1`, and `false`, `no`, `off` and `0`, are read as before; the refusal of anything else now says so instead of "expected true or false".
- **A too-short event retention is refused by its own key.**
  The start check names `dataPlane.events.retention.minimum` and states the figure it falls short of, the build's default look-back plus `allowed_lateness` and `clock_skew`, instead of a key that does not exist and the loaded policies; `config.template.yml` describes the same bound.
- **A membership's lease bounds and task limits are each at least 1.**
  An approval whose lease policy sets `offline_grace_seconds` or `clock_skew_seconds` to `0`, and an invitation, a join or an approval whose task sets `max_body_bytes`, `max_batch_records` or `retention_seconds` to `0`, are refused `400 invalid_argument` naming the bound, as the contract's `minimum: 1` states; a manifest read back with such a value is refused too.
- **The event signers asked by name tell nobody which zones and ledgers exist.**
  `GET …/events/v1alpha1/signers` and `GetSigners` answered an existing name `200` and a missing one `404 scope_unknown` to anybody; asked by name they are now gated as the event reads are, `evidence.read` on the ledger, so a caller who may not read it gets the same refusal either way. Asked by ids they stay open.
- **An event read of ids nothing ever held is `scope_unknown`, not an empty page.**
  As the decision read already answered; a ledger deleted from the catalog keeps its events readable by its old ids.
- **The shipped configurations name the grant the evidence reads take.**
  The decision and event reads are `evidence.read`'s, which no configuration grants publicly; each `config*.yml` says so beside its public grants.
- **A workspace command that dies no longer leaves the workspace locked.**
  `.permguard/lock` is now an operating system lock, released however the command ends, `SIGTERM` and `SIGKILL` included; the file stays between commands. A lock a live command holds is still honoured, refused as `unavailable` `workspace_locked`, exit 69, not as a usage error.
- **A failed `clone` leaves its destination as it found it.**
  A folder the clone created is removed, an empty folder that was there keeps nothing the clone wrote, and the same clone can be run again; a folder that is not empty is still refused and left untouched.
- **A clone of an empty ledger can apply at once.**
  It holds the manifest `init` writes by default, so the first `apply` creates the ledger's history as the clone announces; `checkout` of a ledger with no history asks the server for its ref instead of reading the wording of a failed pull.
- **A failed `checkout` leaves the workspace configuration unchanged.**
  A remote it names and does not know is remembered only once the checkout succeeded.
- **`remote add` and `checkout` refuse a remote name a reference cannot carry.**
  A name is ASCII letters, digits, `.`, `_` and `-`, beginning with a letter or a digit, at most 63 characters; `a/b`, the empty name and names with spaces or control characters are refused with exit 64.
- **A decision export and `decisions get` reach every record of their snapshot.**
  The Control Plane answered as a page's `high_watermark` the frontier that page reached, so a read bounded by the first page's watermark ended at the second page: an export wrote two pages as complete, and `decisions get` found nothing past the first thousand records. It now answers the snapshot's end, every producer's, as the events read does.
- **`events verify` and `decisions list --verify` attest a Host's records whichever spelling its id takes.**
  A batch names its producer as UUID text and a record as 32 hex digits, and the two never compared equal, so no Host-shipped record was ever included; `--pdp` and `--instance` also accept the UUID text.
- **A batch signed by a key not given is reported as such.**
  Verifying a view fed by several producers with one producer's keys counted the others' batches as failed signatures; they are now `signatures_unkeyed`, and their records are named as signed by a key not given.
- **A decision read refused by the server keeps the server's class.**
  `decisions list`, `export` and `get` on an unknown zone or ledger print class `not_found`, code `scope_unknown`, over HTTP and gRPC, instead of `validation`.
- **`decisions verify --file` and `events verify --file` read the declared format first.**
  An archive of another format is refused as `*_export_type_unsupported` whatever its shape, a file that begins as JSON reports its JSON error, and nesting deeper than 128 levels is refused at once instead of after minutes in the YAML parser.
- **The command line built with `--features pkcs11` carries the `pkcs11` custody again.**
  Since 0.1.33 the feature named a package the command line no longer links, so every offline command on a volume whose keys are in a token was refused as "built without it"; it now turns on the custody through `permguard-offline`.
  A conformance check refuses any feature that turns on a dev-dependency alone.
- **`permguard host holds list` reads a volume restored for forensics.**
  It was refused with the commands that write; it now lists the holds and writes nothing, and `host holds add` and `release` are still refused on such a volume.
- **The command line's offline audit records carry the release version.**
  `host grants`, `host holds`, the identity reset, `restore` and `migrate` stamped their records and their offline configuration with the workspace version, `0.1.0`, on every released binary; they now carry the version `--version` reports, as the server's records do, and so does the token-status refresh's `User-Agent`.

### Added

- **The effective configuration lists the public grants in force.**
  `GET /host/v1/config/effective`, `GetEffectiveConfig` and `permguard host config show --effective` carry `public_grants`, each with its operations, selector and resource types.

## [0.1.33] - 2026-11-17

### Added

- **The Data Plane embedded in a Rust application.**
  `permguard_data_plane::embedded` starts a Data Plane inside another process, with no Plane listener and on the application's own Tokio runtime: the application composes the Host, its identity, rings, streams, zone keys and the `policy.mirror` tasks it serves, and hands it to `DataPlane::builder(..).start()`.
  The running Data Plane decides through the same pipeline both transports use, authorized on the exact ledger before any policy is read, records its decisions on the Host's streams, mirrors over the Host's tasks, and reports its readiness from the same lifecycle a server does.
  `shutdown` drains every service before stopping it, within the budget it is given, stops included, and returns what it could not finish; a runtime dropped without it stops its services without draining.
  One process embeds one Data Plane, since the evaluation path and the decision log are composed once per process.
  It carries the languages its build selects, with the `cedar`, `rego` and `dogwood` features of `permguard-data-plane`, none by default: built with none it refuses to start, and with `dataPlane.events.enabled` and no `dogwood` it says so.
  A runtime its assurance profile requires isolated runs in a supervised worker once the application calls `permguard_data_plane::serve_if_worker()` first in its `main`; without it such a partition is refused at load, never evaluated in process.

### Changed

- **Each Plane's binary is built from its server package.**
  A Plane is now two packages: its domain, which serves nothing and listens nowhere, and its server, which holds its routes over HTTP and gRPC, its module and its binary.
  Building from source names the server package: `cargo build -p permguard-authority-plane-server --bin permguard-authority-plane`, `-p permguard-data-plane-server --bin permguard-data-plane`, `-p permguard-control-plane-server --bin permguard-control-plane`.
  Every binary, image, archive and shipped configuration keeps its name and its place.
  `task plane:run` and `make plane-run` build the server package accordingly.
- **Each policy language is a package, and a build chooses the languages it carries.**
  `permguard-language-core` holds what a language is and the request model, and links no engine; `permguard-language-cedar`, `permguard-language-rego` and `permguard-language-dogwood` each wrap one; `permguard-evaluator` holds the evaluating half.
  `permguard-languages` is the catalogue, with one feature per language (`cedar`, `rego`, `dogwood`, all on by default) and an `evaluate` feature for the evaluating halves, the routing and the supervised worker; every path it offered before is where it was.
  The Control Plane builds every language without `evaluate`, so it validates what a push carries and links no evaluating half: Dogwood validates a partition with the analysis its evaluating half is built on.
  A build with one language runs that language's golden vectors and corpora without the other engines, and its startup check accepts it: the catalogue offers a manifest only the inputs of the languages it carries (`task test:profiles` runs every profile, each built apart).
  The control client depends on the request model alone and compiles no policy language.
  The shipped binaries carry the same three languages and decide exactly as before: every language descriptor and its digest are unchanged.
- **`permguard-control-client` is `permguard-client`, and selects what it carries.**
  The client library takes the name of what it serves, every surface of a Host and its Planes, and carries nothing by default: a feature per surface (`catalog`, `notp`, `decisions`, `events`, `pdp`, `temporal`, `host`, `authority`, `documents`) and per transport (`http`, `grpc`), `full` for them all.
  Built for REST alone it links no tonic and no generated contract; a URL naming a transport the build does not carry is refused by name, and a surface with no transport does not compile.
  The verified local mirror is `permguard-mirror`, with no network in it, and the round over a Host's mirror tasks is `permguard-sync`: the Data Plane's domain, and an embedded Data Plane with it, links no network client, no tonic, axum, hyper or rustls.
- **The canonical forms are a package of their own.**
  Strict JCS, the Merkle root and the RFC 3339 instants are `permguard-canonical`, a package with no I/O and no runtime: `permguard-language-core` builds on it and no longer reaches the Host's events or its stream engine.
- **A decision record and an event record are selectable without their storage.**
  `permguard-decisions` and `permguard-events` build the normative model, record, chain and envelope, with no feature; the durable spool and journal are their `storage` feature and the Host stream registration their `stream` feature.
  A verifier links the model alone, with no Host stream engine; no record, digest or envelope changes.
- **A Host is composed without a server.**
  `permguard-runtime` holds the composition that opens a Host on its volume and registers its Planes, with the services the Host runs for itself; it binds no listener, installs no signal handler and links no network client.
  What reaches outside the process is an adapter the build composes, the peer sessions, the Authority Plane's client, the process's signals and the listeners it publishes: a server composes them all, and every command and start runs the code it ran.
  The KMS custody is the `kms` feature of `permguard-offline`, which the server and the command line select; a build without it refuses that custody by name.
  The migrate commands are plain values there, and a `clap` subcommand only with its `cli` feature: the headless runtime links no argument parser.
- **The default implementations are selected by name, and a one-worker profile is supported.**
  `permguard-std` has no default bundle: every build names the implementations it links, so `provision`, which can mint a certificate authority, is in a server's build and in neither the command line's, Permguard Admin's nor the headless runtime's.
  The pool a request's partitions fan out on holds no more workers than `PERMGUARD_EVALUATION_CONCURRENCY`, and none at `1`: an embedded Data Plane configured for one evaluation at a time runs one evaluating thread, with the same answers.
  Unset, the setting is the machine's cores and the pool is sized as it was.
- **Every embedded profile is proven outside the workspace.**
  `fixtures/embedded-application` is an application of its own workspace that names `permguard-data-plane` alone; `scripts/check-embedded-fixture.sh`, run by `task test:profiles`, resolves, builds and tests it with no language, with each one alone and with the three.
  Each profile is held to what it may link, to a budget of packages, 80 with no language and 153 with Cedar where the Data Plane linked 418, and to what it decides: one language decides the example narrowed to it, a build with no language refuses to start, and one without Dogwood refuses an event history.
  Its reference application reports what each profile holds, memory, threads and shutdown, through `task measure:embedded`, and the gate holds it to six threads under the one-worker profile, where it measures two against twenty-six by default.
  The embedded temporal interface is proven on the repository's Dogwood example, as one history decided in order, in the workspace and in the build that carries Dogwood alone.
- **The decision point's kernel is `permguard-evaluator`.**
  `permguard-pdp-core` is renamed, with every consumer: one package, no shim, the same code.
  The evaluating contract, the engine value, the remembering role and the warm budget move beneath the languages, into `permguard-language-core`: a language package no longer links the kernel, and the kernel selects a language by a feature, `cedar`, `rego` or `dogwood`, none by default.
  It gains the surface of an application that embeds no Data Plane: `Evaluator::builder().engine(..).load(policies)?.build()?` and `evaluate(&request)`, a decision with what permitted or refused it and why it failed, with no side effect and no Host, store, ledger or log in the build; what an application loads is `Provenance::Validated`, never a verified ledger, and a language that decides on history is refused by name.
  The pool the partitions of a question fan out on is its `threads` feature, which a Plane selects: without it the kernel starts no thread.
  Its languages are `cedar` and `rego`; Dogwood, which decides against a history, is validated by its own package and decided by the Data Plane.
  It reads no wall clock; the monotonic clock is read to measure an evaluation and against a deadline its caller sets, which `Evaluator` never does.
  It does not build for `wasm32-unknown-unknown`: a browser target is future work, not claimed.
- **An evidence model links no Host.**
  `permguard-decisions` and `permguard-events`, built with no feature, are the record, its chain and its signed batch, and link no Host: a batch is framed by `permguard_objects::jws`, the one framing the Host's typed signer writes too, and its key is selected by `permguard_objects::crypto::thumbprint`.
  `storage` and `stream` remain the only way either reaches a Host, and a Host's typed signer signs a batch only in a build with one of them.
  The `evaluator` feature of `permguard-decisions` adds `answer`, the record's answer from an evaluator's: its outcome, causes, cited policies and reason code, the mapping the Data Plane records with.
  `permguard_evaluator::engines` names the engines a build selected, and `fixtures/evaluator-application` proves each profile of an application that embeds the evaluator alone, outside the workspace.
- **The Data Plane's capabilities are features, none by default.**
  `permguard-data-plane` with no feature is the evaluator and the request model, and links no Host, ledger, log or asynchronous runtime.
  `local-ledger` brings the Host's handles and the decision path against a verified mirror, `sync` the round over the Host's `policy.mirror` tasks, `decision-evidence` the decision log, `event-evidence` the temporal interface; there is no `full` feature.
  An application that names `permguard-data-plane` with `default-features = false` now names the capabilities it uses, and `permguard-embedded`, which always carries `local-ledger`, has `sync`, `decision-evidence` and `event-evidence` of its own.
  A capability a build does not carry is refused at start by name: `dataPlane.decisions.log.enabled` without `decision-evidence`, `dataPlane.events.enabled` without `event-evidence`.
  The standalone Data Plane, the all-in-one and their images carry every capability, as before.
- **The server is a kit, and a program selects what it owns.**
  `permguard-server` with no feature is the composition, the listeners, the Host API and the registration of a Plane's module: `PlaneServer::compose` returns the composed server, and `App::serve_until` serves it on the caller's runtime until the caller says stop, with no command line parsed and no signal handler installed.
  The command line and its offline commands are `cli`, the process's signals `signals`, the Authority Plane's client `authority-refresh`, the OTLP exporter `otel`, the remote custodies `kms` and `pkcs11`; `telemetry.otel.enabled` in a build without `otel` is refused at start by name.
  Each Plane's server package has a `bin` feature, on by default, that selects them for its binary: a composition that registers a Plane's module in a server of its own names the package with `default-features = false`.
  The binaries and images are built as before, and `fixtures/external-plane` proves, outside the workspace, a Plane the workspace does not know served beside the Data Plane by the kit alone.
  A Plane that serves no route over one transport is registered as it is: its empty router is no longer layered.
- **The command line library selects its languages, and the binary is `cli-bin`.**
  `permguard-cli` builds the `permguard` binary under `cli-bin`, on by default: every language, the offline `restore` and the shell completions.
  A program that embeds the library names the package with `default-features = false` and what it uses: `cedar`, `dogwood`, `rego`, and `volume-restore` for the `restore` command, which links the Control Plane's domain.
  With no feature the library links no engine: 172 packages where it linked 343.
  The argument parser stays in the library, since an embedding program runs the same commands through `shell::run_captured`.
- **A Host with no listener is a member.**
  A member opens every session, so an embedded Host, which binds nothing, joins a coordinator from an invitation all the same: `permguard-embedded` with its `membership` feature dials out over the client identity of `admin.tls`, with `admin.addr` unset, verifying the coordinator against its `client_ca` and `crl` on TLS 1.3.
  The membership side is composed for it with no ingress: the replay journal, the pinned peers and the tasks are opened as beside a listener, and nobody enrolls with it; without that identity a configured `host.join` refuses the start.
  The peer channel's initiator moved to the `peer` feature of `permguard-client`, over `permguard-tls`, the algorithms, material readers and channel binding a listener and a client share; an embedded Host also keeps its rings, their first key and their rotation.
  What an embedded member still owes its coordinator is shipped when it stops, or the stop is reported incomplete: the drain a served Host runs in its listener's service is `permguard_runtime::shipping::EvidenceDrain` for a Host with none.
- **An application embeds the Data Plane without composing a Host.**
  `permguard-embedded` composes it: the headless runtime opens the Host on its volume from the configuration file a server reads, with the implementations that file names, and runs the Data Plane as its one Plane, with no listener.
  The application drives one future, the Host's life, and is handed a handle to decide, submit and read health; its own future ends the Host, drained and stopped in order.
  `permguard_data_plane::embedded::Hosted` is the Plane as a service any host runs, the server host itself moved to `permguard-runtime`, and a composition that embeds says so in the configuration it reads: the rule that a server defines a listen address holds for servers alone.
  A client reaches the build only with the adapter an application selects, `authority-refresh`; a Host with no listener joins no coordinator, so this profile decides against a verified local mirror.
- **An engine is registered through the builder.**
  A language package hands out both its halves as one `engine()`, and `DataPlane::builder(..).engine(..)` registers it: an application that links `permguard-language-cedar` itself needs no language feature of the Data Plane.
  A feature and a registration are one implementation reached two ways, never both for one language: the catalogue is the process's, in one fixed order, sealed when first read, and it refuses a language it already holds and an engine registered after that read.
  Nothing is replaced, and what a ledger may use stays the load gate's to say.
- **An embedding application keeps its entry point.**
  `permguard-evaluation-worker` is the supervised evaluation worker as an executable of its own, and `DataPlane::builder(..).worker_executable(path)` names it: a runtime the assurance profile requires isolated is then evaluated there, and the application no longer calls `serve_if_worker` first in `main`.
  The path is absolute and names a regular file, not a link, that its owner may execute and nobody else may write; a start with any other is refused, and a worker built with another engine is refused at its first frame.
  A standalone Data Plane still starts itself again as its worker.
- **The command line links no server.**
  Offline volume administration, the configuration as `serve` reads it, the key rings and their custody, provisioning and the migrations of a volume, is `permguard-offline`, which the server and the command line share; the Authority Plane's key set and status list refresh is a feature of the client library.
  The `permguard` binary, and Permguard Admin through it, link no server composition, listener or telemetry; every command runs the code it ran.
- **The gRPC contracts are generated once.**
  `permguard-contracts` compiles `contracts/proto` for the whole workspace, a feature per contract with its client and its server stubs apart; the client library, the three servers, the Host and the conformance tests no longer generate copies of their own, so a message is one type wherever it is named.
  Nothing on a wire changes.

## [0.1.32] - 2026-11-15

### Added

- **Every plane's documents over either transport.**
  The client library's `documents` facade reads a plane's own document, its health, its streams, its keys, the Authority Plane's status lists and each interface's configuration over REST or over gRPC, the scheme of one URL deciding; a document gRPC carries as JSON is the REST document itself, and the three configurations it carries as fields are mapped back member for member.
  An all-in-one test proves it on the running binary: with both transports served every document of every plane is the same JSON over REST and over gRPC; with HTTP off every plane is found from the registry and read over gRPC with TLS, and a token issued by the Authority Plane over gRPC admits a catalog write over gRPC; with gRPC off every plane is read over REST.
- **`authority.endpoint`: the Authority Plane's keys and lists fetched over gRPC.**
  A Host verifying the tokens of an Authority Plane in another process fetches its key set and status lists from `authority.endpoint` when it is set, else from `authority.url` as before: `https://` for the REST routes, `grpcs://` for `TokenService/GetKeys`, `ListStatusLists` and `GetStatusList`, the clear forms under `development` only, the same TLS, egress, time and size bounds either way (`PERMGUARD_AUTHORITY_ENDPOINT`).
  `authority.url` stays the issuer every token names, a name whichever transport serves the Authority Plane.
- **`permguard discover` follows a plane served over gRPC alone.**
  Its document is read by its plane's `GetServerConfiguration` and each interface by its configuration method, under the same TLS flags, the client certificate to the start address's host alone and the operator's token never; `over` says which transport a plane was read over.

### Fixed

- **The registry names a gRPC endpoint a client can dial.**
  A plane's `grpc_endpoint` in `/.well-known/server-configuration` was its bind address, `0.0.0.0` inside a container, where its document's link already followed `advertised_url`.
  It now follows the same rule: `public.grpc.advertised_url` when set (`PERMGUARD_<PLANE>_GRPC_ADVERTISED_URL`), else, on the HTTP listener's address, what that listener advertises, else where it binds; a gRPC bind nobody can dial is reported at start as an HTTP one is.
- **The events interface's configuration over gRPC carries every member of its JSON document.**
  `EventLog/GetEventConfiguration` gains `producer_classes` and `filters`, which the REST document published and the gRPC answer did not, as its contract promised.
- **The contracts no longer call REST-only what gRPC serves.**
  The notes of the data plane's document, the streams document and the decisions interface's configuration name the `GetServerConfiguration`, `GetStreams` and `DecisionLog/GetConfiguration` that carry them.

## [0.1.30] - 2026-11-15

### Added

- **A read names the member that answered.**
  A page of `GET /decisions/v1/zones/{zone}/ledgers/{ledger}/records` and of `GET /v1/zones/{zone}/ledgers/{ledger}/events/v1alpha1/records` carries `members` beside its block: each Host id of the page that a membership of the server's Host names, a decision's `stream.id` or an event's `stream.producer.id`, to `{member_id, name}`, the id the coordinator bound to that Host id at its first approval and the member's name.
  `DecisionLog/Read` and `EventLog/ListRecords` carry the same as `members[] {host_id, member_id, name}`.
  The records are untouched, so what the producer signed is what a reader verifies.

### Changed

- **The process registry names every plane's gRPC endpoint.**
  `GET /.well-known/server-configuration` on the Server Host listener lists, for each plane serving gRPC, its `grpc_endpoint` beside its `server_configuration` when it serves HTTP too; before, the endpoint was named only for a plane serving gRPC alone.
  A client that speaks one transport alone finds every plane in the registry.
  `permguard decisions list` and `permguard events list` add `member` and `member_name` to each line, and the terminal says the name where it said the Host id.

## [0.1.29] - 2026-11-15

### Added

- **`permguard decisions list` names the data plane that answered.**
  Each line carries `pdp`, the Host id of the data plane the record's stream belongs to, and `instance`, the run of it: what a reader joins to the members of the Control Plane's Host to say which plane decided. The terminal says it under the commit; a program keeping the lines keeps the two members.

## [0.1.28] - 2026-11-15

### Fixed

- **The banner keeps the colour of the run that prints it.**
  The banner above every help was rendered once per process, with the colour of the first run that asked for it: a program embedding the command line, Permguard Admin's terminal among them, captured one run without colour and every later run's help showed a plain banner beside coloured output. It is now rendered once per colour depth.

## [0.1.27] - 2026-11-14

### Added

- **The Authority Plane: service accounts, access keys and the tokens every Plane verifies.**
  A Plane of its own, `authority`, mounted on the Host as the Control and Data Planes are, on its own listener (`authorityPlane:`, `PERMGUARD_AUTHORITY_HTTP_*` and `PERMGUARD_AUTHORITY_GRPC_*`, port 8443 in the shipped configurations), over REST at `/authority/v1` and gRPC in `permguard.authority.v1`, one facade behind both.
  A service account holds scopes, each operations on a selector, at most 64, and at most two live access keys: `pgak_` and 20 base32 characters, its secret key `pgsk_` and 43 base64url characters, kept only as an Argon2id hash and answered once.
  The token endpoint, `POST /authority/v1/token` or `TokenService/IssueToken`, issues an RFC 9068 `at+jwt` for `client_credentials`, signed by the `authority.tokens` ring, carrying the account's scopes or the narrower ones asked, with its entry in a status list.
  Revocation is a status list (`/authority/v1/status-lists`): a token revoked, an account suspended or deleted, a key deleted reach every Plane at its next refresh.
  The keys, the lists and the RFC 8414 metadata are open to every caller.
- **Every Plane and the Host verify tokens themselves.**
  `authority.url`, `authority.audience` and `authority.tls.ca` (`PERMGUARD_AUTHORITY_URL`, `_AUDIENCE`, `_TLS_CA`) name the Authority Plane a Server verifies tokens from: beside it, its keys and lists are handed over in-process; elsewhere they are fetched over HTTPS, the keys every five minutes or at once for an unknown key, the lists every half `ttl`.
  A token is checked for its signature, issuer, audience, validity, status and scopes, and decides alone: public grants never widen it.
  A relative `authority.tls.ca` is resolved against the volume, as every TLS path of the configuration is.
- **Everything the HTTP surfaces answer, gRPC answers too.**
  `DataPlane` gains `GetServerConfiguration`, `GetKeys` and `GetStreams`, `ControlPlane` gains `GetStreams` and `DecisionLog` gains `GetConfiguration`, each the same JSON its HTTP route serves.
  Every Plane's gRPC listener serves the standard `grpc.health.v1.Health/Check`, `SERVING` once the Plane accepts work.
  The Authority Plane's keys and status lists stay open in every phase, over both transports, so a verifier can come back while the Plane starts.
  New metrics `permguard_token_status_list_age_seconds`, `permguard_token_status_lists_expired`, `permguard_authority_refresh_failures_total` and `permguard_token_status_list_rejected_total`.
- **The first administrator is `admin`, made at the first start.**
  The Authority Plane's first start makes the service account `admin`, with every operation on the Host and every Plane, and writes its access key and secret key to `planes/authority/admin.key` on the volume, readable by its owner alone; the log names the access key, never the secret.
  `admin` is never deleted and never left without a live key.
  When every key is lost, `permguard authority admin-key --volume <dir> --secret-out <file>` makes a new one on the stopped server's volume, and the next start records it in the audit trail.
- **The Authority Plane as a binary and an image of its own.**
  `permguard-authority-plane` registers the Authority Plane alone, for the Server of a cluster that issues the tokens every other verifies; it is archived for every platform and published as `ghcr.io/permguard/permguard/authority-plane` and `permguard/authority-plane`, built, attested and verified as every other image.
  The all-in-one and control-plane images keep serving it beside their Planes when `runtime.planes` names `authority`; the chart runs it on the control plane's Server, unchanged.
  The crate ships `config.local.yml`, `config.local-tls.yml` and `config.docker-tls.yml`, checked as every shipped configuration is, and `make run-authority` and `task run:authority` start it beside the other planes' targets.
- **`permguard authority`: service accounts, scopes, access keys and tokens from the command line.**
  `authority service-accounts`, `scopes`, `keys` and `tokens` over REST or gRPC as `--authority-endpoint` says, `authority token` for the configured client, and `authority admin-key` offline.
  The command line acts as a service account with `--access-key` and `--secret-key-file` (`auth.client.access_key`, `auth.client.secret_file`), obtains its token at the Authority Plane and keeps it under `~/.permguard/tokens/`, apart for every access key, secret key, Authority Plane and scope, until a minute before it expires; a secret key is sent only over verified TLS.
  `authority whoami` names the token in use, its account, access key, scopes, `jti` and expiry, never the token; `authority token forget` drops the kept token, and `authority token revoke` revokes it on every Plane, which a bearer may always do for its own token without `tokens.revoke`.
  A token a Plane refuses as unauthenticated is dropped from the cache whatever the command, and the next command obtains another.
- **`scripts/cli-tour.sh`: the whole command line on a disposable all-in-one.**
  It starts the all-in-one image in Docker, reads `admin`'s key the Authority Plane wrote at its first start, creates a service account with its scope, its access key and a token, creates a zone and a ledger, applies `examples/basics`, asks decisions and reads them back from the control plane, then removes everything (`KEEP=1` keeps it).

### Changed

- **A closed route is refused before it is read.**
  Every surface admits a route from the contract the binary carries, before the request's body or the names in its path are read: a caller holding the route's operation nowhere under the plane of its target is refused there, nobody `401`, a token without the scope `403`.
  Before, a body that did not parse was answered `400` and a zone or ledger that did not exist `404` to a caller the surface did not know, so a name's existence could be told without a token; now neither is told apart from a refusal, over REST and gRPC alike.
  `permguard-all-in-one/tests/every_route.rs` walks every REST route of every contract on a running all-in-one and proves it.
  A refusal is answered once the request's body, bounded by the surface's limits, is read and dropped: before, a refusal answered with the body unread closed the connection with a reset, which a port published by Docker or a load balancer could hand the client in place of the `401`.
- **The contracts name the credentials as they are.**
  `x-permguard-endpoint.credential` is `no`, `access token`, `access key and secret key` or `peer session`: `credential or access token` and `application token`, the IAM Host's words, are gone, and `contracts/endpoints.csv` with them.
  `POST /host/v1/plans/{id}/approve` names the operations an approver may hold, any one of them, as the route admits; the plan's own operation decides within.
- **A refusal says what was refused.**
  A `forbidden` names the caller's principal and the operation, on every Plane and the Host: ``the token of `sa:billing` carries no scope for `accounts.read` on the resource asked``; never the resource, so an unknown name and a foreign one are still refused alike.
  A refused token request names the access key and every cause `invalid_client` covers, since the Authority Plane never says which.
  The command line's JSON and YAML failure carries no `class` for a denial, `unauthenticated` or `forbidden`, as the wire does, rather than an empty one.
- **The Host listener admits an operator by an access token.**
  `admin.tls.client_auth: optional` lets an operator in with a token and no certificate; peer Hosts and the bootstrap principal still present a certificate the client CA verifies.
  `admin.allow` is no longer required outside `development`: a certificate grants nothing by itself.
- **The chart's Host listeners admit tokens, and the drain controller is a service account.** *(Breaking for the chart.)*
  Every `hostListener` renders `client_auth: optional`; `hostListener.allow` is refused by name, since an operator presents a token, not a certificate the listener names.
  `dataPlane.drainController.credential.secretName` names a Secret whose `secret.key` is the key file of a service account scoped `membership.read` on `host` and `streams.read` on `plane/data/*`; the controller obtains its tokens at the Authority Plane over https, and `tls.secretName` now gives only the `ca.crt` it verifies the coordinator and the Authority Plane against.
  The chart's notes say how to read `admin`'s first key out of the control plane's volume with an ephemeral container.
- **A secret key file may be one an orchestrator mounts.**
  `--secret-key-file` reads, as PostgreSQL reads its key files, the reader's own file that nobody else reads, or a file root owns that its group may only read, linked to or not: a Kubernetes Secret volume under `fsGroup` with `defaultMode: 0440`.
  A link to the reader's own file is refused, and what is read must still be a `pgsk_` secret.

### Removed

- **The IAM Host is gone, and with it everything that was not a service account.** *(Breaking.)*
  Users, roles, grants issued online, identity providers and OIDC federation, password sign-in and second factors, the setup code, recovery, the security token service and token exchange are removed, with `/iam/v1`, `/auth/v1`, `permguard.iam.v1`, and the `login`, `logout`, `password`, `factor`, `setup`, `iam` and `host users` commands.
  The settings `host.principals`, `host.authentication` and `host.setup` are refused at start by name; a deployment that set them moves its callers to service accounts.
  `host grants bootstrap` stays: the offline recovery principal, by its certificate's fingerprint.
- **A member no longer receives status lists over its membership.** *(Breaking.)*
  The `token.status` task is removed: every Plane fetches the Authority Plane's lists itself, and a member that joined under an earlier release joins again.
- **`GET /host/v1/config/revisions` and `OperationsService/ListConfigRevisions` are removed**, with `host config revisions`.
- **The operator's mutual TLS mapping is removed.** *(Breaking.)*
  A certificate maps to the bootstrap principal alone; an operator acts by an access token.

### Security

- **`rustix` 1.1.6 (RUSTSEC-2026-0486).**
  The extended-attribute functions of `rustix::fs` marked unwritten bytes as initialized when handed a zero-length buffer; Permguard calls none of them, and the lockfile takes the fixed release so the advisory gate passes.

## [0.1.26] - 2026-11-09

### Fixed

- **A member no longer stops shipping its decisions and events once more than a peer frame is due.**
  A ship task's `max_body_bytes` is a ceiling the manifest signs, and the chart signs 1 MiB, as the CLI's published vector does, while a task message travels in one 512 KiB peer frame and its body takes at most 448 KiB.
  The member sealed each batch within the task's limit: once more than 448 KiB of records were due at one pass, a load test or a member that had been away, it sealed a batch no session could carry, the coordinator dropped its frame and closed the session at every pass (`the coordinator closed the task session`), and every record behind that batch stayed on the member, the Host `degraded: shipping`.
  An all-in-one stopped the same way: its local ship pass sealed within 1 MiB, and its own Control Plane answered a batch past 448 KiB unverifiable, silently, so its Decision log stopped as soon as a pass found more than about 220 decisions due, a benchmark faster than the 2-second pass or a backlog.
  A member now seals and sends within the smaller of the task's limit and what a frame carries, an all-in-one's local pass within 448 KiB, and a task message or answer past the bound is refused when it is encoded rather than dropped by its peer.
  A batch sealed past the frame by an earlier release stays sealed, since a sealed batch is never signed again: a member holding one still stops behind it (BUG-0258).

## [0.1.25] - 2026-11-09

### Added

- **A subject elevates to one of its roles, and the token carries that role alone.**
  The token endpoint, as a security token service, reads `role:<name>` in the scope, at most one, beside operations that narrow it: the subject must be a member of the role, and the token carries the role's permissions alone, never the subject's own grants nor its other roles', with the role in the RFC 9068 `roles` claim and in the audit's `iam.token.issued`.
  A token without a role is served as before: elevation is an option, never a requirement.
  A token issued under a role is `INVALID` at once when the role is ended or its subject removed from it, and stays so if the subject is added back; an all-in-one's own Data Plane decides a token elevated to a system role by the token alone, as a member does.
  An operator's role elevates to its own grants; a service account elevates to decide only, administration staying its own grants' (D20).
  An operator's role may bound how long a token elevated to it lives, 60 to 86,400 seconds (`iam roles create|update --max-lifetime`, `max_lifetime` over REST and gRPC; `0` on an update clears it, a roles file leaves it), within the family's bound; a longer `requested_lifetime` is refused `invalid_request`.
  `iam tokens list`, the REST and gRPC token list name the role each token was elevated to.

- **Every member Host has its own role, `dp.<member_id>`, and `data-planes` decides on all of them.**
  The IAM Host makes a member's role when its first membership is approved and ends it with its last, reconciled with the live members at every approval, every end and every token sync; a Host that joins again is a new member with a new role.
  Elevated, a member's role is addressed to its member alone, `plane/data/*` unless the request narrows it, with `decision.evaluate` and `event.submit`; `data-planes` gives the same on the members or groups asked.
  The system roles hold no grants: an operator assigns users, provider subjects and service accounts to them one by one (`iam roles members add`, or a roles file's members) and never makes, describes, deletes or grants to them, which `/iam/v1/roles` and `/iam/v1/grants` refuse.
  A role an operator made before this release named `data-planes` is adopted as the IAM Host's own, and one named `dp.` and a member id is ended once no live member has that id: before upgrading, move their members and grants to a role of another name; the grants such a role holds are no longer counted for anybody.
  The token journal records the role under label 18, which an earlier release refuses to read: once one elevated token was issued, the IAM Host's token registry no longer opens under 0.1.24.
  Label 18 is registered in `contracts/cbor/tokens.json`.

- **The command line and the client library elevate: `iam token --role` and `auth.client.role`.**
  `iam token --role <name>` asks a token elevated to the role, `--scope` and `--audience` optional beside it: under a member's role the IAM Host names the member itself.
  `auth.client.role` (`PERMGUARD_CLIENT_ROLE`) elevates the token a Data Plane command obtains for the configured client, so `auth.client.audience` is required only without a role; the kept token is keyed by its role too.
  A program asks the same with `Asked::elevated(<name>)` of `permguard_control_client::token_source`.

### Changed

- **The token endpoint follows RFC 8693 to its letter.**
  A provider's token is exchanged as `urn:ietf:params:oauth:token-type:jwt` or `urn:ietf:params:oauth:token-type:id_token`; `access_token` names only the IAM Host's own sessions, `pgs_…`, and a client that sent a provider's token as an access token must state its type (the command line and the client library now do).
  A subject token that is not valid, or not acceptable, is `invalid_request`, no longer `invalid_grant` (§2.2.2), and every exchange answers `issued_token_type` (§2.2.1).
  On a token exchange, `actor_token` and `actor_token_type` are refused `invalid_request`, delegation not being served, and `requested_token_type` other than an access token is refused too; a `client_credentials` request ignores them, as RFC 6749 asks.
  `resource` is no longer read as a target: an absolute URI without fragment is answered `invalid_target`, since no resource indicator is served, and anything else `invalid_request`; name the target with `target`.
  An exchange still needs no client authentication, the deployment's choice RFC 8693 §2.1 leaves open: whoever holds a person's session can exchange it, within that person's grants.

## [0.1.24] - 2026-11-08

### Added

- **A Host keeps serving while its endpoint is removed, before its intake stops.**
  `shutdown.deregister_delay` (`PERMGUARD_SHUTDOWN_DEREGISTER_DELAY`) is the start of the drain in which the listeners keep answering, readiness already false, so a load balancer that still routes to a stopping replica is answered rather than refused; it runs inside `shutdown.drain_timeout`, and none by default.
  The chart sets 3 seconds per group (`dataPlane.groups[].shutdown.deregisterDelaySeconds`), which also keeps the process alive past the `preStop` hook that asked it to drain.

- **The chart makes every Host's identity offline from `production`, and starts it on its witness.**
  An init container `identity`, on the release's `cli` image (`cli.repository`, `cli.digest`), runs `permguard host identity provision --if-missing` in every Pod above `development`, in the Host's own custody, and prints the witness in its log once.
  The operator records it, `controlPlane.identity.witness` or `dataPlane.groups[].identity.witnesses` (one per ordinal), and the Host starts; until then it refuses, and says where to record it.
  `host identity provision --if-missing` leaves a provisioned volume as it is and prints no witness; `host.identity.witness_file` (`PERMGUARD_HOST_IDENTITY_WITNESS_FILE`) reads the witness from a file at start.
  Under `imageVerification`, `cli.digest` is required and the `cli` image is verified by a `verify-cli` init container before it runs.
  A control plane or all-in-one from `production` without `persistence.enabled` is refused at render: its identity would not outlive its Pod.

- **The IAM Host reports `degraded: token-custody` while `production` keeps `iam.tokens` in files.**
  The ring signs every token every member decides by, so `file` custody, envelope-encrypted on the IAM Host's volume, is admitted under `production` and reported for as long as it lasts; a PKCS#11 token or a KMS clears it.
  Plaintext custody stays refused under `production`, and anything but a PKCS#11 token or a KMS under `regulated`.

- **A Data Plane joins its coordinator by itself, from an invitation file.**
  `host.join` (`PERMGUARD_HOST_JOIN_INVITATION_FILE`, `_PIN_FINGERPRINT`, `_NAME`, `_GROUPS`) names one invitation per membership and the coordinator's fingerprint, stated apart from them; the Host joins each once, reads them no more once it holds its memberships, and picks up its approval by itself.
  The approval stays the coordinator's: `host members pending`, then `host members approve`.
  The chart's `dataPlane.groups[].join` mounts the invitations from a Secret, `control-<ordinal>` and `data-<ordinal>` per replica, on Kubernetes 1.28 or later, and the group mirrors what its memberships grant (`dataPlane.mirrors.enabled` by default).
  `host members invite create --coordinator-address` names where the members reach the coordinator when the operator came through a port-forward or a bastion.

- **A member Host is one member record: an id, a name and groups the coordinator decides.**
  Every membership manifest carries it: a UUIDv7 `member_id` the coordinator makes at the Host's first approval, a `name` unique among the live members, and `groups` only the coordinator sets.
  An invitation may fix the name and groups (`host members invite create --name --group`), an enrollment may ask for them (`host members join --name --group`), the approval decides (`host members approve --name --group`).
  A second membership of the same Host carries the same record; a Host whose memberships all ended comes back as a new member, with a new id.
  `host members record` (`POST /host/v1/members/{id}/record`, `MembershipService/ChangeMemberRecord`) renames a member or changes its groups, revising each of its live memberships in place; a suspended one stays suspended.
  `host members list` and `get` show `member_id`, `name` and `groups`.
  A name another live member Host holds is refused `member_name_taken`, at enrollment, approval or rename; two operations that would give one Host two records, or one record to two Hosts, are refused `member_record_conflict`, nothing written.

- **Service accounts and their credentials on the IAM Host.**
  A service account (`sa:<name>`, an owner, a description, `active` or `suspended`) is a principal that is not a person: grants name it, roles hold it.
  `/iam/v1/service-accounts` and `permguard.iam.v1.ServiceAccountService` list, read, create, update, suspend, resume and delete them; deleting one is refused while it holds active grants.
  Each holds at most 8 live credentials: a `client_secret` the Host draws (`pgc_…`, answered once by the call that made it, only its Argon2id hash kept), a `private_key_jwt` public key (Ed25519 or P-256, its `kid` the RFC 7638 thumbprint), or a `tls_client_auth` binding (an SPKI digest or a SAN URI, naming one account).
  Every change is a directory transition, audited `iam.service_account.*` or `iam.credential.*`; the transition's labels are registered in `contracts/cbor/directory.json`.

- **The `iam.tokens` key ring on the IAM Host.**
  The Host of a Server running a Control Plane opens the ring that will sign access tokens and status list tokens, rotates it with its other rings and lists it at `/host/v1/keys`; a member opens none.
  Its custody is the Host's unless `operations.keys.rings."iam.tokens".custody` (`PERMGUARD_KEYS_TOKENS_CUSTODY`, chart `assurance.custody.tokens`) states another; a KMS is allowed, since it never signs on a decision path.
  `regulated` keeps it in a PKCS#11 token or a KMS and no profile but `development` keeps it in plaintext, refused at start and by the Helm chart.

- **Token status lists on the IAM Host.**
  Every access token will carry an entry of a status list, 2 bits per entry over `2^20` entries, drawn at random and never twice, with the structure of `draft-ietf-oauth-status-list-21`; its codec decodes the draft's appendix C vectors (`contracts/vectors/status-list.json`).
  The token registry records each token and status change in its own journal (`contracts/cbor/tokens.json`); a list retires once its tokens expired.
  `GET /iam/v1/status-lists/{id}` (`keys.read`) answers the signed `statuslist+jwt`, signed again on a change or after its `ttl`, its lifetime set by the profile; `GET /iam/v1/tokens` lists the live tokens and `POST /iam/v1/tokens/{jti}/revoke` revokes one, audited `iam.token.revoked`, over `permguard.iam.v1.TokenService` too.
  A service account's tokens follow the directory: suspended, resumed, deleted or its credential revoked, checked again at every start.

- **Access tokens from the IAM Host: `POST /iam/v1/token`.**
  RFC 6749 with the profile of RFC 9068: `client_credentials` proves a service account by `client_secret_basic`, a `private_key_jwt` assertion used once (RFC 7523) or the connection's certificate (RFC 8705); a token exchange (RFC 8693) issues a person's token from a password session or a provider's token.
  A token is an `at+jwt` signed under `iam.tokens`, carrying one family, `application` (`decision.evaluate`, `event.submit`, on targets of a member's Planes) or `administration` (a member's per-Host operations, to exactly one `member:<member_id>`, for a service account only by a grant of its own), only what its subject may do now in the IAM Host's grants, and its status list entry.
  `member` and `member/<member_id>` are resources of the IAM Host's tree, what an administration grant names.
  Lifetimes by family and profile, `cnf` binding an administration token to the client's certificate (required under `regulated`), rate limits per client and source (`429 slow_down`), RFC 6749 errors that never name the grant missing, `no-store`.
  `GET /iam/v1/keys` publishes the token keys and `GET /.well-known/oauth-authorization-server` the metadata (RFC 8414); `Authorization: Basic` is read by the token endpoint alone.

- **Grant coherence.**
  A grant created over the Host API is refused whole, `invalid_selector`, when one of its operations applies to nothing its selector contains: `decision.evaluate` on `host/*`, `authz.admin` on a Plane, `catalog.read` on `plane/data/*`.
  The rules are `2-security/6` Grant coherence: `authz.admin` on the Host; a member's per-Host operations on the Host and on `member/<member_id>`; `keys.read`, `audit.read` and `streams.read` also on the Planes; the catalog, policy and evidence operations under `plane/control`; `decision.evaluate` and `event.submit` under `plane/data`.

- **The status lists reach every member: the `token.status` task.**
  An IAM Host offers `token.status` in every invitation and keeps it in the membership of every member that can take it; its manifest pins the IAM Host's `iam.tokens` ring.
  The member fetches the lists every pass, each verified under that pinned set and the coordinator's issuer, a list not fresher than the one held refused as a rollback, and keeps them on its volume, verified again at start, so it keeps deciding through a Control Plane outage until a list expires.

- **A member accepts the IAM Host's access tokens, and its Data Plane decides by them alone.**
  A bearer whose header says `at+jwt` is verified with nothing but what the member holds: the `iam.tokens` set its membership pins, the issuer and tenant, the times within 60 s of skew, an audience naming the member or one of its groups, `VALID` in the status list it holds, and, when bound, the connection's certificate.
  Any step that fails answers `401` with `WWW-Authenticate: Bearer realm="permguard", error="invalid_token"` (gRPC `UNAUTHENTICATED`), logged `authz.token_refused` with the step; the caller learns nothing more.
  The verified caller acts within the token's scope and targets only: a member holds no grant, and anything outside them is `403` with `error="insufficient_scope"`.
  On the IAM Host, and on an all-in-one server whose Data Plane is its own member `member:<host_id>`, a token narrows the grants of its subject, never widens them.
  A revoked token stops working on a member as soon as it holds the list that says so, within one refresh of `token.status`.
  `aud: *` and a DPoP `cnf` are not served by this release: a member refuses both.
  A token's family bounds it whatever its `scope` lists: an application token only evaluates and submits events on the Planes' resources; an administration token names exactly one member, targets its Host (its Planes' rings, audit, streams and collection included) and never evaluates; under `regulated` it must be bound to the client's certificate.
  A member of several coordinators keeps them apart: each status list is held for the IAM Host that signed it, and an application token reaches only ledgers mirrored from the coordinator that issued it.
  Only an `at+jwt` of an IAM Host the member pins is decided this way: a provider's own access token still goes to the configured OIDC rules.

- **A member holds no directory and admits only its IAM Host's tokens and its bootstrap certificate.**
  A Host running a Data Plane and no Control Plane refuses to start when its configuration states `host.principals`, password or OIDC sign-in, or `host.setup.code_ref`, naming each one.
  It makes no setup code and serves no setup or sign-in route; users and roles an earlier release left on its volume stay there, unread, and the start says so (`authz.directory_unread`).
  Its bootstrap principal holds the per-Host operations on its own Host and Planes, as an administration token for it does: membership, identity, keys, configuration, lifecycle, backup, audit, streams and collection, never an evaluation.
  Once it has joined, a suspended membership included, every use of its bootstrap principal is audited `host.authz.bootstrap` and reported by health as `degraded: bootstrap`, naming the time of the last use, until 15 minutes after it; a member with no bootstrap principal and no membership warns `host.bootstrap_missing`.
  A recovery started offline (`host recovery start`) does not apply to a member, which has no administrator but its bootstrap principal.
  Every Host API call an access token allows is recorded in the access trail as `host.authz.token`, with the token's `jti`, family and operation.
  A Host running neither Plane keeps its own sign-in and first administrator, and decides a token caller within its own grants too, as the IAM Host does.

- **Decision and event records name the status list version a token was checked against.**
  A decision or an occurrence whose caller acted by an access token carries `token_status`: the `uri`, `iat` and `sha256:` digest of the status list the token was found `VALID` in, never the token.
  It is a member of record version 1, absent for any other caller, so every record written before digests as it always did; `contracts/vectors/evidence.json` gains one vector of each.

- **`permguard iam` manages service accounts, their credentials and the access tokens, and the command line obtains its own tokens.**
  `iam service-accounts list|get|create|update|suspend|resume|delete`, `iam credentials list|create|revoke` and `iam tokens list|revoke` reach the IAM Host over REST or gRPC; a `client_secret` is written once to a new file only its owner reads (`--secret-out`), never to the output, a public key is given as a JWK or a PEM public key, and a certificate binding as the certificate itself or its SAN URI.
  A command line acting as a service account (`--client-id` with `--client-secret-file`, `--client-key-file` or its client certificate, and `--iam-endpoint`, or `auth.client.*` in the configuration) obtains its application token at the IAM Host's token endpoint; `iam token --out` writes one to a private file, and `check` uses one when no `--token-file` is given, kept under `~/.permguard/tokens/` and reused until a minute before it expires.
  The IAM Host's connection is its own (`--iam-tls-ca-file`, `auth.client.tls_ca_file`; never a Data Plane's `--tls-server-name`), no proof is sent over `--tls-skip-verify`, a signed assertion is addressed to the token endpoint the IAM Host publishes, and a token a Data Plane refuses is dropped from the cache.
  `permguard_control_client::token_source::TokenSource` offers a program the same: a secret, a signed RFC 7523 assertion or a certificate, the token held in memory and obtained again before it expires; no token, secret or assertion is ever printed, traced or logged.
  The IAM Host's connection presents the configured client certificate whatever the proof, so an IAM Host whose listener requires mutual TLS is reached with a secret or a key too, and an `administration` token is bound to that certificate (RFC 8705); `--iam-tls-cert-file` and `--iam-tls-key-file` (`auth.client.tls_cert_file`, `tls_key_file`) give it a certificate of its own when its client authority is not the planes'.

- **A person obtains their own access token: `iam token` exchanges the session.**
  With no client configured, `iam token` exchanges the session `permguard login` wrote to `--token-file` at the IAM Host (RFC 8693, `urn:ietf:params:oauth:grant-type:token-exchange`): an `administration` token for one member's per-Host operations, or an `application` token, within the person's grants.
  The session goes to `--iam-endpoint`, else `--host-endpoint`, else `auth.client.iam_endpoint`, else `host.endpoint`: a flag always wins over the configuration.
  `TokenSource` takes the same proof, `Proof::Session`, for a program such as Permguard Admin.
  The token endpoint counts an exchange by a digest of its subject token, so each session has its own 60 requests a minute instead of every person sharing one.

### Changed

- **The chart states a Data Plane group's two memberships.**
  A membership's tasks stay inside its selector, so a group's `policy.mirror`, which mirrors the Control Plane's ledgers, is on that tree and in a membership of its own: the `-membership` ConfigMap's `selector` and `tasks.json` become `control.selector` and `control.tasks.json`, and `data.selector` and `data.tasks.json` for the group's own tasks.
  A stated `policy.mirror` under `plane/data` is refused: it mirrored nothing; state it under `plane/control`.

- **The directory commands move under `permguard iam`.**
  `host grants list|issue|revoke`, `host roles`, `host users` (but `bootstrap`), `host providers` and `host recovery show|acknowledge` are now `iam grants`, `iam roles`, `iam users`, `iam providers` and `iam recovery`, reaching the IAM Host's listener; the offline `host grants bootstrap`, `host users bootstrap` and `host recovery start` stay where they were. The old paths are gone, not aliased.

- **Every REST path is `/<interface>/<version>/<resource>`; the old paths are gone, not aliased.**
  The catalog moves to `/catalog/v1/zones…`, NOTP to `/notp/v1/zones/{zone}/ledgers/{ledger}/…` (`refs/{name}`, `push/negotiate`, `push/commit`, `pull/negotiate`, `objects`, `objects/fetch`), the stream list to `/streams/v1` and each surface's key set to `/control-plane/v1/keys`, `/data-plane/v1/keys` and `/server-host/v1/keys`.
  The decision log reads one producer stream at `/decisions/v1/streams/{pdp}/{instance}/records` and its signers at `…/signers`, one tenant at `/decisions/v1/zones/{zone}/ledgers/{ledger}/records`.
  The event log reads one ledger at `/events/v1alpha1/zones/{zone}/ledgers/{ledger}/records`, one producer stream of it with `?producer_class&producer&instance`, one occurrence at `…/records/{event_id}` and the signers at `…/signers`; the deployment-wide `/events/v1alpha1/records` is gone, and so is `tenant_records` in the event discovery document and `EventEndpoints.tenant_records` (field 4, reserved) over gRPC.
  A Data Plane's temporal signers move to `/temporal/v1alpha1/zones/{zone}/ledgers/{ledger}/signers`.
  The AuthZEN paths `/access/v1/evaluation(s)`, `/.well-known/…` and the probes keep their fixed paths; the gRPC services are unchanged.
  A stream, tenant or ledger named in the path is answered `404` when a segment is empty, where the query form answered `stream_required` or `store_required`; `pdp`, `instance`, `zone` and `ledger` given in the query are refused as unknown parameters, and the decision log's discovery document lists only the query parameters a read takes.
  `contracts/openapi/auth.json` documents the sign-in and setup routes, and `contracts/endpoints.csv`, every route with its credential, operation and target, is generated from the contracts and checked; a route off the layout fails the build.

- **The directory moves to `/iam/v1` and `permguard.iam.v1`, served only by the IAM Host.**
  Grants, roles, local users, identity providers and the recovery are served by the Host of a Server running a Control Plane, at `/iam/v1/grants`, `/iam/v1/roles`, `/iam/v1/principals/{principal}/roles`, `/iam/v1/users`, `/iam/v1/providers` and `/iam/v1/recovery`, and over gRPC by `permguard.iam.v1.GrantService`, `RoleService`, `UserService`, `ProviderService` and `RecoveryService`.
  `GetRecovery` and `AcknowledgeRecovery` leave `OperationsService` for `RecoveryService`.
  A Host running only a Data Plane is a member and serves none of them: its listener answers `404` and `UNIMPLEMENTED`.
  The `/host/v1` paths of these routes are gone, with no alias.

### Removed

- **The configured link between Planes.**
  Decisions and events travel over the Host's `decisions.ship` and `events.ship` only, verified under the membership's pinned rings.
  The data plane's version 1 decision spool and its shipper, and the legacy event shipper, are gone.
  The control plane no longer accepts batches on a public route: `POST /decisions/v1/batches`, `POST /events/v1alpha1/batches`, `DecisionLog/Ship` and `EventLog/IngestBatch` are removed, with the producer key files and the trust built on them; the discovery documents no longer name an ingest endpoint.
  `controlPlane.decisions.producer_keys`, `dataPlane.decisions.log.server`, `dataPlane.events.destination` and `dataPlane.decisions.log.batch` are refused at start whether or not their feature is on, and by the Helm chart, a group's `extraConfig` included: remove them.
  No deployment is in use, so nothing is migrated: a volume holding a version 1 spool or legacy event journals keeps them unsent.

### Security

- **A token never carries a public grant.**
  The IAM Host issues a token within its subject's own grants and its roles', never the grants public to everybody: a token decides alone on a member, where a public grant would have reached every member through it.
- **A member of more than one IAM Host takes no administration token.**
  The Host is one: none of its coordinators reaches through it what another one's memberships hold; its bootstrap principal administers it.
- **The token endpoint holds against floods and replays.**
  Rate-limit keys are digests, IPv6 sources are counted by their /64, and a full minute refuses new sources while admitting new clients bound by their source; an exchange is always counted by its subject token; an assertion made before the process first served the endpoint is refused; an exchanged provider token bounds the token's lifetime; an internal failure is answered with a generic description and logged.
- **A member refuses an audience with `*` anywhere in it, or past 16 entries.**

### Fixed

- **A Host that generates its own certificates starts under `production`.**
  The certificates and the revocation list it generates are now owner-only, as everything it writes on its volume: `production` verifies the volume private, and refused the 0644 certificates the Host had just written itself.
- **The status lists are watched.**
  A member fetches them on their own cadence, half the shortest `ttl` it holds, and reports `degraded: token-status`, holds its readiness when one expired, and exposes `permguard_token_status_list_age_seconds` and `permguard_token_status_list_rejected_total`; the IAM Host re-syncs its tokens with its directory every minute, `degraded: token-sync` while it cannot.
  A list the volume does not take no longer leaves the older one to come back after a restart; a restarted IAM Host never signs a list at an `iat` a member already holds; a token can be revoked through the members' clock skew; a list of another length than `2^20`, or one the index no longer names, is no longer held.
- **A join is retried only when it may succeed.**
  A refused session, a pin that does not hold, or a coordinator's refusal ends it at once, logged; `host.join` names and groups are checked at start; a reissued invitation is read once the membership it replaces has ended; an approval naming no groups takes the invitation's, never the ones the member asked for.
- **Two mutations ending at the same moment no longer fail one of them.**
  An operation that ended while another was writing its outcome made the other answer "the mutation may have been applied and its record could not be written", or refused new mutations as if the journal held an unresolved one; on a coordinator, two Hosts enrolling at once saw one enrollment recorded and answered as failed.
  Only an intent no running call will end is now unresolved until the next start.

## [0.1.23] - 2026-11-07

### Changed

- **The command line's help says what a command does, for any deployment.**
  Every command's description is one short sentence, with no internal work-package or tracking reference such as `(WP-8.1)` or `(TD-2)`.
  `reclaim` reads as what it does, reclaiming the storage of data plane replicas removed from a group once each is drained; `reclaim run` says it runs on Kubernetes.

### Fixed

- **Changing your own password keeps your session.**
  A password change ends every other session of the user, and was meant to keep the one that made it; a session opened in an earlier second than the change was ended too, so `permguard password` or Admin's *My account* signed the user out at the next call.
  The session that changes the password now records that it proved the new one.

## [0.1.22] - 2026-11-07

### Added

- **A decision log can keep every member of a caller's request in clear, when the deployment says so.**
  `["*"]`, alone in a list of `dataPlane.decisions.log.include`, keeps every subject property, resource property or context member the caller sends.
  Nothing changes by default: every list is still empty until a deployment names members, and the keyed commitment of the whole context is recorded whatever is included.
  `["*"]` is the relaxation `decisions.include_all`: `development` accepts it, `production` accepts it and publishes it in discovery and `host status`, `regulated` refuses to start with it.
  `*` beside other names, or an empty name, is refused at start.
- **A control plane sets a ceiling on what it keeps in clear.**
  `controlPlane.decisions.accept` lists, as `include` does, the members a decision record may carry in clear to be stored.
  A batch with a record beyond it is refused whole, `batch_not_accepted`, after the signature and replay checks and before anything is written; the store cannot trim a record, since it is chained and signed.
  The Host's coordinator applies the same ceiling to what its members ship, answering `unverifiable`.
  Absent, the producers' inclusion is the rule, except under `regulated`, where absent accepts nothing in clear.
  A new assurance control, `decisions.include_named`, is in force under `regulated` and can be added to `production`.
- **`decisions read` shows the properties a record keeps in clear.**
  Its JSON lines carry `subject_properties` and `resource_properties` beside `context`, each only when the record holds some, and the terminal lists them under the decision.

### Fixed

- **A gRPC call never waits for ever.**
  The gRPC client gives up a connection after 10 s and a call after 5 minutes, and pings the server every 20 s while a call waits, dropping one that stops answering within 20 s more.
  Before, a server that accepted the connection and never answered, or a network that dropped it silently, held the call for good: a client's read of decision or event logs stopped, and a data plane shipping its decisions over gRPC stalled.

## [0.1.21] - 2026-11-06

### Added

- **A roles file planned and run as library calls.**
  `permguard_cli::roles::plan_roles` and `run_roles` are what `host roles apply plan` and `run` do, so Permguard Admin applies a roles file as the command line does; the command's behaviour is unchanged.

### Fixed

- **A development volume generates the second factor's key.**
  With `autogenerate`, a directory secret store and `host.authentication.password.factor_key`, the server generates the secret the key names when it is missing, as it generates the audit pseudonym and the coordinator root.
  Before, such a deployment refused to start, and one without `factor_key` could enroll no second factor.

## [0.1.20] - 2026-11-06

### Added

- **The decision's context in `permguard decisions`.**
  Each decision line carries `context`, the members the data plane's decision log names in `include.context`, in clear, and `context_commitment`, the keyed commitment over the whole context the record always holds when there was one; each is left out when the record has none.
  The text output lists the clear members under the decision as `context <name> = <value>`.

## [0.1.19] - 2026-11-06

### Added

- **The first administrator by setup code.**
  A Host that nobody administers waits for one setup code: 256 random bits, written to `<volume>/host/setup/code` private to the volume's owner, or taken from the secret `host.setup.code_ref`, never logged, expiring after `host.setup.expires` (24h by default).
  `permguard setup https://<host>:5443 --code-file <file> --name <user> --password-stdin` (or `--email` for a user an identity provider signs in) makes the first administrator over `POST /auth/v1/setup`, once; the route then answers `404`.
  The Host reports `degraded: setup` while the code waits, and every attempt is audited; ten refusals in fifteen minutes close the route.
  `permguard setup <url> --check` and `GET /auth/v1/setup` say whether a Host waits, without the code.
- **An explicit recovery.**
  When every administrator is lost, `permguard host recovery start --reason <why>`, on the volume of a stopped server, makes a new setup code although administrators exist and records `host.recovery.started`; the Host stays `degraded: recovery` until an administrator runs `permguard host recovery acknowledge` (`POST /host/v1/recovery/acknowledge`, gRPC `AcknowledgeRecovery`).
  Nothing is deleted: ledgers, keys and the trail stay.
- The setup and recovery are library calls Permguard Admin uses as the CLI does: `permguard_host::setup`, and the control client's `SignIn::setup_status`, `SignIn::setup`, `Directory::recovery` and `Directory::acknowledge_recovery`.

### Changed

- **The offline bootstraps make only the first administrator.**
  `permguard host users bootstrap` and `permguard host grants bootstrap` still run again for the same administrator changing nothing, and now refuse a second one, naming `host recovery start`.

## [0.1.18] - 2026-11-05

### Added

- **Several identity providers at once, their keys fetched by the Host.**
  Each `host.principals[].oidc` entry is a provider with a `name`; its keys come from discovery (`<issuer>/.well-known/openid-configuration`, the default), a pinned `jwks_uri`, or a `jwks_file`.
  One task per provider fetches them every `refresh` (`1h` by default), early when a token names a key it does not hold (at most once a minute), never on a request; the last good set is kept under `host/authz/oidc/` and serves after a restart until `max_stale`.
  Fetches are HTTPS only outside `development`, with the system's authorities and an optional `ca_file`, no redirect, 256 KiB at most.
  New provider keys: `clients` (accepted `azp` or `client_id`), `token_types`, `link: email`, `ca_file`, `refresh`.
  A token naming `crit` is refused, `iat` is checked within the clock skew, and `email` names a subject only with `email_verified: true`.
- **Roles held by the Host.**
  A role is a set of grants held by `role:<name>`; its members are principals, a local user, a provider subject or every subject of a provider (`oidc:<issuer>`).
  The provider authenticates; the Host authorizes: a token's groups grant nothing.
  REST and gRPC (`RoleService`), and `permguard host roles list|get|create|update|delete|members|grant|of|apply`.
  `host roles apply plan -f roles.yml --out roles.plan` and `run --confirm-file roles.plan` converge a Host to a declared file, so the same file keeps several Hosts alike.
- **Local users, for deployments without a provider or beside one.**
  `host.authentication.methods` admits `password`, `oidc` or both.
  Passwords are Argon2id; sign-in is `POST /auth/v1/sessions` on the Server Host surface, over TLS outside `development`, with a lockout per user and per source address, and sessions of 256 random bits kept only as hashes.
  An optional or required TOTP second factor is sealed under the Host-local root `password.factor_key` names; `regulated` requires it.
  A provider subject acts as a local user when linked to it, or when its verified email equals the user's under `link: email`.
  REST and gRPC (`UserService`), `permguard host users …`, `permguard login|logout|password|factor`; `host users bootstrap --volume` creates the first administrator offline.
  A password typed at a terminal is read with echo off; it is never an argument.
- **The providers' keys are observed.**
  `GET /host/v1/providers` and `permguard host providers list|refresh` show each provider's key source, keys, last fetch and failure.
  The Host is `degraded: oidc` while a provider's keys are older than twice `refresh`, or missing after a failed fetch.
  Metrics `permguard_oidc_keys_oldest_age_seconds`, `permguard_oidc_providers_not_fresh`, `permguard_oidc_refresh_failures_total`; alerts `PermguardIdentityProviderKeysNotFresh` and `PermguardIdentityProviderRefreshFailing` in the lab rules and the chart.
- **One listener for workloads and people.**
  `tls.client_auth: optional` beside `tls.client_ca` (`PERMGUARD_*_TLS_CLIENT_AUTH`) verifies a client certificate when one is presented and admits a connection without one, whose requests a bearer token authenticates or are refused `401`; `required` stays the default.
  It needs `client_ca` and is refused beside an allow list; the listener is reported as `mutual_tls_optional`.
- **The Compose lab proves the providers.**
  `IDENTITY=1 scripts/compose-lab.sh all-in-one` runs a Keycloak of two realms beside the all-in-one and proves both providers, roles, local users and a key rotation over REST and gRPC.
- **A call a role allowed is attributed.**
  The `access` trail records `host.authz.granted` with the role as `granted_by` whenever a role's grant, not the caller's own, allows a Host API call.

### Changed

- **A bearer token is refused on a cleartext listener (breaking).**
  A request carrying `Authorization: Bearer` on a listener without TLS, not on a loopback address and not declared `public.tls.terminated_upstream`, is refused `401` before the token is read.
  Behind an ingress or a sidecar that terminates TLS, declare `terminated_upstream: true`; otherwise serve TLS.
- A refused bearer token is answered `401` with `WWW-Authenticate: Bearer realm="permguard", error="invalid_token"` beside the `Mutual-TLS` challenge.

### Security

- Creating a user or setting a password authorizes the caller before the password is read: a caller without the grant no longer learns the password policy, and no longer makes the Host compute an Argon2id hash.
- Every REST route of the Host API document and every gRPC method of the Host proto is walked by a conformance test: nobody is refused `401`, a principal without a grant `403`.

## [0.1.17] - 2026-11-04

`v0.1.16` was tagged and never published: the advisory gate refused it for RUSTSEC-2026-0433, published the same day. 0.1.17 is that release with the fixed lockfile.

### Added

- **A team can keep one policy per file.**
  The CLI setting `workspace.one_policy_per_file` (`PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE`), `true` or `false`, default `false`.
  When it is `true`, `refresh`, `validate`, `test`, `plan`, `apply` and `status` refuse a policy file that holds more than one policy, naming the file and the line where the second policy begins.
  When it is `false`, nothing changes: a file of several policies is split as before.

- **A shipping stall is reported, whatever the profile.**
  A decision or event stream behind its required subscriptions whose acknowledgement has not moved for five minutes, or four fifths of `objectives.evidence_shipping_lag` when that is shorter, makes the Host `degraded: shipping` in its status (`GET /host/v1/status`), naming the streams, and logs `host.shipping_stalled` (code `shipping_stalled`) once; `host.shipping_resumed` when it moves again.
  The gauge `permguard_stream_shipping_stalled_seconds` reads the longest stall, and the alert `PermguardEvidenceShippingStalled` (lab rules and chart, `metrics.prometheusRule.shipping`) fires past five minutes.
  With `evidence_shipping_lag` declared, readiness is held past four fifths of it, like the other objectives.

### Changed

- **The same policy twice in one file is named once.**
  `validate` said `appears in both <file> and <file>` with the same file twice; it now says `<file>: the same policy (<id>) appears twice in it`.

### Fixed

- **An all-in-one keeps its decision and event logs after a key rotation.**
  A Host running both Planes ships to its own Control Plane in-process, and its streams waited, at the first rotation of `data.attest`, for a cutover only a membership's coordinator journals: from then on, about an hour after start, nothing more reached the Control Plane's decision and event reads, silently and across restarts.
  The local pass now journals the cutover itself, as that Host is the member and the coordinator, and logs `host.local_cutover`.
  A Host already stopped resumes at its first pass after the upgrade and ships what it held on the volume, within the decision spool's bounds (`PERMGUARD_DECISIONS_LOG_SPOOL_AGE`, 24 hours, and `PERMGUARD_DECISIONS_LOG_SPOOL_BYTES`, 512 MiB, by default): a stream those bounds ended carries its discontinuity, as any spool overflow does.

### Security

- **`pulldown-cmark` 0.13.6 (RUSTSEC-2026-0433).**
  The quadratic parsing of nested wikilinks reached the build only: `prost-build` reads the comments of Permguard's own protocol files with it, every option on, while the gRPC code is generated; it never parses untrusted Markdown, and no Permguard binary contains it.
  The lockfile takes the fixed release, so the advisory gate passes again.

## [0.1.15] - 2026-11-01

### Fixed

- **A volume migrates on Windows.**
  A migration's preflight needs room for a second generation, and Windows cannot report free space, so every migration failed there with `measuring <volume>: unsupported`, a legacy audit chain's included: a server upgraded on Windows did not start.
  Where free space cannot be read, the bound is now reported as not measured and the migration proceeds; it builds beside the old generation and switches only after verifying the new one, so a full disk fails the build and leaves the old generation as it was.
- **A backup is taken on Windows.**
  The inventory bound every file of the volume, its `LOCK` files included, and Windows locks are mandatory: the running Host could not read the lock it holds, and `host backup prepare` failed with `another process has locked a portion of the file`.
  `LOCK` files say which process holds a volume, a journal or a spool, not what they hold, and are no longer bound; a backup made before still verifies.
- **Policies evaluate on Windows.**
  Cedar declines to evaluate with less than 100 KiB of stack left, and the stack headroom Permguard guarantees was left to each caller: a direct use of an evaluator skipped it, and on Windows, whose first thread has a megabyte, ordinary requests were refused with `recursion limit reached`.
  Every engine now guarantees its own headroom on evaluation and input check, whichever thread enters it.
- **The quota opens on Windows.**
  It measured the volume's free space at open, and Windows cannot report it: the Host could not account for a write. Where free space cannot be read, the floors are not measured, readiness does not depend on them, writes stay bounded by their accounts' limits, and usage reports the free space as not measured.
- **A directory lock holds on Windows.**
  It always succeeded there, so a probe could take a running probe's directory for a crash's leftover. It is now a handle that denies others the right to delete the directory.
- **The help names `permguard` on Windows.**
  `-h` printed `Usage: permguard.exe` where `permguard help` printed `permguard`; the servers named themselves after their executable the same way.
- **The benchmark measures CPU and memory on Windows,** through PowerShell's `Get-Process`, which has no `ps`, read in the invariant culture.
- **Evidence ships to a Windows control plane.**
  A verification key's id is `<ring>:<thumbprint>`, and the event and decision stores named its archive file after it: Windows takes no `:` in a file name, so no key could be archived and no history or decision was ever accepted there. Store file names derived from a label are now written portably (`:` as `%3A`); a key archived under its plain name on Unix is still found, never archived twice.
- **The probe reserves space on Windows** by extending a file, which NTFS allocates as `fallocate` does.
- **A Windows server stops in order.**
  It drained on Ctrl-C alone, and any other stop ended it where it stood, its history unshipped and its trails unsealed. It now drains on Ctrl-C, Ctrl-Break, its console being closed and the system shutting down, the stops Windows has instead of SIGTERM.

## [0.1.14] - 2026-10-31

### Changed

- **A policy has one identity on every platform.**
  The CLI makes every `\r\n` of a policy or schema file `\n` where it reads the workspace, before it hashes or stores anything, so a Windows checkout, where git writes CRLF by default, derives the ids and digests a Linux or macOS checkout of the same commit does.
  A file with LF is unchanged: same bytes, same id. A policy pushed with CRLF before this release carries its LF form on its next push: a new blob, and a new derived id unless an alias or its path carries it.
- **The token file reads as Windows writes it.**
  A leading UTF-8 byte order mark is dropped; a UTF-16 file, what Windows PowerShell 5 writes with `>`, is refused with how to save it as UTF-8, instead of `cannot be read`.

### Removed

- **The underscore alias binaries.**
  `permguard_all_in_one`, `permguard_control_plane` and `permguard_data_plane` were a second `[[bin]]` of the same entry point, built by Cargo and shipped by no archive or image.
  With MSVC both spellings link to one `.exe`, so a Windows build failed; each program is now one binary with its dashed name, `permguard-all-in-one`, `permguard-control-plane`, `permguard-data-plane`, as every release already shipped it.

### Added

- **The tests run on Windows in CI.**
  A `windows-tests` job checks out as git does on Windows, fails when any file came out with CRLF, and runs every test there; it is required, as every other job.
  `.gitattributes` keeps every text file LF on every checkout, so fixtures and vectors are the bytes that were committed.

## [0.1.13] - 2026-10-30

### Changed

- **The CLI is a library as well as a binary.**
  `permguard-cli` exposes what its commands do without a terminal: `engine` (with `clone` and the tracked ledger a pull reads), `check`, `decisions`, `events`, `host_proof` and `token`.
  The `permguard` binary is that library plus its arguments and its output, and Permguard Admin embeds it, so the application runs the same code with no CLI to install.
  Nothing a person or a script sees changes: the output of `clone`, `pull`, `check`, `decisions list` and `events list`/`get` is byte for byte what it was, and so are the exit statuses.
- **`clone` connects before it creates the destination folder.**
  A remote that cannot be reached no longer leaves an empty folder behind.

## [0.1.12] - 2026-10-29

### Changed

- **The Homebrew cask of the CLI is `permguard-cli`.**
  Every Permguard cask is now `permguard-<product>`, beside `permguard-admin` in the same tap: install with `brew install permguard/tap/permguard-cli`, and pin with `permguard-cli@<version>` or `permguard-cli@<major>`.
  An installed `cli` moves to the new name at its next `brew upgrade`, and `brew install permguard/tap/cli` keeps working; the versioned `cli@<version>` casks of earlier releases stay as they are.
  Homebrew 7 loads casks only from trusted taps: run `brew trust permguard/tap` once before the first install.
- **Dogwood 1.1.0, from crates.io.**
  The Dogwood runtime is upstream's published `dogwood-language` 1.1.0, pinned exactly, instead of a git revision before 1.0.0; no git source remains in the build, and `cargo deny` allows none.
  The language descriptor names the engine as it is published: `engine_name` is `dogwood-language` and `engine_version` `1.1.0`, so the Dogwood `descriptor_digest` a data plane announces changes; Cedar's and Rego's do not.
  Upstream now decodes an `@id` it lowers, and refuses an invalid escape such as `@id("bad\q")` that it used to accept; the alias Permguard derives is unchanged, since it already decoded the value and already refused that escape.
  The same holds for every string literal inside a `temporal { … }` block and for every annotation value, which the earlier revision kept verbatim, escapes included:
  - A temporal predicate holding an escape now compares the decoded string, as Cedar does: `input.server: "s\u{31}"` matches `s1`, so a stored policy can permit where it denied, on the same history.
  - An invalid escape in a temporal string or any annotation (`"s\q"`, `@advice("C:\data")`) is a parse error: a ledger holding one stops being served after the upgrade, every decision answering `503 ledger_incompatible`, and `pull`, `validate` and `apply` exit `64` in its workspace until it is edited.
  - Before upgrading, run the new CLI's `permguard validate` in each Dogwood workspace, which refuses the invalid escapes, and look for a backslash inside the `temporal { … }` blocks of the `.dw` sources, the strings whose meaning changes.
  During a rolling upgrade, data planes on either side of 0.1.12 can answer such a policy differently.
  Cedar stays at 4.11: Dogwood 1.1.0 still links the Cedar schema generator of the 0.6 line, which requires `cedar-policy-core` 4.11.0 exactly.

### Fixed

- **The all-in-one's Control Plane reads its own decisions and events.**
  `permguard decisions list` and `permguard events list` against an all-in-one answered nothing: the Control Plane reads what the Data Planes ship to it, and an all-in-one has no membership with itself to ship over.
  A Host running both Planes now ships its Data Plane's decisions and events to its own Control Plane in-process, every two seconds, as it already mirrors its own ledgers: no membership, no URL, no TLS, and each batch verified under the Host's own `data.attest` ring before it is kept.
  The first start rolls each stream over to a run fenced for this local shipping; what the earlier, unfenced runs hold stays on the volume and is not shipped.

## [0.1.11] - 2026-10-29

### Fixed

- **The Windows binaries are reproducible.**
  The Windows linker stamps the build time into each binary, so the release's independent rebuild matched every Linux binary and no Windows one (v0.1.10).
  The build now zeroes those timestamps, which nothing reads, in the binaries that ship and in the rebuild alike.

### Security

- **Rego partition schemas are enforced by `jsonschema` 0.59, since 0.1.10, and some answers change.**
  Up to 0.1.8, a `pattern` that hit the regex backtracking limit inside `not`, `if`, `oneOf`, `contains`, `patternProperties` or `propertyNames` counted as no match, so the document could pass a schema that should refuse it, contrary to the fail-closed rule; it is now refused `400 partition_input_schema`.
  Rolling back to 0.1.8 or earlier brings that fail-open back, and those binaries start on a newer volume without complaint.
  Patterns are now read as ECMA-262 regular expressions: `\s` also matches U+2028 and U+2029, and `[[:alpha:]]` is a bracket expression, not a POSIX class, so a value a schema refused can be admitted, and one it admitted refused.
  Before upgrading from 0.1.8 or earlier, look in the `*.regoschema` files for `[[:` and for `\s`, and for patterns with nested repetition such as `(a|a?)+`.
  The Rego `descriptor_digest` a data plane announces changes with the engine; decision records carry the digest of the build that decided them.

## [0.1.8] - 2026-10-28

### Fixed

- **The container images of a release are attested.**
  GoReleaser 2.19 leaves `digests.txt` empty for `dockers_v2`, so `v0.1.7` published its images without their build provenance.
  The release now reads every pushed tag's digest back from its registry, attests it and verifies it, as it does for the files.
  Correction (BUG-0221): this fix did not take effect in `v0.1.8` itself. The images of `v0.1.7` and `v0.1.8` were published without attestation, and neither release carries the exit gate's evidence (`provenance-images.txt`, `provenance-files.txt`, `evidence-manifest.json`), so neither can run with image verification on; images are attested from `v0.1.10` on, the release that made the fix work (`df43395a`).

- **`pulldown-cmark` 0.13.5 (RUSTSEC-2026-0414).**
  The Markdown parser `prost-build` uses at build time, never shipped in a binary, is moved past the advisory.

## [0.1.7] - 2026-10-27

### Added

- **Every release carries the exit gate's evidence, pinned and attested (WP-7.13).**
  The release pipeline fuzzes the tagged source for the release budget, ten minutes per target, and attaches `fuzz-release.json`.
  It attaches the serving gate's `permguard-gate.json` and the `traceability.json` report, which traces every section and finding of the blueprint to the code and tests that implement it and lists every recorded gap.
  A last job writes `evidence-manifest.json` over the release as published, pinning every file by its SHA-256 to the tagged commit and naming what the gate still lacks, then attests and verifies it.
  `scripts/verify-evidence.sh` repeats that verification from a downloaded release and fails closed.
  Correction (BUG-0221): `v0.1.7` was published without this evidence and with unattested images; the first release carrying both is `v0.1.10` (see `0.1.8`).
  CI uploads the traceability report on every run, and `task check:traceability` runs the check locally.

- **A subscription the coordinator refused is named on health (F-08).**
  A ship task answered `unverifiable` pauses until its membership's epoch moves, and one answered `fork`, `gone` or beyond what the producer holds stops until an operator acts.
  Either keeps the Host `degraded: evidence_shipping`, naming the stream, its resource, its task, its membership and why, after every shipping pass, and the capability is restored once none remains.
  A paused subscription resumes when the coordinator moves the membership's epoch; a stopped one is dropped when its task leaves the membership's manifest or the membership ends.

- **Storage security and declared service objectives (TS-5).**
  Bootstrap verifies the process runs as a dedicated non-root user and disables core dumps, reading the limit back.
  It walks the volume without following a link and refuses, from `production`, an entry another user owns or may reach, a symbolic link, a FIFO or another filesystem mounted inside.
  The filesystem probe and the qualification now run at every start; from `production` a qualified entry names its `encryption` mechanism, `revision` and `expires_at`, and an incomplete or expired one is refused.
  `operations.backup` gains `recovery_key` (a secret reference whose fingerprint is the id every snapshot manifest binds), `retention` and `destruction`.
  `restore plan` and `restore run` refuse a missing or wrong recovery key before they write anything.
  A new top-level `objectives` section declares eleven typed, bounded service objectives, cross-validated against the bounds that act on them.
  Discovery publishes the storage qualification and the objectives; readiness is held while a measured lag or headroom is past four fifths of its objective.
  The chart takes the declarations as `hostControls` and refuses a `production` render without them, or with a root or privileged pod; its pods apply the fsGroup with `fsGroupChangePolicy: OnRootMismatch`.
  The Compose lab runs its Hosts as the image's user with every capability dropped.

- **Restore and split-brain drills, and the baseline volume recovered through every migration (WP-7.7).**
  `scripts/drill-restore.sh` runs the restore drill on the Compose lab's `split-plane` profile.
  It takes an application-consistent backup of the Data Plane, answers decisions the backup does not hold, loses the volume, and restores the verified snapshot in `dr` mode.
  The drill then fences the Data Plane's memberships on the coordinator before restarting it.
  The restored Data Plane must come back as the same Host under a new boot, with its memberships active, serving its ledger and shipping again.
  `scripts/drill-split-brain.sh` proves on one volume that a successor started beside its predecessor, or a claim moved beside it, is refused before anything is written.
  Each drill writes a JSON record of what it proved and of what it did not.
  The new `drills` workflow runs both every week, the split-brain drill also on a cluster through `scripts/chart-takeover.sh`.
  The release pipeline runs them against the release, never blocking it, and attaches the records.
  `crates/permguard-all-in-one/tests/fixtures/legacy/baseline-8390f612` is the whole volume an all-in-one of the plan's baseline commit wrote, captured by `scripts/capture-baseline-volume.sh`.
  A test starts today's server on it, runs every migration to `finalize`, and checks that the same requests get the same decisions before and after.
  Upgrading that layout takes one manual step: the baseline kept the Control Plane's event store (`controlPlane.events.directory: data/events/store`) inside the legacy event history.
  `migrate events` refuses to archive the history while the store is there, naming its files; move the store out and point the configuration at its new place, then archive.
  The configured URL and its first-contact ring are removed in the same change: see *Removed*.

- **A serving gate before every release, and a failpoint for the no-network invariant (TS-4).**
  `permguard-bench gate` runs the candidate's own binaries over HTTP and gRPC, every workload and evidence mode.
  It fails unless the candidate answers within the published p99 at `bench/slo.json`'s representative concurrency and at the concurrency its headroom requires.
  It also fails unless, at four times its request bound, the candidate refuses typed, within the refusal objective and without an error.
  Every outbound client of the Host and its planes now asks `permguard_core::egress` first: the control client over HTTP and gRPC, the Host peer client and the Vault Transit custody.
  On the decision path the call is refused before anything leaves the process.
  The refusal is counted in `permguard_decision_path_egress_total`, which reads zero on a correct plane and fails the gate otherwise.
  CI runs the gate on every change; the release pipeline runs it on the tagged commit before anything is published.
  `permguard_core::fault` gains `Fault::SlowFsync`, a flush that succeeds after a delay: a decision on a slow disk is answered once its record is durable, or refused, never answered unrecorded.

- **A release benchmark, published with every release (TS-3).**
  `permguard-bench run` starts the release's own `permguard-all-in-one` on loopback, applies `examples/basics` with the release's own CLI, and measures the native PDP over HTTP and gRPC, with the decision log off and `required`, on a ladder of offered concurrency.
  The report (`permguard.bench.report.v1`) names the platform, the storage class with a measured `fsync` probe, the dataset and its digest, and per step p50/p95/p99 latency, throughput, CPU seconds, peak RSS, refusals by code and errors, with the refusal point of each run.
  The release pipeline measures the Linux binaries it published and attaches `permguard-benchmark.json` to the release; CI runs a short ladder on every change.
  `permguard-bench capacity <report>` reads off the concurrency each interface and evidence mode sustained within the published objective (`bench/slo.json`), less its headroom: capacity is configured from a report of the platform it runs on, never from a number measured elsewhere.

- **A conformance gate per language (TL-6).**
  `permguard_languages::conformance` records the languages model's eight gate items for Cedar, Rego and Dogwood.
  The items are golden vectors, upstream corpus parity, adversarial tests, replay on two platforms, the engine-upgrade differential, fault injection, stored objects and the supply chain.
  Each item passes with the tests and CI jobs that prove it, which a test checks are real tests, or is open with the reason.
  Cedar and Rego pass every item; Dogwood's golden vectors and its corrupted-store fault are open.
  Each runtime has a golden vector file of manifests, partitions and requests (`tests/vectors/<runtime>.json`), recorded against its locked engine.
  An engine upgrade fails until the vectors are recorded again with `PERMGUARD_BLESS=1` and their diff reviewed.
  Cedar reproduces the 74 requests of the 22 text-format cases of `cedar-policy/cedar-integration-tests` at its 4.11 run.
  Regorus reproduces 1452 of OPA's `v1.2.0` conformance cases, every folder its own harness passes, 8 set apart by name with the reason.
  Both corpora are vendored under `tests/corpus` with their source, revision and licence.
  The Data Plane's discovery document lists each runtime with its descriptor digest, whether this deployment serves it and its gate (`languages[]`).
  CI runs the languages crate on macOS as well.

- **Image verification at deploy (TD-4).**
  `imageVerification.enabled` starts every Permguard Pod the chart renders with a `verify-image` init container that runs `gh attestation verify` on the digest the Pod runs.
  The digest's attestation must name the repository, the builder workflow `release-build.yml` and the release tag.
  An unattested image, or one attested for another repository, builder or ref, never starts, and its Pod never becomes Ready.
  While it is on, each enabled component names its image by digest: `controlPlane.digest`, `dataPlane.digest`, `allInOne.digest`, `dataPlane.drainController.digest`.
  The verifier image is named by digest too, and the GitHub token comes from `imageVerification.tokenSecret`.
  `values-production.yaml` turns it on, and a `regulated` workload refuses to render without it.
  `docker/verifier/Dockerfile` builds the verifier from the pinned `cli/cli` release.
  No published image passes the defaults yet: 0.1.6's images carry no attestation and no release has been built by `release-build.yml`.
  0.1.5 passes with `release-pipeline.yml` and `refs/tags/v0.1.5` (`ops/container-verification.md`).

- **The Compose lab's five profiles (TD-3).**
  `docker-compose.lab.yml` runs `all-in-one`, `split-plane`, `multi-data-plane`, `multi-group` and `temporal-replicas`, started with the profile's name in `COMPOSE_PROFILES`.
  The lab's own test authority issues every certificate and grants its operator on each volume before the Host first serves.
  It enrolls each Data Plane over one-time invitations, with the exact fingerprints it read from both Hosts.
  A Data Plane holds two memberships with its coordinator: `policy.mirror` on the Control Plane's tree of its zone, and its shipping tasks on its own.
  Every Host is reached by its service name; the ports published on the host's loopback are ephemeral, and nothing depends on a loopback alias or the host's network.
  `scripts/compose-lab.sh` (`task lab:test`) starts each profile on fresh volumes and runs what it must prove, the same on Linux and on macOS.
- **`permguard host members sync <id>`.**
  The member side syncs one membership to the coordinator's signed manifest now, rather than at its next periodic pass.

- **The drain controller and the fenced recovery Job (TD-2).**
  `dataPlane.drainController.enabled` renders, per group that keeps a volume, a CronJob running `permguard reclaim run` and the template of its drain Job.
  A retained claim of an ordinal above the replicas gets a Job on that claim: the group's own image and configuration, a new claim generation, and `shutdown.recover_drain`.
  The recovery drain resumes what an earlier drain left, drains, and prints its signed drain receipt and verification bundle when the drain completes.
  The controller deletes the claim, under its UID, only when that receipt verifies under the member's identity pin its coordinator holds and is of the Job's own claim generation.
  The coordinator's frontier must also acknowledge every stream run the receipt names through its last sequence.
  A Job that fails, or that `jobDeadlineSeconds` ends (a forced timeout), keeps the claim and the Job; a Pod of the ordinal, or a group scaled back up, keeps it too.
  Its ServiceAccount may only read the group workloads, list and delete claims, create, read and delete Jobs, and read Pods and their logs, in the release's namespace.
- **The drain receipt (TD-2).**
  A Host whose drain completes can state it as a COSE_Sign1 `permguard.drain.receipt.v1` under its `host.operations` ring.
  The receipt names the Host, the volume, the claim generation, the time and every shipped stream run with its last sequence and acknowledgement.
  `shutdown.recover_drain` (`PERMGUARD_SHUTDOWN_RECOVER_DRAIN`) makes a run stop once started and print the receipt of a complete drain as one JSON line; an incomplete drain prints none and exits 75.
  A Host without its Host listener composes no Host API and issues no receipt.
- **The chart serves the Server Host listener (TD-2).**
  `controlPlane.hostListener`, `dataPlane.hostListener` and `allInOne.hostListener` render the `admin` listener on port 5444, with `allow`.
  Its mutual TLS comes from a `kubernetes.io/tls` Secret whose `ca.crt` verifies the client certificates.
  The control plane and the all-in-one get a `-host` Service, each group replica a `host` port on its headless Service, and `networkPolicy.host.from` names who may reach them.
- **Autoscaling a group that keeps a volume (TD-2).**
  It renders only with the drain controller enabled and a scale-down stabilization of at least the shutdown budget plus the drain Job's deadline.
  It also needs `persistence.takeover` qualified, with the driver, the storage class of its claims and the evidence of a qualification run.
  The autoscaler removes one replica per stabilization window.
  `scripts/chart-takeover.sh` runs part of that qualification on a cluster: it kills the replica's Pod while it writes, round after round.
  It checks that each successor claims a higher generation only after the old writer released the volume, and that recovery refuses no stale-writer frame, then runs `volume verify` offline.
  Its record says what it did not prove: on one node the volume's lock serialized the successor, and provider fencing, a node kill and a partition need the storage and the nodes being qualified.
- **`permguard reclaim run` (TD-2).**
  One pass of the drain controller, printing one JSON line per retained claim: `drain-started`, `draining`, `kept` with why, `reclaimed`, `in-use` or `deleting`.
  `--host-endpoint` names the coordinator's Host listener; the Kubernetes API is the cluster's own, or `--kube-api` with `--kube-token-file` and `--kube-ca`.
- **The chart deploys the data plane as named groups (TD-1).**
  `dataPlane.groups[]` renders one group per entry, and what a group leaves out comes from `dataPlane.groupDefaults`.
  A group states its name, its membership `selector`, `replicas` or `autoscaling`, `service`, `evidence.mode`, `persistence`, `assurance.profile` and `assurance.custody`, and `shutdown`.
  It may also state its own disruption budget, placement and network peers.
  Each group has its own workload, Service, NetworkPolicy, disruption budget, autoscaler and membership manifest, all selected by the `permguard.com/group` label.
  A group that keeps a volume is a StatefulSet with one claim template, and its claims are retained on scale-down and on deletion.
  Its claims ask `ReadWriteOncePod` from `production` on Kubernetes 1.29 or later.
  Its `preStop` hook runs `drain`, and its grace period is its `shutdown.timeoutSeconds` plus five seconds.
  The server's volume is the directory `/var/lib/permguard/volume` inside the mount, created for the server's user by the first Pod.
  An init container moves the volume's claim one generation forward in every Pod, so a `production` replica has the claim it needs and a previous Pod becomes a stale writer.
  Each group renders `<group>-membership`: the selector, minimum assurance and `tasks.json` that `permguard host members invite create` takes for its replicas.
  `values.schema.json` closes a group's keys: a key a group does not know is refused rather than ignored.
- **The chart states every Host's assurance profile and refuses what the profile refuses (TD-1).**
  The control plane and the all-in-one state theirs under their own `assurance`.
  A `regulated` Host is refused when `host.identity` or `host.operations` is not in `pkcs11` or `kms` custody.
  It is also refused when terminated upstream, on TLS 1.2, with an experimental runtime, or in `developmentMode`.
  The `development` custody is refused above `development`, and a `pkcs11` or `kms` custody without the references Bootstrap needs is refused at every profile.
  The chart also refuses duplicate or malformed group names, overlapping or malformed selectors, a selector outside `plane/data`, and a task wider than its membership.
  It refuses evidence or temporal history without a volume, a claim retention other than `Retain`, a shared access mode, and autoscaling a group that keeps a volume.
  It refuses a replicated temporal group without a declared shared consistency, and a drain that leaves no time to release the volume.
  `task check:chart` lints the chart and runs its rendering tests; `scripts/chart-e2e.sh` scales a group `3 → 1` and back on a kind cluster.
- **`drain`, for a container's `preStop` hook (TD-1).**
  Every server binary answers `drain [--pid 1] [--wait 0]`: it sends SIGTERM to the server in its container and returns.
  With `--wait <seconds>` it waits for the server to exit, and fails when the server is still running at the end.
- **`volume claim --next [--create]` (TD-1).**
  `volume claim --volume <directory> --next` moves the claim one generation forward, for an orchestrator that claims the volume before every Pod; `--generation <n>` stays for the operator.
  With `--create` it first makes a missing volume directory, owner-only, inside an existing mount, and refuses a missing mount.
- **A ledger's serving members and its evidence anchors from the command line (TC-5).**
  `permguard ledgers get` prints the members assigned to serve the ledger, their lease and last session, the assurance they declared (never shown as verified) and their last member-reported progress, alike over REST and gRPC.
  `permguard evidence anchors <zone> <ledger>` prints the retained prefix anchors of the ledger's decision and event streams through the Host listener, under `streams.read`, and says for each whether the Host serves the stream type and whether its stream list names the ledger.
  The catalog's online `holds` and `tombstones list` are listed `blocked`: the catalog serves no route for them yet.
- **The object sweep from the command line (TC-4).**
  `permguard gc objects plan [--zone <id> [--ledger <id>]] --out <file>` asks the Host API for a plan of the Control Plane's sweep, changes nothing, prints the candidates and what is kept and why, and writes the plan to a new owner-only file; `permguard gc objects run --confirm-file <file>` runs it once and prints what was removed, what was kept and why, where it stopped, and the receipt, over REST or gRPC.
  `gc mirrors|imports|streams` and `storage quota show|probe` are listed `blocked` in `ops/command-line.md`: the Host serves no such job or route yet.
- **Backups, their offline verification and the layout migrations from the command line (TC-3).**
  `permguard host backup prepare --token-out <file>` writes the snapshot token to a new owner-only file and prints the signed manifest, never the token; `finalize --backup-token-file --snapshot-id` and `abort --backup-token-file` end it (not `--token-file`, the bearer the command line authenticates with); `list` shows the Host's backups; over REST or gRPC.
  `permguard backup verify --volume <snapshot> --manifest <file> --bundle <file> --pin <fingerprint>` checks a snapshot offline against its manifest under the bundle `host keys bundle export` wrote: exit 2 when it is only crash-consistent.
  `permguard migrate plan --subsystem keys|audit|decisions|events --backup <reference> --out <file>` signs a plan receipt offline under the volume's `host.operations` (receipt operation `migrate`), `migrate run --confirm-file` spends it once and runs the server binary's own migration, `migrate status` and `migrate rollback --subsystem` read and undo a layout; a migration never builds its new generation over anything that exists, and dual control refuses an offline plan.
- **The `host` command family reaches the key rings, the audit trails, the configuration, the lifecycle and the plans (TC-2).**
  `permguard host keys {list, show, rotate, revoke plan|run, bundle export}`, `host audit {query, checkpoints, export}`, `host config {show --effective, revisions}`, `host status` and `host plans {list, approve}` call the Host listener over REST or gRPC, as `--host-endpoint` says, and print with `-o terminal|json|yaml`.
  A key revocation writes its plan to a new owner-only file and runs from it; `bundle export` and `audit export` walk every page at the frontier their first page fixed into a new owner-only file, the bundle in the shape `ledgers import --bundle` reads.
  `ops/command-line.md` is the command inventory: one row per command with its grant and its state, and a test walks the command tree against it; `host secrets`, `host drain` and `host maintenance` are listed `blocked`, the Host API serving none of their routes yet.
- **An operator plans and runs the object sweep on the Host API (WP-7.11b).**
  `POST /host/v1/gc/objects/plan` `{request_id, resource?}` and `POST /host/v1/gc/objects/run` `{request_id, receipt}`, gRPC `OperationsService.PlanGc` and `RunGc`, under the new grant `gc.manage` on the scope: the Control Plane, or a zone or ledger of it.
  A plan changes nothing and answers its receipt (`gc.objects`, no approval) and, ledger by ledger, the candidates and their bytes and what is kept and why: `reachable`, `pinned`, `grace`, `held`.
  A run spends its plan first, in an operation of its own, then sweeps the scope again outside any operation, under every recheck of the background pass, within `storage.gc.max_removals` and serialized with it, and answers what it removed, what it kept and why (`bound` too), where it stopped, and its receipt; a retry answers the recorded run, and a zone or ledger the catalog does not hold is `not_found`.
  Both are audited, `host.gc.planned` and `host.gc.ran`, a run even when it removes nothing, and the Plane's `store.swept` record names the plan.
  A store with `storage.gc.enabled: false` keeps every object: the job is not provided and the routes answer `unavailable`.
- **A garbage-collection pass is bounded and checks the holds again before it deletes (WP-7.11a).**
  `controlPlane.storage.gc.max_removals` (`PERMGUARD_STORAGE_GC_MAX_REMOVALS`, default `10000`) caps the objects one sweep removes; a pass that reaches it stops in the ledger it was sweeping, the next resumes there, and the `store.swept` record says where.
  Under each ledger's transfer lock, after its pins are read and its refs walked and right before anything of it is removed, the holds are read again: a hold added during a pass keeps its ledger whole, temporaries included.
  A push commit is refused `transfer_mismatch` when it reaches an object already on disk that its transfer did not declare and no ref reaches: a sweep could have removed it between its listing and the ref; one another ref reaches is pinned by the commit's session under the ledger's lock; a client declaring its whole closure, as the CLI does, is unaffected.
- **An exported archive is imported into another Host (WP-7.10b).**
  `permguard ledgers import <file> --as <zone>/<name>` and `permguard zones import <file> --as <zone>`, with `--mode archive|re-home`, the source Host's keys bundle (`--bundle`) and identity pin (`--pin`), reach `POST /v1/zones/{zone}/import` and gRPC `Import` under `catalog.write` and `policy.push`.
  The archive is verified whole before anything is written: the manifest from the bundle and pin, the bundle's digest, every object canonical, each ledger's objects exactly what its refs reach, every statement on a ref the manifest names, the counts.
  `archive` keeps it verbatim as foreign evidence under `<zone>/archives/`, never a ledger and never served; `re-home` creates new ledgers whose catalog record carries their provenance, lands their objects and copies no ref nor head statement, so a ledger serves once an operator pushes a head; a name already taken is refused and nothing is overwritten.
- **A ledger or a zone is exported as a signed archive (WP-7.10a).**
  `permguard ledgers export --zone <zone> <ledger> --out <file>` and `permguard zones export <zone> --out <file>`, over REST (`POST /v1/zones/{zone}/ledgers/{ledger}/export`, `POST /v1/zones/{zone}/export`) and gRPC (`ExportLedger`, `ExportZone`), under `catalog.read`, write a canonical CBOR archive to a new file only its owner reads.
  The bundle carries every object a ref reaches and every head statement byte for byte; the manifest, a COSE_Sign1 `permguard.ledger.export.v1`, is signed by the Host under `host.operations` — the one artifact a Plane may have signed on that ring, its payload written by the Host — and binds the source Host, every ledger's refs and counts, and the bundle's digest.
  An importer verifies it from the source Host's keys bundle and identity pin; an archive past what one message carries is refused before anything is signed.
- **A producer keeps acknowledged batches for a declared retention (WP-7.9b).**
  `operations.streams.acknowledged_retention` (`PERMGUARD_STREAM_ACKNOWLEDGED_RETENTION`, default `0s`) keeps each batch that long after every required coordinator acknowledged it, so a coordinator restored from a snapshot is resent what it lost: set it to the coordinators' snapshot interval plus their recovery time.
  Each run's acknowledgement keeps when it reached its value, a few coalesced points per run; an acknowledgement from before the setting ages from the first pass that sees it.
- **A producer resends to a coordinator restored from a snapshot (WP-7.9b).**
  Each run's acknowledgement records the coordinator boot id it was answered under; the first answer below it under a new incarnation rewinds that run and resends the retained sealed batches byte for byte from the coordinator's `expected_seq`, logged `host.stream.coordinator_restored`.
  Under the same incarnation an answer below the acknowledgement still stops the subscription `ack_behind`; a position below what the producer already deleted stops it with the new code `producer_gap`, logged `host.stream.producer_gap`, nothing reconstructed.
- **A snapshot is restored offline in one of three modes (WP-7.9a).**
  `permguard restore plan --volume <dir> --mode dr|forensic|clone --reason <text> --out <file>` requires the previous owner fenced by `volume claim`, a claim generation above the one the snapshot's last start recorded, then scans every journal and object tree, opens the identity and every ring through `--server-config`, and writes a mode-0600 plan receipt; `restore run --mode <mode> --confirm-file <file>` requires the same volume, mode and claim, scans again and transitions.
  `dr` keeps the Host and starts a new incarnation of it; `forensic` is never served — the server refuses to start on it, the offline commands that write refuse it, and no later restore but a forensic one runs on it; `clone` runs the offline emergency reset and makes a new Host.
  The restore is recorded `host/RESTORE` and audited `host.restore.planned` and `host.restore.completed`; under dual control the plan is refused, no approval reaching an offline volume yet.
- **The backup barrier is served on the Host API (WP-7.8b).**
  `POST /host/v1/backup/prepare`, `finalize` and `abort` under `backup.manage`, and `GET /host/v1/backups` under `backup.read`, answer alike over REST and `permguard.host.v1.OperationsService`, described in `host.json` and the proto.
  The server opens the volume's backups at start, recovers their operations with the transaction, and records the abort of a prepare a restart cut short; `operations.backup.recovery_key_id` and `encryption_profile` reach every manifest.
- **A mirror whose ledger or zone a legal or incident hold names is never reaped (WP-7.2 follow-up).**
  The Data Plane reads the Host's holds (WP-7.3c); a mirror its task no longer lists stays a candidate while a hold in force names it, and a plane handed no hold store reaps nothing.
- **The Host prepares an application-consistent backup of its volume (WP-7.8a).**
  `backup.prepare` raises a barrier in the mutation transaction: every new mutation — grants, keys, memberships, the catalog, the refs, the collections — is refused `unavailable` until the backup is finalized, aborted, or its barrier expires after ten minutes, while reads and decisions go on.
  It answers a COSE_Sign1 `permguard.snapshot.manifest.v1` under `host.operations`, binding the volume, the Host, the mutation revision, every file below `host/`, `data/` and `operations/` through a signed inventory, and the recovery-key id and encryption profile when `operations.backup` declares them, with a token answered once.
  `backup::verify` checks a snapshot offline against that manifest and the keys bundle kept outside it: application-consistent when every file matches, journals allowed to have grown, and crash-consistent only, with each difference, when a file changed, went missing or appeared.
  Writers outside the mutation transaction — the audit trail, the stream engine, the decision spool, the mirrors — are not paused, so a snapshot taken while they replace a view verifies as crash-consistent.
  The grants `backup.manage` and `backup.read` are registered; the routes reach the wire in WP-7.8b.
- **Membership mirrors are reaped only after a grace, settle name contests through aliases, alarm when stale during an outage, and report their progress (WP-7.2d).**
  A ledger its task's complete listing no longer names is tombstoned (`TOMBSTONE`) and still served, and removed only by a later complete listing at least `mirrors.reap_grace` (default one hour) after the first; a listing that names it again restores it, and each step is audited (`mirror.tombstoned`, `mirror.restored`, `mirror.reaped`).
  Two coordinators serving a ledger under one name stay refused until `mirrors.aliases` names the authority the names mean; the gate, the decision path and the round all resolve through it, and an alias whose authority holds nothing serves nothing.
  Every round measures every held mirror, a coordinator that did not answer included, and alarms on each past `mirrors.stale_after`, naming its task and whether it is required (`permguard_sync_mirrors_stale`); every request answered from such a mirror is counted (`permguard_authz_stale_served_total`).
  `mirrors.revocation_objective` declares how soon a revocation must arrive, and a configuration whose polling bound `interval × (1 + jitter)` cannot meet it is refused.
  After every round each task reports its mirrors' state, counter, head and verification time on its own session, as member-reported `policy.mirror` progress.
- **A membership mirror switches through one journal, and wakes on ref hints (WP-7.2c).**
  A mirror over a `policy.mirror` task appends one item to its `journal.cborseq` for each verified advance — the task's revision, authority, zone, ledger, ref, head, counter, ref digest, ring epoch and set, the verification time, the closure digest, the exact signed statement and ring binding — and that append is the switch.
  `VERIFIED.cose`, `RING-BINDING.cose`, `CHECKPOINT.cbor` and the checkpoint the decision path reads are views written after it and rewritten from it whenever a crash left them behind; a mirror that does not move appends nothing.
  The journal stays bounded, rewritten atomically past 64 items with the latest 16, and a checkpoint found ahead of it is refused rather than rewound.
  Each task the plane follows is watched: a ref hint from the coordinator runs the ordinary round at once, and a watch that is lost, overflows or goes silent runs one too before it reopens, so revocation reaches the plane in the time a round takes rather than the polling interval.
  Hinted rounds keep at least one second between them.

- **A membership mirror trusts only the `control.attest` set its membership pins (WP-7.2b).**
  A ledger mirrored over a `policy.mirror` task verifies its head statement under the coordinator's `control.attest` keys the membership's signed manifest pins, never a key ring fetched from the coordinator; a task whose membership pins none is not mirrored.
  The statement must name the task's coordinator as its authority and the pinned set's epoch and key-set digest.
  The ring never goes back: a pin below the epoch a mirror was verified under is ring rollback, another set at the same epoch equivocation, and either refuses the mirror's advance before anything is fetched.
  The checkpoint keeps the ring's epoch and key-set digest, and the mirror keeps the pinned binding in `RING-BINDING.cose`.

- **A Data Plane mirrors the ledgers of its `policy.mirror` memberships over their task sessions (WP-7.2a).**
  With `mirrors.enabled`, every active `policy.mirror` task of the Host's memberships is followed: each round the member opens a session to the coordinator, lists the ledgers the task covers through the new `list_ledgers` operation, and pulls each over that session, with the same verification and checkpoint a configured URL gets and no URL, TLS root or statement key of its own.
  `mirrors.tasks` may narrow them by membership and task id with anchored zone and ledger patterns.
  A ledger mirrored over a membership lives under its coordinator, `mirrors/<authority-host>/<zone>/<ledger>`, so two coordinators claiming one pair of ids never share a directory.
  A request naming a ledger two mirrors answer to is refused `unavailable`, and every round reports the contest; a coordinator reads below a session's resource only where the task's signed selector reaches below it.
  A coordinator is one source however many tasks reach it, required when one of its signed tasks is, even one `mirrors.tasks` leaves out; a task's mirror is removed only by that task's complete listing.
  The rounds now wait `interval × (1 + jitter × u)`, `u` drawn in `[-1, 1]` from the operating system's CSPRNG, the full jitter in both directions.
  Configured URL sources keep working unchanged until their removal (WP-7.7).

- **REST and gRPC carry the same values, and the gap that remains is published (WP-7.5b).**
  A REST evaluation or submission body is read strictly: a member named twice at any depth, open containers included, is refused `payload_malformed` before any policy runs.
  Numbers travel only inside ±2^53 on both transports: REST now refuses a number past it with `value_unrepresentable` in an evaluation and in a submission, as gRPC and the client already did, and a whole number written as a decimal reaches a policy as the integer it is over both.
  Where the Data Plane gRPC listener serves the evaluation interfaces, discovery and `host status` publish the relaxation `grpc.transport_parity_partial`: protobuf decoding drops an unknown field and keeps the last of two map entries.
  Under `regulated`, which requires a strict protobuf decoder this build does not have, the evaluation interfaces are not served over gRPC at all; the plane's own gRPC service stays.

- **Every evaluation interface goes through one pipeline (WP-7.5d).**
  The native and temporal adapters, over HTTP and gRPC, decode their request into one tagged `EvaluationRequest`, whose interface id is fixed by the question's shape and never by caller data, and hand it to `evaluation::evaluate`.
  It authorizes the actor on the exact ledger before anything is read, then answers through the handler of that interface; the temporal handler is built over the native decider, so both read the same verified snapshot and write the same decision log, and they never share a transaction.
  A question of an interface the surface holds no handler for is refused `unavailable`.
  What each transport answers is unchanged.

- **A decision record names its interface, its authenticated actor apart from the asserted principal, its question and its runtimes (WP-7.5c).**
  Version 1 decision records gain four optional members, inside the record digest and its logical identity: `interface`, the exact evaluation interface; `actor`, the principal the transport authenticated the request as, pseudonymised like `subject`; `question`, a keyed commitment to the interface, the store and the one evaluation asked; and `descriptors`, each partition of the profile with its runtime's descriptor digest.
  The request's `principal` stays the member of that name and is only what the caller asserted: it is never recorded as the actor, and a request no transport authenticated records no actor.
  Temporal decisions record the source the submission authenticated as.
  A record written before carries none of the four members and digests as it always did.

- **A partition promises only the interfaces its runtime implements, and a compiled partition is keyed by everything it was compiled for (WP-7.5a).**
  The load gate refuses a partition whose `interfaces` name one its runtime's descriptor does not implement, by exact id; no runtime implements two, so a partition listing two is refused before an artifact could serve an interface it was not written for.
  A profile's compatibility with a partition is read from the descriptor's interfaces rather than inferred from the kind of language.
  The compiled-partition cache key adds the interface, the assurance profile and the enabled experimental contracts to the commit, partition and descriptor, and a ledger warms every interface its partitions promise.
  No Trust Anchor interface is registered, implemented or bindable, and a test holds that absence.

- **A PEP verifies a signed decision response offline (WP-6.6c).**
  `permguard_control_client::attestation::verify` takes the request bytes sent, the response bytes received, the pinned `data.attest` keys, the expected audience, clock, advertised validity and skew, an optional exact policy state, and the PEP's outstanding nonces.
  It checks strict JSON, the closed flattened JWS in canonical base64url, the JCS header and its type, algorithm and key, the signature, the closed JCS payload, the audience, both digests recomputed, the request ids, decision and evidence against the answer, the policy state and the lifetime.
  The nonce is spent only once everything verified, so a forged response cannot burn a genuine one and a replay is refused.
  A failure names the binding and never becomes a deny.
  A golden vector under RFC 8032's published test key is frozen in `contracts/vectors/signed-response.json`, and every binding altered alone is refused by name.

- **A native decision response is signed on request under the plane's `data.attest` ring (WP-6.6b).**
  A request carrying `request_nonce` from an authenticated caller is answered with a top-level `attestation`, a flattened JWS of type `permguard.decision.response.v1`; gRPC carries the same three values in its `Attestation` message.
  Its protected header is the closed JCS `{alg, kid, typ}`, and its closed payload binds the request digest, the nonce, the request ids, the caller's authenticated principal as `audience`, the exact policy state, the decision, the response digest, the evidence and a lifetime.
  The policy state names the Host whose head statement vouched for the ledger, its ref, commit, counter and profile; the mirror checkpoint now keeps the authority and the ref, and a mirror pulled before signs from its next pull.
  A request for a signature that cannot be made is refused `503` `response_signing_unavailable` before anything is decided; an anonymous one is refused `401` where the plane signs.
  `decisions.response_signing` sets it: `enabled` (on where the ring is composed), `validity` (default `5m`, at most `1h`) and `clock_skew` (default `30s`, at most `5m`).
  Native discovery publishes `response_signing`, `{state: optional, validity_seconds, clock_skew_seconds}` or `{state: disabled}`, and lists `urn:permguard:pdp:v1:signed-response` exactly when signing is offered; the temporal interface publishes neither.

- **Every native decision says what became of its record, and a request for a signed response is never answered unsigned (WP-6.6a).**
  Each decision's `context.evidence` is the closed object `{mode, status, record_id, position}`: `disabled` with no log, and with one `durable`, naming the record's id and its Host position `{host_id, run, sequence}`.
  A boxcarred request carries it on each evaluation and not on the batch's own context; `context.id` stays and equals `record_id`.
  `request_nonce` is accepted: base64url without padding, 16 to 64 bytes, anything else refused as `invalid_argument`.
  Until this plane can sign, a nonce is refused before anything is decided or recorded with `503` `response_signing_unavailable`.
  The request and response digests a signed response will bind are fixed by golden vectors.
  Permit sampling below `1.0` is refused at start under `log.mode: required`, which answers only what it recorded.
  REST, gRPC and the OpenAPI document carry the same members.

- **A shared history keeps a durable logical index, and a conflict is handled per consistency mode (WP-6.4b).**
  Each ledger keeps `indexes/logical.json` under its temporal directory: per `(authenticated source, event_id)`, the digest, the event time and every position `(origin, run, seq)` that recorded it.
  An occurrence nobody vouched for keys by its origin instead, so it never collapses another origin's.
  The import feeds it, finding this plane's own copy of each new key, and this plane's journal is read past a saved mark for the keys another origin already holds.
  It is pruned at the import horizon and rebuilt from the consumer and the journal when it does not read.
  Equal bytes apply once after convergence with every position kept; different bytes quarantine the occurrence, even when only one copy falls in the window.
  A decision whose window holds a quarantined occurrence is refused with the new code `history_conflicted` (503) under `shared-bounded`.
  Under `shared-eventual` it is decided without it, reported in the new `history.quarantined` count, and every other origin that recorded it is named in `degraded`.
  An occurrence another origin recorded with other bytes is itself quarantined, and no decision is made about it in either mode.
  Idempotency is local and convergent, never exactly-once.
  REST, gRPC and the record's schema carry `quarantined`.

- **A temporal decision cites the exact vector frontier it observed (WP-6.4a).**
  The answer's `history` and the decision record's `event` reference gain optional members, first `frontier[]`: each imported run with `covered_through`, `low_watermark` and its gaps.
  They also gain `origin_set_revision`, `max_staleness_seconds`, the freshness bound in force, and `time`, `occurred_at`.
  Under `shared-eventual`, `degraded[]` names the required origins behind, gapped or past the bound; it is named only over the Host's import, never over the retired pull store.
  A replay reads exactly the frontier its decision cites, captured once.
  `watermark` and `gaps` keep their meaning, a `local` decision adds only `time`, and a record written before carries none of them and digests as it did.
  REST, gRPC and the record's schema carry the same members.

- **Dogwood's event version 2: one canonical field map the server projects (TL-5c).**
  A partition whose manifest declares `input: {type: permguard.dogwood.event.v2}` accepts occurrences carrying `fields` in place of `logged` and `request_context` (DOGWOOD-05).
  The server builds both projections per action and kind: a field the event and the action's context both declare is copied to both, so a caller can neither send two values nor omit one.
  A field one side only declares must be listed in the new optional artifact `projections.json` (`history_only`, `request_only`), or the partition is refused at load.
  A field neither side declares is refused, and a pin read from the context counts as shared, the server copying it into the history.
  A version 2 partition refuses version 1 occurrences and the other way round, and it replays the version 1 records of its history as they were written.
  The planes advertise and store both event types; the new artifact is refused on a partition that does not declare version 2.

- **A Dogwood file's `@id` is read as upstream's grammar reads it, and `max_window` is held to upstream by pinned vectors (TL-5b).**
  The alias is the file's one `@id("…")` annotation, read from each policy's annotation prefix rather than line by line (DOGWOOD-07).
  Its escapes are decoded by Cedar's parser, and it is held to the common identity grammar.
  A file declaring `@id` more than once, on one policy or across two, or an `@id` without a value, is refused at authoring and at load; split such a file into one file per `@id`.
  At load the annotations this build reads must be the ones upstream parsed, policy by policy.
  The `max_window` directive and the `@id` annotation are checked against upstream itself by vectors pinned to its revision (DOGWOOD-06).
  An upgrade that changes either grammar fails the build until the vectors are rerun.

- **Dogwood's warm state is bounded by bytes, its replays by a plan, and its providers are refused from `production` (TL-5a).**
  From the `production` assurance profile upward a Dogwood partition carrying `providers.json` or a `.rhai` program is refused at load (DOGWOOD-01).
  Upstream gives a running provider no wall-clock cancellation, so providers run in-process only under `development`; a partition without them serves at every profile that serves Dogwood.
  The fixed bound of 256 warm histories per partition is replaced by bytes: `dataPlane.events.warm.bytes` for the Host (default 256 MiB), `warm.zone_bytes` (default a quarter of it) and `warm.partition_bytes` (default 64 MiB).
  Each history is charged its engine and the events it observed, by an estimate a measuring test holds above what the engine retains (DOGWOOD-02, DOGWOOD-08).
  A cold history is replayed under `dataPlane.events.replay.max_records`, `max_bytes`, `timeout` and `concurrency` (DOGWOOD-03).
  Past any of them a decision kind answers `E` `evaluation_deadline_exceeded` and a history-only kind is accepted; the occurrence stays durable and the history is replayed before its next occurrence.
  `dataPlane.events.replay.prewarm` replays the most recently used histories of each ledger in the background after load, off by default and never touching readiness.

- **`permguard discover <url>` walks the discovery chain, and `inspect` reports states and stages.**
  `discover` starts from the address of a process's telemetry listener or of a plane, and follows each link over HTTP or HTTPS: the process document's `host_id`, the Host's state and each plane, each plane's state and interfaces, and each interface document's `version`, `component`, `state`, `stage`, `sunset` and `limits`.
  It never sends the operator's token, discovery being unauthenticated and a link able to name another host, and presents the operator's client certificate to the start address's host alone; a plane served only over gRPC is listed by its endpoint and not followed.
  A hostile document cannot hold the walk: at most 64 planes and 256 interfaces per plane are followed, an address already read is not read again, and every string a server sent is printed escaped.
  A link that does not answer is shown and the command exits `69`, and an address it does not walk is a usage error, `64`; a retired interface is shown as retired, and a deprecated one is warned with its sunset.
  `inspect` now reports each plane's `state` and, over HTTP, the interfaces its document lists with their `stage`, warning about a deprecated one; its exit codes are unchanged.

- **Decision signers of the Host's runs, the decision log's discovery document, and offline `decisions verify`.**
  `GET /decisions/v1/signers` and `GetSigners` answer a Host run named by `pdp`, its `host_id`, and `instance`, its run, in lowercase hex, from the signers the Host's stream observed; a pair no stream holds is `404` `stream_unknown`.
  The control plane publishes `/.well-known/permguard-decisions-native-v1-configuration` for `permguard.api.decisions.native.v1`: its endpoints, capabilities, offsets, read parameters and limits; its plane document lists it beside the event log's.
  `permguard decisions export` with `-o json` or `-o yaml` writes a self-contained archive in the format `permguard.decisions.export.v1`, records, envelopes and inclusion paths with their scope, always carrying its proofs.
  `permguard decisions verify --file <archive> --keys <jwks>` checks such an archive without contacting a server and exits `2` when a record was altered, an envelope does not verify, or a non-empty archive carries none.
  It also exits `2` when a record belongs to another scope than the one the archive binds, or when a producer stream's archive misses part of a signed batch.
  An archive that cannot be read, does not parse, declares another format or is truncated is refused with `decision_export_unreadable`, `decision_export_malformed`, `decision_export_type_unsupported` or `decision_export_truncated`, exit `64`.

- **A shared temporal decision reads the origins the member Host imports, and measures its freshness from the coordinator's checkpoint.**
  Under `shared-eventual` or `shared-bounded`, the Data Plane now reads, beside its own stream and what the HTTP pull imported before, the origins' runs its Host imported over `events.import`, from the Host's event consumer.
  It keeps a rebuildable index of each imported run under `planes/data/temporal/<zone>/<ledger>/imported/`, caught up from the consumer before a shared decision, so a decision reads its window and never the whole imported history.
  One logical occurrence, the same authenticated source and `event_id`, applies once whichever plane recorded it; one recorded with different bytes by two planes is left out of shared decisions, and said; a record with no source, or the anonymous one, is never merged with nor quarantined by another plane's.
  An imported run a decision's window reads that the consumer no longer holds whole, or a checkpoint the Host kept that does not read or names another ledger, refuses the decision `imported_history_unreadable` rather than deciding on less.
  `shared-bounded` decides only when the Host verified the coordinator's checkpoint within `events.pull.max_staleness`, the origins' runs are held through what that checkpoint names, and no gap is open, the Host's or the HTTP pull's: otherwise `history_stale` or `history_incomplete`, the event recorded and the decision withheld; an event's own time never counts.
  The Data Plane registers a retention floor on the consumer, measured as its own stream's is, from the retention minimum, the lateness and the skew, on every ledger the consumer holds; the imported runs below it are deleted by the Host's garbage collection once that floor is registered, and kept whole before and wherever it was never measured.

- **A member Host imports the required origins' event history over `events.import`.**
  A Host that is a member of a coordinator with an `events.import` task, under a shared consistency mode (`events.pull.mode` `shared-eventual` or `shared-bounded`), now pulls each ledger of `events.pull.ledgers[]` the task covers, on its periodic membership pass.
  It verifies the coordinator's checkpoint under the pinned `control.attest`, bound to its own session, ledger and coordinator, and each origin's manifest under the pinned `host.operations`; an origin whose manifest does not verify is left out of the pass and said.
  Each batch past what it holds is ingested, as the origin shipped it, into the origin's own run of the Host's event consumer, verified under the origin's `data.attest` pins the coordinator signs into the checkpoint, every set its membership's manifests held, so a batch sealed under a set the origin has since rotated away from still verifies: nothing is re-signed, and the Host's own stream is never imported back.
  The coordinator is the trust anchor: the member verifies the origins as the coordinator it pinned at approval attests them, not independently of it.
  A ledger two memberships' import tasks cover is imported by neither, and a ledger holding 1024 gaps is not imported further; both are said on every pass.
  Per ledger it keeps, beside the runs (`IMPORT`), the last checkpoint it verified, when, the origin set's revision, and every gap: a sequence the coordinator no longer holds (`retention`), a batch that does not verify (`unverifiable`) or that forks what is held (`fork`); a run is never imported past a gap, and the importer never removes one.
  The ledgers' zone and ledger must be identifiers; another is left out and said.
  The Data Plane does not read this history yet: a later change brings its shared modes onto it.

- **A coordinator serves `events.import`: the required origins' event history, with a signed checkpoint.**
  A Control Plane on a coordinator Host now answers the `events.import` task (contract version 1) on a member's task session over one ledger of the `data` plane.
  An `origins` request answers every required origin of the ledger, the coordinator's active members whose `events.ship` task covers it, with the manifest in force, and one observation checkpoint signed now by the Control Plane's `control.attest` ring (`permguard.event.import-checkpoint.v1`): what the coordinator holds of each origin's runs, their acknowledged sequence, the first sequence still retained and when the last batch was admitted, the origin set's revision, and the session's channel binding.
  The checkpoint is signed again on every request, also when nothing is new.
  A `batch` request answers the batch covering one sequence of one origin's run as the origin shipped it, its batch file and the ring statement it was verified under; the coordinator re-signs nothing, and never sends a member its own stream.
  The Host's event consumer now keeps, beside each run, every ring statement a batch was verified under (`statements/<sha256>.cbor`); a batch admitted before this release has none and is answered `unavailable`.
  The task's consumer side is the member's Host: a member Host declares it, and the Data Plane no longer does; until a later change brings the import itself, a member approved with the task does not pull.
  The origin set's revision digests each required origin's `host_id` and membership, so it moves when a member joins or leaves, and not when its manifest is re-issued.
  A set of more than 64 required origins, or of more than 1024 runs, is answered `unavailable` rather than signed.
  Each origin of a checkpoint also names its own `data.attest` pins over its membership's manifests, at most 64 (WP-6.2c2a).

- **The drained legacy event history is archived.**
  The history is drained once the old shipper has sent everything the version 1 event journals held, and every record they and the retired HTTP pull's store hold, and every unresolved pull gap, is older than the eviction's horizon (`retention_minimum` plus `allowed_lateness` plus `clock_skew` ago).
  Then `events.directory` is carried byte for byte, without the journals' `LOCK` files, into `data/events-legacy` under the layout `events-legacy`.
  Below the `production` profile the first start that finds it drained archives it; from `production` upward the start goes on and names `permguard migrate events --volume <dir> --backup <reference> --config <file>`, which archives it offline and reads the retention from the server's configuration file.
  A history still holding anything unshipped or anything a loaded window may read, outside the volume, or holding a file that is not the history's is not archived, and the start never fails over one.
  Once archived the Data Plane opens no legacy journal and no pull store: the legacy journal routes answer that the ledger is not held, and a shared mode without the Host's import decides as over a store that never read anything, so `shared-bounded` still refuses.
  The old directory stays until `permguard migrate finalize --subsystem events-legacy` removes it.

- **A drained version 1 decision spool is archived.**
  Once the old shipper has sent everything a version 1 spool held, the spool is carried byte for byte, without its `LOCK`, into `data/decisions/legacy` under the layout `decisions-legacy`.
  Below the `production` profile the first start that finds it drained archives it; from `production` upward the start goes on and names `permguard migrate decisions --volume <dir> --backup <reference> [--legacy <dir>]`, which archives it offline.
  A spool still holding anything unshipped, outside the volume, or holding a file that is not the spool's is not archived, and the start never fails over one.
  The old directory stays until `permguard migrate finalize --subsystem decisions-legacy` removes it.
  The zone key witness `ZONE_KEYS` moves beside the spool, to `data/decisions/ZONE_KEYS` by default, copied once from the spool or from its archive.

- **`streams verify` checks a stream's directory offline.**
  Every server binary gains `streams verify <dir> --keys <file>`, for a producer's or a consumer run's directory copied off a volume and the `keys export` of `data.attest`.
  It verifies every batch's signature, envelope and Merkle root, each run's chain from genesis or from its anchor, the anchor's checkpoint, and every record the journal holds against the batch that signed it, without repairing anything.
  It exits `0` when everything holds, `2` when a check found an alteration, and `1` when the directory or the keys cannot be read.

- **The Host API reads the streams.**
  `GET /host/v1/streams` lists what the Host's stream engine produces and consumes, with each resource's state and retention class.
  Under `/host/v1/streams/{plane}/{type}/` the `frontier`, `records`, `signers`, `subscriptions`, `gaps` and `anchors` reads answer for one resource, over REST and over `permguard.host.v1.EvidenceService`.
  They take the new grant operation `streams.read`, on `host` for the list and on the stream's resource for the rest.
  A `records` page starting below what a run still holds answers from there with the gap and the run's anchor.
  Batches are still shipped on the membership's task transport: `ShipStreamBatch` answers `UNIMPLEMENTED`.
  `permguard host streams list`, and `frontier`, `signers`, `subscriptions`, `gaps` and `anchors` with `<plane> <type> --resource <resource>`, print these reads over the Host endpoint's REST or gRPC; `runs` prints the frontier's runs as one history.

- **Stream evidence is deleted by an hourly job, and what goes leaves an anchor.**
  At start and every hour the Host deletes, of each stream it produces, the batches every required subscription acknowledged, for `history` streams only below the floor a Plane registers.
  Of each stream it ingests as a coordinator, it deletes the batches admitted longer ago than the `retention_seconds` of the task that ships them, for `history` streams again only below the Plane's floor.
  The deletion no longer happens in the shipping loop.
  Before anything goes, the run's `ANCHOR` keeps the deleted range, its last record digest, the digest of every deleted batch, the signer keys and the last deleted batch whole.
  Then a `host.stream.pruned` security record names what is about to go; a record the trail refuses deletes nothing.
  Every stream gets a `host.stream.pruned` record at every pass, with nothing removed when there is nothing to remove.
  One pass deletes at most 1024 batch files of a stream, and the journal segments that held only deleted records go with them.
  A member shipping again a batch the coordinator already deleted is answered `ok` when the run's anchor proves it is the batch that went, and `gone` otherwise.

- **Audit checkpoints leave the volume they attest.**
  A Host that is the member of an `audit.checkpoints` task ships each checkpoint it seals, in its trail's order, to the coordinator, which verifies it under the member's pinned `host.operations` keys and keeps it.
  A checkpoint that does not continue the trail the coordinator holds is refused as `fork`.
  While a required task exports a trail, retention deletes a sealed day only once the coordinator acknowledged the seal that closes it.
  From `production` up, a checkpoint not acknowledged within the new `audit.checkpoints.max_lag` (two hours by default) makes the Host `degraded: audit_egress`, naming the trail.
  So does a trail no required task exports, a Host with no membership side to send them, or an egress that cannot be checked.

- **A drain ships the evidence, and a volume left with unshipped records says so.**
  On shutdown the Host ships its streams to every required subscription until they reach the durable tail or `shutdown.drain_timeout` ends.
  A stream still behind is marked `unshipped` in its STATE, nothing past the coordinator's acknowledgement is deleted, and the drain is incomplete: the process exits 75.
  A start that finds a mark ships those streams once while the Host is in Load, then serves `degraded: evidence` until they are shipped.
  The member reports such a stream to its coordinator as `unshipped`, with its tail, and as `shipped` once it is, so the coordinator's member view shows the producer gap.

- **An identity reset stops task sessions first and seals the audit trails before its rings retire.**
  From the start of `identity/reset/run`, before the memberships are enumerated, the Host neither opens a task session as a member nor accepts one as a coordinator (`unavailable`).
  It takes no invitation, enrollment, approval or join either, until a normal reset refused as `identity_reset_incomplete` lifts that again, the identity unchanged.
  Before the identity and its key rings retire, every audit trail is checkpointed under the `host.operations` ring still active.
  A trail that cannot be checkpointed refuses the reset with `audit_unavailable`, the identity unchanged, to be planned again.
  The offline emergency reset, `permguard host identity reset run`, seals the trails the same way.
  A reset requires that recovery checkpoint: a process that composes no checkpoint signer refuses the run with `audit_unavailable` before anything changes.
  After a reset, joining with an invitation the old identity used reaches the coordinator, which refuses it, instead of answering the old identity's membership.

- **NOTP transfers are durable sessions, and a push is a security mutation.**
  A negotiation opens a transfer session, one record under `transfers/` beside the ledger, bound to the caller, the ledger, the ref, the request id and the request; the same request resumes it, the same request id with other parameters is refused `transfer_mismatch`.
  A push reserves the bytes it declares against `notp.ledger_quota_bytes` before anything lands, uploads only the objects its closure declared and no byte past the reservation, and pins its closure, so garbage collection keeps an upload however long the push takes, and for `storage.gc.grace` after it ends.
  Uploads, commits and fetches name their session and are refused `transfer_unknown` for another caller's, `transfer_expired` once it ended; a session stays open for `notp.transfer_ttl`, 15 minutes by default and at most one hour.
  The ref update runs in the Host's security mutation transaction: its intent, the ref record carrying the operation id and the commit are durable before the answer, `ledger.pushed` is recorded at each phase, and a start resolves an update a crash left open; a Control Plane composed without the transaction does not serve NOTP.
  REST, gRPC and the Host task transport share one facade and one compare-and-swap per ledger.
  A data plane member pulls over the `policy.mirror` task, its reads bound to its membership and the resource of its session, and every commit sends a `WatchRefs` hint to the watches of its ledger.
  The refusal codes `transfer_unknown`, `transfer_expired` and `transfer_mismatch` are new.

- **NOTP speaks its target messages: ref states, transfer sessions and a head statement bound to its authority.**
  A ref's state is now `(head, counter, previous_ref_digest)`, and its `ref_digest` is SHA-256 over the deterministic CBOR of that state under `permguard.notp.ref-state.v1\n`; a ref written before reads as a state without a previous digest, and its next write names it.
  A push names the state it replaces, `expected_ref {counter, digest}`, instead of the old head; the old head's label is retired and refused, and a state that is not the current one is a conflict before anything is checked.
  A negotiation opens a transfer session, `transfer_id` with a reservation and an expiry, that every upload, commit and fetch names, and a negotiation and a commit carry a `request_id`; until sessions become durable the server issues them and does not yet enforce them.
  The head statement adds the signing Host's `authority_host_id`, the `ref_digest` and the ring's epoch and key-set digest, under the content type `application/vnd.permguard.head.v1+cbor`, and is signed in the ring's suite; a six-field statement is refused.
  Clients judge freshness over `(counter, ref_digest)`: the same head reached through another history is an equivocation, and a checkpoint written before the ref digest is judged on its head until the next pull records the digest.
  A manifest partition may list the `interfaces` it promises; every profile's interface must be among them, and from `production` up a partition without them is refused at load (`interfaces.explicit`).
  The gRPC messages carry the same members, with `expected_old` reserved; the vectors are in `contracts/vectors/notp.json`.

- **Members ship their stream batches, each subscription acknowledged on its own.**
  The server's minute pass now ships what every active `decisions.ship` and `events.ship` task has due: one session per stream on its resource, batches sealed within the task's message bound, sent with the member's `data.attest` statement.
  Each subscription, a membership's ship task, keeps its own acknowledgement per run in `subscriptions/<membership>-<task>.cbor` beside the stream.
  `truncate_safe` is the least acknowledgement of the required subscriptions, kept as STATE's `acknowledged_seq`; the batch files every required subscription holds are deleted, never one beyond, and an optional subscription never blocks.
  `out_of_order` resends from the coordinator's next sequence, `store_unavailable` backs the subscription off from one second to five minutes with full jitter, `unverifiable` pauses it until the membership's epoch moves, so an approval or a re-pin resumes it without a restart, and `fork`, `gone` or an acknowledgement beyond what the producer holds stops it.

- **The coordinator ingests shipped stream batches.**
  A coordinator now serves `decisions.ship` and `events.ship` version 1: a member ships a sealed batch with its `data.attest` ring statement, and the Host's stream engine keeps it under `consumer/` per producer run.
  The batch is checked in the documented order: its producer's fork mark, the statement against the member's pin, the key in the pinned set, the signature and commitments, the task the batch names, the records' codec, then its range against what is held.
  The answer is `ok` with the highest contiguous sequence held, `out_of_order` with the sequence to resend from, `unverifiable`, `gone` below the oldest sequence retained, `closed` for a batch of an earlier membership epoch, or `fork`.
  A replay of records held is `ok` whatever its batching; a different record, a broken chain or a batch signed twice is a fork, which marks the producer's stream, records `host.stream.forked` in the `security` trail and suspends the membership.
  A store that cannot keep the batch refuses with `store_unavailable`, so the member retries; nothing is acknowledged before the batch file, its signer span, its records and STATE are durable.
  One producer's ingest never touches another's records.

- **Sealed stream batches, and stream cutovers on a re-pin.**
  A producer handed its descriptor's ring now seals its durable records into batches under `batches/<run>/<first>-<last>.jws` beside the stream.
  A batch is canonical JSON: a flattened JWS whose protected header names the descriptor's batch `typ`, the algorithm of the signing key and its `kid`, and the record bytes.
  The signed envelope names the stream key, the run, its membership and epoch when fenced, the range, the count, the head, the head before it (zeros at a run's first batch), the Merkle root over the record digests, the batch id, the time and the ring epoch.
  A batch is durable before the seal answers it, never signed again, and a crash between it and its bookkeeping leaves it sealed; the oldest run with unsealed records is sealed first.
  `signers.cbor` keeps, per run, the spans of the keys that signed it with each key's JWK, so a batch verifies after its key left the ring; a span is only ever appended.
  Under a membership's fence, a rotated key seals nothing until the coordinator journaled the stream's cutover at its next sequence.
  A member's cutover now names those streams, and is stream-less only when the Host signs none; a stream engine that cannot list its streams gets no cutover sent.
  The server seals the decision log's and the event journal's batches under `data.attest`.

- **The Host's stream engine.**
  `permguard-stream` gains the engine every Plane is to register its streams with instead of keeping a journal of its own.
  A versioned descriptor names the stream, its batch `typ`, record domain, codec, event types, resource shape, limits, retention, signing ring and membership task, and a change of a protected field is refused unless the version moves.
  Each `(plane, type, resource, producer Host)` is one physical stream under `host/streams/<plane>/<type>/<version>/producer/`, its resource present only as a digest.
  Its runs live in one framed journal of the storage library: a RUN-OPEN frame carries the run statement, a COSE_Sign1 `permguard.stream.run.v1` under the Host's `host.operations` key, and a TERMINAL frame ends it.
  Sequences restart at 1 in every run, and concurrent appends share one frame and one flush, no caller answered before the flush covering its record.
  A rollover names the run it ends; after a reported fork, appends and plain rollovers are refused until a successor names an operator-approved plan.
  STATE keeps the run and its watermarks, a rollover a crash interrupted completes on reopening with the same signed successor, and a STATE naming another stream is refused.
  `RESERVE` holds filesystem-allocated blocks, released just before terminal and rollover metadata are written; where blocks cannot be allocated, it stays empty.
  The decision log and the event journal are registered on the engine, and a Plane reaches a declared stream's producer through the composition; the existing spool, journals and stores keep writing until WP-6.1 and WP-6.2 adopt the engine, and a structural check refuses any new Plane-side engine.

- **Task type contracts, and zone keys delivered between Hosts.**
  Each of the six task types has one version 1 contract naming its provider and consumer roles and the Plane or Host serving each side; a Plane claiming a side of `audit.checkpoints` or `zone.secrets`, which the Host serves, is refused at startup.
  A coordinator holding its root (`operations.secrets.coordinator_root_ref`) now serves `zone.secrets`: over a zone resource it delivers the zone's shared pseudonym key, over a ledger that ledger's input-tag key, each only when the task's `resource_types` name its purpose.
  The keys travel on the task session alone and are written nowhere at the coordinator; the member stores them witnessed, then confirms each with a MAC bound to the session's channel binding, so a confirmation answers one connection.
  The coordinator keeps only the receipt, the versions confirmed and the transcript digest, which `GET /host/v1/members/{id}` and its gRPC twin show per task as `zone_receipt`; a member Host asks every minute for the keys whose receipt is not of its manifest's epoch.
  The bodies of the other five contracts still answer `not_served_yet`, and every required member's receipt does not yet gate a new zone key version.

- **Dormant members are suspended, then revoked, by their coordinator.**
  A membership whose coordinator issued it no lease for longer than the `dormant_after_seconds` its manifest signs is suspended, audited `host.membership.dormant`.
  Past `revoke_after_seconds` it is revoked, audited `host.membership.revoked`; both are initiated by the system's `dormancy`.
  A pass every minute applies them, and a lease asked once the threshold passed is refused before the pass runs.
  The clock is the coordinator's own: it starts at the later of the last lease and the membership's approval or last resume.
  A member's report or a sync never moves it, a resume restarts it, and a wall clock set back never shortens it.
  Revocation covers a membership suspended by an operator or a clone alarm, or held for review, too; a revoked member takes part again only through a new invitation and approval.

- **Ring re-pin across memberships, both directions, without a restart.**
  A member whose ring moved sends its new ring statement on a task session (`kind: repin`); the coordinator verifies the binding under the member's pinned identity and its continuity, issues the manifest at the next epoch with the new pin and the replaced one kept `retiring`, and answers a new lease on the same connection, so the session goes on.
  The exact current set is an idempotent retry; a lower epoch (`manifest_not_successor`) or another set at the pinned epoch (`manifest_equivocation`) is refused and recorded, and a further move waits for the first grace to end.
  The member then sends its cutover, the first sequence of each stream under the new set (`kind: cutover`), journaled before it is answered; below each stream's cutover only the retiring set verifies, at or above it only the new one.
  Once the stream consumer acknowledges every stream's old spans, a manifest revision drops the retiring pin.
  A ring's prepublished key takes over only once every active membership pins its epoch: the member's re-pinned manifest persisted, or, for the coordinator's own rings, every membership revised and delivered to its member by a lease or a sync; a pass every minute revises the coordinated memberships and re-pins the member's rings.
  The re-pin's records are registered in `contracts/cbor/membership.json` with golden vectors; applying the cutover to the streams arrives with WP-5.2.

- **The Host task router: versioned task contracts, signed limits, progress, watches and the replay gate.**
  A membership's task now signs the contract `version` both sides speak, and a member declares the contracts it registered in its enrollment request.
  Approval refuses a task unless this Host registered its side of that exact version and the member declared the other side (`task_unserved`); the Control Plane provides `policy.mirror` and `events.import` and consumes `decisions.ship` and `events.ship`, the Data Plane the opposite roles, the Host itself `audit.checkpoints` and `zone.secrets`, so a Host without a Control Plane refuses `policy.mirror`.
  A message reaches the handler registered for its task's version, and a declared contract whose handler is not there yet answers `not_served_yet`.
  The task's signed limits are enforced: `max_concurrency` open sessions (`task_busy` at the lease), `max_rate_per_minute` messages (`rate_limited`, the session kept), the batch and retention limits handed to the handler.
  An identical repeat of a request is answered its stored answer from a window of 1024 per task under `host/members/replay/`, a restart included; the same request id with another message is `request_id_reused`.
  A member reports progress on its task session; the coordinator keeps the exact report with its `received_at` under `host/members/progress/` (`report_out_of_order` below the one held) and writes `last_session_at` at every lease.
  `GET /host/v1/members` and `…/{id}` show, per task, the last session and the member-reported progress with its staleness, and the Control Plane's `GetLedger` answers `serving_members[]`, assignment and observations rather than a guarantee.
  A member may turn a task session into a watch: hints a handler publishes arrive coalesced by key, the newest counter winning, with a heartbeat every 15 seconds; an overflowing queue ends it `watch_overflow`.
  The new records are registered in `contracts/cbor/membership.json` with golden vectors.

- **Plan receipts and dual control for destructive operations.**
  Every two-step operation of the Host API (grant, key and membership revocation, identity reset) now answers a plan receipt, a COSE_Sign1 `permguard.operation.plan.v1` under the Host's `host.operations` key, binding the operation, the exact target, the revision, the planner, what the plan changes, its expiry and a nonce.
  The run presents the receipt, in place of `plan_id` and `plan_digest`; it is matched byte for byte against the plan the Host holds, run once, by the planner alone.
  Without `operations.keys` a plan is refused `unavailable`.
  Where `operations.dual_control` is in force (required by `regulated`, and now addable below it), an identity reset and a key revocation require one approval by another holder of the operation's grant before they run, and their plan lives 24 hours instead of 10 minutes.
  `GET /host/v1/plans?status` lists the plans whose operation the caller may do, and `POST /host/v1/plans/{id}/approve` records an approval, attested by the Host as a COSE_Sign1 `permguard.operation.approval.v1` and recorded `host.plan.approved`; the planner cannot approve its own plan (`plan_self_approval`), and a run short of its approvals is refused `plan_approvals_missing`.
  The offline `permguard host identity reset plan --out <file>` now writes the same receipt, readable by its owner only, and `reset run --confirm-file <file>` spends it before the reset; it needs a `host.operations` key the server's start activated, and under dual control an approval through the Host API.
  The receipt, the approval and what a plan changes are registered in `contracts/cbor/operation-plan.json`, with golden vectors in `contracts/vectors/plan.json`.

- **Audit checkpoints, anchored retention, reads and offline verification.**
  Every ended UTC day of every audit trail is sealed by a checkpoint, `checkpoints/YYYY-MM-DD.cose`: a COSE_Sign1 `permguard.audit.checkpoint.v1` under the Host's `host.operations` key, naming the day's first and last record, the last record's digest and the digest of the trail's checkpoint before it.
  A day is sealed when the next one starts, at start and every hour, and on demand up to the last record (`YYYY-MM-DD.<seq>.cose`); a sealed day takes no more records, whatever the clock says.
  A checkpoint that cannot be signed leaves the record standing and degrades `audit_checkpoint` until the next sweep seals it.
  Without `operations.keys` nothing is sealed.
  Retention now deletes sealed days only, writing `ANCHOR.cbor` (the first sequence kept and the seal of the last day deleted) first; checkpoints are never deleted.
  The new `audit.retention_security` (`PERMGUARD_AUDIT_RETENTION_SECURITY`) bounds `security` days; unset, they are kept for ever, as before, and a bound under one day is refused.
  `GET /host/v1/audit/{class}/records`, `…/checkpoints` and `…/export`, and the `EvidenceService` rpcs, read one trail under the new operation `audit.read` on its resource: canonical records beside their digests, the gaps a page cannot show (retention, an `access` queue's drops, missing records), a frontier an export keeps across pages, a cursor this process authenticates, and the checkpoints with the `host.operations` set and its `keys export` document.
  `audit verify --directory <volume> [--keys <file>] [--checkpoint <file>]` checks every trail of a stopped volume: chain, checkpoints, anchors and coverage, with the `host.operations` keys `keys export` printed and kept apart, or the volume's own, reported as not independent.
  With `--checkpoint`, a checkpoint copied off the volume earlier, the trail it names is verified from it, so a history rewritten since is found even when the volume's key signed the rewrite.
  A checkpoint signed by a key revoked since stands, as a warning, when a later checkpoint by a key that is not revoked chains over it; an ended day left unsealed, or a directory holding no trail, fails, and a failure exits non-zero.
  A composition may register a witness that co-signs each checkpoint (`<name>.witness.cose`); none ships, and an unanswered witness degrades `audit_witness` without holding a checkpoint back.
  Checkpoints stay on the volume: shipping them off it is a later change.

- **The Host listener: `admin.addr` serves the Host API.**
  The `admin` section, which was read and refused, is now the Host listener: `/host/v1` and `permguard.host.v1` on one port, over TLS, with `admin.tls` and `admin.allow` as before.
  It serves the grants: `GET` and `POST /host/v1/grants`, then the two-step `revoke/plan` and `revoke/run`.
  It serves the key rings (`GET /host/v1/keys`, and the public `GET /host/v1/keys/{ring}`), the lifecycle (`GET /host/v1/status`) and the effective configuration (`GET /host/v1/config/effective`).
  `GET /host/v1/config/effective` lists every setting the build reads with the value in force, its origin (`default`, `file`, `environment`, `command_line`) and its class: `startup` for what may differ between replicas sharing one file (binds, the volume and its directories, TLS files, key references, instance ids), `static` for the rest, the experimental switches included.
  `GET /host/v1/config/revisions` lists the changes the Host's dynamic journals recorded, newest first: the grant journal today.
  Every mutation carries a `request_id`; a retry inside ten minutes returns the stored answer, across a restart, from `host/state/replay/` on the volume.
  Every route decides with the Host's grants, under `authz.admin`, `lifecycle.read`, `keys.read`, `config.read` and `identity.read`.
  The last four operations are new to the grant registry.
  `admin.advertised_url`, optional, names where the listener is reached from outside; the keys redirect and `jwks_uri` use it while the listener serves plain TLS.
  The shipped development configurations bind it on `127.0.0.1:5444`; the container image exposes `5444`.

- **The Host guards its clock: `time.max_clock_skew`.**
  One time service now serves every Host path that reads the time: token expiry, grant expiry, the replay window, key rotation, and the `signed_at` of head statements and the gate on signing them.
  When the wall clock steps back by more than `time.max_clock_skew` (`PERMGUARD_TIME_MAX_CLOCK_SKEW`, default `30s`), the Host is in clock anomaly.
  In anomaly the Control Plane signs no NOTP head statement, since a verifier judges a head by its `signed_at`, and `GET /host/v1/status` lists `degraded: time` with the reason.
  Expiry keeps being judged at the time the clock was expected at, so setting the clock back never makes an expired token or grant valid again.
  The process stays ready: decisions, decision and event batches, and the audit trail keep going, ordered by sequence.
  The anomaly ends on its own once the wall clock passes the time it was expected at; opening and closing are audited as `host.clock_anomaly` and `host.clock_restored`.
  The highest wall time seen is kept in `host/state/CLOCK` on the volume, so a clock set back across a restart is caught at start.
  If that mark is itself wrong, left by a run under a clock set ahead, stop the server and remove `host/state/CLOCK`: the next start is a first start.
  A NOTP push or ref read that needs a fresh head statement during the anomaly is answered `503 unavailable`, to be retried.
  The OIDC key set's stale window is now measured in monotonic time, so a clock change neither shortens nor stretches it.

- **Subsystem layout migrations: `migrate status`, `recover`, `rollback` and `finalize`.**
  A subsystem laid out through the storage library keeps a manifest at `host/layout/<subsystem>/MANIFEST`, naming its layout version and generation directory.
  A migration runs offline, holding the volume: it writes an intent, builds the new generation beside the old one, verifies digests and counts, switches the manifest atomically and writes a commit.
  Evidence is carried byte for byte and never rewritten; a build that changes it, or writes into the old generation, is refused before the switch.
  The old generation stays after the commit until `migrate finalize`; `migrate rollback` returns to it, and refuses when the server has since written into the new generation.
  A server refuses to start while a migration is between two sides, and over a layout version or subsystem it does not read; `migrate recover` lands an interrupted migration on one side.
  The key rings are the first subsystems laid out this way: `keys-host-operations`, `keys-control-attest` and `keys-data-attest`.

- **One durability implementation.**
  Every store writes through the storage library: the decision spool, the event journals and indexes, the stream layout and signer manifests, the Control Plane's stores and cursor key, the Data Plane's temporal imports, the audit trail, the catalog and the key rings.
  No byte on disk changes: the formats are what they were, and existing volumes read as before.
  Every file the library replaces is created readable by its owner alone (`0600`), where it used to take the process umask: a backup or export user that read a state file, an index, a manifest or a key ring through a group permission now needs the owner's.
  The audit day seal, the private key files, a mirror's `IDENTITY` and `BLOCK`, a client store's refs and the server's key witness are written whole and flushed, where they used to be written in place: a crash no longer leaves a torn one.
  Where a store wrote a temporary and renamed it, flushed a segment or cut a torn tail by itself, the library now does it, with at least the flushes it had and the same fault handling everywhere.
  A structural check, `task check:durability`, reads every crate's syntax tree and fails on a durability primitive outside the library, however it is imported, aliased, pointed at or named inside a macro; the few uses it allows are listed with their reasons.

- **The audit engine: trails per class and resource under `host/audit/trails`.**
  Every audit record the server writes now lands in a trail of its class (`security`, `operations`, `access`) and its resource, `host/audit/trails/<class>/<SHA-256 of the resource>/`, one CBOR sequence per UTC day, each record chained to the one before it.
  Every action is registered with its class, its facts and its size; an unregistered action, an undeclared fact, a fact shaped like a token or a key, and a resource outside the action's root are refused before anything is written.
  A `security` record that cannot be written is answered as a failure to the code that recorded it.
  An `operations` record that cannot be written is counted and the Host reports `degraded: audit`; `access` records go through a bounded queue whose drops are counted and marked by an `audit.access_dropped` record in the trail that has the gap.
  With `audit.pseudonym` on, a principal is pseudonymised per resource: the Control Plane's and the Data Plane's trails do not correlate, but every tenant of one Plane shares its root until a Plane narrows its records to a tenant's resource.
  With it off, a principal is masked in the trail, as in every other sink.
  `access` and `operations` day files older than `audit.retention` are dropped; `security` ones are kept until checkpoints exist.
  The new trails carry no signed seal or checkpoint yet (WP-3.7), and `audit verify` does not read them yet; see the checkpoints entry above.

- **Grant mutations are one transaction with their audit records.**
  Every grant issue, revocation plan and run, expiry and bootstrap — from the Host API, the offline `permguard host grants`, or the Host itself — is an operation of the security-mutation journal in `host/audit/mutations/`.
  Its intent is flushed first and recorded in the `security` audit trail, the grant is written carrying the operation id, the commit and its answer follow, and the outcome is recorded with the same operation id.
  A crash at any step is resolved at the next start: an operation the grant journal shows is committed and recorded as `reconciled`, one it does not show is marked failed.
  An outcome record a crash interrupts before it is marked written is written again at the next start, so the trail can hold it twice under the same operation id and phase.
  A request the grant store would refuse — an unregistered operation, a stale revision, a plan that does not match — is refused before the operation begins and leaves no audit record.
  A retry with the same request id inside ten minutes learns the committed answer, across a restart, after a crash too.
  A grant's revision is now compared under the journal's lock, so two concurrent writers cannot both win a race.
  A structural check, `task check:mutations`, reads every crate's syntax tree and fails on a write to the grant journal outside a function holding the engine's token, or on the token built anywhere but the engine.

- **The Host identity: `host/identity/` on the volume.**
  A Host now has a stable `host_id` (a UUIDv7, `urn:permguard:host:v1:<host_id>` as its subject), an identity key numbered by epoch, a signed identity document and a chain of succession records, and a fresh `boot_id` at every start, kept in `host/identity/BOOT`.
  `INIT` marks the installation as existing; with it on the volume, missing or damaged identity state refuses the start, and no replacement key is ever generated.
  A copied volume is the same Host with a new `boot_id`.
  Under the `development` profile the first start provisions the identity; from `production` up the server refuses to start until `permguard host identity provision --volume <path>` ran, which prints the external witness to keep outside the volume and give as `host.identity.witness`, required from `production` up and compared whenever it is set.
  `host.identity.suite` chooses the key's suite at provisioning: `pg-ed25519-sha256-v1` (the default) or `pg-p256-sha256-v1`.
  `GET /host/v1/identity` answers the document, the successions, the epoch-1 public key and the protocol versions under `identity.read`; `POST /host/v1/identity/rotate` rotates the key under the new operation `identity.admin`, as a security mutation; `permguard host identity show` and `rotate` do the same offline.
  Audit records now name the identity's `host_id` and `boot_id`; trails written before keep the volume id they named.

- **Peer Host sessions on `permguard.host.v1.IdentityService/PeerChannel`.**
  Two Hosts authenticate each other with a session proof bound to the TLS connection it runs on: each side presents its identity, the initiator sends `hello`, the responder a `challenge`, and each signs the transcript with its identity key.
  A session runs on one bidirectional gRPC stream over one TLS 1.3 connection with mutual TLS; a connection that changes between phases, or a channel relayed through a TLS-terminating proxy, fails the session.
  One connection carries one session; the stream stays open, each frame bounded to 512 KiB, until the peer closes it or it stays silent for 15 minutes.
  `POST /host/v1/sessions/hello` and `/prove` answer `503 peer_sessions_unserveable`: peer sessions are never separate requests.
  The peers a Host trusts are pinned in `host.peers` (`PERMGUARD_HOST_PEERS`), each `{host_id, fingerprint}` with the first fingerprint `permguard host identity show` prints; a peer no pin names is refused.
  The highest epoch a session was established at is kept per peer in `host/peers/<host_id>.cbor` on the volume: a peer presenting a lower epoch, or another key for an epoch already seen, is refused.
  `admin.peer_sessions` (`PERMGUARD_ADMIN_PEER_SESSIONS`) is `end_to_end`, the default on a listener with `admin.tls.client_ca`, or `disabled`, the default otherwise; a deployment behind a TLS-terminating proxy or sidecar states `disabled`.
  `GET /host/v1/status` and `/.well-known/server-configuration` publish `peer_sessions: {served, reason}`.
  Every session established or refused is a `host.session.established` or `host.session.refused` record in the security trail, and is counted in `permguard_host_peer_sessions_total`.
  The operations are `enroll` and `membership`, which carry one request whose digest the `hello` names and both proofs sign, and `task`; a task message on an established session answers `not_served_yet`.
  A peer no pin names may open only an `enroll` session; a membership pins its peer for every other one.

- **Secrets are witnessed, and zone keys are derived per zone, purpose and scope.**
  Every root a Host resolves is at least 32 bytes and is witnessed per reference and version in `host/state/witness/<reference>/<version>`, and per role and version in `host/state/witness/by-role/<role>/<version>`: other material under a version already seen refuses the start, whichever reference names it, and a new key takes a new version.
  Key versions are written `vN` (`v1`, `v2`, …); any other form is refused.
  `operations.secrets.coordinator_root_ref` (`PERMGUARD_SECRETS_COORDINATOR_ROOT_REF`) names the root this Host derives zone keys from, at `operations.secrets.zone_key_version` (`PERMGUARD_SECRETS_ZONE_KEY_VERSION`, default `v1`); the development provisioner generates it when it is named.
  Decision input tags are keyed per ledger, and decision subjects are pseudonymised per zone, under keys derived from it, so every replica of a zone writes the same tags and tokens without holding the zone's root; a member's delivered keys are kept in `host/zone-use/` and arrive with memberships.

- **The Host's key rings: `host/keys/<ring>`.**
  The operations ring (`host.operations`), the Control Plane's (`control.attest`) and the Data Plane's (`data.attest`) are kept by the Host under `host/keys/<ring>/`: a journal of every transition, `ring.cbor` rebuilt from it, `public/<thumbprint>.jwk` kept for good, and each private key in `private/<thumbprint>.key` (`0600`, the `custody.plaintext` relaxation until WP-3.2).
  A key is prepublished, active, retired-public or revoked; exactly one is active, the private half is destroyed as soon as the key stops signing and the signings in flight end, and a retired key stays in the published set for `operations.keys.retain`, then leaves it.
  Every published set has an epoch, rising at every change of the set, and a key-set digest; the Host identity signs a binding of each epoch (`permguard.host.ring-binding.v1`, valid 30 days, issued again before it ends).
  `GET /host/v1/keys/{ring}` answers the epoch, the digest and the binding; `GET /host/v1/ring-bindings` lists the bindings under `identity.read`; `host.identity` is listed too, the identity's current key, and is never in a Plane's key set.
  `POST /host/v1/keys/{ring}/rotate` prepublishes a successor, and `POST /host/v1/keys/{ring}/revoke/plan` then `revoke/run` revoke a key at once, with its reason and compromise time, under the new operation `keys.admin`, each a security mutation; `host.identity` rotates through `POST /host/v1/identity/rotate` only.
  Every transition is also a `host.keys.transition` record in the operations trail.

- **A verification bundle: `GET /host/v1/keys/bundle`.**
  Under `keys.read` on `resource` (`host`, `plane/<p>`, `plane/<p>/zone/<z>`, `plane/<p>/zone/<z>/ledger/<l>`), the Host answers, page by page, what a verifier needs to check its signatures without asking it again: the identity with its succession chain, every public key its rings published, every ring binding it issued and the revocations.
  The first page fixes a frontier, each ring's epoch and journal entry and the identity epoch, and signs the manifest once: a COSE_Sign1 `permguard.keys.bundle.v1` under the `host.operations` key active there, over the Host, the resource, the frontier, the item count, the bundle digest and `issued_at`.
  Later pages present that manifest as `frontier`, with `cursor`, and receive the same bytes: a rotation or a revocation in between changes nothing they carry, and a frontier the Host did not sign is refused; after an identity rotation it answers `409 frontier_unreproducible`.
  The items are canonical CBOR (`contracts/cbor/keys-bundle.json`), the same bytes over REST and `GetKeyBundle`.
  `permguard_host::keys::bundle::verify` checks a bundle offline from the identity's first fingerprint, the one `permguard host identity provision` printed: every ring must be bound at its frontier epoch by the current identity key, so a superseded identity key vouches for nothing; a key, a binding or a revocation outside the frontier is refused.
  Each ring now keeps every binding it issues in `host/keys/<ring>/bindings/<seq>.cose`, by its journal entry; a binding from before this version is issued again at the next start.
  A Host without `operations.keys` has nothing to sign the manifest, and answers `503`.

- **Memberships between Hosts: `host/members/` on the volume.**
  A coordinator invites a Host with `POST /host/v1/members/invites` under the new operation `membership.admin`: the answer carries a 256-bit token once, and the coordinator keeps only the public key of an Ed25519 pair the token derives, so nothing it holds or lists can enroll in the member's place (`GET /host/v1/members/invites` lists invitations by id; `DELETE …/{id}?request_id=` revokes one; a retried create answers `409 invite_token_shown`).
  An invitation offers a selector and tasks, expires within 7 days (24 hours by default), is used once, and may name the one Host it expects (`expected_fingerprint`) and the least profile it accepts (`min_assurance`).
  The member joins with `POST /host/v1/memberships/join`: its server opens a peer session to the coordinator's Host listener, presenting its own `admin.tls` certificate and verifying the coordinator against `admin.tls.client_ca`, and signs the token proof there, bound to that TLS connection; without `admin.tls.client_ca` a join answers `503 peer_client_unconfigured`.
  The listener's certificate is then a client certificate too: one whose extended key usage names `serverAuth` alone is refused by the coordinator; give it `clientAuth` as well.
  The membership is `pending` on both sides; the coordinator approves it (`POST /host/v1/members/{id}/approve`, narrowing the request when it wants, never widening it: `membership_widened`), rejects, suspends, resumes, fences or revokes it in two steps, each a security mutation answering the signed manifest of a new epoch.
  The manifest is a COSE_Sign1 `permguard.membership.manifest.v1` under the coordinator's `host.operations` key: the two Hosts pinned by their first fingerprints, the tasks with their limits, the lease policy, the rings each side signs with and the digest of the manifest before it.
  The member fetches its manifests with `POST /host/v1/memberships/{id}/sync` and accepts each only as the exact successor of the one it holds, a transition the table allows, no wider than it asked and not past its `not_after`; two manifests of one epoch are `manifest_equivocation`.
  A membership pins its peer for every session only while active; pending or suspended, only to read its manifests; once ended, it lets its member read the manifest that ended it.
  `GET /host/v1/members?status=` and `GET …/{id}` list both roles under the new operation `membership.read`; `POST /host/v1/members/enroll` answers `503`, since an enrollment runs only inside a peer session.
  A task that names assurance requirements is approved only on an assurance binding (below), and a task no Plane of the coordinator acts in is refused (`task_unserved`): no Plane declares its task handlers yet.
  Every change is a `host.membership.*` record in the security trail; the records are canonical CBOR (`contracts/cbor/membership.json`), and the gRPC side is `permguard.host.v1.MembershipService`.

- **An identity reset: `POST /host/v1/identity/reset/plan` and `…/reset/run`.**
  Under `identity.admin`, a reset retires the Host identity for a new `host_id`; it is never a rename.
  The run first asks each coordinator to revoke the memberships this Host is a member of and keeps the revoked manifests as receipts; a `normal` reset that does not reach them all answers `409 identity_reset_incomplete` naming them and changes nothing, an `emergency` one marks those memberships `orphaned` and names their coordinators in `orphaned[]`.
  The memberships it coordinates are ended here and its invitations revoked, then the identity and the key rings are retired: they sign nothing more, their public records are kept in `host/identity/retired/<old host_id>/` and `host/keys/retired/<old host_id>/<ring>/`, their private keys are destroyed, and a new identity is provisioned under the same custody; each ring starts from a new key at the next start, so verifiers pin the Host and its rings again.
  A pending membership the member asks to revoke is rejected by its coordinator, and that rejection is the receipt.
  The process then reports `degraded: identity` and serves the new identity once restarted; a deployment pinning `host.identity.witness` sets the new witness the run answers.
  `permguard host identity reset plan --out <file>` and `reset run --confirm-file <file>` do the emergency reset offline, with no coordinator reached; an interrupted reset refuses the start until `reset run`, with no plan, completes it.

- **A verification bundle carries the members a Host coordinates.**
  A bundle for a resource an active membership's task covers also carries its member: the manifest, the member's identity as its enrollment session proved it and the ring statements the manifest pins (`peer` items, listed by one `peers` item whose count and digest the frontier names, at most 8192 memberships per bundle).
  `permguard_host::keys::bundle::verify` walks from the coordinator's pin to the member's keys, so one bundle verifies both Hosts' signatures.

- **Assurance appraisal: `membership.appraisal` and `POST /host/v1/members/{id}/appraise`.**
  A task may require controls of the assurance table by name (`custody.hsm`, `operations.dual_control`, …); a name that is not a control is refused at invitation.
  The coordinator's policy, `membership.appraisal.controls` (`PERMGUARD_MEMBERSHIP_APPRAISAL_CONTROLS`, `control=class` pairs), names for each control the least evidence that satisfies it: `declared`, `operator-approved` or `attested`, a stronger class satisfying a weaker requirement.
  A control the policy does not name makes the task unapprovable; with no policy configured, no task requiring a control is approvable.
  `approve` takes `assurance {approvals, evidence}`: an operator's approval of a control carries a reason and an expiry and is recorded whole as `host.membership.assurance_approved` in the security trail, its principal the caller; evidence goes to the verifier it names, against the nonce the member view shows.
  No verifier ships: a control wanted `attested` is `assurance_unavailable` until a composition registers one, and a binding it attested admits nothing once its verifier is gone.
  `membership.appraisal.max_binding` is at most 365 days; a revocation is recorded with its reason as `host.membership.assurance_revoked`.
  What is accepted is an assurance binding signed in the manifest (label 8): the member, the tasks, the policy revision, one claim per control with its class and who vouches for it, and an expiry no later than `membership.appraisal.max_binding` (default 30 days), an approval's or a result's.
  An approval short of what the policy wants is refused with `assurance_refused` and audited; a declaration never satisfies a control the policy wants approved or attested.
  `POST /host/v1/members/{id}/appraise` (gRPC `AppraiseMember`) renews or revokes the binding of an active membership, each a new epoch; `GET /host/v1/members/{id}` shows the binding and, while one can be appraised, what the policy wants and the nonce.
  A binding admits nothing once expired, revoked or appraised under another policy revision, and the task sessions below check it before every lease.

- **Task sessions and leases on the PeerChannel; the clone alarm.**
  A member opens a task session to its coordinator on `permguard.host.v1.IdentityService/PeerChannel`, the hello naming the membership and the task; the coordinator never dials.
  Its first frame asks for a lease at the epoch the member holds, from this incarnation of the member (the volume's boot id), over one resource inside the task's selector, with evidence when the task's controls need appraising.
  The coordinator signs a lease (`permguard.membership.lease.v1`, under `host.operations`) bound to that connection by the digest of its exporter, to both boot ids and to the task's limits; it lasts until the earliest of the session bound, the assurance binding's expiry and the manifest's.
  The member verifies it under the coordinator key its manifest pins, keeps it in `host/members/leases/`, and never extends it; a task stands `live`, then in its offline grace, then `offline`.
  Every task message repeats the membership, the task and the epoch: an older epoch is `epoch_stale`, a fenced lease too, an epoch the coordinator never issued `epoch_unknown`, which holds the membership for review until it is revoked (`membership_held`); an expired lease is `lease_expired`; each ends the session, and every refusal but the expiry is recorded in the security trail, as is every lease issued (none is issued the trail cannot record).
  A second incarnation of the member while another holds an open session (a copied or restored volume started beside the original) is refused with `clone_suspected`, the membership suspended and `host.membership.clone_alarm` recorded with both boot ids.
  A restored member is stale until it syncs; its next lease, under its new boot id, confirms the fence.
  No lease is issued while the clock is in anomaly, nor once the coordinator's `host.operations` key has rotated past the one the manifest pins (until the re-pin); a message body is at most 448 KiB and within the task's signed `max_body_bytes`.
  A held membership shows `held_epoch` in `GET /host/v1/members/{id}`.
  `GET /host/v1/members/{id}/sessions` (gRPC `ListMemberSessions`) lists the open sessions with both boot ids; `POST /host/v1/tasks/{task}/session` answers `503`, the task session running on the PeerChannel only.

- **Every listener says what it demands of its clients: `listeners[]`.**
  `/.well-known/server-configuration` and `GET /host/v1/status` (gRPC `GetStatus`) list each listener of the process, sorted by name: `name` (`host-api`, `telemetry`, `control-http`, `data-grpc`, `control-http-grpc` for one listener serving both), `class` (`host`, `plane_public`, `telemetry`), `authentication` (`none`, `tls`, `mutual_tls`, `upstream_tls`), `client_allow` and `tls_min_version`.
  No address, certificate or peer is named.

- **The TLS suites are named, not inherited.**
  Every listener and the peer client negotiate only TLS 1.3 AES-256-GCM, AES-128-GCM and CHACHA20-POLY1305, TLS 1.2 ECDHE with AES-GCM or CHACHA20-POLY1305 where a `min_version: "1.2"` allows it, and the X25519, P-256 and P-384 groups: the set offered today, which a library upgrade can no longer widen.

- **The peer client checks the coordinator's certificate against `admin.tls.crl`.**
  A member reaching its coordinators applies the Host listener's revocation list as the listener does (the end entity only, a list past its `nextUpdate` refusing), and reads its certificate, key, authorities and list again for every connection: a renewed certificate or a new list applies to the next session without a restart.
  Material the member cannot read is answered as its own `peer_client_unconfigured`, never as the coordinator's refusal.

- **The CLI names its target and its operator: `--host-endpoint`, `--volume`, `--token-file`.**
  `--host-endpoint <url>` (or the setting `host.endpoint`, `PERMGUARD_HOST_ENDPOINT`) names the Host listener, for the `host` commands still to come, and `--volume <dir>` a Server Host's volume for the offline commands; the scheme of any endpoint chooses the transport, `https` for REST and `grpcs` for gRPC (`config set` and `inspect` now take `grpc`/`grpcs` too, `inspect` asking each plane its `GetInfo` and `GetHealth`).
  The operator's material comes from flags or the configuration: the settings `tls.ca_file`, `tls.cert_file`, `tls.key_file`, `tls.server_name` (`caFile`, `certFile`, `keyFile`, `serverName` under `tls:` in the file), or the key by reference, `tls.key_ref` (`keyRef`) set to `env:NAME` or `file:PATH`; a relative path in the configuration file is read from that file's directory.
  `--token-file <path>` (or `auth.token_file`, `tokenFile` under `auth:`, `PERMGUARD_TOKEN_FILE`) sends the token as `Authorization: Bearer` over REST and `authorization` metadata over gRPC on every network command, to verified `https` or `grpcs` endpoints only: with a token, a plain endpoint or `--tls-skip-verify` is refused.
  A token file that is not a regular file, is open to its group or to others, is empty, or holds more than one word is refused, and no token is ever printed, traced or echoed.
  A denial at a listener's gate (`unauthenticated`, `forbidden`) is reported with its code and no class over REST as over gRPC, exit 64.

### Changed

- **A `production` Host now needs its storage, backups and objectives declared (TS-5).**
  A deployment upgrading under `production` or `regulated` adds, before it restarts:
  `storage.qualified` with the volume's tuple and its encryption evidence: `storage.compatibility_mode` no longer admits an unqualified tuple under `production`;
  `operations.backup` with a recovery key named by secret reference (at least 128 bits, no other key's), an encryption profile, a retention and a destruction procedure;
  every key of `objectives`, and `storage.quotas.host.bytes` within `objectives.max_volume_size`.
  A volume a copy or a hand left readable to its group must be narrowed: `chmod -R go-rwx` on the volume directory; `volume claim --next` does it for the entries the process owns.
  From `production` a restore needs `operations.backup.recovery_key` in `--server-config`, and a backup must be finalized within `objectives.backup_interval`.
  Processes started with `development` keep starting and log what `production` would refuse.

- **`restore run --mode dr` rolls every producer run over (WP-7.7).**
  A snapshot's runs are behind what its coordinators may have acknowledged before the loss, so a restored Data Plane that appended to them wrote other records at sequences a coordinator already held.
  The coordinator rightly found a fork and suspended shipping, and nothing reopened it.
  The restore now ends each decision and event run of the snapshot at its last durable record and opens its successor, before it records the restore.
  The restored Host writes only to successors, which coordinators take as new runs.
  The report gains `streams.runs_rolled_over` and `streams.forked`: a stream already forked is left to its operator, named.
  A producer stream of a kind the restore does not know refuses it before anything is written.
  After a `dr` restore, and before the restart, fence the Host's memberships on each coordinator with `host members fence`: the Host that was lost may still hold sessions there.
- **A coordinator takes a batch signed again over the same records as an exact replay (WP-7.7).**
  A restored producer seals again the records its snapshot held unsealed; when it had sealed and shipped the same range before the loss, the second batch file differs only in its id and time.
  A coordinator holding a batch of that range now answers `ok` and keeps the first file when the new one is signed by the same key.
  It must also commit to the same run, range, previous head, head and Merkle root.
  Any other difference is still a fork; a held batch file that does not read is reported as the store's corruption, not as the producer's fork.

- **`host.operations` in a remote KMS is refused where decisions or temporal events are recorded (TS-4).**
  It signs the statement that opens a stream's run, which a decision log or a temporal journal does on the first record it appends, while a decision waits.
  The no-network decision invariant keeps a remote KMS off that path, and the decision path now refuses the call.
  The configuration is therefore refused at start, and the chart refuses it for a Data Plane that records evidence.
  Keep `host.operations` in `pkcs11` (or `file` below `regulated`) on such a Host; `host.identity` may stay in the KMS.

- **Past the request bound, a surface answers a typed refusal (TS-4).**
  It was a plain-text `503`.
  Over HTTP it is now the shared refusal body with `503`: class `unavailable`, code `unavailable`, and the message.
  Over gRPC it is a trailers-only `UNAVAILABLE` carrying `permguard-error-class` and `permguard-error-code`.

- **Policy evaluation, decision records and loads run on pools of their own (TS-3).**
  `dataPlane.decisions.evaluation_concurrency` (`PERMGUARD_EVALUATION_CONCURRENCY`) bounds the evaluations running at once, by default the Host's logical cores.
  A burst wider than that waits in `dataPlane.decisions.evaluation_queue` (`PERMGUARD_EVALUATION_QUEUE`, default 64) no longer than the request's deadline, and past it the plane answers `503` `evaluation_at_capacity` at once.
  Decision records, with the group flush they wait on, take slots of their own, as many as `max_blocking`; loads, temporal staging and replay keep `max_blocking`'s other pool.
  Under `required` evidence a plane past its records' bound now refuses `decision_unrecordable` instead of `load_at_capacity`: records waiting for their flush no longer take the slots the next request's load needs.
  The evaluation slots and twice `max_blocking` may not exceed the runtime's 512 blocking threads; a configuration that asks for more is refused at start.
  A `max_blocking` above 224 on an 8-core Host, valid before, is therefore refused: halve it, since it now sizes two pools.
  The pools report `permguard_evaluation_*` (with `_queued`) and `permguard_evidence_*` beside `permguard_blocking_*`.
  An evaluation's wait in the queue no longer counts against the deadline the quarantine breaker judges it by.

- **From `production` up, a Data Plane serves only runtimes whose conformance gate passes (TL-6).**
  A ledger of a runtime with an open item is refused at load, naming the items, even when its experimental runtime is opted into.
  Dogwood is therefore served only under `development` until its gate passes.

- **The Compose lab's `lab` profile is gone (TD-3).**
  It started both planes on a configuration that predates membership and published the Data Plane on the loopback alias `127.0.0.2`.
  `task lab:up` and `make lab-up` take `PROFILE` (default `split-plane`); Prometheus, Grafana, Loki, Promtail and Tempo start only with the `observability` profile, beside a lab profile or alone.
  `task lab:down` and `task lab:clean` stop every profile.

- **The chart's data plane objects are named after their group, and default to recorded evidence (TD-1).**
  The data plane workload, Services, ConfigMap, disruption budget, autoscaler and NetworkPolicy are named `<release>-data-plane-<group>`.
  A release that sets no `dataPlane.groups` renders the one group `default`, selector `plane/data/*`.
  That group takes the single-group keys `dataPlane.replicaCount`, `autoscaling`, `persistence`, `podDisruptionBudget` and `service`, which are refused beside `groups`.
  Upgrading from the single-group chart recreates the data plane under the new names, and clients that reached `<release>-data-plane` reach `<release>-data-plane-default`.
  Each new replica starts on a new volume with a new Host identity.
  The old chart's claim `<release>-data-plane` is kept on upgrade (`helm.sh/resource-policy: keep`) and no longer mounted, and the claims of its `perReplica` StatefulSet stay as Kubernetes left them.
  They may hold decisions and events the old replicas did not ship: recover them before deleting the claims.
  A group defaults to `production`, `evidence.mode: required` and a volume per replica, as the profile requires.
  Its decision log is rendered with `mode: required` and needs the Plane signing ring, the coordinator root secret and the pseudonymisation key from the deployment's secrets; `best-effort` is refused, as the server refuses it.
  `persistence.perReplica` and the chart-wide `persistence.enabled` now apply to the control plane and the all-in-one only.
- **The control plane and the all-in-one keep their volume in a directory inside the mount, under a claim (TD-2).**
  As for a data plane group, their working directory is `/var/lib/permguard/volume`, created for the server's user.
  When they keep a volume, a claim init container moves its claim forward before every Pod.
  Until now neither could start on a Kubernetes volume: making the mount's root private failed, its root belonging to root, and `production` refused a volume without a claim.
  A control plane volume written by an earlier chart, with its files at the root of the claim, is not read: move them into `volume/` before upgrading.
- **The chart renders the Host operations section as `host` (TD-2).**
  It rendered the older spelling `telemetry`, so a values file setting `host.principals` or `host.authz` in `extraConfig` produced a section the server refused as duplicated.
- **The command line reads chunked JSON answers (TD-2).**
  A server answering a JSON request with `Transfer-Encoding: chunked`, as the Kubernetes API does, was read with its chunk sizes in the body.

- **Discovery names the Host, every state and every interface's stage.**
  The process document at `/.well-known/server-configuration` on the telemetry listener now carries `host_id`, once the Host's identity is open, the Host's `state`, and each plane's `state`, the lifecycle phases as they are when it is asked for.
  Each plane's own document carries its `state`, and lists every interface it serves with its `stage`, `v1alpha1`, `v1` or `deprecated` with a `sunset`.
  Every interface document, the native and temporal PDPs', the decision log's and the event store's, starts with a common header, on REST and on the gRPC configuration calls of those that have one: `version`, the product version `/version` publishes, `component`, `state`, `stage` and, when deprecated, `sunset`, and carries `limits`; the native PDP publishes its `max_evaluations`.
  A retired interface id is refused `400` `interface_retired` and never answered under another id: its discovery document, and a manifest that binds it, which the Data Plane refuses with that code and a push refuses at the Control Plane's load gate, naming it in the refusal's detail.
  Today `permguard.api.pdp.native.v1` and `permguard.api.decisions.native.v1` are `v1`, `permguard.api.pdp.temporal.v1alpha1` and `permguard.api.events.native.v1alpha1` are `v1alpha1`, and none is deprecated or retired.

- **Legal and incident holds keep a ledger, or a zone's ledgers, from the garbage collection.**
  `permguard host holds add`, `list` and `release` manage holds offline on the `--volume` of a stopped server: each is a file under `host/holds/` naming a ledger, `plane/control/zone/<id>/ledger/<id>`, or a zone, `plane/control/zone/<id>`, by ids, with an owner, a reason and either `--expires-at` or `--review-at`.
  Adding and releasing a hold run in the Host's security-mutation transaction under the new phased audit actions `host.hold.added` and `host.hold.released`, whose records name the hold's id and resource and never its owner or reason.
  The Control Plane's garbage collection sweeps nothing of a held ledger, unreachable objects included, and counts the held ledgers in its `store.swept` record; holds that cannot be read sweep nothing that pass.
  Past `expires_at` a hold keeps nothing and is listed `expired`; past `review_at` it still keeps, is listed `review_due` and says so in the log.

- **A catalog delete leaves a tombstone and destroys nothing, and a ledger can be archived.**
  Deleting a zone or a ledger now writes a tombstone of its id, under `tombstones/` in the catalog, with the name it had, when it went, its last revision and the operation that deleted it; the id is never minted again.
  What a deleted ledger held, its objects and refs, stays on disk for the garbage collection after retention; a delete no longer removes the ledger's or the zone's directory.
  A deleted ledger is gone from listing and lookup, `404`, and so from every push, pull, fetch and mirror; a zone whose ledgers were all deleted can be deleted.
  A ledger recreated under the name of a deleted one is a new ledger with a new id: the old one's decisions stay readable by the old ids, and none of them under the new one.
  `POST /v1/zones/{zone}/ledgers/{ledger}/archive` and `…/restore`, gRPC `ArchiveLedger` and `RestoreLedger`, take `{request_id, expected_revision}` and run in the Host's security-mutation transaction under the new phased audit actions `catalog.ledger.archived` and `catalog.ledger.restored`.
  Ledgers answer `state`, `active` or `archived`, on REST and gRPC; a record written before reads as `active`.
  An archived ledger is still read, pulled and mirrored, and a push to it is refused `409` `ledger_archived`, gRPC `FAILED_PRECONDITION`, until it is restored.
  `permguard ledgers archive` and `permguard ledgers restore` read the ledger's revision first, or take `--expected-revision`; the ledger reports show `state`.
  A delete a crash left open is now reconciled at the next start from its tombstone; its retry answers `404`, the record being gone.

- **Catalog changes carry a request id and the revision they were read at, and run in the Host's security-mutation transaction.**
  Zones and ledgers now answer `revision`, 1 at creation and one more at each change; a record written before this release reads as revision 1.
  A create, on REST and gRPC, names `request_id`; a rename names `request_id` and `expected_revision` in its body, and a delete as the query parameters `request_id` and `expected_revision`, all required, a revision being 1 or more.
  A rename or a delete against another revision is refused `409` `revision_conflict`, gRPC `FAILED_PRECONDITION`, and changes nothing.
  A retry by the same caller of the same request, its path and body unchanged, with the same `request_id` learns the first answer and applies nothing twice, also after a rename or a delete; the same id for another request is `409` `request_id_reused`.
  Each change is an operation of the Host's security-mutation transaction: an intent and an applied record under the new phased audit actions `catalog.zone.created`, `catalog.zone.renamed`, `catalog.zone.deleted`, `catalog.ledger.created`, `catalog.ledger.renamed` and `catalog.ledger.deleted`, which name the records by id and never by name.
  The plain `zone.*` and `ledger.*` actions stay registered for trails already written and are no longer written for a change; the `*.refused` actions are unchanged, and a name the rules refuse is refused before any intent.
  An intent whose audit record cannot be written changes nothing and answers `503` `audit_unavailable`; a Host that composes no transaction refuses every change `503` `unavailable`.
  A store failure during a change answers `500` `mutation_unrecorded` instead of `catalog_failed`, its outcome being unknown until the next start: a create or a rename that landed is then committed from the record, which keeps the operation that wrote it, and its retry learns the record; a delete is committed from its tombstone, and its retry answers `404`.
  A body is closed, and a listing's `page` and `size` and a delete's parameters are strict: an unknown, repeated or malformed one is `400` `invalid_argument`, where it was ignored; a `size` of `0` still reads as no size.
  `permguard zones update|delete` and `permguard ledgers update|delete` read the record first and send its revision, or send the one `--expected-revision` names; their reports show `revision`.
  A conformance check, run by `task check:mutations`, holds that only the catalog facade calls the catalog's writing methods.

- **Decision and event evidence reads take `evidence.read`.**
  Every decision and event read of the Control Plane, the tenant and stream pages and one event by its id, on REST and gRPC, now takes the new operation `evidence.read`.
  It is checked on the ledger in the Control Plane's tree, `plane/control/zone/{zone_id}/ledger/{ledger_id}`, the resource `catalog.read` takes.
  A decision stream read takes the grant of the ledger its Host run records; a legacy stream, which mixes tenants, a grant covering `plane/control` whole.
  A caller granted nothing under the plane is refused before any lookup, `401` or `403`, and a ledger nobody holds is refused as a foreign one unless the caller's grants cover the whole plane.
  These reads were open before: grant `evidence.read` to every reader, or use `host.authz.public[]` for a public exposure meant as one; no setting reopens them.
  The signers and the discovery documents stay open.
  A decision or event stream read naming no stream the store or the Host's consumer ever held now answers `404` `stream_unknown` instead of an empty page.
  Refused reads are counted as `permguard_decisions_reads_total` and `permguard_events_reads_total` with the new outcome `denied`.

- **The decision tenant view reads the Host's stream by concrete ids, and a tail never shows a record that later disappears.**
  `GET /zones/{zone}/ledgers/{ledger}/decisions/v1/records` and `Read` answer the Host consumer's runs of the ledger, resolved to its zone and ledger ids, and no longer the legacy store's per-tenant views, which were kept under the names a record carries.
  A ledger recreated under a name reads none of the old one's decisions, and a cursor keeps working across a rename.
  A ledger no catalog entry or Host stream answers to is `404` `scope_unknown`, never an empty page; a deleted ledger's decisions stay readable by its ids.
  Decisions recorded before the upgrade stay readable, exportable and verifiable whole by `pdp` and `instance`; the legacy store no longer writes `views/`, and views an earlier release wrote are left on disk and aged out as before.
  A legacy stream read stops at what the store acknowledged, so records written and not yet acknowledged, which the next batch may replace, are never shown.

- **The Data Plane's HTTP pull is retired: a shared mode decides on what the Host imports over `events.import`.**
  `dataPlane.events.pull.producer_keys` is refused at start, and the Helm chart refuses it; a shared mode no longer needs it.
  The pull worker is gone: a Data Plane no longer reads the Control Plane's public event reads, and `events.destination` is used only while a legacy event journal still drains.
  What the pull imported before stays under `data/events/pull`, read-only and still read by shared decisions, until a later change archives it; it is no longer compacted.
  `dataPlane.events.pull.mode`, `max_staleness` and `ledgers[]` keep their names: the ledgers the Host imports, the mode the plane decides under and how stale a verified checkpoint may be; a ledger named twice is refused at start.
  `interval` and each ledger's `event_types` are still accepted and are inert: the Host imports a ledger's whole history on its membership pass.
  The log events `events.import_quarantined`, `events.import_evicted`, `events.import_eviction_failed` and `events.subscription_unresolved`, and the pull's `events.import_gap`, `events.import_refused` and `events.imported`, are gone with it; the metrics `permguard_temporal_imports_total`, `permguard_temporal_imported_records_total` and `permguard_temporal_import_gaps_total` are no longer emitted.

- **The event reads answer from the Host's stream too, and the event producer key files are gone.**
  A Control Plane composed with the Host's stream engine reads, besides its own event store, what the Host's consumer of `data/events` holds, in process.
  A tenant read (`/v1/zones/{zone}/ledgers/{ledger}/events/v1alpha1/records`) answers what the store holds first, then each producer's runs of that ledger by `host_id` and the order they opened, every filter applied to both.
  `producer` and `instance` naming a `host_id` and a run the consumer holds read that run alone; any other pair reads the store as before.
  `GET /events/v1alpha1/records/{event_id}` and `GetRecord` search both.
  Each `proof[]` entry now carries `format`: `host-batch-v1` with the sealed batch's JWS as `signature`, or `legacy-jws-v1` beside the store's JWS members, which are unchanged.
  The tenant signers read answers each consumer run of the ledger beside the stored streams.
  Configuration: `controlPlane.events.producer_keys` is retired and refused at start, and the Helm chart refuses it; the event store no longer re-reads key files.
  Its ingest route (`POST /events/v1alpha1/batches`, `IngestBatch`) now trusts only the signing ring of a data plane in the same process, bound to the producer, zone and ledger each of that plane's legacy event journals names: a data plane in another process can no longer ship events over it.
  The gauge `permguard_event_trusted_producers` and the log events `events.no_producers` and `events.producer_keys_reload_failed` are gone; health says the event store is degraded only while a legacy journal waits to ship and no ring can attest it.
  `permguard events verify` and `permguard decisions verify` check a `host-batch-v1` entry's signature against the keys given (the `keys export` of `data.attest`), and count a record as included only when a batch names its Host, its run and its sequence and the record's path reaches that batch's root; before, `decisions verify` counted every record read from a Host as not included.
  Records leave a Host only towards a coordinator, over `events.ship` and `decisions.ship`: a single process with no membership keeps them on its own stream, and the Control Plane's evidence reads answer nothing until it is a member of one.

- **Temporal events are recorded on the Host's stream, and a submission takes `event.submit`.**
  A Data Plane serving the temporal interface now appends each occurrence to the Host's stream engine, one stream per zone and ledger, as `data/events`; the Host's producer owns the run, the sequence, the flush and the seal, and ships them over the membership's `events.ship` task.
  A record's `stream.producer.id` is the Host's `host_id` and `stream.producer.instance` the run, each as 32 lowercase hex digits; `seq` and `prev` are the engine's.
  Every record names its `source`: the principal the submitting request authenticated as, `anonymous` under a public grant.
  An occurrence is identified by its ledger, its source and its `event_id`: the same id from another source is another occurrence.
  A submission is authorized like an evaluation, under the operation `event.submit`: under the plane before the store is looked for, then on the exact ledger its names resolve to, over HTTP and gRPC; a deployment that granted only `decision.evaluate` must grant `event.submit` to keep submitting.
  The plane keeps beside the stream, under `planes/data/temporal`, only the positions it indexes and the answers it gave; it reads the records back from the Host's producer.
  The Host's producer keeps every run whole until the plane registers the floor its loaded windows read from, and deletes nothing that floor or a required subscription still holds.
  Configuration: `events.producer_id` (`PERMGUARD_EVENTS_PRODUCER_ID`) is retired and refused at start.
  A plane serving the temporal interface refuses to start unless the Host composes a stream engine producing `data/events`, its `host_id` and the plane's `data.attest` ring.
  An event journal left by an earlier release stays the first part of the ledger's history: it is read first, never appended to, shipped by the old shipper to its configured server until it is empty, and evicted as before.
  The plane's `/events/v1alpha1/signers` read answers such a journal only; the Host's stream signers are the Host API's.
  The Helm chart no longer sets `PERMGUARD_DECISIONS_LOG_PDP_ID` nor `PERMGUARD_EVENTS_PRODUCER_ID` from the pod name, which the server refuses, and refuses a values file or an `extraEnv` setting either.

- **The decision reads answer from the Host's stream too, and every proof entry names its format.**
  A Control Plane composed with the Host's stream engine reads, besides its own store, what the Host's consumer of `data/decisions` holds, in process.
  A tenant read (`/zones/{zone}/ledgers/{ledger}/decisions/v1/records`) answers what the store holds first, then each producer's runs of that ledger by `host_id` and the order they opened, each record naming its `host_id` and run; the zone and ledger are resolved by name or id in the catalog.
  `pdp` and `instance` naming a `host_id` and a run the consumer holds read that run alone; any other pair reads the store as before.
  Each `proof[]` entry now carries `format`: `host-batch-v1` with the sealed batch's JWS as `signature`, its inclusion paths reaching the root that batch signs, or `legacy-jws-v1` beside the store's JWS members, which are unchanged.
  A cursor standing in a run behind what the consumer still holds is refused as `offset_expired`.

- **Decisions are recorded on the Host's stream, named by the Host and its run.**
  A Data Plane keeping a decision log now appends each record to the Host's stream engine, one stream per zone and ledger, as `data/decisions`; the Host's producer owns the run, the sequence, the flush and the reserve.
  A record's `stream.id` is the Host's `host_id` and `stream.instance` the run, each as 32 lowercase hex digits; `seq` and `prev` are the engine's.
  The first record a process writes to a run is the marker governing what follows.
  Records leave over the membership's `decisions.ship` task: when its subscription is due, a stream its task covers rolls over to a run carrying the subscription's fence, and a run no coordinator's task fences stays on the Host.
  A forked stream no longer keeps the other streams of its producer from shipping.
  Configuration: `decisions.log.pdp_id` (`PERMGUARD_DECISIONS_LOG_PDP_ID`) is retired and refused at start.
  The new `decisions.log.mode` (`PERMGUARD_DECISIONS_LOG_MODE`) is `required` or `disabled`; unset, it follows `decisions.log.enabled`, and an `enabled` that contradicts it is refused.
  `best-effort` is refused until its loss record is defined.
  `decisions.log.on_full: open` is refused; `closed` is accepted and changes nothing.
  In `required` a decision is answered only once its record is durable; when the stream holds more than `spool.bytes`, or older than `spool.age`, that its required subscriptions have not acknowledged, or the engine refuses the append, the decision is refused `unavailable` with `decision_unrecordable`.
  A plane with the log on refuses to start unless the Host composes a stream engine producing `data/decisions` and the plane's `data.attest` signing ring.
  A stream a coordinator's `decisions.ship` task covers opens its first run under that task's fence once the subscription has been seen.
  `decisions.log.mode` and `decisions.log.enabled` saying different things are refused, within one layer or across layers.
  A version 1 spool left by an earlier release is shipped by the old shipper to its configured server until it is empty, and nothing new is written to it.
  It is shipped only while the log is on and `decisions.log.server` is configured; with the log off, a start that finds one says so.
  A control plane receiving batches beside such a plane trusts that plane's ring under the name the spool's records carry.

- **A journal can drop its oldest segments, and one missing its first segment no longer opens.**
  The storage library's journals can now delete whole segments below a frame, recording the first frame they still hold in a `BASE` file beside the segments; the stream retention that uses it follows.
  Opening a journal whose first segment is missing, without `BASE` or with one no segment starts at, is now refused as corruption rather than read from the segments that remain.
  `volume verify` counts a journal's frames from `BASE` and reports a `BASE` that names no segment.

- **Read cursors expire, and a read refuses what it does not take.**
  The decision and event reads now issue version 2 cursors (`v2.` tokens): bound to the read's API, resource and filters, to the key that issued them, and to an expiry set by the new `operations.streams.cursor_ttl` (`PERMGUARD_STREAM_CURSOR_TTL`, one day by default, at most 365 days).
  An earlier version 1 cursor is still accepted until the key that sealed it rotates out.
  A cursor of another read, resource or filter set, or one past its expiry, is refused as `forged`, now a validation refusal; a malformed one as `offset_invalid`.
  The REST reads refuse a query parameter they do not name, one given twice, `limit` together with `limit_records`, and a number, flag or `until` that does not parse, as `invalid_argument`, where they used to ignore it.

- **The daily JSON-lines audit sink is gone; its chains move into the volume and stay verifiable.**
  The file sink that wrote `audit-YYYY-MM-DD.jsonl` and its `.seal` files is deleted.
  Since the Host trails it wrote nothing in a server, and now no code writes those files.
  A chain left in `audit.directory` (`operations/audit` by default) is carried byte for byte into `host/audit/legacy/` through the layout migration framework, as the subsystem `audit-legacy`.
  Below the `production` profile the server carries it at start.
  From `production` upward the server refuses to start until `permguard migrate audit --volume <dir> --backup <reference> [--legacy <dir>]` has carried it.
  A file of that directory that is not a day or a seal stops the migration, since `migrate finalize --subsystem audit-legacy` removes the old directory.
  A chain that shows up in `audit.directory` once the volume is laid out is refused rather than left unread.
  A volume this release laid out is no longer served by an earlier release, which does not know the `audit-legacy` layout.
  `audit verify` verifies a migrated chain beside the Host trails, and a legacy directory named directly.
  It checks the digests, the chain, the sequence, each seal's head and count, and each seal's signature against the `host.operations` key its bare thumbprint names, from `--keys` or the volume.
  A chain whose oldest days the old sink removed for retention verifies from its first record kept, the absent prefix stated; an unsigned seal is a warning.
  `audit.destination: file` is still accepted, writes nothing besides the Host trails and is reported deprecated at start.
  Every release of this iteration reads the legacy chains.

- **The CLI refuses a flag that names another target than the command's.**
  A command reaches exactly one target class, the workspace, the control plane, the data plane, the Host listener or a volume; `--control-endpoint`, `--data-endpoint`, `--host-endpoint` or `--volume` beside a command that does not reach it is a usage error (64), never a silent fallback (`inspect` takes both plane endpoints).
  The offline `host identity` and `host grants` commands read the now global `--volume`, written anywhere on the line as before.

- **A failed verification exits 2.**
  `events verify` and `events verify --file` that cannot account for every record exit 2 with `events_unverified` (they exited 64), as do `events list`, `tail` and `export` with `--verify` (they exited 0); `decisions list` or `tail` with `--verify` whose proof does not hold exit 2 with the new code `decisions_unverified` (they exited 0); `permguard verify` whose head statement or local closure does not hold exits 2 with the new code `head_unverified` (it exited 64); a truncated export keeps 64.

- **From `production`, a Plane public listener serves TLS beyond loopback, or says who does: `tls.terminated_upstream`.**
  A Plane public listener (`public.*` or a Plane's `public.http`/`public.grpc`) serving in the clear on a bind that is not loopback no longer starts under `production` or `regulated`.
  Serve TLS (`tls.cert` and `tls.key`), or, behind an ingress or a mesh sidecar that terminates TLS, declare `tls.terminated_upstream: true` on the endpoint or `public.tls.terminated_upstream` for the process (`PERMGUARD_<PLANE>_<HTTP|GRPC>_TLS_TERMINATED_UPSTREAM`, `PERMGUARD_PUBLIC_TLS_TERMINATED_UPSTREAM`).
  The declaration is the relaxation `tls.terminated_upstream`, published in `assurance.relaxations[]` and refused under `regulated`; beside TLS the process serves itself it is refused; the Host listener refuses it outright, a peer session signing its own connection.
  The shipped templates now serve TLS on the public listeners, with the declaration as a commented alternative; `development` and loopback binds are unchanged.

- **The Helm chart states how each public listener is secured: `<component>.tls`.**
  `controlPlane.tls`, `dataPlane.tls` and `allInOne.tls` take a `secretName` (a `kubernetes.io/tls` Secret, mounted at `/etc/permguard-tls`, served on HTTP and gRPC, the published URLs then `https`) or `terminatedUpstream: true` (the declaration above).
  Outside `developmentMode`, `helm template` and `helm install` refuse a values file that states neither, or both; `values-production.yaml` names example Secrets.
  A data plane the chart points at a control plane serving TLS verifies it with its own Secret's `ca.crt`.

- **From `production`, the telemetry listener on a public IP serves TLS.**
  `host.addr` naming a public IP literal without `host.tls.cert` no longer starts under `production` or `regulated`; a wildcard (`0.0.0.0`, `[::]`), a private, link-local or loopback address, or a host name, starts as before with its startup report.

- **`keys export --directory` reads a ring on the volume: `<volume>/host/keys/<ring>`.**
  The offline export answered that the build could not export a ring; it now reads the ring's journal on a stopped volume and prints its epoch, its key-set digest, `keys` (the JWKS of the published set the digest covers), `retained` (every other key it ever published, with its state) and `revoked` (the revocations); never a private key, and never a revoked key among `keys`.
  The directory is the ring's under `host/keys/`, no longer `<volume>/operations/keys`.

- **Ring keys are named `<ring>:<thumbprint>`, and the legacy key directories migrate once.**
  At the first start, the `ring.json` directory of each ring (`operations/keys/{operations,control,data}` on the volume, or the configured one) is migrated into `host/keys/<ring>` through the layout migration framework; its keys keep their material, and the old directory, with the private halves of the keys that had stopped signing, stays until `permguard migrate finalize --subsystem keys-<ring>` (`keys-host-operations`, `keys-control-attest`, `keys-data-attest`).
  A legacy directory outside the volume refuses the start.
  From the `production` profile upward the server does not migrate by itself: it refuses to start and names `permguard migrate keys --volume <dir> --backup <reference>`, run with the server stopped.
  New signatures name `<ring>:<thumbprint>`; Permguard's verifiers still accept an artifact naming the bare thumbprint of a key of the ring, so nothing signed before needs re-signing.
  A verifier outside Permguard that matches the `kid` exactly must accept both forms for artifacts signed before the upgrade.

- **A Plane signs payloads, never bytes.**
  The Host's signer handle signs a head statement, a decision batch or an event batch as its format writes it, and nothing else; a build composing its own Planes signs through `Signer<T>::sign(&payload)`, and a test signing with a ring of its own wraps it in `RingSigner`.
  `Payload` is sealed: the Host writes every signing input, the batch's protected header included, and a Plane hands it the batch's canonical bytes through `Jws::new`.

- **A key lifecycle covers the clock skew and the audit retention.**
  `operations.keys.publish_ahead` must be at least the key-set cache age (300 s) plus `time.max_clock_skew`, and outside development `operations.keys.retain` must be at least `audit.retention`, so a seal never outlives the published key that verifies it.

- **The decision log needs `operations.secrets.coordinator_root_ref`; `decisions.log.commitment` is retired.**
  A configuration still setting `decisions.log.commitment.key_ref` or `key_version` is refused with a message naming the new settings.
  The marker's `key_version` is the zone key version, and it never names two keys in one spool: a spool whose records already name the version under the commitment key of before refuses the start until `operations.secrets.zone_key_version` is raised (`v2` after `v1`), and `ZONE_KEYS` in the spool keeps the witness of each version's key.

- **Audit pseudonyms are derived per Host and resource: raise the key version.**
  The Host's trails, and the principals a sink renders, are pseudonymised under a key derived from the `audit.pseudonym` root for this Host and the resource, with the identifier's type and value in the MAC.
  The same root and version now give other tokens than before: the start is refused by the pseudonym witness until `operations.audit.pseudonym.key_version` is raised (`v2` after `v1`), so no version ever names two keys.
  Records written before keep the tokens they carry.

- **Read offsets are keyed per API, resource and Host: outstanding offsets are invalid once.**
  `CURSOR_KEY` in each store is now the root a cursor key is derived from, per API, resource and Host, and it is witnessed in `CURSOR_KEY.witness`: rotate by moving it to `CURSOR_KEY.previous` and writing a new one, or by removing it; other bytes written in place are refused.
  Offsets issued before this version are refused once; a consumer starts again from a fresh offset.

- **A Plane holds no secret: `Declaration::uses_secret` and `SecretHandle` are removed.**
  A Plane MACs only under the zone keys it declares (`Declaration::uses_zone_key`, `Registration::zone_key`), and `Host::register` takes the declaration alone.

- **Private keys are held by a custody: plaintext only under `development`.**
  `operations.keys.custody` (`PERMGUARD_KEYS_CUSTODY`) is `development`, `file`, `pkcs11` or `kms`; it defaults to `development` under the development profile and to `file` otherwise.
  `host.identity` and `host.operations` may take another with `operations.keys.rings."host.identity".custody` and `…"host.operations".custody`.
  `development` keeps PKCS#8 files in the clear, the `custody.plaintext` relaxation that discovery and `host status` publish and `production` and `regulated` refuse.
  `file` seals each private key at rest (`permguard.sealed-key.v1`): a fresh data key per key, wrapped by a key-encryption key, bound to the Host, ring, key and suite, so a blob copied under another key or to another Host does not open.
  The key-encryption key is `operations.keys.kek_ref` at `operations.keys.kek_version` (`vN`) in the secret store, exactly 32 bytes and witnessed like every root; `operations.keys.kek_provider` keeps it in a PKCS#11 token or the KMS instead.
  At the first start under `file`, keys found in plaintext (the identity's, the rings') are sealed in place; a start without its key-encryption key refuses and replaces nothing.
  To rotate the key-encryption key, set the new one and keep the old as `operations.keys.previous_kek_ref`/`previous_kek_version` for one start: every key's data key is rewrapped and its ciphertext is unchanged; then remove the previous one.
  `pkcs11` keeps keys non-extractable in a token (`operations.keys.pkcs11.module`, `token_label`, the PIN from `pin_ref`), in builds with the `pkcs11` feature; `kms` keeps them in Vault or OpenBao Transit (`operations.keys.kms.address`, `mount`, the token from `token_ref`, an optional `ca`).
  `data.attest` and `control.attest` sign while a request waits and are never on `kms`; `regulated` keeps `host.identity` and `host.operations` on `pkcs11` or `kms`.
  A `kms` key-encryption key is a Transit `aes256-gcm96` key created `derived`, without export or plaintext backup, and a `pkcs11` one a 256-bit AES key, always sensitive and never extractable: any other is refused at the start.
  A ring or identity on `pkcs11` or `kms` that still holds key files is refused: a key is never moved into a token or a KMS.
  Every seal and rewrap of a ring's key is a ring journal entry (`sealed`, `rewrapped`), written before the key is sealed, and an operations record; the identity's is an operations record.
  The start opens every key a ring signs with, so a key the key-encryption key does not open, or a public key that is not its private half's, fails the start rather than the first signature.
  The rings of a realm stay in plaintext on their directory manager, so a deployment with realms keeps the `custody.plaintext` relaxation.
  The offline `permguard host` commands take `--server-config <file>`, read it with the environment as the server does, and open, provision and rotate the identity through its custody; without it the custody is `development`, and `provision` prints the custody it used.

- **A security mutation is refused while the audit trail cannot record it.**
  A grant mutation whose intent record cannot be written applies nothing and answers `audit_unavailable` (503).
  One whose outcome record cannot be written stands and answers `mutation_unrecorded` (500); the record is written again before the next mutation and at the next start, and until it is, new grant mutations are refused and the Host reports `degraded: security_mutations`.
  A write to the mutation journal that fails stops it until the next start, which resolves what it left open; meanwhile a retry is answered `mutation_unrecorded` and new grant mutations `replay_unavailable`.
  The server starts all the same when the expiry of grants past their time cannot be written: such grants allow nothing either way.
  Reads and decisions are not affected.

- **A catalog or NOTP change whose audit record fails is no longer answered as a success.**
  The zone, ledger or push stands, as before, and the answer is `mutation_unrecorded` (500): read the state before retrying.
  It used to be a success with a warning in the log.
  A refusal whose record fails is still the refusal.

- **`audit.destination` no longer decides whether there is an audit trail.**
  The engine writes its trails on the volume whatever the setting; `tracing`, the default, also emits every record into the log stream, as before.
  `file` no longer writes the JSON-lines trail in `audit.directory`: trails written there before stay as they are, and `audit verify` still reads them.
  Those old trails are no longer sealed or swept by retention: nothing writes them any more.

- **A `PERMGUARD_*` environment variable no setting reads fails startup.**
  A typo or a retired name used to be ignored, so the default stayed in force without a word; the server now refuses to start and names the variable.
  `PERMGUARD_BUILD_*` and `PERMGUARD_COPYRIGHT_*`, read when the binary is built, are exempt, as are the experimental runtime switches and the settings a Plane declares.
  The variables the `environment` secret provider resolves pass too: anything under `secrets.env_prefix` (`PERMGUARD_SECRET_` by default) or under a realm's prefix.
  The CLI's own `PERMGUARD_*` variables and the installer's `PERMGUARD_VERIFY` are not server settings: exported where the server starts, they are refused.
  Variables the lab's compose file and Makefile interpolate on the host (`PERMGUARD_GRAFANA_PORT`, `PERMGUARD_CONTROL_HOST_IP` and the like) never reach the server container; exported in a shell that then runs the server directly, they are refused the same way.
- **`admin.addr` requires TLS, and a client CA unless it is a loopback bind in development.**
  A configuration that named `admin.addr` without `admin.tls` used to be refused because nothing served it; it is now refused because the Host listener never serves in the clear.
  A bind reachable from outside the host demands `admin.tls.client_ca` whatever `development_mode` says, where a loopback bind alone used to be enough.
- **`/server-host/keys` redirects once a Host listener a verifier can reach is configured.**
  With `admin.addr` set and no `admin.tls.client_ca`, the telemetry listener answers `308 Permanent Redirect` to the listener's `/host/v1/keys/host.operations`, at `admin.advertised_url` or `https://<admin.addr>`.
  The answer carries `Deprecation: true` (the HTTP Deprecation header in its draft form), and the process registry's `jwks_uri` names the new place.
  Behind mutual TLS, and without a Host listener, the route and the registry are unchanged: a verifier following `jwks_uri` holds no operator certificate.

- **Publishing an object needs a filesystem with hard links.**
  The Control Plane's ledgers, a Data Plane mirror and a CLI workspace publish objects by hard-linking a flushed temporary file to the object's name.
  The link is what makes the publish refuse to replace anything.
  A volume without hard links (FAT, exFAT, some network filesystems) now fails the publish with an error that says so, where it used to work without that guarantee.
- **Breaking for PEPs: an evaluation the plane could not perform is no longer a deny.**
  The native PDP answers it with the typed refusal `503`/`UNAVAILABLE`, class `unavailable`, code `evaluation_indeterminate`; a policy deny stays `200 {"decision": false}`.
  When an engine could not represent the request (a context, action or subject outside the partition's schema), the refusal is `400`/`INVALID_ARGUMENT`, class `validation`, code `evaluation_input_rejected` instead: sending it again cannot help.
  A batch with an indeterminate evaluation is refused whole, naming the evaluations that could not be evaluated; every evaluation it reached is still recorded.
  A deny that a `forbid` or a Rego `deny` rule determined stands beside another policy's failure in the same partition: `200 {"decision": false}` citing it, with the failure counted.
  The temporal PDP answers it `200` with `outcome: "indeterminate"`, no `decision`, `reason.code` `evaluation_indeterminate` and, per failed partition, one of `evaluation_deadline_exceeded`, `evaluation_panicked`, `evaluation_failed` or `evaluation_input_rejected` in place of the former `partition_failed` codes.
  Under minimal disclosure a temporal reason of an indeterminate result keeps its code and carries a fixed sentence instead of the engine's text.
  Decision records gain `outcome` (`permit`, `deny`, `deny_by_default`, `indeterminate`) beside `decision`, and an indeterminate record gains `causes`, the `evaluation_*` codes behind it; a record without them predates the members.
  `permguard_authz_decisions_total{outcome}` and `permguard_authz_evaluations_total{outcome}` gain the values `indeterminate` and `deny_by_default`, and `permguard_authz_partition_failures_total{reason}` counts failed partitions by cause, on the stateless and the temporal path.
  Every partition failure is logged as `authz.evaluation_failed` or `temporal.partition_failed` with its code, never the engine's text.
  `permguard test --remote` reads the refusal as the error a case may expect, and `permguard test` no longer reports a deny beside a failure as an error, so the two agree.
  `permguard decisions` shows and counts an indeterminate record apart from a deny, and `--decision indeterminate` selects it; `--decision deny` no longer includes it.
- **Breaking for dashboards and alerts: telemetry schema 2.**
  Metric labels now come from a closed registry, and no metric carries a zone, ledger, producer stream, instance, partition or realm as a label.
  `permguard_telemetry_schema_info{version="2"}` says which schema a process exposes.
  Counters and histograms keep their names and lose those labels; a label value outside its registered vocabulary is recorded as `other` and counted in `permguard_metric_label_values_refused_total`.
  Gauges that were set per ledger now read one aggregate: `permguard_sync_mirror_age_seconds` is the stalest mirror, `permguard_authz_blocked_ledgers` the number of blocked ledgers, `permguard_temporal_backlog_records`, `permguard_temporal_journal_bytes`, `permguard_temporal_import_gaps_open` and `permguard_gc_objects_retained` are totals, `permguard_temporal_import_staleness_seconds` the longest staleness and `permguard_temporal_last_shipped_seconds` the earliest last shipment.
  `permguard_keys_active` is labelled by `issuer` (`server` or `realm`) instead of the realm's name.
  Removed: `permguard_ledger_bytes`, `permguard_ledger_objects`, `permguard_ledger_counter`, `permguard_zone_bytes`, `permguard_zone_ledgers`, `permguard_sync_mirror_counter`, `permguard_sync_zone_ledgers`, `permguard_sync_zone_bytes`, `permguard_decisions_stream_acked` and `permguard_temporal_watermark`; `permguard_store_objects` is new.
  The bundled dashboards and the chart's alerts follow; a dashboard of your own that groups by `zone` or `ledger` needs the same change.
- Log records name zones and ledgers by their ids, never by their names, and no longer carry an occurrence's `event_id`, a partition's name or the detail of a refusal, which can repeat a profile the caller sent; the caller still receives the detail in the answer.
- Log records name a request only by an id the server drew, never by the `X-Request-Id` a client sent.
  The client's id is still echoed in `X-Request-Id`, and every answer also carries `X-Permguard-Request-Id`, the id the logs use.
- Log records are written by a background thread through a bounded queue: a stdout nobody drains drops records, counted in `permguard_log_lines_dropped_total`, and never delays a decision.
  Exported trace spans go through a bounded queue of 2 048 as well; a span dropped because the collector cannot keep up, or because its export failed, is counted in `permguard_trace_spans_dropped_total`.
- **Breaking for manifests that require Cedar `>=4.12.0`: Cedar's language version is now `4.11.0`, the version of the `cedar-policy` engine this build links.**
  It advertised `4.12.0`, a version its engine never implemented; every language now reads its engine's version and build from `Cargo.lock` at build time, so the two cannot drift.
  A manifest with a range such as `>=4.0.0` loads unchanged; decision-log epoch markers written from now on name Cedar `4.11.0`.
- Every language has a descriptor — its engine, what that engine can reach, the limits it enforces and where it runs — and a digest of it; a compiled partition is cached under its runtime's descriptor digest, so a build with another engine never serves a program compiled by a different one.
- **Operational: a compiled partition's cache footprint is now an estimate of what its engine keeps, not the size of its sources.**
  It is an order of magnitude larger for the same ledger, so the same `dataPlane.decisions.cache.bytes` holds fewer partitions; review the bound and the `permguard_authz_cache_bytes` gauge after upgrading.
- **Operational: the decision cache bounds each zone as well as the whole.**
  `dataPlane.decisions.cache.zone_partitions` and `zone_bytes` (`PERMGUARD_AUTHZ_CACHE_ZONE_PARTITIONS`, `PERMGUARD_AUTHZ_CACHE_ZONE_BYTES`) default to a quarter of the whole cache's bounds, but never below 4 partitions and 64 MiB unless the whole cache is smaller; a ledger's head is not counted against its zone.
  A deployment with a single zone therefore holds a quarter of the cache's partitions, not all of them: set the two keys to the whole cache's values to keep the previous behaviour.
  A zone over its bound evicts only its own entries, so one zone cannot empty the cache for the others; a bound larger than the whole cache is refused at startup.

### Removed

- **A Data Plane no longer mirrors a configured URL (WP-7.7).**
  `dataPlane.mirrors.servers`, with its TLS material and the ring a mirror took at first contact, is gone.
  A file still naming it stops the start, saying what replaces it.
  v0.1.6 is the last release that mirrors over a URL.
  A Data Plane in its own process mirrors the `policy.mirror` tasks of its Host's memberships.
  The signed manifest binds the coordinator, the scope and the ring its heads verify under.
  An all-in-one mirrors its own Control Plane in-process, verified under its own `control.attest` ring, and `dataPlane.mirrors.local` narrows it by zone and ledger patterns.
  Upgrading: remove `servers` from every configuration.
  An all-in-one then serves as before, with nothing else to do.
  A standalone Data Plane serves again once its Host is enrolled: `permguard host members invite` on the Control Plane's Host, `permguard host members join` on its own.
  The mirrors a release up to v0.1.6 wrote, `data/mirrors/<zone>/<ledger>`, are never served, and the first mirror round removes them, recorded as `mirror.reaped`.
  A plane with mirroring on that can follow no task says so at start and every round, rather than quietly serving nothing.
  Nothing is lost: a mirror is a cache its coordinator fills again.
  The chart no longer points a data plane group at its release's Control Plane: each replica is enrolled, as the group's `-membership` ConfigMap states.
  No Plane trusts a key it fetched from `/control-plane/keys` or `/data-plane/keys` any more; the endpoints stay published for operators.
  The legacy decision shipper no longer borrows the single mirror server as its destination: name it under `dataPlane.decisions.log.server`.

### Security

- Releases are built, packaged and attested by one reusable workflow, `.github/workflows/release-build.yml`, which is the SLSA Build L3 builder their provenance names.
  Verify a release with `--signer-workflow permguard/permguard/.github/workflows/release-build.yml`; releases up to `0.1.6` keep `release-pipeline.yml`.
- A release is published only after the provenance of every file has been verified against this repository, the tag, the commit and the builder; images are verified as soon as they are pushed.
  The evidence is attached to the release as `provenance-files.txt` and `provenance-images.txt`.
- No job that compiles holds a secret or a token that can write; the policy engines are pinned exactly, built without their default features, and checked against the features Cargo resolves.
- Every release carries `reproducibility.txt`, the verdict of an independent rebuild of the Linux and Windows binaries compared with the published archives; a release claims to be reproducible only on `reproducible: yes`.
- The telemetry listener reports at startup when it is reachable beyond the host without TLS, naming the two ways to scope it.
- A panic in a policy engine is refused as the operation it came apart in, never as a crash or a `500` carrying the engine's own words: an evaluation is that partition's `evaluation_panicked` — wherever it ran, the first partition and the full queue's overflow on the calling thread included — an input check is `503 evaluation_indeterminate`, a compile or a validation of a policy or an artifact is refused at load or at push, and a temporal occurrence is that partition's failure.
- A Rego policy's `print(...)` no longer reaches the process's standard error: it could carry request data into logs past their field classification.
- Both planes and the CLI refuse to start when the languages this build carries collide: a duplicate language name, media type, artifact or input type, or a file-classification rule that cannot decide.
- A runtime can be evaluated in a supervised local worker — the same binary, started with a cleared environment under OS address-space, CPU and core-file limits, and killed at the decision's deadline — for engines whose work cannot be bounded in-process.
  The mechanism is in place; no runtime uses it yet.
- The server binaries report a panic by where it happened and withhold its message, which can carry policy text or tenant data.
- An identity rotation destroys every retired private key past its grace that the custody still holds, so a key a previous rotation could not destroy is tried again; a key kept is reported as `host.identity_key_kept`, and the public keys and successions stay.

### Fixed

- **Concurrent temporal submissions are no longer refused out of order across a second boundary.**
  A submission stamped its `observed_at` when it arrived, before the journal gave it a sequence, so two submissions racing across a second could be sequenced against their observation and the second refused `event_out_of_order`.
  Under the ledger's lock, a record is now never observed before the one sequenced ahead of it, by up to 30 seconds; a record further ahead is a clock that moved, and carries nothing forward.

- **A backup whose roots could not be flushed is aborted, not left `prepared` (WP-7.13).**
  A prepare refused because a directory of a root could not be flushed left its operation listed `prepared` until the next restart, with no barrier behind it.
  It is now recorded `aborted` when the prepare is refused.

- **`limits.concurrent_requests` bounds the whole surface, as documented (TS-4).**
  The bound was applied once per route, so a surface held the configured number of requests on each of its routes at once.
  A deployment that relied on the larger effective bound sees refusals sooner and should size the setting from its benchmark report.
  A plane surface's own `/health` and `/version` share its bound, so liveness and readiness probes belong on the Host's `/healthz` and `/readyz`, as the chart and the Compose lab already use.

- **Cedar decides a request whose subject or resource nobody stated (TL-6).**
  An entity that neither the entity store nor the request's properties state was added to the store with no attributes.
  A schema that requires attributes then refused the whole request as `evaluation_input_rejected`.
  The entity is now absent, as Cedar reads it, and the request is decided, as upstream's integration corpus decides it.

- **Decisions answered just after a membership was synced are shipped (TD-3).**
  A member that took its manifest with `host members sync` registered its ship tasks only at its next periodic pass, up to a minute later.
  A decision recorded meanwhile opened its stream's first run without the task's fence; the pass then rolled the stream over, and that run's records were never acknowledged by the coordinator.
  The ship tasks of every manifest a member accepts are now registered when it accepts it.

- **An audit trail being created is no longer read as a damaged one (TD-3).**
  A trail's directory exists a moment before its `META.cbor`, and listing the trails without the lock they are created under read such a trail as unreadable: a fresh Host logged `audit.sweep_failed`, and an audit export or an identity reset in that window would have refused.

- **One commit pushed to two ledgers of the same name is two requests (TD-3).**
  A push's request id named the ref and the new head but not the ledger, so `apply` of one commit to `acme/main` and `beta/main` within one second was refused `request_id_reused`.
  The id now names the ledger's zone and ledger as well.

- **An idle decision spool is neither full nor expired.**
  The spool's pressure counted every segment it held, the last one acknowledged included, so a plane that had shipped everything ended its stream for `age_expiry` after a quiet day; it now measures only the segments holding a record the receiver has not acknowledged.

- `admin.tls.allow` is refused whenever the file states it; the check used to run only when `realms_from` was set.
- An object is never overwritten (H-06).
  The Control Plane's object store, a Data Plane mirror and a CLI workspace publish each object through one storage library, without replacement.
  Pushing the same object twice, at once or not, writes it once and rewrites nothing.
  A name already holding a different object is reported as corruption and left byte-for-byte as it was.
  A mirror's and a workspace's objects are now also flushed to disk, file and directory, before they count as stored.
- A commit no longer points a ref at objects that a power loss could take away.
  The objects negotiation told a push not to send may have been linked by another push that had not flushed them yet; their directories are now flushed before the ref is written.
- Two first pushes to a fresh ledger at once no longer collide on its `FORMAT` pin.
  Every replaced file is staged under its own random, exclusively created name, and a failed directory flush is reported instead of ignored.
  A push that finds objects stored by a concurrent first push reads the pin again before calling the ledger unversioned.
- A commit retried after its cached head statement was lost is answered with a statement signed again, where it used to carry an empty one the client could not verify.
- Temporary files a crash left behind are removed, and no longer counted as objects.
  The Control Plane's garbage collection removes those older than its grace period, and `permguard workspace objects prune` removes a workspace's.
- Canonical JSON follows RFC 8785 for every finite number: fractions and exponents are accepted and written as ECMAScript writes them (`1E30` as `1e+30`, `4.50` as `4.5`), where they used to be refused.
  An integer that does not read back as written, such as `9007199254740993`, is still refused, and integers already signed keep their bytes.
- Building a canonical CBOR map that names one key twice is refused instead of producing bytes no reader would accept.
- A temporal submission refused for a conflict answers gRPC `ABORTED`, as the temporal PDP contract requires, instead of `FAILED_PRECONDITION`; HTTP stays `409` and the class and code are unchanged.
- A `401` carries the `WWW-Authenticate: Mutual-TLS realm="permguard"` challenge, and an access denial's body is serialised rather than assembled, so no message can break its JSON.
- A gRPC call refused by a surface's peer allow list is answered in gRPC — `UNAUTHENTICATED` or `PERMISSION_DENIED`, with the code in `permguard-error-code` — rather than with an HTTP status and a JSON body.
- `checkout` towards another ledger no longer keeps the previous ledger's checkpoint. The
  checkpoint is kept per ref, and every ledger's default ref is `main`, so two ledgers checked out
  in turn shared one file: `status` reported the old counter, `plan` saw no changes, and a no-op
  `apply` reported a publication that never happened. The checkpoint now goes with the binding it
  belonged to.
- A boxcarred `check` now explains the batch's verdict. The top-level `context` used to be the
  first evaluation's, so an `execute_all` batch that ended in a deny answered `decision: false`
  beside `permitted by …`. The reason now names the evaluations that decided, the policies are the
  union of what they cited, and the batch carries no `id` of its own: the journal records one
  decision per evaluation, none for the batch.
- `checkout` and `pull` refuse a head that holds a partition the workspace's manifest does not
  declare, or a schema or artifact contract it does not declare for one it does, before writing a
  byte — naming what is missing and both ways out. Previously the files were written where no
  build reads them: the next `plan` would have deleted an undeclared partition from the ledger,
  and refused to build a partition holding a schema its manifest said it had none of.
- `check -f` now refuses `--subject`, `--action`, `--resource` and `--context` beside it instead
  of ignoring them in silence.
- `check` warns on stderr when the document names a zone or ledger other than the one the
  workspace or the flags resolved, and says how to send the document as written.
- `check` tells a deny the policies reached from a request they never saw: `evaluated` is `false`
  and `error` carries the reason when the plane could not evaluate the request. The exit status is
  unchanged — a deny is an answer either way.
- `check` names policies the way `test` does, by alias where the tracked head carries one, and
  keeps the identities in `policy_ids`, so a failed case and the decision it corresponds to share
  a name.
- `decisions list --since` is validated as RFC 3339 and normalised before it is compared. An
  empty string, a word or an epoch second used to be compared as text and exit 0 — matching
  everything, nothing, or ignoring the filter.
- `decisions list --limit N` returns N decisions. Marker events in the stream used to count
  against the limit, so `--limit 1` returned none.
- `remote add` refuses a name that already exists instead of replacing its URL and announcing
  "added".
- `remote remove` warns when the removed remote is the one the workspace tracks, and `status`
  shows the URL the CLI's fallback would use, marked as such, instead of "url unknown".
- `test` runs the case files it can read and reports the ones it cannot, instead of stopping at
  the first unreadable file — including a `--name` run aimed at another file. The run exits as not
  green while such a file is present; the file is not counted among the failed cases, because it
  is not one.
- `test --name` that matches nothing names the filter and how many cases it was applied to,
  instead of blaming a missing `tests` folder.
- `apply` with nothing to send no longer prints "Ref advanced" after "No changes".
- `apply -m ""` is refused: a commit message cannot be empty.
- `zones list` and `ledgers list` refuse `--size 0`, and `decisions list`, `events list` and
  `history` refuse `--limit 0`, where they are typed.
- `plan` says what it is — the working tree against the tracked head, offline — in its help and
  its "No changes" line, instead of claiming to have compared with the remote ledger.
- `decisions get` for an identifier that is not there says that a plane ships records in batches
  and the decision may not have arrived yet.
- `events list` on a plane that serves no event store names the two switches that gate it,
  instead of the bare `route_unknown`.
- `docker build` from a clean clone, or a clean BuildKit cache, no longer fails before compiling a
  line of Rust: the image installs `libprotobuf-dev` beside `protobuf-compiler`, because the
  well-known types `pdp.proto` imports ship in the -dev package on Debian.
- A failed `cargo build` inside the image is reported as itself. The build step joined its
  commands with `;`, so the `cp` of a binary that was never produced ran anyway and its error was
  the one BuildKit showed, with cargo's diagnostic scrolled away above it.
- Planes built by the compose lab reported an empty `version` and `commit`, in `permguard inspect`
  and on `/version`. The `Dockerfile` exports both stamps as empty strings when no build-arg names
  them, and the binary took an empty stamp for a stamp. Empty is now no stamp: the workspace
  version, and `unknown`.

### Changed

- Every timestamp the CLI emits in JSON and YAML is RFC 3339 in UTC. `history` (`author_at`),
  `objects cat --inspect` (`author_at`) and `zones`/`ledgers` (`created_at`, `updated_at`) used to
  emit epoch seconds while `inspect` and the decision log emitted RFC 3339.
- `check -o json`, `test -o json` and the catalog listings have one shape whatever the answer:
  `policies`, `evaluations` and `problems` are `[]` rather than absent; `id`, `reason`, `error`,
  `decision` and `page` are `null` rather than missing.
- `decisions list --limit` counts decisions, not records.
- `check -o json` inside a workspace names `policies` by alias where the tracked head carries one,
  as `test` does; the identities the plane cited are in `policy_ids`. Outside a workspace the two
  lists are the same.
- A boxcarred `check` answer carries no top-level `context.id`: the identifiers are on the
  evaluations, which are what the decision log records.
- Catalog pages count from 0, as every C-like interface counts: `zones list --page 0` and
  `ledgers list --page 0` are the first page, `?page=0` on HTTP likewise, and absent still means
  everything. On gRPC `page` and `size` carry presence (`optional`), which is what tells page 0
  apart from no page; a client built against the previous contract, which sent 0 for "not asked",
  still gets everything.
- A workspace is the manifest, the partitions it declares, `.permguardignore` and `.permguard/`,
  and nothing else. A file or folder the build does not know — at the root, or inside a partition
  with an extension no runtime reads — used to be skipped in silence; `validate`, `plan`, `apply`,
  `pull`, `checkout` and `test` now refuse it by name, with the three ways out: move it into a
  partition, remove it, or list it in `.permguardignore`. `documents.cedr` beside
  `documents.cedar` was a policy nobody enforced, and nothing said so.
- `checkout` of another ledger, or another ref, refuses while the tree holds changes not applied
  to the one it tracks — a checkout never carries work from one ledger into another, where the
  next `apply` would have published it under the wrong name. On a clean tree it now replaces the
  manifest and the partitions with the other ledger's, like `git checkout`; what
  `.permguardignore` names stays. Towards a ledger with no history yet the tree is emptied, and
  `init` gives the bound workspace a shape again. The first checkout after `init` is unchanged.
- A partition input is required unless the manifest says otherwise. `input: { type: … }` with
  no `required` used to mean `required: false`: a request that omitted the input was decided
  against an empty one, in silence. It now means `required: true`, and such a request is refused
  by name (`partition_input_required`). Fail-open is still available, written down: `required:
  false`. Every workspace in this repository already says which it wants.
- The empty input a request is decided against when it omits an optional one is validated against
  the partition's schema, exactly as the same input would be if stated. A Rego schema whose
  top-level `required` names a list therefore refuses a request that sends no document
  (`partition_input_schema`) instead of letting the rules read `{}` and never fire. Previously
  only a stated input reached the schema, so one document could pass by omission and fail by
  statement.
- Exit status `69` (`EX_UNAVAILABLE`): a plane that could not answer right now — unreachable, or
  refusing a ledger that has no history yet (`ledger_empty`) — used to exit `70` beside genuine
  internal failures, so a data plane still syncing a ledger read as the CLI being broken. `70` is
  now only a failure inside the CLI or the plane, and a script retries on `69`.
  `ledger_not_served`, a ledger this plane does not mirror, stays `64`.

### Added

- `init` and `clone` write a `.permguardignore` that excuses the usual neighbours of a workspace
  (`.git/`, `.gitignore`, `.gitattributes`, `.github/`, `README.md`, `requests/`, `tests/`). It
  reads like `.gitignore`: a name matches at any depth, a path with a `/` is a prefix from the
  root, a trailing `/` names a folder. An existing workspace that holds any of them lists them
  there once. What an operating system drops on its own — `.DS_Store`, `Thumbs.db`,
  `desktop.ini` — is never read and needs no entry.
- `validate` warns where a workspace is legal and fails open: a partition whose input is optional
  and whose Rego rules read `input.partition`, and one whose input is optional and whose schema
  refuses the empty input a request without one is decided against. The warnings are in the
  report (`warnings`, `[]` when there are none) and change nothing else; each says what to write
  to make the choice deliberate.
- A decision says which of the profile's declared inputs the request left out. The answer carries
  `context.absent_inputs`, the record `inputs.absent` (absent when every input arrived), `check`
  prints them beside the verdict and `decisions list` beside the policies — for an auditor, the
  difference between a guardrail that did not object and one that was given nothing to object
  with.
- `history --limit N`: at most N commits, newest first.
- `check` answers carry `evaluated`, `error` and `policy_ids`; `test` and `test --list` carry
  `unreadable`; `status` carries `remote_configured`.
- `pull` now lands the incoming head in the working tree instead of only creating the files that
  were missing. A policy the remote moved and the author had not is advanced inside the author's
  file, whatever name that file has and whatever else it holds; a policy the remote dropped and the
  author had not touched is removed, and its file with it once nothing else is left in it; a policy
  both sides moved is a conflict, and the pull refuses without advancing the checkpoint or writing
  anything. The pull refuses the same way when the remote adds a policy whose file name this
  workspace already uses for something else, and when the working tree does not build. Previously
  the checkpoint moved while the tree kept the old content, so the next `apply` — which diffs the
  tree against the checkpoint — silently reverted the other author's commit and reported success.
  The refusal names each file and the object to read it with (`permguard objects cat <digest>`);
  `pull --resolved` accepts the working tree as already reconciled and advances.
- `pull`, `checkout` and `clone` now count what they advanced and removed alongside what they
  wrote. "0 files written" alone read like a no-op on a pull that changed content. `pull` also
  says `Already up to date.` only when it truly had nothing to do: a refused pull leaves its
  objects in the local store, so the `--resolved` retry fetches none and still moves the ref.
- Event and decision ingest now validates signer-manifest changes before replacing any retained
  envelope or record. Reusing one `kid` with different key material is refused without changing
  the acknowledged evidence.
- Signer discovery no longer sorts the complete on-disk stream tree on every request, and signer
  ranges have a fixed response ceiling. Cursors are complete, canonical triples on REST, gRPC, and
  the CLI.
- Concurrent stream-layout claims cannot overwrite a version marker another process published;
  uncommitted key-archive staging files are ignored while malformed committed keys still fail
  closed.
- The standalone experimental control-plane configuration now declares the exact decision
  producer it accepts, so the documented paired-plane command passes startup preflight.

## [0.1.6] - 2026-08-30

### Added

- **A second decision interface: `permguard.api.pdp.temporal.v1alpha1`.** The one Permguard has
  always served answers *may this subject do this to this?* from the request. This one answers *may
  this happen, given what has happened?* — from the request **and** a durable history. An occurrence
  is submitted to `POST /temporal/v1alpha1/events` (or `TemporalPolicyDecisionPoint.SubmitEvent`),
  made durable, observed, and then decided; a history-only kind returns a receipt with **no
  `decision` field at all**, because a fabricated verdict a caller cannot tell from a decided one is
  the most dangerous thing such an interface could return. Off unless a deployment enables it.

- **Dogwood as a policy runtime**, through Amazon's `amzn-dogwood-language` at a reviewed immutable
  revision. Cedar plus history: a policy may ask what has happened recently as well as what is being
  asked now. Permguard supplies what a production deployment needs around it — the durable journal,
  provenance, replication, limits, and the failure modes upstream's reference interpreter documents
  as out of scope.

- **`permguard events list|tail|get|export|verify`**, reading from the control plane's event store.
  `export` fixes a snapshot from its first page and terminates on a ledger that is still recording;
  `verify` checks each record against its inclusion path and, with `--keys`, the signature over the
  batch — and says which of the two it did.

- **Bounded temporal evaluation.** Deciding against a history no longer means reading one: the
  journal keeps a rebuildable index beside its segments, and a decision range-scans it for one
  history partition over one time window. Each history partition has its own engine, kept in a
  bounded least-recently-used set; eviction costs a replay from the durable record and never an
  answer. `max_window` is a ceiling, not a reason to read everything under it.

- **`/.well-known/permguard-events-native-v1alpha1-configuration`**, and
  `EventLog.GetEventConfiguration` beside it: where batches go, which event types are accepted, and
  how read offsets are spelled — so a producer is configured with one URL rather than a runbook.

- **`config.local-experimental.yml` beside each server crate**, with `task run:experimental`,
  `make run-experimental` and `task cp-dogwood`: a working deployment with every experimental
  runtime this build carries turned on — today that is Dogwood and the event path it needs.

- **`experimental.<name>.enabled`**, one key per provisional runtime rather than a flag per
  language. A language declares itself experimental and the gate iterates, so a runtime added or
  graduated needs no change to the configuration types, the file schema or the composition roots.
  Naming a runtime this build does not gate is refused at startup instead of doing nothing.

- **`bench/temporal.js`**, measuring what an occurrence costs — recorded, decided, and under overlap.

- **A control-plane event store**: signed batch ingest, tenant-isolated reads, a bounded per-type
  index so listing one event type does not scan the rest, and retention that removes whole sealed
  segments while keeping the envelopes and archived keys that prove what stays.

### Changed - breaking, pre-release

- **Ports now identify server roles independently of transport security.** Server Host operations
  use `5443`, the Control Plane uses `6443`, the Data Plane uses `7443`, and `8443` is assigned to
  the Trust Plane. HTTP and HTTPS use the same role port; the scheme selects transport security.
  Every shipped configuration, client default, container, Helm workload, example, and discovery
  document now follows this convention. Standalone Server Hosts sharing a machine need distinct IP
  addresses or network namespaces rather than a different role port. The shipped mTLS profiles now
  multiplex HTTP and gRPC on the role port with one mutual-TLS policy, so both transports require a
  trusted client certificate instead of silently creating `7557/7657` side ports.

- **`permguard.pdp.v1` is now `permguard.api.pdp.native.v1`.** The old name says which product the
  interface belongs to; the new one says which of the two interfaces it *is*. A manifest that still
  writes the old name loads and is served identically — there is one contract and one legacy
  spelling of its name — but nothing generates it any more: the CLI writes the new name, the
  discovery documents advertise it, and the shipped examples carry it.

- **Read offsets are signed.** A decision-log offset used to be base64 JSON a consumer could edit:
  it could move itself to a position it was never given, present an offset issued for one tenant
  under another, or widen a filter after the fact. The API family, the scope, the normalized filters
  and the export bound are now inside a MAC, and presenting an offset under any of them changed is a
  stable refusal rather than a reinterpretation. **Outstanding offsets are invalidated by this
  change**; consumers resume from `oldest_available` or from the beginning.

- **Reads are bounded by bytes as well as records,** and report `oldest_available`,
  `high_watermark` and `coverage`. A record count alone does not bound a response. `permguard
  decisions export` now fixes a snapshot and terminates instead of chasing a moving end.

- **The event interfaces take two switches.** `dataPlane.events.enabled` and
  `controlPlane.events.enabled` now also require `experimental.dogwood.enabled`: one is a statement
  about disks, the other about accepting a contract whose shape is not yet stable. A plane that has
  said one and not the other refuses to start rather than serving an interface nobody can reach.

- **A temporal partition declares its history scope.** A schema with no universal symmetric pin
  ranges over the whole retained ledger on every evaluation, and that is now accepted out loud —
  `history: { scope: global }` — or refused. Declaring it on a partition that *is* pinned, or on a
  runtime that keeps no history, is refused too.

- **A partition declares typed artifacts.** `schema: true` remains valid for Cedar and Rego and
  means what it always did; a runtime that needs several distinct artifacts — Dogwood needs an
  action schema, and may need an event schema, macros and provider programs — declares them by
  registered name under `artifacts:`. The authoring walk and the plane's loader both ask the
  registry, so neither carries a switch that mentions a language.

### Fixed

- **A Rego partition attributed a decision to every policy sharing a package.** Two policies in one
  package produced a decision citing both, so an audit trail said a rule had decided when it had
  not. Two policies claiming one package are now refused at load, by name: a package is a namespace,
  and two files claiming it are two authors who each believe they own it.

- **The stateless request now refuses a field it does not know.** A misspelt member used to parse
  and be dropped — `"contxt"` beside `"subject"` produced a decision made *without* the context the
  caller believed it had sent, and the answer looked exactly like a correct one. Every level of the
  request is strict now; responses stay lenient, because that direction really is the reader's duty.

- **A gRPC number that is not a number is refused rather than becoming `null`.** `NaN`, infinity and
  a value with no `kind` all converted to JSON `null`, which is a *value a policy can test* — so a
  malformed request quietly became a well-formed one saying something else. The numeric domain is
  now stated and enforced, and `null` is spelled `NullValue`.

- **The gRPC client sent every request as a batch.** A single evaluation went over `EvaluateMany`,
  so the boxcarring semantics applied to a request that had not asked for them. It now picks by
  whether `evaluations` is non-empty.

- **A thread that failed to start was counted as one that ran.** The parallel evaluator ignored
  spawn failures, so a partition could be silently skipped and its `forbid` never seen. Started
  workers are counted, a shortfall is reported, and a fan-out with no workers runs locally.

- **A restarted plane could not reopen its own event journal.** The stream identity was compared
  including the producer *instance*, which is minted per process — so every restart was refused as
  somebody else's stream. The comparison is now over what identifies the chain; the instance is
  adopted from the recovered state, which is what continuing a chain means.

- **A restarted plane decided against an empty history.** The journal is durable and the engine that
  reads it starts empty, so every decision after a restart — or after a cache eviction — ranged over
  nothing, returning a `deny` indistinguishable from a correct one. A cold history is now replayed
  from the durable record before it decides.

- **A shared-mode rebuild discarded the plane's own history.** Absorbing imported events replayed
  only the imported half, silently dropping everything the plane had recorded itself. Local and
  imported records are now merged into one ordered run.

- **Two requests arriving on a cold ledger compiled it twice.** Reading a manifest and compiling a
  policy set are idempotent and expensive; without a gate, every request arriving while the first
  was compiling repeated the work and threw it away — a stampede at every restart, commit change and
  cache eviction. One caller now does the work and the rest wait for it, per key.

- **Loading a ledger blocked an async worker thread.** Reading, decoding and compiling now happen on
  a blocking thread, and the decision budget is measured from the start of the whole decision rather
  than from after the load it was meant to bound.

- **A commented example in a shipped configuration could not be used.** The `events` blocks sat
  under `log:`, so uncommenting them produced a file the plane refuses. Every example now lives
  under the section whose settings it shows, and a test uncomments each one and starts it.

- **`events.stream.group_commit_max_delay` did nothing.** It was read and never used: every
  submission paid for its own `fsync`. Overlapping submissions now share one.

- **`schema: false` declared nothing, and now does.** A partition with the flag off was treated as
  declaring an *optional* schema rather than none, so a schema file sitting beside it was accepted
  in silence — by the CLI at authoring and by the plane at load. Both now refuse it, which is what
  the flag has always meant.

## [0.1.5] - 2026-08-28

### Changed — breaking, pre-release

- **A plane publishes where it is reached, not where it binds.** `public.http.advertised_url` is
  the address the discovery documents name; absent, the bind address is used as before. This was a
  real defect on Kubernetes: a pod binds `0.0.0.0` because it has to, and every document this
  deployment served named `http://0.0.0.0:7443` — an address a listener understands and nothing can
  dial. The chart now sets it to the Service DNS by default and takes an override for an Ingress or
  a load balancer. A plane that binds a wildcard and was told nothing to advertise warns at
  startup, beside the line that says where it is listening.

- **One source for the published URL, scheme included.** The PDP document used to derive `http` vs
  `https` from the *global* TLS setting while the listener bound with the *plane's own*, so a data
  plane serving HTTPS could publish `http://` endpoints. Both documents now come from the same
  function, and the scheme from that endpoint's own TLS.

- **`permguard.pdp.v1` is named as what it is: Permguard's own interface.** It is not an
  implementation of, nor a compatibility claim for, any other authorization API, and the code and
  documentation no longer say otherwise. The shape will look familiar, because that is the obvious
  shape for the question; what changes is that the contract is Permguard's to specify and to
  evolve, without anyone having to ask whether somebody else's document still holds.

  - The discovery endpoint is now `GET /.well-known/permguard-pdp-v1-configuration`. The old path
    is **not mounted** and answers `404`.
  - The document is Permguard's own, identified by `interface: "permguard.pdp.v1"`, with
    `endpoints`, `capabilities` and `store_scope` — no longer borrowing another specification's
    field names.
  - Capabilities are namespaced `urn:permguard:pdp:v1:*`. Each names something implemented, tested,
    and answered identically over HTTP and gRPC.
  - A data plane's own `/.well-known/server-configuration` now carries `interfaces`, linking to the
    configuration above — so a client is given one URL and finds the rest.
  - Over gRPC, `GetMetadata` becomes `GetConfiguration` and returns the same document field for
    field.

- **`entities` is replaced by `partition_inputs`.** A request used to carry one entity graph for the
  whole profile, addressed to a *runtime*. That is unanswerable the moment a profile holds two
  partitions of the same runtime with different schemas: a graph legal for one is refused by the
  other, so the shape only ever worked while all but one partition ignored it. An input is now
  addressed to a **partition by name**, which is the only identity that separates them.

  ```json
  "partition_inputs": {
    "admin-cedar": { "type": "permguard.cedar.entities.v1", "data": [ … ] },
    "admin-rego":  { "type": "permguard.rego.data.v1",      "data": { … } }
  }
  ```

  `entities` is **refused**, never ignored — `field_removed`, on every binding, including gRPC,
  whose schema has no field to carry it and would otherwise have dropped it silently. The proto
  tags and names are reserved so nothing can be given them later.

- **A ledger declares what each partition accepts**, in `manifest.yml`:

  ```yaml
  admin-cedar:
    input: { type: permguard.cedar.entities.v1, required: true }
  ```

  The types are a fixed registry this build implements — `permguard.cedar.entities.v1` (a Cedar
  entity store) and `permguard.rego.data.v1` (a JSON document) — not names a caller invents. The
  `type` a request states is an assertion checked against the manifest's, never a selector: a
  caller cannot choose the parser for bytes it also supplies. `required: true` refuses a request
  that omits an input the partition's policies read, instead of deciding against an empty world.

- **Rego reads its input at `input.partition`**, not `data.entities`. `data` is the partition's own
  compiled world, identical for every request; grafting a caller's document into it made a global
  store that changed per evaluation — a shared surface nothing could validate.

- **The Helm chart's PodDisruptionBudget is one name and one number** (`budget: minAvailable`,
  `value: 1`) rather than two optional keys. A values file choosing one had to null the other out,
  and `helm template` honoured that null while `helm lint` did not: the same files rendered
  correctly and linted as a mistake nobody had made.

### Added

- **A decision has a deadline, and the engines are told about it.** The transport's request timeout
  ends the response; it does not end the work, which runs on a blocking thread that keeps going
  after the concurrency permit is released. Each decision now carries a budget — nine tenths of the
  transport's timeout — checked before a partition is evaluated and handed to Rego's interpreter as
  its execution limit. Rego's one-second budget bounded a single *rule*, so a partition with many
  modules could spend it many times over and still call itself bounded.

- **The evaluation queue is bounded.** Work is handed out through a fixed-depth channel; when it is
  full the submitting thread does the job itself. An unbounded queue was the wrong shape for a
  decision path — a request whose timeout has fired releases the permit that was limiting how many
  of these could be in flight, and with nothing bounding the queue that is how a plane under load
  accumulates work nobody is waiting for.

- **`extraVolumes` and `extraVolumeMounts` on every component of the chart.** The configuration
  names TLS certificates and authorities by path and the chart offered no way to put a file there:
  mutual TLS meant forking the chart or running a post-renderer.

- **`bench/decide.js`** measures the decision path — cold and warm, single and boxcarred — with
  thresholds on the warm path only. The rest of `bench/` measures the transport with nothing behind
  it, which was the whole suite until now.

- **A Rego partition can declare a schema.** `schema: true` plus one `.regoschema` file — JSON
  Schema, draft 2020-12, compiled once when the partition loads — and `input.partition` is checked
  against it before any rule runs. Rego is untyped by design and that is a virtue in a rule; it is
  not one in the data a rule reads, where a renamed field turns a guardrail into a rule that
  quietly never fires. Local only: a schema naming a remote `$ref` fails to compile rather than
  reaching for the network.

- **A profile's partitions are evaluated in parallel**, on a bounded process-wide pool, with the
  first job run by the calling thread — so a single-partition profile dispatches nothing and costs
  what it always did. Results come back in the manifest's order whatever order they finished in,
  and a partition that comes apart is a missing answer, which denies. The data plane runs the whole
  batch off the async runtime.

### Fixed

- **Tests no longer share fixed temporary directories.** Twelve suites named a directory after
  themselves, so two `cargo test` runs at once — or one after a run that left files behind —
  collided and failed for reasons unrelated to the code. Two full suites now run concurrently,
  green.

- **A plane id that names no plane is no longer read as the data plane.** Four places matched on a
  string and fell through to `data-plane`, so a typo produced a plausible document about the wrong
  process. `PlaneId` makes the wrong id unrepresentable.

- **The process registry is built from values, not string concatenation**, like the rest of the
  discovery documents.

- **A shared HTTP/gRPC port answers `404` for a path it does not serve.** The gRPC router's
  fallback took every unmatched path, so an HTTP client asking for a missing route was told
  `200 OK` with `grpc-status: 12` and an empty body. A gRPC caller still gets `UNIMPLEMENTED`; an
  HTTP caller now gets a `404` that says so. It matters most for discovery: a client probing for a
  document was being told "yes" by a port that serves nothing there.

- **gRPC and HTTP resolve a boxcarred batch the same way.** An evaluation stating
  `"partition_inputs": {}` replaces the request's defaults with nothing; one stating none inherits
  them. A proto3 `map` cannot tell an absent field from an empty one, so over gRPC `{}` was read as
  "unset" and *inherited* — the same request refused over HTTP and permitted over gRPC. The
  evaluation's field is a `PartitionInputs` message now, which has explicit presence; the old tag
  is reserved rather than reused, because a map and a message are different encodings.

- **The manifest refuses a key it does not know.** `deny_unknown_fields` on every YAML section, and
  the CBOR decoder — which documented itself as fail-closed and was not — rejects an unknown map
  key. `requred: true` was accepted and `required` stayed `false`: one transposed letter turning a
  partition whose data is mandatory into one where it is optional, silently, in the file whose
  whole job is to say what is mandatory. Forward compatibility is not lost, it is where the
  manifest already puts it: a ledger needing a newer reader says so in `runtimes.<key>.engine`, and
  the load gate refuses by name.

- **A profile must name at least one partition, and none of them twice**, and a manifest must
  declare at least one profile. A profile naming none can only ever deny, with nothing to cite; one
  naming a partition twice would ask it twice and cite it twice. Profile names now follow the same
  grammar as everything else the model names.

- **A boxcarred batch no longer copies its inputs once per evaluation.** With the default of 256
  evaluations, a one-megabyte entity store became hundreds of megabytes of identical copies before
  a policy had been consulted. Evaluations that inherit share one map; the resolved request is
  shared with the blocking evaluation rather than cloned into it.

- **gRPC no longer answers a request it did not fully receive.** The client hand-walked the JSON
  and dropped what it could not represent: a `context` that was not an object became no context,
  `evaluations: null` became no evaluations, an unknown `evaluations_semantic` became the default.
  It now reads the payload with the same `CheckRequest` the HTTP binding reads, then converts. The
  server refuses an enum value nobody defined instead of reading it as `execute_all`.

- **A schema file in a partition that declares none is refused**, not walked past. Skipping it was
  the worst of the three outcomes: the author sees the file, believes their inputs are validated,
  and nothing validates anything. The file extensions are asked of the language rather than
  hard-coded, so a second language with a schema is found.

## [0.1.2] - 2026-08-26

### Fixed

- Container registries no longer expose Cosign's internal `sha256-*.sig` artifacts as broken image
  versions. Image provenance remains available through GitHub Artifact Attestations, while release
  checksums remain signed with Cosign.
- Homebrew publishes the current CLI as `permguard/tap/cli` and its versioned aliases as
  `cli@<version>` and `cli@<major>`, without leaking the implementation language into the cask name.

## [0.1.1] - 2026-08-26

### Fixed

- Container images reach Docker Hub again, alongside GHCR. The release logged in to Docker Hub and
  then pushed nowhere near it: no `images:` entry ever named it. Versioned tags only — `latest` and
  `0.0` on those names still carry the Go implementation, and move when it does.
- The Helm chart's default images exist. `registry: ghcr.io` used to render
  `ghcr.io/permguard/control-plane`, a name that was never published; the registry value carries the
  namespace now, so `docker.io/permguard` and `ghcr.io/permguard/permguard` both resolve.

### Added

- `scripts/prepare-release.sh` and the `Prepare Release` workflow move the version, the lock, the
  chart and the changelog together, and create the tag from the result — so a tag can no longer
  reach the release pipeline describing a version the commit does not contain.

## [0.1.0] - 2026-08-25

The first release of the Rust workspace: the shared infrastructure crates, the reusable plane
modules, the deployable binaries, the decision endpoint and the decision log.

Nothing before this was released *from this workspace*. The `v0.0.x` line is the Go
implementation living in the same repository, and this is a different product versioned from
zero — so everything below is an addition, including the entries that read as fixes: they
record decisions taken while this release was being built, kept because the reasoning is worth
more than the tidiness of dropping them.

### Added

- **Contracts crate** (`permguard-core`): storage, secrets, signing keys, audit, services and the
  server host, as traits and the types they exchange, with a dependency allowlist enforced by
  `scripts/check-core-dependencies.sh`.
- **Default implementations** (`permguard-std`), one Cargo feature per area, with `provision` — the
  one that can mint a certificate authority — deliberately outside the default set.
- **One listener for every surface** (`permguard-transport`): TCP, TLS, mutual TLS, certificate
  revocation, material reload, and a shutdown that drains connections in flight.
- **Telemetry surface** (`permguard-telemetry`) on a port of its own: `/healthz`, `/readyz` and
  `/metrics`, with liveness and readiness reported separately.
- **Control plane and data plane**, each serving `GET /`, `/version` and `/health` over HTTP and
  `GetInfo`/`GetHealth` over gRPC, and an all-in-one runtime that hosts both.
- **Command line** (`permguard`) with `version`, `config` and `inspect`:
  - `inspect` probes every plane and reports `ready`, `degraded`, `unhealthy` or `unreachable`,
    each with a stable `reason` code, a latency and a UTC timestamp;
  - `config show`/`get`/`set`/`reset` over `~/.permguard/config.yml`, resolved through four layers —
    flag, environment, file, default — with `show` reporting which layer each value came from;
  - TLS and mutual TLS against a plane, including a client identity for a server that asks for one.
- **Deployment**: multi-architecture images for the CLI, the all-in-one runtime and both planes,
  published to Docker Hub and the GitHub Container Registry; a Helm chart; and a local lab with
  Prometheus, Grafana and Loki already wired to the planes.

- **Per-address connection bound** (`limits.connections_per_peer`, default 256): one client can no
  longer hold a surface's whole connection pool while every global number reads as healthy. Addresses
  in `limits.peer_exempt` — a load balancer, a health checker; single IPs or CIDR blocks — skip the
  per-address bound and still count toward the pool. Behind a load balancer the address seen is the
  balancer's, so there either exempt it or set the bound to `0` and let the ingress do the counting.
- **Connection lifetime** (`limits.connection_lifetime`, default unbounded): a connection past it is
  ended, which is what lets a deployment behind a balancer rotate connections.
- **Write-stall bound** (`limits.write_stall_timeout`, default 30s): a response that makes no progress
  for that long — a client that stopped reading its answer — ends the connection instead of stalling
  in the peer's TCP window forever.

- **Peer authorisation** (`tls.allow`, per endpoint): of everybody the client authority signed, an
  endpoint now answers only the peers its allow list names — `cn:`, `dn:` or `sha256:` entries, one
  per line. An authenticated peer off the list gets `403` and a log record naming it. An empty or
  absent list keeps the previous behaviour: the handshake is the whole decision. Configuring a list
  on an endpoint that demands no client certificate is refused at startup.
- **Build disclosure switch** (`public.disclose_build`, default `true`): set `false` and `/version`
  and gRPC `GetInfo` stop naming the version and commit, keeping plane and product so
  `permguard inspect` still identifies what answered.
- **Request-head byte bound** (`limits.header_bytes`, default 64k), covering HTTP/1 and HTTP/2.
  Correction (BUG-0329): a head was also bounded at 100 fields on HTTP/1 by hyper's default; since then that bound is the setting `limits.header_fields`, on both protocols.
- **CRL expiry gauge** `permguard_tls_crl_expiry_timestamp_seconds`, with a lab alert at seven days.
- A startup warning when secrets resolve from the environment outside development mode.
- The Helm chart refuses at template time the shape that enables the all-in-one beside a
  standalone plane: the all-in-one is both planes in one process, and mixing them is two
  deployments fighting over one identity.
- `operations.audit.refusals` (default `false`): when on, denied catalog operations land on the
  audit trail as `<operation>.refused` with the stable error code — for deployments whose
  compliance regime wants denied attempts on the record. Internal faults never reach the trail.
- `permguard completion bash|zsh|fish` prints shell completions, and every leaf command's `--help`
  now carries worked examples.
- The CLI's `-o json`/`-o yaml` now shape errors too: a refusal lands on stderr as the same
  `{class, code, message}` triple the server answers, exit statuses unchanged.
- **One error shape for every API** — `{class, code, message}` on HTTP and gRPC alike, the class
  deciding both status codes, gRPC carrying class and code as metadata. How much an `internal`
  error discloses follows `public.error_detail` (`full`/`minimal`; unset, `development_mode`
  decides, minimal by default) — the server's log always keeps the full detail.
- **Zones and ledgers** on the control plane: create, list, get, rename and delete, served
  identically over HTTP (`/v1/zones…`) and gRPC (`permguard.control.v1.ZoneCatalog`), stored on the
  volume as GUID-named directories with plain-JSON indexes — atomic replace for readers, per-scope
  locks for writers. Ids are UUIDv7; names are strict, URL-safe, and unique in their scope (zones
  across the deployment, ledgers within their zone). The CLI grows `permguard zones …` and
  `permguard ledgers --zone <name-or-id> …`, and every reference accepts the name or the id. All
  mutations land in the audit trail.
- **Authorization decisions** on the data plane: the `permguard.pdp.v1` profile — OpenID AuthZEN
  1.0 with Permguard's extensions — served identically over HTTP
  (`POST /access/v1/evaluation`, `/access/v1/evaluations`,
  `GET /.well-known/authzen-configuration`) and gRPC
  (`permguard.data.v1.PolicyDecisionPoint`). `zone` and `ledger` are **required fields of the
  payload**, by name or by identity: one endpoint answers for every ledger a plane holds, and a
  request naming neither is refused with `400` rather than answered against a default. Boxcarring
  and the three `options.evaluations_semantic` values are implemented; the standard's Search APIs
  are not served, and their absence from the metadata document is the declaration. Both built-in
  languages answer the same contract — Cedar through `cedar-policy`, Rego through `regorus` with a
  written convention (`allow` permits, `deny` overrides, absent means no). A deny is a `200` with
  `decision: false`; a ledger this plane does not mirror is `404`; one it may not serve is `503`.
  Every decision, permit and deny alike, lands in the audit trail with the id its response carries.
- **Schema enforcement at load**: a partition that declares `schema: true` has every policy
  type-checked against it, in strict mode, when it is compiled — a policy that does not satisfy the
  schema refuses the load instead of being served. With a schema, the request itself is validated
  too, so an action or a context attribute the ledger never declared is refused rather than silently
  ignored. (The Go implementation did neither.)
- **The decision cache** (`dataPlane.authz.cache.partitions`, default 64;
  `dataPlane.authz.cache.bytes`, default 256M; `dataPlane.authz.max_evaluations`, default 256): a
  ledger's policies are read off the volume once, compiled, and kept, so a decision is answered out
  of memory. The commit is part of the cache key, so a synchronization that advances a ledger needs
  no flush and a replaced commit is never served; the synchronization loop compiles a freshly
  mirrored ledger itself, so the first request after a sync is as fast as the thousandth. Least
  recently used entries are dropped when either bound is reached.
- **Unserveable ledgers are remembered** (`<mirror>/BLOCKED`): a ledger whose manifest this engine is
  outside the range of — or whose schema is no longer satisfied — is refused once and then skipped
  for the cost of one file read per round, until its commit changes. Nothing to configure, and a
  restart does not forget. `permguard_authz_blocked_ledgers` is the gauge to alert on.
- **Mirroring for the data plane** (`dataPlane.mirrors`): a plane follows a list of exact server URLs,
  each with anchored zone and ledger patterns — naming neither means everything that server lists —
  and keeps `<volume>/mirrors/<zone-id>/<ledger-id>` current on a cadence (`interval`, default 30s;
  `timeout` per ledger, default 2m; `parallelism`; `jitter`). Rounds never overlap: a tick that finds
  the previous one working is skipped. A server that does not answer never causes a deletion; a
  mirror the configuration or the server no longer names is removed, behind three guards. Per-server
  TLS material (`mirrors.servers[].tls`) with no "skip verification" anywhere. Every round is audited,
  including the quiet ones.
- **`permguard check`**: ask a data plane for a decision — a document (`-f file`, `-f -` for standard
  input) or flags (`--subject user:alice --action read --resource document:budget`), in
  `terminal`/`json`/`yaml`. Which store the question is about follows one rule shared by every
  command: flags win, then the workspace, then the document's own `zone`/`ledger`
  (`--ignore-workspace` sends it as written). **A deny exits 0** — it is an answer; only a request
  that could not be evaluated is a failure.
- **What a control plane holds, as metrics**: `permguard_store_bytes`,
  `permguard_zone_bytes{zone}`, `permguard_ledger_bytes{zone,ledger}`, `_ledger_objects` and
  `_ledger_counter`, measured by a walk of the store once a minute rather than accumulated — so they
  are true when they are read, and reconcile with `du`. Both lab dashboards were extended: the
  control plane gains disk per zone, ledgers by size and growth over time; the data plane gains
  decisions, latency, cache hit rate and occupancy, blocked ledgers and mirror freshness.
- **Reclaiming what nothing references.** A content-addressed store only ever adds: a push that
  never commits leaves objects nothing will reach, and so does a history that moved past a policy
  version. Now both sides reclaim them, under one rule — *keep what any ref reaches, plus anything
  younger than the grace period*.
  - The control plane sweeps on a cadence (`controlPlane.storage.gc`: `enabled` default true,
    `interval` default 6h, `grace` default 24h). Every sweep is audited, including the quiet ones,
    and reports `permguard_gc_objects_removed_total`, `_bytes_reclaimed_total`, `_objects_retained`
    and `_sweeps_total`.
  - `permguard objects prune` does the same for a workspace mirror, keeping what the tracked
    checkpoint or the staged snapshot reaches. `--dry-run` reports what would go without touching
    anything; `terminal`, `json` and `yaml` like every other command.
  - **The grace period is a safety property, not a knob**: during a push the uploaded objects are
    legitimately unreachable, so a sweep that ignored their age would delete the work of every push
    in flight. Values below 15 minutes are refused at startup. On the client the workspace lock
    plays the same role, so no grace period is needed there.
  - A closure with a hole stops the sweep for that ledger (and refuses the client's prune, pointing
    at `permguard verify`): a walk that cannot be completed cannot tell "unreachable" from
    "unreachable *from here*".
- **Load-test suite** (`bench/`, k6): closed-loop ceiling, open-model latency ladder, shed
  behaviour, gRPC and TLS/mTLS runs, with `task bench:*` targets, capacity and shed server
  profiles, a Prometheus remote-write receiver in the lab, and a **Permguard · Load test**
  dashboard overlaying what the client felt with what the server measured.

### Fixed while building this release

- **A partition towards one control plane no longer costs it its mirrors.** With several servers
  configured, reaping was driven by whatever the *answering* servers listed, so a server that could
  not be reached had its ledgers deleted from the plane — the exact opposite of the rule the loop
  claims. Reaping now considers only mirrors attributable to a server that answered this round (the
  `LEDGER` file beside each mirror records which server put it there); a mirror that names no server
  is left in place and reported. The previous test only covered a single configured server, which is
  the case where the bug cannot appear.
- **gRPC refusals now carry the same class and code HTTP does.** A refusal read `… (grpc/NotFound)`
  over gRPC and `… (not_found/no_ref)` over HTTP, so a caller telling "this ref does not exist yet"
  from "this failed" by reading the code was right on one transport and wrong on the other —
  `permguard checkout` of an empty ledger failed over `grpc://` and succeeded over `http://`. Both
  now produce `sentence (class/code)`, taken from the metadata the server already sends.
- **A changed schema or manifest is no longer reported as "no changes".** The workspace plan compared
  policies only, so an edited `*.cedarschema` — or an edited `manifest.yml` — produced an empty plan
  and never reached the server. The plan now also compares the manifest digest and each partition's
  subtree, and reports what it found (`~ cedar/schema`, `~ manifest`).

### Decided while building this release

- **`dataPlane.sync` is now `dataPlane.mirrors`**, and its environment variables moved from
  `PERMGUARD_SYNC_*` to `PERMGUARD_MIRRORS_*`. The block is named after what it keeps current — the
  mirrors on the volume — rather than after the act of keeping them, which matters now that a second
  thing on this plane will also synchronise (the decision log shipper). The keys inside are
  unchanged. Metric and log-event names are untouched: `permguard_sync_*` describes the loop's activity, and
  renaming them would break dashboards and alerts for no gain.

- **Revocation-list expiry is now enforced**: a CRL past its `nextUpdate` refuses every mutual-TLS
  handshake instead of being trusted forever. The gauge above predicts the moment.
- The TLS reload watcher compares file digests instead of modification times, so a rewrite inside
  one clock tick — or a copy that preserves times — is still noticed.
- Every GitHub Actions step is pinned to a commit SHA rather than a movable tag.
- `permguard_surface_connections_refused_total` now carries a `scope` label — `pool` or `peer` —
  saying which bound refused. Queries that sum by `surface` are unaffected.

[Unreleased]: https://github.com/permguard/permguard/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/permguard/permguard/releases/tag/v0.1.5
[0.1.2]: https://github.com/permguard/permguard/releases/tag/v0.1.2
[0.1.1]: https://github.com/permguard/permguard/releases/tag/v0.1.1
[0.1.0]: https://github.com/permguard/permguard/releases/tag/v0.1.0
