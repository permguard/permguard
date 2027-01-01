// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane against the real token check, the real platform record and its store on a
//! volume: what it takes, in which order, under which token, and what it answers.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::authz::{Actor, Authenticator as _, ListenerProfile, Presented};
use permguard_core::identifier::{HostId, PermguardId, TenantType, ZoneId};
use permguard_core::platform::{PlatformPlaneConfig, PlatformRecord};
use permguard_core::{Refusal, codes};
use permguard_host::authz::access_tokens::TokenStanding;
use permguard_host::authz::testing::TestAuthority;
use permguard_host::authz::{Authorization, PrincipalMapper};
use permguard_host::inventory::{
    Generation, Heartbeat, Membership, Report, SpaceReport, TenantServed, Usage, digest,
};
use permguard_host::platform::HeldPlatform;
use permguard_host::registration::record::Enrollment;
use permguard_host::registration::registrar::{
    EnrolledHost, Registrar, RegistrationStore as _, Registry,
};
use permguard_host::registration::revocations::Revoked;
use permguard_host::registration::store::VolumeRegistrations;
use permguard_host::registration::testing::{
    TestHost, coordinator_on, coordinator_with, registrar_on,
};
use permguard_host::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::Dir;

use crate::hosts::HostStore;
use crate::hosts::files::FileHosts;
use crate::views::Liveness as State;
use crate::{Inventory, Liveness, Standing};

/// The partition's region `eu-west-1`, and the tenant every Plane and Host of it runs under.
const PARTITION: &str = "permguard://acme.com/global/eu-west-1/platform";
const HOST: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";
const HOST_ID: HostId = HostId::from_bytes([
    0x01, 0xa2, 0x64, 0x37, 0x4a, 0xf8, 0x7c, 0xdf, 0xa8, 0x62, 0x9e, 0xf8, 0xd5, 0x8f, 0x9a, 0xbf,
]);
/// A second Host.
const OTHER: &str = "7d14c0e2-0000-7000-8000-0000000041b8";
const OTHER_ID: HostId = HostId::from_bytes([
    0x7d, 0x14, 0xc0, 0xe2, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0x41, 0xb8,
]);
const BOOT: [u8; 16] = [0xb1; 16];
const ZONE: ZoneId = ZoneId::from_bytes([
    0x01, 0x98, 0xf2, 0xaa, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x10,
]);
const REPORTS: &[&str] = &["hosts.enroll", "members.join", "inventory.report"];
const LIVENESS: Liveness = Liveness {
    report_interval: Duration::from_secs(60),
    host_dead_after: Duration::from_secs(900),
};

fn id(path: &str) -> PermguardId {
    PermguardId::parse(&format!("{PARTITION}/{path}")).expect("an identifier")
}

/// The record the Platform Plane publishes naming `inventory`, with `history` before it.
fn record(inventory: &str, history: &[&str]) -> PlatformRecord {
    let history: String = history
        .iter()
        .map(|former| {
            format!("\n    - {{ identifier: \"{PARTITION}/{former}\", url: \"https://old.acme.com:10443\" }}")
        })
        .collect();
    let text = format!(
        "credential:
  cert: /etc/permguard/credentials/platform-plane.pem
  key: /etc/permguard/credentials/platform-plane.key
authority:
  identifier: {PARTITION}/authority-plane
  url: https://ap.acme.com:8443
audit:
  identifier: {PARTITION}/audit-plane/default
  peer: https://audit.acme.internal:5445
  url: https://audit.acme.com:9443
  history: []
inventory:
  identifier: {PARTITION}/{inventory}
  peer: https://inventory.acme.internal:5445
  url: https://inventory.acme.com:10443
  history:{}
",
        if history.is_empty() {
            " []".to_owned()
        } else {
            history
        }
    );
    let section: permguard_core::Value = serde_norway::from_str(&text).expect("YAML");
    let config = PlatformPlaneConfig::parse(&section).expect("a platformPlane section");
    permguard_host::platform::document::publish(
        &config,
        &id("platform-plane"),
        permguard_core::platform::development_infrastructure(),
    )
    .expect("published")
}

/// A directory of a test's own.
fn scratch(tag: &str) -> Dir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "pg-inventory-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&path);
    Dir::create_root(&path).expect("a scratch directory")
}

/// A coordinator's volume where the two Hosts these tests report from are enrolled, as their
/// enrollments leave them: what binds a report to its Host beyond its token's `sub`.
fn enrolled() -> std::path::PathBuf {
    let coordinator = scratch("coordinator").path().to_path_buf();
    drop(registrar_on(&coordinator, SPACE));
    let mut registry = Registry::default();
    for (host, host_id) in [(HOST, HOST_ID), (OTHER, OTHER_ID)] {
        registry.hosts.insert(
            host_id,
            EnrolledHost {
                identifier: PermguardId::parse(&format!("{PARTITION}/host/{host}"))
                    .expect("an identifier"),
                host_key: "sha256:seeded".to_owned(),
                suite: "ed25519-sha256-v1".to_owned(),
                epoch: 1,
                public_key: String::new(),
                enrollment: String::new(),
                revoked_at: None,
                reported: false,
            },
        );
    }
    registry.revision = 1;
    VolumeRegistrations::new(&coordinator, SPACE)
        .store(0, &registry)
        .expect("the enrollments are kept");
    coordinator
}

thread_local! {
    /// The database every bench of a test run on `postgresql-s3` keeps its Hosts in, and the plane
    /// ids taken so far, each bench its own space; none on a volume.
    static ON_POSTGRESQL: std::cell::RefCell<Option<(permguard_postgres::Database, u8)>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs the test `body` with the Hosts of every bench it makes on PostgreSQL, a schema of its own
/// (SEC-042: every security test on a volume and on `postgresql-s3` alike); nothing, with a line
/// saying so, when the run names no server.
fn on_postgresql(test: &str, body: fn()) {
    let Some(server) = permguard_host_postgres::testing::server(test) else {
        return;
    };
    let scratch =
        permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
    ON_POSTGRESQL.with(|held| *held.borrow_mut() = Some(((*scratch.database).clone(), 0)));
    body();
    ON_POSTGRESQL.with(|held| *held.borrow_mut() = None);
}

/// The Hosts an Inventory Plane keeps: on a volume of its own, `tag`'s, or in the database of
/// [`on_postgresql`] under a space of its own.
fn hosts_of(tag: &str) -> Arc<dyn HostStore> {
    let shared = ON_POSTGRESQL.with(|held| {
        held.borrow_mut().as_mut().map(|(database, taken)| {
            *taken += 1;
            (database.clone(), *taken)
        })
    });
    match shared {
        Some((database, taken)) => Arc::new(crate::hosts::postgres::PostgresHosts::new(
            database,
            PlaneId::from_bytes([taken; 16]),
        )),
        None => Arc::new(FileHosts::new(&scratch(tag)).expect("the Hosts")),
    }
}

/// An Inventory Plane, its Hosts on a volume, its Host's platform record and the Authority Plane
/// whose tokens it verifies.
struct Bench {
    authority: TestAuthority,
    platform: Arc<HeldPlatform>,
    hosts: Arc<dyn HostStore>,
    own: PermguardId,
    /// The volume its Hosts' enrollments are kept on.
    coordinator: std::path::PathBuf,
}

/// The Inventory Plane's space, the coordinator of its Hosts' enrollments.
const SPACE: PlaneId = PlaneId::from_bytes([0x10; 16]);

impl Bench {
    /// The Inventory Plane `own`, its Host holding the record that names `named`.
    fn new(own: &str, named: &str) -> Self {
        let platform = Arc::new(HeldPlatform::in_memory(id("platform-plane")));
        platform.offer(record(named, &[]));
        let coordinator = enrolled();
        Self {
            authority: TestAuthority::new(),
            platform,
            hosts: hosts_of("hosts"),
            own: id(own),
            coordinator,
        }
    }

    /// The Inventory Plane at `now` on its clock, a token's standing read at `standing`.
    fn at(&self, now: u64, standing: u64) -> Inventory {
        let inventory = self.of(
            Arc::new(TimeGuard::fixed(now)),
            Arc::new(TimeGuard::fixed(standing)),
            registrar_on(&self.coordinator, SPACE),
        );
        // The Authority Plane's revocations read: not degraded.
        inventory
            .learn(&Revoked::default(), &initiator())
            .expect("learnt");
        inventory
    }

    /// The Inventory Plane on the clock `time`, a token's standing read on `standing`, its Hosts
    /// enrolled with `registrar`: the Authority Plane's revocations not read since it started.
    fn of(
        &self,
        time: Arc<TimeGuard>,
        standing: Arc<TimeGuard>,
        registrar: Registrar,
    ) -> Inventory {
        let authorization = Authorization::closed()
            .with_standing(self.authority.trust() as Arc<dyn TokenStanding>, standing);
        Inventory::new(
            self.own.clone(),
            Arc::clone(&self.hosts),
            Arc::new(authorization),
            Arc::clone(&self.platform),
            time,
            LIVENESS,
            registrar,
            Duration::from_secs(300),
        )
    }

    /// The Inventory Plane now.
    fn inventory(&self) -> Inventory {
        let now = permguard_core::time::unix_now();
        self.at(now, now)
    }

    /// `subject` with its own certificate-bound token toward this Inventory Plane, holding
    /// `scopes`, as the listener verified it.
    fn actor(&self, subject: &str, scopes: &[(&[&str], &str)]) -> Actor {
        self.authenticated(&self.authority.workload_token(
            subject,
            &self.own.to_string(),
            serde_json::json!({ "x5t#S256": URL_SAFE_NO_PAD.encode([7u8; 32]) }),
            scopes,
            600,
        ))
    }

    /// The call presenting `token`, bound to the certificate it names.
    fn authenticated(&self, token: &str) -> Actor {
        let hex: String = std::iter::repeat_n("07".to_owned(), 32).collect();
        let peer = permguard_core::PeerIdentity::new("CN=host", Some("host".to_owned()), hex, "01");
        let authenticator = self
            .authority
            .authenticator(Arc::new(PrincipalMapper::empty()));
        let audiences = [self.own.clone()];
        authenticator
            .authenticate(
                &Presented::new(Some(&peer), Some(token))
                    .on(ListenerProfile::Credential, &audiences),
            )
            .expect("the token verifies")
    }

    /// The Host's own token, `host-member@plane/inventory/*`.
    fn host(&self) -> Actor {
        self.host_of(HOST)
    }

    /// The token of the Host `host_id`, `host-member@plane/inventory/*`.
    fn host_of(&self, host_id: &str) -> Actor {
        self.actor(
            &format!("{PARTITION}/host/{host_id}"),
            &[(REPORTS, "plane/inventory/*")],
        )
    }

    /// An administrator's token, `inventory-reader@plane/inventory/*`: the platform's application
    /// `ops`, of type `administration` (D-001).
    fn reader(&self) -> Actor {
        self.authenticated(&self.authority.pool_token(
            &format!("{PARTITION}/identity-pool/default/application/ops"),
            TenantType::Administration,
            &self.own.to_string(),
            serde_json::json!({ "x5t#S256": URL_SAFE_NO_PAD.encode([7u8; 32]) }),
            &[(&["inventory.read"], "plane/inventory/*")],
            600,
        ))
    }
}

/// Every Host `bench` keeps.
fn held(bench: &Bench) -> Vec<crate::hosts::Kept> {
    let every = bench.hosts.all().expect("read").whole();
    every.expect("each under its host_id")
}

/// What the Inventory Plane acts as when it learns the revocations.
fn initiator() -> permguard_core::authz::Principal {
    permguard_core::authz::Principal::of_subject(
        format!("{PARTITION}/authority-plane"),
        &format!("{PARTITION}/inventory-plane/default"),
    )
    .expect("the Inventory Plane")
}

fn space(path: &str, plane: u8, with: Option<&str>, decisions: u64) -> SpaceReport {
    SpaceReport {
        plane_id: [plane; 16],
        identifier: format!("{PARTITION}/{path}"),
        endpoint: Some(format!("https://{plane}.acme.internal:7443")),
        state: "ready".to_owned(),
        tenants: vec![TenantServed {
            tenant: "platform".to_owned(),
            zones: vec![ZONE],
            usage: Usage {
                bytes: 1024,
                decisions,
                events: 2,
            },
        }],
        memberships: with
            .map(|with| Membership {
                with: format!("{PARTITION}/{with}"),
                state: "active".to_owned(),
            })
            .into_iter()
            .collect(),
    }
}

fn report(generation: u64, boot: [u8; 16], sequence: u64, spaces: Vec<SpaceReport>) -> Report {
    Report {
        host: format!("{PARTITION}/host/{HOST}"),
        host_id: HOST_ID,
        boot_id: boot,
        generation: Generation::Claim(generation),
        sequence,
        issued_at: 1_797_096_425,
        peer: Some("https://h-01a26437.acme.internal:5445".to_owned()),
        spaces,
        platform: permguard_host::inventory::PlatformStanding {
            digest: "sha256:5b7e".to_owned(),
            changed: None,
            unreachable: None,
        },
    }
}

fn billing(sequence: u64, decisions: u64) -> Vec<u8> {
    report(
        4,
        BOOT,
        sequence,
        vec![
            space("control-plane/billing", 1, None, 0),
            space(
                "data-plane/billing-dp-01",
                2,
                Some("control-plane/billing"),
                decisions,
            ),
        ],
    )
    .encode()
    .expect("encoded")
}

/// SEC-047: an Inventory Plane the record neither names nor lists in its `history` is not ready
/// and serves nothing, `infrastructure_mismatch`; with no record held, nothing either.
#[test]
fn sec_047_an_inventory_plane_the_record_does_not_name_serves_nothing() {
    let bench = Bench::new("inventory-plane/elsewhere", "inventory-plane/default");
    let inventory = bench.inventory();
    assert_eq!(inventory.standing(), Standing::Unnamed);
    let refused = inventory
        .report(&bench.host(), &billing(1, 10))
        .expect_err("refused");
    assert_eq!(refused.code(), codes::iam::INFRASTRUCTURE_MISMATCH);
    let refused = inventory
        .partition(&bench.reader(), None)
        .expect_err("refused");
    assert_eq!(refused.code(), codes::iam::INFRASTRUCTURE_MISMATCH);
    assert!(held(&bench).is_empty(), "nothing kept");

    let unread = Bench {
        platform: Arc::new(HeldPlatform::in_memory(id("platform-plane"))),
        ..Bench::new("inventory-plane/default", "inventory-plane/default")
    };
    let inventory = unread.inventory();
    assert_eq!(inventory.standing(), Standing::Unread);
    assert_eq!(
        inventory
            .report(&unread.host(), &billing(1, 10))
            .expect_err("refused")
            .code(),
        codes::common::UNAVAILABLE
    );
}

/// SEC-047: once the Platform Plane declares a successor, the Inventory Plane moved to its
/// `history` takes no report, `infrastructure_mismatch`, and still answers every read, the reports
/// as they were; the successor takes them.
#[test]
fn sec_047_an_inventory_plane_in_history_serves_reads_only() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let inventory = bench.inventory();
    inventory
        .report(&bench.host(), &billing(1, 10))
        .expect("taken while named");
    bench
        .platform
        .offer(record("inventory-plane/2027", &["inventory-plane/default"]));
    assert_eq!(inventory.standing(), Standing::History);
    let refused = inventory
        .report(&bench.host(), &billing(2, 20))
        .expect_err("refused");
    assert_eq!(refused.code(), codes::iam::INFRASTRUCTURE_MISMATCH);
    let heartbeat = Heartbeat {
        host_id: HOST_ID,
        boot_id: BOOT,
        generation: Generation::Claim(4),
        sequence: 2,
        digest: digest(&billing(1, 10)),
    };
    assert_eq!(
        inventory
            .heartbeat(&bench.host(), &heartbeat.encode().expect("encoded"))
            .expect_err("refused")
            .code(),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );
    let held = inventory.host(&bench.reader(), HOST).expect("read");
    assert_eq!(held.report.sequence, 1, "the report as it was");

    let successor = Bench {
        own: id("inventory-plane/2027"),
        platform: Arc::clone(&bench.platform),
        authority: TestAuthority::new(),
        hosts: hosts_of("successor"),
        coordinator: enrolled(),
    };
    assert_eq!(successor.inventory().standing(), Standing::Active);
    successor
        .inventory()
        .report(&successor.host(), &billing(2, 20))
        .expect("the successor takes the next report whole");
}

/// SEC-047: a report is checked against the token of its own call when it is kept, not only when
/// it is accepted: a write begun under a valid token that would commit past its expiry is refused,
/// and nothing of it is kept.
#[test]
fn sec_047_a_report_is_checked_against_its_token_at_commit() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let now = permguard_core::time::unix_now();
    let host = bench.host();
    // The token verified at acceptance; the step that keeps it reads its standing an hour later,
    // past its ten minutes and their tolerance.
    let refused = bench
        .at(now, now + 3_600)
        .report(&host, &billing(1, 10))
        .expect_err("refused at commit");
    assert_eq!(refused.code(), codes::common::UNAUTHENTICATED);
    assert!(held(&bench).is_empty(), "nothing kept");
    bench
        .at(now, now)
        .report(&host, &billing(1, 10))
        .expect("taken under the token while it stands");
}

/// SEC-047: a report is bound to its token: its `host` and `host_id` are the token's `sub` and its
/// name, only a Host reports, only with `inventory.report`, and nothing refused is kept.
#[test]
fn sec_047_a_report_is_the_hosts_its_token_names() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let inventory = bench.inventory();
    let mut other = report(4, BOOT, 1, vec![]);
    other.host = format!("{PARTITION}/host/{OTHER}");
    let refused = inventory
        .report(&bench.host(), &other.encode().expect("encoded"))
        .expect_err("refused");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);
    let mut other = report(4, BOOT, 1, vec![]);
    other.host_id = HostId::from_bytes([0x7d; 16]);
    assert_eq!(
        inventory
            .report(&bench.host(), &other.encode().expect("encoded"))
            .expect_err("refused")
            .code(),
        codes::common::FORBIDDEN
    );
    let data_plane = bench.actor(
        &format!("{PARTITION}/data-plane/billing-dp-01"),
        &[(REPORTS, "plane/inventory/*")],
    );
    assert_eq!(
        inventory
            .report(&data_plane, &billing(1, 10))
            .expect_err("refused")
            .code(),
        codes::common::FORBIDDEN
    );
    let reader = bench.reader();
    assert!(inventory.report(&reader, &billing(1, 10)).is_err());
    assert!(held(&bench).is_empty(), "nothing kept");
    // One identifier in two spaces of one Host is no report a Host sends.
    let twice = report(
        4,
        BOOT,
        1,
        vec![
            space("data-plane/billing-dp-01", 2, None, 0),
            space("data-plane/billing-dp-01", 3, None, 0),
        ],
    );
    assert_eq!(
        inventory
            .report(&bench.host(), &twice.encode().expect("encoded"))
            .expect_err("refused")
            .code(),
        codes::common::INVALID_ARGUMENT
    );
    // A space of another partition, or no Plane, is no report of this Inventory Plane's.
    let mut foreign = report(
        4,
        BOOT,
        1,
        vec![space("data-plane/billing-dp-01", 2, None, 0)],
    );
    foreign.spaces[0].identifier =
        "permguard://acme.com/0198f2aa-0000-7000-8000-000000000099/eu-west-1/platform/data-plane/x"
            .to_owned();
    assert_eq!(
        inventory
            .report(&bench.host(), &foreign.encode().expect("encoded"))
            .expect_err("refused")
            .code(),
        codes::common::INVALID_ARGUMENT
    );
    // Community runs every Plane under `platform`: one under an Account ID is no space a Host runs,
    // and a tenant a space serves is `platform` or an Account ID, never a tenant of before.
    let mut account = report(
        4,
        BOOT,
        1,
        vec![space("data-plane/billing-dp-01", 2, None, 0)],
    );
    account.spaces[0].identifier =
        "permguard://acme.com/global/eu-west-1/1048293746102938/data-plane/billing-dp-01"
            .to_owned();
    match inventory.report(&bench.host(), &account.encode().expect("encoded")) {
        Err(Refusal::Api(error)) => {
            assert_eq!(error.code(), codes::common::INVALID_ARGUMENT);
            assert!(
                error.message().contains("no Plane a Host runs in a space"),
                "{error:?}"
            );
        }
        other => panic!("refused as no Plane a Host runs: {other:?}"),
    }
    for before in [
        "application",
        "administration",
        "0198f2aa-0000-7000-8000-000000000099",
    ] {
        let mut served = report(
            4,
            BOOT,
            1,
            vec![space("data-plane/billing-dp-01", 2, None, 0)],
        );
        served.spaces[0].tenants[0].tenant = before.to_owned();
        assert_eq!(
            inventory
                .report(&bench.host(), &served.encode().expect("encoded"))
                .expect_err("refused")
                .code(),
            codes::common::INVALID_ARGUMENT,
            "{before}"
        );
    }
}

/// Ordered by Host: a higher generation wins, then a higher sequence of one boot, then the last to
/// arrive of two boots of one generation; an older report changes nothing, the same one again
/// neither, and a heartbeat stands only for the report held.
#[test]
fn reports_are_ordered_by_generation_boot_and_sequence_and_taken_once() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let inventory = bench.inventory();
    let host = bench.host();
    let first = billing(5, 10);
    let ack = inventory.report(&host, &first).expect("taken");
    assert_eq!(ack.digest, digest(&first));
    assert_eq!(ack.sequence, 5);
    // The same report again changes nothing.
    assert_eq!(
        inventory.report(&host, &first).expect("again").digest,
        ack.digest
    );
    // An older sequence of the boot, or an older generation, is ignored.
    let older = billing(4, 99);
    assert_eq!(
        inventory.report(&host, &older).expect("ignored").digest,
        ack.digest
    );
    let lower = report(3, [0xb2; 16], 50, vec![]).encode().expect("encoded");
    assert_eq!(
        inventory.report(&host, &lower).expect("ignored").digest,
        ack.digest
    );
    // Another report under the sequence already taken is refused.
    assert_eq!(
        inventory
            .report(&host, &billing(5, 11))
            .expect_err("refused")
            .code(),
        codes::common::INVALID_ARGUMENT
    );
    // A heartbeat stands for the report held.
    let heartbeat = |sequence: u64, digest: [u8; 32]| {
        Heartbeat {
            host_id: HOST_ID,
            boot_id: BOOT,
            generation: Generation::Claim(4),
            sequence,
            digest,
        }
        .encode()
        .expect("encoded")
    };
    let beat = inventory
        .heartbeat(&host, &heartbeat(6, digest(&first)))
        .expect("taken");
    assert_eq!((beat.sequence, beat.digest), (6, digest(&first)));
    assert_eq!(
        inventory
            .heartbeat(&host, &heartbeat(7, [0; 32]))
            .expect_err("refused")
            .code(),
        codes::common::NOT_FOUND,
        "a heartbeat for another report: the report is sent whole"
    );
    // Another boot of the same generation: the last to arrive.
    let reboot = report(4, [0xb2; 16], 1, vec![]).encode().expect("encoded");
    assert_eq!(
        inventory.report(&host, &reboot).expect("taken").digest,
        digest(&reboot)
    );
    // A higher generation wins over any sequence.
    let next = report(5, [0xb3; 16], 1, vec![]).encode().expect("encoded");
    inventory.report(&host, &next).expect("taken");
    let held = inventory.host(&bench.reader(), HOST).expect("read");
    assert_eq!(held.report.claim_generation, Some(5));
    let kept = bench.hosts.get(HOST_ID).expect("read").expect("kept");
    assert_eq!(
        kept.history.len(),
        3,
        "each report taken, never an ignored one"
    );
}

/// The last value of each gauge, by its name and its one label's value.
#[derive(Debug, Default)]
struct Gauges(std::sync::Mutex<std::collections::HashMap<(&'static str, String), f64>>);

impl Gauges {
    fn get(&self, metric: &str, label: &str) -> Option<f64> {
        self.0
            .lock()
            .expect("the gauges")
            .iter()
            .find(|((name, value), _)| *name == metric && value == label)
            .map(|(_, reading)| *reading)
    }
}

impl permguard_core::Recorder for Gauges {
    fn record(
        &self,
        metric: &permguard_core::Metric,
        labels: &[permguard_core::Label<'_>],
        value: f64,
    ) {
        let label = labels
            .first()
            .map(|(_, value)| (*value).to_owned())
            .unwrap_or_default();
        self.0
            .lock()
            .expect("the gauges")
            .insert((metric.name(), label), value);
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

/// Each Host's endpoints, its last contact and its state: `live`, `stale` after three intervals
/// without a contact, `dead` after `inventory.host_dead_after`, live again at the next contact.
#[test]
fn a_hosts_endpoints_last_contact_and_liveness_are_kept() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let now = permguard_core::time::unix_now();
    let host = bench.host();
    bench
        .at(1_000, now)
        .report(&host, &billing(1, 10))
        .expect("taken");
    let read = |at: u64| bench.at(at, now).host(&bench.reader(), HOST).expect("read");
    let held = read(1_000);
    assert_eq!(held.state, State::Live);
    assert_eq!(
        held.report.peer.as_deref(),
        Some("https://h-01a26437.acme.internal:5445")
    );
    assert_eq!(
        held.report.spaces[1].endpoint.as_deref(),
        Some("https://2.acme.internal:7443")
    );
    assert_eq!(held.last_contact, permguard_core::time::to_rfc3339(1_000));
    assert_eq!(read(1_180).state, State::Live);
    assert_eq!(read(1_181).state, State::Stale);
    assert_eq!(read(1_901).state, State::Dead);
    // Measured as read: the one Host live, then stale, then dead.
    let measured = |at: u64| {
        let gauges = Arc::new(Gauges::default());
        bench
            .at(at, now)
            .measure(&permguard_core::Metrics::new(
                Arc::clone(&gauges) as Arc<dyn permguard_core::Recorder>
            ))
            .expect("measured");
        ["live", "stale", "dead"].map(|state| gauges.get(crate::inventory::HOSTS.name(), state))
    };
    assert_eq!(measured(1_180), [Some(1.0), Some(0.0), Some(0.0)]);
    assert_eq!(measured(1_181), [Some(0.0), Some(1.0), Some(0.0)]);
    assert_eq!(measured(1_901), [Some(0.0), Some(0.0), Some(1.0)]);
    let beat = Heartbeat {
        host_id: HOST_ID,
        boot_id: BOOT,
        generation: Generation::Claim(4),
        sequence: 2,
        digest: digest(&billing(1, 10)),
    };
    bench
        .at(2_000, now)
        .heartbeat(&host, &beat.encode().expect("encoded"))
        .expect("taken");
    assert_eq!(
        read(2_000).state,
        State::Live,
        "live again at its next contact"
    );
    assert_eq!(
        bench
            .inventory()
            .host(&bench.reader(), "01A26437-4AF8-7CDF-A862-9EF8D58F9ABF")
            .expect_err("refused")
            .code(),
        codes::common::INVALID_ARGUMENT
    );
}

/// A Host kept under a name that is no `host_id` is one Host out of the views and the metrics, never
/// all of them: the others are read and measured, and what is under that name stays.
#[test]
fn a_name_that_is_no_host_id_hides_no_other_host() {
    let mut bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let data = scratch("misnamed");
    bench.hosts = Arc::new(FileHosts::new(&data).expect("the Hosts"));
    let inventory = bench.inventory();
    inventory
        .report(&bench.host(), &billing(1, 10))
        .expect("taken");
    let reader = bench.reader();
    let partition = inventory.partition(&reader, None).expect("read");
    let tenant = inventory.tenant(&reader, "").expect("read");
    assert!(!tenant.spaces.is_empty());

    let stray = data
        .path()
        .join(crate::hosts::files::DIRECTORY)
        .join("a-host");
    std::fs::create_dir(&stray).expect("made");
    assert_eq!(
        bench.hosts.all().expect("read").misnamed(),
        ["hosts/a-host"]
    );
    assert_eq!(inventory.partition(&reader, None).expect("read"), partition);
    assert_eq!(inventory.tenant(&reader, "").expect("read"), tenant);
    let gauges = Arc::new(Gauges::default());
    inventory
        .measure(&permguard_core::Metrics::new(
            Arc::clone(&gauges) as Arc<dyn permguard_core::Recorder>
        ))
        .expect("measured");
    assert_eq!(
        gauges.get(crate::inventory::HOSTS.name(), "live"),
        Some(1.0)
    );
    assert!(stray.exists(), "left as it is");
}

/// The partition by region and cluster, read from the memberships each space reports; an
/// identifier whose spaces report two Control Planes is flagged `cluster_split`; a tenant's
/// usage is the differences of its counters between reports, summed across boots.
#[test]
fn the_partition_shows_each_cluster_and_flags_a_split_and_sums_usage() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let inventory = bench.inventory();
    let host = bench.host();
    inventory.report(&host, &billing(1, 10)).expect("taken");
    inventory.report(&host, &billing(2, 25)).expect("taken");
    // A new boot counts from zero again: its counters are whole.
    let mut reboot = report(
        4,
        [0xb2; 16],
        1,
        vec![
            space("control-plane/billing", 1, None, 0),
            space(
                "data-plane/billing-dp-01",
                2,
                Some("control-plane/billing"),
                5,
            ),
            space("inventory-plane/default", 4, None, 0),
        ],
    );
    // A shared Plane serves the whole partition, never a tenant.
    reboot.spaces[2].tenants.clear();
    inventory
        .report(&host, &reboot.encode().expect("encoded"))
        .expect("taken");
    // Another Host runs a replica of the same Data Plane, following another Control Plane.
    let mut elsewhere = report(
        1,
        BOOT,
        1,
        vec![space(
            "data-plane/billing-dp-01",
            3,
            Some("control-plane/payments"),
            0,
        )],
    );
    elsewhere.host = format!("{PARTITION}/host/{OTHER}");
    elsewhere.host_id = OTHER_ID;
    inventory
        .report(&bench.host_of(OTHER), &elsewhere.encode().expect("encoded"))
        .expect("taken");
    let reader = bench.reader();
    let tenant = inventory.tenant(&reader, "platform").expect("read");
    let dp = tenant
        .spaces
        .iter()
        .find(|space| {
            space.plane_id == permguard_core::identifier::Uuid::from_bytes([2; 16]).to_string()
        })
        .expect("the Data Plane");
    assert_eq!(
        dp.usage.decisions, 30,
        "10, then 15 more, then 5 of the new boot"
    );
    assert_eq!(
        dp.usage.bytes, 1024,
        "what its tenant holds there, as last reported"
    );
    assert_eq!(tenant.total.decisions, 30);
    assert_eq!(tenant.spaces.len(), 3);
    assert_eq!(dp.zones, vec![ZONE]);
    // `platform` when the read names no tenant; an Account ID no space serves, nothing; a tenant
    // of before, refused before anything is read.
    assert_eq!(inventory.tenant(&reader, "").expect("read"), tenant);
    let account = inventory.tenant(&reader, "1048293746102938").expect("read");
    assert_eq!(account.tenant, "1048293746102938");
    assert!(account.spaces.is_empty());
    for before in [
        "application",
        "administration",
        "0198f2aa-0000-7000-8000-000000000099",
    ] {
        assert_eq!(
            inventory
                .tenant(&reader, before)
                .expect_err("refused")
                .code(),
            codes::common::INVALID_ARGUMENT,
            "{before}"
        );
    }

    let partition = inventory.partition(&reader, None).expect("read");
    assert_eq!(partition.partition, "global");
    let region = &partition.regions[0];
    assert_eq!(region.region, "eu-west-1");
    assert_eq!(
        region.shared[0].identifier.as_str(),
        format!("{PARTITION}/inventory-plane/default"),
        "a shared Plane under its region, never under a tenant"
    );
    let billing = region
        .clusters
        .iter()
        .find(|cluster| {
            cluster.control_plane.as_ref().map(PermguardId::as_str)
                == Some(format!("{PARTITION}/control-plane/billing").as_str())
        })
        .expect("the cluster of billing");
    assert_eq!(billing.spaces.len(), 2);
    assert_eq!(
        partition.splits,
        vec![crate::views::ClusterSplit {
            identifier: id("data-plane/billing-dp-01"),
            control_planes: vec![id("control-plane/billing"), id("control-plane/payments"),],
        }]
    );
    assert!(
        inventory
            .partition(&reader, Some("us-east-1"))
            .expect("read")
            .regions
            .is_empty()
    );
    // Only administrators read it: a token without `inventory.read` reads nothing.
    assert!(inventory.partition(&host, None).is_err());
}

/// ARCH-007: nothing reads the Inventory's usage to allow or refuse: a report is taken, ordered
/// and acknowledged the same whatever usage it carries.
#[test]
fn arch_007_no_usage_allows_or_refuses_a_report() {
    for decisions in [0, i64::MAX.unsigned_abs()] {
        let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
        let ack = bench
            .inventory()
            .report(&bench.host(), &billing(1, decisions))
            .expect("taken whatever its usage");
        assert_eq!(ack.sequence, 1);
    }
}

/// ARCH-007: no crate reads the Inventory to allow or refuse: the Inventory Plane is depended on
/// only by what serves it, the composition roots that run it, the backend that stores it and the
/// command line, which migrates and restores that backend. A
/// test's own dependency, a store a test writes, is on no path that decides.
#[test]
fn arch_007_no_crate_but_its_server_and_composition_reads_the_inventory() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crates directory");
    let allowed = [
        "permguard-inventory-plane",
        "permguard-inventory-plane-server",
        "permguard-all-in-one",
        "permguard-embedded",
        "permguard-inventory-plane-postgres-s3",
        "permguard-cli",
    ];
    let mut readers = Vec::new();
    for entry in std::fs::read_dir(crates).expect("the crates directory reads") {
        let path = entry.expect("an entry").path();
        let Ok(manifest) = std::fs::read_to_string(path.join("Cargo.toml")) else {
            continue;
        };
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned();
        let mut in_tests = false;
        let depends = manifest.lines().any(|line| {
            let line = line.trim_start();
            if line.starts_with('[') {
                in_tests = line.contains("dev-dependencies");
            }
            !in_tests
                && (line.starts_with("permguard-inventory-plane ")
                    || line.starts_with("permguard-inventory-plane=")
                    || line.starts_with("permguard-inventory-plane.")
                    || line.starts_with("permguard-inventory-plane-postgres-s3")
                    || line.starts_with("permguard-inventory-plane-server"))
        });
        if depends && !allowed.contains(&name.as_str()) {
            readers.push(name);
        }
    }
    assert!(
        readers.is_empty(),
        "these crates depend on the Inventory Plane, which no decision may read: {readers:?}"
    );
}

/// SEC-047 and SEC-019 (Inventory Plane, Bound; Key registration): a report is bound to the Host
/// enrolled at this Inventory Plane by the Host itself, with its own token, not only to the
/// token's `sub`: before its enrollment it is refused, once enrolled it is taken, and once the Host
/// is revoked here it is refused again (Revocation, Host compromised).
#[test]
fn sec_047_a_report_is_bound_to_the_host_enrolled_here_not_only_to_its_tokens_sub() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let host = TestHost::new(scratch("enrolling").path().to_path_buf());
    let host_id = host.identity.host_id().hyphenated();
    let actor = bench.host_of(&host_id);
    let sent = Report {
        host: host.host_identifier().to_string(),
        host_id: host.identity.host_id(),
        ..report(
            4,
            BOOT,
            1,
            vec![space("data-plane/billing-dp-01", 2, None, 1)],
        )
    }
    .encode()
    .expect("encoded");
    let inventory = bench.inventory();

    let refused = inventory
        .report(&actor, &sent)
        .expect_err("a Host not enrolled here is refused");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);

    let challenge = inventory.challenge(&actor).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, permguard_core::time::unix_now())
        .expect("signed");
    inventory
        .enroll(&bench.host(), enrollment.bytes())
        .expect_err("a Host enrolls itself, with its own token, not another's");
    inventory
        .enroll(&actor, enrollment.bytes())
        .expect("the Host enrolls itself");
    inventory
        .enroll(&actor, enrollment.bytes())
        .expect_err("its challenge is single use");
    inventory
        .report(&actor, &sent)
        .expect("taken once enrolled");

    inventory
        .registrar()
        .revoke_host(
            &permguard_core::authz::Principal::Offline,
            &host.identity.host_id(),
            permguard_core::time::unix_now(),
        )
        .expect("revoked here");
    let refused = inventory
        .report(&actor, &sent)
        .expect_err("a revoked Host's report is refused");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);
    let challenge = inventory.challenge(&actor).expect("a challenge");
    let again = Enrollment::sign(&host.identity, &challenge, permguard_core::time::unix_now())
        .expect("signed");
    let refused = inventory
        .enroll(&actor, again.bytes())
        .expect_err("a revoked Host enrolls no more");
    assert_eq!(refused.code(), codes::common::FORBIDDEN);
}

/// A Host enrolled at `inventory` with its own token, `host`'s, and the report it sends.
fn enrolled_host(inventory: &Inventory, bench: &Bench, host: &TestHost) -> (Actor, Vec<u8>) {
    let actor = bench.host_of(&host.identity.host_id().hyphenated());
    let challenge = inventory.challenge(&actor).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, permguard_core::time::unix_now())
        .expect("signed");
    inventory
        .enroll(&actor, enrollment.bytes())
        .expect("the Host enrolls itself");
    let sent = Report {
        host: host.host_identifier().to_string(),
        host_id: host.identity.host_id(),
        ..report(
            4,
            BOOT,
            1,
            vec![space("data-plane/billing-dp-01", 2, None, 1)],
        )
    }
    .encode()
    .expect("encoded");
    (actor, sent)
}

/// SEC-003 at the Inventory Plane (Revocation, Host compromised: "Control, Audit and Inventory
/// Planes suspend every membership of that `host_id` and refuse every enrollment of it"): once the
/// Authority Plane's revocations name a Host enrolled here, it is revoked here, once, and its
/// reports, heartbeats and enrollments are refused; a Host of another partition, or never
/// enrolled here, changes nothing.
#[test]
fn sec_003_the_inventory_plane_learns_a_revoked_host_and_refuses_its_reports_and_enrollments() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let host = TestHost::new(scratch("revoked").path().to_path_buf());
    let inventory = bench.inventory();
    let (actor, sent) = enrolled_host(&inventory, &bench, &host);
    let ack = inventory.report(&actor, &sent).expect("taken");
    let revoked = Revoked {
        hosts: vec![
            PermguardId::parse(&format!(
                "permguard://elsewhere.com/global/eu-west-1/platform/host/{}",
                host.identity.host_id().hyphenated()
            ))
            .expect("parses"),
            id(&format!("host/{OTHER}")),
            host.host_identifier(),
        ],
        keys: Vec::new(),
    };
    assert_eq!(
        inventory
            .learn(&revoked, &initiator())
            .expect("learnt")
            .hosts,
        2,
        "the Hosts enrolled here, of this partition"
    );
    assert_eq!(
        inventory
            .learn(&revoked, &initiator())
            .expect("again")
            .hosts,
        0
    );
    assert_eq!(
        inventory.report(&actor, &sent).expect_err("refused").code(),
        codes::common::FORBIDDEN
    );
    let heartbeat = Heartbeat {
        host_id: host.identity.host_id(),
        boot_id: BOOT,
        generation: Generation::Claim(4),
        sequence: 2,
        digest: ack.digest,
    }
    .encode()
    .expect("encoded");
    assert_eq!(
        inventory
            .heartbeat(&actor, &heartbeat)
            .expect_err("refused")
            .code(),
        codes::common::FORBIDDEN
    );
    let challenge = inventory.challenge(&actor).expect("a challenge");
    let again = Enrollment::sign(&host.identity, &challenge, permguard_core::time::unix_now())
        .expect("signed");
    assert_eq!(
        inventory
            .enroll(&actor, again.bytes())
            .expect_err("refused")
            .code(),
        codes::common::FORBIDDEN
    );
}

/// SEC-003 and SEC-008 at the Inventory Plane (`revocation.max_staleness`; D-WP84-1): one that
/// has not read the Authority Plane's revocations since it started, or not within
/// `revocation.max_staleness` of its last read, is degraded and takes no report and no enrollment,
/// `unavailable`, retryably; once they are read, it takes them.
#[test]
fn sec_003_an_inventory_plane_past_max_staleness_without_the_revocations_takes_no_report() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let host = TestHost::new(scratch("degraded").path().to_path_buf());
    let now = permguard_core::time::unix_now();
    let clock = Arc::new(permguard_host::time::ManualClock::at(
        i64::try_from(now).expect("now"),
    ));
    let unread = bench.of(
        Arc::new(TimeGuard::new(
            clock.clone(),
            Arc::new(permguard_host::time::ManualMonotonic::default()),
            Duration::from_secs(30),
        )),
        Arc::new(TimeGuard::fixed(now)),
        registrar_on(&bench.coordinator, SPACE),
    );
    assert!(
        unread.degraded(),
        "its start is no read: a revocation made while it was stopped is not known yet"
    );
    assert_eq!(
        unread
            .report(&bench.host(), &billing(1, 10))
            .expect_err("refused")
            .code(),
        codes::common::UNAVAILABLE
    );
    let actor = bench.host_of(&host.identity.host_id().hyphenated());
    let challenge = unread.challenge(&actor).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, now).expect("signed");
    assert_eq!(
        unread
            .enroll(&actor, enrollment.bytes())
            .expect_err("refused")
            .code(),
        codes::common::UNAVAILABLE
    );
    assert!(held(&bench).is_empty(), "nothing kept");
    unread
        .learn(&Revoked::default(), &initiator())
        .expect("read");
    assert!(!unread.degraded());
    unread
        .report(&bench.host(), &billing(1, 10))
        .expect("taken once read");
    clock.jump(301);
    assert!(unread.degraded(), "past revocation.max_staleness");
    assert_eq!(
        unread
            .report(&bench.host(), &billing(2, 20))
            .expect_err("refused")
            .code(),
        codes::common::UNAVAILABLE
    );
}

/// Security (the Inventory Plane answers whether it is named only to a caller it authorized): a
/// caller without `inventory.read` is refused before the Plane says anything of its standing.
#[test]
fn the_inventory_plane_authorizes_before_it_answers_whether_it_is_named() {
    let bench = Bench::new("inventory-plane/elsewhere", "inventory-plane/default");
    let inventory = bench.inventory();
    assert_eq!(inventory.standing(), Standing::Unnamed);
    let host = bench.host();
    assert_eq!(
        inventory
            .partition(&host, None)
            .expect_err("refused")
            .code(),
        codes::common::FORBIDDEN
    );
    assert_eq!(
        inventory.host(&host, HOST).expect_err("refused").code(),
        codes::common::FORBIDDEN
    );
    assert_eq!(
        inventory
            .tenant(&host, "platform")
            .expect_err("refused")
            .code(),
        codes::common::FORBIDDEN
    );
    assert_eq!(
        inventory
            .partition(&bench.reader(), None)
            .expect_err("not named")
            .code(),
        codes::iam::INFRASTRUCTURE_MISMATCH
    );
}

/// Inventory Plane, Storage ("as the Audit Plane does": backup, restore and holds as for the other
/// Planes): a report holds with the Host's backup barrier as a mutation does: refused retryably
/// while it holds, nothing written, taken once it is lowered.
#[test]
fn the_inventory_planes_reports_hold_with_the_backup_barrier() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let now = permguard_core::time::unix_now();
    let (registrar, barrier) = coordinator_on(&bench.coordinator, SPACE);
    let inventory = bench.of(
        Arc::new(TimeGuard::fixed(now)),
        Arc::new(TimeGuard::fixed(now)),
        registrar,
    );
    inventory
        .learn(&Revoked::default(), &initiator())
        .expect("read");
    barrier
        .quiesce(
            std::time::Instant::now() + Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .expect("the barrier");
    assert_eq!(
        inventory
            .report(&bench.host(), &billing(1, 10))
            .expect_err("refused")
            .code(),
        codes::common::UNAVAILABLE
    );
    assert!(held(&bench).is_empty(), "nothing written");
    barrier.release();
    inventory
        .report(&bench.host(), &billing(1, 10))
        .expect("taken once lowered");
}

/// A projection that, once armed, moves a clock an hour on when the coordinator records a
/// change's intent: between an enrollment's acceptance and its commit.
#[derive(Default)]
struct Late(std::sync::Mutex<Option<Arc<permguard_host::time::ManualClock>>>);

impl permguard_host::operations::mutation::Projection for Late {
    fn registry(&self) -> &[permguard_host::audit::ActionSchema] {
        permguard_host::audit::REGISTRY
    }

    fn project(&self, _event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
        if let Some(clock) = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            clock.jump(3_600);
        }
        Ok(())
    }
}

/// SEC-047 (Changing the Audit Plane: "an Audit or Inventory Plane checks each … registration
/// against the token of its own call … and again in the transaction that commits the write"): an
/// enrollment whose token runs out between its acceptance and its commit is refused in the commit,
/// and the Host is not enrolled.
#[test]
fn sec_047_no_enrollment_commits_past_the_expiry_of_its_token() {
    let bench = Bench::new("inventory-plane/default", "inventory-plane/default");
    let host = TestHost::new(scratch("late").path().to_path_buf());
    let now = permguard_core::time::unix_now();
    let clock = Arc::new(permguard_host::time::ManualClock::at(
        i64::try_from(now).expect("now"),
    ));
    let standing = Arc::new(TimeGuard::new(
        clock.clone(),
        Arc::new(permguard_host::time::ManualMonotonic::default()),
        Duration::from_secs(30),
    ));
    let late = Arc::new(Late::default());
    let coordinator = scratch("late-coordinator").path().to_path_buf();
    let (registrar, _) = coordinator_with(
        &coordinator,
        SPACE,
        Arc::clone(&late) as Arc<dyn permguard_host::operations::mutation::Projection>,
    );
    let inventory = bench.of(Arc::new(TimeGuard::fixed(now)), standing, registrar);
    inventory
        .learn(&Revoked::default(), &initiator())
        .expect("read");
    let actor = bench.host_of(&host.identity.host_id().hyphenated());
    let challenge = inventory.challenge(&actor).expect("a challenge");
    let enrollment = Enrollment::sign(&host.identity, &challenge, now).expect("signed");
    *late
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(clock);
    assert_eq!(
        inventory
            .enroll(&actor, enrollment.bytes())
            .expect_err("refused in the commit")
            .code(),
        codes::common::UNAUTHENTICATED
    );
    assert!(
        inventory
            .registrar()
            .registry()
            .expect("read")
            .hosts
            .is_empty(),
        "not enrolled"
    );
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): the Inventory Plane's security
/// tests again with its Hosts on `postgresql-s3`, each a schema of its own, unchanged.
mod sec_042_on_postgresql {
    #[test]
    fn sec_047_an_inventory_plane_the_record_does_not_name_serves_nothing_on_postgresql() {
        super::on_postgresql(
            "sec_047_an_inventory_plane_the_record_does_not_name_serves_nothing_on_postgresql",
            super::sec_047_an_inventory_plane_the_record_does_not_name_serves_nothing,
        );
    }

    #[test]
    fn sec_047_an_inventory_plane_in_history_serves_reads_only_on_postgresql() {
        super::on_postgresql(
            "sec_047_an_inventory_plane_in_history_serves_reads_only_on_postgresql",
            super::sec_047_an_inventory_plane_in_history_serves_reads_only,
        );
    }

    #[test]
    fn sec_047_a_report_is_checked_against_its_token_at_commit_on_postgresql() {
        super::on_postgresql(
            "sec_047_a_report_is_checked_against_its_token_at_commit_on_postgresql",
            super::sec_047_a_report_is_checked_against_its_token_at_commit,
        );
    }

    #[test]
    fn sec_047_a_report_is_the_hosts_its_token_names_on_postgresql() {
        super::on_postgresql(
            "sec_047_a_report_is_the_hosts_its_token_names_on_postgresql",
            super::sec_047_a_report_is_the_hosts_its_token_names,
        );
    }

    #[test]
    fn sec_047_a_report_is_bound_to_the_host_enrolled_here_not_only_to_its_tokens_sub_on_postgresql()
     {
        super::on_postgresql(
            "sec_047_a_report_is_bound_to_the_host_enrolled_here_not_only_to_its_tokens_sub_on_postgresql",
            super::sec_047_a_report_is_bound_to_the_host_enrolled_here_not_only_to_its_tokens_sub,
        );
    }

    #[test]
    fn sec_003_the_inventory_plane_learns_a_revoked_host_and_refuses_its_reports_and_enrollments_on_postgresql()
     {
        super::on_postgresql("sec_003_the_inventory_plane_learns_a_revoked_host_and_refuses_its_reports_and_enrollments_on_postgresql", super::sec_003_the_inventory_plane_learns_a_revoked_host_and_refuses_its_reports_and_enrollments);
    }

    #[test]
    fn sec_003_an_inventory_plane_past_max_staleness_without_the_revocations_takes_no_report_on_postgresql()
     {
        super::on_postgresql("sec_003_an_inventory_plane_past_max_staleness_without_the_revocations_takes_no_report_on_postgresql", super::sec_003_an_inventory_plane_past_max_staleness_without_the_revocations_takes_no_report);
    }

    #[test]
    fn sec_047_no_enrollment_commits_past_the_expiry_of_its_token_on_postgresql() {
        super::on_postgresql(
            "sec_047_no_enrollment_commits_past_the_expiry_of_its_token_on_postgresql",
            super::sec_047_no_enrollment_commits_past_the_expiry_of_its_token,
        );
    }
}
