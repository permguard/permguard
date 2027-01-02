// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The import of one volume into PostgreSQL and S3 (iteration 03, WP-28.1): every store written
//! on files, imported by `permguard_host_postgres_s3::import::volume`, and read back through the
//! stores the backend composes a process with, under the names it keeps them under.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use permguard_authority_plane::tokens::files::FileTokens;
use permguard_authority_plane::tokens::{TokenDraft, TokenStore as _};
use permguard_cli::backend::OWNERS;
use permguard_control_plane::catalog::Catalog as _;
use permguard_control_plane::decisions::cursorkey::CursorRoots as _;
use permguard_control_plane::decisions::cursorkey::files::FileCursorRoots;
use permguard_control_plane::store::{FileLedgers, LedgerStore as _};
use permguard_core::Config;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_core::catalog::Selector as Named;
use permguard_core::identifier::HostId;
use permguard_host::audit::record::{AuditRecord, genesis};
use permguard_host::audit::ship::{
    Acked, Shipped, ShippedState, ShippedStore as _, Shipper, VolumeShipped,
};
use permguard_host::audit::store::{FileTrails, Trails as _};
use permguard_host::audit::{Class, HOST, trail};
use permguard_host::identity::files::FileIdentity;
use permguard_host::identity::store::IdentityStore as _;
use permguard_host::keys::ring::files::FileRing;
use permguard_host::keys::ring::store::RingStore as _;
use permguard_host::keys::slots::files::FileSlots;
use permguard_host::keys::slots::{Kind, SlotStore};
use permguard_host::membership::files::FileMembers;
use permguard_host::membership::store::{MemberStore as _, SharedMembers};
use permguard_host::registration::host::{AtCoordinator, Registered, RegisteredStore as _};
use permguard_host::registration::registrar::{RegistrationStore as _, Registry};
use permguard_host::registration::store::{
    SharedRegistrations, VolumeRegistered, VolumeRegistrations,
};
use permguard_host::time::ClockMark as _;
use permguard_host_core::rings::HOST_OPERATIONS;
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::volume::Volume;
use permguard_host_postgres::testing::{Cases, server};
use permguard_host_postgres_s3::Connected;
use permguard_host_postgres_s3::import::{self, Import};
use permguard_objects::cbor::{self, Value};
use permguard_objects::digest::Digest;
use permguard_objects::object::Blob;
use permguard_s3::testing::scratch;
use permguard_stream::engine::consumer::export;
use permguard_stream::engine::consumer::store::{FileRuns, Runs as _};

/// 2026-11-20T12:00:00Z.
const NOW: u64 = 1_795_176_000;
/// What a slot holds of a sealed key: a CBOR map, never a DER `SEQUENCE`.
const SEALED: &[u8] = &[0xa8, 0x01, 0x02, 0x03];

/// A volume of its own below the temporary directory, claimed, and its root.
fn claimed(name: &str) -> (std::path::PathBuf, Volume) {
    let root = std::env::temp_dir().join(format!(
        "permguard-import-volume-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    (root, volume)
}

/// The server's configuration on the backend, its working directory the volume.
fn config(root: &std::path::Path) -> Config {
    Config::from_layers(
        permguard_core::config::BuildSettings::new("0.0.0-test", "2022", "test"),
        Vec::<&str>::new(),
        permguard_core::config::Layers {
            command_line: vec![(
                permguard_core::config::SETTING_WORKING_DIR.to_owned(),
                root.display().to_string(),
            )],
            ..Default::default()
        },
    )
    .expect("the configuration builds")
}

fn item(text: &str, n: i64) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        Value::Int(n),
        Value::Text(text.to_owned()),
    ]))
    .expect("an item encodes")
}

fn record(at: u64) -> AuditRecord {
    AuditRecord {
        trail: format!("security:{HOST}"),
        seq: 0,
        operation_id: None,
        phase: None,
        host_id: HostId::from_bytes([1; 16]),
        boot_id: [2; 16],
        plane_id: None,
        component: "host".to_owned(),
        action: "server.start".to_owned(),
        principal: "system:test".to_owned(),
        issuer: None,
        resource: HOST.to_owned(),
        target: Some("the import".to_owned()),
        outcome: "ok".to_owned(),
        facts: BTreeMap::new(),
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
        at,
        monotonic_offset: 0,
        previous: genesis(),
        audit_plane: None,
        key: None,
    }
}

/// The identity's records and a sealed key in its slot.
fn identity(volume: &Volume) -> FileIdentity {
    let identity = FileIdentity::open(volume).expect("opens");
    identity.publish_init(b"init").expect("kept");
    identity.replace_document(b"document").expect("kept");
    identity
        .append_succession(&item("succession", 1))
        .expect("kept");
    identity.publish_public(1, b"key 1").expect("kept");
    identity.record_start(b"the start").expect("kept");
    let (_, keys) = permguard_host::identity::files::directories(volume).expect("a directory");
    FileSlots::new(keys)
        .fill(Kind::Key, "1", SEALED)
        .expect("kept");
    identity
}

/// Every store a Control Plane or an Authority Plane keeps, written on files, imported, and read
/// back through the stores the backend composes a process with.
#[test]
fn a_volume_is_imported_whole_and_read_as_a_process_reads_it_on_postgresql_and_s3() {
    let test = "a_volume_is_imported_whole_and_read_as_a_process_reads_it_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let (root, volume) = claimed("whole");
    let config = config(&root);

    let identity = identity(&volume);
    let ring_dir =
        permguard_host::keys::ring::files::directory(&volume, HOST_OPERATIONS).expect("a ring");
    let ring =
        FileRing::open(Dir::open(ring_dir.path()).expect("opens"), HOST_OPERATIONS).expect("opens");
    ring.append(1, &item("entry", 1)).expect("kept");
    ring.replace_view(b"view").expect("kept");
    ring.publish_public("thumbprint", b"jwk").expect("kept");
    let private = FileSlots::new(
        ring_dir
            .subdir(permguard_host::keys::ring::files::PRIVATE, true)
            .expect("a directory"),
    );
    private.fill(Kind::Key, "thumbprint", SEALED).expect("kept");
    private
        .fill(Kind::Reference, "named", b"a KMS key's name")
        .expect("kept");

    let mark = i64::try_from(NOW).expect("a mark");
    permguard_host::time::files::FileClockMark::open(&volume)
        .expect("opens")
        .raise(mark)
        .expect("raised");
    {
        let (trails, _) = FileTrails::open(&volume, "2026-11-20.cborseq").expect("opens");
        for n in 0..3 {
            trails
                .hold(Class::Security, HOST, None, &mut |trail| {
                    trail.append(record(NOW + n)).expect("appended");
                    true
                })
                .expect("held");
        }
    }

    // The Control Plane's and the Authority Plane's spaces, in the Host's registry.
    let control = permguard_core::identifier::PermguardId::parse(
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
    )
    .expect("an identifier");
    let identifier = permguard_core::identifier::PermguardId::parse(
        "permguard://acme.com/global/eu-west-1/platform/authority-plane",
    )
    .expect("an identifier");
    let opened = permguard_host::spaces::open(
        &permguard_host::spaces::VolumeSpaces::new(&volume),
        &[control.clone(), identifier.clone()],
        1_797_096_425_000,
    )
    .expect("the spaces open");
    // The Control Plane's side of its memberships, in its space.
    let billing = opened.spaces.of(&control).expect("its space").plane_id();
    let members = FileMembers::open(&volume, billing).expect("opens");
    members.append(1, &item("entry", 1)).expect("kept");
    members.replace_summary(b"summary").expect("kept");
    let zones =
        permguard_host::spaces::state_dir(&root, opened.spaces.of(&control).expect("its space"))
            .expect("a directory")
            .path()
            .to_path_buf();
    let catalog = permguard_control_plane::catalog::files::FileCatalog::new(&zones);
    let zone = catalog
        .create_zone("payments", permguard_core::identifier::Tenant::Platform)
        .expect("created");
    let ledger = catalog
        .create_ledger(
            permguard_core::identifier::Tenant::Platform,
            &Named::Id(zone.id),
            "orders",
        )
        .expect("created");
    let files = FileLedgers::new(&zones).file(
        permguard_core::identifier::Tenant::Platform,
        zone.id,
        ledger.id,
    );
    let digest = files
        .put_object(
            &Blob {
                media_type: permguard_core::domains::media::POLICY_CEDAR.to_owned(),
                data: b"permit(principal, action, resource);".to_vec(),
            }
            .encode()
            .expect("a blob"),
        )
        .expect("landed")
        .0;
    let refs =
        permguard_control_plane::store::testing::offline_ref_mutations(&std::env::temp_dir().join(
            format!("permguard-import-volume-refs-{}", std::process::id()),
        ))
        .expect("the engine opens");
    permguard_control_plane::store::testing::operation(&refs, &mut |applying| {
        files
            .update_ref(applying, "main", None, &digest)
            .expect("created");
    });
    let decisions = FileCursorRoots::new(permguard_control_plane::plane::cursor_directory(
        &zones,
        permguard_control_plane::plane::DECISIONS_API,
    ))
    .roots()
    .expect("minted");

    // The Authority Plane's state, in its space of the Host's registry, laid out as its
    // first start does.
    permguard_host_core::storage::layout::Layout::open(
        &volume,
        permguard_authority_plane::layout::SUBSYSTEM,
    )
    .and_then(|layout| layout.declare(permguard_authority_plane::layout::VERSION, NOW))
    .expect("laid out");
    let authority =
        permguard_host::spaces::state_dir(&root, opened.spaces.of(&identifier).expect("its space"))
            .expect("a directory");
    let (tokens, _) = FileTokens::open(
        &authority,
        permguard_host_core::storage::journal::Options::default(),
    )
    .expect("opens");
    let seen = permguard_authority_plane::tokens::SeenCertificate {
        source: "platform/acme-ca".to_owned(),
        certificate: "x5t".to_owned(),
        issuer_key: "a1".repeat(32),
        serial: "05".to_owned(),
        key: Some("jkt".to_owned()),
        until: NOW + 90 * 86_400,
    };
    let issued = tokens
        .issue(
            TokenDraft {
                subject: permguard_core::identifier::PermguardId::parse(
                    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing",
                )
                .expect("an identifier"),
                audience: permguard_core::identifier::PermguardId::parse(
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
                )
                .expect("an identifier"),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                }],
                identity_source: None,
                anchor: None,
                certificate: None,
                key: None,
                serial: None,
                source_subject: None,
                expires_at: NOW + 3_600,
                spent: None,
                seen: Some(seen.clone()),
            },
            NOW,
        )
        .expect("issued");

    // The Control Plane's consumer, in its space, a run filed under its tenant.
    let control_space = opened.spaces.of(&control).expect("its space").plane_id();
    let consumer = permguard_host_core::storage::Dir::create_root(
        &root.join(format!("spaces/{control_space}")),
    )
    .and_then(|space| space.subdir(permguard_stream::engine::STREAMS, true))
    .and_then(|plane| plane.subdir("decisions", true))
    .and_then(|stream| stream.subdir("1", true))
    .and_then(|version| version.subdir("consumer", true))
    .expect("a directory");
    let runs = FileRuns::new(consumer, volume.generation(), 64 * 1024);
    let mut held = runs
        .open(
            &format!("tenants/platform/{}", "a1".repeat(32)),
            HostId::from_bytes([0xb2; 16]),
            &"c3".repeat(16),
            true,
        )
        .expect("opened")
        .expect("created");
    held.append(1, &[7; 40]).expect("appended");
    drop(held);
    let mut kept_runs = export(&runs).expect("exported");

    // The registrations, on both sides: the Control Plane's space coordinates Hosts, the Host
    // registered with a coordinator, and the Audit Plane acknowledged a trail.
    let registry = Registry {
        revision: 3,
        ..Registry::default()
    };
    VolumeRegistrations::new(&root, billing)
        .store(0, &registry)
        .expect("kept");
    let registered = Registered {
        coordinators: std::iter::once((
            "permguard://acme.com/global/eu-west-1/platform/platform-plane".to_owned(),
            AtCoordinator {
                enrolled_epoch: Some(1),
                ..AtCoordinator::default()
            },
        ))
        .collect(),
    };
    VolumeRegistered::new(&root)
        .store(&registered)
        .expect("kept");
    let shipped = Shipped(
        std::iter::once((
            (Shipper::Host, "security/host".to_owned()),
            Acked {
                audit_plane: permguard_core::identifier::PermguardId::parse(
                    "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
                )
                .expect("an Audit Plane"),
                through: Some(2),
                seal: None,
            },
        ))
        .collect(),
    );
    VolumeShipped::new(&root).store(&shipped).expect("kept");

    let cases = Cases::with(
        server,
        &OWNERS.iter().map(|owner| owner.schema).collect::<Vec<_>>(),
    );
    let connected = Connected {
        database: cases.next(),
        bucket,
    };
    let imported = import::volume(
        &Import {
            config: &config,
            volume: &volume,
            connected: &connected,
            sealer: &permguard_host_postgres::testing::sealer(),
            actions: &permguard_host::membership::registry(),
        },
        OWNERS,
        OWNERS,
    )
    .expect("imported");
    assert_eq!(imported.deployment, volume.id());
    // The prefix is the imported deployment's (iteration 05, WP-37.4).
    assert_eq!(
        connected
            .bucket
            .get(permguard_host_postgres_s3::DEPLOYMENT_MARKER, 64)
            .expect("answered"),
        Some(permguard_core::encoding::hex(&volume.id()).into_bytes())
    );
    let carried: BTreeMap<_, _> = imported.stores.iter().copied().collect();
    for (store, records) in [
        ("identity", 1),
        ("identity key slots", 1),
        ("key rings", 1),
        ("key ring slots", 2),
        ("memberships", 2),
        ("clock mark", 1),
        ("audit trails", 1),
        ("zones", 1),
        ("ledgers", 1),
        ("ledger objects", 1),
        ("cursor roots", 1),
        ("tokens", 1),
        ("certificates given a token", 1),
        ("stream consumers", 1),
        ("registries", 1),
        ("host registrations", 1),
        ("audit acknowledgements", 1),
    ] {
        assert_eq!(carried.get(store), Some(&records), "{store}");
    }

    // A process on the backend reads what the volume held, under the volume's id.
    let shared = permguard_host_postgres_s3::shared(&connected, OWNERS).expect("composed");
    assert_eq!(shared.home, volume.id());
    assert_eq!(
        shared.identity.init().expect("read"),
        identity.init().expect("read")
    );
    assert!(shared.identity.started().expect("read"));
    assert_eq!(
        shared.identity_slots.read(Kind::Key, "1").expect("read"),
        Some(SEALED.to_vec())
    );
    let stores = shared.rings.stores(HOST_OPERATIONS).expect("opens");
    assert_eq!(
        stores.ring.entries().expect("read"),
        ring.entries().expect("read")
    );
    assert_eq!(
        stores.slots.read(Kind::Key, "thumbprint").expect("read"),
        Some(SEALED.to_vec())
    );
    assert_eq!(
        stores.slots.read(Kind::Reference, "named").expect("read"),
        Some(b"a KMS key's name".to_vec())
    );
    assert_eq!(
        (shared
            .host_handle::<SharedMembers>()
            .expect("the memberships")
            .space)(billing)
        .entries()
        .expect("read"),
        members.entries().expect("read")
    );
    assert_eq!(shared.clock_mark.read().expect("read"), Some(mark));
    // A coordinator served from the backend holds the registrations it held on the volume, and the
    // Host what it registered and what the Audit Plane acknowledged.
    let registrations = shared
        .handle::<SharedRegistrations>()
        .expect("the registrations");
    assert_eq!(
        (registrations.space)(billing)
            .expect("its registry")
            .load()
            .expect("read"),
        registry
    );
    assert_eq!(registrations.host.load().expect("read"), registered);
    assert_eq!(
        shared
            .host_handle::<ShippedState>()
            .expect("the acknowledgements")
            .0
            .load()
            .expect("read"),
        shipped
    );
    let trail = shared
        .trails
        .view(Class::Security, HOST)
        .expect("answered")
        .expect("held");
    assert_eq!(
        trail::state_of(trail.as_ref()).expect("a state").next_seq,
        3
    );
    assert_eq!(
        permguard_control_plane::open::shared_catalog(&shared, control_space)
            .expect("the Control Plane's catalog")
            .list_zones(permguard_core::identifier::Tenant::Platform)
            .expect("listed"),
        catalog
            .list_zones(permguard_core::identifier::Tenant::Platform)
            .expect("listed")
    );
    let zones = (shared
        .handle::<permguard_control_plane::plane::SharedZoneStores>()
        .expect("the zones' stores")
        .0)(control_space);
    let served = zones.ledgers.ledger(
        permguard_core::identifier::Tenant::Platform,
        zone.id,
        ledger.id,
    );
    assert_eq!(
        served.read_ref("main").expect("read"),
        files.read_ref("main").expect("read")
    );
    assert_eq!(
        served.get_object(&digest).expect("read"),
        files.get_object(&digest).expect("read")
    );
    let evidence = shared
        .handle::<permguard_control_plane::plane::SharedEvidence>()
        .expect("the evidence");
    let roots = (evidence.cursor_roots)(
        permguard_host_postgres::testing::sealer(),
        control_space,
        permguard_control_plane::plane::DECISIONS_API,
    )
    .roots()
    .expect("read");
    assert_eq!(roots.issuing, decisions.issuing);
    // The Authority Plane's state, kept under the plane id of its space, as on the volume.
    let authority = shared
        .handle::<permguard_authority_plane::plane::AuthorityStores>()
        .expect("the Authority Plane's stores");
    // The backend is laid out at version 1, its manifest written before any store (SEC-055).
    let manifest = connected
        .bucket
        .get(
            &permguard_authority_plane_postgres_s3::manifest_key(),
            permguard_host_core::storage::layout::MAX_RECORD_BYTES,
        )
        .expect("answered")
        .expect("the manifest");
    let manifest =
        permguard_host_core::storage::layout::LayoutManifest::decode(&manifest).expect("reads");
    assert_eq!(
        (manifest.subsystem.as_str(), manifest.version),
        ("authority", permguard_authority_plane::layout::VERSION)
    );
    let authority = (authority.space)(opened.spaces.of(&identifier).expect("its space").plane_id())
        .expect("its space's stores");
    assert_eq!(
        authority.tokens.token(&issued.jti).expect("read"),
        tokens.token(&issued.jti).expect("read")
    );
    assert_eq!(
        authority
            .tokens
            .certificates(
                &[(seen.issuer_key.clone(), [seen.serial.clone()].into())].into(),
                NOW
            )
            .expect("read"),
        vec![seen],
        "the certificates given a token come with them"
    );
    let kept: (Vec<u8>, String) = connected
        .database
        .write(|unit| {
            let row = unit.query_one(
                "SELECT plane_id, tenant FROM permguard_authority_tokens WHERE jti = $1",
                &[&issued.jti.as_slice()],
            )?;
            Ok((row.get(0), row.get(1)))
        })
        .expect("read");
    assert_eq!(
        kept,
        (
            opened
                .spaces
                .of(&identifier)
                .expect("its space")
                .plane_id()
                .as_bytes()
                .to_vec(),
            "platform".to_owned()
        ),
        "the token is kept under its space and the tenant its sub names"
    );
    let mut read_runs = export(&permguard_stream_postgres_s3::PostgresRuns::new(
        connected.database.clone(),
        connected.bucket.clone(),
        control_space,
        "decisions/1",
    ))
    .expect("read back");
    // A frame's claim is the writer's on files; the database keeps none.
    for runs in [&mut read_runs, &mut kept_runs] {
        for run in &mut runs.runs {
            for frame in &mut run.frames {
                frame.claim = 0;
            }
        }
    }
    assert_eq!(read_runs, kept_runs);

    // What the offline verification reads (X101): the trails laid out as on files, one chain each,
    // and the keys of the ring that signs their checkpoints, read without minting anything.
    let (trails, operations) = permguard_host_postgres_s3::audit(&connected);
    let copy = Dir::create_root(&root.join("copy")).expect("a directory");
    assert_eq!(
        permguard_host::audit::store::export(trails.as_ref(), &copy).expect("copied"),
        1
    );
    let copied = trail::directory(&copy, Class::Security, HOST, false).expect("copied");
    assert!(
        copied.read(trail::META).expect("read").is_some(),
        "the trail's META"
    );
    assert!(
        copied
            .names()
            .expect("listed")
            .iter()
            .any(|name| name.ends_with(".cborseq")),
        "the trail's day"
    );
    assert_eq!(
        operations.entries().expect("read"),
        ring.entries().expect("read")
    );
    // A cursor root rotates once; with none issuing there is nothing to move (X110).
    assert!(
        permguard_control_plane_postgres_s3::rotate_cursor_root(
            &connected,
            permguard_control_plane::plane::DECISIONS_API
        )
        .expect("rotated")
    );
    assert!(
        !permguard_control_plane_postgres_s3::rotate_cursor_root(
            &connected,
            permguard_control_plane::plane::DECISIONS_API
        )
        .expect("answered")
    );
    assert!(
        permguard_control_plane_postgres_s3::rotate_cursor_root(&connected, "ledgers").is_err()
    );
    let _ = std::fs::remove_dir_all(root);
}

/// A key in the clear refuses the import; the database it began on is refused at start, and an
/// import over it does not begin.
#[test]
fn an_import_that_did_not_complete_is_never_served_on_postgresql_and_s3() {
    let test = "an_import_that_did_not_complete_is_never_served_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let (root, volume) = claimed("refused");
    let config = config(&root);
    identity(&volume);
    let ring_dir =
        permguard_host::keys::ring::files::directory(&volume, HOST_OPERATIONS).expect("a ring");
    FileRing::open(Dir::open(ring_dir.path()).expect("opens"), HOST_OPERATIONS)
        .expect("opens")
        .append(1, &item("entry", 1))
        .expect("kept");
    // A PKCS#8 document starts with a DER `SEQUENCE`.
    FileSlots::new(
        ring_dir
            .subdir(permguard_host::keys::ring::files::PRIVATE, true)
            .expect("a directory"),
    )
    .fill(Kind::Key, "plaintext", &[0x30, 0x2e, 0x02, 0x01])
    .expect("kept");

    let cases = Cases::with(
        server,
        &OWNERS.iter().map(|owner| owner.schema).collect::<Vec<_>>(),
    );
    let connected = Connected {
        database: cases.next(),
        bucket,
    };
    let sealer = permguard_host_postgres::testing::sealer();
    let import = Import {
        config: &config,
        volume: &volume,
        connected: &connected,
        sealer: &sealer,
        actions: &permguard_host::membership::registry(),
    };
    let refused = import::volume(&import, OWNERS, OWNERS).expect_err("a key in the clear");
    assert!(
        format!("{refused:#}").contains("a key in the clear"),
        "{refused:#}"
    );
    let unserved =
        permguard_host_postgres_s3::shared(&connected, OWNERS).expect_err("an import under way");
    assert!(
        format!("{unserved:#}").contains("did not complete"),
        "{unserved:#}"
    );
    let again = import::volume(&import, OWNERS, OWNERS).expect_err("a deployment kept");
    assert!(
        format!("{again:#}").contains("keeps a deployment already"),
        "{again:#}"
    );
    let _ = std::fs::remove_dir_all(root);
}

/// Writes the secrets and the configuration of the server of the volume `root` below `dir`, one on
/// files and one on the backend, whose tables an operator migrates and which serves `planes`.
fn configurations(
    dir: &std::path::Path,
    root: &std::path::Path,
    database: &permguard_postgres::Config,
    bucket: &permguard_s3::Config,
    planes: &str,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let secrets = dir.join("secrets");
    std::fs::create_dir_all(&secrets).expect("the secrets directory");
    for (name, value) in [
        (
            "postgres-password",
            database.password.clone().unwrap_or_default(),
        ),
        ("s3-secret", bucket.secret.to_string()),
        ("kek", "0123456789abcdef0123456789abcdef".to_owned()),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, value).expect("a secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("owner-only");
        }
    }
    let (scheme, ca) = match std::env::var("PERMGUARD_TEST_S3_CA") {
        Ok(ca) => ("https", format!("    ca: {ca}\n")),
        Err(_) => ("http", String::new()),
    };
    let host = format!(
        "development_mode: true\nassurance:\n  profile: development\npublic:\n  \
         http: 0.0.0.0:5556\nworking_dir: {}\nruntime:\n  planes: {planes}\n\
         operations:\n  secrets:\n    provider: directory\n    directory: {}\n  \
         keys:\n    custody: file\n    kek_ref: kek\n",
        root.display(),
        secrets.display(),
    );
    let backend = format!(
        "storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {}\n    port: {}\n    \
         database: {}\n    user: {}\n    password_ref: postgres-password\n    schema: {}\n    \
         tls: disabled\n    migrations: manual\n  s3:\n    endpoint: {scheme}://{}:{}\n    \
         region: {}\n    bucket: {}\n    prefix: {}\n    access_key: {}\n    \
         secret_ref: s3-secret\n    encryption: none\n{ca}",
        database.host,
        database.port,
        database.database,
        database.user,
        database.schema.as_deref().expect("a schema"),
        bucket.host,
        bucket.port,
        bucket.region,
        bucket.bucket,
        bucket.prefix,
        bucket.access_key,
    );
    let (on_files, on_the_backend) = (dir.join("files.yml"), dir.join("server.yml"));
    std::fs::write(&on_files, &host).expect("the configuration writes");
    std::fs::write(&on_the_backend, format!("{host}{backend}")).expect("the configuration writes");
    (on_files, on_the_backend)
}

/// What the command line answers to `args` with the configuration `config`, run in `dir`, and what
/// it says on its standard error.
fn ran(
    dir: &std::path::Path,
    config: &std::path::Path,
    args: &[&str],
) -> (serde_json::Value, String) {
    let ran = std::process::Command::new(env!("CARGO_BIN_EXE_permguard"))
        .arg("-w")
        .arg(dir)
        .args(["-o", "json"])
        .args(args)
        .arg("--server-config")
        .arg(config)
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary runs");
    let said = String::from_utf8_lossy(&ran.stderr).into_owned();
    assert!(ran.status.success(), "{args:?}: {said}");
    let answer = serde_json::from_slice(&ran.stdout).expect("the JSON output parses");
    (answer, said)
}

/// From `production` up an operator makes the tables and then imports: `database migrate` makes
/// those of what the configuration serves, and the import asks for those alone. A space of the Data
/// Plane, which keeps its state on its own volume, is left there and said, in a warning and in the
/// answer; every other of the volume's is served, and carried.
#[test]
fn a_volume_is_imported_into_the_tables_a_migration_made_on_postgresql_and_s3() {
    const CONTROL: &str =
        "permguard://cluster.local/global/local-region/platform/control-plane/billing";
    const DATA: &str = "permguard://cluster.local/global/local-region/platform/data-plane/billing";

    let test = "a_volume_is_imported_into_the_tables_a_migration_made_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (
        server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("permguard-import-manual-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let root = dir.join("volume");
    let schema = permguard_postgres::testing::scratch_with(&server, 2);
    let database =
        permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    let bucket = permguard_s3::Config {
        prefix: format!("import-{}/", schema.schema),
        ..bucket
    };
    let (on_files, on_the_backend) =
        configurations(&dir, &root, &database, &bucket, "[control, data, edge]");
    let run = |config: &std::path::Path, args: &[&str]| ran(&dir, config, args);
    let volume = root.to_str().expect("a path");
    run(
        &on_files,
        &["host", "identity", "provision", "--volume", volume],
    );
    let data = {
        let held = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let named = [CONTROL, DATA].map(|plane| {
            permguard_core::identifier::PermguardId::parse(plane).expect("an identifier")
        });
        let spaces = permguard_host::spaces::open(
            &permguard_host::spaces::VolumeSpaces::new(&held),
            &named,
            NOW * 1_000,
        )
        .expect("the registry")
        .spaces;
        // What a space removed before had published, which the Host goes on above on the backend.
        let mut floors = permguard_host::spaces::Floors::default();
        floors.raise("authority.tokens", 5);
        permguard_host::spaces::SpaceStore::store(
            &permguard_host::spaces::VolumeSpaces::new(&held),
            &spaces.clone().above(&floors),
        )
        .expect("stored");
        let data = spaces.of(&named[1]).expect("its space").plane_id();
        for space in spaces.iter() {
            permguard_host::spaces::state_dir(&root, space).expect("its data");
        }
        data
    };

    let (migrated, _) = run(
        &on_the_backend,
        &["database", "migrate", "--backup", "snap-1"],
    );
    assert_eq!(migrated["mode"], "manual");
    let not_known = serde_json::json!(["edge"]);
    assert_eq!(migrated["planes_not_known"], not_known);
    let (imported, said) = run(&on_the_backend, &["migrate", "import", "--volume", volume]);
    assert_eq!(imported["planes_not_known"], not_known);
    let left = imported["left"].as_array().expect("what is left");
    assert_eq!(left.len(), 1, "{imported}");
    assert_eq!(left[0]["space"], data.to_string());
    let what = left[0]["what"].as_str().expect("said");
    assert!(what.contains(DATA), "{what}");
    assert!(said.contains(&format!("warning: {what}")), "{said}");

    let held: Vec<String> = schema
        .database
        .write(|unit| {
            Ok(unit
                .query(
                    "SELECT DISTINCT scope FROM schema_migrations ORDER BY scope",
                    &[],
                )?
                .iter()
                .map(|row| row.get(0))
                .collect())
        })
        .expect("read");
    assert_eq!(
        held,
        ["control", "host", "memberships", "streams"],
        "the tables of what is served"
    );
    let spaces = permguard_host_postgres::host_state::SharedSpaces::read(&schema.database)
        .expect("the registry");
    assert_eq!(spaces.iter().count(), 2, "the registry is the volume's");
    assert_eq!(spaces.floors().of("authority.tokens"), 5);
    let _ = std::fs::remove_dir_all(dir);
}

/// The streams a Plane that runs in no space received are in the Host's: an import for a server of
/// no Plane that needs streams carries none, and says whose it leaves, in a warning and in the
/// answer (D-029).
#[test]
fn an_import_says_the_streams_it_leaves_in_the_hosts_space_on_postgresql_and_s3() {
    let test = "an_import_says_the_streams_it_leaves_in_the_hosts_space_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (
        server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("permguard-import-streams-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let root = dir.join("volume");
    let schema = permguard_postgres::testing::scratch_with(&server, 2);
    let database =
        permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    let bucket = permguard_s3::Config {
        prefix: format!("import-{}/", schema.schema),
        ..bucket
    };
    let (on_files, on_the_backend) =
        configurations(&dir, &root, &database, &bucket, "[data, edge]");
    let volume = root.to_str().expect("a path");
    ran(
        &dir,
        &on_files,
        &["host", "identity", "provision", "--volume", volume],
    );
    let streams = root.join(format!(
        "spaces/{}/streams",
        permguard_host_core::ids::PlaneId::HOST
    ));
    for kept in ["edge/readings/1/consumer", "sender/readings/1/producer"] {
        std::fs::create_dir_all(streams.join(kept)).expect("a stream");
    }

    ran(
        &dir,
        &on_the_backend,
        &["database", "migrate", "--backup", "snap-1"],
    );
    let (imported, said) = ran(
        &dir,
        &on_the_backend,
        &["migrate", "import", "--volume", volume],
    );
    let left = imported["left"].as_array().expect("what is left");
    assert_eq!(left.len(), 1, "{imported}");
    assert!(left[0]["space"].is_null(), "{imported}");
    let what = left[0]["what"].as_str().expect("said");
    assert!(what.contains("`edge`"), "{what}");
    assert!(said.contains(&format!("warning: {what}")), "{said}");
    let _ = std::fs::remove_dir_all(dir);
}
