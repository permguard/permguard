// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard restore plan|run` (WP-7.9): a snapshot restored offline in one of three modes, the
//! previous owner fenced by a raised claim, the volume scanned and its keys opened before the
//! plan's receipt is written, the run bound to the volume, the mode and the claim it was planned
//! under.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use permguard_core::identifier::{HostId, Uuid};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "support/credential.rs"]
mod credential;

const KEK: &str = "0123456789abcdef0123456789abcdef";
/// The backups' recovery key (TS-5).
const RECOVERY_KEY: &[u8] = b"the right recovery key";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-restore-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    dir
}

/// Runs `claim` until the volume's lock is not reported held, for at most five seconds.
///
/// A child process another test thread spawns holds a copy of every descriptor of this process
/// between its fork and its exec — the volume's `LOCK` among them, close-on-exec or not — so a lock
/// this thread has just released can read as held by another process for that instant. Waited
/// out, and bounded: a lock really held elsewhere is still refused.
fn waiting_out_a_spawn<T>(
    mut claim: impl FnMut() -> Result<T, permguard_host_core::storage::StorageError>,
) -> Result<T, permguard_host_core::storage::StorageError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match claim() {
            Err(permguard_host_core::storage::StorageError::Held(_))
                if std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            claimed => return claimed,
        }
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `path` as a command's error writes it: that error is JSON, which escapes the separators of a
/// Windows path.
fn in_an_error(path: &Path) -> String {
    let quoted = serde_json::to_string(path.to_str().expect("a path")).expect("a path serializes");
    quoted.trim_matches('"').to_owned()
}

fn json(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("the JSON output parses")
}

/// A provisioned volume under a `file` custody, its rings given their first keys as the server's
/// first start gives them, and the commands run on it.
struct Snapshot {
    dir: PathBuf,
    volume: PathBuf,
    config: PathBuf,
}

impl Snapshot {
    fn new(name: &str, assurance: &str) -> Self {
        let dir = scratch(name);
        let volume = dir.join("volume");
        let secrets = dir.join("secrets");
        std::fs::create_dir_all(&secrets).expect("the secrets directory");
        std::fs::write(secrets.join("host-kek"), KEK).expect("the key-encryption key");
        // From `production` every restore resolves the backups' recovery key (TS-5).
        std::fs::write(secrets.join("recovery"), RECOVERY_KEY).expect("the recovery key");
        let config = dir.join("server.yml");
        std::fs::write(
            &config,
            format!(
                "public:\n  http: 0.0.0.0:5556\n{assurance}operations:\n  secrets:\n    \
                 provider: directory\n    directory: {}\n  keys:\n    custody: file\n    \
                 kek_ref: host-kek\n  backup:\n    recovery_key: recovery\n",
                secrets.display()
            ),
        )
        .expect("the configuration writes");
        let snapshot = Self {
            dir,
            volume,
            config,
        };
        json(&snapshot.run(&["host", "identity", "provision"]));
        snapshot.first_start();
        snapshot
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_permguard"))
            .arg("-w")
            .arg(&self.dir)
            .arg("-o")
            .arg("json")
            .args(args)
            .arg("--volume")
            .arg(&self.volume)
            .arg("--server-config")
            .arg(&self.config)
            .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    }

    fn plan(&self, mode: &str, out: &Path) -> Output {
        self.run(&[
            "restore",
            "plan",
            "--mode",
            mode,
            "--reason",
            "a drill",
            "--out",
            out.to_str().expect("utf-8"),
        ])
    }

    fn restore(&self, mode: &str, plan: &Path) -> Output {
        self.run(&[
            "restore",
            "run",
            "--mode",
            mode,
            "--confirm-file",
            plan.to_str().expect("utf-8"),
        ])
    }

    /// What the server's first start does to every ring: its first key signs at once.
    fn first_start(&self) {
        use permguard_server::offline;
        let config =
            offline::config(env!("CARGO_PKG_VERSION"), Some(&self.config)).expect("the config");
        let held = self.held();
        let custodian = offline::custodian(&config, &held).expect("the custody");
        let host_id = permguard_host::identity::host_id_of(&held)
            .expect("read")
            .expect("provisioned");
        let time = std::sync::Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        ));
        for ring in offline::rings(&config, &held, host_id, None, &custodian, time).expect("rings")
        {
            ring.maintain_now().expect("maintained");
        }
    }

    fn held(&self) -> permguard_host_core::storage::volume::Volume {
        waiting_out_a_spawn(|| {
            permguard_host_core::storage::volume::Volume::claim(
                &self.volume,
                permguard_core::assurance::AssuranceProfile::Development,
            )
        })
        .expect("the volume")
    }

    /// The `BOOT` the last start recorded.
    fn boot(&self) -> permguard_host_core::records::Boot {
        permguard_host_core::records::Boot::decode(
            &std::fs::read(self.volume.join("host/identity/BOOT")).expect("a start recorded"),
        )
        .expect("a BOOT")
    }

    /// The recovery operator's `volume claim`: the previous owner fenced.
    fn claim(&self, generation: u64) {
        waiting_out_a_spawn(|| {
            permguard_host_core::storage::volume::set_claim(&self.volume, generation)
        })
        .expect("claimed");
    }

    fn marker(&self) -> Option<permguard_host::restore::Marker> {
        permguard_host::restore::marked(&self.held()).expect("reads")
    }

    /// Opens the identity as a start does, which records a new `BOOT` under the volume's claim.
    fn open_identity(
        held: &permguard_host_core::storage::volume::Volume,
        custodian: &permguard_host::keys::custody::Custodian,
    ) -> permguard_host::identity::Identity {
        use permguard_host::identity::{self, Identity};
        let host_id = identity::host_id_of(held)
            .expect("read")
            .expect("provisioned");
        let (_, keys) = identity::directories(held).expect("the identity directory");
        let stored = identity::stored_public(
            permguard_host_core::storage::Dir::open(keys.path()).expect("the keys"),
        );
        let custodied = custodian
            .plan(
                permguard_host_core::rings::HOST_IDENTITY,
                host_id,
                std::sync::Arc::new(permguard_host::keys::slots::files::FileSlots::new(keys)),
                stored,
                identity::Suite::Ed25519Sha256V1,
            )
            .expect("the identity's custody");
        Identity::open(held, custodied.provider).expect("the identity opens")
    }

    /// A copy of this snapshot under `name`, its configuration and volume as they are.
    fn copied(&self, name: &str) -> Snapshot {
        let dir = scratch(name);
        copy_tree(&self.dir, &dir);
        Snapshot {
            volume: dir.join("volume"),
            config: dir.join("server.yml"),
            dir,
        }
    }

    /// The epoch of `set`, `authority.tokens` or `authority.trust`, and its keys, each with its
    /// state, the ring laid out first as a server with the Authority Plane lays it out, its first
    /// key active, when `lay_out`.
    fn authority_keys(
        &self,
        set: permguard_host::composition::RingId,
        lay_out: bool,
    ) -> (u64, Vec<(String, permguard_host::keys::record::State)>) {
        use permguard_server::offline;
        let config =
            offline::config(env!("CARGO_PKG_VERSION"), Some(&self.config)).expect("the config");
        let held = self.held();
        let time = std::sync::Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        ));
        let opener = permguard_host::keys::registry::Opener {
            home: Box::new(permguard_host::keys::home::VolumeHome {
                volume: &held,
                time: std::sync::Arc::clone(&time),
            }),
            host_id: permguard_host::identity::host_id_of(&held)
                .expect("read")
                .expect("provisioned"),
            custodian: offline::custodian(&config, &held).expect("the custody"),
            time,
            binder: None,
            recorder: None,
        };
        // The Authority Plane's space, as the Host's registry holds it: a server running the
        // Authority Plane records it before it lays its sets out.
        if lay_out {
            use permguard_host::spaces::SpaceStore as _;
            let registry = permguard_host::spaces::VolumeSpaces::new(&held);
            if registry.load().expect("reads").is_none() {
                let spaces = permguard_host::keys::ring::testing::spaces();
                let spaces = permguard_host::spaces::Spaces::from_spaces(spaces);
                registry
                    .store(&spaces.expect("the spaces"))
                    .expect("the registry is written");
            }
        }
        let space = permguard_host::spaces::space_at(
            held.root(),
            permguard_core::identifier::Kind::AuthorityPlane,
        )
        .expect("the registry reads")
        .expect("the Authority Plane's space")
        .plane_id();
        let ring = permguard_offline::factories::plane_ring_for(
            &config,
            &opener,
            permguard_host_core::rings::in_space(space, set.as_str()),
            set,
            permguard_host::composition::RingCustody::Tokens,
        )
        .expect("the ring");
        if lay_out {
            ring.maintain_now().expect("its first key");
        }
        let keys = ring.view().expect("the view").keys.into_iter();
        (ring.epoch(), keys.map(|key| (key.kid, key.state)).collect())
    }

    /// A start under the volume's current claim: the identity opened, a new `BOOT` recorded.
    fn start(&self) {
        let config =
            permguard_server::offline::config(env!("CARGO_PKG_VERSION"), Some(&self.config))
                .expect("the config");
        let held = self.held();
        let custodian = permguard_server::offline::custodian(&config, &held).expect("the custody");
        Self::open_identity(&held, &custodian);
    }

    /// Appends `decisions` decision records and `events` event records to the Data Plane's
    /// streams of one ledger, as the server would, under the volume's own identity and
    /// `host.operations` ring: the receipts of each.
    fn append(
        &self,
        decisions: usize,
        events: usize,
    ) -> (
        Vec<permguard_stream::engine::Receipt>,
        Vec<permguard_stream::engine::Receipt>,
    ) {
        use permguard_host::identity;
        use permguard_server::offline;
        let config =
            offline::config(env!("CARGO_PKG_VERSION"), Some(&self.config)).expect("the config");
        let held = self.held();
        let custodian = offline::custodian(&config, &held).expect("the custody");
        let host_id = identity::host_id_of(&held)
            .expect("read")
            .expect("provisioned");
        let opened = Self::open_identity(&held, &custodian);
        let time = std::sync::Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        ));
        let operations = offline::rings(&config, &held, host_id, None, &custodian, time.clone())
            .expect("rings")
            .into_iter()
            .find(|ring| ring.id() == permguard_host_core::rings::HOST_OPERATIONS)
            .expect("the operations ring");
        let engine = permguard_stream::engine::Streams::open(&held, &opened, operations, time)
            .expect("the streams");
        let ledger = permguard_core::authz::Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
            permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
        );
        let decided = if decisions == 0 {
            Vec::new()
        } else {
            let producer = engine
                .register_producer(
                    permguard_host_core::ids::PlaneId::from_bytes([0x5a; 16]),
                    permguard_decisions::stream::descriptor(),
                    permguard_decisions::stream::Codec,
                )
                .expect("the decision stream");
            let record = vector("decision_record", 0);
            (0..decisions)
                .map(|_| producer.append(&ledger, &record).expect("appended"))
                .collect()
        };
        let recorded = if events == 0 {
            Vec::new()
        } else {
            let producer = engine
                .register_producer(
                    permguard_host_core::ids::PlaneId::from_bytes([0x5a; 16]),
                    permguard_events::stream::descriptor(),
                    permguard_events::stream::Codec,
                )
                .expect("the event stream");
            let record = vector("event_batch", 0);
            (0..events)
                .map(|_| producer.append(&ledger, &record).expect("appended"))
                .collect()
        };
        (decided, recorded)
    }

    fn host_id(&self) -> String {
        permguard_host::identity::host_id_of(&self.held())
            .expect("read")
            .expect("provisioned")
            .hyphenated()
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A record the streams' codecs accept, from the evidence vectors: the `n`th decision record, or
/// the `n`th record of the event batch.
fn vector(name: &str, n: usize) -> serde_json::Value {
    let vectors: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/vectors/evidence.json"
        ))
        .expect("the vectors"),
    )
    .expect("JSON");
    match name {
        "decision_record" => vectors[name][n]["record"].clone(),
        _ => vectors[name]["records"][n].clone(),
    }
}

/// The Control Plane's data on `volume`, in the space the Host's registry holds for it, registered
/// as a first start registers it: where its catalog and ledgers are.
fn control_data(volume: &Path) -> PathBuf {
    let held = permguard_host_core::storage::volume::hold(volume).expect("the volume is held");
    let control = permguard_core::identifier::PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/control-plane/test",
    )
    .expect("an identifier");
    let opened = permguard_host::spaces::open(
        &permguard_host::spaces::VolumeSpaces::new(&held),
        std::slice::from_ref(&control),
        1_797_096_425_000,
    )
    .expect("the spaces open");
    permguard_host::spaces::state_dir(volume, opened.spaces.of(&control).expect("its space"))
        .expect("its data")
        .path()
        .to_path_buf()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// WP-7.9: a `dr` restore keeps the Host and is a new incarnation of it. Refused until the claim
/// is raised above the snapshot's; its receipt is its owner's only; the run is refused under
/// another mode or another claim; the run records the marker and the volume's next `BOOT` is a
/// new boot id under the new claim; a second restore under the same claim is refused.
#[test]
fn a_dr_restore_keeps_the_host_under_a_new_boot_id_once_per_fence() {
    let snapshot = Snapshot::new("dr", "");
    let host_id = snapshot.host_id();
    let previous = snapshot.boot();
    let plan = snapshot.dir.join("restore.plan");

    // The previous owner is not fenced: nothing is planned or written.
    let unfenced = snapshot.plan("dr", &plan);
    assert!(!unfenced.status.success());
    assert!(
        stderr(&unfenced).contains("does not exceed"),
        "{}",
        stderr(&unfenced)
    );
    assert!(!plan.exists());

    snapshot.claim(previous.generation + 1);
    let planned = json(&snapshot.plan("dr", &plan));
    assert_eq!(planned["mode"], "dr");
    assert_eq!(planned["host_id"], host_id.as_str());
    assert_eq!(planned["generation"], previous.generation + 1);
    assert_eq!(planned["previous_boot_id"], hex(&previous.boot_id));
    // A fresh volume holds no journal segment and no object, only whole files of the storage
    // library, its views: the scan reads each, and says so.
    assert!(
        planned["files_checked"]
            .as_u64()
            .is_some_and(|checked| checked > 0),
        "{planned}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&plan)
            .expect("written")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the plan is its owner's alone");
    }

    // Another mode than the plan's is refused, the plan unspent.
    let other = snapshot.restore("forensic", &plan);
    assert!(!other.status.success());
    assert!(
        stderr(&other).contains("restores in `dr` mode"),
        "{}",
        stderr(&other)
    );
    assert_eq!(snapshot.marker(), None);

    let restored = json(&snapshot.restore("dr", &plan));
    assert_eq!(restored["mode"], "dr");
    assert_eq!(restored["host_id"], host_id.as_str());
    assert_eq!(restored["previous_boot_id"], hex(&previous.boot_id));
    assert_eq!(restored["plan_id"], planned["plan_id"]);
    let marker = snapshot.marker().expect("the restore is recorded");
    assert_eq!(marker.mode, permguard_host::restore::Mode::Dr);
    assert_eq!(marker.generation, previous.generation + 1);
    assert_eq!(marker.previous_boot_id, previous.boot_id);
    assert_eq!(
        hex(&marker.plan_id),
        planned["plan_id"].as_str().expect("an id")
    );
    // Same Host, new incarnation: the boot id the volume records now is not the snapshot's.
    assert_eq!(snapshot.host_id(), host_id);
    let now = snapshot.boot();
    assert_ne!(now.boot_id, previous.boot_id);
    assert_eq!(now.generation, previous.generation + 1);
    assert!(
        permguard_host::restore::serving_refused(&snapshot.held())
            .expect("reads")
            .is_none(),
        "a dr volume serves"
    );

    // Once per fence: a second restore under the same claim is refused, the spent receipt too.
    let again = snapshot.plan("dr", &snapshot.dir.join("again.plan"));
    assert!(!again.status.success());
    assert!(
        stderr(&again).contains("was restored (dr)"),
        "{}",
        stderr(&again)
    );
    let spent = snapshot.restore("dr", &plan);
    assert!(!spent.status.success());
    assert!(
        stderr(&spent).contains("was restored (dr)"),
        "{}",
        stderr(&spent)
    );
}

/// WP-7.7 (owner decision of 2026-10-26): a `dr` restore rolls every producer run of the
/// snapshot over before its marker: the restored Host appends to successors only, from sequence 1,
/// never to a run a coordinator may hold further.
#[test]
fn a_dr_restore_rolls_the_producer_runs_over() {
    let snapshot = Snapshot::new("dr-streams", "");
    let (before, recorded) = snapshot.append(2, 1);
    let previous = snapshot.boot();
    snapshot.claim(previous.generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("dr", &plan));
    let restored = json(&snapshot.restore("dr", &plan));
    assert_eq!(
        restored["streams"]["runs_rolled_over"], 2,
        "the decision run and the event run"
    );
    assert_eq!(restored["streams"]["forked"], serde_json::json!([]));
    let (after, recorded_after) = snapshot.append(1, 1);
    assert_ne!(
        after[0].run_id, before[0].run_id,
        "the snapshot's runs are not appended to"
    );
    assert_ne!(recorded_after[0].run_id, recorded[0].run_id);
    assert_eq!((after[0].seq, recorded_after[0].seq), (1, 1));
}

/// WP-7.7: a producer stream the restore cannot roll over refuses a `dr` restore, nothing written:
/// one in a space, and one of a Plane that runs in none (iteration 6), named by its Plane.
#[test]
fn a_dr_restore_refuses_a_producer_stream_it_does_not_know() {
    use permguard_host_core::ids::PlaneId;

    for (tag, space, stream, named) in [
        (
            "dr-unknown-stream",
            PlaneId::from_bytes([0x5a; 16]),
            "unknown/1",
            "`unknown` version 1",
        ),
        (
            "dr-unknown-plane",
            PlaneId::HOST,
            "fixture/unknown/1",
            "`fixture/unknown` version 1, of the plane `fixture`",
        ),
    ] {
        let snapshot = Snapshot::new(tag, "");
        let unknown = snapshot
            .volume
            .join("spaces")
            .join(space.to_string())
            .join("streams")
            .join(stream)
            .join("producer/somewhere");
        std::fs::create_dir_all(&unknown).expect("a producer directory");
        let previous = snapshot.boot();
        snapshot.claim(previous.generation + 1);
        let plan = snapshot.dir.join("restore.plan");
        json(&snapshot.plan("dr", &plan));
        let refused = snapshot.restore("dr", &plan);
        assert!(!refused.status.success());
        assert!(stderr(&refused).contains(named), "{}", stderr(&refused));
        assert!(snapshot.marker().is_none(), "nothing was recorded");
    }
}

/// What a Plane that runs in no space keeps and nobody ships, its own files and a stream it only
/// receives, is no damage: a volume that holds it is restored (iteration 6).
#[test]
fn a_volume_with_the_files_of_a_plane_without_a_space_is_restored() {
    let snapshot = Snapshot::new("dr-no-space", "");
    let own = snapshot
        .volume
        .join("spaces")
        .join(permguard_host_core::ids::PlaneId::HOST.to_string());
    for kept in [
        "data/fixture",
        "streams/fixture/receipts/1/consumer/tenants/platform",
    ] {
        std::fs::create_dir_all(own.join(kept)).expect("laid out");
    }
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("dr", &plan));
    json(&snapshot.restore("dr", &plan));
    assert!(own.join("data/fixture").is_dir(), "kept");
}

/// WP-7.9: the run requires the claim the plan proved the fence under; raised since, it is
/// refused and the receipt stays unspent.
#[test]
fn a_restore_planned_under_another_claim_is_refused() {
    let snapshot = Snapshot::new("claim", "");
    let previous = snapshot.boot();
    let plan = snapshot.dir.join("restore.plan");
    snapshot.claim(previous.generation + 1);
    json(&snapshot.plan("dr", &plan));
    snapshot.claim(previous.generation + 2);
    let moved = snapshot.restore("dr", &plan);
    assert!(!moved.status.success());
    assert!(stderr(&moved).contains("plan again"), "{}", stderr(&moved));
    assert_eq!(snapshot.marker(), None);
}

/// BUG-0400 and D-060: a `dr` restore revokes every published key of `authority.tokens`, so no token
/// the Host lost signed after the snapshot, or revoked after it, is accepted again, and of
/// `authority.trust`, which it may have rotated away; a new key of each signs, above the instant of
/// the restore. The same snapshot restored later publishes above the first restore.
#[test]
fn a_dr_restore_revokes_the_keys_the_authority_plane_publishes_and_raises_new_ones() {
    use permguard_host::composition::{AUTHORITY_TOKENS, AUTHORITY_TRUST};
    use permguard_host::keys::record::State;
    let sets = [
        (AUTHORITY_TOKENS, "token_keys_revoked"),
        (AUTHORITY_TRUST, "trust_keys_revoked"),
    ];
    let snapshot = Snapshot::new("dr-keys", "");
    let published = sets.map(|(set, _)| {
        let (epoch, keys) = snapshot.authority_keys(set, true);
        assert_eq!(epoch, 1);
        let published = keys.into_iter().filter(|(_, state)| state.is_published());
        let kids: Vec<String> = published.map(|(kid, _)| kid).collect();
        assert!(!kids.is_empty(), "a key signs before the restore");
        kids
    });
    let copy = snapshot.copied("dr-keys-again");
    let mut above = 1;
    for lost in [&snapshot, &copy] {
        lost.claim(lost.boot().generation + 1);
        let plan = lost.dir.join("restore.plan");
        json(&lost.plan("dr", &plan));
        let ran = json(&lost.restore("dr", &plan));
        let instant = ran["published_above"].as_u64().expect("an instant");
        assert!(instant > above, "{instant} above {above}");
        for ((set, answered), published) in sets.iter().zip(&published) {
            let mut revoked: Vec<String> =
                serde_json::from_value(ran[answered].clone()).expect("the keys revoked");
            revoked.sort();
            let mut expected = published.clone();
            expected.sort();
            assert_eq!(revoked, expected, "{ran}");
            let (epoch, after) = lost.authority_keys(*set, false);
            assert_eq!(epoch, instant + 1, "one new key");
            for kid in published {
                assert!(
                    after.contains(&(kid.clone(), State::Revoked)),
                    "{kid} revoked: {after:?}"
                );
            }
            assert!(
                after
                    .iter()
                    .any(|(kid, state)| *state == State::Active && !published.contains(kid)),
                "a new key signs: {after:?}"
            );
            above = above.max(epoch);
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// BUG-0402: a start under the claim the plan proved, between the plan and the run, moves the
/// fence: the run is refused as `restore plan` would be, and nothing is recorded.
#[test]
fn a_start_after_the_plan_refuses_the_run() {
    let snapshot = Snapshot::new("started", "");
    let previous = snapshot.boot();
    let plan = snapshot.dir.join("restore.plan");
    snapshot.claim(previous.generation + 1);
    json(&snapshot.plan("dr", &plan));
    let planned = snapshot.boot();
    snapshot.start();
    let started = snapshot.boot();
    assert_eq!(started.generation, planned.generation, "the same claim");
    assert_ne!(started.boot_id, planned.boot_id);
    let refused = snapshot.restore("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("since the plan"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(snapshot.marker(), None);
    assert_eq!(
        snapshot.boot().boot_id,
        started.boot_id,
        "the refused run leaves the start's BOOT"
    );
    // Fenced again and planned again, the restore runs and names the start it replaces.
    snapshot.claim(previous.generation + 2);
    json(&snapshot.plan("dr", &plan_again(&snapshot)));
    let ran = json(&snapshot.restore("dr", &plan_again(&snapshot)));
    assert_eq!(ran["previous_boot_id"], hex(&started.boot_id));
}

fn plan_again(snapshot: &Snapshot) -> PathBuf {
    snapshot.dir.join("restore-again.plan")
}

/// WP-7.9: a `forensic` restore is never served: the marker refuses the server's start.
#[test]
fn a_forensic_restore_is_never_served() {
    let snapshot = Snapshot::new("forensic", "");
    let host_id = snapshot.host_id();
    let plan = snapshot.dir.join("restore.plan");
    snapshot.claim(snapshot.boot().generation + 1);
    json(&snapshot.plan("forensic", &plan));
    let restored = json(&snapshot.restore("forensic", &plan));
    assert_eq!(restored["mode"], "forensic");
    assert_eq!(restored["host_id"], host_id.as_str());
    assert_eq!(
        snapshot.marker().expect("recorded").mode,
        permguard_host::restore::Mode::Forensic
    );
    assert!(
        permguard_host::restore::serving_refused(&snapshot.held())
            .expect("reads")
            .is_some()
    );
}

/// WP-7.9: a forensic volume is terminal: a later `dr` restore is refused even under a raised
/// claim, and an offline command that writes refuses it; another forensic restore is not refused.
#[test]
fn a_forensic_volume_is_never_made_servable() {
    let snapshot = Snapshot::new("forensic-terminal", "");
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("forensic", &plan));
    json(&snapshot.restore("forensic", &plan));
    snapshot.claim(snapshot.boot().generation + 1);
    let dr = snapshot.plan("dr", &snapshot.dir.join("dr.plan"));
    assert!(!dr.status.success());
    assert!(
        stderr(&dr).contains("restored for forensics"),
        "{}",
        stderr(&dr)
    );
    let fingerprint = "ab".repeat(32);
    let written = snapshot.run(&["host", "grants", "bootstrap", "--fingerprint", &fingerprint]);
    assert!(!written.status.success());
    assert!(
        stderr(&written).contains("nothing is written to it"),
        "{}",
        stderr(&written)
    );
    json(&snapshot.plan("forensic", &snapshot.dir.join("again.plan")));
}

/// Every file under `root` with its length and its bytes' digest, the lock aside: what a reader
/// must leave as it found.
fn tree(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory reads") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                found.insert(path.clone(), Vec::new());
                pending.push(path);
            } else if path.file_name().is_some_and(|name| name != "LOCK") {
                found.insert(path.clone(), std::fs::read(&path).expect("a file reads"));
            }
        }
    }
    found
}

/// BUG-0188: the holds of a volume restored for forensics are read with the offline tools, and
/// reading them writes nothing; adding or releasing one is still refused.
#[test]
fn the_holds_of_a_forensic_volume_are_listed_and_never_written() {
    let snapshot = Snapshot::new("forensic-holds", "");
    // A hold names a zone the volume's catalog holds (BUG-0171).
    let zone = {
        use permguard_control_plane::catalog::Catalog as _;

        permguard_control_plane::catalog::files::FileCatalog::new(control_data(&snapshot.volume))
            .create_zone("incident", permguard_core::identifier::Tenant::Platform)
            .expect("a zone")
            .id
    };
    let resource = format!("plane/control/tenant/platform/profile/native/zone/{zone}");
    let added = json(&snapshot.run(&[
        "host",
        "holds",
        "add",
        "--resource",
        &resource,
        "--owner",
        "legal",
        "--reason",
        "an incident",
        "--review-at",
        "2099-01-01T00:00:00Z",
    ]));
    let id = added["id"].as_str().expect("an id").to_owned();
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("forensic", &plan));
    json(&snapshot.restore("forensic", &plan));

    let before = tree(&snapshot.volume);
    let listed = json(&snapshot.run(&["host", "holds", "list"]));
    let holds = listed["holds"].as_array().expect("the holds");
    assert_eq!(holds.len(), 1, "{listed}");
    assert_eq!(holds[0]["id"], id.as_str());
    assert_eq!(tree(&snapshot.volume), before, "a list wrote to the volume");

    for change in [
        vec!["host", "holds", "release", &id],
        vec![
            "host",
            "holds",
            "add",
            "--resource",
            &resource,
            "--owner",
            "legal",
            "--reason",
            "another",
            "--review-at",
            "2099-01-01T00:00:00Z",
        ],
    ] {
        let refused = snapshot.run(&change);
        assert!(!refused.status.success(), "{change:?}");
        assert!(
            stderr(&refused).contains("nothing is written to it"),
            "{change:?}: {}",
            stderr(&refused)
        );
    }
    assert_eq!(tree(&snapshot.volume), before, "a refused change wrote");
}

/// BUG-0188: a forensic volume that never held a hold lists none, and is left without a holds
/// directory.
#[test]
fn a_forensic_volume_with_no_holds_lists_none_and_creates_nothing() {
    let snapshot = Snapshot::new("forensic-no-holds", "");
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("forensic", &plan));
    json(&snapshot.restore("forensic", &plan));
    assert!(!snapshot.volume.join("host/holds").exists(), "no holds yet");

    let before = tree(&snapshot.volume);
    let listed = json(&snapshot.run(&["host", "holds", "list"]));
    assert_eq!(listed["holds"], serde_json::json!([]), "{listed}");
    assert_eq!(tree(&snapshot.volume), before, "a list wrote to the volume");
}

/// WP-7.9: a receipt confirms one restore of one volume: another volume's, or another
/// operation's on this volume, is refused and nothing is recorded.
#[test]
fn a_receipt_of_another_volume_or_operation_is_refused() {
    let first = Snapshot::new("receipt-a", "");
    let second = Snapshot::new("receipt-b", "");
    first.claim(first.boot().generation + 1);
    second.claim(second.boot().generation + 1);
    let plan = first.dir.join("restore.plan");
    json(&first.plan("dr", &plan));
    let foreign = second.restore("dr", &plan);
    assert!(!foreign.status.success());
    assert!(
        stderr(&foreign).contains("--confirm-file"),
        "{}",
        stderr(&foreign)
    );
    assert_eq!(second.marker(), None);

    let reset = second.dir.join("reset.plan");
    json(&second.run(&[
        "host",
        "identity",
        "reset",
        "plan",
        "--reason",
        "a drill",
        "--out",
        reset.to_str().expect("utf-8"),
    ]));
    let other = second.restore("dr", &reset);
    assert!(!other.status.success());
    assert!(
        stderr(&other).contains("not a restore's receipt"),
        "{}",
        stderr(&other)
    );
    assert_eq!(second.marker(), None);
}

/// The spaces of `identifiers` on `volume`, recorded in the Host's registry as a first start
/// records them, each with its data laid out: the registry they make.
fn spaces_of(volume: &Path, identifiers: &[&str]) -> permguard_host::spaces::Spaces {
    let held = permguard_host_core::storage::volume::hold(volume).expect("the volume is held");
    let configured: Vec<permguard_core::identifier::PermguardId> = identifiers
        .iter()
        .map(|text| permguard_core::identifier::PermguardId::parse(text).expect("an identifier"))
        .collect();
    let opened = permguard_host::spaces::open(
        &permguard_host::spaces::VolumeSpaces::new(&held),
        &configured,
        1_797_096_425_000,
    )
    .expect("the spaces open");
    for space in opened.spaces.iter() {
        permguard_host::spaces::state_dir(volume, space).expect("its data");
    }
    opened.spaces
}

/// Every file below `from`, copied to `to`.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the copy");
    for entry in std::fs::read_dir(from).expect("lists").flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copied");
        }
    }
}

/// The registry the volume holds now.
fn registry_of(volume: &Path) -> permguard_host::spaces::Spaces {
    use permguard_host::spaces::SpaceStore as _;
    let held = permguard_host_core::storage::volume::hold(volume).expect("the volume is held");
    permguard_host::spaces::VolumeSpaces::new(&held)
        .load()
        .expect("reads")
        .unwrap_or_default()
}

/// The registry on `volume` holds `spaces` after a `dr`, and the instant of the restore under each
/// name an Authority Plane of the Host publishes, whether the snapshot had one or not (D-060).
fn kept_and_raised(volume: &Path, spaces: &permguard_host::spaces::Spaces, at: &str) {
    let registry = registry_of(volume);
    assert!(registry.iter().eq(spaces.iter()), "{at}: every space kept");
    let raised: Vec<_> = registry.floors().iter().collect();
    let (_, instant) = raised.first().copied().expect("raised");
    let names = ["authority.tokens", "authority.trust", "identity-sources"];
    assert_eq!(raised, names.map(|name| (name, instant)), "{at}");
    let now = permguard_core::time::unix_now() * 1000;
    assert!(
        (now - 600_000..=now).contains(&instant),
        "{at}: {instant}, now {now}"
    );
}

const AUTHORITY: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";
const CONTROL: &str = "permguard://cluster.local/global/local-region/platform/control-plane/test";
const DATA: &str = "permguard://cluster.local/global/local-region/platform/data-plane/test";

/// SEC-007 and WP-18 (Restore and clone): a `dr` keeps every space and its identifier; the
/// Authority Plane's status lists are retired, so the restored Plane draws no entry the Host lost
/// may have drawn; and the marker leaves the Authority and Control Planes awaiting `restore
/// reconcile`, never the Data Plane. A copied volume whose claim was not raised is never restored.
#[test]
fn sec_007_a_dr_keeps_every_space_and_leaves_the_authority_and_control_planes_awaiting_reconcile() {
    use permguard_authority_plane::tokens::TokenStore as _;

    let snapshot = Snapshot::new("dr-spaces", "");
    let spaces = spaces_of(&snapshot.volume, &[AUTHORITY, CONTROL, DATA]);
    let at = |identifier: &str| {
        spaces
            .of(&permguard_core::identifier::PermguardId::parse(identifier).expect("parses"))
            .expect("held")
            .plane_id()
    };
    {
        let held = snapshot.held();
        let state = permguard_host::spaces::state_dir(
            &snapshot.volume,
            spaces
                .get(at(AUTHORITY))
                .expect("the Authority Plane's space"),
        )
        .expect("its data");
        let (tokens, _) = permguard_authority_plane::tokens::files::FileTokens::open(
            &state,
            held.journal_options(permguard_host_core::storage::journal::Options::default()),
        )
        .expect("the tokens open");
        tokens
            .issue(
                permguard_authority_plane::tokens::TokenDraft {
                    details: vec![permguard_core::authz::AuthorizationDetail {
                        actions: std::iter::once("policy.mirror".to_owned()).collect(),
                        selector: permguard_core::authz::Selector::parse("plane/control/*")
                            .expect("a selector"),
                    }],
                    expires_at: 4_000_000_000,
                    ..permguard_authority_plane::tokens::TokenDraft::to(
                        permguard_core::identifier::PermguardId::parse(DATA)
                            .expect("an identifier"),
                        permguard_core::identifier::PermguardId::parse(CONTROL)
                            .expect("an identifier"),
                    )
                },
                1_800_000_000,
            )
            .expect("a token");
    }
    let platform = permguard_host::platform::testing::record("https://localhost:9444")
        .expect("a platform record");
    permguard_host::platform::testing::keep(&snapshot.volume, &platform).expect("kept");
    let plan = snapshot.dir.join("restore.plan");
    // A copy of the volume, its claim not raised: never restored.
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(!plan.exists());

    snapshot.claim(snapshot.boot().generation + 1);
    let planned = json(&snapshot.plan("dr", &plan));
    assert_eq!(
        planned["spaces"].as_array().map(Vec::len),
        Some(3),
        "{planned}"
    );
    let restored = json(&snapshot.restore("dr", &plan));
    assert_eq!(restored["status_lists_retired"], 1, "{restored}");
    kept_and_raised(&snapshot.volume, &spaces, "the restore");
    let marker = snapshot.marker().expect("recorded");
    assert_eq!(
        marker.audit_plane.as_ref(),
        Some(&platform.audit().identifier),
        "the Audit Plane the snapshot shipped to"
    );
    let mut awaiting: Vec<_> = marker.awaiting.iter().map(|space| space.plane_id).collect();
    awaiting.sort();
    // The Host's own space too, whose records reconcile replays; no Plane of it waits.
    let mut expected = vec![
        at(AUTHORITY),
        at(CONTROL),
        permguard_host_core::ids::PlaneId::HOST,
    ];
    expected.sort();
    assert_eq!(awaiting, expected);
    assert!(!marker.awaits(at(DATA)), "a Data Plane awaits nothing");
    assert_eq!(
        restored["awaiting_reconcile"].as_array().map(Vec::len),
        Some(2),
        "{restored}"
    );
    let state = permguard_host::spaces::state_dir(
        &snapshot.volume,
        spaces.get(at(AUTHORITY)).expect("held"),
    )
    .expect("its data");
    let held = snapshot.held();
    let (tokens, _) = permguard_authority_plane::tokens::files::FileTokens::open(
        &state,
        held.journal_options(permguard_host_core::storage::journal::Options::default()),
    )
    .expect("the tokens open");
    assert!(
        tokens.list_ids().expect("read").is_empty(),
        "no list of the snapshot is drawn from again"
    );
}

/// Restore and clone, `recovery_uncertain`: an audit trail, or acknowledgements, that do not read
/// stop no `dr`. The spaces they are of are restored with what the snapshot knew of their trails
/// unknown, said, for their risk to be accepted, and the others keep theirs. Acknowledgements whose
/// header says what they are, and whose bytes are damaged, the scan refuses.
#[test]
fn a_dr_restores_a_space_whose_audit_does_not_read() {
    use permguard_host::audit::ship::{Shipped, ShippedStore as _, VolumeShipped};
    use permguard_host_core::ids::PlaneId;

    for unread in ["META.cbor", "shipped.cbor"] {
        let snapshot = Snapshot::new(&format!("dr-unread-{unread}"), "");
        let spaces = spaces_of(&snapshot.volume, &[AUTHORITY, CONTROL]);
        let at = |identifier: &str| {
            let parsed = permguard_core::identifier::PermguardId::parse(identifier);
            let space = spaces.of(&parsed.expect("parses")).expect("held");
            space.plane_id()
        };
        let (authority, control) = (at(AUTHORITY), at(CONTROL));
        let shipped = snapshot.volume.join("host/shipped.cbor");
        let plan = snapshot.dir.join("restore.plan");
        snapshot.claim(snapshot.boot().generation + 1);
        let mut lost = vec![control];
        if unread == "META.cbor" {
            let trail = snapshot
                .volume
                .join(format!("spaces/{control}/audit/trails/security"))
                .join("a".repeat(64));
            std::fs::create_dir_all(&trail).expect("the trail");
            std::fs::write(trail.join(unread), b"damaged").expect("written");
        } else {
            VolumeShipped::new(&snapshot.volume)
                .store(&Shipped::default())
                .expect("stored");
            let mut bytes = std::fs::read(&shipped).expect("read");
            *bytes.last_mut().expect("a byte") ^= 0xff;
            std::fs::write(&shipped, bytes).expect("written");
            let refused = snapshot.plan("dr", &plan);
            assert!(!refused.status.success());
            assert!(stderr(&refused).contains(unread), "{refused:?}");
            std::fs::write(&shipped, b"damaged").expect("written");
            lost.extend([authority, PlaneId::HOST]);
        }

        json(&snapshot.plan("dr", &plan));
        let restored = json(&snapshot.restore("dr", &plan));
        let marker = snapshot.marker().expect("recorded");
        assert_eq!(marker.awaiting.len(), 3);
        for space in &marker.awaiting {
            let known = !lost.contains(&space.plane_id);
            assert_eq!(space.trails.is_some(), known, "{unread} {}", space.plane_id);
        }
        let said = restored["awaiting_reconcile"].to_string();
        assert_eq!(
            said.matches("recovery_uncertain").count(),
            lost.len(),
            "{said}"
        );
        assert!(said.contains(&format!("{control} ")), "{said}");
    }
}

/// SEC-007 (Restore and clone: `clone` starts no copied space): a clone retires every space of the
/// snapshot, from the registry and the volume, and says which.
#[test]
fn sec_007_a_clone_retires_every_copied_space() {
    let snapshot = Snapshot::new("clone-spaces", "");
    let spaces = spaces_of(&snapshot.volume, &[CONTROL, DATA]);
    let plan = snapshot.dir.join("restore.plan");
    snapshot.claim(snapshot.boot().generation + 1);
    json(&snapshot.plan("clone", &plan));
    let restored = json(&snapshot.restore("clone", &plan));
    let mut retired: Vec<String> = restored["spaces_retired"]
        .as_array()
        .expect("the spaces retired")
        .iter()
        .map(|space| space.as_str().expect("text").to_owned())
        .collect();
    retired.sort();
    let mut expected: Vec<String> = spaces
        .iter()
        .map(|space| format!("{} {}", space.plane_id(), space.identifier()))
        .collect();
    expected.sort();
    assert_eq!(retired, expected);
    assert!(registry_of(&snapshot.volume).is_empty());
    for space in spaces.iter() {
        assert!(
            !snapshot.volume.join(space.directory()).exists(),
            "{} is gone",
            space.directory()
        );
    }
    assert!(snapshot.marker().expect("recorded").awaiting.is_empty());
}

/// WP-18 (Restore and clone: the scan covers every space and its tenants): a tenant directory
/// that names no tenant refuses the plan before anything is written.
#[test]
fn a_damaged_space_layout_is_not_restored() {
    let snapshot = Snapshot::new("damaged-layout", "");
    let spaces = spaces_of(&snapshot.volume, &[CONTROL]);
    let space = spaces.iter().next().expect("one");
    std::fs::create_dir_all(
        snapshot
            .volume
            .join(space.directory())
            .join("data/tenants/nobody"),
    )
    .expect("laid out");
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("not the directory of a tenant"),
        "{}",
        stderr(&refused)
    );
    assert!(!plan.exists());
}

const AUDIT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/default";
const INVENTORY: &str =
    "permguard://cluster.local/global/local-region/platform/inventory-plane/default";

/// The Audit Plane's and the Inventory Plane's state in their spaces on `volume`, written by
/// their own stores on a volume: a Host's registration, its contact, a trail of it kept under its
/// tenant and a batch of it in the quarantine at the space's root; a Host's report at the space's
/// root (`req1-iam-community.md` Tenants on the volume, A space's own state).
fn shared_planes_state(volume: &Path, spaces: &permguard_host::spaces::Spaces) {
    use permguard_audit_plane::store::{Quarantined, Quota, Reason, Registered, Store as _};
    use permguard_audit_plane::trail::{KeptRecord, Start, Trail, TrailKey};
    use permguard_inventory_plane::hosts::HostStore as _;

    // A UUID v7, as every `host_id` is, so the Host's identifier reads.
    const HOST: HostId = HostId::from_bytes([
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x71, 0x01, 0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01,
    ]);
    const SPACE: [u8; 16] = [2; 16];
    let space = |identifier: &str| {
        spaces
            .of(&permguard_core::identifier::PermguardId::parse(identifier).expect("parses"))
            .expect("its space")
    };
    let held = permguard_host_core::storage::volume::hold(volume).expect("the volume is held");

    let audit = permguard_audit_plane::store::files::FileStore::open(
        permguard_host::spaces::state_dir(volume, space(AUDIT)).expect("its data"),
        held.journal_options(permguard_host_core::storage::journal::Options::default()),
    )
    .expect("the Audit Plane's store");
    audit
        .register(
            &Registered {
                identifier: permguard_core::identifier::PermguardId::parse(&format!(
                    "permguard://cluster.local/global/local-region/platform/host/{}",
                    HOST.hyphenated()
                ))
                .expect("a Host's identifier"),
                host_id: HOST,
                host_key: "sha256:host".to_owned(),
                credential_key: "thumbprint".to_owned(),
                plane_id: None,
                boot_id: [9; 16],
                generation: 1,
                operations: Some("{}".to_owned()),
                epoch: 0,
                earlier: None,
                at: 1_800_000_000,
            },
            &|| Ok(()),
        )
        .expect("the store answers")
        .expect("registered");
    audit.contact(&HOST, 1_800_000_000).expect("a contact");
    let name = "security:plane/control/tenant/platform/profile/native/zone/z1";
    let (key, tenant, zone) = TrailKey::parse(HOST, Some(SPACE), name).expect("a trail");
    let mut previous = permguard_host::audit::record::genesis();
    let mut records = Vec::new();
    for seq in 0..2 {
        let bytes = permguard_host::audit::record::AuditRecord {
            trail: name.to_owned(),
            seq,
            operation_id: None,
            phase: None,
            host_id: HOST,
            boot_id: [9; 16],
            plane_id: Some(SPACE),
            component: "catalog".to_owned(),
            action: "zone.created".to_owned(),
            principal: "system:catalog".to_owned(),
            issuer: None,
            resource: "plane/control/tenant/platform/profile/native/zone/z1".to_owned(),
            target: None,
            outcome: "ok".to_owned(),
            facts: std::collections::BTreeMap::new(),
            build: "9.9.9".to_owned(),
            config_revision: permguard_objects::digest::Digest::compute(b"settings"),
            at: 1_800_000_000 + seq,
            monotonic_offset: 0,
            previous: previous.clone(),
            audit_plane: None,
            key: None,
        }
        .encode()
        .expect("a record");
        previous = permguard_host::audit::record::digest_of(&bytes);
        records.push(KeptRecord {
            seq,
            at: 1_800_000_000 + seq,
            digest: previous.to_string(),
            bytes,
            security_seq: None,
            handover: None,
        });
    }
    let keep = permguard_audit_plane::store::Keep {
        trail: Trail {
            key,
            tenant,
            zone,
            start: Start::First,
            first_seq: 0,
            last_seq: 1,
            last_record: previous.to_string(),
            last_seal: None,
            seals: 0,
            bound: false,
        },
        expected: None,
        records,
        seals: Vec::new(),
    };
    audit
        .keep(&keep, &|| Ok(()))
        .expect("the store answers")
        .expect("kept");
    let refused = b"a batch that forked".to_vec();
    assert!(
        audit
            .quarantine(
                &Quarantined {
                    host_id: HOST,
                    digest: permguard_objects::digest::Digest::compute(&refused).to_string(),
                    size: refused.len() as u64,
                    arrived_at: 1_800_000_001,
                    reason: Reason::Fork {
                        trail: keep.trail.digest(),
                        space: None,
                        at_seq: 1,
                        record: None,
                    },
                    bytes: Some(refused),
                },
                Quota {
                    host: 1 << 20,
                    total: 1 << 20,
                },
            )
            .expect("the store answers"),
        "quarantined"
    );

    let inventory = permguard_inventory_plane::hosts::files::FileHosts::new(
        &permguard_host::spaces::state_dir(volume, space(INVENTORY)).expect("its data"),
    )
    .expect("the Inventory Plane's Hosts");
    let host_id = HOST.hyphenated();
    let report = permguard_host::inventory::Report {
        host: format!("permguard://cluster.local/global/local-region/platform/host/{host_id}"),
        host_id: HOST,
        boot_id: [9; 16],
        generation: permguard_host::inventory::Generation::Claim(1),
        sequence: 1,
        issued_at: 1_800_000_000,
        peer: None,
        spaces: Vec::new(),
        platform: permguard_host::inventory::PlatformStanding {
            digest: "sha256:5b7e".to_owned(),
            changed: None,
            unreachable: None,
        },
    };
    let step = permguard_inventory_plane::hosts::Step {
        keep: Some(permguard_inventory_plane::hosts::Kept {
            version: permguard_inventory_plane::hosts::VERSION,
            report: permguard_inventory_plane::views::ReportView::of(&report)
                .expect("a report of identifiers"),
            digest: "00".repeat(32),
            generation: 1,
            boot_id: Uuid::from_bytes([9; 16]).to_string(),
            sequence: 1,
            last_contact: 1_800_000_000,
            usage: Vec::new(),
            history: Vec::new(),
        }),
        ack: permguard_host::inventory::Ack {
            inventory_plane: INVENTORY.to_owned(),
            host_id: HOST,
            sequence: 1,
            digest: [0; 32],
            received_at: 1_800_000_000,
        },
    };
    inventory
        .change(HOST, &|_| Ok(step.clone()))
        .expect("the store answers")
        .expect("kept");
}

/// Restore and clone (the backup manifest and the scan cover every space under `spaces/`; `dr`
/// keeps the spaces): the Audit Plane's and the Inventory Plane's spaces, their state written by
/// their own stores, are in the manifest file by file; a damaged file of either refuses the
/// restore before anything is written; and a `dr` keeps both spaces byte for byte.
#[test]
fn the_manifest_and_the_scan_cover_the_audit_and_inventory_planes_and_a_dr_keeps_them() {
    let snapshot = Snapshot::new("shared-planes", "");
    let spaces = spaces_of(&snapshot.volume, &[AUDIT, INVENTORY]);
    shared_planes_state(&snapshot.volume, &spaces);
    let directory = |identifier: &str| {
        snapshot.volume.join(
            spaces
                .of(&permguard_core::identifier::PermguardId::parse(identifier).expect("parses"))
                .expect("its space")
                .directory(),
        )
    };
    let (audit, inventory) = (directory(AUDIT), directory(INVENTORY));
    let files = |space: &Path| -> Vec<String> {
        tree(space)
            .into_iter()
            .filter(|(path, _)| path.is_file())
            .map(|(path, _)| {
                path.strip_prefix(&snapshot.volume)
                    .expect("below the volume")
                    .to_str()
                    .expect("UTF-8")
                    .replace('\\', "/")
            })
            .collect()
    };
    let (audit_files, inventory_files) = (files(&audit), files(&inventory));
    let named = |files: &[String], what: &str| {
        files
            .iter()
            .find(|path| path.contains(what))
            .unwrap_or_else(|| panic!("no {what} among {files:?}"))
            .clone()
    };
    // The trail under its tenant; the quarantine, the contacts and the registrations, and the
    // Hosts' reports, at the space's root.
    let batch = named(&audit_files, "/batches/");
    assert!(batch.contains("/data/tenants/platform/hosts/"), "{batch}");
    for at_the_root in ["/data/quarantine/", "/data/hosts", "/data/registrations"] {
        named(&audit_files, at_the_root);
    }
    let report = named(&inventory_files, "/data/hosts/");

    // The manifest lists every file of both spaces.
    let listed: std::collections::BTreeSet<String> =
        permguard_host::operations::backup::inventory(&snapshot.volume, &Default::default())
            .expect("the inventory")
            .into_iter()
            .map(|entry| entry.path)
            .collect();
    for file in audit_files.iter().chain(&inventory_files) {
        assert!(listed.contains(file), "{file} is not in the manifest");
    }

    // The scan finds a damaged file of either, and nothing is planned.
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    for damaged in [&batch, &report] {
        let path = snapshot.volume.join(damaged);
        let kept = std::fs::read(&path).expect("reads");
        let mut bytes = kept.clone();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&path, &bytes).expect("damaged");
        let refused = snapshot.plan("dr", &plan);
        assert!(!refused.status.success());
        assert!(
            stderr(&refused).contains("damaged file")
                && stderr(&refused).contains(
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .expect("a name")
                ),
            "{}",
            stderr(&refused)
        );
        assert!(!plan.exists());
        std::fs::write(&path, &kept).expect("repaired");
    }

    // A `dr` keeps both spaces and what their Planes hold in them byte for byte; the Host may only
    // add its own audit of the space beside them.
    let state = |space: &Path| tree(&space.join("data"));
    let (audit_before, inventory_before) = (tree(&audit), tree(&inventory));
    let (audit_state, inventory_state) = (state(&audit), state(&inventory));
    json(&snapshot.plan("dr", &plan));
    json(&snapshot.restore("dr", &plan));
    kept_and_raised(&snapshot.volume, &spaces, "the restore");
    assert_eq!(state(&audit), audit_state, "the Audit Plane's state");
    assert_eq!(
        state(&inventory),
        inventory_state,
        "the Inventory Plane's state"
    );
    for (before, after) in [
        (audit_before, tree(&audit)),
        (inventory_before, tree(&inventory)),
    ] {
        for (path, bytes) in before {
            assert_eq!(after.get(&path), Some(&bytes), "{} kept", path.display());
        }
    }
}

/// WP-7.9: a `clone` restore is a new Host: the emergency reset gives it a new identity and the
/// old one retires, so nothing the snapshot's Host held is started under it.
#[test]
fn a_clone_restore_is_a_new_host() {
    let snapshot = Snapshot::new("clone", "");
    let host_id = snapshot.host_id();
    let plan = snapshot.dir.join("restore.plan");
    snapshot.claim(snapshot.boot().generation + 1);
    json(&snapshot.plan("clone", &plan));
    let restored = json(&snapshot.restore("clone", &plan));
    assert_eq!(restored["mode"], "clone");
    assert_eq!(restored["reset"]["old_host_id"], host_id.as_str());
    assert_ne!(restored["host_id"], host_id.as_str());
    assert_eq!(restored["host_id"], restored["reset"]["host_id"]);
    assert_eq!(
        snapshot.host_id(),
        restored["host_id"].as_str().expect("an id")
    );
    assert!(
        snapshot
            .volume
            .join(format!("host/identity/retired/{host_id}/INIT"))
            .is_file(),
        "the snapshot's identity retired"
    );
    assert_eq!(
        snapshot.marker().expect("recorded").mode,
        permguard_host::restore::Mode::Clone
    );
}

/// WP-7.9: the scan reads every object tree the server verifies: a damaged object refuses the
/// plan before anything is written.
#[test]
fn a_damaged_volume_is_not_restored() {
    let snapshot = Snapshot::new("damaged", "");
    snapshot.claim(snapshot.boot().generation + 1);
    let objects = snapshot.volume.join("spaces/0198f2aa-0000-7000-8000-000000000001/data/tenants/platform/zones/z1/ledgers/l1/objects/ab");
    std::fs::create_dir_all(&objects).expect("the tree");
    std::fs::write(objects.join("c".repeat(62)), b"not an object").expect("written");
    let plan = snapshot.dir.join("restore.plan");
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("damaged file"),
        "{}",
        stderr(&refused)
    );
    assert!(!plan.exists());
}

/// WP-7.9: under dual control a restore needs an approval no offline volume can collect yet:
/// it is refused before anything is written.
#[test]
fn under_dual_control_a_restore_is_refused() {
    let snapshot = Snapshot::new(
        "dual",
        "assurance:\n  added_controls: [operations.dual_control]\n",
    );
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("dual control"),
        "{}",
        stderr(&refused)
    );
    assert!(!plan.exists());
}

/// D-890 (Restore and clone: `recovery_uncertain` "serves only on the operator's confirmation …
/// under `regulated`, `operations.dual_control`"): under dual control `--accept-risk` records a plan
/// naming the space, the last number it holds, why and who, and settles nothing; the operator who
/// planned it cannot approve it; another operator's `restore reconcile approve <plan>` settles the
/// space as `risk_accepted`, both named, and opens its next epoch.
#[test]
fn under_dual_control_accepting_a_restores_risk_is_a_plan_another_operator_approves() {
    let snapshot = Snapshot::new("risk-plan", "");
    let spaces = spaces_of(&snapshot.volume, &[AUTHORITY, CONTROL]);
    let control = spaces
        .of(&permguard_core::identifier::PermguardId::parse(CONTROL).expect("parses"))
        .expect("held")
        .plane_id();
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("dr", &plan));
    json(&snapshot.restore("dr", &plan));
    // Dual control from here on; no Audit Plane answers: nothing is proved.
    let config = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    std::fs::write(
        &snapshot.config,
        format!("assurance:\n  added_controls: [operations.dual_control]\n{config}"),
    )
    .expect("the configuration writes");

    let planned = snapshot.run(&[
        "restore",
        "reconcile",
        "--accept-risk",
        "the Audit Plane was lost",
        "--operator",
        "mario",
    ]);
    assert!(!planned.status.success(), "nothing settled yet");
    let reports: serde_json::Value = serde_json::from_slice(&planned.stdout)
        .unwrap_or_else(|error| panic!("the reports: {error}: {}", stderr(&planned)));
    let reports = reports.as_array().expect("a report a space");
    assert!(
        reports.iter().all(|space| space["state"] == "risk_planned"),
        "{reports:?}"
    );
    let marker = snapshot.marker().expect("recorded");
    assert!(marker.awaits(control), "a plan settles nothing");
    let held = marker
        .plans
        .iter()
        .find(|held| held.plane_id == control)
        .expect("the Control Plane's plan");
    assert_eq!(
        (held.reason.as_str(), held.operator.as_str()),
        ("the Audit Plane was lost", "mario")
    );
    let lost = permguard_host::restore::reconcile::Finding::AuditPlaneUnavailable;
    let found = held.found.as_ref().map(|found| found.finding);
    assert_eq!(found, Some(lost), "what was found, beside the reason");
    let plan_id = reports
        .iter()
        .find(|space| space["plane_id"] == control.to_string())
        .and_then(|space| space["plan"].as_str())
        .expect("the plan named")
        .to_owned();

    let same = snapshot.run(&[
        "restore",
        "reconcile",
        "approve",
        &plan_id,
        "--operator",
        "mario",
    ]);
    assert!(!same.status.success());
    assert!(stderr(&same).contains("dual_control"), "{}", stderr(&same));
    assert!(snapshot.marker().expect("recorded").awaits(control));

    let approved = json(&snapshot.run(&[
        "restore",
        "reconcile",
        "approve",
        &plan_id,
        "--operator",
        "lucia",
    ]));
    assert_eq!(approved[0]["state"], "risk_accepted", "{approved}");
    assert_eq!(approved[0]["finding"], lost.as_str(), "{approved}");
    let marker = snapshot.marker().expect("recorded");
    assert!(!marker.awaits(control));
    let settled = marker.settled(control).expect("settled");
    assert_eq!(settled.settlement.as_str(), "risk_accepted");
    assert_eq!(settled.by, "lucia");
    assert!(
        matches!(&settled.settlement, permguard_host::restore::Settlement::RiskAccepted { reason, found: Some(found) }
            if reason.contains("mario") && found.finding == lost),
        "{settled:?}"
    );
    assert_eq!(
        settled.watermark.map(|seq| seq.epoch()),
        Some(1),
        "the next epoch opened"
    );
    assert!(marker.plans.iter().all(|held| held.plane_id != control));
}

/// A shared backend nothing answers at.
const UNREACHABLE_BACKEND: &str = "storage:\n  backend: postgresql-s3\n  postgresql:\n    \
     host: 127.0.0.1\n    port: 1\n    database: permguard\n    user: permguard\n  s3:\n    \
     endpoint: https://127.0.0.1:1\n    region: eu-west-1\n    bucket: permguard\n    \
     access_key: AKIA\n    secret_ref: s3-secret\n";

/// Every offline command that reads `runtime.planes` of a server on a shared backend, each with what
/// it needs to get as far as the configuration, its files below `dir`.
fn commands_on_a_backend(dir: &Path) -> Vec<Vec<String>> {
    let file = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).expect("the file");
        path.to_str().expect("a path").to_owned()
    };
    let unread = file("unread", "unread");
    let bundle = file(
        "bundle.yaml",
        "version: 1\ntenant: platform\nidentity_sources: []\nidentities: []\n",
    );
    let out = dir.join("out");
    let out = out.to_str().expect("a path");
    let fingerprint = "ab".repeat(32);
    let space = "0198f2aa-0000-7000-8000-000000000001";
    [
        &["host", "identity", "provision", "--if-missing"][..],
        &["host", "grants", "bootstrap", "--fingerprint", &fingerprint][..],
        &["host", "audit", "copy", "--out", out][..],
        &["host", "spaces", "remove", "--space", space][..],
        &["authority", "bootstrap", "--file", &bundle][..],
        &["database", "status"][..],
        &["database", "plan"][..],
        &["database", "migrate", "--backup", "snap-1"][..],
        &["evidence", "rotate-cursor-root", "--store", "decisions"][..],
        &["migrate", "import"][..],
        &[
            "backup",
            "verify",
            "--manifest",
            &unread,
            "--bundle",
            &keys_bundle(dir),
            "--pin",
            "sha256:ab",
        ][..],
        &[
            "restore", "plan", "--mode", "dr", "--reason", "a drill", "--out", out,
        ][..],
        &["restore", "run", "--mode", "dr", "--confirm-file", &unread][..],
        &["restore", "reconcile"][..],
    ]
    .map(|args| args.iter().map(|&arg| arg.to_owned()).collect())
    .into()
}

/// A keys bundle whose form is right and whose content nothing signed, in a file below `dir`.
fn keys_bundle(dir: &Path) -> String {
    let path = dir.join("keys.json");
    std::fs::write(&path, r#"{"manifest":"AAAA","items":[]}"#).expect("the bundle");
    path.to_str().expect("a path").to_owned()
}

/// The configuration of `snapshot` on [`UNREACHABLE_BACKEND`], its working directory the volume,
/// which is where an import reads the volume's Planes, and then `sections`.
fn on_an_unreachable_backend(text: &str, snapshot: &Snapshot, sections: &str) {
    let config = format!(
        "{text}{UNREACHABLE_BACKEND}working_dir: {}\n{sections}",
        snapshot.volume.display()
    );
    std::fs::write(&snapshot.config, config).expect("the configuration writes");
}

/// The tables on a shared backend are those of the Planes the server runs: every offline command
/// that checks them asks the configuration which those are, and one that does not name them is a
/// usage error, exit 64, before the database is asked for anything and with the volume as it was.
#[test]
fn an_offline_command_on_a_backend_asks_which_planes_the_server_runs() {
    let snapshot = Snapshot::new("planes-unnamed", "");
    let text = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    let authority = format!(
        "authorityPlane:\n{}",
        credential::section_of(AUTHORITY, &snapshot.dir)
    );
    on_an_unreachable_backend(&text, &snapshot, &authority);
    let before = tree(&snapshot.volume);
    for args in commands_on_a_backend(&snapshot.dir) {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let refused = snapshot.run(&args);
        let said = stderr(&refused);
        assert_eq!(refused.status.code(), Some(64), "{args:?}: {said}");
        assert!(
            said.contains("name them in `runtime.planes`"),
            "{args:?}: {said}"
        );
    }
    // Named, and without the Control Plane, whose stores a rotation acts on.
    on_an_unreachable_backend(&text, &snapshot, "runtime:\n  planes: [authority]\n");
    let refused = snapshot.run(&["evidence", "rotate-cursor-root", "--store", "events"]);
    let said = stderr(&refused);
    assert_eq!(refused.status.code(), Some(64), "{said}");
    assert!(
        said.contains("the Control Plane, which the configuration does not serve"),
        "{said}"
    );
    assert!(!snapshot.dir.join("out").exists());
    assert_eq!(tree(&snapshot.volume), before, "the volume is as it was");
}

/// A name of `runtime.planes` this command line does not know is another product's Plane, or one
/// misspelt: every offline command that reads them on a backend says it, once, before whatever it
/// then meets, and refuses nothing for it.
#[test]
fn an_offline_command_warns_of_a_plane_it_does_not_know() {
    let snapshot = Snapshot::new("planes-not-known", "");
    let text = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    let serving = format!(
        "controlPlane:\n  public: {{ http: {{ addr: 127.0.0.1:6443 }} }}\n\
         authorityPlane:\n  public: {{ http: {{ addr: 127.0.0.1:8443 }} }}\n{}",
        credential::section_of(AUTHORITY, &snapshot.dir)
    );
    let outcome = |planes: &str| {
        let sections = format!("runtime:\n  planes: {planes}\n{serving}");
        on_an_unreachable_backend(&text, &snapshot, &sections);
        let mut ran = Vec::new();
        for args in commands_on_a_backend(&snapshot.dir) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = snapshot.run(&args);
            ran.push((args.join(" "), output.status.code(), stderr(&output)));
        }
        ran
    };
    let known = outcome("[authority, control]");
    let with_others = outcome("[authority, contrl, control, edge]");
    for ((args, code, said), (_, expected, without)) in with_others.iter().zip(&known) {
        assert_eq!(code, expected, "{args}: {said}");
        assert!(!without.contains("does not know"), "{args}: {without}");
        let warned: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("does not know"))
            .collect();
        assert_eq!(warned.len(), 1, "{args}: {said}");
        assert!(
            warned[0].starts_with("warning: `runtime.planes` names `contrl`, `edge`,"),
            "{args}: {said}"
        );
    }
}

/// An import carries a Host whole: with a configuration that does not serve the Plane of a space the
/// volume holds, whether `runtime.planes` leaves it out or it has no listener, it is a usage error,
/// exit 64, before the database is asked for anything and with the volume as it was. The refusal
/// names the space and each way out.
#[test]
fn an_import_is_refused_a_space_of_a_plane_not_served() {
    let snapshot = Snapshot::new("import-not-served", "");
    let text = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    let space = spaces_of(&snapshot.volume, &[AUTHORITY])
        .iter()
        .next()
        .expect("its space")
        .plane_id();
    let before = tree(&snapshot.volume);
    for planes in ["[control]", "[control, authority]"] {
        let sections = format!("runtime:\n  planes: {planes}\n");
        on_an_unreachable_backend(&text, &snapshot, &sections);
        let refused = snapshot.run(&["migrate", "import"]);
        let said = stderr(&refused);
        assert_eq!(refused.status.code(), Some(64), "{planes}: {said}");
        for told in [
            AUTHORITY,
            "`authority` in `runtime.planes`",
            "with a listener",
            &format!(
                "`permguard host spaces remove --volume {} --space {space}`",
                in_an_error(&snapshot.volume)
            ),
            // Beside one that names a backend, it would act on the database.
            "without `--server-config`",
        ] {
            assert!(said.contains(told), "{planes}: `{told}` in {said}");
        }
        assert_eq!(tree(&snapshot.volume), before, "the volume is as it was");
    }
}

/// A Host runs several Control Planes and several Data Planes, each kind's section then a list, one
/// entry per space. Every offline command that reads the server's configuration reads that one as
/// it reads the configuration of a Host that runs one of each, over a volume and over a shared
/// backend: the same outcome, and never a configuration it cannot read.
#[test]
fn an_offline_command_reads_the_lists_of_several_planes() {
    let outcomes = |name: &str, sections: &str| {
        let snapshot = Snapshot::new(name, "");
        let text = std::fs::read_to_string(&snapshot.config).expect("the configuration");
        let volume = format!(
            "{text}{sections}authorityPlane:\n  public: {{ http: {{ addr: 127.0.0.1:8443 }} }}\n{}\
             working_dir: {}\n",
            credential::section_of(AUTHORITY, &snapshot.dir),
            snapshot.volume.display()
        );
        let shared = format!("{volume}{UNREACHABLE_BACKEND}");
        let mut said = Vec::new();
        for (backend, text) in [("volume", &volume), ("shared", &shared)] {
            std::fs::write(&snapshot.config, text).expect("the configuration writes");
            for args in commands_on_a_backend(&snapshot.dir) {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                let ran = snapshot.run(&args);
                let error = stderr(&ran);
                said.push((backend, args.join(" "), ran.status.code(), error));
            }
        }
        // What names the test's own directory is no part of the outcome.
        let own = snapshot.dir.to_str().expect("a path").to_owned();
        let own_in_an_error = in_an_error(&snapshot.dir);
        said.into_iter()
            .map(|(backend, args, code, error)| {
                (
                    backend,
                    args.replace(&own, ""),
                    code,
                    error.replace(&own_in_an_error, "").replace(&own, ""),
                )
            })
            .collect::<Vec<_>>()
    };
    let one = outcomes(
        "one-of-each",
        "runtime:\n  planes: [authority, control, data]\n\
         controlPlane:\n  public: { http: { addr: 127.0.0.1:6443 } }\n\
         dataPlane:\n  public: { http: { addr: 127.0.0.1:7443 } }\n",
    );
    let several = outcomes(
        "several-of-each",
        "runtime:\n  planes: [authority, control, data]\n\
         controlPlane:\n  - public: { http: { addr: 127.0.0.1:6443 } }\n  \
           - public: { http: { addr: 127.0.0.1:6444 } }\n\
         dataPlane:\n  - public: { http: { addr: 127.0.0.1:7443 } }\n  \
           - public: { http: { addr: 127.0.0.1:7444 } }\n",
    );
    for (several, one) in several.iter().zip(&one) {
        assert_eq!(several, one);
    }
    // None of them is one it cannot read: over the backend each gets as far as the database, which
    // does not answer; over the volume each does its work, or says what the volume lacks for it.
    for (backend, args, code, said) in &one {
        let expected = match (*backend, args.as_str()) {
            ("shared", _) => 69,
            (_, args) if args.starts_with("backup verify") => 2,
            (_, args)
                if args.starts_with("host identity provision")
                    || args.starts_with("host grants bootstrap") =>
            {
                0
            }
            _ => 64,
        };
        assert_eq!(*code, Some(expected), "{backend}: {args}: {said}");
    }
}

/// Restore and clone on `postgresql-s3`: with the configuration of a server that keeps its state in
/// its database and its bucket, a restore restores them, never the volume it is also given; the
/// database does not answer here, so nothing is planned and the volume is as it was.
#[test]
fn a_restore_of_a_backend_with_no_volume_goes_to_its_database() {
    let snapshot = Snapshot::new("no-volume", "");
    snapshot.claim(snapshot.boot().generation + 1);
    let mut config = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    config.push_str(UNREACHABLE_BACKEND);
    config.push_str("runtime:\n  planes: [control]\n");
    std::fs::write(&snapshot.config, config).expect("the configuration writes");
    let before = tree(&snapshot.volume);
    let plan = snapshot.dir.join("restore.plan");
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("opening the `postgresql-s3` storage backend"),
        "{}",
        stderr(&refused)
    );
    assert!(!plan.exists());
    assert_eq!(tree(&snapshot.volume), before, "the volume is as it was");
}

/// BUG-0347: with the configuration of a server that keeps its state in its database and its
/// bucket, no offline command acts on the volume it is also given. The holds and an identity reset
/// are refused `storage_backend_unsupported`; a provisioning and a
/// bootstrap go to the database, which does not answer here; the import, whose work is to move a
/// volume into that backend, is not refused for it. The volume is as it was.
#[test]
fn a_backend_with_no_volume_leaves_the_volume_it_is_given_alone() {
    let snapshot = Snapshot::new("no-volume-host", "");
    let mut config = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    config.push_str(UNREACHABLE_BACKEND);
    config.push_str("runtime:\n  planes: [control]\n");
    std::fs::write(&snapshot.config, config).expect("the configuration writes");
    let before = tree(&snapshot.volume);
    let plan = snapshot.dir.join("reset.plan");
    let plan_path = plan.to_str().expect("a path");
    let unsupported: [&[&str]; 4] = [
        &[
            "host",
            "holds",
            "add",
            "--resource",
            "plane/control",
            "--owner",
            "legal",
            "--reason",
            "an incident",
            "--review-at",
            "2099-01-01T00:00:00Z",
        ],
        &["host", "holds", "list"],
        &["host", "holds", "verify"],
        &[
            "host", "identity", "reset", "plan", "--reason", "lost", "--out", plan_path,
        ],
    ];
    for args in unsupported {
        let refused = snapshot.run(args);
        assert!(!refused.status.success(), "{args:?}");
        assert!(
            stderr(&refused).contains(permguard_core::codes::storage::BACKEND_UNSUPPORTED),
            "{args:?}: {}",
            stderr(&refused)
        );
    }
    for args in [
        &["host", "identity", "provision", "--if-missing"][..],
        &[
            "host",
            "grants",
            "bootstrap",
            "--fingerprint",
            &"ab".repeat(32),
        ][..],
    ] {
        let refused = snapshot.run(args);
        assert!(!refused.status.success(), "{args:?}");
        assert!(
            stderr(&refused).contains("opening the `postgresql-s3` storage backend"),
            "{args:?} goes to the database: {}",
            stderr(&refused)
        );
    }
    let import = snapshot.run(&["migrate", "import"]);
    assert!(
        !stderr(&import).contains(permguard_core::codes::storage::BACKEND_UNSUPPORTED),
        "the import is refused for the backend it imports into: {}",
        stderr(&import)
    );
    assert!(!plan.exists());
    assert_eq!(tree(&snapshot.volume), before, "the volume is as it was");
}

/// WP-7.9: the run scans again: damage found after the plan refuses it before the plan is spent
/// or anything recorded.
#[test]
fn damage_after_the_plan_refuses_the_run() {
    let snapshot = Snapshot::new("damaged-run", "");
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("dr", &plan));
    let objects = snapshot.volume.join("spaces/0198f2aa-0000-7000-8000-000000000001/data/tenants/platform/zones/z1/ledgers/l1/objects/ab");
    std::fs::create_dir_all(&objects).expect("the tree");
    std::fs::write(objects.join("c".repeat(62)), b"not an object").expect("written");
    let refused = snapshot.restore("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("damaged file"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(snapshot.marker(), None);
    // The plan is unspent: repaired, the volume restores under it.
    std::fs::remove_dir_all(
        snapshot
            .volume
            .join("spaces/0198f2aa-0000-7000-8000-000000000001/data/tenants/platform/zones/z1"),
    )
    .expect("repaired");
    json(&snapshot.restore("dr", &plan));
}

/// WP-7.9: the run opens every ring before its first write: a ring whose private key is gone
/// refuses the run, the plan unspent and nothing recorded.
#[test]
fn a_missing_ring_key_refuses_the_run_before_any_write() {
    let snapshot = Snapshot::new("keys", "");
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("clone", &plan));
    let private = snapshot.volume.join("host/keys/operations/private");
    let moved = snapshot.dir.join("private");
    std::fs::rename(&private, &moved).expect("the key moved away");
    let refused = snapshot.restore("clone", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("the key rings"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(snapshot.marker(), None);
    // Unspent: the key back, the restore runs under the same plan.
    std::fs::rename(&moved, &private).expect("the key back");
    json(&snapshot.restore("clone", &plan));
}

/// Lays out what a snapshot taken inside the barrier holds (TS-5): a backup still `prepared`, its
/// manifest binding `recovery_key_id`.
fn prepared_backup(snapshot: &Snapshot, recovery_key_id: Option<&str>) {
    use permguard_host::operations::backup::{self, SnapshotManifest, State};

    let held = snapshot.held();
    let backups = held
        .host()
        .subdir(backup::DIRECTORY, true)
        .expect("backups");
    let dir = backups.subdir("0190aaaa", true).expect("the backup");
    let manifest = SnapshotManifest {
        operation_id: [1; 16],
        volume_id: held.id(),
        host_id: HostId::from_bytes([3; 16]),
        revisions: std::collections::BTreeMap::from([("mutations".to_owned(), 1)]),
        roots: Vec::new(),
        at: 1_800_000_000,
        inventory_digest: [0; 32],
        recovery_key_id: recovery_key_id.map(str::to_owned),
        encryption_profile: Some("aes-256-gcm".to_owned()),
    };
    // Read unverified by the restore: any signature bytes do.
    let envelope = permguard_objects::cose::Sign1::sign_with(
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
        permguard_core::domains::protected::SNAPSHOT_MANIFEST,
        b"kid",
        manifest.encode().expect("encodes"),
        |_| Ok(vec![0; 64]),
    )
    .expect("signs")
    .encode()
    .expect("encodes");
    permguard_host_core::storage::write::replace_bytes(&dir, backup::MANIFEST, &envelope)
        .expect("the manifest");
    backup::write_state(
        &dir,
        &State {
            state: backup::PREPARED.to_owned(),
            at: 1_800_000_000,
            snapshot_id: None,
        },
    )
    .expect("the state");
}

/// Names `key` as the backups' recovery key in the snapshot's server configuration, or none.
fn recovery_key(snapshot: &Snapshot, key: Option<&str>) {
    let text = std::fs::read_to_string(&snapshot.config).expect("reads");
    // The backup section is the last one, when it is there.
    let mut text = text
        .split_once("  backup:\n")
        .map_or(text.as_str(), |(kept, _)| kept)
        .to_owned();
    if let Some(key) = key {
        text.push_str(&format!("  backup:\n    recovery_key: {key}\n"));
    }
    std::fs::write(&snapshot.config, text).expect("writes");
}

/// TS-5: a restore proceeds only with the recovery key the snapshot's manifest binds: none, or
/// another, is refused before anything is written, the plan never issued; the right one plans and
/// runs.
#[test]
fn a_restore_needs_the_recovery_key_the_snapshot_binds() {
    let snapshot = Snapshot::new("recovery-key", "");
    let secrets = snapshot.dir.join("secrets");
    std::fs::write(secrets.join("other"), b"another recovery key").expect("another key");
    let bound = permguard_host::operations::backup::recovery_key_id(RECOVERY_KEY);
    prepared_backup(&snapshot, Some(&bound));
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");

    recovery_key(&snapshot, None);
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("recovery_key_missing"),
        "{}",
        stderr(&refused)
    );
    assert!(!plan.exists(), "no plan issued");

    recovery_key(&snapshot, Some("other"));
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("recovery_key_mismatch"),
        "{}",
        stderr(&refused)
    );
    assert!(stderr(&refused).contains(&bound), "{}", stderr(&refused));
    assert!(!plan.exists(), "no plan issued");

    recovery_key(&snapshot, Some("recovery"));
    json(&snapshot.plan("dr", &plan));
    json(&snapshot.restore("dr", &plan));
    assert!(snapshot.marker().is_some(), "restored");
}

/// TS-5: the run checks the key again: a configuration changed after the plan to another key
/// refuses the run, the plan unspent and nothing recorded.
#[test]
fn a_wrong_recovery_key_refuses_the_run_before_any_write() {
    let snapshot = Snapshot::new("recovery-key-run", "");
    let secrets = snapshot.dir.join("secrets");
    std::fs::write(secrets.join("other"), b"another recovery key").expect("another key");
    let bound = permguard_host::operations::backup::recovery_key_id(RECOVERY_KEY);
    prepared_backup(&snapshot, Some(&bound));
    snapshot.claim(snapshot.boot().generation + 1);
    let plan = snapshot.dir.join("restore.plan");
    recovery_key(&snapshot, Some("recovery"));
    json(&snapshot.plan("dr", &plan));
    recovery_key(&snapshot, Some("other"));
    let refused = snapshot.restore("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("recovery_key_mismatch"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(snapshot.marker(), None, "nothing recorded");
}

/// CL Offline restore ("every durable step of a restore has a crash point") and CL Verification
/// (crash points for reconciliation): a `dr` restore run crashed at every named crash point it
/// passes, at its first and second pass, ends restored once, by the procedure its refusal names.
/// Every round restores a copy of one snapshot, its claim raised and its plan made as an operator
/// makes them. A `clone` interrupted inside its identity's reset is not recovered so (D-WP38-12).
#[cfg(all(unix, feature = "crash-points"))]
mod crashing {
    use super::*;

    use permguard_host_core::storage::crash::{CRASH_AT, CRASH_HIT, POINTS};

    impl Snapshot {
        /// `restore run` aborted at `point`'s `hit`-th pass; whether it died of that abort.
        fn restore_crashed(&self, mode: &str, plan: &Path, point: &str, hit: u64) -> bool {
            use std::os::unix::process::ExitStatusExt as _;
            let output = Command::new(env!("CARGO_BIN_EXE_permguard"))
                .arg("-w")
                .arg(&self.dir)
                .arg("-o")
                .arg("json")
                .args(["restore", "run", "--mode", mode, "--confirm-file"])
                .arg(plan)
                .arg("--volume")
                .arg(&self.volume)
                .arg("--server-config")
                .arg(&self.config)
                .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
                .env("NO_COLOR", "1")
                .env(CRASH_AT, point)
                .env(CRASH_HIT, hit.to_string())
                .output()
                .expect("the binary runs");
            if output.status.signal() == Some(6) {
                return true;
            }
            assert!(
                output.status.success(),
                "{point} pass {hit}: the run failed otherwise: {}",
                stderr(&output)
            );
            false
        }
    }

    /// `restore run --mode <mode>` aborted at every named crash point of the storage library, at
    /// its first and second pass, each round on a copy of `base` whose claim was raised and plan
    /// made; then the procedure the state names, and `ended` judges the round, given the copy, the
    /// plan that ran and where it crashed. Answers how many rounds crashed.
    fn crash_round(
        base: &Snapshot,
        mode: &str,
        ended: impl Fn(&Snapshot, &serde_json::Value, &str),
    ) -> usize {
        let mut crashed = 0;
        for point in POINTS {
            for hit in 1..=2 {
                let round = base.copied(&format!("crash-{mode}-{}-{hit}", point.replace('.', "-")));
                let mut claimed = round.boot().generation + 1;
                round.claim(claimed);
                let plan = round.dir.join("restore.plan");
                let mut planned = json(&round.plan(mode, &plan));
                if !round.restore_crashed(mode, &plan, point, hit) {
                    let _ = std::fs::remove_dir_all(&round.dir);
                    continue;
                }
                crashed += 1;
                let at = format!("{mode}: {point} pass {hit}");

                // A `clone` stopped once its receipt was spent: nothing starts on the Host, and
                // the same command with the same receipt completes it (D-1166).
                let under_way = permguard_host::restore::under_way(
                    &permguard_host::restore::VolumeRestore(&round.held()),
                )
                .expect("reads");
                if let Some(spent) = under_way {
                    let refused = permguard_host::restore::serving_refused(&round.held())
                        .expect("reads")
                        .unwrap_or_else(|| panic!("{at}: a start is refused"));
                    assert!(
                        refused.contains("`restore run --mode clone`"),
                        "{at}: {refused}"
                    );
                    let resumed = round.restore(mode, &plan);
                    assert!(resumed.status.success(), "{at}: {}", stderr(&resumed));
                    let resumed = json(&resumed);
                    assert_eq!(
                        resumed["resumed_after"].as_str(),
                        Some(spent.step.as_str()),
                        "{at}: {resumed}"
                    );
                } else {
                    // The same command again: it finishes the restore, or the marker it left
                    // already records it and refuses a second one. A run that crashed after its
                    // open of the identity recorded a boot is refused until the operator fences
                    // the volume again and plans again, as the refusal says: then that run
                    // restores it.
                    let again = round.restore(mode, &plan);
                    if !again.status.success() {
                        let said = stderr(&again);
                        if said.contains("raise it again with `volume claim` and plan again") {
                            claimed += 1;
                            round.claim(claimed);
                            let replanned = round.dir.join("restore-again.plan");
                            planned = json(&round.plan(mode, &replanned));
                            json(&round.restore(mode, &replanned));
                        } else {
                            assert!(said.contains("the Host was restored"), "{at}: {said}");
                        }
                    }
                }
                let marker = round
                    .marker()
                    .unwrap_or_else(|| panic!("{at}: restored once, the marker recorded"));
                assert_eq!(marker.mode.as_str(), mode, "{at}");
                assert_eq!(
                    hex(&marker.plan_id),
                    planned["plan_id"].as_str().expect("an id"),
                    "{at}: the marker names the plan run"
                );
                ended(&round, &planned, &at);
                let _ = std::fs::remove_dir_all(&round.dir);
            }
        }
        crashed
    }

    #[test]
    fn every_crash_point_of_a_dr_restore_run_recovers_to_one_restore() {
        use permguard_host::composition::{AUTHORITY_TOKENS, AUTHORITY_TRUST};
        use permguard_host::keys::record::State;
        let base = Snapshot::new("crash-base", "");
        let spaces = spaces_of(&base.volume, &[AUTHORITY, CONTROL, DATA]);
        let published = [AUTHORITY_TOKENS, AUTHORITY_TRUST].map(|set| {
            let (_, keys) = base.authority_keys(set, true);
            (set, keys[0].0.clone())
        });
        let control = spaces
            .of(&permguard_core::identifier::PermguardId::parse(CONTROL).expect("parses"))
            .expect("held")
            .plane_id();
        let crashed = crash_round(&base, "dr", |round, _, at| {
            kept_and_raised(&round.volume, &spaces, at);
            let marker = round.marker().expect("recorded");
            assert!(marker.awaits(control), "{at}: the Control Plane awaits");
            let instant = registry_of(&round.volume).floors().of("authority.trust");
            for (set, kid) in &published {
                // Maintained as at the next start: a run stopped between the revocation and its
                // successor leaves a set with no key, which opens its next one.
                let (epoch, keys) = round.authority_keys(*set, true);
                assert!(epoch > instant, "{at}: {epoch}, above {instant}");
                assert!(keys.contains(&(kid.clone(), State::Revoked)), "{at}");
                let left: Vec<_> = keys
                    .iter()
                    .filter(|(_, state)| state.is_published())
                    .collect();
                assert!(
                    left.len() == 1 && left[0].1 == State::Active,
                    "{at}: {keys:?}"
                );
            }
        });
        assert!(
            crashed >= 4,
            "only {crashed} rounds crashed: the points are not on the run's path"
        );
    }

    /// D-1166 (Restore and clone: `clone` starts no copied space; SEC-007; CL Offline restore):
    /// a `clone` run aborted at every crash point ends in one clone. A run stopped before it spent
    /// its receipt is run again, or planned again, as a `dr` is; one stopped after is completed by
    /// the same receipt, and until then no start is served. Every round ends with the marker
    /// naming the plan run, every copied space retired, one identity reset, the snapshot's, and
    /// the Host starting once under its new identity.
    #[test]
    fn every_crash_point_of_a_clone_restore_run_recovers_to_one_clone() {
        let base = Snapshot::new("crash-clone-base", "");
        let spaces = spaces_of(&base.volume, &[CONTROL, DATA]);
        let snapshot_host = base.host_id();
        let crashed = crash_round(&base, "clone", |round, _, at| {
            assert!(registry_of(&round.volume).is_empty(), "{at}: the registry");
            for space in spaces.iter() {
                assert!(
                    !round.volume.join(space.directory()).exists(),
                    "{at}: {} retired",
                    space.directory()
                );
            }
            let retired: Vec<String> =
                std::fs::read_dir(round.volume.join("host/identity/retired"))
                    .expect("the retired identities")
                    .map(|entry| entry.expect("listed").file_name().to_string_lossy().into())
                    .collect();
            assert_eq!(retired, vec![snapshot_host.clone()], "{at}: one reset");
            assert_eq!(
                permguard_host::restore::serving_refused(&round.held()).expect("reads"),
                None,
                "{at}: the clone is served"
            );
            let boot = round.volume.join("host/identity/BOOT");
            let before = std::fs::read(&boot).ok();
            round.start();
            assert_ne!(round.host_id(), snapshot_host, "{at}: a new Host");
            assert_ne!(
                std::fs::read(&boot).ok(),
                before,
                "{at}: started once, its start recorded"
            );
        });
        assert!(
            crashed >= 20,
            "only {crashed} rounds crashed: the points are not on the run's path"
        );
    }

    /// The Host's own security records on `volume`, every day of its trail.
    fn host_security_records(volume: &Path) -> Vec<permguard_host::audit::record::AuditRecord> {
        use permguard_host::audit::trail;
        let security = volume
            .join("host/audit/trails/security")
            .join(trail::resource_digest(permguard_host::audit::HOST));
        let dir = permguard_host_core::storage::Dir::open(&security).expect("the Host's trail");
        trail::days(&dir)
            .expect("listed")
            .iter()
            .flat_map(|day| trail::read_day(&dir, day).expect("read"))
            .collect()
    }

    /// D-1166: a `clone` run stopped inside its identity reset leaves a Host nothing starts on and
    /// no other restore runs on: a start, a plan of any mode, the receipt as another mode and
    /// another receipt are refused, each naming the run to complete. The same receipt completes
    /// it, from the step it reached, no step twice and no new approval: the reset it stopped
    /// inside completed, the marker written, the resumption recorded in the Host's trail.
    #[test]
    fn a_clone_stopped_inside_its_identity_reset_is_completed_by_its_receipt_alone() {
        let snapshot = Snapshot::new("clone-stopped", "");
        let spaces = spaces_of(&snapshot.volume, &[CONTROL, DATA]);
        let snapshot_host = snapshot.host_id();
        let mut claimed = snapshot.boot().generation + 1;
        snapshot.claim(claimed);
        let plan = snapshot.dir.join("restore.plan");
        let planned = json(&snapshot.plan("clone", &plan));
        assert!(
            snapshot.restore_crashed("clone", &plan, "identity.reset_marked", 1),
            "the run stops inside the reset"
        );
        let spent = permguard_host::restore::under_way(&permguard_host::restore::VolumeRestore(
            &snapshot.held(),
        ))
        .expect("reads")
        .expect("a clone under way");
        assert_eq!(spent.step, permguard_host::restore::Step::SpacesRetired);
        assert!(
            registry_of(&snapshot.volume).is_empty(),
            "retired before the reset"
        );

        let refused = permguard_host::restore::serving_refused(&snapshot.held())
            .expect("reads")
            .expect("no start");
        assert!(refused.contains("restore run --mode clone"), "{refused}");
        claimed += 1;
        snapshot.claim(claimed);
        for mode in ["dr", "clone", "forensic"] {
            let other = snapshot.dir.join(format!("{mode}.plan"));
            let said = stderr(&snapshot.plan(mode, &other));
            assert!(
                said.contains("only `restore run --mode clone`"),
                "{mode}: {said}"
            );
            assert!(!other.exists(), "{mode}: no receipt written");
        }
        let said = stderr(&snapshot.restore("dr", &plan));
        assert!(said.contains("only `restore run --mode clone`"), "{said}");
        let forged = snapshot.dir.join("forged.plan");
        let mut bytes = std::fs::read(&plan).expect("the receipt");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&forged, bytes).expect("written");
        let said = stderr(&snapshot.restore("clone", &forged));
        assert!(said.contains("only `restore run --mode clone`"), "{said}");
        assert_eq!(snapshot.marker(), None, "nothing ran");

        let resumed = json(&snapshot.restore("clone", &plan));
        assert_eq!(resumed["resumed_after"], "spaces_retired", "{resumed}");
        assert_eq!(resumed["plan_id"], planned["plan_id"]);
        assert_eq!(resumed["reset"]["old_host_id"], snapshot_host.as_str());
        assert_eq!(
            snapshot.host_id(),
            resumed["host_id"].as_str().expect("an id")
        );
        assert_ne!(snapshot.host_id(), snapshot_host);
        let marker = snapshot.marker().expect("recorded");
        assert_eq!(marker.mode, permguard_host::restore::Mode::Clone);
        assert_eq!(
            hex(&marker.plan_id),
            planned["plan_id"].as_str().expect("an id")
        );
        assert_eq!(marker.generation, claimed);
        for space in spaces.iter() {
            assert!(!snapshot.volume.join(space.directory()).exists());
        }
        {
            let held = snapshot.held();
            let done = permguard_host::restore::VolumeRestore(&held);
            let spent = permguard_host::restore::RestoreStore::spent(&done)
                .expect("reads")
                .expect("kept");
            assert_eq!(spent.step, permguard_host::restore::Step::IdentityReset);
            assert_eq!(spent.resumed, 1);
            assert_eq!(
                permguard_host::restore::under_way(&done).expect("reads"),
                None
            );
            assert_eq!(
                permguard_host::restore::serving_refused(&held).expect("reads"),
                None
            );
        }
        let records = host_security_records(&snapshot.volume);
        let actions = |action: &str| {
            records
                .iter()
                .filter(|record| {
                    record.action == action && record.phase.as_deref() == Some("applied")
                })
                .count()
        };
        assert_eq!(
            actions(permguard_host::restore::AUDIT_RESUMED),
            1,
            "one resumption"
        );
        assert_eq!(
            actions(permguard_host::restore::AUDIT_SPENT),
            1,
            "spent once"
        );
        assert_eq!(actions("host.plan.consumed"), 1, "the plan spent once");
        assert_eq!(actions("host.restore.completed"), 1, "one restore");

        // Done: the receipt runs nothing more.
        let said = stderr(&snapshot.restore("clone", &plan));
        assert!(said.contains("the Host was restored"), "{said}");
    }
}
