// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a pass of `audit.ship` costs while the Audit Plane is away, and how the backlog drains once
//! it is back: on trails kept in memory that count what is read of them, so a bound is asserted on
//! the bytes read, never on the memory of the process.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use permguard_core::BoxFuture;
use permguard_core::platform::PlatformRecord;

use super::memory::{Memory, held};
use super::shipping::{
    REGISTRY, StandIn, ZONE_ONE, ZONE_TWO, block_on, numbered, plain, record_naming,
};
use super::*;
use crate::audit::ship::{
    Ack, AuditPlane, Batch, Destination, Shipped, ShippedStore, Shipper, Shipping,
};
use crate::audit::store::Trails;
use crate::audit::trail::TrailStore;
use crate::session::Refusal;

const AUDIT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/default";

/// The acknowledgements of a Host, in memory.
#[derive(Default)]
struct Acknowledged(Mutex<Shipped>);

impl ShippedStore for Acknowledged {
    fn load(&self) -> Result<Shipped, String> {
        Ok(held(&self.0).clone())
    }

    fn store(&self, shipped: &Shipped) -> Result<(), String> {
        *held(&self.0) = shipped.clone();
        Ok(())
    }
}

/// A Host whose trails are in memory, sealing under a `host.operations` ring, and the Audit Plane
/// it ships to.
struct World {
    root: std::path::PathBuf,
    volume: Volume,
    wall: Arc<crate::time::ManualClock>,
    memory: Arc<Memory>,
    ring: Arc<crate::keys::ring::Ring>,
    engine: Arc<Engine>,
    shipped: Arc<Acknowledged>,
    shipping: Shipping,
    audit: StandIn,
    record: PlatformRecord,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The shipper of a process that starts now: it remembers nothing of where the trails stand.
fn shipping(engine: &Arc<Engine>, shipped: &Arc<Acknowledged>) -> Shipping {
    Shipping::new(
        Arc::clone(engine),
        Arc::clone(shipped) as Arc<dyn ShippedStore>,
        stamp().host_id,
    )
}

fn world(tag: &str) -> World {
    let root = scratch(tag);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let (wall, time) = guard();
    let memory = Arc::new(Memory::default());
    let engine = Arc::new(
        Engine::over_registry(
            Arc::clone(&memory) as Arc<dyn Trails>,
            Vec::new(),
            REGISTRY,
            stamp(),
            Arc::clone(&time),
            None,
        )
        .expect("opens"),
    );
    let ring = operations_ring_rotating(&volume, time, 30);
    engine.seal_with(Arc::clone(&ring) as Arc<dyn CheckpointSigner>);
    let shipped = Arc::new(Acknowledged::default());
    let shipping = shipping(&engine, &shipped);
    let audit = StandIn::new(AUDIT, keys_of(&volume));
    World {
        root,
        volume,
        wall,
        memory,
        ring,
        engine,
        shipped,
        shipping,
        audit,
        record: record_naming("audit-plane/default", &[]),
    }
}

impl World {
    fn refuse(&self, code: Option<&'static str>) {
        *held(&self.audit.refusing) = code;
    }

    fn pass(&self) -> crate::audit::ship::Pass {
        block_on(self.shipping.pass(&self.record, &self.audit)).expect("a pass")
    }

    /// The bytes of the day files read by `work`.
    fn bytes_read(&self, work: impl FnOnce()) -> u64 {
        let before = self.memory.read.bytes.load(Ordering::SeqCst);
        work();
        self.memory.read.bytes.load(Ordering::SeqCst) - before
    }

    /// `hours` hours of `each` records in the trail of `resource`, each hour sealed.
    fn hours(&self, resource: &str, hours: i64, each: usize) {
        for _ in 0..hours {
            for _ in 0..each {
                plain(&self.engine, resource);
            }
            self.wall.jump(HOUR);
            self.engine.sweep().expect("sealed");
        }
    }
}

/// An ordinary record of some 7 KiB: sixty or so fill a batch.
fn bulky(engine: &Engine, resource: &str) {
    let target = "x".repeat(7_000);
    engine
        .append(
            &AuditEvent::new("zone.created", Subject::System("catalog"))
                .in_resource(resource)
                .on(&target),
            None,
        )
        .expect("a record");
}

/// The trail of `resource`, by name.
fn named(resource: &str) -> String {
    format!("security:{resource}")
}

/// Every record the Audit Plane received, in the order it received them: its trail, its sequence
/// and its number.
fn arrived(audit: &StandIn) -> Vec<(String, u64, Option<u64>)> {
    audit
        .received()
        .into_iter()
        .flat_map(|(_, batch)| batch.records)
        .map(|bytes| {
            let record = record::AuditRecord::decode(&bytes).expect("a record");
            let number = match record.facts.get("security_number") {
                Some(FactValue::Uint(number)) => Some(*number),
                _ => None,
            };
            (record.trail, record.seq, number)
        })
        .collect()
}

/// The numbers the Audit Plane received, in order.
fn numbers(audit: &StandIn) -> Vec<u64> {
    arrived(audit)
        .into_iter()
        .filter_map(|(_, _, number)| number)
        .collect()
}

/// An Audit Plane that refuses one trail, or a shipper before it ships, and hands the rest on.
struct Choosy<'a> {
    inner: &'a StandIn,
    refused: Option<(String, &'static str)>,
    unready: bool,
    asked: AtomicU64,
}

impl<'a> Choosy<'a> {
    fn new(inner: &'a StandIn) -> Self {
        Self {
            inner,
            refused: None,
            unready: false,
            asked: AtomicU64::new(0),
        }
    }
}

impl AuditPlane for Choosy<'_> {
    fn ready(&self, _destination: &Destination, _shipper: Shipper) -> Result<(), Refusal> {
        if self.unready {
            return Err(Refusal {
                code: permguard_core::codes::common::UNAVAILABLE,
                reason: "not registered yet".to_owned(),
            });
        }
        Ok(())
    }

    fn ship<'a>(
        &'a self,
        destination: &'a Destination,
        shipper: Shipper,
        batch: &'a Batch,
    ) -> BoxFuture<'a, Result<Ack, Refusal>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some((trail, code)) = &self.refused
            && *trail == batch.trail
        {
            let refusal = Refusal {
                code,
                reason: "this trail is refused".to_owned(),
            };
            return Box::pin(async move { Err(refusal) });
        }
        self.inner.ship(destination, shipper, batch)
    }

    fn heartbeat<'a>(
        &'a self,
        destination: &'a Destination,
        heartbeat: &'a crate::audit::ship::Heartbeat,
    ) -> BoxFuture<'a, Result<crate::audit::ship::HeartbeatAck, Refusal>> {
        self.inner.heartbeat(destination, heartbeat)
    }
}

/// The trails in memory keep the contract every backend keeps.
#[test]
fn the_trails_in_memory_keep_the_contract_of_the_backends() {
    crate::audit::suite::run(&|| Arc::new(Memory::default()));
}

/// D-004: a pass while the Audit Plane is away costs the same whatever the backlog, and so does the
/// measure of how far behind the trails are, which the objectives take every few seconds.
#[test]
fn a_pass_and_a_measure_read_no_more_of_a_large_backlog_than_of_a_small_one() {
    /// What one pass or one measure may read of the day files: a batch, read a chunk at a time.
    const BOUND: u64 = 1024 * 1024;
    let w = world("ship-backlog-bound");
    w.refuse(Some(permguard_core::codes::common::UNAVAILABLE));
    let lag = crate::audit::lag::ShipLag::new(
        Arc::clone(&w.engine),
        Arc::clone(&w.shipped) as Arc<dyn ShippedStore>,
        u64::try_from(START).expect("positive"),
    );
    // Three days of records in two trails, some 10 MiB.
    for resource in [ZONE_ONE, ZONE_TWO] {
        w.hours(resource, 36, 300);
    }
    // The first pass and the first measure of a process find where the backlog starts.
    w.pass();
    lag.measure(START as u64).expect("measured");
    let pass = w.bytes_read(|| {
        let pass = w.pass();
        assert_eq!((pass.shipped, pass.behind), (0, 2), "{pass:?}");
    });
    let measure = w.bytes_read(|| {
        let lags = lag.measure(START as u64 + 7).expect("measured");
        assert_eq!(lags.ingestion, Some(7), "{lags:?}");
    });
    assert!(pass <= BOUND, "a pass read {pass} bytes of the day files");
    assert!(
        measure <= BOUND,
        "a measure read {measure} bytes of the day files"
    );
}

/// A shipper known not to reach the Audit Plane, as one not registered there yet, reads nothing of
/// its trails; one that finds it away with a trail's batch asks nothing more for the others.
#[test]
fn a_shipper_that_does_not_reach_the_audit_plane_does_not_read_its_backlog() {
    let w = world("ship-backlog-away");
    for resource in [ZONE_ONE, ZONE_TWO, "plane/control"] {
        w.hours(resource, 2, 50);
    }
    let mut plane = Choosy::new(&w.audit);
    plane.unready = true;
    let envelopes = w.memory.read.envelopes.load(Ordering::SeqCst);
    let read = w.bytes_read(|| {
        let pass = block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
        assert_eq!((pass.shipped, pass.behind), (0, 3), "{pass:?}");
        assert_eq!(pass.refused.len(), 1, "said once: {pass:?}");
        assert!(!pass.more, "{pass:?}");
    });
    assert_eq!(read, 0, "no day file is read");
    assert_eq!(w.memory.read.envelopes.load(Ordering::SeqCst), envelopes);
    assert_eq!(plane.asked.load(Ordering::SeqCst), 0);

    w.refuse(Some(permguard_core::codes::common::UNAVAILABLE));
    let plane = Choosy::new(&w.audit);
    let pass = block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
    assert_eq!((pass.shipped, pass.behind), (0, 3), "{pass:?}");
    assert_eq!(plane.asked.load(Ordering::SeqCst), 1, "asked once");
}

/// Once the Audit Plane is back, a backlog of several trails and days leaves whole and in order,
/// over as many passes as it takes, each reading no more than its batches; a trail with little to
/// ship does not wait for the others' backlog, and a process that starts midway goes on from what
/// was acknowledged.
#[test]
fn a_backlog_drains_in_order_over_several_passes_none_reading_more_than_its_batches() {
    const BATCHES: usize = 4;
    let mut w = world("ship-backlog-drain");
    let bound = |shipping: Shipping| shipping.bounded(BATCHES, 100);
    w.shipping = bound(shipping(&w.engine, &w.shipped));
    let large = [ZONE_ONE, ZONE_TWO];
    for _ in 0..3 {
        for resource in large {
            for _ in 0..170 {
                bulky(&w.engine, resource);
            }
        }
        w.wall.jump(DAY);
        w.engine.sweep().expect("sealed");
    }
    // The last of the trails: every other one comes before it in a pass.
    let small = "plane/control/tenant/platform/profile/native/zone/z3";
    plain(&w.engine, small);
    let mut passes = 0;
    loop {
        passes += 1;
        assert!(passes < 30, "the backlog does not drain");
        let mut last = None;
        let read = w.bytes_read(|| last = Some(w.pass()));
        let pass = last.expect("a pass");
        assert!(pass.shipped <= BATCHES, "{pass:?}");
        // A batch, and the chunk it ended in; the first pass of a process finds where to start.
        let most = (BATCHES as u64 + 1) * 3 * trail::CHUNK_BYTES as u64;
        assert!(read <= most, "pass {passes} read {read} bytes");
        if passes == 1 {
            assert_eq!(
                w.audit.kept_records(None, &named(small)),
                [0],
                "a small trail leaves in the first pass"
            );
        }
        if passes == 3 {
            w.shipping = bound(shipping(&w.engine, &w.shipped));
        }
        assert_eq!(pass.more, pass.behind > 0, "{pass:?}");
        if pass.behind == 0 {
            break;
        }
    }
    assert!(passes > 3, "{passes} passes");
    for resource in large {
        assert_eq!(
            w.audit.kept_records(None, &named(resource)),
            (0..510).collect::<Vec<u64>>(),
            "every record of {resource}, once and in order"
        );
    }
    let pass = w.pass();
    assert_eq!((pass.shipped, pass.behind, pass.more), (0, 0, false));
}

/// A seal leaves only after every record it covers, also when they fill several batches.
#[test]
fn a_seal_covering_several_batches_leaves_with_the_last_of_them() {
    let w = world("ship-backlog-seal");
    for _ in 0..200 {
        bulky(&w.engine, ZONE_ONE);
    }
    w.engine.sweep().expect("sealed");
    let pass = w.pass();
    assert_eq!(pass.behind, 0, "{pass:?}");
    let batches = w.audit.received();
    assert!(batches.len() > 2, "{} batches", batches.len());
    let seals: Vec<usize> = batches.iter().map(|(_, batch)| batch.seals.len()).collect();
    assert_eq!(seals.iter().sum::<usize>(), 1);
    assert_eq!(seals.last(), Some(&1), "{seals:?}");
}

/// Never silent leaves a seal an hour in every trail: more of them than any listing answers do not
/// stop a trail, as they did once an Audit Plane was away for some forty days.
#[test]
fn a_trail_more_seals_behind_than_a_listing_answers_still_ships() {
    let w = world("ship-backlog-seals");
    w.refuse(Some(permguard_core::codes::common::UNAVAILABLE));
    w.hours(ZONE_ONE, query::MAX_CHECKPOINTS as i64 + 50, 0);
    plain(&w.engine, ZONE_ONE);
    w.hours(ZONE_TWO, query::MAX_CHECKPOINTS as i64 + 50, 0);
    w.pass();
    w.refuse(None);
    while w.pass().behind > 0 {}
    let kept = held(&w.audit.kept);
    let trail = &kept[&(None, named(ZONE_ONE))];
    assert_eq!(trail.records.len(), 1);
    assert!(trail.seals > query::MAX_CHECKPOINTS, "{}", trail.seals);
}

/// SEC-027 past a batch: a number leaves only once every lower one is acknowledged, wherever in
/// its trail the lower one is; the ordinary records before it do not wait, and the lowest one
/// always leaves.
#[test]
fn sec_027_a_number_waits_for_a_lower_one_several_batches_into_another_trail() {
    let w = world("ship-backlog-order");
    // Zone one, listed first, starts with an ordinary record and 2; 1 is in zone two, two batches
    // in.
    for _ in 0..150 {
        bulky(&w.engine, ZONE_TWO);
    }
    numbered(&w.engine, ZONE_TWO, 1);
    plain(&w.engine, ZONE_ONE);
    numbered(&w.engine, ZONE_ONE, 2);
    plain(&w.engine, ZONE_ONE);
    let pass = w.pass();
    assert_eq!(pass.behind, 0, "{pass:?}");
    assert_eq!(numbers(&w.audit), [1, 2]);
    let first = w.audit.received().remove(0).1;
    assert_eq!(
        (first.trail, first.records.len()),
        (named(ZONE_ONE), 1),
        "the ordinary record before 2 leaves at once"
    );
}

/// The same while the other trail is longer than one pass looks through: no number leaves until
/// it was looked through as far as its lowest one, over as many passes as it takes.
#[test]
fn sec_027_no_number_leaves_before_the_other_trails_were_looked_through() {
    let mut w = world("ship-backlog-look");
    // One batch a pass and ten records looked through: 1 is two hundred records into zone two.
    w.shipping = shipping(&w.engine, &w.shipped).bounded(1, 10);
    for _ in 0..200 {
        plain(&w.engine, ZONE_TWO);
    }
    numbered(&w.engine, ZONE_TWO, 1);
    numbered(&w.engine, ZONE_ONE, 2);
    let mut plane = Choosy::new(&w.audit);
    plane.refused = Some((
        named(ZONE_TWO),
        permguard_core::codes::common::INVALID_ARGUMENT,
    ));
    for _ in 0..5 {
        let pass = block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
        assert!(pass.more, "the look goes on: {pass:?}");
        assert!(numbers(&w.audit).is_empty());
    }
    // Looked through as far as 1, zone two still refused: 2 waits for it, and says so for good.
    for _ in 0..30 {
        block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
    }
    let pass = block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
    assert_eq!((pass.behind, pass.more), (2, false), "{pass:?}");
    assert!(numbers(&w.audit).is_empty());
    for _ in 0..5 {
        w.pass();
    }
    assert_eq!(numbers(&w.audit), [1, 2]);
}

/// No order of the numbers among a space's trails stops them, and none is overtaken: many trails,
/// drawn from a seed, under bounds small enough that each pass ends at one.
#[test]
fn sec_027_any_spread_of_the_numbers_drains_in_their_order() {
    for seed in 1..=12u64 {
        let mut w = world(&format!("ship-backlog-spread-{seed}"));
        w.shipping = shipping(&w.engine, &w.shipped).bounded(3, 40);
        let mut state = seed;
        let mut draw = |below: u64| {
            // A linear congruential generator: enough to spread, the same at every run.
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % below
        };
        let trails: Vec<String> = (0..4)
            .map(|zone| format!("plane/control/tenant/platform/profile/native/zone/s{zone}"))
            .collect();
        let mut number = 0;
        for _ in 0..400 {
            let resource = &trails[usize::try_from(draw(4)).expect("small")];
            match draw(10) {
                0..=1 => {
                    number += 1;
                    numbered(&w.engine, resource, number);
                }
                2..=3 => bulky(&w.engine, resource),
                _ => plain(&w.engine, resource),
            }
        }
        w.engine.sweep().expect("sealed");
        let mut passes = 0;
        loop {
            passes += 1;
            assert!(passes < 400, "seed {seed} does not drain");
            let pass = w.pass();
            if pass.behind == 0 {
                break;
            }
            assert!(pass.more, "seed {seed} stops: {pass:?}");
        }
        assert_eq!(
            numbers(&w.audit),
            (1..=number).collect::<Vec<u64>>(),
            "seed {seed}"
        );
        assert_eq!(arrived(&w.audit).len(), 400, "seed {seed}: each once");
    }
}

/// A trail refused stays behind, and holds back only the numbers past its own lowest one: the
/// other trails go on.
#[test]
fn a_refused_trail_does_not_stop_the_others() {
    let w = world("ship-backlog-refused");
    numbered(&w.engine, ZONE_TWO, 1);
    numbered(&w.engine, ZONE_ONE, 2);
    for _ in 0..150 {
        bulky(&w.engine, ZONE_TWO);
    }
    numbered(&w.engine, ZONE_TWO, 3);
    let mut plane = Choosy::new(&w.audit);
    plane.refused = Some((
        named(ZONE_ONE),
        permguard_core::codes::common::INVALID_ARGUMENT,
    ));
    // Zone one comes first, and waits for 1; then it is refused.
    let pass = block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
    assert_eq!((pass.behind, pass.refused.len()), (2, 1), "{pass:?}");
    assert_eq!(numbers(&w.audit), [1], "3 waits for 2");
    assert_eq!(
        w.audit.kept_records(None, &named(ZONE_TWO)).len(),
        151,
        "everything of zone two before 3 left"
    );
    let pass = w.pass();
    assert_eq!(pass.behind, 0, "{pass:?}");
    assert_eq!(numbers(&w.audit), [1, 2, 3]);
}

/// An Audit Plane that refuses everything is asked once for each trail and then left alone until
/// the interval: no pass follows at once, however few batches end one.
#[test]
fn a_pass_refused_whole_asks_for_no_other_at_once() {
    let mut w = world("ship-backlog-refused-whole");
    w.shipping = shipping(&w.engine, &w.shipped).bounded(1, 1000);
    for resource in [ZONE_ONE, ZONE_TWO] {
        bulky(&w.engine, resource);
    }
    w.refuse(Some(permguard_core::codes::common::INVALID_ARGUMENT));
    let pass = w.pass();
    assert!(!pass.more, "{pass:?}");
    assert_eq!((pass.shipped, pass.refused.len()), (0, 2), "{pass:?}");
}

/// A day that does not read is reported and never skipped: nothing past it leaves, whatever of the
/// day the damage leaves readable; its trail's numbers are not known, so no other trail's leaves
/// before it is repaired, and the ordinary records do.
#[test]
fn a_torn_or_corrupt_day_is_never_skipped() {
    for (tag, damage) in [
        // The last record of an ended day cut short.
        (
            "torn",
            (|day| day.truncate(day.len() - 5)) as fn(&mut Vec<u8>),
        ),
        // A byte of its third record.
        ("corrupt", |day| {
            let third = day.len() / 10 * 2 + 4;
            day[third] = 0xff;
        }),
    ] {
        let w = world(&format!("ship-backlog-{tag}"));
        for _ in 0..10 {
            plain(&w.engine, ZONE_ONE);
        }
        w.wall.jump(DAY);
        w.engine.sweep().expect("sealed");
        numbered(&w.engine, ZONE_ONE, 1);
        plain(&w.engine, ZONE_TWO);
        numbered(&w.engine, ZONE_TWO, 2);
        let files = w.memory.trail(Class::Security, ZONE_ONE).files;
        let day = trail::day_name(START as u64);
        let sound = held(&files).days[&day].clone();
        damage(held(&files).days.get_mut(&day).expect("the day"));
        for _ in 0..3 {
            let pass = w.pass();
            assert_eq!(pass.behind, 2, "{tag}: {pass:?}");
        }
        assert!(
            w.audit.kept_records(None, &named(ZONE_ONE)).is_empty(),
            "{tag}: a batch with a record that does not read never leaves"
        );
        assert_eq!(
            w.audit.kept_records(None, &named(ZONE_TWO)),
            [0],
            "{tag}: the ordinary record of the other trail alone"
        );
        held(&files).days.insert(day, sound);
        let pass = w.pass();
        assert_eq!(pass.behind, 0, "{tag}: {pass:?}");
        assert_eq!(numbers(&w.audit), [1, 2], "{tag}");
    }
}

/// A day file that is gone, not acknowledged: what it held is not known, a number least of all, so
/// no number of the space leaves and nothing of the trail does past it.
#[test]
fn sec_027_a_day_that_is_gone_is_never_taken_for_one_without_numbers() {
    for (tag, gone) in [("last", 1), ("middle", 1), ("first", 0)] {
        let w = world(&format!("ship-backlog-gone-{tag}"));
        plain(&w.engine, ZONE_ONE);
        w.wall.jump(DAY);
        numbered(&w.engine, ZONE_ONE, 1);
        if tag != "last" {
            w.wall.jump(DAY);
            plain(&w.engine, ZONE_ONE);
        }
        plain(&w.engine, ZONE_TWO);
        numbered(&w.engine, ZONE_TWO, 2);
        let files = w.memory.trail(Class::Security, ZONE_ONE).files;
        let day = trail::day_name((START + gone * DAY) as u64);
        let sound = held(&files).days.remove(&day).expect("the day");
        for _ in 0..3 {
            let pass = w.pass();
            assert_eq!(pass.behind, 2, "{tag}: {pass:?}");
            assert!(pass.rolled_back.is_empty(), "{tag}: {pass:?}");
        }
        assert!(numbers(&w.audit).is_empty(), "{tag}: no number leaves");
        held(&files).days.insert(day, sound);
        let pass = w.pass();
        assert_eq!(pass.behind, 0, "{tag}: {pass:?}");
        assert_eq!(numbers(&w.audit), [1, 2], "{tag}");
    }
}

/// Retention takes the days acknowledged, the one the reading stopped in among them: the trail
/// goes on in the days after it.
#[test]
fn a_trail_goes_on_after_the_day_its_reading_stopped_in_is_deleted() {
    let w = world("ship-backlog-retention");
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    w.wall.jump(2 * DAY);
    plain(&w.engine, ZONE_ONE);
    w.memory
        .trail(Class::Security, ZONE_ONE)
        .remove_day(&trail::day_name(START as u64))
        .expect("deleted");
    assert_eq!(w.pass().behind, 0);
    assert_eq!(w.audit.kept_records(None, &named(ZONE_ONE)), [0, 1]);
}

/// Changing the Audit Plane with a backlog longer than one pass looks through, across a rotation
/// of the key that signs it: nothing of the trail leaves before the Host's registration was
/// answered every epoch that signs it; then it is handed over once, whole, from the last
/// checkpoint the Audit Plane before acknowledged.
#[test]
fn sec_047_a_large_backlog_is_handed_over_once_every_epoch_that_signs_it_is_registered() {
    use permguard_core::KeyManager as _;
    let mut w = world("ship-backlog-handover");
    plain(&w.engine, ZONE_ONE);
    w.engine.sweep().expect("sealed");
    // Acknowledged past the checkpoint: this one is shipped again.
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    let first = w.ring.epoch();
    for _ in 0..300 {
        plain(&w.engine, ZONE_ONE);
    }
    w.wall.jump(30 * DAY);
    w.ring.maintain().expect("the next key");
    w.wall.jump(HOUR);
    w.ring.maintain().expect("the rotation");
    let second = w.ring.epoch();
    assert!(second > first, "{first} then {second}");
    for _ in 0..300 {
        plain(&w.engine, ZONE_ONE);
    }
    w.engine.sweep().expect("sealed");

    const NEXT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
    let new = StandIn::new(NEXT, keys_of(&w.volume));
    let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
    w.shipping = shipping(&w.engine, &w.shipped).bounded(64, 100);
    let mut passes = 0;
    let last = loop {
        passes += 1;
        assert!(passes < 20, "the trail is not handed over");
        let epochs = w.shipping.handed_over_epochs(NEXT).expect("read");
        let pass = block_on(w.shipping.pass(&succession, &new)).expect("a pass");
        if pass.waiting == 0 {
            assert_eq!(epochs, BTreeSet::from([first, second]));
            break pass;
        }
        assert_eq!((pass.shipped, pass.behind), (0, 1), "{pass:?}");
        assert!(pass.more, "{pass:?}");
        assert!(new.received().is_empty());
    };
    assert!(passes > 2, "{passes} passes");
    assert_eq!(last.behind, 0, "{last:?}");
    assert_eq!(last.released, [AUDIT]);
    // Records 1 to 601, and the handover written once, the last.
    assert_eq!(
        new.kept_records(None, &named(ZONE_ONE)),
        (1..=602).collect::<Vec<u64>>()
    );
    let kept = held(&new.kept);
    let trail = &kept[&(None, named(ZONE_ONE))];
    let handovers: Vec<u64> = trail
        .records
        .iter()
        .filter(|record| record.action == crate::audit::HANDOVER)
        .map(|record| record.seq)
        .collect();
    assert_eq!(handovers, [602]);
    assert_eq!(trail.handover.as_ref().map(|record| record.seq), Some(602));
    assert_eq!(w.shipping.handed_over_epochs(NEXT), Ok(BTreeSet::new()));
}

/// A handover to an Audit Plane that is not reached yet waits without its trail being read.
#[test]
fn a_handover_to_an_audit_plane_not_reached_yet_waits_unread() {
    let w = world("ship-backlog-handover-away");
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    let mut plane = Choosy::new(&w.audit);
    plane.unready = true;
    let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
    let read = w.bytes_read(|| {
        let pass = block_on(w.shipping.pass(&succession, &plane)).expect("a pass");
        assert_eq!((pass.waiting, pass.behind), (1, 1), "{pass:?}");
        assert!(pass.released.is_empty(), "{pass:?}");
    });
    assert_eq!(read, 0);
}
