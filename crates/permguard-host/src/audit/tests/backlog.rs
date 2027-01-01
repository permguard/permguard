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
use crate::refusal::Refusal;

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

/// The numbers the Audit Plane keeps, in any trail.
fn kept_numbers(audit: &StandIn) -> Vec<Option<u64>> {
    held(&audit.kept)
        .values()
        .flat_map(|trail| &trail.records)
        .filter_map(|record| record.facts.get("security_number"))
        .map(|number| match number {
            FactValue::Uint(number) => Some(*number),
            _ => None,
        })
        .collect()
}

/// Takes the day file of `resource` written `day` days after the start, as whoever loses it.
fn lose(w: &World, resource: &str, day: i64) -> Vec<u8> {
    let files = w.memory.trail(Class::Security, resource).files;
    let name = trail::day_name((START + day * DAY) as u64);
    let lost = held(&files).days.remove(&name);
    lost.expect("the day")
}

/// Puts back what [`lose`] took.
fn give_back(w: &World, resource: &str, day: i64, bytes: Vec<u8>) {
    let files = w.memory.trail(Class::Security, resource).files;
    let name = trail::day_name((START + day * DAY) as u64);
    held(&files).days.insert(name, bytes);
}

/// The trails a pass says cannot be shipped past a point, by name.
fn unreadable(pass: &crate::audit::ship::Pass) -> Vec<&str> {
    pass.unreadable
        .iter()
        .map(|unreadable| unreadable.trail.as_str())
        .collect()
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
    lag.measure(START as u64);
    let pass = w.bytes_read(|| {
        let pass = w.pass();
        assert_eq!((pass.shipped, pass.behind), (0, 2), "{pass:?}");
    });
    let measure = w.bytes_read(|| {
        let lags = lag.measure(START as u64 + 7);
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
/// no number of the space is kept and nothing of the trail is past it. The records after it are
/// refused as a gap, the evidence of the loss; with none after it there is nothing to show.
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
            assert_eq!((pass.behind, pass.stuck), (2, 2), "{tag}: {pass:?}");
            assert_eq!(unreadable(&pass), [named(ZONE_ONE)], "{tag}");
            let rolled_back = usize::from(tag == "middle");
            assert_eq!(pass.rolled_back.len(), rolled_back, "{tag}: {pass:?}");
        }
        assert!(kept_numbers(&w.audit).is_empty(), "{tag}: no number leaves");
        held(&files).days.insert(day, sound);
        let pass = w.pass();
        assert_eq!(pass.behind, 0, "{tag}: {pass:?}");
        assert!(pass.unreadable.is_empty(), "{tag}: {pass:?}");
        assert_eq!(kept_numbers(&w.audit), [Some(1), Some(2)], "{tag}");
    }
}

/// Audit Plane, a gap; `audit_rollback`: a Host that lost the day after what was acknowledged, with
/// nothing else to ship, is told so by every pass, and the Audit Plane is sent the records after
/// it, once, which it refuses. No pass follows at once, and the day put back ships as it would have.
#[test]
fn a_day_lost_after_what_was_acknowledged_is_shown_to_the_audit_plane_once() {
    let mut w = world("ship-backlog-lost");
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    plain(&w.engine, ZONE_ONE);
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    let day = lose(&w, ZONE_ONE, 1);
    let sent = w.audit.received().len();
    for pass in 1..=4 {
        // The third pass is another process's: it shows the loss again, knowing of no refusal.
        if pass == 3 {
            w.shipping = shipping(&w.engine, &w.shipped);
        }
        let passed = w.pass();
        assert_eq!(
            (passed.shipped, passed.behind, passed.stuck, passed.more),
            (0, 1, 1, false),
            "pass {pass}: {passed:?}"
        );
        assert_eq!(passed.rolled_back.len(), 1, "pass {pass}: {passed:?}");
        assert_eq!(passed.rolled_back[0].trail, named(ZONE_ONE));
        assert_eq!(passed.rolled_back[0].acknowledged, Some(0));
        assert_eq!(
            passed.unreadable,
            [crate::audit::ship::Unreadable {
                trail: named(ZONE_ONE),
                plane_id: None,
                reason: "the trail does not hold its records 1 to 2, and goes on at 3".to_owned(),
            }],
            "pass {pass}"
        );
        let evidence: Vec<usize> = w.audit.received()[sent..]
            .iter()
            .map(|(_, batch)| batch.records.len())
            .filter(|records| *records > 0)
            .collect();
        assert_eq!(evidence, vec![1; if pass < 3 { 1 } else { 2 }]);
    }
    assert_eq!(w.audit.kept_records(None, &named(ZONE_ONE)), [0]);

    give_back(&w, ZONE_ONE, 1, day);
    let pass = w.pass();
    assert_eq!((pass.behind, pass.stuck), (0, 0), "{pass:?}");
    assert!(pass.unreadable.is_empty(), "{pass:?}");
    assert_eq!(w.audit.kept_records(None, &named(ZONE_ONE)), [0, 1, 2, 3]);
}

/// The records before a loss leave first, then the ones after it as its evidence; an acknowledged
/// one that did not reach the Host is no loss: what the Audit Plane keeps already is not missing.
#[test]
fn what_comes_before_a_loss_leaves_and_what_the_audit_plane_keeps_is_not_lost() {
    let w = world("ship-backlog-lost-middle");
    plain(&w.engine, ZONE_ONE);
    let before = {
        w.pass();
        held(&w.shipped.0).clone()
    };
    for _ in 0..3 {
        w.wall.jump(DAY);
        plain(&w.engine, ZONE_ONE);
    }
    lose(&w, ZONE_ONE, 2);
    let pass = w.pass();
    assert_eq!((pass.shipped, pass.stuck), (1, 1), "{pass:?}");
    assert_eq!(pass.rolled_back[0].acknowledged, Some(1), "{pass:?}");
    assert_eq!(w.audit.kept_records(None, &named(ZONE_ONE)), [0, 1]);

    // Another trail, kept whole there, its acknowledgement lost here and the day with it.
    let w = world("ship-backlog-lost-acknowledged");
    plain(&w.engine, ZONE_ONE);
    w.pass();
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    w.pass();
    *held(&w.shipped.0) = before;
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    lose(&w, ZONE_ONE, 1);
    let pass = w.pass();
    assert_eq!((pass.behind, pass.rolled_back.len()), (0, 0), "{pass:?}");
    assert!(pass.unreadable.is_empty(), "{pass:?}");
    assert_eq!(w.audit.kept_records(None, &named(ZONE_ONE)), [0, 1, 2]);

    // The same, the last day: caught up by what the Audit Plane answers alone.
    let w = world("ship-backlog-lost-acknowledged-last");
    plain(&w.engine, ZONE_ONE);
    w.pass();
    let before = held(&w.shipped.0).clone();
    for _ in 0..2 {
        w.wall.jump(DAY);
        plain(&w.engine, ZONE_ONE);
    }
    w.pass();
    *held(&w.shipped.0) = before;
    lose(&w, ZONE_ONE, 1);
    let pass = w.pass();
    assert_eq!((pass.behind, pass.stuck), (0, 0), "{pass:?}");
    assert!(pass.unreadable.is_empty(), "{pass:?}");
}

/// The batches an Audit Plane received with nothing in them: what asks it what it keeps.
fn questions(audit: &StandIn) -> usize {
    let received = audit.received();
    let empty = received
        .iter()
        .filter(|(_, batch)| batch.records.is_empty() && batch.seals.is_empty());
    empty.count()
}

/// A trail nothing was ever acknowledged of has nothing to be asked about: its loss is shown with
/// the records after it alone, no batch that carries nothing beside them in the quarantine.
#[test]
fn a_trail_never_acknowledged_is_shown_lost_without_a_question() {
    let w = world("ship-backlog-lost-first");
    plain(&w.engine, ZONE_ONE);
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    lose(&w, ZONE_ONE, 0);
    for _ in 0..3 {
        let pass = w.pass();
        assert_eq!((pass.behind, pass.stuck), (1, 1), "{pass:?}");
        assert!(pass.rolled_back.is_empty(), "{pass:?}");
    }
    assert_eq!(arrived(&w.audit), [(named(ZONE_ONE), 1, None)]);
    assert_eq!(questions(&w.audit), 0);
}

/// An Audit Plane that does not answer what it keeps is sent no evidence, which it may take for a
/// loss that is none: it is asked again at the next pass.
#[test]
fn a_question_that_is_refused_sends_no_evidence_and_is_asked_again() {
    let w = world("ship-backlog-lost-unanswered");
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    for _ in 0..2 {
        w.wall.jump(DAY);
        plain(&w.engine, ZONE_ONE);
    }
    lose(&w, ZONE_ONE, 1);
    for code in [
        permguard_core::codes::common::INVALID_ARGUMENT,
        permguard_core::codes::common::UNAVAILABLE,
    ] {
        let mut plane = Choosy::new(&w.audit);
        plane.refused = Some((named(ZONE_ONE), code));
        let pass = block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
        assert_eq!(
            plane.asked.load(Ordering::SeqCst),
            1,
            "{code}: the question"
        );
        assert!(pass.rolled_back.is_empty(), "{code}: {pass:?}");
        assert_eq!(pass.refused.len(), 1, "{code}: {pass:?}");
    }
    let sent = arrived(&w.audit).len();
    let pass = w.pass();
    assert_eq!(pass.rolled_back.len(), 1, "{pass:?}");
    assert_eq!(arrived(&w.audit).len(), sent + 1, "the evidence, then");
}

/// A loss that ends at the handover record is shown to the Audit Plane that keeps what comes before
/// it, never to one that keeps nothing: it would take the handover for the start of the trail.
#[test]
fn sec_047_a_loss_up_to_the_handover_record_is_shown_only_where_the_trail_is_kept() {
    const NEXT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
    let w = world("ship-backlog-handover-lost-before");
    plain(&w.engine, ZONE_ONE);
    w.engine.sweep().expect("sealed");
    assert_eq!(w.pass().behind, 0);
    for _ in 0..2 {
        w.wall.jump(DAY);
        plain(&w.engine, ZONE_ONE);
    }
    w.wall.jump(DAY);
    let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
    let new = StandIn::new(NEXT, keys_of(&w.volume));
    *held(&new.refusing) = Some(permguard_core::codes::common::INVALID_ARGUMENT);
    block_on(w.shipping.pass(&succession, &new)).expect("the handover is written");
    *held(&new.refusing) = None;
    lose(&w, ZONE_ONE, 2);
    for _ in 0..3 {
        let pass = block_on(w.shipping.pass(&succession, &new)).expect("a pass");
        assert_eq!((pass.behind, pass.waiting), (1, 0), "{pass:?}");
        assert_eq!(pass.rolled_back.len(), 1, "{pass:?}");
        assert_eq!(unreadable(&pass), [named(ZONE_ONE)]);
    }
    assert_eq!(new.kept_records(None, &named(ZONE_ONE)), [1]);
    let sequences: Vec<u64> = arrived(&new).iter().map(|(_, seq, _)| *seq).collect();
    assert_eq!(sequences, [1, 3], "the handover record, once, as evidence");

    // The same Audit Plane, restored from before it kept the trail.
    let restored = StandIn::new(NEXT, keys_of(&w.volume));
    let again = shipping(&w.engine, &w.shipped);
    for _ in 0..2 {
        let pass = block_on(again.pass(&succession, &restored)).expect("a pass");
        assert_eq!((pass.behind, pass.rolled_back.len()), (1, 1), "{pass:?}");
    }
    assert!(restored.kept_records(None, &named(ZONE_ONE)).is_empty());
    assert!(arrived(&restored).is_empty(), "nothing it could bind");
    assert_eq!(questions(&restored), 1, "asked once");
}

/// A trail the Audit Plane answers for and refuses may be refused for ever, as a fork is after a
/// restore: it holds back no heartbeat, no more than the one that lost records beside it. One not
/// reached moves once it is.
#[test]
fn a_trail_refused_beside_one_that_lost_records_is_stuck_and_one_not_reached_is_not() {
    let w = world("ship-backlog-lost-beside");
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    for _ in 0..2 {
        w.wall.jump(DAY);
        plain(&w.engine, ZONE_ONE);
    }
    lose(&w, ZONE_ONE, 1);
    plain(&w.engine, ZONE_TWO);
    let mut plane = Choosy::new(&w.audit);
    for (code, stuck) in [
        (permguard_core::codes::common::INVALID_ARGUMENT, 2),
        (permguard_core::codes::common::UNAVAILABLE, 1),
    ] {
        plane.refused = Some((named(ZONE_TWO), code));
        let pass = block_on(w.shipping.pass(&w.record, &plane)).expect("a pass");
        assert_eq!((pass.behind, pass.stuck), (2, stuck), "{pass:?}");
    }
}

/// What a pass and a measure read of a trail that lost records, or cannot be read, is the same
/// however many days come after: the number it holds back is looked for too.
#[test]
fn a_loss_is_looked_at_again_without_reading_the_days_after_it() {
    for (tag, acknowledged, damaged) in [
        ("lost", true, false),
        ("lost-first", false, false),
        ("damaged", true, true),
    ] {
        let read = [3, 60].map(|days| {
            let w = world(&format!("ship-backlog-lost-cost-{tag}-{days}"));
            // The day the loss is after is large: it is not read again either.
            for _ in 0..60 {
                bulky(&w.engine, ZONE_ONE);
            }
            if acknowledged {
                assert_eq!(w.pass().behind, 0);
                w.wall.jump(DAY);
                plain(&w.engine, ZONE_ONE);
            }
            for _ in 0..days {
                w.wall.jump(DAY);
                plain(&w.engine, ZONE_ONE);
            }
            numbered(&w.engine, ZONE_TWO, 1);
            if damaged {
                let files = w.memory.trail(Class::Security, ZONE_ONE).files;
                let day = trail::day_name((START + DAY) as u64);
                held(&files).days.get_mut(&day).expect("the day")[4] = 0xff;
            } else {
                lose(&w, ZONE_ONE, i64::from(acknowledged));
            }
            let lag = lag(&w);
            let looks = || {
                assert_eq!(unreadable(&w.pass()), [named(ZONE_ONE)], "{tag}");
                lag.measure(START as u64);
            };
            // A process finds where the loss is, then only looks there.
            (0..3).for_each(|_| looks());
            w.bytes_read(looks)
        });
        assert_eq!(read[0], read[1], "{tag}: {read:?} bytes");
        assert!(read[1] < 64 * 1024, "{tag}: {read:?} bytes");
    }
}

/// The file of the day being written, taken away and begun again: the place remembered in it is of
/// the file before, and what the new one holds is not lost.
#[test]
fn a_day_file_begun_again_is_read_from_its_start() {
    let w = world("ship-backlog-begun-again");
    for _ in 0..3 {
        plain(&w.engine, ZONE_ONE);
    }
    assert_eq!(w.pass().behind, 0);
    lose(&w, ZONE_ONE, 0);
    plain(&w.engine, ZONE_ONE);
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    let behind: Vec<usize> = (0..3).map(|_| w.pass().behind).collect();
    assert_eq!(behind.last(), Some(&0), "{behind:?}");
    assert_eq!(
        w.audit.kept_records(None, &named(ZONE_ONE)),
        [0, 1, 2, 3, 4]
    );
}

/// SEC-027 beside a loss: the evidence of it reaches the Audit Plane though a lower number waits
/// for it in another trail, and none of the numbers is kept.
#[test]
fn sec_027_the_evidence_of_a_loss_does_not_wait_for_the_numbers_that_wait_for_it() {
    let w = world("ship-backlog-lost-numbers");
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_TWO);
    numbered(&w.engine, ZONE_TWO, 7);
    numbered(&w.engine, ZONE_ONE, 8);
    lose(&w, ZONE_ONE, 1);
    let pass = w.pass();
    assert_eq!((pass.behind, pass.rolled_back.len()), (2, 1), "{pass:?}");
    let pass = w.pass();
    assert_eq!(
        (pass.shipped, pass.behind, pass.stuck, pass.more),
        (0, 2, 2, false),
        "the trail that waits for the one lost is stuck with it: {pass:?}"
    );
    assert_eq!(numbers(&w.audit), [8], "the evidence, received");
    assert!(kept_numbers(&w.audit).is_empty(), "and refused");
    assert_eq!(
        w.audit.kept_records(None, &named(ZONE_TWO)),
        [0],
        "the ordinary records of the other trail leave"
    );
}

/// Changing the Audit Plane with one trail that cannot be read: the others' epochs are answered and
/// they are handed over; the one left behind asks for no pass and no registration at once.
#[test]
fn sec_047_a_trail_that_cannot_be_read_does_not_stop_the_handover_of_the_others() {
    let mut w = world("ship-backlog-handover-unread");
    for resource in [ZONE_ONE, ZONE_TWO] {
        plain(&w.engine, resource);
    }
    assert_eq!(w.pass().behind, 0);
    w.wall.jump(DAY);
    for resource in [ZONE_ONE, ZONE_TWO] {
        plain(&w.engine, resource);
    }
    let files = w.memory.trail(Class::Security, ZONE_ONE).files;
    let day = trail::day_name((START + DAY) as u64);
    held(&files).days.get_mut(&day).expect("the day")[4] = 0xff;

    const NEXT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
    let new = StandIn::new(NEXT, keys_of(&w.volume));
    let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
    // Few enough records looked through that one started again at every pass would never end.
    w.shipping = shipping(&w.engine, &w.shipped).bounded(64, 4);
    let mut last = None;
    for pass in 0..4 {
        let epochs = w.shipping.handed_over_epochs(NEXT).expect("answered");
        if pass == 0 {
            assert_eq!(epochs, BTreeSet::from([w.ring.epoch()]), "the other's");
        }
        last = Some(block_on(w.shipping.pass(&succession, &new)).expect("a pass"));
    }
    let last = last.expect("a pass");
    assert_eq!(
        (last.behind, last.stuck, last.waiting),
        (1, 1, 0),
        "{last:?}"
    );
    assert!(!last.more && !last.register, "{last:?}");
    assert_eq!(unreadable(&last), [named(ZONE_ONE)]);
    assert!(last.released.is_empty(), "{last:?}");
    assert!(new.kept_records(None, &named(ZONE_ONE)).is_empty());
    assert_eq!(new.kept_records(None, &named(ZONE_TWO)), [0, 1, 2]);
}

/// A look that fails deep in a backlog, further than one pass looks, fails at once from then on: it
/// is not started again at every pass, each asking for the next at once, for ever.
#[test]
fn a_look_that_fails_deep_in_a_backlog_asks_for_no_pass_at_once() {
    const NEXT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
    for handing_over in [false, true] {
        let mut w = world(&format!("ship-backlog-deep-{handing_over}"));
        plain(&w.engine, ZONE_TWO);
        assert_eq!(w.pass().behind, 0);
        for _ in 0..10 {
            plain(&w.engine, ZONE_TWO);
        }
        w.wall.jump(DAY);
        for _ in 0..2 {
            plain(&w.engine, ZONE_TWO);
        }
        numbered(&w.engine, ZONE_ONE, 1);
        let files = w.memory.trail(Class::Security, ZONE_TWO).files;
        let day = trail::day_name((START + DAY) as u64);
        // Its second record: what starts a day is read to find where to go on.
        let second = held(&files).days[&day].len() / 2 + 4;
        held(&files).days.get_mut(&day).expect("the day")[second] = 0xff;
        w.shipping = shipping(&w.engine, &w.shipped).bounded(64, 4);
        let mut asked = Vec::new();
        for _ in 0..12 {
            let pass = if handing_over {
                let new = StandIn::new(NEXT, keys_of(&w.volume));
                let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
                block_on(w.shipping.pass(&succession, &new)).expect("a pass")
            } else {
                // Refused, so what fails is the look for its lowest number.
                let mut plane = Choosy::new(&w.audit);
                let code = permguard_core::codes::common::INVALID_ARGUMENT;
                plane.refused = Some((named(ZONE_TWO), code));
                block_on(w.shipping.pass(&w.record, &plane)).expect("a pass")
            };
            asked.push(pass.more);
        }
        assert!(
            asked[0],
            "{handing_over}: the look takes several passes: {asked:?}"
        );
        assert_eq!(asked[6..], [false; 6], "{handing_over}: {asked:?}");
    }
}

/// A trail handed over whose epochs the registration does not carry asks for one, once: one that
/// does not come, refused say, is made at the interval, never at every pass. A backlog drained at
/// once asks for none.
#[test]
fn sec_047_a_registration_is_asked_for_once_for_the_same_epochs() {
    use permguard_core::KeyManager as _;
    let mut w = world("ship-backlog-handover-asked");
    plain(&w.engine, ZONE_ONE);
    assert_eq!(w.pass().behind, 0);
    w.wall.jump(30 * DAY);
    w.ring.maintain().expect("the next key");
    w.wall.jump(HOUR);
    w.ring.maintain().expect("the rotation");

    const NEXT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
    let new = StandIn::new(NEXT, keys_of(&w.volume));
    let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
    // The registration made before the succession carries no earlier epoch.
    assert_eq!(w.shipping.handed_over_epochs(AUDIT), Ok(BTreeSet::new()));
    for asks in [true, false, false] {
        let pass = block_on(w.shipping.pass(&succession, &new)).expect("a pass");
        assert_eq!((pass.shipped, pass.waiting), (0, 1), "{pass:?}");
        assert_eq!((pass.register, pass.more), (asks, false), "{pass:?}");
    }
    w.shipping.handed_over_epochs(NEXT).expect("read");
    let pass = block_on(w.shipping.pass(&succession, &new)).expect("a pass");
    assert_eq!((pass.behind, pass.register), (0, false), "{pass:?}");

    w.shipping = shipping(&w.engine, &w.shipped).bounded(1, 100);
    w.shipping.handed_over_epochs(NEXT).expect("read");
    for _ in 0..200 {
        bulky(&w.engine, ZONE_ONE);
    }
    let pass = block_on(w.shipping.pass(&succession, &new)).expect("a pass");
    assert_eq!((pass.more, pass.register), (true, false), "{pass:?}");
}

/// A trail handed over that lost a day past the checkpoint ships what comes before the loss with
/// its handover, then shows it; one that lost the first of them is never bound to an Audit Plane
/// that would take it for whole.
#[test]
fn sec_047_a_trail_handed_over_that_lost_records_claims_no_continuity() {
    const NEXT: &str = "permguard://cluster.local/global/local-region/platform/audit-plane/2027";
    for (lost, kept) in [(1, vec![]), (2, vec![1])] {
        let w = world(&format!("ship-backlog-handover-lost-{lost}"));
        plain(&w.engine, ZONE_ONE);
        w.engine.sweep().expect("sealed");
        assert_eq!(w.pass().behind, 0);
        for _ in 0..3 {
            w.wall.jump(DAY);
            plain(&w.engine, ZONE_ONE);
        }
        lose(&w, ZONE_ONE, lost);
        let new = StandIn::new(NEXT, keys_of(&w.volume));
        let succession = record_naming("audit-plane/2027", &["audit-plane/default"]);
        for _ in 0..3 {
            let pass = block_on(w.shipping.pass(&succession, &new)).expect("a pass");
            assert_eq!((pass.behind, pass.stuck), (1, 1), "{lost}: {pass:?}");
            assert_eq!(unreadable(&pass), [named(ZONE_ONE)], "{lost}");
            assert_eq!(pass.waiting, usize::from(kept.is_empty()), "{lost}");
        }
        assert_eq!(new.kept_records(None, &named(ZONE_ONE)), kept, "{lost}");
    }
}

/// The lag of `w`'s trails, its silence counted from the start.
fn lag(w: &World) -> crate::audit::lag::ShipLag {
    crate::audit::lag::ShipLag::new(
        Arc::clone(&w.engine),
        Arc::clone(&w.shipped) as Arc<dyn ShippedStore>,
        START as u64,
    )
}

/// The lag of a trail nothing is acknowledged of, a prefix deleted by retention: measured from the
/// first record its anchor says is kept, whether the day before it is gone or, retention stopped
/// after the anchor was written, still there.
#[test]
fn a_trail_not_acknowledged_is_measured_from_its_anchor() {
    let w = world("ship-lag-anchor");
    plain(&w.engine, ZONE_ONE);
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    let anchor = checkpoint::Anchor {
        trail: named(ZONE_ONE),
        low_watermark: 1,
        through: "2026-01-01".to_owned(),
        checkpoint: checkpoint::no_checkpoint(),
    };
    w.memory
        .trail(Class::Security, ZONE_ONE)
        .replace_anchor(&anchor.encode().expect("encodes"))
        .expect("kept");
    for gone in [false, true] {
        if gone {
            lose(&w, ZONE_ONE, 0);
        }
        let lags = lag(&w).measure((START + DAY) as u64 + 9);
        assert_eq!(lags.ingestion, Some(9), "{gone}: {lags:?}");
        assert!(lags.unmeasured.is_empty(), "{gone}: {lags:?}");
    }
}

/// Each trail is measured on its own: a loss counts from the next record held, a trail that cannot
/// be read is named, and neither hides another's lag nor the silence.
#[test]
fn a_trail_that_lost_records_or_cannot_be_read_hides_no_other_from_the_measure() {
    let w = world("ship-lag-blind");
    // Listed first: every other trail comes after it in a measure.
    let third = "plane/control/tenant/platform/profile/native/zone/z0";
    for resource in [ZONE_ONE, third] {
        plain(&w.engine, resource);
    }
    assert_eq!(w.pass().behind, 0);
    let lag = lag(&w);
    w.wall.jump(DAY);
    for resource in [ZONE_ONE, ZONE_TWO, third] {
        plain(&w.engine, resource);
    }
    w.wall.jump(DAY);
    plain(&w.engine, ZONE_ONE);
    let now = (START + 2 * DAY) as u64 + 3;
    let day = u64::try_from(DAY).expect("positive");
    lose(&w, ZONE_ONE, 1);
    let lags = lag.measure(now);
    assert_eq!(lags.ingestion, Some(day + 3), "zone two's: {lags:?}");
    assert_eq!(lags.silence, 2 * day + 3);
    assert!(lags.unmeasured.is_empty(), "{lags:?}");

    // Alone, the trail that lost a day is as far behind as the next record it holds.
    let alone = world("ship-lag-gap");
    plain(&alone.engine, ZONE_ONE);
    alone.wall.jump(DAY);
    plain(&alone.engine, ZONE_ONE);
    lose(&alone, ZONE_ONE, 0);
    let lags = self::lag(&alone).measure((START + DAY) as u64 + 5);
    assert_eq!(lags.ingestion, Some(5), "{lags:?}");

    let files = w.memory.trail(Class::Security, third).files;
    let name = trail::day_name((START + DAY) as u64);
    held(&files).days.get_mut(&name).expect("the day")[4] = 0xff;
    let lags = self::lag(&w).measure(now);
    assert_eq!(lags.ingestion, Some(day + 3), "{lags:?}");
    assert_eq!(lags.unmeasured.len(), 1, "{lags:?}");
    assert!(
        lags.unmeasured[0].starts_with(&named(third)),
        "named, with why: {lags:?}"
    );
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
        assert!(pass.more || pass.register, "{pass:?}");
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
