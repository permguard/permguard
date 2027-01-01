// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams of a Host (Host Space Capabilities, Streams): what each Plane opened, kept apart by
//! the space it runs in, so only the Plane of that space reaches them, and together, as the Host
//! ships, collects and reads them.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Result, bail};
use permguard_host::composition::Declaration;
use permguard_host::streams::{Inspect, Role, Served};
use permguard_host_core::ids::PlaneId;

/// What the Planes of a Host opened, in the order they did.
#[derive(Default)]
pub(crate) struct HostStreams(Vec<Held>);

/// What one Plane opened.
struct Held {
    /// The space it runs in; `None` for a Plane that runs in none, known by its name.
    space: Option<PlaneId>,
    plane: String,
    served: Arc<Served>,
}

impl HostStreams {
    /// Holds what the Plane of `declaration` opened in `space`. Refused when it opened a stream it
    /// did not declare, on the side it did not declare, one under a name its descriptor does not
    /// have, or one twice: nobody could say whose records those are. Refused too when it declared
    /// that it signs the task that ships a stream under a ring that is not the stream's: nobody would
    /// verify what the task brings.
    pub(crate) fn hold(
        &mut self,
        space: Option<PlaneId>,
        declaration: &Declaration,
        served: Served,
    ) -> Result<()> {
        let plane = declaration.plane();
        if self
            .0
            .iter()
            .any(|held| held.space == space && held.plane == plane)
        {
            bail!("the {plane} plane opened its streams twice");
        }
        let mut opened = BTreeSet::new();
        let mut checked = |name: &str, role: Role, stream: &dyn Inspect| {
            if !declaration.keeps_stream(name, role) {
                match declaration.sides_of_stream(name).next() {
                    Some(declared) => bail!(
                        "the {plane} plane opened a {role} of the stream `{name}`, which it \
                         declares as a {declared}"
                    ),
                    None => bail!(
                        "the {plane} plane opened the stream `{name}`, which it does not declare"
                    ),
                }
            }
            if !name
                .split_once('/')
                .is_some_and(|(plane, stream_type)| stream.serves(plane, stream_type))
            {
                bail!("the {plane} plane opened under `{name}` a stream that is not that one");
            }
            if !opened.insert((name.to_owned(), role)) {
                bail!("the {plane} plane opened two {role}s of the stream `{name}`");
            }
            if let Some((task, version)) = stream.shipped_by()
                && let Some(ring) = declaration.task_ring(task, version)
                && ring.as_str() != stream.ring()
            {
                bail!(
                    "the {plane} plane declares that it signs the task `{}` under `{}`, \
                     and the stream `{name}` the task ships is signed under `{}`",
                    task.as_str(),
                    ring.as_str(),
                    stream.ring()
                );
            }
            Ok(())
        };
        for (name, producer) in served.producers() {
            checked(name, Role::Producer, producer.as_ref())?;
        }
        for (name, consumer) in served.consumers() {
            checked(name, Role::Consumer, consumer.as_ref())?;
        }
        if !served.is_empty() {
            self.0.push(Held {
                space,
                plane: plane.to_owned(),
                served: Arc::new(served),
            });
        }
        Ok(())
    }

    /// Each space whose Plane opened streams, with them.
    pub(crate) fn by_space(&self) -> impl Iterator<Item = (PlaneId, &Arc<Served>)> {
        self.0
            .iter()
            .filter_map(|held| Some((held.space?, &held.served)))
    }

    /// Each Plane that runs in no space and opened streams, by its name, with them.
    pub(crate) fn of_no_space(&self) -> impl Iterator<Item = (&str, &Arc<Served>)> {
        self.0
            .iter()
            .filter(|held| held.space.is_none())
            .map(|held| (held.plane.as_str(), &held.served))
    }

    /// Every stream of the Host: the producers in the order they were opened, then the consumers by
    /// the space that keeps them. `None` when the Host keeps none.
    pub(crate) fn all(&self) -> Option<Served> {
        if self.0.is_empty() {
            return None;
        }
        let producers = self
            .0
            .iter()
            .flat_map(|held| held.served.producers())
            .fold(Served::default(), |all, (name, producer)| {
                all.with(name, Arc::clone(producer))
            });
        let mut by_space: Vec<_> = self.0.iter().collect();
        by_space.sort_by_key(|held| held.space);
        Some(
            by_space
                .into_iter()
                .flat_map(|held| held.served.consumers())
                .fold(producers, |all, (name, consumer)| {
                    all.with_consumer(name, Arc::clone(consumer))
                }),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use permguard_core::authz::Resource;
    use permguard_core::identifier::{HostId, Tenant};
    use permguard_host::composition::{
        ConsumedPage, ConsumedRun, MemberKeys, RingId, RunReceipt, StreamConsumerReads, Wake,
    };
    use permguard_host::streams::descriptor::testing::produced;
    use permguard_host::streams::{Pass, PassAudit, Passed, StreamDescriptor, StreamIngest};
    use permguard_host::tasks::contracts::Contract;
    use permguard_host::tasks::handler::TaskHandler;
    use permguard_host_core::manifest::TaskType;
    use permguard_host_core::operations::streams::{
        AnchorView, Frontier, RecordPage, RunSigners, StreamView, SubscriptionView,
    };

    /// A consumer of the stream `<0>/<1>` that keeps nothing, and counts the batches it heard
    /// another instance took; the task `.3` ships it, under `fixture.ring`.
    pub(crate) struct Empty(
        &'static str,
        &'static str,
        AtomicUsize,
        Option<(TaskType, u64)>,
    );

    impl Empty {
        pub(crate) fn of(plane: &'static str, stream_type: &'static str) -> Self {
            Self(plane, stream_type, AtomicUsize::new(0), None)
        }

        fn shipped_by(self, task: (TaskType, u64)) -> Self {
            Self(self.0, self.1, self.2, Some(task))
        }

        /// How many batches it heard another instance took.
        pub(crate) fn taken_elsewhere(&self) -> usize {
            self.2.load(Ordering::SeqCst)
        }
    }

    impl StreamConsumerReads for Empty {
        fn runs(&self, _: &Resource) -> Result<Vec<ConsumedRun>, String> {
            Ok(Vec::new())
        }
        fn locate(&self, _: Tenant, _: &HostId, _: &[u8; 16]) -> Result<Option<Resource>, String> {
            Ok(None)
        }
        fn records(
            &self,
            _: &Resource,
            _: &HostId,
            _: &[u8; 16],
            _: u64,
            _: usize,
        ) -> Result<ConsumedPage, String> {
            Ok(ConsumedPage::default())
        }
        fn batch(
            &self,
            _: &Resource,
            _: &HostId,
            _: &[u8; 16],
            _: u64,
        ) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    impl StreamIngest for Empty {
        fn ingest(
            self: Arc<Self>,
            _: Arc<dyn MemberKeys>,
            _: Option<Arc<dyn RunReceipt>>,
        ) -> Arc<dyn TaskHandler> {
            unreachable!("no task ships it")
        }
        fn relay_to(&self, _: Wake) {}
        fn heard(&self) {
            self.2.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Pass for Empty {
        fn name(&self) -> String {
            format!("consumer {}/{}", self.0, self.1)
        }
        fn plan(&self, _: u64) -> Result<Vec<Passed>, String> {
            Ok(Vec::new())
        }
        fn run(&self, _: u64, _: PassAudit<'_>) -> Result<Option<Vec<Passed>>, String> {
            Ok(Some(Vec::new()))
        }
    }

    impl Inspect for Empty {
        fn role(&self) -> &'static str {
            "consumer"
        }
        fn serves(&self, plane: &str, stream_type: &str) -> bool {
            (self.0, self.1) == (plane, stream_type)
        }
        fn shipped_by(&self) -> Option<(TaskType, u64)> {
            self.3
        }
        fn ring(&self) -> &'static str {
            "fixture.ring"
        }
        fn view(&self) -> Result<StreamView, String> {
            Err("nothing is kept".to_owned())
        }
        fn unnamed_producers(&self) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        fn frontier(&self, _: &str, _: &mut Frontier) -> Result<(), String> {
            Ok(())
        }
        fn records(
            &self,
            _: &str,
            _: Option<(&HostId, &[u8; 16])>,
            _: u64,
            _: usize,
        ) -> Result<Option<RecordPage>, String> {
            Ok(None)
        }
        fn signers(&self, _: &str) -> Result<Vec<RunSigners>, String> {
            Ok(Vec::new())
        }
        fn subscriptions(&self, _: &str) -> Result<Vec<SubscriptionView>, String> {
            Ok(Vec::new())
        }
        fn anchors(&self, _: &str) -> Result<Vec<AnchorView>, String> {
            Ok(Vec::new())
        }
    }

    fn keeping(name: &str, plane: &'static str, stream_type: &'static str) -> Served {
        Served::default().with_consumer(name, Arc::new(Empty::of(plane, stream_type)))
    }

    /// The Plane `plane`, which keeps the consumer of `stream`.
    fn consuming(plane: &str, stream: &str) -> Declaration {
        Declaration::new(plane).stream(StreamDescriptor {
            role: Role::Consumer,
            ..produced(stream)
        })
    }

    fn fixture() -> Declaration {
        consuming("fixture", "fixture/receipts")
    }

    #[test]
    fn a_plane_opens_only_the_streams_it_declares_each_under_its_own_name() {
        let mut held = HostStreams::default();
        let undeclared = held
            .hold(
                None,
                &Declaration::new("fixture"),
                keeping("fixture/receipts", "fixture", "receipts"),
            )
            .expect_err("a stream nobody declared");
        assert!(
            undeclared
                .to_string()
                .contains("`fixture/receipts`, which it does not declare"),
            "{undeclared}"
        );
        let misnamed = held
            .hold(
                None,
                &fixture(),
                keeping("fixture/receipts", "data", "decisions"),
            )
            .expect_err("another Plane's stream under its own name");
        assert!(
            misnamed
                .to_string()
                .contains("a stream that is not that one"),
            "{misnamed}"
        );
        let side = held
            .hold(
                None,
                &Declaration::new("fixture").stream(produced("fixture/receipts")),
                keeping("fixture/receipts", "fixture", "receipts"),
            )
            .expect_err("the side it did not declare");
        assert_eq!(
            side.to_string(),
            "the fixture plane opened a consumer of the stream `fixture/receipts`, which it \
             declares as a producer"
        );
        let twice = held
            .hold(
                None,
                &fixture(),
                keeping("fixture/receipts", "fixture", "receipts").with_consumer(
                    "fixture/receipts",
                    Arc::new(Empty::of("fixture", "receipts")),
                ),
            )
            .expect_err("one stream twice");
        assert!(
            twice
                .to_string()
                .contains("two consumers of the stream `fixture/receipts`"),
            "{twice}"
        );
        assert!(held.all().is_none(), "nothing refused is held");
        held.hold(
            None,
            &fixture(),
            keeping("fixture/receipts", "fixture", "receipts"),
        )
        .expect("what it declares");
        assert_eq!(held.all().expect("held").consumers().count(), 1);
        held.hold(
            None,
            &fixture(),
            keeping("fixture/receipts", "fixture", "receipts"),
        )
        .expect_err("the same Plane again");
        // A side it keeps without writing or reading the stream there is declared as such.
        HostStreams::default()
            .hold(
                None,
                &Declaration::new("fixture")
                    .stream(produced("fixture/receipts"))
                    .keeps_stream_side("fixture/receipts", Role::Consumer),
                keeping("fixture/receipts", "fixture", "receipts"),
            )
            .expect("both sides declared");
    }

    /// What a Plane says it signs a task under is what the stream the task ships is signed under: a
    /// member would otherwise verify its batches under a ring that signed none of them.
    #[test]
    fn a_task_is_signed_under_the_ring_of_the_stream_it_ships() {
        static SHIP: Contract = Contract {
            task_type: TaskType::named("fixture.ship"),
            version: 1,
            provider: permguard_host_core::manifest::Role::Member,
            kind: None,
            messages: "the fixture's",
        };
        let opened = |ring: &'static str| {
            let declaration = fixture().provides_task(SHIP.signed_under(RingId::new(ring)));
            let stream =
                Empty::of("fixture", "receipts").shipped_by((SHIP.task_type, SHIP.version));
            HostStreams::default().hold(
                None,
                &declaration,
                Served::default().with_consumer("fixture/receipts", Arc::new(stream)),
            )
        };

        opened("fixture.ring").expect("one ring");
        assert_eq!(
            opened("fixture.other").expect_err("two rings").to_string(),
            "the fixture plane declares that it signs the task `fixture.ship` under \
             `fixture.other`, and the stream `fixture/receipts` the task ships is signed under \
             `fixture.ring`"
        );
    }

    /// The Plane of a space reaches the streams of that space alone, and a Plane that runs in none
    /// those it opened itself.
    #[test]
    fn the_streams_of_a_space_are_reached_through_it_alone() {
        let mut held = HostStreams::default();
        let space = |byte| PlaneId::from_bytes([byte; 16]);
        let second = consuming("second", "second/notes");
        held.hold(
            Some(space(2)),
            &second,
            keeping("second/notes", "second", "notes"),
        )
        .unwrap();
        held.hold(
            Some(space(1)),
            &fixture(),
            keeping("fixture/receipts", "fixture", "receipts"),
        )
        .unwrap();
        held.hold(Some(space(3)), &fixture(), Served::default())
            .unwrap();
        let names = |served: &Served| -> Vec<String> {
            served
                .consumers()
                .map(|(name, _)| name.to_owned())
                .collect()
        };
        let of_space = |space: PlaneId| {
            held.by_space()
                .find(|(of, _)| *of == space)
                .map(|(_, served)| served)
        };
        assert_eq!(
            names(of_space(space(1)).expect("the first")),
            ["fixture/receipts"]
        );
        assert_eq!(
            names(of_space(space(2)).expect("the second")),
            ["second/notes"]
        );
        assert!(of_space(space(3)).is_none(), "it opened none");
        assert_eq!(held.of_no_space().count(), 0);
        held.hold(
            None,
            &fixture(),
            keeping("fixture/receipts", "fixture", "receipts"),
        )
        .unwrap();
        held.hold(None, &second, keeping("second/notes", "second", "notes"))
            .unwrap();
        let of_no_space: Vec<_> = held
            .of_no_space()
            .map(|(plane, served)| (plane, names(served)))
            .collect();
        assert_eq!(
            of_no_space,
            [
                ("fixture", vec!["fixture/receipts".to_owned()]),
                ("second", vec!["second/notes".to_owned()]),
            ],
            "each Plane its own"
        );
        assert_eq!(
            names(&held.all().expect("every one")),
            [
                "fixture/receipts",
                "second/notes",
                "fixture/receipts",
                "second/notes"
            ],
            "by the space that keeps them"
        );
    }
}
