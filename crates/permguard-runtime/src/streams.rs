// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams of a Host (Host Space Capabilities, Streams): what each Plane opened, kept apart by
//! the space it runs in, so only the Plane of that space reaches them, and together, as the Host
//! ships, collects and reads them.

use std::sync::Arc;

use anyhow::{Result, bail};
use permguard_host::composition::Declaration;
use permguard_host::streams::Served;
use permguard_host_core::ids::PlaneId;

/// What the Planes of a Host opened, in the order they did.
#[derive(Default)]
pub(crate) struct HostStreams(Vec<(Option<PlaneId>, Arc<Served>)>);

impl HostStreams {
    /// Holds what the Plane of `declaration` opened in `space`. Refused when it opened a stream it
    /// did not declare, or one under a name its descriptor does not have: nobody could say whose
    /// records those are.
    pub(crate) fn hold(
        &mut self,
        space: Option<PlaneId>,
        declaration: &Declaration,
        served: Served,
    ) -> Result<()> {
        let plane = declaration.plane();
        let named = |name: &str, serves: &dyn Fn(&str, &str) -> bool| {
            if !declaration
                .streams()
                .iter()
                .any(|stream| stream.stream == name)
            {
                bail!("the {plane} plane opened the stream `{name}`, which it does not declare");
            }
            if !name
                .split_once('/')
                .is_some_and(|(plane, stream_type)| serves(plane, stream_type))
            {
                bail!("the {plane} plane opened under `{name}` a stream that is not that one");
            }
            Ok(())
        };
        for (name, producer) in served.producers() {
            named(name, &|plane, stream_type| {
                producer.serves(plane, stream_type)
            })?;
        }
        for (name, consumer) in served.consumers() {
            named(name, &|plane, stream_type| {
                consumer.serves(plane, stream_type)
            })?;
        }
        if !served.is_empty() {
            self.0.push((space, Arc::new(served)));
        }
        Ok(())
    }

    /// The streams of the Plane that runs in `space`.
    pub(crate) fn of_space(&self, space: &PlaneId) -> Option<&Arc<Served>> {
        self.0
            .iter()
            .find(|(held, _)| held.as_ref() == Some(space))
            .map(|(_, served)| served)
    }

    /// Each space whose Plane opened streams, with them.
    pub(crate) fn by_space(&self) -> impl Iterator<Item = (PlaneId, &Arc<Served>)> {
        self.0
            .iter()
            .filter_map(|(space, served)| Some(((*space)?, served)))
    }

    /// The streams of the Planes that run in no space, each named under its Plane; `None` when they
    /// opened none.
    pub(crate) fn of_no_space(&self) -> Option<Served> {
        let kept: Vec<_> = self.0.iter().filter(|(space, _)| space.is_none()).collect();
        (!kept.is_empty()).then(|| joined(kept.iter().copied(), kept.iter().copied()))
    }

    /// Every stream of the Host: the producers in the order they were opened, then the consumers by
    /// the space that keeps them. `None` when the Host keeps none.
    pub(crate) fn all(&self) -> Option<Served> {
        let mut by_space: Vec<_> = self.0.iter().collect();
        by_space.sort_by_key(|(space, _)| *space);
        (!self.0.is_empty()).then(|| joined(self.0.iter(), by_space.into_iter()))
    }
}

/// The producers of `producing` and the consumers of `consuming`, each in its order.
fn joined<'a>(
    producing: impl Iterator<Item = &'a (Option<PlaneId>, Arc<Served>)>,
    consuming: impl Iterator<Item = &'a (Option<PlaneId>, Arc<Served>)>,
) -> Served {
    let producers = producing
        .flat_map(|(_, served)| served.producers())
        .fold(Served::default(), |all, (name, producer)| {
            all.with(name, Arc::clone(producer))
        });
    consuming
        .flat_map(|(_, served)| served.consumers())
        .fold(producers, |all, (name, consumer)| {
            all.with_consumer(name, Arc::clone(consumer))
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use permguard_core::authz::Resource;
    use permguard_core::identifier::{HostId, Tenant};
    use permguard_host::api::streams::{
        AnchorView, Frontier, RecordPage, RunSigners, StreamView, SubscriptionView,
    };
    use permguard_host::composition::{
        ConsumedPage, ConsumedRun, MemberKeys, RunReceipt, StreamConsumerReads, Wake,
    };
    use permguard_host::membership::record::TaskType;
    use permguard_host::membership::task::TaskHandler;
    use permguard_host::streams::descriptor::testing::produced;
    use permguard_host::streams::{Inspect, Pass, PassAudit, Passed, StreamIngest};

    /// A consumer of the stream `<0>/<1>` that keeps nothing.
    struct Empty(&'static str, &'static str);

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
        fn shipped_by(&self) -> Option<(TaskType, u64)> {
            None
        }
        fn ingest(
            self: Arc<Self>,
            _: Arc<dyn MemberKeys>,
            _: Option<Arc<dyn RunReceipt>>,
        ) -> Arc<dyn TaskHandler> {
            unreachable!("no task ships it")
        }
        fn relay_to(&self, _: Wake) {}
        fn heard(&self) {}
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
        Served::default().with_consumer(name, Arc::new(Empty(plane, stream_type)))
    }

    fn fixture() -> Declaration {
        Declaration::new("fixture").stream(produced("fixture/receipts"))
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
        assert!(held.all().is_none(), "nothing refused is held");
        held.hold(
            None,
            &fixture(),
            keeping("fixture/receipts", "fixture", "receipts"),
        )
        .expect("what it declares");
        assert_eq!(held.all().expect("held").consumers().count(), 1);
    }

    /// The Plane of a space reaches the streams of that space alone; those of the Planes that run
    /// in no space are served together, and never as a space's.
    #[test]
    fn the_streams_of_a_space_are_reached_through_it_alone() {
        let mut held = HostStreams::default();
        let space = |byte| PlaneId::from_bytes([byte; 16]);
        let second = Declaration::new("second").stream(produced("second/notes"));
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
        assert_eq!(
            names(held.of_space(&space(1)).expect("the first")),
            ["fixture/receipts"]
        );
        assert_eq!(
            names(held.of_space(&space(2)).expect("the second")),
            ["second/notes"]
        );
        assert!(held.of_space(&space(3)).is_none(), "it opened none");
        assert!(held.of_no_space().is_none());
        held.hold(
            None,
            &fixture(),
            keeping("fixture/receipts", "fixture", "receipts"),
        )
        .unwrap();
        assert_eq!(
            names(&held.of_no_space().expect("the Host's")),
            ["fixture/receipts"]
        );
        assert_eq!(
            names(&held.all().expect("every one")),
            ["fixture/receipts", "fixture/receipts", "second/notes"],
            "by the space that keeps them"
        );
    }
}
