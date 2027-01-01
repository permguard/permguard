// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a Plane opens its streams when its Host starts, from what the Host hands it
//! ([`Opening`]): the producers it writes with and the consumers it keeps others' records in, on a
//! volume and on a shared backend alike.
//!
//! Each Plane opens an engine of its own on the volume. A stream lives in the space of the Plane
//! that opens it, `spaces/<plane_id>/streams/`; a Plane that runs in no space keeps its own in the
//! Host's, `spaces/<nil>/streams/<plane>/`.

use std::sync::Arc;

use anyhow::Context as _;
use permguard_host::backend::Shared;
use permguard_host::composition::{Backend, Opening, StreamOpening};

use super::consumer::store::ConsumerRuns;
use super::{Consumer, Descriptor, Place, Producer, RecordCodec, Streams};

/// Where the streams of one Plane live.
enum Kept<'a> {
    /// The volume, through an engine of this Plane's.
    Volume(Box<Streams>),
    /// The shared backend, which keeps a consumer's runs and no producer: a Plane that writes a
    /// stream keeps its state on files. The runs are asked of it when a consumer is opened, so a
    /// Plane that receives nothing needs none.
    Shared(&'a Shared),
}

/// The streams of one Plane, as it opens them.
pub struct PlaneStreams<'a> {
    opening: &'a Opening<'a>,
    host: &'a StreamOpening<'a>,
    place: Place<'a>,
    kept: Kept<'a>,
}

impl<'a> PlaneStreams<'a> {
    /// The streams of the Plane that `opening` opens; `None` on a Host that keeps none, having no
    /// operations ring to sign a run with.
    pub fn open(opening: &'a Opening<'a>) -> anyhow::Result<Option<Self>> {
        let Some(host) = opening.streams.as_ref() else {
            return Ok(None);
        };
        let kept = match opening.backend {
            Backend::Volume(volume) => Kept::Volume(Box::new(
                Streams::open(
                    volume,
                    host.identity,
                    Arc::clone(host.operations),
                    Arc::clone(host.time),
                )
                .context("opening the stream engine")?,
            )),
            Backend::Shared(shared) => Kept::Shared(shared),
        };
        Ok(Some(Self {
            opening,
            host,
            place: opening.space.map_or(Place::Host(opening.plane), |space| {
                Place::Space(space.plane_id())
            }),
            kept,
        }))
    }

    /// The producer of `descriptor`, sealing under the key set it names, each batch kept
    /// `streams.acknowledged_retention` after its coordinators acknowledged it, so one restored
    /// from a snapshot is resent what it lost (WP-7.9b). `None` on a shared backend.
    ///
    /// It seals nothing when the Plane's configuration turns that key set off, or when the stream
    /// is another Plane's, whose keys this one never holds; it is refused when the Plane names a
    /// key set of its own that it did not declare.
    pub fn producer<C: RecordCodec>(
        &self,
        descriptor: Descriptor,
        codec: C,
    ) -> anyhow::Result<Option<Producer<C>>> {
        let Kept::Volume(engine) = &self.kept else {
            return Ok(None);
        };
        let ring = if descriptor.plane == self.opening.plane {
            self.host.ring(descriptor.ring)?
        } else {
            None
        };
        let producer = engine
            .register_producer(self.place, descriptor, codec)
            .context("opening the stream engine")?
            .with_acknowledged_retention(self.opening.config.stream_acknowledged_retention());
        Ok(Some(match ring {
            Some(ring) => producer
                .with_signer(Arc::clone(ring))
                .context("opening the stream engine")?,
            None => producer,
        }))
    }

    /// The consumer of `descriptor`, its runs kept as long as the memberships that bring them say
    /// (WP-5.6b).
    pub fn consumer<C: RecordCodec>(
        &self,
        descriptor: Descriptor,
        codec: C,
    ) -> anyhow::Result<Consumer<C>> {
        let consumer = match &self.kept {
            Kept::Volume(engine) => engine
                .register_consumer(self.place, descriptor, codec)
                .context("opening the stream engine")?,
            Kept::Shared(shared) => {
                let runs = shared
                    .handle::<ConsumerRuns>()
                    .context("the shared backend keeps no stream consumer's runs")?;
                Consumer::over(
                    (runs.0)(self.place, &descriptor),
                    descriptor,
                    codec,
                    Arc::clone(self.host.time),
                )
                .context("opening the stream consumers")?
            }
        };
        Ok(consumer.with_retention(Arc::clone(self.host.retention)))
    }

    /// What the memberships say of how long what is shipped here is kept.
    pub fn retention(&self) -> &Arc<dyn permguard_host::streams::Retention> {
        self.host.retention
    }
}
