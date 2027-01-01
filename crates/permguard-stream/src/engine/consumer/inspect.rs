// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a consumer handle answers the Operations API (WP-5.7a): the runs it holds of each producer,
//! their records, signers and anchors, read without creating anything.

use permguard_core::authz::Resource;
use permguard_core::encoding::hex;
use permguard_core::identifier::HostId;
use permguard_host::listed::Listed;
use permguard_host::streams::Inspect;
use permguard_host_core::operations::streams::{
    AnchorView, ConsumerRun, Frontier, RecordPage, ResourceState, RunSigners, StreamView,
    SubscriptionView,
};

use super::super::anchor::anchor_in;
use super::super::reads::{anchor_view, page_view, span_view};
use super::super::{RecordCodec, StreamError, StreamKey};
use super::Consumer;
use super::prune::HeldRuns;

impl<C: RecordCodec> Consumer<C> {
    /// The runs held of `resource`, read below its component alone, so another resource's damage
    /// is not this one's. A text that names no resource of this stream holds none.
    fn held_runs(&self, resource: &str) -> Result<HeldRuns, StreamError> {
        let component = Resource::parse(resource)
            .ok()
            .and_then(|resource| self.component_of(&resource).ok());
        match component {
            Some(component) => self.runs_in(vec![component], None),
            None => Ok(HeldRuns::default()),
        }
    }

    /// Every run held of `resource`, or a refusal: a frontier, its signers and its anchors are what
    /// an operator compares with another Host's, so one left out would read as never received.
    fn all_held_runs(&self, resource: &str) -> Result<Vec<(StreamKey, [u8; 16])>, StreamError> {
        self.held_runs(resource)?
            .whole()
            .map_err(StreamError::Corruption)
    }

    /// Who keeps what a listing could not name, for the log.
    fn keeper(&self) -> String {
        permguard_host::streams::Pass::name(self)
    }
}

impl<C: RecordCodec> Inspect for Consumer<C> {
    fn role(&self) -> &'static str {
        "consumer"
    }

    fn serves(&self, plane: &str, stream_type: &str) -> bool {
        self.descriptor.plane == plane && self.descriptor.stream_type == stream_type
    }

    fn shipped_by(&self) -> Option<(permguard_host_core::manifest::TaskType, u64)> {
        self.descriptor
            .task
            .map(|task| (task.contract.task_type, task.contract.version))
    }

    fn ring(&self) -> &'static str {
        self.descriptor.ring
    }

    fn view(&self) -> Result<StreamView, String> {
        let mut resources: Vec<ResourceState> = Vec::new();
        for (key, _) in self.runs()?.warn_and_go_on(&self.keeper()) {
            if resources.iter().any(|held| held.resource == key.resource) {
                continue;
            }
            let forked = self.mark(&key)?.is_some();
            resources.push(ResourceState {
                resource: key.resource.clone(),
                state: if forked { "forked" } else { "held" }.to_owned(),
                collected: None,
            });
        }
        Ok(StreamView {
            plane: self.descriptor.plane.clone(),
            stream_type: self.descriptor.stream_type.clone(),
            version: self.descriptor.version,
            role: "consumer".to_owned(),
            retention: self.descriptor.retention.as_str().to_owned(),
            ring: self.descriptor.ring.to_owned(),
            task: self
                .descriptor
                .task_type()
                .map(|task| task.as_str().to_owned()),
            resources,
        })
    }

    fn unnamed_producers(&self) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }

    fn frontier(&self, resource: &str, into: &mut Frontier) -> Result<(), String> {
        // From each run's STATE, written after its records: no journal is opened (after the
        // review).
        for (key, run) in self.all_held_runs(resource)? {
            let Some(dir) = self.peek(&key, &run)? else {
                continue;
            };
            let state = dir
                .view(super::STATE)?
                .map(|bytes| super::ConsumerState::decode(&bytes))
                .transpose()?;
            into.consumer.push(ConsumerRun {
                producer: key.producer_host_id,
                run: hex(&run),
                acked: state.map_or(0, |state| state.acked),
                oldest_retained: state.map_or(1, |state| state.oldest_retained),
            });
        }
        Ok(())
    }

    fn records(
        &self,
        resource: &str,
        run: Option<(&HostId, &[u8; 16])>,
        from: u64,
        limit: usize,
    ) -> Result<Option<RecordPage>, String> {
        let Some((producer, run)) = run else {
            return Ok(None);
        };
        let Some((key, _)) = self
            .held_runs(resource)?
            .warn_and_go_on(&self.keeper())
            .into_iter()
            .find(|(key, held)| key.producer_host_id == *producer && held == run)
        else {
            return Ok(None);
        };
        let parsed =
            Resource::parse(resource).map_err(|error| StreamError::Invalid(error.to_string()))?;
        let acked = self
            .with_held(&key, *run, false, |held| Ok(held.acked))?
            .unwrap_or(0);
        let page = self.read_raw(&parsed, *producer, *run, from, limit)?;
        Ok(Some(page_view(
            "consumer",
            producer,
            resource,
            run,
            page,
            limit,
            acked,
            self.descriptor.record_domain,
        )?))
    }

    fn signers(&self, resource: &str) -> Result<Vec<RunSigners>, String> {
        let mut found = Vec::new();
        for (key, run) in self.all_held_runs(resource)? {
            let Some(dir) = self.peek(&key, &run)? else {
                continue;
            };
            let spans = match dir.view(super::SIGNERS)? {
                Some(bytes) => super::super::producer::Spans::decode(&bytes)?,
                None => super::super::producer::Spans::default(),
            };
            for (held, spans) in &spans.runs {
                if *held == run {
                    found.push(RunSigners {
                        role: "consumer".to_owned(),
                        producer: key.producer_host_id,
                        run: hex(&run),
                        spans: spans.iter().map(span_view).collect(),
                    });
                }
            }
        }
        Ok(found)
    }

    fn subscriptions(&self, _resource: &str) -> Result<Vec<SubscriptionView>, String> {
        // A consumer is subscribed to, it keeps no subscription of its own.
        Ok(Vec::new())
    }

    fn anchors(&self, resource: &str) -> Result<Vec<AnchorView>, String> {
        let mut found = Vec::new();
        for (key, run) in self.all_held_runs(resource)? {
            let Some(dir) = self.peek(&key, &run)? else {
                continue;
            };
            if let Some(anchor) = anchor_in(dir.as_ref())? {
                found.push(anchor_view("consumer", &key.producer_host_id, &anchor)?);
            }
        }
        Ok(found)
    }
}

/// The batch files of `run` covering any of `seqs`, `(first, last, name)` by first sequence: the
/// run's batch names listed once, and only those within the sequences' span kept and sorted, so
/// a lookup costs one listing however many batches it answers (BUG-0413).
fn covering(
    run: &dyn super::store::RunFiles,
    seqs: &[u64],
) -> Result<Vec<(u64, u64, String)>, StreamError> {
    let mut wanted = seqs.to_vec();
    wanted.sort_unstable();
    let (Some(&low), Some(&high)) = (wanted.first(), wanted.last()) else {
        return Ok(Vec::new());
    };
    let mut found: Vec<(u64, u64, String)> = run
        .names(super::BATCHES)?
        .into_iter()
        .filter_map(|name| {
            let (first, last) = name.strip_suffix(".jws")?.split_once('-')?;
            let (first, last): (u64, u64) = (first.parse().ok()?, last.parse().ok()?);
            (first <= high && last >= low).then_some((first, last, name))
        })
        .collect();
    found.sort();
    found.retain(|(first, last, _)| {
        wanted
            .get(wanted.partition_point(|seq| seq < first))
            .is_some_and(|seq| seq <= last)
    });
    Ok(found)
}

fn wrap(error: StreamError) -> String {
    error.to_string()
}

impl<C: RecordCodec> permguard_host::composition::StreamConsumerReads for Consumer<C> {
    fn on_ingest(&self, wake: permguard_host::composition::Wake) {
        self.add_reader(wake);
    }

    fn remove_tenant(&self, tenant: permguard_core::identifier::Tenant) -> Result<bool, String> {
        self.forget_tenant(tenant).map_err(wrap)
    }

    fn runs(
        &self,
        resource: &Resource,
    ) -> Result<Vec<permguard_host::composition::ConsumedRun>, String> {
        let mut found = Vec::new();
        for (key, run) in self.runs_of(resource).map_err(wrap)? {
            let Some(dir) = self.peek(&key, &run).map_err(wrap)? else {
                continue;
            };
            let state = dir
                .view(super::STATE)
                .map_err(|error| error.to_string())?
                .map(|bytes| super::ConsumerState::decode(&bytes))
                .transpose()
                .map_err(wrap)?;
            found.push((
                key.producer_host_id.hex(),
                state.and_then(|state| state.opened).unwrap_or_default(),
                hex(&run),
                permguard_host::composition::ConsumedRun {
                    producer: key.producer_host_id,
                    run,
                    acked: state.map_or(0, |state| state.acked),
                    oldest_retained: state.map_or(1, |state| state.oldest_retained),
                },
            ));
        }
        // By producer, then the order the consumer first admitted the runs, kept in each STATE;
        // the run id breaks a tie (owner decision of 2026-10-18, after the review).
        found.sort_by(|left, right| (&left.0, left.1, &left.2).cmp(&(&right.0, right.1, &right.2)));
        Ok(found.into_iter().map(|(.., run)| run).collect())
    }

    fn locate(
        &self,
        tenant: permguard_core::identifier::Tenant,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<Resource>, String> {
        let Some((key, _)) = self
            .runs_of_tenant(tenant)
            .map_err(wrap)?
            .warn_and_go_on(&self.keeper())
            .into_iter()
            .find(|(key, held)| key.producer_host_id == *producer && held == run)
        else {
            return Ok(None);
        };
        Resource::parse(&key.resource)
            .map(Some)
            .map_err(|error| error.to_string())
    }

    fn records(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        from: u64,
        limit: usize,
    ) -> Result<permguard_host::composition::ConsumedPage, String> {
        let page = self
            .read_raw(resource, *producer, *run, from, limit)
            .map_err(wrap)?;
        Ok(permguard_host::composition::ConsumedPage {
            records: page.records,
            low_watermark: page.gap.map(|gap| gap.low_watermark),
        })
    }

    fn records_at(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seqs: &[u64],
    ) -> Result<Vec<(u64, Vec<u8>)>, String> {
        let mut wanted = seqs.to_vec();
        wanted.sort_unstable();
        wanted.dedup();
        let (Some(&low), Some(&high)) = (wanted.first(), wanted.last()) else {
            return Ok(Vec::new());
        };
        let key = self.descriptor.key(resource, *producer).map_err(wrap)?;
        // One hold and one read of the run, from the first position to the last: the records in
        // between are passed over as bytes, never decoded.
        let found = self
            .with_held(&key, *run, false, |held| {
                let from = low.max(held.oldest_retained).max(1);
                let to = high.min(held.acked);
                if from > to {
                    return Ok(Vec::new());
                }
                held.records(from, to)
            })
            .map_err(wrap)?
            .unwrap_or_default();
        Ok(found
            .into_iter()
            .filter(|(seq, _)| wanted.binary_search(seq).is_ok())
            .collect())
    }

    fn batch(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seq: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let key = self.descriptor.key(resource, *producer).map_err(wrap)?;
        let Some(dir) = self.peek(&key, run).map_err(wrap)? else {
            return Ok(None);
        };
        let Some((_, _, name)) = covering(dir.as_ref(), &[seq])
            .map_err(wrap)?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };
        dir.read(super::BATCHES, &name).map_err(wrap)
    }

    fn batches(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        seqs: &[u64],
    ) -> Result<Vec<Vec<u8>>, String> {
        let key = self.descriptor.key(resource, *producer).map_err(wrap)?;
        let Some(dir) = self.peek(&key, run).map_err(wrap)? else {
            return Ok(Vec::new());
        };
        let mut found = Vec::new();
        for (_, _, name) in covering(dir.as_ref(), seqs).map_err(wrap)? {
            // A file pruned since the listing covers nothing any more: the caller finds the
            // sequence uncovered and says so.
            if let Some(bytes) = dir.read(super::BATCHES, &name).map_err(wrap)? {
                found.push(bytes);
            }
        }
        Ok(found)
    }

    fn statement(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
        kid: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        let key = self.descriptor.key(resource, *producer).map_err(wrap)?;
        let Some(dir) = self.peek(&key, run).map_err(wrap)? else {
            return Ok(None);
        };
        // Of the statements naming the key, the latest epoch's: the set the run moved on to.
        let mut found: Option<(u64, Vec<u8>)> = None;
        for name in dir.names(super::STATEMENTS).map_err(wrap)? {
            let Some(bytes) = dir.read(super::STATEMENTS, &name).map_err(wrap)? else {
                continue;
            };
            let statement = permguard_host_core::statement::RingStatement::decode(&bytes)
                .map_err(|error| format!("a kept ring statement: {error}"))?;
            let names_key = statement.keys.iter().any(|text| {
                serde_json::from_str::<permguard_core::keys::Jwk>(text)
                    .is_ok_and(|jwk| jwk.kid == kid)
            });
            if names_key
                && found
                    .as_ref()
                    .is_none_or(|(epoch, _)| statement.epoch > *epoch)
            {
                found = Some((statement.epoch, bytes));
            }
        }
        Ok(found.map(|(_, bytes)| bytes))
    }

    fn resources(&self) -> Result<Listed<Resource>, String> {
        let mut found = Listed::default();
        let mut seen: Vec<Resource> = Vec::new();
        for (key, _) in found.absorb(self.runs().map_err(wrap)?) {
            let resource = Resource::parse(&key.resource).map_err(|error| error.to_string())?;
            if !seen.contains(&resource) {
                seen.push(resource.clone());
                found.push(resource);
            }
        }
        Ok(found)
    }

    fn import_state(
        &self,
        resource: &Resource,
    ) -> Result<Option<permguard_host::tasks::import::State>, String> {
        permguard_host::composition::StreamImport::import_state(self, resource)
    }

    fn retain_above(
        &self,
        floor: std::sync::Arc<dyn permguard_host::composition::StreamFloor>,
    ) -> Result<(), String> {
        *self
            .floor
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::new(
            super::super::retention::PlaneFloor(floor),
        ));
        self.plane_floor
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    fn prefix_head(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<String>, String> {
        let key = self.descriptor.key(resource, *producer).map_err(wrap)?;
        Ok(self
            .with_held(&key, *run, false, |held| {
                if held.oldest_retained <= 1 {
                    return Ok(None);
                }
                // What deleted the prefix keeps its last record's digest: the anchor of the
                // records this Host deleted, or the start of a run it imported past its beginning.
                if let Some(anchor) = super::super::anchor::anchor_in(held.store.as_ref())?
                    && anchor.low_watermark == held.oldest_retained
                {
                    return Ok(Some(anchor.terminal_head));
                }
                Ok(held
                    .store
                    .view(super::START)?
                    .map(|bytes| super::decode_start(&bytes))
                    .transpose()?
                    .filter(|(first_seq, _)| *first_seq == held.oldest_retained)
                    .map(|(_, head)| head))
            })
            .map_err(wrap)?
            .flatten())
    }

    fn admitted_at(
        &self,
        resource: &Resource,
        producer: &HostId,
        run: &[u8; 16],
    ) -> Result<Option<u64>, String> {
        let key = self.descriptor.key(resource, *producer).map_err(wrap)?;
        Ok(self
            .with_held(&key, *run, false, |held| {
                Ok(held.admitted.last().map(|(_, at)| *at))
            })
            .map_err(wrap)?
            .flatten())
    }

    fn signers(
        &self,
        resource: &Resource,
    ) -> Result<Vec<permguard_host::composition::ConsumedSigners>, String> {
        let acked: Vec<(HostId, [u8; 16], u64)> =
            permguard_host::composition::StreamConsumerReads::runs(self, resource)?
                .into_iter()
                .map(|run| (run.producer, run.run, run.acked))
                .collect();
        let mut found = Vec::new();
        for (key, run) in self.runs_of(resource).map_err(wrap)? {
            let Some(dir) = self.peek(&key, &run).map_err(wrap)? else {
                continue;
            };
            let spans = match dir
                .view(super::SIGNERS)
                .map_err(|error| error.to_string())?
            {
                Some(bytes) => super::super::producer::Spans::decode(&bytes).map_err(wrap)?,
                None => super::super::producer::Spans::default(),
            };
            let held = spans
                .runs
                .into_iter()
                .find(|(held, _)| *held == run)
                .map(|(_, spans)| spans)
                .unwrap_or_default();
            found.push(permguard_host::composition::ConsumedSigners {
                producer: key.producer_host_id,
                run,
                acked: acked
                    .iter()
                    .find(|(producer, held, _)| *producer == key.producer_host_id && *held == run)
                    .map_or(0, |(.., acked)| *acked),
                spans: held
                    .into_iter()
                    .map(|span| (span.from_seq, span.kid, span.jwk))
                    .collect(),
            });
        }
        Ok(found)
    }
}
