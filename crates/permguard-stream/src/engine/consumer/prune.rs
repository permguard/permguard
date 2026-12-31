// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A consumer's retention (WP-5.6b): the batches admitted longer ago than the retention of the
//! task that ships them, and for `history` no loaded temporal contract reads, go once the run's
//! anchor and the audit record are written.
//!
//! ```text
//! per run   bound = the last batch admitted at least `retention_seconds` ago, min `acked`, min
//!           the `history` floor; through = the last whole batch file below it
//!           ANCHOR (cumulative) ─▶ the audit record ─▶ STATE oldest_retained = through + 1
//!           ─▶ Journal::drop_prefix below the first RECORDS frame past `through`
//!           ─▶ the batch files at or below `through`, unlinked and flushed
//! ```
//!
//! The producer directory's `RESERVE` is released before anything is written and allocated
//! again after.

use permguard_core::authz::Resource;
use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, read_hex};
use permguard_host::listed::Listed;

use super::super::anchor::{ANCHOR, Anchor, envelope_digest};
use super::super::batch::SealedBatch;
use super::super::producer::{RECORDS, Spans, decode_group};
use super::super::retention::prune_bound;
use super::super::{RecordCodec, Retention, StreamError, StreamKey};
use super::store::RunFiles;
use super::{ADMITTED, BATCHES, Consumer, ConsumerState, Held, SIGNERS, STATE, encode_admitted};
use permguard_host::streams::{PassAudit, Passed};

/// The name the job and the audit record give a consumer stream: plane, type, resource digest,
/// producer and run.
pub(super) fn pruned_name(key: &StreamKey, run: &[u8; 16]) -> String {
    format!(
        "{}/{}/{}/{}/{}",
        key.plane,
        key.stream_type,
        key.resource_component(),
        key.producer_host_id.hex(),
        hex(run)
    )
}

/// The batch files of a run, `(first, last, name)`, in order.
fn batch_files(run: &dyn RunFiles) -> Result<Vec<(u64, u64, String)>, StreamError> {
    let mut found = Vec::new();
    for name in run.names(BATCHES)? {
        let Some((first, last)) = name
            .strip_suffix(".jws")
            .and_then(|range| range.split_once('-'))
            .and_then(|(first, last)| Some((first.parse().ok()?, last.parse().ok()?)))
        else {
            continue;
        };
        found.push((first, last, name));
    }
    found.sort();
    Ok(found)
}

/// The resource a run's records are of: from a batch file it holds, or its anchor.
fn resource_of(run: &dyn RunFiles) -> Result<Option<String>, StreamError> {
    if let Some((_, _, name)) = batch_files(run)?.first()
        && let Some(bytes) = run.read(BATCHES, name)?
    {
        return Ok(Some(
            SealedBatch::decode(&bytes)?
                .envelope_unverified()?
                .stream_key
                .resource,
        ));
    }
    Ok(run
        .view(ANCHOR)?
        .map(|bytes| Anchor::decode(&bytes))
        .transpose()?
        .map(|anchor| anchor.resource))
}

/// The runs a consumer's listing read, `(key, run)`, and the names of producers and runs it met
/// that are no id, by their paths.
pub(super) type HeldRuns = Listed<(StreamKey, [u8; 16])>;

impl<C: RecordCodec> Consumer<C> {
    /// Every run this consumer holds.
    pub(super) fn runs(&self) -> Result<HeldRuns, StreamError> {
        self.runs_in(self.runs.components()?, None)
    }

    /// Every run this consumer holds of `tenant`'s resources, reading that tenant's directory
    /// alone, never another tenant's (Tenants on the volume, At rest, by directory).
    pub(super) fn runs_of_tenant(
        &self,
        tenant: permguard_core::identifier::Tenant,
    ) -> Result<HeldRuns, StreamError> {
        self.runs_in(self.runs.components_of(&tenant.to_string())?, None)
    }

    /// The runs this consumer holds of `resource`, reading its directory alone, never another
    /// resource's or another tenant's (WP-6.1b; Tenants on the volume, At rest, by directory).
    ///
    /// Every one, or a refusal: what is read of one resource, the records and signers of a
    /// ledger's history, is read as all of it, so a name there that is no id refuses this resource
    /// and no other.
    pub(super) fn runs_of(
        &self,
        resource: &Resource,
    ) -> Result<Vec<(StreamKey, [u8; 16])>, StreamError> {
        self.runs_in(vec![self.component_of(resource)?], Some(resource))?
            .whole()
            .map_err(StreamError::Corruption)
    }

    /// The component the runs of `resource` are held under, whichever producer they are of.
    pub(super) fn component_of(&self, resource: &Resource) -> Result<String, StreamError> {
        Ok(self
            .descriptor
            .key(resource, HostId::from_bytes([0; 16]))?
            .consumer_component())
    }

    /// The runs held under `components`; of one resource when `only` names it, the one component
    /// its directory is.
    pub(super) fn runs_in(
        &self,
        components: Vec<String>,
        only: Option<&Resource>,
    ) -> Result<HeldRuns, StreamError> {
        let mut found = HeldRuns::default();
        for component in components {
            for producer in found.absorb(self.runs.producers(&component)?) {
                for run in self.runs.runs(&component, producer)? {
                    let Some(run_id) = read_hex(&run) else {
                        found.misname(format!("{component}/{}/{run}", producer.hex()));
                        continue;
                    };
                    let Some(held) = self.runs.peek(&component, producer, &run)? else {
                        continue;
                    };
                    let resource = match resource_of(held.as_ref())? {
                        Some(resource) => Resource::parse(&resource)
                            .map_err(|error| StreamError::Corruption(error.to_string()))?,
                        // A run started past its beginning holds no batch until the origin ships
                        // again (BUG-0128): its directory is the resource asked for, by its digest.
                        None => match only {
                            Some(resource) if held.view(super::START)?.is_some() => {
                                resource.clone()
                            }
                            _ => continue,
                        },
                    };
                    let key = self.descriptor.key(&resource, producer)?;
                    if key.consumer_component() != component {
                        return Err(StreamError::Corruption(format!(
                            "the run at `{component}/{}/{run}` holds another resource",
                            producer.hex()
                        )));
                    }
                    found.push((key, run_id));
                }
            }
        }
        Ok(found)
    }

    /// What one pass would delete of `key`'s run `run`, or deletes when `audit` is given.
    pub(super) fn prune_run(
        &self,
        key: &StreamKey,
        run: [u8; 16],
        now: u64,
        audit: Option<PassAudit<'_>>,
    ) -> Result<Passed, StreamError> {
        let name = pruned_name(key, &run);
        let nothing = || Passed::nothing(name.clone(), "consumer");
        let retention = self
            .retention
            .as_ref()
            .zip(self.descriptor.task_type())
            .and_then(|(held, task)| held.seconds(task, &key.resource, &key.producer_host_id));
        let pruned = self.with_held(key, run, false, |held| {
            let Some(retention) = retention else {
                return Ok(nothing());
            };
            if audit.is_some() {
                // Batch files a crash left below what is retained: decided, and finished.
                let stale: Vec<String> = batch_files(held.store.as_ref())?
                    .into_iter()
                    .filter(|(_, last, _)| *last < held.oldest_retained)
                    .map(|(_, _, name)| name)
                    .collect();
                if !stale.is_empty() {
                    held.store.unlink(BATCHES, &stale)?;
                }
            }
            if audit.is_some()
                && let Some((through, at)) = held.undated.take()
            {
                // Dated by the open that found them; written here, off any read path.
                held.store
                    .append(ADMITTED, &encode_admitted(through, at)?)?;
                held.admitted.push((through, at));
            }
            // A batch file straddling what the run retains is not one this run wrote: refused,
            // as a producer refuses one straddling its mark (after the review).
            if let Some((_, _, name)) =
                batch_files(held.store.as_ref())?
                    .iter()
                    .find(|(first, last, _)| {
                        *first < held.oldest_retained && *last >= held.oldest_retained
                    })
            {
                return Err(StreamError::Corruption(format!(
                    "the batch `{name}` straddles what run {} retains",
                    hex(&run)
                )));
            }
            // The admissions in order, up to the first not yet past retention: a later batch dated
            // earlier never carries an unexpired one along (after the review).
            let Some(mut bound) = held
                .admitted
                .iter()
                .take_while(|(_, at)| at.saturating_add(retention) <= now)
                .map(|(through, _)| *through)
                .last()
            else {
                return Ok(nothing());
            };
            bound = bound.min(held.acked);
            let floor = self
                .floor
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if self.descriptor.retention == Retention::History
                && let Some(floor) = floor
            {
                bound = bound.min(floor.retention_safe(&key.resource, &run).unwrap_or(0));
            }
            let mut expected = held.oldest_retained;
            let mut files = Vec::new();
            for (first, last, name) in batch_files(held.store.as_ref())? {
                if last < held.oldest_retained {
                    continue;
                }
                if first != expected || last > bound || files.len() == prune_bound() {
                    break;
                }
                expected = last + 1;
                files.push((first, last, name));
            }
            let Some(&(_, through, _)) = files.last() else {
                return Ok(nothing());
            };
            let pruned = Passed {
                stream: name.clone(),
                role: "consumer",
                run: Some(run),
                through,
                batches: files.len() as u64,
            };
            if let Some(audit) = audit {
                self.delete(held, key, run, &files, &pruned, audit)?;
            }
            Ok(pruned)
        })?;
        let pruned = pruned.unwrap_or_else(nothing);
        if pruned.run.is_none()
            && let Some(audit) = audit
        {
            audit(&pruned).map_err(StreamError::Invalid)?;
        }
        Ok(pruned)
    }

    /// The writes of a pass over one run: the anchor, the record, STATE, the journal prefix,
    /// the batch files.
    fn delete(
        &self,
        held: &mut Held,
        key: &StreamKey,
        run: [u8; 16],
        files: &[(u64, u64, String)],
        pruned: &Passed,
        audit: PassAudit<'_>,
    ) -> Result<(), StreamError> {
        let (component, producer) = Self::place_of(key);
        self.runs.release_reserve(&component, producer)?;
        let deleted = self.delete_reserved(held, key, run, files, pruned, audit);
        self.runs.keep_reserve(&component, producer);
        deleted
    }

    fn delete_reserved(
        &self,
        held: &mut Held,
        key: &StreamKey,
        run: [u8; 16],
        files: &[(u64, u64, String)],
        pruned: &Passed,
        audit: PassAudit<'_>,
    ) -> Result<(), StreamError> {
        let retained_below = held.oldest_retained - 1;
        let anchor = held
            .store
            .view(ANCHOR)?
            .map(|bytes| Anchor::decode(&bytes))
            .transpose()?;
        let anchored = anchor.as_ref().map_or(0, |anchor| anchor.through);
        let mut covering = anchor.map(|anchor| anchor.covering).unwrap_or_default();
        if anchored < retained_below {
            return Err(StreamError::Corruption(format!(
                "run {}'s records were deleted past its anchor",
                hex(&run)
            )));
        }
        if anchored > retained_below {
            // A pass a crash stopped after its anchor and before STATE: covered again below.
            let again = batch_files(held.store.as_ref())?
                .iter()
                .filter(|(first, last, _)| *first > retained_below && *last <= anchored)
                .count();
            let kept = covering.len().checked_sub(again).ok_or_else(|| {
                StreamError::Corruption(format!(
                    "run {}'s anchor covers fewer batches than it names",
                    hex(&run)
                ))
            })?;
            covering.truncate(kept);
        }
        let mut last = None;
        for (_, _, name) in files {
            let bytes = held.store.read(BATCHES, name)?.ok_or_else(|| {
                StreamError::Corruption(format!("the batch `{name}` went before its anchor"))
            })?;
            let envelope = SealedBatch::decode(&bytes)?.envelope_unverified()?;
            covering.push(envelope_digest(&envelope)?);
            last = Some((envelope, bytes));
        }
        let Some((envelope, checkpoint)) = last else {
            return Ok(());
        };
        let spans = match held.store.view(SIGNERS)? {
            Some(bytes) => Spans::decode(&bytes)?,
            None => Spans::default(),
        };
        let signers = spans
            .runs
            .iter()
            .find(|(held_run, _)| *held_run == run)
            .map(|(_, spans)| {
                spans
                    .iter()
                    .filter(|span| span.from_seq <= pruned.through)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let anchor = Anchor {
            resource: key.resource.clone(),
            run,
            low_watermark: pruned.through + 1,
            through: pruned.through,
            terminal_head: envelope.head,
            covering,
            signers,
            checkpoint,
        };
        held.store.replace_view(ANCHOR, &anchor.encode()?)?;
        audit(pruned).map_err(|error| {
            StreamError::Invalid(format!(
                "the deletion could not be audited, and nothing was deleted: {error}"
            ))
        })?;
        held.store.replace_view(
            STATE,
            &ConsumerState {
                acked: held.acked,
                oldest_retained: pruned.through + 1,
                opened: held.opened,
            }
            .encode()?,
        )?;
        held.oldest_retained = pruned.through + 1;

        // The journal: below the segment of the first RECORDS frame past `through`.
        let mut keep_from = held.store.next_index();
        for frame in held.store.frames()? {
            if frame.kind != RECORDS {
                continue;
            }
            let (start, group) = decode_group(&frame.payload)?;
            if start + group.len() as u64 - 1 > pruned.through {
                keep_from = frame.index;
                break;
            }
        }
        if let Some(at) = held
            .store
            .segment_starts()
            .into_iter()
            .filter(|start| *start <= keep_from)
            .max()
            && at > held.store.first_index()
        {
            let reached = held.store.drop_prefix(at)?;
            if reached != at {
                return Err(StreamError::Corruption(format!(
                    "the journal's prefix was to end at frame {at}, and ends at {reached}"
                )));
            }
            held.groups.retain(|(_, index)| *index >= at);
        }
        held.admitted
            .retain(|(through, _)| *through > pruned.through);

        let names: Vec<String> = files.iter().map(|(_, _, name)| name.clone()).collect();
        held.store.unlink(BATCHES, &names)?;
        Ok(())
    }
}
