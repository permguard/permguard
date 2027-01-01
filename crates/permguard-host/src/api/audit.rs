// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The audit routes (WP-3.7, owner decisions of 2026-10-11): the records of one trail, its
//! checkpoints and its export, under `audit.read` on the trail's resource.
//!
//! | Route                                     | Answers                                                  |
//! | ----------------------------------------- | -------------------------------------------------------- |
//! | `GET /host/v1/audit/{class}/records`      | one page: records, gaps, frontier, cursor, anchor        |
//! | `GET /host/v1/audit/{class}/checkpoints`  | the signed checkpoints and the `host.operations` set     |
//! | `GET /host/v1/audit/{class}/export`       | one page up to a fixed frontier; the first page carries  |
//! |                                           | the checkpoints and the `host.operations` set too        |
//! | `POST /host/v1/audit/{class}/checkpoints` | an on-demand checkpoint up to the trail's last record,   |
//! |                                           | under `audit.checkpoint` (BUG-0081)                      |
//!
//! The resource is authorized before the class or any filter is read, so a caller without the
//! grant learns nothing of what the query names. Each record travels as its canonical bytes
//! beside its digest: a client checks the chain and the checkpoints without trusting the answer.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_host_core::operations::host::{
    AuditAnchorView, AuditCheckpointQuery, AuditCheckpointRequest, AuditCheckpointTaken,
    AuditCheckpointView, AuditCheckpoints, AuditExportPage, AuditExportQuery, AuditGapView,
    AuditQuery, AuditRecordPage, AuditRecordView, RingView,
};

use permguard_core::authz::{Actor, Resource, operations};
use permguard_core::{ErrorClass, codes};

use crate::audit::Class;
use crate::audit::checkpoint::Anchor;
use crate::audit::query::{self, CheckpointFile, Gap, Page, QueryError};
use permguard_host_core::rings::HOST_OPERATIONS;

use super::{HostApi, Refusal};

fn invalid(detail: impl Into<String>) -> Refusal {
    Refusal::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        detail,
    )
}

fn unavailable(detail: impl Into<String>) -> Refusal {
    Refusal::new(
        ErrorClass::Unavailable,
        codes::host::AUDIT_UNAVAILABLE,
        detail,
    )
}

fn refusal(error: QueryError) -> Refusal {
    match error {
        QueryError::Cursor(detail) | QueryError::Invalid(detail) => invalid(detail),
        QueryError::Storage(detail) => {
            unavailable(format!("the audit trail could not be read: {detail}"))
        }
    }
}

fn limit_of(limit: Option<u32>) -> Result<Option<usize>, Refusal> {
    match limit {
        None => Ok(None),
        Some(limit) => usize::try_from(limit)
            .ok()
            .filter(|limit| (1..=query::MAX_LIMIT).contains(limit))
            .map(Some)
            .ok_or_else(|| invalid(format!("`limit` is 1 to {}", query::MAX_LIMIT))),
    }
}

fn records(page: &Page) -> Result<Vec<AuditRecordView>, Refusal> {
    page.records
        .iter()
        .map(|record| {
            let bytes = record
                .encode()
                .map_err(|error| unavailable(error.to_string()))?;
            Ok(AuditRecordView {
                seq: record.seq,
                at: record.at,
                action: record.action.clone(),
                outcome: record.outcome.clone(),
                digest: crate::audit::record::digest_of(&bytes).to_string(),
                record: URL_SAFE_NO_PAD.encode(bytes),
            })
        })
        .collect()
}

fn gaps(page: &Page) -> Vec<AuditGapView> {
    page.gaps
        .iter()
        .map(|gap| match gap {
            Gap::Retention { below, through } => AuditGapView {
                kind: "retention".to_owned(),
                from_seq: Some(0),
                to_seq: below.checked_sub(1),
                count: None,
                through: Some(through.clone()),
            },
            Gap::Dropped { seq, count } => AuditGapView {
                kind: "dropped".to_owned(),
                from_seq: None,
                to_seq: Some(*seq),
                count: Some(*count),
                through: None,
            },
            Gap::Missing { from, to } => AuditGapView {
                kind: "missing".to_owned(),
                from_seq: Some(*from),
                to_seq: Some(*to),
                count: None,
                through: None,
            },
        })
        .collect()
}

fn anchor(anchor: Option<&Anchor>) -> Option<AuditAnchorView> {
    anchor.map(|anchor| AuditAnchorView {
        low_watermark: anchor.low_watermark,
        through: anchor.through.clone(),
        checkpoint: anchor.checkpoint.to_string(),
    })
}

fn checkpoints(files: Vec<CheckpointFile>) -> Vec<AuditCheckpointView> {
    files
        .into_iter()
        .map(|file| AuditCheckpointView {
            name: file.name,
            envelope: URL_SAFE_NO_PAD.encode(file.envelope),
            witness: file.witness.map(|witness| URL_SAFE_NO_PAD.encode(witness)),
        })
        .collect()
}

impl HostApi {
    /// The class and resource of an audit route, `audit.read` admitted on the resource first.
    fn audit_trail(
        &self,
        actor: &Actor,
        class: &str,
        resource: &str,
        malformed: Option<&str>,
    ) -> Result<(&crate::audit::Engine, Class, String, super::Admitted<'_>), Refusal> {
        self.audit_trail_under(actor, operations::AUDIT_READ, class, resource, malformed)
    }

    /// The class and resource of an audit route, `operation` admitted on the resource first.
    fn audit_trail_under(
        &self,
        actor: &Actor,
        operation: &str,
        class: &str,
        resource: &str,
        malformed: Option<&str>,
    ) -> Result<(&crate::audit::Engine, Class, String, super::Admitted<'_>), Refusal> {
        let resource =
            Resource::parse(resource).map_err(|error| invalid(format!("`resource`: {error}")))?;
        let admitted = self.admit_on(actor, operation, &resource)?;
        if let Some(malformed) = malformed {
            return Err(invalid(malformed.to_owned()));
        }
        let class = Class::parse(class).ok_or_else(|| {
            invalid(format!(
                "`{class}` is not an audit class: security, operations or access"
            ))
        })?;
        let engine = self
            .audit
            .as_deref()
            .ok_or_else(|| unavailable("no audit trail is open on this process"))?;
        Ok((engine, class, resource.to_string(), admitted))
    }

    /// The `host.operations` set the checkpoints are signed under, when the Host composes it.
    fn operations_keys(&self) -> Option<RingView> {
        self.ring(HOST_OPERATIONS).ok()
    }

    /// The `keys export` document of `host.operations`, retained keys and revocations included.
    fn verification_keys(&self) -> Option<String> {
        self.keys
            .ring(HOST_OPERATIONS)
            .and_then(|ring| ring.export_document().ok())
    }

    /// `GET /host/v1/audit/{class}/records`: one page under `audit.read` on the resource.
    pub fn audit_records(
        &self,
        actor: &Actor,
        class: &str,
        query: &AuditQuery,
    ) -> Result<AuditRecordPage, Refusal> {
        let (engine, class, resource, _admitted) =
            self.audit_trail(actor, class, &query.resource, query.malformed.as_deref())?;
        let page = engine
            .read(
                class,
                &resource,
                &query::Query {
                    from: query.from,
                    to: query.to,
                    limit: limit_of(query.limit)?,
                    cursor: query.cursor.clone(),
                    frontier: None,
                },
            )
            .map_err(refusal)?;
        Ok(AuditRecordPage {
            class: class.as_str().to_owned(),
            records: records(&page)?,
            gaps: gaps(&page),
            frontier: page.frontier,
            next_cursor: page.next.clone(),
            anchor: anchor(page.anchor.as_ref()),
            resource,
        })
    }

    /// `GET /host/v1/audit/{class}/checkpoints`: under `audit.read` on the resource.
    pub fn audit_checkpoints(
        &self,
        actor: &Actor,
        class: &str,
        query: &AuditCheckpointQuery,
    ) -> Result<AuditCheckpoints, Refusal> {
        let (engine, class, resource, _admitted) =
            self.audit_trail(actor, class, &query.resource, None)?;
        let list = engine
            .checkpoints(class, &resource, query.period.as_deref())
            .map_err(refusal)?;
        Ok(AuditCheckpoints {
            class: class.as_str().to_owned(),
            resource,
            checkpoints: checkpoints(list.files),
            omitted: list.omitted as u64,
            keys: self.operations_keys(),
            verification_keys: self.verification_keys(),
        })
    }

    /// `POST /host/v1/audit/{class}/checkpoints`: checkpoints the trail up to its last record now,
    /// under `audit.checkpoint` on the resource (BUG-0081). The current day is then covered by a
    /// signature, not only by the hash chain whose last link nothing follows; a trail already
    /// covered answers its newest checkpoint and writes none.
    pub fn audit_checkpoint(
        &self,
        actor: &Actor,
        class: &str,
        request: &AuditCheckpointRequest,
    ) -> Result<AuditCheckpointTaken, Refusal> {
        let (engine, class, resource, _admitted) = self.audit_trail_under(
            actor,
            operations::AUDIT_CHECKPOINT,
            class,
            &request.resource,
            None,
        )?;
        if !engine.seals() {
            return Err(unavailable(
                "this process seals no audit trail: no `host.operations` signer is composed",
            ));
        }
        // A trail that does not exist is not created to be checkpointed.
        let held = engine
            .trails_held()
            .map_err(|error| unavailable(error.to_string()))?
            .contains(&(class, resource.clone()));
        let newest = if held {
            engine
                .checkpoint(class, &resource)
                .map_err(|error| unavailable(error.to_string()))?
        } else {
            None
        };
        let checkpoint = match newest {
            None => None,
            Some(name) => {
                let period = name.split('.').next().unwrap_or_default().to_owned();
                engine
                    .checkpoints(class, &resource, Some(&period))
                    .map_err(refusal)?
                    .files
                    .into_iter()
                    .find(|file| file.name == name)
                    .map(|file| checkpoints(vec![file]))
                    .and_then(|mut views| views.pop())
            }
        };
        Ok(AuditCheckpointTaken {
            class: class.as_str().to_owned(),
            resource,
            checkpoint,
            verification_keys: self.verification_keys(),
        })
    }

    /// `GET /host/v1/audit/{class}/export`: one page up to the frontier the first page fixed,
    /// under `audit.read` on the resource.
    pub fn audit_export(
        &self,
        actor: &Actor,
        class: &str,
        query: &AuditExportQuery,
    ) -> Result<AuditExportPage, Refusal> {
        let (engine, class, resource, _admitted) =
            self.audit_trail(actor, class, &query.resource, query.malformed.as_deref())?;
        let page = engine
            .export(
                class,
                &resource,
                &query::Query {
                    from: None,
                    to: None,
                    limit: limit_of(query.limit)?,
                    cursor: query.cursor.clone(),
                    frontier: query.frontier,
                },
            )
            .map_err(refusal)?;
        let first = query.cursor.is_none();
        let (held, omitted) = if first {
            let mut list = engine
                .checkpoints(class, &resource, None)
                .map_err(refusal)?;
            list.files.retain(|file| {
                crate::audit::checkpoint::read_unverified(&file.envelope)
                    .is_ok_and(|checkpoint| checkpoint.last_seq < page.frontier)
            });
            (checkpoints(list.files), list.omitted as u64)
        } else {
            (Vec::new(), 0)
        };
        Ok(AuditExportPage {
            class: class.as_str().to_owned(),
            records: records(&page)?,
            gaps: gaps(&page),
            frontier: page.frontier,
            next_cursor: page.next.clone(),
            anchor: anchor(page.anchor.as_ref()),
            checkpoints: held,
            omitted,
            keys: if first { self.operations_keys() } else { None },
            verification_keys: if first {
                self.verification_keys()
            } else {
                None
            },
            resource,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host_core::operations::host::{
        AuditCheckpointQuery, AuditCheckpointRequest, AuditExportQuery, AuditQuery,
    };
    use std::sync::Arc;

    use permguard_core::authz::Selector;
    use permguard_core::{AuditEvent, Subject};

    use super::super::testing::{actor, reopen};
    use super::*;
    use crate::audit::{Engine, Stamp};
    use permguard_core::identifier::HostId;

    /// A facade with an audit engine holding three `security` records of `plane/control`, and an
    /// auditor allowed `audit.read` on `plane/control` alone.
    async fn audited(tag: &str) -> HostApi {
        let root = std::env::temp_dir().join(format!(
            "permguard-host-api-audit-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let (mut api, _, volume) = reopen(&root, vec![HOST_OPERATIONS]);
        let engine = Engine::open(
            &volume,
            crate::audit::REGISTRY,
            Stamp {
                host_id: HostId::from_bytes([1; 16]),
                boot_id: [2; 16],
                build: "9.9.9".to_owned(),
                config_revision: crate::audit::config_revision([]),
            },
            Arc::clone(&api.time),
            None,
        )
        .expect("the engine opens");
        for zone in ["z1", "z2", "z3"] {
            engine
                .append(
                    &AuditEvent::new("zone.created", Subject::System("catalog")).on(zone),
                    None,
                )
                .expect("a security record");
        }
        api.audit = Some(Arc::new(engine));
        crate::api::testing::grant_to(
            AUDITOR,
            &[operations::AUDIT_READ],
            &Selector::under(Resource::parse("plane/control").expect("a resource")).to_string(),
        );
        std::mem::forget(volume);
        api
    }

    const AUDITOR: &str = "spiffe://acme/auditor";

    fn query(resource: &str) -> AuditQuery {
        AuditQuery {
            resource: resource.to_owned(),
            ..AuditQuery::default()
        }
    }

    #[tokio::test]
    async fn reading_needs_audit_read_on_the_resource_before_any_filter() {
        let api = audited("admitted").await;
        let auditor = actor(AUDITOR);
        // Outside the grant, whatever the class or the filters say: a denial, never a validation
        // answer that would tell the caller something of the query.
        for (class, from, to) in [("security", None, None), ("bogus", Some(9), Some(1))] {
            let refused = api
                .audit_records(
                    &auditor,
                    class,
                    &AuditQuery {
                        from,
                        to,
                        ..query("host")
                    },
                )
                .expect_err("outside the grant");
            assert!(
                matches!(&refused, Refusal::Denied(denial) if denial.http_status() == 403),
                "{refused:?}"
            );
        }
        let refused = api
            .audit_records(&Actor::Anonymous, "security", &query("plane/control"))
            .expect_err("nobody");
        assert!(matches!(refused, Refusal::Denied(denial) if denial.http_status() == 401));
        // Inside it, the class and the filters are read.
        let refused = api
            .audit_records(&auditor, "bogus", &query("plane/control"))
            .expect_err("no such class");
        assert_eq!(
            refused.error().map(|error| error.code()),
            Some(codes::common::INVALID_ARGUMENT)
        );
        let page = api
            .audit_records(&auditor, "security", &query("plane/control"))
            .expect("served");
        assert_eq!(page.records.len(), 3);
        assert_eq!(page.frontier, 3);
        let bytes = URL_SAFE_NO_PAD
            .decode(&page.records[0].record)
            .expect("base64url");
        assert_eq!(
            crate::audit::record::digest_of(&bytes).to_string(),
            page.records[0].digest
        );
        let held = api
            .audit_checkpoints(
                &auditor,
                "security",
                &AuditCheckpointQuery {
                    resource: "plane/control".to_owned(),
                    period: None,
                },
            )
            .expect("served");
        assert!(held.checkpoints.is_empty(), "nothing sealed yet");
        assert_eq!(
            held.keys.map(|keys| keys.ring),
            Some(HOST_OPERATIONS.to_owned())
        );
        // The export document `audit verify --keys` reads.
        let document = held.verification_keys.expect("the key document");
        crate::audit::checkpoint::Keys::from_document(&document).expect("the keys read");
    }

    /// BUG-0081: an on-demand checkpoint, under its own grant, signs the trail up to its last
    /// record; one already covering it is answered again, and a trail with no record gets none.
    #[tokio::test]
    async fn an_on_demand_checkpoint_needs_its_grant_and_signs_up_to_the_last_record() {
        const SEALER: &str = "spiffe://acme/sealer";
        let api = audited("on-demand").await;
        crate::api::testing::grant_to(
            SEALER,
            &[operations::AUDIT_CHECKPOINT],
            &Selector::under(Resource::parse("plane/control").expect("a resource")).to_string(),
        );
        let request = AuditCheckpointRequest {
            resource: "plane/control".to_owned(),
        };
        // `audit.read` does not make the Host sign.
        let refused = api
            .audit_checkpoint(&actor(AUDITOR), "security", &request)
            .expect_err("a reader");
        assert!(
            matches!(&refused, Refusal::Denied(denial) if denial.http_status() == 403),
            "{refused:?}"
        );
        // A process that seals nothing says so.
        let refused = api
            .audit_checkpoint(&actor(SEALER), "security", &request)
            .expect_err("no signer");
        assert_eq!(
            refused.error().map(|error| error.code()),
            Some(codes::host::AUDIT_UNAVAILABLE)
        );
        let engine = api.audit.as_ref().expect("an engine");
        let ring = api.keys.ring(HOST_OPERATIONS).expect("the ring");
        engine.seal_with(Arc::clone(ring) as Arc<dyn crate::audit::checkpoint::CheckpointSigner>);
        let taken = api
            .audit_checkpoint(&actor(SEALER), "security", &request)
            .expect("checkpointed");
        let checkpoint = taken.checkpoint.expect("a checkpoint");
        let envelope = URL_SAFE_NO_PAD
            .decode(&checkpoint.envelope)
            .expect("base64url");
        let read = crate::audit::checkpoint::read_unverified(&envelope).expect("a checkpoint");
        assert_eq!(
            (read.first_seq, read.last_seq),
            (0, 2),
            "up to the last record"
        );
        assert!(taken.verification_keys.is_some());
        // Covered already: the same checkpoint, none written.
        let again = api
            .audit_checkpoint(&actor(SEALER), "security", &request)
            .expect("checkpointed");
        assert_eq!(
            again.checkpoint.map(|view| view.name),
            Some(checkpoint.name)
        );
        // A trail that holds no record gets no checkpoint, and is not created.
        let empty = api
            .audit_checkpoint(&actor(SEALER), "operations", &request)
            .expect("answered");
        assert!(empty.checkpoint.is_none());
        assert!(
            !engine
                .trails_held()
                .expect("listed")
                .contains(&(Class::Operations, "plane/control".to_owned()))
        );
    }

    #[tokio::test]
    async fn a_tampered_cursor_is_refused() {
        let api = audited("cursor").await;
        let first = api
            .audit_export(
                &actor(AUDITOR),
                "security",
                &AuditExportQuery {
                    resource: "plane/control".to_owned(),
                    limit: Some(1),
                    ..AuditExportQuery::default()
                },
            )
            .expect("served");
        assert!(first.keys.is_some(), "the first page carries the keys");
        let cursor = first.next_cursor.expect("a cursor");
        let next = api
            .audit_export(
                &actor(AUDITOR),
                "security",
                &AuditExportQuery {
                    resource: "plane/control".to_owned(),
                    limit: Some(1),
                    cursor: Some(cursor.clone()),
                    ..AuditExportQuery::default()
                },
            )
            .expect("served");
        assert_eq!(next.records[0].seq, 1);
        assert!(next.keys.is_none() && next.checkpoints.is_empty());
        let mut tampered = cursor.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let refused = api
            .audit_export(
                &actor(AUDITOR),
                "security",
                &AuditExportQuery {
                    resource: "plane/control".to_owned(),
                    cursor: Some(String::from_utf8(tampered).expect("text")),
                    ..AuditExportQuery::default()
                },
            )
            .expect_err("tampered");
        assert_eq!(
            refused.error().map(|error| error.code()),
            Some(codes::common::INVALID_ARGUMENT)
        );
    }
}
