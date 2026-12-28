// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Everything an event read or a signers answer means, shared by both transports: the facade the
//! routes over HTTP and gRPC call, and the views they answer with.

use std::sync::Arc;

use permguard_core::metrics::labels;
use permguard_core::{ApiError, Disclosure, ErrorClass, Metrics};
use permguard_stream::Window;

use super::index::EventIndex;
use super::measure;
use super::read::{self, Filters, Scope};

/// Everything a request means, shared by both transports.
#[derive(Clone)]
pub struct EventFacade {
    /// The Host's consumer of the event stream: the runs it received, the only copy of their
    /// records, which the public reads answer from (WP-6.2b); `None` when no engine consumes it.
    pub host: Option<permguard_host::composition::StreamConsumer>,
    /// The event-type index over those runs, on a volume; `None` where none is kept.
    pub index: Option<Arc<EventIndex>>,
    /// The secret read offsets are signed with.
    pub cursor_key: crate::decisions::cursorkey::CursorKeys,
    /// The catalog, for turning the scope a reader named into the one records are keyed by, and
    /// naming the tenant a zone's records are filed under.
    ///
    /// Optional because the contract makes it optional: a build that composes no catalog has no
    /// names to resolve, and a reader there addresses records by identity or not at all.
    pub catalog: Option<Arc<dyn permguard_core::catalog::Catalog>>,
    /// The tenants' fences, composed with the catalog: a read of a zone's evidence is served
    /// only as its tenant's fence serves it (Tenants).
    pub fences: Option<Arc<crate::fences::Fences>>,
    /// How much a refusal says about the inside.
    pub disclosure: Disclosure,
    /// Who names the member a record's producer belongs to, for the page's `members` (owner
    /// decision of 2026-11-15); `None` names nobody.
    pub members: Option<Arc<dyn crate::members::NamesMembers>>,
    /// What to count.
    pub metrics: Metrics,
    /// The base URL this plane is reached at, for the configuration document.
    ///
    /// The document's endpoints are absolute, because the producer that reads it is configured with
    /// one URL and has to arrive at four. A relative path would leave it joining strings.
    pub base_url: String,
    /// Who serves the interface, its build and its phase: the discovery document's common header
    /// (WP-7.4a).
    pub describer: permguard_core::stages::Describer,
    /// The Host's authorization, every evidence read decides with before it looks anything up
    /// (WP-6.3c).
    pub authorization: Arc<permguard_host::composition::Authorization>,
    /// What a tail waiting for its next event waits on (iteration 04, WP-33.1).
    pub arrivals: Arc<crate::arrivals::Arrivals>,
    /// The Control Plane's store pool, every read a transport makes runs in
    /// ([`crate::handles::store_pool`]).
    pub pool: permguard_host::blocking::Blocking,
}

impl EventFacade {
    /// [`Self::gate`] in the Control Plane's store pool, since it reads the catalog and the stores
    /// to resolve the scope (req5 P8): a full pool is the store's `unavailable`, `overloaded`.
    pub async fn gated(
        &self,
        actor: &Arc<permguard_core::authz::Actor>,
        scope: Scope,
    ) -> Result<Scope, crate::evidence::Gated<read::ReadError>> {
        let (facade, actor) = (self.clone(), Arc::clone(actor));
        self.pool
            .run(&[], move || facade.gate(&actor, scope))
            .await
            .unwrap_or_else(|refused| {
                Err(crate::evidence::Gated::Refused(
                    read::ReadError::Unavailable(
                        refused.refusal(crate::COMPONENT).message().to_owned(),
                    ),
                ))
            })
    }

    /// The scope `actor` may read under `evidence.read`, resolved to ids (WP-6.3c): refused before
    /// any lookup when nothing is granted under the plane, or nothing in the scope's tenant; an
    /// unknown scope `not_found` only under a whole-plane grant; any other on its ledger, a
    /// tenant's or a stream's.
    pub fn gate(
        &self,
        actor: &permguard_core::authz::Actor,
        scope: Scope,
    ) -> Result<Scope, crate::evidence::Gated<read::ReadError>> {
        use crate::evidence::{self, Gated};

        evidence::admitted_in(&self.authorization, actor, scope.tenant()).map_err(Gated::Denied)?;
        let scope = match read::canonical(self.catalog.as_ref(), scope) {
            // Ids are taken as given; whether anything ever held them is asked here (BUG-0150).
            Ok(Scope::Tenant {
                tenant,
                zone,
                ledger,
            }) if !read::held_by_ids(
                self.catalog.as_ref(),
                &self.sources(),
                tenant,
                &zone,
                &ledger,
            )
            .map_err(Gated::Refused)? =>
            {
                evidence::unknown(&self.authorization, actor).map_err(Gated::Denied)?;
                return Err(Gated::Refused(read::ReadError::Unknown(format!(
                    "`{zone}/{ledger}` is not a ledger this store holds: ids neither the catalog \
                     nor the Host's stream holds"
                ))));
            }
            Ok(scope) => scope,
            Err(error @ read::ReadError::Unknown(_)) => {
                evidence::unknown(&self.authorization, actor).map_err(Gated::Denied)?;
                return Err(Gated::Refused(error));
            }
            Err(error) => return Err(Gated::Refused(error)),
        };
        let (zone, ledger) = scope.ledger();
        evidence::on_ledger(
            &self.authorization,
            self.fences.as_deref(),
            actor,
            scope.tenant(),
            zone,
            ledger,
        )
        .map_err(Gated::Denied)?;
        Ok(scope)
    }

    /// Counts a read refused by the gate (WP-6.3c), as the decision reads do.
    pub fn denied(&self, kind: &'static str) {
        self.metrics.count(
            &measure::READS,
            &[(labels::SCOPE, kind), (labels::OUTCOME, "denied")],
        );
    }

    /// Where its reads find their events: the Host's consumer (WP-6.2b), the catalog that
    /// resolves a scope's names in its tenant, and the type index.
    pub fn sources(&self) -> read::Sources<'_> {
        read::Sources {
            host: self.host.as_ref(),
            catalog: self.catalog.as_ref(),
            index: self.index.as_deref(),
        }
    }

    /// The event types this store accepts.
    ///
    /// Read off the language registry rather than configured: a type is accepted exactly when this
    /// build carries something that can validate it, and a list an operator could widen would be a
    /// way to store records nothing here understands.
    pub fn accepted_types(&self) -> Vec<&'static str> {
        permguard_languages::event::EVENT_TYPES.to_vec()
    }

    /// Which key signed which stretch of each producer stream of one ledger — the answer both
    /// transports serve, so REST and gRPC cannot drift apart about who signed what.
    ///
    /// `until_seq` of zero means "from `from_seq` onward"; both zero means the whole history.
    /// The filters narrow to one producer class, producer or incarnation; the answer is one
    /// bounded page of [`SIGNERS_STREAM_CEILING`] runs, in their `(class, producer, instance)`
    /// order, and a truncated page carries `next`, the cursor the following ask passes back as
    /// `after`.
    ///
    /// Open by ids, which name no ledger to whoever does not hold them already. Asked by a name,
    /// it is gated as the reads are, before the name is looked up: a caller who may not read the
    /// ledger gets the same refusal whether the name exists or not, so the route tells nobody
    /// which zones and ledgers there are (BUG-0149).
    #[allow(clippy::too_many_arguments)]
    pub fn signers_of(
        &self,
        actor: &permguard_core::authz::Actor,
        tenant: permguard_core::identifier::Tenant,
        zone: &str,
        ledger: &str,
        from_seq: u64,
        until_seq: u64,
        ask: &StreamsAsked,
    ) -> Result<SignersDocument, crate::evidence::Gated<ApiError>> {
        use crate::evidence::Gated;

        let asked = Scope::Tenant {
            tenant,
            zone: zone.to_owned(),
            ledger: ledger.to_owned(),
        };
        let by_ids = [zone, ledger].iter().all(|text| {
            matches!(
                permguard_core::catalog::Selector::parse(text),
                permguard_core::catalog::Selector::Id(_)
            )
        });
        let resolved = if by_ids {
            super::read::canonical(self.catalog.as_ref(), asked)
        } else {
            match self.gate(actor, asked) {
                Ok(scope) => Ok(scope),
                Err(Gated::Denied(denial)) => return Err(Gated::Denied(denial)),
                Err(Gated::Refused(error)) => Err(error),
            }
        };
        let scope = resolved.map_err(|error| {
            Gated::Refused(match error {
                super::read::ReadError::Unknown(detail) => ApiError::new(
                    ErrorClass::NotFound,
                    permguard_core::codes::stream::SCOPE_UNKNOWN,
                    detail,
                ),
                other => ApiError::new(
                    ErrorClass::Unavailable,
                    permguard_core::codes::stream::STORE_UNAVAILABLE,
                    other.to_string(),
                ),
            })
        })?;
        let Scope::Tenant {
            tenant,
            zone,
            ledger,
        } = scope
        else {
            return Err(Gated::Refused(ApiError::new(
                ErrorClass::Internal,
                permguard_core::codes::stream::SCOPE_MISMATCH,
                "a tenant scope resolved to something else",
            )));
        };
        let until = if until_seq == 0 { u64::MAX } else { until_seq };

        let mut truncated = false;
        let mut answered = Vec::new();

        // The Host consumer's runs of the ledger (WP-6.2b), in `(class, producer, instance)`
        // order, past `after`.
        if let Some(host) = &self.host {
            let tuple = |view: &StreamSignersView| {
                (
                    view.producer_class.clone(),
                    view.producer.clone(),
                    view.instance.clone(),
                )
            };
            let after = ask
                .after
                .as_ref()
                .map(|after| permguard_stream::StreamPosition::clone(after).into_tuple());
            let unavailable = |error: String| {
                ApiError::new(
                    ErrorClass::Unavailable,
                    permguard_core::codes::stream::STORE_UNAVAILABLE,
                    error,
                )
            };
            let resource = crate::decisions::read::ledger_resource(tenant, &zone, &ledger);
            for run in host.signers(&resource).map_err(unavailable)? {
                let view = StreamSignersView {
                    producer_class: permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned(),
                    producer: permguard_core::encoding::hex(&run.producer),
                    instance: permguard_core::encoding::hex(&run.run),
                    acked: run.acked,
                    spans: Vec::new(),
                };
                let asked = |filter: &Option<String>, held: &str| {
                    filter.as_deref().is_none_or(|filter| filter == held)
                };
                if !asked(&ask.producer_class, &view.producer_class)
                    || !asked(&ask.producer, &view.producer)
                    || !asked(&ask.instance, &view.instance)
                    || after.as_ref().is_some_and(|after| tuple(&view) <= *after)
                {
                    continue;
                }
                let mut signers = permguard_stream::Signers::empty();
                for (from, kid, jwk) in &run.spans {
                    let jwk: serde_json::Value = serde_json::from_str(jwk).map_err(|error| {
                        unavailable(format!("a signer of the Host's stream: {error}"))
                    })?;
                    signers
                        .observe(*from, kid, &jwk)
                        .map_err(|error| unavailable(format!("{error:?}")))?;
                }
                let spans = signers.covering(from_seq, until);
                if spans.len() > permguard_stream::MAX_SIGNER_SPANS {
                    return Err(Gated::Refused(ApiError::new(
                        ErrorClass::Validation,
                        permguard_core::codes::stream::SIGNER_RANGE_TOO_WIDE,
                        format!(
                            "this range crosses more than {} signing-key spans; narrow \
                             `from_seq` and `until_seq`",
                            permguard_stream::MAX_SIGNER_SPANS
                        ),
                    )));
                }
                answered.push(StreamSignersView {
                    spans: spans.to_vec(),
                    ..view
                });
            }
            answered.sort_by_key(tuple);
            if answered.len() > SIGNERS_STREAM_CEILING {
                answered.truncate(SIGNERS_STREAM_CEILING);
                truncated = true;
            }
        }

        // The cursor is the last stream of a truncated page: the next ask passes it back as
        // `after` and the walk resumes strictly past it.
        let next = truncated
            .then(|| answered.last())
            .flatten()
            .map(|held| StreamCursor {
                producer_class: held.producer_class.clone(),
                producer: held.producer.clone(),
                instance: held.instance.clone(),
            });

        Ok(SignersDocument {
            streams: answered,
            truncated,
            next,
        })
    }

    /// Reads one bounded, filtered block of `scope`, whose gate passed: only its tenant's runs are
    /// opened.
    pub fn read(
        &self,
        scope: &Scope,
        filters: &Filters,
        window: &Window,
        kind: &'static str,
    ) -> Result<read::Page, read::ReadError> {
        let answered = read::read_with(&self.sources(), scope, filters, &self.cursor_key, window);
        match &answered {
            Ok(page) => {
                self.metrics.count(
                    &measure::READS,
                    &[(labels::SCOPE, kind), (labels::OUTCOME, "ok")],
                );
                self.metrics.add(
                    &measure::EXAMINED,
                    &[(labels::SCOPE, kind)],
                    page.coverage.examined as f64,
                );
                self.metrics.add(
                    &measure::RETURNED,
                    &[(labels::SCOPE, kind)],
                    page.records.len() as f64,
                );
            }
            Err(read::ReadError::Expired { .. }) => {
                self.metrics.count(
                    &measure::READS,
                    &[(labels::SCOPE, kind), (labels::OUTCOME, "expired")],
                );
            }
            Err(_) => {
                self.metrics.count(
                    &measure::READS,
                    &[(labels::SCOPE, kind), (labels::OUTCOME, "refused")],
                );
            }
        }

        answered
    }
}

/// The most producer streams one signers answer carries.
///
/// A ledger's incarnation count grows without bound over its lifetime; an answer must not. Past
/// the ceiling the response says `truncated`, and `producer`/`instance` narrow the next ask.
pub const SIGNERS_STREAM_CEILING: usize = 256;

/// The signers answer: one page of streams, and where the next page starts when there is one.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SignersDocument {
    pub streams: Vec<StreamSignersView>,
    /// True when more streams matched than one page carries. Never a failure: `next` is the
    /// cursor, and the filters narrow the ask.
    pub truncated: bool,
    /// The position to resume from — passed back as `after`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<StreamCursor>,
}

/// A position in the `(class, producer, instance)` order of one ledger's streams.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StreamCursor {
    pub producer_class: String,
    pub producer: String,
    pub instance: String,
}

/// What narrows a stream listing: filters, and the cursor of the previous page.
#[derive(Debug, Clone, Default)]
pub struct StreamsAsked {
    pub producer_class: Option<String>,
    pub producer: Option<String>,
    pub instance: Option<String>,
    /// Resume strictly after this `(class, producer, instance)`.
    pub after: Option<permguard_stream::StreamPosition>,
}

/// One producer stream's signer history, with the receiver's durable frontier — what a verifier
/// needs to check a range of that stream without reaching the producer.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StreamSignersView {
    pub producer_class: String,
    pub producer: String,
    pub instance: String,
    /// Everything through this sequence is durable here.
    pub acked: u64,
    pub spans: Vec<permguard_stream::SignerSpan>,
}

/// One ledger's records (iteration 02, D13: `/<interface>/<version>/<resource>`); one producer
/// stream of it when the query names `producer_class`, `producer` and `instance`.
pub const RECORDS_PATH: &str = "/events/v1alpha1/zones/{zone}/ledgers/{ledger}/records";
/// One occurrence of a ledger, by the identifier its caller stated.
pub const RECORD_PATH: &str = "/events/v1alpha1/zones/{zone}/ledgers/{ledger}/records/{event_id}";
/// Which key signed which stretch of each producer stream of one ledger.
pub const SIGNERS_PATH: &str = "/events/v1alpha1/zones/{zone}/ledgers/{ledger}/signers";
