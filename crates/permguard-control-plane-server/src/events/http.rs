// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The event store's HTTP surface.
//!
//! # One facade, two transports
//!
//! Everything a request means lives in [`EventFacade`], and both this and [`super::grpc`] call it.
//! Not because it is tidy: an API whose two transports each carry a copy of the validation has two
//! APIs, and the second one is the one that is wrong — it accepts a batch the other refuses, or
//! bounds a page the other does not.
//!
//! # Routes
//!
//! ```text
//! GET  /events/v1alpha1/zones/{zone}/ledgers/{ledger}/records              one tenant's, or one
//!                                                                          producer stream of it
//! GET  /events/v1alpha1/zones/{zone}/ledgers/{ledger}/records/{event-id}   one occurrence
//! GET  /events/v1alpha1/zones/{zone}/ledgers/{ledger}/signers              its signing-key spans
//! ```
//!
//! A read names one ledger, always: `?producer_class&producer&instance` narrow it to one producer
//! stream, read in that stream's own order. Every route takes `?tenant=`, the tenant the zone
//! belongs to, `application` when left out: only that tenant's data is read. The tenant read is physically isolated: it is served
//! from that tenant's own view directory, so a bug would have to be a bug in `open` to cross the
//! boundary.
//!
//! # Status codes
//!
//! | Situation | Answer |
//! | --- | --- |
//! | a batch stored, or already held | `200` with the acknowledgement |
//! | the shipper ran ahead | `409` with the sequence to resend from |
//! | the batch cannot be attributed or verified | `400` |
//! | the stream has forked, or is closed | `409` |
//! | an offset older than what is held | `410`, with where to resume |
//! | the store cannot answer right now | `503` |

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use permguard_core::{ApiError, ErrorClass};
use permguard_server::plane::routes::{Routes, get};
use permguard_stream::Window;

#[cfg(test)]
use super::measure;
use super::read::Scope;
use super::read::{self, Filters};

pub use super::facade::*;
use crate::WIRE;

/// The routes the event store answers.
pub fn routes(facade: EventFacade) -> Routes {
    // Mounted from the interface's own constants, which is also what the configuration document
    // advertises — so the document cannot name a path this plane does not answer.
    Routes::new()
        .route(RECORDS_PATH, get(records))
        .route(RECORD_PATH, get(record))
        .route(SIGNERS_PATH, get(signers))
        .route(super::configuration::CONFIGURATION_PATH, get(document))
        .with_state(facade)
}

async fn signers(
    State(facade): State<EventFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let asked = match asked_of(
        query.as_deref(),
        &[
            "from_seq",
            "until_seq",
            "after_class",
            "after_producer",
            "after_instance",
            "producer_class",
            "producer",
            "instance",
        ],
    ) {
        Ok(asked) => asked,
        Err(error) => return refuse(&facade, error),
    };
    let bound = |name: &str| -> Result<u64, String> {
        match asked.value(name) {
            None => Ok(0),
            Some(held) => held.parse().map_err(|_| name.to_owned()),
        }
    };
    let (from_seq, until_seq) = match (bound("from_seq"), bound("until_seq")) {
        (Ok(from_seq), Ok(until_seq)) => (from_seq, until_seq),
        (Err(name), _) | (_, Err(name)) => {
            return refuse(
                &facade,
                ApiError::new(
                    ErrorClass::Validation,
                    permguard_core::codes::stream::BOUND_MALFORMED,
                    format!("`{name}` is a sequence number"),
                ),
            );
        }
    };

    // The cursor is all-or-nothing: two thirds of a position is not a position.
    let after = match (
        asked.value("after_class"),
        asked.value("after_producer"),
        asked.value("after_instance"),
    ) {
        (None, None, None) => None,
        (Some(class), Some(producer), Some(instance)) => {
            match permguard_stream::StreamPosition::new(class, producer, instance) {
                Ok(position) => Some(position),
                Err(error) => {
                    return refuse(
                        &facade,
                        ApiError::new(
                            ErrorClass::Validation,
                            permguard_core::codes::stream::CURSOR_MALFORMED,
                            error.to_string(),
                        ),
                    );
                }
            }
        }
        _ => {
            return refuse(
                &facade,
                ApiError::new(
                    ErrorClass::Validation,
                    permguard_core::codes::stream::CURSOR_MALFORMED,
                    "a stream cursor names all of `after_class`, `after_producer` and \
                     `after_instance`, or none of them",
                ),
            );
        }
    };
    let wanted = StreamsAsked {
        producer_class: asked.value("producer_class"),
        producer: asked.value("producer"),
        instance: asked.value("instance"),
        after,
    };

    let answered = {
        let facade = facade.clone();
        facade
            .pool
            .clone()
            .run(&[], move || {
                facade.signers_of(
                    &actor,
                    asked.tenant,
                    &zone,
                    &ledger,
                    from_seq,
                    until_seq,
                    &wanted,
                )
            })
            .await
            .unwrap_or_else(|error| {
                Err(crate::evidence::Gated::Refused(ApiError::new(
                    ErrorClass::Unavailable,
                    permguard_core::codes::stream::STORE_UNAVAILABLE,
                    crate::shed(error),
                )))
            })
    };
    match answered {
        Ok(document) => (StatusCode::OK, Json(document)).into_response(),
        // Asked by a name the caller may not read: the reads' own refusal (BUG-0149).
        Err(crate::evidence::Gated::Denied(denial)) => {
            facade.denied("signers");
            WIRE.http_denial(&denial)
        }
        Err(crate::evidence::Gated::Refused(error)) => refuse(&facade, error),
    }
}

/// What this plane offers of the event-log interface.
///
/// Unauthenticated on purpose, like every other layer of the discovery chain: it says what the
/// shapes are, never what is inside them. Reading a record still takes a scope and an offset.
async fn document(State(facade): State<EventFacade>) -> Response {
    match facade
        .describer
        .header(permguard_core::domains::interface::EVENTS_NATIVE_V1ALPHA1)
    {
        Ok(header) => Json(super::configuration::document(
            &facade.base_url,
            &facade.base_url,
            &facade.accepted_types(),
            facade.arrivals.max_wait_ms(),
            header,
        ))
        .into_response(),
        Err(refused) => WIRE.http_error(&refused, facade.disclosure),
    }
}

/// How far a reader wants to go, from where, and narrowed to what.
#[derive(Debug)]
struct Asked {
    from: Option<String>,
    /// The export's bound as presented: the read opens it with its own key, scope and filters
    /// (BUG-0490).
    until: Option<String>,
    limit_records: Option<usize>,
    limit_bytes: Option<u64>,
    proof: bool,
    filters: Filters,
    /// The tenant the zone belongs to, `?tenant=`: `application` when left out.
    tenant: permguard_core::identifier::Tenant,
    query: crate::query::Query,
}

impl Asked {
    fn window(&self) -> Window {
        Window {
            from: self.from.clone(),
            until: self.until.clone(),
            limit_records: self.limit_records.unwrap_or_default(),
            limit_bytes: self.limit_bytes.unwrap_or_default(),
            proof: self.proof,
        }
    }

    fn value(&self, wanted: &str) -> Option<String> {
        self.query.value(wanted)
    }
}

/// The filters a read of events narrows by: the list the configuration document publishes.
use super::configuration::FILTERS;

/// Reads the query string of a read taking `names` and `tenant`, strictly (WP-5.5): a parameter
/// it does not name, one given twice (but `event_type`, which a reader repeats to ask for
/// several), or a value that does not parse is refused.
fn asked_of(query: Option<&str>, names: &[&str]) -> Result<Asked, ApiError> {
    let mut named = names.to_vec();
    named.push("tenant");
    let query = crate::query::parse(query, &named, &["event_type"])?;
    let mut asked = Asked {
        from: None,
        until: None,
        limit_records: None,
        limit_bytes: None,
        proof: false,
        filters: Filters::default(),
        tenant: permguard_core::identifier::named_tenant(query.value("tenant").as_deref())?,
        query: crate::query::Query::default(),
    };
    if names.contains(&"from") {
        asked.from = query.value("from");
        asked.until = crate::query::until_of(query.value("until"))?;
        asked.limit_records = query.limit_records()?;
        asked.limit_bytes = query.number("limit_bytes")?;
        asked.proof = query.flag("proof")?;
    }
    asked.filters.event_types = query.values("event_type");
    asked.filters.producer = query.value("producer");
    asked.filters.instance = query.value("instance");
    asked.filters.profile = query.value("profile");
    asked.filters.policy_partition = query.value("policy_partition");
    asked.filters.kind = query.value("kind");
    asked.filters.event_id = query.value("event_id");
    // Instants, read as instants: refused when they are not one, compared in the canonical form
    // the records carry (BUG-0138).
    asked.filters.since = read::instant("since", query.value("since")).map_err(|detail| {
        ApiError::new(
            ErrorClass::Validation,
            permguard_core::codes::common::INVALID_ARGUMENT,
            detail,
        )
    })?;
    asked.filters.until_time =
        read::instant("until_time", query.value("until_time")).map_err(|detail| {
            ApiError::new(
                ErrorClass::Validation,
                permguard_core::codes::common::INVALID_ARGUMENT,
                detail,
            )
        })?;
    asked.filters.history = query.value("history");
    asked.query = query;
    Ok(asked)
}

/// The names a bounded read of events takes: the window, the filters and `extra`.
fn reading(extra: &[&'static str]) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = crate::query::WINDOW.to_vec();
    names.extend_from_slice(&FILTERS);
    names.extend_from_slice(extra);
    names
}

async fn records(
    State(facade): State<EventFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let asked = match asked_of(query.as_deref(), &reading(&["producer_class"])) {
        Ok(asked) => asked,
        Err(error) => return refuse(&facade, error),
    };
    let named = |wanted: &str| asked.value(wanted);
    // The ledger's records, `producer` and `instance` filtering them; or, `producer_class` named
    // with both, one producer stream of them, read in its own order.
    let (scope, shape) = match (
        named("producer_class"),
        named("producer"),
        named("instance"),
    ) {
        (None, ..) => (
            Scope::Tenant {
                tenant: asked.tenant,
                zone,
                ledger,
            },
            "tenant",
        ),
        (Some(class), Some(producer), Some(instance)) => (
            Scope::Stream {
                tenant: asked.tenant,
                zone,
                ledger,
                class,
                producer,
                instance,
            },
            "stream",
        ),
        (Some(_), ..) => {
            return refuse(
                &facade,
                ApiError::new(
                    ErrorClass::Validation,
                    permguard_core::codes::stream::STREAM_REQUIRED,
                    "one producer stream is named whole: `?producer_class=&producer=&instance=`",
                ),
            );
        }
    };

    serve(facade, actor, scope, asked, shape).await
}

async fn record(
    State(facade): State<EventFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger, event_id)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let tenant = match asked_of(query.as_deref(), &[]) {
        Ok(asked) => asked.tenant,
        Err(error) => return refuse(&facade, error),
    };
    // Resolved like every other read, and like the gRPC `get` beside it. Without this the two
    // transports answered the same request differently: gRPC found the record by name, REST looked
    // for a directory named after it and reported the occurrence missing.
    let asked = Scope::Tenant {
        tenant,
        zone,
        ledger,
    };
    let scope = match facade.gated(&actor, asked).await {
        Ok(scope) => scope,
        Err(crate::evidence::Gated::Denied(denial)) => {
            facade.denied("record");
            return WIRE.http_denial(&denial);
        }
        Err(crate::evidence::Gated::Refused(error)) => return read_refusal(&facade, error),
    };

    let found = {
        let (facade, scope) = (facade.clone(), scope.clone());
        facade
            .pool
            .clone()
            .run(&[], move || {
                read::get(&facade.sources(), &scope, &event_id, &facade.cursor_key)
            })
            .await
            .unwrap_or_else(|error| Err(read::ReadError::Unavailable(crate::shed(error))))
    };

    match found {
        Ok(Some(record)) => (StatusCode::OK, Json(record)).into_response(),
        Ok(None) => refuse(
            &facade,
            ApiError::new(
                ErrorClass::NotFound,
                permguard_core::codes::stream::EVENT_NOT_FOUND,
                "no event in this ledger carries that identifier",
            ),
        ),
        Err(error) => read_refusal(&facade, error),
    }
}

async fn serve(
    facade: EventFacade,
    actor: Arc<permguard_core::authz::Actor>,
    scope: Scope,
    asked: Asked,
    kind: &'static str,
) -> Response {
    // Authorization before any lookup that could say whether the ledger exists (WP-6.3c); a tail
    // that waits is authorized again at every reading below.
    match facade.gated(&actor, scope.clone()).await {
        Ok(_) => {}
        Err(crate::evidence::Gated::Denied(denial)) => {
            facade.denied(kind);
            return WIRE.http_denial(&denial);
        }
        Err(crate::evidence::Gated::Refused(error)) => return read_refusal(&facade, error),
    }
    let wait = match asked.query.wait() {
        Ok(wait) => wait,
        Err(error) => return refuse(&facade, error),
    };
    let window = asked.window();
    let filters = asked.filters.clone();
    // A tail asking to wait reads again each time a batch is acknowledged, until it holds an
    // event (iteration 04, WP-33.1).
    let arrivals = std::sync::Arc::clone(&facade.arrivals);
    let page = arrivals
        .read_waiting(
            wait,
            || {
                let (facade, actor, scope, filters, window) = (
                    facade.clone(),
                    Arc::clone(&actor),
                    scope.clone(),
                    filters.clone(),
                    window.clone(),
                );
                Box::pin(async move {
                    facade
                        .pool
                        .clone()
                        .run(&[], move || {
                            let scope = facade.gate(&actor, scope)?;
                            facade
                                .read(&scope, &filters, &window, kind)
                                .map_err(crate::evidence::Gated::Refused)
                        })
                        .await
                        .unwrap_or_else(|error| {
                            Err(crate::evidence::Gated::Refused(
                                read::ReadError::Unavailable(crate::shed(error)),
                            ))
                        })
                })
            },
            crate::query::answers,
        )
        .await;
    let page = match page {
        Ok(page) => Ok(page),
        Err(crate::evidence::Gated::Denied(denial)) => {
            facade.denied(kind);
            return WIRE.http_denial(&denial);
        }
        Err(crate::evidence::Gated::Refused(error)) => Err(error),
    };

    match page {
        Ok(page) => {
            let members = crate::members::members_of(
                page.records.iter(),
                crate::members::event_host,
                facade.members.as_deref(),
            );
            (
                StatusCode::OK,
                Json(crate::members::with_members(&page, members)),
            )
                .into_response()
        }
        Err(error) => read_refusal(&facade, error),
    }
}

fn read_refusal(facade: &EventFacade, error: read::ReadError) -> Response {
    match error {
        ref expired @ read::ReadError::Expired {
            ref oldest,
            oldest_sequence,
            requested_sequence,
        } => (
            StatusCode::GONE,
            Json(serde_json::json!({
                "class": "not_found",
                "code": permguard_core::codes::stream::OFFSET_EXPIRED,
                "message": expired.to_string(),
                "oldest_available": oldest,
                "oldest_sequence": oldest_sequence,
                "requested_sequence": requested_sequence,
            })),
        )
            .into_response(),
        read::ReadError::Offset(refused) => refuse(
            facade,
            ApiError::new(ErrorClass::Validation, refused.code(), refused.to_string()),
        ),
        // A scope nobody holds is a 404, never an empty page: the two are the same shape to a
        // script, and only one of them means the ledger is empty.
        read::ReadError::NotHeld(detail) => refuse(
            facade,
            ApiError::new(
                ErrorClass::NotFound,
                permguard_core::codes::stream::STREAM_UNKNOWN,
                detail,
            ),
        ),
        read::ReadError::Unknown(detail) => refuse(
            facade,
            ApiError::new(
                ErrorClass::NotFound,
                permguard_core::codes::stream::LEDGER_NOT_HELD,
                detail,
            ),
        ),
        read::ReadError::Unavailable(detail) => refuse(
            facade,
            ApiError::new(
                ErrorClass::Unavailable,
                permguard_core::codes::stream::EVENT_STORE_UNAVAILABLE,
                detail,
            ),
        ),
        // Not a `404`: the search stopped at a bound this store chose, so whether the record is
        // here was never established. A `404` would be this store inventing an absence.
        ref exhausted @ read::ReadError::SearchExhausted { .. } => refuse(
            facade,
            ApiError::new(
                ErrorClass::Unavailable,
                permguard_core::codes::stream::SEARCH_EXHAUSTED,
                exhausted.to_string(),
            ),
        ),
    }
}

fn refuse(facade: &EventFacade, error: ApiError) -> Response {
    WIRE.http_error(&error, facade.disclosure)
}

#[cfg(test)]
mod openapi {
    //! `contracts/openapi/evidence-events-v1alpha1.json`, checked against the types that put its
    //! bodies on the wire.
    //!
    //! Here rather than beside the public event types because the signer views, the signers
    //! document and the configuration document are private to this plane, and the document's one
    //! `assert_covered` has to run in a process that has seen all of its schemas.

    #![allow(clippy::expect_used)]

    use permguard_core::keys::PublicSet as _;

    use permguard_conformance::schema::Document;

    use permguard_events::envelope::{Envelope, Signed};
    use permguard_events::record::{
        GENESIS, HistoryKey, PRODUCER_CLASS_DATA_PLANE, Producer, RECORD_TYPE, Record, Stream,
        VERSION, digest_of, occurrence_digest_of,
    };
    use permguard_std::keys::testing::TestRing;
    use serde_json::{Value, json};

    use super::*;
    use permguard_core::identifier::HostId;

    fn ring() -> TestRing {
        TestRing::new("data.attest")
    }

    fn stream() -> Stream {
        Stream::new(
            Producer::data_plane("plane-a", "inst-1"),
            "acme",
            "agent-governance",
        )
    }

    /// Two records: one with a history key, one with global history.
    fn records() -> Vec<Value> {
        let mut prev = GENESIS.to_owned();
        let mut built = Vec::new();
        for seq in 1..=2_u64 {
            let event = json!({
                "event_id": format!("evt-{seq}"),
                "kind": "request",
                "action": "Drupe::Action::Login",
                "occurred_at": "2026-08-28T10:15:30Z",
            });
            let record = Record {
                v: VERSION,
                record_type: RECORD_TYPE.to_owned(),
                stream: stream(),
                seq,
                prev: prev.clone(),
                event_type: permguard_languages::event::EVENT_TYPE.to_owned(),
                event_id: format!("evt-{seq}"),
                source: None,
                token_status: Some(permguard_core::authz::TokenStatusRef {
                    uri: "https://iam.example/iam/v1/status-lists/l".to_owned(),
                    iat: 1_800_000_000,
                    digest: format!("sha256:{}", "ab".repeat(32)),
                }),
                occurrence_digest: occurrence_digest_of(&event).expect("the occurrence digests"),
                kind: "request".to_owned(),
                profile: "temporal".to_owned(),
                policy_partitions: vec!["governance".to_owned()],
                commit: "sha256:commit".to_owned(),
                history_key: (seq == 1).then(|| HistoryKey {
                    pins: vec!["user".to_owned()],
                    values: vec!["alice".to_owned()],
                    digest: "sha256:hk".to_owned(),
                }),
                occurred_at: "2026-08-28T10:15:30Z".to_owned(),
                observed_at: "2026-08-28T10:15:31Z".to_owned(),
                event,
            };
            let value = record.to_value().expect("a record renders");
            prev = digest_of(&value).expect("it digests");
            built.push(value);
        }

        built
    }

    #[test]
    fn test_the_event_wire_types_match_openapi_evidence_events() {
        let doc = Document::load("evidence-events-v1alpha1.json");
        let values = records();
        for value in &values {
            doc.check_json("Record", value);
        }
        // A record carried into another run names where it was first written (BUG-0398); the
        // place is closed, as the producer is.
        let mut carried = values[0].clone();
        carried["stream"]["producer"]["carried_from"] = json!({"instance": "inst-1", "seq": 3});
        doc.check_json("Record", &carried);
        carried["stream"]["producer"]["carried_from"]["extra"] = json!(1);
        assert!(!doc.accepts_json("Record", &carried));
        // The producer and stream identities, as a typed value serialises them.
        doc.check("Stream", &stream());
        doc.check("Producer", &stream().producer);
        assert_eq!(stream().producer.class, PRODUCER_CLASS_DATA_PLANE);

        let leaves: Vec<String> = values
            .iter()
            .map(|value| digest_of(value).expect("it digests"))
            .collect();
        let envelope = Envelope {
            stream: stream(),
            first_seq: 1,
            last_seq: 2,
            count: 2,
            previous_head: GENESIS.to_owned(),
            head: leaves[1].clone(),
            merkle_root: permguard_stream::merkle::root(&leaves).expect("a root"),
            event_types: vec![permguard_languages::event::EVENT_TYPE.to_owned()],
            record_version: 1,
            at: "2026-08-28T10:15:32Z".to_owned(),
        };
        let keys = ring();
        let signed = Signed::create(&envelope, &keys).expect("it signs");
        doc.check("Envelope", &envelope);
        doc.check("Signed", &signed);
        doc.check(
            "Protected",
            &signed.protected().expect("the header decodes"),
        );
        doc.check("Envelope", &signed.envelope().expect("the payload decodes"));

        // Closed envelopes refuse a header the contract does not name.
        assert!(!doc.accepts_json(
            "Protected",
            &json!({"alg": "EdDSA", "typ": "permguard.decision.batch.v1", "kid": "k"})
        ));
        let mut extra_stream = serde_json::to_value(stream()).expect("a stream serialises");
        extra_stream["host"] = json!("h");
        assert!(!doc.accepts_json("Stream", &extra_stream));
        let mut nameless = values[1].clone();
        nameless
            .as_object_mut()
            .expect("an object")
            .remove("event_id");
        assert!(!doc.accepts_json("Record", &nameless));
        // Records are open: a newer producer's member is kept, not refused.
        let mut newer = values[1].clone();
        newer["added_later"] = json!(true);
        assert!(doc.accepts_json("Record", &newer));

        // A page with proof, and one without.
        let path = permguard_stream::merkle::path(&leaves, 0).expect("a path");
        let page = permguard_stream::Block {
            records: values.clone(),
            next: "AAAA".to_owned(),
            oldest_available: "BBBB".to_owned(),
            high_watermark: "CCCC".to_owned(),
            more: false,
            // Each entry names its format (WP-6.2b): a Host batch's.
            proof: vec![json!({
                "format": crate::decisions::read::HOST_FORMAT,
                "signature": serde_json::to_value(&signed).expect("a signature serialises"),
            })],
            inclusion: vec![json!({
                "seq": 1,
                "leaf": leaves[0],
                "root": envelope.merkle_root,
                "path": path,
            })],
            coverage: permguard_stream::Coverage {
                contiguous: true,
                examined: 2,
                scan_bounded: false,
            },
        };
        doc.check("EventBlock", &page);
        // The members the page names (owner decision of 2026-11-15), beside the block: a page that
        // names one validates, and a member missing its name does not.
        let named = crate::members::with_members(
            &page,
            [(
                "ab".repeat(16),
                crate::members::MemberName {
                    member_id: HostId::parse_hyphenated("01a1b9de-8738-736e-9fff-609509b3fcbb")
                        .expect("a host's id"),
                    name: "lab-a".to_owned(),
                },
            )]
            .into_iter()
            .collect(),
        );
        doc.check("EventBlock", &named);
        let mut nameless = named.clone();
        nameless["members"]["abababababababababababababababab"]
            .as_object_mut()
            .expect("an object")
            .remove("name");
        assert!(!doc.accepts_json("EventBlock", &nameless));
        // A proof entry naming no format, or another format, is not one: the legacy store's JWS
        // is gone with the store.
        let mut unnamed = serde_json::to_value(&page).expect("a page serialises");
        unnamed["proof"][0]
            .as_object_mut()
            .expect("an object")
            .remove("format");
        assert!(!doc.accepts_json("EventBlock", &unnamed));
        let mut crossed = serde_json::to_value(&page).expect("a page serialises");
        crossed["proof"][0]["format"] = json!("legacy-jws-v1");
        assert!(!doc.accepts_json("EventBlock", &crossed));
        let bare = permguard_stream::Block {
            proof: Vec::new(),
            inclusion: Vec::new(),
            ..page.clone()
        };
        doc.check("EventBlock", &bare);

        // The signers answer: a truncated page with its cursor, and a complete one without.
        let jwk = keys.public_keys().expect("the ring publishes").remove(0);
        let view = StreamSignersView {
            producer_class: PRODUCER_CLASS_DATA_PLANE.to_owned(),
            producer: "plane-a".to_owned(),
            instance: "inst-1".to_owned(),
            acked: 2,
            spans: vec![permguard_stream::SignerSpan {
                from: 1,
                kid: jwk.kid.clone(),
                jwk: serde_json::to_value(&jwk).expect("a key serialises"),
            }],
        };
        doc.check("StreamSignersView", &view);
        doc.check(
            "SignersDocument",
            &SignersDocument {
                streams: vec![view.clone()],
                truncated: true,
                next: Some(StreamCursor {
                    producer_class: view.producer_class.clone(),
                    producer: view.producer.clone(),
                    instance: view.instance.clone(),
                }),
            },
        );
        doc.check(
            "SignersDocument",
            &SignersDocument {
                streams: vec![view],
                truncated: false,
                next: None,
            },
        );

        // The discovery document, built by the function the route serves.
        let configuration = super::super::configuration::document(
            "http://plane.example",
            "plane.example",
            &[permguard_languages::event::EVENT_TYPE],
            permguard_control_plane::arrivals::Arrivals::default().max_wait_ms(),
            permguard_core::stages::Describer::detached("control-plane")
                .header(permguard_core::domains::interface::EVENTS_NATIVE_V1ALPHA1)
                .expect("served"),
        );
        doc.check("Document", &configuration);
        // A deprecated interface's header, every member present (WP-7.4a).
        doc.check(
            "Document",
            &super::super::configuration::document(
                "http://plane.example",
                "plane.example",
                &[permguard_languages::event::EVENT_TYPE],
                permguard_control_plane::arrivals::Arrivals::default().max_wait_ms(),
                permguard_core::stages::Header::of(
                    &permguard_core::stages::Registered {
                        id: permguard_core::domains::interface::EVENTS_NATIVE_V1ALPHA1,
                        stage: permguard_core::stages::Stage::Deprecated {
                            sunset: "2027-06-30T00:00:00Z",
                        },
                    },
                    "control-plane",
                    "0.1.0",
                    permguard_core::lifecycle::Phase::Serving,
                ),
            ),
        );
        let mut unlimited = serde_json::to_value(&configuration).expect("it serialises");
        unlimited
            .as_object_mut()
            .expect("an object")
            .remove("limits");
        assert!(!doc.accepts_json("Document", &unlimited));
        doc.check("Limits", &configuration.limits);
        doc.check("Endpoints", &configuration.endpoints);
        doc.check("Offsets", &configuration.offsets);

        doc.assert_covered();
    }

    /// WP-5.5: a read of events takes its window, its filters and its own names, each once but
    /// `event_type`, with values that parse; anything else is a validation refusal.
    #[test]
    fn a_read_of_events_takes_only_its_parameters() {
        let names = reading(&["zone"]);
        let asked = asked_of(
            Some("zone=acme&event_type=a&event_type=b&limit_records=3&proof=true&history=all"),
            &names,
        )
        .expect("it parses");
        assert_eq!(asked.filters.event_types, vec!["a", "b"]);
        assert_eq!(asked.limit_records, Some(3));
        assert!(asked.proof);
        assert_eq!(asked.filters.history.as_deref(), Some("all"));
        assert_eq!(asked.value("zone").as_deref(), Some("acme"));

        for query in [
            "color=red",
            "producer=a&producer=b",
            "limit=1&limit_records=2",
            "limit_bytes=many",
            "proof=yes",
            "until=nothing",
            "kind",
        ] {
            let error = asked_of(Some(query), &names).expect_err(query);
            assert_eq!(
                error.code(),
                permguard_core::codes::common::INVALID_ARGUMENT,
                "{query}"
            );
        }
        // A read without a window refuses one.
        assert!(asked_of(Some("from=a"), &FILTERS).is_err());
        // BUG-0138: a time bound is an instant, refused when it is not one, and read in the
        // canonical form the records carry whatever the spelling.
        for query in [
            "since=yesterday",
            "until_time=tomorrow",
            "since=2026-10-20",
            "since=2026-10-20T15:27:13",
        ] {
            let error = asked_of(Some(query), &names).expect_err(query);
            assert_eq!(
                error.code(),
                permguard_core::codes::common::INVALID_ARGUMENT,
                "{query}"
            );
        }
        for (query, canonical) in [
            ("since=2026-10-20T17:27:13%2B02:00", "2026-10-20T15:27:13Z"),
            ("since=2026-10-20t15:27:13z", "2026-10-20T15:27:13Z"),
            ("since=2026-10-20T15:27:13.250Z", "2026-10-20T15:27:13Z"),
        ] {
            let asked = asked_of(Some(query), &names).expect(query);
            assert_eq!(asked.filters.since.as_deref(), Some(canonical), "{query}");
        }
        let asked = asked_of(Some("until_time=2026-10-20T17:27:13%2B02:00"), &names)
            .expect("an offset instant");
        assert_eq!(
            asked.filters.until_time.as_deref(),
            Some("2026-10-20T15:27:13Z")
        );
    }
    /// WP-5.5: over REST, an offset of another read is `forged` and a malformed one
    /// `offset_invalid`, both `400`.
    #[tokio::test]
    async fn an_offset_of_another_read_is_forged_over_rest() {
        use http_body_util::BodyExt as _;
        use permguard_stream::cursor::CursorError;

        let facade = EventFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: None,
            members: None,
            host: None,
            index: None,
            catalog: None,
            cursor_key: crate::decisions::cursorkey::CursorKeys::from_root(
                b"a-test-cursor-key-of-32-bytes!!!!",
                HostId::from_bytes([1; 16]),
                "events",
            )
            .expect("a cursor key"),
            disclosure: permguard_core::Disclosure::default(),
            metrics: permguard_core::metrics::Metrics::default(),
            base_url: String::new(),
            describer: permguard_core::stages::Describer::detached("control-plane"),
            authorization: std::sync::Arc::new(
                permguard_host::composition::Authorization::permissive(),
            ),
            arrivals: std::sync::Arc::default(),
        };
        for (error, code) in [
            (CursorError::Forged, "forged"),
            (CursorError::WrongApi, "forged"),
            (CursorError::Malformed, "offset_invalid"),
        ] {
            let response = read_refusal(&facade, read::ReadError::Offset(error));
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{code}");
            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("the body reads")
                .to_bytes();
            let body: serde_json::Value = serde_json::from_slice(&bytes).expect("a JSON body");
            assert_eq!(body["code"], code, "{body}");
        }
    }
}

#[cfg(test)]
mod gate {
    //! WP-6.3c (owner decisions of 2026-10-20): every event evidence read takes `evidence.read`
    //! on its ledger in this plane's tree, on both transports.

    #![allow(clippy::expect_used)]

    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;
    use permguard_core::identifier::HostId;

    fn auditor() -> Arc<permguard_core::authz::Actor> {
        Arc::new(permguard_core::authz::Actor::Authenticated(
            permguard_core::authz::ActorContext::new(
                permguard_core::authz::Principal::of_subject(
                    "https://authority.test",
                    "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/auditor",
                )
                .expect("a principal"),
                permguard_core::authz::Authentication::Certificate,
                None,
            ),
        ))
    }

    /// A plane that received nothing, read under a grant of `evidence.read` on `selector` alone.
    fn facade(selector: &str) -> EventFacade {
        EventFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: None,
            members: None,
            host: None,
            index: None,
            catalog: None,
            cursor_key: crate::decisions::cursorkey::CursorKeys::from_root(
                b"a-test-cursor-key-of-32-bytes!!!!",
                HostId::from_bytes([1; 16]),
                "events",
            )
            .expect("a cursor key"),
            disclosure: permguard_core::Disclosure::default(),
            metrics: permguard_core::metrics::Metrics::default(),
            base_url: String::new(),
            describer: permguard_core::stages::Describer::detached("control-plane"),
            authorization: Arc::new(permguard_host::composition::Authorization::public_only(&[
                permguard_host::authz::PublicGrant::new(
                    &[permguard_core::authz::operations::EVIDENCE_READ],
                    permguard_core::authz::Selector::parse(selector).expect("a selector"),
                ),
            ])),
            arrivals: Arc::default(),
        }
    }

    /// req5 P8: behind a catalog that answers each lookup after a second and a half, event reads,
    /// as many at once as the Control Plane's store pool holds and more than the runtime's workers,
    /// hold threads of the pool while their scope is resolved, never a worker; one more is refused
    /// at once, `overloaded` (503).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_catalog_holds_the_pool_and_never_the_workers() {
        const SLOW: std::time::Duration = std::time::Duration::from_millis(1500);
        let mut slow = facade("plane/control/*");
        slow.catalog = Some(Arc::new(crate::testing::Slow(SLOW)));
        slow.pool = permguard_host::blocking::Blocking::store(
            permguard_host::blocking::Store::ControlPlane,
            3,
            permguard_core::metrics::Metrics::none(),
        );
        let pool = slow.pool.clone();
        let router = routes(slow).into_router().layer(axum::Extension(auditor()));
        permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
            &pool,
            SLOW,
            permguard_core::limits::OVERLOADED,
            || {
                let router = router.clone();
                async move {
                    let answer = router
                        .oneshot(
                            axum::http::Request::builder()
                                .uri("/events/v1alpha1/zones/acme/ledgers/main/records")
                                .body(axum::body::Body::empty())
                                .expect("a request"),
                        )
                        .await
                        .expect("answered");
                    let status = answer.status().as_u16();
                    let body = answer
                        .into_body()
                        .collect()
                        .await
                        .expect("reads")
                        .to_bytes()
                        .to_vec();
                    (status, body)
                }
            },
        )
        .await;
    }

    /// WP-7.4a, owner decisions of 2026-10-21: the event store's discovery document carries the
    /// common header, the same on REST and over gRPC, and a retired interface's document is
    /// refused `interface_retired` on both, never answered under another id.
    #[tokio::test]
    async fn the_event_document_carries_the_header_on_both_transports_and_a_retired_one_is_refused()
    {
        use crate::v1::event_log_server::EventLog as _;
        use permguard_core::stages::{Describer, Registered, Stage};

        static RETIRED: &[Registered] = &[Registered {
            id: permguard_core::domains::interface::EVENTS_NATIVE_V1ALPHA1,
            stage: Stage::Retired,
        }];
        let get = |facade: EventFacade| async move {
            let answer = routes(facade)
                .into_router()
                .layer(axum::Extension(auditor()))
                .oneshot(
                    axum::http::Request::builder()
                        .uri(super::super::configuration::CONFIGURATION_PATH)
                        .body(axum::body::Body::empty())
                        .expect("a request"),
                )
                .await
                .expect("answered");
            let status = answer.status().as_u16();
            let bytes = answer
                .into_body()
                .collect()
                .await
                .expect("a body")
                .to_bytes();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).expect("JSON"),
            )
        };

        let served = facade("plane/control/*");
        let (status, document) = get(served.clone()).await;
        assert_eq!(status, 200);
        assert_eq!(
            (
                document["component"].as_str(),
                document["state"].as_str(),
                document["stage"].as_str(),
                document["version"].as_str()
            ),
            (
                Some("control-plane"),
                Some("bootstrap"),
                Some("v1alpha1"),
                Some("")
            )
        );
        let over_grpc = crate::served::Served(served.clone())
            .get_event_configuration(tonic::Request::new(
                crate::v1::GetEventConfigurationRequest {},
            ))
            .await
            .expect("answered")
            .into_inner();
        assert_eq!(
            (
                over_grpc.version.as_str(),
                over_grpc.component.as_str(),
                over_grpc.state.as_str(),
                over_grpc.stage.as_str(),
                over_grpc.sunset
            ),
            ("", "control-plane", "bootstrap", "v1alpha1", None)
        );
        for name in ["max_records", "max_bytes", "max_examined", "max_wait_ms"] {
            assert_eq!(
                serde_json::json!(over_grpc.limits[name]),
                document["limits"][name],
                "{name}"
            );
        }

        let mut retired = served;
        retired.describer = Describer::detached("control-plane").with_registry(RETIRED);
        let (status, refused) = get(retired.clone()).await;
        assert_eq!(status, 400);
        assert_eq!(refused["code"], "interface_retired");
        assert_eq!(refused["class"], "validation");
        let refused = crate::served::Served(retired.clone())
            .get_event_configuration(tonic::Request::new(
                crate::v1::GetEventConfigurationRequest {},
            ))
            .await
            .expect_err("retired");
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    }

    async fn status(facade: &EventFacade, uri: &str) -> StatusCode {
        let answer = routes(facade.clone())
            .into_router()
            .layer(axum::Extension(auditor()))
            .oneshot(
                axum::http::Request::builder()
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        let status = answer.status();
        let _ = answer.into_body().collect().await;
        status
    }

    /// WP-6.3c: a tenant read, a stream read and one event by its id each take the grant of the
    /// ledger they name, and no other.
    #[tokio::test]
    async fn an_event_read_takes_evidence_read_on_its_ledger() {
        let held = facade("plane/control/tenant/platform/profile/native/zone/acme/ledger/main");
        let stream = |ledger: &str| {
            format!(
                "/events/v1alpha1/zones/acme/ledgers/{ledger}/records?producer_class={}&producer=p&instance=i",
                permguard_events::PRODUCER_CLASS_DATA_PLANE
            )
        };
        for (granted, answered, refused) in [
            (
                "/events/v1alpha1/zones/acme/ledgers/main/records".to_owned(),
                StatusCode::OK,
                "/events/v1alpha1/zones/acme/ledgers/audit/records".to_owned(),
            ),
            (stream("main"), StatusCode::NOT_FOUND, stream("audit")),
            (
                "/events/v1alpha1/zones/acme/ledgers/main/records/e-1".to_owned(),
                StatusCode::NOT_FOUND,
                "/events/v1alpha1/zones/acme/ledgers/audit/records/e-1".to_owned(),
            ),
        ] {
            assert_eq!(status(&held, &granted).await, answered, "{granted}");
            assert_eq!(
                status(&held, &refused).await,
                StatusCode::FORBIDDEN,
                "{refused}"
            );
        }
    }

    /// BUG-0140: every filter name the configuration document publishes is one the tenant read
    /// takes.
    #[tokio::test]
    async fn every_published_filter_is_accepted_by_the_tenant_read() {
        let held = facade("plane/control/tenant/platform/profile/native/zone/acme/ledger/main");
        let document = crate::events::configuration::FILTERS;
        assert!(document.contains(&"event_type"), "{document:?}");
        for name in document {
            let value = if matches!(name, "since" | "until_time") {
                "2026-10-20T15:27:13Z"
            } else {
                "x"
            };
            let uri = format!("/events/v1alpha1/zones/acme/ledgers/main/records?{name}={value}");
            assert_eq!(status(&held, &uri).await, StatusCode::OK, "{uri}");
        }
    }

    /// WP-6.3c: the gRPC reads are gated as the REST ones.
    #[tokio::test]
    async fn the_grpc_event_reads_are_gated_as_the_rest_reads() {
        use crate::v1::event_log_server::EventLog;

        let held = facade("plane/control/tenant/platform/profile/native/zone/acme/ledger/main");
        let list = |ledger: &str| {
            let mut request = tonic::Request::new(crate::v1::ListRecordsRequest {
                zone: "acme".to_owned(),
                ledger: ledger.to_owned(),
                ..Default::default()
            });
            request.extensions_mut().insert(auditor());
            request
        };
        assert!(
            EventLog::list_records(&crate::served::Served(held.clone()), list("main"))
                .await
                .is_ok()
        );
        let refused = EventLog::list_records(&crate::served::Served(held.clone()), list("audit"))
            .await
            .expect_err("another ledger");
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
        let mut nobody = tonic::Request::new(crate::v1::GetRecordRequest {
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
            event_id: "e-1".to_owned(),
            tenant: String::new(),
        });
        let refused = EventLog::get_record(&crate::served::Served(held.clone()), nobody)
            .await
            .expect_err("nobody");
        assert_eq!(refused.code(), tonic::Code::Unauthenticated);
        nobody = tonic::Request::new(crate::v1::GetRecordRequest {
            zone: "acme".to_owned(),
            ledger: "audit".to_owned(),
            event_id: "e-1".to_owned(),
            tenant: String::new(),
        });
        nobody.extensions_mut().insert(auditor());
        let refused = EventLog::get_record(&crate::served::Served(held.clone()), nobody)
            .await
            .expect_err("another ledger");
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
    }

    /// WP-6.3c, after the review: a caller granted nothing under the plane is refused before the
    /// catalog is consulted, on both transports, and the refusal counted; nobody is
    /// `UNAUTHENTICATED` over gRPC.
    #[tokio::test]
    async fn nothing_granted_under_the_plane_is_refused_before_any_lookup() {
        use crate::v1::event_log_server::EventLog;
        use permguard_core::Recorder as _;

        let registry = Arc::new(permguard_std::metrics::Registry::new());
        let held = EventFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: None,
            catalog: Some(Arc::new(crate::testing::Untouchable)),
            metrics: permguard_core::Metrics::new(
                Arc::clone(&registry) as Arc<dyn permguard_core::Recorder>
            ),
            ..facade("plane/data/*")
        };
        assert_eq!(
            status(&held, "/events/v1alpha1/zones/acme/ledgers/main/records").await,
            StatusCode::FORBIDDEN
        );
        let mut asked = tonic::Request::new(crate::v1::ListRecordsRequest {
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
            ..Default::default()
        });
        asked.extensions_mut().insert(auditor());
        let refused = EventLog::list_records(&crate::served::Served(held.clone()), asked)
            .await
            .expect_err("nothing granted");
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
        let nobody = tonic::Request::new(crate::v1::ListRecordsRequest {
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
            ..Default::default()
        });
        let refused = EventLog::list_records(&crate::served::Served(held.clone()), nobody)
            .await
            .expect_err("nobody");
        assert_eq!(refused.code(), tonic::Code::Unauthenticated);
        let denied: f64 = registry
            .snapshot()
            .into_iter()
            .filter(|sample| {
                sample.metric.name() == measure::READS.name()
                    && sample
                        .labels
                        .iter()
                        .any(|(name, value)| name == "outcome" && value == "denied")
            })
            .map(|sample| match sample.reading {
                permguard_core::metrics::Reading::Value(value) => value,
                permguard_core::metrics::Reading::Distribution { count, .. } => count as f64,
            })
            .sum();
        assert_eq!(denied, 3.0);
    }

    /// WP-6.3c, after the review: a ledger nobody holds is refused as a foreign one, on both
    /// transports and for one event by its id, unless the caller's grants cover the whole plane.
    #[tokio::test]
    async fn an_unknown_and_a_foreign_ledger_are_refused_alike() {
        use crate::v1::event_log_server::EventLog;
        use permguard_control_plane::catalog::Catalog as _;
        use permguard_core::catalog::Selector;

        let root = std::env::temp_dir().join(format!(
            "permguard-events-gate-catalog-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let catalog =
            permguard_control_plane::catalog::files::FileCatalog::new(root.join("catalog"));
        let zone = catalog
            .create_zone("acme", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        let main = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(zone.id),
                "main",
            )
            .expect("a ledger");
        catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(zone.id),
                "audit",
            )
            .expect("another");
        let catalog: Arc<dyn permguard_control_plane::catalog::Catalog> = Arc::new(catalog);
        let on = |selector: &str| EventFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: None,
            catalog: Some(Arc::clone(&catalog)),
            ..facade(selector)
        };
        let ledger = on(&format!(
            "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
            zone.id, main.id
        ));
        let records = |name: &str| format!("/events/v1alpha1/zones/acme/ledgers/{name}/records");
        let record = |name: &str| format!("/events/v1alpha1/zones/acme/ledgers/{name}/records/e-1");
        assert_eq!(status(&ledger, &records("main")).await, StatusCode::OK);
        for path in [
            records("audit"),
            records("nowhere"),
            record("audit"),
            record("nowhere"),
        ] {
            assert_eq!(
                status(&ledger, &path).await,
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
        let get = |name: &str| {
            let mut asked = tonic::Request::new(crate::v1::GetRecordRequest {
                zone: "acme".to_owned(),
                ledger: name.to_owned(),
                event_id: "e-1".to_owned(),
                tenant: String::new(),
            });
            asked.extensions_mut().insert(auditor());
            asked
        };
        for name in ["audit", "nowhere"] {
            let refused = EventLog::get_record(&crate::served::Served(ledger.clone()), get(name))
                .await
                .expect_err("refused");
            assert_eq!(refused.code(), tonic::Code::PermissionDenied, "{name}");
        }
        let plane = on("plane/control/*");
        assert_eq!(
            status(&plane, &records("nowhere")).await,
            StatusCode::NOT_FOUND
        );
        let refused = EventLog::get_record(&crate::served::Served(plane.clone()), get("nowhere"))
            .await
            .expect_err("not held");
        assert_eq!(refused.code(), tonic::Code::NotFound);

        // CL CLI (`events`: `--tenant` beside `--zone`): `?tenant=` names the zone's tenant,
        // `platform` when left out; under another tenant the zone is one nothing holds, on
        // both transports, and a ledger grant of `platform` reaches nothing of that tenant.
        assert_eq!(
            status(&ledger, &format!("{}?tenant=platform", records("main"))).await,
            StatusCode::OK
        );
        let theirs = "2000000000000077";
        for path in [
            format!("{}?tenant={theirs}", records("main")),
            format!("{}?tenant={theirs}", record("main")),
            format!(
                "/events/v1alpha1/zones/{}/ledgers/{}/records?tenant={theirs}",
                zone.id, main.id
            ),
        ] {
            assert_eq!(status(&plane, &path).await, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(
                status(&ledger, &path).await,
                StatusCode::FORBIDDEN,
                "{path}"
            );
        }
        let mut elsewhere = get("main");
        elsewhere.get_mut().tenant = theirs.to_owned();
        let refused = EventLog::get_record(&crate::served::Served(plane.clone()), elsewhere)
            .await
            .expect_err("not held in that tenant");
        assert_eq!(refused.code(), tonic::Code::NotFound);
        assert_eq!(
            status(&plane, &format!("{}?tenant=Application", records("main"))).await,
            StatusCode::BAD_REQUEST
        );
    }
}
