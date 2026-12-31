// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The decision log's HTTP shape: one route to ship, and scoped routes to read.
//!
//! ```text
//! GET  /decisions/v1/streams/{pdp}/{instance}/records           read, one producer stream
//! GET  /decisions/v1/streams/{pdp}/{instance}/signers           its signing-key spans
//! GET  /decisions/v1/zones/{zone}/ledgers/{ledger}/records       read, one tenant
//! ```
//!
//! Every route takes `?tenant=`, `application` when left out: the read is of that tenant's data
//! alone, a zone of another tenant or a run filed under another being, to it, one nothing holds.
//!
//! The producer-stream route exists because somebody has to be able to verify a
//! whole producer stream. It is the most powerful read in the system — every
//! tenant's decisions, which is *who accessed what* — and it is the one place
//! the two dimensions meet. When tokens arrive it must not be reachable by the
//! grant that reads one zone.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use permguard_core::metrics::labels;
use permguard_core::{ApiError, ErrorClass};
use permguard_server::plane::routes::{Routes, get};
use permguard_stream::Window;

use super::read::Scope;
use super::{measure, read};

pub use super::facade::*;
use crate::WIRE;

/// The routes the control plane answers about decisions.
pub(crate) fn routes(facade: DecisionFacade) -> Routes {
    Routes::new()
        .route(RECORDS_PATH, get(records))
        .route(TENANT_RECORDS_PATH, get(tenant_records))
        .route(SIGNERS_PATH, get(signers))
        .route(super::configuration::CONFIGURATION_PATH, get(document))
        .with_state(facade)
}

/// What this plane offers of the decision log interface (WP-6.3b). Unauthenticated, like every
/// layer of the discovery chain: it says what the shapes are, never what is inside them.
async fn document(State(facade): State<DecisionFacade>) -> Response {
    match facade
        .describer
        .header(permguard_core::domains::interface::DECISIONS_NATIVE_V1)
    {
        Ok(header) => Json(super::configuration::document(
            &facade.base_url,
            &facade.base_url,
            facade.arrivals.max_wait_ms(),
            header,
        ))
        .into_response(),
        Err(refused) => WIRE.http_error(&refused, facade.disclosure),
    }
}

/// How far a reader wants to go, and from where.
#[derive(Debug, Default)]
struct Asked {
    from: Option<String>,
    /// The export's bound as presented: the read opens it with its own key, scope and filters
    /// (BUG-0490).
    until: Option<String>,
    limit_records: Option<usize>,
    limit_bytes: Option<u64>,
    proof: bool,
    /// A tail's wait for its next record (iteration 04, WP-33.1).
    wait: std::time::Duration,
}

impl Asked {
    /// The read this asks for, in the shared contract's terms.
    fn window(&self) -> Window {
        Window {
            from: self.from.clone(),
            until: self.until.clone(),
            limit_records: self.limit_records.unwrap_or_default(),
            limit_bytes: self.limit_bytes.unwrap_or_default(),
            proof: self.proof,
        }
    }
}

/// Reads the query string of a bounded read taking `names` beside the window, strictly
/// (WP-5.5): a parameter it does not name, one given twice, or a value that does not parse is
/// refused, an `until` this build did not issue included.
fn window_of(
    query: Option<&str>,
    names: &[&str],
) -> Result<(Asked, crate::query::Query), ApiError> {
    let mut allowed: Vec<&str> = crate::query::WINDOW.to_vec();
    allowed.extend_from_slice(names);
    let query = crate::query::parse(query, &allowed, &[])?;
    let asked = Asked {
        from: query.value("from"),
        until: crate::query::until_of(query.value("until"))?,
        limit_records: query.limit_records()?,
        limit_bytes: query.number("limit_bytes")?,
        proof: query.flag("proof")?,
        wait: query.wait()?,
    };
    Ok((asked, query))
}

async fn records(
    State(facade): State<DecisionFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((pdp_id, instance)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let (window, tenant) = match window_of(query.as_deref(), &["tenant"])
        .and_then(|(window, query)| Ok((window, tenant_in(&query)?)))
    {
        Ok(parsed) => parsed,
        Err(error) => return refuse(&facade, error),
    };
    let scope = Scope::Stream {
        tenant,
        pdp_id,
        instance,
    };

    serve(facade, actor, scope, window, "stream").await
}

/// Which key signed which stretch of one producer stream, public keys included.
async fn signers(
    State(facade): State<DecisionFacade>,
    Path((pdp_id, instance)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let (query, tenant) =
        match crate::query::parse(query.as_deref(), &["from_seq", "until_seq", "tenant"], &[])
            .and_then(|query| {
                let tenant = tenant_in(&query)?;
                Ok((query, tenant))
            }) {
            Ok(parsed) => parsed,
            Err(error) => return refuse(&facade, error),
        };
    let named = |wanted: &str| query.value(wanted);
    let bound = |name: &str| -> Result<u64, String> {
        match named(name) {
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

    let answered = {
        let facade = facade.clone();
        facade
            .pool
            .clone()
            .run(&[], move || {
                facade.signers_of(tenant, &pdp_id, &instance, from_seq, until_seq)
            })
            .await
            .unwrap_or_else(|error| {
                Err(ApiError::new(
                    ErrorClass::Unavailable,
                    permguard_core::codes::stream::STORE_UNAVAILABLE,
                    crate::shed(error),
                ))
            })
    };
    match answered {
        Ok(view) => (StatusCode::OK, Json(view)).into_response(),
        Err(error) => refuse(&facade, error),
    }
}

async fn tenant_records(
    State(facade): State<DecisionFacade>,
    permguard_transport::ActorOf(actor): permguard_transport::ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let (window, tenant) = match window_of(query.as_deref(), &["tenant"])
        .and_then(|(window, query)| Ok((window, tenant_in(&query)?)))
    {
        Ok(parsed) => parsed,
        Err(error) => return refuse(&facade, error),
    };
    let scope = Scope::Tenant {
        tenant,
        zone,
        ledger,
    };

    serve(facade, actor, scope, window, "tenant").await
}

/// The tenant a read names, `?tenant=`: `application` when it names none.
fn tenant_in(query: &crate::query::Query) -> Result<permguard_core::identifier::Tenant, ApiError> {
    permguard_core::identifier::named_tenant(query.value("tenant").as_deref())
}

async fn serve(
    facade: DecisionFacade,
    actor: Arc<permguard_core::authz::Actor>,
    scope: Scope,
    asked: Asked,
    kind: &'static str,
) -> Response {
    let window = asked.window();
    // Off the runtime's threads: a page is segment files read back, and a bulk
    // export must not stall the reactor the shippers are landing batches on. A tail asking to
    // wait reads again each time a batch is acknowledged, until it holds a record (WP-33.1).
    let arrivals = std::sync::Arc::clone(&facade.arrivals);
    let page = arrivals
        .read_waiting(
            asked.wait,
            || {
                let (reader, actor, scope, window) = (
                    facade.clone(),
                    std::sync::Arc::clone(&actor),
                    scope.clone(),
                    window.clone(),
                );
                Box::pin(async move {
                    reader
                        .pool
                        .clone()
                        .run(&[], move || reader.read_as(&actor, scope, &window))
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
        // Before anything else: a denial says nothing the caller may not learn (WP-6.3c).
        Err(crate::evidence::Gated::Denied(denial)) => {
            facade.metrics.count(
                &measure::READS,
                &[(labels::SCOPE, kind), (labels::OUTCOME, "denied")],
            );
            return WIRE.http_denial(&denial);
        }
        Err(crate::evidence::Gated::Refused(error)) => Err(error),
    };
    match page {
        Ok(page) => {
            facade.metrics.count(
                &measure::READS,
                &[(labels::SCOPE, kind), (labels::OUTCOME, "ok")],
            );
            let members = crate::members::members_of(
                page.records.iter(),
                crate::members::decision_host,
                facade.members.as_deref(),
            );
            (
                StatusCode::OK,
                Json(crate::members::with_members(&page, members)),
            )
                .into_response()
        }
        Err(
            ref expired @ read::ReadError::Expired {
                ref oldest,
                oldest_sequence,
                requested_sequence,
            },
        ) => {
            facade.metrics.count(
                &measure::READS,
                &[(labels::SCOPE, kind), (labels::OUTCOME, "expired")],
            );

            // Expected retention behaviour rather than corruption, and the answer says so — with
            // where to resume and how large the gap is, so a consumer records a gap instead of
            // reporting a clean run it did not have.
            (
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
                .into_response()
        }
        Err(error) => {
            facade.metrics.count(
                &measure::READS,
                &[(labels::SCOPE, kind), (labels::OUTCOME, "refused")],
            );

            let (class, code) = crate::decisions::read::refusal(&error);
            refuse(&facade, ApiError::new(class, code, error.to_string()))
        }
    }
}

fn refuse(facade: &DecisionFacade, error: ApiError) -> Response {
    WIRE.http_error(&error, facade.disclosure)
}

#[cfg(test)]
mod openapi {
    //! `contracts/openapi/evidence-decisions.json` and `stream-common.json`, checked against the
    //! types that put those documents' bodies on the wire.
    //!
    //! The two documents are checked here, in the crate that sees both the public record and
    //! stream types and the private bodies of this module, so each document's one
    //! `assert_covered` runs in a process that has seen all of its schemas.

    #![allow(clippy::expect_used)]

    use permguard_core::keys::PublicSet as _;

    use std::collections::BTreeMap;

    use permguard_conformance::schema::Document;

    use permguard_decisions::envelope::{Batch, Envelope, Signed};
    use permguard_decisions::merkle;
    use permguard_decisions::record::{
        ActionRef, Body, Build, Commitments, DecisionBody, DiscontinuityBody, EventRef, GENESIS,
        Inputs, Lost, MarkerBody, Outcome, Party, Predecessor, Reason, Record, Sampling, StoreRef,
        Stream, Trace, VERSION,
    };
    use permguard_std::keys::testing::TestRing;
    use permguard_stream::{Block, Coverage, Cursor, Frontier, Position, SignerSpan, Signers};
    use serde_json::{Value, json};

    use super::*;
    use crate::decisions::read::Inclusion;
    use permguard_core::identifier::HostId;

    fn ring() -> TestRing {
        TestRing::new("data.attest")
    }

    fn build(full: bool) -> Build {
        Build {
            version: "0.1.0".to_owned(),
            build: full.then(|| "sha256:b1".to_owned()),
            engines: full.then(|| BTreeMap::from([("cedar".to_owned(), "4.2.0".to_owned())])),
        }
    }

    fn party(kind: &str, id: &str, properties: bool) -> Party {
        Party {
            kind: kind.to_owned(),
            id: id.to_owned(),
            properties: properties
                .then(|| json!({"tier": "gold"}).as_object().cloned())
                .flatten(),
        }
    }

    fn store() -> StoreRef {
        StoreRef {
            zone: "acme".to_owned(),
            ledger: "main-ledger".to_owned(),
            commit: "sha256:ec1773bf".to_owned(),
            counter: 3,
            profile: "default".to_owned(),
        }
    }

    /// A marker, two decisions, a marker and a discontinuity: every kind, every optional member
    /// present in one record and absent in another.
    fn records() -> Vec<Record> {
        let marker_full = Body::Marker(Box::new(MarkerBody {
            predecessor: Some(Predecessor {
                instance: "inst-1".to_owned(),
                last_seq: Some(9),
                reason: "spool_full".to_owned(),
            }),
            pdp: build(true),
            sampling: Sampling {
                permits: "1.0".to_owned(),
            },
            commitments: Commitments {
                alg: "HMAC-SHA256".to_owned(),
                key_version: "v1".to_owned(),
                key_fingerprint: Some("8ec09c066a810174a0afcfc03b810a1f".to_owned()),
            },
            pseudonyms: Some(permguard_decisions::record::Pseudonyms {
                alg: "HMAC-SHA256".to_owned(),
                key_version: "v1".to_owned(),
                key_fingerprint: "0f1e2d3c4b5a69788796a5b4c3d2e1f0".to_owned(),
            }),
        }));
        let decision_full = Body::Decision(Box::new(DecisionBody {
            id: "id-2".to_owned(),
            pdp: build(false),
            store: store(),
            subject: party("User", "pseudo:v1:9f2c", true),
            resource: party("Document", "budget", false),
            action: ActionRef {
                name: "read".to_owned(),
            },
            principal: Some(party("User", "pseudo:v1:77aa", true)),
            inputs: Inputs {
                context: Some("hmac:c1".to_owned()),
                partition_inputs: Some("hmac:p1".to_owned()),
                absent: vec!["governance".to_owned()],
                external: vec![json!({"source": "pip"})],
            },
            decision: false,
            outcome: Some(Outcome::Indeterminate),
            causes: Some(vec!["evaluation_failed".to_owned()]),
            policies: vec![],
            reason: Reason {
                code: "evaluation_indeterminate".to_owned(),
            },
            trace: Some(Trace {
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_owned(),
                span_id: "00f067aa0ba902b7".to_owned(),
            }),
            request_id: Some("req-1".to_owned()),
            context: json!({"region": "eu"}).as_object().cloned(),
            latency_us: 143,
            event: Some(EventRef {
                event_id: "evt-9".to_owned(),
                event_type: "permguard.dogwood.event.v1".to_owned(),
                instance: "inst-2".to_owned(),
                sequence: 41,
                history: Some("sha256:h1".to_owned()),
                consistency: Some("shared-bounded".to_owned()),
                watermark: Some("w1".to_owned()),
                // What the decision cited (WP-6.4a), every member.
                frontier: vec![permguard_core::frontier::FrontierRun {
                    origin: "0a".repeat(16),
                    run: "0b".repeat(16),
                    covered_through: 9,
                    low_watermark: 2,
                    gaps: vec![permguard_core::frontier::FrontierGap {
                        from: 4,
                        through: Some(5),
                    }],
                }],
                origin_set_revision: Some("0c".repeat(32)),
                max_staleness_seconds: Some(10),
                degraded: vec!["0a".repeat(16)],
                time: Some("occurred_at".to_owned()),
                quarantined: Some(1),
            }),
            // The evidence binding (IFACE-04, IFACE-05), every member.
            interface: Some(permguard_core::domains::interface::PDP_NATIVE_V1.to_owned()),
            actor: Some(party("Actor", "pseudo:v1:a1c7", false)),
            question: Some(format!("hmac-sha256:v1:{}", "c".repeat(64))),
            descriptors: Some(BTreeMap::from([(
                "app".to_owned(),
                format!("sha256:{}", "d".repeat(64)),
            )])),
            token_status: Some(permguard_core::authz::TokenStatusRef {
                uri: "https://iam.example/iam/v1/status-lists/l".to_owned(),
                iat: 1_800_000_000,
                digest: format!("sha256:{}", "ab".repeat(32)),
            }),
        }));
        let decision_minimal = Body::Decision(Box::new(DecisionBody {
            id: "id-3".to_owned(),
            pdp: build(false),
            store: store(),
            subject: party("User", "pseudo:v1:9f2c", false),
            resource: party("Document", "budget", false),
            action: ActionRef {
                name: "read".to_owned(),
            },
            principal: None,
            inputs: Inputs::default(),
            decision: true,
            outcome: None,
            causes: None,
            policies: vec!["af4c4260".to_owned()],
            reason: Reason {
                code: "200".to_owned(),
            },
            trace: None,
            request_id: None,
            context: None,
            latency_us: 12,
            event: None,
            interface: None,
            actor: None,
            question: None,
            descriptors: None,
            token_status: None,
        }));
        let marker_minimal = Body::Marker(Box::new(MarkerBody {
            predecessor: Some(Predecessor {
                instance: "inst-1".to_owned(),
                last_seq: None,
                reason: "age_expiry".to_owned(),
            }),
            pdp: build(false),
            sampling: Sampling {
                permits: "0.5".to_owned(),
            },
            commitments: Commitments {
                alg: "HMAC-SHA256".to_owned(),
                key_version: "v2".to_owned(),
                key_fingerprint: None,
            },
            pseudonyms: None,
        }));
        let discontinuity = Body::Discontinuity(Box::new(DiscontinuityBody {
            reason: "spool_full".to_owned(),
            lost: Lost {
                from_seq: 10,
                count_estimate: 4,
            },
            successor: "inst-3".to_owned(),
        }));

        let mut prev = GENESIS.to_owned();
        let mut chained = Vec::new();
        for (index, body) in [
            marker_full,
            decision_full,
            decision_minimal,
            marker_minimal,
            discontinuity,
        ]
        .into_iter()
        .enumerate()
        {
            let record = Record {
                v: VERSION,
                stream: Stream::new("plane", "inst-2"),
                seq: index as u64 + 1,
                prev: prev.clone(),
                at: "2026-08-24T10:00:00Z".to_owned(),
                body,
            };
            prev = record.digest().expect("it digests");
            chained.push(record);
        }

        chained
    }

    #[test]
    fn test_the_decision_wire_types_match_openapi_evidence_decisions() {
        let doc = Document::load("evidence-decisions.json");
        // A deprecated interface's header, every member present (WP-7.4a).
        doc.check(
            "ConfigurationDocument",
            &super::super::configuration::document(
                "http://host",
                "store",
                permguard_control_plane::arrivals::Arrivals::default().max_wait_ms(),
                permguard_core::stages::Header::of(
                    &permguard_core::stages::Registered {
                        id: permguard_core::domains::interface::DECISIONS_NATIVE_V1,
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
        // The discovery document (WP-6.3b).
        doc.check(
            "ConfigurationDocument",
            &super::super::configuration::document(
                "http://host",
                "store",
                permguard_control_plane::arrivals::Arrivals::default().max_wait_ms(),
                permguard_core::stages::Describer::detached("control-plane")
                    .header(permguard_core::domains::interface::DECISIONS_NATIVE_V1)
                    .expect("served"),
            ),
        );
        let held = records();
        let values: Vec<Value> = held
            .iter()
            .map(|record| record.to_value().expect("a record renders"))
            .collect();

        // Every kind, switched on `kind`; the oneOf takes exactly one branch.
        for value in &values {
            doc.check_json("Record", value);
        }
        // A record carried into another run names where it was first written (BUG-0398); the
        // place is closed, as the stream is.
        let mut carried = values[2].clone();
        carried["stream"]["carried_from"] = json!({"instance": "inst-1", "seq": 3});
        doc.check_json("Record", &carried);
        carried["stream"]["carried_from"]["extra"] = json!(1);
        assert!(!doc.accepts_json("Record", &carried));
        for outcome in [
            Outcome::Permit,
            Outcome::Deny,
            Outcome::DenyByDefault,
            Outcome::Indeterminate,
        ] {
            doc.check("Outcome", &outcome);
        }

        // The signed envelope, built by the crate's own signer over this very chain.
        let leaves: Vec<String> = held
            .iter()
            .map(|record| record.digest().expect("it digests"))
            .collect();
        let envelope = Envelope {
            stream: Stream::new("plane", "inst-2"),
            first_seq: 1,
            last_seq: held.len() as u64,
            count: held.len() as u64,
            previous_head: GENESIS.to_owned(),
            head: leaves.last().expect("a head").clone(),
            merkle_root: merkle::root(&leaves).expect("a root"),
            sampling: Sampling {
                permits: "1.0".to_owned(),
            },
            at: "2026-08-24T10:00:01Z".to_owned(),
        };
        let keys = ring();
        let signed = Signed::create(&envelope, &keys).expect("it signs");
        doc.check("Envelope", &envelope);
        doc.check("Signed", &signed);
        // What the base64url members hold, which is what a verifier decodes.
        doc.check(
            "Protected",
            &signed.protected().expect("the header decodes"),
        );
        doc.check("Envelope", &signed.envelope().expect("the payload decodes"));

        let batch = Batch {
            signature: signed.clone(),
            records: values.clone(),
        };
        doc.check("Batch", &batch);
        let sent = serde_json::to_value(&batch).expect("a batch serialises");
        assert!(Batch::decode(sent.to_string().as_bytes()).is_ok());

        // Closed envelopes: a member the contract does not name is refused.
        let mut extra = sent.clone();
        extra["unexpected"] = json!(1);
        assert!(!doc.accepts_json("Batch", &extra));
        let mut extra_signature = sent.clone();
        extra_signature["signature"]["typ"] = json!("permguard.decision.batch.v1");
        assert!(!doc.accepts_json("Batch", &extra_signature));
        let mut no_records = sent.clone();
        no_records["records"] = json!([]);
        assert!(!doc.accepts_json("Batch", &no_records));
        let mut extra_envelope = serde_json::to_value(&envelope).expect("an envelope serialises");
        extra_envelope["event_types"] = json!(["x"]);
        assert!(!doc.accepts_json("Envelope", &extra_envelope));
        assert!(!doc.accepts_json("Protected", &json!({"alg": "HS256", "kid": "k"})));
        assert!(!doc.accepts_json("Record", &json!({"kind": "loss"})));
        let mut headless = values[2].clone();
        headless.as_object_mut().expect("an object").remove("id");
        assert!(!doc.accepts_json("Record", &headless));
        assert!(!doc.accepts_json("Outcome", &json!("maybe")));
        // Records are open: a newer producer's member is kept, not refused.
        let mut newer = values[2].clone();
        newer["added_later"] = json!(true);
        assert!(doc.accepts_json("Record", &newer));

        // A page with proof, and one without: `proof` and `inclusion` are absent when empty.
        let path = merkle::path(&leaves, 1).expect("a path");
        let inclusion = Inclusion {
            seq: 2,
            leaf: leaves[1].clone(),
            root: envelope.merkle_root.clone(),
            path,
        };
        let page = Block {
            records: values.clone(),
            next: "AAAA".to_owned(),
            oldest_available: "BBBB".to_owned(),
            high_watermark: "CCCC".to_owned(),
            more: true,
            // Each entry names its format (WP-6.1b): a Host batch's.
            proof: vec![json!({
                "format": read::HOST_FORMAT,
                "signature": serde_json::to_value(&signed).expect("a signature serialises"),
            })],
            inclusion: vec![serde_json::to_value(&inclusion).expect("a path serialises")],
            coverage: Coverage {
                contiguous: false,
                examined: 5,
                scan_bounded: true,
            },
        };
        doc.check("DecisionBlock", &page);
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
        doc.check("DecisionBlock", &named);
        let mut nameless = named.clone();
        nameless["members"]["abababababababababababababababab"]
            .as_object_mut()
            .expect("an object")
            .remove("name");
        assert!(!doc.accepts_json("DecisionBlock", &nameless));
        // A proof entry naming no format, or another format, is not one: the legacy store's JWS
        // is gone with the store.
        let mut unnamed = serde_json::to_value(&page).expect("a page serialises");
        unnamed["proof"][0]
            .as_object_mut()
            .expect("an object")
            .remove("format");
        assert!(!doc.accepts_json("DecisionBlock", &unnamed));
        let mut crossed = serde_json::to_value(&page).expect("a page serialises");
        crossed["proof"][0]["format"] = json!("legacy-jws-v1");
        assert!(!doc.accepts_json("DecisionBlock", &crossed));
        let bare = Block {
            proof: Vec::new(),
            inclusion: Vec::new(),
            ..page.clone()
        };
        doc.check("DecisionBlock", &bare);
        let mut no_next = serde_json::to_value(&bare).expect("a page serialises");
        no_next.as_object_mut().expect("an object").remove("next");
        assert!(!doc.accepts_json("DecisionBlock", &no_next));

        // The signer manifest, from the ring that signed.
        let jwk = keys.public_keys().expect("the ring publishes").remove(0);
        let view = StreamSignersView {
            acked: 5,
            spans: vec![SignerSpan {
                from: 1,
                kid: jwk.kid.clone(),
                jwk: serde_json::to_value(&jwk).expect("a key serialises"),
            }],
        };
        doc.check("StreamSignersView", &view);

        doc.assert_covered();
    }

    #[test]
    fn test_the_stream_wire_types_match_openapi_stream_common() {
        let doc = Document::load("stream-common.json");

        let coverage = Coverage {
            contiguous: true,
            examined: 3,
            scan_bounded: false,
        };
        doc.check("Coverage", &coverage);
        assert!(!doc.accepts_json(
            "Coverage",
            &json!({"contiguous": true, "examined": 1, "scan_bounded": false, "x": 1})
        ));
        // A member as a page names it (owner decision of 2026-11-15): its id and its name, nothing
        // else.
        doc.check(
            "MemberName",
            &crate::members::MemberName {
                member_id: HostId::parse_hyphenated("01a1b9de-8738-736e-9fff-609509b3fcbb")
                    .expect("a host's id"),
                name: "lab-a".to_owned(),
            },
        );
        assert!(!doc.accepts_json(
            "MemberName",
            &json!({"member_id": "m", "name": "n", "host_id": "h"})
        ));

        let leaves = vec![
            "sha256:aa".to_owned(),
            "sha256:bb".to_owned(),
            "sha256:cc".to_owned(),
        ];
        let path = merkle::path(&leaves, 2).expect("a path");
        assert!(!path.is_empty());
        for step in &path {
            doc.check("Step", step);
        }
        let inclusion = Inclusion {
            seq: 3,
            leaf: leaves[2].clone(),
            root: merkle::root(&leaves).expect("a root"),
            path,
        };
        doc.check("Inclusion", &inclusion);

        let jwk = serde_json::to_value(permguard_core::keys::Jwk::okp(
            "k1", "Ed25519", "EdDSA", "AAAA",
        ))
        .expect("a public key serialises");
        let span = SignerSpan {
            from: 1,
            kid: "k1".to_owned(),
            jwk: jwk.clone(),
        };
        doc.check("SignerSpan", &span);
        let mut signers = Signers::empty();
        assert!(signers.observe(1, "k1", &jwk).expect("the first key"));
        doc.check("Signers", &signers);

        let mut frontier = Frontier::of("plane/inst-2", 4);
        frontier.cover("plane/inst-1", 9);
        doc.check("Frontier", &frontier);
        doc.check(
            "Position",
            &Position {
                segment: 1,
                offset: 3,
            },
        );
        doc.check(
            "Cursor",
            &Cursor {
                v: 1,
                api: "decisions".to_owned(),
                scope: "stream:plane/inst-2".to_owned(),
                filters: "sha256:f".to_owned(),
                until: Some(frontier.clone()),
                positions: BTreeMap::from([(
                    "plane/inst-2".to_owned(),
                    Position {
                        segment: 1,
                        offset: 3,
                    },
                )]),
                frontier: frontier.clone(),
            },
        );
        doc.check(
            "Cursor",
            &Cursor {
                v: 1,
                api: "decisions".to_owned(),
                scope: "stream:plane/inst-2".to_owned(),
                filters: "sha256:f".to_owned(),
                until: None,
                positions: BTreeMap::new(),
                frontier,
            },
        );

        let block: Block<Value> = Block {
            records: vec![json!({"seq": 3})],
            next: "AAAA".to_owned(),
            oldest_available: "BBBB".to_owned(),
            high_watermark: "CCCC".to_owned(),
            more: false,
            proof: vec![json!({"payload": "x"})],
            inclusion: vec![serde_json::to_value(&inclusion).expect("a path serialises")],
            coverage,
        };
        doc.check("Block", &block);
        let mut no_coverage = serde_json::to_value(&block).expect("a block serialises");
        no_coverage
            .as_object_mut()
            .expect("an object")
            .remove("coverage");
        assert!(!doc.accepts_json("Block", &no_coverage));

        // The 410 body is built by hand in `serve` above; this is the same object, with the
        // message the real refusal renders.
        let expired = read::ReadError::Expired {
            oldest: "BBBB".to_owned(),
            oldest_sequence: 40,
            requested_sequence: 12,
        };
        let body = json!({
            "class": "not_found",
            "code": permguard_core::codes::stream::OFFSET_EXPIRED,
            "message": expired.to_string(),
            "oldest_available": "BBBB",
            "oldest_sequence": 40,
            "requested_sequence": 12,
        });
        doc.check_json("OffsetExpired", &body);
        let mut wrong = body.clone();
        wrong["class"] = json!("validation");
        assert!(!doc.accepts_json("OffsetExpired", &wrong));

        doc.assert_covered();
    }
}

#[cfg(test)]
mod strict {
    //! WP-5.5 over the REST binding: the strict query and the cursor refusals.

    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;
    use axum::Router;
    use permguard_core::identifier::HostId;

    const ROOT: &[u8] = b"a-test-cursor-key-of-32-bytes!!!!";

    /// The Host's consumer of one run, `a1…`/`01…` over `acme/main`, signed by `k1` from 1 and
    /// `k2` from 5, acknowledged through 7; its records are not read here, so its reads hold none.
    struct Signing;

    impl permguard_host::composition::StreamConsumerReads for Signing {
        fn runs(
            &self,
            resource: &permguard_core::authz::Resource,
        ) -> Result<Vec<permguard_host::composition::ConsumedRun>, String> {
            let held = permguard_core::authz::Resource::parse(
                "plane/data/tenant/platform/profile/native/zone/acme/ledger/main",
            )
            .expect("a resource");
            Ok((*resource == held)
                .then_some(permguard_host::composition::ConsumedRun {
                    producer: HostId::from_bytes([0xa1; 16]),
                    run: [0x01; 16],
                    acked: 0,
                    oldest_retained: 1,
                })
                .into_iter()
                .collect())
        }

        fn locate(
            &self,
            tenant: permguard_core::identifier::Tenant,
            producer: &HostId,
            run: &[u8; 16],
        ) -> Result<Option<permguard_core::authz::Resource>, String> {
            Ok((tenant == permguard_core::identifier::Tenant::Platform
                && *producer == HostId::from_bytes([0xa1; 16])
                && *run == [0x01; 16])
                .then(|| {
                    permguard_core::authz::Resource::parse(
                        "plane/data/tenant/platform/profile/native/zone/acme/ledger/main",
                    )
                    .expect("a resource")
                }))
        }

        fn records(
            &self,
            _: &permguard_core::authz::Resource,
            _: &HostId,
            _: &[u8; 16],
            _: u64,
            _: usize,
        ) -> Result<permguard_host::composition::ConsumedPage, String> {
            Ok(permguard_host::composition::ConsumedPage::default())
        }

        fn batch(
            &self,
            _: &permguard_core::authz::Resource,
            _: &HostId,
            _: &[u8; 16],
            _: u64,
        ) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }

        fn signers(
            &self,
            _: &permguard_core::authz::Resource,
        ) -> Result<Vec<permguard_host::composition::ConsumedSigners>, String> {
            let jwk = |kid: &str| {
                serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": kid, "kid": kid})
                    .to_string()
            };
            Ok(vec![
                permguard_host::composition::ConsumedSigners {
                    producer: HostId::from_bytes([0xb2; 16]),
                    run: [0x01; 16],
                    acked: 3,
                    spans: vec![(1, "other".to_owned(), jwk("other"))],
                },
                permguard_host::composition::ConsumedSigners {
                    producer: HostId::from_bytes([0xa1; 16]),
                    run: [0x01; 16],
                    acked: 7,
                    spans: vec![
                        (1, "k1".to_owned(), jwk("k1")),
                        (5, "k2".to_owned(), jwk("k2")),
                    ],
                },
            ])
        }
    }

    fn signing() -> DecisionFacade {
        DecisionFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            members: None,
            host: Some(permguard_host::composition::StreamConsumer::over(Arc::new(
                Signing,
            ))),
            ..facade()
        }
    }

    /// WP-13.1: the decision routes are at their place in the API layout of iteration 02, and the
    /// paths before it answer `404`: moved, never aliased (D18).
    #[tokio::test]
    async fn the_decision_routes_are_at_their_layout_paths_and_the_old_ones_are_gone() {
        let router = routes(signing()).into_router();
        let status = |method: &'static str, path: &'static str| {
            let router = router.clone();
            async move {
                router
                    .oneshot(
                        axum::http::Request::builder()
                            .method(method)
                            .uri(path)
                            .body(axum::body::Body::empty())
                            .expect("a request"),
                    )
                    .await
                    .expect("answered")
                    .status()
            }
        };
        for path in [
            "/decisions/v1/zones/z/ledgers/l/records",
            "/decisions/v1/streams/p/i/records",
            "/decisions/v1/streams/p/i/signers",
        ] {
            assert_eq!(
                status("PUT", path).await,
                StatusCode::METHOD_NOT_ALLOWED,
                "{path} is served"
            );
        }
        for path in [
            "/zones/z/ledgers/l/decisions/v1/records",
            "/decisions/v1/records",
            "/decisions/v1/signers",
        ] {
            assert_eq!(
                status("GET", path).await,
                StatusCode::NOT_FOUND,
                "{path} is gone"
            );
        }
    }

    /// WP-6.3b: `pdp` and `instance` naming a Host run in hex answer its signers from the
    /// consumer, the run's own and no other's, cut to the range asked.
    #[tokio::test]
    async fn the_signers_of_a_host_run_come_from_the_consumer() {
        let router = routes(signing()).into_router();
        let (pdp, instance) = (
            permguard_core::encoding::hex(&[0xa1; 16]),
            permguard_core::encoding::hex(&[0x01; 16]),
        );
        let (status, body) = get(
            &router,
            &format!("/decisions/v1/streams/{pdp}/{instance}/signers"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["acked"], 7);
        let kids: Vec<&str> = body["spans"]
            .as_array()
            .expect("spans")
            .iter()
            .filter_map(|span| span["kid"].as_str())
            .collect();
        assert_eq!(kids, ["k1", "k2"]);
        let (_, later) = get(
            &router,
            &format!("/decisions/v1/streams/{pdp}/{instance}/signers?from_seq=6"),
        )
        .await;
        assert_eq!(later["spans"][0]["kid"], "k2");
        assert_eq!(later["spans"].as_array().map(Vec::len), Some(1));
    }

    /// Iteration 04, WP-33.1 (`7-contracts/5` Request): a tail asking to wait holds the read until
    /// a record comes or its wait ends, then answers what it holds; without `wait_ms` it answers at
    /// once; beside `until` the wait is refused, since an export never waits, on REST and gRPC
    /// alike.
    #[tokio::test]
    async fn a_tail_waits_for_its_next_record_and_an_export_never_waits() {
        use crate::v1::ReadRequest;
        use crate::v1::decision_log_server::DecisionLog;
        let facade = signing();
        let router = anonymous(routes(facade.clone()).into_router());
        let (pdp, instance) = (
            permguard_core::encoding::hex(&[0xa1; 16]),
            permguard_core::encoding::hex(&[0x01; 16]),
        );
        let path = format!("/decisions/v1/streams/{pdp}/{instance}/records");
        let started = std::time::Instant::now();
        let (status, body) = get(&router, &path).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(started.elapsed() < std::time::Duration::from_millis(250));
        let until = body["high_watermark"]
            .as_str()
            .expect("a frontier")
            .to_owned();

        let started = std::time::Instant::now();
        let (status, waited) = get(&router, &format!("{path}?wait_ms=300")).await;
        assert_eq!(status, StatusCode::OK, "{waited}");
        assert!(waited["records"].as_array().is_some_and(Vec::is_empty));
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(300),
            "it waited: {:?}",
            started.elapsed()
        );

        let encoded: String = until
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                    char::from(byte).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect();
        let (status, refused) = get(&router, &format!("{path}?wait_ms=300&until={encoded}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["code"], "invalid_argument");
        let (status, body) = get(&router, &format!("{path}?wait_ms=0&until={encoded}")).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "no wait asked beside an export: {body}"
        );

        let refused = DecisionLog::read(
            &crate::served::Served(facade),
            tonic::Request::new(ReadRequest {
                pdp,
                instance,
                until,
                wait_ms: 300,
                ..ReadRequest::default()
            }),
        )
        .await
        .expect_err("an export never waits");
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    }

    /// WP-6.3b: the decision log's discovery document is served beside its routes, on the base
    /// the plane is reached at.
    #[tokio::test]
    async fn the_decision_document_is_served_beside_the_routes() {
        let router = routes(DecisionFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            base_url: "http://plane:6443".to_owned(),
            ..facade()
        })
        .into_router();
        let (status, body) = get(&router, super::super::configuration::CONFIGURATION_PATH).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body["endpoints"]["signers"],
            format!("http://plane:6443{SIGNERS_PATH}")
        );
        assert_eq!(body["interface"], read::API);
        // The common header (WP-7.4a), and the ceilings a read is actually clamped to.
        assert_eq!(
            (
                body["component"].as_str(),
                body["state"].as_str(),
                body["stage"].as_str(),
                body["version"].as_str()
            ),
            (
                Some("control-plane"),
                Some("bootstrap"),
                Some("v1"),
                Some("")
            )
        );
        assert!(
            body.get("sunset").is_none(),
            "only a deprecated interface has one"
        );
        assert_eq!(
            body["limits"]["max_records"],
            permguard_stream::window::MAX_RECORDS as u64
        );
        assert_eq!(
            body["limits"]["max_bytes"],
            permguard_stream::window::MAX_BYTES
        );
    }

    /// WP-6.3b: a pair naming no run the consumer holds and no legacy stream is `404`, never an
    /// empty manifest.
    #[tokio::test]
    async fn the_signers_of_a_run_nobody_holds_are_not_found() {
        let router = routes(signing()).into_router();
        let (status, body) = get(
            &router,
            &format!(
                "/decisions/v1/streams/{}/{}/signers",
                permguard_core::encoding::hex(&[0xa1; 16]),
                permguard_core::encoding::hex(&[0x09; 16])
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], permguard_core::codes::stream::STREAM_UNKNOWN);
    }

    /// `GetConfiguration` answers the document the well-known route answers, as JSON text.
    #[tokio::test]
    async fn get_configuration_answers_the_well_known_document_over_grpc() {
        use crate::v1::decision_log_server::DecisionLog as _;

        let facade = facade();
        let router = routes(facade.clone()).into_router();
        let (status, body) = get(&router, super::super::configuration::CONFIGURATION_PATH).await;
        assert_eq!(status, StatusCode::OK);
        let answered = crate::served::Served(facade.clone())
            .get_configuration(tonic::Request::new(
                crate::v1::GetDecisionConfigurationRequest {},
            ))
            .await
            .expect("answered")
            .into_inner();
        let over_grpc: serde_json::Value =
            serde_json::from_str(&answered.document_json).expect("JSON");
        assert_eq!(over_grpc, body);
    }

    /// WP-6.3b: `GetSigners` answers the same manifest of a Host run.
    #[tokio::test]
    async fn get_signers_answers_a_host_run_over_grpc() {
        use crate::v1::decision_log_server::DecisionLog as _;

        let answered = crate::served::Served(signing())
            .get_signers(tonic::Request::new(crate::v1::GetDecisionSignersRequest {
                pdp: permguard_core::encoding::hex(&[0xa1; 16]),
                instance: permguard_core::encoding::hex(&[0x01; 16]),
                from_seq: 0,
                until_seq: 0,
                tenant: String::new(),
            }))
            .await
            .expect("answered")
            .into_inner();
        assert_eq!(answered.acked, 7);
        assert_eq!(
            answered
                .spans
                .iter()
                .map(|span| span.kid.as_str())
                .collect::<Vec<_>>(),
            ["k1", "k2"]
        );
    }

    fn facade() -> DecisionFacade {
        DecisionFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: None,
            members: None,
            ceiling: None,
            cursor_key: crate::decisions::cursorkey::CursorKeys::from_root(
                ROOT,
                HostId::from_bytes([1; 16]),
                "decisions",
            )
            .expect("a cursor key"),
            disclosure: permguard_core::Disclosure::Full,
            metrics: permguard_core::Metrics::none(),
            host: None,
            catalog: None,
            base_url: String::new(),
            describer: permguard_core::stages::Describer::detached("control-plane"),
            authorization: std::sync::Arc::new(
                permguard_host::composition::Authorization::permissive(),
            ),
            arrivals: Arc::default(),
        }
    }

    /// The auditor every gate test reads as.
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

    /// Everybody granted `evidence.read` on `selector`, and nothing else.
    fn granted(selector: &str) -> Arc<permguard_host::composition::Authorization> {
        Arc::new(permguard_host::composition::Authorization::public_only(&[
            permguard_host::authz::PublicGrant::new(
                &[permguard_core::authz::operations::EVIDENCE_READ],
                permguard_core::authz::Selector::parse(selector).expect("a selector"),
            ),
        ]))
    }

    /// The routes of `facade` as `actor` reads them.
    fn as_actor(facade: DecisionFacade, actor: Arc<permguard_core::authz::Actor>) -> Router {
        routes(facade).into_router().layer(axum::Extension(actor))
    }

    /// WP-6.3c, owner decision of 2026-10-20: a tenant read takes `evidence.read` on its ledger in
    /// this plane's tree and on nothing else; a caller no boundary decided is `401`.
    #[tokio::test]
    async fn a_tenant_read_takes_evidence_read_on_its_ledger_and_nothing_else() {
        let held = DecisionFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            authorization: granted(
                "plane/control/tenant/platform/profile/native/zone/acme/ledger/main",
            ),
            ..facade()
        };
        let router = as_actor(held.clone(), auditor());
        let (status, body) = get(&router, "/decisions/v1/zones/acme/ledgers/main/records").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = get(&router, "/decisions/v1/zones/acme/ledgers/audit/records").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body.get("class").is_none(),
            "the closed denial body: {body}"
        );
        let (status, _) = get(
            &routes(held).into_router(),
            "/decisions/v1/zones/acme/ledgers/main/records",
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// WP-6.3c: a ledger nobody holds is refused as a foreign one, unless the caller's grants
    /// cover the whole plane, which learns it is `not_found`.
    #[tokio::test]
    async fn an_unknown_and_a_foreign_ledger_are_refused_alike() {
        use permguard_control_plane::catalog::Catalog as _;
        use permguard_core::catalog::Selector;

        let root = std::env::temp_dir().join(format!(
            "permguard-decisions-gate-catalog-{}",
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
        let on = |selector: &str| {
            as_actor(
                DecisionFacade {
                    pool: permguard_host::blocking::for_tests(
                        permguard_host::blocking::Store::ControlPlane,
                    ),
                    fences: None,
                    authorization: granted(selector),
                    catalog: Some(Arc::clone(&catalog)),
                    ..facade()
                },
                auditor(),
            )
        };
        let ledger = on(&format!(
            "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
            zone.id, main.id
        ));
        let (status, _) = get(&ledger, "/decisions/v1/zones/acme/ledgers/main/records").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "granted by its ids, asked by its names"
        );
        let foreign = get(&ledger, "/decisions/v1/zones/acme/ledgers/audit/records").await;
        let unknown = get(&ledger, "/decisions/v1/zones/acme/ledgers/nowhere/records").await;
        assert_eq!(foreign.0, StatusCode::FORBIDDEN);
        assert_eq!(unknown, foreign, "indistinguishable");
        let plane = on("plane/control/*");
        let (status, body) = get(&plane, "/decisions/v1/zones/acme/ledgers/nowhere/records").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], permguard_core::codes::stream::SCOPE_UNKNOWN);

        // CL CLI (`--tenant` beside `--zone`): `?tenant=` names the zone's tenant, `platform`
        // when left out; under another tenant the zone is one nothing holds, by name or by ids,
        // and a ledger grant of `platform` reaches nothing of that tenant.
        let (status, _) = get(
            &ledger,
            "/decisions/v1/zones/acme/ledgers/main/records?tenant=platform",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let theirs = "2000000000000077";
        for path in [
            format!("/decisions/v1/zones/acme/ledgers/main/records?tenant={theirs}"),
            format!(
                "/decisions/v1/zones/{}/ledgers/{}/records?tenant={theirs}",
                zone.id, main.id
            ),
        ] {
            let (status, body) = get(&plane, &path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {body}");
            assert_eq!(body["code"], permguard_core::codes::stream::SCOPE_UNKNOWN);
            let (status, _) = get(&ledger, &path).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        }
        let (status, body) = get(
            &plane,
            "/decisions/v1/zones/acme/ledgers/main/records?tenant=Application",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body["code"],
            permguard_core::codes::common::INVALID_ARGUMENT
        );
    }

    /// WP-6.3c: a stream read takes the grant of the ledger of the Host run it names; a pair
    /// naming no run the consumer holds, and so no ledger, a grant covering the whole plane.
    #[tokio::test]
    async fn a_decision_stream_read_takes_the_runs_ledger_or_the_whole_plane() {
        let host_run = format!(
            "/decisions/v1/streams/{}/{}/records",
            permguard_core::encoding::hex(&[0xa1; 16]),
            permguard_core::encoding::hex(&[0x01; 16])
        );
        let unheld = "/decisions/v1/streams/plane-a/i-1/records";
        let ledger = as_actor(
            DecisionFacade {
                pool: permguard_host::blocking::for_tests(
                    permguard_host::blocking::Store::ControlPlane,
                ),
                authorization: granted(
                    "plane/control/tenant/platform/profile/native/zone/acme/ledger/main",
                ),
                ..signing()
            },
            auditor(),
        );
        assert_eq!(get(&ledger, &host_run).await.0, StatusCode::OK);
        assert_eq!(get(&ledger, unheld).await.0, StatusCode::FORBIDDEN);
        let other = as_actor(
            DecisionFacade {
                pool: permguard_host::blocking::for_tests(
                    permguard_host::blocking::Store::ControlPlane,
                ),
                authorization: granted(
                    "plane/control/tenant/platform/profile/native/zone/acme/ledger/audit",
                ),
                ..signing()
            },
            auditor(),
        );
        assert_eq!(get(&other, &host_run).await.0, StatusCode::FORBIDDEN);
        let plane = as_actor(
            DecisionFacade {
                pool: permguard_host::blocking::for_tests(
                    permguard_host::blocking::Store::ControlPlane,
                ),
                authorization: granted("plane/control/*"),
                ..signing()
            },
            auditor(),
        );
        // Admitted, and told the run it names is not held.
        let (status, body) = get(&plane, unheld).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], permguard_core::codes::stream::STREAM_UNKNOWN);
    }

    /// WP-6.3c, after the review: a caller granted nothing under the plane is refused before the
    /// catalog is consulted at all, and the refusal is counted.
    #[tokio::test]
    async fn nothing_granted_under_the_plane_is_refused_before_any_lookup() {
        use permguard_core::Recorder as _;

        let registry = Arc::new(permguard_std::metrics::Registry::new());
        let held = DecisionFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: None,
            authorization: granted("plane/data/*"),
            catalog: Some(Arc::new(crate::testing::Untouchable)),
            metrics: permguard_core::Metrics::new(
                Arc::clone(&registry) as Arc<dyn permguard_core::Recorder>
            ),
            ..facade()
        };
        let path = "/decisions/v1/zones/acme/ledgers/main/records";
        let (status, _) = get(&routes(held.clone()).into_router(), path).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "nobody");
        let (status, _) = get(&as_actor(held, auditor()), path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "nothing granted here");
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
        assert_eq!(denied, 2.0);
    }

    /// WP-6.3c: the signers and the discovery document are not evidence reads, and answer a
    /// caller with no grant at all.
    #[tokio::test]
    async fn the_signers_and_the_documents_stay_open() {
        let router = routes(DecisionFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            authorization: Arc::new(permguard_host::composition::Authorization::closed()),
            ..signing()
        })
        .into_router();
        let (status, body) = get(
            &router,
            &format!(
                "/decisions/v1/streams/{}/{}/signers",
                permguard_core::encoding::hex(&[0xa1; 16]),
                permguard_core::encoding::hex(&[0x01; 16])
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _) = get(&router, super::super::configuration::CONFIGURATION_PATH).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = get(&router, "/decisions/v1/zones/acme/ledgers/main/records").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "the records are");
    }

    /// WP-6.3c: `Read` over gRPC is gated as the REST reads: `PERMISSION_DENIED` without the
    /// grant, `UNAUTHENTICATED` for a caller no boundary decided.
    #[tokio::test]
    async fn the_grpc_reads_are_gated_as_the_rest_reads() {
        use crate::v1::decision_log_server::DecisionLog;

        let held = DecisionFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            authorization: granted(
                "plane/control/tenant/platform/profile/native/zone/acme/ledger/main",
            ),
            ..facade()
        };
        let ask = |ledger: &str, actor: Option<Arc<permguard_core::authz::Actor>>| {
            let mut request = tonic::Request::new(crate::v1::ReadRequest {
                zone: "acme".to_owned(),
                ledger: ledger.to_owned(),
                ..Default::default()
            });
            if let Some(actor) = actor {
                request.extensions_mut().insert(actor);
            }
            request
        };
        assert!(
            DecisionLog::read(
                &crate::served::Served(held.clone()),
                ask("main", Some(auditor()))
            )
            .await
            .is_ok()
        );
        let refused = DecisionLog::read(
            &crate::served::Served(held.clone()),
            ask("audit", Some(auditor())),
        )
        .await
        .expect_err("another ledger");
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
        let refused = DecisionLog::read(&crate::served::Served(held.clone()), ask("main", None))
            .await
            .expect_err("nobody");
        assert_eq!(refused.code(), tonic::Code::Unauthenticated);
    }

    /// `router` as the authentication boundary leaves an anonymous caller (WP-6.3c): what the
    /// test facades' public grants admit.
    fn anonymous(router: Router) -> Router {
        router.layer(axum::Extension(Arc::new(
            permguard_core::authz::Actor::Anonymous,
        )))
    }

    async fn get(router: &Router, uri: &str) -> (StatusCode, serde_json::Value) {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .body(axum::body::Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("the body reads")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// BUG-0139: `evidence-decisions.json` says what the reads answer. Every status the router
    /// answers to the documented parameter values, and to an unknown scope, is one the contract
    /// lists for that route; `proof` is `true` or `false` only, `limit` and `limit_records`
    /// together are refused, and an unknown stream or ledger is `404`, as the contract now says.
    #[tokio::test]
    async fn the_reads_answer_only_what_the_contract_documents() {
        let contract: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../contracts/openapi/evidence-decisions.json"),
            )
            .expect("the contract reads"),
        )
        .expect("the contract parses");
        let documented = |route: &str| -> Vec<String> {
            contract["paths"][route]["get"]["responses"]
                .as_object()
                .map(|responses| responses.keys().cloned().collect())
                .unwrap_or_default()
        };
        let router = anonymous(routes(facade()).into_router());
        let tenant = "/decisions/v1/zones/{zone}/ledgers/{ledger}/records";
        let stream = "/decisions/v1/streams/{pdp}/{instance}/records";
        for (route, path) in [
            (tenant, "/decisions/v1/zones/acme/ledgers/main/records"),
            (stream, "/decisions/v1/streams/pdp-a/run-1/records"),
        ] {
            let listed = documented(route);
            assert!(
                ["200", "400", "404", "410", "503"]
                    .iter()
                    .all(|status| listed.iter().any(|held| held == status)),
                "{route}: {listed:?}"
            );
            for (query, expected) in [
                ("proof=true", None),
                ("proof=false", None),
                ("proof=1", Some(StatusCode::BAD_REQUEST)),
                ("proof=yes", Some(StatusCode::BAD_REQUEST)),
                ("limit=3", None),
                ("limit_records=5", None),
                ("limit=3&limit_records=5", Some(StatusCode::BAD_REQUEST)),
            ] {
                let (status, body) = get(&router, &format!("{path}?{query}")).await;
                if let Some(expected) = expected {
                    assert_eq!(status, expected, "{route}?{query}: {body}");
                }
                assert!(
                    listed.iter().any(|held| held == status.as_str()),
                    "{route}?{query} answered {status}, which the contract does not list: {body}"
                );
            }
        }
        let (status, body) = get(&router, "/decisions/v1/zones/nope/ledgers/none/records").await;
        assert!(
            documented(tenant)
                .iter()
                .any(|held| held == status.as_str()),
            "an unknown ledger answered {status}: {body}"
        );
        let proof = contract["paths"][tenant]["get"]["parameters"]
            .as_array()
            .and_then(|parameters| {
                parameters
                    .iter()
                    .find(|parameter| parameter["name"] == "proof")
            })
            .and_then(|parameter| parameter["description"].as_str())
            .unwrap_or_default()
            .to_owned();
        assert!(
            !proof.contains("`1`") && !proof.contains("`yes`"),
            "{proof}"
        );
    }

    /// WP-5.5: a read refuses a parameter it does not name, one given twice, a number or a flag
    /// that does not parse and an `until` it did not issue, as validation; a cursor of another
    /// API, resource or filter set is `forged`; a malformed one `offset_invalid`.
    #[tokio::test]
    async fn a_read_takes_only_its_parameters_and_only_its_own_cursors() {
        let facade = facade();
        let keys = facade.cursor_key.clone();
        let router = anonymous(routes(facade).into_router());
        let path = "/decisions/v1/zones/acme/ledgers/main/records";
        for query in [
            "color=red",
            "from=a&from=b",
            "limit=1&limit_records=2",
            "limit=many",
            "limit_bytes=-1",
            "proof=yes",
            "until=nothing",
            "proof",
        ] {
            let (status, body) = get(&router, &format!("{path}?{query}")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
            assert_eq!(body["code"], "invalid_argument", "{query}: {body}");
        }
        let (status, body) = get(&router, &format!("{path}?pdp=a")).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "a stream's name on a tenant read: {body}"
        );
        assert_eq!(body["code"], "invalid_argument", "{body}");

        // A cursor this server issued for another read.
        let key = keys.for_resource("tenant:acme/main").expect("a key");
        let foreign = permguard_stream::Cursor::beginning("events", "tenant:acme/main", "f", None)
            .seal_v2(&key, keys.now(), keys.lifetime())
            .expect("sealed");
        let (status, body) = get(&router, &format!("{path}?from={foreign}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "forged", "{body}");
        let (status, body) = get(&router, &format!("{path}?from=v2.abc")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "offset_invalid", "{body}");

        // BUG-0490: a bound this server sealed for another read is `forged`, never a tail.
        let bound = permguard_stream::cursor::seal_watermark(
            &permguard_stream::Frontier::of("host:a:1", 4),
            &key,
            "events",
            "tenant:acme/main",
            "f",
        )
        .expect("sealed");
        let (status, body) = get(&router, &format!("{path}?until={bound}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["code"], "forged", "{body}");
    }
}
