// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Client for the stateful PDP interface, over either transport.

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

use permguard_language_core::temporal::{
    HistoryScope, Outcome, PartitionEvaluation, Reason, SubmitRequest, SubmitResponse, Watermark,
};
use serde_json::Value;

#[cfg(feature = "grpc")]
use crate::pdp_v1 as proto;
use permguard_peer_client::endpoint::Endpoint;
use permguard_peer_client::failure::Failure;
#[cfg(feature = "http")]
use permguard_peer_client::http::Client;
use permguard_peer_client::tls::TlsOptions;

#[cfg(feature = "http")]
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub trait TemporalPdp {
    fn submit(&self, payload: &Value) -> Result<Value, Failure>;
    fn configuration(&self) -> Result<Value, Failure>;
}

pub fn client(
    url: &str,
    tls: &TlsOptions,
    narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
) -> Result<Box<dyn TemporalPdp>, String> {
    if permguard_peer_client::transport::is_grpc(url) {
        #[cfg(feature = "grpc")]
        return Ok(Box::new(GrpcTemporal::connect(url, tls, narrator)?));
        #[cfg(not(feature = "grpc"))]
        return Err(permguard_peer_client::transport::no_grpc(url));
    }
    #[cfg(feature = "http")]
    {
        let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;

        Ok(Box::new(HttpTemporal::new(
            endpoint,
            tls.clone(),
            narrator,
        )?))
    }
    #[cfg(not(feature = "http"))]
    return Err(permguard_peer_client::transport::no_http(url));
}

#[cfg(feature = "http")]
struct HttpTemporal {
    endpoint: Endpoint,
    client: Client,
}

#[cfg(feature = "http")]
impl HttpTemporal {
    fn new(
        endpoint: Endpoint,
        tls: TlsOptions,
        narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
    ) -> Result<Self, String> {
        let client = Client::new(TIMEOUT, tls, endpoint.is_tls())
            .map_err(|error| error.to_string())?
            .with_narrator(narrator);

        Ok(Self { endpoint, client })
    }

    fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value, Failure> {
        let response = self
            .client
            .request(&self.endpoint, method, path, body)
            .map_err(|error| error.failure())?;
        let parsed: Value = serde_json::from_str(&response.body).map_err(|error| Failure {
            class: "internal".to_owned(),
            reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
            detail: format!("the answer to {method} {path} was unreadable: {error}"),
            usage: false,
        })?;
        if (200..300).contains(&response.status) {
            return Ok(parsed);
        }

        Err(http_refusal(&parsed, response.status))
    }
}

#[cfg(feature = "http")]
impl TemporalPdp for HttpTemporal {
    fn submit(&self, payload: &Value) -> Result<Value, Failure> {
        // Read the same top-level contract before either transport. HTTP still sends the caller's
        // bytes unchanged; this check prevents the gRPC branch from becoming the stricter client.
        serde_json::from_value::<SubmitRequest>(payload.clone()).map_err(|error| Failure {
            class: "validation".to_owned(),
            reason: permguard_core::codes::notp::PAYLOAD_MALFORMED.to_owned(),
            detail: error.to_string(),
            usage: true,
        })?;
        let answer = self.call(
            "POST",
            permguard_language_core::temporal::SUBMISSION_PATH,
            Some(&payload.to_string()),
        )?;

        validated(answer)
    }

    fn configuration(&self) -> Result<Value, Failure> {
        self.call(
            "GET",
            permguard_language_core::temporal::CONFIGURATION_PATH,
            None,
        )
    }
}

#[cfg(feature = "grpc")]
struct GrpcTemporal(permguard_peer_client::grpc::GrpcChannel);

#[cfg(feature = "grpc")]
impl GrpcTemporal {
    fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
    ) -> Result<Self, String> {
        Ok(Self(permguard_peer_client::grpc::GrpcChannel::connect(
            url, tls, narrator,
        )?))
    }

    fn client(
        &self,
    ) -> proto::temporal_policy_decision_point_client::TemporalPolicyDecisionPointClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        proto::temporal_policy_decision_point_client::TemporalPolicyDecisionPointClient::new(
            self.0.channel(),
        )
    }
}

#[cfg(feature = "grpc")]
impl TemporalPdp for GrpcTemporal {
    fn submit(&self, payload: &Value) -> Result<Value, Failure> {
        let request: SubmitRequest =
            serde_json::from_value(payload.clone()).map_err(|error| Failure {
                class: "validation".to_owned(),
                reason: permguard_core::codes::notp::PAYLOAD_MALFORMED.to_owned(),
                detail: error.to_string(),
                usage: true,
            })?;
        let wire = to_proto(request)?;
        let mut client = self.client();
        let answer = self
            .0
            .run("SubmitEvent", client.submit_event(wire))
            .map_err(grpc_refusal)?;

        validated(from_proto(answer)?)
    }

    fn configuration(&self) -> Result<Value, Failure> {
        let mut client = self.client();
        let answer = self
            .0
            .run(
                "GetTemporalConfiguration",
                client.get_temporal_configuration(proto::GetTemporalConfigurationRequest {}),
            )
            .map_err(grpc_refusal)?;
        let endpoints = answer.endpoints.unwrap_or_default();
        let scope = answer.store_scope.unwrap_or_default();

        let mut document = serde_json::json!({
            "interface": answer.r#interface,
            "pdp": answer.pdp,
            "endpoints": {"submission": endpoints.submission},
            "event_types": answer.event_types,
            "capabilities": answer.capabilities,
            "store_scope": {
                "in": scope.r#in,
                "zone": scope.zone,
                "ledger": scope.ledger,
                "profile": scope.profile,
            },
        });
        crate::grpc::values::header_json(
            &mut document,
            answer.version,
            answer.component,
            answer.state,
            answer.stage,
            answer.sunset,
            answer.limits,
        );
        Ok(document)
    }
}

#[cfg(feature = "grpc")]
fn to_proto(request: SubmitRequest) -> Result<proto::SubmitEventRequest, Failure> {
    let malformed = |detail: String| Failure {
        class: "validation".to_owned(),
        reason: permguard_core::codes::notp::PAYLOAD_MALFORMED.to_owned(),
        detail,
        usage: true,
    };
    let store = request.store.map(|store| proto::EventStore {
        tenant: store.tenant.unwrap_or_default(),
        zone: store.zone.unwrap_or_default(),
        ledger: store.ledger.unwrap_or_default(),
        profile: store.profile.unwrap_or_default(),
    });
    let event = match request.event {
        Some(event) => {
            let data = match event.data {
                Some(Value::Object(map)) => {
                    crate::grpc::values::structure(Some(&map)).map_err(malformed)?
                }
                Some(_) => {
                    return Err(malformed(
                        "event.data must be an object on both transports".to_owned(),
                    ));
                }
                None => None,
            };
            Some(proto::TypedEvent {
                r#type: event.kind.unwrap_or_default(),
                data,
            })
        }
        None => None,
    };

    Ok(proto::SubmitEventRequest { store, event })
}

/// The answer contract both transports hold a plane to.
///
/// # Why this is shared rather than per transport
///
/// gRPC gets a shape for free: the generated types will not decode an answer that is missing its
/// outcome or its watermark, so the gRPC client refused malformed answers by accident of its
/// encoding. HTTP had no such accident — any JSON body under a 2xx was returned to the caller —
/// so the same plane behaving badly was caught on one transport and passed through on the other.
/// A client that is stricter on one wire is a client whose tests prove nothing about the other.
///
/// The cross-field rules are the part neither encoding could express. `decided` without a decision
/// is an answer that claims to have decided and does not say what; `accepted` *with* one is an
/// answer inventing a verdict for a submission that only recorded. Both are refused here rather
/// than handed on, because a caller that acts on them acts on an authorization answer nobody gave.
pub(crate) fn validated(answer: Value) -> Result<Value, Failure> {
    let refused = |detail: String| Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::ANSWER_MALFORMED.to_owned(),
        detail,
        usage: false,
    };
    // Types and required members, from the one definition of the contract.
    let held: SubmitResponse = serde_json::from_value(answer.clone()).map_err(|error| {
        refused(format!(
            "the temporal answer does not hold its shape: {error}"
        ))
    })?;

    if held.watermark.instance.is_empty() {
        return Err(refused(
            "the temporal answer carries a watermark with no instance".to_owned(),
        ));
    }
    if held.history.mode.is_empty() {
        return Err(refused(
            "the temporal answer carries a history scope with no mode".to_owned(),
        ));
    }
    match held.outcome {
        Outcome::Decided => {
            if held.decision.is_none() {
                return Err(refused(
                    "the temporal answer says it decided and states no decision".to_owned(),
                ));
            }
            if held.decision_id.as_ref().is_none_or(|id| id.is_empty()) {
                return Err(refused(
                    "the temporal answer says it decided and names no decision id: an audit \
                     record nobody can be pointed at is not a decision"
                        .to_owned(),
                ));
            }
        }
        Outcome::Accepted => {
            if held.decision.is_some() || held.decision_id.is_some() {
                return Err(refused(
                    "the temporal answer only recorded the occurrence and still carries a \
                     decision: an accepted submission has no verdict to state"
                        .to_owned(),
                ));
            }
        }
        // Indeterminate: recorded, so it names its decision id, and it states no verdict — a
        // `decision` beside it would be the fabricated deny the outcome exists to rule out.
        Outcome::Indeterminate => {
            if held.decision.is_some() {
                return Err(refused(
                    "the temporal answer says the result is indeterminate and still states a \
                     decision"
                        .to_owned(),
                ));
            }
            if held.decision_id.as_ref().is_none_or(|id| id.is_empty()) {
                return Err(refused(
                    "the temporal answer says the result is indeterminate and names no decision \
                     id: an audit record nobody can be pointed at is not a result"
                        .to_owned(),
                ));
            }
        }
    }

    Ok(answer)
}

#[cfg(feature = "grpc")]
fn from_proto(answer: proto::SubmitEventResponse) -> Result<Value, Failure> {
    let internal = |detail: String| Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail,
        usage: false,
    };
    let outcome = match proto::SubmitOutcome::try_from(answer.outcome).ok() {
        Some(proto::SubmitOutcome::Decided) => Outcome::Decided,
        Some(proto::SubmitOutcome::Accepted) => Outcome::Accepted,
        Some(proto::SubmitOutcome::Indeterminate) => Outcome::Indeterminate,
        _ => {
            return Err(internal(
                "the temporal answer carries no outcome".to_owned(),
            ));
        }
    };
    let watermark = answer
        .watermark
        .ok_or_else(|| internal("the temporal answer carries no watermark".to_owned()))?;
    let history = answer
        .history
        .ok_or_else(|| internal("the temporal answer carries no history scope".to_owned()))?;
    let response = SubmitResponse {
        outcome,
        event_id: answer.event_id,
        watermark: Watermark {
            instance: watermark.instance,
            sequence: watermark.sequence,
            history: (!watermark.history.is_empty()).then_some(watermark.history),
        },
        decision: answer.decision,
        decision_id: (!answer.decision_id.is_empty()).then_some(answer.decision_id),
        policies: answer.policies,
        evaluations: answer
            .evaluations
            .into_iter()
            .map(|evaluation| PartitionEvaluation {
                partition: evaluation.partition,
                decision: evaluation.decision,
                policies: evaluation.policies,
                reason: evaluation.reason.map(|reason| Reason {
                    code: reason.code,
                    message: reason.message,
                }),
            })
            .collect(),
        reason: answer.reason.map(|reason| Reason {
            code: reason.code,
            message: reason.message,
        }),
        history: HistoryScope {
            mode: history.mode,
            watermark: (!history.watermark.is_empty()).then_some(history.watermark),
            staleness_seconds: history.staleness_seconds,
            gaps: history.gaps,
            frontier: history
                .frontier
                .into_iter()
                .map(|run| permguard_core::frontier::FrontierRun {
                    origin: run.origin,
                    run: run.run,
                    covered_through: run.covered_through,
                    low_watermark: run.low_watermark,
                    gaps: run
                        .gaps
                        .into_iter()
                        .map(|gap| permguard_core::frontier::FrontierGap {
                            from: gap.from,
                            through: gap.through,
                        })
                        .collect(),
                })
                .collect(),
            origin_set_revision: history.origin_set_revision,
            max_staleness_seconds: history.max_staleness_seconds,
            degraded: history.degraded,
            // proto3 cannot tell an absent string from an empty one; an older plane sent none.
            time: if history.time.is_empty() {
                permguard_core::frontier::TIME_OCCURRED_AT.to_owned()
            } else {
                history.time
            },
            quarantined: history.quarantined,
        },
    };
    if matches!(response.outcome, Outcome::Decided) != response.decision.is_some() {
        return Err(internal(
            "the temporal outcome and decision presence disagree".to_owned(),
        ));
    }

    serde_json::to_value(response).map_err(|error| internal(error.to_string()))
}

#[cfg(feature = "http")]
fn http_refusal(parsed: &Value, status: u16) -> Failure {
    let field = |name: &str| {
        parsed
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Failure {
        class: match field("class").as_str() {
            "" => "unavailable".to_owned(),
            held => held.to_owned(),
        },
        reason: match field("code").as_str() {
            "" => permguard_core::codes::client::HTTP_STATUS.to_owned(),
            held => held.to_owned(),
        },
        detail: match field("message") {
            held if held.is_empty() => format!("the endpoint refused status {status}"),
            // No Permguard refusal: the status is the only fact, and `http_status` promises it.
            held if field("code").is_empty() => format!("status {status}: {held}"),
            held => held,
        },
        usage: (400..500).contains(&status),
    }
}

#[cfg(feature = "grpc")]
fn grpc_refusal(status: tonic::Status) -> Failure {
    let metadata = |key: &str| {
        status
            .metadata()
            .get(key)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned)
    };
    let (class, reason, usage) = match status.code() {
        tonic::Code::InvalidArgument => (
            "validation",
            permguard_core::codes::common::INVALID_ARGUMENT,
            true,
        ),
        tonic::Code::NotFound => ("not_found", "not_found", true),
        tonic::Code::AlreadyExists | tonic::Code::Aborted | tonic::Code::FailedPrecondition => {
            ("conflict", "conflict", true)
        }
        tonic::Code::Unavailable | tonic::Code::ResourceExhausted => {
            ("unavailable", "unavailable", false)
        }
        _ => ("internal", "internal", false),
    };

    Failure {
        class: metadata(permguard_peer_client::grpc::GRPC_ERROR_CLASS)
            .unwrap_or_else(|| class.to_owned()),
        reason: metadata(permguard_peer_client::grpc::GRPC_ERROR_CODE)
            .unwrap_or_else(|| reason.to_owned()),
        detail: status.message().to_owned(),
        usage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer that is no Permguard refusal is the one code `http_status`, and its message
    /// always carries the status, even when a proxy sent a bare `{message}`.
    #[test]
    fn an_answer_without_a_permguard_code_is_http_status_with_the_status() {
        for body in [Value::Null, serde_json::json!({ "message": "Bad gateway" })] {
            let failure = http_refusal(&body, 502);
            assert_eq!(failure.reason, permguard_core::codes::client::HTTP_STATUS);
            assert!(failure.detail.contains("502"), "{}", failure.detail);
        }
    }

    fn accepted(staleness_seconds: Option<u64>) -> proto::SubmitEventResponse {
        proto::SubmitEventResponse {
            outcome: proto::SubmitOutcome::Accepted as i32,
            event_id: "event-1".to_owned(),
            watermark: Some(proto::EventWatermark {
                instance: "plane-1".to_owned(),
                sequence: 1,
                history: "history-1".to_owned(),
            }),
            decision: None,
            decision_id: String::new(),
            policies: Vec::new(),
            reason: None,
            history: Some(proto::DecisionHistory {
                mode: "shared-eventual".to_owned(),
                watermark: "import-1".to_owned(),
                staleness_seconds,
                gaps: 0,
                frontier: vec![proto::FrontierRun {
                    origin: "aa".to_owned(),
                    run: "bb".to_owned(),
                    covered_through: 7,
                    low_watermark: 2,
                    gaps: vec![proto::FrontierGap {
                        from: 4,
                        through: None,
                    }],
                }],
                origin_set_revision: Some("cc".to_owned()),
                max_staleness_seconds: Some(10),
                degraded: vec!["aa".to_owned()],
                time: String::new(),
                quarantined: 2,
            }),
            evaluations: Vec::new(),
        }
    }

    #[test]
    fn grpc_preserves_a_zero_staleness_value() {
        let answer = from_proto(accepted(Some(0))).expect("the answer converts");

        assert_eq!(answer["history"]["staleness_seconds"], 0);
    }

    /// The proto's `SUBMIT_OUTCOME_INDETERMINATE` reads as `indeterminate`, with no verdict.
    #[test]
    fn grpc_reads_an_indeterminate_outcome_without_a_verdict() {
        let mut held = accepted(None);
        held.outcome = proto::SubmitOutcome::Indeterminate as i32;
        held.decision_id = "d-1".to_owned();
        let answer = from_proto(held).expect("the answer converts");

        assert_eq!(answer["outcome"], "indeterminate");
        assert!(answer.get("decision").is_none(), "{answer}");
        assert_eq!(answer["decision_id"], "d-1");
    }

    /// WP-6.4a: what a shared decision cites crosses gRPC whole; an older plane that sent no time
    /// reads as `occurred_at`, the only time a temporal runtime ranges over.
    #[test]
    fn grpc_carries_the_frontier_and_what_a_decision_cites() {
        let answer = from_proto(accepted(Some(3))).expect("the answer converts");
        let history = &answer["history"];

        assert_eq!(
            history["frontier"],
            serde_json::json!([{"origin": "aa", "run": "bb", "covered_through": 7, "low_watermark": 2, "gaps": [{"from": 4}]}])
        );
        assert_eq!(history["origin_set_revision"], "cc");
        assert_eq!(history["max_staleness_seconds"], 10);
        assert_eq!(history["degraded"], serde_json::json!(["aa"]));
        assert_eq!(history["time"], "occurred_at");
        assert_eq!(history["quarantined"], 2);
    }

    #[test]
    fn grpc_preserves_an_absent_staleness_value() {
        let answer = from_proto(accepted(None)).expect("the answer converts");

        assert!(answer["history"].get("staleness_seconds").is_none());
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod contract_tests {
    use super::*;
    use serde_json::json;

    fn answer(outcome: &str, extra: Value) -> Value {
        let mut held = json!({
            "outcome": outcome,
            "event_id": "e-1",
            "watermark": {"instance": "i-1", "sequence": 1},
            "history": {"mode": "local", "staleness_seconds": 0, "gaps": 0},
            "policies": [],
            "evaluations": []
        });
        if let (Some(held), Some(extra)) = (held.as_object_mut(), extra.as_object()) {
            for (key, value) in extra {
                held.insert(key.clone(), value.clone());
            }
        }

        held
    }

    /// One table, and both transports answer to it.
    ///
    /// The rules are stated once because they are one contract: a plane does not become allowed to
    /// answer differently by being reached over a different wire. gRPC used to enforce the
    /// required members by accident of its encoding and HTTP enforced nothing, so the same bad
    /// answer was a refusal on one transport and a value on the other.
    #[test]
    fn the_same_answers_are_refused_whichever_transport_carried_them() {
        let decided = json!({"decision": true, "decision_id": "d-1"});
        let cases: Vec<(&str, Value, Option<&str>)> = vec![
            (
                "a decided answer that states its decision",
                answer("decided", decided.clone()),
                None,
            ),
            (
                "an accepted answer with no verdict",
                answer("accepted", json!({})),
                None,
            ),
            (
                "decided with no decision",
                answer("decided", json!({"decision_id": "d-1"})),
                Some("states no decision"),
            ),
            (
                "decided with no decision id",
                answer("decided", json!({"decision": true})),
                Some("names no decision id"),
            ),
            (
                "decided with an empty decision id",
                answer("decided", json!({"decision": true, "decision_id": ""})),
                Some("names no decision id"),
            ),
            (
                "accepted while carrying a decision",
                answer("accepted", json!({"decision": true})),
                Some("has no verdict to state"),
            ),
            (
                "an indeterminate answer that names its decision id and states no verdict",
                answer(
                    "indeterminate",
                    json!({"decision_id": "d-1", "reason": {"code": "evaluation_indeterminate", "message": "m"}}),
                ),
                None,
            ),
            (
                "indeterminate while stating a decision",
                answer(
                    "indeterminate",
                    json!({"decision": false, "decision_id": "d-1"}),
                ),
                Some("still states a decision"),
            ),
            (
                "indeterminate with no decision id",
                answer("indeterminate", json!({})),
                Some("names no decision id"),
            ),
            (
                "a watermark with no instance",
                answer(
                    "accepted",
                    json!({"watermark": {"instance": "", "sequence": 1}}),
                ),
                Some("no instance"),
            ),
            (
                "a history scope with no mode",
                answer(
                    "accepted",
                    json!({"history": {"mode": "", "staleness_seconds": 0, "gaps": 0}}),
                ),
                Some("no mode"),
            ),
            (
                "an outcome nothing defines",
                answer("pondered", json!({})),
                Some("does not hold its shape"),
            ),
            (
                "a sequence that is not a number",
                answer(
                    "accepted",
                    json!({"watermark": {"instance": "i-1", "sequence": "one"}}),
                ),
                Some("does not hold its shape"),
            ),
        ];

        for (what, body, expected) in cases {
            match (validated(body), expected) {
                (Ok(_), None) => {}
                (Err(failure), Some(fragment)) => assert!(
                    failure.detail.contains(fragment),
                    "{what}: refused for the wrong reason: {}",
                    failure.detail
                ),
                (Ok(_), Some(fragment)) => {
                    panic!("{what}: was accepted and must be refused ({fragment})")
                }
                (Err(failure), None) => panic!("{what}: was refused: {}", failure.detail),
            }
        }
    }
}
