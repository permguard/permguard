// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The decision endpoint over gRPC.

use super::GrpcChannel;
use super::values::{header_json, proto_value, structure};
use crate::pdp_v1 as pdp;
use permguard_peer_client::failure::Failure as CatalogFailure;
use permguard_peer_client::grpc::{AuthChannel, failure_of};
use permguard_peer_client::narrate::Narrator;
use permguard_peer_client::tls::TlsOptions;

/// The data plane's decision endpoint over gRPC.
///
/// It lives beside the channel because that is where the runtime, the TLS
/// material and the narration already are; what a payload *means* lives in
/// [`crate::pdp`], with the trait both transports implement. So this file
/// carries the RPCs and nothing about the contract.
pub struct GrpcPdp(GrpcChannel);

impl GrpcPdp {
    /// Connects to `grpc://host:port` or `grpcs://host:port`.
    pub fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn Narrator>,
    ) -> Result<Self, String> {
        Ok(Self(GrpcChannel::connect(url, tls, narrator)?))
    }

    fn client(&self) -> pdp::policy_decision_point_client::PolicyDecisionPointClient<AuthChannel> {
        pdp::policy_decision_point_client::PolicyDecisionPointClient::new(self.0.channel())
    }
}

impl crate::pdp::Pdp for GrpcPdp {
    fn evaluate(&self, payload: &serde_json::Value) -> Result<serde_json::Value, CatalogFailure> {
        let mut client = self.client();
        // Refused here rather than carried across as less than it says: a payload this transport
        // cannot represent is a bad request, and the caller hears the same thing HTTP tells them.
        // The code is the contract's own — `field_removed` for a field this contract retired,
        // `payload_malformed` for a body its types would not read — so a caller switching on it
        // hears the same word whichever transport carried the request. A field the generated
        // message has no tag for would otherwise be *dropped* here and the plane would answer a
        // request it never saw the whole of.
        let request = request_of(payload).map_err(|why| CatalogFailure {
            class: "validation".to_owned(),
            reason: why.code.to_owned(),
            detail: why.message,
            usage: true,
        })?;
        // The boxcarred RPC when the caller boxcarred, the single one otherwise — the same rule
        // the HTTP client applies to its two paths, and for the same reasons. The server answers
        // both with one handler today, so the verdict does not depend on this; what does is
        // everything *around* it: which RPC a capture shows, which method a metric counts, and
        // which method a future per-method authorization or rate limit is written against. A
        // client that always said `EvaluateMany` would make a single check indistinguishable from
        // a batch of one in every one of those.
        let boxcarred = payload
            .get("evaluations")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|evaluations| !evaluations.is_empty());
        let answer = if boxcarred {
            self.0
                .run("EvaluateMany", client.evaluate_many(request))
                .map_err(failure_of)?
        } else {
            self.0
                .run("Evaluate", client.evaluate(request))
                .map_err(failure_of)?
        };

        Ok(answer_of(answer))
    }

    /// What `permguard.api.pdp.native.v1` offers here, shaped exactly as the HTTP document — so a caller
    /// reading it cannot tell which transport fetched it.
    fn configuration(&self) -> Result<serde_json::Value, CatalogFailure> {
        let mut client = self.client();
        let answer = self
            .0
            .run(
                "GetConfiguration",
                client.get_configuration(pdp::GetConfigurationRequest {}),
            )
            .map_err(failure_of)?;
        let endpoints = answer.endpoints.unwrap_or_default();
        let scope = answer.store_scope.unwrap_or_default();

        let mut document = serde_json::json!({
            "interface": answer.r#interface,
            "pdp": answer.pdp,
            "endpoints": {
                "evaluation": endpoints.evaluation,
                "evaluations": endpoints.evaluations,
            },
            "capabilities": answer.capabilities,
            "store_scope": {
                "in": scope.r#in,
                "zone": scope.zone,
                "ledger": scope.ledger,
                "profile": scope.profile,
            },
        });
        header_json(
            &mut document,
            answer.version,
            answer.component,
            answer.state,
            answer.stage,
            answer.sunset,
            answer.limits,
        );
        // The closed `response_signing` object as the HTTP document writes it (WP-6.6b): the two
        // numbers only when signing is offered.
        if let (Some(object), Some(signing)) = (document.as_object_mut(), answer.response_signing) {
            let state = if signing.state == "optional" {
                serde_json::json!({
                    "state": signing.state,
                    "validity_seconds": signing.validity_seconds,
                    "clock_skew_seconds": signing.clock_skew_seconds,
                })
            } else {
                serde_json::json!({ "state": signing.state })
            };
            object.insert("response_signing".to_owned(), state);
        }
        Ok(document)
    }
}

/// The proto request a JSON payload means, **or a refusal**.
///
/// # One validation, not two
///
/// The payload is first read into `permguard_language_core::request::CheckRequest` — **the very type
/// the data plane deserializes an HTTP body into** — and only then mapped onto the generated
/// message. That ordering is the whole point. This function used to walk the JSON itself, and a
/// hand-written walk is partial by construction: it answered a payload it could not represent by
/// dropping the part it could not, and it drifted from the HTTP reading every time either side
/// gained a field. `context` that was not an object became no context; `evaluations: null` became
/// no evaluations; an unknown `evaluations_semantic` became the default. Each of those was a
/// request refused on one transport and quietly answered against less than it said on the other,
/// which is the contract differing by transport rather than the transport differing.
///
/// What remains here is the one thing serde cannot know: proto carries a single IEEE-754 double,
/// so an integer past 2^53 cannot cross and come back as itself.
fn request_of(
    payload: &serde_json::Value,
) -> Result<pdp::EvaluateRequest, permguard_language_core::Malformed> {
    let request: permguard_language_core::CheckRequest = serde_json::from_value(payload.clone())
        .map_err(|error| permguard_language_core::Malformed {
            code: permguard_core::codes::notp::PAYLOAD_MALFORMED,
            message: error.to_string(),
        })?;
    // Carried with its own code, not flattened into one. A caller that switches on `field_removed`
    // over HTTP switches on `field_removed` over gRPC: a structured refusal whose code depended on
    // the transport would be two contracts with one name.
    request.removed()?;

    // `to_proto` fails only on a number the transport cannot carry exactly: refused with the
    // code both servers answer for it (WP-7.5b, IFACE-06), so the client says what REST says.
    to_proto(&request).map_err(|message| permguard_language_core::Malformed {
        code: permguard_core::codes::notp::VALUE_UNREPRESENTABLE,
        message,
    })
}

/// The generated message a contract request means. Total, and fallible only on numbers.
fn to_proto(
    request: &permguard_language_core::CheckRequest,
) -> Result<pdp::EvaluateRequest, String> {
    Ok(pdp::EvaluateRequest {
        tenant: text(&request.tenant),
        zone: text(&request.zone),
        ledger: text(&request.ledger),
        // Sent as stated, even empty, for the plane to refuse naming the ledger's (BUG-0012).
        profile: request.profile.clone(),
        subject: entity_of(request.subject.as_ref())?,
        resource: entity_of(request.resource.as_ref())?,
        action: action_of(request.action.as_ref())?,
        context: structure(request.context.as_ref())?,
        principal: entity_of(request.principal.as_ref())?,
        partition_inputs: inputs_of(&request.partition_inputs)?,
        evaluations: request
            .evaluations
            .iter()
            .map(evaluation_of)
            .collect::<Result<Vec<pdp::Evaluation>, String>>()?,
        evaluations_semantic: semantic_of(request),
        request_id: text(&request.request_id),
        // Present when the request names one, empty included: refused as over REST (BUG-0209).
        request_nonce: request.request_nonce.clone(),
    })
}

/// An absent string is an empty one: proto3 has no other way to say it, and the contract's
/// "absent" and "empty" mean the same thing for a name nobody wrote.
fn text(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

fn entity_of(
    entity: Option<&permguard_language_core::request::EntityBody>,
) -> Result<Option<pdp::Entity>, String> {
    let Some(entity) = entity else {
        return Ok(None);
    };

    Ok(Some(pdp::Entity {
        r#type: text(&entity.kind),
        id: text(&entity.id),
        properties: structure(entity.properties.as_ref())?,
    }))
}

fn action_of(
    action: Option<&permguard_language_core::request::ActionBody>,
) -> Result<Option<pdp::Action>, String> {
    let Some(action) = action else {
        return Ok(None);
    };

    Ok(Some(pdp::Action {
        name: text(&action.name),
        properties: structure(action.properties.as_ref())?,
    }))
}

/// The partition inputs, by the name each is addressed to.
///
/// Carried whole, because a transport that dropped one would change which world a partition
/// decides against — the same request answered differently depending on how it travelled.
fn inputs_of(
    inputs: &std::collections::BTreeMap<String, permguard_language_core::PartitionInputBody>,
) -> Result<std::collections::HashMap<String, pdp::PartitionInput>, String> {
    inputs
        .iter()
        .map(|(name, held)| {
            Ok((
                name.clone(),
                pdp::PartitionInput {
                    r#type: text(&held.kind),
                    data: held.data.as_ref().map(proto_value).transpose()?,
                },
            ))
        })
        .collect()
}

fn evaluation_of(
    evaluation: &permguard_language_core::request::EvaluationBody,
) -> Result<pdp::Evaluation, String> {
    Ok(pdp::Evaluation {
        subject: entity_of(evaluation.subject.as_ref())?,
        resource: entity_of(evaluation.resource.as_ref())?,
        action: action_of(evaluation.action.as_ref())?,
        context: structure(evaluation.context.as_ref())?,
        // Wrapped, so that "states none" survives the trip. An evaluation carrying `{}` replaces
        // the request's defaults with nothing; one carrying no inputs at all inherits them. A
        // bare map cannot tell those apart, and the plane read `{}` as "inherit".
        partition_inputs: match &evaluation.partition_inputs {
            Some(inputs) => Some(pdp::PartitionInputs {
                inputs: inputs_of(inputs)?,
            }),
            None => None,
        },
        request_id: evaluation.request_id.clone(),
    })
}

fn semantic_of(request: &permguard_language_core::CheckRequest) -> i32 {
    match request
        .options
        .as_ref()
        .and_then(|options| options.evaluations_semantic)
    {
        Some(permguard_language_core::Semantic::DenyOnFirstDeny) => {
            pdp::EvaluationsSemantic::DenyOnFirstDeny as i32
        }
        Some(permguard_language_core::Semantic::PermitOnFirstPermit) => {
            pdp::EvaluationsSemantic::PermitOnFirstPermit as i32
        }
        Some(permguard_language_core::Semantic::ExecuteAll) => {
            pdp::EvaluationsSemantic::ExecuteAll as i32
        }
        // Absent, which the server reads as the default. An unknown spelling never reaches here:
        // the contract's own enum refused it while the payload was being read.
        None => pdp::EvaluationsSemantic::Unspecified as i32,
    }
}

/// The answer, back as the profile's JSON — so a caller cannot tell which
/// transport carried it, and `-o json` prints the server's decision rather
/// than this client's idea of it.
fn answer_of(answer: pdp::EvaluateResponse) -> serde_json::Value {
    use serde_json::{Map, Value};

    let mut object = Map::new();
    object.insert("decision".to_owned(), Value::Bool(answer.decision));
    if !answer.request_id.is_empty() {
        object.insert("request_id".to_owned(), Value::String(answer.request_id));
    }
    if let Some(context) = answer.context {
        object.insert("context".to_owned(), context_of(context));
    }
    if !answer.evaluations.is_empty() {
        object.insert(
            "evaluations".to_owned(),
            Value::Array(
                answer
                    .evaluations
                    .into_iter()
                    .map(|decision| {
                        let mut entry = Map::new();
                        entry.insert("decision".to_owned(), Value::Bool(decision.decision));
                        if !decision.request_id.is_empty() {
                            entry.insert(
                                "request_id".to_owned(),
                                Value::String(decision.request_id),
                            );
                        }
                        if let Some(context) = decision.context {
                            entry.insert("context".to_owned(), context_of(context));
                        }

                        Value::Object(entry)
                    })
                    .collect(),
            ),
        );
    }

    // The signed response, as the REST answer carries it (WP-6.6b).
    if let Some(attestation) = answer.attestation {
        object.insert(
            "attestation".to_owned(),
            serde_json::json!({
                "protected": attestation.protected,
                "payload": attestation.payload,
                "signature": attestation.signature,
            }),
        );
    }

    Value::Object(object)
}

fn context_of(context: pdp::DecisionContext) -> serde_json::Value {
    use serde_json::{Map, Value};

    let mut object = Map::new();
    if !context.id.is_empty() {
        object.insert("id".to_owned(), Value::String(context.id));
    }
    for (name, reason) in [
        ("reason_admin", context.reason_admin),
        ("reason_user", context.reason_user),
    ] {
        if let Some(reason) = reason {
            object.insert(
                name.to_owned(),
                serde_json::json!({"code": reason.code, "message": reason.message}),
            );
        }
    }
    if !context.policies.is_empty() {
        object.insert(
            "policies".to_owned(),
            Value::Array(context.policies.into_iter().map(Value::String).collect()),
        );
    }
    if !context.absent_inputs.is_empty() {
        object.insert(
            "absent_inputs".to_owned(),
            Value::Array(
                context
                    .absent_inputs
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    // The evidence object as the REST answer writes it: every member, `null` where it names
    // nothing (WP-6.6).
    if let Some(evidence) = context.evidence {
        object.insert(
            "evidence".to_owned(),
            serde_json::json!({
                "mode": evidence.mode,
                "status": evidence.status,
                "record_id": evidence.record_id,
                "position": evidence.position.map(|position| serde_json::json!({
                    "host_id": position.host_id,
                    "run": position.run,
                    "sequence": position.sequence,
                })),
            }),
        );
    }

    Value::Object(object)
}

#[cfg(test)]
mod request_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

    fn payload(extra: serde_json::Value) -> serde_json::Value {
        let mut body = json!({
            "zone": "z", "ledger": "l",
            "subject": {"type": "User", "id": "alice"},
            "resource": {"type": "Document", "id": "budget"},
            "action": {"name": "read"}
        });
        for (key, value) in extra.as_object().expect("an object") {
            body[key] = value.clone();
        }

        body
    }

    /// proto carries one number type, an IEEE-754 double. Up to 2^53 a double counts one at a
    /// time; past it, it does not — so an integer beyond that cannot cross and come back as
    /// itself. Refused, rather than arriving at a policy as a different number.
    #[test]
    fn an_integer_this_transport_cannot_carry_exactly_is_refused() {
        const EXACT: i64 = 9_007_199_254_740_992; // 2^53

        for carried in [0, 1, -1, 42, EXACT - 1, EXACT, -EXACT] {
            let request = request_of(&payload(json!({"context": {"n": carried}})))
                .unwrap_or_else(|why| panic!("{carried} must cross: {why}"));
            let held = request
                .context
                .expect("a context")
                .fields
                .remove("n")
                .expect("the number");
            match held.kind {
                Some(prost_types::value::Kind::NumberValue(value)) => {
                    assert_eq!(value as i64, carried, "{carried} changed on the way")
                }
                other => panic!("{carried} became {other:?}"),
            }
        }

        for refused in [EXACT + 1, i64::MAX, i64::MIN] {
            let why = request_of(&payload(json!({"context": {"n": refused}})))
                .expect_err("{refused} cannot cross exactly");
            assert!(why.message.contains("2^53"), "{refused}: {}", why.message);
            // The code both servers answer for it (WP-7.5b), never a generic malformed payload.
            assert_eq!(why.code, permguard_core::codes::notp::VALUE_UNREPRESENTABLE);
        }

        // `u64::MAX` and 2^64 are the pair that used to slip through: `u64::MAX as f64` rounds up
        // to 2^64, so a bound written that way accepted 2^64 and the cast saturated it back.
        let big = serde_json::Number::from(u64::MAX);
        let why = request_of(&payload(json!({"context": {"n": big}})))
            .expect_err("u64::MAX cannot cross exactly");
        assert!(why.message.contains("2^53"), "{}", why.message);

        // A fraction is a double either way, and crosses unchanged.
        let request = request_of(&payload(json!({"context": {"n": 1.5}}))).expect("1.5 crosses");
        assert!(request.context.is_some());
    }

    /// A shape the contract does not accept is refused, not emptied. Every one of these is
    /// refused by the HTTP binding, because both bindings now read the payload with the same
    /// type: answering any of them over gRPC against less than the caller said would be the
    /// contract differing by transport.
    #[test]
    fn a_shape_the_contract_does_not_accept_is_refused_rather_than_dropped() {
        for (what, extra) in [
            (
                "a context that is not an object",
                json!({"context": "nope"}),
            ),
            ("a subject that is not an object", json!({"subject": 7})),
            (
                "a name that is not a string",
                json!({"action": {"name": 7}}),
            ),
            ("evaluations that are not a list", json!({"evaluations": 7})),
            // `null` for a list is not an empty list. It used to become one here and was refused
            // over HTTP: serde applies a default to a *missing* field, never to a stated null.
            ("evaluations that are null", json!({"evaluations": null})),
            (
                "an evaluation that is not an object",
                json!({"evaluations": [7]}),
            ),
            ("options that are not an object", json!({"options": 7})),
            (
                "a semantic nobody defined",
                json!({"options": {"evaluations_semantic": "whatever_i_like"}}),
            ),
            (
                "a semantic that is not a string",
                json!({"options": {"evaluations_semantic": 7}}),
            ),
            (
                "properties that are not an object",
                json!({"subject": {"type": "User", "id": "a", "properties": 7}}),
            ),
            (
                "partition inputs that are not an object",
                json!({"partition_inputs": 7}),
            ),
            (
                "a partition input that is not an object",
                json!({"partition_inputs": {"p": 7}}),
            ),
            (
                "a partition input type that is not a string",
                json!({"partition_inputs": {"p": {"type": 7, "data": {}}}}),
            ),
            (
                "partition inputs that are null",
                json!({"partition_inputs": null}),
            ),
        ] {
            assert!(
                request_of(&payload(extra)).is_err(),
                "{what} was carried across as something else"
            );
        }
    }

    /// And what the contract does accept still crosses, whole and by name.
    #[test]
    fn a_request_this_transport_can_represent_crosses_whole() {
        let request = request_of(&payload(json!({
            "context": {"branch": "main"},
            "action": {"name": "release:signoff", "properties": {"risk": "high"}},
            "options": {"evaluations_semantic": "deny_on_first_deny"},
            "partition_inputs": {
                "admin-cedar": {
                    "type": "permguard.cedar.entities.v1",
                    "data": [{"uid": {"type": "Group", "id": "finance"}}]
                },
                "admin-rego": {
                    "type": "permguard.rego.data.v1",
                    "data": {"frozen_services": ["payments-api"]}
                }
            }
        })))
        .expect("every part of this is representable");

        assert_eq!(
            request.evaluations_semantic,
            pdp::EvaluationsSemantic::DenyOnFirstDeny as i32
        );
        let cedar = request
            .partition_inputs
            .get("admin-cedar")
            .expect("the store");
        assert_eq!(cedar.r#type, "permguard.cedar.entities.v1");
        assert!(matches!(
            cedar.data.as_ref().and_then(|held| held.kind.as_ref()),
            Some(prost_types::value::Kind::ListValue(_))
        ));
        let rego = request
            .partition_inputs
            .get("admin-rego")
            .expect("the document");
        assert_eq!(rego.r#type, "permguard.rego.data.v1");
        assert!(matches!(
            rego.data.as_ref().and_then(|held| held.kind.as_ref()),
            Some(prost_types::value::Kind::StructValue(_))
        ));
        assert!(request.action.expect("an action").properties.is_some());
    }

    /// The removed extension is refused **here**, with the contract's own code.
    ///
    /// It has no tag in the generated message, so a conversion that did not check would drop it
    /// and the plane would answer a request it never saw the whole of: `permit`, against an empty
    /// world, over gRPC — and `field_removed` over HTTP. Same field, same code, either way.
    #[test]
    fn the_old_entities_field_does_not_cross_this_transport_either() {
        let refused = request_of(&payload(
            json!({"entities": {"schema": "cedar", "items": []}}),
        ))
        .expect_err("the field is gone");

        assert_eq!(refused.code, "field_removed");
        assert!(
            refused.message.contains("partition_inputs"),
            "{}",
            refused.message
        );

        // And inside a boxcarred evaluation, where a per-transport check would most easily miss it.
        let refused = request_of(&payload(json!({
            "evaluations": [{"request_id": "one", "entities": {"items": []}}]
        })))
        .expect_err("the field is gone there too");
        assert_eq!(refused.code, "field_removed");
    }

    /// Boxcarred evaluations carry their own inputs across, and the three cases stay apart:
    /// stating nothing inherits, stating something replaces, and stating `{}` replaces with
    /// nothing. A bare map on the wire collapsed the last two — see the wrapper in the proto.
    #[test]
    fn a_boxcarred_evaluation_carries_its_own_inputs() {
        let request = request_of(&payload(json!({
            "partition_inputs": {"p": {"type": "permguard.rego.data.v1", "data": {"from": "top"}}},
            "evaluations": [
                {"request_id": "inherits"},
                {"request_id": "its-own",
                 "partition_inputs": {
                     "p": {"type": "permguard.rego.data.v1", "data": {"from": "the evaluation"}}
                 }},
                {"request_id": "states-none", "partition_inputs": {}}
            ]
        })))
        .expect("it is representable");

        assert!(
            request.evaluations[0].partition_inputs.is_none(),
            "an evaluation that states nothing inherits: the defaults are the request's"
        );
        assert_eq!(
            request.evaluations[1]
                .partition_inputs
                .as_ref()
                .expect("its own")
                .inputs
                .get("p")
                .expect("its own")
                .r#type,
            "permguard.rego.data.v1"
        );
        // Present with no entries: it crosses as present, because "replace the defaults with
        // nothing" is a thing a caller can mean and a bare map could not say.
        let states_none = request.evaluations[2]
            .partition_inputs
            .as_ref()
            .expect("stated, and empty");
        assert!(states_none.inputs.is_empty());
    }
}
