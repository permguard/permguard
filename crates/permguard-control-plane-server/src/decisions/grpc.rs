// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The decision log's gRPC shape: the same contract as the HTTP one, answered
//! by the same code.
//!
//! # Why the payloads are bytes
//!
//! A record's digest is taken over its canonical JSON, and the chain that binds
//! every record to a signed head is taken over those digests. Re-encoding a
//! record as protobuf and back would change the bytes and break every digest
//! after it — so the wire carries exactly what was signed, and this surface
//! carries the wire. That is not laziness about the schema: it is the only
//! shape under which two transports can deliver the *same* record.
//!
//! # Refusals
//!
//! `out_of_order` is a field rather than a status, because nothing is wrong:
//! the store simply needs an earlier batch first. Everything else is a status
//! carrying this product's class and code in its metadata, so a gRPC caller
//! and an HTTP caller branch on the same vocabulary.

use permguard_core::metrics::labels;
use permguard_core::{ApiError, ErrorClass, codes};
use serde_json::Value;
use tonic::{Request, Response, Status};

use super::http::DecisionFacade;
use super::read::Scope;
use super::{measure, read};
use crate::v1::decision_log_server::DecisionLog;
use crate::v1::{
    DecisionSignerSpan, GetDecisionConfigurationRequest, GetDecisionConfigurationResponse,
    GetDecisionSignersRequest, GetDecisionSignersResponse, ReadRequest, ReadResponse,
};

#[tonic::async_trait]
impl DecisionLog for crate::served::Served<DecisionFacade> {
    /// The same document the HTTP well-known answers, as JSON text.
    async fn get_configuration(
        &self,
        _request: Request<GetDecisionConfigurationRequest>,
    ) -> Result<Response<GetDecisionConfigurationResponse>, Status> {
        let header = self
            .0
            .describer
            .header(permguard_core::domains::interface::DECISIONS_NATIVE_V1)
            .map_err(|refused| api_status(&refused, self.0.disclosure))?;
        let document = super::configuration::document(
            &self.0.base_url,
            &self.0.base_url,
            self.0.arrivals.max_wait_ms(),
            header,
        );
        let document_json = serde_json::to_string(&document)
            .map_err(|error| Status::internal(format!("the document did not render: {error}")))?;
        Ok(Response::new(GetDecisionConfigurationResponse {
            document_json,
        }))
    }

    /// The same signers document the HTTP binding serves, field for field.
    async fn get_signers(
        &self,
        request: Request<GetDecisionSignersRequest>,
    ) -> Result<Response<GetDecisionSignersResponse>, Status> {
        let asked = request.into_inner();
        if asked.pdp.is_empty() || asked.instance.is_empty() {
            return Err(api_status(
                &ApiError::new(
                    ErrorClass::Validation,
                    codes::stream::STREAM_REQUIRED,
                    "a signer manifest belongs to one producer stream: set `pdp` and `instance`",
                ),
                self.0.disclosure,
            ));
        }

        let tenant = permguard_core::identifier::named_tenant(Some(&asked.tenant))
            .map_err(|error| api_status(&error, self.0.disclosure))?;
        let (facade, disclosure) = (self.0.clone(), self.0.disclosure);
        let view = facade
            .pool
            .clone()
            .run(&[], move || {
                facade.signers_of(
                    tenant,
                    &asked.pdp,
                    &asked.instance,
                    asked.from_seq,
                    asked.until_seq,
                )
            })
            .await
            .map_err(|error| {
                api_status(
                    &ApiError::new(
                        ErrorClass::Unavailable,
                        codes::stream::STORE_UNAVAILABLE,
                        crate::wire::shed(error),
                    ),
                    disclosure,
                )
            })?
            .map_err(|error| api_status(&error, disclosure))?;

        let spans = view
            .spans
            .into_iter()
            .map(|span| {
                Ok(DecisionSignerSpan {
                    from_seq: span.from,
                    kid: span.kid,
                    jwk: serde_json::to_vec(&span.jwk).map_err(|error| {
                        api_status(
                            &ApiError::new(
                                ErrorClass::Internal,
                                codes::stream::SIGNER_MALFORMED,
                                error.to_string(),
                            ),
                            disclosure,
                        )
                    })?,
                })
            })
            .collect::<Result<Vec<_>, Status>>()?;

        Ok(Response::new(GetDecisionSignersResponse {
            acked: view.acked,
            spans,
        }))
    }

    async fn read(&self, request: Request<ReadRequest>) -> Result<Response<ReadResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = permguard_core::identifier::named_tenant(Some(&asked.tenant))
            .map_err(|error| api_status(&error, self.0.disclosure))?;
        let scope = if !asked.pdp.is_empty() && !asked.instance.is_empty() {
            Scope::Stream {
                tenant,
                pdp_id: asked.pdp,
                instance: asked.instance,
            }
        } else if !asked.zone.is_empty() && !asked.ledger.is_empty() {
            Scope::Tenant {
                tenant,
                zone: asked.zone,
                ledger: asked.ledger,
            }
        } else {
            return Err(api_status(
                &ApiError::new(
                    ErrorClass::Validation,
                    codes::stream::SCOPE_REQUIRED,
                    "name a zone and a ledger, or one producer stream with `pdp` and `instance`",
                ),
                self.0.disclosure,
            ));
        };
        let kind = match scope {
            Scope::Stream { .. } => "stream",
            Scope::Tenant { .. } => "tenant",
        };
        let wait = crate::query::wait_of(asked.wait_ms, !asked.until.is_empty())
            .map_err(|error| api_status(&error, self.0.disclosure))?;
        // The same window the HTTP binding builds, from the same fields: `limit_records` where a
        // caller states it, and the older `limit` where it does not.
        let window = permguard_stream::Window {
            from: (!asked.from.is_empty()).then_some(asked.from),
            // As presented, shaped as a watermark or refused as validation, then opened by the
            // read with its own key, scope and filters, and refused there when this server did
            // not seal it for exactly this read: never a tail (BUG-0490).
            until: crate::query::until_of((!asked.until.is_empty()).then(|| asked.until.clone()))
                .map_err(|error| api_status(&error, self.0.disclosure))?,
            limit_records: usize::try_from(if asked.limit_records > 0 {
                asked.limit_records
            } else {
                asked.limit
            })
            .unwrap_or_default(),
            limit_bytes: asked.limit_bytes,
            proof: asked.proof,
        };

        // Off the runtime's threads, and waiting for the next record, exactly as on HTTP.
        let arrivals = std::sync::Arc::clone(&self.0.arrivals);
        let page = arrivals
            .read_waiting(
                wait,
                || {
                    let (facade, actor, scope, window) = (
                        self.0.clone(),
                        std::sync::Arc::clone(&actor),
                        scope.clone(),
                        window.clone(),
                    );
                    Box::pin(async move {
                        facade
                            .pool
                            .clone()
                            .run(&[], move || facade.read_as(&actor, scope, &window))
                            .await
                            .unwrap_or_else(|error| {
                                Err(crate::evidence::Gated::Refused(
                                    read::ReadError::Unavailable(crate::wire::shed(error)),
                                ))
                            })
                    })
                },
                crate::query::answers,
            )
            .await;
        // Before anything else: a denial says nothing the caller may not learn (WP-6.3c).
        let page = match page {
            Ok(page) => Ok(page),
            Err(crate::evidence::Gated::Denied(denial)) => {
                self.0.metrics.count(
                    &measure::READS,
                    &[(labels::SCOPE, kind), (labels::OUTCOME, "denied")],
                );
                return Err(crate::wire::grpc_denial(&denial));
            }
            Err(crate::evidence::Gated::Refused(error)) => Err(error),
        };
        match page {
            Ok(page) => {
                self.0.metrics.count(
                    &measure::READS,
                    &[(labels::SCOPE, kind), (labels::OUTCOME, "ok")],
                );

                let members = crate::members::members_of(
                    page.records.iter(),
                    crate::members::decision_host,
                    self.0.members.as_deref(),
                );
                Ok(Response::new(ReadResponse {
                    members: crate::members::to_proto(members),
                    records: page.records.iter().map(render).collect(),
                    next: page.next,
                    more: page.more,
                    proof: page.proof.iter().map(render).collect(),
                    inclusion: page.inclusion.iter().map(render).collect(),
                    oldest_available: page.oldest_available,
                    high_watermark: page.high_watermark,
                    coverage: Some(crate::v1::ReadCoverage {
                        contiguous: page.coverage.contiguous,
                        examined: page.coverage.examined as u64,
                        scan_bounded: page.coverage.scan_bounded,
                    }),
                }))
            }
            Err(
                ref expired @ read::ReadError::Expired {
                    ref oldest,
                    oldest_sequence,
                    requested_sequence,
                },
            ) => {
                self.0.metrics.count(
                    &measure::READS,
                    &[(labels::SCOPE, kind), (labels::OUTCOME, "expired")],
                );

                // The oldest offset and the size of the gap travel in the metadata, so a consumer
                // learns where to resume and how much it lost from the refusal itself — the same
                // three facts the HTTP binding puts in its body.
                let mut status = api_status(
                    &ApiError::new(
                        ErrorClass::NotFound,
                        codes::stream::OFFSET_EXPIRED,
                        expired.to_string(),
                    ),
                    self.0.disclosure,
                );
                let metadata = status.metadata_mut();
                if let Ok(value) = oldest.parse() {
                    metadata.insert("permguard-oldest-offset", value);
                }
                if let Ok(value) = oldest_sequence.to_string().parse() {
                    metadata.insert("permguard-oldest-sequence", value);
                }
                if let Ok(value) = requested_sequence.to_string().parse() {
                    metadata.insert("permguard-requested-sequence", value);
                }

                Err(status)
            }
            Err(error) => {
                self.0.metrics.count(
                    &measure::READS,
                    &[(labels::SCOPE, kind), (labels::OUTCOME, "refused")],
                );

                Err(refused_read(&error, self.0.disclosure))
            }
        }
    }
}

fn render(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// A refused read: an offset of another read is `forged`, any other one `offset_invalid`, both
/// validation (WP-5.5); a store or consumer that could not answer is `unavailable` (WP-6.1b).
fn refused_read(
    error: &crate::decisions::read::ReadError,
    disclosure: permguard_core::Disclosure,
) -> Status {
    let (class, code) = crate::decisions::read::refusal(error);
    api_status(&ApiError::new(class, code, error.to_string()), disclosure)
}

fn api_status(failed: &ApiError, disclosure: permguard_core::Disclosure) -> Status {
    crate::wire::grpc_error(failed, disclosure)
}

#[cfg(test)]
mod tests {
    use permguard_stream::cursor::CursorError;

    use super::*;
    use crate::decisions::read::ReadError;

    /// WP-5.5: over gRPC, an offset of another read is `forged` and a malformed one
    /// `offset_invalid`, both `INVALID_ARGUMENT`, as over REST.
    #[test]
    fn an_offset_of_another_read_is_forged_over_grpc() {
        for (error, code) in [
            (CursorError::Forged, codes::common::FORGED),
            (CursorError::WrongScope, codes::common::FORGED),
            // BUG-0490: an `until` this server did not seal for this read.
            (CursorError::UntilNotIssued, codes::common::FORGED),
            (CursorError::Malformed, codes::stream::OFFSET_INVALID),
        ] {
            let status = refused_read(
                &ReadError::Offset(error),
                permguard_core::Disclosure::Minimal,
            );
            assert_eq!(status.code(), tonic::Code::InvalidArgument, "{code}");
            assert_eq!(
                status
                    .metadata()
                    .get(permguard_core::GRPC_ERROR_CODE)
                    .and_then(|value| value.to_str().ok()),
                Some(code)
            );
        }
    }
}
