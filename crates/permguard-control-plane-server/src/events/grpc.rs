// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The event store's gRPC shape.
//!
//! Field for field the HTTP surface, over the same facade: one validation path, one authorization
//! decision, one store. A deployment picks a transport, not a set of semantics.
//!
//! # The one thing a transport owns
//!
//! How a refusal is said. gRPC has no status codes to reuse, so the classes map onto its own and
//! the structured half — the class and the code a client switches on — rides as metadata rather
//! than being parsed out of a sentence.

use tonic::{Request, Response, Status};

use permguard_core::{ApiError, Disclosure, ErrorClass};

use super::http::EventFacade;
use super::read::Scope;
use super::read::{self, Filters};
use crate::v1::event_log_server::EventLog;
use crate::v1::{
    EventCoverage, EventEndpoints, EventOffsets, GetEventConfigurationRequest,
    GetEventConfigurationResponse, GetRecordRequest, GetRecordResponse, GetSignersRequest,
    GetSignersResponse, ListRecordsRequest, ListRecordsResponse, SignerSpan, StreamSigners,
};

/// The gRPC metadata keys carrying the structured half of a refusal.

#[tonic::async_trait]
impl EventLog for crate::served::Served<EventFacade> {
    async fn list_records(
        &self,
        request: Request<ListRecordsRequest>,
    ) -> Result<Response<ListRecordsResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let (scope, kind) =
            scope_of(&asked).map_err(|refused| status_of(&refused, self.0.disclosure))?;
        // Same gate and resolution as the HTTP list, so the two transports narrow to the same
        // records (WP-6.3c).
        // A tail that waits is authorized again at every reading below.
        match self.0.gated(&actor, scope.clone()).await {
            Ok(_) => {}
            Err(crate::evidence::Gated::Denied(denial)) => {
                self.0.denied(kind);
                return Err(crate::wire::grpc_denial(&denial));
            }
            Err(crate::evidence::Gated::Refused(error)) => {
                return Err(read_status(error, self.0.disclosure));
            }
        }
        let filters =
            filters_of(&asked).map_err(|refused| status_of(&refused, self.0.disclosure))?;
        let wait = crate::query::wait_of(asked.wait_ms, !asked.until.is_empty())
            .map_err(|refused| status_of(&refused, self.0.disclosure))?;
        let window = permguard_stream::Window {
            from: (!asked.from.is_empty()).then(|| asked.from.clone()),
            // As presented, shaped as a watermark or refused as validation, then opened by the
            // read with its own key, scope and filters, and refused there when this server did
            // not seal it for exactly this read: never a tail (BUG-0490).
            until: crate::query::until_of((!asked.until.is_empty()).then(|| asked.until.clone()))
                .map_err(|refused| status_of(&refused, self.0.disclosure))?,
            limit_records: usize::try_from(asked.limit_records).unwrap_or_default(),
            limit_bytes: asked.limit_bytes,
            proof: asked.proof,
        };

        // Waiting for the next event, exactly as on HTTP (iteration 04, WP-33.1).
        let arrivals = std::sync::Arc::clone(&self.0.arrivals);
        let page = arrivals
            .read_waiting(
                wait,
                || {
                    let (facade, actor, scope, filters, window) = (
                        self.0.clone(),
                        std::sync::Arc::clone(&actor),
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
                                    read::ReadError::Unavailable(crate::wire::shed(error)),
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
                self.0.denied(kind);
                return Err(crate::wire::grpc_denial(&denial));
            }
            Err(crate::evidence::Gated::Refused(error)) => Err(error),
        };

        match page {
            Ok(page) => Ok(Response::new(ListRecordsResponse {
                members: crate::members::to_proto(crate::members::members_of(
                    page.records.iter(),
                    crate::members::event_host,
                    self.0.members.as_deref(),
                )),
                records: page.records.iter().map(render).collect(),
                next: page.next,
                more: page.more,
                oldest_available: page.oldest_available,
                high_watermark: page.high_watermark,
                proof: page.proof.iter().map(render).collect(),
                inclusion: page.inclusion.iter().map(render).collect(),
                coverage: Some(EventCoverage {
                    contiguous: page.coverage.contiguous,
                    examined: page.coverage.examined as u64,
                    scan_bounded: page.coverage.scan_bounded,
                }),
            })),
            Err(error) => Err(read_status(error, self.0.disclosure)),
        }
    }

    async fn get_record(
        &self,
        request: Request<GetRecordRequest>,
    ) -> Result<Response<GetRecordResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        if asked.zone.is_empty() || asked.ledger.is_empty() {
            return Err(status_of(
                &ApiError::new(
                    ErrorClass::Validation,
                    permguard_core::codes::pdp_temporal::STORE_REQUIRED,
                    "one occurrence is read inside one ledger: name `zone` and `ledger`",
                ),
                self.0.disclosure,
            ));
        }
        let tenant = permguard_core::identifier::named_tenant(Some(&asked.tenant))
            .map_err(|error| status_of(&error, self.0.disclosure))?;
        // Resolved the same way the HTTP surface resolves it, so a reader gets one answer whichever
        // transport asked: a name and an identity address the same ledger, and a scope nobody holds
        // is a refusal rather than an empty answer.
        let scope = match self
            .0
            .gated(
                &actor,
                Scope::Tenant {
                    tenant,
                    zone: asked.zone,
                    ledger: asked.ledger,
                },
            )
            .await
        {
            Ok(scope) => scope,
            Err(crate::evidence::Gated::Denied(denial)) => {
                self.0.denied("record");
                return Err(crate::wire::grpc_denial(&denial));
            }
            Err(crate::evidence::Gated::Refused(error)) => {
                return Err(read_status(error, self.0.disclosure));
            }
        };

        let facade = self.0.clone();
        let event_id = asked.event_id;
        let found = facade
            .pool
            .clone()
            .run(&[], move || {
                read::get(&facade.sources(), &scope, &event_id, &facade.cursor_key)
            })
            .await
            .unwrap_or_else(|error| Err(read::ReadError::Unavailable(crate::wire::shed(error))));

        match found {
            Ok(Some(record)) => Ok(Response::new(GetRecordResponse {
                record: render(&record),
            })),
            Ok(None) => Err(status_of(
                &ApiError::new(
                    ErrorClass::NotFound,
                    permguard_core::codes::stream::EVENT_NOT_FOUND,
                    "no event in this ledger carries that identifier",
                ),
                self.0.disclosure,
            )),
            Err(error) => Err(read_status(error, self.0.disclosure)),
        }
    }

    /// The same configuration the HTTP binding publishes, field for field.
    ///
    /// Built from the one [`super::configuration::document`] both transports call, so a producer
    /// cannot learn a different interface depending on how it asked — which, for a document whose
    /// whole job is telling a producer where to ship, would be the discovery chain lying.
    async fn get_signers(
        &self,
        request: Request<GetSignersRequest>,
    ) -> Result<Response<GetSignersResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();

        let filter = |held: String| (!held.is_empty()).then_some(held);
        let after = match asked.after {
            Some(held) => Some(
                permguard_stream::StreamPosition::new(
                    held.producer_class,
                    held.producer,
                    held.instance,
                )
                .map_err(|error| {
                    status_of(
                        &ApiError::new(
                            ErrorClass::Validation,
                            permguard_core::codes::stream::CURSOR_MALFORMED,
                            error.to_string(),
                        ),
                        self.0.disclosure,
                    )
                })?,
            ),
            None => None,
        };
        let wanted = super::http::StreamsAsked {
            producer_class: filter(asked.producer_class),
            producer: filter(asked.producer),
            instance: filter(asked.instance),
            after,
        };
        let tenant = permguard_core::identifier::named_tenant(Some(&asked.tenant))
            .map_err(|error| status_of(&error, self.0.disclosure))?;
        let (facade, zone, ledger, disclosure) =
            (self.0.clone(), asked.zone, asked.ledger, self.0.disclosure);
        let denied = self.0.clone();
        let document = facade
            .pool
            .clone()
            .run(&[], move || {
                facade.signers_of(
                    &actor,
                    tenant,
                    &zone,
                    &ledger,
                    asked.from_seq,
                    asked.until_seq,
                    &wanted,
                )
            })
            .await
            .map_err(|error| {
                status_of(
                    &ApiError::new(
                        ErrorClass::Unavailable,
                        permguard_core::codes::stream::EVENT_STORE_UNAVAILABLE,
                        "the event store could not be read",
                    )
                    .with_internal(crate::wire::shed(error)),
                    disclosure,
                )
            })?
            .map_err(|refused| match refused {
                // Asked by a name the caller may not read: the reads' own refusal (BUG-0149).
                crate::evidence::Gated::Denied(denial) => {
                    denied.denied("signers");
                    crate::wire::grpc_denial(&denial)
                }
                crate::evidence::Gated::Refused(error) => status_of(&error, disclosure),
            })?;

        let truncated = document.truncated;
        let next = document.next.map(|held| crate::v1::StreamCursor {
            producer_class: held.producer_class,
            producer: held.producer,
            instance: held.instance,
        });
        let streams = document
            .streams
            .into_iter()
            .map(|held| {
                let spans = held
                    .spans
                    .into_iter()
                    .map(|span| {
                        Ok(SignerSpan {
                            from_seq: span.from,
                            kid: span.kid,
                            jwk: serde_json::to_vec(&span.jwk).map_err(|error| {
                                status_of(
                                    &ApiError::new(
                                        ErrorClass::Internal,
                                        permguard_core::codes::stream::SIGNER_MALFORMED,
                                        error.to_string(),
                                    ),
                                    self.0.disclosure,
                                )
                            })?,
                        })
                    })
                    .collect::<Result<Vec<_>, Status>>()?;

                Ok(StreamSigners {
                    producer_class: held.producer_class,
                    producer: held.producer,
                    instance: held.instance,
                    acked: held.acked,
                    spans,
                })
            })
            .collect::<Result<Vec<_>, Status>>()?;

        Ok(Response::new(GetSignersResponse {
            streams,
            truncated,
            next,
        }))
    }

    async fn get_event_configuration(
        &self,
        _request: Request<GetEventConfigurationRequest>,
    ) -> Result<Response<GetEventConfigurationResponse>, Status> {
        let header = self
            .0
            .describer
            .header(permguard_core::domains::interface::EVENTS_NATIVE_V1ALPHA1)
            .map_err(|refused| crate::wire::grpc_error(&refused, self.0.disclosure))?;
        let document = super::configuration::document(
            &self.0.base_url,
            &self.0.base_url,
            &self.0.accepted_types(),
            self.0.arrivals.max_wait_ms(),
            header,
        );

        Ok(Response::new(GetEventConfigurationResponse {
            r#interface: document.interface,
            store: document.store,
            endpoints: Some(EventEndpoints {
                records: document.endpoints.records,
                record: document.endpoints.record,
            }),
            event_types: document.event_types,
            capabilities: document.capabilities,
            offsets: Some(EventOffsets {
                api: document.offsets.api,
                format: document.offsets.format,
                editable: document.offsets.editable,
            }),
            version: document.header.version,
            component: document.header.component,
            state: document.header.state,
            stage: document.header.stage,
            sunset: document.header.sunset,
            limits: [
                ("max_records".to_owned(), document.limits.max_records),
                ("max_bytes".to_owned(), document.limits.max_bytes),
                ("max_examined".to_owned(), document.limits.max_examined),
                ("max_wait_ms".to_owned(), document.limits.max_wait_ms),
            ]
            .into_iter()
            .collect(),
            producer_classes: document.producer_classes,
            filters: document.filters,
        }))
    }
}

/// Which records a request is asking for. A refusal is a typed one, so it reaches the caller with
/// the class and code the REST list answers with.
fn scope_of(asked: &ListRecordsRequest) -> Result<(Scope, &'static str), ApiError> {
    let tenant = permguard_core::identifier::named_tenant(Some(&asked.tenant))?;
    if !asked.producer.is_empty() && !asked.instance.is_empty() {
        if asked.zone.is_empty() || asked.ledger.is_empty() {
            return Err(ApiError::new(
                ErrorClass::Validation,
                permguard_core::codes::stream::STREAM_REQUIRED,
                "a producer stream is named inside one ledger: state `zone` and `ledger` too",
            ));
        }

        return Ok((
            Scope::Stream {
                tenant,
                zone: asked.zone.clone(),
                ledger: asked.ledger.clone(),
                class: match asked.producer_class.is_empty() {
                    true => permguard_events::PRODUCER_CLASS_DATA_PLANE.to_owned(),
                    false => asked.producer_class.clone(),
                },
                producer: asked.producer.clone(),
                instance: asked.instance.clone(),
            },
            "stream",
        ));
    }
    if asked.zone.is_empty() || asked.ledger.is_empty() {
        return Err(ApiError::new(
            ErrorClass::Validation,
            permguard_core::codes::stream::SCOPE_REQUIRED,
            "name a zone and a ledger, or one producer stream with `producer` and `instance`",
        ));
    }

    Ok((
        Scope::Tenant {
            tenant,
            zone: asked.zone.clone(),
            ledger: asked.ledger.clone(),
        },
        "tenant",
    ))
}

/// What a request narrows to.
///
/// `producer`/`instance` narrow a *tenant* read; on a stream read they already selected the scope,
/// so repeating them as filters would be checking what the directory already guarantees.
fn filters_of(asked: &ListRecordsRequest) -> Result<Filters, ApiError> {
    let some = |value: &str| (!value.is_empty()).then(|| value.to_owned());
    let stream_scoped = !asked.producer.is_empty() && !asked.instance.is_empty();

    Ok(Filters {
        event_types: asked.event_types.clone(),
        producer: (!stream_scoped).then(|| some(&asked.producer)).flatten(),
        instance: (!stream_scoped).then(|| some(&asked.instance)).flatten(),
        profile: some(&asked.profile),
        policy_partition: some(&asked.policy_partition),
        kind: some(&asked.kind),
        event_id: some(&asked.event_id),
        // Instants, read as instants, as over REST (BUG-0138).
        since: read::instant("since", some(&asked.since)).map_err(invalid)?,
        until_time: read::instant("until_time", some(&asked.until_time)).map_err(invalid)?,
        history: some(&asked.history),
    })
}

/// A request field that does not read, as REST refuses it.
fn invalid(detail: String) -> ApiError {
    ApiError::new(
        ErrorClass::Validation,
        permguard_core::codes::common::INVALID_ARGUMENT,
        detail,
    )
}

/// A read refusal, as gRPC says it.
fn read_status(error: read::ReadError, disclosure: Disclosure) -> Status {
    match error {
        ref expired @ read::ReadError::Expired {
            ref oldest,
            oldest_sequence,
            requested_sequence,
        } => {
            let mut status = status_of(
                &ApiError::new(
                    ErrorClass::NotFound,
                    permguard_core::codes::stream::OFFSET_EXPIRED,
                    expired.to_string(),
                ),
                disclosure,
            );
            // The same three facts the HTTP body carries, so a consumer records the same gap
            // whichever way it asked.
            let metadata = status.metadata_mut();
            for (name, value) in [
                ("permguard-oldest-offset", oldest.clone()),
                ("permguard-oldest-sequence", oldest_sequence.to_string()),
                (
                    "permguard-requested-sequence",
                    requested_sequence.to_string(),
                ),
            ] {
                if let Ok(held) = value.parse() {
                    metadata.insert(name, held);
                }
            }

            status
        }
        read::ReadError::Offset(refused) => status_of(
            &ApiError::new(ErrorClass::Validation, refused.code(), refused.to_string()),
            disclosure,
        ),
        read::ReadError::Unknown(detail) => status_of(
            &ApiError::new(
                ErrorClass::NotFound,
                permguard_core::codes::stream::LEDGER_NOT_HELD,
                detail,
            ),
            disclosure,
        ),
        read::ReadError::NotHeld(detail) => status_of(
            &ApiError::new(
                ErrorClass::NotFound,
                permguard_core::codes::stream::STREAM_UNKNOWN,
                detail,
            ),
            disclosure,
        ),
        read::ReadError::Unavailable(detail) => status_of(
            &ApiError::new(
                ErrorClass::Unavailable,
                permguard_core::codes::stream::EVENT_STORE_UNAVAILABLE,
                detail,
            ),
            disclosure,
        ),
        // Not `not_found`: the search stopped at a bound this store chose, so whether the record
        // is here was never established. Reporting it as an absence would be this store answering
        // a question about the caller's data that it did not ask.
        ref exhausted @ read::ReadError::SearchExhausted { .. } => status_of(
            &ApiError::new(
                ErrorClass::Unavailable,
                permguard_core::codes::stream::SEARCH_EXHAUSTED,
                exhausted.to_string(),
            ),
            disclosure,
        ),
    }
}

fn status_of(failed: &ApiError, disclosure: Disclosure) -> Status {
    crate::wire::grpc_error(failed, disclosure)
}

/// One value as the bytes the wire carries it as.
fn render(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list that names no scope, or a stream outside a ledger, is a typed `validation` refusal:
    /// the class and code reach the gRPC caller as metadata, as the REST list sends them.
    #[test]
    fn test_a_list_without_a_scope_is_a_typed_validation_refusal() {
        let stream_without_ledger = ListRecordsRequest {
            producer: "plane-a".to_owned(),
            instance: "i-1".to_owned(),
            ..ListRecordsRequest::default()
        };
        let nothing = ListRecordsRequest::default();

        for (asked, code) in [
            (
                stream_without_ledger,
                permguard_core::codes::stream::STREAM_REQUIRED,
            ),
            (nothing, permguard_core::codes::stream::SCOPE_REQUIRED),
        ] {
            let Err(refused) = scope_of(&asked) else {
                panic!("`{code}` was not refused");
            };
            assert_eq!(refused.class(), ErrorClass::Validation);
            assert_eq!(refused.code(), code);

            let status = status_of(&refused, Disclosure::Minimal);
            assert_eq!(status.code(), tonic::Code::InvalidArgument);
            assert_eq!(
                status
                    .metadata()
                    .get(permguard_core::GRPC_ERROR_CODE)
                    .and_then(|value| value.to_str().ok()),
                Some(code)
            );
        }
    }

    /// WP-5.5: an offset of another read is `forged` and a malformed one `offset_invalid`, both
    /// `INVALID_ARGUMENT`, as over REST.
    #[test]
    fn an_offset_of_another_read_is_forged_over_grpc() {
        use permguard_stream::cursor::CursorError;

        for (error, code) in [
            (CursorError::Forged, permguard_core::codes::common::FORGED),
            (
                CursorError::WrongFilters,
                permguard_core::codes::common::FORGED,
            ),
            (
                CursorError::Malformed,
                permguard_core::codes::stream::OFFSET_INVALID,
            ),
        ] {
            let status = read_status(read::ReadError::Offset(error), Disclosure::Minimal);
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
