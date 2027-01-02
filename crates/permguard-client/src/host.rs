// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Operations API, as a client sees it (TC-1): one facade over REST and gRPC, the scheme of
//! one URL deciding which (`https` or `grpcs`).
//!
//! The answers are the Operations API's own views (`permguard_host_core::operations`), read from
//! JSON over REST and mapped field for field from the generated messages over gRPC, so a command
//! built on this facade prints the same report whichever transport carried it. A refusal is the
//! same `{class, code, message}` on both: the REST body, or the gRPC status and its metadata.
//!
//! It reads the status and the identity, rotates the identity, and carries the memberships
//! (WP-4.8): every operation the `host identity` and `host members` commands reach; [`Operations`] adds the key rings, the audit trails, the configuration and the
//! plans (TC-2).

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::identifier::HostId;
use permguard_host_core::operations::host::{
    Assurance, AuthorityTrusted, ComponentView, CredentialView, CredentialsView, DegradedView,
    IdentityRotated, IdentityVerified, IdentityView, ListenerView, PeerSessionsView,
    PlanAuthorityTrust, RotateIdentity, RunAuthorityTrust, StatusView, StorageView, VerifyIdentity,
};
use permguard_host_core::operations::membership::{
    ApproveMember, ChangeGrant, ChangeMember, ChangeMemberRecord, ControlReleased, ControlReplaced,
    CreateGrant, GrantChanged, GrantView, Grants, MemberChanged, MemberSessions,
    MemberVerification, MemberView, Members, PlanMemberRevoke, ReleaseControl, ReplaceControl,
    RunMemberRevoke, StreamAbandoned, SyncMembership, VerifyMember,
};
use permguard_host_core::operations::streams::{
    AnchorList, AnchorView, ConsumerRun, Frontier, GapEntry, GapList, ProducerRun, ResourceState,
    RunAck, RunSigners, SignerList, SpanView, StreamList, StreamView, SubscriptionList,
    SubscriptionView,
};

use permguard_host_core::operations::host::Planned;
use permguard_peer_client::failure::Failure;

mod ops;
#[cfg(feature = "grpc")]
use crate::grpc::{GrpcChannel, id_of};
#[cfg(feature = "grpc")]
use crate::host_proto as map;
#[cfg(feature = "grpc")]
use crate::host_v1 as proto;
#[cfg(feature = "grpc")]
use crate::membership_v1 as membership_proto;
#[cfg(feature = "grpc")]
use crate::stream_v1 as stream_proto;
pub use ops::Operations;
use permguard_peer_client::endpoint::Endpoint;
#[cfg(feature = "http")]
use permguard_peer_client::http::Client;
use permguard_peer_client::tls::TlsOptions;

/// One stream of one resource, as the stream reads name it (WP-5.7b).
#[derive(Debug, Clone, Copy)]
pub struct StreamName<'a> {
    pub plane: &'a str,
    pub stream_type: &'a str,
    pub resource: &'a str,
}

/// A membership transition that names the membership and its expected revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Reject,
    Suspend,
    Resume,
    Fence,
}

impl Change {
    #[cfg(feature = "http")]
    fn verb(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::Suspend => "suspend",
            Self::Resume => "resume",
            Self::Fence => "fence",
        }
    }
}

/// What the Operations API answers, whichever transport asked.
pub trait Host: Operations {
    /// `GET /host/v1/status`, `OperationsService.GetStatus`.
    fn status(&self) -> Result<StatusView, Failure>;

    /// `GET /host/v1/streams`, `StreamService.ListStreams` (WP-5.7b).
    fn streams(&self) -> Result<StreamList, Failure>;
    /// `GET /host/v1/streams/{plane}/{type}/frontier`, `StreamService.GetStreamFrontier`.
    fn stream_frontier(&self, stream: &StreamName<'_>) -> Result<Frontier, Failure>;
    /// `GET …/signers`, `StreamService.ListStreamSigners`.
    fn stream_signers(&self, stream: &StreamName<'_>) -> Result<SignerList, Failure>;
    /// `GET …/subscriptions`, `StreamService.ListStreamSubscriptions`.
    fn stream_subscriptions(&self, stream: &StreamName<'_>) -> Result<SubscriptionList, Failure>;
    /// `GET …/gaps`, `StreamService.ListStreamGaps`.
    fn stream_gaps(&self, stream: &StreamName<'_>) -> Result<GapList, Failure>;
    /// `GET …/anchors`, `StreamService.ListStreamAnchors`.
    fn stream_anchors(&self, stream: &StreamName<'_>) -> Result<AnchorList, Failure>;
    /// `GET /host/v1/identity`, `IdentityService.GetIdentity`.
    fn identity(&self) -> Result<IdentityView, Failure>;
    /// `GET /host/v1/credentials`, `IdentityService.ListCredentials`.
    fn credentials(&self) -> Result<CredentialsView, Failure>;
    /// `POST /host/v1/identity/verify`, `MembershipService.VerifyIdentity`.
    fn verify_identity(&self, request: &VerifyIdentity) -> Result<IdentityVerified, Failure>;
    /// `POST /host/v1/identity/rotate`, `IdentityService.RotateIdentity`.
    fn rotate_identity(&self, request: &RotateIdentity) -> Result<IdentityRotated, Failure>;
    /// `POST /host/v1/authority/trust/plan`, `IdentityService.PlanAuthorityTrust`.
    fn plan_authority_trust(&self, request: &PlanAuthorityTrust) -> Result<Planned, Failure>;
    /// `POST /host/v1/authority/trust/run`, `IdentityService.RunAuthorityTrust`.
    fn run_authority_trust(&self, request: &RunAuthorityTrust)
    -> Result<AuthorityTrusted, Failure>;

    /// `POST /host/v1/members/grants`, `GrantService.CreateGrant`.
    fn create_grant(&self, request: &CreateGrant) -> Result<GrantChanged, Failure>;
    /// `GET /host/v1/members/grants`, `GrantService.ListGrants`.
    fn grants(
        &self,
        status: Option<&str>,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<Grants, Failure>;
    /// `GET /host/v1/members/grants/{id}`, `GrantService.GetGrant`.
    fn grant(&self, grant_id: &str) -> Result<GrantView, Failure>;
    /// `POST /host/v1/members/grants/{id}/suspend`, `resume` or `revoke`,
    /// `GrantService.SuspendGrant`, `ResumeGrant` or `RevokeGrant`.
    fn change_grant(
        &self,
        grant_id: &str,
        change: GrantChangeKind,
        request: &ChangeGrant,
    ) -> Result<GrantChanged, Failure>;
    /// `GET /host/v1/members?status=&page_size=&page_token=`, `MembershipService.ListMembers`: one
    /// page.
    fn members(
        &self,
        status: Option<&str>,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<Members, Failure>;
    /// `GET /host/v1/members/{id}`, `MembershipService.GetMember`.
    fn member(&self, membership_id: &str) -> Result<MemberView, Failure>;
    /// `POST /host/v1/members/{id}/approve`, `MembershipService.ApproveMember`.
    fn approve_member(
        &self,
        membership_id: &str,
        request: &ApproveMember,
    ) -> Result<MemberChanged, Failure>;
    /// `POST /host/v1/members/{id}/{reject|suspend|resume|fence}`.
    fn change_member(
        &self,
        change: Change,
        membership_id: &str,
        request: &ChangeMember,
    ) -> Result<MemberChanged, Failure>;
    /// `POST /host/v1/members/{id}/record`, `MembershipService.ChangeMemberRecord`: the member
    /// renamed or regrouped (WP-10.3).
    fn change_member_record(
        &self,
        membership_id: &str,
        request: &ChangeMemberRecord,
    ) -> Result<MemberChanged, Failure>;
    /// `POST /host/v1/imports/gaps/accept`, `MembershipService.AcceptImportGaps` (BUG-0128).
    fn accept_import_gaps(
        &self,
        request: &permguard_host_core::operations::membership::AcceptImportGaps,
    ) -> Result<permguard_host_core::operations::membership::ImportGapsAccepted, Failure>;
    /// `POST /host/v1/members/{id}/revoke/plan`, `MembershipService.PlanMemberRevoke`.
    fn plan_member_revoke(
        &self,
        membership_id: &str,
        request: &PlanMemberRevoke,
    ) -> Result<Planned, Failure>;
    /// `POST /host/v1/members/{id}/revoke/run`, `MembershipService.RunMemberRevoke`.
    fn run_member_revoke(
        &self,
        membership_id: &str,
        request: &RunMemberRevoke,
    ) -> Result<MemberChanged, Failure>;
    /// `GET /host/v1/members/{id}/sessions`, `MembershipService.ListMemberSessions`.
    fn member_sessions(&self, membership_id: &str) -> Result<MemberSessions, Failure>;
    /// `POST /host/v1/memberships/{id}/sync`, `MembershipService.SyncMembership`.
    fn sync_membership(
        &self,
        membership_id: &str,
        request: &SyncMembership,
    ) -> Result<MemberView, Failure>;
    /// `POST /host/v1/memberships/control/replace`, `MembershipService.ReplaceControl`.
    fn replace_control(&self, request: &ReplaceControl) -> Result<ControlReplaced, Failure>;
    /// `POST /host/v1/memberships/control/release`, `MembershipService.ReleaseControl`.
    fn release_control(&self, request: &ReleaseControl) -> Result<ControlReleased, Failure>;
    /// `POST /host/v1/members/{id}/verify`, `MembershipService.VerifyMember`.
    fn verify_member(
        &self,
        membership_id: &str,
        request: &VerifyMember,
    ) -> Result<MemberVerification, Failure>;
}

#[cfg(feature = "http")]
/// A query value, percent-encoded: everything but the unreserved characters.
fn query_value(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// A path segment the Operations API names: an id, refused when it would leave its segment.
fn segment(id: &str) -> Result<&str, Failure> {
    // Only visible ASCII: a space or a line break would leave the request line (after the TC-2
    // review).
    if id.is_empty()
        || id.contains(['/', '?', '#', '%'])
        || !id.bytes().all(|byte| byte.is_ascii_graphic())
        || id == "."
        || id == ".."
    {
        return Err(Failure::usage(format!("`{id}` is not an id")));
    }
    Ok(id)
}

#[cfg(feature = "grpc")]
/// `stream`, its plane and type refused as a REST path segment refuses them, on either
/// transport, so both refuse a malformed name the same way (after the review).
fn checked<'a>(stream: &StreamName<'a>) -> Result<StreamName<'a>, Failure> {
    segment(stream.plane)?;
    segment(stream.stream_type)?;
    Ok(*stream)
}

#[cfg(feature = "http")]
/// The REST path of the stream read `what` of `stream`.
fn stream_path(stream: &StreamName<'_>, what: &str) -> Result<String, Failure> {
    Ok(format!(
        "/host/v1/streams/{}/{}/{what}?resource={}",
        segment(stream.plane)?,
        segment(stream.stream_type)?,
        query_value(stream.resource)
    ))
}

#[cfg(feature = "http")]
fn json(body: &impl serde::Serialize) -> Result<String, Failure> {
    serde_json::to_string(body).map_err(|error| Failure::usage(error.to_string()))
}

/// Connects to an Operations API: `https`/`http` ride REST, `grpcs`/`grpc` gRPC.
pub fn client(
    url: &str,
    tls: &TlsOptions,
    narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
) -> Result<Box<dyn Host>, String> {
    let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;
    if endpoint.is_grpc() {
        #[cfg(feature = "grpc")]
        return Ok(Box::new(GrpcHost(GrpcChannel::connect(
            url, tls, narrator,
        )?)));
        #[cfg(not(feature = "grpc"))]
        return Err(permguard_peer_client::transport::no_grpc(url));
    }
    #[cfg(feature = "http")]
    {
        let client = Client::new(
            std::time::Duration::from_secs(30),
            tls.clone(),
            endpoint.is_tls(),
        )
        .map_err(|error| error.to_string())?
        .with_narrator(narrator);
        Ok(Box::new(RestHost { client, endpoint }))
    }
    #[cfg(not(feature = "http"))]
    return Err(permguard_peer_client::transport::no_http(url));
}

#[cfg(feature = "http")]
struct RestHost {
    client: Client,
    endpoint: Endpoint,
}

#[cfg(feature = "http")]
impl Host for RestHost {
    fn status(&self) -> Result<StatusView, Failure> {
        permguard_peer_client::rest::call(
            &self.client,
            &self.endpoint,
            "GET",
            "/host/v1/status",
            None,
        )
    }

    fn streams(&self) -> Result<StreamList, Failure> {
        self.get("/host/v1/streams")
    }

    fn stream_frontier(&self, stream: &StreamName<'_>) -> Result<Frontier, Failure> {
        self.get(&stream_path(stream, "frontier")?)
    }

    fn stream_signers(&self, stream: &StreamName<'_>) -> Result<SignerList, Failure> {
        self.get(&stream_path(stream, "signers")?)
    }

    fn stream_subscriptions(&self, stream: &StreamName<'_>) -> Result<SubscriptionList, Failure> {
        self.get(&stream_path(stream, "subscriptions")?)
    }

    fn stream_gaps(&self, stream: &StreamName<'_>) -> Result<GapList, Failure> {
        self.get(&stream_path(stream, "gaps")?)
    }

    fn stream_anchors(&self, stream: &StreamName<'_>) -> Result<AnchorList, Failure> {
        self.get(&stream_path(stream, "anchors")?)
    }

    fn identity(&self) -> Result<IdentityView, Failure> {
        permguard_peer_client::rest::call(
            &self.client,
            &self.endpoint,
            "GET",
            "/host/v1/identity",
            None,
        )
    }

    fn credentials(&self) -> Result<CredentialsView, Failure> {
        self.get("/host/v1/credentials")
    }

    fn verify_identity(&self, request: &VerifyIdentity) -> Result<IdentityVerified, Failure> {
        self.post("/host/v1/identity/verify", &json(request)?)
    }

    fn rotate_identity(&self, request: &RotateIdentity) -> Result<IdentityRotated, Failure> {
        self.post_keyed(
            "/host/v1/identity/rotate",
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn plan_authority_trust(&self, request: &PlanAuthorityTrust) -> Result<Planned, Failure> {
        self.post_keyed(
            "/host/v1/authority/trust/plan",
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn run_authority_trust(
        &self,
        request: &RunAuthorityTrust,
    ) -> Result<AuthorityTrusted, Failure> {
        self.post_keyed(
            "/host/v1/authority/trust/run",
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn create_grant(&self, request: &CreateGrant) -> Result<GrantChanged, Failure> {
        self.post_keyed(
            "/host/v1/members/grants",
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn grants(
        &self,
        status: Option<&str>,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<Grants, Failure> {
        let mut query = Vec::new();
        if let Some(status) = status {
            query.push(format!("status={}", query_value(status)));
        }
        if let Some(size) = page_size {
            query.push(format!("page_size={size}"));
        }
        if let Some(token) = page_token {
            query.push(format!("page_token={}", query_value(token)));
        }
        if query.is_empty() {
            self.get("/host/v1/members/grants")
        } else {
            self.get(&format!("/host/v1/members/grants?{}", query.join("&")))
        }
    }

    fn grant(&self, grant_id: &str) -> Result<GrantView, Failure> {
        self.get(&format!("/host/v1/members/grants/{}", segment(grant_id)?))
    }

    fn change_grant(
        &self,
        grant_id: &str,
        change: GrantChangeKind,
        request: &ChangeGrant,
    ) -> Result<GrantChanged, Failure> {
        self.post_keyed(
            &format!(
                "/host/v1/members/grants/{}/{}",
                segment(grant_id)?,
                change.as_str()
            ),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn members(
        &self,
        status: Option<&str>,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<Members, Failure> {
        let mut query = Vec::new();
        if let Some(status) = status {
            query.push(format!("status={}", query_value(status)));
        }
        if let Some(size) = page_size {
            query.push(format!("page_size={size}"));
        }
        if let Some(token) = page_token {
            query.push(format!("page_token={}", query_value(token)));
        }
        if query.is_empty() {
            self.get("/host/v1/members")
        } else {
            self.get(&format!("/host/v1/members?{}", query.join("&")))
        }
    }

    fn member(&self, membership_id: &str) -> Result<MemberView, Failure> {
        self.get(&format!("/host/v1/members/{}", segment(membership_id)?))
    }

    fn approve_member(
        &self,
        membership_id: &str,
        request: &ApproveMember,
    ) -> Result<MemberChanged, Failure> {
        self.post_keyed(
            &format!("/host/v1/members/{}/approve", segment(membership_id)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn change_member(
        &self,
        change: Change,
        membership_id: &str,
        request: &ChangeMember,
    ) -> Result<MemberChanged, Failure> {
        self.post_keyed(
            &format!(
                "/host/v1/members/{}/{}",
                segment(membership_id)?,
                change.verb()
            ),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn change_member_record(
        &self,
        membership_id: &str,
        request: &ChangeMemberRecord,
    ) -> Result<MemberChanged, Failure> {
        self.post_keyed(
            &format!("/host/v1/members/{}/record", segment(membership_id)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn accept_import_gaps(
        &self,
        request: &permguard_host_core::operations::membership::AcceptImportGaps,
    ) -> Result<permguard_host_core::operations::membership::ImportGapsAccepted, Failure> {
        self.post_keyed(
            "/host/v1/imports/gaps/accept",
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn plan_member_revoke(
        &self,
        membership_id: &str,
        request: &PlanMemberRevoke,
    ) -> Result<Planned, Failure> {
        self.post_keyed(
            &format!("/host/v1/members/{}/revoke/plan", segment(membership_id)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn run_member_revoke(
        &self,
        membership_id: &str,
        request: &RunMemberRevoke,
    ) -> Result<MemberChanged, Failure> {
        self.post_keyed(
            &format!("/host/v1/members/{}/revoke/run", segment(membership_id)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn member_sessions(&self, membership_id: &str) -> Result<MemberSessions, Failure> {
        self.get(&format!(
            "/host/v1/members/{}/sessions",
            segment(membership_id)?
        ))
    }

    fn replace_control(&self, request: &ReplaceControl) -> Result<ControlReplaced, Failure> {
        self.post_keyed(
            "/host/v1/memberships/control/replace",
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn release_control(&self, request: &ReleaseControl) -> Result<ControlReleased, Failure> {
        self.post_keyed(
            "/host/v1/memberships/control/release",
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn sync_membership(
        &self,
        membership_id: &str,
        request: &SyncMembership,
    ) -> Result<MemberView, Failure> {
        self.post_keyed(
            &format!("/host/v1/memberships/{}/sync", segment(membership_id)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn verify_member(
        &self,
        membership_id: &str,
        request: &VerifyMember,
    ) -> Result<MemberVerification, Failure> {
        self.post_keyed(
            &format!("/host/v1/members/{}/verify", segment(membership_id)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }
}

#[cfg(feature = "http")]
impl RestHost {
    fn get<T: for<'de> serde::Deserialize<'de>>(&self, path: &str) -> Result<T, Failure> {
        permguard_peer_client::rest::call(&self.client, &self.endpoint, "GET", path, None)
    }

    fn post<T: for<'de> serde::Deserialize<'de>>(
        &self,
        path: &str,
        body: &str,
    ) -> Result<T, Failure> {
        permguard_peer_client::rest::call(&self.client, &self.endpoint, "POST", path, Some(body))
    }

    /// A change, under its idempotency key (`Idempotency-Key`).
    fn post_keyed<T: for<'de> serde::Deserialize<'de>>(
        &self,
        path: &str,
        body: &str,
        idempotency_key: &str,
    ) -> Result<T, Failure> {
        permguard_peer_client::rest::call_keyed(
            &self.client,
            &self.endpoint,
            "POST",
            path,
            Some(body),
            idempotency_key,
        )
    }
}

#[cfg(feature = "grpc")]
struct GrpcHost(GrpcChannel);

#[cfg(feature = "grpc")]
impl Host for GrpcHost {
    fn streams(&self) -> Result<StreamList, Failure> {
        let answer = self
            .0
            .run(
                "ListStreams",
                self.streams_client()
                    .list_streams(stream_proto::ListStreamsRequest {}),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(StreamList {
            streams: answer
                .streams
                .into_iter()
                .map(|stream| StreamView {
                    plane: stream.plane,
                    stream_type: stream.stream_type,
                    version: stream.version,
                    role: stream.role,
                    retention: stream.retention,
                    ring: stream.ring,
                    task: stream.task,
                    resources: stream
                        .resources
                        .into_iter()
                        .map(|resource| ResourceState {
                            resource: resource.resource,
                            state: resource.state,
                            collected: resource.collected,
                        })
                        .collect(),
                })
                .collect(),
        })
    }

    fn stream_frontier(&self, stream: &StreamName<'_>) -> Result<Frontier, Failure> {
        let stream = &checked(stream)?;
        let answer = self
            .0
            .run(
                "GetStreamFrontier",
                self.streams_client()
                    .get_stream_frontier(stream_proto::GetStreamFrontierRequest {
                        plane: stream.plane.to_owned(),
                        stream_type: stream.stream_type.to_owned(),
                        resource: stream.resource.to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(Frontier {
            resource: answer.resource,
            producer: answer
                .producer
                .into_iter()
                .map(|run| ProducerRun {
                    run: run.run,
                    ended: run.ended,
                    last_seq: run.last_seq,
                    sealed: run.sealed,
                    acknowledged: run.acknowledged,
                    low_watermark: run.low_watermark,
                })
                .collect(),
            consumer: answer
                .consumer
                .into_iter()
                .map(|run| {
                    Ok(ConsumerRun {
                        producer: id_of("a producer", &run.producer, HostId::parse_hex)?,
                        run: run.run,
                        acked: run.acked,
                        oldest_retained: run.oldest_retained,
                    })
                })
                .collect::<Result<_, Failure>>()?,
        })
    }

    fn stream_signers(&self, stream: &StreamName<'_>) -> Result<SignerList, Failure> {
        let stream = &checked(stream)?;
        let answer = self
            .0
            .run(
                "ListStreamSigners",
                self.streams_client()
                    .list_stream_signers(stream_proto::ListStreamSignersRequest {
                        plane: stream.plane.to_owned(),
                        stream_type: stream.stream_type.to_owned(),
                        resource: stream.resource.to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(SignerList {
            runs: answer
                .runs
                .into_iter()
                .map(|run| {
                    Ok(RunSigners {
                        role: run.role,
                        producer: id_of("a producer", &run.producer, HostId::parse_hex)?,
                        run: run.run,
                        spans: run
                            .spans
                            .into_iter()
                            .map(|span| SpanView {
                                from_seq: span.from_seq,
                                kid: span.kid,
                                jwk: span.jwk,
                            })
                            .collect(),
                    })
                })
                .collect::<Result<_, Failure>>()?,
        })
    }

    fn stream_subscriptions(&self, stream: &StreamName<'_>) -> Result<SubscriptionList, Failure> {
        let stream = &checked(stream)?;
        let answer = self
            .0
            .run(
                "ListStreamSubscriptions",
                self.streams_client().list_stream_subscriptions(
                    stream_proto::ListStreamSubscriptionsRequest {
                        plane: stream.plane.to_owned(),
                        stream_type: stream.stream_type.to_owned(),
                        resource: stream.resource.to_owned(),
                    },
                ),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(SubscriptionList {
            subscriptions: answer
                .subscriptions
                .into_iter()
                .map(|subscription| SubscriptionView {
                    membership: subscription.membership,
                    task: subscription.task,
                    required: subscription.required,
                    state: subscription.state,
                    reason: subscription.reason,
                    acked: subscription
                        .acked
                        .into_iter()
                        .map(|ack| RunAck {
                            run: ack.run,
                            acked: ack.acked,
                        })
                        .collect(),
                })
                .collect(),
        })
    }

    fn stream_gaps(&self, stream: &StreamName<'_>) -> Result<GapList, Failure> {
        let stream = &checked(stream)?;
        let answer = self
            .0
            .run(
                "ListStreamGaps",
                self.streams_client()
                    .list_stream_gaps(stream_proto::ListStreamGapsRequest {
                        plane: stream.plane.to_owned(),
                        stream_type: stream.stream_type.to_owned(),
                        resource: stream.resource.to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(GapList {
            gaps: answer
                .gaps
                .into_iter()
                .map(|gap| {
                    Ok(GapEntry {
                        role: gap.role,
                        producer: id_of("a producer", &gap.producer, HostId::parse_hex)?,
                        run: gap.run,
                        low_watermark: gap.low_watermark,
                    })
                })
                .collect::<Result<_, Failure>>()?,
        })
    }

    fn stream_anchors(&self, stream: &StreamName<'_>) -> Result<AnchorList, Failure> {
        let stream = &checked(stream)?;
        let answer = self
            .0
            .run(
                "ListStreamAnchors",
                self.streams_client()
                    .list_stream_anchors(stream_proto::ListStreamAnchorsRequest {
                        plane: stream.plane.to_owned(),
                        stream_type: stream.stream_type.to_owned(),
                        resource: stream.resource.to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(AnchorList {
            anchors: answer
                .anchors
                .into_iter()
                .map(|anchor| {
                    Ok(AnchorView {
                        role: anchor.role,
                        producer: id_of("a producer", &anchor.producer, HostId::parse_hex)?,
                        run: anchor.run,
                        through: anchor.through,
                        low_watermark: anchor.low_watermark,
                        terminal_head: anchor.terminal_head,
                        covering: anchor.covering,
                        anchor: URL_SAFE_NO_PAD.encode(anchor.anchor),
                    })
                })
                .collect::<Result<_, Failure>>()?,
        })
    }

    fn status(&self) -> Result<StatusView, Failure> {
        let mut client =
            proto::operations_service_client::OperationsServiceClient::new(self.0.channel());
        let answer = self
            .0
            .run("GetStatus", client.get_status(proto::GetStatusRequest {}))
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(status_of(answer))
    }

    fn identity(&self) -> Result<IdentityView, Failure> {
        let mut client =
            proto::identity_service_client::IdentityServiceClient::new(self.0.channel());
        let answer = self
            .0
            .run(
                "GetIdentity",
                client.get_identity(proto::GetIdentityRequest {}),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        // REST carries bytes as base64url without padding; the view is that spelling on both.
        Ok(IdentityView {
            host_id: id_of("a Host", &answer.host_id, HostId::parse_hyphenated)?,
            epoch: answer.epoch,
            fingerprint: answer.fingerprint,
            first_fingerprint: answer.first_fingerprint,
            document: URL_SAFE_NO_PAD.encode(answer.document),
            successions: answer
                .successions
                .iter()
                .map(|record| URL_SAFE_NO_PAD.encode(record))
                .collect(),
            first_public_key: URL_SAFE_NO_PAD.encode(answer.first_public_key),
            protocol_versions: answer.protocol_versions,
        })
    }

    fn credentials(&self) -> Result<CredentialsView, Failure> {
        let mut client =
            proto::identity_service_client::IdentityServiceClient::new(self.0.channel());
        let answer = self
            .0
            .run(
                "ListCredentials",
                client.list_credentials(proto::ListCredentialsRequest {}),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(CredentialsView {
            credentials: answer
                .credentials
                .into_iter()
                .map(|held| CredentialView {
                    space: held.space,
                    identifier: held.identifier,
                    kind: held.kind,
                    key: held.key,
                    issuer: held.issuer,
                    expires: held.expires,
                    x5t_s256: held.x5t_s256,
                    spiffe_id: held.spiffe_id,
                })
                .collect(),
        })
    }

    fn verify_identity(&self, request: &VerifyIdentity) -> Result<IdentityVerified, Failure> {
        let answer = self
            .0
            .run(
                "VerifyIdentity",
                self.members_client()
                    .verify_identity(membership_proto::VerifyIdentityRequest {
                        address: request.address.clone(),
                        identifier: request.identifier.clone(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(IdentityVerified {
            identifier: answer.identifier,
            host_id: id_of("a Host", &answer.host_id, HostId::parse_hyphenated)?,
            epoch: answer.epoch,
            fingerprint: answer.fingerprint,
            first_fingerprint: answer.first_fingerprint,
            verified: answer.verified,
        })
    }

    fn rotate_identity(&self, request: &RotateIdentity) -> Result<IdentityRotated, Failure> {
        let mut client =
            proto::identity_service_client::IdentityServiceClient::new(self.0.channel());
        let answer = self
            .0
            .run(
                "RotateIdentity",
                client.rotate_identity(proto::RotateIdentityRequest {
                    idempotency_key: request.idempotency.given().to_owned(),
                    expected_epoch: request.expected_epoch,
                }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(IdentityRotated {
            receipt: map::receipt(answer.receipt),
            succession: map::b64(&answer.succession),
        })
    }

    fn plan_authority_trust(&self, request: &PlanAuthorityTrust) -> Result<Planned, Failure> {
        let mut client =
            proto::identity_service_client::IdentityServiceClient::new(self.0.channel());
        let answer = self
            .0
            .run(
                "PlanAuthorityTrust",
                client.plan_authority_trust(proto::PlanAuthorityTrustRequest {
                    idempotency_key: request.idempotency.given().to_owned(),
                    identity: request.identity.clone(),
                    reason: request.reason.clone(),
                }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(map::planned(
            answer.plan_id,
            answer.plan_digest,
            answer.expires,
            answer.revision,
            &answer.receipt,
            answer.approvals_required,
        ))
    }

    fn run_authority_trust(
        &self,
        request: &RunAuthorityTrust,
    ) -> Result<AuthorityTrusted, Failure> {
        let receipt = map::raw(&request.receipt).map_err(Failure::usage)?;
        let mut client =
            proto::identity_service_client::IdentityServiceClient::new(self.0.channel());
        let answer = self
            .0
            .run(
                "RunAuthorityTrust",
                client.run_authority_trust(proto::RunAuthorityTrustRequest {
                    idempotency_key: request.idempotency.given().to_owned(),
                    receipt,
                }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(AuthorityTrusted {
            receipt: map::receipt(answer.receipt),
            identity: answer.identity,
            previous: answer.previous,
        })
    }

    fn create_grant(&self, request: &CreateGrant) -> Result<GrantChanged, Failure> {
        let answer = self
            .0
            .run(
                "CreateGrant",
                self.grants_client()
                    .create_grant(membership_proto::CreateGrantRequest {
                        parent: request.parent.clone(),
                        prefix: request.prefix.clone(),
                        selector: request.selector.clone(),
                        tasks: request.tasks.iter().map(map::task_out).collect(),
                        approval: request.approval.clone(),
                        auto_approve_limit: request.auto_approve_limit,
                        max_instances: request.max_instances,
                        max_depth: request.max_depth,
                        expires: request.expires.clone(),
                        min_assurance: request.min_assurance.clone(),
                        idempotency_key: request.idempotency.given().to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(grant_changed_in(answer))
    }

    fn grants(
        &self,
        status: Option<&str>,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<Grants, Failure> {
        let answer = self
            .0
            .run(
                "ListGrants",
                self.grants_client()
                    .list_grants(membership_proto::ListGrantsRequest {
                        status: status.unwrap_or_default().to_owned(),
                        page_size: page_size.unwrap_or_default(),
                        page_token: page_token.unwrap_or_default().to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(Grants {
            grants: answer.grants.into_iter().map(grant_in).collect(),
            next_page_token: answer.next_page_token,
        })
    }

    fn grant(&self, grant_id: &str) -> Result<GrantView, Failure> {
        let answer = self
            .0
            .run(
                "GetGrant",
                self.grants_client()
                    .get_grant(membership_proto::GetGrantRequest {
                        grant_id: grant_id.to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(grant_in(answer.grant.unwrap_or_default()))
    }

    fn change_grant(
        &self,
        grant_id: &str,
        change: GrantChangeKind,
        request: &ChangeGrant,
    ) -> Result<GrantChanged, Failure> {
        let asked = membership_proto::GrantChangeRequest {
            grant_id: grant_id.to_owned(),
            expected_revision: request.expected_revision,
            idempotency_key: request.idempotency.given().to_owned(),
        };
        let mut client = self.grants_client();
        let answer = match change {
            GrantChangeKind::Suspend => self.0.run("SuspendGrant", client.suspend_grant(asked)),
            GrantChangeKind::Resume => self.0.run("ResumeGrant", client.resume_grant(asked)),
            GrantChangeKind::Revoke => self.0.run("RevokeGrant", client.revoke_grant(asked)),
        }
        .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(grant_changed_in(answer))
    }

    fn members(
        &self,
        status: Option<&str>,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<Members, Failure> {
        let answer = self
            .0
            .run(
                "ListMembers",
                self.members_client()
                    .list_members(membership_proto::ListMembersRequest {
                        status: status.unwrap_or_default().to_owned(),
                        page_size: page_size.unwrap_or_default(),
                        page_token: page_token.unwrap_or_default().to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(Members {
            members: answer
                .members
                .into_iter()
                .map(map::member_in)
                .collect::<Result<_, _>>()?,
            next_page_token: answer.next_page_token,
        })
    }

    fn member(&self, membership_id: &str) -> Result<MemberView, Failure> {
        let answer = self
            .0
            .run(
                "GetMember",
                self.members_client()
                    .get_member(membership_proto::GetMemberRequest {
                        membership_id: membership_id.to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        map::member_in(answer.member.unwrap_or_default())
    }

    fn approve_member(
        &self,
        membership_id: &str,
        request: &ApproveMember,
    ) -> Result<MemberChanged, Failure> {
        let assurance = request
            .assurance
            .as_ref()
            .map(|offer| {
                Ok::<_, Failure>(membership_proto::AssuranceOffer {
                    approvals: offer
                        .approvals
                        .iter()
                        .map(|approval| membership_proto::OperatorApproval {
                            control: approval.control.clone(),
                            reason: approval.reason.clone(),
                            expires_at: approval.expires_at.clone(),
                        })
                        .collect(),
                    evidence: offer
                        .evidence
                        .iter()
                        .map(|item| {
                            Ok(membership_proto::AttestationEvidence {
                                verifier: item.verifier.clone(),
                                evidence: map::raw(&item.evidence).map_err(Failure::usage)?,
                            })
                        })
                        .collect::<Result<_, Failure>>()?,
                })
            })
            .transpose()?;
        let answer = self
            .0
            .run(
                "ApproveMember",
                self.members_client()
                    .approve_member(membership_proto::ApproveMemberRequest {
                        membership_id: membership_id.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                        expected_revision: request.expected_revision,
                        narrow: request.narrow.as_ref().map(map::scope_out),
                        lease_policy: request.lease_policy.as_ref().map(map::lease_out),
                        assurance,
                        name: request.name.clone(),
                        groups: request
                            .groups
                            .clone()
                            .map(|names| membership_proto::MemberGroups { names }),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(map::changed(
            answer.answer,
            answer.status,
            answer.epoch,
            &answer.manifest,
        ))
    }

    fn change_member(
        &self,
        change: Change,
        membership_id: &str,
        request: &ChangeMember,
    ) -> Result<MemberChanged, Failure> {
        let mut client = self.members_client();
        let (id, idempotency_key, revision, reason) = (
            membership_id.to_owned(),
            request.idempotency.given().to_owned(),
            request.expected_revision,
            request.reason.clone(),
        );
        let answer = match change {
            Change::Reject => self
                .0
                .run(
                    "RejectMember",
                    client.reject_member(membership_proto::RejectMemberRequest {
                        membership_id: id,
                        idempotency_key,
                        expected_revision: revision,
                        reason,
                    }),
                )
                .map(|a| (a.answer, a.status, a.epoch, a.manifest)),
            Change::Suspend => self
                .0
                .run(
                    "SuspendMember",
                    client.suspend_member(membership_proto::SuspendMemberRequest {
                        membership_id: id,
                        idempotency_key,
                        expected_revision: revision,
                        reason,
                    }),
                )
                .map(|a| (a.answer, a.status, a.epoch, a.manifest)),
            Change::Resume => self
                .0
                .run(
                    "ResumeMember",
                    client.resume_member(membership_proto::ResumeMemberRequest {
                        membership_id: id,
                        idempotency_key,
                        expected_revision: revision,
                        reason,
                    }),
                )
                .map(|a| (a.answer, a.status, a.epoch, a.manifest)),
            Change::Fence => self
                .0
                .run(
                    "FenceMember",
                    client.fence_member(membership_proto::FenceMemberRequest {
                        membership_id: id,
                        idempotency_key,
                        expected_revision: revision,
                        reason,
                    }),
                )
                .map(|a| (a.answer, a.status, a.epoch, a.manifest)),
        }
        .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(map::changed(answer.0, answer.1, answer.2, &answer.3))
    }

    fn change_member_record(
        &self,
        membership_id: &str,
        request: &ChangeMemberRecord,
    ) -> Result<MemberChanged, Failure> {
        let answer = self
            .0
            .run(
                "ChangeMemberRecord",
                self.members_client().change_member_record(
                    membership_proto::ChangeMemberRecordRequest {
                        membership_id: membership_id.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                        expected_revision: request.expected_revision,
                        name: request.name.clone(),
                        groups: request
                            .groups
                            .clone()
                            .map(|names| membership_proto::MemberGroups { names }),
                    },
                ),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(map::changed(
            answer.answer,
            answer.status,
            answer.epoch,
            &answer.manifest,
        ))
    }

    fn accept_import_gaps(
        &self,
        request: &permguard_host_core::operations::membership::AcceptImportGaps,
    ) -> Result<permguard_host_core::operations::membership::ImportGapsAccepted, Failure> {
        let answer = self
            .0
            .run(
                "AcceptImportGaps",
                self.members_client().accept_import_gaps(
                    membership_proto::AcceptImportGapsRequest {
                        idempotency_key: request.idempotency.given().to_owned(),
                        resource: request.resource.clone(),
                        origin: request.origin.clone(),
                        run: request.run.clone(),
                        reason: request.reason.clone(),
                    },
                ),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(
            permguard_host_core::operations::membership::ImportGapsAccepted {
                receipt: map::receipt(answer.receipt),
                accepted: answer.accepted,
            },
        )
    }

    fn plan_member_revoke(
        &self,
        membership_id: &str,
        request: &PlanMemberRevoke,
    ) -> Result<Planned, Failure> {
        let answer = self
            .0
            .run(
                "PlanMemberRevoke",
                self.members_client().plan_member_revoke(
                    membership_proto::PlanMemberRevokeRequest {
                        membership_id: membership_id.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                        reason: request.reason.clone(),
                        expected_revision: request.expected_revision,
                    },
                ),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(map::planned(
            answer.plan_id,
            answer.plan_digest,
            answer.expires,
            answer.revision,
            &answer.receipt,
            answer.approvals_required,
        ))
    }

    fn run_member_revoke(
        &self,
        membership_id: &str,
        request: &RunMemberRevoke,
    ) -> Result<MemberChanged, Failure> {
        let receipt = map::raw(&request.receipt).map_err(Failure::usage)?;
        let answer = self
            .0
            .run(
                "RunMemberRevoke",
                self.members_client()
                    .run_member_revoke(membership_proto::RunMemberRevokeRequest {
                        membership_id: membership_id.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                        receipt,
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(map::changed(
            answer.answer,
            answer.status,
            answer.epoch,
            &answer.manifest,
        ))
    }

    fn member_sessions(&self, membership_id: &str) -> Result<MemberSessions, Failure> {
        let answer = self
            .0
            .run(
                "ListMemberSessions",
                self.members_client().list_member_sessions(
                    membership_proto::ListMemberSessionsRequest {
                        membership_id: membership_id.to_owned(),
                    },
                ),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(MemberSessions {
            sessions: answer.sessions.into_iter().map(map::session_in).collect(),
        })
    }

    fn replace_control(&self, request: &ReplaceControl) -> Result<ControlReplaced, Failure> {
        let answer = self
            .0
            .run(
                "ReplaceControl",
                self.members_client()
                    .replace_control(membership_proto::ReplaceControlRequest {
                        idempotency_key: request.idempotency.given().to_owned(),
                        reason: request.reason.clone(),
                        drain_timeout_seconds: request.drain_timeout_seconds,
                        abandon_unshipped: request.abandon_unshipped,
                        space: request.space.clone(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(ControlReplaced {
            ended: answer
                .ended
                .into_iter()
                .map(map::ended_in)
                .collect::<Result<_, _>>()?,
            abandoned: answer
                .abandoned
                .into_iter()
                .map(|stream| StreamAbandoned {
                    stream: stream.stream,
                    resource: stream.resource,
                    tail: stream.tail,
                    acknowledged_through: stream.acknowledged_through,
                })
                .collect(),
            joined: answer
                .joined
                .into_iter()
                .map(map::member_in)
                .collect::<Result<_, _>>()?,
        })
    }

    fn release_control(&self, request: &ReleaseControl) -> Result<ControlReleased, Failure> {
        let answer = self
            .0
            .run(
                "ReleaseControl",
                self.members_client()
                    .release_control(membership_proto::ReleaseControlRequest {
                        idempotency_key: request.idempotency.given().to_owned(),
                        reason: request.reason.clone(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(ControlReleased {
            ended: answer
                .ended
                .into_iter()
                .map(map::ended_in)
                .collect::<Result<_, _>>()?,
        })
    }

    fn sync_membership(
        &self,
        membership_id: &str,
        request: &SyncMembership,
    ) -> Result<MemberView, Failure> {
        let answer = self
            .0
            .run(
                "SyncMembership",
                self.members_client()
                    .sync_membership(membership_proto::SyncMembershipRequest {
                        membership_id: membership_id.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        map::member_in(answer.member.unwrap_or_default())
    }

    fn verify_member(
        &self,
        membership_id: &str,
        request: &VerifyMember,
    ) -> Result<MemberVerification, Failure> {
        let answer = self
            .0
            .run(
                "VerifyMember",
                self.members_client()
                    .verify_member(membership_proto::VerifyMemberRequest {
                        membership_id: membership_id.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(MemberVerification {
            receipt: map::receipt(answer.receipt),
            membership_id: answer.membership_id,
            status: answer.status,
            scheduled_at: answer.scheduled_at,
            member: map::member_in(answer.member.unwrap_or_default())?,
        })
    }
}

#[cfg(feature = "grpc")]
impl GrpcHost {
    fn members_client(
        &self,
    ) -> membership_proto::membership_service_client::MembershipServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        membership_proto::membership_service_client::MembershipServiceClient::new(self.0.channel())
    }

    fn grants_client(
        &self,
    ) -> membership_proto::grant_service_client::GrantServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        membership_proto::grant_service_client::GrantServiceClient::new(self.0.channel())
    }

    fn streams_client(
        &self,
    ) -> stream_proto::stream_service_client::StreamServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        stream_proto::stream_service_client::StreamServiceClient::new(self.0.channel())
    }

    fn evidence_client(
        &self,
    ) -> proto::evidence_service_client::EvidenceServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        proto::evidence_service_client::EvidenceServiceClient::new(self.0.channel())
    }
}

#[cfg(feature = "grpc")]
/// The status view a `GetStatusResponse` means, field for field.
fn status_of(answer: proto::GetStatusResponse) -> StatusView {
    let assurance = answer.assurance.unwrap_or_default();
    let peer_sessions = answer.peer_sessions.unwrap_or_default();
    StatusView {
        live: answer.live,
        ready: answer.ready,
        state: answer.state,
        degraded: answer
            .degraded
            .into_iter()
            .map(|degraded| DegradedView {
                capability: degraded.capability,
                reason: degraded.reason,
            })
            .collect(),
        components: answer
            .components
            .into_iter()
            .map(|component| ComponentView {
                component: component.component,
                kind: component.kind,
                state: component.state,
                required: component.required,
                stalled_since: component.stalled_since,
                last_success: component.last_success,
                next_attempt: component.next_attempt,
                reason: component.reason,
            })
            .collect(),
        assurance: Assurance {
            profile: assurance.profile,
            enforcement: assurance.enforcement,
            added_controls: assurance.added_controls,
            relaxations: assurance.relaxations,
            // A Host that predates the field is federated: every Host was.
            trust: if assurance.trust.is_empty() {
                permguard_core::trust::HostTrust::Federated
                    .as_str()
                    .to_owned()
            } else {
                assurance.trust
            },
            not_in_force: assurance.not_in_force,
        },
        peer_sessions: PeerSessionsView {
            served: peer_sessions.served,
            reason: peer_sessions.reason,
        },
        listeners: answer
            .listeners
            .into_iter()
            .map(|listener| ListenerView {
                name: listener.name,
                class: listener.class,
                authentication: listener.authentication,
                tls_min_version: listener.tls_min_version,
            })
            .collect(),
        storage: answer.storage.map(|storage| StorageView {
            qualification: storage.qualification,
            evidence: storage.evidence,
        }),
    }
}

/// Which change of a grant a call asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantChangeKind {
    Suspend,
    Resume,
    Revoke,
}

impl GrantChangeKind {
    /// The route's last segment.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Resume => "resume",
            Self::Revoke => "revoke",
        }
    }
}

#[cfg(feature = "grpc")]
fn grant_in(grant: membership_proto::Grant) -> GrantView {
    GrantView {
        grant_id: grant.grant_id,
        parent: grant.parent,
        prefix: grant.prefix,
        selector: grant.selector,
        tasks: grant.tasks.into_iter().map(map::task_in).collect(),
        approval: grant.approval,
        auto_approve_limit: grant.auto_approve_limit,
        max_instances: grant.max_instances,
        max_depth: grant.max_depth,
        expires: grant.expires,
        min_assurance: grant.min_assurance,
        status: grant.status,
        revision: grant.revision,
        created_at: grant.created_at,
        created_by: grant.created_by,
        issuer: grant.issuer,
    }
}

/// Every membership of `status`, every page of `GET /host/v1/members` read in turn.
pub fn every_member(host: &dyn Host, status: Option<&str>) -> Result<Members, Failure> {
    let mut members = Vec::new();
    let mut page_token = String::new();
    loop {
        let page = host.members(
            status,
            None,
            (!page_token.is_empty()).then_some(page_token.as_str()),
        )?;
        members.extend(page.members);
        if page.next_page_token.is_empty() {
            return Ok(Members {
                members,
                next_page_token: String::new(),
            });
        }
        page_token = page.next_page_token;
    }
}

#[cfg(feature = "grpc")]
fn grant_changed_in(answer: membership_proto::GrantResponse) -> GrantChanged {
    GrantChanged {
        answer: map::answer_in(answer.answer),
        grant: grant_in(answer.grant.unwrap_or_default()),
        grants_affected: answer.grants_affected,
        memberships_affected: answer.memberships_affected,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// WP-5.7b: a stream read's path keeps the resource inside its query value whatever it
    /// holds, and refuses a plane or type that is not one path segment.
    #[test]
    fn a_stream_path_escapes_the_resource_and_refuses_a_bad_name() {
        let stream = StreamName {
            plane: "data",
            stream_type: "decisions",
            resource: "plane/data/tenant/platform/profile/native/zone/z%1/ledger/l#1?x=&y",
        };
        assert_eq!(
            stream_path(&stream, "frontier").expect("a path"),
            "/host/v1/streams/data/decisions/frontier?resource=plane%2Fdata%2Ftenant%2Fplatform%2Fprofile%2Fnative%2Fzone%2Fz%251%2Fledger%2Fl%231%3Fx%3D%26y"
        );
        for plane in ["a/b", "..", "", "a%2Fb", "a?b", "a b", "a\r\nX: y", "à"] {
            let bad = StreamName { plane, ..stream };
            assert!(stream_path(&bad, "frontier").is_err(), "{plane}");
            assert!(checked(&bad).is_err(), "{plane}");
        }
        assert!(
            checked(&StreamName {
                stream_type: "x#y",
                ..stream
            })
            .is_err()
        );
    }
}
