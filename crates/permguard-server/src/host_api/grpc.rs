// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC binding of the Operations API: `permguard.host.v1`, each served rpc one call into the
//! facade, the same facade the REST routes call. An rpc of the contract no package serves yet is
//! `UNIMPLEMENTED`, the protocol's own word for it, where REST has no route.

use std::sync::Arc;

use tonic::{Request, Response, Status};

use permguard_core::{Disclosure, Refusal};
use permguard_host::api::members::MembershipsApi;
use permguard_host::api::{self, HostApi};
use permguard_host::blocking::Blocking;

use super::WIRE;
use super::v1;
use super::v1::identity_service_server::IdentityService;
use super::v1::key_service_server::KeyService;
use super::v1::operations_service_server::OperationsService;
use super::v1::registration_service_server::RegistrationService;
use super::v1::shared_plane_service_server::SharedPlaneService;

mod evidence;
mod members;

type Answer<T> = Result<Response<T>, Status>;

/// What every rpc reaches: the Host's facade and how much a refusal says.
#[derive(Clone)]
pub struct Served {
    api: Arc<HostApi>,
    disclosure: Disclosure,
    /// Whether these services are the Peer API's, the one listener that serves the PeerChannel
    /// (`req1-iam-community.md` APIs): the Operations API refuses it.
    peer_api: bool,
    /// The store pool the listener's blocking calls, and its peer sessions' frames, run in
    /// (req5 P8, P10).
    pool: Blocking,
}

impl Served {
    /// The services over `api`, refusing as `disclosure` allows, their blocking calls in `pool`. For
    /// the composition and tests.
    pub fn new(api: Arc<HostApi>, disclosure: Disclosure, pool: Blocking) -> Self {
        Self {
            api,
            disclosure,
            peer_api: false,
            pool,
        }
    }

    /// The same services as the Peer API serves them: the PeerChannel answers.
    pub fn on_the_peer_api(mut self) -> Self {
        self.peer_api = true;
        self
    }

    fn refuse(&self, refusal: Refusal) -> Status {
        WIRE.grpc_refusal(&refusal, self.disclosure)
    }

    /// Runs `call` on the facade off the async workers, in the listener's store pool (WP-7.8,
    /// req5 P8), refusing as any call does: a full pool sheds it, `overloaded` (503); a call that
    /// panicked is `internal`, with the class and code every refusal carries.
    async fn blocking<T: Send + 'static>(
        &self,
        call: impl FnOnce(&HostApi) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Status> {
        self.pool
            .call(self.component(), &self.api, call)
            .await
            .map_err(|refusal| self.refuse(refusal))
    }

    /// [`Served::blocking`] for a facade call that awaits between its store calls: it runs to its
    /// end on a thread of the listener's store pool, so none of its store calls runs on an async
    /// worker.
    async fn awaited<T, F, Fut>(&self, call: F) -> Result<T, Status>
    where
        T: Send + 'static,
        F: FnOnce(Arc<HostApi>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, Refusal>>,
    {
        self.pool
            .call_to_end(self.component(), &self.api, call)
            .await
            .map_err(|refusal| self.refuse(refusal))
    }

    /// The listener these services answer on, as its records name it.
    fn component(&self) -> &'static str {
        if self.peer_api {
            super::PEER_COMPONENT
        } else {
            super::COMPONENT
        }
    }
}

/// What the rpcs of the memberships reach: theirs, beside the Host's.
#[derive(Clone)]
pub struct ServedMemberships {
    host: Served,
    memberships: Arc<MembershipsApi>,
}

impl ServedMemberships {
    /// The services of `memberships`, served as `host` is.
    pub fn new(host: Served, memberships: Arc<MembershipsApi>) -> Self {
        Self { host, memberships }
    }

    /// [`Served::blocking`] on the memberships.
    async fn on_memberships<T: Send + 'static>(
        &self,
        call: impl FnOnce(&MembershipsApi) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Status> {
        self.host
            .pool
            .call(self.host.component(), &self.memberships, call)
            .await
            .map_err(|refusal| self.host.refuse(refusal))
    }

    /// [`Served::awaited`] on the memberships.
    async fn awaited_on_memberships<T, F, Fut>(&self, call: F) -> Result<T, Status>
    where
        T: Send + 'static,
        F: FnOnce(Arc<MembershipsApi>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<T, Refusal>>,
    {
        self.host
            .pool
            .call_to_end(self.host.component(), &self.memberships, call)
            .await
            .map_err(|refusal| self.host.refuse(refusal))
    }
}

/// What the rpcs of the identity reach: the Host's, and the memberships whose sessions the
/// PeerChannel carries.
#[derive(Clone)]
pub struct ServedIdentity {
    host: Served,
    /// `None` on a Host that has none: it serves no PeerChannel.
    memberships: Option<ServedMemberships>,
}

impl ServedIdentity {
    /// The identity of `host`, its PeerChannel over `memberships` when it has them.
    pub fn new(host: Served, memberships: Option<ServedMemberships>) -> Self {
        Self { host, memberships }
    }
}

/// Bytes gRPC carries raw, as the facade reads them: base64url.
fn b64(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The bytes of a member the facade answers base64url, as gRPC carries them.
fn raw(text: &str) -> Result<Vec<u8>, Status> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|error| Status::internal(format!("a member did not decode: {error}")))
}

/// A ring's public set as gRPC carries it.
fn ring_out(
    view: permguard_host_core::operations::host::RingView,
) -> Result<v1::GetKeyRingResponse, Status> {
    Ok(v1::GetKeyRingResponse {
        ring: view.ring,
        epoch: view.epoch,
        digest: view.digest,
        binding: view.binding.as_deref().map(raw).transpose()?,
        cache_max_age: view.cache_max_age,
        keys: view
            .keys
            .into_iter()
            .map(|key| v1::Jwk {
                kid: key.kid,
                kty: key.kty,
                crv: key.crv,
                x: key.x,
                y: key.y,
                alg: key.alg,
                r#use: key.usage,
            })
            .collect(),
    })
}

/// Where each key of a ring stands, as gRPC carries it (BUG-0439).
fn key_states_out(
    states: permguard_host_core::operations::host::RingKeyStates,
) -> v1::GetKeyRingStatesResponse {
    v1::GetKeyRingStatesResponse {
        ring: states.ring,
        epoch: states.epoch,
        keys: states
            .keys
            .into_iter()
            .map(|key| v1::KeyState {
                kid: key.kid,
                state: key.state,
                prepublished_at: key.prepublished_at,
                due_at: key.due_at,
                activated_at: key.activated_at,
                retired_at: key.retired_at,
                revoked_at: key.revoked_at,
            })
            .collect(),
        archived: states.archived,
    }
}

/// One plan of the plans store as gRPC carries it.
fn plan_out(
    plan: permguard_host_core::operations::host::PlanView,
) -> Result<v1::OperationPlan, Status> {
    Ok(v1::OperationPlan {
        plan_id: plan.plan_id,
        operation: plan.operation,
        target: plan.target,
        revision: plan.revision,
        principal: plan.principal,
        plan_digest: plan.plan_digest,
        expires: plan.expires,
        approvals_required: plan.approvals_required,
        approvals: plan
            .approvals
            .into_iter()
            .map(|approval| {
                Ok(v1::OperationPlanApproval {
                    principal: approval.principal,
                    approved_at: approval.approved_at,
                    approval: raw(&approval.approval)?,
                    lapsed: approval.lapsed,
                })
            })
            .collect::<Result<_, Status>>()?,
        status: plan.status,
        receipt: raw(&plan.receipt)?,
    })
}

fn receipt(receipt: permguard_host_core::operations::host::Receipt) -> v1::Receipt {
    v1::Receipt {
        operation_id: receipt.operation_id,
        revision: receipt.revision,
        audit: Some(v1::AuditReference {
            trail: receipt.audit.trail,
            seq: receipt.audit.seq,
            digest: receipt.audit.digest,
        }),
    }
}

/// A garbage-collection report as gRPC carries it (WP-7.11b).
fn gc_report(report: permguard_host_core::operations::host::Report) -> v1::GcReport {
    v1::GcReport {
        entries: report
            .entries
            .into_iter()
            .map(|entry| v1::GcEntry {
                resource: entry.resource,
                candidates: entry.candidates,
                candidate_bytes: entry.candidate_bytes,
                removed: entry.removed,
                removed_bytes: entry.removed_bytes,
                kept: entry
                    .kept
                    .into_iter()
                    .map(|kept| v1::GcKept {
                        reason: kept.reason,
                        count: kept.count,
                    })
                    .collect(),
            })
            .collect(),
        resumes_at: report.resumes_at,
        skipped: report.skipped,
        omitted: report.omitted,
    }
}

fn blank(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// Key registration at a Control Plane of this Host, on the Peer API alone (`req1-iam-community.md`
/// Memberships, step 3): the same facade as the REST routes, the credential key the certificate
/// the connection showed.
#[tonic::async_trait]
impl RegistrationService for Served {
    async fn challenge(
        &self,
        request: Request<v1::RegistrationChallengeRequest>,
    ) -> Answer<v1::RegistrationChallengeResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let answered = self
            .blocking(move |api| api.registration_challenge(&actor))
            .await?;
        Ok(Response::new(v1::RegistrationChallengeResponse {
            challenge: answered.challenge,
        }))
    }

    async fn enroll(
        &self,
        request: Request<v1::EnrollHostRequest>,
    ) -> Answer<v1::EnrollHostResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let enroll = api::registrations::EnrollHost {
            enrollment: b64(&request.into_inner().enrollment),
        };
        let answered = self
            .blocking(move |api| api.enroll_host(&actor, enroll))
            .await?;
        Ok(Response::new(v1::EnrollHostResponse {
            revision: answered.revision,
        }))
    }

    async fn register(
        &self,
        request: Request<v1::RegisterKeysRequest>,
    ) -> Answer<v1::RegisterKeysResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let peer = request
            .extensions()
            .get::<Arc<permguard_core::PeerIdentity>>()
            .cloned();
        let register = api::registrations::RegisterKeys {
            registration: b64(&request.into_inner().registration),
        };
        let answered = self
            .blocking(move |api| api.register_keys(&actor, peer.as_deref(), register))
            .await?;
        Ok(Response::new(v1::RegisterKeysResponse {
            plane_id: answered.plane_id,
            digest: answered.digest,
            revision: answered.revision,
        }))
    }
}

/// The Audit and Inventory Plane of this Host on the Peer API alone (`req1-iam-community.md` Audit
/// Plane, `audit.ship`; Inventory Plane, `inventory.report`): the same facade as the REST routes,
/// the credential key the certificate the connection showed.
#[tonic::async_trait]
impl SharedPlaneService for Served {
    async fn ship(&self, request: Request<v1::ShipRequest>) -> Answer<v1::DeliveryAck> {
        let (actor, peer) = caller(&request);
        let body = api::peer_planes::ShipBatch {
            batch: b64(&request.into_inner().batch),
        };
        let answered = self
            .blocking(move |api| api.ship_audit(&actor, peer.as_deref(), body))
            .await?;
        delivered(&answered)
    }

    async fn ship_heartbeat(
        &self,
        request: Request<v1::HeartbeatRequest>,
    ) -> Answer<v1::DeliveryAck> {
        let (actor, peer) = caller(&request);
        let body = api::peer_planes::SendHeartbeat {
            heartbeat: b64(&request.into_inner().heartbeat),
        };
        let answered = self
            .blocking(move |api| api.ship_audit_heartbeat(&actor, peer.as_deref(), body))
            .await?;
        delivered(&answered)
    }

    async fn report(&self, request: Request<v1::ReportRequest>) -> Answer<v1::DeliveryAck> {
        let (actor, peer) = caller(&request);
        let body = api::peer_planes::SendReport {
            report: b64(&request.into_inner().report),
        };
        let answered = self
            .blocking(move |api| api.send_inventory_report(&actor, peer.as_deref(), body))
            .await?;
        delivered(&answered)
    }

    async fn report_heartbeat(
        &self,
        request: Request<v1::HeartbeatRequest>,
    ) -> Answer<v1::DeliveryAck> {
        let (actor, peer) = caller(&request);
        let body = api::peer_planes::SendHeartbeat {
            heartbeat: b64(&request.into_inner().heartbeat),
        };
        let answered = self
            .blocking(move |api| api.send_inventory_heartbeat(&actor, peer.as_deref(), body))
            .await?;
        delivered(&answered)
    }
}

/// Who calls: the actor the listener verified, and the certificate the connection showed.
fn caller<T>(
    request: &Request<T>,
) -> (
    Arc<permguard_core::authz::Actor>,
    Option<Arc<permguard_core::PeerIdentity>>,
) {
    (
        permguard_transport::actor_of(request.extensions()),
        request
            .extensions()
            .get::<Arc<permguard_core::PeerIdentity>>()
            .cloned(),
    )
}

/// The acknowledgement the facade answered, as gRPC carries it: its bytes.
fn delivered(answered: &api::peer_planes::Delivered) -> Answer<v1::DeliveryAck> {
    Ok(Response::new(v1::DeliveryAck {
        ack: raw(&answered.ack)?,
    }))
}

#[tonic::async_trait]
impl IdentityService for ServedIdentity {
    type PeerChannelStream = tonic::codegen::BoxStream<v1::PeerFrame>;

    /// A membership session (`req1-iam-community.md` Memberships, Transport): the stream's
    /// `authorization`, verified by the listener on its mutual TLS connection into the actor, is
    /// the token of the space it acts for; its `aud` picks the Control Plane space that answers,
    /// before any frame is read.
    async fn peer_channel(
        &self,
        request: Request<tonic::Streaming<v1::PeerFrame>>,
    ) -> Answer<Self::PeerChannelStream> {
        // Membership requests, joins, key registration and task sessions are the Peer API's,
        // `peer` on its own listener; the Operations API is for operators only.
        if !self.host.peer_api {
            return Err(Status::unimplemented(
                "the PeerChannel is served by the Peer API listener, `peer.addr`, not by the \
                 Operations API",
            ));
        }
        let Some(memberships) = &self.memberships else {
            return Err(Status::unimplemented(
                "this Host has no memberships, whose sessions the PeerChannel carries",
            ));
        };
        let peer = request
            .extensions()
            .get::<Arc<permguard_core::PeerIdentity>>()
            .cloned();
        let binding = request
            .extensions()
            .get::<Arc<permguard_core::ChannelBinding>>()
            .cloned();
        let actor = permguard_transport::actor_of(request.extensions());
        let responder = memberships
            .on_memberships(move |api| {
                api.peer_responder(&actor, peer.as_deref(), binding.as_deref())
            })
            .await?;
        Ok(Response::new(super::peer::respond(
            responder,
            request.into_inner(),
            self.host.pool.clone(),
        )))
    }

    async fn get_identity(
        &self,
        request: Request<v1::GetIdentityRequest>,
    ) -> Answer<v1::GetIdentityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let view = self.host.blocking(move |api| api.identity(&actor)).await?;
        Ok(Response::new(v1::GetIdentityResponse {
            document: raw(&view.document)?,
            successions: view
                .successions
                .iter()
                .map(|record| raw(record))
                .collect::<Result<_, _>>()?,
            first_public_key: raw(&view.first_public_key)?,
            protocol_versions: view.protocol_versions,
            host_id: view.host_id.hyphenated(),
            epoch: view.epoch,
            fingerprint: view.fingerprint,
            first_fingerprint: view.first_fingerprint,
        }))
    }

    async fn verify_identity(
        &self,
        request: Request<v1::VerifyIdentityRequest>,
    ) -> Answer<v1::VerifyIdentityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let proved = self
            .host
            .awaited(move |api| async move {
                api.verify_identity(
                    &actor,
                    permguard_host_core::operations::host::VerifyIdentity {
                        address: asked.address,
                        identifier: asked.identifier,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::VerifyIdentityResponse {
            identifier: proved.identifier,
            host_id: proved.host_id.hyphenated(),
            epoch: proved.epoch,
            fingerprint: proved.fingerprint,
            first_fingerprint: proved.first_fingerprint,
            verified: proved.verified,
        }))
    }

    async fn rotate_identity(
        &self,
        request: Request<v1::RotateIdentityRequest>,
    ) -> Answer<v1::RotateIdentityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let rotated = self
            .host
            .awaited(move |api| async move {
                api.rotate_identity(
                    &actor,
                    permguard_host_core::operations::host::RotateIdentity {
                        idempotency,
                        expected_epoch: asked.expected_epoch,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::RotateIdentityResponse {
            receipt: Some(receipt(rotated.receipt)),
            succession: raw(&rotated.succession)?,
        }))
    }

    async fn plan_identity_reset(
        &self,
        request: Request<v1::PlanIdentityResetRequest>,
    ) -> Answer<v1::PlanIdentityResetResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let planned = self
            .host
            .awaited(move |api| async move {
                api.plan_identity_reset(
                    &actor,
                    permguard_host_core::operations::host::PlanIdentityReset {
                        idempotency,
                        mode: asked.mode,
                        reason: asked.reason,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::PlanIdentityResetResponse {
            plan_id: planned.plan_id,
            plan_digest: planned.plan_digest,
            expires: planned.expires,
            revision: planned.revision,
            receipt: raw(&planned.receipt)?,
            approvals_required: planned.approvals_required,
            mode: planned.mode,
            memberships: planned
                .memberships
                .into_iter()
                .map(|held| v1::ResetMembership {
                    membership_id: held.membership_id,
                    role: held.role,
                    status: held.status,
                    peer: Some(members::space_out(held.peer)),
                    address: held.address,
                    step: held.step,
                })
                .collect(),
        }))
    }

    async fn run_identity_reset(
        &self,
        request: Request<v1::RunIdentityResetRequest>,
    ) -> Answer<v1::RunIdentityResetResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let done = self
            .host
            .awaited(move |api| async move {
                api.run_identity_reset(
                    &actor,
                    permguard_host_core::operations::host::RunIdentityReset {
                        idempotency,
                        receipt: b64(&asked.receipt),
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::RunIdentityResetResponse {
            receipt: Some(receipt(done.receipt)),
            old_host_id: done.old_host_id.hyphenated(),
            host_id: done.host_id.hyphenated(),
            fingerprint: done.fingerprint,
            witness: done.witness,
            ended: done
                .ended
                .into_iter()
                .map(|held| {
                    Ok(v1::ResetEnded {
                        membership_id: held.membership_id,
                        role: held.role,
                        status: held.status,
                        epoch: held.epoch,
                        manifest: held.manifest.as_deref().map(raw).transpose()?,
                    })
                })
                .collect::<Result<_, Status>>()?,
            orphaned: done
                .orphaned
                .into_iter()
                .map(|held| v1::ResetOrphaned {
                    membership_id: held.membership_id,
                    coordinator: Some(members::space_out(held.coordinator)),
                    address: held.address,
                })
                .collect(),
            restart_required: done.restart_required,
        }))
    }

    async fn plan_authority_trust(
        &self,
        request: Request<v1::PlanAuthorityTrustRequest>,
    ) -> Answer<v1::PlanAuthorityTrustResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let planned = self
            .host
            .awaited(move |api| async move {
                api.plan_authority_trust(
                    &actor,
                    permguard_host_core::operations::host::PlanAuthorityTrust {
                        idempotency,
                        identity: asked.identity,
                        reason: asked.reason,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::PlanAuthorityTrustResponse {
            plan_id: planned.plan_id,
            plan_digest: planned.plan_digest,
            expires: planned.expires,
            revision: planned.revision,
            receipt: raw(&planned.receipt)?,
            approvals_required: planned.approvals_required,
        }))
    }

    async fn run_authority_trust(
        &self,
        request: Request<v1::RunAuthorityTrustRequest>,
    ) -> Answer<v1::RunAuthorityTrustResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let trusted = self
            .host
            .awaited(move |api| async move {
                api.run_authority_trust(
                    &actor,
                    permguard_host_core::operations::host::RunAuthorityTrust {
                        idempotency,
                        receipt: b64(&asked.receipt),
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::RunAuthorityTrustResponse {
            receipt: Some(receipt(trusted.receipt)),
            identity: trusted.identity,
            previous: trusted.previous,
        }))
    }

    async fn list_credentials(
        &self,
        request: Request<v1::ListCredentialsRequest>,
    ) -> Answer<v1::ListCredentialsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let listed = self
            .host
            .blocking(move |api| api.credentials(&actor))
            .await?;
        Ok(Response::new(v1::ListCredentialsResponse {
            credentials: listed
                .credentials
                .into_iter()
                .map(|held| v1::SpaceCredential {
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
        }))
    }

    async fn list_ring_bindings(
        &self,
        request: Request<v1::ListRingBindingsRequest>,
    ) -> Answer<v1::ListRingBindingsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let bindings = self
            .host
            .blocking(move |api| api.ring_bindings(&actor))
            .await?;
        Ok(Response::new(v1::ListRingBindingsResponse {
            bindings: bindings
                .bindings
                .into_iter()
                .map(|binding| {
                    Ok(v1::RingBinding {
                        binding: raw(&binding.binding)?,
                        ring: binding.ring,
                        epoch: binding.epoch,
                    })
                })
                .collect::<Result<_, Status>>()?,
        }))
    }
}

#[tonic::async_trait]
impl KeyService for Served {
    async fn list_key_rings(
        &self,
        request: Request<v1::ListKeyRingsRequest>,
    ) -> Answer<v1::ListKeyRingsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let rings = self.blocking(move |api| api.rings(&actor)).await?;
        Ok(Response::new(v1::ListKeyRingsResponse {
            rings: rings
                .rings
                .into_iter()
                .map(|ring| v1::KeyRingSummary {
                    ring: ring.ring,
                    keys: ring.keys,
                    digest: ring.digest,
                    epoch: ring.epoch,
                })
                .collect(),
        }))
    }

    async fn get_key_ring(
        &self,
        request: Request<v1::GetKeyRingRequest>,
    ) -> Answer<v1::GetKeyRingResponse> {
        let view = self
            .blocking(move |api| api.ring(&request.into_inner().ring))
            .await?;
        Ok(Response::new(ring_out(view)?))
    }

    async fn get_key_ring_states(
        &self,
        request: Request<v1::GetKeyRingStatesRequest>,
    ) -> Answer<v1::GetKeyRingStatesResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let states = self
            .blocking(move |api| api.ring_key_states(&actor, &request.into_inner().ring))
            .await?;
        Ok(Response::new(key_states_out(states)))
    }

    async fn rotate_key_ring(
        &self,
        request: Request<v1::RotateKeyRingRequest>,
    ) -> Answer<v1::RotateKeyRingResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let rotated = self
            .awaited(move |api| async move {
                api.rotate_ring(
                    &actor,
                    &asked.ring,
                    permguard_host_core::operations::host::RotateRing {
                        idempotency,
                        expected_epoch: asked.expected_epoch,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::RotateKeyRingResponse {
            receipt: Some(receipt(rotated.receipt)),
            kid: rotated.kid,
        }))
    }

    async fn plan_key_revoke(
        &self,
        request: Request<v1::PlanKeyRevokeRequest>,
    ) -> Answer<v1::PlanKeyRevokeResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let planned = self
            .awaited(move |api| async move {
                api.plan_key_revoke(
                    &actor,
                    &asked.ring,
                    permguard_host_core::operations::host::PlanKeyRevoke {
                        idempotency,
                        kid: asked.kid,
                        reason: asked.reason,
                        compromised_at: asked.compromised_at,
                        expected_epoch: asked.expected_epoch,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::PlanKeyRevokeResponse {
            plan_id: planned.plan_id,
            plan_digest: planned.plan_digest,
            expires: planned.expires,
            revision: planned.revision,
            receipt: raw(&planned.receipt)?,
            approvals_required: planned.approvals_required,
        }))
    }

    async fn run_key_revoke(
        &self,
        request: Request<v1::RunKeyRevokeRequest>,
    ) -> Answer<v1::RunKeyRevokeResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let revoked = self
            .awaited(move |api| async move {
                api.run_key_revoke(
                    &actor,
                    &asked.ring,
                    permguard_host_core::operations::host::RunKeyRevoke {
                        idempotency,
                        receipt: b64(&asked.receipt),
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::RunKeyRevokeResponse {
            receipt: Some(receipt(revoked.receipt)),
            kid: revoked.kid,
        }))
    }

    async fn get_key_bundle(
        &self,
        request: Request<v1::GetKeyBundleRequest>,
    ) -> Answer<v1::GetKeyBundleResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        // An empty string is no value, as an absent query member is on REST.
        let given = |text: String| (!text.is_empty()).then_some(text);
        let page = self
            .blocking(move |api| {
                api.key_bundle(
                    &actor,
                    &permguard_host_core::operations::host::KeyBundleQuery {
                        resource: request.resource,
                        frontier: given(request.frontier),
                        cursor: given(request.cursor),
                        limit: request.limit,
                    },
                )
            })
            .await?;
        Ok(Response::new(v1::GetKeyBundleResponse {
            resource: page.resource,
            manifest: raw(&page.manifest)?,
            bundle_digest: page.bundle_digest,
            total: page.total,
            items: page
                .items
                .iter()
                .map(|item| raw(item))
                .collect::<Result<_, _>>()?,
            next_cursor: page.next_cursor,
        }))
    }
}

#[tonic::async_trait]
impl OperationsService for Served {
    async fn get_status(
        &self,
        request: Request<v1::GetStatusRequest>,
    ) -> Answer<v1::GetStatusResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let status = self.blocking(move |api| api.status(&actor)).await?;
        Ok(Response::new(v1::GetStatusResponse {
            live: status.live,
            ready: status.ready,
            state: status.state,
            degraded: status
                .degraded
                .into_iter()
                .map(|degraded| v1::HostDegraded {
                    capability: degraded.capability,
                    reason: degraded.reason,
                })
                .collect(),
            components: status
                .components
                .into_iter()
                .map(|component| v1::HostComponent {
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
            assurance: Some(v1::Assurance {
                profile: status.assurance.profile,
                enforcement: status.assurance.enforcement,
                added_controls: status.assurance.added_controls,
                relaxations: status.assurance.relaxations,
                trust: status.assurance.trust,
                not_in_force: status.assurance.not_in_force,
            }),
            peer_sessions: Some(v1::PeerSessions {
                served: status.peer_sessions.served,
                reason: status.peer_sessions.reason,
            }),
            listeners: status
                .listeners
                .into_iter()
                .map(|listener| v1::HostListener {
                    name: listener.name,
                    class: listener.class,
                    authentication: listener.authentication,
                    tls_min_version: listener.tls_min_version,
                })
                .collect(),
            storage: status.storage.map(|storage| v1::HostStorage {
                qualification: storage.qualification,
                evidence: storage.evidence,
            }),
        }))
    }

    async fn get_effective_config(
        &self,
        request: Request<v1::GetEffectiveConfigRequest>,
    ) -> Answer<v1::GetEffectiveConfigResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let effective = self
            .blocking(move |api| api.effective_config(&actor))
            .await?;
        Ok(Response::new(v1::GetEffectiveConfigResponse {
            revision: effective.revision,
            settings: effective
                .settings
                .into_iter()
                .map(|setting| v1::Setting {
                    key: setting.key,
                    value: setting.value,
                    masked: setting.masked,
                    origin: setting.origin,
                    class: setting.class,
                    note: setting.note,
                })
                .collect(),
            public_grants: effective
                .public_grants
                .into_iter()
                .map(|grant| v1::EffectivePublicGrant {
                    operations: grant.operations,
                    selector: grant.selector,
                    resource_types: grant.resource_types,
                })
                .collect(),
        }))
    }

    /// `POST /host/v1/backup/prepare` (WP-7.8): the inventory reads the whole volume, so it runs
    /// off the async workers, as every backup call does — each may wait on a prepare in progress.
    async fn prepare_backup(
        &self,
        request: Request<v1::PrepareBackupRequest>,
    ) -> Answer<v1::PrepareBackupResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let prepared = self
            .blocking(move |api| {
                api.prepare_backup(
                    &actor,
                    permguard_host_core::operations::host::PrepareBackup {},
                )
            })
            .await?;
        Ok(Response::new(v1::PrepareBackupResponse {
            operation_id: prepared.operation_id,
            manifest: prepared.manifest,
            token: prepared.token,
            expires_at: prepared.expires_at,
            receipt: Some(receipt(prepared.receipt)),
        }))
    }

    async fn finalize_backup(
        &self,
        request: Request<v1::FinalizeBackupRequest>,
    ) -> Answer<v1::FinalizeBackupResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let ended = self
            .blocking(move |api| {
                api.finalize_backup(
                    &actor,
                    permguard_host_core::operations::host::FinalizeBackup {
                        token: asked.token,
                        snapshot_id: asked.snapshot_id,
                    },
                )
            })
            .await?;
        Ok(Response::new(v1::FinalizeBackupResponse {
            backup: ended.backup,
            state: ended.state,
            snapshot_id: ended.snapshot_id,
            receipt: Some(receipt(ended.receipt)),
        }))
    }

    async fn abort_backup(
        &self,
        request: Request<v1::AbortBackupRequest>,
    ) -> Answer<v1::AbortBackupResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let ended = self
            .blocking(move |api| {
                api.abort_backup(
                    &actor,
                    permguard_host_core::operations::host::AbortBackup { token: asked.token },
                )
            })
            .await?;
        Ok(Response::new(v1::AbortBackupResponse {
            backup: ended.backup,
            state: ended.state,
            snapshot_id: ended.snapshot_id,
            receipt: Some(receipt(ended.receipt)),
        }))
    }

    async fn list_backups(
        &self,
        request: Request<v1::ListBackupsRequest>,
    ) -> Answer<v1::ListBackupsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let listed = self.blocking(move |api| api.list_backups(&actor)).await?;
        Ok(Response::new(v1::ListBackupsResponse {
            backups: listed
                .backups
                .into_iter()
                .map(|backup| v1::Backup {
                    operation_id: backup.operation_id,
                    at: backup.at,
                    state: backup.state,
                    snapshot_id: backup.snapshot_id,
                    ended_at: backup.ended_at,
                    manifest: backup.manifest,
                })
                .collect(),
        }))
    }

    /// `POST /host/v1/gc/{job}/plan` (WP-7.11b): the job's sweep is read off the async workers.
    async fn plan_gc(&self, request: Request<v1::PlanGcRequest>) -> Answer<v1::PlanGcResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let job = asked.job;
        let planned = self
            .blocking(move |api| {
                api.plan_gc(
                    &actor,
                    &job,
                    permguard_host_core::operations::host::PlanGc {
                        idempotency,
                        resource: blank(asked.resource),
                    },
                )
            })
            .await?;
        Ok(Response::new(v1::PlanGcResponse {
            receipt: raw(&planned.receipt)?,
            job: planned.job,
            resource: planned.resource,
            plan_id: planned.plan_id,
            plan_digest: planned.plan_digest,
            expires: planned.expires,
            approvals_required: planned.approvals_required,
            report: Some(gc_report(planned.report)),
        }))
    }

    /// `POST /host/v1/gc/{job}/run` (WP-7.11b).
    async fn run_gc(&self, request: Request<v1::RunGcRequest>) -> Answer<v1::RunGcResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let job = asked.job;
        let ran = self
            .blocking(move |api| {
                api.run_gc(
                    &actor,
                    &job,
                    permguard_host_core::operations::host::RunGc {
                        idempotency,
                        receipt: b64(&asked.receipt),
                    },
                )
            })
            .await?;
        Ok(Response::new(v1::RunGcResponse {
            job: ran.job,
            resource: ran.resource,
            plan_id: ran.plan_id,
            report: Some(gc_report(ran.report)),
            receipt: Some(receipt(ran.receipt)),
        }))
    }

    async fn list_plans(
        &self,
        request: Request<v1::ListPlansRequest>,
    ) -> Answer<v1::ListPlansResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let status = (!asked.status.is_empty()).then_some(asked.status);
        let listed = self
            .blocking(move |api| api.plans(&actor, status.as_deref()))
            .await?;
        Ok(Response::new(v1::ListPlansResponse {
            plans: listed
                .plans
                .into_iter()
                .map(plan_out)
                .collect::<Result<_, _>>()?,
        }))
    }

    async fn approve_plan(
        &self,
        request: Request<v1::ApprovePlanRequest>,
    ) -> Answer<v1::ApprovePlanResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let approved = self
            .awaited(move |api| async move {
                api.approve_plan(
                    &actor,
                    &asked.plan_id,
                    permguard_host_core::operations::host::ApprovePlan { idempotency },
                )
                .await
            })
            .await?;
        Ok(Response::new(v1::ApprovePlanResponse {
            receipt: Some(receipt(approved.receipt)),
            plan: Some(plan_out(approved.plan)?),
        }))
    }
}
