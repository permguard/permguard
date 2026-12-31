// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The git-like store over gRPC: what a mirror is filled through, and a push is sent through.

use std::cell::RefCell;

use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, FetchObjectsRequest, FetchObjectsResponse,
    NegotiatePullRequest, NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse,
    UploadObjectsRequest, UploadObjectsResponse,
};
use permguard_objects::digest::Digest;
use permguard_objects::{compress, limits};

use super::{GrpcChannel, control, id_of, provenance_of};
use crate::remote::{RefAnswer, Remote};
use crate::v1 as proto;
use permguard_peer_client::failure::Failure as CatalogFailure;
use permguard_peer_client::grpc::{AuthChannel, failure_of};
use permguard_peer_client::narrate::Narrator;
use permguard_peer_client::tls::TlsOptions;

/// Whether `document` is a Permguard control plane's discovery document.
fn plane_document(document: &str) -> Result<(), String> {
    crate::connect::control_plane_document(document.as_bytes())
}

/// The discovery document of whichever other Permguard plane answers here, when the control
/// plane's is not served: the data plane's, then the Authority Plane's. Over REST every plane
/// answers one path and names itself; over gRPC each answers under its own service, so the
/// plane is found by asking each this build has the contract of (BUG-0022).
#[cfg_attr(
    not(any(feature = "data", feature = "authority")),
    allow(unused_variables)
)]
fn other_plane_document(channel: &GrpcChannel) -> Option<String> {
    #[cfg(feature = "data")]
    if let Ok(document) = super::data::discovery(channel) {
        return Some(document);
    }
    #[cfg(feature = "authority")]
    {
        use crate::authority_v1 as authority;
        if let Ok(answer) = channel.run(
            "GetServerConfiguration",
            authority::authority_plane_client::AuthorityPlaneClient::new(channel.channel())
                .get_server_configuration(authority::GetServerConfigurationRequest {}),
        ) {
            return Some(answer.document_json);
        }
    }
    None
}

/// A remote ledger over gRPC — the same [`Remote`] contract the HTTP
/// implementation satisfies, so the workspace engine cannot tell them apart.
pub struct GrpcRemote {
    channel: GrpcChannel,
    /// The resolved (zone GUID, ledger GUID), set by `resolve` or pre-bound.
    ids: RefCell<Option<(ZoneId, LedgerId)>>,
    /// The refs and heads a re-home imported, as the ledger `resolve` read names them
    /// (BUG-0185).
    imported: RefCell<Vec<permguard_core::ImportedHead>>,
    /// The batch compression the last negotiation advertised — the transport
    /// concern, exactly as on HTTP.
    compression: RefCell<Option<String>>,
    /// The last failure, with the class and code a string loses (BUG-0002, BUG-0087).
    failed: RefCell<Option<CatalogFailure>>,
    /// The tenant of the ledger `resolve` reads, empty for `application`.
    tenant: RefCell<String>,
}

impl GrpcRemote {
    pub fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn Narrator>,
    ) -> Result<Self, String> {
        Ok(Self {
            channel: GrpcChannel::connect(url, tls, narrator)?,
            ids: RefCell::new(None),
            imported: RefCell::new(Vec::new()),
            compression: RefCell::new(None),
            failed: RefCell::new(None),
            tenant: RefCell::new(String::new()),
        })
    }

    /// Names the tenant of the ledger [`Remote::resolve`] reads (`req1-iam-community.md`
    /// Workspace remotes): the reference's.
    pub fn set_tenant(&self, tenant: &str) {
        *self.tenant.borrow_mut() = tenant.to_owned();
    }

    /// A workspace's first contact (`req1-iam-community.md` Workspace remotes): the Host's
    /// presentation, its ring statement and the proof that binds them to the Control Plane's
    /// identifier for `challenge`.
    pub fn first_contact(&self, challenge: &str) -> Result<crate::connect::FirstContact, String> {
        let mut client = self.store();
        let answer = self
            .channel
            .run(
                "GetRingStatement",
                client.get_ring_statement(proto::GetRingStatementRequest {
                    challenge: challenge.to_owned(),
                }),
            )
            .map_err(|status| self.refused(status))?;
        if answer.proof.is_empty() {
            return Err("the remote answered no first-contact proof".to_owned());
        }
        Ok(crate::connect::FirstContact {
            presentation: answer.presentation,
            statement: answer.statement,
            proof: answer.proof,
        })
    }

    /// The last failure this remote met, taken: its class and code, which the `String` the
    /// engine sees cannot carry.
    pub fn take_failure(&self) -> Option<CatalogFailure> {
        self.failed.borrow_mut().take()
    }

    /// Keeps the status as a failure for [`take_failure`](Self::take_failure) and answers its
    /// sentence, the class and code left to the fields (BUG-0087).
    fn refused(&self, status: tonic::Status) -> String {
        let failure = failure_of(status);
        let said = failure.detail.clone();
        *self.failed.borrow_mut() = Some(failure);
        said
    }

    /// Pre-binds the resolved GUIDs, for workspaces that already carry them.
    pub fn bind(&self, zone_id: ZoneId, ledger_id: LedgerId) {
        *self.ids.borrow_mut() = Some((zone_id, ledger_id));
    }

    /// The discovery check `remote add` runs before remembering the remote.
    pub fn verify_discovery(&self) -> Result<(), String> {
        let document = control::discovery(&self.channel).map_err(|status| {
            // Another plane serves no control-plane discovery at all: it is found by its own
            // discovery and refused by name, the usage error HTTP gives, never as the empty
            // message the status carries nor as an internal failure (BUG-0022).
            if status.code() == tonic::Code::Unimplemented {
                return other_plane_document(&self.channel)
                    .and_then(|document| plane_document(&document).err())
                    .unwrap_or_else(|| {
                        "this endpoint serves no control plane: a remote is the control plane, \
                         which clones and applies ledgers — name its endpoint"
                            .to_owned()
                    });
            }
            let said = self.refused(status);
            if said.is_empty() {
                "the endpoint refused the discovery and said nothing".to_owned()
            } else {
                said
            }
        })?;
        plane_document(&document)
    }

    fn store(&self) -> proto::git_like_store_client::GitLikeStoreClient<AuthChannel> {
        proto::git_like_store_client::GitLikeStoreClient::new(self.channel.channel())
            // Above tonic's 4 MiB default, deliberately: a fetch batch is as
            // large as the server negotiated, and the negotiation is the
            // authority — bounded by the crate-wide response ceiling.
            .max_decoding_message_size(permguard_peer_client::MAX_RESPONSE_BYTES as usize)
    }

    fn bound(&self) -> Result<(ZoneId, LedgerId), String> {
        self.ids
            .borrow()
            .ok_or_else(|| "the remote is not bound to a ledger yet".to_owned())
    }

    fn remember_compression(&self, advertised: &str) {
        *self.compression.borrow_mut() =
            (advertised == compress::DEFLATE).then(|| advertised.to_owned());
    }
}

fn parse_digest(text: &str) -> Result<Digest, String> {
    Digest::parse(text).map_err(|error| error.to_string())
}

fn parse_digests(list: Vec<String>) -> Result<Vec<Digest>, String> {
    list.iter().map(|text| parse_digest(text)).collect()
}

/// A ref state the client names, in its proto shape.
fn expected_ref(expected: &permguard_notp::ExpectedRef) -> proto::ExpectedRef {
    proto::ExpectedRef {
        counter: expected.counter,
        digest: expected.digest.to_string(),
    }
}

/// A transfer session id the server issued: exactly 16 bytes.
fn transfer_id(bytes: &[u8]) -> Result<permguard_notp::TransferId, String> {
    bytes
        .try_into()
        .map_err(|_| "the server issued a transfer id that is not 16 bytes".to_owned())
}

impl Remote for GrpcRemote {
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        // The zone catalog over the same channel, same runtime: the ledger alone, its zone named
        // as given, as over REST (BUG-0485).
        let mut client = proto::zone_catalog_client::ZoneCatalogClient::new(self.channel.channel());
        let ledger = self
            .channel
            .run(
                "GetLedger",
                client.get_ledger(proto::GetLedgerRequest {
                    zone: zone.to_owned(),
                    ledger: ledger.to_owned(),
                    tenant: self.tenant.borrow().clone(),
                }),
            )
            .map_err(|status| self.refused(status))?
            .ledger
            .ok_or_else(|| "the answer carries no ledger".to_owned())?;
        let named = |failure: CatalogFailure| failure.detail;
        let zone_id = id_of("a ledger's zone", &ledger.zone_id, ZoneId::parse).map_err(named)?;
        let ledger_id = id_of("a ledger", &ledger.id, LedgerId::parse).map_err(named)?;
        *self.imported.borrow_mut() = ledger
            .provenance
            .map(provenance_of)
            .transpose()
            .map_err(named)?
            .map(|provenance| provenance.heads)
            .unwrap_or_default();
        self.bind(zone_id, ledger_id);
        Ok((zone_id, ledger_id))
    }

    fn imported_head(&self, r#ref: &str) -> Result<Option<String>, String> {
        Ok(self
            .imported
            .borrow()
            .iter()
            .find(|named| named.r#ref == r#ref)
            .map(|named| named.head.clone()))
    }

    fn keyring(&self) -> Result<Vec<u8>, String> {
        let mut client = self.store();
        let answer = self
            .channel
            .run(
                "GetKeyRing",
                client.get_key_ring(proto::GetKeyRingRequest {}),
            )
            .map_err(|status| self.refused(status))?;
        Ok(answer.jwks)
    }

    fn ring_statement(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut client = self.store();
        let answer = self
            .channel
            .run(
                "GetRingStatement",
                client.get_ring_statement(proto::GetRingStatementRequest {
                    challenge: String::new(),
                }),
            )
            .map_err(|status| self.refused(status))?;
        Ok((answer.presentation, answer.statement))
    }

    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let request = proto::GetRefRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: r#ref.to_owned(),
        };
        match self.channel.run("GetRef", client.get_ref(request)) {
            Ok(answer) => Ok(Some(RefAnswer {
                head: answer.head,
                counter: answer.counter,
                statement: answer.statement,
                ref_digest: parse_digest(&answer.ref_digest)?.to_string(),
            })),
            Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
            Err(status) => Err(self.refused(status)),
        }
    }

    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::NegotiatePushRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: request.r#ref.clone(),
            new_head: request.new_head.to_string(),
            expected_ref: request.expected_ref.as_ref().map(expected_ref),
            closure: request
                .closure
                .iter()
                .map(|claim| proto::ObjectClaim {
                    digest: claim.digest.to_string(),
                    size: claim.size,
                })
                .collect(),
            request_id: request.request_id.clone(),
        };
        let answer = self
            .channel
            .run("NegotiatePush", client.negotiate_push(wire))
            .map_err(|status| self.refused(status))?;
        self.remember_compression(&answer.compression);
        Ok(NegotiatePushResponse {
            missing: parse_digests(answer.missing)?,
            max_batch_bytes: answer.max_batch_bytes,
            max_batch_objects: answer.max_batch_objects,
            compression: (!answer.compression.is_empty()).then_some(answer.compression),
            transfer_id: transfer_id(&answer.transfer_id)?,
            reservation: answer.reservation,
            expiry: answer.expiry,
        })
    }

    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let (objects, compression) = match &*self.compression.borrow() {
            Some(algorithm) => (
                request
                    .objects
                    .iter()
                    .map(|o| compress::deflate(o))
                    .collect(),
                algorithm.clone(),
            ),
            None => (request.objects.clone(), String::new()),
        };
        let wire = proto::UploadObjectsRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            objects,
            compression,
            transfer_id: request.transfer_id.to_vec(),
        };
        let answer = self
            .channel
            .run("UploadObjects", client.upload_objects(wire))
            .map_err(|status| self.refused(status))?;
        Ok(UploadObjectsResponse {
            received: parse_digests(answer.received)?,
            remaining: answer.remaining,
        })
    }

    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::CommitPushRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: request.r#ref.clone(),
            new_head: request.new_head.to_string(),
            expected_ref: request.expected_ref.as_ref().map(expected_ref),
            transfer_id: request.transfer_id.to_vec(),
            request_id: request.request_id.clone(),
        };
        let answer = self
            .channel
            .run("CommitPush", client.commit_push(wire))
            .map_err(|status| self.refused(status))?;
        Ok(CommitPushResponse {
            head: parse_digest(&answer.head)?,
            counter: answer.counter,
            statement: answer.statement,
            ref_digest: parse_digest(&answer.ref_digest)?,
        })
    }

    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::NegotiatePullRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: request.r#ref.clone(),
            at: request
                .at
                .as_ref()
                .map(|digest| digest.to_string())
                .unwrap_or_default(),
            have: request
                .have
                .iter()
                .map(|digest| digest.to_string())
                .collect(),
            checkpoint: request.checkpoint.as_ref().map(expected_ref),
        };
        let answer = self
            .channel
            .run("NegotiatePull", client.negotiate_pull(wire))
            .map_err(|status| self.refused(status))?;
        self.remember_compression(&answer.compression);
        Ok(NegotiatePullResponse {
            head: parse_digest(&answer.head)?,
            counter: answer.counter,
            statement: answer.statement,
            missing: parse_digests(answer.missing)?,
            max_batch_bytes: answer.max_batch_bytes,
            max_batch_objects: answer.max_batch_objects,
            compression: (!answer.compression.is_empty()).then_some(answer.compression),
            transfer_id: transfer_id(&answer.transfer_id)?,
            ref_digest: parse_digest(&answer.ref_digest)?,
            expiry: answer.expiry,
        })
    }

    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::FetchObjectsRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            digests: request
                .digests
                .iter()
                .map(|digest| digest.to_string())
                .collect(),
            accept_compression: self.compression.borrow().clone().unwrap_or_default(),
            transfer_id: request.transfer_id.to_vec(),
        };
        let mut answer = self
            .channel
            .run("FetchObjects", client.fetch_objects(wire))
            .map_err(|status| self.refused(status))?;
        if !answer.compression.is_empty() {
            if answer.compression != compress::DEFLATE {
                return Err(format!(
                    "the server compressed with `{}`, which was not asked for",
                    answer.compression
                ));
            }
            answer.objects = answer
                .objects
                .iter()
                .map(|bytes| compress::inflate(bytes, limits::MAX_OBJECT_BYTES))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("a fetched object does not decompress: {error}"))?;
        }
        Ok(FetchObjectsResponse {
            objects: answer.objects,
            compression: None,
            expiry: answer.expiry,
        })
    }
}
