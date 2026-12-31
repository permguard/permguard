// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC transport against a fake plane on a real socket.
//!
//! Both halves are generated from the same `contracts/proto/`, so what this proves is
//! what a wire test can prove and a mock cannot: the client encodes what the
//! contract says, the compression it negotiated is applied and undone, and a
//! `Status` becomes the same refusal vocabulary the HTTP surface produces.
//!
//! The client is blocking (it owns a private runtime); the fake plane runs on
//! a runtime of its own, on another thread — exactly the arrangement the CLI
//! and a sidecar have in production.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::net::TcpListener;

use permguard_client::TlsOptions;
use permguard_client::grpc;
use permguard_client::remote::Remote;
use permguard_client::v1::control_plane_server::{ControlPlane, ControlPlaneServer};
use permguard_client::v1::git_like_store_server::{GitLikeStore, GitLikeStoreServer};
use permguard_client::v1::zone_catalog_server::{ZoneCatalog, ZoneCatalogServer};
use permguard_client::v1::{self as proto};
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_notp::{
    CommitPushRequest, FetchObjectsRequest, NegotiatePullRequest, NegotiatePushRequest,
    ObjectClaim, UploadObjectsRequest,
};
use permguard_objects::compress;
use permguard_objects::digest::Digest;
use permguard_peer_client::narrate::Silent;
use tonic::{Request, Response, Status};

/// The uploads a fake plane saw: the objects as they arrived, and the
/// encoding the client said it used.
type Uploads = std::sync::Arc<std::sync::Mutex<Vec<(Vec<Vec<u8>>, String)>>>;

/// A plane that answers what the tests need, and remembers the upload it saw.
#[derive(Default)]
struct FakePlane {
    uploaded: Uploads,
}

#[tonic::async_trait]
impl ControlPlane for FakePlane {
    async fn get_info(
        &self,
        _request: Request<proto::GetInfoRequest>,
    ) -> Result<Response<proto::GetInfoResponse>, Status> {
        Ok(Response::new(proto::GetInfoResponse {
            plane: "control-plane".into(),
            product: "Permguard".into(),
            version: "0.1.0".into(),
            commit: "test".into(),
        }))
    }

    async fn get_health(
        &self,
        _request: Request<proto::GetHealthRequest>,
    ) -> Result<Response<proto::GetHealthResponse>, Status> {
        Ok(Response::new(proto::GetHealthResponse {
            live: true,
            ready: true,
            state: "serving".into(),
            degraded: Vec::new(),
            components: Vec::new(),
        }))
    }

    async fn get_server_configuration(
        &self,
        _request: Request<proto::GetServerConfigurationRequest>,
    ) -> Result<Response<proto::GetServerConfigurationResponse>, Status> {
        Ok(Response::new(proto::GetServerConfigurationResponse {
            document_json: r#"{"plane":"control-plane","transports":{"http":true,"grpc":true}}"#
                .into(),
        }))
    }

    async fn get_streams(
        &self,
        _request: Request<proto::GetStreamsRequest>,
    ) -> Result<Response<proto::GetStreamsResponse>, Status> {
        Ok(Response::new(proto::GetStreamsResponse {
            document_json: r#"{"streams":[]}"#.into(),
        }))
    }
}

fn zone(id: &str, name: &str) -> proto::Zone {
    proto::Zone {
        id: id.into(),
        name: name.into(),
        tenant: "platform".into(),
        created_at: 1,
        updated_at: 1,
        revision: 1,
    }
}

const ZONE: ZoneId = ZoneId::from_bytes([0x5a; 16]);
const LEDGER: LedgerId = LedgerId::from_bytes([0x1e; 16]);

/// The id of the zone a call named by its name or by its id.
fn zone_id_of(asked: &str) -> String {
    ZoneId::parse(asked).unwrap_or(ZONE).to_string()
}

fn ledger(id: &str, zone_id: &str, name: &str) -> proto::Ledger {
    proto::Ledger {
        serving_members: Vec::new(),
        id: id.into(),
        zone_id: zone_id.into(),
        name: name.into(),
        created_at: 1,
        updated_at: 1,
        default_ref: "main".into(),
        revision: 1,
        state: "active".into(),
        provenance: None,
        import_incomplete: false,
    }
}

#[tonic::async_trait]
impl ZoneCatalog for FakePlane {
    async fn create_zone(
        &self,
        request: Request<proto::CreateZoneRequest>,
    ) -> Result<Response<proto::ZoneResponse>, Status> {
        let asked = request.into_inner();
        if asked.idempotency_key.len() != 32 {
            return Err(Status::invalid_argument(
                "a change names a fresh request id",
            ));
        }
        Ok(Response::new(proto::ZoneResponse {
            zone: Some(zone(
                &ZoneId::from_bytes([0x4e; 16]).to_string(),
                &asked.name,
            )),
            answer: None,
        }))
    }

    async fn list_zones(
        &self,
        _request: Request<proto::ListZonesRequest>,
    ) -> Result<Response<proto::ListZonesResponse>, Status> {
        Ok(Response::new(proto::ListZonesResponse {
            zones: vec![
                zone(&ZONE.to_string(), "acme"),
                zone(&ZoneId::from_bytes([0x5b; 16]).to_string(), "beta"),
            ],
            next_page_token: String::new(),
        }))
    }

    async fn get_zone(
        &self,
        request: Request<proto::GetZoneRequest>,
    ) -> Result<Response<proto::GetZoneResponse>, Status> {
        let asked = request.into_inner().zone;
        if asked == "missing" {
            return Err(Status::not_found("nothing answers to missing"));
        }
        // An identity given one ledger of the zone, not the zone (BUG-0485).
        if asked == "scoped" {
            return Err(Status::permission_denied("the zone itself is not granted"));
        }
        Ok(Response::new(proto::GetZoneResponse {
            zone: Some(zone(&ZONE.to_string(), &asked)),
        }))
    }

    async fn rename_zone(
        &self,
        request: Request<proto::RenameZoneRequest>,
    ) -> Result<Response<proto::ZoneResponse>, Status> {
        Ok(Response::new(proto::ZoneResponse {
            zone: Some(zone(&ZONE.to_string(), &request.into_inner().name)),
            answer: None,
        }))
    }

    async fn delete_zone(
        &self,
        request: Request<proto::DeleteZoneRequest>,
    ) -> Result<Response<proto::ZoneResponse>, Status> {
        let asked = request.into_inner();
        if asked.idempotency_key.len() != 32 || asked.expected_revision != 1 {
            return Err(Status::invalid_argument(
                "a delete names its request id and revision",
            ));
        }
        Ok(Response::new(proto::ZoneResponse {
            zone: Some(zone(&ZONE.to_string(), "acme")),
            answer: None,
        }))
    }

    async fn create_ledger(
        &self,
        request: Request<proto::CreateLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        let asked = request.into_inner();
        Ok(Response::new(proto::LedgerResponse {
            ledger: Some(ledger(
                &LEDGER.to_string(),
                &zone_id_of(&asked.zone),
                &asked.name,
            )),
        }))
    }

    async fn list_ledgers(
        &self,
        request: Request<proto::ListLedgersRequest>,
    ) -> Result<Response<proto::ListLedgersResponse>, Status> {
        let zone_id = zone_id_of(&request.into_inner().zone);
        Ok(Response::new(proto::ListLedgersResponse {
            ledgers: vec![
                ledger(&LEDGER.to_string(), &zone_id, "main-ledger"),
                ledger(
                    &LedgerId::from_bytes([0x1f; 16]).to_string(),
                    &zone_id,
                    "staging",
                ),
            ],
        }))
    }

    async fn get_ledger(
        &self,
        request: Request<proto::GetLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        let asked = request.into_inner();
        // A zone named by its name or by its id: the ledger answers its zone's id, but in the zone
        // whose answers name no id.
        let zone_id = match asked.zone.as_str() {
            "unnamed" => "z-1".to_owned(),
            zone => zone_id_of(zone),
        };
        Ok(Response::new(proto::LedgerResponse {
            ledger: Some(ledger(&LEDGER.to_string(), &zone_id, &asked.ledger)),
        }))
    }

    async fn rename_ledger(
        &self,
        request: Request<proto::RenameLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        let asked = request.into_inner();
        if asked.idempotency_key.len() != 32 {
            return Err(Status::invalid_argument(
                "a change names a fresh request id",
            ));
        }
        // The revision the client read, moved by one: what the server answers a rename with.
        Ok(Response::new(proto::LedgerResponse {
            ledger: Some(proto::Ledger {
                revision: asked.expected_revision + 1,
                ..ledger(&LEDGER.to_string(), &zone_id_of(&asked.zone), &asked.name)
            }),
        }))
    }

    async fn archive_ledger(
        &self,
        request: Request<proto::ArchiveLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        let asked = request.into_inner();
        if asked.idempotency_key.len() != 32 {
            return Err(Status::invalid_argument(
                "a change names a fresh request id",
            ));
        }
        Ok(Response::new(proto::LedgerResponse {
            ledger: Some(proto::Ledger {
                revision: asked.expected_revision + 1,
                state: "archived".into(),
                ..ledger(&LEDGER.to_string(), &zone_id_of(&asked.zone), "main-ledger")
            }),
        }))
    }

    async fn restore_ledger(
        &self,
        request: Request<proto::RestoreLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        let asked = request.into_inner();
        Ok(Response::new(proto::LedgerResponse {
            // A server older than states sends none: it reads as active.
            ledger: Some(proto::Ledger {
                revision: asked.expected_revision + 1,
                state: String::new(),
                ..ledger(&LEDGER.to_string(), &zone_id_of(&asked.zone), "main-ledger")
            }),
        }))
    }

    async fn export_ledger(
        &self,
        request: Request<proto::ExportLedgerRequest>,
    ) -> Result<Response<proto::ExportResponse>, Status> {
        let asked = request.into_inner();
        Ok(Response::new(proto::ExportResponse {
            archive: vec![0xa0],
            zone_id: asked.zone,
            bundle_digest: format!("sha256:{}", "00".repeat(32)),
            bundle_bytes: 1,
            exported_at: 1_800_000_000,
            ledgers: vec![proto::ExportedLedger {
                id: LEDGER.to_string(),
                name: asked.ledger,
                refs: 1,
                objects: 2,
                statements: 1,
            }],
        }))
    }

    async fn export_zone(
        &self,
        _request: Request<proto::ExportZoneRequest>,
    ) -> Result<Response<proto::ExportResponse>, Status> {
        Err(Status::unimplemented("not in this fake"))
    }

    async fn import(
        &self,
        _request: Request<proto::ImportRequest>,
    ) -> Result<Response<proto::ImportResponse>, Status> {
        Err(Status::unimplemented("not in this fake"))
    }

    async fn delete_ledger(
        &self,
        _request: Request<proto::DeleteLedgerRequest>,
    ) -> Result<Response<proto::LedgerResponse>, Status> {
        Ok(Response::new(proto::LedgerResponse {
            ledger: Some(ledger(
                &LEDGER.to_string(),
                &ZONE.to_string(),
                "main-ledger",
            )),
        }))
    }
}

#[tonic::async_trait]
impl GitLikeStore for FakePlane {
    async fn get_ref(
        &self,
        request: Request<proto::GetRefRequest>,
    ) -> Result<Response<proto::GetRefResponse>, Status> {
        if request.into_inner().r#ref == "feature/none" {
            return Err(Status::not_found("no such ref"));
        }
        Ok(Response::new(proto::GetRefResponse {
            head: Digest::compute(b"head").to_string(),
            counter: 4,
            statement: b"envelope".to_vec(),
            ref_digest: Digest::compute(b"ref state").to_string(),
        }))
    }

    async fn negotiate_push(
        &self,
        _request: Request<proto::NegotiatePushRequest>,
    ) -> Result<Response<proto::NegotiatePushResponse>, Status> {
        Ok(Response::new(proto::NegotiatePushResponse {
            missing: vec![Digest::compute(b"1").to_string()],
            max_batch_bytes: 8 * 1024 * 1024,
            max_batch_objects: 1000,
            compression: "deflate".into(),
            transfer_id: vec![9; 16],
            reservation: 3,
            expiry: 1_800_000_000,
        }))
    }

    async fn upload_objects(
        &self,
        request: Request<proto::UploadObjectsRequest>,
    ) -> Result<Response<proto::UploadObjectsResponse>, Status> {
        let asked = request.into_inner();
        if let Ok(mut seen) = self.uploaded.lock() {
            seen.push((asked.objects.clone(), asked.compression.clone()));
        }
        Ok(Response::new(proto::UploadObjectsResponse {
            received: vec![Digest::compute(b"1").to_string()],
            remaining: 0,
        }))
    }

    async fn commit_push(
        &self,
        _request: Request<proto::CommitPushRequest>,
    ) -> Result<Response<proto::CommitPushResponse>, Status> {
        Err(Status::aborted(
            "the ref moved: negotiate again from the current head",
        ))
    }

    async fn negotiate_pull(
        &self,
        _request: Request<proto::NegotiatePullRequest>,
    ) -> Result<Response<proto::NegotiatePullResponse>, Status> {
        Ok(Response::new(proto::NegotiatePullResponse {
            head: Digest::compute(b"head").to_string(),
            counter: 1,
            statement: b"envelope".to_vec(),
            missing: vec![Digest::compute(b"object").to_string()],
            max_batch_bytes: 8 * 1024 * 1024,
            max_batch_objects: 1000,
            compression: "deflate".into(),
            transfer_id: vec![9; 16],
            ref_digest: Digest::compute(b"ref state").to_string(),
            expiry: 1_800_000_000,
        }))
    }

    async fn fetch_objects(
        &self,
        _request: Request<proto::FetchObjectsRequest>,
    ) -> Result<Response<proto::FetchObjectsResponse>, Status> {
        Ok(Response::new(proto::FetchObjectsResponse {
            objects: vec![compress::deflate(b"object")],
            compression: "deflate".into(),
            expiry: 1_800_000_000,
        }))
    }

    async fn get_key_ring(
        &self,
        _request: Request<proto::GetKeyRingRequest>,
    ) -> Result<Response<proto::GetKeyRingResponse>, Status> {
        Ok(Response::new(proto::GetKeyRingResponse {
            jwks: br#"{"keys":[]}"#.to_vec(),
        }))
    }

    async fn get_ring_statement(
        &self,
        _request: Request<proto::GetRingStatementRequest>,
    ) -> Result<Response<proto::GetRingStatementResponse>, Status> {
        Ok(Response::new(proto::GetRingStatementResponse {
            presentation: b"presentation".to_vec(),
            statement: b"statement".to_vec(),
            proof: String::new(),
        }))
    }
}

/// Starts the fake plane on an ephemeral port and answers its address.
fn serve() -> (String, Uploads) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port is free");
    let address = listener.local_addr().expect("the address is known");
    listener
        .set_nonblocking(true)
        .expect("the listener goes non-blocking for tokio");

    let plane = FakePlane::default();
    let uploaded = std::sync::Arc::clone(&plane.uploaded);
    let served = FakePlane {
        uploaded: std::sync::Arc::clone(&uploaded),
    };

    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the server runtime starts");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio adopts it");
            let incoming = tokio_stream_of(listener);
            let _ = tonic::transport::Server::builder()
                .add_service(ControlPlaneServer::new(FakePlane::default()))
                .add_service(ZoneCatalogServer::new(FakePlane::default()))
                .add_service(GitLikeStoreServer::new(served))
                .serve_with_incoming(incoming)
                .await;
        });
    });

    (format!("grpc://{address}"), uploaded)
}

/// The accept loop as a stream, so tonic can serve an already-bound socket.
fn tokio_stream_of(
    listener: tokio::net::TcpListener,
) -> impl futures_core::Stream<Item = std::io::Result<tokio::net::TcpStream>> {
    async_stream::stream! {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => yield Ok(stream),
                Err(error) => yield Err(error),
            }
        }
    }
}

fn remote(url: &str) -> grpc::GrpcRemote {
    let remote = grpc::GrpcRemote::connect(url, &TlsOptions::default(), Box::new(Silent))
        .expect("the endpoint parses");
    remote.bind(ZONE, LEDGER);
    remote
}

#[test]
fn discovery_answers_over_grpc_without_touching_http() {
    let (url, _) = serve();
    remote(&url)
        .verify_discovery()
        .expect("the plane describes itself over its own transport");
}

#[test]
fn the_catalog_answers_over_grpc() {
    let (url, _) = serve();
    let admin = grpc::GrpcAdmin(
        grpc::GrpcChannel::connect(&url, &TlsOptions::default(), Box::new(Silent))
            .expect("the endpoint parses"),
        String::new(),
    );

    let zones = admin.list_zones(None, None).expect("zones list").zones;
    assert_eq!(zones.len(), 2);
    assert_eq!(zones[0].name, "acme");

    let created = admin.create_zone("gamma").expect("a zone is created");
    assert_eq!(created.name, "gamma");

    let (zone, ledger) = (&ZONE.to_string(), &LEDGER.to_string());
    let ledgers = admin.list_ledgers(zone, None, None).expect("ledgers list");
    assert_eq!(ledgers.len(), 2);
    assert_eq!(ledgers[0].default_ref, "main");

    let renamed = admin
        .rename_ledger(zone, ledger, "renamed", 3)
        .expect("a ledger is renamed");
    assert_eq!(renamed.name, "renamed");
    assert_eq!(renamed.revision, 4, "the revision named reached the server");
    let archived = admin
        .archive_ledger(zone, ledger, 4)
        .expect("a ledger is archived");
    assert_eq!(
        (archived.state.as_str(), archived.revision),
        ("archived", 5)
    );
    let restored = admin
        .restore_ledger(zone, ledger, 5)
        .expect("a ledger is restored");
    assert_eq!((restored.state.as_str(), restored.revision), ("active", 6));

    assert!(admin.delete_zone(&ZONE.to_string(), 1).is_ok());
    assert!(admin.get_ledger(zone, ledger).is_ok());

    // A refusal keeps the server's words and lands in the shared taxonomy.
    let refusal: permguard_client::Failure = admin.get_zone("missing").expect_err("not found");
    assert_eq!(refusal.class, "not_found");
    assert!(refusal.usage, "a lookup miss is the caller's to fix");
    assert!(refusal.detail.contains("nothing answers"), "{refusal:?}");
}

/// BUG-0485: a checkout reads the ledger alone, which names its zone's id, so an identity given
/// the one ledger and not its zone binds it, the zone named by name or by id.
#[test]
fn resolve_reads_the_ledger_and_its_zones_id_without_the_zone() {
    let (url, _) = serve();
    for zone in ["acme", "scoped", &ZONE.to_string()] {
        let resolved = remote(&url)
            .resolve(zone, "main-ledger")
            .expect("names resolve");
        assert_eq!(resolved, (ZONE, LEDGER), "{zone}");
    }
}

/// An answer that names a zone by what is not an id is unreadable, as over REST: it binds nothing.
#[test]
fn an_answer_named_by_no_id_is_refused() {
    let (url, _) = serve();
    let refused = remote(&url)
        .resolve("unnamed", "main-ledger")
        .expect_err("the zone's id is no id");
    assert!(refused.contains("`z-1`"), "{refused}");
}

#[test]
fn an_absent_ref_is_none_and_a_present_one_is_read() {
    let (url, _) = serve();
    let remote = remote(&url);

    let answered = remote
        .get_ref("main")
        .expect("the call answers")
        .expect("the ref exists");
    assert_eq!(answered.counter, 4);
    assert_eq!(answered.statement, b"envelope");
    assert_eq!(
        answered.ref_digest,
        Digest::compute(b"ref state").to_string()
    );

    assert!(remote.get_ref("feature/none").expect("answers").is_none());
}

#[test]
fn a_push_negotiates_compression_and_the_upload_honours_it() {
    let (url, uploaded) = serve();
    let remote = remote(&url);
    let digest = Digest::compute(b"1");

    let negotiated = remote
        .negotiate_push(&NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: digest.clone(),
            expected_ref: None,
            closure: vec![ObjectClaim {
                digest: digest.clone(),
                size: 3,
            }],
            request_id: "push-1".into(),
        })
        .expect("the negotiation answers");
    assert_eq!(negotiated.missing, vec![digest]);
    assert_eq!(negotiated.compression.as_deref(), Some("deflate"));
    assert_eq!(negotiated.transfer_id, [9; 16]);
    assert_eq!(negotiated.reservation, 3);

    let payload = b"permit(principal, action, resource); // compressible".repeat(4);
    remote
        .upload(&UploadObjectsRequest {
            objects: vec![payload.clone()],
            compression: None,
            transfer_id: negotiated.transfer_id,
        })
        .expect("the upload lands");

    let seen = uploaded.lock().expect("the plane recorded");
    let (objects, compression) = seen.first().expect("an upload arrived");
    assert_eq!(
        compression, "deflate",
        "the client echoed what was advertised"
    );
    let inflated = compress::inflate(&objects[0], 1 << 20).expect("it inflates");
    assert_eq!(inflated, payload);
    assert!(objects[0].len() < payload.len());
}

#[test]
fn a_pull_undoes_what_the_plane_compressed() {
    let (url, _) = serve();
    let remote = remote(&url);

    let negotiated = remote
        .negotiate_pull(&NegotiatePullRequest {
            r#ref: "main".into(),
            at: None,
            have: Vec::new(),
            checkpoint: None,
        })
        .expect("the negotiation answers");
    assert_eq!(negotiated.counter, 1);
    assert_eq!(negotiated.ref_digest, Digest::compute(b"ref state"));

    let fetched = remote
        .fetch(&FetchObjectsRequest {
            digests: vec![Digest::compute(b"object")],
            accept_compression: None,
            transfer_id: negotiated.transfer_id,
        })
        .expect("the fetch answers");
    assert_eq!(
        fetched.objects,
        vec![b"object".to_vec()],
        "the caller sees raw canonical bytes"
    );
}

#[test]
fn a_status_becomes_the_same_refusal_vocabulary_http_produces() {
    let (url, _) = serve();
    let remote = remote(&url);
    let error = remote
        .commit_push(&CommitPushRequest {
            r#ref: "main".into(),
            new_head: Digest::compute(b"new"),
            expected_ref: Some(permguard_notp::ExpectedRef {
                counter: 1,
                digest: Digest::compute(b"old"),
            }),
            transfer_id: [9; 16],
            request_id: "commit-1".into(),
        })
        .expect_err("the plane aborts the commit");

    // The sentence, and beside it the class and the stable code — exactly what
    // the HTTP binding keeps. That symmetry is the point of the test: a caller
    // that has to tell "no such ref" from "this failed" reads the code, and a
    // transport that spelled refusals its own way would make every such caller
    // wrong on one of the two (BUG-0087).
    assert!(error.contains("the ref moved"), "{error}");
    let failure = remote.take_failure().expect("the refusal is kept");
    assert_eq!(failure.class, "conflict", "{error}");
}

#[test]
fn the_key_ring_comes_over_the_same_channel() {
    let (url, _) = serve();
    let jwks = remote(&url).keyring().expect("the ring is served");
    assert!(String::from_utf8_lossy(&jwks).contains("keys"));
}

/// Iteration 06, D9: the presentation and the ring statement ride the same channel, each its own
/// field, as the plane sent them.
#[test]
fn the_ring_statement_comes_over_the_same_channel() {
    let (url, _) = serve();
    let (presentation, statement) = remote(&url)
        .ring_statement()
        .expect("the statement is served");
    assert_eq!(presentation, b"presentation");
    assert_eq!(statement, b"statement");
}

#[test]
fn skip_verify_over_grpcs_is_refused_with_the_alternative() {
    let outcome = grpc::GrpcRemote::connect(
        "grpcs://127.0.0.1:1",
        &TlsOptions {
            skip_verify: true,
            ..Default::default()
        },
        Box::new(Silent),
    );
    let error = match outcome {
        Err(error) => error,
        Ok(_) => panic!("there is no insecure TLS mode"),
    };
    assert!(error.contains("--tls-ca-file"), "{error}");
}

/// TC-1: a push over `grpcs` presents the operator's token on every call, over TLS, through the
/// one interceptor the channel carries.
#[test]
fn a_push_over_grpcs_carries_the_operators_token() {
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let authority_key =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let authority = params.self_signed(&authority_key).expect("self-signed");
    let issuer = rcgen::Issuer::from_params(&params, &authority_key);
    let server = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("parameters");
    let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let signed = server.signed_by(&server_key, &issuer).expect("signed");
    let dir = std::env::temp_dir().join(format!("permguard-grpcs-token-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("created");
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, authority.pem()).expect("written");

    let listener = TcpListener::bind("127.0.0.1:0").expect("a port is free");
    let address = listener.local_addr().expect("the address is known");
    listener.set_nonblocking(true).expect("non-blocking");
    let seen: std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>> = std::sync::Arc::default();
    let recorder = std::sync::Arc::clone(&seen);
    let identity = tonic::transport::Identity::from_pem(signed.pem(), server_key.serialize_pem());
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the server runtime starts");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("tokio adopts it");
            let record = move |request: Request<()>| {
                recorder.lock().expect("recorded").push(
                    request
                        .metadata()
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .map(ToOwned::to_owned),
                );
                Ok(request)
            };
            let _ = tonic::transport::Server::builder()
                .tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))
                .expect("the server's TLS")
                .add_service(GitLikeStoreServer::with_interceptor(
                    FakePlane::default(),
                    record,
                ))
                .serve_with_incoming(tokio_stream_of(listener))
                .await;
        });
    });

    let remote = grpc::GrpcRemote::connect(
        &format!("grpcs://localhost:{}", address.port()),
        &TlsOptions {
            ca_file: Some(ca),
            token: Some(permguard_peer_client::tls::Secret::new(
                b"op-token-123".to_vec(),
            )),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("connects lazily");
    remote.bind(ZONE, LEDGER);
    let digest = Digest::compute(b"1");
    remote
        .negotiate_push(&NegotiatePushRequest {
            r#ref: "main".into(),
            new_head: digest.clone(),
            expected_ref: None,
            closure: vec![ObjectClaim { digest, size: 3 }],
            request_id: "push-1".into(),
        })
        .expect("the negotiation answers over TLS");
    remote
        .upload(&UploadObjectsRequest {
            objects: vec![b"abc".to_vec()],
            compression: None,
            transfer_id: [9; 16],
        })
        .expect("the upload lands");
    let seen = seen.lock().expect("recorded");
    assert!(seen.len() >= 2, "{seen:?}");
    assert!(
        seen.iter()
            .all(|value| value.as_deref() == Some("Bearer op-token-123")),
        "{seen:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A server that takes the connection and never answers ends the call within its limit, never
/// holding it for ever: what stopped a client's sync of decision and event logs for good.
#[test]
fn a_server_that_never_answers_ends_the_call_within_its_limit() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let url = format!("grpc://{}", listener.local_addr().expect("its address"));
    let held = std::thread::spawn(move || {
        // Accepted and held open, never read nor written.
        let accepted: Vec<_> = listener.incoming().take(3).filter_map(Result::ok).collect();
        std::thread::sleep(std::time::Duration::from_secs(15));
        drop(accepted);
    });
    let limits = permguard_peer_client::grpc::Limits {
        connect: std::time::Duration::from_secs(2),
        call: std::time::Duration::from_secs(2),
        ping_every: std::time::Duration::from_secs(1),
        ping_within: std::time::Duration::from_secs(1),
    };
    let admin = grpc::GrpcAdmin(
        grpc::GrpcChannel::connect_within(&url, &TlsOptions::default(), Box::new(Silent), limits)
            .expect("the endpoint parses"),
        String::new(),
    );
    let started = std::time::Instant::now();
    let answered = admin.list_zones(None, None);
    let took = started.elapsed();
    assert!(answered.is_err(), "nothing answered, nothing listed");
    assert!(
        took < std::time::Duration::from_secs(8),
        "held for {took:?}"
    );
    drop(held);
}
