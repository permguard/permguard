// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One URL, and the scheme decides the transport: `http`/`https` ride the
//! HTTP surface, `grpc`/`grpcs` the gRPC one. Same server, same facade
//! behind it — everything above this file is blind to which door was used.

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, FetchObjectsRequest, FetchObjectsResponse,
    NegotiatePullRequest, NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse,
    UploadObjectsRequest, UploadObjectsResponse,
};

#[cfg(feature = "grpc")]
use crate::grpc::GrpcRemote;
use crate::remote::{RefAnswer, Remote};
#[cfg(feature = "http")]
use crate::remote_http::HttpRemote;
use permguard_peer_client::tls::TlsOptions;

/// Whether a discovery document is the control plane's: a remote is the plane that clones and
/// applies ledgers, and another Permguard plane is refused by name, on both transports (BUG-0022,
/// DEC-0005).
pub(crate) fn control_plane_document(body: &[u8]) -> Result<(), String> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|error| format!("the discovery document does not parse: {error}"))?;
    match value.get("plane").and_then(|plane| plane.as_str()) {
        None => Err("this endpoint answers, but not with a Permguard plane".to_owned()),
        Some("control-plane") => Ok(()),
        Some(other) => Err(format!(
            "this endpoint is the Permguard `{other}`, and a remote is the control plane, which \
             clones and applies ledgers: name the control plane's endpoint"
        )),
    }
}

/// What a Control Plane answers a workspace's first contact (`req1-iam-community.md` Workspace
/// remotes): its Host's presentation and ring statement, as `GetRingStatement` gives them, and the
/// proof (`permguard_host::first_contact`) that binds them to its identifier for the caller's
/// challenge. The caller verifies all three; nothing here is trusted yet.
#[derive(Debug, Clone)]
pub struct FirstContact {
    pub presentation: Vec<u8>,
    pub statement: Vec<u8>,
    pub proof: String,
}

/// everything downstream blind to it — the same [`Remote`] contract either way.
pub enum AnyRemote {
    #[cfg(feature = "http")]
    Http(HttpRemote),
    #[cfg(feature = "grpc")]
    Grpc(GrpcRemote),
}

impl AnyRemote {
    /// Connects by scheme: `http`/`https` ride the HTTP surface, `grpc`/`grpcs`
    /// the gRPC one. Same server, same facade — one URL says which door.
    pub fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
    ) -> Result<Self, String> {
        if permguard_peer_client::transport::is_grpc(url) {
            #[cfg(feature = "grpc")]
            return GrpcRemote::connect(url, tls, narrator).map(Self::Grpc);
            #[cfg(not(feature = "grpc"))]
            return Err(permguard_peer_client::transport::no_grpc(url));
        }
        #[cfg(feature = "http")]
        return HttpRemote::connect(url, tls, narrator).map(Self::Http);
        #[cfg(not(feature = "http"))]
        return Err(permguard_peer_client::transport::no_http(url));
    }

    pub fn bind(&self, zone_id: ZoneId, ledger_id: LedgerId) {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.bind(zone_id, ledger_id),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.bind(zone_id, ledger_id),
        }
    }

    /// Names the tenant of the ledger [`Remote::resolve`] reads: the reference's.
    pub fn set_tenant(&self, tenant: &str) {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.set_tenant(tenant),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.set_tenant(tenant),
        }
    }

    /// A workspace's first contact: what the Control Plane answers `challenge` with.
    pub fn first_contact(&self, challenge: &str) -> Result<FirstContact, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.first_contact(challenge),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.first_contact(challenge),
        }
    }

    pub fn verify_discovery(&self) -> Result<(), String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.verify_discovery(),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.verify_discovery(),
        }
    }

    /// The last failure this remote met, taken, with the class and code the engine's `String`
    /// cannot carry: what a command reports a remote's refusal or absence with (BUG-0002).
    pub fn take_failure(&self) -> Option<permguard_peer_client::failure::Failure> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.take_failure(),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.take_failure(),
        }
    }
}

impl Remote for AnyRemote {
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.resolve(zone, ledger),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.resolve(zone, ledger),
        }
    }

    fn keyring(&self) -> Result<Vec<u8>, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.keyring(),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.keyring(),
        }
    }

    fn ring_statement(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.ring_statement(),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.ring_statement(),
        }
    }

    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.get_ref(r#ref),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.get_ref(r#ref),
        }
    }

    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.negotiate_push(request),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.negotiate_push(request),
        }
    }

    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.upload(request),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.upload(request),
        }
    }

    fn imported_head(&self, r#ref: &str) -> Result<Option<String>, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.imported_head(r#ref),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.imported_head(r#ref),
        }
    }

    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.commit_push(request),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.commit_push(request),
        }
    }

    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.negotiate_pull(request),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.negotiate_pull(request),
        }
    }

    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        match self {
            #[cfg(feature = "http")]
            Self::Http(remote) => remote.fetch(request),
            #[cfg(feature = "grpc")]
            Self::Grpc(remote) => remote.fetch(request),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use permguard_peer_client::narrate::Silent;

    fn scratch() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "permguard-connect-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");

        dir
    }

    fn ca_file() -> std::path::PathBuf {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key generates");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("params build")
            .self_signed(&key)
            .expect("the certificate signs");
        let path = scratch().join("ca.pem");
        std::fs::write(&path, cert.pem()).expect("the certificate writes");

        path
    }

    fn connect(url: &str) -> Result<AnyRemote, String> {
        AnyRemote::connect(url, &TlsOptions::default(), Box::new(Silent))
    }

    fn connect_insecure(url: &str) -> Result<AnyRemote, String> {
        AnyRemote::connect(
            url,
            &TlsOptions {
                skip_verify: true,
                ..TlsOptions::default()
            },
            Box::new(Silent),
        )
    }

    fn connect_with_ca(url: &str) -> Result<AnyRemote, String> {
        AnyRemote::connect(
            url,
            &TlsOptions {
                ca_file: Some(ca_file()),
                ..TlsOptions::default()
            },
            Box::new(Silent),
        )
    }

    #[test]
    fn the_scheme_picks_the_transport() {
        // Connecting is lazy on both sides: what is asserted here is the
        // dispatch, not that anything answers.
        assert!(matches!(
            connect("http://127.0.0.1:6443"),
            Ok(AnyRemote::Http(_))
        ));
        assert!(matches!(
            connect_insecure("https://control.example.com"),
            Ok(AnyRemote::Http(_))
        ));
        assert!(matches!(
            connect("grpc://127.0.0.1:6443"),
            Ok(AnyRemote::Grpc(_))
        ));
        let grpcs = connect_with_ca("grpcs://localhost:6443");
        assert!(matches!(grpcs, Ok(AnyRemote::Grpc(_))), "{:?}", grpcs.err());
    }

    #[test]
    fn what_is_refused_and_why() {
        for (url, expected) in [
            ("127.0.0.1:6443", "a URL"),
            ("ftp://host", "not supported here"),
            ("grpc://host/with/path", "carries a path"),
        ] {
            let error = match connect(url) {
                Err(error) => error,
                Ok(_) => panic!("{url} must be refused"),
            };
            assert!(error.contains(expected), "for {url}: {error}");
        }
    }
}
