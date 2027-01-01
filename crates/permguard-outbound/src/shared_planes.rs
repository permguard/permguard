// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's calls at the Audit and Inventory Plane its platform record names, when they run in
//! another process: each on that Plane's Peer API, at the record's `peer`
//! (`req1-iam-community.md` Platform Plane, Start; Audit Plane; Inventory Plane; APIs).
//!
//! ```text
//! Host  ── TLS 1.3, its credential shown ── the server proved the Plane the record names,
//!          under platform.anchor, before any byte is sent
//!       ── POST /host/v1/registrations/challenge, enroll, register   (PeerCoordinator)
//!       ── POST /host/v1/audit-ship, /audit-ship/heartbeat            (PeerAuditPlane)
//!       ── POST /host/v1/inventory-report, /inventory-report/heartbeat (PeerInventoryPlane)
//! ```
//!
//! | Rule             | Here                                                                       |
//! | ---------------- | -------------------------------------------------------------------------- |
//! | who answers      | the server's credential proves the identifier the record names, never the name it was dialled by |
//! | one token a call | the caller's own, from its credential, its `aud` the Plane: a space's trail with the space's, the Host's trail, its heartbeat and its report with the Host's |
//! | a refusal        | answered with its code, so the Host tells one to send again from one for good |

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::BoxFuture;
use permguard_core::identifier::PermguardId;
use permguard_host::audit::ship::{self, Shipper};
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::inventory;
use permguard_host::membership::registration::host::{Coordinator, SharedPeers};
use permguard_host::session::Refusal;
use permguard_host_core::ids::PlaneId;
use serde::Deserialize;

use crate::registration::{PeerCoordinator, Sources, TIMEOUT, refused, unavailable};
use permguard_peer_client::endpoint::Endpoint;
use permguard_peer_client::http::Client;
use permguard_peer_client::tls::{ServerTrusted, TlsOptions};

/// What every delivery answers: the Plane's acknowledgement, base64url.
#[derive(Deserialize)]
struct Acked {
    ack: String,
}

/// One delivery at `peer`, the server proved to be `plane`, with the token of `space`'s
/// credential (the Host's own under `None`): answers the acknowledgement's bytes.
///
/// The call is synchronous, so it runs as blocking work, never on an async worker (req5 P2): a
/// slow Plane holds a blocking thread for the client's deadline, never the runtime.
async fn deliver(
    sources: &Sources,
    anchor: &Arc<PlatformAnchor>,
    plane: &PermguardId,
    peer: &str,
    space: Option<PlaneId>,
    path: &'static str,
    body: serde_json::Value,
) -> Result<Vec<u8>, Refusal> {
    let (sources, anchor, plane, peer) = (
        Arc::clone(sources),
        Arc::clone(anchor),
        plane.clone(),
        peer.to_owned(),
    );
    permguard_host::blocking::hand_over(move || {
        deliver_now(&sources, &anchor, &plane, &peer, space, path, &body)
    })
    .await
    .map_err(|error| unavailable(format!("the delivery did not end: {error}")))?
}

/// [`deliver`], on the calling thread.
fn deliver_now(
    sources: &Sources,
    anchor: &Arc<PlatformAnchor>,
    plane: &PermguardId,
    peer: &str,
    space: Option<PlaneId>,
    path: &str,
    body: &serde_json::Value,
) -> Result<Vec<u8>, Refusal> {
    let endpoint = Endpoint::parse(peer).map_err(|error| unavailable(error.to_string()))?;
    if !endpoint.is_tls() || endpoint.is_grpc() {
        return Err(unavailable(format!(
            "{peer}: a shared Plane's Peer API is reached over `https`"
        )));
    }
    let source = sources(space).map_err(unavailable)?;
    let tls = TlsOptions {
        authorizer: Some(source.toward(Some(&plane.to_string()))),
        server_trust: Some(ServerTrusted(Arc::new(UnderAnchor::new(
            Arc::clone(anchor),
            plane.clone(),
        )))),
        ..TlsOptions::default()
    };
    let client =
        Client::background(TIMEOUT, tls, true).map_err(|error| unavailable(error.to_string()))?;
    let acked: Acked = permguard_peer_client::rest::call(
        &client,
        &endpoint,
        "POST",
        path,
        Some(&body.to_string()),
    )
    .map_err(refused)?;
    URL_SAFE_NO_PAD
        .decode(&acked.ack)
        .map_err(|_| unavailable("the acknowledgement is not base64url"))
}

fn encoded(
    bytes: Result<Vec<u8>, permguard_host_core::records::RecordError>,
) -> Result<String, Refusal> {
    bytes
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|error| unavailable(error.0))
}

/// The Audit Plane each call names, on its Peer API: `audit.ship` and its heartbeat.
pub struct PeerAuditPlane {
    sources: Sources,
    anchor: Arc<PlatformAnchor>,
}

impl ship::AuditPlane for PeerAuditPlane {
    fn ship<'a>(
        &'a self,
        destination: &'a ship::Destination,
        shipper: Shipper,
        batch: &'a ship::Batch,
    ) -> BoxFuture<'a, Result<ship::Ack, Refusal>> {
        Box::pin(async move {
            let space = match shipper {
                Shipper::Host => None,
                Shipper::Space(plane_id) => Some(PlaneId::from_bytes(plane_id)),
            };
            let body = serde_json::json!({ "batch": encoded(batch.encode())? });
            let ack = deliver(
                &self.sources,
                &self.anchor,
                &destination.audit_plane,
                &destination.peer,
                space,
                "/host/v1/audit-ship",
                body,
            )
            .await?;
            ship::Ack::decode(&ack).map_err(|error| unavailable(error.0))
        })
    }

    fn heartbeat<'a>(
        &'a self,
        destination: &'a ship::Destination,
        heartbeat: &'a ship::Heartbeat,
    ) -> BoxFuture<'a, Result<ship::HeartbeatAck, Refusal>> {
        Box::pin(async move {
            let body = serde_json::json!({ "heartbeat": encoded(heartbeat.encode())? });
            let ack = deliver(
                &self.sources,
                &self.anchor,
                &destination.audit_plane,
                &destination.peer,
                None,
                "/host/v1/audit-ship/heartbeat",
                body,
            )
            .await?;
            ship::HeartbeatAck::decode(&ack).map_err(|error| unavailable(error.0))
        })
    }
}

/// The Inventory Plane each call names, on its Peer API: `inventory.report` and its heartbeat,
/// with the Host's own token.
pub struct PeerInventoryPlane {
    sources: Sources,
    anchor: Arc<PlatformAnchor>,
}

impl inventory::InventoryPlane for PeerInventoryPlane {
    fn report<'a>(
        &'a self,
        destination: &'a inventory::Destination,
        report: &'a [u8],
    ) -> BoxFuture<'a, Result<inventory::Ack, Refusal>> {
        Box::pin(async move {
            let body = serde_json::json!({ "report": URL_SAFE_NO_PAD.encode(report) });
            let ack = deliver(
                &self.sources,
                &self.anchor,
                &destination.inventory_plane,
                &destination.peer,
                None,
                "/host/v1/inventory-report",
                body,
            )
            .await?;
            inventory::Ack::decode(&ack).map_err(|error| unavailable(error.0))
        })
    }

    fn heartbeat<'a>(
        &'a self,
        destination: &'a inventory::Destination,
        heartbeat: &'a inventory::Heartbeat,
    ) -> BoxFuture<'a, Result<inventory::Ack, Refusal>> {
        Box::pin(async move {
            let body = serde_json::json!({ "heartbeat": encoded(heartbeat.encode())? });
            let ack = deliver(
                &self.sources,
                &self.anchor,
                &destination.inventory_plane,
                &destination.peer,
                None,
                "/host/v1/inventory-report/heartbeat",
                body,
            )
            .await?;
            inventory::Ack::decode(&ack).map_err(|error| unavailable(error.0))
        })
    }
}

/// The shared Planes of a platform record on their Peer API, every call with the token of the
/// caller's own credential from `sources`, each Plane proved under `anchor`.
pub struct OnPeer {
    sources: Sources,
    anchor: Arc<PlatformAnchor>,
}

impl OnPeer {
    pub fn new(sources: Sources, anchor: Arc<PlatformAnchor>) -> Self {
        Self { sources, anchor }
    }
}

impl SharedPeers for OnPeer {
    fn coordinator(
        &self,
        identifier: &PermguardId,
        peer: &str,
    ) -> Result<Arc<dyn Coordinator>, String> {
        Ok(Arc::new(PeerCoordinator::new(
            identifier.clone(),
            peer,
            Arc::clone(&self.sources),
            Arc::new(UnderAnchor::new(
                Arc::clone(&self.anchor),
                identifier.clone(),
            )),
        )?))
    }

    fn audit(&self) -> Arc<dyn ship::AuditPlane> {
        Arc::new(PeerAuditPlane {
            sources: Arc::clone(&self.sources),
            anchor: Arc::clone(&self.anchor),
        })
    }

    fn inventory(&self) -> Arc<dyn inventory::InventoryPlane> {
        Arc::new(PeerInventoryPlane {
            sources: Arc::clone(&self.sources),
            anchor: Arc::clone(&self.anchor),
        })
    }
}

/// The shared Planes of the Host composed under `context`, reached on their Peer API: each call
/// with the token of the caller's credential, at the Authority Plane its platform record names,
/// proved under `platform.anchor`. What a composition hands its drivers.
#[cfg(feature = "shared-planes")]
pub fn peers(
    config: &permguard_core::Config,
    context: &permguard_core::ServerContext<'_>,
) -> anyhow::Result<Arc<dyn SharedPeers>> {
    let sources = Arc::new(
        crate::registration::SpaceSources::of(config, context).map_err(anyhow::Error::msg)?,
    );
    let named = config
        .platform()
        .ok_or_else(|| anyhow::anyhow!("`platform` names no Platform Plane"))?;
    let anchor = Arc::new(
        PlatformAnchor::read(&config.resolve(named.anchor())).map_err(anyhow::Error::msg)?,
    );
    Ok(Arc::new(OnPeer::new(
        Arc::new(move |space| sources.source(space)),
        anchor,
    )))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use permguard_peer_client::token_source::{
        AuthorityPlane, Credential, Jwt, Renewal, TokenSource,
    };

    const AUDIT_PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/audit-plane/default";

    /// A listener that accepts every connection and never answers, holding each until released.
    struct Silent {
        address: std::net::SocketAddr,
        held: Arc<Mutex<Vec<std::net::TcpStream>>>,
    }

    impl Silent {
        fn start() -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
            let address = listener.local_addr().expect("its address");
            let held = Arc::new(Mutex::new(Vec::new()));
            let holding = Arc::clone(&held);
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    holding.lock().expect("the held").push(stream);
                }
            });
            Self { address, held }
        }

        /// Closes every connection held, so a call still waiting on one ends at once.
        fn release(&self) {
            self.held.lock().expect("the held").clear();
        }
    }

    /// req5 P2: a delivery is a synchronous call, run as blocking work: on a runtime of one
    /// worker, a Plane that never answers holds a blocking thread, never the worker, so the
    /// runtime's other tasks run on and the caller's own bound cuts its wait.
    #[tokio::test(flavor = "current_thread")]
    async fn a_delivery_to_a_plane_that_never_answers_holds_no_async_worker() {
        let silent = Silent::start();
        let ca = permguard_host_core::x509::testing::Ca::new("acme credential CA", None);
        let anchor = Arc::new(PlatformAnchor::from_pem(&ca.pem()).expect("the anchor"));
        let url = format!("https://{}", silent.address);
        let source = Arc::new(
            TokenSource::new(
                AuthorityPlane {
                    url: url.clone(),
                    issuer: None,
                },
                Credential::Jwt(Jwt::provider(|| {
                    Ok(zeroize::Zeroizing::new("a.b.c".to_owned()))
                })),
                None,
                Renewal::Workload,
                permguard_peer_client::tls::TlsOptions::default(),
            )
            .expect("a token source"),
        );
        let sources: Sources = Arc::new(move |_| Ok(Arc::clone(&source)));
        let plane = PermguardId::parse(AUDIT_PLANE).expect("an identifier");

        let ticks = Arc::new(AtomicUsize::new(0));
        let ticking = Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                ticking.fetch_add(1, Ordering::SeqCst);
            }
        });
        let asked = Instant::now();
        let waited = tokio::time::timeout(
            Duration::from_secs(1),
            deliver(
                &sources,
                &anchor,
                &plane,
                &url,
                None,
                "/host/v1/audit-ship/heartbeat",
                serde_json::json!({ "heartbeat": "" }),
            ),
        )
        .await;
        let took = asked.elapsed();
        ticker.abort();
        silent.release();

        assert!(
            waited.is_err(),
            "the delivery still waited on the silent Plane when its caller's bound cut it"
        );
        assert!(
            took < Duration::from_secs(2),
            "the caller's bound cut its wait at once: {took:?}"
        );
        assert!(
            ticks.load(Ordering::SeqCst) >= 10,
            "the runtime's other tasks ran meanwhile: {} ticks",
            ticks.load(Ordering::SeqCst)
        );
    }
}
