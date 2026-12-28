// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The SPIFFE Workload API, read for an X.509-SVID (`req1-iam-community.md` Authority Plane and
//! SPIFFE, CLI, SDKs): the local socket a workload reads its SVIDs from, `unix://` and an absolute
//! path, or `tcp://` and an IP address with its port (SPIFFE Workload Endpoint, section 4).
//!
//! | Step     | Here                                                                            |
//! | -------- | ------------------------------------------------------------------------------- |
//! | ask      | `SpiffeWorkloadAPI/FetchX509SVID`, with the `workload.spiffe.io: true` metadata every request carries (SPIFFE Workload API, section 5.1) |
//! | answer   | a stream: every SVID the workload is entitled to, then again at each rotation the agent makes |
//! | choose   | the one whose SPIFFE ID `id` names; without `id`, the only one, and when the socket gives several, refused: `id` is required then |
//! | at start | the first SVID waited for, [`FIRST_SVID_WAIT`] at most: the stream read on until a message gives it, and a refusal (`no identity issued`) or a failed connection asked again after a short pause, since an agent gives a new entry only once it has synced it; past the bound, refused, naming the SPIFFE ID and the last answer |
//! | renewal  | in the background, one per [`WorkloadApi`]: the stream kept open on a thread of its own, each SVID the agent pushes taken, and the stream opened again from 1 s, doubling up to 30 s, when it fails (`req5-startup-and-lab-robustness.md` F7, O3) |
//! | guard    | a stream that gives no new SVID once the one held is past two thirds of its validity, where SPIRE has rotated it at half, is dropped and opened again, so the agent is asked anew: an agent that keeps its stream open but stops pushing never runs the SVID held to its end |
//! | read     | the SVID held, never waited for once one is: its certificates, DER one after the other, and its key, PKCS#8 DER, the chain and the key a credential holds; until its `not_after` while a renewal fails, and past it a refusal |
//! | shared   | [`WorkloadApi::shared`]: one per socket and SPIFFE ID in a process, so a Host's TLS handshake, its first-contact proofs and its outbound connections read the same SVID, renewed once; the last holder that drops it stops its renewal |
//!
//! Only the X.509-SVID is read: a JWT-SVID is a bearer, refused for workloads. Nothing here
//! prints or logs a key.

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// How long the socket may take to answer: to accept the connection, open the stream and give its
/// first message.
const TIMEOUT: Duration = Duration::from_secs(10);

/// How long the first SVID is waited for (`req1-iam-community.md` One SVID per space, At start;
/// `req3-oidc-private-issuers.md` An SVID the agent has not synced yet). A SPIRE agent gives a
/// registration entry only once it has synced it, every 5 seconds by default, so a workload
/// registered as it starts, as Permguard Admin's lab registers a Host and as SPIRE registers a
/// Pod, may ask before its SVID is there: 30 seconds is several syncs, and still a refusal an
/// operator sees soon when the SVID never comes. A renewal never waits: the SVID it replaces is
/// still valid.
pub const FIRST_SVID_WAIT: Duration = Duration::from_secs(30);

/// The first pause before the Workload API is asked again while no SVID is held, doubled each time
/// up to [`AGAIN_AT_MOST`].
const AGAIN_FIRST: Duration = Duration::from_millis(100);

/// The longest pause between two asks while no SVID is held.
const AGAIN_AT_MOST: Duration = Duration::from_secs(2);

/// The first pause before the stream is opened again once an SVID is held, doubled each time up to
/// [`RENEW_AGAIN_AT_MOST`] (`req5-startup-and-lab-robustness.md` F7, its choice): the SVID held
/// serves meanwhile.
const RENEW_AGAIN_FIRST: Duration = Duration::from_secs(1);

/// The longest pause between two openings of the stream once an SVID is held.
const RENEW_AGAIN_AT_MOST: Duration = Duration::from_secs(30);

/// The metadata every Workload API request carries, so a request smuggled through a proxy is
/// refused by the agent (SPIFFE Workload API, section 5.1).
const SECURITY_HEADER: &str = "workload.spiffe.io";

/// `X509SVIDRequest`: empty.
#[derive(Clone, PartialEq, prost::Message)]
pub struct X509SvidRequest {}

/// `X509SVIDResponse`: the SVIDs; the CRLs and federated bundles it also carries are the
/// Authority Plane's to read, never a client's.
#[derive(Clone, PartialEq, prost::Message)]
pub struct X509SvidResponse {
    #[prost(message, repeated, tag = "1")]
    pub svids: Vec<X509Svid>,
}

/// `X509SVID`: one SVID.
#[derive(Clone, PartialEq, prost::Message)]
pub struct X509Svid {
    #[prost(string, tag = "1")]
    pub spiffe_id: String,
    /// The certificates, ASN.1 DER one after the other, the SVID first.
    #[prost(bytes = "vec", tag = "2")]
    pub x509_svid: Vec<u8>,
    /// The key, PKCS#8 DER.
    #[prost(bytes = "vec", tag = "3")]
    pub x509_svid_key: Vec<u8>,
    /// The trust bundle of its trust domain, ASN.1 DER.
    #[prost(bytes = "vec", tag = "4")]
    pub bundle: Vec<u8>,
    #[prost(string, tag = "5")]
    pub hint: String,
}

/// The Workload API at one socket, the SVID taken from it, and its renewal: a thread of its own,
/// with a runtime of its own, that holds the `FetchX509SVID` stream open and takes each SVID the
/// agent pushes. Dropping it stops the renewal: the thread, its runtime and its stream end.
pub struct WorkloadApi {
    shared: Arc<Shared>,
    /// Dropped to stop the renewal.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    renewal: Option<std::thread::JoinHandle<()>>,
}

/// What the caller and the renewal share: the socket, the SPIFFE ID, and what the stream gave.
struct Shared {
    socket: String,
    id: Option<String>,
    /// Held only to read or replace what it holds, never across an ask.
    state: Mutex<State>,
    /// Told each time the stream gives an answer, so a first wait ends as soon as it can.
    answered: Condvar,
}

#[derive(Default)]
struct State {
    /// The SVID held, the last the stream gave.
    held: Option<Arc<Held>>,
    /// The last answer that gave no SVID, or `None` once one gave it.
    last: Option<Failure>,
    /// Whether a renewal failure of the SVID held was logged: once until an SVID is given again.
    failing: bool,
}

struct Held {
    chain_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
    /// When the SVID stops being valid (seconds since the epoch): never served past it.
    not_after: u64,
    /// When a stream that pushed no new SVID is dropped and the agent asked anew (seconds since
    /// the epoch): two thirds of its validity, [`renewal_point`].
    renew_by: u64,
}

/// When an SVID valid from `not_before` to `not_after` must have been replaced: two thirds of its
/// validity. SPIRE rotates an SVID once half of it has passed, so a stream silent past this point
/// has missed a rotation, and a third of the validity is left to ask again.
fn renewal_point(not_before: u64, not_after: u64) -> u64 {
    not_before.saturating_add(not_after.saturating_sub(not_before) / 3 * 2)
}

impl std::fmt::Debug for WorkloadApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkloadApi")
            .field("socket", &self.shared.socket)
            .field("id", &self.shared.id)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for WorkloadApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.shared.fmt(f)
    }
}

impl std::fmt::Display for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.id {
            Some(id) => write!(f, "the SVID {id} of the Workload API at {}", self.socket),
            None => write!(f, "the SVID of the Workload API at {}", self.socket),
        }
    }
}

/// The Workload APIs of this process, one per socket and SPIFFE ID, each kept by its holders
/// alone: an entry whose holders all dropped it is gone, and its renewal stopped with it.
type Registry = Mutex<HashMap<(String, Option<String>), Weak<WorkloadApi>>>;

fn registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(Registry::default)
}

impl WorkloadApi {
    /// The Workload API at `socket`, taking the SVID of `id`, or the only one it gives, its renewal
    /// started. Both are checked as the configuration checks them: a socket of the two forms, a
    /// SPIFFE ID with a path.
    pub fn new(socket: &str, id: Option<&str>) -> Result<Self, String> {
        permguard_core::credential::check_workload_socket(socket)?;
        if let Some(id) = id {
            permguard_core::credential::check_spiffe_id(id)?;
        }
        let shared = Arc::new(Shared {
            socket: socket.to_owned(),
            id: id.map(str::to_owned),
            state: Mutex::new(State::default()),
            answered: Condvar::new(),
        });
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let renewing = Arc::clone(&shared);
        let renewal = std::thread::Builder::new()
            .name("permguard-workload-api".to_owned())
            .spawn(move || renewing.renew(stopped))
            .map_err(|error| format!("{shared}: starting its renewal: {error}"))?;
        Ok(Self {
            shared,
            stop: Some(stop),
            renewal: Some(renewal),
        })
    }

    /// The Workload API at `socket` for `id` this process already reads, or a new one: one per
    /// socket and SPIFFE ID, so every reader of a space's SVID reads the one renewal. It lives as
    /// long as one of its holders keeps it.
    pub fn shared(socket: &str, id: Option<&str>) -> Result<Arc<Self>, String> {
        let key = (socket.to_owned(), id.map(str::to_owned));
        let mut apis = registry().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(api) = apis.get(&key).and_then(Weak::upgrade) {
            return Ok(api);
        }
        let api = Arc::new(Self::new(socket, id)?);
        apis.retain(|_, held| held.strong_count() > 0);
        apis.insert(key, Arc::downgrade(&api));
        Ok(api)
    }

    /// The SVID's chain and key, as PEM: the one held, never waited for; the first one waited for,
    /// [`FIRST_SVID_WAIT`] at most. Refused past the `not_after` of the one held while the
    /// Workload API gives no new one.
    pub fn fetch(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
        self.fetch_within(FIRST_SVID_WAIT)
    }

    /// [`Self::fetch`], the first SVID waited for `first_wait` at most: [`FIRST_SVID_WAIT`], but
    /// in a test.
    pub fn fetch_within(
        &self,
        first_wait: Duration,
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
        let shared = &self.shared;
        let started = Instant::now();
        let mut state = shared.lock();
        loop {
            if let Some(held) = state.held.clone() {
                let last = state.last.as_ref().map(|failure| failure.why.clone());
                drop(state);
                return shared.serve(&held, last);
            }
            // No SVID yet: an answer no later message mends is the answer now.
            if let Some(last) = state.last.as_ref().filter(|last| !last.again) {
                return Err(last.why.clone());
            }
            let waited = started.elapsed();
            if waited >= first_wait {
                let last = state.last.as_ref().map_or_else(
                    || {
                        format!(
                            "the Workload API at {}: no SVID before the wait ended",
                            shared.socket
                        )
                    },
                    |last| last.why.clone(),
                );
                return Err(format!(
                    "{shared} was not given within {}s; its last answer: {last}",
                    first_wait.as_secs()
                ));
            }
            state = shared
                .answered
                .wait_timeout(state, first_wait - waited)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Drop for WorkloadApi {
    /// Stops the renewal and waits for its thread, which ends its stream and its runtime as soon
    /// as it is told.
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(renewal) = self.renewal.take() {
            let _ = renewal.join();
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `held`, while it is valid: past its `not_after` a refusal naming when it ended and `last`,
    /// the renewal's last answer.
    fn serve(
        &self,
        held: &Held,
        last: Option<String>,
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
        if held.not_after <= permguard_core::time::unix_now() {
            let ended =
                permguard_core::time::to_rfc3339(i64::try_from(held.not_after).unwrap_or(0));
            return Err(match last {
                Some(last) => format!(
                    "{self} ended at {ended} and the Workload API gave no new one; its last \
                     answer: {last}"
                ),
                None => format!("{self} ended at {ended} and the Workload API gave no new one"),
            });
        }
        Ok((held.chain_pem.clone(), held.key_pem.clone()))
    }

    /// Holds `held`, the SVID the stream gave, and tells whoever waits for it: whether it is a new
    /// one, not the SVID already held given again.
    fn take(&self, held: Held) -> bool {
        let (new, renewed) = {
            let mut state = self.lock();
            state.last = None;
            if state
                .held
                .as_ref()
                .is_some_and(|kept| kept.chain_pem == held.chain_pem)
            {
                (false, false)
            } else {
                state.held = Some(Arc::new(held));
                (true, std::mem::take(&mut state.failing))
            }
        };
        self.answered.notify_all();
        if renewed {
            tracing::info!(
                event.name = "client.svid_renewed",
                component = "client",
                svid = %self,
                "the Workload API gave a new SVID after its renewal failed"
            );
        }
        new
    }

    /// When the stream must have given a new SVID, as an instant of the renewal's runtime: the
    /// renewal point of the SVID held, `None` while none is.
    fn renewal_due(&self) -> Option<tokio::time::Instant> {
        let renew_by = self.lock().held.as_ref()?.renew_by;
        let left = renew_by.saturating_sub(permguard_core::time::unix_now());
        Some(tokio::time::Instant::now() + Duration::from_secs(left))
    }

    /// Keeps `failure` as the last answer, the SVID held kept, and tells whoever waits for one.
    fn fail(&self, failure: Failure) {
        let first = {
            let mut state = self.lock();
            let held = state.held.as_ref().map(|held| held.not_after);
            let first = held.filter(|_| !state.failing);
            if first.is_some() {
                state.failing = true;
            }
            state.last = Some(failure.clone());
            first
        };
        self.answered.notify_all();
        if let Some(not_after) = first {
            tracing::warn!(
                event.name = "client.svid_renewal_failed",
                component = "client",
                svid = %self,
                error = %failure.why,
                not_after = %permguard_core::time::to_rfc3339(i64::try_from(not_after).unwrap_or(0)),
                "the SVID held serves until its end while the Workload API is asked again"
            );
        }
    }

    /// Whether an SVID is held.
    fn holds(&self) -> bool {
        self.lock().held.is_some()
    }

    /// The renewal, on its own thread: a runtime of its own that follows the stream until `stopped`
    /// says its [`WorkloadApi`] was dropped.
    fn renew(&self, stopped: tokio::sync::oneshot::Receiver<()>) {
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                return self.fail(Failure {
                    why: format!(
                        "the Workload API at {}: starting its runtime: {error}",
                        self.socket
                    ),
                    again: false,
                });
            }
        };
        runtime.block_on(async {
            tokio::select! {
                _ = stopped => {}
                () = self.follow() => {}
            }
        });
    }

    /// Opens the stream, takes what it gives, and opens it again when it fails: after a pause that
    /// doubles from [`AGAIN_FIRST`] to [`AGAIN_AT_MOST`] while no SVID is held, as the first one is
    /// waited for, and from [`RENEW_AGAIN_FIRST`] to [`RENEW_AGAIN_AT_MOST`] once one is; the
    /// pause starts again from its first once a stream gave a new SVID.
    async fn follow(&self) {
        let mut pause: Option<Duration> = None;
        loop {
            let (failure, gave) = self.stream().await;
            self.fail(failure);
            let (first, most) = if self.holds() {
                (RENEW_AGAIN_FIRST, RENEW_AGAIN_AT_MOST)
            } else {
                (AGAIN_FIRST, AGAIN_AT_MOST)
            };
            let next = match pause {
                Some(pause) if !gave => (pause * 2).clamp(first, most),
                _ => first,
            };
            pause = Some(next);
            tokio::time::sleep(next).await;
        }
    }

    /// The SVID this client takes of `svids`: when it is not there, a failure the next message may
    /// mend, the Workload API giving it once its agent has synced it; when several are and no `id`
    /// names one, a failure no message mends.
    fn choose(&self, svids: Vec<X509Svid>) -> Result<X509Svid, Failure> {
        let given = svids.len();
        match &self.id {
            Some(id) => svids
                .into_iter()
                .find(|svid| svid.spiffe_id == *id)
                .ok_or_else(|| Failure {
                    why: format!("the Workload API at {} gives no SVID {id}", self.socket),
                    again: true,
                }),
            None => {
                let mut svids = svids.into_iter();
                match (svids.next(), svids.next()) {
                    (Some(svid), None) => Ok(svid),
                    (None, _) => Err(Failure {
                        why: format!("the Workload API at {} gives no SVID", self.socket),
                        again: true,
                    }),
                    (Some(_), Some(_)) => Err(Failure {
                        why: format!(
                            "the Workload API at {} gives {given} SVIDs: name the one to take \
                             (credential.spiffe.id)",
                            self.socket
                        ),
                        again: false,
                    }),
                }
            }
        }
    }

    /// One `FetchX509SVID`, followed until it fails: the connection, the stream and its first
    /// message within [`TIMEOUT`], then every message, each SVID it gives taken and every other
    /// answer kept as the last, until the SVID held is past its renewal point with no new one
    /// given. Answers why it ended, and whether it gave a new SVID.
    async fn stream(&self) -> (Failure, bool) {
        let failed = |why: String, again: bool| Failure {
            why: format!("the Workload API at {}: {why}", self.socket),
            again,
        };
        // A refusal the agent mends once it has synced the entry (`no identity issued`), or an
        // agent not answering yet, is asked again soon; any other is final until it is asked again.
        let status = |status: tonic::Status| {
            failed(
                format!("FetchX509SVID: {}", status.message()),
                matches!(
                    status.code(),
                    tonic::Code::PermissionDenied | tonic::Code::Unavailable
                ),
            )
        };
        let opened = async {
            let channel = connect(&self.socket)
                .await
                .map_err(|why| failed(why, true))?;
            let mut grpc = tonic::client::Grpc::new(channel);
            grpc.ready()
                .await
                .map_err(|error| failed(format!("the connection: {error}"), true))?;
            let mut request = tonic::Request::new(X509SvidRequest {});
            request.metadata_mut().insert(
                SECURITY_HEADER,
                tonic::metadata::MetadataValue::from_static("true"),
            );
            let codec = tonic_prost::ProstCodec::<X509SvidRequest, X509SvidResponse>::default();
            let mut stream = grpc
                .server_streaming(
                    request,
                    // The X.509-SVID call of the Workload API, a client call, never a route.
                    http::uri::PathAndQuery::from_static("/SpiffeWorkloadAPI/FetchX509SVID"),
                    codec,
                )
                .await
                .map_err(status)?
                .into_inner();
            let first = stream.message().await.map_err(status)?;
            Ok((stream, first))
        };
        let (mut stream, mut message) = match tokio::time::timeout(TIMEOUT, opened).await {
            Ok(Ok(opened)) => opened,
            Ok(Err(failure)) => return (failure, false),
            Err(_) => {
                return (
                    failed(format!("no answer within {}s", TIMEOUT.as_secs()), true),
                    false,
                );
            }
        };
        let mut gave = false;
        // The last message's answer, when it did not give the SVID: a stream that ends after it is
        // answered by it, since it says which SVID was not there.
        let mut missing = None;
        loop {
            let Some(answer) = message else {
                let ended = if gave {
                    "FetchX509SVID ended its stream"
                } else {
                    "FetchX509SVID answered nothing"
                };
                return (
                    missing.unwrap_or_else(|| failed(ended.to_owned(), true)),
                    gave,
                );
            };
            match self
                .choose(answer.svids)
                .and_then(|svid| read_svid(&svid).map_err(|why| Failure { why, again: false }))
            {
                Ok(held) => {
                    gave |= self.take(held);
                    missing = None;
                }
                // The agent sends a new message once it has synced an entry: the stream is read on,
                // the SVID held, if any, kept.
                Err(failure) => {
                    self.fail(failure.clone());
                    missing = Some(failure);
                }
            }
            // The guard: a stream silent past the renewal point of the SVID held has missed a
            // rotation, and is dropped so the agent is asked anew.
            let next = match self.renewal_due() {
                Some(due) => match tokio::time::timeout_at(due, stream.message()).await {
                    Ok(next) => next,
                    Err(_) => {
                        return (
                            failed(
                                "no new SVID given past the renewal point of the one held: the \
                                 stream is opened again"
                                    .to_owned(),
                                true,
                            ),
                            gave,
                        );
                    }
                },
                None => stream.message().await,
            };
            message = match next {
                Ok(message) => message,
                Err(error) => return (status(error), gave),
            };
        }
    }
}

/// Why the Workload API gave no SVID to take, and whether asking again may mend it.
#[derive(Clone)]
struct Failure {
    why: String,
    again: bool,
}

/// A channel to the socket: a Unix domain socket, or TCP to an IP address.
async fn connect(socket: &str) -> Result<tonic::transport::Channel, String> {
    if let Some(address) = socket.strip_prefix("tcp://") {
        return tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .map_err(|error| error.to_string())?
            .connect_timeout(TIMEOUT)
            .connect()
            .await
            .map_err(|error| format!("connecting: {error}"));
    }
    #[cfg(unix)]
    if let Some(path) = socket.strip_prefix("unix://") {
        let path = path.to_owned();
        // The URI names no address: the connector below reaches the socket whatever it says.
        return tonic::transport::Endpoint::from_static("http://localhost")
            .connect_timeout(TIMEOUT)
            .connect_with_connector(tower::service_fn(move |_: http::Uri| {
                let path = path.clone();
                async move {
                    tokio::net::UnixStream::connect(path)
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await
            .map_err(|error| format!("connecting: {error}"));
    }
    Err(format!(
        "`{socket}` is not a Workload API this platform reaches: `unix://` sockets are read on \
         Unix only, `tcp://` everywhere"
    ))
}

/// The chain and key of `svid` as PEM, when it must have been renewed, and when it stops being
/// valid.
fn read_svid(svid: &X509Svid) -> Result<Held, String> {
    use base64::Engine as _;
    use x509_parser::prelude::{FromDer as _, X509Certificate};

    // A key's PEM is wiped once dropped, and so is every text it is made of.
    let pem = |label: &str, der: &[u8]| {
        let body = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
        let mut text = Zeroizing::new(Vec::with_capacity(body.len() + body.len() / 64 + 64));
        text.extend_from_slice(format!("-----BEGIN {label}-----\n").as_bytes());
        for line in body.as_bytes().chunks(64) {
            text.extend_from_slice(line);
            text.push(b'\n');
        }
        text.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
        text
    };
    let mut rest = svid.x509_svid.as_slice();
    let mut chain_pem = Vec::new();
    let mut validity = None;
    while !rest.is_empty() {
        let (after, certificate) = X509Certificate::from_der(rest).map_err(|error| {
            format!(
                "the SVID {} holds a certificate that does not read: {error}",
                svid.spiffe_id
            )
        })?;
        let der = &rest[..rest.len() - after.len()];
        if validity.is_none() {
            let seconds =
                |time: &x509_parser::time::ASN1Time| u64::try_from(time.timestamp()).unwrap_or(0);
            validity = Some((
                seconds(&certificate.validity().not_before),
                seconds(&certificate.validity().not_after),
            ));
        }
        chain_pem.extend_from_slice(&pem("CERTIFICATE", der));
        rest = after;
    }
    let (not_before, not_after) =
        validity.ok_or_else(|| format!("the SVID {} holds no certificate", svid.spiffe_id))?;
    if svid.x509_svid_key.is_empty() {
        return Err(format!("the SVID {} comes with no key", svid.spiffe_id));
    }
    Ok(Held {
        chain_pem,
        key_pem: pem("PRIVATE KEY", &svid.x509_svid_key),
        not_after,
        renew_by: renewal_point(not_before, not_after),
    })
}
