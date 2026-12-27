// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The SPIFFE Workload API, read for an X.509-SVID (`req1-iam-community.md` Authority Plane and
//! SPIFFE, CLI, SDKs): the local socket a workload reads its SVIDs from, `unix://` and an absolute
//! path, or `tcp://` and an IP address with its port (SPIFFE Workload Endpoint, section 4).
//!
//! | Step     | Here                                                                            |
//! | -------- | ------------------------------------------------------------------------------- |
//! | ask      | `SpiffeWorkloadAPI/FetchX509SVID`, with the `workload.spiffe.io: true` metadata every request carries (SPIFFE Workload API, section 5.1) |
//! | answer   | the first message of the stream: every SVID the workload is entitled to        |
//! | choose   | the one whose SPIFFE ID `id` names; without `id`, the only one, and when the socket gives several, refused: `id` is required then |
//! | at start | the first SVID waited for, [`FIRST_SVID_WAIT`] at most: the stream read on until a message gives it, and a refusal (`no identity issued`) or a failed connection asked again after a short pause, since an agent gives a new entry only once it has synced it; past the bound, refused, naming the SPIFFE ID and the last answer |
//! | read     | the SVID's certificates, DER one after the other, and its key, PKCS#8 DER: the chain and the key a credential holds |
//! | again    | an SVID is held until half its validity has passed, as SPIRE rotates it, then read anew, from the first message, never waited for: a new SVID is a new credential, so a new token and a new connection |
//!
//! Only the X.509-SVID is read: a JWT-SVID is a bearer, refused for workloads. Nothing here
//! prints or logs a key.

use std::sync::Mutex;
use std::time::Duration;

use zeroize::Zeroizing;

/// How long the socket may take to answer.
const TIMEOUT: Duration = Duration::from_secs(10);

/// How long the first SVID is waited for (`req1-iam-community.md` One SVID per space, At start;
/// `req3-oidc-private-issuers.md` An SVID the agent has not synced yet). A SPIRE agent gives a
/// registration entry only once it has synced it, every 5 seconds by default, so a workload
/// registered as it starts, as Permguard Admin's lab registers a Host and as SPIRE registers a
/// Pod, may ask before its SVID is there: 30 seconds is several syncs, and still a refusal an
/// operator sees soon when the SVID never comes. A renewal never waits: the SVID it replaces is
/// still valid.
pub const FIRST_SVID_WAIT: Duration = Duration::from_secs(30);

/// The first pause before the Workload API is asked again at start, doubled each time up to
/// [`AGAIN_AT_MOST`].
const AGAIN_FIRST: Duration = Duration::from_millis(100);

/// The longest pause between two asks at start.
const AGAIN_AT_MOST: Duration = Duration::from_secs(2);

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

/// The Workload API at one socket, and the SVID taken from it.
pub struct WorkloadApi {
    socket: String,
    id: Option<String>,
    /// The SVID held, its chain's PEM and its key's, and when it is read anew.
    held: Mutex<Option<Held>>,
}

struct Held {
    chain_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
    renew_at: u64,
}

impl std::fmt::Debug for WorkloadApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkloadApi")
            .field("socket", &self.socket)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for WorkloadApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.id {
            Some(id) => write!(f, "the SVID {id} of the Workload API at {}", self.socket),
            None => write!(f, "the SVID of the Workload API at {}", self.socket),
        }
    }
}

impl WorkloadApi {
    /// The Workload API at `socket`, taking the SVID of `id`, or the only one it gives. Both are
    /// checked as the configuration checks them: a socket of the two forms, a SPIFFE ID with a
    /// path.
    pub fn new(socket: &str, id: Option<&str>) -> Result<Self, String> {
        permguard_core::credential::check_workload_socket(socket)?;
        if let Some(id) = id {
            permguard_core::credential::check_spiffe_id(id)?;
        }
        Ok(Self {
            socket: socket.to_owned(),
            id: id.map(str::to_owned),
            held: Mutex::new(None),
        })
    }

    /// The SVID's chain and key, as PEM: the one held until half its validity has passed, else
    /// read from the socket now; the first one waited for, [`FIRST_SVID_WAIT`] at most.
    pub fn fetch(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
        self.fetch_within(FIRST_SVID_WAIT)
    }

    /// [`Self::fetch`], the first SVID waited for `first_wait` at most: [`FIRST_SVID_WAIT`], but
    /// in a test.
    pub fn fetch_within(
        &self,
        first_wait: Duration,
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
        let now = permguard_core::time::unix_now();
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(kept) = held.as_ref()
            && now < kept.renew_at
        {
            return Ok((kept.chain_pem.clone(), kept.key_pem.clone()));
        }
        // Only the first SVID is waited for: a renewal reads the first message, as ever.
        let wait = held.is_none().then_some(first_wait);
        let svid = self.ask(wait)?;
        let read = read_svid(&svid)?;
        let answer = (read.chain_pem.clone(), read.key_pem.clone());
        *held = Some(read);
        Ok(answer)
    }

    /// The one SVID this client takes of `svids`: when it is not there, a failure the next
    /// message may mend, the Workload API giving it once its agent has synced it; when several
    /// are and no `id` names one, a failure no message mends.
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

    /// The SVID this client takes, asked of the socket now: from the first message of
    /// `FetchX509SVID`, or, with `wait`, from the first message that gives it within `wait`.
    /// Asked on a thread of its own, with a runtime of its own, so a caller that runs on an
    /// asynchronous runtime, as a Host's registration pass does, blocks only its own task's
    /// thread and never nests one runtime in another.
    fn ask(&self, wait: Option<Duration>) -> Result<X509Svid, String> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| self.ask_here(wait))
                .join()
                .unwrap_or_else(|_| {
                    Err(format!(
                        "the Workload API at {}: its reader stopped",
                        self.socket
                    ))
                })
        })
    }

    /// [`Self::ask`] on the calling thread, which runs no asynchronous runtime.
    fn ask_here(&self, wait: Option<Duration>) -> Result<X509Svid, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| {
                format!(
                    "the Workload API at {}: starting its runtime: {error}",
                    self.socket
                )
            })?;
        runtime.block_on(async {
            match wait {
                None => self.read(None).await.map_err(|failure| failure.why),
                Some(bound) => self.wait_for(bound).await,
            }
        })
    }

    /// The first SVID, waited for `bound` at most (`req1-iam-community.md` One SVID per space,
    /// At start): asked again, after a pause that doubles from [`AGAIN_FIRST`] to
    /// [`AGAIN_AT_MOST`], while the answer is one a later ask may mend; past `bound`, refused,
    /// naming the SPIFFE ID and the last answer.
    async fn wait_for(&self, bound: Duration) -> Result<X509Svid, String> {
        let until = tokio::time::Instant::now() + bound;
        let mut pause = AGAIN_FIRST;
        loop {
            let failure = match self.read(Some(until)).await {
                Ok(svid) => return Ok(svid),
                Err(failure) if !failure.again => return Err(failure.why),
                Err(failure) => failure,
            };
            if tokio::time::Instant::now() + pause >= until {
                return Err(format!(
                    "{self} was not given within {}s; its last answer: {}",
                    bound.as_secs(),
                    failure.why
                ));
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(AGAIN_AT_MOST);
        }
    }

    /// One `FetchX509SVID`: the SVID this client takes of its first message, within [`TIMEOUT`];
    /// or, given `until`, of the first message that gives it, the stream read on until then.
    async fn read(&self, until: Option<tokio::time::Instant>) -> Result<X509Svid, Failure> {
        let failed = |why: String, again: bool| Failure {
            why: format!("the Workload API at {}: {why}", self.socket),
            again,
        };
        // A refusal the agent mends once it has synced the entry (`no identity issued`), or an
        // agent not answering yet, is asked again at start; any other is final.
        let status = |status: tonic::Status| {
            failed(
                format!("FetchX509SVID: {}", status.message()),
                matches!(
                    status.code(),
                    tonic::Code::PermissionDenied | tonic::Code::Unavailable
                ),
            )
        };
        // The last message's answer, when one did not give the SVID: what a wait cut short names.
        let mut missing = None;
        let exchange = async {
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
            loop {
                // A stream that ends after a message without the SVID is answered by that
                // message: it says which SVID was not there.
                let Some(answer) = stream.message().await.map_err(status)? else {
                    return Err(missing.take().unwrap_or_else(|| {
                        failed("FetchX509SVID answered nothing".to_owned(), true)
                    }));
                };
                match self.choose(answer.svids) {
                    // At start the stream is read on: the agent sends a new message once it has
                    // synced an entry.
                    Err(failure) if until.is_some() && failure.again => missing = Some(failure),
                    chosen => return chosen,
                }
            }
        };
        match until {
            None => tokio::time::timeout(TIMEOUT, exchange)
                .await
                .unwrap_or_else(|_| {
                    Err(failed(
                        format!("no answer within {}s", TIMEOUT.as_secs()),
                        true,
                    ))
                }),
            Some(until) => match tokio::time::timeout_at(until, exchange).await {
                Ok(read) => read,
                Err(_) => Err(missing
                    .unwrap_or_else(|| failed("no SVID before the wait ended".to_owned(), true))),
            },
        }
    }
}

/// Why the Workload API gave no SVID to take, and whether asking again may mend it.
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

/// The chain and key of `svid` as PEM, and when to read the next one: once half its validity
/// has passed.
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
        renew_at: not_before.saturating_add(not_after.saturating_sub(not_before) / 2),
    })
}
