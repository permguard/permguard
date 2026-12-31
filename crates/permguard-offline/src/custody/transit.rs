// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The remote custody providers the server composes (WP-3.2, owner decisions of 2026-10-08).
//!
//! | Provider       | Holds                                                     | Reached through                         |
//! | -------------- | --------------------------------------------------------- | --------------------------------------- |
//! | Vault Transit  | non-exportable signing keys, and a derived AES KEK        | HTTPS to `operations.keys.kms.address`  |
//!
//! A Transit key is named by the provider, `pg-<ring>-<random>`, and the ring keeps the name in
//! `private/<slot>.ref`: the slot is the key's thumbprint, so the reference cannot name other
//! material. Signing keys are created non-exportable; the KEK is a Transit key created with
//! `derived: true` by the operator, so the wrap context is cryptographically bound as the
//! Transit `context`. The token is resolved from the secret store and sent as `X-Vault-Token`,
//! never logged.
//!
//! The key providers' API is synchronous; every request runs on a thread of the provider's own,
//! with a runtime of its own, so a signing never blocks the server's runtime on the network.
//!
//! # A slow Vault holds no caller for good (req5 P4)
//!
//! | Bound                      | Value                                                       |
//! | -------------------------- | ----------------------------------------------------------- |
//! | requests sent at once      | [`SENDERS`], each on a thread of its own                    |
//! | requests waiting for one   | [`QUEUE`]; one more is refused at once, never queued        |
//! | one request                | [`TIMEOUT`], each address the KMS resolves to 5 s of it     |
//! | a caller's wait            | [`WAIT`], queued and sent together                          |
//!
//! A job whose caller stopped waiting, its [`WAIT`] passed or its thread gone, is dropped before
//! it is sent, so a backlog behind a slow Vault drains as its callers give up rather than being
//! sent to the Vault long after anyone reads the answer.

use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use permguard_host::identity::Suite;
use permguard_host::keys::custody::{Remote, Wrap};
use permguard_host::keys::slots::{Kind, SlotStore};
use permguard_host::keys::{Custody, KeyError, KeyProvider};
use permguard_host_core::keys::PublicKey;

/// How long one Transit request may take before it fails.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How many requests are sent at once, so one slow signature does not hold the others.
const SENDERS: usize = 4;
/// How many requests wait for a sender; one more is refused at once.
const QUEUE: usize = 16;
/// How long a caller waits for its answer, queued and sent together: within a request's own
/// 30 seconds, so the request answers before its timeout.
const WAIT: Duration = Duration::from_secs(20);
/// The most bytes a Transit answer may carry.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// The wrapping algorithm a Transit KEK writes.
pub const WRAP_TRANSIT: &str = permguard_core::domains::format::TRANSIT_KEK_WRAP_V1;

/// One request to Transit, and where its answer goes.
struct Job {
    method: http::Method,
    path: String,
    body: Option<Zeroizing<String>>,
    answer: mpsc::Sender<Result<Value, CallError>>,
    /// When its caller stops waiting.
    deadline: Instant,
    /// Gone once its caller stopped waiting: the job is then dropped unsent.
    waiting: Weak<()>,
}

impl Job {
    /// Whether its caller still waits for it.
    fn awaited(&self) -> bool {
        self.waiting.strong_count() > 0 && Instant::now() < self.deadline
    }
}

/// The bounds of a Transit client: [`SHAPE`] outside the tests.
#[derive(Debug, Clone, Copy)]
struct Shape {
    senders: usize,
    queue: usize,
    wait: Duration,
}

/// The bounds every Transit client has.
const SHAPE: Shape = Shape {
    senders: SENDERS,
    queue: QUEUE,
    wait: WAIT,
};

/// Why a Transit request failed.
#[derive(Debug)]
enum CallError {
    /// Transit answered and refused: its status and what it said, never the request.
    Refused(http::StatusCode, String),
    /// Transit was not reached, or did not answer in time.
    Unreachable(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(status, errors) => write!(f, "the KMS refused ({status}): {errors}"),
            Self::Unreachable(why) => f.write_str(why),
        }
    }
}

/// A Vault (or OpenBao) Transit mount.
pub struct Transit {
    jobs: mpsc::SyncSender<Job>,
    /// The jobs queued and not yet taken by a sender.
    queued: Arc<AtomicUsize>,
    wait: Duration,
    mount: String,
}

impl fmt::Debug for Transit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transit")
            .field("mount", &self.mount)
            .finish_non_exhaustive()
    }
}

/// Where Transit is and how the Host reaches it.
pub struct Endpoint {
    /// `https://host:port`, or `http://` in development.
    pub address: String,
    pub mount: String,
    /// The token, from the secret store.
    pub token: Zeroizing<String>,
    /// The CA bundle the Vault's certificate is checked against; the system's otherwise.
    pub ca: Option<std::path::PathBuf>,
}

impl Transit {
    /// Starts the provider's threads for `endpoint`.
    pub fn start(endpoint: Endpoint) -> anyhow::Result<Arc<Self>> {
        Self::shaped(endpoint, SHAPE)
    }

    fn shaped(endpoint: Endpoint, shape: Shape) -> anyhow::Result<Arc<Self>> {
        let uri: http::Uri = endpoint
            .address
            .parse()
            .with_context(|| format!("`{}` is not a URL", endpoint.address))?;
        let tls = match uri.scheme_str() {
            Some("https") => Some(client_tls(endpoint.ca.as_deref())?),
            Some("http") => None,
            _ => anyhow::bail!("the KMS address is `https://…`"),
        };
        let host = uri
            .host()
            .context("the KMS address names no host")?
            .to_owned();
        let port = uri
            .port_u16()
            .unwrap_or(if tls.is_some() { 443 } else { 80 });
        let (jobs, received) = mpsc::sync_channel::<Job>(shape.queue);
        let received = Arc::new(Mutex::new(received));
        let queued = Arc::new(AtomicUsize::new(0));
        let reached = Arc::new(Reached {
            host,
            port,
            tls,
            token: endpoint.token,
        });
        for sender in 0..shape.senders {
            let (received, queued, reached) = (
                Arc::clone(&received),
                Arc::clone(&queued),
                Arc::clone(&reached),
            );
            std::thread::Builder::new()
                .name(format!("permguard-transit-{sender}"))
                .spawn(move || send_jobs(&received, &queued, &reached))
                .context("starting the KMS client")?;
        }
        Ok(Arc::new(Self {
            jobs,
            queued,
            wait: shape.wait,
            mount: endpoint.mount,
        }))
    }

    /// One request, answered with the `data` member of Vault's answer.
    fn call(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, CallError> {
        self.send(
            method,
            path,
            body.map(|body| Zeroizing::new(body.to_string())),
        )
    }

    /// One request whose body is already serialised, in a buffer wiped when the request is done.
    fn send(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Zeroizing<String>>,
    ) -> Result<Value, CallError> {
        self.send_within(method, path, body, self.wait)
    }

    /// [`Transit::call`] with a wait of the test's own, so a job can be abandoned while the
    /// request ahead of it is still sent.
    #[cfg(test)]
    fn call_within(
        &self,
        method: http::Method,
        path: &str,
        wait: Duration,
    ) -> Result<Value, CallError> {
        self.send_within(method, path, None, wait)
    }

    fn send_within(
        &self,
        method: http::Method,
        path: &str,
        body: Option<Zeroizing<String>>,
        wait: Duration,
    ) -> Result<Value, CallError> {
        // Never from a decision (TS-4): checked on the caller's thread, before the job reaches
        // the client's own, where the decision's scope does not follow.
        permguard_core::egress::check(permguard_core::egress::Target::Kms)
            .map_err(|refused| CallError::Unreachable(refused.to_string()))?;
        let (answer, received) = mpsc::channel();
        let deadline = Instant::now() + wait;
        // Held while this caller waits: the job is dropped unsent once it is not.
        let waiting = Arc::new(());
        let job = Job {
            method,
            path: format!("/v1/{}/{path}", self.mount),
            body,
            answer,
            deadline,
            waiting: Arc::downgrade(&waiting),
        };
        // Counted before it is queued, so a sender that takes it at once never counts below zero.
        self.queued.fetch_add(1, Ordering::AcqRel);
        if let Err(refused) = self.jobs.try_send(job) {
            self.queued.fetch_sub(1, Ordering::AcqRel);
            return Err(CallError::Unreachable(match refused {
                mpsc::TrySendError::Full(_) => format!(
                    "the KMS client is busy: {QUEUE} requests wait for it already, behind the \
                     {SENDERS} it is sending"
                ),
                mpsc::TrySendError::Disconnected(_) => "the KMS client stopped".to_owned(),
            }));
        }
        let answered = received.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        drop(waiting);
        match answered {
            Ok(answer) => answer,
            // A job dropped as its deadline passed says so as its own timeout would.
            Err(mpsc::RecvTimeoutError::Timeout) => Err(late()),
            Err(mpsc::RecvTimeoutError::Disconnected) if Instant::now() >= deadline => Err(late()),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(CallError::Unreachable("the KMS client stopped".to_owned()))
            }
        }
    }

    /// The jobs queued and not yet taken by a sender.
    #[cfg(test)]
    fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }
}

/// What a caller is told when its answer did not come within its wait.
fn late() -> CallError {
    CallError::Unreachable("the KMS did not answer in time".to_owned())
}

/// Where Transit is reached, shared by the senders.
struct Reached {
    host: String,
    port: u16,
    tls: Option<tokio_rustls::TlsConnector>,
    token: Zeroizing<String>,
}

/// One sender: takes the next job, drops it when its caller no longer waits, and sends it
/// otherwise, within [`TIMEOUT`] and what is left of its caller's wait. Ends once the client is
/// dropped.
fn send_jobs(received: &Mutex<mpsc::Receiver<Job>>, queued: &AtomicUsize, reached: &Reached) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    loop {
        let job = {
            let received = received.lock().unwrap_or_else(PoisonError::into_inner);
            match received.recv() {
                Ok(job) => job,
                Err(_) => return,
            }
        };
        queued.fetch_sub(1, Ordering::AcqRel);
        if !job.awaited() {
            continue;
        }
        let bound = TIMEOUT.min(job.deadline.saturating_duration_since(Instant::now()));
        let answer = runtime.block_on(async {
            tokio::time::timeout(
                bound,
                request(
                    &reached.host,
                    reached.port,
                    reached.tls.as_ref(),
                    &reached.token,
                    &job,
                ),
            )
            .await
            .unwrap_or_else(|_| Err(late()))
        });
        let _ = job.answer.send(answer);
    }
}

fn client_tls(ca: Option<&std::path::Path>) -> anyhow::Result<tokio_rustls::TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    match ca {
        Some(path) => {
            let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            for certificate in rustls_pemfile_certs(&pem)? {
                roots.add(certificate).context("adding the KMS CA")?;
            }
        }
        None => {
            for certificate in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(certificate);
            }
        }
    }
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("the TLS versions")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// The certificates of a PEM bundle.
fn rustls_pemfile_certs(
    pem: &[u8],
) -> anyhow::Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use rustls::pki_types::pem::PemObject as _;
    rustls::pki_types::CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| anyhow::anyhow!("reading the KMS CA bundle: {error:?}"))
}

async fn request(
    host: &str,
    port: u16,
    tls: Option<&tokio_rustls::TlsConnector>,
    token: &str,
    job: &Job,
) -> Result<Value, CallError> {
    use http_body_util::BodyExt as _;

    let unreachable = CallError::Unreachable;
    let named = host.to_owned();
    let addresses =
        tokio::task::spawn_blocking(move || permguard_core::resolve::addresses(&named, port))
            .await
            .map_err(|error| unreachable(format!("resolving the KMS: {error}")))?
            .map_err(|error| unreachable(format!("resolving the KMS: {error}")))?;
    // Each address within its own bound, the next tried when one does not connect (req5 P6).
    let tcp = permguard_net::connect(&addresses)
        .await
        .map_err(|error| unreachable(format!("reaching the KMS: {error}")))?;
    // hyper's own buffers are not wiped: the limit the owner accepted for library internals.
    let body = job
        .body
        .as_ref()
        .map(|body| bytes::Bytes::copy_from_slice(body.as_bytes()))
        .unwrap_or_default();
    let request = http::Request::builder()
        .method(job.method.clone())
        .uri(&job.path)
        .header(http::header::HOST, host)
        .header("X-Vault-Token", {
            // Marked sensitive, so no debug output of the request shows it.
            let mut value = http::HeaderValue::from_str(token)
                .map_err(|_| unreachable("the KMS token is not a header value".to_owned()))?;
            value.set_sensitive(true);
            value
        })
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(http_body_util::Full::new(body))
        .map_err(|error| unreachable(error.to_string()))?;
    let response = match tls {
        Some(tls) => {
            let name = rustls::pki_types::ServerName::try_from(host.to_owned())
                .map_err(|error| unreachable(format!("the KMS host name: {error}")))?;
            let stream = tls
                .connect(name, tcp)
                .await
                .map_err(|error| unreachable(format!("the KMS TLS handshake: {error}")))?;
            send(hyper_util::rt::TokioIo::new(stream), request)
                .await
                .map_err(unreachable)?
        }
        None => send(hyper_util::rt::TokioIo::new(tcp), request)
            .await
            .map_err(unreachable)?,
    };
    let status = response.status();
    let bytes = http_body_util::Limited::new(response.into_body(), MAX_ANSWER_BYTES)
        .collect()
        .await
        .map_err(|error| unreachable(format!("reading the KMS answer: {error}")))?
        .to_bytes();
    let answer: Value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .map_err(|error| unreachable(format!("the KMS answer: {error}")))?
    };
    if !status.is_success() {
        // Vault answers `{"errors": [...]}`: what it says, never the request.
        return Err(CallError::Refused(status, answer["errors"].to_string()));
    }
    Ok(answer["data"].clone())
}

async fn send<S>(
    stream: S,
    request: http::Request<http_body_util::Full<bytes::Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, String>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(stream)
        .await
        .map_err(|error| format!("the KMS connection: {error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
        .send_request(request)
        .await
        .map_err(|error| format!("the KMS request: {error}"))
}

fn transit_error(error: CallError) -> KeyError {
    KeyError::Malformed(error.to_string())
}

/// The DER of a P-256 SubjectPublicKeyInfo up to its uncompressed point: `id-ecPublicKey`,
/// `prime256v1`, a 66-byte BIT STRING with no unused bits.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The Transit key type of `suite`.
fn key_type(suite: Suite) -> &'static str {
    match suite {
        Suite::Ed25519Sha256V1 => "ed25519",
        Suite::P256Sha256V1 => "ecdsa-p256",
    }
}

/// A ring's keys in Transit, their names the references of its slots.
pub struct TransitKeys {
    transit: Arc<Transit>,
    slots: Arc<dyn SlotStore>,
    ring: &'static str,
}

impl fmt::Debug for TransitKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransitKeys")
            .field("ring", &self.ring)
            .finish_non_exhaustive()
    }
}

impl TransitKeys {
    /// The prefix of every key name this ring creates: `pg-<ring>-`.
    fn prefix(&self) -> String {
        format!("pg-{}-", self.ring.replace('.', "-"))
    }

    /// The Transit key `<slot>.ref` names: one of this ring's, never a name copied in from another
    /// ring or the KEK's.
    fn name_of(&self, slot: &str) -> Result<String, KeyError> {
        let bytes = self
            .slots
            .read(Kind::Reference, slot)?
            .ok_or_else(|| KeyError::Absent(slot.to_owned()))?;
        let refused = || KeyError::Malformed(format!("`{slot}.ref` names no key of this ring"));
        let name = String::from_utf8(bytes).map_err(|_| refused())?;
        let random = name.strip_prefix(&self.prefix()).ok_or_else(refused)?;
        if random.len() != 24
            || !random
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(refused());
        }
        Ok(name)
    }

    /// Creates a non-exportable key, answering its name and public half.
    fn create(&self, suite: Suite) -> Result<(String, PublicKey), KeyError> {
        let mut random = [0u8; 12];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
            .map_err(|_| KeyError::Malformed("the random source refused".to_owned()))?;
        let name = format!(
            "{}{}",
            self.prefix(),
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        self.transit
            .call(
                http::Method::POST,
                &format!("keys/{name}"),
                Some(json!({ "type": key_type(suite), "exportable": false, "allow_plaintext_backup": false })),
            )
            .map_err(transit_error)?;
        let public = self.public_of(&name, suite)?;
        Ok((name, public))
    }

    /// The public half of the Transit key `name`, in the suite's raw encoding.
    fn public_of(&self, name: &str, suite: Suite) -> Result<PublicKey, KeyError> {
        let data = self
            .transit
            .call(http::Method::GET, &format!("keys/{name}"), None)
            .map_err(transit_error)?;
        if data["type"] != key_type(suite)
            || data["exportable"] != false
            || data["allow_plaintext_backup"] != false
        {
            return Err(KeyError::Malformed(format!(
                "the KMS key `{name}` is not a `{}` key without export or plaintext backup",
                key_type(suite)
            )));
        }
        let text = data["keys"]["1"]["public_key"].as_str().ok_or_else(|| {
            KeyError::Malformed(format!("the KMS key `{name}` shows no public key"))
        })?;
        let bytes = match suite {
            Suite::Ed25519Sha256V1 => STANDARD
                .decode(text)
                .map_err(|error| KeyError::Malformed(error.to_string()))?,
            // A P-256 public key is a PEM SubjectPublicKeyInfo, read exactly.
            Suite::P256Sha256V1 => {
                let body: String = text
                    .lines()
                    .filter(|line| !line.starts_with("-----"))
                    .collect();
                let der = STANDARD
                    .decode(body)
                    .map_err(|error| KeyError::Malformed(error.to_string()))?;
                der.strip_prefix(&P256_SPKI_PREFIX[..])
                    .filter(|point| point.len() == 65 && point[0] == 0x04)
                    .ok_or_else(|| KeyError::Malformed(format!("`{name}` is not a P-256 key")))?
                    .to_vec()
            }
        };
        if bytes.len() != suite.public_key_len() {
            return Err(KeyError::Malformed(format!(
                "the KMS key `{name}` is not a {suite} key"
            )));
        }
        Ok(PublicKey { suite, bytes })
    }

    fn remember(&self, slot: &str, name: &str) -> Result<(), KeyError> {
        self.slots.fill(Kind::Reference, slot, name.as_bytes())
    }
}

impl KeyProvider for TransitKeys {
    fn name(&self) -> &'static str {
        "vault-transit"
    }

    fn custody(&self) -> Custody {
        Custody::Kms
    }

    fn generate(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError> {
        if self.slots.read(Kind::Reference, slot)?.is_some() {
            return Err(KeyError::Exists(slot.to_owned()));
        }
        let (name, public) = self.create(suite)?;
        self.remember(slot, &name)?;
        Ok(public)
    }

    fn generate_addressed(&self, suite: Suite) -> Result<(String, PublicKey), KeyError> {
        let (name, public) = self.create(suite)?;
        let slot = permguard_host::keys::thumbprint_of(&public)?;
        self.remember(&slot, &name)?;
        Ok((slot, public))
    }

    fn slots(&self) -> Result<Vec<String>, KeyError> {
        self.slots.slots(Kind::Reference)
    }

    fn public(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError> {
        self.public_of(&self.name_of(slot)?, suite)
    }

    fn sign(&self, slot: &str, suite: Suite, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let name = self.name_of(slot)?;
        // A key this provider created is never rotated in Transit (a ring rotates by a new key),
        // so its version 1 is the one key behind the slot: a rotation made in Vault is not used.
        let mut body = json!({ "input": STANDARD.encode(message), "key_version": 1 });
        if suite == Suite::P256Sha256V1 {
            body["hash_algorithm"] = json!("sha2-256");
            body["marshaling_algorithm"] = json!("jws");
        }
        let data = self
            .transit
            .call(http::Method::POST, &format!("sign/{name}"), Some(body))
            .map_err(transit_error)?;
        let signature = data["signature"]
            .as_str()
            .and_then(|text| text.splitn(3, ':').nth(2))
            .ok_or_else(|| KeyError::Malformed("the KMS answered no signature".to_owned()))?;
        let raw = match suite {
            Suite::Ed25519Sha256V1 => STANDARD.decode(signature),
            Suite::P256Sha256V1 => URL_SAFE_NO_PAD.decode(signature.trim_end_matches('=')),
        }
        .map_err(|error| KeyError::Malformed(format!("the KMS signature: {error}")))?;
        // Transit does not choose the low-s twin of a P-256 signature: this profile does.
        suite
            .canonical_signature(&raw)
            .map(|signature| signature.to_vec())
            .map_err(|error| KeyError::Malformed(format!("the KMS signature: {error}")))
    }

    fn destroy(&self, slot: &str) -> Result<(), KeyError> {
        let name = self.name_of(slot)?;
        // A key already gone — a destroy interrupted after Transit deleted it — is destroyed.
        // Transit answers a missing key's config or delete with a 400, and a wrong mount with a
        // 404, so neither says so: only a read of the key answering 404 does.
        let gone = |result: Result<Value, CallError>| match result {
            Ok(_) => Ok(()),
            Err(error @ CallError::Refused(..)) => {
                match self
                    .transit
                    .call(http::Method::GET, &format!("keys/{name}"), None)
                {
                    Err(CallError::Refused(http::StatusCode::NOT_FOUND, _)) => Ok(()),
                    _ => Err(transit_error(error)),
                }
            }
            Err(error) => Err(transit_error(error)),
        };
        gone(self.transit.call(
            http::Method::POST,
            &format!("keys/{name}/config"),
            Some(json!({ "deletion_allowed": true })),
        ))?;
        gone(
            self.transit
                .call(http::Method::DELETE, &format!("keys/{name}"), None),
        )?;
        self.slots.empty(Kind::Reference, slot)
    }
}

impl Remote for Transit {
    fn provider(
        &self,
        ring: &'static str,
        slots: Arc<dyn SlotStore>,
    ) -> Result<Arc<dyn KeyProvider>, KeyError> {
        Ok(Arc::new(TransitKeys {
            transit: Arc::new(Self {
                jobs: self.jobs.clone(),
                queued: Arc::clone(&self.queued),
                wait: self.wait,
                mount: self.mount.clone(),
            }),
            slots,
            ring,
        }))
    }
}

/// A KEK in Transit: a key the operator created `derived`, so the wrap context is its derivation
/// context and an unwrap under another context fails.
pub struct TransitKek {
    transit: Arc<Transit>,
    name: String,
    version: u64,
}

impl fmt::Debug for TransitKek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransitKek")
            .field("name", &self.name)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl TransitKek {
    /// The Transit key `name` at `version`, checked to be what a KEK must be: `aes256-gcm96`,
    /// `derived` (the wrap context is its derivation context), not exportable, and holding the
    /// version.
    pub fn open(transit: Arc<Transit>, name: &str, version: u64) -> anyhow::Result<Self> {
        let data = transit
            .call(http::Method::GET, &format!("keys/{name}"), None)
            .map_err(|error| anyhow::anyhow!("reading the KMS KEK `{name}`: {error}"))?;
        if data["type"] != "aes256-gcm96"
            || data["derived"] != true
            || data["exportable"] != false
            || data["allow_plaintext_backup"] != false
        {
            anyhow::bail!(
                "the KMS KEK `{name}` is an `aes256-gcm96` key created `derived`, without export \
                 or plaintext backup"
            );
        }
        if data["keys"][version.to_string()].is_null() {
            anyhow::bail!("the KMS KEK `{name}` holds no version {version}");
        }
        Ok(Self {
            transit,
            name: name.to_owned(),
            version,
        })
    }

    /// The `vault:v<version>:` prefix of what this KEK wraps.
    fn prefix(&self) -> String {
        format!("vault:v{}:", self.version)
    }
}

impl Wrap for TransitKek {
    fn kek_ref(&self) -> &str {
        &self.name
    }

    fn kek_version(&self) -> u64 {
        self.version
    }

    fn wrap_algorithm(&self) -> &str {
        WRAP_TRANSIT
    }

    fn wrap(
        &self,
        dek: &permguard_host::keys::custody::Dek,
        context: &[u8],
    ) -> Result<Vec<u8>, permguard_host::keys::custody::WrapError> {
        use permguard_host::keys::custody::WrapError;
        // The body carries the DEK: written straight into a buffer that is wiped, never through
        // a JSON value (base64 needs no escaping).
        let plaintext = Zeroizing::new(STANDARD.encode(dek.expose()));
        let context = STANDARD.encode(context);
        let mut body = Zeroizing::new(String::with_capacity(plaintext.len() + context.len() + 64));
        for part in [
            r#"{"plaintext":""#,
            plaintext.as_str(),
            r#"","context":""#,
            context.as_str(),
            r#"","key_version":"#,
            &self.version.to_string(),
            "}",
        ] {
            body.push_str(part);
        }
        let data = self
            .transit
            .send(
                http::Method::POST,
                &format!("encrypt/{}", self.name),
                Some(body),
            )
            .map_err(|error| WrapError::Unavailable(error.to_string()))?;
        data["ciphertext"]
            .as_str()
            .filter(|text| text.starts_with(&self.prefix()))
            .map(|text| text.as_bytes().to_vec())
            .ok_or_else(|| {
                WrapError::Unavailable(format!(
                    "the KMS answered no ciphertext under version {}",
                    self.version
                ))
            })
    }

    fn unwrap(
        &self,
        kek_version: u64,
        wrapped: &[u8],
        context: &[u8],
    ) -> Result<permguard_host::keys::custody::Dek, permguard_host::keys::custody::WrapError> {
        use permguard_host::keys::custody::WrapError;
        if kek_version != self.version {
            return Err(WrapError::VersionUnknown(kek_version));
        }
        let ciphertext = std::str::from_utf8(wrapped).map_err(|_| WrapError::Rejected)?;
        if !ciphertext.starts_with(&self.prefix()) {
            return Err(WrapError::Rejected);
        }
        // Transit refusing the ciphertext is a rejection; Transit unreachable is not, and the
        // start says so rather than blaming the key.
        let data = self
            .transit
            .call(
                http::Method::POST,
                &format!("decrypt/{}", self.name),
                Some(json!({ "ciphertext": ciphertext, "context": STANDARD.encode(context) })),
            )
            .map_err(|error| match error {
                // Transit answers a ciphertext it cannot open with a 400; a 401 or a 403 is the
                // token or its policy, not the key.
                CallError::Refused(http::StatusCode::BAD_REQUEST, _) => WrapError::Rejected,
                error => WrapError::Unavailable(error.to_string()),
            })?;
        let plaintext = Zeroizing::new(
            STANDARD
                .decode(data["plaintext"].as_str().unwrap_or_default())
                .map_err(|_| WrapError::Rejected)?,
        );
        let mut bytes = Zeroizing::new([0u8; 32]);
        if plaintext.len() != bytes.len() {
            return Err(WrapError::Rejected);
        }
        bytes.copy_from_slice(&plaintext);
        Ok(permguard_host::keys::custody::Dek::from_unwrapped(bytes))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    use std::io::{Read as _, Write as _};
    use std::sync::Condvar;

    /// A Transit that counts the requests it receives and answers each once released.
    struct Stub {
        address: std::net::SocketAddr,
        received: Arc<AtomicUsize>,
        released: Arc<(Mutex<bool>, Condvar)>,
    }

    impl Stub {
        fn start(released: bool) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
            let address = listener.local_addr().expect("its address");
            let received = Arc::new(AtomicUsize::new(0));
            let release = Arc::new((Mutex::new(released), Condvar::new()));
            let (counted, held) = (Arc::clone(&received), Arc::clone(&release));
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let (counted, held) = (Arc::clone(&counted), Arc::clone(&held));
                    std::thread::spawn(move || {
                        let mut head = Vec::new();
                        let mut byte = [0_u8; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            if !matches!(stream.read(&mut byte), Ok(1)) {
                                return;
                            }
                            head.push(byte[0]);
                        }
                        counted.fetch_add(1, Ordering::SeqCst);
                        let (lock, changed) = &*held;
                        let mut open = lock.lock().expect("the gate");
                        while !*open {
                            open = changed.wait(open).expect("the gate");
                        }
                        drop(open);
                        let body = br#"{"data":{"answered":true}}"#;
                        let _ = stream.write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                            .as_bytes(),
                        );
                        let _ = stream.write_all(body);
                    });
                }
            });
            Self {
                address,
                received,
                released: release,
            }
        }

        fn release(&self) {
            let (lock, changed) = &*self.released;
            *lock.lock().expect("the gate") = true;
            changed.notify_all();
        }

        fn received(&self) -> usize {
            self.received.load(Ordering::SeqCst)
        }

        fn endpoint(&self, host: &str) -> Endpoint {
            Endpoint {
                address: format!("http://{host}:{}", self.address.port()),
                mount: "transit".to_owned(),
                token: Zeroizing::new("s.test".to_owned()),
                ca: None,
            }
        }
    }

    /// Waits, by the wall clock, until `done`, for at most ten seconds.
    fn until(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// req5 P4: behind a slow Vault four requests are sent at once and sixteen wait; one more is
    /// refused at once, never queued; released, every request held is answered.
    #[test]
    fn a_full_queue_refuses_at_once_behind_four_requests_sent() {
        let stub = Stub::start(false);
        let transit = Transit::start(stub.endpoint("127.0.0.1")).expect("the client");
        let call = |callers: &mut Vec<std::thread::JoinHandle<Result<Value, CallError>>>| {
            let transit = Arc::clone(&transit);
            callers.push(std::thread::spawn(move || {
                transit.call(http::Method::GET, "keys/k", None)
            }));
        };
        // The four sent first, so the sixteen behind them find the queue as the senders left it.
        let mut callers = Vec::new();
        for _ in 0..SENDERS {
            call(&mut callers);
        }
        until("four requests sent at once", || stub.received() == SENDERS);
        for _ in 0..QUEUE {
            call(&mut callers);
        }
        until("sixteen wait", || transit.queued() == QUEUE);

        let asked = Instant::now();
        let refused = transit
            .call(http::Method::GET, "keys/k", None)
            .expect_err("the queue is full");
        assert!(
            asked.elapsed() < Duration::from_millis(500),
            "refused at once: {:?}",
            asked.elapsed()
        );
        assert!(refused.to_string().contains("busy"), "said busy: {refused}");
        assert_eq!(stub.received(), SENDERS, "never sent");

        stub.release();
        for caller in callers {
            let answered = caller.join().expect("joined").expect("answered");
            assert_eq!(answered["answered"], true);
        }
        assert_eq!(stub.received(), SENDERS + QUEUE);
    }

    /// req5 P4: a caller waits no longer than its wait, and its job, abandoned in the queue, is
    /// dropped and never sent.
    #[test]
    fn an_abandoned_job_is_never_sent_and_its_caller_waits_no_longer_than_its_wait() {
        let stub = Stub::start(false);
        let transit = Transit::shaped(
            stub.endpoint("127.0.0.1"),
            Shape {
                senders: 1,
                queue: 4,
                wait: Duration::from_secs(5),
            },
        )
        .expect("the client");
        // Sent, and held by the slow Vault within its own, longer, wait.
        let first = {
            let transit = Arc::clone(&transit);
            std::thread::spawn(move || transit.call(http::Method::GET, "keys/first", None))
        };
        until("the first request is sent", || stub.received() == 1);

        // Queued behind it, its caller gives up at its wait.
        let wait = Duration::from_millis(800);
        let asked = Instant::now();
        let late = transit
            .call_within(http::Method::GET, "keys/abandoned", wait)
            .expect_err("no answer within the wait");
        let waited = asked.elapsed();
        assert!(
            waited >= wait && waited < wait + Duration::from_millis(500),
            "waited its wait and no longer: {waited:?}"
        );
        assert!(late.to_string().contains("in time"), "{late}");
        assert_eq!(transit.queued(), 1, "the abandoned job is still queued");

        // The first answered, the sender takes the abandoned job next and drops it unsent.
        stub.release();
        let answered = first
            .join()
            .expect("joined")
            .expect("the first is answered");
        assert_eq!(answered["answered"], true);
        until("the abandoned job is taken", || transit.queued() == 0);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(stub.received(), 1, "the abandoned job was sent");
    }

    /// req5 P6: a Vault whose first address drops packets is reached at its next one, the first
    /// costing its own 5 seconds and no more.
    #[test]
    #[cfg_attr(
        windows,
        ignore = "no loopback address drops a connection on Windows: it refuses one after its SYN \
                  retries, about 2 s, under the 5 s bound this proves (permguard_net::testing::Blackhole)"
    )]
    fn a_first_address_that_drops_packets_costs_its_bound_and_the_next_is_used() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let _entered = runtime.enter();
        let blackhole = permguard_net::testing::Blackhole::new().expect("a blackhole");
        let stub = Stub::start(true);
        let name = "p6.transit.test";
        permguard_core::resolve::testing::pin(name, vec![blackhole.address(), stub.address]);
        let transit = Transit::start(stub.endpoint(name)).expect("the client");

        let asked = Instant::now();
        let answered = transit
            .call(http::Method::GET, "keys/k", None)
            .expect("the next address answers");
        let took = asked.elapsed();
        assert_eq!(answered["answered"], true);
        let bound = permguard_net::ADDRESS_BOUND;
        assert!(
            took >= bound && took < bound + Duration::from_secs(2),
            "the first address cost its own bound, {bound:?}, and no more: {took:?}"
        );
    }
}
