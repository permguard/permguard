// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Shipping decision batches to a control plane, and reading them back.
//!
//! # What the answers mean to a shipper
//!
//! The distinction that matters is **retry** against **stop**, and it is not a
//! matter of taste: a shipper that retries a batch nobody can verify loops
//! forever, and one that drops a batch the store merely could not take right
//! now loses records that were durable on its own disk.
//!
//! ```text
//! 200 ok            → truncate the spool by `acked`
//! 409 out_of_order  → resend from `expected_seq`; nothing was lost
//! 4xx anything else → STOP and alarm: this is an incident, not a retry
//! 5xx / no answer   → retry with backoff; the records are still here
//! ```

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

use permguard_core::identifier::{HostId, Tenant, host_id};
use serde::Deserialize;
use serde_json::Value;

use permguard_peer_client::endpoint::Endpoint;
#[cfg(feature = "http")]
use permguard_peer_client::http::Client;
use permguard_peer_client::tls::TlsOptions;

#[cfg(feature = "http")]
/// How long one shipment may take.
///
/// Generous next to a decision, tight next to a spool that fills: the point of
/// a deadline here is that a hung socket must not stop the next round, not
/// that the control plane is fast.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Both halves of the decision log, over whichever transport the URL names.
pub trait DecisionLog: DecisionReader + Send + Sync {}

impl<T: DecisionReader + Send + Sync> DecisionLog for T {}

/// The client for an endpoint, chosen by its scheme.
///
/// Which transport a deployment uses is its own business — a mesh that
/// terminates gRPC, a proxy that only speaks HTTP — and it must not change
/// what a shipper or a reader has to reason about. So the two clients answer
/// with the same types, and callers never branch on the scheme themselves.
pub fn client(
    url: &str,
    tls: &permguard_peer_client::tls::TlsOptions,
    narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
) -> Result<Box<dyn DecisionLog>, String> {
    if permguard_peer_client::transport::is_grpc(url) {
        #[cfg(feature = "grpc")]
        return Ok(Box::new(crate::decisions_grpc::GrpcSink::connect(
            url, tls, narrator,
        )?));
        #[cfg(not(feature = "grpc"))]
        return Err(permguard_peer_client::transport::no_grpc(url));
    }

    #[cfg(feature = "http")]
    return Ok(Box::new(HttpSink::connect(url, tls, narrator)?));
    #[cfg(not(feature = "http"))]
    return Err(permguard_peer_client::transport::no_http(url));
}

/// Which records a reader is asking for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadScope {
    /// One tenant's records.
    Tenant {
        /// The tenant the zone belongs to: only its records are read.
        tenant: Tenant,
        /// The zone that owns them.
        zone: String,
        /// The ledger they were decided from.
        ledger: String,
    },
    /// One producer's whole stream — the privileged, deployment-wide read.
    Stream {
        /// The tenant whose runs alone are looked in.
        tenant: Tenant,
        /// The producer.
        pdp_id: String,
        /// Which incarnation of it.
        instance: String,
    },
}

impl ReadScope {
    /// The tenant the scope names.
    pub fn tenant(&self) -> Tenant {
        match self {
            Self::Tenant { tenant, .. } | Self::Stream { tenant, .. } => *tenant,
        }
    }
}

/// What a reader is asking for: how far, from where, and to what end.
///
/// The shared stream-window contract, in the client's own terms. The two bounds are both sent
/// because a record count alone does not bound a response, and `until` is what separates a finite
/// export from a tail: an export captures the first page's `high_watermark` and echoes it on every
/// page after, so it finishes on a stream that is still being written.
#[derive(Debug, Clone, Default)]
pub struct ReadWindow {
    /// The opaque offset a previous page returned. `None` starts at the oldest still held.
    pub from: Option<String>,
    /// The export bound, echoed from the first page's `high_watermark`. `None` is a tail.
    pub until: Option<String>,
    /// How many records at most. `0` takes the server's default.
    pub limit_records: usize,
    /// How many bytes at most. `0` takes the server's default.
    pub limit_bytes: u64,
    /// Whether to ask for the signed envelopes and inclusion paths.
    pub proof: bool,
    /// On a tail, how long the server may hold the read for a record past `from`, in milliseconds
    /// (iteration 04): `0` answers at once. Sent only to a server that announces `tail-wait`.
    pub wait_ms: u64,
}

impl ReadWindow {
    /// A window that reads at most `records` and nothing else.
    pub fn of(records: usize) -> Self {
        Self {
            limit_records: records,
            ..Self::default()
        }
    }

    /// The same window continued from `offset`.
    pub fn from(mut self, offset: &str) -> Self {
        self.from = Some(offset.to_owned());

        self
    }

    /// The same window bounded to a finite snapshot.
    pub fn until(mut self, watermark: &str) -> Self {
        self.until = Some(watermark.to_owned());

        self
    }

    /// The same window, asking for proofs.
    pub fn with_proof(mut self) -> Self {
        self.proof = true;

        self
    }
}

/// A member as the server names it beside a page (owner decision of 2026-11-15): the id its
/// coordinator bound to the Host id at the first approval, and its name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct MemberName {
    #[serde(with = "host_id::hyphenated")]
    pub member_id: HostId,
    pub name: String,
}

#[cfg(feature = "grpc")]
impl MemberName {
    /// A member as gRPC carries it, by the `stream.id` of the records it answers for.
    pub(crate) fn from_wire(member: crate::v1::MemberName) -> Result<(String, Self), String> {
        let member_id = HostId::parse_hyphenated(&member.member_id).ok_or_else(|| {
            format!(
                "the gRPC page names a member by `{}`, not its id",
                member.member_id
            )
        })?;
        Ok((
            member.host_id,
            Self {
                member_id,
                name: member.name,
            },
        ))
    }
}

/// One page of records, and where to continue.
#[derive(Debug, Clone, Deserialize)]
pub struct Page {
    /// The records, verbatim, exactly as the producer signed them.
    pub records: Vec<Value>,
    /// The members the page names: a record's `stream.id`, the Host id of the data plane that
    /// answered, to the member's id and name, for every Host id a membership of the server's Host
    /// names, over REST and over gRPC alike.
    #[serde(default)]
    pub members: std::collections::BTreeMap<String, MemberName>,
    /// The opaque offset to present next.
    ///
    /// Present even for an empty page, because an empty page still advanced over the positions it
    /// examined. A consumer stops from `more` and its own `until`, never from emptiness.
    pub next: String,
    /// Whether the scope holds more — against this read's `until` when it has one, and against the
    /// returned watermark otherwise.
    #[serde(default)]
    pub more: bool,
    /// The oldest offset the scope still holds, to resume from deliberately after a gap.
    #[serde(default)]
    pub oldest_available: String,
    /// The exclusive end this read observed, opaque.
    ///
    /// Echoed back as `until` to bound a finite export. Never parsed or compared: for a view
    /// merged across producers there is no single number to compare.
    #[serde(default)]
    pub high_watermark: String,
    /// The signed envelopes attesting these records, when asked for.
    #[serde(default)]
    pub proof: Vec<Value>,
    /// One inclusion path per record, when asked for.
    ///
    /// What a tenant-scoped reader verifies with: its page is a subsequence of
    /// a producer's stream, so the chain cannot be checked across it.
    #[serde(default)]
    pub inclusion: Vec<Value>,
    /// What this page proves about what it covers.
    #[serde(default)]
    pub coverage: Coverage,
}

/// What a page proves about what it covers.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Coverage {
    /// Whether the records are a contiguous run of one producer's stream, so the chain links.
    #[serde(default)]
    pub contiguous: bool,
    /// How many positions the server examined to produce this page.
    #[serde(default)]
    pub examined: u64,
    /// Whether a scan bound stopped this page before its record or byte bound did.
    #[serde(default)]
    pub scan_bounded: bool,
}

/// Why a read did not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// The offset is older than what the scope still holds.
    ///
    /// Expected retention behaviour, not corruption. The three fields are what a consumer needs to
    /// record an honest gap rather than report a clean run it did not have.
    Expired {
        /// Where the remaining records begin.
        oldest: String,
        /// The first position still held.
        oldest_sequence: u64,
        /// Where this consumer stood.
        requested_sequence: u64,
    },
    /// The server refused, and said why.
    Refused {
        /// The class it named the refusal with (`not_found`, `validation`, …), empty for a denial
        /// at the gate, which carries none (BUG-0127).
        class: String,
        /// The code it used.
        code: String,
        /// What it said.
        detail: String,
    },
    /// It could not be reached.
    Unavailable(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Expired {
                oldest_sequence,
                requested_sequence,
                ..
            } => write!(
                formatter,
                "this offset stands at {requested_sequence} and the oldest still held is \
                 {oldest_sequence}: the {} records in between left on the retention schedule",
                oldest_sequence.saturating_sub(*requested_sequence)
            ),
            Self::Refused { code, detail, .. } => write!(formatter, "{detail} ({code})"),
            Self::Unavailable(detail) => write!(formatter, "{detail}"),
        }
    }
}

/// Reading decisions back from a control plane.
pub trait DecisionReader {
    /// Reads one bounded block of `scope`.
    fn read(&self, scope: &ReadScope, window: &ReadWindow) -> Result<Page, ReadError>;

    /// Whether the control plane announces `tail-wait` (iteration 04, `7-contracts/5` Request):
    /// only then is a window's `wait_ms` sent. Asked of its discovery document; a server that
    /// cannot say answers `false`, and is polled.
    fn waits(&self) -> bool {
        false
    }

    /// Which key signed which stretch of one producer stream, public keys included.
    ///
    /// The shape is the signers document both transports serve: the receiver's `acked` frontier
    /// and the `spans`, each carrying `from`, `kid` and the public JWK itself. The bounds are an
    /// inclusive offset range; zero means unbounded on that side. The run is looked for among the
    /// runs of `tenant` alone.
    fn signers(
        &self,
        tenant: Tenant,
        pdp_id: &str,
        instance: &str,
        from_seq: u64,
        until_seq: u64,
    ) -> Result<serde_json::Value, ReadError>;
}

#[cfg(feature = "http")]
/// The HTTP shipper.
pub struct HttpSink {
    endpoint: Endpoint,
    client: Client,
}

#[cfg(feature = "http")]
impl HttpSink {
    /// Connects to `url` with `tls`, narrating each exchange to `narrator`.
    pub fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
    ) -> Result<Self, String> {
        let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;
        let client = Client::new(TIMEOUT, tls.clone(), endpoint.is_tls())
            .map_err(|error| error.to_string())?
            .with_narrator(narrator);

        Ok(Self { endpoint, client })
    }
}

#[cfg(feature = "http")]
impl DecisionReader for HttpSink {
    fn waits(&self) -> bool {
        self.client
            .request(
                &self.endpoint,
                "GET",
                "/.well-known/permguard-decisions-native-v1-configuration",
                None,
            )
            .ok()
            .filter(|response| (200..300).contains(&response.status))
            .and_then(|response| serde_json::from_str::<Value>(&response.body).ok())
            .is_some_and(|document| announces_tail_wait(&document["capabilities"]))
    }

    fn signers(
        &self,
        tenant: Tenant,
        pdp_id: &str,
        instance: &str,
        from_seq: u64,
        until_seq: u64,
    ) -> Result<serde_json::Value, ReadError> {
        let mut path = format!(
            "/decisions/v1/streams/{}/{}/signers?tenant={tenant}",
            permguard_peer_client::encode::value(pdp_id),
            permguard_peer_client::encode::value(instance)
        );
        if from_seq > 0 {
            path.push_str(&format!("&from_seq={from_seq}"));
        }
        if until_seq > 0 {
            path.push_str(&format!("&until_seq={until_seq}"));
        }
        let response = self
            .client
            .request(&self.endpoint, "GET", &path, None)
            .map_err(|error| ReadError::Unavailable(error.to_string()))?;

        if (200..300).contains(&response.status) {
            return serde_json::from_str(&response.body).map_err(|error| {
                ReadError::Unavailable(format!("the manifest was unreadable: {error}"))
            });
        }

        let parsed: Value = serde_json::from_str(&response.body).unwrap_or(Value::Null);
        let field = |name: &str| {
            parsed
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        Err(ReadError::Refused {
            class: field("class"),
            code: match field("code").as_str() {
                "" => permguard_core::codes::client::HTTP_STATUS.to_owned(),
                code => code.to_owned(),
            },
            detail: match field("message").as_str() {
                "" => format!(
                    "status {}: {}",
                    response.status,
                    response.body.chars().take(200).collect::<String>()
                ),
                // No Permguard refusal: the status is the only fact, and `http_status` promises it.
                message if field("code").is_empty() => {
                    format!("status {}: {message}", response.status)
                }
                message => message.to_owned(),
            },
        })
    }

    fn read(&self, scope: &ReadScope, window: &ReadWindow) -> Result<Page, ReadError> {
        // Escaped like the event reader's, and for the same reason: these are names and identifiers
        // a caller chose, and one carrying a URL delimiter would otherwise change which request
        // this is rather than being refused.
        let mut path = match scope {
            ReadScope::Tenant {
                tenant,
                zone,
                ledger,
            } => format!(
                "/decisions/v1/zones/{}/ledgers/{}/records?tenant={tenant}",
                permguard_peer_client::encode::value(zone),
                permguard_peer_client::encode::value(ledger)
            ),
            ReadScope::Stream {
                tenant,
                pdp_id,
                instance,
            } => format!(
                "/decisions/v1/streams/{}/{}/records?tenant={tenant}",
                permguard_peer_client::encode::value(pdp_id),
                permguard_peer_client::encode::value(instance)
            ),
        };
        if window.limit_records > 0 {
            path.push_str(&format!("&limit_records={}", window.limit_records));
        }
        if window.limit_bytes > 0 {
            path.push_str(&format!("&limit_bytes={}", window.limit_bytes));
        }
        if window.proof {
            path.push_str("&proof=true");
        }
        // Offsets and watermarks are opaque and base64url, so they are already safe in a query
        // string: encoding them again would change them.
        if let Some(offset) = &window.from {
            path.push_str(&format!(
                "&from={}",
                permguard_peer_client::encode::value(offset)
            ));
        }
        if let Some(until) = &window.until {
            path.push_str(&format!(
                "&until={}",
                permguard_peer_client::encode::value(until)
            ));
        }
        if window.wait_ms > 0 {
            path.push_str(&format!("&wait_ms={}", window.wait_ms));
        }

        let response = self
            .client
            .request(&self.endpoint, "GET", &path, None)
            .map_err(|error| ReadError::Unavailable(error.to_string()))?;

        if (200..300).contains(&response.status) {
            return serde_json::from_str(&response.body).map_err(|error| {
                ReadError::Unavailable(format!("the page was unreadable: {error}"))
            });
        }

        let parsed: Value = serde_json::from_str(&response.body).unwrap_or(Value::Null);
        let field = |name: &str| {
            parsed
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        if field("code") == permguard_core::codes::stream::OFFSET_EXPIRED {
            let number = |name: &str| parsed.get(name).and_then(Value::as_u64).unwrap_or_default();

            return Err(ReadError::Expired {
                oldest: field("oldest_available"),
                oldest_sequence: number("oldest_sequence"),
                requested_sequence: number("requested_sequence"),
            });
        }
        // An answer no Permguard surface wrote, a gateway's or a load balancer's `5xx` or `429`,
        // is the surface away, as the event reader reads it (BUG-0465): a refusal a plane wrote
        // keeps its class and its code.
        if field("code").is_empty() && (response.status >= 500 || response.status == 429) {
            return Err(ReadError::Unavailable(format!(
                "status {}: {}",
                response.status,
                first_line(&response.body)
            )));
        }

        Err(ReadError::Refused {
            class: field("class"),
            code: match field("code").as_str() {
                "" => permguard_core::codes::client::HTTP_STATUS.to_owned(),
                code => code.to_owned(),
            },
            detail: match field("message").as_str() {
                "" => format!("status {}: {}", response.status, first_line(&response.body)),
                // No Permguard refusal: the status is the only fact, and `http_status` promises it.
                message if field("code").is_empty() => {
                    format!("status {}: {message}", response.status)
                }
                message => message.to_owned(),
            },
        })
    }
}

#[cfg(feature = "http")]
fn first_line(body: &str) -> String {
    body.lines()
        .next()
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect()
}

/// Whether a discovery document's `capabilities` name `tail-wait` (iteration 04).
pub fn announces_tail_wait(capabilities: &Value) -> bool {
    capabilities
        .as_array()
        .is_some_and(|held| held.iter().any(|capability| capability == "tail-wait"))
}
