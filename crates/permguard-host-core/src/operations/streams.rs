// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams a Host keeps: what each holds by resource, its runs, records, signers, anchors,
//! gaps and subscriptions.

use permguard_core::identifier::{HostId, host_id};
use serde::{Deserialize, Serialize};

/// One descriptor and role the engine serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamView {
    pub plane: String,
    pub stream_type: String,
    pub version: u32,
    /// `producer` or `consumer`.
    pub role: String,
    /// `evidence` or `history`.
    pub retention: String,
    pub ring: String,
    /// The membership task that ships the stream, when one does.
    pub task: Option<String>,
    pub resources: Vec<ResourceState>,
}

/// One resource of a stream and where it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceState {
    pub resource: String,
    /// `open`, `forked`, `behind` (a drain left records unshipped), `held` (a consumer) or
    /// `retired` (an identity a reset retired left records no subscription acknowledged, which
    /// can never ship).
    pub state: String,
    /// How many records `operations.streams.acknowledged_retention` deleted before a membership's
    /// coordinator had them: before a membership covered the stream, or under a task that is not
    /// `required`. No membership's coordinator is sent them. Absent when there are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected: Option<u64>,
}

/// One run as the producer holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerRun {
    /// Hex.
    pub run: String,
    pub ended: bool,
    pub last_seq: u64,
    pub sealed: u64,
    /// The least acknowledgement of the required subscriptions, when one holds the run.
    pub acknowledged: Option<u64>,
    /// The first sequence still held: 1 unless a prefix went.
    pub low_watermark: u64,
}

/// One run as a consumer holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumerRun {
    /// Hex: the producer Host and its run.
    #[serde(with = "host_id::hex")]
    pub producer: HostId,
    pub run: String,
    pub acked: u64,
    pub oldest_retained: u64,
}

/// `GET …/frontier`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frontier {
    pub resource: String,
    pub producer: Vec<ProducerRun>,
    pub consumer: Vec<ConsumerRun>,
}

/// One record of a page, its bytes base64url and its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordView {
    pub seq: u64,
    pub record: String,
    pub digest: String,
}

/// What a read below the first sequence still held reaches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapView {
    pub low_watermark: u64,
    pub anchor: AnchorView,
}

/// `GET …/records`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordPage {
    pub resource: String,
    pub run: String,
    pub records: Vec<RecordView>,
    /// Where the next page starts, when the run holds more.
    pub next: Option<u64>,
    pub gap: Option<GapView>,
}

/// One signer span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanView {
    pub from_seq: u64,
    pub kid: String,
    /// The public key as JSON.
    pub jwk: String,
}

/// One run's spans, for a role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSigners {
    pub role: String,
    /// Hex; for a consumer run, the producer Host.
    #[serde(with = "host_id::hex")]
    pub producer: HostId,
    pub run: String,
    pub spans: Vec<SpanView>,
}

/// One subscription of the producer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionView {
    /// The membership's id, as text.
    pub membership: String,
    pub task: String,
    pub required: bool,
    /// `active`, `paused` or `stopped`, with its reason when it has one.
    pub state: String,
    pub reason: Option<String>,
    /// Each run's acknowledgement.
    pub acked: Vec<RunAck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAck {
    pub run: String,
    pub acked: u64,
}

/// One run whose prefix went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapEntry {
    pub role: String,
    #[serde(with = "host_id::hex")]
    pub producer: HostId,
    pub run: String,
    pub low_watermark: u64,
}

/// One run's anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorView {
    pub role: String,
    #[serde(with = "host_id::hex")]
    pub producer: HostId,
    pub run: String,
    pub through: u64,
    pub low_watermark: u64,
    pub terminal_head: String,
    /// How many deleted batches it covers.
    pub covering: u64,
    /// The anchor's deterministic CBOR, base64url.
    pub anchor: String,
}

/// `GET /host/v1/streams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamList {
    pub streams: Vec<StreamView>,
}

/// `GET …/signers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerList {
    pub runs: Vec<RunSigners>,
}

/// `GET …/subscriptions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionList {
    pub subscriptions: Vec<SubscriptionView>,
}

/// `GET …/gaps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapList {
    pub gaps: Vec<GapEntry>,
}

/// `GET …/anchors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorList {
    pub anchors: Vec<AnchorView>,
}

/// The query of a stream read: its resource, and for `records` where to read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamQuery {
    pub resource: String,
    /// `records`: the producer Host of a consumer run, hex.
    #[serde(default)]
    pub producer: Option<String>,
    /// `records`: the consumer run, hex.
    #[serde(default)]
    pub run: Option<String>,
    /// `records`: the first sequence, 1 when absent.
    #[serde(default)]
    pub from: Option<u64>,
    /// `records`: 1 to 1000, 100 when absent.
    #[serde(default)]
    pub limit: Option<u32>,
    /// A parameter the transport could not read, refused once the resource is admitted.
    #[serde(skip)]
    pub malformed: Option<String>,
}
