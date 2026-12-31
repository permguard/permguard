// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The surfaces over gRPC: the generated wire types of each contract in, the client's own vocabulary
//! out, over `permguard-peer-client`'s [`GrpcChannel`], the one item of its transport they show.
//!
//! | Module    | Holds                                                    |
//! | --------- | -------------------------------------------------------- |
//! | `control` | what the Control Plane says of itself                    |
//! | `data`    | what the Data Plane says of itself                       |
//! | `catalog` | the zone catalog                                         |
//! | `notp`    | the git-like store                                       |
//! | `pdp`     | the decision endpoint                                    |
//! | `values`  | how a value of a decision crosses                        |

#[cfg(any(feature = "catalog", feature = "notp"))]
use permguard_core::identifier::{HostId, LedgerId, ZoneId};

#[cfg(any(feature = "catalog", feature = "notp"))]
use crate::v1 as proto;
#[cfg(any(feature = "catalog", feature = "notp", feature = "host"))]
use permguard_peer_client::failure::Failure;

#[cfg(feature = "catalog")]
mod catalog;
#[cfg(feature = "control")]
mod control;
#[cfg(feature = "data")]
mod data;
#[cfg(feature = "notp")]
mod notp;
#[cfg(feature = "pdp")]
mod pdp;
#[cfg(any(feature = "pdp", feature = "temporal"))]
pub(crate) mod values;

#[cfg(feature = "catalog")]
pub use catalog::GrpcAdmin;
#[cfg(feature = "control")]
pub use control::probe_control_plane;
#[cfg(feature = "data")]
pub use data::probe_data_plane;
#[cfg(feature = "notp")]
pub use notp::GrpcRemote;
#[cfg(feature = "pdp")]
pub use pdp::GrpcPdp;
/// The channel a call of these surfaces is made on.
pub use permguard_peer_client::grpc::GrpcChannel;

/// What a plane says it is.
#[cfg(any(feature = "control", feature = "data"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneInfo {
    pub plane: String,
    pub product: String,
    pub version: String,
    pub commit: String,
}

/// How a plane says it is.
#[cfg(any(feature = "control", feature = "data"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneHealth {
    pub live: bool,
    pub ready: bool,
    /// Its lifecycle phase (WP-7.4b).
    pub state: String,
    /// What the Host's line says, which names what holds readiness when something does
    /// (BUG-0195).
    pub host_reason: Option<String>,
    /// What it serves without (BUG-0426).
    pub degraded: Vec<Degraded>,
}

/// One capability a plane serves without, and why.
#[cfg(any(feature = "control", feature = "data"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Degraded {
    pub capability: String,
    pub reason: String,
}

/// One RPC bounded by `within`: an endpoint that drops packets costs the deadline, not a hang.
#[cfg(any(feature = "control", feature = "data"))]
async fn in_time<T, F>(within: std::time::Duration, future: F) -> Result<T, tonic::Status>
where
    F: std::future::Future<Output = Result<T, tonic::Status>>,
{
    tokio::time::timeout(within, future)
        .await
        .unwrap_or_else(|_| Err(tonic::Status::deadline_exceeded("no answer in time")))
}

#[cfg(any(feature = "catalog", feature = "notp", feature = "host"))]
/// The id an answer names `what` by, in the spelling `read` reads: an answer that names it by
/// anything else is not the one its call has, as over REST.
pub(crate) fn id_of<T>(what: &str, text: &str, read: fn(&str) -> Option<T>) -> Result<T, Failure> {
    read(text).ok_or_else(|| undecoded(format!("the answer names {what} by `{text}`, not its id")))
}

#[cfg(any(feature = "catalog", feature = "notp", feature = "host"))]
/// An answer that is not the one its call has.
fn undecoded(detail: impl Into<String>) -> Failure {
    Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: detail.into(),
        usage: false,
    }
}

#[cfg(any(feature = "catalog", feature = "notp"))]
/// The Host an archive was exported from.
fn source_host_of(text: &str) -> Result<HostId, Failure> {
    id_of("a source Host", text, HostId::parse_hex)
}

#[cfg(any(feature = "catalog", feature = "notp"))]
/// The zone an archive was exported from.
fn source_zone_of(text: &str) -> Result<ZoneId, Failure> {
    id_of("a source zone", text, ZoneId::parse)
}

#[cfg(any(feature = "catalog", feature = "notp"))]
/// A re-homed ledger's provenance as the wire carries it (WP-7.10).
fn provenance_of(
    provenance: proto::LedgerProvenance,
) -> Result<permguard_core::Provenance, Failure> {
    Ok(permguard_core::Provenance {
        manifest_digest: provenance.manifest_digest,
        source_host_id: source_host_of(&provenance.source_host_id)?,
        source_zone_id: source_zone_of(&provenance.source_zone_id)?,
        source_ledger_id: id_of(
            "a ledger's source",
            &provenance.source_ledger_id,
            LedgerId::parse,
        )?,
        exported_at: provenance.exported_at,
        heads: provenance
            .heads
            .into_iter()
            .map(|named| permguard_core::ImportedHead {
                r#ref: named.r#ref,
                head: named.head,
            })
            .collect(),
    })
}
