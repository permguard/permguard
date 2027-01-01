// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who proves the Host identity of a peer: the Host's one peer client, given by what dials.

use permguard_core::BoxFuture;
use permguard_core::identifier::{HostId, PermguardId};

use crate::refusal::Refusal;

/// The Host's one peer client, as far as it proves a peer.
pub trait PeerProver: Send + Sync {
    /// Opens a session to the Peer API at `address`, which must prove `identifier`, and closes it
    /// without a request.
    fn prove(
        &self,
        address: String,
        identifier: PermguardId,
    ) -> BoxFuture<'_, Result<ProvedPeer, Refusal>>;
}

/// The identifier a peer's proof named, and the Host identity the proof bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvedPeer {
    pub identifier: PermguardId,
    pub host_id: HostId,
    pub epoch: u64,
    /// The current epoch's key fingerprint.
    pub fingerprint: String,
    /// The epoch-1 key's fingerprint.
    pub first_fingerprint: String,
}
