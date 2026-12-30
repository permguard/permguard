// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A remote anchored under a pinned Host identity (iteration 06, D9): its key ring is the set
//! [`crate::verify::verify_anchor`] verified, never the one the server serves, and every pull
//! through it is bound to that set's authority, epoch and digest.

use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, FetchObjectsRequest, FetchObjectsResponse,
    NegotiatePullRequest, NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse,
    UploadObjectsRequest, UploadObjectsResponse,
};

use crate::pull::Expected;
use crate::remote::{RefAnswer, Remote};
use crate::verify::Anchor;

/// `remote`, its key ring the one `anchor` verified.
#[derive(Debug)]
pub struct Anchored<R> {
    remote: R,
    anchor: Anchor,
}

impl<R: Remote> Anchored<R> {
    /// Anchors `remote` to what `verify_anchor` answered for it.
    pub fn new(remote: R, anchor: Anchor) -> Self {
        Self { remote, anchor }
    }

    /// What the remote was anchored to.
    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    /// The remote itself.
    pub fn inner(&self) -> &R {
        &self.remote
    }
}

impl<R> std::ops::Deref for Anchored<R> {
    type Target = R;

    fn deref(&self) -> &R {
        &self.remote
    }
}

impl<R: Remote> Remote for Anchored<R> {
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        self.remote.resolve(zone, ledger)
    }

    /// The verified set, never what the server serves as its key ring.
    fn keyring(&self) -> Result<Vec<u8>, String> {
        Ok(self.anchor.jwks.clone())
    }

    fn ring_statement(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        self.remote.ring_statement()
    }

    fn bound(&self) -> Option<Expected> {
        Some(Expected {
            authority_host_id: self.anchor.host_id,
            ring_epoch: self.anchor.epoch,
            key_set_digest: self.anchor.key_set_digest.clone(),
        })
    }

    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        self.remote.get_ref(r#ref)
    }

    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        self.remote.negotiate_push(request)
    }

    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        self.remote.upload(request)
    }

    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        self.remote.commit_push(request)
    }

    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        self.remote.negotiate_pull(request)
    }

    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        self.remote.fetch(request)
    }

    fn imported_head(&self, r#ref: &str) -> Result<Option<String>, String> {
        self.remote.imported_head(r#ref)
    }
}
