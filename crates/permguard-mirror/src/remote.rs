// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How the engine reaches a server. One trait, mirroring the six NOTP
//! operations plus what a client needs around them: resolving names to
//! GUIDs, and the key ring the head statements verify against. The CLI
//! implements it over HTTP; tests implement it over an in-process engine;
//! the data plane brings its own.

use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, FetchObjectsRequest, FetchObjectsResponse,
    NegotiatePullRequest, NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse,
    UploadObjectsRequest, UploadObjectsResponse,
};

/// The advertised state of one ref.
#[derive(Debug, Clone)]
pub struct RefAnswer {
    pub head: String,
    pub counter: u64,
    /// The COSE_Sign1 envelope of the head statement.
    pub statement: Vec<u8>,
    /// The digest of the ref's state, which the statement binds.
    pub ref_digest: String,
}

/// A remote ledger, addressed and authenticated by the implementation.
pub trait Remote {
    /// Resolves the zone and ledger the caller named (name or GUID) to
    /// their permanent GUIDs.
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String>;

    /// The key ring verifying head statements: the JWKS document bytes.
    fn keyring(&self) -> Result<Vec<u8>, String>;

    /// The Host's presentation and its `control.attest` ring statement, each the canonical CBOR
    /// `GetRingStatement` answers (iteration 06, D9): what [`crate::verify::verify_anchor`]
    /// verifies the key ring with under a pinned Host identity. A remote that does not read them,
    /// a membership's task session that pins its ring already, refuses.
    fn ring_statement(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        Err("this remote does not answer the Host's ring statement".to_owned())
    }

    /// What every head statement from this remote must name, when the remote was anchored under a
    /// pinned Host identity (iteration 06, D9): the authority, and the epoch and digest of the
    /// `control.attest` set verified under it. [`crate::pull::fetch_closure`] binds a pull to it.
    fn bound(&self) -> Option<crate::pull::Expected> {
        None
    }

    /// The advertised ref, when it exists.
    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String>;

    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String>;
    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String>;
    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String>;
    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String>;
    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String>;

    /// The head a re-home imported for `ref`, as the ledger resolved last names it in its
    /// provenance (BUG-0185): where a checkout starts before the first push. `None` for a ledger
    /// created here, or a remote that does not read the record.
    fn imported_head(&self, r#ref: &str) -> Result<Option<String>, String> {
        let _ = r#ref;
        Ok(None)
    }
}
