// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A token store whose changes, while it is told so, do not commit: what a test of SEC-006 puts
//! beside the real one, on a volume or on PostgreSQL, to prove that nothing is signed for a state
//! the store never made durable (`req1-iam-community.md` One identifier, one writer).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use permguard_core::identifier::Tenant;
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;

use super::{
    IssuedToken, ListView, Listed, SeenCertificate, Spending, TokenDraft, TokenError, TokenStore,
};

/// `store`, its issues and status changes refused before anything is written while
/// [`Uncommitted::fail`] holds: the transaction that would make them true does not commit. While
/// [`Uncommitted::fill`] holds, every source records as many certificates as it may.
#[derive(Debug)]
pub struct Uncommitted {
    store: Arc<dyn TokenStore>,
    failing: AtomicBool,
    full: AtomicBool,
}

impl Uncommitted {
    pub fn new(store: Arc<dyn TokenStore>) -> Self {
        Self {
            store,
            failing: AtomicBool::new(false),
            full: AtomicBool::new(false),
        }
    }

    /// While `failing`, no issue and no status change commits.
    pub fn fail(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    /// While `full`, an issue on a certificate a CRL may revoke is refused.
    pub fn fill(&self, full: bool) {
        self.full.store(full, Ordering::SeqCst);
    }

    fn commits(&self) -> Result<(), TokenError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(TokenError::Unavailable(
                "the transaction did not commit".to_owned(),
            ));
        }
        Ok(())
    }
}

impl TokenStore for Uncommitted {
    fn revision(&self) -> Result<u64, TokenError> {
        self.store.revision()
    }

    fn issue(&self, draft: TokenDraft, now: u64) -> Result<IssuedToken, TokenError> {
        self.commits()?;
        if draft.seen.is_some() && self.full.load(Ordering::SeqCst) {
            return Err(TokenError::CertificatesSaturated);
        }
        self.store.issue(draft, now)
    }

    fn spending(
        &self,
        source: &str,
        issuer: &str,
        jti: &str,
        now: u64,
    ) -> Result<Spending, TokenError> {
        self.store.spending(source, issuer, jti, now)
    }

    fn seed(&self, certificates: Vec<SeenCertificate>) {
        self.store.seed(certificates);
    }

    fn certificates(&self, listed: &Listed, now: u64) -> Result<Vec<SeenCertificate>, TokenError> {
        self.store.certificates(listed, now)
    }

    fn certificates_recorded(
        &self,
        now: u64,
    ) -> Result<std::collections::BTreeMap<String, u64>, TokenError> {
        self.store.certificates_recorded(now)
    }

    fn invalidate(
        &self,
        applying: Option<&Applying<'_>>,
        matches: &dyn Fn(&IssuedToken) -> bool,
        by: &str,
        now: u64,
    ) -> Result<usize, TokenError> {
        self.commits()?;
        self.store.invalidate(applying, matches, by, now)
    }

    fn retire_expired(&self, by: &str, now: u64, spent_kept: u64) -> Result<usize, TokenError> {
        self.store.retire_expired(by, now, spent_kept)
    }

    fn retire_every_list(&self, by: &str, now: u64) -> Result<usize, TokenError> {
        self.store.retire_every_list(by, now)
    }

    fn remove_tenant(&self, tenant: Tenant, now: u64) -> Result<usize, TokenError> {
        self.store.remove_tenant(tenant, now)
    }

    fn token(&self, jti: &[u8; 16]) -> Result<Option<IssuedToken>, TokenError> {
        self.store.token(jti)
    }

    fn live_tokens(&self, now: u64) -> Result<Vec<IssuedToken>, TokenError> {
        self.store.live_tokens(now)
    }

    fn list(&self, list_id: &[u8; 16]) -> Result<Option<ListView>, TokenError> {
        self.store.list(list_id)
    }

    fn list_ids(&self) -> Result<Vec<[u8; 16]>, TokenError> {
        self.store.list_ids()
    }

    fn changed_at(&self, list_id: &[u8; 16]) -> Result<Option<u64>, TokenError> {
        self.store.changed_at(list_id)
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, TokenError> {
        self.store.operation(operation_id)
    }
}
