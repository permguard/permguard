// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host trusts access tokens from: the Authority Plane's key sets, its published
//! authorities and its status lists, as it holds them (`2-security/8` Keys and lists on a Plane;
//! `req1-iam-community.md` Who the server is).
//!
//! Two feeds fill it, through the same checks: a Host beside the Authority Plane, in an
//! all-in-one or on its own Server, is handed them in-process; any other Host fetches them from
//! `authority.url`. The key sets, `tokens` and `trust`, are held only bound to the Authority
//! Plane's Host identity, each above the epoch held or at it with the same digest
//! ([`super::published`]); the authorities only signed with `trust`, ordered by (`revision`,
//! `issued_at`); a list only under the held `tokens` set and the issuer. What is held is kept in
//! the [`HeldStore`], so a restart decides at once, and an Authority Plane away keeps a Plane
//! deciding until a list's `exp`.
//!
//! The Host identity held is the first one whose key sets verified: another one is refused here,
//! and its first contact under `platform.anchor` and an operator's confirmation of another are
//! the Host's own steps (`host authority trust`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use super::access_tokens::{Anchor, StatusLists, Trust};
use super::held::{HeldStore, KeptAuthorities, KeptKeys, KeptSet};
use super::published::{self, DocumentRefusal, KeySets, Order, PublishedDocument};
use super::status_lists::{HeldLists, ListRefusal, PinnedKey, Standing, verify_list};

pub use super::held::DIRECTORY;
/// The audience every token names unless `authority.audience` says otherwise.
pub const DEFAULT_AUDIENCE: &str = "permguard";
/// `revocation.max_staleness` of a trust no configuration sets it for: its default, 5 minutes.
pub const DEFAULT_MAX_STALENESS: u64 = 300;
/// The most keys a held set takes: a rotation's current and retiring keys, with room to spare.
pub const MAX_KEYS: usize = 16;
/// The capability a Host reports degraded while a held list has expired.
pub const CAPABILITY: &str = "token-status";

/// The Authority Plane's key set and lists, as a Host holds them.
pub struct AuthorityTrust {
    /// The issuer every token and list must name: `authority.url`, or what the Authority Plane
    /// in this process announces.
    issuer: RwLock<Option<String>>,
    audience: String,
    /// The `regulated` profile: only tokens bound to a key are admitted (D17), and a list older
    /// than `max_staleness` refuses decisions too.
    regulated: bool,
    /// `revocation.max_staleness`, in seconds.
    max_staleness: u64,
    /// The key sets held: `tokens` verifies tokens and lists, `trust` the published authorities.
    sets: RwLock<Option<KeySets>>,
    /// The published authorities held, ordered by (`revision`, `issued_at`).
    document: RwLock<Option<PublishedDocument>>,
    /// The key sets and published documents refused since the last report, by reason.
    published_refused: Mutex<std::collections::BTreeMap<&'static str, u64>>,
    lists: HeldLists,
    store: Option<Arc<dyn HeldStore>>,
    /// A token named a key the held set lacks: the next refresh fetches the key set.
    keys_wanted: AtomicBool,
    /// The unknown keys asked for, and which asks a fetched key set has answered (BUG-0451).
    asked: Mutex<KeyAsks>,
    /// A token named a list none of which is held: the next refresh fetches the lists at once.
    lists_wanted: AtomicBool,
    /// When each unknown list was last asked for, to bound how often (BUG-0336).
    lists_asked: Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

impl std::fmt::Debug for AuthorityTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorityTrust")
            .field("issuer", &self.issuer())
            .field("audience", &self.audience)
            .field("keys", &self.keys().len())
            .finish_non_exhaustive()
    }
}

/// How often one unknown key may ask for the key set again: a token naming a key the Authority
/// Plane does not publish costs one fetch in this long, never one per request.
const ASK_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// The most unknown keys remembered at once; past it the memory starts again.
const MAX_KEYS_ASKED: usize = 1024;

/// The unknown keys tokens named, each with when it asked for the key set and its ask's number.
/// An ask is answered by the first key set accepted after a fetch that took it: until then a
/// token naming that key is not judged, after it the key is known to be missing (BUG-0451).
#[derive(Debug, Default)]
struct KeyAsks {
    by_kid: std::collections::HashMap<String, (std::time::Instant, u64)>,
    /// The number of the latest ask.
    last: u64,
    /// The latest ask a fetch took, when it started.
    taken: u64,
    /// The latest ask a key set accepted answered.
    answered: u64,
}

/// How often one unknown list may ask for the lists again (BUG-0336): a token naming a list the
/// issuer does not publish costs one fetch in this long, never one per request.
const ASK_LIST_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// The most unknown lists remembered at once; past it the memory starts again.
const MAX_LISTS_ASKED: usize = 1024;

impl AuthorityTrust {
    /// A trust held in memory only: a test, or a Host with no volume. `issuer` is the configured
    /// `authority.url`, none while the Authority Plane in this process has not announced it.
    pub fn in_memory(issuer: Option<&str>, audience: &str) -> Self {
        Self {
            issuer: RwLock::new(issuer.map(normalized)),
            audience: audience.to_owned(),
            regulated: false,
            max_staleness: DEFAULT_MAX_STALENESS,
            sets: RwLock::default(),
            document: RwLock::default(),
            published_refused: Mutex::default(),
            lists: HeldLists::in_memory(),
            store: None,
            keys_wanted: AtomicBool::new(false),
            asked: Mutex::default(),
            lists_wanted: AtomicBool::new(false),
            lists_asked: Mutex::default(),
        }
    }

    /// The same trust under the `regulated` profile when `regulated`: only tokens bound to a key
    /// are admitted (iteration 06, D17), and a Plane whose lists are older than `max_staleness`
    /// refuses decisions too.
    #[must_use]
    pub fn regulated(mut self, regulated: bool) -> Self {
        self.regulated = regulated;
        self
    }

    /// The same trust, running degraded once a held list is older than `max_staleness`
    /// (`revocation.max_staleness`).
    #[must_use]
    pub fn max_staleness(mut self, max_staleness: std::time::Duration) -> Self {
        self.max_staleness = max_staleness.as_secs();
        self
    }

    /// A trust kept in `store`, what it held restored: the key sets kept for the same issuer,
    /// when they still verify at `now`, the published authorities that verify under them, then
    /// every list that still verifies and has not expired. What the store cannot read is not
    /// held: it is fetched again, and until then no token verifies.
    pub fn kept_in(
        store: Arc<dyn HeldStore>,
        issuer: Option<&str>,
        audience: &str,
        now: u64,
    ) -> Self {
        let trust = Self {
            issuer: RwLock::new(issuer.map(normalized)),
            audience: audience.to_owned(),
            regulated: false,
            max_staleness: DEFAULT_MAX_STALENESS,
            sets: RwLock::default(),
            document: RwLock::default(),
            published_refused: Mutex::default(),
            lists: HeldLists::kept_in(Arc::clone(&store)),
            store: Some(Arc::clone(&store)),
            keys_wanted: AtomicBool::new(false),
            asked: Mutex::default(),
            lists_wanted: AtomicBool::new(false),
            lists_asked: Mutex::default(),
        };
        let kept = store.keys().unwrap_or_else(|error| {
            tracing::warn!(
                event.name = "authz.authority_keys_unrestored",
                component = "host",
                error = %error,
                "the Authority Plane's key set kept could not be read: none is held until it is \
                 fetched"
            );
            None
        });
        if let Some(kept) = kept {
            // Key sets kept for another issuer are not this one's: the first fetch replaces them.
            let configured = trust.issuer();
            if configured.is_none() || configured.as_deref() == Some(kept.issuer.as_str()) {
                *trust.issuer.write().unwrap_or_else(PoisonError::into_inner) =
                    Some(kept.issuer.clone());
                match published::verify_key_sets(&kept.keys, now) {
                    Ok(sets) => {
                        // The document kept is held only as it verifies under the sets kept.
                        let document = kept.authorities.as_ref().and_then(|authorities| {
                            published::verify_document(&authorities.token, &sets.trust.keys, now)
                                .ok()
                        });
                        *trust
                            .document
                            .write()
                            .unwrap_or_else(PoisonError::into_inner) = document;
                        *trust.sets.write().unwrap_or_else(PoisonError::into_inner) = Some(sets);
                    }
                    Err(reason) => tracing::warn!(
                        event.name = "authz.authority_keys_unrestored",
                        component = "host",
                        reason = %reason,
                        "the Authority Plane's key sets kept no longer verify: none is held \
                         until they are fetched"
                    ),
                }
            }
        }
        if let Some(issuer) = trust.issuer() {
            let keys = trust.keys();
            trust
                .lists
                .restore(|token| verify_list(token, &keys, &issuer, None, now).ok());
        }
        trust
    }

    /// The issuer tokens are verified for, once known.
    pub fn issuer(&self) -> Option<String> {
        self.issuer
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The cluster's audience, as a membership records the Authority Plane it trusts: no longer
    /// what a token's `aud` names, which is its one destination.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The `tokens` key set held: what verifies a token and a list.
    pub fn keys(&self) -> Vec<PinnedKey> {
        self.sets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|sets| sets.tokens.keys.clone())
            .unwrap_or_default()
    }

    /// The key sets held.
    pub fn key_sets(&self) -> Option<KeySets> {
        self.sets
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The published authorities a new peer connection is accepted under at `now`: none held,
    /// or the one held past its `expires_at`, and no new peer connection is accepted.
    pub fn authorities(&self, now: u64) -> Option<PublishedDocument> {
        self.document
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|document| document.in_force(now))
    }

    /// The Authority Plane in this process announces its issuer. Another issuer than the one held
    /// drops the key set: nothing signed for one issuer stands for another.
    pub fn announce(&self, issuer: &str) {
        let issuer = normalized(issuer);
        let mut held = self.issuer.write().unwrap_or_else(PoisonError::into_inner);
        if held.as_deref() != Some(issuer.as_str()) {
            *self.sets.write().unwrap_or_else(PoisonError::into_inner) = None;
            *self
                .document
                .write()
                .unwrap_or_else(PoisonError::into_inner) = None;
            *held = Some(issuer);
        }
    }

    /// Holds the key sets `document` publishes, verified at `now` ([`published::verify_key_sets`])
    /// and ordered against the ones held ([`KeySets::changes`]): kept first, then held. Answers
    /// how many `tokens` keys it holds; refused when they do not verify, are bound to another
    /// Host identity than the one held, or go back, here or in the store.
    pub fn accept_keys(&self, document: &serde_json::Value, now: u64) -> Result<usize, String> {
        let issuer = self
            .issuer()
            .ok_or_else(|| "no issuer is known to take a key set for".to_owned())?;
        let accepted = (|| {
            let offered = published::verify_key_sets(document, now)?;
            let mut sets = self.sets.write().unwrap_or_else(PoisonError::into_inner);
            if offered.changes(sets.as_ref())? {
                let held = self
                    .document
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if !self.keep(&issuer, &offered, held.as_ref()) {
                    return Err(
                        "the key sets go back from the ones this Host keeps: a rollback".to_owned(),
                    );
                }
                *sets = Some(offered);
            }
            Ok(sets.as_ref().map_or(0, |sets| sets.tokens.keys.len()))
        })();
        if accepted.is_err() {
            self.published_refused("keys");
        }
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.answered = asked.taken;
        accepted
    }

    /// Holds the published authorities `token`, verified under the held `trust` set at `now`
    /// and ordered by (`revision`, `issued_at`) against the one held ([`published::order`]): a
    /// later revision, or a refresh of the one held, is kept, then held. Answers whether it
    /// replaced the one held; an earlier document is refused, and so is another digest at the
    /// revision held, which is kept and counted as a conflict.
    pub fn accept_authorities(&self, token: &str, now: u64) -> Result<bool, DocumentRefusal> {
        let accepted = (|| {
            let Some((issuer, sets)) = self.issuer().zip(self.key_sets()) else {
                return Err(DocumentRefusal::Signature(
                    "no trust key set is held to verify the authorities with".to_owned(),
                ));
            };
            let offered = published::verify_document(token, &sets.trust.keys, now)?;
            if !offered.in_force(now) {
                return Err(DocumentRefusal::Expired(offered.authorities.expires_at));
            }
            let mut held = self
                .document
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            match published::order(
                held.as_ref().map(|document| &document.authorities),
                &offered.authorities,
            )? {
                Order::Same => Ok(false),
                Order::Newer | Order::Refresh => {
                    if !self.keep(&issuer, &sets, Some(&offered)) {
                        return Err(DocumentRefusal::Rollback {
                            held: held.as_ref().map_or((0, 0), |document| {
                                (
                                    document.authorities.revision,
                                    document.authorities.issued_at,
                                )
                            }),
                            offered: (offered.authorities.revision, offered.authorities.issued_at),
                        });
                    }
                    *held = Some(offered);
                    Ok(true)
                }
            }
        })();
        if let Err(refusal) = &accepted {
            if matches!(refusal, DocumentRefusal::Conflict { .. }) {
                tracing::warn!(
                    event.name = "authz.authorities_conflict",
                    component = "host",
                    detail = %refusal,
                    "the Authority Plane published two documents at one revision: the one held \
                     is kept"
                );
            }
            self.published_refused(refusal.signal());
        }
        accepted
    }

    /// Keeps `sets` and `document` in the store: answers whether the store took them, `false`
    /// when they go back from what it keeps. A store that cannot be written leaves them held in
    /// memory only, and says so.
    fn keep(&self, issuer: &str, sets: &KeySets, document: Option<&PublishedDocument>) -> bool {
        let Some(store) = &self.store else {
            return true;
        };
        let kept = kept_keys(issuer, sets, document);
        match store.keep_keys(&kept) {
            Ok(kept) => kept,
            Err(error) => {
                tracing::warn!(
                    event.name = "authz.authority_keys_unkept",
                    component = "host",
                    error = %error,
                    "the Authority Plane's key sets could not be kept: they are held in memory only"
                );
                true
            }
        }
    }

    fn published_refused(&self, reason: &'static str) {
        *self
            .published_refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(reason)
            .or_default() += 1;
    }

    /// The key sets and published documents refused since the last call, by reason.
    pub fn take_published_refused(&self) -> Vec<(&'static str, u64)> {
        std::mem::take(
            &mut *self
                .published_refused
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
        .into_iter()
        .collect()
    }

    /// Verifies `token`, a `statuslist+jwt`, under the held key set and issuer, and holds it in
    /// place of the list of its `uri` when it is newer. Answers whether it replaced one.
    pub fn accept_list(&self, token: &str, now: u64) -> Result<bool, ListRefusal> {
        let issuer = self.issuer().ok_or_else(|| {
            ListRefusal::Signature("no issuer is known to take a list for".to_owned())
        })?;
        let keys = self.keys();
        // Unverified, only to find the list held for the same `uri`: `verify_list` checks the
        // claims again under the key set.
        let uri = unverified_subject(token);
        let held_iat = uri
            .as_deref()
            .and_then(|uri| self.lists.iat_of(&issuer, uri));
        let list = match verify_list(token, &keys, &issuer, held_iat, now) {
            Ok(list) => list,
            // The same list again is no news, not a refusal.
            Err(ListRefusal::Rollback { held, offered }) if held == offered => return Ok(false),
            Err(refusal) => {
                self.lists.refused(&refusal);
                return Err(refusal);
            }
        };
        self.lists
            .accept(list)
            .map(|()| true)
            .inspect_err(|refusal| {
                self.lists.refused(refusal);
            })
    }

    /// Drops the lists the Authority Plane no longer names, `list_ids` being every one it serves.
    pub fn keep_named(&self, list_ids: &[String]) {
        if let Some(issuer) = self.issuer() {
            self.lists.keep_named(&issuer, list_ids);
        }
    }

    /// What the held lists say at `now`.
    pub fn standing(&self, now: u64) -> Standing {
        self.lists.standing(now)
    }

    /// The lists refused since the last call, by reason.
    pub fn take_refused(&self) -> Vec<(&'static str, u64)> {
        self.lists.take_refused()
    }

    /// Whether a token asked for the key set since the last call: the caller then fetches it, and
    /// the key set it accepts next answers every ask made until now.
    pub fn take_keys_wanted(&self) -> bool {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        let wanted = self.keys_wanted.swap(false, Ordering::SeqCst);
        if wanted {
            asked.taken = asked.last;
        }
        wanted
    }

    /// Whether a token asked for the lists since the last call (BUG-0336).
    pub fn take_lists_wanted(&self) -> bool {
        self.lists_wanted.swap(false, Ordering::SeqCst)
    }
}

impl super::access_tokens::TokenStanding for AuthorityTrust {
    fn standing(&self, uri: &str, index: u64, now: u64) -> Option<bool> {
        let issuer = self.issuer()?;
        let list = self.lists.get(&issuer, uri);
        super::access_tokens::standing_in(list.as_deref(), index, now)
    }

    fn degraded(&self, uri: &str, now: u64) -> bool {
        self.issuer()
            .and_then(|issuer| self.lists.get(&issuer, uri))
            .is_some_and(|list| now.saturating_sub(list.iat) > self.max_staleness)
    }
}

impl Trust for AuthorityTrust {
    fn anchor(&self) -> Option<Anchor> {
        let issuer = self.issuer()?;
        let keys = self.keys();
        (!keys.is_empty()).then_some(Anchor {
            issuer,
            keys,
            regulated: self.regulated,
            max_staleness: self.max_staleness,
        })
    }

    fn lists(&self) -> &dyn StatusLists {
        &self.lists
    }

    fn unknown_key(&self, kid: &str) -> bool {
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&(at, number)) = asked.by_kid.get(kid)
            && at.elapsed() < ASK_EVERY
        {
            return asked.answered < number;
        }
        if asked.by_kid.len() >= MAX_KEYS_ASKED {
            asked.by_kid.clear();
        }
        asked.last += 1;
        let number = asked.last;
        asked
            .by_kid
            .insert(kid.to_owned(), (std::time::Instant::now(), number));
        self.keys_wanted.store(true, Ordering::SeqCst);
        true
    }

    fn unknown_list(&self, uri: &str) {
        let mut asked = self
            .lists_asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if asked
            .get(uri)
            .is_some_and(|at| at.elapsed() < ASK_LIST_EVERY)
        {
            return;
        }
        if asked.len() >= MAX_LISTS_ASKED {
            asked.clear();
        }
        asked.insert(uri.to_owned(), std::time::Instant::now());
        self.lists_wanted.store(true, Ordering::SeqCst);
    }
}

/// An issuer URL as it is compared: without a trailing slash.
pub fn normalized(issuer: &str) -> String {
    issuer.trim().trim_end_matches('/').to_owned()
}

/// What a store keeps of `sets` and `document`, taken for `issuer`.
pub fn kept_keys(issuer: &str, sets: &KeySets, document: Option<&PublishedDocument>) -> KeptKeys {
    let set = |bound: &published::BoundSet| KeptSet {
        epoch: bound.epoch,
        digest: bound
            .digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    };
    KeptKeys {
        issuer: issuer.to_owned(),
        identity: sets.identity.clone(),
        tokens: set(&sets.tokens),
        trust: set(&sets.trust),
        keys: sets.document.clone(),
        authorities: document.map(|document| KeptAuthorities {
            revision: document.authorities.revision,
            issued_at: document.authorities.issued_at,
            digest: document.authorities.digest.clone(),
            token: document.token.clone(),
        }),
    }
}

/// Carries what a Host held into `to`: the key sets `keys`, when they verify at `now`, and of
/// `tokens` every list that verifies under them, checked as a start checks them (iteration 03,
/// WP-27.6). Answers how many lists were carried and how many were not: those a start would have
/// dropped as well.
pub fn carry_held(
    keys: Option<&KeptKeys>,
    tokens: &[String],
    to: &dyn HeldStore,
    now: u64,
) -> Result<(usize, usize), super::held::HeldError> {
    // Without key sets that verify no list verifies, as at a start.
    let Some((keys, sets)) =
        keys.and_then(|keys| Some((keys, published::verify_key_sets(&keys.keys, now).ok()?)))
    else {
        return Ok((0, tokens.len()));
    };
    to.keep_keys(keys)?;
    let pinned = sets.tokens.keys;
    let mut carried = 0;
    for token in tokens {
        if let Ok(list) = verify_list(token, &pinned, &keys.issuer, None, now) {
            let named = super::held::Named {
                issuer: list.issuer.clone(),
                uri: list.uri.clone(),
                iat: list.iat,
            };
            if to.keep_list(&named, token)? {
                carried += 1;
            }
        }
    }
    Ok((carried, tokens.len() - carried))
}

/// The `sub` of a compact JWS, read without verifying it.
fn unverified_subject(token: &str) -> Option<String> {
    use base64::Engine as _;

    if token.len() > super::status_lists::MAX_LIST_TOKEN_BYTES {
        return None;
    }
    let payload = token.split('.').nth(1)?;
    let claims: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .ok()?,
    )
    .ok()?;
    claims.get("sub")?.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::authz::held::files::FileHeld;
    use crate::storage::volume::Volume;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use permguard_objects::status_list::{ENTRIES, StatusList};
    use ring::signature::Ed25519KeyPair;
    use serde_json::json;

    const ISSUER: &str = "https://authority.example:8443";
    const URI: &str = "https://authority.example:8443/authority/v1/status-lists/l1";
    /// This run's now, once: the key sets' bindings are valid around the clock's own now.
    static NOW: std::sync::LazyLock<u64> = std::sync::LazyLock::new(permguard_core::time::unix_now);

    fn pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[3; 32]).expect("a key")
    }

    /// The key sets of a test Authority Plane whose `tokens` set holds `pair` alone.
    fn jwks(pair: &Ed25519KeyPair) -> serde_json::Value {
        let trust = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).expect("a key");
        crate::authz::testing::TestIdentity::new(5).key_sets((1, &[pair]), (1, &[&trust]))
    }

    fn list_token(pair: &Ed25519KeyPair, iat: u64, revoked: &[usize]) -> String {
        let mut list = StatusList::new(2, ENTRIES).expect("a list");
        for index in revoked {
            list.set(*index, 1).expect("set");
        }
        let header = URL_SAFE_NO_PAD.encode(
            json!({
                "alg": "EdDSA", "typ": "statuslist+jwt",
                "kid": crate::authz::testing::kid_of(crate::keys::ring::AUTHORITY_TOKENS, pair),
            })
            .to_string(),
        );
        let claims = URL_SAFE_NO_PAD.encode(
            json!({
                "iss": ISSUER, "sub": URI, "iat": iat, "exp": iat + 3_600, "ttl": 30,
                "status_list": {"bits": 2, "lst": list.encode().expect("encoded")},
            })
            .to_string(),
        );
        let signature = URL_SAFE_NO_PAD.encode(pair.sign(format!("{header}.{claims}").as_bytes()));
        format!("{header}.{claims}.{signature}")
    }

    /// What `volume` holds of the Authority Plane, opened as a start opens it.
    fn store_of(volume: &Volume) -> Arc<dyn HeldStore> {
        Arc::new(FileHeld::open(volume).expect("the held store opens"))
    }

    /// The file backend passes the contract's suite, each case on a volume of its own.
    #[test]
    fn the_file_backend_keeps_the_contract() {
        let made = std::sync::atomic::AtomicUsize::new(0);
        let volumes = Mutex::new(Vec::new());
        crate::authz::held::suite::run(&|| {
            let case = made.fetch_add(1, Ordering::Relaxed);
            let volume = Volume::claim(
                &scratch(&format!("suite-{case}")),
                permguard_core::assurance::AssuranceProfile::Development,
            )
            .expect("claimed");
            let store = Arc::new(FileHeld::open(&volume).expect("the held store opens"));
            volumes.lock().expect("lock").push(volume);
            store
        });
    }

    /// A list another instance kept newer is not replaced by the one this Host verified: the
    /// store refuses it, and what the Host holds in memory stays.
    #[test]
    fn a_list_the_store_keeps_newer_is_not_replaced() {
        let root = scratch("newer-kept");
        let volume = Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let pair = pair();
        let store = store_of(&volume);
        let trust =
            AuthorityTrust::kept_in(Arc::clone(&store), Some(ISSUER), DEFAULT_AUDIENCE, *NOW);
        trust.accept_keys(&jwks(&pair), *NOW).expect("held");
        // Another instance of this Host fetched a later list and kept it.
        let later = crate::authz::held::Named {
            issuer: ISSUER.to_owned(),
            uri: URI.to_owned(),
            iat: *NOW + 50,
        };
        assert!(
            store
                .keep_list(&later, &list_token(&pair, *NOW + 50, &[7]))
                .expect("kept")
        );
        assert!(matches!(
            trust.accept_list(&list_token(&pair, *NOW + 5, &[]), *NOW),
            Err(ListRefusal::Rollback { .. })
        ));
        // A start holds the later one.
        let restarted = AuthorityTrust::kept_in(store, Some(ISSUER), DEFAULT_AUDIENCE, *NOW + 60);
        assert_eq!(
            restarted.lists().list(ISSUER, URI).expect("restored").iat,
            *NOW + 50
        );
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("pg-authority-trust-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        root
    }

    #[test]
    fn keys_and_lists_are_verified_held_and_restored_after_a_restart() {
        let root = scratch("restore");
        let volume = Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let pair = pair();
        let trust = AuthorityTrust::kept_in(
            store_of(&volume),
            Some(&format!("{ISSUER}/")),
            DEFAULT_AUDIENCE,
            *NOW,
        );
        assert_eq!(trust.anchor(), None, "no key set yet");
        // A list before its key set does not verify.
        assert!(
            trust
                .accept_list(&list_token(&pair, *NOW, &[]), *NOW)
                .is_err()
        );
        assert_eq!(trust.accept_keys(&jwks(&pair), *NOW).expect("held"), 1);
        let anchor = trust.anchor().expect("an anchor");
        assert_eq!(anchor.issuer, ISSUER);
        assert!(
            trust
                .accept_list(&list_token(&pair, *NOW, &[]), *NOW)
                .expect("held")
        );
        assert!(
            !trust
                .accept_list(&list_token(&pair, *NOW, &[]), *NOW)
                .expect("the same list again")
        );
        assert!(
            trust
                .accept_list(&list_token(&pair, *NOW + 5, &[4]), *NOW)
                .expect("a newer one")
        );
        assert!(matches!(
            trust.accept_list(&list_token(&pair, *NOW + 1, &[]), *NOW),
            Err(ListRefusal::Rollback { .. })
        ));
        // Another key's list is refused.
        let other = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).expect("a key");
        assert!(matches!(
            trust.accept_list(&list_token(&other, *NOW + 9, &[]), *NOW),
            Err(ListRefusal::Signature(_))
        ));
        drop(trust);
        let restored =
            AuthorityTrust::kept_in(store_of(&volume), Some(ISSUER), DEFAULT_AUDIENCE, *NOW + 10);
        assert_eq!(restored.keys().len(), 1);
        let held = restored.lists().list(ISSUER, URI).expect("restored");
        assert_eq!(held.iat, *NOW + 5);
        assert_eq!(held.list.get(4).expect("in range"), 1);
        // Another issuer configured: what was kept is not its.
        let elsewhere = AuthorityTrust::kept_in(
            store_of(&volume),
            Some("https://other.example"),
            DEFAULT_AUDIENCE,
            *NOW + 10,
        );
        assert_eq!(elsewhere.anchor(), None);
    }

    /// SEC-013: the key sets never go back to an older version, nor change at the same one:
    /// each set is held only bound to the Host identity held, above its epoch or at it with the
    /// same digest, in memory, in the store whoever keeps, and across a restart.
    #[test]
    fn sec_013_key_sets_never_go_back_nor_change_at_the_same_epoch() {
        use crate::authz::testing::TestIdentity;

        let root = scratch("sec-013-keys");
        let volume = Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let key = |seed: u8| Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("a key");
        let (tokens_2, tokens_3, other, trust) = (key(20), key(30), key(40), key(50));
        let identity = TestIdentity::new(5);
        let sets = |tokens: (u64, &Ed25519KeyPair), trust_epoch: u64| {
            identity.key_sets((tokens.0, &[tokens.1]), (trust_epoch, &[&trust]))
        };
        let store = store_of(&volume);
        let trust_held =
            AuthorityTrust::kept_in(Arc::clone(&store), Some(ISSUER), DEFAULT_AUDIENCE, *NOW);
        trust_held
            .accept_keys(&sets((2, &tokens_2), 1), *NOW)
            .expect("the first sets");
        let refused = |trust: &AuthorityTrust, document: &serde_json::Value, why: &str| {
            let refusal = trust
                .accept_keys(document, *NOW)
                .expect_err(why)
                .to_string();
            assert_eq!(
                trust.keys(),
                published::verify_key_sets(&sets((2, &tokens_2), 1), *NOW)
                    .expect("verified")
                    .tokens
                    .keys,
                "{why}: the held set stays"
            );
            refusal
        };
        assert!(
            refused(&trust_held, &sets((1, &tokens_2), 1), "a lower epoch").contains("rollback")
        );
        assert!(
            refused(
                &trust_held,
                &sets((2, &other), 1),
                "another set at the epoch"
            )
            .contains("another set")
        );
        assert!(
            refused(
                &trust_held,
                &identity.key_sets((2, &[&tokens_2]), (1, &[&other])),
                "another trust set at its epoch"
            )
            .contains("another set")
        );
        assert!(
            refused(
                &trust_held,
                &TestIdentity::new(9).key_sets((3, &[&tokens_3]), (2, &[&trust])),
                "another Host identity"
            )
            .contains("Host identity")
        );
        // A set the Host identity did not bind: the `tokens` statement of the held identity,
        // its binding taken from another Host's.
        let mut unbound = sets((3, &tokens_3), 1);
        unbound[published::KEY_SETS]["tokens"] = TestIdentity::new(9)
            .key_sets((3, &[&tokens_3]), (1, &[&trust]))[published::KEY_SETS]["tokens"]
            .clone();
        assert!(refused(&trust_held, &unbound, "an unbound set").contains("not bound"));
        // `keys` that are not the bound `tokens` set.
        let mut listed = sets((2, &tokens_2), 1);
        listed["keys"] = json!([crate::authz::testing::jwk_of(
            crate::keys::ring::AUTHORITY_TOKENS,
            &other
        )]);
        assert!(refused(&trust_held, &listed, "keys beside the bound set").contains("bound"));
        assert_eq!(
            trust_held.take_published_refused(),
            vec![("keys", 6)],
            "every refusal is counted"
        );

        // A later epoch is held, the same sets again change nothing, and a restart holds them.
        assert_eq!(
            trust_held
                .accept_keys(&sets((3, &tokens_3), 2), *NOW)
                .expect("a later epoch"),
            1
        );
        trust_held
            .accept_keys(&sets((3, &tokens_3), 2), *NOW)
            .expect("the same again");
        drop(trust_held);
        let restarted = AuthorityTrust::kept_in(store, Some(ISSUER), DEFAULT_AUDIENCE, *NOW);
        let held = restarted.key_sets().expect("restored");
        assert_eq!((held.tokens.epoch, held.trust.epoch), (3, 2));
        assert!(
            restarted
                .accept_keys(&sets((2, &tokens_2), 1), *NOW)
                .is_err(),
            "a restart goes back to nothing older"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// SEC-013: the published authorities never go back to an older version, nor change at the
    /// same one: ordered by (`revision`, `issued_at`), a refresh held, an earlier one refused,
    /// another digest at the revision held a conflict that keeps the held one, signed with
    /// `trust` only, and none used past its `expires_at`; across a restart too.
    #[test]
    fn sec_013_published_authorities_never_go_back_nor_change_at_the_same_revision() {
        use crate::authz::testing::{TestAuthority, authority};

        let root = scratch("sec-013-authorities");
        let volume = Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let publisher = TestAuthority::new();
        let issuer = crate::authz::testing::ISSUER;
        let store = store_of(&volume);
        let trust =
            AuthorityTrust::kept_in(Arc::clone(&store), Some(issuer), DEFAULT_AUDIENCE, *NOW);
        assert_eq!(
            trust
                .accept_authorities(&publisher.authorities(5, *NOW, vec![]), *NOW)
                .expect_err("no trust set held"),
            DocumentRefusal::Signature(
                "no trust key set is held to verify the authorities with".to_owned()
            )
        );
        trust
            .accept_keys(&publisher.key_set(), *NOW)
            .expect("the key sets");
        let acme = vec![authority(
            "acme-ca",
            "permguard://acme.com/global/eu-west-1/",
        )];
        let issued = *NOW - 100;
        let held = publisher.authorities(5, issued, acme.clone());
        assert!(trust.accept_authorities(&held, *NOW).expect("the first"));
        assert!(
            !trust
                .accept_authorities(&held, *NOW)
                .expect("the same again")
        );
        let in_force = trust.authorities(*NOW).expect("in force");
        assert_eq!(in_force.authorities.authorities, acme);
        assert_eq!(
            in_force.authorities.expires_at,
            issued + published::LIFETIME
        );

        // A refresh: the same revision and digest, issued later.
        let refreshed = publisher.authorities(5, issued + 10, acme.clone());
        assert!(
            trust
                .accept_authorities(&refreshed, *NOW)
                .expect("a refresh")
        );
        // Earlier at the same revision, a lower revision: refused.
        for (document, why) in [
            (
                publisher.authorities(5, issued + 5, acme.clone()),
                "issued earlier",
            ),
            (
                publisher.authorities(4, *NOW, acme.clone()),
                "a lower revision",
            ),
        ] {
            assert!(
                matches!(
                    trust.accept_authorities(&document, *NOW),
                    Err(DocumentRefusal::Rollback { .. })
                ),
                "{why}"
            );
        }
        // Another digest at the revision held: a conflict, the held one kept.
        let other = vec![authority("evil-ca", "permguard://acme.com/global/")];
        assert_eq!(
            trust.accept_authorities(&publisher.authorities(5, *NOW, other.clone()), *NOW),
            Err(DocumentRefusal::Conflict { revision: 5 })
        );
        assert_eq!(
            trust.authorities(*NOW).expect("held").token,
            refreshed,
            "the held one is kept"
        );
        // Signed with a key that signs tokens: never a trust key.
        let tokens_key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).expect("the tokens key");
        assert!(matches!(
            trust.accept_authorities(
                &crate::authz::testing::signed_authorities(
                    &tokens_key,
                    crate::keys::ring::AUTHORITY_TOKENS,
                    6,
                    *NOW,
                    other.clone()
                ),
                *NOW
            ),
            Err(DocumentRefusal::Signature(_))
        ));
        // A digest that is not the authorities': refused, whoever signed it.
        let forged = {
            let mut parts = publisher
                .authorities(6, *NOW, other.clone())
                .split('.')
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let mut claims: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(&parts[1]).expect("base64"))
                    .expect("claims");
            claims["authorities"] = json!([]);
            parts[1] = URL_SAFE_NO_PAD.encode(claims.to_string());
            parts.join(".")
        };
        assert!(matches!(
            trust.accept_authorities(&forged, *NOW),
            Err(DocumentRefusal::Signature(_) | DocumentRefusal::Malformed(_))
        ));
        // Expired on arrival: refused.
        assert!(matches!(
            trust.accept_authorities(
                &publisher.authorities(9, *NOW - published::LIFETIME - 1, other.clone()),
                *NOW
            ),
            Err(DocumentRefusal::Expired(_))
        ));
        let refused = trust.take_published_refused();
        assert!(refused.contains(&("conflict", 1)), "{refused:?}");
        assert!(refused.contains(&("rollback", 2)), "{refused:?}");

        // No new peer connection under a document past its `expires_at`.
        assert!(
            trust
                .authorities(issued + 10 + published::LIFETIME - 1)
                .is_some()
        );
        assert!(
            trust
                .authorities(issued + 10 + published::LIFETIME)
                .is_none()
        );

        // A restart holds the last one, and orders against it.
        drop(trust);
        let restarted = AuthorityTrust::kept_in(store, Some(issuer), DEFAULT_AUDIENCE, *NOW);
        assert_eq!(
            restarted.authorities(*NOW).expect("restored").token,
            refreshed
        );
        assert!(matches!(
            restarted.accept_authorities(&publisher.authorities(4, *NOW, acme), *NOW),
            Err(DocumentRefusal::Rollback { .. })
        ));
        assert!(
            restarted
                .accept_authorities(&publisher.authorities(6, *NOW, other), *NOW)
                .expect("a later revision")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// BUG-0336: an unknown list asks for the lists once per uri in a while, another uri asks
    /// again at once; the ask is taken once.
    #[test]
    fn an_unknown_list_asks_for_the_lists_once_per_uri() {
        use crate::authz::access_tokens::Trust as _;

        let trust = AuthorityTrust::in_memory(Some("https://iam.example"), "permguard");
        assert!(!trust.take_lists_wanted());
        trust.unknown_list("https://iam.example/authority/v1/status-lists/a");
        assert!(trust.take_lists_wanted());
        assert!(!trust.take_lists_wanted(), "taken once");
        trust.unknown_list("https://iam.example/authority/v1/status-lists/a");
        assert!(!trust.take_lists_wanted(), "the same uri waits its turn");
        trust.unknown_list("https://iam.example/authority/v1/status-lists/b");
        assert!(trust.take_lists_wanted(), "another uri asks at once");
    }

    /// BUG-0451: a token naming a key the set lacks is not judged until a key set fetched after
    /// its ask is accepted, and one unknown key asking does not hold back the ask of another.
    #[test]
    fn an_unknown_key_waits_for_the_fetch_it_asked_for() {
        let trust = AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE);
        trust.accept_keys(&jwks(&pair()), *NOW).expect("held");
        assert!(
            trust.unknown_key("authority.tokens:forged"),
            "asked, not judged"
        );
        assert!(trust.take_keys_wanted());
        assert!(
            trust.unknown_key("authority.tokens:forged"),
            "the fetch is not in"
        );
        trust.accept_keys(&jwks(&pair()), *NOW).expect("fetched");
        assert!(
            !trust.unknown_key("authority.tokens:forged"),
            "missing from the set fetched since its ask"
        );
        assert!(!trust.take_keys_wanted(), "asked once a minute at most");

        // A key the Authority Plane signs with since, asked a moment after: fetched at once.
        assert!(trust.unknown_key("authority.tokens:new"));
        // A fetch that started before the ask, and so did not take it, does not answer it.
        trust
            .accept_keys(&jwks(&pair()), *NOW)
            .expect("a fetch already under way");
        assert!(
            trust.unknown_key("authority.tokens:new"),
            "not answered yet"
        );
        assert!(
            trust.take_keys_wanted(),
            "the other key does not hold it back"
        );
        trust
            .accept_keys(&jwks(&pair()), *NOW)
            .expect("the fetch it asked for");
        assert!(!trust.unknown_key("authority.tokens:new"));
    }

    #[test]
    fn an_announced_issuer_and_an_unknown_key_are_taken_in_turn() {
        let trust = AuthorityTrust::in_memory(None, DEFAULT_AUDIENCE);
        assert!(
            trust.accept_keys(&jwks(&pair()), *NOW).is_err(),
            "no issuer yet"
        );
        trust.announce(ISSUER);
        trust.accept_keys(&jwks(&pair()), *NOW).expect("held");
        assert!(trust.anchor().is_some());
        trust.announce(ISSUER);
        assert!(trust.anchor().is_some(), "the same issuer keeps its keys");
        trust.announce("https://moved.example");
        assert_eq!(trust.anchor(), None, "another issuer drops them");
        assert!(!trust.take_keys_wanted());
        trust.unknown_key("k9");
        trust.unknown_key("k9");
        assert!(trust.take_keys_wanted());
        assert!(!trust.take_keys_wanted(), "asked once a minute at most");
        assert!(
            trust
                .accept_keys(&json!({"keys": [{"kty": "RSA", "kid": "r", "x": "", "alg": "RS256", "use": "sig"}]}), *NOW)
                .is_err()
        );
    }
}
