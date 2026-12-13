// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host trusts access tokens from: the Authority Plane's key set and status lists, as it
//! holds them (`2-security/8` Keys and lists on a Plane).
//!
//! Two feeds fill it, through the same checks: a Host beside the Authority Plane, in an
//! all-in-one or on its own Server, is handed the key set and every list in-process; any other
//! Host fetches them from `authority.url`. A list is verified under the held key set and the
//! issuer before it replaces the one held, whatever brought it. What is held is kept in the
//! [`HeldStore`], so a restart decides at once, and an Authority Plane away keeps a Plane deciding until a list's
//! `exp`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use super::access_tokens::{Anchor, StatusLists, Trust};
use super::held::{HeldStore, KeptKeys};
use super::status_lists::{HeldLists, ListRefusal, PinnedKey, Standing, keys_of, verify_list};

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
    keys: RwLock<Vec<PinnedKey>>,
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
            keys: RwLock::default(),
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

    /// A trust kept in `store`, what it held restored: the key set kept for the same issuer,
    /// then every list that still verifies under it and has not expired. What the store cannot
    /// read is not held: it is fetched again, and until then no token verifies.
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
            keys: RwLock::default(),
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
            // A key set kept for another issuer is not this one's: the first fetch replaces it.
            let configured = trust.issuer();
            if configured.is_none() || configured.as_deref() == Some(kept.issuer.as_str()) {
                *trust.issuer.write().unwrap_or_else(PoisonError::into_inner) =
                    Some(kept.issuer.clone());
                *trust.keys.write().unwrap_or_else(PoisonError::into_inner) =
                    parse_keys(&kept.keys);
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

    /// The key set held.
    pub fn keys(&self) -> Vec<PinnedKey> {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The Authority Plane in this process announces its issuer. Another issuer than the one held
    /// drops the key set: nothing signed for one issuer stands for another.
    pub fn announce(&self, issuer: &str) {
        let issuer = normalized(issuer);
        let mut held = self.issuer.write().unwrap_or_else(PoisonError::into_inner);
        if held.as_deref() != Some(issuer.as_str()) {
            self.keys
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            *held = Some(issuer);
        }
    }

    /// Replaces the key set with `jwks`, a JWK set document, once kept on the volume. Answers how
    /// many keys it holds; refused when it holds none this build verifies, or too many.
    pub fn accept_keys(&self, jwks: &serde_json::Value) -> Result<usize, String> {
        let issuer = self
            .issuer()
            .ok_or_else(|| "no issuer is known to take a key set for".to_owned())?;
        let documents = jwks
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "the key set is not a JWK set".to_owned())?
            .clone();
        if documents.len() > MAX_KEYS {
            return Err(format!(
                "the key set holds {} keys, past {MAX_KEYS}",
                documents.len()
            ));
        }
        let keys = parse_keys(&documents);
        if keys.is_empty() {
            return Err("the key set holds no key this build verifies".to_owned());
        }
        if let Some(store) = &self.store
            && let Err(error) = store.keep_keys(&KeptKeys {
                issuer,
                keys: documents,
            })
        {
            tracing::warn!(
                event.name = "authz.authority_keys_unkept",
                component = "host",
                error = %error,
                "the Authority Plane's key set could not be kept: it is held in memory only"
            );
        }
        let count = keys.len();
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys;
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.answered = asked.taken;
        Ok(count)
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

/// Carries what a Host held into `to`: the key set `keys`, and of `tokens` every list that
/// verifies under it, checked as a start checks them (iteration 03, WP-27.6). Answers how many
/// lists were carried and how many were not: those a start would have dropped as well.
pub fn carry_held(
    keys: Option<&KeptKeys>,
    tokens: &[String],
    to: &dyn HeldStore,
    now: u64,
) -> Result<(usize, usize), super::held::HeldError> {
    let Some(keys) = keys else {
        // Without the key set no list verifies, as at a start.
        return Ok((0, tokens.len()));
    };
    to.keep_keys(keys)?;
    let pinned = parse_keys(&keys.keys);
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

fn parse_keys(documents: &[serde_json::Value]) -> Vec<PinnedKey> {
    keys_of(
        &documents
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>(),
    )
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
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use serde_json::json;

    const ISSUER: &str = "https://authority.example:8443";
    const URI: &str = "https://authority.example:8443/authority/v1/status-lists/l1";
    const NOW: u64 = 1_800_000_000;

    fn pair() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[3; 32]).expect("a key")
    }

    fn jwks(pair: &Ed25519KeyPair) -> serde_json::Value {
        json!({"keys": [{
            "kid": "authority.tokens:k1", "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
            "use": "sig", "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
        }]})
    }

    fn list_token(pair: &Ed25519KeyPair, iat: u64, revoked: &[usize]) -> String {
        let mut list = StatusList::new(2, ENTRIES).expect("a list");
        for index in revoked {
            list.set(*index, 1).expect("set");
        }
        let header = URL_SAFE_NO_PAD.encode(
            json!({"alg": "EdDSA", "kid": "authority.tokens:k1", "typ": "statuslist+jwt"})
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
            AuthorityTrust::kept_in(Arc::clone(&store), Some(ISSUER), DEFAULT_AUDIENCE, NOW);
        trust.accept_keys(&jwks(&pair)).expect("held");
        // Another instance of this Host fetched a later list and kept it.
        let later = crate::authz::held::Named {
            issuer: ISSUER.to_owned(),
            uri: URI.to_owned(),
            iat: NOW + 50,
        };
        assert!(
            store
                .keep_list(&later, &list_token(&pair, NOW + 50, &[7]))
                .expect("kept")
        );
        assert!(matches!(
            trust.accept_list(&list_token(&pair, NOW + 5, &[]), NOW),
            Err(ListRefusal::Rollback { .. })
        ));
        // A start holds the later one.
        let restarted = AuthorityTrust::kept_in(store, Some(ISSUER), DEFAULT_AUDIENCE, NOW + 60);
        assert_eq!(
            restarted.lists().list(ISSUER, URI).expect("restored").iat,
            NOW + 50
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
            NOW,
        );
        assert_eq!(trust.anchor(), None, "no key set yet");
        // A list before its key set does not verify.
        assert!(
            trust
                .accept_list(&list_token(&pair, NOW, &[]), NOW)
                .is_err()
        );
        assert_eq!(trust.accept_keys(&jwks(&pair)).expect("held"), 1);
        let anchor = trust.anchor().expect("an anchor");
        assert_eq!(anchor.issuer, ISSUER);
        assert!(
            trust
                .accept_list(&list_token(&pair, NOW, &[]), NOW)
                .expect("held")
        );
        assert!(
            !trust
                .accept_list(&list_token(&pair, NOW, &[]), NOW)
                .expect("the same list again")
        );
        assert!(
            trust
                .accept_list(&list_token(&pair, NOW + 5, &[4]), NOW)
                .expect("a newer one")
        );
        assert!(matches!(
            trust.accept_list(&list_token(&pair, NOW + 1, &[]), NOW),
            Err(ListRefusal::Rollback { .. })
        ));
        // Another key's list is refused.
        let other = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).expect("a key");
        assert!(matches!(
            trust.accept_list(&list_token(&other, NOW + 9, &[]), NOW),
            Err(ListRefusal::Signature(_))
        ));
        drop(trust);
        let restored =
            AuthorityTrust::kept_in(store_of(&volume), Some(ISSUER), DEFAULT_AUDIENCE, NOW + 10);
        assert_eq!(restored.keys().len(), 1);
        let held = restored.lists().list(ISSUER, URI).expect("restored");
        assert_eq!(held.iat, NOW + 5);
        assert_eq!(held.list.get(4).expect("in range"), 1);
        // Another issuer configured: what was kept is not its.
        let elsewhere = AuthorityTrust::kept_in(
            store_of(&volume),
            Some("https://other.example"),
            DEFAULT_AUDIENCE,
            NOW + 10,
        );
        assert_eq!(elsewhere.anchor(), None);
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
        trust.accept_keys(&jwks(&pair())).expect("held");
        assert!(
            trust.unknown_key("authority.tokens:forged"),
            "asked, not judged"
        );
        assert!(trust.take_keys_wanted());
        assert!(
            trust.unknown_key("authority.tokens:forged"),
            "the fetch is not in"
        );
        trust.accept_keys(&jwks(&pair())).expect("fetched");
        assert!(
            !trust.unknown_key("authority.tokens:forged"),
            "missing from the set fetched since its ask"
        );
        assert!(!trust.take_keys_wanted(), "asked once a minute at most");

        // A key the Authority Plane signs with since, asked a moment after: fetched at once.
        assert!(trust.unknown_key("authority.tokens:new"));
        // A fetch that started before the ask, and so did not take it, does not answer it.
        trust
            .accept_keys(&jwks(&pair()))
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
            .accept_keys(&jwks(&pair()))
            .expect("the fetch it asked for");
        assert!(!trust.unknown_key("authority.tokens:new"));
    }

    #[test]
    fn an_announced_issuer_and_an_unknown_key_are_taken_in_turn() {
        let trust = AuthorityTrust::in_memory(None, DEFAULT_AUDIENCE);
        assert!(trust.accept_keys(&jwks(&pair())).is_err(), "no issuer yet");
        trust.announce(ISSUER);
        trust.accept_keys(&jwks(&pair())).expect("held");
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
                .accept_keys(&json!({"keys": [{"kty": "RSA", "kid": "r", "x": "", "alg": "RS256", "use": "sig"}]}))
                .is_err()
        );
    }
}
