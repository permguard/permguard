// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tokens on the file backend: the status lists are the space's own, in one journal at its
//! root, and each token is filed under the tenant its `sub` names, in a journal of that tenant's
//! (`req1-iam-community.md` Files on the volume, Tenants on the volume).
//!
//! ```text
//! spaces/<plane_id>/data/lists/journal/                      list.open, list.draw, token.status, list.retire;
//!                                                            assertion.spend: one per JWT's jti spent;
//!                                                            certificate.seen: one per certificate given a token
//! spaces/<plane_id>/data/tenants/<tenant>/tokens/journal/    token.issue: one frame per token of the tenant
//! ```
//!
//! A transition is a closed CBOR map with integer labels (`contracts/cbor/authority.json`):
//!
//! | Label | Member         | Type          | In                                          |
//! | ----- | -------------- | ------------- | ------------------------------------------- |
//! | 1     | `kind`         | text          | every transition                            |
//! | 2     | `revision`     | uint          | every transition                            |
//! | 3     | `at`           | uint, seconds | every transition                            |
//! | 4     | `by`           | text          | every transition: who made it               |
//! | 5     | `operation_id` | bytes, 16     | optional: the security mutation that made it |
//! | 6     | `list_id`      | bytes, 16     | `list.open`, `list.draw`, `list.retire`, `token.issue` |
//! | 7     | `index`        | uint          | `list.draw`, `token.issue`: the entry of the list |
//! | 8     | `jti`          | bytes, 16     | `list.draw`, `token.issue`                  |
//! | 9     | `subject`      | text          | `token.issue`: its `sub`                    |
//! | 10    | `details`      | array of `{1 operations, 2 selector}` | `token.issue`: its elements |
//! | 11    | `expires_at`   | uint, seconds | `list.draw`, `token.issue`; `assertion.spend`, `certificate.seen`: when it is forgotten |
//! | 12    | `status`       | uint          | `token.status`: 0 valid, 1 invalid |
//! | 13    | `audience`     | text          | `token.issue`: its `aud`                    |
//! | 14    | `identity_source` | text, optional | `token.issue`: `<tenant>/<name>` of the Identity Source that proved it; `assertion.spend`, `certificate.seen`: of the one that admitted the JWT, or proved the certificate, whose bound it counts in |
//! | 15    | `anchor`       | text, optional | `token.issue`: the SHA-256 of the anchor its credential chained to, or the RFC 7638 thumbprint of the JWKS key that signed its JWT |
//! | 16    | `certificate`  | text, optional | `token.issue`: the `x5t#S256` of its certificate; `certificate.seen`: its own |
//! | 17    | `key`          | text, optional | `token.issue`, `certificate.seen`: the RFC 7638 thumbprint of its key |
//! | 18    | `serial`       | text, optional | `token.issue`: its certificate's serial number, hex; `certificate.seen`: its own |
//! | 19    | `source_subject` | `{1 form, 2 value}`, optional | `token.issue`: the subject its Identity Source vouched for, its form `spiffe`, `uri`, `dns` or `subject` |
//! | 20    | `assertion`    | text, optional | `assertion.spend`: the JWT's `jti`           |
//! | 21    | `issuer`       | text, optional | `assertion.spend`: the JWT's `iss`; `certificate.seen`: the SHA-256 of the public key of the CA that signed it, hex |
//! | 22    | `entries`      | array of `{1 list_id, 2 index, 3 jti}` | `token.status`: every entry it marks, each with the token that drew it |
//!
//! A list is what every Plane reads a token's status in, so it is kept whole at the space's root:
//! its entries drawn, each entry's status and its retirement, never under a tenant. An index is
//! the next of the counter of one of the open lists (`list.draw`), and never drawn again in that
//! list, whatever tenant's directory is removed later. A JWT's `jti` is spent (`assertion.spend`)
//! by its issuer at the root, the space's own, whichever tenant's source admitted it, so removing
//! a tenant forgets none. It counts in the bound of that source. It is spent before the token it
//! obtains is drawn: a crash between the two leaves the JWT spent and no token, and the caller
//! presents a new one. A certificate given a token is recorded (`certificate.seen`) at the root
//! too, once a source and ahead of its first token, so that a CRL read after its tokens ended still
//! finds its key: what stops between the two leaves it recorded and no token. Up to [`OPEN_LISTS`] lists are open, each until every entry is drawn; a
//! list retires once every entry is drawn and every token it holds has expired, and its tokens
//! are forgotten with it. `INVALID` is terminal. A token is drawn at
//! the root first, then filed under its tenant: a crash between the two leaves an entry drawn and
//! no token, which no token ever takes again.
//!
//! The state replayed is this backend's own: the lists first, then every tenant's tokens, each
//! token's status the one its entry holds. Every rule of [`TokenStore`] is judged and written
//! under the journals' lock, and a write that fails reads the state again from the journals, so
//! the memory never holds what the journals do not.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use permguard_authority_contract::published::RuleForm;
use permguard_authority_contract::status::BITS;
use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_core::identifier::{PermguardId, Tenant, Uuid};
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;
use permguard_host_core::storage::StorageError;
use permguard_host_core::storage::dir::Dir;
use permguard_host_core::storage::journal::{Journal, Options, Recovery};
use permguard_objects::cbor::Value;
use permguard_objects::status_list::{ENTRIES, StatusList};
use ring::rand::SecureRandom as _;

use super::{
    DELETED_TENANT_TOKENS_KEPT, IssuedToken, ListView, Listed, MAX_CERTIFICATES_PER_SOURCE,
    MAX_SPENT_PER_SOURCE, OPEN_LISTS, SeenCertificate, Spending, Spent, TokenDraft, TokenError,
    TokenStore, status,
};
use crate::cbor::{self, RecordError};
use crate::identity_sources::Subject;
use crate::tenants::{TenantJournals, merge};

/// The tokens' folder below `spaces/<plane_id>/data/tenants/<tenant>/`.
pub const DIRECTORY: &str = "tokens";
/// The lists' folder below `spaces/<plane_id>/data/`.
pub const LISTS: &str = "lists";
const JOURNAL: &str = "journal";
const FRAME_TRANSITION: u16 = 1;

/// The transition kinds.
pub mod kinds {
    pub const LIST_OPEN: &str = "list.open";
    /// An entry of a list drawn for a token: at the root, before the token is filed.
    pub const LIST_DRAW: &str = "list.draw";
    pub const LIST_RETIRE: &str = "list.retire";
    pub const TOKEN_ISSUE: &str = "token.issue";
    pub const TOKEN_STATUS: &str = "token.status";
    /// A JWT's `jti` spent, by its issuer: at the root, before the token it obtains.
    pub const ASSERTION_SPEND: &str = "assertion.spend";
    /// A certificate recorded with the first token given on it: at the root, before that token.
    pub const CERTIFICATE_SEEN: &str = "certificate.seen";
}

impl From<StorageError> for TokenError {
    fn from(error: StorageError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<RecordError> for TokenError {
    fn from(error: RecordError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// One journaled transition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenTransition {
    pub kind: String,
    pub revision: u64,
    pub at: u64,
    pub by: String,
    pub operation_id: Option<OperationId>,
    pub list_id: Option<[u8; 16]>,
    pub index: Option<u64>,
    pub jti: Option<[u8; 16]>,
    pub subject: Option<String>,
    pub details: Option<Vec<AuthorizationDetail>>,
    pub expires_at: Option<u64>,
    pub status: Option<u64>,
    pub audience: Option<String>,
    pub identity_source: Option<String>,
    pub anchor: Option<String>,
    pub certificate: Option<String>,
    pub key: Option<String>,
    pub serial: Option<String>,
    pub source_subject: Option<Subject>,
    pub assertion: Option<String>,
    pub issuer: Option<String>,
    /// The entries a change marks, each with its token's `jti`.
    pub entries: Option<Vec<Entry>>,
}

/// An entry of a list, and the token that drew it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub list_id: [u8; 16],
    pub index: u64,
    pub jti: [u8; 16],
}

/// How many entries one `token.status` marks: its frame is then far below the journal's bound, so
/// a change that ends many tokens is written in few frames, each flushed once.
const ENTRIES_A_TRANSITION: usize = 10_000;

fn scope_value(scope: &AuthorizationDetail) -> Value {
    cbor::map(vec![
        (1, Some(cbor::texts(scope.actions.iter()))),
        (2, Some(Value::Text(scope.selector.to_string()))),
    ])
}

fn entry_value(entry: &Entry) -> Result<Value, RecordError> {
    Ok(cbor::map(vec![
        (1, Some(Value::Bytes(entry.list_id.to_vec()))),
        (2, Some(cbor::uint(entry.index)?)),
        (3, Some(Value::Bytes(entry.jti.to_vec()))),
    ]))
}

fn entry_of(value: Value) -> Result<Entry, RecordError> {
    let mut read = cbor::Labelled::new(value, 3)?;
    let missing = |what: &str| RecordError::Malformed(format!("an entry names no {what}"));
    let entry = Entry {
        list_id: read.optional_id(1)?.ok_or_else(|| missing("list"))?,
        index: read.uint(2)?,
        jti: read.optional_id(3)?.ok_or_else(|| missing("token"))?,
    };
    read.finish()?;
    Ok(entry)
}

fn scope_of(value: Value) -> Result<AuthorizationDetail, RecordError> {
    let mut read = cbor::Labelled::new(value, 2)?;
    let operations = read.array(1, cbor::text_of)?.into_iter().collect();
    let selector = Selector::parse(&read.text(2)?)
        .map_err(|error| RecordError::Malformed(format!("a scope's selector: {error}")))?;
    read.finish()?;
    Ok(AuthorizationDetail {
        actions: operations,
        selector,
    })
}

fn subject_value(subject: &Subject) -> Value {
    cbor::map(vec![
        (1, Some(Value::Text(subject.form.as_str().to_owned()))),
        (2, Some(Value::Text(subject.value.clone()))),
    ])
}

fn subject_of(value: Value) -> Result<Subject, RecordError> {
    let mut read = cbor::Labelled::new(value, 2)?;
    let form = read.text(1)?;
    let form = RuleForm::named(&form)
        .ok_or_else(|| RecordError::Malformed(format!("a subject's form `{form}`")))?;
    let value = read.text(2)?;
    read.finish()?;
    Ok(Subject { form, value })
}

impl TokenTransition {
    /// A transition of `kind`, everything else to be filled.
    pub fn new(kind: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            ..Self::default()
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let id = |id: Option<[u8; 16]>| id.map(|id| Value::Bytes(id.to_vec()));
        cbor::encode(&cbor::map(vec![
            (1, Some(Value::Text(self.kind.clone()))),
            (2, Some(cbor::uint(self.revision)?)),
            (3, Some(cbor::uint(self.at)?)),
            (4, Some(Value::Text(self.by.clone()))),
            (5, id(self.operation_id.map(|op| *op.as_bytes()))),
            (6, id(self.list_id)),
            (7, self.index.map(cbor::uint).transpose()?),
            (8, id(self.jti)),
            (9, self.subject.clone().map(Value::Text)),
            (
                10,
                self.details
                    .as_ref()
                    .map(|details| Value::Array(details.iter().map(scope_value).collect())),
            ),
            (11, self.expires_at.map(cbor::uint).transpose()?),
            (12, self.status.map(cbor::uint).transpose()?),
            (13, self.audience.clone().map(Value::Text)),
            (14, self.identity_source.clone().map(Value::Text)),
            (15, self.anchor.clone().map(Value::Text)),
            (16, self.certificate.clone().map(Value::Text)),
            (17, self.key.clone().map(Value::Text)),
            (18, self.serial.clone().map(Value::Text)),
            (19, self.source_subject.as_ref().map(subject_value)),
            (20, self.assertion.clone().map(Value::Text)),
            (21, self.issuer.clone().map(Value::Text)),
            (
                22,
                self.entries
                    .as_ref()
                    .map(|entries| entries.iter().map(entry_value).collect::<Result<_, _>>())
                    .transpose()?
                    .map(Value::Array),
            ),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut read = cbor::decode(bytes, 22)?;
        let transition = Self {
            kind: read.text(1)?,
            revision: read.uint(2)?,
            at: read.uint(3)?,
            by: read.text(4)?,
            operation_id: read.optional_operation_id(5)?,
            list_id: read.optional_id(6)?,
            index: read.optional_uint(7)?,
            jti: read.optional_id(8)?,
            subject: read.optional_text(9)?,
            details: read
                .optional_array(10, scope_of)?
                .filter(|details| !details.is_empty()),
            expires_at: read.optional_uint(11)?,
            status: read.optional_uint(12)?,
            audience: read.optional_text(13)?,
            identity_source: read.optional_text(14)?,
            anchor: read.optional_text(15)?,
            certificate: read.optional_text(16)?,
            key: read.optional_text(17)?,
            serial: read.optional_text(18)?,
            source_subject: read.optional(19, subject_of)?,
            assertion: read.optional_text(20)?,
            issuer: read.optional_text(21)?,
            entries: read
                .optional_array(22, entry_of)?
                .filter(|entries| !entries.is_empty()),
        };
        read.finish()?;
        Ok(transition)
    }
}

#[derive(Clone)]
struct ListState {
    list: StatusList,
    /// The entries drawn: the counter the next entry is drawn from.
    count: usize,
    /// The latest expiry of a token drawn from it.
    latest_expiry: u64,
    /// The revision of its last change: what a signed list token is fresh against.
    changed_at: u64,
}

impl ListState {
    fn new() -> Result<Self, TokenError> {
        Ok(Self {
            list: StatusList::new(BITS, ENTRIES)
                .map_err(|error| TokenError::Invalid(error.to_string()))?,
            count: 0,
            latest_expiry: 0,
            changed_at: 0,
        })
    }

    /// Whether new tokens draw from it: an entry is left.
    fn is_open(&self) -> bool {
        self.count < ENTRIES
    }
}

#[derive(Clone, Default)]
struct State {
    revision: u64,
    lists: BTreeMap<[u8; 16], ListState>,
    /// Every tenant's tokens, by `jti`: a `jti` names no tenant.
    tokens: BTreeMap<[u8; 16], IssuedToken>,
    /// The revision each operation produced and what it named.
    operations: BTreeMap<OperationId, (u64, String)>,
    /// The JWTs' `jti`s spent.
    spent: SpentJtis,
    /// The certificates given a token.
    certificates: SeenCertificates,
}

/// The certificates given a token, by the source that proved each and by their `x5t#S256`.
#[derive(Clone, Default)]
struct SeenCertificates(BTreeMap<String, BTreeMap<String, SeenCertificate>>);

impl SeenCertificates {
    /// Whether `seen` is to be recorded at `now`: not when its source holds it; refused when the
    /// source holds [`MAX_CERTIFICATES_PER_SOURCE`] others that have not ended.
    fn is_new(&mut self, seen: &SeenCertificate, now: u64) -> Result<bool, TokenError> {
        let Some(held) = self.0.get_mut(&seen.source) else {
            return Ok(true);
        };
        if held.contains_key(&seen.certificate) {
            return Ok(false);
        }
        if held.len() >= MAX_CERTIFICATES_PER_SOURCE {
            held.retain(|_, certificate| certificate.until > now);
        }
        if held.len() >= MAX_CERTIFICATES_PER_SOURCE {
            return Err(TokenError::CertificatesSaturated);
        }
        Ok(true)
    }

    /// Forgets every certificate that has ended at `now`.
    fn expire(&mut self, now: u64) {
        self.0.retain(|_, held| {
            held.retain(|_, certificate| certificate.until > now);
            !held.is_empty()
        });
    }

    fn all(&self) -> impl Iterator<Item = &SeenCertificate> {
        self.0.values().flat_map(BTreeMap::values)
    }

    fn insert(&mut self, seen: SeenCertificate) {
        self.0
            .entry(seen.source.clone())
            .or_default()
            .insert(seen.certificate.clone(), seen);
    }
}

/// The JWTs' `jti`s spent: each by its issuer and `jti`, with when it is forgotten and the source
/// that admitted it; and by that source, in the order they end, what its bound counts.
#[derive(Clone, Default)]
struct SpentJtis {
    /// By `(issuer, jti)`: its end and its source.
    until: BTreeMap<(String, String), (u64, String)>,
    /// By source: each `(end, issuer, jti)` it admitted.
    by_source: BTreeMap<String, BTreeSet<(u64, String, String)>>,
}

impl SpentJtis {
    /// Forgets every `jti` whose end passed `kept` seconds before `now`.
    fn expire(&mut self, now: u64, kept: u64) {
        for ends in self.by_source.values_mut() {
            while let Some(first) = ends.first().cloned()
                && first.0.saturating_add(kept) <= now
            {
                ends.remove(&first);
                let (_, issuer, jti) = first;
                self.until.remove(&(issuer, jti));
            }
        }
        self.by_source.retain(|_, ends| !ends.is_empty());
    }

    /// How many `source` admitted that are unexpired at `now`.
    fn unexpired(&self, source: &str, now: u64) -> usize {
        self.by_source.get(source).map_or(0, |ends| {
            ends.len()
                - ends
                    .range(..(now.saturating_add(1), String::new(), String::new()))
                    .count()
        })
    }

    /// Whether `jti` of `issuer` may be spent through `source` at `now`.
    fn spending(&self, source: &str, issuer: &str, jti: &str, now: u64) -> Spending {
        let key = (issuer.to_owned(), jti.to_owned());
        if self.until.get(&key).is_some_and(|(until, _)| *until > now) {
            Spending::Spent
        } else if self.unexpired(source, now) >= MAX_SPENT_PER_SOURCE {
            Spending::Full
        } else {
            Spending::Unspent
        }
    }

    fn insert(&mut self, spent: &Spent) {
        let key = (spent.issuer.clone(), spent.jti.clone());
        if let Some((until, source)) = self.until.insert(key, (spent.until, spent.source.clone()))
            && let Some(ends) = self.by_source.get_mut(&source)
        {
            ends.remove(&(until, spent.issuer.clone(), spent.jti.clone()));
        }
        self.by_source
            .entry(spent.source.clone())
            .or_default()
            .insert((spent.until, spent.issuer.clone(), spent.jti.clone()));
    }
}

/// Where the tokens and their lists are journaled.
struct Journals {
    /// The lists, at the space's root.
    lists: Journal,
    /// The tokens, a journal for each tenant.
    tokens: TenantJournals,
}

/// The tokens of one Authority Plane, on its volume.
pub struct FileTokens {
    journals: Mutex<Journals>,
    state: RwLock<State>,
}

impl std::fmt::Debug for FileTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileTokens")
            .field("revision", &self.read().revision)
            .finish_non_exhaustive()
    }
}

pub(super) fn random<const N: usize>() -> Result<[u8; N], TokenError> {
    let mut bytes = [0u8; N];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| TokenError::Random)?;
    Ok(bytes)
}

impl FileTokens {
    /// Opens the registry under `dir`, the plane's directory, replaying the lists' journal and
    /// every tenant's. A transition the replay cannot apply is corruption, never skipped.
    pub fn open(dir: &Dir, options: Options) -> Result<(Arc<Self>, Recovery), TokenError> {
        let (lists, mut recovery) =
            Journal::open(dir.subdir(LISTS, true)?.subdir(JOURNAL, true)?, options)?;
        let (tokens, repaired) = TenantJournals::open(dir, DIRECTORY, options)?;
        merge(&mut recovery, repaired);
        let journals = Journals { lists, tokens };
        let state = rebuilt(&journals)?;
        Ok((
            Arc::new(Self {
                journals: Mutex::new(journals),
                state: RwLock::new(state),
            }),
            recovery,
        ))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes `transitions` in order, each applied to the state, which refuses what the replay
    /// would, then journaled: a `token.issue` in the journal of the tenant it names, every other
    /// at the root. On any failure the state is read again from the journals, so the memory never
    /// holds what the journals do not.
    fn write(
        &self,
        journals: &mut Journals,
        state: &mut State,
        transitions: Vec<TokenTransition>,
    ) -> Result<(), TokenError> {
        let written = (|| {
            for mut transition in transitions {
                transition.revision = state.revision + 1;
                let bytes = transition.encode()?;
                if transition.kind == kinds::TOKEN_ISSUE {
                    let tenant = filed_under(&transition)?;
                    issue_of(state, &BTreeSet::new(), &transition)?;
                    journals.tokens.append(tenant, FRAME_TRANSITION, &bytes)?;
                } else {
                    on_lists(state, &mut BTreeSet::new(), &transition)?;
                    journals.lists.append(FRAME_TRANSITION, &bytes)?;
                }
                state.revision = transition.revision;
            }
            Ok(())
        })();
        if written.is_err() {
            *state = rebuilt(journals)?;
        }
        written
    }
}

impl FileTokens {
    /// Everything held, as the journals leave it: what an import carries to another backend
    /// (iteration 03, WP-27.6).
    pub fn export(&self) -> super::Exported {
        let state = self.read();
        super::Exported {
            revision: state.revision,
            lists: state
                .lists
                .iter()
                .map(|(list_id, list)| super::ExportedList {
                    list_id: *list_id,
                    open: list.is_open(),
                    drawn: list.count,
                    latest_expiry: list.latest_expiry,
                    changed_at: list.changed_at,
                })
                .collect(),
            tokens: state.tokens.values().cloned().collect(),
            operations: state
                .operations
                .iter()
                .map(|(id, (revision, named))| (*id, *revision, named.clone()))
                .collect(),
            spent: state
                .spent
                .until
                .iter()
                .map(|((issuer, jti), (until, source))| Spent {
                    source: source.clone(),
                    issuer: issuer.clone(),
                    jti: jti.clone(),
                    until: *until,
                })
                .collect(),
            certificates: state.certificates.all().cloned().collect(),
        }
    }
}

impl TokenStore for FileTokens {
    fn revision(&self) -> Result<u64, TokenError> {
        Ok(self.read().revision)
    }

    fn issue(&self, draft: TokenDraft, now: u64) -> Result<IssuedToken, TokenError> {
        if draft.expires_at <= now {
            return Err(TokenError::Invalid(
                "a token expires after it is issued".to_owned(),
            ));
        }
        if draft.details.is_empty() {
            return Err(TokenError::Invalid("a token carries an element".to_owned()));
        }
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let mut transitions = Vec::new();
        let by = draft.subject.to_string();
        if let Some(seen) = draft.seen
            && state.certificates.is_new(&seen, now)?
        {
            let mut recorded = TokenTransition::new(kinds::CERTIFICATE_SEEN);
            recorded.at = now;
            recorded.by.clone_from(&by);
            recorded.identity_source = Some(seen.source);
            recorded.certificate = Some(seen.certificate);
            recorded.issuer = Some(seen.issuer_key);
            recorded.serial = Some(seen.serial);
            recorded.key = seen.key;
            recorded.expires_at = Some(seen.until);
            transitions.push(recorded);
        }
        if let Some(spent) = &draft.spent {
            match state
                .spent
                .spending(&spent.source, &spent.issuer, &spent.jti, now)
            {
                Spending::Unspent => {}
                Spending::Spent => return Err(TokenError::Replayed),
                Spending::Full => return Err(TokenError::Saturated),
            }
            let mut spend = TokenTransition::new(kinds::ASSERTION_SPEND);
            spend.at = now;
            spend.by.clone_from(&by);
            spend.identity_source = Some(spent.source.clone());
            spend.issuer = Some(spent.issuer.clone());
            spend.assertion = Some(spent.jti.clone());
            spend.expires_at = Some(spent.until);
            transitions.push(spend);
        }
        let open: Vec<[u8; 16]> = state
            .lists
            .iter()
            .filter(|(_, list)| list.is_open())
            .map(|(id, _)| *id)
            .collect();
        let (list_id, index) = if open.len() < OPEN_LISTS {
            let list_id = *Uuid::v7(now.saturating_mul(1000), random()?).as_bytes();
            let mut opened = TokenTransition::new(kinds::LIST_OPEN);
            opened.at = now;
            opened.by.clone_from(&by);
            opened.list_id = Some(list_id);
            transitions.push(opened);
            (list_id, 0)
        } else {
            let list_id = open[u32::from_le_bytes(random()?) as usize % open.len()];
            let count = state.lists.get(&list_id).map_or(0, |list| list.count);
            (list_id, count)
        };
        let jti = *Uuid::v7(now.saturating_mul(1000), random()?).as_bytes();
        let mut drawn = TokenTransition::new(kinds::LIST_DRAW);
        drawn.at = now;
        drawn.by.clone_from(&by);
        drawn.list_id = Some(list_id);
        drawn.index = Some(index as u64);
        drawn.jti = Some(jti);
        drawn.expires_at = Some(draft.expires_at);
        transitions.push(drawn);
        let mut issued = TokenTransition::new(kinds::TOKEN_ISSUE);
        issued.at = now;
        issued.by = by;
        issued.list_id = Some(list_id);
        issued.index = Some(index as u64);
        issued.jti = Some(jti);
        issued.subject = Some(draft.subject.to_string());
        issued.audience = Some(draft.audience.to_string());
        issued.details = Some(draft.details);
        issued.identity_source = draft.identity_source;
        issued.anchor = draft.anchor;
        issued.certificate = draft.certificate;
        issued.key = draft.key;
        issued.serial = draft.serial;
        issued.source_subject = draft.source_subject;
        issued.expires_at = Some(draft.expires_at);
        transitions.push(issued);
        self.write(&mut journals, &mut state, transitions)?;
        state
            .tokens
            .get(&jti)
            .cloned()
            .ok_or_else(|| TokenError::NotFound("the token just issued".to_owned()))
    }

    fn spending(
        &self,
        source: &str,
        issuer: &str,
        jti: &str,
        now: u64,
    ) -> Result<Spending, TokenError> {
        Ok(self.read().spent.spending(source, issuer, jti, now))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn seed(&self, certificates: Vec<SeenCertificate>) {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        for seen in certificates {
            state.certificates.insert(seen);
        }
    }

    fn certificates(&self, listed: &Listed, now: u64) -> Result<Vec<SeenCertificate>, TokenError> {
        Ok(self
            .read()
            .certificates
            .all()
            .filter(|seen| {
                seen.until > now
                    && listed
                        .get(&seen.issuer_key)
                        .is_some_and(|serials| serials.contains(&seen.serial))
            })
            .cloned()
            .collect())
    }

    fn certificates_recorded(&self, now: u64) -> Result<BTreeMap<String, u64>, TokenError> {
        Ok(self
            .read()
            .certificates
            .0
            .iter()
            .map(|(source, held)| {
                let lasting = held.values().filter(|seen| seen.until > now).count();
                (source.clone(), lasting as u64)
            })
            .filter(|(_, lasting)| *lasting > 0)
            .collect())
    }

    fn invalidate(
        &self,
        applying: Option<&Applying<'_>>,
        matches: &dyn Fn(&IssuedToken) -> bool,
        by: &str,
        now: u64,
    ) -> Result<usize, TokenError> {
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let entries: Vec<Entry> = state
            .tokens
            .values()
            .filter(|token| {
                // A Plane accepts a token a clock skew past its `exp`: until then it can be
                // revoked, and its list kept.
                token.expires_at.saturating_add(CLOCK_SKEW) > now
                    && token.status != status::INVALID
                    && matches(token)
            })
            .map(|token| Entry {
                list_id: token.list_id,
                index: token.index,
                jti: token.jti,
            })
            .collect();
        let transitions: Vec<TokenTransition> = entries
            .chunks(ENTRIES_A_TRANSITION)
            .enumerate()
            .map(|(position, entries)| {
                let mut transition = TokenTransition::new(kinds::TOKEN_STATUS);
                transition.at = now;
                transition.by = by.to_owned();
                transition.entries = Some(entries.to_vec());
                transition.status = Some(u64::from(status::INVALID));
                // One operation names its first transition: what recovery observes.
                if position == 0 {
                    transition.operation_id = applying.map(Applying::operation_id);
                }
                transition
            })
            .collect();
        if !transitions.is_empty() {
            self.write(&mut journals, &mut state, transitions)?;
        }
        Ok(entries.len())
    }

    fn retire_every_list(&self, by: &str, now: u64) -> Result<usize, TokenError> {
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let transitions: Vec<TokenTransition> = state
            .lists
            .keys()
            .map(|id| {
                let mut transition = TokenTransition::new(kinds::LIST_RETIRE);
                transition.at = now;
                transition.by = by.to_owned();
                transition.list_id = Some(*id);
                transition
            })
            .collect();
        let retired = transitions.len();
        if retired > 0 {
            self.write(&mut journals, &mut state, transitions)?;
        }
        Ok(retired)
    }

    fn retire_expired(&self, by: &str, now: u64, spent_kept: u64) -> Result<usize, TokenError> {
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.certificates.expire(now);
        state.spent.expire(now, spent_kept);
        let transitions: Vec<TokenTransition> = state
            .lists
            .iter()
            .filter(|(_, list)| {
                !list.is_open() && list.latest_expiry.saturating_add(CLOCK_SKEW) < now
            })
            .map(|(id, _)| {
                let mut transition = TokenTransition::new(kinds::LIST_RETIRE);
                transition.at = now;
                transition.by = by.to_owned();
                transition.list_id = Some(*id);
                transition
            })
            .collect();
        let retired = transitions.len();
        if retired > 0 {
            self.write(&mut journals, &mut state, transitions)?;
        }
        Ok(retired)
    }

    fn remove_tenant(&self, tenant: Tenant, now: u64) -> Result<usize, TokenError> {
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let theirs: Vec<&IssuedToken> = state
            .tokens
            .values()
            .filter(|token| token.subject.tenant() == tenant)
            .collect();
        if theirs.iter().any(|token| super::usable(token, now)) {
            return Err(TokenError::Invalid(format!(
                "a token of the tenant `{tenant}` is still live: revoke it first"
            )));
        }
        if theirs
            .iter()
            .any(|token| token.expires_at.saturating_add(DELETED_TENANT_TOKENS_KEPT) > now)
        {
            return Ok(0);
        }
        let theirs: Vec<[u8; 16]> = theirs.iter().map(|token| token.jti).collect();
        for jti in &theirs {
            state.tokens.remove(jti);
        }
        journals.tokens.remove(tenant)?;
        Ok(theirs.len())
    }

    fn token(&self, jti: &[u8; 16]) -> Result<Option<IssuedToken>, TokenError> {
        Ok(self.read().tokens.get(jti).cloned())
    }

    fn live_tokens(&self, now: u64) -> Result<Vec<IssuedToken>, TokenError> {
        let mut tokens: Vec<IssuedToken> = self
            .read()
            .tokens
            .values()
            .filter(|token| token.expires_at > now)
            .cloned()
            .collect();
        tokens.sort_by_key(|token| std::cmp::Reverse(token.jti));
        Ok(tokens)
    }

    fn list(&self, list_id: &[u8; 16]) -> Result<Option<ListView>, TokenError> {
        Ok(self.read().lists.get(list_id).map(|list| ListView {
            list_id: *list_id,
            list: list.list.clone(),
            changed_at: list.changed_at,
        }))
    }

    fn list_ids(&self) -> Result<Vec<[u8; 16]>, TokenError> {
        Ok(self.read().lists.keys().copied().collect())
    }

    fn changed_at(&self, list_id: &[u8; 16]) -> Result<Option<u64>, TokenError> {
        Ok(self.read().lists.get(list_id).map(|list| list.changed_at))
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, TokenError> {
        Ok(self.read().operations.get(operation_id).cloned())
    }
}

/// The tenant a `token.issue` is filed under: the one its `sub` names.
fn filed_under(transition: &TokenTransition) -> Result<Tenant, TokenError> {
    let subject = transition
        .subject
        .as_deref()
        .ok_or_else(|| TokenError::Invalid("an issued token names no subject".to_owned()))?;
    PermguardId::parse(subject)
        .map(|subject| subject.tenant())
        .map_err(|why| TokenError::Invalid(format!("an issued token's subject: {why}")))
}

/// The state the journals hold: the lists replayed from their first frame, then every tenant's
/// tokens, each token's status the one its entry holds.
fn rebuilt(journals: &Journals) -> Result<State, TokenError> {
    let mut state = State::default();
    let mut retired = BTreeSet::new();
    let mut last = 0;
    for frame in journals.lists.frames()? {
        let transition = transition_of(frame.kind, &frame.payload, "the lists' journal")?;
        if transition.kind == kinds::TOKEN_ISSUE {
            return Err(TokenError::Invalid(
                "the lists' journal holds a token: a token is filed under its tenant".to_owned(),
            ));
        }
        last = follows(last, transition.revision, "the lists' journal")?;
        on_lists(&mut state, &mut retired, &transition)?;
    }
    let mut revision = last;
    let mut tenant_last: BTreeMap<Tenant, u64> = BTreeMap::new();
    for (tenant, frame) in journals.tokens.frames()? {
        let transition = transition_of(frame.kind, &frame.payload, "a tenant's tokens")?;
        let held = tenant_last.entry(tenant).or_default();
        *held = follows(*held, transition.revision, "a tenant's tokens")?;
        revision = revision.max(transition.revision);
        let filed = match transition.kind.as_str() {
            kinds::TOKEN_ISSUE => {
                issue_of(&mut state, &retired, &transition)?;
                filed_under(&transition)?
            }
            other => {
                return Err(TokenError::Invalid(format!(
                    "the tokens journal of `{tenant}` holds a `{other}`, which is not a token's"
                )));
            }
        };
        if filed != tenant {
            return Err(TokenError::Invalid(format!(
                "the tokens journal of `{tenant}` holds a `{}` that is not one of its own",
                transition.kind
            )));
        }
    }
    state.revision = revision;
    Ok(state)
}

fn transition_of(kind: u16, payload: &[u8], journal: &str) -> Result<TokenTransition, TokenError> {
    if kind != FRAME_TRANSITION {
        return Err(TokenError::Invalid(format!(
            "{journal} holds a frame of kind {kind}"
        )));
    }
    Ok(TokenTransition::decode(payload)?)
}

/// The revision `at` after `last` in one journal: every journal's revisions rise.
fn follows(last: u64, at: u64, journal: &str) -> Result<u64, TokenError> {
    if at <= last {
        return Err(TokenError::Invalid(format!(
            "{journal} at revision {at} follows revision {last}"
        )));
    }
    Ok(at)
}

/// Applies one transition of the lists' journal to `state`: at start, and before every write. A
/// transition naming what is not there is refused; a list retired is added to `retired`.
fn on_lists(
    state: &mut State,
    retired: &mut BTreeSet<[u8; 16]>,
    transition: &TokenTransition,
) -> Result<(), TokenError> {
    let at = transition.revision;
    let corrupt = |detail: String| {
        TokenError::Invalid(format!("the lists' journal at revision {at}: {detail}"))
    };
    if transition.kind == kinds::ASSERTION_SPEND {
        return spend_of(state, transition);
    }
    if transition.kind == kinds::CERTIFICATE_SEEN {
        return seen_of(state, transition);
    }
    if transition.kind == kinds::TOKEN_STATUS {
        return status_of(state, transition);
    }
    let list_id = transition
        .list_id
        .ok_or_else(|| corrupt(format!("a `{}` names no list", transition.kind)))?;
    let named = match transition.kind.as_str() {
        kinds::LIST_OPEN => {
            if state.lists.contains_key(&list_id) || retired.contains(&list_id) {
                return Err(corrupt(format!(
                    "the list {} exists",
                    Uuid::from_bytes(list_id)
                )));
            }
            let mut list = ListState::new()?;
            list.changed_at = at;
            state.lists.insert(list_id, list);
            Uuid::from_bytes(list_id).to_string()
        }
        kinds::LIST_RETIRE => {
            if state.lists.remove(&list_id).is_none() {
                return Err(corrupt(format!(
                    "the list {} does not exist",
                    Uuid::from_bytes(list_id)
                )));
            }
            retired.insert(list_id);
            state.tokens.retain(|_, token| token.list_id != list_id);
            Uuid::from_bytes(list_id).to_string()
        }
        kinds::LIST_DRAW => {
            let index = transition
                .index
                .ok_or_else(|| corrupt("a draw names no index".to_owned()))?;
            let expires_at = transition
                .expires_at
                .ok_or_else(|| corrupt("a draw names no expiry".to_owned()))?;
            let list = state.lists.get_mut(&list_id).ok_or_else(|| {
                corrupt(format!(
                    "the list {} is not held",
                    Uuid::from_bytes(list_id)
                ))
            })?;
            if usize::try_from(index).ok() != Some(list.count) || list.count >= ENTRIES {
                return Err(corrupt(format!(
                    "index {index} is not the next of the list's counter, {}",
                    list.count
                )));
            }
            list.count += 1;
            list.latest_expiry = list.latest_expiry.max(expires_at);
            Uuid::from_bytes(list_id).to_string()
        }
        other => return Err(corrupt(format!("`{other}` is not a list transition"))),
    };
    if let Some(operation_id) = transition.operation_id {
        state.operations.insert(operation_id, (at, named));
    }
    Ok(())
}

/// Marks the entries one `token.status` names: each drawn, and not `INVALID` already, which is
/// terminal. An operation names the first of them.
fn status_of(state: &mut State, transition: &TokenTransition) -> Result<(), TokenError> {
    let at = transition.revision;
    let corrupt = |detail: String| {
        TokenError::Invalid(format!("the lists' journal at revision {at}: {detail}"))
    };
    let value = transition
        .status
        .and_then(|value| u8::try_from(value).ok())
        .filter(|value| matches!(*value, status::VALID | status::INVALID))
        .ok_or_else(|| corrupt("a status names no value".to_owned()))?;
    let entries = transition
        .entries
        .as_deref()
        .ok_or_else(|| corrupt("a status names no entry".to_owned()))?;
    for entry in entries {
        let list = state.lists.get_mut(&entry.list_id).ok_or_else(|| {
            corrupt(format!(
                "the list {} is not held",
                Uuid::from_bytes(entry.list_id)
            ))
        })?;
        let index = usize::try_from(entry.index)
            .ok()
            .filter(|index| *index < list.count)
            .ok_or_else(|| corrupt(format!("the entry {} was never drawn", entry.index)))?;
        if list
            .list
            .get(index)
            .map_err(|error| corrupt(error.to_string()))?
            == status::INVALID
        {
            return Err(corrupt(format!(
                "the token {} is invalid, which is terminal",
                Uuid::from_bytes(entry.jti)
            )));
        }
        list.list
            .set(index, value)
            .map_err(|error| corrupt(error.to_string()))?;
        list.changed_at = at;
        if let Some(token) = state.tokens.get_mut(&entry.jti) {
            token.status = value;
        }
    }
    if let (Some(operation_id), Some(first)) = (transition.operation_id, entries.first()) {
        state
            .operations
            .insert(operation_id, (at, Uuid::from_bytes(first.jti).to_string()));
    }
    Ok(())
}

/// Keeps the `jti` one `assertion.spend` names, by its issuer, counted in its source's bound.
fn spend_of(state: &mut State, transition: &TokenTransition) -> Result<(), TokenError> {
    let corrupt = |detail: &str| {
        TokenError::Invalid(format!(
            "the lists' journal at revision {}: a spent jti {detail}",
            transition.revision
        ))
    };
    let source = transition
        .identity_source
        .clone()
        .ok_or_else(|| corrupt("names no Identity Source"))?;
    let issuer = transition
        .issuer
        .clone()
        .ok_or_else(|| corrupt("names no issuer"))?;
    let jti = transition
        .assertion
        .clone()
        .ok_or_else(|| corrupt("names no jti"))?;
    let until = transition
        .expires_at
        .ok_or_else(|| corrupt("names no end"))?;
    state.spent.insert(&Spent {
        source,
        issuer,
        jti,
        until,
    });
    Ok(())
}

/// Keeps the certificate one `certificate.seen` names, counted in its source's bound.
fn seen_of(state: &mut State, transition: &TokenTransition) -> Result<(), TokenError> {
    let named = |member: &Option<String>, what: &str| {
        member.clone().ok_or_else(|| missing(transition, what))
    };
    fn missing(transition: &TokenTransition, what: &str) -> TokenError {
        TokenError::Invalid(format!(
            "the lists' journal at revision {}: a certificate recorded names no {what}",
            transition.revision
        ))
    }
    state.certificates.insert(SeenCertificate {
        source: named(&transition.identity_source, "Identity Source")?,
        certificate: named(&transition.certificate, "thumbprint")?,
        issuer_key: named(&transition.issuer, "issuer")?,
        serial: named(&transition.serial, "serial")?,
        key: transition.key.clone(),
        until: transition
            .expires_at
            .ok_or_else(|| missing(transition, "end"))?,
    });
    Ok(())
}

/// Files the token one `token.issue` names: its entry drawn before it, its status the entry's. A
/// token of a list `retired` is forgotten with it; one naming a list never opened, or an entry
/// never drawn, is refused.
fn issue_of(
    state: &mut State,
    retired: &BTreeSet<[u8; 16]>,
    transition: &TokenTransition,
) -> Result<(), TokenError> {
    let at = transition.revision;
    let corrupt =
        |detail: String| TokenError::Invalid(format!("the tokens at revision {at}: {detail}"));
    let missing = |what: &str| corrupt(format!("an issued token names no {what}"));
    let identifier = |text: Option<&str>, what: &str| {
        let text = text.ok_or_else(|| missing(what))?;
        PermguardId::parse(text).map_err(|why| corrupt(format!("an issued token's {what}: {why}")))
    };
    let list_id = transition.list_id.ok_or_else(|| missing("list"))?;
    let jti = transition.jti.ok_or_else(|| missing("jti"))?;
    let index = transition.index.ok_or_else(|| missing("index"))?;
    let expires_at = transition.expires_at.ok_or_else(|| missing("expiry"))?;
    let Some(list) = state.lists.get(&list_id) else {
        if retired.contains(&list_id) {
            return Ok(());
        }
        return Err(corrupt(format!(
            "the list {} is not held",
            Uuid::from_bytes(list_id)
        )));
    };
    let position = usize::try_from(index)
        .ok()
        .filter(|index| *index < list.count)
        .ok_or_else(|| corrupt(format!("index {index} was never drawn")))?;
    if state.tokens.contains_key(&jti) {
        return Err(corrupt(format!(
            "the token {} exists",
            Uuid::from_bytes(jti)
        )));
    }
    let entry = list
        .list
        .get(position)
        .map_err(|error| corrupt(error.to_string()))?;
    let draft = TokenDraft {
        subject: identifier(transition.subject.as_deref(), "subject")?,
        audience: identifier(transition.audience.as_deref(), "audience")?,
        details: transition
            .details
            .clone()
            .ok_or_else(|| missing("element"))?,
        identity_source: transition.identity_source.clone(),
        anchor: transition.anchor.clone(),
        certificate: transition.certificate.clone(),
        key: transition.key.clone(),
        serial: transition.serial.clone(),
        source_subject: transition.source_subject.clone(),
        expires_at,
        spent: None,
        seen: None,
    };
    let mut token = IssuedToken::of(draft, jti, list_id, index, transition.at);
    token.status = entry;
    state.tokens.insert(jti, token);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn scratch(tag: &str) -> Dir {
        let root =
            std::env::temp_dir().join(format!("pg-authority-tokens-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        Dir::open(&root).expect("a directory")
    }

    fn draft(subject: &str) -> TokenDraft {
        TokenDraft {
            subject: crate::tokens::test_id(subject),
            audience: crate::tokens::test_id(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
            ),
            details: vec![AuthorizationDetail {
                actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                selector: Selector::parse("plane/data/*").expect("a selector"),
            }],
            expires_at: NOW + 3_600,
            ..TokenDraft::default()
        }
    }

    /// SEC-064 on a volume: a JWT's `jti` spent is spent again after a restart, filed by its
    /// issuer at the space's root, so removing a tenant forgets none; a source holding as many
    /// unexpired `jti`s as it may is refused `Saturated` with nothing written, while another
    /// source of the same issuer spends (WP-20 security review 2); once its entries expire it
    /// spends again.
    #[test]
    fn sec_064_a_spent_jti_survives_a_restart_and_a_full_source_is_refused() {
        let dir = scratch("spent");
        let asserted = |source: &str, issuer: &str, jti: &str, until: u64| TokenDraft {
            spent: Some(Spent {
                source: source.to_owned(),
                issuer: issuer.to_owned(),
                jti: jti.to_owned(),
                until,
            }),
            ..draft("lucia")
        };
        let tenant_idp = "https://idp.application.example";
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("opened");
        store
            .issue(
                asserted(
                    "1048293746102938/application-idp",
                    tenant_idp,
                    "j-1",
                    NOW + 360,
                ),
                NOW,
            )
            .expect("spent");
        drop(store);
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("reopened");
        assert_eq!(
            store
                .spending("1048293746102938/application-idp", tenant_idp, "j-1", NOW)
                .expect("read"),
            Spending::Spent
        );
        assert_eq!(
            store
                .remove_tenant(crate::test_account(), NOW + 7_200)
                .expect("removed"),
            0
        );
        assert_eq!(
            store
                .spending("1048293746102938/application-idp", tenant_idp, "j-1", NOW)
                .expect("read"),
            Spending::Spent,
            "the space's own: removing a tenant forgets none"
        );
        // A tenant's source of `corp`'s issuer at its bound.
        let corp = "https://idp.acme.com";
        let (copied, ours) = ("1048293746102938/copied-idp", "platform/corp-idp");
        {
            let mut state = store.state.write().unwrap_or_else(PoisonError::into_inner);
            for at in 0..MAX_SPENT_PER_SOURCE {
                state.spent.insert(&Spent {
                    source: copied.to_owned(),
                    issuer: corp.to_owned(),
                    jti: format!("seeded-{at}"),
                    until: NOW + 600,
                });
            }
        }
        assert_eq!(
            store.spending(copied, corp, "j-2", NOW).expect("read"),
            Spending::Full
        );
        let revision = store.revision().expect("read");
        assert!(matches!(
            store.issue(asserted(copied, corp, "j-2", NOW + 360), NOW),
            Err(TokenError::Saturated)
        ));
        assert_eq!(store.revision().expect("read"), revision, "nothing written");
        assert_eq!(
            store.spending(ours, corp, "j-2", NOW).expect("read"),
            Spending::Unspent
        );
        store
            .issue(asserted(ours, corp, "j-2", NOW + 360), NOW)
            .expect("another source of the same issuer is served");
        store
            .issue(asserted(copied, corp, "j-3", NOW + 1_200), NOW + 600)
            .expect("once its entries expire");
        drop(store);
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("reopened");
        for (source, jti) in [(ours, "j-2"), (copied, "j-3")] {
            assert_eq!(
                store.spending(source, corp, jti, NOW).expect("read"),
                Spending::Spent,
                "read back from the journal with its source"
            );
        }
        let _ = std::fs::remove_dir_all(dir.path());
    }

    /// WP-18 (Restore and clone: a `dr` of the Authority Plane opens new status lists, and no list
    /// entry is drawn twice): every list is retired, the open ones too, with the tokens they hold;
    /// the next token opens a new list at its first entry, which a reopen keeps; a run again
    /// retires nothing.
    #[test]
    fn a_dr_retires_every_list_so_no_entry_is_drawn_twice() {
        let dir = scratch("dr");
        let (registry, _) = FileTokens::open(&dir, Options::default()).expect("opens");
        let before = registry.issue(draft("billing"), NOW).expect("issued");
        registry.issue(draft("payroll"), NOW).expect("issued");
        let open = registry.list_ids().expect("read").len();
        assert!(open >= 1, "open lists");
        assert_eq!(
            registry.retire_every_list("restore", NOW).expect("retired"),
            open
        );
        assert!(registry.list_ids().expect("read").is_empty());
        assert_eq!(registry.token(&before.jti).expect("read"), None);
        assert_eq!(
            registry.retire_every_list("restore", NOW).expect("again"),
            0
        );

        let after = registry.issue(draft("billing"), NOW).expect("issued");
        assert_ne!(after.list_id, before.list_id, "a new list");
        assert_eq!(after.index, 0);
        drop(registry);
        let (reopened, _) = FileTokens::open(&dir, Options::default()).expect("reopens");
        assert_eq!(reopened.list_ids().expect("read"), vec![after.list_id]);
        assert_eq!(reopened.token(&before.jti).expect("read"), None);
        assert!(reopened.token(&after.jti).expect("read").is_some());
    }

    #[test]
    fn a_token_draws_an_entry_its_status_changes_and_both_survive_a_reopen() {
        let dir = scratch("issue");
        let (registry, _) = FileTokens::open(&dir, Options::default()).expect("opens");
        let first = registry.issue(draft("billing"), NOW).expect("issued");
        let second = registry.issue(draft("payroll"), NOW).expect("issued");
        assert_ne!(first.list_id, second.list_id, "several lists open at once");
        assert_eq!((first.index, second.index), (0, 0), "each list's counter");
        assert_eq!(registry.list_ids().expect("read").len(), 2);
        assert_eq!(
            registry
                .invalidate(
                    None,
                    &|token| token.subject == crate::tokens::test_id("billing"),
                    "t",
                    NOW
                )
                .expect("invalidated"),
            1
        );
        assert_eq!(
            registry
                .invalidate(
                    None,
                    &|token| token.subject == crate::tokens::test_id("billing"),
                    "t",
                    NOW
                )
                .expect("nothing"),
            0,
            "INVALID is terminal"
        );
        drop(registry);
        let (reopened, _) = FileTokens::open(&dir, Options::default()).expect("reopens");
        let held = reopened.token(&first.jti).expect("read").expect("held");
        assert_eq!(held.status, status::INVALID);
        let list = reopened
            .list(&first.list_id)
            .expect("read")
            .expect("the list");
        assert_eq!(
            list.list
                .get(usize::try_from(first.index).expect("an index"))
                .expect("in range"),
            status::INVALID
        );
        assert_eq!(reopened.live_tokens(NOW).expect("read").len(), 2);
        assert!(
            reopened.issue(draft("x"), NOW + 3_600).is_err(),
            "a token expires after it is issued"
        );
        // An open list never retires, whatever expired in it.
        let later = NOW + 3_600 + CLOCK_SKEW + 1;
        assert_eq!(
            reopened
                .retire_expired("t", later, CLOCK_SKEW)
                .expect("retired"),
            0
        );
        assert_eq!(reopened.live_tokens(later).expect("read").len(), 0);
    }

    /// Files on the volume, Tenants on the volume: each token is filed under the tenant its
    /// `sub` names, a workload's under `administration`, and the lists stay at the space's root;
    /// a tenant's directory removed whole takes its tokens and nothing else, and no entry it drew
    /// is drawn again nor any status it held goes back.
    #[test]
    fn sec_023_and_arch_010_each_tenants_tokens_are_filed_apart_and_the_lists_stay_the_spaces() {
        let dir = scratch("by-tenant");
        let tenant = "4048293746102938";
        let principal = format!(
            "permguard://acme.com/global/eu-west-1/{tenant}/identity-pool/default/workload/billing"
        );
        let workload = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
        let (registry, _) = FileTokens::open(&dir, Options::default()).expect("opens");
        let theirs: Vec<IssuedToken> = (0..OPEN_LISTS)
            .map(|_| registry.issue(draft(&principal), NOW).expect("issued"))
            .collect();
        let platform = registry.issue(draft(workload), NOW).expect("issued");
        assert_eq!(
            registry
                .invalidate(
                    None,
                    &|token| token.subject.to_string() == principal,
                    "t",
                    NOW
                )
                .expect("revoked"),
            OPEN_LISTS
        );
        assert!(dir.path().join(format!("{LISTS}/journal")).is_dir());
        assert!(
            dir.path()
                .join(format!("tenants/{tenant}/{DIRECTORY}/journal"))
                .is_dir()
        );
        assert!(
            dir.path()
                .join(format!("tenants/platform/{DIRECTORY}/journal"))
                .is_dir(),
            "a workload's token is the platform's"
        );
        assert!(!dir.path().join(DIRECTORY).exists(), "no token at the root");
        // ARCH-010: a tenant is a directory, and no directory is a profile.
        fn names(dir: &std::path::Path, into: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).expect("read").flatten() {
                if entry.path().is_dir() {
                    into.push(entry.file_name().to_string_lossy().into_owned());
                    names(&entry.path(), into);
                }
            }
        }
        let mut held = Vec::new();
        names(dir.path(), &mut held);
        assert!(
            held.iter()
                .all(|name| name != "profile" && name != "native"),
            "{held:?}"
        );
        drop(registry);

        std::fs::remove_dir_all(dir.path().join(format!("tenants/{tenant}"))).expect("removed");
        let (reopened, _) = FileTokens::open(&dir, Options::default()).expect("reopens");
        for token in &theirs {
            assert!(reopened.token(&token.jti).expect("read").is_none());
            let list = reopened
                .list(&token.list_id)
                .expect("read")
                .expect("the list stays the space's");
            assert_eq!(
                list.list
                    .get(usize::try_from(token.index).expect("an index"))
                    .expect("in range"),
                status::INVALID,
                "a revocation never goes back"
            );
        }
        assert!(reopened.token(&platform.jti).expect("read").is_some());
        // Every open list drew once for the tenant: the next draws go past its entries.
        for _ in 0..OPEN_LISTS * 2 {
            let next = reopened.issue(draft(workload), NOW).expect("issued");
            assert!(
                theirs
                    .iter()
                    .all(|gone| (gone.list_id, gone.index) != (next.list_id, next.index)),
                "an entry is never drawn twice"
            );
        }
    }

    /// A scope without its actions is refused rather than read as one of none: its writer always
    /// writes the array, so the map without it is a second encoding of the same scope.
    #[test]
    fn a_scope_without_its_actions_is_refused() {
        let scope = cbor::map(vec![(2, Some(Value::Text("*".to_owned())))]);
        assert!(scope_of(scope).is_err());
    }

    #[test]
    fn a_transition_round_trips() {
        let mut transition = TokenTransition::new(kinds::TOKEN_ISSUE);
        transition.revision = 3;
        transition.at = NOW;
        transition.by = "authority".to_owned();
        transition.list_id = Some([1; 16]);
        transition.index = Some(7);
        transition.jti = Some([2; 16]);
        transition.subject = Some("billing".to_owned());
        transition.details = Some(draft("billing").details);
        transition.audience =
            Some("permguard://acme.com/global/eu-west-1/platform/data-plane/x".to_owned());
        transition.identity_source = Some("platform/acme-ca".to_owned());
        transition.certificate = Some("x5t".to_owned());
        transition.key = Some("jkt".to_owned());
        transition.serial = Some("0a1b".to_owned());
        transition.source_subject = Some(Subject {
            form: RuleForm::Dns,
            value: "billing-dp-01.dp.eu-west-1.acme.internal".to_owned(),
        });
        transition.expires_at = Some(NOW + 1);
        let bytes = transition.encode().expect("encoded");
        assert_eq!(
            TokenTransition::decode(&bytes).expect("decoded"),
            transition
        );
    }

    /// A subject's form is one a rule takes, and a transition past the registry's last label is
    /// refused (`contracts/cbor/authority.json`).
    #[test]
    fn a_transition_refuses_a_form_or_a_label_the_registry_does_not_hold() {
        let mut transition = TokenTransition::new(kinds::TOKEN_ISSUE);
        transition.by = "authority".to_owned();
        let mut bytes = cbor::map(vec![
            (1, Some(Value::Text(kinds::TOKEN_ISSUE.to_owned()))),
            (2, Some(Value::Int(0))),
            (3, Some(Value::Int(0))),
            (4, Some(Value::Text("authority".to_owned()))),
            (
                19,
                Some(cbor::map(vec![
                    (1, Some(Value::Text("cn".to_owned()))),
                    (2, Some(Value::Text("billing".to_owned()))),
                ])),
            ),
        ]);
        let refused = TokenTransition::decode(&cbor::encode(&bytes).expect("encoded"))
            .expect_err("no rule maps a CN");
        assert!(
            refused.to_string().contains("a subject's form `cn`"),
            "{refused}"
        );
        bytes = cbor::map(vec![
            (1, Some(Value::Text(kinds::TOKEN_ISSUE.to_owned()))),
            (2, Some(Value::Int(0))),
            (3, Some(Value::Int(0))),
            (4, Some(Value::Text("authority".to_owned()))),
            (23, Some(Value::Text("jti".to_owned()))),
        ]);
        let refused = TokenTransition::decode(&cbor::encode(&bytes).expect("encoded"))
            .expect_err("label 23 is no label of a transition");
        assert!(
            refused.to_string().contains("unknown label 23"),
            "{refused}"
        );
        assert_eq!(
            TokenTransition::decode(&transition.encode().expect("encoded")).expect("decoded"),
            transition
        );
    }

    /// The file backend passes the contract's suite, each case on tokens of its own.
    #[test]
    fn the_file_backend_keeps_the_contract() {
        let made = std::sync::atomic::AtomicUsize::new(0);
        let operating = crate::bench::Operating::new("tokens");
        super::super::suite::run(
            &|| {
                let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let dir = scratch(&format!("suite-{case}"));
                let (tokens, _) = FileTokens::open(&dir, Options::default()).expect("opens");
                tokens
            },
            &|work| operating.run(super::super::DOMAIN, work),
        );
    }

    /// The certificate `billing` presents to `acme-ca`, which ends in ninety days.
    fn seen() -> SeenCertificate {
        SeenCertificate {
            source: "platform/acme-ca".to_owned(),
            certificate: "x5t".to_owned(),
            issuer_key: "a1".repeat(32),
            serial: "05".to_owned(),
            key: Some("jkt".to_owned()),
            until: NOW + 90 * 86_400,
        }
    }

    fn certified() -> TokenDraft {
        TokenDraft {
            seen: Some(seen()),
            ..draft("billing")
        }
    }

    /// What a CRL of its CA that lists the certificate of [`seen`] finds.
    fn listed(store: &FileTokens) -> Vec<SeenCertificate> {
        store
            .certificates(
                &Listed::from([("a1".repeat(32), ["05".to_owned()].into())]),
                NOW,
            )
            .expect("read")
    }

    /// The kinds of the lists' journal, in order.
    fn journaled(store: &FileTokens) -> Vec<String> {
        store
            .journals
            .lock()
            .expect("locked")
            .lists
            .frames()
            .expect("read")
            .into_iter()
            .map(|frame| {
                TokenTransition::decode(&frame.payload)
                    .expect("decoded")
                    .kind
            })
            .collect()
    }

    /// What one change revokes is one frame, flushed once, however many tokens it ends and lists
    /// hold them: a CRL that denies thousands of keys does not hold `/token` a flush for each.
    /// Every token it named is INVALID after a restart, and no other.
    #[test]
    fn what_one_change_revokes_is_one_frame() {
        let dir = scratch("one-frame");
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("opened");
        for _ in 0..40 {
            store.issue(draft("billing"), NOW).expect("issued");
        }
        let kept = store.issue(draft("payroll"), NOW).expect("issued");
        assert!(store.list_ids().expect("read").len() > 1, "several lists");
        let before = journaled(&store).len();
        let billing = crate::tokens::test_id("billing");
        let revoked = store
            .invalidate(None, &|token| token.subject == billing, "t", NOW)
            .expect("invalidated");
        assert_eq!(revoked, 40);
        assert_eq!(journaled(&store)[before..], [kinds::TOKEN_STATUS]);
        drop(store);
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("reopened");
        for token in store.live_tokens(NOW).expect("read") {
            assert_eq!(
                token.status == status::INVALID,
                token.jti != kept.jti,
                "{token:?}"
            );
        }
    }

    /// SEC-008 on a volume: a certificate costs one frame more with its first token, ahead of it,
    /// and none with the next; it is read back after a restart, and after every list is retired.
    #[test]
    fn sec_008_a_certificate_is_journaled_once_and_survives_a_restart() {
        let dir = scratch("seen");
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("opened");
        store.issue(certified(), NOW).expect("issued");
        assert_eq!(
            journaled(&store),
            [kinds::CERTIFICATE_SEEN, kinds::LIST_OPEN, kinds::LIST_DRAW]
        );
        store.issue(certified(), NOW).expect("issued");
        assert_eq!(
            journaled(&store)[3..],
            [kinds::LIST_OPEN, kinds::LIST_DRAW],
            "no second frame"
        );
        drop(store);
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("reopened");
        assert_eq!(listed(&store), vec![seen()]);
        store.issue(certified(), NOW).expect("issued");
        assert_eq!(
            journaled(&store)
                .iter()
                .filter(|kind| *kind == kinds::CERTIFICATE_SEEN)
                .count(),
            1,
            "a restart knows it"
        );
        store.retire_every_list("restore", NOW).expect("retired");
        drop(store);
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("reopened");
        assert_eq!(listed(&store), vec![seen()], "past its lists");
        let _ = std::fs::remove_dir_all(dir.path());
    }

    /// SEC-008 on a volume: the certificate is written before its token, so what stops between the
    /// two leaves a certificate recorded and no token, never a token whose key no CRL would deny.
    #[test]
    fn sec_008_a_crash_after_the_certificate_leaves_it_recorded_and_no_token() {
        use permguard_core::fault::{self, Fault};

        let dir = scratch("seen-crash");
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("opened");
        {
            let _stopped =
                fault::inject(dir.path().join(crate::layout::TENANTS), Fault::WriteFails);
            assert!(matches!(
                store.issue(certified(), NOW),
                Err(TokenError::Unavailable(_))
            ));
        }
        assert!(store.live_tokens(NOW).expect("read").is_empty());
        assert_eq!(listed(&store), vec![seen()], "read again from the journals");
        drop(store);
        let (store, _) = FileTokens::open(&dir, Options::default()).expect("reopened");
        assert!(store.live_tokens(NOW).expect("read").is_empty());
        assert_eq!(listed(&store), vec![seen()]);
        store.issue(certified(), NOW).expect("asked again");
        assert_eq!(store.live_tokens(NOW).expect("read").len(), 1);
        let _ = std::fs::remove_dir_all(dir.path());
    }

    /// A `certificate.seen` without one of its members is refused, as any transition the replay
    /// cannot apply; the key alone may be absent, for a type without a thumbprint.
    #[test]
    fn a_certificate_that_names_not_all_it_holds_is_refused() {
        let mut whole = TokenTransition::new(kinds::CERTIFICATE_SEEN);
        whole.revision = 1;
        whole.identity_source = Some("platform/acme-ca".to_owned());
        whole.certificate = Some("x5t".to_owned());
        whole.issuer = Some("a1".repeat(32));
        whole.serial = Some("05".to_owned());
        whole.expires_at = Some(NOW);
        let applied = |transition: &TokenTransition| {
            on_lists(&mut State::default(), &mut BTreeSet::new(), transition)
        };
        applied(&whole).expect("a key of a type without a thumbprint");
        type Taken = fn(&mut TokenTransition);
        let without: [(&str, Taken); 5] = [
            ("Identity Source", |t| t.identity_source = None),
            ("thumbprint", |t| t.certificate = None),
            ("issuer", |t| t.issuer = None),
            ("serial", |t| t.serial = None),
            ("end", |t| t.expires_at = None),
        ];
        for (what, take) in without {
            let mut short = whole.clone();
            take(&mut short);
            let refused = applied(&short).expect_err(what).to_string();
            assert!(refused.contains(what), "{what}: {refused}");
        }
    }
}
