// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tokens on the file backend: every token issued is recorded with the list entry its
//! status is read from, and every status change is a transition of the same journal.
//!
//! ```text
//! spaces/<plane_id>/data/tokens/journal/     one frame per transition, a TokenTransition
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
//! | 6     | `list_id`      | bytes, 16     | `list.open`, `list.retire`, `token.issue`   |
//! | 7     | `index`        | uint          | `token.issue`: the entry of the list        |
//! | 8     | `jti`          | bytes, 16     | `token.issue`, `token.status`               |
//! | 9     | `subject`      | text          | `token.issue`: its `sub`                    |
//! | 10    | `access_key`   | text          | `token.issue`: the key it was obtained with, empty for an attestation |
//! | 11    | `details`      | array of `{1 operations, 2 selector}` | `token.issue`: its elements |
//! | 12    | `expires_at`   | uint, seconds | `token.issue`                               |
//! | 13    | `status`       | uint          | `token.status`: 0 valid, 1 invalid, 2 suspended |
//! | 14    | `audience`     | text          | `token.issue`: its `aud`                    |
//! | 15    | `authority`    | text, optional | `token.issue`: `<owner>/<id>` of the authority that attested it |
//! | 16    | `anchor`       | text, optional | `token.issue`: the SHA-256 of the anchor its credential chained to |
//! | 17    | `certificate`  | text, optional | `token.issue`: the `x5t#S256` of its certificate |
//! | 18    | `key`          | text, optional | `token.issue`: the RFC 7638 thumbprint of its key |
//! | 19    | `serial`       | text, optional | `token.issue`: its certificate's serial number, hex |
//!
//! An index is the next of the counter of one of the open lists, and never drawn again in that
//! list. Up to [`OPEN_LISTS`] lists are open, each until every entry is drawn; a list retires once
//! every entry is drawn and every token it holds has expired, and its tokens are forgotten with
//! it. `INVALID` is terminal.
//!
//! The state replayed is this backend's own: every rule of [`TokenStore`] is judged and written
//! under the journal's lock, and a write that fails reads the state again from the journal, so
//! the memory never holds what the journal does not.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::identity::record::{uuid_text, uuid_v7};
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;
use permguard_host::storage::StorageError;
use permguard_host::storage::dir::Dir;
use permguard_host::storage::journal::{Journal, Options, Recovery};
use permguard_objects::cbor::Value;
use permguard_objects::status_list::{ENTRIES, StatusList};
use ring::rand::SecureRandom as _;

use super::{BITS, IssuedToken, ListView, OPEN_LISTS, TokenDraft, TokenError, TokenStore, status};
use crate::cbor::{self, RecordError};

/// The store's folder below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "tokens";
const JOURNAL: &str = "journal";
const FRAME_TRANSITION: u16 = 1;

/// The transition kinds.
pub mod kinds {
    pub const LIST_OPEN: &str = "list.open";
    pub const LIST_RETIRE: &str = "list.retire";
    pub const TOKEN_ISSUE: &str = "token.issue";
    pub const TOKEN_STATUS: &str = "token.status";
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
    pub access_key: Option<String>,
    pub details: Option<Vec<AuthorizationDetail>>,
    pub expires_at: Option<u64>,
    pub status: Option<u64>,
    pub audience: Option<String>,
    pub authority: Option<String>,
    pub anchor: Option<String>,
    pub certificate: Option<String>,
    pub key: Option<String>,
    pub serial: Option<String>,
}

fn scope_value(scope: &AuthorizationDetail) -> Value {
    cbor::map(vec![
        (1, Some(cbor::texts(scope.actions.iter()))),
        (2, Some(Value::Text(scope.selector.to_string()))),
    ])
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
            (10, self.access_key.clone().map(Value::Text)),
            (
                11,
                self.details
                    .as_ref()
                    .map(|details| Value::Array(details.iter().map(scope_value).collect())),
            ),
            (12, self.expires_at.map(cbor::uint).transpose()?),
            (13, self.status.map(cbor::uint).transpose()?),
            (14, self.audience.clone().map(Value::Text)),
            (15, self.authority.clone().map(Value::Text)),
            (16, self.anchor.clone().map(Value::Text)),
            (17, self.certificate.clone().map(Value::Text)),
            (18, self.key.clone().map(Value::Text)),
            (19, self.serial.clone().map(Value::Text)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut read = cbor::decode(bytes, 19)?;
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
            access_key: read.optional_text(10)?,
            details: {
                let details = read.array(11, scope_of)?;
                (!details.is_empty()).then_some(details)
            },
            expires_at: read.optional_uint(12)?,
            status: read.optional_uint(13)?,
            audience: read.optional_text(14)?,
            authority: read.optional_text(15)?,
            anchor: read.optional_text(16)?,
            certificate: read.optional_text(17)?,
            key: read.optional_text(18)?,
            serial: read.optional_text(19)?,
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
    /// The latest expiry of a token it holds.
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
    tokens: BTreeMap<[u8; 16], IssuedToken>,
    /// The revision each operation produced and what it named.
    operations: BTreeMap<OperationId, (u64, String)>,
}

/// The tokens of one Authority Plane, on its volume.
pub struct FileTokens {
    journal: Mutex<Journal>,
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
    /// Opens the registry under `dir`, the plane's directory, replaying its journal. A
    /// transition the replay cannot apply is corruption, never skipped.
    pub fn open(dir: &Dir, options: Options) -> Result<(Arc<Self>, Recovery), TokenError> {
        let journal_dir = dir.subdir(DIRECTORY, true)?.subdir(JOURNAL, true)?;
        let (journal, recovery) = Journal::open(journal_dir, options)?;
        let state = rebuilt(&journal)?;
        Ok((
            Arc::new(Self {
                journal: Mutex::new(journal),
                state: RwLock::new(state),
            }),
            recovery,
        ))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes `transitions` in order, each applied to the state, which refuses what the replay
    /// would, then journaled. On any failure the state is read again from the journal, so the
    /// memory never holds what the journal does not.
    fn write(
        &self,
        journal: &mut Journal,
        state: &mut State,
        transitions: Vec<TokenTransition>,
    ) -> Result<(), TokenError> {
        let written = (|| {
            for mut transition in transitions {
                transition.revision = state.revision + 1;
                let bytes = transition.encode()?;
                replay(state, &transition)?;
                journal.append(FRAME_TRANSITION, &bytes)?;
            }
            Ok(())
        })();
        if written.is_err() {
            *state = rebuilt(journal)?;
        }
        written
    }
}

impl FileTokens {
    /// Everything held, as the journal leaves it: what an import carries to another backend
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
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let mut transitions = Vec::new();
        let by = draft.subject.clone();
        let open: Vec<[u8; 16]> = state
            .lists
            .iter()
            .filter(|(_, list)| list.is_open())
            .map(|(id, _)| *id)
            .collect();
        let (list_id, index) = if open.len() < OPEN_LISTS {
            let list_id = uuid_v7(now.saturating_mul(1000), random()?);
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
        let jti = uuid_v7(now.saturating_mul(1000), random()?);
        let mut issued = TokenTransition::new(kinds::TOKEN_ISSUE);
        issued.at = now;
        issued.by = by;
        issued.list_id = Some(list_id);
        issued.index = Some(index as u64);
        issued.jti = Some(jti);
        issued.subject = Some(draft.subject);
        issued.access_key = Some(draft.access_key);
        issued.audience = Some(draft.audience);
        issued.details = Some(draft.details);
        issued.authority = draft.authority;
        issued.anchor = draft.anchor;
        issued.certificate = draft.certificate;
        issued.key = draft.key;
        issued.serial = draft.serial;
        issued.expires_at = Some(draft.expires_at);
        transitions.push(issued);
        self.write(&mut journal, &mut state, transitions)?;
        state
            .tokens
            .get(&jti)
            .cloned()
            .ok_or_else(|| TokenError::NotFound("the token just issued".to_owned()))
    }

    fn set_status(
        &self,
        applying: Option<&Applying<'_>>,
        matches: &dyn Fn(&IssuedToken) -> bool,
        value: u8,
        by: &str,
        now: u64,
    ) -> Result<usize, TokenError> {
        if !matches!(value, status::VALID | status::INVALID | status::SUSPENDED) {
            return Err(TokenError::Invalid(format!(
                "{value} is not a token status"
            )));
        }
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let transitions: Vec<TokenTransition> = state
            .tokens
            .values()
            .filter(|token| {
                // A Plane accepts a token a clock skew past its `exp`: until then it can be
                // revoked, and its list kept.
                token.expires_at.saturating_add(CLOCK_SKEW) > now
                    && token.status != status::INVALID
                    && token.status != value
                    && matches(token)
            })
            .enumerate()
            .map(|(position, token)| {
                let mut transition = TokenTransition::new(kinds::TOKEN_STATUS);
                transition.at = now;
                transition.by = by.to_owned();
                transition.jti = Some(token.jti);
                transition.status = Some(u64::from(value));
                // One operation names its first transition: what recovery observes.
                if position == 0 {
                    transition.operation_id = applying.map(Applying::operation_id);
                }
                transition
            })
            .collect();
        let changed = transitions.len();
        if changed > 0 {
            self.write(&mut journal, &mut state, transitions)?;
        }
        Ok(changed)
    }

    fn retire_expired(&self, by: &str, now: u64) -> Result<usize, TokenError> {
        let mut journal = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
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
            self.write(&mut journal, &mut state, transitions)?;
        }
        Ok(retired)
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

    fn last_used(&self, access_key: &str) -> Result<Option<u64>, TokenError> {
        Ok(self
            .read()
            .tokens
            .values()
            .filter(|token| token.access_key == access_key)
            .map(|token| token.issued_at)
            .max())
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

/// The state the journal holds, replayed from its first frame.
fn rebuilt(journal: &Journal) -> Result<State, TokenError> {
    let mut state = State::default();
    for frame in journal.frames()? {
        if frame.kind != FRAME_TRANSITION {
            return Err(TokenError::Invalid(format!(
                "the token journal holds a frame of kind {}",
                frame.kind
            )));
        }
        replay(&mut state, &TokenTransition::decode(&frame.payload)?)?;
    }
    Ok(state)
}

/// Applies one journaled transition to `state`: at start, and before every write. A transition
/// out of order, or naming what is not there, is refused.
fn replay(state: &mut State, transition: &TokenTransition) -> Result<(), TokenError> {
    let at = transition.revision;
    let corrupt = |detail: String| {
        TokenError::Invalid(format!("the token journal at revision {at}: {detail}"))
    };
    if at != state.revision + 1 {
        return Err(corrupt(format!("it follows revision {}", state.revision)));
    }
    let named =
        match transition.kind.as_str() {
            kinds::LIST_OPEN => {
                let list_id = transition
                    .list_id
                    .ok_or_else(|| corrupt("a list opened with no id".to_owned()))?;
                if state.lists.contains_key(&list_id) {
                    return Err(corrupt(format!("the list {} exists", uuid_text(&list_id))));
                }
                let mut list = ListState::new()?;
                list.changed_at = at;
                state.lists.insert(list_id, list);
                uuid_text(&list_id)
            }
            kinds::LIST_RETIRE => {
                let list_id = transition
                    .list_id
                    .ok_or_else(|| corrupt("a list retired with no id".to_owned()))?;
                if state.lists.remove(&list_id).is_none() {
                    return Err(corrupt(format!(
                        "the list {} does not exist",
                        uuid_text(&list_id)
                    )));
                }
                state.tokens.retain(|_, token| token.list_id != list_id);
                uuid_text(&list_id)
            }
            kinds::TOKEN_ISSUE => {
                let missing = |what: &str| corrupt(format!("an issued token names no {what}"));
                let list_id = transition.list_id.ok_or_else(|| missing("list"))?;
                let jti = transition.jti.ok_or_else(|| missing("jti"))?;
                let index = transition.index.ok_or_else(|| missing("index"))?;
                let expires_at = transition.expires_at.ok_or_else(|| missing("expiry"))?;
                let position = usize::try_from(index)
                    .ok()
                    .filter(|index| *index < ENTRIES)
                    .ok_or_else(|| corrupt(format!("index {index} is past the list")))?;
                if state.tokens.contains_key(&jti) {
                    return Err(corrupt(format!("the token {} exists", uuid_text(&jti))));
                }
                let list = state.lists.get_mut(&list_id).ok_or_else(|| {
                    corrupt(format!("the list {} is not held", uuid_text(&list_id)))
                })?;
                if position != list.count {
                    return Err(corrupt(format!(
                        "index {index} is not the next of the list's counter, {}",
                        list.count
                    )));
                }
                list.count += 1;
                list.latest_expiry = list.latest_expiry.max(expires_at);
                let draft = TokenDraft {
                    subject: transition
                        .subject
                        .clone()
                        .ok_or_else(|| missing("subject"))?,
                    access_key: transition
                        .access_key
                        .clone()
                        .ok_or_else(|| missing("access key"))?,
                    audience: transition
                        .audience
                        .clone()
                        .ok_or_else(|| missing("audience"))?,
                    details: transition
                        .details
                        .clone()
                        .ok_or_else(|| missing("element"))?,
                    authority: transition.authority.clone(),
                    anchor: transition.anchor.clone(),
                    certificate: transition.certificate.clone(),
                    key: transition.key.clone(),
                    serial: transition.serial.clone(),
                    expires_at,
                };
                state.tokens.insert(
                    jti,
                    IssuedToken::of(draft, jti, list_id, index, transition.at),
                );
                uuid_text(&jti)
            }
            kinds::TOKEN_STATUS => {
                let jti = transition
                    .jti
                    .ok_or_else(|| corrupt("a status names no token".to_owned()))?;
                let value = transition
                    .status
                    .and_then(|value| u8::try_from(value).ok())
                    .filter(|value| {
                        matches!(*value, status::VALID | status::INVALID | status::SUSPENDED)
                    })
                    .ok_or_else(|| corrupt("a status names no value".to_owned()))?;
                let token = state
                    .tokens
                    .get_mut(&jti)
                    .ok_or_else(|| corrupt(format!("the token {} is not held", uuid_text(&jti))))?;
                if token.status == status::INVALID {
                    return Err(corrupt(format!(
                        "the token {} is invalid, which is terminal",
                        uuid_text(&jti)
                    )));
                }
                token.status = value;
                let (list_id, index) = (token.list_id, token.index);
                let list = state.lists.get_mut(&list_id).ok_or_else(|| {
                    corrupt(format!("the list {} is not held", uuid_text(&list_id)))
                })?;
                list.list
                    .set(usize::try_from(index).unwrap_or(usize::MAX), value)
                    .map_err(|error| corrupt(error.to_string()))?;
                list.changed_at = at;
                uuid_text(&jti)
            }
            other => return Err(corrupt(format!("`{other}` is not a token transition"))),
        };
    state.revision = at;
    if let Some(operation_id) = transition.operation_id {
        state.operations.insert(operation_id, (at, named));
    }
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
            subject: subject.to_owned(),
            access_key: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
            audience: "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01".to_owned(),
            details: vec![AuthorizationDetail {
                actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                selector: Selector::parse("plane/data/*").expect("a selector"),
            }],
            expires_at: NOW + 3_600,
            ..TokenDraft::default()
        }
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
                .set_status(
                    None,
                    &|token| token.subject == "billing",
                    status::SUSPENDED,
                    "t",
                    NOW
                )
                .expect("set"),
            1
        );
        assert_eq!(
            registry
                .set_status(
                    None,
                    &|token| token.subject == "billing",
                    status::INVALID,
                    "t",
                    NOW
                )
                .expect("set"),
            1
        );
        assert_eq!(
            registry
                .set_status(
                    None,
                    &|token| token.subject == "billing",
                    status::VALID,
                    "t",
                    NOW
                )
                .expect("nothing"),
            0,
            "INVALID is terminal"
        );
        assert_eq!(
            registry
                .last_used("pgak_AAAAAAAAAAAAAAAAAAAA")
                .expect("read"),
            Some(NOW)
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
        assert_eq!(reopened.retire_expired("t", later).expect("retired"), 0);
        assert_eq!(reopened.live_tokens(later).expect("read").len(), 0);
    }

    #[test]
    fn a_transition_round_trips() {
        let mut transition = TokenTransition::new(kinds::TOKEN_ISSUE);
        transition.revision = 3;
        transition.at = NOW;
        transition.by = "sa:billing".to_owned();
        transition.list_id = Some([1; 16]);
        transition.index = Some(7);
        transition.jti = Some([2; 16]);
        transition.subject = Some("billing".to_owned());
        transition.access_key = Some("pgak_AAAAAAAAAAAAAAAAAAAA".to_owned());
        transition.details = Some(draft("billing").details);
        transition.audience = Some("permguard://acme.com/global/eu-west-1/data-plane/x".to_owned());
        transition.authority = Some("platform/acme-ca".to_owned());
        transition.certificate = Some("x5t".to_owned());
        transition.key = Some("jkt".to_owned());
        transition.serial = Some("0a1b".to_owned());
        transition.expires_at = Some(NOW + 1);
        let bytes = transition.encode().expect("encoded");
        assert_eq!(
            TokenTransition::decode(&bytes).expect("decoded"),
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
}
