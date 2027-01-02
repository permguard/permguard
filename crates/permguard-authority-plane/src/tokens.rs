// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tokens the Authority Plane issued and the status lists they are read in (`2-security/9`
//! The list), and the contract their store keeps (`1-architecture/8` Store contracts).
//!
//! | Here             | What                                                                       |
//! | ---------------- | -------------------------------------------------------------------------- |
//! | [`IssuedToken`]  | one token the store holds: its `jti`, its list entry, its status           |
//! | [`ListView`]     | a list as it stands: what a status list token signs                        |
//! | [`TokenStore`]   | the contract: every way the Authority Plane records and revokes its tokens |
//! | [`files`]        | the file backend: the lists at the space's root, each tenant's tokens apart |
//! | [`postgres`]     | the PostgreSQL backend: a row a token and a row a list                     |
//! | [`suite`]        | the conformance suite every backend of the contract passes                 |
//!
//! | Rule of the contract                                   | Where                                |
//! | ------------------------------------------------------ | ------------------------------------ |
//! | a token expires after it is issued and carries an element | [`TokenStore::issue`]             |
//! | an entry is drawn from the counter of one of the open lists, and never drawn again in that list | [`TokenStore::issue`] |
//! | up to [`OPEN_LISTS`] lists are open at once, each until every entry is drawn | [`TokenStore::issue`] |
//! | `INVALID` is terminal                                  | [`TokenStore::invalidate`]           |
//! | a token is revocable until a clock skew past its expiry | [`TokenStore::invalidate`]          |
//! | a list retires once every entry is drawn and every token it holds has expired, an open one never, and its tokens are forgotten with it | [`TokenStore::retire_expired`] |
//! | the revision rises with every change, never otherwise  | [`TokenStore::revision`]             |
//! | a JWT's `jti` is spent once an issuer, whichever source admits it, with the token it obtains, kept for [`spent_kept`] past its JWT's `exp` and the leeway, [`MAX_SPENT_PER_SOURCE`] unexpired a source at most | [`TokenStore::issue`], [`TokenStore::spending`], [`TokenStore::retire_expired`] |
//! | a certificate that a CRL may revoke is kept with the first token given on it, once a source, until it and the clock skew end, whatever becomes of its tokens, [`MAX_CERTIFICATES_PER_SOURCE`] a source at most | [`TokenStore::issue`], [`TokenStore::certificates`] |

use std::collections::{BTreeMap, BTreeSet};

use permguard_core::authz::AuthorizationDetail;
use permguard_core::identifier::{PermguardId, Tenant, Uuid};
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::operations::mutation::{Applying, Domain, Observed};
use permguard_host::time::PERSIST_EVERY;
use permguard_host_core::ids::OperationId;
use permguard_objects::status_list::StatusList;

use crate::identity_sources::Subject;

pub mod files;
pub mod postgres;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
#[cfg(any(test, feature = "test-support"))]
pub mod uncommitted;

/// How many lists are open at once: tokens issued side by side draw from different lists, so
/// they do not wait on one counter (`req1-iam-community.md` Identities and permissions).
pub const OPEN_LISTS: usize = 4;
/// The domain token revocations run in.
pub const DOMAIN: &str = "authority.tokens";
/// The most unexpired `jti`s one Identity Source holds spent: past it, the JWTs it admits are
/// refused `rate_limited` until entries expire, and no other source is touched, of its issuer or
/// another (SEC-064).
pub const MAX_SPENT_PER_SOURCE: usize = 100_000;
/// The most certificates one Identity Source holds recorded and not ended: past it, a certificate
/// not recorded yet is refused `rate_limited` until records end. One recorded already is served,
/// and no other source is touched.
pub const MAX_CERTIFICATES_PER_SOURCE: usize = 100_000;

/// How long the tokens of a deleted tenant are kept past their expiry (D-053): a Plane accepts a
/// token a clock skew past its `exp` by its own clock, which may be as much behind this one, and
/// reads that it is revoked from the entry its row gives the list.
pub const DELETED_TENANT_TOKENS_KEPT: u64 = 2 * CLOCK_SKEW;

/// How long a spent `jti` is kept past its end, in seconds, with `time.max_clock_skew` at
/// `max_clock_skew` (D-053): the clock skew, since an instance that is behind still reads the JWT
/// as good, and what a restart does not notice of a clock set back, which is that bound and the
/// wall time its Host had not kept yet. Set further back, the Host's clock is in anomaly, and no
/// token is signed.
pub const fn spent_kept(max_clock_skew: u64) -> u64 {
    (CLOCK_SKEW + PERSIST_EVERY).saturating_add(max_clock_skew)
}

/// The entry values the Authority Plane writes (`2-security/9` The list): a token is valid until
/// it is revoked, and a revocation is terminal. A suspended identity's tokens are revoked like any
/// other's (`req1-iam-community.md` Revocation), so no other value is written.
pub mod status {
    pub const VALID: u8 = 0;
    /// Terminal.
    pub const INVALID: u8 = 1;

    /// The value's name, as the API answers it.
    pub fn name(value: u8) -> &'static str {
        match value {
            VALID => "valid",
            INVALID => "invalid",
            _ => "unknown",
        }
    }

    /// The value a name answers to.
    pub fn parse(name: &str) -> Option<u8> {
        match name {
            "valid" => Some(VALID),
            "invalid" => Some(INVALID),
            _ => None,
        }
    }
}

/// Whether `token` still works at `now`: `VALID`, and not expired.
pub fn usable(token: &IssuedToken, now: u64) -> bool {
    token.status == status::VALID && token.expires_at > now
}

/// The id `text` names, as a UUID's text: a caller may write it in either case, as it always could.
pub fn parse_id(text: &str) -> Option<[u8; 16]> {
    Uuid::parse(&text.to_ascii_lowercase()).map(|id| *id.as_bytes())
}

/// What a store refuses, and what it could not do.
#[derive(Debug)]
pub enum TokenError {
    Invalid(String),
    NotFound(String),
    Random,
    /// The store did not answer, or what it holds does not read: nothing is known of the change.
    Unavailable(String),
    /// A JWT's `jti` its issuer's JWTs spent before, unexpired: nothing is written.
    Replayed,
    /// The source that admits a JWT holds [`MAX_SPENT_PER_SOURCE`] unexpired `jti`s: nothing is
    /// written.
    Saturated,
    /// The source that proved a certificate holds [`MAX_CERTIFICATES_PER_SOURCE`] not ended, and
    /// not this one: nothing is written.
    CertificatesSaturated,
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(detail) | Self::NotFound(detail) | Self::Unavailable(detail) => {
                f.write_str(detail)
            }
            Self::Random => f.write_str("the system's random generator failed"),
            Self::Replayed => f.write_str("the JWT's jti was spent before"),
            Self::Saturated => f.write_str(
                "the Identity Source that admits the JWT holds as many unexpired jtis as it may",
            ),
            Self::CertificatesSaturated => f.write_str(
                "the Identity Source that proved the certificate records as many as it may",
            ),
        }
    }
}

impl std::error::Error for TokenError {}

/// What a token is issued for, and what it is kept with: what lets one event mark every token
/// issued under it (`req1-iam-community.md` Revocation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenDraft {
    /// Its `sub`: the identifier it was issued to.
    pub subject: PermguardId,
    /// Its `aud`: the one destination it is for.
    pub audience: PermguardId,
    /// Its `authorization_details`.
    pub details: Vec<AuthorizationDetail>,
    /// The Identity Source that proved its credential, `<tenant>/<name>`.
    pub identity_source: Option<String>,
    /// The SHA-256 of the anchor the credential chained to, hex.
    pub anchor: Option<String>,
    /// The `x5t#S256` of the certificate it was obtained with.
    pub certificate: Option<String>,
    /// The RFC 7638 thumbprint of the key it is bound to, or of its certificate's key: the
    /// key's thumbprint whichever confirmation the token carries.
    pub key: Option<String>,
    /// The serial number of that certificate, lower-case hex: what its Identity Source's CRL names.
    pub serial: Option<String>,
    /// The subject its Identity Source vouched for, with its form, which the source's rules mapped
    /// to its `sub`: a change of those rules revokes it only when the subject now maps elsewhere.
    pub source_subject: Option<Subject>,
    pub expires_at: u64,
    /// The `jti` of the JWT it was obtained with, spent with it; none for any other credential.
    pub spent: Option<Spent>,
    /// The certificate it was obtained with, recorded with it when a CRL may revoke it.
    pub seen: Option<SeenCertificate>,
}

impl TokenDraft {
    /// A token issued to `subject` for `audience`, carrying nothing else yet.
    pub fn to(subject: PermguardId, audience: PermguardId) -> Self {
        Self {
            subject,
            audience,
            details: Vec::new(),
            identity_source: None,
            anchor: None,
            certificate: None,
            key: None,
            serial: None,
            source_subject: None,
            expires_at: 0,
            spent: None,
            seen: None,
        }
    }
}

/// A test's draft: issued to the workload `billing` for a Data Plane, the rest set by the test.
#[cfg(test)]
impl Default for TokenDraft {
    fn default() -> Self {
        Self::to(
            test_id("billing"),
            test_id("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"),
        )
    }
}

/// The identifier a test names: `name` itself when it is one, else the workload of `platform`'s
/// pool named `name`.
#[cfg(any(test, feature = "test-support"))]
#[allow(clippy::expect_used)]
pub fn test_id(name: &str) -> PermguardId {
    if permguard_core::identifier::has_scheme(name) {
        return PermguardId::parse(name).expect("an identifier");
    }
    PermguardId::parse(&format!(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/{name}"
    ))
    .expect("an identifier")
}

/// A JWT's `jti`, spent with the token it obtained (`req1-iam-community.md` The `jti` replay
/// cache): kept by its issuer, the space's own, so a JWT is admitted once whichever source of
/// whichever tenant admits it, and counted against the source that admitted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spent {
    /// The Identity Source that admitted the JWT, `<tenant>/<name>`: whose bound it counts in.
    pub source: String,
    /// The JWT's `iss`.
    pub issuer: String,
    pub jti: String,
    /// When it ends: its JWT's `exp` and the leeway, past which the JWT is refused anyway. It is
    /// forgotten later ([`spent_kept`]).
    pub until: u64,
}

/// A certificate a token was given on, kept until it ends, past the token: what a CRL read later
/// denies the key of (`req1-iam-community.md` Revocation). Its CA, which is its public key, and its
/// serial are how a CRL names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenCertificate {
    /// The Identity Source that proved it, `<tenant>/<name>`: whose bound it counts in.
    pub source: String,
    /// Its `x5t#S256`.
    pub certificate: String,
    /// The SHA-256 of the public key of the CA that signed it, lower-case hex.
    pub issuer_key: String,
    /// Its serial number, lower-case hex.
    pub serial: String,
    /// The RFC 7638 thumbprint of its key; none for a key of a type without one.
    pub key: Option<String>,
    /// When it is forgotten: its `notAfter` and the clock skew, past every token given on it.
    pub until: u64,
}

/// What CRLs list: the serials, lower-case hex, by the SHA-256 of the public key of the CA whose
/// CRL lists them.
pub type Listed = BTreeMap<String, BTreeSet<String>>;

/// Whether a JWT's `jti` may be spent now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Spending {
    /// Never spent, or spent and expired: it may be.
    Unspent,
    /// Spent, and not expired: the JWT is a replay.
    Spent,
    /// The source that admits it holds [`MAX_SPENT_PER_SOURCE`] unexpired.
    Full,
}

/// One token the registry holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedToken {
    pub jti: [u8; 16],
    pub list_id: [u8; 16],
    pub index: u64,
    pub subject: PermguardId,
    pub audience: PermguardId,
    pub details: Vec<AuthorizationDetail>,
    pub identity_source: Option<String>,
    pub anchor: Option<String>,
    pub certificate: Option<String>,
    pub key: Option<String>,
    pub serial: Option<String>,
    pub source_subject: Option<Subject>,
    pub issued_at: u64,
    pub expires_at: u64,
    pub status: u8,
}

impl IssuedToken {
    /// The token `jti` of `draft`, at `index` of `list_id`, issued at `now`.
    pub fn of(draft: TokenDraft, jti: [u8; 16], list_id: [u8; 16], index: u64, now: u64) -> Self {
        Self {
            jti,
            list_id,
            index,
            subject: draft.subject,
            audience: draft.audience,
            details: draft.details,
            identity_source: draft.identity_source,
            anchor: draft.anchor,
            certificate: draft.certificate,
            key: draft.key,
            serial: draft.serial,
            source_subject: draft.source_subject,
            issued_at: now,
            expires_at: draft.expires_at,
            status: status::VALID,
        }
    }
}

impl IssuedToken {
    /// Its id, as a UUID.
    pub fn jti_text(&self) -> String {
        Uuid::from_bytes(self.jti).to_string()
    }
}

/// A list as it stands: what a status list token signs.
#[derive(Debug, Clone)]
pub struct ListView {
    pub list_id: [u8; 16],
    pub list: StatusList,
    /// The registry revision of its last change.
    pub changed_at: u64,
}

/// A list as an export carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedList {
    pub list_id: [u8; 16],
    /// The list new tokens draw from.
    pub open: bool,
    /// How many entries are drawn.
    pub drawn: usize,
    /// The latest expiry of a token it holds.
    pub latest_expiry: u64,
    /// The revision of its last change.
    pub changed_at: u64,
}

/// Everything a [`TokenStore`] holds, as an import carries it to another backend at rest
/// (iteration 03, WP-27.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exported {
    /// The number of changes applied.
    pub revision: u64,
    pub lists: Vec<ExportedList>,
    pub tokens: Vec<IssuedToken>,
    /// The revision each operation produced and what it named.
    pub operations: Vec<(OperationId, u64, String)>,
    /// The JWTs' `jti`s spent, so that none is admitted again past an import.
    pub spent: Vec<Spent>,
    /// The certificates given a token, so that a CRL read past an import still denies their keys.
    pub certificates: Vec<SeenCertificate>,
}

/// The tokens of one Authority Plane and their lists: the only way its code records, reads and
/// revokes them.
///
/// A call holds one complete rule: what it checks and what it writes are never two calls a
/// caller could interleave. A read answers what a committed transition left.
pub trait TokenStore: Send + Sync + std::fmt::Debug {
    /// A number that rises with every change and never otherwise: a token issued, a status
    /// changed, a list retired. How many it rises by is the backend's.
    fn revision(&self) -> Result<u64, TokenError>;

    /// Records a token for `draft`, issued at `now`: its `jti` and the list entry its status is
    /// read from, the next of the counter of one of the open lists. A list is opened, when fewer
    /// than [`OPEN_LISTS`] are, in the same change. Never raises the tokens' revision: issues run
    /// side by side. A draft obtained with a JWT spends its `jti` in the same change, once
    /// across every replica: [`TokenError::Replayed`] when it is spent and unexpired,
    /// [`TokenError::Saturated`] when its source holds [`MAX_SPENT_PER_SOURCE`], and nothing is
    /// written. A draft obtained with a certificate a CRL may revoke records it in the same
    /// change, unless its source holds it: [`TokenError::CertificatesSaturated`] when the source
    /// holds [`MAX_CERTIFICATES_PER_SOURCE`] others, and nothing is written.
    fn issue(&self, draft: TokenDraft, now: u64) -> Result<IssuedToken, TokenError>;

    /// Whether the `jti` of a JWT of `issuer` may be spent at `now` through `source`, the Identity
    /// Source that admits it, `<tenant>/<name>`, as [`Self::issue`] judges it.
    fn spending(
        &self,
        source: &str,
        issuer: &str,
        jti: &str,
        now: u64,
    ) -> Result<Spending, TokenError>;

    /// Records `certificates` beside no token, unjudged: as many as a test needs, where a token
    /// each would take it minutes. On a volume they are in memory alone.
    #[cfg(any(test, feature = "test-support"))]
    fn seed(&self, certificates: Vec<SeenCertificate>);

    /// The certificates recorded that `listed` names, by their CA and their serial, and that have
    /// not ended at `now`: each once, by source and certificate. Whose CRL may revoke them is the
    /// caller's to judge.
    fn certificates(&self, listed: &Listed, now: u64) -> Result<Vec<SeenCertificate>, TokenError>;

    /// How many certificates that have not ended at `now` each source records, by source: what its
    /// bound counts. A source that records none is not there.
    fn certificates_recorded(&self, now: u64) -> Result<BTreeMap<String, u64>, TokenError>;

    /// Marks every live token `matches` selects `INVALID` at `now`, inside the operation
    /// `applying` names when one does. Answers how many changed: one `INVALID` already is left.
    fn invalidate(
        &self,
        applying: Option<&Applying<'_>>,
        matches: &dyn Fn(&IssuedToken) -> bool,
        by: &str,
        now: u64,
    ) -> Result<usize, TokenError>;

    /// Retires every list whose entries are all drawn and whose tokens have all expired at
    /// `now`, forgetting them, and forgets the certificates that have ended and the `jti`s spent
    /// that ended `spent_kept` seconds ago ([`spent_kept`]). Answers the lists retired.
    fn retire_expired(&self, by: &str, now: u64, spent_kept: u64) -> Result<usize, TokenError>;

    /// Retires every list, open or not, at `now`, and forgets the tokens they hold: what a `dr`
    /// restore does before the restored Authority Plane issues again (`req1-iam-community.md`
    /// Restore and clone: a `dr` of the Authority Plane opens new status lists, and no list entry
    /// is drawn twice). The Host lost may have drawn entries of the snapshot's open lists after
    /// it, so none of them is drawn from again, and the next token opens a new list; their tokens
    /// no longer verify, the restore having retired the `tokens` key set that signed them.
    /// The certificates recorded stay: a CRL read past the restore still denies their keys.
    /// Answers how many it retired: none when run again.
    fn retire_every_list(&self, by: &str, now: u64) -> Result<usize, TokenError>;

    /// Forgets every token of `tenant`, the tenant its `sub` names, once each is
    /// [`DELETED_TENANT_TOKENS_KEPT`] past its expiry at `now`, until when a Plane may accept it,
    /// and on a volume the tenant's `tokens/` directory whole: the last step of deleting a
    /// tenant (`req1-iam-community.md` Tenants on the volume; D-885). Until then it forgets
    /// nothing, since a revoked token's row is what its status list entry is read from on
    /// PostgreSQL, and the same on a volume. Refused while a token of the tenant is neither
    /// revoked `INVALID` nor expired: a credential is revoked before it is forgotten. The
    /// certificates recorded are the space's own, and stay until they end. Answers how many
    /// tokens it forgot.
    fn remove_tenant(&self, tenant: Tenant, now: u64) -> Result<usize, TokenError>;

    /// The token `jti` names, while the store holds it.
    fn token(&self, jti: &[u8; 16]) -> Result<Option<IssuedToken>, TokenError>;

    /// Every token not yet expired at `now`, newest first.
    fn live_tokens(&self, now: u64) -> Result<Vec<IssuedToken>, TokenError>;

    /// The list `list_id` names, as it stands.
    fn list(&self, list_id: &[u8; 16]) -> Result<Option<ListView>, TokenError>;

    /// Every list's id.
    fn list_ids(&self) -> Result<Vec<[u8; 16]>, TokenError>;

    /// The revision of `list_id`'s last change, without its entries.
    fn changed_at(&self, list_id: &[u8; 16]) -> Result<Option<u64>, TokenError>;

    /// The revision `operation_id` produced and what it named, when the store holds it: what
    /// recovery of the mutation journal reads.
    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, TokenError>;
}

/// The tokens, as recovery of the mutation journal sees them.
pub struct Recovering<'a>(pub &'a dyn TokenStore);

impl Domain for Recovering<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        _target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        // A store that cannot be asked stops the recovery: the engine never records as failed an
        // operation its domain may have applied (decision E17).
        Ok(self
            .0
            .operation(operation_id)
            .map_err(|error| error.to_string())?
            .map(|(revision, named)| Observed {
                revision,
                target: Some(named),
            }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn ids_read_as_uuids() {
        let text = Uuid::from_bytes([0xab; 16]).to_string();
        assert_eq!(parse_id(&text), Some([0xab; 16]));
        assert_eq!(parse_id("../x"), None);
        assert_eq!(parse_id(&text.replace('-', "")), None);
    }
}
