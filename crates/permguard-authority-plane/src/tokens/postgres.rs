// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`TokenStore`]: a row a token, a row a list, the elements of a
//! token beside it, every row keyed by the Authority Plane's space, as a volume keeps them under
//! `spaces/<plane_id>/data/` (`req1-iam-community.md` Tenants on the volume): each token under
//! the tenant its `sub` names, `platform` for a Host or a Plane ([`super::tenant_of`]),
//! the lists, which every Plane reads, at the space's root.
//!
//! | Rule of the contract                              | Kept by                                        |
//! | ------------------------------------------------- | ---------------------------------------------- |
//! | an entry is never drawn again in its list         | the list's counter, and the unique key of its entries |
//! | up to [`OPEN_LISTS`] lists are open               | the count read again under the lock one is opened under |
//! | `INVALID` is terminal                             | the statement that changes a status            |
//! | a list's tokens are forgotten with it             | the tokens' foreign key                        |
//! | the revision rises with every change              | one row, raised in the transaction of a change |
//! | a JWT's `jti` is spent once an issuer, [`MAX_SPENT_PER_SOURCE`] unexpired a source at most | a row each, the space's own, keyed by its issuer and its `jti` and naming its source, written in the token's transaction under a lock of its issuer's and one of its source's |
//! | a certificate that a CRL may revoke is kept once a source, [`MAX_CERTIFICATES_PER_SOURCE`] a source at most | a row each, the space's own, written in the transaction of its first token under a lock of its source's; the next tokens read it and write none |
//!
//! A list is not kept as its bits: it is the status of the tokens that drew its entries, read
//! when the list is asked for. Every change of a status raises the tokens' revision row, in the
//! turn of a change, so a list's `changed_at` is never behind a change another transaction
//! committed first.
//!
//! An issue runs in the turn of the issues, beside the others and at `READ COMMITTED`, and every
//! other write here in the turn of a change, alone ([`crate::issuing`]): what an issue meets is
//! another issue, and nothing else. What two issues must agree on, each judges by a statement that
//! follows a lock, and so reads what the one before it committed. Every issue takes its locks in
//! this order and holds them to its end, so none waits for one that waits for it:
//!
//! | Order | Lock                                         | Taken by an issue                                    | What it then judges                   |
//! | ----- | -------------------------------------------- | ---------------------------------------------------- | ------------------------------------- |
//! | 1     | [`crate::issuing::TABLE`], `ROW SHARE`       | every one, its first statement                       | nothing a change writes moves         |
//! | 2     | the source of a certificate                  | one on a certificate its source does not hold        | the certificate, its source's bound   |
//! | 3     | the issuer of a JWT                          | one on a JWT                                         | the `jti`, whichever source admits it |
//! | 4     | the source of a JWT                          | one on a JWT                                         | its source's bound                    |
//! | 5     | the opening of a list                        | one that finds fewer than [`OPEN_LISTS`] open        | how many are open                     |
//! | 6     | the row of a list                            | every one                                            | the list's next entry                 |
//!
//! The opening of a list is waited for only when no list is open, and a list's row only when every
//! open one is held. Two things keep the sixth lock in order, since an issue may wait for several
//! rows before one gives it an entry. A row is locked before it is judged, so one found closed by
//! then, waited for or not, stays locked: each choice runs under a savepoint, gone back to when it
//! gives nothing. And the rows waited for in one choice are waited for by `list_id`, every issue in
//! the same order.
//!
//! Nothing is kept in memory. A token is issued inside the unit of work its caller holds, and a
//! status is changed inside the operation's transaction.

use std::collections::{BTreeMap, BTreeSet};

use permguard_authority_contract::published::RuleForm;
use permguard_authority_contract::status::BITS;
use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_core::identifier::{PermguardId, Tenant, Uuid};
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::{OperationId, PlaneId};
use permguard_objects::status_list::{ENTRIES, StatusList};
use permguard_postgres::{Database, DbError, Failure, SqlError, Unit, scope_key};

use super::files::random;
use super::{
    DELETED_TENANT_TOKENS_KEPT, IssuedToken, ListView, Listed, MAX_CERTIFICATES_PER_SOURCE,
    MAX_SPENT_PER_SOURCE, OPEN_LISTS, SeenCertificate, Spending, Spent, TokenDraft, TokenError,
    TokenStore, status,
};
use crate::identity_sources::Subject;
use crate::issuing;

/// The tokens of the Authority Plane's space `plane` of one database.
#[derive(Debug, Clone)]
pub struct PostgresTokens {
    database: Database,
    plane: PlaneId,
}

impl From<DbError> for TokenError {
    fn from(error: DbError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

fn held_wrong(what: &str) -> Failure<TokenError> {
    Failure::Refused(TokenError::Unavailable(format!(
        "the tokens hold {what} that does not read"
    )))
}

fn id(bytes: Vec<u8>, what: &str) -> Result<[u8; 16], Failure<TokenError>> {
    bytes.try_into().map_err(|_| held_wrong(what))
}

/// A Permguard ID a row holds as its text.
fn identifier(text: String, what: &str) -> Result<PermguardId, Failure<TokenError>> {
    PermguardId::parse(&text).map_err(|_| held_wrong(what))
}

fn unsigned(value: i64, what: &str) -> Result<u64, Failure<TokenError>> {
    u64::try_from(value).map_err(|_| held_wrong(what))
}

fn kept(value: u64) -> Result<i64, Failure<TokenError>> {
    i64::try_from(value).map_err(|_| {
        Failure::Refused(TokenError::Invalid(
            "a time past what the store keeps".to_owned(),
        ))
    })
}

/// Raises the space's tokens' revision by one and answers it: the change it counts is this
/// unit's.
fn raise(unit: &Unit, plane: &[u8]) -> Result<i64, SqlError> {
    Ok(unit
        .query_one(
            "UPDATE permguard_authority_revisions SET revision = revision + 1
             WHERE plane_id = $1 AND store = 'tokens' RETURNING revision",
            &[&plane],
        )?
        .get(0))
}

/// The tokens of the space `$1` that `condition` selects, newest first, each with its elements in
/// their order.
fn tokens(
    unit: &Unit,
    condition: &str,
    parameters: &[&(dyn permguard_postgres::ToSql + Sync)],
) -> Result<Vec<IssuedToken>, Failure<TokenError>> {
    let rows = unit.query(
        &format!(
            "SELECT t.jti, t.list_id, t.entry, t.subject, t.audience, t.identity_source,
                    t.anchor, t.certificate, t.key, t.issued_at, t.expires_at, t.status,
                    d.actions, d.selector, t.serial, t.source_subject_form, t.source_subject
             FROM permguard_authority_tokens t
             LEFT JOIN permguard_authority_token_details d
                 ON d.plane_id = t.plane_id AND d.tenant = t.tenant AND d.jti = t.jti
             WHERE t.plane_id = $1 AND {condition}
             ORDER BY t.jti DESC, d.position"
        ),
        parameters,
    )?;
    let mut found: Vec<IssuedToken> = Vec::new();
    for row in rows {
        let jti = id(row.get(0), "a token's id")?;
        if found.last().is_none_or(|last| last.jti != jti) {
            let draft = TokenDraft {
                subject: identifier(row.get(3), "a token's subject")?,
                audience: identifier(row.get(4), "a token's audience")?,
                details: Vec::new(),
                identity_source: row.get(5),
                anchor: row.get(6),
                certificate: row.get(7),
                key: row.get(8),
                serial: row.get(14),
                source_subject: source_subject(row.get(15), row.get(16))?,
                expires_at: unsigned(row.get(10), "a time")?,
                spent: None,
                seen: None,
            };
            let mut token = IssuedToken::of(
                draft,
                jti,
                id(row.get(1), "a list's id")?,
                u64::try_from(row.get::<_, i32>(2)).map_err(|_| held_wrong("an entry"))?,
                unsigned(row.get(9), "a time")?,
            );
            token.status =
                u8::try_from(row.get::<_, i16>(11)).map_err(|_| held_wrong("a status"))?;
            found.push(token);
        }
        if let (Some(actions), Some(selector), Some(token)) = (
            row.get::<_, Option<Vec<String>>>(12),
            row.get::<_, Option<String>>(13),
            found.last_mut(),
        ) {
            token.details.push(AuthorizationDetail {
                actions: actions.into_iter().collect(),
                selector: Selector::parse(&selector).map_err(|_| held_wrong("a selector"))?,
            });
        }
    }
    Ok(found)
}

/// The subject a token's row holds, its form and its value: both or neither.
fn source_subject(
    form: Option<String>,
    value: Option<String>,
) -> Result<Option<Subject>, Failure<TokenError>> {
    match (form, value) {
        (None, None) => Ok(None),
        (Some(form), Some(value)) => RuleForm::named(&form)
            .map(|form| Some(Subject { form, value }))
            .ok_or_else(|| held_wrong("a subject's form")),
        _ => Err(held_wrong("a subject without its form")),
    }
}

/// Writes `token`'s row and its elements, under the tenant its subject names.
fn insert(unit: &Unit, plane: &[u8], token: &IssuedToken) -> Result<(), Failure<TokenError>> {
    let entry = i32::try_from(token.index)
        .map_err(|_| Failure::Refused(TokenError::Invalid("an entry".into())))?;
    let tenant = token.subject.tenant().to_string();
    unit.execute(
        "INSERT INTO permguard_authority_tokens
             (jti, list_id, entry, subject, audience, identity_source, anchor, certificate, key,
              issued_at, expires_at, status, serial, plane_id, tenant, source_subject_form,
              source_subject)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        &[
            &token.jti.as_slice(),
            &token.list_id.as_slice(),
            &entry,
            &token.subject.to_string(),
            &token.audience.to_string(),
            &token.identity_source,
            &token.anchor,
            &token.certificate,
            &token.key,
            &kept(token.issued_at)?,
            &kept(token.expires_at)?,
            &i16::from(token.status),
            &token.serial,
            &plane,
            &tenant,
            &token
                .source_subject
                .as_ref()
                .map(|subject| subject.form.as_str()),
            &token
                .source_subject
                .as_ref()
                .map(|subject| subject.value.as_str()),
        ],
    )?;
    for (position, detail) in token.details.iter().enumerate() {
        unit.execute(
            "INSERT INTO permguard_authority_token_details
                 (jti, position, actions, selector, plane_id, tenant)
             VALUES ($1, $2, $3, $4, $5, $6)",
            &[
                &token.jti.as_slice(),
                &(position as i32),
                &detail.actions.iter().cloned().collect::<Vec<String>>(),
                &detail.selector.to_string(),
                &plane,
                &tenant,
            ],
        )?;
    }
    Ok(())
}

/// Whether the `jti` of a JWT of `issuer` may be spent through `source` at `now`, in `unit`: what
/// [`TokenStore::issue`] judges under the locks of its issuer and its source, and
/// [`TokenStore::spending`] reads.
fn spending_in(
    unit: &Unit,
    plane: &[u8],
    source: &str,
    issuer: &str,
    jti: &str,
    now: u64,
) -> Result<Spending, Failure<TokenError>> {
    let row = unit.query_one(
        "SELECT
             (SELECT count(*) FROM permguard_authority_assertions
              WHERE plane_id = $1 AND source = $2 AND until > $5),
             (SELECT count(*) FROM permguard_authority_assertions
              WHERE plane_id = $1 AND issuer = $3 AND jti = $4 AND until > $5)",
        &[&plane, &source, &issuer, &jti, &kept(now)?],
    )?;
    let (unexpired, spent): (i64, i64) = (row.get(0), row.get(1));
    Ok(if spent > 0 {
        Spending::Spent
    } else if usize::try_from(unexpired).unwrap_or(usize::MAX) >= MAX_SPENT_PER_SOURCE {
        Spending::Full
    } else {
        Spending::Unspent
    })
}

/// The scope of `what`, rows of `table` in the space `plane`.
fn scope_of(table: &str, plane: &[u8], what: &str) -> String {
    format!("{table} {} {what}", permguard_core::encoding::hex(plane))
}

/// Takes the lock of `what`, rows of `table` in the space `plane`, held until the unit ends: the
/// next statement of an issue, which is `READ COMMITTED`, reads what the unit it waited for
/// committed.
fn lock(unit: &Unit, table: &str, plane: &[u8], what: &str) -> Result<(), Failure<TokenError>> {
    unit.execute(
        &format!("SELECT pg_advisory_xact_lock({})", scope_key("$1")),
        &[&scope_of(table, plane, what)],
    )?;
    Ok(())
}

/// Spends `spent` at `now` in `unit`, under a lock of its issuer's, then one of its source's:
/// refused when it is spent and unexpired or its source full. Two replicas never admit one `jti`,
/// whichever source admits it, nor take a source past its bound: of two that would, the second
/// waits for the first and reads what it wrote. The write refuses a `jti` unexpired too, so one is
/// spent once whoever holds which lock (D-053). An expired row of the same `jti` takes its new end
/// and source; the others are forgotten with the lists that expire
/// ([`TokenStore::retire_expired`]).
fn spend(unit: &Unit, plane: &[u8], spent: &Spent, now: u64) -> Result<(), Failure<TokenError>> {
    let table = "permguard_authority_assertions";
    lock(unit, table, plane, &format!("issuer {}", spent.issuer))?;
    lock(unit, table, plane, &format!("source {}", spent.source))?;
    match spending_in(unit, plane, &spent.source, &spent.issuer, &spent.jti, now)? {
        Spending::Unspent => {}
        Spending::Spent => return Err(Failure::Refused(TokenError::Replayed)),
        Spending::Full => return Err(Failure::Refused(TokenError::Saturated)),
    }
    let written = unit.execute(
        "INSERT INTO permguard_authority_assertions AS held (plane_id, issuer, jti, until, source)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (plane_id, issuer, jti)
         DO UPDATE SET until = EXCLUDED.until, source = EXCLUDED.source WHERE held.until <= $6",
        &[
            &plane,
            &spent.issuer,
            &spent.jti,
            &kept(spent.until)?,
            &spent.source,
            &kept(now)?,
        ],
    )?;
    if written == 0 {
        return Err(Failure::Refused(TokenError::Replayed));
    }
    Ok(())
}

/// Records `seen` at `now` in `unit`, unless its source holds it, which one read by its key says
/// and writes nothing. Two replicas never take a source past its bound: of two that add one, the
/// second waits for the first at the lock of the source, and reads what it added, the same
/// certificate among them.
fn record(
    unit: &Unit,
    plane: &[u8],
    seen: &SeenCertificate,
    now: u64,
) -> Result<(), Failure<TokenError>> {
    let held = || {
        unit.query_opt(
            "SELECT 1 FROM permguard_authority_certificates
             WHERE plane_id = $1 AND source = $2 AND certificate = $3",
            &[&plane, &seen.source, &seen.certificate],
        )
        .map(|row| row.is_some())
    };
    if held()? {
        return Ok(());
    }
    lock(
        unit,
        "permguard_authority_certificates",
        plane,
        &format!("source {}", seen.source),
    )?;
    if held()? {
        return Ok(());
    }
    let others: i64 = unit
        .query_one(
            "SELECT count(*) FROM permguard_authority_certificates
             WHERE plane_id = $1 AND source = $2 AND until > $3",
            &[&plane, &seen.source, &kept(now)?],
        )?
        .get(0);
    if usize::try_from(others).unwrap_or(usize::MAX) >= MAX_CERTIFICATES_PER_SOURCE {
        return Err(Failure::Refused(TokenError::CertificatesSaturated));
    }
    insert_certificate(unit, plane, seen)
}

/// Writes the row of `seen`, unless it is held.
fn insert_certificate(
    unit: &Unit,
    plane: &[u8],
    seen: &SeenCertificate,
) -> Result<(), Failure<TokenError>> {
    unit.execute(
        "INSERT INTO permguard_authority_certificates
             (plane_id, source, certificate, issuer_key, serial, key, until)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (plane_id, source, certificate) DO NOTHING",
        &[
            &plane,
            &seen.source,
            &seen.certificate,
            &seen.issuer_key,
            &seen.serial,
            &seen.key,
            &kept(seen.until)?,
        ],
    )?;
    Ok(())
}

impl PostgresTokens {
    /// The tokens of the space `plane` of `database`, whose schema is this build's and whose rows
    /// of the space are made ([`crate::state::postgres::open_space`]).
    pub fn new(database: Database, plane: PlaneId) -> Self {
        Self { database, plane }
    }

    fn plane(&self) -> &[u8] {
        self.plane.as_bytes()
    }

    /// Runs `work`, which only reads, in the unit of work this thread is inside, and in a
    /// transaction of its own otherwise.
    fn within<T>(
        &self,
        work: impl Fn(&Unit) -> Result<T, Failure<TokenError>>,
    ) -> Result<T, TokenError> {
        self.database.transaction(work)?
    }

    /// Runs `work`, which writes, in the turn of a change: the one the unit of work this thread is
    /// inside holds, and one of its own otherwise. A unit that holds none is refused.
    fn change<T>(
        &self,
        work: impl Fn(&Unit) -> Result<T, Failure<TokenError>>,
    ) -> Result<T, TokenError> {
        self.database.transaction_in_turn(issuing::CHANGE, work)?
    }
}

/// How often an issue chooses a list again, the one it waited for filled meanwhile, before it says
/// that none gives an entry. Each time another issue drew the last entry of a list, one in
/// [`ENTRIES`], so a second is already rare.
const CHOICES: usize = 16;

/// Draws the next entry of an open list of the space `plane` in `unit`, for a token that expires at
/// `expires_at`: the first of a list it opens, when fewer than [`OPEN_LISTS`] are, and one of a
/// list chosen at random otherwise. Answers the list and the entry.
fn draw(
    unit: &Unit,
    plane: &[u8],
    expires_at: u64,
    now: u64,
) -> Result<([u8; 16], u64), Failure<TokenError>> {
    for _ in 0..CHOICES {
        if let Some(opened) = open_one(unit, plane, expires_at, now)? {
            return Ok((opened, 0));
        }
        for held in [Held::PassedOver, Held::WaitedFor] {
            unit.mark(CHOICE)?;
            if let Some(drawn) = draw_from(unit, plane, expires_at, held)? {
                return Ok(drawn);
            }
            // With the locks of the lists it found closed.
            unit.back_to(CHOICE)?;
        }
    }
    Err(Failure::Refused(TokenError::Unavailable(format!(
        "no open status list gave an entry in {CHOICES} choices"
    ))))
}

/// Opens a list of the space `plane` when fewer than [`OPEN_LISTS`] are, counted again under the
/// lock one is opened under, its first entry drawn for a token that expires at `expires_at`: no
/// other issue sees it before this one ends. Answers the list, or `None` when none was opened:
/// while another issue opens one, this one goes on with the lists there are, and waits for it only
/// when there is none.
fn open_one(
    unit: &Unit,
    plane: &[u8],
    expires_at: u64,
    now: u64,
) -> Result<Option<[u8; 16]>, Failure<TokenError>> {
    let table = "permguard_authority_lists";
    let count = || -> Result<usize, Failure<TokenError>> {
        let open: i64 = unit
            .query_one(
                "SELECT count(*) FROM permguard_authority_lists WHERE plane_id = $1 AND open",
                &[&plane],
            )?
            .get(0);
        Ok(usize::try_from(open).unwrap_or(usize::MAX))
    };
    let open = count()?;
    if open >= OPEN_LISTS {
        return Ok(None);
    }
    if open == 0 {
        lock(unit, table, plane, OPENING)?;
    } else {
        let taken: bool = unit
            .query_one(
                &format!("SELECT pg_try_advisory_xact_lock({})", scope_key("$1")),
                &[&scope_of(table, plane, OPENING)],
            )?
            .get(0);
        if !taken {
            return Ok(None);
        }
    }
    if count()? >= OPEN_LISTS {
        return Ok(None);
    }
    let list_id = *Uuid::v7(
        now.saturating_mul(1000),
        random().map_err(Failure::Refused)?,
    )
    .as_bytes();
    let revision: i64 = unit
        .query_one(
            "SELECT revision FROM permguard_authority_revisions
             WHERE plane_id = $1 AND store = 'tokens'",
            &[&plane],
        )?
        .get(0);
    unit.execute(
        "INSERT INTO permguard_authority_lists
             (list_id, open, drawn, latest_expiry, changed_at, plane_id)
         VALUES ($1, true, 1, $2, $3, $4)",
        &[&list_id.as_slice(), &kept(expires_at)?, &revision, &plane],
    )?;
    Ok(Some(list_id))
}

/// What the lock a list is opened under is of.
const OPENING: &str = "opening";

/// The savepoint one choice of a list runs under.
const CHOICE: &str = "choice";

/// What is done of a list another issue holds.
#[derive(Debug, Clone, Copy)]
enum Held {
    /// Another is chosen, at random: the open lists are drawn from alike.
    PassedOver,
    /// Waited for, and then read as that issue left it, the lists by their ids.
    WaitedFor,
}

/// Chooses an open list of the space `plane` and draws its next entry, in one statement: `None`
/// when no open list is left to choose, and the unit may then hold the rows of closed ones.
fn draw_from(
    unit: &Unit,
    plane: &[u8],
    expires_at: u64,
    held: Held,
) -> Result<Option<([u8; 16], u64)>, Failure<TokenError>> {
    let (order, wait) = match held {
        Held::PassedOver => ("random()", "SKIP LOCKED"),
        Held::WaitedFor => ("list_id", ""),
    };
    let drawn = unit.query_opt(
        &format!(
            "UPDATE permguard_authority_lists
             SET drawn = drawn + 1, open = drawn + 1 < $2,
                 latest_expiry = GREATEST(latest_expiry, $3)
             WHERE plane_id = $1 AND list_id = (
                 SELECT list_id FROM permguard_authority_lists
                 WHERE plane_id = $1 AND open
                 ORDER BY {order} LIMIT 1 FOR UPDATE {wait})
             RETURNING list_id, drawn - 1"
        ),
        &[&plane, &(ENTRIES as i32), &kept(expires_at)?],
    )?;
    drawn
        .map(|row| {
            Ok((
                id(row.get(0), "a list's id")?,
                u64::try_from(row.get::<_, i32>(1)).map_err(|_| held_wrong("an entry"))?,
            ))
        })
        .transpose()
}

impl PostgresTokens {
    /// Writes `exported`, as another backend held it, in one transaction: the import of a volume
    /// (iteration 03, WP-27.6), into a database no server is using. Every token keeps its entry
    /// and its status, every list what it drew, and the store its revision; what is already
    /// held refuses.
    pub fn import(&self, exported: &super::Exported) -> Result<(), TokenError> {
        let plane = self.plane();
        self.change(|unit| {
            for list in &exported.lists {
                let drawn = i32::try_from(list.drawn)
                    .map_err(|_| Failure::Refused(TokenError::Invalid("a list's count".into())))?;
                unit.execute(
                    "INSERT INTO permguard_authority_lists
                         (list_id, open, drawn, latest_expiry, changed_at, plane_id)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                    &[
                        &list.list_id.as_slice(),
                        &list.open,
                        &drawn,
                        &kept(list.latest_expiry)?,
                        &kept(list.changed_at)?,
                        &plane,
                    ],
                )?;
            }
            for token in &exported.tokens {
                insert(unit, plane, token)?;
            }
            for spent in &exported.spent {
                unit.execute(
                    "INSERT INTO permguard_authority_assertions
                         (plane_id, issuer, jti, until, source)
                     VALUES ($1, $2, $3, $4, $5)",
                    &[
                        &plane,
                        &spent.issuer,
                        &spent.jti,
                        &kept(spent.until)?,
                        &spent.source,
                    ],
                )?;
            }
            for seen in &exported.certificates {
                insert_certificate(unit, plane, seen)?;
            }
            for (operation, revision, named) in &exported.operations {
                unit.execute(
                    "INSERT INTO permguard_authority_token_operations
                         (operation_id, revision, named, plane_id)
                     VALUES ($1, $2, $3, $4)",
                    &[
                        &operation.as_bytes().as_slice(),
                        &kept(*revision)?,
                        named,
                        &plane,
                    ],
                )?;
            }
            // The revision row is the space's, made at nothing: an import raises it from nothing
            // only.
            let raised = unit.execute(
                "UPDATE permguard_authority_revisions SET revision = $1
                 WHERE plane_id = $2 AND store = 'tokens' AND revision = 0",
                &[&kept(exported.revision)?, &plane],
            )?;
            if raised != 1 {
                return Err(Failure::Refused(TokenError::Invalid(
                    "the tokens were changed here before the import".to_owned(),
                )));
            }
            Ok(())
        })
    }
}

impl TokenStore for PostgresTokens {
    fn revision(&self) -> Result<u64, TokenError> {
        let revision: i64 = self.database.write(|unit| {
            Ok(unit
                .query_one(
                    "SELECT revision FROM permguard_authority_revisions
                     WHERE plane_id = $1 AND store = 'tokens'",
                    &[&self.plane()],
                )?
                .get(0))
        })?;
        Ok(revision.unsigned_abs())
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
        let plane = self.plane();
        self.database.transaction_in_turn(issuing::ISSUE, |unit| {
            if let Some(seen) = &draft.seen {
                record(unit, plane, seen, now)?;
            }
            if let Some(spent) = &draft.spent {
                spend(unit, plane, spent, now)?;
            }
            let (list_id, index) = draw(unit, plane, draft.expires_at, now)?;
            let jti = *Uuid::v7(
                now.saturating_mul(1000),
                random().map_err(Failure::Refused)?,
            )
            .as_bytes();
            let token = IssuedToken::of(draft.clone(), jti, list_id, index, now);
            insert(unit, plane, &token)?;
            Ok(token)
        })?
    }

    fn spending(
        &self,
        source: &str,
        issuer: &str,
        jti: &str,
        now: u64,
    ) -> Result<Spending, TokenError> {
        self.within(|unit| spending_in(unit, self.plane(), source, issuer, jti, now))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::panic)]
    fn seed(&self, certificates: Vec<SeenCertificate>) {
        let column = |of: fn(&SeenCertificate) -> &String| -> Vec<String> {
            certificates.iter().map(|seen| of(seen).clone()).collect()
        };
        let keys: Vec<Option<String>> = certificates.iter().map(|seen| seen.key.clone()).collect();
        let ends: Vec<i64> = certificates.iter().map(|seen| seen.until as i64).collect();
        let sources = column(|seen| &seen.source);
        let thumbprints = column(|seen| &seen.certificate);
        let issuers = column(|seen| &seen.issuer_key);
        let serials = column(|seen| &seen.serial);
        self.change(|unit| {
            unit.execute(
                "INSERT INTO permguard_authority_certificates
                     (plane_id, source, certificate, issuer_key, serial, key, until)
                 SELECT $1, c.source, c.certificate, c.issuer_key, c.serial, c.key, c.until
                 FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[],
                             $7::bigint[])
                      AS c(source, certificate, issuer_key, serial, key, until)
                 ON CONFLICT (plane_id, source, certificate) DO UPDATE SET until = EXCLUDED.until",
                &[
                    &self.plane(),
                    &sources,
                    &thumbprints,
                    &issuers,
                    &serials,
                    &keys,
                    &ends,
                ],
            )?;
            Ok(())
        })
        .unwrap_or_else(|error| panic!("seeded: {error}"));
    }

    fn certificates(&self, listed: &Listed, now: u64) -> Result<Vec<SeenCertificate>, TokenError> {
        self.within(|unit| {
            let mut found = Vec::new();
            for (issuer_key, serials) in listed {
                let serials: Vec<&str> = serials.iter().map(String::as_str).collect();
                // Joined, and not `= ANY`: a CRL lists thousands, and a PostgreSQL before 14 compares
                // each row with every one of them.
                for row in unit.query(
                    "SELECT held.source, held.certificate, held.serial, held.key, held.until
                     FROM unnest($3::text[]) AS listed(serial)
                     JOIN permguard_authority_certificates AS held ON held.serial = listed.serial
                     WHERE held.plane_id = $1 AND held.issuer_key = $2 AND held.until > $4",
                    &[&self.plane(), issuer_key, &serials, &kept(now)?],
                )? {
                    found.push(SeenCertificate {
                        source: row.get(0),
                        certificate: row.get(1),
                        issuer_key: issuer_key.clone(),
                        serial: row.get(2),
                        key: row.get(3),
                        until: unsigned(row.get(4), "a time")?,
                    });
                }
            }
            // In the file backend's order, whatever the database's collation.
            found.sort_by(|one, other| {
                (&one.source, &one.certificate).cmp(&(&other.source, &other.certificate))
            });
            Ok(found)
        })
    }

    fn certificates_recorded(&self, now: u64) -> Result<BTreeMap<String, u64>, TokenError> {
        self.within(|unit| {
            unit.query(
                "SELECT source, count(*) FROM permguard_authority_certificates
                 WHERE plane_id = $1 AND until > $2 GROUP BY source",
                &[&self.plane(), &kept(now)?],
            )?
            .into_iter()
            .map(|row| Ok((row.get(0), unsigned(row.get(1), "a count")?)))
            .collect()
        })
    }

    fn invalidate(
        &self,
        applying: Option<&Applying<'_>>,
        matches: &dyn Fn(&IssuedToken) -> bool,
        _by: &str,
        now: u64,
    ) -> Result<usize, TokenError> {
        let invalid = i16::from(status::INVALID);
        let plane = self.plane();
        self.change(|unit| {
            // The revision row first, raised or not: what this change reads of the tokens is
            // what the change before it left.
            unit.execute(
                "SELECT revision FROM permguard_authority_revisions
                 WHERE plane_id = $1 AND store = 'tokens' FOR UPDATE",
                &[&plane],
            )?;
            // A Plane accepts a token a clock skew past its `exp`: until then it can be
            // revoked, and its list kept.
            let candidates = tokens(
                unit,
                "t.expires_at + $2 > $3 AND t.status <> $4",
                &[&plane, &kept(CLOCK_SKEW)?, &kept(now)?, &invalid],
            )?;
            // Oldest first, as the file backend's journal orders them.
            let marked: Vec<&IssuedToken> = candidates
                .iter()
                .rev()
                .filter(|token| matches(token))
                .collect();
            let Some(first) = marked.first() else {
                return Ok(0);
            };
            let revision = raise(unit, plane)?;
            let jtis: Vec<&[u8]> = marked.iter().map(|token| token.jti.as_slice()).collect();
            // Joined, as the certificates a CRL lists are: a revocation may mark every token.
            unit.execute(
                "UPDATE permguard_authority_tokens AS held SET status = $2
                 FROM unnest($1::bytea[]) AS marked(jti)
                 WHERE held.plane_id = $3 AND held.jti = marked.jti AND held.status <> $2",
                &[&jtis, &invalid, &plane],
            )?;
            let lists: Vec<&[u8]> = marked
                .iter()
                .map(|token| token.list_id.as_slice())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            unit.execute(
                "UPDATE permguard_authority_lists SET changed_at = $2
                 WHERE plane_id = $3 AND list_id = ANY($1)",
                &[&lists, &revision, &plane],
            )?;
            // One operation names its first token: what recovery observes.
            if let Some(applying) = applying {
                unit.execute(
                    "INSERT INTO permguard_authority_token_operations
                         (operation_id, revision, named, plane_id)
                     VALUES ($1, $2, $3, $4)",
                    &[
                        &applying.operation_id().as_bytes().as_slice(),
                        &revision,
                        &Uuid::from_bytes(first.jti).to_string(),
                        &plane,
                    ],
                )?;
            }
            Ok(marked.len())
        })
    }

    fn retire_expired(&self, _by: &str, now: u64, spent_kept: u64) -> Result<usize, TokenError> {
        let plane = self.plane();
        self.change(|unit| {
            let expired = unit.query(
                "SELECT list_id FROM permguard_authority_lists
                 WHERE plane_id = $3 AND NOT open AND latest_expiry + $1 < $2 ORDER BY list_id",
                &[&kept(CLOCK_SKEW)?, &kept(now)?, &plane],
            )?;
            for row in &expired {
                raise(unit, plane)?;
                unit.execute(
                    "DELETE FROM permguard_authority_lists WHERE plane_id = $2 AND list_id = $1",
                    &[&row.get::<_, Vec<u8>>(0), &plane],
                )?;
            }
            // The JWTs' `jti`s that ended long enough ago: an instance whose clock is behind this
            // one's refuses the JWTs by their `exp` too, whatever is kept.
            unit.execute(
                "DELETE FROM permguard_authority_assertions WHERE plane_id = $1 AND until <= $2",
                &[&plane, &kept(now.saturating_sub(spent_kept))?],
            )?;
            // The certificates past their end, which is a clock skew past their `notAfter`.
            unit.execute(
                "DELETE FROM permguard_authority_certificates WHERE plane_id = $1 AND until <= $2",
                &[&plane, &kept(now)?],
            )?;
            Ok(expired.len())
        })
    }

    fn retire_every_list(&self, _by: &str, _now: u64) -> Result<usize, TokenError> {
        let plane = self.plane();
        self.change(|unit| {
            // A list's tokens go with it: their rows reference it.
            let retired = unit.execute(
                "DELETE FROM permguard_authority_lists WHERE plane_id = $1",
                &[&plane],
            )?;
            if retired > 0 {
                raise(unit, plane)?;
            }
            usize::try_from(retired)
                .map_err(|_| Failure::Refused(TokenError::Invalid("a count".into())))
        })
    }

    fn token(&self, jti: &[u8; 16]) -> Result<Option<IssuedToken>, TokenError> {
        self.within(|unit| Ok(tokens(unit, "t.jti = $2", &[&self.plane(), &jti.as_slice()])?.pop()))
    }

    fn remove_tenant(&self, tenant: Tenant, now: u64) -> Result<usize, TokenError> {
        let tenant_text = tenant.to_string();
        // Their elements go with them, by their foreign key; a list entry is read from its row,
        // so a row goes only once no Plane accepts its token, whatever its clock within the skew.
        self.change(|unit| {
            let row = unit.query_one(
                "SELECT count(*) FILTER (WHERE status <> $3 AND expires_at > $4),
                        count(*) FILTER (WHERE expires_at + $5 > $4)
                 FROM permguard_authority_tokens WHERE plane_id = $1 AND tenant = $2",
                &[
                    &self.plane(),
                    &tenant_text,
                    &i16::from(status::INVALID),
                    &kept(now)?,
                    &kept(DELETED_TENANT_TOKENS_KEPT)?,
                ],
            )?;
            let (live, unexpired): (i64, i64) = (row.get(0), row.get(1));
            if live > 0 {
                return Err(Failure::Refused(TokenError::Invalid(format!(
                    "a token of the tenant `{tenant}` is still live: revoke it first"
                ))));
            }
            if unexpired > 0 {
                return Ok(0);
            }
            let removed = unit.execute(
                "DELETE FROM permguard_authority_tokens WHERE plane_id = $1 AND tenant = $2",
                &[&self.plane(), &tenant_text],
            )?;
            Ok(usize::try_from(removed).unwrap_or(usize::MAX))
        })
    }

    fn live_tokens(&self, now: u64) -> Result<Vec<IssuedToken>, TokenError> {
        self.within(|unit| tokens(unit, "t.expires_at > $2", &[&self.plane(), &kept(now)?]))
    }

    fn list(&self, list_id: &[u8; 16]) -> Result<Option<ListView>, TokenError> {
        self.within(|unit| {
            let Some(row) = unit.query_opt(
                "SELECT changed_at FROM permguard_authority_lists
                 WHERE plane_id = $2 AND list_id = $1",
                &[&list_id.as_slice(), &self.plane()],
            )?
            else {
                return Ok(None);
            };
            let mut list = StatusList::new(BITS, ENTRIES)
                .map_err(|error| Failure::Refused(TokenError::Invalid(error.to_string())))?;
            for entry in unit.query(
                "SELECT entry, status FROM permguard_authority_tokens
                 WHERE plane_id = $2 AND list_id = $1 AND status <> 0",
                &[&list_id.as_slice(), &self.plane()],
            )? {
                let index =
                    usize::try_from(entry.get::<_, i32>(0)).map_err(|_| held_wrong("an entry"))?;
                let value =
                    u8::try_from(entry.get::<_, i16>(1)).map_err(|_| held_wrong("a status"))?;
                list.set(index, value).map_err(|_| held_wrong("an entry"))?;
            }
            Ok(Some(ListView {
                list_id: *list_id,
                list,
                changed_at: unsigned(row.get(0), "a revision")?,
            }))
        })
    }

    fn list_ids(&self) -> Result<Vec<[u8; 16]>, TokenError> {
        self.within(|unit| {
            unit.query(
                "SELECT list_id FROM permguard_authority_lists WHERE plane_id = $1
                 ORDER BY list_id",
                &[&self.plane()],
            )?
            .into_iter()
            .map(|row| id(row.get(0), "a list's id"))
            .collect()
        })
    }

    fn changed_at(&self, list_id: &[u8; 16]) -> Result<Option<u64>, TokenError> {
        let changed: Option<i64> = self
            .database
            .write(|unit| {
                unit.query_opt(
                    "SELECT changed_at FROM permguard_authority_lists
                     WHERE plane_id = $2 AND list_id = $1",
                    &[&list_id.as_slice(), &self.plane()],
                )
            })?
            .map(|row| row.get(0));
        Ok(changed.map(i64::unsigned_abs))
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, TokenError> {
        let held = self.database.write(|unit| {
            unit.query_opt(
                "SELECT revision, named FROM permguard_authority_token_operations
                 WHERE plane_id = $2 AND operation_id = $1",
                &[&operation_id.as_bytes().as_slice(), &self.plane()],
            )
        })?;
        Ok(held.map(|row| (row.get::<_, i64>(0).unsigned_abs(), row.get(1))))
    }
}

/// The marks' store beside it: one row a list of the space.
#[derive(Debug, Clone)]
pub struct PostgresMarks {
    database: Database,
    plane: PlaneId,
}

impl PostgresMarks {
    /// The marks of the space `plane` of `database`, whose schema is this build's.
    pub fn new(database: Database, plane: PlaneId) -> Self {
        Self { database, plane }
    }
}

impl crate::marks::MarkStore for PostgresMarks {
    fn held(&self) -> BTreeMap<[u8; 16], u64> {
        // None when the store does not answer, as the contract says of marks that do not read:
        // a list then signed below the mark the database holds is refused by `keep`.
        self.database
            .write(|unit| {
                unit.query(
                    "SELECT list_id, mark FROM permguard_authority_marks WHERE plane_id = $1",
                    &[&self.plane.as_bytes().as_slice()],
                )
            })
            .map(|rows| {
                rows.into_iter()
                    .filter_map(|row| {
                        let list: [u8; 16] = row.get::<_, Vec<u8>>(0).try_into().ok()?;
                        Some((list, u64::try_from(row.get::<_, i64>(1)).ok()?))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn keep(&self, marks: &BTreeMap<[u8; 16], u64>) -> Result<(), String> {
        let plane = self.plane.as_bytes().as_slice();
        self.database
            .write(|unit| {
                // The marks are every instance's: one this instance does not name is another's,
                // and goes only when its list is gone from the tokens.
                let named: Vec<&[u8]> = marks.keys().map(<[u8; 16]>::as_slice).collect();
                unit.execute(
                    "DELETE FROM permguard_authority_marks AS held
                     WHERE held.plane_id = $2 AND NOT (held.list_id = ANY($1)) AND NOT EXISTS (
                         SELECT 1 FROM permguard_authority_lists AS list
                         WHERE list.plane_id = held.plane_id AND list.list_id = held.list_id)",
                    &[&named, &plane],
                )?;
                // A mark only rises. One held above the one named is a list another instance
                // signed past it: this one's list would be refused by every Plane that holds
                // the other's, so it is not signed.
                let mut passed = None;
                for (list, mark) in marks {
                    let mark = i64::try_from(*mark).unwrap_or(i64::MAX);
                    let held: i64 = unit
                        .query_one(
                            "INSERT INTO permguard_authority_marks AS held (list_id, mark, plane_id)
                             VALUES ($1, $2, $3)
                             ON CONFLICT (plane_id, list_id) DO UPDATE
                             SET mark = GREATEST(held.mark, EXCLUDED.mark)
                             RETURNING mark",
                            &[&list.as_slice(), &mark, &plane],
                        )?
                        .get(0);
                    if held > mark {
                        passed = Some(held);
                    }
                }
                Ok(passed)
            })
            .map_err(|error| error.to_string())
            .and_then(|passed| match passed {
                None => Ok(()),
                Some(held) => Err(format!(
                    "another instance signed a list up to {held}, past the mark being kept"
                )),
            })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use permguard_host_postgres::testing::{Cases, server};

    use super::*;
    use crate::marks::MarkStore as _;

    /// The PostgreSQL backend passes the contract's suite, the one the file backend passes.
    #[test]
    fn the_tokens_keep_their_contract_on_postgresql() {
        let Some(server) = server("the_tokens_keep_their_contract_on_postgresql") else {
            return;
        };
        let cases = Cases::with(server, &[crate::database::SCHEMA]).in_turn(issuing::TABLE);
        let fresh = || {
            let database = cases.next();
            let plane = crate::state::postgres::space(&database);
            Arc::new(PostgresTokens::new(database, plane))
        };
        crate::tokens::suite::run(&fresh, &|work| cases.operate(crate::tokens::DOMAIN, work));
    }

    /// Two deployments in one database, a schema each, their Authority Planes of one identifier, as
    /// a copy's is: a token of one waits for no lock of the other's, and opens its own lists.
    #[test]
    fn another_schemas_tokens_hold_none_of_its_locks_on_postgresql() {
        use permguard_host_postgres::testing::scratch_for;

        let test = "another_schemas_tokens_hold_none_of_its_locks_on_postgresql";
        let Some(server) = server(test) else {
            return;
        };
        const NOW: u64 = 1_800_000_000;
        let spent = |jti: usize| Spent {
            source: "platform/corp-idp".to_owned(),
            issuer: "https://idp.acme.com".to_owned(),
            jti: format!("j-{jti}"),
            until: NOW + 360,
        };
        let cases = [0, 1].map(|_| scratch_for(&server, 4, &[crate::database::SCHEMA]));
        let [theirs, ours] = [0, 1].map(|at: usize| {
            let database = (*cases[at].database).clone();
            PostgresTokens::new(database.clone(), crate::state::postgres::space(&database))
        });
        let held = theirs.database.begin().expect("a unit of work");
        for (table, what) in [
            ("permguard_authority_lists", OPENING.to_owned()),
            (
                "permguard_authority_assertions",
                format!("issuer {}", spent(0).issuer),
            ),
            (
                "permguard_authority_assertions",
                format!("source {}", spent(0).source),
            ),
        ] {
            lock(&held, table, theirs.plane(), &what)
                .unwrap_or_else(|_| panic!("the lock of {what}"));
        }
        for at in 0..OPEN_LISTS {
            permguard_core::statement_bound::within(std::time::Duration::from_secs(10), || {
                ours.issue(
                    TokenDraft {
                        subject: crate::tokens::test_id("billing"),
                        audience: crate::tokens::test_id(
                            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
                        ),
                        details: vec![AuthorizationDetail {
                            actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                            selector: Selector::parse("plane/data/*").expect("a selector"),
                        }],
                        expires_at: NOW + 600,
                        spent: Some(spent(at)),
                        ..TokenDraft::default()
                    },
                    NOW,
                )
            })
            .expect("a token, whatever the other deployment holds");
        }
        assert_eq!(ours.list_ids().expect("read").len(), OPEN_LISTS);
        drop(held);
    }

    /// SEC-008 between replicas: two first tokens given at once on one certificate record it once,
    /// and of two new certificates at once, a source with room for one records one and refuses the
    /// other. Both issues wait for the source's lock, past their first look at the certificate, so
    /// what each then judges is what the other wrote.
    #[test]
    fn sec_008_two_replicas_never_take_a_source_past_its_bound_on_postgresql() {
        use permguard_host_postgres::testing::{config, scratch_for};

        let test = "sec_008_two_replicas_never_take_a_source_past_its_bound_on_postgresql";
        let Some(server) = server(test) else {
            return;
        };
        let case = scratch_for(&server, 8, &[crate::database::SCHEMA]);
        let replica = || {
            let database = Database::connect(config(&server, Some(case.schema.clone()), 4))
                .expect("a replica connects");
            PostgresTokens::new(database.clone(), crate::state::postgres::space(&database))
        };
        const NOW: u64 = 1_800_000_000;
        const SOURCE: &str = "platform/acme-ca";
        let seen = |at: usize| SeenCertificate {
            source: SOURCE.to_owned(),
            certificate: format!("x5t-{at}"),
            issuer_key: "a1".repeat(32),
            serial: format!("{at:08x}"),
            key: Some(format!("jkt-{at}")),
            until: NOW + 90 * 86_400,
        };
        let draft = |at: usize| TokenDraft {
            subject: crate::tokens::test_id("billing"),
            audience: crate::tokens::test_id(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
            ),
            details: vec![AuthorizationDetail {
                actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                selector: Selector::parse("plane/data/*").expect("a selector"),
            }],
            expires_at: NOW + 600,
            seen: Some(seen(at)),
            ..TokenDraft::default()
        };
        let stores = [replica(), replica()];
        let most = MAX_CERTIFICATES_PER_SOURCE;
        stores[0].seed((2..most).map(seen).collect());
        let count = || stores[1].certificates_recorded(NOW).expect("read")[SOURCE] as usize;
        assert_eq!(count(), most - 2, "room for two");

        // Issues `first` on one replica and `second` on the other, both at the source's lock before
        // either goes on.
        let race = |first: usize, second: usize| -> Vec<Result<IssuedToken, TokenError>> {
            let held = stores[0].database.begin().expect("a unit of work");
            lock(
                &held,
                "permguard_authority_certificates",
                stores[0].plane(),
                &format!("source {SOURCE}"),
            )
            .unwrap_or_else(|_| panic!("the source's lock"));
            std::thread::scope(|scope| {
                let issues: Vec<_> = stores
                    .iter()
                    .zip([first, second])
                    .map(|(store, at)| {
                        let draft = draft(at);
                        scope.spawn(move || store.issue(draft, NOW))
                    })
                    .collect();
                crate::instances::waiting_for(&stores[0].database, &held, 2);
                drop(held);
                issues
                    .into_iter()
                    .map(|issue| issue.join().expect("an issue ends"))
                    .collect()
            })
        };
        let outcomes = race(most, most);
        assert!(outcomes.iter().all(Result::is_ok), "{outcomes:?}");
        assert_eq!(count(), most - 1, "one certificate, one record");

        let outcomes = race(most + 1, most + 2);
        assert_eq!(
            outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
            1,
            "{outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|outcome| matches!(outcome, Err(TokenError::CertificatesSaturated))),
            "{outcomes:?}"
        );
        assert_eq!(count(), most, "the bound");
    }

    /// SEC-064 between replicas: one JWT presented to two instances over one database at once is
    /// spent by one; a source past its bound is refused `Saturated` while another source of the
    /// same issuer spends (WP-20 security review 2), and its rows past their end are forgotten
    /// with the lists that expire.
    #[test]
    fn sec_064_a_jti_is_spent_once_across_replicas_and_a_full_source_is_refused_on_postgresql() {
        use std::sync::Barrier;

        use permguard_host_postgres::testing::{config, scratch_for};

        let test = "sec_064_a_jti_is_spent_once_across_replicas_and_a_full_source_is_refused_on_postgresql";
        let Some(server) = server(test) else {
            return;
        };
        let case = scratch_for(&server, 8, &[crate::database::SCHEMA]);
        let replica = || {
            let database = Database::connect(config(&server, Some(case.schema.clone()), 4))
                .expect("a replica connects");
            PostgresTokens::new(database.clone(), crate::state::postgres::space(&database))
        };
        const NOW: u64 = 1_800_000_000;
        let draft = |source: &str, issuer: &str, jti: &str| TokenDraft {
            subject: crate::tokens::test_id("lucia"),
            audience: crate::tokens::test_id(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
            ),
            details: vec![AuthorizationDetail {
                actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                selector: Selector::parse("plane/data/*").expect("a selector"),
            }],
            expires_at: NOW + 600,
            spent: Some(Spent {
                source: source.to_owned(),
                issuer: issuer.to_owned(),
                jti: jti.to_owned(),
                until: NOW + 360,
            }),
            ..TokenDraft::default()
        };
        let (first, second) = (replica(), replica());
        for round in 0..4 {
            let jti = format!("j-race-{round}");
            let barrier = Barrier::new(2);
            let outcomes: Vec<Result<IssuedToken, TokenError>> = std::thread::scope(|scope| {
                let running: Vec<_> = [&first, &second]
                    .into_iter()
                    .map(|store| {
                        let (barrier, draft) = (
                            &barrier,
                            draft("platform/corp-idp", "https://idp.acme.com", &jti),
                        );
                        scope.spawn(move || {
                            barrier.wait();
                            store.issue(draft, NOW)
                        })
                    })
                    .collect();
                running
                    .into_iter()
                    .map(|done| done.join().expect("joined"))
                    .collect()
            });
            assert_eq!(
                outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
                1,
                "round {round}: {outcomes:?}"
            );
            assert!(
                outcomes
                    .iter()
                    .any(|outcome| matches!(outcome, Err(TokenError::Replayed))),
                "round {round}"
            );
        }
        let plane = crate::state::postgres::space(&first.database);
        first
            .database
            .write(|unit| {
                unit.execute(
                    "INSERT INTO permguard_authority_assertions
                         (plane_id, issuer, jti, until, source)
                     SELECT $1::bytea, 'https://idp.acme.com', 'seeded-' || n, $2::bigint,
                            '1048293746102938/copied-idp'
                     FROM generate_series(1, $3::bigint) AS n",
                    &[
                        &plane.as_bytes().as_slice(),
                        &i64::try_from(NOW + 600).expect("a time"),
                        &i64::try_from(MAX_SPENT_PER_SOURCE).expect("a count"),
                    ],
                )?;
                Ok(())
            })
            .expect("seeded");
        let (copied, corp) = ("1048293746102938/copied-idp", "https://idp.acme.com");
        assert_eq!(
            second.spending(copied, corp, "j-new", NOW).expect("read"),
            Spending::Full
        );
        assert!(matches!(
            second.issue(draft(copied, corp, "j-new"), NOW),
            Err(TokenError::Saturated)
        ));
        second
            .issue(draft("platform/corp-idp", corp, "j-new"), NOW)
            .expect("another source of the same issuer spends");
        first
            .retire_expired("t", NOW + 601, CLOCK_SKEW)
            .expect("the expired forgotten");
        assert_eq!(
            second
                .spending(copied, corp, "j-other", NOW + 601)
                .expect("read"),
            Spending::Unspent
        );
    }

    /// SEC-064 whatever the locks say (D-053): a `jti` another instance writes between this one's
    /// read and its write is refused `Replayed`, and its row stays the first's; one whose row has
    /// ended meanwhile is spent, and the row takes its new end and source.
    #[test]
    fn sec_064_a_jti_written_since_it_was_read_is_refused_on_postgresql() {
        use permguard_host_postgres::testing::scratch_for;

        let test = "sec_064_a_jti_written_since_it_was_read_is_refused_on_postgresql";
        let Some(server) = server(test) else {
            return;
        };
        const NOW: u64 = 1_800_000_000;
        const ISSUER: &str = "https://idp.acme.com";
        let case = scratch_for(&server, 4, &[crate::database::SCHEMA]);
        let database = (*case.database).clone();
        let store = PostgresTokens::new(database.clone(), crate::state::postgres::space(&database));
        let spent = |source: &str, jti: &str, until: u64| Spent {
            source: source.to_owned(),
            issuer: ISSUER.to_owned(),
            jti: jti.to_owned(),
            until,
        };
        // Writes `first` as an instance that holds none of this one's locks, and spends `second`
        // while it is not yet committed.
        let meanwhile = |first: &Spent, second: Spent| {
            let held = database.begin_read_committed().expect("a unit of work");
            held.execute(
                "INSERT INTO permguard_authority_assertions (plane_id, issuer, jti, until, source)
                 VALUES ($1, $2, $3, $4, $5)",
                &[
                    &store.plane(),
                    &first.issuer,
                    &first.jti,
                    &i64::try_from(first.until).expect("a time"),
                    &first.source,
                ],
            )
            .expect("written");
            std::thread::scope(|scope| {
                let issue = scope.spawn(|| {
                    store.issue(
                        TokenDraft {
                            subject: crate::tokens::test_id("lucia"),
                            audience: crate::tokens::test_id(
                                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
                            ),
                            details: vec![AuthorizationDetail {
                                actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                                selector: Selector::parse("plane/data/*").expect("a selector"),
                            }],
                            expires_at: NOW + 600,
                            spent: Some(second),
                            ..TokenDraft::default()
                        },
                        NOW,
                    )
                });
                crate::instances::waiting_for(&database, &held, 1);
                held.commit().expect("committed");
                issue.join().expect("an issue ends")
            })
        };
        let row = |jti: &str| {
            database
                .write(|unit| {
                    unit.query_one(
                        "SELECT source, until FROM permguard_authority_assertions
                         WHERE plane_id = $1 AND issuer = $2 AND jti = $3",
                        &[&store.plane(), &ISSUER, &jti],
                    )
                    .map(|row| (row.get::<_, String>(0), row.get::<_, i64>(1) as u64))
                })
                .expect("read")
        };

        let (corp, copied) = ("platform/corp-idp", "1048293746102938/copied-idp");
        let refused = meanwhile(
            &spent(copied, "j-live", NOW + 1),
            spent(corp, "j-live", NOW + 360),
        );
        assert!(matches!(refused, Err(TokenError::Replayed)), "{refused:?}");
        assert_eq!(row("j-live"), (copied.to_owned(), NOW + 1));

        meanwhile(
            &spent(copied, "j-ended", NOW),
            spent(corp, "j-ended", NOW + 360),
        )
        .expect("the end of the row has passed");
        assert_eq!(row("j-ended"), (corp.to_owned(), NOW + 360));
    }

    /// SEC-044 between instances: a token is issued in a turn beside the others, the identity read
    /// and the token recorded in it, and a suspension is made in a turn alone, in the operation
    /// that ends the identity's tokens. Whichever instance each reached and however they met, no
    /// token of a suspended identity is left valid, and the suspension is made at once.
    #[test]
    fn sec_044_a_token_issued_while_its_identity_is_suspended_is_never_left_valid_on_postgresql() {
        use std::sync::Barrier;

        use permguard_core::authz::{Selector, operations};
        use permguard_host::composition::MutationHandle;
        use permguard_host::operations::journal::Initiator;
        use permguard_host::operations::mutation::{Applied, Begin, Failure};
        use permguard_host_postgres::testing::{config, scratch_for};

        use crate::identities::local::LocalDirectory;
        use crate::identities::{Identity, IdentityRef, IdentityState};
        use crate::identity_sources::SourceRef;
        use crate::issuing::Issuing;
        use crate::ports::{IdentitiesChange, IdentityDirectory as _};
        use crate::state::postgres::PostgresTable;
        use crate::subject::Subject;

        let test = "sec_044_a_token_issued_while_its_identity_is_suspended_is_never_left_valid_on_postgresql";
        let Some(server) = server(test) else {
            return;
        };
        let case = scratch_for(&server, 8, &[crate::database::SCHEMA]);
        // Two instances: connections, stores, turns and an engine each, over one database.
        let instance = || {
            let database = Database::connect(config(&server, Some(case.schema.clone()), 4))
                .expect("an instance connects");
            let issuing =
                Issuing::Database(database.clone(), crate::state::postgres::space(&database));
            (
                LocalDirectory::new(Arc::new(
                    PostgresTable::<Identity>::of_tenants(
                        database.clone(),
                        crate::state::postgres::space(&database),
                        crate::identities::STORE,
                        crate::layout::tables::IDENTITIES,
                    )
                    .expect("a table of the tenants' data"),
                )),
                PostgresTokens::new(database.clone(), crate::state::postgres::space(&database)),
                issuing
                    .ordering(
                        MutationHandle::over(
                            Arc::new(permguard_host_postgres::testing::engine(database.clone())),
                            crate::identities::DOMAIN,
                        )
                        .in_subsystem(crate::PLANE),
                    )
                    .expect("an engine that gives turns"),
                issuing,
            )
        };
        let (issuer, suspender) = (instance(), instance());
        let scope = AuthorizationDetail {
            actions: [operations::DECISION_EVALUATE.to_owned()].into(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        };
        const ROUNDS: usize = 6;
        const NOW: u64 = 1_800_000_000;
        for round in 0..ROUNDS {
            let name = format!("billing-{round}");
            let reference = IdentityRef {
                tenant: crate::test_account(),
                name: name.clone(),
            };
            let identity = Identity {
                tenant: crate::test_account(),
                name: name.clone(),
                r#type: Some(permguard_core::identifier::TenantType::Application),
                identifier: Subject::parse(&format!(
                    "permguard://acme.com/global/x/1048293746102938/identity-pool/default/workload/{name}"
                ))
                .expect("a key"),
                subject: None,
                sources: vec![SourceRef {
                    tenant: crate::test_account(),
                    name: "corporate-ca".to_owned(),
                }],
                state: IdentityState::Active,
                description: String::new(),
                assignments: Vec::new(),
                created_at: NOW,
                updated_at: NOW,
            };
            issuer
                .0
                .change(
                    None,
                    IdentitiesChange {
                        written: vec![identity.clone()],
                        removed: Vec::new(),
                    },
                    "t",
                    NOW,
                )
                .expect("an identity");
            let barrier = Barrier::new(2);
            std::thread::scope(|threads| {
                // One instance issues a token, the identity read and the token recorded in one
                // transaction, in its turn beside the others.
                threads.spawn(|| {
                    barrier.wait();
                    let (identities, tokens, _, issuing) = &issuer;
                    let _ = issuing.share(|| {
                        let held = identities
                            .get(&reference)
                            .map_err(|error| error.to_string())?;
                        let held = held.ok_or("gone")?;
                        // Long enough for the suspension to end between the read and the
                        // issue, were the turn not held from the one to the other.
                        std::thread::sleep(std::time::Duration::from_millis(40));
                        if held.state == IdentityState::Active {
                            tokens
                                .issue(
                                    TokenDraft {
                                        subject: crate::tokens::test_id(&name),
                                        audience: crate::tokens::test_id(
                                            "permguard://acme.com/global/x/platform/data-plane/y",
                                        ),
                                        details: vec![scope.clone()],
                                        expires_at: NOW + 600,
                                        ..TokenDraft::default()
                                    },
                                    NOW,
                                )
                                .map_err(|error| error.to_string())?;
                        }
                        Ok::<(), String>(())
                    });
                });
                // The other suspends the identity and ends its tokens, in one operation made
                // in its turn alone.
                threads.spawn(|| {
                    barrier.wait();
                    let (identities, tokens, handle, _) = &suspender;
                    handle
                        .run_checked::<(), String>(
                            Begin {
                                domain: crate::identities::DOMAIN,
                                operation: "authority.identities.suspend",
                                action: crate::identities::actions::SUSPENDED,
                                initiator: Initiator::System("test".to_owned()),
                                request: None,
                                target: None,
                            },
                            || Ok(()),
                            |applying| {
                                identities
                                    .change(
                                        Some(applying),
                                        IdentitiesChange {
                                            written: vec![Identity {
                                                state: IdentityState::Suspended,
                                                ..identity.clone()
                                            }],
                                            removed: Vec::new(),
                                        },
                                        "t",
                                        NOW,
                                    )
                                    .map_err(|error| Failure::Indeterminate(error.to_string()))?;
                                tokens
                                    .invalidate(
                                        None,
                                        &|token| token.subject == crate::tokens::test_id(&name),
                                        "t",
                                        NOW,
                                    )
                                    .map_err(|error| Failure::Indeterminate(error.to_string()))?;
                                Ok(Applied {
                                    revision: 0,
                                    target: None,
                                    value: (),
                                })
                            },
                        )
                        .unwrap_or_else(|error| {
                            panic!("round {round}: the suspension answered {error:?}")
                        });
                });
            });
            let held = issuer.0.get(&reference).expect("read").expect("held");
            assert_eq!(held.state, IdentityState::Suspended, "round {round}");
            let left: Vec<_> = issuer
                .1
                .live_tokens(NOW)
                .expect("read")
                .into_iter()
                .filter(|token| {
                    token.subject == crate::tokens::test_id(&name) && token.status == status::VALID
                })
                .collect();
            assert!(
                left.is_empty(),
                "round {round}: a token of a suspended identity is still valid: {left:?}"
            );
        }
    }

    /// The PostgreSQL backend keeps the contract's suite of the marks (E30).
    #[test]
    fn the_postgresql_backend_keeps_the_marks_contract() {
        let Some(server) = server("the_postgresql_backend_keeps_the_marks_contract") else {
            return;
        };
        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        crate::marks::suite::run(&|| {
            let database = cases.next();
            let plane = crate::state::postgres::space(&database);
            std::sync::Arc::new(PostgresMarks::new(database, plane))
        });
    }

    /// The marks are every instance's and only rise: one of a list the tokens still hold stays
    /// whoever keeps the marks, one of a list that is gone is forgotten, and a list another
    /// instance signed past the mark being kept is not signed.
    #[test]
    fn the_marks_are_every_instances_and_only_rise_on_postgresql() {
        let Some(server) = server("the_marks_are_every_instances_and_only_rise_on_postgresql")
        else {
            return;
        };
        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        let database = cases.next();
        let space = crate::state::postgres::space(&database);
        let (one, other) = (
            PostgresMarks::new(database.clone(), space),
            PostgresMarks::new(database.clone(), space),
        );
        assert!(one.held().is_empty());
        // The list 2 is held by the tokens; the list 1 is not.
        database
            .write(|unit| {
                unit.execute(
                    "INSERT INTO permguard_authority_lists
                         (plane_id, list_id, open, drawn, latest_expiry, changed_at)
                     VALUES ($1, $2, false, 0, 0, 0)",
                    &[&space.as_bytes().as_slice(), &[2u8; 16].as_slice()],
                )
            })
            .expect("a list");
        one.keep(&BTreeMap::from([([1; 16], 100), ([2; 16], 200)]))
            .expect("kept");
        assert_eq!(
            other.held(),
            BTreeMap::from([([1; 16], 100), ([2; 16], 200)])
        );
        // Another instance, that never signed the list 2 and signs a third.
        other.keep(&BTreeMap::from([([3; 16], 300)])).expect("kept");
        assert_eq!(
            one.held(),
            BTreeMap::from([([2; 16], 200), ([3; 16], 300)]),
            "the mark of a list the tokens hold stays; the one of a list that is gone goes"
        );
        // Behind on a list another instance signed: the list is not signed, and the mark stays.
        let refused = other.keep(&BTreeMap::from([([2; 16], 150), ([3; 16], 310)]));
        assert!(refused.is_err(), "a mark never goes back: {refused:?}");
        assert_eq!(one.held().get(&[2; 16]), Some(&200));
        // At the mark held, or past it, it is kept.
        other
            .keep(&BTreeMap::from([([2; 16], 200), ([3; 16], 320)]))
            .expect("kept");
        other
            .keep(&BTreeMap::from([([2; 16], 201), ([3; 16], 320)]))
            .expect("kept");
        assert_eq!(one.held(), BTreeMap::from([([2; 16], 201), ([3; 16], 320)]));
    }

    /// The tokens a volume held, read back on PostgreSQL as they were: every token, its entry
    /// and status, every list as its bits and its last change, the revision, the operations and
    /// the marks; the next token draws from the lists carried.
    #[test]
    fn the_tokens_of_a_volume_are_imported_as_they_were() {
        use crate::marks::MarkStore as _;

        let Some(server) = server("the_tokens_of_a_volume_are_imported_as_they_were") else {
            return;
        };
        const NOW: u64 = 1_795_176_000;
        let root =
            std::env::temp_dir().join(format!("pg-authority-tokens-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host_core::storage::dir::Dir::open(&root).expect("a directory");
        let (files, _) = crate::tokens::files::FileTokens::open(
            &dir,
            permguard_host_core::storage::journal::Options::default(),
        )
        .expect("opens");
        let draft = |subject: &str| TokenDraft {
            subject: crate::tokens::test_id(subject),
            audience: crate::tokens::test_id(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
            ),
            details: vec![AuthorizationDetail {
                actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                selector: Selector::parse("plane/data/*").expect("a selector"),
            }],
            identity_source: Some("platform/acme-ca".to_owned()),
            expires_at: NOW + 3_600,
            ..TokenDraft::default()
        };
        let seen = SeenCertificate {
            source: "platform/acme-ca".to_owned(),
            certificate: "x5t".to_owned(),
            issuer_key: "a1".repeat(32),
            serial: "05".to_owned(),
            key: Some("jkt".to_owned()),
            until: NOW + 90 * 86_400,
        };
        let first = files
            .issue(
                TokenDraft {
                    seen: Some(seen.clone()),
                    ..draft("billing")
                },
                NOW,
            )
            .expect("issued");
        let second = files.issue(draft("payroll"), NOW + 1).expect("issued");
        let operating = crate::bench::Operating::new("tokens-import");
        operating.run(crate::tokens::DOMAIN, &mut |applying| {
            files
                .invalidate(
                    Some(applying),
                    &|token| token.jti == first.jti,
                    "operator",
                    NOW + 2,
                )
                .expect("changed");
        });
        let marks = crate::marks::files::FileMarks::new(
            permguard_host_core::storage::dir::Dir::open(&root).expect("a directory"),
        );
        marks
            .keep(&BTreeMap::from([(first.list_id, 7)]))
            .expect("kept");

        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        let database = cases.next();
        let target =
            PostgresTokens::new(database.clone(), crate::state::postgres::space(&database));
        target.import(&files.export()).expect("imported");
        let target_marks =
            PostgresMarks::new(database.clone(), crate::state::postgres::space(&database));
        target_marks.keep(&marks.held()).expect("kept");
        assert_eq!(
            target.revision().expect("read"),
            files.revision().expect("read")
        );
        assert_eq!(
            target
                .certificates(
                    &Listed::from([(seen.issuer_key.clone(), [seen.serial.clone()].into())]),
                    NOW
                )
                .expect("read"),
            vec![seen],
            "a CRL read past the import still finds it"
        );
        for jti in [first.jti, second.jti] {
            assert_eq!(
                target.token(&jti).expect("read"),
                files.token(&jti).expect("read")
            );
        }
        assert_eq!(
            target.live_tokens(NOW).expect("read"),
            files.live_tokens(NOW).expect("read")
        );
        assert_eq!(
            target.list_ids().expect("read"),
            files.list_ids().expect("read")
        );
        let list = |store: &dyn TokenStore| {
            let view = store.list(&first.list_id).expect("read").expect("held");
            (view.list.encode().expect("encodes"), view.changed_at)
        };
        assert_eq!(list(&target), list(files.as_ref()));
        assert_eq!(
            target.changed_at(&first.list_id).expect("read"),
            files.changed_at(&first.list_id).expect("read")
        );
        let exported = files.export();
        assert_eq!(exported.operations.len(), 1);
        for (operation, revision, named) in &exported.operations {
            assert_eq!(
                target.operation(operation).expect("read"),
                Some((*revision, named.clone()))
            );
        }
        assert_eq!(target_marks.held(), marks.held());
        // The next tokens draw from the lists carried, and from new ones while fewer than
        // the lists open at once are, never an entry drawn already; an issue raises no revision.
        let carried = files.revision().expect("read");
        for _ in 0..crate::tokens::OPEN_LISTS {
            let next = target.issue(draft("billing"), NOW + 3).expect("issued");
            assert!(
                (next.list_id, next.index) != (first.list_id, first.index)
                    && (next.list_id, next.index) != (second.list_id, second.index)
            );
        }
        assert_eq!(target.revision().expect("read"), carried);
        let _ = std::fs::remove_dir_all(root);
    }
}
