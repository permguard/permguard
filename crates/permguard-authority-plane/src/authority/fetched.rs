// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the trust fetcher read, stored (`req1-iam-community.md` The bundle: an endpoint or a fixed
//! root, Lock): a change of the Identity Sources, made in its turn among the tokens
//! ([`crate::issuing`]), which raises the sources' revision, revokes what the new material revokes
//! and publishes the sources again, so every Plane gets the new roots. The network fetch ran
//! before, never in the turn.
//!
//! | Material | Never back (SEC-013)                                                                |
//! | -------- | ----------------------------------------------------------------------------------- |
//! | bundle   | a lower `spiffe_sequence` refused; the same one with other roots refused, the held bundle kept; the same bundle read again only refreshes it once half its `max_age` has passed |
//! | CRL      | a full CRL, never a delta or an indirect one, within its bound; signed by an anchor of the source or by the intermediate its entry's `issuer` names, never unsigned; issued before the held one refused; another one issued at the same time refused; the same one read again changes nothing |
//! | JWKS     | the keys that count, whole; the same keys read again only refresh it once half its `jwks.max_age` has passed; a key no longer in it revokes every token its JWTs obtained (SEC-065) |
//!
//! A bundle is kept only if its roots keep the rule One CA, one source, as a write of them would
//! ([`check::fetched_roots`]): otherwise the bundle held serves, and the source keeps why, its
//! `material.refused`, recorded as any change of it and shown by `get`, until a bundle is kept
//! again.
//!
//! A CRL there is no room for, in the document every Host reads or in its source's audit record, is
//! not kept either, and the source keeps why the same way; but it revokes what it lists: the key of
//! each certificate given a token is denied, and its tokens end (Revocation, Certificate revoked).
//!
//! A fetch that fails, its answer refused, unreachable or past its bounds, or what it read not
//! kept, is recorded on its source the same way, `material.fetch_failed` by the address it reads,
//! with why and since when, once for each reason ([`Authority::keep_failed`]); the next fetch of
//! that address kept, or its material held read again unchanged, clears it (SEC-072).
//!
//! A create or an update of an `oidc` source that leaves it `active` with no JWKS held, its issuer,
//! JWKS URL or algorithms new, is followed by one fetch of its JWKS, kept the same way, and its
//! answer says what was read or why nothing was ([`FirstJwks`], `crate::fetcher::answer_jwks`).

use permguard_authority_contract::management::{IdentitySourceAnswer, Jwks};
use permguard_core::idempotency::Idempotency;
use permguard_host::operations::mutation::{Applied, Applying, Failure};

use super::Authority;
use super::ChangeError;
use super::identity_sources::{backend_failure, jwks_view, stated};
use crate::fetcher::{Due, Read};
use crate::identity_sources::check;
use crate::identity_sources::settings::{
    self, FailedFetch, Material, OidcSettings, RefusedMaterial, SpiffeSettings, X509Settings,
    crl_pem, pem_of,
};
use crate::identity_sources::{DOMAIN, IdentitySource, OIDC, SourceState, actions};
use crate::ports::IdentitySourcesChange;
use crate::revocations::{Revoked, Standing};
use permguard_host_core::x509;

/// What storing a fetch did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kept {
    /// The material changed, and every token it revokes is revoked.
    Stored { revoked: u64 },
    /// What was read is what is held, and fresh enough.
    Unchanged,
    /// The source changed meanwhile, or is gone: what was read is of no use.
    Stale,
    /// A bundle whose roots another source holds, or of whose chain another tenant's holds a CA
    /// (One CA, one source), or a CRL there is no room for, whose certificates are revoked all the
    /// same: the one held serves, and why is kept on the source, as a failing fetch it is, its
    /// `fetch_failed` of that address, and for a bundle its `refused`.
    Refused(String),
}

/// Why what a fetch read was not kept, by who refused it: its own checks, which the same answer
/// fails again, or the platform, which may store it the next time. Its `Display` is the sentence
/// any wire may carry, the same either way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotKept {
    /// The answer's checks refused it: a bundle that goes back or changed at the sequence held, a
    /// CRL its source's anchors did not sign, issued before the one held or past its bound,
    /// material past what a Host reads.
    Refused(String),
    /// The platform did not store it: its state did not answer, did not read, or did not commit.
    Failed(String),
}

impl NotKept {
    /// The sentence any wire may carry.
    pub fn reason(&self) -> &str {
        match self {
            Self::Refused(reason) | Self::Failed(reason) => reason,
        }
    }
}

impl std::fmt::Display for NotKept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

/// What a refusal of storing a fetch says on any wire: its sentence, never its internal detail,
/// which the log alone carries, naming the source `key`.
fn unkept(key: &str, refusal: &super::Refusal) -> String {
    if let Some(error) = refusal.error()
        && let Some(detail) = error.internal_detail()
    {
        tracing::warn!(
            event.name = "authority.fetch_unkept",
            component = crate::COMPONENT,
            identity_source = %key,
            error = %error,
            detail = %detail,
            "what the fetcher read, or why it failed, could not be stored on its source"
        );
    }
    refusal.message().to_owned()
}

/// What follows a create or an update of a source for its JWKS (`req1-iam-community.md` Register
/// an `oidc` issuer as an Identity Source, `create`).
#[derive(Debug)]
pub enum FirstJwks {
    /// Nothing to read: the JWKS in force answers, or why none is read; none for another kind.
    Answered(Option<Jwks>),
    /// An `active` `oidc` source that holds no JWKS: its one fetch.
    Read(Box<Due>),
}

/// Checks a CRL read from `url` for `source`, as the source's entry of that `url` states it: a
/// full CRL within its bound, signed by an anchor of the source or by the intermediate its entry's
/// `issuer` names, never one nothing the source holds signed.
fn check_crl(source: &IdentitySource, url: &str, der: &[u8]) -> Result<(), String> {
    let settings: X509Settings = settings::read(&source.settings)?;
    let entry = settings
        .crl
        .iter()
        .find(|crl| crl.url.as_deref() == Some(url))
        .ok_or_else(|| format!("the source reads no CRL at `{url}`"))?;
    entry.check(der, &settings.anchor.der()?)
}

/// The material `source` keeps once `read`, fetched from `url`, is taken at `now`; `None` when it
/// changes nothing. Refused when it goes back, or changes at the same version.
pub fn merged(
    source: &IdentitySource,
    url: &str,
    read: &Read,
    now: u64,
) -> Result<Option<Material>, String> {
    let mut material = Material::of(source)?;
    match read {
        Read::Bundle(bundle) => {
            let roots: Vec<String> = bundle.roots.iter().map(|der| pem_of(der)).collect();
            if let Some(sequence) = material.sequence {
                if bundle.sequence < sequence {
                    return Err(format!(
                        "the bundle's spiffe_sequence {} is below the one held, {sequence}: a \
                         bundle never goes back",
                        bundle.sequence
                    ));
                }
                let same_roots = material.roots_der().is_ok_and(|held| held == bundle.roots);
                // A bundle dropped leaves its sequence alone: the same one is taken again.
                if bundle.sequence == sequence && !material.roots.is_empty() {
                    if !same_roots {
                        return Err(format!(
                            "the bundle changed at the spiffe_sequence held, {sequence}: the held \
                             one is kept"
                        ));
                    }
                    let held: SpiffeSettings = settings::read(&source.settings)?;
                    let max_age = held
                        .bundle
                        .map(|bundle| bundle.max_age())
                        .unwrap_or(settings::BUNDLE_MAX_AGE);
                    let at = material.bundle_at.unwrap_or_default();
                    if now.saturating_sub(at) < max_age / 2 {
                        return Ok(None);
                    }
                }
            }
            material.bundle_at = Some(now);
            material.roots = roots;
            material.sequence = Some(bundle.sequence);
            material.refresh_hint = bundle.refresh_hint;
            Ok(Some(material))
        }
        Read::Crl(der) => {
            check_crl(source, url, der)?;
            let (issued, _) =
                x509::crl_times(der).ok_or_else(|| "the CRL's dates do not read".to_owned())?;
            if let Some(held_pem) = material.crls.get(url) {
                let held_der = x509::pem_crl(held_pem)?;
                if held_der == *der {
                    return Ok(None);
                }
                let (held_issued, _) = x509::crl_times(&held_der)
                    .ok_or_else(|| "the held CRL's dates do not read".to_owned())?;
                if issued < held_issued {
                    return Err(format!(
                        "the CRL was issued at {issued}, before the one held, at {held_issued}: \
                         a CRL never goes back"
                    ));
                }
                if issued == held_issued {
                    return Err(format!(
                        "another CRL issued at {issued}, when the one held was: the held one is \
                         kept"
                    ));
                }
            }
            if let Some(floor) = material.crl_floors.get(url)
                && issued < *floor
            {
                return Err(format!(
                    "the CRL was issued at {issued}, before the last one read there, at {floor}: a \
                     CRL never goes back"
                ));
            }
            material.crls.insert(url.to_owned(), crl_pem(der));
            material.crl_floors.remove(url);
            Ok(Some(material))
        }
        Read::Jwks {
            keys,
            max_age,
            discovered,
        } => {
            let same = material.keys == *keys
                && material.jwks_uri == *discovered
                && material.jwks_max_age == *max_age;
            if same && let Some(at) = material.jwks_at {
                let held: OidcSettings = settings::read(&source.settings)?;
                if now.saturating_sub(at) < held.max_age()? / 2 {
                    return Ok(None);
                }
            }
            material.jwks_at = Some(now);
            material.keys.clone_from(keys);
            material.jwks_uri.clone_from(discovered);
            material.jwks_max_age = *max_age;
            Ok(Some(material))
        }
    }
}

/// What was read and is not kept ([`Authority::refuse_read`]).
struct Unkept<'a> {
    /// The source as it stands.
    before: &'a IdentitySource,
    /// What the fetcher read for it before.
    held: Material,
    url: &'a str,
    why: String,
    /// Whether it is a bundle, which the source keeps as its `refused` too.
    bundle: bool,
    /// What it revokes all the same: the standing it gives, and the keys it denies.
    revoking: Option<(Standing, Vec<Revoked>)>,
}

impl Authority {
    /// What follows `answer`, a create or an update of a source of `tenant` committed, for its
    /// JWKS: an `active` `oidc` source holding none, as a create leaves it and an update of its
    /// issuer, JWKS URL or algorithms, is read once now; one holding a JWKS answers it, and a
    /// disabled one why none is read until it is enabled.
    pub fn first_jwks(&self, tenant: &str, answer: &IdentitySourceAnswer) -> FirstJwks {
        let body = &answer.identity_source;
        if body.kind != OIDC {
            return FirstJwks::Answered(None);
        }
        let now = self.now();
        let held = self
            .tenant(tenant)
            .and_then(|tenant| self.source_of(tenant, &body.name));
        let source = match held {
            Ok(Some(source)) => source,
            Ok(None) => return FirstJwks::Answered(None),
            Err(refusal) => {
                let code = refusal.code();
                let unread = self.tenant(tenant).ok().and_then(|tenant| {
                    stated(body, tenant, SourceState::Active, now)
                        .ok()
                        .and_then(|source| jwks_view(&source, now))
                });
                return FirstJwks::Answered(unread.map(|view| Jwks {
                    not_fetched: Some(format!(
                        "the source is committed and could not be read back ({code}): the \
                         fetcher reads its JWKS"
                    )),
                    ..view
                }));
            }
        };
        if source.state != SourceState::Active {
            return FirstJwks::Answered(jwks_view(&source, now).map(|view| Jwks {
                not_fetched: Some(format!(
                    "the source is {}: its JWKS is read once it is enabled",
                    source.state.as_str()
                )),
                ..view
            }));
        }
        let holds = Material::of(&source).is_ok_and(|material| material.jwks_at.is_some());
        if holds {
            return FirstJwks::Answered(jwks_view(&source, now));
        }
        match Due::of(&source) {
            Ok(due) => match <[Due; 1]>::try_from(due) {
                Ok([due]) => FirstJwks::Read(Box::new(due)),
                Err(_) => FirstJwks::Answered(jwks_view(&source, now)),
            },
            Err(why) => FirstJwks::Answered(jwks_view(&source, now).map(|view| Jwks {
                not_fetched: Some(why),
                ..view
            })),
        }
    }

    /// Keeps what the one fetch of `due` read, as the fetcher keeps it, and answers the JWKS in
    /// force; when it read nothing, or what it read is refused, why, the source committed all the
    /// same.
    pub fn kept_first_jwks(&self, due: &Due, read: Result<Read, String>) -> Option<Jwks> {
        let now = self.now();
        let unread = |why: String| {
            jwks_view(&due.source, now).map(|view| Jwks {
                not_fetched: Some(why),
                ..view
            })
        };
        let read = match read {
            Ok(read) => read,
            Err(why) => return unread(why),
        };
        match self.keep_fetched(&due.source, &due.url, read) {
            Ok(Kept::Stale) => unread(
                "the source changed while its JWKS was read: the fetcher reads it".to_owned(),
            ),
            Ok(Kept::Refused(why)) => unread(why),
            Ok(Kept::Stored { .. } | Kept::Unchanged) => {
                match self.source_of(due.source.tenant, &due.source.name) {
                    Ok(Some(source)) => jwks_view(&source, now),
                    _ => unread("the JWKS is kept and could not be read back".to_owned()),
                }
            }
            Err(not_kept) => unread(not_kept.to_string()),
        }
    }

    /// The fetches of every `active` source that reads its material from an address, as each
    /// stands now.
    pub fn fetch_due(&self) -> Result<Vec<Due>, String> {
        let held = self
            .identity_sources
            .all()
            .map_err(|error| error.to_string())?;
        let mut due = Vec::new();
        for source in held
            .iter()
            .filter(|source| source.state == SourceState::Active)
        {
            due.extend(Due::of(source)?);
        }
        Ok(due)
    }

    /// Stores `read`, what the fetcher read from `url` for `fetched_from`, the source as it stood
    /// when the fetch was planned: a change of the sources, recorded as a security mutation with
    /// the source whole before and after, revoking what it revokes, the sources published again.
    /// Nothing is kept when the source changed meanwhile. A bundle another source holds a root of,
    /// or a CA of whose chain another tenant's holds, is refused, and why is recorded on the
    /// source the same way, once for each reason, the bundle held serving; the next bundle kept,
    /// or the one held read again, clears it. A failed fetch of `url` the source keeps is cleared
    /// the same way, by what is read from `url` kept or read again unchanged (SEC-072). A CRL that
    /// passes its checks and has no room is refused the same way, once what it lists is revoked.
    /// What is not kept says whether the answer's checks refused it or the platform did not store
    /// it.
    pub fn keep_fetched(
        &self,
        fetched_from: &IdentitySource,
        url: &str,
        read: Read,
    ) -> Result<Kept, NotKept> {
        let now = self.now();
        let reference = fetched_from.reference();
        let key = reference.key();
        let principal = self.own.to_string();
        // Whether the answer's own checks refused it, set where they do, so a refusal of the
        // change tells them from the platform's failures, which share their codes.
        let refused = std::cell::Cell::new(false);
        let (kept, _) = self
            .transact(
                &principal,
                DOMAIN,
                "authority.identity-sources.fetch",
                actions::FETCHED,
                &Idempotency::default(),
                &(&key, url, now),
                &key,
                || Ok(()),
                |applying| {
                    refused.set(false);
                    let checked = |why: String| {
                        refused.set(true);
                        Failure::Refused(ChangeError::Conflict(why))
                    };
                    let held = self.identity_sources.all().map_err(backend_failure)?;
                    let unchanged = |value: Kept| {
                        Ok(Applied {
                            revision: self.identity_sources.revision().map_err(backend_failure)?,
                            target: Some(key.clone()),
                            value,
                        })
                    };
                    let Some(before) = held
                        .iter()
                        .find(|held| held.reference() == reference)
                        .cloned()
                    else {
                        return unchanged(Kept::Stale);
                    };
                    if before.state != SourceState::Active
                        || before.settings != fetched_from.settings
                    {
                        return unchanged(Kept::Stale);
                    }
                    let held_material = Material::of(&before)
                        .map_err(|why| Failure::Refused(ChangeError::Invalid(why)))?;
                    let material = match merged(&before, url, &read, now).map_err(checked)? {
                        Some(material) => material,
                        // The material held, read again: whatever was refused before is no longer
                        // served, and the address answers again.
                        None if held_material.refused.is_some()
                            || held_material.fetch_failed.contains_key(url) =>
                        {
                            held_material.clone()
                        }
                        None => return unchanged(Kept::Unchanged),
                    };
                    let mut fetch_failed = material.fetch_failed.clone();
                    fetch_failed.remove(url);
                    let with = |material: Material| {
                        material
                            .kept()
                            .map(|material| IdentitySource {
                                material,
                                ..before.clone()
                            })
                            .map_err(|why| Failure::Refused(ChangeError::Invalid(why)))
                    };
                    let after = with(Material {
                        refused: None,
                        fetch_failed,
                        ..material
                    })?;
                    let all: Vec<IdentitySource> = held
                        .iter()
                        .map(|held| {
                            if held.reference() == reference {
                                after.clone()
                            } else {
                                held.clone()
                            }
                        })
                        .collect();
                    // A bundle's roots keep One CA, one source, or the bundle held serves and the
                    // source keeps why.
                    if matches!(read, Read::Bundle(_))
                        && let Err(why) = check::fetched_roots(&after, &all, &self.kinds)
                    {
                        return self.refuse_read(
                            applying,
                            &principal,
                            Unkept {
                                before: &before,
                                held: held_material,
                                url,
                                why,
                                bundle: true,
                                revoking: None,
                            },
                            now,
                        );
                    }
                    // Past what a Host reads, or what its record takes, the material is refused and
                    // the last good one serves, as for any failing fetch: its own source only.
                    let identities = self.identities.all().map_err(|error| {
                        Failure::Refused(ChangeError::Unavailable(error.to_string()))
                    })?;
                    let no_room = self
                        .fits_published((&held, &identities), (&all, &identities))
                        .and_then(|()| crate::identity_sources::fits_its_record(&after))
                        .err();
                    if let Some(why) = &no_room
                        && !matches!(read, Read::Crl(_))
                    {
                        return Err(checked(why.clone()));
                    }
                    let (standing, denied) = self.denials(&all, now)?;
                    if let Some(why) = no_room {
                        return self.refuse_read(
                            applying,
                            &principal,
                            Unkept {
                                before: &before,
                                held: held_material,
                                url,
                                why,
                                bundle: false,
                                revoking: Some((standing, denied)),
                            },
                            now,
                        );
                    }
                    self.record_sources(
                        applying,
                        &principal,
                        &[(Some(&before), &after)],
                        None,
                        &denied,
                    )?;
                    self.deny_keys(applying, &denied, &principal, now)?;
                    let revision = self
                        .identity_sources
                        .change(
                            Some(applying),
                            IdentitySourcesChange {
                                written: vec![after.clone()],
                                removed: Vec::new(),
                            },
                            &principal,
                            now,
                        )
                        .map_err(backend_failure)?;
                    let revoked = self.revoke_standing(&standing, &principal, now)?;
                    Ok(Applied {
                        revision,
                        target: Some(key.clone()),
                        value: Kept::Stored {
                            revoked: revoked.count,
                        },
                    })
                },
                |_| Ok(Kept::Stored { revoked: 0 }),
            )
            .map_err(|refusal| {
                let reason = unkept(&key, &refusal);
                if refused.get() {
                    NotKept::Refused(reason)
                } else {
                    NotKept::Failed(reason)
                }
            })?;
        if let Kept::Stored { revoked } = &kept {
            tracing::info!(
                event.name = "authority.material_fetched",
                component = crate::COMPONENT,
                identity_source = %key,
                tokens_revoked = revoked,
                "the trust material a source's address serves is read and published"
            );
            self.follow_identity_sources();
        }
        Ok(kept)
    }

    /// Keeps of `unkept` why it is not kept, as a failed fetch of its address, and as its `refused`
    /// for a bundle, each once for its reason, and what it revokes. Nothing is written when the
    /// source says it already and nothing is left to revoke.
    fn refuse_read(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        unkept: Unkept<'_>,
        now: u64,
    ) -> Result<Applied<Kept>, Failure<ChangeError>> {
        let Unkept {
            before,
            held: mut marking,
            url,
            why,
            bundle,
            revoking,
        } = unkept;
        let mut marked = false;
        if bundle
            && marking
                .refused
                .as_ref()
                .is_none_or(|refused| refused.reason != why)
        {
            marking.refused = Some(RefusedMaterial {
                at: now,
                reason: why.clone(),
            });
            marked = true;
        }
        let reason = FailedFetch::reason_of(&why);
        if marking
            .fetch_failed
            .get(url)
            .is_none_or(|failed| failed.reason != reason)
        {
            marking
                .fetch_failed
                .insert(url.to_owned(), FailedFetch { at: now, reason });
            marked = true;
        }
        let after = IdentitySource {
            material: marking
                .kept()
                .map_err(|why| Failure::Refused(ChangeError::Invalid(why)))?,
            ..before.clone()
        };
        // A source whose record has no room for why keeps what it says, and what is revoked is
        // revoked all the same: the log tells why.
        let written: Vec<IdentitySource> = (marked
            && crate::identity_sources::fits_its_record(&after).is_ok())
        .then_some(after)
        .into_iter()
        .collect();
        let (standing, denied) = revoking.unzip();
        let denied = denied.unwrap_or_default();
        if !written.is_empty() || !denied.is_empty() {
            let changes: Vec<_> = written.iter().map(|after| (Some(before), after)).collect();
            self.record_sources(applying, principal, &changes, None, &denied)?;
            self.deny_keys(applying, &denied, principal, now)?;
        }
        if !written.is_empty() {
            self.identity_sources
                .change(
                    Some(applying),
                    IdentitySourcesChange {
                        written,
                        removed: Vec::new(),
                    },
                    principal,
                    now,
                )
                .map_err(backend_failure)?;
        }
        if let Some(standing) = standing {
            let revoked = self.revoke_standing(&standing, principal, now)?;
            if revoked.count > 0 || !denied.is_empty() {
                tracing::info!(
                    event.name = "authority.crl_unkept_revokes",
                    component = crate::COMPONENT,
                    identity_source = %before.reference(),
                    keys_denied = denied.len(),
                    tokens_revoked = revoked.count,
                    "a CRL there is no room for is not kept, and what it lists is revoked"
                );
            }
        }
        Ok(Applied {
            revision: self.identity_sources.revision().map_err(backend_failure)?,
            target: Some(before.reference().key()),
            value: Kept::Refused(why),
        })
    }

    /// Records on `fetched_from`, the source as it stood when the fetch was planned, that its fetch
    /// of `url` failed, `reason` why: its answer refused, unreachable or past its bounds, or what
    /// it read not kept (SEC-072). A change of the sources, recorded as a security mutation with
    /// the source whole before and after, `material.fetch_failed` of `url` holding why, within
    /// [`settings::MAX_FAILED_FETCH_REASON`], and since when; the material held serves, and
    /// nothing is revoked or published again, since no Host reads why a fetch failed.
    ///
    /// [`Kept::Stored`] once written; [`Kept::Unchanged`], writing nothing, when the source keeps
    /// a failure of `url` for this reason already, so a fetch failing again on its schedule writes
    /// nothing; [`Kept::Stale`] when the source changed meanwhile, is gone, or is not `active`.
    pub fn keep_failed(
        &self,
        fetched_from: &IdentitySource,
        url: &str,
        reason: &str,
    ) -> Result<Kept, String> {
        let now = self.now();
        let reference = fetched_from.reference();
        let key = reference.key();
        let principal = self.own.to_string();
        let reason = FailedFetch::reason_of(reason);
        let (kept, _) = self
            .transact(
                &principal,
                DOMAIN,
                "authority.identity-sources.fetch",
                actions::FETCHED,
                &Idempotency::default(),
                &(&key, url, now, &reason),
                &key,
                || Ok(()),
                |applying| {
                    let held = self.identity_sources.all().map_err(backend_failure)?;
                    let unchanged = |value: Kept| {
                        Ok(Applied {
                            revision: self.identity_sources.revision().map_err(backend_failure)?,
                            target: Some(key.clone()),
                            value,
                        })
                    };
                    let Some(before) = held
                        .iter()
                        .find(|held| held.reference() == reference)
                        .cloned()
                    else {
                        return unchanged(Kept::Stale);
                    };
                    if before.state != SourceState::Active
                        || before.settings != fetched_from.settings
                    {
                        return unchanged(Kept::Stale);
                    }
                    let mut material = Material::of(&before)
                        .map_err(|why| Failure::Refused(ChangeError::Invalid(why)))?;
                    if material
                        .fetch_failed
                        .get(url)
                        .is_some_and(|failed| failed.reason == reason)
                    {
                        return unchanged(Kept::Unchanged);
                    }
                    material.fetch_failed.insert(
                        url.to_owned(),
                        FailedFetch {
                            at: now,
                            reason: reason.clone(),
                        },
                    );
                    let marked = IdentitySource {
                        material: material
                            .kept()
                            .map_err(|why| Failure::Refused(ChangeError::Invalid(why)))?,
                        ..before.clone()
                    };
                    self.record_sources(
                        applying,
                        &principal,
                        &[(Some(&before), &marked)],
                        None,
                        &[],
                    )?;
                    let revision = self
                        .identity_sources
                        .change(
                            Some(applying),
                            IdentitySourcesChange {
                                written: vec![marked],
                                removed: Vec::new(),
                            },
                            &principal,
                            now,
                        )
                        .map_err(backend_failure)?;
                    Ok(Applied {
                        revision,
                        target: Some(key.clone()),
                        value: Kept::Stored { revoked: 0 },
                    })
                },
                |_| Ok(Kept::Stored { revoked: 0 }),
            )
            .map_err(|refusal| unkept(&key, &refusal))?;
        Ok(kept)
    }
}
