// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the trust fetcher read, stored (`req1-iam-community.md` The bundle: an endpoint or a fixed
//! root, Lock): a change of the Identity Sources, which takes the tokens' revision row
//! exclusively, raises the sources' revision, revokes what the new material revokes and publishes
//! the sources again, so every Plane gets the new roots. The network fetch ran before, never under
//! the row.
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
//! A create or an update of an `oidc` source that leaves it `active` with no JWKS held, its issuer,
//! JWKS URL or algorithms new, is followed by one fetch of its JWKS, kept the same way, and its
//! answer says what was read or why nothing was ([`FirstJwks`], `crate::fetcher::answer_jwks`).

use permguard_core::idempotency::Idempotency;
use permguard_host::operations::mutation::{Applied, Failure};

use super::Authority;
use super::ChangeError;
use super::identity_sources::{IdentitySourceAnswer, JwksView, backend_failure};
use crate::fetcher::{Due, Read};
use crate::identity_sources::check;
use crate::identity_sources::settings::{
    self, Material, OidcSettings, RefusedMaterial, SpiffeSettings, X509Settings, crl_pem, pem_of,
};
use crate::identity_sources::{DOMAIN, IdentitySource, OIDC, SourceState, actions};
use crate::ports::IdentitySourcesChange;
use permguard_host::x509;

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
    /// (One CA, one source): the one held serves, and why is kept on the source, as a failing
    /// fetch it is.
    Refused(String),
}

/// What follows a create or an update of a source for its JWKS (`req1-iam-community.md` Register
/// an `oidc` issuer as an Identity Source, `create`).
#[derive(Debug)]
pub enum FirstJwks {
    /// Nothing to read: the JWKS in force answers, or why none is read; none for another kind.
    Answered(Option<JwksView>),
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
                if bundle.sequence == sequence {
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
            material.crls.insert(url.to_owned(), crl_pem(der));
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
                let code = match &refusal {
                    super::Refusal::Api(error) => error.code(),
                    super::Refusal::Denied(denial) => denial.code(),
                };
                let unread = self.tenant(tenant).ok().and_then(|tenant| {
                    body.read(tenant, SourceState::Active, now)
                        .ok()
                        .and_then(|source| JwksView::of(&source, now))
                });
                return FirstJwks::Answered(unread.map(|view| JwksView {
                    not_fetched: Some(format!(
                        "the source is committed and could not be read back ({code}): the \
                         fetcher reads its JWKS"
                    )),
                    ..view
                }));
            }
        };
        if source.state != SourceState::Active {
            return FirstJwks::Answered(JwksView::of(&source, now).map(|view| JwksView {
                not_fetched: Some(format!(
                    "the source is {}: its JWKS is read once it is enabled",
                    source.state.as_str()
                )),
                ..view
            }));
        }
        let holds = Material::of(&source).is_ok_and(|material| material.jwks_at.is_some());
        if holds {
            return FirstJwks::Answered(JwksView::of(&source, now));
        }
        match Due::of(&source) {
            Ok(due) => match <[Due; 1]>::try_from(due) {
                Ok([due]) => FirstJwks::Read(Box::new(due)),
                Err(_) => FirstJwks::Answered(JwksView::of(&source, now)),
            },
            Err(why) => FirstJwks::Answered(JwksView::of(&source, now).map(|view| JwksView {
                not_fetched: Some(why),
                ..view
            })),
        }
    }

    /// Keeps what the one fetch of `due` read, as the fetcher keeps it, and answers the JWKS in
    /// force; when it read nothing, or what it read is refused, why, the source committed all the
    /// same.
    pub fn kept_first_jwks(&self, due: &Due, read: Result<Read, String>) -> Option<JwksView> {
        let now = self.now();
        let unread = |why: String| {
            JwksView::of(&due.source, now).map(|view| JwksView {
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
                    Ok(Some(source)) => JwksView::of(&source, now),
                    _ => unread("the JWKS is kept and could not be read back".to_owned()),
                }
            }
            Err(why) => unread(why),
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
    /// or the one held read again, clears it.
    pub fn keep_fetched(
        &self,
        fetched_from: &IdentitySource,
        url: &str,
        read: Read,
    ) -> Result<Kept, String> {
        let now = self.now();
        let reference = fetched_from.reference();
        let key = reference.key();
        let principal = self.own.to_string();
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
                    let material = match merged(&before, url, &read, now)
                        .map_err(|why| Failure::Refused(ChangeError::Conflict(why)))?
                    {
                        Some(material) => material,
                        // The bundle held, read again: whatever was refused before is no longer
                        // served.
                        None if held_material.refused.is_some() => held_material.clone(),
                        None => return unchanged(Kept::Unchanged),
                    };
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
                        if held_material
                            .refused
                            .as_ref()
                            .is_some_and(|refused| refused.reason == why)
                        {
                            return unchanged(Kept::Refused(why));
                        }
                        let marked = with(Material {
                            refused: Some(RefusedMaterial {
                                at: now,
                                reason: why.clone(),
                            }),
                            ..held_material
                        })?;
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
                        return Ok(Applied {
                            revision,
                            target: Some(key.clone()),
                            value: Kept::Refused(why),
                        });
                    }
                    // Past what a Host reads, the material is refused and the last good one
                    // serves, as for any failing fetch: its own source only.
                    let identities = self.identities.all().map_err(|error| {
                        Failure::Refused(ChangeError::Unavailable(error.to_string()))
                    })?;
                    self.fits_published((&held, &identities), (&all, &identities))
                        .map_err(|why| Failure::Refused(ChangeError::Conflict(why)))?;
                    let denied = self.crl_denials(&all, now)?;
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
                    let revoked = self.revoke_standing(&all, &principal, now)?;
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
            .map_err(|refusal| format!("{refusal:?}"))?;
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
}
