// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the trust fetcher read, stored (`req1-iam-community.md` The bundle: an endpoint or a fixed
//! root, Lock): a change of the authorities, which takes the tokens' revision row exclusively,
//! raises the authorities' revision, revokes what the new material revokes and publishes the
//! authorities again, so every Plane gets the new roots. The network fetch ran before, never under
//! the row.
//!
//! | Material | Never back (SEC-013)                                                                |
//! | -------- | ----------------------------------------------------------------------------------- |
//! | bundle   | a lower `spiffe_sequence` refused; the same one with other roots refused, the held bundle kept; the same bundle read again only refreshes it once half its `max_age` has passed |
//! | CRL      | signed by an anchor of the authority; issued before the held one refused; another one issued at the same time refused; the same one read again changes nothing |

use permguard_core::idempotency::Idempotency;
use permguard_host::operations::mutation::Applied;

use super::attestations::{pem_block, pem_of, state_failure};
use super::{Authority, actions};
use crate::accounts::AccountsError;
use crate::authorities::{self, BUNDLE_MAX_AGE, Fetched, State, Trusted};
use crate::fetcher::{Due, Read};
use crate::state::{Item, Written};
use permguard_host::x509;

/// What storing a fetch did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kept {
    /// The material changed, and every token it revokes is revoked.
    Stored { revoked: u64 },
    /// What was read is what is held, and fresh enough.
    Unchanged,
    /// The authority changed meanwhile, or is gone: what was read is of no use.
    Stale,
}

/// The material `held` keeps once `read` is taken at `now`, under `authority`; `None` when it
/// changes nothing. Refused when it goes back, or changes at the same version.
pub fn merged(authority: &Trusted, read: &Read, now: u64) -> Result<Option<Fetched>, String> {
    let held = authority.fetched.clone();
    match read {
        Read::Bundle(bundle) => {
            let roots: Vec<String> = bundle.roots.iter().map(|der| pem_of(der)).collect();
            if let Some(held) = &held
                && let Some(sequence) = held.sequence
            {
                if bundle.sequence < sequence {
                    return Err(format!(
                        "the bundle's spiffe_sequence {} is below the one held, {sequence}: a \
                         bundle never goes back",
                        bundle.sequence
                    ));
                }
                let same_roots = held
                    .roots
                    .iter()
                    .map(|pem| x509::pem_certificates(pem))
                    .collect::<Result<Vec<_>, _>>()
                    .map(|roots| roots.concat())
                    .is_ok_and(|held| held == bundle.roots);
                if bundle.sequence == sequence {
                    if !same_roots {
                        return Err(format!(
                            "the bundle changed at the spiffe_sequence held, {sequence}: the held \
                             one is kept"
                        ));
                    }
                    let max_age = authority
                        .bundle()
                        .and_then(|bundle| bundle.max_age)
                        .unwrap_or(BUNDLE_MAX_AGE);
                    if now.saturating_sub(held.at) < max_age / 2 {
                        return Ok(None);
                    }
                }
            }
            Ok(Some(Fetched {
                at: now,
                roots,
                sequence: Some(bundle.sequence),
                refresh_hint: bundle.refresh_hint,
                crl: None,
            }))
        }
        Read::Crl(der) => {
            let anchors = authority.anchors_der()?;
            if !anchors
                .iter()
                .any(|anchor| x509::revoked_serials(der, anchor).is_some())
            {
                return Err("the CRL is not signed by an anchor of its authority".to_owned());
            }
            let (issued, _) =
                x509::crl_times(der).ok_or_else(|| "the CRL's dates do not read".to_owned())?;
            if let Some(held_pem) = held.as_ref().and_then(|held| held.crl.as_deref()) {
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
            Ok(Some(Fetched {
                at: now,
                roots: Vec::new(),
                sequence: None,
                refresh_hint: None,
                crl: Some(crl_pem(der)),
            }))
        }
    }
}

/// A CRL's DER, as one PEM block.
fn crl_pem(der: &[u8]) -> String {
    pem_block("X509 CRL", der)
}

impl Authority {
    /// The fetches of every `active` authority that reads its material from an address, as each
    /// stands now.
    pub fn fetch_due(&self) -> Result<Vec<Due>, String> {
        let held = self.authorities.all().map_err(|error| error.to_string())?;
        let mut due = Vec::new();
        for authority in held
            .iter()
            .filter(|authority| authority.state == State::Active)
        {
            if let Some(fetch) = Due::of(authority)? {
                due.push(fetch);
            }
        }
        Ok(due)
    }

    /// Stores `read`, what the fetcher read for `fetched_from`, the authority as it stood when the
    /// fetch was planned: a change of the authorities, recorded as a security mutation with the
    /// authority whole before and after, revoking what it revokes, the authorities published
    /// again. Nothing is kept when the authority's source changed meanwhile.
    pub fn keep_fetched(&self, fetched_from: &Trusted, read: Read) -> Result<Kept, String> {
        let now = self.now();
        let key = fetched_from.key();
        let principal = self.own.to_string();
        let source = Due::of(fetched_from)?.map(|due| due.url);
        let (kept, _) = self
            .transact(
                &principal,
                authorities::DOMAIN,
                "authority.attestations.fetch",
                actions::AUTHORITY_FETCHED,
                &Idempotency::default(),
                &(&key, now),
                &key,
                || Ok(()),
                |applying| {
                    let held = self.authorities.all().map_err(state_failure)?;
                    let unchanged = || {
                        Ok(Applied {
                            revision: self.authorities.revision().map_err(state_failure)?,
                            target: Some(key.clone()),
                            value: Kept::Stale,
                        })
                    };
                    let Some(before) = held.iter().find(|held| held.key() == key).cloned() else {
                        return unchanged();
                    };
                    let current = Due::of(&before)
                        .map_err(|why| {
                            permguard_host::operations::mutation::Failure::Refused(
                                AccountsError::Invalid(why),
                            )
                        })?
                        .map(|due| due.url);
                    if before.state != State::Active
                        || current != source
                        || before.spiffe != fetched_from.spiffe
                        || before.anchors != fetched_from.anchors
                    {
                        return unchanged();
                    }
                    let Some(material) = merged(&before, &read, now).map_err(|why| {
                        permguard_host::operations::mutation::Failure::Refused(
                            AccountsError::Conflict(why),
                        )
                    })?
                    else {
                        return Ok(Applied {
                            revision: self.authorities.revision().map_err(state_failure)?,
                            target: Some(key.clone()),
                            value: Kept::Unchanged,
                        });
                    };
                    let after = Trusted {
                        fetched: Some(material),
                        ..before.clone()
                    };
                    let all: Vec<Trusted> = held
                        .iter()
                        .map(|held| {
                            if held.key() == key {
                                after.clone()
                            } else {
                                held.clone()
                            }
                        })
                        .collect();
                    let denied = self.crl_denials(&all, now)?;
                    self.record_authorities(
                        applying,
                        &principal,
                        &[(Some(&before), &after)],
                        None,
                        &denied,
                    )?;
                    self.deny_keys(applying, &denied, &principal, now)?;
                    let revision = self
                        .authorities
                        .change(
                            Some(applying),
                            vec![Written::put(after.clone())],
                            &principal,
                            now,
                        )
                        .map_err(state_failure)?;
                    let revoked = self.revoke_moved(&all, &[], &principal, now)?;
                    Ok(Applied {
                        revision: revision.revision,
                        target: Some(key.clone()),
                        value: Kept::Stored {
                            revoked: revoked.count,
                        },
                    })
                },
                |_| Ok(Kept::Stored { revoked: 0 }),
            )
            .map_err(|refusal| format!("{refusal:?}"))?;
        if let Kept::Stored { revoked } = kept {
            tracing::info!(
                event.name = "authority.material_fetched",
                component = crate::COMPONENT,
                authority = %key,
                tokens_revoked = revoked,
                "the trust material an authority's endpoint serves is read and published"
            );
            self.follow_authorities();
        }
        Ok(kept)
    }
}
