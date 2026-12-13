// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane publishes for every Plane (`req1-iam-community.md` Who the server
//! is): its key sets, `tokens` and `trust`, each bound to its Host identity with its purpose and
//! epoch, and its authorities, one document signed with `trust`, never with `tokens`.
//!
//! | Published   | Here                                                                       |
//! | ----------- | -------------------------------------------------------------------------- |
//! | key sets    | [`Authority::keys_document`]: the Host's presentation and each set's statement, as the Host presents them |
//! | authorities | [`Authority::authorities_document`]: `authority_plane`, `revision`, `issued_at`, `expires_at` an hour later, every authority by owner and `id`, and `digest`; signed again on a change of the authorities and at least every 15 minutes |

use std::sync::PoisonError;

use permguard_host::authz::published::{
    self, Authorities, PublishedAuthority, PublishedCrl, REPUBLISH_EVERY,
};
use permguard_host::composition::{AuthoritiesV1, Jws, RingPresentation, Signer};

use super::{Authority, Refusal, unavailable};
use crate::authorities::Trusted;
use crate::key::Key;

/// How often the authorities and their revision are read again when a change lands between the
/// two reads.
const READS: usize = 4;

/// What the Authority Plane publishes with: the `trust` key set that signs the authorities, and
/// the Host's presentation of each key set.
pub struct Publishing {
    pub signer: Signer<AuthoritiesV1>,
    pub tokens: RingPresentation,
    pub trust: RingPresentation,
}

/// The authorities' document last signed.
pub(super) struct Signed {
    revision: u64,
    issued_at: u64,
    compact: String,
}

/// One authority as it is published: its owner, `id`, state, anchors, CRL and prefixes.
fn published_of(authority: &Trusted) -> PublishedAuthority {
    PublishedAuthority {
        owner: authority.owner.clone(),
        id: authority.id.clone(),
        state: authority.state.as_str().to_owned(),
        format: authority.format.clone(),
        anchors: authority.anchors.clone(),
        crl: authority.crl.as_ref().map(|crl| PublishedCrl {
            url: crl.url.clone(),
            pem: crl.pem.clone(),
        }),
        prefixes: authority.prefixes.iter().map(Key::to_string).collect(),
    }
}

impl Authority {
    fn publishing(&self) -> Result<&Publishing, Refusal> {
        self.publishing.as_ref().ok_or_else(|| {
            unavailable(
                "no Host identity presents the Authority Plane's key sets in this deployment",
            )
        })
    }

    /// The key sets' document `GET /authority/v1/keys` answers: the `tokens` set as a JWK set,
    /// and the Host's presentation with the statement of `tokens` and of `trust`, each the keys
    /// of its set and the binding the Host identity signed of them at its epoch.
    pub fn keys_document(&self) -> Result<serde_json::Value, Refusal> {
        let publishing = self.publishing()?;
        let tokens = publishing.tokens.present().map_err(unavailable)?;
        // Read last, the presentation names every identity epoch either binding was signed at.
        let trust = publishing.trust.present().map_err(unavailable)?;
        published::keys_document(&trust.presentation, &tokens.statement, &trust.statement)
            .map_err(unavailable)
    }

    /// The authorities' document `GET /authority/v1/authorities` answers, a compact
    /// `authorities+jwt` signed with `trust`: the one signed last while the authorities'
    /// revision has not moved and for [`REPUBLISH_EVERY`], a new one otherwise, a refresh of
    /// the same revision issued later than the one before it.
    pub fn authorities_document(&self) -> Result<String, Refusal> {
        let now = self.now();
        let mut signed = self
            .published
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let fresh = |revision: u64| {
            signed.as_ref().filter(|held| {
                held.revision == revision && now < held.issued_at.saturating_add(REPUBLISH_EVERY)
            })
        };
        if let Some(held) = fresh(self.authorities.revision().map_err(unavailable)?) {
            return Ok(held.compact.clone());
        }
        let (revision, authorities) = self.authorities_as_of()?;
        let issued_at = match signed.as_ref() {
            Some(held) if held.revision == revision => now.max(held.issued_at.saturating_add(1)),
            _ => now,
        };
        let document =
            Authorities::new(&self.own, revision, issued_at, authorities).map_err(unavailable)?;
        let payload = document.payload().map_err(unavailable)?;
        let parts = self
            .publishing()?
            .signer
            .sign(&Jws::<AuthoritiesV1>::new(&payload))
            .map_err(|error| unavailable(format!("signing the authorities: {error}")))?;
        let compact = format!("{}.{}.{}", parts.protected, parts.payload, parts.signature);
        if compact.len() > published::MAX_DOCUMENT_BYTES {
            return Err(unavailable(format!(
                "the authorities' document takes {} bytes, past {}",
                compact.len(),
                published::MAX_DOCUMENT_BYTES
            )));
        }
        *signed = Some(Signed {
            revision,
            issued_at,
            compact: compact.clone(),
        });
        Ok(compact)
    }

    /// Every authority with the revision it stands at: the revision read on both sides of the
    /// authorities, so the document never names a revision with what another one holds.
    fn authorities_as_of(&self) -> Result<(u64, Vec<PublishedAuthority>), Refusal> {
        for _ in 0..READS {
            let revision = self.authorities.revision().map_err(unavailable)?;
            let authorities = self.authorities.all().map_err(unavailable)?;
            if self.authorities.revision().map_err(unavailable)? == revision {
                return Ok((revision, authorities.iter().map(published_of).collect()));
            }
        }
        Err(unavailable(
            "the authorities kept changing while they were read for their document",
        ))
    }

    /// Signs the authorities again when their revision moved or the document is due, and hands
    /// it to this Host in-process: what each change of this replica, and the plane's pass that
    /// follows another replica's, call.
    pub(super) fn publish_authorities(&self) {
        let document = match self.authorities_document() {
            Ok(document) => document,
            Err(refusal) => {
                tracing::warn!(
                    event.name = "authority.authorities_unpublished",
                    component = crate::COMPONENT,
                    refusal = ?refusal,
                    "the authorities could not be published: the document served before stays"
                );
                return;
            }
        };
        if let Some(trust) = &self.trust
            && let Err(refusal) = trust.accept_authorities(&document, self.now())
        {
            tracing::warn!(
                event.name = "authority.trust_authorities_refused",
                component = crate::COMPONENT,
                reason = %refusal,
                "this Host did not take the Authority Plane's authorities"
            );
        }
    }
}
