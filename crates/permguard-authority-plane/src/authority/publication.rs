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
//!
//! The document is one for every replica: it is kept in the Authority Plane's shared state, the
//! table [`STORE`], signed by one replica at a time once per revision or refresh, and served by
//! every replica as the state holds it, so a Plane reading from two replicas never meets two
//! documents of one revision issued at different times.

use std::sync::PoisonError;

use permguard_authority_contract::published::{PublishedAuthority, PublishedBundle, PublishedCrl};
use permguard_host::authz::published::{self, REPUBLISH_EVERY};
use permguard_host::composition::{AuthoritiesV1, Jws, RingPresentation, Signer};

use serde::{Deserialize, Serialize};

use super::{Authority, Refusal, unavailable};
use crate::authorities::Trusted;
use crate::key::Key;
use crate::state::{self, Item, Table, Written};

/// The table of the document among the Authority Plane's state.
pub const STORE: &str = "published";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "trust/published";
/// The key of the one document it holds.
const DOCUMENT: &str = "authorities";

/// How often the authorities and their revision are read again when a change lands between the
/// two reads.
const READS: usize = 4;

/// What the Authority Plane publishes with: the `trust` key set that signs the authorities, the
/// Host's presentation of each key set, and the state the signed document is kept in.
pub struct Publishing {
    pub signer: Signer<AuthoritiesV1>,
    pub tokens: RingPresentation,
    pub trust: RingPresentation,
    pub published: std::sync::Arc<dyn Table<Published>>,
}

/// The authorities' document last signed, as the shared state keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Published {
    pub revision: u64,
    pub issued_at: u64,
    /// The compact `authorities+jwt`.
    pub compact: String,
}

impl Item for Published {
    fn key(&self) -> String {
        DOCUMENT.to_owned()
    }

    fn owner(&self) -> String {
        state::PLATFORM.to_owned()
    }

    fn terms(&self) -> Vec<String> {
        Vec::new()
    }
}

/// One authority as it is published: its owner, `id`, state, the roots in force, its CRL as
/// given or as the fetcher read it, its prefixes, and a SPIFFE trust domain's bundle and rules, so
/// every Plane checks a peer with the roots the fetcher last read.
fn published_of(authority: &Trusted) -> PublishedAuthority {
    let spiffe = authority.spiffe.as_ref();
    PublishedAuthority {
        owner: authority.owner.clone(),
        id: authority.id.clone(),
        state: authority.state.as_str().to_owned(),
        format: authority.format.clone(),
        anchors: authority.roots_pem(),
        crl: authority.crl.as_ref().map(|crl| PublishedCrl {
            url: crl.url.clone(),
            pem: authority.crl_pem().map(str::to_owned),
        }),
        prefixes: authority.prefixes.iter().map(Key::to_string).collect(),
        trust_domain: spiffe.map(|spiffe| spiffe.trust_domain.clone()),
        bundle: authority.bundle().map(|bundle| PublishedBundle {
            url: bundle.url.clone(),
            sequence: authority
                .fetched
                .as_ref()
                .and_then(|fetched| fetched.sequence),
            fresh_until: authority.fresh_until(),
        }),
        map: spiffe.map(|spiffe| spiffe.map.clone()).unwrap_or_default(),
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
    /// `authorities+jwt` signed with `trust`: the one the shared state holds while the
    /// authorities' revision has not moved and for [`REPUBLISH_EVERY`], a new one otherwise,
    /// signed by one replica at a time and kept for every other, a refresh of the same revision
    /// issued later than the one before it.
    pub fn authorities_document(&self) -> Result<String, Refusal> {
        let publishing = self.publishing()?;
        let now = self.now();
        let fresh = |held: &Published, revision: u64| {
            held.revision == revision && now < held.issued_at.saturating_add(REPUBLISH_EVERY)
        };
        let revision = self.authorities.revision().map_err(unavailable)?;
        if let Some(held) = publishing
            .published
            .get(DOCUMENT)
            .map_err(unavailable)?
            .filter(|held| fresh(held, revision))
        {
            return Ok(held.compact);
        }
        let _alone = self
            .publishing_order
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.issuing
            .alone(|| {
                let held = publishing.published.get(DOCUMENT).map_err(unavailable)?;
                let (revision, authorities) = self.authorities_as_of()?;
                if let Some(held) = held.as_ref().filter(|held| fresh(held, revision)) {
                    return Ok(held.compact.clone());
                }
                let issued_at = match &held {
                    Some(held) if held.revision == revision => {
                        now.max(held.issued_at.saturating_add(1))
                    }
                    _ => now,
                };
                let compact =
                    self.sign_authorities(publishing, revision, issued_at, authorities)?;
                publishing
                    .published
                    .change(
                        None,
                        vec![Written::put(Published {
                            revision,
                            issued_at,
                            compact: compact.clone(),
                        })],
                        crate::COMPONENT,
                        now,
                    )
                    .map_err(unavailable)?;
                Ok(compact)
            })
            .map_err(unavailable)?
    }

    /// The document of `authorities` at `revision`, issued at `issued_at`, signed with `trust`.
    fn sign_authorities(
        &self,
        publishing: &Publishing,
        revision: u64,
        issued_at: u64,
        authorities: Vec<PublishedAuthority>,
    ) -> Result<String, Refusal> {
        let document = published::document(&self.own, revision, issued_at, authorities)
            .map_err(unavailable)?;
        let payload = published::payload(&document).map_err(unavailable)?;
        let parts = publishing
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
