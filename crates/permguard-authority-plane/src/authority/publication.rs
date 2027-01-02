// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane publishes for every Plane (`req1-iam-community.md` Who the server
//! is): its key sets, `tokens` and `trust`, each bound to its Host identity with its purpose and
//! epoch, and its Identity Sources, one `identity-sources+jwt` signed with `trust`, never with
//! `tokens`.
//!
//! | Published        | Here                                                                  |
//! | ---------------- | --------------------------------------------------------------------- |
//! | key sets         | [`Authority::keys_document`]: the Host's presentation and each set's statement, as the Host presents them |
//! | identity sources | [`Authority::identity_sources_document`]: `authority_plane`, `revision`, `issued_at`, `expires_at` an hour later, every source a peer shows by tenant and name with its rules and the identities of Hosts and Planes that admit it, and `digest`; signed again on a change of the sources or of the identities, and at least every 15 minutes |
//!
//! The document's `revision` is the revision of what it publishes: the Identity Sources'
//! revision and the identities' revision together, their sum. Each only rises, so the sum rises
//! with every change of a source or of an identity that admits one, and a Plane never meets one
//! revision with two digests. An Authority Plane added to a Host that removed another, or restored
//! from a snapshot, counts from past any document the same Planes may hold
//! ([`Publishing::above`]).
//!
//! The document is one for every replica: it is kept in the Authority Plane's shared state, the
//! table [`STORE`], signed by one replica at a time once per revision or refresh, and served by
//! every replica as the state holds it, so a Plane reading from two replicas never meets two
//! documents of one revision issued at different times.

use std::sync::PoisonError;

use permguard_authority_contract::published::PublishedIdentitySource;
use permguard_host::authz::published::{self, REPUBLISH_EVERY};
use permguard_host::composition::{IdentitySourcesV1, Jws, RingPresentation, Signer};
use permguard_host::spaces::rules::Document;

use serde::{Deserialize, Serialize};

use super::{Authority, Refusal, unavailable};
use crate::identities::Identity;
use crate::identity_sources::IdentitySource;
use crate::state::files::FileTable;
use crate::state::{Item, StateError, Table, Written};

/// The table of the document among the Authority Plane's state.
pub const STORE: &str = "published";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "trust/published";
/// The key of the one document it holds.
const DOCUMENT: &str = "identity-sources";

/// The document as the Host keeps its number: a space added after this one is removed publishes
/// above it.
pub const PUBLISHED_DOCUMENT: Document = Document {
    name: DOCUMENT,
    last: |data| {
        let items = FileTable::<Published>::held_in(data, DIRECTORY).map_err(|e| e.to_string())?;
        Ok(items.iter().map(|held| held.revision).max().unwrap_or(0))
    },
};

/// The revision of the document `published` holds, the last one signed: 0 when none was.
pub fn last_published(published: &dyn Table<Published>) -> Result<u64, StateError> {
    Ok(published.get(DOCUMENT)?.map_or(0, |held| held.revision))
}

/// How often the sources, the identities and their revisions are read again when a change lands
/// between the two reads.
const READS: usize = 4;
/// What a signed document takes beyond its payload, at most: its protected header, the two dots
/// and its signature, each base64url.
const SIGNED_OVERHEAD: usize = 4 * 1024;

/// What the Authority Plane publishes with: the `trust` key set that signs the sources, the
/// Host's presentation of each key set, and the state the signed document is kept in.
pub struct Publishing {
    pub signer: Signer<IdentitySourcesV1>,
    pub tokens: RingPresentation,
    pub trust: RingPresentation,
    pub published: std::sync::Arc<dyn Table<Published>>,
    /// The highest revision the document may have been published at before: by an Authority Plane
    /// this Host removed, or past the snapshot this one was restored from, 0 for none. Every Host
    /// that holds such a document refuses one at or below it.
    pub above: u64,
}

/// The sources' document last signed, as the shared state keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Published {
    pub revision: u64,
    pub issued_at: u64,
    /// The compact `identity-sources+jwt`.
    pub compact: String,
}

impl Item for Published {
    fn key(&self) -> String {
        DOCUMENT.to_owned()
    }

    /// The space's own state.
    fn tenant(&self) -> Option<permguard_core::identifier::Tenant> {
        None
    }

    fn terms(&self) -> Vec<String> {
        Vec::new()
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

    /// The sources' document `GET /authority/v1/identity-sources` answers, a compact
    /// `identity-sources+jwt` signed with `trust`: the one the shared state holds while neither
    /// the sources nor the identities moved and for [`REPUBLISH_EVERY`], a new one otherwise,
    /// signed by one replica at a time and kept for every other, a refresh of the same revision
    /// issued later than the one before it.
    pub fn identity_sources_document(&self) -> Result<String, Refusal> {
        let publishing = self.publishing()?;
        let now = self.now();
        let fresh = |held: &Published, revision: u64| {
            held.revision == revision && now < held.issued_at.saturating_add(REPUBLISH_EVERY)
        };
        let revision = self.published_revision(publishing)?;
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
                let (revision, sources) = self.sources_as_of(publishing)?;
                if let Some(held) = held.as_ref().filter(|held| fresh(held, revision)) {
                    return Ok(held.compact.clone());
                }
                let issued_at = match &held {
                    Some(held) if held.revision == revision => {
                        now.max(held.issued_at.saturating_add(1))
                    }
                    _ => now,
                };
                let compact = self.sign_sources(publishing, revision, issued_at, sources)?;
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

    /// The document of `sources` at `revision`, issued at `issued_at`, signed with `trust`.
    fn sign_sources(
        &self,
        publishing: &Publishing,
        revision: u64,
        issued_at: u64,
        sources: Vec<PublishedIdentitySource>,
    ) -> Result<String, Refusal> {
        let document =
            published::document(&self.own, revision, issued_at, sources).map_err(unavailable)?;
        let payload = published::payload(&document).map_err(unavailable)?;
        let parts = publishing
            .signer
            .sign(&Jws::<IdentitySourcesV1>::new(&payload))
            .map_err(|error| unavailable(format!("signing the Identity Sources: {error}")))?;
        let compact = format!("{}.{}.{}", parts.protected, parts.payload, parts.signature);
        if compact.len() > published::MAX_DOCUMENT_BYTES {
            return Err(unavailable(format!(
                "the Identity Sources' document takes {} bytes, past {}",
                compact.len(),
                published::MAX_DOCUMENT_BYTES
            )));
        }
        Ok(compact)
    }

    /// The revision of what the document publishes: the Identity Sources' revision and the
    /// identities' revision together, which rises with every change of either, counted from past
    /// what was published before.
    fn published_revision(&self, publishing: &Publishing) -> Result<u64, Refusal> {
        let sources = self.identity_sources.revision().map_err(unavailable)?;
        let identities = self.identities.revision().map_err(unavailable)?;
        let from = match publishing.above {
            0 => 0,
            above => above.saturating_add(1),
        };
        Ok(from.saturating_add(sources).saturating_add(identities))
    }

    /// Every source a peer shows, published with the revision it stands at: the revision read on
    /// both sides of the sources and the identities, so the document never names a revision with
    /// what another one holds; each with the identities of Hosts and Planes that admit it.
    fn sources_as_of(
        &self,
        publishing: &Publishing,
    ) -> Result<(u64, Vec<PublishedIdentitySource>), Refusal> {
        for _ in 0..READS {
            let revision = self.published_revision(publishing)?;
            let sources = self.identity_sources.all().map_err(unavailable)?;
            let identities = self.identities.all().map_err(unavailable)?;
            if self.published_revision(publishing)? == revision {
                let mut published = Vec::new();
                for source in &sources {
                    if let Some(source) =
                        crate::identity_sources::published::published(source, &identities)
                            .map_err(unavailable)?
                    {
                        published.push(source);
                    }
                }
                return Ok((revision, published));
            }
        }
        Err(unavailable(
            "the Identity Sources and the identities kept changing while they were read for their \
             document",
        ))
    }

    /// Refuses a change that would leave `sources` and `identities` publishing a document past
    /// what a Host reads, [`published::MAX_DOCUMENT_BYTES`] signed or
    /// [`published::MAX_IDENTITY_SOURCES`] sources, unless it publishes less than `before` did:
    /// the change is refused when it is written, never the publication after it commits, so no
    /// change of the sources, the identities or the material read for them stops the document
    /// every Host verifies its peers by.
    pub(super) fn fits_published(
        &self,
        before: (&[IdentitySource], &[Identity]),
        after: (&[IdentitySource], &[Identity]),
    ) -> Result<(), String> {
        let (bytes, count) = self.published_size(after.0, after.1)?;
        if bytes <= published::MAX_DOCUMENT_BYTES && count <= published::MAX_IDENTITY_SOURCES {
            return Ok(());
        }
        if self.published_size(before.0, before.1)? > (bytes, count) {
            return Ok(());
        }
        Err(format!(
            "the change would publish {count} Identity Sources in a document of about {bytes} \
             bytes, past what a Host reads, {} sources and {} bytes: it carries every source that \
             an identity of Hosts or of Planes admits, with its anchors and its CRLs; give the \
             Hosts and the Planes a CA of their own, in a source whose CRLs are short, or publish \
             fewer CRLs or shorter ones",
            published::MAX_IDENTITY_SOURCES,
            published::MAX_DOCUMENT_BYTES
        ))
    }

    /// How many bytes the document of `sources` and `identities` takes once signed, at most, and
    /// how many sources it publishes.
    fn published_size(
        &self,
        sources: &[IdentitySource],
        identities: &[Identity],
    ) -> Result<(usize, usize), String> {
        let mut publishing = Vec::new();
        for source in sources {
            if let Some(source) = crate::identity_sources::published::published(source, identities)?
            {
                publishing.push(source);
            }
        }
        let count = publishing.len();
        // The widest revision and time a document writes as JSON numbers: its size bound.
        const WIDEST: u64 = 1 << 50;
        let document = published::document(&self.own, WIDEST, WIDEST, publishing)?;
        let payload = published::payload(&document)?.len();
        Ok((payload.div_ceil(3) * 4 + SIGNED_OVERHEAD, count))
    }

    /// Signs the sources again when the sources or the identities moved or the document is due,
    /// and hands it to this Host in-process: what each change of this replica, and the plane's
    /// pass that follows another replica's, call.
    pub(super) fn publish_identity_sources(&self) {
        let document = match self.identity_sources_document() {
            Ok(document) => document,
            Err(refusal) => {
                tracing::warn!(
                    event.name = "authority.identity_sources_unpublished",
                    component = crate::COMPONENT,
                    refusal = ?refusal,
                    "the Identity Sources could not be published: the document served before \
                     stays"
                );
                return;
            }
        };
        if let Some(trust) = &self.trust
            && let Err(refusal) = trust.accept_identity_sources(&document, self.now())
        {
            tracing::warn!(
                event.name = "authority.trust_identity_sources_refused",
                component = crate::COMPONENT,
                reason = %refusal,
                "this Host did not take the Authority Plane's Identity Sources"
            );
        }
    }
}
