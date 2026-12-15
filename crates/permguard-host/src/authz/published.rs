// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane publishes for every Plane, and the order a Plane holds it in
//! (`req1-iam-community.md` Who the server is): its two key sets, and its authorities.
//!
//! | Published   | Where                        | A Plane holds it when                                          |
//! | ----------- | ---------------------------- | -------------------------------------------------------------- |
//! | key sets    | `/authority/v1/keys`         | `tokens` and `trust` each bound, by purpose and epoch, to the Host identity presented, every set above the epoch held or at it with the same digest, under the Host identity held |
//! | authorities | `/authority/v1/authorities`  | one `authorities+jwt` under the held `trust` set, its `digest` the SHA-256 of the canonical authorities, ordered by (`revision`, `issued_at`) |
//!
//! The key sets' document is a JWK set (RFC 7517) whose `keys` are the `tokens` set, what an
//! OAuth client verifies a token with, beside two members of Permguard's own: `permguard_host`,
//! the Host's presentation, and `permguard_key_sets`, each set's ring statement, its keys and the
//! binding the Host identity signed of their set at its epoch. The authorities are signed with
//! `trust` alone, so a key that signs tokens never vouches for a server.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::identifier::{Identifier, Kind};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::status_lists::{PinnedKey, keys_of};
use crate::keys::ring::{AUTHORITY_TOKENS, AUTHORITY_TRUST, Continuity, continuity};
use crate::membership::record::RingStatement;

/// The member of the key sets' document holding the Host's presentation, base64url.
pub const HOST: &str = "permguard_host";
/// The member holding each set's ring statement, base64url, by purpose.
pub const KEY_SETS: &str = "permguard_key_sets";
/// The purposes the Authority Plane publishes a key set for, and the ring of each.
pub const PURPOSES: [(&str, &str); 2] = [("tokens", AUTHORITY_TOKENS), ("trust", AUTHORITY_TRUST)];
/// How long a published authorities document is valid: one hour from `issued_at`.
pub const LIFETIME: u64 = 3_600;
/// How long the Authority Plane serves one document before it signs it again, at the latest.
pub const REPUBLISH_EVERY: u64 = 15 * 60;
/// The most bytes a document takes, checked before it is parsed.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// The most authorities one document names.
pub const MAX_AUTHORITIES: usize = 4_096;
/// How far ahead of this Host's clock a document may be issued.
const CLOCK_SKEW: u64 = 60;

/// One key set as a Plane holds it, once its binding verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundSet {
    pub epoch: u64,
    /// The digest of the set its binding names.
    pub digest: [u8; 32],
    pub keys: Vec<PinnedKey>,
}

/// The Authority Plane's key sets, verified together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySets {
    /// The first fingerprint of the Host identity that binds them.
    pub identity: String,
    pub tokens: BoundSet,
    pub trust: BoundSet,
    /// The document as it was published: what is kept, and verified again at start.
    pub document: serde_json::Value,
}

/// The key sets' document of `presentation`, the Host's, and the ring statements of `tokens` and
/// `trust`, as the Authority Plane serves it.
pub fn keys_document(
    presentation: &[u8],
    tokens: &[u8],
    trust: &[u8],
) -> Result<serde_json::Value, String> {
    let statement = RingStatement::decode(tokens).map_err(|error| error.to_string())?;
    let keys = statement
        .keys
        .iter()
        .map(|text| serde_json::from_str::<serde_json::Value>(text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    Ok(serde_json::json!({
        "keys": keys,
        HOST: URL_SAFE_NO_PAD.encode(presentation),
        KEY_SETS: {
            "tokens": URL_SAFE_NO_PAD.encode(tokens),
            "trust": URL_SAFE_NO_PAD.encode(trust),
        },
    }))
}

/// Verifies the key sets' document at `now`: the Host's presentation, its identity chain walked
/// from its first key; each set's statement, of its purpose's ring, its binding signed by that
/// identity and valid at `now`, its keys digesting to the set the binding names; and `keys`, the
/// `tokens` set itself. Answers both sets, or why not.
pub fn verify_key_sets(document: &serde_json::Value, now: u64) -> Result<KeySets, String> {
    let text = |value: Option<&serde_json::Value>, what: &str| {
        value
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("the key sets name no {what}"))
            .and_then(|text| {
                URL_SAFE_NO_PAD
                    .decode(text)
                    .map_err(|_| format!("the key sets' {what} is not base64url"))
            })
    };
    let presented = crate::session::record::Presentation::decode(&text(
        document.get(HOST),
        "Host presentation",
    )?)
    .map_err(|error| format!("the Host presentation does not read: {error}"))?;
    let identity = crate::identity::verify_published(
        &presented.document,
        &presented.successions,
        &presented.first_public_key,
    )
    .map_err(|error| format!("the Host identity does not verify: {error}"))?;
    let bound = |purpose: &str, ring: &str| -> Result<(BoundSet, Vec<String>, String), String> {
        let statement = RingStatement::decode(&text(
            document.get(KEY_SETS).and_then(|sets| sets.get(purpose)),
            &format!("`{purpose}` key set"),
        )?)
        .map_err(|error| format!("the `{purpose}` key set does not read: {error}"))?;
        // The set of the Authority Plane's space: the space read from what its Host identity binds.
        if !crate::keys::ring::of_kind(&statement.ring, ring) {
            return Err(format!(
                "the `{purpose}` key set is the ring `{}`, not a `{ring}` set",
                statement.ring
            ));
        }
        let binding = crate::membership::verify_statement(&statement, &identity, Some(now))
            .map_err(|error| format!("the `{purpose}` key set is not bound: {error}"))?;
        let keys = keys_of(&statement.keys);
        if keys.len() != statement.keys.len() {
            return Err(format!(
                "the `{purpose}` key set holds a key this build does not verify with"
            ));
        }
        Ok((
            BoundSet {
                epoch: binding.epoch,
                digest: binding.key_set_digest,
                keys,
            },
            statement.keys,
            statement.ring,
        ))
    };
    let (tokens, published, tokens_ring) = bound(PURPOSES[0].0, PURPOSES[0].1)?;
    let (trust, _, trust_ring) = bound(PURPOSES[1].0, PURPOSES[1].1)?;
    // Both sets are of one space, the Authority Plane's.
    if crate::keys::ring::space_of(&tokens_ring) != crate::keys::ring::space_of(&trust_ring) {
        return Err(format!(
            "the `tokens` set `{tokens_ring}` and the `trust` set `{trust_ring}` are of two spaces"
        ));
    }
    // What an OAuth client reads is the bound set, and nothing beside it.
    let listed = published
        .iter()
        .map(|text| serde_json::from_str::<serde_json::Value>(text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    if document.get("keys").and_then(serde_json::Value::as_array) != Some(&listed) {
        return Err("the key set's `keys` are not the bound `tokens` set".to_owned());
    }
    Ok(KeySets {
        identity: identity.first_fingerprint().to_owned(),
        tokens,
        trust,
        document: document.clone(),
    })
}

impl KeySets {
    /// Whether these sets, offered, change what `held` holds: `false` when every set is the one
    /// held. Refused when a set goes back below the epoch held or holds another digest at it.
    /// Both are bound to the Host identity the Host trusts: the trust checks it before.
    pub fn changes(&self, held: Option<&KeySets>) -> Result<bool, String> {
        let Some(held) = held else {
            return Ok(true);
        };
        let mut changed = false;
        for (purpose, offered, kept) in [
            ("tokens", &self.tokens, &held.tokens),
            ("trust", &self.trust, &held.trust),
        ] {
            match continuity(
                Some((kept.epoch, kept.digest)),
                offered.epoch,
                &offered.digest,
                true,
            ) {
                Continuity::Accept => changed = true,
                Continuity::Retry => {}
                Continuity::Rollback => {
                    return Err(format!(
                        "the `{purpose}` key set's epoch {} is below the {} held: a rollback",
                        offered.epoch, kept.epoch
                    ));
                }
                Continuity::Equivocation | Continuity::Unbound => {
                    return Err(format!(
                        "the `{purpose}` key set holds another set at the epoch {} held",
                        offered.epoch
                    ));
                }
            }
        }
        Ok(changed)
    }
}

/// One authority as the Authority Plane publishes it: by its owner and `id`, with its state, the
/// roots in force, its prefixes and, for a SPIFFE trust domain, its mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedAuthority {
    /// `platform`, or the tenant.
    pub owner: String,
    pub id: String,
    /// `active`, `disabled` or `retired`: one that is not `active` attests nothing, and what its
    /// prefixes cover is refused, never attested by a shorter one.
    pub state: String,
    /// `x509` or `spiffe`.
    pub format: String,
    /// The CA certificates in force, PEM: an `x509` authority's anchors; a `spiffe` one's fixed
    /// root, or the roots of the bundle it last read from its endpoint.
    pub anchors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<PublishedCrl>,
    pub prefixes: Vec<String>,
    /// A `spiffe` authority's trust domain: the one an SVID it attests names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    /// A `spiffe` authority's bundle endpoint, and the bundle it holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<PublishedBundle>,
    /// A `spiffe` authority's rules, mapping each SPIFFE ID to its identifier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<crate::spiffe::Rule>,
}

/// An authority's CRL, as it is held: where the fetcher reads it, the CRL itself, or both once
/// the fetcher has read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedCrl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}

/// A `spiffe` authority's bundle endpoint and the bundle held from it: its roots are the
/// authority's `anchors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedBundle {
    pub url: String,
    /// The `spiffe_sequence` of the bundle held; none before the first one is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// Past it, without a fresh bundle, the authority attests nothing: `bundle.max_age` after the
    /// bundle held was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fresh_until: Option<u64>,
}

/// The authorities' document, its claims: what the Authority Plane signs with `trust`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorities {
    /// The Authority Plane's identifier.
    pub authority_plane: String,
    /// The authorities' revision.
    pub revision: u64,
    pub issued_at: u64,
    /// One hour after `issued_at`.
    pub expires_at: u64,
    /// Every authority, by owner and `id`.
    pub authorities: Vec<PublishedAuthority>,
    /// `sha256:<hex>` of the canonical authorities alone (RFC 8785).
    pub digest: String,
}

impl Authorities {
    /// The document of `authorities` at `revision`, issued at `issued_at` for [`LIFETIME`].
    pub fn new(
        authority_plane: &Identifier,
        revision: u64,
        issued_at: u64,
        authorities: Vec<PublishedAuthority>,
    ) -> Result<Self, String> {
        let digest = digest_of(&serde_json::to_value(&authorities).map_err(|e| e.to_string())?)?;
        Ok(Self {
            authority_plane: authority_plane.to_string(),
            revision,
            issued_at,
            expires_at: issued_at.saturating_add(LIFETIME),
            authorities,
            digest,
        })
    }

    /// The payload signed: the claims in their canonical form (RFC 8785).
    pub fn payload(&self) -> Result<Vec<u8>, String> {
        let value = serde_json::to_value(self).map_err(|error| error.to_string())?;
        permguard_canonical::jcs::canonicalize(&value).map_err(|error| error.to_string())
    }
}

/// `sha256:<hex>` of `authorities` in their canonical form (RFC 8785).
pub fn digest_of(authorities: &serde_json::Value) -> Result<String, String> {
    let canonical =
        permguard_canonical::jcs::canonicalize(authorities).map_err(|error| error.to_string())?;
    let hex: String = Sha256::digest(&canonical)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(format!("sha256:{hex}"))
}

/// A published document a Plane verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedDocument {
    pub authorities: Authorities,
    /// The signed document, as it arrived: what is kept, and verified again at start.
    pub token: String,
}

impl PublishedDocument {
    /// Whether a new peer connection may be accepted under it at `now`: never past `expires_at`.
    pub fn in_force(&self, now: u64) -> bool {
        now < self.authorities.expires_at
    }
}

/// Why a published document was refused, by the reason the signals count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentRefusal {
    Size(String),
    /// Not signed by a key of the held `trust` set, or not a document of this profile.
    Signature(String),
    /// Its claims do not hold: its digest, its times, its Authority Plane.
    Malformed(String),
    Expired(u64),
    /// Of another Authority Plane than the one held.
    Elsewhere(String),
    /// Before the one held: a lower revision, or the same one issued earlier.
    Rollback {
        held: (u64, u64),
        offered: (u64, u64),
    },
    /// Another digest at the revision held: the held one is kept.
    Conflict {
        revision: u64,
    },
}

impl DocumentRefusal {
    /// The label the signals count it under.
    pub fn signal(&self) -> &'static str {
        match self {
            Self::Size(_) => "size",
            Self::Signature(_) => "signature",
            Self::Malformed(_) => "malformed",
            Self::Expired(_) => "expired",
            Self::Elsewhere(_) => "elsewhere",
            Self::Rollback { .. } => "rollback",
            Self::Conflict { .. } => "conflict",
        }
    }
}

impl std::fmt::Display for DocumentRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Size(detail) | Self::Signature(detail) | Self::Malformed(detail) => {
                f.write_str(detail)
            }
            Self::Expired(at) => write!(f, "the authorities' document expired at {at}"),
            Self::Elsewhere(other) => write!(
                f,
                "the authorities' document is of `{other}`, not the Authority Plane held"
            ),
            Self::Rollback { held, offered } => write!(
                f,
                "the authorities' document of revision {} issued at {} is before the one held, \
                 revision {} issued at {}: a rollback",
                offered.0, offered.1, held.0, held.1
            ),
            Self::Conflict { revision } => write!(
                f,
                "the authorities' document of revision {revision} holds another digest than the \
                 one held at it: a conflict, the held one is kept"
            ),
        }
    }
}

/// Verifies a published document under the `trust` set `trust`: its size, `typ`, `alg` and
/// `kid` of that set, the signature; then its claims: an Authority Plane's identifier, issued no
/// later than a minute from `now`, valid for at most [`LIFETIME`], and its `digest` the one of its
/// authorities. Its expiry is the holder's to judge.
pub fn verify_document(
    token: &str,
    trust: &[PinnedKey],
    now: u64,
) -> Result<PublishedDocument, DocumentRefusal> {
    let signature = |detail: &str| DocumentRefusal::Signature(detail.to_owned());
    let malformed = |detail: String| DocumentRefusal::Malformed(detail);
    if token.len() > MAX_DOCUMENT_BYTES {
        return Err(DocumentRefusal::Size(format!(
            "the authorities' document takes {} bytes, past {MAX_DOCUMENT_BYTES}",
            token.len()
        )));
    }
    let mut parts = token.split('.');
    let (Some(protected), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(signature("the authorities' document is a compact JWS"));
    };
    let header: serde_json::Value = URL_SAFE_NO_PAD
        .decode(protected)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| signature("the header does not read"))?;
    if header.get("typ").and_then(serde_json::Value::as_str)
        != Some(permguard_core::domains::jwt::AUTHORITIES)
    {
        return Err(signature("the document is not an authorities+jwt"));
    }
    let alg = header.get("alg").and_then(serde_json::Value::as_str);
    let kid = header.get("kid").and_then(serde_json::Value::as_str);
    let key = trust
        .iter()
        .find(|key| Some(key.kid.as_str()) == kid && Some(key.algorithm) == alg)
        .ok_or_else(|| signature("no key of the held authority.trust set signs it"))?;
    let algorithm: &dyn ring::signature::VerificationAlgorithm = match key.algorithm {
        "EdDSA" => &ring::signature::ED25519,
        "ES256" => &ring::signature::ECDSA_P256_SHA256_FIXED,
        _ => return Err(signature("an algorithm the set does not sign with")),
    };
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| signature("the signature does not read"))?;
    ring::signature::UnparsedPublicKey::new(algorithm, &key.public_key)
        .verify(
            format!("{protected}.{payload}").as_bytes(),
            &signature_bytes,
        )
        .map_err(|_| signature("the signature does not verify"))?;
    let claims: serde_json::Value = URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or_else(|| malformed("the claims do not read".to_owned()))?;
    // The digest of the authorities as they were signed, before any of them is read.
    let listed = claims
        .get("authorities")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| malformed("the document names no authorities".to_owned()))?;
    if listed.len() > MAX_AUTHORITIES {
        return Err(malformed(format!(
            "the document names {} authorities, past {MAX_AUTHORITIES}",
            listed.len()
        )));
    }
    let digest = digest_of(&serde_json::Value::Array(listed.clone())).map_err(malformed)?;
    let authorities: Authorities = serde_json::from_value(claims)
        .map_err(|error| malformed(format!("the claims are not a document's: {error}")))?;
    if authorities.digest != digest {
        return Err(malformed(
            "the document's digest is not the one of its authorities".to_owned(),
        ));
    }
    let plane = Identifier::parse(&authorities.authority_plane)
        .map_err(|error| malformed(format!("`authority_plane`: {error}")))?;
    if plane.kind() != Kind::AuthorityPlane || plane.tenant().is_some() {
        return Err(malformed(format!(
            "`{}` is not an Authority Plane",
            authorities.authority_plane
        )));
    }
    if authorities.expires_at <= authorities.issued_at
        || authorities.expires_at - authorities.issued_at > LIFETIME
    {
        return Err(malformed(format!(
            "the document is valid from {} to {}: at most {LIFETIME} seconds",
            authorities.issued_at, authorities.expires_at
        )));
    }
    if authorities.issued_at > now.saturating_add(CLOCK_SKEW) {
        return Err(malformed(format!(
            "the document is issued at {}, ahead of this Host's clock",
            authorities.issued_at
        )));
    }
    Ok(PublishedDocument {
        authorities,
        token: token.to_owned(),
    })
}

/// How a verified document stands against the one held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    /// A later revision, or the first one held.
    Newer,
    /// The same revision and digest, issued later.
    Refresh,
    /// The one held again.
    Same,
}

/// Orders `offered` against `held` by (`revision`, `issued_at`): a later revision is newer; at
/// the same revision and digest a later `issued_at` is a refresh; an earlier document is refused,
/// and so is another digest at the revision held, the held one kept.
pub fn order(held: Option<&Authorities>, offered: &Authorities) -> Result<Order, DocumentRefusal> {
    let Some(held) = held else {
        return Ok(Order::Newer);
    };
    if offered.authority_plane != held.authority_plane {
        return Err(DocumentRefusal::Elsewhere(offered.authority_plane.clone()));
    }
    let rollback = || DocumentRefusal::Rollback {
        held: (held.revision, held.issued_at),
        offered: (offered.revision, offered.issued_at),
    };
    match offered.revision.cmp(&held.revision) {
        std::cmp::Ordering::Greater => Ok(Order::Newer),
        std::cmp::Ordering::Less => Err(rollback()),
        std::cmp::Ordering::Equal if offered.digest != held.digest => {
            Err(DocumentRefusal::Conflict {
                revision: offered.revision,
            })
        }
        std::cmp::Ordering::Equal => match offered.issued_at.cmp(&held.issued_at) {
            std::cmp::Ordering::Greater => Ok(Order::Refresh),
            std::cmp::Ordering::Equal => Ok(Order::Same),
            std::cmp::Ordering::Less => Err(rollback()),
        },
    }
}
