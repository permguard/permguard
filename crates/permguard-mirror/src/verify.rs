// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client half of trust: verify a signed head statement against the
//! published key ring, then apply the `(counter, ref_digest)` freshness table
//! against the persisted checkpoint. Fail-closed at every step.

use base64::Engine as _;
use permguard_objects::crypto::suite::Suite;
use permguard_objects::digest::Digest;
use permguard_objects::statement::{Freshness, HeadStatement, SignedHead, check_freshness};
use serde::Deserialize;

use crate::checkpoint::Checkpoint;

/// The published ring, as the JWKS document carries it.
#[derive(Debug, Deserialize)]
struct JwkSet {
    #[serde(default)]
    keys: Vec<Jwk>,
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    #[serde(default)]
    crv: Option<String>,
    x: String,
    #[serde(default)]
    y: Option<String>,
    #[serde(default)]
    alg: String,
}

/// The digest of the `control.attest` set the JWKS document `jwks` publishes, at `epoch`: what a
/// head statement signed under that set names as its `key_set_digest`.
pub fn key_set_digest_of(jwks: &[u8], epoch: u64) -> Result<Digest, String> {
    let ring: JwkSet = serde_json::from_slice(jwks)
        .map_err(|error| format!("the key ring does not parse: {error}"))?;
    key_set_digest(&ring, epoch)
}

/// The digest of the `control.attest` set `ring` publishes at `epoch`: every key published under
/// `<plane_id>.control.attest:<its RFC 7638 thumbprint>`, the set of one Control Plane's space, all of one
/// suite and one space, as the Host digests a ring.
fn key_set_digest(ring: &JwkSet, epoch: u64) -> Result<Digest, String> {
    use permguard_host::keys::ring::{CONTROL_ATTEST, of_kind};
    use permguard_objects::crypto::thumbprint::{KeySet, jwk_thumbprint_of, split_kid};
    let mut named: Option<String> = None;
    let mut suite = None;
    let mut thumbprints = Vec::with_capacity(ring.keys.len());
    for key in &ring.keys {
        let published = permguard_core::keys::Jwk {
            kid: key.kid.clone(),
            kty: key.kty.clone(),
            crv: key.crv.clone(),
            x: key.x.clone(),
            y: key.y.clone(),
            alg: key.alg.clone(),
            usage: "sig".to_owned(),
        };
        let thumbprint = jwk_thumbprint_of(&published)
            .ok_or_else(|| format!("key `{}` is not a key of a pinned profile", key.kid))?;
        let owner = split_kid(&key.kid)
            .filter(|(owner, published)| *published == thumbprint && of_kind(owner, CONTROL_ATTEST))
            .map(|(owner, _)| owner)
            .ok_or_else(|| {
                format!(
                    "key `{}` is not published under its thumbprint in a `{CONTROL_ATTEST}` set",
                    key.kid
                )
            })?;
        if named.as_deref().is_some_and(|held| held != owner) {
            return Err(format!("the `{CONTROL_ATTEST}` set mixes two spaces' keys"));
        }
        named = Some(owner.to_owned());
        let of = Suite::from_jws_alg(&key.alg)
            .filter(|of| key.kty == of.kty() && key.crv.as_deref() == Some(of.crv()))
            .ok_or_else(|| format!("key `{}` is not a pinned profile", key.kid))?;
        if suite.is_some_and(|held| held != of) {
            return Err(format!("the `{CONTROL_ATTEST}` set mixes two suites"));
        }
        suite = Some(of);
        thumbprints.push(thumbprint);
    }
    let (Some(named), Some(suite)) = (named, suite) else {
        return Err(format!("the `{CONTROL_ATTEST}` set is empty"));
    };
    let refs: Vec<&str> = thumbprints.iter().map(String::as_str).collect();
    KeySet::new(&named, epoch, suite, &refs)
        .and_then(|set| set.digest())
        .map(Digest::from_raw)
        .map_err(|error| format!("the `{named}` set: {error}"))
}

/// How a refusal of a history that does not continue the one held begins: a head below the
/// counter accepted, another head at it, or a newer head that does not descend from it.
pub const ROLLBACK: &str = "rollback";
pub const EQUIVOCATION: &str = "equivocation";
pub const NOT_A_DESCENDANT: &str = "not a descendant";

/// Whether `error`, a pull's refusal, says the server presented a history that does not continue
/// the one held (BUG-0445): no later round of the same history lifts it.
pub fn diverged(error: &str) -> bool {
    [ROLLBACK, EQUIVOCATION, NOT_A_DESCENDANT]
        .iter()
        .any(|kind| error.starts_with(&format!("{kind}:")))
}

/// Verifies one envelope end to end and returns the statement it attests:
///
/// 1. the `kid` must name a ring key of a pinned profile, its `alg`, `kty` and `crv` one suite's:
///    `EdDSA`/`OKP`/`Ed25519` or `ES256`/`EC`/`P-256`, nothing else verifies;
/// 2. the signature must verify under that suite;
/// 3. the ring must be the `control.attest` set the statement names, its epoch and key-set
///    digest, and that ring must neither go back nor fork at one epoch against the checkpoint
///    (iteration 06, D7);
/// 4. the statement must name the expected zone, ledger and ref;
/// 5. the `(counter, ref_digest)` table must not answer rollback or equivocation; a checkpoint
///    written before the ref digest falls back to `(counter, head)`.
pub fn verify_statement(
    jwks: &[u8],
    envelope: &[u8],
    expected_zone: &str,
    expected_ledger: &str,
    expected_ref: &str,
    checkpoint: Option<&Checkpoint>,
) -> Result<HeadStatement, String> {
    let ring: JwkSet = serde_json::from_slice(jwks)
        .map_err(|error| format!("the key ring does not parse: {error}"))?;

    let signed = SignedHead::decode(envelope)
        .map_err(|error| format!("the head statement does not parse: {error}"))?;
    let kid = signed
        .kid()
        .map_err(|error| format!("the head statement names no key: {error}"))?;
    let kid = String::from_utf8_lossy(&kid).into_owned();

    let key = ring
        .keys
        .iter()
        .find(|key| {
            // The kid the key is published under, or the bare thumbprint of exactly this key
            // that a statement signed before the rings names (WP-3.1).
            key.kid == kid
                || (key.kty == "OKP"
                    && permguard_objects::crypto::thumbprint::selects(
                        &permguard_core::Jwk::okp(
                            &key.kid,
                            key.crv.as_deref().unwrap_or_default(),
                            &key.alg,
                            &key.x,
                        ),
                        &kid,
                    ))
        })
        .ok_or_else(|| format!("the ring has no key `{kid}`"))?;
    let suite = Suite::from_jws_alg(&key.alg)
        .filter(|suite| key.kty == suite.kty() && key.crv.as_deref() == Some(suite.crv()))
        .ok_or_else(|| format!("key `{kid}` is not a pinned profile, Ed25519 or P-256"))?;
    let decode = |part: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|error| format!("key `{kid}` does not decode: {error}"))
    };
    // The encoding the suite verifies with: Ed25519's 32 bytes, P-256's uncompressed SEC1 point.
    let public_key = match suite {
        Suite::Ed25519Sha256V1 => decode(&key.x)?,
        Suite::P256Sha256V1 => {
            let y = key
                .y
                .as_deref()
                .ok_or_else(|| format!("key `{kid}` has no `y`"))?;
            let (x, y) = (decode(&key.x)?, decode(y)?);
            if x.len() != 32 || y.len() != 32 {
                return Err(format!("key `{kid}` is not a P-256 point"));
            }
            [&[0x04][..], &x, &y].concat()
        }
    };

    let statement = signed
        .verify(suite, &public_key)
        .map_err(|error| format!("the head statement does not verify: {error}"))?;
    // The set that verified it is the set it names (iteration 06, D7): a ring that is not the
    // `control.attest` set at the statement's epoch vouches for nothing, whoever serves it.
    if key_set_digest(&ring, statement.ring_epoch)? != statement.key_set_digest {
        return Err(
            "the key ring is not the `control.attest` set the head statement names".to_owned(),
        );
    }
    crate::pull::ring_continuity(checkpoint, statement.ring_epoch, &statement.key_set_digest)?;

    if statement.zone != expected_zone || statement.ledger != expected_ledger {
        return Err(format!(
            "the statement attests zone `{}` ledger `{}`, not the tracked ledger",
            statement.zone, statement.ledger
        ));
    }
    if statement.r#ref != expected_ref {
        return Err(format!(
            "the statement attests the ref `{}`, not `{expected_ref}`",
            statement.r#ref
        ));
    }

    let corrupt = |_| "the persisted checkpoint is corrupt".to_owned();
    // The checkpoint's ref digest when it holds one, its head when it was written before.
    let (last, presented) = match checkpoint {
        Some(Checkpoint {
            counter,
            ref_digest: Some(ref_digest),
            ..
        }) => (
            Some((*counter, Digest::parse(ref_digest).map_err(corrupt)?)),
            &statement.ref_digest,
        ),
        Some(checkpoint) => (
            Some((
                checkpoint.counter,
                Digest::parse(&checkpoint.head).map_err(corrupt)?,
            )),
            &statement.digest,
        ),
        None => (None, &statement.ref_digest),
    };
    let verdict = check_freshness(
        last.as_ref().map(|(counter, digest)| (*counter, digest)),
        (statement.counter, presented),
    );
    match verdict {
        Freshness::Newer | Freshness::Same => Ok(statement),
        Freshness::Rollback => Err(format!(
            "{ROLLBACK}: the server presented counter {} below the accepted {}",
            statement.counter,
            last.map(|(c, _)| c).unwrap_or_default()
        )),
        Freshness::Equivocation => Err(format!(
            "{EQUIVOCATION}: the server presented a different head for counter {}",
            statement.counter
        )),
    }
}

/// A Host's `control.attest` ring, verified under the Host identity a caller pins (iteration 06,
/// D9): what a head statement from that Host verifies under, whoever serves the key ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The Host id the identity names.
    pub host_id: [u8; 16],
    /// The fingerprint of the identity's epoch-1 key: what a pin names.
    pub first_fingerprint: String,
    /// The fingerprint of the identity's current key, an identity rotation followed.
    pub fingerprint: String,
    /// The ring's epoch, as the binding names it.
    pub epoch: u64,
    /// The digest of the ring's key set, as the binding names it.
    pub key_set_digest: Digest,
    /// The ring's keys, as the JWKS document [`verify_statement`] reads.
    pub jwks: Vec<u8>,
}

/// Verifies what `GetRingStatement` answers (iteration 06, D9, D10):
///
/// 1. the presentation's identity chain, walked from its epoch-1 key through every succession,
///    an identity rotation followed with no prompt;
/// 2. that epoch-1 key's fingerprint against `pin`, the fingerprint the operator pinned; `None`
///    only on a first contact, whose [`Anchor::first_fingerprint`] the operator confirms before it
///    is pinned, and nothing is trusted meanwhile;
/// 3. the statement: the `control.attest` ring of the same Host, its binding signed by one of the
///    identity's keys and valid at `now`, its keys digesting to the set the binding names, a ring
///    rotation followed through its new binding with no prompt.
///
/// An identity reset starts a new chain from another epoch-1 key, and fails 2 until the operator
/// pins the new fingerprint.
pub fn verify_anchor(
    presentation: &[u8],
    statement: &[u8],
    pin: Option<&str>,
    now: u64,
) -> Result<Anchor, String> {
    use permguard_host::identity::verify_published;
    use permguard_host::membership::record::RingStatement;
    use permguard_host::session::record::Presentation;

    let presented = Presentation::decode(presentation)
        .map_err(|error| format!("the Host presentation does not parse: {error}"))?;
    let verified = verify_published(
        &presented.document,
        &presented.successions,
        &presented.first_public_key,
    )
    .map_err(|error| format!("the Host identity does not verify: {error}"))?;
    if let Some(pin) = pin
        && verified.first_fingerprint() != pin
    {
        return Err(format!(
            "the server presents the Host identity `{}`, not the pinned `{pin}`",
            verified.first_fingerprint()
        ));
    }

    const RING: &str = permguard_host::keys::ring::CONTROL_ATTEST;
    let statement = RingStatement::decode(statement)
        .map_err(|error| format!("the ring statement does not parse: {error}"))?;
    // The set of a Control Plane's space: the space read from the statement the Host identity
    // binds, never from the kind.
    if !permguard_host::keys::ring::of_kind(&statement.ring, RING) {
        return Err(format!(
            "the ring statement is of `{}`, not `{RING}`",
            statement.ring
        ));
    }
    let binding = permguard_host::membership::verify_statement(&statement, &verified, Some(now))
        .map_err(|error| format!("the ring statement does not verify: {error}"))?;

    let keys = statement
        .keys
        .iter()
        .map(|text| serde_json::from_str::<serde_json::Value>(text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("a key of the ring statement does not parse: {error}"))?;
    let jwks = serde_json::to_vec(&serde_json::json!({ "keys": keys }))
        .map_err(|error| format!("the ring's keys: {error}"))?;
    // The set as a head statement names it, read from the keys a pull will verify with: the
    // same digest the binding vouches for, or nothing is trusted.
    let key_set_digest = key_set_digest_of(&jwks, binding.epoch)?;
    if key_set_digest != Digest::from_raw(binding.key_set_digest) {
        return Err(format!(
            "the keys of `{RING}` do not digest to the set the Host identity binds"
        ));
    }
    Ok(Anchor {
        host_id: verified.host_id,
        first_fingerprint: verified.first_fingerprint().to_owned(),
        fingerprint: verified.fingerprint().to_owned(),
        epoch: binding.epoch,
        key_set_digest,
        jwks,
    })
}
