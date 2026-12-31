// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first-contact proof a workspace remote gives, checked (`req1-iam-community.md` Workspace
//! remotes, Resolution, Who the server is; SEC-021): the CLI names the Control Plane before any
//! contact, and accepts no other.
//!
//! | Step | Checked                                                                                  |
//! | ---: | ---------------------------------------------------------------------------------------- |
//! | 1    | a challenge of this run's, sent to whatever address the identifier resolved to, with no credential |
//! | 2    | the proof's signature, under the end entity of the credential it carries                |
//! | 3    | the challenge it names is this run's, the identifier it names is the one named, the key ring's digest is the statement's, the Host identity's fingerprint is the presentation's |
//! | 4    | the credential chains to the authority the Authority Plane publishes for that identifier, the longest prefix, `active`, under a document in force, signed with its `trust` set |
//! | 5    | the Authority Plane the Platform Plane names, its document read under `auth.client.platform_anchor`, is reached proving that identifier under the anchor |
//!
//! [`first_contact`] runs these steps for any program, given the Platform Plane's record and
//! anchor; the CLI's commands run it through `prove`, under its own settings. Without
//! `auth.client.platform_anchor` no proof can be checked, so every workspace remote is
//! refused. An entry, a DNS answer or a gateway can make the CLI fail, never trust another Plane:
//! a proof of another identifier is refused, whatever answered.

use std::fmt;
use std::sync::Arc;

use permguard_client::AnyRemote;
use permguard_client::narrate::Narrator;
use permguard_client::tls::TlsOptions;
use permguard_client::verify::Anchor;
use permguard_core::identifier::PermguardId;
use permguard_core::platform::PlatformRecord;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::first_contact;

use crate::args::Globals;
use crate::failure::Failure;
use crate::settings::Store;
use crate::trace::Trace;

/// The Platform Plane a first contact is checked under: the record it publishes, which names the
/// Authority Plane, and the Platform Plane's anchor, under which that Authority Plane is reached.
/// The record must be the one the Platform Plane served over a connection verified under this
/// same `anchor`: one decoded from elsewhere names an Authority Plane and infrastructure sources
/// nothing proved.
pub struct Platform {
    pub record: PlatformRecord,
    pub anchor: Arc<PlatformAnchor>,
}

/// What a first-contact proof that checked out binds: the identifier proved, the Host identity
/// it presented, its key ring verified, which a caller pins, and the presentation and ring
/// statement that Host identity was read from.
#[derive(Debug, Clone)]
pub struct Proved {
    pub identifier: PermguardId,
    pub host_identity: Anchor,
    pub presentation: Vec<u8>,
    pub statement: Vec<u8>,
}

/// Why a first contact proved nothing. Every message says why and holds no secret: no token, no
/// key and nothing of the caller's credential.
#[derive(Debug)]
pub enum Unproved<E> {
    /// No connection could be made with the TLS settings given: the caller's to fix.
    Unreachable(String),
    /// The Control Plane answered no proof; `failure` is what the client knows of why, the
    /// network's, the caller's or the server's.
    Unanswered {
        error: String,
        failure: Option<permguard_client::failure::Failure>,
    },
    /// What answered is not proved to be the Control Plane expected.
    Refused(String),
    /// The Platform Plane, which the proof is checked under, could not be read.
    Platform(E),
    /// No challenge could be drawn.
    Internal(String),
}

impl<E: fmt::Display> fmt::Display for Unproved<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(why) | Self::Refused(why) | Self::Internal(why) => f.write_str(why),
            Self::Unanswered { error, failure } => {
                let why = if error.is_empty() {
                    failure
                        .as_ref()
                        .map_or("", |failure| failure.detail.as_str())
                } else {
                    error
                };
                write!(f, "it gave no first-contact proof: {why}")
            }
            Self::Platform(why) => write!(f, "{why}"),
        }
    }
}

/// The Control Plane `expected`, reached at `address`, proved at its first contact: what a
/// workspace remote, a clone or an inspection checks before it pins the Host identity or sends
/// anything else (`req1-iam-community.md` Workspace remotes, Who the server is; SEC-021).
///
/// The challenge is sent on a connection of its own that carries `tls`'s certificate or credential
/// to a listener that asks for one, and no token, `Authorization` header or DPoP proof. The proof
/// is checked by itself first (steps 2 and 3); only then is `platform` called, and the Authority
/// Plane its record names asked for the published Identity Sources, under its anchor, that the
/// proof's credential must chain to as `expected` (steps 4 and 5). `narrator` is told each
/// exchange of the first contact.
pub fn first_contact<E>(
    address: &str,
    tls: &TlsOptions,
    expected: &PermguardId,
    narrator: Box<dyn Narrator>,
    platform: impl FnOnce() -> Result<Platform, E>,
) -> Result<Proved, Unproved<E>> {
    let remote = AnyRemote::connect(address, &tls.showing_only(), narrator)
        .map_err(Unproved::Unreachable)?;
    let challenge = first_contact::challenge().map_err(Unproved::Internal)?;
    let answered = remote
        .first_contact(&challenge)
        .map_err(|error| Unproved::Unanswered {
            error,
            failure: remote.take_failure(),
        })?;
    let now = permguard_core::time::unix_now();
    let (claims, chain) = first_contact::verify(&answered.proof).map_err(Unproved::Refused)?;
    let refused = |why: &str| Unproved::Refused(why.to_owned());
    if claims.challenge != challenge {
        return Err(refused(
            "the proof answers another challenge than this run's",
        ));
    }
    if claims.identifier != expected.to_string() {
        return Err(Unproved::Refused(format!(
            "the proof names `{}`: whatever answered is another Control Plane",
            claims.identifier
        )));
    }
    if claims.key_ring != first_contact::ring_digest(&answered.statement) {
        return Err(refused(
            "the proof binds another key ring than the one presented",
        ));
    }
    let host_identity = permguard_client::verify::verify_anchor(
        &answered.presentation,
        &answered.statement,
        None,
        now,
    )
    .map_err(Unproved::Refused)?;
    if host_identity.first_fingerprint != claims.host_identity {
        return Err(refused(
            "the proof binds another Host identity than the one presented",
        ));
    }
    // The Authority Plane is asked only once the remote's own proof checks out: what answered at
    // the remote's address is said first.
    let Platform { record, anchor } = platform().map_err(Unproved::Platform)?;
    let authority = record.authority();
    let document = permguard_outbound::authority_refresh::published(
        &authority.url,
        Arc::new(UnderAnchor::new(anchor, authority.identifier.clone())),
        now,
    )
    .map_err(Unproved::Refused)?;
    let proved = permguard_host::authz::server::verify_peer(
        Some(&document),
        record.infrastructure(),
        &chain,
        expected,
        now,
    )
    .map_err(Unproved::Refused)?;
    Ok(Proved {
        identifier: proved.identifier,
        host_identity,
        presentation: answered.presentation,
        statement: answered.statement,
    })
}

/// [`first_contact`] as the CLI runs it: under `auth.client.platform_anchor`, the Platform Plane
/// `auth.client.platform` names read under it, each step said to `trace`.
pub(crate) fn prove(
    address: &str,
    tls: &TlsOptions,
    expected: &PermguardId,
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<Proved, Failure> {
    if crate::platform::anchor(globals, store)?.is_none() {
        return Err(Failure::usage(format!(
            "the remote {expected} is refused: auth.client.platform_anchor is not configured, \
             and without it no proof can be checked; set it (--platform-anchor) to the \
             certificate of the CA that certifies the Platform Plane and the Authority Plane"
        )));
    }
    let platform = || -> Result<Platform, Failure> {
        let (record, anchor) = crate::platform::read(globals, store, trace)?
            .and_then(|(record, anchor)| anchor.map(|anchor| (record, anchor)))
            .ok_or_else(|| {
                Failure::usage(format!(
                    "the remote {expected} is refused: its proof is checked under the published \
                     Identity Sources of the Authority Plane the Platform Plane names: reach the \
                     Platform Plane at --platform-endpoint or auth.client.platform_endpoint, or \
                     name it with --platform or auth.client.platform"
                ))
            })?;
        let authority = record.authority();
        crate::target::proved_transport(globals, store, &authority.identifier, &authority.url)?;
        trace.say(format!(
            "the published Identity Sources of the Authority Plane {} at {}, proved under {}",
            authority.identifier, authority.url, anchor.file
        ));
        Ok(Platform {
            record,
            anchor: anchor.anchor,
        })
    };
    let proved = first_contact(
        address,
        tls,
        expected,
        crate::narrator::for_run(globals.verbose),
        platform,
    )
    .map_err(|unproved| match unproved {
        Unproved::Unreachable(why) => Failure::usage(why),
        Unproved::Internal(why) => Failure::internal(why),
        Unproved::Platform(failure) => failure,
        // The operator's to fix, a certificate the listener asks for, or the world's, a Plane
        // that does not answer: said as they are.
        Unproved::Unanswered {
            error,
            failure: Some(failure),
        } if failure.usage || failure.class == "unavailable" => Failure {
            message: format!("{expected} gave no first-contact proof: {error}"),
            ..Failure::from_client(&failure)
        },
        // Whatever answered and gave no proof, a refusal or a route it does not serve among
        // them, is not proved: the same on both transports.
        Unproved::Unanswered {
            error,
            failure: Some(failure),
        } => refused(
            expected,
            &format!(
                "it gave no first-contact proof: {} ({})",
                if error.is_empty() {
                    &failure.detail
                } else {
                    &error
                },
                failure.reason
            ),
        ),
        Unproved::Unanswered {
            error,
            failure: None,
        } => refused(
            expected,
            &format!("it gave no first-contact proof: {error}"),
        ),
        Unproved::Refused(why) => refused(expected, &why),
    })?;
    trace.say(format!("{expected} is proved by its credential"));
    Ok(proved)
}

/// A refusal of the remote that should be `expected`: never trusted, the operator's to fix.
fn refused(expected: &PermguardId, why: &str) -> Failure {
    Failure::usage(format!("the remote {expected} is refused: {why}")).named(
        "validation",
        permguard_core::codes::client::IDENTITY_MISMATCH,
    )
}
