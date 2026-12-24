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
//! Without `auth.client.platform_anchor` no proof can be checked, so every workspace remote is
//! refused. An entry, a DNS answer or a gateway can make the CLI fail, never trust another Plane:
//! a proof of another identifier is refused, whatever answered.

use std::sync::Arc;

use permguard_client::AnyRemote;
use permguard_client::tls::TlsOptions;
use permguard_core::identifier::Identifier;
use permguard_host::authz::server::UnderAnchor;
use permguard_host::first_contact;

use crate::args::Globals;
use crate::failure::Failure;
use crate::settings::Store;
use crate::trace::Trace;

/// What a proof that checked out binds: the presentation and the ring statement the pin then
/// verifies, and the identifier proved.
#[derive(Debug, Clone)]
pub struct Proved {
    pub identifier: Identifier,
    pub presentation: Vec<u8>,
    pub statement: Vec<u8>,
}

/// The remote reached at `address` proved to be `expected`, the Control Plane a reference names.
///
/// The first contact is sent on a connection of its own that carries no credential: `tls`'s
/// certificate, or its credential, is shown to a listener that asks for one, and no token is
/// obtained or sent, no `Authorization` header and no DPoP proof, before the proof is checked
/// (`req1-iam-community.md` CL CLI: "checks the Plane's proof before sending anything else").
pub fn prove(
    address: &str,
    tls: &TlsOptions,
    expected: &Identifier,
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
    let remote = AnyRemote::connect(
        address,
        &tls.showing_only(),
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)?;
    let challenge = first_contact::challenge().map_err(Failure::internal)?;
    let answered =
        remote
            .first_contact(&challenge)
            .map_err(|error| match remote.take_failure() {
                // The operator's to fix, a certificate the listener asks for, or the world's, a
                // Plane that does not answer: said as they are.
                Some(failure) if failure.usage || failure.class == "unavailable" => Failure {
                    message: format!("{expected} gave no first-contact proof: {error}"),
                    ..Failure::from_client(&failure)
                },
                // Whatever answered and gave no proof, a refusal or a route it does not serve
                // among them, is not proved: the same on both transports.
                Some(failure) => refused(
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
                None => refused(
                    expected,
                    &format!("it gave no first-contact proof: {error}"),
                ),
            })?;
    let now = permguard_core::time::unix_now();
    let (claims, chain) =
        first_contact::verify(&answered.proof).map_err(|why| refused(expected, &why))?;
    if claims.challenge != challenge {
        return Err(refused(
            expected,
            "the proof answers another challenge than this run's",
        ));
    }
    if claims.identifier != expected.to_string() {
        return Err(refused(
            expected,
            &format!(
                "the proof names `{}`: whatever answered is another Control Plane",
                claims.identifier
            ),
        ));
    }
    if claims.key_ring != first_contact::ring_digest(&answered.statement) {
        return Err(refused(
            expected,
            "the proof binds another key ring than the one presented",
        ));
    }
    let anchored = permguard_client::verify::verify_anchor(
        &answered.presentation,
        &answered.statement,
        None,
        now,
    )
    .map_err(|why| refused(expected, &why))?;
    if anchored.first_fingerprint != claims.host_identity {
        return Err(refused(
            expected,
            "the proof binds another Host identity than the one presented",
        ));
    }
    // The Authority Plane is asked only once the remote's own proof checks out: what answered at
    // the remote's address is said first.
    let (record, anchor) = crate::platform::read(globals, store, trace)?
        .and_then(|(record, anchor)| anchor.map(|anchor| (record, anchor)))
        .ok_or_else(|| {
            Failure::usage(format!(
                "the remote {expected} is refused: its proof is checked under the published \
                 Identity Sources of the Authority Plane the Platform Plane names: reach the \
                 Platform Plane at --platform-endpoint or auth.client.platform_endpoint, or name \
                 it with --platform or auth.client.platform"
            ))
        })?;
    let authority = record.authority();
    crate::target::proved_transport(globals, store, &authority.identifier, &authority.url)?;
    trace.say(format!(
        "the published Identity Sources of the Authority Plane {} at {}, proved under {}",
        authority.identifier, authority.url, anchor.file
    ));
    let document = permguard_client::authority_refresh::published(
        &authority.url,
        Arc::new(UnderAnchor::new(
            Arc::clone(&anchor.anchor),
            authority.identifier.clone(),
        )),
        now,
    )
    .map_err(|why| refused(expected, &why))?;
    let proved = permguard_host::authz::server::verify_peer(
        Some(&document),
        record.infrastructure(),
        &chain,
        expected,
        now,
    )
    .map_err(|why| refused(expected, &why))?;
    trace.say(format!("{expected} is proved by its credential"));
    Ok(Proved {
        identifier: proved.identifier,
        presentation: answered.presentation,
        statement: answered.statement,
    })
}

/// A refusal of the remote that should be `expected`: never trusted, the operator's to fix.
fn refused(expected: &Identifier, why: &str) -> Failure {
    Failure::usage(format!("the remote {expected} is refused: {why}")).named(
        "validation",
        permguard_core::codes::client::IDENTITY_MISMATCH,
    )
}
