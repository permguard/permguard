// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first-contact proof a workspace remote gives, checked (`req1-iam-community.md` Workspace
//! remotes, Resolution, Who the server is; SEC-021): the CLI names the Control Plane before any
//! contact, and accepts no other.
//!
//! | Step | Checked                                                                                  |
//! | ---: | ---------------------------------------------------------------------------------------- |
//! | 1    | a challenge of this run's, sent to whatever address the identifier resolved to, with no credential |
//! | 2    | the proof's signature, under the end entity of the attestation it carries                |
//! | 3    | the challenge it names is this run's, the identifier it names is the one named, the key ring's digest is the statement's, the Host identity's fingerprint is the presentation's |
//! | 4    | the attestation chains to the authority the Authority Plane publishes for that identifier, the longest prefix, `active`, under a document in force, signed with its `trust` set |
//! | 5    | the Authority Plane is reached proving its own attestation under `auth.client.platform_anchor`: an Authority Plane of the identifier's org and partition |
//!
//! Without `auth.client.platform_anchor` no proof can be checked, so every workspace remote is
//! refused. An entry, a DNS answer or a gateway can make the CLI fail, never trust another Plane:
//! a proof of another identifier is refused, whatever answered.

use std::sync::Arc;

use permguard_client::AnyRemote;
use permguard_client::tls::TlsOptions;
use permguard_core::identifier::{Identifier, Kind, Org, Partition};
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
/// certificate, or its attestation, is shown to a listener that asks for one, and no token is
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
    let anchor = anchor(globals, store)?.ok_or_else(|| {
        Failure::usage(format!(
            "the remote {expected} is refused: auth.client.platform_anchor is not configured, \
             and without it no proof can be checked; set it (--platform-anchor) to the \
             certificate of the authority that attests the Authority Plane"
        ))
    })?;
    let authority = crate::client_token::authority_endpoint(globals, store)?.ok_or_else(|| {
        Failure::usage(format!(
            "the remote {expected} is refused: its proof is checked under the authorities the \
             Authority Plane publishes, reached at --authority-endpoint or \
             auth.client.authority_endpoint"
        ))
    })?;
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
    trace.say(format!(
        "the published authorities of the Authority Plane at {authority}, proved under {}",
        anchor.file
    ));
    let document = permguard_client::authority_refresh::published(
        &authority,
        Arc::new(AuthorityOf {
            anchors: anchor.certificates,
            org: expected.org().clone(),
            partition: expected.partition(),
        }),
        now,
    )
    .map_err(|why| refused(expected, &why))?;
    let proved = permguard_host::authz::server::verify_peer(Some(&document), &chain, expected, now)
        .map_err(|why| refused(expected, &why))?;
    trace.say(format!("{expected} is proved by its attestation"));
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

/// The anchor a proof is checked from: the file it was read from, and its CA certificates in DER.
struct Anchor {
    file: String,
    certificates: Vec<Vec<u8>>,
}

/// `auth.client.platform_anchor`, `--platform-anchor` first: where it was read, and its CA
/// certificates.
fn anchor(globals: &Globals, store: &Store) -> Result<Option<Anchor>, Failure> {
    let path = match &globals.platform_anchor {
        Some(flag) => Some(crate::target::rooted_at(&globals.workdir, flag)),
        None => crate::target::configured("auth.client.platform_anchor", store, globals),
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let pem = std::fs::read_to_string(&path).map_err(|error| {
        Failure::usage(format!(
            "auth.client.platform_anchor `{}`: {error}",
            path.display()
        ))
    })?;
    let anchors = permguard_host::x509::pem_certificates(&pem)
        .and_then(|anchors| {
            for anchor in &anchors {
                permguard_host::x509::check_anchor(anchor)?;
            }
            Ok(anchors)
        })
        .map_err(|why| {
            Failure::usage(format!(
                "auth.client.platform_anchor `{}`: {why}",
                path.display()
            ))
        })?;
    if anchors.is_empty() {
        return Err(Failure::usage(format!(
            "auth.client.platform_anchor `{}` holds no certificate",
            path.display()
        )));
    }
    Ok(Some(Anchor {
        file: path.display().to_string(),
        certificates: anchors,
    }))
}

/// The Authority Plane of an org and partition, proved by its attestation under the anchor: one
/// per partition, so its kind, org and partition name it, never the address it is reached at.
struct AuthorityOf {
    anchors: Vec<Vec<u8>>,
    org: Org,
    partition: Partition,
}

impl permguard_core::tls::ServerTrust for AuthorityOf {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        let proved = permguard_host::x509::verify_server(chain, &self.anchors, None, now).map_err(
            |refused| {
                format!(
                    "the Authority Plane does not chain to auth.client.platform_anchor: {refused}"
                )
            },
        )?;
        let identifier = &proved.identifier;
        if identifier.kind() != Kind::AuthorityPlane
            || identifier.tenant().is_some()
            || *identifier.org() != self.org
            || identifier.partition() != self.partition
        {
            return Err(format!(
                "the server is attested as `{identifier}`, not the Authority Plane of \
                 permguard://{}/{}",
                self.org, self.partition
            ));
        }
        Ok(())
    }
}
