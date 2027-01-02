// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A revoked Host's keys, reported by a coordinator that held its registrations to the Authority
//! Plane (`keys.report`; `req1-iam-community.md` Revocation, Host compromised).
//!
//! ```text
//! coordinator ── { host, enrollment, registrations: [{ registration, credential }] } ──▶ Authority Plane
//!              ◀── acknowledged: the keys denied ── retried until it is; pending meanwhile
//! ```
//!
//! Acknowledged, they go again only to an Authority Plane that lists the Host and not its keys: one
//! that started with new state since.
//!
//! | The Authority Plane denies a key only                                           | Here               |
//! | ------------------------------------------------------------------------------- | ------------------ |
//! | for a Host it revoked itself                                                    | its caller's check |
//! | when the registration verifies under that Host's identity key, its enrollment proving the key bound to the Host | [`verify`] |
//! | and under the key itself: the credential key the registration names signed it | [`verify`]          |
//!
//! So neither a Plane nor the revoked Host can deny another workload's key: neither holds it. The
//! keys denied are the credential keys, the credentials `/token` takes.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::BoxFuture;
use permguard_core::authz::Principal;
use permguard_core::identifier::{HostId, Kind, PermguardId};
use serde::{Deserialize, Serialize};

use super::keys::CredentialKey;
use super::record::{Enrollment, Registration};
use super::registrar::Registrar;
use super::revocations::Revoked;
use crate::refusal::Refusal;

/// The most registrations one report carries.
pub const MAX_REGISTRATIONS: usize = 1024;
/// The most bytes of registrations a coordinator puts in one report: a quarter of what a server
/// reads of one body as it ships (`limits.body_bytes`).
const MAX_BYTES: usize = 256 * 1024;

/// One registration a coordinator accepted, and the credential key the call that carried it
/// proved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedRegistration {
    /// The registration as it travelled, base64url.
    pub registration: String,
    /// The credential key, a JWK of its RFC 7638 members.
    pub credential: serde_json::Value,
}

/// A report: the revoked Host, its enrollment, and each registration accepted from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReport {
    /// `…/host/<host_id>`, written as its canonical text.
    pub host: PermguardId,
    /// The Host's enrollment at the coordinator, base64url: its identity key bound to its
    /// `host_id`.
    pub enrollment: String,
    pub registrations: Vec<ReportedRegistration>,
}

/// The credential keys `report` proves were the revoked Host's, by thumbprint: every registration
/// it carries names that Host, verifies under the identity key its enrollment binds to it, and
/// under the credential key it names. Refused whole when one does not.
pub fn verify(report: &KeyReport) -> Result<(PermguardId, BTreeSet<String>), String> {
    let host = report.host.clone();
    if host.kind() != Kind::Host {
        return Err(format!("`{host}` is not a Host"));
    }
    if report.registrations.is_empty() || report.registrations.len() > MAX_REGISTRATIONS {
        return Err(format!(
            "a report carries one to {MAX_REGISTRATIONS} registrations"
        ));
    }
    let decode = |text: &str, what: &str| {
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| format!("the report's {what} is not unpadded base64url"))
    };
    let enrollment = Enrollment::decode(&decode(&report.enrollment, "enrollment")?)
        .map_err(|error| format!("the report's enrollment: {error}"))?;
    let host_id = enrollment.body().host_id;
    if host
        .name()
        .and_then(|name| HostId::parse_hyphenated(name.as_str()))
        != Some(host_id)
    {
        return Err("the enrollment is of another Host than the one reported".to_owned());
    }
    let identity = enrollment.identity();
    let mut denied = BTreeSet::new();
    for reported in &report.registrations {
        let registration = Registration::decode(&decode(&reported.registration, "registration")?)
            .map_err(|error| format!("a reported registration: {error}"))?;
        let body = registration.body();
        if body.host_id != enrollment.body().host_id || body.host_key != enrollment.host_key() {
            return Err("a reported registration names another Host".to_owned());
        }
        let key = CredentialKey::of_jwk(&reported.credential)?;
        if key.thumbprint() != body.credential_key {
            return Err(
                "a reported registration names another credential key than the one reported"
                    .to_owned(),
            );
        }
        // Signed under any epoch of the identity the enrollment proves: a registration made
        // before a rotation of the identity stays the Host's.
        let signed = identity
            .public_keys
            .iter()
            .any(|public| registration.verify((identity.suite, public), &key).is_ok());
        if !signed {
            return Err(
                "a reported registration does not verify under the Host's identity key and its \
                 own credential key"
                    .to_owned(),
            );
        }
        denied.insert(body.credential_key.clone());
    }
    Ok((host, denied))
}

impl KeyReport {
    /// This report in as many as its registrations need: a coordinator keeps every registration of
    /// a Host, one more at each renewal, and the Authority Plane reads one body at a time.
    pub(super) fn in_parts(self) -> Vec<Self> {
        let Self {
            host,
            enrollment,
            registrations,
        } = self;
        let mut parts: Vec<Self> = Vec::new();
        let mut bytes = 0;
        for reported in registrations {
            let size = reported.registration.len() + reported.credential.to_string().len();
            bytes += size;
            match parts.last_mut() {
                Some(part)
                    if bytes <= MAX_BYTES && part.registrations.len() < MAX_REGISTRATIONS =>
                {
                    part.registrations.push(reported);
                }
                _ => {
                    bytes = size;
                    parts.push(Self {
                        host: host.clone(),
                        enrollment: enrollment.clone(),
                        registrations: vec![reported],
                    });
                }
            }
        }
        parts
    }
}

/// How a coordinator reaches the Authority Plane: `keys.report` with its own token
/// (`key-reporter@plane/authority`).
pub trait KeyReports: Send + Sync {
    /// Answers once the Authority Plane acknowledged the report.
    fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), Refusal>>;
}

/// Sends every report `registrar` holds pending for an Authority Plane that lists `listed`: each
/// Host whose keys are all acknowledged is marked so, each with a part refused or unanswered stays
/// pending and goes again whole at the next pass, where what is denied already changes nothing.
/// Answers how many Hosts were acknowledged.
pub async fn send(
    registrar: &Registrar,
    link: &dyn KeyReports,
    reporter: &Principal,
    listed: &Revoked,
) -> Result<usize, Refusal> {
    let mut acknowledged = 0;
    for (host_id, report) in registrar.pending_reports(listed)? {
        let host = report.host.clone();
        let mut sent = Ok(());
        for part in report.in_parts() {
            sent = link.report(&part).await;
            if sent.is_err() {
                break;
            }
        }
        match sent {
            Ok(()) => {
                registrar.reported(reporter, &host_id)?;
                acknowledged += 1;
            }
            Err(refusal) => {
                tracing::warn!(
                    event.name = "host.registration.report_pending",
                    component = "host",
                    host = %host,
                    code = refusal.code,
                    reason = %refusal.reason,
                    "the keys of a revoked Host are not reported yet: sent again at the next pass"
                );
            }
        }
    }
    Ok(acknowledged)
}
