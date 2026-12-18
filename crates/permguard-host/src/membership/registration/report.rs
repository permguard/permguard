// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A revoked Host's keys, reported by a coordinator that held its registrations to the Authority
//! Plane (`keys.report`; `req1-iam-community.md` Revocation, Host compromised).
//!
//! ```text
//! coordinator ── { host, enrollment, registrations: [{ registration, attestation }] } ──▶ Authority Plane
//!              ◀── acknowledged: the keys denied ── retried until it is; pending meanwhile
//! ```
//!
//! | The Authority Plane denies a key only                                           | Here               |
//! | ------------------------------------------------------------------------------- | ------------------ |
//! | for a Host it revoked itself                                                    | its caller's check |
//! | when the registration verifies under that Host's identity key, its enrollment proving the key bound to the Host | [`verify`] |
//! | and under the key itself: the attestation key the registration names signed it | [`verify`]          |
//!
//! So neither a Plane nor the revoked Host can deny another workload's key: neither holds it. The
//! keys denied are the attestation keys, the credentials `/token` takes.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::BoxFuture;
use permguard_core::authz::Principal;
use permguard_core::identifier::{Identifier, Kind};
use serde::{Deserialize, Serialize};

use super::keys::AttestationKey;
use super::record::{Enrollment, Registration};
use super::registrar::Registrar;
use crate::identity::record::uuid_text;
use crate::session::Refusal;

/// The most registrations one report carries.
pub const MAX_REGISTRATIONS: usize = 1024;

/// One registration a coordinator accepted, and the attestation key the call that carried it
/// proved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedRegistration {
    /// The registration as it travelled, base64url.
    pub registration: String,
    /// The attestation key, a JWK of its RFC 7638 members.
    pub attestation: serde_json::Value,
}

/// A report: the revoked Host, its enrollment, and each registration accepted from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyReport {
    /// `…/host/<host_id>`.
    pub host: String,
    /// The Host's enrollment at the coordinator, base64url: its identity key bound to its
    /// `host_id`.
    pub enrollment: String,
    pub registrations: Vec<ReportedRegistration>,
}

/// The attestation keys `report` proves were the revoked Host's, by thumbprint: every registration
/// it carries names that Host, verifies under the identity key its enrollment binds to it, and
/// under the attestation key it names. Refused whole when one does not.
pub fn verify(report: &KeyReport) -> Result<(Identifier, BTreeSet<String>), String> {
    let host = Identifier::parse(&report.host)
        .map_err(|why| format!("`{}` is not an identifier: {why}", report.host))?;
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
    let host_id = uuid_text(&enrollment.body().host_id);
    if host.name().map(ToString::to_string).as_deref() != Some(host_id.as_str()) {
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
        let key = AttestationKey::of_jwk(&reported.attestation)?;
        if key.thumbprint() != body.attestation {
            return Err(
                "a reported registration names another attestation key than the one reported"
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
                 own attestation key"
                    .to_owned(),
            );
        }
        denied.insert(body.attestation.clone());
    }
    Ok((host, denied))
}

/// How a coordinator reaches the Authority Plane: `keys.report` with its own token
/// (`key-reporter@plane/authority`).
pub trait KeyReports: Send + Sync {
    /// Answers once the Authority Plane acknowledged the report.
    fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), Refusal>>;
}

/// Sends every report `registrar` holds pending: each acknowledged is marked so, each refused or
/// unanswered stays pending and goes again at the next pass. Answers how many were acknowledged.
pub async fn send(
    registrar: &Registrar,
    link: &dyn KeyReports,
    reporter: &Principal,
) -> Result<usize, Refusal> {
    let mut acknowledged = 0;
    for (host_id, report) in registrar.pending_reports()? {
        match link.report(&report).await {
            Ok(()) => {
                registrar.reported(reporter, &host_id)?;
                acknowledged += 1;
            }
            Err(refusal) => {
                tracing::warn!(
                    event.name = "host.registration.report_pending",
                    component = "host",
                    host = %report.host,
                    code = refusal.code,
                    reason = %refusal.reason,
                    "the keys of a revoked Host are not reported yet: sent again at the next pass"
                );
            }
        }
    }
    Ok(acknowledged)
}
