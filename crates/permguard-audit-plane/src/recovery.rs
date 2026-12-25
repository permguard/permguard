// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A restored Authority Plane's export, read with the recovery principal's certificate
//! (`req1-iam-community.md` Restore and clone; D-892): a restored Authority Plane issues no token
//! until it is reconciled, so `restore reconcile` reads its space's trails here over mutual TLS,
//! with no token.
//!
//! | The caller                                                  | Answered                       |
//! | ----------------------------------------------------------- | ------------------------------ |
//! | no certificate shown                                        | `unauthenticated`              |
//! | a certificate no recovery principal of `auditPlane.recovery` | `unauthenticated`             |
//! | a recovery principal of another Host                         | `forbidden`                   |
//! | the recovery principal of the Host named                     | every trail of that Host's Authority Plane space, whole, with its seals; the read recorded |
//!
//! It is the one read the certificate is admitted for: every other route of the Audit Plane asks a
//! token, and the same certificate without one is refused there.

use serde::Serialize;

use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::planes::settings::RecoveryPrincipal;
use permguard_core::{AccessDenial, AuditEvent, Fact, Subject};
use permguard_host::composition::AuditSchema;
use permguard_host::identity::record::uuid_text;

use crate::Refusal;
use crate::plane::AuditPlane;
use crate::reads::{TrailExport, host_id_of, not_found};

/// The record of each recovery read, in the Audit Plane's own trail.
pub const AUDIT_RECOVERY_READ: &str = "audit.recovery.read";

/// The Audit Plane's audit schema: the recovery reads it answers.
pub struct AuditPlaneAudit;

impl AuditSchema for AuditPlaneAudit {
    const NAME: &'static str = "audit-plane.v1";
    const ACTIONS: &'static [&'static str] = &[AUDIT_RECOVERY_READ];
}

/// Every trail of a Host's Authority Plane space, whole, with its seals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpaceExport {
    pub host_id: String,
    pub plane_id: String,
    /// The Authority Plane's identifier, as its registration here names it.
    pub identifier: String,
    pub trails: Vec<TrailExport>,
}

/// Who a recovery read is answered to: the fingerprint of the certificate shown, 64 lower-case
/// hex, and the Host it recovers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovering {
    pub fingerprint: String,
    pub host_id: [u8; 16],
}

impl AuditPlane {
    /// The recovery principal `shown`, the SHA-256 of the certificate the connection proved, may
    /// read the Authority Plane's space of the Host `host_id`: what the answer is recorded under.
    pub fn recovering(&self, shown: Option<&str>, host_id: &str) -> Result<Recovering, Refusal> {
        let Some(shown) = shown.map(str::to_ascii_lowercase) else {
            return Err(Refusal::Denied(AccessDenial::unauthenticated(
                "the recovery read takes the recovery principal's certificate, over mutual TLS",
            )));
        };
        let host_id = host_id_of(host_id)?;
        let principals: Vec<&RecoveryPrincipal> = self
            .recovery()
            .iter()
            .filter(|principal| principal.fingerprint == shown)
            .collect();
        if principals.is_empty() {
            return Err(Refusal::Denied(AccessDenial::unauthenticated(
                "the certificate shown is no recovery principal of this Audit Plane: every read \
                 but a restored Authority Plane's export asks an access token",
            )));
        }
        let host = uuid_text(&host_id);
        if !principals
            .iter()
            .any(|principal| host_of(&principal.host).as_deref() == Some(host.as_str()))
        {
            return Err(Refusal::Denied(AccessDenial::forbidden(format!(
                "the recovery principal is not the one of the Host {host}"
            ))));
        }
        Ok(Recovering {
            fingerprint: shown,
            host_id,
        })
    }

    /// Every trail of the Authority Plane's space of the Host `recovering` names, whole, with its
    /// seals, as it stands here.
    pub fn recovery_export(&self, recovering: &Recovering) -> Result<SpaceExport, Refusal> {
        self.readable()?;
        let host = uuid_text(&recovering.host_id);
        let registry = self
            .registrar()
            .registry()
            .map_err(Refusal::of_registration)?;
        let (plane_id, identifier) = registry
            .spaces
            .iter()
            .find(|(_, held)| {
                held.host_id == host
                    && PermguardId::parse(&held.identifier)
                        .is_ok_and(|identifier| identifier.kind() == Kind::AuthorityPlane)
            })
            .map(|(plane_id, held)| (plane_id.clone(), held.identifier.clone()))
            .ok_or_else(|| {
                not_found(format!(
                    "the Host {host} registered no Authority Plane at this Audit Plane"
                ))
            })?;
        let space = host_id_of(&plane_id)?;
        let mut trails = Vec::new();
        for trail in self
            .store()
            .host_trails(&recovering.host_id)
            .map_err(Refusal::unavailable)?
            .into_iter()
            .filter(|trail| trail.key.plane_id == Some(space))
        {
            trails.push(self.export_of(&trail)?);
        }
        Ok(SpaceExport {
            host_id: host,
            plane_id,
            identifier,
            trails,
        })
    }

    /// Records that `recovering` read `export`, in the Audit Plane's own trail, before it is
    /// answered: an Audit Plane that records nothing answers no recovery read.
    pub async fn record_recovery(
        &self,
        recovering: &Recovering,
        export: &SpaceExport,
    ) -> Result<(), Refusal> {
        let Some(audit) = self.audit() else {
            return Err(Refusal::unavailable(
                "this Audit Plane composes no audit recorder: a recovery read is recorded, or not \
                 answered",
            ));
        };
        let principal = format!("cert:sha256:{}", recovering.fingerprint);
        let trails = u64::try_from(export.trails.len()).unwrap_or(u64::MAX);
        let facts = [
            ("host_id", Fact::Text(&export.host_id)),
            ("plane_id", Fact::Text(&export.plane_id)),
            ("trails", Fact::Uint(trails)),
        ];
        let event = AuditEvent::new(AUDIT_RECOVERY_READ, Subject::Principal(&principal))
            .on(&export.identifier)
            .with_facts(&facts);
        audit
            .record_event(&event)
            .await
            .map_err(Refusal::unavailable)
    }
}

/// The `host_id` of a Host's identifier.
fn host_of(identifier: &PermguardId) -> Option<String> {
    identifier.name().map(ToString::to_string)
}
