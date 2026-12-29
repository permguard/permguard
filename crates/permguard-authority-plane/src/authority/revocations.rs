// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's own revocations (`req1-iam-community.md` Revocation), at runtime.
//!
//! | Part                 | Rule                                                                       |
//! | -------------------- | -------------------------------------------------------------------------- |
//! | A Host revoked       | `POST /authority/v1/revocations/hosts`, under `tokens.revoke` on `plane/authority`: its tokens marked revoked, and no token for it again |
//! | A key denied         | by a CRL of its source, in the change that brings the CRL: no token for it in any certificate or proof |
//! | A key reported       | `POST /authority/v1/revocations/keys`, under `keys.report` on `plane/authority`: a revoked Host's credential keys, each proved the Host's by a registration its identity key and the key itself signed |
//! | Read                 | `GET /authority/v1/revocations`, paginated, under `tokens.read` on `plane/authority`; the Hosts revoked and the keys denied under `keys.report`, a coordinator's; the Hosts revoked alone to the Inventory Plane the platform record names, on a token bound to its credential |
//! | `/token`             | refuses a revoked Host and a denied key, `invalid_client`, read in the token's transaction |
//! | Audit                | every revocation a security mutation: the space's next `security_seq`, its record whole in the trail of the tenant it is about |

use permguard_authority_contract::management::ManagementAnswer;
use permguard_authority_contract::revocations::{HOST, KEY, RevocationList, RevocationView};
use permguard_core::authz::Resource;
use permguard_core::authz::{Actor, operations};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::security::SecuritySeq;
use permguard_core::{ErrorClass, Fact, codes};
use permguard_host::operations::mutation::{Applied, Applying, Failure};
use serde::{Deserialize, Serialize};

use super::answers::state_failure;
use super::{Authority, Refusal, RevokedTokens, actions, invalid, resource, unavailable};
use crate::authority::ChangeError;
use crate::revocations::{self, Revocation, Revoked};
use crate::state::{Item, Written};
use crate::tokens::IssuedToken;
use permguard_host::membership::registration::report::{
    self as key_report, KeyReport, ReportedRegistration,
};

/// `POST /authority/v1/revocations/hosts`: the Host to revoke, by its identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeHost {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// `…/host/<host_id>`, of this Authority Plane's trust domain and partition.
    pub identifier: String,
}

/// `POST /authority/v1/revocations/keys`: the keys of a Host this Authority Plane revoked, as a
/// coordinator that held its registrations reports them (`keys.report`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportKeys {
    /// The request's idempotency key and what it is bound to.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// `…/host/<host_id>`: the Host revoked.
    pub host: String,
    /// The Host's enrollment at the coordinator, base64url.
    pub enrollment: String,
    /// Each registration the coordinator accepted from it, with the credential key its call
    /// proved.
    pub registrations: Vec<ReportedRegistration>,
}

/// What a report of keys answers: the keys it denied now, none when all were denied before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysReported {
    pub answer: ManagementAnswer,
    pub denied: Vec<RevocationView>,
}

/// The most revocations one page holds, and how many when the caller names none (Management
/// APIs, List).
const MAX_PAGE: usize = 1_000;
const DEFAULT_PAGE: usize = 100;

/// `revoked` as the API shows it.
fn view_of(revoked: Revoked) -> RevocationView {
    match revoked {
        Revoked::Host { identifier, at } => RevocationView {
            revoked: HOST.to_owned(),
            identifier: Some(identifier.to_string()),
            thumbprint: None,
            identity_source: None,
            serial: None,
            revoked_at: super::rfc3339(at),
        },
        Revoked::Key {
            thumbprint,
            identity_source,
            serial,
            at,
        } => RevocationView {
            revoked: KEY.to_owned(),
            identifier: None,
            thumbprint: Some(thumbprint),
            identity_source: Some(identity_source),
            serial: Some(serial),
            revoked_at: super::rfc3339(at),
        },
        Revoked::Reported {
            thumbprint,
            host,
            at,
        } => RevocationView {
            revoked: KEY.to_owned(),
            identifier: Some(host.to_string()),
            thumbprint: Some(thumbprint),
            identity_source: None,
            serial: None,
            revoked_at: super::rfc3339(at),
        },
    }
}

/// What revoking a Host answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRevoked {
    pub answer: ManagementAnswer,
    pub revocation: RevocationView,
}

impl Authority {
    /// Records `revocation`, whole, as part `part` of `parts` of the security mutation `taken`
    /// numbers, in the trail of `tenant`, before the change writes anything.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_revocation(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        resource: &Resource,
        revocation: &Revocation,
        taken: SecuritySeq,
        part: u64,
        parts: u64,
    ) -> Result<(), Failure<ChangeError>> {
        let after = serde_json::to_string(revocation).map_err(|error| {
            Failure::Refused(ChangeError::Invalid(format!(
                "the revocation did not encode: {error}"
            )))
        })?;
        let facts = [
            ("revocation", Fact::Text(revocation.kind())),
            ("after", Fact::Text(&after)),
            ("security_epoch", Fact::Uint(taken.epoch())),
            ("security_number", Fact::Uint(taken.number())),
            ("part", Fact::Uint(part)),
            ("parts", Fact::Uint(parts)),
        ];
        self.record_security(
            applying,
            actions::REVOCATION_RECORDED,
            principal,
            resource,
            revocation.kind(),
            &facts,
        )
    }

    /// Records `revocation`, a security mutation of its own, with the space's next
    /// `security_seq`, raised in the change's own operation.
    pub(super) fn revocation_recorded(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        resource: &Resource,
        revocation: &Revocation,
    ) -> Result<(), Failure<ChangeError>> {
        let taken = self.counter.next(applying).map_err(state_failure)?;
        self.record_revocation(applying, principal, resource, revocation, taken, 1, 1)?;
        Ok(())
    }

    /// Whether `identifier` is a Host revoked, or one of `keys` denied: no token is issued to it.
    pub(super) fn barred(&self, identifier: &PermguardId, keys: &[&str]) -> Result<bool, String> {
        let mut terms = vec![revocations::host_term(identifier)];
        terms.extend(keys.iter().map(|key| revocations::key_term(key)));
        self.revocations
            .matching(&terms)
            .map(|found| !found.is_empty())
            .map_err(|error| error.to_string())
    }

    /// `GET /authority/v1/revocations[?page_size=…&page_token=…]`: every revocation under
    /// `tokens.read`; under `keys.report`, what a coordinator that holds registrations reads to
    /// refuse a revoked Host and report its keys, and to revoke the registration of a key denied
    /// (D-WP21-6, Revocation: Key of a replica revoked): the Hosts revoked and the keys denied,
    /// never a source's other revocations; and to the Inventory Plane the platform record
    /// names, on a token bound to its credential, the Hosts revoked alone, which it refuses.
    pub fn list_revocations(
        &self,
        actor: &Actor,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<RevocationList, Refusal> {
        let hosts_only = match self.admit_on(actor, operations::TOKENS_READ, &resource()) {
            Ok(_) => false,
            Err(_) if self.names_the_inventory(actor) => true,
            Err(refused) => {
                self.admit_on(actor, operations::KEYS_REPORT, &resource())
                    .map_err(|_| refused)?;
                false
            }
        };
        let size = page_size.unwrap_or(DEFAULT_PAGE);
        if size == 0 || size > MAX_PAGE {
            return Err(invalid(format!("`page_size` is 1 to {MAX_PAGE}")));
        }
        let revision = self.revocations.revision().map_err(unavailable)?;
        let mut held = self.revocations.all().map_err(unavailable)?;
        if hosts_only {
            held.retain(|item| matches!(item, Revoked::Host { .. }));
        }
        held.sort_by_key(Item::key);
        if let Some(after) = page_token.filter(|token| !token.is_empty()) {
            held.retain(|item| item.key().as_str() > after);
        }
        let next_page_token = if held.len() > size {
            held.truncate(size);
            held.last().map(Item::key).unwrap_or_default()
        } else {
            String::new()
        };
        Ok(RevocationList {
            revision,
            revocations: held.into_iter().map(view_of).collect(),
            next_page_token,
        })
    }

    /// Whether `actor` is the Inventory Plane the platform record names, on a token bound to its
    /// credential: what reads the Hosts revoked to refuse them (`req1-iam-community.md`
    /// Revocation, Host compromised).
    fn names_the_inventory(&self, actor: &Actor) -> bool {
        let Actor::Authenticated(context) = actor else {
            return false;
        };
        // A token's caller, its token bound to its credential's key as every token is.
        let bound = context.confirmation().is_some();
        let permguard_core::authz::Principal::Identifier { identifier, .. } =
            context.authorization_principal()
        else {
            return false;
        };
        bound
            && identifier.kind() == Kind::InventoryPlane
            && self
                .platform_record()
                .is_some_and(|record| record.inventory().identifier == *identifier)
    }

    /// `POST /authority/v1/revocations/hosts`: revokes a compromised Host (Revocation, Host
    /// compromised). Its live tokens are marked revoked and it gets no token again; the Control,
    /// Audit and Inventory Planes suspend its memberships and report the keys it registered.
    pub fn revoke_host(&self, actor: &Actor, revoke: RevokeHost) -> Result<HostRevoked, Refusal> {
        let principal = self.admit_on(actor, operations::TOKENS_REVOKE, &resource())?;
        self.admitted(actor, None, operations::TOKENS_REVOKE)?;
        let identifier = PermguardId::parse(revoke.identifier.as_str()).map_err(|why| {
            invalid(format!(
                "`{}` is not an identifier: {why}",
                revoke.identifier
            ))
        })?;
        if identifier.kind() != Kind::Host
            || identifier.org() != self.own.org()
            || identifier.partition() != self.own.partition()
        {
            return Err(invalid(format!(
                "`{identifier}` is not a Host of this Authority Plane's trust domain and partition"
            )));
        }
        let now = self.now();
        let item = Revoked::Host {
            identifier: identifier.clone(),
            at: now,
        };
        let key = item.key();
        let subject = identifier.clone();
        let (answer, _) = self.transact(
            &principal,
            revocations::DOMAIN,
            "authority.revocations.host",
            actions::HOST_REVOKED,
            &revoke.idempotency,
            &revoke,
            &key,
            || {
                if self
                    .revocations
                    .get(&key)
                    .map_err(|error| ChangeError::Unavailable(error.to_string()))?
                    .is_some()
                {
                    return Err(ChangeError::Refused(permguard_core::ApiError::new(
                        ErrorClass::Conflict,
                        codes::common::CONFLICT,
                        format!("the Host `{identifier}` is revoked already"),
                    )));
                }
                Ok(())
            },
            |applying| {
                self.revocation_recorded(
                    applying,
                    &principal,
                    &super::resource(),
                    &Revocation::from(&item),
                )?;
                let revision = self
                    .revocations
                    .change(
                        Some(applying),
                        vec![Written::put(item.clone())],
                        &principal,
                        now,
                    )
                    .map_err(state_failure)?;
                let revoked = self.revoke(
                    None,
                    &|token: &IssuedToken| token.subject == subject,
                    &principal,
                    now,
                )?;
                Ok(Applied {
                    revision: revision.revision,
                    target: Some(key.clone()),
                    value: HostRevoked {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            revision.revision,
                            revoked,
                            now,
                            false,
                        ),
                        revocation: view_of(item.clone()),
                    },
                })
            },
            |operation_id: String| {
                let held = self
                    .revocations
                    .get(&key)
                    .map_err(unavailable)?
                    .ok_or_else(|| unavailable("the revocation a restart resolved is not held"))?;
                Ok(HostRevoked {
                    answer: self.answer(
                        operation_id,
                        self.revocations.revision().map_err(unavailable)?,
                        RevokedTokens::default(),
                        now,
                        false,
                    ),
                    revocation: view_of(held),
                })
            },
        )?;
        Ok(answer)
    }

    /// `POST /authority/v1/revocations/keys`: a revoked Host's credential keys, reported by a
    /// coordinator that held its registrations (Revocation, Host compromised). Denied only for a
    /// Host this Authority Plane revoked itself, each proved the Host's by a registration its
    /// identity key and the key itself signed; its tokens are marked revoked, and it gets no token
    /// again. A key denied before is acknowledged again, so the coordinator's retry ends.
    pub fn report_keys(&self, actor: &Actor, report: ReportKeys) -> Result<KeysReported, Refusal> {
        let principal = self.admit_on(actor, operations::KEYS_REPORT, &resource())?;
        self.admitted(actor, None, operations::KEYS_REPORT)?;
        let host = PermguardId::parse(report.host.as_str())
            .map_err(|why| invalid(format!("`{}` is not an identifier: {why}", report.host)))?;
        let (host, keys) = key_report::verify(&KeyReport {
            host,
            enrollment: report.enrollment.clone(),
            registrations: report.registrations.clone(),
        })
        .map_err(invalid)?;
        if host.org() != self.own.org() || host.partition() != self.own.partition() {
            return Err(invalid(format!(
                "`{host}` is not a Host of this Authority Plane's trust domain and partition"
            )));
        }
        let now = self.now();
        let host_key = revocations::host_term(&host);
        let target = format!("keys/{host}");
        let (answer, _) = self.transact(
            &principal,
            revocations::DOMAIN,
            "authority.revocations.keys",
            actions::KEYS_REPORTED,
            &report.idempotency,
            &report,
            &target,
            || match self
                .revocations
                .get(&host_key)
                .map_err(|error| ChangeError::Unavailable(error.to_string()))?
            {
                Some(Revoked::Host { .. }) => Ok(()),
                _ => Err(ChangeError::Refused(permguard_core::ApiError::new(
                    ErrorClass::Conflict,
                    codes::common::CONFLICT,
                    format!(
                        "the Host `{host}` is not revoked here: an Authority Plane denies the \
                             keys of a Host it revoked itself"
                    ),
                ))),
            },
            |applying| {
                let mut written = Vec::new();
                for thumbprint in &keys {
                    if self
                        .revocations
                        .get(&revocations::key_term(thumbprint))
                        .map_err(state_failure)?
                        .is_none()
                    {
                        written.push(Revoked::Reported {
                            thumbprint: thumbprint.clone(),
                            host: host.clone(),
                            at: now,
                        });
                    }
                }
                let parts = u64::try_from(written.len()).unwrap_or(u64::MAX);
                if !written.is_empty() {
                    let taken = self.counter.next(applying).map_err(state_failure)?;
                    for (part, item) in (1..).zip(&written) {
                        self.record_revocation(
                            applying,
                            &principal,
                            &super::resource(),
                            &Revocation::from(item),
                            taken,
                            part,
                            parts,
                        )?;
                    }
                }
                let revision = if written.is_empty() {
                    self.revocations.revision().map_err(state_failure)?
                } else {
                    self.revocations
                        .change(
                            Some(applying),
                            written.iter().cloned().map(Written::put).collect(),
                            &principal,
                            now,
                        )
                        .map_err(state_failure)?
                        .revision
                };
                let denied: std::collections::BTreeSet<String> = written
                    .iter()
                    .map(|item| match item {
                        Revoked::Reported { thumbprint, .. } => thumbprint.clone(),
                        _ => String::new(),
                    })
                    .collect();
                let revoked = self.revoke(
                    None,
                    &|token: &IssuedToken| {
                        token.key.as_ref().is_some_and(|key| denied.contains(key))
                    },
                    &principal,
                    now,
                )?;
                Ok(Applied {
                    revision,
                    target: Some(target.clone()),
                    value: KeysReported {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            revision,
                            revoked,
                            now,
                            false,
                        ),
                        denied: written.into_iter().map(view_of).collect(),
                    },
                })
            },
            |operation_id: String| {
                Ok(KeysReported {
                    answer: self.answer(
                        operation_id,
                        self.revocations.revision().map_err(unavailable)?,
                        RevokedTokens::default(),
                        now,
                        false,
                    ),
                    denied: Vec::new(),
                })
            },
        )?;
        Ok(answer)
    }
}
