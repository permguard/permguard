// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard_tenant` (`req1-iam-community.md` Tenants), typed: the claim's name and the rest of the
//! token's claims are the contract's, `permguard_authority_contract::claims`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::identifier::{Kind, ObjectKind, PermguardId, Tenant, TenantType};

/// The value of `permguard_tenant`: the tenant its `sub` names, its fourth segment, and the type of
/// the identity record that admitted the credential at `/token`, which decides how far it reaches
/// (`req1-iam-community.md` Tenants). A member a Plane does not know inside it informs and
/// constrains nothing, so it is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantClaim {
    pub id: Tenant,
    pub r#type: TenantType,
}

impl TenantClaim {
    /// The tenant a token of `subject` names in `permguard_tenant` (`req1-iam-community.md` What a
    /// Plane checks, step 7): `Some` of the tenant of `sub` for an `identity`, a `workload` or an
    /// `application` of an identity pool, whose token carries the claim; `None` for a Host or a
    /// Plane, whose token carries none. Any other `sub`, an `identity-source` or a pool without
    /// its object, is never issued, and refuses the token.
    pub fn required_for(subject: &PermguardId) -> Result<Option<Tenant>, &'static str> {
        if subject.kind() != Kind::IdentityPool {
            return Ok(None);
        }
        match subject.object_kind() {
            Some(ObjectKind::Identity | ObjectKind::Workload | ObjectKind::Application) => {
                Ok(Some(subject.tenant()))
            }
            Some(ObjectKind::IdentitySource) => {
                Err("its sub is an Identity Source, never a caller")
            }
            None => Err("its sub is an identity pool, not an object of one"),
            // Parsed by every edition, never issued by Community's Authority Plane (D-021).
            Some(_) => Err("its sub is an object kind Community does not serve"),
        }
    }

    /// Step 7 on a token of `subject` carrying `claim`, its `permguard_tenant` as read: required,
    /// and naming the tenant of `sub`, for an object of an identity pool; refused on any other
    /// token. A claim that does not read, a missing or unknown `type` among it, refuses the token
    /// before this, where the claim is read.
    pub fn check(
        subject: &PermguardId,
        claim: Option<TenantClaim>,
    ) -> Result<Option<TenantClaim>, &'static str> {
        match (Self::required_for(subject)?, claim) {
            (Some(tenant), Some(claim)) if claim.id == tenant => Ok(Some(claim)),
            (Some(_), Some(_)) => Err("its permguard_tenant is not the tenant its sub names"),
            (Some(_), None) => Err("the sub of an identity pool without permguard_tenant"),
            (None, Some(_)) => Err("permguard_tenant on the token of a Host or a Plane"),
            (None, None) => Ok(None),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct TenantClaimForm {
    id: String,
    #[serde(rename = "type")]
    kind: String,
}

impl Serialize for TenantClaim {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TenantClaimForm {
            id: self.id.to_string(),
            kind: self.r#type.as_str().to_owned(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TenantClaim {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let form = TenantClaimForm::deserialize(deserializer)?;
        let id = Tenant::parse(&form.id)
            .ok_or_else(|| serde::de::Error::custom("permguard_tenant.id is not a tenant"))?;
        let r#type = match form.kind.as_str() {
            "administration" => TenantType::Administration,
            "application" => TenantType::Application,
            _ => {
                return Err(serde::de::Error::custom(
                    "permguard_tenant.type is not administration or application",
                ));
            }
        };
        Ok(Self { id, r#type })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn permguard_tenant_reads_and_writes_its_id_and_type_and_ignores_what_it_does_not_know() {
        let claim: TenantClaim = serde_json::from_value(serde_json::json!(
            { "id": "platform", "type": "application", "plan": "gold" }
        ))
        .expect("a tenant claim");
        assert_eq!(claim.id, Tenant::Platform);
        assert_eq!(claim.r#type, TenantType::Application);
        assert_eq!(
            serde_json::to_value(claim).expect("written"),
            serde_json::json!({ "id": "platform", "type": "application" })
        );
        for refused in [
            serde_json::json!({ "id": "Platform", "type": "application" }),
            serde_json::json!({ "id": "application", "type": "application" }),
            serde_json::json!({ "id": "0104829374610293", "type": "application" }),
            serde_json::json!({ "id": "platform", "type": "tenant" }),
            serde_json::json!({ "id": "platform" }),
            serde_json::json!({ "id": "platform", "type": null }),
        ] {
            assert!(
                serde_json::from_value::<TenantClaim>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }

    fn identifier(text: &str) -> PermguardId {
        PermguardId::parse(text).expect("an identifier")
    }

    /// Step 7: the claim is required, naming the tenant of `sub`, for an identity, a workload or
    /// an application of an identity pool; refused for a Host or a Plane; any other `sub` refuses
    /// the token.
    #[test]
    fn permguard_tenant_follows_from_the_sub() {
        const POOL: &str = "permguard://cluster.local/global/local-region";
        let account = Tenant::parse("1048293746102938").expect("an Account ID");
        let claim = |id: Tenant, r#type: TenantType| Some(TenantClaim { id, r#type });
        for (sub, tenant) in [
            (
                "platform/identity-pool/default/identity/lucia",
                Tenant::Platform,
            ),
            (
                "platform/identity-pool/default/workload/billing",
                Tenant::Platform,
            ),
            (
                "platform/identity-pool/default/application/invoices",
                Tenant::Platform,
            ),
            (
                "1048293746102938/identity-pool/default/application/invoices",
                account,
            ),
        ] {
            let subject = identifier(&format!("{POOL}/{sub}"));
            for r#type in [TenantType::Administration, TenantType::Application] {
                assert_eq!(
                    TenantClaim::check(&subject, claim(tenant, r#type)),
                    Ok(claim(tenant, r#type)),
                    "{sub}"
                );
            }
            let other = if tenant == Tenant::Platform {
                account
            } else {
                Tenant::Platform
            };
            assert!(
                TenantClaim::check(&subject, claim(other, TenantType::Application)).is_err(),
                "{sub}: another tenant"
            );
            assert!(
                TenantClaim::check(&subject, None).is_err(),
                "{sub}: no claim"
            );
        }
        for sub in [
            "platform/host/0198f2aa-0000-7000-8000-000000000001",
            "platform/data-plane/default",
            "platform/control-plane/default",
            "platform/authority-plane",
        ] {
            let subject = identifier(&format!("{POOL}/{sub}"));
            assert_eq!(TenantClaim::check(&subject, None), Ok(None), "{sub}");
            assert!(
                TenantClaim::check(
                    &subject,
                    claim(Tenant::Platform, TenantType::Administration)
                )
                .is_err(),
                "{sub}: a claim on a Host's or a Plane's token"
            );
        }
        for sub in [
            "platform/identity-pool/default/identity-source/acme-ca",
            "platform/identity-pool/default",
            // Enterprise's object kinds: parsed, never issued by Community (D-021).
            "platform/identity-pool/default/group/admins",
            "platform/identity-pool/default/tool/read-file",
        ] {
            let subject = identifier(&format!("{POOL}/{sub}"));
            for carried in [None, claim(Tenant::Platform, TenantType::Administration)] {
                assert!(TenantClaim::check(&subject, carried).is_err(), "{sub}");
            }
        }
    }
}
