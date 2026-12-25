// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard_tenant` (`req1-iam-community.md` Tenants), typed: the claim's name and the rest of the
//! token's claims are the contract's, `permguard_authority_contract::claims`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::identifier::{Tenant, TenantType};

/// The value of `permguard_tenant`: the tenant its `sub` names, and the type of the principal's
/// identity record, which decides how far it reaches (`req1-iam-community.md` Tenants). A member a Plane does not know
/// inside it informs and constrains nothing, so it is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantClaim {
    pub id: Tenant,
    pub r#type: TenantType,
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
        ] {
            assert!(
                serde_json::from_value::<TenantClaim>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }
}
