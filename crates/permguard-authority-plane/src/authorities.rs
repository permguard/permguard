// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The authorities that attest identifiers at `/token` (`req1-iam-community.md` Trust the CA at
//! the Authority Plane): each owned by the platform or one tenant, named by its owner and `id`,
//! `active`, `disabled` or `retired`, with the prefixes it vouches for.
//!
//! | Rule                       | Here                                                         |
//! | -------------------------- | ------------------------------------------------------------ |
//! | Longest match              | [`attesting`]: the one authority whose prefix is the longest that covers an identifier, whatever its state |
//! | States                     | [`State`]: only `active` attests; what a disabled or retired one covers is refused, never passed to a shorter one |
//! | What a tenant's attests    | [`check`]: its prefixes inside its tenant's identifiers (`authority_forbidden`) |
//! | Service accounts           | never attested: [`attests`]                                  |
//!
//! The authorities and their revision live in the Authority Plane's state, the table of
//! [`crate::state`] named [`STORE`]: no configuration holds one. Only `x509` is served here; a
//! `spiffe` authority, its bundle and mapping, and the fetcher that reads CRLs and bundles, fit
//! the same table.

use permguard_core::extension::{AuthorityRef, Owner};
use permguard_core::identifier::{Identifier, Principal, Tenant};
use serde::{Deserialize, Serialize};

use crate::key::{self, Key};
use crate::state::{self, Item};
use permguard_host::x509;

/// The table's name among the Authority Plane's state.
pub const STORE: &str = "authorities";
/// The domain the authorities' changes run in.
pub const DOMAIN: &str = "authority.authorities";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "authorities";
/// The most prefixes one authority names.
pub const MAX_PREFIXES: usize = 256;
/// The most certificates one anchor holds.
pub const MAX_ANCHORS: usize = 16;

/// Whether an authority attests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Attests.
    Active,
    /// Attests nothing, keeps its prefixes: what they cover is refused.
    Disabled,
    /// Disabled for good: its owner never uses its `id` again.
    Retired,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Retired => "retired",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "disabled" => Some(Self::Disabled),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }
}

/// An authority's CRL: read from `url` by the trust fetcher, or given as `pem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pem: Option<String>,
}

/// One authority, as the state holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trusted {
    /// [`state::PLATFORM`], or the tenant.
    pub owner: String,
    pub id: String,
    pub state: State,
    /// `x509`.
    pub format: String,
    /// The CA certificates, PEM, one a string: a CA rotates by adding its new one first.
    pub anchors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<Crl>,
    pub prefixes: Vec<Key>,
}

/// The only format served here.
pub const X509: &str = "x509";

impl Item for Trusted {
    fn key(&self) -> String {
        format!("{}/{}", self.owner, self.id)
    }

    fn owner(&self) -> String {
        self.owner.clone()
    }

    fn terms(&self) -> Vec<String> {
        self.prefixes.iter().map(Key::to_string).collect()
    }
}

impl Trusted {
    /// Its owner, typed.
    pub fn owner_ref(&self) -> Owner {
        owner_of(&self.owner).unwrap_or(Owner::Platform)
    }

    /// The authority, by owner and `id`, as a token's `permguard_attestation` names it.
    pub fn reference(&self) -> AuthorityRef {
        AuthorityRef {
            owner: self.owner_ref(),
            id: self.id.clone(),
        }
    }

    /// Whether `other` states the same authority: its certificates compared as DER, whatever
    /// PEM spelled them.
    pub fn same(&self, other: &Trusted) -> bool {
        self.owner == other.owner
            && self.id == other.id
            && self.state == other.state
            && self.format == other.format
            && self.crl == other.crl
            && self.prefixes == other.prefixes
            && self.anchors_der().ok() == other.anchors_der().ok()
    }

    /// Its anchors, DER.
    pub fn anchors_der(&self) -> Result<Vec<Vec<u8>>, String> {
        let mut all = Vec::new();
        for pem in &self.anchors {
            all.extend(x509::pem_certificates(pem)?);
        }
        Ok(all)
    }
}

/// The owner a name states: [`state::PLATFORM`], or a tenant.
pub fn owner_of(name: &str) -> Option<Owner> {
    if name == state::PLATFORM {
        return Some(Owner::Platform);
    }
    Tenant::parse(name).map(Owner::Tenant)
}

/// The name of `owner`, as the state keeps it.
pub fn owner_name(owner: Owner) -> String {
    match owner {
        Owner::Platform => state::PLATFORM.to_owned(),
        Owner::Tenant(tenant) => tenant.to_string(),
    }
}

/// Why an authority cannot be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// Not well formed: `invalid_argument`.
    Argument(String),
    /// A tenant's authority reaching outside its tenant: `authority_forbidden`.
    Forbidden(String),
}

/// Checks `authority` as `own`, the Authority Plane, would hold it: an `id` of `[a-z0-9-]`, 1 to
/// 63 characters; `x509`, with at least one CA certificate and a CRL that reads; prefixes in
/// the Authority Plane's namespace, and, for a tenant's, inside that tenant's identifiers.
pub fn check(authority: &Trusted, own: &Identifier) -> Result<(), Invalid> {
    let argument = |why: String| Err(Invalid::Argument(why));
    let id = &authority.id;
    if id.is_empty()
        || id.len() > 63
        || id.starts_with('-')
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return argument(format!(
            "`{id}` is not an authority id: 1 to 63 of a-z, 0-9 and `-`, not starting with `-`"
        ));
    }
    let Some(owner) = owner_of(&authority.owner) else {
        return argument(format!("`{}` is no owner", authority.owner));
    };
    if authority.format != X509 {
        return argument(format!(
            "`{}` is not a format this Authority Plane serves: `x509`",
            authority.format
        ));
    }
    let anchors = authority.anchors_der().map_err(Invalid::Argument)?;
    if anchors.is_empty() || anchors.len() > MAX_ANCHORS {
        return argument(format!(
            "an anchor holds 1 to {MAX_ANCHORS} CA certificates"
        ));
    }
    for anchor in &anchors {
        x509::check_anchor(anchor).map_err(Invalid::Argument)?;
    }
    if let Some(crl) = &authority.crl {
        match (&crl.url, &crl.pem) {
            (Some(url), None) => {
                if !url.starts_with("https://") {
                    return argument(format!("the CRL's `url` `{url}` is not https"));
                }
            }
            (None, Some(pem)) => {
                x509::pem_crl(pem).map_err(Invalid::Argument)?;
            }
            _ => return argument("a CRL is a `url` or a `pem`, one of the two".to_owned()),
        }
    }
    if authority.prefixes.is_empty() || authority.prefixes.len() > MAX_PREFIXES {
        return argument(format!("an authority names 1 to {MAX_PREFIXES} prefixes"));
    }
    for (at, prefix) in authority.prefixes.iter().enumerate() {
        if authority.prefixes[..at].contains(prefix) {
            return argument(format!("the prefix `{prefix}` is named twice"));
        }
        if prefix.org() != own.org() || prefix.partition() != own.partition() {
            return argument(format!(
                "the prefix `{prefix}` is outside this Authority Plane's trust domain and \
                 partition, `{}{}/{}/`",
                permguard_core::identifier::SCHEME,
                own.org(),
                own.partition()
            ));
        }
        if let Owner::Tenant(tenant) = owner
            && !prefix.within_tenant(own, tenant)
        {
            return Err(Invalid::Forbidden(format!(
                "the prefix `{prefix}` is outside the tenant `{tenant}`: a tenant's authority \
                 attests only its principals, `{own}/tenants/{tenant}/`, and its applications, \
                 `…/application/tenants/{tenant}/`"
            )));
        }
    }
    Ok(())
}

/// The authority that answers for `identifier`, and the prefix it does so by: the one whose
/// prefix is the longest that covers it, whatever its state.
pub fn attesting<'a>(
    authorities: &'a [Trusted],
    identifier: &Identifier,
) -> Option<(&'a Trusted, &'a Key)> {
    authorities
        .iter()
        .flat_map(|authority| {
            authority
                .prefixes
                .iter()
                .map(move |prefix| (authority, prefix))
        })
        .filter(|(_, prefix)| prefix.covers(identifier))
        .max_by_key(|(_, prefix)| prefix.depth())
}

/// Whether `identifier` may be attested at all: a service account proves itself with its key,
/// never with an attestation.
pub fn attests(identifier: &Identifier) -> bool {
    identifier.principal() != Some(Principal::ServiceAccount)
}

/// Every prefix of `authorities` that also names `prefix`, but `of`'s: two authorities never hold
/// the same prefix.
pub fn holder_of<'a>(authorities: &'a [Trusted], prefix: &Key, of: &str) -> Option<&'a Trusted> {
    authorities.iter().find(|authority| {
        authority.key() != of && authority.prefixes.iter().any(|held| held == prefix)
    })
}

/// The authority that would answer for what `prefix` names once `prefix` is taken away from
/// `of`: a shorter prefix of another authority that covers it. `None` when nothing would.
pub fn shorter_holder<'a>(
    authorities: &'a [Trusted],
    prefix: &Key,
    of: &str,
) -> Option<&'a Trusted> {
    authorities
        .iter()
        .filter(|authority| authority.key() != of)
        .flat_map(|authority| authority.prefixes.iter().map(move |held| (authority, held)))
        .filter(|(_, held)| *held != prefix && held.covers_key(prefix))
        .max_by_key(|(_, held)| held.depth())
        .map(|(authority, _)| authority)
}

/// Every candidate term an identifier may be attested by: what a backend finds authorities by.
pub fn terms_of(identifier: &Identifier) -> Vec<String> {
    key::candidates(identifier)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_host::x509::testing::Ca;

    const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";

    fn own() -> Identifier {
        Identifier::parse(AP).expect("an identifier")
    }

    fn authority(owner: &str, id: &str, prefixes: &[&str]) -> Trusted {
        Trusted {
            owner: owner.to_owned(),
            id: id.to_owned(),
            state: State::Active,
            format: X509.to_owned(),
            anchors: vec![Ca::new(id, None).pem()],
            crl: None,
            prefixes: prefixes
                .iter()
                .map(|prefix| Key::parse(prefix).expect("a prefix"))
                .collect(),
        }
    }

    #[test]
    fn sec_037_a_tenants_authority_attests_only_its_tenants_identifiers() {
        let inside = authority(
            "application",
            "corporate-ca",
            &[
                "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/",
                "permguard://acme.com/global/us-east-1/application/tenants/application/",
            ],
        );
        check(&inside, &own()).expect("inside its tenant");
        for outside in [
            "permguard://acme.com/global/eu-west-1/data-plane/",
            "permguard://acme.com/global/eu-west-1/host/",
            "permguard://acme.com/global/eu-west-1/application/orders",
            "permguard://acme.com/global/eu-west-1/application/",
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/",
            "permguard://acme.com/global/us-east-1/authority-plane/tenants/application/identity/",
        ] {
            let refused = check(
                &authority("application", "corporate-ca", &[outside]),
                &own(),
            );
            assert!(matches!(refused, Err(Invalid::Forbidden(_))), "{outside}");
        }
        check(
            &authority(
                "platform",
                "acme-ca",
                &["permguard://acme.com/global/eu-west-1/"],
            ),
            &own(),
        )
        .expect("the platform's reaches the partition");
        assert!(matches!(
            check(
                &authority("platform", "acme-ca", &["permguard://pluto.com/global/"]),
                &own()
            ),
            Err(Invalid::Argument(_))
        ));
    }

    #[test]
    fn the_longest_prefix_answers_whatever_its_state() {
        let mut spire = authority(
            "platform",
            "acme-spire",
            &["permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01"],
        );
        let ca = authority(
            "platform",
            "acme-ca",
            &["permguard://acme.com/global/eu-west-1/"],
        );
        let payments =
            Identifier::parse("permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01")
                .expect("an identifier");
        let billing =
            Identifier::parse("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01")
                .expect("an identifier");
        let both = vec![ca.clone(), spire.clone()];
        assert_eq!(attesting(&both, &payments).expect("one").0.id, "acme-spire");
        assert_eq!(attesting(&both, &billing).expect("one").0.id, "acme-ca");
        spire.state = State::Disabled;
        let both = vec![ca.clone(), spire.clone()];
        assert_eq!(
            attesting(&both, &payments).expect("one").0.state,
            State::Disabled,
            "a disabled authority still answers for what it covers, refusing it"
        );
        let prefix = &spire.prefixes[0];
        assert_eq!(
            shorter_holder(&both, prefix, &spire.key()).map(|held| held.id.as_str()),
            Some("acme-ca"),
            "taking the prefix away would pass it to the shorter one"
        );
        assert!(holder_of(&both, prefix, &ca.key()).is_some());
    }

    #[test]
    fn a_service_account_is_never_attested() {
        let account = Identifier::parse(
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing",
        )
        .expect("an identifier");
        assert!(!attests(&account));
        let person = Identifier::parse(
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia",
        )
        .expect("an identifier");
        assert!(attests(&person));
    }
}
