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
//! | What a tenant's attests    | [`check`]: its prefixes inside its tenant's identifiers (`identity_source_forbidden`) |
//! | Service accounts           | attested as any principal, when it exists and is active: an automated operator proves itself with a certificate or an SVID, never only an access key (D-962) |
//!
//! | Format   | Attests with                                                                  |
//! | -------- | ----------------------------------------------------------------------------- |
//! | `x509`   | its CA certificates, and its CRL: given, or read from its `url` by the trust fetcher |
//! | `spiffe` | a trust domain's X.509-SVIDs, under the bundle the trust fetcher reads from its endpoint or a fixed root, each SPIFFE ID mapped by its rules (`req1-iam-community.md` Authority Plane and SPIFFE) |
//!
//! The authorities and their revision live in the Authority Plane's state, the table of
//! [`crate::state`] named [`STORE`]: no configuration holds one. What the trust fetcher reads, a
//! bundle or a CRL, is the authority's material, [`Fetched`], kept in the same item.

use permguard_authority_contract::published::MapRule;
use permguard_core::extension::{AuthorityRef, Owner};
use permguard_core::identifier::{Identifier, Tenant};
use serde::{Deserialize, Serialize};

use crate::key::{self, Key};
use crate::state::{self, Item};
use permguard_host::spiffe;
use permguard_host::x509;

/// The table's name among the Authority Plane's state.
pub const STORE: &str = "authorities";
/// The domain the authorities' changes run in.
pub const DOMAIN: &str = "authority.authorities";
/// The directory of the table on a volume, below `spaces/<plane_id>/data/`.
pub const DIRECTORY: &str = "trust/authorities";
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

/// How a SPIFFE bundle endpoint is trusted (`req1-iam-community.md` Federation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// By a public TLS certificate: the URL alone is needed at the start.
    #[default]
    HttpsWeb,
    /// By an SVID of the same trust domain, `endpoint_spiffe_id`, under the bundle held: a first
    /// bundle is handed over once.
    HttpsSpiffe,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HttpsWeb => "https_web",
            Self::HttpsSpiffe => "https_spiffe",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "https_web" => Some(Self::HttpsWeb),
            "https_spiffe" => Some(Self::HttpsSpiffe),
            _ => None,
        }
    }
}

/// A SPIFFE trust domain's bundle endpoint: read again on the bundle's refresh hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleEndpoint {
    pub url: String,
    #[serde(default)]
    pub profile: Profile,
    /// With `https_spiffe`: the SPIFFE ID the endpoint shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_spiffe_id: Option<String>,
    /// Seconds past which, without a fresh bundle, no token is issued under the authority;
    /// [`BUNDLE_MAX_AGE`] when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u64>,
}

/// What a `spiffe` authority holds beside its prefixes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spiffe {
    /// The SPIFFE name of the domain: an SVID is verified only with this domain's bundle.
    pub trust_domain: String,
    /// Its bundle endpoint; `None` for a fixed root, the authority's `anchors`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<BundleEndpoint>,
    /// The rules that map each SPIFFE ID to its identifier: exactly one maps it.
    pub map: Vec<MapRule>,
}

/// What the trust fetcher read for an authority, its last good material: a bundle from its
/// endpoint, or its CRL from its `url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fetched {
    /// When it was read, or the first bundle handed over.
    pub at: u64,
    /// The bundle's CA certificates, PEM.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roots: Vec<String>,
    /// The bundle's `spiffe_sequence`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// The bundle's `spiffe_refresh_hint`, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_hint: Option<u64>,
    /// The CRL read from `crl.url`, PEM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<String>,
}

/// One authority, as the state holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trusted {
    /// [`state::PLATFORM`], or the tenant.
    pub owner: String,
    pub id: String,
    pub state: State,
    /// `x509` or `spiffe`.
    pub format: String,
    /// The CA certificates, PEM, one a string: a CA rotates by adding its new one first. A
    /// `spiffe` authority's fixed root; none for one read from a bundle endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<Crl>,
    pub prefixes: Vec<Key>,
    /// A `spiffe` authority's trust domain, bundle endpoint and rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spiffe: Option<Spiffe>,
    /// What the trust fetcher last read for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched: Option<Fetched>,
}

/// An authority of CA certificates.
pub const X509: &str = "x509";
/// An authority of a SPIFFE trust domain.
pub const SPIFFE: &str = "spiffe";
/// How long a bundle serves without a fresh one when `bundle.max_age` is left out: 24 hours.
pub const BUNDLE_MAX_AGE: u64 = 24 * 3_600;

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
    /// PEM spelled them; what the fetcher read is no part of what its owner states.
    pub fn same(&self, other: &Trusted) -> bool {
        self.owner == other.owner
            && self.id == other.id
            && self.state == other.state
            && self.format == other.format
            && self.crl == other.crl
            && self.prefixes == other.prefixes
            && self.spiffe == other.spiffe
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

    /// The CA certificates in force, DER: its anchors, or, for a `spiffe` authority read from a
    /// bundle endpoint, the roots of the bundle held, none before the first one is read.
    pub fn roots_der(&self) -> Result<Vec<Vec<u8>>, String> {
        match self.bundle() {
            None => self.anchors_der(),
            Some(_) => {
                let mut all = Vec::new();
                for pem in self.fetched.iter().flat_map(|fetched| &fetched.roots) {
                    all.extend(x509::pem_certificates(pem)?);
                }
                Ok(all)
            }
        }
    }

    /// The roots in force, PEM, as [`Self::roots_der`] reads them.
    pub fn roots_pem(&self) -> Vec<String> {
        match self.bundle() {
            None => self.anchors.clone(),
            Some(_) => self
                .fetched
                .as_ref()
                .map(|fetched| fetched.roots.clone())
                .unwrap_or_default(),
        }
    }

    /// Its bundle endpoint, for a `spiffe` authority that reads one.
    pub fn bundle(&self) -> Option<&BundleEndpoint> {
        self.spiffe
            .as_ref()
            .and_then(|spiffe| spiffe.bundle.as_ref())
    }

    /// Its CRL in force, PEM: the one given, or the one the fetcher read from its `url`; `None`
    /// without a CRL, or with one still to read.
    pub fn crl_pem(&self) -> Option<&str> {
        let crl = self.crl.as_ref()?;
        match &crl.pem {
            Some(pem) => Some(pem),
            None => self
                .fetched
                .as_ref()
                .and_then(|fetched| fetched.crl.as_deref()),
        }
    }

    /// Until when the bundle it holds attests, for a `spiffe` authority read from a bundle
    /// endpoint: `bundle.max_age` after it was read; `None` before the first one.
    pub fn fresh_until(&self) -> Option<u64> {
        let bundle = self.bundle()?;
        let fetched = self
            .fetched
            .as_ref()
            .filter(|fetched| !fetched.roots.is_empty())?;
        Some(
            fetched
                .at
                .saturating_add(bundle.max_age.unwrap_or(BUNDLE_MAX_AGE)),
        )
    }

    /// Whether its material attests at `now`: a bundle read within `bundle.max_age`; a CRL to read
    /// read at all, its `nextUpdate` being the chain's check.
    pub fn material_in_force(&self, now: u64) -> bool {
        if self.bundle().is_some() && self.fresh_until().is_none_or(|until| now >= until) {
            return false;
        }
        self.crl.is_none() || self.crl_pem().is_some()
    }

    /// This authority as its owner states it now, keeping of `held`, the one it replaces, what
    /// the fetcher read from the same source when it is not older than what `self` brings.
    pub fn carried_from(mut self, held: Option<&Trusted>) -> Self {
        let Some(held) = held else {
            return self;
        };
        let source = |authority: &Trusted| {
            (
                authority.crl.as_ref().and_then(|crl| crl.url.clone()),
                authority.spiffe.as_ref().map(|spiffe| {
                    (
                        spiffe.trust_domain.clone(),
                        spiffe.bundle.as_ref().map(|bundle| {
                            (
                                bundle.url.clone(),
                                bundle.profile,
                                bundle.endpoint_spiffe_id.clone(),
                            )
                        }),
                    )
                }),
            )
        };
        let newer = match (&held.fetched, &self.fetched) {
            (Some(held), Some(brought)) => held.sequence >= brought.sequence,
            (Some(_), None) => true,
            (None, _) => false,
        };
        if source(held) == source(&self) && newer {
            self.fetched = held.fetched.clone();
        }
        self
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

/// The key of the authority `reference` names, as the state keeps it and every token issued under
/// it records it.
pub fn key_of(reference: &AuthorityRef) -> String {
    format!("{}/{}", owner_name(reference.owner), reference.id)
}

/// Why an authority cannot be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// Not well formed: `invalid_argument`.
    Argument(String),
    /// A tenant's authority reaching outside its tenant: `identity_source_forbidden`.
    Forbidden(String),
}

/// Checks the address of trust material the fetcher reads: `https://`, or `http://`, which it
/// reads in `development` only, with a host.
fn check_fetched_url(url: &str, what: &str) -> Result<(), Invalid> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| Invalid::Argument(format!("the {what} `{url}` is not https")))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.contains('@') || url.contains('#') {
        return Err(Invalid::Argument(format!(
            "the {what} `{url}` names no host, or names a user or a fragment"
        )));
    }
    Ok(())
}

/// Checks what a `spiffe` authority states: its trust domain, its bundle endpoint and the
/// profile it is trusted by, or a fixed root, and its rules.
fn check_spiffe(authority: &Trusted, own: &Identifier) -> Result<(), Invalid> {
    let argument = |why: String| Err(Invalid::Argument(why));
    let Some(spiffe) = &authority.spiffe else {
        return argument("a `spiffe` authority names its `trust_domain` and its `map`".to_owned());
    };
    spiffe::check_trust_domain(&spiffe.trust_domain).map_err(Invalid::Argument)?;
    if authority.crl.is_some() {
        return argument(
            "a `spiffe` authority holds no CRL: a bundle drops a root, never lists certificates"
                .to_owned(),
        );
    }
    match (&spiffe.bundle, authority.anchors.is_empty()) {
        (Some(bundle), true) => {
            check_fetched_url(&bundle.url, "bundle endpoint")?;
            match (bundle.profile, &bundle.endpoint_spiffe_id) {
                (Profile::HttpsWeb, None) => {}
                (Profile::HttpsSpiffe, Some(id)) => {
                    let id = spiffe::SpiffeId::parse(id).map_err(Invalid::Argument)?;
                    if id.trust_domain() != spiffe.trust_domain {
                        return argument(format!(
                            "the endpoint's SPIFFE ID `{id}` is not of the trust domain `{}`",
                            spiffe.trust_domain
                        ));
                    }
                }
                (Profile::HttpsWeb, Some(_)) => {
                    return argument(
                        "`endpoint_spiffe_id` goes with the profile `https_spiffe`".to_owned(),
                    );
                }
                (Profile::HttpsSpiffe, None) => {
                    return argument(
                        "the profile `https_spiffe` names the endpoint's `endpoint_spiffe_id`"
                            .to_owned(),
                    );
                }
            }
            if bundle.max_age == Some(0) {
                return argument("`bundle.max_age` is at least one second".to_owned());
            }
        }
        (None, false) => {}
        _ => {
            return argument(
                "a `spiffe` authority reads its bundle from an endpoint (`bundle`) or holds a                  fixed root (`anchor`), one of the two"
                    .to_owned(),
            );
        }
    }
    if spiffe.map.is_empty() || spiffe.map.len() > spiffe::MAX_RULES {
        return argument(format!(
            "a `spiffe` authority maps by 1 to {} rules",
            spiffe::MAX_RULES
        ));
    }
    for rule in &spiffe.map {
        spiffe::check_rule(rule, &spiffe.trust_domain, own).map_err(Invalid::Argument)?;
    }
    Ok(())
}

/// Checks `authority` as `own`, the Authority Plane, would hold it: an `id` of `[a-z0-9-]`, 1 to
/// 63 characters; `x509`, with at least one CA certificate and a CRL that reads, or `spiffe`, its
/// trust domain, bundle endpoint or fixed root, and rules; prefixes in the Authority Plane's
/// namespace, and, for a tenant's, inside that tenant's identifiers.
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
    match authority.format.as_str() {
        X509 if authority.spiffe.is_none() => {}
        X509 => {
            return argument(
                "an `x509` authority names no trust domain, bundle or mapping".to_owned(),
            );
        }
        SPIFFE => check_spiffe(authority, own)?,
        other => {
            return argument(format!(
                "`{other}` is not a format this Authority Plane serves: `x509` or `spiffe`"
            ));
        }
    }
    let anchors = authority.anchors_der().map_err(Invalid::Argument)?;
    if (authority.bundle().is_none() && anchors.is_empty()) || anchors.len() > MAX_ANCHORS {
        return argument(format!(
            "an anchor holds 1 to {MAX_ANCHORS} CA certificates"
        ));
    }
    for anchor in &anchors {
        x509::check_anchor(anchor).map_err(Invalid::Argument)?;
    }
    if let Some(crl) = &authority.crl {
        match (&crl.url, &crl.pem) {
            (Some(url), None) => check_fetched_url(url, "CRL's `url`")?,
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
            spiffe: None,
            fetched: None,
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

    /// `req1-iam-community.md` Attestation, 1. Create the CA: an anchor that constrains URI names
    /// is refused `invalid_argument`, naming why and the DNS form to use, never trusted with the
    /// constraint stripped; the domain's CA limited by a DNS subtree is trusted.
    #[test]
    fn an_anchor_that_constrains_uri_names_is_refused_naming_the_dns_form() {
        let prefixes = ["permguard://acme.com/global/eu-west-1/"];
        let mut constrained = authority("platform", "acme-ca", &prefixes);
        constrained.anchors = vec![Ca::uri_constrained("acme CA", "acme.com").pem()];
        let Err(Invalid::Argument(why)) = check(&constrained, &own()) else {
            panic!("a URI subtree is refused as an argument");
        };
        assert!(why.contains("constrains URI names"), "{why}");
        assert!(
            why.contains("nameConstraints=critical,permitted;DNS:<domain>"),
            "{why}"
        );
        let mut domain = authority("platform", "acme-ca", &prefixes);
        domain.anchors = vec![Ca::new("acme CA", Some("acme.com")).pem()];
        check(&domain, &own()).expect("a DNS subtree");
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

    fn spiffe(bundle: Option<BundleEndpoint>, anchors: Vec<String>) -> Trusted {
        Trusted {
            format: SPIFFE.to_owned(),
            anchors,
            spiffe: Some(Spiffe {
                trust_domain: "acme.com".to_owned(),
                bundle,
                map: vec![MapRule {
                    spiffe: "spiffe://acme.com/ns/payments/sa/{name}".to_owned(),
                    permguard: "permguard://acme.com/global/eu-west-1/data-plane/{name}".to_owned(),
                }],
            }),
            ..authority(
                "platform",
                "acme-spire",
                &["permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01"],
            )
        }
    }

    fn endpoint(profile: Profile, id: Option<&str>) -> Option<BundleEndpoint> {
        Some(BundleEndpoint {
            url: "https://spire.acme.com:8443".to_owned(),
            profile,
            endpoint_spiffe_id: id.map(str::to_owned),
            max_age: None,
        })
    }

    /// `req1-iam-community.md` Authority Plane and SPIFFE, The bundle: a `spiffe` authority names
    /// its trust domain and its rules, and reads its bundle from an endpoint, trusted by a public
    /// certificate or by an SVID of its trust domain, or holds a fixed root; never both, never a
    /// CRL, never a rule outside its trust domain or the Authority Plane's partition.
    #[test]
    fn a_spiffe_authority_states_its_trust_domain_its_source_and_its_rules() {
        check(
            &spiffe(endpoint(Profile::HttpsWeb, None), Vec::new()),
            &own(),
        )
        .expect("an endpoint");
        check(
            &spiffe(
                endpoint(Profile::HttpsSpiffe, Some("spiffe://acme.com/spire/server")),
                Vec::new(),
            ),
            &own(),
        )
        .expect("an endpoint trusted by its SVID");
        let root = Ca::new("acme root", None).pem();
        check(&spiffe(None, vec![root.clone()]), &own()).expect("a fixed root");
        let refused = |authority: Trusted, why: &str| {
            assert!(
                matches!(check(&authority, &own()), Err(Invalid::Argument(_))),
                "{why}"
            );
        };
        refused(spiffe(None, Vec::new()), "neither an endpoint nor a root");
        refused(
            spiffe(endpoint(Profile::HttpsWeb, None), vec![root]),
            "both an endpoint and a root",
        );
        refused(
            spiffe(endpoint(Profile::HttpsSpiffe, None), Vec::new()),
            "https_spiffe names the endpoint's SPIFFE ID",
        );
        refused(
            spiffe(
                endpoint(Profile::HttpsSpiffe, Some("spiffe://evil.com/spire/server")),
                Vec::new(),
            ),
            "an endpoint of another trust domain",
        );
        refused(
            spiffe(
                endpoint(Profile::HttpsWeb, Some("spiffe://acme.com/spire/server")),
                Vec::new(),
            ),
            "https_web names no SPIFFE ID",
        );
        let mut ftp = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new());
        if let Some(bundle) = ftp
            .spiffe
            .as_mut()
            .and_then(|spiffe| spiffe.bundle.as_mut())
        {
            bundle.url = "ftp://spire.acme.com/bundle".to_owned();
        }
        refused(ftp, "a scheme the fetcher does not read");
        let mut unmapped = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new());
        if let Some(spiffe) = &mut unmapped.spiffe {
            spiffe.map.clear();
        }
        refused(unmapped, "no rule");
        let mut elsewhere = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new());
        if let Some(spiffe) = &mut elsewhere.spiffe {
            spiffe.map[0].permguard =
                "permguard://pluto.com/global/eu-west-1/data-plane/{name}".to_owned();
        }
        refused(elsewhere, "a rule outside the partition");
        let mut revoking = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new());
        revoking.crl = Some(Crl {
            url: Some("https://pki.acme.com/acme.crl".to_owned()),
            pem: None,
        });
        refused(revoking, "a CRL");
        let mut x509 = authority(
            "platform",
            "acme-ca",
            &["permguard://acme.com/global/eu-west-1/"],
        );
        x509.spiffe = spiffe(None, Vec::new()).spiffe;
        refused(x509, "an x509 authority with a mapping");
    }

    /// What the fetcher read is kept when the authority is set again from the same source, and
    /// dropped when its source changes, whatever its rules become.
    #[test]
    fn what_the_fetcher_read_is_kept_from_the_same_source_only() {
        let mut held = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new());
        held.fetched = Some(Fetched {
            at: 10,
            roots: vec![Ca::new("root", None).pem()],
            sequence: Some(5),
            refresh_hint: None,
            crl: None,
        });
        let same = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new()).carried_from(Some(&held));
        assert_eq!(same.fetched, held.fetched);
        assert!(
            same.same(&held),
            "what was read is no part of what is stated"
        );
        let mut moved = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new());
        if let Some(bundle) = moved
            .spiffe
            .as_mut()
            .and_then(|spiffe| spiffe.bundle.as_mut())
        {
            bundle.url = "https://spire2.acme.com:8443".to_owned();
        }
        assert_eq!(moved.carried_from(Some(&held)).fetched, None);
        let mut remapped = spiffe(endpoint(Profile::HttpsWeb, None), Vec::new());
        if let Some(spiffe) = &mut remapped.spiffe {
            spiffe.map[0].spiffe = "spiffe://acme.com/ns/billing/sa/{name}".to_owned();
        }
        let remapped = remapped.carried_from(Some(&held));
        assert_eq!(remapped.fetched, held.fetched, "the same endpoint");
    }

    /// `req1-iam-community.md` CL Configuration (defaults: "`bundle.max_age`: 24 hours, a field of
    /// a `spiffe` authority's `bundle`, in the Authority Plane's state"), Authority Plane and
    /// SPIFFE (Failure: "its last good material serves until `bundle.max_age`"): the bundle of the
    /// specification's `acme-spire.yml`, `{ url: … }` with no `max_age`, read as the Authority
    /// Plane's state reads it, serves 24 hours after it was read and not a second more.
    #[test]
    fn a_bundle_with_no_max_age_serves_twenty_four_hours() {
        let bundle: BundleEndpoint =
            serde_json::from_value(serde_json::json!({ "url": "https://spire.acme.com:8443" }))
                .expect("the bundle of acme-spire.yml");
        assert_eq!(bundle.max_age, None, "left out, as the example leaves it");
        assert_eq!(BUNDLE_MAX_AGE, 24 * 60 * 60);
        let read_at = 1_800_000_000;
        let mut spire = spiffe(Some(bundle), Vec::new());
        assert_eq!(spire.fresh_until(), None, "no bundle read yet");
        assert!(!spire.material_in_force(read_at), "no bundle, no token");
        spire.fetched = Some(Fetched {
            at: read_at,
            roots: vec![Ca::new("acme spire", None).pem()],
            sequence: None,
            refresh_hint: None,
            crl: None,
        });
        assert_eq!(spire.fresh_until(), Some(read_at + 24 * 60 * 60));
        assert!(spire.material_in_force(read_at + 23 * 60 * 60 + 59 * 60));
        assert!(spire.material_in_force(read_at + 24 * 60 * 60 - 1));
        assert!(
            !spire.material_in_force(read_at + 24 * 60 * 60),
            "past 24 hours without a fresh bundle the authority attests nothing"
        );
    }
}
