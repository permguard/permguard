// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The authorities at runtime (`req1-iam-community.md` Trust the CA at the Authority Plane):
//! `AttestationService` and `/authority/v1/attestations`, under `identity-sources.read` and
//! `identity-sources.write`, on `plane/authority` for the platform's and on
//! `plane/authority/tenant/<t>` for t's.
//!
//! | Rule                 | Where                                                             |
//! | -------------------- | ----------------------------------------------------------------- |
//! | Owner's scope        | every call acts on the authorities of one owner, named by `tenant` |
//! | What a tenant's attests | [`authorities::check`]: `identity_source_forbidden`                  |
//! | One prefix, one authority | [`Authority::judge`]: `conflict`, naming no owner             |
//! | No fallback          | [`Authority::judge`]: `trust_widening` unless `allow_widen` and the caller manages the authority that takes the prefix over |
//! | Never locked out     | [`Authority::judge`]: `admin_lockout`                             |
//! | Revision             | the owner's, against `expected_revision`; the table's rises too    |
//! | Revocation           | every token whose identifier's authority the change moves, or whose anchor or bundle root it removes, or whose SPIFFE ID's rules it changes |
//! | One trust domain     | [`Authority::judge`]: a trust domain registered once per owner (`conflict`) |
//! | Audit                | a security mutation, with the whole authority before and after in the trail |

use permguard_core::idempotency::Idempotency;
use std::collections::BTreeMap;

use permguard_core::authz::{Actor, operations};
use permguard_core::extension::Owner;
use permguard_core::identifier::Tenant;
use permguard_core::{ApiError, ErrorClass, Fact, codes};
use permguard_host::operations::mutation::{Applied, Applying, Failure};
use serde::{Deserialize, Serialize};

use super::plans::{self, Controlled};
use super::{
    Authority, DEFAULT_PAGE, MAX_PAGE, Refusal, RevokedTokens, actions, conflict, failure, invalid,
    not_found, resource, tenant_resource, token_failure, unavailable,
};
use crate::accounts::AccountsError;
use crate::authorities::{self, BundleEndpoint, Crl, Fetched, Profile, Spiffe, State, Trusted};
use crate::key::Key;
use crate::revocations::{Revocation, Revoked};
use crate::state::{Item, Written};
use crate::tokens::{IssuedToken, status};
use permguard_authority_contract::published::MapRule;
use permguard_host::spiffe;
use permguard_host::x509;

/// An authority's certificates, as the API carries them: one PEM text, one or more CA
/// certificates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorBody {
    pub pem: String,
}

/// A SPIFFE trust domain's bundle endpoint, as the API carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleBody {
    pub url: String,
    /// `https_web`, the default, or `https_spiffe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// With `https_spiffe`: the endpoint's SPIFFE ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_spiffe_id: Option<String>,
    /// With `https_spiffe`: the first bundle, in the SPIFFE trust bundle format, handed over once;
    /// read, never answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial: Option<String>,
    /// Seconds; 24 hours when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u64>,
}

/// One authority, as the API carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityBody {
    pub id: String,
    /// `platform` or the tenant: answered, never read from a request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// `active`, `disabled` or `retired`: answered, and read by `apply`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// `x509` or `spiffe`.
    pub format: String,
    /// The CA certificates of an `x509` authority, or a `spiffe` one's fixed root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<AnchorBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl: Option<Crl>,
    pub prefixes: Vec<String>,
    /// With `spiffe`: the trust domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    /// With `spiffe`: the bundle endpoint, unless a fixed root is the anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<BundleBody>,
    /// With `spiffe`: the rules that map each SPIFFE ID to its identifier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub map: Vec<MapRule>,
}

impl AuthorityBody {
    fn of(authority: &Trusted) -> Self {
        let spiffe = authority.spiffe.as_ref();
        Self {
            id: authority.id.clone(),
            owner: Some(authority.owner.clone()),
            state: Some(authority.state.as_str().to_owned()),
            format: authority.format.clone(),
            anchor: (!authority.anchors.is_empty()).then(|| AnchorBody {
                pem: authority.anchors.concat(),
            }),
            crl: authority.crl.clone(),
            prefixes: authority.prefixes.iter().map(Key::to_string).collect(),
            trust_domain: spiffe.map(|spiffe| spiffe.trust_domain.clone()),
            bundle: authority.bundle().map(|bundle| BundleBody {
                url: bundle.url.clone(),
                profile: Some(bundle.profile.as_str().to_owned()),
                endpoint_spiffe_id: bundle.endpoint_spiffe_id.clone(),
                initial: None,
                max_age: bundle.max_age,
            }),
            map: spiffe.map(|spiffe| spiffe.map.clone()).unwrap_or_default(),
        }
    }

    /// The authority this body states, of `owner`, in `state`, at `now`: its certificates read
    /// one by one, its prefixes in their canonical form, a first bundle handed over read as what
    /// the fetcher holds of it.
    pub fn read(&self, owner: &str, state: State, now: u64) -> Result<Trusted, Refusal> {
        let anchors = match &self.anchor {
            None => Vec::new(),
            Some(anchor) => x509::pem_certificates(&anchor.pem)
                .map_err(|why| invalid(format!("the anchor of `{}`: {why}", self.id)))?
                .iter()
                .map(|der| pem_of(der))
                .collect(),
        };
        let prefixes = self
            .prefixes
            .iter()
            .map(|prefix| {
                Key::parse(prefix.trim())
                    .map_err(|why| invalid(format!("`{prefix}` is not a prefix: {why}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let bundle = self
            .bundle
            .as_ref()
            .map(|bundle| {
                let profile = match bundle.profile.as_deref() {
                    None => Profile::HttpsWeb,
                    Some(profile) => Profile::parse(profile).ok_or_else(|| {
                        invalid(format!(
                            "`{profile}` is not a bundle endpoint's profile: `https_web` or \
                             `https_spiffe`"
                        ))
                    })?,
                };
                Ok::<_, Refusal>(BundleEndpoint {
                    url: bundle.url.trim().to_owned(),
                    profile,
                    endpoint_spiffe_id: bundle.endpoint_spiffe_id.clone(),
                    max_age: bundle.max_age,
                })
            })
            .transpose()?;
        let fetched = match self
            .bundle
            .as_ref()
            .and_then(|bundle| bundle.initial.as_deref())
        {
            None => None,
            Some(initial) => {
                let read = spiffe::Bundle::parse(initial.as_bytes())
                    .map_err(|why| invalid(format!("the first bundle of `{}`: {why}", self.id)))?;
                Some(Fetched {
                    at: now,
                    roots: read.roots.iter().map(|der| pem_of(der)).collect(),
                    sequence: Some(read.sequence),
                    refresh_hint: read.refresh_hint,
                    crl: None,
                })
            }
        };
        let spiffe = (self.trust_domain.is_some() || bundle.is_some() || !self.map.is_empty())
            .then(|| Spiffe {
                trust_domain: self.trust_domain.clone().unwrap_or_default(),
                bundle,
                map: self.map.clone(),
            });
        Ok(Trusted {
            owner: owner.to_owned(),
            id: self.id.trim().to_owned(),
            state,
            format: self.format.trim().to_owned(),
            anchors,
            crl: self.crl.clone(),
            prefixes,
            spiffe,
            fetched,
        })
    }
}

/// A certificate's DER, as one PEM block.
pub(crate) fn pem_of(der: &[u8]) -> String {
    pem_block("CERTIFICATE", der)
}

/// `der` as one PEM block of `label`.
pub(crate) fn pem_block(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

/// `GET /authority/v1/attestations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityList {
    pub authorities: Vec<AuthorityBody>,
    /// The authorities' revision.
    pub revision: u64,
    pub next_page_token: String,
}

/// `GET /authority/v1/attestations/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityGot {
    pub authority: AuthorityBody,
    /// The revision of its owner.
    pub revision: u64,
}

/// `PUT /authority/v1/attestations/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetAuthority {
    pub authority: AuthorityBody,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    #[serde(default)]
    pub allow_widen: bool,
    /// Under `operations.dual_control`, the plan another principal approved for this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// `POST /authority/v1/attestations/{id}:disable` and `:enable`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateChange {
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// Under `operations.dual_control`, the plan another principal approved for this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// `POST /authority/v1/attestations/{id}:retire`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetireAuthority {
    #[serde(default)]
    pub tenant: Option<String>,
    /// Whether its prefixes are released to a shorter authority.
    #[serde(default)]
    pub release: bool,
    #[serde(default)]
    pub allow_widen: bool,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// Under `operations.dual_control`, the plan another principal approved for this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// A prefix and the authority that attests it, before and after: `<owner>/<id>`, empty for none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefixChange {
    pub prefix: String,
    pub before: String,
    pub after: String,
}

/// What every change answers (Management APIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    /// `committed`, or `dry_run`.
    pub state: String,
    /// The owner's revision the change left; the one held, for a dry run.
    pub revision: u64,
    pub tokens_revoked: u64,
    /// `bounded`: no Plane acknowledges an authority.
    pub propagation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounded_at: Option<String>,
    pub witnessed: bool,
}

/// What carries the answer of a change (Management APIs), whose `witnessed` the change's commit
/// decides: `None` for what answers none.
pub(crate) trait Answered {
    fn answer(&mut self) -> Option<&mut ManagementAnswer>;
}

impl Answered for ManagementAnswer {
    fn answer(&mut self) -> Option<&mut ManagementAnswer> {
        Some(self)
    }
}

/// A change that answers in its `answer`.
macro_rules! answers_in_its_answer {
    ($($kind:ty),* $(,)?) => {
        $(impl Answered for $kind {
            fn answer(&mut self) -> Option<&mut ManagementAnswer> {
                Some(&mut self.answer)
            }
        })*
    };
}

answers_in_its_answer!(
    AuthorityAnswer,
    ApplyAnswer,
    super::AccountAnswer,
    super::KeyCreated,
    super::Deleted,
    super::KeyDeleted,
    super::TokenRevoked,
    super::plans::PlanApproved,
    super::revocations::HostRevoked,
    super::revocations::KeysReported,
    super::rights::SetAnswer,
    super::rights::RightsAnswer,
);

/// A change that answers none: no `witnessed` to give, an offline bootstrap and what the Plane
/// does of its own among them.
macro_rules! answers_none {
    ($($kind:ty),* $(,)?) => {
        $(impl Answered for $kind {
            fn answer(&mut self) -> Option<&mut ManagementAnswer> {
                None
            }
        })*
    };
}

answers_none!((), u64, super::rights::Bootstrapped, super::fetched::Kept);

impl<V> Answered for (ManagementAnswer, V) {
    fn answer(&mut self) -> Option<&mut ManagementAnswer> {
        Some(&mut self.0)
    }
}

/// What a change of one authority answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityAnswer {
    pub answer: ManagementAnswer,
    pub authority: AuthorityBody,
    pub prefixes: Vec<PrefixChange>,
}

/// One owner's authorities as `export` writes them and `apply` reads them: version 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritiesDocument {
    pub version: u64,
    pub owner: String,
    pub revision: u64,
    pub authorities: Vec<AuthorityBody>,
}

/// `POST /authority/v1/attestations:apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyAuthorities {
    pub document: AuthoritiesDocument,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub allow_widen: bool,
    /// Under `operations.dual_control`, the plan another principal approved for this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// One authority an apply adds, changes or retires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityChange {
    pub id: String,
    /// `added`, `changed` or `retired`.
    pub action: String,
}

/// What an apply answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyAnswer {
    pub answer: ManagementAnswer,
    pub changes: Vec<AuthorityChange>,
    pub prefixes: Vec<PrefixChange>,
}

fn coded(class: ErrorClass, code: &'static str, message: impl Into<String>) -> AccountsError {
    AccountsError::Refused(ApiError::new(class, code, message))
}

/// The authority attesting `key`'s identifiers, as `<owner>/<id>`, among `authorities`: the
/// holder of the longest prefix that covers all of it.
fn holder(authorities: &[Trusted], key: &Key) -> String {
    authorities
        .iter()
        .flat_map(|authority| authority.prefixes.iter().map(move |held| (authority, held)))
        .filter(|(_, held)| held.covers_key(key))
        .max_by_key(|(_, held)| held.depth())
        .map(|(authority, _)| authority.key())
        .unwrap_or_default()
}

impl Authority {
    /// The owner `tenant` names: the platform when absent.
    fn owner_of_request(&self, tenant: Option<&str>) -> Result<Owner, Refusal> {
        match tenant.map(str::trim).filter(|tenant| !tenant.is_empty()) {
            None => Ok(Owner::Platform),
            Some(name) => self.tenant(name).map(Owner::Tenant),
        }
    }

    fn owner_resource(owner: Owner) -> permguard_core::authz::Resource {
        match owner {
            Owner::Platform => resource(),
            Owner::Tenant(tenant) => tenant_resource(tenant),
        }
    }

    /// Whether `actor` may change the authorities of `owner`.
    fn manages(&self, actor: &Actor, owner: Owner) -> bool {
        self.authorization
            .authorize(
                actor,
                operations::IDENTITY_SOURCES_WRITE,
                &Self::owner_resource(owner),
            )
            .is_ok()
    }

    fn held_authorities(&self) -> Result<Vec<Trusted>, Refusal> {
        self.authorities.all().map_err(unavailable)
    }

    /// `GET /authority/v1/attestations[?tenant=…]`: one owner's, or, for a platform caller that
    /// names none, every owner's.
    pub fn list_authorities(
        &self,
        actor: &Actor,
        tenant: Option<&str>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<AuthorityList, Refusal> {
        let owner = self.owner_of_request(tenant)?;
        self.admit_on(
            actor,
            operations::IDENTITY_SOURCES_READ,
            &Self::owner_resource(owner),
        )?;
        let every_owner = tenant.is_none_or(|tenant| tenant.trim().is_empty());
        let size = page_size.unwrap_or(DEFAULT_PAGE);
        if size == 0 || size > MAX_PAGE {
            return Err(invalid(format!("`page_size` is 1 to {MAX_PAGE}")));
        }
        let owner_name = authorities::owner_name(owner);
        let mut listed: Vec<Trusted> = self
            .held_authorities()?
            .into_iter()
            .filter(|authority| every_owner || authority.owner == owner_name)
            .filter(|authority| {
                page_token.is_none_or(|after| after.is_empty() || authority.key().as_str() > after)
            })
            .collect();
        listed.sort_by_key(Item::key);
        let next_page_token = if listed.len() > size {
            listed.truncate(size);
            listed.last().map(Item::key).unwrap_or_default()
        } else {
            String::new()
        };
        // A caller sees only the revisions of the owners it manages: the table's for a platform
        // caller listing every owner, the owner's otherwise.
        let revision = if every_owner && owner == Owner::Platform {
            self.authorities.revision()
        } else {
            self.authorities.owner_revision(&owner_name)
        }
        .map_err(unavailable)?;
        Ok(AuthorityList {
            authorities: listed.iter().map(AuthorityBody::of).collect(),
            revision,
            next_page_token,
        })
    }

    /// `GET /authority/v1/attestations/{id}[?tenant=…]`.
    pub fn get_authority(
        &self,
        actor: &Actor,
        id: &str,
        tenant: Option<&str>,
    ) -> Result<AuthorityGot, Refusal> {
        let owner = self.owner_of_request(tenant)?;
        self.admit_on(
            actor,
            operations::IDENTITY_SOURCES_READ,
            &Self::owner_resource(owner),
        )?;
        let owner_name = authorities::owner_name(owner);
        let authority = self
            .authorities
            .get(&format!("{owner_name}/{id}"))
            .map_err(unavailable)?
            .ok_or_else(|| not_found(format!("no authority `{id}` of `{owner_name}`")))?;
        Ok(AuthorityGot {
            authority: AuthorityBody::of(&authority),
            revision: self
                .authorities
                .owner_revision(&owner_name)
                .map_err(unavailable)?,
        })
    }

    /// `GET /authority/v1/attestations:export[?tenant=…]`: one owner's authorities, in the
    /// format `apply` reads.
    pub fn export_authorities(
        &self,
        actor: &Actor,
        tenant: Option<&str>,
    ) -> Result<AuthoritiesDocument, Refusal> {
        let owner = self.owner_of_request(tenant)?;
        self.admit_on(
            actor,
            operations::IDENTITY_SOURCES_READ,
            &Self::owner_resource(owner),
        )?;
        let owner_name = authorities::owner_name(owner);
        Ok(AuthoritiesDocument {
            version: 1,
            owner: owner_name.clone(),
            revision: self
                .authorities
                .owner_revision(&owner_name)
                .map_err(unavailable)?,
            authorities: self
                .held_authorities()?
                .iter()
                .filter(|authority| authority.owner == owner_name)
                .map(AuthorityBody::of)
                .collect(),
        })
    }

    /// `PUT /authority/v1/attestations/{id}`: the authority of the caller's owner, new or
    /// replaced; a new one is `active`, a replaced one keeps its state.
    pub fn set_authority(
        &self,
        actor: &Actor,
        id: &str,
        set: SetAuthority,
    ) -> Result<AuthorityAnswer, Refusal> {
        if set.authority.id.trim() != id {
            return Err(invalid(format!(
                "the body names the authority `{}`, the path `{id}`",
                set.authority.id
            )));
        }
        let owner = self.owner_of_request(set.tenant.as_deref())?;
        let owner_name = authorities::owner_name(owner);
        let now = self.now();
        let proposed = set.authority.read(&owner_name, State::Active, now)?;
        self.change_one(
            actor,
            owner,
            id,
            actions::AUTHORITY_SET,
            "authority.attestations.set",
            &set.idempotency,
            &set,
            set.expected_revision,
            set.allow_widen,
            set.plan.as_deref(),
            &|held: Option<&Trusted>| match held {
                Some(held) if held.state == State::Retired => Err(coded(
                    ErrorClass::Conflict,
                    codes::common::CONFLICT,
                    format!("`{id}` is retired: its owner never uses the id again"),
                )),
                Some(held) => Ok(Trusted {
                    state: held.state,
                    ..proposed.clone()
                }
                .carried_from(Some(held))),
                None => Ok(proposed.clone()),
            },
        )
    }

    /// `POST /authority/v1/attestations/{id}:disable` or `:enable`.
    pub fn set_authority_state(
        &self,
        actor: &Actor,
        id: &str,
        enable: bool,
        change: StateChange,
    ) -> Result<AuthorityAnswer, Refusal> {
        let owner = self.owner_of_request(change.tenant.as_deref())?;
        let (action, operation) = if enable {
            (actions::AUTHORITY_ENABLED, "authority.attestations.enable")
        } else {
            (
                actions::AUTHORITY_DISABLED,
                "authority.attestations.disable",
            )
        };
        self.change_one(
            actor,
            owner,
            id,
            action,
            operation,
            &change.idempotency,
            &(enable, &change),
            change.expected_revision,
            false,
            change.plan.as_deref(),
            &|held: Option<&Trusted>| {
                let held =
                    held.ok_or_else(|| AccountsError::NotFound(format!("no authority `{id}`")))?;
                if held.state == State::Retired {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::common::CONFLICT,
                        format!("`{id}` is retired, for good"),
                    ));
                }
                Ok(Trusted {
                    state: if enable {
                        State::Active
                    } else {
                        State::Disabled
                    },
                    ..held.clone()
                })
            },
        )
    }

    /// `POST /authority/v1/attestations/{id}:retire`: disabled for good; with `release`, its
    /// prefixes go too, which may pass them to a shorter authority.
    pub fn retire_authority(
        &self,
        actor: &Actor,
        id: &str,
        retire: RetireAuthority,
    ) -> Result<AuthorityAnswer, Refusal> {
        let owner = self.owner_of_request(retire.tenant.as_deref())?;
        self.change_one(
            actor,
            owner,
            id,
            actions::AUTHORITY_RETIRED,
            "authority.attestations.retire",
            &retire.idempotency,
            &retire,
            retire.expected_revision,
            retire.allow_widen,
            retire.plan.as_deref(),
            &|held: Option<&Trusted>| {
                let held =
                    held.ok_or_else(|| AccountsError::NotFound(format!("no authority `{id}`")))?;
                Ok(Trusted {
                    state: State::Retired,
                    prefixes: if retire.release {
                        Vec::new()
                    } else {
                        held.prefixes.clone()
                    },
                    ..held.clone()
                })
            },
        )
    }

    /// One authority's change, decided by `next` on the authority as it stands when the change
    /// applies, under the tokens' revision row.
    #[allow(clippy::too_many_arguments)]
    fn change_one<R: Serialize>(
        &self,
        actor: &Actor,
        owner: Owner,
        id: &str,
        action: &'static str,
        operation: &'static str,
        idempotency: &Idempotency,
        request: &R,
        expected_revision: Option<u64>,
        allow_widen: bool,
        plan: Option<&str>,
        next: &dyn Fn(Option<&Trusted>) -> Result<Trusted, AccountsError>,
    ) -> Result<AuthorityAnswer, Refusal> {
        let principal = self.admit_on(
            actor,
            operations::IDENTITY_SOURCES_WRITE,
            &Self::owner_resource(owner),
        )?;
        self.admitted(
            actor,
            match owner {
                Owner::Tenant(tenant) => Some(tenant),
                Owner::Platform => None,
            },
            operations::IDENTITY_SOURCES_WRITE,
        )?;
        let owner_name = authorities::owner_name(owner);
        let key = format!("{owner_name}/{id}");
        let now = self.now();
        let approved = self.dual_controlled(
            actor,
            Controlled {
                action,
                operation: operations::IDENTITY_SOURCES_WRITE,
                resource: Self::owner_resource(owner),
                target: &key,
                request: plans::asked(request)?,
                plan,
            },
            now,
        )?;
        let approval = approved.as_ref().map(plans::Approval::of);
        let (answer, _) = self.transact(
            &principal,
            authorities::DOMAIN,
            operation,
            action,
            idempotency,
            request,
            &key,
            || Ok(()),
            |applying| {
                let held = self.authorities.all().map_err(state_failure)?;
                let before = held
                    .iter()
                    .find(|authority| authority.key() == key)
                    .cloned();
                let after = next(before.as_ref()).map_err(failure)?;
                if let Some(held) = &approved {
                    self.consume_plan(applying, held, &principal, now)?;
                }
                let judged = self
                    .judge_authorities(
                        Some(actor),
                        &owner_name,
                        expected_revision,
                        allow_widen,
                        &held,
                        std::slice::from_ref(&after),
                        true,
                    )
                    .map_err(failure)?;
                let denied = self.crl_denials(&judged.after, now)?;
                self.record_authorities(
                    applying,
                    &principal,
                    &[(before.as_ref(), &after)],
                    approval.as_ref(),
                    &denied,
                )?;
                self.deny_keys(applying, &denied, &principal, now)?;
                let revision = self
                    .authorities
                    .change(
                        Some(applying),
                        vec![Written::put(after.clone())],
                        &principal,
                        now,
                    )
                    .map_err(state_failure)?;
                let revoked = self.revoke_moved(&judged.after, &principal, now)?;
                Ok(Applied {
                    revision: revision.revision,
                    target: Some(key.clone()),
                    value: AuthorityAnswer {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            judged.owner_revision + 1,
                            revoked,
                            now,
                            false,
                        ),
                        authority: AuthorityBody::of(&after),
                        prefixes: judged.prefixes,
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: read the authority again",
                ))
            },
        )?;
        self.follow_authorities();
        Ok(answer)
    }

    /// `POST /authority/v1/attestations:apply`: one owner's document in one change, all of it or
    /// nothing; `prune` retires, never deletes, an authority of that owner the document lacks.
    pub fn apply_authorities(
        &self,
        actor: &Actor,
        apply: ApplyAuthorities,
    ) -> Result<ApplyAnswer, Refusal> {
        let owner = self.owner_of_request(apply.tenant.as_deref())?;
        let owner_name = authorities::owner_name(owner);
        if apply.document.version != 1 {
            return Err(invalid("the document is version 1"));
        }
        if apply.document.owner != owner_name {
            return Err(invalid(format!(
                "the document is `{}`'s, the call `{owner_name}`'s: a file of another owner is \
                 never applied",
                apply.document.owner
            )));
        }
        let principal = self.admit_on(
            actor,
            operations::IDENTITY_SOURCES_WRITE,
            &Self::owner_resource(owner),
        )?;
        let approved = if apply.dry_run {
            None
        } else {
            self.dual_controlled(
                actor,
                Controlled {
                    action: actions::AUTHORITIES_APPLIED,
                    operation: operations::IDENTITY_SOURCES_WRITE,
                    resource: Self::owner_resource(owner),
                    target: &owner_name,
                    request: plans::asked(&apply)?,
                    plan: apply.plan.as_deref(),
                },
                self.now(),
            )?
        };
        let approval = approved.as_ref().map(plans::Approval::of);
        let now = self.now();
        let mut proposed = Vec::new();
        for body in &apply.document.authorities {
            let state = match body.state.as_deref() {
                None => State::Active,
                Some(state) => State::parse(state)
                    .ok_or_else(|| invalid(format!("`{state}` is not an authority's state")))?,
            };
            proposed.push(body.read(&owner_name, state, now)?);
        }
        let plan =
            |held: &[Trusted]| -> Result<(Vec<Trusted>, Vec<AuthorityChange>), AccountsError> {
                let mut written = Vec::new();
                let mut changes = Vec::new();
                for authority in &proposed {
                    let before = held.iter().find(|held| held.key() == authority.key());
                    match before {
                        Some(before)
                            if before.state == State::Retired
                                && authority.state != State::Retired =>
                        {
                            return Err(coded(
                                ErrorClass::Conflict,
                                codes::common::CONFLICT,
                                format!(
                                    "`{}` is retired: apply never brings it back",
                                    authority.id
                                ),
                            ));
                        }
                        Some(before) if before.same(authority) => {}
                        Some(before) => {
                            changes.push(AuthorityChange {
                                id: authority.id.clone(),
                                action: if authority.state == State::Retired {
                                    "retired"
                                } else {
                                    "changed"
                                }
                                .to_owned(),
                            });
                            written.push(authority.clone().carried_from(Some(before)));
                        }
                        None => {
                            changes.push(AuthorityChange {
                                id: authority.id.clone(),
                                action: "added".to_owned(),
                            });
                            written.push(authority.clone());
                        }
                    }
                }
                if apply.prune {
                    for held in held.iter().filter(|held| {
                        held.owner == owner_name
                            && held.state != State::Retired
                            && !proposed.iter().any(|kept| kept.key() == held.key())
                    }) {
                        changes.push(AuthorityChange {
                            id: held.id.clone(),
                            action: "retired".to_owned(),
                        });
                        written.push(Trusted {
                            state: State::Retired,
                            ..held.clone()
                        });
                    }
                }
                Ok((written, changes))
            };
        let held = self.held_authorities()?;
        let (written, changes) = plan(&held).map_err(super::refusal_of)?;
        if apply.dry_run {
            let judged = self
                .judge_authorities(
                    Some(actor),
                    &owner_name,
                    Some(apply.document.revision),
                    apply.allow_widen,
                    &held,
                    &written,
                    true,
                )
                .map_err(super::refusal_of)?;
            return Ok(ApplyAnswer {
                answer: self.answer(
                    String::new(),
                    judged.owner_revision,
                    RevokedTokens::default(),
                    now,
                    true,
                ),
                changes,
                prefixes: judged.prefixes,
            });
        }
        self.admitted(
            actor,
            match owner {
                Owner::Tenant(tenant) => Some(tenant),
                Owner::Platform => None,
            },
            operations::IDENTITY_SOURCES_WRITE,
        )?;
        if written.is_empty() {
            return Ok(ApplyAnswer {
                answer: self.answer(
                    String::new(),
                    self.authorities
                        .owner_revision(&owner_name)
                        .map_err(unavailable)?,
                    RevokedTokens::default(),
                    now,
                    false,
                ),
                changes,
                prefixes: Vec::new(),
            });
        }
        let (answer, _) = self.transact(
            &principal,
            authorities::DOMAIN,
            "authority.attestations.apply",
            actions::AUTHORITIES_APPLIED,
            &apply.idempotency,
            &apply,
            &owner_name,
            || Ok(()),
            |applying| {
                let held = self.authorities.all().map_err(state_failure)?;
                let (written, changes) = plan(&held).map_err(failure)?;
                if let Some(approved) = &approved {
                    self.consume_plan(applying, approved, &principal, now)?;
                }
                let judged = self
                    .judge_authorities(
                        Some(actor),
                        &owner_name,
                        Some(apply.document.revision),
                        apply.allow_widen,
                        &held,
                        &written,
                        true,
                    )
                    .map_err(failure)?;
                let recorded: Vec<(Option<&Trusted>, &Trusted)> = written
                    .iter()
                    .map(|after| {
                        (
                            held.iter().find(|before| before.key() == after.key()),
                            after,
                        )
                    })
                    .collect();
                let denied = self.crl_denials(&judged.after, now)?;
                self.record_authorities(
                    applying,
                    &principal,
                    &recorded,
                    approval.as_ref(),
                    &denied,
                )?;
                self.deny_keys(applying, &denied, &principal, now)?;
                let revision = self
                    .authorities
                    .change(
                        Some(applying),
                        written.into_iter().map(Written::put).collect(),
                        &principal,
                        now,
                    )
                    .map_err(state_failure)?;
                let revoked = self.revoke_moved(&judged.after, &principal, now)?;
                Ok(Applied {
                    revision: revision.revision,
                    target: Some(owner_name.clone()),
                    value: ApplyAnswer {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            judged.owner_revision + 1,
                            revoked,
                            now,
                            false,
                        ),
                        changes,
                        prefixes: judged.prefixes,
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: export again",
                ))
            },
        )?;
        self.follow_authorities();
        Ok(answer)
    }

    /// Judges `written`, the authorities a change writes, against `held`, the authorities as
    /// they stand: each well formed and inside its owner, no prefix held twice, no prefix taken
    /// from one passing to a shorter one unless `allow_widen` and the caller manages that one,
    /// the owner's revision the one expected, and an attested administrator left when there was
    /// one.
    /// `actor` is `None` for `authority rights bootstrap`, offline, which manages every owner;
    /// `lockout` is false there, since bootstrap is the way back.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn judge_authorities(
        &self,
        actor: Option<&Actor>,
        owner: &str,
        expected_revision: Option<u64>,
        allow_widen: bool,
        held: &[Trusted],
        written: &[Trusted],
        lockout: bool,
    ) -> Result<Judged, AccountsError> {
        let owner_revision = self
            .authorities
            .owner_revision(owner)
            .map_err(|error| AccountsError::Unavailable(error.to_string()))?;
        if let Some(expected) = expected_revision
            && expected != owner_revision
        {
            return Err(coded(
                ErrorClass::Conflict,
                codes::catalog::REVISION_CONFLICT,
                format!("the change expected revision {expected}, the owner's is {owner_revision}"),
            ));
        }
        let mut after: BTreeMap<String, Trusted> = held
            .iter()
            .map(|authority| (authority.key(), authority.clone()))
            .collect();
        for authority in written {
            let retired_released =
                authority.state == State::Retired && authority.prefixes.is_empty();
            if !retired_released {
                authorities::check(authority, &self.own).map_err(|invalid| match invalid {
                    authorities::Invalid::Argument(why) => {
                        coded(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
                    }
                    authorities::Invalid::Forbidden(why) => {
                        AccountsError::Denied(permguard_core::AccessDenial::Forbidden {
                            code: codes::iam::IDENTITY_SOURCE_FORBIDDEN,
                            message: why,
                        })
                    }
                })?;
            }
            after.insert(authority.key(), authority.clone());
        }
        let after: Vec<Trusted> = after.into_values().collect();
        for authority in written {
            // A trust domain is registered once per owner: two of its authorities would claim the
            // same SVIDs (Federation).
            if let Some(spiffe) = &authority.spiffe
                && after.iter().any(|other| {
                    other.key() != authority.key()
                        && other.owner == authority.owner
                        && other.state != State::Retired
                        && other
                            .spiffe
                            .as_ref()
                            .is_some_and(|held| held.trust_domain == spiffe.trust_domain)
                })
            {
                return Err(coded(
                    ErrorClass::Conflict,
                    codes::common::CONFLICT,
                    format!(
                        "the trust domain `{}` is registered by another authority of this owner",
                        spiffe.trust_domain
                    ),
                ));
            }
            // An endpoint trusted by an SVID of its trust domain is verified with a bundle held:
            // the first one is handed over once.
            if authority
                .bundle()
                .is_some_and(|bundle| bundle.profile == authorities::Profile::HttpsSpiffe)
                && authority.roots_der().is_ok_and(|roots| roots.is_empty())
            {
                return Err(coded(
                    ErrorClass::Validation,
                    codes::common::INVALID_ARGUMENT,
                    format!(
                        "`{}` reads its bundle from an endpoint that shows an SVID: give its first \
                         bundle (`bundle.initial`), handed over once",
                        authority.id
                    ),
                ));
            }
        }
        // One prefix, one authority: the answer names no owner.
        for authority in written {
            for prefix in &authority.prefixes {
                if authorities::holder_of(&after, prefix, &authority.key()).is_some() {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::common::CONFLICT,
                        format!("the prefix `{prefix}` is held by another authority"),
                    ));
                }
            }
        }
        // No fallback: a prefix taken away passes to a shorter authority only when allowed.
        let mut prefixes = Vec::new();
        for authority in written {
            let Some(before) = held.iter().find(|held| held.key() == authority.key()) else {
                continue;
            };
            for taken in before
                .prefixes
                .iter()
                .filter(|prefix| !authority.prefixes.contains(prefix))
            {
                let Some(shorter) = authorities::shorter_holder(&after, taken, &authority.key())
                else {
                    continue;
                };
                prefixes.push(PrefixChange {
                    prefix: taken.to_string(),
                    before: before.key(),
                    after: shorter.key(),
                });
                if !allow_widen {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::iam::TRUST_WIDENING,
                        format!(
                            "taking `{taken}` away lets a shorter authority attest what it covered: \
                             give allow_widen to apply it"
                        ),
                    ));
                }
                if actor.is_some_and(|actor| !self.manages(actor, shorter.owner_ref())) {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::iam::TRUST_WIDENING,
                        format!(
                            "taking `{taken}` away passes it to an authority the caller may not \
                             manage"
                        ),
                    ));
                }
            }
            for added in authority
                .prefixes
                .iter()
                .filter(|prefix| !before.prefixes.contains(prefix))
            {
                let was = holder(held, added);
                if was != authority.key() {
                    prefixes.push(PrefixChange {
                        prefix: added.to_string(),
                        before: was,
                        after: authority.key(),
                    });
                }
            }
        }
        // Never locked out.
        let before = self
            .attested_administrators(held)
            .map_err(|error| AccountsError::Unavailable(error.to_string()))?;
        let left = self
            .attested_administrators(&after)
            .map_err(|error| AccountsError::Unavailable(error.to_string()))?;
        if lockout && before > 0 && left == 0 {
            return Err(coded(
                ErrorClass::Conflict,
                codes::iam::ADMIN_LOCKOUT,
                "no administrator identity with identities.write on plane/authority would be \
                 attested: the way back is `permguard authority rights bootstrap --authority`",
            ));
        }
        Ok(Judged {
            after,
            owner_revision,
            prefixes,
        })
    }

    /// How many identities of `administration` hold `identities.write` on `plane/authority` toward
    /// this Authority Plane and are attested by an `active` authority among `authorities`.
    pub fn attested_administrators(
        &self,
        authorities: &[Trusted],
    ) -> Result<usize, crate::state::StateError> {
        Ok(crate::rights::check::attested_administrators(
            &self.own,
            &self.rights.entries()?,
            authorities,
        ))
    }

    /// Revokes every live token the state now revokes, `after` the authorities a change leaves:
    /// its identifier's authority moved to another, or is no longer `active`, or its anchor is
    /// out, or its certificate is revoked by the CRL, or its key denied, or its Host revoked, or
    /// the SPIFFE ID it was issued for now mapped elsewhere (Revocation).
    pub(super) fn revoke_moved(
        &self,
        after: &[Trusted],
        by: &str,
        now: u64,
    ) -> Result<RevokedTokens, Failure<AccountsError>> {
        let revoked = self.revocations.all().map_err(state_failure)?;
        let standing = crate::revocations::Standing::of(after, &revoked);
        self.revoke(
            None,
            &|token: &IssuedToken| standing.revokes(token),
            status::INVALID,
            by,
            now,
        )
    }

    /// The keys a change leaving `after` denies: those of the live tokens whose certificate a CRL
    /// of `after` revokes (Revocation, Certificate revoked), not denied already.
    pub(super) fn crl_denials(
        &self,
        after: &[Trusted],
        now: u64,
    ) -> Result<Vec<Revoked>, Failure<AccountsError>> {
        let revoked = self.revocations.all().map_err(state_failure)?;
        let live = self.registry.live_tokens(now).map_err(token_failure)?;
        Ok(crate::revocations::Standing::of(after, &revoked).crl_denials(&live, now))
    }

    /// Writes the keys `denied`, inside the change `applying` names, before the authorities it
    /// changes: a crash between the two leaves a key denied that the CRL revoked, never a CRL in
    /// force whose key is not.
    pub(super) fn deny_keys(
        &self,
        applying: &Applying<'_>,
        denied: &[Revoked],
        by: &str,
        now: u64,
    ) -> Result<(), Failure<AccountsError>> {
        if denied.is_empty() {
            return Ok(());
        }
        self.revocations
            .change(
                Some(applying),
                denied.iter().cloned().map(Written::put).collect(),
                by,
                now,
            )
            .map(|_| ())
            .map_err(state_failure)
    }

    /// Records each authority a change writes, whole before and after, its certificates whole,
    /// and each key its CRL denies, with the space's next `security_seq`, in the trail of its
    /// owner's tenant, `administration` for the platform's, before the change writes anything: a
    /// replay rebuilds it.
    pub(super) fn record_authorities(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        changes: &[(Option<&Trusted>, &Trusted)],
        approval: Option<&plans::Approval>,
        denied: &[Revoked],
    ) -> Result<(), Failure<AccountsError>> {
        let taken = self.counter.next(applying).map_err(state_failure)?;
        let parts = (changes.len() + denied.len()) as u64;
        for (part, (before, after)) in changes.iter().enumerate() {
            let encode = |authority: &Trusted| {
                recorded_form(authority).map_err(|error| {
                    Failure::Refused(AccountsError::Invalid(format!(
                        "the authority did not encode: {error}"
                    )))
                })
            };
            let before_text = before.map(encode).transpose()?;
            let after_text = encode(after)?;
            let mut facts: Vec<(&str, Fact<'_>)> = vec![
                ("owner", Fact::Text(&after.owner)),
                ("id", Fact::Text(&after.id)),
                ("after", Fact::Text(&after_text)),
                ("security_epoch", Fact::Uint(taken.epoch())),
                ("security_number", Fact::Uint(taken.number())),
                ("part", Fact::Uint(part as u64 + 1)),
                ("parts", Fact::Uint(parts)),
            ];
            if let Some(text) = &before_text {
                facts.push(("before", Fact::Text(text)));
            }
            if let Some(approval) = approval {
                facts.extend(approval.facts());
            }
            let tenant = match after.owner_ref() {
                Owner::Platform => Tenant::Administration,
                Owner::Tenant(tenant) => tenant,
            };
            self.record_security(
                applying,
                actions::AUTHORITY_RECORDED,
                principal,
                tenant,
                &after.key(),
                &facts,
            )?;
        }
        for (part, revoked) in denied.iter().enumerate() {
            self.record_revocation(
                applying,
                principal,
                Tenant::Administration,
                &Revocation::from(revoked),
                taken,
                (changes.len() + part) as u64 + 1,
                parts,
            )?;
        }
        Ok(())
    }
}

/// An authority as its record carries it, whole: every certificate and CRL, its own and what the
/// trust fetcher read, in DER, base64,
/// the PEM armour taken off, since the trail refuses a fact shaped like a key or a certificate's
/// armour; a replay puts the armour back.
pub(super) fn recorded_form(authority: &Trusted) -> Result<String, serde_json::Error> {
    let armourless = |pem: &str| -> String {
        pem.lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>()
    };
    let mut value = serde_json::to_value(authority)?;
    if let Some(anchors) = value
        .get_mut("anchors")
        .and_then(serde_json::Value::as_array_mut)
    {
        for anchor in anchors.iter_mut() {
            if let Some(pem) = anchor.as_str() {
                *anchor = serde_json::Value::String(armourless(pem));
            }
        }
    }
    if let Some(crl) = value
        .get_mut("crl")
        .and_then(|crl| crl.get_mut("pem"))
        .filter(|pem| pem.is_string())
    {
        let der = armourless(crl.as_str().unwrap_or_default());
        *crl = serde_json::Value::String(der);
    }
    // What the trust fetcher read: a bundle's roots and a CRL, the same way.
    if let Some(fetched) = value.get_mut("fetched") {
        if let Some(roots) = fetched
            .get_mut("roots")
            .and_then(serde_json::Value::as_array_mut)
        {
            for root in roots.iter_mut() {
                if let Some(pem) = root.as_str() {
                    *root = serde_json::Value::String(armourless(pem));
                }
            }
        }
        if let Some(crl) = fetched.get_mut("crl").filter(|crl| crl.is_string()) {
            let der = armourless(crl.as_str().unwrap_or_default());
            *crl = serde_json::Value::String(der);
        }
    }
    serde_json::to_string(&value)
}

/// What judging a change found.
pub(super) struct Judged {
    /// The authorities once it applies.
    after: Vec<Trusted>,
    /// The owner's revision before it.
    owner_revision: u64,
    /// Every prefix whose authority it moves.
    prefixes: Vec<PrefixChange>,
}

pub(super) fn state_failure(error: crate::state::StateError) -> Failure<AccountsError> {
    match error {
        crate::state::StateError::Invalid(detail) => {
            Failure::Refused(AccountsError::Invalid(detail))
        }
        crate::state::StateError::Unavailable(detail) => {
            Failure::Indeterminate(AccountsError::Unavailable(detail))
        }
    }
}
