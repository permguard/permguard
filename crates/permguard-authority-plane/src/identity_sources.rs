// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Identity Sources (`req1-iam-community.md` Register the CA as an Identity Source, An
//! external PKI, Authority Plane and SPIFFE, Authority Plane and OIDC): what authenticates. A source vouches for a subject,
//! the Authority Plane maps the subject to a Permguard ID by the source's rules, and the identity
//! of the longest match for that ID admits the source, or the credential gives no token. A source
//! never signs a token, and no Plane needs it.
//!
//! | Here                    | What                                                                       |
//! | ----------------------- | -------------------------------------------------------------------------- |
//! | [`IdentitySource`]      | one source of one tenant, as the state holds it                            |
//! | [`SourceRef`]           | a source by its tenant and its name                                        |
//! | [`SourceState`]         | `active` proves; `disabled` proves nothing; `retired` is disabled for good |
//! | [`IdentitySourceKind`]  | a kind, pluggable: a credential verified into the subjects it proves       |
//! | [`Verified`]            | what a kind verified of a credential, against one source                   |
//! | [`Proved`]              | what a credential proves at `/token`: its source and its Permguard ID      |
//! | [`DOMAIN`], [`actions`] | the domain the sources' changes run in, and their audit actions            |
//!
//! | Kind          | What it verifies                                                     | Subject               |
//! | ------------- | -------------------------------------------------------------------- | --------------------- |
//! | [`X509`]      | a certificate over mTLS, chained to the source's anchors             | a SAN URI or DNS name |
//! | [`SPIFFE`]    | an X.509-SVID over mTLS, chained to the trust domain's bundle        | the SPIFFE ID         |
//! | [`OIDC`]      | an issuer's JWT, a client assertion with a DPoP proof, by its JWKS   | its claim's value     |
//!
//! A kind of another crate is composed in at build time, never loaded at run time, and the
//! discovery document declares it with the schema of its settings.
//!
//! | Part          | What                                                                                          |
//! | ------------- | --------------------------------------------------------------------------------------------- |
//! | [`kinds`]     | Community's kinds, [`kinds::X509Kind`], [`kinds::SpiffeKind`], [`kinds::OidcKind`]            |
//! | [`settings`]  | the settings of `x509`, `spiffe` and `oidc` and the material the fetcher reads                |
//! | [`oidc`]      | an issuer's JWKS, and the checks a JWT presented at `/token` passes against its source        |
//! | [`check`]     | what a source must be to be written, its rules inside its tenant; the subject mapped          |
//! | [`local`]     | the local backend of [`crate::ports::IdentitySourceRegistry`], over the state layer           |
//! | [`published`] | the `identity-sources` document every Host reads                                              |

use std::collections::BTreeSet;

use permguard_authority_contract::published::RuleForm;
use permguard_core::extension::{CertificateProof, Presented, Unproved};
use permguard_core::identifier::{Name, ObjectKind, PermguardId, Tenant, TenantType};
use serde::{Deserialize, Serialize};

pub mod check;
pub mod kinds;
pub mod local;
pub mod oidc;
pub mod published;
pub mod settings;

/// The table the sources live in, among the Authority Plane's state, and its directory on a
/// volume, below each tenant's `spaces/<plane_id>/data/tenants/<tenant>/`.
pub const STORE: &str = crate::layout::IDENTITY_SOURCES;

pub use permguard_core::platform::ANCHOR;

/// A CA, private or of an external PKI: certificates chained to its anchors.
pub const X509: &str = "x509";
/// A SPIFFE trust domain: X.509-SVIDs chained to its bundle.
pub const SPIFFE: &str = "spiffe";
/// An issuer of JWTs: each verified by a key of its JWKS, presented as a client assertion.
pub const OIDC: &str = "oidc";

/// The member of a source's settings that holds its rules, from a subject to a Permguard ID: 1 to
/// 64, each `{ spiffe | uri | dns | subject: <pattern>, permguard: <pattern> }`, in the one form
/// the Authority Plane maps for every kind.
pub const MAP: &str = "map";

/// The domain the sources' changes run in: each change one mutation of it, recorded whole as a
/// security mutation.
pub const DOMAIN: &str = "authority.identity-sources";

/// The audit actions of the sources' changes: an action's parts are `[a-z0-9_]`, so the domain
/// `identity-sources` is written `identity_sources` there.
pub mod actions {
    pub const CREATED: &str = "authority.identity_sources.created";
    pub const UPDATED: &str = "authority.identity_sources.updated";
    pub const DISABLED: &str = "authority.identity_sources.disabled";
    pub const ENABLED: &str = "authority.identity_sources.enabled";
    pub const RETIRED: &str = "authority.identity_sources.retired";
    pub const DELETED: &str = "authority.identity_sources.deleted";
    pub const APPLIED: &str = "authority.identity_sources.applied";
    /// What the fetcher read for a source, a CRL or a bundle, its material, stored; and a fetch of
    /// it that failed, recorded on it once for each reason (SEC-072).
    pub const FETCHED: &str = "authority.identity_sources.fetched";
    /// The whole source after a change, its certificates whole, with its `security_seq`: what
    /// `restore reconcile` replays.
    pub const RECORDED: &str = permguard_host::audit::AUDIT_IDENTITY_SOURCE_RECORDED;
}

/// A source's settings: every member of it but `name`, `kind` and `state`, as the schema its kind
/// declares describes them.
pub type Settings = serde_json::Map<String, serde_json::Value>;

/// A source by its tenant and its name, `[a-z0-9-]`, 1 to 63 characters: two tenants may each
/// have a source of one name, and neither reaches the other's.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub tenant: Tenant,
    pub name: String,
}

impl SourceRef {
    /// The key the state holds the source under, `<tenant>/<name>`.
    pub fn key(&self) -> String {
        format!("{}/{}", self.tenant, self.name)
    }
}

/// The pool every tenant's sources live in: Community serves `default` only.
pub const POOL: &str = "default";

/// The identifier of the source `reference` names, in the namespace of the Authority Plane `own`:
/// `…/<tenant>/identity-pool/default/identity-source/<name>`, its region the Authority Plane's.
/// Every source held passed [`check::check_name`], so its name is a Permguard ID's `{id}`; one
/// that is not, which no change writes, names the source by its tenant and name instead.
pub fn identifier_of(own: &PermguardId, reference: &SourceRef) -> Result<PermguardId, String> {
    let pool = Name::parse(POOL).map_err(|why| why.to_string())?;
    let id = Name::parse(&reference.name)
        .map_err(|why| format!("the Identity Source {reference}: {why}"))?;
    Ok(PermguardId::pool_object(
        own.scope(),
        reference.tenant,
        &pool,
        ObjectKind::IdentitySource,
        &id,
    ))
}

/// The source the identifier `text` names, `…/<tenant>/identity-pool/default/identity-source/
/// <name>`, as [`identifier_of`] writes it in the namespace of the Authority Plane `own`, its
/// region included; `None` for any other text.
pub fn named_by_identifier(own: &PermguardId, text: &str) -> Option<SourceRef> {
    let identifier = PermguardId::parse(text).ok()?;
    (identifier.org() == own.org()
        && identifier.partition() == own.partition()
        && identifier.region() == own.region()
        && identifier.pool().map(|pool| pool.as_str()) == Some(POOL)
        && identifier.object_kind() == Some(ObjectKind::IdentitySource))
    .then(|| SourceRef {
        tenant: identifier.tenant(),
        name: identifier
            .object_id()
            .map(|id| id.as_str().to_owned())
            .unwrap_or_default(),
    })
}

impl std::fmt::Display for SourceRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.tenant, self.name)
    }
}

/// Whether a source proves anything: the contract's, which the published document writes.
pub use permguard_authority_contract::published::SourceState;

/// One Identity Source, as the state holds it: of one tenant, fixed when it is created, the
/// tenant of its route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySource {
    pub tenant: Tenant,
    pub name: String,
    /// The type it vouches for, a source of `platform`'s, required when it is created and never
    /// changed; none for a source of a tenant named by an Account ID, of type `application` by
    /// its tenant (D-014).
    #[serde(
        rename = "type",
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::identities::type_text"
    )]
    pub r#type: Option<TenantType>,
    /// [`X509`], [`SPIFFE`], [`OIDC`], or a kind composed in: never changed.
    pub kind: String,
    pub state: SourceState,
    /// Its settings, as its kind's schema describes them, certificates whole, never a path.
    pub settings: Settings,
    /// What the fetcher last read for it, a CRL, a bundle or a JWKS, in its kind's form: its
    /// material.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material: Option<serde_json::Value>,
}

impl IdentitySource {
    /// The type it vouches for (D-014): a source of `platform`'s, its own; a source of another
    /// tenant, `application`, by its tenant. A source of `platform` without one, which no write
    /// leaves, is read as the narrower type.
    pub fn source_type(&self) -> TenantType {
        match (self.tenant, self.r#type) {
            (Tenant::Platform, Some(tenant_type)) => tenant_type,
            _ => TenantType::Application,
        }
    }

    /// Whether it vouches for an identity of `identity_type`, `None` for a Host's or a Plane's
    /// (D-014, D-018): one of type `administration` for any, one of type `application` only for
    /// an identity of type `application`.
    pub fn vouches_for(&self, identity_type: Option<TenantType>) -> bool {
        self.source_type() == TenantType::Administration
            || identity_type == Some(TenantType::Application)
    }

    /// Its identifier, `…/<tenant>/identity-pool/default/identity-source/<name>`, in the namespace
    /// of the Authority Plane `own`.
    pub fn identifier(&self, own: &PermguardId) -> String {
        identifier_of(own, &self.reference()).map_or_else(
            |_| self.reference().to_string(),
            |identifier| identifier.to_string(),
        )
    }

    /// The source, by its tenant and its name.
    pub fn reference(&self) -> SourceRef {
        SourceRef {
            tenant: self.tenant,
            name: self.name.clone(),
        }
    }

    /// Whether `other` states the same source: what its tenant states, never what the fetcher
    /// read for it, its certificates compared in the one form a source holds them
    /// ([`armoured_again`]), so the same certificates sent with other line ends or wrapping are
    /// the same source.
    pub fn same(&self, other: &IdentitySource) -> bool {
        let canonical = |settings: &Settings| {
            let mut settings = settings.clone();
            armoured_again(&mut settings).map(|()| settings)
        };
        self.tenant == other.tenant
            && self.name == other.name
            && self.r#type == other.r#type
            && self.kind == other.kind
            && self.state == other.state
            && match (canonical(&self.settings), canonical(&other.settings)) {
                (Ok(mine), Ok(theirs)) => mine == theirs,
                // A PEM that does not decode is compared as it was written.
                _ => self.settings == other.settings,
            }
    }
}

/// `source` as its security record carries it: every certificate whole, its own and what the
/// fetcher read, its PEM armour taken off, since the trail refuses a fact shaped like a key or a
/// certificate's armour, which [`from_recorded`] puts back; each CRL, given or read, by the
/// SHA-256 of its DER with its `thisUpdate` and `nextUpdate`, never its bytes. A source holds up
/// to [`settings::MAX_CRLS`] CRLs of [`settings::MAX_CRL_BYTES`] each, past what one record
/// holds, and the keys a CRL denies are recorded each in a record of its own; [`rebuilt`] takes
/// the bytes back from the source a restored state holds.
pub fn recorded(source: &IdentitySource) -> Result<String, String> {
    let mut value = serde_json::to_value(source).map_err(|error| error.to_string())?;
    if source.kind == X509 {
        for pem in crls_of(&mut value) {
            let der = permguard_host_core::x509::pem_crl(pem.as_str().unwrap_or_default())?;
            *pem = serde_json::Value::String(crl_digest(&der));
        }
    }
    armour_walk(&mut value, &|text| {
        Ok(format!("{ARMOURLESS}{}", armourless(text)))
    })?;
    serde_json::to_string(&value).map_err(|error| error.to_string())
}

/// What a CRL the fetcher reads adds to its source's record at most, its `url` apart: its digest
/// and its two dates, as [`crl_digest`] writes them, and what JSON puts around them.
const FETCHED_CRL_BYTES: usize = 192;

/// Refuses `source` when its security record would pass what the audit trail takes of one,
/// [`AUDIT_IDENTITY_SOURCE_BYTES`]: what weighs in it and the way out. It is judged in its longest
/// state, so none is refused a disable, and with the CRLs its addresses will give; a deleted one
/// keeps nothing that weighs.
///
/// [`AUDIT_IDENTITY_SOURCE_BYTES`]: permguard_host::audit::AUDIT_IDENTITY_SOURCE_BYTES
pub(crate) fn fits_its_record(source: &IdentitySource) -> Result<(), String> {
    const MOST: usize = permguard_host::audit::AUDIT_IDENTITY_SOURCE_BYTES;
    if source.settings.is_empty() {
        return Ok(());
    }
    let record = recorded(&IdentitySource {
        state: SourceState::Disabled,
        ..source.clone()
    })?;
    let to_read: usize = match source.kind.as_str() {
        X509 => {
            let held = settings::Material::of(source)?.crls;
            settings::read::<settings::X509Settings>(&source.settings)?
                .crl
                .iter()
                .filter_map(|crl| crl.url.as_ref())
                .filter(|url| !held.contains_key(*url))
                .map(|url| url.len() + FETCHED_CRL_BYTES)
                .sum()
        }
        _ => 0,
    };
    let bytes = record.len() + to_read;
    if bytes <= MOST {
        return Ok(());
    }
    let value: serde_json::Value =
        serde_json::from_str(&record).map_err(|error| error.to_string())?;
    let mut weights: Vec<(usize, &str)> = ["settings", "material"]
        .iter()
        .filter_map(|of| value.get(of)?.as_object())
        .flatten()
        .map(|(name, held)| (held.to_string().len(), name.as_str()))
        .collect();
    weights.sort_unstable_by(|one, other| other.cmp(one));
    let weights: Vec<String> = weights
        .iter()
        .take(3)
        .map(|(bytes, name)| format!("`{name}` {bytes}"))
        .collect();
    Err(format!(
        "the Identity Source `{}` would take {bytes} bytes of its audit record, which holds it \
         whole, past {MOST} bytes: {}; make what weighs shorter, or divide it between two \
         sources: a CA certificate with an elliptic-curve key takes less than one with an RSA key",
        source.name,
        weights.join(", ")
    ))
}

/// What marks a CRL [`recorded`] names by its digest: `crl-sha256:<hex>`, then its
/// `;this_update=<seconds>` and, when it has one, `;next_update=<seconds>`.
const CRL_DIGEST: &str = "crl-sha256:";

/// A CRL's DER as [`recorded`] names it.
fn crl_digest(der: &[u8]) -> String {
    let mut named = format!("{CRL_DIGEST}{}", permguard_host_core::x509::sha256_hex(der));
    if let Some((this_update, next_update)) = permguard_host_core::x509::crl_times(der) {
        named.push_str(&format!(";this_update={this_update}"));
        if let Some(next_update) = next_update {
            named.push_str(&format!(";next_update={next_update}"));
        }
    }
    named
}

/// The digest of the CRL `text` names, as [`recorded`] wrote it: `None` for a CRL's PEM.
fn named_crl(text: &str) -> Option<&str> {
    text.strip_prefix(CRL_DIGEST)
        .map(|named| named.split(';').next().unwrap_or(named))
}

/// The `thisUpdate` of the CRL `text`: its PEM, or as [`recorded`] names it.
fn this_update(text: &str) -> Option<u64> {
    if named_crl(text).is_some() {
        let mut named = text.split(';');
        return named
            .find_map(|part| part.strip_prefix("this_update="))
            .and_then(|at| at.parse().ok());
    }
    let der = permguard_host_core::x509::pem_crl(text).ok()?;
    permguard_host_core::x509::crl_times(&der).map(|(at, _)| at)
}

/// The material of `sources`, one source at two times, with nothing it proves: only the versions it
/// had reached, the bundle's sequence and the `thisUpdate` of each CRL read, under which nothing is
/// taken again (SEC-013).
pub fn reached(sources: [&IdentitySource; 2]) -> Option<serde_json::Value> {
    let mut reached = settings::Material::default();
    for source in sources {
        let held = settings::Material::of(source).unwrap_or_default();
        reached.sequence = reached.sequence.max(held.sequence);
        let read = held.crls.iter();
        let read = read.filter_map(|(url, crl)| Some((url.clone(), this_update(crl)?)));
        for (url, at) in read.chain(held.crl_floors.clone()) {
            let floor = reached.crl_floors.entry(url).or_default();
            *floor = at.max(*floor);
        }
    }
    reached.kept().ok().flatten()
}

/// Each CRL an `x509` source's JSON holds: given, each `settings.crl[].pem`, and read, each value
/// of `material.crls`.
fn crls_of(value: &mut serde_json::Value) -> Vec<&mut serde_json::Value> {
    let serde_json::Value::Object(source) = value else {
        return Vec::new();
    };
    let mut crls = Vec::new();
    for (member, held) in source.iter_mut() {
        match (member.as_str(), held) {
            ("settings", serde_json::Value::Object(settings)) => {
                if let Some(serde_json::Value::Array(given)) = settings.get_mut("crl") {
                    crls.extend(
                        given
                            .iter_mut()
                            .filter_map(|crl| crl.get_mut("pem"))
                            .filter(|pem| pem.is_string()),
                    );
                }
            }
            ("material", serde_json::Value::Object(material)) => {
                if let Some(serde_json::Value::Object(read)) = material.get_mut("crls") {
                    crls.extend(read.values_mut().filter(|pem| pem.is_string()));
                }
            }
            _ => {}
        }
    }
    crls
}

/// `recorded`, a source as its record carries it, each CRL by its digest, with the bytes of each
/// taken from `held`, the source the restored state holds, given or read, when it holds a CRL of
/// that digest (`req1-iam-community.md` Restore and clone). A read CRL `held` lacks is left out:
/// the source proves no chain under it until the fetcher reads its `url` again, never an older one
/// (SEC-013). A given one cannot be rebuilt: the source is written `disabled`, without it, until its
/// tenant gives it again and enables it; the answer names how many were lost so.
pub fn rebuilt(
    recorded: IdentitySource,
    held: Option<&IdentitySource>,
) -> Result<(IdentitySource, usize), String> {
    if recorded.kind != X509 {
        return Ok((recorded, 0));
    }
    let mut known = std::collections::BTreeMap::new();
    if let Some(held) = held {
        let mut value = serde_json::to_value(held).map_err(|error| error.to_string())?;
        for pem in crls_of(&mut value) {
            let Some(text) = pem.as_str() else { continue };
            if let Ok(der) = permguard_host_core::x509::pem_crl(text) {
                known.insert(permguard_host_core::x509::sha256_hex(&der), text.to_owned());
            }
        }
    }
    let mut source = recorded;
    let mut lost = 0;
    if let Some(serde_json::Value::Array(given)) = source.settings.get_mut("crl") {
        given.retain_mut(|crl| {
            let Some(pem) = crl.get_mut("pem") else {
                return true;
            };
            let Some(digest) = pem.as_str().and_then(named_crl) else {
                return true;
            };
            match known.get(digest) {
                Some(bytes) => {
                    *pem = serde_json::Value::String(bytes.clone());
                    true
                }
                None => {
                    lost += 1;
                    false
                }
            }
        });
    }
    if let Some(serde_json::Value::Object(material)) = &mut source.material
        && let Some(serde_json::Value::Object(read)) = material.get_mut("crls")
    {
        let mut floors = serde_json::Map::new();
        read.retain(|url, pem| {
            let Some(digest) = pem.as_str().and_then(named_crl) else {
                return true;
            };
            match known.get(digest) {
                Some(bytes) => {
                    *pem = serde_json::Value::String(bytes.clone());
                    true
                }
                None => {
                    let at = pem.as_str().and_then(this_update);
                    floors.extend(at.map(|at| (url.clone(), at.into())));
                    false
                }
            }
        });
        if !floors.is_empty() {
            let held = material
                .entry("crl_floors")
                .or_insert_with(|| serde_json::json!({}));
            if let serde_json::Value::Object(held) = held {
                held.append(&mut floors);
            }
        }
    }
    if lost > 0 && source.state == SourceState::Active {
        source.state = SourceState::Disabled;
    }
    Ok((source, lost))
}

/// A source as [`recorded`] wrote it, its armour put back.
pub fn from_recorded(text: &[u8]) -> Result<IdentitySource, String> {
    let mut value: serde_json::Value =
        serde_json::from_slice(text).map_err(|error| error.to_string())?;
    armour_walk(&mut value, &armoured)?;
    serde_json::from_value(value).map_err(|error| error.to_string())
}

/// `settings` with the PEM of each of its texts written again from its blocks, as a replay of
/// [`recorded`] writes it ([`from_recorded`]): each block decoded and written by
/// [`settings::pem_block`], its base64 in lines of 64 characters, every line ended by `\n`,
/// whatever line ends and wrapping its writer sent and without the text around the blocks. The
/// form a source is written in, so the source a replay rebuilds is the one held
/// (`req1-iam-community.md` Restore and clone), and the same certificates are the same settings
/// on every platform. A text that holds no whole block, or a block whose body is not base64, is
/// refused, naming the block.
pub fn armoured_again(settings: &mut Settings) -> Result<(), String> {
    for value in settings.values_mut() {
        armour_walk(value, &|text| armoured(&armourless(text)))?;
    }
    Ok(())
}

/// The PEM blocks of `text`, each `<label>:<base64>`, joined by `;`: their armour, their line
/// ends and the text around them taken off. A `-----BEGIN ` no `-----END ` follows is no block.
fn armourless(text: &str) -> String {
    let ended: Vec<&str> = text.split("-----END ").collect();
    let blocks: Vec<String> = ended[..ended.len() - 1]
        .iter()
        .filter_map(|block| {
            let (head, body) = block.split_once("-----BEGIN ")?.1.split_once("-----")?;
            let der: String = body
                .lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("-----"))
                .collect();
            Some(format!("{head}:{der}"))
        })
        .collect();
    blocks.join(";")
}

/// The blocks [`armourless`] wrote, each decoded and armoured again by [`settings::pem_block`].
fn armoured(text: &str) -> Result<String, String> {
    use base64::Engine as _;
    let mut pem = String::new();
    for block in text.split(';') {
        let Some((label, body)) = block.split_once(':') else {
            return Err("a PEM text holds no whole `-----BEGIN` to `-----END` block".to_owned());
        };
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|error| format!("a PEM block `{label}` is not base64: {error}"))?;
        pem.push_str(&settings::pem_block(label, &der));
    }
    Ok(pem)
}

/// What marks a value [`recorded`] took the armour off.
const ARMOURLESS: &str = "armourless:";

/// Replaces each text of `value` that holds PEM, writing, or of the armourless form, reading, by
/// what `change` makes of it; the first text `change` refuses stops the walk.
fn armour_walk(
    value: &mut serde_json::Value,
    change: &dyn Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    match value {
        serde_json::Value::String(text) => {
            if let Some(rest) = text.strip_prefix(ARMOURLESS) {
                *text = change(rest)?;
            } else if text.contains("-----BEGIN ") {
                *text = change(text)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                armour_walk(item, change)?;
            }
        }
        serde_json::Value::Object(members) => {
            for member in members.values_mut() {
                armour_walk(member, change)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl crate::state::Item for IdentitySource {
    fn key(&self) -> String {
        self.reference().key()
    }

    /// Its tenant: a source is filed under it and never moves to another.
    fn tenant(&self) -> Option<Tenant> {
        Some(self.tenant)
    }

    /// Its kind.
    fn terms(&self) -> Vec<String> {
        vec![format!("kind:{}", self.kind)]
    }

    fn tenant_type(&self) -> Option<TenantType> {
        self.r#type
    }
}

/// One name a credential proves: of a certificate's SAN URIs and DNS names, exactly one is mapped,
/// by exactly one rule; the CN is never read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    /// What it is, and so which rules map it: a SAN URI or DNS name, an SVID's SPIFFE ID, or the
    /// value of an `oidc` source's claim.
    pub form: RuleForm,
    pub value: String,
}

/// What a kind verified of a credential, against one source: the subjects it proves, never a
/// Permguard ID, which the Authority Plane maps from them by the source's rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The method that proved the caller, as the token endpoint's metadata names it:
    /// `tls_client_auth` or `private_key_jwt`.
    pub method: &'static str,
    pub subjects: Vec<Subject>,
    /// The certificate that proved the caller, when one did: what a revocation of it, its key or
    /// its anchor reaches every token issued on.
    pub certificate: Option<CertificateProof>,
    /// When the credential ends, seconds since the epoch: no token outlives it.
    pub not_after: Option<u64>,
    /// What a JWT proved beside its subject, when a JWT is the credential: its `jti` is spent
    /// once its issuer's, whichever source admits it.
    pub asserted: Option<Asserted>,
}

/// A kind of Identity Source, pluggable (`req1-iam-community.md` An Authority Plane of another
/// product): it verifies a credential into a subject, and the Authority Plane maps the subject,
/// admits it and issues the token as for any kind. Community's kinds are [`X509`], [`SPIFFE`] and
/// [`OIDC`]; another is added by a crate outside Permguard, composed at build time.
pub trait IdentitySourceKind: Send + Sync {
    /// Its name, `[a-z0-9-]`: what a source's `kind` names and discovery declares.
    fn kind(&self) -> &'static str;

    /// The JSON Schema (2020-12) of a source's settings of this kind, which discovery declares and
    /// Permguard Admin draws its form from; `identity-sources create` refuses a kind it does not
    /// serve.
    fn settings_schema(&self) -> &serde_json::Value;

    /// The client authentications a credential of this kind comes in by at `/token`, as the
    /// metadata lists them (`token_endpoint_auth_methods_supported`).
    fn methods(&self) -> &'static [&'static str];

    /// The forms of subject its credentials prove, and so the forms of rule a source of this kind
    /// maps by: a rule of another form is refused when the source is written.
    fn rule_forms(&self) -> &'static [RuleForm];

    /// What a `client_id` sent beside a credential of this kind names.
    fn client_id(&self) -> ClientId;

    /// The roots of `source` in force, what a token it proved records as its `anchor`: by their
    /// SHA-256, the CA certificates a certificate chains to, or a trust domain's roots; by their
    /// RFC 7638 thumbprint, the keys of a JWKS. A token whose root is no longer among them is
    /// revoked (`req1-iam-community.md` Revocation). `None` for a kind whose credentials chain to
    /// no root: its tokens record none, and stand on their source and their subject alone.
    fn roots(&self, source: &IdentitySource) -> Option<BTreeSet<String>>;

    /// What `source` holds beside its CA certificates that no other source may, of any tenant,
    /// each `<setting>:<value>`: a `trust_domain`, an `issuer` with its `audience` (One CA, one
    /// source); a second source holding one is refused `conflict`. None for a kind whose sources
    /// hold nothing else a credential is found by.
    fn terms(&self, source: &IdentitySource) -> Vec<String>;

    /// The CA certificates of `source` a credential of it chains to, DER: an `x509` source's
    /// anchor, a `spiffe` source's fixed root or the roots of the bundle it holds. No other source
    /// holds one of them, and no source of another tenant a CA that issued one or that one issued
    /// (One CA, one source). None for a kind whose credentials chain to no CA its sources hold.
    fn anchors(&self, source: &IdentitySource) -> Vec<Vec<u8>>;

    /// Checks a source's settings before they are written, what its schema states and what it
    /// cannot, such as a certificate that does not read: the refusal, `invalid_argument`, names
    /// what is wrong and never a secret.
    fn check(&self, settings: &Settings) -> Result<(), String>;

    /// Whether `credential` is of the form this kind verifies.
    fn reads(&self, credential: &Presented<'_>) -> bool;

    /// Whether `credential` names `source` before it is verified, as a JWT's `iss` names its
    /// issuer's: a credential no `active` source of its kind is named by is refused
    /// `issuer_unknown`. Every source of its kind by default, as a certificate names none.
    fn names(&self, _source: &IdentitySource, _credential: &Presented<'_>) -> bool {
        true
    }

    /// What is checked once a request, before the token's transaction: the slow part, which a
    /// transaction run again must not repeat.
    fn precheck(&self, credential: &Presented<'_>, now: u64) -> Result<(), Unproved>;

    /// Verifies `credential` against `source`, in the token's transaction, under the state read
    /// there: a credential the source no longer accepts gives no token, whatever connection
    /// carried it. A source not `active` verifies nothing. [`Unproved::InvalidClient`] when it is
    /// not this source's credential, [`Unproved::Refused`] with its reason when it is and fails.
    fn verify(
        &self,
        source: &IdentitySource,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Verified, Unproved>;
}

/// What a `client_id` sent beside a credential names, at `/token`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientId {
    /// The Permguard ID the credential's subject maps to: `/token` refuses another (step 4).
    PermguardId,
    /// A name the credential carries, an SVID's SPIFFE ID or a name a kind composed in reads, which
    /// the kind's `verify` holds the credential to.
    Verified,
}

/// What a credential proves at `/token`, its first step: the source that verified it and the
/// Permguard ID its subject maps to, whose longest match must admit that source (SEC-053).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proved {
    pub source: SourceRef,
    /// The method that proved the caller, as `permguard_identity_source.method` names it.
    pub method: &'static str,
    /// The subject the source vouched for, which its rules mapped.
    pub subject: Subject,
    /// The Permguard ID the subject maps to: the `sub` of the token, once its identity admits.
    pub identifier: PermguardId,
    /// The certificate that proved the caller over mTLS, when one did: without one, the token holds
    /// no privileged operation in `production` and is bound only to a key a DPoP proof proves.
    pub certificate: Option<CertificateProof>,
    pub not_after: Option<u64>,
    /// What a JWT proved beside its subject; none for any other credential.
    pub asserted: Option<Asserted>,
}

/// What a JWT proved beside its subject: the key of its source's JWKS that signed it, which every
/// token it obtains records, and its `jti`, spent with the token, once its issuer's, and kept
/// until `spent_until`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asserted {
    /// The RFC 7638 thumbprint of the JWKS key that signed the JWT.
    pub key: String,
    /// The JWT's `iss`: its `jti` is spent once across every source of that issuer.
    pub issuer: String,
    pub jti: String,
    /// The JWT's `exp` and the leeway, in seconds: past it, the JWT is refused whatever is spent.
    pub spent_until: u64,
}

/// The Identity Sources, as recovery of the mutation journal sees them: a change a crash left
/// open is committed when the registry holds its operation, failed otherwise.
pub struct Recovering<'a>(pub &'a dyn crate::ports::IdentitySourceRegistry);

impl permguard_host::operations::mutation::Domain for Recovering<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &permguard_host_core::ids::OperationId,
        _target: Option<&str>,
    ) -> Result<Option<permguard_host::operations::mutation::Observed>, String> {
        Ok(self
            .0
            .operation(operation_id)
            .map_err(|error| error.to_string())?
            .map(
                |(revision, named)| permguard_host::operations::mutation::Observed {
                    revision,
                    target: Some(named),
                },
            ))
    }
}

/// The type a test's source of `tenant` carries: `administration` for `platform`'s, none for an
/// Account ID tenant's.
#[cfg(test)]
pub(crate) fn test_type(tenant: Tenant) -> Option<TenantType> {
    (tenant == Tenant::Platform).then_some(TenantType::Administration)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use base64::Engine as _;

    use super::*;

    fn settings_of(pem: &str) -> Settings {
        let mut settings = Settings::new();
        settings.insert("anchor".to_owned(), serde_json::json!({ "pem": pem }));
        settings
    }

    /// D-639, N10: the one form of a PEM is the one [`settings::pem_block`] writes from the DER,
    /// whatever line ends, wrapping and text around the block its writer sent.
    #[test]
    fn a_pem_is_written_again_from_its_der() {
        let der: Vec<u8> = (0..=200).collect();
        let base64 = base64::engine::general_purpose::STANDARD.encode(&der);
        let (first, rest) = base64.split_at(76);
        let sent = format!(
            "subject=CN=acme\r\n-----BEGIN CERTIFICATE-----\r\n{first}\r\n  {rest}\r\n-----END CERTIFICATE-----\r\ntrailing words\r\n"
        );
        let mut settings = settings_of(&sent);
        armoured_again(&mut settings).expect("the block decodes");
        assert_eq!(
            settings["anchor"]["pem"],
            settings::pem_block("CERTIFICATE", &der)
        );
    }

    /// N10: a block whose body is not base64, or a text with no whole block, is refused rather
    /// than reflowed or emptied.
    #[test]
    fn a_pem_that_does_not_decode_is_refused() {
        let mut settings =
            settings_of("-----BEGIN CERTIFICATE-----\nnot*base64!\n-----END CERTIFICATE-----\n");
        let refused = armoured_again(&mut settings).expect_err("not base64");
        assert!(
            refused.starts_with("a PEM block `CERTIFICATE` is not base64: "),
            "{refused}"
        );

        let mut settings = settings_of("-----BEGIN CERTIFICATE-----\nAAAA\n");
        assert_eq!(
            armoured_again(&mut settings).expect_err("no END"),
            "a PEM text holds no whole `-----BEGIN` to `-----END` block"
        );
    }
}
