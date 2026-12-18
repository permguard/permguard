// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The partition's platform as configuration names it (target): the Host's `platform` block, the
//! one Platform Plane every space of the Host reads, and the Platform Plane's own `platformPlane`,
//! the only configuration that names the partition's Authority, Audit and Inventory Plane.
//!
//! ```yaml
//! # every Host
//! platform:
//!   url: "https://platform.acme.com:11443"
//!   identifier: "permguard://acme.com/global/eu-west-1/platform-plane"
//!   anchor: /etc/permguard/attestation/chain.pem   # what attests the Platform and Authority Plane
//!   refresh: 5m
//!
//! # the Platform Plane
//! platformPlane:
//!   attestation: { cert: …, key: …, chain: … }
//!   public:
//!     http: { addr: 0.0.0.0:11443, public_url: "https://platform.acme.com:11443" }
//!   authority: { identifier: "permguard://acme.com/global/eu-west-1/authority-plane", url: … }
//!   audit: { identifier: …, peer: …, url: …, history: [] }
//!   inventory: { identifier: …, peer: …, url: …, history: [] }
//! ```
//!
//! Every identifier is read as an [`Identifier`] and checked for its kind; the org and partition
//! they must share come from an attestation, the Host's or the Platform Plane's own, never from a
//! setting, so the checks against it take that identifier ([`Platform::check_host`],
//! [`PlatformPlaneConfig::check_own`]). Every address is `https`: whoever answers there is checked
//! by its attestation, which only TLS carries.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use crate::attestation::{Attestation, AttestationSection};
use crate::config::{SETTING_PLATFORM_IDENTIFIER, SETTING_PLATFORM_URL, check_listen_address};
use crate::identifier::{Identifier, Kind};

mod record;

use record::Misnamed;
pub use record::{
    AuthorityPlane, Followed, PlatformError, PlatformRecord, Predecessor, SharedPlane, Unfollowed,
};

/// How often a Host reads the Platform Plane's document again: 5 minutes.
pub const DEFAULT_PLATFORM_REFRESH: Duration = Duration::from_secs(5 * 60);

/// The Host's `platform` block: where it reads which Authority, Audit and Inventory Plane the
/// partition uses, for every space it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    url: String,
    identifier: Identifier,
    anchor: PathBuf,
}

impl Platform {
    /// The block of `url`, `identifier` and `anchor`, each checked; a refusal names the setting.
    pub(crate) fn new(url: &str, identifier: &str, anchor: &str) -> Result<Self> {
        check_https(url).with_context(|| format!("reading {SETTING_PLATFORM_URL}"))?;
        let identifier = identifier_of_kind(identifier, Kind::PlatformPlane)
            .with_context(|| format!("reading {SETTING_PLATFORM_IDENTIFIER}"))?;
        Ok(Self {
            url: url.to_owned(),
            identifier,
            anchor: PathBuf::from(anchor),
        })
    }

    /// Where the Platform Plane is reached.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Who must answer there: the partition's Platform Plane.
    pub fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// The certificate of the authority that attests the Platform Plane and the Authority Plane,
    /// as the configuration writes it.
    pub fn anchor(&self) -> &Path {
        &self.anchor
    }

    /// Refuses a Platform Plane of another org or partition than `host`'s, the Host's own
    /// identifier as its attestation states it.
    pub fn check_host(&self, host: &Identifier) -> Result<()> {
        if !same_partition(&self.identifier, host) {
            bail!(
                "{SETTING_PLATFORM_IDENTIFIER} names `{}`, of another org or partition than this \
                 Host, `{host}`: a Host reads only its own partition's Platform Plane",
                self.identifier
            );
        }
        Ok(())
    }
}

/// The Platform Plane's configuration, `platformPlane`, read whole from the file at start: what
/// it publishes is this, and a change is a deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformPlaneConfig {
    attestation: Option<Attestation>,
    addr: String,
    public_url: Option<String>,
    authority: PublishedPlane,
    audit: SuccessivePlane,
    inventory: SuccessivePlane,
}

/// A Plane the Platform Plane publishes by its identifier and where it is read: the Authority
/// Plane, and each Audit or Inventory Plane of a `history`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedPlane {
    identifier: Identifier,
    url: String,
}

impl PublishedPlane {
    pub fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

/// The partition's Audit or Inventory Plane: one active, its Peer API where Hosts ship and report,
/// its public listener where readers read, and the ones before it, newest first, read only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessivePlane {
    identifier: Identifier,
    peer: String,
    url: String,
    history: Vec<PublishedPlane>,
}

impl SuccessivePlane {
    pub fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    pub fn peer(&self) -> &str {
        &self.peer
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn history(&self) -> &[PublishedPlane] {
        &self.history
    }
}

impl PlatformPlaneConfig {
    /// Reads and checks the `platformPlane` section: its attestation, its one public listener,
    /// and the Authority, Audit and Inventory Plane it names, each of its kind, all of one org and
    /// partition; anything else is refused.
    pub fn parse(section: &crate::Value) -> Result<Self> {
        let section: PlatformPlaneSection =
            serde_norway::from_value(section.clone()).context("parsing `platformPlane`")?;

        // Required, as every space's: the Platform Plane's start refuses it absent, unless
        // `autogenerate` writes the development one.
        let attestation = section
            .attestation
            .attestation("platformPlane.attestation")?;

        let http = section.public.http.unwrap_or_default();
        let addr = match http.addr {
            Some(addr) => {
                check_listen_address(&addr).context("platformPlane.public.http.addr")?;
                addr
            }
            None => default_addr(),
        };
        if let Some(url) = &http.public_url {
            check_https(url).context("platformPlane.public.http.public_url")?;
        }

        let authority = section
            .authority
            .published(Kind::AuthorityPlane, "platformPlane.authority")?;
        let audit = section
            .audit
            .successive(Kind::AuditPlane, "platformPlane.audit")?;
        let inventory = section
            .inventory
            .successive(Kind::InventoryPlane, "platformPlane.inventory")?;

        let config = Self {
            attestation,
            addr,
            public_url: http.public_url,
            authority,
            audit,
            inventory,
        };
        for (field, identifier) in config.named() {
            if !same_partition(identifier, &config.authority.identifier) {
                bail!(
                    "{field} names `{identifier}`, of another org or partition than \
                     platformPlane.authority, `{}`: a Platform Plane names one partition's Planes",
                    config.authority.identifier
                );
            }
        }
        Ok(config)
    }

    /// Refuses Planes of another org or partition than `own`, the Platform Plane's own identifier
    /// as its attestation states it, and an attestation of another kind.
    pub fn check_own(&self, own: &Identifier) -> Result<()> {
        if own.kind() != Kind::PlatformPlane {
            bail!(
                "platformPlane.attestation names `{own}`, a `{}`: the Platform Plane is attested \
                 as a `platform-plane`",
                own.kind()
            );
        }
        if !same_partition(own, &self.authority.identifier) {
            bail!(
                "platformPlane names the Planes of another org or partition than its own \
                 attestation, `{own}`: the Platform Plane names its own partition's Planes"
            );
        }
        Ok(())
    }

    /// Who the Platform Plane is, and how it proves it: `None` when the section states none, which
    /// only `autogenerate` makes good with the development attestation.
    pub fn attestation(&self) -> Option<&Attestation> {
        self.attestation.as_ref()
    }

    /// Where its one public listener binds: port `11443` unless stated.
    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// Where its listener is reached: the public URL, else `https://` and the bound address.
    pub fn public_url(&self) -> String {
        self.public_url
            .clone()
            .unwrap_or_else(|| format!("https://{}", self.addr))
    }

    /// The public URL, when the configuration states one.
    pub fn stated_public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    pub fn authority(&self) -> &PublishedPlane {
        &self.authority
    }

    pub fn audit(&self) -> &SuccessivePlane {
        &self.audit
    }

    pub fn inventory(&self) -> &SuccessivePlane {
        &self.inventory
    }

    /// The Planes the document publishes, as a record holds them: the Authority Plane, whose
    /// issuer is the URL its listener is reached at, and the Audit and Inventory Planes with their
    /// `history`. A document is built from them as a [`PlatformRecord`], whose check is the one a
    /// Host makes of what it reads.
    pub fn planes(&self) -> (AuthorityPlane, SharedPlane, SharedPlane) {
        let shared = |plane: &SuccessivePlane| SharedPlane {
            identifier: plane.identifier.clone(),
            peer: plane.peer.clone(),
            url: plane.url.clone(),
            history: plane
                .history
                .iter()
                .map(|former| Predecessor {
                    identifier: former.identifier.clone(),
                    url: former.url.clone(),
                })
                .collect(),
        };
        (
            AuthorityPlane {
                identifier: self.authority.identifier.clone(),
                url: self.authority.url.clone(),
                issuer: self.authority.url.trim_end_matches('/').to_owned(),
            },
            shared(&self.audit),
            shared(&self.inventory),
        )
    }

    /// Every identifier the configuration names, with the member that names it.
    fn named(&self) -> Vec<(String, &Identifier)> {
        let mut named = Vec::new();
        for (field, plane) in [
            ("platformPlane.audit", &self.audit),
            ("platformPlane.inventory", &self.inventory),
        ] {
            named.push((format!("{field}.identifier"), &plane.identifier));
            for (at, former) in plane.history.iter().enumerate() {
                named.push((
                    format!("{field}.history[{at}].identifier"),
                    &former.identifier,
                ));
            }
        }
        named
    }
}

/// The Platform Plane's listener bound on every interface, on the port its kind owns.
fn default_addr() -> String {
    let port = Kind::PlatformPlane.port().unwrap_or_default();
    format!("0.0.0.0:{port}")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlatformPlaneSection {
    #[serde(default)]
    attestation: AttestationSection,
    #[serde(default)]
    public: PublicSection,
    authority: PublishedSection,
    audit: SuccessiveSection,
    inventory: SuccessiveSection,
}

/// One public listener, HTTP: the Platform Plane has no gRPC service.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicSection {
    #[serde(default)]
    http: Option<HttpSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpSection {
    #[serde(default)]
    addr: Option<String>,
    #[serde(default)]
    public_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishedSection {
    identifier: String,
    url: String,
}

impl PublishedSection {
    fn published(self, kind: Kind, field: &str) -> Result<PublishedPlane> {
        let identifier = identifier_of_kind(&self.identifier, kind)
            .with_context(|| format!("{field}.identifier"))?;
        check_https(&self.url).with_context(|| format!("{field}.url"))?;
        Ok(PublishedPlane {
            identifier,
            url: self.url,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SuccessiveSection {
    identifier: String,
    peer: String,
    url: String,
    #[serde(default)]
    history: Vec<PublishedSection>,
}

impl SuccessiveSection {
    fn successive(self, kind: Kind, field: &str) -> Result<SuccessivePlane> {
        let identifier = identifier_of_kind(&self.identifier, kind)
            .with_context(|| format!("{field}.identifier"))?;
        check_https(&self.peer).with_context(|| format!("{field}.peer"))?;
        check_https(&self.url).with_context(|| format!("{field}.url"))?;
        let history = self
            .history
            .into_iter()
            .enumerate()
            .map(|(at, former)| former.published(kind, &format!("{field}.history[{at}]")))
            .collect::<Result<Vec<_>>>()?;
        check_succession(field, &identifier, &history)?;
        Ok(SuccessivePlane {
            identifier,
            peer: self.peer,
            url: self.url,
            history,
        })
    }
}

/// The names of one succession, newest first, judged by the record's own check
/// ([`record::check_succession`]): the partition's first Audit or Inventory Plane takes no name,
/// and every one after it a name of its own, so the active Plane is named exactly when `history`
/// holds the ones before it, whose last is the first and the only one unnamed; no identifier comes
/// twice.
fn check_succession(field: &str, active: &Identifier, history: &[PublishedPlane]) -> Result<()> {
    let identifiers: Vec<&Identifier> = history.iter().map(|former| &former.identifier).collect();
    match record::check_succession(active, &identifiers) {
        Ok(()) => Ok(()),
        Err(Misnamed::Again { at }) => bail!(
            "{field}.history[{at}] names `{}` again: a Plane is in a succession once, and the \
             active one never in its history",
            identifiers[at]
        ),
        Err(Misnamed::NamedFirst) => bail!(
            "{field}.identifier names a successor, `{active}`, and {field}.history names no \
             Plane before it: the partition's first takes no name"
        ),
        Err(Misnamed::UnnamedSuccessor) => bail!(
            "{field}.identifier, `{active}`, takes no name but succeeds the Planes of \
             {field}.history: a successor has a name of its own, `…/{}/<name>`",
            active.kind()
        ),
        Err(Misnamed::NamedLast) => bail!(
            "{field}.history ends with `{}`: its last entry is the partition's first Plane, which \
             takes no name",
            identifiers[identifiers.len() - 1]
        ),
        Err(Misnamed::UnnamedBetween { at }) => bail!(
            "{field}.history[{at}], `{}`, takes no name: only the partition's first Plane, the \
             last entry, has none",
            identifiers[at]
        ),
    }
}

/// An identifier of `kind`, or why `text` is not one.
fn identifier_of_kind(text: &str, kind: Kind) -> Result<Identifier> {
    let identifier = Identifier::parse(text)?;
    if identifier.kind() != kind {
        bail!(
            "`{identifier}` is a `{}`, not a `{kind}`",
            identifier.kind()
        );
    }
    Ok(identifier)
}

/// Whether two identifiers are of one org and one partition, whatever their regions.
fn same_partition(one: &Identifier, other: &Identifier) -> bool {
    one.org() == other.org() && one.partition() == other.partition()
}

/// Refuses a URL that is not `https`, with a host and no credentials or fragment.
fn check_https(url: &str) -> Result<()> {
    crate::authz::check_service_url(url, false).map_err(|why| {
        anyhow::anyhow!("{why}: the Plane there is checked by its attestation, so it is https")
    })
}

#[cfg(test)]
mod tests;
