// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Which planes this process serves and where each is reached: resolved from the configuration
//! the listeners bind with, so a document and a socket never disagree, and so a plane can name its
//! own published address without the server (the crate boundaries refactoring, RD-1).
//!
//! The planes are the ones the server registered, carried by the [`Config`] (the host extension
//! refactoring, HX-1): a Plane written outside this workspace is discovered as the first-party
//! ones are.

use super::addresses::PlaneAddresses;
use super::settings::{PlaneSettingKeys, SETTING_RUNTIME_OPTIONAL_PLANES, SETTING_RUNTIME_PLANES};
use crate::Config;
use crate::credential::CredentialKeys;

/// One plane's entry in the server-configuration document.
///
/// The document composes from what is actually loaded: a plane that is not
/// selected by the runtime, or has no HTTP address, contributes nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPlane {
    /// The plane's public name — `control-plane` or `data-plane`, the same
    /// words the logs and metrics use, so a bare ambiguous `control` never
    /// names a plane on a wire.
    pub id: &'static str,
    /// The plane's HTTP base URL, scheme included — `https` when the plane's
    /// HTTP surface resolved TLS, `http` otherwise.
    pub http_base: String,
}

/// Which plane: the id configuration and modules spell, and the name documents and logs use.
///
/// # Why this is not a `&str`
///
/// Four places once matched on a plane id and wrote `_ => data-plane`, so every typo, every future
/// plane and every empty string was silently the data plane — and the answer was a plausible
/// document about the wrong process. A plane is now found among the planes the server registered
/// ([`Config::plane`]), and an id nobody registered is `None`, never another plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlaneName {
    id: &'static str,
    public_name: &'static str,
}

impl PlaneName {
    /// The Control Plane.
    pub const CONTROL: Self = Self::new("control", "control-plane");
    /// The Data Plane.
    pub const DATA: Self = Self::new("data", "data-plane");
    /// The Authority Plane.
    pub const AUTHORITY: Self = Self::new("authority", "authority-plane");
    /// The Platform Plane, which publishes the partition's Planes at its own document alone.
    pub const PLATFORM: Self = Self::new("platform", "platform-plane");
    /// The Audit Plane, which keeps the trails every Host of the partition ships.
    pub const AUDIT: Self = Self::new("audit", "audit-plane");
    /// The Inventory Plane, where every Host of the partition reports what it runs.
    pub const INVENTORY: Self = Self::new("inventory", "inventory-plane");

    /// A plane named `id` in configuration and `public_name` in documents and logs.
    pub const fn new(id: &'static str, public_name: &'static str) -> Self {
        Self { id, public_name }
    }

    /// The id as configuration and modules spell it: `control`, `data`.
    pub const fn as_str(self) -> &'static str {
        self.id
    }

    /// The name a document and a log line use, which is not the same word.
    pub const fn public_name(self) -> &'static str {
        self.public_name
    }
}

/// A plane this process registered: who it is, where its listeners read their addresses from, and
/// the settings its credential is stated under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneDescriptor {
    id: PlaneName,
    addresses: PlaneAddresses,
    credential: Option<CredentialKeys>,
}

impl PlaneDescriptor {
    /// The plane `id`, listening where `addresses` say, with no credential of its own.
    pub const fn new(id: PlaneName, addresses: PlaneAddresses) -> Self {
        Self {
            id,
            addresses,
            credential: None,
        }
    }

    /// The plane `id`, its listeners and its credential stated under `keys`, in a section of its
    /// own.
    pub const fn of_section(id: PlaneName, keys: PlaneSettingKeys) -> Self {
        Self::new(id, keys.addresses()).with_credential(keys.credential())
    }

    /// Names the settings the plane's own credential is stated under.
    pub const fn with_credential(mut self, credential: CredentialKeys) -> Self {
        self.credential = Some(credential);
        self
    }

    /// Which plane.
    pub const fn id(&self) -> PlaneName {
        self.id
    }

    /// Where its listeners read their addresses and TLS material from.
    pub const fn addresses(&self) -> PlaneAddresses {
        self.addresses
    }

    /// The settings its own credential is stated under; `None` for a plane that reads no section
    /// of its own.
    pub const fn credential(&self) -> Option<CredentialKeys> {
        self.credential
    }

    /// The Authority, the Control and the Data Plane: what a [`Config`] whose program registered
    /// no plane answers about. A program that composes planes registers its own instead, the
    /// others included.
    pub fn first_party() -> Vec<Self> {
        vec![
            Self::of_section(PlaneName::AUTHORITY, PlaneSettingKeys::AUTHORITY),
            Self::of_section(PlaneName::CONTROL, PlaneSettingKeys::CONTROL),
            Self::of_section(PlaneName::DATA, PlaneSettingKeys::DATA),
        ]
    }
}

/// The planes this process serves over HTTP, and the address each publishes.
///
/// # Where it binds and where it is reached are two different things
///
/// A listener binds an address; a document publishes one. Behind a Kubernetes Service, an Ingress
/// or a load balancer they are not the same string — and `0.0.0.0` is not a string at all as far
/// as a client is concerned: it is how a process says *every interface*, and nothing can dial it.
/// A document naming it sends every client that follows a link nowhere, which is worse than
/// publishing no link, because the client has no way to tell.
///
/// So a plane may be told what to advertise, and that is what it advertises. Absent that, the
/// address it binds is the best available guess and is used — correct for a process reachable at
/// the address it listens on, which is every local run and plenty of deployments.
///
/// The **scheme** comes from that endpoint's own TLS settings, never from a global one: a plane
/// serving HTTPS while its document says `http://` is a document that cannot be followed either.
///
/// A kind the Host runs several Planes of publishes each, from the configuration of its space.
pub fn discovered_planes(config: &Config) -> Vec<DiscoveredPlane> {
    served(config)
        .into_iter()
        .filter_map(|(plane, config)| {
            advertised(config, plane).map(|advertised| DiscoveredPlane {
                id: plane.id().public_name(),
                http_base: advertised,
            })
        })
        .collect()
}

/// Where the HTTP surface of `plane`, configured by `config`, is reached: what it was told to
/// advertise, else its scheme and the address it binds; `None` without an HTTP listener. An
/// embedded process binds none, whatever address its file names: what it was told to advertise is
/// where the application serves the plane, and nothing else of it is published.
pub fn advertised(config: &Config, plane: &PlaneDescriptor) -> Option<String> {
    let stated = public_url(config, plane);
    if config.is_embedded() {
        return stated;
    }
    let addresses = plane.addresses();
    let Ok(Some(addr)) = addresses.http().resolve(config) else {
        return None;
    };
    let scheme = match addresses.http_tls().resolve(config) {
        Ok(Some(_)) => "https",
        _ => "http",
    };
    Some(stated.unwrap_or_else(|| format!("{scheme}://{addr}")))
}

/// The planes this process serves over gRPC, with or without HTTP beside it: enabled, a gRPC
/// address (owner decision of 2026-11-15: a client that speaks gRPC alone finds every plane here,
/// as a client that speaks HTTP alone finds every plane's document).
///
/// The endpoint's scheme follows its own TLS settings, like every published address here. An
/// embedded process binds no listener: what its gRPC was told to advertise is published, and no
/// address.
pub fn grpc_planes(config: &Config) -> Vec<(&'static str, String)> {
    let mut planes = Vec::new();
    for (plane, config) in served(config) {
        let addresses = plane.addresses();
        let stated = stated(config, addresses.grpc_public_url_setting());
        if config.is_embedded() {
            planes.extend(stated.map(|url| (plane.id().public_name(), url)));
            continue;
        }
        let Ok(Some(addr)) = addresses.grpc().resolve(config) else {
            continue;
        };
        let scheme = match addresses.grpc_tls().resolve(config) {
            Ok(Some(_)) => "https",
            _ => "http",
        };
        // Where it is reached, by the rule its HTTP follows (owner decision of 2026-11-15): what
        // it was told to advertise; else, sharing the HTTP listener's address, what that listener
        // advertises, the same port behind the same name; else where it binds.
        let shared = matches!(addresses.http().resolve(config), Ok(Some(http)) if http == addr);
        let advertised = stated.or_else(|| shared.then(|| public_url(config, plane)).flatten());

        planes.push((
            plane.id().public_name(),
            advertised.unwrap_or_else(|| format!("{scheme}://{addr}")),
        ));
    }

    planes
}

/// Every Plane this process serves, each with the configuration of its own space: one per kind,
/// or one per entry of a kind whose section is a list (`req1-iam-community.md` Host, several Planes
/// of one kind).
fn served(config: &Config) -> Vec<(&PlaneDescriptor, &Config)> {
    config
        .planes()
        .iter()
        .filter(|plane| plane_enabled(config, plane.id().as_str()))
        .flat_map(|plane| match config.plane_instances(plane.id().as_str()) {
            [] => vec![(plane, config)],
            instances => instances.iter().map(|instance| (plane, instance)).collect(),
        })
        .collect()
}

/// What this plane was told to advertise, when it was told anything.
///
/// A trailing slash is trimmed: every caller of this appends a path, and `…//catalog/v1/zones` is not the
/// address anybody meant.
pub fn public_url(config: &Config, plane: &PlaneDescriptor) -> Option<String> {
    stated(config, plane.addresses().http_public_url_setting())
}

/// The address `setting` states, its trailing slash trimmed; `None` when it states none.
fn stated(config: &Config, setting: Option<&'static str>) -> Option<String> {
    setting
        .and_then(|setting| config.setting(setting))
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(|url| url.trim_end_matches('/').to_owned())
}

/// Whether an address is one a client could dial, or only one a process can bind.
///
/// `0.0.0.0` and `[::]` mean *every interface* to a listener and nothing at all to a caller. A
/// deployment that binds one without saying what to advertise publishes links nobody can follow,
/// and the only moment anybody can be told is startup.
pub fn is_wildcard_address(addr: &str) -> bool {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        // `[::]:7443` — bracketed, so the host ends at the bracket and the colons inside it are
        // the address's own.
        rest.split_once(']').map_or(rest, |(host, _)| host)
    } else {
        match addr.rsplit_once(':') {
            // A port is digits. Anything else after the last colon means the colons belong to a
            // bare IPv6 address, which is the whole string.
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                // …unless the part before it still holds colons, in which case this is bare IPv6
                // too and the "port" is one of its groups.
                if host.contains(':') { addr } else { host }
            }
            _ => addr,
        }
    };

    matches!(host, "0.0.0.0" | "::" | "" | "[::]")
}

/// The planes whose published address nobody can dial, for the warning at startup.
pub fn unroutable_planes(config: &Config) -> Vec<&'static str> {
    let wildcard = |url: &str| {
        url.split_once("://")
            .is_some_and(|(_, rest)| is_wildcard_address(rest))
    };
    let mut planes: Vec<&'static str> = discovered_planes(config)
        .into_iter()
        .filter(|plane| wildcard(&plane.http_base))
        .map(|plane| plane.id)
        .collect();
    // A gRPC endpoint nobody can dial is the same mistake (owner decision of 2026-11-15).
    for (id, endpoint) in grpc_planes(config) {
        if wildcard(&endpoint) && !planes.contains(&id) {
            planes.push(id);
        }
    }
    planes
}

/// The HTTP base URL (`scheme://addr`) the Server Host operations surface answers on.
///
/// What the deployment advertises wins; the bound address is the fallback, with the scheme its
/// own TLS settings imply — exactly the rule the planes follow, because a link that cannot be
/// followed is the same mistake on any surface.
pub fn host_http_base(config: &Config) -> Option<String> {
    if let Some(advertised) = config.telemetry_public_url() {
        return Some(advertised.to_owned());
    }

    let addr = config.telemetry_addr()?;
    let scheme = match config.telemetry_tls() {
        Some(_) => "https",
        None => "http",
    };

    Some(format!("{scheme}://{addr}"))
}

/// The base URL of the Operations API (WP-2.5), when `admin.addr` is set: what the deployment
/// advertises (`admin.public_url`) wins, the bound address is the fallback, always `https`
/// since the listener is refused without TLS.
pub fn operations_api_base(config: &Config) -> Option<String> {
    let bound = config.admin_addr()?;
    Some(
        config
            .admin_public_url()
            .map_or_else(|| format!("https://{bound}"), str::to_owned),
    )
}

/// The HTTP base URL (`scheme://addr`) one plane answers on, when it is
/// loaded and has an HTTP address — for a plane module composing its own
/// configuration document.
pub fn plane_http_base(config: &Config, plane: PlaneName) -> Option<String> {
    discovered_planes(config)
        .into_iter()
        .find(|held| held.id == plane.public_name())
        .map(|held| held.http_base)
}

/// Whether a selected plane gates readiness: every one does unless `runtime.optional_planes` names it.
pub fn plane_required(config: &Config, id: &str) -> bool {
    !config
        .setting(SETTING_RUNTIME_OPTIONAL_PLANES)
        .is_some_and(|value| value.split(',').map(str::trim).any(|plane| plane == id))
}

/// Whether `id` serves in this process: selected by `runtime.planes`, every Plane when it is left
/// out.
pub fn plane_enabled(config: &Config, id: &str) -> bool {
    config
        .setting(SETTING_RUNTIME_PLANES)
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|plane| !plane.is_empty())
                .any(|plane| plane == id)
        })
        .unwrap_or(true)
}
