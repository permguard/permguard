// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host is (`req1-iam-community.md` Trust: federated or unfederated): `host.trust`, read at
//! start and never changed while the Host runs.
//!
//! | Trust         | The Host                                                                         |
//! | ------------- | -------------------------------------------------------------------------------- |
//! | `federated`   | runs spaces and works with its partition's Platform, Authority, Audit and Inventory Plane: every Host before this setting, and the default |
//! | `unfederated` | runs Planes that are no space: its identity, keys and signed trail, nothing of a partition; its identifier `<host.namespace>platform/infrastructure-host/<host_id>` |
//!
//! One setting decides the whole shape, so no row has a switch of its own: what an unfederated
//! Host must not name is refused at start, never ignored ([`crate::Config`]).

use std::fmt;
use std::str::FromStr;

use crate::identifier::{HostId, Kind, Name, PermguardId, PermguardIdPrefix, Scope, Tenant};

/// What a Host is: `federated` unless the configuration says otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HostTrust {
    /// Every Host that runs a space: the partition's Platform, Authority, Audit and Inventory Plane.
    #[default]
    Federated,
    /// A Host whose Planes are no space: no Platform Plane, no Authority Plane, no shipping, no
    /// report, no space, no Operations API.
    Unfederated,
}

impl HostTrust {
    /// The word a deployment writes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Federated => "federated",
            Self::Unfederated => "unfederated",
        }
    }

    /// Whether the Host works with a partition.
    pub fn is_federated(self) -> bool {
        self == Self::Federated
    }
}

impl fmt::Display for HostTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HostTrust {
    type Err = String;

    /// Reads one of the two words, and nothing else.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim() {
            "federated" => Ok(Self::Federated),
            "unfederated" => Ok(Self::Unfederated),
            other => Err(format!(
                "`{other}` is not a Host trust: expected federated or unfederated"
            )),
        }
    }
}

/// Reads `host.namespace`: a prefix of exactly the org, the partition and the region,
/// `permguard://<org>/<partition>/<region>/`, the place an unfederated Host says it runs in. The
/// tenant is no part of it: an unfederated Host is always `platform`'s.
pub fn parse_namespace(text: &str) -> Result<PermguardIdPrefix, String> {
    let prefix = PermguardIdPrefix::parse(text.trim()).map_err(|error| error.to_string())?;
    if prefix.depth() != 1 {
        return Err(format!(
            "`{text}` is not `permguard://<org>/<partition>/<region>/`: a Host's namespace names \
             its org, its partition and its region, and nothing below them"
        ));
    }
    Ok(prefix)
}

/// The identifier of an unfederated Host: `<namespace>platform/infrastructure-host/<host_id>`, the
/// tenant always `platform`, since an `infrastructure-host` holds no tenant's data.
pub fn infrastructure_host(
    namespace: &PermguardIdPrefix,
    host_id: HostId,
) -> Result<PermguardId, String> {
    let region = namespace
        .region()
        .ok_or_else(|| format!("`{namespace}` names no region"))?;
    let scope = Scope::new(
        namespace.org().clone(),
        namespace.partition(),
        region.clone(),
    );
    let name = Name::parse(&host_id.hyphenated()).map_err(|error| error.to_string())?;
    PermguardId::instance(&scope, Tenant::Platform, Kind::InfrastructureHost, &name)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const HOST_ID: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";

    #[test]
    fn reads_the_two_words_and_nothing_else() {
        assert_eq!("federated".parse(), Ok(HostTrust::Federated));
        assert_eq!(" unfederated ".parse(), Ok(HostTrust::Unfederated));
        for refused in ["", "Federated", "sovereign", "managed", "none"] {
            assert!(refused.parse::<HostTrust>().is_err(), "{refused}");
        }
        assert_eq!(HostTrust::default(), HostTrust::Federated);
        assert!(HostTrust::Federated.is_federated());
        assert!(!HostTrust::Unfederated.is_federated());
    }

    #[test]
    fn a_namespace_names_the_org_the_partition_and_the_region_only() {
        let namespace = parse_namespace("permguard://acme.com/global/eu-west-1/").expect("valid");
        assert_eq!(
            namespace.to_string(),
            "permguard://acme.com/global/eu-west-1/"
        );
        for refused in [
            "permguard://acme.com/global/",
            "permguard://acme.com/global/eu-west-1",
            "permguard://acme.com/global/eu-west-1/host/",
            "permguard://acme.com/global/eu-west-1/platform/",
            "permguard://acme.com/global/eu-west-1/platform/host/",
            "permguard://acme.com/main/eu-west-1/",
            "https://acme.com/global/eu-west-1/",
        ] {
            assert!(parse_namespace(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn an_unfederated_host_is_an_infrastructure_host_never_a_host() {
        let namespace = parse_namespace("permguard://acme.com/global/eu-west-1/").expect("valid");
        let identifier = infrastructure_host(
            &namespace,
            HostId::parse_hyphenated(HOST_ID).expect("a Host's id"),
        )
        .expect("named");
        assert_eq!(
            identifier.to_string(),
            format!("permguard://acme.com/global/eu-west-1/platform/infrastructure-host/{HOST_ID}")
        );
        assert_eq!(identifier.tenant(), Tenant::Platform);
        assert_eq!(identifier.kind(), Kind::InfrastructureHost);
        assert_ne!(identifier.kind(), Kind::Host);
        // An instance's name is a UUID v7: another version names no Host.
        assert!(infrastructure_host(&namespace, HostId::from_bytes([0x11; 16])).is_err());
    }
}
