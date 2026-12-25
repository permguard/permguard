// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where a Plane named by its identifier is reached (`req1-iam-community.md` Workspace remotes,
//! Resolution): the first that applies wins.
//!
//! | Order | The address                                                                        |
//! | ----: | ---------------------------------------------------------------------------------- |
//! | 1     | the one given for this call: a remote's own `--url`, or `--control-endpoint` and `--data-endpoint`, and their settings |
//! | 2     | the resolution entry of the CLI's configuration whose identifier or prefix is the longest that covers it |
//! | 3     | `https://{org}:{port}`, the port of the kind                                       |
//!
//! An entry whose address names no port, and the default, take the kind's: `authority-plane`
//! `8443`, `control-plane` `6443`, `data-plane` `7443`, `audit-plane` `9443`, `inventory-plane`
//! `10443`, `platform-plane` `11443`. An address says where, never who: whatever answers proves
//! the identifier the caller named, or is refused.

use std::collections::BTreeMap;

use permguard_client::Endpoint;
use permguard_core::identifier::{PermguardId, PermguardIdPrefix};

/// Where an identifier resolved, and by what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub address: String,
    /// `given`, `entry <key>` or `default`.
    pub by: String,
}

/// A resolution entry's key as `config resolve add` takes it: an identifier, or a prefix ending
/// with `/`, in canonical form; `*` and any other spelling refused.
pub fn check_key(key: &str) -> Result<(), String> {
    if key.contains('*') {
        return Err(format!(
            "`{key}`: `*` is refused, a prefix ends with `/` and covers what is below it"
        ));
    }
    let canonical = if key.ends_with('/') {
        PermguardIdPrefix::parse(key)
            .map(|prefix| prefix.to_string())
            .map_err(|error| error.to_string())?
    } else {
        PermguardId::parse(key)
            .map(|identifier| identifier.to_string())
            .map_err(|error| error.to_string())?
    };
    if canonical != key {
        return Err(format!("`{key}` is not canonical: write `{canonical}`"));
    }
    Ok(())
}

/// The address an entry or `--url` gives: an endpoint this CLI reaches, `https://` or `grpcs://`,
/// with a path prefix for a remote behind a gateway.
pub fn check_address(address: &str) -> Result<(), String> {
    let (base, prefix) = split(address);
    let endpoint = Endpoint::parse(base).map_err(|error| error.to_string())?;
    // A path prefix is a REST gateway's; gRPC names its services at the root.
    if endpoint.is_grpc() && !prefix.trim_matches('/').is_empty() {
        return Err(Endpoint::parse(address).err().map_or_else(
            || format!("`{address}` carries a path"),
            |error| error.to_string(),
        ));
    }
    Ok(())
}

/// Where `identifier` is reached: `given` when there is one, else the longest entry that covers
/// it, else `https://{org}:{port}`.
pub fn address(
    identifier: &PermguardId,
    given: Option<&str>,
    entries: &BTreeMap<String, String>,
) -> Result<Resolved, String> {
    if let Some(given) = given {
        check_address(given)?;
        return Ok(Resolved {
            address: given.to_owned(),
            by: "given".to_owned(),
        });
    }
    let port = identifier.kind().port().ok_or_else(|| {
        format!(
            "`{identifier}` is a `{}`, which this CLI reaches by no address: it reaches the \
             Authority, Control, Data, Audit, Inventory and Platform Planes",
            identifier.kind()
        )
    })?;
    let longest = entries
        .iter()
        .filter_map(|(key, address)| {
            depth_covering(key, identifier).map(|depth| (depth, key, address))
        })
        .max_by_key(|(depth, ..)| *depth);
    if let Some((_, key, address)) = longest {
        return Ok(Resolved {
            address: with_port(address, port)?,
            by: format!("entry {key}"),
        });
    }
    Ok(Resolved {
        address: format!("https://{}:{port}", identifier.org()),
        by: "default".to_owned(),
    })
}

/// How many segments `key` names when it covers `identifier`: an identifier itself covers it with
/// every segment, a prefix with its own, segment by segment.
fn depth_covering(key: &str, identifier: &PermguardId) -> Option<usize> {
    if key.ends_with('/') {
        let prefix = PermguardIdPrefix::parse(key).ok()?;
        prefix.covers(identifier).then(|| prefix.segments().len())
    } else {
        let one = PermguardId::parse(key).ok()?;
        // An identifier is longer than every prefix that covers it.
        (one == *identifier).then(|| one.path().len() + 1)
    }
}

/// `address` with `port` when it names none: the kind owns the port.
fn with_port(address: &str, port: u16) -> Result<String, String> {
    check_address(address)?;
    let (base, prefix) = split(address);
    let (scheme, authority) = base.split_once("://").unwrap_or(("https", base));
    let named = if authority.ends_with(']') {
        false
    } else {
        authority.contains(':')
    };
    Ok(if named {
        address.to_owned()
    } else {
        format!("{scheme}://{authority}:{port}{prefix}")
    })
}

/// An address split into its scheme and authority, and the path after them.
fn split(address: &str) -> (&str, &str) {
    let after = address.find("://").map_or(0, |at| at + 3);
    match address[after..].find('/') {
        Some(slash) => address.split_at(after + slash),
        None => (address, ""),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const BILLING: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

    fn id(text: &str) -> PermguardId {
        PermguardId::parse(text).expect("an identifier")
    }

    /// `req1-iam-community.md` Resolution: the address given wins, then the longest entry, then
    /// `https://{org}:{port}`; an entry with no port takes the kind's.
    #[test]
    fn an_identifier_resolves_given_then_longest_entry_then_by_default() {
        let mut entries = BTreeMap::new();
        assert_eq!(
            address(&id(BILLING), None, &entries)
                .expect("resolved")
                .address,
            "https://acme.com:6443"
        );
        entries.insert(
            "permguard://acme.com/global/".to_owned(),
            "https://permguard.acme.internal".to_owned(),
        );
        let resolved = address(&id(BILLING), None, &entries).expect("resolved");
        assert_eq!(resolved.address, "https://permguard.acme.internal:6443");
        assert_eq!(resolved.by, "entry permguard://acme.com/global/");
        assert_eq!(
            address(
                &id("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"),
                None,
                &entries
            )
            .expect("resolved")
            .address,
            "https://permguard.acme.internal:7443"
        );
        entries.insert(BILLING.to_owned(), "https://localhost:6443".to_owned());
        assert_eq!(
            address(&id(BILLING), None, &entries)
                .expect("resolved")
                .address,
            "https://localhost:6443"
        );
        let given = address(
            &id(BILLING),
            Some("https://gw.acme.com/billing-cp"),
            &entries,
        )
        .expect("resolved");
        assert_eq!(
            (given.address.as_str(), given.by.as_str()),
            ("https://gw.acme.com/billing-cp", "given")
        );
        // Segment by segment: `…/control-plane/bill` is no prefix of `…/billing`.
        let mut partial = BTreeMap::new();
        partial.insert(
            "permguard://acme.com/global/eu-west-1/platform/control-plane/bill/".to_owned(),
            "https://wrong".to_owned(),
        );
        assert_eq!(
            address(&id(BILLING), None, &partial).expect("resolved").by,
            "default"
        );
    }

    /// A key is canonical, an identifier or a prefix ending with `/`; `*` is refused.
    #[test]
    fn a_key_is_canonical_and_holds_no_wildcard() {
        assert!(check_key(BILLING).is_ok());
        assert!(check_key("permguard://acme.com/global/").is_ok());
        assert!(check_key("permguard://acme.com/global/*").is_err());
        assert!(check_key("permguard://ACME.com/global/").is_err());
        assert!(check_key("https://acme.com").is_err());
        assert!(check_address("ftp://acme.com").is_err());
    }
}
