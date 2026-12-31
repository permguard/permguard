// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane as the CLI reads it (`req1-iam-community.md` CLI, Workspace remotes,
//! Resolution; Who the server is): the partition's entry point, which names the Authority Plane
//! every token is asked of.
//!
//! | Setting                        | Flag, environment                                   | What it is                                          |
//! | ------------------------------ | --------------------------------------------------- | --------------------------------------------------- |
//! | `auth.client.platform`         | `--platform`, `PERMGUARD_PLATFORM`                   | the Platform Plane's identifier, `…/platform-plane` |
//! | `auth.client.platform_endpoint` | `--platform-endpoint`, `PERMGUARD_PLATFORM_ENDPOINT` | where it is reached; else resolved from the identifier, as any Plane |
//! | `auth.client.platform_anchor`  | `--platform-anchor`, `PERMGUARD_PLATFORM_ANCHOR`      | the CA that certifies it and the Authority Plane      |
//!
//! With the anchor, the Platform Plane is read only from a server proved to be its identifier
//! under it, and the Authority Plane it names is reached only proving the identifier the document
//! names under it, before any credential is sent (SEC-021): an address says where, never who.
//! Without it, both are trusted by their DNS names, and the certificate's URI SAN must still be the
//! identifier named, as for every Plane (D-883); every workspace remote is refused, since no proof
//! can be checked.

use std::sync::Arc;

use permguard_client::TlsOptions;
use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::platform::PlatformRecord;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::platform::document::{WELL_KNOWN_PATH, decode};
use permguard_peer_client::tls::ServerTrusted;

use crate::args::Globals;
use crate::failure::Failure;
use crate::settings::Store;
use crate::trace::Trace;

/// How long the Platform Plane has to answer, as the Authority Plane has.
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The anchor the Platform Plane, the Authority Plane and a remote's proof are checked from: the
/// file it was read from, and its CA certificates.
pub struct Anchor {
    pub file: String,
    pub anchor: Arc<PlatformAnchor>,
}

/// `auth.client.platform_anchor`, `--platform-anchor` first: where it was read, and its CA
/// certificates.
pub fn anchor(globals: &Globals, store: &Store) -> Result<Option<Anchor>, Failure> {
    let path = match &globals.platform_anchor {
        Some(flag) => Some(crate::target::rooted_at(&globals.workdir, flag)),
        None => crate::target::configured("auth.client.platform_anchor", store, globals),
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let said = |why: &str| {
        Failure::usage(format!(
            "auth.client.platform_anchor `{}`: {why}",
            path.display()
        ))
    };
    let pem = std::fs::read_to_string(&path).map_err(|error| said(&error.to_string()))?;
    let certificates = permguard_host_core::x509::pem_certificates(&pem)
        .and_then(|anchors| {
            for anchor in &anchors {
                permguard_host_core::x509::check_anchor(anchor)?;
            }
            Ok(anchors)
        })
        .map_err(|why| said(&why))?;
    if certificates.is_empty() {
        return Err(said("holds no certificate"));
    }
    let anchor = PlatformAnchor::from_pem(&pem).map_err(|why| said(&why))?;
    Ok(Some(Anchor {
        file: path.display().to_string(),
        anchor: Arc::new(anchor),
    }))
}

/// The Platform Plane the configuration names: its identifier, when given, and where it is
/// reached; `None` when it names none.
pub(crate) fn named(
    globals: &Globals,
    store: &Store,
) -> Result<Option<(Option<PermguardId>, String)>, Failure> {
    let identifier = match &globals.platform {
        Some(value) => Some((value.clone(), "--platform".to_owned())),
        None => crate::target::setting_value("auth.client.platform", store)
            .map(|(value, _)| (value, "auth.client.platform".to_owned())),
    }
    .map(|(value, said)| {
        let identifier = PermguardId::parse(&value)
            .map_err(|error| Failure::usage(format!("{said} `{value}`: {error}")))?;
        if identifier.kind() != Kind::PlatformPlane {
            return Err(Failure::usage(format!(
                "{said} `{value}` is a `{}`, not a `platform-plane`",
                identifier.kind()
            )));
        }
        Ok(identifier)
    })
    .transpose()?;
    let endpoint = match &globals.platform_endpoint {
        Some(value) => Some((value.clone(), "--platform-endpoint".to_owned())),
        None => match crate::target::setting_value("auth.client.platform_endpoint", store) {
            Some((value, crate::settings::Origin::Environment)) => {
                Some((value, "PERMGUARD_PLATFORM_ENDPOINT".to_owned()))
            }
            Some((value, _)) => Some((
                value,
                format!(
                    "`auth.client.platform_endpoint` in {}",
                    store.path().display()
                ),
            )),
            None => None,
        },
    };
    let address = match (endpoint, &identifier) {
        (Some((value, said)), _) => {
            crate::resolve::check_address(&value)
                .map_err(|error| Failure::usage(format!("{said}: {error}")))?;
            value
        }
        (None, Some(identifier)) => {
            crate::resolve::address(identifier, None, store.file().resolve_entries())
                .map_err(Failure::usage)?
                .address
        }
        (None, None) => return Ok(None),
    };
    if !address.starts_with("https://") {
        return Err(Failure::usage(format!(
            "the Platform Plane is reached over https, not at `{address}`"
        )));
    }
    Ok(Some((identifier, address)))
}

/// Whether the configuration names a Platform Plane, read nothing.
pub fn is_named(globals: &Globals, store: &Store) -> Result<bool, Failure> {
    Ok(named(globals, store)?.is_some())
}

/// The Platform Plane's document, read: under the anchor, from a server proved to be the
/// identifier configured, which the anchor requires; without it, by the DNS name of whatever
/// answers at the address. Over the client every endpoint is asked through, so a listener in the
/// clear, a refused handshake or a closed port reads as it does for any Plane. `None` when the
/// configuration names no Platform Plane.
pub fn read(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<Option<(PlatformRecord, Option<Anchor>)>, Failure> {
    let Some((identifier, address)) = named(globals, store)? else {
        return Ok(None);
    };
    let anchor = anchor(globals, store)?;
    let mut tls = crate::client_token::authority_tls(globals, store, trace)?;
    match (&anchor, &identifier) {
        (Some(anchor), Some(identifier)) => {
            trace.say(format!(
                "the Platform Plane {identifier} at {address}, proved under {}",
                anchor.file
            ));
            tls.server_trust = Some(ServerTrusted(Arc::new(UnderAnchor::new(
                Arc::clone(&anchor.anchor),
                identifier.clone(),
            ))));
        }
        (Some(_), None) => {
            return Err(Failure::usage(
                "auth.client.platform_anchor proves the Platform Plane by its identifier: set \
                 auth.client.platform (--platform) to the `…/platform-plane` it must prove",
            ));
        }
        (None, _) => trace.say(format!(
            "the Platform Plane at {address}, trusted by its DNS name"
        )),
    }
    tls.expect_identifier = identifier.as_ref().map(ToString::to_string);
    let failed =
        |error: &permguard_peer_client::http::Error| Failure::from_client(&error.failure());
    let endpoint = permguard_client::Endpoint::parse(&address)
        .map_err(|error| Failure::usage(format!("the Platform Plane `{address}`: {error}")))?;
    let answer = permguard_client::http::Client::new(READ_TIMEOUT, tls, true)
        .map_err(|error| failed(&error))?
        .request_raw(&endpoint, "GET", WELL_KNOWN_PATH, "", None)
        .map_err(|error| failed(&error))?;
    let unread = |why: String| {
        Failure::unavailable(format!(
            "the Platform Plane's document at {address} could not be read: {why}"
        ))
    };
    if answer.status != 200 {
        return Err(unread(format!("it answered {}", answer.status)));
    }
    let record = decode(&answer.body).map_err(unread)?;
    if let Some(identifier) = identifier
        && *record.platform() != identifier
    {
        return Err(unread(format!(
            "it is published by `{}`, not `{identifier}`",
            record.platform()
        )));
    }
    Ok(Some((record, anchor)))
}

/// The connection to the Authority Plane `record` names: under the anchor, its server proved to be
/// that identifier, whatever its DNS name, before anything is sent (Who the server is); without it,
/// by its DNS name, as the Authority Plane's own settings check it.
pub fn authority_tls(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
    record: &PlatformRecord,
    anchor: Option<&Anchor>,
) -> Result<TlsOptions, Failure> {
    let mut tls = crate::client_token::authority_tls(globals, store, trace)?;
    if let Some(anchor) = anchor {
        tls.server_trust = Some(ServerTrusted(Arc::new(UnderAnchor::new(
            Arc::clone(&anchor.anchor),
            record.authority().identifier.clone(),
        ))));
    }
    tls.expect_identifier = Some(record.authority().identifier.to_string());
    Ok(tls)
}
