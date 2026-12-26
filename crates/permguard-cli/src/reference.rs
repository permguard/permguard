// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a person names a ledger on the command line (`req1-iam-community.md` Workspace remotes): by
//! a reference, the identifier of the Control Plane that holds it, then its tenant, its resource
//! profile, its zone and its name, or a remote's name in place of the identifier.
//!
//! ```text
//! permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline[@main]
//! origin/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline[@main]
//! ```
//!
//! The reference is read by the core's one parser, `Reference`, in its canonical form only: a
//! profile other than `native`, a zone without the profile, `profile/*`, a reference to another
//! kind than a Control Plane or naming no ledger are refused. Today's forms, `<remote>/<zone>/
//! <ledger>` and a URL with the zone and the ledger at its end, are refused with the target form.

use std::collections::BTreeMap;

use permguard_core::catalog::Selector;
use permguard_core::identifier::{self, Kind, PermguardId, Reference, Tenant};

use crate::engine::workspace::config::{LedgerConfig, RemoteConfig};

/// The ref a reference names none of.
const DEFAULT_REF: &str = "main";

/// A ledger, named: the Control Plane's identifier, the tenant, the zone and the ledger, each as
/// written (a name or an id), and the ref.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// The remote's name, when the reference was written under one.
    pub remote: Option<String>,
    pub identifier: PermguardId,
    pub tenant: Tenant,
    pub zone: String,
    pub ledger: String,
    pub r#ref: String,
    /// The reference read, its ref named: what [`Named::reference`] writes.
    read: Reference,
}

impl Named {
    /// The full reference, its ref named, as the core's `Reference` writes it: the one writer of
    /// the grammar.
    pub fn reference(&self) -> String {
        self.read.to_string()
    }
}

/// The target form, as a refusal names it.
const FORMS: &str = "a reference is \
    permguard://<org>/<partition>/<region>/<tenant>/control-plane/<name>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>[@<ref>], \
    or <remote>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>[@<ref>]";

/// Reads `text`, a full reference or one under a remote of `remotes`.
pub fn parse(text: &str, remotes: &BTreeMap<String, RemoteConfig>) -> Result<Named, String> {
    if identifier::has_scheme(text) {
        return of(None, text);
    }
    if text.contains("://") {
        return Err(format!(
            "`{text}` is an address, and a ledger is named by its reference: {FORMS}; where the \
             Control Plane is reached is `--url`, or `permguard config resolve`"
        ));
    }
    let (remote, rest) = text
        .split_once('/')
        .ok_or_else(|| format!("`{text}` names no ledger: {FORMS}"))?;
    if !rest.starts_with("tenants/") {
        return Err(format!("`{text}` is not a reference: {FORMS}"));
    }
    let held = remotes.get(remote).ok_or_else(|| {
        format!(
            "no remote `{remote}`: add it with `permguard remote add {remote} <identifier>`, or \
             name the ledger by its full reference"
        )
    })?;
    of(Some(remote), &format!("{}/{rest}", held.identifier))
}

/// The ledger the full reference `text` names, read through the core's parser.
fn of(remote: Option<&str>, text: &str) -> Result<Named, String> {
    let reference = Reference::parse(text).map_err(|error| format!("{error}: {FORMS}"))?;
    if reference.identifier().kind() != Kind::ControlPlane {
        return Err(format!(
            "`{text}` names a `{}`: a ledger is held by a Control Plane alone",
            reference.identifier().kind()
        ));
    }
    let (Some(zone), Some(ledger)) = (reference.zone(), reference.ledger()) else {
        return Err(format!("`{text}` names no ledger: {FORMS}"));
    };
    let written = |selector: &Selector| match selector {
        Selector::Id(id) => id.clone(),
        Selector::Name(name) => name.clone(),
    };
    let (zone, ledger) = (written(zone), written(ledger));
    let read = reference
        .or_ref(DEFAULT_REF)
        .ok_or_else(|| format!("`{text}` names no ledger: {FORMS}"))?;
    Ok(Named {
        remote: remote.map(str::to_owned),
        identifier: read.identifier().clone(),
        tenant: read.tenant(),
        zone,
        ledger,
        r#ref: read.ref_name().unwrap_or(DEFAULT_REF).to_owned(),
        read,
    })
}

/// The tracked ledger as a message names it, under its remote's name.
pub fn named(remote: &str, held: &LedgerConfig) -> String {
    format!(
        "{remote}/tenants/{}/profile/native/zones/{}/ledgers/{}",
        held.tenant, held.zone, held.ledger
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const BILLING: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

    fn remotes() -> BTreeMap<String, RemoteConfig> {
        let mut remotes = BTreeMap::new();
        remotes.insert(
            "origin".to_owned(),
            RemoteConfig {
                identifier: BILLING.to_owned(),
                url: None,
                tls_ca_file: None,
                identity: None,
            },
        );
        remotes
    }

    /// `req1-iam-community.md` Workspace remotes: `origin/…` and the full reference name the same
    /// ledger, its ref `main` when none is named.
    #[test]
    fn a_remote_stands_for_its_identifier() {
        let full = parse(
            &format!(
                "{BILLING}/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline"
            ),
            &remotes(),
        )
        .unwrap();
        let under = parse(
            "origin/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main",
            &remotes(),
        )
        .unwrap();
        assert_eq!(full.identifier, under.identifier);
        assert_eq!(
            (
                full.tenant.to_string().as_str(),
                full.zone.as_str(),
                full.ledger.as_str(),
                full.r#ref.as_str()
            ),
            ("platform", "delivery", "release-pipeline", "main")
        );
        assert_eq!(under.remote.as_deref(), Some("origin"));
        assert_eq!(full.reference(), under.reference());
    }

    /// Today's forms are refused, with the target form in the message.
    #[test]
    fn todays_forms_are_refused_with_the_target_form() {
        for text in [
            "origin/delivery/release-pipeline",
            "https://permguard.internal:6443/delivery/release-pipeline",
        ] {
            let refused = parse(text, &remotes()).unwrap_err();
            assert!(refused.contains("profile/native"), "{refused}");
        }
    }

    /// `req1-iam-community.md` Iteration 3: for a zone of an Account ID tenant held by the
    /// platform's first Control Plane, named `default` as every instance is named, the Control
    /// Plane's tenant and the zone's are read apart, never assumed equal.
    #[test]
    fn the_first_control_plane_holds_a_zone_of_another_tenant() {
        let text = "permguard://acme.com/global/eu-west-1/platform/control-plane/default/tenants/2000000000000077/profile/native/zones/delivery/ledgers/release-pipeline@main";
        let named = parse(text, &remotes()).unwrap();
        assert_eq!(
            named.identifier.to_string(),
            "permguard://acme.com/global/eu-west-1/platform/control-plane/default"
        );
        assert_eq!(named.tenant.to_string(), "2000000000000077");
        assert_eq!(named.reference(), text);
    }

    /// A reference of before Permguard IDs, its Control Plane without a tenant or its zone of a
    /// tenant of before, is refused with the form it is written in now: no conversion.
    #[test]
    fn a_reference_of_before_is_refused_with_the_new_form() {
        for text in [
            "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline",
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline",
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/0198f2aa-0000-7000-8000-000000000077/profile/native/zones/delivery/ledgers/release-pipeline",
            "origin/tenants/administration/profile/native/zones/delivery/ledgers/release-pipeline",
        ] {
            let refused = parse(text, &remotes()).unwrap_err();
            assert!(
                refused.contains("<tenant>/control-plane/<name>/tenants/<tenant>/"),
                "{refused}"
            );
        }
    }

    /// Only a Control Plane holds a ledger, and a reference names one.
    #[test]
    fn only_a_control_plane_ledger_is_a_reference() {
        let data = "permguard://acme.com/global/eu-west-1/platform/data-plane/dp/tenants/platform/profile/native/zones/delivery";
        assert!(parse(data, &remotes()).is_err());
        let zone = format!("{BILLING}/tenants/platform/profile/native/zones/delivery");
        assert!(
            parse(&zone, &remotes())
                .unwrap_err()
                .contains("names no ledger")
        );
        assert!(
            parse(
                "elsewhere/tenants/platform/profile/native/zones/z/ledgers/l",
                &remotes()
            )
            .is_err()
        );
    }
}
