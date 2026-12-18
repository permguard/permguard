// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The development Authority Plane's first start (`req1-iam-community.md` What goes away): the
//! local CA provisioning wrote, `tls/ca.pem` with its `tls/ca.crl`, registered as the platform's
//! authority `local`, the two people it attests given their rights, and the Hosts and Planes it
//! attests given the member rows of the specification's Rights table, so a development process
//! that runs the Audit, Inventory and Control Planes registers, ships and reads the revocations
//! with no step of its own.
//!
//! | Identity                                              | Destination                     | Scopes |
//! | ----------------------------------------------------- | ------------------------------- | ------ |
//! | `…/authority-plane/tenants/administration/identity/administrator` | the Authority Plane | `authority-admin@plane/authority`, what `authority rights bootstrap` gives |
//! | `…/authority-plane/tenants/application/identity/developer` | every Plane of the partition | every zone role on `plane/<plane>/tenant/application/…` |
//! | `…/host/` | the Audit and the Inventory Plane | `host-member@plane/audit/*`, `host-member@plane/inventory/*` |
//! | `…/control-plane/` | the Audit and the Authority Plane | `audit-member@plane/audit/*`, `key-reporter@plane/authority` |
//! | `…/data-plane/`, `…/authority-plane` | the Audit Plane | `audit-member@plane/audit/*` |
//! | `…/inventory-plane` | the Audit and the Authority Plane | `audit-member@plane/audit/*`, `key-reporter@plane/authority` |
//! | `…/audit-plane` | the Authority Plane | `key-reporter@plane/authority` |
//!
//! Seeded once, through the store, never through the API: the first start is the one whose state
//! holds no `local` authority. The entries are written first and the authority last, so a start a
//! crash cut short seeds again what it had not finished, and a later start never brings back an
//! entry or an authority an administrator changed. The development identities are people: no
//! certificate is any principal's anywhere but at `/token`.

use std::sync::Arc;

use permguard_core::identifier::{Identifier, SCHEME, Tenant};

use crate::authorities::{Crl, State, Trusted, X509};
use crate::key::Key;
use crate::rights::{Entry, Grant, Rights, Written};
use crate::state::{self, StateError, Table};
use permguard_host::x509;

/// The local authority's `id`.
pub const LOCAL: &str = "local";
/// The local CA's certificate and CRL, below the working directory, as provisioning writes them.
pub const LOCAL_CA: (&str, &str) = ("tls/ca.pem", "tls/ca.crl");
/// Who the seeded changes name as their author.
const BY: &str = "development";
/// The zone roles the developer holds on each Plane of `application`.
const ZONE_ROLES: &str =
    "ledger-reader,ledger-pusher,ledger-manager,evidence-reader,evaluator,event-producer,auditor";

/// The two people the local authority attests, as provisioning wrote their certificates
/// (`permguard_host::attestation::DEVELOPMENT_PEOPLE`): the administrator of `administration`,
/// then the developer of `application`.
pub fn identities() -> [Identifier; 2] {
    permguard_host::attestation::DEVELOPMENT_PEOPLE.map(|person| {
        Identifier::parse(person.identifier)
            .unwrap_or_else(|_| unreachable!("a development identity is canonical"))
    })
}

/// The entries the two people are given: the administrator `authority-admin@plane/authority`
/// toward the Authority Plane, as `authority rights bootstrap` gives it; the developer every zone
/// role on each Plane's `application` tenant, toward every Plane of the partition, its Control and
/// Data Plane selectors in the native form (Resource profile: a zone operation outside
/// `administration` names `profile/native`).
pub fn entries(own: &Identifier) -> [Entry; 2] {
    let key = |text: &str| Key::parse(text).unwrap_or_else(|_| unreachable!("a canonical key"));
    let scope = |text: &str| {
        permguard_core::authz::Scope::parse(text)
            .map(Written)
            .unwrap_or_else(|_| unreachable!("a built-in scope reads"))
    };
    let [administrator, developer] = identities();
    let partition = format!("{SCHEME}{}/{}/", own.org(), own.partition());
    let application = Tenant::Application;
    [
        Entry {
            identifier: key(&administrator.to_string()),
            grants: vec![Grant {
                resource: key(&own.to_string()),
                scopes: vec![scope("authority-admin@plane/authority")],
            }],
        },
        Entry {
            identifier: key(&developer.to_string()),
            grants: vec![Grant {
                resource: key(&partition),
                scopes: vec![
                    scope(&format!(
                        "{ZONE_ROLES}@plane/control/tenant/{application}/profile/native/*"
                    )),
                    scope(&format!(
                        "{ZONE_ROLES}@plane/data/tenant/{application}/profile/native/*"
                    )),
                    scope(&format!("{ZONE_ROLES}@plane/audit/tenant/{application}/*")),
                ],
            }],
        },
    ]
}

/// The member rows of the specification's Rights table, for the partition and the region of the
/// Authority Plane `own`: each Host toward the Audit and the Inventory Plane; each Control Plane,
/// Data Plane, the Authority and the Inventory Plane toward the Audit Plane, where its space
/// registers its keys; and each coordinator that reads the revocations, every Control Plane, the
/// Audit and the Inventory Plane, toward the Authority Plane (D-WP24a-6, D-WP88-3). An entry that
/// covers a Data Plane names no Control Plane: that is each Data Plane's own exact entry.
pub fn members(own: &Identifier) -> Vec<Entry> {
    let base = format!("{SCHEME}{}/{}/{}", own.org(), own.partition(), own.region());
    let key = |text: String| Key::parse(&text).unwrap_or_else(|_| unreachable!("a canonical key"));
    let scope = |text: &str| {
        permguard_core::authz::Scope::parse(text)
            .map(Written)
            .unwrap_or_else(|_| unreachable!("a built-in scope reads"))
    };
    let toward = |plane: &str, scopes: &[&str]| Grant {
        resource: key(format!("{base}/{plane}")),
        scopes: scopes.iter().map(|text| scope(text)).collect(),
    };
    let entry = |identifier: &str, grants: Vec<Grant>| Entry {
        identifier: key(format!("{base}/{identifier}")),
        grants,
    };
    let (audit_member, key_reporter) =
        ("audit-member@plane/audit/*", "key-reporter@plane/authority");
    vec![
        entry(
            "host/",
            vec![
                toward("audit-plane", &["host-member@plane/audit/*"]),
                toward("inventory-plane", &["host-member@plane/inventory/*"]),
            ],
        ),
        entry(
            "control-plane/",
            vec![
                toward("audit-plane", &[audit_member]),
                toward("authority-plane", &[key_reporter]),
            ],
        ),
        entry("data-plane/", vec![toward("audit-plane", &[audit_member])]),
        entry(
            "authority-plane",
            vec![toward("audit-plane", &[audit_member])],
        ),
        entry(
            "inventory-plane",
            vec![
                toward("audit-plane", &[audit_member]),
                toward("authority-plane", &[key_reporter]),
            ],
        ),
        entry(
            "audit-plane",
            vec![toward("authority-plane", &[key_reporter])],
        ),
    ]
}

/// What the first start seeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seeded {
    /// The local authority and the entries the state did not hold yet.
    Now,
    /// Nothing: the state already holds the local authority, so this is not the first start.
    Before,
}

/// Seeds, at the first start of the development Authority Plane `own`, the local authority, the
/// CA certificate `anchor` with its CRL `crl`, both PEM, attesting the whole partition, the two
/// people's entries and the member rows ([`members`]).
pub fn seed(
    own: &Identifier,
    rights: &Arc<dyn Table<Entry>>,
    authorities: &dyn Table<Trusted>,
    anchor: &str,
    crl: &str,
    now: u64,
) -> Result<Seeded, StateError> {
    let key = format!("{}/{LOCAL}", state::PLATFORM);
    if authorities.get(&key)?.is_some() {
        return Ok(Seeded::Before);
    }
    x509::pem_certificates(anchor)
        .map_err(|why| StateError::Invalid(format!("the local CA: {why}")))?;
    x509::pem_crl(crl).map_err(|why| StateError::Invalid(format!("the local CRL: {why}")))?;
    let seeding = Rights::new(Arc::clone(rights), own.clone());
    for entry in entries(own).into_iter().chain(members(own)) {
        if rights.get(&entry.identifier.to_string())?.is_none() {
            seeding.seed(entry, BY, now)?;
        }
    }
    let partition = Key::parse(&format!("{SCHEME}{}/{}/", own.org(), own.partition()))
        .map_err(StateError::Invalid)?;
    authorities.change(
        None,
        vec![state::Written::put(Trusted {
            owner: state::PLATFORM.to_owned(),
            id: LOCAL.to_owned(),
            state: State::Active,
            format: X509.to_owned(),
            anchors: vec![anchor.to_owned()],
            crl: Some(Crl {
                url: None,
                pem: Some(crl.to_owned()),
            }),
            prefixes: vec![partition],
            spiffe: None,
            fetched: None,
        })],
        BY,
        now,
    )?;
    Ok(Seeded::Now)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::state::files::FileTable;
    use permguard_host::x509::testing::Ca;

    const AP: &str = "permguard://localhost/global/local/authority-plane";

    /// The first start seeds the local authority, attesting the partition with its CRL, and the
    /// two people's entries; a later start seeds nothing, even an entry an administrator removed.
    #[test]
    fn the_first_start_seeds_the_local_authority_and_the_two_people() {
        let root = std::env::temp_dir().join(format!("pg-authority-dev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host::storage::Dir::open(&root).expect("a directory");
        let options = permguard_host::storage::journal::Options::default();
        let rights: Arc<dyn Table<Entry>> =
            FileTable::<Entry>::open(&dir, crate::rights::DIRECTORY, options)
                .expect("opens")
                .0;
        let authorities = FileTable::<Trusted>::open(&dir, crate::authorities::DIRECTORY, options)
            .expect("opens")
            .0;
        let own = Identifier::parse(AP).expect("an identifier");
        let ca = Ca::new("local", None);
        let crl = ca.crl_pem(&[]);

        assert_eq!(
            seed(&own, &rights, &*authorities, &ca.pem(), &crl, 1).expect("seeded"),
            Seeded::Now
        );
        let local = authorities
            .get("platform/local")
            .expect("read")
            .expect("the local authority");
        assert_eq!(local.state, State::Active);
        assert_eq!(
            local.prefixes[0].to_string(),
            "permguard://localhost/global/"
        );
        assert_eq!(local.crl.and_then(|crl| crl.pem), Some(crl.clone()));
        let [administrator, developer] = identities();
        assert_eq!(
            administrator.to_string(),
            format!("{AP}/tenants/administration/identity/administrator")
        );
        let given = rights
            .get(&administrator.to_string())
            .expect("read")
            .expect("the administrator's entry");
        assert_eq!(given.grants[0].resource.to_string(), AP);
        assert_eq!(
            given.grants[0].scopes[0].0.to_string(),
            "authority-admin@plane/authority"
        );
        let given = rights
            .get(&developer.to_string())
            .expect("read")
            .expect("the developer's entry");
        assert_eq!(given.owner(), Some(Tenant::Application));
        assert!(
            given.grants[0]
                .scopes
                .iter()
                .all(|scope| { scope.0.to_string().contains("/tenant/application/") })
        );

        // An administrator removes the developer: a later start brings nothing back.
        rights
            .change(
                None,
                vec![state::Written {
                    key: developer.to_string(),
                    owner: Tenant::Application.to_string(),
                    item: None,
                }],
                "an administrator",
                2,
            )
            .expect("removed");
        assert_eq!(
            seed(&own, &rights, &*authorities, &ca.pem(), &crl, 3).expect("read"),
            Seeded::Before
        );
        assert!(rights.get(&developer.to_string()).expect("read").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The member rows the development Authority Plane seeds are the specification's Rights table
    /// for its partition and region: they pass the one check `rights set` runs, and every
    /// coordinator that reads the revocations, each Control Plane (D-WP24a-6) and the Inventory
    /// Plane (D-WP88-3) beside the Audit Plane, is given `key-reporter@plane/authority` toward
    /// the Authority Plane, so none of them fails closed `revocation.max_staleness` after start.
    #[test]
    fn the_member_rows_give_every_coordinator_its_read_of_the_revocations() {
        use crate::rights::check::{Giver, Rules, check};
        use permguard_core::extension::{FixedTenants, TenantBound};

        let own = Identifier::parse(AP).expect("an identifier");
        let shared = |kind: &str| permguard_core::platform::SharedPlane {
            identifier: Identifier::parse(&format!("permguard://localhost/global/local/{kind}"))
                .expect("an identifier"),
            peer: "https://localhost:5445".to_owned(),
            url: "https://localhost".to_owned(),
            history: Vec::new(),
        };
        let record = permguard_core::platform::PlatformRecord::new(
            permguard_core::platform::PlatformRecord::VERSION,
            Identifier::parse("permguard://localhost/global/local/platform-plane")
                .expect("an identifier"),
            permguard_core::platform::AuthorityPlane {
                identifier: own.clone(),
                url: "https://localhost:8443".to_owned(),
                issuer: "https://localhost:8443".to_owned(),
            },
            shared("audit-plane"),
            shared("inventory-plane"),
            format!("sha256:{}", "0".repeat(64)),
        )
        .expect("a record");
        let account = |_: Tenant, _: &str| Ok(true);
        let rules = Rules {
            own: &own,
            directory: &FixedTenants,
            policy: &TenantBound,
            platform: Some(record),
            profile: permguard_core::assurance::AssuranceProfile::Development,
            authorities: &[],
            account: &account,
        };
        let members = members(&own);
        check(&rules, &Giver::Offline, &[], &members, false).expect("the one check passes");

        let reporter = |identifier: &str| {
            members
                .iter()
                .find(|entry| entry.identifier.to_string() == identifier)
                .is_some_and(|entry| {
                    entry.grants.iter().any(|grant| {
                        grant.resource.to_string() == AP
                            && grant
                                .scopes
                                .iter()
                                .any(|scope| scope.0.to_string() == "key-reporter@plane/authority")
                    })
                })
        };
        for coordinator in [
            "permguard://localhost/global/local/control-plane/",
            "permguard://localhost/global/local/audit-plane",
            "permguard://localhost/global/local/inventory-plane",
        ] {
            assert!(reporter(coordinator), "{coordinator} reads the revocations");
        }
        assert!(!reporter("permguard://localhost/global/local/data-plane/"));
    }
}
