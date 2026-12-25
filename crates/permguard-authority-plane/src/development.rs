// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The development Authority Plane's first start (`req1-iam-community.md` What goes away, The
//! infrastructure's sources): the local CA provisioning wrote, `tls/ca.pem` with its `tls/ca.crl`,
//! registered as the `x509` Identity Source `local` of `platform`, of type `administration`, which
//! writes Permguard IDs and so maps by no rule; the two people it proves made identities admitting
//! it, and the Hosts
//! and Planes it proves made the member identities of the specification's Identities and
//! permissions, so a development process that runs the Audit, Inventory and Control Planes
//! registers, ships and reads the revocations with no step of its own.
//!
//! | Identity                                                      | Type             | Destination                       | Assignments                                                          |
//! | ------------------------------------------------------------- | ---------------- | --------------------------------- | -------------------------------------------------------------------- |
//! | `…/platform/identity-pool/default/identity/administrator`     | `administration` | the Authority Plane               | `authority-admin@plane/authority`, what `authority bootstrap` gives  |
//! | `…/platform/identity-pool/default/identity/developer`         | `application`    | every Plane of the partition      | every zone permission on `plane/<plane>/tenant/platform/…`           |
//! | `…/platform/host/`                                            | none             | the Audit and the Inventory Plane | `host-member@plane/audit/*`, `host-member@plane/inventory/*`         |
//! | `…/platform/control-plane`, `…/platform/control-plane/`       | none             | the Audit and the Authority Plane | `audit-member@plane/audit/*`, `key-reporter@plane/authority`         |
//! | `…/platform/data-plane/`, `…/platform/authority-plane`        | none             | the Audit Plane                   | `audit-member@plane/audit/*`                                         |
//! | `…/platform/inventory-plane`                                  | none             | the Audit and the Authority Plane | `audit-member@plane/audit/*`, `key-reporter@plane/authority`         |
//! | `…/platform/audit-plane`                                      | none             | the Authority Plane               | `key-reporter@plane/authority`                                       |
//!
//! Seeded once, through the store, never through the API: the first start is the one whose state
//! holds no `local` source. The identities are written first and the source last, so a start a
//! crash cut short seeds again what it had not finished, and a later start never brings back an
//! identity or a source an administrator changed. The development identities are people: no
//! certificate is any principal's anywhere but at `/token`.

use std::sync::Arc;

use permguard_core::identifier::{PermguardId, SCHEME, Tenant, TenantType};

use crate::identities::{Assignment, Identity, IdentityState};
use crate::identity_sources::settings::{Anchor, Crl, X509Settings, written};
use crate::identity_sources::{IdentitySource, SourceRef, SourceState, X509, armoured_again};
use crate::key::Key;
use crate::ports::{
    BackendError, IdentitiesChange, IdentityDirectory, IdentitySourceRegistry,
    IdentitySourcesChange,
};
use crate::state::StateError;
use permguard_host::x509;

/// The local CA's source, of `platform`, of type `administration`: the one
/// `infrastructure.sources` names under `autogenerate`.
pub const LOCAL: &str = permguard_core::platform::DEVELOPMENT_SOURCE;
/// The local CA's certificate and CRL, below the working directory, as provisioning writes them.
pub const LOCAL_CA: (&str, &str) = ("tls/ca.pem", "tls/ca.crl");
/// Who the seeded changes name as their author.
const BY: &str = "development";
/// The zone permissions the developer holds on each Plane of `application`.
const ZONE_PERMISSIONS: [&str; 7] = [
    "ledger-reader",
    "ledger-pusher",
    "ledger-manager",
    "evidence-reader",
    "evaluator",
    "event-producer",
    "auditor",
];

/// The two people the local source proves, as provisioning wrote their certificates
/// (`permguard_host::credential::DEVELOPMENT_PEOPLE`): the administrator, of type
/// `administration`, then the developer, of type `application`, both of `platform`.
pub fn identities() -> [PermguardId; 2] {
    permguard_host::credential::DEVELOPMENT_PEOPLE.map(|person| {
        PermguardId::parse(person.identifier)
            .unwrap_or_else(|_| unreachable!("a development identity is canonical"))
    })
}

/// The source every development identity admits: the platform's `local` authority.
fn local() -> SourceRef {
    SourceRef {
        tenant: Tenant::Platform,
        name: LOCAL.to_owned(),
    }
}

/// An identity of the development partition, active, admitting `local`, of `tenant_type` when it
/// lies in a pool, its assignments each `(destination, <permission>@<selector>)`: exact, its
/// subject its own identifier, as the local CA writes it in its SAN URI; a prefix, none.
fn identity(
    name: &str,
    tenant_type: Option<TenantType>,
    identifier: &str,
    assignments: &[(String, String)],
    now: u64,
) -> Result<Identity, StateError> {
    let identifier = Key::parse(identifier).map_err(StateError::Invalid)?;
    let assignments = assignments
        .iter()
        .map(|(resource, written)| {
            let (permission, selector) = written
                .split_once('@')
                .unwrap_or_else(|| unreachable!("a built-in assignment reads"));
            Ok(Assignment {
                id: crate::identities::assignment_id(now.saturating_mul(1_000))
                    .map_err(StateError::Unavailable)?,
                resource: Key::parse(resource).map_err(StateError::Invalid)?,
                permission: permission.to_owned(),
                selector: selector.to_owned(),
            })
        })
        .collect::<Result<Vec<_>, StateError>>()?;
    Ok(Identity {
        tenant: crate::identities::owner_of(&identifier),
        name: name.to_owned(),
        r#type: tenant_type,
        subject: match &identifier {
            Key::Identifier(exact) => Some(exact.to_string()),
            Key::Prefix(_) => None,
        },
        identifier,
        sources: vec![local()],
        state: IdentityState::Active,
        description: "a development identity".to_owned(),
        assignments,
        created_at: now,
        updated_at: now,
    })
}

/// The identities of the two people: the administrator, of type `administration`,
/// `authority-admin@plane/authority` toward the Authority Plane, as `authority bootstrap` gives
/// it; the developer, of type `application`, every zone permission on each Plane's tenant
/// `platform`, toward every Plane of the partition, its Control and Data Plane selectors in the
/// native form (Resource profile: a zone operation outside type `administration` names
/// `profile/native`).
pub fn people(own: &PermguardId, now: u64) -> Result<[Identity; 2], StateError> {
    let [administrator, developer] = identities();
    let partition = format!("{SCHEME}{}/{}/", own.org(), own.partition());
    let platform = Tenant::Platform;
    let selectors = [
        format!("plane/control/tenant/{platform}/profile/native/*"),
        format!("plane/data/tenant/{platform}/profile/native/*"),
        format!("plane/audit/tenant/{platform}/*"),
    ];
    let zone: Vec<(String, String)> = selectors
        .iter()
        .flat_map(|selector| {
            ZONE_PERMISSIONS
                .iter()
                .map(|permission| (partition.clone(), format!("{permission}@{selector}")))
                .collect::<Vec<_>>()
        })
        .collect();
    Ok([
        identity(
            "administrator",
            Some(TenantType::Administration),
            &administrator.to_string(),
            &[(
                own.to_string(),
                "authority-admin@plane/authority".to_owned(),
            )],
            now,
        )?,
        identity(
            "developer",
            Some(TenantType::Application),
            &developer.to_string(),
            &zone,
            now,
        )?,
    ])
}

/// The member identities of the specification's Identities and permissions, for the partition and
/// the region of the Authority Plane `own`: the Hosts toward the Audit and the Inventory Plane;
/// the Control Planes, the Data Planes, the Authority and the Inventory Plane toward the Audit
/// Plane, where their spaces register their keys; and each coordinator that reads the
/// revocations, every Control Plane, the Audit and the Inventory Plane, toward the Authority Plane
/// (D-WP24a-6, D-WP88-3). A prefix that covers Data Planes names no Control Plane: that is each
/// Data Plane's own exact identity. The first Control Plane, `…/platform/control-plane`, is
/// covered by an exact identity, the further ones by the prefix, each with the same assignments
/// (D-005). Each is `platform`'s and carries no type.
pub fn members(own: &PermguardId, now: u64) -> Result<Vec<Identity>, StateError> {
    let base = format!(
        "{SCHEME}{}/{}/{}/{}",
        own.org(),
        own.partition(),
        own.region(),
        Tenant::Platform
    );
    let toward = |plane: &str, written: &str| (format!("{base}/{plane}"), written.to_owned());
    let (audit_member, key_reporter) =
        ("audit-member@plane/audit/*", "key-reporter@plane/authority");
    let member = |name: &str, identifier: &str, assignments: &[(String, String)]| {
        identity(
            name,
            None,
            &format!("{base}/{identifier}"),
            assignments,
            now,
        )
    };
    let control_plane = [
        toward("audit-plane", audit_member),
        toward("authority-plane", key_reporter),
    ];
    Ok(vec![
        member(
            "hosts",
            "host/",
            &[
                toward("audit-plane", "host-member@plane/audit/*"),
                toward("inventory-plane", "host-member@plane/inventory/*"),
            ],
        )?,
        member("control-plane", "control-plane", &control_plane)?,
        member("control-planes", "control-plane/", &control_plane)?,
        member(
            "data-planes",
            "data-plane/",
            &[toward("audit-plane", audit_member)],
        )?,
        member(
            "authority-plane",
            "authority-plane",
            &[toward("audit-plane", audit_member)],
        )?,
        member(
            "inventory-plane",
            "inventory-plane",
            &[
                toward("audit-plane", audit_member),
                toward("authority-plane", key_reporter),
            ],
        )?,
        member(
            "audit-plane",
            "audit-plane",
            &[toward("authority-plane", key_reporter)],
        )?,
    ])
}

/// What the first start seeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seeded {
    /// The local source and the identities the state did not hold yet.
    Now,
    /// Nothing: the state already holds the local source, so this is not the first start.
    Before,
}

fn unavailable(error: BackendError) -> StateError {
    match error {
        BackendError::Invalid(detail) => StateError::Invalid(detail),
        BackendError::Unavailable(detail) => StateError::Unavailable(detail),
    }
}

/// Seeds, at the first start of the development Authority Plane `own`, the local source, the CA
/// certificate `anchor` with its CRL `crl`, both PEM, the two people's identities ([`people`]) and
/// the member identities ([`members`]), each admitting it.
pub fn seed(
    own: &PermguardId,
    directory: &Arc<dyn IdentityDirectory>,
    sources: &dyn IdentitySourceRegistry,
    anchor: &str,
    crl: &str,
    now: u64,
) -> Result<Seeded, StateError> {
    let local = local();
    if sources.get(&local).map_err(unavailable)?.is_some() {
        return Ok(Seeded::Before);
    }
    x509::pem_certificates(anchor)
        .map_err(|why| StateError::Invalid(format!("the local CA: {why}")))?;
    x509::pem_crl(crl).map_err(|why| StateError::Invalid(format!("the local CRL: {why}")))?;
    let mut seeding = Vec::new();
    for identity in people(own, now)?.into_iter().chain(members(own, now)?) {
        if directory
            .get(&identity.reference())
            .map_err(unavailable)?
            .is_none()
        {
            seeding.push(identity);
        }
    }
    if !seeding.is_empty() {
        directory
            .change(
                None,
                IdentitiesChange {
                    written: seeding,
                    removed: Vec::new(),
                },
                BY,
                now,
            )
            .map_err(unavailable)?;
    }
    let mut settings = written(&X509Settings {
        anchor: Anchor {
            pem: anchor.to_owned(),
        },
        crl: vec![Crl {
            url: None,
            pem: Some(crl.to_owned()),
            issuer: None,
        }],
        map: Vec::new(),
    })
    .map_err(StateError::Invalid)?;
    // Held in the one form every source is, whatever line ends the provisioned PEM was written
    // with.
    armoured_again(&mut settings).map_err(StateError::Invalid)?;
    sources
        .change(
            None,
            IdentitySourcesChange {
                written: vec![IdentitySource {
                    tenant: Tenant::Platform,
                    name: LOCAL.to_owned(),
                    r#type: Some(TenantType::Administration),
                    kind: X509.to_owned(),
                    state: SourceState::Active,
                    settings,
                    material: None,
                }],
                removed: Vec::new(),
            },
            BY,
            now,
        )
        .map_err(unavailable)?;
    Ok(Seeded::Now)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::identities::local::LocalDirectory;
    use crate::state::files::FileTable;
    use permguard_host::x509::testing::Ca;

    const AP: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";
    /// The pool `default` of `platform`, where its people, workloads and applications live.
    const POOL: &str =
        "permguard://cluster.local/global/local-region/platform/identity-pool/default";

    /// The first start seeds the local source, its CA with its CRL and no rule, and the two
    /// people's identities admitting it; a later start seeds nothing, even an identity an
    /// administrator removed.
    #[test]
    fn the_first_start_seeds_the_local_source_and_the_two_people() {
        let root = std::env::temp_dir().join(format!("pg-authority-dev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host::storage::Dir::open(&root).expect("a directory");
        let options = permguard_host::storage::journal::Options::default();
        let directory: Arc<dyn IdentityDirectory> = Arc::new(LocalDirectory::new(
            FileTable::<Identity>::of_tenants(&dir, crate::identities::STORE, options)
                .expect("opens")
                .0,
        ));
        let sources = crate::identity_sources::local::LocalSources::new(
            FileTable::<IdentitySource>::of_tenants(&dir, crate::identity_sources::STORE, options)
                .expect("opens")
                .0,
        );
        let own = PermguardId::parse(AP).expect("an identifier");
        let ca = Ca::new("local", None);
        let crl = ca.crl_pem(&[]);
        // Provisioned with `\r\n` line ends, as on Windows, and held in the one form every source
        // is (D-WP16.gh2): an export of it applied back changes nothing.
        let crlf = |pem: &str| pem.replace("\r\n", "\n").replace('\n', "\r\n");
        let canonical = |pem: &str| {
            let mut settings = crate::identity_sources::Settings::new();
            settings.insert("pem".to_owned(), serde_json::json!(pem));
            armoured_again(&mut settings).expect("PEM");
            settings["pem"].as_str().expect("text").to_owned()
        };

        assert_eq!(
            seed(&own, &directory, &sources, &crlf(&ca.pem()), &crlf(&crl), 1).expect("seeded"),
            Seeded::Now
        );
        let local = sources
            .get(&SourceRef {
                tenant: Tenant::Platform,
                name: LOCAL.to_owned(),
            })
            .expect("read")
            .expect("the local source");
        assert_eq!(local.state, SourceState::Active);
        assert_eq!(local.kind, X509);
        let settings: X509Settings =
            crate::identity_sources::settings::read(&local.settings).expect("x509 settings");
        assert_eq!(settings.anchor.pem, canonical(&ca.pem()));
        assert!(
            !settings.anchor.pem.contains('\r'),
            "{}",
            settings.anchor.pem
        );
        assert!(settings.map.is_empty(), "the local CA writes Permguard IDs");
        assert_eq!(settings.crl[0].pem, Some(canonical(&crl)));
        let [administrator, developer] = identities();
        assert_eq!(
            administrator.to_string(),
            format!("{POOL}/identity/administrator")
        );
        let reference = |tenant, name: &str| crate::identities::IdentityRef {
            tenant,
            name: name.to_owned(),
        };
        let given = directory
            .get(&reference(Tenant::Platform, "administrator"))
            .expect("read")
            .expect("the administrator");
        assert_eq!(given.identifier.to_string(), administrator.to_string());
        assert_eq!(
            given.r#type,
            Some(permguard_core::identifier::TenantType::Administration)
        );
        assert_eq!(given.sources, vec![local_source()]);
        assert_eq!(given.assignments[0].resource.to_string(), AP);
        assert_eq!(
            given.assignments[0].written(),
            "authority-admin@plane/authority"
        );
        let given = directory
            .get(&reference(Tenant::Platform, "developer"))
            .expect("read")
            .expect("the developer");
        assert_eq!(given.identifier.to_string(), developer.to_string());
        assert_eq!(
            given.r#type,
            Some(permguard_core::identifier::TenantType::Application)
        );
        assert!(
            given
                .assignments
                .iter()
                .all(|assignment| assignment.selector.contains("/tenant/platform/"))
        );

        // An administrator removes the developer: a later start brings nothing back.
        directory
            .change(
                None,
                IdentitiesChange {
                    written: Vec::new(),
                    removed: vec![given.reference()],
                },
                "an administrator",
                2,
            )
            .expect("removed");
        assert_eq!(
            seed(&own, &directory, &sources, &ca.pem(), &crl, 3).expect("read"),
            Seeded::Before
        );
        assert!(directory.get(&given.reference()).expect("read").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn local_source() -> SourceRef {
        local()
    }

    /// The member identities the development Authority Plane seeds are the specification's for
    /// its partition and region: with the two people they pass the one check every change runs,
    /// and every coordinator that reads the revocations, each Control Plane (D-WP24a-6) and the
    /// Inventory Plane (D-WP88-3) beside the Audit Plane, is given `key-reporter@plane/authority`
    /// toward the Authority Plane, so none of them fails closed `revocation.max_staleness` after
    /// start.
    #[test]
    fn the_member_identities_give_every_coordinator_its_read_of_the_revocations() {
        use crate::identities::check::{Giver, Rules, check};
        use permguard_core::extension::{FixedTenants, TenantBound};

        let own = PermguardId::parse(AP).expect("an identifier");
        let shared = |kind: &str| permguard_core::platform::SharedPlane {
            identifier: PermguardId::parse(&format!(
                "permguard://cluster.local/global/local-region/platform/{kind}"
            ))
            .expect("an identifier"),
            peer: "https://localhost:5445".to_owned(),
            url: "https://localhost".to_owned(),
            history: Vec::new(),
        };
        let record = permguard_core::platform::PlatformRecord::new(
            permguard_core::platform::PlatformRecord::VERSION,
            PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/platform-plane",
            )
            .expect("an identifier"),
            permguard_core::platform::development_infrastructure(),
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
        let sources = [IdentitySource {
            tenant: Tenant::Platform,
            r#type: crate::identity_sources::test_type(Tenant::Platform),
            name: LOCAL.to_owned(),
            kind: X509.to_owned(),
            state: SourceState::Active,
            settings: crate::identity_sources::Settings::new(),
            material: None,
        }];
        let rules = Rules {
            own: &own,
            directory: &FixedTenants,
            policy: &TenantBound,
            platform: Some(record),
            profile: permguard_core::assurance::AssuranceProfile::Development,
            sources: &sources,
            permissions: &permguard_authority_contract::permissions::catalog().permissions,
        };
        let mut seeded: Vec<Identity> = people(&own, 1).expect("the people").into();
        let members = members(&own, 1).expect("the members");
        seeded.extend(members.clone());
        check(&rules, &Giver::Offline, &[], &seeded, false).expect("the one check passes");

        let reporter = |identifier: &str| {
            members
                .iter()
                .find(|identity| identity.identifier.to_string() == identifier)
                .is_some_and(|identity| {
                    identity.assignments.iter().any(|assignment| {
                        assignment.resource.to_string() == AP
                            && assignment.written() == "key-reporter@plane/authority"
                    })
                })
        };
        for coordinator in [
            "permguard://cluster.local/global/local-region/platform/control-plane",
            "permguard://cluster.local/global/local-region/platform/control-plane/",
            "permguard://cluster.local/global/local-region/platform/audit-plane",
            "permguard://cluster.local/global/local-region/platform/inventory-plane",
        ] {
            assert!(reporter(coordinator), "{coordinator} reads the revocations");
        }
        assert!(!reporter(
            "permguard://cluster.local/global/local-region/platform/data-plane/"
        ));
        // The first Control Plane by its exact identity, the further ones by the prefix, each
        // with the same assignments; no member carries a type (D-005).
        let assignments_of = |identifier: &str| {
            members
                .iter()
                .find(|identity| identity.identifier.to_string() == identifier)
                .map(|identity| {
                    identity
                        .assignments
                        .iter()
                        .map(|assignment| (assignment.resource.to_string(), assignment.written()))
                        .collect::<Vec<_>>()
                })
                .expect("a Control Planes' identity")
        };
        assert_eq!(
            assignments_of("permguard://cluster.local/global/local-region/platform/control-plane"),
            assignments_of("permguard://cluster.local/global/local-region/platform/control-plane/")
        );
        assert!(members.iter().all(|identity| identity.r#type.is_none()));
    }
}
