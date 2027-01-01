// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's spaces, its own and one for each Plane it runs: what the credential of each names, and
//! where the Host keeps it.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::Config;
use permguard_core::identifier::{HostId, PermguardId};
use permguard_host::composition::{Backend, Declaration};

use super::super::Composition;
use super::mapped::MappedIdentifiers;

/// A space this Host serves, the Host's own or a Plane's: what its credential names, read from the
/// configuration of that space.
#[derive(Clone)]
pub(in crate::composition) struct ServedSpace {
    /// The kind's Plane id (`control`), or [`permguard_core::server::HOST_IDENTIFIER`].
    pub(in crate::composition) plane: &'static str,
    pub(in crate::composition) space: permguard_host::credential::Space,
    pub(in crate::composition) config: Arc<Config>,
    pub(in crate::composition) identifier: PermguardId,
}

/// A Plane this Host runs: the key its handles, identifier and lifecycle are kept under, the kind's
/// Plane id when the Host runs one Plane of the kind, else one of its space's own; and its space,
/// from the registry.
pub(in crate::composition) struct Placed {
    pub(in crate::composition) served: ServedSpace,
    pub(in crate::composition) key: &'static str,
    pub(in crate::composition) space: permguard_host::spaces::Space,
    /// What the Plane declares under the configuration of this space.
    pub(in crate::composition) declaration: Declaration,
}

/// One Plane of a kind this Host runs: what it opens for, and what it registers as.
pub(in crate::composition) struct Instance<'a> {
    pub(in crate::composition) key: &'static str,
    pub(in crate::composition) config: Arc<Config>,
    pub(in crate::composition) space: Option<&'a permguard_host::spaces::Space>,
}

/// The Planes of the kind `plane` this Host runs: one for each space it was given, or, for a Plane
/// this release gives no space, an extension's, one, as the process.
pub(in crate::composition) fn instances_of<'a>(
    plane: &'static str,
    placed: &'a [Placed],
    config: &Config,
) -> Vec<Instance<'a>> {
    let instances: Vec<Instance<'a>> = placed
        .iter()
        .filter(|placed| placed.served.plane == plane)
        .map(|placed| Instance {
            key: placed.key,
            config: Arc::clone(&placed.served.config),
            space: Some(&placed.space),
        })
        .collect();
    if instances.is_empty() {
        return vec![Instance {
            key: plane,
            config: Arc::new(config.clone()),
            space: None,
        }];
    }
    instances
}

impl Composition {
    /// The identifier of the Host, `…/host/<host_id>`, and of each Plane this Host serves, each the
    /// one URI SAN of its credential, with the configuration it is read from; in development,
    /// under `autogenerate`, the one provisioning wrote when none is configured. Every space needs
    /// one at start (`req1-iam-community.md` Run a Plane with its credential): a space without a
    /// credential, or a Host whose credential names another `host_id`, stops the start.
    pub(super) fn served_spaces(
        &self,
        config: &Config,
        host_id: HostId,
        mapped: &MappedIdentifiers<'_>,
    ) -> Result<Vec<ServedSpace>> {
        use permguard_host::credential::{
            HOST, check_key, own_identifier_if_any, svid_of, unnamed_chain,
        };

        // An unfederated Host (`req1-iam-community.md` Trust: federated or unfederated) holds no
        // credential and runs no space: its identifier is `<host.namespace>infrastructure-host/
        // <host_id>`, which its identity states, and a Plane that needs a space stops the start.
        if !config.host_trust().is_federated() {
            self.refuse_spaces_unfederated(config)?;
            let namespace = config.host_namespace().context(
                "an unfederated Host names its `host.namespace`, checked when the configuration \
                 is read",
            )?;
            let identifier = permguard_core::trust::infrastructure_host(namespace, host_id)
                .map_err(anyhow::Error::msg)?;
            return Ok(vec![ServedSpace {
                plane: permguard_core::server::HOST_IDENTIFIER,
                space: HOST,
                config: Arc::new(config.clone()),
                identifier,
            }]);
        }
        if let Some(provisioner) = &self.host_credential {
            provisioner(config, host_id).context("preparing the Host's development credential")?;
        }
        let mut spaces = vec![(
            permguard_core::server::HOST_IDENTIFIER,
            HOST,
            Arc::new(config.clone()),
        )];
        spaces.extend(self.plane_configs(config));
        refuse_svid_on_trust_root(&spaces)?;
        let trust_root = spaces.iter().any(|(_, space, _)| is_trust_root(space.kind));
        let mut served = Vec::new();
        for (key, space, config) in spaces {
            // A space proved by an X.509-SVID takes the identifier the published Identity Sources
            // map its SPIFFE ID to (Authority Plane and SPIFFE, One SVID per space), and one proved
            // by a certificate an external PKI names by its own names the one they map those
            // names to (An external PKI).
            let identifier = match svid_of(&config, &space).map_err(anyhow::Error::msg)? {
                Some((socket, id)) => Some(mapped.svid(&space, &socket, &id)?),
                None => match unnamed_chain(&config, &space).map_err(anyhow::Error::msg)? {
                    Some(_) if trust_root => bail!(
                        "{}'s certificate names no Permguard ID, and this Host runs the trust \
                         root: every space of a Host that runs the Platform Plane or the \
                         Authority Plane proves itself under `platform.anchor` by a certificate \
                         whose URI SAN is its identifier, before any mapping can be read; give it \
                         one ({}.cert and .key)",
                        space.what,
                        space.section
                    ),
                    Some(chain) => Some(mapped.certificate(&space, &chain)?),
                    None => own_identifier_if_any(&config, &space).map_err(anyhow::Error::msg)?,
                },
            };
            let Some(identifier) = identifier else {
                bail!(
                    "{} has no credential: every space starts with its own, its certificate and \
                     key in `{}.cert` and `{}.key` (or the development one `autogenerate` writes)",
                    space.what,
                    space.section,
                    space.section
                );
            };
            if space.kind == permguard_core::identifier::Kind::Host
                && identifier.name().map(|name| name.as_str())
                    != Some(host_id.hyphenated().as_str())
            {
                bail!(
                    "the Host's credential names `{identifier}`, not this Host, whose \
                     `host_id` is {}: give it a credential of its own (credential.cert and .key)",
                    host_id.hyphenated()
                );
            }
            // The Platform Plane of the Host's own org and partition, and the authority that
            // attests it and the Authority Plane, read now so a wrong one stops the start
            // (`req1-iam-community.md` Run a Plane with its credential, Who the server is): every
            // Host names it, the only Plane its configuration names.
            if space.kind == permguard_core::identifier::Kind::Host {
                let platform = config.platform().context(
                    "`platform` names no Platform Plane: every Host reads the partition's \
                     Authority, Audit and Inventory Plane from its Platform Plane, named by its \
                     `url`, its `identifier` and the `anchor` its credential chains to",
                )?;
                platform.check_host(&identifier)?;
                permguard_host::authz::server::PlatformAnchor::read(
                    &config.resolve(platform.anchor()),
                )
                .map_err(anyhow::Error::msg)?;
            }
            // A Data Plane follows a Control Plane of its own org and partition, in any region
            // (`req1-iam-community.md` Run a Plane with its credential, Memberships).
            if space.kind == permguard_core::identifier::Kind::DataPlane
                && let Some(control) = permguard_core::planes::settings::followed_control(&config)?
                && (control.identifier.org() != identifier.org()
                    || control.identifier.partition() != identifier.partition())
            {
                bail!(
                    "`dataPlane.control.identifier` is `{}`, of another org or partition than \
                     the Data Plane `{identifier}`: a Data Plane follows a Control Plane of its \
                     own org and partition",
                    control.identifier
                );
            }
            // No private key is readable by anyone but its owner, on every platform (SEC-015).
            if let Some(report) = check_key(&config, &space, config.assurance().profile())
                .map_err(anyhow::Error::msg)?
            {
                tracing::warn!(
                    event.name = "host.credential_key_mode",
                    component = "server",
                    code = permguard_core::codes::storage::MODE,
                    "{report}"
                );
            }
            served.push(ServedSpace {
                plane: key,
                space,
                config,
                identifier,
            });
        }
        Ok(served)
    }

    /// Refuses a Plane that needs a space on an unfederated Host: Permguard's Planes each run in a
    /// space of their own, which only a federated Host keeps (SEC-049).
    pub(in crate::composition) fn refuse_spaces_unfederated(&self, config: &Config) -> Result<()> {
        if config.host_trust().is_federated() {
            return Ok(());
        }
        let spaces: Vec<&str> = self
            .plane_configs(config)
            .into_iter()
            .map(|(plane, _, _)| plane)
            .collect();
        if !spaces.is_empty() {
            bail!(
                "an unfederated Host (`host.trust: unfederated`) runs no space, and the {} Plane \
                 needs one: run it on a federated Host, or leave it out of `runtime.planes`",
                spaces.join(", ")
            );
        }
        Ok(())
    }
}

/// Whether `kind` is a Plane of the trust root, which every Host proves under `platform.anchor`
/// before any SPIFFE mapping can be read: the Platform Plane or the Authority Plane.
pub(super) fn is_trust_root(kind: permguard_core::identifier::Kind) -> bool {
    use permguard_core::identifier::Kind;
    matches!(kind, Kind::PlatformPlane | Kind::AuthorityPlane)
}

/// Refuses an X.509-SVID on any space of a Host that runs the Platform Plane or the Authority
/// Plane, before anything is read (`req1-iam-community.md` Authority Plane and SPIFFE, Trust root;
/// SEC-050). A space's SVID takes the identifier the published rules give it, read from the
/// Identity Sources the Host holds in force, else from the Authority Plane its platform record
/// names: on such a Host that read reaches this very process before it listens, so the Host would
/// start only while the Identity Sources it holds are in force, and never again once it stayed
/// stopped past their expiry, an hour after they were signed. The two Planes' own spaces are
/// refused an SVID by their own rule, as the start reads their identifiers
/// ([`MappedIdentifiers::svid`]).
fn refuse_svid_on_trust_root(
    spaces: &[(&'static str, permguard_host::credential::Space, Arc<Config>)],
) -> Result<()> {
    let Some(root) = spaces
        .iter()
        .map(|(_, space, _)| space)
        .find(|space| is_trust_root(space.kind))
    else {
        return Ok(());
    };
    for (_, space, config) in spaces {
        if is_trust_root(space.kind) {
            continue;
        }
        if permguard_host::credential::svid_of(config, space)
            .map_err(anyhow::Error::msg)?
            .is_some()
        {
            bail!(
                "{}'s credential is an SVID, and this Host runs {}: an SVID's identifier is what \
                 the Authority Plane's published Identity Sources map it to, which this Host would \
                 read from itself before it listens, and could not once the ones it holds expire, \
                 an hour after they were signed. Every space of a Host that runs the Platform Plane \
                 or the Authority Plane proves itself by a certificate under `platform.anchor`: \
                 give it one (`{}.cert` and `.key`), or let `autogenerate` write the development \
                 one; prove by SVIDs the Hosts that run neither",
                space.what,
                root.what,
                space.section
            );
        }
    }
    Ok(())
}

/// The Host's spaces, in the registry `backend` keeps: reconciled with the Planes `served` names, each added
/// space recorded in the log.
pub(super) fn opened_spaces(
    backend: Backend<'_>,
    served: &[ServedSpace],
    time: &permguard_host::time::TimeGuard,
) -> Result<permguard_host::spaces::Spaces> {
    match backend {
        Backend::Volume(volume) => reconciled(
            &permguard_host::spaces::VolumeSpaces::new(volume),
            served,
            time,
        ),
        Backend::Shared(shared) => reconciled(&*(shared.spaces)(), served, time),
    }
}

/// The spaces `registry` keeps, reconciled with the Planes `served` names.
fn reconciled(
    registry: &dyn permguard_host::spaces::SpaceStore,
    served: &[ServedSpace],
    time: &permguard_host::time::TimeGuard,
) -> Result<permguard_host::spaces::Spaces> {
    let configured: Vec<_> = served
        .iter()
        .filter(|served| served.plane != permguard_core::server::HOST_IDENTIFIER)
        .map(|served| served.identifier.clone())
        .collect();
    let reconciled =
        permguard_host::spaces::open(registry, &configured, time.now_secs().saturating_mul(1000))
            .map_err(|error| anyhow::anyhow!("{error}"))?;
    for space in &reconciled.added {
        tracing::info!(
            event.name = "host.space_added",
            component = "host",
            plane_id = %space.plane_id(),
            identifier = %space.identifier(),
            "a new space, recorded in the Host's registry"
        );
    }
    Ok(reconciled.spaces)
}

/// The Planes `served` names, each given its key and its space in `registry`. Several Planes of
/// one kind are told apart by their plane id alone, on a volume and on the shared backend alike:
/// each keeps its state, and its audit trails, under its own plane id.
pub(super) fn placed(
    served: &[ServedSpace],
    registry: &permguard_host::spaces::Spaces,
    declares: impl Fn(&ServedSpace) -> Result<Declaration>,
) -> Result<Vec<Placed>> {
    let planes: Vec<&ServedSpace> = served
        .iter()
        .filter(|served| served.plane != permguard_core::server::HOST_IDENTIFIER)
        .collect();
    planes
        .iter()
        .map(|served| {
            let space = registry.of(&served.identifier).cloned().with_context(|| {
                format!("{} has no space in the Host's registry", served.space.what)
            })?;
            let several = planes
                .iter()
                .filter(|other| other.plane == served.plane)
                .count()
                > 1;
            let key = if several {
                permguard_host::spaces::qualified(served.plane, space.plane_id())
            } else {
                served.plane
            };
            Ok(Placed {
                served: (*served).clone(),
                key,
                space,
                declaration: declares(served)?,
            })
        })
        .collect()
}

/// `planes` in the order of their keys.
pub(in crate::composition) fn by_key(planes: &[Placed]) -> Vec<&Placed> {
    let mut planes: Vec<&Placed> = planes.iter().collect();
    planes.sort_by_key(|placed| placed.key);
    planes
}

/// Each space's credential, the Host's first: `served` read again with its source and key, in
/// the space the registry holds for it, a key `custodian` holds opened and matched to its certificate.
pub(super) fn space_credentials(
    host: &ServedSpace,
    planes: &[Placed],
    custodian: &permguard_host::keys::custody::Custodian,
) -> Result<Vec<permguard_host::credential::SpaceCredential>> {
    use permguard_host::credential::SpaceCredential;

    std::iter::once((host, None))
        .chain(
            planes
                .iter()
                .map(|placed| (&placed.served, Some(placed.space.plane_id()))),
        )
        .map(|(served, plane_id)| {
            SpaceCredential::read(
                &served.config,
                &served.space,
                plane_id,
                served.identifier.clone(),
                custodian,
            )
            .map_err(anyhow::Error::msg)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::super::super::testing::space_of;
    use super::*;

    fn served(path: &str) -> ServedSpace {
        ServedSpace {
            plane: "control",
            space: permguard_host::credential::Space::of_plane("control").expect("a space"),
            config: Arc::new(Config::default()),
            identifier: PermguardId::parse(&format!(
                "permguard://cluster.local/global/local-region/platform/{path}"
            ))
            .expect("an identifier"),
        }
    }

    /// Two Control Planes of one Host, in the registry of a volume.
    fn two_control_planes(
        root: &std::path::Path,
    ) -> (Vec<ServedSpace>, permguard_host::spaces::Spaces) {
        let volume = permguard_host_core::storage::volume::Volume::claim(
            root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let served = vec![
            served("control-plane/billing"),
            served("control-plane/payments"),
        ];
        let configured: Vec<_> = served.iter().map(|a| a.identifier.clone()).collect();
        let registry = permguard_host::spaces::open(
            &permguard_host::spaces::VolumeSpaces::new(&volume),
            &configured,
            1_800_000_000_000,
        )
        .expect("the registry")
        .spaces;
        (served, registry)
    }

    /// SEC-018, Instances (`req1-iam-community.md`): two Planes of one kind are each kept under its
    /// own plane id, on a volume and on `postgresql-s3` alike, and one Plane of a kind keeps the
    /// kind's key.
    #[test]
    fn sec_018_several_planes_of_one_kind_are_each_kept_under_its_plane_id() {
        let root = std::env::temp_dir().join(format!("pg-placed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a folder");
        let (served, registry) = two_control_planes(&root);
        let declares = |served: &ServedSpace| Ok(Declaration::new(served.plane));
        let kept = placed(&served, &registry, declares).expect("kept apart");
        let keys: Vec<_> = kept.iter().map(|placed| placed.key).collect();
        for (placed, key) in kept.iter().zip(&keys) {
            assert_eq!(
                *key,
                permguard_host::spaces::qualified("control", placed.space.plane_id()),
                "each under its own plane id"
            );
        }
        assert_ne!(keys[0], keys[1]);
        // One Plane of a kind keeps the kind's key.
        let one = placed(&served[..1], &registry, declares).expect("one Plane of a kind");
        assert_eq!(one[0].key, "control");
        let _ = std::fs::remove_dir_all(root);
    }

    const HOST: &str = permguard_core::server::HOST_IDENTIFIER;

    /// Authority Plane and SPIFFE, Trust root (`req1-iam-community.md`), SEC-050: an SVID on any
    /// space of a Host that runs the Authority Plane or the Platform Plane stops the start, naming
    /// the space, the Plane that makes it the trust root, and the certificate to give instead.
    #[test]
    fn sec_050_an_svid_on_a_space_of_the_trust_root_is_refused() {
        let said = refuse_svid_on_trust_root(&[
            space_of(
                HOST,
                Some("spiffe://acme.com/global/eu-west-1/platform/host/01a26437"),
            ),
            space_of("authority", None),
        ])
        .expect_err("the Host's own SVID beside the Authority Plane")
        .to_string();
        assert!(
            said.starts_with(
                "the Host's credential is an SVID, and this Host runs the Authority Plane"
            ),
            "{said}"
        );
        assert!(said.contains("`platform.anchor`"), "{said}");
        assert!(said.contains("(`credential.cert` and `.key`)"), "{said}");

        let said = refuse_svid_on_trust_root(&[
            space_of(HOST, None),
            space_of("platform", None),
            space_of(
                "data",
                Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
            ),
        ])
        .expect_err("a Data Plane's SVID beside the Platform Plane")
        .to_string();
        assert!(
            said.starts_with(
                "the Data Plane's credential is an SVID, and this Host runs the Platform Plane"
            ),
            "{said}"
        );
        assert!(
            said.contains("(`dataPlane.credential.cert` and `.key`)"),
            "{said}"
        );
    }

    /// SEC-050: a Host that runs neither Plane of the trust root takes SVIDs for any of its spaces;
    /// the trust root with certificates alone starts; and the trust root's own SVID is left to its
    /// own rule, which names the Plane, as the start reads its identifier.
    #[test]
    fn sec_050_svids_are_taken_wherever_the_trust_root_does_not_run() {
        refuse_svid_on_trust_root(&[
            space_of(
                HOST,
                Some("spiffe://acme.com/global/eu-west-1/platform/host/01a26437"),
            ),
            space_of(
                "control",
                Some("spiffe://acme.com/global/eu-west-1/platform/control-plane/billing"),
            ),
            space_of(
                "data",
                Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
            ),
        ])
        .expect("no trust root on this Host");
        refuse_svid_on_trust_root(&[
            space_of(HOST, None),
            space_of("platform", None),
            space_of("authority", None),
            space_of("control", None),
        ])
        .expect("every space by a certificate");
        refuse_svid_on_trust_root(&[
            space_of(HOST, None),
            space_of(
                "authority",
                Some("spiffe://acme.com/global/eu-west-1/platform/authority-plane"),
            ),
        ])
        .expect("the Authority Plane's own SVID is refused by its own rule");
    }

    /// SEC-054, D29 (`req1-iam-community.md` The infrastructure's sources, At the Host): the
    /// credentials the start checks against `infrastructure.sources` are each space's, by the
    /// setting that states it and its kind, an SVID `spiffe`, anything else `x509`; a Host that
    /// runs the Platform Plane or the Authority Plane, the trust root, is checked against none,
    /// SEC-050 governing it; and a certificate in a SPIFFE-only platform or an SVID in a CA-only
    /// one stops the start, naming the setting.
    #[test]
    fn sec_054_the_start_checks_each_spaces_credential_by_its_kind_outside_the_trust_root() {
        use permguard_core::platform::SourceKind;
        use permguard_host::platform::{HeldCredential, check_credentials, held_credentials};
        let spaces = [
            space_of(HOST, None),
            space_of(
                "data",
                Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
            ),
        ];
        let held = held_credentials(
            spaces
                .iter()
                .map(|(_, space, config)| (space, config.as_ref())),
        )
        .expect("read")
        .expect("no trust root on this Host");
        assert_eq!(
            held,
            [
                HeldCredential {
                    setting: "credential",
                    kind: SourceKind::X509
                },
                HeldCredential {
                    setting: "dataPlane.credential",
                    kind: SourceKind::Spiffe
                },
            ]
        );
        let platform = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("the development record, its source `local` of kind x509");
        let said = check_credentials(&platform, &held).expect_err("an SVID in a CA-only platform");
        assert!(
            said.starts_with("`dataPlane.credential` is an SVID, of kind `spiffe`"),
            "{said}"
        );
        for trust_root in ["authority", "platform"] {
            let spaces = [
                space_of(HOST, None),
                space_of(trust_root, None),
                space_of("data", None),
            ];
            assert_eq!(
                held_credentials(
                    spaces
                        .iter()
                        .map(|(_, space, config)| (space, config.as_ref()))
                ),
                Ok(None),
                "{trust_root}: the trust root is checked under `platform.anchor`"
            );
        }
    }
}
