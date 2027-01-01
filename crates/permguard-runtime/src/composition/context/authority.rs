// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a Host trusts the Authority Plane, and the platform record that names it
//! (`req1-iam-community.md` Platform Plane).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::{Config, ConfigFile};
use permguard_host::composition::Backend;

use super::super::Composition;
use super::super::identity::Identified;
use super::super::storage::OpenedStorage;

/// What this Host decides with, and the record it follows.
pub(in crate::composition) struct Authority {
    /// Turns true when the first document read names no source of a credential this Host holds,
    /// which stops it (SEC-054); closed when no credential is checked.
    pub(in crate::composition) refused: tokio::sync::watch::Receiver<bool>,
    /// The platform record; `None` on an unfederated Host, which follows none.
    pub(in crate::composition) platform: Option<Arc<permguard_host::platform::HeldPlatform>>,
    /// Whether the Authority Plane runs in this process.
    pub(in crate::composition) in_process: bool,
    /// What the configuration declares public.
    pub(in crate::composition) public: Vec<permguard_core::authz::PublicGrantRule>,
    pub(in crate::composition) bootstrap: Arc<dyn permguard_host::authz::BootstrapStore>,
    /// The Authority Plane's key set and status lists, as this Host holds them.
    pub(in crate::composition) trust: Arc<permguard_host::authz::AuthorityTrust>,
    pub(in crate::composition) authenticator: Arc<dyn permguard_core::authz::Authenticator>,
    pub(in crate::composition) authorization: Arc<permguard_host::authz::Authorization>,
}

/// What `authorization_for` opens on the volume: the authorization every Plane and the Host
/// listener decide with, the authenticator in front of it, the Authority Plane's key set and lists
/// tokens verify under, and the recovery principal's commitment.
struct HostAuthz {
    authorization: Arc<permguard_host::authz::Authorization>,
    authenticator: Arc<dyn permguard_core::authz::Authenticator>,
    /// The Authority Plane's key set and status lists, as this Host holds them.
    trust: Arc<permguard_host::authz::AuthorityTrust>,
    bootstrap: Arc<dyn permguard_host::authz::BootstrapStore>,
    /// What the configuration declares public.
    public: Vec<permguard_core::authz::PublicGrantRule>,
}

/// The stores the Host's authorization reads: the recovery principal's commitment, what it
/// holds of the Authority Plane, and the trail its first contact with the Authority Plane's Host
/// identity is recorded in.
struct AuthzStores {
    bootstrap: Arc<dyn permguard_host::authz::BootstrapStore>,
    held: Arc<dyn permguard_host::authz::held::HeldStore>,
    trail: Arc<permguard_host::audit::Engine>,
}

impl Composition {
    /// The authorization and its authenticator: the Authority Plane's tokens, what the
    /// configuration declares public, and the recovery principal's certificate. Built before the
    /// Planes register, since every Plane decides with them.
    /// `in_process` says whether the Authority Plane is one of them.
    pub(super) fn open_authority(
        &self,
        config_file: &Path,
        in_process: bool,
        storage: &OpenedStorage,
        identified: &Identified,
    ) -> Result<Authority> {
        let config = &identified.config;
        let file = self.load(config_file)?;
        let stores = match storage.backend.open() {
            Backend::Volume(volume) => AuthzStores {
                bootstrap: Arc::new(
                    permguard_host::authz::store::files::FileBootstrap::open(volume).with_context(
                        || {
                            format!(
                                "opening the recovery principal's commitment on {}",
                                volume.host().path().display()
                            )
                        },
                    )?,
                ),
                held: Arc::new(
                    permguard_host::authz::held::files::FileHeld::open(volume).with_context(
                        || {
                            format!(
                                "opening the Authority Plane's keys and lists on {}",
                                volume.host().path().display()
                            )
                        },
                    )?,
                ),
                trail: Arc::clone(&identified.trails),
            },
            Backend::Shared(shared) => AuthzStores {
                bootstrap: Arc::clone(&shared.bootstrap),
                held: Arc::clone(&shared.held),
                trail: Arc::clone(&identified.trails),
            },
        };
        let HostAuthz {
            authorization,
            authenticator,
            trust,
            bootstrap,
            public,
        } = self.authorization_for(
            config,
            config_file,
            &file,
            stores,
            &storage.time,
            &identified.mutations,
        )?;
        // The platform record (`req1-iam-community.md` Platform Plane): every space reads the
        // partition's Authority, Audit and Inventory Plane there, never from the configuration.
        // An unfederated Host holds none (Trust: federated or unfederated).
        // Each credential the Host holds is of a kind `infrastructure.sources` names
        // (`req1-iam-community.md` The infrastructure's sources, At the Host; SEC-054): checked now
        // against the record held, and at the first start against the first document read, which
        // stops the Host when it names none of a kind; the trust root is excepted, SEC-050 governs
        // it.
        let held_credentials = permguard_host::platform::held_credentials(
            std::iter::once(&identified.host)
                .chain(identified.placed.iter().map(|placed| &placed.served))
                .map(|served| (&served.space, served.config.as_ref())),
        )
        .map_err(anyhow::Error::msg)?;
        let (stop_infrastructure, refused) = tokio::sync::watch::channel(false);
        let platform = config
            .host_trust()
            .is_federated()
            .then(|| -> Result<_> {
                let held =
                    self.platform_record(config, storage.backend.open(), &identified.trails)?;
                let Some(credentials) = held_credentials else {
                    return Ok(Arc::new(held));
                };
                if let Some(record) = held.current() {
                    permguard_host::platform::check_credentials(&record, &credentials)
                        .map_err(anyhow::Error::msg)?;
                }
                Ok(Arc::new(held.admitting(
                    credentials,
                    Box::new(move || {
                        let _ = stop_infrastructure.send(true);
                    }),
                )))
            })
            .transpose()?;
        // Every record names the Audit Plane the record held names when it is written
        // (`req1-iam-community.md` Audit Plane, Bound): told again at each record the Host
        // follows.
        if let Some(platform) = &platform {
            let engine = Arc::clone(&identified.trails);
            platform.follow(Box::new(move |record| {
                engine.name_audit_plane(record.audit().identifier.to_string());
            }));
        }
        // A peer server is proved only by the infrastructure's sources the record held names
        // (`req1-iam-community.md` The infrastructure's sources, SEC-054).
        if let Some(platform) = &platform {
            let trust = Arc::clone(&trust);
            platform.follow(Box::new(move |record| {
                trust.hold_infrastructure(record.infrastructure());
            }));
        }
        if let Some(platform) = &platform {
            let trust = Arc::clone(&trust);
            platform.follow(Box::new(move |record| {
                let named = record.authority();
                match trust.authority() {
                    // The Authority Plane in this process is the partition's, or it is not this
                    // Host's to trust: a record never names another (Platform Plane, Refresh).
                    Some(held) if in_process && held != named.identifier => {
                        tracing::error!(
                            event.name = "host.platform_authority_mismatch",
                            component = "server",
                            named = %named.identifier,
                            in_process = %held,
                            "the Authority Plane of this process is not the one the platform \
                             record names: tokens are verified for the one in this process"
                        );
                    }
                    _ if in_process => {}
                    _ => trust.announce(&named.issuer, &named.identifier),
                }
            }));
        }
        Ok(Authority {
            refused,
            platform,
            in_process,
            public,
            bootstrap,
            trust,
            authenticator,
            authorization,
        })
    }

    /// The Host's authorization (`2-security/8` Authorization): the access tokens of the
    /// Authority Plane, verified with the key set and lists this Host holds; the recovery
    /// principal's certificate; and `host.authz.public[]`, what anybody may do without a token.
    fn authorization_for(
        &self,
        config: &Config,
        config_file: &Path,
        file: &ConfigFile,
        stores: AuthzStores,
        time: &Arc<permguard_host::time::TimeGuard>,
        mutations: &Arc<dyn permguard_host::operations::mutation::Engine>,
    ) -> Result<HostAuthz> {
        use permguard_host::authz::access_tokens::TokenAuthenticator;
        use permguard_host::authz::{AuthorityTrust, Authorization, PrincipalMapper, PublicGrant};

        let auth = file
            .host_auth_knowing(&self.plane_operations(config))
            .with_context(|| format!("in the configuration file {}", config_file.display()))?;
        let AuthzStores {
            bootstrap,
            held: kept,
            trail,
        } = stores;
        // A commitment a crash left open is committed or failed before anything reads it.
        mutations
            .recover(&permguard_host::operations::grants::Grants(
                bootstrap.as_ref(),
            ))
            .map_err(anyhow::Error::msg)
            .context("recovering the bootstrap commitment a crash left open")?;
        let held = bootstrap
            .bootstrap()
            .context("reading the bootstrap commitment")?;
        let mapper = PrincipalMapper::new(held.as_ref().map(|held| held.fingerprint.as_str()))
            .context("reading the bootstrap commitment")?;
        let public: Vec<PublicGrant> = auth
            .public
            .iter()
            .map(|grant| PublicGrant {
                operations: grant.operations.clone(),
                selector: grant.selector.clone(),
                resource_types: grant.resource_types.clone(),
            })
            .collect();
        if !public.is_empty() {
            // A warning, not a note: what the grants name is answered to anybody, and the
            // assurance block publishes it as `authz.public` (BUG-0318).
            tracing::warn!(
                // The event is named after the relaxation it reports.
                event.name = permguard_core::domains::assurance::RELAX_AUTHZ_PUBLIC,
                component = "server",
                grants = public.len(),
                assurance = config.assurance().profile().as_str(),
                development_mode = config.development_mode(),
                "the configuration declares public grants: what they name needs no credential"
            );
        }
        // `authorityPlane.operations` is checked whatever Planes this process runs: a malformed
        // entry stops the start where it is written, not only where an Authority Plane reads it
        // (BUG-0464).
        permguard_core::planes::settings::authority_operations(config)?;
        // The Authority Plane this Host verifies tokens for: the one the platform record names, or
        // the one in this process, which announces itself; until either, every token is refused.
        let trust = Arc::new(
            AuthorityTrust::kept_in(kept, None, time.now_secs())
                // The Authority Plane's Host identity trusted at first contact, in the Host's
                // trail before it is held (`req1-iam-community.md` Who the server is).
                .recording(Arc::new(permguard_host::authz::authority::TrailRecorder(
                    trail,
                )))
                .regulated(
                    config.assurance().profile()
                        == permguard_core::assurance::AssuranceProfile::Regulated,
                )
                .max_staleness(config.revocation_max_staleness()),
        );
        tracing::info!(
            event.name = "authz.opened",
            component = "server",
            keys = trust.keys().len(),
            bootstrap = held.is_some(),
            "the Host verifies the Authority Plane's tokens"
        );
        let authorization = Arc::new(
            Authorization::public_only(&public)
                .with_bootstrap(held.map(|held| held.principal))
                .with_standing(
                    Arc::clone(&trust)
                        as Arc<dyn permguard_host::authz::access_tokens::TokenStanding>,
                    Arc::clone(time),
                ),
        );
        let authenticator: Arc<dyn permguard_core::authz::Authenticator> =
            Arc::new(TokenAuthenticator {
                trust: Arc::clone(&trust) as Arc<dyn permguard_host::authz::access_tokens::Trust>,
                inner: Arc::new(mapper),
                time: Arc::clone(time),
                // This replica's DPoP nonce and `jti` cache, new at every start.
                dpop: Arc::new(permguard_host::authz::dpop::Replica::new(
                    permguard_host::authz::dpop::Settings::of(config),
                    self.metrics.clone(),
                    time.now_secs(),
                )),
            });
        Ok(HostAuthz {
            authorization,
            authenticator,
            trust,
            bootstrap,
            public: auth.public,
        })
    }

    /// The platform record the Host holds (`req1-iam-community.md` Platform Plane, Held): on a
    /// volume `host/platform.cbor`; on the shared backend a row of the Host's shared state,
    /// written under its lease. Each document it follows, and each it refuses, is in the Host's
    /// trail.
    fn platform_record(
        &self,
        config: &Config,
        backend: Backend<'_>,
        trail: &Arc<permguard_host::audit::Engine>,
    ) -> Result<permguard_host::platform::HeldPlatform> {
        use permguard_host::platform::{HeldPlatform, TrailRecorder, VolumePlatform};
        let named = config
            .platform()
            .context("`platform` names no Platform Plane")?;
        let store: Arc<dyn permguard_host::platform::PlatformStore> = match backend {
            Backend::Volume(volume) => Arc::new(VolumePlatform::new(volume.root())),
            Backend::Shared(shared) => Arc::clone(&shared.platform),
        };
        let held = HeldPlatform::kept_in(named.identifier().clone(), store);
        Ok(held.recording(Arc::new(TrailRecorder(Arc::clone(trail)))))
    }
}
