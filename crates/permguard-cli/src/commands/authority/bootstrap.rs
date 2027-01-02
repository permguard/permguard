// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority bootstrap` (`req1-iam-community.md` Manage identities and permissions):
//! the bootstrap bundle, applied offline to the state of a stopped server's Authority Plane.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use super::{MOST_DOCUMENT, shown};
use crate::args::Globals;
use crate::authority_out::{LABELS, Terminal, field, joined};
use crate::commands::host::{self, rooted_file, volume_of};
use crate::commands::shared;
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

/// `authority bootstrap --file <bundle>` (`req1-iam-community.md` Manage identities and
/// permissions, `bootstrap`; SEC-061), offline, every replica stopped: the bootstrap bundle, in the
/// format `identity-sources apply` and `identities apply` read, applied in one change to the state
/// of the Authority Plane on the volume, or on the `postgresql-s3` backend the stopped server's
/// configuration names; run again with an administrator and its source, the recovery of a lost
/// one. Its namespace is read from the Authority Plane's own credential, never from the bundle,
/// and the Authority Plane checks everything the bundle gives.
pub(super) fn run(
    globals: &Globals,
    server_config: Option<&Path>,
    file: &Path,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_authority_plane::bootstrap::{self, Bundle, Stores};
    use permguard_authority_plane::identities::local::LocalDirectory;
    use permguard_authority_plane::identity_sources::local::LocalSources;

    let path = rooted_file(globals, file);
    let bytes = crate::confirm::read_named(&path, "--file", "bootstrap bundle", MOST_DOCUMENT)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
    let bundle: Bundle = serde_norway::from_str(text)
        .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
    let shared = server_config.is_some()
        && (globals.volume.is_none() || shared::keeps_no_volume(server_config)?);
    let config = shared
        .then(|| shared::shared_config(server_config, host::ON_A_VOLUME))
        .transpose()?;
    let bootstrapped = if let Some(config) = &config {
        let configured =
            permguard_authority_plane::plane::own_identifier(config).map_err(Failure::usage)?;
        shared::serves(
            config,
            permguard_authority_plane::PLANE,
            "the Authority Plane",
        )?;
        let backend = shared::open(config)?;
        trace.say(format!("backend: {}", backend.backend));
        let stores = backend
            .handles
            .iter()
            .find_map(|handle| {
                std::sync::Arc::clone(handle)
                    .downcast::<permguard_authority_plane::plane::AuthorityStores>()
                    .ok()
            })
            .ok_or_else(|| Failure::internal("the shared backend keeps no Authority Plane"))?;
        // The Authority Plane's space, as the Host's shared state registers it at its first start.
        let space = (backend.spaces)()
            .load()
            .map_err(Failure::unavailable)?
            .and_then(|spaces| {
                spaces
                    .iter()
                    .find(|space| space.identifier() == &configured)
                    .cloned()
            })
            .ok_or_else(|| {
                Failure::usage(format!(
                    "the `{}` backend holds no Authority Plane: start the server with the \
                     Authority Plane once",
                    backend.backend
                ))
            })?;
        // Every store of the space, by its plane id, and its row of the issuing revision.
        let issuing = permguard_authority_plane::issuing::Issuing::Database(
            stores.database.clone(),
            space.plane_id(),
        );
        let stores = (stores.space)(space.plane_id()).map_err(Failure::unavailable)?;
        let engine = backend
            .offline_engine(
                permguard_host::membership::registry(),
                permguard_core::build::VERSION,
            )
            .map_err(Failure::unavailable)?;
        // The space's `security_seq`: its row of the Host's shared state, raised in the operation.
        let security = permguard_authority_plane::security::Counter(
            permguard_host::spaces::SecurityCounter::new(
                std::sync::Arc::clone(&engine),
                space.plane_id(),
            ),
        );
        let mutations = permguard_host::composition::MutationHandle::over(
            engine,
            permguard_authority_plane::identities::DOMAIN,
        );
        bootstrap::run(
            Stores {
                tokens: stores.tokens,
                identities: std::sync::Arc::new(LocalDirectory::new(stores.identities)),
                identity_sources: std::sync::Arc::new(LocalSources::new(stores.identity_sources)),
                moves: stores.moves,
                security,
                plans: stores.plans,
                revocations: stores.revocations,
                issuing,
            },
            mutations,
            configured,
            bundle,
            permguard_authority_plane::plane::platform_anchor(config).map_err(Failure::usage)?,
        )
    } else {
        use permguard_host_core::storage::Dir;

        let volume = volume_of(globals)?;
        // What the trust root's source `anchor` must hold: none without a configuration, which
        // then writes no `anchor`.
        let platform_anchor = match server_config {
            Some(_) => permguard_authority_plane::plane::platform_anchor(&shared::config_of(
                server_config,
            )?)
            .map_err(Failure::usage)?,
            None => None,
        };
        // The Authority Plane's namespace is read from its own credential, never from the
        // identifier given: its configuration's, or the one provisioning left on the volume.
        let own = match server_config {
            Some(_) => {
                permguard_authority_plane::plane::own_identifier(&shared::config_of(server_config)?)
            }
            None => permguard_host::credential::identifier_of(
                &volume.join(permguard_host::credential::AUTHORITY_PLANE.development.0),
            ),
        }
        .map_err(|error| {
            Failure::usage(format!(
                "the Authority Plane's identifier is read from its credential, and it does not \
                 read: {error}; name its configuration with --server-config <file>"
            ))
        })?;
        let held = host::claim(&volume, trace)?;
        let (space, plane_dir) = authority_space(&held, &volume)?;
        let dir = Dir::open(&plane_dir)
            .map_err(|error| Failure::unavailable(format!("{}: {error}", plane_dir.display())))?;
        let options =
            held.journal_options(permguard_host_core::storage::journal::Options::default());
        let stores = permguard_authority_plane::plane::open_on_volume(&dir, options)
            .map_err(|error| Failure::unavailable(format!("the Authority Plane: {error}")))?;
        // The records it writes are the Host's, stamped with its `host_id`, so the Audit Plane
        // takes them in the trails the Host ships.
        let host = host::open_identity(&held, server_config)?;
        let engine = std::sync::Arc::new(
            permguard_host::operations::mutation::Mutations::open_offline_as(
                &held,
                permguard_host::membership::registry(),
                permguard_core::build::VERSION,
                Some(&host),
            )
            .map_err(Failure::unavailable)?,
        );
        // The space's `security_seq`: the Host's row, raised by the engine in the operation.
        let security = permguard_authority_plane::security::Counter(
            permguard_host::spaces::SecurityCounter::new(
                std::sync::Arc::clone(&engine) as _,
                space.plane_id(),
            ),
        );
        let mutations = permguard_host::composition::MutationHandle::new(
            engine,
            permguard_authority_plane::identities::DOMAIN,
        );
        let result = bootstrap::run(
            Stores {
                tokens: stores.tokens,
                identities: std::sync::Arc::new(LocalDirectory::new(stores.identities)),
                identity_sources: std::sync::Arc::new(LocalSources::new(stores.identity_sources)),
                moves: stores.moves,
                security,
                plans: stores.plans,
                revocations: stores.revocations,
                issuing: permguard_authority_plane::issuing::Issuing::volume(),
            },
            mutations,
            own,
            bundle,
            platform_anchor,
        );
        drop(held);
        result
    }
    .map_err(|refusal| Failure::usage(refused_text(&refusal)))?;
    shown(
        &shared::answered(&bootstrapped, config.as_ref()),
        BootstrappedView(bootstrapped.clone()),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// The Authority Plane's space on a claimed volume and its state there, `spaces/<plane_id>/data/`,
/// as the Host's registry names it.
fn authority_space(
    held: &permguard_host_core::storage::volume::Volume,
    volume: &Path,
) -> Result<(permguard_host::spaces::Space, std::path::PathBuf), Failure> {
    permguard_host::spaces::space_at(
        held.root(),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .map_err(|error| Failure::unavailable(format!("{}: {error}", volume.display())))?
    .map(|space| {
        let state = held
            .root()
            .join(space.directory())
            .join(permguard_host::spaces::DATA);
        (space, state)
    })
    .filter(|(_, state)| state.is_dir())
    .ok_or_else(|| {
        Failure::usage(format!(
            "{} holds no Authority Plane: start the server with the Authority Plane once",
            volume.display()
        ))
    })
    .and_then(|found| {
        // A store of another layout is never read, offline as at a start (SEC-055).
        let manifest = permguard_host_core::storage::layout::Layout::open(
            held,
            permguard_authority_plane::layout::SUBSYSTEM,
        )
        .and_then(|layout| layout.manifest())
        .map_err(|error| Failure::unavailable(format!("{}: {error}", volume.display())))?;
        permguard_authority_plane::layout::judge(manifest.map(|manifest| manifest.version), true)
            .map_err(|refused| Failure::usage(refused.to_string()))?;
        Ok(found)
    })
}

/// What a refusal of the Authority Plane says, with its code.
fn refused_text(refusal: &permguard_core::Refusal) -> String {
    refusal.error().map_or_else(
        || refusal.to_string(),
        |error| {
            format!(
                "{}: {}",
                error.code(),
                error.disclosed_message(permguard_core::Disclosure::Full)
            )
        },
    )
}

/// `bootstrap`: the sources and identities the bundle applied, and the revision it left.
struct BootstrappedView(permguard_authority_plane::authority::Bootstrapped);

impl Terminal for BootstrappedView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let bootstrapped = &self.0;
        field(out, LABELS, "sources", &joined(&bootstrapped.sources))?;
        field(out, LABELS, "identities", &joined(&bootstrapped.identities))?;
        field(out, LABELS, "revision", &bootstrapped.revision.to_string())
    }
}
