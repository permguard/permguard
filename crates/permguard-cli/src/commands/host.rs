// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard host …`: a Server Host, through its Operations API, and offline its volume.
//!
//! Offline, the server stopped (the process lock refuses a volume another process holds),
//! `grants bootstrap` writes the Host's one recovery principal's commitment, once: an operation of
//! the Host's security-mutation transaction (WP-3.6), recorded in the volume's audit trail; a
//! mutation a crash left open is resolved before anything else.

use permguard_host_core::manifest::Role;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};

use permguard_core::identifier::Uuid;
#[cfg(feature = "volume-restore")]
use permguard_core::identifier::{LedgerId, ZoneId};
use serde::Serialize;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Principal;
use permguard_host::authz::store::files::FileBootstrap;
use permguard_host::authz::{AuthzError, BootstrapStore};
use permguard_host::keys::custody::Custodian;
use permguard_host::operations::grants;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{MutationError, Mutations};
use permguard_host_core::rings::HOST_IDENTITY;
use permguard_host_core::storage::volume::Volume;

use crate::args::{
    Globals, GrantsAction, HoldsAction, HostAction, IdentityAction, MemberChangeArgs,
    MemberControlAction, MemberRevokeAction, MembersAction, ResetAction,
};
use crate::failure::{EXIT_READY, Failure};
use crate::new_file::NewFile;
use crate::output::Report;
use crate::session::render;
use crate::trace::Trace;

/// The `--volume` target an offline command works on (TC-1): stated, never guessed.
pub(crate) fn volume_of(globals: &Globals) -> Result<std::path::PathBuf, Failure> {
    globals.volume.clone().ok_or_else(|| {
        Failure::usage(
            "an offline host command works on a volume: name it with --volume <dir>, the \
             server stopped",
        )
    })
}

/// What a call through the Operations API is about (`req1-iam-community.md` APIs, CL CLI): the
/// Host, `--host`, for what is the Host's own, or a space, `--space`, for its memberships, grants,
/// streams, trails, imports and key sets, some of which the Host answers for too; its token is
/// asked for that destination.
#[derive(Debug, Clone, Default)]
pub struct About {
    pub host: Option<permguard_core::identifier::PermguardId>,
    pub space: Option<permguard_core::identifier::PermguardId>,
}

/// Which of `--host` and `--space` a command takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Takes {
    /// The Host's own: `--host`.
    Host,
    /// A space's: `--space`.
    Space,
    /// A key set, or a membership as either of its sides holds it, the Host's or a space's: either.
    Either,
    /// The Host's own, of one of its spaces: `--host`, what the token is for, and `--space`, which
    /// of them, sent with the request.
    HostNamingSpace,
    /// An offline command, or one through no Operations API: neither.
    Neither,
}

impl About {
    /// `--host`, a `host` identifier, and `--space`, a Plane's, read; one at most.
    pub fn parse(host: Option<&str>, space: Option<&str>) -> Result<Self, Failure> {
        let about = Self::read(host, space)?;
        about.one()?;
        Ok(about)
    }

    /// Refuses `--host` and `--space` named together.
    fn one(&self) -> Result<(), Failure> {
        if self.host.is_some() && self.space.is_some() {
            return Err(Failure::usage(
                "a call is about the Host or one of its spaces: name --host or --space, not both",
            ));
        }
        Ok(())
    }

    /// `--host`, a `host` identifier, and `--space`, a Plane's, read: [`Self::only`] says whether
    /// the command takes both.
    fn read(host: Option<&str>, space: Option<&str>) -> Result<Self, Failure> {
        use permguard_core::identifier::{Kind, PermguardId};
        let host = host
            .map(|named| {
                PermguardId::parse(named)
                    .ok()
                    .filter(|identifier| identifier.kind() == Kind::Host)
                    .ok_or_else(|| {
                        Failure::usage(format!(
                            "--host `{named}` is not a Host's identifier: \
                             permguard://<org>/<partition>/<region>/platform/host/<host_id>"
                        ))
                    })
            })
            .transpose()?;
        let space = space
            .map(|named| {
                PermguardId::parse(named)
                    .map_err(|error| Failure::usage(format!("--space `{named}`: {error}")))
                    .and_then(|identifier| {
                        if identifier.kind() == Kind::Host {
                            Err(Failure::usage(format!(
                                "--space `{named}` names a Host: a space is a Plane's, and the \
                                 Host's own is --host"
                            )))
                        } else {
                            Ok(identifier)
                        }
                    })
            })
            .transpose()?;
        Ok(Self { host, space })
    }

    /// Refuses what `command`, which takes `takes`, does not take.
    pub(crate) fn only(&self, command: &str, takes: Takes) -> Result<(), Failure> {
        let refused = |flag: &str, why: &str| {
            Err(Failure::usage(format!(
                "`{command}` takes no {flag}: {why}"
            )))
        };
        if takes != Takes::HostNamingSpace {
            self.one()?;
        }
        match takes {
            Takes::Host if self.space.is_some() => {
                refused("--space", "it is about the Host's own, named by --host")
            }
            Takes::Space if self.host.is_some() => {
                refused("--host", "it is about a space, named by --space")
            }
            Takes::Neither if self.host.is_some() => {
                refused("--host", "it reaches no Operations API, and asks no token")
            }
            Takes::Neither if self.space.is_some() => {
                refused("--space", "it reaches no Operations API, and asks no token")
            }
            _ => Ok(()),
        }
    }

    /// The destination a call's token is asked for, when one is named.
    pub(super) fn resource(&self) -> Option<&permguard_core::identifier::PermguardId> {
        self.space.as_ref().or(self.host.as_ref())
    }
}

/// Which of `--host` and `--space` a `host` command takes.
fn takes(action: &HostAction) -> (&'static str, Takes) {
    use crate::args::AuditAction;
    match action {
        HostAction::Grants { .. } => ("host grants", Takes::Neither),
        HostAction::Holds { .. } => ("host holds", Takes::Neither),
        HostAction::Identity {
            action: IdentityAction::Provision { .. } | IdentityAction::Reset { .. },
        } => ("host identity", Takes::Neither),
        HostAction::Identity { .. } => ("host identity", Takes::Host),
        HostAction::Members { action } => members_take(action),
        // Every stream the Host keeps, its own listing: `GET /host/v1/streams` is the Host's.
        HostAction::Streams {
            action: crate::args::StreamsAction::List,
        } => ("host streams list", Takes::Host),
        HostAction::Streams { .. } => ("host streams", Takes::Space),
        // Every ring the Host composes, its own listing: `GET /host/v1/keys` is the Host's.
        HostAction::Keys {
            action: crate::args::KeysAction::List,
        } => ("host keys list", Takes::Host),
        HostAction::Keys { .. } => ("host keys", Takes::Either),
        HostAction::Audit {
            action: AuditAction::Copy { .. },
        } => ("host audit copy", Takes::Neither),
        HostAction::Audit { .. } => ("host audit", Takes::Space),
        HostAction::Config { .. } => ("host config", Takes::Host),
        HostAction::Status => ("host status", Takes::Host),
        HostAction::Plans { .. } => ("host plans", Takes::Host),
        HostAction::Backup { .. } => ("host backup", Takes::Host),
        HostAction::Imports { .. } => ("host imports", Takes::Either),
        HostAction::Authority { .. } => ("host authority", Takes::Host),
        HostAction::Credential { .. } => ("host credential", Takes::Host),
        HostAction::Spaces { .. } => ("host spaces", Takes::Neither),
    }
}

/// Which of `--host` and `--space` a `host members` command takes. A membership is held by its
/// coordinator's space and by its member's Host: what the member's side answers takes either, what
/// only the coordinator does, its grants among it, takes the space.
fn members_take(action: &MembersAction) -> (&'static str, Takes) {
    match action {
        MembersAction::List { .. } => ("host members list", Takes::Either),
        MembersAction::Pending => ("host members pending", Takes::Either),
        MembersAction::Get { .. } => ("host members get", Takes::Either),
        MembersAction::Sync { .. } => ("host members sync", Takes::Either),
        MembersAction::Verify { .. } => ("host members verify", Takes::Either),
        MembersAction::Sessions { .. } => ("host members sessions", Takes::Either),
        MembersAction::Revoke { .. } => ("host members revoke", Takes::Either),
        MembersAction::Grants { .. } => ("host members grants", Takes::Space),
        MembersAction::Approve { .. } => ("host members approve", Takes::Space),
        MembersAction::Reject(_) => ("host members reject", Takes::Space),
        MembersAction::Record { .. } => ("host members record", Takes::Space),
        MembersAction::Suspend(_) => ("host members suspend", Takes::Space),
        MembersAction::Resume(_) => ("host members resume", Takes::Space),
        MembersAction::Fence(_) => ("host members fence", Takes::Space),
        // A member's coordinator is its Host's to leave: `membership.admin` on the Host, whose
        // token names no space.
        MembersAction::Control {
            action: MemberControlAction::Replace { .. },
        } => ("host members control replace", Takes::HostNamingSpace),
        MembersAction::Control {
            action: MemberControlAction::Release { .. },
        } => ("host members control release", Takes::Host),
    }
}

/// Runs one `host …` command: `named` is `--host` and `--space` as given.
pub fn host_command(
    globals: &Globals,
    server_config: Option<&Path>,
    named: (Option<&str>, Option<&str>),
    action: HostAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    // `host spaces remove` names its space by plane id, offline, through no Operations API.
    if let HostAction::Spaces {
        action: crate::args::HostSpacesAction::Remove { confirm },
    } = action
    {
        About::parse(named.0, None)?.only("host spaces remove", Takes::Neither)?;
        return spaces_remove(globals, server_config, named.1, confirm, trace);
    }
    let about = &About::read(named.0, named.1)?;
    let (command, taken) = takes(&action);
    about.only(command, taken)?;
    match action {
        HostAction::Grants {
            action: crate::args::HostGrantsAction::Bootstrap { fingerprint },
        } => grants_bootstrap(globals, server_config, &fingerprint, trace),
        HostAction::Holds { action } => holds(globals, server_config, action, trace),
        HostAction::Identity { action } => identity(globals, server_config, about, action, trace),
        HostAction::Members { action } => members(globals, about, action, trace),
        HostAction::Streams { action } => streams(globals, about, action, trace),
        HostAction::Keys { action } => super::host_ops::keys(globals, about, action, trace),
        HostAction::Audit {
            action: crate::args::AuditAction::Copy { out },
        } => super::shared::audit_copy(globals, server_config, &out, trace),
        HostAction::Audit { action } => super::host_ops::audit(globals, about, action, trace),
        HostAction::Config { action } => super::host_ops::config(globals, about, action, trace),
        HostAction::Status => super::host_ops::status(globals, about, trace),
        HostAction::Plans { action } => super::host_ops::plans(globals, about, action, trace),
        HostAction::Backup { action } => super::host_ops::backup(globals, about, action, trace),
        HostAction::Imports { action } => super::host_ops::imports(globals, about, action, trace),
        HostAction::Authority { action } => {
            super::host_ops::authority(globals, about, action, trace)
        }
        HostAction::Credential {
            action: crate::args::HostCredentialAction::Show,
        } => super::host_ops::credentials(globals, about, trace),
        HostAction::Spaces { .. } => Err(Failure::internal("`host spaces` is dispatched above")),
    }
}

/// `permguard host spaces remove --space <plane_id>` (`req1-iam-community.md` Configuration and
/// runtime state): offline, every instance of the Host stopped, on the volume `--volume` names
/// under its `LOCK`, or on the `postgresql-s3` backend `--server-config` names under the Host's
/// lease; confirmed by the space's identifier, then removed from the registry with its files or
/// rows, a security mutation recorded in the Host's trail.
fn spaces_remove(
    globals: &Globals,
    server_config: Option<&Path>,
    space: Option<&str>,
    confirm: Option<String>,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_host::spaces::{SpaceStore as _, VolumeSpaces, VolumeState};
    use permguard_host_core::ids::PlaneId;

    let named = space.ok_or_else(|| {
        Failure::usage("`host spaces remove` removes the space --space names, by its plane id")
    })?;
    let plane_id = PlaneId::parse(named)
        .filter(|plane_id| *plane_id != PlaneId::HOST)
        .ok_or_else(|| {
            Failure::usage(format!(
                "--space `{named}` is not a space's plane id, as `permguard host credential show` \
                 lists them"
            ))
        })?;
    let refused = |error: MutationError<String>| match error {
        MutationError::Refused(why) => Failure::usage(why),
        other => Failure::unavailable(other.to_string()),
    };
    let shared = server_config.is_some()
        && (globals.volume.is_none() || super::shared::keeps_no_volume(server_config)?);
    let removed = if shared {
        super::shared::remove_space(server_config, plane_id, confirm.as_deref(), trace)?
    } else {
        let volume = volume_of(globals)?;
        let held = claim(&volume, trace)?;
        let store = VolumeSpaces::new(&held);
        let planes = super::offline_ops::plane_rules();
        known_layouts(&held, &planes)?;
        let state = VolumeState {
            root: held.root(),
            planes: &planes,
        };
        let registry = store
            .load()
            .map_err(Failure::unavailable)?
            .unwrap_or_default();
        let named = registry.get(plane_id);
        if let Some(space) = named {
            confirmed_space(space, confirm.as_deref())?;
        }
        let mutations = offline_engine(&held, server_config, trace)?;
        // A removal a crash stopped comes first, this space's or another's: the engine takes no
        // mutation while one is open, and no start may be there to resolve it.
        let finished = permguard_host::spaces::recover(&mutations, &store, &state, Some(plane_id))
            .map_err(Failure::unavailable)?;
        let identifier = named.map(|space| space.identifier().to_string());
        let removed = match named {
            // Confirmed when it was asked first, or above, and finished just now.
            _ if finished.contains(&plane_id) => identifier,
            Some(_) => {
                permguard_host::spaces::remove(&mutations, &store, plane_id, INITIATOR, &state)
                    .map_err(refused)?;
                identifier
            }
            None => {
                return Err(Failure::usage(format!(
                    "the Host's registry holds no space {plane_id}"
                )));
            }
        };
        super::shared::answered(
            SpaceRemoved {
                plane_id: plane_id.to_string(),
                identifier: removed,
                objects: None,
            },
            None,
        )
    };
    render(&removed, globals.output, trace)?;
    Ok(ExitCode::from(EXIT_READY))
}

/// Refuses a volume with a layout this build does not know, as the start does: whose it is, and so
/// whether it goes with the space removed, is for the build that laid it out to say.
fn known_layouts(
    held: &Volume,
    planes: &permguard_host::spaces::rules::PlaneRules,
) -> Result<(), Failure> {
    let manifests = permguard_host_core::storage::layout::manifests(held)
        .map_err(|error| Failure::unavailable(format!("reading the layouts: {error}")))?;
    let unknown = manifests.iter().find(|manifest| {
        !permguard_host::keys::home::layouts()
            .iter()
            .map(|(subsystem, _)| *subsystem)
            .chain(planes.layouts())
            .any(|known| known == manifest.subsystem)
    });
    match unknown {
        Some(manifest) => Err(Failure::usage(format!(
            "the volume lays out {}, which this build does not know: remove the space with the \
             build that serves the volume",
            manifest.subsystem
        ))),
        None => Ok(()),
    }
}

/// What `host spaces remove` prints: the space removed.
#[derive(Debug, Serialize)]
pub(crate) struct SpaceRemoved {
    pub(super) plane_id: String,
    /// Not there when the registry named the space no more, and this run removed what was left of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) identifier: Option<String>,
    /// How many objects of the space this run removed from the bucket; not there on a volume.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) objects: Option<usize>,
}

impl Report for SpaceRemoved {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "space removed")?;
        writeln!(out, "  plane id:   {}", self.plane_id)?;
        match &self.identifier {
            Some(identifier) => writeln!(out, "  identifier: {identifier}")?,
            None => writeln!(
                out,
                "  an earlier removal of it, stopped half way, is finished"
            )?,
        }
        match self.objects {
            Some(objects) => writeln!(out, "  objects:    {objects} removed from the bucket"),
            None => Ok(()),
        }
    }
}

/// The confirmation of a space's removal: its identifier, `--confirm`'s or typed at the terminal,
/// never asked without one.
pub(super) fn confirmed_space(
    space: &permguard_host::spaces::Space,
    confirm: Option<&str>,
) -> Result<(), Failure> {
    use std::io::{BufRead as _, IsTerminal as _, Write as _};
    let identifier = space.identifier().to_string();
    let given = match confirm {
        Some(given) => given.to_owned(),
        None if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() => {
            let mut asked = std::io::stderr();
            let _ = write!(
                asked,
                "The space {} runs {identifier}: removing it deletes everything it holds, and \
                 nothing brings it back. Type its identifier to remove it: ",
                space.plane_id()
            );
            let _ = asked.flush();
            let mut answer = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut answer)
                .map_err(|error| Failure::usage(format!("reading the answer: {error}")))?;
            answer.trim().to_owned()
        }
        None => {
            return Err(Failure::usage(format!(
                "removing the space {} is confirmed by its identifier: with no terminal, give it \
                 with --confirm {identifier}",
                space.plane_id()
            )));
        }
    };
    if given != identifier {
        return Err(Failure::usage(format!(
            "the space {} runs {identifier}, not `{given}`: nothing was removed",
            space.plane_id()
        )));
    }
    Ok(())
}

/// What an offline command on the backend `--server-config` names says of a configuration that
/// keeps its state on a volume.
pub(super) const ON_A_VOLUME: &str = "name it with --volume <dir>";

/// `permguard host grants bootstrap`: the recovery principal, offline, on the volume.
fn grants_bootstrap(
    globals: &Globals,
    server_config: Option<&Path>,
    fingerprint: &str,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let now = permguard_core::time::unix_now();
    // On the `postgresql-s3` backend the server's configuration names: the commitment its
    // database keeps (iteration 03, WP-28.1), a --volume or not, since that server reads no
    // volume's (BUG-0347).
    let shared = server_config.is_some()
        && (globals.volume.is_none() || super::shared::keeps_no_volume(server_config)?);
    let config = shared
        .then(|| super::shared::shared_config(server_config, ON_A_VOLUME))
        .transpose()?;
    let (commitment, written) = match &config {
        Some(config) => {
            let shared = super::shared::open(config)?;
            trace.say(format!("backend: {}", shared.backend));
            let mutations = shared
                .offline_engine(
                    permguard_host::membership::registry(),
                    permguard_core::build::VERSION,
                )
                .map_err(Failure::unavailable)?;
            grants::bootstrap(
                mutations.as_ref(),
                shared.bootstrap.as_ref(),
                fingerprint,
                now,
            )
            .map_err(refused)?
        }
        None => {
            let volume = volume_of(globals)?;
            let (store, mutations) = open_mutable(&volume, server_config, trace)?;
            grants::bootstrap(&mutations, store.as_ref(), fingerprint, now).map_err(refused)?
        }
    };
    render(
        &super::shared::answered(
            BootstrapReport {
                principal: commitment.principal.to_string(),
                fingerprint: commitment.fingerprint,
                created_at: permguard_core::time::to_rfc3339(
                    i64::try_from(commitment.created_at).unwrap_or(i64::MAX),
                ),
                already_there: !written,
            },
            config.as_ref(),
        ),
        globals.output,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// The initiator the CLI's operations name in the mutation journal and the audit trail.
pub(super) const INITIATOR: &str = permguard_host::operations::plan::OFFLINE_PLANNER;

/// Opens the bootstrap commitment and the mutation journal of `volume`, resolving any mutation a
/// crash left open: what a command that mutates needs.
fn open_mutable(
    volume: &Path,
    server_config: Option<&Path>,
    trace: &Trace,
) -> Result<(std::sync::Arc<dyn BootstrapStore>, Mutations), Failure> {
    let held = claim(volume, trace)?;
    let store: std::sync::Arc<dyn BootstrapStore> =
        std::sync::Arc::new(FileBootstrap::open(&held).map_err(failure)?);
    let mutations = offline_engine(&held, server_config, trace)?;
    let recovered = mutations
        .recover(&grants::Grants(store.as_ref()))
        .map_err(|error| Failure::unavailable(format!("recovering mutations: {error}")))?;
    if !recovered.reconciled.is_empty() || !recovered.failed.is_empty() {
        trace.say(format!(
            "mutations left open by a crash: {} committed, {} failed",
            recovered.reconciled.len(),
            recovered.failed.len()
        ));
    }
    // The lock lives as long as the volume; it is held until the process exits.
    std::mem::forget(held);
    Ok((store, mutations))
}

/// Claims `volume`, an existing one only, without opening any store: what `host holds` reads and
/// writes beside the grants (after the review). A volume restored for forensics is refused: the
/// offline commands that write never work on it (WP-7.9).
pub(super) fn claim(volume: &std::path::Path, trace: &Trace) -> Result<Volume, Failure> {
    let held = hold(volume, trace)?;
    if let Some(reason) = permguard_host::restore::serving_refused(&held)
        .map_err(|error| Failure::unavailable(format!("reading the restore marker: {error}")))?
    {
        return Err(Failure::usage(format!(
            "{reason}; nothing is written to it"
        )));
    }
    Ok(held)
}

/// [`claim`] without the forensic refusal: what `restore`, which judges the marker itself, holds.
pub(super) fn hold(volume: &std::path::Path, trace: &Trace) -> Result<Volume, Failure> {
    trace.say(format!("volume: {}", volume.display()));
    // An existing volume only: a mistyped path must not become a fresh volume holding grants the
    // server never sees. The volume's own layout marker is what says it is one.
    if !volume.join("host").join("FORMAT").is_file() {
        return Err(Failure::usage(format!(
            "{} is not a Server Host volume: no host/FORMAT; start the server once, or check the path",
            volume.display()
        )));
    }
    // Offline: the claim takes the process lock, so a volume a running server holds is refused
    // here with the lock's own message rather than written under it. The development profile is
    // the one that serves an unclaimed volume; the profile the server runs under is its own.
    Volume::claim(volume, AssuranceProfile::Development)
        .map_err(|error| Failure::unavailable(format!("claiming the volume: {error}")))
}

/// `permguard host holds …` (WP-7.3c): offline, on the volume of a stopped server, through the
/// Host's mutation transaction, the holds a crash left open resolved first.
fn holds(
    globals: &Globals,
    server_config: Option<&Path>,
    action: HoldsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_host::holds::files::FileHolds;
    use permguard_host::holds::{self, Deadline, NewHold};

    super::shared::on_volume(server_config, "`host holds` on a volume")?;
    let volume = volume_of(globals)?;
    let now = permguard_core::time::unix_now();
    // What a change of the holds writes through: the volume claimed with the forensic refusal, the
    // holds opened, created when absent.
    let writable = || -> Result<(Volume, FileHolds), Failure> {
        let held = claim(&volume, trace)?;
        let store = FileHolds::open(&held)
            .map_err(|error| Failure::unavailable(format!("opening the holds: {error}")))?;
        Ok((held, store))
    };
    match action {
        // A list is a read: it holds the volume without the forensic refusal and opens the holds
        // creating nothing, so a volume restored for forensics is read and left as it was
        // (BUG-0188). The holds are read against the security trail that recorded them, even
        // where the volume has no holds left (BUG-0365).
        HoldsAction::List => {
            let held = hold(&volume, trace)?;
            let (store, fold) = holds_to_read(&held)?;
            let listed = holds::trail::list(store.as_ref().map(|store| store as _), &fold)
                .map_err(hold_refused)?;
            std::mem::forget(held);
            render(
                &HoldListReport {
                    holds: listed.iter().map(|hold| HoldView::of(hold, now)).collect(),
                },
                globals.output,
                trace,
            )?;
        }
        HoldsAction::Verify => {
            let held = hold(&volume, trace)?;
            let (store, fold) = holds_to_read(&held)?;
            let findings = holds::trail::verify(store.as_ref().map(|store| store as _), &fold)
                .map_err(hold_refused)?;
            std::mem::forget(held);
            let passed = findings.is_empty();
            render(&HoldVerifyReport { findings }, globals.output, trace)?;
            if !passed {
                return Err(Failure::not_passed(
                    "the holds do not agree with their index or the security trail: see the \
                     report above",
                    permguard_core::codes::client::HOLDS_UNVERIFIED,
                ));
            }
        }
        HoldsAction::Add {
            resource,
            owner,
            reason,
            expires_at,
            review_at,
        } => {
            // The zone, and the ledger of that zone, a hold names exist in the catalog, before
            // anything is written: a hold on ids that name nothing keeps nothing (BUG-0171).
            held_in_catalog(&volume, &resource)?;
            let (held, store) = writable()?;
            let mutations = offline_holds(&held, &store, server_config, trace)?;
            std::mem::forget(held);
            let at = |text: String| {
                permguard_core::time::from_rfc3339(&text)
                    .and_then(|seconds| u64::try_from(seconds).ok())
                    .ok_or_else(|| Failure::usage(format!("`{text}` is not an RFC 3339 instant")))
            };
            let deadline = match (expires_at, review_at) {
                (Some(text), None) => Deadline::Expires(at(text)?),
                (None, Some(text)) => Deadline::Review(at(text)?),
                _ => {
                    return Err(Failure::usage(
                        "a hold names exactly one of --expires-at and --review-at",
                    ));
                }
            };
            let added = holds::add(
                &mutations,
                &store,
                Initiator::System("cli".to_owned()),
                NewHold {
                    resource,
                    owner,
                    reason,
                    deadline,
                },
                now,
            )
            .map_err(hold_mutation_refused)?;
            render(
                &HoldReport {
                    action: "added",
                    hold: HoldView::of(&added, now),
                },
                globals.output,
                trace,
            )?;
        }
        HoldsAction::Release { id } => {
            let (held, store) = writable()?;
            let mutations = offline_holds(&held, &store, server_config, trace)?;
            std::mem::forget(held);
            let released =
                holds::release(&mutations, &store, Initiator::System("cli".to_owned()), &id)
                    .map_err(hold_mutation_refused)?;
            render(
                &HoldReport {
                    action: "released",
                    hold: HoldView::of(&released, now),
                },
                globals.output,
                trace,
            )?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// The holds of `held` and what its security trail recorded of them, both read creating nothing
/// (BUG-0188, BUG-0365).
fn holds_to_read(
    held: &Volume,
) -> Result<
    (
        Option<permguard_host::holds::files::FileHolds>,
        permguard_host::holds::trail::Fold,
    ),
    Failure,
> {
    use permguard_host::holds::files::VolumeTrail;
    use permguard_host::holds::trail::Fold;

    let store = permguard_host::holds::files::FileHolds::open_to_read(held)
        .map_err(|error| Failure::unavailable(format!("opening the holds: {error}")))?;
    let trail = VolumeTrail::open(held)
        .map_err(|error| Failure::unavailable(format!("opening the security trail: {error}")))?;
    let mut fold = Fold::default();
    fold.read(&trail).map_err(hold_refused)?;
    Ok((store, fold))
}

/// Refuses a hold whose zone, or whose ledger in that zone, the volume's catalog does not hold.
/// A resource that is not a zone or a ledger by ids is left to the hold's own validation, which
/// says what one is.
#[cfg(feature = "volume-restore")]
fn held_in_catalog(volume: &Path, resource: &str) -> Result<(), Failure> {
    use permguard_control_plane::catalog::CatalogError;
    use permguard_core::authz::Resource;
    use permguard_core::catalog::Selector;

    let (tenant, zone_id, ledger_id) = match Resource::parse(resource) {
        Ok(Resource::Zone {
            tenant, zone_id, ..
        }) => (tenant, zone_id, None),
        Ok(Resource::Ledger {
            tenant,
            zone_id,
            ledger_id,
            ..
        }) => (tenant, zone_id, Some(ledger_id)),
        _ => return Ok(()),
    };
    let unavailable =
        |error: CatalogError| Failure::unavailable(format!("reading the catalog: {error}"));
    let Some(catalog) = permguard_control_plane::open::catalog_on(volume)
        .map_err(|error| Failure::unavailable(error.to_string()))?
    else {
        return Err(Failure::usage(format!(
            "this volume's Host runs no Control Plane: no zone `{zone_id}` is held here"
        )));
    };
    // What is not an id is the id of no zone, and of no ledger.
    let no_zone = || {
        Failure::usage(format!(
            "no zone of the tenant `{tenant}` in this volume's catalog has the id `{zone_id}`: \
             a hold names a zone and a ledger by the ids `zones list` and `ledgers list` print"
        ))
    };
    let zone = ZoneId::parse(&zone_id).ok_or_else(no_zone)?;
    match catalog.get_zone(tenant, &Selector::Id(zone)) {
        Ok(_) => {}
        Err(CatalogError::NotFound { .. }) => return Err(no_zone()),
        Err(error) => return Err(unavailable(error)),
    }
    let Some(ledger_id) = ledger_id else {
        return Ok(());
    };
    let no_ledger = || {
        Failure::usage(format!(
            "the zone `{zone_id}` has no ledger with the id `{ledger_id}`: a hold names a ledger \
             under the zone it belongs to"
        ))
    };
    let ledger = LedgerId::parse(&ledger_id).ok_or_else(no_ledger)?;
    match catalog.get_ledger(tenant, &Selector::Id(zone), &Selector::Id(ledger)) {
        Ok(_) => Ok(()),
        Err(CatalogError::NotFound { .. }) => Err(no_ledger()),
        Err(error) => Err(unavailable(error)),
    }
}

/// Refuses a hold on a zone or a ledger: the catalog that says whether it exists is the Control
/// Plane's, and this build of the library links none.
#[cfg(not(feature = "volume-restore"))]
fn held_in_catalog(_volume: &Path, resource: &str) -> Result<(), Failure> {
    use permguard_core::authz::Resource;

    match Resource::parse(resource) {
        Ok(Resource::Zone { .. } | Resource::Ledger { .. }) => Err(Failure::usage(format!(
            "this build links no Control Plane, whose catalog says whether `{resource}` exists: \
             nothing is held"
        ))),
        _ => Ok(()),
    }
}

/// The offline transaction, the hold operations a crash left open resolved first.
fn offline_holds(
    held: &Volume,
    store: &dyn permguard_host::holds::HoldStore,
    server_config: Option<&Path>,
    trace: &Trace,
) -> Result<Mutations, Failure> {
    let mutations = offline_engine(held, server_config, trace)?;
    let recovered = mutations
        .recover(&permguard_host::holds::Holds(store))
        .map_err(|error| Failure::unavailable(format!("recovering hold mutations: {error}")))?;
    if !recovered.reconciled.is_empty() || !recovered.failed.is_empty() {
        trace.say(format!(
            "hold mutations left open by a crash: {} committed, {} failed",
            recovered.reconciled.len(),
            recovered.failed.len()
        ));
    }
    Ok(mutations)
}

fn hold_refused(error: permguard_host::holds::HoldError) -> Failure {
    use permguard_host::holds::HoldError;
    match error {
        HoldError::Invalid(_) | HoldError::NotFound(_) => Failure::usage(error.to_string()),
        HoldError::Unavailable(_) => Failure::unavailable(error.to_string()),
        // A hold file, or the index beside the files, that is not what the operations wrote, or
        // a hold that is not what the security trail recorded: damaged at rest, exit 65, named
        // (BUG-0172, BUG-0365).
        HoldError::Record(_) => Failure::corrupt(error.to_string()),
    }
}

fn hold_mutation_refused(error: MutationError<permguard_host::holds::HoldError>) -> Failure {
    match error {
        MutationError::Refused(error) => hold_refused(error),
        MutationError::IdempotencyConflict(detail) => Failure::usage(detail),
        other @ (MutationError::AuditUnavailable(_)
        | MutationError::Unavailable(_)
        | MutationError::Quiesced(_)
        | MutationError::InFlight(_)) => Failure::unavailable(other),
        other @ (MutationError::Unrecorded(_) | MutationError::Indeterminate(_)) => {
            Failure::internal(other)
        }
    }
}

/// One hold as the CLI reports it: its times in RFC 3339 and where it stands now.
#[derive(Debug, Serialize)]
struct HoldView {
    id: String,
    resource: String,
    owner: String,
    reason: String,
    status: &'static str,
    created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    review_at: Option<String>,
}

impl HoldView {
    fn of(hold: &permguard_host::holds::Hold, now: u64) -> Self {
        let when = |seconds: u64| {
            permguard_core::time::to_rfc3339(i64::try_from(seconds).unwrap_or(i64::MAX))
        };
        Self {
            id: hold.id.clone(),
            resource: hold.resource.clone(),
            owner: hold.owner.clone(),
            reason: hold.reason.clone(),
            status: hold.status(now).as_str(),
            created_at: when(hold.created_at),
            expires_at: hold.expires_at.map(when),
            review_at: hold.review_at.map(when),
        }
    }

    fn render(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "  id:       {}", self.id)?;
        writeln!(out, "  resource: {}", self.resource)?;
        writeln!(out, "  owner:    {}", self.owner)?;
        writeln!(out, "  reason:   {}", self.reason)?;
        writeln!(out, "  status:   {}", self.status)?;
        if let Some(at) = &self.expires_at {
            writeln!(out, "  expires:  {at}")?;
        }
        if let Some(at) = &self.review_at {
            writeln!(out, "  review:   {at}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
struct HoldReport {
    action: &'static str,
    #[serde(flatten)]
    hold: HoldView,
}

impl Report for HoldReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "hold {}", self.action)?;
        self.hold.render(out)
    }
}

/// What `holds verify` found: nothing when the files and their index agree.
#[derive(Debug, Serialize)]
struct HoldVerifyReport {
    findings: Vec<String>,
}

impl Report for HoldVerifyReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        if self.findings.is_empty() {
            return writeln!(
                out,
                "the holds agree with their index and the security trail"
            );
        }
        for finding in &self.findings {
            writeln!(out, "  {finding}")?;
        }
        writeln!(out, "{} finding(s).", self.findings.len())
    }
}

#[derive(Debug, Serialize)]
struct HoldListReport {
    holds: Vec<HoldView>,
}

impl Report for HoldListReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        if self.holds.is_empty() {
            return writeln!(out, "no holds");
        }
        for hold in &self.holds {
            hold.render(out)?;
            writeln!(out)?;
        }
        writeln!(out, "{} hold(s).", self.holds.len())
    }
}

fn refused(error: MutationError<AuthzError>) -> Failure {
    match error {
        MutationError::Refused(error) => failure(error),
        MutationError::IdempotencyConflict(detail) => Failure::usage(detail),
        other @ (MutationError::AuditUnavailable(_)
        | MutationError::Unavailable(_)
        | MutationError::Quiesced(_)
        | MutationError::InFlight(_)) => Failure::unavailable(other),
        other @ (MutationError::Unrecorded(_) | MutationError::Indeterminate(_)) => {
            Failure::internal(other)
        }
    }
}

fn failure(error: AuthzError) -> Failure {
    match error {
        AuthzError::Invalid(_) => Failure::usage(error),
        AuthzError::Record(_) | AuthzError::Unavailable(_) => Failure::unavailable(error),
    }
}

#[derive(Serialize)]
struct BootstrapReport {
    principal: String,
    fingerprint: String,
    created_at: String,
    already_there: bool,
}

impl Report for BootstrapReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        if self.already_there {
            writeln!(out, "the volume already commits to this recovery principal")?;
        } else {
            writeln!(out, "recovery principal committed")?;
        }
        writeln!(out, "principal   {}", self.principal)?;
        writeln!(out, "fingerprint {}", self.fingerprint)?;
        writeln!(out, "created     {}", self.created_at)?;
        Ok(())
    }
}

/// The mutation engine of a volume opened offline, its records stamped with the volume's
/// identity when it has one.
pub(super) fn offline_engine(
    held: &Volume,
    server_config: Option<&Path>,
    trace: &Trace,
) -> Result<Mutations, Failure> {
    let identity = if permguard_host::identity::is_provisioned(held)
        .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
    {
        Some(open_identity(held, server_config)?)
    } else {
        trace.say("the volume holds no Host identity yet; records name its volume id".to_owned());
        None
    };
    Mutations::open_offline_as(
        held,
        permguard_host::membership::registry(),
        permguard_core::build::VERSION,
        identity.as_ref(),
    )
    .map_err(|error| Failure::unavailable(format!("opening the mutation journal: {error}")))
}

/// The custody `serve` keeps the volume's keys in (WP-3.2, owner decision of 2026-10-08): read
/// from the server's configuration and the environment, as `serve` reads them. Without
/// `--server-config` the keys are the `development` custody's plaintext files.
pub(super) fn custodian(
    held: &Volume,
    server_config: Option<&Path>,
) -> Result<std::sync::Arc<Custodian>, Failure> {
    let Some(file) = server_config else {
        return Ok(std::sync::Arc::new(Custodian::development()));
    };
    let config = permguard_offline::volume::config(permguard_core::build::VERSION, Some(file))
        .map_err(|error| Failure::usage(format!("--server-config: {error:#}")))?;
    permguard_offline::volume::custodian(&config, held)
        .map_err(|error| Failure::unavailable(format!("the custody of the keys: {error:#}")))
}

/// What a failure to reach the identity's keys says when no configuration named their custody.
fn without_custody(server_config: Option<&Path>, error: impl std::fmt::Display) -> String {
    match server_config {
        Some(_) => error.to_string(),
        None => format!(
            "{error}: a volume whose keys are sealed or in a token or a KMS is opened with the \
             server's configuration, `--server-config <file>`"
        ),
    }
}

pub(super) fn open_identity(
    held: &Volume,
    server_config: Option<&Path>,
) -> Result<permguard_host::identity::Identity, Failure> {
    use permguard_host::identity::{self, Identity, IdentityError};

    let not_provisioned = || {
        Failure::usage(format!(
            "{}: run `permguard host identity provision --volume <path>` first",
            IdentityError::NotProvisioned
        ))
    };
    let (_, keys) = identity::directories(held)
        .map_err(|error| Failure::unavailable(format!("the identity directory: {error}")))?;
    let host_id = identity::host_id_of(held)
        .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
        .ok_or_else(not_provisioned)?;
    let suite = identity::suite_of(held)
        .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
        .unwrap_or(identity::Suite::Ed25519Sha256V1);
    let stored = identity::stored_public(
        permguard_host_core::storage::Dir::open(keys.path())
            .map_err(|error| Failure::unavailable(format!("the identity's keys: {error}")))?,
    );
    let custodied = custodian(held, server_config)?
        .plan(
            HOST_IDENTITY,
            host_id,
            std::sync::Arc::new(permguard_host::keys::slots::files::FileSlots::new(keys)),
            stored,
            suite,
        )
        .map_err(|error| Failure::unavailable(without_custody(server_config, error)))?;
    // Sealing and rewrapping are the start's, which records them in the operations audit.
    if !custodied.plan.sealed.is_empty() || !custodied.plan.rewrapped.is_empty() {
        return Err(Failure::usage(
            "the identity's keys are still to be sealed, or rewrapped under the current \
             key-encryption key: the server does it at its start and records it, so start it \
             once before working on the volume offline",
        ));
    }
    Identity::open(held, custodied.provider).map_err(|error| match error {
        IdentityError::NotProvisioned => not_provisioned(),
        other => Failure::unavailable(without_custody(server_config, other)),
    })
}

fn identity(
    globals: &Globals,
    server_config: Option<&Path>,
    about: &About,
    action: IdentityAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_host::identity::{self, Identity, Suite};

    let now = permguard_core::time::unix_now();
    match action {
        IdentityAction::Provision { suite, if_missing } => {
            // In the `postgresql-s3` backend the server's configuration names: the identity every
            // instance opens, made before the first starts (WP-28.5), a --volume or not, since
            // that server reads no volume's identity (BUG-0347).
            if let Some(path) = server_config
                && (globals.volume.is_none() || super::shared::keeps_no_volume(server_config)?)
            {
                return provision_shared(globals, path, &suite, if_missing, trace);
            }
            let volume = volume_of(globals)?;
            let suite = Suite::from_name(&suite).ok_or_else(|| {
                Failure::usage(format!(
                    "`{suite}` is not a suite: pg-ed25519-sha256-v1 or pg-p256-sha256-v1"
                ))
            })?;
            trace.say(format!("volume: {}", volume.display()));
            // Provisioning comes before the first start, so the volume may be created here.
            let held = Volume::claim(&volume, AssuranceProfile::Development)
                .map_err(|error| Failure::unavailable(format!("claiming the volume: {error}")))?;
            // An orchestrator runs this before every start: a volume already provisioned is said
            // so, and its witness is never printed again, since a witness read back from the
            // volume it is meant to check checks nothing.
            if if_missing
                && identity::witness_of(&held)
                    .map_err(|error| Failure::unavailable(format!("the identity: {error}")))?
                    .is_some()
            {
                render_json(
                    &serde_json::json!({
                        "provisioned": false,
                        "reason": "the volume holds its identity already: its witness was printed when it was provisioned",
                    }),
                    globals,
                    trace,
                )?;
                return Ok(ExitCode::SUCCESS);
            }
            let (_, keys) = identity::directories(&held).map_err(|error| {
                Failure::unavailable(format!("the identity directory: {error}"))
            })?;
            let stored = identity::stored_public(
                permguard_host_core::storage::Dir::open(keys.path()).map_err(|error| {
                    Failure::unavailable(format!("the identity's keys: {error}"))
                })?,
            );
            // Generated where `serve` keeps it: sealed under `file`, in the token, in the KMS.
            let custodian = custodian(&held, server_config)?;
            let opened = Identity::provision_with(
                &held,
                |host_id| {
                    custodian
                        .provider(
                            HOST_IDENTITY,
                            *host_id,
                            std::sync::Arc::new(
                                permguard_host::keys::slots::files::FileSlots::new(keys),
                            ),
                            stored,
                            suite,
                        )
                        .map(|(provider, _)| provider)
                        .map_err(identity::IdentityError::from)
                },
                suite,
                now,
                now.saturating_mul(1000),
            )
            .map_err(|error| match error {
                identity::IdentityError::Provisioned => Failure::usage(error),
                other => Failure::unavailable(other),
            })?;
            let audit = audit_offline(&held, &opened, None)?;
            audit
                .append(
                    &permguard_core::AuditEvent::new(
                        identity::AUDIT_PROVISIONED,
                        permguard_core::Subject::System(INITIATOR),
                    )
                    .on(&opened.host_id().hyphenated()),
                    None,
                )
                .map_err(|error| {
                    Failure::unavailable(format!("recording the provisioning: {error}"))
                })?;
            let custody = custodian.custody_of(HOST_IDENTITY).as_str();
            if server_config.is_none() {
                trace.say(
                    "no --server-config: the key is a plaintext file of the `development` custody, \
                     which a server on `pkcs11` or `kms` refuses"
                        .to_owned(),
                );
            }
            render(
                &identity_report(&opened, true, Some(custody)),
                globals.output,
                trace,
            )?;
            std::mem::forget(held);
        }
        IdentityAction::Show => {
            let identity = online_host_about(globals, trace, about.resource())?
                .identity()
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&identity, globals, trace)?;
        }
        IdentityAction::Verify {
            url,
            identifier,
            fingerprint,
        } => {
            let identifier = permguard_core::identifier::PermguardId::parse(&identifier)
                .map_err(|error| Failure::usage(format!("--identifier: {error}")))?;
            let answer = online_host_about(globals, trace, about.resource())?
                .verify_identity(&permguard_host_core::operations::host::VerifyIdentity {
                    address: peer_address(&url)?,
                    identifier: identifier.to_string(),
                })
                .map_err(|failure| Failure::from_client(&failure))?;
            // The fingerprint an operator was given out of band, compared with the one proved:
            // nothing is kept.
            if let Some(fingerprint) = fingerprint
                && answer.first_fingerprint != fingerprint
            {
                return Err(Failure::usage(format!(
                    "`{identifier}` is proved by the Host identity {}, not {fingerprint}",
                    answer.first_fingerprint
                )));
            }
            render_json(&answer, globals, trace)?;
        }
        IdentityAction::Rotate { expected_epoch } => {
            let answer = online_host_about(globals, trace, about.resource())?
                .rotate_identity(&permguard_host_core::operations::host::RotateIdentity {
                    idempotency: idempotency(),
                    expected_epoch,
                })
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
        IdentityAction::Reset { action } => reset(globals, server_config, action, trace)?,
    }
    Ok(ExitCode::from(EXIT_READY))
}

static REQUEST_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// A change's idempotency key, one per change this process asks (`Idempotency-Key`): a retry of
/// the same call carries it again.
pub(super) fn idempotency() -> permguard_core::idempotency::Idempotency {
    permguard_core::idempotency::Idempotency::keyed(idempotency_key())
}

/// A fresh idempotency key, unique to this process and call.
pub(super) fn idempotency_key() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(
        "cli-{nanos}-{}-{}",
        std::process::id(),
        REQUEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

pub(super) fn online_host(
    globals: &Globals,
    trace: &Trace,
) -> Result<Box<dyn permguard_client::host::Host>, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let url = crate::session::resolve_endpoint_url(
        "host.endpoint",
        globals.host_endpoint.as_deref(),
        &store,
        trace,
    )?;
    online_host_with_store(globals, trace, &url, &store, None)
}

/// The Operations API, its token asked for `resource`, the Host or a space a call is about
/// (`req1-iam-community.md` APIs: a call to the Operations API carries a token for what it is
/// about).
pub(super) fn online_host_toward(
    globals: &Globals,
    trace: &Trace,
    resource: &permguard_core::identifier::PermguardId,
) -> Result<Box<dyn permguard_client::host::Host>, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let url = crate::session::resolve_endpoint_url(
        "host.endpoint",
        globals.host_endpoint.as_deref(),
        &store,
        trace,
    )?;
    online_host_with_store(globals, trace, &url, &store, Some(resource))
}

/// The Operations API, its token asked for `space` when one is named, else for the Host: a
/// membership call is answered by the side of the space its token is for.
pub(super) fn online_host_about(
    globals: &Globals,
    trace: &Trace,
    space: Option<&permguard_core::identifier::PermguardId>,
) -> Result<Box<dyn permguard_client::host::Host>, Failure> {
    match space {
        Some(space) => online_host_toward(globals, trace, space),
        None => online_host(globals, trace),
    }
}

fn online_host_with_store(
    globals: &Globals,
    trace: &Trace,
    url: &str,
    store: &crate::settings::Store,
    resource: Option<&permguard_core::identifier::PermguardId>,
) -> Result<Box<dyn permguard_client::host::Host>, Failure> {
    let tls = crate::target::host_tls(globals, store, trace, resource)?;
    permguard_client::host::client(url, &tls, crate::narrator::for_run(globals.verbose))
        .map_err(Failure::usage)
}

#[derive(Debug, Serialize)]
struct JsonReport(serde_json::Value);

impl Report for JsonReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&self.0).unwrap_or_else(|_| "null".to_owned())
        )
    }
}

/// `permguard host streams …` (WP-5.7b): the Operations API's stream reads, printed as it answers
/// them; `runs` lists the frontier's runs, the producer's and each consumer's, as one history.
fn streams(
    globals: &Globals,
    about: &About,
    action: crate::args::StreamsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use crate::args::StreamsAction;
    use permguard_client::host::StreamName;

    let host = online_host_about(globals, trace, about.resource())?;
    let failed = |failure: permguard_client::Failure| Failure::from_client(&failure);
    let args = match &action {
        StreamsAction::List => {
            render_json(&host.streams().map_err(failed)?, globals, trace)?;
            return Ok(ExitCode::SUCCESS);
        }
        StreamsAction::Frontier(args)
        | StreamsAction::Signers(args)
        | StreamsAction::Runs(args)
        | StreamsAction::Subscriptions(args)
        | StreamsAction::Gaps(args)
        | StreamsAction::Anchors(args) => args,
    };
    let stream = StreamName {
        plane: &args.plane,
        stream_type: &args.stream_type,
        resource: &args.resource,
    };
    match action {
        StreamsAction::List => {}
        StreamsAction::Frontier(_) => {
            render_json(
                &host.stream_frontier(&stream).map_err(failed)?,
                globals,
                trace,
            )?;
        }
        StreamsAction::Runs(_) => {
            let frontier = host.stream_frontier(&stream).map_err(failed)?;
            render_json(&runs_of(frontier), globals, trace)?;
        }
        StreamsAction::Signers(_) => {
            render_json(
                &host.stream_signers(&stream).map_err(failed)?,
                globals,
                trace,
            )?;
        }
        StreamsAction::Subscriptions(_) => {
            render_json(
                &host.stream_subscriptions(&stream).map_err(failed)?,
                globals,
                trace,
            )?;
        }
        StreamsAction::Gaps(_) => {
            render_json(&host.stream_gaps(&stream).map_err(failed)?, globals, trace)?;
        }
        StreamsAction::Anchors(_) => {
            render_json(
                &host.stream_anchors(&stream).map_err(failed)?,
                globals,
                trace,
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The run history `host streams runs` prints: every run of the frontier, the producer's then
/// each consumer's, with its role and what it holds (owner decision of 2026-10-17).
fn runs_of(frontier: permguard_host_core::operations::streams::Frontier) -> serde_json::Value {
    let mut runs: Vec<serde_json::Value> = frontier
        .producer
        .into_iter()
        .map(|run| {
            serde_json::json!({
                "role": "producer",
                "run": run.run,
                "ended": run.ended,
                "last_seq": run.last_seq,
                "sealed": run.sealed,
                "acknowledged": run.acknowledged,
                "oldest_retained": run.low_watermark,
            })
        })
        .collect();
    runs.extend(frontier.consumer.into_iter().map(|run| {
        serde_json::json!({
            "role": "consumer",
            "producer": run.producer.hex(),
            "run": run.run,
            "acked": run.acked,
            "oldest_retained": run.oldest_retained,
        })
    }));
    serde_json::json!({ "resource": frontier.resource, "runs": runs })
}

pub(super) fn render_json(
    value: &impl Serialize,
    globals: &Globals,
    trace: &Trace,
) -> Result<(), Failure> {
    let value = serde_json::to_value(value)
        .map_err(|error| Failure::internal(format!("rendering the Host answer: {error}")))?;
    render(&JsonReport(value), globals.output, trace)
}

pub(super) fn read_json<T: serde::de::DeserializeOwned>(
    path: &Path,
    what: &str,
) -> Result<T, Failure> {
    let bytes = crate::confirm::read_bytes(Some(path), what, 1024 * 1024)?;
    permguard_host::api::decode_external_json(&bytes).map_err(|error| {
        // Serde may quote an unknown field name. These documents can carry invitations,
        // evidence and other secrets, so only the structural position crosses the trust
        // boundary into an operator-visible error.
        Failure::usage(format!(
            "{}: invalid {what} JSON at line {} column {}",
            path.display(),
            error.line(),
            error.column()
        ))
    })
}

pub(super) fn rooted_file(globals: &Globals, path: &Path) -> std::path::PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        globals.workdir.join(path)
    }
}

/// The Host-to-Host session endpoint corresponding to an administrative Host endpoint.
fn peer_address(address: &str) -> Result<String, Failure> {
    permguard_core::peer::peer_address(address).map_err(Failure::usage)
}

/// `permguard host members …`: each call asks its token for the space `--space` names, the
/// coordinator's for its memberships and grants, so the Host answers from that space's side and
/// asks the operation on its selector (`req1-iam-community.md` Grants and delegation, APIs; the
/// server's side is WP-24z's). Without `--space` the Host's own material is used, as before.
fn members(
    globals: &Globals,
    about: &About,
    action: MembersAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_client::host::Change;
    use permguard_host_core::operations::membership::{
        ApproveMember, AssuranceOffer, ChangeGrant, ChangeMemberRecord, CreateGrant,
        PlanMemberRevoke, ReleaseControl, ReplaceControl, RunMemberRevoke, TaskView, VerifyMember,
    };

    match action {
        MembersAction::Grants { action } => {
            use permguard_client::host::GrantChangeKind;
            let space = about.space.as_ref().ok_or_else(|| {
                Failure::usage(
                    "`host members grants` is about a Control Plane's space: name it with \
                     --space <identifier>, the token's resource",
                )
            })?;
            let host = || online_host_toward(globals, trace, space);
            let change = |id: String, expected_revision: Option<u64>, kind: GrantChangeKind| {
                host()?
                    .change_grant(
                        &id,
                        kind,
                        &ChangeGrant {
                            idempotency: idempotency(),
                            expected_revision,
                        },
                    )
                    .map_err(|failure| Failure::from_client(&failure))
            };
            match action {
                GrantsAction::Create {
                    prefix,
                    selector,
                    tasks,
                    approval,
                    auto_approve_limit,
                    max_instances,
                    max_depth,
                    expires,
                    min_assurance,
                    parent,
                } => {
                    let tasks: Vec<TaskView> =
                        read_json(&rooted_file(globals, &tasks), "membership tasks")?;
                    let answer = host()?
                        .create_grant(&CreateGrant {
                            idempotency: idempotency(),
                            parent,
                            prefix,
                            selector,
                            tasks,
                            approval,
                            auto_approve_limit,
                            max_instances,
                            max_depth,
                            expires,
                            min_assurance,
                        })
                        .map_err(|failure| Failure::from_client(&failure))?;
                    render_json(&answer, globals, trace)?;
                }
                GrantsAction::List {
                    status,
                    page_size,
                    page_token,
                } => {
                    let answer = host()?
                        .grants(status.as_deref(), page_size, page_token.as_deref())
                        .map_err(|failure| Failure::from_client(&failure))?;
                    render_json(&answer, globals, trace)?;
                }
                GrantsAction::Get { id } => {
                    let answer = host()?
                        .grant(&id)
                        .map_err(|failure| Failure::from_client(&failure))?;
                    render_json(&answer, globals, trace)?;
                }
                GrantsAction::Suspend(args) => {
                    let answer = change(args.id, args.expected_revision, GrantChangeKind::Suspend)?;
                    render_json(&answer, globals, trace)?;
                }
                GrantsAction::Resume(args) => {
                    let answer = change(args.id, args.expected_revision, GrantChangeKind::Resume)?;
                    render_json(&answer, globals, trace)?;
                }
                GrantsAction::Revoke(args) => {
                    let answer = change(args.id, args.expected_revision, GrantChangeKind::Revoke)?;
                    render_json(&answer, globals, trace)?;
                }
            }
        }
        MembersAction::Control { action } => match action {
            MemberControlAction::Replace {
                reason,
                drain_timeout,
                abandon_unshipped,
            } => {
                let host = online_host_about(globals, trace, about.host.as_ref())?;
                let answer = host
                    .replace_control(&ReplaceControl {
                        idempotency: idempotency(),
                        reason,
                        drain_timeout_seconds: drain_timeout,
                        abandon_unshipped,
                        space: about.space.as_ref().map(ToString::to_string),
                    })
                    .map_err(|failure| Failure::from_client(&failure))?;
                render_json(&answer, globals, trace)?;
            }
            MemberControlAction::Release { reason } => {
                let answer = online_host_about(globals, trace, about.host.as_ref())?
                    .release_control(&ReleaseControl {
                        idempotency: idempotency(),
                        reason,
                    })
                    .map_err(|failure| Failure::from_client(&failure))?;
                render_json(&answer, globals, trace)?;
            }
        },
        MembersAction::Pending => {
            let host = online_host_about(globals, trace, about.resource())?;
            let answer = permguard_client::host::every_member(host.as_ref(), Some("pending"))
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
        MembersAction::Approve {
            id,
            expected_revision,
            narrow,
            lease_policy,
            assurance_result,
            name,
            groups,
        } => {
            let narrow = narrow
                .as_deref()
                .map(|path| read_json(&rooted_file(globals, path), "membership narrowing"))
                .transpose()?;
            let lease_policy = lease_policy
                .as_deref()
                .map(|path| read_json(&rooted_file(globals, path), "lease policy"))
                .transpose()?;
            let assurance: Option<AssuranceOffer> = assurance_result
                .as_deref()
                .map(|path| read_json(&rooted_file(globals, path), "assurance result"))
                .transpose()?;
            let answer = online_host_about(globals, trace, about.resource())?
                .approve_member(
                    &id,
                    &ApproveMember {
                        idempotency: idempotency(),
                        expected_revision,
                        narrow,
                        lease_policy,
                        assurance,
                        name,
                        groups: (!groups.is_empty()).then_some(groups),
                    },
                )
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
        MembersAction::Record {
            id,
            expected_revision,
            name,
            groups,
        } => {
            let answer = online_host_about(globals, trace, about.resource())?
                .change_member_record(
                    &id,
                    &ChangeMemberRecord {
                        idempotency: idempotency(),
                        expected_revision,
                        name,
                        groups: (!groups.is_empty()).then_some(groups),
                    },
                )
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
        MembersAction::Reject(args) => change_member(globals, about, trace, Change::Reject, args)?,
        MembersAction::Suspend(args) => {
            change_member(globals, about, trace, Change::Suspend, args)?
        }
        MembersAction::Resume(args) => change_member(globals, about, trace, Change::Resume, args)?,
        MembersAction::Fence(args) => change_member(globals, about, trace, Change::Fence, args)?,
        MembersAction::List {
            page_size,
            page_token,
        } => {
            let host = online_host_about(globals, trace, about.resource())?;
            let answer = if page_size.is_none() && page_token.is_none() {
                permguard_client::host::every_member(host.as_ref(), None)
            } else {
                host.members(None, page_size, page_token.as_deref())
            }
            .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
        MembersAction::Get { id } => {
            let answer = online_host_about(globals, trace, about.resource())?
                .member(&id)
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
        MembersAction::Sync { id } => {
            let answer = online_host_about(globals, trace, about.resource())?
                .sync_membership(
                    &id,
                    &permguard_host_core::operations::membership::SyncMembership {
                        idempotency: idempotency(),
                    },
                )
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
        MembersAction::Revoke { action } => match action {
            MemberRevokeAction::Plan {
                id,
                reason,
                expected_revision,
                out,
            } => {
                let reserved = NewFile::claim(&rooted_file(globals, &out))?;
                let answer = online_host_about(globals, trace, about.resource())?
                    .plan_member_revoke(
                        &id,
                        &PlanMemberRevoke {
                            idempotency: idempotency(),
                            reason,
                            expected_revision,
                        },
                    )
                    .map_err(|failure| Failure::from_client(&failure))?;
                reserved.fill(&serde_json::to_vec_pretty(&answer).map_err(Failure::internal)?)?;
                render_json(&answer, globals, trace)?;
            }
            MemberRevokeAction::Run { id, confirm_file } => {
                let plan: permguard_host_core::operations::host::Planned = read_json(
                    &rooted_file(globals, &confirm_file),
                    "membership revocation plan",
                )?;
                let answer = online_host_about(globals, trace, about.resource())?
                    .run_member_revoke(
                        &id,
                        &RunMemberRevoke {
                            idempotency: idempotency(),
                            receipt: plan.receipt,
                        },
                    )
                    .map_err(|failure| Failure::from_client(&failure))?;
                render_json(&answer, globals, trace)?;
            }
        },
        MembersAction::Sessions { id } => {
            let backend = online_host_about(globals, trace, about.resource())?;
            if let Some(id) = id {
                let answer = backend
                    .member_sessions(&id)
                    .map_err(|failure| Failure::from_client(&failure))?;
                render_json(&answer, globals, trace)?;
            } else {
                let members = permguard_client::host::every_member(backend.as_ref(), None)
                    .map_err(|failure| Failure::from_client(&failure))?;
                let mut all = BTreeMap::new();
                for member in members.members {
                    let sessions = backend
                        .member_sessions(&member.membership_id)
                        .map_err(|failure| Failure::from_client(&failure))?;
                    all.insert(member.membership_id, sessions);
                }
                render_json(&all, globals, trace)?;
            }
        }
        MembersAction::Verify { id } => {
            let answer = online_host_about(globals, trace, about.resource())?
                .verify_member(
                    &id,
                    &VerifyMember {
                        idempotency: idempotency(),
                    },
                )
                .map_err(|failure| Failure::from_client(&failure))?;
            render_json(&answer, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

fn change_member(
    globals: &Globals,
    about: &About,
    trace: &Trace,
    change: permguard_client::host::Change,
    args: MemberChangeArgs,
) -> Result<(), Failure> {
    let answer = online_host_about(globals, trace, about.resource())?
        .change_member(
            change,
            &args.id,
            &permguard_host_core::operations::membership::ChangeMember {
                idempotency: idempotency(),
                expected_revision: args.expected_revision,
                reason: Some(args.reason),
            },
        )
        .map_err(|failure| Failure::from_client(&failure))?;
    render_json(&answer, globals, trace)
}

/// What an offline reset's plan step answers (WP-4.1, WP-3.9): the receipt it wrote binds the
/// Host, its epoch, the reason and every live membership at its revision.
#[derive(Debug, Serialize)]
struct ResetPlan {
    mode: String,
    host_id: String,
    epoch: u64,
    reason: String,
    memberships: Vec<ResetPlanned>,
    plan_id: String,
    plan_digest: String,
    /// RFC 3339.
    expires: String,
    /// The approvals the Operations API must record before the run, under
    /// `operations.dual_control`.
    approvals_required: u64,
}

#[derive(Debug, Serialize)]
struct ResetPlanned {
    membership_id: String,
    role: String,
    status: String,
    /// `orphan` offline for a membership this Host is a member of; `revoke_local` or
    /// `reject_local` for one it coordinates.
    step: String,
    peer: String,
    address: Option<String>,
}

/// The mode an offline reset runs in: no coordinator is reached.
const RESET_MODE: &str = "emergency";

/// What an Operations API refusal says, for a CLI failure.
pub(super) fn refusal_text(refusal: &permguard_core::Refusal) -> String {
    refusal
        .error()
        .map_or_else(|| "denied".to_owned(), ToString::to_string)
}

impl Report for ResetPlan {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Host identity reset planned (emergency, offline)")?;
        writeln!(out, "host_id   {}", self.host_id)?;
        writeln!(out, "epoch     {}", self.epoch)?;
        writeln!(out, "plan_id   {}", self.plan_id)?;
        writeln!(out, "digest    {}", self.plan_digest)?;
        writeln!(out, "expires   {}", self.expires)?;
        for held in &self.memberships {
            writeln!(
                out,
                "  {} {:<11} {:<9} {:<12} {}{}",
                held.membership_id,
                held.role,
                held.status,
                held.step,
                held.peer,
                held.address
                    .as_deref()
                    .map(|address| format!(" {address}"))
                    .unwrap_or_default()
            )?;
        }
        writeln!(out)?;
        if self.approvals_required > 0 {
            writeln!(
                out,
                "The plan requires {} approval(s) before it runs, each by a distinct holder of \
                 `identity.admin`: planned offline, its planner is unauthenticated and counts for \
                 nobody. `POST /host/v1/plans/{}/approve` on the Operations API.",
                self.approvals_required, self.plan_id
            )?;
        }
        writeln!(
            out,
            "No coordinator is reached offline: every membership marked `orphan` stays active for \
             its coordinator until revoked there. Run with `reset run --confirm-file <file>`."
        )
    }
}

#[derive(Serialize)]
pub(super) struct ResetReport {
    old_host_id: String,
    host_id: String,
    fingerprint: String,
    witness: String,
    ended: Vec<String>,
    /// Each membership left `orphaned`, with the coordinator to revoke it out of band.
    orphaned: Vec<ResetOrphanedReport>,
    /// The key rings retired with the identity, each starting from a new key at the next start.
    retired: Vec<String>,
}

#[derive(Serialize)]
struct ResetOrphanedReport {
    membership_id: String,
    coordinator: String,
    address: Option<String>,
}

impl Report for ResetReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Host identity reset")?;
        writeln!(out, "old host_id       {}", self.old_host_id)?;
        writeln!(out, "host_id           {}", self.host_id)?;
        writeln!(out, "first fingerprint {}", self.fingerprint)?;
        writeln!(out, "witness           {}", self.witness)?;
        for ring in &self.retired {
            writeln!(out, "  retired   {ring}")?;
        }
        for id in &self.ended {
            writeln!(out, "  ended     {id}")?;
        }
        for orphaned in &self.orphaned {
            writeln!(
                out,
                "  orphaned  {} coordinator {}{}",
                orphaned.membership_id,
                orphaned.coordinator,
                orphaned
                    .address
                    .as_deref()
                    .map(|address| format!(" at {address}"))
                    .unwrap_or_default()
            )?;
        }
        writeln!(out)?;
        writeln!(
            out,
            "Give the server the new witness as `host.identity.witness`. Each orphaned \
             membership's coordinator must revoke it: until then the old identity's key may still \
             use it there."
        )?;
        // A token is verified under the ring that signed it, retired now (BUG-0401).
        if self.retired.iter().any(|ring| {
            permguard_host_core::rings::of_kind(ring, permguard_host_core::rings::AUTHORITY_TOKENS)
        }) {
            writeln!(
                out,
                "Every access token this Host issued before the reset is refused from the next \
                 start: clients obtain new ones."
            )?;
        }
        Ok(())
    }
}

/// The ids of `rings`, as a reset report lists them.
fn retired_ids(rings: &[std::sync::Arc<permguard_host::keys::ring::Ring>]) -> Vec<String> {
    rings.iter().map(|ring| ring.id().to_owned()).collect()
}

/// The plan of `held`'s state: its identity and every live membership, and the memberships as it
/// binds them, `<id>:<revision>` in id order. The receipt's fields are the plan step's to fill.
fn reset_plan(
    identity: &permguard_host::identity::Identity,
    sides: &permguard_host::membership::Sides,
    reason: String,
) -> (ResetPlan, String) {
    use permguard_host::membership::reset::{self as settle, Step};
    // A reset is the Host's: every space's side of its memberships, one after the other.
    let planned: Vec<_> = sides.stores().into_iter().flat_map(settle::plan).collect();
    let plan = ResetPlan {
        mode: RESET_MODE.to_owned(),
        host_id: identity.host_id().hyphenated(),
        epoch: identity.epoch(),
        reason,
        memberships: planned
            .iter()
            .map(|(id, held, step)| {
                let peer = match held.role {
                    Role::Coordinator => &held.request.member,
                    Role::Member => &held.request.coordinator,
                };
                ResetPlanned {
                    membership_id: Uuid::from_bytes(*id).to_string(),
                    role: held.role.as_str().to_owned(),
                    status: held.status.as_str().to_owned(),
                    step: match step {
                        Step::RevokeRemote => "orphan",
                        other => other.as_str(),
                    }
                    .to_owned(),
                    peer: peer.host_id.hyphenated(),
                    address: held.request.coordinator_address.clone(),
                }
            })
            .collect(),
        plan_id: String::new(),
        plan_digest: String::new(),
        expires: String::new(),
        approvals_required: 0,
    };
    (plan, settle::digest_target(&planned))
}

fn reset(
    globals: &Globals,
    server_config: Option<&Path>,
    action: ResetAction,
    trace: &Trace,
) -> Result<(), Failure> {
    super::shared::on_volume(server_config, "`host identity reset` on a volume")?;
    let volume = volume_of(globals)?;
    use permguard_host::identity;

    let now = permguard_core::time::unix_now();
    let open_members = |held: &Volume| {
        permguard_host::membership::Sides::open(held)
            .map_err(|error| Failure::unavailable(format!("opening the memberships: {error}")))
    };
    // Each side's membership mutations a crash left open, resolved before anything reads them.
    let recover_members = |mutations: &Mutations,
                           sides: &permguard_host::membership::Sides|
     -> Result<(), permguard_host_core::storage::StorageError> {
        for store in sides.stores() {
            mutations.recover(&permguard_host::membership::Memberships(store))?;
        }
        Ok(())
    };
    match action {
        ResetAction::Plan { reason, out } => {
            use permguard_host::api::plans::{Issue, sign_plan};
            use permguard_host::operations::mutation::{Applied, Begin, Failure as Refused};
            use permguard_host::operations::plan::{IDENTITY_RESET, PlanSigner};

            if reason.is_empty() || reason.len() > 256 || reason.chars().any(char::is_control) {
                return Err(Failure::usage(
                    "--reason is printable text of 1 to 256 bytes",
                ));
            }
            // First of all, so an `--out` already there changes and records nothing.
            let reserved = NewFile::claim(&out)?;
            let held = claim(&volume, trace)?;
            let config = super::offline_ops::server_config_of(server_config)?;
            let custodian = custodian(&held, server_config)?;
            let opened = open_identity(&held, server_config)?;
            let mutations = Mutations::open_offline_as(
                &held,
                permguard_host::membership::registry(),
                permguard_core::build::VERSION,
                Some(&opened),
            )
            .map_err(|error| {
                Failure::unavailable(format!("opening the mutation journal: {error}"))
            })?;
            let store = open_members(&held)?;
            mutations
                .recover(&identity::Identities(&opened))
                .and_then(|_| recover_members(&mutations, &store))
                .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;
            let (mut plan, bound) = reset_plan(&opened, &store, reason);

            // The receipt is signed by the volume's `host.operations`, as the Operations API's are.
            let time = std::sync::Arc::new(permguard_host::time::TimeGuard::system(
                config.time_max_clock_skew(),
            ));
            let rings = permguard_offline::volume::rings(
                &config,
                &held,
                opened.host_id(),
                None,
                &custodian,
                time,
            )
            .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
            let signer = rings
                .iter()
                .find(|ring| ring.id() == permguard_host_core::rings::HOST_OPERATIONS);
            let planner = Principal::Offline;
            let issued = sign_plan(
                signer.map(|ring| ring.as_ref() as &dyn PlanSigner),
                Issue {
                    kind: IDENTITY_RESET,
                    internal: IDENTITY_RESET,
                    stored_target: format!("{RESET_MODE}\n{bound}"),
                    target: opened.host_id().hyphenated(),
                    revision: opened.epoch(),
                    parameters: &[
                        ("mode", RESET_MODE),
                        ("memberships", bound.as_str()),
                        ("reason", plan.reason.as_str()),
                    ],
                    principal: &planner,
                },
                opened.host_id(),
                config
                    .assurance()
                    .requires(permguard_core::assurance::Control::OperationsDualControl),
                now,
            )
            .map_err(|refusal| {
                // A ring is given its first key by the server's start, which records it: never
                // here.
                let remedy = if signer.is_some() {
                    "start the server once, which activates the ring's first key and records it"
                } else {
                    "configure `operations.keys` in the server's configuration, \
                     `--server-config <file>`"
                };
                Failure::unavailable(format!("{}: {remedy}", refusal_text(&refusal)))
            })?;

            // The plans store the Operations API reads, approvals included; then the receipt file,
            // so a receipt the disk refuses records nothing; then the plan.
            let replay = open_plans(&held, &mutations, now)?;
            reserved.fill(&issued.envelope)?;
            let target = Some(format!("reset:{}", opened.host_id().hyphenated()));
            let recorded = mutations.run(
                Begin {
                    domain: identity::DOMAIN,
                    operation: identity::reset::RESET_PLAN,
                    action: identity::reset::AUDIT_RESET_PLANNED,
                    initiator: Initiator::System(INITIATOR.to_owned()),
                    request: None,
                    target: target.clone(),
                },
                |applying| {
                    replay
                        .plan(applying, issued.plan.clone())
                        .map_err(|refusal| Refused::Refused(refusal_text(&refusal)))?;
                    Ok(Applied {
                        revision: opened.epoch(),
                        target: target.clone(),
                        value: (),
                    })
                },
            );
            if let Err(error) = recorded {
                let _ = std::fs::remove_file(&out);
                return Err(Failure::unavailable(format!("recording the plan: {error}")));
            }
            plan.plan_id = issued.plan.plan_id.clone();
            plan.plan_digest = issued.plan_digest;
            plan.expires = permguard_host::api::rfc3339(issued.expires);
            plan.approvals_required = issued.approvals_required;
            trace.say(format!("plan receipt written to {}", out.display()));
            render(&plan, globals.output, trace)?;
            std::mem::forget(held);
        }
        ResetAction::Run { confirm_file } => {
            let held = claim(&volume, trace)?;
            let config = super::offline_ops::server_config_of(server_config)?;
            let custodian = custodian(&held, server_config)?;
            let suite = identity::suite_of(&held)
                .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
                .unwrap_or(identity::Suite::Ed25519Sha256V1);
            let provisioner = permguard_offline::volume::provisioner(&custodian, &held, suite)
                .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
            let time = std::sync::Arc::new(permguard_host::time::TimeGuard::system(
                config.time_max_clock_skew(),
            ));
            // A reset a crash interrupted is completed, whatever its plan: its rings too.
            if let Some(old) = identity::reset::marked(&held)
                .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
            {
                let rings = permguard_offline::volume::rings(
                    &config,
                    &held,
                    old,
                    None,
                    &custodian,
                    std::sync::Arc::clone(&time),
                )
                .map_err(|error| {
                    // Every ring the volume holds is retired, each under the custody the server
                    // configuration names (BUG-0360).
                    let hint = if server_config.is_none() {
                        ": pass --server-config, the server's configuration, so each ring opens \
                         under its custody"
                    } else {
                        ""
                    };
                    Failure::unavailable(format!("the key rings: {error:#}{hint}"))
                })?;
                let mutations = Mutations::open_offline_as(
                    &held,
                    permguard_host::membership::registry(),
                    permguard_core::build::VERSION,
                    None,
                )
                .map_err(|error| {
                    Failure::unavailable(format!("opening the mutation journal: {error}"))
                })?;
                let resumed = identity::reset::resume_run(
                    &mutations,
                    &held,
                    &provisioner,
                    &rings,
                    suite,
                    Initiator::System(INITIATOR.to_owned()),
                    now,
                )
                .map_err(|error| Failure::unavailable(format!("completing the reset: {error}")))?
                .ok_or_else(|| Failure::internal("the reset under way was completed meanwhile"))?;
                trace.say("an interrupted reset was completed".to_owned());
                render(&resumed_report(resumed, &rings), globals.output, trace)?;
                std::mem::forget(held);
                return Ok(());
            }
            let receipt = crate::confirm::read_bytes(
                confirm_file.as_deref(),
                "reset receipt",
                permguard_host::operations::plan::MAX_ENVELOPE_BYTES,
            )?;
            let opened = std::sync::Arc::new(
                open_identity(&held, server_config)?.with_provisioner(provisioner),
            );
            // One audit engine for the mutations and the checkpoints the reset seals (WP-4.9).
            let audit = std::sync::Arc::new(audit_offline(&held, &opened, Some(&time))?);
            let mutations = Mutations::open(
                &held,
                std::sync::Arc::clone(&audit)
                    as std::sync::Arc<dyn permguard_host::operations::mutation::Projection>,
                std::sync::Arc::clone(&time),
            )
            .map_err(|error| {
                Failure::unavailable(format!("opening the mutation journal: {error}"))
            })?;
            let store = open_members(&held)?;
            mutations
                .recover(&identity::Identities(&opened))
                .and_then(|_| recover_members(&mutations, &store))
                .map_err(|error| Failure::unavailable(format!("recovering: {error}")))?;

            // The receipt the plan step wrote, held in the plans store, neither run nor expired,
            // its approvals given; the volume as it bound it.
            let replay = open_plans(&held, &mutations, now)?;
            let planner = Principal::Offline;
            let plan = permguard_host::api::plans::held_plan(
                &replay,
                &planner,
                &receipt,
                opened.host_id(),
                now,
                &permguard_host::api::plans::Standing::offline(),
            )
            .map_err(|refusal| {
                Failure::usage(format!(
                    "--confirm-file {}: {}",
                    confirm_file
                        .as_deref()
                        .map(Path::display)
                        .map(|shown| shown.to_string())
                        .unwrap_or_default(),
                    refusal_text(&refusal)
                ))
            })?;
            let bound = plan
                .target
                .strip_prefix(RESET_MODE)
                .and_then(|rest| rest.strip_prefix('\n'));
            let (_, current) = reset_plan(&opened, &store, String::new());
            match bound {
                Some(bound)
                    if plan.kind == permguard_host::operations::plan::IDENTITY_RESET
                        && plan.operation == permguard_host::operations::plan::IDENTITY_RESET =>
                {
                    if plan.revision != opened.epoch() || bound != current {
                        return Err(Failure::usage(
                            "the identity or its memberships changed since the plan: plan again",
                        ));
                    }
                }
                _ => {
                    return Err(Failure::usage(
                        "--confirm-file is not an offline reset's receipt",
                    ));
                }
            }
            // Spent before anything changes: an interrupted reset completes without it.
            permguard_host::api::plans::consume_plan(&mutations, &replay, &planner, &plan)
                .map_err(|error| Failure::unavailable(format!("consuming the plan: {error}")))?;
            // Every ring the server composes: `host.operations` signs the manifests that end
            // the memberships this Host coordinates, and every ring retires with the identity.
            let rings = permguard_offline::volume::rings(
                &config,
                &held,
                opened.host_id(),
                Some(std::sync::Arc::clone(&opened)
                    as std::sync::Arc<dyn permguard_host::keys::ring::Binder>),
                &custodian,
                time,
            )
            .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
            let done = emergency(&store, &mutations, &opened, &rings, &audit, now, trace)?;
            render(&reset_report(&done, &rings), globals.output, trace)?;
            std::mem::forget(held);
        }
    }
    Ok(())
}

/// The offline emergency reset of `opened` (WP-4.1): the audit trails sealed under
/// `host.operations` first, then a new identity, every membership ended or orphaned. What
/// `reset run` and a `clone` restore run (WP-7.9).
pub(super) fn emergency(
    sides: &permguard_host::membership::Sides,
    mutations: &dyn permguard_host::operations::mutation::Engine,
    opened: &permguard_host::identity::Identity,
    rings: &[std::sync::Arc<permguard_host::keys::ring::Ring>],
    audit: &std::sync::Arc<permguard_host::audit::Engine>,
    now: u64,
    trace: &Trace,
) -> Result<permguard_host::membership::reset::Emergency, Failure> {
    use permguard_host::identity::IdentityError;
    // The trails sealed under `host.operations` before it retires with the identity: a
    // reset requires that recovery checkpoint, so a volume without the ring is refused
    // before the identity or a membership changes (WP-4.9).
    let signer = rings
        .iter()
        .find(|ring| ring.id() == permguard_host_core::rings::HOST_OPERATIONS)
        .ok_or_else(|| {
            Failure::unavailable(
                "no host.operations ring: a reset requires a recovery audit checkpoint; \
                 the identity and its memberships are unchanged, plan again",
            )
        })?;
    audit.seal_with(std::sync::Arc::clone(signer)
        as std::sync::Arc<
            dyn permguard_host::audit::checkpoint::CheckpointSigner,
        >);
    let evidence = || -> Result<(), String> {
        let sealed = audit.checkpoint_all().map_err(|error| error.to_string())?;
        trace.say(format!("{} audit checkpoint(s) sealed", sealed.len()));
        Ok(())
    };
    permguard_host::membership::reset::emergency(
        &sides.stores(),
        mutations,
        opened,
        rings,
        &Initiator::System(INITIATOR.to_owned()),
        now,
        &evidence,
    )
    .map_err(|error| match error {
        permguard_host::membership::reset::EmergencyError::Identity(MutationError::Refused(
            IdentityError::Refused(_),
        )) => Failure::usage(error),
        other => Failure::unavailable(other),
    })
}

/// What a reset a crash interrupted reports once `resumed` completed it, `rings` retired with
/// it: the memberships were settled before it began.
pub(super) fn resumed_report(
    resumed: permguard_host::identity::reset::Reset,
    rings: &[std::sync::Arc<permguard_host::keys::ring::Ring>],
) -> ResetReport {
    ResetReport {
        old_host_id: resumed.old_host_id.hyphenated(),
        host_id: resumed.host_id.hyphenated(),
        fingerprint: resumed.fingerprint,
        witness: resumed.witness,
        ended: Vec::new(),
        orphaned: Vec::new(),
        retired: retired_ids(rings),
    }
}

/// What a reset `done` reports, `rings` retired with it.
pub(super) fn reset_report(
    done: &permguard_host::membership::reset::Emergency,
    rings: &[std::sync::Arc<permguard_host::keys::ring::Ring>],
) -> ResetReport {
    ResetReport {
        old_host_id: done.reset.old_host_id.hyphenated(),
        host_id: done.reset.host_id.hyphenated(),
        fingerprint: done.reset.fingerprint.clone(),
        witness: done.reset.witness.clone(),
        ended: done
            .ended
            .iter()
            .map(|held| Uuid::from_bytes(held.request.membership_id).to_string())
            .collect(),
        orphaned: done
            .orphaned
            .iter()
            .map(|held| ResetOrphanedReport {
                membership_id: Uuid::from_bytes(held.request.membership_id).to_string(),
                coordinator: held.request.coordinator.host_id.hyphenated(),
                address: held.request.coordinator_address.clone(),
            })
            .collect(),
        retired: retired_ids(rings),
    }
}

/// The plans store of `held`, its operations a crash left open resolved.
pub(super) fn open_plans(
    held: &Volume,
    mutations: &Mutations,
    now: u64,
) -> Result<permguard_host::api::Replay, Failure> {
    let (replay, _) = permguard_host::api::replay::files::FileReplay::open(held, now)
        .map_err(|error| Failure::unavailable(format!("opening the plans: {error}")))?;
    let replay = permguard_host::api::Replay::new(std::sync::Arc::new(replay));
    mutations
        .recover(&replay)
        .map_err(|error| Failure::unavailable(format!("recovering the plans: {error}")))?;
    Ok(replay)
}

/// An audit engine on `held`, stamped with `identity`.
pub(super) fn audit_offline(
    held: &Volume,
    identity: &permguard_host::identity::Identity,
    time: Option<&std::sync::Arc<permguard_host::time::TimeGuard>>,
) -> Result<permguard_host::audit::Engine, Failure> {
    // The guard the command's other engines share, when it has one.
    let time = time.map_or_else(
        || {
            std::sync::Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            ))
        },
        std::sync::Arc::clone,
    );
    permguard_host::audit::Engine::open(
        held,
        permguard_host::membership::registry(),
        permguard_host::audit::Stamp {
            host_id: identity.host_id(),
            boot_id: identity.boot_id(),
            build: permguard_core::build::VERSION.to_owned(),
            config_revision: permguard_host::audit::config_revision(std::iter::empty()),
        },
        time,
        None,
    )
    .map_err(|error| Failure::unavailable(format!("opening the audit trails: {error}")))
}

#[derive(Serialize)]
struct IdentityReport {
    host_id: String,
    subject: String,
    epoch: u64,
    suite: &'static str,
    fingerprint: String,
    first_fingerprint: String,
    /// Printed at provisioning only: a witness read back from the volume it is meant to check
    /// checks nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    witness: Option<String>,
    /// Printed at provisioning: the custody the key was generated under, which the server's must
    /// be (WP-3.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    custody: Option<&'static str>,
    #[serde(skip)]
    provisioned: bool,
}

/// `host identity provision --server-config <file>` on the `postgresql-s3` backend (iteration
/// 03, WP-28.5): the identity made in the database, in the custody the configuration names, before
/// any instance starts; its witness printed once, as on a volume.
fn provision_shared(
    globals: &Globals,
    server_config: &Path,
    suite: &str,
    if_missing: bool,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_host::identity::{self, Home, Identity};
    use permguard_host_core::rings::HOST_IDENTITY;

    let suite = identity::Suite::from_name(suite).ok_or_else(|| {
        Failure::usage(format!(
            "`{suite}` is not a suite: pg-ed25519-sha256-v1 or pg-p256-sha256-v1"
        ))
    })?;
    let config = super::shared::shared_config(Some(server_config), ON_A_VOLUME)?;
    let shared = super::shared::open(&config)?;
    trace.say(format!("backend: {}", shared.backend));
    let held_already = || -> Result<ExitCode, Failure> {
        let report = JsonReport(serde_json::json!({
            "provisioned": false,
            "reason": "the database holds its identity already: its witness was printed when it was provisioned",
        }));
        render(
            &super::shared::answered(report, Some(&config)),
            globals.output,
            trace,
        )?;
        Ok(ExitCode::SUCCESS)
    };
    if if_missing
        && identity::provisioned_in(shared.identity.as_ref(), &shared.home)
            .map_err(|error| Failure::unavailable(format!("the identity: {error}")))?
            .is_some()
    {
        return held_already();
    }
    let secrets = permguard_offline::factories::secret_store_for(&config)
        .map_err(|error| Failure::usage(format!("the secret store: {error:#}")))?;
    let custodian = permguard_offline::keys::custodian_for(
        &config,
        secrets.as_deref(),
        &permguard_host::secrets::Witnesses::new(std::sync::Arc::clone(&shared.witnesses)),
    )
    .map_err(|error| Failure::usage(format!("the custody of the keys: {error:#}")))?;
    let now = permguard_core::time::unix_now();
    let provisioned = Identity::provision_in(
        std::sync::Arc::clone(&shared.identity),
        Home {
            id: shared.home,
            generation: 0,
        },
        |host_id| {
            custodian
                .provider(
                    HOST_IDENTITY,
                    *host_id,
                    std::sync::Arc::clone(&shared.identity_slots),
                    identity::stored_public_in(std::sync::Arc::clone(&shared.identity)),
                    suite,
                )
                .map(|(provider, _)| provider)
                .map_err(identity::IdentityError::from)
        },
        suite,
        now,
        now.saturating_mul(1000),
    );
    let opened = match provisioned {
        Ok(opened) => opened,
        // Another instance provisioned it between the read above and the hold this one waited
        // for: as if it had been there, the instances starting together (WP-29.1).
        Err(identity::IdentityError::Provisioned) if if_missing => return held_already(),
        Err(error @ identity::IdentityError::Provisioned) => return Err(Failure::usage(error)),
        Err(other) => return Err(Failure::unavailable(other)),
    };
    shared
        .offline_engine(
            permguard_host::membership::registry(),
            permguard_core::build::VERSION,
        )
        .map_err(Failure::unavailable)?
        .project(
            &permguard_core::AuditEvent::new(
                identity::AUDIT_PROVISIONED,
                permguard_core::Subject::System(INITIATOR),
            )
            .on(&opened.host_id().hyphenated()),
        )
        .map_err(|error| Failure::unavailable(format!("recording the provisioning: {error}")))?;
    let custody = custodian.custody_of(HOST_IDENTITY).as_str();
    render(
        &super::shared::answered(identity_report(&opened, true, Some(custody)), Some(&config)),
        globals.output,
        trace,
    )?;
    Ok(ExitCode::SUCCESS)
}

fn identity_report(
    identity: &permguard_host::identity::Identity,
    provisioned: bool,
    custody: Option<&'static str>,
) -> IdentityReport {
    IdentityReport {
        host_id: identity.host_id().hyphenated(),
        subject: identity.subject(),
        epoch: identity.epoch(),
        suite: identity.suite().name(),
        fingerprint: identity.fingerprint(),
        first_fingerprint: identity.first_fingerprint().to_owned(),
        witness: provisioned.then(|| identity.witness()),
        custody,
        provisioned,
    }
}

impl Report for IdentityReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        if self.provisioned {
            writeln!(out, "Host identity provisioned")?;
        }
        writeln!(out, "host_id           {}", self.host_id)?;
        writeln!(out, "subject           {}", self.subject)?;
        writeln!(out, "epoch             {}", self.epoch)?;
        writeln!(out, "suite             {}", self.suite)?;
        writeln!(out, "fingerprint       {}", self.fingerprint)?;
        writeln!(out, "first fingerprint {}", self.first_fingerprint)?;
        if let Some(witness) = &self.witness {
            writeln!(out, "witness           {witness}")?;
        }
        if let Some(custody) = self.custody {
            writeln!(out, "custody           {custody}")?;
        }
        if self.provisioned {
            writeln!(out)?;
            writeln!(
                out,
                "Keep the witness outside this volume and give it to the server as \
                 `host.identity.witness`: from the `production` profile up it is required, and a \
                 volume whose witness differs is refused."
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod wp_4_8_tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn the_independent_host_cli_vector_matches_the_closed_private_shapes() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/vectors/host-cli.json"
        )))
        .expect("the independent vector is JSON");
        let tasks: Vec<permguard_host_core::operations::membership::TaskView> =
            serde_json::from_value(vector["membership_tasks"].clone())
                .expect("the independent tasks have the closed non-empty shape");
        let narrow: permguard_host_core::operations::membership::NarrowView =
            serde_json::from_value(vector["membership_narrowing"].clone())
                .expect("the independent narrowing has the closed non-empty shape");
        let assurance: permguard_host_core::operations::membership::AssuranceOffer =
            serde_json::from_value(vector["assurance_result"].clone())
                .expect("the independent assurance result has approvals and evidence");

        assert!(!tasks.is_empty());
        assert_eq!(narrow.tasks, tasks);
        assert!(!assurance.approvals.is_empty());
        assert!(!assurance.evidence.is_empty());
        for (bytes, digest, shape) in [
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../contracts/vectors/host-cli-tasks.json"
                ))
                .as_slice(),
                "sha256:b52bb2c65a2ef1402be6a0e30748b192bbf6f5aa9fab606679e4479bbb298fc1",
                &vector["membership_tasks"],
            ),
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../contracts/vectors/host-cli-narrow.json"
                ))
                .as_slice(),
                "sha256:40ae5fb8f2e0da8cda987a9be7d931f2cf94047b7130e23bfc8bb8b0d90f8676",
                &vector["membership_narrowing"],
            ),
            (
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../contracts/vectors/host-cli-assurance-result.json"
                ))
                .as_slice(),
                "sha256:b2a0f2573f90d09b8c8c325cb5bd862f608fbd7ccd3656467f4eea6f1e62208d",
                &vector["assurance_result"],
            ),
        ] {
            assert_eq!(
                permguard_objects::digest::Digest::compute(bytes).to_string(),
                digest,
                "the independently generated fixture bytes stay exact"
            );
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(bytes).expect("fixture JSON"),
                *shape,
                "the standalone fixture and aggregate vector have one shape"
            );
        }
        for case in vector["coordinator_addresses"]
            .as_array()
            .expect("coordinator address cases")
        {
            let actual = match peer_address(case["administration"].as_str().expect("an admin URL"))
            {
                Ok(address) => address,
                Err(_) => panic!("the admin URL has a canonical peer URL"),
            };
            assert_eq!(actual, case["peer"].as_str().expect("a peer URL"));
        }
        for (name, malformed) in vector["unknown_nested_fields"]
            .as_object()
            .expect("the independent malformed cases")
        {
            let refused = match name.as_str() {
                "tasks_limits" => serde_json::from_value::<
                    Vec<permguard_host_core::operations::membership::TaskView>,
                >(malformed.clone())
                .is_err(),
                "narrowing_task" => serde_json::from_value::<
                    permguard_host_core::operations::membership::NarrowView,
                >(malformed.clone())
                .is_err(),
                "assurance_approval" | "assurance_evidence" => serde_json::from_value::<
                    permguard_host_core::operations::membership::AssuranceOffer,
                >(malformed.clone())
                .is_err(),
                other => panic!("an unknown malformed golden case `{other}`"),
            };
            assert!(refused, "the nested unknown field in `{name}` is refused");
        }
    }
}

#[cfg(test)]
mod about_tests {
    use super::{About, Takes};

    fn about(host: Option<&str>, space: Option<&str>) -> About {
        About::parse(host, space).unwrap_or_else(|failure| panic!("{}", failure.message))
    }

    const HOST: &str = "permguard://cluster.local/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";
    const SPACE: &str =
        "permguard://cluster.local/global/local-region/platform/control-plane/billing";

    /// `req1-iam-community.md` APIs (a call to the Operations API carries a token for what it is
    /// about), D-WP41-5: `--host` names a Host, `--space` a Plane, one at most; the token is asked
    /// for the one named, a space before the Host.
    #[test]
    fn a_call_is_about_the_host_or_one_of_its_spaces() {
        let host = about(Some(HOST), None);
        assert_eq!(
            host.resource().map(ToString::to_string).as_deref(),
            Some(HOST)
        );
        let space = about(None, Some(SPACE));
        assert_eq!(
            space.resource().map(ToString::to_string).as_deref(),
            Some(SPACE)
        );
        assert!(about(None, None).resource().is_none());

        for (host, space) in [
            (Some(SPACE), None),
            (None, Some(HOST)),
            (Some(HOST), Some(SPACE)),
            (Some("not-an-identifier"), None),
        ] {
            let Err(refused) = About::parse(host, space) else {
                panic!("{host:?} {space:?} refused");
            };
            assert_eq!(
                refused.status,
                crate::failure::EXIT_USAGE,
                "{}",
                refused.message
            );
        }
    }

    /// D-WP41-5, D-WP41-6: a command about a space refuses `--host`, one about the Host refuses
    /// `--space`, an offline one refuses both.
    #[test]
    fn each_command_takes_what_it_is_about() {
        let host = about(Some(HOST), None);
        let space = about(None, Some(SPACE));
        assert!(space.only("host members approve", Takes::Space).is_ok());
        assert!(host.only("host members approve", Takes::Space).is_err());
        assert!(host.only("host status", Takes::Host).is_ok());
        assert!(space.only("host status", Takes::Host).is_err());
        assert!(host.only("host keys", Takes::Either).is_ok());
        assert!(space.only("host keys", Takes::Either).is_ok());
        assert!(host.only("host holds", Takes::Neither).is_err());
        assert!(space.only("host holds", Takes::Neither).is_err());
        assert!(About::default().only("host holds", Takes::Neither).is_ok());
    }

    /// `host members control`: a replace is the Host's and may name which of its spaces, a release
    /// is the Host's alone; every other command refuses the two together.
    #[test]
    fn a_control_replace_names_the_host_and_its_space() {
        use crate::args::{HostAction, MemberControlAction, MembersAction};
        let control = |action| HostAction::Members {
            action: MembersAction::Control { action },
        };
        let replace = control(MemberControlAction::Replace {
            reason: "moved".to_owned(),
            drain_timeout: None,
            abandon_unshipped: false,
        });
        let release = control(MemberControlAction::Release {
            reason: "moved".to_owned(),
        });
        let both = About::read(Some(HOST), Some(SPACE))
            .unwrap_or_else(|failure| panic!("{}", failure.message));
        let (host, space) = (about(Some(HOST), None), about(None, Some(SPACE)));
        let (command, taken) = super::takes(&replace);
        for named in [&both, &host, &space] {
            assert!(named.only(command, taken).is_ok(), "{named:?}");
        }
        let (command, taken) = super::takes(&release);
        assert!(host.only(command, taken).is_ok());
        for named in [&both, &space] {
            assert!(named.only(command, taken).is_err(), "{named:?}");
        }
        for taken in [Takes::Host, Takes::Space, Takes::Either, Takes::Neither] {
            assert!(both.only("host status", taken).is_err(), "{taken:?}");
        }
    }
}
