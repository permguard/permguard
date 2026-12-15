// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard restore reconcile` (`req1-iam-community.md` Restore and clone): each space a `dr`
//! restore left awaiting it, its security mutations past the snapshot replayed from its trails at
//! the Audit Plane, the server stopped.
//!
//! ```text
//! Audit Plane   the Host's trails (`audit hosts <host_id>`), each of an awaiting space exported,
//!               at the active Audit Plane and at each one of its `history`, through the handovers
//! judged        restore::reconcile: verified by their seals with the Host's keys, S+1 … S+n proved
//! applied       one operation of the mutation transaction per space: every mutation once, the
//!               counter raised to the watermark, the space settled in the marker
//! ```
//!
//! | Outcome              | The space                                                              |
//! | -------------------- | ---------------------------------------------------------------------- |
//! | proved               | `reconciled`: its Plane serves at its next start                        |
//! | not proved           | still awaiting: a missing number, a fork, a trail without its checkpoint |
//! | `recovery_uncertain` | still awaiting, unless `--accept-risk` names why and `--operator` who: then `risk_accepted`, a new epoch opened, never shown as reconciled |
//!
//! The export is read with the configured credential, which holds `audit.read` on
//! `plane/audit/*`: a token of the Audit Plane, never one of the Plane being restored.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;

use permguard_core::authz::Resource;
use permguard_core::codes;
use permguard_core::identifier::{Kind, Tenant};
use permguard_core::security::{MutationRegistry, SecuritySeq};
use permguard_host::audit::checkpoint::Keys;
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{
    Applied, Applying, Begin, Failure as Refused, Mutations,
};
use permguard_host::restore::reconcile::{self, Exported, Numbered, Outcome, Segment};
use permguard_host::restore::{self, Awaiting, Settled, Settlement, VolumeRestore};
use permguard_host::spaces::{Space, SpaceStore as _, VolumeSpaces};
use permguard_host::storage::volume::Volume;

use super::host::{audit_offline, hold, open_identity, render_json, volume_of};
use super::offline_ops::config_of;
use crate::args::Globals;
use crate::failure::Failure;
use crate::trace::Trace;

/// What reconcile answers of one space.
#[derive(Debug, Serialize)]
struct SpaceReport {
    plane_id: String,
    identifier: String,
    /// `reconciled`, `risk_accepted`, `not_ready` or `recovery_uncertain`.
    state: &'static str,
    /// The last `security_seq` it holds once settled, `<epoch>.<number>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    watermark: Option<String>,
    /// The security mutations replayed.
    replayed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
}

/// The trails of the Host at the Audit Planes, by the space that wrote them and their name.
type Fetched = BTreeMap<(String, String), Vec<Segment>>;

/// `restore reconcile`.
pub fn reconcile_command(
    globals: &Globals,
    server_config: Option<&Path>,
    keys: &[PathBuf],
    accept_risk: Option<String>,
    operator: Option<String>,
    trace: &Trace,
) -> Result<(), Failure> {
    let accepting = match (accept_risk, operator) {
        (None, None) => None,
        (Some(reason), Some(operator))
            if !reason.trim().is_empty() && !operator.trim().is_empty() =>
        {
            Some((reason, operator))
        }
        _ => {
            return Err(Failure::usage(
                "--accept-risk names why completeness could not be proved, and --operator who \
                 confirms it: both, or neither",
            ));
        }
    };
    let config = config_of(server_config)?;
    if accepting.is_some()
        && config.assurance().profile() == permguard_core::assurance::AssuranceProfile::Regulated
    {
        return Err(Failure::usage(
            "under `regulated` accepting the risk of a restore takes `operations.dual_control`, \
             which no offline command gives: it is refused",
        ));
    }
    let volume = volume_of(globals)?;
    let held = hold(&volume, trace)?;
    let store = VolumeRestore(&held);
    let marker = permguard_host::restore::RestoreStore::load(&store)
        .map_err(Failure::unavailable)?
        .filter(|marker| marker.mode == restore::Mode::Dr)
        .ok_or_else(|| {
            Failure::usage("the volume was not restored as `dr`: no space awaits reconcile")
        })?;
    let waiting: Vec<Awaiting> = marker
        .awaiting
        .iter()
        .filter(|space| marker.awaits(space.plane_id))
        .copied()
        .collect();
    if waiting.is_empty() {
        trace.say("every space the restore left awaiting is settled");
        render_json(&Vec::<SpaceReport>::new(), globals, trace)?;
        return Ok(());
    }
    let spaces = VolumeSpaces::new(&held)
        .load()
        .map_err(Failure::unavailable)?
        .unwrap_or_default();
    let host_id = permguard_host::identity::files::host_id_of(&held)
        .map_err(|error| Failure::unavailable(format!("reading the Host identity: {error}")))?
        .ok_or_else(|| Failure::unavailable("the volume holds no Host identity"))?;
    let keys = host_keys(&held, keys)?;
    let fetched = fetch(globals, &host_id, &waiting, trace);

    // The mutation transaction, its records in the Host's trail; the identity opened as a restore
    // run opens it, its `BOOT` put back, since the next start takes a new one.
    let found_boot = restore::previous_boot(&held).map_err(Failure::unavailable)?;
    let opened = open_identity(&held, server_config)?;
    if let Some(found) = &found_boot {
        restore::put_back_boot(&held, found).map_err(Failure::unavailable)?;
    }
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    let audit = Arc::new(audit_offline(&held, &opened, Some(&time))?);
    let mutations = Mutations::open(
        &held,
        Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>,
        Arc::clone(&time),
    )
    .map_err(|error| Failure::unavailable(format!("opening the mutation journal: {error}")))?;

    let mut reports = Vec::new();
    let mut marker = marker;
    for awaiting in waiting {
        let space = spaces
            .iter()
            .find(|space| space.plane_id() == awaiting.plane_id)
            .cloned()
            .ok_or_else(|| {
                Failure::unavailable(format!(
                    "the space {} awaits reconcile and the registry does not hold it",
                    awaiting.plane_id
                ))
            })?;
        let outcome = match &fetched {
            Err(why) => Outcome::Uncertain(why.clone()),
            Ok(fetched) => {
                let known = reconcile::known_trails(held.root(), awaiting.plane_id)
                    .map_err(Failure::unavailable)?;
                let exported: Vec<Exported> = fetched
                    .iter()
                    .filter(|((plane_id, _), _)| *plane_id == awaiting.plane_id.to_string())
                    .map(|((_, name), segments)| Exported {
                        name: name.clone(),
                        segments: segments.clone(),
                    })
                    .collect();
                reconcile::reconcile(
                    awaiting.plane_id,
                    host_id,
                    awaiting.last,
                    &known,
                    &exported,
                    &keys,
                )
            }
        };
        let report =
            |state: &'static str, watermark: Option<SecuritySeq>, replayed, why| SpaceReport {
                plane_id: awaiting.plane_id.to_string(),
                identifier: space.identifier().to_string(),
                state,
                watermark: watermark.map(|seq| seq.to_string()),
                replayed,
                why,
            };
        let now = permguard_core::time::unix_now();
        match outcome {
            Outcome::Proved {
                mutations: proved,
                watermark,
            } => {
                let replay = Replay::of(&held, &space, &proved)?;
                let settled = Settled {
                    plane_id: awaiting.plane_id,
                    settlement: Settlement::Reconciled,
                    watermark,
                    at: now,
                    by: super::host::INITIATOR.to_owned(),
                };
                marker = settle(
                    &mutations,
                    &store,
                    &marker,
                    settled,
                    Initiator::System(super::host::INITIATOR.to_owned()),
                    |applying| replay.apply(applying, now),
                    None,
                )?;
                trace.say(format!(
                    "{}: {} security mutations replayed, reconciled to {}",
                    space.identifier(),
                    proved.len(),
                    watermark.map_or_else(|| "none".to_owned(), |seq| seq.to_string())
                ));
                reports.push(report("reconciled", watermark, proved.len(), None));
            }
            Outcome::NotReady(why) => {
                reports.push(report(
                    codes::client::NOT_READY,
                    awaiting.last,
                    0,
                    Some(why),
                ));
            }
            Outcome::Uncertain(why) => match &accepting {
                None => reports.push(report("recovery_uncertain", awaiting.last, 0, Some(why))),
                Some((reason, operator)) => {
                    // The next epoch opens at 1, its first record naming the last number held.
                    let opened = awaiting
                        .last
                        .unwrap_or(SecuritySeq::FIRST)
                        .next_epoch()
                        .ok_or_else(|| Failure::unavailable("the space's epochs are spent"))?;
                    let crossed = awaiting.last.map_or(0, SecuritySeq::number);
                    let settled = Settled {
                        plane_id: awaiting.plane_id,
                        settlement: Settlement::RiskAccepted {
                            reason: reason.clone(),
                        },
                        watermark: Some(opened),
                        at: now,
                        by: operator.clone(),
                    };
                    marker = settle(
                        &mutations,
                        &store,
                        &marker,
                        settled,
                        Initiator::Principal {
                            name: operator.clone(),
                            issuer: None,
                        },
                        |_| Ok(()),
                        Some((opened, crossed, reason.as_str())),
                    )?;
                    reports.push(report("risk_accepted", Some(opened), 0, Some(why)));
                }
            },
        }
    }
    drop(mutations);
    drop(held);
    let unsettled: Vec<String> = reports
        .iter()
        .filter(|report| {
            report.state == codes::client::NOT_READY || report.state == "recovery_uncertain"
        })
        .map(|report| {
            format!(
                "{} {}: {}",
                report.identifier,
                report.state,
                report.why.as_deref().unwrap_or_default()
            )
        })
        .collect();
    render_json(&reports, globals, trace)?;
    if !unsettled.is_empty() {
        return Err(Failure::unavailable(format!(
            "{}: {}",
            restore::RESTORE_NOT_RECONCILED,
            unsettled.join("; ")
        )));
    }
    Ok(())
}

/// The Host's `host.operations` keys the trails are verified with: the volume's own and the rings
/// an identity reset retired, and each key document kept apart that `--keys` names.
fn host_keys(held: &Volume, documents: &[PathBuf]) -> Result<Keys, Failure> {
    let mut keys = permguard_host::audit::verify::volume_keys(held.host().path())
        .map_err(Failure::unavailable)?;
    for path in documents {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
        let read = Keys::from_document(&text)
            .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
        keys.absorb(read, &path.display().to_string());
    }
    Ok(keys)
}

/// Every trail of the awaiting spaces the Audit Planes hold, exported whole: at the active one,
/// then at each of its `history`. The active one not answering leaves every space uncertain; one
/// of the `history` not answering is judged where a handover names it.
fn fetch(
    globals: &Globals,
    host_id: &[u8; 16],
    waiting: &[Awaiting],
    trace: &Trace,
) -> Result<Fetched, String> {
    let planes = super::audit::audit_planes(globals, trace)
        .map_err(|failure| format!("the Audit Plane cannot be reached: {}", failure.message))?;
    let host = permguard_host::identity::record::uuid_text(host_id);
    let spaces: Vec<String> = waiting
        .iter()
        .map(|space| space.plane_id.to_string())
        .collect();
    let mut fetched = Fetched::new();
    for (index, (identifier, client)) in planes.iter().enumerate() {
        let answered = client.hosts(Some(&host), None).and_then(|view| {
            let mut trails = Vec::new();
            for trail in view["trails"].as_array().cloned().unwrap_or_default() {
                let Some(plane_id) = trail["plane_id"].as_str() else {
                    continue;
                };
                if !spaces.iter().any(|space| space == plane_id) {
                    continue;
                }
                let resource = trail["resource"].as_str().unwrap_or_default().to_owned();
                let tenant = Resource::parse(&resource)
                    .ok()
                    .and_then(|parsed| parsed.tenant())
                    .unwrap_or(Tenant::Administration);
                let digest = trail["digest"].as_str().unwrap_or_default().to_owned();
                let export = client.export(&tenant.to_string(), &digest)?;
                trails.push((plane_id.to_owned(), trail, export));
            }
            Ok(trails)
        });
        let trails = match answered {
            Ok(trails) => trails,
            Err(failure) if index == 0 => {
                return Err(format!(
                    "the Audit Plane {identifier} did not answer: {}",
                    failure.detail
                ));
            }
            Err(failure) => {
                trace.say(format!(
                    "the Audit Plane {identifier}, before the active one, did not answer: {}",
                    failure.detail
                ));
                continue;
            }
        };
        for (plane_id, trail, export) in trails {
            let name = format!(
                "{}:{}",
                trail["class"].as_str().unwrap_or_default(),
                trail["resource"].as_str().unwrap_or_default()
            );
            let decode = |items: &serde_json::Value, field: &str| -> Result<Vec<Vec<u8>>, String> {
                items
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .map(|item| {
                        URL_SAFE_NO_PAD
                            .decode(item[field].as_str().unwrap_or_default())
                            .map_err(|error| format!("an export of `{name}`: {error}"))
                    })
                    .collect()
            };
            fetched
                .entry((plane_id, name.clone()))
                .or_default()
                .push(Segment {
                    audit_plane: identifier.clone(),
                    records: decode(&export["records"], "record")?,
                    seals: decode(&export["checkpoints"], "envelope")?,
                });
        }
    }
    Ok(fetched)
}

/// Settles `settled` in one operation of the mutation transaction: `apply` replays the space's
/// mutations, the space's counter is raised to the watermark, a space settled as `risk_accepted`
/// writes the first record of the epoch it opens, and the marker records it, last.
fn settle(
    mutations: &Mutations,
    store: &VolumeRestore<'_>,
    marker: &restore::Marker,
    settled: Settled,
    initiator: Initiator,
    apply: impl Fn(&Applying<'_>) -> Result<(), String>,
    opening: Option<(SecuritySeq, u64, &str)>,
) -> Result<restore::Marker, Failure> {
    let next = marker.settle(settled.clone()).map_err(Failure::internal)?;
    let target = Some(restore::reconcile_target(settled.plane_id));
    mutations
        .run(
            Begin {
                domain: restore::DOMAIN,
                operation: restore::RECONCILE,
                action: restore::AUDIT_RECONCILED,
                initiator,
                request: None,
                target: target.clone(),
            },
            |applying: &Applying<'_>| {
                apply(applying).map_err(Refused::Refused)?;
                if let Some(watermark) = settled.watermark {
                    mutations
                        .continue_security_seq(
                            applying.operation_id(),
                            &settled.plane_id,
                            watermark,
                        )
                        .map_err(Refused::Refused)?;
                }
                if let Some((opened, crossed, reason)) = opening {
                    let space = settled.plane_id.to_string();
                    let facts = [
                        ("plane_id", permguard_core::audit::Fact::Text(&space)),
                        (
                            "security_epoch",
                            permguard_core::audit::Fact::Uint(opened.epoch()),
                        ),
                        (
                            "security_number",
                            permguard_core::audit::Fact::Uint(opened.number()),
                        ),
                        (
                            reconcile::CROSSED_EPOCH,
                            permguard_core::audit::Fact::Uint(opened.epoch() - 1),
                        ),
                        (
                            reconcile::CROSSED_NUMBER,
                            permguard_core::audit::Fact::Uint(crossed),
                        ),
                        ("reason", permguard_core::audit::Fact::Text(reason)),
                    ];
                    mutations
                        .project(
                            &permguard_core::audit::AuditEvent::new(
                                restore::AUDIT_RISK_ACCEPTED,
                                permguard_core::audit::Subject::System("restore"),
                            )
                            .in_space(*settled.plane_id.as_bytes())
                            .with_facts(&facts),
                        )
                        .map_err(Refused::Refused)?;
                }
                permguard_host::restore::RestoreStore::store(store, &next)
                    .map_err(Refused::Indeterminate)?;
                Ok(Applied {
                    revision: settled.watermark.map_or(0, SecuritySeq::number),
                    target: target.clone(),
                    value: (),
                })
            },
        )
        .map_err(|error| Failure::unavailable(format!("settling the space: {error:?}")))?;
    Ok(next)
}

/// The mutations of one space, decoded by the types its Plane registers, ready to be written back.
enum Replay {
    Authority {
        state: permguard_authority_plane::replay::State,
        mutations: Vec<permguard_authority_plane::security::Mutation>,
    },
    Registrations {
        store: permguard_host::membership::registration::store::VolumeRegistrations,
        changes: Vec<permguard_host::membership::registration::registrar::Change>,
    },
}

impl Replay {
    /// Decodes `proved` for `space`: a record no registered type decodes is a gap, refused.
    fn of(held: &Volume, space: &Space, proved: &[Numbered]) -> Result<Self, Failure> {
        let gap = |gap: permguard_core::security::Gap| {
            Failure::unavailable(format!(
                "{}: {gap}: {}",
                space.identifier(),
                restore::RESTORE_NOT_RECONCILED
            ))
        };
        let records = proved.iter().flat_map(|mutation| &mutation.records);
        match space.kind() {
            Kind::AuthorityPlane => {
                let mut registry = MutationRegistry::default();
                permguard_authority_plane::security::register(&mut registry)
                    .map_err(Failure::internal)?;
                let mutations = records
                    .map(|record| {
                        registry.decode(&record.action, 1, &reconcile::replay_bytes(record))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(gap)?;
                Ok(Self::Authority {
                    state: authority_state(held, space)?,
                    mutations,
                })
            }
            _ => {
                let mut registry = MutationRegistry::default();
                permguard_host::membership::registration::registrar::register(&mut registry)
                    .map_err(Failure::internal)?;
                let changes = records
                    .map(|record| {
                        registry.decode(&record.action, 1, &reconcile::replay_bytes(record))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(gap)?;
                Ok(Self::Registrations {
                    store:
                        permguard_host::membership::registration::store::VolumeRegistrations::new(
                            held.root(),
                            space.plane_id(),
                        ),
                    changes,
                })
            }
        }
    }

    /// Writes every mutation back, in order, inside the operation `applying` names.
    fn apply(&self, applying: &Applying<'_>, now: u64) -> Result<(), String> {
        match self {
            Self::Authority { state, mutations } => {
                for mutation in mutations {
                    permguard_authority_plane::replay::apply(
                        state,
                        Some(applying),
                        mutation.clone(),
                        now,
                    )?;
                }
                Ok(())
            }
            Self::Registrations { store, changes } => {
                use permguard_host::membership::registration::registrar::RegistrationStore as _;
                if changes.is_empty() {
                    return Ok(());
                }
                let mut registry = store.load()?;
                let expected = registry.revision;
                for change in changes {
                    change.apply(&mut registry)?;
                }
                registry.revision = expected + 1;
                store.store(expected, &registry)
            }
        }
    }
}

/// The Authority Plane's state in its space on the volume, opened as `authority rights
/// bootstrap` opens it.
fn authority_state(
    held: &Volume,
    space: &Space,
) -> Result<permguard_authority_plane::replay::State, Failure> {
    use permguard_authority_plane::state::files::FileTable;
    use permguard_host::storage::Dir;

    let dir = held
        .root()
        .join(space.directory())
        .join(permguard_host::spaces::DATA);
    let dir = Dir::open(&dir)
        .map_err(|error| Failure::unavailable(format!("{}: {error}", dir.display())))?;
    let options = held.journal_options(permguard_host::storage::journal::Options::default());
    let opened = |what: &str, error: &dyn std::fmt::Display| {
        Failure::unavailable(format!("opening the {what}: {error}"))
    };
    Ok(permguard_authority_plane::replay::State {
        accounts: permguard_authority_plane::accounts::files::FileAccounts::open(&dir, options)
            .map_err(|error| opened("accounts", &error))?
            .0,
        rights: FileTable::open(&dir, permguard_authority_plane::rights::DIRECTORY, options)
            .map_err(|error| opened("rights", &error))?
            .0,
        moves: FileTable::open(
            &dir,
            permguard_authority_plane::rights::MOVES_DIRECTORY,
            options,
        )
        .map_err(|error| opened("moves", &error))?
        .0,
        authorities: FileTable::open(
            &dir,
            permguard_authority_plane::authorities::DIRECTORY,
            options,
        )
        .map_err(|error| opened("authorities", &error))?
        .0,
        revocations: FileTable::open(
            &dir,
            permguard_authority_plane::revocations::DIRECTORY,
            options,
        )
        .map_err(|error| opened("revocations", &error))?
        .0,
        successions: FileTable::open(
            &dir,
            permguard_authority_plane::successions::DIRECTORY,
            options,
        )
        .map_err(|error| opened("successions", &error))?
        .0,
    })
}
