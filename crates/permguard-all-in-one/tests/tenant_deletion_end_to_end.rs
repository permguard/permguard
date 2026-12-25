// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Deleting a tenant end to end through memberships (`req1-iam-community.md` Tenants on the
//! volume, deleting a tenant, steps 1 to 6; Tenants; SEC-039; D-885).
//!
//! Three Hosts, each a process on a volume of its own: the first runs the Platform and Authority
//! Planes and the Control Plane `billing`; the two others each run a replica of the Data Plane
//! `billing-dp-01`, which joins `billing` at start inside a grant on the tenant's native
//! resources. The tenant is fenced `deleting`, its zone deleted; one replica cleans up and
//! acknowledges while in its membership, the other is stopped and excluded on its own barrier,
//! `stopped`, which revokes no membership; it comes back, cleans up and is listed cleaned. Only
//! then are the grant and its memberships revoked, and no participant leaves the list for it; the
//! Control Plane's `gc tenant` leaves the tombstone; once no assignment names the tenant, the
//! Authority Plane's `gc tenant` revokes its tokens and removes its identities.

#![allow(clippy::expect_used)]

mod support;

use std::path::Path;

use support::hosts::{self, ADMINISTRATOR, AUTHORITY, Cli, PREFIX, Scratch};

const BILLING: &str = "permguard://cluster.local/global/default/control-plane/billing";
const DATA_PLANE: &str = "permguard://cluster.local/global/default/data-plane/billing-dp-01";
const TENANT: &str = "0198f2aa-0000-7000-8000-0000000000e1";
/// The test the offline command lines run in.
const OFFLINE: &str = "an_offline_command_line_in_a_process_of_its_own";

#[test]
fn an_offline_command_line_in_a_process_of_its_own() {
    hosts::offline_entry();
}

/// The participant of `fence` on the Host `host_id`.
fn participant<'a>(fence: &'a serde_json::Value, host_id: &str) -> Option<&'a serde_json::Value> {
    fence["participants"]
        .as_array()?
        .iter()
        .find(|participant| participant["host_id"] == host_id)
}

/// The memberships the Control Plane's Host coordinates for the Data Plane, as its recovery
/// principal lists them.
fn memberships(cli: &Cli, operations: u16) -> Vec<serde_json::Value> {
    let listed = cli.host(operations, &["host", "members", "list", "--space", BILLING]);
    assert_eq!(listed.status, 0, "{}", listed.said);
    listed.report["members"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|member| member["member"]["identifier"] == DATA_PLANE)
        .collect()
}

/// The directories of `tenant` in the Data Plane's space on the volume `dir`.
fn tenant_directories(dir: &Path) -> Vec<std::path::PathBuf> {
    let space = permguard_host::spaces::space_at(dir, permguard_core::identifier::Kind::DataPlane)
        .expect("the space registry reads")
        .expect("the Data Plane's space");
    let root = dir.join(space.directory());
    ["data/tenants", "secrets/tenants"]
        .iter()
        .map(|under| root.join(under).join(TENANT))
        .filter(|path| path.exists())
        .collect()
}

/// What [`deleting`] leaves for the step that follows: the three Hosts' volumes, the Control
/// Plane's Host and the replica in its membership running, the other stopped.
struct Deletion {
    cli: Cli,
    operations: [u16; 3],
    billing: u16,
    grant: String,
    staying: hosts::Running,
    leaving_id: String,
    _control: hosts::Running,
    first: std::path::PathBuf,
    second: std::path::PathBuf,
    third: std::path::PathBuf,
    scratch: Scratch,
}

impl Deletion {
    /// A command line toward the Control Plane `billing`, as the administrator.
    fn toward(&self, args: &[&str]) -> hosts::Answered {
        self.cli.toward(BILLING, self.billing, args)
    }

    /// The same, as the identity whose credential is `tls/<stem>.pem` of the first volume.
    fn toward_as(&self, stem: &str, args: &[&str]) -> hosts::Answered {
        let endpoint = format!("https://localhost:{}", self.billing);
        let mut line = vec!["--control-plane", BILLING, "--control-endpoint", &endpoint];
        line.extend(args);
        self.cli.as_identity(stem, &line)
    }

    /// The tenant's fence, as `tenants fence status` prints it.
    fn fence(&self) -> serde_json::Value {
        let status = self.toward(&["tenants", "fence", "status", TENANT]);
        assert_eq!(status.status, 0, "{}", status.said);
        status.report["fence"].clone()
    }
}

/// The assignments that name the tenant toward its Control Plane: the Data Plane's member
/// permission, and the administrator's of its memberships.
fn naming_the_tenant() -> [String; 3] {
    [
        format!("data-plane-member@plane/control/tenant/{TENANT}/profile/native/*"),
        format!("membership-manager@plane/control/tenant/{TENANT}/*"),
        format!("membership.read@plane/control/tenant/{TENANT}/*"),
    ]
}

/// The deletion of the module's documentation up to step 4, in `tag`'s scratch directory: the
/// tenant fenced `deleting` and its zone deleted, the replica in its membership cleaned, the other
/// stopped before the deletion began and pending. Under `operations.dual_control` on the Control
/// Plane's Host when `dual_control`.
fn deleting(tag: &str, dual_control: bool) -> Deletion {
    let scratch = Scratch::new(tag);
    let (first, second, third) = (
        scratch.volume("control"),
        scratch.volume("replica-1"),
        scratch.volume("replica-2"),
    );
    let (platform, authority, billing, peer) = (
        hosts::free_port(),
        hosts::free_port(),
        hosts::free_port(),
        hosts::free_port(),
    );
    let operations = [hosts::free_port(), hosts::free_port(), hosts::free_port()];
    let authority_url = format!("https://localhost:{authority}");
    let control_config = |planes: &str, control: bool| {
        let host = hosts::host_config(
            operations[0],
            control.then_some(peer),
            planes,
            &support::platform(platform, &authority_url, &support::SHARED),
        );
        let host = if dual_control {
            host.replace(
                "assurance:\n  profile: development\n",
                "assurance:\n  profile: development\n  added_controls: [operations.dual_control]\n",
            )
        } else {
            host
        };
        format!(
            "{}authorityPlane:\n  public:\n    {}\n{}",
            host,
            hosts::public(authority, "authority-plane", "none", "    "),
            if control {
                format!(
                    "controlPlane:\n{}",
                    hosts::control_plane("billing", billing)
                )
            } else {
                String::new()
            }
        )
    };
    // The first start provisions the local authority; the recovery principal, the
    // administrator's certificate, is committed offline, the Host stopped.
    std::fs::write(
        first.join("config.yml"),
        control_config("[platform, authority]", false),
    )
    .expect("written");
    hosts::start(&first).stop();
    hosts::bootstrap(OFFLINE, &first, &first.join("tls/administrator.pem"));
    hosts::issue_credential(&first, &first, "billing", BILLING);
    std::fs::write(
        first.join("config.yml"),
        control_config("[platform, authority, control]", true),
    )
    .expect("written");
    let control = hosts::start(&first);
    let cli = Cli {
        first: first.clone(),
        platform,
    };

    // The permissions of the specification's table: every Host enrolls at the Control Plane, the Data
    // Plane joins it on the tenant's native resources, and the administrator manages its zones,
    // fences, grants and memberships, and deletes the tenant at the Authority Plane.
    let [member, manager, reader] = naming_the_tenant();
    let delete_here = format!("gc.manage@plane/authority/tenant/{TENANT}");
    cli.attach(
        &format!("{PREFIX}/host/"),
        BILLING,
        &["hosts.enroll@plane/control/*"],
    );
    cli.attach(DATA_PLANE, BILLING, &[&member]);
    cli.attach(
        ADMINISTRATOR,
        BILLING,
        &["zone-manager@plane/control/*", &manager, &reader],
    );
    cli.attach(
        ADMINISTRATOR,
        AUTHORITY,
        &["authority-admin@plane/authority", &delete_here],
    );
    let toward = |args: &[&str]| cli.toward(BILLING, billing, args);
    let fence = || {
        let status = toward(&["tenants", "fence", "status", TENANT]);
        assert_eq!(status.status, 0, "{}", status.said);
        status.report["fence"].clone()
    };

    // A zone of the tenant, and a grant on its native resources the Data Plane joins under, its
    // task mirroring the zone.
    let created = toward(&["zones", "create", "payroll", "--tenant", TENANT]);
    assert_eq!(created.status, 0, "{}", created.said);
    let zone = created.report["zone"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the zone's id")
        .to_owned();
    let tasks = scratch.0.join("mirror.json");
    let selector = format!("plane/control/tenant/{TENANT}/profile/native/*");
    hosts::mirror_tasks(
        &tasks,
        &format!("plane/control/tenant/{TENANT}/profile/native/zone/{zone}/*"),
    );
    let granted = cli.host(
        operations[0],
        &[
            "host",
            "members",
            "grants",
            "--space",
            BILLING,
            "create",
            "--prefix",
            DATA_PLANE,
            "--selector",
            &selector,
            "--tasks",
            tasks.to_str().expect("UTF-8"),
            "--approval",
            "automatic",
            "--auto-approve-limit",
            "4",
            "--expires",
            "2099-01-01T00:00:00Z",
        ],
    );
    assert_eq!(granted.status, 0, "{}", granted.said);
    let grant = granted.report["grant"]["grant_id"]
        .as_str()
        .expect("the grant's id")
        .to_owned();

    // Two replicas of the Data Plane, each a Host of its own under the same authority.
    let replica = |dir: &Path, operations: u16| {
        hosts::share_authority(&first, dir);
        hosts::issue_credential(&first, dir, "billing-dp-01", DATA_PLANE);
        std::fs::write(
            dir.join("config.yml"),
            format!(
                "{}dataPlane:\n{}",
                hosts::host_config(
                    operations,
                    None,
                    "[data]",
                    &hosts::platform_reader(platform)
                ),
                hosts::data_plane("billing-dp-01", hosts::free_port(), peer, BILLING),
            ),
        )
        .expect("written");
    };
    replica(&second, operations[1]);
    replica(&third, operations[2]);
    let staying = hosts::start(&second);
    let leaving = hosts::start(&third);
    let (_, staying_id) = hosts::host_of(&second);
    let (_, leaving_id) = hosts::host_of(&third);
    let logs = [first.as_path(), second.as_path(), third.as_path()];

    // Each replica joins at start, inside the grant, and mirrors the tenant's resources: a
    // participant of its fence, each by its own session.
    hosts::wait_until(
        &logs,
        "both replicas in their memberships, participants",
        || {
            let held = fence();
            participant(&held, &staying_id).is_some() && participant(&held, &leaving_id).is_some()
        },
    );
    let joined = memberships(&cli, operations[0]);
    assert_eq!(joined.len(), 2, "one membership a replica: {joined:?}");
    assert!(joined.iter().all(|member| member["status"] == "active"));

    // The second replica stops: an absence, before the deletion begins.
    leaving.stop();
    // Step 1: fenced `deleting`. Steps 2 and 3: the zone deleted; the replica in its membership
    // acknowledges the fence, cleans up and acknowledges its cleanup, for itself only. The fence
    // is not in force, the stopped replica not having acknowledged it, and the deletion stays
    // `pending` on it.
    let fenced = toward(&["tenants", "fence", TENANT, "--state", "deleting"]);
    assert_eq!(fenced.status, 0, "{}", fenced.said);
    let deleted = toward(&["zones", "delete", &zone, "--tenant", TENANT]);
    assert_eq!(deleted.status, 0, "{}", deleted.said);
    hosts::wait_until(&logs, "the staying replica cleaned", || {
        participant(&fence(), &staying_id).is_some_and(|held| held["cleanup"] == "cleaned")
    });
    assert!(
        tenant_directories(&second).is_empty(),
        "the staying replica removed the tenant's directories"
    );
    let held = fence();
    assert_eq!(held["deletion"], "pending", "{held}");
    assert_eq!(held["in_force"], false, "{held}");
    let absent = participant(&held, &leaving_id).expect("listed");
    assert_eq!(absent["cleanup"], "pending", "{held}");
    assert_eq!(absent["acknowledged_generation"], 0, "{held}");
    Deletion {
        cli,
        operations,
        billing,
        grant,
        staying,
        leaving_id,
        _control: control,
        first,
        second,
        third,
        scratch,
    }
}

#[cfg(unix)]
#[test]
fn sec_039_a_tenant_is_deleted_through_its_memberships_end_to_end() {
    let Deletion {
        cli,
        operations,
        billing,
        grant,
        staying,
        leaving_id,
        _control,
        first,
        second,
        third,
        scratch,
    } = deleting("tenant-deletion", false);
    let logs = [first.as_path(), second.as_path(), third.as_path()];
    let toward = |args: &[&str]| cli.toward(BILLING, billing, args);
    let fence = || {
        let status = toward(&["tenants", "fence", "status", TENANT]);
        assert_eq!(status.status, 0, "{}", status.said);
        status.report["fence"].clone()
    };
    let plan_file = scratch.0.join("tenant.plan");
    let plan = |space: Option<&str>| {
        let _ = std::fs::remove_file(&plan_file);
        let mut line = vec![
            "gc",
            "tenant",
            "plan",
            "--tenant",
            TENANT,
            "--out",
            plan_file.to_str().expect("UTF-8"),
        ];
        if let Some(space) = space {
            line.extend(["--space", space]);
        }
        cli.host(operations[0], &line)
    };
    let refused = plan(None);
    assert_eq!(refused.code, "deletion_incomplete", "{}", refused.said);

    // Step 4: the stopped replica excluded on its own barrier, `stopped`, which revokes no
    // membership: the deletion is out of service, both memberships still active.
    let excluded = toward(&[
        "tenants",
        "fence",
        "exclude",
        TENANT,
        "--data-plane",
        DATA_PLANE,
        "--host",
        &leaving_id,
        "--barrier",
        "stopped",
    ]);
    assert_eq!(excluded.status, 0, "{}", excluded.said);
    let held = fence();
    assert_eq!(held["deletion"], "out_of_service", "{held}");
    assert_eq!(held["in_force"], true, "{held}");
    assert_eq!(
        participant(&held, &leaving_id).expect("listed")["cleanup"],
        "excluded"
    );
    let joined = memberships(&cli, operations[0]);
    assert_eq!(joined.len(), 2);
    assert!(
        joined.iter().all(|member| member["status"] == "active"),
        "an exclusion revokes no membership: {joined:?}"
    );

    // The excluded replica comes back: it serves none of the tenant's zones before it holds the
    // fence, then cleans up, acknowledges, and is listed cleaned.
    let leaving = hosts::start(&third);
    hosts::wait_until(&logs, "the replica back cleaned", || {
        participant(&fence(), &leaving_id).is_some_and(|held| held["cleanup"] == "cleaned")
    });
    assert!(
        tenant_directories(&third).is_empty(),
        "the replica back removed the tenant's directories"
    );

    // Step 5, last: the grant revoked, and every membership under it; no participant leaves the
    // list because its membership ended.
    let revoked = cli.host(
        operations[0],
        &[
            "host", "members", "grants", "--space", BILLING, "revoke", &grant,
        ],
    );
    assert_eq!(revoked.status, 0, "{}", revoked.said);
    hosts::wait_until(&logs, "both memberships revoked", || {
        memberships(&cli, operations[0])
            .iter()
            .all(|member| member["status"] == "revoked")
    });
    let held = fence();
    assert_eq!(
        held["participants"].as_array().map(Vec::len),
        Some(2),
        "{held}"
    );

    // Step 6: the Control Plane's `gc tenant`, under the recovery principal, leaves the tombstone.
    let planned = plan(None);
    assert_eq!(planned.status, 0, "{}", planned.said);
    let ran = cli.host(
        operations[0],
        &[
            "gc",
            "tenant",
            "run",
            "--confirm-file",
            plan_file.to_str().expect("UTF-8"),
        ],
    );
    assert_eq!(ran.status, 0, "{}", ran.said);
    assert_eq!(fence()["deletion"], "deleted");
    let refused = toward(&["zones", "create", "again", "--tenant", TENANT]);
    assert_eq!(refused.code, "tenant_deleted", "{}", refused.said);

    // The tenant's identities and tokens at the Authority Plane (D-885), under the deletion's
    // permission on that tenant alone, which reaches no fixed one: refused while an assignment
    // names it, the Data Plane's member permission and the administrator's own on the tenant.
    let refused = plan(Some(AUTHORITY));
    assert_eq!(refused.code, "deletion_incomplete", "{}", refused.said);
    for fixed in ["application", "administration"] {
        let _ = std::fs::remove_file(&plan_file);
        let refused = cli.host(
            operations[0],
            &[
                "gc",
                "tenant",
                "plan",
                "--tenant",
                fixed,
                "--space",
                AUTHORITY,
                "--out",
                plan_file.to_str().expect("UTF-8"),
            ],
        );
        assert_eq!(refused.code, "forbidden", "{fixed}: {}", refused.said);
    }
    // Step 5's assignments that name the tenant detached: the Data Plane keeps its member
    // permission on the tenants it still serves, the administrator its permission on every
    // tenant's zones.
    cli.attach(
        DATA_PLANE,
        BILLING,
        &["data-plane-member@plane/control/tenant/application/profile/native/*"],
    );
    let [member, manager, reader] = naming_the_tenant();
    cli.detach_assignment(DATA_PLANE, BILLING, &member);
    cli.detach_assignment(ADMINISTRATOR, BILLING, &manager);
    cli.detach_assignment(ADMINISTRATOR, BILLING, &reader);
    let planned = plan(Some(AUTHORITY));
    assert_eq!(planned.status, 0, "{}", planned.said);
    let ran = cli.host(
        operations[0],
        &[
            "gc",
            "tenant",
            "run",
            "--space",
            AUTHORITY,
            "--confirm-file",
            plan_file.to_str().expect("UTF-8"),
        ],
    );
    assert_eq!(ran.status, 0, "{}", ran.said);
    let authority_space =
        permguard_host::spaces::space_at(&first, permguard_core::identifier::Kind::AuthorityPlane)
            .expect("the space registry reads")
            .expect("the Authority Plane's space");
    assert!(
        !first
            .join(authority_space.directory())
            .join("data/tenants")
            .join(TENANT)
            .exists(),
        "no identity or token of the tenant is kept"
    );
    staying.stop();
    leaving.stop();
}

/// SEC-038, SEC-039 (`req1-iam-community.md` Tenants: `ExcludeDataPlane`, under
/// `operations.dual_control` the `plan` of a `stopped` barrier; Tenants on the volume, step 4;
/// D-880, D-1096): under dual control a stopped replica is excluded only through a second
/// principal, end to end. The administrator alone is refused `plan_approvals_missing`, the
/// exclusion planned and nothing excluded; it cannot approve its own plan; `lucia`, another
/// administrator holding `tenants.fence`, approves it and cannot run it herself; the
/// administrator's exclusion sent again with the plan runs once, the fence recording who planned
/// it and who approved it, and revokes no membership.
#[cfg(unix)]
#[test]
fn sec_038_sec_039_a_stopped_exclusion_under_dual_control_takes_a_second_principal_end_to_end() {
    let world = deleting("tenant-deletion-dual-control", true);
    let lucia = format!("{PREFIX}/authority-plane/tenants/administration/identity/lucia");
    hosts::issue_credential(&world.first, &world.first, "lucia", &lucia);
    world
        .cli
        .attach(&lucia, BILLING, &["zone-manager@plane/control/*"]);
    let exclude = |plan: Option<&str>| -> Vec<String> {
        let mut line = vec![
            "tenants",
            "fence",
            "exclude",
            TENANT,
            "--data-plane",
            DATA_PLANE,
            "--host",
            world.leaving_id.as_str(),
            "--barrier",
            "stopped",
        ];
        line.extend(plan.map(|plan| ["--plan", plan]).into_iter().flatten());
        line.into_iter().map(str::to_owned).collect()
    };
    fn sent(line: &[String]) -> Vec<&str> {
        line.iter().map(String::as_str).collect()
    }

    // The administrator alone: planned, refused, nothing excluded.
    let alone = world.toward(&sent(&exclude(None)));
    assert_eq!(alone.code, "plan_approvals_missing", "{}", alone.said);
    let plan = alone
        .said
        .split("plan ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the refusal names the plan")
        .to_owned();
    let pending = participant(&world.fence(), &world.leaving_id)
        .expect("listed")
        .clone();
    assert_eq!(pending["cleanup"], "pending", "{pending}");

    // The planner approves nothing of its own, nor runs it before another principal approved.
    let own = world.toward(&["tenants", "fence", "approve", TENANT, &plan]);
    assert_eq!(own.code, "plan_self_approval", "{}", own.said);
    let early = world.toward(&sent(&exclude(Some(&plan))));
    assert_eq!(early.code, "plan_approvals_missing", "{}", early.said);

    // Another principal approves; it cannot run the planner's plan itself.
    let approved = world.toward_as("lucia", &["tenants", "fence", "approve", TENANT, &plan]);
    assert_eq!(approved.status, 0, "{}", approved.said);
    let stranger = world.toward_as("lucia", &sent(&exclude(Some(&plan))));
    assert_eq!(stranger.code, "plan_unknown", "{}", stranger.said);

    // The planner runs it: excluded on its own barrier, the plan recorded whole and consumed.
    let excluded = world.toward(&sent(&exclude(Some(&plan))));
    assert_eq!(excluded.status, 0, "{}", excluded.said);
    let held = world.fence();
    let replica = participant(&held, &world.leaving_id).expect("listed");
    assert_eq!(replica["cleanup"], "excluded", "{held}");
    let recorded = replica.to_string();
    assert!(
        recorded.contains("identity/administrator") && recorded.contains("identity/lucia"),
        "who planned it and who approved it: {held}"
    );
    assert_eq!(held["deletion"], "out_of_service", "{held}");
    let again = world.toward(&sent(&exclude(Some(&plan))));
    assert_eq!(again.code, "plan_unknown", "run once: {}", again.said);
    let joined = memberships(&world.cli, world.operations[0]);
    assert_eq!(joined.len(), 2, "{joined:?}");
    assert!(
        joined.iter().all(|member| member["status"] == "active"),
        "an exclusion revokes no membership: {joined:?}"
    );
}
