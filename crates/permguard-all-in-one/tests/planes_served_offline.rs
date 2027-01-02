// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Which Planes a configuration serves, decided in two places that must agree: the server asks each
//! Plane it registered, and an offline command, which registers none, asks the owners of the tables
//! of the shared backend (`1-architecture/8` The schema, by owner). One that said more than the
//! other would leave an operator with tables the start does not find, or with tables nobody reads.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use permguard_core::ProductIdentity;
use permguard_host_postgres_s3::OwnerOf;
use permguard_server::plane::{PlaneModule, PlaneServer, addresses_for_plane, build_settings};

#[path = "../../permguard-cli/tests/support/credential.rs"]
mod credential;

/// The Planes of the all-in-one server, in the order it registers them.
fn modules() -> [Box<dyn PlaneModule>; 6] {
    [
        permguard_platform_plane_server::module(),
        permguard_authority_plane_server::module(),
        permguard_audit_plane_server::module(),
        permguard_control_plane_server::module(),
        permguard_data_plane_server::module(),
        permguard_inventory_plane_server::module(),
    ]
}

/// The Planes a start on `file` serves that keep tables on the shared backend, or why it is refused.
fn of_the_server(file: &Path) -> Result<Vec<&'static str>, String> {
    let mut server = PlaneServer::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        build_settings("0.0.0-test"),
    );
    for module in modules() {
        let addresses = addresses_for_plane(module.id()).expect("the Plane's addresses");
        server = server.with_plane(module, addresses);
    }
    // The start's own checks and its own selection: one that stopped leaving a dormant Plane out
    // of either answers otherwise here.
    let app = server.compose();
    let config = app.config(file).map_err(|error| format!("{error:#}"))?;
    let mut served: Vec<&str> = app
        .planes_run(&config)
        .into_iter()
        .filter(|plane| {
            let mut owners = permguard_cli::backend::OWNERS.iter();
            owners.any(|owner| owner.schema.scope == *plane)
        })
        .collect();
    served.sort_unstable();
    Ok(served)
}

/// The Planes whose tables an offline command works on, with the same `file`.
fn of_an_offline_command(file: &Path) -> Vec<&'static str> {
    let config = permguard_server::offline::config("0.0.0-test", Some(file))
        .expect("the configuration as an offline command reads it");
    let owners = permguard_host_postgres_s3::served(&config, permguard_cli::backend::OWNERS)
        .expect("the owners served");
    // The capabilities they need come with them: no start selects one.
    let mut served: Vec<&str> = owners
        .iter()
        .filter(|owner| matches!(owner.of, OwnerOf::Plane { .. }))
        .map(|owner| owner.schema.scope)
        .collect();
    served.sort_unstable();
    served
}

/// A configuration file below `dir`.
fn written(dir: &Path, text: &str) -> PathBuf {
    let file = dir.join("config.yml");
    let text = format!("development_mode: true\nassurance:\n  profile: development\n{text}");
    std::fs::write(&file, text).expect("the configuration file");
    file
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-planes-served-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the directory");
    dir
}

const AUDIT: (&str, &str) = ("auditPlane", "audit-plane/main");
const INVENTORY: (&str, &str) = ("inventoryPlane", "inventory-plane/main");
const AUTHORITY: (&str, &str) = ("authorityPlane", "authority-plane");

/// The sections of `planes`, dormant without a listener, each with its credential below `dir` and
/// `addresses` for its public listeners, and the Platform Plane they read the partition from.
fn listeners(dir: &Path, planes: &[(&str, &str)], addresses: &str) -> String {
    const ROOT: &str = "permguard://cluster.local/global/local-region/platform";
    let sections = planes.iter().map(|(section, plane)| {
        let files = dir.join(section);
        std::fs::create_dir_all(&files).expect("the directory");
        let credential = credential::section_of(&format!("{ROOT}/{plane}"), &files);
        format!("{section}:\n{credential}  public:\n{addresses}")
    });
    format!(
        "{}platform:\n  anchor: {}\n  identifier: {ROOT}/platform-plane\n  \
         url: https://localhost:11443\n",
        sections.collect::<String>(),
        dir.join("auditPlane/ca.pem").display()
    )
}

/// Every way a configuration says whether a Plane is served.
#[test]
fn an_offline_command_serves_the_planes_the_server_does() {
    let all = "runtime:\n  planes: [authority, audit, inventory, control, data]\n";
    let dir = scratch("sections");
    let listener = |addresses: &str| listeners(&dir, &[AUTHORITY, AUDIT, INVENTORY], addresses);
    // The start refuses an Authority Plane that serves gRPC alone, having no issuer then.
    let but_authority = |addresses: &str| listeners(&dir, &[AUDIT, INVENTORY], addresses);
    let http = "    http: { addr: 127.0.0.1:8443 }\n";
    let grpc = "    grpc: { addr: 127.0.0.1:8443 }\n";
    let http_off = "    http: { enabled: false, addr: 127.0.0.1:8443 }\n";
    let grpc_off = "    grpc: { enabled: false, addr: 127.0.0.1:8444 }\n";
    let mut wrong = Vec::new();
    let everyone = &["audit", "authority", "control", "inventory"][..];
    let all_but_authority = &["audit", "control", "inventory"][..];
    for (name, sections, expected) in [
        ("no-listener", String::new(), &["control"][..]),
        (
            "no-address",
            listener("    http: { enabled: true }\n"),
            &["control"],
        ),
        ("http", listener(http), everyone),
        ("grpc", but_authority(grpc), all_but_authority),
        ("http-off", listener(http_off), &["control"]),
        ("grpc-off", listener(grpc_off), &["control"]),
        (
            "both-off",
            listener(&format!("{http_off}{grpc_off}")),
            &["control"],
        ),
        (
            "http-off-grpc-on",
            but_authority(&format!("{http_off}{grpc}")),
            all_but_authority,
        ),
        (
            "grpc-off-http-on",
            listener(&format!("{http}{grpc_off}")),
            everyone,
        ),
        (
            "lists",
            "controlPlane:\n  - public: { http: { addr: 127.0.0.1:6443 } }\n  \
             - public: { http: { addr: 127.0.0.1:6444 } }\n\
             dataPlane:\n  - public: { http: { addr: 127.0.0.1:7443 } }\n  \
             - public: { http: { addr: 127.0.0.1:7444 } }\n"
                .to_owned(),
            &["control"],
        ),
    ] {
        let file = written(&dir, &format!("{all}{sections}"));
        for (who, served) in [
            ("the server", of_the_server(&file)),
            ("offline", Ok(of_an_offline_command(&file))),
        ] {
            if served.as_deref() != Ok(expected) {
                wrong.push(format!("{name}: {who} serves {served:?}, not {expected:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");

    // `runtime.planes` selects: a Plane left out is not served, whatever its section says.
    let file = written(
        &dir,
        &format!("runtime:\n  planes: [audit, data]\n{}", listener(http)),
    );
    assert_eq!(of_the_server(&file).as_deref(), Ok(&["audit"][..]));
    assert_eq!(of_an_offline_command(&file), ["audit"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the environment says wins over the file, for both: run by
/// [`an_offline_command_reads_the_environment_as_the_server_does`] in a process of its own.
#[test]
#[ignore = "run by an_offline_command_reads_the_environment_as_the_server_does"]
fn child_under_an_environment() {
    let dir = scratch("environment");
    let listening = listeners(&dir, &[AUDIT, INVENTORY], "    http: { enabled: true }\n");
    let file = written(
        &dir,
        &format!("runtime:\n  planes: [control, data]\n{listening}"),
    );
    let server = of_the_server(&file).expect("the configuration");
    let offline = of_an_offline_command(&file);
    let _ = std::fs::remove_dir_all(&dir);
    println!("served: {server:?} {offline:?}");
}

#[test]
fn an_offline_command_reads_the_environment_as_the_server_does() {
    let ran = std::process::Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "child_under_an_environment",
            "--ignored",
            "--nocapture",
        ])
        .env("PERMGUARD_RUNTIME_PLANES", "authority,audit,inventory")
        .env("PERMGUARD_AUDIT_PLANE_GRPC_ADDR", "127.0.0.1:9443")
        .env("PERMGUARD_INVENTORY_PLANE_HTTP_ENABLED", "false")
        .env("PERMGUARD_INVENTORY_PLANE_HTTP_ADDR", "127.0.0.1:10443")
        .output()
        .expect("the test binary runs");
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(ran.status.success(), "{said}");
    assert!(said.contains(r#"served: ["audit"] ["audit"]"#), "{said}");
}
