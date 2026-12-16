// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every configuration file this workspace ships, read the way the binaries
//! read it.
//!
//! A shipped configuration is documentation that runs: an operator copies it
//! and expects it to start. Nothing checked these before, which is how a
//! `sync` block came to sit at the top level — parsed by nobody, silently
//! never read. So each file is parsed here, its plane sections are turned into
//! settings exactly as a plane does at startup, and what it declares about
//! mirroring is checked for shape.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use permguard_core::ConfigFile;
use permguard_server::plane::settings::{
    PlaneSettingKeys, SETTING_CONTROL_HTTP_ADDR, SETTING_DATA_HTTP_ADDR, mirror_local,
    plane_settings, producer_keys,
};

/// Every `config.*.yml` beside the server crates of the Authority, Control and Data Planes and the
/// all-in-one, and the template of the partition's Platform, Audit and Inventory Planes, whose
/// local files run beside the others on one machine, on ports of their own.
fn shipped() -> Vec<PathBuf> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crates directory is above this one")
        .to_path_buf();
    let mut files = Vec::new();
    for crate_name in [
        "permguard-authority-plane",
        "permguard-control-plane",
        "permguard-data-plane",
        "permguard-all-in-one",
    ] {
        let directory = crates.join(crate_name);
        for entry in std::fs::read_dir(&directory).expect("the crate directory is readable") {
            let path = entry.expect("the entry is readable").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned();
            if name.starts_with("config.") && name.ends_with(".yml") {
                files.push(path);
            }
        }
    }
    for crate_name in [
        "permguard-platform-plane",
        "permguard-audit-plane",
        "permguard-inventory-plane",
    ] {
        files.push(crates.join(crate_name).join("config.template.yml"));
    }
    files.sort();
    assert!(
        files.len() >= 30,
        "the crates ship every environment, plus the Dogwood variant: {files:?}"
    );

    files
}

#[test]
fn every_shipped_configuration_parses() {
    for path in shipped() {
        let file = ConfigFile::load(&path).unwrap_or_else(|error| {
            panic!("{} does not parse: {error:#}", path.display());
        });
        // The typed settings are what the file layer contributes; a value of the
        // wrong shape is refused here rather than at the first request.
        let _ = file.settings();
    }
}

#[test]
fn every_shipped_configuration_uses_the_canonical_role_ports() {
    use permguard_core::config::{SETTING_ADMIN_ADDR, SETTING_TELEMETRY_ADDR};

    for path in shipped() {
        for (setting_name, role, expected) in [
            (SETTING_TELEMETRY_ADDR, "Server Host", "5443"),
            (SETTING_ADMIN_ADDR, "Host listener", "5444"),
            (SETTING_CONTROL_HTTP_ADDR, "Control Plane", "6443"),
            (SETTING_DATA_HTTP_ADDR, "Data Plane", "7443"),
        ] {
            let Some(address) = setting(&path, setting_name) else {
                continue;
            };
            assert_eq!(
                address.rsplit_once(':').map(|(_, port)| port),
                Some(expected),
                "{} does not follow the {role} port convention",
                path.display()
            );
        }
    }
}

#[test]
fn shipped_mtls_profiles_multiplex_each_plane_on_one_role_port() {
    let mut profiles = 0;
    let mut planes = 0;

    for path in shipped() {
        let name = path.file_name().and_then(|name| name.to_str());
        if !matches!(
            name,
            Some("config.local-mtls.yml" | "config.docker-mtls.yml")
        ) {
            continue;
        }
        profiles += 1;

        let file = ConfigFile::load(&path).expect("the mTLS profile parses");
        for section in ["controlPlane", "dataPlane"] {
            let Some(value) = file.section(section) else {
                continue;
            };
            let public = value.get("public").expect("a plane has a public block");
            let http = public.get("http").expect("the mTLS profile enables HTTP");
            let grpc = public.get("grpc").expect("the mTLS profile enables gRPC");

            assert_eq!(
                http.get("addr"),
                grpc.get("addr"),
                "{} splits {section} across role ports",
                path.display()
            );
            assert_eq!(
                http.get("tls"),
                grpc.get("tls"),
                "{} gives one listener two TLS policies",
                path.display()
            );
            planes += 1;
        }
    }

    // The Authority Plane's callers hold keys and tokens, never certificates: no mTLS profile.
    assert_eq!(
        profiles, 6,
        "local and Docker mTLS profile per server crate that takes certificates"
    );
    assert_eq!(
        planes, 8,
        "one plane in each standalone profile and two in all-in-one"
    );
}

#[test]
fn every_plane_section_turns_into_the_settings_a_plane_reads() {
    for path in shipped() {
        let file = ConfigFile::load(&path).expect("the file parses");
        for (section, keys) in [
            ("controlPlane", PlaneSettingKeys::CONTROL),
            ("dataPlane", PlaneSettingKeys::DATA),
        ] {
            let Some(value) = file.section(section) else {
                continue;
            };
            let settings = plane_settings(value, keys).unwrap_or_else(|error| {
                panic!(
                    "the `{section}` section of {} is not what a plane reads: {error:#}",
                    path.display()
                );
            });
            assert!(
                !settings.is_empty(),
                "the `{section}` section of {} contributes nothing",
                path.display()
            );
        }
    }
}

#[test]
fn what_a_configuration_says_about_mirroring_is_well_shaped_and_in_the_right_place() {
    for path in shipped() {
        let file = ConfigFile::load(&path).expect("the file parses");

        // Mirroring is the data plane's own business, so it is declared inside
        // `dataPlane`. At the top level it would be read by nothing.
        assert!(
            file.section("mirrors").is_none(),
            "{} declares `mirrors` at the top level: it belongs under `dataPlane`",
            path.display()
        );

        let Some(value) = file.section("dataPlane") else {
            continue;
        };
        // No shipped file names the retired server list (WP-7.7): it would stop the start.
        mirror_local(value).unwrap_or_else(|error| {
            panic!(
                "the sync block of {} does not start: {error:#}",
                path.display()
            );
        });
    }
}

#[test]
fn a_data_plane_configuration_says_where_its_policies_come_from() {
    // Every environment answers the same question — "where do the policies come from here?" — so
    // every data-plane configuration declares its `mirrors` block: the source is its Host's
    // memberships (WP-7.7), never a URL.
    let mut examined = 0;
    for path in shipped() {
        let name = path.to_string_lossy();
        if !name.contains("permguard-data-plane") || name.ends_with("config.template.yml") {
            continue;
        }
        let file = ConfigFile::load(&path).expect("the file parses");
        let value = file
            .section("dataPlane")
            .expect("a data plane configures its plane");
        assert!(
            value.get("mirrors").is_some(),
            "{} says nothing about where its policies come from",
            path.display()
        );
        mirror_local(value).expect("the sync block starts");
        examined += 1;
    }
    assert_eq!(examined, 8, "every environment beside the template");
}

/// One commented example, uncommented: the lines it would contribute if an operator used it.
///
/// A shipped configuration is mostly examples, and an example is documentation that *claims* to
/// run. Stripping one `# ` from a block's YAML lines is exactly what an operator does to it, so
/// that is what is done here — prose keeps its own `#` and stays a comment.
fn uncommented(lines: &[&str], from: usize, to: usize) -> Vec<String> {
    let mut out: Vec<String> = lines.iter().map(|line| (*line).to_owned()).collect();
    let mut written = Vec::new();
    for line in &lines[from..to] {
        let indent = line.len() - line.trim_start().len();
        let body = line.trim_start();
        let Some(rest) = body.strip_prefix('#') else {
            written.push((*line).to_owned());
            continue;
        };
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        let trimmed = rest.trim_start();
        // A YAML line, an inner comment, or a blank keeps its place; prose is dropped, because an
        // operator uncommenting a block does not uncomment the paragraph explaining it.
        let is_yaml = trimmed.starts_with('#')
            || trimmed.starts_with("- ")
            || trimmed.split_once(':').is_some_and(|(key, after)| {
                !key.is_empty()
                    && key
                        .chars()
                        .all(|held| held.is_ascii_alphanumeric() || held == '_' || held == '-')
                    && (after.is_empty() || after.starts_with(' '))
            });
        if trimmed.is_empty() || is_yaml {
            written.push(format!("{}{rest}", " ".repeat(indent)));
        }
    }
    out.splice(from..to, written);

    out
}

/// Whether a comment run is an example rather than a paragraph.
///
/// An example opens a block: somewhere in it is a line that is nothing but a key and a colon —
/// `events:`, `retention:`, `pull:`. Prose does not do that, and the distinction matters because
/// half of what is in these files is prose *about* the examples.
fn introduces_a_block(run: &[&str]) -> bool {
    run.iter().any(|line| {
        let body = line.trim_start().trim_start_matches('#').trim();

        body.strip_suffix(':').is_some_and(|key| {
            !key.is_empty()
                && key.starts_with(|held: char| held.is_ascii_lowercase())
                && key
                    .chars()
                    .all(|held| held.is_ascii_alphanumeric() || held == '_' || held == '-')
        })
    })
}

/// Every commented example in a shipped configuration would parse if an operator used it.
///
/// # What this is actually about
///
/// These files are read far more often than they are run, and most of what is in them is commented
/// out. An example indented under the wrong section is invisible to every check that only parses
/// what is *active*: it reads correctly, it is copied by an operator, and it fails at a startup
/// that happens somewhere else — or, worse, it lands somewhere that accepts it and is read by
/// nobody.
///
/// So each block is uncommented, one at a time, and the result is put through the same loader a
/// binary uses. An example that would not start is not documentation; it is a trap.
#[test]
fn every_commented_example_would_start_if_an_operator_used_it() {
    let mut examined = 0;
    for path in shipped() {
        let text = std::fs::read_to_string(&path).expect("the file is readable");
        let lines: Vec<&str> = text.lines().collect();

        let mut at = 0;
        while at < lines.len() {
            if !lines[at].trim_start().starts_with('#') || lines[at].starts_with('#') {
                at += 1;
                continue;
            }
            // An indented comment run: a block nested inside a section, which is where an example
            // lives. A run at the left margin is the file's own prose.
            let mut end = at;
            while end < lines.len()
                && (lines[end].trim().is_empty() || lines[end].trim_start().starts_with('#'))
            {
                end += 1;
            }
            if !introduces_a_block(&lines[at..end]) {
                // Prose, not an example. A paragraph explaining a setting is not a setting, and
                // uncommenting one would be asserting that English parses as YAML.
                at = end;
                continue;
            }
            let variant = uncommented(&lines, at, end).join("\n");
            let scratch = std::env::temp_dir().join(format!(
                "permguard-example-{}-{at}.yml",
                path.file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("config")
            ));
            std::fs::write(&scratch, &variant).expect("the variant is written");

            let file = ConfigFile::load(&scratch).unwrap_or_else(|error| {
                panic!(
                    "the example at {}:{} does not parse when it is used: {error:#}\n{variant}",
                    path.display(),
                    at + 1
                );
            });
            let _ = file.settings();
            for (section, keys) in [
                ("controlPlane", PlaneSettingKeys::CONTROL),
                ("dataPlane", PlaneSettingKeys::DATA),
            ] {
                let Some(value) = file.section(section) else {
                    continue;
                };
                plane_settings(value, keys).unwrap_or_else(|error| {
                    panic!(
                        "the example at {}:{} is not what a plane reads once used: {error:#}",
                        path.display(),
                        at + 1
                    );
                });
            }
            let _ = std::fs::remove_file(&scratch);
            examined += 1;
            at = end;
        }
    }
    assert!(
        examined > 24,
        "the shipped configurations carry more examples than this: {examined}"
    );
}

/// One setting's value in a shipped file, as the loader produces it.
fn setting(path: &Path, name: &str) -> Option<String> {
    let file = ConfigFile::load(path).expect("the file parses");
    let mut found = file
        .settings()
        .into_iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value);
    if found.is_none() {
        for (section, keys) in [
            ("controlPlane", PlaneSettingKeys::CONTROL),
            ("dataPlane", PlaneSettingKeys::DATA),
        ] {
            let Some(value) = file.section(section) else {
                continue;
            };
            if let Some(held) = plane_settings(value, keys)
                .expect("the section is what a plane reads")
                .into_iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value)
            {
                found = Some(held);
            }
        }
    }

    found
}

/// A configuration named `-dogwood` turns the interfaces on, and every other one leaves them off.
///
/// # What this is actually about
///
/// The provisional interfaces are off everywhere by default, which is right and which also means
/// nothing in the shipped set exercises them. So one variant per crate turns them on, and it is
/// worth exactly as much as it is actually different from the file it was copied from: a variant
/// that quietly reverted to the defaults would still parse, still ship, and still be recommended in
/// the documentation as the way to see the interface work.
///
/// The other half of the assertion matters just as much. An experimental contract that crept into
/// an ordinary environment's file would be a deployment accepting an unstable shape because a
/// default moved, which is the thing the switch exists to prevent.
#[test]
fn the_dogwood_variants_are_the_only_shipped_configurations_that_turn_it_on() {
    use permguard_core::config::{
        SETTING_EVENT_STORE_ENABLED, SETTING_EVENTS_ENABLED, SETTING_EXPERIMENTAL_DOGWOOD,
    };

    let mut variants = 0;
    for path in shipped() {
        let name = path.to_string_lossy().into_owned();
        let dogwood = setting(&path, SETTING_EXPERIMENTAL_DOGWOOD);
        let is_variant = name.ends_with("config.local-experimental.yml");

        assert_eq!(
            dogwood.as_deref(),
            Some(if is_variant { "true" } else { "false" }),
            "{} says `experimental.dogwood.enabled: {dogwood:?}`",
            path.display()
        );
        if !is_variant {
            continue;
        }
        variants += 1;

        // And the plane's own half of the gate, for whichever planes this file configures. Both
        // are needed: one without the other is refused at startup.
        let file = ConfigFile::load(&path).expect("the file parses");
        let has_data = file.section("dataPlane").is_some();
        if has_data {
            assert_eq!(
                setting(&path, SETTING_EVENTS_ENABLED).as_deref(),
                Some("true"),
                "{} accepts the contract and keeps no history",
                path.display()
            );
        }
        if name.contains("permguard-control-plane") {
            let control = file
                .section("controlPlane")
                .expect("the standalone control plane configures its plane");
            // Decisions arrive over the Host's `decisions.ship` (iteration 02, WP-10.4): no shipped
            // file names a producer key, which the plane refuses as retired.
            assert!(
                producer_keys(control)
                    .expect("the decision producer bindings parse")
                    .is_empty(),
                "{} names retired producer key files",
                path.display()
            );
        }
        let has_control = file.section("controlPlane").is_some();
        if has_control {
            assert_eq!(
                setting(&path, SETTING_EVENT_STORE_ENABLED).as_deref(),
                Some("true"),
                "{} accepts the contract and receives nothing",
                path.display()
            );
        }
    }
    assert_eq!(variants, 3, "one variant per server crate");
}

/// Every shipped configuration builds through the server's own layers: a key the server retired or
/// does not know stops the file here, not on an operator's first start of it. The checks that read
/// the files a configuration names (its TLS material) are a start's, on the machine it runs on.
#[test]
fn every_shipped_configuration_builds_as_the_server_builds_it() {
    let mut refused = Vec::new();
    for path in shipped() {
        let built = ConfigFile::load(&path).and_then(|file| {
            // The top-level settings, and each Plane section's, as the server layers them.
            let mut settings = file.settings();
            for (section, keys) in [
                ("controlPlane", PlaneSettingKeys::CONTROL),
                ("dataPlane", PlaneSettingKeys::DATA),
            ] {
                if let Some(value) = file.section(section) {
                    settings.extend(plane_settings(value, keys)?);
                }
            }
            permguard_core::Config::from_layers(
                permguard_server::plane::build_settings("0.0.0-test"),
                Vec::<String>::new(),
                permguard_core::config::Layers::new().with_file(settings),
            )
        });
        if let Err(error) = built {
            refused.push(format!("{}: {error:#}", path.display()));
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

/// Iteration 02, WP-10.4: no shipped configuration names the configured link between Planes,
/// which the planes refuse at start: a decision log server, an event destination, a decision
/// producer key file or the plane's batch bounds.
#[test]
fn no_shipped_configuration_names_the_retired_link() {
    for path in shipped() {
        let file = ConfigFile::load(&path).expect("the file parses");
        if let Some(data) = file.section("dataPlane") {
            let log = &data["decisions"]["log"];
            for (what, value) in [
                ("dataPlane.decisions.log.server", &log["server"]),
                ("dataPlane.decisions.log.batch", &log["batch"]),
                (
                    "dataPlane.events.destination",
                    &data["events"]["destination"],
                ),
            ] {
                assert!(
                    value.is_null(),
                    "{} names the retired `{what}`",
                    path.display()
                );
            }
        }
        if let Some(control) = file.section("controlPlane") {
            assert!(
                control["decisions"]["producer_keys"].is_null(),
                "{} names the retired `controlPlane.decisions.producer_keys`",
                path.display()
            );
        }
    }
}

/// BUG-0072: every shipped configuration builds the configuration a server starts with — its
/// settings and its plane sections through every layer check — so a setting retired later cannot
/// leave a shipped file behind that no longer starts.
/// BUG-0066: the client certificate an mTLS profile hands out maps to the bootstrap principal,
/// which the server commits only on a development volume it provisions: every mTLS profile is one.
#[test]
fn every_mtls_profile_provisions_a_development_volume_whose_operator_acts() {
    let mut profiles = 0;
    for path in shipped() {
        let name = path.file_name().and_then(|name| name.to_str());
        if !matches!(
            name,
            Some("config.local-mtls.yml" | "config.docker-mtls.yml")
        ) {
            continue;
        }
        profiles += 1;
        let file = ConfigFile::load(&path).expect("the file parses");
        let mut pairs = file.settings();
        for (section, keys) in [
            ("controlPlane", PlaneSettingKeys::CONTROL),
            ("dataPlane", PlaneSettingKeys::DATA),
        ] {
            if let Some(value) = file.section(section) {
                pairs.extend(plane_settings(value, keys).expect("the plane section"));
            }
        }
        let declared: Vec<String> = pairs.iter().map(|(key, _)| key.clone()).collect();
        let config = permguard_core::Config::from_layers(
            permguard_core::config::BuildSettings::new(
                "0.0.0-test",
                "2022",
                "Nitro Agility S.r.l.",
            ),
            declared,
            permguard_core::config::Layers::new().with_file(pairs),
        )
        .unwrap_or_else(|error| panic!("{} does not start: {error:#}", path.display()));
        assert!(
            config.autogenerate(),
            "{} writes its operator",
            path.display()
        );
        assert_eq!(
            config.assurance().profile(),
            permguard_core::assurance::AssuranceProfile::Development,
            "{} commits its operator only in development",
            path.display()
        );
    }
    assert_eq!(profiles, 6);
}

#[test]
fn every_shipped_configuration_builds_the_configuration_a_server_starts_with() {
    for path in shipped() {
        let file = ConfigFile::load(&path).expect("the file parses");
        let mut pairs = file.settings();
        for (section, keys) in [
            ("controlPlane", PlaneSettingKeys::CONTROL),
            ("dataPlane", PlaneSettingKeys::DATA),
        ] {
            if let Some(value) = file.section(section) {
                pairs.extend(plane_settings(value, keys).expect("the plane section"));
            }
        }
        let declared: Vec<String> = pairs.iter().map(|(key, _)| key.clone()).collect();
        permguard_core::Config::from_layers(
            permguard_core::config::BuildSettings::new(
                "0.0.0-test",
                "2022",
                "Nitro Agility S.r.l.",
            ),
            declared,
            permguard_core::config::Layers::new().with_file(pairs),
        )
        .unwrap_or_else(|error| panic!("{} does not start: {error:#}", path.display()));
    }
}

/// BUG-0173: a shipped configuration that lets anybody read and push the catalog, the development
/// ones the README and `examples/basics` start, also lets anybody read the decisions and events
/// those guides read back: `evidence.read` on every ledger of the Control Plane.
#[test]
fn a_configuration_that_opens_the_catalog_also_opens_the_evidence_reads() {
    use permguard_core::authz::Selector;

    let ledger = Selector::parse(
        "plane/control/tenant/application/profile/native/zone/acme/ledger/main-ledger",
    )
    .expect("a selector");
    let mut opened = 0;
    let mut missing = Vec::new();
    for path in shipped() {
        let file = ConfigFile::load(&path).expect("it parses");
        let auth = file.host_auth().expect("the auth section reads");
        let grants = |operation: &str| {
            auth.public.iter().any(|grant| {
                grant.operations.iter().any(|held| held == operation)
                    && grant.selector.covers(&ledger)
            })
        };
        if !grants("catalog.read") {
            continue;
        }
        opened += 1;
        if !grants("evidence.read") {
            missing.push(path.display().to_string());
        }
    }
    assert!(
        opened >= 4,
        "the development configurations open the catalog: {opened}"
    );
    assert!(missing.is_empty(), "no evidence.read: {missing:?}");
}

/// BUG-0173: a shipped configuration that serves Dogwood and lets anybody ask the Data Plane, the
/// one `examples/dogwood-session-access` starts, also lets anybody submit the occurrences that
/// example's steps submit: `event.submit` on the Data Plane.
#[test]
fn a_configuration_that_serves_dogwood_openly_also_takes_its_submissions() {
    use permguard_core::authz::Selector;

    let ledger = Selector::parse(
        "plane/data/tenant/application/profile/native/zone/acme/ledger/agent-governance",
    )
    .expect("a selector");
    let mut opened = 0;
    let mut missing = Vec::new();
    for path in shipped() {
        let file = ConfigFile::load(&path).expect("it parses");
        let dogwood = permguard_core::config::experimental_setting_key("dogwood");
        if !file
            .settings()
            .iter()
            .any(|(key, value)| key == &dogwood && value == "true")
        {
            continue;
        }
        let auth = file.host_auth().expect("the auth section reads");
        let grants = |operation: &str| {
            auth.public.iter().any(|grant| {
                grant.operations.iter().any(|held| held == operation)
                    && grant.selector.covers(&ledger)
            })
        };
        if !grants("decision.evaluate") {
            continue;
        }
        opened += 1;
        if !grants("event.submit") {
            missing.push(path.display().to_string());
        }
    }
    assert!(
        opened >= 1,
        "the experimental development configuration serves Dogwood openly: {opened}"
    );
    assert!(missing.is_empty(), "no event.submit: {missing:?}");
}
