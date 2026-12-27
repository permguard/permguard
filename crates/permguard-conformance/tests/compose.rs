// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Compose lab, read (TD-3): what `docker-compose.lab.yml` declares, checked without Docker.
//! What the profiles prove when they run is `scripts/compose-lab.sh`'s; this is what keeps them
//! portable and their bootstrap a lab's.
//!
//! | Area          | Proven here                                                                                 |
//! | ------------- | ------------------------------------------------------------------------------------------- |
//! | profiles      | the five profiles the blueprint names, each with its Hosts and the lab's authority          |
//! | portability   | no fixed host port, no loopback alias, no host network, no Linux-only interface setup       |
//! | reuse         | the Data Planes of a profile share one static file and each keeps its own volume            |
//! | identity      | each Host serves under its own service name, the name its certificate is issued to          |
//! | order         | the lab's authority, then the Platform, Authority, Audit and Inventory Planes, then the Hosts |
//! | tokens        | no enrollment token in the examples, the chart or the lab's files                           |
//! | egress        | the egress overlay: the proxy the Authority Plane's only way out, its images by digest      |

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_norway::Value;

const PROFILES: [&str; 5] = [
    "all-in-one",
    "split-plane",
    "multi-data-plane",
    "multi-group",
    "temporal-replicas",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The Compose file, its anchors and merge keys resolved as Compose resolves them.
fn compose() -> Value {
    let text = std::fs::read_to_string(root().join("docker-compose.lab.yml")).expect("the file");
    let mut value: Value = serde_norway::from_str(&text).expect("YAML");
    value.apply_merge().expect("merge keys");
    for (_, service) in services_of(&mut value) {
        service.apply_merge().expect("merge keys");
    }
    value
}

fn services_of(value: &mut Value) -> Vec<(String, &mut Value)> {
    value
        .get_mut("services")
        .and_then(Value::as_mapping_mut)
        .expect("services")
        .iter_mut()
        .map(|(name, service)| (name.as_str().expect("a name").to_owned(), service))
        .collect()
}

fn services(value: &Value) -> BTreeMap<String, Value> {
    value["services"]
        .as_mapping()
        .expect("services")
        .iter()
        .map(|(name, service)| (name.as_str().expect("a name").to_owned(), service.clone()))
        .collect()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_sequence()
        .map(|items| {
            items
                .iter()
                .map(|item| item.as_str().expect("a string").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The services a profile starts.
fn in_profile(all: &BTreeMap<String, Value>, profile: &str) -> BTreeSet<String> {
    all.iter()
        .filter(|(_, service)| strings(&service["profiles"]).iter().any(|p| p == profile))
        .map(|(name, _)| name.clone())
        .collect()
}

/// The lab's Hosts: the services that run `permguard-lab serve`.
fn hosts(all: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    all.iter()
        .filter(|(_, service)| {
            strings(&service["command"])
                .first()
                .is_some_and(|c| c == "serve")
        })
        .map(|(name, service)| (name.clone(), service.clone()))
        .collect()
}

#[test]
fn every_profile_the_blueprint_names_runs_its_hosts_and_the_lab_authority() {
    let all = services(&compose());
    let expected: [(&str, &[&str]); 5] = [
        ("all-in-one", &["all-in-one"]),
        ("split-plane", &["control-plane", "data-plane"]),
        (
            "multi-data-plane",
            &["control-plane", "data-plane-a", "data-plane-b"],
        ),
        (
            "multi-group",
            &["control-plane", "data-plane-acme", "data-plane-beta"],
        ),
        (
            "temporal-replicas",
            &["control-plane", "temporal-a", "temporal-b"],
        ),
    ];
    // The partition's Planes, each on its Host, in every profile but the all-in-one, which runs
    // them in its one process (`req1-iam-community.md` Platform Plane).
    let shared = [
        "platform-plane",
        "authority-plane",
        "audit-plane",
        "inventory-plane",
    ];
    let hosts = hosts(&all);
    for (profile, members) in expected {
        let started = in_profile(&all, profile);
        let served: BTreeSet<String> = started
            .iter()
            .filter(|name| hosts.contains_key(*name))
            .cloned()
            .collect();
        let mut members: BTreeSet<String> = members.iter().map(|m| (*m).to_owned()).collect();
        if profile != "all-in-one" {
            members.extend(shared.iter().map(|plane| (*plane).to_owned()));
        }
        assert_eq!(served, members, "{profile}: the Hosts it starts");
        for job in ["lab-ca", "lab-permissions", "lab-catalog"] {
            assert!(started.contains(job), "{profile}: {job}");
        }
        assert_eq!(
            started.contains("lab-enroll"),
            profile != "all-in-one",
            "{profile}: enrollment, which only a profile with a separate Data Plane has"
        );
    }
    // The assertions' container is never started by `up`.
    assert_eq!(strings(&all["lab"]["profiles"]), ["tools"]);
}

#[test]
fn no_profile_depends_on_a_fixed_host_port_a_loopback_alias_or_the_host_network() {
    let all = services(&compose());
    for profile in PROFILES {
        for name in in_profile(&all, profile) {
            let service = &all[&name];
            for port in strings(&service["ports"]) {
                // `127.0.0.1::<port>`: the host's loopback, a port the engine picks.
                let mut parts = port.splitn(3, ':');
                let (address, host_port, container) = (parts.next(), parts.next(), parts.next());
                assert_eq!(address, Some("127.0.0.1"), "{name}: {port}");
                assert_eq!(host_port, Some(""), "{name}: {port} fixes a host port");
                assert!(
                    container.is_some_and(|c| c.parse::<u16>().is_ok()),
                    "{name}: {port}"
                );
            }
            for key in ["network_mode", "extra_hosts", "cap_add", "sysctls"] {
                assert!(
                    service.get(key).is_none(),
                    "{name}: `{key}` in a lab profile"
                );
            }
            // Only names on the lab's own network: the all-in-one answers to each Plane's DNS
            // name, as the Platform Plane publishes it, and nothing else.
            if let Some(networks) = service.get("networks") {
                let networks = networks.as_mapping().expect("networks by name");
                assert_eq!(networks.len(), 1, "{name}: one network, the lab's");
                let default = &networks.get("default").expect("the lab's network");
                let keys: Vec<&str> = default
                    .as_mapping()
                    .expect("its settings")
                    .keys()
                    .map(|key| key.as_str().expect("a key"))
                    .collect();
                assert_eq!(keys, ["aliases"], "{name}: names only");
                for alias in strings(&default["aliases"]) {
                    assert!(
                        alias.parse::<std::net::IpAddr>().is_err() && !alias.contains('.'),
                        "{name}: `{alias}` is a service name, not an address"
                    );
                }
            }
        }
    }
    for file in lab_files() {
        let text = std::fs::read_to_string(&file).expect("a lab file");
        for forbidden in [
            "127.0.0.2",
            "network_mode",
            "host.docker.internal",
            "ifconfig",
            "ip addr",
        ] {
            assert!(
                !text.contains(forbidden),
                "{}: `{forbidden}`",
                file.display()
            );
        }
    }
}

/// The lab's own files: the Compose file's lab half is checked above; these are what it mounts.
fn lab_files() -> Vec<PathBuf> {
    let directory = root().join("lab/compose");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&directory)
        .expect("lab/compose")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    assert!(files.len() >= 6, "{files:?}");
    files
}

#[test]
fn the_data_planes_of_a_profile_share_one_static_file_and_keep_their_own_volumes() {
    let all = services(&compose());
    let hosts = hosts(&all);
    for profile in PROFILES {
        let planes: Vec<(&String, &Value)> = hosts
            .iter()
            .filter(|(name, _)| in_profile(&all, profile).contains(*name))
            .filter(|(_, service)| strings(&service["command"])[1] == "permguard-data-plane")
            .collect();
        let configs: BTreeSet<String> = planes
            .iter()
            .map(|(_, service)| strings(&service["command"])[2].clone())
            .collect();
        assert!(configs.len() <= 1, "{profile}: one file, not {configs:?}");
        let volumes: BTreeSet<String> = planes
            .iter()
            .map(|(name, service)| {
                strings(&service["volumes"])
                    .into_iter()
                    .find(|mount| mount.ends_with(":/var/lib/permguard"))
                    .unwrap_or_else(|| panic!("{name}: no state volume"))
            })
            .collect();
        assert_eq!(volumes.len(), planes.len(), "{profile}: a volume per Host");
    }
    // Every static file a Host is started on exists, but the one the catalog renders.
    for (name, service) in &hosts {
        let config = strings(&service["command"])[2].clone();
        if let Some(file) = config.strip_prefix("/opt/permguard/lab/") {
            assert!(
                root().join("lab/compose").join(file).is_file(),
                "{name}: {config}"
            );
        } else {
            assert_eq!(config, "/lab/state/data-plane-temporal.yml", "{name}");
            assert!(root().join("lab/compose/data-plane-temporal.yml").is_file());
        }
    }
}

#[test]
fn a_host_only_reads_the_lab_authority_and_the_coordinator_keeps_no_producer_key() {
    let all = services(&compose());
    for (name, service) in hosts(&all) {
        let mounts = strings(&service["volumes"]);
        assert!(
            mounts.contains(&"lab:/lab:ro".to_owned()),
            "{name}: {mounts:?}"
        );
        assert!(
            !mounts.contains(&"lab:/lab".to_owned()),
            "{name} may write the authority"
        );
    }
    // The coordinator verifies what members ship under the keys their spaces registered: its
    // decision reads name nothing but that they are served, no store and no producer key file,
    // and it keeps no event store of its own.
    let config: serde_norway::Value = serde_norway::from_str(
        &std::fs::read_to_string(root().join("lab/compose/control-plane.yml")).expect("the file"),
    )
    .expect("YAML");
    let plane = &config["controlPlane"];
    let decisions: Vec<&str> = plane["decisions"]
        .as_mapping()
        .map(|section| section.keys().filter_map(|key| key.as_str()).collect())
        .unwrap_or_default();
    assert!(
        decisions.iter().all(|key| *key == "enabled"),
        "controlPlane.decisions: {decisions:?}"
    );
    assert!(plane.get("events").is_none(), "controlPlane.events");
    for file in lab_files() {
        let text = std::fs::read_to_string(&file).expect("a lab file");
        assert!(!text.contains("producer_keys"), "{}", file.display());
        assert!(!text.contains(".jwks"), "{}", file.display());
    }
}

#[test]
fn each_host_serves_under_its_own_service_name() {
    let all = services(&compose());
    let script =
        std::fs::read_to_string(root().join("lab/compose/permguard-lab.sh")).expect("the script");
    // The script's `spaces_of`: the Planes each Host runs, whose certificates it asks the lab's
    // authority for, every other Host a Data Plane named by its service.
    let start = script
        .find("\nspaces_of() {")
        .expect("the script's spaces_of");
    let end = start + script[start..].find("\n}\n").expect("its end");
    let named = &script[start..end];
    for (name, service) in hosts(&all) {
        assert_eq!(
            service["environment"]["LAB_HOST"].as_str(),
            Some(name.as_str()),
            "{name}: the name its certificates are issued to"
        );
        assert!(
            named.contains(&format!("\n    {name})"))
                || strings(&service["command"])[1] == "permguard-data-plane",
            "{name}: the lab's authority issues its Planes no certificate"
        );
        assert!(
            service["healthcheck"]["test"].as_sequence().is_some(),
            "{name}: no health check for its dependents to wait on"
        );
    }
}

/// `req1-iam-community.md` CL Elsewhere (Lab), Platform Plane (Starts alone): the lab's authority
/// first, then the Platform Plane, the Authority Plane and the permissions every Host enrolls under, the
/// Audit and Inventory Planes, and the Control Plane's Host after them, each waiting on the one
/// before it; the Data Planes after the catalog, which gives their own permissions.
#[test]
fn the_partitions_planes_start_in_order_the_platform_plane_first() {
    let all = services(&compose());
    let waits = |service: &str| -> BTreeSet<String> {
        all[service]["depends_on"]
            .as_mapping()
            .unwrap_or_else(|| panic!("{service} waits on nothing"))
            .iter()
            .map(|(name, _)| name.as_str().expect("a name").to_owned())
            .collect()
    };
    let order: [(&str, &[&str]); 5] = [
        ("platform-plane", &["lab-ca"]),
        ("authority-plane", &["lab-ca", "platform-plane"]),
        (
            "audit-plane",
            &["lab-ca", "authority-plane", "lab-permissions"],
        ),
        (
            "inventory-plane",
            &["lab-ca", "authority-plane", "lab-permissions"],
        ),
        (
            "control-plane",
            &["lab-ca", "audit-plane", "inventory-plane"],
        ),
    ];
    for (service, before) in order {
        let before: BTreeSet<String> = before.iter().map(|name| (*name).to_owned()).collect();
        assert_eq!(waits(service), before, "{service}");
        for name in &before {
            // The permissions are attached once, by a job; every Plane before it is waited on serving.
            let condition = if name == "lab-permissions" {
                "service_completed_successfully"
            } else {
                "service_healthy"
            };
            assert_eq!(
                all[service]["depends_on"][name.as_str()]["condition"].as_str(),
                Some(condition),
                "{service} waits on {name}"
            );
        }
    }
    for (name, service) in hosts(&all) {
        if strings(&service["command"])[1] == "permguard-data-plane" {
            assert!(waits(&name).contains("lab-catalog"), "{name}");
        }
    }
}

#[test]
fn no_enrollment_token_is_embedded_in_the_examples_the_chart_or_the_lab() {
    let mut found = Vec::new();
    for directory in ["examples", "charts", "lab"] {
        walk(&root().join(directory), &mut |path| {
            let Ok(text) = std::fs::read_to_string(path) else {
                return;
            };
            // An invitation's handoff — its id and its secret together — as JSON, YAML or an
            // environment variable.
            let invitation = text.contains("invite_id");
            let secret = text.contains("\"token\"")
                || text
                    .lines()
                    .any(|line| line.trim_start().starts_with("token:"))
                || text.contains("_TOKEN=");
            if invitation && secret {
                found.push(path.to_path_buf());
            }
        });
    }
    let compose = std::fs::read_to_string(root().join("docker-compose.lab.yml")).expect("file");
    assert!(!compose.contains("invite_id"), "the Compose file");
    assert!(found.is_empty(), "enrollment tokens: {found:?}");
}

fn walk(directory: &Path, visit: &mut dyn FnMut(&Path)) {
    for entry in std::fs::read_dir(directory).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            walk(&path, visit);
        } else {
            visit(&path);
        }
    }
}

/// TS-5: every Host of the lab runs as the image's non-root user, with every capability dropped
/// and no way to gain one, and the image makes the state directory its own, owner-only: the
/// controls the chart's security contexts state, in Compose's terms.
#[test]
fn every_host_runs_non_root_unprivileged_on_a_private_volume() {
    let all = services(&compose());
    let hosts = hosts(&all);
    assert!(!hosts.is_empty());
    for (name, service) in &hosts {
        let user = service["user"].as_str().unwrap_or_default();
        assert!(
            !user.is_empty() && !user.starts_with("0:") && user != "0" && user != "root",
            "{name} runs as `{user}`"
        );
        assert_eq!(strings(&service["cap_drop"]), ["ALL"], "{name}");
        assert!(
            strings(&service["security_opt"])
                .iter()
                .any(|option| option == "no-new-privileges:true"),
            "{name}"
        );
        assert!(service["privileged"].as_bool() != Some(true), "{name}");
    }
    let dockerfile =
        std::fs::read_to_string(root().join("lab/compose/Dockerfile")).expect("the Dockerfile");
    assert!(
        dockerfile.contains("chown 65532:65532 /var/lib/permguard")
            && dockerfile.contains("chmod 0700 /var/lib/permguard")
            && dockerfile.contains("USER 65532:65532"),
        "the image owns its state directory, owner-only, and runs as its user"
    );
}

/// The networks a service of a Compose file joins, by name, written as a list or as a mapping; the
/// lab's own, `default`, when it names none.
fn networks_of(service: &Value) -> BTreeSet<String> {
    match service.get("networks") {
        None => BTreeSet::from(["default".to_owned()]),
        Some(Value::Sequence(_)) => strings(&service["networks"]).into_iter().collect(),
        Some(networks) => networks
            .as_mapping()
            .expect("networks by name")
            .keys()
            .map(|name| name.as_str().expect("a name").to_owned())
            .collect(),
    }
}

/// An IPv4 address of `a.b.c.d/len`, and its prefix length.
fn ipv4_network(text: &str) -> (u32, u32) {
    let (address, length) = text.split_once('/').expect("a range");
    let address: std::net::Ipv4Addr = address.parse().expect("an IPv4 range");
    (u32::from(address), length.parse().expect("a prefix length"))
}

fn ipv4_in(address: &str, range: &str) -> bool {
    let address: std::net::Ipv4Addr = address.parse().expect("an IPv4 address");
    let (base, length) = ipv4_network(range);
    let mask = u32::MAX.checked_shl(32 - length).unwrap_or(0);
    u32::from(address) & mask == base & mask
}

/// `req4-egress-proxy-otlp-tls.md`, WP-06: the egress overlay proves the trust fetcher's fetches go
/// through the proxy only while the proxy is the Authority Plane's only way out. The outside issuer
/// sits on an internal network that the proxy alone joins beside the lab's; the Authority Plane
/// resolves its name to that address and lists it as allowed, and joins only the lab's network and
/// the inside one. Every image the overlay adds is pinned by digest.
#[test]
fn the_egress_overlay_leaves_the_proxy_the_authority_planes_only_way_out() {
    let text = std::fs::read_to_string(root().join("docker-compose.lab.egress.yml")).expect("file");
    let overlay: Value = serde_norway::from_str(&text).expect("YAML");
    let all = services(&overlay);
    let subnet = |network: &str| -> String {
        let declared = &overlay["networks"][network];
        assert_eq!(
            declared["internal"].as_bool(),
            Some(true),
            "{network}: internal"
        );
        let config = declared["ipam"]["config"].as_sequence().expect("its range");
        assert_eq!(config.len(), 1, "{network}: one range");
        config[0]["subnet"].as_str().expect("a subnet").to_owned()
    };
    let (outside, inside) = (subnet("egress-outside"), subnet("egress-inside"));

    let on = |network: &str| -> BTreeSet<String> {
        all.iter()
            .filter(|(_, service)| networks_of(service).contains(network))
            .map(|(name, _)| name.clone())
            .collect()
    };
    assert_eq!(
        on("egress-outside"),
        BTreeSet::from(["egress-proxy".to_owned(), "idp-outside".to_owned()]),
        "only the proxy and the outside issuer are outside"
    );
    assert!(
        networks_of(&all["egress-proxy"]).contains("default"),
        "the proxy joins the lab"
    );
    let authority = &all["authority-plane"];
    assert_eq!(
        networks_of(authority),
        BTreeSet::from(["default".to_owned(), "egress-inside".to_owned()]),
        "the Authority Plane joins the lab and the inside, never the outside"
    );

    // Its name resolves, for the Authority Plane, to the outside issuer's fixed address, which its
    // egress rules allow and to which it has no route.
    let address = all["idp-outside"]["networks"]["egress-outside"]["ipv4_address"]
        .as_str()
        .expect("the outside issuer's fixed address");
    assert!(ipv4_in(address, &outside), "{address} in {outside}");
    assert_eq!(
        strings(&authority["extra_hosts"]),
        [format!("idp.outside.test:{address}")]
    );
    let environment = &authority["environment"];
    let allow: BTreeSet<&str> = environment["PERMGUARD_AUTHORITY_EGRESS_ALLOW"]
        .as_str()
        .expect("the allowed ranges")
        .split(',')
        .collect();
    assert_eq!(allow, BTreeSet::from([outside.as_str(), inside.as_str()]));
    assert_eq!(
        environment["PERMGUARD_AUTHORITY_EGRESS_PROXY_URL"].as_str(),
        Some("http://egress-proxy:3128")
    );

    for (name, service) in &all {
        if let Some(image) = service.get("image").and_then(Value::as_str) {
            let digest = image.split_once("@sha256:").map(|(_, digest)| digest);
            assert!(
                digest.is_some_and(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit())),
                "{name}: `{image}` is not pinned by digest"
            );
        }
        if service.get("profiles").is_some() {
            assert_eq!(strings(&service["profiles"]), ["split-plane"], "{name}");
        }
    }
}
