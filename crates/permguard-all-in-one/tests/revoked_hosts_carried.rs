// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An Authority Plane that starts with new state takes the revoked Hosts from the one it replaces
//! (ISO-017, `req-005-plane-isolation.md`; `req1-iam-community.md` Carry the revoked Hosts to
//! another Authority Plane).
//!
//! Three processes, each on a volume of its own, every credential a certificate of one private CA:
//!
//! 1. the old Authority Plane, beside its Platform Plane, and a cluster's Host, which runs the
//!    Control Plane `billing` and its Data Plane. The Host is revoked, and the Control Plane
//!    reports the key of its Data Plane, which the Authority Plane denies;
//! 2. the revoked Hosts are exported, the old Authority Plane stops, and the new one starts in its
//!    place, on a volume or on a database and a bucket: the same identifiers and addresses, and no
//!    revocation. It gives a token to the revoked Host and to its Data Plane;
//! 3. the file is applied: the Host gets none from then on. The Control Plane, which has run all
//!    along and had its report acknowledged by the old one, reports the key again, and the Data
//!    Plane gets none either.

#![allow(clippy::expect_used)]

mod support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use support::hosts::{self, Cli, Credential, PREFIX, Scratch};

const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";
const BILLING_DP: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01";

/// Where the trust root is reached, whichever process serves it.
#[derive(Clone, Copy)]
struct Root {
    platform: u16,
    authority: u16,
}

impl Root {
    /// The configuration of the Platform and the Authority Planes, `storage` theirs when it is not
    /// the volume.
    fn configure(self, dir: &Path, storage: Option<&str>) {
        let url = format!("https://localhost:{}", self.authority);
        let mut host = hosts::host_config(
            hosts::free_port(),
            None,
            "[platform, authority]",
            &support::platform(self.platform, &url, &support::SHARED),
        );
        if let Some(storage) = storage {
            // Its `operations` are the Host's own here, its keys sealed by the key it names.
            let (storage, _) = storage
                .split_once("operations:\n")
                .expect("the storage and its secrets");
            host = host.replace(
                "keys: { enabled",
                "keys: { custody: file, kek_ref: kek, enabled",
            ) + storage;
        }
        let text = format!(
            "{host}authorityPlane:\n  public:\n    {}\n",
            hosts::public(self.authority, "authority-plane", "none", "    "),
        );
        std::fs::write(dir.join("config.yml"), text).expect("written");
    }

    /// The administrator of the trust root on `dir`, with what the specification's table gives
    /// the cluster: its Host enrolls at its Control Plane, its Data Plane joins it, and the Control
    /// Plane reports the keys of a revoked Host.
    fn administrator(self, dir: &Path) -> Cli {
        let cli = Cli {
            first: dir.to_owned(),
            platform: self.platform,
        };
        for (identifier, resource, permission) in [
            (
                format!("{PREFIX}/host/"),
                BILLING,
                "hosts.enroll@plane/control/*",
            ),
            (
                BILLING_DP.to_owned(),
                BILLING,
                "data-plane-member@plane/control/tenant/platform/profile/native/*",
            ),
            (
                format!("{PREFIX}/control-plane/"),
                hosts::AUTHORITY,
                "key-reporter@plane/authority",
            ),
        ] {
            cli.attach(&identifier, resource, &[permission]);
        }
        cli
    }
}

/// What the Authority Plane answers the credential `stem` of the cluster, asking for a token
/// toward `billing`: `Ok`, or the refusal's code.
fn token(cli: &Cli, cluster: &Path, stem: &str) -> Result<(), String> {
    let tls = cluster.join("tls");
    let credential = Credential {
        certificate: tls.join(format!("{stem}.pem")),
        key: tls.join(format!("{stem}.key")),
        chain: None,
    };
    let out = cluster.join("asked-token");
    let asked = cli.with(
        &credential,
        true,
        &[
            "authority",
            "token",
            "--resource",
            BILLING,
            "--out",
            text(&out),
        ],
    );
    let _ = std::fs::remove_file(&out);
    if asked.status == 0 {
        Ok(())
    } else {
        Err(asked.code)
    }
}

/// The keys the Authority Plane denies as reported for `host`, by thumbprint.
fn reported(cli: &Cli, host: &str) -> BTreeSet<String> {
    cli.ok(&["authority", "revocations", "list"])
        .as_array()
        .expect("a list")
        .iter()
        .filter(|held| held["revoked"] == "key" && held["identifier"] == host)
        .filter_map(|held| held["thumbprint"].as_str().map(str::to_owned))
        .collect()
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// The whole move, the new Authority Plane's state where `storage` puts it.
fn carried(tag: &str, storage: impl FnOnce(&Path) -> Option<String>) {
    let scratch = Scratch::new(tag);
    let [old, new, cluster]: [PathBuf; 3] =
        ["old", "new", "cluster"].map(|name| scratch.volume(name));
    let root = Root {
        platform: hosts::free_port(),
        authority: hosts::free_port(),
    };
    root.configure(&old, None);
    let old_running = hosts::start(&old);
    let cli = root.administrator(&old);

    hosts::share_authority(&old, &cluster);
    hosts::issue_credential(&old, &cluster, "billing", BILLING);
    hosts::issue_credential(&old, &cluster, "billing-dp-01", BILLING_DP);
    let peer = hosts::free_port();
    std::fs::write(
        cluster.join("config.yml"),
        format!(
            "{}controlPlane:\n{}dataPlane:\n{}",
            hosts::host_config(
                hosts::free_port(),
                Some(peer),
                "[control, data]",
                &hosts::platform_reader(root.platform)
            ),
            hosts::control_plane("billing", hosts::free_port()),
            hosts::data_plane("billing-dp-01", hosts::free_port(), peer, BILLING),
        ),
    )
    .expect("written");
    let _cluster = hosts::start(&cluster);
    let (host, _) = hosts::host_of(&cluster);
    hosts::wait_until(&[&cluster], "the Data Plane's key registered", || {
        hosts::logged(&cluster).contains("\"host.join_state\"")
    });

    cli.ok(&["authority", "revocations", "revoke-host", &host]);
    hosts::wait_until(&[&old, &cluster], "the key reported and denied", || {
        !reported(&cli, &host).is_empty()
    });
    let keys = reported(&cli, &host);
    assert_eq!(keys.len(), 1, "{keys:?}");
    for stem in ["host", "billing-dp-01"] {
        assert_eq!(
            token(&cli, &cluster, stem),
            Err("invalid_client".to_owned()),
            "{stem}, at the old Authority Plane"
        );
    }

    let file = scratch.0.join("revoked-hosts.yaml");
    let exported = cli.run(&["authority", "revocations", "export", "--out", text(&file)]);
    assert_eq!(exported.status, 0, "{}", exported.said);
    assert_eq!(exported.report["hosts"], 1, "{}", exported.report);
    assert_eq!(
        exported.report["keys_not_exported"],
        serde_json::json!({ "reported": 1, "crl": 0 })
    );
    assert!(
        exported.said.starts_with(
            "warning: the file does not have the keys denied there: 1 reported by Planes"
        ),
        "{}",
        exported.said
    );
    old_running.stop();

    // The new one in its place, under the same CA.
    hosts::share_authority(&old, &new);
    root.configure(&new, storage(&new).as_deref());
    let _new = hosts::start(&new);
    let cli = root.administrator(&new);
    assert_eq!(
        cli.ok(&["authority", "revocations", "list"]),
        serde_json::json!([]),
        "it has the state of no other"
    );
    for stem in ["host", "billing-dp-01"] {
        assert_eq!(
            token(&cli, &cluster, stem),
            Ok(()),
            "{stem}, before the apply"
        );
    }

    let applied = cli.ok(&["authority", "revocations", "apply", "--file", text(&file)]);
    assert_eq!(applied["revoked"], serde_json::json!([host]), "{applied}");
    assert_eq!(
        token(&cli, &cluster, "host"),
        Err("invalid_client".to_owned()),
        "the Host, once applied"
    );
    hosts::wait_until(
        &[&new, &cluster],
        "the key reported to the new Authority Plane",
        || !reported(&cli, &host).is_empty(),
    );
    assert_eq!(reported(&cli, &host), keys);
    assert_eq!(
        token(&cli, &cluster, "billing-dp-01"),
        Err("invalid_client".to_owned()),
        "the Data Plane, once its key is reported"
    );
}

#[cfg(unix)]
#[test]
fn iso_017_the_keys_of_a_carried_host_are_denied_again() {
    carried("revoked-hosts-carried", |_| None);
}

#[cfg(unix)]
#[test]
fn iso_017_the_keys_of_a_carried_host_are_denied_again_on_postgresql_and_s3() {
    let test = "iso_017_the_keys_of_a_carried_host_are_denied_again_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (
        permguard_host_postgres::testing::server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
    };
    let schema = permguard_host_postgres::testing::scratch_for(
        &server,
        2,
        &permguard_cli::backend::OWNERS
            .iter()
            .map(|owner| owner.schema)
            .collect::<Vec<_>>(),
    );
    let database =
        permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    let bucket = permguard_s3::Config {
        prefix: format!("carried-{}-{}/", std::process::id(), schema.schema),
        ..bucket
    };
    carried("revoked-hosts-carried-shared", |dir| {
        Some(hosts::shared_storage(dir, &database, &bucket))
    });
}
