// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The server of a Control Plane that a Data Plane of another server follows.

use std::path::Path;

use super::{BILLING, BILLING_DP, decided, granted, keeping_decisions, with_policies};
use crate::support::{
    self,
    hosts::{self, ADMINISTRATOR, Cli, PREFIX, Scratch},
};

/// The server of the Control Plane [`BILLING`] with the Platform and the Authority Planes, holding
/// the example's policies and the grants that admit [`BILLING_DP`], and what reads the two sides.
pub struct Followed {
    pub running: hosts::Running,
    pub cli: Cli,
    pub first: std::path::PathBuf,
    /// The ports of the Platform Plane, the Authority Plane, the Control Plane, its Peer API and
    /// its Operations API.
    pub platform: u16,
    pub authority: u16,
    pub billing: u16,
    pub peer: u16,
    pub operations: u16,
    pub zone: String,
    pub ledger: String,
    pub grants: Vec<String>,
}

/// What the local task's subscription answers in place of a membership: none.
pub const LOCAL: &str = "00000000-0000-0000-0000-000000000000";

impl Followed {
    pub fn start(scratch: &Scratch) -> Self {
        Self::start_on(scratch, &|_| String::new())
    }

    /// [`Followed::start`], what the server keeps on the backend of `storage`, which answers the
    /// section of its configuration for its volume: none on the volume itself.
    pub fn start_on(scratch: &Scratch, storage: &dyn Fn(&Path) -> String) -> Self {
        let first = scratch.volume("billing");
        let storage = storage(&first);
        let [platform, authority, billing, peer, operations] = [(); 5].map(|()| hosts::free_port());
        let authority_url = format!("https://localhost:{authority}");
        let config = |control: bool| {
            let text = format!(
                "{storage}{}authorityPlane:\n  public:\n    {}\n{}",
                hosts::host_config(
                    operations,
                    control.then_some(peer),
                    if control {
                        "[platform, authority, control]"
                    } else {
                        "[platform, authority]"
                    },
                    &support::platform(platform, &authority_url, &support::SHARED)
                ),
                hosts::public(authority, "authority-plane", "none", "    "),
                if control {
                    format!("controlPlane:\n{}", keeping_decisions("billing", billing))
                } else {
                    String::new()
                },
            );
            if storage.is_empty() {
                text
            } else {
                // The keys of a Host on a database are sealed with a key it is given.
                text.replace(
                    "keys: { enabled:",
                    "keys: { custody: file, kek_ref: kek, enabled:",
                )
            }
        };
        std::fs::write(first.join("config.yml"), config(false)).expect("written");
        hosts::start(&first).stop();
        hosts::issue_credential(&first, &first, "billing", BILLING);
        std::fs::write(first.join("config.yml"), config(true)).expect("written");
        let running = hosts::start(&first);
        let cli = Cli {
            first: first.clone(),
            platform,
        };
        cli.attach(
            &format!("{PREFIX}/host/"),
            BILLING,
            &["hosts.enroll@plane/control/*"],
        );
        cli.attach(
            BILLING_DP,
            BILLING,
            &[
                "data-plane-member@plane/control/tenant/platform/profile/native/*",
                "data-plane-member@plane/data/tenant/platform/profile/native/*",
            ],
        );
        cli.attach(
            ADMINISTRATOR,
            BILLING,
            &[
                "zone-manager@plane/control/*",
                "ledger-manager@plane/control/tenant/platform/profile/native/*",
                "ledger-pusher@plane/control/tenant/platform/profile/native/*",
                "membership-manager@plane/control/tenant/platform/*",
                "membership.read@plane/control/tenant/platform/*",
                "membership-manager@plane/data/tenant/platform/*",
                "membership.read@plane/data/tenant/platform/*",
                "evidence-reader@plane/control/tenant/platform/profile/native/*",
            ],
        );
        cli.attach(
            ADMINISTRATOR,
            BILLING_DP,
            &["streams.read@plane/data/tenant/platform/*"],
        );
        let logs = [first.as_path()];
        let (zone, ledger) = with_policies(&cli, scratch, &logs, BILLING, billing, &first);
        let grants = granted(
            &cli, scratch, operations, BILLING, BILLING_DP, &zone, &ledger,
        );
        Self {
            running,
            cli,
            first,
            platform,
            authority,
            billing,
            peer,
            operations,
            zone,
            ledger,
            grants,
        }
    }

    /// The volume of a second server, `name`, with the credential of [`BILLING_DP`].
    pub fn second(&self, scratch: &Scratch, name: &str) -> std::path::PathBuf {
        let volume = scratch.volume(name);
        hosts::share_authority(&self.first, &volume);
        hosts::issue_credential(&self.first, &volume, "billing-dp-01", BILLING_DP);
        volume
    }

    /// What the Data Plane at `port` decides of the example's request, by its id.
    pub fn decide(&self, port: u16, token: &str) -> Result<String, String> {
        decided(&self.first, port, token, &self.zone, &self.ledger)
            .map(|answer| answer["context"]["id"].as_str().expect("its id").to_owned())
    }

    /// Whether the Control Plane the space follows has the decision `id`.
    pub fn arrived(&self, id: &str) -> bool {
        let line = [
            "decisions",
            "get",
            id,
            "--zone",
            "main",
            "--ledger",
            "policies",
        ];
        self.cli.toward(BILLING, self.billing, &line).status == 0
    }

    /// What each membership of the stream on the Host at `operations` has of every run.
    pub fn acknowledged(&self, operations: u16) -> Vec<(String, u64)> {
        let resource = format!(
            "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
            self.zone, self.ledger
        );
        let answered = self.cli.host(
            operations,
            &[
                "host",
                "--space",
                BILLING_DP,
                "streams",
                "subscriptions",
                "data",
                "decisions",
                "--resource",
                &resource,
            ],
        );
        assert_eq!(answered.status, 0, "{}", answered.said);
        let listed = answered.report["subscriptions"].as_array().cloned();
        listed
            .into_iter()
            .flatten()
            .map(|held| {
                let acked = held["acked"].as_array().into_iter().flatten();
                (
                    held["membership"].as_str().unwrap_or(LOCAL).to_owned(),
                    acked.filter_map(|run| run["acked"].as_u64()).sum(),
                )
            })
            .collect()
    }
}
