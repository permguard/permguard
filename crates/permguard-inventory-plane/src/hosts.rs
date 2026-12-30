// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Inventory Plane keeps of each Host (`req1-iam-community.md` Tenants on the volume, the
//! Inventory Plane's row): its last report and its history, at the space's root, never under a
//! tenant, since a report is infrastructure; a tenant's view is computed from them, never a copy.
//!
//! | Backend         | Where                                                                   |
//! | --------------- | ----------------------------------------------------------------------- |
//! | `files`         | `spaces/<plane_id>/data/hosts/<host_id>/`, one view replaced atomically ([`files::FileHosts`]) |
//! | `postgresql-s3` | a row of `permguard_inventory_hosts` by plane id and `host_id` ([`postgres::PostgresHosts`]) |
//!
//! One change of a Host is one step: what is kept is read, the step decides on it, and what it
//! answers is kept in the same step, one writer at a time on a volume, one `SERIALIZABLE`
//! transaction on PostgreSQL; a step refused keeps nothing.

pub mod files;
pub mod postgres;

use permguard_core::Refusal;
use permguard_core::identifier::HostId;
use serde::{Deserialize, Serialize};

use permguard_host::inventory::Ack;
use permguard_host::listed::Listed;

use crate::views::ReportView;

/// How many reports a Host's history keeps: the newest, older ones forgotten.
pub const HISTORY: usize = 32;

/// The version of what is kept.
pub const VERSION: u64 = 1;

/// What the Inventory Plane keeps of one Host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    pub version: u64,
    /// The last report it took.
    pub report: ReportView,
    /// The SHA-256 of that report's bytes as sent, lowercase hex: what a heartbeat stands for.
    pub digest: String,
    /// The generation, boot and sequence of the last report or heartbeat it took.
    pub generation: u64,
    pub boot_id: String,
    pub sequence: u64,
    /// When it took it, by the Inventory Plane's clock, seconds: the Host's last contact.
    pub last_contact: u64,
    /// The differences between reports of each tenant's `decisions` and `events` in each space,
    /// summed.
    pub usage: Vec<Counted>,
    /// The reports it took, newest last, at most [`HISTORY`].
    pub history: Vec<Arrival>,
}

/// One tenant's counters in one space, summed over the reports of every boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counted {
    pub plane_id: String,
    pub tenant: String,
    pub decisions: u64,
    pub events: u64,
}

/// One report taken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Arrival {
    pub received_at: u64,
    pub boot_id: String,
    pub generation: u64,
    pub sequence: u64,
    pub digest: String,
}

impl Kept {
    /// What is kept, as stored.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self).map_err(|error| format!("a Host kept does not encode: {error}"))
    }

    /// What was stored, read back.
    pub fn read(bytes: &[u8]) -> Result<Self, String> {
        let kept: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("a Host kept does not read: {error}"))?;
        if kept.version != VERSION {
            return Err(format!(
                "a Host kept of version {}; this build reads {VERSION}",
                kept.version
            ));
        }
        Ok(kept)
    }
}

/// What one step answers: what to keep now, `None` to change nothing, and the acknowledgement.
#[derive(Debug, Clone)]
pub struct Step {
    pub keep: Option<Kept>,
    pub ack: Ack,
}

/// Why a store did not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError(pub String);

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The step a change of one Host runs: given what is kept, what to keep. It may run more than once
/// and decides on what it is given alone.
pub type Change<'a> = &'a (dyn Fn(Option<Kept>) -> Result<Step, Refusal> + Sync);

/// Where the Inventory Plane keeps its Hosts.
pub trait HostStore: Send + Sync {
    /// Runs `change` on what is kept of `host_id` and keeps what it answers, in one
    /// step; a refusal keeps nothing and is answered as it is.
    fn change(
        &self,
        host_id: HostId,
        change: Change<'_>,
    ) -> Result<Result<Ack, Refusal>, StoreError>;

    /// What is kept of `host_id`.
    fn get(&self, host_id: HostId) -> Result<Option<Kept>, StoreError>;

    /// Every Host kept, by `host_id`, and beside them each name there that is no `host_id`, which no
    /// report wrote: a view goes on without it, and says it.
    fn all(&self) -> Result<Listed<Kept>, StoreError>;
}

/// The contract every store of the Hosts keeps, run on each backend.
#[cfg(test)]
pub(crate) mod suite {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::identifier::Uuid;
    use permguard_host::inventory::{Generation, Report};

    /// Two `host_id`s, UUID v7s as every Host's is, so each names its Host's identifier.
    const ONE: HostId = HostId::from_bytes([
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x71, 0x01, 0x81, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
        0x01,
    ]);
    const TWO: HostId = HostId::from_bytes([
        0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x72, 0x02, 0x82, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
        0x02,
    ]);

    fn kept(host_id: HostId, sequence: u64) -> Kept {
        let report = Report {
            host: format!(
                "permguard://acme.com/global/eu-west-1/platform/host/{}",
                host_id.hyphenated()
            ),
            host_id,
            boot_id: [0xb1; 16],
            generation: Generation::Lease(2),
            sequence,
            issued_at: 1,
            peer: None,
            spaces: Vec::new(),
            platform: permguard_host::inventory::PlatformStanding {
                digest: "sha256:5b7e".to_owned(),
                changed: None,
                unreachable: None,
            },
        };
        Kept {
            version: VERSION,
            report: ReportView::of(&report).expect("a report of identifiers"),
            digest: "00".repeat(32),
            generation: 2,
            boot_id: Uuid::from_bytes([0xb1; 16]).to_string(),
            sequence,
            last_contact: 10,
            usage: Vec::new(),
            history: Vec::new(),
        }
    }

    fn ack(sequence: u64) -> Ack {
        Ack {
            inventory_plane:
                "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default".to_owned(),
            host_id: HostId::from_bytes([1; 16]),
            sequence,
            digest: [0; 32],
            received_at: 10,
        }
    }

    /// A change keeps what its step answers, given what was kept before; a refused step, or one
    /// that keeps nothing, changes nothing; every Host is read back by its `host_id`. One kept under a
    /// name that is no `host_id`, as `stray` keeps what it is given, is listed as that name, and the
    /// others beside it.
    pub(crate) fn contract(store: &dyn HostStore, stray: &dyn Fn(&str, &Kept)) {
        assert_eq!(store.get(ONE).expect("read"), None);
        let answered = store
            .change(ONE, &|held| {
                assert_eq!(held, None, "nothing kept before");
                Ok(Step {
                    keep: Some(kept(ONE, 1)),
                    ack: ack(1),
                })
            })
            .expect("stored")
            .expect("answered");
        assert_eq!(answered, ack(1));
        store
            .change(ONE, &|held| {
                assert_eq!(held.expect("kept").sequence, 1);
                Ok(Step {
                    keep: Some(kept(ONE, 2)),
                    ack: ack(2),
                })
            })
            .expect("stored")
            .expect("answered");
        let refused = store
            .change(ONE, &|_| {
                Err(crate::inventory::unavailable("refused by the step"))
            })
            .expect("stored");
        assert!(refused.is_err());
        store
            .change(TWO, &|_| {
                Ok(Step {
                    keep: None,
                    ack: ack(0),
                })
            })
            .expect("stored")
            .expect("answered");
        assert_eq!(store.get(ONE).expect("read"), Some(kept(ONE, 2)));
        assert_eq!(
            store.get(TWO).expect("read"),
            None,
            "a step that keeps nothing"
        );
        store
            .change(TWO, &|_| {
                Ok(Step {
                    keep: Some(kept(TWO, 7)),
                    ack: ack(7),
                })
            })
            .expect("stored")
            .expect("answered");
        let every = Ok(vec![kept(ONE, 2), kept(TWO, 7)]);
        assert_eq!(store.all().expect("read").whole(), every);

        // As long as a `host_id`, and none.
        let none = format!("{}x", &ONE.hyphenated()[..35]);
        stray(&none, &kept(ONE, 3));
        let listed = store.all().expect("the others are read");
        assert_eq!(listed.misnamed(), [format!("hosts/{none}")]);
        assert!(listed.clone().whole().is_err());
        assert_eq!(Ok(listed.warn_and_go_on("the suite")), every);
        assert_eq!(store.get(ONE).expect("read"), Some(kept(ONE, 2)));
    }
}
