// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tenants' fences a Data Plane holds of each coordinator (`req1-iam-community.md`, Tenants).
//!
//! The synchronization loop keeps, beside the mirrors, what the rounds each coordinator answered
//! said of its fences, `fences/<authority>.json`: the fences the last round that confirmed them
//! answered, when that round started, when the last round the coordinator answered at all
//! started, and the boot of the process that ran them. A mirror fed by a coordinator is served
//! only under:
//!
//! | Held                                                              | A call on a zone of the tenant |
//! | ----------------------------------------------------------------- | ------------------------------ |
//! | nothing, or by an earlier boot: back from a restart               | refused: the plane is absent   |
//! | rounds answered, none confirming for `tenants.fence.ack_timeout`  | refused: the plane is absent   |
//! | the tenant's fence, and it does not serve the call                | refused `tenant_fenced`        |
//! | anything else                                                     | served                         |
//!
//! The two rules of an absence compose so (Tenants): a Data Plane is absent when it restarts, or
//! when no round confirmed its fences for `tenants.fence.ack_timeout`, and it is back once a round
//! succeeds. Back from a restart it serves none of a tenant's zones until a round of this boot
//! confirms the fences; a round that answers confirms them in the same step, so a Data Plane back
//! from a partition holds the latest generation from its first round, and one that its coordinator
//! answers without confirming them is back without it, refused once `ack_timeout` has passed
//! since the last confirmation. While no round succeeds, a Data Plane cut off from its Control
//! Plane cannot learn a fence: it serves under the fences it holds, a tenant it never saw fenced
//! included, at most until its mirrors pass `dataPlane.mirrors.expire_after`, the bound the
//! decision path and the gate enforce (`ledger_expired`), never because a round is late.

use std::path::{Path, PathBuf};
use std::time::Duration;

use permguard_core::fence::{FenceState, Fenced, FencedCall};
use permguard_core::identifier::{HostId, Tenant};
use serde::{Deserialize, Serialize};

/// Where the fences of each coordinator are kept, under the mirrors' root.
pub const FENCES_DIRECTORY: &str = "fences";

/// What the last round a coordinator answered said of its fences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    /// The boot of the process whose round confirmed it.
    pub boot: String,
    /// When the last round that confirmed the fences started, seconds since the epoch: when its
    /// first request was sent.
    pub confirmed_at: u64,
    /// When the last round the coordinator answered started, whether it confirmed the fences or
    /// not: past `confirmed_at`, a round answered without them.
    pub answered_at: u64,
    pub fences: Vec<HeldFence>,
}

impl Held {
    /// The fences a round of this boot that started at `started` confirmed.
    pub fn confirmed(fences: Vec<HeldFence>, started: u64) -> Self {
        Self {
            boot: boot().to_owned(),
            confirmed_at: started,
            answered_at: started,
            fences,
        }
    }
}

/// One tenant's fence, as held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldFence {
    pub tenant: Tenant,
    pub state: FenceState,
    pub generation: u64,
}

/// This process's boot, told apart from every other start: held fences confirmed under another
/// were confirmed before a restart.
pub fn boot() -> &'static str {
    static BOOT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BOOT.get_or_init(|| {
        permguard_host_core::ids::OperationId::mint()
            .map(|id| id.to_string())
            .unwrap_or_else(|| {
                format!(
                    "{}-{}",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |since| since.as_nanos())
                )
            })
    })
}

/// The file a coordinator's fences are kept in, `<host_id>.json`, its id in 32 hexadecimal digits.
fn file(authority: HostId) -> String {
    format!("{}.json", authority.hex())
}

fn path(root: &Path, authority: HostId) -> PathBuf {
    root.join(FENCES_DIRECTORY).join(file(authority))
}

/// What is held of the coordinator `authority`, when anything readable is.
pub fn read(root: &Path, authority: HostId) -> Option<Held> {
    held_at(&path(root, authority))
}

/// Whether the file `at` is what is held of a coordinator: named as one's, and readable.
pub fn reads(at: &Path) -> bool {
    at.file_name()
        .and_then(|name| name.to_str()?.strip_suffix(".json"))
        .is_some_and(|name| HostId::parse_hex(name).is_some())
        && held_at(at).is_some()
}

fn held_at(at: &Path) -> Option<Held> {
    serde_json::from_slice(&std::fs::read(at).ok()?).ok()
}

/// Keeps `held` as what the coordinator `authority` last said, atomically and flushed.
pub fn write(root: &Path, authority: HostId, held: &Held) -> Result<(), String> {
    let directory = root.join(FENCES_DIRECTORY);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("creating the fences' directory: {error}"))?;
    let bytes =
        serde_json::to_vec(held).map_err(|error| format!("encoding the fences: {error}"))?;
    permguard_host_core::storage::Dir::open(&directory)
        .and_then(|dir| {
            permguard_host_core::storage::write::replace_bytes(&dir, &file(authority), &bytes)
        })
        .map_err(|error| format!("writing the fences: {error}"))
}

/// Forgets what is held of the coordinator `authority`: its zones are not served until a round
/// confirms the fences again.
pub fn forget(root: &Path, authority: HostId) -> Result<(), String> {
    match std::fs::remove_file(path(root, authority)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("removing the fences: {error}")),
    }
}

/// Why a call on a zone fed by a coordinator is not served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unserved {
    /// The plane is back from an absence without the latest generation of the fences: it holds
    /// none confirmed by a round of this boot, or its coordinator answered rounds without
    /// confirming them for `tenants.fence.ack_timeout`.
    Absent,
    /// The tenant's fence does not serve the call.
    Fenced(Fenced),
}

/// Whether a call `call` on a zone of `tenant`, mirrored from the coordinator `authority`, is
/// served, `now` seconds since the epoch.
pub fn serves(
    root: &Path,
    authority: HostId,
    tenant: Tenant,
    call: FencedCall,
    ack_timeout: Duration,
    now: u64,
) -> Result<(), Unserved> {
    let Some(held) = read(root, authority) else {
        return Err(Unserved::Absent);
    };
    // Back from a restart, or reached by rounds that confirmed no fence for `ack_timeout`; a
    // plane no round reached since its last confirmation is cut off, and serves under what it
    // holds until its mirrors expire.
    let unconfirmed = held.answered_at > held.confirmed_at
        && now > held.confirmed_at.saturating_add(ack_timeout.as_secs());
    if held.boot != boot() || unconfirmed {
        return Err(Unserved::Absent);
    }
    match held.fences.iter().find(|fence| fence.tenant == tenant) {
        Some(fence) if !fence.state.serves(call) => Err(Unserved::Fenced(Fenced {
            tenant,
            state: fence.state,
            generation: fence.generation,
        })),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "permguard-mirror-fences-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    const AUTHORITY: HostId = HostId::from_bytes([0x12; 16]);
    const TIMEOUT: Duration = Duration::from_secs(300);

    /// SEC-038, an absence: back from a restart, a plane serves none of a tenant's zones until a
    /// round of this boot confirms the fences; reached by rounds that answer without confirming
    /// them, none once `ack_timeout` has passed since the last confirmation.
    #[test]
    fn sec_038_a_plane_back_from_an_absence_serves_none_of_a_tenants_zones() {
        let root = scratch("absent");
        let call = FencedCall::Other;
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Platform, call, TIMEOUT, 1_000),
            Err(Unserved::Absent),
            "nothing held"
        );
        let earlier = Held {
            boot: "another-boot".to_owned(),
            ..Held::confirmed(Vec::new(), 1_000)
        };
        write(&root, AUTHORITY, &earlier).expect("kept");
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Platform, call, TIMEOUT, 1_000),
            Err(Unserved::Absent),
            "held by an earlier boot: back from a restart"
        );
        write(&root, AUTHORITY, &Held::confirmed(Vec::new(), 1_000)).expect("kept");
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Platform, call, TIMEOUT, 1_000),
            Ok(()),
            "a round of this boot confirmed the fences"
        );
        // Its coordinator answers rounds that confirm no fence: within `ack_timeout` of the last
        // confirmation the plane is not absent, past it it is back without the latest generation.
        let unconfirmed = Held {
            answered_at: 1_250,
            ..Held::confirmed(Vec::new(), 1_000)
        };
        write(&root, AUTHORITY, &unconfirmed).expect("kept");
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Platform, call, TIMEOUT, 1_300),
            Ok(())
        );
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Platform, call, TIMEOUT, 1_301),
            Err(Unserved::Absent),
            "answered without its fences for ack_timeout"
        );
        let kept = path(&root, AUTHORITY);
        assert!(reads(&kept));
        let elsewhere = kept.with_file_name("a-host.json");
        std::fs::copy(&kept, &elsewhere).expect("copied");
        assert!(!reads(&elsewhere), "no coordinator's name");
        std::fs::write(&kept, b"{}").expect("written");
        assert!(!reads(&kept), "it does not read");
        forget(&root, AUTHORITY).expect("forgotten");
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Platform, call, TIMEOUT, 1_000),
            Err(Unserved::Absent),
            "forgotten"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SEC-038, the bound of a partitioned Data Plane: cut off from its coordinator, no round
    /// succeeds and the plane is never refused because a round is late; it serves under the
    /// fences it holds, a tenant never fenced included, and refuses what a held fence does not
    /// serve. `dataPlane.mirrors.expire_after` bounds it, at the decision path and the gate.
    #[test]
    fn sec_038_a_partitioned_plane_serves_under_its_fences_however_late_its_rounds() {
        let root = scratch("partitioned");
        let suspended = HeldFence {
            tenant: Tenant::Platform,
            state: FenceState::Suspended,
            generation: 3,
        };
        write(&root, AUTHORITY, &Held::confirmed(vec![suspended], 1_000)).expect("kept");
        let a_day_later = 1_000 + 86_400;
        let other = Tenant::parse("2000000000000170").expect("a tenant");
        assert_eq!(
            serves(
                &root,
                AUTHORITY,
                other,
                FencedCall::Other,
                TIMEOUT,
                a_day_later
            ),
            Ok(()),
            "a tenant never fenced is not refused because a round is late"
        );
        assert_eq!(
            serves(
                &root,
                AUTHORITY,
                Tenant::Platform,
                FencedCall::Other,
                TIMEOUT,
                a_day_later
            ),
            Err(Unserved::Fenced(Fenced {
                tenant: Tenant::Platform,
                state: FenceState::Suspended,
                generation: 3
            })),
            "the fence it holds still refuses"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_held_fence_serves_what_its_state_serves() {
        let root = scratch("fenced");
        let fence = HeldFence {
            tenant: Tenant::Platform,
            state: FenceState::Suspended,
            generation: 2,
        };
        write(&root, AUTHORITY, &Held::confirmed(vec![fence], 1_000)).expect("kept");
        let refused = serves(
            &root,
            AUTHORITY,
            Tenant::Platform,
            FencedCall::Other,
            TIMEOUT,
            1_000,
        );
        assert_eq!(
            refused,
            Err(Unserved::Fenced(Fenced {
                tenant: Tenant::Platform,
                state: FenceState::Suspended,
                generation: 2
            }))
        );
        assert_eq!(
            serves(
                &root,
                AUTHORITY,
                Tenant::Platform,
                FencedCall::AuditRead,
                TIMEOUT,
                1_000
            ),
            Ok(())
        );
        let other = Tenant::parse("2000000000000170").expect("a tenant");
        assert_eq!(
            serves(&root, AUTHORITY, other, FencedCall::Other, TIMEOUT, 1_000),
            Ok(()),
            "a tenant never fenced is open"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
