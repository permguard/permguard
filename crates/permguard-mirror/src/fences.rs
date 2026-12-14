// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tenants' fences a Data Plane holds of each coordinator (`req1-iam-community.md`, Tenants).
//!
//! The synchronization loop keeps, beside the mirrors, what the last round each coordinator
//! answered said of its fences, `fences/<authority>.json`: the fences, when that round started,
//! and the boot of the process that ran it. A mirror fed by a coordinator is served only under:
//!
//! | Held                                                    | A call on a zone of the tenant      |
//! | ------------------------------------------------------- | ----------------------------------- |
//! | nothing, or by an earlier boot: back from a restart     | refused: the plane is absent        |
//! | confirmed longer ago than `tenants.fence.ack_timeout`   | refused: the plane is absent        |
//! | the tenant's fence, and it does not serve the call      | refused `tenant_fenced`             |
//! | anything else                                           | served                              |
//!
//! So a Data Plane back from an absence serves none of a tenant's zones until it holds the latest
//! generation of its fences again, as it serves no decision until its mirrors are in.

use std::path::{Path, PathBuf};
use std::time::Duration;

use permguard_core::fence::{FenceState, Fenced, FencedCall};
use permguard_core::identifier::Tenant;
use serde::{Deserialize, Serialize};

/// Where the fences of each coordinator are kept, under the mirrors' root.
pub const FENCES_DIRECTORY: &str = "fences";

/// What the last round a coordinator answered said of its fences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    /// The boot of the process whose round confirmed it.
    pub boot: String,
    /// When that round started, seconds since the epoch: when its first request was sent.
    pub confirmed_at: u64,
    pub fences: Vec<HeldFence>,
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
        permguard_host::operations::journal::OperationId::mint()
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

fn path(root: &Path, authority: &str) -> PathBuf {
    root.join(FENCES_DIRECTORY)
        .join(format!("{authority}.json"))
}

/// What is held of the coordinator `authority`, when anything readable is.
pub fn read(root: &Path, authority: &str) -> Option<Held> {
    let bytes = std::fs::read(path(root, authority)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Keeps `held` as what the coordinator `authority` last said, atomically and flushed.
pub fn write(root: &Path, authority: &str, held: &Held) -> Result<(), String> {
    let directory = root.join(FENCES_DIRECTORY);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("creating the fences' directory: {error}"))?;
    let bytes =
        serde_json::to_vec(held).map_err(|error| format!("encoding the fences: {error}"))?;
    permguard_host::storage::Dir::open(&directory)
        .and_then(|dir| {
            permguard_host::storage::write::replace_bytes(
                &dir,
                &format!("{authority}.json"),
                &bytes,
            )
        })
        .map_err(|error| format!("writing the fences: {error}"))
}

/// Why a call on a zone fed by a coordinator is not served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unserved {
    /// The plane is back from an absence, or has been absent: it holds no fences confirmed by a
    /// round of this boot within `tenants.fence.ack_timeout`.
    Absent,
    /// The tenant's fence does not serve the call.
    Fenced(Fenced),
}

/// Whether a call `call` on a zone of `tenant`, mirrored from the coordinator `authority`, is
/// served, `now` seconds since the epoch.
pub fn serves(
    root: &Path,
    authority: &str,
    tenant: Tenant,
    call: FencedCall,
    ack_timeout: Duration,
    now: u64,
) -> Result<(), Unserved> {
    let Some(held) = read(root, authority) else {
        return Err(Unserved::Absent);
    };
    if held.boot != boot() || now > held.confirmed_at.saturating_add(ack_timeout.as_secs()) {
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

    const AUTHORITY: &str = "0123456789abcdef0123456789abcdef";
    const TIMEOUT: Duration = Duration::from_secs(300);

    #[test]
    fn sec_038_a_plane_back_from_an_absence_serves_none_of_a_tenants_zones() {
        let root = scratch("absent");
        let call = FencedCall::Other;
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Application, call, TIMEOUT, 1_000),
            Err(Unserved::Absent),
            "nothing held"
        );
        let earlier = Held {
            boot: "another-boot".to_owned(),
            confirmed_at: 1_000,
            fences: Vec::new(),
        };
        write(&root, AUTHORITY, &earlier).expect("kept");
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Application, call, TIMEOUT, 1_000),
            Err(Unserved::Absent),
            "held by an earlier boot"
        );
        let held = Held {
            boot: boot().to_owned(),
            ..earlier
        };
        write(&root, AUTHORITY, &held).expect("kept");
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Application, call, TIMEOUT, 1_300),
            Ok(())
        );
        assert_eq!(
            serves(&root, AUTHORITY, Tenant::Application, call, TIMEOUT, 1_301),
            Err(Unserved::Absent),
            "no round within the acknowledgement timeout"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_held_fence_serves_what_its_state_serves() {
        let root = scratch("fenced");
        let fence = HeldFence {
            tenant: Tenant::Application,
            state: FenceState::Suspended,
            generation: 2,
        };
        write(
            &root,
            AUTHORITY,
            &Held {
                boot: boot().to_owned(),
                confirmed_at: 1_000,
                fences: vec![fence],
            },
        )
        .expect("kept");
        let refused = serves(
            &root,
            AUTHORITY,
            Tenant::Application,
            FencedCall::Other,
            TIMEOUT,
            1_000,
        );
        assert_eq!(
            refused,
            Err(Unserved::Fenced(Fenced {
                tenant: Tenant::Application,
                state: FenceState::Suspended,
                generation: 2
            }))
        );
        assert_eq!(
            serves(
                &root,
                AUTHORITY,
                Tenant::Application,
                FencedCall::AuditRead,
                TIMEOUT,
                1_000
            ),
            Ok(())
        );
        let other = Tenant::parse("0198f2aa-0000-7000-8000-0000000000aa").expect("a tenant");
        assert_eq!(
            serves(&root, AUTHORITY, other, FencedCall::Other, TIMEOUT, 1_000),
            Ok(()),
            "a tenant never fenced is open"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
