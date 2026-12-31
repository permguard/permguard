// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A fault a test injects reaches only the volume it names.
//!
//! What a store does under an fsync failure or a full disk is the storage library's, which every
//! durable store of a Host is written through, and is proven where that library is
//! (`permguard-host` `tests/crash_points.rs`, `tests/quota_pressure.rs`); the stream engine's under
//! the same faults is `permguard-stream`'s. What is proven here is the harness itself: a fault on
//! one volume leaves a sibling volume's writes as they are.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use permguard_conformance::fault::{self, Fault};
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::journal::{Journal, Options};

/// A fresh directory for one test, unique in this process and the next.
fn scratch(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let path = std::env::temp_dir().join(format!(
        "permguard-conformance-{name}-{}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("the scratch directory is created");
    path
}

#[test]
fn test_a_fault_on_one_volume_does_not_reach_another() {
    let faulty = scratch("isolated-faulty");
    let healthy = scratch("isolated-healthy");
    let _guard = fault::inject(&faulty, Fault::Fsync);

    let (mut journal, _) = Journal::open(
        Dir::open(&healthy).expect("the directory opens"),
        Options::default(),
    )
    .expect("the journal opens");
    for index in 0..3u8 {
        journal
            .append(1, &[index; 40])
            .expect("a sibling volume is unaffected");
    }
    drop(journal);
    let (reopened, _) = Journal::open(
        Dir::open(&healthy).expect("the directory opens"),
        Options::default(),
    )
    .expect("the journal reopens");
    assert_eq!(reopened.frames().expect("the frames read").len(), 3);

    // And the faulty volume is faulty: its first flush fails.
    let failed = Journal::open(
        Dir::open(&faulty).expect("the directory opens"),
        Options::default(),
    )
    .and_then(|(mut journal, _)| journal.append(1, &[9; 40]));
    assert!(failed.is_err(), "the faulty volume's flush fails");
}
