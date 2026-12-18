// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One stream engine (WP-5.1): the Host owns it, and no Plane keeps a journal, a STATE or a reserve
//! of its own; the one durable file a Plane may keep beside it is a derived index,
//! `permguard_stream::engine::DERIVED_INDEXES` (`req1-iam-community.md` A structural change,
//! S-001: the Data Plane's legacy spool and journals are gone). A seeded engine is found wherever
//! it is put.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use permguard_stream::engine::DERIVED_INDEXES;

/// The crates whose code is a Plane's, or a Plane's record library.
const PLANE_CRATES: [&str; 5] = [
    "crates/permguard-data-plane/src",
    "crates/permguard-control-plane/src",
    "crates/permguard-decisions/src",
    "crates/permguard-events/src",
    "crates/permguard-languages/src",
];

/// What marks a durable stream engine: a journal, the storage library's or a legacy one, a file
/// opened or flushed by hand, or the files a journal of its own keeps beside its segments.
const MARKERS: [&str; 8] = [
    "storage::journal",
    "journal::Journal",
    "Journal::open",
    "OpenOptions",
    "sync_data(",
    "\"RESERVE\"",
    "\"STATE\"",
    "\"seg-",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The Rust sources below `dir`, as paths relative to `root`.
fn sources(root: &Path, dir: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![root.join(dir)];
    while let Some(path) = pending.pop() {
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).expect("a directory") {
                pending.push(entry.expect("an entry").path());
            }
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !path.components().any(|part| part.as_os_str() == "tests")
            && path.file_name().is_none_or(|name| name != "tests.rs")
        {
            found.push(
                path.strip_prefix(root)
                    .expect("below the root")
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    found.sort();
    found
}

/// The sources among `files`, with their text, that carry a marker and are no derived index.
fn offenders<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<String> {
    files
        .into_iter()
        .filter(|(path, _)| !DERIVED_INDEXES.contains(path))
        .filter_map(|(path, text)| {
            MARKERS
                .iter()
                .find(|marker| text.contains(*marker))
                .map(|marker| format!("{path}: {marker}"))
        })
        .collect()
}

#[test]
fn no_plane_owns_a_stream_engine_beyond_the_named_index() {
    let root = root();
    let files: Vec<(String, String)> = PLANE_CRATES
        .iter()
        .flat_map(|dir| sources(&root, dir))
        .map(|path| {
            let text = std::fs::read_to_string(root.join(&path)).expect("the source reads");
            (path, text)
        })
        .collect();
    assert!(files.len() > 20, "the Plane sources were found");
    let offenders = offenders(
        files
            .iter()
            .map(|(path, text)| (path.as_str(), text.as_str())),
    );
    assert!(
        offenders.is_empty(),
        "a Plane keeps a stream engine of its own; register a descriptor with the Host's engine \
         (`permguard_stream::engine`) instead:\n{}",
        offenders.join("\n")
    );
    // Every listed index still exists and still needs its place: one that moved, or no longer
    // keeps a file, leaves the list.
    for index in DERIVED_INDEXES {
        let (_, text) = files
            .iter()
            .find(|(path, _)| path == index)
            .unwrap_or_else(|| panic!("`{index}` is listed as a derived index and is gone"));
        assert!(
            MARKERS.iter().any(|marker| text.contains(*marker)),
            "`{index}` is listed as a derived index and keeps no file: take it off the list"
        );
    }
}

#[test]
fn a_seeded_stream_engine_is_found_wherever_it_is_put() {
    for marker in MARKERS {
        let text = format!("const FILE: &str = {marker};");
        let seeded = offenders([(
            "crates/permguard-data-plane/src/new_spool.rs",
            text.as_str(),
        )]);
        assert_eq!(seeded.len(), 1, "{marker}");
    }
    assert!(
        offenders([(DERIVED_INDEXES[0], "use std::fs::OpenOptions;")]).is_empty(),
        "a derived index is allowed"
    );
    // The Data Plane's legacy spool and journals are gone, and so is their place on the list.
    for gone in [
        "crates/permguard-decisions/src/spool.rs",
        "crates/permguard-data-plane/src/temporal/imports.rs",
        "crates/permguard-data-plane/src/temporal/streams.rs",
    ] {
        assert_eq!(
            offenders([(gone, "use std::fs::OpenOptions;")]).len(),
            1,
            "{gone}"
        );
    }
}
