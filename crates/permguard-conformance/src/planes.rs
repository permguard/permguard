// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Which package of the workspace is of which Plane, for every check that asks.
//!
//! A package says it by its name, `permguard-<kind>-plane` or `permguard-<kind>-plane-…`, so a
//! Plane added is one without being listed; [`OF_A_PLANE`] holds the few whose name does not.

use std::path::Path;

/// The packages of a Plane whose name does not say it, with the kind of the Plane.
pub const OF_A_PLANE: &[(&str, &str)] = &[
    // The executable a Data Plane starts to evaluate policies apart from its own process: nothing
    // else starts it, and it goes with the Data Plane.
    ("permguard-evaluation-worker", "data"),
];

/// The kind of the Plane `package` is of, `control` of `permguard-control-plane-server`, if it is
/// one's.
pub fn plane_of(package: &str) -> Option<&str> {
    if let Some((_, kind)) = OF_A_PLANE.iter().find(|(known, _)| *known == package) {
        return Some(kind);
    }
    let (kind, rest) = package.strip_prefix("permguard-")?.split_once("-plane")?;
    (!kind.is_empty() && (rest.is_empty() || rest.starts_with('-'))).then_some(kind)
}

/// The workspace's packages, by the folders of `crates/`, in name order.
pub fn packages(root: &Path) -> Result<Vec<String>, String> {
    let crates = root.join("crates");
    let entries = std::fs::read_dir(&crates).map_err(|e| format!("{}: {e}", crates.display()))?;
    let mut packages: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.path().join("Cargo.toml").is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    packages.sort();
    Ok(packages)
}
