// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The shared crates name no Plane (`req5-plane-isolation.md` Rules, 2; ISO-003).
//!
//! Every crate of the workspace has one [`Scope`]. This check reads the sources and the migrations
//! of the shared ones and of the capabilities, outside test code and comments, and finds the
//! [`Name`]s of a Plane in them:
//!
//! | What a Plane is named by | Seen as                                                                                                |
//! | ------------------------ | ------------------------------------------------------------------------------------------------------ |
//! | its kind                 | `control plane` in an identifier or a text, however joined; the text `"control"`; the variant `Control` |
//! | its ring or its task     | `control.attest`, `policy.mirror`, `CONTROL_ATTEST`, `PolicyMirror`                                     |
//! | its section              | the text `"notp"`, `PERMGUARD_NOTP_…`, `NotpSection`, `notp`                                            |
//! | its table or its metric  | `permguard_ledger_refs`, `permguard_evaluation_…` in a text or a migration                              |
//!
//! An identifier and a text are read as the words they are written with, so `DataPlane`,
//! `data_plane`, `DATA_PLANE`, `"data-plane"` and `"the Data Plane"` are one name, and `metadata
//! planes` is not. A constant that holds a name is that name wherever it is used: `SETTING_LOG_MODE`
//! holds `PERMGUARD_DECISIONS_LOG_MODE`, and moving the constant away leaves nothing behind. The
//! kinds and the tables are read from the Planes' own packages and migrations, so a Plane or a
//! table added is looked for without being listed here.
//!
//! What is found is in one of the three lists of `plane_names.json`, or the check fails:
//!
//! | List         | Holds                                                                                              |
//! | ------------ | -------------------------------------------------------------------------------------------------- |
//! | `closed`     | what names Planes on purpose, in the four parts rule 2 keeps: it stays                              |
//! | `other`      | a word of a Plane that means something else there: `"audit"`, the Host's own trail                  |
//! | `exceptions` | today's distance from the rule: how many of each name a file holds, and the package that removes it |
//!
//! An exception is a count, so a name added beside one that is known is refused, and one removed
//! makes the number stale: the list only shrinks. An entry that covers nothing fails the check in
//! every list.
//!
//! What it does not see: a Plane named by nothing of the above, as the word `membership` in the
//! Host, which is the packages' own to remove and `tests/build_graphs.rs`'s to hold; and a name put
//! together at run time. `task check:planes` runs this check.

mod lists;
mod names;
mod scan;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub use lists::{Exception, Kept, Lists, Part, judge, lists};
use names::Of;
pub use names::{Name, names};
pub use scan::{Hit, scan};
use scan::{Reading, constants, scan_migration, scan_tokens, tokens_of};

use crate::planes::{packages, plane_of};
use crate::source_tokens::{test_files, under};

/// What a crate is to the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Every server's: it names no Plane.
    Shared,
    /// A capability on its own, which the Planes that use it select: it names no Plane either, and
    /// may name a capability.
    Capability,
    /// It names Planes on purpose, whole: rule 2's ids and generated contracts.
    Names(&'static str),
    /// One Plane's own.
    OfAPlane,
    /// Divided by Plane inside, a feature for each: `tests/build_graphs.rs` holds each to its own.
    ByPlane,
    /// What composes the Planes, and so names them.
    Root,
}

/// The crates that are no Plane's package, which [`plane_of`] tells.
const SCOPES: &[(&str, Scope)] = &[
    ("permguard-canonical", Scope::Shared),
    ("permguard-core", Scope::Shared),
    ("permguard-database", Scope::Shared),
    ("permguard-host", Scope::Shared),
    ("permguard-host-postgres", Scope::Shared),
    ("permguard-host-postgres-s3", Scope::Shared),
    ("permguard-net", Scope::Shared),
    ("permguard-objects", Scope::Shared),
    ("permguard-offline", Scope::Shared),
    ("permguard-owner-only", Scope::Shared),
    ("permguard-postgres", Scope::Shared),
    ("permguard-runtime", Scope::Shared),
    ("permguard-s3", Scope::Shared),
    ("permguard-server", Scope::Shared),
    ("permguard-std", Scope::Shared),
    ("permguard-telemetry", Scope::Shared),
    ("permguard-tls", Scope::Shared),
    ("permguard-transport", Scope::Shared),
    ("permguard-decisions", Scope::Capability),
    ("permguard-evaluator", Scope::Capability),
    ("permguard-events", Scope::Capability),
    ("permguard-language-cedar", Scope::Capability),
    ("permguard-language-core", Scope::Capability),
    ("permguard-language-dogwood", Scope::Capability),
    ("permguard-language-rego", Scope::Capability),
    ("permguard-languages", Scope::Capability),
    ("permguard-mirror", Scope::Capability),
    ("permguard-notp", Scope::Capability),
    ("permguard-stream", Scope::Capability),
    ("permguard-sync", Scope::Capability),
    (
        "permguard-authority-contract",
        Scope::Names("the Authority Plane's runtime contract, shared on purpose"),
    ),
    (
        "permguard-contracts",
        Scope::Names("the generated contracts"),
    ),
    ("permguard-id", Scope::Names("the ids and their kinds")),
    ("permguard-client", Scope::ByPlane),
    ("permguard-all-in-one", Scope::Root),
    ("permguard-cli", Scope::Root),
    ("permguard-conformance", Scope::Root),
    ("permguard-embedded", Scope::Root),
];

/// The scope of the crate `name`, `None` when it has none.
pub fn scope_of(name: &str) -> Option<Scope> {
    if plane_of(name).is_some() {
        return Some(Scope::OfAPlane);
    }
    SCOPES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, scope)| *scope)
}

/// What the scan read and what it found.
#[derive(Debug, Default)]
pub struct Report {
    /// The files read.
    pub files: usize,
    /// Every name found, sorted.
    pub hits: Vec<Hit>,
}

/// Every name of a Plane in the shared crates and the capabilities under `root`, outside their test
/// code.
pub fn find(root: &Path) -> Result<Report, String> {
    let names = names(root)?;
    let mut sources = Vec::new();
    let mut migrated = Vec::new();
    for package in packages(root)? {
        let of = match scope_of(&package) {
            Some(Scope::Shared) => None,
            Some(Scope::Capability) => Some(Of::Plane),
            Some(_) => continue,
            None => {
                return Err(format!("{package} has no scope: give it one in SCOPES"));
            }
        };
        for path in crate::durability::sources_of(root, &package) {
            let text = read(&path)?;
            sources.push((path, text, of));
        }
        for path in migrations(root, &package) {
            let text = read(&path)?;
            migrated.push((path, text, of));
        }
    }
    let tests = test_files(
        sources
            .iter()
            .map(|(path, text, _)| (path.as_path(), text.as_str())),
    );
    sources.retain(|(path, _, _): &(PathBuf, String, Option<Of>)| !under(&tests, path));
    let mut report = Report {
        files: sources.len() + migrated.len(),
        hits: Vec::new(),
    };
    let mut read_as = Vec::new();
    for (path, text, of) in sources {
        let source = relative(root, &path);
        match tokens_of(&source, &text) {
            Ok(tokens) => read_as.push((source, tokens, of)),
            Err(unread) => report.hits.push(unread),
        }
    }
    for scope in [None, Some(Of::Plane)] {
        let looked_for: Vec<&Name> = names
            .iter()
            .filter(|name| scope.is_none_or(|of| of == name.of))
            .collect();
        let mut public: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (_, tokens, _) in &read_as {
            // A name of one word, `DATA`, is a file's own.
            for (name, of) in constants(tokens, &looked_for, |name| name.contains('_')) {
                public.entry(name).or_default().extend(of);
            }
        }
        let reading = Reading {
            names: &looked_for,
            public: &public,
        };
        for (source, tokens, _) in read_as.iter().filter(|(_, _, of)| *of == scope) {
            report
                .hits
                .extend(scan_tokens(source, tokens.clone(), &reading));
        }
        for (path, text, _) in migrated.iter().filter(|(_, _, of)| *of == scope) {
            report
                .hits
                .extend(scan_migration(&relative(root, path), text, &looked_for));
        }
    }
    report.hits.sort();
    Ok(report)
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The scopes given to crates that are not there.
pub fn stale_scopes(root: &Path) -> Result<Vec<&'static str>, String> {
    let packages = packages(root)?;
    Ok(SCOPES
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| !packages.iter().any(|package| package == name))
        .collect())
}

fn migrations(root: &Path, package: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut directories = vec![root.join(format!("crates/{package}/migrations"))];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "sql") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}
