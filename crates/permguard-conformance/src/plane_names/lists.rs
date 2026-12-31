// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The three lists of `plane_names.json`, and what they and the sources disagree on.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use super::{Hit, read};

/// The four parts of rule 2 that name Planes on purpose.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    /// The ids and their kinds, a ring's name among them.
    Ids,
    /// The generated contracts and the registered codes, types and services.
    Contracts,
    /// The authorization model, with how a Host reaches and trusts the Authority Plane.
    Authorization,
    /// The platform record, with the registration, the shipping and the reports every Host does.
    Platform,
}

/// One entry of what stays: the names a file keeps, and why.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// The file, relative to the repository root.
    pub source: String,
    /// The items of it, as a hit names them; the whole file without any.
    #[serde(default)]
    pub within: Vec<String>,
    pub names: Vec<String>,
    /// The part of rule 2 it is, in the closed list alone.
    #[serde(default)]
    pub part: Option<Part>,
    /// What it is there, or what the word means there.
    pub reason: String,
}

impl Kept {
    fn covers(&self, hit: &Hit) -> bool {
        self.source == hit.source
            && (self.within.is_empty() || self.within.contains(&hit.item))
            && self.names.contains(&hit.name)
    }
}

/// What a file still names, until a package removes it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// The file, relative to the repository root.
    pub source: String,
    /// The items of it, as a hit names them, when two packages share the file; what no such entry
    /// names is the one's without any.
    #[serde(default)]
    pub within: Vec<String>,
    /// The package of the iteration that removes it: `WP-07`.
    pub until: String,
    /// How many times it holds each name.
    pub names: BTreeMap<String, usize>,
}

/// `plane_names.json`, beside this crate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lists {
    /// What the lists are, for who opens the file.
    pub note: String,
    pub closed: Vec<Kept>,
    pub other: Vec<Kept>,
    pub exceptions: Vec<Exception>,
}

/// Reads `plane_names.json` beside this crate.
pub fn lists(root: &Path) -> Result<Lists, String> {
    let path = root.join("crates/permguard-conformance/plane_names.json");
    serde_json::from_str(&read(&path)?).map_err(|e| format!("{}: {e}", path.display()))
}

/// What the lists and the sources disagree on, each as a line that says what to do.
pub fn judge(hits: &[Hit], lists: &Lists) -> Vec<String> {
    let mut problems = Vec::new();
    let kept: Vec<(&str, &Kept)> = lists
        .closed
        .iter()
        .map(|entry| ("closed", entry))
        .chain(lists.other.iter().map(|entry| ("other", entry)))
        .collect();
    let mut kept_names = BTreeSet::new();
    let mut kept_items = BTreeSet::new();
    let mut counted: BTreeMap<(usize, &str), Vec<&Hit>> = BTreeMap::new();
    for hit in hits {
        let mut covered = false;
        for (index, (_, entry)) in kept.iter().enumerate() {
            if entry.covers(hit) {
                covered = true;
                kept_names.insert((index, hit.name.as_str()));
                kept_items.insert((index, hit.item.as_str()));
            }
        }
        if covered {
            continue;
        }
        match exception_of(hit, &lists.exceptions) {
            Some(index) => counted
                .entry((index, hit.name.as_str()))
                .or_default()
                .push(hit),
            None => problems.push(format!("{hit}: a shared crate names no Plane")),
        }
    }
    for (index, (list, entry)) in kept.iter().enumerate() {
        if entry.part.is_some() != (*list == "closed") {
            problems.push(format!(
                "{list}: {}: an entry has a part of rule 2 in the closed list, and there alone",
                entry.source
            ));
        }
        problems.extend(
            entry
                .names
                .iter()
                .filter(|name| !kept_names.contains(&(index, name.as_str())))
                .map(|name| format!("{list}: {} no longer holds {name}: strike it", entry.source)),
        );
        problems.extend(
            entry
                .within
                .iter()
                .filter(|item| !kept_items.contains(&(index, item.as_str())))
                .map(|item| {
                    format!(
                        "{list}: `{item}` of {} holds none of its names any more: strike it",
                        entry.source
                    )
                }),
        );
    }
    for (index, exception) in lists.exceptions.iter().enumerate() {
        let (source, until) = (&exception.source, &exception.until);
        if !is_package(until) {
            problems.push(format!(
                "exceptions: {source} until `{until}`, which is no package of the iteration"
            ));
        }
        problems.extend(
            exception
                .within
                .iter()
                .filter(|item| {
                    !counted
                        .iter()
                        .any(|((of, _), hits)| *of == index && hits.iter().any(|hit| hit.item == **item))
                })
                .map(|item| {
                    format!(
                        "exceptions: `{item}` of {source} holds none of its names any more: strike it"
                    )
                }),
        );
        for (name, count) in &exception.names {
            let found = counted
                .get(&(index, name.as_str()))
                .map_or(&[][..], Vec::as_slice);
            match found.len() {
                0 => problems.push(format!(
                    "exceptions: {source} no longer holds {name}: strike it"
                )),
                fewer if fewer < *count => problems.push(format!(
                    "exceptions: {source} holds {name} {fewer} times, not {count}: write {fewer}"
                )),
                more if more > *count => {
                    problems.push(format!(
                        "{source} holds {name} {more} times, {count} known until {until}: a shared \
                         crate names no Plane"
                    ));
                    problems.extend(found.iter().map(|hit| format!("  {hit}")));
                }
                _ => {}
            }
        }
    }
    problems
}

/// The exception that counts `hit`: the one that names its item before the one of the whole file.
fn exception_of(hit: &Hit, exceptions: &[Exception]) -> Option<usize> {
    let of = |scoped: bool| {
        exceptions.iter().position(|exception| {
            exception.source == hit.source
                && exception.names.contains_key(&hit.name)
                && if scoped {
                    exception.within.contains(&hit.item)
                } else {
                    exception.within.is_empty()
                }
        })
    };
    of(true).or_else(|| of(false))
}

/// Whether `until` is a package that removes exceptions: `WP-03` to `WP-10`.
fn is_package(until: &str) -> bool {
    until
        .strip_prefix("WP-")
        .filter(|number| number.len() == 2)
        .and_then(|number| number.parse::<u8>().ok())
        .is_some_and(|number| (3..=10).contains(&number))
}
