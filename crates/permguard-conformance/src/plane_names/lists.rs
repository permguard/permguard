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

/// One entry of what stays: the names a file keeps, how many of each, and why.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kept {
    /// The file, relative to the repository root.
    pub source: String,
    /// The items of it, as a hit names them; what no such entry names is the one's without any.
    #[serde(default)]
    pub within: Vec<String>,
    /// How many times it holds each name.
    pub names: BTreeMap<String, usize>,
    /// The part of rule 2 it is, in the closed list alone.
    #[serde(default)]
    pub part: Option<Part>,
    /// What it is there, or what the word means there.
    pub reason: String,
}

/// What a file still names, until a package removes it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// The file, relative to the repository root.
    pub source: String,
    /// The items of it, as a hit names them, when two packages share the file.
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

/// An entry of any list: what it counts, and why it may.
struct Entry<'a> {
    list: &'static str,
    source: &'a str,
    within: &'a [String],
    names: &'a BTreeMap<String, usize>,
    /// What a name over its count is told: `kept as …`, `known until WP-07`.
    known: String,
}

impl Entry<'_> {
    /// The file, with the items of it when the entry is of some alone.
    fn place(&self) -> String {
        match self.within {
            [] => self.source.to_owned(),
            items => format!("{} in `{}`", self.source, items.join("`, `")),
        }
    }

    fn counts(&self, hit: &Hit) -> bool {
        self.source == hit.source && self.names.contains_key(&hit.name)
    }
}

/// What the lists and the sources disagree on, each as a line that says what to do.
///
/// Every entry of every list is a count, so a name added beside those kept on purpose is refused as
/// one added beside those still to go.
pub fn judge(hits: &[Hit], lists: &Lists) -> Vec<String> {
    let mut problems = Vec::new();
    let mut entries = Vec::new();
    for (list, kept) in lists
        .closed
        .iter()
        .map(|entry| ("closed", entry))
        .chain(lists.other.iter().map(|entry| ("other", entry)))
    {
        if kept.part.is_some() != (list == "closed") {
            problems.push(format!(
                "{list}: {}: an entry has a part of rule 2 in the closed list, and there alone",
                kept.source
            ));
        }
        entries.push(Entry {
            list,
            source: &kept.source,
            within: &kept.within,
            names: &kept.names,
            known: format!("kept as {}", kept.reason),
        });
    }
    for exception in &lists.exceptions {
        let (source, until) = (&exception.source, &exception.until);
        if !is_package(until) {
            problems.push(format!(
                "exceptions: {source} until `{until}`, which is no package of the iteration"
            ));
        }
        entries.push(Entry {
            list: "exceptions",
            source,
            within: &exception.within,
            names: &exception.names,
            known: format!("known until {until}"),
        });
    }

    let mut counted: Vec<Vec<&Hit>> = entries.iter().map(|_| Vec::new()).collect();
    let mut twice = BTreeSet::new();
    for hit in hits {
        // The entry that names the item comes before the one of the whole file.
        let of = |scoped: bool| -> Vec<usize> {
            (0..entries.len())
                .filter(|index| {
                    let entry = &entries[*index];
                    entry.counts(hit)
                        && if scoped {
                            entry.within.contains(&hit.item)
                        } else {
                            entry.within.is_empty()
                        }
                })
                .collect()
        };
        let mut found = of(true);
        if found.is_empty() {
            found = of(false);
        }
        match found[..] {
            [] => problems.push(format!("{hit}: a shared crate names no Plane")),
            [index] => counted[index].push(hit),
            [index, ..] => {
                counted[index].push(hit);
                twice.insert((hit.source.as_str(), hit.name.as_str()));
            }
        }
    }
    problems.extend(
        twice
            .into_iter()
            .map(|(source, name)| format!("{source}: {name} is counted by two entries: keep one")),
    );
    for (entry, found) in entries.iter().zip(&counted) {
        problems.extend(miscounted(entry, found));
    }
    problems
}

/// What is wrong with the count of one entry, `found` the hits it is of.
fn miscounted(entry: &Entry<'_>, found: &[&Hit]) -> Vec<String> {
    let (list, source, place) = (entry.list, entry.source, entry.place());
    let mut problems: Vec<String> = entry
        .within
        .iter()
        .filter(|item| !found.iter().any(|hit| hit.item == **item))
        .map(|item| {
            format!("{list}: `{item}` of {source} holds none of its names any more: strike it")
        })
        .collect();
    for (name, count) in entry.names {
        let found: Vec<&&Hit> = found.iter().filter(|hit| hit.name == *name).collect();
        match found.len() {
            0 => problems.push(format!("{list}: {place} no longer holds {name}: strike it")),
            fewer if fewer < *count => problems.push(format!(
                "{list}: {place} holds {name} {fewer} times, not {count}: write {fewer}"
            )),
            more if more > *count => {
                problems.push(format!(
                    "{place} holds {name} {more} times, {count} {}: a shared crate names no Plane",
                    entry.known
                ));
                problems.extend(found.iter().map(|hit| format!("  {hit}")));
            }
            _ => {}
        }
    }
    problems
}

/// Whether `until` is a package that removes exceptions: `WP-03` to `WP-10`.
fn is_package(until: &str) -> bool {
    until
        .strip_prefix("WP-")
        .filter(|number| number.len() == 2)
        .and_then(|number| number.parse::<u8>().ok())
        .is_some_and(|number| (3..=10).contains(&number))
}
