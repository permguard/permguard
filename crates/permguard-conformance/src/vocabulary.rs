// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The old vocabulary, checked (`req1-iam-community.md` The old vocabulary, checked, What
//! iteration 2 renamed; D25): no tracked file names what iteration 2 replaced, outside the
//! CHANGELOG, but where a word keeps another meaning.
//!
//! `vocabulary.json` holds three lists:
//!
//! | List      | Holds                                                                                |
//! | --------- | ------------------------------------------------------------------------------------ |
//! | `skipped` | the files never read, each with why: the CHANGELOG                                    |
//! | `names`   | each name replaced, as a regular expression, and what it is now                      |
//! | `allowed` | the lines that keep another meaning: the names, the files and what else the line says, each with why |
//!
//! Every file `git ls-files` lists, the ones added and not committed yet among them, is read line by
//! line, binary files aside. A line that matches a
//! name and no allowed entry for it is a hit. The check fails on any hit, and on an allowed entry
//! that allows nothing, so the list holds no reason that has lost its line.

use std::path::Path;

use regex::{Regex, RegexSet};
use serde::Deserialize;

/// The list, as `vocabulary.json` writes it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vocabulary {
    /// What the file is, for whoever opens it.
    pub note: String,
    pub skipped: Vec<Skipped>,
    pub names: Vec<Name>,
    pub allowed: Vec<Allowed>,
}

/// A file never read.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// A name iteration 2 replaced.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Name {
    pub name: String,
    /// A regular expression a line names it by.
    pub pattern: String,
    /// What it is now, said beside each hit.
    pub now: String,
}

/// Lines that keep another meaning.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    /// The names it allows.
    pub names: Vec<String>,
    /// The files it allows them in, a directory ending in `/`; every file when empty.
    #[serde(default)]
    pub paths: Vec<String>,
    /// A regular expression the line must match too; any line of those files when absent.
    #[serde(default)]
    pub line: Option<String>,
    pub reason: String,
}

/// A line that names a replaced name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub path: String,
    pub line: usize,
    pub name: String,
    pub now: String,
}

impl std::fmt::Display for Hit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}: `{}`, now {}",
            self.path, self.line, self.name, self.now
        )
    }
}

/// What a check found.
#[derive(Debug, Default)]
pub struct Report {
    /// The files read.
    pub files: usize,
    pub hits: Vec<Hit>,
    /// The reasons of the allowed entries that allowed nothing.
    pub unused: Vec<String>,
}

/// The list, its expressions compiled, with what each allowed entry allowed so far.
pub struct Rules {
    vocabulary: Vocabulary,
    names: RegexSet,
    lines: Vec<Option<Regex>>,
    used: Vec<usize>,
}

impl Rules {
    /// Compiles `vocabulary`: every expression must compile, every allowed entry name a name of
    /// the list and say why.
    pub fn new(vocabulary: Vocabulary) -> Result<Self, String> {
        let names = RegexSet::new(vocabulary.names.iter().map(|name| &name.pattern))
            .map_err(|error| format!("a name's pattern: {error}"))?;
        let mut lines = Vec::new();
        for allowed in &vocabulary.allowed {
            if allowed.reason.trim().is_empty() {
                return Err(format!(
                    "an allowed entry of {:?} says no reason",
                    allowed.names
                ));
            }
            if let Some(unknown) = allowed
                .names
                .iter()
                .find(|name| !vocabulary.names.iter().any(|known| &known.name == *name))
            {
                return Err(format!(
                    "an allowed entry names `{unknown}`, which is no name"
                ));
            }
            lines.push(
                allowed
                    .line
                    .as_deref()
                    .map(Regex::new)
                    .transpose()
                    .map_err(|error| format!("an allowed line: {error}"))?,
            );
        }
        let used = vec![0; vocabulary.allowed.len()];
        Ok(Self {
            vocabulary,
            names,
            lines,
            used,
        })
    }

    /// Whether `path` is never read.
    pub fn skips(&self, path: &str) -> bool {
        self.vocabulary
            .skipped
            .iter()
            .any(|skipped| covers(&skipped.path, path))
    }

    /// The hits of `text`, the file at `path`, each line judged against every name.
    pub fn judge(&mut self, path: &str, text: &str) -> Vec<Hit> {
        let mut hits = Vec::new();
        for (number, line) in text.lines().enumerate() {
            for index in self.names.matches(line).iter() {
                let name = &self.vocabulary.names[index];
                let allowed = self
                    .vocabulary
                    .allowed
                    .iter()
                    .enumerate()
                    .find(|(at, allowed)| {
                        allowed.names.contains(&name.name)
                            && (allowed.paths.is_empty()
                                || allowed.paths.iter().any(|allowed| covers(allowed, path)))
                            && self.lines[*at]
                                .as_ref()
                                .is_none_or(|expression| expression.is_match(line))
                    });
                match allowed {
                    Some((at, _)) => self.used[at] += 1,
                    None => hits.push(Hit {
                        path: path.to_owned(),
                        line: number + 1,
                        name: name.name.clone(),
                        now: name.now.clone(),
                    }),
                }
            }
        }
        hits
    }

    /// The reasons of the allowed entries that allowed nothing so far.
    pub fn unused(&self) -> Vec<String> {
        self.vocabulary
            .allowed
            .iter()
            .zip(&self.used)
            .filter(|(_, used)| **used == 0)
            .map(|(allowed, _)| allowed.reason.clone())
            .collect()
    }
}

/// Whether the entry `listed`, a file or a directory ending in `/`, covers `path`.
fn covers(listed: &str, path: &str) -> bool {
    if listed.ends_with('/') {
        path.starts_with(listed)
    } else {
        path == listed
    }
}

/// The list at the root of this crate.
pub fn rules(root: &Path) -> Result<Rules, String> {
    let path = root.join("crates/permguard-conformance/vocabulary.json");
    let text =
        std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let vocabulary: Vocabulary =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    for skipped in &vocabulary.skipped {
        if !root.join(&skipped.path).exists() {
            return Err(format!("the skipped `{}` does not exist", skipped.path));
        }
    }
    Rules::new(vocabulary)
}

/// Reads every file of `root` that `git` tracks or would, but the skipped ones and binary files,
/// against `rules`.
pub fn check(root: &Path, rules: &mut Rules) -> Result<Report, String> {
    let listed = std::process::Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .current_dir(root)
        .output()
        .map_err(|error| format!("git ls-files: {error}"))?;
    if !listed.status.success() {
        return Err(format!(
            "git ls-files: {}",
            String::from_utf8_lossy(&listed.stderr)
        ));
    }
    let mut report = Report::default();
    for path in listed.stdout.split(|byte| *byte == 0) {
        let Ok(path) = std::str::from_utf8(path) else {
            return Err("git lists a path that is not UTF-8".to_owned());
        };
        if path.is_empty() || rules.skips(path) {
            continue;
        }
        // A file listed and gone from the working tree, or a submodule, holds no line.
        let Ok(bytes) = std::fs::read(root.join(path)) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        report.files += 1;
        report.hits.extend(rules.judge(path, text));
    }
    report.unused = rules.unused();
    Ok(report)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn rules() -> Rules {
        Rules::new(
            serde_json::from_value(serde_json::json!({
                "note": "a test's",
                "skipped": [{ "path": "CHANGELOG.md", "reason": "the history" }],
                "names": [
                    { "name": "service account", "pattern": "(?i)service[ _-]?accounts?", "now": "an identity" },
                    { "name": "attestation", "pattern": "(?i)attestations?", "now": "a credential" }
                ],
                "allowed": [
                    { "names": ["service account"], "paths": ["charts/"], "line": "kind: ServiceAccount", "reason": "Kubernetes" },
                    { "names": ["attestation"], "paths": ["src/attestation.rs"], "reason": "a decision's" },
                    { "names": ["attestation"], "line": "never matched", "reason": "stale" }
                ]
            }))
            .expect("the list reads"),
        )
        .expect("the list compiles")
    }

    /// A line naming a replaced name is a hit, named with what it is now; the same name where an
    /// entry allows it, by its file and by what the line says, is none.
    #[test]
    fn a_name_is_a_hit_unless_an_entry_allows_its_file_and_its_line() {
        let mut rules = rules();
        assert_eq!(
            rules.judge("src/lib.rs", "a line\nthe service account's key\n"),
            [Hit {
                path: "src/lib.rs".to_owned(),
                line: 2,
                name: "service account".to_owned(),
                now: "an identity".to_owned(),
            }]
        );
        assert!(
            rules
                .judge("charts/sa.yaml", "kind: ServiceAccount\n")
                .is_empty()
        );
        assert_eq!(
            rules
                .judge("charts/sa.yaml", "serviceAccountName: x\n")
                .len(),
            1,
            "allowed in the file only on the line it names"
        );
        assert!(
            rules
                .judge("src/attestation.rs", "// an Attestation\n")
                .is_empty()
        );
        assert_eq!(
            rules.judge("src/host.rs", "PERMGUARD_ATTESTATION_CERT\n")[0].name,
            "attestation",
            "a name in any case"
        );
    }

    /// The CHANGELOG is never read; an entry that allowed nothing is reported by its reason.
    #[test]
    fn the_changelog_is_skipped_and_an_entry_that_allows_nothing_is_reported() {
        let mut rules = rules();
        assert!(rules.skips("CHANGELOG.md"));
        assert!(!rules.skips("docs/CHANGELOG.md.bak"));
        rules.judge("charts/sa.yaml", "kind: ServiceAccount\n");
        rules.judge("src/attestation.rs", "attestation\n");
        assert_eq!(rules.unused(), ["stale"]);
    }

    /// An entry naming no name of the list, or saying no reason, refuses the list.
    #[test]
    fn an_entry_of_no_name_or_no_reason_is_refused() {
        let list = |allowed: serde_json::Value| {
            Rules::new(
                serde_json::from_value(serde_json::json!({
                    "note": "",
                    "skipped": [],
                    "names": [{ "name": "rights", "pattern": "rights", "now": "permissions" }],
                    "allowed": [allowed]
                }))
                .expect("the list reads"),
            )
        };
        assert!(
            list(serde_json::json!({ "names": ["roles"], "reason": "x" }))
                .err()
                .is_some_and(|why| why.contains("`roles`, which is no name"))
        );
        assert!(
            list(serde_json::json!({ "names": ["rights"], "reason": " " }))
                .err()
                .is_some_and(|why| why.contains("says no reason"))
        );
    }
}
