// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The names looked for: what they are, whose, and how an identifier or a text holds one.

use std::collections::BTreeSet;
use std::path::Path;

use super::{migrations, read};
use crate::planes::{packages, plane_of};

/// Where a name is looked for, and how it is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum In {
    /// An identifier or a text that holds its words, one after the other, however they are joined.
    Words,
    /// A text that holds its words: an identifier of them means something else.
    WordsOfText,
    /// An identifier or a text that holds it as it is spelled, up to a `_` or its end.
    Spelled,
    /// A text that holds it as it is spelled: an identifier of it is a crate's.
    SpelledInText,
    /// The whole of a text.
    WholeText,
    /// The whole of an identifier.
    WholeIdentifier,
    /// A variant: the identifier after `::`, or one an `enum` declares.
    Variant,
}

/// Whose a name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Of {
    /// A Plane's: neither a shared crate nor a capability holds it.
    Plane,
    /// A capability's that some Planes select: no shared crate holds it, a capability may.
    Capability,
}

/// One name of a Plane, or of a capability only some Planes select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    pub(super) text: String,
    /// The words of it.
    pub(super) words: Vec<String>,
    pub(super) of: Of,
    pub(super) within: In,
}

impl Name {
    fn new(text: &str, of: Of, within: In) -> Self {
        Self {
            text: text.to_owned(),
            words: words(text),
            of,
            within,
        }
    }

    /// What a hit and the lists call it: a whole text in quotes and a variant after `::`, which
    /// tells them from the same word in an identifier.
    pub fn called(&self) -> String {
        match self.within {
            In::WholeText => format!("\"{}\"", self.text),
            In::Variant => format!("::{}", self.text),
            _ => self.text.clone(),
        }
    }
}

/// The names beside the kinds and the tables of the Planes' own migrations.
const NAMES: &[(Of, In, &[&str])] = &[
    // The rings. `AuthorityTrust` is how a Host trusts the Authority Plane, and no ring.
    (Of::Plane, In::Words, &["control attest", "data attest"]),
    (
        Of::Plane,
        In::WordsOfText,
        &["authority tokens", "authority trust"],
    ),
    // The tasks.
    (Of::Plane, In::Words, &["zone secrets"]),
    (
        Of::Capability,
        In::Words,
        &[
            "policy mirror",
            "decisions ship",
            "events ship",
            "events import",
        ],
    ),
    // The sections: their settings, their types and their members.
    (
        Of::Plane,
        In::Spelled,
        &[
            "PERMGUARD_AUDIT_HOST_DEAD",
            "PERMGUARD_AUDIT_PLANE",
            "PERMGUARD_AUDIT_QUARANTINE",
            "PERMGUARD_AUTHORITY",
            "PERMGUARD_AUTHZ",
            "PERMGUARD_CONTROL",
            "PERMGUARD_DATA",
            "PERMGUARD_EVALUATION",
            "PERMGUARD_INVENTORY_HOST_DEAD",
            "PERMGUARD_INVENTORY_PLANE",
            "PERMGUARD_MEMBERSHIP",
            "PERMGUARD_SECRETS_COORDINATOR",
            "PERMGUARD_SECRETS_ZONE",
            "PERMGUARD_STORAGE_GC",
            "PERMGUARD_TENANTS",
        ],
    ),
    (
        Of::Capability,
        In::Spelled,
        &[
            "PERMGUARD_DECISIONS",
            "PERMGUARD_EVENTS",
            "PERMGUARD_EXPERIMENTAL",
            "PERMGUARD_HOST_COORDINATOR",
            "PERMGUARD_KEYS_TOKENS",
            "PERMGUARD_MIRRORS",
            "PERMGUARD_NOTP",
            "PERMGUARD_STREAM",
        ],
    ),
    (
        Of::Plane,
        In::Words,
        &[
            "evaluation concurrency",
            "evaluation queue",
            "fence ack",
            "host dead after",
            "membership section",
            "quarantine host quota",
            "tenants section",
        ],
    ),
    (
        Of::Capability,
        In::Words,
        &[
            "decision log",
            "dogwood",
            "experimental section",
            "mirror",
            "mirrors",
            "notp",
            "response signing",
        ],
    ),
    (Of::Capability, In::WholeIdentifier, &["decisions"]),
    (
        Of::Plane,
        In::WholeText,
        &["evaluation", "membership", "tenants"],
    ),
    (
        Of::Capability,
        In::WholeText,
        &["decisions", "events", "experimental"],
    ),
    // The tables no Plane's own migration creates.
    (
        Of::Plane,
        In::SpelledInText,
        &[
            "permguard_delivered_keys",
            "permguard_member",
            "permguard_task_sessions",
            "permguard_zone_roots",
        ],
    ),
    (Of::Capability, In::SpelledInText, &["permguard_stream"]),
    // The metrics, and the crates of the evidence, which a shared one does not link.
    (
        Of::Plane,
        In::SpelledInText,
        &[
            "permguard_authority",
            "permguard_authz",
            "permguard_catalog",
            "permguard_evaluation",
            "permguard_fence",
            "permguard_gc",
        ],
    ),
    (
        Of::Capability,
        In::SpelledInText,
        &[
            "permguard_decision_path",
            "permguard_evidence",
            "permguard_sync",
            "permguard_temporal",
        ],
    ),
    (
        Of::Capability,
        In::Spelled,
        &["permguard_decisions", "permguard_events"],
    ),
];

/// The variant that is no Plane: the reserved tenant `platform` of the authorization model.
pub(super) const TENANT_PLATFORM: (&str, &str) = ("Tenant", "Platform");

/// Every name looked for: those of [`NAMES`], the kind of each Plane that has a package under
/// `root`, and the tables of its migrations.
pub fn names(root: &Path) -> Result<Vec<Name>, String> {
    let mut names: Vec<Name> = NAMES
        .iter()
        .flat_map(|(of, within, texts)| texts.iter().map(|text| Name::new(text, *of, *within)))
        .collect();
    let mut kinds = BTreeSet::new();
    let mut tables = BTreeSet::new();
    for package in packages(root)? {
        let Some(kind) = plane_of(&package) else {
            continue;
        };
        kinds.insert(kind.to_owned());
        for migration in migrations(root, &package) {
            tables.extend(tables_of(&read(&migration)?));
        }
    }
    for kind in kinds {
        names.push(Name::new(&format!("{kind} plane"), Of::Plane, In::Words));
        names.push(Name::new(&format!("{kind} planes"), Of::Plane, In::Words));
        names.push(Name::new(
            &format!("plane/{kind}"),
            Of::Plane,
            In::SpelledInText,
        ));
        names.push(Name::new(&kind, Of::Plane, In::WholeText));
        names.push(Name::new(&kind, Of::Plane, In::Variant));
    }
    names.extend(
        tables
            .iter()
            .map(|table| Name::new(table, Of::Plane, In::SpelledInText)),
    );
    Ok(names)
}

/// The tables a migration creates.
fn tables_of(migration: &str) -> Vec<String> {
    without_sql_comments(migration)
        .to_lowercase()
        .split("create table")
        .skip(1)
        .filter_map(|rest| {
            let rest = rest.trim_start();
            let rest = rest.strip_prefix("if not exists").unwrap_or(rest);
            rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .find(|word| !word.is_empty())
                .map(str::to_owned)
        })
        .collect()
}

pub(super) fn without_sql_comments(text: &str) -> String {
    text.lines()
        .map(|line| line.split("--").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The words of an identifier or a text, lower case: `SETTING_LOG`, `LogSetting` and `log-setting`
/// are each two.
pub(super) fn words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let characters: Vec<char> = text.chars().collect();
    for (index, character) in characters.iter().enumerate() {
        if !character.is_alphanumeric() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            continue;
        }
        let before = index.checked_sub(1).and_then(|at| characters.get(at));
        let after = characters.get(index + 1);
        // A capital starts a word after a small letter, and before one when capitals precede it.
        let starts = character.is_uppercase()
            && (before.is_some_and(|c| c.is_lowercase() || c.is_numeric())
                || (before.is_some_and(|c| c.is_uppercase())
                    && after.is_some_and(|c| c.is_lowercase())));
        if starts && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        word.extend(character.to_lowercase());
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// Whether `wanted`, one after the other, are in `words`.
pub(super) fn holds(words: &[String], wanted: &[String]) -> bool {
    words
        .windows(wanted.len().max(1))
        .any(|window| window == wanted)
}

/// Whether `text` holds `name` as it is spelled, with no word it belongs to around it but after a `_`:
/// `permguard_gc` is in `permguard_gc_sweeps_total` and not in `permguard_gcs`.
pub(super) fn spells(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let part = |c: char| c.is_alphanumeric();
        !text[..at].ends_with(|c| part(c) || c == '_') && !text[at + name.len()..].starts_with(part)
    })
}

pub(super) fn names_in_text(text: &str, names: &[&Name]) -> BTreeSet<String> {
    let held = words(text);
    names
        .iter()
        .filter(|name| match name.within {
            In::Words | In::WordsOfText => holds(&held, &name.words),
            In::Spelled | In::SpelledInText => spells(text, &name.text),
            In::WholeText => text == name.text,
            In::WholeIdentifier | In::Variant => false,
        })
        .map(|name| name.called())
        .collect()
}

/// The names one identifier or one text is counted under: `mirrors` is not one of its own in
/// `PERMGUARD_MIRRORS_INTERVAL`.
pub(super) fn longest(found: BTreeSet<String>) -> Vec<String> {
    let held: Vec<(String, Vec<String>)> = found
        .into_iter()
        .map(|name| (name.clone(), words(&name)))
        .collect();
    held.iter()
        .filter(|(name, of)| {
            !held.iter().any(|(other, others)| {
                other != name && others.len() > of.len() && holds(others, of)
            })
        })
        .map(|(name, _)| name.clone())
        .collect()
}
