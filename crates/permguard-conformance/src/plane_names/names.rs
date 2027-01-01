// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The names looked for: what they are, whose, and how an identifier or a text holds one.

use std::collections::BTreeSet;
use std::path::Path;

use super::{Scope, migrations, read, relative, scope_of};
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
    /// A variant: the identifier after `::`, one an `enum` declares, or one a `use` brings in.
    Variant,
    /// An identifier that starts with it and goes on with one of [`OWNED`]: `control_config`.
    Owner,
    /// A module of the generated contracts: `permguard_contracts::control`.
    Contract,
    /// A text that holds it as the first part of a route: `/catalog/v1/…`.
    Route,
    /// A text that holds it as the first part of a dotted setting: `membership.lease_ttl`.
    Section,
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
            In::Owner => format!("{}_…", self.text),
            In::Contract => format!("contracts::{}", self.text),
            In::Route => format!("/{}/v…", self.text),
            In::Section => format!("{}.…", self.text),
            _ => self.text.clone(),
        }
    }
}

/// What a Plane has of its own, as an identifier says it after the Plane's kind: `ControlStore`,
/// `inventory_settings`. A kind before another word is mostly that word's: `data_root`,
/// `audit_trail`, `is_control`.
const OWNED: &[&str] = &[
    "api",
    "backend",
    "client",
    "config",
    "configuration",
    "credential",
    "endpoint",
    "handler",
    "keys",
    "listener",
    "metrics",
    "module",
    "routes",
    "schema",
    "section",
    "server",
    "service",
    "settings",
    "signing",
    "space",
    "state",
    "storage",
    "store",
    "tables",
    "url",
];

/// The kinds whose word the Host uses for what is its own, its audit trail and its platform record:
/// `AuditSchema` and `PlatformStore` are not of the Planes, so what follows the word tells nothing.
const OF_THE_HOST: &[&str] = &["audit", "platform"];

/// The words before a kind's that make another name of it.
const NO_KIND: &[(&str, &str)] = &[
    ("access", "control"),
    ("cache", "control"),
    // An operation two people approve.
    ("dual", "control"),
];

/// The names no source of a Plane says: what is read from them is in [`names`].
const NAMES: &[(Of, In, &[&str])] = &[
    // The rings. `AuthorityTrust` is how a Host trusts the Authority Plane, and no ring.
    (Of::Plane, In::Words, &["control attest", "data attest"]),
    (
        Of::Plane,
        In::WordsOfText,
        &["authority tokens", "authority trust"],
    ),
    // The tasks.
    (
        Of::Capability,
        In::Words,
        &[
            "policy mirror",
            "decisions ship",
            "events ship",
            "events import",
            "zone secrets",
        ],
    ),
    // The sections: their settings, their types and their members.
    (
        Of::Plane,
        In::Spelled,
        &[
            "PERMGUARD_AUDIT_HOST_DEAD",
            "PERMGUARD_AUDIT_QUARANTINE",
            "PERMGUARD_AUTHZ",
            "PERMGUARD_EVALUATION",
            "PERMGUARD_INVENTORY_HOST_DEAD",
            "PERMGUARD_STORAGE_GC",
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
            "PERMGUARD_MEMBERSHIP",
            "PERMGUARD_MIRRORS",
            "PERMGUARD_NOTP",
            "PERMGUARD_SECRETS_COORDINATOR",
            "PERMGUARD_SECRETS_ZONE",
            "PERMGUARD_STREAM",
            "PERMGUARD_TENANTS",
        ],
    ),
    (
        Of::Plane,
        In::Words,
        &[
            "audit quarantine",
            "evaluation concurrency",
            "evaluation queue",
            "fence window",
            "host dead",
            "quarantine host quota",
        ],
    ),
    (
        Of::Capability,
        In::Words,
        &[
            "decision log",
            "dogwood",
            "experimental section",
            "fence ack",
            "membership section",
            "mirror",
            "mirrors",
            "notp",
            "response signing",
            "tenants section",
        ],
    ),
    (Of::Capability, In::WholeIdentifier, &["decisions"]),
    (Of::Plane, In::WholeText, &["evaluation"]),
    (
        Of::Capability,
        In::WholeText,
        &[
            "decisions",
            "events",
            "experimental",
            "membership",
            "tenants",
        ],
    ),
    (Of::Plane, In::Section, &["evaluation"]),
    (
        Of::Capability,
        In::Section,
        &[
            "decisions",
            "events",
            "experimental",
            "membership",
            "mirrors",
            "tenants",
        ],
    ),
    // The tables no Plane's own migration creates.
    (
        Of::Capability,
        In::SpelledInText,
        &[
            "permguard_delivered_keys",
            "permguard_member",
            "permguard_stream",
            "permguard_task_sessions",
            "permguard_zone_roots",
        ],
    ),
    // The families of the metrics, so that one added is found too, and the crates of the evidence,
    // which a shared one does not link.
    (
        Of::Plane,
        In::SpelledInText,
        &[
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

/// Every name looked for: those of `NAMES`, and what the Planes under `root` say of themselves:
/// the kind of each, the tables of their migrations, the metrics they and the capabilities declare,
/// and the documents and the routes of the contracts they serve.
pub fn names(root: &Path) -> Result<Vec<Name>, String> {
    let mut names: Vec<Name> = NAMES
        .iter()
        .flat_map(|(of, within, texts)| texts.iter().map(|text| Name::new(text, *of, *within)))
        .collect();
    let mut kinds = BTreeSet::new();
    for package in packages(root)? {
        let of = if let Some(kind) = plane_of(&package) {
            kinds.insert(kind.to_owned());
            Of::Plane
        } else if scope_of(&package) == Some(Scope::Capability) {
            Of::Capability
        } else {
            continue;
        };
        let mut own = metrics_of(root, &package)?;
        for migration in migrations(root, &package) {
            own.extend(tables_of(&read(&migration)?));
        }
        names.extend(
            own.iter()
                .map(|name| Name::new(name, of, In::SpelledInText)),
        );
    }
    names.extend(contract_names(root, &kinds)?);
    for kind in kinds {
        let upper = kind.to_uppercase().replace('-', "_");
        for (text, within) in [
            (format!("{kind} plane"), In::Words),
            (format!("{kind} planes"), In::Words),
            (format!("plane/{kind}"), In::SpelledInText),
            (format!("PERMGUARD_{upper}"), In::Spelled),
            (format!("PERMGUARD_{upper}_PLANE"), In::Spelled),
            (
                format!("permguard_{}", upper.to_lowercase()),
                In::SpelledInText,
            ),
            (kind.clone(), In::WholeText),
            (kind.clone(), In::Variant),
            (kind.clone(), In::Contract),
            (kind.clone(), In::Route),
        ] {
            names.push(Name::new(&text, Of::Plane, within));
        }
        if !OF_THE_HOST.contains(&kind.as_str()) {
            names.push(Name::new(&kind, Of::Plane, In::Owner));
        }
    }
    Ok(names)
}

/// The metrics `package` declares.
fn metrics_of(root: &Path, package: &str) -> Result<BTreeSet<String>, String> {
    let mut metrics = BTreeSet::new();
    for path in crate::durability::sources_of(root, package) {
        let text = read(&path)?;
        if text.contains("Metric::") {
            let scanned =
                crate::metrics::scan(&relative(root, &path), vec![package.to_owned()], &text);
            if let Some(unparsed) = scanned.unparsed {
                return Err(unparsed);
            }
            metrics.extend(scanned.declared.into_iter().map(|metric| metric.name));
        }
    }
    Ok(metrics)
}

/// What the contracts of `contracts/openapi` name of the Planes of `kinds`: the documents whose
/// every operation is one's (`x-permguard-endpoint`), and the first part of each route that is.
fn contract_names(root: &Path, kinds: &BTreeSet<String>) -> Result<Vec<Name>, String> {
    let folder = root.join("contracts/openapi");
    let mut names = BTreeSet::new();
    let Ok(entries) = std::fs::read_dir(&folder) else {
        return Ok(Vec::new());
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        let source = relative(root, &path);
        let document: serde_json::Value =
            serde_json::from_str(&read(&path)?).map_err(|e| format!("{source}: {e}"))?;
        let routes: Vec<(&String, bool)> = document["paths"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(route, operations)| {
                let mut planes = operations
                    .as_object()
                    .into_iter()
                    .flat_map(|operations| operations.values())
                    .filter_map(|operation| operation.get("x-permguard-endpoint"))
                    .map(|endpoint| endpoint["plane"].as_str().unwrap_or_default())
                    .peekable();
                let named = planes.peek().is_some();
                (route, named && planes.all(|plane| kinds.contains(plane)))
            })
            .collect();
        for (route, _) in routes.iter().filter(|(_, of_a_plane)| *of_a_plane) {
            let mut parts = route.trim_start_matches('/').split('/');
            match (parts.next(), parts.next()) {
                (Some(".well-known"), Some(document)) => {
                    names.insert((format!(".well-known/{document}"), false));
                }
                (Some(first), Some(version)) if is_version(version) => {
                    names.insert((first.to_owned(), true));
                }
                _ => return Err(format!("{source}: `{route}` is no versioned route")),
            }
        }
        if !routes.is_empty() && routes.iter().all(|(_, of_a_plane)| *of_a_plane) {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            names.insert((name.into_owned(), false));
        }
    }
    Ok(names
        .into_iter()
        // A kind's own route is looked for already.
        .filter(|(text, _)| !kinds.contains(text))
        .map(|(text, route)| {
            let within = if route { In::Route } else { In::SpelledInText };
            Name::new(&text, Of::Plane, within)
        })
        .collect())
}

/// Whether a part of a route is a version: `v1`, `v1alpha1`.
fn is_version(part: &str) -> bool {
    part.strip_prefix('v')
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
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
            In::Route => routes(text, &name.text),
            In::Section => sets(text, &name.text),
            In::WholeIdentifier | In::Variant | In::Owner | In::Contract => false,
        })
        .map(|name| name.called())
        .collect()
}

/// Whether `text` holds a versioned route that starts with `name`: `/catalog/v1/zones` with
/// `catalog`.
fn routes(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        text[..at].ends_with('/')
            && text[at + name.len()..]
                .strip_prefix('/')
                .is_some_and(is_version)
    })
}

/// Whether `text` holds a dotted setting of the section `name`: `membership.lease_ttl`.
fn sets(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let joined = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/');
        !text[..at].ends_with(joined)
            && text[at + name.len()..]
                .strip_prefix('.')
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_lowercase()))
    })
}

/// Whether the words of an identifier say something a Plane of `kind` owns.
pub(super) fn owns(words: &[String], kind: &[String]) -> bool {
    words
        .windows(kind.len() + 1)
        .enumerate()
        .any(|(at, window)| {
            let another = at
                .checked_sub(1)
                .and_then(|before| words.get(before))
                .is_some_and(|before| NO_KIND.contains(&(before.as_str(), window[0].as_str())));
            window.starts_with(kind) && !another && OWNED.contains(&window[kind.len()].as_str())
        })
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
