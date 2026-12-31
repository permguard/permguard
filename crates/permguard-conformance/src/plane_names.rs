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

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
use serde::Deserialize;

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

/// The crates that are no Plane's package, which [`scope_of`] tells by its name.
const SCOPES: &[(&str, Scope)] = &[
    ("canonical", Scope::Shared),
    ("core", Scope::Shared),
    ("database", Scope::Shared),
    ("host", Scope::Shared),
    ("host-postgres", Scope::Shared),
    ("host-postgres-s3", Scope::Shared),
    ("net", Scope::Shared),
    ("objects", Scope::Shared),
    ("offline", Scope::Shared),
    ("owner-only", Scope::Shared),
    ("postgres", Scope::Shared),
    ("runtime", Scope::Shared),
    ("s3", Scope::Shared),
    ("server", Scope::Shared),
    ("std", Scope::Shared),
    ("telemetry", Scope::Shared),
    ("tls", Scope::Shared),
    ("transport", Scope::Shared),
    ("decisions", Scope::Capability),
    ("evaluator", Scope::Capability),
    ("events", Scope::Capability),
    ("language-cedar", Scope::Capability),
    ("language-core", Scope::Capability),
    ("language-dogwood", Scope::Capability),
    ("language-rego", Scope::Capability),
    ("languages", Scope::Capability),
    ("mirror", Scope::Capability),
    ("notp", Scope::Capability),
    ("stream", Scope::Capability),
    ("sync", Scope::Capability),
    (
        "authority-contract",
        Scope::Names("the Authority Plane's runtime contract, shared on purpose"),
    ),
    ("contracts", Scope::Names("the generated contracts")),
    ("id", Scope::Names("the ids and their kinds")),
    // Started by the Data Plane alone, for one evaluation.
    ("evaluation-worker", Scope::OfAPlane),
    ("client", Scope::ByPlane),
    ("all-in-one", Scope::Root),
    ("cli", Scope::Root),
    ("conformance", Scope::Root),
    ("embedded", Scope::Root),
];

/// The scope of the crate in `crates/permguard-<name>`, `None` when it has none.
pub fn scope_of(name: &str) -> Option<Scope> {
    if kind_of(name).is_some() {
        return Some(Scope::OfAPlane);
    }
    SCOPES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, scope)| *scope)
}

/// The kind of the Plane whose package `<name>` is: `control` of `control-plane-server`.
fn kind_of(name: &str) -> Option<&str> {
    let (kind, rest) = name.split_once("-plane")?;
    (rest.is_empty() || rest.starts_with('-')).then_some(kind)
}

/// Where a name is looked for, and how it is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum In {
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
enum Of {
    /// A Plane's: neither a shared crate nor a capability holds it.
    Plane,
    /// A capability's that some Planes select: no shared crate holds it, a capability may.
    Capability,
}

/// One name of a Plane, or of a capability only some Planes select.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    text: String,
    /// The words of it.
    words: Vec<String>,
    of: Of,
    within: In,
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
const TENANT_PLATFORM: (&str, &str) = ("Tenant", "Platform");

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
        let Some(kind) = kind_of(&package) else {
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

fn without_sql_comments(text: &str) -> String {
    text.lines()
        .map(|line| line.split("--").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The words of an identifier or a text, lower case: `SETTING_LOG`, `LogSetting` and `log-setting`
/// are each two.
fn words(text: &str) -> Vec<String> {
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
fn holds(words: &[String], wanted: &[String]) -> bool {
    words
        .windows(wanted.len().max(1))
        .any(|window| window == wanted)
}

/// Whether `text` holds `name` as it is spelled, with no word it belongs to around it but after a `_`:
/// `permguard_gc` is in `permguard_gc_sweeps_total` and not in `permguard_gcs`.
fn spells(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let part = |c: char| c.is_alphanumeric();
        !text[..at].ends_with(|c| part(c) || c == '_') && !text[at + name.len()..].starts_with(part)
    })
}

/// One name found.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    /// The file, relative to the repository root.
    pub source: String,
    /// The line it is on.
    pub line: usize,
    /// The innermost function, type, trait, module or constant around it, `<file>` outside any.
    pub item: String,
    /// The name, as [`Name::called`] gives it.
    pub name: String,
    /// The identifier or the text that holds it.
    pub written: String,
}

impl std::fmt::Display for Hit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let written: String = self.written.chars().take(80).collect();
        let cut = if written.len() < self.written.len() {
            "…"
        } else {
            ""
        };
        write!(
            f,
            "{}:{} in `{}`: {} (`{written}{cut}`)",
            self.source, self.line, self.item, self.name
        )
    }
}

/// What a file is read with.
struct Reading<'a> {
    names: &'a [&'a Name],
    /// The constants of every shared crate that hold a name, with the names each holds.
    public: &'a BTreeMap<String, BTreeSet<String>>,
}

/// The `names` of one Rust source by itself, `source` its path as reported.
pub fn scan(source: &str, text: &str, names: &[Name]) -> Vec<Hit> {
    let reading = Reading {
        names: &names.iter().collect::<Vec<_>>(),
        public: &BTreeMap::new(),
    };
    match tokens_of(source, text) {
        Ok(tokens) => scan_tokens(source, tokens, &reading),
        Err(unread) => vec![unread],
    }
}

/// The tokens of a source that ship, or the hit that says it is not read: loud, not silent, since
/// a file passed over would switch the check off for itself.
fn tokens_of(source: &str, text: &str) -> Result<TokenStream, Hit> {
    text.parse::<TokenStream>()
        .map(shipped)
        .map_err(|error| Hit {
            source: source.to_owned(),
            line: error.span().start().line,
            item: "<file>".to_owned(),
            name: "unread".to_owned(),
            written: error.to_string(),
        })
}

fn scan_tokens(source: &str, tokens: TokenStream, reading: &Reading<'_>) -> Vec<Hit> {
    let held = constants(&tokens, reading.names, |_| true);
    let mut scanner = Scanner {
        source,
        reading,
        held: &held,
        found: Vec::new(),
    };
    scanner.walk(tokens, "<file>", false);
    scanner.found
}

/// The tokens of a source without its test code and its documentation.
fn shipped(tokens: TokenStream) -> TokenStream {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut kept = Vec::new();
    let mut at = 0;
    while let Some(tree) = trees.get(at) {
        if let Some((said, next)) = attribute(&trees, at) {
            if is_test(&said) {
                // `#![cfg(test)]` is of all that holds it.
                if trees
                    .get(at + 1)
                    .is_some_and(|tree| is_punctuation(tree, '!'))
                {
                    return TokenStream::new();
                }
                at = after_item(&trees, next);
                continue;
            }
            if !is_documentation(&said) {
                kept.extend(trees[at..next].iter().cloned());
            }
            at = next;
            continue;
        }
        at += 1;
        kept.push(match tree {
            TokenTree::Group(group) => {
                let mut inside = Group::new(group.delimiter(), shipped(group.stream()));
                inside.set_span(group.span());
                TokenTree::Group(inside)
            }
            other => other.clone(),
        });
    }
    kept.into_iter().collect()
}

/// The constants of `tokens` whose value holds a name, with the names, of those `wanted` picks.
fn constants(
    tokens: &TokenStream,
    names: &[&Name],
    wanted: impl Fn(&str) -> bool + Copy,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut held: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
    let mut at = 0;
    while let Some(tree) = trees.get(at) {
        if let TokenTree::Group(group) = tree {
            for (name, of) in constants(&group.stream(), names, wanted) {
                held.entry(name).or_default().extend(of);
            }
        }
        let declared = match (tree, trees.get(at + 1)) {
            (TokenTree::Ident(keyword), Some(TokenTree::Ident(name)))
                if keyword == "const" || keyword == "static" =>
            {
                Some(name.to_string()).filter(|name| wanted(name) && is_constant(name))
            }
            _ => None,
        };
        at += 1;
        let Some(name) = declared else { continue };
        // The value: what follows `=`, up to the `;`. A constant that holds more than names, a
        // table of rows, is no name: it is read where it is.
        let value: Vec<TokenTree> = trees
            .iter()
            .skip(at)
            .skip_while(|tree| !is_punctuation(tree, '='))
            .skip(1)
            .take_while(|tree| !is_punctuation(tree, ';'))
            .cloned()
            .collect();
        let mut texts = Vec::new();
        if value.is_empty() || !only_texts(value, &mut texts) {
            continue;
        }
        let of: BTreeSet<String> = texts
            .iter()
            .flat_map(|text| names_in_text(text, names))
            .collect();
        if !of.is_empty() {
            held.entry(name).or_default().extend(of);
        }
    }
    held
}

/// Whether `name` is written as a constant's: capitals, digits and `_`.
fn is_constant(name: &str) -> bool {
    name.chars().any(|c| c.is_ascii_uppercase()) && !name.chars().any(|c| c.is_ascii_lowercase())
}

/// Whether the value is texts alone, one or an array of them, which go in `into`.
fn only_texts(value: Vec<TokenTree>, into: &mut Vec<String>) -> bool {
    value.into_iter().all(|tree| match tree {
        TokenTree::Literal(literal) => match text_of(&literal) {
            Some(text) => {
                into.push(text);
                true
            }
            None => false,
        },
        TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
            only_texts(group.stream().into_iter().collect(), into)
        }
        TokenTree::Punct(punctuation) => matches!(punctuation.as_char(), '&' | ','),
        TokenTree::Group(_) | TokenTree::Ident(_) => false,
    })
}

fn is_punctuation(tree: &TokenTree, character: char) -> bool {
    matches!(tree, TokenTree::Punct(found) if found.as_char() == character)
}

/// The text of a string literal, a byte string's included.
fn text_of(literal: &proc_macro2::Literal) -> Option<String> {
    match syn::Lit::new(literal.clone()) {
        syn::Lit::Str(text) => Some(text.value()),
        syn::Lit::ByteStr(text) => String::from_utf8(text.value()).ok(),
        syn::Lit::CStr(text) => text.value().into_string().ok(),
        _ => None,
    }
}

fn names_in_text(text: &str, names: &[&Name]) -> BTreeSet<String> {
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
fn longest(found: BTreeSet<String>) -> Vec<String> {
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

/// The items whose name a hit is reported in.
const ITEMS: &[&str] = &[
    "fn",
    "struct",
    "enum",
    "union",
    "const",
    "static",
    "trait",
    "type",
    "mod",
    "macro_rules",
];

struct Scanner<'a> {
    source: &'a str,
    reading: &'a Reading<'a>,
    /// The file's own constants that hold a name.
    held: &'a BTreeMap<String, BTreeSet<String>>,
    found: Vec<Hit>,
}

impl Scanner<'_> {
    /// Reads one level of tokens inside `item`; `declares` when it is the body of an `enum`.
    fn walk(&mut self, tokens: TokenStream, item: &str, declares: bool) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut current = item.to_owned();
        let mut is_enum = false;
        let mut at = 0;
        while let Some(tree) = trees.get(at) {
            match tree {
                TokenTree::Group(group) => {
                    self.walk(
                        group.stream(),
                        &current,
                        is_enum && group.delimiter() == Delimiter::Brace,
                    );
                    if group.delimiter() == Delimiter::Brace {
                        item.clone_into(&mut current);
                        is_enum = false;
                    }
                }
                TokenTree::Punct(_) => {
                    if is_punctuation(tree, ';') {
                        item.clone_into(&mut current);
                        is_enum = false;
                    }
                }
                TokenTree::Literal(literal) => {
                    if let Some(text) = text_of(literal) {
                        let line = literal.span().start().line;
                        for name in longest(names_in_text(&text, self.reading.names)) {
                            self.hit(line, &current, name, &text);
                        }
                    }
                }
                TokenTree::Ident(identifier) => {
                    let written = identifier.to_string();
                    let before = at.checked_sub(1).and_then(|at| trees.get(at));
                    let declared = match before {
                        // `'static` is a lifetime.
                        Some(TokenTree::Ident(keyword))
                            if !at
                                .checked_sub(2)
                                .and_then(|at| trees.get(at))
                                .is_some_and(|tree| is_punctuation(tree, '\'')) =>
                        {
                            let keyword = keyword.to_string();
                            ITEMS.contains(&keyword.as_str()).then_some(keyword)
                        }
                        _ => None,
                    };
                    if let Some(keyword) = declared
                        && !matches!(written.as_str(), "fn" | "unsafe" | "async" | "extern")
                    {
                        current.clone_from(&written);
                        is_enum = keyword == "enum";
                    }
                    let variant = match before {
                        None => declares,
                        Some(before) if is_punctuation(before, ':') => of_a_type(&trees[..at])
                            .is_some_and(|of| (of.as_str(), written.as_str()) != TENANT_PLATFORM),
                        Some(before) => {
                            declares
                                && (is_punctuation(before, ',')
                                    || matches!(before, TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket))
                        }
                    };
                    // The constant's own declaration is counted by its value.
                    let declares_constant = is_constant(&written)
                        && before.is_some_and(|tree| {
                            matches!(tree, TokenTree::Ident(keyword) if keyword == "const" || keyword == "static")
                        });
                    let line = identifier.span().start().line;
                    if !declares_constant || !self.held.contains_key(&written) {
                        self.identifier(line, &current, &written, variant);
                    }
                }
            }
            at += 1;
        }
    }

    fn identifier(&mut self, line: usize, item: &str, written: &str, variant: bool) {
        let mut found: BTreeSet<String> = BTreeSet::new();
        if is_constant(written)
            && let Some(names) = self
                .held
                .get(written)
                .or_else(|| self.reading.public.get(written))
        {
            found.extend(names.iter().cloned());
        }
        let held = words(written);
        let capital = written.starts_with(|c: char| c.is_uppercase()) && !is_constant(written);
        found.extend(
            self.reading
                .names
                .iter()
                .filter(|name| match name.within {
                    In::Words => holds(&held, &name.words),
                    In::Spelled => spells(written, &name.text),
                    In::WholeIdentifier => written == name.text,
                    In::Variant => variant && capital && held == [name.text.as_str()],
                    In::WordsOfText | In::SpelledInText | In::WholeText => false,
                })
                .map(|name| name.called()),
        );
        for name in longest(found) {
            self.hit(line, item, name, written);
        }
    }

    fn hit(&mut self, line: usize, item: &str, name: String, written: &str) {
        self.found.push(Hit {
            source: self.source.to_owned(),
            line,
            item: item.to_owned(),
            name,
            written: written.split_whitespace().collect::<Vec<_>>().join(" "),
        });
    }
}

/// The type whose path the tokens end with, `Reach` of `Reach::`: a module's name is none.
fn of_a_type(trees: &[TokenTree]) -> Option<String> {
    match trees {
        [.., TokenTree::Ident(of), first, second]
            if is_punctuation(first, ':') && is_punctuation(second, ':') =>
        {
            Some(of.to_string()).filter(|of| of.starts_with(|c: char| c.is_uppercase()))
        }
        _ => None,
    }
}

/// The attribute that starts at `at`, and where what follows it is.
fn attribute(trees: &[TokenTree], at: usize) -> Option<(TokenStream, usize)> {
    if !trees.get(at).is_some_and(|tree| is_punctuation(tree, '#')) {
        return None;
    }
    let mut next = at + 1;
    if trees
        .get(next)
        .is_some_and(|tree| is_punctuation(tree, '!'))
    {
        next += 1;
    }
    match trees.get(next) {
        Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Bracket => {
            Some((group.stream(), next + 1))
        }
        _ => None,
    }
}

fn is_documentation(attribute: &TokenStream) -> bool {
    matches!(attribute.clone().into_iter().next(), Some(TokenTree::Ident(name)) if name == "doc")
}

fn is_test(attribute: &TokenStream) -> bool {
    syn::parse2::<syn::Meta>(attribute.clone())
        .is_ok_and(|meta| crate::identifiers::is_test_attribute(&meta))
}

/// Where what follows the item, the statement, the field or the arm at `at` starts: past its first
/// block, `;` or `,`.
fn after_item(trees: &[TokenTree], mut at: usize) -> usize {
    while let Some(tree) = trees.get(at) {
        at += 1;
        let block =
            matches!(tree, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace);
        if block || is_punctuation(tree, ';') || is_punctuation(tree, ',') {
            break;
        }
    }
    at
}

/// The names of one migration.
fn scan_migration(source: &str, text: &str, names: &[&Name]) -> Vec<Hit> {
    without_sql_comments(text)
        .lines()
        .enumerate()
        .flat_map(|(index, line)| {
            // Each word of it, a table's or a column's, is read alone.
            line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|word| !word.is_empty())
                .flat_map(move |word| {
                    longest(names_in_text(word, names))
                        .into_iter()
                        .map(move |name| Hit {
                            source: source.to_owned(),
                            line: index + 1,
                            item: "<file>".to_owned(),
                            name,
                            written: word.to_owned(),
                        })
                })
        })
        .collect()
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
    let mut tests = BTreeSet::new();
    for package in packages(root)? {
        let of = match scope_of(&package) {
            Some(Scope::Shared) => None,
            Some(Scope::Capability) => Some(Of::Plane),
            Some(_) => continue,
            None => {
                return Err(format!(
                    "permguard-{package} has no scope: give it one in SCOPES"
                ));
            }
        };
        for path in crate::durability::sources_of(root, &format!("permguard-{package}")) {
            let text = read(&path)?;
            tests.extend(crate::durability::test_module_files(&path, &text));
            tests.extend(crate::identifiers::test_support_files(&path, &text));
            sources.push((path, text, of));
        }
        for path in migrations(root, &package) {
            let text = read(&path)?;
            migrated.push((path, text, of));
        }
    }
    sources.retain(|(path, _, _)| !under(&tests, path));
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

/// Whether `path` is one of `tests` or lies in the directory of a module that is: `suite/mod.rs`
/// makes test code of `suite/`.
fn under(tests: &BTreeSet<PathBuf>, path: &Path) -> bool {
    tests.iter().any(|test| {
        path == test
            || (test.exists()
                && path.starts_with(if test.ends_with("mod.rs") {
                    test.parent().unwrap_or(test).to_path_buf()
                } else {
                    test.with_extension("")
                }))
    })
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

/// The workspace's crates, without `permguard-`.
pub fn packages(root: &Path) -> Result<Vec<String>, String> {
    let crates = root.join("crates");
    let entries = std::fs::read_dir(&crates).map_err(|e| format!("{}: {e}", crates.display()))?;
    let mut packages: Vec<String> = entries
        .flatten()
        .filter(|entry| entry.path().join("Cargo.toml").is_file())
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.strip_prefix("permguard-").unwrap_or(&name).to_owned()
        })
        .collect();
    packages.sort();
    Ok(packages)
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
    let mut directories = vec![root.join(format!("crates/permguard-{package}/migrations"))];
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
