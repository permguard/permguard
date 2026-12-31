// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The names one source, one migration or one manifest holds, each with where it is.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::names::{
    In, Name, TENANT_PLATFORM, holds, longest, names_in_text, owns, spells, without_sql_comments,
    words,
};
use crate::source_tokens::{is_punctuation, shipped, text_of};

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

/// The crate of the generated contracts, a module for each.
const CONTRACTS: &str = "permguard_contracts";

/// What a file is read with.
pub(super) struct Reading<'a> {
    pub(super) names: &'a [&'a Name],
    /// The constants of every shared crate that hold a name, with the names each holds.
    pub(super) public: &'a BTreeMap<String, BTreeSet<String>>,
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
pub(super) fn tokens_of(source: &str, text: &str) -> Result<TokenStream, Hit> {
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

pub(super) fn scan_tokens(source: &str, tokens: TokenStream, reading: &Reading<'_>) -> Vec<Hit> {
    let held = constants(&tokens, reading.names, |_| true);
    let mut imports = Imports::default();
    imports.read(&tokens);
    let mut scanner = Scanner {
        source,
        reading,
        held: &held,
        imports: &imports,
        found: Vec::new(),
    };
    scanner.walk(tokens, "<file>", false);
    scanner.found
}

/// The constants of `tokens` whose value holds a name, with the names, of those `wanted` picks.
pub(super) fn constants(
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

/// The variants a source brings in by its `use` items, to name them without their type.
#[derive(Debug, Default)]
struct Imports {
    /// The name each has there, with its own: `Side` of `use Plane::Control as Side`.
    variants: BTreeMap<String, String>,
    /// Whether it brings in those of a type whole, `use Plane::*`.
    whole: bool,
}

impl Imports {
    fn read(&mut self, tokens: &TokenStream) {
        let trees: Vec<TokenTree> = tokens.clone().into_iter().collect();
        for (at, tree) in trees.iter().enumerate() {
            if let TokenTree::Group(group) = tree {
                self.read(&group.stream());
            }
            if let Some(item) = used(&trees, at)
                && let Ok(item) = syn::parse2::<syn::ItemUse>(item.iter().cloned().collect())
            {
                self.bring(&item.tree, None);
            }
        }
    }

    /// Reads one tree of a `use`, `of` the last name of the path to it.
    fn bring(&mut self, tree: &syn::UseTree, of: Option<&str>) {
        let of_a_type = of.is_some_and(is_type);
        let mut variant = |name: &syn::Ident, local: &syn::Ident| {
            let name = name.to_string();
            if of_a_type && (of.unwrap_or_default(), name.as_str()) != TENANT_PLATFORM {
                // Its own name too, which is what the `use` of a renamed one says.
                self.variants.insert(name.clone(), name.clone());
                self.variants.insert(local.to_string(), name);
            }
        };
        match tree {
            syn::UseTree::Path(path) => self.bring(&path.tree, Some(&path.ident.to_string())),
            syn::UseTree::Name(name) => variant(&name.ident, &name.ident),
            syn::UseTree::Rename(rename) => variant(&rename.ident, &rename.rename),
            syn::UseTree::Glob(_) => self.whole |= of_a_type,
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.bring(tree, of);
                }
            }
        }
    }
}

/// The `use` item that starts at `at`, its `;` included; `use<'a>` of a bound is none.
fn used(trees: &[TokenTree], at: usize) -> Option<&[TokenTree]> {
    if !matches!(trees.get(at), Some(TokenTree::Ident(keyword)) if keyword == "use")
        || trees
            .get(at + 1)
            .is_some_and(|tree| is_punctuation(tree, '<'))
    {
        return None;
    }
    let end = trees[at..]
        .iter()
        .position(|tree| is_punctuation(tree, ';'))?;
    trees.get(at..=at + end)
}

/// Whether `name` is written as a type's.
fn is_type(name: &str) -> bool {
    name.starts_with(|c: char| c.is_uppercase())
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
    /// The variants the file names without their type.
    imports: &'a Imports,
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
                    // One that a `use` brings in stands alone: no path, no member, no type of one.
                    let alone = !of_a_path(&trees[..at])
                        && !of_a_path(trees.get(..at + 3).unwrap_or_default())
                        && !before.is_some_and(|before| {
                            is_punctuation(before, '.')
                                || matches!(before, TokenTree::Ident(word) if word == "as")
                        });
                    let brought = if alone {
                        self.imports.variants.get(&written)
                    } else {
                        None
                    };
                    let variant = variant || brought.is_some() || (alone && self.imports.whole);
                    let named = brought.map_or(written.as_str(), String::as_str);
                    // The constant's own declaration is counted by its value.
                    let declares_constant = is_constant(&written)
                        && before.is_some_and(|tree| {
                            matches!(tree, TokenTree::Ident(keyword) if keyword == "const" || keyword == "static")
                        });
                    let line = identifier.span().start().line;
                    if !declares_constant || !self.held.contains_key(&written) {
                        self.identifier(line, &current, named, variant);
                    }
                    if written == CONTRACTS {
                        self.contracts(line, &current, &trees[at + 1..]);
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
                    In::Variant => variant && capital && held == name.words,
                    In::Owner => owns(&held, &name.words),
                    In::WordsOfText
                    | In::SpelledInText
                    | In::WholeText
                    | In::Contract
                    | In::Route
                    | In::Section => false,
                })
                .map(|name| name.called()),
        );
        for name in longest(found) {
            self.hit(line, item, name, written);
        }
    }

    /// The modules of the generated contracts named by `rest`, what follows their crate's name.
    fn contracts(&mut self, line: usize, item: &str, rest: &[TokenTree]) {
        let modules: Vec<String> = match rest {
            [first, second, TokenTree::Ident(module), ..]
                if is_punctuation(first, ':') && is_punctuation(second, ':') =>
            {
                vec![module.to_string()]
            }
            [first, second, TokenTree::Group(group), ..]
                if is_punctuation(first, ':') && is_punctuation(second, ':') =>
            {
                let trees: Vec<TokenTree> = group.stream().into_iter().collect();
                trees
                    .iter()
                    .enumerate()
                    .filter(|(at, _)| {
                        at.checked_sub(1)
                            .and_then(|before| trees.get(before))
                            .is_none_or(|before| is_punctuation(before, ','))
                    })
                    .map(|(_, tree)| tree.to_string())
                    .collect()
            }
            _ => return,
        };
        for module in modules {
            for name in self.reading.names {
                if name.within == In::Contract && name.text.replace('-', "_") == module {
                    self.hit(line, item, name.called(), &format!("{CONTRACTS}::{module}"));
                }
            }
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

/// Whether the tokens end with `::`.
fn of_a_path(trees: &[TokenTree]) -> bool {
    matches!(trees, [.., first, second] if is_punctuation(first, ':') && is_punctuation(second, ':'))
}

/// The type whose path the tokens end with, `Reach` of `Reach::`: a module's name is none.
fn of_a_type(trees: &[TokenTree]) -> Option<String> {
    match trees {
        [.., TokenTree::Ident(of), first, second]
            if is_punctuation(first, ':') && is_punctuation(second, ':') =>
        {
            Some(of.to_string()).filter(|of| is_type(of))
        }
        _ => None,
    }
}

/// The names of one migration.
pub(super) fn scan_migration(source: &str, text: &str, names: &[&Name]) -> Vec<Hit> {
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

/// The names of the features one manifest declares: a feature is named after a Plane when it is its
/// kind, or starts with it.
pub(super) fn scan_manifest(source: &str, text: &str, names: &[&Name]) -> Vec<Hit> {
    let mut found = Vec::new();
    let mut declares = false;
    for (index, line) in text.lines().enumerate() {
        if line.starts_with('[') {
            declares = line.trim() == "[features]";
            continue;
        }
        // An array may go on over the next lines, each of them indented.
        let Some((feature, _)) = line.split_once('=').filter(|(feature, _)| {
            declares && feature.starts_with(|c: char| c.is_alphanumeric() || c == '"')
        }) else {
            continue;
        };
        let feature = feature.trim().trim_matches('"');
        let held = words(feature);
        let mut of = names_in_text(feature, names);
        of.extend(
            names
                .iter()
                .filter(|name| {
                    name.within == In::Owner
                        && held.len() > name.words.len()
                        && held.starts_with(&name.words)
                })
                .map(|name| name.called()),
        );
        found.extend(longest(of).into_iter().map(|name| Hit {
            source: source.to_owned(),
            line: index + 1,
            item: "[features]".to_owned(),
            name,
            written: feature.to_owned(),
        }));
    }
    found
}
