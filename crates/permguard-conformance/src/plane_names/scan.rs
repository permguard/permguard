// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The names one source or one migration holds, each with where it is.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use super::names::{
    In, Name, TENANT_PLATFORM, holds, longest, names_in_text, spells, without_sql_comments, words,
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
    let mut scanner = Scanner {
        source,
        reading,
        held: &held,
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
