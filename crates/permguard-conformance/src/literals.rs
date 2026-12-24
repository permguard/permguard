// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! No Rust string literal of the workspace holds a run of eight spaces or more between two words of
//! prose.
//!
//! That run is what a lost line continuation leaves: a message split over two source lines with
//! its `\` gone keeps the second line's indentation inside the string, and an operator reads
//! "a JWS, of              base64url". A literal is read as the compiler reads it, escapes and
//! continuations applied, so a continuation kept is never a run; a doc comment is no literal here.
//! A row of columns, or a label and its value aligned, is no prose, and stays.

use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

/// The shortest run of spaces between two words that is refused.
pub const RUN: usize = 8;

/// Every Rust source under `root`, outside `target`, `node_modules` and hidden directories.
pub fn sources(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    collect(root, &mut found);
    found.sort();
    found
}

fn collect(dir: &Path, into: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if !(name.starts_with('.') || name == "target" || name == "node_modules") {
                collect(&path, into);
            }
        } else if name.ends_with(".rs") {
            into.push(path);
        }
    }
}

/// Whether `value` holds, on one line of prose, a run of [`RUN`] spaces or more between two words.
/// A line is prose when every other gap between its words is one space: a line with another gap
/// of two or more is a row of columns (`"billing-dp-01  permguard://…  acme-ca  active"`), and a
/// run right after a line's first word is a label and its value aligned (`"host_id           {}"`).
pub fn has_run(value: &str) -> bool {
    value.lines().any(|line| {
        let mut gaps = Vec::new();
        let mut spaces = 0;
        for character in line.trim().chars() {
            if character == ' ' {
                spaces += 1;
            } else if spaces > 0 {
                gaps.push(spaces);
                spaces = 0;
            }
        }
        let runs = gaps.iter().filter(|gap| **gap >= RUN).count();
        let columns = gaps.iter().filter(|gap| (2..RUN).contains(*gap)).count();
        runs == 1 && columns == 0 && gaps.first().is_some_and(|first| *first < RUN)
    })
}

/// The string literals of `text` that hold a run, each with its line, as the compiler reads them;
/// a file that does not lex is an error.
pub fn runs(text: &str) -> Result<Vec<(usize, String)>, String> {
    let stream: TokenStream = text.parse().map_err(|error| format!("{error}"))?;
    let mut found = Vec::new();
    walk(stream, &mut found);
    Ok(found)
}

fn walk(stream: TokenStream, found: &mut Vec<(usize, String)>) {
    let mut tokens = stream.into_iter().peekable();
    while let Some(token) = tokens.next() {
        match token {
            // `#[doc = "…"]` and `#![doc = "…"]`, a doc comment as the lexer gives it: prose.
            TokenTree::Punct(punct) if punct.as_char() == '#' => {
                if matches!(tokens.peek(), Some(TokenTree::Punct(bang)) if bang.as_char() == '!') {
                    tokens.next();
                }
                if let Some(TokenTree::Group(group)) = tokens.peek()
                    && group.delimiter() == Delimiter::Bracket
                {
                    let is_doc = matches!(
                        group.stream().into_iter().next(),
                        Some(TokenTree::Ident(ident)) if ident == "doc"
                    );
                    let inner = group.stream();
                    tokens.next();
                    if !is_doc {
                        walk(inner, found);
                    }
                }
            }
            TokenTree::Group(group) => walk(group.stream(), found),
            TokenTree::Literal(literal) => {
                if let Ok(string) = syn::parse_str::<syn::LitStr>(&literal.to_string()) {
                    let value = string.value();
                    if has_run(&value) {
                        found.push((literal.span().start().line, value));
                    }
                }
            }
            TokenTree::Ident(_) | TokenTree::Punct(_) => {}
        }
    }
}

/// Every literal with a run under `root`, as `<file>:<line>: "<literal>"`, and every file that
/// does not lex.
pub fn check(root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    for path in sources(root) {
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let Ok(text) = std::fs::read_to_string(&path) else {
            problems.push(format!("{relative}: unreadable"));
            continue;
        };
        match runs(&text) {
            Ok(found) => problems.extend(
                found
                    .into_iter()
                    .map(|(line, value)| format!("{relative}:{line}: {value:?}")),
            ),
            Err(error) => problems.push(format!("{relative}: does not lex: {error}")),
        }
    }
    problems
}
