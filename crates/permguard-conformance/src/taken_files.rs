// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The files a crate of the workspace takes from another one by their path: `#[path = "…"]` and
//! `include!`, `include_str!` and `include_bytes!`.
//!
//! Such a path is an edge no manifest declares: the crate stops compiling when the other goes, as
//! with a dependency. `tests/crate_layers.rs` holds it to the rules of one.
//!
//! A path is read as the literals it is written with, those of a `concat!` one after the other, and
//! names a crate by the folder it goes through. One put together from a variable of the build
//! alone, `include!(env!("…"))`, names none and is not seen, nor is a folder's name cut in two.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::planes::packages;
use crate::source_tokens::{is_punctuation, shipped, test_files, text_of, under};

/// A file one crate takes from another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Taken {
    /// The source that takes it, relative to the repository root.
    pub source: String,
    pub line: usize,
    /// The package of the source.
    pub by: String,
    /// The package whose folder the path goes through.
    pub from: String,
    /// Whether the source ships none of it: test code, or a documentation.
    pub test: bool,
}

/// The macros that take a file by its path.
const INCLUDES: &[&str] = &["include", "include_str", "include_bytes"];

/// Every file a crate under `root` takes from another one, sorted.
pub fn taken(root: &Path) -> Result<Vec<Taken>, String> {
    let packages = packages(root)?;
    let mut taken = Vec::new();
    for by in &packages {
        let mut sources = Vec::new();
        for (path, test) in files(&root.join("crates").join(by)) {
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            sources.push((path, text, test));
        }
        // Most sources name no crate's folder beside a word that takes a file: none of them is read
        // further.
        let candidate = |text: &str| {
            text.contains("permguard-")
                && (text.contains("path = ")
                    || INCLUDES
                        .iter()
                        .any(|include| text.contains(&format!("{include}!"))))
        };
        let ships = sources
            .iter()
            .any(|(_, text, test)| !test && candidate(text));
        let of_tests = test_files(
            sources
                .iter()
                .filter(|_| ships)
                .map(|(path, text, _)| (path.as_path(), text.as_str())),
        );
        for (path, text, test) in sources.iter().filter(|(_, text, _)| candidate(text)) {
            let source = path
                .strip_prefix(root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/");
            let tokens: TokenStream = text
                .parse()
                .map_err(|e| format!("{source}: the file does not parse: {e}"))?;
            let ships: BTreeSet<(usize, String)> = if *test || under(&of_tests, path) {
                BTreeSet::new()
            } else {
                paths(shipped(tokens.clone()), false).into_iter().collect()
            };
            for (line, written) in paths(tokens, false) {
                let test = !ships.contains(&(line, written.clone()));
                for from in packages.iter().filter(|package| {
                    *package != by && written.split('/').any(|folder| folder == *package)
                }) {
                    taken.push(Taken {
                        source: source.clone(),
                        line,
                        by: by.clone(),
                        from: from.clone(),
                        test,
                    });
                }
            }
        }
    }
    taken.sort();
    Ok(taken)
}

/// The Rust sources of the crate at `folder`, and whether each is of its tests alone.
fn files(folder: &Path) -> Vec<(PathBuf, bool)> {
    let mut found: Vec<(PathBuf, bool)> = [
        ("src", false),
        ("tests", true),
        ("benches", true),
        ("examples", true),
    ]
    .into_iter()
    .flat_map(|(part, test)| {
        crate::durability::sources_in(&folder.join(part))
            .into_iter()
            .map(move |path| (path, test))
    })
    .collect();
    let build = folder.join("build.rs");
    if build.is_file() {
        found.push((build, false));
    }
    found
}

/// The paths `tokens` take files by, each with its line; `attribute` when they are what one says.
fn paths(tokens: TokenStream, attribute: bool) -> Vec<(usize, String)> {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut found = Vec::new();
    for (at, tree) in trees.iter().enumerate() {
        let is = |at: Option<usize>, character| {
            at.and_then(|at| trees.get(at))
                .is_some_and(|tree| is_punctuation(tree, character))
        };
        match tree {
            TokenTree::Group(group) => {
                let before = at.checked_sub(1);
                let says = group.delimiter() == Delimiter::Bracket
                    && (is(before, '#') || (is(before, '!') && is(at.checked_sub(2), '#')));
                found.extend(paths(group.stream(), attribute || says));
            }
            TokenTree::Ident(name) => {
                let line = name.span().start().line;
                // `#[path = "…"]`, a `cfg_attr`'s too.
                if attribute
                    && name == "path"
                    && is(Some(at + 1), '=')
                    && let Some(TokenTree::Literal(literal)) = trees.get(at + 2)
                    && let Some(path) = text_of(literal)
                {
                    found.push((line, path));
                }
                if INCLUDES.iter().any(|include| name == include)
                    && is(Some(at + 1), '!')
                    && let Some(TokenTree::Group(group)) = trees.get(at + 2)
                {
                    found.push((line, texts(group.stream())));
                }
            }
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
    found
}

/// The string literals of `tokens`, one after the other.
fn texts(tokens: TokenStream) -> String {
    tokens
        .into_iter()
        .map(|tree| match tree {
            TokenTree::Group(group) => texts(group.stream()),
            TokenTree::Literal(literal) => text_of(&literal).unwrap_or_default(),
            TokenTree::Ident(_) | TokenTree::Punct(_) => String::new(),
        })
        .collect()
}
