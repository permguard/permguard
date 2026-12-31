// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tokens of a Rust source as they ship: without its test code and its documentation.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};

/// The tokens of a source without its test code and its documentation.
pub(crate) fn shipped(tokens: TokenStream) -> TokenStream {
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

pub(crate) fn is_punctuation(tree: &TokenTree, character: char) -> bool {
    matches!(tree, TokenTree::Punct(found) if found.as_char() == character)
}

/// The text of a string literal, a byte string's included.
pub(crate) fn text_of(literal: &proc_macro2::Literal) -> Option<String> {
    match syn::Lit::new(literal.clone()) {
        syn::Lit::Str(text) => Some(text.value()),
        syn::Lit::ByteStr(text) => String::from_utf8(text.value()).ok(),
        syn::Lit::CStr(text) => text.value().into_string().ok(),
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

/// The files the `mod name;` items of `sources`, each with its text, load as test code.
pub(crate) fn test_files<'a>(
    sources: impl IntoIterator<Item = (&'a Path, &'a str)>,
) -> BTreeSet<PathBuf> {
    let mut files = BTreeSet::new();
    for (path, text) in sources {
        files.extend(crate::durability::test_module_files(path, text));
        files.extend(crate::identifiers::test_support_files(path, text));
    }
    files
}

/// Whether `path` is one of `tests` or lies in the directory of a module that is: `suite/mod.rs`
/// makes test code of `suite/`.
pub(crate) fn under(tests: &BTreeSet<PathBuf>, path: &Path) -> bool {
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
