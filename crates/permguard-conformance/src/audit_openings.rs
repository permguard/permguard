// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where a build opens the Host's audit trails, and with which actions.
//!
//! An engine refuses an action its registry does not hold, and a Host whose journal keeps an
//! operation of such an action applies no other mutation. So each place that opens one is recorded
//! in `audit_openings.json` with the registry it gives: a new one, or one that gives another, is
//! seen.
//!
//! What it does not see: an opener renamed by a `use`, one taken as a function pointer, and one
//! called in a macro.

use std::path::Path;

use serde::Deserialize;
use syn::spanned::Spanned as _;
use syn::visit::Visit;

use crate::durability::sources;
use crate::identifiers::is_test_code;
use crate::source_tokens::{test_files, under};

/// What opens an engine, by the last two names of its path, with the place of the registry among
/// its arguments.
const FUNCTIONS: &[(&str, &str, usize)] = &[
    ("Engine", "open", 1),
    ("Engine", "over", 2),
    ("Engine", "with_registry", 1),
    ("Mutations", "open_offline", 1),
    ("Mutations", "open_offline_as", 1),
];

/// The methods of a shared backend that open one.
const METHODS: &[(&str, usize)] = &[("offline_engine", 0), ("offline_audit", 0)];

/// One place that opens an engine.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Opening {
    pub source: String,
    /// The function it is in.
    pub within: String,
    pub call: String,
    /// The registry it gives, as the source writes it.
    pub registry: String,
}

impl std::fmt::Display for Opening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            source,
            within,
            call,
            registry,
        } = self;
        write!(f, "{source}: `{within}` calls `{call}` with `{registry}`")
    }
}

/// Reads `audit_openings.json` beside this crate.
pub fn recorded(root: &Path) -> Result<Vec<Opening>, String> {
    let path = root.join("crates/permguard-conformance/audit_openings.json");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// The openings of the production sources under `root`, in order.
pub fn openings(root: &Path) -> Result<Vec<Opening>, String> {
    let mut texts = Vec::new();
    for path in sources(root) {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        texts.push((path, text));
    }
    let tests = test_files(
        texts
            .iter()
            .map(|(path, text)| (path.as_path(), text.as_str())),
    );
    let mut found = Vec::new();
    for (path, text) in &texts {
        if under(&tests, path) {
            continue;
        }
        let source = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        found.extend(scan(&source, text)?);
    }
    found.sort();
    Ok(found)
}

/// The openings of one source, without its test code.
pub fn scan(source: &str, text: &str) -> Result<Vec<Opening>, String> {
    let file = syn::parse_file(text).map_err(|error| format!("{source}: {error}"))?;
    let mut scanner = Scanner {
        source,
        within: Vec::new(),
        found: Vec::new(),
    };
    scanner.visit_file(&file);
    Ok(scanner.found)
}

struct Scanner<'a> {
    source: &'a str,
    within: Vec<String>,
    found: Vec<Opening>,
}

impl Scanner<'_> {
    fn opens(
        &mut self,
        call: String,
        registry: usize,
        arguments: &syn::punctuated::Punctuated<syn::Expr, syn::Token![,]>,
    ) {
        self.found.push(Opening {
            source: self.source.to_owned(),
            within: self.within.last().cloned().unwrap_or_default(),
            call,
            registry: arguments
                .get(registry)
                .and_then(|given| given.span().source_text())
                .map(|given| given.split_whitespace().collect())
                .unwrap_or_default(),
        });
    }

    fn inside(&mut self, function: &syn::Ident, visit: impl FnOnce(&mut Self)) {
        self.within.push(function.to_string());
        visit(self);
        self.within.pop();
    }
}

impl<'ast> Visit<'ast> for Scanner<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !is_test_code(&item.attrs) {
            syn::visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !is_test_code(&item.attrs) {
            syn::visit::visit_item_impl(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if !is_test_code(&item.attrs) {
            self.inside(&item.sig.ident, |scanner| {
                syn::visit::visit_item_fn(scanner, item);
            });
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !is_test_code(&item.attrs) {
            self.inside(&item.sig.ident, |scanner| {
                syn::visit::visit_impl_item_fn(scanner, item);
            });
        }
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let mut names = path.path.segments.iter().rev().map(|name| &name.ident);
            if let (Some(function), Some(holder)) = (names.next(), names.next())
                && let Some((holder, function, registry)) = FUNCTIONS
                    .iter()
                    .find(|(known, named, _)| holder == known && function == named)
            {
                self.opens(format!("{holder}::{function}"), *registry, &call.args);
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if let Some((method, registry)) = METHODS.iter().find(|(known, _)| call.method == known) {
            self.opens((*method).to_owned(), *registry, &call.args);
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}
