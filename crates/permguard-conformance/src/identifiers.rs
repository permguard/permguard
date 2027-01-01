// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One place builds, parses and splits a Permguard ID: the crate `permguard-id`
//! (`req1-iam-community.md` The crate `permguard-id`; D-022). Everywhere else an identifier is a
//! `PermguardId` or a `PermguardIdPrefix`, built by its constructors and read by its accessors, so
//! no other crate writes the grammar a second time. This check reads every crate's source as a
//! syntax tree and refuses, outside `crates/permguard-id` and test code, the three ways the
//! grammar is written again by hand:
//!
//! | Refused              | Seen as                                                                                       |
//! | -------------------- | --------------------------------------------------------------------------------------------- |
//! | writing one          | `format!`, `format_args!`, `write!`, `writeln!` or `concat!` that writes `permguard://` and a placeholder after it, or the crate's `SCHEME` |
//! | testing its scheme   | `.starts_with(…)` or `.strip_prefix(…)` of a text holding `permguard://`, or of the crate's `SCHEME` |
//! | splitting one on `/` | `.split`, `.rsplit`, `.splitn`, `.rsplitn`, `.split_once`, `.rsplit_once` or `.split_terminator` on `'/'` or `"/"`, of a receiver that names an identifier |
//!
//! The crate's `SCHEME` is named through `identifier::` or `permguard_id::`, or bare in a file
//! that imports it from there; SPIFFE's `SCHEME` is another. A `const` or `static` of the file
//! whose text starts an identifier, `permguard://cluster.local/…`, is the scheme too, wherever a
//! `format!` expands it, inline or as an argument (WP-11). A message that shows the grammar,
//! `permguard://<org>/…`, writes no identifier. A receiver is judged by the names it is written
//! with, as a reviewer reads it: a name holding `identifier`, `permguard_id`, a literal holding
//! the scheme, or a name its function binds to a `PermguardId`, a `PermguardIdPrefix` or a
//! `Subject`, by a parameter's or a `let`'s type, whatever the name (WP-11); a path, a selector, a
//! SPIFFE ID or a mapping rule's template split on `/` is not an identifier.
//!
//! Test code is not scanned: a test writes identifiers as text on purpose, to check what the
//! parser makes of them. It is a `#[cfg(test)]` item, an item gated on `test` or on a feature
//! named for tests (`test-support`), a `#[test]` function, a file such an item loads, and
//! `tests/`, `benches/` and `fuzz/`, which lie outside `crates/*/src` and are never read. A file
//! this build's parser does not read is reported, not skipped. What remains, a text that is not a
//! Permguard ID but a template of one, is listed in `identifiers.json` with its file, its function,
//! its form and its reason, or the check fails; an entry that covers nothing fails it too.
//! `task check:identifiers` runs this check.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;
use syn::visit::Visit;

/// The crate that alone builds, parses and splits a Permguard ID.
pub const CRATE: &str = "crates/permguard-id/";
/// This file: it names the patterns it looks for.
const SELF: &str = "crates/permguard-conformance/src/identifiers.rs";
/// The scheme every Permguard ID starts with.
const SCHEME: &str = "permguard://";

/// One place outside the crate that writes, tests or splits an identifier by hand.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    /// The file, relative to the repository root.
    pub source: String,
    /// The line the expression starts on.
    pub line: usize,
    /// The function it sits in, `<file>` outside any.
    pub item: String,
    /// Which of the three forms: `write`, `scheme` or `split`.
    pub form: &'static str,
    /// What it does, as the table above names it.
    pub what: String,
}

impl std::fmt::Display for Hit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{} in `{}`: {}",
            self.source, self.line, self.item, self.what
        )
    }
}

/// One place outside the crate allowed to handle a Permguard ID's text, with why.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Allowed {
    /// The file, relative to the repository root.
    pub source: String,
    /// The function, as a hit names it.
    pub item: String,
    /// The form, as a hit names it.
    pub form: String,
    /// Why the crate's types cannot be used there.
    pub reason: String,
}

/// The allow-list file, `identifiers.json` beside this crate.
#[derive(Debug, Clone, Deserialize)]
pub struct Allowlist {
    pub allowed: Vec<Allowed>,
}

/// Reads `identifiers.json` beside this crate.
pub fn allowlist(root: &Path) -> Result<Allowlist, String> {
    let path = root.join("crates/permguard-conformance/identifiers.json");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// What the scan read and what it found.
#[derive(Debug, Default)]
pub struct Report {
    /// The files read.
    pub files: usize,
    /// What they hold that the allow-list does not cover, sorted.
    pub hits: Vec<Hit>,
    /// The allow-list's entries that cover nothing any more.
    pub unused: Vec<String>,
}

/// Every hit in the sources of `crates/*/src` under `root`, outside the crate and test code, that
/// `allowlist` does not cover, and every entry of it that covers nothing.
pub fn check(root: &Path, allowlist: &Allowlist) -> Report {
    let sources = crate::durability::sources(root);
    // A test-gated `mod name;` makes the file it names test code, wherever it lives.
    let mut test_files = BTreeSet::new();
    for path in &sources {
        if let Ok(text) = std::fs::read_to_string(path) {
            test_files.extend(crate::durability::test_module_files(path, &text));
            test_files.extend(test_support_files(path, &text));
        }
    }
    let mut report = Report::default();
    for path in sources {
        if test_files.contains(&path) {
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if relative.starts_with(CRATE) || relative == SELF {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        report.files += 1;
        report.hits.extend(scan(&relative, &text));
    }
    let mut used = BTreeSet::new();
    report.hits.retain(|hit| {
        let covering = allowlist.allowed.iter().position(|allowed| {
            allowed.source == hit.source && allowed.item == hit.item && allowed.form == hit.form
        });
        covering.inspect(|index| {
            used.insert(*index);
        });
        covering.is_none()
    });
    report.unused = allowlist
        .allowed
        .iter()
        .enumerate()
        .filter(|(index, _)| !used.contains(index))
        .map(|(_, allowed)| format!("{} `{}` {}", allowed.source, allowed.item, allowed.form))
        .collect();
    report.hits.sort();
    report
}

/// The hits in one file's source, `source` its path as reported.
pub fn scan(source: &str, text: &str) -> Vec<Hit> {
    let file = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => {
            // Loud, not silent: a parser that lags the compiler would otherwise switch the check
            // off for the file.
            return vec![Hit {
                source: source.to_owned(),
                line: error.span().start().line,
                item: "<file>".to_owned(),
                form: "unparsed",
                what: format!("the file does not parse: {error}"),
            }];
        }
    };
    let mut constants = SchemeConstants::default();
    constants.visit_file(&file);
    let mut scanner = Scanner {
        source,
        imports_scheme: imports_scheme(&file),
        scheme_constants: constants.names,
        typed: Vec::new(),
        item: Vec::new(),
        found: Vec::new(),
    };
    scanner.visit_file(&file);
    scanner.found
}

/// The feature under which a crate gives its doubles and fixtures to the tests of others.
const TEST_SUPPORT: &str = "test-support";

/// The files the `mod name;` items of `path` load under the gate of [`TEST_SUPPORT`],
/// `#[cfg(feature = "test-support")]` or `any(test, feature = "test-support")`: the doubles and
/// fixtures other crates' tests use, never compiled into a release.
pub(crate) fn test_support_files(path: &Path, text: &str) -> Vec<std::path::PathBuf> {
    let Ok(file) = syn::parse_file(text) else {
        return Vec::new();
    };
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default();
    let children = if matches!(stem, "mod" | "lib" | "main") {
        parent.to_path_buf()
    } else {
        parent.join(stem)
    };
    file.items
        .iter()
        .filter_map(|item| match item {
            syn::Item::Mod(module) if module.content.is_none() && is_test_code(&module.attrs) => {
                Some(module.ident.to_string())
            }
            _ => None,
        })
        .flat_map(|name| {
            [
                children.join(format!("{name}.rs")),
                children.join(&name).join("mod.rs"),
            ]
        })
        .collect()
}

/// Whether an item is test code: `#[test]` or `#[<runtime>::test]`, or gated by a `cfg` that
/// holds only when testing, `test` or the feature [`TEST_SUPPORT`], alone, in an `all(…)`,
/// or as every leaf of an `any(…)`. `not(test)` is production.
pub(crate) fn is_test_code(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| is_test_attribute(&attr.meta))
}

/// Whether what an attribute says, `test` or `cfg(…)`, makes its item test code.
pub(crate) fn is_test_attribute(meta: &syn::Meta) -> bool {
    let path = meta.path();
    path.segments
        .last()
        .is_some_and(|last| last.ident == "test")
        || (path.is_ident("cfg")
            && matches!(meta, syn::Meta::List(list) if list
                .parse_args::<syn::Meta>()
                .is_ok_and(|meta| cfg_is_test(&meta))))
}

fn cfg_is_test(meta: &syn::Meta) -> bool {
    let leaves = |list: &syn::MetaList| {
        list.parse_args_with(
            syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
        )
        .ok()
    };
    match meta {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::NameValue(pair) if pair.path.is_ident("feature") => matches!(
            &pair.value,
            syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(name), .. }) if name.value() == TEST_SUPPORT
        ),
        syn::Meta::List(list) if list.path.is_ident("all") => {
            leaves(list).is_some_and(|leaves| leaves.iter().any(cfg_is_test))
        }
        syn::Meta::List(list) if list.path.is_ident("any") => {
            leaves(list).is_some_and(|leaves| !leaves.is_empty() && leaves.iter().all(cfg_is_test))
        }
        _ => false,
    }
}

/// The macros that write a text: what `format!` and its kin print, `concat!` joins.
const WRITERS: &[&str] = &["format", "format_args", "write", "writeln", "concat"];
/// The methods that test or cut a text's start.
const PREFIX_TESTS: &[&str] = &["starts_with", "strip_prefix"];
/// The methods that split a text.
const SPLITS: &[&str] = &[
    "split",
    "rsplit",
    "splitn",
    "rsplitn",
    "split_once",
    "rsplit_once",
    "split_terminator",
];

struct Scanner<'a> {
    source: &'a str,
    /// Whether the file imports the crate's `SCHEME`, so that a bare `SCHEME` is it.
    imports_scheme: bool,
    /// The file's `const` and `static` items whose text holds the scheme: each is the scheme
    /// wherever a `format!` expands it (WP-11).
    scheme_constants: BTreeSet<String>,
    /// The names bound, in each enclosing function, to a value typed as a Permguard ID, a prefix
    /// or a key: a split of one is a split of an identifier whatever its name (WP-11).
    typed: Vec<BTreeSet<String>>,
    /// The enclosing functions, outermost first.
    item: Vec<String>,
    found: Vec<Hit>,
}

impl Scanner<'_> {
    fn report(&mut self, line: usize, form: &'static str, what: String) {
        self.found.push(Hit {
            source: self.source.to_owned(),
            line,
            item: if self.item.is_empty() {
                "<file>".to_owned()
            } else {
                self.item.join("::")
            },
            form,
            what,
        });
    }

    /// Whether `path` is the crate's `SCHEME`: named through `identifier` or `permguard_id`, or
    /// bare in a file that imports it. Another `SCHEME`, SPIFFE's, is not.
    fn is_scheme_path(&self, path: &syn::Path) -> bool {
        let names: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        match names.as_slice() {
            [.., owner, last] => last == "SCHEME" && is_crate_name(owner),
            [last] => last == "SCHEME" && self.imports_scheme,
            [] => false,
        }
    }

    /// Whether `tokens`, however deep, write the scheme: a string literal that builds an
    /// identifier after `permguard://` or holds `{SCHEME}`, or the crate's `SCHEME`.
    fn writes_the_scheme(&self, tokens: proc_macro2::TokenStream) -> bool {
        let mut owner = false;
        let mut path = false;
        for token in tokens {
            let found = match &token {
                proc_macro2::TokenTree::Group(group) => self.writes_the_scheme(group.stream()),
                proc_macro2::TokenTree::Literal(literal) => {
                    syn::parse_str::<syn::LitStr>(&literal.to_string()).is_ok_and(|text| {
                        builds_after_scheme(&text.value())
                            || (self.imports_scheme && text.value().contains("{SCHEME}"))
                            || self.expands_a_scheme_constant(&text.value())
                    })
                }
                proc_macro2::TokenTree::Ident(ident) => {
                    (*ident == "SCHEME" && ((owner && path) || (!path && self.imports_scheme)))
                        || (!path && self.scheme_constants.contains(&ident.to_string()))
                }
                proc_macro2::TokenTree::Punct(_) => false,
            };
            if found {
                return true;
            }
            // Whether the last tokens were `identifier ::` or `permguard_id ::`.
            match &token {
                proc_macro2::TokenTree::Ident(ident) => {
                    owner = is_crate_name(&ident.to_string());
                    path = false;
                }
                proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ':' => path = true,
                _ => {
                    owner = false;
                    path = false;
                }
            }
        }
        false
    }

    /// Whether `text`, a format string, expands one of the file's constants that hold the scheme
    /// inline, `{NAME}` or `{NAME:…}`.
    fn expands_a_scheme_constant(&self, text: &str) -> bool {
        text.split('{').skip(1).any(|argument| {
            let name: String = argument
                .chars()
                .take_while(|character| character.is_alphanumeric() || *character == '_')
                .collect();
            self.scheme_constants.contains(&name)
        })
    }

    /// Whether a name is bound, in an enclosing function, to a typed identifier.
    fn is_typed(&self, name: &str) -> bool {
        self.typed.iter().any(|names| names.contains(name))
    }

    /// Binds the names `inputs` type as a Permguard ID, a prefix or a key.
    fn bind_inputs<'i>(&mut self, inputs: impl Iterator<Item = &'i syn::FnArg>) {
        let mut names = BTreeSet::new();
        for input in inputs {
            if let syn::FnArg::Typed(typed) = input
                && let Some(name) = typed_identifier(typed)
            {
                names.insert(name);
            }
        }
        self.typed.push(names);
    }

    /// Whether an expression is the scheme: a literal holding it, or the crate's `SCHEME`.
    fn is_the_scheme(&self, expr: &syn::Expr) -> bool {
        match expr {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(text),
                ..
            }) => text.value().contains(SCHEME),
            syn::Expr::Path(path) => self.is_scheme_path(&path.path),
            syn::Expr::Reference(reference) => self.is_the_scheme(&reference.expr),
            _ => false,
        }
    }
}

/// The names the crate's items are reached through: `permguard_core::identifier` re-exports it.
fn is_crate_name(name: &str) -> bool {
    name == "identifier" || name == "permguard_id"
}

/// Whether `text` builds an identifier after `permguard://`: a placeholder, `{…}`, before the
/// identifier's text ends at a space, a quote or a backtick. A message that shows the grammar,
/// `permguard://<org>/…`, or a whole identifier written as it is builds nothing.
fn builds_after_scheme(text: &str) -> bool {
    text.match_indices(SCHEME).any(|(at, _)| {
        let written: String = text[at + SCHEME.len()..]
            .chars()
            .take_while(|character| !matches!(character, ' ' | '`' | '"' | '\'' | '\n'))
            .collect();
        written.contains('{') && !written.contains('<')
    })
}

/// Whether `file` imports the crate's `SCHEME`, as `identifier::SCHEME` or in a group under it.
fn imports_scheme(file: &syn::File) -> bool {
    fn walk(tree: &syn::UseTree, under: bool) -> bool {
        match tree {
            syn::UseTree::Path(path) => {
                walk(&path.tree, under || is_crate_name(&path.ident.to_string()))
            }
            syn::UseTree::Name(name) => under && name.ident == "SCHEME",
            syn::UseTree::Rename(rename) => under && rename.ident == "SCHEME",
            syn::UseTree::Group(group) => group.items.iter().any(|tree| walk(tree, under)),
            syn::UseTree::Glob(_) => under,
        }
    }
    file.items.iter().any(|item| match item {
        syn::Item::Use(item) => walk(&item.tree, false),
        _ => false,
    })
}

/// Whether an expression is `'/'` or `"/"`.
fn is_slash(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Char(character),
            ..
        }) => character.value() == '/',
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(text),
            ..
        }) => text.value() == "/",
        _ => false,
    }
}

/// The names an expression is written with, and whether a literal in it holds the scheme.
#[derive(Default)]
struct Names {
    identifier: bool,
    /// Every name it is written with.
    idents: Vec<String>,
}

impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
        self.idents.push(ident.to_string());
        let name = ident.to_string().to_ascii_lowercase();
        if name.contains("identifier") || name == "permguard_id" {
            self.identifier = true;
        }
    }

    fn visit_lit_str(&mut self, text: &'ast syn::LitStr) {
        if text.value().contains(SCHEME) {
            self.identifier = true;
        }
    }
}

/// The types whose values are Permguard IDs: an identifier, a prefix, and an identity's key.
const IDENTIFIER_TYPES: &[&str] = &["PermguardId", "PermguardIdPrefix", "Subject"];

/// The name a typed binding binds, when its type names a Permguard ID, a prefix or a key, behind
/// any reference, `Option` or path.
fn typed_identifier(typed: &syn::PatType) -> Option<String> {
    let syn::Pat::Ident(name) = &*typed.pat else {
        return None;
    };
    let mut types = TypeNames::default();
    types.visit_type(&typed.ty);
    types.found.then(|| name.ident.to_string())
}

/// Whether a type names one of [`IDENTIFIER_TYPES`].
#[derive(Default)]
struct TypeNames {
    found: bool,
}

impl<'ast> Visit<'ast> for TypeNames {
    fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
        if IDENTIFIER_TYPES.iter().any(|name| segment.ident == name) {
            self.found = true;
        }
        syn::visit::visit_path_segment(self, segment);
    }
}

/// The names of the `const` and `static` items of a file whose text holds the scheme.
#[derive(Default)]
struct SchemeConstants {
    names: BTreeSet<String>,
}

impl SchemeConstants {
    /// Whether an item's value is an identifier's text, or the start of one: a literal that
    /// starts with the scheme, never a message showing the grammar, `permguard://<org>/…`.
    fn holds_the_scheme(expr: &syn::Expr) -> bool {
        matches!(
            expr,
            syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(text), .. })
                if text.value().starts_with(SCHEME) && !text.value().contains(['<', ' '])
        )
    }
}

impl<'ast> Visit<'ast> for SchemeConstants {
    /// Test code is not scanned, and its constants are not the file's.
    fn visit_item(&mut self, item: &'ast syn::Item) {
        let test = match item {
            syn::Item::Const(item) => is_test_code(&item.attrs),
            syn::Item::Static(item) => is_test_code(&item.attrs),
            syn::Item::Mod(item) => is_test_code(&item.attrs),
            syn::Item::Fn(item) => is_test_code(&item.attrs),
            syn::Item::Impl(item) => is_test_code(&item.attrs),
            _ => false,
        };
        if !test {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if Self::holds_the_scheme(&item.expr) {
            self.names.insert(item.ident.to_string());
        }
        syn::visit::visit_item_const(self, item);
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if Self::holds_the_scheme(&item.expr) {
            self.names.insert(item.ident.to_string());
        }
        syn::visit::visit_item_static(self, item);
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        if Self::holds_the_scheme(&item.expr) {
            self.names.insert(item.ident.to_string());
        }
        syn::visit::visit_impl_item_const(self, item);
    }
}

impl<'ast> Visit<'ast> for Scanner<'_> {
    /// An attribute's text is documentation and configuration, never code.
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_item(&mut self, item: &'ast syn::Item) {
        let attrs = match item {
            syn::Item::Const(item) => &item.attrs,
            syn::Item::Enum(item) => &item.attrs,
            syn::Item::Fn(item) => &item.attrs,
            syn::Item::Impl(item) => &item.attrs,
            syn::Item::Mod(item) => &item.attrs,
            syn::Item::Static(item) => &item.attrs,
            syn::Item::Struct(item) => &item.attrs,
            syn::Item::Trait(item) => &item.attrs,
            syn::Item::Use(item) => &item.attrs,
            syn::Item::Macro(item) => &item.attrs,
            _ => return syn::visit::visit_item(self, item),
        };
        if !is_test_code(attrs) {
            syn::visit::visit_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.item.push(item.sig.ident.to_string());
        self.bind_inputs(item.sig.inputs.iter());
        syn::visit::visit_item_fn(self, item);
        self.typed.pop();
        self.item.pop();
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !is_test_code(&item.attrs) {
            self.item.push(item.sig.ident.to_string());
            self.bind_inputs(item.sig.inputs.iter());
            syn::visit::visit_impl_item_fn(self, item);
            self.typed.pop();
            self.item.pop();
        }
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if !is_test_code(&item.attrs) {
            self.item.push(item.sig.ident.to_string());
            self.bind_inputs(item.sig.inputs.iter());
            syn::visit::visit_trait_item_fn(self, item);
            self.typed.pop();
            self.item.pop();
        }
    }

    /// `let name: PermguardId = …`: the name is a typed identifier from here on in its function.
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let syn::Pat::Type(typed) = &local.pat
            && let Some(name) = typed_identifier(typed)
            && let Some(names) = self.typed.last_mut()
        {
            names.insert(name);
        }
        syn::visit::visit_local(self, local);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let writes = mac
            .path
            .segments
            .last()
            .is_some_and(|last| WRITERS.iter().any(|writer| last.ident == writer));
        if writes && self.writes_the_scheme(mac.tokens.clone()) {
            let name = mac
                .path
                .segments
                .last()
                .map(|last| last.ident.to_string())
                .unwrap_or_default();
            self.report(
                mac.path
                    .segments
                    .first()
                    .map_or(0, |first| first.ident.span().start().line),
                "write",
                format!(
                    "`{name}!` writes a Permguard ID by hand: build it with `PermguardId`'s constructors"
                ),
            );
        }
        // A macro's arguments are tokens, not expressions; read them as expressions where they
        // parse, so that `assert!(text.starts_with(SCHEME))` or a call inside `format!` is seen.
        if let Ok(arguments) = mac.parse_body_with(
            syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated,
        ) {
            for argument in &arguments {
                self.visit_expr(argument);
            }
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        let line = call.method.span().start().line;
        if PREFIX_TESTS.contains(&method.as_str())
            && call.args.iter().any(|arg| self.is_the_scheme(arg))
        {
            self.report(
                line,
                "scheme",
                format!(
                    "`.{method}` on the scheme tests a Permguard ID by hand: parse it with `PermguardId::parse`"
                ),
            );
        }
        if SPLITS.contains(&method.as_str()) && call.args.iter().any(is_slash) {
            let mut names = Names::default();
            names.visit_expr(&call.receiver);
            if names.identifier || names.idents.iter().any(|name| self.is_typed(name)) {
                self.report(
                    line,
                    "split",
                    format!(
                        "`.{method}` on `/` splits a Permguard ID by hand: read its parts with `PermguardId`'s accessors"
                    ),
                );
            }
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}
