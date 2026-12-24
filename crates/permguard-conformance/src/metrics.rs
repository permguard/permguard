// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The metrics inventory: every metric an alert or a dashboard reads is one the server records
//! (WP-20).
//!
//! A metric is a `const` or `static` [`Metric`](permguard_core::metrics::Metric) declared next to
//! the code that records it, and a scrape shows it only once that code has recorded it: a
//! declaration nothing records is a name a rule reads forever with no series behind it, an alert
//! that never fires. This check reads every crate's source as a syntax tree:
//!
//! | Found        | As                                                                                                                       |
//! | ------------ | ------------------------------------------------------------------------------------------------------------------------ |
//! | a declaration | a call to `Metric::counter`, `Metric::gauge` or `Metric::histogram` naming its metric by a literal, inside a `const` or `static` item |
//! | a record     | a path to that item from a function, an `impl` or a macro's arguments, resolved through the `use` items of every module   |
//! | a name read  | every `permguard_…` name in [`READERS`]; a histogram's `_bucket`, `_sum` and `_count` read the histogram                   |
//!
//! It fails on a declaration nothing records and on a name read that no recorded declaration
//! carries. A path inside another `const` or `static`, a list of metrics, records nothing. Test
//! code is not scanned, as in [`durability`](crate::durability); a file the parser does not read
//! is reported, not skipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use syn::visit::Visit;

use crate::durability::{is_test_gated, sources, test_module_files};

/// The files whose metric names must be recorded: the chart's alerts, the lab's Prometheus
/// rules and every lab Grafana dashboard (a directory: each `.json` in it).
pub const READERS: &[&str] = &[
    "charts/permguard/templates/prometheusrule.yaml",
    "lab/prometheus/rules.yml",
    "lab/grafana/dashboards",
];

/// A metric declared in the source.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Declared {
    /// The name a scraper sees.
    pub name: String,
    /// Whether it is a histogram, whose series are `_bucket`, `_sum` and `_count`.
    pub histogram: bool,
    /// The file, relative to the repository root.
    pub source: String,
    pub line: usize,
    /// The item that holds it: the crate, its modules and the item's name.
    pub item: Vec<String>,
}

/// What one file declares, imports and refers to.
#[derive(Debug, Default)]
pub struct Scanned {
    pub declared: Vec<Declared>,
    /// `(module, local name)` → the path it names, from every `use` item.
    pub aliases: BTreeMap<(Vec<String>, String), Vec<String>>,
    /// Module → the paths its glob `use` items name.
    pub globs: BTreeMap<Vec<String>, Vec<Vec<String>>>,
    /// Every path from code that runs: the module it is written in and its segments.
    pub references: Vec<(Vec<String>, Vec<String>)>,
    /// Why the file could not be read, if it could not.
    pub unparsed: Option<String>,
}

/// The modules a file of `krate` at `relative` (under `src/`) is: `lib.rs`, `main.rs` and
/// `mod.rs` are their directory's module.
pub fn module_of(krate: &str, relative: &Path) -> Vec<String> {
    let mut module = vec![krate.replace('-', "_")];
    let parts: Vec<String> = relative
        .iter()
        .map(|part| part.to_string_lossy().into_owned())
        .collect();
    for (index, part) in parts.iter().enumerate() {
        if index + 1 == parts.len() {
            let stem = part.trim_end_matches(".rs");
            if !matches!(stem, "lib" | "main" | "mod") {
                module.push(stem.to_owned());
            }
        } else {
            module.push(part.clone());
        }
    }
    module
}

/// Reads one file of `module`.
pub fn scan(source: &str, module: Vec<String>, text: &str) -> Scanned {
    let file = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => {
            return Scanned {
                unparsed: Some(format!(
                    "{source}:{}: the file does not parse: {error}",
                    error.span().start().line
                )),
                ..Scanned::default()
            };
        }
    };
    let mut scanner = Scanner {
        source,
        module,
        holder: None,
        found: Scanned::default(),
    };
    scanner.visit_file(&file);
    scanner.found
}

struct Scanner<'a> {
    source: &'a str,
    /// The module being read: the crate, then each module down to here.
    module: Vec<String>,
    /// The `const` or `static` item being read, if any: a path inside it records nothing.
    holder: Option<String>,
    found: Scanned,
}

impl Scanner<'_> {
    fn record_use(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(path) => {
                prefix.push(path.ident.to_string());
                self.record_use(&path.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(name) => {
                let ident = name.ident.to_string();
                self.alias(ident.clone(), prefix, Some(ident));
            }
            syn::UseTree::Rename(rename) => {
                self.alias(
                    rename.rename.to_string(),
                    prefix,
                    Some(rename.ident.to_string()),
                );
            }
            syn::UseTree::Group(group) => {
                for tree in &group.items {
                    self.record_use(tree, prefix);
                }
            }
            syn::UseTree::Glob(_) => {
                self.found
                    .globs
                    .entry(self.module.clone())
                    .or_default()
                    .push(absolute(&self.module, prefix));
            }
        }
    }

    /// `use prefix::name as local;`, where `self` names the prefix itself.
    fn alias(&mut self, local: String, prefix: &[String], name: Option<String>) {
        let mut path = prefix.to_vec();
        match name.as_deref() {
            Some("self") => {}
            Some(name) => path.push(name.to_owned()),
            None => {}
        }
        let local = if local == "self" {
            prefix.last().cloned().unwrap_or_default()
        } else {
            local
        };
        self.found
            .aliases
            .insert((self.module.clone(), local), absolute(&self.module, &path));
    }

    fn reference(&mut self, segments: Vec<String>) {
        if self.holder.is_none() && !segments.is_empty() {
            self.found.references.push((self.module.clone(), segments));
        }
    }

    /// Every path among a macro's tokens, however deep: `a::b::C` and a lone `C`.
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let mut path: Vec<String> = Vec::new();
        let mut colons = 0;
        for token in tokens {
            match token {
                proc_macro2::TokenTree::Ident(ident) => {
                    if colons < 2 && !path.is_empty() {
                        self.reference(std::mem::take(&mut path));
                    }
                    path.push(ident.to_string());
                    colons = 0;
                }
                proc_macro2::TokenTree::Punct(punct) if punct.as_char() == ':' => colons += 1,
                other => {
                    self.reference(std::mem::take(&mut path));
                    colons = 0;
                    if let proc_macro2::TokenTree::Group(group) = other {
                        self.scan_tokens(group.stream());
                    }
                }
            }
        }
        self.reference(path);
    }

    fn holding<T>(&mut self, ident: &syn::Ident, read: impl FnOnce(&mut Self) -> T) -> T {
        let outer = self.holder.replace(ident.to_string());
        let read = read(self);
        self.holder = outer;
        read
    }
}

/// A `use` path as an absolute path: `crate`, `self` and `super` resolved against `module`; a
/// path that starts at a crate (`std`, `permguard_core`) is already one; any other starts at a
/// module of `module`'s.
fn absolute(module: &[String], path: &[String]) -> Vec<String> {
    let Some(first) = path.first() else {
        return module.to_vec();
    };
    match first.as_str() {
        "crate" => module[..1].iter().chain(&path[1..]).cloned().collect(),
        "self" => module.iter().chain(&path[1..]).cloned().collect(),
        "super" => {
            let up = path
                .iter()
                .take_while(|segment| *segment == "super")
                .count();
            let kept = module.len().saturating_sub(up).max(1);
            module[..kept].iter().chain(&path[up..]).cloned().collect()
        }
        _ if is_crate(first) => path.to_vec(),
        _ => module.iter().chain(path).cloned().collect(),
    }
}

/// Whether a path's first segment names a crate rather than a module.
fn is_crate(first: &str) -> bool {
    first.starts_with("permguard_") || matches!(first, "std" | "core" | "alloc")
}

impl<'ast> Visit<'ast> for Scanner<'_> {
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        if !is_test_gated(&item.attrs) {
            self.record_use(&item.tree, &mut Vec::new());
        }
    }

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if is_test_gated(&item.attrs) {
            return;
        }
        self.module.push(item.ident.to_string());
        syn::visit::visit_item_mod(self, item);
        self.module.pop();
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if !is_test_gated(&item.attrs) {
            syn::visit::visit_item_fn(self, item);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !is_test_gated(&item.attrs) {
            syn::visit::visit_item_impl(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !is_test_gated(&item.attrs) {
            syn::visit::visit_impl_item_fn(self, item);
        }
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if !is_test_gated(&item.attrs) {
            syn::visit::visit_trait_item_fn(self, item);
        }
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        if !is_test_gated(&item.attrs) {
            self.holding(&item.ident, |this| {
                syn::visit::visit_item_const(this, item);
            });
        }
    }

    fn visit_item_static(&mut self, item: &'ast syn::ItemStatic) {
        if !is_test_gated(&item.attrs) {
            self.holding(&item.ident, |this| {
                syn::visit::visit_item_static(this, item);
            });
        }
    }

    fn visit_impl_item_const(&mut self, item: &'ast syn::ImplItemConst) {
        if !is_test_gated(&item.attrs) {
            self.holding(&item.ident, |this| {
                syn::visit::visit_impl_item_const(this, item);
            });
        }
    }

    /// A declaration: `Metric::counter("permguard_…", …)` inside a `const` or `static`.
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let (Some(holder), syn::Expr::Path(function)) = (&self.holder, &*call.func) {
            let names: Vec<String> = function
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            let kind = match names.as_slice() {
                [.., metric, kind] if metric == "Metric" => Some(kind.as_str()),
                _ => None,
            };
            if let (Some(kind @ ("counter" | "gauge" | "histogram")), Some(first)) =
                (kind, call.args.first())
                && let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(name),
                    ..
                }) = first
            {
                let mut item = self.module.clone();
                item.push(holder.clone());
                self.found.declared.push(Declared {
                    name: name.value(),
                    histogram: kind == "histogram",
                    source: self.source.to_owned(),
                    line: name.span().start().line,
                    item,
                });
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        self.reference(
            path.path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect(),
        );
        syn::visit::visit_expr_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.scan_tokens(mac.tokens.clone());
        syn::visit::visit_macro(self, mac);
    }
}

/// Every file of the workspace, read: the crates' sources outside their tests.
#[derive(Debug, Default)]
pub struct Inventory {
    pub declared: Vec<Declared>,
    /// The items some code records, as [`Declared::item`] names them.
    pub recorded: BTreeSet<Vec<String>>,
    pub unparsed: Vec<String>,
}

impl Inventory {
    /// Reads every crate of the workspace at `root`.
    pub fn read(root: &Path) -> Self {
        let sources = sources(root);
        let mut test_files = BTreeSet::new();
        for path in &sources {
            if let Ok(text) = std::fs::read_to_string(path) {
                test_files.extend(test_module_files(path, &text));
            }
        }
        let crates = root.join("crates");
        let mut scanned = Vec::new();
        for path in sources {
            if test_files.contains(&path) {
                continue;
            }
            let Ok(inside) = path.strip_prefix(&crates) else {
                continue;
            };
            let mut parts = inside.iter();
            let (Some(krate), Some(_src)) = (parts.next(), parts.next()) else {
                continue;
            };
            let module = module_of(&krate.to_string_lossy(), parts.as_path());
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            scanned.push(scan(&relative, module, &text));
        }
        Self::of(scanned)
    }

    /// Joins what each file declared, imported and referred to, and resolves every reference.
    pub fn of(scanned: Vec<Scanned>) -> Self {
        let mut inventory = Self::default();
        let mut aliases = BTreeMap::new();
        let mut globs: BTreeMap<Vec<String>, Vec<Vec<String>>> = BTreeMap::new();
        let mut references = Vec::new();
        for file in scanned {
            inventory.declared.extend(file.declared);
            inventory.unparsed.extend(file.unparsed);
            aliases.extend(file.aliases);
            for (module, targets) in file.globs {
                globs.entry(module).or_default().extend(targets);
            }
            references.extend(file.references);
        }
        let items: BTreeSet<Vec<String>> = inventory
            .declared
            .iter()
            .map(|declared| declared.item.clone())
            .collect();
        let resolver = Resolver {
            aliases: &aliases,
            globs: &globs,
            items: &items,
        };
        for (module, segments) in references {
            inventory
                .recorded
                .extend(resolver.resolve(&module, &segments));
        }
        inventory.declared.sort();
        inventory
    }

    /// The names of the metrics some code records.
    pub fn recorded_names(&self) -> BTreeSet<&str> {
        self.declared
            .iter()
            .filter(|declared| self.recorded.contains(&declared.item))
            .map(|declared| declared.name.as_str())
            .collect()
    }

    /// The declarations nothing records.
    pub fn unrecorded(&self) -> Vec<&Declared> {
        self.declared
            .iter()
            .filter(|declared| !self.recorded.contains(&declared.item))
            .collect()
    }

    /// The metric `name` reads, once a histogram's series name is folded to the histogram's.
    pub fn metric_of<'n>(&self, name: &'n str) -> &'n str {
        for suffix in ["_bucket", "_sum", "_count"] {
            if let Some(base) = name.strip_suffix(suffix)
                && self
                    .declared
                    .iter()
                    .any(|declared| declared.histogram && declared.name == base)
            {
                return base;
            }
        }
        name
    }
}

struct Resolver<'a> {
    aliases: &'a BTreeMap<(Vec<String>, String), Vec<String>>,
    globs: &'a BTreeMap<Vec<String>, Vec<Vec<String>>>,
    items: &'a BTreeSet<Vec<String>>,
}

impl Resolver<'_> {
    /// The declared items `segments`, written in `module`, may name.
    fn resolve(&self, module: &[String], segments: &[String]) -> Vec<Vec<String>> {
        let Some(first) = segments.first() else {
            return Vec::new();
        };
        let mut starts = Vec::new();
        if let Some(target) = self.aliases.get(&(module.to_vec(), first.clone())) {
            starts.push(target.iter().chain(&segments[1..]).cloned().collect());
        } else {
            starts.push(absolute(module, segments));
            if segments.len() == 1 {
                for glob in self.globs.get(module).into_iter().flatten() {
                    starts.push(glob.iter().chain(segments).cloned().collect());
                }
            }
        }
        let mut found = Vec::new();
        for start in starts {
            self.follow(start, 0, &mut found);
        }
        found
    }

    /// Follows `path` through the re-exports of the modules it passes until it names a declared
    /// item, or nothing.
    fn follow(&self, path: Vec<String>, depth: usize, found: &mut Vec<Vec<String>>) {
        if self.items.contains(&path) {
            found.push(path);
            return;
        }
        if depth > 8 {
            return;
        }
        for at in 1..path.len() {
            let module = path[..at].to_vec();
            let name = path[at].clone();
            if let Some(target) = self.aliases.get(&(module.clone(), name)) {
                let next = target.iter().chain(&path[at + 1..]).cloned().collect();
                self.follow(next, depth + 1, found);
                return;
            }
            for glob in self.globs.get(&module).into_iter().flatten() {
                let next = glob.iter().chain(&path[at..]).cloned().collect();
                self.follow(next, depth + 1, found);
            }
        }
    }
}

/// Every `permguard_…` name in `text`.
pub fn names_read(text: &str) -> BTreeSet<String> {
    let pattern = regex::Regex::new(r"\bpermguard_[a-z0-9_]+").expect("a valid pattern");
    pattern
        .find_iter(text)
        .map(|found| found.as_str().to_owned())
        .collect()
}

/// The files [`READERS`] names under `root`, with their text.
pub fn readers(root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut files = Vec::new();
    for reader in READERS {
        let path = root.join(reader);
        let mut found = Vec::new();
        if path.is_dir() {
            let entries = std::fs::read_dir(&path).map_err(|error| format!("{reader}: {error}"))?;
            for entry in entries.flatten() {
                let file = entry.path();
                if file
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    found.push(file);
                }
            }
            found.sort();
        } else {
            found.push(path);
        }
        for file in found {
            let text =
                std::fs::read_to_string(&file).map_err(|error| format!("{reader}: {error}"))?;
            let relative = file
                .strip_prefix(root)
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            files.push((relative, text));
        }
    }
    Ok(files)
}

/// What is wrong: a file not parsed, a declaration nothing records, a name read that nothing
/// records.
pub fn check(inventory: &Inventory, readers: &[(String, String)]) -> Vec<String> {
    let mut problems = inventory.unparsed.clone();
    for declared in inventory.unrecorded() {
        problems.push(format!(
            "{}:{}: `{}` is declared as `{}` and nothing records it",
            declared.source,
            declared.line,
            declared.name,
            declared.item.join("::")
        ));
    }
    let recorded = inventory.recorded_names();
    for (file, text) in readers {
        for name in names_read(text) {
            if !recorded.contains(inventory.metric_of(&name)) {
                problems.push(format!(
                    "{file}: reads `{name}`, which the server never records"
                ));
            }
        }
    }
    problems
}
