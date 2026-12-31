// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One place builds, parses and splits a Permguard ID (`req1-iam-community.md` The crate
//! `permguard-id`; D-022): outside `crates/permguard-id` and test code, no `format!` writes
//! `permguard://`, no `starts_with` tests it and no identifier is split on `/`
//! ([`permguard_conformance::identifiers`]). `task check:identifiers` runs this test.

#![allow(clippy::expect_used)]

use std::path::Path;

use permguard_conformance::identifiers::{allowlist, check, scan};

#[test]
fn no_crate_but_permguard_id_writes_tests_or_splits_an_identifier() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let allowlist = allowlist(&root).expect("identifiers.json reads");
    let report = check(&root, &allowlist);
    // The workspace is read whole: a listing that came back nearly empty would pass by itself.
    assert!(report.files > 500, "only {} files read", report.files);
    assert!(
        report.hits.is_empty(),
        "an identifier written, tested or split by hand; build it with `PermguardId`'s \
         constructors and read it with its accessors:\n{}",
        report
            .hits
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        report.unused.is_empty(),
        "entries of identifiers.json that allow nothing any more; remove them:\n{}",
        report.unused.join("\n")
    );
}

/// What is refused, and what is not: a path, a selector or a SPIFFE ID split on `/`, an
/// identifier written in a test, and a scheme other than Permguard's are no hit.
#[test]
fn the_check_refuses_the_three_forms_and_nothing_else() {
    let source = r#"
        use permguard_core::identifier::{PermguardId, SCHEME};

        fn production(identifier: &str, path: &str, selector: &str, permguard_id: &PermguardId) {
            let made = format!("permguard://{org}/global/{region}/platform/control-plane/{name}");
            let schemed = format!("{SCHEME}{rest}");
            let joined = format!("{}{}/", permguard_core::identifier::SCHEME, org);
            let tested = identifier.starts_with("permguard://");
            let cut = identifier.strip_prefix(identifier::SCHEME);
            let parts = identifier.split('/');
            let last = permguard_id.as_str().rsplit_once("/");
            let inside = assert!(text.starts_with(SCHEME));
            let file = path.split('/');
            let resource = selector.split_once('/');
            let spiffe = format!("spiffe://{trust_domain}/{name}");
            let other = uri.starts_with(permguard_host_core::spiffe::SCHEME);
            let message = format!("`{text}` is not `permguard://<org>/<partition>/<region>/`");
            let whole = format!("permguard://cluster.local/global/local-region/platform/platform-plane");
            let url = url.starts_with("https://");
        }

        #[cfg(test)]
        mod tests {
            fn fixture() -> String {
                format!("permguard://cluster.local/global/local-region/platform/data-plane/{name}")
            }
        }

        #[test]
        fn a_test() {
            let _ = "permguard://x".starts_with("permguard://");
        }

        #[cfg(any(test, feature = "test-support"))]
        fn support(identifier: &str) -> Vec<&str> {
            identifier.split('/').collect()
        }

        // A feature whose name merely holds the word ships.
        #[cfg(feature = "attest")]
        fn attested(identifier: &str) -> Vec<&str> {
            identifier.split('/').collect()
        }
    "#;
    let hits: Vec<(usize, String)> = scan("x.rs", source)
        .into_iter()
        .map(|hit| {
            (
                hit.line,
                hit.what
                    .split_whitespace()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        })
        .collect();
    assert_eq!(
        hits,
        vec![
            (5, "`format!` writes a".to_owned()),
            (6, "`format!` writes a".to_owned()),
            (7, "`format!` writes a".to_owned()),
            (8, "`.starts_with` on the".to_owned()),
            (9, "`.strip_prefix` on the".to_owned()),
            (10, "`.split` on `/`".to_owned()),
            (11, "`.rsplit_once` on `/`".to_owned()),
            (12, "`.starts_with` on the".to_owned()),
            (42, "`.split` on `/`".to_owned()),
        ]
    );
}

/// WP-11 (fresh eyes 5): a constant that holds the scheme is the scheme. A `format!` that expands
/// one, inline or as an argument, writes an identifier by hand; a split on `/` of a value typed as
/// a Permguard ID, a prefix or a key is a split of an identifier whatever its name. A constant
/// holding a whole identifier is no hit by itself, and neither is a split of another type.
#[test]
fn a_constant_holding_the_scheme_and_a_typed_identifier_are_seen() {
    let source = r#"
        const PARTITION: &str = "permguard://cluster.local/global/local-region/platform";
        static BASE: &str = "permguard://cluster.local/global/";
        const OTHER: &str = "https://example.com";

        fn production(key: &Subject, sub: PermguardId, path: &str, name: &Name) {
            let inline = format!("{PARTITION}/control-plane/default");
            let argument = format!("{}/data-plane/{}", BASE, name);
            let fine = format!("{OTHER}/path");
            let parts = key.to_string().split('/').count();
            let typed: PermguardIdPrefix = prefix();
            let cut = typed.as_str().rsplit_once('/');
            let subject = sub.as_str().split('/');
            let file = path.split('/');
            let named = name.as_str().split('/');
        }
    "#;
    let hits: Vec<(usize, &'static str)> = scan("x.rs", source)
        .into_iter()
        .map(|hit| (hit.line, hit.form))
        .collect();
    assert_eq!(
        hits,
        vec![
            (7, "write"),
            (8, "write"),
            (10, "split"),
            (12, "split"),
            (13, "split"),
        ]
    );
}

/// A file the parser cannot read is a hit, never a file skipped.
#[test]
fn a_file_that_does_not_parse_is_reported() {
    let hits = scan("broken.rs", "fn broken( {");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0].what.starts_with("the file does not parse"),
        "{}",
        hits[0]
    );
}
