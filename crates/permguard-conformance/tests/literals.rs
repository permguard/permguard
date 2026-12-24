// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! No Rust string literal of the workspace holds a run of eight spaces or more between two words,
//! the trace a lost line continuation leaves ([`permguard_conformance::literals`]).

use std::path::Path;

use permguard_conformance::literals::{check, runs};

#[test]
fn no_string_literal_holds_a_run_of_spaces_between_words() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let problems = check(&root);
    assert!(
        problems.is_empty(),
        "string literals with a run of eight spaces between words, a line continuation lost:\n{}",
        problems.join("\n")
    );
}

/// A literal is judged as the compiler reads it: a lost continuation is a run, a kept one is not;
/// a row of columns or a label aligned with its value is no prose, a run at a line's start or end
/// is indentation, a doc comment is prose, and a byte string no text. The runs are spliced in, so
/// this file holds none.
#[test]
fn a_literal_is_judged_as_the_compiler_reads_it() {
    let gap = " ".repeat(14);
    let source = format!(
        r#"
        /// A doc comment, its table: a b{gap}c
        fn f() {{
            let lost = format!("one compact JWS, of{gap}base64url");
            let kept = "one compact JWS, \
                        of base64url";
            let column = "host_id{gap}{{}}\nsubject{gap}{{}}";
            let row = "billing-dp-01  acme-ca  active  3{gap}longest match";
            let indented = "{gap}leading and trailing{gap}";
            let lines = "first line\n{gap}second, indented";
            let bytes = b"one two{gap}three";
            #[doc = "one two{gap}three"]
            struct S;
        }}
    "#
    );
    let found = runs(&source).expect("it lexes");
    assert_eq!(
        found,
        vec![(4, format!("one compact JWS, of{gap}base64url"))]
    );
}
