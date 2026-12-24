// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! No Rust string literal of the workspace keeps the trace of a broken line continuation: a line
//! joined to the one before, its indentation kept as a run of eight spaces or more between two
//! words, or a lost `\`, a line break kept with the next line's indentation
//! ([`permguard_conformance::literals`]).

use std::path::Path;

use permguard_conformance::literals::{check, runs};

#[test]
fn no_string_literal_keeps_a_broken_line_continuation() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let problems = check(&root);
    assert!(
        problems.is_empty(),
        "string literals that keep a broken line continuation, a line joined with its indentation \
         or a `\\` lost:\n{}",
        problems.join("\n")
    );
}

/// A literal is judged as the compiler reads it: a line joined with its indentation is a run, and
/// a lost `\` keeps its break and the next line's indentation, while a kept continuation is
/// neither; a row of columns or a label aligned with its value is no prose, a run at a line's
/// start or end is indentation, a break written `\n` or a text whose lines are not all indented
/// is laid out on purpose, and so is a statement for the database; a doc comment is prose, and a
/// byte string no text. The runs are spliced in, so this file holds none.
#[test]
fn a_literal_is_judged_as_the_compiler_reads_it() {
    let gap = " ".repeat(14);
    let source = format!(
        r#"
        /// A doc comment, its table: a b{gap}c
        fn f() {{
            let joined = format!("one compact JWS, of{gap}base64url");
            let lost = "one compact JWS, of
{gap}base64url";
            let kept = "one compact JWS, \
                        of base64url";
            let column = "host_id{gap}{{}}\nsubject{gap}{{}}";
            let row = "billing-dp-01  acme-ca  active  3{gap}longest match";
            let indented = "{gap}leading and trailing{gap}";
            let lines = "first line\n{gap}second, indented";
            let statement = "SELECT name FROM permguard_plans
{gap}WHERE principal = $1";
            let document = "\
spec:
{gap}deep: true
tail: false";
            let bytes = b"one two{gap}three";
            #[doc = "one two{gap}three"]
            struct S;
        }}
    "#
    );
    let found = runs(&source).expect("it lexes");
    assert_eq!(
        found,
        vec![
            (4, format!("one compact JWS, of{gap}base64url")),
            (5, format!("one compact JWS, of\n{gap}base64url")),
        ]
    );
}
