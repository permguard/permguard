// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The old vocabulary, checked (`req1-iam-community.md` The old vocabulary, checked; D25): no
//! tracked file of this repository names what iteration 2 replaced, outside the CHANGELOG, but
//! where `vocabulary.json` allows a word that keeps another meaning, and no allowed entry has lost
//! its line. `task check:vocabulary` runs this test.

#![allow(clippy::expect_used)]

use std::path::Path;

use permguard_conformance::vocabulary::{check, rules};

#[test]
fn the_old_vocabulary_is_named_nowhere_but_the_changelog() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut rules = rules(&root).expect("vocabulary.json reads");
    let report = check(&root, &mut rules).expect("the repository is read");
    // The repository is read whole: a listing that came back nearly empty would pass by itself.
    assert!(report.files > 1000, "only {} files read", report.files);
    assert!(
        report.hits.is_empty(),
        "lines that name what iteration 2 replaced; write what it is now, or, for a word that keeps \
         another meaning, allow it in vocabulary.json with its reason:\n{}",
        report
            .hits
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        report.unused.is_empty(),
        "entries of vocabulary.json that allow nothing any more; remove them:\n{}",
        report.unused.join("\n")
    );
}
