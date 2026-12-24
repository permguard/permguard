// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The old vocabulary, checked (`req1-iam-community.md` The old vocabulary, checked; D25): no
//! tracked file of this repository names a name the CHANGELOG lists as replaced, outside it, but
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
        "lines that name a replaced name; write what it is now, or, for a word that keeps \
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

/// The list catches the credential's old verb, the published Identity Sources' old name and the
/// Operations API's, wherever a line says them, a supply-chain file's included: an allowance holds
/// by what the line says, so a credential called an attestation there is a hit, and the build
/// attestation beside it is not; an identifier, `host_api`, is no name.
#[test]
fn the_old_names_are_caught_by_what_the_line_says() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut rules = rules(&root).expect("vocabulary.json reads");
    let named = |rules: &mut permguard_conformance::vocabulary::Rules, path: &str, line: &str| {
        rules
            .judge(path, line)
            .into_iter()
            .map(|hit| hit.name)
            .collect::<Vec<_>>()
    };
    for (path, line, name) in [
        (
            "crates/permguard-cli/src/proof.rs",
            "its proof is checked under the published authorities",
            "authorities",
        ),
        (
            "crates/permguard-cli/src/args.rs",
            "under the authorities the Authority Plane publishes",
            "authorities",
        ),
        (
            "crates/permguard-host/src/credential.rs",
            "pub fn attested_identifier(config: &Config)",
            "attested credential",
        ),
        (
            "crates/permguard-runtime/src/registering.rs",
            "event.name = \"host.registration_unattested\",",
            "attested credential",
        ),
        (
            "crates/permguard-host/src/x509.rs",
            "pub fn attest_server(&self, uri: &str)",
            "attested credential",
        ),
        (
            "scripts/chart-supply-chain.sh",
            "# the Platform Plane it reads and the anchor its attestation chains to",
            "attestation",
        ),
        (
            "charts/permguard/values.yaml",
            "# a Host proves itself by its attestation",
            "attestation",
        ),
        // Words a supply-chain sentence uses too (signed, verifies, subject) admit no credential.
        (
            "charts/permguard/values.yaml",
            "# a Host whose attestation is signed by the platform CA",
            "attestation",
        ),
        (
            "README.md",
            "Every Host proves itself by its attestation, which the Authority Plane verifies.",
            "attestation",
        ),
        (
            "charts/permguard/templates/_helpers.tpl",
            "the Host attestation names its subject",
            "attestation",
        ),
        (
            "crates/permguard-host/src/api/mod.rs",
            "/// The Host API facade: one instance per process, shared by both transports.",
            "Host API",
        ),
    ] {
        assert_eq!(named(&mut rules, path, line), [name], "{path}: {line}");
    }
    for (path, line) in [
        (
            "scripts/chart-supply-chain.sh",
            ": \"${GH_TOKEN:?a GitHub token, GH_TOKEN, to read the build attestations with}\"",
        ),
        (
            "charts/permguard/values.yaml",
            "# container that runs `gh attestation verify` on the exact digest the Pod runs",
        ),
        (
            "crates/permguard-host/src/membership/appraisal.rs",
            "/// A verifier of attestation evidence, registered in the composition",
        ),
        (
            "crates/permguard-server/src/host_api/service.rs",
            "event.name = \"host_api.listening\",",
        ),
    ] {
        assert!(named(&mut rules, path, line).is_empty(), "{path}: {line}");
    }
}
