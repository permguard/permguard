// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! BUG-0381: the warnings a Dogwood partition draws are asked at load of every artifact it
//! carries, as `validate` and push acceptance ask them, and refused where warnings are errors.

#![allow(clippy::expect_used)]

use permguard_languages::artifact::{ArtifactBlob, Artifacts, artifact_type};

const ACTION_SCHEMA: &str = include_str!("fixtures/dogwood/read-login-not-logout.cedarschema");
const EVENT_SCHEMA: &str = include_str!("fixtures/dogwood/pinned.dwschema");

/// `Read` applies to no `Gateway` principal: a policy that can never apply.
const NEVER: &str = "@id(\"never_applies\")\npermit (principal, action == Drupe::Action::\"Read\", \
                     resource) when { principal is Drupe::Gateway };\n";

fn carried() -> Artifacts {
    let mut artifacts = Artifacts::default();
    for (name, data) in [
        (
            permguard_languages::dogwood_artifacts::ACTION_SCHEMA,
            ACTION_SCHEMA,
        ),
        (
            permguard_languages::dogwood_artifacts::EVENT_SCHEMA,
            EVENT_SCHEMA,
        ),
    ] {
        let held = artifact_type(name).expect("registered");
        artifacts.insert(
            held,
            ArtifactBlob {
                name: held.canonical_filename().unwrap_or(name).to_owned(),
                media_type: held.media_type().to_owned(),
                data: data.as_bytes().to_vec(),
            },
        );
    }

    artifacts
}

#[test]
fn a_dogwood_partitions_warnings_are_said_at_load_and_refused_under_regulated() {
    let policies = [("01a0-never", NEVER.as_bytes())];

    let said =
        permguard_languages::registry::check_warnings("dogwood", false, &policies, &carried())
            .expect("below regulated a warning is said, not refused");
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0].code, "cedar.impossible_policy");
    assert_eq!(said[0].policy.as_deref(), Some("01a0-never"));

    let refused =
        permguard_languages::registry::check_warnings("dogwood", true, &policies, &carried())
            .expect_err("regulated refuses it");
    assert!(
        refused.contains("[cedar.impossible_policy] policy 01a0-never"),
        "{refused}"
    );
}
