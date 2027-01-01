// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every place that opens the audit trails is recorded with the actions it gives them
//! (`permguard_conformance::audit_openings`).

#![allow(clippy::expect_used)]

use std::path::Path;

use permguard_conformance::audit_openings::{openings, recorded, scan};

#[test]
fn every_opening_of_the_audit_trails_is_recorded_with_its_registry() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (found, recorded) = (
        openings(&root).expect("the sources read"),
        recorded(&root).expect("audit_openings.json reads"),
    );
    let lines = |openings: &[_]| {
        openings
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<String>>()
            .join("\n")
    };
    assert_eq!(
        found,
        recorded,
        "an opening of the audit trails is not as audit_openings.json records it: an engine opened \
         without an action of the Host's journal stops every mutation of the Host\nfound:\n{}\n\
         recorded:\n{}",
        lines(&found),
        lines(&recorded)
    );
}

#[test]
fn an_opening_is_found_with_its_registry_and_a_tests_own_is_not() {
    let seeded = r#"
        fn start(volume: &Volume) {
            let engine = permguard_host::audit::Engine::open(volume, mine(), stamp, time, None);
            let over = Engine::over(trails, Vec::new(), registry, stamp, time, None);
        }

        impl Command {
            fn run(&self) {
                Mutations::open_offline_as(&held, permguard_host::membership::registry(), "1", None);
                shared.offline_engine(audit::REGISTRY, "1").map_err(Failure::unavailable);
            }
        }

        fn another(engine: &Engine) {
            base64::Engine::encode(engine, "x");
            stream::open(volume, registry);
        }

        #[cfg(test)]
        mod tests {
            fn opened() { Engine::open(&volume, TEST_REGISTRY, stamp(), time, None); }
        }
    "#;
    let found = scan("crates/seeded/src/lib.rs", seeded).expect("it reads");
    assert_eq!(
        found
            .iter()
            .map(|opening| (
                opening.within.as_str(),
                opening.call.as_str(),
                opening.registry.as_str()
            ))
            .collect::<Vec<_>>(),
        [
            ("start", "Engine::open", "mine()"),
            ("start", "Engine::over", "registry"),
            (
                "run",
                "Mutations::open_offline_as",
                "permguard_host::membership::registry()"
            ),
            ("run", "offline_engine", "audit::REGISTRY"),
        ]
    );
}
