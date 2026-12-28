// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! No store call on an async worker (`req5-startup-and-lab-robustness.md`, Invariants, P8): the
//! handlers of the Operations API, the Authority, Audit and Inventory Planes reach their facade
//! only through their surface's store pool. A handler that calls the facade straight from its
//! async body is found here, unless the call is one of the few that touch no store, each named
//! below with its reason.

#![allow(clippy::expect_used)]

use std::path::Path;

use regex::Regex;

/// A surface's handler sources and the field its handlers hold the facade in.
struct Surface {
    sources: &'static [&'static str],
    field: &'static str,
}

const SURFACES: &[Surface] = &[
    Surface {
        sources: &[
            "crates/permguard-server/src/host_api/http.rs",
            "crates/permguard-server/src/host_api/grpc.rs",
            "crates/permguard-server/src/host_api/grpc/evidence.rs",
            "crates/permguard-server/src/host_api/grpc/members.rs",
        ],
        field: "api",
    },
    Surface {
        sources: &[
            "crates/permguard-authority-plane-server/src/http.rs",
            "crates/permguard-authority-plane-server/src/grpc.rs",
        ],
        field: "authority",
    },
    Surface {
        sources: &[
            "crates/permguard-audit-plane-server/src/http.rs",
            "crates/permguard-audit-plane-server/src/grpc.rs",
        ],
        field: "plane",
    },
    Surface {
        sources: &[
            "crates/permguard-inventory-plane-server/src/http.rs",
            "crates/permguard-inventory-plane-server/src/grpc.rs",
        ],
        field: "inventory",
    },
];

/// The facade calls a handler may make on its worker, and why each touches no store.
const ON_THE_WORKER: &[(&str, &str)] = &[
    ("session_over_rest", "a constant refusal"),
    ("enroll_over_rest", "a constant refusal"),
    ("task_session_over_rest", "a constant refusal"),
    (
        "refuse_query",
        "a refusal shaped by the in-memory authorization",
    ),
    ("metadata", "the issuer's configuration, held in memory"),
    ("dpop_nonce", "the nonce the plane holds in memory"),
];

/// Each direct facade call in `source`, before its tests: `(line, method)`.
fn direct_calls(source: &str, field: &str) -> Vec<(usize, String)> {
    let served = source.split("#[cfg(test)]").next().unwrap_or_default();
    let call = Regex::new(&format!(
        r"\b(?:served|self)\s*\.\s*{field}\s*\.\s*(\w+)\s*\("
    ))
    .expect("the pattern compiles");
    call.captures_iter(served)
        .filter_map(|found| {
            let whole = found.get(0)?;
            let method = found.get(1)?.as_str();
            let line = served[..whole.start()].matches('\n').count() + 1;
            (!ON_THE_WORKER.iter().any(|(allowed, _)| *allowed == method))
                .then(|| (line, method.to_owned()))
        })
        .collect()
}

#[test]
fn no_handler_calls_its_store_on_an_async_worker() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    for surface in SURFACES {
        for source in surface.sources {
            let text = std::fs::read_to_string(root.join(source)).expect("the handlers read");
            for (line, method) in direct_calls(&text, surface.field) {
                found.push(format!("{source}:{line}: `{method}`"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "handlers that call their facade on an async worker; run the call in the surface's \
         store pool (`Blocking::call`, `Blocking::call_to_end`), or, for a call that touches no \
         store, name it with its reason in this test:\n{}",
        found.join("\n")
    );
}

/// The check finds a direct call however it is laid out, and passes one made in the pool.
#[test]
fn a_direct_facade_call_is_found_and_a_pooled_one_is_not() {
    let direct = "async fn audit(served: Served) {\n    answer(&served, served\n        .api\n        .audit_records(&actor))\n}\n";
    assert_eq!(
        direct_calls(direct, "api"),
        vec![(2, "audit_records".to_owned())]
    );
    let pooled = "async fn audit(served: Served) {\n    blocking(&served, move |api| api.audit_records(&actor)).await\n}\n";
    assert!(direct_calls(pooled, "api").is_empty());
    let allowed = "async fn session(served: Served) {\n    served.api.session_over_rest()\n}\n";
    assert!(direct_calls(allowed, "api").is_empty());
    let in_tests =
        "fn main() {}\n#[cfg(test)]\nmod tests { fn t() { served.api.identity(&a); } }\n";
    assert!(direct_calls(in_tests, "api").is_empty());
}
