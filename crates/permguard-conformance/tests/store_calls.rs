// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! No store call on an async worker (`req5-startup-and-lab-robustness.md`, Invariants, P8): the
//! handlers of the Operations API, the Authority, Audit and Inventory Planes reach their facade
//! only through their surface's store pool. A handler that calls the facade straight from its
//! async body is found here, and so is a helper handed the facade that calls it outside the pool,
//! unless the call is one of the few that touch no store, each named below with its reason.

#![allow(clippy::expect_used)]

use std::path::Path;

use regex::Regex;

/// A surface's handler sources, the field its handlers hold the facade in, and the facade's type.
struct Surface {
    sources: &'static [&'static str],
    field: &'static str,
    facade: &'static str,
}

const SURFACES: &[Surface] = &[
    Surface {
        sources: &[
            "crates/permguard-server/src/host_api/http.rs",
            "crates/permguard-server/src/host_api/grpc.rs",
            "crates/permguard-server/src/host_api/grpc/evidence.rs",
            "crates/permguard-server/src/host_api/grpc/members.rs",
            "crates/permguard-stream-server/src/http.rs",
            "crates/permguard-stream-server/src/grpc.rs",
        ],
        field: "api",
        facade: "HostApi",
    },
    Surface {
        sources: &[
            "crates/permguard-server/src/host_api/http.rs",
            "crates/permguard-server/src/host_api/grpc.rs",
            "crates/permguard-server/src/host_api/grpc/evidence.rs",
            "crates/permguard-server/src/host_api/grpc/members.rs",
        ],
        field: "memberships",
        facade: "MembershipsApi",
    },
    Surface {
        sources: &[
            "crates/permguard-authority-plane-server/src/http.rs",
            "crates/permguard-authority-plane-server/src/grpc.rs",
        ],
        field: "authority",
        facade: "Authority",
    },
    Surface {
        sources: &[
            "crates/permguard-audit-plane-server/src/http.rs",
            "crates/permguard-audit-plane-server/src/grpc.rs",
        ],
        field: "plane",
        facade: "AuditPlane",
    },
    Surface {
        sources: &[
            "crates/permguard-inventory-plane-server/src/http.rs",
            "crates/permguard-inventory-plane-server/src/grpc.rs",
        ],
        field: "inventory",
        facade: "Inventory",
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

/// The calls each helper of `source` makes on a parameter of the type `facade`, before its tests:
/// `(line, method)`. A helper hands the facade to the pool under a name of its own (`Arc::clone`),
/// so a call on the parameter itself runs on the caller's worker.
fn helper_calls(source: &str, facade: &str) -> Vec<(usize, String)> {
    let served = source.split("#[cfg(test)]").next().unwrap_or_default();
    let signature = Regex::new(r"\bfn\s+\w+").expect("the pattern compiles");
    let parameter = Regex::new(&format!(r"(\w+)\s*:\s*&\s*(?:Arc\s*<\s*)?{facade}\b"))
        .expect("the pattern compiles");
    let mut found = Vec::new();
    for function in signature.find_iter(served) {
        // The signature runs to the first brace outside its parentheses; the body to the brace
        // that closes it.
        let rest = &served[function.end()..];
        let mut depth = 0i32;
        let Some(open) = rest.char_indices().find_map(|(at, character)| {
            match character {
                '(' => depth += 1,
                ')' => depth -= 1,
                '{' if depth == 0 => return Some(at),
                ';' if depth == 0 => return Some(usize::MAX),
                _ => {}
            }
            None
        }) else {
            continue;
        };
        if open == usize::MAX {
            continue;
        }
        let mut nesting = 0i32;
        let close = rest[open..]
            .char_indices()
            .find_map(|(at, character)| {
                match character {
                    '{' => nesting += 1,
                    '}' => {
                        nesting -= 1;
                        if nesting == 0 {
                            return Some(open + at);
                        }
                    }
                    _ => {}
                }
                None
            })
            .unwrap_or(rest.len());
        let body_start = function.end() + open;
        let body = &served[body_start..function.end() + close];
        for named in parameter.captures_iter(&rest[..open]) {
            let Some(name) = named.get(1) else { continue };
            let call = Regex::new(&format!(r"\b{}\s*\.\s*(\w+)\s*\(", name.as_str()))
                .expect("the pattern compiles");
            for called in call.captures_iter(body) {
                let (Some(whole), Some(method)) = (called.get(0), called.get(1)) else {
                    continue;
                };
                if ON_THE_WORKER
                    .iter()
                    .any(|(allowed, _)| *allowed == method.as_str())
                {
                    continue;
                }
                let line = served[..body_start + whole.start()].matches('\n').count() + 1;
                found.push((line, method.as_str().to_owned()));
            }
        }
    }
    found
}

#[test]
fn no_handler_calls_its_store_on_an_async_worker() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut found = Vec::new();
    for surface in SURFACES {
        for source in surface.sources {
            let text = std::fs::read_to_string(root.join(source)).expect("the handlers read");
            for (line, method) in direct_calls(&text, surface.field)
                .into_iter()
                .chain(helper_calls(&text, surface.facade))
            {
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

/// A helper handed the facade is found when it calls it outside the pool, after the pool's answer
/// as before it, and passes when it hands the pool a clone of its own.
#[test]
fn a_helper_that_calls_its_facade_outside_the_pool_is_found() {
    let after = "pub(crate) async fn issue(\n    authority: &Arc<Authority>,\n    pool: &Blocking,\n) -> Result<A, R> {\n    let issuing = Arc::clone(authority);\n    let answered = pool.run(&[], move || issuing.issue_token(&request)).await;\n    authority.record_issued(&answered).await;\n    answered\n}\n";
    assert_eq!(
        helper_calls(after, "Authority"),
        vec![(7, "record_issued".to_owned())]
    );
    let pooled = "async fn record(\n    authority: &Arc<Authority>,\n    pool: &Blocking,\n) {\n    let recording = Arc::clone(authority);\n    pool.run_to_end(&[], move || async move { recording.record_refused().await }).await;\n}\n";
    assert!(helper_calls(pooled, "Authority").is_empty());
    let allowed = "fn with_nonce(authority: &Authority, response: Response) -> Response {\n    authority.dpop_nonce()\n}\n";
    assert!(helper_calls(allowed, "Authority").is_empty());
}
