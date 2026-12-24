// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every metric the chart's alerts, the lab's rules and its dashboards read is one the server
//! records, and the server declares no metric it never records (WP-20): the inventory of
//! `permguard_conformance::metrics` over the workspace, and seeded sources it must judge.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};

use permguard_conformance::metrics::{Inventory, check, module_of, readers, scan};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn module(path: &str) -> Vec<String> {
    path.split("::").map(str::to_owned).collect()
}

#[test]
fn test_every_metric_read_is_recorded_and_every_declared_metric_is_recorded() {
    let root = root();
    let inventory = Inventory::read(&root);
    let readers = readers(&root).expect("the rules and dashboards read");
    assert!(
        readers.len() >= 3,
        "the chart's rule, the lab's rules and its dashboards: {readers:?}"
    );
    assert!(
        inventory.declared.len() > 100,
        "the declarations found: {}",
        inventory.declared.len()
    );
    let problems = check(&inventory, &readers);
    assert!(
        problems.is_empty(),
        "a rule or a dashboard reads a metric the server never records, or a metric is \
         declared that nothing records; record it, or read what the server records:\n{}",
        problems.join("\n")
    );
}

/// The shipping watch the chart alerts on is recorded, through its crate's module.
#[test]
fn test_the_shipping_stall_gauge_is_recorded() {
    let inventory = Inventory::read(&root());
    assert!(
        inventory
            .recorded_names()
            .contains("permguard_stream_shipping_stalled_seconds")
    );
}

/// A declaration only a list of metrics names is not recorded, and a rule reading it is caught;
/// one recorded through an import, a re-export, a glob, a module re-exported whole or a macro's
/// arguments is.
#[test]
fn test_seeded_declarations_are_judged_by_what_records_them() {
    let measure = scan(
        "crates/demo/src/decisions/measure.rs",
        module("permguard_demo::decisions::measure"),
        r#"
            use permguard_core::metrics::Metric;
            pub const WRITTEN: Metric = Metric::counter("permguard_demo_written_total", "Written.");
            pub const UNSHIPPED: Metric = Metric::gauge("permguard_demo_unshipped_records", "Behind.");
            pub const LATENCY: Metric = Metric::histogram("permguard_demo_seconds", "Slow.", &[1.0]);
            pub const ALL: &[Metric] = &[WRITTEN, UNSHIPPED, LATENCY];
            static POOL: Pool = Pool { refused: Metric::counter("permguard_demo_refused_total", "Refused.") };
            pub const EXPORTED: Metric = Metric::gauge("permguard_demo_exported", "Exported.");
            pub const GLOBBED: Metric = Metric::gauge("permguard_demo_globbed", "Globbed.");
            pub const READS: Metric = Metric::counter("permguard_demo_reads_total", "Reads.");
            #[cfg(test)]
            fn only_in_a_test(metrics: &Metrics) { metrics.set(&UNSHIPPED, &[], 1.0); }
        "#,
    );
    let host = scan(
        "crates/demo/src/decisions/host.rs",
        module("permguard_demo::decisions::host"),
        r#"
            use super::measure;
            use super::measure::LATENCY as SLOW;
            fn record(metrics: &Metrics) {
                metrics.count(&measure::WRITTEN, &[]);
                tracing::info!(value = metrics.observe(&SLOW, &[], 1.0));
                take(&super::measure::POOL);
            }
        "#,
    );
    let root = scan(
        "crates/demo/src/lib.rs",
        module("permguard_demo"),
        "pub use decisions::measure::EXPORTED;\npub mod decisions;\n",
    );
    let other = scan(
        "crates/other/src/lib.rs",
        module("permguard_other"),
        r#"
            use permguard_demo::decisions::measure::*;
            fn publish(metrics: &Metrics) {
                metrics.set(&permguard_demo::EXPORTED, &[], 1.0);
                metrics.set(&GLOBBED, &[], 1.0);
            }
        "#,
    );
    let server = scan(
        "crates/server/src/lib.rs",
        module("permguard_server"),
        "mod decisions {\n    pub use permguard_demo::decisions::*;\n    pub mod http;\n}\n",
    );
    let http = scan(
        "crates/server/src/decisions/http.rs",
        module("permguard_server::decisions::http"),
        "use super::measure;\nfn read(metrics: &Metrics) { metrics.count(&measure::READS, &[]); }\n",
    );
    let inventory = Inventory::of(vec![measure, host, root, other, server, http]);
    let unrecorded: Vec<&str> = inventory
        .unrecorded()
        .iter()
        .map(|declared| declared.name.as_str())
        .collect();
    assert_eq!(unrecorded, ["permguard_demo_unshipped_records"]);

    let readers = vec![(
        "rules.yml".to_owned(),
        "expr: sum(permguard_demo_unshipped_records) > 0\n\
         expr: histogram_quantile(0.99, rate(permguard_demo_seconds_bucket[5m]))\n\
         expr: permguard_demo_written_total + permguard_demo_missing_total\n"
            .to_owned(),
    )];
    let problems = check(&inventory, &readers);
    assert_eq!(
        problems,
        [
            "crates/demo/src/decisions/measure.rs:4: `permguard_demo_unshipped_records` is \
             declared as `permguard_demo::decisions::measure::UNSHIPPED` and nothing records it",
            "rules.yml: reads `permguard_demo_missing_total`, which the server never records",
            "rules.yml: reads `permguard_demo_unshipped_records`, which the server never records",
        ]
    );
}

#[test]
fn test_a_file_names_its_module() {
    assert_eq!(
        module_of("permguard-data-plane", Path::new("decisions/measure.rs")),
        module("permguard_data_plane::decisions::measure")
    );
    assert_eq!(
        module_of("permguard-runtime", Path::new("lib.rs")),
        module("permguard_runtime")
    );
    assert_eq!(
        module_of("permguard-host", Path::new("session/mod.rs")),
        module("permguard_host::session")
    );
}

#[test]
fn test_a_file_that_does_not_parse_is_reported() {
    let inventory = Inventory::of(vec![scan(
        "crates/demo/src/lib.rs",
        module("permguard_demo"),
        "fn broken( {",
    )]);
    let problems = check(&inventory, &[]);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].starts_with("crates/demo/src/lib.rs:"),
        "{problems:?}"
    );
}
