// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The shared crates name no Plane (`req5-plane-isolation.md` ISO-003): no kind, ring, task,
//! section, table or metric of one, outside what `plane_names.json` keeps on purpose and what it
//! records until a package removes it ([`permguard_conformance::plane_names`]). `task check:planes`
//! runs this test.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use permguard_conformance::plane_names::{
    Exception, Hit, Kept, Lists, Part, Report, find, judge, lists, names, scan, stale_scopes,
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The workspace read once for the tests that judge it.
fn workspace() -> &'static Report {
    static WORKSPACE: OnceLock<Report> = OnceLock::new();
    WORKSPACE.get_or_init(|| find(&root()).expect("every crate has a scope, and its sources read"))
}

#[test]
fn no_shared_crate_names_a_plane() {
    let root = root();
    let lists = lists(&root).expect("plane_names.json reads");
    let report = workspace();
    // The workspace is read whole: a listing that came back nearly empty would pass by itself.
    assert!(report.files > 400, "only {} files read", report.files);
    assert_eq!(
        stale_scopes(&root).expect("the crates are listed"),
        [""; 0],
        "crates of SCOPES that are not there any more: strike them"
    );

    let mut left: BTreeMap<&str, (BTreeSet<&str>, usize)> = BTreeMap::new();
    for exception in &lists.exceptions {
        let (files, uses) = left.entry(&exception.until).or_default();
        files.insert(&exception.source);
        *uses += exception.names.values().sum::<usize>();
    }
    for (package, (files, uses)) in left {
        println!(
            "{package} removes {uses} uses of a Plane's name in {} files",
            files.len()
        );
    }

    let problems = judge(&report.hits, &lists);
    assert!(
        problems.is_empty(),
        "plane_names.json and the sources disagree:\n{}",
        problems.join("\n")
    );
}

/// The names one source holds, each with the item it is in.
fn found(text: &str) -> Vec<(String, String)> {
    let names = names(&root()).expect("the names of the Planes");
    let mut found: Vec<(String, String)> = scan("source.rs", text, &names)
        .into_iter()
        .map(|hit| (hit.item, hit.name))
        .collect();
    found.sort();
    found
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut expected: Vec<(String, String)> = expected
        .iter()
        .map(|(item, name)| ((*item).to_owned(), (*name).to_owned()))
        .collect();
    expected.sort();
    expected
}

#[test]
fn a_plane_is_found_however_its_kind_is_written() {
    let source = r#"
        enum Kind { ControlPlane, Host }
        enum Side { #[default] Control, Data { of: u8 }, Other }
        fn snake(data_plane: u8) {}
        fn text() { say("control-plane"); say("reading the Data Plane's keys"); say("control"); }
        fn path() { let _ = Side::Control; let _ = "plane/audit"; }
        #[serde(rename = "dataPlane")]
        struct Renamed;
        fn macros() { println!("{}", authority_plane_url); }
    "#;
    assert_eq!(
        found(source),
        pairs(&[
            ("Kind", "control plane"),
            ("Side", "::control"),
            ("Side", "::data"),
            ("snake", "data plane"),
            ("text", "control plane"),
            ("text", "data plane"),
            ("text", "\"control\""),
            ("path", "::control"),
            ("path", "plane/audit"),
            ("<file>", "data plane"),
            ("macros", "authority plane"),
        ])
    );
}

#[test]
fn a_ring_a_task_a_section_a_table_and_a_metric_are_found() {
    let source = r#"
        fn ring() { open("control.attest"); let _ = keys::DATA_ATTEST; }
        fn task() { run(TaskType::PolicyMirror); run("zone.secrets"); }
        fn section(notp: NotpSection) { read("PERMGUARD_EVALUATION_QUEUE"); read("tenants"); }
        fn table() { query("SELECT head FROM permguard_ledger_refs WHERE zone = $1"); }
        fn metric() { count("permguard_gc_sweeps_total"); }
        fn evidence() { permguard_decisions::open(); }
    "#;
    assert_eq!(
        found(source),
        pairs(&[
            ("ring", "control attest"),
            ("ring", "data attest"),
            ("task", "policy mirror"),
            ("task", "zone secrets"),
            ("section", "notp"),
            ("section", "notp"),
            ("section", "PERMGUARD_EVALUATION"),
            ("section", "evaluation queue"),
            ("section", "\"tenants\""),
            ("table", "permguard_ledger_refs"),
            ("metric", "permguard_gc"),
            ("evidence", "permguard_decisions"),
        ])
    );
}

#[test]
fn a_constant_that_holds_a_name_is_that_name_where_it_is_used() {
    let source = r#"
        const MODE: &str = "PERMGUARD_DECISIONS_LOG_MODE";
        const PLANES: &[&str] = &["control", "data"];
        const RETRIES: usize = 3;
        const TABLE: &[Row] = &[Row { plane: "control" }];
        fn uses() { read(MODE); each(PLANES); again(RETRIES); rows(TABLE); }
    "#;
    assert_eq!(
        found(source),
        pairs(&[
            ("MODE", "PERMGUARD_DECISIONS"),
            ("PLANES", "\"control\""),
            ("PLANES", "\"data\""),
            ("TABLE", "\"control\""),
            ("uses", "PERMGUARD_DECISIONS"),
            ("uses", "\"control\""),
            ("uses", "\"data\""),
        ])
    );
}

#[test]
fn what_only_resembles_a_plane_is_not_one() {
    let source = r#"
        //! The Control Plane, in the documentation of a file.
        /// And of an item: `dataPlane`.
        fn like(metadata_planes: u8, data: u8, control: u8) {
            // A comment on the Audit Plane.
            let _ = (syn::Data, http::Control, Tenant::Platform, "the data", "permguard_gcs");
            let _: &'static str = "control panel";
            let _ = <B as Body>::data(body);
        }
        #[cfg(test)]
        mod tests { fn control_plane() {} }
        #[cfg(all(test, unix))]
        use crate::data_plane;
        #[test]
        fn control_plane_answers() {}
        #[cfg(feature = "test-support")]
        pub fn data_plane() {}
        fn after() {}
    "#;
    assert_eq!(found(source), pairs(&[]));
    // Production all the same, a feature whose name merely holds the word too.
    assert_eq!(
        found(
            "#[cfg(not(test))] fn data_plane() {} #[cfg(unix)] fn b() { control_plane() }\n\
             #[cfg(feature = \"attest\")] fn c() { audit_plane() }"
        ),
        pairs(&[
            ("data_plane", "data plane"),
            ("b", "control plane"),
            ("c", "audit plane")
        ])
    );
}

#[test]
fn a_source_that_does_not_read_is_a_hit_and_not_a_pass() {
    assert_eq!(found("fn a( {"), pairs(&[("<file>", "unread")]));
}

/// A workspace of its own, under this test's directory.
struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str, files: &[(&str, &str)]) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&root);
        for (path, text) in files {
            let path = root.join("crates").join(path);
            std::fs::create_dir_all(path.parent().expect("a file is in a directory"))
                .expect("the directory");
            std::fs::write(&path, text).expect("the file");
        }
        Self(root)
    }

    fn found(&self) -> Result<Vec<String>, String> {
        find(&self.0).map(|report| {
            report
                .hits
                .iter()
                .map(|hit| format!("{}:{} {}", hit.source, hit.line, hit.name))
                .collect()
        })
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn each_crate_is_read_by_its_scope() {
    let workspace = Workspace::new(
        "plane-names-scopes",
        &[
            ("permguard-core/Cargo.toml", ""),
            (
                "permguard-core/src/lib.rs",
                "pub const SETTING_MODE: &str = \"PERMGUARD_DECISIONS_LOG_MODE\";\n\
                 #[cfg(any(test, feature = \"test-support\"))]\nmod suite;\n",
            ),
            ("permguard-core/src/suite/mod.rs", "mod inner;"),
            ("permguard-core/src/suite/inner.rs", "fn control_plane() {}"),
            ("permguard-host/Cargo.toml", ""),
            (
                "permguard-host/src/lib.rs",
                "use permguard_core::SETTING_MODE;\nfn a() { \"permguard_treaties\" }\n",
            ),
            (
                "permguard-host/migrations/0001.sql",
                "-- permguard_treaties\nCREATE TABLE permguard_stream_runs (\n  treaty_plane text);\n",
            ),
            // A capability names itself and its like, and no Plane.
            ("permguard-decisions/Cargo.toml", ""),
            (
                "permguard-decisions/src/lib.rs",
                "use permguard_core::SETTING_MODE;\nfn notp() {}\nfn treaty_plane() {}\n",
            ),
            // A Plane added brings its kind and its tables.
            ("permguard-treaty-plane/Cargo.toml", ""),
            ("permguard-treaty-plane/src/lib.rs", "fn treaty_plane() {}"),
            (
                "permguard-treaty-plane/migrations/db/0001.sql",
                "create table if not exists permguard_treaties (id bytea);",
            ),
            ("permguard-all-in-one/Cargo.toml", ""),
            ("permguard-all-in-one/src/main.rs", "fn treaty_plane() {}"),
        ],
    );
    assert_eq!(
        workspace.found().expect("every crate has a scope"),
        [
            "crates/permguard-core/src/lib.rs:1 PERMGUARD_DECISIONS",
            "crates/permguard-decisions/src/lib.rs:3 treaty plane",
            "crates/permguard-host/migrations/0001.sql:2 permguard_stream",
            "crates/permguard-host/migrations/0001.sql:3 treaty plane",
            "crates/permguard-host/src/lib.rs:1 PERMGUARD_DECISIONS",
            "crates/permguard-host/src/lib.rs:2 permguard_treaties",
        ]
    );
}

#[test]
fn a_crate_with_no_scope_is_refused() {
    let workspace = Workspace::new(
        "plane-names-unscoped",
        &[
            ("permguard-new/Cargo.toml", ""),
            ("permguard-new/src/lib.rs", ""),
        ],
    );
    assert_eq!(
        workspace.found().expect_err("a crate nobody placed"),
        "permguard-new has no scope: give it one in SCOPES"
    );
}

fn hit(item: &str, name: &str) -> Hit {
    Hit {
        source: "a.rs".to_owned(),
        line: 1,
        item: item.to_owned(),
        name: name.to_owned(),
        written: name.to_owned(),
    }
}

fn kept(within: &[&str], names: &[&str]) -> Kept {
    Kept {
        source: "a.rs".to_owned(),
        within: within.iter().map(ToString::to_string).collect(),
        names: names.iter().map(ToString::to_string).collect(),
        part: None,
        reason: "on purpose".to_owned(),
    }
}

fn closed(within: &[&str], names: &[&str]) -> Kept {
    Kept {
        part: Some(Part::Ids),
        ..kept(within, names)
    }
}

fn exception(until: &str, names: &[(&str, usize)]) -> Exception {
    Exception {
        source: "a.rs".to_owned(),
        within: Vec::new(),
        until: until.to_owned(),
        names: names
            .iter()
            .map(|(name, count)| ((*name).to_owned(), *count))
            .collect(),
    }
}

/// What the three lists refuse: each entry that is stale, a count that moved either way, and a name
/// none of them holds.
#[test]
fn the_lists_only_shrink() {
    let hits = [
        hit("a", "data plane"),
        hit("b", "data plane"),
        hit("b", "data plane"),
        hit("c", "notp"),
    ];
    let judged = |closed: Vec<Kept>, other: Vec<Kept>, exceptions: Vec<Exception>| {
        judge(
            &hits,
            &Lists {
                note: String::new(),
                closed,
                other,
                exceptions,
            },
        )
    };
    let notp = || vec![kept(&[], &["notp"])];

    // What is kept in `a` leaves the two in `b` to count.
    assert_eq!(
        judged(
            vec![closed(&["a"], &["data plane"])],
            notp(),
            vec![exception("WP-08", &[("data plane", 2)])]
        ),
        [""; 0]
    );
    assert_eq!(
        judged(
            vec![],
            notp(),
            vec![exception("WP-08", &[("data plane", 4)])]
        ),
        ["exceptions: a.rs holds data plane 3 times, not 4: write 3"]
    );
    assert_eq!(
        judged(
            vec![],
            notp(),
            vec![exception("WP-08", &[("data plane", 2)])]
        )[0],
        "a.rs holds data plane 3 times, 2 known until WP-08: a shared crate names no Plane"
    );
    assert_eq!(
        judged(
            vec![],
            notp(),
            vec![exception(
                "WP-08",
                &[("data plane", 3), ("control plane", 1)]
            )]
        ),
        ["exceptions: a.rs no longer holds control plane: strike it"]
    );
    assert_eq!(
        judged(
            vec![],
            vec![],
            vec![exception("WP-08", &[("data plane", 3)])]
        ),
        ["a.rs:1 in `c`: notp (`notp`): a shared crate names no Plane"]
    );
    assert_eq!(
        judged(
            vec![closed(&["a", "b", "d"], &["data plane", "audit plane"])],
            notp(),
            vec![]
        ),
        [
            "closed: a.rs no longer holds audit plane: strike it",
            "closed: `d` of a.rs holds none of its names any more: strike it",
        ]
    );
    assert_eq!(
        judged(
            vec![kept(&[], &["data plane"])],
            vec![closed(&[], &["notp"])],
            vec![]
        ),
        [
            "closed: a.rs: an entry has a part of rule 2 in the closed list, and there alone",
            "other: a.rs: an entry has a part of rule 2 in the closed list, and there alone",
        ]
    );
    // Two packages share the file: the one that names an item counts it.
    let of_b = Exception {
        within: vec!["b".to_owned()],
        ..exception("WP-04", &[("data plane", 2)])
    };
    assert_eq!(
        judged(
            vec![],
            notp(),
            vec![exception("WP-08", &[("data plane", 1)]), of_b.clone()]
        ),
        [""; 0]
    );
    let of_b_and_d = Exception {
        within: vec!["b".to_owned(), "d".to_owned()],
        ..of_b
    };
    assert_eq!(
        judged(
            vec![],
            notp(),
            vec![exception("WP-11", &[("data plane", 1)]), of_b_and_d]
        ),
        [
            "exceptions: a.rs until `WP-11`, which is no package of the iteration",
            "exceptions: `d` of a.rs holds none of its names any more: strike it",
        ]
    );
}

/// The check on this workspace, with one thing changed at a time.
#[test]
fn a_name_added_or_removed_in_the_workspace_fails_the_check() {
    let root = root();
    let lists = lists(&root).expect("plane_names.json reads");
    let mut hits = workspace().hits.clone();
    let excepted = lists.exceptions.first().expect("an exception is recorded");
    let (name, count) = excepted.names.first_key_value().expect("with a name");
    let at = hits
        .iter()
        .position(|hit| {
            hit.source == excepted.source
                && hit.name == *name
                && !lists
                    .closed
                    .iter()
                    .chain(&lists.other)
                    .any(|kept| kept.source == hit.source && kept.names.contains(name))
        })
        .expect("the name is in its file");

    let removed = hits.remove(at);
    let problems = judge(&hits, &lists);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        problems[0].contains(if *count == 1 { "strike it" } else { "write" }),
        "{problems:?}"
    );

    hits.push(removed.clone());
    assert_eq!(judge(&hits, &lists), [""; 0]);
    hits.push(removed);
    assert!(!judge(&hits, &lists).is_empty());
}
