// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Planes of the all-in-one bring to the Host's registers, recorded in the files of
//! `registers/`: the audit actions with what a record of each says, the spaces in the order the
//! Host gives them, and the pools with the threads they ask for. Who declares an entry may change;
//! what it says is on disk, in signed records and in what an operator reads (ISO-010).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::config::{
    BuildSettings, Layers, SETTING_EVALUATION_CONCURRENCY, SETTING_EVALUATION_QUEUE,
    SETTING_MAX_BLOCKING,
};
use permguard_core::identifier::HostId;
use permguard_core::metrics::Metrics;
use permguard_core::{
    AuditEvent, AuditPhase, Config, PlaneContext, ProductIdentity, ServerContext, Subject,
};
use permguard_host::audit::{self, ActionSchema, Engine, FactType, Stamp, query::Query};
use permguard_host::blocking::{Blocking, Store};
use permguard_host::credential::{HOST, PLANES, Space};
use permguard_host::time::TimeGuard;
use permguard_host_core::storage::volume::Volume;
use permguard_server::plane::PlaneModule;
use permguard_std::audit::RecordingAuditSink;
use permguard_std::metrics::Registry;
use permguard_std::storage::MemoryStorage;

/// The Planes of the all-in-one, in the order `main_entry.rs` registers them.
fn modules() -> [Box<dyn PlaneModule>; 6] {
    [
        permguard_platform_plane_server::module(),
        permguard_authority_plane_server::module(),
        permguard_audit_plane_server::module(),
        permguard_control_plane_server::module(),
        permguard_data_plane_server::module(),
        permguard_inventory_plane_server::module(),
    ]
}

/// The actions the all-in-one opens its trails with: the Host's, its parts' and its Planes'.
fn registry() -> Arc<[ActionSchema]> {
    let config = Config::default();
    let parts = [
        permguard_stream_server::surface().part(),
        permguard_membership::part(),
    ];
    audit::registry_with(
        parts.iter().flat_map(|part| part.actions()).copied().chain(
            modules()
                .iter()
                .flat_map(|module| module.declaration(&config).own_actions().to_vec()),
        ),
    )
}

/// The spaces of the all-in-one, in the order the Host gives them.
fn spaces() -> Vec<(&'static str, Space)> {
    std::iter::once(("host", HOST)).chain(PLANES).collect()
}

/// The pools of the surfaces' store calls.
const STORES: [Store; 6] = [
    Store::ControlPlane,
    Store::AuthorityPlane,
    Store::AuditPlane,
    Store::InventoryPlane,
    Store::OperationsApi,
    Store::PeerApi,
];

/// What each file of `registers/` begins with, as every file of the repository.
const HEADER: &str =
    "# Copyright (c) 2022 Nitro Agility S.r.l.\n# SPDX-License-Identifier: Apache-2.0\n\n";

/// Compares `said` with the file `name` of `registers/`, and says each line that differs.
fn assert_recorded(name: &str, said: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/registers")
        .join(name);
    let recorded = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let recorded = recorded
        .strip_prefix(HEADER)
        .unwrap_or_else(|| panic!("{name} does not begin with its header"));
    if recorded == said {
        return;
    }
    let (held, now): (Vec<_>, Vec<_>) = (recorded.lines().collect(), said.lines().collect());
    let gone = held
        .iter()
        .filter(|line| !now.contains(line))
        .map(|line| format!("- {line}"));
    let new = now
        .iter()
        .filter(|line| !held.contains(line))
        .map(|line| format!("+ {line}"));
    panic!(
        "{name} records otherwise, or in another order:\n{}",
        gone.chain(new).collect::<Vec<_>>().join("\n")
    );
}

/// Where the record of an action rooted at the space that acts is kept: in the trail of a Plane
/// named `example`.
const EXAMPLE: &str = "plane/example";

/// The component each action's record names, as an engine opened with `schemas` writes one of each.
fn components(schemas: &[ActionSchema]) -> BTreeMap<String, String> {
    let root = std::env::temp_dir().join(format!("permguard-registers-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("a volume");
    let stamp = Stamp {
        host_id: HostId::from_bytes([1; 16]),
        boot_id: [2; 16],
        build: "9.9.9".to_owned(),
        config_revision: audit::config_revision(std::iter::empty()),
    };
    let time = Arc::new(TimeGuard::system(Duration::from_secs(30)));
    let engine = Engine::open(&volume, schemas, stamp, time, None).expect("the engine opens");

    let mut trails = BTreeSet::new();
    for schema in schemas {
        let mut event = AuditEvent::new(schema.action, Subject::System("registers"));
        if schema.phases {
            event = event.in_operation(&[7; 16], AuditPhase::Applied);
        }
        if schema.root == audit::SPACE {
            event = event.in_space([8; 16]).in_resource(EXAMPLE);
            trails.insert((schema.class, EXAMPLE));
        } else {
            trails.insert((schema.class, schema.root));
        }
        engine.append(&event, None).expect(schema.action);
    }
    // The records of class `access` are written once the engine has closed their queue.
    engine.close();

    let mut said = BTreeMap::new();
    for (class, resource) in trails {
        let mut query = Query::default();
        loop {
            let page = engine
                .read(class, resource, &query)
                .expect("the trail reads");
            said.extend(
                page.records
                    .into_iter()
                    .map(|record| (record.action, record.component)),
            );
            let Some(next) = page.next else { break };
            query.cursor = Some(next);
        }
    }
    drop(engine);
    let _ = std::fs::remove_dir_all(&root);
    said
}

/// `value`, or `-` where there is none.
fn or_none(value: String) -> String {
    if value.is_empty() {
        "-".to_owned()
    } else {
        value
    }
}

/// Every action, with its class, its root, the component its records name, its facts, the largest
/// record and whether it is recorded at each phase of a mutation.
#[test]
fn every_audit_action_is_recorded_as_it_was() {
    let mut schemas = registry().to_vec();
    schemas.sort_by_key(|schema| schema.action);
    let components = components(&schemas);

    let mut said = String::from("action | class | root | component | facts | bytes | phases\n");
    for schema in &schemas {
        let facts: Vec<String> = schema
            .facts
            .iter()
            .map(|(name, kind)| match kind {
                FactType::Text(most) => format!("{name}: text {most}"),
                FactType::Uint => format!("{name}: uint"),
                FactType::Bool => format!("{name}: bool"),
            })
            .collect();
        writeln!(
            said,
            "{} | {} | {} | {} | {} | {} | {}",
            schema.action,
            schema.class.as_str(),
            schema.root,
            components[schema.action],
            or_none(facts.join(", ")),
            schema.max_bytes,
            if schema.phases { "phases" } else { "once" },
        )
        .expect("a String takes it");
    }
    assert_recorded("actions.txt", &said);
}

/// Every space and each of its fields, in the order a Host reads their credentials; the modules
/// are registered in the same order.
#[test]
fn every_space_is_what_it_was_in_the_order_it_was() {
    let spaces = spaces();
    assert_eq!(
        modules().map(|module| module.id()).to_vec(),
        spaces.iter().skip(1).map(|(id, _)| *id).collect::<Vec<_>>(),
        "the modules are registered in the order of their spaces"
    );

    let mut said = String::new();
    for (id, space) in spaces {
        let (cert, key) = space.development;
        writeln!(said, "{id}: {}", space.what).expect("a String takes it");
        for (field, value) in [
            ("kind", space.kind.to_string()),
            ("section", space.section.to_owned()),
            ("settings", space.keys.settings().join(", ")),
            ("name", space.name.unwrap_or("-").to_owned()),
            ("development", format!("{cert}, {key}")),
            ("development host", space.development_host.to_owned()),
            (
                "development identifier",
                space.development_identifier.unwrap_or("-").to_owned(),
            ),
        ] {
            writeln!(said, "  {field}: {value}").expect("a String takes it");
        }
        for person in space.development_people {
            let (cert, key) = person.development;
            writeln!(
                said,
                "  person: {}, {}, {cert}, {key}",
                person.identifier,
                person.r#type.as_str()
            )
            .expect("a String takes it");
        }
    }
    assert_recorded("spaces.txt", &said);
}

/// The configuration of `settings`, over the defaults.
fn configured(settings: &[(&str, &str)]) -> Config {
    Config::from_layers(
        BuildSettings::new("0.0.0-test", "2022", "Nitro Agility S.r.l."),
        Vec::<String>::new(),
        Layers::new().with_environment(
            settings
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        ),
    )
    .expect("the configuration reads")
}

/// Runs a call of `pool`, which has one slot, and two more while it runs: the second waits where
/// the pool has a queue, and what does not fit is refused. Every series of the pool is then told.
async fn exercised(pool: &Blocking) {
    let (started, running) = tokio::sync::oneshot::channel();
    let (release, held) = mpsc::channel::<()>();
    let first = {
        let pool = pool.clone();
        tokio::spawn(async move {
            pool.run(&[], move || {
                let _ = started.send(());
                let _ = held.recv();
            })
            .await
        })
    };
    running.await.expect("the first call runs");
    let waiting: Vec<_> = (0..pool.queue())
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move { pool.run(&[], || ()).await })
        })
        .collect();
    while pool.waiting() < pool.queue() {
        tokio::task::yield_now().await;
    }
    pool.run(&[], || ())
        .await
        .expect_err("the pool and its queue are full");
    release.send(()).expect("the first call waits for it");
    first.await.expect("joined").expect("the first call ends");
    for call in waiting {
        call.await.expect("joined").expect("the waiting call runs");
    }
}

/// The series of each pool, with the label that names it, and how many threads they all ask for.
#[tokio::test]
async fn every_pool_is_measured_and_counted_as_it_was() {
    let registry = Arc::new(Registry::new());
    let metrics = Metrics::new(registry.clone());
    let config = configured(&[
        (SETTING_MAX_BLOCKING, "1"),
        (SETTING_EVALUATION_CONCURRENCY, "1"),
        (SETTING_EVALUATION_QUEUE, "1"),
    ]);
    let (storage, sink) = (MemoryStorage::new(), RecordingAuditSink::new());
    let identity = ProductIdentity::new("permguard-all-in-one", "Permguard", "", "", "");
    let server =
        ServerContext::new(identity, &config, &storage, &sink).with_metrics(metrics.clone());
    let data = PlaneContext::new(&server, "data");

    let mut pools = vec![
        permguard_data_plane::blocking::shared(&data),
        permguard_data_plane::blocking::evidence(&data),
        permguard_data_plane::blocking::evaluation(&data),
    ];
    pools.extend(STORES.map(|store| Blocking::store(store, 1, metrics.clone())));
    for pool in &pools {
        exercised(pool).await;
    }

    let mut series = series_of(&registry);
    series.sort();
    let mut said = String::from("series | kind | labels | help\n");
    for line in series {
        writeln!(said, "{line}").expect("a String takes it");
    }
    writeln!(said, "\nmax_blocking | threads beside the evaluations").expect("a String takes it");
    for (name, config) in [("1", config.clone()), ("default", Config::default())] {
        writeln!(
            said,
            "{name} | {}",
            config.pool_threads() - config.evaluation_concurrency()
        )
        .expect("a String takes it");
    }
    assert_recorded("pools.txt", &said);
}

/// The series `registry` holds, a line each.
fn series_of(registry: &Registry) -> Vec<String> {
    use permguard_core::metrics::Recorder as _;

    registry
        .snapshot()
        .into_iter()
        .map(|sample| {
            let labels: Vec<String> = sample
                .labels
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            format!(
                "{} | {:?} | {} | {}",
                sample.metric.name(),
                sample.metric.kind(),
                or_none(labels.join(",")),
                sample.metric.help()
            )
        })
        .collect()
}
