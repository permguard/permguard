// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Helm chart, rendered (TD-1): what `helm template` produces for a values file, and what it
//! refuses to produce.
//!
//! | Area             | Proven here                                                                                     |
//! | ---------------- | ----------------------------------------------------------------------------------------------- |
//! | groups           | two groups render disjoint workloads, Services, memberships, NetworkPolicies and scale policies |
//! | stateful groups  | a StatefulSet, one claim template, claims retained on scale-down and deletion, `ReadWriteOncePod` |
//! | scale-down       | `preStop` runs `drain` and the grace period is the one shutdown budget                          |
//! | refusals         | duplicate names, overlapping or wide selectors, ephemeral evidence, unsafe deletion, autoscaling |
//! | assurance        | the profile rendered per group; what `regulated` and `production` refuse                         |
//! | compatibility    | the legacy single group becomes `groups[0]`, and never beside `groups`                          |
//! | bootstrap        | the bundle's identities bound to the infrastructure's sources, the trust root's by `anchor`      |
//! | bundles judged   | every rendered bundle, each CI shape's too, judged as `authority bootstrap` judges it            |
//! | workloads        | each runs one Plane on a Host of its own, and states no section of another's                    |
//! | Authority Plane  | a workload of its own; off, none runs, and the one `platformPlane.authority` names is used       |
//! | moved values     | what 0.4.4 said of it in the Control Plane's place is refused by name, with where it goes        |
//! | stores           | two Hosts on one schema, or on one prefix of a bucket, are refused                               |
//! | claims           | every claim is kept, and taken back by its own release alone                                     |
//! | rollout          | a Deployment over a claim, the all-in-one's too, is recreated; one without surges               |
//! | service links    | no pod, the drain Job's included, takes Service links under a release named `permguard`         |
//! | trails           | above development a workload whose audit trail would ship nowhere, for want of rings, is refused |
//! | development      | the signing ring, the mirror and the decision log composed as the Docker all-in-one; none above |
//! | tracing          | `host.otel` on every Host, read by the server; what a Host refuses of it at start, refused       |
//! | egress           | `authorityPlane.egress` on the Authority Plane's Host alone; what it refuses at start, refused  |
//!
//! `helm` must be on the `PATH`: the CI jobs that run the workspace's tests install it.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize as _;
use serde_json::{Value, json};

/// What every render states so the public listeners pass the TLS check (WP-2.11).
const BASE: &str = "\
platform:
  url: https://platform.example:11443
  identifier: permguard://acme.com/global/eu-west-1/platform/platform-plane
  anchor: { secretName: platform-anchor }
controlPlane:
  identifier: permguard://acme.com/global/eu-west-1/platform/control-plane/default
platformPlane:
  infrastructure:
    sources:
      - { name: acme-ca, kind: x509 }
      - { name: acme-spire, kind: spiffe }
allInOne:
  credentials:
    host: { secretName: all-in-one-host, key: \"pkcs11:host\" }
    platform: { secretName: platform-plane, key: \"pkcs11:platform\" }
    authority: { secretName: authority-plane, key: \"pkcs11:authority\" }
    audit: { secretName: audit-plane, key: \"pkcs11:audit\" }
    inventory: { secretName: inventory-plane, key: \"pkcs11:inventory\" }
    control: { secretName: control-plane, key: \"pkcs11:control\" }
    data: { secretName: data-plane, key: \"pkcs11:data\" }
";

/// What each workload of the default shape states, beside [`BASE`]: its listener's TLS and its
/// credentials, which change nothing of the all-in-one.
const WORKLOADS: &str = "\
controlPlane:
  tls: { secretName: control-plane-tls }
  credentials:
    host: { secretName: control-plane-host, key: \"pkcs11:control-plane-host\" }
    control: { secretName: control-plane, key: \"pkcs11:control-plane\" }
authorityPlane:
  tls: { secretName: authority-plane-tls }
  credentials:
    host: { secretName: authority-plane-host, key: \"pkcs11:authority-plane-host\" }
    authority: { secretName: authority-plane, key: \"pkcs11:authority-plane\" }
dataPlane:
  tls: { secretName: data-plane-tls }
  credentials:
    host: { secretName: data-plane-hosts, key: \"pkcs11:data-plane-host\" }
    data: { secretName: data-plane, key: \"pkcs11:data-plane\" }
";

/// The storage, backup and objectives declarations every `production` render needs (TS-5).
fn production_controls() -> PathBuf {
    chart().join("ci/production-controls.yaml")
}

fn chart() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../charts/permguard")
}

/// The release the chart deploys by default: its `appVersion`, which every release moves.
fn app_version() -> String {
    let text = std::fs::read_to_string(chart().join("Chart.yaml")).expect("Chart.yaml is readable");
    text.lines()
        .find_map(|line| line.strip_prefix("appVersion:"))
        .map(|value| value.trim().trim_matches('"').to_owned())
        .expect("Chart.yaml names its appVersion")
}

fn scratch(tag: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!(
        "pg-chart-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("the scratch directory is created");
    directory
}

/// The rendered documents, or helm's error.
struct Rendered(Vec<Value>);

fn render_with(values: &str, extra: &[&str]) -> Result<Rendered, String> {
    render_of(&chart(), values, extra)
}

/// [`render_with`], with the signing rings `values` and `extra` state, and no other.
fn render_with_no_ring(values: &str, extra: &[&str]) -> Result<Rendered, String> {
    render_as(&chart(), values, extra, false)
}

/// [`render_with`], of the chart in `chart`.
fn render_of(chart: &Path, values: &str, extra: &[&str]) -> Result<Rendered, String> {
    render_as(chart, values, extra, true)
}

/// The production controls as a render of `values` takes them: with the signing rings of the
/// workloads it runs when `rings`, and of none in development, which composes its own.
fn controls(values: &Value, rings: bool) -> String {
    let text = std::fs::read_to_string(production_controls()).expect("the controls are readable");
    let mut controls: Value = serde_norway::from_str(&text).expect("the controls are YAML");
    let rings = rings && values["developmentMode"] != true;
    let all_in_one = values["allInOne"]["enabled"] == true;
    controls
        .as_object_mut()
        .expect("the controls are a map")
        .retain(|section, stated| {
            stated["extraConfig"].is_null() || rings && (section == "allInOne") == all_in_one
        });
    serde_norway::to_string(&controls).expect("the controls are written")
}

fn render_as(chart: &Path, values: &str, extra: &[&str], rings: bool) -> Result<Rendered, String> {
    let directory = scratch("values");
    let mut files = Vec::new();
    for (name, text) in [
        ("base.yaml", BASE),
        ("workloads.yaml", WORKLOADS),
        ("values.yaml", values),
    ] {
        let file = directory.join(name);
        std::fs::write(&file, text).expect("the values are written");
        files.push(file);
    }
    let mut stated = vec!["-f".to_owned(), files[2].display().to_string()];
    stated.extend(extra.iter().map(|arg| (*arg).to_owned()));
    let file = directory.join("controls.yaml");
    std::fs::write(&file, controls(&values_of(&stated), rings)).expect("the controls are written");
    files.insert(2, file);
    let mut args = vec!["--namespace".to_owned(), "pg".to_owned()];
    for path in files {
        args.extend(["-f".to_owned(), path.display().to_string()]);
    }
    args.extend(extra.iter().map(|arg| (*arg).to_owned()));
    let rendered = template_of(chart, &args);
    let _ = std::fs::remove_dir_all(&directory);
    rendered
}

/// [`template_of`] the chart of this repository.
fn template(args: &[String]) -> Result<Rendered, String> {
    template_of(&chart(), args)
}

/// `helm template permguard <chart> <args>`: the rendered documents, the bootstrap bundle among
/// them read and judged as `authority bootstrap` reads and judges it ([`judged`]), or helm's
/// error.
fn template_of(chart: &Path, args: &[String]) -> Result<Rendered, String> {
    let output = Command::new("helm")
        .arg("template")
        .arg("permguard")
        .arg(chart)
        .args(args)
        .output()
        .expect("helm runs: install it and put it on the PATH");
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let text = String::from_utf8(output.stdout).expect("the render is UTF-8");
    let documents = serde_norway::Deserializer::from_str(&text)
        .map(|document| Value::deserialize(document).expect("each document is YAML"))
        .filter(|document| !document.is_null())
        .collect();
    let rendered = Rendered(documents);
    if rendered.has("ConfigMap", "permguard-bootstrap") {
        let bundle = rendered.get("ConfigMap", "permguard-bootstrap")["data"]["bootstrap.yaml"]
            .as_str()
            .expect("the bundle");
        if let Err(refused) = judged(bundle, &infrastructure(&values_of(args))) {
            panic!(
                "`authority bootstrap` refuses the bundle `helm template {}` renders: \
                 {refused}\n{bundle}",
                args.join(" ")
            );
        }
    }
    Ok(rendered)
}

/// The values a render with `args` reads: the chart's defaults, then each values file and each
/// `--set` in order, maps merged and anything else replaced, as Helm merges them; a `--set` value
/// is a boolean or text.
fn values_of(args: &[String]) -> Value {
    fn merge(into: &mut Value, from: Value) {
        match (into, from) {
            (Value::Object(into), Value::Object(from)) => {
                for (key, value) in from {
                    merge(into.entry(key).or_insert(Value::Null), value);
                }
            }
            (into, from) => *into = from,
        }
    }
    let file = |path: &Path| -> Value {
        let text = std::fs::read_to_string(path).expect("a values file reads");
        // An empty file states nothing, as Helm reads it.
        match serde_norway::from_str(&text).expect("a values file is YAML") {
            Value::Null => json!({}),
            values => values,
        }
    };
    let mut values = file(&chart().join("values.yaml"));
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-f" | "--values" => merge(
                &mut values,
                file(Path::new(args.next().expect("a values file"))),
            ),
            "--set" => {
                let pairs = args.next().expect("what --set sets");
                let mut depth = 0;
                let mut start = 0;
                let mut each = Vec::new();
                for (at, character) in pairs.char_indices() {
                    match character {
                        '{' => depth += 1,
                        '}' => depth -= 1,
                        ',' if depth == 0 => {
                            each.push(&pairs[start..at]);
                            start = at + 1;
                        }
                        _ => {}
                    }
                }
                each.push(&pairs[start..]);
                for pair in each {
                    let (path, value) = pair.split_once('=').expect("key=value");
                    let value = match value {
                        "true" => Value::Bool(true),
                        "false" => Value::Bool(false),
                        text => Value::String(text.to_owned()),
                    };
                    let set = path
                        .rsplit('.')
                        .fold(value, |value, key| json!({ key: value }));
                    merge(&mut values, set);
                }
            }
            _ => {}
        }
    }
    values
}

/// The infrastructure's sources `values` names, `(name, kind)`, as the chart's
/// `permguard.infrastructureSources` reads them: `platformPlane.infrastructure.sources`, or, under
/// `autogenerate` with none named, the development CA's, `local`.
fn infrastructure(values: &Value) -> Vec<(String, String)> {
    let named: Vec<(String, String)> = values["platformPlane"]["infrastructure"]["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|source| {
            let text = |key: &str| {
                source[key]
                    .as_str()
                    .expect("a source's name and kind")
                    .to_owned()
            };
            (text("name"), text("kind"))
        })
        .collect();
    if named.is_empty() && values["autogenerate"] == true {
        return vec![("local".to_owned(), "x509".to_owned())];
    }
    named
}

/// Judges a rendered bootstrap bundle as `authority bootstrap` does (`req1-iam-community.md`
/// Manage identities and permissions, `bootstrap`, One check): read as its `Bundle`, of the tenant
/// `platform`, each source and each identity of a pool of type `administration` and a Host's or a
/// Plane's of none, each identity written as the Authority Plane writes it, every assignment read
/// against the catalog, and the
/// identities after the change judged by the one check, offline, on the Authority Plane the
/// bundle's Control Planes report their keys to, holding the bundle's Identity Sources and the
/// infrastructure's, each `active`. A source's material is the deployment's, never the chart's:
/// what reads it, the subject an exact identity's source maps and the settings a kind checks, is
/// left to the Authority Plane; so is the administrator, which a release may name later.
fn judged(text: &str, infrastructure: &[(String, String)]) -> Result<(), String> {
    use permguard_authority_plane::bootstrap::Bundle;
    use permguard_authority_plane::identities::check::{Giver, Rules, check};
    use permguard_authority_plane::identities::{Assignment, Identity, IdentityState};
    use permguard_authority_plane::identity_sources::{IdentitySource, SourceRef, SourceState};
    use permguard_authority_plane::subject::Subject;
    use permguard_core::identifier::{PermguardId, Tenant, TenantType};

    let bundle: Bundle = serde_norway::from_str(text).map_err(|error| error.to_string())?;
    if bundle.version != 1 || bundle.tenant != "platform" {
        return Err("a bundle is version 1 of the tenant `platform`".to_owned());
    }
    let permissions = &permguard_authority_contract::permissions::catalog().permissions;
    let source = |name: &str, kind: &str, settings| IdentitySource {
        tenant: Tenant::Platform,
        name: name.trim().to_owned(),
        r#type: Some(TenantType::Administration),
        kind: kind.to_owned(),
        state: SourceState::Active,
        settings,
        material: None,
    };
    let mut sources = Vec::new();
    for body in &bundle.identity_sources {
        if body.r#type.as_deref() != Some("administration") {
            return Err(format!(
                "the source `{}` is not of type `administration`",
                body.name
            ));
        }
        sources.push(source(&body.name, &body.kind, body.settings.clone()));
    }
    for (name, kind) in infrastructure {
        if !sources.iter().any(|held| held.name == *name) {
            sources.push(source(name, kind, Default::default()));
        }
    }
    let key = |text: &str| Subject::parse(text).map_err(|error| format!("{text}: {error}"));
    let mut identities = Vec::new();
    for document in &bundle.identities {
        let pooled = document.identifier.contains("/identity-pool/");
        let r#type = match (pooled, document.r#type.as_deref()) {
            (true, Some("administration")) => Some(TenantType::Administration),
            (false, None) => None,
            (_, stated) => {
                return Err(format!(
                    "{}: an identity of a pool is of type `administration`, a Host's or a Plane's \
                     of none, not {stated:?}",
                    document.name
                ));
            }
        };
        let mut assignments = Vec::new();
        for destination in &document.permissions {
            for written in &destination.assignments {
                let read = permguard_core::authz::Assignment::parse(written.trim(), permissions)
                    .map_err(|error| format!("{}: {error}", document.name))?;
                assignments.push(Assignment {
                    id: format!(
                        "0198f2aa-0000-7000-8000-{:012x}",
                        identities.len() * 1000 + assignments.len()
                    ),
                    resource: key(&destination.resource)?,
                    permission: read.permission().to_owned(),
                    selector: read.selector().to_string(),
                });
            }
        }
        identities.push(Identity {
            tenant: Tenant::Platform,
            name: document.name.trim().to_owned(),
            r#type,
            identifier: key(&document.identifier)?,
            subject: document.subject.clone(),
            sources: document
                .sources
                .iter()
                .map(|name| SourceRef {
                    tenant: Tenant::Platform,
                    name: name.trim().to_owned(),
                })
                .collect(),
            state: document.state.unwrap_or(IdentityState::Active),
            description: document.description.clone().unwrap_or_default(),
            assignments,
            created_at: 1,
            updated_at: 1,
        });
    }
    let own = bundle
        .identities
        .iter()
        .flat_map(|identity| &identity.permissions)
        .find(|destination| {
            destination
                .assignments
                .iter()
                .any(|written| written.starts_with("key-reporter@"))
        })
        .map(|destination| PermguardId::parse(&destination.resource))
        .ok_or("the bundle gives no Plane `key-reporter` toward its Authority Plane")?
        .map_err(|error| error.to_string())?;
    let rules = Rules {
        own: &own,
        directory: &permguard_core::extension::FixedTenants,
        policy: &permguard_core::extension::TenantBound,
        platform: None,
        profile: permguard_core::assurance::AssuranceProfile::Development,
        sources: &sources,
        permissions,
    };
    check(&rules, &Giver::Offline, &[], &identities, false)
        .map(|_| ())
        .map_err(|refused| format!("{refused:?}"))
}

fn render(values: &str) -> Rendered {
    render_with(values, &[]).unwrap_or_else(|error| panic!("the chart renders: {error}"))
}

/// `render` with image verification on (TD-4), as a `regulated` workload requires: the verifier,
/// the token Secret and placeholder digests, from `ci/image-verification.yaml`.
fn render_verified(values: &str) -> Rendered {
    let filled = chart().join("ci/image-verification.yaml");
    render_with(
        values,
        &[
            "-f",
            filled.to_str().expect("UTF-8"),
            "--set",
            "imageVerification.enabled=true,imageVerification.tokenSecret.name=gh-token",
        ],
    )
    .unwrap_or_else(|error| panic!("the chart renders: {error}"))
}

/// Asserts the render fails, and that its message says `why`.
fn refused(values: &str, why: &str) {
    match render_with(values, &[]) {
        Ok(_) => panic!("the chart rendered values it must refuse ({why}):\n{values}"),
        Err(error) => assert!(error.contains(why), "refused, but not for `{why}`: {error}"),
    }
}

/// Asserts the render fails because the schema refuses the value at `key`, which Helm 3 and Helm 4
/// both name.
fn refused_by_schema(values: &str, key: &str) {
    match render_with(values, &[]) {
        Ok(_) => panic!("the chart rendered a value its schema refuses ({key}):\n{values}"),
        Err(error) => assert!(
            error.contains("don't meet the specifications of the schema") && error.contains(key),
            "refused, but not by the schema at `{key}`: {error}"
        ),
    }
}

/// Asserts the render fails because the schema does not know `key`. Helm 3 and Helm 4 word the
/// same refusal differently, so the assertion names the key, not one Helm's sentence.
fn refused_as_unknown(values: &str, key: &str) {
    let helm4 = format!("additional properties '{key}' not allowed");
    let helm3 = format!("Additional property {key} is not allowed");
    match render_with(values, &[]) {
        Ok(_) => panic!("the chart rendered a key it does not know ({key}):\n{values}"),
        Err(error) => assert!(
            error.contains(&helm4) || error.contains(&helm3),
            "refused, but not as an unknown `{key}`: {error}"
        ),
    }
}

impl Rendered {
    fn all(&self, kind: &str) -> Vec<&Value> {
        self.0.iter().filter(|doc| doc["kind"] == kind).collect()
    }

    fn get(&self, kind: &str, name: &str) -> &Value {
        self.0
            .iter()
            .find(|doc| doc["kind"] == kind && doc["metadata"]["name"] == name)
            .unwrap_or_else(|| panic!("no {kind} named {name}: {:#?}", self.names()))
    }

    fn has(&self, kind: &str, name: &str) -> bool {
        self.0
            .iter()
            .any(|doc| doc["kind"] == kind && doc["metadata"]["name"] == name)
    }

    fn names(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|doc| format!("{} {}", doc["kind"], doc["metadata"]["name"]))
            .collect()
    }

    /// The bootstrap bundle the release renders, `<release>-bootstrap`, which `authority
    /// bootstrap` reads: every render judged it already ([`template`]).
    fn bundle(&self) -> Value {
        let text = self.get("ConfigMap", "permguard-bootstrap")["data"]["bootstrap.yaml"]
            .as_str()
            .expect("the bundle");
        serde_norway::from_str(text).expect("the bundle is YAML")
    }

    /// The bundle's identity named `name`.
    fn identity(&self, name: &str) -> Value {
        self.bundle()["identities"]
            .as_array()
            .expect("the identities")
            .iter()
            .find(|identity| identity["name"] == name)
            .unwrap_or_else(|| panic!("no identity {name}"))
            .clone()
    }

    /// The Plane configuration a ConfigMap carries, as data.
    fn config(&self, name: &str) -> Value {
        let text = self.get("ConfigMap", name)["data"]["config.yml"]
            .as_str()
            .expect("the ConfigMap carries config.yml");
        serde_norway::from_str(text).expect("config.yml is YAML")
    }
}

/// Whether a label selector selects an object carrying `labels`.
fn selects(selector: &Value, labels: &Value) -> bool {
    selector
        .as_object()
        .expect("a selector is a map")
        .iter()
        .all(|(key, value)| labels.get(key) == Some(value))
}

fn labels(doc: &Value) -> &Value {
    &doc["metadata"]["labels"]
}

fn pod_labels(workload: &Value) -> &Value {
    &workload["spec"]["template"]["metadata"]["labels"]
}

/// Two groups: the shape F-18 asks for.
const TWO_GROUPS: &str = "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing/*
      replicas: 3
    - name: people
      selector: plane/data/tenant/platform/profile/native/zone/people/*
      replicas: 2
      podDisruptionBudget: { budget: minAvailable, value: 1 }
";

#[test]
fn two_groups_render_disjoint_workloads_services_memberships_and_policies() {
    let rendered = render(TWO_GROUPS);
    let groups = [
        (
            "billing",
            "plane/data/tenant/platform/profile/native/zone/billing/*",
            3,
        ),
        (
            "people",
            "plane/data/tenant/platform/profile/native/zone/people/*",
            2,
        ),
    ];
    for (name, selector, replicas) in groups {
        let base = format!("permguard-data-plane-{name}");
        let workload = rendered.get("StatefulSet", &base);
        assert_eq!(
            workload["spec"]["replicas"], replicas,
            "{name}: its own scale"
        );
        assert_eq!(labels(workload)["permguard.com/group"], name);
        let mine = &workload["spec"]["selector"]["matchLabels"];
        assert!(selects(mine, pod_labels(workload)));

        // Its Service, its NetworkPolicy and its budget select its pods and no other group's.
        let service = &rendered.get("Service", &base)["spec"]["selector"];
        let policy = &rendered.get("NetworkPolicy", &base)["spec"]["podSelector"]["matchLabels"];
        let budget = &rendered.get("PodDisruptionBudget", &base)["spec"]["selector"]["matchLabels"];
        for (other, _, _) in groups {
            let theirs =
                pod_labels(rendered.get("StatefulSet", &format!("permguard-data-plane-{other}")));
            let same = other == name;
            assert_eq!(
                selects(service, theirs),
                same,
                "{name}'s Service and {other}'s pods"
            );
            assert_eq!(
                selects(policy, theirs),
                same,
                "{name}'s policy and {other}'s pods"
            );
            assert_eq!(
                selects(budget, theirs),
                same,
                "{name}'s budget and {other}'s pods"
            );
        }

        // The policy admits the group's listener flows and nothing else.
        let rules = rendered.get("NetworkPolicy", &base)["spec"]["ingress"].clone();
        assert_eq!(
            rules,
            json!([
                { "ports": [{ "port": 7443, "protocol": "TCP" }] },
                { "ports": [{ "port": 5443, "protocol": "TCP" }] }
            ])
        );

        // Its memberships: exactly its selector, on every task of its own; the Control Plane
        // tree's equivalent on the mirror's (TD-5: a membership's tasks stay inside its selector).
        let membership = rendered.get("ConfigMap", &format!("{base}-membership"));
        let control = selector.replacen("plane/data", "plane/control", 1);
        for (kind, wanted) in [("data", selector), ("control", control.as_str())] {
            assert_eq!(membership["data"][format!("{kind}.selector")], wanted);
            let tasks: Value = serde_json::from_str(
                membership["data"][format!("{kind}.tasks.json")]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            for task in tasks.as_array().unwrap() {
                assert_eq!(task["selector"], wanted, "{name} {kind}: {task}");
            }
        }
    }
    // One public Service per group, and none shared: no Service named after the Plane alone.
    assert!(!rendered.has("Service", "permguard-data-plane"));
    assert!(!rendered.has("StatefulSet", "permguard-data-plane"));
}

#[test]
fn the_host_volume_is_a_directory_inside_the_mount_claimed_by_every_pod() {
    let rendered = render(TWO_GROUPS);
    let container = &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]
        ["spec"]["containers"][0];
    let mount = container["volumeMounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|mount| mount["name"] == "state")
        .unwrap();
    assert_eq!(mount["mountPath"], "/var/lib/permguard");
    // The environment is read over the file, and the image names the mount: both say the subdirectory.
    let env = container["env"].as_array().unwrap();
    assert!(env.contains(&json!({
        "name": "PERMGUARD_WORKING_DIR",
        "value": "/var/lib/permguard/volume"
    })));
    assert_eq!(
        rendered.config("permguard-data-plane-billing")["working_dir"],
        "/var/lib/permguard/volume"
    );
    // Before every start, the orchestrator's claim moves forward, on that same directory.
    let init = &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]["spec"]
        ["initContainers"];
    // Then, from `production`, the identity made offline (TS-10).
    assert_eq!(init.as_array().unwrap().len(), 2);
    assert_eq!(init[1]["name"], "identity");
    assert_eq!(
        init[0]["args"],
        json!([
            "volume",
            "claim",
            "--volume",
            "/var/lib/permguard/volume",
            "--next",
            "--create"
        ])
    );
    assert_eq!(
        init[0]["volumeMounts"][0]["mountPath"],
        "/var/lib/permguard"
    );
    assert_eq!(init[0]["image"], container["image"]);
}

/// TS-10: from `production` every Host's identity is made offline, by an `identity` init container
/// on the release's command line after the claim, in the Host's own custody; its witness reaches
/// the server as the values record it, the control plane's by value, each replica's from the
/// group's `-identity` ConfigMap by its ordinal. `development` has none of it.
#[test]
fn from_production_every_host_makes_its_identity_offline_and_takes_its_witness() {
    let witness = format!("sha256:{}", "ab".repeat(32));
    let rendered = render(&format!(
        "{TWO_GROUPS}      identity: {{ witnesses: [\"{witness}\"] }}\nauthorityPlane:\n  identity: {{ witness: \"{witness}\" }}\ncontrolPlane:\n  identity: {{ witness: \"{witness}\" }}\n"
    ));
    let pod = |kind: &str, name: &str| rendered.get(kind, name)["spec"]["template"]["spec"].clone();
    for (kind, name) in [
        ("Deployment", "permguard-authority-plane"),
        ("Deployment", "permguard-control-plane"),
        ("StatefulSet", "permguard-data-plane-billing"),
    ] {
        let spec = pod(kind, name);
        let init = spec["initContainers"].as_array().unwrap();
        let identity = init
            .iter()
            .find(|c| c["name"] == "identity")
            .expect("an identity container");
        assert!(
            identity["image"].as_str().unwrap().contains("/cli:"),
            "{}",
            identity["image"]
        );
        assert_eq!(
            identity["args"],
            json!([
                "host",
                "identity",
                "provision",
                "--if-missing",
                "--volume",
                "/var/lib/permguard/volume",
                "--server-config",
                "/etc/permguard/config.yml"
            ])
        );
        // After the claim, where the volume persists and has one.
        let made = init.iter().position(|c| c["name"] == "identity").unwrap();
        if let Some(claim) = init.iter().position(|c| c["name"] == "claim") {
            assert!(claim < made, "{name}: after the claim");
        }
    }
    for name in ["permguard-authority-plane", "permguard-control-plane"] {
        let env = pod("Deployment", name)["containers"][0]["env"].clone();
        assert!(
            env.as_array().unwrap().contains(&json!({
                "name": "PERMGUARD_HOST_IDENTITY_WITNESS",
                "value": witness
            })),
            "{name}"
        );
    }
    let replica =
        pod("StatefulSet", "permguard-data-plane-billing")["containers"][0]["env"].clone();
    assert!(replica.as_array().unwrap().contains(&json!({
        "name": "PERMGUARD_HOST_IDENTITY_WITNESS_FILE",
        "value": "/etc/permguard-identity/witness-$(POD_INDEX)"
    })));
    assert_eq!(
        rendered.get("ConfigMap", "permguard-data-plane-people-identity")["data"]["witness-0"],
        witness
    );

    // It checks the configuration the server starts with: the same TLS material, mounted.
    let tls =
        render("controlPlane:\n  hostListener: { enabled: true, tls: { secretName: cp-host } }\n");
    let spec = tls.get("Deployment", "permguard-control-plane")["spec"]["template"]["spec"].clone();
    let identity = spec["initContainers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "identity")
        .unwrap()
        .clone();
    let mounts: Vec<&Value> = identity["volumeMounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mount| &mount["mountPath"])
        .collect();
    for path in ["/etc/permguard-tls", "/etc/permguard-host-tls"] {
        assert!(mounts.contains(&&json!(path)), "{path}: {mounts:?}");
    }

    // The all-in-one takes its witness as the control plane does.
    let all_in_one = render(&format!(
        "allInOne: {{ enabled: true, tls: {{ secretName: aio-tls }}, identity: {{ witness: \"{witness}\" }} }}\ncontrolPlane: {{ enabled: false }}\ndataPlane: {{ enabled: false }}\n"
    ));
    let env = all_in_one.get("Deployment", "permguard-all-in-one")["spec"]["template"]["spec"]
        ["containers"][0]["env"]
        .clone();
    assert!(env.as_array().unwrap().contains(&json!({
        "name": "PERMGUARD_HOST_IDENTITY_WITNESS",
        "value": witness
    })));

    // A drain Job reads the witness of the ordinal whose claim it drains: it has no pod index.
    let drained = render(&verified(""));
    let template =
        drained.get("ConfigMap", "permguard-data-plane-billing-drain-job")["data"]["job.json"]
            .as_str()
            .unwrap()
            .replace("__CLAIM__", "state-permguard-data-plane-billing-2")
            .replace("__JOB__", "permguard-data-plane-billing-drain-2")
            .replace("__ORDINAL__", "2");
    let job: Value = serde_json::from_str(&template).expect("the template is JSON");
    let env = job["spec"]["template"]["spec"]["containers"][0]["env"]
        .as_array()
        .unwrap()
        .clone();
    assert!(env.contains(&json!({
        "name": "PERMGUARD_HOST_IDENTITY_WITNESS_FILE",
        "value": "/etc/permguard-identity/witness-2"
    })));
    assert!(env.iter().all(|variable| variable["name"] != "POD_INDEX"));

    // From `production` an identity that would not outlive its Pod is refused.
    refused(
        "persistence: { enabled: false }\n",
        "authorityPlane: from `production` the Host starts only on the witness",
    );

    let development = render(
        "developmentMode: true\nauthorityPlane: { assurance: { profile: development } }\ncontrolPlane:\n  assurance: { profile: development }\ndataPlane:\n  groups:\n    - name: dev\n      selector: plane/data/*\n      assurance: { profile: development }\n",
    );
    let spec =
        development.get("StatefulSet", "permguard-data-plane-dev")["spec"]["template"]["spec"]
            .clone();
    assert!(
        spec["initContainers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["name"] != "identity"),
        "development makes its identity as it starts"
    );
}

#[test]
fn group_names_are_labels_and_object_names_only() {
    let rendered = render(TWO_GROUPS);
    let mut config = rendered.config("permguard-data-plane-billing");
    // The group's Service is where it is reached, and the only place its name appears.
    let advertised = config["dataPlane"]["public"]["http"]
        .as_object_mut()
        .unwrap()
        .remove("public_url")
        .unwrap();
    assert_eq!(advertised, "https://permguard-data-plane-billing:7443");
    // Otherwise the configuration never names the group: identity is the Host's, from its volume.
    let text = serde_json::to_string(&config).unwrap();
    assert!(!text.contains("billing"), "{text}");
    assert!(!text.contains("host_id"), "{text}");
}

#[test]
fn replicas_of_a_group_share_one_configuration() {
    let rendered = render(TWO_GROUPS);
    let workload = rendered.get("StatefulSet", "permguard-data-plane-billing");
    let volumes = workload["spec"]["template"]["spec"]["volumes"]
        .as_array()
        .unwrap();
    let config = volumes
        .iter()
        .find(|volume| volume["name"] == "config")
        .unwrap();
    assert_eq!(config["configMap"]["name"], "permguard-data-plane-billing");
    // No instance value: the pod template has no per-replica environment or argument.
    let container = &workload["spec"]["template"]["spec"]["containers"][0];
    assert_eq!(container["args"], json!(["/etc/permguard/config.yml"]));
}

#[test]
fn every_group_renders_its_assurance_profile() {
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: lab
      selector: plane/data/tenant/platform/profile/native/zone/lab/*
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: false }
      # A new Host at every start: proved by its SVID, never by a certificate issued before.
      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }
    - name: serving
      selector: plane/data/tenant/platform/profile/native/zone/serving/*
",
    );
    for (group, profile) in [("lab", "development"), ("serving", "production")] {
        let base = format!("permguard-data-plane-{group}");
        assert_eq!(rendered.config(&base)["assurance"]["profile"], profile);
        let kind = if group == "lab" {
            "Deployment"
        } else {
            "StatefulSet"
        };
        let workload = rendered.get(kind, &base);
        assert_eq!(
            pod_labels(workload)["permguard.com/assurance-profile"],
            profile
        );
    }
    // The control plane states its profile too.
    assert_eq!(
        rendered.config("permguard-control-plane")["assurance"]["profile"],
        "production"
    );
}

#[test]
fn a_persistent_group_is_a_statefulset_with_one_claim_template_and_retained_claims() {
    let rendered = render(TWO_GROUPS);
    let workload = rendered.get("StatefulSet", "permguard-data-plane-billing");
    let templates = workload["spec"]["volumeClaimTemplates"].as_array().unwrap();
    assert_eq!(
        templates.len(),
        1,
        "one claim per replica, from one template"
    );
    assert_eq!(templates[0]["metadata"]["name"], "state");
    assert_eq!(
        workload["spec"]["persistentVolumeClaimRetentionPolicy"],
        json!({ "whenScaled": "Retain", "whenDeleted": "Retain" })
    );
    assert_eq!(
        workload["spec"]["serviceName"],
        "permguard-data-plane-billing-headless"
    );
    // Each replica's name reaches its operations surface, never the public port: that is routed
    // by the group's Service to ready replicas alone.
    let headless = rendered.get("Service", "permguard-data-plane-billing-headless");
    assert_eq!(headless["spec"]["clusterIP"], "None");
    let ports: Vec<&Value> = headless["spec"]["ports"]
        .as_array()
        .unwrap()
        .iter()
        .collect();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0]["name"], "telemetry");
    // The state volume is the claim, never an emptyDir beside it.
    let volumes = workload["spec"]["template"]["spec"]["volumes"]
        .as_array()
        .unwrap();
    assert!(volumes.iter().all(|volume| volume["name"] != "state"));
    // The only claims beside the templates are the Authority Plane's and the Control Plane's.
    let claims: Vec<&Value> = rendered
        .all("PersistentVolumeClaim")
        .into_iter()
        .map(|claim| &claim["metadata"]["name"])
        .collect();
    assert_eq!(
        claims,
        ["permguard-authority-plane", "permguard-control-plane"]
    );
}

#[test]
fn read_write_once_pod_from_production_where_the_cluster_supports_it() {
    let modes = |values: &str, kube: &str| {
        let rendered = render_with(values, &["--kube-version", kube]).unwrap();
        rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["volumeClaimTemplates"]
            [0]["spec"]["accessModes"]
            .clone()
    };
    assert_eq!(modes(TWO_GROUPS, "1.31.0"), json!(["ReadWriteOncePod"]));
    // Before the mode is generally available, the exclusive single-node mode.
    assert_eq!(modes(TWO_GROUPS, "1.28.0"), json!(["ReadWriteOnce"]));
    let development = "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { profile: development }
";
    assert_eq!(modes(development, "1.31.0"), json!(["ReadWriteOnce"]));
    // Storage that does not offer it is stated by the group.
    let stated = "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      persistence: { accessModes: [ReadWriteOnce] }
";
    assert_eq!(modes(stated, "1.31.0"), json!(["ReadWriteOnce"]));
}

#[test]
fn a_shared_access_mode_is_refused() {
    for mode in ["ReadWriteMany", "ReadOnlyMany"] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      persistence: {{ accessModes: [{mode}] }}
"
            ),
            "one volume has one writer",
        );
    }
}

#[test]
fn the_prestop_hook_requests_a_drain_inside_one_grace_budget() {
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      shutdown: { timeoutSeconds: 40, drainTimeoutSeconds: 32 }
",
    );
    let pod =
        &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]["spec"];
    let container = &pod["containers"][0];
    // The hook asks for the drain and returns: it runs inside the server's container, which ends
    // with the server.
    assert_eq!(
        container["lifecycle"]["preStop"]["exec"]["command"],
        json!(["/usr/local/bin/permguard", "drain"])
    );
    // One budget: the drain starts when the hook asks, and the grace period is the shutdown's 40
    // seconds plus the signal's.
    assert_eq!(pod["terminationGracePeriodSeconds"], 45);
    let config = rendered.config("permguard-data-plane-billing");
    assert_eq!(config["shutdown"]["timeout"], "40s");
    assert_eq!(config["shutdown"]["drain_timeout"], "32s");
    // The listeners serve through the endpoint's removal, readiness already false, inside the
    // drain: 3 seconds unless the group says otherwise.
    assert_eq!(config["shutdown"]["deregister_delay"], "3s");
}

#[test]
fn a_drain_budget_that_leaves_no_time_to_release_is_refused() {
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      shutdown: { timeoutSeconds: 30, drainTimeoutSeconds: 30 }
",
        "drainTimeoutSeconds",
    );
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      shutdown: { timeoutSeconds: 30, drainTimeoutSeconds: 5, deregisterDelaySeconds: 5 }
",
        "deregisterDelaySeconds (5) is not shorter than shutdown.drainTimeoutSeconds (5)",
    );
}

/// A plane's Deployment over one claim is replaced, never surged: the volume's LOCK admits one
/// writer, so a surge pod would wait on it, never ready, while the old pod waits on the surge to be
/// ready, and the rollout would never end (found by `scripts/chart-cluster-e2e.sh`). Without a
/// claim the Deployment surges as before.
#[test]
fn a_deployment_over_one_claim_is_recreated_and_one_without_rolls() {
    let persisted = render("persistence: { enabled: true }\n");
    for name in ["permguard-authority-plane", "permguard-control-plane"] {
        let strategy = &persisted.get("Deployment", name)["spec"]["strategy"];
        assert_eq!(strategy, &json!({ "type": "Recreate" }), "{name}");
    }
    let stateless = render(
        "persistence: { enabled: false }\nauthorityPlane: { assurance: { profile: development } }\ncontrolPlane: { assurance: { profile: development } }\n",
    );
    for name in ["permguard-authority-plane", "permguard-control-plane"] {
        let strategy = &stateless.get("Deployment", name)["spec"]["strategy"];
        assert_eq!(strategy["type"], "RollingUpdate", "{name}");
        assert_eq!(strategy["rollingUpdate"]["maxSurge"], 1, "{name}");
        assert_eq!(strategy["rollingUpdate"]["maxUnavailable"], 0, "{name}");
    }
}

/// The Platform, Audit and Inventory Plane, each in its own workload.
const SHARED_PLANES: &str = "\
platform: { url: \"\" }
platformPlane:
  enabled: true
  credentials: { host: { secretName: pp-host, key: \"pkcs11:pp-host\" }, platform: { secretName: pp, key: \"pkcs11:pp\" } }
auditPlane:
  enabled: true
  tls: { secretName: audit-tls }
  credentials: { host: { secretName: au-host, key: \"pkcs11:au-host\" }, audit: { secretName: au, key: \"pkcs11:au\" } }
inventoryPlane:
  enabled: true
  tls: { secretName: inventory-tls }
  credentials: { host: { secretName: in-host, key: \"pkcs11:in-host\" }, inventory: { secretName: in, key: \"pkcs11:in\" } }
";

/// Every workload the chart renders over a volume, each Plane's, the all-in-one's and the groups':
/// on one claim and with persistence off, and with a claim per replica.
fn workloads() -> [String; 4] {
    [
        format!("persistence: {{ enabled: true }}\n{SHARED_PLANES}"),
        format!(
            "persistence: {{ enabled: false }}\nauthorityPlane: {{ assurance: {{ profile: development }} }}\ncontrolPlane: {{ assurance: {{ profile: development }} }}\n{}",
            // Under `production` an identity on an `emptyDir` is refused, in every workload.
            SHARED_PLANES.replace(
                "  enabled: true\n",
                "  enabled: true\n  assurance: { profile: development }\n"
            )
        ),
        ALL_IN_ONE
            .replace("PERSISTS", "true")
            .replace("PROFILE", "production"),
        ALL_IN_ONE
            .replace("PERSISTS", "false")
            .replace("PROFILE", "development"),
    ]
}

/// The all-in-one alone, `PERSISTS` and `PROFILE` to fill.
const ALL_IN_ONE: &str = "\
persistence: { enabled: PERSISTS }
allInOne: { enabled: true, tls: { secretName: all-in-one-tls }, assurance: { profile: PROFILE } }
controlPlane: { enabled: false }
dataPlane: { enabled: false }
platform: { url: \"\" }
";

/// Every Deployment that mounts a claim is replaced, never surged, the all-in-one's included: the
/// volume's LOCK admits one writer, and a surge pod would wait on it for ever while the pod it
/// replaces holds it (found running the all-in-one with persistence). One without a claim surges;
/// a StatefulSet keeps its own rolling update, one claim per replica.
#[test]
fn every_deployment_over_a_claim_is_recreated() {
    let mut recreated = Vec::new();
    let mut stateful = 0;
    for values in workloads() {
        let rendered = render(&values);
        for workload in rendered.all("Deployment") {
            let name = workload["metadata"]["name"].as_str().unwrap();
            let claims = workload["spec"]["template"]["spec"]["volumes"]
                .as_array()
                .is_some_and(|volumes| {
                    volumes
                        .iter()
                        .any(|volume| volume.get("persistentVolumeClaim").is_some())
                });
            let strategy = &workload["spec"]["strategy"];
            if claims {
                assert_eq!(strategy, &json!({ "type": "Recreate" }), "{name}");
                recreated.push(name.to_owned());
            } else {
                assert_eq!(
                    strategy,
                    &json!({ "type": "RollingUpdate", "rollingUpdate": { "maxUnavailable": 0, "maxSurge": 1 } }),
                    "{name}"
                );
            }
        }
        for workload in rendered.all("StatefulSet") {
            assert!(workload["spec"].get("strategy").is_none());
            assert_eq!(workload["spec"]["updateStrategy"]["type"], "RollingUpdate");
            stateful += 1;
        }
    }
    assert!(stateful > 0, "a group with a claim per replica");
    for name in [
        "permguard-authority-plane",
        "permguard-control-plane",
        "permguard-platform-plane",
        "permguard-all-in-one",
    ] {
        assert!(
            recreated.iter().any(|seen| seen == name),
            "{name} over its claim: {recreated:?}"
        );
    }
}

/// Every claim the chart makes outlives the workload that mounts it: turned off, rolled back to a
/// revision without it or uninstalled, since it holds its Host's keys, state and trail. A claim Helm
/// makes says so to Helm, and one a StatefulSet makes says so to Kubernetes. Judged from what the
/// workloads mount, over every shape of CI and every workload, so a workload added without it fails
/// here.
#[test]
fn every_claim_of_every_workload_is_kept() {
    let mut mounted = BTreeSet::new();
    let mut judge = |what: &str, rendered: &Rendered| {
        for claim in rendered.all("PersistentVolumeClaim") {
            assert_eq!(
                claim["metadata"]["annotations"]["helm.sh/resource-policy"], "keep",
                "{what}: {claim}"
            );
        }
        for workload in rendered.all("Deployment") {
            let volumes = &workload["spec"]["template"]["spec"]["volumes"];
            for volume in volumes.as_array().into_iter().flatten() {
                if let Some(claim) = volume["persistentVolumeClaim"]["claimName"].as_str() {
                    assert!(
                        rendered.has("PersistentVolumeClaim", claim),
                        "{what}: {claim} is mounted and the chart makes it"
                    );
                    mounted.insert(claim.to_owned());
                }
            }
        }
        for workload in rendered.all("StatefulSet") {
            let name = workload["metadata"]["name"].as_str().unwrap();
            assert_eq!(
                workload["spec"]["persistentVolumeClaimRetentionPolicy"],
                json!({ "whenScaled": "Retain", "whenDeleted": "Retain" }),
                "{what}: {name}"
            );
            mounted.insert(format!("{name}/state"));
        }
    };
    for shape in &ci_shapes() {
        let what = shape.join(" ");
        judge(
            &what,
            &template(shape).unwrap_or_else(|error| panic!("`{what}` renders: {error}")),
        );
    }
    for values in &workloads() {
        judge(values, &render(values));
    }
    let per_replica =
        format!("persistence: {{ enabled: true, perReplica: true }}\n{SHARED_PLANES}");
    judge(&per_replica, &render(&per_replica));
    for workload in [
        "authority-plane",
        "control-plane",
        "platform-plane",
        "audit-plane",
        "inventory-plane",
    ] {
        for claim in [
            format!("permguard-{workload}"),
            format!("permguard-{workload}/state"),
        ] {
            assert!(mounted.contains(&claim), "{claim} is judged: {mounted:?}");
        }
    }
    for claim in ["permguard-all-in-one", "permguard-data-plane-default/state"] {
        assert!(mounted.contains(claim), "{claim} is judged: {mounted:?}");
    }
}

/// What a cluster serves of what the chart renders: the API and its version, and its resources.
const SERVED: [(&str, &[(&str, &str)]); 5] = [
    (
        "v1",
        &[
            ("configmaps", "ConfigMap"),
            ("persistentvolumeclaims", "PersistentVolumeClaim"),
            ("services", "Service"),
            ("serviceaccounts", "ServiceAccount"),
        ],
    ),
    (
        "apps/v1",
        &[
            ("deployments", "Deployment"),
            ("statefulsets", "StatefulSet"),
        ],
    ),
    (
        "networking.k8s.io/v1",
        &[("networkpolicies", "NetworkPolicy")],
    ),
    (
        "policy/v1",
        &[("poddisruptionbudgets", "PodDisruptionBudget")],
    ),
    (
        "autoscaling/v2",
        &[("horizontalpodautoscalers", "HorizontalPodAutoscaler")],
    ),
];

/// An API server that answers what Helm asks of a cluster before it installs: its discovery
/// ([`SERVED`]), and `objects` by their path. It lives as long as the test that asks it.
fn cluster(objects: BTreeMap<String, Value>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut answers = objects;
    answers.extend([
        (
            "/version".to_owned(),
            json!({ "major": "1", "minor": "33", "gitVersion": "v1.33.0" }),
        ),
        (
            "/api".to_owned(),
            json!({ "kind": "APIVersions", "versions": ["v1"] }),
        ),
        (
            "/apis".to_owned(),
            json!({
                "kind": "APIGroupList",
                "apiVersion": "v1",
                "groups": SERVED
                    .iter()
                    .filter_map(|(api, _)| api.split_once('/').map(|(group, version)| (api, group, version)))
                    .map(|(api, group, version)| {
                        let version = json!({ "groupVersion": api, "version": version });
                        json!({ "name": group, "versions": [version], "preferredVersion": version })
                    })
                    .collect::<Vec<_>>(),
            }),
        ),
    ]);
    for (api, resources) in SERVED {
        let root = if api.contains('/') { "/apis" } else { "/api" };
        let resources = resources
            .iter()
            .map(|(name, kind)| json!({ "name": name, "namespaced": true, "kind": kind, "verbs": ["get"] }))
            .collect::<Vec<_>>();
        answers.insert(
            format!("{root}/{api}"),
            json!({ "kind": "APIResourceList", "groupVersion": api, "resources": resources }),
        );
    }
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("a connection");
            let mut lines = BufReader::new(stream.try_clone().expect("the connection")).lines();
            let Some(Ok(request)) = lines.next() else {
                continue;
            };
            // The rest of the head, up to its empty line: a request of Helm's here has no body.
            for line in lines.by_ref() {
                if line.is_ok_and(|line| line.is_empty()) {
                    break;
                }
            }
            let target = request.split(' ').nth(1).unwrap_or_default();
            let (status, body) = match answers.get(target.split('?').next().unwrap_or_default()) {
                Some(body) => ("200 OK", body.clone()),
                None => (
                    "404 Not Found",
                    json!({ "kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404 }),
                ),
            };
            let body = body.to_string();
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

/// [`render_with`] against a cluster that holds `objects`, as `helm install` and `helm upgrade`
/// render; no kubeconfig of the machine is read.
fn render_over(values: &str, objects: BTreeMap<String, Value>) -> Result<Rendered, String> {
    render_of_over(&chart(), values, objects, &[])
}

/// [`render_over`], of the chart in `chart`, with `extra` arguments.
fn render_of_over(
    chart: &Path,
    values: &str,
    objects: BTreeMap<String, Value>,
    extra: &[&str],
) -> Result<Rendered, String> {
    let directory = scratch("kubeconfig");
    let config = directory.join("config");
    std::fs::write(&config, "apiVersion: v1\nkind: Config\n").expect("the kubeconfig is written");
    let server = cluster(objects);
    let mut args = vec![
        "--dry-run=server",
        "--disable-openapi-validation",
        "--kube-apiserver",
        &server,
        "--kubeconfig",
        config.to_str().unwrap(),
    ];
    args.extend(extra);
    let rendered = render_of(chart, values, &args);
    let _ = std::fs::remove_dir_all(&directory);
    rendered
}

/// What a release left behind is taken back by the release of its name and namespace, by the chart
/// and by Helm, whose own check of what exists runs here too. To any other it is refused with the
/// commands that hand it over, where Helm says only that the metadata is not its own.
#[test]
fn what_another_release_kept_is_refused_with_what_to_do() {
    let owned = |path: &str, kind: &str, name: &str, owner: Option<(&str, &str)>| {
        let annotations = owner.map_or_else(
            || json!({}),
            |(release, namespace)| {
                json!({
                    "meta.helm.sh/release-name": release,
                    "meta.helm.sh/release-namespace": namespace,
                })
            },
        );
        BTreeMap::from([(
            format!("/api/v1/namespaces/pg/{path}/{name}"),
            json!({
                "apiVersion": "v1",
                "kind": kind,
                "metadata": {
                    "name": name,
                    "namespace": "pg",
                    "labels": { "app.kubernetes.io/managed-by": "Helm" },
                    "annotations": annotations,
                },
                // The names a release kept, as `names.yaml` writes them.
                "data": { "control-plane": "default", "audit-plane": "default", "inventory-plane": "default" },
            }),
        )])
    };
    let claim = ("persistentvolumeclaims", "PersistentVolumeClaim");
    let names = ("configmaps", "ConfigMap");
    let all_in_one = ALL_IN_ONE
        .replace("PERSISTS", "true")
        .replace("PROFILE", "production");
    let split = format!("persistence: {{ enabled: true }}\n{SHARED_PLANES}");
    for (values, (path, kind), name) in [
        (&split, claim, "permguard-control-plane"),
        (&split, claim, "permguard-platform-plane"),
        (&split, claim, "permguard-audit-plane"),
        (&split, claim, "permguard-inventory-plane"),
        (&all_in_one, claim, "permguard-all-in-one"),
        (&split, names, "permguard-names"),
    ] {
        for (owner, whose) in [
            (
                Some(("older", "pg")),
                "the release older of the namespace pg owns it",
            ),
            (
                Some(("permguard", "other")),
                "the release permguard of the namespace other owns it",
            ),
            (None, "no release owns it"),
        ] {
            let error = render_over(values, owned(path, kind, name, owner))
                .err()
                .unwrap_or_else(|| panic!("{name}, {whose}: refused"));
            let object = format!("{}/{name}", kind.to_lowercase());
            for said in [
                format!("{object} exists in the namespace pg, and {whose}"),
                "fullnameOverride".to_owned(),
                format!(
                    "kubectl --namespace pg annotate --overwrite {object} meta.helm.sh/release-name=permguard meta.helm.sh/release-namespace=pg"
                ),
                format!(
                    "kubectl --namespace pg label --overwrite {object} app.kubernetes.io/managed-by=Helm"
                ),
            ] {
                assert!(error.contains(&said), "{name}, {whose}: {said}: {error}");
            }
        }
        let taken = render_over(values, owned(path, kind, name, Some(("permguard", "pg"))))
            .unwrap_or_else(|error| panic!("{name} is taken back: {error}"));
        assert!(taken.has(kind, name), "{name} is rendered again");
    }
}

/// A StatefulSet's claim templates never change: Kubernetes refuses an update of them, so one that
/// named the chart's version would refuse every upgrade to another. A new StatefulSet's name none,
/// and one that runs already, as a release up to 0.4.4 made it, keeps the labels it was made with.
#[test]
fn an_upgrade_leaves_the_claim_templates_as_they_are() {
    let values = format!(
        "persistence: {{ enabled: true, perReplica: true }}\n{SHARED_PLANES}commonLabels: {{ team: identity }}\n"
    );
    let labels = |workload: &Value| {
        workload["spec"]["volumeClaimTemplates"][0]["metadata"]["labels"]
            .as_object()
            .expect("the claim's labels")
            .clone()
    };
    let fresh = render(&values);
    let stateful = fresh.all("StatefulSet");
    assert_eq!(stateful.len(), 6, "every workload, and the group");
    let mut running = BTreeMap::new();
    for workload in stateful {
        let name = workload["metadata"]["name"].as_str().unwrap();
        let mut made = labels(workload);
        for versioned in ["helm.sh/chart", "app.kubernetes.io/version"] {
            assert!(made.get(versioned).is_none(), "{name}: {made:?}");
        }
        // What an operator finds its claims by.
        assert_eq!(made["app.kubernetes.io/instance"], "permguard", "{name}");
        assert_eq!(made["team"], "identity", "{name}");
        made.insert("helm.sh/chart".to_owned(), json!("permguard-0.4.4"));
        made.insert("app.kubernetes.io/version".to_owned(), json!("0.4.4"));
        made.remove("team");
        let mut live = workload.clone();
        live["spec"]["volumeClaimTemplates"][0]["metadata"]["labels"] = Value::Object(made);
        live["metadata"]["annotations"] = json!({
            "meta.helm.sh/release-name": "permguard",
            "meta.helm.sh/release-namespace": "pg",
        });
        running.insert(
            format!("/apis/apps/v1/namespaces/pg/statefulsets/{name}"),
            live,
        );
    }
    let upgraded = render_over(&values, running.clone())
        .unwrap_or_else(|error| panic!("the upgrade renders: {error}"));
    for (path, live) in &running {
        let name = live["metadata"]["name"].as_str().unwrap();
        assert_eq!(
            upgraded.get("StatefulSet", name)["spec"]["volumeClaimTemplates"],
            live["spec"]["volumeClaimTemplates"],
            "{path}"
        );
    }
}

/// The pod specs a document holds, the drain Job's template of a ConfigMap's `job.json` included:
/// every object that lists `containers`.
fn pod_specs(document: &Value, found: &mut Vec<Value>) {
    match document {
        Value::Object(map) => {
            if map.get("containers").is_some_and(Value::is_array) {
                found.push(document.clone());
            }
            for (key, value) in map {
                match value.as_str() {
                    Some(text) if key.ends_with(".json") => {
                        let embedded: Value = serde_json::from_str(text).expect("the JSON parses");
                        pod_specs(&embedded, found);
                    }
                    _ => pod_specs(value, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| pod_specs(item, found)),
        _ => {}
    }
}

/// No pod the chart renders takes Service links. Under a release named `permguard` every Service
/// is `permguard-<component>`, and Kubernetes would hand each pod `PERMGUARD_<COMPONENT>_PORT` and
/// the like, which the server refuses at start as unknown settings (SEC-058): the release of
/// [`template`] is that one. Each Plane, the all-in-one, a stateful and a stateless group, the drain
/// controller and the drain Job it creates.
#[test]
fn no_pod_takes_service_links_under_a_release_named_permguard() {
    let renders = [
        render_with(
            &verified(SHARED_PLANES),
            &[
                "--set",
                &format!(
                    "platformPlane.digest={DIGEST},auditPlane.digest={DIGEST},inventoryPlane.digest={DIGEST}"
                ),
            ],
        )
        .unwrap_or_else(|error| panic!("the chart renders: {error}")),
        render(&workloads()[2]),
    ];
    let mut seen = Vec::new();
    for rendered in &renders {
        // Every Service is the release's, so every link variable would be a `PERMGUARD_*` one.
        for service in rendered.all("Service") {
            let name = service["metadata"]["name"].as_str().unwrap();
            assert!(name.starts_with("permguard-"), "{name}");
        }
        for document in &rendered.0 {
            let mut pods = Vec::new();
            pod_specs(document, &mut pods);
            for pod in pods {
                let name = format!(
                    "{} {}",
                    document["kind"].as_str().unwrap(),
                    document["metadata"]["name"].as_str().unwrap()
                );
                assert_eq!(pod["enableServiceLinks"], false, "{name}");
                seen.push(name);
            }
        }
    }
    for name in [
        "Deployment permguard-authority-plane",
        "Deployment permguard-control-plane",
        "Deployment permguard-platform-plane",
        "Deployment permguard-audit-plane",
        "Deployment permguard-inventory-plane",
        "StatefulSet permguard-data-plane-billing",
        "Deployment permguard-data-plane-edge",
        "CronJob permguard-data-plane-billing-reclaim",
        "ConfigMap permguard-data-plane-billing-drain-job",
        "Deployment permguard-all-in-one",
    ] {
        assert!(seen.iter().any(|pod| pod == name), "{name}: {seen:#?}");
    }
}

#[test]
fn a_stateless_group_is_a_deployment_only_without_evidence_or_history() {
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: edge
      selector: plane/data/*
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: false }
      # A new Host at every start: proved by its SVID, never by a certificate issued before.
      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }
",
    );
    let workload = rendered.get("Deployment", "permguard-data-plane-edge");
    let volumes = workload["spec"]["template"]["spec"]["volumes"]
        .as_array()
        .unwrap();
    let state = volumes
        .iter()
        .find(|volume| volume["name"] == "state")
        .unwrap();
    assert!(state.get("emptyDir").is_some());
    let log = &rendered.config("permguard-data-plane-edge")["dataPlane"]["decisions"]["log"];
    assert_eq!(
        log["enabled"], "false",
        "discovery says evidence is disabled"
    );
}

#[test]
fn a_required_stream_without_persistent_storage_is_refused() {
    refused(
        "\
dataPlane:
  groups:
    - name: edge
      selector: plane/data/*
      assurance: { profile: development }
      evidence: { mode: required }
      persistence: { enabled: false }
      # A new Host at every start: proved by its SVID, never by a certificate issued before.
      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }
",
        "without persistent storage",
    );
    refused(
        "\
dataPlane:
  groups:
    - name: edge
      selector: plane/data/*
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: false }
      extraConfig:
        credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } }
        dataPlane: { events: { enabled: \"true\" } }
        experimental: { dogwood: { enabled: \"true\" } }
",
        "the temporal interface with ephemeral state",
    );
}

#[test]
fn evidence_modes_follow_the_group_profile() {
    let log = |profile: &str, mode: &str| {
        let rendered = render(&format!(
            "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: {{ profile: {profile} }}
      evidence: {{ mode: {mode} }}
"
        ));
        rendered.config("permguard-data-plane-billing")["dataPlane"]["decisions"]["log"].clone()
    };
    // The decision log's own vocabulary (WP-6.1): `mode`, and `enabled` agreeing with it.
    assert_eq!(
        log("production", "required"),
        json!({ "enabled": "true", "mode": "required" })
    );
    assert_eq!(
        log("development", "disabled"),
        json!({ "enabled": "false", "mode": "disabled" })
    );
    for profile in ["production", "regulated"] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: {{ profile: {profile} }}
      evidence: {{ mode: disabled }}
"
            ),
            "evidence mode",
        );
    }
    // `best-effort` is refused at every profile: the server does not serve it yet.
    for profile in ["development", "production"] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: {{ profile: {profile} }}
      evidence: {{ mode: best-effort }}
"
            ),
            "does not serve",
        );
    }
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      evidence: { mode: unrecorded }
",
        "evidence.mode",
    );
    // The mode has one source: a log the configuration states otherwise is refused.
    for stated in ["on_full: open", "mode: disabled", "enabled: \"false\""] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      extraConfig:
        dataPlane: {{ decisions: {{ log: {{ {stated} }} }} }}
"
            ),
            "two sources",
        );
    }
}

#[test]
fn unsafe_claim_deletion_is_refused() {
    for policy in ["whenScaled", "whenDeleted"] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      persistence: {{ retention: {{ {policy}: Delete }} }}
"
            ),
            "deletion is a separate verified operation",
        );
    }
}

#[test]
fn autoscaling_a_persistent_group_is_refused_without_drain_recovery() {
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      autoscaling: { enabled: true, minReplicas: 2, maxReplicas: 6 }
",
        "drain recovery",
    );
}

#[test]
fn each_group_has_its_own_disruption_budget_and_autoscaler() {
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: front
      selector: plane/data/tenant/platform/profile/native/zone/front/*
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: false }
      # A new Host at every start: proved by its SVID, never by a certificate issued before.
      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }
      autoscaling: { enabled: true, minReplicas: 2, maxReplicas: 9 }
    - name: back
      selector: plane/data/tenant/platform/profile/native/zone/back/*
      replicas: 4
      podDisruptionBudget: { budget: minAvailable, value: 3 }
",
    );
    let hpa = rendered.get("HorizontalPodAutoscaler", "permguard-data-plane-front");
    assert_eq!(hpa["spec"]["scaleTargetRef"]["kind"], "Deployment");
    assert_eq!(
        hpa["spec"]["scaleTargetRef"]["name"],
        "permguard-data-plane-front"
    );
    assert_eq!(hpa["spec"]["maxReplicas"], 9);
    assert!(!rendered.has("HorizontalPodAutoscaler", "permguard-data-plane-back"));
    // An autoscaled workload leaves the replica count to the autoscaler.
    assert!(
        rendered.get("Deployment", "permguard-data-plane-front")["spec"]
            .get("replicas")
            .is_none()
    );
    assert_eq!(
        rendered.get("PodDisruptionBudget", "permguard-data-plane-back")["spec"]["minAvailable"],
        3
    );
    assert_eq!(
        rendered.get("PodDisruptionBudget", "permguard-data-plane-front")["spec"]["maxUnavailable"],
        1
    );
}

#[test]
fn every_group_has_distinct_probes_and_spreads_its_replicas() {
    let rendered = render(TWO_GROUPS);
    let workload = rendered.get("StatefulSet", "permguard-data-plane-billing");
    let container = &workload["spec"]["template"]["spec"]["containers"][0];
    for probe in ["startupProbe", "readinessProbe", "livenessProbe"] {
        assert!(container.get(probe).is_some(), "{probe}");
    }
    assert_ne!(container["readinessProbe"], container["livenessProbe"]);
    let anti = &workload["spec"]["template"]["spec"]["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"]
        [0]["podAffinityTerm"]["labelSelector"]["matchLabels"];
    assert_eq!(anti["permguard.com/group"], "billing");
}

#[test]
fn the_membership_manifest_names_exactly_the_group_selector_and_its_tasks() {
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing/*
      tasks:
        - type: policy.mirror
          selector: plane/control/tenant/platform/profile/native/zone/billing/ledger/main
",
    );
    let membership = rendered.get("ConfigMap", "permguard-data-plane-billing-membership");
    assert_eq!(
        membership["data"]["data.selector"],
        "plane/data/tenant/platform/profile/native/zone/billing/*"
    );
    assert_eq!(
        membership["data"]["control.selector"],
        "plane/control/tenant/platform/profile/native/zone/billing/*"
    );
    assert_eq!(membership["data"]["min_assurance"], "production");
    let mut tasks: Vec<Value> = Vec::new();
    for kind in ["control", "data"] {
        let held: Value = serde_json::from_str(
            membership["data"][format!("{kind}.tasks.json")]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        tasks.extend(held.as_array().unwrap().iter().cloned());
    }
    let tasks = Value::Array(tasks);
    let by_type: BTreeMap<String, &Value> = tasks
        .as_array()
        .unwrap()
        .iter()
        .map(|task| (task["type"].as_str().unwrap().to_owned(), task))
        .collect();
    assert_eq!(
        by_type.keys().cloned().collect::<Vec<_>>(),
        ["decisions.ship", "policy.mirror"],
        "required evidence ships decisions; no temporal history, no events"
    );
    let mirror = by_type["policy.mirror"];
    assert_eq!(
        mirror["selector"],
        "plane/control/tenant/platform/profile/native/zone/billing/ledger/main"
    );
    assert_eq!(mirror["provider_role"], "coordinator");
    assert_eq!(mirror["consumer_role"], "member");
    assert_eq!(mirror["version"], 1);
    assert_eq!(mirror["resource_types"], json!(["policy"]));
    let ship = by_type["decisions.ship"];
    assert_eq!(
        ship["selector"],
        "plane/data/tenant/platform/profile/native/zone/billing/*"
    );
    assert_eq!(ship["provider_role"], "member");
    assert_eq!(ship["consumer_role"], "coordinator");
    assert_eq!(ship["required"], true);
    assert_eq!(
        ship["limits"],
        json!({
            "max_body_bytes": 1_048_576,
            "max_concurrency": 4,
            "max_rate_per_minute": 600,
            "max_batch_records": 1000,
            "retention_seconds": 86_400
        })
    );
    // The task contract fields, and nothing else.
    for task in tasks.as_array().unwrap() {
        let mut keys: Vec<&str> = task
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "assurance_requirements",
                "consumer_role",
                "limits",
                "provider_role",
                "required",
                "resource_types",
                "selector",
                "task_id",
                "type",
                "version"
            ]
        );
    }
}

#[test]
fn a_temporal_group_ships_its_events() {
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: history
      selector: plane/data/*
      replicas: 1
      extraConfig:
        dataPlane: { events: { enabled: \"true\" } }
        experimental: { dogwood: { enabled: \"true\" } }
",
    );
    let membership = rendered.get("ConfigMap", "permguard-data-plane-history-membership");
    let tasks = membership["data"]["data.tasks.json"].as_str().unwrap();
    assert!(tasks.contains("\"events.ship\""), "{tasks}");
}

#[test]
fn a_temporal_group_replicates_only_with_a_declared_shared_consistency() {
    let temporal = |replicas: u32, pull: &str| {
        format!(
            "\
dataPlane:
  groups:
    - name: history
      selector: plane/data/*
      replicas: {replicas}
      extraConfig:
        dataPlane: {{ events: {{ enabled: \"true\"{pull} }} }}
        experimental: {{ dogwood: {{ enabled: \"true\" }} }}
"
        )
    };
    refused(&temporal(3, ""), "declared shared consistency");
    refused(
        &temporal(3, ", pull: { mode: local }"),
        "declared shared consistency",
    );
    let rendered = render(&temporal(
        3,
        ", pull: { mode: shared-eventual, ledgers: [{ zone: 0f8e2a10-2c4b-4d7e-9a61-3b5c7d9e1f20, ledger: 7a1c3e5f-9b2d-4f6a-8c0e-1d3f5a7b9c2e }] }",
    ));
    let workload = rendered.get("StatefulSet", "permguard-data-plane-history");
    assert_eq!(
        workload["spec"]["replicas"], 3,
        "history never forces one replica"
    );
    // A single temporal replica needs no declaration.
    render(&temporal(1, ""));
}

#[test]
fn duplicate_group_names_are_refused() {
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/a/*
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/b/*
",
        "duplicate group name",
    );
    for name in ["Billing", "-billing", "billing_eu", ""] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: \"{name}\"
      selector: plane/data/*
"
            ),
            "is not a group name",
        );
    }
    refused(
        "\
dataPlane:
  groups:
    - name: a-group-name-long-enough-to-overflow-the-statefulset-name
      selector: plane/data/*
",
        "too long",
    );
}

#[test]
fn overlapping_group_selectors_are_refused() {
    for (first, second) in [
        (
            "plane/data/*",
            "plane/data/tenant/platform/profile/native/zone/people/*",
        ),
        (
            "plane/data/tenant/platform/profile/native/zone/people/*",
            "plane/data/tenant/platform/profile/native/zone/people/ledger/main",
        ),
        (
            "plane/data/tenant/platform/profile/native/zone/people",
            "plane/data/tenant/platform/profile/native/zone/people",
        ),
        (
            "plane/data/tenant/platform/profile/native/zone/people/ledger/main",
            "plane/data/tenant/platform/profile/native/zone/people/*",
        ),
    ] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: first
      selector: {first}
    - name: second
      selector: {second}
"
            ),
            "overlap",
        );
    }
    // A node without `/*` and its descendants are disjoint: the exact form covers the node alone.
    render(
        "\
dataPlane:
  groups:
    - name: first
      selector: plane/data/tenant/platform/profile/native/zone/people
    - name: second
      selector: plane/data/tenant/platform/profile/native/zone/people/ledger/main
",
    );
}

#[test]
fn a_task_selector_wider_than_its_group_is_refused() {
    for task in [
        "plane/control/*",
        "plane/control/tenant/platform/profile/native/zone/billing",
        "plane/control/tenant/platform/profile/native/zone/other/*",
    ] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing/ledger/main
      tasks:
        - type: policy.mirror
          selector: {task}
"
            ),
            "wider than its membership",
        );
    }
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      tasks:
        - type: policy.push
",
        "is not a membership task",
    );
}

#[test]
fn a_selector_outside_the_data_plane_is_refused() {
    for selector in [
        "host",
        "host/*",
        "plane/control/*",
        "plane/control/tenant/platform/profile/native/zone/acme",
    ] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: \"{selector}\"
"
            ),
            "outside the data plane",
        );
    }
}

#[test]
fn a_malformed_group_selector_is_refused() {
    for selector in [
        "plane/data/tenant/platform/profile/native/zone/*/ledger/main",
        "plane/data/ledger/main",
        "plane/data/tenant/platform/profile/native/zone/a b",
        "plane/data/tenant/platform/profile/native/zone//*",
        "",
    ] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: \"{selector}\"
"
            ),
            "is not a selector",
        );
    }
}

const PKCS11: &str = "
      assurance:
        profile: regulated
        custody:
          provider: pkcs11
          pkcs11: { module: /usr/lib/softhsm/libsofthsm2.so, tokenLabel: permguard, pinRef: hsm-pin }
";

#[test]
fn a_regulated_group_without_hsm_or_kms_custody_is_refused() {
    let group = |assurance: &str| {
        format!(
            "\
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*
{assurance}"
        )
    };
    refused(
        &group("      assurance: { profile: regulated }\n"),
        "HSM or KMS",
    );
    refused(
        &group("      assurance: { profile: regulated, custody: { provider: file } }\n"),
        "HSM or KMS",
    );
    refused(
        &group("      assurance: { profile: regulated, custody: { provider: pkcs11 } }\n"),
        "pkcs11.module, pkcs11.tokenLabel and pkcs11.pinRef",
    );
    refused(
        &group(
            "      assurance: { profile: regulated, custody: { provider: pkcs11, pkcs11: { module: /m.so, pinRef: p } } }\n",
        ),
        "pkcs11.tokenLabel",
    );
    refused(
        &group(
            "      assurance: { profile: regulated, custody: { provider: kms, kms: { address: https://vault:8200 } } }\n",
        ),
        "kms.tokenRef",
    );
    refused(
        &group(
            "      assurance: { profile: regulated, custody: { provider: kms, kms: { address: http://vault:8200, tokenRef: t } } }\n",
        ),
        "`https://`",
    );
    // A ring overridden below the Host's custody is refused the same way.
    refused(
        &group(
            "      assurance:\n        profile: regulated\n        custody:\n          provider: pkcs11\n          pkcs11: { module: /m.so, tokenLabel: t, pinRef: p }\n          operations: file\n",
        ),
        "host.operations",
    );
    // Stated through the environment instead of the values, it is still read.
    refused(
        &format!(
            "{}      extraEnv: [{{ name: PERMGUARD_KEYS_IDENTITY_CUSTODY, value: file }}]\n",
            group(PKCS11)
        ),
        "host.identity",
    );
    // Iteration 06, D11: the credential rings take the Host's custody, so a Host custody of
    // `file` is refused even when the identity and operations rings are in a token.
    refused(
        &group(
            "      assurance:\n        profile: regulated\n        custody:\n          provider: file\n          identity: pkcs11\n          operations: pkcs11\n          pkcs11: { module: /m.so, tokenLabel: t, pinRef: p }\n",
        ),
        "`data.attest`",
    );
}

/// The Authority Plane's `authority.tokens` ring follows the same rule, on the workload that runs it
/// only: a data plane group opens no such ring, and its custody is not asked for there.
#[test]
fn a_regulated_authority_plane_keeps_authority_tokens_in_hsm_or_kms() {
    refused(
        "\
authorityPlane:
  assurance:
    profile: regulated
    custody:
      provider: pkcs11
      pkcs11: { module: /m.so, tokenLabel: t, pinRef: p }
      tokens: file
",
        "authority.tokens",
    );
    refused(
        "\
authorityPlane:
  assurance:
    profile: regulated
    custody:
      provider: pkcs11
      pkcs11: { module: /m.so, tokenLabel: t, pinRef: p }
  extraEnv: [{ name: PERMGUARD_KEYS_TOKENS_CUSTODY, value: file }]
",
        "authority.tokens",
    );
    // A data plane group with the same values renders: it holds no token ring.
    render_verified(&format!(
        "\
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*{PKCS11}      extraEnv: [{{ name: PERMGUARD_KEYS_TOKENS_CUSTODY, value: file }}]
"
    ));
}

#[test]
fn a_regulated_group_with_pkcs11_or_kms_custody_renders() {
    let rendered = render_verified(&format!(
        "\
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*{PKCS11}"
    ));
    let config = rendered.config("permguard-data-plane-vault");
    assert_eq!(config["assurance"]["profile"], "regulated");
    assert_eq!(config["operations"]["keys"]["custody"], "pkcs11");
    assert_eq!(
        config["operations"]["keys"]["pkcs11"],
        json!({
            "module": "/usr/lib/softhsm/libsofthsm2.so",
            "token_label": "permguard",
            "pin_ref": "hsm-pin"
        })
    );
    let rendered = render_verified(
        "\
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*
      assurance:
        profile: regulated
        custody:
          provider: kms
          identity: kms
          operations: pkcs11
          kms: { address: \"https://vault:8200\", tokenRef: vault-token }
          pkcs11: { module: /usr/lib/softhsm/libsofthsm2.so, tokenLabel: permguard, pinRef: hsm-pin }
",
    );
    let keys = &rendered.config("permguard-data-plane-vault")["operations"]["keys"];
    assert_eq!(keys["rings"]["host.identity"]["custody"], "kms");
    assert_eq!(keys["rings"]["host.operations"]["custody"], "pkcs11");
    assert_eq!(keys["kms"]["token_ref"], "vault-token");
    // TS-4: `host.operations` opens a decision stream's run while the decision waits, and a remote
    // KMS is not allowed on the decision path: a Data Plane that records evidence refuses it.
    refused(
        "\
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*
      assurance:
        profile: regulated
        custody:
          provider: file
          identity: kms
          operations: kms
          kms: { address: \"https://vault:8200\", tokenRef: vault-token }
",
        "decision path",
    );
    // The all-in-one records decisions through its configuration, and is refused the same way.
    refused(
        "\
allInOne:
  enabled: true
  tls: { secretName: aio-tls }
  persistence: { enabled: true }
  assurance:
    profile: production
    custody:
      provider: file
      operations: kms
      kms: { address: \"https://vault:8200\", tokenRef: vault-token }
  extraConfig: { dataPlane: { decisions: { log: { enabled: \"true\" } } } }
controlPlane: { enabled: false }
dataPlane: { enabled: false }
",
        "decision path",
    );
}

#[test]
fn a_regulated_group_refuses_tls_relaxations_and_lesser_evidence() {
    let regulated = |extra: &str| {
        let tls = if extra.contains("TERMINATED") {
            "  tls: { secretName: \"\", terminatedUpstream: true, trustedProxies: [10.0.0.0/8] }\n"
        } else {
            ""
        };
        format!(
            "\
dataPlane:
{tls}  groups:
    - name: vault
      selector: plane/data/*{PKCS11}{extra}"
        )
    };
    refused(&regulated("      # TERMINATED\n"), "terminated upstream");
    refused(
        &regulated("      extraConfig: { tls: { min_version: \"1.2\" } }\n"),
        "TLS 1.3 only",
    );
    refused(
        &regulated(
            "      extraEnv: [{ name: PERMGUARD_PUBLIC_HTTP_TLS_MIN_VERSION, value: v1.2 }]\n",
        ),
        "TLS 1.3 only",
    );
    refused(
        &regulated("      extraConfig: { experimental: { dogwood: { enabled: \"true\" } } }\n"),
        "experimental",
    );
}

#[test]
fn development_custody_in_a_production_group_is_refused() {
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { custody: { provider: development } }
",
        "development` custody",
    );
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      extraConfig: { operations: { keys: { custody: development } } }
",
        "development` custody",
    );
    // The control plane is held to the same rule.
    refused(
        "\
controlPlane:
  extraConfig: { operations: { keys: { custody: development } } }
",
        "development` custody",
    );
    // Where the profile is `development`, it is what it is for.
    render(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { profile: development, custody: { provider: development } }
",
    );
}

#[test]
fn an_unknown_profile_is_refused() {
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { profile: strict }
",
        "is not an assurance profile",
    );
}

#[test]
fn the_legacy_single_group_translates_into_groups_zero() {
    let rendered = render(
        "\
dataPlane:
  replicaCount: 2
  podDisruptionBudget: { budget: minAvailable, value: 1 }
",
    );
    let workload = rendered.get("StatefulSet", "permguard-data-plane-default");
    assert_eq!(workload["spec"]["replicas"], 2);
    assert_eq!(labels(workload)["permguard.com/group"], "default");
    let membership = rendered.get("ConfigMap", "permguard-data-plane-default-membership");
    assert_eq!(membership["data"]["data.selector"], "plane/data/*");
    assert_eq!(membership["data"]["control.selector"], "plane/control/*");
    assert_eq!(
        rendered.get("PodDisruptionBudget", "permguard-data-plane-default")["spec"]["minAvailable"],
        1
    );
    // The shipped defaults are the same single group.
    let defaults = render("{}\n");
    assert_eq!(
        defaults.get("StatefulSet", "permguard-data-plane-default")["spec"]["replicas"],
        3
    );
    assert_eq!(defaults.all("StatefulSet").len(), 1);
}

#[test]
fn legacy_values_beside_groups_are_refused() {
    for legacy in [
        "replicaCount: 2",
        "autoscaling: { enabled: false }",
        "persistence: { enabled: true }",
        "podDisruptionBudget: { enabled: true }",
    ] {
        refused(
            &format!(
                "\
dataPlane:
  {legacy}
  groups:
    - name: billing
      selector: plane/data/*
"
            ),
            "two sources of truth",
        );
    }
}

#[test]
fn no_rendered_object_terminates_a_peer_session() {
    let rendered = render(TWO_GROUPS);
    // No Ingress, no Gateway, no mesh object that could terminate TLS in front of a Host.
    for kind in [
        "Ingress",
        "Gateway",
        "HTTPRoute",
        "TLSRoute",
        "VirtualService",
    ] {
        assert!(rendered.all(kind).is_empty(), "{kind}");
    }
    // Services pass TCP through.
    for service in rendered.all("Service") {
        for port in service["spec"]["ports"].as_array().unwrap() {
            assert_eq!(port["protocol"], "TCP", "{service}");
        }
    }
}

#[test]
fn the_shipped_values_files_render() {
    let production = std::fs::read_to_string(chart().join("values-production.yaml")).unwrap();
    // The production baseline verifies images (TD-4): it renders once a deployment names the
    // verifier and the digests, as `ci/image-verification.yaml` does with placeholders.
    let error = render_with_no_ring(&production, &[])
        .err()
        .expect("refused as it ships");
    assert!(
        error.contains("imageVerification.verifier.image"),
        "{error}"
    );
    let filled = chart().join("ci/image-verification.yaml");
    // With the signing rings of every Host it states itself (D-054).
    let rendered = render_with_no_ring(&production, &["-f", filled.to_str().unwrap()])
        .unwrap_or_else(|error| panic!("the filled baseline renders: {error}"));
    let groups = rendered.all("StatefulSet");
    assert!(!groups.is_empty());
    for workload in groups {
        assert_eq!(
            workload["spec"]["persistentVolumeClaimRetentionPolicy"]["whenScaled"],
            "Retain"
        );
        let pod = &workload["spec"]["template"]["spec"];
        assert_eq!(pod["initContainers"][0]["name"], "verify-image");
    }
}

/// Placeholder digests, as a deployment states them (TD-4).
const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

fn verified(extra: &str) -> String {
    format!(
        "\
imageVerification:
  enabled: true
  verifier: {{ image: \"registry.example/verifier@{DIGEST}\" }}
  tokenSecret: {{ name: gh-token }}
cli: {{ digest: \"{DIGEST}\" }}
authorityPlane:
  digest: \"{DIGEST}\"
controlPlane:
  digest: \"{DIGEST}\"
  hostListener: {{ enabled: true, tls: {{ secretName: control-plane-host }} }}
dataPlane:
  digest: \"{DIGEST}\"
  hostListener: {{ enabled: true, tls: {{ secretName: data-plane-host }} }}
  drainController: {{ enabled: true, digest: \"{DIGEST}\", credential: {{ secretName: reclaim-key }}, tls: {{ secretName: reclaim-ca }} }}
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing/*
    - name: edge
      selector: plane/data/tenant/platform/profile/native/zone/edge/*
      assurance: {{ profile: development }}
      evidence: {{ mode: disabled }}
      persistence: {{ enabled: false }}
      extraConfig: {{ credential: {{ spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\" }} }} }}
{extra}"
    )
}

/// Asserts `pod` starts with the verifier, which verifies the image every other container runs,
/// by digest, under the release's provenance policy.
fn starts_verified(what: &str, pod: &Value) {
    let init = pod["initContainers"].as_array().expect("init containers");
    let verify = &init[0];
    assert_eq!(verify["name"], "verify-image", "{what}");
    assert_eq!(
        verify["image"],
        format!("registry.example/verifier@{DIGEST}"),
        "{what}"
    );
    let image = pod["containers"][0]["image"].as_str().expect("an image");
    assert!(image.ends_with(&format!("@{DIGEST}")), "{what}: {image}");
    for other in init
        .iter()
        .skip(1)
        .filter(|container| {
            !["verify-cli", "identity"].contains(&container["name"].as_str().unwrap())
        })
        .chain(pod["containers"].as_array().unwrap())
    {
        assert_eq!(
            other["image"], image,
            "{what}: every Permguard container runs it"
        );
    }
    // The command line that makes the identity (TS-10) is verified too, right before it runs.
    if let Some(at) = init
        .iter()
        .position(|container| container["name"] == "identity")
    {
        let cli = format!("docker.io/permguard/cli@{DIGEST}");
        assert_eq!(init[at]["image"], cli, "{what}");
        assert_eq!(init[at - 1]["name"], "verify-cli", "{what}");
        assert_eq!(init[at - 1]["args"][2], format!("oci://{cli}"), "{what}");
    }
    assert_eq!(
        verify["args"],
        json!([
            // gh's own command: another word is no command, and the verifier would refuse every image.
            "attestation", // `gh attestation verify`
            "verify",
            format!("oci://{image}"),
            "--repo",
            "permguard/permguard",
            "--signer-workflow",
            "permguard/permguard/.github/workflows/release-build.yml",
            "--source-ref",
            format!("refs/tags/v{}", app_version()),
            "--deny-self-hosted-runners"
        ]),
        "{what}"
    );
    assert_eq!(
        verify["env"][0],
        json!({ "name": "GH_TOKEN", "valueFrom": { "secretKeyRef": { "name": "gh-token", "key": "token" } } }),
        "{what}: the token from its Secret"
    );
    assert_eq!(
        verify["securityContext"]["readOnlyRootFilesystem"], true,
        "{what}"
    );
    assert!(
        pod["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|volume| volume["name"] == "verify-image-home"),
        "{what}: the verifier's home"
    );
}

#[test]
fn image_verification_runs_first_in_every_permguard_pod_on_the_digest_it_runs() {
    let rendered = render(&verified(""));
    starts_verified(
        "authority plane",
        &rendered.get("Deployment", "permguard-authority-plane")["spec"]["template"]["spec"],
    );
    starts_verified(
        "control plane",
        &rendered.get("Deployment", "permguard-control-plane")["spec"]["template"]["spec"],
    );
    starts_verified(
        "stateful group",
        &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]["spec"],
    );
    starts_verified(
        "stateless group",
        &rendered.get("Deployment", "permguard-data-plane-edge")["spec"]["template"]["spec"],
    );
    starts_verified(
        "drain controller",
        &rendered.get("CronJob", "permguard-data-plane-billing-reclaim")["spec"]["jobTemplate"]["spec"]
            ["template"]["spec"],
    );
    let template =
        rendered.get("ConfigMap", "permguard-data-plane-billing-drain-job")["data"]["job.json"]
            .as_str()
            .unwrap()
            .replace("__CLAIM__", "state-permguard-data-plane-billing-2")
            .replace("__JOB__", "permguard-data-plane-billing-drain-2")
            .replace("__ORDINAL__", "2");
    let job: Value = serde_json::from_str(&template).expect("the template is JSON");
    starts_verified("drain Job", &job["spec"]["template"]["spec"]);
    // The claim follows the verification, never precedes it.
    let stateful =
        &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]["spec"];
    assert_eq!(stateful["initContainers"][1]["name"], "claim");

    let all_in_one = render(&format!(
        "\
imageVerification:
  enabled: true
  verifier: {{ image: \"registry.example/verifier@{DIGEST}\" }}
  tokenSecret: {{ name: gh-token }}
cli: {{ digest: \"{DIGEST}\" }}
allInOne: {{ enabled: true, digest: \"{DIGEST}\", tls: {{ secretName: aio-tls }} }}
controlPlane: {{ enabled: false }}
dataPlane: {{ enabled: false }}
"
    ));
    starts_verified(
        "all-in-one",
        &all_in_one.get("Deployment", "permguard-all-in-one")["spec"]["template"]["spec"],
    );
}

#[test]
fn image_verification_is_off_by_default_and_changes_nothing() {
    let rendered = render("");
    for kind in ["Deployment", "StatefulSet"] {
        for workload in rendered.all(kind) {
            let pod = &workload["spec"]["template"]["spec"];
            let names: Vec<&Value> = pod["initContainers"]
                .as_array()
                .map(|init| init.iter().map(|container| &container["name"]).collect())
                .unwrap_or_default();
            assert!(!names.contains(&&json!("verify-image")), "{names:?}");
            let image = pod["containers"][0]["image"].as_str().unwrap();
            assert!(image.ends_with(&format!(":{}", app_version())), "{image}");
        }
    }
}

#[test]
fn image_verification_refuses_a_tag_an_unpinned_verifier_or_no_token() {
    // A component without its digest: a tag resolved later is not what was verified.
    for component in [
        "authorityPlane",
        "controlPlane",
        "dataPlane",
        "dataPlane.drainController",
    ] {
        let values = verified("").replace(
            &match component {
                "authorityPlane" => format!("authorityPlane:\n  digest: \"{DIGEST}\"\n"),
                "controlPlane" => format!("controlPlane:\n  digest: \"{DIGEST}\"\n"),
                "dataPlane" => format!("dataPlane:\n  digest: \"{DIGEST}\"\n"),
                _ => format!("enabled: true, digest: \"{DIGEST}\","),
            },
            &match component {
                "authorityPlane" => "authorityPlane: {}\n".to_owned(),
                "controlPlane" => "controlPlane:\n".to_owned(),
                "dataPlane" => "dataPlane:\n".to_owned(),
                _ => "enabled: true,".to_owned(),
            },
        );
        assert_ne!(values, verified(""), "{component}");
        refused(&values, &format!("{component}.digest is \"\""));
    }
    // The command line an `identity` container runs, from `production` (TS-10).
    refused(
        &verified("").replace(&format!("cli: {{ digest: \"{DIGEST}\" }}\n"), ""),
        "cli.digest is \"\"",
    );
    refused(
        &verified("").replace(&format!("verifier@{DIGEST}"), "verifier:2.98.0"),
        "name the verifier by digest",
    );
    refused(
        &verified("").replace(
            "tokenSecret: { name: gh-token }",
            "tokenSecret: { name: \"\" }",
        ),
        "imageVerification.tokenSecret.name is empty",
    );
    refused(
        &verified("").replace(
            &format!("controlPlane:\n  digest: \"{DIGEST}\""),
            "controlPlane:\n  digest: latest",
        ),
        "controlPlane.digest is \"latest\"",
    );
}

#[test]
fn a_regulated_workload_runs_only_verified_images() {
    let group = format!(
        "\
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*{PKCS11}"
    );
    refused(
        &group,
        "the `regulated` profile runs only images verified before start",
    );
    let rendered = render_verified(&group);
    let pod =
        &rendered.get("StatefulSet", "permguard-data-plane-vault")["spec"]["template"]["spec"];
    assert_eq!(pod["initContainers"][0]["name"], "verify-image");
}

#[test]
fn the_blueprint_group_example_renders_as_written() {
    // The example of `11-architecture-deployment-conformance.md`, with selectors in the grammar
    // the Host reads (the example's `…/ledger/*` is no selector: see the blueprint question).
    // `autoscaling: { minReplicas, maxReplicas }` turns autoscaling on, and a group that keeps a
    // volume cannot autoscale before drain recovery: the example's second group is refused today.
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/018f/*
      replicas: 3
      service: { enabled: true }
      evidence: { mode: required }
      assurance: { profile: production }
      persistence: { enabled: true, retainOnScaleDown: true }
    - name: people
      selector: plane/data/tenant/platform/profile/native/zone/0190/*
      autoscaling: { minReplicas: 2, maxReplicas: 10 }
      evidence: { mode: required }
      assurance: { profile: production }
      persistence: { enabled: true, retainOnScaleDown: true }
",
        "drain recovery",
    );
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/018f/*
      replicas: 3
      persistence: { enabled: true, retainOnScaleDown: true }
    - name: edge
      selector: plane/data/tenant/platform/profile/native/zone/0190/*
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: false }
      # A new Host at every start: proved by its SVID, never by a certificate issued before.
      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }
      autoscaling: { minReplicas: 2, maxReplicas: 10 }
",
    );
    assert_eq!(
        rendered.get("HorizontalPodAutoscaler", "permguard-data-plane-edge")["spec"]["maxReplicas"],
        10
    );
    // `enabled: false` keeps it off whatever the bounds say.
    let off = render(
        "\
dataPlane:
  groups:
    - name: edge
      selector: plane/data/*
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: false }
      # A new Host at every start: proved by its SVID, never by a certificate issued before.
      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }
      autoscaling: { enabled: false, minReplicas: 2, maxReplicas: 10 }
",
    );
    assert!(off.all("HorizontalPodAutoscaler").is_empty());
    // The blueprint's `…/ledger/*` is refused as the Host refuses it.
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/018f/ledger/*
",
        "is not a selector",
    );
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      persistence: { retainOnScaleDown: false }
",
        "retainOnScaleDown",
    );
}

#[test]
fn a_key_a_group_does_not_know_is_refused() {
    refused_as_unknown(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      replica: 3
",
        "replica",
    );
    refused_as_unknown(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      persistence: { retainOnScaledown: true }
",
        "retainOnScaledown",
    );
}

#[test]
fn the_legacy_service_translates_and_is_refused_beside_groups() {
    let rendered = render("dataPlane:\n  service: { type: NodePort }\n");
    assert_eq!(
        rendered.get("Service", "permguard-data-plane-default")["spec"]["type"],
        "NodePort"
    );
    refused(
        "\
dataPlane:
  service: { type: NodePort }
  groups:
    - name: billing
      selector: plane/data/*
",
        "two sources of truth",
    );
}

#[test]
fn custody_references_are_checked_at_every_profile() {
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { custody: { provider: pkcs11 } }
",
        "pkcs11.module",
    );
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { custody: { identity: kms } }
",
        "kms.address and kms.tokenRef",
    );
    // Two sources of one custody are refused rather than one silently winning.
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { custody: { provider: file } }
      extraConfig: { operations: { keys: { custody: pkcs11 } } }
",
        "two sources of the same custody",
    );
}

/// BUG-0488: the server refuses development mode from `production` up, and so does the chart.
#[test]
fn a_production_host_is_not_served_in_development_mode() {
    refused(
        "developmentMode: true\nauthorityPlane: { assurance: { profile: development } }\ncontrolPlane: { assurance: { profile: development } }\n",
        "the `production` profile is not served in developmentMode",
    );
}

#[test]
fn a_regulated_host_is_not_served_in_development_mode() {
    refused(
        &format!(
            "\
developmentMode: true
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*{PKCS11}"
        ),
        "not served in developmentMode",
    );
}

#[test]
fn an_unquoted_tls_minimum_is_read_too() {
    refused(
        &format!(
            "\
dataPlane:
  groups:
    - name: vault
      selector: plane/data/*{PKCS11}      extraConfig: {{ tls: {{ min_version: 1.2 }} }}
"
        ),
        "TLS 1.3 only",
    );
}

#[test]
fn a_descending_task_under_an_exact_membership_is_wider() {
    // The membership covers the zone node alone; a task over everything below it is wider.
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing
      tasks:
        - type: policy.mirror
          selector: plane/control/tenant/platform/profile/native/zone/billing/*
",
        "wider than its membership",
    );
    render(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing
      tasks:
        - type: policy.mirror
          selector: plane/control/tenant/platform/profile/native/zone/billing
",
    );
}

#[test]
fn development_custody_of_one_ring_is_refused_above_development() {
    for ring in ["identity", "operations"] {
        refused(
            &format!(
                "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: {{ custody: {{ {ring}: development }} }}
"
            ),
            "development` custody",
        );
    }
}

#[test]
fn a_group_states_its_own_network_peers() {
    let rendered = render(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing/*
      networkPolicy:
        public: { from: [{ podSelector: { matchLabels: { app: billing-pep } } }] }
        telemetry: { from: [{ namespaceSelector: { matchLabels: { team: billing-ops } } }] }
    - name: people
      selector: plane/data/tenant/platform/profile/native/zone/people/*
",
    );
    let billing = &rendered.get("NetworkPolicy", "permguard-data-plane-billing")["spec"]["ingress"];
    assert_eq!(
        billing[0]["from"],
        json!([{ "podSelector": { "matchLabels": { "app": "billing-pep" } } }])
    );
    assert_eq!(
        billing[1]["from"],
        json!([{ "namespaceSelector": { "matchLabels": { "team": "billing-ops" } } }])
    );
    // The other group keeps the chart-wide peers: any.
    let people = &rendered.get("NetworkPolicy", "permguard-data-plane-people")["spec"]["ingress"];
    assert!(people[0].get("from").is_none() && people[1].get("from").is_none());
}

/// The values the drain controller needs (TD-2): the Operations APIs, the controller's key file
/// and the authority it verifies the coordinator's Operations API against; the Authority Plane is
/// the one the Platform Plane names (`platform`, in the base values).
const CONTROLLER: &str = "\
controlPlane:
  hostListener: { enabled: true, tls: { secretName: control-plane-host } }
dataPlane:
  hostListener: { enabled: true, tls: { secretName: data-plane-host } }
  drainController: { enabled: true, credential: { secretName: reclaim-key }, tls: { secretName: reclaim-ca } }
";

fn with_controller(groups: &str) -> String {
    format!("{CONTROLLER}{groups}")
}

const AUTOSCALED: &str = "  groups:
    - name: billing
      selector: plane/data/*
      autoscaling: { minReplicas: 2, maxReplicas: 6 }
      persistence:
        storageClass: csi-qualified
        takeover: { qualified: true, driver: ebs.csi.aws.com, storageClass: csi-qualified, evidence: \"qualification-2026-10-26\" }
";

#[test]
fn autoscaling_a_persistent_group_needs_the_controller_stabilization_and_qualified_takeover() {
    // Everything stated: it renders.
    render(&with_controller(AUTOSCALED));
    // Without the drain controller.
    refused(&format!("dataPlane:\n{AUTOSCALED}"), "drain recovery");
    // Without a qualified takeover, or with one of another storage class.
    for (from, to) in [
        ("qualified: true", "qualified: false"),
        ("evidence: \"qualification-2026-10-26\"", "evidence: \"\""),
        ("driver: ebs.csi.aws.com", "driver: \"\""),
    ] {
        refused(
            &with_controller(&AUTOSCALED.replace(from, to)),
            "takeover qualified",
        );
    }
    refused(
        &with_controller(&AUTOSCALED.replace(
            "storageClass: csi-qualified, evidence",
            "storageClass: other, evidence",
        )),
        "the storage class the claims are made from",
    );
    // A stabilization shorter than a drain, the controller's period and its recovery Job: 30 +
    // 300 + 600 seconds by default.
    refused(
        &with_controller(&AUTOSCALED.replace(
            "maxReplicas: 6 }",
            "maxReplicas: 6, scaleDownStabilizationSeconds: 929 }",
        )),
        "scaleDownStabilizationSeconds",
    );
    render(&with_controller(&AUTOSCALED.replace(
        "maxReplicas: 6 }",
        "maxReplicas: 6, scaleDownStabilizationSeconds: 930 }",
    )));
    // A schedule whose period the chart cannot read.
    refused(
        &with_controller(AUTOSCALED).replace(
            "drainController: { enabled: true,",
            "drainController: { enabled: true, schedule: \"0 * * * *\",",
        ),
        "the drain controller's period",
    );
}

#[test]
fn a_drain_job_deadline_shorter_than_a_drain_is_refused() {
    refused(
        &with_controller("  groups:\n    - name: billing\n      selector: plane/data/*\n").replace(
            "drainController: { enabled: true,",
            "drainController: { enabled: true, jobDeadlineSeconds: 89,",
        ),
        "every drain Job would end as a forced timeout",
    );
    render(
        &with_controller("  groups:\n    - name: billing\n      selector: plane/data/*\n").replace(
            "drainController: { enabled: true,",
            "drainController: { enabled: true, jobDeadlineSeconds: 90,",
        ),
    );
}

#[test]
fn nothing_may_reach_a_drain_job() {
    let rendered = render(&with_controller(
        "  groups:\n    - name: billing\n      selector: plane/data/*\n",
    ));
    let policy = rendered.get("NetworkPolicy", "permguard-data-plane-drain");
    assert_eq!(policy["spec"]["ingress"], json!([]));
    assert_eq!(
        policy["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/component"],
        "data-plane-drain"
    );
}

#[test]
fn an_autoscaled_persistent_group_renders_its_stabilization() {
    let rendered = render(&with_controller(AUTOSCALED));
    let hpa = rendered.get("HorizontalPodAutoscaler", "permguard-data-plane-billing");
    assert_eq!(hpa["spec"]["scaleTargetRef"]["kind"], "StatefulSet");
    assert_eq!(
        hpa["spec"]["behavior"]["scaleDown"],
        json!({
            "stabilizationWindowSeconds": 1200,
            "policies": [{ "type": "Pods", "value": 1, "periodSeconds": 1200 }]
        })
    );
}

#[test]
fn the_drain_controller_renders_a_fenced_recovery_job_and_least_privilege() {
    let rendered = render(&with_controller(
        "  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing/*
    - name: edge
      selector: plane/data/tenant/platform/profile/native/zone/edge/*
      assurance: { profile: development }
      evidence: { mode: disabled }
      persistence: { enabled: false }
      # A new Host at every start: proved by its SVID, never by a certificate issued before.
      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }
",
    ));
    // A stateless group keeps no claim: no Job, no CronJob.
    assert!(!rendered.has("ConfigMap", "permguard-data-plane-edge-drain-job"));
    assert!(!rendered.has("CronJob", "permguard-data-plane-edge-reclaim"));

    let template =
        rendered.get("ConfigMap", "permguard-data-plane-billing-drain-job")["data"]["job.json"]
            .as_str()
            .unwrap()
            .replace("__CLAIM__", "state-permguard-data-plane-billing-2")
            .replace("__JOB__", "permguard-data-plane-billing-drain-2")
            .replace("__ORDINAL__", "2");
    let job: Value = serde_json::from_str(&template).expect("the template is JSON");
    assert_eq!(job["kind"], "Job");
    assert_eq!(
        job["metadata"]["name"],
        "permguard-data-plane-billing-drain-2"
    );
    // One attempt, bounded: a Job its deadline ends is a forced timeout.
    assert_eq!(job["spec"]["backoffLimit"], 0);
    assert_eq!(job["spec"]["activeDeadlineSeconds"], 600);
    let pod = &job["spec"]["template"]["spec"];
    assert_eq!(pod["restartPolicy"], "Never");
    let state = pod["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|volume| volume["name"] == "state")
        .unwrap();
    assert_eq!(
        state["persistentVolumeClaim"]["claimName"],
        "state-permguard-data-plane-billing-2"
    );
    // Fenced: its own claim generation first, then the same server as a recovery drain.
    assert_eq!(
        pod["initContainers"][0]["args"],
        json!([
            "volume",
            "claim",
            "--volume",
            "/var/lib/permguard/volume",
            "--next",
            "--create"
        ])
    );
    let env = pod["containers"][0]["env"].as_array().unwrap();
    assert!(env.contains(&json!({ "name": "PERMGUARD_SHUTDOWN_RECOVER_DRAIN", "value": "true" })));
    // The same group configuration, Operations API included.
    let volumes: Vec<&Value> = pod["volumes"].as_array().unwrap().iter().collect();
    assert!(
        volumes
            .iter()
            .any(|volume| volume["configMap"]["name"] == "permguard-data-plane-billing")
    );
    assert!(
        volumes
            .iter()
            .any(|volume| volume["secret"]["secretName"] == "data-plane-host")
    );
    // No Service and no group policy selects it: it serves nobody.
    let labels = &job["spec"]["template"]["metadata"]["labels"];
    let group_pods = &rendered.get("Service", "permguard-data-plane-billing")["spec"]["selector"];
    assert!(!selects(group_pods, labels));

    let cron = rendered.get("CronJob", "permguard-data-plane-billing-reclaim");
    assert_eq!(cron["spec"]["concurrencyPolicy"], "Forbid");
    let container = &cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0];
    let args: Vec<&str> = container["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|arg| arg.as_str().unwrap())
        .collect();
    let after = |flag: &str| args[args.iter().position(|arg| *arg == flag).unwrap() + 1];
    assert_eq!(
        after("--host-endpoint"),
        "https://permguard-control-plane-host:5444"
    );
    assert_eq!(
        after("--selector"),
        "app.kubernetes.io/instance=permguard,app.kubernetes.io/component=data-plane,permguard.com/group=billing"
    );
    // Its tokens asked for the Control Plane the group follows, whose side coordinates the
    // memberships it reads (D-WP79-5, D-WP41-5).
    assert!(args.windows(4).any(|four| four
        == [
            "reclaim",
            "--space",
            "permguard://acme.com/global/eu-west-1/platform/control-plane/default",
            "run"
        ]));
    // An automated operator on the coordinator (D-962): a workload of type `administration` proved by
    // its certificate, its tokens from the Authority Plane the Platform Plane names, proved under
    // the platform's anchor.
    assert_eq!(
        after("--platform-endpoint"),
        "https://platform.example:11443"
    );
    assert_eq!(
        after("--platform"),
        "permguard://acme.com/global/eu-west-1/platform/platform-plane"
    );
    assert_eq!(after("--platform-anchor"), "/etc/permguard-platform/ca.crt");
    assert!(!args.contains(&"--authority-endpoint"));
    assert_eq!(
        after("--credential-cert"),
        "/etc/permguard-reclaim-credential/tls.crt"
    );
    assert_eq!(
        after("--credential-key"),
        "/etc/permguard-reclaim-credential/tls.key"
    );
    assert_eq!(after("--tls-ca-file"), "/etc/permguard-reclaim-tls/ca.crt");
    assert!(
        !args.contains(&"--secret-key-file"),
        "no access key: an automated operator holds no privileged operation by one"
    );
    let volumes = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["volumes"]
        .as_array()
        .unwrap();
    let named = |name: &str| {
        volumes
            .iter()
            .find(|volume| volume["name"] == name)
            .unwrap()
    };
    // The certificate and its key root's and its group's to read alone, 0440: what the command
    // line accepts.
    assert_eq!(
        named("credential")["secret"],
        json!({
            "secretName": "reclaim-key",
            "defaultMode": 288,
            "items": [
                { "key": "tls.crt", "path": "tls.crt" },
                { "key": "tls.key", "path": "tls.key" }
            ]
        })
    );
    assert_eq!(
        named("tls")["secret"],
        json!({ "secretName": "reclaim-ca", "items": [{ "key": "ca.crt", "path": "ca.crt" }] })
    );
    assert_eq!(
        cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["serviceAccountName"],
        "permguard-reclaim"
    );

    // The Role: exactly what the controller does, in this namespace.
    assert_eq!(
        rendered.get("Role", "permguard-reclaim")["rules"],
        json!([
            { "apiGroups": ["apps"], "resources": ["statefulsets"], "verbs": ["get", "list"] },
            { "apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["get", "list", "delete"] },
            { "apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["get", "list", "create", "delete"] },
            { "apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"] },
            { "apiGroups": [""], "resources": ["pods/log"], "verbs": ["get"] }
        ])
    );
    assert!(rendered.all("ClusterRole").is_empty());
}

/// D-962, D-WP79-5, D-1067, D16: the drain controller, an automated operator of type `administration`
/// proved by its certificate, is an identity of the bootstrap bundle with its assignments toward
/// the Control Plane each group that keeps a volume follows, exactly what `permguard reclaim` asks:
/// the memberships it reads, and the Data Plane streams whose frontier it reads, and no
/// `members.revoke`, since no step of it revokes; it is named by its identifier, `reclaim` unless
/// stated, and proved by the infrastructure's `x509` source, its subject its identifier.
#[test]
fn the_drain_controllers_assignments_are_in_the_bundle_toward_each_groups_control_plane() {
    let groups = "  groups:\n    - name: billing\n      selector: plane/data/tenant/platform/profile/native/zone/z1/*\n";
    let base = "permguard://acme.com/global/eu-west-1/platform";
    let expected = |name: &str, identifier: &str| {
        json!({
            "name": name,
            "type": "administration",
            "identifier": identifier,
            "subject": identifier,
            "sources": ["acme-ca"],
            "permissions": [{
                "resource": format!("{base}/control-plane/default"),
                "assignments": [
                    "membership.read@plane/control/tenant/platform/profile/native/zone/z1/*",
                    "membership.read@plane/data/tenant/platform/profile/native/zone/z1/*",
                    "frontier.read@plane/data/tenant/platform/profile/native/zone/z1/*"
                ]
            }]
        })
    };
    let default = format!("{base}/identity-pool/default/workload/reclaim");
    assert_eq!(
        render(&with_controller(groups)).identity("reclaim"),
        expected("reclaim", &default)
    );
    let named = format!("{base}/identity-pool/default/workload/drain");
    let rendered = render(&with_controller(groups).replace(
        "drainController: { enabled: true,",
        &format!("drainController: {{ enabled: true, identifier: {named},"),
    ));
    assert_eq!(rendered.identity("drain"), expected("drain", &named));
    // Without the controller, no such identity.
    let bundle = render(&format!("dataPlane:\n{groups}")).bundle();
    assert!(
        !bundle.to_string().contains("workload/reclaim"),
        "{bundle:#}"
    );
    // A person, a workload of another tenant, or an identifier of before is no automated
    // operator of the platform.
    for identifier in [
        format!("{base}/identity-pool/default/identity/drain"),
        "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/workload/drain"
            .to_owned(),
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/workload/drain"
            .to_owned(),
    ] {
        refused(
            &with_controller(groups).replace(
                "drainController: { enabled: true,",
                &format!("drainController: {{ enabled: true, identifier: {identifier},"),
            ),
            "a workload of the platform of type administration",
        );
    }
}

/// D-961: the Platform Plane's listener signs with a key the Host's custody holds, so the chart runs
/// it from `production` with its credential's key in custody, and keeps refusing a key from its
/// Secret there.
#[test]
fn d_961_a_platform_plane_runs_from_production_with_its_key_in_custody() {
    let values = "platform: { url: \"\" }\nplatformPlane:\n  enabled: true\n  credentials: { host: { secretName: pp-host, key: \"pkcs11:pp-host\" }, platform: { secretName: pp, key: \"kms:pp\" } }\n  audit: { peer: \"https://a:5445\", url: \"https://a:9443\" }\n  inventory: { peer: \"https://i:5445\", url: \"https://i:10443\" }\n";
    let rendered = render(values);
    let config = rendered.config("permguard-platform-plane");
    assert_eq!(config["assurance"]["profile"], "production");
    assert_eq!(
        config["platformPlane"]["credential"],
        json!({
            "cert": "/etc/permguard-credentials/platform/tls.crt",
            "key": "kms:pp",
            "chain": "/etc/permguard-credentials/platform/ca.crt"
        })
    );
    refused(
        &values.replace("key: \"kms:pp\"", "key: \"\""),
        "platformPlane.credentials.platform takes its key from its Secret",
    );
}

#[test]
fn the_drain_controller_prerequisites_are_refused() {
    let groups = "  groups:\n    - name: billing\n      selector: plane/data/*\n";
    refused(
        &with_controller(groups).replace(
            "  hostListener: { enabled: true, tls: { secretName: data-plane-host } }\n",
            "",
        ),
        "needs dataPlane.hostListener",
    );
    refused(
        &with_controller(groups).replace(", tls: { secretName: reclaim-ca }", ""),
        "tls.secretName names no Secret",
    );
    refused(
        &with_controller(groups).replace(" credential: { secretName: reclaim-key },", ""),
        "credential.secretName names no Secret",
    );
    refused(
        &with_controller(groups).replace(
            "controlPlane:\n  hostListener: { enabled: true, tls: { secretName: control-plane-host } }\n",
            "",
        ),
        "names no coordinator",
    );
    refused(
        &with_controller(groups).replace(
            "drainController: { enabled: true,",
            "drainController: { enabled: true, coordinator: \"http://coordinator:5444\",",
        ),
        "over https only",
    );
    refused(
        &with_controller(
            "  groups:\n    - name: a-group-name-of-twenty-two\n      selector: plane/data/*\n",
        ),
        "at most 44 characters",
    );
}

#[test]
fn the_host_listener_serves_tls_from_its_secret_and_admits_tokens() {
    let rendered = render(&with_controller(
        "  groups:\n    - name: billing\n      selector: plane/data/*\n",
    ));
    for (config, port) in [
        ("permguard-data-plane-billing", 5444),
        ("permguard-control-plane", 5444),
    ] {
        let admin = &rendered.config(config)["admin"];
        assert_eq!(admin["addr"], format!("0.0.0.0:{port}"));
        assert_eq!(
            admin["tls"],
            json!({
                "cert": "/etc/permguard-host-tls/tls.crt",
                "key": "/etc/permguard-host-tls/tls.key",
                "client_auth": "credential"
            })
        );
        assert!(admin.get("allow").is_none());
    }
    assert_eq!(
        rendered.config("permguard-control-plane")["admin"]["public_url"],
        "https://permguard-control-plane-host:5444"
    );
    // The Authority Plane is published as the URL its tokens name as their issuer, its Service,
    // never as the address the pod binds.
    assert_eq!(
        rendered.config("permguard-authority-plane")["authorityPlane"]["public"]["http"]["public_url"],
        "https://permguard-authority-plane:8443"
    );
    let service = rendered.get("Service", "permguard-control-plane-host");
    assert_eq!(service["spec"]["ports"][0]["port"], 5444);
    let headless = rendered.get("Service", "permguard-data-plane-billing-headless");
    assert!(
        headless["spec"]["ports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|port| port["name"] == "host")
    );
    let policy = &rendered.get("NetworkPolicy", "permguard-data-plane-billing")["spec"]["ingress"];
    assert_eq!(policy[2]["ports"][0]["port"], 5444);

    refused(
        "controlPlane:\n  hostListener: { enabled: true }\n",
        "names no tls.secretName",
    );
    // Operators present the Authority Plane's tokens: a list of their certificates is refused.
    for unit in ["controlPlane", "dataPlane"] {
        refused(
            &format!(
                "{unit}:\n  hostListener: {{ enabled: true, tls: {{ secretName: h }}, allow: [\"cn:ops\"] }}\n"
            ),
            &format!("{unit}.hostListener.allow is gone"),
        );
    }
    refused(
        "\
controlPlane:
  hostListener: { enabled: true, tls: { secretName: h } }
  extraConfig: { admin: { addr: 0.0.0.0:1 } }
",
        "two sources of the Operations API",
    );
    refused(
        "controlPlane:\n  extraConfig: { telemetry: { addr: 0.0.0.0:1 } }\n",
        "the older spelling",
    );
    // The `host` section a values file adds merges with the one the chart renders.
    let rendered = render(
        "controlPlane:\n  extraConfig: { host: { principals: [{ san_uri: \"spiffe://acme/ops\" }] } }\n",
    );
    let host = &rendered.config("permguard-control-plane")["host"];
    assert_eq!(host["addr"], "0.0.0.0:5443");
    assert_eq!(host["principals"][0]["san_uri"], "spiffe://acme/ops");
}

#[test]
fn every_host_keeps_its_volume_in_a_directory_inside_the_mount_under_its_claim() {
    let env_of = |container: &Value| container["env"].as_array().unwrap().clone();
    let working_dir =
        json!({ "name": "PERMGUARD_WORKING_DIR", "value": "/var/lib/permguard/volume" });
    // The control plane, persistent: the claim first, the volume directory inside the mount.
    let rendered = render("persistence: { enabled: true }\n");
    let pod = &rendered.get("Deployment", "permguard-control-plane")["spec"]["template"]["spec"];
    assert_eq!(
        pod["initContainers"][0]["args"],
        json!([
            "volume",
            "claim",
            "--volume",
            "/var/lib/permguard/volume",
            "--next",
            "--create"
        ])
    );
    assert!(env_of(&pod["containers"][0]).contains(&working_dir));
    assert_eq!(
        rendered.config("permguard-control-plane")["working_dir"],
        "/var/lib/permguard/volume"
    );
    // Without a volume, which only `development` runs on, there is no claim to move, and the
    // directory is still inside the mount.
    let rendered = render(
        "developmentMode: true\nauthorityPlane: { assurance: { profile: development } }\npersistence: { enabled: false }\ncontrolPlane: { assurance: { profile: development } }\ndataPlane: { groupDefaults: { assurance: { profile: development } } }\n",
    );
    let pod = &rendered.get("Deployment", "permguard-control-plane")["spec"]["template"]["spec"];
    assert!(pod.get("initContainers").is_none());
    assert!(env_of(&pod["containers"][0]).contains(&working_dir));
    // The all-in-one, the same way.
    let rendered = render(
        "\
allInOne: { enabled: true, tls: { secretName: aio-tls } }
controlPlane: { enabled: false }
dataPlane: { enabled: false }
persistence: { enabled: true }
",
    );
    let pod = &rendered.get("Deployment", "permguard-all-in-one")["spec"]["template"]["spec"];
    assert_eq!(pod["initContainers"][0]["name"], "claim");
    assert!(env_of(&pod["containers"][0]).contains(&working_dir));
}

/// TS-5: every Host's configuration carries the release's storage, backup and objectives
/// declarations, a unit's `extraConfig` over them; every pod runs non-root, unprivileged, and the
/// kubelet applies the fsGroup to the mount's root only.
#[test]
fn every_host_declares_its_storage_backups_and_objectives_and_runs_non_root() {
    let rendered = render(TWO_GROUPS);
    for name in ["permguard-control-plane", "permguard-data-plane-billing"] {
        let config = rendered.config(name);
        assert_eq!(
            config["storage"]["qualified"][0]["evidence"], "QUAL-CI",
            "{name}"
        );
        assert_eq!(config["operations"]["backup"]["retention"], "90d", "{name}");
        assert_eq!(config["objectives"]["key_recovery_owner"], "ci", "{name}");
    }
    let pod =
        &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]["spec"];
    assert_eq!(pod["securityContext"]["runAsNonRoot"], true);
    assert_eq!(pod["securityContext"]["runAsUser"], 65532);
    assert_eq!(
        pod["securityContext"]["fsGroupChangePolicy"],
        "OnRootMismatch"
    );
    let container = &pod["containers"][0]["securityContext"];
    assert_eq!(container["privileged"], false);
    assert_eq!(container["allowPrivilegeEscalation"], false);
    // A unit's own configuration wins over the release's.
    let own = render(
        "\
controlPlane:
  extraConfig: { objectives: { key_recovery_owner: platform-team } }
",
    );
    assert_eq!(
        own.config("permguard-control-plane")["objectives"]["key_recovery_owner"],
        "platform-team"
    );
}

/// TS-5: from `production` a Host without qualified storage is refused at render, as Bootstrap
/// refuses it; `production` accepts the published compatibility mode, `regulated` never; a
/// qualified entry names its encryption mechanism, revision and expiry.
#[test]
fn a_production_host_without_qualified_storage_is_refused() {
    refused(
        "\
hostControls:
  storage: { qualified: [] }
",
        "serves only on qualified storage",
    );
    // TS-5: the compatibility mode relaxes nothing from `production`.
    refused(
        "\
hostControls:
  storage: { compatibility_mode: \"true\", qualified: [] }
",
        "relaxes nothing from `production`",
    );
    refused(
        "\
hostControls:
  storage:
    qualified:
      - { storage_class: fast, driver: csi, filesystem: ext4, version: \"6.8\", evidence: Q-1, revision: \"1\", expires_at: \"2027-01-01T00:00:00Z\" }
",
        "names its encryption",
    );
    render(
        "\
hostControls:
  storage:
    qualified:
      - { storage_class: fast, driver: csi, filesystem: ext4, version: \"6.8\", evidence: Q-1, encryption: kms, revision: \"1\", expires_at: \"2027-01-01T00:00:00Z\" }
",
    );
    refused(
        "\
hostControls:
  storage: { qualified: [] }
controlPlane:
  assurance: { profile: regulated, custody: { provider: kms, kms: { address: \"https://kms\", tokenRef: t } } }
",
        "serves only on qualified storage",
    );
}

/// TS-5: from `production` a backup policy left incomplete, an objective left out, a root or
/// privileged pod, or the fsGroup re-applied at every remount is refused at render.
#[test]
fn a_production_host_missing_a_control_is_refused() {
    for (values, why) in [
        (
            "hostControls:\n  backup: { recovery_key: null }\n",
            "encrypts every backup under a recovery key",
        ),
        (
            "hostControls:\n  backup: { recovery_key: null, recovery_key_id: \"kms:x\" }\n",
            "a provider's recovery_key_id alone proves no key",
        ),
        (
            "hostControls:\n  backup: { destruction: null }\n",
            "hostControls.backup.destruction",
        ),
        (
            "hostControls:\n  objectives: { mirror_staleness: null }\n",
            "hostControls.objectives.mirror_staleness",
        ),
        (
            "podSecurityContext: { runAsUser: 0 }\n",
            "dedicated non-root user",
        ),
        (
            "podSecurityContext: { runAsNonRoot: false }\n",
            "dedicated non-root user",
        ),
        (
            "securityContext: { privileged: true }\n",
            "runs unprivileged",
        ),
        (
            "securityContext: { allowPrivilegeEscalation: true }\n",
            "runs unprivileged",
        ),
        (
            "podSecurityContext: { fsGroupChangePolicy: Always }\n",
            "fsGroupChangePolicy OnRootMismatch",
        ),
    ] {
        refused(values, why);
    }
    // Below `production` the Host reports what it would refuse, and the chart lets it.
    render(
        "\
authorityPlane: { assurance: { profile: development } }
controlPlane: { assurance: { profile: development } }
dataPlane: { groupDefaults: { assurance: { profile: development } }, groups: [ { name: dev, selector: plane/data/*, evidence: { mode: disabled }, persistence: { enabled: false }, extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } } } ] }
hostControls: { storage: {}, backup: {}, objectives: {} }
",
    );
}

/// Memberships: a replica joins at start inside a grant, never from an invitation: a group renders
/// no `host.join` setting, which a Host refuses, and the values take no `join` of a group.
#[test]
fn a_group_renders_no_join_from_an_invitation() {
    let values = "dataPlane:\n  hostListener: { enabled: true, tls: { secretName: data-plane-host } }\n  groups:\n    - name: billing\n      selector: plane/data/tenant/platform/profile/native/zone/billing/*\n      replicas: 2\n";
    let rendered = render(values);
    let pod =
        &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]["spec"];
    let text = pod.to_string();
    assert!(!text.contains("PERMGUARD_HOST_JOIN"), "{text}");
    assert!(!text.contains("/var/run/permguard/join"), "{text}");
    assert!(
        render_with(
            &values.replace(
                "      replicas: 2\n",
                "      replicas: 2\n      join: { secret: billing-invitations }\n",
            ),
            &[],
        )
        .is_err(),
        "a group takes no `join`"
    );
}

/// `req1-iam-community.md` Run a Plane with its credential: a group names the Control Plane it
/// follows by its Peer API and its identifier, this release's unless it states another, and joins
/// there at start with no invitation and no pin; each replica of a group that keeps a volume is a
/// Host of its own, proved by its own certificate, taken by its ordinal, and a custody key names
/// each replica's by `{ordinal}`; a group follows none when the release runs no Control Plane.
#[test]
fn a_group_follows_its_control_plane_and_each_replica_takes_its_own_credential() {
    let values = "dataPlane:\n  credentials:\n    host: { secretName: billing-hosts, key: \"pkcs11:billing-host-{ordinal}\" }\n    data: { secretName: billing, key: \"kms:billing-{ordinal}\" }\n  groups:\n    - name: billing\n      selector: plane/data/tenant/platform/profile/native/zone/billing/*\n      replicas: 2\n";
    let rendered = render(values);
    let config = rendered.config("permguard-data-plane-billing");
    assert_eq!(
        config["dataPlane"]["control"],
        json!({
            "url": "https://permguard-control-plane:5445",
            "identifier": "permguard://acme.com/global/eu-west-1/platform/control-plane/default"
        })
    );
    assert!(
        config.get("credential").is_none() && config["dataPlane"].get("credential").is_none(),
        "one file for every replica names no replica's credential: {config:#}"
    );
    let pod =
        &rendered.get("StatefulSet", "permguard-data-plane-billing")["spec"]["template"]["spec"];
    let server = &pod["containers"][0];
    let env = |name: &str| {
        server["env"]
            .as_array()
            .expect("env")
            .iter()
            .find(|variable| variable["name"] == name)
            .unwrap_or_else(|| panic!("no {name}"))
            .clone()
    };
    assert_eq!(
        env("POD_INDEX")["valueFrom"]["fieldRef"]["fieldPath"],
        "metadata.labels['apps.kubernetes.io/pod-index']"
    );
    for (prefix, space, key) in [
        (
            "PERMGUARD_CREDENTIAL",
            "host",
            "pkcs11:billing-host-$(POD_INDEX)",
        ),
        (
            "PERMGUARD_DATA_CREDENTIAL",
            "data",
            "kms:billing-$(POD_INDEX)",
        ),
    ] {
        assert_eq!(
            env(&format!("{prefix}_CERT"))["value"],
            format!("/etc/permguard-credentials/{space}/$(POD_INDEX).crt")
        );
        assert_eq!(env(&format!("{prefix}_KEY"))["value"], key);
        assert_eq!(
            env(&format!("{prefix}_CHAIN"))["value"],
            format!("/etc/permguard-credentials/{space}/ca.crt")
        );
    }
    let volumes = pod["volumes"].as_array().expect("volumes");
    for (space, secret) in [("host", "billing-hosts"), ("data", "billing")] {
        let volume = volumes
            .iter()
            .find(|volume| volume["name"] == format!("credential-{space}"))
            .unwrap_or_else(|| panic!("no credential-{space}"));
        assert_eq!(volume["secret"]["secretName"], secret);
        assert_eq!(volume["secret"]["defaultMode"], 0o440);
        assert!(
            server["volumeMounts"]
                .as_array()
                .expect("mounts")
                .iter()
                .any(|mount| mount["name"] == format!("credential-{space}")
                    && mount["mountPath"] == format!("/etc/permguard-credentials/{space}")
                    && mount["readOnly"] == true)
        );
    }
    let text = serde_json::to_string(&rendered.0).expect("JSON");
    for gone in ["JOIN", "invitation", "pinFingerprint"] {
        assert!(!text.contains(gone), "{gone} is rendered");
    }

    // Another Control Plane, by its identifier; none at all without one here.
    let other = render(&values.replace(
        "      replicas: 2\n",
        "      replicas: 2\n      control: { url: \"https://cp.payments.acme.internal:5445\", identifier: permguard://acme.com/global/eu-west-1/platform/control-plane/payments }\n",
    ));
    assert_eq!(
        other.config("permguard-data-plane-billing")["dataPlane"]["control"]["identifier"],
        "permguard://acme.com/global/eu-west-1/platform/control-plane/payments"
    );
    let alone = render(&format!("controlPlane: {{ enabled: false }}\n{values}"));
    assert!(
        alone.config("permguard-data-plane-billing")["dataPlane"]
            .get("control")
            .is_none()
    );
    // A Control Plane, always named, under the tenant `platform`: anything else is refused by the
    // schema, an unnamed one too (D-019).
    for identifier in [
        "permguard://acme.com/global/eu-west-1/platform/control-plane",
        "permguard://acme.com/global/eu-west-1/platform/data-plane/main",
        "permguard://acme.com/global/eu-west-1/control-plane/main",
        "permguard://acme.com/global/eu-west-1/1048293746102938/control-plane",
    ] {
        refused_by_schema(
            &values.replace(
                "      replicas: 2\n",
                &format!("      replicas: 2\n      control: {{ identifier: {identifier} }}\n"),
            ),
            "/control/identifier",
        );
    }
    // Left empty, this release's Control Plane: the platform's base and `controlPlane.name`.
    let named = render(&format!(
        "controlPlane: {{ identifier: \"\", name: billing }}\n{values}"
    ));
    assert_eq!(
        named.config("permguard-data-plane-billing")["dataPlane"]["control"]["identifier"],
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
    );
    refused_as_unknown(
        "dataPlane:\n  groups:\n    - name: billing\n      selector: plane/data/*\n      join: { secret: billing-invitations }\n",
        "join",
    );
}

/// `req1-iam-community.md` Names (D-019): the Control, Audit and Inventory Plane the release names
/// are instances, always named, `default` as shipped, by values or, left empty, by a UUID v7 the
/// chart generates at the first install and keeps in `<release>-names`, a ConfigMap kept on
/// uninstall that every upgrade reads back, so a name never changes. The refusal of a name stated
/// against the one kept needs that ConfigMap in a cluster (`lookup`), which `helm template` has not.
#[test]
fn every_plane_the_release_names_is_named_and_a_generated_name_is_kept() {
    let names = |rendered: &Rendered| {
        let config_map = rendered.get("ConfigMap", "permguard-names");
        assert_eq!(
            config_map["metadata"]["annotations"]["helm.sh/resource-policy"],
            "keep"
        );
        config_map["data"].clone()
    };
    let shipped = render("");
    assert_eq!(
        names(&shipped),
        json!({ "control-plane": "default", "audit-plane": "default", "inventory-plane": "default" })
    );

    let generated = render(
        "controlPlane: { identifier: \"\", name: \"\" }\nauditPlane: { name: \"\" }\ninventoryPlane: { name: \"\" }\n",
    );
    let data = names(&generated);
    let v7 = |name: &Value| {
        let name = name.as_str().expect("a name");
        // `Name` reads a UUID-shaped name only as a UUID v7 in its one spelling, lower case.
        assert!(
            permguard_core::identifier::Name::parse(name).is_ok_and(|name| name.is_uuid()),
            "{name}"
        );
        name.to_owned()
    };
    let control = v7(&data["control-plane"]);
    let audit = v7(&data["audit-plane"]);
    let inventory = v7(&data["inventory-plane"]);
    assert!(control != audit && audit != inventory && control != inventory);
    let base = "permguard://acme.com/global/eu-west-1/platform";
    let hosts = generated.identity("hosts");
    let toward: Vec<&str> = hosts["permissions"]
        .as_array()
        .expect("permissions")
        .iter()
        .map(|permission| permission["resource"].as_str().expect("a resource"))
        .collect();
    assert_eq!(
        toward,
        [
            format!("{base}/audit-plane/{audit}"),
            format!("{base}/inventory-plane/{inventory}"),
            format!("{base}/control-plane/{control}"),
        ]
    );

    // A name is a UUID v7 or a chosen name, never shaped as a UUID otherwise, never `tenants`.
    for (values, why) in [
        (
            "controlPlane: { identifier: \"\", name: tenants }\n",
            "controlPlane.name is \"tenants\"",
        ),
        (
            "auditPlane: { name: 0198f2aa-0000-4000-8000-000000000001 }\n",
            "auditPlane.name is \"0198f2aa-0000-4000-8000-000000000001\"",
        ),
        (
            "controlPlane: { identifier: \"permguard://acme.com/global/eu-west-1/platform/control-plane/tenants\" }\n",
            "controlPlane.identifier is",
        ),
    ] {
        refused(values, why);
    }
    for (values, key) in [
        ("inventoryPlane: { name: Billing }\n", "name"),
        (
            "controlPlane: { identifier: \"\", name: \"billing-\" }\n",
            "name",
        ),
        (
            "controlPlane: { identifier: permguard://acme.com/global/eu-west-1/platform/control-plane }\n",
            "identifier",
        ),
    ] {
        refused_by_schema(values, key);
    }
}

/// WP-11 (fresh eyes 2), SEC-068: a name generated once is generated at the first install only.
/// On an upgrade, a name left empty that `<release>-names` does not keep, deleted, or unread by a
/// renderer that never sees the cluster, fails the render, naming the ConfigMap and the value,
/// never a new UUID v7 that would rename the Plane; a name stated renders on an upgrade as on an
/// install.
#[test]
fn an_upgrade_never_generates_a_plane_s_name() {
    let empty = "controlPlane: { identifier: \"\", name: \"\" }\nauditPlane: { name: \"\" }\ninventoryPlane: { name: \"\" }\n";
    match render_with(empty, &["--is-upgrade"]) {
        Ok(_) => panic!("an upgrade generated a Plane's name"),
        Err(error) => assert!(
            error.contains("permguard-names")
                && error.contains("auditPlane.name")
                && error.contains("generated at the first install only"),
            "refused, but not for the name kept: {error}"
        ),
    }
    let stated = render_with(
        "auditPlane: { name: lab-a }\ninventoryPlane: { name: default }\n",
        &["--is-upgrade"],
    )
    .unwrap_or_else(|error| panic!("the names stated render on an upgrade: {error}"));
    assert_eq!(
        stated.get("ConfigMap", "permguard-names")["data"],
        json!({ "control-plane": "default", "audit-plane": "lab-a", "inventory-plane": "default" })
    );
}

/// `req1-iam-community.md` Run a Plane with its credential, The key is the identity: every Host's
/// and every Plane's credential is stated, but under `autogenerate`; a key from a Secret, a file
/// the Pod's group reads, only under `development`; `{ordinal}` only where replicas have one; and a
/// group without a volume, a new Host at every start, takes no certificate issued before it.
#[test]
fn every_credential_is_stated_and_from_production_its_key_is_in_custody() {
    refused(
        "authorityPlane: { credentials: { authority: { secretName: \"\" } } }\n",
        "authorityPlane.credentials.authority states no credential",
    );
    refused(
        "dataPlane: { credentials: { data: { key: \"\" } } }\n",
        "dataPlane.groups[default].credentials.data takes its key from its Secret",
    );
    refused(
        "controlPlane: { credentials: { host: { key: \"pkcs11:host-{ordinal}\" } } }\n",
        "controlPlane.credentials.host.key names {ordinal}",
    );
    refused(
        "dataPlane:\n  groups:\n    - name: edge\n      selector: plane/data/*\n      assurance: { profile: development }\n      evidence: { mode: disabled }\n      persistence: { enabled: false }\n      credentials: { host: { secretName: edge-hosts, key: \"\" } }\n",
        "a group without a volume makes a new Host",
    );
    refused(
        "authorityPlane:\n  extraConfig: { authorityPlane: { credential: { cert: a.pem, key: \"pkcs11:a\" } } }\n",
        "authorityPlane.credentials.authority names a Secret and authorityPlane.extraConfig states the same credential",
    );
    // A credential stated in extraConfig, an SVID on a workload that runs neither the Platform
    // nor the Authority Plane, replaces the Secret; under `development` the key may come from the
    // Secret; under `autogenerate` the Host writes what is left out.
    let svid = render(
        "authorityPlane: { enabled: false }\nplatformPlane:\n  authority: { url: \"https://ap.example:8443\" }\n  infrastructure:\n    sources:\n      - { name: acme-ca, kind: x509 }\n      - { name: acme-spire, kind: spiffe }\ncontrolPlane:\n  credentials: { host: { secretName: \"\" } }\n  extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }\n",
    );
    assert!(
        svid.config("permguard-control-plane")["credential"]
            .get("spiffe")
            .is_some()
    );
    let development = render(
        "developmentMode: true\nauthorityPlane:\n  assurance: { profile: development }\n  tls: { secretName: \"\" }\n  credentials: { authority: { key: \"\" } }\ncontrolPlane:\n  assurance: { profile: development }\n  credentials: { control: { key: \"\" } }\ndataPlane: { groupDefaults: { assurance: { profile: development } } }\n",
    );
    let config = development.config("permguard-control-plane");
    assert_eq!(
        config["controlPlane"]["credential"]["key"],
        "/etc/permguard-credentials/control/tls.key"
    );
    // Who the server is: the Authority Plane's listener serves its own credential.
    assert_eq!(
        development.config("permguard-authority-plane")["authorityPlane"]["public"]["http"]["tls"],
        json!({
            "cert": "/etc/permguard-credentials/authority/tls.crt",
            "key": "/etc/permguard-credentials/authority/tls.key"
        })
    );
    // So its `tls` would be read by nobody there, and is refused.
    for (tls, what) in [
        ("secretName: authority-tls", "a Secret to serve TLS with"),
        (
            "secretName: \"\", terminatedUpstream: true, trustedProxies: [10.0.0.0/8]",
            "that TLS is terminated upstream",
        ),
    ] {
        refused(
            &format!(
                "developmentMode: true\nauthorityPlane:\n  assurance: {{ profile: development }}\n  tls: {{ {tls} }}\n  credentials: {{ authority: {{ key: \"\" }} }}\ncontrolPlane: {{ assurance: {{ profile: development }} }}\ndataPlane: {{ groupDefaults: {{ assurance: {{ profile: development }} }} }}\n"
            ),
            &format!(
                "authorityPlane.tls states {what}, and its listener serves authorityPlane.credentials.authority, whose key is a file of its Secret: nothing would read the other."
            ),
        );
    }
    let generated = render(
        "autogenerate: true\ncontrolPlane:\n  credentials: { host: { secretName: \"\" }, control: { secretName: \"\" } }\nauthorityPlane:\n  credentials: { host: { secretName: \"\" }, authority: { secretName: \"\" } }\n",
    );
    for config in ["permguard-authority-plane", "permguard-control-plane"] {
        assert!(
            generated.config(config).get("credential").is_none(),
            "{config}"
        );
    }
}

/// `req1-iam-community.md` Authority Plane and SPIFFE, Trust root; SEC-050: a workload that runs the
/// Platform Plane or the Authority Plane takes no SVID for any space it serves, its Host's or a
/// Plane's, so it never waits on a mapping it publishes itself; the render says which and why.
#[test]
fn sec_050_no_svid_on_a_workload_of_the_trust_root() {
    const SVID: &str = "{ spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } }";
    refused(
        &format!(
            "authorityPlane:\n  credentials: {{ host: {{ secretName: \"\" }} }}\n  extraConfig: {{ credential: {SVID} }}\n"
        ),
        "authorityPlane.extraConfig states an SVID for the Host, and authorityPlane runs the Authority Plane",
    );
    refused(
        &format!(
            "authorityPlane:\n  credentials: {{ authority: {{ secretName: \"\" }} }}\n  extraConfig: {{ authorityPlane: {{ credential: {SVID} }} }}\n"
        ),
        "authorityPlane.extraConfig states an SVID for the authority Plane, and authorityPlane runs the Authority Plane",
    );
    refused(
        &format!(
            "platform: {{ url: \"\" }}\nplatformPlane:\n  enabled: true\n  credentials: {{ host: {{ secretName: \"\" }}, platform: {{ secretName: pp, key: \"kms:pp\" }} }}\n  extraConfig: {{ credential: {SVID} }}\n  audit: {{ peer: \"https://a:5445\", url: \"https://a:9443\" }}\n  inventory: {{ peer: \"https://i:5445\", url: \"https://i:10443\" }}\n"
        ),
        "platformPlane.extraConfig states an SVID for the Host, and platformPlane runs the Platform Plane",
    );
    refused(
        &format!(
            "controlPlane: {{ enabled: false }}\ndataPlane: {{ enabled: false }}\nplatform: {{ url: \"\" }}\nallInOne:\n  enabled: true\n  tls: {{ secretName: t }}\n  credentials: {{ data: {{ secretName: \"\" }} }}\n  extraConfig: {{ dataPlane: {{ credential: {SVID} }} }}\n"
        ),
        "allInOne.extraConfig states an SVID for the data Plane, and allInOne runs the Authority Plane",
    );
    // Without a credential, a workload of the trust root is not told to state an SVID.
    let refusal = render_with(
        "authorityPlane: { credentials: { authority: { secretName: \"\" } } }\n",
        &[],
    )
    .err()
    .expect("refused");
    assert!(
        refusal.contains("or state it in authorityPlane.extraConfig.")
            && !refusal.contains("as an SVID"),
        "{refusal}"
    );
}

/// `req1-iam-community.md` Platform Plane, Audit Plane, Inventory Plane: the partition's shared
/// Planes run as workloads of their own, each with its Host's credential and its own; the Platform
/// Plane names the Authority, Audit and Inventory Plane, by `<org>/<partition>/<region>` of
/// `platform.identifier` and this release's Services, and is the `platform` every Host reads;
/// the Audit and Inventory Planes serve their Peer API beside their reads; the Control Plane serves
/// its Peer API for the groups that follow it.
#[test]
fn the_shared_planes_run_with_their_credentials_and_the_platform_plane_names_them() {
    let rendered = render(
        "\
platform: { url: \"\" }
platformPlane:
  enabled: true
  credentials: { host: { secretName: pp-host, key: \"pkcs11:pp-host\" }, platform: { secretName: pp, key: \"pkcs11:pp\" } }
auditPlane:
  enabled: true
  tls: { secretName: audit-tls }
  credentials: { host: { secretName: au-host, key: \"pkcs11:au-host\" }, audit: { secretName: au, key: \"pkcs11:au\" } }
inventoryPlane:
  enabled: true
  tls: { secretName: inventory-tls }
  credentials: { host: { secretName: in-host, key: \"pkcs11:in-host\" }, inventory: { secretName: in, key: \"pkcs11:in\" } }
",
    );
    let platform = rendered.config("permguard-platform-plane");
    assert_eq!(platform["runtime"]["planes"], json!(["platform"]));
    assert_eq!(
        platform["platformPlane"]["authority"],
        json!({
            "identifier": "permguard://acme.com/global/eu-west-1/platform/authority-plane",
            "url": "https://permguard-authority-plane:8443"
        })
    );
    for (kind, port) in [("audit", 9443), ("inventory", 10443)] {
        assert_eq!(
            platform["platformPlane"][kind],
            json!({
                "identifier": format!("permguard://acme.com/global/eu-west-1/platform/{kind}-plane/default"),
                "peer": format!("https://permguard-{kind}-plane:5445"),
                "url": format!("https://permguard-{kind}-plane:{port}"),
                "history": []
            })
        );
        let config = rendered.config(&format!("permguard-{kind}-plane"));
        assert_eq!(config["runtime"]["planes"], json!([kind]));
        assert_eq!(config["peer"]["addr"], "0.0.0.0:5445");
        assert_eq!(
            config[format!("{kind}Plane")]["credential"]["cert"],
            format!("/etc/permguard-credentials/{kind}/tls.crt")
        );
        let service = rendered.get("Service", &format!("permguard-{kind}-plane"));
        let ports: Vec<i64> = service["spec"]["ports"]
            .as_array()
            .expect("ports")
            .iter()
            .map(|port| port["port"].as_i64().expect("a port"))
            .collect();
        assert_eq!(ports, vec![port, 5445]);
        assert!(rendered.has("Deployment", &format!("permguard-{kind}-plane")));
        assert!(rendered.has("NetworkPolicy", &format!("permguard-{kind}-plane")));
    }
    assert_eq!(
        platform["platformPlane"]["public"]["http"],
        json!({ "addr": "0.0.0.0:11443", "public_url": "https://permguard-platform-plane:11443" })
    );
    assert_eq!(
        platform["platformPlane"]["credential"]["key"], "pkcs11:pp",
        "its listener serves its credential"
    );
    for config in [
        "permguard-control-plane",
        "permguard-data-plane-default",
        "permguard-audit-plane",
    ] {
        assert_eq!(
            rendered.config(config)["platform"]["url"],
            "https://permguard-platform-plane:11443",
            "{config} reads this release's Platform Plane"
        );
    }
    assert_eq!(
        rendered.config("permguard-control-plane")["peer"]["public_url"],
        "https://permguard-control-plane:5445"
    );
    let policy = rendered.get("NetworkPolicy", "permguard-control-plane");
    assert!(
        policy["spec"]["ingress"]
            .as_array()
            .expect("ingress")
            .iter()
            .any(|rule| rule["ports"][0]["port"] == 5445),
        "the Peer API is reachable: {policy:#}"
    );

    // What the Platform Plane names is of its own org and partition and of its kind; one Platform,
    // Audit and Inventory Plane per partition, so never beside the all-in-one.
    let platform_values = "platform: { url: \"\" }\nplatformPlane:\n  enabled: true\n  credentials: { host: { secretName: h, key: \"pkcs11:h\" }, platform: { secretName: p, key: \"pkcs11:p\" } }\n";
    refused(
        platform_values,
        "platformPlane.audit.peer is \"\": this release runs no audit Plane to name",
    );
    let named = |line: &str| {
        format!(
            "{platform_values}  audit: {{ peer: \"https://a:5445\", url: \"https://a:9443\"{line} }}\n  inventory: {{ peer: \"https://i:5445\", url: \"https://i:10443\" }}\n"
        )
    };
    render(&named(""));
    refused(
        &named(", identifier: permguard://other.com/global/eu-west-1/platform/audit-plane/default"),
        "the Platform Plane names a audit-plane of its own org and partition",
    );
    for identifier in [
        "permguard://acme.com/dedicated/eu-west-1/platform/audit-plane/default",
        "permguard://acme.com/global/eu-west-1/audit-plane",
    ] {
        refused_by_schema(
            &named(&format!(", identifier: {identifier}")),
            "/platformPlane/audit/identifier",
        );
    }
    render(&named(
        ", identifier: permguard://acme.com/global/eu-west-1/platform/audit-plane/2027, history: [ { identifier: permguard://acme.com/global/eu-west-1/platform/audit-plane/default, url: \"https://old:9443\" } ]",
    ));
    refused(
        &named(
            ", history: [ { identifier: permguard://acme.com/global/eu-west-1/platform/audit-plane/default, url: \"https://old:9443\" } ]",
        ),
        "never the current one",
    );
    for identifier in [
        "permguard://acme.com/global/eu-west-1/platform/platform-plane/main",
        "permguard://acme.com/global/eu-west-1/platform-plane",
        "permguard://cluster.local/global/default/platform-plane",
    ] {
        refused_by_schema(
            &format!("platform: {{ identifier: {identifier} }}\n"),
            "/platform/identifier",
        );
    }
    refused(
        "controlPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, tls: { secretName: t } }\nauditPlane: { enabled: true }\n",
        "allInOne.enabled=true and auditPlane.enabled=true",
    );
}

/// `req1-iam-community.md` Platform Plane; D-659: the all-in-one runs every Plane, the Platform
/// Plane first, and names the ones it runs at its Services, each shared Plane under the name its
/// own workload's Service takes; under `autogenerate` with no anchor, at `localhost`, proved under
/// its volume's local authority.
#[test]
fn the_all_in_one_runs_every_plane_and_names_its_shared_planes() {
    let rendered = render(
        "controlPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, tls: { secretName: all-in-one-tls } }\nplatform: { url: \"\" }\n",
    );
    let config = rendered.config("permguard-all-in-one");
    assert_eq!(
        config["runtime"]["planes"],
        json!([
            "platform",
            "authority",
            "audit",
            "control",
            "data",
            "inventory"
        ])
    );
    assert_eq!(
        config["platform"]["url"],
        "https://permguard-platform-plane:11443"
    );
    assert_eq!(
        config["platformPlane"]["audit"]["peer"],
        "https://permguard-audit-plane:5445"
    );
    for space in ["platform-plane", "audit-plane", "inventory-plane"] {
        let service = rendered.get("Service", &format!("permguard-{space}"));
        assert_eq!(
            service["spec"]["selector"]["app.kubernetes.io/component"],
            "all-in-one"
        );
    }
    let local = render(
        "developmentMode: true\nautogenerate: true\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, assurance: { profile: development } }\nplatform: { url: \"\", anchor: { secretName: \"\" } }\n",
    );
    let config = local.config("permguard-all-in-one");
    assert_eq!(
        config["platform"],
        json!({
            "url": "https://localhost:11443",
            "identifier": "permguard://acme.com/global/eu-west-1/platform/platform-plane",
            "anchor": "tls/ca.pem"
        })
    );
    assert_eq!(
        config["platformPlane"]["inventory"]["peer"],
        "https://inventory-plane.localhost:5445"
    );
    assert_eq!(
        config["authorityPlane"]["public"]["http"]["tls"]["cert"], "tls/authority-plane.pem",
        "the Authority Plane's listener serves its development credential"
    );
}

/// The all-in-one under `developmentMode` with `autogenerate`, with no anchor: its own Platform
/// Plane, every Plane in it, nothing stated of what it composes.
const DEVELOPMENT_ALL_IN_ONE: &str = "developmentMode: true\nautogenerate: true\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, assurance: { profile: development } }\nplatform: { url: \"\", anchor: { secretName: \"\" } }\n";

/// What `crates/permguard-all-in-one/config.docker-tls.yml` composes: the signing ring, the Data
/// Plane's mirror and its decision log, as the chart renders each.
fn docker_ring() -> Value {
    json!({ "enabled": "true", "publish_ahead": "5m", "rotate_every": "1h", "retain": "1d" })
}

fn docker_mirrors() -> Value {
    json!({ "enabled": "true", "interval": "15s", "timeout": "1m", "parallelism": "4" })
}

/// What a decision log needs beside it: its subjects' pseudonyms, under a key of the `directory`
/// secret store, which the first start writes under `autogenerate`.
fn docker_pseudonyms() -> (Value, Value) {
    (
        json!({ "provider": "directory" }),
        json!({ "pseudonym": { "enabled": "true", "key_ref": "audit-pseudonym", "key_version": "v1" } }),
    )
}

fn docker_decision_log() -> Value {
    json!({
        "enabled": "true",
        "mode": "required",
        "spool": { "bytes": "64M", "age": "24h" },
        "sample": { "permits": "1.0" },
        "include": { "subject_properties": [], "resource_properties": [], "context": [] }
    })
}

/// The development all-in-one publishes, mirrors and records decisions with no other value, as the
/// Docker all-in-one does: its Control Plane's signing ring (without it no git-like store is
/// served, and `remote add` is `route_unknown`), its Data Plane's in-process mirror of that Control
/// Plane (without it `ledger_not_served`), and, on a volume that persists, its decision log at both
/// ends with the pseudonyms it names its subjects by (without it `decisions list` is
/// `route_unknown`; without them the Host refuses to start). On an ephemeral volume the log is left
/// out, as `checks.yaml` refuses any decision log there, and each is turned off by an `extraConfig`
/// of `"false"`.
#[test]
fn under_development_the_all_in_one_composes_the_ring_the_mirror_and_the_decision_log() {
    let persisted = render(&format!(
        "{DEVELOPMENT_ALL_IN_ONE}persistence: {{ enabled: true }}\n"
    ))
    .config("permguard-all-in-one");
    assert_eq!(persisted["operations"]["keys"], docker_ring());
    assert_eq!(persisted["dataPlane"]["mirrors"], docker_mirrors());
    assert_eq!(
        persisted["dataPlane"]["decisions"]["log"],
        docker_decision_log()
    );
    assert_eq!(
        persisted["controlPlane"]["decisions"],
        json!({ "enabled": "true" })
    );
    let (secrets, audit) = docker_pseudonyms();
    assert_eq!(persisted["operations"]["secrets"], secrets);
    assert_eq!(persisted["operations"]["audit"], audit);

    let ephemeral = render(&format!(
        "{DEVELOPMENT_ALL_IN_ONE}persistence: {{ enabled: false }}\n"
    ))
    .config("permguard-all-in-one");
    assert_eq!(ephemeral["operations"]["keys"], docker_ring());
    assert_eq!(ephemeral["dataPlane"]["mirrors"], docker_mirrors());
    assert_eq!(
        ephemeral["dataPlane"]["decisions"],
        Value::Null,
        "no decision log on an emptyDir"
    );
    assert_eq!(ephemeral["controlPlane"]["decisions"], Value::Null);
    assert_eq!(ephemeral["operations"]["audit"], Value::Null);

    let turned_off = render(
        "developmentMode: true\nautogenerate: true\npersistence: { enabled: true }\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\nplatform: { url: \"\", anchor: { secretName: \"\" } }\nallInOne:\n  enabled: true\n  assurance: { profile: development }\n  extraConfig:\n    operations: { keys: { enabled: \"false\" } }\n    controlPlane: { decisions: { enabled: \"false\" } }\n    dataPlane: { mirrors: { enabled: \"false\" }, decisions: { log: { enabled: \"false\" } } }\n",
    )
    .config("permguard-all-in-one");
    for path in [
        "/operations/keys/enabled",
        "/controlPlane/decisions/enabled",
        "/dataPlane/mirrors/enabled",
        "/dataPlane/decisions/log/enabled",
    ] {
        assert_eq!(turned_off.pointer(path), Some(&json!("false")), "{path}");
    }
}

/// The checks judge what the development rendering composes as what a values file states: the
/// all-in-one's decision log on a persisted volume opens its runs under `host.operations` while a
/// decision waits, so a remote KMS for that ring is refused (TS-4), as the server refuses it at
/// start.
#[test]
fn the_checks_judge_the_decision_log_the_development_all_in_one_composes() {
    let kms = "developmentMode: true\nautogenerate: true\npersistence: { enabled: true }\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\nplatform: { url: \"\", anchor: { secretName: \"\" } }\nallInOne:\n  enabled: true\n  assurance:\n    profile: development\n    custody: { operations: kms, kms: { address: \"https://vault:8200\", tokenRef: vault-token } }\n";
    refused(
        kms,
        "`host.operations` signs the run a decision record opens, while the decision waits",
    );
    render(&kms.replace(
        "persistence: { enabled: true }",
        "persistence: { enabled: false }",
    ));
}

/// The split rendering under `developmentMode` with `autogenerate` has the same gap and the same
/// fix: the Control Plane composes its signing rings and keeps what its groups ship, and every Data
/// Plane group its own, without which it registers nowhere and joins no Control Plane, and mirrors
/// its memberships' `policy.mirror` tasks; a group's decision log stays its `evidence.mode`'s, and
/// one that records gets the pseudonyms a Host refuses a log without.
#[test]
fn under_development_the_control_plane_and_every_group_compose_the_ring_the_store_and_the_mirror() {
    let rendered = render(
        "developmentMode: true\nauthorityPlane: { assurance: { profile: development } }\nautogenerate: true\ncontrolPlane:\n  assurance: { profile: development }\ndataPlane:\n  groupDefaults: { assurance: { profile: development } }\n  groups:\n    - { name: eu, selector: plane/data/tenant/platform/profile/native/zone/eu/* }\n    - { name: us, selector: plane/data/tenant/platform/profile/native/zone/us/*, evidence: { mode: disabled }, persistence: { enabled: false } }\n",
    );
    let control = rendered.config("permguard-control-plane");
    assert_eq!(control["operations"]["keys"], docker_ring());
    assert_eq!(
        control["controlPlane"]["decisions"],
        json!({ "enabled": "true" })
    );
    assert_eq!(control["dataPlane"], Value::Null);
    let (secrets, audit) = docker_pseudonyms();
    for (group, log, pseudonyms) in [("eu", "true", true), ("us", "false", false)] {
        let config = rendered.config(&format!("permguard-data-plane-{group}"));
        assert_eq!(config["dataPlane"]["mirrors"], docker_mirrors(), "{group}");
        assert_eq!(config["dataPlane"]["decisions"]["log"]["enabled"], log);
        assert_eq!(config["operations"]["keys"], docker_ring(), "{group}");
        let (secrets, audit) = if pseudonyms {
            (secrets.clone(), audit.clone())
        } else {
            (Value::Null, Value::Null)
        };
        assert_eq!(config["operations"]["secrets"], secrets, "{group}");
        assert_eq!(config["operations"]["audit"], audit, "{group}");
    }
}

/// Every Host registers its `host.operations` key before the Audit Plane takes its trail, its own
/// or its Plane's (`req1-iam-community.md` Audit Plane, Key registration): under development the
/// shared Planes' workloads, the Platform, Audit and Inventory Plane beside the Authority Plane,
/// compose the ring too, as `lab/compose` states it for each, and an `extraConfig` of `"false"`
/// turns it off.
#[test]
fn under_development_every_shared_plane_composes_the_ring_its_trail_is_sealed_under() {
    let shared = |extra: &str| {
        let planes: String = [
            ("platformPlane", "platform", ""),
            ("auditPlane", "audit", "  tls: { secretName: public }\n"),
            ("inventoryPlane", "inventory", "  tls: { secretName: public }\n"),
        ]
        .iter()
        .map(|(plane, space, tls)| {
            format!("{plane}:\n  enabled: true\n  assurance: {{ profile: development }}\n  credentials: {{ {space}: {{ secretName: {space} }} }}\n{tls}{extra}")
        })
        .collect();
        render(&format!(
            "developmentMode: true\nautogenerate: true\nauthorityPlane: {{ assurance: {{ profile: development }} }}\ncontrolPlane: {{ assurance: {{ profile: development }} }}\ndataPlane: {{ enabled: false }}\n{planes}"
        ))
    };
    let composed = shared("");
    let turned_off = shared("  extraConfig: { operations: { keys: { enabled: \"false\" } } }\n");
    for plane in ["platform", "audit", "inventory"] {
        let name = format!("permguard-{plane}-plane");
        let config = composed.config(&name);
        assert_eq!(config["operations"]["keys"], docker_ring(), "{name}");
        let config = turned_off.config(&name);
        assert_eq!(config["operations"]["keys"]["enabled"], "false", "{name}");
    }
    let authority = composed.config("permguard-authority-plane");
    assert_eq!(authority["operations"]["keys"], docker_ring());
}

/// Outside development nothing is composed: a deployment above it states its signing-key
/// lifecycle, its custody and its decision log itself, and the chart's render of a production
/// all-in-one, Control Plane or group carries none of the three, persistence on.
#[test]
fn outside_development_no_unit_composes_a_ring_a_mirror_or_a_decision_log() {
    let split = render("persistence: { enabled: true }\n");
    let all_in_one = render(
        "persistence: { enabled: true }\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, tls: { secretName: all-in-one-tls } }\n",
    );
    let control = split.config("permguard-control-plane");
    let group = split.config("permguard-data-plane-default");
    let all_in_one = all_in_one.config("permguard-all-in-one");
    for config in [&control, &all_in_one] {
        // What the values state, as `ci/production-controls.yaml` does, and nothing composed.
        let stated = json!({ "enabled": "true", "publish_ahead": "1h", "rotate_every": "30d", "retain": "365d" });
        assert_eq!(config["operations"]["keys"], stated);
        assert_eq!(config["controlPlane"]["decisions"], Value::Null);
    }
    for config in [&group, &all_in_one] {
        assert_eq!(config["dataPlane"]["mirrors"], Value::Null);
    }
    assert_eq!(all_in_one["dataPlane"]["decisions"], Value::Null);
    // A group's decision log is its evidence mode's, `required` by default, at every profile.
    assert_eq!(group["dataPlane"]["decisions"]["log"]["mode"], "required");
}

/// D-054: every Host of a release reads a Platform Plane, whose record always names an Audit Plane,
/// and a Host with no signing rings registers nowhere, so its audit trail ships to none. Above
/// `development` the chart composes none (the test above), and refuses each workload, and each Data
/// Plane group, that states none, naming the value, as the server reads it: the environment over
/// the configuration, and a boolean in each of its spellings. A Host that takes part in no
/// registration, `host.trust: unfederated`, is left to its server, as a variable taken from a
/// Secret is; `development` keeps the server's warning.
#[test]
fn above_development_a_workload_whose_trail_would_ship_nowhere_is_refused() {
    const ALL_IN_ONE: &str = "controlPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, tls: { secretName: all-in-one-tls } }\n";
    let shared = |plane: &str, space: &str| {
        format!(
            "{plane}:\n  enabled: true\n  tls: {{ secretName: public }}\n  credentials: {{ host: {{ secretName: host, key: \"pkcs11:host\" }}, {space}: {{ secretName: {space}, key: \"pkcs11:{space}\" }} }}\n"
        )
    };
    let missing = |label: &str| format!("{label}: its Host keeps no signing rings");
    for (plane, label, values) in [
        ("controlPlane", "controlPlane", String::new()),
        ("authorityPlane", "authorityPlane", String::new()),
        ("platformPlane", "platformPlane", PLATFORM_PLANE.to_owned()),
        ("auditPlane", "auditPlane", shared("auditPlane", "audit")),
        (
            "inventoryPlane",
            "inventoryPlane",
            shared("inventoryPlane", "inventory"),
        ),
        ("dataPlane", "dataPlane.groups[default]", String::new()),
        ("allInOne", "allInOne", ALL_IN_ONE.to_owned()),
    ] {
        // Every other workload states its own.
        let others: String = [
            "controlPlane",
            "authorityPlane",
            "platformPlane",
            "auditPlane",
            "inventoryPlane",
            "dataPlane",
        ]
        .iter()
        .filter(|other| **other != plane && plane != "allInOne")
        .map(|other| format!("{other}.extraConfig.operations.keys.enabled=true,"))
        .collect();
        let with = |stated: &str| {
            render_with_no_ring(
                &values,
                &["--set", &format!("{others}logging.level=info{stated}")],
            )
        };
        let named = format!("{plane}.extraConfig.operations.keys.enabled");
        let variable = |with: &str| {
            format!(",{plane}.extraEnv[0].name=PERMGUARD_KEYS_ENABLED,{plane}.extraEnv[0].{with}")
        };
        for stated in [
            String::new(),
            format!(",{named}=Off"),
            // The environment is over the configuration.
            format!(",{named}=true{}", variable("value=off")),
        ] {
            let error = with(&stated)
                .err()
                .unwrap_or_else(|| panic!("{label} renders with `{stated}`"));
            assert!(
                error.contains(&missing(label)) && error.contains(&named),
                "{label}, `{stated}`: {error}"
            );
        }
        for stated in [
            format!(",{named}=Yes"),
            variable("value=on"),
            variable("valueFrom.secretKeyRef.name=rings"),
            format!(",{plane}.extraConfig.host.trust=unfederated"),
            format!(
                ",{plane}.extraEnv[0].name=PERMGUARD_HOST_TRUST,{plane}.extraEnv[0].value=unfederated"
            ),
        ] {
            with(&stated).unwrap_or_else(|error| panic!("{label}, `{stated}`: {error}"));
        }
    }

    // A group is judged on what it states over what every group does.
    let groups = |billing: &str| {
        render_with_no_ring(
            &format!(
                "controlPlane: {{ extraConfig: {{ operations: {{ keys: {{ enabled: \"true\" }} }} }} }}\nauthorityPlane: {{ extraConfig: {{ operations: {{ keys: {{ enabled: \"true\" }} }} }} }}\ndataPlane:\n  groups:\n    - name: people\n      selector: plane/data/tenant/platform/profile/native/zone/0190/*\n      extraConfig: {{ operations: {{ keys: {{ enabled: \"true\" }} }} }}\n    - name: billing\n      selector: plane/data/tenant/platform/profile/native/zone/018f/*\n{billing}"
            ),
            &[],
        )
    };
    for stated in [
        "",
        "      extraConfig: { operations: { keys: { enabled: \"false\" } } }\n  extraConfig: { operations: { keys: { enabled: \"true\" } } }\n",
    ] {
        let error = groups(stated).err().expect("the group billing keeps none");
        assert!(
            error.contains(&missing("dataPlane.groups[billing]")),
            "{error}"
        );
    }
    for stated in [
        "  extraConfig: { operations: { keys: { enabled: \"true\" } } }\n",
        // Under `development` the server's warning says it.
        "      assurance: { profile: development }\n",
    ] {
        groups(stated).unwrap_or_else(|error| panic!("`{stated}`: {error}"));
    }
}

/// A Platform Plane run by the release, naming the Audit and Inventory Plane where they answer.
const PLATFORM_PLANE: &str = "platformPlane:
  enabled: true
  credentials: { host: { secretName: pp-host, key: \"pkcs11:h\" }, platform: { secretName: pp, key: \"pkcs11:p\" } }
  audit: { peer: \"https://audit.example:5445\", url: \"https://audit.example:9443\" }
  inventory: { peer: \"https://inventory.example:5445\", url: \"https://inventory.example:10443\" }
";

/// D16, `req1-iam-community.md` The contract of an Authority Plane: no configuration holds an
/// identity, so the identities and permissions a cluster needs itself are one bootstrap bundle, in
/// the format `identity-sources apply` and `identities apply` read: the prefix identities of the
/// Hosts and of each Plane kind admitting the infrastructure's sources, and an exact identity for
/// each Plane and each group, proved by the first `x509` source, its subject its identifier, each
/// holding what the prefixes give it, since the longest match applies alone. A source stated by
/// name and kind alone is not carried, and no administrator is named until stated.
#[test]
fn d16_the_bootstrap_bundle_states_the_clusters_identities_bound_to_the_infrastructures_sources() {
    let rendered = render(
        "dataPlane:\n  groups:\n    - name: billing\n      selector: plane/data/tenant/platform/profile/native/zone/z1/*\n",
    );
    let bundle = rendered.bundle();
    let base = "permguard://acme.com/global/eu-west-1/platform";
    let toward = |plane: &str, assignments: &[&str]| json!({ "resource": format!("{base}/{plane}"), "assignments": assignments });
    let audit_member = toward("audit-plane/default", &["audit-member@plane/audit/*"]);
    let key_reporter = toward("authority-plane", &["key-reporter@plane/authority"]);
    let prefix = |name: &str, path: &str, permissions: Vec<Value>| {
        json!({
            "name": name,
            "identifier": format!("{base}/{path}"),
            "sources": ["acme-ca", "acme-spire"],
            "permissions": permissions
        })
    };
    let exact = |name: &str, path: &str, permissions: Vec<Value>| {
        json!({
            "name": name,
            "identifier": format!("{base}/{path}"),
            "subject": format!("{base}/{path}"),
            "sources": ["acme-ca"],
            "permissions": permissions
        })
    };
    assert_eq!(
        bundle,
        json!({
            "version": 1,
            "tenant": "platform",
            "identities": [
                prefix("hosts", "host/", vec![
                    toward("audit-plane/default", &["host-member@plane/audit/*"]),
                    toward("inventory-plane/default", &["host-member@plane/inventory/*"]),
                    toward("control-plane/default", &["hosts.enroll@plane/control/*"]),
                ]),
                prefix("control-planes", "control-plane/", vec![audit_member.clone(), key_reporter.clone()]),
                prefix("data-planes", "data-plane/", vec![audit_member.clone()]),
                exact("authority-plane", "authority-plane", vec![audit_member.clone()]),
                exact("inventory-plane", "inventory-plane/default", vec![audit_member.clone(), key_reporter.clone()]),
                exact("audit-plane", "audit-plane/default", vec![key_reporter.clone()]),
                // No exact Control Plane: every one is named, and the prefix covers each (D-019).
                exact("billing", "data-plane/billing", vec![
                    toward("control-plane/default", &[
                        "data-plane-member@plane/control/tenant/platform/profile/native/zone/z1/*",
                        "data-plane-member@plane/data/tenant/platform/profile/native/zone/z1/*",
                    ]),
                    audit_member,
                ]),
            ]
        })
    );
    let script = rendered.get("ConfigMap", "permguard-bootstrap")["data"]["bootstrap.yaml"]
        .as_str()
        .expect("the bundle")
        .to_owned();
    assert!(
        script.contains(
            "permguard authority bootstrap --volume <volume> --server-config <configuration> --file bootstrap.yaml"
        ),
        "{script}"
    );
    assert!(!rendered.has("ConfigMap", "permguard-member-rights"));

    // A source stated whole is carried whole; the first administrator, with the source that
    // proves them, given `authority-admin` toward the Authority Plane.
    let rendered = render(
        "platformPlane:\n  infrastructure:\n    sources:\n      - { name: acme-ca, kind: x509, anchor: { pem: \"acme\" }, crl: [{ url: \"https://pki.acme.com/acme-ca.crl\" }] }\nauthorityPlane:\n  administrator: { name: mario, source: people-ca }\n  identitySources:\n    - { name: people-ca, kind: x509, anchor: { pem: \"people\" } }\n",
    );
    let bundle = rendered.bundle();
    assert_eq!(
        bundle["identity_sources"],
        json!([
            { "name": "acme-ca", "type": "administration", "kind": "x509", "anchor": { "pem": "acme" }, "crl": [{ "url": "https://pki.acme.com/acme-ca.crl" }] },
            { "name": "people-ca", "type": "administration", "kind": "x509", "anchor": { "pem": "people" } }
        ])
    );
    let mario = format!("{base}/identity-pool/default/identity/mario");
    assert_eq!(
        rendered.identity("mario"),
        json!({
            "name": "mario",
            "type": "administration",
            "identifier": mario,
            "subject": mario,
            "sources": ["people-ca"],
            "permissions": [toward("authority-plane", &["authority-admin@plane/authority"])]
        })
    );
    // The Platform Plane publishes the sources by name and kind only.
    let rendered = render(&format!(
        "{PLATFORM_PLANE}  infrastructure:\n    sources:\n      - {{ name: acme-ca, kind: x509, anchor: {{ pem: \"acme\" }} }}\n      - {{ name: acme-spire, kind: spiffe, trust_domain: acme.com }}\n"
    ));
    assert_eq!(
        rendered.config("permguard-platform-plane")["platformPlane"]["infrastructure"],
        json!({ "sources": [{ "name": "acme-ca", "kind": "x509" }, { "name": "acme-spire", "kind": "spiffe" }] })
    );
    refused(
        "authorityPlane:\n  administrator: { name: mario }\n",
        "authorityPlane.administrator names no source",
    );
}

/// Every shape the CI's chart job renders (`.github/workflows/ci.yml`, `helm chart`), with the same
/// values files and `--set`s.
fn ci_shapes() -> [Vec<String>; 9] {
    let file = |path: &str| chart().join(path).display().to_string();
    let ids = vec!["--values".to_owned(), file("ci/identities.yaml")];
    let mut tls = vec!["--values".to_owned(), file("ci/production-controls.yaml")];
    tls.extend(ids.clone());
    tls.extend([
        "--set".to_owned(),
        "authorityPlane.tls.secretName=permguard-authority-plane-tls,controlPlane.tls.secretName=permguard-control-plane-tls,dataPlane.tls.terminatedUpstream=true,dataPlane.tls.trustedProxies={10.0.0.0/8},allInOne.tls.secretName=permguard-all-in-one-tls".to_owned(),
    ]);
    let with = |shape: &[String], extra: &[&str]| -> Vec<String> {
        shape
            .iter()
            .cloned()
            .chain(extra.iter().map(|arg| (*arg).to_owned()))
            .collect()
    };
    let production = [
        "--values",
        &file("values-production.yaml"),
        "--values",
        &file("ci/image-verification.yaml"),
        "--values",
        &file("ci/production-controls.yaml"),
    ]
    .map(str::to_owned);
    [
        tls.clone(),
        with(&production, &["--values", &file("ci/identities.yaml")]),
        with(
            &tls,
            &[
                "--set",
                "allInOne.enabled=true,controlPlane.enabled=false,dataPlane.enabled=false",
            ],
        ),
        with(&tls, &["--set", "persistence.enabled=true"]),
        with(&tls, &["--set", "dataPlane.replicaCount=1"]),
        with(&tls, &["--set", "metrics.serviceMonitor.enabled=true"]),
        with(&tls, &["--set", "image.registry=ghcr.io"]),
        with(
            &ids,
            &[
                "--set",
                "developmentMode=true,autogenerate=true,authorityPlane.assurance.profile=development,controlPlane.assurance.profile=development,dataPlane.groupDefaults.assurance.profile=development",
            ],
        ),
        with(
            &tls,
            &[
                "--set",
                "controlPlane.hostListener.enabled=true,controlPlane.hostListener.tls.secretName=control-plane-host,dataPlane.hostListener.enabled=true,dataPlane.hostListener.tls.secretName=data-plane-host,dataPlane.drainController.enabled=true,dataPlane.drainController.credential.secretName=reclaim-key,dataPlane.drainController.tls.secretName=reclaim-ca",
            ],
        ),
    ]
}

/// Every shape of CI renders, and its bootstrap bundle is one `authority bootstrap` reads and
/// accepts ([`template`]); with the drain controller on, a persisted group's reads toward its
/// Control Plane among them.
#[test]
fn every_ci_shape_renders_a_bundle_authority_bootstrap_accepts() {
    for shape in &ci_shapes() {
        let rendered = template(shape)
            .unwrap_or_else(|error| panic!("`{}` renders: {error}", shape.join(" ")));
        assert!(
            rendered.has("ConfigMap", "permguard-bootstrap"),
            "`{}` renders the bootstrap bundle",
            shape.join(" ")
        );
    }
    let drained = template(&ci_shapes()[8])
        .expect("rendered")
        .identity("reclaim");
    assert!(
        drained["permissions"][0]["assignments"]
            .as_array()
            .expect("the drain controller's reads")
            .iter()
            .any(|written| written
                .as_str()
                .is_some_and(|written| written.starts_with("frontier.read@plane/data/"))),
        "{drained:#}"
    );
}

/// D29, SEC-050, SEC-054 (`req1-iam-community.md` The infrastructure's sources, The trust root): in
/// a partition whose infrastructure is a trust domain alone, the bundle carries the source
/// `anchor`, made from the CA of `platform.anchor`, admitted only by the trust root's exact
/// identities, `…/platform-plane`, `…/authority-plane` and `…/host/<host_id>` of each Host that
/// runs them, each holding what the prefixes give it; a Plane proved by an SVID admits the
/// `spiffe` source by the SPIFFE ID `svids` gives it; an exact identity no source can prove is
/// refused at render.
#[test]
fn d29_a_spiffe_only_partition_proves_its_trust_root_by_the_source_anchor() {
    let base = "permguard://acme.com/global/eu-west-1/platform";
    let host = "0198f2aa-0000-7000-8000-000000000001";
    let spiffe_only = format!(
        "dataPlane: {{ enabled: false }}\ncontrolPlane:\n  credentials: {{ host: {{ secretName: \"\" }}, control: {{ secretName: \"\" }} }}\n  extraConfig: {{ credential: {{ spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\" }} }}, controlPlane: {{ credential: {{ spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\" }} }} }} }}\nplatformPlane:\n  infrastructure:\n    sources:\n      - {{ name: acme-spire, kind: spiffe, trust_domain: acme.com, bundle: {{ url: \"https://spire.acme.com:8443\" }} }}\n    anchor: {{ pem: \"root\", hosts: [{host}] }}\n    svids:\n      \"{base}/audit-plane/default\": spiffe://acme.com/global/eu-west-1/platform/audit-plane/default\n      \"{base}/inventory-plane/default\": spiffe://acme.com/global/eu-west-1/platform/inventory-plane/default\n"
    );
    let rendered = render(&spiffe_only);
    let bundle = rendered.bundle();
    assert_eq!(
        bundle["identity_sources"],
        json!([
            { "name": "acme-spire", "type": "administration", "kind": "spiffe", "trust_domain": "acme.com", "bundle": { "url": "https://spire.acme.com:8443" } },
            { "name": "anchor", "type": "administration", "kind": "x509", "anchor": { "pem": "root" } }
        ])
    );
    assert_eq!(rendered.identity("hosts")["sources"], json!(["acme-spire"]));
    for (name, path) in [
        ("platform-plane", "platform-plane".to_owned()),
        ("authority-plane", "authority-plane".to_owned()),
        (&format!("host-{host}"), format!("host/{host}")),
    ] {
        let identity = rendered.identity(name);
        assert_eq!(identity["sources"], json!(["anchor"]), "{identity:#}");
        assert_eq!(
            identity["subject"],
            format!("{base}/{path}"),
            "{identity:#}"
        );
    }
    assert!(
        rendered
            .identity("platform-plane")
            .get("permissions")
            .is_none()
    );
    assert_eq!(
        rendered.identity(&format!("host-{host}"))["permissions"],
        rendered.identity("hosts")["permissions"],
        "the longest match applies alone: the exact Host holds what the prefix gives"
    );
    let audit = rendered.identity("audit-plane");
    assert_eq!(audit["sources"], json!(["acme-spire"]));
    assert_eq!(
        audit["subject"],
        "spiffe://acme.com/global/eu-west-1/platform/audit-plane/default"
    );

    // No SPIFFE ID for a Plane, and no `x509` source to prove it by its certificate.
    refused(
        &spiffe_only.replace(
            &format!("      \"{base}/audit-plane/default\": spiffe://acme.com/global/eu-west-1/platform/audit-plane/default\n"),
            "",
        ),
        &format!("the bootstrap bundle proves {base}/audit-plane/default by an x509 source"),
    );
    // No Control Plane is proved exactly, whatever this release runs: the prefix covers every one,
    // each named (D-019).
    let further = render(&spiffe_only.replace(
        "controlPlane:\n",
        &format!("controlPlane:\n  identifier: {base}/control-plane/billing\n"),
    ));
    for rendered in [&rendered, &further] {
        let bundle = rendered.bundle().to_string();
        assert!(
            !bundle.contains(
                "\"subject\":\"permguard://acme.com/global/eu-west-1/platform/control-plane"
            ),
            "{bundle}"
        );
        assert!(!bundle.contains("\"name\":\"control-plane\""), "{bundle}");
    }
    refused_by_schema(
        &spiffe_only.replace("hosts: [", "hosts: [not-a-uuid, "),
        "hosts",
    );
}

/// D17 (`req1-iam-community.md` An Authority Plane of another product): `authorityPlane.enabled:
/// false` points the partition at the Authority Plane `platformPlane.authority` names, Permguard's
/// of another release or another product's: no workload of the release runs one, listens on its
/// port or names it, the Platform Plane publishes the one named, where every Host takes its
/// tokens, and the bootstrap bundle is rendered for it to import; its `url` is required.
#[test]
fn d17_a_release_pointed_at_an_external_authority_plane_runs_none() {
    let external = format!(
        "authorityPlane: {{ enabled: false }}\n{PLATFORM_PLANE}  authority: {{ identifier: \"permguard://acme.com/global/eu-west-1/platform/authority-plane\", url: \"https://ap.other.example:8443\" }}\n"
    );
    let external = external.as_str();
    let rendered = render(external);
    let control = rendered.config("permguard-control-plane");
    assert_eq!(control["runtime"]["planes"], json!(["control"]));
    assert!(control.get("authorityPlane").is_none(), "{control:#}");
    let ports = |kind: &str, name: &str, at: &str| -> Vec<String> {
        let document = rendered.get(kind, name);
        let ports = match kind {
            "Deployment" => &document["spec"]["template"]["spec"]["containers"][0]["ports"],
            _ => &document["spec"]["ports"],
        };
        ports
            .as_array()
            .expect(at)
            .iter()
            .map(|port| port["name"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    assert!(
        !ports("Deployment", "permguard-control-plane", "ports").contains(&"authority".to_owned())
    );
    assert!(
        !ports("Service", "permguard-control-plane", "ports").contains(&"authority".to_owned())
    );
    let policy = serde_json::to_string(rendered.get("NetworkPolicy", "permguard-control-plane"))
        .expect("JSON");
    assert!(!policy.contains("8443"), "{policy}");
    assert_eq!(
        rendered.config("permguard-platform-plane")["platformPlane"]["authority"],
        json!({ "identifier": "permguard://acme.com/global/eu-west-1/platform/authority-plane", "url": "https://ap.other.example:8443" })
    );
    let bundle = rendered.get("ConfigMap", "permguard-bootstrap")["data"]["bootstrap.yaml"]
        .as_str()
        .expect("the bundle")
        .to_owned();
    assert!(
        bundle.contains("This release runs no Authority Plane"),
        "{bundle}"
    );
    assert_eq!(
        rendered.identity("hosts")["sources"],
        json!(["acme-ca", "acme-spire"])
    );

    // The all-in-one, every Plane but the Authority Plane in one process.
    let all_in_one = render(
        "authorityPlane: { enabled: false }\nplatformPlane: { authority: { identifier: \"permguard://acme.com/global/eu-west-1/platform/authority-plane\", url: \"https://ap.other.example:8443\" } }\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, tls: { secretName: all-in-one-tls } }\n",
    );
    let config = all_in_one.config("permguard-all-in-one");
    assert_eq!(
        config["runtime"]["planes"],
        json!(["platform", "audit", "control", "data", "inventory"])
    );
    assert!(config.get("authorityPlane").is_none(), "{config:#}");
    assert_eq!(
        all_in_one.get("Deployment", "permguard-all-in-one")["spec"]["template"]["spec"]["containers"]
            [0]["env"]
            .as_array()
            .expect("the environment")
            .iter()
            .find(|variable| variable["name"] == "PERMGUARD_RUNTIME_PLANES")
            .expect("the Planes in the environment")["value"],
        "platform,audit,control,data,inventory",
        "the environment names what the configuration names"
    );
    assert!(config["credential"].is_object());
    assert_eq!(
        config["platformPlane"]["authority"]["url"],
        "https://ap.other.example:8443"
    );

    refused(
        &external.replace(", url: \"https://ap.other.example:8443\"", ""),
        "platformPlane.authority.url is \"\": this release runs no authority Plane to name",
    );
}

/// D29, SEC-054 (`req1-iam-community.md` The infrastructure's sources): the sources are refused at
/// render as the Platform Plane refuses them at start, required but under `autogenerate`, where
/// they are the development CA's; and a workload of the release that is not the trust root is
/// refused a credential of a kind no source has, as its Host refuses to start on it: an SVID where
/// every source is `x509`, a certificate where every source is `spiffe`.
#[test]
fn d29_the_infrastructures_sources_are_checked_at_render() {
    refused(
        "platformPlane:\n  infrastructure:\n    sources: []\n",
        "platformPlane.infrastructure.sources is required",
    );
    for (sources, key) in [
        ("- { kind: x509 }", "name"),
        ("- { name: corp-idp, kind: oidc }", "kind"),
    ] {
        refused_by_schema(
            &format!("platformPlane:\n  infrastructure:\n    sources:\n      {sources}\n"),
            key,
        );
    }
    for (sources, why) in [
        (
            "- { name: acme-ca, kind: x509 }\n      - { name: acme-ca, kind: spiffe }",
            "platformPlane.infrastructure.sources[1].name names \"acme-ca\" again",
        ),
        ("- { name: anchor, kind: x509 }", "the trust root's source"),
    ] {
        refused(
            &format!("platformPlane:\n  infrastructure:\n    sources:\n      {sources}\n"),
            why,
        );
    }
    let developing = render(
        "developmentMode: true\nauthorityPlane: { assurance: { profile: development } }\nautogenerate: true\nplatformPlane:\n  infrastructure:\n    sources: []\ncontrolPlane:\n  assurance: { profile: development }\ndataPlane: { groupDefaults: { assurance: { profile: development } } }\n",
    );
    assert_eq!(developing.identity("hosts")["sources"], json!(["local"]));

    let ca_only =
        "platformPlane:\n  infrastructure:\n    sources:\n      - { name: acme-ca, kind: x509 }\n";
    let svid_group = "dataPlane:\n  groups:\n    - name: billing\n      selector: plane/data/*\n      credentials: { host: { secretName: \"\" } }\n      extraConfig: { credential: { spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } } }\n";
    refused(
        &format!("{ca_only}{svid_group}"),
        "dataPlane.groups[billing].credentials.host is an SVID, of kind spiffe, and platformPlane.infrastructure.sources names no source of that kind",
    );
    render(svid_group);
    let spiffe_only = "platformPlane:\n  infrastructure:\n    sources:\n      - { name: acme-spire, kind: spiffe }\n    anchor: { pem: \"root\" }\n    svids:\n      \"permguard://acme.com/global/eu-west-1/platform/audit-plane/default\": spiffe://acme.com/global/eu-west-1/platform/audit-plane/default\n      \"permguard://acme.com/global/eu-west-1/platform/inventory-plane/default\": spiffe://acme.com/global/eu-west-1/platform/inventory-plane/default\n      \"permguard://acme.com/global/eu-west-1/platform/data-plane/default\": spiffe://acme.com/global/eu-west-1/platform/data-plane/default\n      \"permguard://acme.com/global/eu-west-1/platform/control-plane/default\": spiffe://acme.com/global/eu-west-1/platform/control-plane/default\n";
    // No workload of the release but the trust root is proved by a certificate there.
    refused(
        spiffe_only,
        "controlPlane.credentials.host is a certificate, of kind x509, and platformPlane.infrastructure.sources names no source of that kind",
    );
    // Without the trust root's own anchor nothing proves the Authority Plane, which takes no SVID.
    refused(
        &format!(
            "{}controlPlane:\n  credentials: {{ host: {{ secretName: \"\" }}, control: {{ secretName: \"\" }} }}\n  extraConfig: {{ credential: {{ spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\" }} }}, controlPlane: {{ credential: {{ spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\" }} }} }} }}\ndataPlane: {{ enabled: false }}\n",
            spiffe_only.replace("    anchor: { pem: \"root\" }\n", "")
        ),
        "the bootstrap bundle proves permguard://acme.com/global/eu-west-1/platform/authority-plane by an x509 source, and platformPlane.infrastructure.sources names none: the Authority Plane is of the trust root and takes no SVID. State the CA certificate of platform.anchor in platformPlane.infrastructure.anchor.pem",
    );
    let svid_control = format!(
        "{spiffe_only}controlPlane:\n  credentials: {{ host: {{ secretName: \"\" }}, control: {{ secretName: \"\" }} }}\n  extraConfig: {{ credential: {{ spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\" }} }}, controlPlane: {{ credential: {{ spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\" }} }} }} }}\n"
    );
    refused(
        &svid_control,
        "dataPlane.groups[default].credentials.host is a certificate, of kind x509, and platformPlane.infrastructure.sources names no source of that kind",
    );
    // The trust root proves itself by a certificate whatever the sources name (SEC-050).
    render(&format!("{svid_control}dataPlane: {{ enabled: false }}\n"));
}

/// TD-5: a mirror mirrors the Control Plane's ledgers, so its task is on that tree; one stated on
/// the Data Plane's would mirror nothing, and is refused.
#[test]
fn a_mirror_on_the_data_plane_tree_is_refused() {
    refused(
        "\
dataPlane:
  groups:
    - name: billing
      selector: plane/data/tenant/platform/profile/native/zone/billing/*
      tasks:
        - type: policy.mirror
          selector: plane/data/tenant/platform/profile/native/zone/billing/ledger/main
",
        "mirrors the Control Plane's ledgers",
    );
}

/// A Control Plane on the `postgresql-s3` backend (iteration 03, WP-28.1), as a test states it:
/// with the secret store its references are resolved from and its keys sealed in the `file`
/// custody, which the backend needs (BUG-0385).
const SHARED_BACKEND: &str = "\
controlPlane:
  assurance: { profile: development, custody: { provider: file } }
  extraConfig:
    operations:
      secrets: { provider: directory, directory: /etc/permguard-storage }
      keys: { kek_ref: kek }
  persistence: { enabled: false }
  storage:
    backend: postgresql-s3
    postgresql: { host: db.internal, database: permguard, user: permguard, passwordRef: postgres-password }
    s3: { endpoint: \"https://s3.internal:9000\", region: eu-west-1, bucket: permguard, accessKey: AKIA, secretRef: s3-secret }
";

/// On `postgresql-s3` the Control Plane keeps no volume: no claim, no init container that writes
/// one, its working directory an emptyDir, and its configuration names the database and the bucket
/// with references to their secrets, never the secrets.
#[test]
fn a_control_plane_on_postgresql_s3_keeps_no_volume() {
    let claims = |rendered: &Rendered| -> Vec<Value> {
        rendered
            .all("PersistentVolumeClaim")
            .into_iter()
            .map(|claim| claim["metadata"]["name"].clone())
            .collect()
    };
    let rendered = render(SHARED_BACKEND);
    assert_eq!(
        claims(&rendered),
        ["permguard-authority-plane"],
        "the Authority Plane stays on files, and alone keeps a volume"
    );
    let spec = &rendered.get("Deployment", "permguard-control-plane")["spec"]["template"]["spec"];
    assert!(
        spec["initContainers"]
            .as_array()
            .is_none_or(|init| init.iter().all(|c| c["name"] != "claim")),
        "no claim on a volume it does not keep"
    );
    let state = spec["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|volume| volume["name"] == "state")
        .expect("the working directory");
    assert_eq!(state["emptyDir"], json!({}));
    let storage = &rendered.config("permguard-control-plane")["storage"];
    assert_eq!(storage["backend"], "postgresql-s3");
    assert_eq!(storage["postgresql"]["host"], "db.internal");
    assert_eq!(storage["postgresql"]["password_ref"], "postgres-password");
    assert_eq!(storage["s3"]["access_key"], "AKIA");
    assert_eq!(storage["s3"]["secret_ref"], "s3-secret");
    // The Data Plane stays on files: nothing of the backend reaches its configuration.
    assert!(
        rendered.config("permguard-data-plane-default")["storage"]["backend"].is_null(),
        "the Data Plane keeps its volume"
    );
    // The Authority Plane beside it has a store of its own: its bootstrap names its volume, and none
    // where it keeps its state on the shared backend.
    let bootstrap = |rendered: &Rendered| {
        rendered.get("ConfigMap", "permguard-bootstrap")["data"]["bootstrap.yaml"]
            .as_str()
            .expect("the bundle")
            .to_owned()
    };
    let script = bootstrap(&rendered);
    assert!(
        script.contains(
            "#   permguard authority bootstrap --volume <volume> --server-config <configuration> "
        ),
        "{script}"
    );
    let rendered = render(&on_shared_backend("authorityPlane", "authority"));
    assert_eq!(
        claims(&rendered),
        ["permguard-control-plane"],
        "the Control Plane stays on files"
    );
    let script = bootstrap(&rendered);
    assert!(
        script.contains(
            "#   permguard authority bootstrap --server-config <configuration> --file bootstrap.yaml"
        ),
        "{script}"
    );
}

/// What the server refuses on `postgresql-s3` the chart refuses first: a volume it would not use,
/// a connection stated in part, and a backend that is none.
#[test]
fn a_control_plane_on_postgresql_s3_is_refused_what_its_server_refuses() {
    refused(
        &SHARED_BACKEND.replace("enabled: false", "enabled: true"),
        "set controlPlane.persistence.enabled=false",
    );
    refused(
        &SHARED_BACKEND.replace("bucket: permguard, ", ""),
        "needs controlPlane.storage.s3.bucket",
    );
    refused(
        &SHARED_BACKEND.replace("host: db.internal, ", ""),
        "needs controlPlane.storage.postgresql.host",
    );
    refused(
        &SHARED_BACKEND.replace("backend: postgresql-s3", "backend: mysql"),
        "controlPlane.storage.backend=mysql is no backend",
    );
}

/// BUG-0385: the bucket's scheme and encryption, the secret store and the key custody, refused as
/// the server refuses them, read as it reads them: the environment over the configuration.
#[test]
fn a_control_plane_on_postgresql_s3_is_refused_its_connection_and_keys_as_its_server() {
    let endpoint = "https://s3.internal:9000";
    let s3 = "secretRef: s3-secret }";
    let with_encryption = |value: &str| {
        SHARED_BACKEND.replace(
            s3,
            &format!("secretRef: s3-secret, encryption: \"{value}\" }}"),
        )
    };
    let with_env = |name: &str, value: &str| {
        format!("{SHARED_BACKEND}  extraEnv: [{{ name: {name}, value: \"{value}\" }}]\n")
    };
    refused(
        &SHARED_BACKEND.replace(endpoint, "http://s3.internal:9000"),
        "a bucket is reached in the clear only under developmentMode",
    );
    refused(
        &SHARED_BACKEND.replace(endpoint, "s3.internal:9000"),
        "the bucket is reached at `https://host:port`",
    );
    refused(
        &with_env("PERMGUARD_STORAGE_S3_ENDPOINT", "http://s3.internal:9000"),
        "a bucket is reached in the clear only under developmentMode",
    );
    refused(
        &with_encryption("none"),
        "unencrypted only under developmentMode",
    );
    refused(
        &with_env("PERMGUARD_STORAGE_S3_ENCRYPTION", "none"),
        "unencrypted only under developmentMode",
    );
    for wrong in ["aes256", "kms:"] {
        refused(
            &with_encryption(wrong),
            "`managed`, `kms:<key>` or, under developmentMode, `none`",
        );
    }
    render(&with_encryption("kms:alias/permguard"));
    render(&with_encryption("managed"));
    refused(
        &SHARED_BACKEND.replace(
            "      secrets: { provider: directory, directory: /etc/permguard-storage }\n",
            "",
        ),
        "from the Host's secret store, and none is configured",
    );
    refused(
        &with_env("PERMGUARD_SECRETS_PROVIDER", "none"),
        "from the Host's secret store, and none is configured",
    );
    refused(
        &SHARED_BACKEND.replace(", custody: { provider: file }", ""),
        "on controlPlane.storage.backend=postgresql-s3 no key is kept in the clear",
    );
    refused(
        &SHARED_BACKEND.replace(
            "{ provider: file }",
            "{ provider: file, identity: development }",
        ),
        "on controlPlane.storage.backend=postgresql-s3 no key is kept in the clear",
    );
    // In development the bucket may be reached in the clear and keep what it is given as given:
    // the server alone checks the loopback address.
    render(&format!(
        "developmentMode: true\nauthorityPlane: {{ assurance: {{ profile: development }} }}\ndataPlane: {{ enabled: false }}\n{}",
        SHARED_BACKEND
            .replace(endpoint, "http://127.0.0.1:9000")
            .replace(s3, "secretRef: s3-secret, encryption: none }")
    ));
}

/// From `production` a Control Plane on `postgresql-s3` makes its identity offline in the
/// database (WP-28.5): the `identity` init container provisions it with the server's
/// configuration and no volume, and the Host starts on the recorded witness.
#[test]
fn from_production_a_control_plane_on_postgresql_s3_makes_its_identity_in_the_database() {
    let witness = format!("sha256:{}", "ab".repeat(32));
    let rendered = render(
        &SHARED_BACKEND
            .replace("profile: development", "profile: production")
            .replace(
                "  persistence: { enabled: false }\n",
                &format!("  persistence: {{ enabled: false }}\n  identity: {{ witness: \"{witness}\" }}\n"),
            ),
    );
    let spec = &rendered.get("Deployment", "permguard-control-plane")["spec"]["template"]["spec"];
    let identity = spec["initContainers"]
        .as_array()
        .expect("init containers")
        .iter()
        .find(|c| c["name"] == "identity")
        .expect("an identity container");
    let args: Vec<&str> = identity["args"]
        .as_array()
        .expect("args")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        args,
        vec![
            "host",
            "identity",
            "provision",
            "--if-missing",
            "--server-config",
            "/etc/permguard/config.yml"
        ]
    );
    assert!(
        spec["initContainers"]
            .as_array()
            .expect("init containers")
            .iter()
            .all(|c| c["name"] != "claim"),
        "no claim on a volume it does not keep"
    );
    let server = &spec["containers"][0]["env"];
    assert!(
        server
            .as_array()
            .expect("env")
            .iter()
            .any(|env| env["name"] == "PERMGUARD_HOST_IDENTITY_WITNESS"
                && env["value"] == witness.as_str())
    );
}

/// On `postgresql-s3` a control plane runs several replicas behind its one Service, and
/// autoscales: its state is in what arbitrates (WP-28.6). On a volume, and for an all-in-one, one.
#[test]
fn a_control_plane_on_postgresql_s3_runs_several_replicas() {
    let rendered = render(&format!(
        "{SHARED_BACKEND}  replicaCount: 3\n  autoscaling: {{ enabled: true, minReplicas: 2, maxReplicas: 6 }}\n"
    ));
    let workload = rendered.get("Deployment", "permguard-control-plane");
    assert!(
        workload["spec"]["replicas"].is_null(),
        "the autoscaler owns the count"
    );
    let autoscaler = rendered.get("HorizontalPodAutoscaler", "permguard-control-plane");
    assert_eq!(autoscaler["spec"]["maxReplicas"], 6);
    let fixed = render(&format!("{SHARED_BACKEND}  replicaCount: 3\n"));
    assert_eq!(
        fixed.get("Deployment", "permguard-control-plane")["spec"]["replicas"],
        3
    );
    // On a volume the refusal stands.
    refused(
        "controlPlane:\n  replicaCount: 2\n",
        "controlPlane.replicaCount=2",
    );
    // Several instances share their secrets: none mints its own.
    refused(
        &format!("autogenerate: true\n{SHARED_BACKEND}  replicaCount: 2\n"),
        "each instance would mint its own secrets",
    );
    refused(
        &format!(
            "autogenerate: true\n{SHARED_BACKEND}  autoscaling: {{ enabled: true, minReplicas: 2, maxReplicas: 4 }}\n"
        ),
        "each instance would mint its own secrets",
    );
    render(&format!("autogenerate: true\n{SHARED_BACKEND}"));
}

/// BUG-0386: the backend is stated once. The server runs on `extraConfig.storage.backend` and on
/// `PERMGUARD_STORAGE_BACKEND` over the value the replica guard, the volume and the identity follow,
/// so a different one stated there is refused, whichever way it points.
#[test]
fn a_control_plane_backend_stated_twice_is_refused() {
    let replicas = format!("{SHARED_BACKEND}  replicaCount: 3\n");
    refused(
        &replicas.replace(
            "  extraConfig:\n",
            "  extraConfig:\n    storage: { backend: files }\n",
        ),
        "controlPlane.extraConfig.storage.backend is files and controlPlane.storage.backend is postgresql-s3",
    );
    refused(
        &format!("{replicas}  extraEnv: [{{ name: PERMGUARD_STORAGE_BACKEND, value: files }}]\n"),
        "controlPlane.extraEnv sets PERMGUARD_STORAGE_BACKEND to \"files\" and controlPlane.storage.backend is postgresql-s3",
    );
    refused(
        "controlPlane:\n  extraConfig: { storage: { backend: postgresql-s3 } }\n",
        "controlPlane.extraConfig.storage.backend is postgresql-s3 and controlPlane.storage.backend is files",
    );
    // The same backend stated again says nothing new.
    let rendered = render(&format!(
        "{replicas}  extraEnv: [{{ name: PERMGUARD_STORAGE_BACKEND, value: postgresql-s3 }}]\n"
    ));
    assert_eq!(
        rendered.get("Deployment", "permguard-control-plane")["spec"]["replicas"],
        3
    );
}

/// D-005, D-032: every workload the chart renders runs one Plane, in every shape of CI, but the
/// all-in-one, which runs the six: read from the configuration it starts with and from
/// `PERMGUARD_RUNTIME_PLANES`, which the server reads over it.
#[test]
fn no_workload_of_the_release_runs_two_planes_but_the_all_in_one() {
    let mut alone = BTreeSet::new();
    let mut judge = |what: &str, rendered: &Rendered| {
        for (name, text) in host_configs(rendered) {
            let config: Value = serde_norway::from_str(&text).expect("config.yml is YAML");
            let planes: Vec<&str> = match config["runtime"]["planes"].as_array() {
                Some(planes) => planes
                    .iter()
                    .map(|plane| plane.as_str().expect("a Plane's name"))
                    .collect(),
                // A group names none, and runs what its image's server holds: the Data Plane.
                None => {
                    let workload = rendered
                        .all("StatefulSet")
                        .into_iter()
                        .chain(rendered.all("Deployment"))
                        .find(|workload| workload["metadata"]["name"] == name.as_str())
                        .unwrap_or_else(|| panic!("{what}: no workload of {name}"));
                    let image = workload["spec"]["template"]["spec"]["containers"][0]["image"]
                        .as_str()
                        .expect("an image");
                    assert!(image.contains("/data-plane"), "{what}: {name} runs {image}");
                    vec!["data"]
                }
            };
            if name == "permguard-all-in-one" {
                assert_eq!(
                    planes,
                    [
                        "platform",
                        "authority",
                        "audit",
                        "control",
                        "data",
                        "inventory"
                    ],
                    "{what}"
                );
                continue;
            }
            assert_eq!(planes.len(), 1, "{what}: {name} runs {planes:?}");
            assert!(
                name.contains(&format!("-{}-plane", planes[0])),
                "{what}: {name} runs {planes:?}"
            );
            // No section of another Plane, which its server would not run.
            for plane in [
                "platform",
                "authority",
                "audit",
                "control",
                "data",
                "inventory",
            ] {
                assert_eq!(
                    config.get(format!("{plane}Plane")).is_some(),
                    plane == planes[0],
                    "{what}: {name} states the section of {plane}: {text}"
                );
            }
            alone.insert(planes[0].to_owned());
        }
        for workload in rendered.all("Deployment") {
            let name = workload["metadata"]["name"].as_str().unwrap();
            let env = &workload["spec"]["template"]["spec"]["containers"][0]["env"];
            for variable in env.as_array().into_iter().flatten() {
                if variable["name"] == "PERMGUARD_RUNTIME_PLANES" {
                    assert_eq!(name, "permguard-all-in-one", "{what}: {variable}");
                }
            }
        }
    };
    for shape in &ci_shapes() {
        let what = shape.join(" ");
        judge(
            &what,
            &template(shape).unwrap_or_else(|error| panic!("`{what}` renders: {error}")),
        );
    }
    judge(SHARED_PLANES, &render(SHARED_PLANES));
    assert_eq!(
        alone.into_iter().collect::<Vec<_>>(),
        [
            "audit",
            "authority",
            "control",
            "data",
            "inventory",
            "platform"
        ],
        "every Plane is judged on a Host of its own"
    );
}

/// D-005: the Authority Plane has a workload of its own, and with it a Host's credential, a claim,
/// a Service, an Operations API, a policy and a disruption budget that are nobody else's; the
/// Control Plane keeps nothing of it.
#[test]
fn the_authority_plane_has_its_own_identity_volume_service_and_policy() {
    let rendered = render(
        "authorityPlane:\n  resources: { limits: { memory: 77Mi } }\n  nodeSelector: { disk: fast }\n  service: { annotations: { team: identity } }\n  hostListener: { enabled: true, tls: { secretName: authority-plane-host } }\n  replicaCount: 1\n",
    );
    let name = "permguard-authority-plane";
    let workload = rendered.get("Deployment", name);
    assert_eq!(workload["spec"]["replicas"], 1);
    let pod = &workload["spec"]["template"]["spec"];
    let container = &pod["containers"][0];
    assert!(
        container["image"]
            .as_str()
            .unwrap()
            .contains("/authority-plane:"),
        "{}",
        container["image"]
    );
    assert_eq!(container["resources"]["limits"]["memory"], "77Mi");
    assert_eq!(pod["nodeSelector"]["disk"], "fast");
    let mounted = |what: &str| -> Vec<String> {
        pod["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|volume| match what {
                "claim" => volume["persistentVolumeClaim"]["claimName"].as_str(),
                _ => volume["secret"]["secretName"].as_str(),
            })
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(mounted("claim"), [name]);
    let secrets = mounted("secret");
    for secret in [
        "authority-plane-host",
        "authority-plane",
        "authority-plane-tls",
        "platform-anchor",
    ] {
        assert!(
            secrets.iter().any(|held| held == secret),
            "{secret}: {secrets:?}"
        );
    }
    assert!(
        secrets
            .iter()
            .all(|held| !held.starts_with("control-plane")),
        "{secrets:?}"
    );
    let config = rendered.config(name);
    assert_eq!(config["runtime"]["planes"], json!(["authority"]));
    assert_eq!(config["credential"]["key"], "pkcs11:authority-plane-host");
    assert_eq!(
        config["authorityPlane"]["credential"]["key"],
        "pkcs11:authority-plane"
    );
    assert_eq!(config["host"]["addr"], "0.0.0.0:5443");
    assert_eq!(config["admin"]["addr"], "0.0.0.0:5444");
    assert!(config.get("peer").is_none(), "no Host dials it: {config:#}");

    let service = rendered.get("Service", name);
    assert_eq!(service["metadata"]["annotations"]["team"], "identity");
    let ports: Vec<i64> = service["spec"]["ports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|port| port["port"].as_i64().unwrap())
        .collect();
    assert_eq!(ports, [8443]);
    assert!(rendered.has("PersistentVolumeClaim", name));
    for kind in ["NetworkPolicy", "PodDisruptionBudget"] {
        let selector = match kind {
            "NetworkPolicy" => &rendered.get(kind, name)["spec"]["podSelector"],
            _ => &rendered.get(kind, name)["spec"]["selector"],
        };
        assert_eq!(
            selector["matchLabels"]["app.kubernetes.io/component"], "authority-plane",
            "{kind}"
        );
    }
    // Whole: a port more is one the policy opens to everybody, and a rule less one nobody reaches.
    let open: Vec<Value> = [8443, 5443, 5444]
        .iter()
        .map(|port| json!({ "ports": [{ "port": port, "protocol": "TCP" }] }))
        .collect();
    assert_eq!(
        rendered.get("NetworkPolicy", name)["spec"]["ingress"],
        Value::Array(open)
    );
    assert_eq!(
        service["spec"]["selector"]["app.kubernetes.io/component"],
        "authority-plane"
    );
    assert_eq!(
        pod_labels(workload)["app.kubernetes.io/component"],
        "authority-plane"
    );
    assert_eq!(
        rendered.get("Service", &format!("{name}-host"))["spec"]["ports"][0]["port"],
        5444
    );

    // Nothing of it is left beside the Control Plane.
    let control = rendered.config("permguard-control-plane");
    assert_eq!(control["runtime"]["planes"], json!(["control"]));
    assert!(control.get("authorityPlane").is_none(), "{control:#}");
    for kind in ["Deployment", "Service", "NetworkPolicy"] {
        let text = rendered.get(kind, "permguard-control-plane").to_string();
        for gone in ["8443", "authority-plane"] {
            assert!(!text.contains(gone), "{kind} names {gone}: {text}");
        }
    }
}

/// D-005: the Authority Plane needs no Control Plane beside it, and turned off nothing of it is
/// rendered: a release of the Data Plane alone runs none where another release does.
#[test]
fn a_release_without_a_control_plane_runs_its_authority_plane() {
    let alone = render("controlPlane: { enabled: false }\ndataPlane: { enabled: false }\n");
    let workloads: Vec<&Value> = alone
        .all("Deployment")
        .into_iter()
        .chain(alone.all("StatefulSet"))
        .map(|workload| &workload["metadata"]["name"])
        .collect();
    assert_eq!(workloads, ["permguard-authority-plane"]);
    assert!(
        !alone.bundle()["identities"]
            .as_array()
            .expect("identities")
            .is_empty(),
        "its bootstrap bundle is rendered"
    );

    let off = render(&format!(
        "authorityPlane: {{ enabled: false }}\ncontrolPlane: {{ enabled: false }}\n{PLATFORM_PLANE}  authority: {{ url: \"https://ap.example:8443\" }}\n"
    ));
    for document in &off.0 {
        let name = document["metadata"]["name"].as_str().unwrap();
        assert!(!name.contains("authority-plane"), "{name}");
    }
    assert!(off.has("StatefulSet", "permguard-data-plane-default"));

    // The default runs it: where another does, the refusal of what it lacks says how to say so.
    let refusal = render_with(
        "controlPlane: { enabled: false }\nauthorityPlane: { credentials: { host: { secretName: \"\" } } }\n",
        &[],
    )
    .err()
    .expect("refused");
    assert!(
        refusal.contains("where another runs it, set authorityPlane.enabled=false"),
        "{refusal}"
    );
    refused(
        "authorityPlane: { enabled: false }\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\n",
        "nothing is enabled: this values file deploys no plane at all",
    );
}

/// D-034: what the values of 0.4.4 said in the Control Plane's place is refused by its name, with
/// the value that takes its place, and never read; and so are the values of 0.4.4 kept whole by
/// `helm upgrade --reuse-values`.
#[test]
fn the_old_values_of_the_authority_plane_are_refused_by_name() {
    for (old, was, is) in [
        (
            "credentials: { authority: { secretName: authority-plane } }",
            "controlPlane.credentials.authority is now ",
            "authorityPlane.credentials.authority",
        ),
        (
            "credentials: { authority: { key: \"pkcs11:a\" } }",
            "controlPlane.credentials.authority is now ",
            "authorityPlane.credentials.host",
        ),
        (
            "ports: { authority: 8443 }",
            "controlPlane.ports.authority is now ",
            "authorityPlane.ports.http and authorityPlane.ports.grpc",
        ),
        (
            "assurance: { custody: { tokens: kms } }",
            "controlPlane.assurance.custody.tokens is now ",
            "authorityPlane.assurance.custody.tokens",
        ),
        (
            "extraConfig: { authorityPlane: { tokens: { ttl: 10m } } }",
            "controlPlane.extraConfig.authorityPlane is now ",
            "authorityPlane.extraConfig.authorityPlane",
        ),
        (
            "extraConfig: { operations: { keys: { rings: { authority.tokens: { rotate_after: 30d } } } } }",
            "controlPlane.extraConfig.operations.keys.rings names `authority.tokens`, which is now of ",
            "authorityPlane.extraConfig.operations.keys.rings",
        ),
        (
            "extraEnv: [{ name: PERMGUARD_AUTHORITY_HTTP_ADDR, value: \"0.0.0.0:8443\" }]",
            "controlPlane.extraEnv sets PERMGUARD_AUTHORITY_HTTP_ADDR, which is now of ",
            "authorityPlane.extraEnv",
        ),
        (
            "extraEnv: [{ name: PERMGUARD_KEYS_TOKENS_CUSTODY, value: kms }]",
            "controlPlane.extraEnv sets PERMGUARD_KEYS_TOKENS_CUSTODY, which is now of ",
            "authorityPlane.extraEnv",
        ),
    ] {
        let refusal = render_with(&format!("controlPlane: {{ {old} }}\n"), &[])
            .err()
            .unwrap_or_else(|| panic!("the chart reads the old `{old}`"));
        for part in [was, is] {
            assert!(refusal.contains(part), "`{old}`: `{part}`: {refusal}");
        }
        // Also where the release runs no Authority Plane: a value nobody reads is a mistake.
        let refusal = render_with(
            &format!(
                "authorityPlane: {{ enabled: false }}\n{PLATFORM_PLANE}  authority: {{ url: \"https://ap.example:8443\" }}\ncontrolPlane: {{ {old} }}\n"
            ),
            &[],
        )
        .err()
        .unwrap_or_else(|| panic!("the chart reads the old `{old}`"));
        assert!(refusal.contains(was), "`{old}`: {refusal}");
        // Beside the all-in-one no Control Plane's workload runs, and 0.4.4 read it as little.
        let beside = |stated: &str| {
            render(&format!(
                "allInOne: {{ enabled: true, tls: {{ secretName: all-in-one-tls }} }}\npersistence: {{ enabled: true }}\ndataPlane: {{ enabled: false }}\ncontrolPlane: {{ enabled: false, {stated} }}\n"
            ))
        };
        assert_eq!(beside(old).0, beside("replicaCount: 1").0, "`{old}`");
    }
    // An empty old value says nothing, as 0.4.4's own defaults did.
    render("controlPlane: { credentials: { authority: { secretName: \"\", key: \"\" } } }\n");

    // `--reuse-values`: the chart's own new defaults are not in the values at all.
    refused(
        "authorityPlane: { ports: null, tls: null, storage: null }\ncontrolPlane: { ports: { authority: 8443 } }\n",
        "Upgrade with --reset-then-reuse-values, or with the release's own values file.",
    );

    // Each is refused by the one template of an upgrade, before any other reads the values.
    for values in [
        "controlPlane: { ports: { authority: 8443 } }\n",
        "authorityPlane: { ports: null, tls: null, storage: null, service: null, egress: null }\n",
    ] {
        refused(
            values,
            "execution error at (permguard/templates/upgrade.yaml:",
        );
    }
}

/// The sections of an `extraConfig` the chart reads, each by its keys, as its templates list them.
fn sections_read() -> Vec<Vec<String>> {
    let helpers = std::fs::read_to_string(chart().join("templates/_helpers.tpl")).unwrap();
    let (_, block) = helpers
        .split_once("define \"permguard.refuseNoSection\"")
        .expect("the helper");
    let (_, list) = block.split_once("$sections := \"").expect("its list");
    let (list, _) = list.split_once('"').expect("its end");
    list.split(' ')
        .map(|path| path.split('/').map(str::to_owned).collect())
        .collect()
}

/// A section of an `extraConfig` given as null, or as anything that holds no settings, is refused
/// by a sentence that names it, at each depth and in each workload: it would hide what the chart
/// states there, and no template could read below it. A null setting states nothing, as before.
#[test]
fn a_section_given_as_null_is_refused_by_its_name() {
    /// `{a: {b: value}}`, and `a.b`.
    fn nested(keys: &[String], value: &str) -> (String, String) {
        let stated = keys.iter().rev().fold(value.to_owned(), |inner, key| {
            format!("{{ \"{key}\": {inner} }}")
        });
        (stated, keys.join("."))
    }
    let refused = |values: &str, named: &str, is: &str| {
        let refusal = render_with(values, &[])
            .err()
            .unwrap_or_else(|| panic!("the chart reads `{named}` given as {is}"));
        assert!(
            refusal.contains(&format!(
                "{named} is {is}, where a section of settings goes: leave it out, or state them."
            )) && refusal.contains("execution error at (permguard/templates/upgrade.yaml:"),
            "`{named}`: {refusal}"
        );
    };
    let all_in_one = |extra: &str| {
        format!(
            "allInOne: {{ enabled: true, tls: {{ secretName: all-in-one-tls }}, extraConfig: {extra} }}\ncontrolPlane: {{ enabled: false }}\ndataPlane: {{ enabled: false }}\n"
        )
    };
    // Every section and every one it is in, where one process runs every Plane.
    let mut told = BTreeSet::new();
    for path in sections_read() {
        for depth in 1..=path.len() {
            if told.insert(path[..depth].to_vec()) {
                let (stated, named) = nested(&path[..depth], "null");
                refused(
                    &all_in_one(&stated),
                    &format!("allInOne.extraConfig.{named}"),
                    "null",
                );
            }
        }
    }
    assert!(told.len() > 30, "{told:?}");

    // In each other workload, and in a group of the Data Plane as in all of them.
    for (values, label) in [
        ("controlPlane: { extraConfig: STATED }\n", "controlPlane"),
        (
            "authorityPlane: { extraConfig: STATED }\n",
            "authorityPlane",
        ),
        (
            "platformPlane: { enabled: true, extraConfig: STATED }\n",
            "platformPlane",
        ),
        (
            "auditPlane: { enabled: true, extraConfig: STATED }\n",
            "auditPlane",
        ),
        (
            "inventoryPlane: { enabled: true, extraConfig: STATED }\n",
            "inventoryPlane",
        ),
        ("dataPlane: { extraConfig: STATED }\n", "dataPlane"),
        (
            "dataPlane: { groups: [{ name: a, selector: plane/data/a/* }, { name: b, selector: plane/data/b/*, extraConfig: STATED }] }\n",
            "dataPlane.groups[b]",
        ),
    ] {
        for (stated, named, is) in [
            ("{ operations: null }", "operations", "null"),
            ("{ operations: { keys: null } }", "operations.keys", "null"),
            ("{ storage: [] }", "storage", "a list"),
            ("{ host: { otel: \"on\" } }", "host.otel", "a value"),
        ] {
            refused(
                &values.replace("STATED", stated),
                &format!("{label}.extraConfig.{named}"),
                is,
            );
        }
    }

    // A null setting is no section, a workload that does not run reads none, and an `extraConfig`
    // that is null states nothing: what is refused then is what it lacks.
    render("controlPlane: { extraConfig: { operations: { keys: { kek_ref: null } } } }\n");
    render("inventoryPlane: { enabled: false, extraConfig: { operations: null } }\n");
    self::refused(
        "controlPlane: { extraConfig: null }\n",
        "controlPlane: its Host keeps no signing rings",
    );
}

/// What a template reads below a section of an `extraConfig` is below one of [`sections_read`].
#[test]
fn every_section_a_template_reads_below_is_listed() {
    let listed = sections_read();
    let roots: BTreeSet<&str> = listed.iter().map(|path| path[0].as_str()).collect();
    let mut read = 0;
    for entry in std::fs::read_dir(chart().join("templates")).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for call in text.split("dig \"").skip(1) {
            let mut keys = Vec::new();
            let mut rest = call;
            while let Some((key, after)) = rest.split_once('"') {
                if key.is_empty() {
                    break;
                }
                keys.push(key.to_owned());
                let Some(next) = after.strip_prefix(" \"") else {
                    break;
                };
                rest = next;
            }
            if !roots.contains(keys[0].as_str()) || keys.len() < 2 {
                continue;
            }
            read += 1;
            let below = &keys[..keys.len() - 1];
            assert!(
                listed.iter().any(|path| path.starts_with(below)),
                "{} reads {}, and permguard.refuseNoSection does not list {}",
                path.display(),
                keys.join("."),
                below.join("/")
            );
        }
    }
    assert!(read > 30, "{read}");
}

/// D-032: each Host keeps its identity, its keys and its Plane's state in a schema and under a
/// prefix of its own. Two workloads on one of either are refused, whichever way each says it and
/// as its server resolves it; a prefix inside the other's is one of them too.
#[test]
fn two_hosts_on_one_schema_or_one_prefix_are_refused() {
    let authority = on_shared_backend("authorityPlane", "authority")
        .replace("user: permguard,", "user: permguard, schema: authority,")
        .replace(
            "bucket: permguard,",
            "bucket: permguard, prefix: authority/,",
        );
    let pair = |schema: &str, prefix: &str| {
        format!(
            "{authority}{}",
            SHARED_BACKEND
                .replace("user: permguard,", &format!("user: permguard, {schema}"))
                .replace(
                    "bucket: permguard,",
                    &format!("bucket: permguard, {prefix}")
                )
        )
    };
    let schemas = "authorityPlane.storage.postgresql and controlPlane.storage.postgresql name one schema, authority of db.internal:5432/permguard";
    let apart = pair("schema: control,", "prefix: control/,");
    render(&apart);
    refused(&pair("schema: authority,", "prefix: control/,"), schemas);
    // One bucket: the same prefix, one inside the other's, and none, which is the whole bucket.
    for prefix in [
        "prefix: authority/,",
        "prefix: authority,",
        "prefix: authority/control/,",
        "",
    ] {
        refused(
            &pair("schema: control,", prefix),
            "in one bucket, https://s3.internal:9000/permguard: each Host keeps its objects under a prefix of its own",
        );
    }
    // A name that only begins alike is another prefix.
    render(&pair("schema: control,", "prefix: authority-2/,"));
    // Another database, or another bucket, parts them as well.
    render(&pair("schema: authority,", "prefix: control/,").replacen(
        "database: permguard",
        "database: authority",
        1,
    ));
    render(&pair("schema: control,", "prefix: authority/,").replacen(
        "bucket: permguard",
        "bucket: authority",
        1,
    ));
    // None stated is the role's search path, `public` of one database for both.
    refused(
        &pair("", "prefix: control/,").replace("schema: authority,", ""),
        "name one schema, public of db.internal:5432/permguard",
    );
    // As the server resolves it: `extraConfig` over the values, the environment over both.
    refused(
        &format!(
            "{apart}  extraEnv: [{{ name: PERMGUARD_STORAGE_POSTGRESQL_SCHEMA, value: authority }}]\n"
        ),
        schemas,
    );
    refused(
        &apart.replacen(
            "  extraConfig:\n",
            "  extraConfig:\n    storage: { postgresql: { schema: control } }\n",
            1,
        ),
        "name one schema, control of db.internal:5432/permguard",
    );
    render(&format!(
        "{}  extraEnv: [{{ name: PERMGUARD_STORAGE_POSTGRESQL_SCHEMA, value: control }}]\n",
        pair("schema: authority,", "prefix: control/,")
    ));
    // What a variable takes from a Secret is not in the values: the server judges it, and the chart
    // still judges the store it says nothing of.
    let from_a_secret = |values: String, settings: &[&str]| {
        let variables: Vec<String> = settings
            .iter()
            .map(|setting| {
                format!("{{ name: PERMGUARD_STORAGE_{setting}, valueFrom: {{ secretKeyRef: {{ name: s, key: k }} }} }}")
            })
            .collect();
        format!("{values}  extraEnv: [{}]\n", variables.join(", "))
    };
    for setting in ["HOST", "PORT", "DATABASE", "SCHEMA"] {
        let setting = format!("POSTGRESQL_{setting}");
        render(&from_a_secret(
            pair("schema: authority,", "prefix: control/,"),
            &[&setting],
        ));
        refused(
            &from_a_secret(
                pair("schema: authority,", "prefix: authority/,"),
                &[&setting],
            ),
            "authorityPlane.storage.s3.prefix is \"authority\" and controlPlane.storage.s3.prefix is \"authority\", in one bucket",
        );
    }
    for setting in ["ENDPOINT", "BUCKET", "PREFIX"] {
        let setting = format!("S3_{setting}");
        render(&from_a_secret(
            pair("schema: control,", "prefix: authority/,"),
            &[&setting],
        ));
        refused(
            &from_a_secret(
                pair("schema: authority,", "prefix: authority/,"),
                &[&setting],
            ),
            schemas,
        );
    }
    render(&from_a_secret(
        pair("schema: authority,", "prefix: authority/,"),
        &["POSTGRESQL_SCHEMA", "S3_PREFIX"],
    ));
}

/// D-029: each workload's server takes the sections of its own Plane, so a section of another
/// Plane, and another Plane named in `runtime.planes`, are refused at render, where it is stated,
/// with the workloads that take it. The sections are those the servers know: the ones the core
/// types (`KNOWN_SECTIONS`) and the ones a Plane ships in its configuration, so a section one of
/// them gains is judged here, as a Plane's or as every Host's, before the chart takes it in silence.
#[test]
fn a_section_its_server_refuses_is_refused_at_render() {
    const OWNED: [&str; 10] = [
        "authorityPlane",
        "controlPlane",
        "dataPlane",
        "platformPlane",
        "auditPlane",
        "inventoryPlane",
        "experimental",
        "membership",
        "notp",
        "tenants",
    ];
    // What every Host's server reads, whichever Plane it runs.
    const EVERY_HOSTS: [&str; 21] = [
        "admin",
        "assurance",
        "audit",
        "credential",
        "dpop",
        "host",
        "inventory",
        "limits",
        "log",
        "objectives",
        "operations",
        "peer",
        "platform",
        "public",
        "revocation",
        "runtime",
        "shutdown",
        "storage",
        "telemetry",
        "time",
        "tls",
    ];
    // What a server's shipped configuration still names of another Plane, to go with the sections
    // its server stops reading (WP-07, and the Control Plane's offer of an Authority Plane).
    const STILL_SHIPPED: [(&str, &str); 5] = [
        ("authorityPlane", "experimental"),
        ("platformPlane", "experimental"),
        ("auditPlane", "experimental"),
        ("inventoryPlane", "experimental"),
        ("controlPlane", "authorityPlane"),
    ];
    let taken: BTreeMap<&str, Vec<&str>> = [
        ("authorityPlane", vec!["authorityPlane"]),
        (
            "controlPlane",
            vec![
                "controlPlane",
                "experimental",
                "membership",
                "notp",
                "tenants",
            ],
        ),
        (
            "dataPlane",
            vec!["dataPlane", "experimental", "membership", "tenants"],
        ),
        ("platformPlane", vec!["platformPlane"]),
        ("auditPlane", vec!["auditPlane"]),
        ("inventoryPlane", vec!["inventoryPlane"]),
    ]
    .into();
    let stated = |workload: &str, section: &str| {
        let extra = format!("extraConfig: {{ {section}: {{}} }}");
        if workload == "dataPlane" {
            format!("{SHARED_PLANES}dataPlane: {{ {extra} }}\n")
        } else {
            beside(workload, &extra)
        }
    };
    let judge = |workload: &str, takes: &[&str]| {
        let label = if workload == "dataPlane" {
            "dataPlane.groups[default]"
        } else {
            workload
        };
        for section in OWNED {
            if takes.contains(&section) {
                render(&stated(workload, section));
                continue;
            }
            // The old place of the Authority Plane's settings has a message of its own.
            if (workload, section) == ("controlPlane", "authorityPlane") {
                continue;
            }
            refused(
                &stated(workload, section),
                &format!("{label}.extraConfig states `{section}`, which its server does not take"),
            );
        }
    };
    std::thread::scope(|scope| {
        for (workload, takes) in &taken {
            scope.spawn(|| judge(workload, takes));
        }
    });
    let refusal = render_with(&stated("auditPlane", "membership"), &[])
        .err()
        .expect("refused");
    assert!(
        refusal
            .contains("it belongs in the extraConfig of controlPlane, dataPlane. Remove it here."),
        "{refusal}"
    );

    // What each server ships in its configuration, written or offered in a comment: a line that
    // opens a section and nothing more.
    let source = |path: &str| {
        let path = chart().join("../..").join(path);
        std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    };
    let mut known: BTreeSet<String> = BTreeSet::new();
    for (workload, takes) in &taken {
        let component = workload.trim_end_matches("Plane");
        let path = format!("crates/permguard-{component}-plane/config.template.yml");
        let shipped: BTreeSet<String> = source(&path)
            .lines()
            .filter_map(|line| line.strip_prefix("# ").unwrap_or(line).strip_suffix(':'))
            .filter(|section| {
                section.starts_with(|first: char| first.is_ascii_lowercase())
                    && section.chars().all(|of| of.is_ascii_alphanumeric())
            })
            .map(str::to_owned)
            .collect();
        assert!(
            shipped.contains(*workload),
            "{path}: its own section: {shipped:?}"
        );
        for section in shipped
            .iter()
            .filter(|section| OWNED.contains(&section.as_str()))
        {
            // Still written there, and read by no Plane but the Control and the Data Plane.
            if STILL_SHIPPED.contains(&(workload, section)) {
                continue;
            }
            assert!(
                takes.contains(&section.as_str()),
                "{path} ships `{section}` and the chart refuses it of {workload}"
            );
        }
        for (_, section) in STILL_SHIPPED.iter().filter(|(of, _)| of == workload) {
            assert!(
                shipped.contains(*section) && !takes.contains(section),
                "{path} no longer ships `{section}`, or its server takes it: STILL_SHIPPED is stale"
            );
        }
        known.extend(shipped);
    }
    let core = source("crates/permguard-core/src/config_file.rs");
    let (_, core) = core
        .split_once("const KNOWN_SECTIONS: [&str; ")
        .expect("the core names the sections it types");
    let (core, _) = core.split_once("];").expect("the list ends");
    let core: BTreeSet<String> = core
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert!(core.len() > 15 && core.contains("experimental"), "{core:?}");
    known.extend(core);
    let judged: BTreeSet<String> = OWNED
        .into_iter()
        .chain(EVERY_HOSTS)
        .map(str::to_owned)
        .collect();
    assert_eq!(
        judged.len(),
        OWNED.len() + EVERY_HOSTS.len(),
        "no section is both a Plane's and every Host's"
    );
    assert_eq!(
        known, judged,
        "the sections the servers know, and those judged here: a new one is a Plane's, in the chart's list too (`checks.yaml`), or every Host's"
    );
    // Every Host's, in every workload; `telemetry`, the older spelling of `host`, is refused by name.
    let every: Vec<String> = EVERY_HOSTS
        .iter()
        .filter(|section| **section != "telemetry")
        .map(|section| format!("{section}: {{}}"))
        .collect();
    let every = format!("extraConfig: {{ {} }}", every.join(", "));
    for workload in taken.keys() {
        render(&if *workload == "dataPlane" {
            format!("{SHARED_PLANES}dataPlane: {{ {every} }}\n")
        } else {
            beside(workload, &every)
        });
    }

    // `runtime.planes` of a workload that is not the all-in-one: its own Plane, or nothing.
    for (values, why) in [
        (
            "controlPlane: { extraConfig: { runtime: { planes: [control, authority] } } }\n",
            "controlPlane.extraConfig.runtime.planes names `authority`: this workload runs the Plane `control` alone",
        ),
        (
            "controlPlane: { extraEnv: [{ name: PERMGUARD_RUNTIME_PLANES, value: \"control,authority\" }] }\n",
            "controlPlane.extraEnv PERMGUARD_RUNTIME_PLANES names `authority`",
        ),
        (
            "authorityPlane: { extraConfig: { runtime: { planes: [control] } } }\n",
            "authorityPlane.extraConfig.runtime.planes names `control`: this workload runs the Plane `authority` alone",
        ),
        (
            "dataPlane: { extraConfig: { runtime: { planes: [data, audit] } } }\n",
            "dataPlane.groups[default].extraConfig.runtime.planes names `audit`",
        ),
    ] {
        refused(values, why);
    }
    render("controlPlane: { extraConfig: { runtime: { planes: [control] } } }\n");
}

/// D-029: each workload's server takes its own Plane's variables, and refuses to start on another
/// Plane's (`Config::check_environment`), so one stated in `extraEnv` is refused at render; and so
/// is one of a Plane the all-in-one does not run, which nothing there would read. The names are
/// those the Planes declare. What Permguard's clients read is no setting: every server passes over
/// it, and so does the chart.
#[test]
fn another_planes_variable_is_refused_of_every_workload() {
    use permguard_core::config::CLIENT_VARIABLES;
    use permguard_core::planes::settings::PlaneSettingKeys;

    let planes = [
        ("authority", PlaneSettingKeys::AUTHORITY),
        ("audit", PlaneSettingKeys::AUDIT),
        ("control", PlaneSettingKeys::CONTROL),
        ("data", PlaneSettingKeys::DATA),
        ("inventory", PlaneSettingKeys::INVENTORY),
        ("platform", PlaneSettingKeys::PLATFORM),
    ];
    let environment = |workload: &str, names: &[&str]| {
        let stated: Vec<String> = names
            .iter()
            .map(|name| format!("{{ name: {name}, value: \"1.3\" }}"))
            .collect();
        let stated = format!("extraEnv: [{}]", stated.join(", "));
        if workload == "data" {
            format!("{SHARED_PLANES}dataPlane: {{ {stated} }}\n")
        } else {
            beside(&format!("{workload}Plane"), &stated)
        }
    };
    for (workload, own) in planes {
        let label = if workload == "data" {
            "dataPlane.groups[default]".to_owned()
        } else {
            format!("{workload}Plane")
        };
        for (plane, keys) in planes {
            if plane == workload {
                continue;
            }
            let names = keys.settings();
            // One is enough of each prefix, which the names below are held to.
            let tried: Vec<&str> = names
                .into_iter()
                .filter(|name| name.ends_with("_HTTP_ADDR") || name.ends_with("_RECOVERY"))
                .collect();
            assert!(!tried.is_empty(), "{plane}");
            for name in tried {
                let why = if (workload, plane) == ("control", "authority") {
                    format!(
                        "controlPlane.extraEnv sets {name}, which is now of authorityPlane.extraEnv"
                    )
                } else {
                    format!(
                        "{label}.extraEnv sets {name}, a setting of the Plane `{plane}`, and this workload runs {workload}: its server does not take it."
                    )
                };
                refused(&environment(workload, &[name]), &why);
            }
        }
        // Its own, and what a client reads.
        let own: Vec<&str> = own
            .settings()
            .into_iter()
            .filter(|name| name.ends_with("_TLS_MIN_VERSION"))
            .collect();
        assert!(!own.is_empty(), "{workload}");
        render(&environment(workload, &own));
        if workload != "control" {
            render(&environment(workload, CLIENT_VARIABLES_OF_A_PLANE));
        }
    }

    // The chart's prefixes are every Plane's names, and reach no variable of the Host's.
    let prefixes = [
        ("authority", vec!["PERMGUARD_AUTHORITY_"]),
        (
            "audit",
            vec!["PERMGUARD_AUDIT_PLANE_", "PERMGUARD_AUDIT_RECOVERY"],
        ),
        ("control", vec!["PERMGUARD_CONTROL_"]),
        ("data", vec!["PERMGUARD_DATA_"]),
        ("inventory", vec!["PERMGUARD_INVENTORY_PLANE_"]),
        ("platform", vec!["PERMGUARD_PLATFORM_PLANE_"]),
    ];
    for ((plane, keys), (named, prefixes)) in planes.iter().zip(&prefixes) {
        assert_eq!(plane, named);
        for name in keys.settings() {
            assert!(
                prefixes.iter().any(|prefix| name.starts_with(prefix)),
                "{plane} declares {name}, which the chart's check does not know: {prefixes:?}"
            );
        }
    }
    let clients: BTreeSet<&str> = CLIENT_VARIABLES
        .iter()
        .copied()
        .filter(|name| {
            prefixes
                .iter()
                .flat_map(|(_, prefixes)| prefixes)
                .any(|prefix| name.starts_with(prefix))
        })
        .collect();
    assert_eq!(
        clients,
        CLIENT_VARIABLES_OF_A_PLANE.iter().copied().collect(),
        "the clients' variables under a Plane's prefix are those the chart passes over"
    );

    // The all-in-one: every Plane's, but of one it does not run.
    let all_in_one = |stated: &str| {
        ALL_IN_ONE
            .replace("PERSISTS", "true")
            .replace("PROFILE", "production")
            .replace(
                "allInOne: { enabled: true,",
                &format!("allInOne: {{ {stated}, enabled: true,"),
            )
    };
    let audit = "extraEnv: [{ name: PERMGUARD_AUDIT_PLANE_HTTP_TLS_MIN_VERSION, value: \"1.3\" }]";
    render(&all_in_one(audit));
    refused(
        &(all_in_one(&format!(
            "{audit}, extraConfig: {{ runtime: {{ planes: [control, data] }} }}"
        ))
        .replace("platform: { url: \"\" }\n", "")
            + "authorityPlane: { enabled: false }\n"),
        "allInOne.extraEnv sets PERMGUARD_AUDIT_PLANE_HTTP_TLS_MIN_VERSION, a setting of the Plane `audit`, and this workload runs control, data: nothing in it would read it.",
    );
}

/// What Permguard's clients read under a Plane's prefix, which no server reads and none refuses.
const CLIENT_VARIABLES_OF_A_PLANE: &[&str] = &[
    "PERMGUARD_AUTHORITY_TLS_CA_FILE",
    "PERMGUARD_AUTHORITY_TLS_SERVER_NAME",
    "PERMGUARD_CONTROL_PLANE",
    "PERMGUARD_CONTROL_PLANE_ENDPOINT",
    "PERMGUARD_DATA_PLANE",
    "PERMGUARD_DATA_PLANE_ENDPOINT",
];

/// A Data Plane's server registers no shared backend and refuses to start on one
/// (`permguard_runtime::composition::storage`), so a group that states it is refused at render,
/// wherever it says so.
#[test]
fn a_data_plane_group_has_no_other_backend_than_its_volume() {
    for (stated, at) in [
        (
            "extraConfig: { storage: { backend: postgresql-s3 } }",
            "extraConfig.storage.backend is postgresql-s3",
        ),
        (
            "extraEnv: [{ name: PERMGUARD_STORAGE_BACKEND, value: postgresql-s3 }]",
            "extraEnv PERMGUARD_STORAGE_BACKEND is postgresql-s3",
        ),
        (
            "extraEnv: [{ name: PERMGUARD_STORAGE_BACKEND, valueFrom: { secretKeyRef: { name: s, key: k } } }]",
            "extraEnv PERMGUARD_STORAGE_BACKEND is taken from elsewhere (valueFrom)",
        ),
    ] {
        let why = |group: &str| {
            format!(
                "dataPlane.groups[{group}].{at}, and a Data Plane's server has no other backend than `files`"
            )
        };
        refused(&format!("dataPlane: {{ {stated} }}\n"), &why("default"));
        refused(
            &format!(
                "dataPlane:\n  groups:\n    - {{ name: edge, selector: \"plane/data/*\", {stated} }}\n"
            ),
            &why("edge"),
        );
    }
    render(
        "dataPlane: { extraConfig: { storage: { backend: files } }, extraEnv: [{ name: PERMGUARD_STORAGE_BACKEND, value: files }] }\n",
    );
}

/// The Authority Plane's gRPC on a port of its own is a listener its server binds: each is open
/// where it is named, and nothing refuses it.
#[test]
fn the_authority_planes_grpc_may_have_a_port_of_its_own() {
    let rendered = render("authorityPlane: { ports: { grpc: 8444 } }\n");
    let public = &rendered.config("permguard-authority-plane")["authorityPlane"]["public"];
    assert_eq!(public["http"]["addr"], "0.0.0.0:8443");
    assert_eq!(public["grpc"]["addr"], "0.0.0.0:8444");
    assert_eq!(public["grpc"]["tls"], public["http"]["tls"]);
    let ports = |list: &Value, key: &str| -> BTreeSet<i64> {
        list.as_array()
            .expect("the ports")
            .iter()
            .filter_map(|port| port[key].as_i64())
            .collect()
    };
    let pod = &rendered.get("Deployment", "permguard-authority-plane")["spec"]["template"]["spec"]
        ["containers"][0]["ports"];
    let service = &rendered.get("Service", "permguard-authority-plane")["spec"]["ports"];
    assert_eq!(
        ports(pod, "containerPort"),
        BTreeSet::from([5443, 8443, 8444])
    );
    assert_eq!(ports(service, "port"), BTreeSet::from([8443, 8444]));
    let policy = rendered.get("NetworkPolicy", "permguard-authority-plane");
    assert!(
        policy["spec"]["ingress"]
            .as_array()
            .expect("the rules")
            .iter()
            .any(|rule| ports(&rule["ports"], "port").contains(&8444)),
        "{policy:#}"
    );
}

/// What every token names as its issuer and the Platform Plane publishes is the address the
/// Authority Plane's listener answers at: its Service's, or the `publicUrl` in front of it.
#[test]
fn the_published_authority_is_the_address_it_serves() {
    for (stated, url) in [
        ("", "https://permguard-authority-plane:8443"),
        (
            "authorityPlane: { ports: { http: 9999, grpc: 9999 } }\n",
            "https://permguard-authority-plane:9999",
        ),
        (
            "authorityPlane: { publicUrl: \"https://authority.acme.com\" }\n",
            "https://authority.acme.com",
        ),
    ] {
        let rendered = render(&format!("{SHARED_PLANES}{stated}"));
        let http =
            &rendered.config("permguard-authority-plane")["authorityPlane"]["public"]["http"];
        assert_eq!(http["public_url"], url);
        assert_eq!(
            rendered.config("permguard-platform-plane")["platformPlane"]["authority"]["url"],
            url
        );
        let port = http["addr"].as_str().unwrap().rsplit_once(':').unwrap().1;
        let service = rendered.get("Service", "permguard-authority-plane");
        assert_eq!(service["spec"]["ports"][0]["port"].to_string(), port);
    }
    refused(
        "authorityPlane: { publicUrl: \"http://authority.acme.com\" }\n",
        "authorityPlane.publicUrl is \"http://authority.acme.com\"",
    );
}

/// SEC-050: the Control Plane is no longer of the trust root, so it may take an SVID for its Host
/// and for itself, beside an Authority Plane that may not; and nothing asks for one: every other
/// test here proves each by a certificate.
#[test]
fn a_control_plane_may_take_an_svid_and_the_trust_root_may_not() {
    const SVID: &str = "{ spiffe: { socket: \"unix:///run/spire/sockets/agent.sock\" } }";
    let svid = |workload: &str, space: &str| {
        format!(
            "{workload}:\n  credentials: {{ host: {{ secretName: \"\" }}, {space}: {{ secretName: \"\" }} }}\n  extraConfig: {{ credential: {SVID}, {space}Plane: {{ credential: {SVID} }} }}\n"
        )
    };
    let rendered = render(&svid("controlPlane", "control"));
    let config = rendered.config("permguard-control-plane");
    for credential in [&config["credential"], &config["controlPlane"]["credential"]] {
        assert_eq!(
            credential,
            &json!({ "spiffe": { "socket": "unix:///run/spire/sockets/agent.sock" } })
        );
    }
    assert!(
        rendered.config("permguard-authority-plane")["credential"]["cert"].is_string(),
        "the trust root proves itself by a certificate beside it"
    );
    refused(
        &svid("authorityPlane", "authority"),
        "authorityPlane.extraConfig states an SVID for the Host, and authorityPlane runs the Authority Plane",
    );
}

/// The `authority.tokens` ring is the Authority Plane's: a regulated Control Plane beside one, or
/// beside another product's, keeps none, and its custody is asked for of the Authority Plane alone.
#[test]
fn a_regulated_control_plane_keeps_no_tokens_ring() {
    let regulated = |plane: &str, custody: &str| {
        format!(
            "{plane}:\n  assurance:\n    profile: regulated\n    custody:\n      {custody}\n      pkcs11: {{ module: /m.so, tokenLabel: t, pinRef: p }}\n"
        )
    };
    // The Host's custody in a file, and each ring the Control Plane keeps in the token: of the
    // tokens' ring nothing is stated, so a workload that kept one would be refused for it first.
    const BUT_THE_TOKENS: &str = "provider: file\n      identity: pkcs11\n      operations: pkcs11";
    let external = format!(
        "authorityPlane: {{ enabled: false }}\n{PLATFORM_PLANE}  authority: {{ url: \"https://ap.example:8443\" }}\n"
    );
    for beside in ["", &external] {
        refused(
            &format!("{}{beside}", regulated("controlPlane", BUT_THE_TOKENS)),
            "controlPlane: the `regulated` profile keeps `control.attest` and `data.attest`, which take the Host's custody, in HSM or KMS custody",
        );
        let rendered = render_verified(&format!(
            "{}{beside}dataPlane: {{ enabled: false }}\n",
            regulated("controlPlane", "provider: pkcs11")
        ));
        let control = rendered.config("permguard-control-plane").to_string();
        assert!(!control.contains("tokens"), "{control}");
    }
    // The Authority Plane is asked for it, in the same words.
    refused(
        &regulated("authorityPlane", BUT_THE_TOKENS),
        "authorityPlane: the `regulated` profile keeps `authority.tokens` in HSM or KMS custody (pkcs11 or kms), and its custody is `file`",
    );
}

/// The chart renders an autoscaler for the Control Plane and for the groups alone: turned on for
/// another workload it left the count to an autoscaler nobody made, so it is refused with the count
/// to state; the Authority Plane's values have no such key.
#[test]
fn only_the_control_plane_and_the_groups_autoscale() {
    for plane in ["platformPlane", "auditPlane", "inventoryPlane"] {
        refused(
            &beside(plane, "autoscaling: { enabled: true }"),
            &format!("{plane}.autoscaling.enabled is true, and the chart renders no autoscaler"),
        );
    }
    refused_as_unknown(
        "authorityPlane: { autoscaling: { enabled: true } }\n",
        "autoscaling",
    );
}

/// Every single workload whose Host may keep its state on `postgresql-s3`, by its key in the
/// values, its Plane's space and its component.
const SHARED_STORES: [(&str, &str, &str); 4] = [
    ("authorityPlane", "authority", "authority-plane"),
    ("controlPlane", "control", "control-plane"),
    ("auditPlane", "audit", "audit-plane"),
    ("inventoryPlane", "inventory", "inventory-plane"),
];

/// [`SHARED_BACKEND`] of the workload `plane`, on and with the TLS and the credentials it needs.
fn on_shared_backend(plane: &str, space: &str) -> String {
    SHARED_BACKEND.replacen(
        "controlPlane:\n",
        &format!(
            "{plane}:\n  enabled: true\n  tls: {{ secretName: {space}-tls }}\n  credentials: {{ host: {{ secretName: {space}-host, key: \"pkcs11:{space}-host\" }}, {space}: {{ secretName: {space}, key: \"pkcs11:{space}\" }} }}\n"
        ),
        1,
    )
}

/// [`SHARED_PLANES`], with `stated` among the values of `plane`.
fn beside(plane: &str, stated: &str) -> String {
    let key = format!("{plane}:\n");
    if SHARED_PLANES.contains(&key) {
        SHARED_PLANES.replace(&key, &format!("{key}  {stated}\n"))
    } else {
        format!("{SHARED_PLANES}{key}  {stated}\n")
    }
}

/// D-010: on `postgresql-s3` every workload states its database and its bucket, keeps no volume and
/// keeps no key in the clear, each refused naming the workload, as the Control Plane's are.
#[test]
fn every_plane_on_postgresql_s3_states_its_database_and_its_bucket() {
    for (plane, space, component) in SHARED_STORES {
        let values = on_shared_backend(plane, space);
        let rendered = render(&values);
        let storage = &rendered.config(&format!("permguard-{component}"))["storage"];
        assert_eq!(storage["backend"], "postgresql-s3", "{plane}");
        assert_eq!(storage["postgresql"]["host"], "db.internal", "{plane}");
        assert!(
            !rendered.has("PersistentVolumeClaim", &format!("permguard-{component}")),
            "{plane} keeps no volume"
        );
        for (stated, missing) in [
            ("host: db.internal, ", "postgresql.host"),
            ("database: permguard, ", "postgresql.database"),
            ("user: permguard, ", "postgresql.user"),
            ("endpoint: \"https://s3.internal:9000\", ", "s3.endpoint"),
            ("region: eu-west-1, ", "s3.region"),
            ("bucket: permguard, ", "s3.bucket"),
            ("accessKey: AKIA, ", "s3.accessKey"),
            (", secretRef: s3-secret", "s3.secretRef"),
        ] {
            assert!(values.contains(stated), "{stated}");
            refused(
                &values.replace(stated, ""),
                &format!("{plane}.storage.backend=postgresql-s3 needs {plane}.storage.{missing}."),
            );
        }
        refused(
            &values.replace(
                "persistence: { enabled: false }",
                "persistence: { enabled: true }",
            ),
            &format!("set {plane}.persistence.enabled=false"),
        );
        refused(
            &values.replace("https://s3.internal:9000", "http://s3.internal:9000"),
            &format!("{plane}.storage.s3.endpoint is \"http://s3.internal:9000\""),
        );
        refused(
            &values.replace(
                "      secrets: { provider: directory, directory: /etc/permguard-storage }\n",
                "",
            ),
            &format!("set {plane}.extraConfig.operations.secrets"),
        );
        refused(
            &values.replace(", custody: { provider: file }", ""),
            &format!("on {plane}.storage.backend=postgresql-s3 no key is kept in the clear"),
        );
        refused(
            &format!("autogenerate: true\n{values}  replicaCount: 2\n"),
            &format!("{plane} on postgresql-s3 with several replicas and autogenerate=true"),
        );
        // Several replicas behind one Service, on what arbitrates; one on a volume.
        let several = render(&format!("{values}  replicaCount: 2\n"));
        assert_eq!(
            several.get("Deployment", &format!("permguard-{component}"))["spec"]["replicas"],
            2,
            "{plane}"
        );
    }
}

/// D-010: a backend that is none is refused of every workload, and the shared store of a workload
/// that cannot keep its state there: the Platform Plane, whose server has no such backend, and the
/// all-in-one, which runs a Data Plane. A backend is never stated for every Host at once.
#[test]
fn a_backend_that_is_none_is_refused_for_every_plane() {
    for (plane, space, _) in SHARED_STORES {
        refused(
            &on_shared_backend(plane, space).replace("backend: postgresql-s3", "backend: postgres"),
            &format!("{plane}.storage.backend=postgres is no backend"),
        );
    }
    let all_in_one = |stated: &str| {
        ALL_IN_ONE
            .replace("PERSISTS", "true")
            .replace("PROFILE", "production")
            .replace(
                "allInOne: { enabled: true,",
                &format!("allInOne: {{ {stated}, enabled: true,"),
            )
    };
    render(&beside("platformPlane", "storage: { backend: files }"));
    render(&all_in_one("storage: { backend: files }"));
    for (stated, at) in [
        ("storage: { backend: postgresql-s3 }", "storage.backend"),
        (
            "extraConfig: { storage: { backend: postgresql-s3 } }",
            "extraConfig.storage.backend",
        ),
        (
            "extraEnv: [{ name: PERMGUARD_STORAGE_BACKEND, value: postgresql-s3 }]",
            "extraEnv PERMGUARD_STORAGE_BACKEND",
        ),
    ] {
        refused(
            &beside("platformPlane", stated),
            &format!("platformPlane.{at} is postgresql-s3, and the Platform Plane's server"),
        );
        refused(
            &all_in_one(stated),
            &format!("allInOne.{at} is postgresql-s3, and the all-in-one runs a Data Plane"),
        );
    }
    for (key, value) in [
        ("backend", "postgresql-s3"),
        ("postgresql", "{ schema: shared }"),
        ("s3", "{ prefix: shared/ }"),
    ] {
        refused(
            &format!("hostControls: {{ storage: {{ {key}: {value} }} }}\n"),
            &format!("hostControls.storage.{key} is not what every Host declares alike"),
        );
    }
}

/// D-010: the backend is stated once in every workload, as in the Control Plane's
/// ([`a_control_plane_backend_stated_twice_is_refused`]).
#[test]
fn the_backend_is_stated_once_in_every_workload() {
    for (plane, space, _) in SHARED_STORES {
        let values = on_shared_backend(plane, space);
        refused(
            &values.replace(
                "  extraConfig:\n",
                "  extraConfig:\n    storage: { backend: files }\n",
            ),
            &format!(
                "{plane}.extraConfig.storage.backend is files and {plane}.storage.backend is postgresql-s3"
            ),
        );
        refused(
            &format!("{values}  extraEnv: [{{ name: PERMGUARD_STORAGE_BACKEND, value: files }}]\n"),
            &format!(
                "{plane}.extraEnv sets PERMGUARD_STORAGE_BACKEND to \"files\" and {plane}.storage.backend is postgresql-s3"
            ),
        );
        render(&format!(
            "{values}  extraEnv: [{{ name: PERMGUARD_STORAGE_BACKEND, value: postgresql-s3 }}]\n"
        ));
    }
}

/// TS-10, D-010: from `production` an identity made offline outlives its Pod, in every workload:
/// one on an `emptyDir` would be made again in every Pod, and its witness with it.
#[test]
fn an_identity_made_offline_outlives_its_pod_in_every_workload() {
    for plane in [
        "authorityPlane",
        "controlPlane",
        "platformPlane",
        "auditPlane",
        "inventoryPlane",
    ] {
        let values = beside(plane, "persistence: { enabled: false }");
        refused(
            &values,
            &format!(
                "{plane}: from `production` the Host starts only on the witness of an identity made offline"
            ),
        );
    }
    refused(
        &ALL_IN_ONE
            .replace("PERSISTS", "false")
            .replace("PROFILE", "production"),
        "allInOne: from `production` the Host starts only on the witness of an identity made offline",
    );
}

/// TD-2, D-010: the Operations API serves mutual TLS from its Secret, which every workload names;
/// what the configuration says of it beside the values is judged by the workload's own listener.
#[test]
fn the_operations_api_names_its_secret_in_every_workload() {
    for plane in [
        "authorityPlane",
        "controlPlane",
        "dataPlane",
        "auditPlane",
        "inventoryPlane",
    ] {
        refused(
            &beside(plane, "hostListener: { enabled: true }"),
            &format!("{plane}.hostListener is enabled and names no tls.secretName"),
        );
        refused(
            &beside(plane, "hostListener: { allow: [a] }"),
            &format!("{plane}.hostListener.allow is gone"),
        );
    }
    for plane in [
        "authorityPlane",
        "controlPlane",
        "auditPlane",
        "inventoryPlane",
    ] {
        refused(
            &beside(
                plane,
                "hostListener: { enabled: true, tls: { secretName: host-tls } }, extraConfig: { admin: { addr: \"0.0.0.0:5444\" } }",
            )
            .replace(" }, extraConfig", " }\n  extraConfig"),
            &format!("{plane}: extraConfig states `admin` and hostListener is enabled"),
        );
    }
    // The Data Plane's listener says nothing of another workload's.
    let other = "dataPlane: { hostListener: { enabled: true, tls: { secretName: host-tls } } }\n";
    render(&format!(
        "{}{other}",
        beside(
            "auditPlane",
            "extraConfig: { admin: { addr: \"127.0.0.1:5444\" } }"
        )
    ));
}

/// The Authority Plane a release runs names one issuer in every token, and the partition's record
/// names the same to every Host: another `platformPlane.authority.url` beside it, or another
/// `public_url` of its listener, is refused with both ways out, and an equal one passes.
#[test]
fn a_release_that_runs_the_authority_plane_publishes_no_other_issuer() {
    let workload = format!("{PLATFORM_PLANE}  authority: {{ url: URL }}\n");
    let all_in_one = format!(
        "{}platformPlane: {{ authority: {{ url: URL }} }}\n",
        ALL_IN_ONE
            .replace("PERSISTS", "true")
            .replace("PROFILE", "production")
    );
    // A release that runs no Platform Plane publishes no record, and is told the same.
    let no_platform = "platformPlane: { authority: { url: URL } }\n".to_owned();
    for (values, own) in [
        (&workload, "https://permguard-authority-plane:8443"),
        (&all_in_one, "https://permguard-all-in-one:8443"),
        (&no_platform, "https://permguard-authority-plane:8443"),
    ] {
        let stated = |url: &str| values.replace("URL", &format!("\"{url}\""));
        refused(
            &stated("https://other.example:8443"),
            &format!(
                "platformPlane.authority.url is \"https://other.example:8443\", and this release runs the partition's Authority Plane, whose every token names \"{own}\" as its issuer: no Host would accept one. State the address in authorityPlane.publicUrl, which both take, or, where another release or product runs the Authority Plane, set authorityPlane.enabled=false."
            ),
        );
        // Equal to the Service's, and to `authorityPlane.publicUrl`; a last `/` says nothing.
        render(&stated(own));
        render(&format!(
            "{}authorityPlane: {{ publicUrl: \"https://other.example:8443\" }}\n",
            stated("https://other.example:8443/")
        ));
        refused(
            &format!(
                "{}authorityPlane: {{ publicUrl: \"https://other.example:8443\" }}\n",
                stated(own)
            ),
            "whose every token names \"https://other.example:8443\" as its issuer",
        );
    }

    let published = render(
        &(workload.replace("URL", "\"https://other.example:8443/\"")
            + "authorityPlane: { publicUrl: \"https://other.example:8443/\" }\n"),
    );
    assert_eq!(
        published.config("permguard-platform-plane")["platformPlane"]["authority"]["url"],
        "https://other.example:8443"
    );
    assert_eq!(
        published.config("permguard-authority-plane")["authorityPlane"]["public"]["http"]["public_url"],
        "https://other.example:8443"
    );

    // The listener's own `public_url`, over the value.
    let workload = workload.replace("URL", "\"\"");
    let all_in_one = all_in_one.replace("URL", "\"\"");
    let listener = "extraConfig: { authorityPlane: { public: { http: { public_url: \"https://other.example:8443\" } } } }";
    let environment = "extraEnv: [{ name: PERMGUARD_AUTHORITY_HTTP_PUBLIC_URL, value: \"https://other.example:8443\" }]";
    let within = |stated: &str| {
        all_in_one.replace(
            "allInOne: { enabled: true,",
            &format!("allInOne: {{ {stated}, enabled: true,"),
        )
    };
    for (values, why) in [
        (
            format!("{workload}authorityPlane: {{ {listener} }}\n"),
            "authorityPlane.extraConfig.authorityPlane.public.http.public_url is \"https://other.example:8443\", the issuer of every token, and the Platform Plane this release runs names \"https://permguard-authority-plane:8443\" to every Host",
        ),
        (
            format!("{workload}authorityPlane: {{ {environment} }}\n"),
            "authorityPlane.extraEnv PERMGUARD_AUTHORITY_HTTP_PUBLIC_URL is \"https://other.example:8443\"",
        ),
        (
            within(listener),
            "allInOne.extraConfig.authorityPlane.public.http.public_url is \"https://other.example:8443\"",
        ),
        (
            within(environment),
            "allInOne.extraEnv PERMGUARD_AUTHORITY_HTTP_PUBLIC_URL is \"https://other.example:8443\"",
        ),
    ] {
        refused(&values, why);
    }
    // The same one twice, or a record another release publishes.
    render(&format!(
        "{workload}authorityPlane: {{ publicUrl: \"https://other.example:8443\", {listener} }}\n"
    ));
    render(&format!("authorityPlane: {{ {listener} }}\n"));
}

/// The leaves of `value`, each by its path.
fn leaves(path: &str, value: &Value, into: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            for (key, value) in fields {
                leaves(&format!("{path}.{key}"), value, into);
            }
        }
        _ => into.push((path.to_owned(), value.clone())),
    }
}

/// The all-in-one's one workload is described by `allInOne`: what a Plane's own values say of a
/// workload changes nothing of it, as in 0.4.4, so one values file serves both shapes; what they say
/// of the partition or of the Plane is read. Every value of every Plane is tried, as `values.yaml`
/// lists them, so one the chart gains is judged too. A store is refused: the operator would back up
/// a database that holds nothing.
#[test]
fn a_planes_workload_values_change_nothing_of_the_all_in_one() {
    const STATED: &str = "stated-beside-it";
    let all_in_one = ALL_IN_ONE
        .replace("PERSISTS", "true")
        .replace("PROFILE", "production");
    let defaults: Value = serde_norway::from_str(
        &std::fs::read_to_string(chart().join("values.yaml")).expect("values.yaml is readable"),
    )
    .expect("values.yaml is YAML");
    let mut stated = Vec::new();
    for plane in [
        "controlPlane",
        "authorityPlane",
        "platformPlane",
        "auditPlane",
        "inventoryPlane",
        "dataPlane",
    ] {
        leaves(plane, &defaults[plane], &mut stated);
    }
    assert!(
        stated.len() > 200,
        "every value is walked: {}",
        stated.len()
    );
    // What is not its workload's, and so is read.
    let read = [
        "controlPlane.name",
        "controlPlane.identifier",
        "authorityPlane.publicUrl",
        "authorityPlane.egress.",
        "authorityPlane.administrator.",
        "authorityPlane.identitySources",
        "platformPlane.infrastructure.",
        "platformPlane.authority.",
        "platformPlane.audit.",
        "platformPlane.inventory.",
        "auditPlane.name",
        "inventoryPlane.name",
    ];
    for path in read {
        assert!(
            stated.iter().any(|(stated, _)| stated.starts_with(path)),
            "values.yaml has no {path}"
        );
    }
    // The schema would refuse some of these values for what they are, before the chart reads them.
    let render = |path: &str, value: &Value| -> Result<String, String> {
        let directory = scratch(&format!("beside-{path}"));
        let file = |name: &str, text: &str| {
            let file = directory.join(name);
            std::fs::write(&file, text).expect("the values are written");
            file
        };
        let mut nested = value.clone();
        for key in path.rsplit('.') {
            nested = json!({ key: nested });
        }
        let output = Command::new("helm")
            .args(["template", "permguard", "--skip-schema-validation"])
            .arg(chart())
            .arg("-f")
            .arg(file("base.yaml", BASE))
            .arg("-f")
            .arg(production_controls())
            .arg("-f")
            .arg(file("values.yaml", &all_in_one))
            .arg("-f")
            .arg(file("stated.yaml", &nested.to_string()))
            .output()
            .expect("helm runs: install it and put it on the PATH");
        let _ = std::fs::remove_dir_all(&directory);
        if output.status.success() {
            Ok(String::from_utf8(output.stdout).expect("the render is UTF-8"))
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    };
    let untouched = render("nothing", &Value::Null).expect("the all-in-one renders");

    let judge = |path: &str, default: &Value| {
        let value = match (path, default) {
            (path, _) if path.ends_with("Plane.enabled") => json!(path != "authorityPlane.enabled"),
            (path, _) if path.ends_with(".extraEnv") => {
                json!([{ "name": STATED, "value": STATED }])
            }
            // Read by the identifier it is stated for.
            ("platformPlane.infrastructure.svids", _) => json!({
                "permguard://acme.com/global/eu-west-1/platform/audit-plane/default": format!("spiffe://{STATED}")
            }),
            // Read where the identifier names it not.
            ("controlPlane.name", _) => json!({ "name": STATED, "identifier": "" }),
            // Read beside the administrator's name.
            ("authorityPlane.administrator.subject", _) => {
                json!({ "name": "ada", "source": "acme-ca", "subject": STATED })
            }
            ("authorityPlane.administrator.source", _) => {
                json!({ "name": "ada", "source": "acme-ca" })
            }
            (_, Value::Bool(stated)) => json!(!stated),
            (_, Value::Number(stated)) => json!(stated.as_i64().expect("an integer") + 1),
            (_, Value::String(_) | Value::Null) => json!(STATED),
            (_, Value::Array(_)) => json!([STATED]),
            (_, Value::Object(_)) => json!({ STATED: STATED }),
        };
        let at = match path {
            "controlPlane.name" => "controlPlane",
            "authorityPlane.administrator.subject" | "authorityPlane.administrator.source" => {
                "authorityPlane.administrator"
            }
            path => path,
        };
        let rendered = render(at, &value);
        if path.ends_with(".storage.backend") {
            let refused = rendered.err().unwrap_or_else(|| panic!("{path} is taken"));
            assert!(
                refused.contains(&format!("{path} is {STATED}, and allInOne.enabled=true")),
                "{path}: {refused}"
            );
        } else if path.ends_with("Plane.enabled") || read.iter().any(|read| path.starts_with(read))
        {
            // Read, or refused for what it says.
            if let Ok(rendered) = rendered {
                assert!(rendered != untouched, "{path} is read and changes nothing");
            }
        } else {
            let rendered = rendered.unwrap_or_else(|refused| panic!("{path}: {refused}"));
            assert!(rendered == untouched, "{path} changes the all-in-one");
        }
    };
    std::thread::scope(|scope| {
        let workers: Vec<_> = stated
            .chunks(stated.len().div_ceil(8))
            .map(|share| {
                scope.spawn(move || {
                    for (path, default) in share {
                        judge(path, default);
                    }
                })
            })
            .collect();
        for worker in workers {
            if let Err(panicked) = worker.join() {
                std::panic::resume_unwind(panicked);
            }
        }
    });

    // A deployment's production values, and the all-in-one's over them.
    let file = |path: &str| chart().join(path).display().to_string();
    let mut shared = vec!["--namespace".to_owned(), "pg".to_owned()];
    for path in [
        "values-production.yaml",
        "ci/image-verification.yaml",
        "ci/production-controls.yaml",
        "ci/identities.yaml",
    ] {
        shared.extend(["--values".to_owned(), file(path)]);
    }
    shared.extend([
        "--set".to_owned(),
        "allInOne.enabled=true,allInOne.tls.secretName=all-in-one-tls,controlPlane.enabled=false,dataPlane.enabled=false".to_owned(),
    ]);
    let rendered = template(&shared).unwrap_or_else(|refused| panic!("{refused}"));
    assert_eq!(rendered.all("Deployment").len(), 1);
}

/// What Helm prints once the release is in, `templates/NOTES.txt`, rendered with no cluster.
fn notes(values: &str) -> String {
    let directory = scratch("notes");
    let mut args = vec!["install".to_owned(), "permguard".to_owned()];
    args.push(chart().display().to_string());
    args.extend(["--dry-run=client", "--namespace", "pg"].map(str::to_owned));
    for (name, text) in [
        ("base.yaml", BASE),
        ("workloads.yaml", WORKLOADS),
        ("values.yaml", values),
    ] {
        let file = directory.join(name);
        std::fs::write(&file, text).expect("the values are written");
        args.extend(["-f".to_owned(), file.display().to_string()]);
    }
    let output = Command::new("helm")
        .args(&args)
        // No cluster is asked anything, whichever one this machine names.
        .env("KUBECONFIG", directory.join("none"))
        .output()
        .expect("helm runs: install it and put it on the PATH");
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("the notes are UTF-8");
    let (_, notes) = text.split_once("\nNOTES:\n").expect("the notes");
    notes.to_owned()
}

/// The chart copied from `from` to `to`, to render with a change of its own.
fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the directory is made");
    for entry in std::fs::read_dir(from).expect("the chart is readable") {
        let path = entry.expect("an entry").path();
        let target = to.join(path.file_name().expect("a name"));
        if path.is_dir() {
            copy(&path, &target);
        } else {
            std::fs::copy(&path, &target).expect("the file is copied");
        }
    }
}

/// The notes of a render of `values` with `extra`, over a cluster that holds `objects` or over
/// none: `helm template` prints no notes, so a copy of the chart renders them as a ConfigMap.
fn notes_of(values: &str, objects: Option<BTreeMap<String, Value>>, extra: &[&str]) -> String {
    let directory = scratch("chart-of-notes");
    copy(&chart(), &directory);
    let templates = directory.join("templates");
    let text = std::fs::read_to_string(templates.join("NOTES.txt")).expect("the notes' template");
    std::fs::write(
        templates.join("_notes.tpl"),
        format!("{{{{- define \"test.notes\" -}}}}\n{text}{{{{- end -}}}}\n"),
    )
    .expect("the notes' definition is written");
    std::fs::write(
        templates.join("notes.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata: { name: notes }\ndata: { notes: {{ include \"test.notes\" . | toJson }} }\n",
    )
    .expect("the notes' ConfigMap is written");
    let rendered = match objects {
        Some(objects) => render_of_over(&directory, values, objects, extra),
        None => render_of(&directory, values, extra),
    }
    .unwrap_or_else(|error| panic!("the chart renders: {error}"));
    let _ = std::fs::remove_dir_all(&directory);
    rendered.get("ConfigMap", "notes")["data"]["notes"]
        .as_str()
        .expect("the notes are text")
        .to_owned()
}

/// An upgrade whose live release ran an Authority Plane up to 0.4.4, in the Control Plane's Pod or
/// in the all-in-one, is told what goes before it and after it, in order. One that reads no cluster
/// is told in a line where that is written; one that finds nothing of the kind, and an install,
/// are told nothing.
#[test]
fn an_upgrade_is_told_what_the_authority_plane_of_before_needs() {
    const STEPS: &str = "This release ran an Authority Plane of 0.4.4";
    const LINE: &str = "Upgrading from 0.4.4 or earlier";
    let live = |component: &str, version: &str, config: &str| {
        let name = format!("permguard-{component}");
        BTreeMap::from([(
            format!("/api/v1/namespaces/pg/configmaps/{name}"),
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": name,
                    "namespace": "pg",
                    "labels": {
                        "app.kubernetes.io/managed-by": "Helm",
                        "app.kubernetes.io/version": version,
                    },
                    "annotations": {
                        "meta.helm.sh/release-name": "permguard",
                        "meta.helm.sh/release-namespace": "pg",
                    },
                },
                "data": { "config.yml": config },
            }),
        )])
    };
    let split = format!("persistence: {{ enabled: true }}\n{SHARED_PLANES}");
    let all_in_one = ALL_IN_ONE
        .replace("PERSISTS", "true")
        .replace("PROFILE", "production");
    let upgrade: &[&str] = &["--is-upgrade"];
    let before = "controlPlane: {}\nauthorityPlane: {}\n";

    let said = notes_of(
        &split,
        Some(live("control-plane", "0.4.4", before)),
        upgrade,
    );
    let steps = [
        STEPS,
        "in its control-plane workload",
        "the revoked Hosts last",
        "helm.sh/resource-policy=keep",
        "copy its volume",
        "permguard host spaces remove",
        "neither `--wait` nor `--atomic`",
        "permguard authority bootstrap",
        "at once the revoked Hosts",
        "authority trust --identity sha256:<fingerprint>",
    ];
    let mut from = 0;
    for step in steps {
        let at = said[from..]
            .find(step)
            .unwrap_or_else(|| panic!("`{step}`, after what goes before it: {said}"));
        from += at;
    }
    assert!(!said.contains(LINE), "{said}");

    // On a database nothing is taken off a volume: none of 0.4.4 is read.
    let database = format!("{before}storage:\n  backend: postgresql-s3\n");
    let said = notes_of(
        &split,
        Some(live("control-plane", "0.4.4", &database)),
        upgrade,
    );
    assert!(said.contains("each a new schema and prefix"), "{said}");
    assert!(!said.contains("permguard host spaces remove"), "{said}");

    // The all-in-one keeps its Host's identity: no Host is asked to confirm another.
    let said = notes_of(
        &all_in_one,
        Some(live("all-in-one", "0.4.4", before)),
        upgrade,
    );
    assert!(said.contains(STEPS), "{said}");
    assert!(said.contains("in its all-in-one workload"), "{said}");
    assert!(!said.contains("authority trust --identity"), "{said}");

    // Nothing of the cluster is known: a line, and no claim about the release.
    for values in [&split, &all_in_one] {
        for said in [
            notes_of(values, None, upgrade),
            notes_of(values, Some(BTreeMap::new()), upgrade),
        ] {
            assert_eq!(said.matches(LINE).count(), 1, "{said}");
            assert!(!said.contains(STEPS), "{said}");
        }
    }

    // Known, and not concerned; and an install, whatever it finds.
    for (values, objects, extra) in [
        (
            &split,
            Some(live("control-plane", "0.4.5", "controlPlane: {}\n")),
            upgrade,
        ),
        // Its Authority Plane ran elsewhere already.
        (
            &split,
            Some(live("control-plane", "0.4.4", "controlPlane: {}\n")),
            upgrade,
        ),
        (
            &all_in_one,
            Some(live("all-in-one", "0.4.5", before)),
            upgrade,
        ),
        (&split, None, &[]),
        (&all_in_one, None, &[]),
    ] {
        let said = notes_of(values, objects, extra);
        assert!(!said.contains(STEPS) && !said.contains(LINE), "{said}");
    }
}

/// What one values file says of a Plane's workload is not in force beside the all-in-one, and the
/// notes name the settings among it, by their paths; what nobody stated, or the all-in-one states
/// too, is not named.
#[test]
fn the_notes_name_the_settings_the_all_in_one_does_not_read() {
    const UNREAD: &str = "Not in force here, since `allInOne` alone describes this workload:";
    let all_in_one = ALL_IN_ONE
        .replace("PERSISTS", "true")
        .replace("PROFILE", "production");
    assert!(!notes_of(&all_in_one, None, &[]).contains(UNREAD));
    let said = notes_of(
        &format!(
            "{all_in_one}authorityPlane: {{ extraEnv: [{{ name: PERMGUARD_AUTHORITY_X, value: secret }}] }}\nauditPlane: {{ assurance: {{ profile: regulated }}, extraConfig: {{ log: {{ level: debug }} }} }}\n"
        ),
        None,
        &[],
    );
    assert!(
        said.contains(&format!(
            "{UNREAD} authorityPlane.extraEnv, auditPlane.extraConfig, auditPlane.assurance."
        )),
        "{said}"
    );
    assert!(!said.contains("secret,"), "{said}");
    // One profile for all of it.
    let development = ALL_IN_ONE
        .replace("PERSISTS", "true")
        .replace("PROFILE", "development");
    assert!(
        !notes_of(
            &format!("{development}auditPlane: {{ assurance: {{ profile: development }} }}\n"),
            None,
            &[]
        )
        .contains(UNREAD)
    );
}

/// The notes tell how the volumes outlive the release where it keeps one, and say nothing of them
/// where it keeps none.
#[test]
fn the_notes_speak_of_volumes_where_there_are_some() {
    const KEPT: &str = "An uninstall leaves the volumes";
    let development = "developmentMode: true\nauthorityPlane: { assurance: { profile: development } }\ncontrolPlane: { assurance: { profile: development } }\n";
    let none = format!("{development}dataPlane: {{ enabled: false }}\n");
    assert!(!notes(&none).contains(KEPT));
    assert!(notes(&format!("{none}persistence: {{ enabled: true }}\n")).contains(KEPT));
    // A Data Plane group's alone.
    assert!(
        notes(&format!(
            "{development}dataPlane: {{ groupDefaults: {{ assurance: {{ profile: development }} }} }}\n"
        ))
        .contains(KEPT)
    );
}

/// `authorityPlane.publicUrl` is the issuer of every token where the all-in-one runs the Authority
/// Plane too: its listener publishes it, and its Platform Plane names it to every Host.
#[test]
fn the_all_in_ones_authority_plane_is_published_where_its_values_say() {
    let all_in_one = ALL_IN_ONE
        .replace("PERSISTS", "true")
        .replace("PROFILE", "production");
    for (stated, published) in [
        ("", "https://permguard-all-in-one:8443"),
        (
            "authorityPlane: { publicUrl: \"https://authority.acme.example/\" }\n",
            "https://authority.acme.example",
        ),
    ] {
        let config = render(&format!("{all_in_one}{stated}")).config("permguard-all-in-one");
        assert_eq!(
            config["authorityPlane"]["public"]["http"]["public_url"],
            published
        );
        assert_eq!(config["platformPlane"]["authority"]["url"], published);
    }
}

/// D-010: the all-in-one runs the Planes its configuration names, and everything it is given is
/// theirs: its environment, the sections of its configuration, its credentials, the ports of its
/// Pod, its Services and its policy, and what its Platform Plane publishes.
/// `authorityPlane.enabled: false` runs no Authority Plane, and `extraConfig.runtime.planes`, or
/// `PERMGUARD_RUNTIME_PLANES` over it, is what the server reads.
#[test]
fn the_all_in_one_runs_the_planes_its_configuration_names() {
    let all_in_one = ALL_IN_ONE
        .replace("PERSISTS", "true")
        .replace("PROFILE", "production");
    let external = "authorityPlane: { enabled: false }\nplatformPlane: { authority: { url: \"https://ap.other.example:8443\" } }\n";
    let elsewhere = "authorityPlane: { enabled: false }\n";
    let platform = "platform: { url: \"https://platform.example:11443\" }\n";
    let stated = |planes: &str| {
        all_in_one.replace("platform: { url: \"\" }\n", "").replace(
            "allInOne: { enabled: true,",
            &format!(
                "allInOne: {{ extraConfig: {{ runtime: {{ planes: [{planes}] }} }}, enabled: true,"
            ),
        )
    };
    let in_environment = stated("audit").replace(
        "enabled: true,",
        "extraEnv: [{ name: PERMGUARD_RUNTIME_PLANES, value: \"data, control\" }], enabled: true,",
    );
    // What a Platform Plane names of the partition is stated where this release does not run it.
    let shared_elsewhere = "platform: { url: \"\" }\nplatformPlane:\n  audit: { peer: \"https://audit.example:5445\", url: \"https://audit.example:9443\" }\n  inventory: { peer: \"https://inventory.example:5445\", url: \"https://inventory.example:10443\" }\n";
    for (values, planes) in [
        (
            all_in_one.clone(),
            "platform,authority,audit,control,data,inventory",
        ),
        (
            format!("{all_in_one}{external}"),
            "platform,audit,control,data,inventory",
        ),
        (
            format!(
                "{}{shared_elsewhere}",
                stated("platform, authority, control, data")
            ),
            "platform,authority,control,data",
        ),
        (
            format!("{}{platform}{elsewhere}", stated("control, data")),
            "control,data",
        ),
        (
            format!("{}{platform}{elsewhere}", stated("control, data, data")),
            "control,data",
        ),
        (
            format!("{in_environment}{platform}{elsewhere}"),
            "data,control",
        ),
        (
            format!("{}{platform}{elsewhere}", stated("audit, inventory")),
            "audit,inventory",
        ),
        (format!("{}{platform}", stated("authority")), "authority"),
    ] {
        let rendered = render(&values);
        let named: BTreeSet<&str> = planes.split(',').collect();
        let config = rendered.config("permguard-all-in-one");
        // The file says what it was given; the environment over it is what the server reads.
        if planes != "data,control" {
            let mut in_file: Vec<&str> = config["runtime"]["planes"]
                .as_array()
                .expect("the Planes in the file")
                .iter()
                .filter_map(Value::as_str)
                .collect();
            in_file.dedup();
            assert_eq!(in_file, planes.split(',').collect::<Vec<_>>());
        }
        let spec = &rendered.get("Deployment", "permguard-all-in-one")["spec"]["template"]["spec"];
        let container = &spec["containers"][0];
        // A variable stated twice is the last one's, as the kubelet reads it.
        let environment = container["env"]
            .as_array()
            .expect("the environment")
            .iter()
            .rfind(|variable| variable["name"] == "PERMGUARD_RUNTIME_PLANES")
            .expect("the Planes in the environment");
        assert_eq!(
            environment["value"]
                .as_str()
                .expect("a value")
                .replace(' ', ""),
            planes
        );

        // The sections of its configuration, and a credential in each.
        for plane in [
            "platform",
            "authority",
            "audit",
            "control",
            "data",
            "inventory",
        ] {
            let credential = &config[format!("{plane}Plane")]["credential"]["cert"];
            assert_eq!(
                credential.is_string(),
                named.contains(plane),
                "{planes}: {plane}"
            );
            assert_eq!(
                config.get(format!("{plane}Plane")).is_some(),
                named.contains(plane),
                "{planes}: {plane}"
            );
        }
        // The credentials of its Host and of those Planes, and no other.
        let mut credentials: BTreeSet<String> = named
            .iter()
            .map(|plane| format!("credential-{plane}"))
            .collect();
        credentials.insert("credential-host".to_owned());
        let mounted = |list: &Value| -> BTreeSet<String> {
            list.as_array()
                .expect("a list")
                .iter()
                .filter_map(|item| item["name"].as_str())
                .filter(|name| name.starts_with("credential-"))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(mounted(&spec["volumes"]), credentials, "{planes}");
        assert_eq!(mounted(&container["volumeMounts"]), credentials, "{planes}");
        let identity = spec["initContainers"]
            .as_array()
            .expect("init containers")
            .iter()
            .find(|container| container["name"] == "identity")
            .expect("the identity is made offline");
        assert_eq!(mounted(&identity["volumeMounts"]), credentials, "{planes}");

        // Its ports: one of each Plane, the Host's own, and the Peer API of those that serve one.
        let port = |plane: &str| match plane {
            "platform" => 11443,
            "authority" => 8443,
            "audit" => 9443,
            "inventory" => 10443,
            "control" => 6443,
            "data" => 7443,
            _ => unreachable!("{plane}"),
        };
        let mut open: BTreeSet<i64> = named.iter().map(|plane| port(plane)).collect();
        open.insert(5443);
        let peers = ["audit", "control", "inventory"]
            .iter()
            .any(|plane| named.contains(plane));
        if peers {
            open.insert(5445);
        }
        assert_eq!(config.get("peer").is_some(), peers, "{planes}");
        let ports: BTreeSet<i64> = container["ports"]
            .as_array()
            .expect("the ports")
            .iter()
            .map(|port| port["containerPort"].as_i64().expect("a port"))
            .collect();
        assert_eq!(ports, open, "{planes}: the Pod's");
        let admitted: BTreeSet<i64> = rendered.get("NetworkPolicy", "permguard-all-in-one")["spec"]
            ["ingress"]
            .as_array()
            .expect("the rules")
            .iter()
            .flat_map(|rule| rule["ports"].as_array().expect("ports"))
            .map(|port| port["port"].as_i64().expect("a port"))
            .collect();
        assert_eq!(admitted, open, "{planes}: the policy's");
        let reached: BTreeSet<i64> = rendered
            .all("Service")
            .iter()
            .flat_map(|service| service["spec"]["ports"].as_array().expect("ports"))
            .map(|port| port["port"].as_i64().expect("a port"))
            .collect();
        assert_eq!(reached, open, "{planes}: the Services'");
        for plane in ["platform", "audit", "inventory"] {
            assert_eq!(
                rendered.has("Service", &format!("permguard-{plane}-plane")),
                named.contains(plane),
                "{planes}: {plane}"
            );
        }
        // Who its Hosts read the partition from, and what it publishes.
        assert_eq!(
            config["platform"]["url"],
            if named.contains("platform") {
                "https://permguard-platform-plane:11443"
            } else {
                "https://platform.example:11443"
            },
            "{planes}"
        );
        if named.contains("platform") {
            assert_eq!(
                config["platformPlane"]["authority"]["url"],
                if named.contains("authority") {
                    "https://permguard-all-in-one:8443"
                } else {
                    "https://ap.other.example:8443"
                }
            );
            assert_eq!(
                config["platformPlane"]["audit"]["url"],
                if named.contains("audit") {
                    "https://permguard-audit-plane:9443"
                } else {
                    "https://audit.example:9443"
                }
            );
        }
    }

    // A list that says another thing than the rest of the values, or nothing the chart can read.
    for (values, why) in [
        (
            format!("{}{platform}", stated("control, data")),
            "allInOne.extraConfig.runtime.planes names no `authority`, and authorityPlane.enabled says this release runs the partition's Authority Plane",
        ),
        (
            format!("{in_environment}{platform}"),
            "allInOne.extraEnv PERMGUARD_RUNTIME_PLANES names no `authority`",
        ),
        (
            format!(
                "{}{platform}{elsewhere}",
                stated("authority, control, data")
            ),
            "allInOne.extraConfig.runtime.planes names `authority`, and authorityPlane.enabled=false says another release or product runs",
        ),
        (
            format!("{}{platform}{elsewhere}", stated("contrl, data")),
            "allInOne.extraConfig.runtime.planes names `contrl`, which is no Plane: platform, authority, audit, control, data, inventory.",
        ),
        (
            in_environment.replace(
                "value: \"data, control\"",
                "valueFrom: { secretKeyRef: { name: s, key: k } }",
            ),
            "allInOne.extraEnv takes PERMGUARD_RUNTIME_PLANES from elsewhere (valueFrom)",
        ),
        // No Platform Plane here, and none named.
        (
            format!("{}{elsewhere}", stated("control, data")) + "platform: { url: \"\" }\n",
            "platform names no Platform Plane",
        ),
        // A Platform Plane that would name an Audit Plane nobody runs.
        (
            stated("platform, authority, control, data") + "platform: { url: \"\" }\n",
            "platformPlane.audit.peer is \"\": this release runs no audit Plane to name",
        ),
        // The settings of a Plane it does not run.
        (
            format!("{}{platform}{elsewhere}", stated("control, data"))
                .replace("extraConfig: {", "extraConfig: { auditPlane: {},"),
            "allInOne.extraConfig states `auditPlane`, and no Plane the all-in-one runs (control, data) reads it.",
        ),
    ] {
        refused(&values, why);
    }
}

/// Iteration 06, D13: behind a terminator the chart names the proxies the client is read from,
/// rendered as `public.trusted_proxies`, and refuses `terminatedUpstream` without them, as the
/// process does at start.
#[test]
fn an_upstream_termination_names_its_trusted_proxies() {
    refused(
        "dataPlane:\n  tls: { secretName: \"\", terminatedUpstream: true }\n",
        "dataPlane.tls.trustedProxies",
    );
    let rendered = render(
        "dataPlane:\n  tls: { secretName: \"\", terminatedUpstream: true, trustedProxies: [10.0.0.0/8, \"::1/128\"] }\n",
    );
    let config = rendered.config("permguard-data-plane-default");
    assert_eq!(
        config["public"]["trusted_proxies"],
        json!(["10.0.0.0/8", "::1/128"]),
        "{config}"
    );
    assert_eq!(
        config["dataPlane"]["public"]["http"]["tls"]["terminated_upstream"],
        json!(true)
    );
    let control = rendered.config("permguard-control-plane");
    assert!(control.get("public").is_none(), "{control}");
}

/// `req1-iam-community.md` What a Plane checks (`public_url`: `https://` and the listener's
/// address), D-731: behind a terminator the client still dials TLS, so a listener that serves in
/// the clear behind it publishes `https`, split or all-in-one, and both name the same scheme for
/// the same `tls` values.
#[test]
fn a_listener_terminated_upstream_is_published_over_https() {
    let terminated =
        "tls: { secretName: \"\", terminatedUpstream: true, trustedProxies: [10.0.0.0/8] }";
    let split = render(&format!(
        "controlPlane:\n  {terminated}\ndataPlane:\n  {terminated}\n"
    ));
    for (config, section, url) in [
        (
            "permguard-control-plane",
            "controlPlane",
            "https://permguard-control-plane:6443",
        ),
        (
            "permguard-data-plane-default",
            "dataPlane",
            "https://permguard-data-plane-default:7443",
        ),
    ] {
        let public = &split.config(config)[section]["public"]["http"];
        assert_eq!(
            public["tls"],
            json!({ "terminated_upstream": true }),
            "{config}"
        );
        assert_eq!(public["public_url"], url, "{config}");
    }

    let all_in_one = render(&format!(
        "controlPlane: {{ enabled: false }}\ndataPlane: {{ enabled: false }}\nallInOne:\n  enabled: true\n  {terminated}\n"
    ));
    let config = all_in_one.config("permguard-all-in-one");
    for (section, url) in [
        ("controlPlane", "https://permguard-all-in-one:6443"),
        ("dataPlane", "https://permguard-all-in-one:7443"),
        ("auditPlane", "https://permguard-audit-plane:9443"),
        ("inventoryPlane", "https://permguard-inventory-plane:10443"),
    ] {
        let public = &config[section]["public"]["http"];
        assert_eq!(
            public["tls"],
            json!({ "terminated_upstream": true }),
            "{section}"
        );
        assert_eq!(public["public_url"], url, "{section}");
    }
}

/// Configure a listener (`req1-iam-community.md`): a Data Plane's listener proves a caller's key by
/// DPoP as shipped, and by the certificate a token is bound to once `extraConfig` asks for it, as
/// `values.yaml` shows, with any private CA: what it asks stands beside the certificate and the key
/// the chart renders for it, for both protocols, and the other listeners ask for none.
#[test]
fn a_data_plane_listener_asks_for_a_certificate_where_its_configuration_says_so() {
    let served =
        json!({ "cert": "/etc/permguard-tls/tls.crt", "key": "/etc/permguard-tls/tls.key" });
    let values = "dataPlane:\n  tls: { secretName: public }\n";
    let asking = format!(
        "{values}  extraConfig:\n    dataPlane:\n      public:\n        http: {{ tls: {{ client_auth: credential }} }}\n        grpc: {{ tls: {{ client_auth: credential }} }}\n"
    );
    for (values, client_auth) in [(values, None), (asking.as_str(), Some("credential"))] {
        let rendered = render(values);
        let public = &rendered.config("permguard-data-plane-default")["dataPlane"]["public"];
        for protocol in ["http", "grpc"] {
            let mut expected = served.clone();
            if let Some(client_auth) = client_auth {
                expected["client_auth"] = json!(client_auth);
            }
            assert_eq!(public[protocol]["tls"], expected, "{protocol}");
        }
        let control = &rendered.config("permguard-control-plane")["controlPlane"]["public"];
        assert_eq!(control["http"]["tls"]["client_auth"], Value::Null);
    }
}

/// `req1-iam-community.md` Transport, D-WP16.clear-1: every Plane listener serves TLS, under
/// `developmentMode` too. With `autogenerate` and no Secret, each serves the development credential
/// the Host writes, `tls/<kind>.pem`, and publishes `https`; with neither, nor a terminator in front
/// of it, the render is refused, naming what to state.
#[test]
fn under_development_mode_every_plane_listener_still_serves_tls() {
    let development = "\
developmentMode: true
authorityPlane: { assurance: { profile: development } }
controlPlane:
  tls: { secretName: \"\" }
  assurance: { profile: development }
dataPlane:
  tls: { secretName: \"\" }
  groupDefaults: { assurance: { profile: development } }
";
    refused(
        development,
        "controlPlane would serve its public listener in the clear: every Plane listener serves TLS, under developmentMode too",
    );
    // The Control Plane's Secret from the base values: the Data Plane alone is left in the clear.
    refused(
        "developmentMode: true\nauthorityPlane: { assurance: { profile: development } }\ncontrolPlane: { assurance: { profile: development } }\ndataPlane:\n  tls: { secretName: \"\" }\n  groupDefaults: { assurance: { profile: development } }\n",
        "dataPlane would serve its public listener in the clear",
    );

    let rendered = render(&format!("autogenerate: true\n{development}"));
    for (config, section, kind) in [
        ("permguard-control-plane", "controlPlane", "control-plane"),
        ("permguard-data-plane-default", "dataPlane", "data-plane"),
    ] {
        let public = &rendered.config(config)[section]["public"];
        for protocol in ["http", "grpc"] {
            assert_eq!(
                public[protocol]["tls"],
                json!({ "cert": format!("tls/{kind}.pem"), "key": format!("tls/{kind}.key") }),
                "{config} {protocol}: {public}"
            );
        }
        let url = public["http"]["public_url"].as_str().expect("a public URL");
        assert!(url.starts_with("https://"), "{config}: {url}");
    }

    let all_in_one = render(
        "developmentMode: true\nautogenerate: true\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, assurance: { profile: development } }\nplatform: { url: \"\", anchor: { secretName: \"\" } }\n",
    );
    let config = all_in_one.config("permguard-all-in-one");
    for (section, kind) in [
        ("controlPlane", "control-plane"),
        ("dataPlane", "data-plane"),
        ("auditPlane", "audit-plane"),
        ("inventoryPlane", "inventory-plane"),
    ] {
        let public = &config[section]["public"];
        for protocol in ["http", "grpc"] {
            assert_eq!(
                public[protocol]["tls"]["cert"],
                format!("tls/{kind}.pem"),
                "{section} {protocol}: {public}"
            );
        }
        let url = public["http"]["public_url"].as_str().expect("a public URL");
        assert!(url.starts_with("https://"), "{section}: {url}");
    }
}

/// CL Configuration, chart (`req1-iam-community.md`: "one `platform` value for every workload, no
/// Authority, Audit or Inventory address of its own"; D-365, D-660): every Host the chart renders
/// names the Platform Plane, its identifier and the anchor mounted from its Secret, and none writes
/// an `authority` section, which a Host refuses at start. A values file naming no Platform Plane, or
/// one in the clear, is refused at template time.
#[test]
fn every_workload_starts_with_the_platform_record_and_names_no_authority() {
    let rendered = render(&with_controller(
        "  groups:\n    - name: billing\n      selector: plane/data/*\n",
    ));
    for config in ["permguard-control-plane", "permguard-data-plane-billing"] {
        let config = rendered.config(config);
        assert_eq!(
            config["platform"],
            json!({
                "url": "https://platform.example:11443",
                "identifier": "permguard://acme.com/global/eu-west-1/platform/platform-plane",
                "anchor": "/etc/permguard-platform/ca.crt"
            })
        );
        assert!(config.get("authority").is_none(), "{config:#}");
    }
    let all_in_one = render(
        "controlPlane: { enabled: false }\ndataPlane: { enabled: false }\nallInOne: { enabled: true, tls: { secretName: all-in-one-tls } }\n",
    );
    let config = all_in_one.config("permguard-all-in-one");
    assert_eq!(
        config["platform"]["identifier"],
        "permguard://acme.com/global/eu-west-1/platform/platform-plane"
    );
    assert!(config.get("authority").is_none(), "{config:#}");
    let pod = &rendered.get("Deployment", "permguard-control-plane")["spec"]["template"]["spec"];
    let anchor = pod["volumes"]
        .as_array()
        .expect("volumes")
        .iter()
        .find(|volume| volume["name"] == "platform-anchor")
        .expect("the anchor's volume");
    assert_eq!(anchor["secret"]["secretName"], "platform-anchor");
    assert!(
        pod["containers"][0]["volumeMounts"]
            .as_array()
            .expect("mounts")
            .iter()
            .any(|mount| mount["name"] == "platform-anchor"
                && mount["mountPath"] == "/etc/permguard-platform")
    );

    let unnamed = |line: &str| {
        format!(
            "platform: {{ url: \"\", identifier: \"\", anchor: {{ secretName: \"\" }} }}\n{line}"
        )
    };
    refused(&unnamed(""), "platform names no Platform Plane");
    refused(
        "platform: { url: \"http://platform.example:11443\" }\n",
        "the Platform Plane is reached over https only",
    );
}

/// CL Configuration, chart and observability (metrics and degraded states): the alert rules read
/// what the Hosts and Planes record of credential expiry, token renewal, revocation staleness on
/// a Plane and at a coordinator, the Platform Plane unreachable or changed, DPoP cache pressure,
/// clone refusals, the Audit and Inventory Planes' silent Hosts and the quarantine.
#[test]
fn the_alerts_read_every_degraded_state_of_the_iteration() {
    let rendered = render("metrics: { prometheusRule: { enabled: true } }\n");
    let rule = rendered.get("PrometheusRule", "permguard");
    let text = serde_json::to_string(rule).expect("JSON");
    for metric in [
        "permguard_credential_expiry_timestamp_seconds",
        "permguard_token_renewals_total",
        "permguard_revocation_degraded",
        "permguard_revocations_degraded",
        "permguard_platform_unreachable",
        "permguard_platform_changed",
        "permguard_authority_published_rejected_total{reason=\\\"conflict\\\"}",
        "permguard_dpop_nonce_saturation_total",
        "permguard_registrations_refused_total{reason=\\\"registration_clone\\\"}",
        "permguard_audit_hosts",
        "permguard_inventory_hosts",
        "permguard_audit_quarantine_bytes",
    ] {
        assert!(text.contains(metric), "no alert reads {metric}: {text}");
    }
}

/// `req1-iam-community.md` What a Plane checks: a DPoP proof's `htu` is compared with the
/// listener's `public_url`, `https://` and its address when none is named. Every Plane listener the
/// chart renders binds `0.0.0.0`, which nothing dials, so each names its Service on its own port,
/// over the scheme it serves; gRPC on the HTTP listener's port is that listener.
#[test]
fn every_plane_listener_names_where_it_is_reached() {
    let all_in_one = "\
allInOne: { enabled: true, tls: { secretName: aio-tls } }
controlPlane: { enabled: false }
dataPlane: { enabled: false }
";
    let mut examined = 0;
    for values in [TWO_GROUPS, all_in_one] {
        let rendered = render(values);
        for document in &rendered.0 {
            let Some(text) = document["data"]["config.yml"].as_str() else {
                continue;
            };
            let config: Value = serde_norway::from_str(text).expect("config.yml is YAML");
            for section in [
                "platformPlane",
                "authorityPlane",
                "auditPlane",
                "inventoryPlane",
                "controlPlane",
                "dataPlane",
            ] {
                let public = &config[section]["public"];
                let http = &public["http"];
                let grpc = &public["grpc"];
                for listener in [http, grpc] {
                    let Some(addr) = listener["addr"].as_str() else {
                        continue;
                    };
                    if std::ptr::eq(listener, grpc) && grpc["addr"] == http["addr"] {
                        continue;
                    }
                    let port = addr.rsplit_once(':').map(|(_, port)| port);
                    let url = listener["public_url"].as_str().unwrap_or_else(|| {
                        panic!("{section} at {addr} names no `public_url`: {text}")
                    });
                    let scheme = if section == "controlPlane" || section == "dataPlane" {
                        if listener["tls"].is_null() {
                            "http"
                        } else {
                            "https"
                        }
                    } else {
                        "https"
                    };
                    assert!(url.starts_with(&format!("{scheme}://")), "{section}: {url}");
                    assert_eq!(
                        url.rsplit_once(':').map(|(_, port)| port),
                        port,
                        "{section}"
                    );
                    examined += 1;
                }
            }
        }
    }
    assert!(examined >= 8, "the rendered listeners: {examined}");
}

/// What every Host's configuration reads of `tracing`, as the server reads it: the file parsed by
/// `ConfigFile::parse` and its `host.otel` settings, by their names.
fn otel_settings(text: &str) -> BTreeMap<String, String> {
    permguard_core::ConfigFile::parse(text)
        .unwrap_or_else(|error| panic!("the server reads the configuration: {error:#}\n{text}"))
        .settings()
        .into_iter()
        .filter(|(key, _)| key.starts_with("PERMGUARD_OTEL_"))
        .collect()
}

/// Every Host configuration a render holds, by its ConfigMap's name.
fn host_configs(rendered: &Rendered) -> Vec<(String, String)> {
    rendered
        .all("ConfigMap")
        .into_iter()
        .filter_map(|document| {
            let text = document["data"]["config.yml"].as_str()?;
            let name = document["metadata"]["name"].as_str()?;
            Some((name.to_owned(), text.to_owned()))
        })
        .collect()
}

/// `tracing` (`req4-egress-proxy-otlp-tls.md` Part 1, SEC-071): `host.otel` in the configuration of
/// every Host of the release, each Plane's, the groups' and the all-in-one's, under the
/// configuration's names, read by the server as `PERMGUARD_OTEL_*`; a unit's `extraConfig` over it;
/// nothing at all while it is off, so the server's default, no export, holds.
#[test]
fn tracing_is_every_hosts_host_otel_and_nothing_while_off() {
    let tracing = "\
tracing:
  enabled: true
  endpoint: https://otel-collector.observability.svc:4317
  sampleRate: 0.25
  tls: { ca: /etc/permguard-otel/ca.pem, cert: /etc/permguard-otel/client.pem, key: /etc/permguard-otel/client.key }
  headersRef: otel-collector-headers
";
    // `headersRef` is resolved from each Host's secret store, which each one therefore names.
    let secrets = "extraConfig: { operations: { secrets: { provider: directory, directory: /etc/permguard-secrets } } }";
    let split = format!(
        "{tracing}{}authorityPlane:\n  {secrets}\ncontrolPlane:\n  {secrets}\ndataPlane:\n  {secrets}\n",
        SHARED_PLANES
            .replace(
                "platformPlane:\n  enabled: true\n",
                &format!("platformPlane:\n  enabled: true\n  {secrets}\n")
            )
            .replace(
                "auditPlane:\n  enabled: true\n",
                &format!("auditPlane:\n  enabled: true\n  {secrets}\n")
            )
            .replace(
                "inventoryPlane:\n  enabled: true\n",
                &format!("inventoryPlane:\n  enabled: true\n  {secrets}\n")
            )
    );
    let all_in_one = format!(
        "{tracing}allInOne: {{ enabled: true, tls: {{ secretName: aio-tls }}, {secrets} }}\ncontrolPlane: {{ enabled: false }}\ndataPlane: {{ enabled: false }}\n"
    );
    let expected: BTreeMap<String, String> = [
        ("PERMGUARD_OTEL_ENABLED", "true"),
        (
            "PERMGUARD_OTEL_ENDPOINT",
            "https://otel-collector.observability.svc:4317",
        ),
        ("PERMGUARD_OTEL_SAMPLE_RATE", "0.25"),
        ("PERMGUARD_OTEL_TLS_CA", "/etc/permguard-otel/ca.pem"),
        ("PERMGUARD_OTEL_TLS_CERT", "/etc/permguard-otel/client.pem"),
        ("PERMGUARD_OTEL_TLS_KEY", "/etc/permguard-otel/client.key"),
        ("PERMGUARD_OTEL_HEADERS_REF", "otel-collector-headers"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    let mut hosts = Vec::new();
    for values in [split.as_str(), all_in_one.as_str()] {
        for (name, text) in host_configs(&render(values)) {
            let config: Value = serde_norway::from_str(&text).expect("config.yml is YAML");
            assert!(
                config["host"]["addr"].is_string(),
                "{name}: the chart's own `host` stays beside `otel`: {text}"
            );
            assert_eq!(otel_settings(&text), expected, "{name}: {text}");
            hosts.push(name);
        }
    }
    for host in [
        "permguard-authority-plane",
        "permguard-control-plane",
        "permguard-data-plane-default",
        "permguard-platform-plane",
        "permguard-audit-plane",
        "permguard-inventory-plane",
        "permguard-all-in-one",
    ] {
        assert!(hosts.iter().any(|name| name == host), "{host}: {hosts:?}");
    }

    // A unit's `extraConfig` is merged over it, as over `hostControls`.
    let rendered = render(
        "\
tracing: { enabled: true, endpoint: \"http://127.0.0.1:4317\" }
dataPlane:
  extraConfig: { host: { otel: { enabled: \"false\" } } }
",
    );
    let control = otel_settings(
        rendered.get("ConfigMap", "permguard-control-plane")["data"]["config.yml"]
            .as_str()
            .expect("config.yml"),
    );
    assert_eq!(control["PERMGUARD_OTEL_ENABLED"], "true");
    assert_eq!(control["PERMGUARD_OTEL_ENDPOINT"], "http://127.0.0.1:4317");
    assert_eq!(
        control["PERMGUARD_OTEL_SAMPLE_RATE"], "1",
        "the default sample rate, the server's"
    );
    assert_eq!(
        rendered.config("permguard-data-plane-default")["host"]["otel"]["enabled"],
        "false"
    );

    // Off, the default: no `otel` anywhere, whatever else `tracing` states.
    for values in [
        "",
        "tracing: { enabled: false, endpoint: \"https://otel:4317\", headersRef: h }\n",
    ] {
        for (name, text) in host_configs(&render(values)) {
            let config: Value = serde_norway::from_str(&text).expect("config.yml is YAML");
            assert!(config["host"]["otel"].is_null(), "{name}: {text}");
            assert!(otel_settings(&text).is_empty(), "{name}: {text}");
        }
    }
}

/// What a Host refuses at start of its trace export (`req4-egress-proxy-otlp-tls.md` Part 1,
/// Refusals, Headers, Profiles), the chart refuses at install, read as the server reads it: a unit's
/// `extraConfig` over `tracing`, its `extraEnv` over both.
#[test]
fn tracing_the_host_refuses_at_start_is_refused() {
    let on = |extra: &str| format!("tracing:\n  enabled: true\n{extra}");
    refused(
        &on("  endpoint: otel:4317\n"),
        "authorityPlane: the collector host.otel.endpoint (tracing.endpoint) names no scheme",
    );
    refused(
        &on("  endpoint: grpc://otel:4317\n"),
        "has the scheme `grpc`: the exporter speaks `https://`, or `http://`",
    );
    refused(
        &on("  endpoint: \"https://\"\n"),
        "is `https://` and names no host",
    );
    refused(
        &on("  endpoint: http://otel:4317\n  tls: { ca: /etc/otel/ca.pem }\n"),
        "is `http://`, reached in the clear: write the endpoint as `https://`, or remove the TLS settings",
    );
    refused(
        &on("  endpoint: https://otel:4317\n  tls: { cert: /etc/otel/client.pem }\n"),
        "host.otel.tls.cert (tracing.tls.cert) names a client certificate and host.otel.tls.key (tracing.tls.key) no key",
    );
    refused(
        &on("  endpoint: https://otel:4317\n  tls: { key: /etc/otel/client.key }\n"),
        "host.otel.tls.key (tracing.tls.key) names a client key and host.otel.tls.cert (tracing.tls.cert) no certificate",
    );
    // The headers are a secret of the Host's store, which must exist, and never beside the
    // exporter's own variables.
    refused(
        &on("  endpoint: https://otel:4317\n  headersRef: otel-collector-headers\n"),
        "authorityPlane: host.otel.headers_ref (tracing.headersRef) is resolved from the Host's secret store, and none is configured",
    );
    let secrets =
        "extraConfig: { operations: { secrets: { provider: directory, directory: /etc/s } } }";
    let with_headers = |env: &str| {
        on(&format!(
            "  endpoint: https://otel:4317\n  headersRef: otel-collector-headers\nauthorityPlane:\n  {secrets}\ncontrolPlane:\n  {secrets}\n  extraEnv: [{env}]\ndataPlane:\n  {secrets}\n"
        ))
    };
    render(&with_headers(""));
    for variable in [
        "OTEL_EXPORTER_OTLP_HEADERS",
        "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
    ] {
        refused(
            &with_headers(&format!("{{ name: {variable}, value: \"a=b\" }}")),
            &format!("names the collector's headers and extraEnv sets {variable} too"),
        );
    }
    refused(
        &with_headers("{ name: PERMGUARD_SECRETS_PROVIDER, value: none }"),
        "controlPlane: host.otel.headers_ref (tracing.headersRef) is resolved from the Host's secret store",
    );
    // The environment over the configuration, a unit's `extraConfig` over `tracing`.
    refused(
        &on(
            "  endpoint: https://otel:4317\ndataPlane:\n  extraEnv: [{ name: PERMGUARD_OTEL_ENDPOINT, value: \"otel:4317\" }]\n",
        ),
        "dataPlane.groups[default]: the collector host.otel.endpoint (tracing.endpoint) names no scheme",
    );
    refused(
        "dataPlane:\n  extraConfig: { host: { otel: { enabled: \"true\", endpoint: \"grpc://otel:4317\" } } }\n",
        "dataPlane.groups[default]: the collector host.otel.endpoint (tracing.endpoint) has the scheme `grpc`",
    );
    // Off, nothing is read.
    render("tracing: { enabled: false, endpoint: \"grpc://otel:4317\", tls: { cert: /x } }\n");
    // The schema closes the values.
    refused_by_schema(&on("  sampleRate: 2\n"), "sampleRate");
    refused_as_unknown(&on("  insecure: true\n"), "insecure");
    refused_as_unknown(
        &on("  endpoint: https://otel:4317\n  tls: { skipVerify: true }\n"),
        "skipVerify",
    );
}

/// `otel.tls_beyond_loopback` (`req4-egress-proxy-otlp-tls.md` Part 1, Profiles, O5): a `regulated`
/// Host, or one that adds the control, exports in the clear to a collector on loopback alone, as
/// the server refuses at start; `production` accepts a plain collector anywhere.
#[test]
fn a_plain_collector_beyond_loopback_is_refused_where_otel_tls_beyond_loopback_is_in_force() {
    let verified = chart().join("ci/image-verification.yaml");
    let regulated = |endpoint: &str| {
        render_with(
            &format!(
                "tracing: {{ enabled: true, endpoint: \"{endpoint}\" }}\ndataPlane:\n  groups:\n    - name: vault\n      selector: plane/data/*{PKCS11}"
            ),
            &[
                "-f",
                verified.to_str().expect("UTF-8"),
                "--set",
                "imageVerification.enabled=true,imageVerification.tokenSecret.name=gh-token",
            ],
        )
    };
    let refusal = regulated("http://otel.observability.svc:4317")
        .err()
        .expect("a regulated Host refuses a plain collector beyond loopback");
    assert!(
        refusal.contains(
            "dataPlane.groups[vault]: the collector host.otel.endpoint (tracing.endpoint) is `http://` on `otel.observability.svc:4317`, which is not loopback, and the `regulated` profile"
        ),
        "{refusal}"
    );
    for endpoint in [
        "http://127.0.0.1:4317",
        "http://localhost:4317",
        "http://[::1]:4317",
        "https://otel.observability.svc:4317",
    ] {
        regulated(endpoint).unwrap_or_else(|error| panic!("{endpoint}: {error}"));
    }
    // Added below `regulated`, the control is in force as well.
    refused(
        "\
tracing: { enabled: true, endpoint: \"http://otel.observability.svc:4317\" }
dataPlane:
  groups:
    - name: billing
      selector: plane/data/*
      assurance: { addedControls: [otel.tls_beyond_loopback] }
",
        "dataPlane.groups[billing]: the collector host.otel.endpoint (tracing.endpoint) is `http://` on `otel.observability.svc:4317`, which is not loopback, and the `production` profile",
    );
    // `production` alone accepts it: a deployment may run a collector without TLS.
    render("tracing: { enabled: true, endpoint: \"http://otel.observability.svc:4317\" }\n");
}

/// `authorityPlane.egress` (`req4-egress-proxy-otlp-tls.md` Part 2, SEC-070): the trust fetcher's
/// egress rules and forward proxy in the `authorityPlane` section of the Host that runs it, its own
/// workload's or the all-in-one's, under the configuration's names, read by the server as
/// `PERMGUARD_AUTHORITY_EGRESS_*`; nowhere else, and nothing while nothing is stated.
#[test]
fn authority_egress_is_the_authority_planes_and_the_server_reads_it() {
    use permguard_core::planes::settings::{PlaneSettingKeys, plane_settings};

    let egress = "\
authorityPlane:
  egress:
    allow: [10.20.0.0/16]
    proxy:
      url: https://proxy.corp.internal:3128
      ca: /etc/permguard-proxy/ca.pem
      user: permguard
      passwordRef: egress-proxy-password
      bypass: [.svc.cluster.local, keycloak.internal, 10.20.0.0/16]
      resolve: local
";
    let secrets =
        "extraConfig: { operations: { secrets: { provider: directory, directory: /etc/s } } }";
    let expected = json!({
        "allow": ["10.20.0.0/16"],
        "proxy": {
            "url": "https://proxy.corp.internal:3128",
            "ca": "/etc/permguard-proxy/ca.pem",
            "user": "permguard",
            "password_ref": "egress-proxy-password",
            "bypass": [".svc.cluster.local", "keycloak.internal", "10.20.0.0/16"],
            "resolve": "local"
        }
    });
    let read: BTreeMap<String, String> = [
        ("PERMGUARD_AUTHORITY_EGRESS_ALLOW", "10.20.0.0/16"),
        (
            "PERMGUARD_AUTHORITY_EGRESS_PROXY_URL",
            "https://proxy.corp.internal:3128",
        ),
        (
            "PERMGUARD_AUTHORITY_EGRESS_PROXY_CA",
            "/etc/permguard-proxy/ca.pem",
        ),
        ("PERMGUARD_AUTHORITY_EGRESS_PROXY_USER", "permguard"),
        (
            "PERMGUARD_AUTHORITY_EGRESS_PROXY_PASSWORD_REF",
            "egress-proxy-password",
        ),
        (
            "PERMGUARD_AUTHORITY_EGRESS_PROXY_BYPASS",
            ".svc.cluster.local\nkeycloak.internal\n10.20.0.0/16",
        ),
        ("PERMGUARD_AUTHORITY_EGRESS_PROXY_RESOLVE", "local"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect();
    let split = format!("{egress}  {secrets}\n");
    let all_in_one = format!(
        "{egress}allInOne: {{ enabled: true, tls: {{ secretName: aio-tls }}, {secrets} }}\ncontrolPlane: {{ enabled: false }}\ndataPlane: {{ enabled: false }}\n"
    );
    for (values, host) in [
        (split.as_str(), "permguard-authority-plane"),
        (all_in_one.as_str(), "permguard-all-in-one"),
    ] {
        let rendered = render(values);
        let text = rendered.get("ConfigMap", host)["data"]["config.yml"]
            .as_str()
            .expect("config.yml")
            .to_owned();
        let config: Value = serde_norway::from_str(&text).expect("config.yml is YAML");
        assert_eq!(config["authorityPlane"]["egress"], expected, "{host}");
        assert!(
            config["authorityPlane"]["public"]["http"]["addr"].is_string(),
            "{host}: the listener stays beside `egress`: {text}"
        );
        let file = permguard_core::ConfigFile::parse(&text)
            .unwrap_or_else(|error| panic!("{host}: {error:#}"));
        let settings: BTreeMap<String, String> = plane_settings(
            file.section("authorityPlane").expect("the section"),
            PlaneSettingKeys::AUTHORITY,
        )
        .unwrap_or_else(|error| panic!("{host}: the Authority Plane reads its section: {error:#}"))
        .into_iter()
        .filter(|(key, _)| key.starts_with("PERMGUARD_AUTHORITY_EGRESS_"))
        .collect();
        assert_eq!(settings, read, "{host}");
        // No other Host fetches trust material, and none names it.
        for (name, text) in host_configs(&rendered) {
            if name != host {
                assert!(!text.contains("egress"), "{name}: {text}");
            }
        }
    }
    // The proxy alone, by its URL: nothing else is rendered.
    let rendered = render(
        "authorityPlane: { egress: { proxy: { url: \"http://proxy.corp.internal:3128\" } } }\n",
    );
    assert_eq!(
        rendered.config("permguard-authority-plane")["authorityPlane"]["egress"],
        json!({ "proxy": { "url": "http://proxy.corp.internal:3128" } })
    );
    // Nothing stated, nothing rendered: every fetch connects directly.
    let rendered = render("");
    assert!(
        rendered.config("permguard-authority-plane")["authorityPlane"]["egress"].is_null(),
        "no egress by default"
    );
}

/// What the Authority Plane refuses at start of its egress proxy (`req4-egress-proxy-otlp-tls.md`
/// Part 2, `egress_proxy.rs`), the chart refuses at install, as the section renders it:
/// `extraConfig.authorityPlane.egress` over the values.
#[test]
fn an_egress_proxy_the_authority_plane_refuses_at_start_is_refused() {
    let proxy =
        |members: &str| format!("authorityPlane: {{ egress: {{ proxy: {{ {members} }} }} }}\n");
    for member in [
        "user: permguard",
        "passwordRef: p",
        "ca: /ca.pem",
        "resolve: proxy",
        "bypass: [.svc.cluster.local]",
    ] {
        let key = member.split(':').next().expect("a key");
        refused(
            &proxy(member),
            &format!(
                "authorityPlane: authorityPlane.egress.proxy.{key} belongs to a proxy, and no proxy is named"
            ),
        );
    }
    refused(
        &proxy("url: \"http://user:secret@proxy:3128\""),
        "authorityPlane.egress.proxy.url names a user: the proxy's credentials are user and passwordRef",
    );
    for url in ["socks5://proxy:1080", "proxy:3128"] {
        refused(
            &proxy(&format!("url: \"{url}\"")),
            "a proxy is named `http://host:port` or `https://host:port`",
        );
    }
    refused(
        &proxy("url: \"http://proxy:3128\", ca: /ca.pem"),
        "authorityPlane.egress.proxy.ca names the CA of an `https://` proxy",
    );
    render(&proxy("url: \"https://proxy:3128\", ca: /ca.pem"));
    for credentials in ["user: permguard", "passwordRef: p"] {
        refused(
            &proxy(&format!("url: \"http://proxy:3128\", {credentials}")),
            "the proxy's Basic credentials are authorityPlane.egress.proxy.user and authorityPlane.egress.proxy.passwordRef, both or neither",
        );
    }
    refused(
        &proxy("url: \"http://proxy:3128\", user: \"perm:guard\", passwordRef: p"),
        "authorityPlane.egress.proxy.user holds a `:`",
    );
    // The password is a secret of the Host's store, which must exist.
    let credentials = proxy("url: \"http://proxy:3128\", user: permguard, passwordRef: p");
    refused(
        &credentials,
        "authorityPlane: authorityPlane.egress.proxy.passwordRef is resolved from the Host's secret store, and none is configured",
    );
    render(&credentials.replacen(
        "authorityPlane: {",
        "authorityPlane: { extraConfig: { operations: { secrets: { provider: directory, directory: /etc/s } } },",
        1,
    ));
    // With `resolve: proxy` the Host resolves no name, so `bypass` takes no range.
    for range in ["10.20.0.0/16", "10.20.0.7", "fd00::/8"] {
        refused(
            &proxy(&format!(
                "url: \"http://proxy:3128\", resolve: proxy, bypass: [.svc.cluster.local, \"{range}\"]"
            )),
            &format!(
                "authorityPlane.egress.proxy.bypass names the range `{range}`, and with `resolve: proxy`"
            ),
        );
    }
    render(&proxy(
        "url: \"http://proxy:3128\", resolve: proxy, bypass: [.svc.cluster.local, keycloak.internal]",
    ));
    render(&proxy(
        "url: \"http://proxy:3128\", bypass: [.svc.cluster.local, 10.20.0.0/16]",
    ));
    // `extraConfig` is what the section renders over the values, and is refused the same way.
    refused(
        "authorityPlane: { extraConfig: { authorityPlane: { egress: { proxy: { url: \"http://proxy:3128\", resolve: dns } } } } }\n",
        "authorityPlane: authorityPlane.egress.proxy.resolve is \"dns\"",
    );
    refused(
        "allInOne: { enabled: true, tls: { secretName: aio-tls }, extraConfig: { authorityPlane: { egress: { proxy: { user: permguard } } } } }\ncontrolPlane: { enabled: false }\ndataPlane: { enabled: false }\n",
        "allInOne: authorityPlane.egress.proxy.user belongs to a proxy",
    );
    // A release that runs no Authority Plane reads none of it.
    render(&format!(
        "authorityPlane: {{ enabled: false, egress: {{ proxy: {{ user: permguard }} }} }}\n{PLATFORM_PLANE}  authority: {{ identifier: \"permguard://acme.com/global/eu-west-1/platform/authority-plane\", url: \"https://ap.other.example:8443\" }}\n"
    ));
    // The schema closes the values.
    refused_by_schema(
        &proxy("url: \"http://proxy:3128\", resolve: dns"),
        "resolve",
    );
    refused_as_unknown(
        &proxy("url: \"http://proxy:3128\", password: secret"),
        "password",
    );
    refused_as_unknown(
        "authorityPlane: { egress: { deny: [10.0.0.0/8] } }\n",
        "deny",
    );
}

/// The Pod template of every workload of `rendered`, by the workload's name: a Pod is replaced when,
/// and only when, a byte of it changes.
fn pod_templates(rendered: &Rendered) -> BTreeMap<String, String> {
    ["Deployment", "StatefulSet"]
        .into_iter()
        .flat_map(|kind| rendered.all(kind))
        .map(|workload| {
            let name = workload["metadata"]["name"].as_str().expect("a name");
            (
                name.trim_start_matches("permguard-").to_owned(),
                workload["spec"]["template"].to_string(),
            )
        })
        .collect()
}

/// Each Plane is a workload of its own, so that one is changed, upgraded or turned off with the
/// others serving: a value of one Plane replaces its own Pods, and another's only where that one's
/// server reads at start what changed, where another Plane is. Every other Pod template is byte for
/// byte the one it was.
#[test]
fn a_change_of_one_plane_replaces_no_pod_of_another() {
    const EVERY: [&str; 7] = [
        "audit-plane",
        "authority-plane",
        "control-plane",
        "data-plane-eu",
        "data-plane-us",
        "inventory-plane",
        "platform-plane",
    ];
    let values = format!(
        "{SHARED_PLANES}persistence: {{ enabled: true }}\ndataPlane:\n  groups:\n    - {{ name: eu, selector: \"plane/data/tenant/platform/profile/native/zone/eu/*\" }}\n    - {{ name: us, selector: \"plane/data/tenant/platform/profile/native/zone/us/*\" }}\n"
    );
    let templates = |extra: &[&str]| {
        pod_templates(
            &render_with(&values, extra).unwrap_or_else(|refused| panic!("{extra:?}: {refused}")),
        )
    };
    let before = templates(&[]);
    assert_eq!(before.keys().collect::<Vec<_>>(), EVERY);

    for (change, replaced) in [
        // Its own configuration, its own Pod.
        (
            "authorityPlane.extraConfig.log.level=debug",
            &["authority-plane"][..],
        ),
        (
            "controlPlane.extraConfig.log.level=debug",
            &["control-plane"],
        ),
        (
            "platformPlane.extraConfig.log.level=debug",
            &["platform-plane"],
        ),
        ("auditPlane.extraConfig.log.level=debug", &["audit-plane"]),
        (
            "inventoryPlane.extraConfig.log.level=debug",
            &["inventory-plane"],
        ),
        (
            "dataPlane.groups[0].extraConfig.log.level=debug",
            &["data-plane-eu"],
        ),
        (
            "controlPlane.resources.limits.memory=1Gi",
            &["control-plane"],
        ),
        (
            "authorityPlane.credentials.host.secretName=other",
            &["authority-plane"],
        ),
        ("auditPlane.tls.secretName=other", &["audit-plane"]),
        // Turned off, each still named where it answered.
        (
            "authorityPlane.enabled=false,platformPlane.authority.url=https://permguard-authority-plane:8443",
            &["authority-plane"],
        ),
        (
            "auditPlane.enabled=false,platformPlane.audit.url=https://permguard-audit-plane:9443,platformPlane.audit.peer=https://permguard-audit-plane:5445",
            &["audit-plane"],
        ),
        (
            "inventoryPlane.enabled=false,platformPlane.inventory.url=https://permguard-inventory-plane:10443,platformPlane.inventory.peer=https://permguard-inventory-plane:5445",
            &["inventory-plane"],
        ),
        (
            "controlPlane.enabled=false,dataPlane.control.url=https://permguard-control-plane:5445,dataPlane.control.identifier=permguard://acme.com/global/eu-west-1/platform/control-plane/default",
            &["control-plane"],
        ),
        (
            "platformPlane.enabled=false,platform.url=https://permguard-platform-plane:11443",
            &["platform-plane"],
        ),
        (
            "dataPlane.enabled=false",
            &["data-plane-eu", "data-plane-us"],
        ),
        // Another address: the Platform Plane publishes it, built once at its start, and every other
        // Host reads it there again at each `platform.refresh`.
        (
            "authorityPlane.publicUrl=https://authority.example",
            &["authority-plane", "platform-plane"],
        ),
        (
            "auditPlane.ports.http=9555",
            &["audit-plane", "platform-plane"],
        ),
        (
            "inventoryPlane.ports.peer=5555",
            &["inventory-plane", "platform-plane"],
        ),
        // The groups join the Control Plane they follow at their start, and read where it is there.
        (
            "controlPlane.ports.peer=5555",
            &["control-plane", "data-plane-eu", "data-plane-us"],
        ),
        // Every Host is told where the Platform Plane is by its own file.
        ("platformPlane.ports.http=11555", &EVERY),
        // Shared on purpose.
        ("logging.level=debug", &EVERY),
    ] {
        let after = templates(&["--set", change]);
        let changed: Vec<&str> = before
            .iter()
            .filter(|(name, template)| after.get(*name) != Some(*template))
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(changed, replaced, "{change}");
        assert!(
            after.keys().all(|name| before.contains_key(name)),
            "{change}"
        );
    }

    // Another version of the chart over the same images replaces nobody.
    let directory = scratch("chart-of-tomorrow");
    copy(&chart(), &directory);
    let description = directory.join("Chart.yaml");
    let text = std::fs::read_to_string(&description).expect("the chart's description");
    let next = text
        .lines()
        .map(|line| match line.split_once(": ") {
            Some((key @ ("version" | "appVersion"), _)) => format!("{key}: \"99.0.0\"\n"),
            _ => format!("{line}\n"),
        })
        .collect::<String>();
    assert_eq!(next.matches("99.0.0").count(), 2, "{next}");
    std::fs::write(&description, next).expect("the chart's description is written");
    let image = ["--set", "image.tag=0.4.5"];
    let next = render_of(&directory, &values, &image).unwrap_or_else(|refused| panic!("{refused}"));
    assert_eq!(pod_templates(&next), templates(&image));
    assert!(
        next.get("Deployment", "permguard-control-plane")["metadata"]["labels"]["helm.sh/chart"]
            == "permguard-99.0.0",
        "the workload itself names the chart"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

/// `scripts/chart-cluster-e2e.sh` takes and deletes no cluster it did not make: one of its name that
/// is there already is refused, a name that is not the script's is refused, and a creation that
/// fails is followed by no deletion and leaves no kubeconfig behind. Every tool that reaches a cluster is a stub that writes down
/// what it is asked, so this asks none.
#[cfg(unix)]
#[test]
fn the_cluster_e2e_deletes_no_cluster_it_did_not_make() {
    use std::os::unix::fs::PermissionsExt;

    const NAME: &str = "permguard-cluster-e2e";
    let directory = scratch("cluster-e2e");
    let stubs = directory.join("bin");
    std::fs::create_dir_all(&stubs).expect("the stubs' directory is made");
    for (tool, answer) in [
        (
            "kind",
            "case \"$1 $2\" in 'get clusters') printf '%s\\n' ${CLUSTERS} ;; 'create cluster') : >\"${KUBECONFIG}\"; exit 1 ;; esac",
        ),
        ("helm", "echo v4.3.3"),
        ("docker", "cat >/dev/null"),
        ("kubectl", "exit 1"),
    ] {
        let stub = stubs.join(tool);
        std::fs::write(
            &stub,
            format!("#!/bin/sh\necho \"{tool} $*\" >>\"${{ASKED}}\"\n{answer}\n"),
        )
        .expect("the stub is written");
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
            .expect("the stub is executable");
    }
    let path = format!(
        "{}:{}",
        stubs.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let asked = directory.join("asked");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (cluster, there, said, reaches_creation) in [
        (
            NAME,
            "desktop permguard-cluster-e2e",
            "exists already",
            false,
        ),
        (
            "desktop",
            "",
            "name it permguard-cluster-e2e-<suffix>",
            false,
        ),
        // A name this one's only begins.
        (NAME, "permguard-cluster-e2e-other", "", true),
    ] {
        std::fs::write(&asked, "").expect("the record is emptied");
        let output = Command::new("bash")
            .arg("scripts/chart-cluster-e2e.sh")
            .current_dir(&root)
            .env("PATH", &path)
            .env("TMPDIR", &directory)
            .env("ASKED", &asked)
            .env("CLUSTER", cluster)
            .env("CLUSTERS", there)
            .env_remove("KEEP")
            .output()
            .expect("bash runs");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{cluster}, {there}: refused");
        let asked = std::fs::read_to_string(&asked).expect("what was asked");
        assert!(
            !asked.contains("delete"),
            "{cluster}, beside `{there}`, a deletion is asked:\n{asked}"
        );
        assert!(error.contains(said), "{said}: {error}");
        assert_eq!(
            asked.contains("kind create cluster"),
            reaches_creation,
            "{cluster}, beside `{there}`:\n{asked}"
        );
        let left: Vec<PathBuf> = std::fs::read_dir(&directory)
            .expect("the directory is readable")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.to_string_lossy().contains("kubeconfig-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }
    let _ = std::fs::remove_dir_all(&directory);
}

/// D-034: the installation of every Plane on a cluster runs every night and when asked for, not at
/// each push.
#[test]
fn every_plane_is_installed_on_a_cluster_every_night() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.github/workflows/integration.yml");
    let text = std::fs::read_to_string(path).expect("the workflow is readable");
    let workflow: Value = serde_norway::from_str(&text).expect("the workflow is YAML");
    assert!(workflow["on"]["schedule"][0]["cron"].is_string());
    let job = workflow["jobs"]
        .as_object()
        .expect("the jobs")
        .values()
        .find(|job| {
            job["steps"].as_array().is_some_and(|steps| {
                steps
                    .iter()
                    .any(|step| step["run"] == "./scripts/chart-cluster-e2e.sh")
            })
        })
        .expect("a job runs scripts/chart-cluster-e2e.sh");
    assert_eq!(
        job["if"],
        "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"
    );
}
