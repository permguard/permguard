// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Cases: what a workspace claims its own policies decide, and the check of it.
//!
//! `validate` answers *is this well formed*. This answers the question after it —
//! *does it decide what I meant* — and it answers it **from the working tree**,
//! before anything is pushed. The policies are compiled with the same plugins a
//! data plane compiles them with, evaluated with the same evaluators, and the
//! partition answers are combined with `permguard_languages::resolve`: the very
//! function the data plane calls. A case that passes here is not a rehearsal of
//! the decision — it *is* the decision, minus the transport.
//!
//! # Why the expectations are not in the request
//!
//! A request file stays a `permguard.api.pdp.native.v1` payload and nothing else, so the same
//! bytes can be sent with `permguard check -f`, piped to `curl`, or replayed
//! against a live plane. The expectations live beside it, which also lets one
//! request be asserted under two profiles, and lets a case expect a *refusal*,
//! which the wire contract has no way to express.

use std::collections::BTreeMap;

use permguard_languages::request::Route as _;
use permguard_languages::{self as languages, Evaluator, Semantic, registry, resolve};
use permguard_objects::manifest::Manifest;
use permguard_objects::object::{Object, Tree};
use serde::Deserialize;
use serde_json::Value;

use super::{Result, err};
use crate::engine::workspace::build::Snapshot;
use permguard_client::Store;

/// How every refusal of a history event begins, followed by the event's path and a backtick: what
/// tells a refused event from a refused request when a case is judged (BUG-0232).
const HISTORY_EVENT: &str = "the history event `";

/// The directory a workspace keeps its cases in, when none is named.
pub const DEFAULT_DIRECTORY: &str = "tests";

/// What a case says must happen.
///
/// Every field is optional and every one present is checked: a case that states
/// only `decision` asserts only that, and one that also states `policies` asserts
/// *which* policies decided — the difference between "it was denied" and "the
/// guardrail denied it".
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    /// `permit` or `deny`.
    pub decision: Option<String>,
    /// The policies that must have decided, by alias. An empty list asserts the
    /// quiet no: nothing permitted the request, and there is nothing to cite.
    pub policies: Option<Vec<String>>,
    /// A fragment of the refusal a request that cannot be evaluated must carry.
    pub error: Option<String>,
    /// For a boxcarred request: what each evaluation must decide, by the `request_id`
    /// the caller gave it. Every one named is checked; the rest are not.
    pub evaluations: Option<BTreeMap<String, String>>,
}

/// One case, as the file spells it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub name: String,
    /// The occurrences that happened before the one this case decides, in order.
    ///
    /// # Why a temporal case needs a list and a stateless one does not
    ///
    /// A stateless decision is a function of one request, so a case is one document and an
    /// expectation. A temporal decision is a function of a request *and a history*, and the history
    /// is the thing under test: "a read is permitted within ten minutes of a login" is not a claim
    /// about a read, it is a claim about an order. Expressed as one request, that case cannot be
    /// written at all — which is why the shipped Dogwood example had no test plan.
    ///
    /// Each path names an event document, relative to the case file, applied in the order written.
    /// They build the history; `request` is the occurrence whose verdict `expect` judges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<String>,
    /// The request document, relative to the case file.
    pub request: String,
    /// The profile to ask under, when the request does not name one.
    #[serde(default)]
    pub profile: Option<String>,
    pub expect: Expectation,
}

/// A case, and where it was read from.
#[derive(Debug, Clone)]
pub struct Located {
    pub case: Case,
    /// The case file, workspace-relative — what a failure names.
    pub source: String,
    /// The request document, workspace-relative.
    pub request: String,
    /// The prior occurrences, workspace-relative, in the order the case wrote them.
    pub events: Vec<String>,
}

/// What running one case concluded.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub name: String,
    pub source: String,
    pub profile: String,
    pub passed: bool,
    /// The decision reached, absent when the request could not be evaluated.
    pub decision: Option<bool>,
    /// The policies that decided, by alias where one is authored.
    pub policies: Vec<String>,
    /// For a boxcarred request: what each evaluation decided, as `id=permit`.
    pub evaluations: Vec<String>,
    /// The refusal, when there was one.
    pub error: Option<String>,
    /// Why it failed. Empty when it passed.
    pub problems: Vec<String>,
}

/// A case file that could not be read as cases, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// The file, workspace-relative.
    pub source: String,
    /// What is wrong with it.
    pub problem: String,
}

/// What reading the case files found: the cases, and the files that were not cases.
#[derive(Debug, Clone, Default)]
pub struct Collected {
    pub cases: Vec<Located>,
    pub unreadable: Vec<Unreadable>,
}

/// Reads the cases named, or every case in the workspace's own directory.
///
/// A named path may be a case file or a directory of them, so that a workspace can
/// keep its cases wherever it likes and a person can run one file while working on
/// it.
///
/// One file that does not read as cases does not stop the others: it comes back beside
/// them, as a finding, and the caller decides what a run with one in it means. Stopping
/// at it used to switch off the whole suite — including a `--name` run aimed at another
/// file entirely — and a suite that cannot run is a suite nobody fixes.
pub fn collect(store: &dyn Store, paths: &[String]) -> Result<Collected> {
    let roots: Vec<String> = if paths.is_empty() {
        vec![DEFAULT_DIRECTORY.to_owned()]
    } else {
        paths.to_vec()
    };

    let mut files = Vec::new();
    for root in &roots {
        // A file reads and a directory does not, which is the only distinction the
        // store draws — `exists` answers yes to both.
        if matches!(store.read(root), Ok(Some(_))) {
            files.push(root.clone());

            continue;
        }
        let before = files.len();
        gather(store, root, &mut files)?;
        if files.len() == before && !paths.is_empty() {
            return Err(err(format!("`{root}` holds no case file, and is not one")));
        }
    }
    files.sort();
    files.dedup();

    let mut collected = Collected::default();
    for file in files {
        match read_cases(store, &file) {
            Ok(cases) => collected.cases.extend(cases),
            Err(problem) => collected.unreadable.push(Unreadable {
                source: file,
                problem,
            }),
        }
    }

    Ok(collected)
}

/// The cases of one file, or what is wrong with it.
fn read_cases(store: &dyn Store, file: &str) -> std::result::Result<Vec<Located>, String> {
    let bytes = store
        .read(file)?
        .ok_or_else(|| format!("{file} vanished mid-read"))?;
    let text = String::from_utf8(super::build::without_bom(&bytes).to_vec())
        .map_err(|_| format!("{file} is not UTF-8"))?;
    let read: Vec<Case> = serde_norway::from_str(&text)
        .map_err(|error| format!("{file}: not a list of cases: {error}"))?;

    let mut cases = Vec::with_capacity(read.len());
    for case in read {
        // A case with an empty `expect` runs a request and asserts nothing about the answer.
        // It reads as coverage and is not: the suite goes green whatever the policies decide.
        if case.expect == Expectation::default() {
            return Err(format!(
                "{file}: the case `{}` expects nothing — state a `decision`, the `policies` \
                 that must decide, an `error`, or what each evaluation must answer",
                case.name
            ));
        }

        let request = beside(file, &case.request);
        let events = case.events.iter().map(|held| beside(file, held)).collect();
        cases.push(Located {
            case,
            source: file.to_owned(),
            request,
            events,
        });
    }

    Ok(cases)
}

/// Every `.yml`/`.yaml` under a directory, depth first.
fn gather(store: &dyn Store, directory: &str, found: &mut Vec<String>) -> Result<()> {
    for (name, is_directory) in store.list(directory).map_err(err)? {
        let path = format!("{directory}/{name}");
        if is_directory {
            gather(store, &path, found)?;

            continue;
        }
        if name.ends_with(".yml") || name.ends_with(".yaml") {
            found.push(path);
        }
    }

    Ok(())
}

/// Resolves a request path written relative to its case file, `..` included.
fn beside(case_file: &str, request: &str) -> String {
    let mut parts: Vec<&str> = case_file.split('/').collect();
    parts.pop();
    for step in request.split('/') {
        match step {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }

    parts.join("/")
}

/// The compiled partitions of the working tree, ready to answer.
pub struct Compiled {
    partitions: BTreeMap<String, std::sync::Arc<dyn Evaluator>>,
    /// Each partition's runtime, which is half of what routes an entity graph.
    languages: BTreeMap<String, String>,
    /// Policy identity → the alias its author wrote, when there is one.
    aliases: BTreeMap<String, String>,
    manifest: Manifest,
}

impl Compiled {
    /// The profiles this ledger offers, for a message that has to list them.
    pub fn profiles(&self) -> Vec<String> {
        self.manifest.profiles.keys().cloned().collect()
    }
}

/// Compiles every partition of a snapshot, with the plugins a plane would use.
pub fn compile(snapshot: &Snapshot, manifest: &Manifest) -> Result<Compiled> {
    let aliases = aliases(snapshot);

    let root = tree_at(snapshot, &snapshot.root.to_string())?;
    let mut partitions: BTreeMap<String, std::sync::Arc<dyn Evaluator>> = BTreeMap::new();
    let mut languages: BTreeMap<String, String> = BTreeMap::new();

    for entry in &root.entries {
        let Some(declared) = manifest.partitions.get(&entry.name) else {
            continue;
        };
        let built = build(
            snapshot,
            manifest,
            &entry.name,
            &entry.digest.to_string(),
            declared,
        )?;
        partitions.insert(entry.name.clone(), built.evaluator);
        languages.insert(entry.name.clone(), built.language);
    }

    Ok(Compiled {
        partitions,
        languages,
        aliases,
        manifest: manifest.clone(),
    })
}

/// One partition of the working tree, read and compiled the way a plane reads it.
struct Built {
    /// The language its runtime speaks.
    language: String,
    /// What its subtree holds, as the shared walk read it.
    held: languages::partition::Collected,
    evaluator: std::sync::Arc<dyn Evaluator>,
}

fn build(
    snapshot: &Snapshot,
    manifest: &Manifest,
    name: &str,
    digest: &str,
    declared: &permguard_objects::manifest::Partition,
) -> Result<Built> {
    let runtime = manifest
        .runtimes
        .get(&declared.runtime)
        .ok_or_else(|| err(format!("partition `{name}` names no runtime")))?;
    let evaluating = registry::evaluating(&runtime.language.name).ok_or_else(|| {
        err(format!(
            "this build carries `{}` but not its evaluating half",
            runtime.language.name
        ))
    })?;

    // Read by `permguard_languages::partition::collect` — the walk the data plane performs.
    // Not a second implementation of it: the first one this file carried lost the recursion
    // into nested folders, and the one that replaced it lost the two checks that a partition
    // declaring a schema has one and a partition declaring none carries none.
    let held = languages::partition::collect(&Objects(snapshot), digest, name, declared)
        .map_err(|why| err(why.to_string()))?;

    let evaluator: std::sync::Arc<dyn Evaluator> =
        languages::headroom::with(|| evaluating.compile(&held.policies, &held.artifacts))
            .map_err(|error| err(format!("partition `{name}`: {error}")))?
            .into();

    Ok(Built {
        language: runtime.language.name.clone(),
        held,
        evaluator,
    })
}

/// What `validate` says beside "valid": configurations that are legal and fail open.
///
/// A partition whose input is optional is decided against the type's empty input when a request
/// omits it. That is a legitimate choice for data a rule can do without, and a silent hole for a
/// guardrail: a rule that reads `input.partition.restricted[_]` against `{}` finds nothing and
/// never fires, and nothing in the run says so. These are the two shapes of that hole that can be
/// seen from the sources alone, said here so the choice is made out loud or corrected.
pub fn warnings(snapshot: &Snapshot, manifest: &Manifest) -> Result<Vec<String>> {
    let root = tree_at(snapshot, &snapshot.root.to_string())?;
    // The engines' own warnings first, by code: what a `regulated` deployment refuses.
    let mut warnings = snapshot.warnings.clone();
    for entry in &root.entries {
        let Some(declared) = manifest.partitions.get(&entry.name) else {
            continue;
        };
        let Some(input) = declared.input.as_ref().filter(|input| !input.required) else {
            continue;
        };
        let built = build(
            snapshot,
            manifest,
            &entry.name,
            &entry.digest.to_string(),
            declared,
        )?;

        // The empty input is what a request that omits it is decided against, and the schema
        // sees it: one that refuses it turns every such request into `partition_input_schema` —
        // fail-closed, under the wrong name.
        if let Some(kind) = languages::input_type(&input.r#type)
            && let Err(why) = languages::guard::contained(|| {
                languages::headroom::with(|| {
                    built
                        .evaluator
                        .check_input(&languages::input::InputType::empty(kind))
                })
            })
            .unwrap_or_else(|_| Err("its engine came apart checking the empty input".to_owned()))
        {
            warnings.push(format!(
                "partition `{}`: its input is optional and its schema refuses the empty input a \
                 request without one is decided against, so such a request is refused with \
                 `partition_input_schema` — declare `required: true` to refuse it by name, or \
                 relax the schema ({why})",
                entry.name
            ));
        }
        if built.language == "rego"
            && built
                .held
                .policies
                .iter()
                .any(|policy| reads_partition_input(&policy.source))
        {
            warnings.push(format!(
                "partition `{}`: its rules read `input.partition` and its input is optional, so a \
                 request that omits it is decided against an empty document and a rule written \
                 there never fires — declare `required: true`, or make the absence deliberate and \
                 cover it with a case in `{}/`",
                entry.name, DEFAULT_DIRECTORY
            ));
        }
    }

    Ok(warnings)
}

/// Whether a Rego module reads its partition's document: `input.partition`, outside comments.
///
/// A textual reading, not the AST. It feeds a warning, and a module that reaches the document
/// through a variable is rare enough that missing it costs a warning and never a decision; a `#`
/// inside a string literal costs the same.
fn reads_partition_input(source: &[u8]) -> bool {
    let text = String::from_utf8_lossy(source);
    text.lines().any(|line| {
        let code = line.split_once('#').map_or(line, |(code, _)| code);
        code.match_indices("input.partition").any(|(at, needle)| {
            let before = code[..at].chars().next_back();
            let after = code[at + needle.len()..].chars().next();
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.')
                && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    })
}

#[cfg(test)]
mod input_warning_tests {
    use super::reads_partition_input;

    #[test]
    fn a_rule_that_reads_the_partition_document_is_seen_and_a_comment_is_not() {
        assert!(reads_partition_input(
            b"deny if {\n    some s in input.partition.restricted\n}\n"
        ));
        assert!(reads_partition_input(b"deny if input.partition[\"x\"]\n"));
        assert!(!reads_partition_input(
            b"# it reads input.partition later\ndefault deny := false\n"
        ));
        assert!(!reads_partition_input(b"deny if input.partitions.x\n"));
        assert!(!reads_partition_input(b"deny if data.input.partition\n"));
    }
}

/// A built snapshot, as the shared partition walk reads it.
struct Objects<'a>(&'a Snapshot);

impl languages::partition::Objects for Objects<'_> {
    fn get(&self, digest: &str) -> std::result::Result<Vec<u8>, String> {
        self.0
            .objects
            .iter()
            .find(|(held, _)| held.to_string() == digest)
            .map(|(_, bytes)| bytes.clone())
            .ok_or_else(|| format!("the snapshot is missing {digest}"))
    }
}

fn tree_at(snapshot: &Snapshot, digest: &str) -> Result<Tree> {
    match decode_at(snapshot, digest)? {
        Object::Tree(tree) => Ok(tree),
        other => Err(err(format!("{digest} is a {:?}, not a tree", other.kind()))),
    }
}

fn decode_at(snapshot: &Snapshot, digest: &str) -> Result<Object> {
    let bytes = object(snapshot, digest)?;

    permguard_objects::object::decode(&bytes)
        .map_err(|error| err(format!("{digest} does not decode: {error}")))
}

fn object(snapshot: &Snapshot, digest: &str) -> Result<Vec<u8>> {
    snapshot
        .objects
        .iter()
        .find(|(held, _)| held.to_string() == digest)
        .map(|(_, bytes)| bytes.clone())
        .ok_or_else(|| err(format!("the snapshot is missing {digest}")))
}

/// Refuses a document at `path` that names a member twice in one object: read as JSON it would be
/// decided on whichever came last, and never as the plane decides it, which refuses it
/// (BUG-0055, DEC-0004). A number its double would misstate is refused too, by
/// [`refuse_rounded`].
fn refuse_ambiguous(path: &str, bytes: &[u8]) -> Result<()> {
    match std::str::from_utf8(bytes)
        .ok()
        .and_then(permguard_languages::members::repeated_member)
    {
        Some(member) => Err(err(format!(
            "{path}: the member `{member}` appears twice in one object, and a request whose \
             bytes mean two things is refused"
        ))),
        None => refuse_rounded(path, bytes),
    }
}

/// Refuses a document at `path` that writes a fraction whose nearest double is whole: read as
/// JSON it would be decided on that integer, a value the case does not state, and the plane
/// refuses it (BUG-0181, DEC-0004).
fn refuse_rounded(path: &str, bytes: &[u8]) -> Result<()> {
    match permguard_languages::request::rounded_to_whole(bytes) {
        Some(literal) => Err(err(format!(
            "{path}: `{literal}` is not a whole number, but the nearest IEEE-754 double is, so it \
             would reach a policy as a value it is not; write it with the digits a double holds, \
             or as the string it is"
        ))),
        None => Ok(()),
    }
}

/// The request a case names, and the profile it is asked under.
///
/// Read out here rather than inside `run`, because `--remote` needs the same two things and
/// reading them a second way is how the local and the remote runs would start disagreeing about
/// what a case even asks.
pub fn request_of(store: &dyn Store, located: &Located) -> Result<(Value, String)> {
    let bytes = store.read(&located.request).map_err(err)?.ok_or_else(|| {
        err(format!(
            "{}: no request at {}",
            located.source, located.request
        ))
    })?;
    let bytes = super::build::without_bom(&bytes);
    refuse_ambiguous(&located.request, bytes)?;
    let payload: Value = serde_json::from_slice(bytes)
        .map_err(|error| err(format!("{}: not JSON: {error}", located.request)))?;

    let profile = located
        .case
        .profile
        .clone()
        .or_else(|| {
            payload
                .get("profile")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        // A temporal submission names the ledger and the profile together, under `store`, because
        // one occurrence addresses one ledger. Read here as well as at the top level so a case does
        // not have to restate a profile its own request document already carries.
        .or_else(|| {
            payload
                .get("store")
                .and_then(|store| store.get("profile"))
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "default".to_owned());

    Ok((payload, profile))
}

/// Every policy of this workspace by its identity, named by the alias its author wrote or, for
/// a policy without one, by its id (BUG-0239): an alias is optional, so a policy without one is
/// still this workspace's, never drift.
///
/// What names a decision: a plane cites identities, and a case is written in aliases or ids.
pub fn aliases(snapshot: &Snapshot) -> BTreeMap<String, String> {
    snapshot
        .policies
        .iter()
        .map(|policy| {
            (
                policy.id.clone(),
                policy.alias.clone().unwrap_or_else(|| policy.id.clone()),
            )
        })
        .collect()
}

/// Runs one case against the compiled workspace.
pub fn run(compiled: &Compiled, store: &dyn Store, located: &Located) -> Result<Outcome> {
    let (payload, profile) = request_of(store, located)?;

    // A profile with whitespace around it is refused before it is looked up, with the plane's own
    // `invalid_argument` (DEC-0004 option B, BUG-0179): read as `profile_unknown` here, the same
    // case would expect one code offline and another from `--remote`.
    if let Err(refusal) = languages::request::verbatim(&Some(profile.clone()), "profile") {
        return Ok(judge(
            located,
            &profile,
            Answered {
                permitted: false,
                policies: Vec::new(),
                error: Some(format!("{}: {}", refusal.code, refusal.message)),
                evaluations: Vec::new(),
            },
            &compiled.aliases,
        ));
    }

    // The plane answers this with `profile_unknown`, and so does this: a case that
    // expects the refusal has to pass in both modes, or the two are not the same test.
    let Some(declared) = compiled.manifest.profiles.get(&profile) else {
        return Ok(judge(
            located,
            &profile,
            Answered {
                permitted: false,
                policies: Vec::new(),
                error: Some(format!(
                    "profile_unknown: this ledger declares no profile `{profile}` \
                     (it declares: {})",
                    compiled.profiles().join(", ")
                )),
                evaluations: Vec::new(),
            },
            &compiled.aliases,
        ));
    };

    // A temporal profile decides against a history, so the case runs a different shape: the prior
    // occurrences are applied in order, and the verdict judged is the one the last one produced.
    // The stateless path below cannot express that at all — it routes one request to partitions
    // that answer from the request alone.
    if permguard_objects::manifest::is_temporal_profile(&declared.r#type) {
        return run_temporal(compiled, store, located, &profile, declared, &payload);
    }

    let asked = match asked(&payload) {
        Ok(asked) => asked,
        // Refused before any policy sees it, exactly as a plane refuses it. It is an
        // answer a case may expect, so it is judged rather than thrown.
        Err(refusal) => {
            return Ok(judge(
                located,
                &profile,
                Answered {
                    permitted: false,
                    policies: Vec::new(),
                    error: Some(refusal),
                    evaluations: Vec::new(),
                },
                &compiled.aliases,
            ));
        }
    };

    // What each partition of this profile is given, routed by `Asking::route` — the function the
    // data plane calls. An input belongs to the partition it names and Cedar reads an action's
    // properties somewhere Rego does not, so no single query fits every partition; and an
    // addressing this workspace would be refused for has to be refused here too.
    let mut targets = Vec::with_capacity(declared.partitions.len());
    for name in &declared.partitions {
        let (Some(language), Some(evaluator)) =
            (compiled.languages.get(name), compiled.partitions.get(name))
        else {
            return Ok(failed(
                located,
                &profile,
                format!("the profile names the partition `{name}`, which holds nothing"),
            ));
        };
        targets.push(
            languages::request::PartitionTarget::new(name, language)
                // The ledger's own declaration of what this partition accepts, and the compiled
                // partition that checks it against its schema — both, or a workspace would pass
                // here on a request the plane refuses.
                .accepting(
                    compiled
                        .manifest
                        .partitions
                        .get(name)
                        .and_then(|held| held.input.as_ref()),
                )
                .evaluated_by(evaluator.as_ref()),
        );
    }

    let mut evaluations = Vec::new();
    for (asking, request_id) in &asked.queries {
        let queries = match asking.route(&targets) {
            Ok(queries) => queries,
            Err(refusal) => {
                return Ok(judge(
                    located,
                    &profile,
                    Answered {
                        permitted: false,
                        policies: Vec::new(),
                        error: Some(format!("{}: {}", refusal.code, refusal.message)),
                        evaluations: Vec::new(),
                    },
                    &compiled.aliases,
                ));
            }
        };

        // Every partition, together and in the profile's order — `evaluate_all`, which is what
        // the data plane calls. Not a loop of its own: a workspace evaluated one way and served
        // another is a workspace whose tests prove nothing about the thing that will answer.
        let work: Vec<(std::sync::Arc<dyn Evaluator>, languages::Query)> = declared
            .partitions
            .iter()
            .filter_map(|name| compiled.partitions.get(name).map(std::sync::Arc::clone))
            .zip(queries)
            .collect();
        let outcome = resolve(
            languages::evaluate::evaluate_all(work)
                .into_iter()
                .map(|answered| answered.verdict),
        );
        let decided = Decided::from_outcome(&outcome, request_id.clone());

        // The batch stops where the caller's semantic says it stops, so that a case
        // sees the same evaluations a plane would have run — and no more.
        let stop = asked.semantic.stops(decided.permitted);
        evaluations.push(decided);
        if stop {
            break;
        }
    }

    Ok(judge(
        located,
        &profile,
        Answered::of(asked.semantic, evaluations),
        &compiled.aliases,
    ))
}

/// One evaluation's answer: a plain request has exactly one, a boxcarred request has
/// one per entry it asked.
#[derive(Debug, Clone, Default)]
pub struct Decided {
    /// The name the caller gave this evaluation, when it gave one.
    pub request_id: Option<String>,
    pub permitted: bool,
    /// The policies that decided, by identity.
    pub policies: Vec<String>,
    /// The refusal, when this evaluation could not be performed.
    pub error: Option<String>,
}

impl Decided {
    /// What a resolved evaluation decided, as a case judges it.
    ///
    /// An error only when the result is indeterminate: a failure beside a deny that stood is a
    /// deny, as the plane answers it. The error leads with the code the plane refuses it with —
    /// `evaluation_input_rejected` when an engine could not represent the request, else
    /// `evaluation_indeterminate` — then names every cause, so a case expecting either the
    /// plane's code or a cause's reads the same under `permguard test` and `test --remote`. (A
    /// plane under minimal disclosure states only its own code.)
    fn from_outcome(outcome: &languages::Outcome, request_id: Option<String>) -> Self {
        let error = outcome.indeterminate().then(|| {
            use permguard_core::codes::pdp_native;

            let refused = if outcome
                .causes()
                .contains(&pdp_native::EVALUATION_INPUT_REJECTED)
            {
                pdp_native::EVALUATION_INPUT_REJECTED
            } else {
                pdp_native::EVALUATION_INDETERMINATE
            };
            let causes: Vec<String> = outcome.errors.iter().map(ToString::to_string).collect();
            format!("{refused}: {}", causes.join("; "))
        });

        Self {
            request_id,
            permitted: outcome.permitted(),
            policies: outcome.determining().to_vec(),
            error,
        }
    }
}

/// What a decision said, whoever decided it: this workspace, or a plane.
#[derive(Debug, Clone, Default)]
pub struct Answered {
    pub permitted: bool,
    /// The policies that decided, by identity.
    pub policies: Vec<String>,
    /// The refusal, when the request could not be evaluated.
    pub error: Option<String>,
    /// One per boxcarred evaluation, empty for a plain request.
    pub evaluations: Vec<Decided>,
}

impl Answered {
    /// The answer to a whole request, from what each of its evaluations decided.
    ///
    /// The verdict is `Semantic::combine`: the operator the caller's semantic names, which is
    /// the same function the data plane answers with.
    pub fn of(semantic: Semantic, evaluations: Vec<Decided>) -> Self {
        let single = evaluations.len() == 1 && evaluations[0].request_id.is_none();

        Self {
            permitted: semantic.combine(evaluations.iter().map(|decided| decided.permitted)),
            policies: if single {
                evaluations[0].policies.clone()
            } else {
                Vec::new()
            },
            error: evaluations.iter().find_map(|decided| decided.error.clone()),
            evaluations: if single { Vec::new() } else { evaluations },
        }
    }
}

/// The aliases of the policies a decision cited, collecting any identity this workspace
/// does not contain.
///
/// A decision cites identities; a case is written in the aliases their authors wrote, or the
/// ids of the policies without one. An identity this workspace does not hold is not a naming
/// problem — it is a policy these sources do not have, which means what answered is not what
/// they would apply.
fn name(
    policies: &[String],
    aliases: &BTreeMap<String, String>,
    foreign: &mut Vec<String>,
) -> Vec<String> {
    policies
        .iter()
        .map(|id| match aliases.get(id) {
            Some(alias) => alias.clone(),
            None => {
                if !foreign.contains(id) {
                    foreign.push(id.clone());
                }

                id.clone()
            }
        })
        .collect()
}

/// Compares one answer with what its case expected.
///
/// The same judgement for a decision reached here and for one a plane reached, so that
/// `--remote` cannot quietly hold the workspace to a different standard than `test` does.
///
/// `aliases` names the policies: a decision cites identities, and a case is written in the
/// aliases their authors wrote. An identity this workspace cannot name is reported as itself
/// **and** as a finding — the plane is deciding with a policy these sources do not contain,
/// which is drift, and is worth more than the mismatch it will also cause.
pub fn judge(
    located: &Located,
    profile: &str,
    answered: Answered,
    aliases: &BTreeMap<String, String>,
) -> Outcome {
    let mut problems = Vec::new();
    let mut foreign: Vec<String> = Vec::new();

    // Naming a policy is also how drift is caught, so every identity a decision cited
    // has to pass through `name` — including the ones inside a boxcarred batch, whose
    // policies the overall answer does not carry. Before this, a batch whose booleans
    // matched passed even when a plane decided it with policies these sources do not
    // contain, which is precisely the drift `--remote` exists to find.
    let decided = name(&answered.policies, aliases, &mut foreign);
    let per_evaluation: Vec<(Option<String>, bool, Vec<String>)> = answered
        .evaluations
        .iter()
        .map(|held| {
            (
                held.request_id.clone(),
                held.permitted,
                name(&held.policies, aliases, &mut foreign),
            )
        })
        .collect();

    for id in &foreign {
        problems.push(format!(
            "the decision cites `{id}`, which is no policy of this workspace — what answered is not what these sources would apply"
        ));
    }

    let error = answered.error;
    let expect = &located.case.expect;

    if let Some(wanted) = &expect.error {
        match &error {
            Some(found) if found.contains(wanted) => {}
            Some(found) => problems.push(format!(
                "expected a refusal saying `{wanted}`, got `{found}`"
            )),
            None => problems.push(format!(
                "expected a refusal saying `{wanted}`, and it was evaluated"
            )),
        }
    } else if let Some(found) = &error {
        // A refused history event is the event's, named by its file: never blamed on the request
        // (BUG-0232).
        if found.contains(HISTORY_EVENT) {
            problems.push(format!("a history event was refused: {found}"));
        } else {
            problems.push(format!("the request could not be evaluated: {found}"));
        }
    }

    if let Some(wanted) = &expect.decision {
        match wanted.as_str() {
            "permit" | "deny" => {
                let wanted_permit = wanted == "permit";
                if answered.permitted != wanted_permit {
                    problems.push(format!(
                        "expected {wanted}, got {}",
                        if answered.permitted { "permit" } else { "deny" }
                    ));
                }
            }
            other => problems.push(format!(
                "`{other}` is not a decision — write permit or deny"
            )),
        }
    }

    if let Some(wanted) = &expect.policies
        && &decided != wanted
    {
        problems.push(format!(
            "expected {}, decided by {}",
            cite(wanted),
            cite(&decided)
        ));
    }

    if let Some(wanted) = &expect.evaluations {
        for (request_id, decision) in wanted {
            match answered
                .evaluations
                .iter()
                .find(|held| held.request_id.as_deref() == Some(request_id.as_str()))
            {
                None => problems.push(format!(
                    "the request asked no evaluation named `{request_id}`"
                )),
                Some(held) => {
                    let got = if held.permitted { "permit" } else { "deny" };
                    if got != decision {
                        problems.push(format!("`{request_id}`: expected {decision}, got {got}"));
                    }
                }
            }
        }
    }

    Outcome {
        name: located.case.name.clone(),
        source: located.source.clone(),
        profile: profile.to_owned(),
        passed: problems.is_empty(),
        decision: if error.is_some() {
            None
        } else {
            Some(answered.permitted)
        },
        policies: decided,
        evaluations: per_evaluation
            .iter()
            .map(|(request_id, permitted, policies)| {
                let cited = if policies.is_empty() {
                    String::new()
                } else {
                    format!("({})", policies.join(", "))
                };

                format!(
                    "{}={}{cited}",
                    request_id.as_deref().unwrap_or("?"),
                    if *permitted { "permit" } else { "deny" }
                )
            })
            .collect(),
        error,
        problems,
    }
}

fn cite(policies: &[String]) -> String {
    if policies.is_empty() {
        "nothing".to_owned()
    } else {
        policies.join(", ")
    }
}

pub fn failed(located: &Located, profile: &str, problem: String) -> Outcome {
    Outcome {
        name: located.case.name.clone(),
        source: located.source.clone(),
        profile: profile.to_owned(),
        passed: false,
        decision: None,
        policies: Vec::new(),
        evaluations: Vec::new(),
        error: Some(problem.clone()),
        problems: vec![problem],
    }
}

/// What a request asks, or the refusal a data plane would have answered with.
///
/// Deserialized into `permguard_languages::request::CheckRequest` — **the type the
/// data plane deserializes into** — and then asked with the same `asked()` the plane
/// calls. Hand-written field checks were tried here twice and were partial twice:
/// they missed the JSON types, then `principal` and `options`, then boxcarring
/// altogether. One definition is the only way this stays true, so this is now the
/// deserialization and nothing else.
///
/// The two refusals a plane draws are drawn here with its own codes, so a case may
/// expect either and mean the same thing in both modes: `payload_malformed` for a
/// body its types would not read, and whatever `asked()` names for a field the
/// contract requires — `field_required`, `too_many_evaluations`.
pub fn asked(payload: &Value) -> std::result::Result<languages::Asked, String> {
    let request: languages::CheckRequest = serde_json::from_value(payload.clone())
        .map_err(|error| format!("payload_malformed: {error}"))?;

    request
        .asked(MAX_EVALUATIONS)
        .map_err(|refusal| format!("{}: {}", refusal.code, refusal.message))
}

/// As many evaluations as this plane's own default accepts. A workspace that would
/// be refused for boxcarring too much has to be refused here too.
const MAX_EVALUATIONS: usize = 256;

/// One temporal case: the history the events build, and the verdict the request produces.
///
/// # Why the events are applied and not merely listed
///
/// A temporal policy is a claim about order — "a read within ten minutes of a login" — so the only
/// way to test it is to make the order happen. Each event is checked against the partition's loaded
/// schemas exactly as a plane checks it, then observed into the partition's history; the request is
/// the last one, and its verdict is what `expect` judges.
///
/// Offline and in-process: no journal, no plane, no durability. That is the point of `permguard
/// test` — the policies are compiled here, so a case holds before anything is applied. What it does
/// *not* prove is the durable half, which is the plane's own tests' job.
fn run_temporal(
    compiled: &Compiled,
    store: &dyn Store,
    located: &Located,
    profile: &str,
    declared: &permguard_objects::manifest::Profile,
    payload: &Value,
) -> Result<Outcome> {
    let refused = |detail: String| {
        Ok(judge(
            located,
            profile,
            Answered {
                permitted: false,
                policies: Vec::new(),
                error: Some(detail),
                evaluations: Vec::new(),
            },
            &compiled.aliases,
        ))
    };

    // The temporal half of every partition this profile names. A partition whose runtime does not
    // remember cannot be in a temporal profile — the manifest gate refuses that — so a `None` here
    // is this build disagreeing with itself rather than an authoring mistake.
    let mut engines = Vec::with_capacity(declared.partitions.len());
    for name in &declared.partitions {
        let Some(evaluator) = compiled.partitions.get(name) else {
            return Ok(failed(
                located,
                profile,
                format!("the profile names the partition `{name}`, which holds nothing"),
            ));
        };
        let Some(engine) = evaluator.temporal() else {
            return Ok(failed(
                located,
                profile,
                format!(
                    "the profile `{profile}` is temporal and the partition `{name}` does not \
                     remember: this build disagrees with its own manifest gate"
                ),
            ));
        };
        // The event version this partition accepts: the one its manifest declares, version 1 when
        // it declares none, as a plane reads it (TL-5c, BUG-0367).
        let accepts = compiled
            .manifest
            .partitions
            .get(name)
            .and_then(|partition| partition.input.as_ref())
            .map_or(permguard_languages::event::EVENT_TYPE, |input| {
                input.r#type.as_str()
            });
        engines.push((name.clone(), engine, accepts));
    }

    // The prior history, in the order the case wrote it, then the occurrence under test.
    let mut documents = Vec::with_capacity(located.events.len() + 1);
    for path in &located.events {
        let bytes = store
            .read(path)
            .map_err(err)?
            .ok_or_else(|| err(format!("{}: no event at {path}", located.source)))?;
        let bytes = super::build::without_bom(&bytes);
        refuse_ambiguous(path, bytes)?;
        documents.push((
            path.clone(),
            serde_json::from_slice::<Value>(bytes)
                .map_err(|error| err(format!("{path}: not JSON: {error}")))?,
        ));
    }
    documents.push((located.request.clone(), payload.clone()));

    // A history event is an occurrence of the store the request is decided in: the plane keeps
    // an event of another zone, ledger or profile in that store's history, or refuses it, and
    // never decides this request with it. So does this (BUG-0232, DEC-0032 option A): such an
    // event is refused, naming its file and what differs, never used to permit.
    let store_of = |document: &Value| document.get("store").cloned().unwrap_or(Value::Null);
    let asked_store = store_of(payload);
    for (path, document) in &documents[..documents.len() - 1] {
        let held = store_of(document);
        if held == asked_store {
            continue;
        }
        let field = |value: &Value, name: &str| {
            value
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let (code, what) = if field(&held, "zone") != field(&asked_store, "zone")
            || field(&held, "ledger") != field(&asked_store, "ledger")
        {
            (
                permguard_core::codes::pdp_native::LEDGER_NOT_SERVED,
                format!(
                    "the ledger `{}/{}`, and the request is decided in `{}/{}`",
                    field(&held, "zone"),
                    field(&held, "ledger"),
                    field(&asked_store, "zone"),
                    field(&asked_store, "ledger")
                ),
            )
        } else {
            (
                permguard_core::codes::pdp_native::PROFILE_UNKNOWN,
                format!(
                    "the profile `{}`, and the request is decided in `{}`",
                    field(&held, "profile"),
                    field(&asked_store, "profile")
                ),
            )
        };
        return refused(format!(
            "{code}: {HISTORY_EVENT}{path}` names {what}: the plane never decides this request \
             with it"
        ));
    }
    // Whatever refuses an event names it: the request's own refusals are the request's.
    let named = |path: &str, detail: String| {
        if path == located.request {
            detail
        } else {
            format!("{HISTORY_EVENT}{path}`: {detail}")
        }
    };

    // Read and check everything before anything is observed, so the histories this case touches
    // are known before it starts. Checking is pure — it validates against the loaded schemas and
    // derives a key — so doing it first costs nothing and buys the reset below.
    let mut prepared = Vec::with_capacity(documents.len());
    for (path, document) in &documents {
        // The type is checked, never obeyed, in a plane's order: one of the registered versions,
        // the data read as that version, then the version each addressed partition accepts. A
        // type the plane refuses is never decided here (BUG-0367).
        let declared = document
            .get("event")
            .and_then(|held| held.get("type"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !permguard_languages::event::EVENT_TYPES.contains(&declared) {
            return refused(named(
                path,
                format!(
                    "{}: `{declared}` is not an event type the plane accepts; it accepts {}",
                    permguard_core::codes::pdp_temporal::EVENT_TYPE_UNSUPPORTED,
                    permguard_languages::event::EVENT_TYPES
                        .iter()
                        .map(|known| format!("`{known}`"))
                        .collect::<Vec<_>>()
                        .join(" and ")
                ),
            ));
        }
        let Some(body) = document.get("event").and_then(|held| held.get("data")) else {
            return refused(format!(
                "event_missing: `{path}` carries no `event.data`, which is where an occurrence \
                 lives"
            ));
        };
        let read = if declared == permguard_languages::event::EVENT_TYPE_V2 {
            serde_json::from_value::<permguard_languages::OccurrenceBodyV2>(body.clone())
                .map(|body| body.read())
        } else {
            serde_json::from_value::<permguard_languages::OccurrenceBody>(body.clone())
                .map(|body| body.read())
        };
        let occurrence = match read {
            Ok(Ok(occurrence)) => occurrence,
            Ok(Err(malformed)) => {
                return refused(named(
                    path,
                    format!("{}: {}", malformed.code, malformed.message),
                ));
            }
            Err(error) => return refused(format!("event_malformed: `{path}`: {error}")),
        };
        if let Some((name, _, accepts)) =
            engines.iter().find(|(_, _, accepts)| *accepts != declared)
        {
            return refused(named(
                path,
                format!(
                    "{}: the partition `{name}` accepts `{accepts}`, and the occurrence is \
                     `{declared}`",
                    permguard_core::codes::pdp_temporal::EVENT_TYPE_UNSUPPORTED
                ),
            ));
        }

        // Checked by every addressed partition before any of them observes it — the order a plane
        // uses, so a case cannot pass on an occurrence one partition would have refused.
        let mut checked = Vec::with_capacity(engines.len());
        for (name, engine, _) in &engines {
            // Inside the panic boundary, as a plane enters it.
            let checked_here = languages::guard::contained(|| engine.check(&occurrence))
                .unwrap_or_else(|_| {
                    Err(permguard_languages::temporal::Refused::new(
                        permguard_core::codes::common::INTERNAL,
                        "the partition's engine came apart",
                    ))
                });
            match checked_here {
                Ok(held) => checked.push(held),
                Err(refusal) => {
                    return refused(named(
                        path,
                        format!(
                            "{}: the partition `{name}`: {}",
                            refusal.code, refusal.message
                        ),
                    ));
                }
            }
        }
        let history = match history_key(checked.first()) {
            Ok(history) => history,
            Err(detail) => return refused(named(path, detail)),
        };
        prepared.push((occurrence, checked, history));
    }

    // Every history this case touches, emptied first.
    //
    // The compiled partitions are shared across the whole run — compiling them once is the point —
    // so their histories carry whatever the previous case observed into them. A case would then
    // pass or fail depending on which cases ran before it, and the very case this feature exists
    // for ("the same read with no login before it is denied") would read the *previous* case's
    // login and answer permit. So each case starts from the history it declares and nothing else.
    let mut touched: Vec<&str> = prepared
        .iter()
        .map(|(_, _, history)| history.as_str())
        .collect();
    touched.sort_unstable();
    touched.dedup();
    for history in &touched {
        for (name, engine, _) in &engines {
            let reset = languages::guard::contained(|| engine.rebuild(history, &[], None))
                .unwrap_or_else(|_| {
                    Err(permguard_languages::temporal::Refused::new(
                        permguard_core::codes::common::INTERNAL,
                        "the partition's engine came apart",
                    ))
                });
            if let Err(refusal) = reset {
                return Ok(failed(
                    located,
                    profile,
                    format!(
                        "the partition `{name}` could not be reset between cases: {}: {}",
                        refusal.code, refusal.message
                    ),
                ));
            }
        }
    }

    let mut verdicts = Vec::new();
    for (position, (occurrence, checked, history)) in prepared.iter().enumerate() {
        let last = position + 1 == prepared.len();
        for ((_, engine, _), held) in engines.iter().zip(checked) {
            let applied = languages::guard::contained(|| engine.apply(history, occurrence, held))
                .unwrap_or_else(|_| {
                    permguard_languages::temporal::Applied::Decided(
                        permguard_languages::evaluate::Verdict::panicked(
                            "the partition's engine came apart applying the occurrence",
                        ),
                    )
                });
            match applied {
                permguard_languages::temporal::Applied::Observed => {}
                permguard_languages::temporal::Applied::Decided(verdict) => {
                    // Only the last one's verdict is judged: the earlier occurrences are the
                    // history, and asserting on a verdict the case did not ask about would make
                    // the order under test unwritable.
                    if last {
                        verdicts.push(verdict);
                    }
                }
            }
        }
    }

    if verdicts.is_empty() {
        // A history-only kind produces no verdict, and inventing one is the single most dangerous
        // thing this could do — a case would then assert a permit nothing decided.
        return refused(
            "event_records_only: the occurrence under test is a history-only kind, so there is no \
             verdict to expect. Name a deciding kind as the case's `request`, or expect the \
             refusal itself"
                .to_owned(),
        );
    }

    let outcome = resolve(verdicts);
    let decided = Decided::from_outcome(&outcome, None);

    Ok(judge(
        located,
        profile,
        Answered {
            permitted: decided.permitted,
            policies: decided.policies.clone(),
            error: decided.error.clone(),
            evaluations: vec![decided],
        },
        &compiled.aliases,
    ))
}

/// The history an occurrence belongs to, as the plane names it.
///
/// The digest of the derived pins, or the empty string for a partition with global history — the
/// same convention the plane and the index use, so a case exercises the history a plane would.
fn history_key(
    checked: Option<&permguard_languages::temporal::Checked>,
) -> std::result::Result<String, String> {
    let Some(checked) = checked else {
        return Ok(String::new());
    };
    if checked.pins.is_empty() {
        return Ok(String::new());
    }
    let value = serde_json::json!({
        "pins": checked.pin_names(),
        "values": checked.pin_values(),
    });

    permguard_events::record::history_digest_of(&value)
        .map_err(|error| format!("history_key_unavailable: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_beside_a_deny_is_a_deny_and_only_an_indeterminate_result_is_an_error() {
        use permguard_languages::Verdict;

        let beside = resolve([
            Verdict::permit(vec!["p1".to_owned()]),
            Verdict::deny_despite_failure(vec!["f1".to_owned()], "an attribute is missing"),
        ]);
        let decided = Decided::from_outcome(&beside, None);
        assert!(!decided.permitted);
        assert_eq!(decided.policies, ["f1".to_owned()]);
        assert_eq!(decided.error, None, "a deny, as the plane answers it");

        let failed = resolve([
            Verdict::permit(vec!["p1".to_owned()]),
            Verdict::engine_failed("an attribute is missing"),
        ]);
        let decided = Decided::from_outcome(&failed, Some("r1".to_owned()));
        assert!(!decided.permitted);
        assert!(decided.policies.is_empty());
        assert!(
            decided.error.as_deref().is_some_and(|error| {
                error.starts_with("evaluation_indeterminate: ")
                    && error.contains("evaluation_failed: an attribute is missing")
            }),
            "the plane's code, then the cause: {decided:?}"
        );

        // An input an engine rejected is refused with that code by the plane, and here.
        let rejected = resolve([
            Verdict::engine_failed("an attribute is missing"),
            Verdict::input_rejected("an action the schema does not declare"),
        ]);
        let decided = Decided::from_outcome(&rejected, None);
        assert!(
            decided
                .error
                .as_deref()
                .is_some_and(|error| error.starts_with("evaluation_input_rejected: ")),
            "{decided:?}"
        );
    }

    #[test]
    fn a_request_path_is_read_relative_to_its_case_file() {
        assert_eq!(
            beside("tests/release.yml", "../requests/permit.json"),
            "requests/permit.json"
        );
        assert_eq!(
            beside("tests/deep/release.yml", "../../requests/permit.json"),
            "requests/permit.json"
        );
        assert_eq!(beside("tests/release.yml", "here.json"), "tests/here.json");
    }

    /// One file that is not a list of cases is reported, and the others still run.
    #[test]
    fn a_file_that_does_not_read_as_cases_does_not_stop_the_others() {
        use permguard_client::store::FsStore;

        let root = std::env::temp_dir().join(format!(
            "permguard-cases-unreadable-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|since| since.as_nanos())
                .unwrap_or_default()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = FsStore::new(&root);
        store
            .write(
                "tests/good.yml",
                b"- name: alice reads\n  request: ../requests/read.json\n  expect: { decision: permit }\n",
            )
            .expect("the good file is written");
        store
            .write("tests/broken.yml", b"invalid: yaml: [[[\n")
            .expect("the broken file is written");
        store
            .write(
                "tests/empty.yml",
                b"- name: asserts nothing\n  request: ../requests/read.json\n  expect: {}\n",
            )
            .expect("the empty-expectation file is written");

        let collected = collect(&store, &[]).expect("a directory with one bad file still reads");

        assert_eq!(collected.cases.len(), 1, "{:?}", collected.cases);
        assert_eq!(collected.cases[0].case.name, "alice reads");
        assert_eq!(collected.cases[0].request, "requests/read.json");
        let unreadable: Vec<&str> = collected
            .unreadable
            .iter()
            .map(|held| held.source.as_str())
            .collect();
        assert_eq!(unreadable, ["tests/broken.yml", "tests/empty.yml"]);
        assert!(
            collected.unreadable[0]
                .problem
                .contains("not a list of cases"),
            "{}",
            collected.unreadable[0].problem
        );
        assert!(
            collected.unreadable[1].problem.contains("expects nothing"),
            "{}",
            collected.unreadable[1].problem
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
