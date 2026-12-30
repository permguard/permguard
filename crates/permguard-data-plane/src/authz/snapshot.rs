// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Turning a mirror on disk into something that can answer a decision.
//!
//! # The walk
//!
//! ```text
//! refs/main  ──►  (head, counter)          what was last verified
//!       │
//!       ▼
//!   commit    ──►  manifest + root tree    what this ledger declares, and holds
//!       │
//!       ▼
//!   load gate ──►  language + engine ranges must be satisfied, or REFUSE
//!       │
//!       ▼
//!   partitions ──► policy blobs (+ the schema, when declared)
//!       │
//!       ▼
//!   compile   ──►  one Evaluator per partition, kept in memory
//! ```
//!
//! Every object is read through the same content-addressed store the CLI uses:
//! zlib at rest, digest verified on the way out. A corrupt object cannot be
//! evaluated — it cannot even be read.
//!
//! # The load gate is not advisory
//!
//! Before a single policy is compiled, the manifest's runtimes are checked
//! against what this binary carries: the language version, and the engine
//! version, two independent constraints. A ledger this engine is outside the
//! range of is **unavailable** — never evaluated best-effort, because an engine
//! interpreting the same policies differently is a silent authorization
//! bypass. The refusal is what [`super::block`] then remembers, so the plane
//! does not spend every round rediscovering it.
//!
//! # And neither is the schema
//!
//! A partition that declares `schema: true` must carry one, and every policy
//! in it must type-check against it. That check happens here, once, at load —
//! not per request, and not never (which is what the old Go implementation
//! did).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use permguard_core::identifier::HostId;
use permguard_languages::Evaluator;
use permguard_languages::registry;
use permguard_mirror::objects;
use permguard_mirror::store::{FsStore, Store};
use permguard_objects::digest::Digest;
use permguard_objects::manifest::Manifest;
use permguard_objects::object::{self, Kind, Object};

/// Why a ledger cannot be served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The mirror holds no history yet: nothing has been applied to this
    /// ledger, so there is nothing to decide with. A round confirmed it with
    /// the ledger's coordinator.
    Empty,
    /// The plane follows the ledger and has not mirrored it yet: no round has
    /// verified a head of it nor confirmed it empty (BUG-0435).
    NotMirrored,
    /// This engine is outside what the manifest allows, or the schema is not
    /// satisfied. Sticky on purpose — see [`super::block`].
    Incompatible(String),
    /// The mirror is there and unreadable: a missing object, a corrupt one, a
    /// manifest that does not decode.
    Damaged(String),
    /// The request named a profile or a partition the manifest does not
    /// declare.
    Unknown(String),
    /// The manifest binds a retired interface (WP-7.4a): refused `interface_retired`.
    Retired(String),
    /// The partition does not meet the operator's assurance floor — a Cedar partition without a
    /// schema under `production`, say. Answered like an incompatible ledger, and never written down
    /// as a block: the block is keyed on the commit alone, and lowering the floor must take effect
    /// without waiting for the ledger to change.
    BelowFloor(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "the ledger has no history yet"),
            Self::NotMirrored => write!(f, "this plane has not mirrored the ledger yet"),
            Self::Incompatible(detail)
            | Self::Damaged(detail)
            | Self::Unknown(detail)
            | Self::Retired(detail)
            | Self::BelowFloor(detail) => {
                write!(f, "{detail}")
            }
        }
    }
}

/// What one ledger is, at one commit: what it declares, and what it holds.
#[derive(Debug, Clone)]
pub struct Head {
    /// The commit this was read at — the cache key, and what a decision cites.
    pub commit: String,
    /// The counter of the verified head statement.
    pub counter: u64,
    /// The Host the verified head statement names as its authority, a canonical UUID; absent for
    /// a mirror pulled before it was kept (WP-6.6b).
    pub authority_host_id: Option<HostId>,
    /// The ref the verified head statement signed (WP-6.6b).
    pub reference: Option<String>,
    pub manifest: Manifest,
}

impl Head {
    /// A head with an empty manifest, for a test about the cache rather than about the ledger.
    #[cfg(test)]
    pub fn for_test() -> Self {
        Self {
            commit: "sha256:test".to_owned(),
            counter: 0,
            authority_host_id: None,
            reference: None,
            manifest: Manifest::default(),
        }
    }

    /// The partitions a profile is built from, or a refusal naming what is
    /// missing.
    pub fn partitions_of(&self, profile: &str) -> Result<Vec<String>, Refusal> {
        let declared = self.manifest.profiles.get(profile).ok_or_else(|| {
            let known: Vec<&str> = self.manifest.profiles.keys().map(String::as_str).collect();
            Refusal::Unknown(format!(
                "this ledger declares no profile `{profile}` (it declares: {})",
                known.join(", ")
            ))
        })?;

        Ok(declared.partitions.clone())
    }
}

/// One compiled partition, ready to decide and cheap to share.
pub struct Partition {
    pub name: String,
    /// The language that answers here, for the report and the metric label.
    pub language: String,
    /// How many policies were compiled.
    pub policies: usize,
    /// Roughly how much memory it holds, for the cache's bounds.
    pub footprint: usize,
    /// The input type its manifest declares, when it declares one: which event version a temporal
    /// partition accepts (TL-5c).
    pub input: Option<String>,
    evaluator: Arc<dyn Evaluator>,
}

impl std::fmt::Debug for Partition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Partition")
            .field("name", &self.name)
            .field("language", &self.language)
            .field("policies", &self.policies)
            .field("footprint", &self.footprint)
            .finish_non_exhaustive()
    }
}

impl Partition {
    /// The compiled program this partition answers with.
    pub fn evaluator(&self) -> &dyn Evaluator {
        self.evaluator.as_ref()
    }

    /// The same program, shareable.
    ///
    /// The fan-out hands each partition's evaluation to a worker that outlives the borrow, so what
    /// crosses is a handle and never a copy: a compiled policy set is the expensive thing in this
    /// process, and it is compiled once per commit and shared by every request after it.
    pub fn evaluator_shared(&self) -> Arc<dyn Evaluator> {
        Arc::clone(&self.evaluator)
    }

    /// A partition built by hand, for a test that is about something else —
    /// the cache's bounds, say, which do not care what compiled them.
    #[cfg(test)]
    pub fn for_test(name: &str, footprint: usize, evaluator: Arc<dyn Evaluator>) -> Self {
        Self {
            name: name.to_owned(),
            language: "test".to_owned(),
            policies: 0,
            footprint,
            input: None,
            evaluator,
        }
    }
}

/// Reads the head of a mirror: what was last verified, and what it declares.
///
/// Cheap by design — a checkpoint, a commit and a manifest — because it runs
/// on every request: it is what makes a ledger synchronized a second ago
/// visible now, without trusting a cache to notice.
pub fn head(mirror: &Path) -> Result<Head, Refusal> {
    head_with(mirror, &registry::Enabled::everything())
}

/// The same read, told what this deployment has opted into.
///
/// Separate from [`head`] rather than replacing it, because the two callers genuinely differ: a
/// running plane consults its configuration, and a test or a tool reading a mirror off disk has no
/// deployment to consult and should see what the build carries.
pub fn head_with(mirror: &Path, enabled: &registry::Enabled) -> Result<Head, Refusal> {
    let checkpoint = checkpoint_of(mirror)?;

    head_at(mirror, &checkpoint, enabled)
}

/// What a mirror's ref currently points at, and nothing more.
///
/// One small file, read on every request on purpose: it is what makes a synchronization that
/// advanced a ledger visible *now*, without trusting a cache to notice. Everything expensive —
/// the commit, the manifest, the load gate — hangs off the commit this names, and is cached by it.
///
/// No ref is an empty ledger only once a round confirmed the mirror, its coordinator answering
/// that the ledger has no history: until then the plane has not mirrored it, whatever the ledger
/// holds on its coordinator (BUG-0435).
pub fn checkpoint_of(mirror: &Path) -> Result<permguard_mirror::checkpoint::Checkpoint, Refusal> {
    match permguard_mirror::checkpoint::read(&FsStore::new(mirror), "refs/main")
        .map_err(Refusal::Damaged)?
    {
        Some(checkpoint) => Ok(checkpoint),
        None if mirror.join(permguard_mirror::held::SYNCED_FILE).exists() => Err(Refusal::Empty),
        None => Err(Refusal::NotMirrored),
    }
}

/// The head of one **known** commit: the manifest, decoded, and the load gate run over it.
///
/// Split from [`head_with`] so a caller that already read the checkpoint can look the rest up by
/// commit — which is the whole of the expensive part, and the part that does not change while the
/// commit does not.
pub fn head_at(
    mirror: &Path,
    checkpoint: &permguard_mirror::checkpoint::Checkpoint,
    enabled: &registry::Enabled,
) -> Result<Head, Refusal> {
    let store = FsStore::new(mirror);
    let checkpoint = checkpoint.clone();
    let digest = Digest::parse(&checkpoint.head).map_err(|error| {
        Refusal::Damaged(format!("the checkpoint head is not a digest: {error}"))
    })?;

    let Object::Commit(commit) = read_object(&store, &digest)? else {
        return Err(Refusal::Damaged(format!(
            "{digest} is not a commit, and a ref must name one"
        )));
    };
    let Object::Blob(blob) = read_object(&store, &commit.manifest)? else {
        return Err(Refusal::Damaged(format!(
            "the manifest {} is not a blob",
            commit.manifest
        )));
    };
    let manifest = Manifest::decode(&blob.data)
        .map_err(|error| Refusal::Damaged(format!("the manifest does not decode: {error}")))?;

    // A retired interface first, refused under its own code (WP-7.4a): never served, never
    // read as another id. `check_manifest_with` asks again for the paths that call it alone;
    // here it is asked first so the refusal keeps `interface_retired` rather than the gate's.
    if let Err(error) = registry::check_stages(&manifest, permguard_core::stages::REGISTRY) {
        return Err(Refusal::Retired(error.detail));
    }
    // The gate, before anything is compiled or answered: the engine this build carries, and the
    // input contracts it implements. Both, from one call, so neither can be forgotten here.
    registry::check_manifest_with(&manifest, enabled).map_err(|error| {
        Refusal::Incompatible(format!(
            "this engine cannot serve this ledger: {}",
            error.detail
        ))
    })?;

    Ok(Head {
        commit: checkpoint.head,
        counter: checkpoint.counter,
        authority_host_id: checkpoint.authority_host_id,
        reference: checkpoint.reference,
        manifest,
    })
}

/// Compiles one partition of a ledger at a commit.
///
/// The expensive half, and the one the cache exists for: every policy parsed,
/// the engine's program built, the schema enforced.
pub fn compile(
    mirror: &Path,
    head: &Head,
    partition: &str,
    profile: permguard_core::assurance::AssuranceProfile,
    supervisors: &permguard_languages::worker::Supervisors,
) -> Result<Arc<Partition>, Refusal> {
    let declared = head.manifest.partitions.get(partition).ok_or_else(|| {
        Refusal::Unknown(format!("this ledger declares no partition `{partition}`"))
    })?;
    // `interfaces.explicit` (WP-7.1): from its floor up, a partition names the interfaces it
    // promises; the inference a legacy manifest relies on is refused, never applied.
    let explicit = permguard_core::assurance::Control::InterfacesExplicit;
    if profile.at_least(explicit.floor()) && declared.interfaces.is_empty() {
        return Err(Refusal::BelowFloor(format!(
            "the partition `{partition}` lists no `interfaces`, which the `{}` assurance profile \
             requires ({explicit})",
            profile.as_str()
        )));
    }
    let runtime = head.manifest.runtimes.get(&declared.runtime).ok_or_else(|| {
        Refusal::Damaged(format!(
            "the partition `{partition}` names the runtime `{}`, which the manifest does not declare",
            declared.runtime
        ))
    })?;
    let language_name = runtime.language.name.clone();
    let engine = registry::evaluating(&language_name).ok_or_else(|| {
        Refusal::Incompatible(format!(
            "this build carries no engine for the language `{language_name}`"
        ))
    })?;

    let store = FsStore::new(mirror);
    let commit_digest = Digest::parse(&head.commit)
        .map_err(|error| Refusal::Damaged(format!("the head is not a digest: {error}")))?;
    let Object::Commit(commit) = read_object(&store, &commit_digest)? else {
        return Err(Refusal::Damaged("the head is not a commit".to_owned()));
    };
    let Object::Tree(root) = read_object(&store, &commit.tree)? else {
        return Err(Refusal::Damaged(
            "the commit's tree is not a tree".to_owned(),
        ));
    };
    let subtree = root
        .entries
        .iter()
        .find(|entry| entry.name == partition && entry.kind == Kind::Tree)
        .ok_or_else(|| {
            Refusal::Damaged(format!(
                "the partition `{partition}` is declared but absent from the commit"
            ))
        })?;

    // Read by `permguard_languages::partition::collect`, which is also what `permguard test`
    // reads a workspace with: one walk, so a ledger cannot mean one thing here and another there.
    let collected = permguard_languages::partition::collect(
        &Mirrored(&store),
        &subtree.digest.to_string(),
        partition,
        declared,
    )
    .map_err(|why| match why {
        permguard_languages::partition::Collecting::Damaged(why) => Refusal::Damaged(why),
        permguard_languages::partition::Collecting::Incompatible(why) => Refusal::Incompatible(why),
    })?;

    // The operator's assurance floor, against what the partition actually carries: a manifest
    // cannot lower it, so a schema-less partition of a language that needs one at this profile is
    // refused before anything is compiled (CEDAR-05).
    registry::check_schema_floor(&language_name, profile, &collected.artifacts)
        .map_err(Refusal::BelowFloor)?;
    // And what it may not carry there: Dogwood's providers from `production` upward (DOGWOOD-01).
    registry::check_artifact_floor(&language_name, profile, &collected.artifacts)
        .map_err(Refusal::BelowFloor)?;
    // The engine's warnings: errors under `regulated`, which refuses the partition naming each by
    // its code; below it, said once per compile and served (the Cedar compile gate).
    let named: Vec<(&str, &[u8])> = collected
        .policies
        .iter()
        .map(|policy| (policy.id.as_str(), policy.source.as_slice()))
        .collect();
    let refused = profile.at_least(permguard_core::assurance::AssuranceProfile::Regulated);
    let warnings = registry::check_warnings(&language_name, refused, &named, &collected.artifacts)
        .map_err(Refusal::BelowFloor)?;
    // By code and policy id only: an engine's sentence can quote policy text, which a log does
    // not carry; `permguard validate` and the push refusal give the author the whole of it.
    if !warnings.is_empty() {
        let said: Vec<String> = warnings
            .iter()
            .map(|warning| match &warning.policy {
                Some(policy) => format!("{} ({policy})", warning.code),
                None => format!("{} (schema)", warning.code),
            })
            .collect();
        tracing::warn!(
            event.name = "authz.partition_warnings",
            warnings = %said.join(", "),
            "the partition is served with engine warnings, which `regulated` refuses"
        );
    }

    let policies = collected.policies.len();
    // A runtime with no hard bound in-process runs in its supervised worker where the profile
    // requires it (REGO-03, LANG-04); where no worker can run, the partition is not served —
    // never compiled in-process instead.
    let evaluator: Arc<dyn Evaluator> = if registry::isolation_required(&language_name, profile) {
        supervisors
            .compile(&language_name, &collected.policies, &collected.artifacts)
            .map_err(|why| match why {
                permguard_languages::worker::Isolated::Unavailable(why) => Refusal::BelowFloor(why),
                permguard_languages::worker::Isolated::Refused(why) => Refusal::Incompatible(why),
            })?
    } else {
        permguard_languages::headroom::with(|| {
            engine.compile(&collected.policies, &collected.artifacts)
        })
        .map_err(Refusal::Incompatible)?
    }
    .into();

    // What the manifest declared about this partition's history, against what its schemas turned
    // out to say. Checked here rather than only where the ledger was authored, because a mirror is
    // served by whatever plane holds it and a ledger pushed by an older client is still a ledger
    // this plane would otherwise evaluate — under a cost model nobody accepted.
    if let Some(temporal) = evaluator.temporal() {
        permguard_languages::temporal::check_history_scope(
            partition,
            declared.history,
            temporal.contract(),
        )
        .map_err(Refusal::Incompatible)?;
        // And what it declared about its input: a version 2 partition's one-sided fields are
        // declared, and only a version 2 partition carries the declarations (TL-5c).
        temporal
            .check_input(declared.input.as_ref().map(|input| input.r#type.as_str()))
            .map_err(Refusal::Incompatible)?;
    }

    // What the cache charges: the runtime's own conservative estimate of what its engine keeps, not
    // the bytes it was compiled from, which undercount it by an order of magnitude (LANG-07).
    let footprint = evaluator.footprint();

    Ok(Arc::new(Partition {
        name: partition.to_owned(),
        language: language_name,
        policies,
        footprint,
        input: declared.input.as_ref().map(|input| input.r#type.clone()),
        evaluator,
    }))
}

/// A mirror on disk, as the shared partition walk reads it.
struct Mirrored<'a>(&'a dyn Store);

impl permguard_languages::partition::Objects for Mirrored<'_> {
    fn get(&self, digest: &str) -> Result<Vec<u8>, String> {
        let parsed =
            Digest::parse(digest).map_err(|error| format!("{digest} is not a digest: {error}"))?;

        objects::get(self.0, "objects", &parsed)
            .map_err(|error| error.to_string())?
            .ok_or_else(|| format!("{parsed} is missing from the mirror"))
    }
}

fn read_object(store: &dyn Store, digest: &Digest) -> Result<Object, Refusal> {
    let bytes = objects::get(store, "objects", digest)
        .map_err(Refusal::Damaged)?
        .ok_or_else(|| Refusal::Damaged(format!("the object {digest} is missing")))?;

    object::decode(&bytes)
        .map_err(|error| Refusal::Damaged(format!("{digest} does not decode: {error}")))
}

/// Everything a profile names, compiled — the shape a decision is answered
/// from.
pub type Compiled = BTreeMap<String, Arc<Partition>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_reads_as_a_sentence() {
        assert_eq!(Refusal::Empty.to_string(), "the ledger has no history yet");
        assert_eq!(
            Refusal::Incompatible("engine 9 is not allowed".to_owned()).to_string(),
            "engine 9 is not allowed"
        );
    }

    /// BUG-0435: a mirror with no ref is an empty ledger only once a round confirmed it with its
    /// coordinator; before that, the plane has not mirrored it.
    #[test]
    fn no_ref_is_an_empty_ledger_only_once_a_round_confirmed_it() {
        let refused =
            head(std::path::Path::new("/nonexistent/mirror")).expect_err("nothing to read");
        assert_eq!(refused, Refusal::NotMirrored, "never confirmed");

        let mirror = std::env::temp_dir().join(format!(
            "pg-snapshot-confirmed-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&mirror);
        std::fs::create_dir_all(&mirror).expect("the mirror");
        assert_eq!(
            head(&mirror).expect_err("no ref"),
            Refusal::NotMirrored,
            "followed, never confirmed"
        );
        permguard_mirror::held::touch_synced(&mirror, std::time::SystemTime::now());
        assert_eq!(
            head(&mirror).expect_err("no ref"),
            Refusal::Empty,
            "confirmed with no history"
        );
        let _ = std::fs::remove_dir_all(&mirror);
    }
}
