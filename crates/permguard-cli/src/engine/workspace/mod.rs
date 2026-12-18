// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The workspace operations, layered exactly as the documentation promises:
//! `apply ⊃ plan ⊃ validate ⊃ refresh` — one code path, exercised at four
//! depths. Everything here speaks the two traits and nothing else.

pub mod build;
pub mod cases;
pub mod clone;
pub mod config;
pub mod inventory;
pub mod lock;
pub mod manifest_file;
pub mod prune;
pub mod sync;

use std::collections::BTreeMap;

use permguard_objects::digest::Digest;
use permguard_objects::manifest::Manifest;

use config::WorkspaceConfig;
use permguard_client::Store;

pub use build::Snapshot;
pub use sync::{ApplyOutcome, PullOutcome};

/// The default ref a workspace starts on.
pub const DEFAULT_REF: &str = "main";

/// What `init` and `clone` write as `.permguardignore`: the neighbours a workspace usually has
/// and no build reads. Everything else beside the manifest and the partitions is refused — see
/// `build::root_dirt` — so this file is the one place a workspace says what it tolerates, and the
/// list is a starting point the author edits, not a rule.
pub const DEFAULT_IGNORES: &str = "\
# What Permguard never reads, one per line, as .gitignore reads them: a name matches a file or
# folder of that name at any depth, a path with a `/` in it, or starting with one, is anchored to
# the workspace root and matches whole segments, and a trailing `/` names a folder; `*`, `?`, `**`
# and `[...]` match as they do there, and a `!` line is refused. A name entry that would hide a
# policy inside a partition is refused. Everything else that is not the manifest, a declared partition or
# `.permguard/` is refused: a policy in a folder nobody compiles is a policy nobody enforces. What
# an operating system drops on its own (.DS_Store, Thumbs.db, desktop.ini) is never read and
# needs no line here.
.git/
.gitignore
.gitattributes
.github/
README.md
/requests/
/tests/
";

/// One policy of a snapshot, as plans and reports show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRecord {
    pub partition: String,
    /// The canonical entry name: `<alias|id>.<ext>`.
    pub name: String,
    pub id: String,
    pub alias: Option<String>,
    pub digest: Digest,
    /// The source file it was read from.
    pub source: String,
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAction {
    Create(PolicyRecord),
    Update(PolicyRecord),
    Delete {
        partition: String,
        name: String,
        id: String,
    },
}

impl PlanAction {
    /// Which partition this action is in.
    pub fn partition(&self) -> &str {
        match self {
            Self::Create(policy) | Self::Update(policy) => &policy.partition,
            Self::Delete { partition, .. } => partition,
        }
    }
}

/// The full plan: what apply would do.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// The policies to create, update or delete — each named by its identity.
    pub actions: Vec<PlanAction>,
    /// How many tracked policies the plan leaves alone — the context that
    /// says whether "2 to update" is most of the ledger or a rounding error.
    pub unchanged: usize,
    /// Whether the manifest itself differs from the tracked head's.
    pub manifest_changed: bool,
    /// The schemas and other artifacts that differ from the tracked head, by path
    /// (`<partition>/<file>`): added, changed or removed.
    pub other_changes: Vec<String>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty() && !self.manifest_changed && self.other_changes.is_empty()
    }
}

/// Everything a workspace operation can say when it refuses.
#[derive(Debug)]
pub struct WorkspaceError {
    pub message: String,
    /// A verification that ran and did not pass, rather than one that could not run (TC-1): the
    /// command exits 2 instead of 64.
    pub unverified: bool,
    /// An object of the local store is damaged at rest (BUG-0065): the command exits 65, a
    /// store to repair, rather than 64.
    pub corrupt: bool,
    /// The ledger holds a file this platform cannot hold (BUG-0427): the command exits 65, the
    /// ledger's content to change from another platform, rather than 64, since the command line
    /// was right.
    pub unportable: bool,
}

impl std::fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkspaceError {}

impl From<String> for WorkspaceError {
    fn from(message: String) -> Self {
        Self {
            message,
            unverified: false,
            corrupt: false,
            unportable: false,
        }
    }
}

pub(crate) fn err(message: impl Into<String>) -> WorkspaceError {
    WorkspaceError {
        message: message.into(),
        unverified: false,
        corrupt: false,
        unportable: false,
    }
}

/// An object of the local store damaged at rest (BUG-0065).
pub(crate) fn corrupt(message: impl Into<String>) -> WorkspaceError {
    WorkspaceError {
        message: message.into(),
        unverified: false,
        corrupt: true,
        unportable: false,
    }
}

/// A file of the ledger this platform cannot hold (BUG-0427).
pub(crate) fn unportable(message: impl Into<String>) -> WorkspaceError {
    WorkspaceError {
        message: message.into(),
        unverified: false,
        corrupt: false,
        unportable: true,
    }
}

/// A verification that ran and did not hold (TC-1).
pub(crate) fn unverified(message: impl Into<String>) -> WorkspaceError {
    WorkspaceError {
        message: message.into(),
        unverified: true,
        corrupt: false,
        unportable: false,
    }
}

pub(crate) type Result<T> = std::result::Result<T, WorkspaceError>;

/// One workspace, over whatever storage the caller brought.
pub struct Workspace<'a> {
    pub(crate) store: &'a dyn Store,
    /// Whether a policy file must hold one policy (`workspace.one_policy_per_file`); off, the
    /// format's own rule, a file splits into as many policies as it holds.
    one_policy_per_file: bool,
    /// Whether the files it writes must be ones a Windows checkout can hold (BUG-0427): the
    /// platform it runs on, which only a test names otherwise.
    windows: bool,
}

impl<'a> Workspace<'a> {
    /// Opens a workspace over a store. Nothing is read until asked.
    pub fn open(store: &'a dyn Store) -> Self {
        Self {
            store,
            one_policy_per_file: false,
            windows: cfg!(windows),
        }
    }

    /// The same workspace, writing files as a checkout on Windows does when `windows`, whatever
    /// the platform it runs on (BUG-0427). For a test that proves on every platform what a
    /// Windows pull does; no command names it, and a command's workspace is the platform's.
    #[doc(hidden)]
    #[must_use]
    pub fn on_windows(mut self, windows: bool) -> Self {
        self.windows = windows;
        self
    }

    /// The same workspace, built with a policy file refused when it holds more than one policy.
    #[must_use]
    pub fn with_one_policy_per_file(mut self, on: bool) -> Self {
        self.one_policy_per_file = on;
        self
    }

    /// Initializes a new workspace: the manifest (mandatory from birth),
    /// the hidden state, and one directory per language partition.
    ///
    /// `languages` are language names; every one must be built in, or the
    /// whole init refuses — a manifest naming an engine this build does not
    /// carry would only fail later and further from the cause.
    ///
    /// A workspace that is bound but holds no manifest — what a checkout of a ledger with no
    /// history leaves — is given its shape here too, and keeps its binding: an empty ledger is
    /// an empty workspace, and this is how it stops being one.
    pub fn init(&self, name: &str, languages: &[&str]) -> Result<()> {
        let bound = self.store.exists(config::CONFIG_PATH);
        let has_manifest = manifest_file::find(self.store).map_err(err)?.is_some();
        if bound && has_manifest {
            return Err(err("this directory is already a workspace"));
        }
        if languages.is_empty() {
            return Err(err("at least one language is required"));
        }

        // A directory that already holds a manifest is adopted, not
        // overwritten: the manifest is the author's, init only adds the
        // workspace state around it.
        if has_manifest {
            manifest_file::load(self.store).map_err(err)?;
            // The manifest is the author's; the excuses for its neighbours are the workspace's,
            // and a directory adopted without them would be dirty from its first `validate`.
            if !self.store.exists(".permguardignore") {
                self.store
                    .write(".permguardignore", DEFAULT_IGNORES.as_bytes())
                    .map_err(err)?;
            }
            WorkspaceConfig::new().save(self.store).map_err(err)?;
            config::write_head(self.store, DEFAULT_REF).map_err(err)?;
            return Ok(());
        }

        let mut runtimes = String::new();
        let mut partitions = String::new();
        let mut profile_partitions = Vec::new();
        let mut written = Vec::new();
        // A language named twice is one partition (BUG-0210): a manifest naming it twice would
        // be refused by the `validate` that follows.
        let mut seen = std::collections::BTreeSet::new();
        for language in languages.iter().filter(|language| seen.insert(**language)) {
            let plugin = permguard_languages::language(language).ok_or_else(|| {
                let known: Vec<&str> = permguard_languages::languages()
                    .iter()
                    .map(|p| p.name())
                    .collect();
                err(format!(
                    "`{language}` is not a built-in language: this build carries {}",
                    known.join(", ")
                ))
            })?;
            let floor = default_language_floor(plugin.language_version());
            runtimes.push_str(&format!(
                "  {name}:\n    language: {{ name: {name}, constraint: \">={floor}\" }}\n    engine:   {{ name: permguard, constraint: \">=0.1.0 <0.2.0\" }}\n",
                name = plugin.name(),
            ));
            partitions.push_str(&format!(
                "  {name}: {{ runtime: {name}, schema: false }}\n",
                name = plugin.name()
            ));
            profile_partitions.push(plugin.name().to_owned());
            written.push(plugin.name().to_owned());
        }

        // The name as one quoted scalar: whatever it holds, a `:`, a `#`, a `[` or a newline, it
        // is the name and nothing else (BUG-0210). JSON's quoting is YAML's double-quoted form.
        let quoted = serde_json::to_string(name)
            .map_err(|error| err(format!("writing the name: {error}")))?;
        let manifest = format!(
            "metadata:\n  kind: policy\n  name: {quoted}\nruntimes:\n{runtimes}partitions:\n{partitions}profiles:\n  default: {{ type: permguard.api.pdp.native.v1, partitions: [{profiles}] }}\n",
            profiles = profile_partitions.join(", "),
        );
        // Read back as `validate` reads it, before anything is written: `init` never reports a
        // workspace its own `validate` refuses (BUG-0210, BUG-0234), and a refusal leaves the
        // directory as it was.
        let read = permguard_languages::manifest_file::from_yaml(manifest.as_bytes())
            .map_err(|error| err(format!("init cannot write a valid manifest: {error}")))?;
        permguard_objects::manifest::check_load_gate(
            &read,
            &permguard_languages::registry::provided_runtimes(),
        )
        .map_err(|error| err(format!("init cannot write a valid manifest: {error}")))?;
        if read.name != name {
            return Err(err(format!(
                "init cannot write the name `{name}` as it is: name the workspace without it"
            )));
        }
        for partition in &written {
            // The partition directory exists from birth — a `.gitkeep`, the
            // one convention every VCS understands for an empty directory.
            self.store
                .write(&format!("{partition}/.gitkeep"), b"")
                .map_err(err)?;
        }
        self.store
            .write(manifest_file::MANIFEST_YML, manifest.as_bytes())
            .map_err(err)?;
        if !self.store.exists(".permguardignore") {
            self.store
                .write(".permguardignore", DEFAULT_IGNORES.as_bytes())
                .map_err(err)?;
        }

        // The binding, when there is one, is kept: the shape is new, the ledger is not.
        if !bound {
            WorkspaceConfig::new().save(self.store).map_err(err)?;
            config::write_head(self.store, DEFAULT_REF).map_err(err)?;
        }
        Ok(())
    }

    /// The loaded configuration; an error when this is not a workspace.
    pub fn config(&self) -> Result<WorkspaceConfig> {
        WorkspaceConfig::load(self.store)
            .map_err(err)?
            .ok_or_else(|| err("not a workspace: run `permguard init` first"))
    }

    /// Saves the configuration.
    pub fn save_config(&self, config: &WorkspaceConfig) -> Result<()> {
        config.save(self.store).map_err(err)
    }

    /// The manifest, loaded and validated — including the load gate: this
    /// build's engines must satisfy every declared runtime.
    pub fn manifest(&self) -> Result<Manifest> {
        let manifest = manifest_file::load(self.store).map_err(err)?;
        permguard_objects::manifest::check_load_gate(
            &manifest,
            &permguard_languages::registry::provided_runtimes(),
        )
        .map_err(|error| err(error.to_string()))?;
        Ok(manifest)
    }

    /// Refresh: build the snapshot from the sources. Everything `validate`
    /// checks happens here — building *is* validating, one code path.
    pub fn refresh(&self) -> Result<Snapshot> {
        let manifest = self.manifest()?;
        build::build_snapshot(self.store, &manifest, self.one_policy_per_file)
    }

    /// The plan: refresh, then diff against the tracked remote head.
    pub fn plan(&self) -> Result<(Snapshot, Plan)> {
        let snapshot = self.refresh()?;
        let previous = sync::tracked_policies(self.store)?;
        let tracked = sync::tracked_shape(self.store)?;
        let tracked_others = sync::tracked_others(self.store)?;
        Ok((
            snapshot.clone(),
            diff(&previous, &snapshot, tracked.as_ref(), &tracked_others),
        ))
    }

    /// The workspace at a glance — everything `.permguard` knows, without
    /// opening it: what is tracked, where it stands, what would change.
    /// Entirely offline: the diff runs against the locally stored head.
    pub fn status(&self) -> Result<Status> {
        let config = self.config()?;
        let r#ref = config::read_head(self.store)
            .map_err(err)?
            .unwrap_or_else(|| DEFAULT_REF.to_owned());
        let checkpoint = config::read_checkpoint(self.store, &r#ref).map_err(err)?;

        let (manifest_name, languages) = match self.manifest() {
            Ok(manifest) => (
                manifest.name.clone(),
                manifest
                    .runtimes
                    .values()
                    .map(|runtime| runtime.language.name.clone())
                    .collect(),
            ),
            Err(_) => (String::new(), Vec::new()),
        };

        let plan = self.plan().ok().map(|(_, plan)| plan);

        Ok(Status {
            manifest_name,
            languages,
            ledger: config.ledger.clone(),
            origin: config
                .ledger
                .as_ref()
                .and_then(|ledger| config.remotes.get(&ledger.remote).cloned()),
            r#ref,
            checkpoint,
            plan,
        })
    }
}

/// What `status` answers: the tracked ledger, the checkpoint, the pending
/// changes — `.permguard`, read for you.
#[derive(Debug, Clone)]
pub struct Status {
    pub manifest_name: String,
    pub languages: Vec<String>,
    pub ledger: Option<crate::engine::workspace::config::LedgerConfig>,
    /// The tracked ledger's remote, as the workspace records it.
    pub origin: Option<crate::engine::workspace::config::RemoteConfig>,
    pub r#ref: String,
    pub checkpoint: Option<crate::engine::workspace::config::Checkpoint>,
    /// `None` when the sources do not even build — status still answers.
    pub plan: Option<Plan>,
}

/// The floor `init` writes for a language constraint: the current major,
/// from zero — wide enough to not fight the author, narrow enough to mean
/// something.
fn default_language_floor(version: &str) -> String {
    let major = version.split('.').next().unwrap_or("0");
    format!("{major}.0.0")
}

/// Diffs two policy sets by id.
/// Compares the working tree with the tracked head.
///
/// Policies are compared one by one, because each has an identity and a report
/// has to name it. Everything **else** a commit carries — the manifest, and a
/// partition's schema — is compared by digest: the root tree covers the lot, so
/// a change nobody has a name for is still a change, and `apply` still has
/// something to do.
fn diff(
    previous: &BTreeMap<String, PolicyRecord>,
    snapshot: &Snapshot,
    tracked: Option<&sync::TrackedShape>,
    tracked_others: &BTreeMap<String, permguard_objects::digest::Digest>,
) -> Plan {
    let mut actions = Vec::new();
    let mut unchanged = 0;
    for policy in &snapshot.policies {
        match previous.get(&policy.id) {
            None => actions.push(PlanAction::Create(policy.clone())),
            Some(old) if old.digest != policy.digest => {
                actions.push(PlanAction::Update(policy.clone()));
            }
            Some(_) => unchanged += 1,
        }
    }
    for (id, old) in previous {
        if !snapshot.policies.iter().any(|policy| policy.id == *id) {
            actions.push(PlanAction::Delete {
                partition: old.partition.clone(),
                name: old.name.clone(),
                id: id.clone(),
            });
        }
    }
    // What changed that no action above names: the manifest, and every schema or other artifact,
    // by its path. Base, local and incoming are compared for all of it alike (DEC-0003): with no
    // tracked head the base is empty, so the manifest and every artifact are pending, and a plan is
    // empty only when `apply` would publish nothing (BUG-0009). A folder that moved without any
    // file changing is no change at all, and never reported as a schema (BUG-0049).
    let manifest_changed = tracked.is_none_or(|tracked| tracked.manifest != snapshot.manifest);
    let local_others = sync::snapshot_others(snapshot);
    let mut other_changes: Vec<String> = local_others
        .iter()
        .filter(|(path, digest)| tracked_others.get(*path) != Some(*digest))
        .map(|(path, _)| path.clone())
        .chain(
            tracked_others
                .keys()
                .filter(|path| !local_others.contains_key(*path))
                .cloned(),
        )
        .collect();
    other_changes.sort();

    Plan {
        actions,
        unchanged,
        manifest_changed,
        other_changes,
    }
}
