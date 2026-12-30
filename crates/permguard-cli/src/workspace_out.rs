// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The workspace commands' answers — one [`Report`] per command, so every
//! one of them renders on the terminal, as JSON and as YAML from the same
//! data, and none can quietly support one format and not another.
//!
//! The terminal dialect is Permguard's own change language: `+`/`~`/`-` symbols,
//! identifiers in their own color, and a bold summary line that states the
//! outcome — output that says what happened, not that something happened.

use std::io::{self, Write};

use permguard_core::identifier::{HostId, LedgerId, ZoneId, host_id};
use serde::Serialize;

use permguard_client::catalog::ServedLedger;
use permguard_core::catalog::{Ledger, Zone};

use crate::check::CheckReport;

use crate::output::Report;
use crate::style;

/// One planned change, as every format carries it.
#[derive(Debug, Clone, Serialize)]
pub struct PlanLine {
    /// `create` | `update` | `delete`.
    pub op: &'static str,
    pub partition: String,
    pub name: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

fn render_plan_lines(lines: &[PlanLine], out: &mut dyn Write) -> io::Result<()> {
    for line in lines {
        let (symbol, painted) = match line.op {
            "create" => (
                style::create("+"),
                style::create(&format!("{}/{}", line.partition, line.name)),
            ),
            "update" => (
                style::modify("~"),
                style::modify(&format!("{}/{}", line.partition, line.name)),
            ),
            _ => (
                style::delete("-"),
                style::delete(&format!("{}/{}", line.partition, line.name)),
            ),
        };
        writeln!(out, "  {symbol} {painted}  {}", style::id(&line.id))?;
    }
    Ok(())
}

fn plan_summary(lines: &[PlanLine], unchanged: usize) -> String {
    let count = |op: &str| lines.iter().filter(|line| line.op == op).count();
    format!(
        "{} {} to create, {} to update, {} to delete {}",
        style::bold("Plan:"),
        style::create(&count("create").to_string()),
        style::modify(&count("update").to_string()),
        style::delete(&count("delete").to_string()),
        style::dim(&format!("({unchanged} unchanged).")),
    )
}

/// `plan`.
#[derive(Debug, Serialize)]
pub struct PlanReport {
    pub changes: Vec<PlanLine>,
    /// The tracked policies the plan leaves alone — context for the counts.
    pub unchanged: usize,
}

impl Report for PlanReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.changes.is_empty() {
            return writeln!(
                out,
                "{} The workspace matches the tracked head.",
                style::bold("No changes.")
            );
        }
        writeln!(out, "The following changes would be applied:\n")?;
        render_plan_lines(&self.changes, out)?;
        writeln!(out, "\n{}", plan_summary(&self.changes, self.unchanged))
    }
}

/// `apply`.
#[derive(Debug, Serialize)]
pub struct ApplyReport {
    pub changes: Vec<PlanLine>,
    pub r#ref: String,
    pub counter: u64,
    pub head: String,
    pub uploaded: usize,
}

impl Report for ApplyReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        // An apply with nothing to send advanced nothing, and must not say it did: "No changes"
        // followed by "advanced" is two sentences contradicting each other about one command.
        if self.changes.is_empty() && self.uploaded == 0 {
            writeln!(
                out,
                "{} The workspace matches the tracked head; ref `{}` stays at counter {}.",
                style::bold("No changes."),
                self.r#ref,
                self.counter
            )?;

            return writeln!(out, "  head {}", style::id(&self.head));
        }
        render_plan_lines(&self.changes, out)?;
        writeln!(out)?;
        writeln!(
            out,
            "{} Ref `{}` advanced to counter {} — {} objects uploaded.",
            style::ok(&style::bold("Apply complete.")),
            self.r#ref,
            self.counter,
            self.uploaded
        )?;
        writeln!(out, "  head {}", style::id(&self.head))
    }
}

/// `pull`, `checkout`, `clone` — the converging commands.
#[derive(Debug, Serialize)]
pub struct PullReport {
    /// What the command was: `pull` | `checkout` | `clone`.
    pub action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    pub counter: u64,
    pub head: String,
    pub fetched: usize,
    pub materialized: Vec<String>,
    /// Files advanced to the incoming head's content.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub updated: Vec<String>,
    /// Files the incoming head dropped.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    /// The counter held before the pull, when one was held. Not serialized: it
    /// is here to tell "nothing to do" from "the ref moved", and `counter`
    /// already carries where the workspace landed.
    #[serde(skip)]
    pub previous_counter: Option<u64>,
    /// The ref a checkout bound to that does not exist yet, on a ledger that has a history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_ref: Option<String>,
}

impl Report for PullReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if let Some(reference) = &self.reference {
            writeln!(out, "{} {}", style::dim("From"), reference)?;
        }
        if self.counter == 0
            && let Some(missing) = &self.missing_ref
        {
            return writeln!(
                out,
                "{} The ref `{missing}` does not exist on this ledger yet, and the ledger has a \
                 history on other refs: the first `apply` creates `{missing}` from this workspace.",
                style::bold("Bound.")
            );
        }
        if self.counter == 0 && self.head.is_empty() {
            return writeln!(
                out,
                "{} The ledger is empty: the workspace holds the manifest `init` writes, and the \
                 first `apply` will create its history.",
                style::bold("Bound.")
            );
        }
        if self.counter == 0 {
            // A re-homed ledger before its first push (BUG-0185).
            writeln!(
                out,
                "{} The ledger holds the history a re-home imported, at {}: the first `apply` \
                 continues it and the ledger serves from then on.",
                style::bold("Bound."),
                self.head
            )?;
        }
        for path in &self.materialized {
            writeln!(out, "  {} {}", style::create("+"), style::create(path))?;
        }
        for path in &self.updated {
            writeln!(out, "  {} {}", style::modify("~"), style::modify(path))?;
        }
        for path in &self.removed {
            writeln!(out, "  {} {}", style::delete("-"), style::delete(path))?;
        }
        // "Already up to date" has to mean the pull found nothing to do, not
        // that it fetched nothing: a refused pull leaves its objects in the
        // store, so `pull --resolved` fetches none and still moves the ref.
        let moved = self.fetched > 0
            || !self.materialized.is_empty()
            || !self.updated.is_empty()
            || !self.removed.is_empty()
            || self
                .previous_counter
                .is_some_and(|held| held != self.counter);
        let outcome = match self.action {
            "clone" => "Clone complete.",
            "checkout" => "Checkout complete.",
            _ if moved => "Pull complete.",
            _ => "Already up to date.",
        };
        write!(out, "{} ", style::ok(&style::bold(outcome)))?;
        if let Some(directory) = &self.directory {
            write!(out, "Into `{directory}` — ")?;
        }
        // Written, advanced and removed are counted apart: "files written"
        // alone read like a no-op success on the pull that advanced content.
        writeln!(
            out,
            "counter {}, {} objects fetched, {} files written, {} advanced, {} removed (signed \
             head verified).",
            self.counter,
            self.fetched,
            self.materialized.len(),
            self.updated.len(),
            self.removed.len()
        )?;
        writeln!(out, "  head {}", style::id(&self.head))
    }
}

/// `refresh` / `validate`.
#[derive(Debug, Serialize)]
pub struct ValidateReport {
    pub policies: usize,
    pub objects: usize,
    pub root: String,
    /// Configurations that are legal and fail open, said out loud. Present either way: `[]` when
    /// there is nothing to say.
    pub warnings: Vec<String>,
}

impl Report for ValidateReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{} {} policies across {} objects.",
            style::ok(&style::bold("Valid.")),
            self.policies,
            self.objects
        )?;
        writeln!(out, "  root {}", style::id(&self.root))?;
        for warning in &self.warnings {
            writeln!(out, "  {} {warning}", style::modify("!"))?;
        }

        Ok(())
    }
}

/// `init`.
#[derive(Debug, Serialize)]
pub struct InitReport {
    pub name: String,
    pub languages: Vec<String>,
    pub adopted_manifest: bool,
}

impl Report for InitReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{} `{}` ({}){}",
            style::ok(&style::bold("Initialized.")),
            self.name,
            self.languages.join(", "),
            if self.adopted_manifest {
                " — existing manifest adopted"
            } else {
                ""
            }
        )
    }
}

/// `remote list`.
#[derive(Debug, Serialize)]
pub struct RemoteListReport {
    pub remotes: Vec<RemoteLine>,
}

#[derive(Debug, Serialize)]
pub struct RemoteLine {
    pub name: String,
    /// The Control Plane's identifier.
    pub identifier: String,
    /// Its own address, `--url`, when one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The Host identity it is pinned to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

impl Report for RemoteListReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.remotes.is_empty() {
            return writeln!(
                out,
                "no remotes: add one with `permguard remote add <name> <identifier>`"
            );
        }
        let widest = self
            .remotes
            .iter()
            .map(|remote| remote.name.len())
            .max()
            .unwrap_or(0);
        for remote in &self.remotes {
            writeln!(
                out,
                "{:widest$}  {}  {}  {}",
                remote.name,
                style::id(&remote.identifier),
                remote.url.as_deref().unwrap_or("(resolved)"),
                style::id(remote.identity.as_deref().unwrap_or("(not pinned)"))
            )?;
        }
        Ok(())
    }
}

/// `remote add` / `remote trust` / `remote remove`.
#[derive(Debug, Serialize)]
pub struct RemoteChangedReport {
    pub action: &'static str,
    pub name: String,
    /// The Control Plane's identifier, for a remote added.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// Where it is reached, its own `--url` or the address its identifier resolved to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The Host identity the remote is pinned to, its first key's fingerprint (iteration 06, D8).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

impl Report for RemoteChangedReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        match (self.action, &self.url) {
            ("trusted", _) => writeln!(
                out,
                "{} `{}` -> {}",
                style::ok(&style::bold("Remote pinned.")),
                self.name,
                style::id(self.identity.as_deref().unwrap_or_default())
            ),
            (_, Some(url)) => {
                writeln!(
                    out,
                    "{} `{}` -> {} at {} (its proof verified)",
                    style::ok(&style::bold("Remote added.")),
                    self.name,
                    style::id(self.identifier.as_deref().unwrap_or_default()),
                    style::id(url)
                )?;
                match &self.identity {
                    Some(identity) => writeln!(out, "  pinned to {}", style::id(identity)),
                    None => writeln!(
                        out,
                        "  pinned to no Host identity yet: the first pull shows it and asks"
                    ),
                }
            }
            (_, None) => writeln!(out, "{} `{}`", style::bold("Remote removed."), self.name),
        }
    }
}

/// `history`.
#[derive(Debug, Serialize)]
pub struct HistoryReport {
    pub commits: Vec<HistoryLine>,
}

#[derive(Debug, Serialize)]
pub struct HistoryLine {
    pub commit: String,
    pub author: String,
    /// When it was authored, as RFC 3339 in UTC — the form every timestamp this CLI emits takes.
    pub author_at: String,
    pub message: String,
}

/// Text a commit's author wrote, made safe to print in a record: every control character, a line
/// break or a carriage return included, is shown escaped, so the text can never start a line of
/// its own (BUG-0014).
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                character.escape_default().to_string()
            } else {
                character.to_string()
            }
        })
        .collect()
}

/// A commit message as a record body: every line indented by four spaces, and its control
/// characters escaped, so no line of it reads as a record header (`commit …`, `Author:`, `Date:`).
pub(crate) fn message_body(message: &str) -> String {
    message
        .split('\n')
        .map(|line| format!("    {}", printable(line)))
        .collect::<Vec<_>>()
        .join("\n")
}

impl Report for HistoryReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.commits.is_empty() {
            return writeln!(out, "no history yet: nothing has been applied or pulled");
        }
        for (at, line) in self.commits.iter().enumerate() {
            if at > 0 {
                writeln!(out)?;
            }
            writeln!(out, "{}", style::modify(&format!("commit {}", line.commit)))?;
            writeln!(out, "{} {}", style::dim("Author:"), printable(&line.author))?;
            writeln!(out, "{} {}", style::dim("Date:  "), line.author_at)?;
            writeln!(out, "\n{}", message_body(&line.message))?;
        }
        Ok(())
    }
}

/// `objects list`.
#[derive(Debug, Serialize)]
pub struct ObjectsReport {
    pub objects: Vec<ObjectLine>,
}

/// One object of the local store: what it is, who reaches it, and what a
/// person calls it.
#[derive(Debug, Serialize)]
pub struct ObjectLine {
    pub digest: String,
    pub kind: &'static str,
    pub tracked: bool,
    pub staged: bool,
    /// The name the walk found — a blob's path (and alias), a tree's
    /// directory, a commit's subject. Absent for an orphan nothing names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Report for ObjectsReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        for line in &self.objects {
            let origin = match (line.tracked, line.staged) {
                (true, true) => "tracked+staged",
                (true, false) => "tracked",
                (false, true) => "staged",
                (false, false) => "orphan",
            };
            writeln!(
                out,
                "{} {:6} {:<14} {}",
                style::id(&line.digest),
                line.kind,
                style::dim(origin),
                line.label.as_deref().unwrap_or_default(),
            )?;
        }
        let count = |kind: &str| self.objects.iter().filter(|line| line.kind == kind).count();
        writeln!(
            out,
            "{}",
            style::bold(&format!(
                "{} objects — {} commit(s), {} tree(s), {} blob(s).",
                self.objects.len(),
                count("commit"),
                count("tree"),
                count("blob"),
            ))
        )
    }
}

/// `objects cat --inspect` — every field of one object, typed.
#[derive(Debug, Serialize)]
pub struct InspectObjectReport {
    pub digest: String,
    pub kind: &'static str,
    /// The stored (canonical CBOR) size in bytes.
    pub stored_size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_size: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub entries: Vec<InspectEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<InspectCommit>,
}

#[derive(Debug, Serialize)]
pub struct InspectEntry {
    pub name: String,
    pub kind: &'static str,
    pub digest: String,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub annotations: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct InspectCommit {
    pub tree: String,
    pub manifest: String,
    pub predecessors: Vec<String>,
    pub author: String,
    /// When it was authored, as RFC 3339 in UTC — the form every timestamp this CLI emits takes.
    pub author_at: String,
    pub message: String,
}

impl Report for InspectObjectReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{} {}",
            style::dim("digest:     "),
            style::id(&self.digest)
        )?;
        writeln!(out, "{} {}", style::dim("kind:       "), self.kind)?;
        writeln!(
            out,
            "{} {} bytes",
            style::dim("stored:     "),
            self.stored_size
        )?;
        if let Some(media_type) = &self.media_type {
            writeln!(out, "{} {media_type}", style::dim("media type: "))?;
        }
        if let Some(size) = self.content_size {
            writeln!(out, "{} {size} bytes", style::dim("content:    "))?;
        }
        if let Some(commit) = &self.commit {
            writeln!(
                out,
                "{} {}",
                style::dim("tree:       "),
                style::id(&commit.tree)
            )?;
            writeln!(
                out,
                "{} {}",
                style::dim("manifest:   "),
                style::id(&commit.manifest)
            )?;
            for predecessor in &commit.predecessors {
                writeln!(
                    out,
                    "{} {}",
                    style::dim("parent:     "),
                    style::id(predecessor)
                )?;
            }
            writeln!(
                out,
                "{} {}",
                style::dim("author:     "),
                printable(&commit.author)
            )?;
            writeln!(out, "{} {}", style::dim("authored at:"), commit.author_at)?;
            // Every line of the message stays inside its field, escaped as `history` shows it:
            // no line of it starts at column 0 and reads as a record (BUG-0014).
            let mut lines = commit.message.split('\n');
            writeln!(
                out,
                "{} {}",
                style::dim("message:    "),
                printable(lines.next().unwrap_or_default())
            )?;
            for line in lines {
                writeln!(out, "             {}", printable(line))?;
            }
        }
        for entry in &self.entries {
            writeln!(
                out,
                "  {:6} {} {}",
                entry.kind,
                style::id(&entry.digest),
                style::bold(&entry.name)
            )?;
            for (key, value) in &entry.annotations {
                writeln!(out, "         {} {key}={value}", style::dim("@"))?;
            }
        }
        Ok(())
    }
}

/// `verify`.
#[derive(Debug, Serialize)]
pub struct VerifyReport {
    pub r#ref: String,
    pub head: String,
    pub counter: u64,
    pub statement_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_closure_objects: Option<usize>,
    /// The head the local closure was walked from: the workspace's own, never the remote's it may
    /// not hold (BUG-0135).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_counter: Option<u64>,
    /// Whether the workspace is behind the verified remote head.
    pub behind: bool,
}

impl Report for VerifyReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{} signed head statement for `{}` checks out against the key ring",
            style::ok("✓"),
            self.r#ref
        )?;
        writeln!(
            out,
            "{} counter {} — no rollback, no equivocation",
            style::ok("✓"),
            self.counter
        )?;
        match (self.local_closure_objects, &self.local_head) {
            (Some(objects), Some(local_head)) => writeln!(
                out,
                "{} local closure whole: {} objects hash-verified from {}",
                style::ok("✓"),
                objects,
                style::id(local_head)
            )?,
            _ => writeln!(out, "{} no local checkpoint yet", style::dim("-"))?,
        }
        if self.behind {
            writeln!(
                out,
                "{} this workspace is behind: it holds counter {} ({}), the remote is at {} \
                 ({}) — `permguard pull` catches up",
                style::delete("!"),
                self.local_counter.unwrap_or_default(),
                style::id(self.local_head.as_deref().unwrap_or("none")),
                self.counter,
                style::id(&self.head)
            )?;
        }
        Ok(())
    }
}

/// `status` — the workspace at a glance, `.permguard` read for you.
#[derive(Debug, Serialize)]
pub struct StatusReport {
    pub workspace: String,
    pub languages: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    /// The tracked ledger's full reference, its tenant included, when its remote is recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Where the next `pull` or `apply` reaches the remote: its own `--url`, or the address its
    /// identifier resolves to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_url: Option<String>,
    /// Whether the tracked ledger's remote is recorded: without it the workspace names no Control
    /// Plane, and `pull` and `apply` are refused.
    pub remote_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ledger: Option<String>,
    pub r#ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    pub pending_create: usize,
    pub pending_update: usize,
    pub pending_delete: usize,
    pub sources_valid: bool,
}

impl Report for StatusReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{} {} ({})",
            style::dim("Workspace:"),
            style::bold(&self.workspace),
            self.languages.join(", ")
        )?;
        match (&self.remote, &self.tenant, &self.zone, &self.ledger) {
            (Some(remote), Some(tenant), Some(zone), Some(ledger)) => {
                // The path `apply` would take, said the way `apply` takes it.
                let where_to = match (self.remote_url.as_deref(), self.remote_configured) {
                    (Some(url), true) => format!("({url})"),
                    (_, false) => format!(
                        "(remote `{remote}` is not configured: add it with `permguard remote add`)"
                    ),
                    (None, true) => "(its address does not resolve)".to_owned(),
                };
                writeln!(
                    out,
                    "{} {remote}/tenants/{tenant}/profile/native/zones/{zone}/ledgers/{ledger} {}",
                    style::dim("Tracking: "),
                    style::dim(&where_to)
                )?;
                if let Some(reference) = &self.reference {
                    writeln!(out, "{} {}", style::dim("Reference:"), style::id(reference))?;
                }
            }
            _ => writeln!(
                out,
                "{} nothing — run `permguard checkout <remote>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>`",
                style::dim("Tracking: ")
            )?,
        }
        match (&self.counter, &self.head) {
            (Some(counter), Some(head)) => {
                writeln!(
                    out,
                    "{} `{}` at counter {counter}",
                    style::dim("Ref:      "),
                    self.r#ref
                )?;
                writeln!(out, "{} {}", style::dim("Head:     "), style::id(head))?;
            }
            _ => writeln!(
                out,
                "{} `{}` — no checkpoint yet (nothing pulled or applied)",
                style::dim("Ref:      "),
                self.r#ref
            )?,
        }
        writeln!(out)?;
        if !self.sources_valid {
            return writeln!(
                out,
                "{} the sources do not build — run `permguard validate` for the details",
                style::delete("✗")
            );
        }
        if self.pending_create + self.pending_update + self.pending_delete == 0 {
            writeln!(
                out,
                "{} Nothing to apply: the workspace matches the tracked head.",
                style::ok(&style::bold("Clean."))
            )
        } else {
            writeln!(
                out,
                "{} {} to create, {} to update, {} to delete — run `permguard plan` to see them.",
                style::bold("Pending:"),
                style::create(&self.pending_create.to_string()),
                style::modify(&self.pending_update.to_string()),
                style::delete(&self.pending_delete.to_string()),
            )
        }
    }
}

/// An epoch second, rendered as RFC 3339 in UTC — the one form every timestamp this CLI emits
/// takes, in every format.
///
/// The machine formats used to keep the raw epoch here while `inspect` and the decision log
/// carried RFC 3339, so a script reading two commands parsed two shapes, and `--since` could not
/// take back what `history` printed. One form, everywhere.
fn when(seconds: impl TryInto<i64>) -> String {
    permguard_core::time::to_rfc3339(seconds.try_into().unwrap_or_default())
}

// --- the catalog answers, as reports -----------------------------------------------------------
//
// The client crate answers with `Zone` and `Ledger`; how they read is this
// crate's business, like every other report.

/// One zone, as this CLI reports it: the server's answer, its timestamps in the form every report
/// uses.
#[derive(Debug, Clone, Serialize)]
pub struct ZoneView {
    pub id: String,
    pub name: String,
    /// The tenant the zone belongs to.
    pub tenant: String,
    pub created_at: String,
    pub updated_at: String,
    /// What a rename or a delete names as `--expected-revision` (WP-7.3a).
    pub revision: u64,
}

impl From<Zone> for ZoneView {
    fn from(zone: Zone) -> Self {
        Self {
            id: zone.id.to_string(),
            name: zone.name,
            tenant: zone.tenant.to_string(),
            created_at: when(zone.created_at),
            updated_at: when(zone.updated_at),
            revision: zone.revision,
        }
    }
}

/// One ledger, as this CLI reports it.
#[derive(Debug, Clone, Serialize)]
pub struct LedgerView {
    pub id: String,
    pub zone_id: ZoneId,
    pub name: String,
    /// The ledger's default ref.
    pub default_ref: String,
    pub created_at: String,
    pub updated_at: String,
    /// What a rename or a delete names as `--expected-revision` (WP-7.3a).
    pub revision: u64,
    /// `active` or `archived` (WP-7.3b).
    pub state: String,
    /// A re-homed ledger's source and the heads it continues (WP-7.10, BUG-0185, BUG-0375).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<ProvenanceView>,
    /// A re-homed ledger its re-home has not filled: it serves no pull and takes no push until the
    /// same import run again fills it (BUG-0390). Said only when `true`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub import_incomplete: bool,
    /// On `ledgers get`: the members assigned to serve it, and what they reported (TC-5).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub serving_members: Vec<permguard_client::catalog::ServingMember>,
}

/// Where a re-homed ledger came from, as the server answers it, the export's time written as
/// every other time of a ledger is.
#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceView {
    pub manifest_digest: String,
    #[serde(with = "host_id::hex")]
    pub source_host_id: HostId,
    pub source_zone_id: ZoneId,
    pub source_ledger_id: LedgerId,
    pub exported_at: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub heads: Vec<permguard_core::ImportedHead>,
}

impl From<permguard_core::Provenance> for ProvenanceView {
    fn from(provenance: permguard_core::Provenance) -> Self {
        Self {
            manifest_digest: provenance.manifest_digest,
            source_host_id: provenance.source_host_id,
            source_zone_id: provenance.source_zone_id,
            source_ledger_id: provenance.source_ledger_id,
            exported_at: when(provenance.exported_at),
            heads: provenance.heads,
        }
    }
}

impl From<Ledger> for LedgerView {
    fn from(ledger: Ledger) -> Self {
        Self {
            id: ledger.id.to_string(),
            zone_id: ledger.zone_id,
            name: ledger.name,
            default_ref: ledger.default_ref,
            created_at: when(ledger.created_at),
            updated_at: when(ledger.updated_at),
            revision: ledger.revision,
            state: ledger.state.as_str().to_owned(),
            provenance: ledger.provenance.map(ProvenanceView::from),
            import_incomplete: ledger.import_incomplete,
            serving_members: Vec::new(),
        }
    }
}

impl From<ServedLedger> for LedgerView {
    fn from(served: ServedLedger) -> Self {
        Self {
            serving_members: served.serving_members,
            ..served.ledger.into()
        }
    }
}

/// A verb done to one zone: created, renamed, deleted, or just looked at.
#[derive(Debug, Serialize)]
pub struct ZoneReport {
    pub action: &'static str,
    #[serde(flatten)]
    pub zone: ZoneView,
}

impl Report for ZoneReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        // The change dialect, exactly as `plan` speaks it: the verb decides
        // the sigil, the identifier gets its own colour, the chrome stays dim.
        writeln!(
            out,
            "{} {} {}",
            sigil(self.action),
            style::bold(&format!("zone {}", self.zone.name)),
            style::dim(self.action),
        )?;
        writeln!(
            out,
            "  {} {}",
            style::dim("id:     "),
            style::id(&self.zone.id)
        )?;
        writeln!(out, "  {} {}", style::dim("tenant: "), self.zone.tenant)?;
        writeln!(out, "  {} {}", style::dim("created:"), self.zone.created_at)?;
        writeln!(out, "  {} {}", style::dim("updated:"), self.zone.updated_at)?;
        writeln!(out, "  {} {}", style::dim("revision:"), self.zone.revision)
    }
}

/// The sigil of a catalog verb: what `plan` prints for the same kind of change.
fn sigil(action: &str) -> String {
    match action {
        "created" => style::create("+"),
        "updated" | "renamed" | "archived" | "restored" => style::modify("~"),
        "deleted" => style::delete("-"),
        _ => " ".to_owned(),
    }
}

#[derive(Debug, Serialize)]
pub struct ZoneListReport {
    pub zones: Vec<ZoneView>,
    /// The token of the page after this one, when the caller asked for a page — empty on the last,
    /// `null` for a whole listing, and present either way: a consumer reads one shape whether or
    /// not `--page-size` was given.
    pub next_page_token: Option<String>,
}

impl Report for ZoneListReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.zones.is_empty() {
            // An empty page says nothing of the catalog: only an unpaged listing may say it is
            // empty (BUG-0003).
            return match self.next_page_token {
                Some(_) => writeln!(out, "no zones on this page"),
                None => writeln!(
                    out,
                    "no zones yet: create one with `permguard zones create <name>`"
                ),
            };
        }

        writeln!(
            out,
            "{}",
            style::dim(&format!("{:<38} {:<38} name", "id", "tenant"))
        )?;
        for zone in &self.zones {
            writeln!(
                out,
                "{:<38} {:<38} {}",
                style::id(&zone.id),
                zone.tenant,
                zone.name
            )?;
        }
        writeln!(out)?;
        let summary = match self.next_page_token.as_deref() {
            Some("") => format!("{} zone(s) on the last page.", self.zones.len()),
            Some(next) => format!(
                "{} zone(s) on this page; the next: --page-token {next}",
                self.zones.len()
            ),
            None => format!("{} zone(s).", self.zones.len()),
        };
        writeln!(out, "{}", style::bold(&summary))
    }
}

/// A tenant's fence, and the change that left it when one did.
#[derive(Debug, Serialize)]
pub struct FenceReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<permguard_authority_contract::management::ManagementAnswer>,
    pub fence: permguard_client::catalog::Fence,
}

impl Report for FenceReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let fence = &self.fence;
        writeln!(
            out,
            "{} {}",
            style::bold(&format!("tenant {}", fence.tenant)),
            style::dim(&format!("fenced {}", fence.state)),
        )?;
        writeln!(out, "  {} {}", style::dim("generation:"), fence.generation)?;
        writeln!(
            out,
            "  {} {}",
            style::dim("in force:  "),
            if fence.in_force { "yes" } else { "no" }
        )?;
        if let Some(deletion) = &fence.deletion {
            writeln!(out, "  {} {deletion}", style::dim("deletion:  "))?;
        }
        if let Some(answer) = &self.answer {
            writeln!(
                out,
                "  {} {}",
                style::dim("propagation:"),
                answer.propagation
            )?;
        }
        if fence.participants.is_empty() {
            return writeln!(out, "no participant replica");
        }
        writeln!(
            out,
            "{}",
            style::dim(&format!(
                "{:<34} {:<38} {:>12}  {:<9} data plane",
                "host_id", "plane_id", "acknowledged", "cleanup"
            ))
        )?;
        for participant in &fence.participants {
            let plane_id = if participant.plane_id.is_empty() {
                "-"
            } else {
                participant.plane_id.as_str()
            };
            writeln!(
                out,
                "{:<34} {:<38} {:>12}  {:<9} {}",
                participant.host_id.hyphenated(),
                plane_id,
                participant.acknowledged_generation,
                participant.cleanup.as_deref().unwrap_or("-"),
                participant.data_plane,
            )?;
            if let Some(exclusion) = &participant.exclusion {
                writeln!(
                    out,
                    "  {} {} by {} at {}",
                    style::dim("excluded:"),
                    exclusion.barrier,
                    exclusion.stated_by,
                    exclusion.at
                )?;
                if let Some(approval) = &exclusion.approval {
                    writeln!(
                        out,
                        "  {} plan {} by {}, approved by {} at {}",
                        style::dim("under dual control:"),
                        approval.plan_id,
                        approval.planned_by,
                        approval.approved_by.join(", "),
                        approval.approved_at
                    )?;
                }
            }
        }
        for plan in &fence.plans {
            writeln!(
                out,
                "{} {} {} of {}{} by {}, until {}, approvals {}/{}",
                style::dim("plan"),
                plan.plan_id,
                plan.barrier,
                plan.data_plane,
                plan.host_id
                    .map(|host| format!(" on {}", host.hyphenated()))
                    .unwrap_or_default(),
                plan.planned_by,
                plan.expires,
                plan.approvals.len(),
                plan.approvals_required
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct LedgerReport {
    pub action: &'static str,
    #[serde(flatten)]
    pub ledger: LedgerView,
}

impl Report for LedgerReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "{} {} {}",
            sigil(self.action),
            style::bold(&format!("ledger {}", self.ledger.name)),
            style::dim(self.action),
        )?;
        writeln!(
            out,
            "  {} {}",
            style::dim("id:     "),
            style::id(&self.ledger.id)
        )?;
        writeln!(
            out,
            "  {} {}",
            style::dim("zone:   "),
            style::id(&self.ledger.zone_id.to_string())
        )?;
        writeln!(
            out,
            "  {} {}",
            style::dim("created:"),
            self.ledger.created_at
        )?;
        writeln!(
            out,
            "  {} {}",
            style::dim("updated:"),
            self.ledger.updated_at
        )?;
        writeln!(
            out,
            "  {} {}",
            style::dim("revision:"),
            self.ledger.revision
        )?;
        writeln!(out, "  {} {}", style::dim("state:  "), self.ledger.state)?;
        if self.ledger.import_incomplete {
            writeln!(
                out,
                "  {} {}",
                style::dim("import: "),
                style::delete(
                    "incomplete: the re-home that created this ledger has not filled it, and it \
                     serves no pull and takes no push until it is"
                )
            )?;
            writeln!(
                out,
                "    {}",
                style::dim(
                    "run the same `permguard ledgers import` again, the archive of the manifest \
                     below as this ledger, and it fills it"
                )
            )?;
        }
        if let Some(provenance) = &self.ledger.provenance {
            writeln!(
                out,
                "  {} ledger {} of zone {} on host {}, exported {}",
                style::dim("re-homed from:"),
                style::id(&provenance.source_ledger_id.to_string()),
                style::id(&provenance.source_zone_id.to_string()),
                style::id(&provenance.source_host_id.hex()),
                provenance.exported_at
            )?;
            writeln!(
                out,
                "    {} {}",
                style::dim("manifest:"),
                provenance.manifest_digest
            )?;
            for head in &provenance.heads {
                writeln!(
                    out,
                    "    {} {} {}",
                    style::dim("head:"),
                    head.r#ref,
                    head.head
                )?;
            }
        }
        if self.ledger.serving_members.is_empty() {
            return Ok(());
        }
        // Assignment and what each member reported: never a guarantee that it serves now.
        writeln!(
            out,
            "  {}",
            style::dim("served by (assigned; progress is member-reported):")
        )?;
        for member in &self.ledger.serving_members {
            writeln!(
                out,
                "    {} task {} lease {}{}",
                style::id(&member.host_id.hyphenated()),
                member.task_id,
                member.lease_state,
                member
                    .last_session_at
                    .as_deref()
                    .map(|at| format!(", last session {at}"))
                    .unwrap_or_default()
            )?;
            writeln!(
                out,
                "      declared assurance {} (declared, not verified){}",
                member.declared_assurance,
                member
                    .assurance
                    .as_ref()
                    .map(|binding| format!(
                        "; binding {}{} under policy {} until {}",
                        binding.verdict,
                        if binding.current { ", current" } else { "" },
                        binding.policy_revision,
                        binding.expires_at
                    ))
                    .unwrap_or_default()
            )?;
            match &member.progress {
                Some(progress) => writeln!(
                    out,
                    "      reported #{} at {}{}, received {}{}{}",
                    progress.report_seq,
                    progress.reported_at,
                    progress
                        .state
                        .as_deref()
                        .map(|state| format!(" ({state})"))
                        .unwrap_or_default(),
                    progress.received_at,
                    progress
                        .checkpoint_digest
                        .as_deref()
                        .map(|digest| format!(", checkpoint {digest}"))
                        .unwrap_or_default(),
                    if progress.stale { ", stale" } else { "" }
                )?,
                None => writeln!(out, "      no report yet")?,
            }
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct LedgerListReport {
    pub zone: String,
    pub ledgers: Vec<LedgerView>,
    /// The page this listing is, when the caller asked for one — `null` otherwise, and present
    /// either way.
    pub page: Option<u32>,
}

impl Report for LedgerListReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.ledgers.is_empty() {
            return match self.page {
                Some(page) => writeln!(out, "no ledgers of `{}` on page {page}", self.zone),
                None => writeln!(out, "the zone `{}` holds no ledgers yet", self.zone),
            };
        }

        writeln!(out, "{}", style::dim(&format!("{:<38} name", "id")))?;
        for ledger in &self.ledgers {
            // A ledger its re-home has not filled is never listed as an ordinary one (BUG-0390).
            let marked = if ledger.import_incomplete {
                format!(
                    "  {}",
                    style::delete("import incomplete: run the same import again")
                )
            } else {
                String::new()
            };
            writeln!(out, "{:<38} {}{marked}", style::id(&ledger.id), ledger.name)?;
        }
        writeln!(out)?;
        let summary = match self.page {
            Some(page) => format!(
                "{} ledger(s) in `{}` on page {page}.",
                self.ledgers.len(),
                self.zone
            ),
            None => format!("{} ledger(s) in `{}`.", self.ledgers.len(), self.zone),
        };
        writeln!(out, "{}", style::bold(&summary))
    }
}

/// A policy as a person reads it: the alias, with the identity it stands for beside it.
fn policy_named(name: &str, id: &str) -> String {
    if name == id {
        style::id(id)
    } else {
        format!("{} {}", style::bold(name), style::dim(id))
    }
}

impl Report for CheckReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let verdict = if self.decision {
            style::create("PERMIT")
        } else {
            style::delete("DENY")
        };
        writeln!(out)?;
        writeln!(out, "  {} {verdict}", style::dim("decision"))?;
        writeln!(
            out,
            "  {} {} {}",
            style::dim("ledger  "),
            style::id(&format!("{}/{}", self.zone, self.ledger)),
            style::dim(&format!("[{}]", self.store_from))
        )?;
        writeln!(
            out,
            "  {} {} {} {}",
            style::dim("request "),
            style::id(&self.subject),
            self.action,
            style::id(&self.resource)
        )?;
        match (&self.error, &self.reason) {
            // Not a deny the policies reached: said as what it is, on its own line.
            (Some(error), _) => writeln!(out, "  {} {error}", style::delete("!"))?,
            (None, Some(reason)) => {
                let symbol = if self.decision {
                    style::create("+")
                } else {
                    style::delete("-")
                };
                writeln!(out, "  {symbol} {reason}")?;
            }
            (None, None) => {}
        }
        for (policy, id) in self.policies.iter().zip(&self.policy_ids) {
            writeln!(
                out,
                "    {} {}",
                style::dim("policy"),
                policy_named(policy, id)
            )?;
        }
        if !self.absent_inputs.is_empty() {
            // Said beside the verdict, because it changes what the verdict means: a guardrail that
            // was given no list did not decline to object, it could not have.
            writeln!(
                out,
                "    {} {} {}",
                style::modify("!"),
                style::dim("decided without input:"),
                self.absent_inputs
                    .iter()
                    .map(|name| style::id(name))
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }
        for (index, line) in self.evaluations.iter().enumerate() {
            let named = line
                .request_id
                .clone()
                .unwrap_or_else(|| format!("#{index}"));
            match &line.error {
                Some(error) => {
                    writeln!(
                        out,
                        "  {} {} {error}",
                        style::delete("!"),
                        style::id(&named)
                    )?;
                }
                None => {
                    let symbol = if line.decision {
                        style::create("+")
                    } else {
                        style::delete("-")
                    };
                    writeln!(
                        out,
                        "  {symbol} {} {}",
                        style::id(&named),
                        line.reason.clone().unwrap_or_default()
                    )?;
                }
            }
            for (policy, id) in line.policies.iter().zip(&line.policy_ids) {
                writeln!(
                    out,
                    "      {} {}",
                    style::dim("policy"),
                    policy_named(policy, id)
                )?;
            }
        }
        if let Some(id) = &self.id {
            writeln!(out, "  {} {}", style::dim("decision id"), style::id(id))?;
        }
        writeln!(out)?;

        let summary = if self.evaluations.is_empty() {
            match (self.decision, self.evaluated) {
                (true, _) => "Permitted.".to_owned(),
                (false, true) => "Denied.".to_owned(),
                (false, false) => "Not evaluated — denied.".to_owned(),
            }
        } else {
            let permitted = self.evaluations.iter().filter(|line| line.decision).count();
            let unevaluated = self
                .evaluations
                .iter()
                .filter(|line| !line.evaluated)
                .count();
            let mut summary = format!(
                "{} of {} evaluations permitted.",
                permitted,
                self.evaluations.len()
            );
            if unevaluated > 0 {
                summary.push_str(&format!(" {unevaluated} not evaluated."));
            }
            summary
        };
        writeln!(out, "{}", style::bold(&summary))?;

        Ok(())
    }
}

/// One object a prune took, or would take.
#[derive(Debug, Clone, Serialize)]
pub struct PruneLine {
    pub digest: String,
    pub kind: &'static str,
    pub bytes: u64,
}

/// The answer to `permguard objects prune`, in every format.
///
/// The change dialect, in its subtractive form: a `-` per object, the bytes it
/// held, and a bold line stating what happened. A dry run says *would* and
/// means it — nothing on disk moved.
#[derive(Debug, Clone, Serialize)]
pub struct PruneReport {
    /// Whether anything was actually removed.
    pub applied: bool,
    /// What went, or would go.
    pub reclaimed: Vec<PruneLine>,
    /// Bytes freed, or that would be freed.
    pub bytes: u64,
    /// Objects kept because something reaches them.
    pub kept: usize,
    /// Objects damaged at rest, kept and never removed (BUG-0065).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub corrupt: Vec<String>,
}

impl Report for PruneReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out)?;
        for line in &self.reclaimed {
            writeln!(
                out,
                "  {} {} {}",
                style::delete("-"),
                style::id(&line.digest),
                style::dim(&format!("({}, {})", line.kind, bytes_of(line.bytes)))
            )?;
        }
        if !self.reclaimed.is_empty() {
            writeln!(out)?;
        }

        let summary = match (self.reclaimed.len(), self.applied) {
            (0, _) => "Nothing to prune. Every object is reached by the tracked head or the staged snapshot.".to_owned(),
            (count, true) => format!(
                "Pruned {count} object(s), {} reclaimed. {} kept.",
                bytes_of(self.bytes),
                self.kept
            ),
            (count, false) => format!(
                "Would prune {count} object(s), {} reclaimed. Nothing was removed — run without --dry-run.",
                bytes_of(self.bytes)
            ),
        };
        writeln!(out, "{}", style::bold(&summary))?;
        for digest in &self.corrupt {
            writeln!(
                out,
                "  {} {}",
                style::id(digest),
                style::dim("(corrupt: damaged at rest, kept)")
            )?;
        }

        Ok(())
    }
}

/// Bytes as a person reads them.
fn bytes_of(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "kB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A case file that did not read as cases, and why. Part of the run's answer, not a reason for
/// the run not to happen: one broken file used to switch off the whole suite.
#[derive(Debug, Clone, Serialize)]
pub struct UnreadableLine {
    pub source: String,
    pub problem: String,
}

/// `test --list`: the cases and what each one claims, decided against nothing.
#[derive(Debug, Serialize)]
pub struct TestListReport {
    pub cases: Vec<TestListLine>,
    /// The files that could not be read as cases. Empty when every file read.
    pub unreadable: Vec<UnreadableLine>,
}

#[derive(Debug, Serialize)]
pub struct TestListLine {
    pub name: String,
    pub source: String,
    pub request: String,
    pub expects: String,
}

impl Report for TestListReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        for case in &self.cases {
            writeln!(out, "  {}", case.name)?;
            writeln!(
                out,
                "    {} {}",
                style::dim("expects"),
                style::dim(&case.expects)
            )?;
            writeln!(
                out,
                "    {} {}",
                style::dim("request"),
                style::id(&case.request)
            )?;
        }
        for held in &self.unreadable {
            writeln!(out, "  {} {}", style::delete("!"), held.source)?;
            writeln!(out, "    {}", style::delete(&held.problem))?;
        }
        writeln!(out)?;
        writeln!(
            out,
            "{}",
            style::bold(&format!("{} case(s), decided none.", self.cases.len()))
        )
    }
}

/// `test`.
///
/// A case that failed says what it expected and what it got on its own lines, because
/// the two together are the whole message and a reader should not have to reconstruct
/// it from a diff.
#[derive(Debug, Serialize)]
pub struct TestReport {
    pub cases: Vec<TestCaseLine>,
    pub passed: usize,
    pub failed: usize,
    /// What was actually asked: these sources, or a named plane. A report that does not say
    /// cannot be read six months later, and `--remote` makes the two look alike.
    pub asked: String,
    /// The files that could not be read as cases. Not counted among `failed` — they are not cases
    /// — and the run is not green while one is present, whatever its cases decided.
    pub unreadable: Vec<UnreadableLine>,
}

/// One case's outcome. Every field is present in every line — `decision` is `null` when the
/// request was not evaluated, the lists are `[]` when empty — so a consumer reads one shape for
/// a permit, a deny, a refusal and a batch alike.
#[derive(Debug, Serialize)]
pub struct TestCaseLine {
    pub name: String,
    pub source: String,
    pub profile: String,
    pub passed: bool,
    /// The decision reached; `null` when the request could not be evaluated.
    pub decision: Option<bool>,
    /// The policies that decided, by alias where one is authored.
    pub policies: Vec<String>,
    /// One per boxcarred evaluation, as `id=permit`. Empty for a plain request.
    pub evaluations: Vec<String>,
    /// The refusal, when the request could not be evaluated.
    pub error: Option<String>,
    /// Why the case failed. Empty when it passed.
    pub problems: Vec<String>,
}

impl Report for TestReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        // Padded to the longest name so the outcomes line up: the column is what
        // makes a run of thirty cases scannable instead of readable.
        let width = self
            .cases
            .iter()
            .map(|case| case.name.chars().count())
            .max()
            .unwrap_or_default();

        for case in &self.cases {
            let mark = if case.passed {
                style::ok("ok  ")
            } else {
                style::delete("fail")
            };
            // A boxcarred request has no single policy to cite: what it decided is what
            // each of its evaluations decided, and the batch is their conjunction.
            let decided = if !case.evaluations.is_empty() {
                format!(
                    "{} — {}",
                    match case.decision {
                        Some(true) => "permit",
                        Some(false) => "deny",
                        None => "not evaluated",
                    },
                    case.evaluations.join(" ")
                )
            } else {
                match (case.decision, case.policies.as_slice()) {
                    (Some(true), []) => "permit".to_owned(),
                    (Some(true), cited) => format!("permit by {}", cited.join(", ")),
                    (Some(false), []) => "deny, nothing permitted it".to_owned(),
                    (Some(false), cited) => format!("deny by {}", cited.join(", ")),
                    (None, _) => "not evaluated".to_owned(),
                }
            };
            let padding = " ".repeat(width.saturating_sub(case.name.chars().count()));
            writeln!(
                out,
                "  {mark}  {}{padding}  {}",
                case.name,
                style::dim(&format!("[{}] {decided}", case.profile))
            )?;
            for problem in &case.problems {
                writeln!(out, "        {}", style::delete(problem))?;
            }
            if !case.passed {
                writeln!(out, "        {}", style::dim(&case.source))?;
            }
        }
        for held in &self.unreadable {
            writeln!(
                out,
                "  {}  {}  {}",
                style::delete("fail"),
                held.source,
                style::dim("[not a list of cases]")
            )?;
            writeln!(out, "        {}", style::delete(&held.problem))?;
        }
        writeln!(out)?;
        writeln!(out, "  {} {}", style::dim("asked"), style::dim(&self.asked))?;
        writeln!(out)?;

        let mut summary = format!(
            "{} case(s), {} passed, {} failed.",
            self.cases.len(),
            self.passed,
            self.failed
        );
        if !self.unreadable.is_empty() {
            summary.push_str(&format!(
                " {} file(s) could not be read as cases.",
                self.unreadable.len()
            ));
        }

        if self.failed == 0 && self.unreadable.is_empty() {
            writeln!(out, "{}", style::ok(&style::bold(&summary)))
        } else {
            writeln!(out, "{}", style::delete(&style::bold(&summary)))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// BUG-0003: an empty page says it is a page, never that the catalog or the zone is empty;
    /// an unpaged empty listing still says so.
    #[test]
    fn an_empty_page_is_not_an_empty_catalog() {
        fn said(report: &impl Report) -> String {
            let mut out = Vec::new();
            report.render_terminal(&mut out).expect("renders");
            String::from_utf8(out).expect("text")
        }
        let page = said(&ZoneListReport {
            zones: Vec::new(),
            next_page_token: Some(String::new()),
        });
        assert!(page.contains("no zones on this page"), "{page}");
        assert!(!page.contains("create one"), "{page}");
        assert!(
            said(&ZoneListReport {
                zones: Vec::new(),
                next_page_token: None
            })
            .contains("no zones yet")
        );
        let ledgers = said(&LedgerListReport {
            zone: "acme".to_owned(),
            ledgers: Vec::new(),
            page: Some(0),
        });
        assert!(
            ledgers.contains("no ledgers of `acme` on page 0"),
            "{ledgers}"
        );
        assert!(!ledgers.contains("holds no ledgers yet"), "{ledgers}");
    }

    /// Renders a report to text — colors off would need a TTY anyway, and
    /// these run piped, so the bytes are exactly what a script would see.
    /// Renders a report to plain text: ANSI sequences are stripped, so the
    /// assertions hold whether or not stdout is a terminal with colors on —
    /// what is asserted is the wording, never the paint.
    fn terminal<R: Report>(report: &R) -> String {
        let mut out = Vec::new();
        report
            .render_terminal(&mut out)
            .expect("the report renders");
        let rendered = String::from_utf8(out).expect("the rendering is UTF-8");

        let mut plain = String::with_capacity(rendered.len());
        let mut characters = rendered.chars();
        while let Some(character) = characters.next() {
            if character == '\u{1b}' {
                // Skip to the end of the escape sequence.
                for inner in characters.by_ref() {
                    if inner.is_ascii_alphabetic() {
                        break;
                    }
                }
            } else {
                plain.push(character);
            }
        }
        plain
    }

    /// BUG-0014: a commit message that spans lines, or carries text shaped like a record header
    /// or a carriage return, stays inside its record: one `commit` line per commit, every body
    /// line indented, and the author on one line.
    #[test]
    fn a_multi_line_message_cannot_forge_a_record() {
        let forged = "fix\ncommit sha256:0000\nAuthor: mallory\nDate:   2026-01-01\n\r    hidden";
        let report = HistoryReport {
            commits: vec![HistoryLine {
                commit: "sha256:1111".to_owned(),
                author: "alice\nAuthor: mallory".to_owned(),
                author_at: "2026-11-19T00:00:00Z".to_owned(),
                message: forged.to_owned(),
            }],
        };
        let text = terminal(&report);
        let headers = text
            .lines()
            .filter(|line| line.starts_with("commit ") || line.starts_with("Author:"))
            .count();
        assert_eq!(headers, 2, "one commit line and one author line: {text}");
        assert!(!text.contains('\r'), "{text}");
        let body: Vec<&str> = text.lines().skip(4).collect();
        assert!(
            body.iter().all(|line| line.starts_with("    ")),
            "every body line is indented: {body:?}"
        );
        assert_eq!(body.len(), 5, "{body:?}");
    }

    /// BUG-0014: `objects cat --inspect` keeps a multi-line message inside its field, escaped: no
    /// line of it starts at column 0, and no control character is printed raw.
    #[test]
    fn an_inspected_commit_keeps_its_message_inside_its_field() {
        let forged = "innocent looking change\ncommit sha256:0000\nAuthor: mallory\nDate:   now\n\x1b[2J\r    hidden";
        let report = InspectObjectReport {
            digest: "sha256:1111".to_owned(),
            kind: "commit",
            stored_size: 1,
            media_type: None,
            content_size: None,
            entries: Vec::new(),
            commit: Some(InspectCommit {
                tree: "sha256:2222".to_owned(),
                manifest: "sha256:3333".to_owned(),
                predecessors: Vec::new(),
                author: "alice\nAuthor: mallory".to_owned(),
                author_at: "2026-11-19T00:00:00Z".to_owned(),
                message: forged.to_owned(),
            }),
        };
        let text = terminal(&report);
        assert!(!text.contains('\r') && !text.contains('\x1b'), "{text:?}");
        let message_at = text
            .lines()
            .position(|line| line.starts_with("message:"))
            .expect("the message field");
        let after: Vec<&str> = text.lines().skip(message_at + 1).collect();
        assert_eq!(after.len(), 4, "{after:?}");
        assert!(
            after.iter().all(|line| line.starts_with("             ")),
            "every continuation line is inside the field: {after:?}"
        );
        assert!(
            !text
                .lines()
                .any(|line| line.starts_with("commit ") || line.starts_with("Author:")),
            "{text}"
        );
    }

    fn line(op: &'static str) -> PlanLine {
        PlanLine {
            op,
            partition: "app".into(),
            name: "rules.cedar".into(),
            id: "0193-id".into(),
            alias: Some("readers".into()),
        }
    }

    #[test]
    fn a_plan_marks_every_change_and_sums_them_up() {
        let text = terminal(&PlanReport {
            changes: vec![line("create"), line("update"), line("delete")],
            unchanged: 2,
        });

        assert!(text.contains("would be applied"), "{text}");
        assert!(
            text.contains("1 to create, 1 to update, 1 to delete"),
            "{text}"
        );

        let empty = terminal(&PlanReport {
            changes: vec![],
            unchanged: 0,
        });
        assert!(empty.contains("No changes."), "{empty}");
    }

    #[test]
    fn an_apply_states_the_outcome_and_the_head() {
        let text = terminal(&ApplyReport {
            changes: vec![line("create")],
            r#ref: "main".into(),
            counter: 7,
            head: "sha256:abcd".into(),
            uploaded: 4,
        });

        assert!(text.contains("Apply complete."), "{text}");
        assert!(text.contains("counter 7"), "{text}");
        assert!(text.contains("sha256:abcd"), "{text}");

        let noop = terminal(&ApplyReport {
            changes: vec![],
            r#ref: "main".into(),
            counter: 7,
            head: "sha256:abcd".into(),
            uploaded: 0,
        });
        assert!(noop.contains("No changes."), "{noop}");
        assert!(
            !noop.contains("advanced"),
            "an apply that sent nothing did not advance the ref: {noop}"
        );
        assert!(noop.contains("counter 7"), "{noop}");
    }

    #[test]
    fn the_converging_commands_name_their_own_outcome() {
        let base = PullReport {
            action: "pull",
            reference: Some("origin/acme/main".into()),
            directory: None,
            counter: 3,
            head: "sha256:ff".into(),
            fetched: 2,
            materialized: vec!["app/x.cedar".into()],
            updated: vec![],
            removed: vec![],
            previous_counter: Some(2),
            missing_ref: None,
        };
        assert!(terminal(&base).contains("Pull complete."));

        let clone = PullReport {
            action: "clone",
            directory: Some("lab".into()),
            ..base
        };
        let text = terminal(&clone);
        assert!(text.contains("Clone complete."), "{text}");
        assert!(text.contains("Into `lab`"), "{text}");

        let empty = PullReport {
            action: "checkout",
            reference: None,
            directory: None,
            counter: 0,
            head: String::new(),
            fetched: 0,
            materialized: vec![],
            updated: vec![],
            removed: vec![],
            previous_counter: None,
            missing_ref: None,
        };
        assert!(terminal(&empty).contains("Bound."), "an empty ledger binds");
        assert!(terminal(&empty).contains("The ledger is empty"));

        // BUG-0204: a ref that does not exist yet, on a ledger with a history, is not an empty
        // ledger.
        let new_ref = PullReport {
            missing_ref: Some("dev".to_owned()),
            ..empty
        };
        let text = terminal(&new_ref);
        assert!(text.contains("`dev` does not exist"), "{text}");
        assert!(!text.contains("The ledger is empty"), "{text}");
        // BUG-0185: a re-homed ledger checked out at its imported head says so, and lists what
        // it materialized.
        let imported = PullReport {
            head: format!("sha256:{}", "ab".repeat(32)),
            materialized: vec!["cedar/billing.cedar".to_owned()],
            missing_ref: None,
            ..new_ref
        };
        let text = terminal(&imported);
        assert!(text.contains("a re-home imported"), "{text}");
        assert!(text.contains("cedar/billing.cedar"), "{text}");
        assert!(!text.contains("The ledger is empty"), "{text}");
    }

    #[test]
    fn a_pull_that_only_moves_the_ref_still_says_it_pulled() {
        // What `pull --resolved` looks like after a refused pull: the objects
        // are already in the store, the tree was reconciled by hand, so
        // nothing is fetched and nothing is written — and the ref still moves.
        let resolved = PullReport {
            action: "pull",
            reference: None,
            directory: None,
            counter: 8,
            head: "sha256:ff".into(),
            fetched: 0,
            materialized: vec![],
            updated: vec![],
            removed: vec![],
            previous_counter: Some(7),
            missing_ref: None,
        };
        let text = terminal(&resolved);
        assert!(
            text.contains("Pull complete."),
            "a pull that advanced the ref cannot claim there was nothing to do: {text}"
        );

        let standing = PullReport {
            counter: 7,
            ..resolved
        };
        assert!(
            terminal(&standing).contains("Already up to date."),
            "a pull that changed nothing says so"
        );
    }

    #[test]
    fn validate_init_and_remotes_render() {
        let text = terminal(&ValidateReport {
            policies: 3,
            objects: 9,
            root: "sha256:aa".into(),
            warnings: vec!["partition `p`: its input is optional".into()],
        });
        assert!(text.contains("3"), "{text}");
        assert!(text.contains("its input is optional"), "{text}");

        let text = terminal(&InitReport {
            name: "lab".into(),
            languages: vec!["cedar".into(), "rego".into()],
            adopted_manifest: true,
        });
        assert!(text.contains("lab"), "{text}");

        let text = terminal(&RemoteListReport {
            remotes: vec![RemoteLine {
                name: "origin".into(),
                identifier: "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
                    .into(),
                url: Some("https://permguard.acme.com".into()),
                identity: None,
            }],
        });
        assert!(text.contains("origin"), "{text}");
        assert!(terminal(&RemoteListReport { remotes: vec![] }).contains("no remotes"));

        let added = terminal(&RemoteChangedReport {
            action: "added",
            name: "origin".into(),
            identifier: Some(
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing".into(),
            ),
            url: Some("https://x".into()),
            identity: Some("sha256:21fe".into()),
        });
        assert!(added.contains("proof verified"), "{added}");
        assert!(added.contains("pinned to sha256:21fe"), "{added}");
        let trusted = terminal(&RemoteChangedReport {
            action: "trusted",
            name: "origin".into(),
            identifier: None,
            url: None,
            identity: Some("sha256:21fe".into()),
        });
        assert!(trusted.contains("Remote pinned."), "{trusted}");
        let removed = terminal(&RemoteChangedReport {
            action: "removed",
            name: "origin".into(),
            identifier: None,
            url: None,
            identity: None,
        });
        assert!(removed.contains("Remote removed."), "{removed}");
    }

    #[test]
    fn history_reads_like_a_log() {
        let text = terminal(&HistoryReport {
            commits: vec![HistoryLine {
                commit: "sha256:aa".into(),
                author: "nicola".into(),
                author_at: "1970-01-01T00:00:01Z".into(),
                message: "first".into(),
            }],
        });
        assert!(text.contains("commit sha256:aa"), "{text}");
        assert!(text.contains("first"), "{text}");
        assert!(terminal(&HistoryReport { commits: vec![] }).contains("no history yet"));
    }

    #[test]
    fn objects_and_inspection_render_every_shape() {
        let text = terminal(&ObjectsReport {
            objects: vec![
                ObjectLine {
                    digest: "sha256:aa".into(),
                    kind: "blob",
                    tracked: true,
                    staged: true,
                    label: None,
                },
                ObjectLine {
                    digest: "sha256:bb".into(),
                    kind: "tree",
                    tracked: false,
                    staged: false,
                    label: None,
                },
            ],
        });
        assert!(text.contains("tracked+staged"), "{text}");
        assert!(text.contains("orphan"), "{text}");
        assert!(text.contains("2 objects"), "{text}");

        let blob = terminal(&InspectObjectReport {
            digest: "sha256:aa".into(),
            kind: "blob",
            stored_size: 10,
            media_type: Some("application/vnd.permguard.policy.cedar".into()),
            content_size: Some(42),
            entries: vec![],
            commit: None,
        });
        assert!(blob.contains("cedar"), "{blob}");

        let commit = terminal(&InspectObjectReport {
            digest: "sha256:cc".into(),
            kind: "commit",
            stored_size: 10,
            media_type: None,
            content_size: None,
            entries: vec![],
            commit: Some(InspectCommit {
                tree: "sha256:t".into(),
                manifest: "sha256:m".into(),
                predecessors: vec!["sha256:p".into()],
                author: "nicola".into(),
                author_at: "1970-01-01T00:00:05Z".into(),
                message: "msg".into(),
            }),
        });
        assert!(commit.contains("sha256:p"), "{commit}");

        let tree = terminal(&InspectObjectReport {
            digest: "sha256:dd".into(),
            kind: "tree",
            stored_size: 10,
            media_type: None,
            content_size: None,
            entries: vec![InspectEntry {
                name: "rules.cedar".into(),
                kind: "blob",
                digest: "sha256:aa".into(),
                annotations: [("permguard.policy.id".to_owned(), "0193".to_owned())]
                    .into_iter()
                    .collect(),
            }],
            commit: None,
        });
        assert!(tree.contains("rules.cedar"), "{tree}");
        assert!(tree.contains("permguard.policy.id"), "{tree}");
    }

    #[test]
    fn verify_and_status_state_their_conclusions() {
        let text = terminal(&VerifyReport {
            r#ref: "main".into(),
            head: "sha256:aa".into(),
            counter: 4,
            statement_verified: true,
            local_closure_objects: Some(13),
            local_head: Some("sha256:aa".into()),
            local_counter: Some(4),
            behind: false,
        });
        assert!(text.contains("no rollback"), "{text}");
        assert!(text.contains("13 objects"), "{text}");
        assert!(!text.contains("behind"), "{text}");

        // BUG-0135: one commit behind, the closure line names the head it walked, never the
        // remote's, and the report says the workspace is behind.
        let behind = terminal(&VerifyReport {
            r#ref: "main".into(),
            head: "sha256:bb".into(),
            counter: 5,
            statement_verified: true,
            local_closure_objects: Some(13),
            local_head: Some("sha256:aa".into()),
            local_counter: Some(4),
            behind: true,
        });
        let closure = behind
            .lines()
            .find(|line| line.contains("local closure"))
            .expect("the closure line");
        assert!(
            closure.contains("sha256:aa") && !closure.contains("sha256:bb"),
            "{behind}"
        );
        assert!(
            behind.contains("is behind") && behind.contains("counter 4"),
            "{behind}"
        );

        let fresh = terminal(&VerifyReport {
            r#ref: "main".into(),
            head: "sha256:aa".into(),
            counter: 4,
            statement_verified: true,
            local_closure_objects: None,
            local_head: None,
            local_counter: None,
            behind: true,
        });
        assert!(fresh.contains("no local checkpoint"), "{fresh}");

        let clean = terminal(&StatusReport {
            workspace: "lab".into(),
            languages: vec!["cedar".into()],
            remote: Some("origin".into()),
            reference: Some(
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/acme/ledgers/main-ledger@main"
                    .into(),
            ),
            remote_url: Some("https://x".into()),
            remote_configured: true,
            tenant: Some("platform".into()),
            zone: Some("acme".into()),
            ledger: Some("main-ledger".into()),
            r#ref: "main".into(),
            counter: Some(2),
            head: Some("sha256:aa".into()),
            pending_create: 0,
            pending_update: 0,
            pending_delete: 0,
            sources_valid: true,
        });
        assert!(clean.contains("Clean."), "{clean}");
        assert!(
            clean.contains("origin/tenants/platform/profile/native/zones/acme/ledgers/main-ledger"),
            "the tracked reference names its tenant: {clean}"
        );

        // The remote was removed: the workspace names no Control Plane, and says so.
        let removed = terminal(&StatusReport {
            workspace: "lab".into(),
            languages: vec!["cedar".into()],
            remote: Some("origin".into()),
            reference: None,
            remote_url: None,
            remote_configured: false,
            tenant: Some("platform".into()),
            zone: Some("acme".into()),
            ledger: Some("main-ledger".into()),
            r#ref: "main".into(),
            counter: Some(2),
            head: Some("sha256:aa".into()),
            pending_create: 0,
            pending_update: 0,
            pending_delete: 0,
            sources_valid: true,
        });
        assert!(removed.contains("is not configured"), "{removed}");

        let pending = terminal(&StatusReport {
            workspace: "lab".into(),
            languages: vec![],
            remote: None,
            reference: None,
            remote_url: None,
            remote_configured: false,
            tenant: None,
            zone: None,
            ledger: None,
            r#ref: "main".into(),
            counter: None,
            head: None,
            pending_create: 2,
            pending_update: 1,
            pending_delete: 0,
            sources_valid: true,
        });
        assert!(pending.contains("Tracking:  nothing"), "{pending}");
        assert!(pending.contains("2 to create"), "{pending}");

        let broken = terminal(&StatusReport {
            sources_valid: false,
            ..StatusReport {
                workspace: "lab".into(),
                languages: vec![],
                remote: None,
                reference: None,
                remote_url: None,
                remote_configured: false,
                tenant: None,
                zone: None,
                ledger: None,
                r#ref: "main".into(),
                counter: None,
                head: None,
                pending_create: 0,
                pending_update: 0,
                pending_delete: 0,
                sources_valid: false,
            }
        });
        assert!(broken.contains("do not build"), "{broken}");
    }
}
