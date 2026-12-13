// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The workspace commands: parse, call the engine module, report.
//!
//! The engine is `engine::workspace`; this file owns arguments, transport and
//! output — every answer is a [`crate::output::Report`], so terminal, JSON
//! and YAML all work for every command, from the same data.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{Globals, ObjectsAction, RemoteAction};
use crate::commands::objects::{inspect_report, write_human};
use crate::failure::{EXIT_NOT_READY, EXIT_READY, Failure};
use crate::narrator;
use crate::session::{open_store, render, resolve_endpoint};
use crate::trace::{self, Trace};
use permguard_client::AnyRemote;
use permguard_client::Remote as _;
use permguard_client::anchored::Anchored;
use permguard_client::verify::verify_anchor;

use crate::engine::workspace::cases;
use crate::reference;
use crate::workspace_out;

/// Where an answer comes from: these sources, or a plane serving the ledger they track.
enum Decider {
    Local(Box<cases::Compiled>),
    Remote(Plane),
}

/// A data plane, and what it took to name it.
struct Plane {
    client: Box<dyn permguard_client::pdp::Pdp>,
    endpoint: String,
    zone: String,
    ledger: String,
    origin: &'static str,
    aliases: std::collections::BTreeMap<String, String>,
    /// Why the plane did not answer, when it did not: the run stops on it, as `69`, rather than
    /// reporting every case as failed against a plane nobody reached (BUG-0231).
    unreachable: std::cell::RefCell<Option<String>>,
}

impl Decider {
    /// The line a report ends with, saying what was actually asked.
    fn describe(&self) -> String {
        match self {
            Decider::Local(_) => "these sources, compiled here".to_owned(),
            Decider::Remote(plane) => format!(
                "{} about {}/{} [{}]",
                plane.endpoint, plane.zone, plane.ledger, plane.origin
            ),
        }
    }

    fn decide(
        &self,
        store: &dyn permguard_client::Store,
        located: &cases::Located,
    ) -> Result<cases::Outcome, crate::engine::workspace::WorkspaceError> {
        match self {
            Decider::Local(compiled) => cases::run(compiled, store, located),
            Decider::Remote(plane) => plane.decide(store, located),
        }
    }
}

impl Plane {
    /// Asks the plane one case, and judges the answer the way the local run judges its own.
    fn decide(
        &self,
        store: &dyn permguard_client::Store,
        located: &cases::Located,
    ) -> Result<cases::Outcome, crate::engine::workspace::WorkspaceError> {
        let (mut payload, profile) = cases::request_of(store, located)?;

        // Validated before it is sent, with the same `CheckRequest` the plane deserializes: a
        // request this workspace would be refused for is refused here, and not by a round trip.
        // It is also how the answer's shape is known — which evaluations it must carry, in which
        // order, and how the batch resolves.
        let asked = match cases::asked(&payload) {
            Ok(asked) => asked,
            Err(refusal) => {
                return Ok(cases::judge(
                    located,
                    &profile,
                    cases::Answered {
                        permitted: false,
                        policies: Vec::new(),
                        error: Some(refusal),
                        evaluations: Vec::new(),
                    },
                    &self.aliases,
                ));
            }
        };
        if let Some(object) = payload.as_object_mut() {
            object.insert(
                "zone".to_owned(),
                serde_json::Value::String(self.zone.clone()),
            );
            object.insert(
                "ledger".to_owned(),
                serde_json::Value::String(self.ledger.clone()),
            );
            object.insert(
                "profile".to_owned(),
                serde_json::Value::String(profile.clone()),
            );
        }

        let answer = match self.client.evaluate(&payload) {
            Ok(answer) => answer,
            // A refusal of what was asked — `field_required`, an unknown profile — is the plane
            // saying the request could not be evaluated. That is an answer, and a case may expect
            // it, so it is judged rather than counted as the run falling over.
            Err(failure) if failure.usage => {
                return Ok(cases::judge(
                    located,
                    &profile,
                    cases::Answered {
                        permitted: false,
                        policies: Vec::new(),
                        error: Some(format!("{}: {}", failure.reason, failure.detail)),
                        evaluations: Vec::new(),
                    },
                    &self.aliases,
                ));
            }
            // An indeterminate result: the plane evaluated and a partition failed. That is the
            // error a case may expect — the same thing the local run calls one — and it is judged
            // rather than counted as the plane being down. (One an engine could not represent is
            // a `400`, judged above with the other usage refusals.)
            Err(failure)
                if failure.reason
                    == permguard_core::codes::pdp_native::EVALUATION_INDETERMINATE =>
            {
                return Ok(cases::judge(
                    located,
                    &profile,
                    cases::Answered {
                        permitted: false,
                        policies: Vec::new(),
                        error: Some(format!("{}: {}", failure.reason, failure.detail)),
                        evaluations: Vec::new(),
                    },
                    &self.aliases,
                ));
            }
            // A plane nobody reached: the run stops, saying so, and no case is reported as
            // decided by it (BUG-0231).
            Err(failure) if failure.class == "unavailable" => {
                *self.unreachable.borrow_mut() = Some(format!(
                    "the data plane at {} did not answer: {} ({})",
                    self.endpoint, failure.detail, failure.reason
                ));
                return Ok(cases::failed(
                    located,
                    &profile,
                    "the plane did not answer".to_owned(),
                ));
            }
            // A plane that answered and is broken is not an answer about the policies at all.
            Err(failure) => {
                return Ok(cases::failed(
                    located,
                    &profile,
                    format!(
                        "the plane did not answer: {} ({})",
                        failure.detail, failure.reason
                    ),
                ));
            }
        };

        let answered = match read_decision(&answer, &asked) {
            Ok(answered) => answered,
            // Not a decision. Letting a missing `decision` mean `false` would let `{}` satisfy a
            // case expecting a deny — a green run against a plane that answered nothing.
            Err(problem) => {
                return Ok(cases::failed(
                    located,
                    &profile,
                    format!("the plane's answer is not a decision: {problem}"),
                ));
            }
        };

        Ok(cases::judge(located, &profile, answered, &self.aliases))
    }
}

/// Reads a decision out of what a plane answered, refusing anything that is not one.
///
/// Deserialized into `permguard_languages::request::CheckResponse` — **the type the data plane
/// serializes** — rather than reached into field by field. Reaching in was tried twice and was
/// partial twice: it read a `context` of `"invalid"` as a deny with no policies, then a
/// `reason_admin` of `{"code":7,"message":[]}` as an ordinary one. A body the plane could not have
/// produced is a protocol problem, and the type is what says so.
fn read_decision(
    answer: &serde_json::Value,
    asked: &permguard_languages::Asked,
) -> Result<cases::Answered, String> {
    let answered: permguard_languages::CheckResponse =
        serde_json::from_value(answer.clone()).map_err(|error| error.to_string())?;

    // The types are not the whole contract. An answer has to be an answer *to this request*:
    // one decision per evaluation, in the order asked, under the names asked, and a verdict that
    // resolves by the operator its semantic names. A body like `{"decision":false,"evaluations":[]}` typechecks
    // and no plane can produce it — and it would have satisfied a case that only checks the deny.
    // The request's own name, back. A response carrying another request's id, or none where one
    // was given, is not an answer to this one — and the per-evaluation ids below say nothing about
    // the request as a whole.
    if answered.request_id != asked.request_id {
        return Err(format!(
            "the request was named `{}` and the answer names `{}`",
            asked.request_id.as_deref().unwrap_or("nothing"),
            answered.request_id.as_deref().unwrap_or("nothing")
        ));
    }

    match (&answered.evaluations, asked.boxcarred) {
        (Some(held), true) => {
            if held.is_empty() {
                return Err("a boxcarred request was answered with no evaluations".to_owned());
            }
            if held.len() > asked.queries.len() {
                return Err(format!(
                    "{} evaluations were asked and {} answered",
                    asked.queries.len(),
                    held.len()
                ));
            }
            // Fewer is legal only where the semantic stops the batch, and only *by* stopping.
            // Accepting any prefix was too lax: under `deny_on_first_deny`, a single `permit`
            // would have passed as a whole batch, and a batch that kept going after the deny
            // that should have ended it would have passed too. So the rule is exact — every
            // evaluation but the last must not have met the stop condition, and the last must
            // have met it unless there was simply nothing left to ask.
            for (index, evaluation) in held.iter().enumerate().take(held.len() - 1) {
                if asked.semantic.stops(evaluation.decision) {
                    return Err(format!(
                        "evaluation {index} answered {} and `{}` ends the batch there, yet {} more \
                         were answered",
                        if evaluation.decision {
                            "permit"
                        } else {
                            "deny"
                        },
                        semantic_named(asked.semantic),
                        held.len() - index - 1
                    ));
                }
            }
            let last = held.len() - 1;
            if held.len() < asked.queries.len() && !asked.semantic.stops(held[last].decision) {
                return Err(format!(
                    "{} of {} evaluations were answered, and nothing in them ends a `{}` batch",
                    held.len(),
                    asked.queries.len(),
                    semantic_named(asked.semantic)
                ));
            }
            for (index, evaluation) in held.iter().enumerate() {
                let (_, wanted) = &asked.queries[index];
                if &evaluation.request_id != wanted {
                    return Err(format!(
                        "evaluation {index} was asked as `{}` and answered as `{}`",
                        wanted.as_deref().unwrap_or("unnamed"),
                        evaluation.request_id.as_deref().unwrap_or("unnamed")
                    ));
                }
            }
            // The verdict its own evaluations imply, under the operator the caller asked for.
            let implied = asked
                .semantic
                .combine(held.iter().map(|evaluation| evaluation.decision));
            if answered.decision != implied {
                return Err(format!(
                    "the batch answered {} and `{}` of its evaluations is {}",
                    if answered.decision { "permit" } else { "deny" },
                    semantic_named(asked.semantic),
                    if implied { "permit" } else { "deny" }
                ));
            }
        }
        (Some(_), false) => {
            return Err("a request that carried no evaluations was answered with some".to_owned());
        }
        (None, true) => {
            return Err("a boxcarred request was answered without its evaluations".to_owned());
        }
        (None, false) => {}
    }

    let decided = |decision: bool,
                   context: Option<&permguard_languages::request::DecisionContext>,
                   request_id: Option<String>| {
        let reason = context.and_then(|context| context.reason_admin.as_ref());

        cases::Decided {
            request_id,
            permitted: decision,
            policies: context
                .map(|context| context.policies.clone())
                .unwrap_or_default(),
            // A plane of this release refuses an indeterminate evaluation before it is a
            // decision (above); a plane of an earlier one reported it as a `500` reason inside a
            // deny. Both are what the local run calls a refusal, carried across so that
            // `expect: { error: … }` means one thing in both modes.
            error: reason
                .filter(|reason| reason.code == "500")
                .map(|reason| reason.message.clone()),
        }
    };

    // A boxcarred request is answered with one decision per evaluation, and the overall verdict
    // beside them. A plain one is answered with the decision alone.
    let evaluations = match answered.evaluations {
        Some(held) => held
            .into_iter()
            .map(|evaluation| {
                decided(
                    evaluation.decision,
                    evaluation.context.as_ref(),
                    evaluation.request_id,
                )
            })
            .collect(),
        None => vec![decided(answered.decision, answered.context.as_ref(), None)],
    };

    let mut carried = cases::Answered::of(asked.semantic, evaluations);
    // The plane has already resolved the batch; its word on the whole request stands.
    carried.permitted = answered.decision;

    Ok(carried)
}

/// A semantic in the words the wire uses for it, for a message that has to name one.
fn semantic_named(semantic: permguard_languages::Semantic) -> &'static str {
    match semantic {
        permguard_languages::Semantic::ExecuteAll => "execute_all",
        permguard_languages::Semantic::DenyOnFirstDeny => "deny_on_first_deny",
        permguard_languages::Semantic::PermitOnFirstPermit => "permit_on_first_permit",
    }
}

/// Resolves the plane to ask, the way `check` resolves it: the checkout, unless told otherwise.
fn remote_plane(
    globals: &Globals,
    trace: &Trace,
    zone: Option<String>,
    ledger: Option<String>,
    snapshot: &crate::engine::workspace::Snapshot,
) -> Result<Plane, Failure> {
    let settings = crate::session::open_store(globals, trace)?;
    let target = crate::target::resolve(
        "data-plane.endpoint",
        globals.data_endpoint.as_deref(),
        &crate::target::Asked {
            zone,
            ledger,
            ignore_workspace: false,
        },
        globals,
        &settings,
        trace,
    )?;
    let (Some(zone), Some(ledger)) = (target.zone.clone(), target.ledger.clone()) else {
        return Err(Failure::usage(
            "no zone and ledger: check this workspace out, or name them with --zone and --ledger",
        ));
    };

    trace.say(format!("asking {} about {zone}/{ledger}", target.endpoint));

    let client = permguard_client::pdp::client(
        &target.endpoint,
        &crate::target::tls(globals, &settings, trace)?,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)?;

    Ok(Plane {
        client,
        endpoint: target.endpoint.to_string(),
        zone,
        ledger,
        origin: target.origin,
        aliases: cases::aliases(snapshot),
        unreachable: std::cell::RefCell::new(None),
    })
}

/// What a case claims, in one line, for `--list`.
fn expectation_line(expect: &cases::Expectation) -> String {
    let mut said = Vec::new();
    if let Some(decision) = &expect.decision {
        said.push(decision.clone());
    }
    if let Some(policies) = &expect.policies {
        said.push(if policies.is_empty() {
            "decided by nothing".to_owned()
        } else {
            format!("by {}", policies.join(", "))
        });
    }
    if let Some(error) = &expect.error {
        said.push(format!("refused with `{error}`"));
    }
    if said.is_empty() {
        return "nothing — the case asserts no outcome".to_owned();
    }

    said.join(", ")
}

/// One workspace operation, dispatched below.
pub enum WorkspaceOp {
    Init {
        /// The name asked for, when one was.
        name: Option<String>,
        /// The languages asked for, when any were.
        languages: Option<Vec<String>>,
    },
    Remote(RemoteAction),
    Clone {
        url: String,
        directory: Option<PathBuf>,
    },
    Checkout {
        reference: String,
    },
    Pull {
        /// The working tree is reconciled: land and advance, do not refuse.
        resolved: bool,
    },
    Refresh,
    Validate,
    Test {
        paths: Vec<String>,
        name: Option<String>,
        profile: Option<String>,
        list: bool,
        remote: bool,
        zone: Option<String>,
        ledger: Option<String>,
    },
    Plan,
    Apply {
        message: String,
    },
    History {
        /// At most this many commits, newest first.
        limit: Option<usize>,
    },
    Status,
    Objects(ObjectsAction),
    Verify,
}

/// Whether `name` can name a remote: one a reference `<remote>/<zone>/<ledger>` can carry, and a
/// configuration file and a terminal show as written (BUG-0214). ASCII letters, digits, `.`, `_`
/// and `-`, beginning with a letter or a digit, at most 63 characters.
fn remote_name_valid(name: &str) -> Result<(), Failure> {
    let valid = (1..=63).contains(&name.len())
        && name
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || ".-_".contains(character));
    if valid {
        Ok(())
    } else {
        Err(Failure::usage(format!(
            "`{}` is not a remote name: ASCII letters, digits, `.`, `_` and `-`, beginning with a \
             letter or a digit, at most 63 characters",
            name.escape_debug()
        )))
    }
}

/// What a command that talked to `remote` failed with: when the remote met a failure, its class,
/// its code and its exit, the engine's sentence kept, as every other command reports a plane's
/// answer (`Failure::from_client`); otherwise the engine's own refusal, the caller's to fix
/// (BUG-0002, BUG-0087).
fn remote_failed(remote: &AnyRemote, error: impl std::fmt::Display) -> Failure {
    match remote.take_failure() {
        Some(failure) => Failure {
            message: error.to_string(),
            ..Failure::from_client(&failure)
        },
        None => Failure::usage(error),
    }
}

/// What a clone, a checkout or a pull that talked to `remote` and wrote the workspace failed
/// with: a file of the ledger this platform cannot hold is the ledger's, exit 65 (BUG-0427);
/// anything else as [`remote_failed`].
fn pull_failed(remote: &AnyRemote, error: crate::engine::workspace::WorkspaceError) -> Failure {
    unportable_failure(&error).unwrap_or_else(|| remote_failed(remote, error))
}

/// The failure a workspace refusal of a file this platform cannot hold is, and nothing for any
/// other refusal (BUG-0427).
fn unportable_failure(error: &crate::engine::workspace::WorkspaceError) -> Option<Failure> {
    error.unportable.then(|| Failure::unportable(error))
}

/// `remote`, its key ring verified under the Host identity `name` is pinned to (iteration 06, D8
/// to D10), and the fingerprint to pin when it was pinned to none and this run pinned it.
///
/// A pinned remote verifies from its pin, an identity rotation followed through the chain and a
/// ring rotation through its binding, with no question; an identity reset fails until `remote
/// trust` names the new fingerprint. An unpinned one verifies its chain, then is pinned when
/// `--accept-identity` names its fingerprint or the person at the terminal confirms it; a run
/// without a terminal and without the flag is refused.
fn anchored(
    remote: AnyRemote,
    name: &str,
    pinned: Option<&str>,
    accept: Option<&str>,
) -> Result<(Anchored<AnyRemote>, Option<String>), Failure> {
    let (presentation, statement) = remote.ring_statement().map_err(|error| {
        remote_failed(
            &remote,
            format!("the remote `{name}` does not present its Host identity: {error}"),
        )
    })?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let (anchor, newly) = pin(
        &presentation,
        &statement,
        &Pin {
            name,
            pinned,
            accept,
        },
        now,
        confirmed,
    )?;
    Ok((Anchored::new(remote, anchor), newly))
}

/// The remote a run anchors, the fingerprint it is pinned to, and the one `--accept-identity`
/// names.
struct Pin<'a> {
    name: &'a str,
    pinned: Option<&'a str>,
    accept: Option<&'a str>,
}

/// What [`anchored`] decides for a presentation and a ring statement at `now`, `confirm` asked
/// only for an unpinned remote that `--accept-identity` does not name.
fn pin(
    presentation: &[u8],
    statement: &[u8],
    run: &Pin<'_>,
    now: u64,
    confirm: impl FnOnce(&str, &str) -> Result<bool, Failure>,
) -> Result<(permguard_client::verify::Anchor, Option<String>), Failure> {
    let Pin {
        name,
        pinned,
        accept,
    } = *run;
    let mismatch = |message: String| {
        Failure::usage(message).named("conflict", permguard_core::codes::client::IDENTITY_MISMATCH)
    };
    if let Some(pinned) = pinned {
        if let Some(accept) = accept
            && accept != pinned
        {
            return Err(Failure::usage(format!(
                "the remote `{name}` is pinned to {pinned}, and --accept-identity names {accept}: \
                 to pin it again after its Host identity was reset, run `permguard remote trust \
                 {name} --identity <fingerprint>`"
            )));
        }
        let anchor =
            verify_anchor(presentation, statement, Some(pinned), now).map_err(|error| {
                mismatch(format!(
                    "the remote `{name}` is refused: {error}. If its Host identity was reset, \
                     check the new fingerprint with its operator and run `permguard remote trust \
                     {name} --identity <fingerprint>`"
                ))
            })?;
        return Ok((anchor, None));
    }
    let anchor = verify_anchor(presentation, statement, None, now)
        .map_err(|error| mismatch(format!("the remote `{name}` is refused: {error}")))?;
    let presented = anchor.first_fingerprint.clone();
    let pinned = match accept {
        Some(accept) if accept == presented => true,
        Some(accept) => {
            return Err(mismatch(format!(
                "the remote `{name}` presents the Host identity {presented}, not the {accept} \
                 --accept-identity names"
            )));
        }
        None => confirm(name, &presented)?,
    };
    if !pinned {
        return Err(Failure::usage(format!(
            "the remote `{name}` is pinned to no Host identity, and presents {presented}: check \
             it with the Host's operator (`permguard host identity show` on the Host), then name it \
             with --accept-identity {presented}, or with `permguard remote trust {name} \
             --identity {presented}`"
        ))
        .named(
            "validation",
            permguard_core::codes::client::IDENTITY_UNPINNED,
        ));
    }
    Ok((anchor, Some(presented)))
}

/// Whether the person at the terminal pins `presented` for `name`: never asked without one.
fn confirmed(name: &str, presented: &str) -> Result<bool, Failure> {
    use std::io::{BufRead as _, IsTerminal as _, Write as _};
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(false);
    }
    let mut asked = std::io::stderr();
    let _ = write!(
        asked,
        "The remote `{name}` presents the Host identity\n  {presented}\nCheck it with the Host's \
         operator (`permguard host identity show` on the Host). Pin it? [y/N] "
    );
    let _ = asked.flush();
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|error| Failure::usage(format!("reading the answer: {error}")))?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes"))
}

fn lock_holder() -> String {
    format!(
        "pid {} since {}",
        std::process::id(),
        httpdate_now().unwrap_or_else(|| "now".to_owned())
    )
}

/// A human-readable UTC timestamp without a clock dependency beyond std.
fn httpdate_now() -> Option<String> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    Some(format!("unix:{seconds}"))
}

/// The workspace commands: parse, call the engine module, report. The engine
/// is `engine::workspace`; the CLI owns arguments, transport and output —
/// every answer is a [`crate::output::Report`], so terminal, JSON and YAML all work
/// for every command.
pub fn workspace_command(
    globals: &Globals,
    op: WorkspaceOp,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use crate::engine::workspace::PlanAction;
    use crate::engine::{FsStore, Store as _, Workspace};
    use workspace_out::*;

    let store = FsStore::new(&globals.workdir);
    // A team's own rule over the format: one policy per file, when its configuration asks for it.
    // Read by the commands that build the sources for the author; the others never read the file.
    let builds = matches!(
        op,
        WorkspaceOp::Refresh
            | WorkspaceOp::Validate
            | WorkspaceOp::Test { .. }
            | WorkspaceOp::Plan
            | WorkspaceOp::Apply { .. }
            | WorkspaceOp::Status
    );
    let one_policy_per_file = builds && {
        let setting = crate::settings::setting("workspace.one_policy_per_file")
            .ok_or_else(|| Failure::internal("`workspace.one_policy_per_file` is not a setting"))?;
        // An offline command needs no configuration file (BUG-0244): the variable, when set, is
        // the answer and the file is not read; with no home and no --config there is no file, and
        // the default stands. A file that is there and does not read is still refused: its other
        // settings would be ignored in silence (BUG-0235).
        let from_environment =
            crate::settings::environment(setting.env).filter(|value| !value.is_empty());
        let no_file = from_environment.is_none()
            && globals.config.is_none()
            && crate::settings::config_path(None).is_err();
        let file = if from_environment.is_some() || no_file {
            crate::settings::ConfigFile::default()
        } else {
            crate::session::open_store(globals, trace)?.file().clone()
        };
        let resolved =
            crate::settings::resolve(setting, &file, None, &crate::settings::environment);
        trace.say(format!(
            "workspace.one_policy_per_file = {} [{}]",
            resolved.value, resolved.origin
        ));
        match resolved.value.as_str() {
            "true" => true,
            "false" => false,
            other => {
                return Err(Failure::usage(format!(
                    "workspace.one_policy_per_file is true or false, not `{other}` (from the {})",
                    resolved.origin
                )));
            }
        }
    };
    let ws = Workspace::open(&store).with_one_policy_per_file(one_policy_per_file);
    let format = globals.output;

    // One mutating command at a time per workspace — the git `index.lock`
    // discipline. Read-only commands never take it; `clone` locks the
    // directory it creates, not this one.
    // Reading never takes the lock; `objects prune` removes files, so it does —
    // which is also what makes a grace period unnecessary here: a fetch in
    // flight holds this same lock.
    let mutating = !matches!(
        op,
        WorkspaceOp::History { .. }
            | WorkspaceOp::Objects(ObjectsAction::List { .. } | ObjectsAction::Cat { .. })
            | WorkspaceOp::Verify
            | WorkspaceOp::Clone { .. }
    );
    let _workspace_lock = if mutating && store.exists(".permguard") {
        use crate::engine::lock::{LockGuard, Refused};
        Some(
            LockGuard::acquire(&globals.workdir, &lock_holder()).map_err(|refused| {
                // A busy workspace is no mistake of the caller's (BUG-0212): it is unavailable
                // until the other command finishes.
                let code = match refused {
                    Refused::Held(_) => permguard_core::codes::client::WORKSPACE_LOCKED,
                    Refused::Unusable(_) => permguard_core::codes::common::UNAVAILABLE,
                };
                Failure::unavailable(refused).named("unavailable", code)
            })?,
        )
    } else {
        None
    };

    fn usage<E: std::fmt::Display>(error: E) -> Failure {
        Failure::usage(error)
    }

    // The fallback chain of the documentation: the tracked ledger's remote
    // wins; a remote the workspace does not know falls back to the CLI's own
    // configuration; and that falls back to the localhost default.
    let fallback_url = |trace: &Trace| -> Result<String, Failure> {
        let store = open_store(globals, trace)?;
        let endpoint = resolve_endpoint(
            "control-plane.endpoint",
            globals.control_endpoint.as_deref(),
            &store,
            trace,
        )?;
        Ok(endpoint.to_string())
    };
    // A control-plane endpoint named for this run — `--control-endpoint`, or
    // `PERMGUARD_CONTROL_PLANE_ENDPOINT` — is refused by a command that talks to an endpoint named
    // elsewhere (the workspace's remote, or a URL argument): accepted and not applied, it would
    // let `apply` publish to a server the operator did not name (BUG-0080, DEC-0006). The
    // configured default (`control-plane.endpoint`) stays the catalog commands', and the fallback
    // of a workspace whose remote names no URL.
    let refuse_named_control_endpoint = |used: &str, by: &str| -> Result<(), Failure> {
        let named = globals
            .control_endpoint
            .clone()
            .map(|value| ("--control-endpoint", value))
            .or_else(|| {
                std::env::var("PERMGUARD_CONTROL_PLANE_ENDPOINT")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .map(|value| ("PERMGUARD_CONTROL_PLANE_ENDPOINT", value))
            });
        match named {
            Some((setting, value)) => Err(Failure::usage(format!(
                "{setting} names `{value}`, and this command talks to {by} (`{used}`): leave \
                 {setting} out for it, or change the remote with `permguard remote`"
            ))),
            None => Ok(()),
        }
    };
    // The operator's material is resolved only by a command that connects (TC-1): a local one
    // never reads a token file or a key reference.
    let connect = |url: &str| -> Result<AnyRemote, Failure> {
        trace.say(format!("remote: {url}"));
        let tls = crate::target::tls(globals, &open_store(globals, trace)?, trace)?;
        AnyRemote::connect(url, &tls, narrator::for_run(globals.verbose)).map_err(usage)
    };

    // Connects to the remote the workspace tracks, pre-bound to its GUIDs; a remote the workspace
    // names no URL for falls back to the CLI's own configuration.
    // Anchored under the Host identity the remote is pinned to (iteration 06, D8): a first pin
    // this run takes is kept under the remote's name, when the workspace records one.
    let tracked_remote = |trace: &Trace| -> Result<Anchored<AnyRemote>, Failure> {
        let tracked = ws.tracked().map_err(usage)?;
        let url = match &tracked.url {
            Some(url) => {
                refuse_named_control_endpoint(url, "the workspace's tracked remote")?;
                url.clone()
            }
            None => fallback_url(trace)?,
        };
        let remote = connect(&url)?;
        tracked.bind(&remote);
        let mut config = ws.config().map_err(usage)?;
        let pinned = config
            .remotes
            .get(&tracked.remote)
            .and_then(|remote| remote.identity.clone());
        let (remote, pin) = anchored(
            remote,
            &tracked.remote,
            pinned.as_deref(),
            globals.accept_identity.as_deref(),
        )?;
        if let Some(pin) = pin {
            match config.remotes.get_mut(&tracked.remote) {
                Some(entry) => {
                    entry.identity = Some(pin);
                    ws.save_config(&config).map_err(usage)?;
                }
                None => trace::warn(format!(
                    "the workspace records no remote `{}`: the Host identity is not kept, and the \
                     next run asks again",
                    tracked.remote
                )),
            }
        }
        Ok(remote)
    };

    let author = author_of(|name| std::env::var(name).ok());

    let plan_lines = |actions: &[PlanAction]| -> Vec<PlanLine> {
        actions
            .iter()
            .map(|action| match action {
                PlanAction::Create(policy) => PlanLine {
                    op: "create",
                    partition: policy.partition.clone(),
                    name: policy.name.clone(),
                    id: policy.id.clone(),
                    alias: policy.alias.clone(),
                },
                PlanAction::Update(policy) => PlanLine {
                    op: "update",
                    partition: policy.partition.clone(),
                    name: policy.name.clone(),
                    id: policy.id.clone(),
                    alias: policy.alias.clone(),
                },
                PlanAction::Delete {
                    partition,
                    name,
                    id,
                } => PlanLine {
                    op: "delete",
                    partition: partition.clone(),
                    name: name.clone(),
                    id: id.clone(),
                    alias: None,
                },
            })
            .collect()
    };
    // What a plan changes that no policy names: the manifest, and a
    // partition's schema. They are commit content like everything else, so
    // they belong in the report rather than in a surprise.
    let shape_lines = |plan: &crate::engine::workspace::Plan| -> Vec<PlanLine> {
        let mut lines = Vec::new();
        if plan.manifest_changed {
            lines.push(PlanLine {
                op: "update",
                partition: "manifest".to_owned(),
                name: "manifest".to_owned(),
                id: String::new(),
                alias: None,
            });
        }
        for path in &plan.other_changes {
            let (partition, name) = path.split_once('/').unwrap_or((path.as_str(), ""));
            lines.push(PlanLine {
                op: "update",
                partition: partition.to_owned(),
                name: name.to_owned(),
                id: String::new(),
                alias: None,
            });
        }

        lines
    };

    match op {
        WorkspaceOp::Init { name, languages } => {
            let adopted = store.exists("manifest.yml") || store.exists("manifest.yaml");
            // Over a manifest already here, `init` adopts it and reports what is in force: the
            // manifest's own name and languages. An argument that says otherwise is refused, never
            // announced as if it had been applied (BUG-0005, DEC-0003).
            let (name, languages) = if adopted {
                let manifest = ws.manifest().map_err(usage)?;
                let mut held: Vec<String> = manifest
                    .runtimes
                    .values()
                    .map(|runtime| runtime.language.name.clone())
                    .collect();
                held.sort();
                held.dedup();
                let mut contradicted = Vec::new();
                if let Some(asked) = &name
                    && *asked != manifest.name
                {
                    contradicted.push(format!(
                        "the name `{asked}` (the manifest names `{}`)",
                        manifest.name
                    ));
                }
                if let Some(asked) = &languages {
                    let mut asked = asked.clone();
                    asked.sort();
                    asked.dedup();
                    if asked != held {
                        contradicted.push(format!(
                            "the languages {} (the manifest declares {})",
                            asked.join(", "),
                            held.join(", ")
                        ));
                    }
                }
                if !contradicted.is_empty() {
                    return Err(Failure::usage(format!(
                        "`init` adopts the manifest already here, and the arguments contradict it \
                         ({}): edit the manifest, or leave the arguments out",
                        contradicted.join(" and ")
                    )));
                }
                (manifest.name.clone(), held)
            } else {
                (
                    name.unwrap_or_else(|| "permguard-workspace".to_owned()),
                    languages.unwrap_or_else(|| vec!["cedar".to_owned()]),
                )
            };
            // A language named twice is one partition, and is reported once (BUG-0210).
            let mut languages = languages;
            let mut seen = std::collections::BTreeSet::new();
            languages.retain(|language| seen.insert(language.clone()));
            let refs: Vec<&str> = languages.iter().map(String::as_str).collect();
            ws.init(&name, &refs).map_err(usage)?;
            render(
                &InitReport {
                    name,
                    languages,
                    adopted_manifest: adopted,
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::Remote(action) => match action {
            RemoteAction::Add {
                name,
                url,
                identity,
            } => {
                remote_name_valid(&name)?;
                let mut config = ws.config().map_err(usage)?;
                // A name already taken is refused, as `git remote add` refuses it. Replacing the
                // URL under the name the tracked ledger points at redirects every push, and doing
                // that while announcing "added" is the one thing this command must not do.
                if let Some(held) = config.remotes.get(&name) {
                    return Err(Failure::usage(format!(
                        "the remote `{name}` already exists ({}): remove it first with `permguard \
                         remote remove {name}`, or pick another name",
                        held.url
                    )));
                }
                refuse_named_control_endpoint(&url, "the URL it adds")?;
                // Verified before it is remembered: the discovery document
                // is the proof the URL is a Permguard plane.
                let remote = connect(&url)?;
                remote
                    .verify_discovery()
                    .map_err(|error| remote_failed(&remote, error))?;
                // A named identity is checked before it is kept: the remote presents it, and its
                // ring verifies under it (iteration 06, D8).
                if let Some(identity) = &identity {
                    anchored(remote, &name, None, Some(identity))?;
                }
                config.remotes.insert(
                    name.clone(),
                    crate::engine::workspace::config::RemoteConfig {
                        url: url.clone(),
                        tls_ca_file: None,
                        identity: identity.clone(),
                    },
                );
                ws.save_config(&config).map_err(usage)?;
                render(
                    &RemoteChangedReport {
                        action: "added",
                        name,
                        url: Some(url),
                        identity,
                    },
                    format,
                    trace,
                )?;
            }
            RemoteAction::Trust { name, identity } => {
                let mut config = ws.config().map_err(usage)?;
                let Some(held) = config.remotes.get(&name) else {
                    return Err(Failure::usage(format!("no remote `{name}`")));
                };
                refuse_named_control_endpoint(&held.url, &format!("the remote `{name}`"))?;
                let remote = connect(&held.url.clone())?;
                // The pin it replaces is not consulted: this is the operator's word that the Host
                // identity changed, checked against what the remote presents.
                anchored(remote, &name, None, Some(&identity))?;
                if let Some(entry) = config.remotes.get_mut(&name) {
                    entry.identity = Some(identity.clone());
                }
                ws.save_config(&config).map_err(usage)?;
                render(
                    &RemoteChangedReport {
                        action: "trusted",
                        name,
                        url: None,
                        identity: Some(identity),
                    },
                    format,
                    trace,
                )?;
            }
            RemoteAction::List => {
                let config = ws.config().map_err(usage)?;
                let remotes = config
                    .remotes
                    .iter()
                    .map(|(name, remote)| RemoteLine {
                        name: name.clone(),
                        url: remote.url.clone(),
                    })
                    .collect();
                render(&RemoteListReport { remotes }, format, trace)?;
            }
            RemoteAction::Remove { name } => {
                let mut config = ws.config().map_err(usage)?;
                if config.remotes.remove(&name).is_none() {
                    return Err(Failure::usage(format!("no remote `{name}`")));
                }
                ws.save_config(&config).map_err(usage)?;
                // The binding stays, and so does publishing — through the CLI's own endpoint,
                // which is the documented fallback. Said here, once, rather than discovered at
                // the next `apply`.
                if let Some(ledger) = &config.ledger
                    && ledger.remote == name
                {
                    trace::warn(format!(
                        "this workspace still tracks {name}/{}/{}: until a remote named `{name}` \
                         is added again, `pull`, `apply` and `verify` go to the CLI's configured \
                         control-plane endpoint",
                        ledger.zone, ledger.ledger
                    ));
                }
                render(
                    &RemoteChangedReport {
                        action: "removed",
                        name,
                        url: None,
                        identity: None,
                    },
                    format,
                    trace,
                )?;
            }
        },
        WorkspaceOp::Clone { url, directory } => {
            let (base, zone, ledger) = reference::parse_clone_url(&url).map_err(usage)?;
            let target = directory.unwrap_or_else(|| PathBuf::from(&ledger));
            let target = globals.workdir.join(target);
            refuse_named_control_endpoint(&base, "the URL it clones")?;
            let remote = connect(&base)?;
            // A clone is a first contact: its Host identity is pinned before a byte is pulled
            // (iteration 06, D8), and kept under `origin`.
            let (remote, pin) = anchored(
                remote,
                crate::engine::workspace::clone::ORIGIN,
                None,
                globals.accept_identity.as_deref(),
            )?;
            let pulled =
                crate::engine::workspace::clone::clone(&target, &base, &zone, &ledger, &remote)
                    .map_err(|error| pull_failed(&remote, error))?;
            let cloned = FsStore::new(&target);
            let cloned = Workspace::open(&cloned);
            let mut config = cloned.config().map_err(usage)?;
            if let Some(origin) = config
                .remotes
                .get_mut(crate::engine::workspace::clone::ORIGIN)
            {
                origin.identity = pin;
            }
            cloned.save_config(&config).map_err(usage)?;
            render(
                &PullReport {
                    action: "clone",
                    reference: Some(format!("origin/{zone}/{ledger}")),
                    directory: Some(target.display().to_string()),
                    counter: pulled.counter,
                    head: pulled.head,
                    fetched: pulled.fetched,
                    materialized: pulled.materialized,
                    updated: pulled.updated,
                    removed: pulled.removed,
                    previous_counter: pulled.previous_counter,
                    missing_ref: pulled.missing_ref,
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::Checkout { reference } => {
            let (remote_name, zone, ledger, r#ref) =
                reference::parse_reference(&reference).map_err(usage)?;
            remote_name_valid(&remote_name)?;
            let config = ws.config().map_err(usage)?;
            // The fallback chain: CLI configuration, then the localhost default.
            let (url, remembered, pinned) = match config.remotes.get(&remote_name) {
                Some(remote) => {
                    refuse_named_control_endpoint(
                        &remote.url,
                        &format!("the remote `{remote_name}`"),
                    )?;
                    (remote.url.clone(), true, remote.identity.clone())
                }
                None => (fallback_url(trace)?, false, None),
            };
            let remote = connect(&url)?;
            let (remote, pin) = anchored(
                remote,
                &remote_name,
                pinned.as_deref(),
                globals.accept_identity.as_deref(),
            )?;
            let pulled = ws
                .checkout(&remote, &remote_name, &zone, &ledger, &r#ref)
                .map_err(|error| pull_failed(&remote, error))?;
            // The resolved URL is remembered under the name, so the next command finds it, once
            // the checkout succeeded: a failed one leaves the configuration as it was (BUG-0111).
            // So is the Host identity this run pinned (iteration 06, D8).
            if !remembered || pin.is_some() {
                let mut config = ws.config().map_err(usage)?;
                let entry = config.remotes.entry(remote_name.clone()).or_insert(
                    crate::engine::workspace::config::RemoteConfig {
                        url: url.clone(),
                        tls_ca_file: None,
                        identity: None,
                    },
                );
                if pin.is_some() {
                    entry.identity = pin;
                }
                ws.save_config(&config).map_err(usage)?;
            }
            render(
                &PullReport {
                    action: "checkout",
                    reference: Some(reference),
                    directory: None,
                    counter: pulled.counter,
                    head: pulled.head,
                    fetched: pulled.fetched,
                    materialized: pulled.materialized,
                    updated: pulled.updated,
                    removed: pulled.removed,
                    previous_counter: pulled.previous_counter,
                    missing_ref: pulled.missing_ref,
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::Pull { resolved } => {
            let remote = tracked_remote(trace)?;
            let pulled = ws
                .pull(&remote, resolved)
                .map_err(|error| pull_failed(&remote, error))?;
            render(
                &PullReport {
                    action: "pull",
                    reference: None,
                    directory: None,
                    counter: pulled.counter,
                    head: pulled.head,
                    fetched: pulled.fetched,
                    materialized: pulled.materialized,
                    updated: pulled.updated,
                    removed: pulled.removed,
                    previous_counter: pulled.previous_counter,
                    missing_ref: pulled.missing_ref,
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::Refresh | WorkspaceOp::Validate => {
            let snapshot = ws.refresh().map_err(usage)?;
            let manifest = ws.manifest().map_err(usage)?;
            // Valid, and said out loud where it fails open: an optional input a rule reads, or one
            // whose schema refuses the empty input a request without it is decided against.
            let warnings = cases::warnings(&snapshot, &manifest).map_err(usage)?;
            render(
                &ValidateReport {
                    policies: snapshot.policies.len(),
                    objects: snapshot.objects.len(),
                    root: snapshot.root.to_string(),
                    warnings,
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::Plan => {
            let (_, plan) = ws.plan().map_err(usage)?;
            let mut changes = plan_lines(&plan.actions);
            changes.extend(shape_lines(&plan));
            render(
                &PlanReport {
                    changes,
                    unchanged: plan.unchanged,
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::Apply { message } => {
            let remote = tracked_remote(trace)?;
            let (_, plan) = ws.plan().map_err(usage)?;
            let mut changes = plan_lines(&plan.actions);
            changes.extend(shape_lines(&plan));
            let applied = ws.apply(&remote, &author, &message).map_err(|error| {
                let failed = remote_failed(&remote, &error);
                // The compare-and-swap lost: somebody applied first. The way
                // out is always the same, so say it here, once.
                if failed.code == permguard_core::codes::notp::REF_CONFLICT
                    || error.message.contains("ref moved")
                {
                    Failure {
                        message: format!(
                            "{error}. Someone applied before you: run `permguard pull`, \
                             review, and apply again"
                        ),
                        ..failed
                    }
                } else {
                    failed
                }
            })?;
            render(
                &ApplyReport {
                    changes,
                    r#ref: applied.r#ref.clone(),
                    counter: applied.counter,
                    head: applied.head,
                    uploaded: applied.uploaded,
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::Status => {
            let status = ws.status().map_err(usage)?;
            let (create, update, delete) = status
                .plan
                .as_ref()
                .map(|plan| {
                    let count = |wanted: &str| {
                        plan.actions
                            .iter()
                            .filter(|action| match action {
                                PlanAction::Create(_) => wanted == "create",
                                PlanAction::Update(_) => wanted == "update",
                                PlanAction::Delete { .. } => wanted == "delete",
                            })
                            .count()
                    };
                    // The manifest and the schemas are counted as `plan` lists them, each an
                    // update: `status` never says Clean while `plan` has one (BUG-0009, BUG-0017).
                    let shape = shape_lines(plan).len();
                    (count("create"), count("update") + shape, count("delete"))
                })
                .unwrap_or((0, 0, 0));
            // The URL the next `apply` would actually use, and whether the workspace named it.
            // `status` used to say "url unknown" for a tracked ledger whose remote had been
            // removed while `apply` went ahead through the CLI's fallback: the two have to
            // describe the same path.
            let remote_configured = status.remote_url.is_some();
            let remote_url = match (&status.ledger, status.remote_url.clone()) {
                (Some(_), None) => fallback_url(trace).ok(),
                (_, held) => held,
            };
            render(
                &StatusReport {
                    workspace: status.manifest_name,
                    languages: status.languages,
                    remote: status.ledger.as_ref().map(|ledger| ledger.remote.clone()),
                    remote_url,
                    remote_configured,
                    zone: status.ledger.as_ref().map(|ledger| ledger.zone.clone()),
                    ledger: status.ledger.as_ref().map(|ledger| ledger.ledger.clone()),
                    r#ref: status.r#ref,
                    counter: status
                        .checkpoint
                        .as_ref()
                        .map(|checkpoint| checkpoint.counter),
                    head: status
                        .checkpoint
                        .as_ref()
                        .map(|checkpoint| checkpoint.head.clone()),
                    pending_create: create,
                    pending_update: update,
                    pending_delete: delete,
                    sources_valid: status.plan.is_some(),
                },
                format,
                trace,
            )?;
        }
        WorkspaceOp::History { limit } => {
            let commits = ws
                .history()
                .map_err(usage)?
                .into_iter()
                .take(limit.unwrap_or(usize::MAX))
                .map(|(digest, commit)| HistoryLine {
                    commit: digest.to_string(),
                    author: commit.author,
                    author_at: permguard_core::time::to_rfc3339(commit.author_at),
                    message: commit.message,
                })
                .collect();
            render(&HistoryReport { commits }, format, trace)?;
        }
        WorkspaceOp::Objects(action) => match action {
            ObjectsAction::List { tracked, staged } => {
                let objects: Vec<ObjectLine> =
                    crate::engine::workspace::inventory::inventory(&store)
                        .map_err(usage)?
                        .into_iter()
                        .filter(|record| {
                            (!tracked && !staged)
                                || (tracked && record.tracked)
                                || (staged && record.staged)
                        })
                        .map(|record| ObjectLine {
                            digest: record.digest.to_string(),
                            kind: record.kind,
                            tracked: record.tracked,
                            staged: record.staged,
                            label: record.label,
                        })
                        .collect();
                let corrupt = objects
                    .iter()
                    .filter(|line| line.kind == crate::engine::workspace::inventory::CORRUPT)
                    .count();
                render(&ObjectsReport { objects }, format, trace)?;
                // Listed whole, and the damage said by the status: the store needs repair.
                if corrupt > 0 {
                    return Err(Failure::corrupt(format!(
                        "{corrupt} object(s) of the local store are damaged at rest: restore the \
                         workspace's objects, or clone the ledger again"
                    )));
                }
            }
            ObjectsAction::Prune { dry_run } => {
                let pruned =
                    crate::engine::workspace::prune::prune(&store, !dry_run).map_err(|error| {
                        if error.corrupt {
                            Failure::corrupt(error)
                        } else {
                            usage(error)
                        }
                    })?;
                render(
                    &workspace_out::PruneReport {
                        applied: pruned.applied,
                        bytes: pruned.bytes(),
                        kept: pruned.kept,
                        reclaimed: pruned
                            .reclaimed
                            .iter()
                            .map(|object| workspace_out::PruneLine {
                                digest: object.digest.to_string(),
                                kind: object.kind,
                                bytes: object.bytes,
                            })
                            .collect(),
                        corrupt: pruned.corrupt.iter().map(ToString::to_string).collect(),
                    },
                    format,
                    trace,
                )?;
                if !pruned.corrupt.is_empty() {
                    return Err(Failure::corrupt(format!(
                        "{} object(s) of the local store are damaged at rest and were kept: \
                         restore the workspace's objects, or clone the ledger again",
                        pruned.corrupt.len()
                    )));
                }
            }
            ObjectsAction::Cat {
                digest,
                raw,
                content,
                inspect,
                human,
            } => {
                use permguard_objects::object::{self, Object};
                let digest = permguard_objects::digest::Digest::parse(&digest).map_err(usage)?;
                let bytes = crate::engine::workspace::inventory::read(&store, &digest)
                    .map_err(|unread| match unread {
                        permguard_client::objects::Unread::Corrupt => Failure::corrupt(format!(
                            "local object {digest} is damaged at rest: restore the workspace's \
                             objects, or clone the ledger again"
                        )),
                        permguard_client::objects::Unread::Store(error) => Failure::usage(error),
                    })?
                    .ok_or_else(|| Failure::usage("no such local object"))?;
                if raw {
                    // The exact stored bytes, no banner: this view exists to be piped.
                    let _ = crate::streams::out(|out| out.write_all(&bytes));
                    return Ok(ExitCode::SUCCESS);
                }
                let decoded = object::decode(&bytes)
                    .map_err(|error| Failure::usage(format!("{digest}: {error}")))?;
                if inspect {
                    render(&inspect_report(&digest, &bytes, &decoded), format, trace)?;
                    return Ok(ExitCode::SUCCESS);
                }
                match (&decoded, content, human) {
                    // The default for a blob is its content; asking for it
                    // explicitly on anything else is an error, not a guess.
                    (Object::Blob(blob), _, false) if !human => {
                        let _ = crate::streams::out(|out| out.write_all(&blob.data));
                    }
                    (_, true, _) => {
                        return Err(Failure::usage(format!(
                            "{digest} is not a blob and has no content: use --inspect or --human"
                        )));
                    }
                    _ => {
                        // The human reading, also the default for trees and commits.
                        let _ = crate::streams::out(|out| write_human(out, &digest, &decoded));
                    }
                }
            }
        },
        WorkspaceOp::Test {
            paths,
            name,
            profile,
            list,
            remote,
            zone,
            ledger,
        } => {
            // A case path, relative or absolute, is read inside the workspace (BUG-0249).
            let paths = paths
                .iter()
                .map(|path| inside_workspace(&globals.workdir, path))
                .collect::<Result<Vec<_>, _>>()?;
            let cases::Collected {
                mut cases,
                unreadable,
            } = cases::collect(&store, &paths).map_err(usage)?;
            let found = cases.len();
            if let Some(pattern) = &name {
                cases.retain(|located| located.case.name.contains(pattern.as_str()));
            }
            if let Some(profile) = &profile {
                for located in &mut cases {
                    located.case.profile = Some(profile.clone());
                }
            }
            // Nothing to run, and the message says why. A filter that matched nothing names the
            // filter and what it was applied to: "no `tests` folder" right after that folder was
            // read blames the wrong thing.
            if cases.is_empty() && unreadable.is_empty() {
                let looked_in = if paths.is_empty() {
                    format!("`{}`", cases::DEFAULT_DIRECTORY)
                } else {
                    paths
                        .iter()
                        .map(|path| format!("`{path}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                return Err(usage(match &name {
                    Some(pattern) if found > 0 => format!(
                        "no cases: none of the {found} case(s) in {looked_in} has a name \
                         containing `{pattern}`"
                    ),
                    _ if paths.is_empty() => format!(
                        "no cases: this workspace has no `{}` folder, and none was named",
                        cases::DEFAULT_DIRECTORY
                    ),
                    _ => format!("no cases: {looked_in} hold no case file"),
                }));
            }
            // A file that did not read as cases is part of the run's answer, whatever else ran:
            // a suite with a broken file in it is not green.
            let unreadable: Vec<UnreadableLine> = unreadable
                .iter()
                .map(|held| UnreadableLine {
                    source: held.source.clone(),
                    problem: held.problem.clone(),
                })
                .collect();

            if list {
                render(
                    &TestListReport {
                        cases: cases
                            .iter()
                            .map(|located| TestListLine {
                                name: located.case.name.clone(),
                                source: located.source.clone(),
                                request: located.request.clone(),
                                expects: expectation_line(&located.case.expect),
                            })
                            .collect(),
                        unreadable,
                    },
                    format,
                    trace,
                )?;

                return Ok(ExitCode::from(EXIT_READY));
            }

            let snapshot = ws.refresh().map_err(usage)?;
            let manifest = ws.manifest().map_err(usage)?;

            // Two ways to reach an answer, one way to judge it: `cases::judge` is what
            // decides whether a case passed, whoever decided the request.
            let decider = if remote {
                Decider::Remote(remote_plane(globals, trace, zone, ledger, &snapshot)?)
            } else {
                trace.say("compiling the working tree, the way a plane compiles a ledger");
                Decider::Local(Box::new(
                    cases::compile(&snapshot, &manifest).map_err(usage)?,
                ))
            };
            // `--remote` asks the stateless interface: a case that decides against a temporal
            // profile's history is refused before anything is sent, by name, rather than sent as
            // a request the interface refuses (BUG-0231, DEC-0032 option B while Dogwood is
            // experimental). Run offline, it is decided against its events as it always was.
            if remote {
                let mut temporal = Vec::new();
                for located in &cases {
                    let (_, profile) = cases::request_of(&store, located).map_err(usage)?;
                    if manifest.profiles.get(&profile).is_some_and(|declared| {
                        declared.r#type == permguard_core::domains::interface::PDP_TEMPORAL_V1ALPHA1
                    }) {
                        temporal.push(format!("`{}`", located.case.name));
                    }
                }
                if !temporal.is_empty() {
                    return Err(usage(format!(
                        "`test --remote` asks the plane's stateless interface, and {} decide(s) \
                         against a temporal profile's history: run them with `permguard test`, \
                         without --remote",
                        temporal.join(", ")
                    )));
                }
            }
            let asked = decider.describe();

            let mut lines = Vec::new();
            let (mut passed, mut failed) = (0, 0);
            for located in &cases {
                let outcome = decider.decide(&store, located).map_err(usage)?;
                if let Decider::Remote(plane) = &decider
                    && let Some(why) = plane.unreachable.borrow_mut().take()
                {
                    return Err(Failure::unavailable(why));
                }
                trace.say(format!(
                    "{}: {}",
                    outcome.name,
                    if outcome.passed { "ok" } else { "failed" }
                ));
                if outcome.passed {
                    passed += 1
                } else {
                    failed += 1
                }
                lines.push(TestCaseLine {
                    name: outcome.name,
                    source: outcome.source,
                    profile: outcome.profile,
                    passed: outcome.passed,
                    decision: outcome.decision,
                    policies: outcome.policies,
                    evaluations: outcome.evaluations,
                    error: outcome.error,
                    problems: outcome.problems,
                });
            }

            // A file that did not read as cases keeps the run from being green without being
            // counted as a case that failed: "1 case, 1 passed, 1 failed" would be wrong twice.
            let green = failed == 0 && unreadable.is_empty();
            render(
                &TestReport {
                    cases: lines,
                    passed,
                    failed,
                    asked,
                    unreadable,
                },
                format,
                trace,
            )?;

            // The command worked; the workspace is what did not. Same distinction
            // `inspect` draws between "nothing answered" and "answered, not ready".
            if !green {
                return Ok(ExitCode::from(EXIT_NOT_READY));
            }
        }
        WorkspaceOp::Verify => {
            let remote = tracked_remote(trace)?;
            let verified = ws.verify(&remote).map_err(|error| {
                if error.unverified {
                    // Ran and did not pass: exit 2 (TC-1, owner decision of 2026-10-10).
                    Failure::not_passed(error, permguard_core::codes::client::HEAD_UNVERIFIED)
                } else {
                    remote_failed(&remote, error)
                }
            })?;
            render(
                &VerifyReport {
                    r#ref: verified.r#ref,
                    head: verified.head,
                    counter: verified.counter,
                    statement_verified: true,
                    local_closure_objects: verified.local_closure_objects,
                    behind: verified
                        .local_counter
                        .is_none_or(|local| local < verified.counter),
                    local_head: verified.local_head,
                    local_counter: verified.local_counter,
                },
                format,
                trace,
            )?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `path`, a case file or folder named relative to `-w` or absolutely, as the path inside the
/// workspace the cases are read by (BUG-0249): an absolute path inside the workspace is taken,
/// and one outside it is refused naming the workspace, never as a "store path".
fn inside_workspace(root: &std::path::Path, path: &str) -> Result<String, Failure> {
    let given = std::path::Path::new(path);
    let joined = if given.is_absolute() {
        given.to_path_buf()
    } else {
        root.join(given)
    };
    // Compared resolved, so `..`, a symlinked temporary folder and `-w .` all read alike.
    let root_resolved = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let resolved = std::fs::canonicalize(&joined).unwrap_or(joined);
    let outside = || {
        Failure::usage(format!(
            "`{path}` is outside the workspace {}: name a case file or folder inside it",
            root_resolved.display()
        ))
    };
    let inside = resolved
        .strip_prefix(&root_resolved)
        .or_else(|_| resolved.strip_prefix(root))
        .map_err(|_| outside())?;
    let relative: Vec<String> = inside
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect();
    if relative.iter().any(|part| part == "..") {
        return Err(outside());
    }
    Ok(relative.join("/"))
}

/// Who a commit names as its author: `PERMGUARD_AUTHOR`, or the login name as each platform sets
/// it, `USER` on Unix and `USERNAME` on Windows; `unknown` when none is set (BUG-0428).
fn author_of(variable: impl Fn(&str) -> Option<String>) -> String {
    ["PERMGUARD_AUTHOR", "USER", "USERNAME"]
        .iter()
        .find_map(|name| variable(name).filter(|value| !value.trim().is_empty()))
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic)]

    use super::{Failure, Pin, pin};
    use permguard_core::codes::client::{IDENTITY_MISMATCH, IDENTITY_UNPINNED};

    /// The golden `GetRingStatement` records (iteration 06, D9), the fingerprint they pin to and
    /// the time they verify at.
    fn vectors() -> (Vec<u8>, Vec<u8>, String, u64) {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/vectors/ring-statement.json"
        ))
        .expect("the vectors read");
        let vectors: serde_json::Value = serde_json::from_str(&text).expect("the vectors parse");
        let hex = |name: &str| {
            let text = vectors[name].as_str().expect("hex text");
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
                .collect::<Vec<u8>>()
        };
        (
            hex("presentation"),
            hex("statement"),
            vectors["pin"].as_str().expect("the pin").to_owned(),
            vectors["verify_at"].as_u64().expect("the time"),
        )
    }

    /// BUG-0427: a file of the ledger Windows cannot hold, refused before a pull writes it, exits
    /// 65 with `name_unportable`, the ledger's to change and never the command line's 64; the
    /// decision is the one a Windows pull takes, asked here as Windows. Any other refusal of the
    /// workspace is left to the remote's mapping.
    #[test]
    fn a_file_windows_cannot_hold_exits_with_the_data_error_status() {
        let refused = crate::engine::workspace::sync::refuse_unportable(["cedar/lpt9.cedar"], true)
            .expect_err("Windows cannot hold it");
        let failure = super::unportable_failure(&refused).expect("the ledger's");
        assert_eq!(failure.status, crate::failure::EXIT_DATAERR);
        assert_eq!(failure.status, 65);
        assert_eq!(failure.class, "validation");
        assert_eq!(failure.code, permguard_core::codes::client::NAME_UNPORTABLE);
        assert!(
            failure.message.contains("`cedar/lpt9.cedar`"),
            "{}",
            failure.message
        );
        assert!(
            super::unportable_failure(&crate::engine::workspace::err("another refusal")).is_none()
        );
    }

    fn accepted<T>(result: Result<T, Failure>, what: &str) -> T {
        match result {
            Ok(value) => value,
            Err(failure) => panic!("{what}: {} {}", failure.code, failure.message),
        }
    }

    fn refused<T>(result: Result<T, Failure>, what: &str) -> Failure {
        match result {
            Ok(_) => panic!("{what}: accepted"),
            Err(failure) => failure,
        }
    }

    fn never(_: &str, _: &str) -> Result<bool, Failure> {
        panic!("nobody is asked")
    }

    fn run<'a>(pinned: Option<&'a str>, accept: Option<&'a str>) -> Pin<'a> {
        Pin {
            name: "origin",
            pinned,
            accept,
        }
    }

    /// D8: a pinned remote verifies from its pin with no question, and pins nothing new.
    #[test]
    fn a_pinned_remote_verifies_from_its_pin_without_asking() {
        let (presentation, statement, fingerprint, now) = vectors();
        let pinned = run(Some(&fingerprint), None);
        let (anchor, newly) = accepted(
            pin(&presentation, &statement, &pinned, now, never),
            "the pin verifies",
        );
        assert_eq!(anchor.first_fingerprint, fingerprint);
        assert_ne!(
            anchor.fingerprint, fingerprint,
            "the identity rotation is followed through the chain"
        );
        assert_eq!(newly, None);
        let named = run(Some(&fingerprint), Some(&fingerprint));
        let (_, newly) = accepted(
            pin(&presentation, &statement, &named, now, never),
            "the flag naming the pin is the pin",
        );
        assert_eq!(newly, None);
    }

    /// D8: a remote presenting another identity than its pin, a reset, is refused as a mismatch
    /// that names `remote trust`; a flag naming another fingerprint than the pin never re-pins.
    #[test]
    fn a_remote_presenting_another_identity_is_refused() {
        let (presentation, statement, fingerprint, now) = vectors();
        let other = format!("sha256:{}", "00".repeat(32));
        let failure = refused(
            pin(
                &presentation,
                &statement,
                &run(Some(&other), None),
                now,
                never,
            ),
            "another identity",
        );
        assert_eq!(failure.code, IDENTITY_MISMATCH);
        assert!(
            failure.message.contains("remote trust origin"),
            "{}",
            failure.message
        );

        let overriding = run(Some(&other), Some(&fingerprint));
        let failure = refused(
            pin(&presentation, &statement, &overriding, now, never),
            "--accept-identity never overrides a pin",
        );
        assert!(
            failure.message.contains("remote trust origin"),
            "{}",
            failure.message
        );
        assert_ne!(failure.code, IDENTITY_MISMATCH);
    }

    /// D9: a statement altered in transit is refused, pinned or not.
    #[test]
    fn an_altered_statement_is_refused() {
        let (presentation, mut statement, fingerprint, now) = vectors();
        let last = statement.len() - 1;
        statement[last] ^= 0x01;
        for pinned in [Some(fingerprint.as_str()), None] {
            let failure = refused(
                pin(
                    &presentation,
                    &statement,
                    &run(pinned, Some(&fingerprint)),
                    now,
                    never,
                ),
                "an altered statement",
            );
            assert_eq!(failure.code, IDENTITY_MISMATCH, "{}", failure.message);
        }
    }

    /// D10: an unpinned remote is pinned when the flag names what it presents or the person at
    /// the terminal confirms it; a flag naming something else is a mismatch, and a run nobody
    /// confirms is refused with the fingerprint to check.
    #[test]
    fn an_unpinned_remote_is_pinned_only_when_named_or_confirmed() {
        let (presentation, statement, fingerprint, now) = vectors();
        let named = run(None, Some(&fingerprint));
        let (_, newly) = accepted(
            pin(&presentation, &statement, &named, now, never),
            "the flag names it",
        );
        assert_eq!(newly.as_deref(), Some(fingerprint.as_str()));

        let asked = |name: &str, shown: &str| {
            assert_eq!((name, shown), ("origin", fingerprint.as_str()));
            Ok(true)
        };
        let (_, newly) = accepted(
            pin(&presentation, &statement, &run(None, None), now, asked),
            "confirmed at the terminal",
        );
        assert_eq!(newly.as_deref(), Some(fingerprint.as_str()));

        let other = format!("sha256:{}", "00".repeat(32));
        let failure = refused(
            pin(
                &presentation,
                &statement,
                &run(None, Some(&other)),
                now,
                never,
            ),
            "the flag names another",
        );
        assert_eq!(failure.code, IDENTITY_MISMATCH);

        let failure = refused(
            pin(&presentation, &statement, &run(None, None), now, |_, _| {
                Ok(false)
            }),
            "nobody confirmed",
        );
        assert_eq!(failure.code, IDENTITY_UNPINNED);
        assert!(
            failure.message.contains(&fingerprint),
            "{}",
            failure.message
        );
        assert!(
            failure.message.contains("--accept-identity"),
            "{}",
            failure.message
        );
    }
}

#[cfg(test)]
mod author {
    /// BUG-0428: Windows' `USERNAME` names the author where `USER` is not set, and
    /// `PERMGUARD_AUTHOR` wins over both.
    #[test]
    fn a_commit_names_the_login_on_every_platform() {
        let set = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(super::author_of(set(&[("USERNAME", "ivan")])), "ivan");
        assert_eq!(
            super::author_of(set(&[("USER", "root"), ("USERNAME", "ivan")])),
            "root"
        );
        assert_eq!(
            super::author_of(set(&[("PERMGUARD_AUTHOR", "Ada"), ("USERNAME", "ivan")])),
            "Ada"
        );
        assert_eq!(
            super::author_of(set(&[("USER", " "), ("USERNAME", "ivan")])),
            "ivan"
        );
        assert_eq!(super::author_of(set(&[])), "unknown");
    }
}
