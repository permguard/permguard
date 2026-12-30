// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard check` — ask a data plane for a decision.
//!
//! # Two ways to ask
//!
//! A **document**, which is the profile's own payload, from a file or standard
//! input — what a test suite keeps in version control and what an SDK would
//! send. Or **flags**, for the question a person asks at a terminal:
//!
//! ```text
//! permguard check -f request.json
//! cat request.json | permguard check -f -
//! permguard check --subject user:alice --action read --resource document:budget
//! ```
//!
//! # Which store the question is about
//!
//! [`crate::target`] answers that, once, for every command: the flags win, a
//! workspace comes next, and the document's own `zone`/`ledger` are the
//! fallback. Standing in a checked-out ledger, `check` therefore asks about
//! *that* ledger — the whole point of standing there — and
//! `--ignore-workspace` sends the document untouched.
//!
//! # What comes back
//!
//! The server's answer, unchanged, through the CLI's one output contract:
//! `terminal`, `json` and `yaml` from the same data. A **deny is an answer**,
//! so it prints as a decision and exits 0 — including the deny a plane gives
//! a request its policies never saw (a subject type the schema does not
//! declare, a partition that failed). That one is told apart structurally,
//! not by exit code: `evaluated` is `false` and `error` says why. Only a
//! request the plane **refused** — malformed, or naming a ledger it does not
//! serve — is a failure with a non-zero exit. Which exit says whose move it
//! is: `64` for a request that was wrong, `69` for a plane that cannot answer
//! yet — unreachable, or serving a ledger nothing has been applied to — so a
//! script waits on one and not on the other.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::process::ExitCode;

use serde_json::{Map, Value};

use crate::check::{self, CheckReport};
use crate::engine::{FsStore, Workspace};
use permguard_client::pdp;

use crate::args::{CheckArgs, Globals};
use crate::failure::{EXIT_READY, Failure};
use crate::session::{open_store, render};
use crate::target::{self, Asked};
use crate::trace::Trace;

/// Runs the command.
pub fn check(globals: &Globals, args: &CheckArgs) -> Result<ExitCode, Failure> {
    let trace = Trace::new(globals.verbose);
    // The request is read, and refused if it is ambiguous, before anything is resolved or asked:
    // a usage error is the caller's, whatever plane they would have asked.
    let mut payload = document(globals, args)?;
    if let Some(profile) = &args.profile {
        payload["profile"] = Value::String(profile.clone());
    }
    // A stated profile names one, even empty: it is sent as stated on both transports, and the
    // plane refuses it `profile_unknown` naming the ledger's profiles (BUG-0012, DEC-0004).
    let store = open_store(globals, &trace)?;
    let asked = Asked {
        tenant: args.tenant.clone(),
        zone: args.zone.clone(),
        ledger: args.ledger.clone(),
        ignore_workspace: args.ignore_workspace,
    };
    let target = target::resolve(crate::target::Plane::Data, &asked, globals, &store, &trace)?;

    apply_store(&mut payload, &target)?;
    trace.say(format!(
        "asking {} about {}",
        target.endpoint,
        store_of(&payload)
    ));

    let client = pdp::client(
        &target.endpoint,
        &crate::target::plane_tls(globals, &store, &trace, &target.identifier)?,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)?;
    // A token the plane refused is not kept for the next command: `shell` drops it.
    let answer = client
        .evaluate(&payload)
        .map_err(|failure| Failure::from_client(&failure))?;
    // An answer is a decision, as the type the data plane serializes says: a `200` with no boolean
    // `decision` is not one, and reading it as a deny would print a verdict nobody gave
    // (BUG-0312, DEC-0008). Refused as the plane's malformed answer, exit 70, with nothing printed.
    if let Err(error) = serde_json::from_value::<permguard_languages::CheckResponse>(answer.clone())
    {
        return Err(Failure::internal(format!(
            "the data plane's answer is not a decision: {error}"
        ))
        .named("internal", permguard_core::codes::client::DECODE_FAILED));
    }

    // Inside a checkout the policies a plane cites can be named the way `test` names them: by
    // the alias their author wrote, read from the head this workspace tracks. Anywhere else the
    // identity is all there is — and it is always reported beside the name.
    let aliases = if target.origin == "workspace" {
        let workspace_store = FsStore::new(&globals.workdir);
        Workspace::open(&workspace_store)
            .tracked_aliases()
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    let report = CheckReport::of(&payload, &answer, target.origin, &aliases);

    render(&report, globals.output, &trace)?;

    // A deny is an answer, not a failure: a script that branches on the exit
    // code of `check` would be a script that cannot tell a deny from a PDP
    // that is down. It branches on `decision` instead.
    Ok(ExitCode::from(EXIT_READY))
}

/// The request: a document, or the flags that describe one.
fn document(globals: &Globals, args: &CheckArgs) -> Result<Value, Failure> {
    if let Some(path) = &args.file {
        let text = if path == "-" {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|error| Failure::usage(format!("reading the request: {error}")))?;
            text
        } else {
            // `-w` says where a relative path is read from, and this is one.
            let named = crate::session::rooted(globals, path);
            std::fs::read_to_string(&named)
                .map_err(|error| Failure::usage(format!("reading {}: {error}", named.display())))?
        };
        // A file a Windows editor wrote starts with a byte order mark, which JSON does not
        // allow: read as the workspace reads it (BUG-0295, DEC-0031).
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text).to_owned();
        refuse_ambiguous(&text, "")?;
        let payload: Value = serde_json::from_str(&text)
            .map_err(|error| Failure::usage(format!("the request is not valid JSON: {error}")))?;
        refuse_unrepresentable(&text)?;
        if !payload.is_object() {
            return Err(Failure::usage(
                "a request is a JSON object — the payload `permguard.api.pdp.native.v1` documents",
            ));
        }

        return Ok(payload);
    }

    // The terminal form. Every part is required, because a decision about an
    // unnamed subject or resource is not a decision.
    let subject = pair(args.subject.as_deref(), "--subject", "user:alice")?;
    let resource = pair(args.resource.as_deref(), "--resource", "document:budget")?;
    let action = args.action.clone().ok_or_else(|| {
        Failure::usage(
            "--action names the operation, e.g. --action read (or -f to send a document)",
        )
    })?;
    // `--context` is part of the request, read under the rules `-f` reads it under (BUG-0420).
    let context = match &args.context {
        None => Map::new(),
        Some(text) => {
            refuse_ambiguous(text, "context.")?;
            let context = serde_json::from_str::<Map<String, Value>>(text)
                .map_err(|error| Failure::usage(format!("--context is a JSON object: {error}")))?;
            refuse_unrepresentable(text)?;
            context
        }
    };

    Ok(pdp::payload(
        "",
        "",
        (&subject.0, &subject.1),
        &action,
        (&resource.0, &resource.1),
        context,
    ))
}

/// Refuses a member `text` names twice in one object, as the plane refuses it, rather than send
/// the de-duplicated copy a JSON value keeps (BUG-0055, DEC-0004). `within` is the path `text`
/// sits at in the request, so the member is named as the request names it.
fn refuse_ambiguous(text: &str, within: &str) -> Result<(), Failure> {
    match permguard_languages::members::repeated_member(text) {
        Some(member) => Err(Failure::usage(format!(
            "the member `{within}{member}` appears twice in one object, and a request whose \
             bytes mean two things is refused"
        ))),
        None => Ok(()),
    }
}

/// Refuses a fraction that rounds to a whole double, on its literal, as the plane refuses it over
/// REST: over gRPC it would leave as that double, and reach a policy as an integer the caller did
/// not write (BUG-0181, DEC-0004).
fn refuse_unrepresentable(text: &str) -> Result<(), Failure> {
    match permguard_languages::request::rounded_to_whole(text.as_bytes()) {
        Some(literal) => Err(Failure::usage(format!(
            "`{literal}` is not a whole number, but the nearest IEEE-754 double is, so it would \
             reach a policy as a value it is not; send it with the digits a double holds, or as \
             the string it is"
        ))
        .named(
            "validation",
            permguard_core::codes::notp::VALUE_UNREPRESENTABLE,
        )),
        None => Ok(()),
    }
}

/// `type:id`, the shape a person types.
fn pair(value: Option<&str>, flag: &str, example: &str) -> Result<(String, String), Failure> {
    let value = value.ok_or_else(|| {
        Failure::usage(format!(
            "{flag} is `type:id`, e.g. {flag} {example} (or -f to send a document)"
        ))
    })?;

    match value.split_once(':') {
        Some((kind, id)) if !kind.trim().is_empty() && !id.trim().is_empty() => {
            Ok((kind.to_owned(), id.to_owned()))
        }
        _ => Err(Failure::usage(format!(
            "{flag} is `type:id`, e.g. {flag} {example}"
        ))),
    }
}

/// Puts the resolved store into the payload, and refuses a request that names
/// none — the same rule the server enforces, said before a round trip. The rule is the library's;
/// saying that the document named another store is the terminal's.
fn apply_store(payload: &mut Value, target: &target::Target) -> Result<(), Failure> {
    let store = target.names_store().then(|| {
        (
            target.zone.as_deref().unwrap_or_default(),
            target.ledger.as_deref().unwrap_or_default(),
        )
    });
    let overridden = check::prepare(payload, store, None).map_err(Failure::usage)?;
    if let (Some(stated), Some((zone, ledger))) = (overridden, store) {
        // The precedence stands — the flags, then the workspace, then the document — and it is
        // documented. What is not acceptable is applying it in silence: a document that names
        // another store and gets an answer about this one has been answered about the wrong
        // ledger without anybody saying so.
        crate::trace::warn(format!(
            "the document names {stated}; this check asks about \
             `{zone}/{ledger}` [{}]. Pass --ignore-workspace to send the document as written",
            target.origin
        ));
    }
    // The tenant of the store named, `platform` when the flags left it out, the workspace's
    // when the workspace named it: the zone is looked for among that tenant's alone.
    if store.is_some() {
        payload["tenant"] = Value::String(target.tenant.to_string());
    }
    // A workspace's ledger is asked by its identity: the names it was checked out under may have
    // been renamed since, or taken by another ledger, whose policies would answer (BUG-0007).
    if let Some((zone_id, ledger_id)) = &target.ids
        && store.is_some()
    {
        payload["zone"] = Value::String(zone_id.to_string());
        payload["ledger"] = Value::String(ledger_id.to_string());
    }
    Ok(())
}

fn store_of(payload: &Value) -> String {
    let field = |name: &str| {
        payload
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let tenant = match field("tenant") {
        named if named.is_empty() => "platform".to_owned(),
        named => named,
    };

    format!("{tenant}/{}/{}", field("zone"), field("ledger"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::identifier::{LedgerId, ZoneId};

    /// The globals a flag-built request needs: only `-w`, and only to resolve `-f`, which these
    /// cases do not use.
    fn globals() -> Globals {
        Globals {
            output: crate::output::OutputFormat::Terminal,
            verbose: false,
            workdir: std::path::PathBuf::from("."),
            config: None,
            control_plane: None,
            control_endpoint: None,
            data_plane: None,
            data_endpoint: None,
            credential_spiffe_socket: None,
            credential_spiffe_id: None,
            credential_jwt_file: None,
            platform_anchor: None,
            host_endpoint: None,
            volume: None,
            token_file: None,
            token_key_file: None,
            platform: None,
            platform_endpoint: None,
            accept_identity: None,
            authority_tls_ca_file: None,
            authority_tls_server_name: None,
            tls_ca_file: None,
            credential_cert: None,
            credential_chain: None,
            credential_key: None,
            tls_server_name: None,
            tls_skip_verify: false,
        }
    }

    fn args() -> CheckArgs {
        CheckArgs {
            file: None,
            tenant: None,
            zone: None,
            ledger: None,
            profile: None,
            subject: None,
            action: None,
            resource: None,
            context: None,
            ignore_workspace: false,
        }
    }

    #[test]
    fn the_flag_form_builds_the_documented_payload() {
        let mut asked = args();
        asked.subject = Some("user:alice".to_owned());
        asked.action = Some("read".to_owned());
        asked.resource = Some("document:budget".to_owned());
        asked.context = Some(r#"{"time": "2026-08-24T10:00:00Z"}"#.to_owned());

        let payload = document(&globals(), &asked)
            .map_err(|failure| failure.message)
            .expect("the flags describe a request");
        assert_eq!(payload["subject"]["type"], "user");
        assert_eq!(payload["subject"]["id"], "alice");
        assert_eq!(payload["action"]["name"], "read");
        assert_eq!(payload["resource"]["type"], "document");
        assert_eq!(payload["context"]["time"], "2026-08-24T10:00:00Z");
    }

    #[test]
    fn a_half_written_flag_is_refused_with_the_shape_it_wanted() {
        let mut asked = args();
        asked.subject = Some("alice".to_owned());
        asked.action = Some("read".to_owned());
        asked.resource = Some("document:budget".to_owned());

        let refused = document(&globals(), &asked)
            .err()
            .map(|failure| failure.message)
            .expect("`alice` is not `type:id`");
        assert!(refused.contains("type:id"), "{refused}");
    }

    #[test]
    fn the_workspace_overrides_the_document_and_ignore_workspace_does_not() {
        let mut payload = serde_json::json!({
            "zone": "from-file", "ledger": "from-file",
            "subject": {"type": "user", "id": "alice"}
        });
        let workspace = target::Target {
            endpoint: "http://127.0.0.1:7443".to_owned(),
            identifier: permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/default",
            )
            .expect("an identifier"),
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: Some("acme".to_owned()),
            ledger: Some("main-ledger".to_owned()),
            ids: None,
            origin: "workspace",
        };
        apply_store(&mut payload, &workspace)
            .map_err(|failure| failure.message)
            .expect("the store is named");
        assert_eq!(payload["zone"], "acme");
        assert_eq!(payload["ledger"], "main-ledger");
        assert_eq!(
            payload["tenant"], "platform",
            "the store's tenant goes with it"
        );

        let mut untouched = serde_json::json!({"zone": "from-file", "ledger": "from-file"});
        let ignored = target::Target {
            endpoint: "http://127.0.0.1:7443".to_owned(),
            identifier: permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/default",
            )
            .expect("an identifier"),
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: None,
            ledger: None,
            ids: None,
            origin: "payload",
        };
        apply_store(&mut untouched, &ignored)
            .map_err(|failure| failure.message)
            .expect("the document names its own");
        assert_eq!(untouched["zone"], "from-file");
        assert!(
            untouched.get("tenant").is_none(),
            "the document's own tenant, absent, is `platform`'s"
        );
    }

    /// CL CLI (`check`: `--tenant` beside `--zone`): the tenant the flags name goes with the zone,
    /// so the zone is looked for among that tenant's alone.
    #[test]
    fn the_tenant_beside_the_zone_names_the_store() {
        let theirs =
            permguard_core::identifier::Tenant::parse("2000000000000077").expect("a tenant");
        let mut payload = serde_json::json!({"tenant": "platform", "zone": "z", "ledger": "l"});
        let flags = target::Target {
            endpoint: "http://127.0.0.1:7443".to_owned(),
            identifier: permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/default",
            )
            .expect("an identifier"),
            tenant: theirs,
            zone: Some("delivery".to_owned()),
            ledger: Some("release".to_owned()),
            ids: None,
            origin: "flag",
        };
        apply_store(&mut payload, &flags)
            .map_err(|failure| failure.message)
            .expect("the store is named");
        assert_eq!(
            (&payload["tenant"], &payload["zone"], &payload["ledger"]),
            (
                &serde_json::json!("2000000000000077"),
                &serde_json::json!("delivery"),
                &serde_json::json!("release")
            )
        );
        assert_eq!(store_of(&payload), "2000000000000077/delivery/release");
    }

    /// BUG-0007: a workspace's ledger is asked by its ids, so a rename keeps answering from it and
    /// a new ledger under the old name never does.
    #[test]
    fn a_workspace_asks_its_ledger_by_identity() {
        let mut payload = serde_json::json!({"subject": {"type": "user", "id": "alice"}});
        let workspace = target::Target {
            endpoint: "http://127.0.0.1:7443".to_owned(),
            identifier: permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/default",
            )
            .expect("an identifier"),
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: Some("wsz".to_owned()),
            ledger: Some("ren1".to_owned()),
            ids: Some((
                ZoneId::from_bytes([0xb1; 16]),
                LedgerId::from_bytes([0xc3; 16]),
            )),
            origin: "workspace",
        };
        apply_store(&mut payload, &workspace)
            .map_err(|failure| failure.message)
            .expect("the store is named");
        assert_eq!(payload["zone"], "b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1");
        assert_eq!(payload["ledger"], "c3c3c3c3-c3c3-c3c3-c3c3-c3c3c3c3c3c3");
    }

    #[test]
    fn a_request_that_names_no_store_anywhere_is_refused_before_the_round_trip() {
        let mut payload = serde_json::json!({"subject": {"type": "user", "id": "alice"}});
        let nothing = target::Target {
            endpoint: "http://127.0.0.1:7443".to_owned(),
            identifier: permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/default",
            )
            .expect("an identifier"),
            tenant: permguard_core::identifier::Tenant::Platform,
            zone: None,
            ledger: None,
            ids: None,
            origin: "payload",
        };

        let refused = apply_store(&mut payload, &nothing)
            .err()
            .map(|failure| failure.message)
            .expect("there is no default store");
        assert!(refused.contains("--zone"), "{refused}");
    }
}
