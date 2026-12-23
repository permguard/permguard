// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard platform show` (`req1-iam-community.md` Platform Plane): the Platform Plane's
//! document, read without a token, under `auth.client.platform_anchor` only from a server proved to
//! be `auth.client.platform`.

use std::process::ExitCode;

use serde::Serialize;

use crate::args::{Globals, PlatformAction};
use crate::failure::Failure;
use crate::output::Report;
use crate::trace::Trace;

/// The document, as `show` prints it: what the Platform Plane publishes, its digest included.
#[derive(Serialize)]
struct Shown(serde_json::Value);

impl Report for Shown {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let text = |value: &serde_json::Value| value.as_str().unwrap_or_default().to_owned();
        let document = &self.0;
        writeln!(out, "platform:   {}", text(&document["platform"]))?;
        // The Identity Sources that prove the partition's Hosts and Planes, by name and kind.
        let sources: Vec<String> = document["infrastructure"]["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|source| format!("{} ({})", text(&source["name"]), text(&source["kind"])))
            .collect();
        writeln!(out, "sources:    {}", sources.join(", "))?;
        writeln!(
            out,
            "authority:  {}",
            text(&document["authority"]["identifier"])
        )?;
        writeln!(out, "  url:      {}", text(&document["authority"]["url"]))?;
        writeln!(
            out,
            "  issuer:   {}",
            text(&document["authority"]["issuer"])
        )?;
        for kind in ["audit", "inventory"] {
            writeln!(
                out,
                "{kind}:{:<w$}{}",
                "",
                text(&document[kind]["identifier"]),
                w = 10 - kind.len()
            )?;
            writeln!(out, "  peer:     {}", text(&document[kind]["peer"]))?;
            writeln!(out, "  url:      {}", text(&document[kind]["url"]))?;
            for before in document[kind]["history"].as_array().into_iter().flatten() {
                writeln!(
                    out,
                    "  before:   {} at {}, read only",
                    text(&before["identifier"]),
                    text(&before["url"])
                )?;
            }
        }
        writeln!(out, "digest:     {}", text(&document["digest"]))
    }
}

/// `permguard platform …`.
pub fn platform_command(
    globals: &Globals,
    action: PlatformAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    match action {
        PlatformAction::Show => show(globals, trace),
    }
}

fn show(globals: &Globals, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let (record, _) = crate::platform::read(globals, &store, trace)?.ok_or_else(|| {
        Failure::usage(
            "no Platform Plane is configured: pass --platform-endpoint or --platform, or set \
             auth.client.platform_endpoint or auth.client.platform",
        )
    })?;
    let document =
        permguard_host::platform::document::encode(&record).map_err(Failure::internal)?;
    let value: serde_json::Value = serde_json::from_slice(&document)
        .map_err(|error| Failure::internal(format!("the document read: {error}")))?;
    crate::output::emit(&Shown(value), globals.output)
        .map_err(|error| Failure::internal(error.to_string()))?;
    Ok(ExitCode::SUCCESS)
}
