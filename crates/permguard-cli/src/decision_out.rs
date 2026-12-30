// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What `permguard decisions` prints, in the CLI's one output contract.
//!
//! One struct per answer, `Serialize` plus a terminal rendering, so
//! `-o terminal`, `-o json` and `-o yaml` all come from the same data and none
//! of them can drift from the others.
//!
//! The terminal rendering speaks the product's change dialect: `+` for a
//! permit, `-` for a deny, identifiers in their own colour, chrome dim, and
//! one bold summary line stating the outcome. A person scanning a page of
//! decisions is looking for the denies, and they are the red ones.

use std::io::{self, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::decisions::INDETERMINATE;
pub use crate::decisions::{DecisionsReport, outcome_of};

use crate::output::Report;
use crate::style;

/// What `decisions export` writes (WP-6.3b, owner decision of 2026-10-20): a self-contained
/// archive `decisions verify --file` checks offline, records, envelopes and inclusion paths with
/// the scope they were read under, in the format `permguard.decisions.export.v1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionArchive {
    pub format: String,
    pub scope_binding: DecisionArchiveScope,
    pub summary: DecisionArchiveSummary,
    pub records: Vec<Value>,
    pub envelopes: Vec<Value>,
    pub inclusion: Vec<Value>,
    /// The page as the terminal shows it; never written to the archive.
    #[serde(skip)]
    pub report: Option<DecisionsReport>,
}

/// The scope an archive's records were read under, which decides how they are proved: a producer
/// stream by its chain, a tenant view by its inclusion paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DecisionArchiveScope {
    /// One ledger's records, of the zone of `tenant`.
    Tenant {
        tenant: String,
        zone: String,
        ledger: String,
    },
    /// One producer run, looked for among the runs of `tenant`.
    Stream {
        tenant: String,
        pdp: String,
        instance: String,
    },
}

/// Where an export stopped, and whether it reached the end of its snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionArchiveSummary {
    pub next: String,
    pub more: bool,
    pub truncated: bool,
}

impl Report for DecisionArchive {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        match &self.report {
            Some(report) => report.render_terminal(out),
            None => writeln!(
                out,
                "  {} records archived as {}",
                self.records.len(),
                self.format
            ),
        }
    }
}

impl Report for DecisionsReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out)?;
        writeln!(
            out,
            "  {} {}",
            style::dim("scope   "),
            style::id(&self.scope)
        )?;
        writeln!(out)?;

        for event in &self.events {
            writeln!(
                out,
                "  {} {:>6}  {}  {}",
                style::dim("~"),
                event.seq,
                style::dim(&event.kind),
                event.detail
            )?;
        }

        for line in &self.decisions {
            let symbol = if line.decision {
                style::create("+")
            } else if line.outcome == INDETERMINATE {
                style::modify("!")
            } else {
                style::delete("-")
            };
            writeln!(
                out,
                "  {symbol} {:>6}  {}  {} {} {}",
                line.seq,
                style::dim(&line.at),
                style::id(&line.subject),
                line.action,
                style::id(&line.resource),
            )?;
            writeln!(
                out,
                "         {} {} {}",
                style::dim("at commit"),
                style::id(short(&line.commit)),
                style::dim(&format!("[{} µs]", line.latency_us))
            )?;
            if !line.member_name.is_empty() {
                writeln!(
                    out,
                    "         {} {} {} {} {}",
                    style::dim("by"),
                    style::id(&line.member_name),
                    style::dim(short(&line.member)),
                    style::dim("run"),
                    style::id(short(&line.instance))
                )?;
            } else if !line.pdp.is_empty() {
                writeln!(
                    out,
                    "         {} {} {} {}",
                    style::dim("by pdp"),
                    style::id(short(&line.pdp)),
                    style::dim("run"),
                    style::id(short(&line.instance))
                )?;
            }
            if let Some(keys) = &line.keys {
                render_keys(out, "         ", keys)?;
            }
            for policy in &line.policies {
                writeln!(
                    out,
                    "         {} {}",
                    style::dim("policy"),
                    style::id(policy)
                )?;
            }
            for name in &line.absent_inputs {
                writeln!(
                    out,
                    "         {} {}",
                    style::dim("without input"),
                    style::id(name)
                )?;
            }
            for (label, members) in [
                ("subject", &line.subject_properties),
                ("resource", &line.resource_properties),
                ("context", &line.context),
            ] {
                for (name, value) in members
                    .as_ref()
                    .and_then(Value::as_object)
                    .into_iter()
                    .flatten()
                {
                    writeln!(
                        out,
                        "         {} {} = {}",
                        style::dim(label),
                        style::id(name),
                        value
                    )?;
                }
            }
        }

        if let Some(verified) = &self.verified {
            writeln!(out)?;
            if let Some(intact) = verified.chain {
                let chain = if intact {
                    style::create("intact")
                } else {
                    style::delete("BROKEN")
                };
                writeln!(out, "  {} {chain}", style::dim("chain      "))?;
                if let Some(detail) = &verified.chain_detail {
                    writeln!(out, "  {} {detail}", style::dim("           "))?;
                }
            }
            if let Some(included) = verified.included {
                let missing = verified.not_included.unwrap_or_default();
                let inclusion = if missing == 0 {
                    style::create(&format!("{included} record(s) proven in a signed batch"))
                } else {
                    style::delete(&format!("{missing} record(s) NOT accounted for"))
                };
                writeln!(out, "  {} {inclusion}", style::dim("inclusion  "))?;
            }
            let signatures = if verified.signatures_checked {
                let mut said = format!(
                    "{} verified, {} failed",
                    verified.signatures, verified.signatures_failed
                );
                if verified.signatures_unkeyed > 0 {
                    said.push_str(&format!(
                        ", {} by a key not given",
                        verified.signatures_unkeyed
                    ));
                }
                said
            } else {
                // Said out loud, because "verified" that quietly skipped the
                // signatures is worse than no verification at all.
                "not checked — pass --keys with the producer's published key set".to_owned()
            };
            writeln!(out, "  {} {signatures}", style::dim("signatures "))?;
            // Each record it could not account for, and why (BUG-0141, BUG-0143, BUG-0114).
            for refused in &verified.refused {
                writeln!(out, "  {} {refused}", style::dim("           "))?;
            }
            // A batch a revoked key signed: a failure after its compromise, a note before it
            // (BUG-0165, BUG-0166).
            for compromised in &verified.compromised {
                writeln!(
                    out,
                    "  {} {}",
                    style::dim("revoked    "),
                    style::delete(compromised)
                )?;
            }
            for note in &verified.notes {
                writeln!(out, "  {} {note}", style::dim("note       "))?;
            }
            // Held twice, said and not dropped (BUG-0408).
            for duplicate in &verified.duplicated {
                writeln!(out, "  {} {duplicate}", style::dim("duplicate  "))?;
            }
        }

        writeln!(out)?;
        let indeterminate = self
            .decisions
            .iter()
            .filter(|line| line.outcome == INDETERMINATE)
            .count();
        let permitted = self.decisions.iter().filter(|line| line.decision).count();
        let counts = format!(
            "{} decision(s), {permitted} permitted, {} denied, {indeterminate} indeterminate.",
            self.decisions.len(),
            self.decisions.len() - permitted - indeterminate,
        );
        writeln!(out, "{}", style::bold(&counts))?;
        if self.more {
            writeln!(
                out,
                "{}",
                style::dim(&format!("More held. Resume with --from {}", self.next))
            )?;
        }

        Ok(())
    }
}

/// One decision, in full.
#[derive(Debug, Clone, Serialize)]
pub struct DecisionReport {
    /// The record, verbatim: what the producer signed, not a rendering of it.
    pub record: Value,
    /// The keys its governing marker names, when the read held the marker (BUG-0344).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<crate::decisions::RunKeys>,
}

/// Which key signed which stretch of one producer stream.
#[derive(Debug, Clone, Serialize)]
pub struct DecisionSignersReport {
    pub scope: String,
    /// The signers document as the server rendered it: `{"acked": …, "spans": […]}`.
    pub document: Value,
}

impl Report for DecisionSignersReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out)?;
        writeln!(
            out,
            "  {} {}  {} {}",
            style::dim("stream"),
            style::id(&self.scope),
            style::dim("acked"),
            self.document
                .get("acked")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        )?;

        let spans = self
            .document
            .get("spans")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if spans.is_empty() {
            writeln!(out)?;
            writeln!(out, "  {}", style::dim("nothing has been signed yet"))?;
            writeln!(out)?;

            return Ok(());
        }
        for span in &spans {
            writeln!(
                out,
                "    {} {:>12}  {}",
                style::dim("from"),
                span.get("from").and_then(Value::as_u64).unwrap_or(0),
                style::id(span.get("kid").and_then(Value::as_str).unwrap_or_default())
            )?;
        }
        writeln!(out)?;
        writeln!(
            out,
            "  {}",
            style::dim("the public keys ride in the JSON output: -o json")
        )?;
        writeln!(out)?;

        Ok(())
    }
}

/// The keys a run's marker names, one line each, indented by `indent` (BUG-0344).
fn render_keys(
    out: &mut dyn Write,
    indent: &str,
    keys: &crate::decisions::RunKeys,
) -> io::Result<()> {
    for (label, key) in [
        ("commitment key", &keys.commitments),
        ("pseudonym key ", &keys.pseudonyms),
    ] {
        if let Some(key) = key {
            writeln!(
                out,
                "{indent}{} {}",
                style::dim(label),
                style::id(&key.short())
            )?;
        }
    }
    Ok(())
}

impl Report for DecisionReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let field = |name: &str| {
            self.record
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let outcome = outcome_of(&self.record);
        let verdict = match outcome.as_str() {
            "permit" => style::create("PERMIT"),
            INDETERMINATE => style::modify("INDETERMINATE"),
            _ => style::delete("DENY"),
        };

        writeln!(out)?;
        writeln!(out, "  {} {verdict}", style::dim("decision"))?;
        // What made it indeterminate, by code: never a policy, so never a deny.
        if let Some(causes) = self.record.get("causes").and_then(Value::as_array) {
            let causes: Vec<&str> = causes.iter().filter_map(Value::as_str).collect();
            writeln!(out, "  {} {}", style::dim("causes  "), causes.join(", "))?;
        }
        writeln!(
            out,
            "  {} {}",
            style::dim("id      "),
            style::id(&field("id"))
        )?;
        writeln!(out, "  {} {}", style::dim("at      "), field("at"))?;
        if let Some(keys) = &self.keys {
            render_keys(out, "  ", keys)?;
        }

        let store = self.record.get("store").cloned().unwrap_or(Value::Null);
        let store_field = |name: &str| {
            store
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        writeln!(
            out,
            "  {} {}",
            style::dim("ledger  "),
            style::id(&format!(
                "{}/{}",
                store_field("zone"),
                store_field("ledger")
            ))
        )?;
        writeln!(
            out,
            "  {} {} {}",
            style::dim("commit  "),
            style::id(&store_field("commit")),
            style::dim(&format!(
                "[counter {}]",
                store.get("counter").and_then(Value::as_u64).unwrap_or(0)
            ))
        )?;

        for (label, member) in [("subject ", "subject"), ("resource", "resource")] {
            if let Some(party) = self.record.get(member) {
                let text = format!(
                    "{}:{}",
                    party
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    party.get("id").and_then(Value::as_str).unwrap_or_default()
                );
                writeln!(out, "  {} {}", style::dim(label), style::id(&text))?;
            }
        }
        if let Some(action) = self
            .record
            .get("action")
            .and_then(|action| action.get("name"))
        {
            writeln!(
                out,
                "  {} {}",
                style::dim("action  "),
                action.as_str().unwrap_or_default()
            )?;
        }
        for policy in self
            .record
            .get("policies")
            .and_then(Value::as_array)
            .unwrap_or(&Vec::new())
        {
            writeln!(
                out,
                "    {} {}",
                style::dim("policy"),
                style::id(policy.as_str().unwrap_or_default())
            )?;
        }

        writeln!(out)?;
        writeln!(
            out,
            "{}",
            style::bold(match outcome.as_str() {
                "permit" => "Permitted.",
                INDETERMINATE => "Not evaluated: refused, and not by a policy.",
                _ => "Denied.",
            })
        )?;

        Ok(())
    }
}

/// The first twelve characters of a digest — enough to recognise, short enough
/// to read in a column.
fn short(digest: &str) -> &str {
    let end = digest.len().min(19);

    &digest[..end]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use serde_json::json;

    /// The report as plain text, ANSI sequences stripped: the wording, never the paint.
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

    use crate::decisions::DecisionLine;

    fn line(seq: u64, decision: bool, outcome: &str) -> DecisionLine {
        DecisionLine {
            member: String::new(),
            member_name: String::new(),
            keys: None,
            seq,
            at: "2026-10-03T10:00:00Z".to_owned(),
            decision,
            outcome: outcome.to_owned(),
            subject: "User::pseudo".to_owned(),
            action: "read".to_owned(),
            resource: "Document::budget".to_owned(),
            commit: "sha256:ec1773bf".to_owned(),
            policies: Vec::new(),
            absent_inputs: Vec::new(),
            context: None,
            subject_properties: None,
            resource_properties: None,
            context_commitment: None,
            id: format!("id-{seq}"),
            latency_us: 1,
            pdp: "01a1dc5e77c8729483c24f91393b5c22".to_owned(),
            instance: "run-1".to_owned(),
        }
    }

    /// A line names the data plane that answered and its run, read from the record's stream.
    #[test]
    fn a_line_names_the_data_plane_that_answered() {
        let record_named = json!({
            "kind": "decision", "seq": 4, "at": "2026-11-15T10:00:00Z", "decision": true,
            "stream": {"id": "01a1dc5e77c8729483c24f91393b5c22", "instance": "run-7"},
            "subject": {"type": "User", "id": "u"}, "action": {"name": "read"},
            "resource": {"type": "Doc", "id": "d"}, "store": {"commit": "sha256:aa"},
            "policies": [], "id": "x", "latency_us": 3,
        });
        let report = crate::decisions::report(
            &permguard_client::decisions::ReadScope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "z".to_owned(),
                ledger: "l".to_owned(),
            },
            crate::decisions::Page {
                records: vec![record_named.clone()],
                ..Default::default()
            },
            &crate::decisions::Filter::default(),
            None,
        );
        assert_eq!(report.decisions[0].pdp, "01a1dc5e77c8729483c24f91393b5c22");
        assert_eq!(report.decisions[0].instance, "run-7");
        assert_eq!(
            report.decisions[0].member, "",
            "no member named, none claimed"
        );
        let mut out = Vec::new();
        report.render_terminal(&mut out).expect("renders");
        assert!(String::from_utf8_lossy(&out).contains("by pdp"));
        // The server named the member: the line carries it, and the terminal says the name.
        let named = crate::decisions::report(
            &permguard_client::decisions::ReadScope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "z".to_owned(),
                ledger: "l".to_owned(),
            },
            crate::decisions::Page {
                records: vec![record_named.clone()],
                members: [(
                    "01a1dc5e77c8729483c24f91393b5c22".to_owned(),
                    permguard_client::decisions::MemberName {
                        member_id: permguard_core::identifier::HostId::parse_hyphenated(
                            "01a1b9de-8738-736e-9fff-609509b3fcbb",
                        )
                        .expect("an id"),
                        name: "lab-a".to_owned(),
                    },
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            },
            &crate::decisions::Filter::default(),
            None,
        );
        assert_eq!(
            named.decisions[0].member,
            "01a1b9de-8738-736e-9fff-609509b3fcbb"
        );
        assert_eq!(named.decisions[0].member_name, "lab-a");
        let mut out = Vec::new();
        named.render_terminal(&mut out).expect("renders");
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("lab-a") && !text.contains("by pdp"), "{text}");
    }

    /// BUG-0344: `decisions list` and `get` name, beside each decision, the keys of the marker
    /// that governs it, the last of its run at or before it, in the terminal and in JSON: a run
    /// marked again under another key names each decision by its own, and a run marked before
    /// fingerprints by its version alone.
    #[test]
    fn a_decision_is_named_by_the_keys_of_its_governing_marker() {
        let marker = |run: &str, seq: u64, fingerprint: Option<&str>| {
            let mut marker = json!({
                "kind": "marker", "seq": seq, "stream": {"id": "01".repeat(16), "instance": run},
                "commitments": {"alg": "HMAC-SHA256", "key_version": "v1"},
            });
            if let Some(fingerprint) = fingerprint {
                marker["commitments"]["key_fingerprint"] = json!(format!("c{fingerprint}"));
                marker["pseudonyms"] = json!({
                    "alg": "HMAC-SHA256", "key_version": "v1",
                    "key_fingerprint": format!("p{fingerprint}"),
                });
            }
            marker
        };
        let decision = |run: &str, seq: u64| {
            json!({
                "kind": "decision", "seq": seq, "at": "2026-11-15T10:00:00Z", "decision": true,
                "stream": {"id": "01".repeat(16), "instance": run},
                "subject": {"type": "User", "id": "v1:9f2c"}, "action": {"name": "read"},
                "resource": {"type": "Doc", "id": "d"}, "store": {"commit": "sha256:aa"},
                "policies": [], "id": format!("{run}-{seq}"), "latency_us": 3,
            })
        };
        let records = vec![
            marker("run-1", 1, Some("1")),
            decision("run-1", 2),
            marker("run-1", 3, Some("2")),
            decision("run-1", 4),
            marker("run-0", 1, None),
            decision("run-0", 2),
        ];
        let report = crate::decisions::report(
            &permguard_client::decisions::ReadScope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "z".to_owned(),
                ledger: "l".to_owned(),
            },
            crate::decisions::Page {
                records: records.clone(),
                ..Default::default()
            },
            &crate::decisions::Filter::default(),
            None,
        );
        let named = |at: usize| {
            let keys = report.decisions[at].keys.clone().expect("named");
            (
                keys.commitments.and_then(|key| key.fingerprint),
                keys.pseudonyms.map(|key| (key.version, key.fingerprint)),
            )
        };
        assert_eq!(
            named(0),
            (
                Some("c1".to_owned()),
                Some(("v1".to_owned(), Some("p1".to_owned())))
            )
        );
        assert_eq!(
            named(1),
            (
                Some("c2".to_owned()),
                Some(("v1".to_owned(), Some("p2".to_owned())))
            ),
            "marked again: the later marker governs what follows it only"
        );
        assert_eq!(named(2), (None, None), "a marker written before");

        let json = serde_json::to_value(&report).expect("JSON");
        assert_eq!(
            json["decisions"][1]["keys"]["pseudonyms"],
            json!({"version": "v1", "fingerprint": "p2"})
        );
        assert_eq!(
            json["decisions"][1]["keys"]["commitments"],
            json!({"version": "v1", "fingerprint": "c2"})
        );
        assert_eq!(
            json["decisions"][2]["keys"]["commitments"],
            json!({"version": "v1"})
        );
        let text = terminal(&report);
        assert!(text.contains("pseudonym key  v1 p1"), "{text}");
        assert!(text.contains("commitment key v1 c2"), "{text}");

        // `get`: the markers read on the way govern the decision found.
        let mut keys = crate::decisions::MarkerKeys::default();
        keys.extend(&records[..2]);
        keys.extend(&records[2..]);
        let got = DecisionReport {
            record: records[3].clone(),
            keys: keys.governing(&records[3]),
        };
        let json = serde_json::to_value(&got).expect("JSON");
        assert_eq!(json["keys"]["pseudonyms"]["fingerprint"], "p2");
        assert_eq!(json["record"]["id"], "run-1-4");
        let text = terminal(&got);
        assert!(text.contains("pseudonym key  v1 p2"), "{text}");
        assert!(!text.contains("p1"), "{text}");
        assert!(
            keys.governing(&decision("run-9", 2)).is_none(),
            "no marker read, none named"
        );
    }

    /// A record's outcome is its `outcome`, and a record written before the member existed reads
    /// as its `decision` says.
    #[test]
    fn the_outcome_is_the_member_or_the_decision_of_a_record_before_it() {
        assert_eq!(
            outcome_of(&json!({"decision": false, "outcome": "indeterminate"})),
            "indeterminate"
        );
        assert_eq!(outcome_of(&json!({"decision": true})), "permit");
        assert_eq!(outcome_of(&json!({"decision": false})), "deny");
    }

    /// `--decision deny` keeps what a policy refused or nothing permitted, never an evaluation
    /// that failed; `--decision indeterminate` keeps exactly that.
    #[test]
    fn the_filter_never_counts_an_indeterminate_decision_as_a_deny() {
        use crate::args::Decision;
        use crate::decisions::Outcome;

        // The flag's value, as the command hands it to the library.
        let admits = |decision: Decision, outcome: &str| Outcome::from(decision).admits(outcome);

        for (outcome, permit, deny, indeterminate) in [
            ("permit", true, false, false),
            ("deny", false, true, false),
            ("deny_by_default", false, true, false),
            ("indeterminate", false, false, true),
        ] {
            assert_eq!(admits(Decision::Permit, outcome), permit, "{outcome}");
            assert_eq!(admits(Decision::Deny, outcome), deny, "{outcome}");
            assert_eq!(
                admits(Decision::Indeterminate, outcome),
                indeterminate,
                "{outcome}"
            );
        }
    }

    /// An indeterminate record is shown and counted as what it is, not as a deny.
    #[test]
    fn an_indeterminate_decision_is_shown_and_counted_apart_from_a_deny() {
        let listed = terminal(&DecisionsReport {
            scope: "acme/main-ledger".to_owned(),
            decisions: vec![
                line(1, true, "permit"),
                line(2, false, "deny"),
                line(3, false, "indeterminate"),
            ],
            events: Vec::new(),
            next: "3".to_owned(),
            more: false,
            verified: None,
        });
        assert!(
            listed.contains("3 decision(s), 1 permitted, 1 denied, 1 indeterminate."),
            "{listed}"
        );
        assert!(
            listed.contains("  ! "),
            "the indeterminate line is marked apart: {listed}"
        );

        let shown = terminal(&DecisionReport {
            record: json!({
                "decision": false,
                "outcome": "indeterminate",
                "causes": ["evaluation_deadline_exceeded", "evaluation_failed"],
                "reason": {"code": "evaluation_indeterminate"},
            }),
            keys: None,
        });
        assert!(shown.contains("INDETERMINATE"), "{shown}");
        assert!(!shown.contains("DENY"), "{shown}");
        assert!(
            shown.contains("evaluation_deadline_exceeded, evaluation_failed"),
            "the causes, by code: {shown}"
        );
    }

    /// A record's context reaches the report: the members the data plane wrote in clear, and the
    /// commitment over the whole context, each only when the record carries it.
    #[test]
    fn the_report_carries_the_recorded_context_and_its_commitment() {
        use crate::decisions::{Filter, Page, report};
        use permguard_client::decisions::ReadScope;

        let decision = |seq: u64, extra: Value| {
            let mut record = json!({
                "kind": "decision", "seq": seq, "at": "2026-10-03T10:00:00Z",
                "decision": true, "outcome": "permit",
            });
            for (key, value) in extra.as_object().expect("an object") {
                record[key] = value.clone();
            }
            record
        };
        let built = report(
            &ReadScope::Tenant {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone: "acme".to_owned(),
                ledger: "main-ledger".to_owned(),
            },
            Page {
                records: vec![
                    decision(
                        1,
                        json!({
                            "context": {"ip": "10.0.0.1"}, "inputs": {"context": "hmac:ab"},
                            "subject": {"type": "User", "id": "p", "properties": {"department": "ops"}},
                            "resource": {"type": "Doc", "id": "d", "properties": {}},
                        }),
                    ),
                    decision(2, json!({"context": {}, "inputs": {"context": "hmac:cd"}})),
                    decision(3, json!({})),
                ],
                ..Page::default()
            },
            &Filter::default(),
            None,
        );
        let [first, second, third] = &built.decisions[..] else {
            panic!("three decisions: {built:?}");
        };
        assert_eq!(first.context, Some(json!({"ip": "10.0.0.1"})));
        assert_eq!(first.context_commitment.as_deref(), Some("hmac:ab"));
        assert_eq!(first.subject_properties, Some(json!({"department": "ops"})));
        assert_eq!(
            first.resource_properties, None,
            "an empty object says nothing"
        );
        assert_eq!(second.context, None, "an empty object says nothing");
        assert_eq!(second.context_commitment.as_deref(), Some("hmac:cd"));
        assert_eq!((&third.context, &third.context_commitment), (&None, &None));

        let json = serde_json::to_value(third).expect("serialises");
        assert!(json.get("context").is_none() && json.get("context_commitment").is_none());
        assert!(
            json.get("subject_properties").is_none() && json.get("resource_properties").is_none()
        );
        assert!(
            terminal(&built).contains("context ip = \"10.0.0.1\"")
                && terminal(&built).contains("subject department = \"ops\""),
            "{}",
            terminal(&built)
        );
    }
}
