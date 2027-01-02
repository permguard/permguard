// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What `permguard authority …` prints, in the CLI's one output contract (`req1-iam-community.md`
//! Manage identities and permissions, Register the CA as an Identity Source, Register an `oidc`
//! issuer as an Identity Source, CLI).
//!
//! | Answer                      | Terminal                                                                 |
//! | --------------------------- | ------------------------------------------------------------------------ |
//! | a list by tenant            | `TENANT <tenant>  REVISION <n>`, then a table, `NAME` then `TYPE` first, `-` for none; each overlap the listing answered a `warning:` on the error stream |
//! | one identity or source      | `label:  value` lines, a list continued under its value; a source's `refused:` line the last bundle the fetcher read and did not keep |
//! | a change of one             | `<what> <name> <verb>; revision <n>; tokens revoked: <m>`                |
//! | an `oidc` source's create or update | the same, then `jwks fresh: <n> keys, fetched …, serves until …` or why none was read; a create names no tokens revoked |
//! | an attach                   | `identity:`, `resource:`, `assignments:`, `operations:`, `revision:`, `revoked:` |
//! | a removal or an apply       | one line a change, `+`, `~` or `-`, then the outcome, or `nothing applied (--dry-run)` |
//! | an export                   | nothing: the file is the answer                                          |
//!
//! `-o json` and `-o yaml` print the Authority Plane's answer itself, members in name order, as
//! they always did: [`Shown`] keeps it beside the view the terminal lays out. No answer carries a
//! credential, so nothing here prints one; every text a server wrote is shown escaped.

use std::io::{self, Write};

use permguard_authority_contract::management::{
    AssignmentList, AttachAnswer, Destination, Explained, Holder, IdentitiesAnswer, Identity,
    IdentityAnswer, IdentitySource, IdentitySourceAnswer, IdentitySourceGot, IdentitySourceOverlap,
    IdentitySourcesApplied, Jwks, ManagementAnswer, Permission, Plan, TenantIdentities,
    TenantIdentitySource, Token, TokenRevoked,
};
use permguard_authority_contract::revocations::{HostRevoked, RevocationView};
use serde::Serialize;
use serde_json::Value;

use crate::failure::Failure;
use crate::output::{Report, printable};

/// The terminal's rendering of one answer.
pub(crate) trait Terminal {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()>;
}

/// An answer: the Authority Plane's JSON, as `-o json` and `-o yaml` print it, and the view the
/// terminal lays out from the same answer.
#[derive(Serialize)]
#[serde(transparent)]
pub(crate) struct Shown<T> {
    json: Value,
    #[serde(skip)]
    view: T,
}

impl<T> Shown<T> {
    /// `answer` printed as it is by `-o json`, `view` in the terminal.
    pub(crate) fn new(answer: &impl Serialize, view: T) -> Result<Self, Failure> {
        let json = serde_json::to_value(answer).map_err(|error| {
            Failure::internal(format!("rendering the Authority Plane's answer: {error}"))
        })?;
        Ok(Self { json, view })
    }
}

impl<T: Terminal> Report for Shown<T> {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        self.view.terminal(out)
    }
}

// ---- Layout ------------------------------------------------------------------------------------

/// The width of the labels of an identity's lines, `assignments:` and two spaces.
const IDENTITY_LABELS: usize = 14;
/// The width of the labels of a source's lines, `max_lifetime:` and two spaces.
const SOURCE_LABELS: usize = 15;
/// The width of the labels of the other lines.
pub(crate) const LABELS: usize = 13;

/// `label:` padded to `width`, then `value`.
pub(crate) fn field(out: &mut dyn Write, width: usize, label: &str, value: &str) -> io::Result<()> {
    let label = format!("{label}:");
    writeln!(out, "{label:<width$}{}", printable(value))
}

/// `values` under `label`, one a line, each further one under the first; `none` when empty.
fn fields(out: &mut dyn Write, width: usize, label: &str, values: &[String]) -> io::Result<()> {
    let Some((first, rest)) = values.split_first() else {
        return field(out, width, label, "none");
    };
    field(out, width, label, first)?;
    for value in rest {
        writeln!(out, "{:width$}{}", "", printable(value))?;
    }
    Ok(())
}

/// Rows in columns two spaces apart, each column as wide as its widest cell; nothing trails a line.
fn table(out: &mut dyn Write, rows: &[Vec<String>]) -> io::Result<()> {
    for line in laid_out(rows) {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// The lines of [`table`].
fn laid_out(rows: &[Vec<String>]) -> Vec<String> {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            row.iter()
                .map(|cell| printable(cell).into_owned())
                .collect()
        })
        .collect();
    let mut widths: Vec<usize> = Vec::new();
    for row in &rows {
        for (column, cell) in row.iter().enumerate() {
            let width = cell.chars().count();
            match widths.get_mut(column) {
                Some(widest) => *widest = (*widest).max(width),
                None => widths.push(width),
            }
        }
    }
    rows.iter()
        .map(|row| {
            let mut line = String::new();
            for (column, cell) in row.iter().enumerate() {
                if column > 0 {
                    line.push_str("  ");
                }
                line.push_str(cell);
                let pad = widths[column].saturating_sub(cell.chars().count());
                line.extend(std::iter::repeat_n(' ', pad));
            }
            line.trim_end().to_owned()
        })
        .collect()
}

/// The line a change ends with: what, its revision and the tokens it revoked.
fn outcome(out: &mut dyn Write, what: &str, answer: &ManagementAnswer) -> io::Result<()> {
    writeln!(
        out,
        "{}; revision {}; tokens revoked: {}",
        printable(what),
        answer.revision,
        answer.tokens_revoked
    )
}

/// Whether the change was only planned and shown, `--dry-run`.
fn dry_run(answer: &ManagementAnswer) -> bool {
    answer.state == "dry_run"
}

/// The sigil of a change: what `plan` prints for the same kind of change.
fn sigil(action: &str) -> &'static str {
    match action {
        "added" => "+",
        "removed" | "retired" => "-",
        _ => "~",
    }
}

/// `n` of `one`, plural with an `s`.
fn counted(n: u64, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

/// `items`, comma separated; `none` when there is none.
pub(crate) fn joined(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_owned()
    } else {
        items.join(", ")
    }
}

// ---- Identity Sources ----------------------------------------------------------------------

/// One tenant's sources, as `identity-sources list` reads them: its revision and its sources.
pub(crate) struct TenantSources {
    pub(crate) tenant: String,
    pub(crate) revision: u64,
    pub(crate) sources: Vec<TenantIdentitySource>,
}

/// `identity-sources list`: a table a tenant.
pub(crate) struct SourceTable(pub(crate) Vec<TenantSources>);

impl Terminal for SourceTable {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.0.is_empty() {
            return writeln!(out, "no Identity Sources");
        }
        for (index, tenant) in self.0.iter().enumerate() {
            if index > 0 {
                writeln!(out)?;
            }
            writeln!(
                out,
                "TENANT {}  REVISION {}",
                printable(&tenant.tenant),
                tenant.revision
            )?;
            if tenant.sources.is_empty() {
                writeln!(out, "no Identity Sources")?;
                continue;
            }
            let mut rows = vec![
                [
                    "NAME",
                    "TYPE",
                    "KIND",
                    "STATE",
                    "TRUST",
                    "RULES",
                    "IDENTITIES",
                ]
                .map(str::to_owned)
                .to_vec(),
            ];
            for listed in &tenant.sources {
                let source = &listed.identity_source;
                rows.push(vec![
                    source.name.clone(),
                    typed(source.r#type.as_deref()).to_owned(),
                    source.kind.clone(),
                    source.state.clone().unwrap_or_default(),
                    trust(source),
                    rules(source).map_or_else(|| "-".to_owned(), |rules| rules.to_string()),
                    listed.identities.to_string(),
                ]);
            }
            table(out, &rows)?;
        }
        Ok(())
    }
}

/// A type as a table or a view shows it: `administration` or `application`, `-` for none, a Host's
/// or a Plane's identity, or a source of a tenant named by an Account ID.
fn typed(tenant_type: Option<&str>) -> &str {
    tenant_type.unwrap_or("-")
}

/// What `identity-sources list` warns of two sources its listing answered holding together what
/// one source alone may (One CA, one source), on the error stream whatever the output, so the
/// operator disables or changes one.
pub(crate) fn overlap_warning(overlap: &IdentitySourceOverlap) -> String {
    format!(
        "the Identity Sources {} hold together what one source alone may ({}): disable or change \
         one of them",
        printable(&overlap.sources.join(" and ")),
        printable(&overlap.shared)
    )
}

/// What a source trusts, as `list` shows it: an `oidc` source's issuer, a `spiffe` source's
/// bundle endpoint, or the CA certificate an `x509` source, or a `spiffe` source's fixed root,
/// anchors on, its SHA-256 shortened.
fn trust(source: &IdentitySource) -> String {
    let text = |name: &str| source.settings.get(name).and_then(Value::as_str);
    let anchored = || {
        anchors(source)
            .first()
            .map(|fingerprint| format!("{}…", &fingerprint[..fingerprint.len().min(11)]))
    };
    match source.kind.as_str() {
        "oidc" => text("issuer").map(str::to_owned),
        "spiffe" => source
            .settings
            .get("bundle")
            .and_then(|bundle| bundle.get("url"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(anchored),
        _ => anchored(),
    }
    .unwrap_or_else(|| "-".to_owned())
}

/// The `sha256:<hex>` of each certificate a source's `anchor` holds, in its order.
fn anchors(source: &IdentitySource) -> Vec<String> {
    digests(source.settings.get("anchor"))
}

/// The `sha256:<hex>` of each certificate `anchor`, `{ pem }`, holds, in its order.
fn digests(anchor: Option<&Value>) -> Vec<String> {
    anchor
        .and_then(|anchor| anchor.get("pem"))
        .and_then(Value::as_str)
        .and_then(|pem| permguard_host_core::x509::pem_certificates(pem).ok())
        .unwrap_or_default()
        .iter()
        .map(|der| format!("sha256:{}", permguard_host_core::x509::sha256_hex(der)))
        .collect()
}

/// The number of a source's rules, `map`; `None` for a source without.
fn rules(source: &IdentitySource) -> Option<usize> {
    source
        .settings
        .get("map")
        .and_then(Value::as_array)
        .map(Vec::len)
        .filter(|rules| *rules > 0)
}

/// A setting as one line: a text as it is, anything else as compact JSON.
fn setting(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// `identity-sources get`: every setting of the source, its rules counted, an `oidc` source's
/// JWKS in force, the bundle it refused, each of its fetches that failed, and the identities that
/// admit it.
pub(crate) struct SourceView(pub(crate) IdentitySourceGot);

impl Terminal for SourceView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let got = &self.0;
        let source = &got.identity_source;
        let settings = &source.settings;
        let width = SOURCE_LABELS;
        field(out, width, "name", &source.name)?;
        field(out, width, "type", typed(source.r#type.as_deref()))?;
        field(out, width, "kind", &source.kind)?;
        field(out, width, "state", source.state.as_deref().unwrap_or("-"))?;
        let mut shown = vec!["map"];
        match source.kind.as_str() {
            "oidc" => {
                shown.extend(["issuer", "audience", "jwks", "algorithms", "claim"]);
                shown.push("max_lifetime");
                let text = |name: &str| settings.get(name).map(setting);
                field(out, width, "issuer", &text("issuer").unwrap_or_default())?;
                field(
                    out,
                    width,
                    "audience",
                    &text("audience").unwrap_or_default(),
                )?;
                let given = settings
                    .get("jwks")
                    .and_then(|jwks| jwks.get("url"))
                    .and_then(Value::as_str);
                let read = got.jwks.as_ref().and_then(|jwks| jwks.url.as_deref());
                let url = match (given, read) {
                    (Some(url), _) => url.to_owned(),
                    (None, Some(url)) => format!("from discovery: {url}"),
                    (None, None) => "from discovery".to_owned(),
                };
                field(out, width, "jwks", &url)?;
                let algorithms: Vec<String> = settings
                    .get("algorithms")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(setting)
                    .collect();
                field(out, width, "algorithms", &algorithms.join(", "))?;
                field(
                    out,
                    width,
                    "claim",
                    &text("claim").unwrap_or_else(|| "sub".to_owned()),
                )?;
                field(
                    out,
                    width,
                    "max_lifetime",
                    &text("max_lifetime").unwrap_or_else(|| "10m".to_owned()),
                )?;
                let max_age = settings
                    .get("jwks")
                    .and_then(|jwks| jwks.get("max_age"))
                    .map_or_else(|| "24h".to_owned(), setting);
                field(out, width, "max_age", &max_age)?;
                if let Some(tls) = settings.get("tls") {
                    shown.push("tls");
                    fields(out, width, "tls.anchor", &digests(tls.get("anchor")))?;
                }
            }
            "spiffe" => {
                shown.extend(["trust_domain", "bundle", "anchor"]);
                let text = |name: &str| settings.get(name).map(setting).unwrap_or_default();
                field(out, width, "trust_domain", &text("trust_domain"))?;
                if let Some(bundle) = settings.get("bundle") {
                    let mut said = bundle.get("url").map(setting).unwrap_or_default();
                    if let Some(profile) = bundle.get("profile").and_then(Value::as_str) {
                        said.push_str(&format!(", {profile}"));
                    }
                    if let Some(id) = bundle.get("endpoint_spiffe_id").and_then(Value::as_str) {
                        said.push_str(&format!(", {id}"));
                    }
                    field(out, width, "bundle", &said)?;
                    if let Some(max_age) = bundle.get("max_age") {
                        field(out, width, "max_age", &format!("{}s", setting(max_age)))?;
                    }
                } else {
                    fields(out, width, "anchor", &anchors(source))?;
                }
            }
            "x509" => {
                shown.extend(["anchor", "crl"]);
                fields(out, width, "anchor", &anchors(source))?;
                let crls: Vec<String> = match settings.get("crl") {
                    Some(Value::Array(crls)) => crls.iter().map(crl).collect(),
                    Some(one) => vec![crl(one)],
                    None => Vec::new(),
                };
                if !crls.is_empty() {
                    fields(out, width, "crl", &crls)?;
                }
            }
            _ => {}
        }
        // Every other setting, as a kind the Authority Plane's discovery declares writes it.
        for (name, value) in settings {
            if !shown.contains(&name.as_str()) {
                field(out, width, name, &setting(value))?;
            }
        }
        field(
            out,
            width,
            "rules",
            &rules(source).map_or_else(|| "-".to_owned(), |rules| rules.to_string()),
        )?;
        if let Some(jwks) = &got.jwks {
            let freshness = if jwks.fresh { "fresh" } else { "stale" };
            let keys: Vec<Vec<String>> = jwks
                .keys
                .iter()
                .map(|key| {
                    vec![
                        key.kid.clone(),
                        match &key.crv {
                            Some(crv) => format!("{} {crv}", key.kty),
                            None => key.kty.clone(),
                        },
                        thumbprint(&key.thumbprint),
                        freshness.to_owned(),
                    ]
                })
                .collect();
            fields(out, width, "keys", &laid_out(&keys))?;
            let fetched = match (jwks.fetched_at, jwks.serves_until) {
                (Some(at), Some(until)) => format!("{}, serves until {}", time(at), time(until)),
                (Some(at), None) => time(at),
                _ => "not yet".to_owned(),
            };
            field(out, width, "fetched", &fetched)?;
        }
        if let Some(refused) = &got.refused_material {
            field(
                out,
                width,
                "refused",
                &format!("{}, since {}", refused.reason, time(refused.at)),
            )?;
        }
        if !got.fetch_failed.is_empty() {
            let failed: Vec<String> = got
                .fetch_failed
                .iter()
                .map(|failed| {
                    // A reason names its address first, most often: it is said once.
                    let reason = failed
                        .reason
                        .strip_prefix(&format!("{}: ", failed.url))
                        .unwrap_or(&failed.reason);
                    format!("{}: {reason}, since {}", failed.url, time(failed.at))
                })
                .collect();
            fields(out, width, "fetch_failed", &failed)?;
        }
        field(out, width, "identities", &got.identities.to_string())
    }
}

/// A CRL entry: its URL, or `inline` for one sent within the source.
fn crl(entry: &Value) -> String {
    entry
        .get("url")
        .and_then(Value::as_str)
        .map_or_else(|| "inline".to_owned(), str::to_owned)
}

/// A key's RFC 7638 thumbprint, base64url, as `sha256:` and its first four hex digits.
fn thumbprint(thumbprint: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(thumbprint)
        .ok()
        .and_then(|digest| digest.get(..2).map(permguard_core::encoding::hex))
        .map_or_else(|| thumbprint.to_owned(), |hex| format!("sha256:{hex}…"))
}

/// Seconds since the epoch as RFC 3339.
fn time(seconds: u64) -> String {
    permguard_core::time::to_rfc3339(i64::try_from(seconds).unwrap_or(i64::MAX))
}

/// A change of one source: `identity source <name> <verb>; revision …; tokens revoked: …`.
pub(crate) struct SourceChanged {
    pub(crate) verb: &'static str,
    pub(crate) answer: IdentitySourceAnswer,
}

impl Terminal for SourceChanged {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let what = format!(
            "identity source {} {}",
            self.answer.identity_source.name, self.verb
        );
        let Some(jwks) = &self.answer.jwks else {
            return outcome(out, &what, &self.answer.answer);
        };
        // An `oidc` source's create or update: the JWKS its one fetch read, or why it read none
        // (`req1-iam-community.md` Register an `oidc` issuer as an Identity Source). A create
        // revokes no token, so its line names its JWKS in their place.
        let revoked = if self.verb == "created" {
            String::new()
        } else {
            format!("; tokens revoked: {}", self.answer.answer.tokens_revoked)
        };
        writeln!(
            out,
            "{}; revision {}{revoked}; {}",
            printable(&what),
            self.answer.answer.revision,
            jwks_read(jwks)
        )
    }
}

/// What a create or an update of an `oidc` source says of its JWKS: `jwks fresh: <n> keys,
/// fetched …, serves until …`, `stale` once it no longer serves, or `jwks not fetched yet` with
/// the reason.
fn jwks_read(jwks: &Jwks) -> String {
    if let Some(why) = &jwks.not_fetched {
        return format!("jwks not fetched yet: {}", printable(why));
    }
    let (Some(at), Some(until)) = (jwks.fetched_at, jwks.serves_until) else {
        return "jwks not fetched yet".to_owned();
    };
    let keys = match jwks.keys.len() {
        1 => "1 key".to_owned(),
        count => format!("{count} keys"),
    };
    format!(
        "jwks {}: {keys}, fetched {}, serves until {}",
        if jwks.fresh { "fresh" } else { "stale" },
        time(at),
        time(until)
    )
}

/// `identity-sources apply`: a line a source it adds, changes or retires, then its outcome.
pub(crate) struct SourcesApplied {
    pub(crate) tenant: String,
    pub(crate) applied: IdentitySourcesApplied,
}

impl Terminal for SourcesApplied {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let rows: Vec<Vec<String>> = self
            .applied
            .changes
            .iter()
            .map(|change| {
                vec![
                    format!("{} {}", sigil(&change.action), change.name),
                    change.action.clone(),
                ]
            })
            .collect();
        if rows.is_empty() && dry_run(&self.applied.answer) {
            writeln!(out, "no change")?;
        }
        table(out, &rows)?;
        if dry_run(&self.applied.answer) {
            return writeln!(out, "nothing applied (--dry-run)");
        }
        outcome(
            out,
            &format!("identity sources of {} applied", self.tenant),
            &self.applied.answer,
        )
    }
}

/// An export: the file is the answer, and the terminal prints nothing.
pub(crate) struct Exported;

impl Terminal for Exported {
    fn terminal(&self, _out: &mut dyn Write) -> io::Result<()> {
        Ok(())
    }
}

// ---- Identities ------------------------------------------------------------------------------

/// `identities list`: a table a tenant, the longest match marked.
pub(crate) struct IdentityTable(pub(crate) Vec<TenantIdentities>);

impl IdentityTable {
    /// The tenants as the pages answered them, a tenant two pages share taken once.
    pub(crate) fn of(pages: &[TenantIdentities]) -> Self {
        let mut tenants: Vec<TenantIdentities> = Vec::new();
        for page in pages {
            match tenants.last_mut() {
                Some(last) if last.tenant == page.tenant => {
                    last.identities.extend(page.identities.iter().cloned());
                }
                _ => tenants.push(page.clone()),
            }
        }
        Self(tenants)
    }
}

impl Terminal for IdentityTable {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.0.is_empty() {
            return writeln!(out, "no identities");
        }
        for (index, tenant) in self.0.iter().enumerate() {
            if index > 0 {
                writeln!(out)?;
            }
            writeln!(
                out,
                "TENANT {}  REVISION {}",
                printable(&tenant.tenant),
                tenant.revision
            )?;
            if tenant.identities.is_empty() {
                writeln!(out, "no identities")?;
                continue;
            }
            let mut rows = vec![
                [
                    "NAME",
                    "TYPE",
                    "IDENTIFIER",
                    "SOURCES",
                    "STATE",
                    "ASSIGNMENTS",
                ]
                .map(str::to_owned)
                .to_vec(),
            ];
            for identity in &tenant.identities {
                rows.push(vec![
                    identity.name.clone(),
                    typed(identity.r#type.as_deref()).to_owned(),
                    identity.identifier.clone(),
                    identity.sources.join(", "),
                    identity.state.clone(),
                    identity.assignments.to_string(),
                    if identity.longest_match {
                        "longest match".to_owned()
                    } else {
                        String::new()
                    },
                ]);
            }
            table(out, &rows)?;
        }
        Ok(())
    }
}

/// `identity:  <name>  <identifier>`.
fn identity_line(out: &mut dyn Write, name: &str, identifier: &str) -> io::Result<()> {
    field(
        out,
        IDENTITY_LABELS,
        "identity",
        &format!("{name}  {identifier}"),
    )
}

/// The assignments of each destination: `resource:`, then `assignments:`, each with its id.
fn destinations(out: &mut dyn Write, destinations: &[Destination]) -> io::Result<()> {
    if destinations.is_empty() {
        return field(out, IDENTITY_LABELS, "assignments", "none");
    }
    for destination in destinations {
        field(out, IDENTITY_LABELS, "resource", &destination.resource)?;
        let assignments: Vec<String> = destination
            .assignments
            .iter()
            .map(|assignment| format!("{}  {}", assignment.id, assignment.assignment))
            .collect();
        fields(out, IDENTITY_LABELS, "assignments", &assignments)?;
    }
    Ok(())
}

/// `identities get`: its identifier, subject, sources, state, and its assignments by
/// destination, each with its id.
pub(crate) struct IdentityView(pub(crate) Identity);

impl Terminal for IdentityView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let identity = &self.0;
        identity_line(out, &identity.name, &identity.identifier)?;
        field(
            out,
            IDENTITY_LABELS,
            "type",
            typed(identity.r#type.as_deref()),
        )?;
        if let Some(subject) = &identity.subject {
            field(out, IDENTITY_LABELS, "subject", subject)?;
        }
        field(
            out,
            IDENTITY_LABELS,
            "sources",
            &identity.sources.join(", "),
        )?;
        field(out, IDENTITY_LABELS, "state", &identity.state)?;
        if !identity.description.is_empty() {
            field(out, IDENTITY_LABELS, "description", &identity.description)?;
        }
        destinations(out, &identity.permissions)?;
        field(
            out,
            IDENTITY_LABELS,
            "revision",
            &identity.revision.to_string(),
        )
    }
}

/// A change of one identity: `identity <name> <verb>; revision …; tokens revoked: …`.
pub(crate) struct IdentityChanged {
    pub(crate) verb: &'static str,
    pub(crate) answer: IdentityAnswer,
}

impl Terminal for IdentityChanged {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        outcome(
            out,
            &format!("identity {} {}", self.answer.identity.name, self.verb),
            &self.answer.answer,
        )
    }
}

/// A removal or an apply: a line a destination changed, `+`, `~` or `-`, the identity, its
/// identifier, the destination and the permissions it holds there; under a change, the
/// assignments before and after, and what applies in place of a removed one; then the outcome.
pub(crate) struct IdentitiesChanged {
    /// What the outcome names: `identity mario deleted`.
    pub(crate) what: String,
    pub(crate) answer: IdentitiesAnswer,
}

/// `evaluator@…` for each permission an assignment list names, each once.
fn abridged(assignments: &[String]) -> String {
    let mut named: Vec<&str> = Vec::new();
    for assignment in assignments {
        let permission = assignment.split('@').next().unwrap_or_default();
        if !named.contains(&permission) {
            named.push(permission);
        }
    }
    named
        .iter()
        .map(|permission| format!("{permission}@…"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl Terminal for IdentitiesChanged {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.answer.changes.is_empty() && dry_run(&self.answer.answer) {
            writeln!(out, "no change")?;
        }
        // One table, the lines of a change's assignments before and after beneath it.
        let rows: Vec<Vec<String>> = self
            .answer
            .changes
            .iter()
            .map(|change| {
                // The identity is `<tenant>/<name>`; the command named the tenant.
                let name = change
                    .identity
                    .rsplit('/')
                    .next()
                    .unwrap_or(&change.identity);
                let held = if change.action == "removed" {
                    &change.before
                } else {
                    &change.after
                };
                vec![
                    format!("{} {name}", sigil(&change.action)),
                    change.identifier.clone(),
                    "→".to_owned(),
                    change.resource.clone(),
                    abridged(held),
                ]
            })
            .collect();
        for (line, change) in laid_out(&rows).iter().zip(&self.answer.changes) {
            writeln!(out, "{line}")?;
            let widened = change.action == "removed" && !change.after.is_empty();
            if change.action == "changed" || widened {
                writeln!(out, "  before:  {}", printable(&joined(&change.before)))?;
                let mut after = joined(&change.after);
                if !change.replaced_by.is_empty() {
                    after.push_str(&format!(" ({} applies in its place)", change.replaced_by));
                }
                writeln!(out, "  after:   {}", printable(&after))?;
            }
        }
        if dry_run(&self.answer.answer) {
            return writeln!(out, "nothing applied (--dry-run)");
        }
        outcome(out, &self.what, &self.answer.answer)
    }
}

/// `identities explain`: the destination of the identity that covers the resource, the
/// permissions a token would carry there and their operations.
pub(crate) struct ExplainedView(pub(crate) Explained);

impl Terminal for ExplainedView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let explained = &self.0;
        identity_line(out, &explained.identity, &explained.identifier)?;
        field(
            out,
            IDENTITY_LABELS,
            "type",
            typed(explained.r#type.as_deref()),
        )?;
        if explained.destination.is_empty() {
            field(
                out,
                IDENTITY_LABELS,
                "destination",
                &format!(
                    "none: no destination of {} covers the resource",
                    explained.identity
                ),
            )?;
        } else {
            field(
                out,
                IDENTITY_LABELS,
                "destination",
                &format!("{}  longest destination", explained.destination),
            )?;
        }
        fields(out, IDENTITY_LABELS, "permissions", &explained.permissions)?;
        field(
            out,
            IDENTITY_LABELS,
            "operations",
            &joined(&operations(&explained.authorization_details)),
        )?;
        let equivalents: Vec<String> = explained
            .equivalents
            .iter()
            .map(|equivalent| {
                format!(
                    "{}: {}",
                    equivalent.operation,
                    joined(&equivalent.permissions)
                )
            })
            .collect();
        if !equivalents.is_empty() {
            fields(out, IDENTITY_LABELS, "equivalents", &equivalents)?;
        }
        Ok(())
    }
}

/// The operations elements carry, each once, in their order.
fn operations(
    details: &[permguard_authority_contract::claims::AuthorizationDetail],
) -> Vec<String> {
    let mut operations: Vec<String> = Vec::new();
    for detail in details {
        for action in &detail.actions {
            if !operations.contains(action) {
                operations.push(action.clone());
            }
        }
    }
    operations
}

/// `identities permissions list`: the identity's assignments by destination, each with its id.
pub(crate) struct AssignmentsView(pub(crate) AssignmentList);

impl Terminal for AssignmentsView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let listed = &self.0;
        identity_line(out, &listed.identity, &listed.identifier)?;
        destinations(out, &listed.permissions)?;
        field(
            out,
            IDENTITY_LABELS,
            "revision",
            &listed.revision.to_string(),
        )
    }
}

/// `identities permissions attach`: the destination, the assignments the identity holds there
/// with their ids, their operations, the revision and the tokens revoked.
pub(crate) struct AttachedView(pub(crate) AttachAnswer);

impl Terminal for AttachedView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let attached = &self.0;
        identity_line(out, &attached.identity, &attached.identifier)?;
        field(out, IDENTITY_LABELS, "resource", &attached.resource)?;
        let assignments: Vec<String> = attached
            .assignments
            .iter()
            .map(|assignment| format!("{}  {}", assignment.id, assignment.assignment))
            .collect();
        fields(out, IDENTITY_LABELS, "assignments", &assignments)?;
        field(
            out,
            IDENTITY_LABELS,
            "operations",
            &joined(&attached.operations),
        )?;
        if dry_run(&attached.answer) {
            return writeln!(out, "nothing applied (--dry-run)");
        }
        field(
            out,
            IDENTITY_LABELS,
            "revision",
            &attached.answer.revision.to_string(),
        )?;
        field(
            out,
            IDENTITY_LABELS,
            "revoked",
            &counted(attached.answer.tokens_revoked, "token"),
        )
    }
}

// ---- The catalogue ---------------------------------------------------------------------------

/// `permissions list`: the catalogue's version, then a permission a line.
pub(crate) struct Catalogue {
    pub(crate) version: String,
    pub(crate) permissions: Vec<Permission>,
}

impl Terminal for Catalogue {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "VERSION {}", printable(&self.version))?;
        let mut rows = vec![["NAME", "CLASS", "OPERATIONS"].map(str::to_owned).to_vec()];
        for permission in &self.permissions {
            rows.push(vec![
                permission.name.clone(),
                permission.class.clone(),
                joined(&permission.operations),
            ]);
        }
        table(out, &rows)
    }
}

/// `permissions get`: one permission, its class, operations and what it is for.
pub(crate) struct PermissionView(pub(crate) Permission);

impl Terminal for PermissionView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let permission = &self.0;
        field(out, LABELS, "name", &permission.name)?;
        field(out, LABELS, "class", &permission.class)?;
        field(out, LABELS, "operations", &joined(&permission.operations))?;
        field(out, LABELS, "description", &permission.description)
    }
}

/// `permissions holders`: the permission, then an assignment that names it a line.
pub(crate) struct Holders {
    pub(crate) permission: String,
    pub(crate) holders: Vec<Holder>,
}

impl Terminal for Holders {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "PERMISSION {}", printable(&self.permission))?;
        if self.holders.is_empty() {
            return writeln!(out, "no identity holds it");
        }
        let mut rows = vec![
            ["TENANT", "NAME", "IDENTIFIER", "RESOURCE", "ASSIGNMENT"]
                .map(str::to_owned)
                .to_vec(),
        ];
        for holder in &self.holders {
            rows.push(vec![
                holder.tenant.clone(),
                holder.name.clone(),
                holder.identifier.clone(),
                holder.resource.clone(),
                holder.assignment.clone(),
            ]);
        }
        table(out, &rows)
    }
}

// ---- Tokens and plans ------------------------------------------------------------------------

/// `tokens list`: a token a line, never the token itself.
pub(crate) struct TokenTable(pub(crate) Vec<Token>);

impl Terminal for TokenTable {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.0.is_empty() {
            return writeln!(out, "no tokens");
        }
        let mut rows = vec![
            ["JTI", "SUBJECT", "AUDIENCE", "SOURCE", "STATUS", "EXPIRES"]
                .map(str::to_owned)
                .to_vec(),
        ];
        for token in &self.0 {
            rows.push(vec![
                token.jti.clone(),
                token.subject.clone(),
                token.audience.clone(),
                token
                    .identity_source
                    .clone()
                    .unwrap_or_else(|| "-".to_owned()),
                token.status.clone(),
                token.expires_at.clone(),
            ]);
        }
        table(out, &rows)
    }
}

/// `tokens revoke`, `token revoke`: `token <jti> revoked; revision …; tokens revoked: …`.
pub(crate) struct RevokedView(pub(crate) TokenRevoked);

impl Terminal for RevokedView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        outcome(
            out,
            &format!("token {} revoked", self.0.token.jti),
            &self.0.answer,
        )
    }
}

/// `revocations list`: a Host revoked or a key denied a line, `no revocations` when there are
/// none. A key's cause is the certificate a CRL revoked, or the revoked Host that registered it.
pub(crate) struct RevocationTable(pub(crate) Vec<RevocationView>);

impl Terminal for RevocationTable {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        if self.0.is_empty() {
            return writeln!(out, "no revocations");
        }
        let given = |text: &Option<String>| text.clone().unwrap_or_else(|| "-".to_owned());
        let mut rows = vec![
            ["KIND", "REVOKED", "CAUSE", "AT"]
                .map(str::to_owned)
                .to_vec(),
        ];
        for revocation in &self.0 {
            let (revoked, cause) = match (&revocation.thumbprint, &revocation.identity_source) {
                (None, _) => (given(&revocation.identifier), "-".to_owned()),
                (Some(key), None) => (key.clone(), given(&revocation.identifier)),
                (Some(key), Some(source)) => (
                    key.clone(),
                    format!("certificate {} of {source}", given(&revocation.serial)),
                ),
            };
            rows.push(vec![
                revocation.revoked.clone(),
                revoked,
                cause,
                revocation.revoked_at.clone(),
            ]);
        }
        table(out, &rows)
    }
}

/// `revocations revoke-host`: `host <identifier> revoked; revision …; tokens revoked: …`.
pub(crate) struct HostRevokedView(pub(crate) HostRevoked);

impl Terminal for HostRevokedView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let host = self.0.revocation.identifier.as_deref().unwrap_or("-");
        outcome(out, &format!("host {host} revoked"), &self.0.answer)
    }
}

/// `revocations revoke-host` of a Host revoked already, which changed nothing: its JSON has
/// `answer.state` and `revocation.identifier` where the answer of a change has them.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct AlreadyRevoked {
    answer: Unchanged,
    revocation: RevokedHost,
}

#[derive(Debug, Clone, Serialize)]
struct Unchanged {
    state: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct RevokedHost {
    revoked: &'static str,
    identifier: String,
}

impl AlreadyRevoked {
    pub(crate) fn host(identifier: String) -> Self {
        Self {
            answer: Unchanged { state: "unchanged" },
            revocation: RevokedHost {
                revoked: "host",
                identifier,
            },
        }
    }
}

impl Terminal for AlreadyRevoked {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(
            out,
            "host {} revoked already; nothing changed",
            printable(&self.revocation.identifier)
        )
    }
}

/// `revocations apply`: how many Hosts were revoked, by it or already, and each one refused; with
/// `-o json` every Host by its name.
#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct HostsApplied {
    pub(crate) file: String,
    pub(crate) authority_plane: String,
    pub(crate) dry_run: bool,
    /// Those a dry run would revoke, when it is one.
    pub(crate) revoked: Vec<String>,
    pub(crate) already_revoked: Vec<String>,
    pub(crate) refused: Vec<RefusedHost>,
    /// Those a run that stopped had not sent.
    pub(crate) not_sent: Vec<String>,
}

/// A Host the Authority Plane refused to revoke, and its answer.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct RefusedHost {
    pub(crate) identifier: String,
    code: String,
    message: String,
}

impl RefusedHost {
    pub(crate) fn of(identifier: String, answer: permguard_client::Failure) -> Self {
        Self {
            identifier,
            code: answer.reason,
            message: answer.detail,
        }
    }
}

impl HostsApplied {
    /// Counts `hosts`, each answered as revoked already, with those the list had.
    pub(crate) fn revoked_by_another(&mut self, hosts: Vec<RefusedHost>) {
        self.already_revoked
            .extend(hosts.into_iter().map(|host| host.identifier));
    }
}

impl Terminal for HostsApplied {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let revoked = if self.dry_run {
            "would revoke:   "
        } else {
            "revoked:        "
        };
        writeln!(out, "{revoked} {}", self.revoked.len())?;
        writeln!(out, "already revoked: {}", self.already_revoked.len())?;
        if !self.dry_run {
            writeln!(out, "refused:         {}", self.refused.len())?;
        }
        if !self.not_sent.is_empty() {
            writeln!(out, "{:<17}{}", "not sent:", self.not_sent.len())?;
        }
        for host in &self.refused {
            writeln!(
                out,
                "refused {} ({}): {}",
                printable(&host.identifier),
                printable(&host.code),
                printable(&host.message)
            )?;
        }
        Ok(())
    }
}

/// A line the terminal prints as it is: what a local command did.
pub(crate) struct Said(pub(crate) String);

impl Terminal for Said {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "{}", printable(&self.0))
    }
}

/// `plans get`, `plans approve`: the change the plan holds, its planner and its approvals.
pub(crate) struct PlanView(pub(crate) Plan);

impl Terminal for PlanView {
    fn terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let plan = &self.0;
        field(out, LABELS, "plan", &plan.plan_id)?;
        field(out, LABELS, "status", &plan.status)?;
        field(
            out,
            LABELS,
            "operation",
            &format!("{}, approved with {}", plan.operation, plan.approved_with),
        )?;
        field(out, LABELS, "resource", &plan.resource)?;
        field(out, LABELS, "target", &plan.target)?;
        field(out, LABELS, "change", &plan.request.to_string())?;
        field(out, LABELS, "planner", &plan.principal)?;
        field(out, LABELS, "expires", &plan.expires)?;
        let approvals: Vec<String> = plan
            .approvals
            .iter()
            .map(|approval| {
                let lapsed = if approval.lapsed { ", lapsed" } else { "" };
                format!("{} at {}{lapsed}", approval.principal, approval.approved_at)
            })
            .collect();
        field(
            out,
            LABELS,
            "approvals",
            &format!("{} of {}", plan.approvals.len(), plan.approvals_required),
        )?;
        for approval in approvals {
            writeln!(out, "{:LABELS$}{}", "", printable(&approval))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_authority_contract::management::{
        Assignment, FetchFailed, IdentitySummary, Jwks, JwksKey, RefusedMaterial,
    };

    use super::*;

    fn terminal_of(view: &impl Terminal) -> String {
        let mut out = Vec::new();
        view.terminal(&mut out).expect("renders");
        String::from_utf8(out).expect("text")
    }

    fn answer(revision: u64, tokens_revoked: u64) -> ManagementAnswer {
        ManagementAnswer {
            operation_id: "op".to_owned(),
            state: "committed".to_owned(),
            revision,
            tokens_revoked,
            propagation: "bounded".to_owned(),
            bounded_at: None,
            witnessed: false,
        }
    }

    const ROOT: &str = "permguard://acme.com/global/eu-west-1/platform";

    /// `req1-iam-community.md` Manage identities and permissions: the attach the specification
    /// shows, line for line.
    #[test]
    fn an_attach_prints_the_specification_s_lines() {
        let printed = terminal_of(&AttachedView(AttachAnswer {
            answer: answer(44, 2),
            identity: "lucia".to_owned(),
            identifier: format!("{ROOT}/identity-pool/default/identity/lucia"),
            resource: format!("{ROOT}/control-plane/billing"),
            assignments: vec![
                Assignment {
                    id: "0198f2b1-0000-7000-8000-000000000021".to_owned(),
                    assignment: "ledger-manager@plane/control/tenant/platform/profile/native/*"
                        .to_owned(),
                },
                Assignment {
                    id: "0198f2b1-0000-7000-8000-000000000022".to_owned(),
                    assignment: "ledger-pusher@plane/control/tenant/platform/profile/native/*"
                        .to_owned(),
                },
            ],
            operations: ["catalog.read", "catalog.write", "policy.push"]
                .map(str::to_owned)
                .to_vec(),
        }));
        assert_eq!(
            printed,
            "identity:     lucia  permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia\n\
             resource:     permguard://acme.com/global/eu-west-1/platform/control-plane/billing\n\
             assignments:  0198f2b1-0000-7000-8000-000000000021  ledger-manager@plane/control/tenant/platform/profile/native/*\n\
             \x20             0198f2b1-0000-7000-8000-000000000022  ledger-pusher@plane/control/tenant/platform/profile/native/*\n\
             operations:   catalog.read, catalog.write, policy.push\n\
             revision:     44\n\
             revoked:      2 tokens\n"
        );
    }

    /// `req1-iam-community.md` Manage identities and permissions: `explain` names the longest
    /// destination, the permissions and their operations.
    #[test]
    fn explain_prints_the_longest_destination_and_its_operations() {
        let printed = terminal_of(&ExplainedView(Explained {
            identity: "orders".to_owned(),
            r#type: Some("application".to_owned()),
            identifier: format!("{ROOT}/identity-pool/default/application/orders"),
            destination: format!("{ROOT}/data-plane/"),
            permissions: vec!["evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*".to_owned()],
            authorization_details: vec![permguard_authority_contract::claims::AuthorizationDetail::scope(
                "plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*",
                vec!["decision.evaluate".to_owned()],
            )],
            equivalents: Vec::new(),
        }));
        assert_eq!(
            printed,
            "identity:     orders  permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders\n\
             type:         application\n\
             destination:  permguard://acme.com/global/eu-west-1/platform/data-plane/  longest destination\n\
             permissions:  evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*\n\
             operations:   decision.evaluate\n"
        );
    }

    /// `req1-iam-community.md` Manage identities and permissions: `list --identifier` prints the
    /// tenant and its revision, then the table, the longest match marked.
    #[test]
    fn the_identities_list_is_a_table_a_tenant_its_longest_match_marked() {
        let page = TenantIdentities {
            tenant: "platform".to_owned(),
            revision: 44,
            identities: vec![IdentitySummary {
                name: "billing-dp-01".to_owned(),
                r#type: None,
                identifier: format!("{ROOT}/data-plane/billing-dp-01"),
                sources: vec!["acme-ca".to_owned()],
                state: "active".to_owned(),
                assignments: 3,
                longest_match: true,
            }],
        };
        let mut second = page.clone();
        second.identities[0].name = "data-planes".to_owned();
        second.identities[0].identifier = format!("{ROOT}/data-plane/");
        second.identities[0].assignments = 1;
        second.identities[0].longest_match = false;
        assert_eq!(
            terminal_of(&IdentityTable::of(&[page, second])),
            "TENANT platform  REVISION 44\n\
             NAME           TYPE  IDENTIFIER                                                               SOURCES  STATE   ASSIGNMENTS\n\
             billing-dp-01  -     permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01  acme-ca  active  3            longest match\n\
             data-planes    -     permguard://acme.com/global/eu-west-1/platform/data-plane/               acme-ca  active  1\n"
        );
        assert_eq!(terminal_of(&IdentityTable(Vec::new())), "no identities\n");
    }

    fn source(
        name: &str,
        kind: &str,
        state: &str,
        settings: Value,
        identities: u64,
    ) -> TenantIdentitySource {
        TenantIdentitySource {
            tenant: "platform".to_owned(),
            identities,
            identity_source: IdentitySource {
                name: name.to_owned(),
                kind: kind.to_owned(),
                r#type: Some("administration".to_owned()),
                state: Some(state.to_owned()),
                settings: settings.as_object().cloned().unwrap_or_default(),
            },
        }
    }

    /// `req1-iam-community.md` Register the CA as an Identity Source: `identity-sources list`
    /// prints the issuer, the bundle endpoint or the anchor's SHA-256 as its TRUST, the number of
    /// rules, and the identities that admit each source.
    #[test]
    fn the_sources_list_is_a_table_of_trust_rules_and_identities() {
        let ca = permguard_host_core::x509::testing::Ca::root("acme-ca");
        let pem = ca.pem();
        let der = permguard_host_core::x509::pem_certificates(&pem).expect("a certificate");
        let fingerprint = permguard_host_core::x509::sha256_hex(&der[0]);
        let printed = terminal_of(&SourceTable(vec![TenantSources {
            tenant: "platform".to_owned(),
            revision: 7,
            sources: vec![
                source(
                    "corp-idp",
                    "oidc",
                    "active",
                    serde_json::json!({ "issuer": "https://idp.acme.com", "map": [{}, {}] }),
                    1,
                ),
                source(
                    "acme-ca",
                    "x509",
                    "active",
                    serde_json::json!({ "anchor": { "pem": pem } }),
                    3,
                ),
                source(
                    "acme-spire",
                    "spiffe",
                    "active",
                    serde_json::json!({ "bundle": { "url": "https://spire.acme.com:8443" }, "map": [{}, {}, {}] }),
                    2,
                ),
            ],
        }]));
        assert_eq!(
            printed,
            format!(
                "TENANT platform  REVISION 7\n\
                 NAME        TYPE            KIND    STATE   TRUST                        RULES  IDENTITIES\n\
                 corp-idp    administration  oidc    active  https://idp.acme.com         2      1\n\
                 acme-ca     administration  x509    active  sha256:{}…                 -      3\n\
                 acme-spire  administration  spiffe  active  https://spire.acme.com:8443  3      2\n",
                &fingerprint[..4]
            )
        );
    }

    /// `req1-iam-community.md` Register an `oidc` issuer as an Identity Source: `get` prints the
    /// specification's lines, the JWKS in force key by key.
    #[test]
    fn an_oidc_source_prints_its_settings_and_its_jwks_in_force() {
        use base64::Engine as _;
        let thumb = |first: [u8; 2]| {
            let mut digest = [0u8; 32];
            digest[..2].copy_from_slice(&first);
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest)
        };
        let fetched = 1_798_020_000;
        let printed = terminal_of(&SourceView(IdentitySourceGot {
            identity_source: IdentitySource {
                name: "corp-idp".to_owned(),
                kind: "oidc".to_owned(),
                r#type: Some("administration".to_owned()),
                state: Some("active".to_owned()),
                settings: serde_json::json!({
                    "issuer": "https://idp.acme.com",
                    "audience": "https://ap.acme.com:8443/authority/v1/token",
                    "jwks": { "url": "https://idp.acme.com/keys" },
                    "algorithms": ["ES256", "RS256"],
                    "map": [{}, {}],
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            },
            revision: 8,
            identities: 1,
            jwks: Some(Jwks {
                url: Some("https://idp.acme.com/keys".to_owned()),
                from_discovery: false,
                keys: vec![
                    JwksKey {
                        kid: "k-2026-12".to_owned(),
                        kty: "EC".to_owned(),
                        crv: Some("P-256".to_owned()),
                        thumbprint: thumb([0x0f, 0x3a]),
                    },
                    JwksKey {
                        kid: "k-2026-11".to_owned(),
                        kty: "RSA".to_owned(),
                        crv: None,
                        thumbprint: thumb([0x7c, 0x21]),
                    },
                ],
                fetched_at: Some(fetched),
                serves_until: Some(fetched + 86_400),
                fresh: true,
                not_fetched: None,
            }),
            refused_material: None,
            fetch_failed: Vec::new(),
        }));
        assert_eq!(
            printed,
            format!(
                "name:          corp-idp\n\
                 type:          administration\n\
                 kind:          oidc\n\
                 state:         active\n\
                 issuer:        https://idp.acme.com\n\
                 audience:      https://ap.acme.com:8443/authority/v1/token\n\
                 jwks:          https://idp.acme.com/keys\n\
                 algorithms:    ES256, RS256\n\
                 claim:         sub\n\
                 max_lifetime:  10m\n\
                 max_age:       24h\n\
                 rules:         2\n\
                 keys:          k-2026-12  EC P-256  sha256:0f3a…  fresh\n\
                 \x20              k-2026-11  RSA       sha256:7c21…  fresh\n\
                 fetched:       {}, serves until {}\n\
                 identities:    1\n",
                time(fetched),
                time(fetched + 86_400)
            )
        );
    }

    /// `req3-oidc-private-issuers.md` Reads: `get` of an `oidc` source that names a `tls.anchor`
    /// prints it as an `x509` source's anchor is printed, the SHA-256 of each certificate, never
    /// the PEM.
    #[test]
    fn an_oidc_source_prints_its_tls_anchor_by_digest() {
        let ca = permguard_host_core::x509::testing::Ca::root("corp private CA");
        let printed = terminal_of(&SourceView(IdentitySourceGot {
            identity_source: IdentitySource {
                name: "corp-idp".to_owned(),
                kind: "oidc".to_owned(),
                r#type: Some("application".to_owned()),
                state: Some("active".to_owned()),
                settings: serde_json::json!({
                    "issuer": "https://keycloak.corp.internal/realms/acme",
                    "audience": "https://ap.acme.com:8443/authority/v1/token",
                    "tls": { "anchor": { "pem": ca.pem() } },
                    "algorithms": ["RS256"],
                    "map": [{}],
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            },
            revision: 8,
            identities: 0,
            jwks: None,
            refused_material: None,
            fetch_failed: Vec::new(),
        }));
        assert_eq!(
            printed,
            format!(
                "name:          corp-idp\n\
                 type:          application\n\
                 kind:          oidc\n\
                 state:         active\n\
                 issuer:        https://keycloak.corp.internal/realms/acme\n\
                 audience:      https://ap.acme.com:8443/authority/v1/token\n\
                 jwks:          from discovery\n\
                 algorithms:    RS256\n\
                 claim:         sub\n\
                 max_lifetime:  10m\n\
                 max_age:       24h\n\
                 tls.anchor:    sha256:{}\n\
                 rules:         1\n\
                 identities:    0\n",
                permguard_host_core::x509::sha256_hex(&ca.der())
            )
        );
    }

    /// WP-20 final verification N2, `req1-iam-community.md` One CA, one source: `get` of a
    /// `spiffe` source whose last bundle read was refused prints why and since when, below its
    /// rules.
    #[test]
    fn a_source_prints_the_bundle_it_refused() {
        let refused_at = 1_798_020_000;
        let reason = "`partner-spire`: another source already holds a root of its `bundle`: a CA \
                      certificate, a trust domain and an issuer with its audience each belong to \
                      one source of one tenant";
        let printed = terminal_of(&SourceView(IdentitySourceGot {
            identity_source: IdentitySource {
                name: "partner-spire".to_owned(),
                kind: "spiffe".to_owned(),
                r#type: Some("administration".to_owned()),
                state: Some("active".to_owned()),
                settings: serde_json::json!({
                    "trust_domain": "partner.example",
                    "bundle": { "url": "https://spire.partner.example:8443" },
                    "map": [{}],
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            },
            revision: 3,
            identities: 0,
            jwks: None,
            refused_material: Some(RefusedMaterial {
                at: refused_at,
                reason: reason.to_owned(),
            }),
            fetch_failed: Vec::new(),
        }));
        assert_eq!(
            printed,
            format!(
                "name:          partner-spire\n\
                 type:          administration\n\
                 kind:          spiffe\n\
                 state:         active\n\
                 trust_domain:  partner.example\n\
                 bundle:        https://spire.partner.example:8443\n\
                 rules:         1\n\
                 refused:       {reason}, since {}\n\
                 identities:    0\n",
                time(refused_at)
            )
        );
    }

    /// SEC-072, `req1-iam-community.md` The bundle: an endpoint or a fixed root: `get` of a source
    /// whose fetches failed prints each, by its address, why and since when, below its rules; a
    /// reason that names its address first says it once.
    #[test]
    fn a_source_prints_each_fetch_that_failed() {
        let (first, second) = (1_798_020_000, 1_798_023_600);
        let printed = terminal_of(&SourceView(IdentitySourceGot {
            identity_source: IdentitySource {
                name: "corp-pki".to_owned(),
                kind: "x509".to_owned(),
                r#type: Some("administration".to_owned()),
                state: Some("active".to_owned()),
                settings: serde_json::json!({
                    "crl": [
                        { "url": "https://pki.acme.com/root.crl" },
                        { "url": "https://pki.acme.com/issuing.crl" },
                    ],
                    "map": [{}],
                })
                .as_object()
                .cloned()
                .unwrap_or_default(),
            },
            revision: 5,
            identities: 2,
            jwks: None,
            refused_material: None,
            fetch_failed: vec![
                FetchFailed {
                    url: "https://pki.acme.com/issuing.crl".to_owned(),
                    at: first,
                    reason: "https://pki.acme.com/issuing.crl answered 503 Service Unavailable"
                        .to_owned(),
                },
                FetchFailed {
                    url: "https://pki.acme.com/root.crl".to_owned(),
                    at: second,
                    reason: "https://pki.acme.com/root.crl: no complete answer within 10s"
                        .to_owned(),
                },
            ],
        }));
        assert!(
            printed.ends_with(&format!(
                "rules:         1\n\
                 fetch_failed:  https://pki.acme.com/issuing.crl: https://pki.acme.com/issuing.crl \
                 answered 503 Service Unavailable, since {}\n\
                 \x20              https://pki.acme.com/root.crl: no complete answer within 10s, \
                 since {}\n\
                 identities:    2\n",
                time(first),
                time(second)
            )),
            "{printed}"
        );
    }

    /// WP-20 final verification N3, `req1-iam-community.md` One CA, one source: `list` warns of
    /// each overlap its listing answered, both sources by their tenant and name and what they
    /// share.
    #[test]
    fn an_overlap_is_warned_of_naming_both_sources() {
        assert_eq!(
            overlap_warning(&IdentitySourceOverlap {
                sources: vec![
                    format!("{ROOT}/identity-pool/default/identity-source/corp-pki"),
                    "permguard://acme.com/global/eu-west-1/2000000000000077/identity-pool/default/identity-source/team-ca".to_owned()
                ],
                shared: "chain".to_owned(),
            }),
            "the Identity Sources permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity-source/corp-pki \
             and permguard://acme.com/global/eu-west-1/2000000000000077/identity-pool/default/identity-source/team-ca hold together \
             what one source alone may (chain): disable or change one of them"
        );
    }

    /// `req1-iam-community.md` Register the CA as an Identity Source: a change of a source prints
    /// the specification's one line.
    #[test]
    fn a_source_change_prints_one_line() {
        let printed = terminal_of(&SourceChanged {
            verb: "updated",
            answer: IdentitySourceAnswer {
                answer: answer(7, 0),
                identity_source: IdentitySource {
                    name: "acme-ca".to_owned(),
                    kind: "x509".to_owned(),
                    r#type: Some("administration".to_owned()),
                    state: Some("active".to_owned()),
                    settings: serde_json::Map::new(),
                },
                jwks: None,
            },
        });
        assert_eq!(
            printed,
            "identity source acme-ca updated; revision 7; tokens revoked: 0\n"
        );
    }

    /// `req1-iam-community.md` Register an `oidc` issuer as an Identity Source: a create prints
    /// the JWKS its one fetch read, as the specification's example does, or why it read none;
    /// an update names the tokens it revoked beside it.
    #[test]
    fn an_oidc_source_change_prints_its_jwks_or_why_none_was_read() {
        use permguard_authority_contract::management::JwksKey;
        let fetched = 1_798_020_000;
        let key = |kid: &str| JwksKey {
            kid: kid.to_owned(),
            kty: "EC".to_owned(),
            crv: Some("P-256".to_owned()),
            thumbprint: "0f3a".to_owned(),
        };
        let changed = |verb: &'static str, revoked: u64, jwks: Jwks| {
            terminal_of(&SourceChanged {
                verb,
                answer: IdentitySourceAnswer {
                    answer: answer(8, revoked),
                    identity_source: IdentitySource {
                        name: "corp-idp".to_owned(),
                        kind: "oidc".to_owned(),
                        r#type: Some("administration".to_owned()),
                        state: Some("active".to_owned()),
                        settings: serde_json::Map::new(),
                    },
                    jwks: Some(jwks),
                },
            })
        };
        let fresh = Jwks {
            url: Some("https://idp.acme.com/keys".to_owned()),
            from_discovery: false,
            keys: vec![key("k-2026-12"), key("k-2026-11")],
            fetched_at: Some(fetched),
            serves_until: Some(fetched + 86_400),
            fresh: true,
            not_fetched: None,
        };
        assert_eq!(
            changed("created", 0, fresh.clone()),
            format!(
                "identity source corp-idp created; revision 8; jwks fresh: 2 keys, fetched {}, \
                 serves until {}\n",
                time(fetched),
                time(fetched + 86_400)
            )
        );
        assert_eq!(
            changed(
                "updated",
                3,
                Jwks {
                    keys: vec![key("k-2027-01")],
                    ..fresh.clone()
                }
            ),
            format!(
                "identity source corp-idp updated; revision 8; tokens revoked: 3; jwks fresh: \
                 1 key, fetched {}, serves until {}\n",
                time(fetched),
                time(fetched + 86_400)
            )
        );
        assert_eq!(
            changed(
                "created",
                0,
                Jwks {
                    keys: Vec::new(),
                    fetched_at: None,
                    serves_until: None,
                    fresh: false,
                    not_fetched: Some(
                        "https://idp.acme.com/keys: no complete answer within 10s".to_owned()
                    ),
                    ..fresh
                }
            ),
            "identity source corp-idp created; revision 8; jwks not fetched yet: \
             https://idp.acme.com/keys: no complete answer within 10s\n"
        );
    }

    /// `req1-iam-community.md` Manage identities and permissions, Widening: an apply under
    /// `--dry-run` prints a line a change and applies nothing; a removal a shorter identity takes
    /// over prints what it held before and what applies after.
    #[test]
    fn a_dry_run_prints_each_change_and_applies_nothing() {
        use permguard_authority_contract::management::IdentityChange;
        let mut dry = answer(44, 0);
        dry.state = "dry_run".to_owned();
        let change =
            |action: &str, identity: &str, identifier: &str, resource: &str| IdentityChange {
                action: action.to_owned(),
                identity: format!("platform/{identity}"),
                identifier: format!("{ROOT}/{identifier}"),
                resource: format!("{ROOT}/{resource}"),
                before: Vec::new(),
                after: Vec::new(),
                replaced_by: String::new(),
            };
        let mut added = change(
            "added",
            "billing-dp-03",
            "data-plane/billing-dp-03",
            "control-plane/billing",
        );
        added.after = vec![
            "data-plane-member@plane/control/*".to_owned(),
            "data-plane-member@plane/data/*".to_owned(),
        ];
        let mut removed = change(
            "removed",
            "legacy",
            "identity-pool/default/application/legacy",
            "data-plane/",
        );
        removed.before = vec!["evaluator@plane/data/*".to_owned()];
        let printed = terminal_of(&IdentitiesChanged {
            what: "identities of platform applied".to_owned(),
            answer: IdentitiesAnswer {
                answer: dry,
                changes: vec![added, removed],
            },
        });
        assert_eq!(
            printed,
            "+ billing-dp-03  permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-03                  →  permguard://acme.com/global/eu-west-1/platform/control-plane/billing  data-plane-member@…\n\
             - legacy         permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/legacy  →  permguard://acme.com/global/eu-west-1/platform/data-plane/            evaluator@…\n\
             nothing applied (--dry-run)\n"
        );

        let mut widened = change(
            "removed",
            "invoices",
            "identity-pool/default/application/invoices",
            "data-plane/",
        );
        widened.before =
            vec!["evaluator@plane/data/tenant/platform/profile/native/zone/z/*".to_owned()];
        widened.after = vec!["evaluator@plane/data/tenant/platform/profile/native/*".to_owned()];
        widened.replaced_by = format!("{ROOT}/identity-pool/default/application/");
        let deleted = terminal_of(&IdentitiesChanged {
            what: "identity invoices deleted".to_owned(),
            answer: IdentitiesAnswer {
                answer: answer(45, 3),
                changes: vec![widened],
            },
        });
        assert_eq!(
            deleted,
            "- invoices  permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices  →  permguard://acme.com/global/eu-west-1/platform/data-plane/  evaluator@…\n\
             \x20 before:  evaluator@plane/data/tenant/platform/profile/native/zone/z/*\n\
             \x20 after:   evaluator@plane/data/tenant/platform/profile/native/* (permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/ applies in its place)\n\
             identity invoices deleted; revision 45; tokens revoked: 3\n"
        );
    }

    /// The terminal shows a server's text escaped: a control character in a description never
    /// reaches the terminal raw.
    #[test]
    fn a_server_s_text_is_shown_escaped() {
        let printed = terminal_of(&IdentityView(Identity {
            tenant: "platform".to_owned(),
            name: "billing".to_owned(),
            r#type: Some("application".to_owned()),
            identifier: format!("{ROOT}/identity-pool/default/workload/billing"),
            subject: Some("pipeline/billing".to_owned()),
            sources: vec!["corp-idp".to_owned()],
            state: "active".to_owned(),
            description: "the billing\x1b[2J service".to_owned(),
            permissions: Vec::new(),
            created_at: String::new(),
            updated_at: String::new(),
            revision: 3,
        }));
        assert!(!printed.contains('\x1b'), "{printed}");
        assert_eq!(
            printed,
            "identity:     billing  permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing\n\
             type:         application\n\
             subject:      pipeline/billing\n\
             sources:      corp-idp\n\
             state:        active\n\
             description:  the billing\\u{1b}[2J service\n\
             assignments:  none\n\
             revision:     3\n"
        );
    }

    /// What is revoked, each with its cause: a Host, a key a CRL denied with the certificate it
    /// revoked, a key a Plane reported with the Host that registered it.
    #[test]
    fn a_revocation_names_its_cause() {
        let host = format!("{ROOT}/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf");
        let view =
            |identifier: Option<&str>, key: Option<&str>, source: Option<&str>| RevocationView {
                revoked: if key.is_some() { "key" } else { "host" }.to_owned(),
                identifier: identifier.map(str::to_owned),
                thumbprint: key.map(str::to_owned),
                identity_source: source.map(str::to_owned),
                serial: source.map(|_| "05".to_owned()),
                revoked_at: "2026-12-23T10:00:00Z".to_owned(),
            };
        let printed = terminal_of(&RevocationTable(vec![
            view(Some(&host), None, None),
            view(None, Some("denied"), Some("platform/acme-ca")),
            view(Some(&host), Some("reported"), None),
        ]));
        let lines: Vec<Vec<&str>> = printed
            .lines()
            .map(|line| {
                line.split("  ")
                    .map(str::trim)
                    .filter(|cell| !cell.is_empty())
                    .collect()
            })
            .collect();
        let at = "2026-12-23T10:00:00Z";
        assert_eq!(
            lines,
            [
                vec!["KIND", "REVOKED", "CAUSE", "AT"],
                vec!["host", host.as_str(), "-", at],
                vec!["key", "denied", "certificate 05 of platform/acme-ca", at],
                vec!["key", "reported", host.as_str(), at],
            ],
            "{printed}"
        );
        assert_eq!(
            terminal_of(&RevocationTable(Vec::new())),
            "no revocations\n"
        );
    }

    /// `-o json` prints the Authority Plane's answer itself, members in name order, whatever the
    /// terminal shows.
    #[test]
    fn json_is_the_authority_plane_s_answer() {
        let token = TokenRevoked {
            answer: answer(9, 1),
            token: Token {
                jti: "j-1".to_owned(),
                subject: format!("{ROOT}/identity-pool/default/application/orders"),
                tenant: None,
                audience: format!("{ROOT}/data-plane/"),
                authorization_details: Vec::new(),
                identity_source: Some(format!(
                    "{ROOT}/identity-pool/default/identity-source/acme-ca"
                )),
                issued_at: "2026-12-23T10:00:00Z".to_owned(),
                expires_at: "2026-12-23T10:10:00Z".to_owned(),
                status: "invalid".to_owned(),
                status_list: "s".to_owned(),
                index: 4,
            },
        };
        let shown = Shown::new(&token, RevokedView(token.clone()))
            .unwrap_or_else(|_| unreachable!("a token answer renders"));
        let mut json = Vec::new();
        crate::output::render(&shown, crate::output::OutputFormat::Json, &mut json)
            .expect("renders");
        assert_eq!(
            serde_json::from_slice::<Value>(&json).expect("JSON"),
            serde_json::to_value(&token).expect("a value")
        );
        let mut terminal = Vec::new();
        crate::output::render(&shown, crate::output::OutputFormat::Terminal, &mut terminal)
            .expect("renders");
        assert_eq!(
            String::from_utf8(terminal).expect("text"),
            "token j-1 revoked; revision 9; tokens revoked: 1\n"
        );
    }
}
