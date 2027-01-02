// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority …` (`req1-iam-community.md` Authority Plane, CLI): the Authority Plane's
//! Identity Sources and identities by tenant, the permission catalogue, its tokens, revocations and
//! plans, at the address the Platform Plane publishes for it; offline, the bootstrap bundle on a
//! stopped server's volume. Permguard keeps no secret of any identity: no command makes or prints one.

mod revocations;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::ExitCode;

use permguard_authority_contract::management::{
    Attach, EVERY_TENANT, IdentitiesDocument, IdentitySource, IdentitySourceOverlap,
    IdentitySourcesDocument, IdentityUpdate, NewIdentity,
};
use permguard_client::authority::{
    ApplyTerms, Detached, IdentityFilter, Management, Removal, SourceTerms,
};
use permguard_core::ErrorClass;
use permguard_core::identifier::Tenant;
use permguard_peer_client::tls::Secret;

use super::host::{Reserved, idempotency_key, rooted_file, volume_of};
use crate::args::{
    AuthorityAction, AuthorityPlansAction, Globals, IdentitiesAction, IdentityPermissionsAction,
    IdentitySourcesAction, PermissionsAction, PlanArgs, SourcesOf, TokenAction, TokensAction,
};
use crate::authority_out::{
    AssignmentsView, AttachedView, BootstrappedView, Catalogue, ExplainedView, Exported, Holders,
    IdentitiesChanged, IdentityChanged, IdentityTable, IdentityView, PermissionView, PlanView,
    RevokedView, Said, Shown, SourceChanged, SourceTable, SourceView, SourcesApplied,
    TenantSources, Terminal, TokenTable, overlap_warning,
};
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

/// Prints `answer` as `-o json` and `-o yaml` print the Authority Plane's answers, and `view` in
/// the terminal.
fn shown(
    answer: &impl serde::Serialize,
    view: impl Terminal,
    globals: &Globals,
    trace: &Trace,
) -> Result<(), Failure> {
    crate::session::render(&Shown::new(answer, view)?, globals.output, trace)
}

/// The largest anchor, CRL or bundle the CLI reads: one file a document names.
const MOST_READ: usize = 1024 * 1024;

/// The largest document `--file` reads, a source's, an `apply`'s or the bootstrap bundle: as much
/// as a client reads in one answer, so what `export` wrote is read back. What the Authority
/// Plane's API takes is its own to judge, `limits.body_bytes`.
const MOST_DOCUMENT: usize = permguard_peer_client::MAX_RESPONSE_BYTES as usize;

/// The Authority Plane's management, as the configured client: its own connection, showing the
/// client's credential and its token toward the Authority Plane, or the token a file gives.
fn authority(
    globals: &Globals,
    trace: &Trace,
) -> Result<Box<dyn Management + Send + Sync>, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let mut tls = crate::client_token::authority_tls(globals, &store, trace)?;
    match crate::client_token::configured(globals, &store, trace)? {
        Some(crate::client_token::Configured::TokenFile(given)) => {
            given.sent_on(&mut tls, trace)?;
        }
        Some(_) => {
            if let Some(client) = crate::client_token::client(globals, &store, trace)? {
                tls.authorizer = Some(std::sync::Arc::new(client).toward(None));
            }
        }
        None => {}
    }
    authority_over(globals, &store, tls, trace)
}

/// The Authority Plane's management the Platform Plane names, over `tls`, its server proved as the
/// Platform Plane's anchor says, once its discovery declares that it serves it.
fn authority_over(
    globals: &Globals,
    store: &crate::settings::Store,
    tls: permguard_client::TlsOptions,
    trace: &Trace,
) -> Result<Box<dyn Management + Send + Sync>, Failure> {
    let (record, anchored) = crate::client_token::authority_plane(globals, store, trace)?;
    let tls = permguard_client::TlsOptions {
        server_trust: anchored.server_trust,
        expect_identifier: anchored.expect_identifier,
        ..tls
    };
    managed_there(globals, record.authority(), &tls, trace)?;
    permguard_client::authority::management(
        &record.authority().url,
        &tls,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)
}

/// Whether the Authority Plane serves the management level, read from its discovery before a
/// management command sends anything else, its token included (`req1-iam-community.md` The
/// contract of an Authority Plane, D18, SEC-056): a document of a contract this build does not
/// read is refused naming both versions; one that declares no management is answered
/// `management_external`, naming where its identities, Identity Sources and permissions are
/// managed, and nothing is sent there.
fn managed_there(
    globals: &Globals,
    authority: &permguard_core::platform::AuthorityPlane,
    tls: &permguard_client::TlsOptions,
    trace: &Trace,
) -> Result<(), Failure> {
    use permguard_authority_contract::discovery::{Discovery, MANAGEMENT};

    // Discovery is public: read without the credential's token.
    let bare = permguard_client::TlsOptions {
        token: None,
        authorizer: None,
        ..tls.clone()
    };
    let document = permguard_client::documents::client(
        &authority.url,
        permguard_client::documents::Plane::Authority,
        &bare,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)?
    .configuration()
    .map_err(failed)?;
    let discovery: Discovery = serde_json::from_value(document).map_err(|error| {
        Failure::usage(format!(
            "the Authority Plane {} answers a discovery document this build does not read: \
             {error}",
            authority.identifier
        ))
    })?;
    discovery.contract.check().map_err(|error| {
        Failure::usage(format!(
            "the Authority Plane {}: {error}",
            authority.identifier
        ))
    })?;
    if discovery.contract.serves(MANAGEMENT) {
        trace.say(format!(
            "the Authority Plane {} serves the management level, contract {}",
            authority.identifier, discovery.contract.version
        ));
        return Ok(());
    }
    Err(Failure::usage(format!(
        "managed elsewhere: the Authority Plane {} serves no management, and its identities, \
         Identity Sources and permissions are managed at {}; nothing was sent to it",
        authority.identifier,
        discovery.contract.managed_at.as_deref().unwrap_or_default()
    ))
    .named(
        "validation",
        permguard_core::codes::client::MANAGEMENT_EXTERNAL,
    ))
}

/// Without a credential and without `--token-file`, there is no token in use.
fn no_client() -> Failure {
    Failure::usage(
        "no credential is configured: a certificate (--credential-cert and --credential-key) or an \
         SVID (--credential-spiffe-socket), with the Platform Plane (--platform-endpoint or \
         auth.client.platform_endpoint); or --token-file",
    )
}

/// What a token says of itself, read from its payload, unverified: the Authority Plane and every
/// Plane verify it, this only names it.
fn claims_of(token: &Secret) -> Result<serde_json::Value, Failure> {
    let unreadable = || Failure::usage("the token in use is not a JWT this command can read");
    let token = std::str::from_utf8(token.expose()).map_err(|_| unreadable())?;
    permguard_host_core::token::claims_of(token)
        .filter(|claims| claims["jti"].as_str().is_some())
        .ok_or_else(unreadable)
}

/// A claim's time as RFC 3339, when the token states it.
fn time_of(claims: &serde_json::Value, claim: &str) -> Option<String> {
    claims[claim].as_i64().map(permguard_core::time::to_rfc3339)
}

/// The destination `--resource` names, a Plane's or a Host's identifier, checked as the core
/// reads one: a reference or any other spelling is refused before anything is asked.
fn destination(resource: Option<String>) -> Result<Option<String>, Failure> {
    resource
        .map(|resource| {
            permguard_core::identifier::PermguardId::parse(&resource)
                .map(|identifier| identifier.to_string())
                .map_err(|error| {
                    Failure::usage(format!("--resource: {error}")).named(
                        "validation",
                        permguard_core::codes::common::INVALID_ARGUMENT,
                    )
                })
        })
        .transpose()
}

/// `authority whoami [--resource <identifier>]` (`req1-iam-community.md` CLI, Permissions: Who
/// reads the permission): the token toward the destination, `--token-file`'s or the client's, kept
/// or obtained now; its `sub`, `permguard_tenant`, the Identity Source that proved it, destination
/// and elements, and, from the caller's own identity (`…/identities:whoami`), the identity that
/// applies to its `sub` in its tenant, the permissions that give them.
fn whoami(globals: &Globals, resource: Option<String>, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let resource = destination(resource)?;
    // The token in use: a token given, sent with its key, or the client's, kept or obtained now.
    let (token, kept_in, given, client) =
        match crate::client_token::configured(globals, &store, trace)? {
            Some(crate::client_token::Configured::TokenFile(given)) => {
                let mut tls = crate::client_token::authority_tls(globals, &store, trace)?;
                let token = given.sent_on(&mut tls, trace)?;
                (token, None, Some(tls), None)
            }
            Some(_) => {
                let client =
                    crate::client_token::client(globals, &store, trace)?.ok_or_else(no_client)?;
                let (issued, kept_in) = client.token(resource.as_deref(), client.listener())?;
                (issued.token, kept_in, None, Some(client))
            }
            None => return Err(no_client()),
        };
    let claims = claims_of(&token)?;
    // The permissions that give the elements, from the caller's own identity: one that cannot be
    // read fails the command, never an answer without the permissions shown as complete.
    let (Some(subject), Some(audience)) = (claims["sub"].as_str(), claims["aud"].as_str()) else {
        return Err(Failure::usage(
            "the token names no `sub` or no `aud`: no identity can be read for it",
        )
        .named(
            "validation",
            permguard_core::codes::common::INVALID_ARGUMENT,
        ));
    };
    // A Host's or a Plane's token carries no `permguard_tenant`: its identity is `platform`'s.
    let tenant = claims[permguard_authority_contract::claims::TENANT]["id"]
        .as_str()
        .unwrap_or(crate::args::PLATFORM);
    let unread = |read: Failure| Failure {
        message: format!(
            "the permissions of {subject} toward {audience} could not be read from its own \
             identity: {}",
            read.message
        ),
        ..read
    };
    let explaining = match given {
        Some(tls) => authority_over(globals, &store, tls, trace),
        None => authority(globals, trace),
    }
    .map_err(unread)?;
    let own = explaining
        .whoami(tenant, Some(audience))
        .map_err(|failure| unread(Failure::from_client(&failure)))?;
    let token_from = if client.is_some() {
        "client"
    } else {
        "token file"
    };
    // The token in use once its own identity is read: a kept token refused there was dropped and
    // another asked (D-WP41-3), and that one is what this command names.
    let (claims, kept_in) = match &client {
        Some(client) => {
            let (issued, kept_in) = client.token(resource.as_deref(), client.listener())?;
            (claims_of(&issued.token)?, kept_in)
        }
        None => (claims, kept_in),
    };
    let details = &claims[permguard_authority_contract::claims::AUTHORIZATION_DETAILS];
    let mut operations: Vec<String> = details
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|element| element["actions"].as_array().cloned().unwrap_or_default())
        .filter_map(|action| action.as_str().map(str::to_owned))
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    operations.retain(|operation| seen.insert(operation.clone()));
    let now = permguard_core::time::unix_now();
    let expires_in = claims["exp"].as_u64().map(|exp| exp.saturating_sub(now));
    crate::session::render(
        &WhoamiReport {
            subject: claims["sub"].clone(),
            tenant: claims[permguard_authority_contract::claims::TENANT].clone(),
            identity_source: claims[permguard_authority_contract::claims::IDENTITY_SOURCE].clone(),
            client_id: claims["client_id"].clone(),
            resource: claims["aud"].clone(),
            authorization_details: details.clone(),
            operations,
            identity: own.identifier,
            permissions: own.permissions,
            jti: claims["jti"].clone(),
            issuer: claims["iss"].clone(),
            issued_at: time_of(&claims, "iat"),
            expires_at: time_of(&claims, "exp"),
            expires_in,
            token_from,
            kept_in: kept_in.map(|path| path.display().to_string()),
        },
        globals.output,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// What `whoami` answers.
#[derive(Debug, serde::Serialize)]
struct WhoamiReport {
    subject: serde_json::Value,
    tenant: serde_json::Value,
    identity_source: serde_json::Value,
    client_id: serde_json::Value,
    resource: serde_json::Value,
    authorization_details: serde_json::Value,
    operations: Vec<String>,
    identity: String,
    permissions: Vec<String>,
    jti: serde_json::Value,
    issuer: serde_json::Value,
    issued_at: Option<String>,
    expires_at: Option<String>,
    expires_in: Option<u64>,
    /// Where the token in use came from: the `client`'s credential, or a `token file`.
    token_from: &'static str,
    kept_in: Option<String>,
}

impl crate::output::Report for WhoamiReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let text = |value: &serde_json::Value| value.as_str().unwrap_or("none").to_owned();
        writeln!(out, "sub:         {}", text(&self.subject))?;
        let tenant = match (self.tenant["id"].as_str(), self.tenant["type"].as_str()) {
            (Some(id), Some(kind)) => format!("{id}, type {kind}"),
            _ => "none: a Host or a Plane".to_owned(),
        };
        writeln!(out, "tenant:      {tenant}")?;
        let source = match (
            self.identity_source["name"].as_str(),
            self.identity_source["method"].as_str(),
        ) {
            (Some(name), Some(method)) => format!("{name}, {method}"),
            _ => text(&self.client_id),
        };
        writeln!(out, "source:      {source}")?;
        writeln!(out, "resource:    {}", text(&self.resource))?;
        // An identity that gives nothing toward the destination: toward the Authority Plane its
        // token reads only its own identity (Identities and permissions, Its own identity).
        let permissions = if self.permissions.is_empty() {
            format!("none: {} gives nothing here", self.identity)
        } else {
            self.permissions.join(", ")
        };
        writeln!(out, "permissions: {permissions}")?;
        writeln!(out, "operations:  {}", self.operations.join(", "))
    }
}

/// `authority token forget`: the client's kept token dropped, valid still until it expires.
fn forget(globals: &Globals, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let client = crate::client_token::client(globals, &store, trace)?.ok_or_else(no_client)?;
    let path = client.cache_toward_authority()?.ok_or_else(no_client)?;
    let forgotten = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(Failure::internal(format!("{}: {error}", path.display())));
        }
    };
    let said = if forgotten {
        format!(
            "the token kept in {} is forgotten: it stays valid until it expires",
            path.display()
        )
    } else {
        format!("no token is kept in {}: nothing to forget", path.display())
    };
    shown(
        &serde_json::json!({
            "forgotten": forgotten,
            "kept_in": path.display().to_string(),
        }),
        Said(said),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority token revoke`: the token in use, `--token-file`'s or the client's kept one toward
/// the Authority Plane, revoked and dropped; never a token obtained only to be revoked.
fn revoke_in_use(globals: &Globals, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let (jti, kept_in, authority) = match crate::client_token::configured(globals, &store, trace)? {
        Some(crate::client_token::Configured::TokenFile(given)) => {
            let mut tls = crate::client_token::authority_tls(globals, &store, trace)?;
            let token = given.sent_on(&mut tls, trace)?;
            let jti = claims_of(&token)?["jti"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            (jti, None, authority_over(globals, &store, tls, trace)?)
        }
        Some(_) => {
            let client =
                crate::client_token::client(globals, &store, trace)?.ok_or_else(no_client)?;
            match client.kept()? {
                Some((issued, path)) => {
                    let jti = claims_of(&issued.token)?["jti"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned();
                    // Revoked by its own bearer: the kept token, on the client's connection.
                    (jti, Some(path), authority(globals, trace)?)
                }
                None => {
                    let reason = "no token is kept for this client: nothing to revoke";
                    shown(
                        &serde_json::json!({ "revoked": null, "reason": reason }),
                        Said(reason.to_owned()),
                        globals,
                        trace,
                    )?;
                    return Ok(ExitCode::from(EXIT_READY));
                }
            }
        }
        None => return Err(no_client()),
    };
    let revoked = authority.revoke_token(&idempotency_key(), &jti);
    // Revoked now, or refused as revoked or expired already: either way it is not kept.
    if let Some(path) = &kept_in
        && revoked.as_ref().map_or_else(
            |failure| failure.reason == permguard_core::codes::common::UNAUTHENTICATED,
            |_| true,
        )
    {
        let _ = std::fs::remove_file(path);
    }
    let revoked = revoked.map_err(failed)?;
    shown(&revoked, RevokedView(revoked.clone()), globals, trace)?;
    Ok(ExitCode::from(EXIT_READY))
}

fn failed(failure: permguard_client::Failure) -> Failure {
    Failure::from_client(&failure)
}

/// Runs one `authority …` command.
pub fn authority_command(
    globals: &Globals,
    action: AuthorityAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    match action {
        AuthorityAction::IdentitySources { action } => identity_sources(globals, action, trace),
        AuthorityAction::Identities { action } => identities(globals, action, trace),
        AuthorityAction::Permissions { action } => permissions(globals, action, trace),
        AuthorityAction::Tokens { action } => tokens(globals, action, trace),
        AuthorityAction::Revocations { action } => revocations::run(globals, action, trace),
        AuthorityAction::Bootstrap {
            server_config,
            file,
        } => bootstrap(globals, server_config.as_deref(), &file, trace),
        AuthorityAction::Plans { action } => plans(globals, action, trace),
        AuthorityAction::Whoami { resource } => whoami(globals, resource, trace),
        AuthorityAction::Token {
            action: Some(TokenAction::Forget),
            ..
        } => forget(globals, trace),
        AuthorityAction::Token {
            action: Some(TokenAction::Revoke),
            ..
        } => revoke_in_use(globals, trace),
        AuthorityAction::Token {
            action: None,
            resource,
            lifetime,
            out,
        } => {
            let out = out.ok_or_else(|| Failure::usage("the token is written to --out <file>"))?;
            token(globals, resource, lifetime, &out, trace)
        }
    }
}

/// Every item of a listing, page after page, until the page that names no next one. A page that
/// answers a token answered already is refused, or a server at fault would be asked for ever.
fn every_page<T>(
    mut page: impl FnMut(Option<&str>) -> Result<(Vec<T>, String), permguard_client::Failure>,
) -> Result<Vec<T>, Failure> {
    let mut every = Vec::new();
    let mut answered = BTreeSet::new();
    let mut next: Option<String> = None;
    loop {
        let (items, token) = page(next.as_deref()).map_err(failed)?;
        every.extend(items);
        if token.is_empty() {
            return Ok(every);
        }
        if !answered.insert(token.clone()) {
            return Err(Failure::unavailable(
                "the Authority Plane named as the next page a page it had answered already: the \
                 listing has no end",
            ));
        }
        next = Some(token);
    }
}

/// The Identity Sources `identity-sources list` reads, by tenant, each with its tenant's revision:
/// `tenant`'s, or, when none is named, those of every tenant the caller manages, `platform`'s of
/// `tenant_type` alone when it names one, each tenant read
/// by its own listing so its sources and its revision come from one answer. Beside them, every two
/// sources of that listing that hold together what one source alone may, as its first page
/// answers them.
fn sources_by_tenant(
    authority: &(dyn Management + Send + Sync),
    tenant: Option<String>,
    tenant_type: Option<&str>,
) -> Result<(Vec<TenantSources>, Vec<IdentitySourceOverlap>), Failure> {
    let named = tenant.is_some();
    let mut overlaps = Vec::new();
    let tenants = match &tenant {
        Some(tenant) => vec![tenant.clone()],
        None => {
            let mut tenants: Vec<String> = Vec::new();
            for listed in every_page(|page| {
                let listed = authority.identity_sources(EVERY_TENANT, tenant_type, page)?;
                if page.is_none() {
                    overlaps = listed.overlaps;
                }
                Ok((listed.identity_sources, listed.next_page_token))
            })? {
                if !tenants.contains(&listed.tenant) {
                    tenants.push(listed.tenant);
                }
            }
            tenants
        }
    };
    tenants
        .into_iter()
        .map(|tenant| {
            let mut revision = 0;
            let mut tenant_s = Vec::new();
            let sources = every_page(|page| {
                let listed = authority.identity_sources(&tenant, tenant_type, page)?;
                if page.is_none() {
                    revision = listed.revision;
                    tenant_s = listed.overlaps;
                }
                Ok((listed.identity_sources, listed.next_page_token))
            })?;
            if named {
                overlaps = tenant_s;
            }
            Ok(TenantSources {
                tenant,
                revision,
                sources,
            })
        })
        .collect::<Result<Vec<_>, Failure>>()
        .map(|tenants| (tenants, overlaps))
}

/// `authority plans …`: a change under `operations.dual_control`, read and approved by another
/// principal than its planner.
fn plans(
    globals: &Globals,
    action: AuthorityPlansAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    let plan = match action {
        AuthorityPlansAction::Get { plan } => authority.plan(&plan),
        AuthorityPlansAction::Approve { plan } => authority.approve_plan(&idempotency_key(), &plan),
    }
    .map_err(failed)?;
    shown(&plan, PlanView(plan.clone()), globals, trace)?;
    Ok(ExitCode::from(EXIT_READY))
}

fn tokens(globals: &Globals, action: TokensAction, trace: &Trace) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        TokensAction::List {
            identity,
            tenant,
            status,
        } => {
            let tokens = every_page(|page| {
                let listed = match identity.as_deref() {
                    Some(identity) => authority.identity_tokens(
                        tenant.as_deref().unwrap_or(crate::args::PLATFORM),
                        identity,
                        status.as_deref(),
                        page,
                    )?,
                    None => authority.tokens(status.as_deref(), page)?,
                };
                Ok((listed.tokens, listed.next_page_token))
            })?;
            shown(&tokens, TokenTable(tokens.clone()), globals, trace)?;
        }
        TokensAction::Revoke { jti } => {
            let revoked = authority
                .revoke_token(&idempotency_key(), &jti)
                .map_err(failed)?;
            shown(&revoked, RevokedView(revoked.clone()), globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority token [--resource <identifier>]`: a token toward the destination, the Authority
/// Plane when left out, for the configured credential, written to a new owner-only file: a
/// certificate's or an SVID's, bound to it, for mTLS listeners.
fn token(
    globals: &Globals,
    resource: Option<String>,
    lifetime: Option<u64>,
    out: &Path,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let resource = destination(resource)?;
    let reserved;
    let answer = match crate::client_token::configured(globals, &store, trace)? {
        Some(crate::client_token::Configured::TokenFile(_)) | None => {
            return Err(Failure::usage(
                "a token is obtained with the client's credential: a certificate \
                 (--credential-cert) or an SVID (--credential-spiffe-socket)",
            ));
        }
        Some(_) => {
            let client =
                crate::client_token::client(globals, &store, trace)?.ok_or_else(no_client)?;
            reserved = Reserved::claim(&rooted_file(globals, out))?;
            let issued = client.issue(resource.as_deref(), lifetime)?;
            let token = std::str::from_utf8(issued.token.expose())
                .map_err(|_| Failure::internal("the token is not text"))?
                .to_owned();
            let claims = claims_of(&issued.token)?;
            serde_json::json!({
                "token": token,
                "expires_in": issued
                    .expires_at
                    .saturating_sub(permguard_core::time::unix_now()),
                "scope": claims["scope"],
                "authorization_details": claims[permguard_authority_contract::claims::AUTHORIZATION_DETAILS],
            })
        }
    };
    reserved.fill(answer["token"].as_str().unwrap_or_default().as_bytes())?;
    shown(
        &serde_json::json!({
            "token_file": out.display().to_string(),
            "expires_in": answer["expires_in"],
            "scope": answer["scope"],
            "authorization_details": answer["authorization_details"],
        }),
        Said(format!(
            "token written to {}; expires in {}s",
            out.display(),
            answer["expires_in"]
        )),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// The Authority Plane's space on a claimed volume and its state there, `spaces/<plane_id>/data/`,
/// as the Host's registry names it.
fn authority_space(
    held: &permguard_host_core::storage::volume::Volume,
    volume: &Path,
) -> Result<(permguard_host::spaces::Space, std::path::PathBuf), Failure> {
    permguard_host::spaces::space_at(
        held.root(),
        permguard_core::identifier::Kind::AuthorityPlane,
    )
    .map_err(|error| Failure::unavailable(format!("{}: {error}", volume.display())))?
    .map(|space| {
        let state = held
            .root()
            .join(space.directory())
            .join(permguard_host::spaces::DATA);
        (space, state)
    })
    .filter(|(_, state)| state.is_dir())
    .ok_or_else(|| {
        Failure::usage(format!(
            "{} holds no Authority Plane: start the server with the Authority Plane once",
            volume.display()
        ))
    })
    .and_then(|found| {
        // A store of another layout is never read, offline as at a start (SEC-055).
        let manifest = permguard_host_core::storage::layout::Layout::open(
            held,
            permguard_authority_plane::layout::SUBSYSTEM,
        )
        .and_then(|layout| layout.manifest())
        .map_err(|error| Failure::unavailable(format!("{}: {error}", volume.display())))?;
        permguard_authority_plane::layout::judge(manifest.map(|manifest| manifest.version), true)
            .map_err(|refused| Failure::usage(refused.to_string()))?;
        Ok(found)
    })
}

/// A member of a source file that names a file, `{ file }`, read and sent in its place as
/// `{ pem }`; one written `{ pem }` or `{ url }` is sent as it is.
fn material(base: &Path, member: &mut serde_json::Value, label: &str) -> Result<(), Failure> {
    let Some(named) = member.as_object() else {
        return Ok(());
    };
    let Some(file) = named.get("file") else {
        return Ok(());
    };
    let (Some(file), 1) = (file.as_str(), named.len()) else {
        return Err(Failure::usage(format!(
            "`{label}` is one of `{{ file }}`, `{{ pem }}` or `{{ url }}`"
        )));
    };
    let pem = pem_of(base, Path::new(file), label)?;
    *member = serde_json::json!({ "pem": pem });
    Ok(())
}

/// The Identity Source `path` holds, as `identity-sources create` and `update` read it: `name`,
/// `kind` and the members of its kind's settings, sent as they are written, so any kind the
/// Authority Plane's discovery declares is written the same way; but for the files it names, each
/// read and sent in place of its path: `anchor: { file }`, an `oidc` source's
/// `tls: { anchor: { file } }`, each `crl`'s `{ file }` and its `issuer: { file }`, and
/// `bundle.initial`.
fn source_file(globals: &Globals, path: &Path) -> Result<IdentitySource, Failure> {
    let path = rooted_file(globals, path);
    let bytes = crate::confirm::read_named(&path, "--file", "Identity Source", MOST_DOCUMENT)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
    let mut source: IdentitySource = serde_norway::from_str(text)
        .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let named = |failure: Failure| Failure {
        message: format!("{}: {}", path.display(), failure.message),
        ..failure
    };
    if let Some(anchor) = source.settings.get_mut("anchor") {
        material(base, anchor, "anchor").map_err(named)?;
    }
    if let Some(anchor) = source
        .settings
        .get_mut("tls")
        .and_then(|tls| tls.get_mut("anchor"))
    {
        material(base, anchor, "tls.anchor").map_err(named)?;
    }
    // Each CRL, `{ file }`, `{ pem }` or `{ url }`, with the `issuer: { file }` that signs it
    // when it is not an anchor.
    let crl_material = |crl: &mut serde_json::Value| -> Result<(), Failure> {
        let mut issuer = crl
            .as_object_mut()
            .and_then(|members| members.remove("issuer"));
        if let Some(issuer) = issuer.as_mut() {
            material(base, issuer, "CRL's issuer")?;
        }
        material(base, crl, "CRL")?;
        if let (Some(issuer), Some(members)) = (issuer, crl.as_object_mut()) {
            members.insert("issuer".to_owned(), issuer);
        }
        Ok(())
    };
    match source.settings.get_mut("crl") {
        Some(serde_json::Value::Array(crls)) => {
            for crl in crls {
                crl_material(crl).map_err(named)?;
            }
        }
        Some(crl) => crl_material(crl).map_err(named)?,
        None => {}
    }
    if let Some(initial) = source
        .settings
        .get_mut("bundle")
        .and_then(|bundle| bundle.get_mut("initial"))
        && let Some(file) = initial.as_str()
    {
        let file = Path::new(file);
        let named_file = if file.is_absolute() {
            file.to_owned()
        } else {
            base.join(file)
        };
        let bytes = crate::confirm::read_named(&named_file, "--file", "first bundle", MOST_READ)?;
        *initial = serde_json::Value::String(String::from_utf8(bytes).map_err(|_| {
            Failure::usage(format!("{}: the bundle is not UTF-8", named_file.display()))
        })?);
    }
    Ok(source)
}

/// The PEM text of `file`, named relative to the source file's folder `base`; a CRL in DER is
/// sent as PEM.
fn pem_of(base: &Path, file: &Path, label: &str) -> Result<String, Failure> {
    let path = if file.is_absolute() {
        file.to_owned()
    } else {
        base.join(file)
    };
    let bytes = crate::confirm::read_named(&path, "--file", label, MOST_READ)?;
    if bytes.starts_with(b"-----BEGIN ") {
        return String::from_utf8(bytes)
            .map_err(|_| Failure::usage(format!("{}: not UTF-8 PEM", path.display())));
    }
    if label != "CRL" {
        return Err(Failure::usage(format!(
            "{}: the anchor is PEM certificates",
            path.display()
        )));
    }
    use base64::Engine as _;
    let text = base64::engine::general_purpose::STANDARD.encode(bytes);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect();
    Ok(format!(
        "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
        lines.join("\n")
    ))
}

/// The file `apply` reads (`req1-iam-community.md` The contract of an Authority Plane): what
/// `export` wrote, one part, or the bootstrap bundle, which holds both. Each `apply` reads its own
/// part and leaves the other to the other `apply`; any other field is refused.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyFile {
    version: u32,
    tenant: String,
    /// The type of `platform`'s sources an exported file holds.
    #[serde(rename = "type")]
    tenant_type: Option<String>,
    revision: Option<u64>,
    identity_sources: Option<Vec<IdentitySource>>,
    identities: Option<Vec<permguard_authority_contract::management::IdentityDocument>>,
}

impl ApplyFile {
    /// Its Identity Sources, as `identity-sources apply` sends them: of the type the file names,
    /// or, in the bootstrap bundle, which names none, of the one type its sources each state.
    fn identity_sources(self) -> Option<IdentitySourcesDocument> {
        let identity_sources = self.identity_sources?;
        let tenant_type = self.tenant_type.or_else(|| {
            let mut stated = identity_sources.iter().map(|source| source.r#type.as_ref());
            let first = stated.next().flatten()?;
            stated
                .all(|other| other == Some(first))
                .then(|| first.clone())
        });
        Some(IdentitySourcesDocument {
            version: u64::from(self.version),
            tenant: self.tenant,
            r#type: tenant_type,
            revision: self.revision,
            identity_sources,
        })
    }

    /// Its identities, as `identities apply` sends them.
    fn identities(self) -> Option<IdentitiesDocument> {
        Some(IdentitiesDocument {
            version: self.version,
            tenant: self.tenant,
            revision: self.revision,
            identities: self.identities?,
        })
    }
}

/// The `part` of the file `apply --file` names, of the tenant `--tenant` names, taken by `take`;
/// a file without it is refused.
fn apply_file<T>(
    globals: &Globals,
    path: &Path,
    label: &str,
    tenant: &str,
    part: &str,
    take: impl FnOnce(ApplyFile) -> Option<T>,
) -> Result<T, Failure> {
    let path = rooted_file(globals, path);
    let bytes = crate::confirm::read_named(&path, "--file", label, MOST_DOCUMENT)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
    let file: ApplyFile = serde_norway::from_str(text)
        .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
    if file.tenant != tenant {
        return Err(Failure::usage(format!(
            "{} holds the {label} of `{}`, not of `{tenant}`",
            path.display(),
            file.tenant
        )));
    }
    take(file).ok_or_else(|| Failure::usage(format!("{}: no `{part}`", path.display())))
}

/// The type `--type` names for the Identity Sources of `tenant` (`req1-iam-community.md` CLI):
/// `platform`'s each carry one, which a call on one type names, `required` where the call acts on
/// one type alone; the sources of an Account ID tenant carry none, so a type there is refused.
fn sources_type(
    tenant: &str,
    tenant_type: Option<String>,
    required: bool,
) -> Result<Option<String>, Failure> {
    match (crate::target::tenant(Some(tenant))?, tenant_type) {
        (Tenant::Platform, None) if required => Err(Failure::usage(
            "--type, `administration` or `application`, names the type of `platform`'s Identity \
             Sources: required for the tenant `platform`",
        )),
        (Tenant::Account(_), Some(_)) => Err(Failure::usage(format!(
            "--type is `platform`'s alone: the Identity Sources of `{tenant}` carry no type"
        ))),
        (_, tenant_type) => Ok(tenant_type),
    }
}

/// Writes what `export` answered to a new file, the file claimed first so the answer has
/// somewhere to go; `-o json` says what it wrote, and the terminal nothing, the file being the
/// answer.
fn exported<T: serde::Serialize>(
    globals: &Globals,
    out: &Path,
    export: impl FnOnce() -> Result<T, permguard_client::Failure>,
    said: impl FnOnce(&T) -> serde_json::Value,
    trace: &Trace,
) -> Result<(), Failure> {
    let reserved = Reserved::claim(&rooted_file(globals, out))?;
    let document = export().map_err(failed)?;
    let text = serde_norway::to_string(&document).map_err(Failure::internal)?;
    if text.len() > MOST_DOCUMENT {
        return Err(Failure::usage(format!(
            "{} would take {} bytes, past the {MOST_DOCUMENT} bytes `--file` reads: no file is \
             written; list them by page or one by one",
            out.display(),
            text.len()
        ))
        .named(
            ErrorClass::Conflict.as_str(),
            permguard_core::codes::iam::EXPORT_TOO_LARGE,
        ));
    }
    reserved.fill(text.as_bytes())?;
    let mut summary = said(&document);
    summary["file"] = serde_json::Value::String(out.display().to_string());
    shown(&summary, Exported, globals, trace)
}

/// The source `name` of `tenant`, of the type `of` names: one of another type is answered as no
/// source at all, so a command on one type of `platform`'s sources never acts on the other's.
fn source_of_type(
    authority: &(dyn Management + Send + Sync),
    tenant: &str,
    name: &str,
    tenant_type: Option<&str>,
) -> Result<permguard_authority_contract::management::IdentitySourceGot, Failure> {
    let got = authority.identity_source(tenant, name).map_err(failed)?;
    if let Some(wanted) = tenant_type
        && got.identity_source.r#type.as_deref() != Some(wanted)
    {
        return Err(Failure::usage(format!(
            "no Identity Source `{name}` of type `{wanted}` in `{tenant}`"
        ))
        .named("not_found", permguard_core::codes::common::NOT_FOUND));
    }
    Ok(got)
}

/// `authority identity-sources …`: each on a tenant's sources, and for `platform` on those of the
/// one type `--type` names (`req1-iam-community.md` CLI).
fn identity_sources(
    globals: &Globals,
    action: IdentitySourcesAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    let terms = |expected_revision: Option<u64>, plan: PlanArgs| SourceTerms {
        expected_revision,
        plan: plan.plan,
    };
    // A change by name, `disable`, `enable` or `retire`, on a source of the type named.
    let by_name = |name: &str,
                   of: SourcesOf,
                   verb: &'static str,
                   change: &dyn Fn(
        &str,
        &str,
    ) -> Result<
        permguard_authority_contract::management::IdentitySourceAnswer,
        permguard_client::Failure,
    >|
     -> Result<(), Failure> {
        let tenant_type = sources_type(&of.tenant, of.tenant_type, true)?;
        source_of_type(authority.as_ref(), &of.tenant, name, tenant_type.as_deref())?;
        let changed = change(&of.tenant, name).map_err(failed)?;
        shown(
            &changed,
            SourceChanged {
                verb,
                answer: changed.clone(),
            },
            globals,
            trace,
        )
    };
    match action {
        IdentitySourcesAction::List {
            tenant,
            tenant_type,
        } => {
            let tenant_type = match &tenant {
                Some(tenant) => sources_type(tenant, tenant_type, false)?,
                None => tenant_type,
            };
            let (tenants, overlaps) =
                sources_by_tenant(authority.as_ref(), tenant, tenant_type.as_deref())?;
            for overlap in &overlaps {
                crate::trace::warn(overlap_warning(overlap));
            }
            let sources: Vec<_> = tenants
                .iter()
                .flat_map(|tenant| tenant.sources.iter().cloned())
                .collect();
            shown(&sources, SourceTable(tenants), globals, trace)?;
        }
        IdentitySourcesAction::Get { name, of } => {
            let tenant_type = sources_type(&of.tenant, of.tenant_type, true)?;
            let got = source_of_type(
                authority.as_ref(),
                &of.tenant,
                &name,
                tenant_type.as_deref(),
            )?;
            shown(&got, SourceView(got.clone()), globals, trace)?;
        }
        IdentitySourcesAction::Create {
            file,
            of,
            expected_revision,
            plan,
        } => {
            let source = typed_source(globals, &file, &of)?;
            let created = authority
                .create_identity_source(
                    &idempotency_key(),
                    &of.tenant,
                    &source,
                    &terms(expected_revision, plan),
                )
                .map_err(failed)?;
            shown(
                &created,
                SourceChanged {
                    verb: "created",
                    answer: created.clone(),
                },
                globals,
                trace,
            )?;
        }
        IdentitySourcesAction::Update {
            file,
            of,
            expected_revision,
            plan,
        } => {
            // The type is never changed: the Authority Plane refuses a source held of another.
            let source = typed_source(globals, &file, &of)?;
            let updated = authority
                .update_identity_source(
                    &idempotency_key(),
                    &of.tenant,
                    &source,
                    &terms(expected_revision, plan),
                )
                .map_err(failed)?;
            shown(
                &updated,
                SourceChanged {
                    verb: "updated",
                    answer: updated.clone(),
                },
                globals,
                trace,
            )?;
        }
        IdentitySourcesAction::Disable {
            name,
            of,
            expected_revision,
            plan,
        } => {
            let terms = terms(expected_revision, plan);
            by_name(&name, of, "disabled", &|tenant, name| {
                authority.set_identity_source_enabled(
                    &idempotency_key(),
                    tenant,
                    name,
                    false,
                    &terms,
                )
            })?;
        }
        IdentitySourcesAction::Enable {
            name,
            of,
            expected_revision,
            plan,
        } => {
            let terms = terms(expected_revision, plan);
            by_name(&name, of, "enabled", &|tenant, name| {
                authority.set_identity_source_enabled(
                    &idempotency_key(),
                    tenant,
                    name,
                    true,
                    &terms,
                )
            })?;
        }
        IdentitySourcesAction::Retire {
            name,
            of,
            expected_revision,
            plan,
        } => {
            let terms = terms(expected_revision, plan);
            by_name(&name, of, "retired", &|tenant, name| {
                authority.retire_identity_source(&idempotency_key(), tenant, name, &terms)
            })?;
        }
        IdentitySourcesAction::Export { out, of } => {
            let tenant_type = sources_type(&of.tenant, of.tenant_type, true)?;
            exported(
                globals,
                &out,
                || authority.export_identity_sources(&of.tenant, tenant_type.as_deref()),
                |document| {
                    serde_json::json!({
                        "tenant": document.tenant,
                        "type": document.r#type,
                        "revision": document.revision,
                        "identity_sources": document.identity_sources.len(),
                    })
                },
                trace,
            )?;
        }
        IdentitySourcesAction::Apply {
            file,
            of,
            prune,
            dry_run,
            plan,
        } => {
            let tenant_type = sources_type(&of.tenant, of.tenant_type, true)?;
            let mut document = apply_file(
                globals,
                &file,
                "Identity Sources",
                &of.tenant,
                "identity_sources",
                ApplyFile::identity_sources,
            )?;
            if document.r#type != tenant_type {
                return Err(Failure::usage(format!(
                    "{} holds the Identity Sources of type `{}`, not of type `{}`: a file is \
                     applied to the sources of the type it holds",
                    file.display(),
                    document.r#type.as_deref().unwrap_or("none"),
                    tenant_type.as_deref().unwrap_or("none")
                )));
            }
            document.r#type = tenant_type;
            let applied = authority
                .apply_identity_sources(
                    &idempotency_key(),
                    &document,
                    &ApplyTerms {
                        prune,
                        dry_run,
                        allow_widen: false,
                        plan: plan.plan,
                    },
                )
                .map_err(failed)?;
            shown(
                &applied,
                SourcesApplied {
                    tenant: of.tenant,
                    applied: applied.clone(),
                },
                globals,
                trace,
            )?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// The source `file` holds, of the type `of` names, as `create` and `update` send it: a file that
/// states another type is refused, never sent under either.
fn typed_source(globals: &Globals, file: &Path, of: &SourcesOf) -> Result<IdentitySource, Failure> {
    let tenant_type = sources_type(&of.tenant, of.tenant_type.clone(), true)?;
    let mut source = source_file(globals, file)?;
    if let Some(stated) = &source.r#type
        && Some(stated) != tenant_type.as_ref()
    {
        return Err(Failure::usage(format!(
            "{} states the type `{stated}`, not the type `{}` --type names: a source has one type",
            file.display(),
            tenant_type.as_deref().unwrap_or("none")
        )));
    }
    source.r#type = tenant_type;
    Ok(source)
}

/// `authority identities …`.
fn identities(
    globals: &Globals,
    action: IdentitiesAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        IdentitiesAction::List {
            tenant,
            identifier,
            source,
        } => {
            let tenant = tenant.as_deref().unwrap_or(EVERY_TENANT);
            let filter = IdentityFilter { identifier, source };
            let tenants = every_page(|page| {
                let listed = authority.identities(tenant, &filter, page)?;
                Ok((listed.tenants, listed.next_page_token))
            })?;
            shown(&tenants, IdentityTable::of(&tenants), globals, trace)?;
        }
        IdentitiesAction::Get { name, tenant } => {
            let got = authority.identity(&tenant, &name).map_err(failed)?;
            shown(&got, IdentityView(got.clone()), globals, trace)?;
        }
        IdentitiesAction::Create {
            name,
            tenant,
            tenant_type,
            sources,
            subject,
            identifier,
            description,
        } => {
            let created = authority
                .create_identity(
                    &idempotency_key(),
                    &tenant,
                    &NewIdentity {
                        name,
                        r#type: tenant_type,
                        description,
                        sources,
                        subject,
                        identifier,
                    },
                )
                .map_err(failed)?;
            shown(
                &created,
                IdentityChanged {
                    verb: "created",
                    answer: created.clone(),
                },
                globals,
                trace,
            )?;
        }
        IdentitiesAction::Update {
            name,
            tenant,
            description,
            sources,
            expected_revision,
        } => {
            let updated = authority
                .update_identity(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    &IdentityUpdate {
                        description,
                        sources: (!sources.is_empty()).then_some(sources),
                        expected_revision,
                    },
                )
                .map_err(failed)?;
            shown(
                &updated,
                IdentityChanged {
                    verb: "updated",
                    answer: updated.clone(),
                },
                globals,
                trace,
            )?;
        }
        IdentitiesAction::Suspend {
            name,
            tenant,
            expected_revision,
        } => {
            let suspended = authority
                .set_identity_suspended(&idempotency_key(), &tenant, &name, true, expected_revision)
                .map_err(failed)?;
            shown(
                &suspended,
                IdentityChanged {
                    verb: "suspended",
                    answer: suspended.clone(),
                },
                globals,
                trace,
            )?;
        }
        IdentitiesAction::Resume {
            name,
            tenant,
            expected_revision,
        } => {
            let resumed = authority
                .set_identity_suspended(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    false,
                    expected_revision,
                )
                .map_err(failed)?;
            shown(
                &resumed,
                IdentityChanged {
                    verb: "resumed",
                    answer: resumed.clone(),
                },
                globals,
                trace,
            )?;
        }
        IdentitiesAction::Delete {
            name,
            tenant,
            expected_revision,
            allow_widen,
        } => {
            let deleted = authority
                .delete_identity(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    Removal {
                        expected_revision,
                        allow_widen,
                    },
                )
                .map_err(failed)?;
            shown(
                &deleted,
                IdentitiesChanged {
                    what: format!("identity {name} deleted"),
                    answer: deleted.clone(),
                },
                globals,
                trace,
            )?;
        }
        IdentitiesAction::Explain {
            name,
            tenant,
            resource,
        } => {
            let explained = authority
                .explain_identity(&tenant, &name, &resource)
                .map_err(failed)?;
            shown(&explained, ExplainedView(explained.clone()), globals, trace)?;
        }
        IdentitiesAction::Permissions { action } => {
            identity_permissions(authority.as_ref(), globals, action, trace)?;
        }
        IdentitiesAction::Export { out, tenant } => {
            exported(
                globals,
                &out,
                || authority.export_identities(&tenant),
                |document| {
                    serde_json::json!({
                        "tenant": document.tenant,
                        "revision": document.revision,
                        "identities": document.identities.len(),
                    })
                },
                trace,
            )?;
        }
        IdentitiesAction::Apply {
            file,
            tenant,
            prune,
            dry_run,
            allow_widen,
        } => {
            let document = apply_file(
                globals,
                &file,
                "identities",
                &tenant,
                "identities",
                ApplyFile::identities,
            )?;
            let applied = authority
                .apply_identities(
                    &idempotency_key(),
                    &document,
                    &ApplyTerms {
                        prune,
                        dry_run,
                        allow_widen,
                        plan: None,
                    },
                )
                .map_err(failed)?;
            shown(
                &applied,
                IdentitiesChanged {
                    what: format!("identities of {tenant} applied"),
                    answer: applied.clone(),
                },
                globals,
                trace,
            )?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority identities permissions …`.
fn identity_permissions(
    authority: &(dyn Management + Send + Sync),
    globals: &Globals,
    action: IdentityPermissionsAction,
    trace: &Trace,
) -> Result<(), Failure> {
    match action {
        IdentityPermissionsAction::List { name, tenant } => {
            let listed = authority.assignments(&tenant, &name).map_err(failed)?;
            shown(&listed, AssignmentsView(listed.clone()), globals, trace)
        }
        IdentityPermissionsAction::Attach {
            name,
            tenant,
            resource,
            assignments,
            expected_revision,
            barrier,
            expire_after,
            max_session,
            plan,
        } => {
            let attached = authority
                .attach_permission(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    &Attach {
                        resource,
                        assignments,
                        expected_revision,
                        barrier,
                        expire_after: expire_after.map(|duration| duration.as_secs()),
                        max_session: max_session.map(|duration| duration.as_secs()),
                        plan: plan.plan,
                    },
                )
                .map_err(failed)?;
            shown(&attached, AttachedView(attached.clone()), globals, trace)
        }
        IdentityPermissionsAction::Detach {
            name,
            assignment,
            tenant,
            resource,
            expected_revision,
            allow_widen,
        } => {
            let detached = match (assignment, resource) {
                (Some(id), _) => Detached::Assignment(id),
                (None, Some(resource)) => Detached::Destination(resource),
                (None, None) => {
                    return Err(Failure::usage(
                        "name what is detached: one assignment by its id, or a destination with \
                         --resource",
                    ));
                }
            };
            let answered = authority
                .detach_permission(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    &detached,
                    Removal {
                        expected_revision,
                        allow_widen,
                    },
                )
                .map_err(failed)?;
            shown(
                &answered,
                IdentitiesChanged {
                    what: format!("assignments of {name} detached"),
                    answer: answered.clone(),
                },
                globals,
                trace,
            )
        }
    }
}

/// `authority permissions …`.
fn permissions(
    globals: &Globals,
    action: PermissionsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        PermissionsAction::List => {
            let mut version = String::new();
            let listed = every_page(|page| {
                let listed = authority.permissions(page)?;
                version = listed.version;
                Ok((listed.permissions, listed.next_page_token))
            })?;
            shown(
                &listed,
                Catalogue {
                    version,
                    permissions: listed.clone(),
                },
                globals,
                trace,
            )?;
        }
        PermissionsAction::Get { permission } => {
            let got = authority.permission(&permission).map_err(failed)?;
            shown(&got, PermissionView(got.clone()), globals, trace)?;
        }
        PermissionsAction::Holders { permission, tenant } => {
            let holders = every_page(|page| {
                let listed = authority.holders(&permission, tenant.as_deref(), page)?;
                Ok((listed.holders, listed.next_page_token))
            })?;
            shown(
                &holders,
                Holders {
                    permission,
                    holders: holders.clone(),
                },
                globals,
                trace,
            )?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority bootstrap --file <bundle>` (`req1-iam-community.md` Manage identities and
/// permissions, `bootstrap`; SEC-061), offline, every replica stopped: the bootstrap bundle, in the
/// format `identity-sources apply` and `identities apply` read, applied in one change to the state
/// of the Authority Plane on the volume, or on the `postgresql-s3` backend the stopped server's
/// configuration names; run again with an administrator and its source, the recovery of a lost
/// one. Its namespace is read from the Authority Plane's own credential, never from the bundle,
/// and the Authority Plane checks everything the bundle gives.
fn bootstrap(
    globals: &Globals,
    server_config: Option<&Path>,
    file: &Path,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_authority_plane::bootstrap::{self, Bundle, Stores};
    use permguard_authority_plane::identities::local::LocalDirectory;
    use permguard_authority_plane::identity_sources::local::LocalSources;

    let path = rooted_file(globals, file);
    let bytes = crate::confirm::read_named(&path, "--file", "bootstrap bundle", MOST_DOCUMENT)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
    let bundle: Bundle = serde_norway::from_str(text)
        .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
    let shared = server_config.is_some()
        && (globals.volume.is_none() || super::shared::keeps_no_volume(server_config)?);
    let config = shared
        .then(|| super::shared::shared_config(server_config, super::host::ON_A_VOLUME))
        .transpose()?;
    let bootstrapped = if let Some(config) = &config {
        let configured =
            permguard_authority_plane::plane::own_identifier(config).map_err(Failure::usage)?;
        super::shared::serves(
            config,
            permguard_authority_plane::PLANE,
            "the Authority Plane",
        )?;
        let backend = super::shared::open(config)?;
        trace.say(format!("backend: {}", backend.backend));
        let stores = backend
            .handles
            .iter()
            .find_map(|handle| {
                std::sync::Arc::clone(handle)
                    .downcast::<permguard_authority_plane::plane::AuthorityStores>()
                    .ok()
            })
            .ok_or_else(|| Failure::internal("the shared backend keeps no Authority Plane"))?;
        // The Authority Plane's space, as the Host's shared state registers it at its first start.
        let space = (backend.spaces)()
            .load()
            .map_err(Failure::unavailable)?
            .and_then(|spaces| {
                spaces
                    .iter()
                    .find(|space| space.identifier() == &configured)
                    .cloned()
            })
            .ok_or_else(|| {
                Failure::usage(format!(
                    "the `{}` backend holds no Authority Plane: start the server with the \
                     Authority Plane once",
                    backend.backend
                ))
            })?;
        // Every store of the space, by its plane id, and its row of the issuing revision.
        let issuing = permguard_authority_plane::issuing::Issuing::Database(
            stores.database.clone(),
            space.plane_id(),
        );
        let stores = (stores.space)(space.plane_id()).map_err(Failure::unavailable)?;
        let engine = backend
            .offline_engine(
                permguard_host::membership::registry(),
                permguard_core::build::VERSION,
            )
            .map_err(Failure::unavailable)?;
        // The space's `security_seq`: its row of the Host's shared state, raised in the operation.
        let security = permguard_authority_plane::security::Counter(
            permguard_host::spaces::SecurityCounter::new(
                std::sync::Arc::clone(&engine),
                space.plane_id(),
            ),
        );
        let mutations = permguard_host::composition::MutationHandle::over(
            engine,
            permguard_authority_plane::identities::DOMAIN,
        );
        bootstrap::run(
            Stores {
                tokens: stores.tokens,
                identities: std::sync::Arc::new(LocalDirectory::new(stores.identities)),
                identity_sources: std::sync::Arc::new(LocalSources::new(stores.identity_sources)),
                moves: stores.moves,
                security,
                plans: stores.plans,
                revocations: stores.revocations,
                issuing,
            },
            mutations,
            configured,
            bundle,
            permguard_authority_plane::plane::platform_anchor(config).map_err(Failure::usage)?,
        )
    } else {
        use permguard_host_core::storage::Dir;

        let volume = volume_of(globals)?;
        // What the trust root's source `anchor` must hold: none without a configuration, which
        // then writes no `anchor`.
        let platform_anchor = match server_config {
            Some(_) => permguard_authority_plane::plane::platform_anchor(
                &super::shared::config_of(server_config)?,
            )
            .map_err(Failure::usage)?,
            None => None,
        };
        // The Authority Plane's namespace is read from its own credential, never from the
        // identifier given: its configuration's, or the one provisioning left on the volume.
        let own = match server_config {
            Some(_) => permguard_authority_plane::plane::own_identifier(&super::shared::config_of(
                server_config,
            )?),
            None => permguard_host::credential::identifier_of(
                &volume.join(permguard_host::credential::AUTHORITY_PLANE.development.0),
            ),
        }
        .map_err(|error| {
            Failure::usage(format!(
                "the Authority Plane's identifier is read from its credential, and it does not \
                 read: {error}; name its configuration with --server-config <file>"
            ))
        })?;
        let held = super::host::claim(&volume, trace)?;
        let (space, plane_dir) = authority_space(&held, &volume)?;
        let dir = Dir::open(&plane_dir)
            .map_err(|error| Failure::unavailable(format!("{}: {error}", plane_dir.display())))?;
        let options =
            held.journal_options(permguard_host_core::storage::journal::Options::default());
        let stores = permguard_authority_plane::plane::open_on_volume(&dir, options)
            .map_err(|error| Failure::unavailable(format!("the Authority Plane: {error}")))?;
        // The records it writes are the Host's, stamped with its `host_id`, so the Audit Plane
        // takes them in the trails the Host ships.
        let host = super::host::open_identity(&held, server_config)?;
        let engine = std::sync::Arc::new(
            permguard_host::operations::mutation::Mutations::open_offline_as(
                &held,
                permguard_host::membership::registry(),
                permguard_core::build::VERSION,
                Some(&host),
            )
            .map_err(Failure::unavailable)?,
        );
        // The space's `security_seq`: the Host's row, raised by the engine in the operation.
        let security = permguard_authority_plane::security::Counter(
            permguard_host::spaces::SecurityCounter::new(
                std::sync::Arc::clone(&engine) as _,
                space.plane_id(),
            ),
        );
        let mutations = permguard_host::composition::MutationHandle::new(
            engine,
            permguard_authority_plane::identities::DOMAIN,
        );
        let result = bootstrap::run(
            Stores {
                tokens: stores.tokens,
                identities: std::sync::Arc::new(LocalDirectory::new(stores.identities)),
                identity_sources: std::sync::Arc::new(LocalSources::new(stores.identity_sources)),
                moves: stores.moves,
                security,
                plans: stores.plans,
                revocations: stores.revocations,
                issuing: permguard_authority_plane::issuing::Issuing::volume(),
            },
            mutations,
            own,
            bundle,
            platform_anchor,
        );
        drop(held);
        result
    }
    .map_err(|refusal| Failure::usage(refused_text(&refusal)))?;
    shown(
        &super::shared::answered(&bootstrapped, config.as_ref()),
        BootstrappedView(bootstrapped.clone()),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// What a refusal of the Authority Plane says, with its code.
fn refused_text(refusal: &permguard_core::Refusal) -> String {
    refusal.error().map_or_else(
        || refusal.to_string(),
        |error| {
            format!(
                "{}: {}",
                error.code(),
                error.disclosed_message(permguard_core::Disclosure::Full)
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A listing of pages, each answering the token of the next one; the tokens asked with.
    fn listed(pages: &[(&[u8], &str)]) -> (Result<Vec<u8>, Failure>, Vec<Option<String>>) {
        let mut asked = Vec::new();
        let listed = every_page(|token| {
            asked.push(token.map(str::to_owned));
            let (items, next) = pages[(asked.len() - 1) % pages.len()];
            assert!(asked.len() <= 2 * pages.len(), "it asks for ever");
            Ok((items.to_vec(), next.to_owned()))
        });
        (listed, asked)
    }

    /// Every page of a listing is read, each with the token of the one before it. A server that
    /// answers a token it answered already, its own or an earlier page's, is refused: it would be
    /// asked for ever.
    #[test]
    fn a_listing_is_read_page_after_page_and_a_repeated_page_is_refused() {
        let (every, asked) = listed(&[(&[1, 2], "2"), (&[3], "")]);
        assert_eq!(every.ok(), Some(vec![1, 2, 3]));
        assert_eq!(asked, [None, Some("2".to_owned())]);

        for (pages, calls) in [
            (&[(&[1_u8][..], "1"), (&[2], "1")][..], 2),
            (&[(&[1], "1"), (&[2], "2"), (&[3], "1")], 3),
        ] {
            let (refused, asked) = listed(pages);
            let Err(refused) = refused else {
                panic!("read: {pages:?}");
            };
            assert!(
                refused.message.contains("a page it had answered already"),
                "{}",
                refused.message
            );
            assert_eq!(asked.len(), calls, "{pages:?}");
        }
    }

    fn globals_in(dir: &Path) -> Globals {
        use clap::Parser as _;
        let mut cli = crate::args::Cli::parse_from(["permguard", "authority", "whoami"]);
        cli.globals.workdir = dir.to_owned();
        cli.globals
    }

    /// `req1-iam-community.md` Register the CA as an Identity Source: a source file sends its
    /// anchor and its CRLs, each file read, never its path; a CRL given by `url` is sent as it is;
    /// a member naming a file beside a `pem` is refused.
    #[test]
    fn a_source_file_sends_its_anchor_and_its_crls_never_their_paths() {
        let dir = std::env::temp_dir().join(format!("permguard-cli-source-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a folder");
        std::fs::write(
            dir.join("acme-ca.pem"),
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        )
        .expect("written");
        std::fs::write(dir.join("acme-ca.crl"), [0x30, 0x03, 0x02, 0x01, 0x01]).expect("written");
        std::fs::write(
            dir.join("acme-ca.yml"),
            "name: acme-ca\nkind: x509\nanchor: { file: ./acme-ca.pem }\ncrl:\n  - { file: acme-ca.crl }\n  \
             - { url: https://pki.acme.com/acme-ca.crl }\n",
        )
        .expect("written");
        let read = source_file(&globals_in(&dir), Path::new("acme-ca.yml"))
            .unwrap_or_else(|_| unreachable!("the file reads"));
        assert_eq!(
            (read.name.as_str(), read.kind.as_str()),
            ("acme-ca", "x509")
        );
        assert!(
            read.settings["anchor"]["pem"]
                .as_str()
                .is_some_and(|pem| pem.starts_with("-----BEGIN CERTIFICATE-----"))
        );
        assert!(
            read.settings["crl"][0]["pem"]
                .as_str()
                .is_some_and(|pem| pem.contains("BEGIN X509 CRL"))
        );
        assert_eq!(
            read.settings["crl"][1],
            serde_json::json!({ "url": "https://pki.acme.com/acme-ca.crl" })
        );
        assert!(
            !serde_json::to_string(&read)
                .unwrap_or_default()
                .contains("acme-ca.pem")
        );

        std::fs::write(
            dir.join("both.yml"),
            "name: acme-ca\nkind: x509\nanchor: { file: acme-ca.pem, pem: x }\n",
        )
        .expect("written");
        let refused = source_file(&globals_in(&dir), Path::new("both.yml"))
            .err()
            .unwrap_or_else(|| unreachable!("a file beside a pem"));
        assert!(
            refused.message.contains("`anchor` is one of"),
            "{}",
            refused.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `req3-oidc-private-issuers.md`: an `oidc` source's `tls: { anchor: { file } }` is read as
    /// an `x509` source's anchor is, and its content sent as `tls.anchor.pem`, never its path; one
    /// written `{ pem }` is sent as it is, and a file beside a `pem` is refused.
    #[test]
    fn an_oidc_source_file_sends_its_tls_anchor_never_its_path() {
        let dir = std::env::temp_dir().join(format!("permguard-cli-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a folder");
        let pem = "-----BEGIN CERTIFICATE-----\r\nAA==\r\n-----END CERTIFICATE-----\r\n";
        std::fs::write(dir.join("corp-ca.pem"), pem).expect("written");
        let source = |anchor: &str| {
            format!(
                "name: corp-idp\nkind: oidc\nissuer: https://keycloak.corp.internal/realms/acme\n\
                 audience: https://ap.acme.com:8443/authority/v1/token\nalgorithms: [ RS256 ]\n\
                 tls:\n  anchor: {anchor}\n"
            )
        };
        std::fs::write(dir.join("corp-idp.yml"), source("{ file: ./corp-ca.pem }"))
            .expect("written");
        let read = source_file(&globals_in(&dir), Path::new("corp-idp.yml"))
            .unwrap_or_else(|_| unreachable!("the file reads"));
        assert_eq!(
            read.settings["tls"],
            serde_json::json!({ "anchor": { "pem": pem } })
        );
        assert!(
            !serde_json::to_string(&read)
                .unwrap_or_default()
                .contains("corp-ca.pem")
        );
        std::fs::write(dir.join("inline.yml"), source("{ pem: x }")).expect("written");
        let read = source_file(&globals_in(&dir), Path::new("inline.yml"))
            .unwrap_or_else(|_| unreachable!("the file reads"));
        assert_eq!(
            read.settings["tls"]["anchor"],
            serde_json::json!({ "pem": "x" })
        );
        std::fs::write(
            dir.join("both.yml"),
            source("{ file: corp-ca.pem, pem: x }"),
        )
        .expect("written");
        let refused = source_file(&globals_in(&dir), Path::new("both.yml"))
            .err()
            .unwrap_or_else(|| unreachable!("a file beside a pem"));
        assert!(
            refused.message.contains("`tls.anchor` is one of"),
            "{}",
            refused.message
        );
        std::fs::write(dir.join("der.yml"), source("{ file: corp-ca.der }")).expect("written");
        std::fs::write(dir.join("corp-ca.der"), [0x30, 0x03, 0x02, 0x01, 0x01]).expect("written");
        let refused = source_file(&globals_in(&dir), Path::new("der.yml"))
            .err()
            .unwrap_or_else(|| unreachable!("not PEM"));
        assert!(
            refused.message.contains("the anchor is PEM certificates"),
            "{}",
            refused.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `req1-iam-community.md` Federation, Register an `oidc` issuer as an Identity Source: a
    /// `spiffe` source sends its first bundle, a file read, never its path; the settings of any
    /// kind, its rules among them, are sent as they are written.
    #[test]
    fn a_source_file_sends_its_first_bundle_and_any_kind_s_settings() {
        let dir = std::env::temp_dir().join(format!("permguard-cli-spiffe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a folder");
        std::fs::write(
            dir.join("acme.bundle"),
            r#"{"keys":[],"spiffe_sequence":1}"#,
        )
        .expect("written");
        std::fs::write(
            dir.join("acme-spire.yml"),
            "name: acme-spire\nkind: spiffe\ntrust_domain: acme.com\n\
             bundle:\n  url: https://spire.acme.com:8443\n  profile: https_spiffe\n  \
             endpoint_spiffe_id: spiffe://acme.com/spire/server\n  initial: acme.bundle\n  \
             max_age: 3600\n\
             map:\n  - spiffe: spiffe://acme.com/ns/payments/sa/{name}\n    \
             permguard: permguard://acme.com/global/eu-west-1/platform/data-plane/{name}\n",
        )
        .expect("written");
        let read = source_file(&globals_in(&dir), Path::new("acme-spire.yml"))
            .unwrap_or_else(|_| unreachable!("the file reads"));
        assert_eq!(read.kind, "spiffe");
        assert_eq!(read.settings["trust_domain"], "acme.com");
        assert_eq!(
            read.settings["bundle"]["initial"],
            r#"{"keys":[],"spiffe_sequence":1}"#
        );
        assert_eq!(read.settings["bundle"]["max_age"], 3600);
        assert_eq!(
            read.settings["map"][0]["permguard"],
            "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}"
        );
        std::fs::write(
            dir.join("corp-idp.yml"),
            "name: corp-idp\nkind: oidc\nissuer: https://idp.acme.com\naudience: permguard\n",
        )
        .expect("written");
        let read = source_file(&globals_in(&dir), Path::new("corp-idp.yml"))
            .unwrap_or_else(|_| unreachable!("the file reads"));
        assert_eq!(read.settings["issuer"], "https://idp.acme.com");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A folder of its own for the test `tag`.
    fn folder(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("permguard-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a folder");
        dir
    }

    /// D-050: the file of an `apply` is read up to what a client reads in one answer, so what
    /// `export` wrote is read back, and the Authority Plane alone judges what its API takes; past
    /// that the refusal says both figures.
    #[test]
    fn a_file_is_read_as_far_as_an_answer_is() {
        let dir = folder("heavy-file");
        let globals = globals_in(&dir);
        let taken = |bytes: usize| {
            let text = format!(
                "version: 1\ntenant: platform\nidentities: []\n# {}\n",
                "-".repeat(bytes)
            );
            std::fs::write(dir.join("identities.yaml"), text).expect("written");
            apply_file(
                &globals,
                Path::new("identities.yaml"),
                "identities",
                "platform",
                "identities",
                ApplyFile::identities,
            )
            .map(|document| document.tenant)
            .map_err(|refused| refused.message)
        };
        assert_eq!(taken(2 * 1024 * 1024), Ok("platform".to_owned()));
        let refused = taken(64 * 1024 * 1024).expect_err("past an answer");
        assert!(refused.contains("past the 67108864 bytes"), "{refused}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D-050: an export whose file `--file` would not read, YAML writing more bytes than the
    /// answer, is refused and leaves no file.
    #[test]
    fn an_export_no_file_would_give_back_is_refused_and_leaves_none() {
        let dir = folder("heavy-export");
        let globals = globals_in(&dir);
        let out = Path::new("identities.yaml");
        let written = |bytes: usize| {
            exported(
                &globals,
                out,
                || Ok(serde_json::json!({ "description": "-".repeat(bytes) })),
                |_| serde_json::json!({}),
                &Trace::new(false),
            )
            .map_err(|refused| refused.code)
        };
        assert_eq!(
            written(64 * 1024 * 1024),
            Err(permguard_core::codes::iam::EXPORT_TOO_LARGE.to_owned())
        );
        assert!(!dir.join(out).exists(), "a file is left");
        written(1024).expect("written");
        assert!(dir.join(out).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
