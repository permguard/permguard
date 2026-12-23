// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority …` (`req1-iam-community.md` Authority Plane, CLI): the Authority Plane's
//! Identity Sources and identities by tenant, the permission catalogue, its tokens and plans, at
//! the address the Platform Plane publishes for it; offline, the bootstrap bundle on a stopped
//! server's volume. Permguard keeps no secret of any identity: no command makes or prints one.

use std::path::Path;
use std::process::ExitCode;

use permguard_client::authority::{
    ApplyTerms, Attach, Detached, EVERY_TENANT, IdentitiesDocument, IdentityFilter, IdentitySource,
    IdentitySourcesDocument, IdentityUpdate, Management, NewIdentity, Removal, SourceTerms,
};
use permguard_client::tls::Credential;

use super::host::{Reserved, idempotency_key, render_json, rooted_file, volume_of};
use crate::args::{
    AuthorityAction, AuthorityPlansAction, Globals, IdentitiesAction, IdentityPermissionsAction,
    IdentitySourcesAction, PermissionsAction, PlanArgs, RightsAction, TokenAction, TokensAction,
};
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

/// The largest source file, anchor, CRL or bundle the CLI reads.
const MOST_READ: usize = 1024 * 1024;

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
/// Platform Plane's anchor says.
fn authority_over(
    globals: &Globals,
    store: &crate::settings::Store,
    tls: permguard_client::tls::TlsOptions,
    trace: &Trace,
) -> Result<Box<dyn Management + Send + Sync>, Failure> {
    let (record, anchored) = crate::client_token::authority_plane(globals, store, trace)?;
    let tls = permguard_client::tls::TlsOptions {
        server_trust: anchored.server_trust,
        expect_identifier: anchored.expect_identifier,
        ..tls
    };
    permguard_client::authority::management(
        &record.authority().url,
        &tls,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)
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
fn claims_of(token: &Credential) -> Result<serde_json::Value, Failure> {
    let unreadable = || Failure::usage("the token in use is not a JWT this command can read");
    let token = std::str::from_utf8(token.expose()).map_err(|_| unreadable())?;
    permguard_host::authz::access_tokens::claims_of(token)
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
            permguard_core::identifier::Identifier::parse(&resource)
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
/// and elements, and, from the caller's own identity, the identity that applies to its `sub` in
/// its tenant, the permissions that give them.
fn whoami(globals: &Globals, resource: Option<String>, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let resource = destination(resource)?;
    let (token, kept_in, explaining, client) =
        match crate::client_token::configured(globals, &store, trace)? {
            Some(crate::client_token::Configured::TokenFile(given)) => {
                let mut tls = crate::client_token::authority_tls(globals, &store, trace)?;
                let token = given.sent_on(&mut tls, trace)?;
                let explaining = authority_over(globals, &store, tls, trace)?;
                (token, None, explaining, None)
            }
            Some(_) => {
                let client =
                    crate::client_token::client(globals, &store, trace)?.ok_or_else(no_client)?;
                let (issued, kept_in) = client.token(resource.as_deref(), client.listener())?;
                (
                    issued.token,
                    kept_in,
                    authority(globals, trace)?,
                    Some(client),
                )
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
    let tenant = claims[permguard_authority_contract::claims::TENANT]["id"]
        .as_str()
        .unwrap_or("administration");
    let own = own_identity(explaining.as_ref(), tenant, subject, audience).map_err(|failure| {
        let read = Failure::from_client(&failure);
        Failure {
            message: format!(
                "the permissions of {subject} toward {audience} could not be read from its own \
                 identity: {}",
                read.message
            ),
            ..read
        }
    })?;
    // The token in use once the entry is read: a kept token refused there was dropped and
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
            source: if kept_in.is_some()
                || !matches!(
                    crate::client_token::configured(globals, &store, trace)?,
                    Some(crate::client_token::Configured::TokenFile(_))
                ) {
                "client"
            } else {
                "token file"
            },
            kept_in: kept_in.map(|path| path.display().to_string()),
        },
        globals.output,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// What the caller's own identity gives toward a destination: the identity that applies to its
/// `sub` in `tenant`, the longest that covers it, and the permissions its destination for
/// `audience` holds.
struct OwnIdentity {
    identifier: String,
    permissions: Vec<String>,
}

/// The caller's own identity, read as `identities list --identifier <sub>` and `identities explain`
/// read it (`req1-iam-community.md` Identities and permissions, Its own identity).
fn own_identity(
    authority: &(dyn Management + Send + Sync),
    tenant: &str,
    subject: &str,
    audience: &str,
) -> Result<OwnIdentity, permguard_client::failure::Failure> {
    let filter = IdentityFilter {
        identifier: Some(subject.to_owned()),
        source: None,
    };
    let listed = authority.identities(tenant, &filter, None)?;
    let applying = listed
        .tenants
        .iter()
        .flat_map(|held| &held.identities)
        .find(|identity| identity.longest_match);
    let Some(applying) = applying else {
        return Err(permguard_client::failure::Failure {
            class: "not_found".to_owned(),
            reason: permguard_core::codes::common::NOT_FOUND.to_owned(),
            detail: format!("no identity of {tenant} covers {subject}"),
            usage: true,
        });
    };
    let explained = authority.explain_identity(tenant, &applying.name, audience)?;
    Ok(OwnIdentity {
        identifier: applying.identifier.clone(),
        permissions: explained.permissions,
    })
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
    source: &'static str,
    kept_in: Option<String>,
}

impl crate::output::Report for WhoamiReport {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        let text = |value: &serde_json::Value| value.as_str().unwrap_or("none").to_owned();
        writeln!(out, "sub:         {}", text(&self.subject))?;
        let tenant = match (self.tenant["id"].as_str(), self.tenant["type"].as_str()) {
            (Some(id), Some(kind)) => format!("{id}, type {kind}"),
            _ => "none: a workload".to_owned(),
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
    render_json(
        &serde_json::json!({
            "forgotten": forgotten,
            "kept_in": path.display().to_string(),
        }),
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
                    render_json(
                        &serde_json::json!({
                            "revoked": null,
                            "reason": "no token is kept for this client: nothing to revoke",
                        }),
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
    render_json(&revoked.map_err(failed)?, globals, trace)?;
    Ok(ExitCode::from(EXIT_READY))
}

fn failed(failure: permguard_client::catalog::Failure) -> Failure {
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
        AuthorityAction::Rights {
            action:
                RightsAction::Bootstrap {
                    server_config,
                    identifier,
                    authority,
                },
        } => bootstrap(
            globals,
            server_config.as_deref(),
            &identifier,
            authority.as_deref(),
            trace,
        ),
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

/// Every item of a listing, page after page, until the page that names no next one.
fn every_page<T>(
    mut page: impl FnMut(Option<&str>) -> Result<(Vec<T>, String), permguard_client::catalog::Failure>,
) -> Result<Vec<T>, Failure> {
    let mut every = Vec::new();
    let mut next: Option<String> = None;
    loop {
        let (items, token) = page(next.as_deref()).map_err(failed)?;
        every.extend(items);
        if token.is_empty() {
            return Ok(every);
        }
        next = Some(token);
    }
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
    render_json(&plan, globals, trace)?;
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
                let listed = match tenant.as_deref().zip(identity.as_deref()) {
                    Some((tenant, identity)) => {
                        authority.identity_tokens(tenant, identity, status.as_deref(), page)?
                    }
                    None => authority.tokens(status.as_deref(), page)?,
                };
                Ok((listed.tokens, listed.next_page_token))
            })?;
            render_json(&tokens, globals, trace)?;
        }
        TokensAction::Revoke { jti } => {
            let revoked = authority
                .revoke_token(&idempotency_key(), &jti)
                .map_err(failed)?;
            render_json(&revoked, globals, trace)?;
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
    render_json(
        &serde_json::json!({
            "token_file": out.display().to_string(),
            "expires_in": answer["expires_in"],
            "scope": answer["scope"],
            "authorization_details": answer["authorization_details"],
        }),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// The Authority Plane's space on a claimed volume and its state there, `spaces/<plane_id>/data/`,
/// as the Host's registry names it.
fn authority_space(
    held: &permguard_host::storage::volume::Volume,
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
        let manifest = permguard_host::storage::layout::Layout::open(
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
/// read and sent in place of its path: `anchor: { file }`, each `crl`'s `{ file }` and
/// `bundle.initial`.
fn source_file(globals: &Globals, path: &Path) -> Result<IdentitySource, Failure> {
    let path = rooted_file(globals, path);
    let bytes = crate::confirm::read_named(&path, "--file", "Identity Source", MOST_READ)?;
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
    match source.settings.get_mut("crl") {
        Some(serde_json::Value::Array(crls)) => {
            for crl in crls {
                material(base, crl, "CRL").map_err(named)?;
            }
        }
        Some(crl) => material(base, crl, "CRL").map_err(named)?,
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

/// A file `export` wrote, as `apply` reads it, of the tenant `--tenant` names.
fn document_file<T: serde::de::DeserializeOwned>(
    globals: &Globals,
    path: &Path,
    label: &str,
    tenant: &str,
    tenant_of: impl Fn(&T) -> &str,
) -> Result<T, Failure> {
    let path = rooted_file(globals, path);
    let bytes = crate::confirm::read_named(&path, "--file", label, MOST_READ)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
    let document: T = serde_norway::from_str(text)
        .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
    if tenant_of(&document) != tenant {
        return Err(Failure::usage(format!(
            "{} holds the {label} of `{}`, not of `{tenant}`",
            path.display(),
            tenant_of(&document)
        )));
    }
    Ok(document)
}

/// Writes what `export` answered to a new file, the file claimed first so the answer has
/// somewhere to go, and says what it wrote.
fn exported<T: serde::Serialize>(
    globals: &Globals,
    out: &Path,
    export: impl FnOnce() -> Result<T, permguard_client::failure::Failure>,
    said: impl FnOnce(&T) -> serde_json::Value,
    trace: &Trace,
) -> Result<(), Failure> {
    let reserved = Reserved::claim(&rooted_file(globals, out))?;
    let document = export().map_err(failed)?;
    let text = serde_norway::to_string(&document).map_err(Failure::internal)?;
    reserved.fill(text.as_bytes())?;
    let mut summary = said(&document);
    summary["file"] = serde_json::Value::String(out.display().to_string());
    render_json(&summary, globals, trace)
}

/// `authority identity-sources …`.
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
    match action {
        IdentitySourcesAction::List { tenant } => {
            let tenant = tenant.as_deref().unwrap_or(EVERY_TENANT);
            let sources = every_page(|page| {
                let listed = authority.identity_sources(tenant, page)?;
                Ok((listed.identity_sources, listed.next_page_token))
            })?;
            render_json(&sources, globals, trace)?;
        }
        IdentitySourcesAction::Get { name, tenant } => {
            let got = authority.identity_source(&tenant, &name).map_err(failed)?;
            render_json(&got, globals, trace)?;
        }
        IdentitySourcesAction::Create {
            file,
            tenant,
            expected_revision,
            plan,
        } => {
            let source = source_file(globals, &file)?;
            let created = authority
                .create_identity_source(
                    &idempotency_key(),
                    &tenant,
                    &source,
                    &terms(expected_revision, plan),
                )
                .map_err(failed)?;
            render_json(&created, globals, trace)?;
        }
        IdentitySourcesAction::Update {
            file,
            tenant,
            expected_revision,
            plan,
        } => {
            let source = source_file(globals, &file)?;
            let updated = authority
                .update_identity_source(
                    &idempotency_key(),
                    &tenant,
                    &source,
                    &terms(expected_revision, plan),
                )
                .map_err(failed)?;
            render_json(&updated, globals, trace)?;
        }
        IdentitySourcesAction::Disable {
            name,
            tenant,
            expected_revision,
            plan,
        } => {
            let disabled = authority
                .set_identity_source_enabled(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    false,
                    &terms(expected_revision, plan),
                )
                .map_err(failed)?;
            render_json(&disabled, globals, trace)?;
        }
        IdentitySourcesAction::Enable {
            name,
            tenant,
            expected_revision,
            plan,
        } => {
            let enabled = authority
                .set_identity_source_enabled(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    true,
                    &terms(expected_revision, plan),
                )
                .map_err(failed)?;
            render_json(&enabled, globals, trace)?;
        }
        IdentitySourcesAction::Retire {
            name,
            tenant,
            expected_revision,
            plan,
        } => {
            let retired = authority
                .retire_identity_source(
                    &idempotency_key(),
                    &tenant,
                    &name,
                    &terms(expected_revision, plan),
                )
                .map_err(failed)?;
            render_json(&retired, globals, trace)?;
        }
        IdentitySourcesAction::Export { out, tenant } => {
            exported(
                globals,
                &out,
                || authority.export_identity_sources(&tenant),
                |document| {
                    serde_json::json!({
                        "tenant": document.tenant,
                        "revision": document.revision,
                        "identity_sources": document.identity_sources.len(),
                    })
                },
                trace,
            )?;
        }
        IdentitySourcesAction::Apply {
            file,
            tenant,
            prune,
            dry_run,
            plan,
        } => {
            let document: IdentitySourcesDocument = document_file(
                globals,
                &file,
                "Identity Sources",
                &tenant,
                |document: &IdentitySourcesDocument| &document.tenant,
            )?;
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
            render_json(&applied, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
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
            render_json(&tenants, globals, trace)?;
        }
        IdentitiesAction::Get { name, tenant } => {
            render_json(
                &authority.identity(&tenant, &name).map_err(failed)?,
                globals,
                trace,
            )?;
        }
        IdentitiesAction::Create {
            name,
            tenant,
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
                        description,
                        sources,
                        subject,
                        identifier,
                    },
                )
                .map_err(failed)?;
            render_json(&created, globals, trace)?;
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
            render_json(&updated, globals, trace)?;
        }
        IdentitiesAction::Suspend {
            name,
            tenant,
            expected_revision,
        } => {
            let suspended = authority
                .set_identity_suspended(&idempotency_key(), &tenant, &name, true, expected_revision)
                .map_err(failed)?;
            render_json(&suspended, globals, trace)?;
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
            render_json(&resumed, globals, trace)?;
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
            render_json(&deleted, globals, trace)?;
        }
        IdentitiesAction::Explain {
            name,
            tenant,
            resource,
        } => {
            let explained = authority
                .explain_identity(&tenant, &name, &resource)
                .map_err(failed)?;
            render_json(&explained, globals, trace)?;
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
            let document: IdentitiesDocument = document_file(
                globals,
                &file,
                "identities",
                &tenant,
                |document: &IdentitiesDocument| &document.tenant,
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
            render_json(&applied, globals, trace)?;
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
            render_json(&listed, globals, trace)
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
            render_json(&attached, globals, trace)
        }
        IdentityPermissionsAction::Detach {
            name,
            tenant,
            id,
            resource,
            expected_revision,
            allow_widen,
        } => {
            let detached = match (id, resource) {
                (Some(id), _) => Detached::Assignment(id),
                (None, Some(resource)) => Detached::Destination(resource),
                (None, None) => {
                    return Err(Failure::usage(
                        "name what is detached: one assignment with --id, or a destination with \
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
            render_json(&answered, globals, trace)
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
            let listed = every_page(|page| {
                let listed = authority.permissions(page)?;
                Ok((listed.permissions, listed.next_page_token))
            })?;
            render_json(&listed, globals, trace)?;
        }
        PermissionsAction::Get { permission } => {
            let got = authority.permission(&permission).map_err(failed)?;
            render_json(&got, globals, trace)?;
        }
        PermissionsAction::Holders { permission, tenant } => {
            let holders = every_page(|page| {
                let listed = authority.holders(&permission, tenant.as_deref(), page)?;
                Ok((listed.holders, listed.next_page_token))
            })?;
            render_json(&holders, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority rights bootstrap`, offline, every replica stopped: on the volume, or on the
/// `postgresql-s3` backend the stopped server's configuration names.
fn bootstrap(
    globals: &Globals,
    server_config: Option<&Path>,
    identifier: &str,
    authority_path: Option<&Path>,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    use permguard_authority_plane::authority::{DestinationDocument, IdentityDocument, SourceBody};
    use permguard_authority_plane::bootstrap::{self, Bundle, Stores};
    use permguard_authority_plane::identities::local::LocalDirectory;
    use permguard_authority_plane::identity_sources::{self, local::LocalSources};
    use permguard_core::identifier::{Identifier, Kind, SCHEME};

    let asked = Identifier::parse(identifier.trim())
        .map_err(|error| Failure::usage(format!("--identifier: {error}")))?;
    if asked.kind() != Kind::AuthorityPlane || asked.principal().is_none() {
        return Err(Failure::usage(format!(
            "{asked} is not a principal of an Authority Plane: bootstrap gives the permissions of \
             the Authority Plane to an identity of `administration`"
        )));
    }
    let own = Identifier::parse(&format!(
        "{SCHEME}{}/{}/{}/{}",
        asked.org(),
        asked.partition(),
        asked.region(),
        Kind::AuthorityPlane.as_str()
    ))
    .map_err(|error| Failure::usage(error.to_string()))?;
    let trusted = match authority_path {
        None => None,
        Some(path) => {
            let source = source_file(globals, path)?;
            if source.kind != identity_sources::X509 {
                return Err(Failure::usage(format!(
                    "{}: `authority rights bootstrap` sets the source that proves a person, an \
                     `x509` one: an SVID never proves a person",
                    path.display()
                )));
            }
            Some(SourceBody {
                name: source.name,
                kind: source.kind,
                state: None,
                settings: source.settings,
            })
        }
    };
    // The bootstrap bundle: the administrator, proved by the source the file names.
    let Some(source) = trusted else {
        return Err(Failure::usage(
            "bootstrap gives an administrator with the Identity Source that proves them: name it \
             with --authority <file>",
        ));
    };
    let bundle = Bundle {
        version: 1,
        tenant: "administration".to_owned(),
        identities: vec![IdentityDocument {
            name: asked
                .name()
                .map(|name| name.as_str().to_owned())
                .unwrap_or_default(),
            identifier: asked.to_string(),
            subject: Some(asked.to_string()),
            sources: vec![source.name.clone()],
            state: None,
            description: None,
            permissions: vec![DestinationDocument {
                resource: own.to_string(),
                assignments: vec!["authority-admin@plane/authority".to_owned()],
            }],
        }],
        identity_sources: vec![source],
    };
    let shared = server_config.is_some()
        && (globals.volume.is_none() || super::shared::keeps_no_volume(server_config)?);
    let bootstrapped = if shared {
        let config = super::shared::config_of(server_config)?;
        let configured =
            permguard_authority_plane::plane::own_identifier(&config).map_err(Failure::usage)?;
        if configured != own {
            return Err(Failure::usage(format!(
                "{asked} is not a principal of {configured}, the Authority Plane the configuration \
                 attests"
            )));
        }
        let Some(backend) = super::shared::open(&config)? else {
            return Err(Failure::usage(
                "the configuration keeps its state on a volume: name it with --volume <dir>",
            ));
        };
        trace.say(format!("backend: {}", backend.backend));
        let stores = backend
            .handles
            .iter()
            .find_map(|handle| {
                std::sync::Arc::clone(handle)
                    .downcast::<permguard_authority_plane::plane::AuthorityStores>()
                    .ok()
            })
            .ok_or_else(|| Failure::unavailable("the backend holds no Authority Plane state"))?;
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
            .offline_engine(permguard_core::build::VERSION)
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
            own,
            bundle,
        )
    } else {
        use permguard_authority_plane::state::files::FileTable;
        use permguard_host::storage::Dir;

        let volume = volume_of(globals)?;
        // The Authority Plane's namespace is read from its own credential, never from the
        // identifier given: its configuration's, or the one provisioning left on the volume.
        let attested = match server_config {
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
        if attested != own {
            return Err(Failure::usage(format!(
                "{asked} is not a principal of {attested}, the Authority Plane the credential \
                 names"
            )));
        }
        let held = super::host::claim(&volume, trace)?;
        let (space, plane_dir) = authority_space(&held, &volume)?;
        let dir = Dir::open(&plane_dir)
            .map_err(|error| Failure::unavailable(format!("{}: {error}", plane_dir.display())))?;
        let options = held.journal_options(permguard_host::storage::journal::Options::default());
        let opened = |what: &str, error: &dyn std::fmt::Display| {
            Failure::unavailable(format!("opening the {what}: {error}"))
        };
        let tokens = permguard_authority_plane::tokens::files::FileTokens::open(&dir, options)
            .map_err(|error| opened("tokens", &error))?
            .0;
        let identities = FileTable::of_tenants(
            &dir,
            permguard_authority_plane::identities::DIRECTORY,
            options,
        )
        .map_err(|error| opened("identities", &error))?
        .0;
        let moves = FileTable::open(
            &dir,
            permguard_authority_plane::identities::MOVES_DIRECTORY,
            options,
        )
        .map_err(|error| opened("moves", &error))?
        .0;
        let sources = FileTable::of_tenants(&dir, identity_sources::STORE, options)
            .map_err(|error| opened("Identity Sources", &error))?
            .0;
        let plans = FileTable::open(
            &dir,
            permguard_authority_plane::authority::PLANS_DIRECTORY,
            options,
        )
        .map_err(|error| opened("plans", &error))?
        .0;
        let revocations = FileTable::open(
            &dir,
            permguard_authority_plane::revocations::DIRECTORY,
            options,
        )
        .map_err(|error| opened("revocations", &error))?
        .0;
        // The records it writes are the Host's, stamped with its `host_id`, so the Audit Plane
        // takes them in the trails the Host ships.
        let host = super::host::open_identity(&held, server_config)?;
        let engine = std::sync::Arc::new(
            permguard_host::operations::mutation::Mutations::open_offline_as(
                &held,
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
                tokens,
                identities: std::sync::Arc::new(LocalDirectory::new(identities)),
                identity_sources: std::sync::Arc::new(LocalSources::new(sources)),
                moves,
                security,
                plans,
                revocations,
                issuing: permguard_authority_plane::issuing::Issuing::volume(),
            },
            mutations,
            own,
            bundle,
        );
        drop(held);
        result
    }
    .map_err(|refusal| Failure::usage(refused_text(&refusal)))?;
    render_json(&bootstrapped, globals, trace)?;
    Ok(ExitCode::from(EXIT_READY))
}

/// What a refusal of the Authority Plane says, with its code.
fn refused_text(refusal: &permguard_authority_plane::authority::Refusal) -> String {
    use permguard_authority_plane::authority::Refusal;
    match refusal {
        Refusal::Api(error) => format!(
            "{}: {}",
            error.code(),
            error.disclosed_message(permguard_core::Disclosure::Full)
        ),
        Refusal::Denied(denial) => format!("{}: {}", denial.code(), denial.message()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
             permguard: permguard://acme.com/global/eu-west-1/data-plane/{name}\n",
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
            "permguard://acme.com/global/eu-west-1/data-plane/{name}"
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
}
