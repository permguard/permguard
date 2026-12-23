// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority …` (`req1-iam-community.md` Authority Plane): the Authority Plane's
//! service accounts by tenant and their access keys, its tokens and its trusted authorities, at the
//! address the Platform Plane publishes for it; offline, a new key for `admin` on a
//! stopped server's volume. A secret key is written once to a new file only its owner reads, and
//! never printed.

use std::path::Path;
use std::process::ExitCode;

use permguard_client::authority::{
    Anchor, AuthoritiesDocument, Authority, AuthorityTerms, Crl, GrantTerms, RightsDocument,
    TokenAsk, TrustedAuthority,
};
use permguard_client::tls::Credential;
use serde::Deserialize;

use super::host::{Reserved, idempotency_key, render_json, rooted_file, volume_of};
use crate::args::{
    AttestationsAction, AuthorityAction, AuthorityPlansAction, Globals, KeysOfAccountAction,
    PlanArgs, RightsAction, RolesAction, ServiceAccountsAction, TokenAction, TokensAction,
};
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

/// The largest authority file, anchor or CRL the CLI reads.
const MOST_READ: usize = 1024 * 1024;

/// The Authority Plane, as the configured client: its own connection, showing the client's
/// credential and its token toward the Authority Plane, or the token a file gives.
fn authority(
    globals: &Globals,
    trace: &Trace,
) -> Result<Box<dyn Authority + Send + Sync>, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let mut tls = crate::client_token::authority_tls(globals, &store, trace)?;
    match crate::client_token::configured(globals, &store, trace)? {
        Some(crate::client_token::Configured::TokenFile(path)) => {
            tls.token = Some(crate::target::read_token(&path)?);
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

/// The Authority Plane over its own connection, presenting `bearer`, a token a file gave.
fn authority_as(
    globals: &Globals,
    store: &crate::settings::Store,
    bearer: Option<Credential>,
    trace: &Trace,
) -> Result<Box<dyn Authority + Send + Sync>, Failure> {
    let tls = permguard_client::tls::TlsOptions {
        token: bearer,
        ..crate::client_token::authority_tls(globals, store, trace)?
    };
    authority_over(globals, store, tls, trace)
}

/// The Authority Plane the Platform Plane names, over `tls`, its server proved as the Platform
/// Plane's anchor says.
fn authority_over(
    globals: &Globals,
    store: &crate::settings::Store,
    tls: permguard_client::tls::TlsOptions,
    trace: &Trace,
) -> Result<Box<dyn Authority + Send + Sync>, Failure> {
    let (record, anchored) = crate::client_token::authority_plane(globals, store, trace)?;
    let tls = permguard_client::tls::TlsOptions {
        server_trust: anchored.server_trust,
        expect_identifier: anchored.expect_identifier,
        ..tls
    };
    permguard_client::authority::client(
        &record.authority().url,
        &tls,
        crate::narrator::for_run(globals.verbose),
    )
    .map_err(Failure::usage)
}

/// Without a credential and without `--token-file`, there is no token in use.
fn no_client() -> Failure {
    Failure::usage(
        "no credential is configured: a certificate (--credential-cert and --credential-key), an \
         SVID (--credential-spiffe-socket) or an access key (--secret-key-file), with the Platform Plane \
         (--platform-endpoint or auth.client.platform_endpoint); or --token-file",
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

/// `authority whoami [--resource <identifier>]` (`req1-iam-community.md` CLI, Roles: Who reads the
/// role): the token toward the destination, `--token-file`'s or the client's, kept or obtained
/// now; its `sub`, `permguard_tenant`, attestation, destination and elements, and, from the
/// caller's own entry, which it reads without `identities.read`, the roles that give them.
fn whoami(globals: &Globals, resource: Option<String>, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let resource = destination(resource)?;
    let (token, kept_in, explaining, client) =
        match crate::client_token::configured(globals, &store, trace)? {
            Some(crate::client_token::Configured::TokenFile(path)) => {
                let token = crate::target::read_token(&path)?;
                let explaining = authority_as(globals, &store, Some(token.clone()), trace)?;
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
    // The scopes that give the elements, from the caller's own entry: an entry that cannot be
    // read fails the command, never an answer without the roles shown as complete.
    let (Some(subject), Some(audience)) = (claims["sub"].as_str(), claims["aud"].as_str()) else {
        return Err(Failure::usage(
            "the token names no `sub` or no `aud`: no entry can be read for it",
        )
        .named(
            "validation",
            permguard_core::codes::common::INVALID_ARGUMENT,
        ));
    };
    let own_entry = explaining
        .explain_right(subject, audience)
        .map_err(|failure| {
            let read = Failure::from_client(&failure);
            Failure {
                message: format!(
                    "the roles of {subject} toward {audience} could not be read from its own \
                     entry: {}",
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
            attestation: claims[permguard_authority_contract::claims::IDENTITY_SOURCE].clone(),
            client_id: claims["client_id"].clone(),
            resource: claims["aud"].clone(),
            authorization_details: details.clone(),
            operations,
            entry: own_entry.entry,
            scopes: own_entry.scopes,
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

/// What `whoami` answers.
#[derive(Debug, serde::Serialize)]
struct WhoamiReport {
    subject: serde_json::Value,
    tenant: serde_json::Value,
    attestation: serde_json::Value,
    client_id: serde_json::Value,
    resource: serde_json::Value,
    authorization_details: serde_json::Value,
    operations: Vec<String>,
    entry: String,
    scopes: Vec<String>,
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
        writeln!(out, "sub:        {}", text(&self.subject))?;
        let tenant = match (self.tenant["id"].as_str(), self.tenant["type"].as_str()) {
            (Some(id), Some(kind)) => format!("{id}, type {kind}"),
            _ => "none: a workload".to_owned(),
        };
        writeln!(out, "tenant:     {tenant}")?;
        let attested = match (
            self.attestation["authority"].as_str(),
            self.attestation["method"].as_str(),
        ) {
            (Some(authority), Some(method)) => format!("{authority}, {method}"),
            _ => format!("an access key, {}", text(&self.client_id)),
        };
        writeln!(out, "attested:   {attested}")?;
        writeln!(out, "resource:   {}", text(&self.resource))?;
        // An entry that gives nothing toward the destination: toward the Authority Plane its
        // token reads only this entry (Rights, Its own entry).
        let scopes = if self.scopes.is_empty() {
            format!("none: {} gives nothing here", self.entry)
        } else {
            self.scopes.join(", ")
        };
        writeln!(out, "scopes:     {scopes}")?;
        writeln!(out, "operations: {}", self.operations.join(", "))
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
        Some(crate::client_token::Configured::TokenFile(path)) => {
            let token = crate::target::read_token(&path)?;
            let jti = claims_of(&token)?["jti"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            (
                jti,
                None,
                authority_as(globals, &store, Some(token), trace)?,
            )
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
        AuthorityAction::ServiceAccounts { action } => accounts(globals, action, trace),
        AuthorityAction::Keys { action } => keys(globals, action, trace),
        AuthorityAction::Tokens { action } => tokens(globals, action, trace),
        AuthorityAction::Attestations { action } => attestations(globals, action, trace),
        AuthorityAction::Rights { action } => rights(globals, action, trace),
        AuthorityAction::Roles { action } => roles(globals, action, trace),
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
            scope,
            lifetime,
            out,
        } => {
            let out = out.ok_or_else(|| Failure::usage("the token is written to --out <file>"))?;
            token(globals, resource, scope, lifetime, &out, trace)
        }
        AuthorityAction::AdminKey { secret_out } => admin_key(globals, &secret_out, trace),
    }
}

fn accounts(
    globals: &Globals,
    action: ServiceAccountsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        ServiceAccountsAction::List { tenant } => {
            let accounts = every_page(|page| {
                let listed = authority.service_accounts(tenant.as_deref(), page)?;
                Ok((listed.accounts, listed.next_page_token))
            })?;
            render_json(&accounts, globals, trace)?;
        }
        ServiceAccountsAction::Get { name, tenant } => {
            render_json(
                &authority.service_account(&tenant, &name).map_err(failed)?,
                globals,
                trace,
            )?;
        }
        ServiceAccountsAction::Create {
            name,
            tenant,
            description,
        } => {
            let created = authority
                .create_service_account(&idempotency_key(), &tenant, &name, &description)
                .map_err(failed)?;
            render_json(&created, globals, trace)?;
        }
        ServiceAccountsAction::Update {
            name,
            tenant,
            description,
        } => {
            let updated = authority
                .update_service_account(&idempotency_key(), &tenant, &name, &description)
                .map_err(failed)?;
            render_json(&updated, globals, trace)?;
        }
        ServiceAccountsAction::Suspend { name, tenant } => {
            let changed = authority
                .set_suspended(&idempotency_key(), &tenant, &name, true)
                .map_err(failed)?;
            render_json(&changed, globals, trace)?;
        }
        ServiceAccountsAction::Resume { name, tenant } => {
            let changed = authority
                .set_suspended(&idempotency_key(), &tenant, &name, false)
                .map_err(failed)?;
            render_json(&changed, globals, trace)?;
        }
        ServiceAccountsAction::Delete { name, tenant } => {
            let deleted = authority
                .delete_service_account(&idempotency_key(), &tenant, &name)
                .map_err(failed)?;
            render_json(&deleted, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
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

/// The text a key file holds: the access key and its secret key, one per line.
fn key_file(access_key: &str, secret_key: &str) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(format!(
        "access_key: {access_key}\nsecret_key: {secret_key}\n"
    ))
}

fn keys(
    globals: &Globals,
    action: KeysOfAccountAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        KeysOfAccountAction::List { name, tenant } => {
            let keys = every_page(|page| {
                let listed = authority.access_keys(&tenant, &name, page)?;
                Ok((listed.keys, listed.next_page_token))
            })?;
            render_json(&keys, globals, trace)?;
        }
        KeysOfAccountAction::Create {
            name,
            tenant,
            secret_out,
            expires,
        } => {
            // The file first: a secret the Authority Plane answered has somewhere to go.
            let reserved = Reserved::claim(&rooted_file(globals, &secret_out))?;
            let created = authority
                .create_access_key(&idempotency_key(), &tenant, &name, expires.as_deref())
                .map_err(failed)?;
            if created.secret_key.is_empty() {
                return Err(Failure::internal(
                    "the Authority Plane answered no secret key: delete the key and make another",
                ));
            }
            reserved.fill(key_file(&created.key.access_key, &created.secret_key).as_bytes())?;
            trace.say(format!(
                "the secret key is written to {}",
                secret_out.display()
            ));
            render_json(
                &serde_json::json!({ "answer": created.answer, "key": created.key }),
                globals,
                trace,
            )?;
        }
        KeysOfAccountAction::Delete { name, key, tenant } => {
            let deleted = authority
                .delete_access_key(&idempotency_key(), &tenant, &name, &key)
                .map_err(failed)?;
            render_json(&deleted, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

fn tokens(globals: &Globals, action: TokensAction, trace: &Trace) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        TokensAction::List {
            account,
            tenant,
            status,
        } => {
            let account = tenant.as_deref().zip(account.as_deref());
            let tokens = every_page(|page| {
                let listed = authority.tokens(account, status.as_deref(), page)?;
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
/// Plane when left out, for the configured credential, written to a new owner-only file: an
/// access key's a bearer, a certificate's or an SVID's bound to it, for mTLS listeners.
fn token(
    globals: &Globals,
    resource: Option<String>,
    scope: Option<String>,
    lifetime: Option<u64>,
    out: &Path,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let resource = destination(resource)?;
    let reserved;
    let answer = match crate::client_token::configured(globals, &store, trace)? {
        // An access key asks with the scope given here, as before, else `auth.client.scope`: the
        // flag over the setting, as every flag; either narrows, never widens.
        Some(crate::client_token::Configured::AccessKey { access_key, secret }) => {
            let scope = scope
                .map(|scope| scope.replace(',', " "))
                .or_else(|| crate::client_token::scope(&store));
            let tls = crate::client_token::authority_tls(globals, &store, trace)?;
            reserved = Reserved::claim(&rooted_file(globals, out))?;
            let authority = authority_over(globals, &store, tls, trace)?;
            let answer = authority
                .issue_token(&TokenAsk {
                    client_id: access_key,
                    secret_key: secret,
                    scope,
                    lifetime,
                    resource,
                    authorization_details: None,
                })
                .map_err(failed)?;
            serde_json::json!({
                "token": answer.access_token,
                "expires_in": answer.expires_in,
                "scope": answer.scope,
                "authorization_details": answer.authorization_details,
            })
        }
        Some(crate::client_token::Configured::TokenFile(_)) | None => {
            return Err(Failure::usage(
                "a token is obtained with the client's credential: a certificate \
                 (--credential-cert), an SVID (--credential-spiffe-socket) or an access key \
                 (--secret-key-file)",
            ));
        }
        Some(_) => {
            if scope.is_some() {
                return Err(Failure::usage(
                    "--scope narrows an access key's token: a credential's token narrows by \
                     auth.client.scope",
                ));
            }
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

/// `authority admin-key --volume <dir>`: a new credential for `admin`, the server stopped.
fn admin_key(globals: &Globals, secret_out: &Path, trace: &Trace) -> Result<ExitCode, Failure> {
    use permguard_authority_plane::identities::{self, Identity, admin, local::LocalDirectory};
    use permguard_authority_plane::state::files::FileTable;
    use permguard_host::storage::Dir;

    let volume = volume_of(globals)?;
    let held = super::host::claim(&volume, trace)?;
    let (_, plane_dir) = authority_space(&held, &volume)?;
    let dir = Dir::open(&plane_dir)
        .map_err(|error| Failure::unavailable(format!("{}: {error}", plane_dir.display())))?;
    let options = held.journal_options(permguard_host::storage::journal::Options::default());
    let (table, _) = FileTable::<Identity>::of_tenants(&dir, identities::DIRECTORY, options)
        .map_err(|error| Failure::unavailable(format!("opening the identities: {error}")))?;
    let out = rooted_file(globals, secret_out);
    let access_key = admin::recover(
        &LocalDirectory::new(table),
        &plane_dir,
        &out,
        permguard_core::time::unix_now(),
    )
    .map_err(Failure::unavailable)?;
    drop(held);
    render_json(
        &serde_json::json!({
            "identity": "admin",
            "access_key": access_key,
            "secret_file": out.display().to_string(),
        }),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// An anchor or a CRL as an authority file names it: a file the CLI reads and sends, its `pem`
/// as `export` wrote it, or, for a CRL, the `url` the fetcher reads.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Material {
    #[serde(default)]
    file: Option<std::path::PathBuf>,
    #[serde(default)]
    pem: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

/// A SPIFFE trust domain's bundle endpoint, as an authority file names it: its first bundle, for
/// `https_spiffe`, a file the CLI reads and sends.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleFile {
    url: String,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    endpoint_spiffe_id: Option<String>,
    #[serde(default)]
    initial: Option<std::path::PathBuf>,
    /// Seconds.
    #[serde(default)]
    max_age: Option<u64>,
}

/// One authority, as `attestations set` reads it: `x509`, its anchor and CRL; or `spiffe`, its
/// trust domain, its bundle endpoint or a fixed root as its anchor, and its `map`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityFile {
    id: String,
    format: String,
    #[serde(default)]
    anchor: Option<Material>,
    #[serde(default)]
    crl: Option<Material>,
    prefixes: Vec<String>,
    #[serde(default)]
    trust_domain: Option<String>,
    #[serde(default)]
    bundle: Option<BundleFile>,
    #[serde(default)]
    map: Vec<permguard_authority_contract::published::MapRule>,
}

/// The PEM text of `file`, named relative to the authority file's folder `base`; a CRL in DER is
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

/// The authority `path` holds, its anchor and CRL files read.
fn authority_file(globals: &Globals, path: &Path) -> Result<TrustedAuthority, Failure> {
    let path = rooted_file(globals, path);
    let bytes = crate::confirm::read_named(&path, "--file", "authority", MOST_READ)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
    let file: AuthorityFile = serde_norway::from_str(text)
        .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let anchor = match &file.anchor {
        None => None,
        Some(anchor) => Some(match (&anchor.file, &anchor.pem, &anchor.url) {
            (Some(anchor), None, None) => pem_of(base, anchor, "anchor")?,
            (None, Some(pem), None) => pem.clone(),
            _ => {
                return Err(Failure::usage(format!(
                    "{}: `anchor` is `{{ file }}` or `{{ pem }}`",
                    path.display()
                )));
            }
        }),
    };
    let bundle = match file.bundle {
        None => None,
        Some(bundle) => {
            let initial = match &bundle.initial {
                None => None,
                Some(initial) => {
                    let named = if initial.is_absolute() {
                        initial.clone()
                    } else {
                        base.join(initial)
                    };
                    let bytes =
                        crate::confirm::read_named(&named, "--file", "first bundle", MOST_READ)?;
                    Some(String::from_utf8(bytes).map_err(|_| {
                        Failure::usage(format!("{}: the bundle is not UTF-8", named.display()))
                    })?)
                }
            };
            Some(permguard_client::authority::Bundle {
                url: bundle.url,
                profile: bundle.profile,
                endpoint_spiffe_id: bundle.endpoint_spiffe_id,
                initial,
                max_age: bundle.max_age,
            })
        }
    };
    let crl = match file.crl {
        None => None,
        Some(Material {
            file: Some(crl),
            pem: None,
            url: None,
        }) => Some(Crl {
            url: None,
            pem: Some(pem_of(base, &crl, "CRL")?),
        }),
        Some(Material {
            file: None,
            pem,
            url,
        }) if pem.is_some() != url.is_some() => Some(Crl { url, pem }),
        Some(_) => {
            return Err(Failure::usage(format!(
                "{}: `crl` is one of `{{ url }}`, `{{ file }}` or `{{ pem }}`",
                path.display()
            )));
        }
    };
    Ok(TrustedAuthority {
        id: file.id,
        owner: None,
        state: None,
        format: file.format,
        anchor: anchor.map(|pem| Anchor { pem }),
        crl,
        prefixes: file.prefixes,
        trust_domain: file.trust_domain,
        bundle,
        map: file.map,
    })
}

/// `authority attestations …`.
fn attestations(
    globals: &Globals,
    action: AttestationsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    let terms = |tenant: Option<String>,
                 expected_revision: Option<u64>,
                 allow_widen: bool,
                 plan: PlanArgs| AuthorityTerms {
        tenant,
        expected_revision,
        allow_widen,
        plan: plan.plan,
    };
    match action {
        AttestationsAction::List { tenant } => {
            let listed = authority
                .authorities(tenant.as_deref(), None)
                .map_err(failed)?;
            render_json(&listed, globals, trace)?;
        }
        AttestationsAction::Get { id, tenant } => {
            let got = authority
                .authority(&id, tenant.as_deref())
                .map_err(failed)?;
            render_json(&got, globals, trace)?;
        }
        AttestationsAction::Set {
            file,
            tenant,
            expected_revision,
            allow_widen,
            plan,
        } => {
            let set = authority_file(globals, &file)?;
            let answer = authority
                .set_authority(
                    &idempotency_key(),
                    &set,
                    &terms(tenant, expected_revision, allow_widen, plan),
                )
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
        AttestationsAction::Disable {
            id,
            tenant,
            expected_revision,
            plan,
        } => {
            let answer = authority
                .set_authority_state(
                    &idempotency_key(),
                    &id,
                    false,
                    &terms(tenant, expected_revision, false, plan),
                )
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
        AttestationsAction::Enable {
            id,
            tenant,
            expected_revision,
            plan,
        } => {
            let answer = authority
                .set_authority_state(
                    &idempotency_key(),
                    &id,
                    true,
                    &terms(tenant, expected_revision, false, plan),
                )
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
        AttestationsAction::Retire {
            id,
            tenant,
            release,
            allow_widen,
            expected_revision,
            plan,
        } => {
            let answer = authority
                .retire_authority(
                    &idempotency_key(),
                    &id,
                    release,
                    &terms(tenant, expected_revision, allow_widen, plan),
                )
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
        AttestationsAction::Export { out, tenant } => {
            // The file first: what the Authority Plane answers has somewhere to go.
            let reserved = Reserved::claim(&rooted_file(globals, &out))?;
            let document = authority
                .export_authorities(tenant.as_deref())
                .map_err(failed)?;
            let text = serde_norway::to_string(&document).map_err(Failure::internal)?;
            reserved.fill(text.as_bytes())?;
            render_json(
                &serde_json::json!({
                    "owner": document.owner,
                    "revision": document.revision,
                    "authorities": document.authorities.len(),
                    "file": out.display().to_string(),
                }),
                globals,
                trace,
            )?;
        }
        AttestationsAction::Apply {
            file,
            tenant,
            prune,
            dry_run,
            allow_widen,
            plan,
        } => {
            let path = rooted_file(globals, &file);
            let bytes = crate::confirm::read_named(&path, "--file", "authorities", MOST_READ)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
            let document: AuthoritiesDocument = serde_norway::from_str(text)
                .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
            let answer = authority
                .apply_authorities(
                    &idempotency_key(),
                    &document,
                    &terms(tenant, None, allow_widen, plan),
                    prune,
                    dry_run,
                )
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority rights …`.
fn rights(globals: &Globals, action: RightsAction, trace: &Trace) -> Result<ExitCode, Failure> {
    if let RightsAction::Bootstrap {
        server_config,
        identifier,
        authority,
    } = action
    {
        return bootstrap(
            globals,
            server_config.as_deref(),
            &identifier,
            authority.as_deref(),
            trace,
        );
    }
    let authority = authority(globals, trace)?;
    match action {
        RightsAction::List { identifier } => {
            let listed = authority
                .rights(identifier.as_deref(), None)
                .map_err(failed)?;
            render_json(&listed, globals, trace)?;
        }
        RightsAction::Get { identifier } => {
            let got = authority.rights_entry(&identifier).map_err(failed)?;
            render_json(&got, globals, trace)?;
        }
        RightsAction::Set {
            identifier,
            resource,
            scopes,
            expected_revision,
            barrier,
            expire_after,
            max_session,
            plan,
        } => {
            let terms = GrantTerms {
                expected_revision,
                barrier,
                expire_after: expire_after.map(|duration| duration.as_secs()),
                max_session: max_session.map(|duration| duration.as_secs()),
                plan: plan.plan,
            };
            let set = authority
                .set_grant(&idempotency_key(), &identifier, &resource, &scopes, &terms)
                .map_err(failed)?;
            render_json(&set, globals, trace)?;
        }
        RightsAction::Delete {
            identifier,
            resource,
            expected_revision,
            allow_widen,
        } => {
            let deleted = authority
                .delete_grant(
                    &idempotency_key(),
                    &identifier,
                    resource.as_deref(),
                    expected_revision,
                    allow_widen,
                )
                .map_err(failed)?;
            render_json(&deleted, globals, trace)?;
        }
        RightsAction::Explain {
            identifier,
            resource,
        } => {
            let explained = authority
                .explain_right(&identifier, &resource)
                .map_err(failed)?;
            render_json(&explained, globals, trace)?;
        }
        RightsAction::Export { out } => {
            // The file first: what the Authority Plane answers has somewhere to go.
            let reserved = Reserved::claim(&rooted_file(globals, &out))?;
            let document = authority.export_rights().map_err(failed)?;
            let text = serde_norway::to_string(&document).map_err(Failure::internal)?;
            reserved.fill(text.as_bytes())?;
            render_json(
                &serde_json::json!({
                    "revision": document.revision,
                    "entries": document.rights.len(),
                    "file": out.display().to_string(),
                }),
                globals,
                trace,
            )?;
        }
        RightsAction::Apply {
            file,
            prune,
            dry_run,
            allow_widen,
        } => {
            let path = rooted_file(globals, &file);
            let bytes = crate::confirm::read_named(&path, "--file", "rights", MOST_READ)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
            let document: RightsDocument = serde_norway::from_str(text)
                .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
            let applied = authority
                .apply_rights(&idempotency_key(), &document, prune, dry_run, allow_widen)
                .map_err(failed)?;
            render_json(&applied, globals, trace)?;
        }
        RightsAction::Bootstrap { .. } => unreachable!("run offline above"),
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority roles …`.
fn roles(globals: &Globals, action: RolesAction, trace: &Trace) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        RolesAction::List => {
            let listed = authority.roles(None).map_err(failed)?;
            render_json(&listed, globals, trace)?;
        }
        RolesAction::Get { role } => {
            let got = authority.role(&role).map_err(failed)?;
            render_json(&got, globals, trace)?;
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
            let file = authority_file(globals, path)?;
            if file.format != identity_sources::X509 {
                return Err(Failure::usage(format!(
                    "{}: `authority rights bootstrap` sets the source that proves a person, an \
                     `x509` one: an SVID never proves a person",
                    path.display()
                )));
            }
            let mut settings = identity_sources::Settings::new();
            if let Some(anchor) = file.anchor {
                settings.insert(
                    "anchor".to_owned(),
                    serde_json::json!({ "pem": anchor.pem }),
                );
            }
            if let Some(crl) = file.crl {
                settings.insert(
                    "crl".to_owned(),
                    serde_json::json!([{ "url": crl.url, "pem": crl.pem }]),
                );
                if let Some(serde_json::Value::Array(crls)) = settings.get_mut("crl")
                    && let Some(serde_json::Value::Object(entry)) = crls.first_mut()
                {
                    entry.retain(|_, value| !value.is_null());
                }
            }
            Some(SourceBody {
                name: file.id,
                kind: file.format,
                state: None,
                settings,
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

    #[test]
    fn an_authority_file_sends_its_anchor_and_its_crl_never_their_paths() {
        let dir =
            std::env::temp_dir().join(format!("permguard-cli-authority-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a folder");
        std::fs::write(
            dir.join("acme-ca.pem"),
            "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
        )
        .expect("written");
        std::fs::write(dir.join("acme-ca.crl"), [0x30, 0x03, 0x02, 0x01, 0x01]).expect("written");
        std::fs::write(
            dir.join("acme-ca.yml"),
            "id: acme-ca\nformat: x509\nanchor: { file: ./acme-ca.pem }\ncrl: { file: acme-ca.crl }\n\
             prefixes:\n  - permguard://acme.com/global/eu-west-1/\n",
        )
        .expect("written");
        let read = authority_file(&globals_in(&dir), Path::new("acme-ca.yml"))
            .unwrap_or_else(|_| unreachable!("the file reads"));
        assert!(
            read.anchor
                .is_some_and(|anchor| anchor.pem.starts_with("-----BEGIN CERTIFICATE-----"))
        );
        let crl = read.crl.unwrap_or_else(|| unreachable!("a CRL"));
        assert_eq!(crl.url, None);
        assert!(crl.pem.is_some_and(|pem| pem.contains("BEGIN X509 CRL")));
        assert_eq!(
            read.prefixes,
            vec!["permguard://acme.com/global/eu-west-1/"]
        );

        std::fs::write(
            dir.join("both.yml"),
            "id: acme-ca\nformat: x509\nanchor: { file: acme-ca.pem, pem: x }\nprefixes: []\n",
        )
        .expect("written");
        assert!(authority_file(&globals_in(&dir), Path::new("both.yml")).is_err());
        std::fs::write(
            dir.join("unknown.yml"),
            "id: acme-ca\nformat: x509\nanchor: { pem: x }\nprefixes: []\nowner: platform\n",
        )
        .expect("written");
        assert!(authority_file(&globals_in(&dir), Path::new("unknown.yml")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `req1-iam-community.md` Federation: a `spiffe` authority file names its trust domain, its
    /// bundle endpoint and profile, and its `map`; its first bundle is a file the CLI reads and
    /// sends, never its path.
    #[test]
    fn a_spiffe_authority_file_sends_its_first_bundle_never_its_path() {
        let dir = std::env::temp_dir().join(format!("permguard-cli-spiffe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a folder");
        std::fs::write(
            dir.join("acme.bundle"),
            r#"{"keys":[],"spiffe_sequence":1}"#,
        )
        .expect("written");
        std::fs::write(
            dir.join("acme-spire.yml"),
            "id: acme-spire\nformat: spiffe\ntrust_domain: acme.com\n\
             bundle:\n  url: https://spire.acme.com:8443\n  profile: https_spiffe\n  \
             endpoint_spiffe_id: spiffe://acme.com/spire/server\n  initial: acme.bundle\n  \
             max_age: 3600\n\
             prefixes:\n  - permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01\n\
             map:\n  - spiffe: spiffe://acme.com/ns/payments/sa/{name}\n    \
             permguard: permguard://acme.com/global/eu-west-1/data-plane/{name}\n",
        )
        .expect("written");
        let read = authority_file(&globals_in(&dir), Path::new("acme-spire.yml"))
            .unwrap_or_else(|_| unreachable!("the file reads"));
        assert_eq!(read.format, "spiffe");
        assert!(read.anchor.is_none());
        assert_eq!(read.trust_domain.as_deref(), Some("acme.com"));
        let bundle = read
            .bundle
            .unwrap_or_else(|| unreachable!("a bundle endpoint"));
        assert_eq!(
            bundle.initial.as_deref(),
            Some(r#"{"keys":[],"spiffe_sequence":1}"#)
        );
        assert_eq!(bundle.max_age, Some(3600));
        assert_eq!(read.map.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
