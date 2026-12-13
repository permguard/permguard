// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority …` (`req1-iam-community.md` Authority Plane): the Authority Plane's
//! service accounts by tenant and their access keys, its tokens and its trusted authorities, over
//! REST or gRPC as `--authority-endpoint`'s scheme says; offline, a new key for `admin` on a
//! stopped server's volume. A secret key is written once to a new file only its owner reads, and
//! never printed.

use std::path::Path;
use std::process::ExitCode;

use permguard_client::authority::{
    Anchor, AuthoritiesDocument, Authority, AuthorityTerms, Crl, TokenAsk, TrustedAuthority,
};
use permguard_client::tls::Credential;
use serde::Deserialize;

use super::host::{Reserved, render_json, request_id, rooted_file, volume_of};
use crate::args::{
    AttestationsAction, AuthorityAction, Globals, KeysOfAccountAction, ServiceAccountsAction,
    TokenAction, TokensAction,
};
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

/// The largest authority file, anchor or CRL the CLI reads.
const MOST_READ: usize = 1024 * 1024;

/// The Authority Plane, as the configured client: its own connection, and the client's token.
fn authority(
    globals: &Globals,
    trace: &Trace,
) -> Result<Box<dyn Authority + Send + Sync>, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    // The operator's own token when one is given, otherwise the client's.
    let bearer = match crate::target::base_tls(globals, &store, trace)?.token {
        Some(given) => Some(given),
        None => crate::client_token::token(globals, &store, trace)?,
    };
    authority_as(globals, &store, bearer, trace)
}

/// The Authority Plane over its own connection, presenting `bearer`.
fn authority_as(
    globals: &Globals,
    store: &crate::settings::Store,
    bearer: Option<Credential>,
    trace: &Trace,
) -> Result<Box<dyn Authority + Send + Sync>, Failure> {
    let url = crate::client_token::authority_endpoint(globals, store)?.ok_or_else(|| {
        Failure::usage(
            "the Authority Plane is reached at --authority-endpoint or \
             auth.client.authority_endpoint",
        )
    })?;
    let tls = permguard_client::tls::TlsOptions {
        token: bearer,
        ..crate::client_token::authority_tls(globals, store, trace)?
    };
    permguard_client::authority::client(&url, &tls, crate::narrator::for_run(globals.verbose))
        .map_err(Failure::usage)
}

/// Without a client and without `--token-file`, there is no token in use.
fn no_client() -> Failure {
    Failure::usage(
        "no client is configured: --secret-key-file or auth.client.secret_file, with \
         --authority-endpoint or auth.client.authority_endpoint; or --token-file",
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

/// `authority whoami`: the token in use, `--token-file`'s or the client's, kept or obtained now.
fn whoami(globals: &Globals, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let (token, kept_in) = match crate::target::base_tls(globals, &store, trace)?.token {
        Some(given) => (given, None),
        None => {
            let token =
                crate::client_token::token(globals, &store, trace)?.ok_or_else(no_client)?;
            (token, crate::client_token::client_cache(globals, &store)?)
        }
    };
    let claims = claims_of(&token)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let expires_in = claims["exp"].as_u64().map(|exp| exp.saturating_sub(now));
    render_json(
        &serde_json::json!({
            "subject": claims["sub"],
            "tenant": claims[permguard_core::authz::TENANT],
            "attestation": claims[permguard_core::authz::ATTESTATION],
            "client_id": claims["client_id"],
            "resource": claims["aud"],
            "authorization_details": claims[permguard_core::authz::AUTHORIZATION_DETAILS],
            "jti": claims["jti"],
            "issuer": claims["iss"],
            "issued_at": time_of(&claims, "iat"),
            "expires_at": time_of(&claims, "exp"),
            "expires_in": expires_in,
            "source": if kept_in.is_some() { "client" } else { "token file" },
            "kept_in": kept_in.map(|path| path.display().to_string()),
        }),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority token forget`: the client's kept token dropped, valid still until it expires.
fn forget(globals: &Globals, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let path = crate::client_token::client_cache(globals, &store)?.ok_or_else(no_client)?;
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

/// `authority token revoke`: the token in use, `--token-file`'s or the client's kept one, revoked
/// by its own bearer and dropped; never a token obtained only to be revoked.
fn revoke_in_use(globals: &Globals, trace: &Trace) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    let (token, kept_in) = match crate::target::base_tls(globals, &store, trace)?.token {
        Some(given) => (given, None),
        None => match crate::client_token::kept(globals, &store)? {
            Some((issued, path)) => (issued.token, Some(path)),
            None => {
                crate::client_token::client_cache(globals, &store)?.ok_or_else(no_client)?;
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
        },
    };
    let jti = claims_of(&token)?["jti"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let authority = authority_as(globals, &store, Some(token), trace)?;
    let revoked = authority.revoke_token(&request_id(), &jti);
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
        AuthorityAction::Whoami => whoami(globals, trace),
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
            render_json(
                &authority
                    .service_accounts(tenant.as_deref())
                    .map_err(failed)?,
                globals,
                trace,
            )?;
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
                .create_service_account(&request_id(), &tenant, &name, &description)
                .map_err(failed)?;
            render_json(&created, globals, trace)?;
        }
        ServiceAccountsAction::Update {
            name,
            tenant,
            description,
        } => {
            let updated = authority
                .update_service_account(&request_id(), &tenant, &name, &description)
                .map_err(failed)?;
            render_json(&updated, globals, trace)?;
        }
        ServiceAccountsAction::Suspend { name, tenant } => {
            let changed = authority
                .set_suspended(&request_id(), &tenant, &name, true)
                .map_err(failed)?;
            render_json(&changed, globals, trace)?;
        }
        ServiceAccountsAction::Resume { name, tenant } => {
            let changed = authority
                .set_suspended(&request_id(), &tenant, &name, false)
                .map_err(failed)?;
            render_json(&changed, globals, trace)?;
        }
        ServiceAccountsAction::Delete { name, tenant } => {
            let deleted = authority
                .delete_service_account(&request_id(), &tenant, &name)
                .map_err(failed)?;
            render_json(&deleted, globals, trace)?;
        }
    }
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
            render_json(
                &authority.access_keys(&tenant, &name).map_err(failed)?,
                globals,
                trace,
            )?;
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
                .create_access_key(&request_id(), &tenant, &name, expires.as_deref())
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
            render_json(&created.key, globals, trace)?;
        }
        KeysOfAccountAction::Delete { name, key, tenant } => {
            let deleted = authority
                .delete_access_key(&request_id(), &tenant, &name, &key)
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
            let tokens = authority
                .tokens(account, status.as_deref())
                .map_err(failed)?;
            render_json(&tokens, globals, trace)?;
        }
        TokensAction::Revoke { jti } => {
            let revoked = authority
                .revoke_token(&request_id(), &jti)
                .map_err(failed)?;
            render_json(&revoked, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority token`: a token for the configured client, written to a new owner-only file.
fn token(
    globals: &Globals,
    resource: Option<String>,
    scope: Option<String>,
    lifetime: Option<u64>,
    out: &Path,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let store = crate::session::open_store(globals, trace)?;
    // The key file read as every command reads it: only its owner's, or one root mounts.
    let (access_key, secret_key) =
        crate::client_token::credentials(globals, &store)?.ok_or_else(|| {
            Failure::usage(
                "a token is obtained with the client's secret key: --secret-key-file or \
                 auth.client.secret_file",
            )
        })?;
    let url = crate::client_token::authority_endpoint(globals, &store)?
        .ok_or_else(|| Failure::usage("the Authority Plane is reached at --authority-endpoint"))?;
    let tls = crate::client_token::authority_tls(globals, &store, trace)?;
    let reserved = Reserved::claim(&rooted_file(globals, out))?;
    let authority =
        permguard_client::authority::client(&url, &tls, crate::narrator::for_run(globals.verbose))
            .map_err(Failure::usage)?;
    let answer = authority
        .issue_token(&TokenAsk {
            client_id: access_key,
            secret_key,
            scope: scope.map(|scope| scope.replace(',', " ")),
            lifetime,
            resource,
            authorization_details: None,
        })
        .map_err(failed)?;
    reserved.fill(answer.access_token.as_bytes())?;
    render_json(
        &serde_json::json!({
            "token_file": out.display().to_string(),
            "expires_in": answer.expires_in,
            "scope": answer.scope,
            "authorization_details": answer.authorization_details,
        }),
        globals,
        trace,
    )?;
    Ok(ExitCode::from(EXIT_READY))
}

/// `authority admin-key --volume <dir>`: a new key for `admin`, the server stopped.
fn admin_key(globals: &Globals, secret_out: &Path, trace: &Trace) -> Result<ExitCode, Failure> {
    use permguard_authority_plane::{accounts::files::FileAccounts, admin};
    use permguard_host::storage::Dir;

    let volume = volume_of(globals)?;
    let held = super::host::claim(&volume, trace)?;
    let plane_dir = volume
        .join(permguard_host::composition::PLANES)
        .join("authority");
    if !plane_dir.is_dir() {
        return Err(Failure::usage(format!(
            "{} holds no Authority Plane: start the server with the Authority Plane once",
            volume.display()
        )));
    }
    let dir = Dir::open(&plane_dir)
        .map_err(|error| Failure::unavailable(format!("{}: {error}", plane_dir.display())))?;
    let options = held.journal_options(permguard_host::storage::journal::Options::default());
    let (accounts, _) = FileAccounts::open(&dir, options)
        .map_err(|error| Failure::unavailable(format!("opening the accounts: {error}")))?;
    let out = rooted_file(globals, secret_out);
    let access_key = admin::offline_key(
        &*accounts,
        &plane_dir,
        &out,
        permguard_core::time::unix_now(),
    )
    .map_err(Failure::unavailable)?;
    drop(held);
    render_json(
        &serde_json::json!({
            "account": "admin",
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

/// One authority, as `attestations set` reads it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityFile {
    id: String,
    format: String,
    anchor: Material,
    #[serde(default)]
    crl: Option<Material>,
    prefixes: Vec<String>,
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
    let anchor = match (&file.anchor.file, &file.anchor.pem, &file.anchor.url) {
        (Some(anchor), None, None) => pem_of(base, anchor, "anchor")?,
        (None, Some(pem), None) => pem.clone(),
        _ => {
            return Err(Failure::usage(format!(
                "{}: `anchor` is `{{ file }}` or `{{ pem }}`",
                path.display()
            )));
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
        anchor: Anchor { pem: anchor },
        crl,
        prefixes: file.prefixes,
    })
}

/// `authority attestations …`.
fn attestations(
    globals: &Globals,
    action: AttestationsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    let terms = |tenant: Option<String>, expected_revision: Option<u64>, allow_widen: bool| {
        AuthorityTerms {
            tenant,
            expected_revision,
            allow_widen,
        }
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
        } => {
            let set = authority_file(globals, &file)?;
            let answer = authority
                .set_authority(&set, &terms(tenant, expected_revision, allow_widen))
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
        AttestationsAction::Disable {
            id,
            tenant,
            expected_revision,
        } => {
            let answer = authority
                .set_authority_state(&id, false, &terms(tenant, expected_revision, false))
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
        AttestationsAction::Enable {
            id,
            tenant,
            expected_revision,
        } => {
            let answer = authority
                .set_authority_state(&id, true, &terms(tenant, expected_revision, false))
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
        AttestationsAction::Retire {
            id,
            tenant,
            release,
            allow_widen,
            expected_revision,
        } => {
            let answer = authority
                .retire_authority(&id, release, &terms(tenant, expected_revision, allow_widen))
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
        } => {
            let path = rooted_file(globals, &file);
            let bytes = crate::confirm::read_named(&path, "--file", "authorities", MOST_READ)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| Failure::usage(format!("{}: not UTF-8", path.display())))?;
            let document: AuthoritiesDocument = serde_norway::from_str(text)
                .map_err(|error| Failure::usage(format!("{}: {error}", path.display())))?;
            let answer = authority
                .apply_authorities(&document, &terms(tenant, None, allow_widen), prune, dry_run)
                .map_err(failed)?;
            render_json(&answer, globals, trace)?;
        }
    }
    Ok(ExitCode::from(EXIT_READY))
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
        assert!(read.anchor.pem.starts_with("-----BEGIN CERTIFICATE-----"));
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
}
