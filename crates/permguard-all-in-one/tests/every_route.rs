// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every REST route of every Plane, as the contracts state it, on a running all-in-one
//! (`2-security/8` Authorization): a route that names a credential refuses nobody `401` before it
//! reads anything, a body it cannot parse included; a token that does not verify is refused `401`
//! on every route, the open ones too; and the administrator is never refused for who it is: the
//! development administrator, proved by its certificate, given `platform-admin` toward every Plane
//! through `permguard authority identities permissions attach`, its token toward each bound to its
//! certificate's key and sent with a DPoP proof (D-271), is admitted on a route whose operation that
//! permission gives, and any other refuses its verified token `403`, never `401`. The token endpoint
//! takes a credential, never a token; the one route a certificate opens rather than a token, the
//! Audit Plane's recovery read, answers any token `401`. A route added without authorizing, or one
//! that reads its body before it knows the caller, fails here. The Operations API's routes have the
//! same walk on both bindings in `permguard-server`.

#![allow(clippy::expect_used)]

mod support;

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read as _;
use std::process::{Child, Command};

use permguard_client::credentials::{CertificateCredential, Listener};
use permguard_client::dpop::ProofKey;
use permguard_client::token_source::{AuthorityPlane, Credential, Renewal, TokenSource};
use serde_json::{Value, json};

// `--ssl-revoke-best-effort`: curl on Windows (Schannel) refuses a certificate whose revocation
// it cannot check, and the test's own authority publishes no list a client could fetch; the
// option is ignored by every other TLS backend.

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

/// The status and body of one request with curl, its extra arguments before the URL.
fn curl(method: &str, url: &str, extra: &[&str]) -> (u16, String) {
    let (status, body, _) = curl_seen(method, url, extra);
    (status, body)
}

/// [`curl`], and the response's `DPoP-Nonce`, when it gives one.
fn curl_seen(method: &str, url: &str, extra: &[&str]) -> (u16, String, Option<String>) {
    static SEEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let headers = std::env::temp_dir().join(format!(
        "permguard-every-route-{}-{}.headers",
        std::process::id(),
        SEEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let output = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "10",
            "-X",
            method,
            "-w",
            "\n%{http_code}",
            "-D",
        ])
        .arg(&headers)
        .args(extra)
        .arg(url)
        .output()
        .expect("curl runs");
    let nonce = std::fs::read_to_string(&headers).ok().and_then(|said| {
        said.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case(permguard_core::api::DPOP_NONCE_HEADER)
                .then(|| value.trim().to_owned())
        })
    });
    let _ = std::fs::remove_file(&headers);
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let (body, status) = text.rsplit_once('\n').unwrap_or(("", "0"));
    (status.trim().parse().unwrap_or(0), body.to_owned(), nonce)
}

/// The administrator's request: its token, `authorization: DPoP`, with a proof of `method` and
/// `url` by the key it is bound to, the nonce `nonces` keeps for the listener at `base`, signed
/// again once with the one a `use_dpop_nonce` refusal gives, which is kept for the next request
/// there (RFC 9449, section 8).
fn as_administrator(
    proving: &ProofKey,
    nonces: &RefCell<HashMap<String, String>>,
    (base, token): (&str, &str),
    method: &str,
    url: &str,
    extra: &[&str],
) -> (u16, String) {
    let mut answered = (0, String::new());
    for _ in 0..2 {
        let nonce = nonces.borrow().get(base).cloned();
        let proof = proving
            .proof(
                method,
                url,
                Some(token),
                nonce.as_deref(),
                permguard_core::time::unix_now(),
            )
            .expect("a proof");
        let authorization = format!("authorization: DPoP {token}");
        let proof = format!("dpop: {proof}");
        let mut args = vec!["-H", authorization.as_str(), "-H", proof.as_str()];
        args.extend_from_slice(extra);
        let (status, body, given) = curl_seen(method, url, &args);
        answered = (status, body);
        match given {
            Some(given) if status == 401 && answered.1.contains("use_dpop_nonce") => {
                nonces.borrow_mut().insert(base.to_owned(), given);
            }
            Some(given) => {
                nonces.borrow_mut().insert(base.to_owned(), given);
                break;
            }
            None => break,
        }
    }
    answered
}

fn free_port() -> u16 {
    support::ports::free_port()
}

/// The probes every listener answers whoever asks.
const PROBES: &[&str] = &["/health", "/healthz", "/livez", "/readyz"];

/// What the Authority Plane's TLS listener serves anybody beside them: what every Host reads before
/// it holds a token.
const AUTHORITY_READABLE: &[&str] = &[
    "/authority/v1/keys",
    "/authority/v1/identity-sources",
    "/authority/v1/status-lists",
];

/// What a server says when an address it was configured with is taken: the operating system's
/// own words, `EADDRINUSE` on Unix and `WSAEADDRINUSE`, error 10048, on Windows.
const ADDRESS_IN_USE: &[&str] = &["Address already in use", "os error 10048"];

/// Whether `said` names an address that was taken.
fn address_in_use(said: &str) -> bool {
    ADDRESS_IN_USE.iter().any(|words| said.contains(words))
}

/// Whether the server that ran in `dir` exited because another process held one of its ports:
/// said on standard error, which a start keeps in `stderr.log`, or in what it logged.
fn lost_a_port(dir: &std::path::Path, seen: &str) -> bool {
    address_in_use(seen)
        || std::fs::read_to_string(dir.join("stderr.log")).is_ok_and(|said| address_in_use(&said))
}

/// Runs `boot`, which empties `dir`, chooses ports, writes the configuration and starts the
/// server, and runs it again when the server lost a port: a port found free is released before
/// the server, a process of its own, binds it, and another process may take it in between. Any
/// other outcome is returned as it is, a server that did not start included.
fn booted<T>(
    dir: &std::path::Path,
    mut boot: impl FnMut() -> (T, Child, String),
) -> (T, Child, String) {
    for _ in 0..2 {
        let (ports, mut child, seen) = boot();
        if seen.contains("server.started") || !lost_a_port(dir, &seen) {
            return (ports, child, seen);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    boot()
}

/// Starts the runtime on `dir` and reads its log until it serves.
fn start(dir: &std::path::Path) -> (Child, String) {
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(std::process::Stdio::piped())
        // Kept, so that a start that lost a port can be told from one that failed.
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut buffer = [0u8; 4096];
    while std::time::Instant::now() < deadline && !seen.contains("server.started") {
        match stdout.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
            Err(_) => break,
        }
    }
    (child, seen)
}

/// A body the schema accepts: every required field, the first enumerated value, a name.
fn body_of(document: &Value, schema: &Value, seed: usize) -> Value {
    let schema = match schema.get("$ref").and_then(Value::as_str) {
        Some(reference) => {
            let name = reference.rsplit('/').next().expect("a schema name");
            &document["components"]["schemas"][name]
        }
        None => schema,
    };
    let kinds: Vec<&str> = match &schema["type"] {
        Value::String(kind) => vec![kind.as_str()],
        Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
        _ => vec!["object"],
    };
    if kinds.contains(&"null") {
        return Value::Null;
    }
    if let Some(first) = schema["enum"].as_array().and_then(|values| values.first()) {
        return first.clone();
    }
    match kinds.first().copied().unwrap_or("object") {
        "string" => json!(format!("walk-{seed}")),
        "integer" | "number" => json!(0),
        "boolean" => json!(false),
        "array" => {
            if schema["minItems"].as_u64().unwrap_or(0) > 0 {
                json!([body_of(document, &schema["items"], seed)])
            } else {
                json!([])
            }
        }
        _ => {
            let mut object = serde_json::Map::new();
            for name in schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                object.insert(
                    name.to_owned(),
                    body_of(document, &schema["properties"][name], seed),
                );
            }
            Value::Object(object)
        }
    }
}

/// One route of a contract, made concrete: path parameters take their schema's first value or a
/// name, required query parameters a name; the body the request takes, when it takes one.
struct Route {
    method: String,
    path: String,
    plane: String,
    open: bool,
    /// The token endpoint proves a client by its credential, never by a token.
    at_token_endpoint: bool,
    /// A recovery read proves its caller by the recovery principal's certificate, over mutual
    /// TLS, never by a token: a token alone, the administrator's too, is nobody there (D-892).
    by_certificate: bool,
    /// What the route requires, `a + b` or `a | b`; empty for one that takes no token.
    operation: String,
    content_type: Option<String>,
    body: Option<String>,
}

/// Whether `platform-admin`, which the test attaches to the development administrator toward
/// every Plane, holds what a route requires.
fn held_by_admin(requires: &str) -> bool {
    let role = permguard_authority_contract::permissions::catalog()
        .find("platform-admin")
        .expect("a built-in role");
    let held = |operation: &str| role.operations.iter().any(|held| held == operation.trim());
    if requires.is_empty() {
        true
    } else if requires.contains('|') {
        requires.split('|').any(held)
    } else {
        requires.split('+').all(held)
    }
}

fn routes_of(document: &Value, seed: &mut usize) -> Vec<Route> {
    let mut routes = Vec::new();
    for (path, operations) in document["paths"].as_object().expect("paths") {
        for (method, operation) in operations.as_object().expect("operations") {
            if !["get", "post", "put", "patch", "delete"].contains(&method.as_str()) {
                continue;
            }
            let endpoint = &operation["x-permguard-endpoint"];
            let parameters = operation["parameters"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let mut concrete = path
                .split('/')
                .map(|segment| {
                    // A parameter is the whole segment, or its part before a `:verb` method.
                    let Some((name, method)) = segment
                        .strip_prefix('{')
                        .and_then(|rest| rest.split_once('}'))
                    else {
                        return segment.to_owned();
                    };
                    let value = parameters
                        .iter()
                        .find(|parameter| parameter["name"] == name)
                        .and_then(|parameter| parameter["schema"]["enum"][0].as_str())
                        .map_or_else(
                            // An open route is open by ids: a zone or a ledger named by a name is
                            // gated as the reads are, so nobody learns which names exist.
                            || {
                                if endpoint["credential"] == "no"
                                    && (name == "zone" || name == "ledger")
                                {
                                    "00000000-0000-4000-8000-00000000000a".to_owned()
                                } else {
                                    "walk".to_owned()
                                }
                            },
                            str::to_owned,
                        );
                    format!("{value}{method}")
                })
                .collect::<Vec<_>>()
                .join("/");
            let query: Vec<String> = parameters
                .iter()
                .filter(|parameter| parameter["in"] == "query" && parameter["required"] == true)
                .map(|parameter| format!("{}=walk", parameter["name"].as_str().expect("a name")))
                .collect();
            if !query.is_empty() {
                concrete = format!("{concrete}?{}", query.join("&"));
            }
            let content = operation["requestBody"]["content"]
                .as_object()
                .and_then(|content| content.iter().next());
            let (content_type, body) = match content {
                Some((kind, media)) if kind == "application/json" => {
                    *seed += 1;
                    (
                        Some(kind.clone()),
                        Some(body_of(document, &media["schema"], *seed).to_string()),
                    )
                }
                Some((kind, _)) => (Some(kind.clone()), None),
                None => (None, None),
            };
            routes.push(Route {
                method: method.to_uppercase(),
                path: concrete,
                plane: endpoint["plane"].as_str().unwrap_or_default().to_owned(),
                open: endpoint["credential"] == "no",
                at_token_endpoint: endpoint["credential"] == "certificate",
                by_certificate: endpoint["credential"] == "recovery certificate",
                operation: endpoint["operation"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                content_type,
                body,
            });
        }
    }
    routes
}

#[test]
// The Data Plane listens beyond loopback in the clear, its own block declaring the TLS terminator
// in front of it: the administrator's token is admitted there as on the others (BUG-0322).
fn every_route_refuses_nobody_and_a_forged_token_and_admits_the_administrator() {
    let dir = std::env::temp_dir().join(format!("permguard-every-route-{}", std::process::id()));
    let ((authority, audit, control, data, host, inventory, platform), mut child, seen) = booted(
        &dir,
        || {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("the scratch directory is created");
            let (authority, audit, control, data, host, inventory, platform) = (
                free_port(),
                free_port(),
                free_port(),
                free_port(),
                free_port(),
                free_port(),
                free_port(),
            );
            std::fs::write(
            dir.join("config.yml"),
            format!(
                "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
                 log:\n  level: info\n  format: json\n\
                 experimental:\n  dogwood: {{ enabled: true }}\n\
                 host:\n  addr: 127.0.0.1:{host}\n\
                 runtime:\n  planes: [platform, authority, audit, control, data, inventory]\n\
                 {}\
                 authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{authority}, public_url: \"https://localhost:{authority}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n\
                 operations:\n\
                 \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
                 \x20 secrets: {{ provider: directory }}\n\
                 \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
                 auditPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{audit}, public_url: \"https://audit-plane.localhost:{audit}\", tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n\
                 controlPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{control}, public_url: \"http://127.0.0.1:{control}\" }}\n\
                 \x20 decisions: {{ enabled: \"true\" }}\n\
                 \x20 events: {{ enabled: \"true\" }}\n\
                 dataPlane:\n  public:\n    http: {{ addr: 0.0.0.0:{data}, public_url: \"http://127.0.0.1:{data}\", tls: {{ terminated_upstream: true }} }}\n\
                 \x20 mirrors: {{ enabled: \"true\", interval: 5s }}\n\
                 \x20 decisions:\n    log: {{ enabled: \"true\" }}\n\
                 \x20 events:\n    enabled: \"true\"\n\
                 inventoryPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{inventory}, public_url: \"http://127.0.0.1:{inventory}\" }}\n",
                support::platform(platform, &format!("https://localhost:{authority}"), &support::SHARED),
            ),
        )
        .expect("the config writes");
            let (child, seen) = start(&dir);
            (
                (authority, audit, control, data, host, inventory, platform),
                child,
                seen,
            )
        },
    );
    let outcome = (|| {
        if !seen.contains("server.started") {
            return Err(format!("the runtime did not start: {seen}"));
        }
        // The Authority Plane serves its credential, under the volume's local authority.
        let ca = dir
            .join("tls")
            .join("ca.pem")
            .to_string_lossy()
            .into_owned();
        let tls = dir.join("tls");
        let (certificate, key) = (tls.join("administrator.pem"), tls.join("administrator.key"));
        // The development administrator holds `authority-admin` alone: it attaches itself
        // `platform-admin` toward every Plane, as an administrator gives a person what it runs.
        let administrator = permguard_host::credential::DEVELOPMENT_PEOPLE[0].identifier;
        let partition = "permguard://localhost/global/local";
        for (resource, selector) in [
            (format!("{partition}/authority-plane"), "plane/authority"),
            (format!("{partition}/audit-plane"), "plane/audit/*"),
            (
                format!("{partition}/control-plane/local"),
                "plane/control/*",
            ),
            (format!("{partition}/data-plane/local"), "plane/data/*"),
            (format!("{partition}/inventory-plane"), "plane/inventory/*"),
        ] {
            let permission = format!("platform-admin@{selector}");
            let line = [
                "permguard",
                "-o",
                "json",
                "--config",
                &dir.join("cli/config.yml").to_string_lossy(),
                "--tls-ca-file",
                &ca,
                "--credential-cert",
                &certificate.to_string_lossy(),
                "--credential-key",
                &key.to_string_lossy(),
                "--platform-endpoint",
                &format!("https://localhost:{platform}"),
                "--platform-anchor",
                &ca,
                "--platform",
                support::PLATFORM_PLANE,
                "authority",
                "identities",
                "permissions",
                "attach",
                "administrator",
                "--tenant",
                "administration",
                "--resource",
                &resource,
                "--permission",
                &permission,
            ]
            .map(str::to_owned);
            let attached = permguard_cli::shell::run_captured(line, false);
            if attached.status != 0 {
                return Err(format!(
                    "{administrator} given {permission} toward {resource}: {}",
                    String::from_utf8_lossy(&attached.stderr)
                ));
            }
        }
        // One token for each destination, as every client asks it, the Authority Plane's when no
        // `resource` is named: bound to the certificate's key, for listeners without mutual TLS.
        let source = TokenSource::new(
            AuthorityPlane::at(&format!("https://localhost:{authority}")),
            Credential::Certificate(CertificateCredential::new(certificate.clone(), key.clone())),
            None,
            Renewal::Workload,
            permguard_client::tls::TlsOptions {
                ca_file: Some(dir.join("tls").join("ca.pem")),
                ..permguard_client::tls::TlsOptions::default()
            },
        )
        .map_err(|failure| failure.detail)?;
        let proving = ProofKey::of_pem(&std::fs::read(&key).map_err(|error| error.to_string())?)?;
        let issue = |resource: Option<&str>| {
            source
                .issue(resource, Listener::Tls, None)
                .map(|issued| String::from_utf8_lossy(issued.token.expose()).into_owned())
                .map_err(|failure| format!("{} {}", failure.reason, failure.detail))
        };
        // A token toward the Audit or Inventory Plane is issued once the Authority Plane has
        // recorded the one the platform record names, which it does when it first reads the record,
        // after the process started: until then it answers `invalid_target` saying so.
        let issue_once_named = |resource: &str| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                match issue(Some(resource)) {
                    Err(refused)
                        if refused.contains("holds no")
                            && refused.contains("once it reads it")
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(250));
                    }
                    answered => return answered,
                }
            }
        };
        let own = issue(None)?;
        // Each listener, its administrator's token, and what it serves a caller with neither a
        // certificate nor a token: every open route in the clear; over TLS the probes, the
        // discovery documents and the paths its Plane gives anybody, and no other (BUG-0487).
        let listeners = [
            (
                "authority",
                format!("https://localhost:{authority}"),
                own.clone(),
                Some(AUTHORITY_READABLE),
            ),
            (
                "audit",
                // Its listener serves the Audit Plane's credential, named by its own DNS name.
                format!("https://audit-plane.localhost:{audit}"),
                issue_once_named("permguard://localhost/global/local/audit-plane")?,
                None,
            ),
            (
                "control",
                format!("http://127.0.0.1:{control}"),
                issue(Some(
                    "permguard://localhost/global/local/control-plane/local",
                ))?,
                None,
            ),
            (
                "data",
                format!("http://127.0.0.1:{data}"),
                issue(Some("permguard://localhost/global/local/data-plane/local"))?,
                None,
            ),
            (
                "inventory",
                format!("http://127.0.0.1:{inventory}"),
                issue_once_named("permguard://localhost/global/local/inventory-plane")?,
                None,
            ),
            (
                "every surface",
                format!("http://127.0.0.1:{host}"),
                own,
                None,
            ),
        ];
        let contracts =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/openapi");
        let nonces = RefCell::new(HashMap::new());
        let mut offences = Vec::new();
        let mut walked = 0;
        let mut seed = 0;
        for entry in std::fs::read_dir(&contracts).map_err(|error| error.to_string())? {
            let path = entry.map_err(|error| error.to_string())?.path();
            let document: Value =
                serde_json::from_slice(&std::fs::read(&path).map_err(|error| error.to_string())?)
                    .map_err(|error| format!("{}: {error}", path.display()))?;
            for route in routes_of(&document, &mut seed) {
                // The Operations API has its own walk, on both bindings, in `permguard-server`.
                if route.plane == "host" {
                    continue;
                }
                let bases: Vec<(&str, &str, Option<&[&str]>)> = listeners
                    .iter()
                    .filter(|(plane, ..)| route.plane == "every surface" || *plane == route.plane)
                    .map(|(_, base, admin, anonymous)| (base.as_str(), admin.as_str(), *anonymous))
                    .collect();
                for (base, admin, anonymous) in bases {
                    walked += 1;
                    let url = format!("{base}{}", route.path);
                    let name = format!("{} {} on {base}", route.method, route.path);
                    let content_type = route
                        .content_type
                        .as_ref()
                        .map(|kind| format!("content-type: {kind}"));
                    let with = |extra: &[&str], body: Option<&str>| {
                        let mut args: Vec<&str> = vec!["--ssl-revoke-best-effort", "--cacert", &ca];
                        args.extend_from_slice(extra);
                        if let Some(content_type) = &content_type {
                            args.extend(["-H", content_type]);
                        }
                        if let Some(body) = body {
                            args.extend(["--data-binary", body]);
                        }
                        curl(&route.method, &url, &args)
                    };
                    let (nobody, _) = with(&[], route.body.as_deref());
                    let (forged, _) = with(
                        &["-H", "authorization: Bearer not.a.token"],
                        route.body.as_deref(),
                    );
                    let (administrator, answered) = {
                        let mut extra: Vec<&str> =
                            vec!["--ssl-revoke-best-effort", "--cacert", &ca];
                        if let Some(content_type) = &content_type {
                            extra.extend(["-H", content_type]);
                        }
                        if let Some(body) = route.body.as_deref() {
                            extra.extend(["--data-binary", body]);
                        }
                        as_administrator(
                            &proving,
                            &nonces,
                            (base, admin),
                            &route.method,
                            &url,
                            &extra,
                        )
                    };
                    if forged != 401 {
                        offences.push(format!("{name}: a forged token answered {forged}"));
                    }
                    let served_to_nobody = anonymous.is_none_or(|readable| {
                        PROBES.contains(&route.path.as_str())
                            || route.path.starts_with("/.well-known/")
                            || readable.iter().any(|path| route.path.starts_with(path))
                    });
                    if route.open && served_to_nobody {
                        if matches!(nobody, 401 | 403) {
                            offences.push(format!("{name}: open, yet nobody answered {nobody}"));
                        }
                    } else {
                        if nobody != 401 {
                            offences.push(format!("{name}: nobody answered {nobody}"));
                        }
                        // Nothing is read before the caller is known: a body that does not parse
                        // is refused for who sent it, not for what it holds.
                        if route.content_type.is_some() {
                            let (unreadable, _) = with(&[], Some("{"));
                            if unreadable != 401 {
                                offences.push(format!(
                                    "{name}: nobody with an unreadable body answered {unreadable}"
                                ));
                            }
                        }
                    }
                    if route.by_certificate {
                        if administrator != 401 {
                            offences.push(format!(
                                "{name}: a route only a certificate opens answered the administrator's token {administrator} {answered}"
                            ));
                        }
                    } else if !route.at_token_endpoint && !held_by_admin(&route.operation) {
                        if administrator != 403 {
                            offences.push(format!(
                                "{name}: an operation the administrator does not hold answered {administrator} {answered}"
                            ));
                        }
                    } else if !route.at_token_endpoint && matches!(administrator, 401 | 403) {
                        offences.push(format!(
                            "{name}: the administrator answered {administrator} {answered}"
                        ));
                    }
                }
            }
        }
        Ok::<_, String>((walked, offences))
    })();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    let (walked, offences) = outcome.unwrap_or_else(|reason| panic!("{reason}"));
    assert!(walked > 60, "only {walked} routes were walked");
    assert!(
        offences.is_empty(),
        "{} of {walked}:\n{}",
        offences.len(),
        offences.join("\n")
    );
}
