// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's management level over REST, against a stub on a real socket
//! (`req1-iam-community.md` Manage identities and permissions, Register the CA as an Identity
//! Source, Management APIs): every call reaches the route the API names, under its tenant, each
//! action a `:verb` method, an identifier in the query or the body and never in the path, a change
//! under its `Idempotency-Key`; and no call reaches a route the API does not name.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use permguard_authority_contract::management::{
    Attach, IdentitiesDocument, IdentitySource, IdentitySourcesDocument, IdentityUpdate,
    NewIdentity,
};
use permguard_client::TlsOptions;
use permguard_client::authority::{ApplyTerms, Detached, IdentityFilter, Removal, SourceTerms};
use permguard_peer_client::narrate::Silent;

/// One request as it arrived: its method, its path with its query, its `Idempotency-Key` and its
/// body.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    idempotency_key: Option<String>,
    body: String,
}

/// A stub answering each `(method, path without query)` with its canned JSON, `404` otherwise,
/// remembering every request.
fn serve(routes: HashMap<(&'static str, String), String>) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port is free");
    let address = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let routes = Arc::new(routes);
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let recorded = Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let routes = Arc::clone(&routes);
            let recorded = Arc::clone(&recorded);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("clones"));
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let path = parts.next().unwrap_or("").to_owned();
                let (mut length, mut idempotency_key) = (0usize, None);
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap_or(0) == 0 {
                        return;
                    }
                    let header = header.trim();
                    if header.is_empty() {
                        break;
                    }
                    let Some((name, value)) = header.split_once(':') else {
                        continue;
                    };
                    if name.eq_ignore_ascii_case("content-length") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                    if name.eq_ignore_ascii_case("idempotency-key") {
                        idempotency_key = Some(value.trim().to_owned());
                    }
                }
                let mut body = vec![0u8; length];
                reader.read_exact(&mut body).expect("the body reads");
                let bare = path.split('?').next().unwrap_or_default().to_owned();
                let answer = routes.get(&(method_of(&method), bare)).cloned();
                recorded.lock().unwrap().push(Seen {
                    method,
                    path,
                    idempotency_key,
                    body: String::from_utf8(body).expect("text"),
                });
                let (status, answer) = answer.map_or_else(
                    || {
                        (
                            404,
                            r#"{"class":"not_found","code":"not_found","message":"no route"}"#
                                .to_owned(),
                        )
                    },
                    |answer| (200, answer),
                );
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: \
                     {}\r\nconnection: close\r\n\r\n",
                    answer.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(answer.as_bytes());
                let _ = stream.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    (address, seen)
}

fn method_of(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        _ => "OTHER",
    }
}

const ANSWER: &str = r#"{"operation_id":"op","state":"committed","revision":7,"tokens_revoked":2,"propagation":"bounded","bounded_at":"2026-12-23T10:00:00Z","witnessed":false}"#;
const ACME_CA: &str = r#"{"name":"acme-ca","type":"administration","kind":"x509","state":"active","anchor":{"pem":"-----BEGIN CERTIFICATE-----"}}"#;
const MARIO: &str = r#"{"tenant":"platform","name":"mario","type":"administration","identifier":"permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario","subject":"permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario","sources":["acme-ca"],"state":"active","description":"","permissions":[{"resource":"permguard://acme.com/global/eu-west-1/platform/authority-plane","assignments":[{"id":"0198f2aa-0000-7000-8000-000000000001","assignment":"authority-admin@plane/authority"}]}],"created_at":"2026-12-23T10:00:00Z","updated_at":"2026-12-23T10:00:00Z","revision":7}"#;
const TOKEN: &str = r#"{"jti":"0198f2aa-0000-7000-8000-000000000020","subject":"permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario","tenant":"platform","audience":"permguard://acme.com/global/eu-west-1/platform/authority-plane","authorization_details":[],"identity_source":"platform/acme-ca","issued_at":"2026-12-23T10:00:00Z","expires_at":"2026-12-23T11:00:00Z","status":"valid","status_list":"https://ap/authority/v1/status-lists/l","index":4}"#;
const PLAN: &str = r#"{"plan_id":"p1","operation":"authority.identity-sources.update","approved_with":"identity-sources.write","resource":"plane/authority","target":"platform/acme-ca","request":{},"principal":"mario","expires":"2026-12-24T10:00:00Z","approvals_required":1,"approvals":[],"status":"pending"}"#;
const MARIO_ID: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario";
const AP: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
const HOST: &str =
    "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";
const TENANT: &str = "/authority/v1/tenants/platform";

fn routes() -> HashMap<(&'static str, String), String> {
    let changes = format!(r#"{{"answer":{ANSWER},"changes":[]}}"#);
    let source = format!(r#"{{"answer":{ANSWER},"identity_source":{ACME_CA}}}"#);
    let identity = format!(r#"{{"answer":{ANSWER},"identity":{MARIO}}}"#);
    let sources = format!("{TENANT}/identity-sources");
    let acme = format!("{sources}/acme-ca");
    let identities = format!("{TENANT}/identities");
    let mario = format!("{identities}/mario");
    [
        ("GET", sources.clone(), format!(r#"{{"identity_sources":[{{"tenant":"platform","identities":1,{}}}],"revision":7,"next_page_token":""}}"#, &ACME_CA[1..ACME_CA.len() - 1])),
        ("POST", sources.clone(), source.clone()),
        ("GET", acme.clone(), format!(r#"{{"identity_source":{ACME_CA},"revision":7,"identities":1}}"#)),
        ("PATCH", acme.clone(), source.clone()),
        ("DELETE", acme.clone(), format!(r#"{{"answer":{ANSWER},"name":"acme-ca"}}"#)),
        ("POST", format!("{acme}:disable"), source.clone()),
        ("POST", format!("{acme}:enable"), source.clone()),
        ("POST", format!("{acme}:retire"), source),
        ("GET", format!("{sources}:export"), format!(r#"{{"version":1,"tenant":"platform","type":"administration","revision":7,"identity_sources":[{ACME_CA}]}}"#)),
        ("POST", format!("{sources}:apply"), changes.clone()),
        ("GET", identities.clone(), r#"{"tenants":[{"tenant":"platform","revision":7,"identities":[{"name":"mario","type":"administration","identifier":"x","sources":["acme-ca"],"state":"active","assignments":1,"longest_match":true}]}],"next_page_token":""}"#.to_owned()),
        ("POST", identities.clone(), identity.clone()),
        ("GET", mario.clone(), MARIO.to_owned()),
        ("PATCH", mario.clone(), identity.clone()),
        ("DELETE", mario.clone(), changes.clone()),
        ("POST", format!("{mario}:suspend"), identity.clone()),
        ("POST", format!("{mario}:resume"), identity),
        ("GET", format!("{mario}:explain"), format!(r#"{{"identity":"mario","type":"administration","identifier":"{MARIO_ID}","destination":"{AP}","permissions":["authority-admin@plane/authority"],"authorization_details":[]}}"#)),
        ("GET", format!("{identities}:whoami"), format!(r#"{{"identity":"mario","type":"administration","identifier":"{MARIO_ID}","destination":"{AP}","permissions":["authority-admin@plane/authority"],"authorization_details":[]}}"#)),
        ("GET", format!("{mario}/permissions"), format!(r#"{{"identity":"mario","identifier":"{MARIO_ID}","permissions":[],"revision":7}}"#)),
        ("POST", format!("{mario}/permissions"), format!(r#"{{"answer":{ANSWER},"identity":"mario","identifier":"{MARIO_ID}","resource":"{AP}","assignments":[],"operations":[]}}"#)),
        ("DELETE", format!("{mario}/permissions"), changes.clone()),
        ("DELETE", format!("{mario}/permissions/0198f2aa-0000-7000-8000-000000000001"), changes.clone()),
        ("GET", format!("{mario}/tokens"), format!(r#"{{"tokens":[{TOKEN}],"next_page_token":""}}"#)),
        ("GET", format!("{identities}:export"), r#"{"version":1,"tenant":"platform","revision":7,"identities":[]}"#.to_owned()),
        ("POST", format!("{identities}:apply"), changes),
        ("GET", "/authority/v1/permissions".to_owned(), r#"{"version":"1.0","permissions":[{"name":"authority-admin","class":"platform","operations":["identities.read"],"description":"d"}],"next_page_token":""}"#.to_owned()),
        ("GET", "/authority/v1/permissions/authority-admin".to_owned(), r#"{"name":"authority-admin","class":"platform","operations":["identities.read"],"description":"d"}"#.to_owned()),
        ("GET", "/authority/v1/permissions/authority-admin/holders".to_owned(), format!(r#"{{"permission":"authority-admin","holders":[{{"tenant":"platform","name":"mario","identifier":"{MARIO_ID}","resource":"{AP}","assignment":"authority-admin@plane/authority"}}],"next_page_token":""}}"#)),
        ("GET", "/authority/v1/tokens".to_owned(), format!(r#"{{"tokens":[{TOKEN}],"next_page_token":""}}"#)),
        ("POST", "/authority/v1/tokens/0198f2aa-0000-7000-8000-000000000020:revoke".to_owned(), format!(r#"{{"answer":{ANSWER},"token":{TOKEN}}}"#)),
        ("GET", "/authority/v1/revocations".to_owned(), format!(r#"{{"revision":3,"revocations":[{{"revoked":"host","identifier":"{HOST}","revoked_at":"2026-12-23T10:00:00Z"}},{{"revoked":"key","thumbprint":"t","identity_source":"platform/acme-ca","serial":"05","revoked_at":"2026-12-23T10:01:00Z"}}],"next_page_token":""}}"#)),
        ("POST", "/authority/v1/revocations/hosts".to_owned(), format!(r#"{{"answer":{ANSWER},"revocation":{{"revoked":"host","identifier":"{HOST}","revoked_at":"2026-12-23T10:00:00Z"}}}}"#)),
        ("GET", "/authority/v1/plans/p1".to_owned(), PLAN.to_owned()),
        ("POST", "/authority/v1/plans/p1:approve".to_owned(), format!(r#"{{"answer":{ANSWER},"plan":{PLAN}}}"#)),
    ]
    .into_iter()
    .map(|(method, path, answer)| ((method, path), answer))
    .collect()
}

/// Every management call reaches the route the API table names, and reads its answer.
#[test]
fn every_management_call_reaches_the_route_the_api_names() {
    let (address, seen) = serve(routes());
    let management =
        permguard_client::authority::management(&address, &TlsOptions::default(), Box::new(Silent))
            .expect("the management level");
    let tenant = "platform";
    let terms = SourceTerms {
        expected_revision: Some(6),
        plan: Some("p1".to_owned()),
    };
    let acme: IdentitySource = serde_json::from_str(ACME_CA).expect("a source");

    let listed = management
        .identity_sources(tenant, Some("administration"), None)
        .expect("listed");
    assert_eq!(listed.identity_sources[0].tenant, tenant);
    assert_eq!(
        listed.identity_sources[0].identity_source.r#type.as_deref(),
        Some("administration")
    );
    assert_eq!(listed.identity_sources[0].identity_source, acme);
    assert_eq!(listed.identity_sources[0].identities, 1);
    assert_eq!(
        management
            .identity_source(tenant, "acme-ca")
            .expect("got")
            .identity_source,
        acme
    );
    management
        .create_identity_source("k1", tenant, &acme, &terms)
        .expect("created");
    management
        .update_identity_source("k2", tenant, &acme, &terms)
        .expect("updated");
    management
        .set_identity_source_enabled("k3", tenant, "acme-ca", false, &terms)
        .expect("disabled");
    management
        .set_identity_source_enabled("k4", tenant, "acme-ca", true, &terms)
        .expect("enabled");
    management
        .retire_identity_source("k5", tenant, "acme-ca", &terms)
        .expect("retired");
    management
        .delete_identity_source("k6", tenant, "acme-ca", &terms)
        .expect("deleted");
    let exported = management
        .export_identity_sources(tenant, Some("administration"))
        .expect("exported");
    assert_eq!(exported.r#type.as_deref(), Some("administration"));
    assert_eq!(exported.identity_sources, vec![acme.clone()]);
    management
        .apply_identity_sources(
            "k7",
            &IdentitySourcesDocument {
                version: 1,
                tenant: tenant.to_owned(),
                r#type: Some("administration".to_owned()),
                revision: Some(7),
                identity_sources: vec![acme],
            },
            &ApplyTerms {
                prune: true,
                dry_run: true,
                ..ApplyTerms::default()
            },
        )
        .expect("applied");

    let filter = IdentityFilter {
        identifier: Some(MARIO_ID.to_owned()),
        source: Some("acme-ca".to_owned()),
    };
    let listed = management
        .identities(tenant, &filter, Some("after"))
        .expect("listed");
    assert!(listed.tenants[0].identities[0].longest_match);
    assert_eq!(
        listed.tenants[0].identities[0].r#type.as_deref(),
        Some("administration")
    );
    management
        .create_identity(
            "k8",
            tenant,
            &NewIdentity {
                name: "mario".to_owned(),
                r#type: Some("administration".to_owned()),
                description: String::new(),
                sources: vec!["acme-ca".to_owned()],
                subject: Some(MARIO_ID.to_owned()),
                identifier: None,
            },
        )
        .expect("created");
    let mario = management.identity(tenant, "mario").expect("got");
    assert_eq!(mario.r#type.as_deref(), Some("administration"));
    assert_eq!(
        mario.permissions[0].assignments[0].assignment,
        "authority-admin@plane/authority"
    );
    management
        .update_identity(
            "k9",
            tenant,
            "mario",
            &IdentityUpdate {
                description: Some("the administrator".to_owned()),
                sources: None,
                expected_revision: Some(7),
            },
        )
        .expect("updated");
    management
        .set_identity_suspended("k10", tenant, "mario", true, Some(7))
        .expect("suspended");
    management
        .set_identity_suspended("k11", tenant, "mario", false, None)
        .expect("resumed");
    let removal = Removal {
        expected_revision: Some(7),
        allow_widen: true,
    };
    management
        .delete_identity("k12", tenant, "mario", removal)
        .expect("deleted");
    let explained = management
        .explain_identity(tenant, "mario", AP)
        .expect("explained");
    assert_eq!(
        (explained.destination.as_str(), explained.r#type.as_deref()),
        (AP, Some("administration"))
    );
    management
        .assignments(tenant, "mario")
        .expect("its assignments");
    management
        .attach_permission(
            "k13",
            tenant,
            "mario",
            &Attach {
                resource: AP.to_owned(),
                assignments: vec!["authority-admin@plane/authority".to_owned()],
                expected_revision: Some(7),
                ..Attach::default()
            },
        )
        .expect("attached");
    management
        .detach_permission(
            "k14",
            tenant,
            "mario",
            &Detached::Assignment("0198f2aa-0000-7000-8000-000000000001".to_owned()),
            Removal::default(),
        )
        .expect("one detached");
    management
        .detach_permission(
            "k15",
            tenant,
            "mario",
            &Detached::Destination(AP.to_owned()),
            removal,
        )
        .expect("a destination detached");
    let tokens = management
        .identity_tokens(tenant, "mario", Some("valid"), None)
        .expect("its tokens");
    assert_eq!(
        tokens.tokens[0].identity_source.as_deref(),
        Some("platform/acme-ca")
    );
    management.export_identities(tenant).expect("exported");
    management
        .apply_identities(
            "k16",
            &IdentitiesDocument {
                version: 1,
                tenant: tenant.to_owned(),
                revision: Some(7),
                identities: Vec::new(),
            },
            &ApplyTerms {
                allow_widen: true,
                ..ApplyTerms::default()
            },
        )
        .expect("applied");

    assert_eq!(
        management
            .permissions(None)
            .expect("the catalogue")
            .permissions[0]
            .name,
        "authority-admin"
    );
    management.permission("authority-admin").expect("one");
    assert_eq!(
        management
            .holders("authority-admin", Some(tenant), None)
            .expect("its holders")
            .holders[0]
            .name,
        "mario"
    );
    management.tokens(Some("valid"), None).expect("every token");
    management
        .revoke_token("k17", "0198f2aa-0000-7000-8000-000000000020")
        .expect("revoked");
    management.plan("p1").expect("the plan");
    assert_eq!(
        management
            .approve_plan("k18", "p1")
            .expect("approved")
            .plan_id,
        "p1"
    );
    let own = management.whoami(tenant, None).expect("its own identity");
    assert_eq!(
        (own.identity.as_str(), own.destination.as_str()),
        ("mario", AP)
    );
    management
        .whoami(tenant, Some(AP))
        .expect("its own identity toward a destination");
    let revocations = management.revocations(Some("after")).expect("listed");
    assert_eq!(revocations.revision, 3);
    assert_eq!(revocations.revocations[0].identifier.as_deref(), Some(HOST));
    assert_eq!(revocations.revocations[1].serial.as_deref(), Some("05"));
    let revoked = management.revoke_host("k19", HOST).expect("revoked");
    assert_eq!(revoked.revocation, revocations.revocations[0]);
    assert_eq!(revoked.answer.tokens_revoked, 2);

    let seen = seen.lock().unwrap().clone();
    let asked: Vec<(String, String)> = seen
        .iter()
        .map(|seen| (seen.method.clone(), seen.path.clone()))
        .collect();
    let sources = format!("{TENANT}/identity-sources");
    let mario = format!("{TENANT}/identities/mario");
    let encoded = permguard_peer_client::encode::value;
    let expected: Vec<(String, String)> = [
        ("GET", format!("{sources}?type=administration")),
        ("GET", format!("{sources}/acme-ca")),
        ("POST", sources.clone()),
        ("PATCH", format!("{sources}/acme-ca")),
        ("POST", format!("{sources}/acme-ca:disable")),
        ("POST", format!("{sources}/acme-ca:enable")),
        ("POST", format!("{sources}/acme-ca:retire")),
        ("DELETE", format!("{sources}/acme-ca")),
        ("GET", format!("{sources}:export?type=administration")),
        ("POST", format!("{sources}:apply")),
        (
            "GET",
            format!(
                "{TENANT}/identities?identifier={}&source=acme-ca&page_token=after",
                encoded(MARIO_ID)
            ),
        ),
        ("POST", format!("{TENANT}/identities")),
        ("GET", mario.clone()),
        ("PATCH", mario.clone()),
        ("POST", format!("{mario}:suspend")),
        ("POST", format!("{mario}:resume")),
        (
            "DELETE",
            format!("{mario}?expected_revision=7&allow_widen=true"),
        ),
        ("GET", format!("{mario}:explain?resource={}", encoded(AP))),
        ("GET", format!("{mario}/permissions")),
        ("POST", format!("{mario}/permissions")),
        (
            "DELETE",
            format!("{mario}/permissions/0198f2aa-0000-7000-8000-000000000001"),
        ),
        (
            "DELETE",
            format!(
                "{mario}/permissions?resource={}&expected_revision=7&allow_widen=true",
                encoded(AP)
            ),
        ),
        ("GET", format!("{mario}/tokens?status=valid")),
        ("GET", format!("{TENANT}/identities:export")),
        ("POST", format!("{TENANT}/identities:apply")),
        ("GET", "/authority/v1/permissions".to_owned()),
        (
            "GET",
            "/authority/v1/permissions/authority-admin".to_owned(),
        ),
        (
            "GET",
            "/authority/v1/permissions/authority-admin/holders?tenant=platform".to_owned(),
        ),
        ("GET", "/authority/v1/tokens?status=valid".to_owned()),
        (
            "POST",
            "/authority/v1/tokens/0198f2aa-0000-7000-8000-000000000020:revoke".to_owned(),
        ),
        ("GET", "/authority/v1/plans/p1".to_owned()),
        ("POST", "/authority/v1/plans/p1:approve".to_owned()),
        ("GET", format!("{TENANT}/identities:whoami")),
        (
            "GET",
            format!("{TENANT}/identities:whoami?resource={}", encoded(AP)),
        ),
        (
            "GET",
            "/authority/v1/revocations?page_size=1000&page_token=after".to_owned(),
        ),
        ("POST", "/authority/v1/revocations/hosts".to_owned()),
    ]
    .into_iter()
    .map(|(method, path)| (method.to_owned(), path))
    .collect();
    assert_eq!(asked, expected);

    // A change carries its key; a read none.
    for seen in &seen {
        assert_eq!(
            seen.idempotency_key.is_some(),
            seen.method != "GET",
            "{} {}",
            seen.method,
            seen.path
        );
    }
    // The bodies carry what the API names: a source whole with its revision and plan, an
    // identity's input by the kind of its source, never a credential.
    let body = |at: usize| -> serde_json::Value {
        serde_json::from_str(&seen[at].body).expect("a JSON body")
    };
    assert_eq!(
        body(2)["identity_source"]["anchor"]["pem"],
        "-----BEGIN CERTIFICATE-----"
    );
    assert_eq!(body(2)["expected_revision"], 6);
    assert_eq!(body(2)["plan"], "p1");
    assert_eq!(body(9)["prune"], true);
    assert_eq!(body(9)["dry_run"], true);
    assert_eq!(body(9)["document"]["tenant"], "platform");
    assert_eq!(body(9)["document"]["type"], "administration");
    assert_eq!(
        body(9)["document"]["identity_sources"][0]["type"],
        "administration"
    );
    assert_eq!(
        body(11),
        serde_json::json!({
            "name": "mario", "type": "administration", "description": "", "sources": ["acme-ca"],
            "subject": MARIO_ID,
        })
    );
    assert_eq!(body(14)["expected_revision"], 7);
    assert_eq!(
        body(19),
        serde_json::json!({
            "resource": AP, "assignments": ["authority-admin@plane/authority"],
            "expected_revision": 7,
        })
    );
    assert_eq!(body(24)["allow_widen"], true);
    let last = seen.last().expect("the Host's revocation");
    assert_eq!(last.idempotency_key.as_deref(), Some("k19"));
    assert_eq!(
        body(seen.len() - 1),
        serde_json::json!({ "identifier": HOST })
    );
}

/// A refusal reads as every Permguard API answers it, and a name that would change the path is
/// refused before anything is sent.
#[test]
fn a_refusal_keeps_its_code_and_a_bad_name_sends_nothing() {
    let (address, seen) = serve(HashMap::new());
    let management =
        permguard_client::authority::management(&address, &TlsOptions::default(), Box::new(Silent))
            .expect("the management level");
    let refused = management
        .identity("platform", "nobody")
        .expect_err("no route answers");
    assert_eq!(refused.class, "not_found");
    assert_eq!(refused.reason, "not_found");
    assert!(
        management
            .identity("platform", "a/b")
            .expect_err("a name that would change the path")
            .detail
            .contains("is not a name")
    );
    assert_eq!(seen.lock().unwrap().len(), 1, "the bad name sent nothing");
}
