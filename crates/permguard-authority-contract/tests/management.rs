// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The documents of the management level keep their JSON: each sample is one the Authority Plane
//! wrote and a client read when each had its own definition of it, every optional member once
//! present and once left out. What is compared is the text itself, so a member's order counts too.

#![allow(clippy::expect_used, clippy::panic)]

use permguard_authority_contract::management::{
    Assignment, AssignmentList, Attach, AttachAnswer, Destination, DestinationDocument,
    EVERY_TENANT, Equivalent, Explained, FetchFailed, Holder, HolderList, IdentitiesAnswer,
    IdentitiesDocument, Identity, IdentityAnswer, IdentityChange, IdentityDocument, IdentityList,
    IdentitySource, IdentitySourceAnswer, IdentitySourceChange, IdentitySourceDeleted,
    IdentitySourceGot, IdentitySourceList, IdentitySourceOverlap, IdentitySourcesApplied,
    IdentitySourcesDocument, IdentitySummary, IdentityUpdate, Jwks, JwksKey, ManagementAnswer,
    NewIdentity, Permission, PermissionList, Plan, PlanApproval, RefusedMaterial, TenantIdentities,
    TenantIdentitySource, Token, TokenList, TokenRevoked,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// `text` read as `T` and written again is `text`, byte for byte.
fn kept<T: DeserializeOwned + Serialize>(text: &str) {
    written_as::<T>(text, text);
}

/// `text`, which leaves out a member `T` always writes, is written `written`.
fn written_as<T: DeserializeOwned + Serialize>(text: &str, written: &str) {
    let name = std::any::type_name::<T>();
    let read: T = serde_json::from_str(text).unwrap_or_else(|why| panic!("{name}: {why}: {text}"));
    let again = serde_json::to_string(&read).expect("a document is written");
    assert_eq!(again, written, "{name}");
}

/// `text` with a member no version of `T` has.
fn with_an_unknown_member(text: &str) -> String {
    let inside = text.strip_suffix('}').expect("a document is an object");
    format!(r#"{inside},"unknown":1}}"#)
}

/// A document an older client still reads once the Authority Plane adds a member to it.
fn open<T: DeserializeOwned + Serialize>(text: &str) {
    written_as::<T>(&with_an_unknown_member(text), text);
}

/// A document that says no more than it defines: a member it does not know is refused.
fn closed<T: DeserializeOwned>(text: &str) {
    let name = std::any::type_name::<T>();
    let read = serde_json::from_str::<T>(&with_an_unknown_member(text));
    let refused = read.err().unwrap_or_else(|| panic!("{name} took it"));
    assert!(refused.to_string().contains("unknown"), "{name}: {refused}");
}

const ANSWER: &str = r#"{"operation_id":"op-1","state":"committed","revision":7,"tokens_revoked":2,"propagation":"bounded","bounded_at":"2026-12-29T10:00:00Z","witnessed":true}"#;
const ANSWER_LEAST: &str = r#"{"operation_id":"op-1","state":"dry_run","revision":7,"tokens_revoked":0,"propagation":"complete","witnessed":false}"#;
const SOURCE: &str = r#"{"name":"corporate","kind":"x509","type":"administration","state":"active","anchors":["-----BEGIN"],"rules":{"map":[1]}}"#;
const SOURCE_LEAST: &str = r#"{"name":"spire","kind":"spiffe"}"#;
const JWKS: &str = r#"{"url":"https://issuer.example/jwks","from_discovery":true,"keys":[{"kid":"k1","kty":"EC","crv":"P-256","thumbprint":"t1"},{"kid":"k2","kty":"RSA","thumbprint":"t2"}],"fetched_at":10,"serves_until":20,"fresh":true,"not_fetched":"no answer"}"#;
const JWKS_LEAST: &str = r#"{"from_discovery":false,"keys":[],"fresh":false}"#;
const DESTINATIONS: &str = r#"[{"resource":"plane/control","assignments":[{"id":"a1","assignment":"policy-reader@tenant/acme"}]}]"#;
const DETAIL: &str = r#"{"type":"https://permguard.com/authorization-details/scope","selector":"plane/control/tenant/platform","actions":["catalog.read"]}"#;

fn identity() -> String {
    format!(
        r#"{{"tenant":"acme","name":"checkout","type":"application","identifier":"pg:id","subject":"spiffe://acme.com/checkout","sources":["corporate"],"state":"active","description":"the shop","permissions":{DESTINATIONS},"created_at":"2026-12-29T10:00:00Z","updated_at":"2026-12-29T11:00:00Z","revision":4}}"#
    )
}

fn token() -> String {
    format!(
        r#"{{"jti":"j1","subject":"pg:id","tenant":"acme","audience":"pg:aud","authorization_details":[{DETAIL}],"identity_source":"acme/corporate","issued_at":"2026-12-29T10:00:00Z","expires_at":"2026-12-29T11:00:00Z","status":"valid","status_list":"https://authority/status/1","index":3}}"#
    )
}

#[test]
fn a_change_answers_as_it_did() {
    for text in [ANSWER, ANSWER_LEAST] {
        kept::<ManagementAnswer>(text);
        open::<ManagementAnswer>(text);
    }
}

#[test]
fn the_identity_sources_read_and_write_as_they_did() {
    for text in [SOURCE, SOURCE_LEAST] {
        kept::<IdentitySource>(text);
        // A kind's settings this version does not know are the source's own, carried unchanged.
        kept::<IdentitySource>(&with_an_unknown_member(text));
    }
    let listed = format!(
        r#"{{"tenant":"acme","identities":3,{}"#,
        SOURCE.strip_prefix('{').expect("an object")
    );
    kept::<TenantIdentitySource>(&listed);
    kept::<TenantIdentitySource>(&with_an_unknown_member(&listed));

    let overlap = r#"{"sources":["acme/a","acme/b"],"shared":"issuer"}"#;
    kept::<IdentitySourceOverlap>(overlap);
    open::<IdentitySourceOverlap>(overlap);
    for text in [
        format!(
            r#"{{"identity_sources":[{listed}],"revision":7,"next_page_token":"p2","overlaps":[{overlap}]}}"#
        ),
        r#"{"identity_sources":[],"revision":0,"next_page_token":""}"#.to_owned(),
    ] {
        kept::<IdentitySourceList>(&text);
        open::<IdentitySourceList>(&text);
    }

    let failed = r#"{"url":"https://issuer.example/jwks","at":10,"reason":"timed out"}"#;
    kept::<FetchFailed>(failed);
    open::<FetchFailed>(failed);
    let refused = r#"{"at":10,"reason":"a root of another source"}"#;
    kept::<RefusedMaterial>(refused);
    for text in [JWKS, JWKS_LEAST] {
        kept::<Jwks>(text);
        open::<Jwks>(text);
    }
    for text in [
        r#"{"kid":"k1","kty":"EC","crv":"P-256","thumbprint":"t1"}"#,
        r#"{"kid":"k2","kty":"RSA","thumbprint":"t2"}"#,
    ] {
        kept::<JwksKey>(text);
        open::<JwksKey>(text);
    }
    for text in [
        format!(
            r#"{{"identity_source":{SOURCE},"revision":7,"identities":3,"jwks":{JWKS},"refused_material":{refused},"fetch_failed":[{failed}]}}"#
        ),
        format!(r#"{{"identity_source":{SOURCE_LEAST},"revision":7,"identities":0}}"#),
    ] {
        kept::<IdentitySourceGot>(&text);
        open::<IdentitySourceGot>(&text);
    }
    for text in [
        format!(r#"{{"answer":{ANSWER},"identity_source":{SOURCE},"jwks":{JWKS}}}"#),
        format!(r#"{{"answer":{ANSWER_LEAST},"identity_source":{SOURCE_LEAST}}}"#),
    ] {
        kept::<IdentitySourceAnswer>(&text);
        open::<IdentitySourceAnswer>(&text);
    }
    let deleted = format!(r#"{{"answer":{ANSWER},"name":"corporate"}}"#);
    kept::<IdentitySourceDeleted>(&deleted);
    open::<IdentitySourceDeleted>(&deleted);
    let change = r#"{"name":"corporate","action":"retired"}"#;
    kept::<IdentitySourceChange>(change);
    open::<IdentitySourceChange>(change);
    let applied = format!(r#"{{"answer":{ANSWER},"changes":[{change}]}}"#);
    kept::<IdentitySourcesApplied>(&applied);
    open::<IdentitySourcesApplied>(&applied);

    for text in [
        format!(
            r#"{{"version":1,"tenant":"platform","type":"administration","revision":7,"identity_sources":[{SOURCE}]}}"#
        ),
        r#"{"version":1,"tenant":"acme","identity_sources":[]}"#.to_owned(),
    ] {
        kept::<IdentitySourcesDocument>(&text);
    }
}

#[test]
fn the_identities_read_and_write_as_they_did() {
    let assignment = r#"{"id":"a1","assignment":"policy-reader@tenant/acme"}"#;
    kept::<Assignment>(assignment);
    open::<Assignment>(assignment);
    let destination = format!(r#"{{"resource":"plane/control","assignments":[{assignment}]}}"#);
    kept::<Destination>(&destination);
    open::<Destination>(&destination);

    let identity = identity();
    let least = r#"{"tenant":"acme","name":"hosts","identifier":"pg:id/","sources":[],"state":"suspended","description":"","permissions":[],"created_at":"a","updated_at":"b","revision":0}"#;
    for text in [identity.as_str(), least] {
        kept::<Identity>(text);
        open::<Identity>(text);
        let answer = format!(r#"{{"answer":{ANSWER},"identity":{text}}}"#);
        kept::<IdentityAnswer>(&answer);
        open::<IdentityAnswer>(&answer);
    }

    let summary = r#"{"name":"checkout","type":"application","identifier":"pg:id","sources":["corporate"],"state":"active","assignments":2,"longest_match":true}"#;
    let summary_least =
        r#"{"name":"hosts","identifier":"pg:id/","sources":[],"state":"active","assignments":0}"#;
    for text in [summary, summary_least] {
        kept::<IdentitySummary>(text);
        open::<IdentitySummary>(text);
    }
    let of_tenant =
        format!(r#"{{"tenant":"acme","revision":4,"identities":[{summary},{summary_least}]}}"#);
    kept::<TenantIdentities>(&of_tenant);
    open::<TenantIdentities>(&of_tenant);
    let list = format!(r#"{{"tenants":[{of_tenant}],"next_page_token":"p2"}}"#);
    kept::<IdentityList>(&list);
    open::<IdentityList>(&list);

    for text in [
        r#"{"action":"changed","identity":"checkout","identifier":"pg:id","resource":"plane/control","before":["a@b"],"after":["c@d"],"replaced_by":"pg:id/"}"#,
        r#"{"action":"removed","identity":"checkout","identifier":"pg:id","resource":"plane/control","before":[],"after":[]}"#,
    ] {
        kept::<IdentityChange>(text);
        open::<IdentityChange>(text);
        let answer = format!(r#"{{"answer":{ANSWER_LEAST},"changes":[{text}]}}"#);
        kept::<IdentitiesAnswer>(&answer);
        open::<IdentitiesAnswer>(&answer);
    }

    let list = format!(
        r#"{{"identity":"checkout","identifier":"pg:id","permissions":{DESTINATIONS},"revision":4}}"#
    );
    kept::<AssignmentList>(&list);
    open::<AssignmentList>(&list);
    let attached = format!(
        r#"{{"answer":{ANSWER},"identity":"checkout","identifier":"pg:id","resource":"plane/control","assignments":[{assignment}],"operations":["catalog.read"]}}"#
    );
    kept::<AttachAnswer>(&attached);
    open::<AttachAnswer>(&attached);

    let equivalent = r#"{"operation":"catalog.read","permissions":["policy-reader"]}"#;
    kept::<Equivalent>(equivalent);
    open::<Equivalent>(equivalent);
    for text in [
        format!(
            r#"{{"identity":"checkout","type":"application","identifier":"pg:id","destination":"plane/control","permissions":["policy-reader"],"authorization_details":[{DETAIL}],"equivalents":[{equivalent}]}}"#
        ),
        r#"{"identity":"checkout","identifier":"pg:id","destination":"","permissions":[],"authorization_details":[]}"#.to_owned(),
    ] {
        kept::<Explained>(&text);
        open::<Explained>(&text);
    }
}

#[test]
fn a_file_of_identities_reads_and_writes_as_it_did() {
    let destination = r#"{"resource":"plane/control","assignments":["policy-reader@tenant/acme"]}"#;
    kept::<DestinationDocument>(destination);
    closed::<DestinationDocument>(destination);
    let identity = format!(
        r#"{{"name":"checkout","type":"application","identifier":"pg:id","subject":"s","sources":["corporate"],"state":"active","description":"the shop","permissions":[{destination}]}}"#
    );
    let least = r#"{"name":"hosts","identifier":"pg:id/","sources":[]}"#;
    for text in [identity.as_str(), least] {
        kept::<IdentityDocument>(text);
        closed::<IdentityDocument>(text);
    }
    for text in [
        format!(r#"{{"version":1,"tenant":"acme","revision":4,"identities":[{identity}]}}"#),
        r#"{"version":1,"tenant":"acme","identities":[]}"#.to_owned(),
    ] {
        kept::<IdentitiesDocument>(&text);
        closed::<IdentitiesDocument>(&text);
    }
}

#[test]
fn the_permissions_read_and_write_as_they_did() {
    let permission = r#"{"name":"policy-reader","class":"zone","operations":["catalog.read"],"description":"reads"}"#;
    kept::<Permission>(permission);
    let list =
        format!(r#"{{"version":"1.2","permissions":[{permission}],"next_page_token":"p2"}}"#);
    kept::<PermissionList>(&list);
    open::<PermissionList>(&list);
    let holder = r#"{"tenant":"acme","name":"checkout","identifier":"pg:id","resource":"plane/control","assignment":"policy-reader@tenant/acme"}"#;
    kept::<Holder>(holder);
    open::<Holder>(holder);
    let list =
        format!(r#"{{"permission":"policy-reader","holders":[{holder}],"next_page_token":""}}"#);
    kept::<HolderList>(&list);
    open::<HolderList>(&list);
}

#[test]
fn the_tokens_and_the_plans_read_and_write_as_they_did() {
    let token = token();
    let least = r#"{"jti":"j2","subject":"pg:id","audience":"pg:aud","authorization_details":[],"issued_at":"a","expires_at":"b","status":"invalid","status_list":"l","index":0}"#;
    for text in [token.as_str(), least] {
        kept::<Token>(text);
        open::<Token>(text);
    }
    let list = format!(r#"{{"tokens":[{token}],"next_page_token":"p2"}}"#);
    kept::<TokenList>(&list);
    open::<TokenList>(&list);
    let revoked = format!(r#"{{"answer":{ANSWER},"token":{token}}}"#);
    kept::<TokenRevoked>(&revoked);
    open::<TokenRevoked>(&revoked);

    let approval =
        r#"{"principal":"cert:sha256:00","approved_at":"2026-12-29T10:00:00Z","lapsed":false}"#;
    kept::<PlanApproval>(approval);
    open::<PlanApproval>(approval);
    let plan = format!(
        r#"{{"plan_id":"p1","operation":"identity_source.created","approved_with":"identity-sources.write","resource":"plane/authority","target":"platform/corporate","request":{{"identity_source":{{"name":""}}}},"principal":"pg:id","expires":"2026-12-29T11:00:00Z","approvals_required":1,"approvals":[{approval}],"status":"pending"}}"#
    );
    kept::<Plan>(&plan);
    open::<Plan>(&plan);
}

/// What only a client reads or writes: a member the Authority Plane always sends and an older
/// one may leave out, and the bodies it asks with.
#[test]
fn what_is_left_out_reads_as_it_did() {
    written_as::<IdentitySource>(r#"{"kind":"x509"}"#, r#"{"kind":"x509"}"#);
    for text in [SOURCE, SOURCE_LEAST] {
        open::<IdentitySourcesDocument>(&format!(
            r#"{{"version":1,"tenant":"acme","identity_sources":[{text}]}}"#
        ));
    }
    open::<RefusedMaterial>(r#"{"at":10,"reason":"a root of another source"}"#);
    open::<Permission>(r#"{"name":"later","class":"later","operations":[],"description":""}"#);
    written_as::<IdentitySourceList>(
        r#"{"identity_sources":[],"revision":0}"#,
        r#"{"identity_sources":[],"revision":0,"next_page_token":""}"#,
    );
    written_as::<IdentityList>(
        r#"{"tenants":[]}"#,
        r#"{"tenants":[],"next_page_token":""}"#,
    );
    written_as::<PermissionList>(
        r#"{"version":"1.2","permissions":[]}"#,
        r#"{"version":"1.2","permissions":[],"next_page_token":""}"#,
    );
    written_as::<HolderList>(
        r#"{"permission":"p","holders":[]}"#,
        r#"{"permission":"p","holders":[],"next_page_token":""}"#,
    );
    written_as::<TokenList>(r#"{"tokens":[]}"#, r#"{"tokens":[],"next_page_token":""}"#);
}

#[test]
fn what_a_client_asks_reads_and_writes_as_it_did() {
    for text in [
        r#"{"name":"checkout","type":"application","description":"the shop","sources":["corporate"],"subject":"s","identifier":"pg:id/"}"#,
        r#"{"name":"checkout","description":"","sources":[]}"#,
    ] {
        kept::<NewIdentity>(text);
        open::<NewIdentity>(text);
    }
    written_as::<NewIdentity>(
        r#"{"name":"checkout","sources":[]}"#,
        r#"{"name":"checkout","description":"","sources":[]}"#,
    );
    for text in [
        r#"{"description":"","sources":[],"expected_revision":4}"#,
        "{\"sources\":[\"a\"]}",
    ] {
        kept::<IdentityUpdate>(text);
        open::<IdentityUpdate>(text);
    }
    kept::<IdentityUpdate>("{}");
    for text in [
        r#"{"resource":"plane/control","assignments":["a@b"],"expected_revision":4,"barrier":"expired","expire_after":60,"max_session":3600,"plan":"p1"}"#,
        r#"{"resource":"plane/control","assignments":[]}"#,
    ] {
        kept::<Attach>(text);
        open::<Attach>(text);
    }
    assert_eq!(EVERY_TENANT, "-");
}
