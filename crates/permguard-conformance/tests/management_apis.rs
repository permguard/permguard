// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The contract every management API keeps (`req1-iam-community.md`, Management APIs), for the
//! part a contract states: SEC-041 and ARCH-006. The Identity Sources, the identities with their
//! assignments, the permission catalogue, the revocations and the plans of the Authority Plane, the
//! zones and the tenant fences of the Control Plane and the grants and memberships of a
//! coordinating space are read from their protos, the
//! shapes every REST surface shares from `common.json`, and the stable codes from `codes.json`;
//! the behaviour behind them is proved by the packages that serve them.
//!
//! The same file holds the shapes the new Planes publish: the Platform Plane's document, an Audit
//! Plane record with its `security_seq` and its handover, and an Inventory report with its
//! endpoints.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use permguard_conformance::contracts::descriptors;
use permguard_conformance::schema::Document;
use permguard_core::codes::iam;
use permguard_core::{AccessDenial, ApiError, ErrorClass, GrpcCode};
use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::{DescriptorProto, FieldDescriptorProto, FileDescriptorSet};
use serde_json::{Value, json};

/// The management services, their package and, for a service that also carries other calls, its
/// management methods: every one of the service when none is named.
const SERVICES: [(&str, &str, &[&str]); 9] = [
    // The sources; the published document the same service carries is the runtime's.
    (
        "permguard.authority.v1",
        "IdentitySourceService",
        &[
            "ListIdentitySources",
            "GetIdentitySource",
            "CreateIdentitySource",
            "UpdateIdentitySource",
            "DeleteIdentitySource",
            "DisableIdentitySource",
            "EnableIdentitySource",
            "RetireIdentitySource",
            "ExportIdentitySources",
            "ApplyIdentitySources",
        ],
    ),
    ("permguard.authority.v1", "IdentityService", &[]),
    ("permguard.authority.v1", "PermissionService", &[]),
    ("permguard.authority.v1", "RevocationService", &[]),
    ("permguard.authority.v1", "PlanService", &[]),
    // The zones; the ledgers the same service carries are no management API.
    (
        "permguard.control.v1",
        "ZoneCatalog",
        &[
            "CreateZone",
            "ListZones",
            "GetZone",
            "RenameZone",
            "DeleteZone",
        ],
    ),
    ("permguard.control.v1", "TenantFenceService", &[]),
    ("permguard.membership.v1", "GrantService", &[]),
    // The memberships a space coordinates; the member's own calls the same service carries
    // (verification, sync, the `control` coordinator's replace and release, import gaps, the
    // sessions' view) and the plan of a revocation, whose run is the change, are no management
    // API.
    (
        "permguard.membership.v1",
        "MembershipService",
        &[
            "ListMembers",
            "GetMember",
            "ApproveMember",
            "RejectMember",
            "SuspendMember",
            "ResumeMember",
            "FenceMember",
            "ChangeMemberRecord",
            "AppraiseMember",
            "RunMemberRevoke",
        ],
    ),
];

/// The changes that compare the revision of what they change when they name one: `Update` of the
/// contract.
const REVISED: [&str; 16] = [
    "permguard.authority.v1.IdentitySourceService/CreateIdentitySource",
    "permguard.authority.v1.IdentitySourceService/UpdateIdentitySource",
    "permguard.authority.v1.IdentitySourceService/DeleteIdentitySource",
    "permguard.authority.v1.IdentitySourceService/DisableIdentitySource",
    "permguard.authority.v1.IdentitySourceService/EnableIdentitySource",
    "permguard.authority.v1.IdentitySourceService/RetireIdentitySource",
    "permguard.authority.v1.IdentityService/UpdateIdentity",
    "permguard.authority.v1.IdentityService/SuspendIdentity",
    "permguard.authority.v1.IdentityService/ResumeIdentity",
    "permguard.authority.v1.IdentityService/DeleteIdentity",
    "permguard.authority.v1.IdentityService/AttachPermission",
    "permguard.authority.v1.IdentityService/DetachPermission",
    "permguard.control.v1.TenantFenceService/SetFence",
    "permguard.membership.v1.GrantService/SuspendGrant",
    "permguard.membership.v1.GrantService/ResumeGrant",
    "permguard.membership.v1.GrantService/RevokeGrant",
];

/// The changes that always name the revision they read: a zone's rename and deletion, and every
/// transition of a membership, refused without one.
const ALWAYS_REVISED: [&str; 9] = [
    "permguard.control.v1.ZoneCatalog/RenameZone",
    "permguard.control.v1.ZoneCatalog/DeleteZone",
    "permguard.membership.v1.MembershipService/ApproveMember",
    "permguard.membership.v1.MembershipService/RejectMember",
    "permguard.membership.v1.MembershipService/SuspendMember",
    "permguard.membership.v1.MembershipService/ResumeMember",
    "permguard.membership.v1.MembershipService/FenceMember",
    "permguard.membership.v1.MembershipService/ChangeMemberRecord",
    "permguard.membership.v1.MembershipService/AppraiseMember",
];

/// The one list that is not a collection: an identity's assignments are a member of the identity,
/// answered whole as `GetIdentity` answers them, never paged apart from it.
const WHOLE: [&str; 1] = ["permguard.authority.v1.IdentityService/ListAssignments"];

/// The reads: a list, a get, an explanation, an export and the caller's own identity change
/// nothing.
fn is_read(method: &str) -> bool {
    ["List", "Get", "Explain", "Export", "Whoami"]
        .iter()
        .any(|verb| method.starts_with(verb))
}

/// Every method of the management services: `package.Service/Method`, its input and its output.
fn methods(set: &FileDescriptorSet) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    for (package, service, named) in SERVICES {
        let declared = set
            .file
            .iter()
            .filter(|file| file.package() == package)
            .flat_map(|file| file.service.iter())
            .find(|held| held.name() == service)
            .unwrap_or_else(|| panic!("{package}.{service} is declared"));
        for name in named {
            assert!(
                declared.method.iter().any(|method| method.name() == *name),
                "{package}.{service}/{name} is declared"
            );
        }
        for method in declared
            .method
            .iter()
            .filter(|method| named.is_empty() || named.contains(&method.name()))
        {
            found.push((
                format!("{package}.{service}/{}", method.name()),
                method.input_type().trim_start_matches('.').to_owned(),
                method.output_type().trim_start_matches('.').to_owned(),
            ));
        }
    }
    assert!(found.len() >= 20, "the services were read");
    found
}

fn message<'a>(set: &'a FileDescriptorSet, full_name: &str) -> &'a DescriptorProto {
    let (package, name) = full_name.rsplit_once('.').expect("a full name");
    set.file
        .iter()
        .filter(|file| file.package() == package)
        .flat_map(|file| file.message_type.iter())
        .find(|held| held.name() == name)
        .unwrap_or_else(|| panic!("{full_name} is a message"))
}

fn field<'a>(message: &'a DescriptorProto, name: &str) -> Option<&'a FieldDescriptorProto> {
    message.field.iter().find(|held| held.name() == name)
}

fn common() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(
            permguard_conformance::contracts::root().join("openapi/common.json"),
        )
        .expect("common.json is checked in"),
    )
    .expect("common.json is JSON")
}

#[test]
fn arch_006_every_management_list_is_paginated_within_bounds() {
    let set = descriptors();
    let mut lists = 0;
    for (rpc, input, output) in methods(&set) {
        if !rpc
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("List"))
            || WHOLE.contains(&rpc.as_str())
        {
            continue;
        }
        lists += 1;
        let asked = message(&set, &input);
        let size = field(asked, "page_size").unwrap_or_else(|| panic!("{rpc}: no page_size"));
        assert_eq!(size.r#type(), Type::Uint32, "{rpc}: page_size");
        let token = field(asked, "page_token").unwrap_or_else(|| panic!("{rpc}: no page_token"));
        assert_eq!(token.r#type(), Type::String, "{rpc}: page_token");
        let next = field(message(&set, &output), "next_page_token")
            .unwrap_or_else(|| panic!("{rpc}: no next_page_token"));
        assert_eq!(next.r#type(), Type::String, "{rpc}: next_page_token");
    }
    assert_eq!(
        lists, 9,
        "the Identity Sources, the identities, an identity's tokens, the permissions, their \
         holders, the revocations, the zones, the grants and the memberships are listed"
    );

    // REST: `page_size` 100 by default and at most 1 000, `page_token` the page before's.
    let parameters = &common()["components"]["parameters"];
    let size = &parameters["PageSize"];
    assert_eq!(
        (size["name"].as_str(), size["in"].as_str()),
        (Some("page_size"), Some("query"))
    );
    assert_eq!(size["required"], false);
    assert_eq!(
        (
            size["schema"]["minimum"].as_u64(),
            size["schema"]["maximum"].as_u64()
        ),
        (Some(1), Some(1000))
    );
    assert!(
        size["description"]
            .as_str()
            .is_some_and(|said| said.contains("100 when absent")),
        "the default page is 100"
    );
    let token = &parameters["PageToken"];
    assert_eq!(
        (token["name"].as_str(), token["in"].as_str()),
        (Some("page_token"), Some("query"))
    );
}

#[test]
fn arch_006_every_management_change_takes_expected_revision_and_answers_how_far_it_went() {
    let set = descriptors();
    let shared: BTreeSet<String> =
        common()["components"]["schemas"]["ManagementAnswer"]["properties"]
            .as_object()
            .expect("the answer's members")
            .keys()
            .cloned()
            .collect();
    let mut changes = 0;
    for (rpc, input, output) in methods(&set) {
        let name = rpc.rsplit('/').next().expect("a method name");
        if is_read(name) {
            continue;
        }
        changes += 1;
        let asked = message(&set, &input);
        if REVISED.contains(&rpc.as_str()) {
            let expected = field(asked, "expected_revision")
                .unwrap_or_else(|| panic!("{rpc}: no expected_revision"));
            assert_eq!(expected.r#type(), Type::Uint64, "{rpc}");
            assert!(
                expected.proto3_optional(),
                "{rpc}: expected_revision is optional, a change without one applies on any revision"
            );
        }
        if ALWAYS_REVISED.contains(&rpc.as_str()) {
            let expected = field(asked, "expected_revision")
                .unwrap_or_else(|| panic!("{rpc}: no expected_revision"));
            assert_eq!(expected.r#type(), Type::Uint64, "{rpc}");
        }
        // The answer of every change: how far it went, in the one shape REST shares.
        let answer =
            field(message(&set, &output), "answer").unwrap_or_else(|| panic!("{rpc}: no answer"));
        let package = rpc.split('.').take(3).collect::<Vec<_>>().join(".");
        assert_eq!(
            answer.type_name(),
            format!(".{package}.ManagementAnswer"),
            "{rpc}"
        );
        let fields: BTreeSet<String> = message(&set, &format!("{package}.ManagementAnswer"))
            .field
            .iter()
            .map(|held| held.name().to_owned())
            .collect();
        assert_eq!(
            fields, shared,
            "{package}.ManagementAnswer is common.json's"
        );
    }
    assert_eq!(changes, 36, "every change of the nine services was checked");
    for rpc in REVISED.iter().chain(&ALWAYS_REVISED) {
        assert!(
            methods(&set).iter().any(|(held, ..)| held == *rpc),
            "{rpc} is a method"
        );
    }
}

/// CL Contracts, the grants (Grants and delegation): `host members grants create`, `list`, `get`,
/// `suspend`, `resume` and `revoke` are one RPC each, a grant carries every flag the CLI names and
/// its lineage, and a change names how far it reached below the grant.
#[test]
fn the_grants_contract_carries_every_flag_of_host_members_grants() {
    let set = descriptors();
    let methods: BTreeSet<String> = methods(&set)
        .into_iter()
        .filter_map(|(rpc, ..)| {
            rpc.strip_prefix("permguard.membership.v1.GrantService/")
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(
        methods,
        [
            "CreateGrant",
            "GetGrant",
            "ListGrants",
            "ResumeGrant",
            "RevokeGrant",
            "SuspendGrant"
        ]
        .map(str::to_owned)
        .into(),
    );
    // `--prefix`, `--selector`, `--tasks`, `--approval`, `--auto-approve-limit`,
    // `--max-instances`, `--max-depth`, `--expires`, `--min-assurance`; `--space` is the token's
    // `aud`, never a field.
    let create = message(&set, "permguard.membership.v1.CreateGrantRequest");
    for (member, kind) in [
        ("prefix", Type::String),
        ("selector", Type::String),
        ("tasks", Type::Message),
        ("approval", Type::String),
        ("auto_approve_limit", Type::Uint64),
        ("max_instances", Type::Uint64),
        ("max_depth", Type::Uint64),
        ("expires", Type::String),
        ("min_assurance", Type::String),
        ("parent", Type::String),
    ] {
        let held = field(create, member).unwrap_or_else(|| panic!("CreateGrantRequest.{member}"));
        assert_eq!(held.r#type(), kind, "CreateGrantRequest.{member}");
    }
    assert_eq!(
        field(create, "tasks").expect("tasks").label(),
        Label::Repeated
    );
    assert!(field(create, "space").is_none(), "the space is the token's");
    let grant = message(&set, "permguard.membership.v1.Grant");
    for member in [
        "grant_id",
        "parent",
        "prefix",
        "selector",
        "tasks",
        "approval",
        "auto_approve_limit",
        "max_instances",
        "max_depth",
        "expires",
        "min_assurance",
        "status",
        "revision",
    ] {
        assert!(field(grant, member).is_some(), "Grant.{member}");
    }
    let answer = message(&set, "permguard.membership.v1.GrantResponse");
    for member in ["grants_affected", "memberships_affected"] {
        assert_eq!(
            field(answer, member)
                .unwrap_or_else(|| panic!("GrantResponse.{member}"))
                .r#type(),
            Type::Uint64,
            "a change says what it reached below the grant"
        );
    }
    // A grant outside its lineage has its stable code, `400`, a validation.
    assert_eq!(iam::GRANT_OUTSIDE_LINEAGE, "grant_outside_lineage");
    assert!(permguard_core::codes::is_registered(
        iam::GRANT_OUTSIDE_LINEAGE
    ));
}

/// CL Contracts, the DPoP refusals (Transport; What a Plane checks): the `DPoP` scheme with its
/// gRPC metadata, the proof header, the replica's `DPoP-Nonce`, and the two refusals of RFC 9449,
/// `use_dpop_nonce` with a fresh nonce and `invalid_dpop_proof`, each a `401` with its challenge.
#[test]
fn the_dpop_refusals_are_in_the_common_contract() {
    let components = &common()["components"];
    let scheme = &components["securitySchemes"]["DPoP"];
    assert_eq!(
        (scheme["type"].as_str(), scheme["scheme"].as_str()),
        (Some("http"), Some("DPoP"))
    );
    let said = scheme["description"].as_str().expect("a description");
    for bound in [
        "`Authorization: DPoP <JWT>`",
        "`DPoP` header",
        "never sent as `Bearer`",
        "`authorization` `DPoP <JWT>`",
        "`dpop` the proof",
        "`https://<host>:<port>/<service>/<method>`",
    ] {
        assert!(said.contains(bound), "the DPoP scheme says {bound}");
    }
    let bearer = &components["securitySchemes"]["Bearer"];
    assert_eq!(
        (bearer["type"].as_str(), bearer["scheme"].as_str()),
        (Some("http"), Some("bearer"))
    );

    let proof = &components["parameters"]["DPoP"];
    assert_eq!(
        (proof["name"].as_str(), proof["in"].as_str()),
        (Some("DPoP"), Some("header"))
    );
    let said = proof["description"].as_str().expect("a description");
    for bound in [
        "`public_url`",
        "`nonce`",
        "`ath`",
        "`cnf.jkt`",
        "`dpop_proof_replayed`",
    ] {
        assert!(said.contains(bound), "the proof's contract says {bound}");
    }
    assert!(components["headers"]["DPoP-Nonce"]["schema"].is_object());

    for (response, code) in [
        ("UseDpopNonce", iam::USE_DPOP_NONCE),
        ("InvalidDpopProof", iam::INVALID_DPOP_PROOF),
    ] {
        let answer = &components["responses"][response];
        assert_eq!(
            answer["headers"]["WWW-Authenticate"]["schema"]["const"].as_str(),
            Some(format!("DPoP error=\"{code}\"").as_str()),
            "{response}"
        );
        assert_eq!(
            planned(&format!("iam.{}", code.to_uppercase())),
            json!({ "kind": "denial", "status": 401 }),
            "{code} is a 401 denial"
        );
        let denial = AccessDenial::unauthenticated("planned");
        assert_eq!(
            (denial.http_status(), denial.grpc_code()),
            (401, GrpcCode::Unauthenticated)
        );
    }
    assert_eq!(
        components["responses"]["UseDpopNonce"]["headers"]["DPoP-Nonce"]["$ref"].as_str(),
        Some("#/components/headers/DPoP-Nonce"),
        "the refusal hands the nonce to sign with"
    );
}

#[test]
fn arch_006_an_export_is_a_versioned_document_apply_reads_back() {
    let set = descriptors();
    let methods = methods(&set);
    // An apply of identities may let a shorter identity apply in place of one it removes; an
    // apply of sources holds no prefix, so nothing widens (Register the CA as an Identity Source).
    for (export, apply, flags) in [
        (
            "IdentityService/ExportIdentities",
            "IdentityService/ApplyIdentities",
            &["prune", "dry_run", "allow_widen"][..],
        ),
        (
            "IdentitySourceService/ExportIdentitySources",
            "IdentitySourceService/ApplyIdentitySources",
            &["prune", "dry_run"][..],
        ),
    ] {
        let find = |name: &str| {
            methods
                .iter()
                .find(|(rpc, ..)| rpc.ends_with(name))
                .unwrap_or_else(|| panic!("{name} is a method"))
                .clone()
        };
        let (_, _, written) = find(export);
        let (_, input, _) = find(apply);
        let read = field(message(&set, &input), "document")
            .unwrap_or_else(|| panic!("{apply} reads a document"));
        assert_eq!(
            read.type_name().trim_start_matches('.'),
            written,
            "{apply} reads what {export} writes"
        );
        let document = message(&set, &written);
        for member in ["version", "revision"] {
            let held = field(document, member).unwrap_or_else(|| panic!("{written}: {member}"));
            assert_eq!(held.r#type(), Type::Uint64, "{written}: {member}");
            assert_ne!(held.label(), Label::Repeated, "{written}: {member}");
        }
        for flag in flags {
            assert!(
                field(message(&set, &input), flag).is_some_and(|held| held.r#type() == Type::Bool),
                "{apply}: {flag}"
            );
        }
    }
}

#[test]
fn arch_006_propagation_claims_no_reach_it_has_not_proved() {
    let doc = Document::load("common.json");
    // The specification's own answer.
    let bounded = json!({
        "operation_id": "0198f2b0-0000-7000-8000-000000000042", "state": "committed",
        "revision": 42, "tokens_revoked": 12, "propagation": "bounded",
        "bounded_at": "2026-12-13T10:05:00Z", "witnessed": false
    });
    assert!(doc.accepts_json("ManagementAnswer", &bounded));
    let with = |member: &str, value: Value| {
        let mut changed = bounded.clone();
        changed[member] = value;
        changed
    };
    let without = |value: &Value, member: &str| {
        let mut changed = value.clone();
        changed.as_object_mut().expect("an object").remove(member);
        changed
    };
    let complete = without(&with("propagation", json!("complete")), "bounded_at");
    let pending = without(&with("propagation", json!("pending")), "bounded_at");
    let dry_run = with("state", json!("dry_run"));
    for held in [&complete, &pending, &dry_run] {
        assert!(doc.accepts_json("ManagementAnswer", held), "{held}");
    }
    for refused in [
        // `bounded` claims a bound: it names it.
        without(&bounded, "bounded_at"),
        // A bound is never claimed beside a reach proved or still pending.
        with("propagation", json!("complete")),
        with("propagation", json!("pending")),
        // No other reach, and nothing inferred from time passed.
        with("propagation", json!("eventual")),
        with("state", json!("applied")),
        without(&bounded, "operation_id"),
        without(&bounded, "witnessed"),
        with("revision", json!(-1)),
        with("unknown", json!(true)),
    ] {
        assert!(!doc.accepts_json("ManagementAnswer", &refused), "{refused}");
    }
}

#[test]
fn sec_041_a_retried_change_carries_an_idempotency_key_bound_to_its_caller_and_request() {
    // gRPC: every change takes `idempotency_key`; a read never does, a read being no change.
    let set = descriptors();
    for (rpc, input, _) in methods(&set) {
        let name = rpc.rsplit('/').next().expect("a method name");
        let key = field(message(&set, &input), "idempotency_key");
        if is_read(name) {
            assert!(key.is_none(), "{rpc}: a read takes no idempotency key");
        } else {
            let key = key.unwrap_or_else(|| panic!("{rpc}: no idempotency_key"));
            assert_eq!(key.r#type(), Type::String, "{rpc}");
        }
    }

    // REST: `Idempotency-Key`, optional, kept under the caller with the request's digest.
    let key = &common()["components"]["parameters"]["IdempotencyKey"];
    assert_eq!(
        (key["name"].as_str(), key["in"].as_str()),
        (Some("Idempotency-Key"), Some("header"))
    );
    assert_eq!(key["required"], false);
    let said = key["description"].as_str().expect("a description");
    for bound in [
        "(`iss`, `sub`, `aud`, operation, key)",
        "method, path, query and canonical body",
        "24 hours",
        "authorized again first",
        "`idempotency_conflict`",
    ] {
        assert!(said.contains(bound), "the key's contract says {bound}");
    }

    // The same key with another request: `idempotency_conflict`, a conflict, `409` and
    // `FAILED_PRECONDITION`, as the specification's table says.
    assert_eq!(iam::IDEMPOTENCY_CONFLICT, "idempotency_conflict");
    assert!(permguard_core::codes::is_registered(
        iam::IDEMPOTENCY_CONFLICT
    ));
    assert_eq!(
        planned("iam.IDEMPOTENCY_CONFLICT"),
        json!({ "kind": "refusal", "class": "conflict" })
    );
    let refusal = ApiError::new(
        ErrorClass::Conflict,
        iam::IDEMPOTENCY_CONFLICT,
        "another request",
    );
    assert_eq!(
        (refusal.http_status(), refusal.grpc_code()),
        (409, GrpcCode::FailedPrecondition)
    );
}

/// The answer `codes.json` gives a code, its `kind` and its `class` or `status`: its `planned`
/// one while no path produces it, its own once one does.
fn planned(name: &str) -> Value {
    let report: Value = serde_json::from_str(
        &std::fs::read_to_string(permguard_conformance::contracts::root().join("codes.json"))
            .expect("codes.json is checked in"),
    )
    .expect("codes.json is JSON");
    let entry = &report["codes"][name];
    let answer = match entry["kind"].as_str() {
        Some("unused") => &entry["planned"],
        _ => entry,
    };
    let mut travels = serde_json::Map::new();
    for member in ["kind", "class", "status"] {
        if let Some(value) = answer.get(member) {
            travels.insert(member.to_owned(), value.clone());
        }
    }
    Value::Object(travels)
}

/// The HTTP status and gRPC code `code` travels as, by its planned answer, through the core's own
/// mapping.
fn travels(code: &'static str, planned: &Value) -> Option<(u16, GrpcCode)> {
    match planned["kind"].as_str()? {
        "refusal" => {
            let class: ErrorClass = planned["class"].as_str()?.parse().ok()?;
            let refusal = ApiError::new(class, code, "planned");
            Some((refusal.http_status(), refusal.grpc_code()))
        }
        "denial" => {
            let denial = match planned["status"].as_u64()? {
                401 => AccessDenial::unauthenticated("planned"),
                _ => AccessDenial::forbidden("planned"),
            };
            Some((denial.http_status(), denial.grpc_code()))
        }
        _ => None,
    }
}

/// A code of the specification's table: its name, its spelling, and the HTTP status and gRPC code
/// it answers, none for a refusal at start.
type Row = (&'static str, &'static str, Option<(u16, GrpcCode)>);

#[test]
fn every_code_of_the_specification_travels_as_its_table_says() {
    let table: [Row; 41] = [
        (
            "TENANT_FORBIDDEN",
            iam::TENANT_FORBIDDEN,
            Some((403, GrpcCode::PermissionDenied)),
        ),
        (
            "TENANT_UNKNOWN",
            iam::TENANT_UNKNOWN,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        (
            "PERMISSION_UNKNOWN",
            iam::PERMISSION_UNKNOWN,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        (
            "PERMISSION_FORBIDDEN",
            iam::PERMISSION_FORBIDDEN,
            Some((403, GrpcCode::PermissionDenied)),
        ),
        (
            "ADMIN_LOCKOUT",
            iam::ADMIN_LOCKOUT,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "ASSIGNMENT_WIDENING",
            iam::ASSIGNMENT_WIDENING,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "ASSIGNMENT_CEILING",
            iam::ASSIGNMENT_CEILING,
            Some((403, GrpcCode::PermissionDenied)),
        ),
        (
            "OWNER_FORBIDDEN",
            iam::OWNER_FORBIDDEN,
            Some((403, GrpcCode::PermissionDenied)),
        ),
        (
            "CLUSTER_CONFLICT",
            iam::CLUSTER_CONFLICT,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "BARRIER_UNMET",
            iam::BARRIER_UNMET,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "IDENTITY_SOURCE_FORBIDDEN",
            iam::IDENTITY_SOURCE_FORBIDDEN,
            Some((403, GrpcCode::PermissionDenied)),
        ),
        (
            "TRUST_WIDENING",
            iam::TRUST_WIDENING,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "SUBJECT_OUTSIDE_SOURCE",
            iam::SUBJECT_OUTSIDE_SOURCE,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        (
            "INFRASTRUCTURE_MISMATCH",
            iam::INFRASTRUCTURE_MISMATCH,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        (
            "INVALID_TARGET",
            iam::INVALID_TARGET,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        (
            "INVALID_AUTHORIZATION_DETAILS",
            iam::INVALID_AUTHORIZATION_DETAILS,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        // The OAuth words the specification names: `invalid_client` at `/token`, reused (CL
        // Contracts), `invalid_scope` beyond the identity's permissions (Permissions), `invalid_token` a token a Plane
        // refuses (Tenants, Token verification).
        (
            "INVALID_CLIENT",
            iam::INVALID_CLIENT,
            Some((401, GrpcCode::Unauthenticated)),
        ),
        (
            "INVALID_SCOPE",
            iam::INVALID_SCOPE,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        (
            "INVALID_TOKEN",
            iam::INVALID_TOKEN,
            Some((401, GrpcCode::Unauthenticated)),
        ),
        (
            "IDEMPOTENCY_CONFLICT",
            iam::IDEMPOTENCY_CONFLICT,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "TENANT_FENCED",
            iam::TENANT_FENCED,
            Some((403, GrpcCode::PermissionDenied)),
        ),
        (
            "FENCE_TRANSITION",
            iam::FENCE_TRANSITION,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "TENANT_DELETED",
            iam::TENANT_DELETED,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "DELETION_INCOMPLETE",
            iam::DELETION_INCOMPLETE,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        // A refusal at start: the process stops, no API answers it.
        ("SPACES_MISMATCH", iam::SPACES_MISMATCH, None),
        // Logged by a Host whose platform record changed: no API answers it.
        ("PLATFORM_CHANGED", iam::PLATFORM_CHANGED, None),
        // The reasons a JWT of an `oidc` source is refused at `/token`, recorded in the trail and
        // the log: the wire answers `invalid_client`, naming no source.
        ("ISSUER_UNKNOWN", iam::ISSUER_UNKNOWN, None),
        ("ASSERTION_MALFORMED", iam::ASSERTION_MALFORMED, None),
        ("ASSERTION_AUDIENCE", iam::ASSERTION_AUDIENCE, None),
        ("ASSERTION_EXPIRED", iam::ASSERTION_EXPIRED, None),
        ("ASSERTION_REPLAYED", iam::ASSERTION_REPLAYED, None),
        ("ASSERTION_SIGNATURE", iam::ASSERTION_SIGNATURE, None),
        ("JWKS_STALE", iam::JWKS_STALE, None),
        (
            "DPOP_PROOF_REPLAYED",
            iam::DPOP_PROOF_REPLAYED,
            Some((401, GrpcCode::Unauthenticated)),
        ),
        (
            "USE_DPOP_NONCE",
            iam::USE_DPOP_NONCE,
            Some((401, GrpcCode::Unauthenticated)),
        ),
        (
            "INVALID_DPOP_PROOF",
            iam::INVALID_DPOP_PROOF,
            Some((401, GrpcCode::Unauthenticated)),
        ),
        (
            "REGISTRATION_CLONE",
            iam::REGISTRATION_CLONE,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "REGISTRATION_STALE",
            iam::REGISTRATION_STALE,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "GRANT_OUTSIDE_LINEAGE",
            iam::GRANT_OUTSIDE_LINEAGE,
            Some((400, GrpcCode::InvalidArgument)),
        ),
        (
            "EXPORT_TOO_LARGE",
            iam::EXPORT_TOO_LARGE,
            Some((409, GrpcCode::FailedPrecondition)),
        ),
        (
            "RESTORE_NOT_RECONCILED",
            iam::RESTORE_NOT_RECONCILED,
            Some((503, GrpcCode::Unavailable)),
        ),
    ];
    for (name, code, expected) in table {
        assert_eq!(
            code,
            name.to_lowercase(),
            "iam.{name} is spelled as its name"
        );
        let held = planned(&format!("iam.{name}"));
        assert_eq!(travels(code, &held), expected, "iam.{name}: {held}");
        if expected.is_none() {
            assert_eq!(held, json!({ "kind": "log" }), "iam.{name}");
        }
    }
    let registered = permguard_core::codes::all()
        .into_iter()
        .filter(|(name, _)| name.starts_with("iam."))
        .count();
    assert_eq!(
        registered,
        table.len(),
        "every code of the module is in the table"
    );
}

/// CL Contracts, the codes reused: the OAuth words the specification names are the registry's, and
/// are what the routes answer: `invalid_client` and `invalid_scope` among the token endpoint's
/// errors, `invalid_token` the error of the challenge of a `401` that refused a token.
#[test]
fn the_oauth_words_the_specification_names_are_registered_and_answered() {
    let doc = Document::load("authority.json");
    let value = doc.value();
    let errors: BTreeSet<&str> =
        value["components"]["schemas"]["OAuthError"]["properties"]["error"]["enum"]
            .as_array()
            .expect("the token endpoint's errors")
            .iter()
            .map(|word| word.as_str().expect("a word"))
            .collect();
    for code in [iam::INVALID_CLIENT, iam::INVALID_SCOPE] {
        assert!(permguard_core::codes::is_registered(code), "{code}");
        assert!(errors.contains(code), "the token endpoint answers {code}");
    }
    // Every word of the token endpoint that the registry holds is one of the specification's, and
    // the others are RFC 6749's and RFC 8628's own.
    for word in &errors {
        let registered = permguard_core::codes::all()
            .into_iter()
            .find(|(_, code)| code == word);
        match registered {
            Some((name, _)) => assert!(name.starts_with("iam."), "{word}: {name}"),
            None => assert!(
                [
                    "invalid_request",
                    "unsupported_grant_type",
                    "access_denied",
                    "slow_down",
                    "temporarily_unavailable",
                ]
                .contains(word),
                "{word}: neither registered nor an OAuth word of its own"
            ),
        }
    }
    let challenge = format!("error=\"{}\"", iam::INVALID_TOKEN);
    for (scheme, said) in [
        ("Bearer", permguard_core::api::BEARER_CHALLENGE),
        ("DPoP", permguard_core::api::DPOP_TOKEN_CHALLENGE),
    ] {
        assert!(
            said.starts_with(scheme) && said.ends_with(&challenge),
            "{said}"
        );
    }
    assert!(
        value.to_string().contains(&challenge.replace('"', "\\\"")),
        "the contract says the challenge a refused token carries"
    );
}

#[test]
fn the_platform_document_is_open_read_only_and_holds_no_secret() {
    let doc = Document::load("platform.json");
    let value = doc.value();
    let paths = value["paths"].as_object().expect("paths");
    assert_eq!(
        paths.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["/.well-known/permguard-platform", "/platform/v1"])
    );
    for (path, item) in paths {
        let methods: Vec<&str> = item
            .as_object()
            .expect("an item")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(methods, ["get"], "{path}: only `GET`");
        let get = &item["get"];
        assert_eq!(get["x-permguard-endpoint"]["credential"], "no", "{path}");
        assert_eq!(get["x-grpc-rpc"], Value::Null, "{path}: no gRPC");
        assert_eq!(
            get["responses"]["200"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/PlatformDocument",
            "{path}: the same document at both paths"
        );
    }
    // The specification's own document.
    let document = json!({
        "version": 1,
        "platform": "permguard://acme.com/global/eu-west-1/platform/platform-plane",
        "org": "acme.com",
        "partition": "global",
        "authority": { "identifier": "permguard://acme.com/global/eu-west-1/platform/authority-plane", "url": "https://ap.acme.com:8443", "issuer": "https://ap.acme.com:8443" },
        "audit": { "identifier": "permguard://acme.com/global/eu-west-1/platform/audit-plane/default", "peer": "https://audit.acme.internal:5445", "url": "https://audit.acme.com:9443", "history": [] },
        "inventory": { "identifier": "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default", "peer": "https://inventory.acme.internal:5445", "url": "https://inventory.acme.com:10443", "history": [] },
        "infrastructure": { "sources": [{ "name": "acme-ca", "kind": "x509" }, { "name": "acme-spire", "kind": "spiffe" }] },
        "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    });
    doc.check_json("PlatformDocument", &document);
    // A succession: the Plane before, read only, at the head of `history`.
    let mut succeeded = document.clone();
    succeeded["audit"]["identifier"] =
        json!("permguard://acme.com/global/eu-west-1/platform/audit-plane/2027");
    succeeded["audit"]["history"] = json!([{ "identifier": "permguard://acme.com/global/eu-west-1/platform/audit-plane/default", "url": "https://audit.acme.com:9443" }]);
    doc.check_json("PlatformDocument", &succeeded);
    // A projection of named fields, never the file: nothing else reaches the document.
    for (at, member) in [
        ("", "anchor"),
        ("", "storage"),
        ("authority", "admin"),
        ("audit", "operations"),
        ("inventory", "credential"),
    ] {
        let mut leaked = document.clone();
        let target = if at.is_empty() {
            &mut leaked
        } else {
            &mut leaked[at]
        };
        target[member] = json!("a secret");
        assert!(
            !doc.accepts_json("PlatformDocument", &leaked),
            "{at}.{member} is refused"
        );
    }
    let mut other = document.clone();
    other["version"] = json!(2);
    assert!(!doc.accepts_json("PlatformDocument", &other));
    let mut undigested = document;
    undigested
        .as_object_mut()
        .expect("an object")
        .remove("digest");
    assert!(!doc.accepts_json("PlatformDocument", &undigested));
}

#[test]
fn an_audit_record_carries_its_security_seq_and_the_handover_that_starts_its_trail() {
    let doc = Document::load("audit.json");
    let record = json!({
        "trail": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "seq": 1, "host_id": "01a26437-4af8-7cdf-a862-9ef8d58f9abf",
        "plane_id": "0198f2aa-0000-7000-8000-000000000002", "tenant": "platform",
        "zone": null, "at": "2026-12-13T10:00:00Z", "record": "oQ",
        "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "security_seq": null,
        "handover": { "audit_plane": "permguard://acme.com/global/eu-west-1/platform/audit-plane/default", "checkpoint": "sha256:3333333333333333333333333333333333333333333333333333333333333333" }
    });
    doc.check_json("AuditRecord", &record);
    let mut mutation = record.clone();
    mutation["seq"] = json!(2);
    mutation["handover"] = Value::Null;
    mutation["security_seq"] = json!({ "epoch": 0, "number": 7 });
    doc.check_json("AuditRecord", &mutation);
    let mut forked = mutation.clone();
    forked["security_seq"] = json!({ "number": 7 });
    assert!(
        !doc.accepts_json("AuditRecord", &forked),
        "a number without its epoch"
    );
    let mut silent = record;
    silent.as_object_mut().expect("an object").remove("tenant");
    assert!(
        !doc.accepts_json("AuditRecord", &silent),
        "every record carries its tenant"
    );
    let host = json!({
        "host_id": "01a26437-4af8-7cdf-a862-9ef8d58f9abf", "state": "stale",
        "last_contact": "2026-12-13T10:00:00Z", "trails": [], "gaps": [], "forks": [],
        "behind": [{
            "trail": "sha256:5b7e", "plane_id": null, "class": "security", "resource": "host",
            "host_last_seq": 9, "host_last_record": "sha256:9a11", "host_checkpoint": null,
            "kept_last_seq": 4,
            "stated_at": "2026-12-13T10:00:00Z", "unreadable": false
        }],
        "audit_rollback": [{
            "trail": "sha256:5b7e", "plane_id": null, "class": "security", "resource": "host",
            "acknowledged": 9, "kept": 4, "stated_at": "2026-12-13T10:00:00Z"
        }],
        "stated": [{ "plane_id": null, "stated_at": "2026-12-13T10:00:00Z" }]
    });
    doc.check_json("AuditHost", &host);
    let mut unknown = host;
    unknown["state"] = json!("unknown");
    assert!(
        !doc.accepts_json("AuditHost", &unknown),
        "live, stale or dead"
    );
}

/// D-892: a restored Authority Plane's export says what the Audit Plane shows missing of it, and
/// each of its members, or it is no export: absent, nothing says its trails are complete; a space
/// the Host never stated has no `stated_at`.
#[test]
fn a_recovery_export_says_what_is_missing_of_the_space() {
    let doc = Document::load("audit.json");
    let space = "0198f2aa-0000-7000-8000-000000000022";
    let export = json!({
        "host_id": "01a26437-4af8-7cdf-a862-9ef8d58f9abf", "plane_id": space,
        "identifier": "permguard://acme.com/global/eu-west-1/platform/authority-plane",
        "trails": [],
        "completeness": {
            "gaps": [{
                "trail": "sha256:5b7e", "from_seq": 5, "to_seq": 6, "to_record": "sha256:9a11",
                "through_seq": 8, "through_record": "sha256:9a12"
            }],
            "forks": [{ "trail": "sha256:5b7e", "at_seq": 7, "batch": "sha256:77aa" }],
            "behind": [{
                "trail": "sha256:5b7e", "plane_id": space, "class": "security",
                "resource": "plane/authority", "host_last_seq": 9, "host_last_record": null,
                "host_checkpoint": null,
                "kept_last_seq": 4, "stated_at": "2026-12-13T10:00:00Z", "unreadable": true
            }],
            "audit_rollback": [{
                "trail": "sha256:5b7e", "plane_id": space, "class": "security",
                "resource": "plane/authority", "acknowledged": 4, "kept": 4,
                "stated_at": "2026-12-13T10:00:00Z"
            }],
            "stated_at": "2026-12-13T10:00:00Z"
        }
    });
    doc.check_json("RecoveryExport", &export);
    let mut never = export.clone();
    never["completeness"]["stated_at"] = json!(null);
    doc.check_json("RecoveryExport", &never);
    let mut silent = export.clone();
    silent
        .as_object_mut()
        .expect("an object")
        .remove("completeness");
    assert!(!doc.accepts_json("RecoveryExport", &silent), "not said");
    for member in ["gaps", "forks", "behind", "audit_rollback", "stated_at"] {
        let mut silent = export.clone();
        silent["completeness"]
            .as_object_mut()
            .expect("an object")
            .remove(member);
        assert!(!doc.accepts_json("RecoveryExport", &silent), "{member}");
    }
}

#[test]
fn an_inventory_report_carries_the_endpoints_of_the_host_and_of_each_space() {
    let doc = Document::load("inventory.json");
    let space = json!({
        "plane_id": "0198f2aa-0000-7000-8000-000000000002",
        "identifier": "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
        "endpoint": "https://dp01.billing.acme.internal:7443", "state": "ready",
        "tenants": [{ "tenant": "platform", "zones": ["0198f2aa-0000-7000-8000-000000000010"], "usage": { "bytes": 18874368, "decisions": 41250, "events": 3120 } }],
        "memberships": [{ "with": "permguard://acme.com/global/eu-west-1/platform/control-plane/billing", "state": "active" }]
    });
    let view = json!({
        "host_id": "01a26437-4af8-7cdf-a862-9ef8d58f9abf", "state": "live",
        "last_contact": "2026-12-13T10:00:00Z",
        "report": {
            "host": "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            "host_id": "01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            "boot_id": "0198f2aa-0000-7000-8000-0000000000b1",
            "claim_generation": 4, "lease_generation": null, "sequence": 118,
            "issued_at": 1797096425, "peer": "https://h-01a26437.acme.internal:5445",
            "spaces": [space],
            "platform": { "digest": "sha256:5b7e", "changed": null, "unreachable": null }
        }
    });
    doc.check_json("HostView", &view);
    // How the Host stands toward its Platform Plane: `platform_changed` and unreachable shown.
    let mut standing = view.clone();
    standing["report"]["platform"]["changed"] = json!("a new Authority Plane is never followed");
    standing["report"]["platform"]["unreachable"] = json!("connection refused");
    doc.check_json("HostView", &standing);
    // A listener not reachable from outside is absent, never guessed.
    let mut private = view.clone();
    private["report"]["peer"] = Value::Null;
    private["report"]["spaces"][0]["endpoint"] = Value::Null;
    doc.check_json("HostView", &private);
    // The Operations API is never reported.
    let mut operations = view;
    operations["report"]["admin"] = json!("https://h-01a26437.acme.internal:5444");
    assert!(!doc.accepts_json("HostView", &operations));
}

/// D10 (`req1-iam-community.md` The old vocabulary, checked): the Authority Plane serves its token,
/// its Identity Sources, its identities, its catalogue, its plans and its revocations, each one
/// service, beside the plane's own; no service of before is declared, and the published Identity
/// Sources are `IdentitySourceService/GetPublished`, never a method of `TokenService`.
#[test]
fn the_authority_plane_declares_the_services_of_d10_and_none_of_before() {
    let set = descriptors();
    let services: BTreeSet<&str> = set
        .file
        .iter()
        .filter(|file| file.package() == "permguard.authority.v1")
        .flat_map(|file| file.service.iter().map(|service| service.name()))
        .collect();
    assert_eq!(
        services,
        BTreeSet::from([
            "AuthorityPlane",
            "TokenService",
            "IdentitySourceService",
            "IdentityService",
            "PermissionService",
            "PlanService",
            "RevocationService",
        ])
    );
    let methods_of = |name: &str| -> BTreeSet<String> {
        set.file
            .iter()
            .flat_map(|file| file.service.iter())
            .filter(|service| service.name() == name)
            .flat_map(|service| service.method.iter().map(|method| method.name().to_owned()))
            .collect()
    };
    assert!(methods_of("IdentitySourceService").contains("GetPublished"));
    assert!(!methods_of("TokenService").contains("GetAuthorities"));
    assert_eq!(
        methods_of("PermissionService"),
        ["GetPermission", "ListHolders", "ListPermissions"]
            .map(str::to_owned)
            .into()
    );
    for (method, input) in [
        ("AttachPermission", "AttachPermissionRequest"),
        ("DetachPermission", "DetachPermissionRequest"),
        ("ListAssignments", "ListAssignmentsRequest"),
        ("ListIdentityTokens", "ListIdentityTokensRequest"),
    ] {
        assert!(methods_of("IdentityService").contains(method), "{method}");
        let asked = message(&set, &format!("permguard.authority.v1.{input}"));
        for member in ["tenant", "name"] {
            assert!(field(asked, member).is_some(), "{input}.{member}");
        }
    }
}
