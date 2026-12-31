// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's API on a running all-in-one (`req1-iam-community.md` Manage identities
//! and permissions, Register the CA as an Identity Source, Management APIs; D9, D10): every
//! resource under its tenant, every action a `:verb` method, REST and gRPC answering the same, and
//! every route and service of before gone.
//!
//! | Test                                                 | What it proves                                          |
//! | ---------------------------------------------------- | ------------------------------------------------------- |
//! | `identity_sources_answer_the_same_over_both`         | list, get, export, `-` for every tenant                 |
//! | `identities_and_assignments_answer_the_same_over_both` | create, get, update, attach, detach, explain, suspend, resume, export, apply, delete |
//! | `permissions_and_tokens_answer_the_same_over_both`   | the catalogue, its holders, an identity's tokens, `:revoke` |
//! | `a_tenant_s_identity_source_changes_the_same_over_both` | create, disable, enable, retire, delete           |
//! | `a_failed_fetch_is_shown_the_same_over_both_and_counted` | `fetch_failed` on `get`, the failure counted (SEC-072) |
//! | `every_route_of_before_is_gone`                      | `404` over REST, `UNIMPLEMENTED` over gRPC              |
//! | `a_caller_reads_its_own_identity_the_same_over_both` | `:whoami` without `identities.read`, the identity's own routes refused |
//! | `the_client_s_calls_are_the_served_routes_over_both` | every read and change of `permguard-client`'s management level, its answers read |
//!
//! The caller is the development administrator, `administrator` of type `administration`, proved
//! by the certificate the local CA issued it, as `autogenerate` provisions it; reading its own
//! identity, the development `developer` of type `application` too, whose permissions give it
//! nothing toward the Authority Plane.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use permguard_client::Endpoint;
use permguard_client::TlsOptions;
use permguard_client::grpc::GrpcChannel;
use permguard_client::http::Client as RestClient;
use permguard_contracts::authority::v1 as proto;
use permguard_peer_client::credentials::CertificateCredential;
use permguard_peer_client::narrate::Silent;
use permguard_peer_client::token_source::{AuthorityPlane, Credential, Renewal, TokenSource};
use serde_json::{Value, json};

/// The development Authority Plane, as provisioning attests it.
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
/// A Control Plane an assignment is attached toward.
const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/default";
/// The platform's identity pool, where the development people are.
const POOL: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default";
/// A workload of the platform's identity pool, of type `application`, which the local CA's source
/// maps as its SAN URI.
const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing";

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

/// The runtime on a scratch directory: stopped, and its directory removed, when dropped.
struct Running {
    child: Child,
    dir: PathBuf,
    port: u16,
    /// The Host's listener, which serves `/metrics`.
    host: u16,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts the Platform and the Authority Plane, the latter on both transports over TLS, its
/// listener asking for a certificate by itself, and waits until it serves.
fn start(tag: &str) -> Running {
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-api-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let (port, host) = (support::ports::free_port(), support::ports::free_port());
    let tls =
        "tls: { cert: tls/authority-plane.pem, key: tls/authority-plane.key, client_auth: none }";
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             runtime:\n  planes: [platform, authority]\n\
             {}\
             authorityPlane:\n  public:\n    \
             http: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}\n    \
             grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}\n\
             operations:\n\
             \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
             \x20 secrets: {{ provider: directory }}\n",
            support::platform(
                support::ports::free_port(),
                &format!("https://localhost:{port}"),
                &support::SHARED
            ),
        ),
    )
    .expect("the config writes");
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut buffer = [0u8; 4096];
    while std::time::Instant::now() < deadline && !seen.contains("server.started") {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
        }
    }
    let running = Running {
        child,
        dir,
        port,
        host,
    };
    assert!(
        seen.contains("server.started"),
        "{seen}\n{}",
        std::fs::read_to_string(running.dir.join("stderr.log")).unwrap_or_default()
    );
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    running
}

/// The Authority Plane's API as the development administrator asks it, over both transports.
struct Api {
    rest: RestClient,
    endpoint: Endpoint,
    grpc: GrpcChannel,
    tls: TlsOptions,
}

impl Api {
    fn of(running: &Running) -> Self {
        Self::as_identity(running, "administrator")
    }

    /// The API as the development identity `name` asks it, proved by its certificate, with the
    /// token it gets toward the Authority Plane.
    fn as_identity(running: &Running, name: &str) -> Self {
        let tls_dir = running.dir.join("tls");
        let verified = TlsOptions {
            ca_file: Some(tls_dir.join("ca.pem")),
            ..TlsOptions::default()
        };
        let url = format!("https://localhost:{}", running.port);
        let source = Arc::new(
            TokenSource::new(
                AuthorityPlane::at(&url),
                Credential::Certificate(CertificateCredential::new(
                    tls_dir.join(format!("{name}.pem")),
                    tls_dir.join(format!("{name}.key")),
                )),
                None,
                Renewal::Cli,
                verified.clone(),
            )
            .expect("the administrator's token source"),
        );
        let tls = TlsOptions {
            authorizer: Some(source.toward(None)),
            ..verified
        };
        Self {
            tls: tls.clone(),
            rest: RestClient::new(Duration::from_secs(20), tls.clone(), true)
                .expect("the REST client"),
            endpoint: Endpoint::parse(&url).expect("the endpoint"),
            grpc: GrpcChannel::connect(
                &format!("grpcs://localhost:{}", running.port),
                &tls,
                Box::new(Silent),
            )
            .expect("the gRPC channel"),
        }
    }

    /// What REST answers `method` on `path` with `body`: its status and its JSON, `null` when it
    /// is none.
    fn rest(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let text = body.map(|body| body.to_string());
        let answered = self
            .rest
            .request(&self.endpoint, method, path, text.as_deref())
            .unwrap_or_else(|error| panic!("{method} {path}: {error}"));
        let read = serde_json::from_str(&answered.body).unwrap_or(Value::Null);
        (answered.status, read)
    }

    /// The JSON REST answers, asserting `status`.
    fn ok(&self, status: u16, method: &str, path: &str, body: Option<Value>) -> Value {
        let (answered, read) = self.rest(method, path, body);
        assert_eq!(answered, status, "{method} {path}: {read}");
        read
    }

    fn sources(
        &self,
    ) -> proto::identity_source_service_client::IdentitySourceServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        proto::identity_source_service_client::IdentitySourceServiceClient::new(self.grpc.channel())
    }

    fn identities(
        &self,
    ) -> proto::identity_service_client::IdentityServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        proto::identity_service_client::IdentityServiceClient::new(self.grpc.channel())
    }

    fn permissions(
        &self,
    ) -> proto::permission_service_client::PermissionServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        proto::permission_service_client::PermissionServiceClient::new(self.grpc.channel())
    }

    fn tokens(
        &self,
    ) -> proto::token_service_client::TokenServiceClient<permguard_peer_client::grpc::AuthChannel>
    {
        proto::token_service_client::TokenServiceClient::new(self.grpc.channel())
    }
}

/// The names a list of objects holds under `member`.
fn names(listed: &Value, member: &str) -> Vec<String> {
    listed
        .as_array()
        .unwrap_or_else(|| panic!("a list: {listed}"))
        .iter()
        .map(|item| item[member].as_str().expect("a name").to_owned())
        .collect()
}

#[test]
fn identity_sources_answer_the_same_over_both() {
    let running = start("sources");
    let api = Api::of(&running);
    let base = "/authority/v1/tenants/platform/identity-sources";

    let listed = api.ok(200, "GET", base, None);
    let over_grpc = api
        .grpc
        .run(
            "ListIdentitySources",
            api.sources()
                .list_identity_sources(proto::ListIdentitySourcesRequest {
                    tenant: "platform".to_owned(),
                    ..Default::default()
                }),
        )
        .expect("the sources over gRPC");
    let rest_names = names(&listed["identity_sources"], "name");
    assert!(rest_names.contains(&"local".to_owned()), "{listed}");
    assert_eq!(
        rest_names,
        over_grpc
            .identity_sources
            .iter()
            .map(|source| source.name.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(listed["revision"], over_grpc.revision);

    // One source: the REST body flattens its settings beside its name, kind, type and state; gRPC
    // carries the same settings as one JSON object.
    let got = api.ok(200, "GET", &format!("{base}/local"), None);
    let over_grpc = api
        .grpc
        .run(
            "GetIdentitySource",
            api.sources()
                .get_identity_source(proto::GetIdentitySourceRequest {
                    tenant: "platform".to_owned(),
                    name: "local".to_owned(),
                }),
        )
        .expect("the source over gRPC");
    let source = over_grpc.identity_source.expect("a source");
    assert_eq!(got["identity_source"]["kind"], "x509");
    assert_eq!(got["identity_source"]["type"], "administration");
    assert_eq!(got["identity_source"]["kind"], source.kind.as_str());
    assert_eq!(got["identity_source"]["state"], source.state.as_str());
    let mut flattened = got["identity_source"].clone();
    for member in ["name", "kind", "type", "state"] {
        flattened.as_object_mut().expect("an object").remove(member);
    }
    let settings: Value = serde_json::from_str(&source.settings_json).expect("JSON settings");
    assert_eq!(flattened, settings);
    assert!(settings["anchor"]["pem"].is_string(), "{settings}");
    assert_eq!(got["revision"], over_grpc.revision);

    // The export `apply` reads back, of one type of `platform`'s sources, the same over both.
    let exported = api.ok(
        200,
        "GET",
        &format!("{base}:export?type=administration"),
        None,
    );
    let over_grpc = api
        .grpc
        .run(
            "ExportIdentitySources",
            api.sources()
                .export_identity_sources(proto::ExportIdentitySourcesRequest {
                    tenant: "platform".to_owned(),
                    r#type: "administration".to_owned(),
                }),
        )
        .expect("the export over gRPC");
    assert_eq!(exported["version"], 1);
    assert_eq!(exported["version"], over_grpc.version);
    assert_eq!(exported["tenant"], over_grpc.tenant.as_str());
    assert_eq!(exported["type"], "administration");
    assert_eq!(over_grpc.r#type.as_deref(), Some("administration"));
    assert_eq!(
        names(&exported["identity_sources"], "name"),
        over_grpc
            .identity_sources
            .iter()
            .map(|source| source.name.clone())
            .collect::<Vec<_>>()
    );

    // `-` lists every tenant the caller manages; no tenant names nothing and is refused.
    let every = api.ok(200, "GET", "/authority/v1/tenants/-/identity-sources", None);
    let over_grpc = api
        .grpc
        .run(
            "ListIdentitySources",
            api.sources()
                .list_identity_sources(proto::ListIdentitySourcesRequest {
                    tenant: "-".to_owned(),
                    ..Default::default()
                }),
        )
        .expect("every tenant's sources over gRPC");
    assert_eq!(
        names(&every["identity_sources"], "tenant"),
        over_grpc
            .identity_sources
            .iter()
            .map(|source| source.tenant.clone())
            .collect::<Vec<_>>()
    );
    let refused = api
        .grpc
        .run(
            "ListIdentitySources",
            api.sources()
                .list_identity_sources(proto::ListIdentitySourcesRequest::default()),
        )
        .expect_err("no tenant named");
    assert_eq!(refused.code(), tonic::Code::InvalidArgument, "{refused:?}");
    assert!(
        refused.message().contains("`-` every tenant"),
        "{refused:?}"
    );
}

#[test]
fn identities_and_assignments_answer_the_same_over_both() {
    let running = start("identities");
    let api = Api::of(&running);
    let base = "/authority/v1/tenants/platform/identities";

    // Created over REST: the identity, never a credential.
    let created = api.ok(
        201,
        "POST",
        base,
        Some(json!({
            "name": "billing",
            "type": "application",
            "description": "the billing pipeline",
            "sources": ["local"],
            "subject": BILLING,
        })),
    );
    let identity = &created["identity"];
    assert_eq!(identity["identifier"], BILLING, "{created}");
    assert_eq!(identity["state"], "active");
    assert_eq!(created["answer"]["state"], "committed");
    let members: Vec<&str> = created
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(members, ["answer", "identity"], "no credential: {created}");

    // Read over gRPC: the same identity.
    let got = api
        .grpc
        .run(
            "GetIdentity",
            api.identities().get_identity(proto::GetIdentityRequest {
                tenant: "platform".to_owned(),
                name: "billing".to_owned(),
            }),
        )
        .expect("the identity over gRPC")
        .identity
        .expect("an identity");
    assert_eq!(got.identifier, BILLING);
    assert_eq!(got.subject.as_deref(), Some(BILLING));
    assert_eq!(got.sources, ["local"]);
    assert_eq!(got.description, "the billing pipeline");
    assert_eq!(identity["revision"], got.revision);

    // Attached over gRPC, listed over REST: one assignment, its id the same.
    let attached = api
        .grpc
        .run(
            "AttachPermission",
            api.identities()
                .attach_permission(proto::AttachPermissionRequest {
                    tenant: "platform".to_owned(),
                    name: "billing".to_owned(),
                    resource: CONTROL_PLANE.to_owned(),
                    assignments: vec![
                        "ledger-reader@plane/control/tenant/platform/profile/native/*".to_owned(),
                    ],
                    ..Default::default()
                }),
        )
        .expect("attached over gRPC");
    assert_eq!(attached.assignments.len(), 1, "{attached:?}");
    assert!(
        attached.operations.contains(&"catalog.read".to_owned()),
        "{attached:?}"
    );
    let id = attached.assignments[0].id.clone();
    let listed = api.ok(200, "GET", &format!("{base}/billing/permissions"), None);
    assert_eq!(
        listed["permissions"][0]["resource"], CONTROL_PLANE,
        "{listed}"
    );
    assert_eq!(
        listed["permissions"][0]["assignments"][0]["id"],
        id.as_str()
    );
    assert_eq!(
        listed["permissions"][0]["assignments"][0]["assignment"],
        "ledger-reader@plane/control/tenant/platform/profile/native/*"
    );

    // Explained over both: the same destination, assignments and elements.
    let explained = api.ok(
        200,
        "GET",
        &format!("{base}/billing:explain?resource={CONTROL_PLANE}"),
        None,
    );
    let over_grpc = api
        .grpc
        .run(
            "ExplainIdentity",
            api.identities()
                .explain_identity(proto::ExplainIdentityRequest {
                    tenant: "platform".to_owned(),
                    name: "billing".to_owned(),
                    resource: CONTROL_PLANE.to_owned(),
                }),
        )
        .expect("explained over gRPC");
    assert_eq!(explained["destination"], CONTROL_PLANE, "{explained}");
    assert_eq!(explained["destination"], over_grpc.destination.as_str());
    assert_eq!(
        names(&explained["authorization_details"], "selector"),
        over_grpc
            .authorization_details
            .iter()
            .map(|detail| detail.selector.clone())
            .collect::<Vec<_>>()
    );

    // Listed by the identifier it covers, over both: the longest match marked.
    let by_identifier = api.ok(200, "GET", &format!("{base}?identifier={BILLING}"), None);
    let over_grpc = api
        .grpc
        .run(
            "ListIdentities",
            api.identities()
                .list_identities(proto::ListIdentitiesRequest {
                    tenant: "platform".to_owned(),
                    identifier: BILLING.to_owned(),
                    ..Default::default()
                }),
        )
        .expect("listed over gRPC");
    let summary = &by_identifier["tenants"][0]["identities"][0];
    assert_eq!(summary["name"], "billing", "{by_identifier}");
    assert_eq!(summary["longest_match"], true);
    assert_eq!(summary["assignments"], 1);
    let first = &over_grpc.tenants[0].identities[0];
    assert_eq!(
        (first.name.as_str(), first.longest_match, first.assignments),
        ("billing", true, 1)
    );

    // Suspended over gRPC, resumed over REST, each read over the other.
    api.grpc
        .run(
            "SuspendIdentity",
            api.identities()
                .suspend_identity(proto::IdentityStateRequest {
                    tenant: "platform".to_owned(),
                    name: "billing".to_owned(),
                    ..Default::default()
                }),
        )
        .expect("suspended over gRPC");
    assert_eq!(
        api.ok(200, "GET", &format!("{base}/billing"), None)["state"],
        "suspended"
    );
    let resumed = api.ok(
        200,
        "POST",
        &format!("{base}/billing:resume"),
        Some(json!({})),
    );
    assert_eq!(resumed["identity"]["state"], "active", "{resumed}");
    // An action that is no identity's is refused, never taken for a name.
    let (status, refused) = api.rest("POST", &format!("{base}/billing:archive"), Some(json!({})));
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["code"], "invalid_argument", "{refused}");

    // The export, the same over both, with the assignment.
    let exported = api.ok(200, "GET", &format!("{base}:export"), None);
    let over_grpc = api
        .grpc
        .run(
            "ExportIdentities",
            api.identities()
                .export_identities(proto::ExportIdentitiesRequest {
                    tenant: "platform".to_owned(),
                }),
        )
        .expect("exported over gRPC");
    assert_eq!(
        names(&exported["identities"], "name"),
        over_grpc
            .identities
            .iter()
            .map(|identity| identity.name.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        exported["revision"],
        over_grpc.revision.expect("a revision")
    );

    // Updated over gRPC, read over REST.
    let updated = api
        .grpc
        .run(
            "UpdateIdentity",
            api.identities()
                .update_identity(proto::UpdateIdentityRequest {
                    tenant: "platform".to_owned(),
                    name: "billing".to_owned(),
                    description: Some("the nightly billing pipeline".to_owned()),
                    ..Default::default()
                }),
        )
        .expect("updated over gRPC");
    assert_eq!(
        updated.identity.expect("an identity").description,
        "the nightly billing pipeline"
    );
    assert_eq!(
        api.ok(200, "GET", &format!("{base}/billing"), None)["description"],
        "the nightly billing pipeline"
    );

    // The export applied back over gRPC as a dry run: nothing applied, nothing changed.
    let dry = api
        .grpc
        .run(
            "ApplyIdentities",
            api.identities()
                .apply_identities(proto::ApplyIdentitiesRequest {
                    tenant: "platform".to_owned(),
                    document: Some(
                        api.grpc
                            .run(
                                "ExportIdentities",
                                api.identities().export_identities(
                                    proto::ExportIdentitiesRequest {
                                        tenant: "platform".to_owned(),
                                    },
                                ),
                            )
                            .expect("exported over gRPC"),
                    ),
                    dry_run: true,
                    ..Default::default()
                }),
        )
        .expect("applied over gRPC");
    assert_eq!(dry.answer.expect("an answer").state, "dry_run");
    assert!(dry.changes.is_empty(), "{:?}", dry.changes);

    // A second destination attached over REST, detached whole over gRPC by its resource.
    let data_planes = "permguard://cluster.local/global/local-region/platform/data-plane/";
    let attached = api.ok(
        200,
        "POST",
        &format!("{base}/billing/permissions"),
        Some(json!({
            "resource": data_planes,
            "assignments": ["evaluator@plane/data/tenant/platform/profile/native/*"],
        })),
    );
    assert_eq!(attached["resource"], data_planes, "{attached}");
    api.grpc
        .run(
            "DetachPermission",
            api.identities()
                .detach_permission(proto::DetachPermissionRequest {
                    tenant: "platform".to_owned(),
                    name: "billing".to_owned(),
                    resource: Some(data_planes.to_owned()),
                    ..Default::default()
                }),
        )
        .expect("detached over gRPC");
    let held = api.ok(200, "GET", &format!("{base}/billing/permissions"), None);
    assert_eq!(
        names(&held["permissions"], "resource"),
        [CONTROL_PLANE],
        "{held}"
    );

    // Detached over REST by its id, then read over gRPC: nothing held.
    let detached = api.ok(
        200,
        "DELETE",
        &format!("{base}/billing/permissions/{id}"),
        None,
    );
    assert_eq!(detached["answer"]["state"], "committed", "{detached}");
    let left = api
        .grpc
        .run(
            "ListAssignments",
            api.identities()
                .list_assignments(proto::ListAssignmentsRequest {
                    tenant: "platform".to_owned(),
                    name: "billing".to_owned(),
                }),
        )
        .expect("the assignments over gRPC");
    assert!(left.permissions.is_empty(), "{left:?}");

    // Deleted over REST, then gone over gRPC.
    api.ok(200, "DELETE", &format!("{base}/billing"), None);
    let gone = api
        .grpc
        .run(
            "GetIdentity",
            api.identities().get_identity(proto::GetIdentityRequest {
                tenant: "platform".to_owned(),
                name: "billing".to_owned(),
            }),
        )
        .expect_err("deleted");
    assert_eq!(gone.code(), tonic::Code::NotFound, "{gone:?}");
}

#[test]
fn permissions_and_tokens_answer_the_same_over_both() {
    let running = start("permissions");
    let api = Api::of(&running);

    let listed = api.ok(200, "GET", "/authority/v1/permissions", None);
    let over_grpc = api
        .grpc
        .run(
            "ListPermissions",
            api.permissions()
                .list_permissions(proto::ListPermissionsRequest::default()),
        )
        .expect("the catalogue over gRPC");
    assert_eq!(listed["version"], over_grpc.version.as_str());
    assert_eq!(
        names(&listed["permissions"], "name"),
        over_grpc
            .permissions
            .iter()
            .map(|permission| permission.name.clone())
            .collect::<Vec<_>>()
    );
    let reader = api.ok(200, "GET", "/authority/v1/permissions/ledger-reader", None);
    let over_grpc = api
        .grpc
        .run(
            "GetPermission",
            api.permissions()
                .get_permission(proto::GetPermissionRequest {
                    name: "ledger-reader".to_owned(),
                }),
        )
        .expect("a permission over gRPC")
        .permission
        .expect("a permission");
    assert_eq!(reader["class"], "zone");
    assert_eq!(reader["class"], over_grpc.class.as_str());
    assert_eq!(reader["operations"], json!(over_grpc.operations));
    let holders = api.ok(
        200,
        "GET",
        "/authority/v1/permissions/authority-admin/holders",
        None,
    );
    let over_grpc = api
        .grpc
        .run(
            "ListHolders",
            api.permissions().list_holders(proto::ListHoldersRequest {
                name: "authority-admin".to_owned(),
                ..Default::default()
            }),
        )
        .expect("the holders over gRPC");
    assert!(
        names(&holders["holders"], "name").contains(&"administrator".to_owned()),
        "{holders}"
    );
    assert_eq!(
        names(&holders["holders"], "name"),
        over_grpc
            .holders
            .iter()
            .map(|holder| holder.name.clone())
            .collect::<Vec<_>>()
    );

    // The administrator's tokens, under its identity, over both: each named by the source that
    // proved it, `<tenant>/<name>`, as the token record keeps it.
    let path = "/authority/v1/tenants/platform/identities/administrator/tokens";
    let mine = api.ok(200, "GET", path, None);
    let over_grpc = api
        .grpc
        .run(
            "ListIdentityTokens",
            api.identities()
                .list_identity_tokens(proto::ListIdentityTokensRequest {
                    tenant: "platform".to_owned(),
                    name: "administrator".to_owned(),
                    ..Default::default()
                }),
        )
        .expect("the tokens over gRPC");
    let jtis = names(&mine["tokens"], "jti");
    assert!(!jtis.is_empty(), "{mine}");
    assert_eq!(
        mine["tokens"][0]["identity_source"], "platform/local",
        "{mine}"
    );
    assert!(
        over_grpc
            .tokens
            .iter()
            .all(|token| token.identity_source == "platform/local"),
        "{over_grpc:?}"
    );
    for jti in &jtis {
        assert!(
            over_grpc.tokens.iter().any(|token| &token.jti == jti),
            "{jti} over both"
        );
    }

    // A developer's token, revoked with `:revoke`, is listed `invalid` over gRPC.
    let tls_dir = running.dir.join("tls");
    let developer = permguard_client::authority::client(
        &format!("https://localhost:{}", running.port),
        &TlsOptions {
            ca_file: Some(tls_dir.join("ca.pem")),
            cert_file: Some(tls_dir.join("developer.pem")),
            key_file: Some(tls_dir.join("developer.key")),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("the developer's client")
    .issue_token(&permguard_client::authority::TokenAsk {
        client_id: format!("{POOL}/identity/developer"),
        resource: Some(CONTROL_PLANE.to_owned()),
        ..permguard_client::authority::TokenAsk::default()
    })
    .unwrap_or_else(|failure| panic!("the developer's token: {}", failure.detail));
    let jti =
        permguard_host_core::token::claims_of(&developer.access_token).expect("the claims")["jti"]
            .as_str()
            .expect("a jti")
            .to_owned();
    let revoked = api.ok(
        200,
        "POST",
        &format!("/authority/v1/tokens/{jti}:revoke"),
        Some(json!({})),
    );
    assert_eq!(revoked["token"]["status"], "invalid", "{revoked}");
    let every = api
        .grpc
        .run(
            "ListTokens",
            api.tokens().list_tokens(proto::ListTokensRequest {
                status: "invalid".to_owned(),
                ..Default::default()
            }),
        )
        .expect("the tokens over gRPC");
    assert!(
        every.tokens.iter().any(|token| token.jti == jti),
        "{every:?}"
    );
}

#[test]
fn every_route_of_before_is_gone() {
    let running = start("before");
    let api = Api::of(&running);
    for (method, path) in [
        ("GET", "/authority/v1/attestations"),
        ("GET", "/authority/v1/attestations:export"),
        ("GET", "/authority/v1/authorities"),
        ("GET", "/authority/v1/service-accounts"),
        ("GET", "/authority/v1/tenants/platform/service-accounts"),
        (
            "GET",
            "/authority/v1/tenants/platform/service-accounts/administrator/tokens",
        ),
        ("GET", "/authority/v1/rights"),
        ("GET", "/authority/v1/rights/entry?identifier=x"),
        (
            "GET",
            "/authority/v1/rights/explain?identifier=x&resource=y",
        ),
        ("GET", "/authority/v1/roles"),
        ("GET", "/authority/v1/roles/ledger-reader"),
        (
            "POST",
            "/authority/v1/tokens/0198f2aa-0000-7000-8000-000000000001/revoke",
        ),
    ] {
        let (status, body) = api.rest(method, path, (method == "POST").then(|| json!({})));
        assert_eq!(status, 404, "{method} {path}: {body}");
    }
    for rpc in [
        "/permguard.authority.v1.AttestationService/ListAuthorities",
        "/permguard.authority.v1.ServiceAccountService/ListServiceAccounts",
        "/permguard.authority.v1.RightsService/ListRights",
        "/permguard.authority.v1.RolesService/ListRoles",
        "/permguard.authority.v1.TokenService/GetAuthorities",
    ] {
        let mut grpc = tonic::client::Grpc::new(api.grpc.channel());
        let path = http::uri::PathAndQuery::from_static(rpc);
        let refused = api
            .grpc
            .run(rpc, async move {
                grpc.ready()
                    .await
                    .map_err(|error| tonic::Status::unknown(error.to_string()))?;
                grpc.unary(
                    tonic::Request::new(()),
                    path,
                    tonic_prost::ProstCodec::<(), ()>::default(),
                )
                .await
            })
            .expect_err("a service of before");
        assert_eq!(
            refused.code(),
            tonic::Code::Unimplemented,
            "{rpc}: {refused:?}"
        );
    }
}

#[test]
fn a_tenant_s_identity_source_changes_the_same_over_both() {
    let running = start("source-changes");
    let api = Api::of(&running);
    let base = "/authority/v1/tenants/platform/identity-sources";

    // The development CA is the platform's source `local`: no other source registers it, `409`
    // naming the setting and nothing of the source that holds it (One CA, one source).
    let development =
        std::fs::read_to_string(running.dir.join("tls").join("ca.pem")).expect("the CA");
    let (status, refused) = api.rest(
        "POST",
        base,
        Some(json!({ "identity_source": { "name": "app-ca", "type": "application", "kind": "x509", "anchor": { "pem": development } } })),
    );
    assert_eq!(status, 409, "{refused}");
    assert_eq!(refused["code"], "conflict", "{refused}");
    assert_eq!(
        refused["message"],
        "`app-ca`: another source already holds its `anchor`: a CA certificate, a trust domain \
         and an issuer with its audience each belong to one source of one tenant",
        "{refused}"
    );

    // The tenant's own CA.
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "application CA");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let ca = params.self_signed(&key).expect("self-signed").pem();

    // Registered over REST in the tenant `platform`, of type `application`: `201`, the source as
    // written.
    let created = api.ok(
        201,
        "POST",
        base,
        Some(json!({ "identity_source": { "name": "app-ca", "type": "application", "kind": "x509", "anchor": { "pem": ca } } })),
    );
    assert_eq!(created["identity_source"]["name"], "app-ca", "{created}");
    assert_eq!(created["identity_source"]["state"], "active");
    assert_eq!(created["answer"]["state"], "committed");
    let action = |name: &str| proto::IdentitySourceActionRequest {
        tenant: "platform".to_owned(),
        name: name.to_owned(),
        ..Default::default()
    };

    // Disabled over gRPC, read over REST; enabled over REST, read over gRPC.
    let disabled = api
        .grpc
        .run(
            "DisableIdentitySource",
            api.sources().disable_identity_source(action("app-ca")),
        )
        .expect("disabled over gRPC");
    assert_eq!(
        disabled.identity_source.expect("a source").state,
        "disabled"
    );
    assert_eq!(
        api.ok(200, "GET", &format!("{base}/app-ca"), None)["identity_source"]["state"],
        "disabled"
    );
    api.ok(
        200,
        "POST",
        &format!("{base}/app-ca:enable"),
        Some(json!({})),
    );
    let got = api
        .grpc
        .run(
            "GetIdentitySource",
            api.sources()
                .get_identity_source(proto::GetIdentitySourceRequest {
                    tenant: "platform".to_owned(),
                    name: "app-ca".to_owned(),
                }),
        )
        .expect("the source over gRPC");
    assert_eq!(got.identity_source.expect("a source").state, "active");

    // A verb a source has not is refused, never read as a name.
    let (status, refused) = api.rest("POST", &format!("{base}/app-ca:suspend"), Some(json!({})));
    assert_eq!(status, 400, "{refused}");
    assert_eq!(refused["code"], "invalid_argument", "{refused}");

    // Retired over gRPC, then deleted over REST: its name kept by its tenant.
    api.grpc
        .run(
            "RetireIdentitySource",
            api.sources().retire_identity_source(action("app-ca")),
        )
        .expect("retired over gRPC");
    let deleted = api.ok(200, "DELETE", &format!("{base}/app-ca"), None);
    assert_eq!(deleted["name"], "app-ca", "{deleted}");
    assert_eq!(deleted["answer"]["state"], "committed");
}

/// SEC-072 on a running Authority Plane: a source whose CRLs' addresses the egress rules refuse,
/// one written as an address and one a name resolving to loopback, keeps each failed fetch,
/// `fetch_failed` with its address, why and since when, which `GET` and `GetIdentitySource`
/// answer the same, and `permguard_authority_fetch_failures_total` counts it by its material on
/// the Host's `/metrics`. Its reason, and the answer of a create whose JWKS a name resolving to
/// loopback refuses, never name the address the name resolved to.
#[test]
fn a_failed_fetch_is_shown_the_same_over_both_and_counted() {
    const CRL: &str = "https://127.0.0.1:9/application.crl";
    const BY_NAME: &str = "https://localhost:9/application.crl";
    const KEYS: &str = "https://localhost:9/keys";
    const REFUSED: &str =
        "refused by the egress rules: an address of its host is not one they admit";
    let running = start("fetch-failed");
    let api = Api::of(&running);
    let base = "/authority/v1/tenants/platform/identity-sources";
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "application CA");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let ca = params.self_signed(&key).expect("self-signed").pem();
    api.ok(
        201,
        "POST",
        base,
        Some(json!({ "identity_source": {
            "name": "app-ca", "type": "application", "kind": "x509",
            "anchor": { "pem": ca }, "crl": [{ "url": CRL }, { "url": BY_NAME }],
        } })),
    );
    // A create reads its JWKS once: refused, its answer says why, by the address it names.
    let created = api.ok(
        201,
        "POST",
        base,
        Some(json!({ "identity_source": {
            "name": "corp-idp", "type": "application", "kind": "oidc",
            "issuer": "https://idp.acme.example",
            "audience": "https://authority-plane.acme.example/authority/v1/token",
            "jwks": { "url": KEYS }, "algorithms": ["ES256"],
            "map": [{ "subject": "{name}", "permguard": format!("{POOL}/workload/{{name}}") }],
        } })),
    );
    assert_eq!(
        created["jwks"]["not_fetched"],
        format!("{KEYS}: {REFUSED}"),
        "{created}"
    );

    // The fetcher reads the CRL within a second of the change; the egress rules refuse a loopback
    // address, and the source keeps why.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let got = loop {
        let got = api.ok(200, "GET", &format!("{base}/app-ca"), None);
        if got["fetch_failed"]
            .as_array()
            .is_some_and(|failed| failed.len() == 2)
        {
            break got;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the failed fetch was never kept: {got}"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    // By their address: the address written as one first.
    let failed = &got["fetch_failed"];
    assert_eq!(
        (failed[0]["url"].as_str(), failed[1]["url"].as_str()),
        (Some(CRL), Some(BY_NAME)),
        "{got}"
    );
    let by_name = failed[1]["reason"].as_str().expect("a reason");
    assert_eq!(by_name, format!("{BY_NAME}: {REFUSED}"));
    assert!(
        !by_name.contains("127.0.0.1") && !by_name.contains("::1"),
        "{by_name}"
    );
    let reason = failed[0]["reason"].as_str().expect("a reason");
    assert_eq!(reason, format!("{CRL}: {REFUSED}"));
    let over_grpc = api
        .grpc
        .run(
            "GetIdentitySource",
            api.sources()
                .get_identity_source(proto::GetIdentitySourceRequest {
                    tenant: "platform".to_owned(),
                    name: "app-ca".to_owned(),
                }),
        )
        .expect("the source over gRPC");
    assert_eq!(
        over_grpc
            .fetch_failed
            .iter()
            .map(|failed| (failed.url.as_str(), failed.at, failed.reason.as_str()))
            .collect::<Vec<_>>(),
        [
            (CRL, failed[0]["at"].as_u64().expect("since when"), reason),
            (
                BY_NAME,
                failed[1]["at"].as_u64().expect("since when"),
                by_name
            )
        ]
    );
    // The client reads it the same over both, as `identity-sources get` prints it.
    for scheme in ["https", "grpcs"] {
        let read = permguard_client::authority::management(
            &format!("{scheme}://localhost:{}", running.port),
            &api.tls,
            Box::new(Silent),
        )
        .expect("the management client")
        .identity_source("platform", "app-ca")
        .unwrap_or_else(|failure| panic!("{scheme}: {failure:?}"));
        assert_eq!(
            read.fetch_failed,
            [
                permguard_authority_contract::management::FetchFailed {
                    url: CRL.to_owned(),
                    at: failed[0]["at"].as_u64().expect("since when"),
                    reason: reason.to_owned(),
                },
                permguard_authority_contract::management::FetchFailed {
                    url: BY_NAME.to_owned(),
                    at: failed[1]["at"].as_u64().expect("since when"),
                    reason: by_name.to_owned(),
                }
            ],
            "{scheme}"
        );
    }

    let metrics = support::http::exchange(
        "GET",
        &format!("http://127.0.0.1:{}/metrics", running.host),
        &[],
        None,
        None,
    )
    .expect("the Host's metrics");
    assert_eq!(metrics.status, 200, "{}", metrics.body);
    let counted = metrics
        .body
        .lines()
        .find(|line| {
            line.starts_with("permguard_authority_fetch_failures_total{")
                && line.contains("material=\"crl\"")
        })
        .unwrap_or_else(|| panic!("the failure is counted: {}", metrics.body));
    let count: f64 = counted
        .rsplit(' ')
        .next()
        .and_then(|value| value.parse().ok())
        .expect("a count");
    assert!(count >= 1.0, "{counted}");
}

/// Its own identity (Identities and permissions; CLI `whoami`): `GET …/identities:whoami` and
/// `IdentityService/Whoami` answer the same, the identity that applies to the caller explained
/// toward a destination, the Authority Plane when left out; a caller whose permissions give it
/// nothing toward the Authority Plane reads its own with the token that reads only it, and nothing
/// else, not even the same identity by its name.
#[test]
fn a_caller_reads_its_own_identity_the_same_over_both() {
    let running = start("whoami");
    let api = Api::of(&running);
    let own = api.ok(
        200,
        "GET",
        "/authority/v1/tenants/platform/identities:whoami",
        None,
    );
    assert_eq!(own["identity"], "administrator", "{own}");
    assert_eq!(own["destination"], AUTHORITY_PLANE, "{own}");
    let over_grpc = api
        .grpc
        .run(
            "Whoami",
            api.identities().whoami(proto::WhoamiRequest {
                tenant: "platform".to_owned(),
                resource: String::new(),
            }),
        )
        .expect("its own identity over gRPC");
    assert_eq!(own["identifier"], over_grpc.identifier.as_str());
    assert_eq!(own["permissions"], json!(over_grpc.permissions));

    // The developer's permissions give it nothing toward the Authority Plane: its token there
    // reads only itself.
    let developer = Api::as_identity(&running, "developer");
    let path = "/authority/v1/tenants/platform/identities:whoami";
    let here = developer.ok(200, "GET", path, None);
    assert_eq!(here["identity"], "developer", "{here}");
    assert_eq!(here["authorization_details"], json!([]), "{here}");
    let toward = format!("{path}?resource={}", CONTROL_PLANE.replace(':', "%3A"));
    let there = developer.ok(200, "GET", &toward, None);
    assert_eq!(
        there["destination"], "permguard://cluster.local/global/",
        "{there}"
    );
    assert!(
        there["authorization_details"][0]["actions"]
            .as_array()
            .expect("a list")
            .contains(&json!("catalog.read")),
        "{there}"
    );
    let over_grpc = developer
        .grpc
        .run(
            "Whoami",
            developer.identities().whoami(proto::WhoamiRequest {
                tenant: "platform".to_owned(),
                resource: CONTROL_PLANE.to_owned(),
            }),
        )
        .expect("its own identity over gRPC");
    assert_eq!(there["destination"], over_grpc.destination.as_str());
    assert_eq!(there["permissions"], json!(over_grpc.permissions));
    // Under another tenant, an Account ID, nothing is read: Community's tenant directory holds
    // `platform` alone, so every Account ID is `tenant_unknown`. By its name it is read under
    // `identities.read` alone, which it does not hold.
    let (status, refused) = developer.rest(
        "GET",
        "/authority/v1/tenants/1048293746102008/identities:whoami",
        None,
    );
    assert_eq!(
        (status, refused["code"].as_str()),
        (400, Some("tenant_unknown")),
        "{refused}"
    );
    let (status, refused) = developer.rest(
        "GET",
        "/authority/v1/tenants/platform/identities/developer",
        None,
    );
    assert_eq!(status, 403, "{refused}");
    let denied = developer
        .grpc
        .run(
            "GetIdentity",
            developer
                .identities()
                .get_identity(proto::GetIdentityRequest {
                    tenant: "platform".to_owned(),
                    name: "developer".to_owned(),
                }),
        )
        .expect_err("refused over gRPC");
    assert_eq!(denied.code(), tonic::Code::PermissionDenied, "{denied:?}");
}

/// The client's management level against the routes and services served (D10, ARCH-004): each
/// of its calls reaches what the Authority Plane serves, over REST and over gRPC, and its views
/// read every answer.
#[test]
fn the_client_s_calls_are_the_served_routes_over_both() {
    use permguard_authority_contract::management::{Attach, IdentityUpdate, NewIdentity};
    use permguard_client::authority::{ApplyTerms, Detached, IdentityFilter, Removal};

    let running = start("client");
    let api = Api::of(&running);
    for (transport, scheme) in [("rest", "https"), ("grpc", "grpcs")] {
        let management = permguard_client::authority::management(
            &format!("{scheme}://localhost:{}", running.port),
            &api.tls,
            Box::new(Silent),
        )
        .expect("the management client");
        let key = |step: &str| format!("client-{transport}-{step}");

        // Identity Sources: listed for every tenant, read, exported and applied as exported.
        let listed = management
            .identity_sources("-", None, None)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert!(
            listed
                .identity_sources
                .iter()
                .any(|source| source.tenant == "platform"),
            "{transport}: {listed:?}"
        );
        let local = management
            .identity_source("platform", "local")
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert_eq!(local.identity_source.kind, "x509", "{transport}");
        let sources = management
            .export_identity_sources("platform", Some("administration"))
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        management
            .apply_identity_sources(
                &key("sources"),
                &sources,
                &ApplyTerms {
                    dry_run: true,
                    ..ApplyTerms::default()
                },
            )
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));

        // An identity: created, read, updated, suspended and resumed, explained, given an
        // assignment and losing it, exported and applied, deleted.
        let name = format!("billing-{transport}");
        let subject = format!("{BILLING}-{transport}");
        let created = management
            .create_identity(
                &key("create"),
                "platform",
                &NewIdentity {
                    name: name.clone(),
                    r#type: Some("application".to_owned()),
                    description: "the billing pipeline".to_owned(),
                    sources: vec!["local".to_owned()],
                    subject: Some(subject.clone()),
                    identifier: None,
                },
            )
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert_eq!(created.identity.identifier, subject, "{transport}");
        let found = management
            .identities(
                "-",
                &IdentityFilter {
                    identifier: Some(subject.clone()),
                    source: None,
                },
                None,
            )
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert!(
            found
                .tenants
                .iter()
                .flat_map(|tenant| &tenant.identities)
                .any(|identity| identity.name == name && identity.longest_match),
            "{transport}: {found:?}"
        );
        management
            .identity("platform", &name)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        management
            .update_identity(
                &key("update"),
                "platform",
                &name,
                &IdentityUpdate {
                    description: Some("the nightly billing pipeline".to_owned()),
                    ..IdentityUpdate::default()
                },
            )
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        for (step, suspended) in [("suspend", true), ("resume", false)] {
            let changed = management
                .set_identity_suspended(&key(step), "platform", &name, suspended, None)
                .unwrap_or_else(|failure| panic!("{transport} {step}: {failure:?}"));
            assert_eq!(
                changed.identity.state,
                if suspended { "suspended" } else { "active" },
                "{transport}"
            );
        }
        let attached = management
            .attach_permission(
                &key("attach"),
                "platform",
                &name,
                &Attach {
                    resource: CONTROL_PLANE.to_owned(),
                    assignments: vec![
                        "ledger-reader@plane/control/tenant/platform/profile/native/*".to_owned(),
                    ],
                    ..Attach::default()
                },
            )
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert_eq!(attached.assignments.len(), 1, "{transport}: {attached:?}");
        let explained = management
            .explain_identity("platform", &name, CONTROL_PLANE)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert_eq!(explained.destination, CONTROL_PLANE, "{transport}");
        let held = management
            .assignments("platform", &name)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert_eq!(held.permissions.len(), 1, "{transport}: {held:?}");
        management
            .detach_permission(
                &key("detach"),
                "platform",
                &name,
                &Detached::Destination(CONTROL_PLANE.to_owned()),
                Removal::default(),
            )
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        let identities = management
            .export_identities("platform")
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        management
            .apply_identities(
                &key("identities"),
                &identities,
                &ApplyTerms {
                    dry_run: true,
                    ..ApplyTerms::default()
                },
            )
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        management
            .delete_identity(&key("delete"), "platform", &name, Removal::default())
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));

        // The catalogue, its holders, the tokens, and the caller's own identity.
        let catalogue = management
            .permissions(None)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert!(!catalogue.permissions.is_empty(), "{transport}");
        management
            .permission("ledger-reader")
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        let holders = management
            .holders("authority-admin", Some("platform"), None)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert!(
            holders
                .holders
                .iter()
                .any(|holder| holder.name == "administrator"),
            "{transport}: {holders:?}"
        );
        let mine = management
            .identity_tokens("platform", "administrator", Some("valid"), None)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert!(!mine.tokens.is_empty(), "{transport}");
        management
            .tokens(Some("valid"), None)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        let own = management
            .whoami("platform", None)
            .unwrap_or_else(|failure| panic!("{transport}: {failure:?}"));
        assert_eq!(own.identity, "administrator", "{transport}");
    }
}
