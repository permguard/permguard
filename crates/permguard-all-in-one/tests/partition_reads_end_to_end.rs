// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The reads of a partition and the Operations API's destinations, through the CLI and over both
//! protocols, against what two Hosts actually shipped and reported (`req1-iam-community.md` Audit
//! reads, Inventory reads, APIs; CL CLI: `audit`, `inventory`, `host … --host`, `--space`,
//! `host members grants`).
//!
//! The first Host runs the Platform, Authority, Audit, Inventory Plane, the Control Plane
//! `billing` and its Data Plane `billing-dp-01`; the second, under the same local authority, the Control Plane `payments`. Both ship
//! their trails to the Audit Plane and report to the Inventory Plane every second, which counts a
//! Host `stale` after three seconds without a contact and `dead` after six. Then:
//!
//! 1. `audit trails`, `records`, `export`, `query` and `hosts` read the trails shipped, by tenant,
//!    `administration` included, a page at a time; the same routes over gRPC answer the same; a
//!    principal whose scopes hold `application` alone is refused `administration`'s;
//! 2. `inventory show`, `--tenant` and `host` read the Hosts' reports; the same over gRPC; a
//!    token without `inventory.read` is refused on both;
//! 3. the second Host stops: it reads `stale`, then `dead`, at both Planes, over both protocols;
//! 4. the Operations API of the first Host takes a token for the Host on `--host` commands and for
//!    the space on `--space` ones, each asked for that destination;
//! 5. a grant's `get`, `suspend`, `resume`, its limits and a grant under it (`--parent`).

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use std::path::Path;
use std::sync::Arc;

use permguard_client::credentials::CredentialFiles;
use permguard_client::grpc::GrpcChannel;
use permguard_client::narrate::Silent;
use permguard_client::tls::{ServerTrusted, TlsOptions};
use permguard_client::token_source::{AuthorityPlane, Credentials, Renewal, TokenSource};
use permguard_contracts::audit::v1 as audit_pb;
use permguard_contracts::inventory::v1 as inventory_pb;
use permguard_core::identifier::Identifier;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};

use support::hosts::{self, ADMINISTRATOR, AUTHORITY, Answered, Cli, PREFIX, Scratch};

const AUDIT_PLANE: &str = "permguard://localhost/global/local/audit-plane";
const INVENTORY_PLANE: &str = "permguard://localhost/global/local/inventory-plane";
const BILLING: &str = "permguard://localhost/global/local/control-plane/billing";
const PAYMENTS: &str = "permguard://localhost/global/local/control-plane/payments";
const DATA_PLANE: &str = "permguard://localhost/global/local/data-plane/billing-dp-01";
/// The development identity of the tenant `application`: every zone role there, the Audit
/// Plane's reads of `application` among them, and nothing of `administration`.
const DEVELOPER: &str =
    "permguard://localhost/global/local/authority-plane/tenants/application/identity/developer";

/// The ports the partition listens on.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    audit: u16,
    inventory: u16,
    billing: u16,
    peer: u16,
    operations: u16,
}

/// What both Hosts ship and report every second, and how the shared Planes count a Host silent.
const PACE: &str = "audit:\n  ship_interval: 1s\n  checkpoint_interval: 2s\n  host_dead_after: 6s\n\
                    inventory:\n  report_interval: 1s\n  host_dead_after: 6s\n\
                    revocation:\n  refresh: 2s\n";

/// One listener over HTTP and gRPC on `port`, served by the credential `tls/<cert>.pem`, reached
/// as `host`.
fn listener(port: u16, cert: &str, host: &str) -> String {
    let tls = format!("tls: {{ cert: tls/{cert}.pem, key: tls/{cert}.key }}");
    format!(
        "    http: {{ enabled: true, addr: 127.0.0.1:{port}, public_url: \"https://{host}:{port}\", \
         {tls} }}\n    grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}\n"
    )
}

/// The first Host: the Platform, Authority, Audit and Inventory Planes, and `billing` with its
/// Data Plane `billing-dp-01` once `control`.
fn first_config(ports: Ports, control: bool) -> String {
    let planes = if control {
        "[platform, authority, audit, inventory, control, data]"
    } else {
        "[platform, authority, audit, inventory]"
    };
    format!(
        "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
         log:\n  level: info\n  format: json\n\
         host:\n  addr: 127.0.0.1:{host}\n\
         admin:\n  addr: 127.0.0.1:{operations}\n  \
         tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: credential }}\n\
         peer:\n  addr: 127.0.0.1:{peer}\n\
         public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
         runtime:\n  planes: {planes}\n\
         {PACE}\
         operations:\n\
         \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
         \x20 secrets: {{ provider: directory }}\n\
         \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
         {platform}\
         authorityPlane:\n  public:\n{authority}\
         auditPlane:\n  public:\n{audit}\
         inventoryPlane:\n  public:\n{inventory}\
         {billing}",
        host = hosts::free_port(),
        operations = ports.operations,
        peer = ports.peer,
        platform = support::platform(
            ports.platform,
            &format!("https://localhost:{}", ports.authority),
            &support::Shared {
                // The Audit Plane at the DNS name its credential serves, on a port of its own.
                audit: (support::SHARED.audit.0, ports.audit),
                inventory: ("inventory-plane.localhost", ports.inventory),
                peer: ports.peer,
            },
        ),
        authority = listener(ports.authority, "authority-plane", "localhost"),
        audit = listener(ports.audit, "audit-plane", "audit-plane.localhost"),
        inventory = listener(
            ports.inventory,
            "inventory-plane",
            "inventory-plane.localhost"
        ),
        billing = if control {
            format!(
                "controlPlane:\n{}dataPlane:\n{}",
                hosts::control_plane("billing", ports.billing),
                hosts::data_plane("billing-dp-01", hosts::free_port(), ports.peer, BILLING),
            )
        } else {
            String::new()
        },
    )
}

/// The second Host: the Control Plane `payments`, reading the Platform Plane at `platform`.
fn second_config(platform: u16) -> String {
    format!(
        "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
         log:\n  level: info\n  format: json\n\
         host:\n  addr: 127.0.0.1:{host}\n\
         admin:\n  addr: 127.0.0.1:{operations}\n  \
         tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: credential }}\n\
         public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
         runtime:\n  planes: [control]\n\
         {PACE}\
         operations:\n\
         \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
         \x20 secrets: {{ provider: directory }}\n\
         {platform}\
         controlPlane:\n{payments}",
        host = hosts::free_port(),
        operations = hosts::free_port(),
        platform = hosts::platform_reader(platform),
        payments = hosts::control_plane("payments", hosts::free_port()),
    )
}

/// The tokens of the credential `tls/<stem>.pem` of the first Host, asked of its Authority
/// Plane, proved under the volume's anchor.
fn source(first: &Path, ports: Ports, stem: &str) -> Arc<TokenSource> {
    Arc::new(
        TokenSource::new(
            AuthorityPlane::at(&format!("https://localhost:{}", ports.authority)),
            Credentials::Certificate(CredentialFiles::new(
                first.join(format!("tls/{stem}.pem")),
                first.join(format!("tls/{stem}.key")),
            )),
            None,
            Renewal::Cli,
            TlsOptions {
                server_trust: Some(ServerTrusted(Arc::new(UnderAnchor::new(
                    Arc::new(PlatformAnchor::read(&first.join("tls/ca.pem")).expect("the anchor")),
                    Identifier::parse(AUTHORITY).expect("an identifier"),
                )))),
                ..TlsOptions::default()
            },
        )
        .expect("a source"),
    )
}

/// The Plane `identifier` at `url` over gRPC, the credential `stem`'s token asked for it.
fn grpc(first: &Path, ports: Ports, stem: &str, url: &str, identifier: &str) -> GrpcChannel {
    GrpcChannel::connect(
        url,
        &TlsOptions {
            ca_file: Some(first.join("tls/ca.pem")),
            authorizer: Some(source(first, ports, stem).toward(Some(identifier))),
            expect_identifier: Some(identifier.to_owned()),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("a gRPC channel")
}

/// The code of a gRPC refusal, as the Planes put it in the metadata.
fn code_of(status: &tonic::Status) -> String {
    status
        .metadata()
        .get(permguard_core::GRPC_ERROR_CODE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// Each `aud` of the tokens the CLI keeps for the first Host's administrator.
fn kept_audiences(first: &Path) -> Vec<String> {
    let mut audiences = Vec::new();
    for file in std::fs::read_dir(first.join("cli/tokens"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let text = std::fs::read_to_string(file.path()).unwrap_or_default();
        for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || "-_.".contains(c))) {
            if word.starts_with("eyJ")
                && word.matches('.').count() == 2
                && let Some(claims) = permguard_host::authz::access_tokens::claims_of(word)
                && let Some(aud) = claims["aud"].as_str()
            {
                audiences.push(aud.to_owned());
            }
        }
    }
    audiences
}

/// The state the Audit Plane, over REST through the CLI, gives the Host `host_id`.
fn audit_state(cli: &Cli, host_id: &str) -> String {
    let answered = cli.run(&["audit", "hosts", host_id]);
    answered.report["state"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// The state the Inventory Plane, over REST through the CLI, gives the Host `host_id`.
fn inventory_state(cli: &Cli, host_id: &str) -> String {
    let answered = cli.run(&["inventory", "host", host_id]);
    answered.report["state"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A grant as `grants get` prints it, or as a change answers it beside its answer.
fn viewed(answered: &Answered) -> serde_json::Value {
    answered
        .report
        .get("grant")
        .cloned()
        .unwrap_or_else(|| answered.report.clone())
}

fn ok(answered: &Answered, what: &str) {
    assert_eq!(answered.status, 0, "{what}: {}", answered.said);
}

#[cfg(unix)]
#[test]
#[ignore = "WP-07: it gives the Host and Plane identities their assignments with `authority rights set`, whose route WP-03 removed with the rights table; the identities' routes are served, the test's move onto their commands and a certificate is WP-07's"]
fn the_partition_reads_and_the_operations_api_answer_through_the_cli_and_both_protocols() {
    let scratch = Scratch::new("partition-reads");
    let (first, second) = (scratch.volume("first"), scratch.volume("second"));
    let ports = Ports {
        platform: hosts::free_port(),
        authority: hosts::free_port(),
        audit: hosts::free_port(),
        inventory: hosts::free_port(),
        billing: hosts::free_port(),
        peer: hosts::free_port(),
        operations: hosts::free_port(),
    };
    // The first start provisions the local authority; then the Control Planes' credentials, and
    // the development identity of `application`, under it.
    std::fs::write(first.join("config.yml"), first_config(ports, false)).expect("written");
    hosts::start(&first).stop();
    hosts::attest(&first, &first, "billing", BILLING);
    hosts::attest(&first, &first, "billing-dp-01", DATA_PLANE);
    hosts::attest(&first, &first, "developer", DEVELOPER);
    std::fs::write(first.join("config.yml"), first_config(ports, true)).expect("written");
    let running = hosts::start(&first);
    let cli = Cli {
        first: first.clone(),
        platform: ports.platform,
    };

    // The administrator's reads of the shared Planes, and its operations on the first Host and on
    // its spaces, each on the Plane of its destination (Rights, Effective details); the members'
    // rows are the development Authority Plane's own.
    cli.rights(ADMINISTRATOR, AUDIT_PLANE, &["auditor@plane/audit/*"]);
    cli.rights(
        ADMINISTRATOR,
        INVENTORY_PLANE,
        &["inventory-reader@plane/inventory/*"],
    );
    cli.rights(
        ADMINISTRATOR,
        &format!("{PREFIX}/host/"),
        &["operator@host"],
    );
    cli.rights(ADMINISTRATOR, DATA_PLANE, &["operator@plane/data/*"]);
    cli.rights(
        ADMINISTRATOR,
        BILLING,
        &[
            "zone-manager@plane/control/*",
            "membership-manager,operator@plane/control/*",
            "operator@plane/control",
        ],
    );

    hosts::share_authority(&first, &second);
    hosts::attest(&first, &second, "payments", PAYMENTS);
    std::fs::write(second.join("config.yml"), second_config(ports.platform)).expect("written");
    let leaving = hosts::start(&second);
    let (first_host, first_id) = hosts::host_of(&first);
    let (_, second_id) = hosts::host_of(&second);
    let logs = [first.as_path(), second.as_path()];
    hosts::wait_until(&logs, "both Hosts live at the Audit Plane", || {
        audit_state(&cli, &first_id) == "live" && audit_state(&cli, &second_id) == "live"
    });
    hosts::wait_until(&logs, "both Hosts live at the Inventory Plane", || {
        inventory_state(&cli, &first_id) == "live" && inventory_state(&cli, &second_id) == "live"
    });

    // 1. The Audit Plane's reads, through the CLI over REST.
    let trails = cli.ok(&["audit", "trails", "--tenant", "administration"]);
    let trails = trails["trails"].as_array().cloned().expect("the trails");
    let second_trail = trails
        .iter()
        .find(|trail| {
            trail["host_id"] == second_id.as_str() && trail["last_seq"].as_u64() > Some(1)
        })
        .unwrap_or_else(|| panic!("a trail of the second Host: {trails:?}"))
        .clone();
    let digest = second_trail["digest"].as_str().expect("its digest");
    assert!(
        trails
            .iter()
            .any(|trail| trail["host_id"] == first_id.as_str()),
        "the first Host's trails too: {trails:?}"
    );
    let empty = cli.ok(&[
        "audit",
        "trails",
        "--tenant",
        "0198f2aa-0000-7000-8000-0000000000b1",
    ]);
    assert!(
        empty["trails"].as_array().is_some_and(Vec::is_empty),
        "a tenant with no trail: {empty}"
    );
    let page = cli.ok(&[
        "audit",
        "records",
        "--tenant",
        "administration",
        "--trail",
        digest,
        "--limit",
        "1",
    ]);
    let first_record = page["records"][0].clone();
    assert_eq!(
        first_record["seq"], 0,
        "the trail from its first record: {page}"
    );
    let cursor = page["next_cursor"]
        .as_str()
        .expect("a next page")
        .to_owned();
    let next = cli.ok(&[
        "audit",
        "records",
        "--tenant",
        "administration",
        "--trail",
        digest,
        "--cursor",
        &cursor,
        "--limit",
        "1",
    ]);
    assert_eq!(next["records"][0]["seq"], 1, "the page after it: {next}");
    let out = scratch.0.join("trail.json");
    let exported = cli.ok(&[
        "audit",
        "export",
        "--tenant",
        "administration",
        "--trail",
        digest,
        "--out",
        out.to_str().expect("UTF-8"),
    ]);
    assert_eq!(exported["trail"], digest, "{exported}");
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out).expect("the export")).expect("JSON");
    assert_eq!(
        written["records"].as_array().map(Vec::len),
        exported["records"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok()),
        "the file holds the trail whole"
    );
    let again = cli.run(&[
        "audit",
        "export",
        "--tenant",
        "administration",
        "--trail",
        digest,
        "--out",
        out.to_str().expect("UTF-8"),
    ]);
    assert_eq!(again.status, 64, "never over a file: {}", again.said);
    let queried = cli.ok(&[
        "audit",
        "query",
        "--tenant",
        "administration",
        "--host",
        &second_id,
        "--limit",
        "5",
    ]);
    let records = queried["records"].as_array().cloned().expect("records");
    assert!(!records.is_empty(), "{queried}");
    assert!(
        records
            .iter()
            .all(|record| record["host_id"] == second_id.as_str()),
        "the second Host's alone: {queried}"
    );
    let listed = cli.ok(&["audit", "hosts"]);
    let listed: Vec<&str> = listed["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .filter_map(|host| host["host_id"].as_str())
        .collect();
    assert!(listed.contains(&first_id.as_str()) && listed.contains(&second_id.as_str()));
    // A principal of `application` reads its tenant's trails, never `administration`'s.
    let developer = cli.as_identity("developer", &["audit", "trails", "--tenant", "application"]);
    ok(&developer, "the developer reads its tenant's trails");
    let refused = cli.as_identity(
        "developer",
        &["audit", "trails", "--tenant", "administration"],
    );
    assert_eq!(refused.code, "forbidden", "{}", refused.said);

    // The same routes over gRPC: the same answers, and the same refusal.
    let audit_url = format!("grpcs://audit-plane.localhost:{}", ports.audit);
    let channel = grpc(&first, ports, "administrator", &audit_url, AUDIT_PLANE);
    let mut client = audit_pb::audit_service_client::AuditServiceClient::new(channel.channel());
    let listed = channel
        .run(
            "ListTrails",
            client.list_trails(audit_pb::ListTrailsRequest {
                tenant: "administration".to_owned(),
                ..Default::default()
            }),
        )
        .expect("the trails over gRPC");
    let digests = |trails: &[serde_json::Value]| -> std::collections::BTreeSet<String> {
        trails
            .iter()
            .filter_map(|trail| trail["digest"].as_str().map(str::to_owned))
            .collect()
    };
    let grpc_digests: std::collections::BTreeSet<String> = listed
        .trails
        .iter()
        .map(|trail| trail.digest.clone())
        .collect();
    assert!(
        digests(&trails).is_subset(&grpc_digests),
        "every trail REST listed: {grpc_digests:?}"
    );
    let page = channel
        .run(
            "ListTrailRecords",
            client.list_trail_records(audit_pb::ListTrailRecordsRequest {
                tenant: "administration".to_owned(),
                trail: digest.to_owned(),
                limit: 1,
                ..Default::default()
            }),
        )
        .expect("a page over gRPC");
    assert_eq!(page.records[0].seq, 0);
    assert_eq!(
        page.records[0].digest,
        first_record["digest"].as_str().unwrap_or_default()
    );
    assert_eq!(
        page.next_cursor, cursor,
        "the same cursor on both protocols"
    );
    let whole = channel
        .run(
            "ExportTrail",
            client.export_trail(audit_pb::ExportTrailRequest {
                tenant: "administration".to_owned(),
                trail: digest.to_owned(),
            }),
        )
        .expect("the export over gRPC");
    assert!(whole.records.len() >= written["records"].as_array().map_or(0, Vec::len));
    let queried = channel
        .run(
            "QueryRecords",
            client.query_records(audit_pb::QueryRecordsRequest {
                tenant: "administration".to_owned(),
                host_id: Some(second_id.clone()),
                limit: 5,
                ..Default::default()
            }),
        )
        .expect("the query over gRPC");
    assert!(!queried.records.is_empty());
    assert!(
        queried
            .records
            .iter()
            .all(|record| record.host_id == second_id)
    );
    let host = channel
        .run(
            "GetHost",
            client.get_host(audit_pb::GetHostRequest {
                host_id: second_id.clone(),
            }),
        )
        .expect("a Host over gRPC");
    assert_eq!(host.state, "live");
    let developer_channel = grpc(&first, ports, "developer", &audit_url, AUDIT_PLANE);
    let mut developer =
        audit_pb::audit_service_client::AuditServiceClient::new(developer_channel.channel());
    let refused = developer_channel
        .run(
            "ListTrails",
            developer.list_trails(audit_pb::ListTrailsRequest {
                tenant: "administration".to_owned(),
                ..Default::default()
            }),
        )
        .expect_err("another tenant's trails");
    assert_eq!(code_of(&refused), "forbidden", "{refused:?}");

    // 2. The Inventory Plane's reads, through the CLI over REST and over gRPC.
    let partition = cli.ok(&["inventory", "show"]);
    let text = partition.to_string();
    assert!(
        text.contains(BILLING) && text.contains(PAYMENTS),
        "{partition}"
    );
    let tenant = cli.ok(&["inventory", "show", "--tenant", "application"]);
    assert_eq!(tenant["tenant"], "application", "{tenant}");
    let reported = cli.ok(&["inventory", "host", &second_id]);
    assert_eq!(reported["state"], "live", "{reported}");
    assert!(reported.to_string().contains(PAYMENTS), "{reported}");
    let inventory_url = format!("grpcs://inventory-plane.localhost:{}", ports.inventory);
    let channel = grpc(
        &first,
        ports,
        "administrator",
        &inventory_url,
        INVENTORY_PLANE,
    );
    let mut client =
        inventory_pb::inventory_service_client::InventoryServiceClient::new(channel.channel());
    let view = channel
        .run(
            "GetHost",
            client.get_host(inventory_pb::GetHostRequest {
                host_id: second_id.clone(),
            }),
        )
        .expect("a Host over gRPC");
    assert_eq!(view.state, "live");
    let spaces: Vec<String> = view
        .report
        .as_ref()
        .map(|report| {
            report
                .spaces
                .iter()
                .map(|space| space.identifier.clone())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        spaces,
        vec![PAYMENTS.to_owned()],
        "what the second Host reported"
    );
    channel
        .run(
            "GetPartition",
            client.get_partition(inventory_pb::GetPartitionRequest { region: None }),
        )
        .expect("the partition over gRPC");
    channel
        .run(
            "GetTenant",
            client.get_tenant(inventory_pb::GetTenantRequest {
                tenant: "application".to_owned(),
            }),
        )
        .expect("a tenant over gRPC");
    // A Host's own token reports, and reads nothing: refused on both protocols.
    let host_channel = grpc(&first, ports, "host", &inventory_url, INVENTORY_PLANE);
    let mut host_client =
        inventory_pb::inventory_service_client::InventoryServiceClient::new(host_channel.channel());
    let refused = host_channel
        .run(
            "GetPartition",
            host_client.get_partition(inventory_pb::GetPartitionRequest { region: None }),
        )
        .expect_err("no inventory.read");
    assert_eq!(code_of(&refused), "forbidden", "{refused:?}");
    let rest = permguard_client::inventory::client(
        &format!("https://inventory-plane.localhost:{}", ports.inventory),
        &TlsOptions {
            ca_file: Some(first.join("tls/ca.pem")),
            authorizer: Some(source(&first, ports, "host").toward(Some(INVENTORY_PLANE))),
            ..TlsOptions::default()
        },
        Box::new(Silent),
    )
    .expect("the Inventory Plane over REST");
    let refused = rest.partition(None).expect_err("no inventory.read");
    assert_eq!(refused.reason, "forbidden", "{}", refused.detail);

    // 3. The second Host stops: `stale`, then `dead`, on both Planes and both protocols.
    leaving.stop();
    hosts::wait_until(&logs, "the second Host stale at both Planes", || {
        audit_state(&cli, &second_id) == "stale" || audit_state(&cli, &second_id) == "dead"
    });
    hosts::wait_until(&logs, "the second Host dead at both Planes", || {
        audit_state(&cli, &second_id) == "dead" && inventory_state(&cli, &second_id) == "dead"
    });
    let audit_channel = grpc(&first, ports, "administrator", &audit_url, AUDIT_PLANE);
    let mut audit_client =
        audit_pb::audit_service_client::AuditServiceClient::new(audit_channel.channel());
    let hosts_listed = audit_channel
        .run(
            "ListHosts",
            audit_client.list_hosts(audit_pb::ListHostsRequest::default()),
        )
        .expect("the Hosts over gRPC");
    let states: std::collections::BTreeMap<String, String> = hosts_listed
        .hosts
        .iter()
        .map(|host| (host.host_id.clone(), host.state.clone()))
        .collect();
    assert_eq!(states.get(&second_id).map(String::as_str), Some("dead"));
    assert_eq!(states.get(&first_id).map(String::as_str), Some("live"));
    let view = channel
        .run(
            "GetHost",
            client.get_host(inventory_pb::GetHostRequest {
                host_id: second_id.clone(),
            }),
        )
        .expect("a Host over gRPC");
    assert_eq!(view.state, "dead");

    // 4. The Operations API: `--host` asks the Host's token, `--space` the space's.
    for line in [
        &["host", "status", "--host", &first_host][..],
        &["host", "backup", "list", "--host", &first_host][..],
    ] {
        ok(&cli.host(ports.operations, line), &format!("{line:?}"));
    }
    for line in [
        &["host", "status", "--space", BILLING][..],
        &["host", "keys", "--space", BILLING, "list"][..],
        &["host", "streams", "--space", BILLING, "list"][..],
    ] {
        let refused = cli.host(ports.operations, line);
        assert_eq!(refused.status, 64, "{line:?}: {}", refused.said);
        assert!(
            refused.said.contains("takes no --space"),
            "{}",
            refused.said
        );
    }
    // A key set of the space, with the space's token: its keys' states, under `keys.read`.
    let rings = cli.host(
        ports.operations,
        &["host", "keys", "--host", &first_host, "list"],
    );
    ok(&rings, "the Host's rings");
    let billing_plane =
        permguard_host::spaces::space_at(&first, permguard_core::identifier::Kind::ControlPlane)
            .expect("the space registry reads")
            .expect("billing's space")
            .plane_id()
            .to_string();
    let ring = rings.report["rings"]
        .as_array()
        .expect("rings")
        .iter()
        .filter_map(|ring| ring["ring"].as_str())
        .find(|ring| ring.starts_with(&billing_plane))
        .unwrap_or_else(|| panic!("a ring of billing's space: {}", rings.report))
        .to_owned();
    let shown = cli.host(
        ports.operations,
        &["host", "keys", "--space", BILLING, "show", &ring],
    );
    ok(&shown, "billing's key set");
    assert!(
        shown.report["states"]["keys"]
            .as_array()
            .is_some_and(|keys| !keys.is_empty()),
        "each key's state, under keys.read on the space: {}",
        shown.report
    );
    // A stream read of the space's resource, with the space's token: admitted there, and answered
    // by the stream engine, which keeps no such stream of `billing`.
    let read = cli.host(
        ports.operations,
        &[
            "host",
            "streams",
            "--space",
            BILLING,
            "frontier",
            "control",
            "events",
            "--resource",
            "plane/control/tenant/application/profile/native/zone/0198f2aa000070008000000000000001",
        ],
    );
    assert!(
        read.code != "forbidden" && read.code != "usage" && read.code != "unauthenticated",
        "admitted under the space's token: {}",
        read.said
    );
    ok(
        &cli.host(
            ports.operations,
            &["host", "streams", "--host", &first_host, "list"],
        ),
        "the Host's streams",
    );
    ok(
        &cli.host(
            ports.operations,
            &[
                "host",
                "audit",
                "--space",
                BILLING,
                "query",
                "--class",
                "security",
                "--resource",
                "plane/control",
            ],
        ),
        "the space's trail through the Operations API",
    );
    let audiences = kept_audiences(&first);
    assert!(
        audiences.contains(&first_host) && audiences.contains(&BILLING.to_owned()),
        "a token toward the Host and one toward the space: {audiences:?}"
    );
    // A gap of imported history is a Data Plane ledger's: asked with the token of the Data Plane
    // that imports it, under `membership.admin`, and answered by the Host, which holds no import of
    // it.
    let accepted = cli.host(
        ports.operations,
        &[
            "host",
            "imports",
            "--space",
            DATA_PLANE,
            "gaps",
            "accept",
            "--resource",
            "plane/data/tenant/application/profile/native/zone/0198f2aa000070008000000000000001/ledger/0198f3bb000070008000000000000002",
            "--origin",
            &"01".repeat(16),
            "--run",
            &"04".repeat(16),
            "--reason",
            "history before November is not needed",
        ],
    );
    assert!(
        ["not_found", "unavailable"].contains(&accepted.code.as_str()),
        "admitted under the Data Plane's token: {}",
        accepted.said
    );

    // 5. A grant, its limits and a grant under it; suspended and resumed against its revision.
    let tasks = scratch.0.join("mirror.json");
    hosts::mirror_tasks(&tasks, "plane/control/tenant/application/profile/native/*");
    let tasks = tasks.to_str().expect("UTF-8");
    let grants = |args: &[&str]| {
        let mut line = vec!["host", "members", "grants", "--space", BILLING];
        line.extend_from_slice(args);
        cli.host(ports.operations, &line)
    };
    let created = grants(&[
        "create",
        "--prefix",
        &format!("{PREFIX}/data-plane/"),
        "--selector",
        "plane/control/tenant/application/profile/native/*",
        "--tasks",
        tasks,
        "--approval",
        "manual",
        "--max-instances",
        "4",
        "--max-depth",
        "2",
    ]);
    ok(&created, "the grant");
    let parent = created.report["grant"]["grant_id"]
        .as_str()
        .expect("its id")
        .to_owned();
    let got = grants(&["get", &parent]);
    ok(&got, "its view");
    let view = &viewed(&got);
    assert_eq!(view["max_instances"], 4, "{view}");
    assert_eq!(view["max_depth"], 2, "{view}");
    assert_eq!(view["status"], "active", "{view}");
    let under = |prefix: &str, limit: &str, depth: &str, parent: &str| {
        grants(&[
            "create",
            "--prefix",
            prefix,
            "--selector",
            "plane/control/tenant/application/profile/native/*",
            "--tasks",
            tasks,
            "--approval",
            "manual",
            "--max-instances",
            limit,
            "--max-depth",
            depth,
            "--parent",
            parent,
        ])
    };
    let child = under(
        &format!("{PREFIX}/data-plane/billing-dp-01"),
        "2",
        "1",
        &parent,
    );
    ok(&child, "a grant under it, inside it");
    let child_id = child.report["grant"]["grant_id"]
        .as_str()
        .expect("its id")
        .to_owned();
    assert_eq!(child.report["grant"]["parent"], parent.as_str());
    let refused = under(
        &format!("{PREFIX}/data-plane/billing-dp-01"),
        "8",
        "1",
        &parent,
    );
    assert!(
        refused.said.contains("a limit is above the parent's"),
        "{}",
        refused.said
    );
    let refused = under(
        &format!("{PREFIX}/data-plane/billing-dp-01"),
        "1",
        "1",
        &child_id,
    );
    assert!(
        refused.said.contains("level(s) of grants from it"),
        "max_depth 2 allows no grant of a grant of a grant: {}",
        refused.said
    );
    let revision = view["revision"].as_u64().expect("a revision").to_string();
    let suspended = grants(&["suspend", &parent, "--expected-revision", &revision]);
    ok(&suspended, "suspended");
    assert_eq!(viewed(&grants(&["get", &parent]))["status"], "suspended");
    let stale = grants(&["resume", &parent, "--expected-revision", &revision]);
    assert_ne!(stale.status, 0, "a revision moved on: {}", stale.said);
    let revision = viewed(&grants(&["get", &parent]))["revision"]
        .as_u64()
        .expect("a revision")
        .to_string();
    ok(
        &grants(&["resume", &parent, "--expected-revision", &revision]),
        "resumed",
    );
    assert_eq!(viewed(&grants(&["get", &parent]))["status"], "active");
    drop(running);
}
