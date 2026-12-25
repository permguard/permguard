// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;

const PLANES: &str = "permguard://acme.com/global/eu-west-1/platform";

/// A `platformPlane` section: `edit` replaces one line of the valid one, or adds lines.
fn section(edit: impl Fn(String) -> String) -> crate::Value {
    let text = format!(
        "credential:
  cert: /etc/permguard/credentials/platform-plane.pem
  key: /etc/permguard/credentials/platform-plane.key
  chain: /etc/permguard/credentials/chain.pem
authority:
  identifier: {PLANES}/authority-plane
  url: https://ap.acme.com:8443
audit:
  identifier: {PLANES}/audit-plane/default
  peer: https://audit.acme.internal:5445
  url: https://audit.acme.com:9443
  history: []
inventory:
  identifier: {PLANES}/inventory-plane/default
  peer: https://inventory.acme.internal:5445
  url: https://inventory.acme.com:10443
"
    );
    serde_norway::from_str(&edit(text)).expect("the section is YAML")
}

fn parsed(edit: impl Fn(String) -> String) -> PlatformPlaneConfig {
    PlatformPlaneConfig::parse(&section(edit)).unwrap_or_else(|error| panic!("{error:#}"))
}

fn refused(edit: impl Fn(String) -> String) -> String {
    format!(
        "{:#}",
        PlatformPlaneConfig::parse(&section(edit)).expect_err("refused")
    )
}

fn identifier(text: &str) -> PermguardId {
    PermguardId::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// The audit block of a succession: the active Plane and its history, newest first.
fn audit(active: &str, history: &[&str]) -> impl Fn(String) -> String {
    let history: Vec<String> = history
        .iter()
        .map(|former| {
            format!("\n    - {{ identifier: \"{PLANES}/{former}\", url: \"https://old.acme.com:9443\" }}")
        })
        .collect();
    let block = format!(
        "audit:\n  identifier: {PLANES}/{active}\n  peer: https://audit.acme.internal:5445\n  url: https://audit.acme.com:9443\n  history:{}",
        if history.is_empty() {
            " []".to_owned()
        } else {
            history.concat()
        }
    );
    move |text: String| {
        let start = text.find("audit:").expect("an audit block");
        let end = text.find("inventory:").expect("an inventory block");
        format!("{}{block}\n{}", &text[..start], &text[end..])
    }
}

#[test]
fn the_platform_plane_reads_its_credential_its_listener_and_the_planes_it_names() {
    let config = parsed(|text| text);
    assert!(matches!(
        config.credential(),
        Some(Credential::Files { chain: Some(_), .. })
    ));
    assert_eq!(config.addr(), "0.0.0.0:11443", "the port the kind owns");
    assert_eq!(config.public_url(), "https://0.0.0.0:11443");
    assert_eq!(
        config.authority().identifier(),
        &identifier(&format!("{PLANES}/authority-plane"))
    );
    assert_eq!(config.authority().url(), "https://ap.acme.com:8443");
    assert_eq!(config.audit().peer(), "https://audit.acme.internal:5445");
    assert_eq!(config.audit().url(), "https://audit.acme.com:9443");
    assert!(config.audit().history().is_empty());
    assert_eq!(
        config.inventory().identifier(),
        &identifier(&format!("{PLANES}/inventory-plane/default"))
    );

    let listener = parsed(|text| {
        format!(
            "{text}public:\n  http: {{ addr: 0.0.0.0:12443, public_url: \"https://platform.acme.com:11443\" }}\n"
        )
    });
    assert_eq!(listener.addr(), "0.0.0.0:12443");
    assert_eq!(listener.public_url(), "https://platform.acme.com:11443");
}

#[test]
fn an_svid_attests_the_platform_plane_and_no_credential_is_left_to_the_start() {
    let svid = parsed(|text| {
        let at = text.find("authority:").expect("an authority block");
        format!(
            "credential:\n  spiffe: {{ socket: \"unix:///run/spire/sockets/agent.sock\", id: \"spiffe://acme.com/global/eu-west-1/platform/platform-plane\" }}\n{}",
            &text[at..]
        )
    });
    assert!(matches!(svid.credential(), Some(Credential::Spiffe { .. })));

    // None stated: the start refuses it, unless `autogenerate` writes the development one.
    let none = parsed(|text| text[text.find("authority:").expect("authority")..].to_owned());
    assert!(none.credential().is_none());
}

#[test]
fn a_listener_that_is_no_address_or_no_https_or_grpc_is_refused() {
    let said = refused(|text| format!("{text}public:\n  http: {{ addr: \"11443\" }}\n"));
    assert!(said.contains("platformPlane.public.http.addr"), "{said}");
    let said = refused(|text| {
        format!("{text}public:\n  http: {{ public_url: \"http://platform.acme.com\" }}\n")
    });
    assert!(
        said.contains("platformPlane.public.http.public_url"),
        "{said}"
    );
    let said = refused(|text| format!("{text}public:\n  grpc: {{ addr: 0.0.0.0:11443 }}\n"));
    assert!(said.contains("unknown field `grpc`"), "{said}");
}

#[test]
fn each_plane_is_of_its_kind_and_reached_over_https() {
    let said = refused(|text| {
        text.replace(
            &format!("identifier: {PLANES}/authority-plane"),
            &format!("identifier: {PLANES}/audit-plane/default"),
        )
    });
    assert!(
        said.contains("platformPlane.authority.identifier")
            && said.contains("not a `authority-plane`"),
        "{said}"
    );
    let said = refused(|text| {
        text.replace(
            &format!("identifier: {PLANES}/inventory-plane/default"),
            &format!("identifier: {PLANES}/control-plane/billing"),
        )
    });
    assert!(
        said.contains("platformPlane.inventory.identifier"),
        "{said}"
    );
    let said = refused(|text| {
        text.replace(
            &format!("{PLANES}/authority-plane"),
            &format!("{PLANES}/authority-plane/second"),
        )
    });
    assert!(
        said.contains("platformPlane.authority.identifier"),
        "{said}"
    );
    let said = refused(|text| {
        text.replace(
            "url: https://ap.acme.com:8443",
            "url: http://ap.acme.com:8443",
        )
    });
    assert!(said.contains("platformPlane.authority.url"), "{said}");
    let said = refused(|text| {
        text.replace(
            "peer: https://audit.acme.internal:5445",
            "peer: audit.acme.internal:5445",
        )
    });
    assert!(said.contains("platformPlane.audit.peer"), "{said}");
}

#[test]
fn every_plane_named_is_of_one_org_and_partition() {
    let other = "permguard://acme.com/0198f2aa-0000-7000-8000-000000000099/eu-west-1/platform";
    let said = refused(|text| {
        text.replace(
            &format!("{PLANES}/inventory-plane/default"),
            &format!("{other}/inventory-plane/default"),
        )
    });
    assert!(
        said.contains("platformPlane.inventory.identifier")
            && said.contains("another org or partition"),
        "{said}"
    );
    let said = refused(|text| {
        text.replace(
            &format!("{PLANES}/audit-plane/default"),
            "permguard://pluto.com/global/eu-west-1/platform/audit-plane/default",
        )
    });
    assert!(said.contains("another org or partition"), "{said}");
    // Another region of the same partition is the same partition.
    parsed(|text| {
        text.replace(
            &format!("{PLANES}/audit-plane/default"),
            "permguard://acme.com/global/eu-central-1/platform/audit-plane/default",
        )
    });
}

/// Every Audit Plane is named, the partition's first as every successor (D-019): a succession
/// lists each Plane once, and one without a name is refused as no identifier.
#[test]
fn a_succession_names_every_plane_once_the_first_named_as_every_successor() {
    let one = parsed(audit("audit-plane/2027", &["audit-plane/default"]));
    assert_eq!(
        one.audit().history()[0].identifier(),
        &identifier(&format!("{PLANES}/audit-plane/default"))
    );
    assert_eq!(one.audit().history()[0].url(), "https://old.acme.com:9443");
    parsed(audit(
        "audit-plane/2028",
        &["audit-plane/2027", "audit-plane/default"],
    ));
    // A first Plane of any name, and a successor after a first of any name.
    parsed(audit("audit-plane/2027", &[]));
    parsed(audit("audit-plane/2028", &["audit-plane/2027"]));

    for (edit, says) in [
        (audit("audit-plane", &[]), "platformPlane.audit.identifier"),
        (
            audit("audit-plane/2027", &["audit-plane"]),
            "platformPlane.audit.history[0].identifier",
        ),
        (
            audit(
                "audit-plane/2028",
                &[
                    "audit-plane/2027",
                    "audit-plane/default",
                    "audit-plane/default",
                ],
            ),
            "again",
        ),
        (
            audit(
                "audit-plane/2027",
                &["audit-plane/2027", "audit-plane/default"],
            ),
            "again",
        ),
        (
            audit("audit-plane/2027", &["inventory-plane/default"]),
            "platformPlane.audit.history[0].identifier",
        ),
    ] {
        let said = refused(edit);
        assert!(said.contains(says), "{says}: {said}");
    }
}

#[test]
fn a_member_outside_the_configuration_or_a_plane_left_out_is_refused() {
    let said = refused(|text| format!("{text}rights: []\n"));
    assert!(said.contains("unknown field `rights`"), "{said}");
    let said = refused(|text| text[..text.find("inventory:").expect("inventory")].to_owned());
    assert!(said.contains("missing field `inventory`"), "{said}");
    let said = refused(|text| text.replace("  history: []\n", "  history: []\n  tls: {}\n"));
    assert!(said.contains("unknown field `tls`"), "{said}");
}

#[test]
fn the_platform_plane_names_only_its_own_partition() {
    let config = parsed(|text| text);
    config
        .check_own(&identifier(&format!("{PLANES}/platform-plane")))
        .expect("its own partition");
    config
        .check_own(&identifier(
            "permguard://acme.com/global/us-east-1/platform/platform-plane",
        ))
        .expect("another region of its partition");
    let said = format!(
        "{:#}",
        config
            .check_own(&identifier(
                "permguard://acme.com/0198f2aa-0000-7000-8000-000000000099/eu-west-1/platform/platform-plane"
            ))
            .expect_err("another partition")
    );
    assert!(said.contains("another org or partition"), "{said}");
    let said = format!(
        "{:#}",
        config
            .check_own(&identifier(&format!("{PLANES}/authority-plane")))
            .expect_err("another kind")
    );
    assert!(said.contains("attested as a `platform-plane`"), "{said}");
}

#[test]
fn a_host_reads_a_platform_plane_of_its_own_partition_only() {
    let platform = Platform::new(
        "https://platform.acme.com:11443",
        &format!("{PLANES}/platform-plane"),
        "/etc/permguard/credentials/chain.pem",
    )
    .expect("a platform block");
    assert_eq!(platform.url(), "https://platform.acme.com:11443");
    assert_eq!(
        platform.anchor(),
        Path::new("/etc/permguard/credentials/chain.pem")
    );
    platform
        .check_host(&identifier(
            "permguard://acme.com/global/eu-central-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
        ))
        .expect("the Host's partition, in another region");
    let said = format!(
        "{:#}",
        platform
            .check_host(&identifier(
                "permguard://pluto.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
            ))
            .expect_err("another org")
    );
    assert!(
        said.contains("PERMGUARD_PLATFORM_IDENTIFIER") && said.contains("another org or partition"),
        "{said}"
    );
}

/// The infrastructure's sources (`req1-iam-community.md` The infrastructure's sources, Required):
/// one or more, each with a name and a kind, `x509` or `spiffe`, no name twice, each refusal
/// naming the setting; absent, required but under `autogenerate`, where it is the development
/// CA's, `[{ name: local, kind: x509 }]`.
#[test]
fn the_infrastructure_s_sources_are_named_once_each_of_kind_x509_or_spiffe() {
    let both = parsed(|text| {
        format!(
            "{text}infrastructure:\n  sources:\n    - {{ name: acme-ca, kind: x509 }}\n    - {{ name: acme-spire, kind: spiffe }}\n"
        )
    });
    assert_eq!(
        both.infrastructure(),
        Some(
            [
                InfrastructureSource {
                    name: "acme-ca".to_owned(),
                    kind: SourceKind::X509,
                },
                InfrastructureSource {
                    name: "acme-spire".to_owned(),
                    kind: SourceKind::Spiffe,
                },
            ]
            .as_slice()
        )
    );
    assert_eq!(
        both.infrastructure_or_development(false)
            .expect("stated")
            .len(),
        2
    );

    let absent = parsed(|text| text);
    assert_eq!(absent.infrastructure(), None);
    let said = format!(
        "{:#}",
        absent
            .infrastructure_or_development(false)
            .expect_err("required")
    );
    assert!(
        said.starts_with("platformPlane.infrastructure.sources is required"),
        "{said}"
    );
    assert_eq!(
        absent
            .infrastructure_or_development(true)
            .expect("autogenerate"),
        vec![InfrastructureSource {
            name: "local".to_owned(),
            kind: SourceKind::X509,
        }]
    );

    for (sources, why) in [
        (
            " []",
            "platformPlane.infrastructure.sources names no source",
        ),
        (
            "\n    - { kind: x509 }",
            "platformPlane.infrastructure.sources[0].name is required",
        ),
        (
            "\n    - { name: acme-ca }",
            "platformPlane.infrastructure.sources[0].kind is required",
        ),
        (
            "\n    - { name: corp-idp, kind: oidc }",
            "platformPlane.infrastructure.sources[0].kind is `oidc`",
        ),
        (
            "\n    - { name: acme-ca, kind: x509 }\n    - { name: acme-ca, kind: spiffe }",
            "platformPlane.infrastructure.sources[1].name names `acme-ca` again",
        ),
    ] {
        let said = refused(|text| format!("{text}infrastructure:\n  sources:{sources}\n"));
        assert!(said.contains(why), "{said}");
    }
    let said = refused(|text| {
        format!(
            "{text}infrastructure:\n  sources:\n    - {{ name: acme-ca, kind: x509, anchor: ca.pem }}\n"
        )
    });
    assert!(said.contains("unknown field `anchor`"), "{said}");
}
