// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A space attested by an X.509-SVID, and the trust root that maps it (`req1-iam-community.md`
//! Authority Plane and SPIFFE: One SVID per space, Trust root, Example step 2; SEC-050).
//!
//! The first Host runs the Platform and Authority Planes; the Platform Plane names the development
//! CA and the SPIFFE trust domain as the infrastructure's sources, and the Authority Plane maps the
//! trust domain's SVIDs, a fixed root, onto `…/control-plane/{name}`. Then:
//!
//! 1. given an SVID for its own space, the first Host stops at start before anything is read: its
//!    Workload API is never asked, and the error names the rule and the certificate to give; with
//!    its certificate instead it starts on the same volume;
//! 2. a second Host, under the same development CA, runs the Control Plane `payments`, proved by
//!    the SVID its Workload API gives: holding no published Identity Sources yet, it reads them
//!    from the Authority Plane the Platform Plane names, and its Control Plane takes the identifier
//!    the source's rules give its SPIFFE ID, which the identity of `payments` admits.

#![allow(clippy::expect_used)]

mod support;

#[path = "support/workload_api.rs"]
mod workload_api;

use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use support::hosts::{self, Cli, Scratch};

const PAYMENTS: &str = "permguard://localhost/global/local/control-plane/payments";
const PAYMENTS_SVID: &str = "spiffe://localhost/payments";

/// The ports the first Host listens on.
#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    operations: u16,
}

/// The first Host: the Platform and Authority Planes, `credential` its own space's, if any; the
/// infrastructure is proved by the development CA, `local`, and by the trust domain, `spire`.
fn first_config(ports: Ports, credential: &str) -> String {
    let platform = support::platform(
        ports.platform,
        &format!("https://localhost:{}", ports.authority),
        &support::SHARED,
    );
    format!(
        "{host}authorityPlane:\n  public:\n    {authority}\n{credential}",
        host = hosts::host_config(
            ports.operations,
            None,
            "[platform, authority]",
            &format!(
                "{platform}  infrastructure:\n    sources:\n      - {{ name: local, kind: x509 }}\n      \
                 - {{ name: spire, kind: spiffe }}\n"
            ),
        ),
        authority = hosts::public(ports.authority, "authority-plane", "none", "    "),
    )
}

/// The second Host: the Control Plane `payments`, attested by the SVID of the Workload API at
/// `socket`, its listener serving the volume's server certificate.
fn second_config(platform: u16, socket: &str) -> String {
    format!(
        "{host}controlPlane:\n\
         \x20 - credential: {{ spiffe: {{ socket: \"{socket}\", id: \"{PAYMENTS_SVID}\" }} }}\n\
         \x20   public:\n      {listener}\n",
        host = hosts::host_config(
            hosts::free_port(),
            None,
            "[control]",
            &hosts::platform_reader(platform),
        ),
        listener = hosts::public(hosts::free_port(), "server", "credential", "      "),
    )
}

/// The start of the runtime on `dir` refused, with what it said; at most a minute.
fn refused(dir: &Path) -> String {
    let mut child = hosts::binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(std::fs::File::create(dir.join("stdout.log")).expect("a log"))
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime runs");
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().expect("the runtime is waited for") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the start was never refused:\n{}", hosts::logged(dir));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(!status.success(), "the start is refused");
    hosts::logged(dir)
}

#[cfg(unix)]
#[test]
fn sec_050_the_trust_root_starts_on_certificates_and_a_host_elsewhere_on_its_svid() {
    let scratch = Scratch::new("svid-spaces");
    let (first, second) = (scratch.volume("first"), scratch.volume("second"));
    let ports = Ports {
        platform: hosts::free_port(),
        authority: hosts::free_port(),
        operations: hosts::free_port(),
    };
    // The SPIFFE trust domain: a fixed root, and a Workload API giving each Host the SVID it names.
    let spire = permguard_host::x509::testing::Ca::new("localhost SPIRE", None);

    // 1. The first Host's own space by an SVID: refused before its Workload API is asked.
    let (socket, asked) = workload_api::workload_api(&spire, "spiffe://localhost/host/first");
    std::fs::write(
        first.join("config.yml"),
        first_config(
            ports,
            &format!(
                "credential:\n  spiffe: {{ socket: \"{socket}\", id: \"spiffe://localhost/host/first\" }}\n"
            ),
        ),
    )
    .expect("written");
    let said = refused(&first);
    assert!(
        said.contains("the Host's credential is an SVID, and this Host runs the Platform Plane"),
        "{said}"
    );
    assert!(said.contains("`platform.anchor`"), "{said}");
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "the refusal comes before any SVID is read"
    );
    // With its certificate, the development one, it starts on the same volume.
    std::fs::write(first.join("config.yml"), first_config(ports, "")).expect("written");
    let _first = hosts::start(&first);
    let cli = Cli {
        first: first.clone(),
        platform: ports.platform,
    };

    // The Authority Plane maps the trust domain's SVIDs onto Control Planes, and the identity of
    // `payments` admits that source with its SPIFFE ID as its subject.
    std::fs::write(first.join("spire.pem"), spire.pem()).expect("written");
    std::fs::write(
        first.join("spire.yml"),
        "name: spire\nkind: spiffe\ntrust_domain: localhost\nanchor: { file: spire.pem }\n\
         map:\n  - spiffe: \"spiffe://localhost/{name}\"\n    \
         permguard: \"permguard://localhost/global/local/control-plane/{name}\"\n",
    )
    .expect("written");
    let file = first.join("spire.yml").display().to_string();
    cli.ok(&[
        "authority",
        "identity-sources",
        "create",
        "--file",
        &file,
        "--tenant",
        "administration",
    ]);
    cli.ok(&[
        "authority",
        "identities",
        "create",
        "payments",
        "--tenant",
        "administration",
        "--source",
        "spire",
        "--subject",
        PAYMENTS_SVID,
    ]);

    // 2. A Host that runs neither Plane of the trust root starts its Control Plane on its SVID.
    hosts::share_authority(&first, &second);
    let (socket, asked) = workload_api::workload_api(&spire, PAYMENTS_SVID);
    std::fs::write(
        second.join("config.yml"),
        second_config(ports.platform, &socket),
    )
    .expect("written");
    let second_host = hosts::start(&second);
    assert!(
        asked.load(Ordering::SeqCst) > 0,
        "the second Host read its Control Plane's SVID from its Workload API"
    );
    second_host.stop();
    // Its space is registered under the identifier the mapping gives the SVID, and no other.
    permguard_host::spaces::testing::registered(&second, PAYMENTS)
        .unwrap_or_else(|error| panic!("{PAYMENTS}: {error}\n{}", hosts::logged(&second)));
}
