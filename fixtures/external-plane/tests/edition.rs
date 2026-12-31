// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A server assembled outside the workspace serves a Plane the workspace does not know beside an
//! open-source one, with every seam a new host relies on, and stops in order when its program
//! says so.
//!
//! | What the program does                      | What it proves                                    |
//! | ------------------------------------------ | ------------------------------------------------- |
//! | registers two Planes, composes, serves     | the kit is enough: no command line, no signal     |
//! | names its listeners under `fixturePlane:`  | a Plane reads its own section                     |
//! | asks its own Plane's ping                  | its typed business section reached its routes     |
//! | asks its Plane's discovery and keys        | it is published as the Planes of the kit are      |
//! | asks for a receipt                         | the Host signs under the Plane's ring and audits  |
//! | asks how many it issued, then starts again | what the Plane keeps is opened, and kept          |
//! | reads its stream on the volume             | the Plane brings a stream Permguard does not know |
//! | grants its operation publicly, or does not | the Host decides on the Plane's own operation     |
//! | sends its own task a member's report       | the Plane brings a task Permguard does not know   |
//! | asks the Data Plane's discovery            | an open-source Plane is reused as it is           |
//! | reads its task's flag                      | its background work starts and stops with it      |
//! | resolves its shutdown future               | drained and stopped in order                      |
//! | writes a business section that is wrong   | the start refuses it before anything binds        |

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{Resource, Selector};
use permguard_core::codes::common::INVALID_ARGUMENT;
use permguard_core::identifier::HostId;
use permguard_external_plane_fixture::evidence::{RECEIPT_ISSUED, RING};
use permguard_external_plane_fixture::journal::STREAM;
use permguard_external_plane_fixture::receipts::Receipts;
use permguard_external_plane_fixture::reports::{self, REPORT, Report};
use permguard_external_plane_fixture::{FixturePlane, PLANE, edition};
use permguard_host::composition::{Backend, Host, Opening, RingCustody};
use permguard_host::membership::record::Limits;
use permguard_host::membership::task::{Deferred, TaskContext, TaskHandler as _};
use permguard_host_core::storage::volume::Volume;
use permguard_server::plane::{PlaneModule as _, SETTING_DATA_GRPC_ADDR, SETTING_DATA_HTTP_ADDR};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A loopback address nothing listens on yet.
fn free_address() -> &'static str {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let address = listener.local_addr().expect("its address").to_string();
    Box::leak(address.into_boxed_str())
}

/// `method path` over plain HTTP/1.1: the status line and the body.
async fn call(address: &str, method: &str, path: &str) -> (String, String) {
    let mut last = String::new();
    for _ in 0..100 {
        match tokio::net::TcpStream::connect(address).await {
            Ok(mut stream) => {
                let request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(request.as_bytes()).await.expect("sent");
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.expect("answered");
                let answer = String::from_utf8_lossy(&answer).into_owned();
                let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
                let status = head.lines().next().unwrap_or_default().to_owned();
                return (status, body.to_owned());
            }
            Err(error) => last = error.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{address} never listened: {last}");
}

/// What anybody may do without a token on this Host: ask for a receipt, the fixture's own
/// operation on its own Plane. A write, so granted publicly under `development` alone.
const RECEIPTS_PUBLIC: &str = "  authz:\n    public:\n      - operations: [fixture.receipt.issue]\n        selector: plane/fixture\n";

/// A fresh directory for one test, and its configuration file holding `body` after the
/// development profile, the volume and the `host` section with `host` beside its address. In
/// development the material every start needs is generated, the credentials of the Host and of
/// each Plane and the authority they chain to, `tls/ca.pem`, and the Platform Plane every Host
/// reads is named; it does not answer here. The Host's operations ring is on: it signs the start of
/// each run of a stream, and a Host without it keeps none.
fn workspace(name: &str, host: &str, body: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "permguard-external-plane-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    let file = dir.join("config.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\ndevelopment_mode: true\nautogenerate: true\n\
             working_dir: {}\nplatform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: tls/ca.pem\n\
             operations:\n  keys: {{ enabled: true, publish_ahead: 5m, rotate_every: 1h, retain: 2h }}\n\
             host:\n  addr: \"off\"\n{host}{body}",
            dir.join("volume").to_str().expect("a UTF-8 path")
        ),
    )
    .expect("the configuration file");
    (dir, file)
}

/// Whether any file under `dir` holds `needle`.
fn holds(dir: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            holds(&path, needle)
        } else {
            std::fs::read(&path)
                .map(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
                .unwrap_or(false)
        }
    })
}

/// The only directory `levels` below `dir`.
fn below(dir: &Path, levels: usize) -> PathBuf {
    (0..levels).fold(dir.to_owned(), |dir, _| {
        let mut held = std::fs::read_dir(&dir)
            .expect("listed")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.is_dir());
        let only = held.next().expect("one directory");
        assert!(held.next().is_none(), "{} holds one", dir.display());
        only
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_built_from_the_kit_serves_signs_audits_and_stops_in_order() {
    let (fixture_http, fixture_grpc) = (free_address(), free_address());
    let (data_http, data_grpc) = (free_address(), free_address());
    let (dir, file) = workspace(
        "serves",
        RECEIPTS_PUBLIC,
        &format!(
            "fixturePlane:\n  public:\n    http:\n      addr: {fixture_http}\n    grpc: {fixture_grpc}\nfixture:\n  greeting: hello\n"
        ),
    );

    let working = Arc::new(AtomicBool::new(false));
    let app = edition(Arc::clone(&working));
    let config = app
        .config_from(
            Some(&file),
            [
                (SETTING_DATA_HTTP_ADDR.to_owned(), data_http.to_owned()),
                (SETTING_DATA_GRPC_ADDR.to_owned(), data_grpc.to_owned()),
            ],
        )
        .expect("the server's configuration");

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let program = async {
        // The fixture's own Plane answers on the listener its section named, with its settings.
        let (status, body) = call(fixture_http, "GET", "/fixture/v1/ping").await;
        assert!(status.contains("200"), "{status}");
        assert_eq!(body, "hello 9.9.9");
        assert!(working.load(Ordering::SeqCst), "its background task runs");

        // It is discovered the way the kit's Planes are, and publishes its ring.
        let (status, body) = call(fixture_http, "GET", "/.well-known/server-configuration").await;
        assert!(status.contains("200"), "{status}: {body}");
        let document: serde_json::Value = serde_json::from_str(&body).expect("a JSON document");
        assert_eq!(document["plane"], "fixture-plane", "{document}");
        assert_eq!(document["state"], "serving", "{document}");
        assert_eq!(
            document["jwks_uri"],
            format!("http://{fixture_http}/fixture-plane/v1/keys"),
            "{document}"
        );
        let (status, body) = call(fixture_http, "GET", "/fixture-plane/v1/keys").await;
        assert!(status.contains("200"), "{status}: {body}");
        let keys: serde_json::Value = serde_json::from_str(&body).expect("a JWK set");
        let published: Vec<&str> = keys["keys"]
            .as_array()
            .expect("a key list")
            .iter()
            .filter_map(|key| key["kid"].as_str())
            .collect();
        assert!(!published.is_empty(), "{keys}");
        std::fs::write(dir.join("fixture-keys.json"), &body).expect("the published keys are kept");

        // Granted publicly, the receipt is the Host's to sign under the Plane's ring, with the
        // header it writes.
        let (status, receipt) = call(fixture_http, "POST", "/fixture/v1/receipts").await;
        assert!(status.contains("200"), "{status}: {receipt}");
        let mut parts = receipt.split('.');
        let header: serde_json::Value = serde_json::from_slice(
            &B64.decode(parts.next().expect("a header"))
                .expect("base64url"),
        )
        .expect("a JSON header");
        assert_eq!(header["alg"], "EdDSA", "{header}");
        assert_eq!(header["typ"], "fixture.receipt.v1", "{header}");
        let kid = header["kid"].as_str().expect("a key id");
        assert!(published.contains(&kid), "{kid} in {published:?}");
        let payload: serde_json::Value = serde_json::from_slice(
            &B64.decode(parts.next().expect("a payload"))
                .expect("base64url"),
        )
        .expect("a JSON payload");
        assert_eq!(payload["greeting"], "hello", "{payload}");

        // It is counted in what the Plane keeps of its own.
        let (status, body) = call(fixture_http, "GET", "/fixture/v1/receipts").await;
        assert!(status.contains("200"), "{status}: {body}");
        assert_eq!(body, r#"{"issued":1}"#);

        // The open-source Data Plane answers beside it, from its own module, unchanged.
        let (status, body) = call(
            data_http,
            "GET",
            "/.well-known/permguard-pdp-v1-configuration",
        )
        .await;
        assert!(status.contains("200"), "{status}: {body}");

        stop.send(()).expect("the server is still running");
    };
    let (served, ()) = tokio::join!(
        app.serve_until(&config, &file, async {
            let _ = stopped.await;
        }),
        program
    );
    served.expect("the server started, drained and stopped");
    assert!(
        !working.load(Ordering::SeqCst),
        "its background task stopped"
    );
    assert!(
        holds(&dir.join("volume"), RECEIPT_ISSUED.as_bytes()),
        "the Host's audit trail holds the receipt"
    );
    // The Plane runs in no space of its own: its stream is in the Host's, below the Plane's name, a
    // line for the receipt.
    let streams = dir
        .join("volume/spaces/00000000-0000-0000-0000-000000000000/streams")
        .join(STREAM);
    assert!(
        holds(&streams, br#"{"receipt":1}"#),
        "{} holds the receipt's line",
        streams.display()
    );
    // `streams verify` checks it with what the Plane's module gives, and no other Plane's would.
    let written = below(&streams.join("1/producer"), 2);
    let keys = dir.join("fixture-keys.json");
    let verifier = FixturePlane {
        working: Arc::default(),
    }
    .stream_verifier()
    .expect("the check of its stream");
    let data = permguard_data_plane_server::module().stream_verifier();
    assert!(verifier.describes(&written), "{}", written.display());
    assert!(data.is_none_or(|data| !data.describes(&written)));
    let sound = verifier.verify(&written, &keys, None).expect("read");
    assert_eq!(sound.findings, 0, "{}", sound.report);
    let state = written.join("STATE");
    let mut bytes = std::fs::read(&state).expect("the stream's state");
    let last = bytes.last_mut().expect("a state that is not empty");
    *last ^= 1;
    std::fs::write(&state, &bytes).expect("altered");
    let altered = verifier.verify(&written, &keys, None).expect("read");
    assert!(altered.findings > 0, "{}", altered.report);
    *bytes.last_mut().expect("the same") ^= 1;
    std::fs::write(&state, bytes).expect("put back");

    // The next start opens what this one kept.
    let volume = Volume::claim(&dir.join("volume"), AssuranceProfile::Development)
        .expect("the server released its volume");
    let opened = FixturePlane {
        working: Arc::default(),
    }
    .open(&Opening {
        plane: PLANE,
        config: &config,
        space: None,
        backend: Backend::Volume(&volume),
        streams: None,
    })
    .expect("what the Plane keeps");
    let receipts = opened.state.expect("its state").downcast::<Receipts>();
    assert_eq!(receipts.expect("the Plane's own").issued(), 1);
}

/// The Plane keeps one ring, its own, under the rule the open-source Planes' rings are opened
/// under: the test above signs a receipt under it.
#[test]
fn the_plane_keeps_its_own_ring_under_the_rule_it_declares() {
    let (_, file) = workspace("ring", "", "");
    let config = edition(Arc::new(AtomicBool::new(false)))
        .config_from(Some(&file), std::iter::empty::<(String, String)>())
        .expect("the configuration is read");
    let kept = FixturePlane {
        working: Arc::new(AtomicBool::new(false)),
    }
    .declaration(&config)
    .kept_rings()
    .expect("a ring of its own");
    assert_eq!(kept, [(RING, RingCustody::Credential)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_business_section_that_makes_no_sense_stops_the_start() {
    for (name, section, expected) in [
        ("empty", "fixture:\n  greeting: \"\"\n", "greeting"),
        ("misspelled", "fixture:\n  greting: hello\n", "greting"),
    ] {
        let (_, file) = workspace(name, "", section);
        let refused = edition(Arc::new(AtomicBool::new(false)))
            .config_from(Some(&file), std::iter::empty::<(String, String)>())
            .expect_err("a section that makes no sense");
        assert!(format!("{refused:#}").contains(expected), "{refused:#}");
    }
}

/// Without a grant of `fixture.receipt.issue`, nobody is handed a receipt: the Host decides on
/// the Plane's own operation as on its own, closed by default. A public grant naming an operation
/// the Plane did not declare stops the start.
#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_needs_the_plane_s_own_operation() {
    let (fixture_http, fixture_grpc) = (free_address(), free_address());
    let (data_http, data_grpc) = (free_address(), free_address());
    let (_, file) = workspace(
        "closed",
        "",
        &format!(
            "fixturePlane:\n  public:\n    http:\n      addr: {fixture_http}\n    grpc: {fixture_grpc}\n"
        ),
    );
    let app = edition(Arc::new(AtomicBool::new(false)));
    let config = app
        .config_from(
            Some(&file),
            [
                (SETTING_DATA_HTTP_ADDR.to_owned(), data_http.to_owned()),
                (SETTING_DATA_GRPC_ADDR.to_owned(), data_grpc.to_owned()),
            ],
        )
        .expect("the server's configuration");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let program = async {
        let (status, body) = call(fixture_http, "GET", "/fixture/v1/ping").await;
        assert!(
            status.contains("200"),
            "the ping is not authorized: {status}"
        );
        let (status, body_refused) = call(fixture_http, "POST", "/fixture/v1/receipts").await;
        assert!(status.contains("401"), "{status}: {body_refused} ({body})");
        assert!(body_refused.contains("unauthenticated"), "{body_refused}");
        stop.send(()).expect("the server is still running");
    };
    let (served, ()) = tokio::join!(
        app.serve_until(&config, &file, async {
            let _ = stopped.await;
        }),
        program
    );
    served.expect("the server started, drained and stopped");

    let (_, file) = workspace(
        "undeclared",
        "  authz:\n    public:\n      - operations: [fixture.receipt.forge]\n        selector: plane/fixture\n",
        "",
    );
    let refused = edition(Arc::new(AtomicBool::new(false)))
        .config_from(Some(&file), std::iter::empty::<(String, String)>())
        .expect_err("an operation no Plane declared");
    assert!(
        format!("{refused:#}").contains("fixture.receipt.forge"),
        "{refused:#}"
    );
}

/// The task is the Plane's own: the Host registers it from the declaration alone, and a
/// coordinator's session hands its messages to the Plane.
#[test]
fn a_task_of_the_plane_s_own_reaches_the_plane() {
    let slot = Arc::new(Deferred::default());
    let host = Host::builder()
        .task_slot(REPORT.task_type, REPORT.version, Arc::clone(&slot))
        .build();
    let plane = FixturePlane {
        working: Arc::default(),
    };
    let registration = host
        .register(plane.declaration(&permguard_core::Config::default()))
        .expect("the Host takes the Plane's own task");
    assert!(reports::serve(&registration).expect("declared"));

    let resource = Resource::plane("fixture");
    let context = TaskContext {
        membership_id: [1; 16],
        task_id: "report".to_owned(),
        task_type: REPORT.task_type,
        version: REPORT.version,
        epoch: 1,
        resource: resource.to_string(),
        selector: Selector::under(resource),
        member: HostId::from_bytes([2; 16]),
        member_plane_id: [3; 16],
        request_id: "one".to_owned(),
        limits: Limits {
            max_body_bytes: 1024,
            max_concurrency: 1,
            max_rate_per_minute: 1,
            max_batch_records: 1,
            retention_seconds: 1,
        },
        channel_binding: [0; 32],
    };
    let answer = slot.handle(&context, br#"{"receipts":3}"#).expect("noted");
    assert_eq!(
        serde_json::from_slice::<Report>(&answer).expect("a report"),
        Report { receipts: 3 }
    );
    assert_eq!(
        slot.handle(&context, b"three").expect_err("no report").code,
        INVALID_ARGUMENT
    );
}
