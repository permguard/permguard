// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A slow S3 behind the Control Plane of an all-in-one, end to end (`req5-startup-and-lab-robustness.md`
//! P1).
//!
//! The process runs the Platform, Authority and Control Planes on `postgresql-s3`, its bucket
//! reached through a relay the test slows down: past the moment it is slowed, every byte a client
//! of the bucket sends reaches it seconds later, after the process's `limits.request_timeout`, as a
//! bucket that answers after the bound does. The process has two async workers and store pools of
//! four.
//!
//! Four pulls at once, more than the workers, each reading the ledger's objects from the bucket,
//! hold the Control Plane's store pool: another surface of the same process, the Authority Plane,
//! answers within its usual time meanwhile, and a fifth pull is refused at once, `overloaded`
//! (503), both while its callers wait and after their requests ended, the pool's bound holding
//! until the bucket answers. Once it does, the pool serves again.
//!
//! That no async worker is held is proved where the workers can be watched, by the NOTP routes'
//! own test, `a_slow_store_holds_the_pool_and_never_the_workers`. Here, with the transfers run on
//! a worker instead of the pool, the Authority Plane still answered at once, and only the fifth
//! pull, never answered, told the two apart. The reason is in the code: a transfer resolves its
//! ledger in the catalog before it reads the bucket, and on `postgresql-s3` that is a statement
//! `permguard_postgres::database::blocking` runs in `tokio::task::block_in_place`, which hands the
//! worker's core to a new thread and takes it back only if that thread has not started. The rest
//! of the transfer, the bucket's waits included, then blocks a thread that drives no worker. It
//! does so only while the runtime can start that thread: the pool is what bounds them.
//!
//! The Data Plane is not one of the Planes: a process on `postgresql-s3` runs none (X111), so the
//! surface that shares the workers is the Authority Plane's. The test needs both servers, as
//! `permguard_host_postgres::testing` and `permguard_s3::testing` say.

// Unix only, as the test always was: the whole target, so nothing of it is left unused elsewhere.
#![cfg(unix)]
#![allow(clippy::expect_used)]

mod support;

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use support::hosts::{self, ADMINISTRATOR, Cli, Scratch};

const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";

/// How late the slowed bucket answers: past the request bound the process is given.
const LATE: Duration = Duration::from_secs(8);
/// The process's `limits.request_timeout`.
const REQUEST_TIMEOUT: &str = "3s";
/// The process's store pools.
const POOL: usize = 4;
/// The process's async workers: fewer than the pulls the pool holds.
const WORKERS: &str = "2";

const NOTP: &str = "application/vnd.permguard.notp.v1+cbor";

/// A relay in front of the test's S3 server: once slowed, it holds each chunk a client of the
/// bucket sends for the delay before passing it on.
struct Relay {
    port: u16,
    delay_ms: Arc<AtomicU64>,
}

impl Relay {
    fn start(host: &str, port: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the relay listens");
        let relay_port = listener.local_addr().expect("its address").port();
        let delay_ms = Arc::new(AtomicU64::new(0));
        let delay = Arc::clone(&delay_ms);
        let upstream = (host.to_owned(), port);
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let Ok(server) = TcpStream::connect((upstream.0.as_str(), upstream.1)) else {
                    continue;
                };
                let (Ok(client_back), Ok(server_back)) = (client.try_clone(), server.try_clone())
                else {
                    continue;
                };
                let delay = Arc::clone(&delay);
                std::thread::spawn(move || pass(client, server, Some(&delay)));
                std::thread::spawn(move || pass(server_back, client_back, None));
            }
        });
        Self {
            port: relay_port,
            delay_ms,
        }
    }

    fn slow(&self, by: Duration) {
        self.delay_ms.store(
            u64::try_from(by.as_millis()).expect("milliseconds"),
            Ordering::SeqCst,
        );
    }

    fn fast(&self) {
        self.delay_ms.store(0, Ordering::SeqCst);
    }
}

/// Copies `from` to `to` until either ends, each chunk held for `delay` when it is set.
fn pass(mut from: TcpStream, mut to: TcpStream, delay: Option<&AtomicU64>) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                let held = delay.map_or(0, |delay| delay.load(Ordering::SeqCst));
                if held > 0 {
                    std::thread::sleep(Duration::from_millis(held));
                }
                if to.write_all(&buffer[..read]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// The process's configuration: the Platform and Authority Planes, and with `control` the Control
/// Plane `billing`, on the shared backend `storage` names.
fn configure(dir: &Path, ports: Ports, control: bool, storage: &str) {
    let (planes, peer, billing) = if control {
        (
            "[platform, authority, control]",
            format!("peer:\n  addr: 127.0.0.1:{}\n", ports.peer),
            format!(
                "controlPlane:\n{}",
                hosts::control_plane("billing", ports.billing)
            ),
        )
    } else {
        ("[platform, authority]", String::new(), String::new())
    };
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             {peer}\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: {planes}\n\
             {storage}\
             {platform}\
             authorityPlane:\n  public:\n    {authority}\n\
             {billing}",
            host = hosts::free_port(),
            platform = support::platform(
                ports.platform,
                &format!("https://localhost:{}", ports.authority),
                &support::SHARED
            ),
            authority = hosts::public(ports.authority, "authority-plane", "none", "    "),
        ),
    )
    .expect("the config writes");
}

#[derive(Clone, Copy)]
struct Ports {
    platform: u16,
    authority: u16,
    billing: u16,
    peer: u16,
}

/// A client trusting the volume's local CA, presenting the certificate `stem`, sending `token`
/// when given.
fn presenting(dir: &Path, stem: &str, token: Option<&str>) -> permguard_client::TlsOptions {
    let tls = dir.join("tls");
    permguard_client::TlsOptions {
        ca_file: Some(tls.join("ca.pem")),
        cert_file: Some(tls.join(format!("{stem}.pem"))),
        key_file: Some(tls.join(format!("{stem}.key"))),
        token: token
            .map(|token| permguard_peer_client::tls::Secret::new(token.as_bytes().to_vec())),
        ..permguard_client::TlsOptions::default()
    }
}

/// The administrator's token toward `resource`.
fn administrator_toward(dir: &Path, authority: u16, resource: &str) -> String {
    permguard_client::authority::client(
        &format!("https://localhost:{authority}"),
        &presenting(dir, "administrator", None),
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .expect("the Authority Plane's client")
    .issue_token(&permguard_client::authority::TokenAsk {
        client_id: ADMINISTRATOR.to_owned(),
        resource: Some(resource.to_owned()),
        ..permguard_client::authority::TokenAsk::default()
    })
    .unwrap_or_else(|failure| panic!("the administrator's token: {}", failure.detail))
    .access_token
}

/// What one pull negotiation of the ledger's `main` answered, and how long it took: its status
/// and body, or the failure of the exchange.
#[derive(Debug)]
struct Pulled {
    answered: Result<(u16, Vec<u8>), String>,
    took: Duration,
}

impl Pulled {
    fn status(&self) -> u16 {
        self.answered.as_ref().map_or(0, |(status, _)| *status)
    }

    fn said(&self) -> String {
        match &self.answered {
            Ok((status, body)) => format!("{status} {}", String::from_utf8_lossy(body)),
            Err(error) => error.clone(),
        }
    }
}

/// The ledger's pull, as a client starts one: everything reachable from `main`, nothing held.
#[derive(Clone)]
struct Puller {
    tls: permguard_client::TlsOptions,
    url: String,
    path: String,
}

impl Puller {
    fn negotiate(&self) -> Pulled {
        let body = permguard_notp::NegotiatePullRequest {
            r#ref: "main".to_owned(),
            at: None,
            have: Vec::new(),
            checkpoint: None,
        }
        .encode()
        .expect("the request encodes");
        let endpoint = permguard_client::Endpoint::parse(&self.url).expect("the endpoint");
        let client =
            permguard_client::http::Client::new(Duration::from_secs(60), self.tls.clone(), true)
                .expect("the client");
        let started = Instant::now();
        let answered = client
            .request_raw(&endpoint, "POST", &self.path, NOTP, Some(&body))
            .map(|answer| (answer.status, answer.body))
            .map_err(|error| error.to_string());
        Pulled {
            answered,
            took: started.elapsed(),
        }
    }
}

/// How long the Authority Plane takes to answer its metadata document, which reads no store.
fn metadata_takes(dir: &Path, authority: u16) -> Duration {
    let started = Instant::now();
    let answer = support::http::exchange(
        "GET",
        &format!("https://localhost:{authority}/.well-known/oauth-authorization-server"),
        &[],
        None,
        Some(&dir.join("tls/ca.pem")),
    )
    .expect("the Authority Plane answers");
    assert_eq!(answer.status, 200, "{}", answer.body);
    started.elapsed()
}

/// Asserts `pulled` was shed at once by the full pool: `unavailable`, `overloaded`.
fn shed(pulled: &Pulled, when: &str) {
    assert_eq!(pulled.status(), 503, "{when}: {}", pulled.said());
    let refusal: serde_json::Value = pulled
        .answered
        .as_ref()
        .ok()
        .and_then(|(_, body)| serde_json::from_slice(body).ok())
        .unwrap_or_else(|| panic!("{when}: a JSON refusal: {}", pulled.said()));
    assert_eq!(
        refusal["code"],
        permguard_core::codes::common::UNAVAILABLE,
        "{when}: {refusal}"
    );
    // The pool's message, then which pool and its bound.
    assert!(
        refusal["message"].as_str().is_some_and(|message| message
            .starts_with(permguard_core::limits::OVERLOADED)
            && message.contains("`control-plane` store pool")),
        "{when}: {refusal}"
    );
    assert!(
        pulled.took < Duration::from_secs(2),
        "{when}: the shed is answered at once, never queued: {:?}",
        pulled.took
    );
}

/// Every file below `dir`, by its path relative to it.
fn files(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut walking = vec![dir.to_path_buf()];
    while let Some(at) = walking.pop() {
        for entry in std::fs::read_dir(&at).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walking.push(path);
            } else if let Ok(relative) = path.strip_prefix(dir) {
                found.push(relative.display().to_string());
            }
        }
    }
    found
}

#[test]
fn p1_a_slow_bucket_holds_the_store_pool_and_sheds_past_it_on_postgresql_and_s3() {
    let test = "p1_a_slow_bucket_holds_the_store_pool_and_sheds_past_it_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (
        permguard_host_postgres::testing::server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
    };
    let scratch = Scratch::new("slow-object-store");
    let dir = scratch.volume("host");
    let schema = permguard_host_postgres::testing::scratch_for(
        &server,
        2,
        &permguard_cli::backend::OWNERS
            .iter()
            .map(|owner| owner.schema)
            .collect::<Vec<_>>(),
    );
    let database =
        permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    // The bucket through the relay, under a prefix of the test's own.
    let relay = Relay::start(&bucket.host, bucket.port);
    let bucket = permguard_s3::Config {
        port: relay.port,
        prefix: format!("slow-{}-{}/", std::process::id(), schema.schema),
        ..bucket
    };
    // The Host's rings kept, as a Control Plane that signs its heads needs them.
    let storage = permguard_host_postgres_s3::testing::shared_storage(&dir, &database, &bucket).replace(
        "keys: { custody: file,",
        "keys: { enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d, custody: file,",
    );
    assert!(storage.contains("enabled: \"true\""), "{storage}");
    let ports = Ports {
        platform: hosts::free_port(),
        authority: hosts::free_port(),
        billing: hosts::free_port(),
        peer: hosts::free_port(),
    };

    // The first start provisions the volume and its local authority; the Control Plane is then
    // given its credential under it.
    configure(&dir, ports, false, &storage);
    hosts::start(&dir).stop();
    hosts::issue_credential(&dir, &dir, "billing", BILLING);
    configure(&dir, ports, true, &storage);
    let pool = POOL.to_string();
    let _running = hosts::start_with(
        &dir,
        &[
            ("TOKIO_WORKER_THREADS", WORKERS),
            (permguard_core::config::SETTING_MAX_BLOCKING, &pool),
            (
                permguard_core::config::SETTING_LIMITS_REQUEST_TIMEOUT,
                REQUEST_TIMEOUT,
            ),
        ],
    );
    let cli = Cli {
        first: dir.clone(),
        platform: ports.platform,
    };

    // A ledger holding the example's policies, pushed through a workspace remote: objects in the
    // bucket a pull reads.
    cli.attach(
        ADMINISTRATOR,
        BILLING,
        &[
            "zone-manager@plane/control/*",
            "ledger-manager@plane/control/tenant/platform/profile/native/*",
            "ledger-pusher@plane/control/tenant/platform/profile/native/*",
        ],
    );
    let created = cli.toward(BILLING, ports.billing, &["zones", "create", "main"]);
    assert_eq!(created.status, 0, "{}", created.said);
    let zone = created.report["zone"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the zone's id")
        .to_owned();
    let created = cli.toward(
        BILLING,
        ports.billing,
        &["ledgers", "create", "policies", "--zone", "main"],
    );
    assert_eq!(created.status, 0, "{}", created.said);
    let ledger = created.report["ledger"]["id"]
        .as_str()
        .or_else(|| created.report["id"].as_str())
        .expect("the ledger's id")
        .to_owned();
    let workspace = scratch.0.join("workspace");
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/basics");
    for file in files(&example) {
        let to = workspace.join(&file);
        std::fs::create_dir_all(to.parent().expect("a parent")).expect("created");
        std::fs::copy(example.join(&file), to).expect("copied");
    }
    let at = workspace.display().to_string();
    let url = format!("https://localhost:{}", ports.billing);
    cli.ok(&["-w", &at, "init"]);
    cli.ok(&[
        "-w",
        &at,
        "remote",
        "add",
        "origin",
        BILLING,
        "--url",
        &url,
        "--identity",
        &hosts::identity_of(&dir),
    ]);
    cli.ok(&[
        "-w",
        &at,
        "checkout",
        "origin/tenants/platform/profile/native/zones/main/ledgers/policies",
    ]);
    cli.ok(&["-w", &at, "apply", "-m", "the example's policies"]);

    // Every token asked before the bucket is slowed: the Authority Plane keeps its state on the
    // same backend.
    let token = administrator_toward(&dir, ports.authority, BILLING);
    let puller = Puller {
        tls: presenting(&dir, "administrator", Some(&token)),
        url,
        path: format!("/notp/v1/zones/{zone}/ledgers/{ledger}/pull/negotiate"),
    };
    let served = puller.negotiate();
    assert_eq!(served.status(), 200, "{}", served.said());
    let usual = (0..3)
        .map(|_| metadata_takes(&dir, ports.authority))
        .max()
        .expect("three answers");

    // The bucket slowed: as many pulls at once as the pool holds, more than the workers.
    relay.slow(LATE);
    let slowed = Instant::now();
    let held: Vec<_> = (0..POOL)
        .map(|_| {
            let puller = puller.clone();
            std::thread::spawn(move || puller.negotiate())
        })
        .collect();

    // Another surface of the same process answers within its usual time, asked again and again
    // while the pulls wait on the bucket.
    std::thread::sleep(Duration::from_millis(300));
    let mut meanwhile = Duration::ZERO;
    let mut asked = 0;
    while slowed.elapsed() < Duration::from_millis(2500) {
        meanwhile = meanwhile.max(metadata_takes(&dir, ports.authority));
        asked += 1;
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!(
        "p1: the metadata took at most {meanwhile:?} over {asked} asks while the bucket was \
         slow, {usual:?} before"
    );
    assert!(
        meanwhile < usual + Duration::from_secs(1),
        "the Authority Plane answers while the bucket is slow: {meanwhile:?}, usually {usual:?}"
    );
    // A pull past the pool's bound is refused at once, while the others wait on the bucket.
    shed(&puller.negotiate(), "while the pulls wait");

    // Their requests end at the request bound; the pool's threads still wait on the bucket, and
    // the bound still holds.
    let callers: Vec<Pulled> = held
        .into_iter()
        .map(|pull| pull.join().expect("the pull's thread"))
        .collect();
    assert!(
        slowed.elapsed() < LATE,
        "the callers' requests ended before the bucket answered: {:?}",
        slowed.elapsed()
    );
    for pulled in &callers {
        assert!(
            pulled.answered.is_ok(),
            "every caller is answered: {}",
            pulled.said()
        );
        assert_ne!(
            pulled.status(),
            200,
            "no pull is served while the bucket is late: {}",
            pulled.said()
        );
        assert!(
            !pulled.said().contains(permguard_core::limits::OVERLOADED),
            "a pull within the bound is never shed: {}",
            pulled.said()
        );
    }
    shed(&puller.negotiate(), "after the callers' requests ended");
    assert!(
        metadata_takes(&dir, ports.authority) < usual + Duration::from_secs(1),
        "the Authority Plane still answers"
    );

    // The bucket answers again: the pool's threads come back, and the pool serves.
    relay.fast();
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut again = puller.negotiate();
    while again.status() != 200 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        again = puller.negotiate();
    }
    assert_eq!(
        again.status(),
        200,
        "the pool serves again: {}",
        again.said()
    );
}
