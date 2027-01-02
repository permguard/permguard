// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The start of a server whose database accepts the connection and does not answer: it ends within
//! the connection's wait, saying so, rather than waiting without end beside a proxy that is up
//! before the database it stands for.

#![cfg(unix)]
#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::net::TcpListener;
use std::time::{Duration, Instant};

use support::hosts::{self, Scratch};

/// How long the server waits for its database, and how late a loaded machine may see it end.
const WAIT: Duration = Duration::from_secs(10);
const LATE: Duration = Duration::from_secs(60);

const PASSWORD: &str = "a-password-no-message-holds";

#[test]
fn a_start_on_a_database_that_does_not_answer_ends_within_its_wait_and_says_so() {
    let silent = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = silent.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for mut stream in silent.incoming().flatten() {
            std::thread::spawn(move || {
                let mut read = [0u8; 1024];
                while stream.read(&mut read).is_ok_and(|read| read > 0) {}
            });
        }
    });

    let scratch = Scratch::new("silent-database");
    let dir = scratch.volume("host");
    let storage = permguard_host_postgres_s3::testing::shared_storage(
        &dir,
        &permguard_postgres::Config {
            host: "127.0.0.1".to_owned(),
            port,
            database: "permguard".to_owned(),
            user: "permguard".to_owned(),
            password: Some(PASSWORD.to_owned()),
            schema: Some("permguard".to_owned()),
            tls: permguard_postgres::Tls::Disabled,
            pool: 1,
            wait: WAIT,
            scope_wait: WAIT,
        },
        // Never reached: the database is asked first.
        &permguard_s3::Config {
            host: "127.0.0.1".to_owned(),
            port: 9,
            tls: permguard_s3::Tls::Disabled,
            region: "us-east-1".to_owned(),
            bucket: "permguard".to_owned(),
            prefix: String::new(),
            access_key: "s3-access".to_owned(),
            secret: "a-secret".to_owned().into(),
            session_token: None,
            encryption: None,
            timeout: WAIT,
        },
    );
    let serving = hosts::free_port();
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             admin:\n  addr: 127.0.0.1:{operations}\n  \
             tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: credential }}\n\
             public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
             runtime:\n  planes: [platform, authority]\n\
             {storage}{platform}\
             authorityPlane:\n  public:\n    {authority}\n",
            host = hosts::free_port(),
            operations = hosts::free_port(),
            platform = support::platform(
                hosts::free_port(),
                &format!("https://localhost:{serving}"),
                &support::SHARED
            ),
            authority = hosts::public(serving, "authority-plane", "none", "    "),
        ),
    )
    .expect("the configuration");

    let log = dir.join("stderr.log");
    let asked = Instant::now();
    let mut child = hosts::binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(&log).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    let status = loop {
        if let Some(status) = child.try_wait().expect("the runtime's status") {
            break Some(status);
        }
        if asked.elapsed() > LATE {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let said = std::fs::read_to_string(&log).expect("what it said");
    let status = status.unwrap_or_else(|| panic!("still starting after {LATE:?}: {said}"));
    assert_eq!(status.code(), Some(1), "{said}");
    assert!(
        said.contains("connecting: the database accepted the connection and did not answer in 10s"),
        "{said}"
    );
    assert!(!said.contains(PASSWORD), "{said}");
}
