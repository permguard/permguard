// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority revocations …` against a real Authority Plane (`req1-iam-community.md`
//! Revocation, Host compromised): the administrator revokes a Host and lists what is revoked, for a
//! person and as JSON; a Host revoked already is answered as such, which is what a call run again
//! after a lost answer meets; an identifier that is no Host's and a caller without the permission
//! are refused. None of them changes anything.
//!
//! The revoked Hosts are then carried to a second Authority Plane, which starts with its own state
//! and gives them a token until they are (ISO-017, `req-005-plane-isolation.md`).

#![allow(clippy::expect_used)]

mod support;

use std::path::{Path, PathBuf};
use std::process::Output;

use support::authority::{
    AUTHORITY_PLANE, AUTHORITY_PLANE_ROOT, Ca, Issued, OPERATORS, Served, answered, as_holder,
    in_terminal, pki, refusal, scratch, serve, serve_hosts, workload,
};

#[test]
fn a_host_is_revoked_and_listed_and_every_other_call_is_refused() {
    let dir = scratch("revocations");
    let (ca, certificate, key) = pki(&dir);
    let served = serve(&dir, &certificate, &key, true);
    let ca = ca.to_str().expect("a UTF-8 path").to_owned();
    let endpoint = format!("https://localhost:{}", served.address.port());
    let administrator = &served.administrator;
    let run = |args: &[&str]| as_holder(&dir, &endpoint, &ca, administrator, args);
    let terminal = |args: &[&str]| {
        let output = in_terminal(&dir, &endpoint, &ca, administrator, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).expect("text")
    };
    let list = ["authority", "revocations", "list"];
    let host =
        |at: u8| format!("{AUTHORITY_PLANE_ROOT}/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab{at}");
    let (first, second) = (host(1), host(2));

    assert_eq!(terminal(&list), "no revocations\n");
    assert_eq!(answered(&run(&list)), serde_json::json!([]));

    // Revoked, as JSON the Authority Plane's answer, and for a person one line.
    let revoked = answered(&run(&["authority", "revocations", "revoke-host", &first]));
    assert_eq!(revoked["answer"]["state"], "committed", "{revoked}");
    assert_eq!(revoked["answer"]["tokens_revoked"], 0, "{revoked}");
    assert_eq!(revoked["revocation"]["revoked"], "host", "{revoked}");
    assert_eq!(
        revoked["revocation"]["identifier"],
        first.as_str(),
        "{revoked}"
    );
    let revision = revoked["answer"]["revision"].as_u64().expect("a revision");
    assert_eq!(
        terminal(&["authority", "revocations", "revoke-host", &second]),
        format!(
            "host {second} revoked; revision {}; tokens revoked: 0\n",
            revision + 1
        )
    );

    let listed = answered(&run(&list));
    assert_eq!(listed.as_array().map(Vec::len), Some(2), "{listed}");
    assert_eq!(listed[0], revoked["revocation"], "{listed}");
    let printed = terminal(&list);
    let lines: Vec<Vec<&str>> = printed
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(lines[0], ["KIND", "REVOKED", "CAUSE", "AT"], "{printed}");
    for (line, at) in lines[1..].iter().zip(0..) {
        let said = &listed[at];
        assert_eq!(
            *line,
            [
                "host",
                said["identifier"].as_str().expect("an identifier"),
                "-",
                said["revoked_at"].as_str().expect("a time")
            ],
            "{printed}"
        );
    }

    // Run again, as after an answer that was lost: the Host is revoked, and that is its success.
    let again = ["authority", "revocations", "revoke-host", &first];
    assert_eq!(
        answered(&run(&again)),
        serde_json::json!({
            "answer": { "state": "unchanged" },
            "revocation": { "revoked": "host", "identifier": first },
        })
    );
    assert_eq!(
        terminal(&again),
        format!("host {first} revoked already; nothing changed\n")
    );

    // A caller admitted, whose permissions give neither.
    let auditor = workload("auditor");
    answered(&run(&[
        "authority",
        "identities",
        "create",
        "auditor",
        "--type",
        "administration",
        "--source",
        OPERATORS,
        "--subject",
        &auditor,
    ]));
    answered(&run(&[
        "authority",
        "identities",
        "permissions",
        "attach",
        "auditor",
        "--resource",
        AUTHORITY_PLANE,
        "--permission",
        "auditor@plane/authority",
    ]));
    let holder = served.operators.issue(&dir, &auditor, "auditor");
    let as_auditor = |args: &[&str]| as_holder(&dir, &endpoint, &ca, &holder, args);
    let revoke_third = ["authority", "revocations", "revoke-host", &host(3)];
    for args in [&list[..], &revoke_third[..]] {
        let refused = as_auditor(args);
        assert_eq!(refused.status.code(), Some(64), "{args:?}: {refused:?}");
        assert_eq!(refusal(&refused)["code"], "forbidden", "{refused:?}");
    }

    for (args, code) in [
        (
            ["authority", "revocations", "revoke-host", AUTHORITY_PLANE],
            "invalid_argument",
        ),
        (
            [
                "authority",
                "revocations",
                "revoke-host",
                "permguard://elsewhere.com/global/local-region/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab1",
            ],
            "invalid_argument",
        ),
    ] {
        let refused = run(&args);
        assert_eq!(refused.status.code(), Some(64), "{args:?}: {refused:?}");
        assert_eq!(refusal(&refused)["code"], code, "{args:?}: {refused:?}");
    }
    assert_eq!(answered(&run(&list)), listed, "no refusal changed anything");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The Control Plane the Hosts enroll at, by its identifier alone.
const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/default";

/// An Authority Plane of its own state, where every Host is given a token by its certificate, and
/// three Hosts hold one: a private CA's, no SPIFFE anywhere.
struct Authority {
    dir: PathBuf,
    ca: String,
    endpoint: String,
    served: Served,
    hosts: Vec<Issued>,
}

impl Authority {
    fn start(tag: &str) -> Self {
        let dir = scratch(tag);
        let (ca, certificate, key) = pki(&dir);
        let served = serve_hosts(&dir, &certificate, &key);
        // The CA of the Hosts, trusted by the source the platform record names.
        let authority = Ca::new("hosts");
        let anchor = authority.write(&dir, "hosts");
        let source = dir.join("local.yaml");
        std::fs::write(
            &source,
            format!(
                "name: local\nkind: x509\nanchor: {{ file: {} }}\n",
                text(&anchor)
            ),
        )
        .expect("written");
        let started = Self {
            ca: ca.to_str().expect("a UTF-8 path").to_owned(),
            endpoint: format!("https://localhost:{}", served.address.port()),
            hosts: (1..=3)
                .map(|at| authority.issue(&dir, &host(at), &format!("host-{at}")))
                .collect(),
            dir,
            served,
        };
        let every_host = format!("{AUTHORITY_PLANE_ROOT}/host/");
        for args in [
            &[
                "authority",
                "identity-sources",
                "create",
                "--type",
                "administration",
                "--file",
                text(&source),
            ][..],
            &[
                "authority",
                "identities",
                "create",
                "hosts",
                "--source",
                "local",
                "--identifier",
                &every_host,
            ],
            &[
                "authority",
                "identities",
                "permissions",
                "attach",
                "hosts",
                "--resource",
                CONTROL_PLANE,
                "--permission",
                "hosts.enroll@plane/control/*",
            ],
        ] {
            answered(&started.run(args));
        }
        started
    }

    fn run(&self, args: &[&str]) -> Output {
        let administrator = &self.served.administrator;
        as_holder(&self.dir, &self.endpoint, &self.ca, administrator, args)
    }

    fn terminal(&self, args: &[&str]) -> Output {
        let administrator = &self.served.administrator;
        in_terminal(&self.dir, &self.endpoint, &self.ca, administrator, args)
    }

    /// What the Authority Plane answers the Host `at`, from 1, asking for a token toward the
    /// Control Plane it enrolls at.
    fn token(&self, at: usize) -> Result<(), String> {
        let out = self.dir.join("token");
        let asked = as_holder(
            &self.dir,
            &self.endpoint,
            &self.ca,
            &self.hosts[at - 1],
            &[
                "authority",
                "token",
                "--resource",
                CONTROL_PLANE,
                "--out",
                text(&out),
            ],
        );
        let _ = std::fs::remove_file(&out);
        if asked.status.success() {
            return Ok(());
        }
        Err(refusal(&asked)["code"].as_str().expect("a code").to_owned())
    }

    fn listed(&self) -> serde_json::Value {
        answered(&self.run(&["authority", "revocations", "list"]))
    }
}

impl Drop for Authority {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn host(at: u8) -> String {
    format!("{AUTHORITY_PLANE_ROOT}/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab{at}")
}

fn text(path: &Path) -> &str {
    path.to_str().expect("a UTF-8 path")
}

/// ISO-017: a Host revoked at one Authority Plane gets no token at another once `apply` has
/// carried it there, and got one until then; the one not revoked keeps its own. Applied again the
/// file revokes nothing, and nothing changes there.
#[test]
fn iso_017_revoked_hosts_carried_to_another_authority_plane_get_no_token() {
    let (old, new) = (Authority::start("carry-old"), Authority::start("carry-new"));
    for at in [1, 3] {
        answered(&old.run(&["authority", "revocations", "revoke-host", &host(at)]));
    }
    for at in 1..=3 {
        assert_eq!(new.token(at), Ok(()), "host {at}, before the apply");
    }

    let file = old.dir.join("revoked-hosts.yaml");
    let exported = old.terminal(&["authority", "revocations", "export", "--out", text(&file)]);
    assert!(exported.status.success(), "{exported:?}");
    assert!(
        exported.stdout.is_empty() && exported.stderr.is_empty(),
        "the file is the answer, and no key is denied there: {exported:?}"
    );
    let written = std::fs::read_to_string(&file).expect("the file");
    let times: Vec<String> = old
        .listed()
        .as_array()
        .expect("a list")
        .iter()
        .map(|held| held["revoked_at"].as_str().expect("a time").to_owned())
        .collect();
    assert_eq!(
        written,
        format!(
            "version: 1\ntrust_domain: cluster.local\npartition: global\n\
             authority_plane: {AUTHORITY_PLANE}\nrevision: 2\ncount: 2\nhosts:\n\
             - identifier: {}\n  revoked_at: {}\n- identifier: {}\n  revoked_at: {}\n",
            host(1),
            times[0],
            host(3),
            times[1]
        )
    );
    // The file that exists is never written over, and the answer says what one holds.
    let again = old.run(&["authority", "revocations", "export", "--out", text(&file)]);
    assert_eq!(again.status.code(), Some(64), "{again:?}");
    let second = old.dir.join("second.yaml");
    assert_eq!(
        answered(&old.run(&["authority", "revocations", "export", "--out", text(&second)])),
        serde_json::json!({
            "file": text(&second),
            "trust_domain": "cluster.local",
            "partition": "global",
            "authority_plane": AUTHORITY_PLANE,
            "revision": 2,
            "hosts": 2,
            "keys_not_exported": { "reported": 0, "crl": 0 },
        })
    );

    let apply = ["authority", "revocations", "apply", "--file", text(&file)];
    let dry = new.terminal(&[&apply[..], &["--dry-run"]].concat());
    assert!(dry.status.success(), "{dry:?}");
    assert_eq!(
        String::from_utf8_lossy(&dry.stdout),
        "would revoke:    2\nalready revoked: 0\n"
    );
    assert_eq!(new.token(1), Ok(()), "a dry run revokes nothing");
    assert_eq!(new.listed(), serde_json::json!([]));

    // One of the two is revoked there already: counted, and no failure.
    answered(&new.run(&["authority", "revocations", "revoke-host", &host(3)]));
    let applied = new.terminal(&apply);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(
        String::from_utf8_lossy(&applied.stdout),
        "revoked:         1\nalready revoked: 1\nrefused:         0\n"
    );
    for (at, given) in [
        (1, Err("invalid_client".to_owned())),
        (2, Ok(())),
        (3, Err("invalid_client".to_owned())),
    ] {
        assert_eq!(new.token(at), given, "host {at}, after the apply");
    }

    let listed = new.listed();
    assert_eq!(
        answered(&new.run(&apply)),
        serde_json::json!({
            "file": text(&file),
            "authority_plane": AUTHORITY_PLANE,
            "dry_run": false,
            "revoked": [],
            "already_revoked": [host(1), host(3)],
            "refused": [],
            "not_sent": [],
        })
    );
    assert_eq!(new.listed(), listed, "applied again, nothing changes");
}

/// ISO-017: a file of another trust domain, or one that is not whole, is refused before anything
/// is revoked; so is a caller that may not.
#[test]
fn iso_017_a_file_of_another_trust_domain_changes_nothing() {
    let new = Authority::start("carry-refused");
    let file = new.dir.join("revoked-hosts.yaml");
    let apply = ["authority", "revocations", "apply", "--file", text(&file)];
    let written = |org: &str, count: usize| {
        let root = format!("permguard://{org}/global/eu-west-1/platform");
        let text = format!(
            "version: 1\ntrust_domain: {org}\npartition: global\n\
             authority_plane: {root}/authority-plane\nrevision: 9\ncount: {count}\nhosts:\n\
             - identifier: {root}/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab1\n  \
             revoked_at: 2026-11-03T09:12:44Z\n"
        );
        std::fs::write(&file, text).expect("written");
    };
    for (org, count, why) in [
        ("elsewhere.com", 1, "nothing is revoked"),
        ("cluster.local", 2, "it is not the whole file"),
    ] {
        written(org, count);
        let refused = new.run(&apply);
        assert_eq!(refused.status.code(), Some(64), "{refused:?}");
        let refused = refusal(&refused);
        assert!(
            refused["message"]
                .as_str()
                .is_some_and(|said| said.contains(why)),
            "{refused}"
        );
        assert_eq!(new.listed(), serde_json::json!([]), "{org}");
    }

    // A caller without the permission.
    written("cluster.local", 1);
    let auditor = workload("auditor");
    for args in [
        &[
            "authority",
            "identities",
            "create",
            "auditor",
            "--type",
            "administration",
            "--source",
            OPERATORS,
            "--subject",
            &auditor,
        ][..],
        &[
            "authority",
            "identities",
            "permissions",
            "attach",
            "auditor",
            "--resource",
            AUTHORITY_PLANE,
            "--permission",
            "auditor@plane/authority",
        ],
    ] {
        answered(&new.run(args));
    }
    let holder = new.served.operators.issue(&new.dir, &auditor, "auditor");
    let refused = as_holder(&new.dir, &new.endpoint, &new.ca, &holder, &apply);
    assert_eq!(refused.status.code(), Some(64), "{refused:?}");
    assert_eq!(refusal(&refused)["code"], "forbidden", "{refused:?}");
    assert_eq!(new.listed(), serde_json::json!([]));
}
