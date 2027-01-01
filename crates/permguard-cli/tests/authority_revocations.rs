// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority revocations …` against a real Authority Plane (`req1-iam-community.md`
//! Revocation, Host compromised): the administrator revokes a Host and lists what is revoked, for a
//! person and as JSON; a Host revoked already is answered as such, which is what a call run again
//! after a lost answer meets; an identifier that is no Host's and a caller without the permission
//! are refused. None of them changes anything.

#![allow(clippy::expect_used)]

mod support;

use support::authority::{
    AUTHORITY_PLANE, AUTHORITY_PLANE_ROOT, OPERATORS, answered, as_holder, in_terminal, pki,
    refusal, scratch, serve, workload,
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
