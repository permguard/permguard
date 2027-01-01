// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The CLI, run as the binary people run — offline.
//!
//! Everything here is hermetic: a fresh scratch directory per test, no
//! network, no server. What is asserted is the *interface*: exit statuses
//! (they are documented, scripts depend on them), the three output formats,
//! the failure sentences, and the guards — the lock, the layout gate.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The binary, naming the Planes every command toward one names, by identifier
/// (`req1-iam-community.md` CLI): the development ones; each test reaches them at the endpoint it
/// gives.
fn permguard() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
    command
        .env(
            "PERMGUARD_CONTROL_PLANE",
            "permguard://cluster.local/global/local-region/platform/control-plane/default",
        )
        .env(
            "PERMGUARD_DATA_PLANE",
            "permguard://cluster.local/global/local-region/platform/data-plane/default",
        );
    command
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-test-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    dir
}

fn run(workdir: &Path, args: &[&str]) -> Output {
    permguard()
        .arg("-w")
        .arg(workdir)
        .args(args)
        // Hermetic: no operator configuration, no environment surprises.
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .env_remove("PERMGUARD_TLS_CA_FILE")
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Whether `text` reports a path that does not exist, in the words of the platform that reported
/// it: Unix's `No such file or directory`, Windows' `cannot find the file` and `cannot find the
/// path` (os errors 2 and 3). An assertion on one platform's words alone checks nothing elsewhere.
fn not_found(text: &str) -> bool {
    [
        "No such file",
        "cannot find the file",
        "cannot find the path",
    ]
    .iter()
    .any(|words| text.contains(words))
}

/// A small authorable workspace: one Cedar partition, two policies.
fn write_sources(dir: &Path) {
    std::fs::write(
        dir.join("manifest.yml"),
        concat!(
            "metadata:\n  kind: policy\n  name: cli-test\n",
            "runtimes:\n  cedar:\n    language: { name: cedar, constraint: \">=4.0.0\" }\n",
            "    engine: { name: permguard, constraint: \">=0.1.0\" }\n",
            "partitions:\n  app: { runtime: cedar, schema: false }\n",
            "profiles:\n  default: { type: permguard.api.pdp.native.v1, partitions: [app] }\n",
        ),
    )
    .expect("the manifest writes");
    std::fs::create_dir_all(dir.join("app")).expect("the partition exists");
    std::fs::write(
        dir.join("app/rules.cedar"),
        "@alias(\"readers\")\npermit(principal, action == Action::\"read\", resource);\n\
         @alias(\"writers\")\npermit(principal, action == Action::\"write\", resource);\n",
    )
    .expect("the policy writes");
}

// ---- identity and configuration ------------------------------------------------------------

#[test]
fn version_answers_in_all_three_formats() {
    let dir = scratch("version");

    let terminal = run(&dir, &["version"]);
    assert!(terminal.status.success());
    assert!(stdout(&terminal).contains(env!("CARGO_PKG_VERSION")));

    let json = run(&dir, &["-o", "json", "version"]);
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout(&json)).expect("the JSON output parses");
    assert_eq!(parsed["version"], env!("CARGO_PKG_VERSION"));

    let yaml = run(&dir, &["-o", "yaml", "version"]);
    assert!(stdout(&yaml).contains("version:"));
}

/// `--version`, `-V` and `version` are one question. A flag that grew its own answer would be a
/// second version report to keep in step with the first, which is how the two drift apart.
#[test]
fn the_version_flag_answers_exactly_as_the_version_command_does() {
    let dir = scratch("version-flag");

    for format in ["terminal", "json", "yaml"] {
        let command = run(&dir, &["-o", format, "version"]);
        let long = run(&dir, &["-o", format, "--version"]);
        let short = run(&dir, &["-o", format, "-V"]);

        assert!(command.status.success());
        assert_eq!(stdout(&long), stdout(&command), "-o {format}");
        assert_eq!(stdout(&short), stdout(&command), "-o {format}");
    }
}

#[test]
fn completion_prints_a_shell_script() {
    let dir = scratch("completion");
    let output = run(&dir, &["completion", "zsh"]);

    assert!(output.status.success());
    assert!(stdout(&output).contains("permguard"));
}

#[test]
fn config_set_get_show_reset_round_trip() {
    let dir = scratch("config");

    let set = run(
        &dir,
        &[
            "config",
            "set",
            "control-plane.endpoint",
            "http://10.0.0.9:6443",
        ],
    );
    assert!(set.status.success(), "{}", stderr(&set));

    let get = run(&dir, &["config", "get", "control-plane.endpoint"]);
    assert_eq!(stdout(&get).trim(), "http://10.0.0.9:6443");

    let show = run(&dir, &["-o", "json", "config", "show"]);
    assert!(stdout(&show).contains("10.0.0.9"), "{}", stdout(&show));

    let reset = run(&dir, &["config", "reset", "control-plane.endpoint"]);
    assert!(reset.status.success(), "{}", stderr(&reset));
    // No default: an endpoint overrides resolution, and nothing stands in for it.
    let get = run(&dir, &["config", "get", "control-plane.endpoint"]);
    assert_eq!(stdout(&get).trim(), "", "{}", stdout(&get));
}

#[test]
fn config_set_accepts_grpc_endpoints() {
    let dir = scratch("config-grpc");

    for (key, endpoint) in [
        ("control-plane.endpoint", "grpc://10.0.0.9:6443"),
        ("data-plane.endpoint", "grpcs://10.0.0.9:7443"),
    ] {
        let set = run(&dir, &["config", "set", key, endpoint]);
        assert!(set.status.success(), "{}", stderr(&set));

        let get = run(&dir, &["config", "get", key]);
        assert!(get.status.success(), "{}", stderr(&get));
        assert_eq!(stdout(&get).trim(), endpoint);
    }
}

#[test]
fn an_unknown_setting_is_a_usage_error() {
    let dir = scratch("config-unknown");
    let output = run(&dir, &["config", "get", "no.such.setting"]);

    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
}

/// CL CLI, CL Configuration: the Authority Plane's address is gone with `auth.client.authority*`;
/// a command line or an environment that still gives it is refused with what replaces it, the
/// Platform Plane's address, never ignored or met with a generic parse error.
#[test]
fn the_authority_endpoint_is_refused_naming_the_platform_endpoint() {
    let dir = scratch("authority-endpoint");
    for args in [
        &[
            "--authority-endpoint",
            "https://ap.acme.com:8443",
            "zones",
            "list",
        ][..],
        &[
            "--authority-endpoint=https://ap.acme.com:8443",
            "authority",
            "whoami",
        ][..],
        &[
            "-o",
            "json",
            "zones",
            "list",
            "--authority-endpoint",
            "https://ap.acme.com:8443",
        ][..],
    ] {
        let output = run(&dir, args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&output)
        );
        let said = stderr(&output);
        assert!(said.contains("--authority-endpoint"), "{said}");
        assert!(said.contains("--platform-endpoint"), "{said}");
        assert!(said.contains("auth.client.platform_endpoint"), "{said}");
    }
    let output = permguard()
        .arg("-w")
        .arg(&dir)
        .args(["zones", "list"])
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env("PERMGUARD_AUTHORITY_ENDPOINT", "https://ap.acme.com:8443")
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary runs");
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    let said = stderr(&output);
    assert!(said.contains("PERMGUARD_AUTHORITY_ENDPOINT"), "{said}");
    assert!(said.contains("PERMGUARD_PLATFORM_ENDPOINT"), "{said}");
    // The Platform Plane's own setting is no removed one.
    let output = run(&dir, &["config", "get", "auth.client.platform_endpoint"]);
    assert_ne!(output.status.code(), Some(64), "{}", stderr(&output));
}

// ---- the workspace, offline -----------------------------------------------------------------

#[test]
fn init_validate_plan_and_status_work_offline() {
    let dir = scratch("workspace");
    write_sources(&dir);

    let init = run(&dir, &["init", "cli-test"]);
    assert!(init.status.success(), "{}", stderr(&init));
    assert!(dir.join(".permguard/config").exists());

    let validate = run(&dir, &["validate"]);
    assert!(validate.status.success(), "{}", stderr(&validate));
    assert!(stdout(&validate).contains("Valid"), "{}", stdout(&validate));

    let plan = run(&dir, &["-o", "json", "plan"]);
    assert!(plan.status.success(), "{}", stderr(&plan));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&plan)).expect("plan JSON");
    // Two policies, and the manifest: with nothing tracked it is pending too (BUG-0009).
    let changes = parsed["changes"].as_array().expect("changes");
    assert_eq!(changes.len(), 3, "{changes:?}");
    assert!(
        changes
            .iter()
            .any(|change| change["partition"] == "manifest"),
        "{changes:?}"
    );

    let status = run(&dir, &["-o", "yaml", "status"]);
    assert!(status.status.success(), "{}", stderr(&status));
    let text = stdout(&status);
    assert!(text.contains("pending_create: 2"), "{text}");
    // The manifest `plan` lists is counted by `status` too: it never says Clean while `plan` has
    // a manifest or a schema change (BUG-0009, BUG-0017).
    assert!(text.contains("pending_update: 1"), "{text}");
    assert!(text.contains("workspace: cli-test"), "{text}");
}

/// A workspace is the manifest, the partitions it declares, `.permguardignore` and `.permguard/`:
/// anything else is refused, not skipped. `notes.txt` at the root is refused by name with the
/// three ways out; `app/typo.cedr` inside a partition — a policy nobody would ever enforce — is
/// refused the same way; and the file `init` wrote is where the usual neighbours are excused.
#[test]
fn a_file_the_workspace_does_not_know_is_refused_until_it_is_moved_removed_or_ignored() {
    let dir = scratch("dirt");
    write_sources(&dir);
    run(&dir, &["init"]);
    let ignores = std::fs::read_to_string(dir.join(".permguardignore")).expect("init wrote it");
    assert!(ignores.contains("tests/"), "{ignores}");

    std::fs::write(dir.join("notes.txt"), "todo\n").expect("the note is written");
    std::fs::write(
        dir.join("app/typo.cedr"),
        "permit(principal, action, resource);\n",
    )
    .expect("the typo is written");
    let refused = run(&dir, &["validate"]);
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    let said = stderr(&refused);
    for expected in ["notes.txt", "app/typo.cedr", ".permguardignore"] {
        assert!(said.contains(expected), "{said}");
    }

    std::fs::remove_file(dir.join("app/typo.cedr")).expect("the typo is removed");
    std::fs::write(
        dir.join(".permguardignore"),
        format!("{ignores}notes.txt\n"),
    )
    .expect("the note is excused");
    // What the Finder drops is known without being named, at the root and inside a partition.
    std::fs::write(dir.join(".DS_Store"), "").expect("the Finder was here");
    std::fs::write(dir.join("app/.DS_Store"), "").expect("and here");
    let valid = run(&dir, &["validate"]);
    assert!(valid.status.success(), "{}", stderr(&valid));
}

#[test]
fn a_directory_without_a_workspace_refuses_with_the_way_in() {
    let dir = scratch("no-workspace");
    let output = run(&dir, &["status"]);

    assert_eq!(output.status.code(), Some(64));
    assert!(
        stderr(&output).contains("permguard init"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn an_unsupported_language_at_init_is_refused_naming_the_built_ins() {
    let dir = scratch("bad-language");
    let output = run(&dir, &["init", "x", "--language", "cobol"]);

    assert_eq!(output.status.code(), Some(64));
    assert!(stderr(&output).contains("cedar"), "{}", stderr(&output));
}

#[test]
fn a_duplicate_alias_is_refused_naming_both_declarations() {
    let dir = scratch("dup-alias");
    write_sources(&dir);
    std::fs::write(
        dir.join("app/other.cedar"),
        "@alias(\"readers\")\npermit(principal, action == Action::\"list\", resource);\n",
    )
    .expect("the second policy writes");

    assert!(run(&dir, &["init", "cli-test"]).status.success());
    let output = run(&dir, &["validate"]);

    assert_eq!(output.status.code(), Some(64));
    let text = stderr(&output);
    assert!(text.contains("readers"), "{text}");
}

/// A file of two policies builds by default; with `workspace.one_policy_per_file` on, `validate`
/// refuses it, naming the file and where the second policy begins, and `config set` takes only a
/// switch's two values.
#[test]
fn one_policy_per_file_is_a_teams_choice_and_validate_honours_it() {
    let dir = scratch("one-policy");
    write_sources(&dir);
    std::fs::write(
        dir.join("app/two.cedar"),
        "@alias(\"first\")\npermit(principal, action == Action::\"a\", resource);\n\n@alias(\"second\")\npermit(principal, action == Action::\"b\", resource);\n",
    )
    .expect("the file of two policies writes");
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    // The test's own configuration file sits in the workspace: excused, as any neighbour is.
    let ignores = std::fs::read_to_string(dir.join(".permguardignore")).expect("init wrote it");
    std::fs::write(
        dir.join(".permguardignore"),
        format!("{ignores}cli-config.yml\n"),
    )
    .expect("the configuration is excused");

    let by_default = run(&dir, &["validate"]);
    assert!(by_default.status.success(), "{}", stderr(&by_default));

    let refused_value = run(
        &dir,
        &["config", "set", "workspace.one_policy_per_file", "yes"],
    );
    assert_eq!(
        refused_value.status.code(),
        Some(64),
        "{}",
        stderr(&refused_value)
    );
    let set = run(
        &dir,
        &["config", "set", "workspace.one_policy_per_file", "true"],
    );
    assert!(set.status.success(), "{}", stderr(&set));

    let refused = run(&dir, &["validate"]);
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    let said = stderr(&refused);
    assert!(
        said.contains("app/two.cedar: holds 2 policies, the second at line 4 column 1"),
        "{said}"
    );

    let off = run(
        &dir,
        &["config", "set", "workspace.one_policy_per_file", "false"],
    );
    assert!(off.status.success(), "{}", stderr(&off));
    let valid = run(&dir, &["validate"]);
    assert!(valid.status.success(), "{}", stderr(&valid));

    // The environment states it too, over the file.
    let from_environment = permguard()
        .arg("-w")
        .arg(&dir)
        .arg("validate")
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env("PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE", "true")
        .env("NO_COLOR", "1")
        .output()
        .expect("the binary runs");
    assert_eq!(
        from_environment.status.code(),
        Some(64),
        "{}",
        stderr(&from_environment)
    );
}

/// The same policy twice in one file is named once, as one file's problem.
#[test]
fn the_same_policy_twice_in_a_file_is_named_once() {
    let dir = scratch("twice");
    write_sources(&dir);
    // Three times: one problem, said once, never "twice" (BUG-0246).
    std::fs::write(
        dir.join("app/twice.cedar"),
        "permit(principal, action == Action::\"c\", resource);\npermit(principal, action == Action::\"c\", resource);\npermit(principal, action == Action::\"c\", resource);\n",
    )
    .expect("the file writes");
    assert!(run(&dir, &["init", "cli-test"]).status.success());

    let output = run(&dir, &["validate"]);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    let said = stderr(&output);
    assert!(
        said.contains("app/twice.cedar: the same policy ("),
        "{said}"
    );
    assert_eq!(
        said.matches("appears more than once in it").count(),
        1,
        "{said}"
    );
    assert!(!said.contains("appears twice"), "{said}");
    assert!(!said.contains("appears in both"), "{said}");

    // An alias declared twice in one file names the file once; across two files, both.
    std::fs::write(
        dir.join("app/twice.cedar"),
        "@alias(\"docs\")\npermit(principal, action == Action::\"c\", resource);\n@alias(\"docs\")\npermit(principal, action == Action::\"d\", resource);\n",
    )
    .expect("the file writes");
    let said = stderr(&run(&dir, &["validate"]));
    assert!(
        said.contains("app/twice.cedar: the alias `docs` is declared more than once in it"),
        "{said}"
    );
    assert!(
        !said.contains("app/twice.cedar and app/twice.cedar"),
        "{said}"
    );
    std::fs::write(
        dir.join("app/twice.cedar"),
        "@alias(\"docs\")\npermit(principal, action == Action::\"c\", resource);\n",
    )
    .expect("the file writes");
    std::fs::write(
        dir.join("app/other.cedar"),
        "@alias(\"docs\")\npermit(principal, action == Action::\"d\", resource);\n",
    )
    .expect("the file writes");
    let said = stderr(&run(&dir, &["validate"]));
    assert!(said.contains("is declared in both app/"), "{said}");
}

// ---- the guards ------------------------------------------------------------------------------

#[test]
fn a_held_lock_refuses_the_second_command_and_names_the_holder() {
    let dir = scratch("lock");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());

    // BUG-0212: a lock file a command that died left behind locks nothing.
    std::fs::write(dir.join(".permguard/lock"), "pid 424242").expect("the lock writes");
    let output = run(&dir, &["plan"]);
    assert!(output.status.success(), "{}", stderr(&output));

    // A lock a live process holds is honoured, named, and not the caller's mistake.
    let mut held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join(".permguard/lock"))
        .expect("the lock opens");
    held.try_lock().expect("this process holds the lock");
    {
        use std::io::{Seek as _, Write as _};
        held.set_len(0).expect("emptied");
        held.seek(std::io::SeekFrom::Start(0)).expect("rewound");
        held.write_all(b"pid 424242").expect("the holder writes");
    }
    let output = run(&dir, &["-o", "json", "plan"]);
    assert_eq!(output.status.code(), Some(69));
    let refused: serde_json::Value =
        serde_json::from_slice(&output.stderr).expect("a JSON refusal");
    assert_eq!(refused["class"], "unavailable", "{refused}");
    assert_eq!(refused["code"], "workspace_locked", "{refused}");
    let message = refused["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("pid 424242") || message.contains("holder unknown"),
        "{message}"
    );

    // Read-only commands never take the lock.
    let history = run(&dir, &["history"]);
    assert!(history.status.success(), "{}", stderr(&history));
    held.unlock().expect("released");
}

/// BUG-0214: a remote name is one a reference can carry and a terminal shows as written.
#[test]
fn a_remote_name_a_reference_cannot_carry_is_refused() {
    let dir = scratch("remote-names");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    for name in [
        "a/b",
        "",
        "n\nl",
        "c\tt",
        "e\u{1b}x",
        "origin ",
        "..",
        "-x",
        "ü",
        &"r".repeat(64),
    ] {
        let output = run(&dir, &["remote", "add", "--", name, "http://127.0.0.1:1"]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{name:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("is not a remote name"),
            "{name:?}: {}",
            stderr(&output)
        );
    }
    let config = std::fs::read_to_string(dir.join(".permguard/config")).expect("the config");
    assert!(!config.contains("a/b"), "nothing is saved: {config}");
}

/// BUG-0111: a checkout that fails leaves the workspace's configuration as it was, a remote it
/// named and could not reach included.
#[test]
fn a_failed_checkout_leaves_the_configuration_unchanged() {
    let dir = scratch("checkout-failed");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    let before = std::fs::read(dir.join(".permguard/config")).expect("the config");
    let output = run(
        &dir,
        &[
            "checkout",
            "nosuch/tenants/platform/profile/native/zones/acme/ledgers/main",
        ],
    );
    assert!(!output.status.success(), "nothing listens there");
    assert_eq!(
        std::fs::read(dir.join(".permguard/config")).expect("the config"),
        before,
        "the configuration is unchanged"
    );
}

#[test]
fn a_workspace_written_by_another_layout_is_refused_with_the_way_out() {
    let dir = scratch("layout-gate");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());

    let config = dir.join(".permguard/config");
    let text = std::fs::read_to_string(&config).expect("the config reads");
    std::fs::write(&config, text.replace("version = 3", "version = 4")).expect("rewrites");

    let output = run(&dir, &["status"]);
    assert_eq!(output.status.code(), Some(64));
    let text = stderr(&output);
    assert!(text.contains("layout v4"), "{text}");
    assert!(text.contains("re-clone"), "{text}");
}

/// `req1-iam-community.md` Iteration 3: a workspace of the layout before Permguard IDs is refused,
/// never converted, and the refusal names the reference it is cloned again by.
#[test]
fn a_workspace_of_before_permguard_ids_is_refused_with_the_new_form() {
    let dir = scratch("layout-before-ids");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());

    let config = dir.join(".permguard/config");
    let text = std::fs::read_to_string(&config).expect("the config reads");
    assert!(text.contains("version = 3"), "{text}");
    std::fs::write(&config, text.replace("version = 3", "version = 2")).expect("rewrites");

    let output = run(&dir, &["status"]);
    assert_eq!(output.status.code(), Some(64));
    let text = stderr(&output);
    assert!(text.contains("layout v2, before Permguard IDs"), "{text}");
    assert!(
        text.contains("permguard://<org>/<partition>/<region>/<tenant>/control-plane/<name>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>"),
        "{text}"
    );
}

// ---- objects ---------------------------------------------------------------------------------

/// BUG-0065, DEC-0008 option A: one object damaged at rest is listed as `corrupt` beside every
/// other, the prune still runs and keeps it, and `list`, `prune` and `cat` of it exit `65` with
/// `object_corrupt`, never `64`.
#[test]
fn a_damaged_object_is_listed_kept_and_exits_65() {
    let dir = scratch("objects-damaged");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    assert!(run(&dir, &["refresh"]).status.success());
    let list = run(&dir, &["-o", "json", "objects", "list"]);
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
    let before = parsed["objects"].as_array().expect("objects").len();
    let found = parsed["objects"]
        .as_array()
        .expect("objects")
        .iter()
        .find(|o| o["kind"] == "blob" && o["staged"] == true)
        .expect("a staged blob exists")
        .clone();
    let blob = found["digest"].as_str().expect("a digest").to_owned();
    let hex = blob.trim_start_matches("sha256:");
    std::fs::write(
        dir.join(".permguard/objects")
            .join(&hex[..2])
            .join(&hex[2..]),
        [0x78, 0x9c, 0xde, 0xad],
    )
    .expect("damaged by hand");

    let list = run(&dir, &["-o", "json", "objects", "list"]);
    assert_eq!(list.status.code(), Some(65), "{}", stderr(&list));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
    let objects = parsed["objects"].as_array().expect("objects");
    assert_eq!(objects.len(), before, "every object is still listed");
    // Still reached by what names it (BUG-0353): `corrupt` by its kind alone, never an orphan.
    let damaged = objects
        .iter()
        .find(|o| o["digest"] == blob.as_str())
        .expect("the damaged blob is listed");
    assert_eq!(damaged["kind"], "corrupt", "{damaged}");
    assert_eq!(
        (&damaged["tracked"], &damaged["staged"]),
        (&found["tracked"], &found["staged"]),
        "{damaged}"
    );
    let failure: serde_json::Value = serde_json::from_str(&stderr(&list)).expect("failure JSON");
    assert_eq!(failure["code"], "object_corrupt");

    let prune = run(&dir, &["-o", "json", "objects", "prune", "--dry-run"]);
    assert_eq!(prune.status.code(), Some(65), "{}", stderr(&prune));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&prune)).expect("prune JSON");
    assert_eq!(parsed["corrupt"], serde_json::json!([blob]));

    let cat = run(&dir, &["-o", "json", "objects", "cat", &blob]);
    assert_eq!(cat.status.code(), Some(65), "{}", stderr(&cat));
    let failure: serde_json::Value = serde_json::from_str(&stderr(&cat)).expect("failure JSON");
    assert_eq!(failure["code"], "object_corrupt");
}

/// An object that could not be written whole fails the command: a file cut short, by a full disk,
/// is never left behind a success.
#[cfg(unix)]
#[test]
fn an_answer_its_output_does_not_take_fails_the_command() {
    let dir = scratch("objects-refused-output");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    assert!(run(&dir, &["refresh"]).status.success());
    let list = run(&dir, &["-o", "json", "objects", "list"]);
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
    let blob = parsed["objects"]
        .as_array()
        .expect("objects")
        .iter()
        .find(|o| o["kind"] == "blob")
        .expect("a blob exists")["digest"]
        .as_str()
        .expect("a digest")
        .to_owned();

    let cat = |view| vec!["objects", "cat", &blob, view];
    let views = ["--raw", "--content", "--human", "--inspect"].map(cat);
    for args in views
        .into_iter()
        .chain([vec!["--help"], vec!["help", "zones"], vec![]])
    {
        // A datagram socket with no peer: every write to it fails, and none as a closed pipe.
        let refusing = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        let output = permguard()
            .arg("-w")
            .arg(&dir)
            .args(&args)
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .stdout(std::process::Stdio::from(std::os::fd::OwnedFd::from(
                refusing,
            )))
            .output()
            .expect("runs");
        assert_eq!(
            output.status.code(),
            Some(70),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("writing the output"),
            "{args:?}: {}",
            stderr(&output)
        );
    }
}

#[test]
fn objects_list_and_every_cat_view_answer() {
    let dir = scratch("objects");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    assert!(run(&dir, &["refresh"]).status.success());

    let list = run(&dir, &["-o", "json", "objects", "list"]);
    assert!(list.status.success(), "{}", stderr(&list));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
    let objects = parsed["objects"].as_array().expect("objects");
    assert!(!objects.is_empty());
    // Nothing is tracked yet: everything staged, nothing from a remote head.
    assert!(
        objects
            .iter()
            .all(|o| o["staged"] == true && o["tracked"] == false)
    );

    let blob = objects
        .iter()
        .find(|o| o["kind"] == "blob")
        .expect("a blob exists")["digest"]
        .as_str()
        .expect("a digest")
        .to_owned();
    let tree = objects
        .iter()
        .find(|o| o["kind"] == "tree")
        .expect("a tree exists")["digest"]
        .as_str()
        .expect("a digest")
        .to_owned();

    // Default for a blob: its content, pipeable.
    let content = run(&dir, &["objects", "cat", &blob]);
    assert!(content.status.success());

    // Raw: the canonical CBOR bytes, whatever the kind.
    let raw = run(&dir, &["objects", "cat", &blob, "--raw"]);
    assert!(raw.status.success());
    assert!(!raw.stdout.is_empty());

    // Inspect: typed, and structured under -o json.
    let inspect = run(&dir, &["-o", "json", "objects", "cat", &tree, "--inspect"]);
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&inspect)).expect("inspect JSON");
    assert_eq!(parsed["kind"], "tree");
    assert!(!parsed["entries"].as_array().expect("entries").is_empty());

    // Human: a reading, not an error, for every kind.
    let human = run(&dir, &["objects", "cat", &tree, "--human"]);
    assert!(human.status.success());
    assert!(stdout(&human).contains("tree"), "{}", stdout(&human));

    // Content on a non-blob: refused, pointing at the right views.
    let wrong = run(&dir, &["objects", "cat", &tree, "--content"]);
    assert_eq!(wrong.status.code(), Some(64));
    assert!(stderr(&wrong).contains("--inspect"), "{}", stderr(&wrong));

    // A digest nothing answers to.
    let missing = run(
        &dir,
        &[
            "objects",
            "cat",
            "sha256:00000000000000000000000000000000000000000000000000\
           00000000000000",
        ],
    );
    assert_eq!(missing.status.code(), Some(64));
}

// ---- reaching servers, refused cleanly --------------------------------------------------------

#[test]
fn an_unreachable_server_is_an_error_not_a_hang_or_a_panic() {
    let dir = scratch("unreachable");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());

    // Nothing listens on this port; the refusal must be clean on both transports, and it is the
    // world's, not the caller's: exit 69, class `unavailable`, as every other command says a plane
    // it cannot reach (BUG-0002).
    // The remote is named by its identifier and reached at its `--url`; its first contact is a
    // proof, so it needs the anchor the proof is checked from, and under it a Plane is reached
    // over TLS alone (D-1069).
    let anchor = dir.join("anchor.pem");
    std::fs::write(
        &anchor,
        permguard_host_core::x509::testing::Ca::new("acme.com", None).pem(),
    )
    .expect("the anchor");
    let anchor = anchor.display().to_string();
    let reference = "permguard://cluster.local/global/local-region/platform/control-plane/default/tenants/platform/profile/native/zones/acme/ledgers/main";
    for url in ["https://127.0.0.1:1", "grpcs://127.0.0.1:1"] {
        for asked in [
            vec![
                "--platform-anchor",
                &anchor,
                "--platform-endpoint",
                "https://127.0.0.1:1",
                "--platform",
                "permguard://cluster.local/global/local-region/platform/platform-plane",
                "remote",
                "add",
                "origin",
                "permguard://cluster.local/global/local-region/platform/control-plane/default",
                "--url",
                url,
            ],
            vec![
                "--platform-anchor",
                &anchor,
                "--platform-endpoint",
                "https://127.0.0.1:1",
                "--platform",
                "permguard://cluster.local/global/local-region/platform/platform-plane",
                "clone",
                reference,
                "unreachable-clone",
                "--url",
                url,
            ],
        ] {
            let asked: Vec<&str> = asked.iter().map(|word| word.as_ref()).collect();
            let output = run(&dir, &[&["-o", "json"][..], &asked].concat());
            assert_eq!(
                output.status.code(),
                Some(69),
                "{asked:?}: {}",
                stderr(&output)
            );
            let said = stderr(&output);
            assert!(!said.contains("panicked"), "{said}");
            let refused: serde_json::Value =
                serde_json::from_str(said.trim()).unwrap_or_else(|_| panic!("JSON: {said}"));
            assert_eq!(refused["class"], "unavailable", "{asked:?}: {refused}");
            assert!(
                !refused["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("(unavailable/")
            );
        }
    }
}

#[test]
fn skip_verify_over_grpcs_is_refused_with_the_alternative() {
    let dir = scratch("grpcs-skip");
    let output = run(
        &dir,
        &[
            "--tls-skip-verify",
            "--control-endpoint",
            "grpcs://127.0.0.1:1",
            "zones",
            "list",
        ],
    );

    assert_eq!(output.status.code(), Some(64));
    assert!(
        stderr(&output).contains("--tls-ca-file"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn a_malformed_endpoint_names_whats_wrong() {
    let dir = scratch("bad-endpoint");
    let output = run(
        &dir,
        &["--control-endpoint", "127.0.0.1:6443", "zones", "list"],
    );

    assert_eq!(output.status.code(), Some(64));
    assert!(stderr(&output).contains("http://"), "{}", stderr(&output));
}

#[test]
fn reading_decisions_without_a_scope_says_which_three_ways_there_are() {
    let dir = scratch("decisions-scope");
    let output = run(
        &dir,
        &[
            "decisions",
            "list",
            "--control-endpoint",
            "http://127.0.0.1:1",
        ],
    );

    assert_eq!(output.status.code(), Some(64));
    let said = stderr(&output);
    for hint in ["--zone", "workspace", "--pdp"] {
        assert!(said.contains(hint), "{said}");
    }
}

#[test]
fn a_decision_log_that_cannot_be_reached_is_unavailable_not_a_usage_error() {
    let dir = scratch("decisions-down");
    let output = run(
        &dir,
        &[
            "decisions",
            "list",
            "--zone",
            "acme",
            "--ledger",
            "main-ledger",
            "--control-endpoint",
            "http://127.0.0.1:1",
            "-o",
            "json",
        ],
    );

    // The distinction a script depends on: nothing the operator typed is
    // wrong, so retrying later is the right response.
    assert_eq!(output.status.code(), Some(69));
    assert!(
        stderr(&output).contains("decision_log_unreachable"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn verify_asks_for_the_producers_keys_rather_than_pretending() {
    let dir = scratch("decisions-keys");
    let output = run(
        &dir,
        &[
            "decisions",
            "list",
            "--zone",
            "acme",
            "--ledger",
            "main-ledger",
            "--control-endpoint",
            "http://127.0.0.1:1",
            "--verify",
            "--keys",
            "no-such-file.json",
        ],
    );

    assert_eq!(output.status.code(), Some(64));
    assert!(
        stderr(&output).contains("no-such-file.json"),
        "{}",
        stderr(&output)
    );
}

/// `-h`, `--help`, `help <command>` and — where the command has subcommands of its own —
/// `<command> help` are spellings of one question, and the CLI answers them with the same bytes on
/// stdout and a zero status, at the root and at every depth. The unit tests walk the tree and prove
/// the flags are declared alike; only running the binary proves the `help` subcommand is answered
/// by them too.
///
/// A command with no subcommands has no trailing `help`, exactly as it had none before: there,
/// `help` is a value for the positional — `permguard zones create help` names a zone.
#[test]
fn every_spelling_of_help_prints_the_same_help() {
    let dir = scratch("one-help");

    for (path, has_subcommands) in [
        (vec![], true),
        (vec!["zones"], true),
        (vec!["objects"], true),
        (vec!["events"], true),
        (vec!["zones", "create"], false),
        (vec!["decisions", "tail"], false),
        (vec!["events", "list"], false),
        (vec!["events", "verify"], false),
        (vec!["objects", "cat"], false),
    ] {
        let mut flag = path.clone();
        flag.push("-h");
        let expected = run(&dir, &flag);

        assert!(expected.status.success(), "{path:?} -h");
        assert!(expected.stderr.is_empty(), "{path:?} -h wrote to stderr");
        assert!(
            !stdout(&expected).contains("see more with"),
            "{path:?} -h says its help is abridged"
        );

        let mut long = path.clone();
        long.push("--help");

        let mut before = vec!["help"];
        before.extend(path.iter().copied());

        let mut spellings = vec![long, before];

        if has_subcommands {
            let mut after = path.clone();
            after.push("help");
            spellings.push(after);
        }

        for spelling in spellings {
            let got = run(&dir, &spelling);

            assert_eq!(stdout(&got), stdout(&expected), "{spelling:?}");
            assert_eq!(got.status.code(), Some(0), "{spelling:?}");
        }
    }
}

/// A name that is not a command is a usage error, whether or not `help` is typed in front of it.
#[test]
fn help_for_something_that_is_not_a_command_is_a_usage_error() {
    let dir = scratch("help-unknown");
    let output = run(&dir, &["help", "nope"]);

    assert_eq!(output.status.code(), Some(64));
    assert!(output.stdout.is_empty());
    assert!(stderr(&output).contains("nope"), "{}", stderr(&output));
}

/// `permguard test` decides a workspace from its own sources — no plane, no network — and says
/// which case failed and why. The exit status is the contract a pipeline gates on: `0` all passed,
/// `2` the command ran and the workspace did not.
#[test]
fn test_runs_the_cases_of_a_workspace_offline() {
    let dir = scratch("test-cases");
    write_sources(&dir);
    run(&dir, &["init"]);

    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::write(
        dir.join("requests/read.json"),
        r#"{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},
            "resource":{"type":"document","id":"budget"}}"#,
    )
    .or_else(|_| {
        std::fs::create_dir_all(dir.join("requests")).and_then(|()| {
            std::fs::write(
                dir.join("requests/read.json"),
                r#"{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},
                    "resource":{"type":"document","id":"budget"}}"#,
            )
        })
    })
    .expect("the request is written");

    // What the sources actually decide, asserted; then the same case with the answer
    // inverted, to prove the command reports a failure rather than passing everything.
    let truth = {
        std::fs::write(
            dir.join("tests/cases.yml"),
            "- name: alice reads\n  request: ../requests/read.json\n  expect: { decision: permit }\n",
        )
        .expect("the cases are written");

        let output = run(&dir, &["test", "-o", "json"]);
        let report: serde_json::Value =
            serde_json::from_str(&stdout(&output)).expect("the report is json");

        report["cases"][0]["decision"].as_bool().unwrap_or_default()
    };

    let (right, wrong) = if truth {
        ("permit", "deny")
    } else {
        ("deny", "permit")
    };

    std::fs::write(
        dir.join("tests/cases.yml"),
        format!("- name: alice reads\n  request: ../requests/read.json\n  expect: {{ decision: {right} }}\n"),
    )
    .expect("the cases are written");
    let output = run(&dir, &["test"]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    assert!(stdout(&output).contains("1 passed"), "{}", stdout(&output));

    std::fs::write(
        dir.join("tests/cases.yml"),
        format!("- name: alice reads\n  request: ../requests/read.json\n  expect: {{ decision: {wrong} }}\n"),
    )
    .expect("the cases are written");
    let output = run(&dir, &["test"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "a failed case is the workspace's failure, not the command's"
    );
    assert!(stdout(&output).contains("1 failed"), "{}", stdout(&output));
    assert!(
        stdout(&output).contains(&format!("expected {wrong}")),
        "the report says what it expected: {}",
        stdout(&output)
    );
}

/// The three formats, and a workspace with nothing to run.
#[test]
fn test_answers_in_every_format_and_says_when_there_is_nothing_to_run() {
    let dir = scratch("test-formats");
    write_sources(&dir);
    run(&dir, &["init"]);

    let output = run(&dir, &["test"]);
    assert_eq!(output.status.code(), Some(64), "no cases is a usage error");
    assert!(stderr(&output).contains("no cases"), "{}", stderr(&output));

    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");
    std::fs::write(
        dir.join("requests/read.json"),
        r#"{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},
            "resource":{"type":"document","id":"budget"}}"#,
    )
    .expect("the request is written");
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: alice reads\n  request: ../requests/read.json\n  expect: { decision: permit, policies: [readers] }\n",
    )
    .expect("the cases are written");

    for format in ["terminal", "json", "yaml"] {
        let output = run(&dir, &["-o", format, "test"]);
        assert!(output.status.success(), "{format}: {}", stderr(&output));
        assert!(!stdout(&output).is_empty(), "{format} answered nothing");
    }

    let output = run(&dir, &["test", "--list"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("decided none"),
        "--list decides nothing: {}",
        stdout(&output)
    );
}

/// A `--name` that matches nothing names the filter and what it was applied to. It used to say the
/// workspace had no `tests` folder — right after reading that folder and finding cases in it.
#[test]
fn a_name_filter_that_matches_nothing_names_the_filter_not_a_missing_folder() {
    let dir = scratch("test-name-filter");
    write_sources(&dir);
    run(&dir, &["init"]);
    write_one_case(&dir);

    let output = run(&dir, &["test", "--name", "zzz-nonexistent"]);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    let said = stderr(&output);
    assert!(said.contains("no cases"), "{said}");
    assert!(
        said.contains("zzz-nonexistent"),
        "the filter is named: {said}"
    );
    assert!(
        said.contains("1 case(s)"),
        "and what it was applied to: {said}"
    );
    assert!(
        !said.contains("has no `tests` folder"),
        "the folder was read, and is not to blame: {said}"
    );
}

/// One file that is not a list of cases does not stop the others: the valid case runs, the broken
/// file is reported beside it, and the run is not green.
#[test]
fn a_file_that_does_not_read_as_cases_is_reported_and_the_others_still_run() {
    let dir = scratch("test-broken-file");
    write_sources(&dir);
    run(&dir, &["init"]);
    write_one_case(&dir);
    std::fs::write(dir.join("tests/broken.yml"), "invalid: yaml: [[[\n").expect("the broken file");

    let output = run(&dir, &["test", "--name", "alice reads"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "a broken file is a failed run, not a usage error: {}",
        stderr(&output)
    );
    let said = stdout(&output);
    assert!(said.contains("alice reads"), "the valid case ran: {said}");
    assert!(
        said.contains("tests/broken.yml"),
        "the broken file is named: {said}"
    );
    assert!(said.contains("1 file(s) could not be read"), "{said}");

    let output = run(&dir, &["-o", "json", "test"]);
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&output)).expect("the JSON report parses");
    assert_eq!(
        report["unreadable"].as_array().map(Vec::len),
        Some(1),
        "{report}"
    );
    assert_eq!(
        report["unreadable"][0]["source"], "tests/broken.yml",
        "{report}"
    );
    assert_eq!(
        report["cases"].as_array().map(Vec::len),
        Some(1),
        "{report}"
    );
    // Every case line has every field, whatever it decided.
    for field in ["decision", "policies", "evaluations", "error", "problems"] {
        assert!(
            report["cases"][0].get(field).is_some(),
            "`{field}` is present on every case: {report}"
        );
    }
}

/// One case beside its request, the way `test_answers_in_every_format…` writes them.
fn write_one_case(dir: &Path) {
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");
    std::fs::write(
        dir.join("requests/read.json"),
        r#"{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},
            "resource":{"type":"document","id":"budget"}}"#,
    )
    .expect("the request is written");
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: alice reads\n  request: ../requests/read.json\n  expect: { decision: permit, policies: [readers] }\n",
    )
    .expect("the cases are written");
}

/// A value that cannot mean anything is refused where it is typed, before any network: a size or
/// a limit of zero, an empty commit message, a `--since` that is not a timestamp, and a document
/// sent beside the flags that would describe another request.
#[test]
fn a_value_that_cannot_mean_anything_is_refused_before_any_network() {
    let dir = scratch("refused-values");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::write(dir.join("request.json"), "{}").expect("the request is written");

    let scope = [
        "--zone",
        "z",
        "--ledger",
        "l",
        "--control-endpoint",
        "http://127.0.0.1:1",
    ];
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["zones", "list", "--page-size", "0"], "--page-size"),
        (vec!["history", "--limit", "0"], "at least 1"),
        (vec!["apply", "-m", ""], "cannot be empty"),
        (
            vec!["check", "-f", "request.json", "--subject", "user:alice"],
            "cannot be used with",
        ),
        // `--tenant` names the tenant of `--zone`: never a tenant alone.
        (
            vec!["check", "-f", "request.json", "--tenant", "platform"],
            "--zone",
        ),
        (vec!["test", "--remote", "--tenant", "platform"], "--zone"),
        (vec!["events", "list", "--tenant", "platform"], "--zone"),
    ];
    let mut cases = cases;
    for (flag, value, said) in [
        ("--limit", "0", "at least 1"),
        ("--since", "not-a-date", "RFC 3339"),
        ("--since", "1789981824", "RFC 3339"),
        ("--since", "", "RFC 3339"),
    ] {
        let mut argv = vec!["decisions", "list", flag, value];
        argv.extend(scope);
        cases.push((argv, said));
    }
    // The event reads refuse the same, as instants (BUG-0138).
    for (flag, value) in [
        ("--since", "yesterday"),
        ("--until", "tomorrow"),
        ("--since", "2026-10-20"),
    ] {
        let mut argv = vec!["events", "list", flag, value];
        argv.extend(scope);
        cases.push((argv, "RFC 3339"));
    }

    for (argv, said) in cases {
        let output = run(&dir, &argv);
        assert!(!output.status.success(), "{argv:?} was accepted");
        assert!(
            stderr(&output).contains(said),
            "{argv:?} did not say `{said}`: {}",
            stderr(&output)
        );
    }
}

/// Pages count from zero, as every C-like interface counts: `--page 0` is the first page of a
/// zone's ledgers, not a value refused where it is typed. The endpoint answers nothing, so the
/// outcome is the plane being unavailable — which is what proves the request left the parser.
#[test]
fn page_zero_is_the_first_page_and_reaches_the_network() {
    let dir = scratch("page-zero");
    let output = run(
        &dir,
        &[
            "ledgers",
            "list",
            "--zone",
            "acme",
            "--page",
            "0",
            "--control-endpoint",
            "http://127.0.0.1:1",
            "-o",
            "json",
        ],
    );

    let said = stderr(&output);
    assert_eq!(output.status.code(), Some(69), "{said}");
    assert!(!said.contains("--page"), "{said}");
    let failure: serde_json::Value =
        serde_json::from_str(&said).unwrap_or_else(|error| panic!("{said}: {error}"));
    assert_eq!(failure["class"], "unavailable", "{said}");
}

/// `-w` says it is "the directory relative paths are resolved against", and every flag that names
/// a file has to mean it. Before this was true of the TLS material and of nothing else a person
/// types by hand, so `permguard -w somewhere check -f request.json` looked for the request beside
/// the terminal instead of beside the workspace.
#[test]
fn every_path_a_flag_names_is_read_from_the_working_directory() {
    let dir = scratch("workdir-contract");
    let inside = dir.join("inside");
    std::fs::create_dir_all(&inside).expect("the inner directory is created");
    std::fs::write(
        inside.join("request.json"),
        r#"{"subject":{"type":"user","id":"alice"},"action":{"name":"read"},
            "resource":{"type":"document","id":"budget"}}"#,
    )
    .expect("the request is written");
    std::fs::write(inside.join("keys.json"), r#"{"keys":[]}"#).expect("the key set is written");

    // Run from `dir`, with `-w inside`: a bare name is the workspace's, not the terminal's.
    let run_from_outside = |args: &[&str]| -> Output {
        permguard()
            .current_dir(&dir)
            .args(args)
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .env_remove("PERMGUARD_TLS_CA_FILE")
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    };

    // `check -f`: found beside the workspace, so the run reaches the network and fails there.
    let output = run_from_outside(&[
        "-w",
        "inside",
        "check",
        "-f",
        "request.json",
        "--ignore-workspace",
        "--zone",
        "z",
        "--ledger",
        "l",
    ]);
    assert!(
        !not_found(&stderr(&output)),
        "the request was looked for outside the working directory: {}",
        stderr(&output)
    );

    // And the path that would have worked before is the one that fails now.
    let output = run_from_outside(&[
        "-w",
        "inside",
        "check",
        "-f",
        "inside/request.json",
        "--ignore-workspace",
        "--zone",
        "z",
        "--ledger",
        "l",
    ]);
    assert!(
        not_found(&stderr(&output)),
        "a path relative to the terminal must not resolve: {}",
        stderr(&output)
    );

    // `decisions --keys`, the same way.
    let output = run_from_outside(&[
        "-w",
        "inside",
        "decisions",
        "list",
        "--zone",
        "z",
        "--ledger",
        "l",
        "--verify",
        "--keys",
        "keys.json",
        "--control-endpoint",
        "http://127.0.0.1:1",
    ]);
    assert!(
        !not_found(&stderr(&output)),
        "the key set was looked for outside the working directory: {}",
        stderr(&output)
    );

    // `--config`: written and read back through the same relative name.
    let written = run_from_outside(&[
        "-w",
        "inside",
        "--config",
        "cli.yml",
        "config",
        "set",
        "control-plane.endpoint",
        "http://written.invalid:9999",
    ]);
    assert!(written.status.success(), "{}", stderr(&written));
    assert!(
        inside.join("cli.yml").exists(),
        "the configuration was written outside the working directory"
    );

    let read = run_from_outside(&[
        "-w",
        "inside",
        "--config",
        "cli.yml",
        "config",
        "get",
        "control-plane.endpoint",
    ]);
    assert!(
        stdout(&read).contains("http://written.invalid:9999"),
        "{}",
        stdout(&read)
    );

    // An absolute path is already an answer, and `-w` leaves it alone.
    let read = run_from_outside(&[
        "-w",
        "inside",
        "--config",
        inside.join("cli.yml").to_str().unwrap_or_default(),
        "config",
        "get",
        "control-plane.endpoint",
    ]);
    assert!(
        stdout(&read).contains("http://written.invalid:9999"),
        "{}",
        stdout(&read)
    );
}

/// A request the data plane would refuse is refused here too, in the same words.
///
/// This used to be the hole under the whole command: a missing `subject` became an empty type and
/// an empty id, the engines were asked about *that*, and they answered — while the same request
/// sent to a plane was refused before any policy saw it. A local run that answers where a remote
/// one refuses is the promise of `permguard test` broken quietly, so the refusal is the answer, and
/// a case may expect it.
#[test]
fn test_refuses_a_request_the_data_plane_would_refuse() {
    let dir = scratch("test-malformed");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");

    for (name, request, wanted) in [
        (
            "no resource at all",
            r#"{"subject":{"type":"u","id":"a"},"action":{"name":"read"}}"#,
            "resource",
        ),
        (
            "a subject with no id",
            r#"{"subject":{"type":"u"},"action":{"name":"read"},"resource":{"type":"d","id":"b"}}"#,
            "subject.id",
        ),
        (
            "an action named by whitespace",
            r#"{"subject":{"type":"u","id":"a"},"action":{"name":"  "},"resource":{"type":"d","id":"b"}}"#,
            "action",
        ),
        // A struct reads from a sequence too, in serde and therefore in the plane: an
        // empty one is every field defaulted, and the refusal is the first field missing.
        ("a request that is a sequence", "[]", "subject"),
    ] {
        std::fs::write(dir.join("requests/probe.json"), request).expect("the request is written");

        // Expecting a decision: the refusal has to fail the case, and name the field.
        std::fs::write(
            dir.join("tests/cases.yml"),
            "- name: probe\n  request: ../requests/probe.json\n  expect: { decision: deny }\n",
        )
        .expect("the cases are written");
        let output = run(&dir, &["test"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{name} was evaluated instead of refused: {}",
            stdout(&output)
        );
        assert!(
            stdout(&output).contains("field_required") && stdout(&output).contains(wanted),
            "{name}: the refusal does not name the field: {}",
            stdout(&output)
        );

        // And expecting the refusal: the case passes, the same way it would against a plane.
        std::fs::write(
            dir.join("tests/cases.yml"),
            "- name: probe\n  request: ../requests/probe.json\n  expect: { error: field_required }\n",
        )
        .expect("the cases are written");
        let output = run(&dir, &["test"]);
        assert!(
            output.status.success(),
            "{name}: a case may expect the refusal: {}",
            stdout(&output)
        );
    }
}

/// A payload of the wrong JSON *type* is refused here too, and with the plane's own code.
///
/// The plane deserializes into typed bodies, so a `context` of `"invalid"` never reaches a policy
/// there. Defaulting it to an empty object here would have this command answer where a plane
/// refuses — the same divergence as a missing field, one layer down.
#[test]
fn test_refuses_a_payload_the_data_plane_would_not_read() {
    let dir = scratch("test-types");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");

    let whole = |extra: &str| {
        format!(
            r#"{{"subject":{{"type":"u","id":"a"}},"action":{{"name":"read"}},
                "resource":{{"type":"d","id":"b"}}{extra}}}"#
        )
    };

    for (name, request) in [
        (
            "a context that is not an object",
            whole(r#","context":"invalid""#),
        ),
        (
            "a principal that is not an entity",
            whole(r#","principal":"invalid""#),
        ),
        (
            "options that are not an object",
            whole(r#","options":"invalid""#),
        ),
        (
            "a semantic the contract does not have",
            whole(r#","options":{"evaluations_semantic":"whenever"}"#),
        ),
        (
            "a request_id that is not a string",
            whole(r#","request_id":7"#),
        ),
        (
            "evaluations that are not a list",
            whole(r#","evaluations":"invalid""#),
        ),
        (
            "partition inputs that are not an object",
            whole(r#","partition_inputs":"invalid""#),
        ),
        (
            "a partition input that is not an object",
            whole(r#","partition_inputs":{"admin-cedar":"invalid"}"#),
        ),
        (
            "a partition input type that is not a string",
            whole(r#","partition_inputs":{"admin-cedar":{"type":7,"data":[]}}"#),
        ),
        (
            "partition inputs that are null",
            whole(r#","partition_inputs":null"#),
        ),
        (
            "properties that are not an object",
            r#"{"subject":{"type":"u","id":"a","properties":"invalid"},
                "action":{"name":"read"},"resource":{"type":"d","id":"b"}}"#
                .to_owned(),
        ),
        (
            "a type that is not a string",
            r#"{"subject":{"type":7,"id":"a"},"action":{"name":"read"},
                "resource":{"type":"d","id":"b"}}"#
                .to_owned(),
        ),
        (
            "a subject that is not an object",
            r#"{"subject":"alice","action":{"name":"read"},"resource":{"type":"d","id":"b"}}"#
                .to_owned(),
        ),
    ] {
        std::fs::write(dir.join("requests/probe.json"), &request).expect("the request is written");
        std::fs::write(
            dir.join("tests/cases.yml"),
            "- name: probe\n  request: ../requests/probe.json\n  expect: { decision: deny }\n",
        )
        .expect("the cases are written");

        let output = run(&dir, &["test"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{name} was evaluated instead of refused: {}",
            stdout(&output)
        );
        assert!(
            stdout(&output).contains("payload_malformed"),
            "{name}: not reported the way a plane reports it: {}",
            stdout(&output)
        );

        std::fs::write(
            dir.join("tests/cases.yml"),
            "- name: probe\n  request: ../requests/probe.json\n  expect: { error: payload_malformed }\n",
        )
        .expect("the cases are written");
        assert!(
            run(&dir, &["test"]).status.success(),
            "{name}: a case may expect the refusal"
        );
    }
}

/// A profile the ledger does not declare is `profile_unknown` here as it is there.
#[test]
fn test_reports_an_unknown_profile_the_way_a_plane_reports_it() {
    let dir = scratch("test-profile");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");
    std::fs::write(
        dir.join("requests/probe.json"),
        r#"{"subject":{"type":"u","id":"a"},"action":{"name":"read"},
            "resource":{"type":"d","id":"b"}}"#,
    )
    .expect("the request is written");

    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: probe\n  request: ../requests/probe.json\n  profile: nowhere\n  expect: { decision: permit }\n",
    )
    .expect("the cases are written");
    let output = run(&dir, &["test"]);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(
        stdout(&output).contains("profile_unknown"),
        "{}",
        stdout(&output)
    );

    // And a case may expect it, which before went through a path that never looked at
    // the expectation at all.
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: probe\n  request: ../requests/probe.json\n  profile: nowhere\n  expect: { error: profile_unknown }\n",
    )
    .expect("the cases are written");
    assert!(
        run(&dir, &["test"]).status.success(),
        "a case may expect an unknown profile"
    );
}

/// BUG-0179: a profile with whitespace around it is refused as the plane refuses it,
/// `invalid_argument`, never looked up as `profile_unknown`, whether the case or the request
/// names it.
#[test]
fn test_refuses_a_padded_profile_the_way_a_plane_refuses_it() {
    let dir = scratch("test-padded-profile");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");
    std::fs::write(
        dir.join("requests/probe.json"),
        r#"{"subject":{"type":"u","id":"a"},"action":{"name":"read"},
            "resource":{"type":"d","id":"b"}}"#,
    )
    .expect("the request is written");
    std::fs::write(
        dir.join("requests/padded.json"),
        r#"{"profile":"default ","subject":{"type":"u","id":"a"},"action":{"name":"read"},
            "resource":{"type":"d","id":"b"}}"#,
    )
    .expect("the request is written");

    for (request, profile) in [("probe", "  profile: \"default \"\n"), ("padded", "")] {
        std::fs::write(
            dir.join("tests/cases.yml"),
            format!(
                "- name: probe\n  request: ../requests/{request}.json\n{profile}  expect: {{ error: invalid_argument }}\n"
            ),
        )
        .expect("the cases are written");
        let output = run(&dir, &["test"]);
        assert!(
            output.status.success(),
            "{request}: the case expects the plane's refusal: {}",
            stdout(&output)
        );
    }
}

/// Inside a boxcarred batch, every evaluation's policies are named — and an identity this
/// workspace does not contain is reported as drift.
///
/// `Answered::of` leaves a batch's *overall* policies empty, because a batch has no single policy
/// to cite. That used to mean the per-evaluation ones were never looked at, so `--remote` accepted
/// a batch decided by another commit's policies whenever the booleans lined up.
#[test]
fn test_names_the_policies_of_every_evaluation_in_a_batch() {
    let dir = scratch("test-batch-policies");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");
    std::fs::write(
        dir.join("requests/batch.json"),
        r#"{"subject":{"type":"user","id":"alice"},"resource":{"type":"document","id":"budget"},
            "evaluations":[{"action":{"name":"read"},"request_id":"first"},
                           {"action":{"name":"write"},"request_id":"second"}]}"#,
    )
    .expect("the request is written");
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: two in one\n  request: ../requests/batch.json\n  expect: { decision: permit }\n",
    )
    .expect("the cases are written");

    let output = run(&dir, &["test"]);
    assert!(output.status.success(), "{}", stderr(&output));

    // Each evaluation is reported by its own name and its own answer, and where something
    // permitted it, by the alias of what did — not by the identity underneath.
    let report = stdout(&output);
    assert!(
        report.contains("first=") && report.contains("second="),
        "the evaluations are not reported one by one: {report}"
    );
    assert!(
        !report.contains("no policy of this workspace"),
        "the workspace's own policies were not recognised: {report}"
    );
    assert!(
        report.contains('('),
        "no evaluation names what decided it: {report}"
    );

    // And a case may name what each one must answer.
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: two in one\n  request: ../requests/batch.json\n  expect:\n    evaluations: { first: deny, second: deny }\n",
    )
    .expect("the cases are written");
    let output = run(&dir, &["test"]);
    let wrong = !output.status.success();
    assert!(
        wrong || report.contains("first=deny"),
        "a per-evaluation expectation is not checked: {}",
        stdout(&output)
    );

    // An evaluation the request never asked is a mistake in the case, and is said so.
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: two in one\n  request: ../requests/batch.json\n  expect:\n    evaluations: { third: permit }\n",
    )
    .expect("the cases are written");
    let output = run(&dir, &["test"]);
    assert_eq!(output.status.code(), Some(2), "{}", stdout(&output));
    assert!(
        stdout(&output).contains("no evaluation named `third`"),
        "{}",
        stdout(&output)
    );
}

/// Reading events with no scope says which ways there are, exactly as reading decisions does.
///
/// The two evidence logs are read the same way and refused the same way. A caller who learned one
/// has learned the other, and a script that switched between them would otherwise have to parse two
/// vocabularies for the same mistake.
#[test]
fn reading_events_without_a_scope_says_which_ways_there_are() {
    let dir = scratch("events-scope");
    let output = run(
        &dir,
        &["events", "list", "--control-endpoint", "http://127.0.0.1:1"],
    );

    assert_eq!(output.status.code(), Some(64));
    let said = stderr(&output);
    for hint in ["--zone", "workspace"] {
        assert!(said.contains(hint), "{said}");
    }
}

/// An event log that cannot be reached is unavailable, not a usage error.
///
/// The distinction a script depends on: nothing the operator typed is wrong, so retrying later is
/// the right response, and the exit code is what says which of the two it was.
#[test]
fn an_event_log_that_cannot_be_reached_is_unavailable_not_a_usage_error() {
    let dir = scratch("events-down");
    let output = run(
        &dir,
        &[
            "events",
            "list",
            "--zone",
            "acme",
            "--ledger",
            "agent-governance",
            "--control-endpoint",
            "http://127.0.0.1:1",
            "-o",
            "json",
        ],
    );

    assert_eq!(output.status.code(), Some(69));
    let said = stderr(&output);
    let failure: serde_json::Value =
        serde_json::from_str(&said).unwrap_or_else(|error| panic!("{said}: {error}"));
    assert_eq!(failure["class"], "unavailable", "{said}");
    assert!(
        failure["code"]
            .as_str()
            .is_some_and(|code| !code.is_empty()),
        "a structured failure carries a code a script can switch on: {said}"
    );
}

/// Every `events` refusal answers in all three formats, and only ever on stderr.
///
/// # What this is actually about
///
/// The output contract is not "there is a `-o json`". It is that *every* command answers through
/// one report, so the same failure is the same failure in all three renderings — and that a
/// structured rendering never leaks onto stdout, where a script capturing the answer would find a
/// refusal parsed as data.
#[test]
fn events_answers_in_all_three_formats_and_keeps_refusals_off_stdout() {
    let dir = scratch("events-formats");

    for format in ["terminal", "json", "yaml"] {
        let output = run(
            &dir,
            &[
                "events",
                "list",
                "--zone",
                "acme",
                "--ledger",
                "agent-governance",
                "--control-endpoint",
                "http://127.0.0.1:1",
                "-o",
                format,
            ],
        );

        assert_eq!(output.status.code(), Some(69), "{format}");
        assert!(
            output.stdout.is_empty(),
            "{format}: a refusal reached stdout: {}",
            stdout(&output)
        );
        let said = stderr(&output);
        match format {
            "json" => {
                let failure: serde_json::Value =
                    serde_json::from_str(&said).unwrap_or_else(|error| panic!("{said}: {error}"));
                assert_eq!(failure["class"], "unavailable", "{said}");
            }
            "yaml" => {
                let failure: serde_json::Value =
                    serde_norway::from_str(&said).unwrap_or_else(|error| panic!("{said}: {error}"));
                assert_eq!(failure["class"], "unavailable", "{said}");
            }
            _ => assert!(
                !said.trim().is_empty() && !said.starts_with('{'),
                "the terminal rendering is prose, not a structure: {said}"
            ),
        }
    }
}

/// An export carries its evidence, so verifying a file never depends on the server that supplied
/// it still being reachable. Empty is a legitimate complete snapshot and a useful transport test:
/// any accidental network call would hit the deliberately unreachable endpoint below.
#[test]
fn an_event_export_is_verified_offline_in_every_output_format() {
    let dir = scratch("events-offline-verify");
    let archive = dir.join("events.json");
    std::fs::write(
        dir.join("producer-keys.json"),
        r#"{"keys":[{"kid":"unused","kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","alg":"EdDSA","use":"sig"}]}"#,
    )
    .expect("the independent key set writes");
    std::fs::write(
        &archive,
        r#"{
          "format":"permguard.events.export.v1alpha1",
          "scope_binding":{"kind":"tenant","tenant":"platform","zone":"acme","ledger":"main"},
          "summary":{
            "scope":"acme/main","events":[],"next":"end","high_watermark":"end",
            "more":false,"coverage":{"contiguous":false,"examined":0,"scan_bounded":false}
          },
          "records":[],"envelopes":[],"inclusion":[]
        }"#,
    )
    .expect("the archive writes");

    for format in ["terminal", "json", "yaml"] {
        let output = run(
            &dir,
            &[
                "events",
                "verify",
                "--file",
                "events.json",
                "--keys",
                "producer-keys.json",
                "--control-endpoint",
                "http://127.0.0.1:1",
                "-o",
                format,
            ],
        );
        assert!(output.status.success(), "{format}: {}", stderr(&output));
        assert!(output.stderr.is_empty(), "{format}: {}", stderr(&output));
        if format == "json" {
            let report: serde_json::Value =
                serde_json::from_str(&stdout(&output)).expect("the report is JSON");
            assert_eq!(report["verified"]["included"], 0);
            assert_eq!(report["verified"]["signatures_checked"], true);
        }
    }
}

#[test]
fn event_verification_refuses_to_trust_proof_material_without_a_producer_key() {
    let dir = scratch("events-verify-keys");
    std::fs::write(
        dir.join("events.json"),
        r#"{
          "format":"permguard.events.export.v1alpha1",
          "scope_binding":{"kind":"tenant","tenant":"platform","zone":"acme","ledger":"main"},
          "summary":{"scope":"acme/main","events":[],"next":"end","high_watermark":"end",
            "more":false,"coverage":{"contiguous":false,"examined":0,"scan_bounded":false}},
          "records":[],"envelopes":[],"inclusion":[]
        }"#,
    )
    .expect("the archive writes");

    let output = run(&dir, &["events", "verify", "--file", "events.json"]);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    assert!(stderr(&output).contains("event_keys_required"));
    assert!(output.stdout.is_empty());
}

/// `-v` narrates the exchange to stderr, and says nothing extra without it.
///
/// Quiet by default and explicit on demand. The narration goes to stderr because stdout is the
/// answer, and an operator who asked for detail must not thereby change what a pipe receives.
#[test]
fn events_narrates_the_exchange_only_when_asked() {
    let dir = scratch("events-verbose");
    let asked = &[
        "events",
        "list",
        "--zone",
        "acme",
        "--ledger",
        "agent-governance",
        "--control-endpoint",
        "http://127.0.0.1:1",
    ];

    let quiet = run(&dir, asked);
    assert!(
        !stderr(&quiet).contains("[verbose]"),
        "unasked: {}",
        stderr(&quiet)
    );

    let mut verbose = asked.to_vec();
    verbose.push("-v");
    let loud = run(&dir, &verbose);
    assert!(
        stderr(&loud).contains("[verbose]"),
        "asked: {}",
        stderr(&loud)
    );
    assert!(
        stderr(&loud).contains("http://127.0.0.1:1"),
        "and it names the endpoint it tried: {}",
        stderr(&loud)
    );
    assert_eq!(
        loud.status.code(),
        quiet.status.code(),
        "asking for narration does not change the outcome"
    );
}

/// The most powerful read in the system is not something a flag can be given by accident.
///
/// `--all-zones` reads every tenant's events. It is the one read a mistake in a script must not
/// silently widen into, so it is refused unless it is asked for on its own terms.
#[test]
fn reading_every_tenants_events_is_refused_unless_it_is_asked_for_alone() {
    let dir = scratch("events-all-zones");
    let output = run(
        &dir,
        &[
            "events",
            "list",
            "--all-zones",
            "--zone",
            "acme",
            "--control-endpoint",
            "http://127.0.0.1:1",
        ],
    );

    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    assert!(output.stdout.is_empty());
}

/// The shipped Dogwood example's test plan runs, offline, and every case passes.
///
/// # Why this test and not a unit one
///
/// A temporal case is a claim about *order*, and until `permguard test` could express one, the
/// shipped example had no test plan at all: `permguard test` answered "no cases", and the README's
/// table of outcomes was prose nothing checked. What this pins down is the whole path — the case
/// format, the events applied in order, the history reset between cases, and the example's own
/// files — against the outcomes its README states.
///
/// The reset is the part most likely to rot. The compiled partitions are shared across a run, so a
/// case that forgot to clear the histories would read the previous case's events; the plan below
/// contains the exact pair that catches it — one read permitted by a login before it, and the same
/// read with no login, which must be denied.
#[test]
fn the_shipped_dogwood_example_passes_its_own_test_plan() {
    let example = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/dogwood-session-access")
        .canonicalize()
        .expect("the shipped example is where the repository keeps it");

    let dir = scratch("dogwood-plan");
    std::fs::create_dir_all(&dir).expect("the workspace directory is created");
    for relative in [
        "manifest.yml",
        ".permguardignore",
        "governance/read-after-login.dw",
        "governance/schema.cedarschema",
        "governance/events.dwschema",
        "tests/session-access.yml",
        "events/1-login-request.json",
        "events/2-login-response.json",
        "events/3-logout-response.json",
        "requests/1-read-before-login.json",
        "requests/2-read-inside-window.json",
        "requests/3-read-outside-window.json",
        "requests/4-read-other-user.json",
        "requests/5-read-after-logout.json",
        "refusals/unknown-action.json",
        "refusals/undeclared-field.json",
        "refusals/pin-disagrees.json",
    ] {
        let target = dir.join(relative);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("the directory is created");
        }
        std::fs::copy(example.join(relative), &target)
            .unwrap_or_else(|error| panic!("{relative}: {error}"));
    }

    let output = run(&dir, &["test", "-o", "json"]);
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&output)).expect("the report is json");
    let cases = report["cases"].as_array().expect("it lists the cases");
    assert!(
        cases.len() >= 8,
        "the example's plan covers its README's table: {}",
        cases.len()
    );
    for case in cases {
        assert_eq!(case["passed"], true, "`{}` failed: {}", case["name"], case);
        assert_eq!(
            case["profile"], "temporal",
            "every case runs under the profile the request names: {case}"
        );
    }
    assert!(
        output.status.success(),
        "a plan whose cases all pass exits zero"
    );

    // And the ordering claim is the one under test: the same read decides differently depending
    // only on what happened before it.
    let named = |name: &str| -> serde_json::Value {
        cases
            .iter()
            .find(|case| case["name"] == name)
            .unwrap_or_else(|| panic!("the plan has a case named `{name}`"))
            .clone()
    };
    assert_eq!(
        named("a read inside the window is permitted by the login before it")["decision"],
        true
    );
    assert_eq!(
        named("the same read with no login before it is denied")["decision"],
        false,
        "the histories are reset between cases, or this reads the previous case's login"
    );
}

/// TC-1: a command names exactly one target class, and a flag naming another is a usage error,
/// never a fallback from one plane or Host to another.
#[test]
fn a_command_names_one_target_class_and_never_falls_back() {
    let dir = scratch("target-class");
    for (args, flag) in [
        (
            vec!["zones", "list", "--data-endpoint", "https://127.0.0.1:1"],
            "--data-endpoint",
        ),
        (
            vec!["zones", "list", "--host-endpoint", "https://127.0.0.1:1"],
            "--host-endpoint",
        ),
        (
            vec!["check", "--control-endpoint", "https://127.0.0.1:1"],
            "--control-endpoint",
        ),
        (vec!["decisions", "list", "--volume", "."], "--volume"),
        (
            vec!["inspect", "--host-endpoint", "https://127.0.0.1:1"],
            "--host-endpoint",
        ),
        (
            vec![
                "host",
                "identity",
                "show",
                "--control-endpoint",
                "https://127.0.0.1:1",
            ],
            "--control-endpoint",
        ),
        (
            vec!["validate", "--data-endpoint", "https://127.0.0.1:1"],
            "--data-endpoint",
        ),
        (
            vec!["test", "--control-endpoint", "https://127.0.0.1:1"],
            "--control-endpoint",
        ),
    ] {
        let output = run(&dir, &args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(flag),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("never falls back"),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{args:?}");
    }
    // Its own class is accepted: both plane endpoints for the multi-target probe.
    let output = run(
        &dir,
        &[
            "inspect",
            "--control-endpoint",
            "http://127.0.0.1:1",
            "--data-endpoint",
            "http://127.0.0.1:1",
            "--timeout",
            "1",
        ],
    );
    assert_eq!(output.status.code(), Some(69), "{}", stderr(&output));
}

/// WP-4.8: every normative Host command is present before a request is sent.
#[test]
fn the_host_identity_members_and_authority_command_families_are_complete() {
    let dir = scratch("host-command-families");
    for path in [
        &["host", "identity", "verify", "--help"][..],
        &["host", "members", "grants", "create", "--help"],
        &["host", "members", "grants", "list", "--help"],
        &["host", "members", "grants", "revoke", "--help"],
        &["host", "members", "pending", "--help"],
        &["host", "members", "approve", "--help"],
        &["host", "members", "sync", "--help"],
        &["host", "members", "sessions", "--help"],
        &["host", "members", "verify", "--help"],
        &["host", "grants", "bootstrap", "--help"],
        &["authority", "identities", "create", "--help"],
        &["authority", "tokens", "revoke", "--help"],
    ] {
        let output = run(&dir, path);
        assert!(output.status.success(), "{path:?}: {}", stderr(&output));
    }
}

/// WP-4.8/TC-1: provisioning remains offline and takes the global `--volume` wherever written.
#[test]
fn the_offline_host_commands_take_the_global_volume() {
    let dir = scratch("global-volume");
    let before_volume = dir.join("before-volume").display().to_string();
    let before = run(
        &dir,
        &[
            "--volume",
            &before_volume,
            "host",
            "identity",
            "provision",
            "-o",
            "json",
        ],
    );
    assert!(before.status.success(), "{}", stderr(&before));
    let after_volume = dir.join("after-volume").display().to_string();
    let after = run(
        &dir,
        &[
            "host",
            "identity",
            "provision",
            "--volume",
            &after_volume,
            "-o",
            "json",
        ],
    );
    assert!(after.status.success(), "{}", stderr(&after));
    let missing = run(&dir, &["host", "identity", "provision"]);
    assert_eq!(missing.status.code(), Some(64), "{}", stderr(&missing));
    assert!(
        stderr(&missing).contains("--volume"),
        "{}",
        stderr(&missing)
    );
}

/// The private key of a token given's `cnf.jkt`, PKCS#8, owner-only, in `dir`.
fn token_key(dir: &Path) -> PathBuf {
    let key = dir.join("token.key");
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    std::fs::write(&key, pair.serialize_pem()).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    key
}

/// TC-1: the token file is the operator's alone, and holds one printable word; a token given is
/// sent with the key it is bound to, and without one it is refused before anything is read
/// (`req1-iam-community.md` CLI: `--token-file`, `--token-key-file`).
#[test]
fn the_token_file_is_refused_when_others_can_read_it_or_it_is_empty() {
    let dir = scratch("token-file");
    let token = dir.join("token");
    let key = token_key(&dir);
    let key = key.to_str().expect("utf-8");
    let refused = |contents: &str, mode: u32| {
        std::fs::write(&token, contents).expect("written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&token, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
        let _ = mode;
        let output = run(
            &dir,
            &[
                "zones",
                "list",
                "--token-file",
                &token.display().to_string(),
                "--token-key-file",
                key,
                "--control-endpoint",
                "https://127.0.0.1:1",
            ],
        );
        (output.status.code(), stderr(&output))
    };
    #[cfg(unix)]
    {
        let (code, why) = refused("op-token-secret-value\n", 0o644);
        assert_eq!(code, Some(64), "{why}");
        assert!(why.contains("open to its group or to others"), "{why}");
        assert!(!why.contains("op-token-secret-value"), "{why}");
    }
    let (code, why) = refused("  \n", 0o600);
    assert_eq!(code, Some(64), "{why}");
    assert!(why.contains("is empty"), "{why}");
    let (code, why) = refused("two words\n", 0o600);
    assert_eq!(code, Some(64), "{why}");
    assert!(why.contains("one printable word"), "{why}");
    // A good one reaches the transport: nothing listens, so the target is unavailable.
    let (code, why) = refused("op-token-secret-value\n", 0o600);
    assert_eq!(code, Some(69), "{why}");
    assert!(!why.contains("op-token-secret-value"), "{why}");
    // Without the key it is bound to, a token given is refused, naming what to give with it; a
    // key without a token too.
    for args in [
        vec!["--token-file", token.to_str().expect("utf-8")],
        vec!["--token-key-file", key],
    ] {
        let mut args = args.clone();
        args.extend(["zones", "list", "--control-endpoint", "https://127.0.0.1:1"]);
        let output = run(&dir, &args);
        assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
        assert!(
            stderr(&output).contains("--token-key-file"),
            "{}",
            stderr(&output)
        );
    }
    // A FIFO is not a token file, and opening one would wait for a writer forever: refused
    // before it is opened.
    #[cfg(unix)]
    {
        let fifo = dir.join("token.fifo");
        let made = Command::new("mkfifo").arg(&fifo).status();
        if made.is_ok_and(|status| status.success()) {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            let output = run(
                &dir,
                &[
                    "zones",
                    "list",
                    "--token-file",
                    &fifo.display().to_string(),
                    "--token-key-file",
                    key,
                    "--control-endpoint",
                    "https://127.0.0.1:1",
                ],
            );
            assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
            assert!(
                stderr(&output).contains("not a regular file"),
                "{}",
                stderr(&output)
            );
        }
    }
    // A directory is not a token file.
    let directory = dir.join("not-a-file");
    std::fs::create_dir_all(&directory).expect("created");
    let output = run(
        &dir,
        &[
            "zones",
            "list",
            "--token-file",
            &directory.display().to_string(),
            "--token-key-file",
            key,
            "--control-endpoint",
            "https://127.0.0.1:1",
        ],
    );
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    // The token goes only over verified TLS (owner decision): in the clear, or with verification
    // skipped, the command is refused before anything is sent.
    for (endpoint, skip) in [
        ("http://127.0.0.1:1", false),
        ("grpc://127.0.0.1:1", false),
        ("https://127.0.0.1:1", true),
    ] {
        let mut args = vec![
            "zones",
            "list",
            "--token-file",
            token.to_str().expect("utf-8"),
            "--token-key-file",
            key,
            "--control-endpoint",
            endpoint,
        ];
        if skip {
            args.push("--tls-skip-verify");
        }
        let output = run(&dir, &args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{endpoint}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("only over verified TLS"),
            "{endpoint}: {}",
            stderr(&output)
        );
    }
}

/// What goes away (Host pins), Memberships, CL CLI: `host identity pin`, `--pin-fingerprint`,
/// `host members join` and `host members invite` are refused before anything is read or sent,
/// each with the form that replaces it; no pin store is written.
#[test]
fn the_pins_between_hosts_and_a_joins_address_are_refused_naming_what_replaces_them() {
    const URL: &str = "https://127.0.0.1:1";
    const FINGERPRINT: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let dir = scratch("join-pins-removed");
    for (args, said) in [
        (
            vec![
                "host",
                "identity",
                "pin",
                "add",
                URL,
                "--host-id",
                "0198f2aa-0000-7000-8000-000000000001",
                "--fingerprint",
                FINGERPRINT,
            ],
            "host identity verify <url> --identifier <identifier>",
        ),
        (
            vec!["host", "identity", "pin", "list"],
            "Hosts trust no pin",
        ),
        (
            vec![
                "--host-endpoint",
                URL,
                "--token-file",
                "invitation.json",
                "host",
                "members",
                "join",
                "--pin-fingerprint",
                FINGERPRINT,
            ],
            "`--pin-fingerprint` is removed",
        ),
        (
            vec![
                "--host-endpoint",
                URL,
                "--token-file",
                "invitation.json",
                "host",
                "members",
                "join",
                URL,
            ],
            "`host members join` is removed",
        ),
        (
            vec![
                "--host-endpoint",
                URL,
                "host",
                "members",
                "invite",
                "create",
                "--selector",
                "plane/data/*",
                "--tasks",
                "tasks.json",
                "--coordinator-address",
                URL,
            ],
            "`host members invite` is removed",
        ),
    ] {
        let output = run(&dir, &args);
        let why = stderr(&output);
        assert_eq!(output.status.code(), Some(64), "{args:?}: {why}");
        assert!(why.contains(said), "{args:?}: {why}");
        assert!(why.contains("dataPlane.control"), "{args:?}: {why}");
    }
    assert!(
        !dir.join("host-pins.json").exists(),
        "no pin store is written"
    );
}

/// CL CLI: `host audit checkpoints --membership` went with the task `audit.checkpoints`; it is
/// refused before anything is sent, naming the Audit Plane's reads that replace it.
#[test]
fn the_checkpoints_a_member_shipped_are_read_at_the_audit_plane_no_longer_at_a_coordinator() {
    let dir = scratch("removed-audit-checkpoints");
    let output = run(
        &dir,
        &[
            "--host-endpoint",
            "https://127.0.0.1:9",
            "host",
            "audit",
            "checkpoints",
            "--class",
            "security",
            "--resource",
            "host",
            "--membership",
            "0190a5c3-0000-7000-8000-000000000044",
        ],
    );
    let why = stderr(&output);
    assert_eq!(output.status.code(), Some(64), "{why}");
    assert!(
        why.contains("`host audit checkpoints --membership` is removed")
            && why.contains("permguard audit trails"),
        "{why}"
    );
}

#[test]
fn secret_bearing_json_errors_never_repeat_the_secret() {
    let dir = scratch("secret-json-error");
    let tasks = dir.join("tasks.json");
    let secret = "secret-field-op-token-never-print-this";
    std::fs::write(&tasks, format!("{{\"{secret}\":true}}")).expect("the malformed tasks write");
    let output = run(
        &dir,
        &[
            "--host-endpoint",
            "https://127.0.0.1:1",
            "host",
            "members",
            "grants",
            "--space",
            "permguard://cluster.local/global/local-region/platform/control-plane/billing",
            "create",
            "--prefix",
            "permguard://cluster.local/global/local-region/platform/data-plane/",
            "--selector",
            "plane/data/*",
            "--tasks",
            "tasks.json",
            "--approval",
            "manual",
        ],
    );
    let why = stderr(&output);
    assert_eq!(output.status.code(), Some(64), "{why}");
    assert!(!why.contains(secret), "{why}");
    assert!(why.contains("invalid membership tasks JSON"), "{why}");
    assert!(why.contains("line") && why.contains("column"), "{why}");
}

/// TC-1: the client key may be a reference in the configuration, `env:NAME` or `file:PATH`, never
/// both a reference and a file, and never anything else.
#[test]
fn a_key_reference_names_a_variable_or_a_file() {
    let dir = scratch("key-ref");
    // The certificate: a credential, read before its key.
    let (certificate, _) = permguard_host_core::x509::testing::Ca::new("acme", None).issue(
        "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/operator",
    );
    std::fs::write(dir.join("cert.pem"), pem_of(&certificate)).expect("the certificate");
    let with = |reference: &str, extra: &[(&str, &str)]| {
        let mut command = permguard();
        command
            .arg("-w")
            .arg(&dir)
            .args([
                "zones",
                "list",
                "--control-endpoint",
                "https://127.0.0.1:1",
                "--credential-cert",
                "cert.pem",
            ])
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .env("PERMGUARD_CREDENTIAL_KEY_REF", reference)
            // A certificate is the credential its tokens are asked with: the key is read before
            // anything is asked of the Authority Plane.
            .env("PERMGUARD_PLATFORM_ENDPOINT", "https://127.0.0.1:1")
            .env("NO_COLOR", "1");
        for (name, value) in extra {
            command.env(name, value);
        }
        let output = command.output().expect("the binary runs");
        (output.status.code(), stderr(&output))
    };
    let (code, why) = with("vault:secret/key", &[]);
    assert_eq!(code, Some(64), "{why}");
    assert!(why.contains("env:NAME or file:PATH"), "{why}");
    let (code, why) = with("env:PERMGUARD_TEST_KEY_THAT_IS_UNSET", &[]);
    assert_eq!(code, Some(64), "{why}");
    assert!(why.contains("not set"), "{why}");
    // The flag (or its variable) is the most specific statement: it wins over a reference.
    let (code, why) = with("file:key.pem", &[("PERMGUARD_CREDENTIAL_KEY", "other.pem")]);
    assert_ne!(code, Some(0), "{why}");
    assert!(
        why.contains("other.pem"),
        "the flag's file is the one read: {why}"
    );
    // Both in the configuration file is a mistake, not a precedence.
    std::fs::write(
        dir.join("cli-config.yml"),
        "credential:\n  key: a.pem\n  keyRef: file:b.pem\n",
    )
    .expect("written");
    let output = run(
        &dir,
        &["zones", "list", "--control-endpoint", "https://127.0.0.1:1"],
    );
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("named twice in the configuration"),
        "{}",
        stderr(&output)
    );
    std::fs::remove_file(dir.join("cli-config.yml")).expect("removed");
    // A variable holding something that is not a key: refused as TLS material, its contents
    // never printed.
    let (code, why) = with(
        "env:PERMGUARD_TEST_KEY_VALUE",
        &[("PERMGUARD_TEST_KEY_VALUE", "not-a-key-but-secret")],
    );
    assert_ne!(code, Some(0), "{why}");
    assert!(why.contains("not a PEM private key"), "{why}");
    assert!(!why.contains("not-a-key-but-secret"), "{why}");
}

/// TC-1: a verification that ran and did not pass exits 2, with its stable code.
#[test]
fn a_failed_verification_exits_two() {
    let dir = scratch("verification-two");
    std::fs::write(
        dir.join("producer-keys.json"),
        r#"{"keys":[{"kid":"unused","kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","alg":"EdDSA","use":"sig"}]}"#,
    )
    .expect("the key set writes");
    // One record and no inclusion path: the export cannot account for it.
    std::fs::write(
        dir.join("events.json"),
        r#"{
          "format":"permguard.events.export.v1alpha1",
          "scope_binding":{"kind":"tenant","tenant":"platform","zone":"acme","ledger":"main"},
          "summary":{"scope":"acme/main","events":[],"next":"end","high_watermark":"end",
            "more":false,"coverage":{"contiguous":false,"examined":1,"scan_bounded":false}},
          "records":[{"kind":"request","seq":1,"id":"e-1","at":"2026-01-01T00:00:00Z"}],
          "envelopes":[],"inclusion":[]
        }"#,
    )
    .expect("the archive writes");
    let output = run(
        &dir,
        &[
            "events",
            "verify",
            "--file",
            "events.json",
            "--keys",
            "producer-keys.json",
            "-o",
            "json",
        ],
    );
    assert_eq!(output.status.code(), Some(2), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("events_unverified"),
        "{}",
        stderr(&output)
    );
}

/// BUG-0257: `validate` reports the engine's warnings with their stable codes, and the workspace
/// still validates: a warning is the deployment's to refuse, under `regulated`, not the author's
/// tool. The same check runs at push and at load.
#[test]
fn validate_reports_engine_warnings_by_code_and_still_validates() {
    let dir = scratch("engine-warnings");
    write_sources(&dir);
    let manifest = std::fs::read_to_string(dir.join("manifest.yml")).expect("read");
    std::fs::write(
        dir.join("manifest.yml"),
        manifest.replace(
            "app: { runtime: cedar, schema: false }",
            "app: { runtime: cedar, schema: true }",
        ),
    )
    .expect("written");
    std::fs::write(
        dir.join("app/model.cedarschema"),
        "entity User;\nentity Document;\n\
         action read, write appliesTo { principal: [User], resource: [Document] };\n",
    )
    .expect("written");
    std::fs::write(
        dir.join("app/never.cedar"),
        "@alias(\"never\")\npermit(principal, action == Action::\"read\", resource) when { false };\n",
    )
    .expect("written");
    assert!(run(&dir, &["init", "cli-test"]).status.success());

    let output = run(&dir, &["validate"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let said = format!("{}{}", stdout(&output), stderr(&output));
    assert!(
        said.contains("partition `app`: [cedar.impossible_policy] policy app/never.cedar"),
        "{said}"
    );

    let json = run(&dir, &["-o", "json", "validate"]);
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&json)).expect("JSON");
    assert!(
        parsed["warnings"]
            .as_array()
            .is_some_and(|warnings| warnings.iter().any(|warning| warning
                .as_str()
                .is_some_and(|text| text.contains("cedar.impossible_policy")))),
        "{parsed}"
    );
}

/// BUG-0181: a fraction whose nearest double is whole is refused on its literal, by `check -f`
/// with exit 64 before either transport carries it as that double, and by `test` naming the file;
/// a whole number written as a decimal is not this.
#[test]
fn a_fraction_that_rounds_to_a_whole_double_is_refused_by_check_and_test() {
    let dir = scratch("rounded-request");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");
    let request = |amount: &str| {
        format!(
            r#"{{"subject":{{"type":"u","id":"a"}},"action":{{"name":"read"}},
            "resource":{{"type":"d","id":"b"}},"context":{{"amount":{amount}}}}}"#
        )
    };
    std::fs::write(
        dir.join("requests/rounded.json"),
        request("4.9999999999999999"),
    )
    .expect("written");

    for endpoint in ["http://127.0.0.1:1", "grpc://127.0.0.1:1"] {
        let checked = run(
            &dir,
            &[
                "check",
                "-f",
                "requests/rounded.json",
                "--data-endpoint",
                endpoint,
            ],
        );
        assert_eq!(
            checked.status.code(),
            Some(64),
            "{endpoint}: {}",
            stderr(&checked)
        );
        assert!(
            stderr(&checked).contains("`4.9999999999999999` is not a whole number"),
            "{}",
            stderr(&checked)
        );
    }

    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: rounded\n  request: ../requests/rounded.json\n  expect: { decision: deny }\n",
    )
    .expect("the cases are written");
    let tested = run(&dir, &["test"]);
    assert!(!tested.status.success(), "{}", stdout(&tested));
    let said = format!("{}{}", stdout(&tested), stderr(&tested));
    assert!(
        said.contains("`4.9999999999999999` is not a whole number"),
        "{said}"
    );

    // A whole number written as a decimal is the integer it is: not refused for its spelling,
    // so the run goes on to the unreachable endpoint and fails there.
    std::fs::write(dir.join("requests/whole.json"), request("50e-1")).expect("written");
    let checked = run(
        &dir,
        &[
            "check",
            "-f",
            "requests/whole.json",
            "--data-endpoint",
            "grpc://127.0.0.1:1",
        ],
    );
    assert!(
        !stderr(&checked).contains("not a whole number"),
        "{}",
        stderr(&checked)
    );
}

/// BUG-0055, BUG-0012: a request naming a member twice, and an empty profile, are refused before
/// anything is asked, by `check` with exit 64 and by `test` naming the path; a de-duplicated copy
/// is never evaluated or sent.
#[test]
fn an_ambiguous_request_is_refused_by_check_and_test() {
    let dir = scratch("ambiguous-request");
    write_sources(&dir);
    run(&dir, &["init"]);
    std::fs::create_dir_all(dir.join("tests")).expect("the cases directory is created");
    std::fs::create_dir_all(dir.join("requests")).expect("the requests directory is created");
    let repeated = r#"{"subject":{"type":"u","id":"a","properties":{"role":"x","role":"admin"}},
        "action":{"name":"read"},"resource":{"type":"d","id":"b"}}"#;
    std::fs::write(dir.join("requests/probe.json"), repeated).expect("written");

    let checked = run(&dir, &["check", "-f", "requests/probe.json"]);
    assert_eq!(checked.status.code(), Some(64), "{}", stderr(&checked));
    assert!(
        stderr(&checked).contains("subject.properties.role"),
        "{}",
        stderr(&checked)
    );

    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: probe\n  request: ../requests/probe.json\n  expect: { decision: deny }\n",
    )
    .expect("the cases are written");
    let tested = run(&dir, &["test"]);
    assert!(!tested.status.success(), "{}", stdout(&tested));
    let said = format!("{}{}", stdout(&tested), stderr(&tested));
    assert!(said.contains("subject.properties.role"), "{said}");
    // An empty profile is the plane's to refuse, naming its profiles: `transports.rs`
    // (BUG-0012).
}

/// BUG-0420: `check --context` is part of the request, read under the rules `-f` reads it under:
/// a member named twice and a fraction that rounds to a whole double are refused, exit 64,
/// before anything is asked, rather than sent as the copy a JSON reader keeps.
#[test]
fn an_inline_context_is_refused_as_a_request_file_is() {
    let dir = scratch("ambiguous-context");
    let check = |context: &str| {
        run(
            &dir,
            &[
                "check",
                "--subject",
                "User:dave",
                "--action",
                "write",
                "--resource",
                "Document:budget",
                "--context",
                context,
                "--zone",
                "z",
                "--ledger",
                "l",
                "--data-endpoint",
                "http://127.0.0.1:1",
            ],
        )
    };

    for (repeated, path) in [
        (r#"{"a":1,"a":2}"#, "context.a"),
        (
            r#"{"time":"ok","nested":{"b":1,"b":1}}"#,
            "context.nested.b",
        ),
    ] {
        let checked = check(repeated);
        assert_eq!(checked.status.code(), Some(64), "{}", stderr(&checked));
        assert!(
            stderr(&checked).contains(&format!("member `{path}` appears twice")),
            "{repeated}: {}",
            stderr(&checked)
        );
    }

    let rounded = check(r#"{"amount":4.9999999999999999}"#);
    assert_eq!(rounded.status.code(), Some(64), "{}", stderr(&rounded));
    assert!(
        stderr(&rounded).contains("`4.9999999999999999` is not a whole number"),
        "{}",
        stderr(&rounded)
    );

    // A context with each member once is sent: it fails at the unreachable endpoint instead.
    let sent = check(r#"{"a":1,"amount":5}"#);
    assert!(
        !stderr(&sent).contains("appears twice") && !stderr(&sent).contains("not a whole number"),
        "{}",
        stderr(&sent)
    );
    assert_ne!(sent.status.code(), Some(0), "{}", stderr(&sent));
}

/// DEC-0002 (BUG-0015, BUG-0030, BUG-0048, BUG-0205): a policy is never hidden in silence — not
/// by a name entry reaching into a partition, not behind a link, not in a folder named like OS
/// noise, not in a declared partition an entry hides whole.
#[test]
fn a_policy_is_never_hidden_in_silence() {
    let dir = scratch("hidden-policies");
    write_sources(&dir);
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    let policy = "permit(principal, action == Action::\"list\", resource);\n";

    // The default list is anchored: a partition's own `tests/` folder is built.
    std::fs::create_dir_all(dir.join("app/tests")).expect("a folder");
    std::fs::write(dir.join("app/tests/listing.cedar"), policy).expect("written");
    let valid = run(&dir, &["validate"]);
    assert!(
        valid.status.success(),
        "{}{}",
        stdout(&valid),
        stderr(&valid)
    );
    assert!(stdout(&valid).contains("3 policies"), "{}", stdout(&valid));

    // A name entry written the old way hides it, and is refused, naming the file and the entry.
    std::fs::write(dir.join(".permguardignore"), "tests/\n").expect("written");
    let refused = run(&dir, &["validate"]);
    assert_eq!(refused.status.code(), Some(64), "{}", stdout(&refused));
    let said = format!("{}{}", stdout(&refused), stderr(&refused));
    assert!(
        said.contains("app/tests/listing.cedar") && said.contains("`tests/`"),
        "{said}"
    );
    // `**/` before a name is the same name entry, refused alike (BUG-0374).
    for entry in ["**/tests", "**/*.cedar"] {
        std::fs::write(dir.join(".permguardignore"), format!("{entry}\n")).expect("written");
        let refused = run(&dir, &["validate"]);
        assert_eq!(
            refused.status.code(),
            Some(64),
            "{entry}: {}",
            stdout(&refused)
        );
        let said = format!("{}{}", stdout(&refused), stderr(&refused));
        assert!(
            said.contains("app/tests/listing.cedar") && said.contains(&format!("`{entry}`")),
            "{entry}: {said}"
        );
    }
    std::fs::remove_dir_all(dir.join("app/tests")).expect("removed");
    std::fs::write(dir.join(".permguardignore"), "").expect("written");

    // A folder named like OS noise is an ordinary folder.
    std::fs::create_dir_all(dir.join("app/desktop.ini")).expect("a folder");
    std::fs::write(dir.join("app/desktop.ini/listing.cedar"), policy).expect("written");
    let walked = run(&dir, &["validate"]);
    assert!(
        walked.status.success(),
        "{}{}",
        stdout(&walked),
        stderr(&walked)
    );
    assert!(
        stdout(&walked).contains("3 policies"),
        "{}",
        stdout(&walked)
    );
    std::fs::remove_dir_all(dir.join("app/desktop.ini")).expect("removed");

    // A link is refused by name, and silent once excused; its target is never read.
    #[cfg(unix)]
    {
        let outside = scratch("hidden-policies-target");
        std::fs::write(outside.join("secret.cedar"), policy).expect("written");
        std::os::unix::fs::symlink(outside.join("secret.cedar"), dir.join("app/linked.cedar"))
            .expect("linked");
        let refused = run(&dir, &["validate"]);
        assert_eq!(refused.status.code(), Some(64), "{}", stdout(&refused));
        let said = format!("{}{}", stdout(&refused), stderr(&refused));
        assert!(
            said.contains("app/linked.cedar") && said.contains("symbolic link"),
            "{said}"
        );
        std::fs::write(dir.join(".permguardignore"), "app/linked.cedar\n").expect("written");
        let excused = run(&dir, &["validate"]);
        assert!(
            excused.status.success(),
            "{}{}",
            stdout(&excused),
            stderr(&excused)
        );
        assert!(
            stdout(&excused).contains("2 policies"),
            "{}",
            stdout(&excused)
        );
        std::fs::remove_file(dir.join("app/linked.cedar")).expect("removed");
    }

    // A declared partition an entry hides whole is refused, naming both.
    std::fs::write(dir.join(".permguardignore"), "/app/\n").expect("written");
    let refused = run(&dir, &["validate"]);
    assert_eq!(refused.status.code(), Some(64), "{}", stdout(&refused));
    let said = format!("{}{}", stdout(&refused), stderr(&refused));
    assert!(
        said.contains("partition `app`") && said.contains("`/app/`"),
        "{said}"
    );
}

/// BUG-0005: over a manifest already here, `init` reports the manifest in force, and refuses an
/// argument that contradicts it; in an empty directory it reports what it wrote.
#[test]
fn init_reports_the_manifest_in_force_and_refuses_what_contradicts_it() {
    let dir = scratch("init-adopts");
    write_sources(&dir);
    let adopted = run(&dir, &["-o", "json", "init"]);
    assert!(adopted.status.success(), "{}", stderr(&adopted));
    let report: serde_json::Value = serde_json::from_str(&stdout(&adopted)).expect("JSON");
    assert_eq!(report["name"], "cli-test", "{report}");
    assert_eq!(
        report["languages"],
        serde_json::json!(["cedar"]),
        "{report}"
    );
    assert_eq!(report["adopted_manifest"], true, "{report}");

    for args in [
        vec!["init", "other-name"],
        vec!["init", "--language", "rego"],
        vec!["init", "cli-test", "--language", "cedar,rego"],
    ] {
        let refused = run(&dir, &args);
        assert_eq!(
            refused.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&refused)
        );
        assert!(
            stderr(&refused).contains("contradict"),
            "{}",
            stderr(&refused)
        );
    }
    // The manifest's own values are not a contradiction.
    let agreeing = scratch("init-agrees");
    write_sources(&agreeing);
    let agreed = run(&agreeing, &["init", "cli-test", "--language", "cedar"]);
    assert!(agreed.status.success(), "{}", stderr(&agreed));

    let fresh = scratch("init-fresh");
    let wrote = run(&fresh, &["-o", "json", "init"]);
    assert!(wrote.status.success(), "{}", stderr(&wrote));
    let report: serde_json::Value = serde_json::from_str(&stdout(&wrote)).expect("JSON");
    assert_eq!(report["name"], "permguard-workspace", "{report}");
    assert_eq!(
        report["languages"],
        serde_json::json!(["cedar"]),
        "{report}"
    );
    assert_eq!(report["adopted_manifest"], false, "{report}");
}

/// BUG-0080, DEC-0006: a command that talks to the workspace's remote, or to a URL it is given,
/// refuses a control-plane endpoint named for the run instead of accepting it and talking to the
/// other one; nothing is published.
#[test]
fn a_control_endpoint_named_for_the_run_is_refused_by_the_sync_commands() {
    let dir = scratch("named-control-endpoint");
    write_sources(&dir);
    assert!(run(&dir, &["init"]).status.success());
    // A workspace tracking a remote that nothing answers at: a refusal has to come first.
    std::fs::write(
        dir.join(".permguard/config"),
        "version = 3\n\n[remotes.origin]\nurl = \"http://127.0.0.1:9\"\n\n[ledger]\nremote = \
         \"origin\"\nzone = \"z\"\nledger = \"l\"\nzone-id = \"a1a1a1a1-a1a1-a1a1-a1a1-a1a1a1a1a1a1\"\nledger-id = \
         \"b1b1b1b1-b1b1-b1b1-b1b1-b1b1b1b1b1b1\"\n",
    )
    .expect("the binding is written");
    for args in [
        vec![
            "--control-endpoint",
            "http://127.0.0.1:1",
            "apply",
            "-m",
            "x",
        ],
        vec!["--control-endpoint", "http://127.0.0.1:1", "pull"],
        vec!["--control-endpoint", "http://127.0.0.1:1", "verify"],
        vec![
            "--control-endpoint",
            "http://127.0.0.1:1",
            "checkout",
            "origin/zone-a/ledger-a",
        ],
        vec![
            "--control-endpoint",
            "http://127.0.0.1:1",
            "remote",
            "add",
            "other",
            "http://127.0.0.1:2",
        ],
    ] {
        let refused = run(&dir, &args);
        assert_eq!(
            refused.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&refused)
        );
        assert!(
            stderr(&refused).contains("--control-endpoint"),
            "{}",
            stderr(&refused)
        );
    }
}

/// BUG-0110, BUG-0020, DEC-0017: one endpoint grammar on every surface. The same table is read by
/// the flag, the environment, `config set` and `remote add`, and each accepts what the others
/// accept: a refused endpoint is a usage error (64) everywhere, and an accepted one goes on to
/// the network (where nothing listens, so it fails otherwise).
#[test]
fn every_surface_reads_one_endpoint_grammar() {
    let dir = scratch("endpoint-grammar");
    write_sources(&dir);
    assert!(run(&dir, &["init"]).status.success());
    for (endpoint, accepted) in [
        ("http://127.0.0.1:1", true),
        ("http://127.0.0.1:1/", true),
        ("HTTP://127.0.0.1:1", true),
        ("grpc://127.0.0.1:1/", true),
        ("GRPC://127.0.0.1:1", true),
        ("http://127.0.0.1:99999", false),
        ("http://127.0.0.1:0", false),
        ("http://user@127.0.0.1:1", false),
        ("http://127.0.0.1:1?x=1", false),
        ("http://127.0.0.1:1#top", false),
        ("grpc://127.0.0.1:1/path", false),
    ] {
        let usage = |output: &Output| output.status.code() == Some(64);
        let flag = run(&dir, &["--control-endpoint", endpoint, "zones", "list"]);
        let environment = permguard()
            .arg("-w")
            .arg(&dir)
            .args(["zones", "list"])
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .env("PERMGUARD_CONTROL_PLANE_ENDPOINT", endpoint)
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs");
        let set = run(&dir, &["config", "set", "control-plane.endpoint", endpoint]);
        let _ = run(&dir, &["config", "unset", "control-plane.endpoint"]);
        let anchor = dir.join("anchor.pem");
        std::fs::write(
            &anchor,
            permguard_host_core::x509::testing::Ca::new("acme", None).pem(),
        )
        .expect("the anchor");
        // A remote is proved under the anchor, which takes TLS alone (D-1069): `remote add` reads
        // each address in its TLS form, the grammar otherwise the same.
        let tls = endpoint.replacen("://", "s://", 1);
        let added = run(
            &dir,
            &[
                "--platform-anchor",
                anchor.to_str().expect("a path"),
                "--platform-endpoint",
                "https://127.0.0.1:1",
                "--platform",
                "permguard://cluster.local/global/local-region/platform/platform-plane",
                "remote",
                "add",
                "probe",
                "permguard://cluster.local/global/local-region/platform/control-plane/default",
                "--url",
                &tls,
            ],
        );
        for (surface, output) in [
            ("flag", &flag),
            ("environment", &environment),
            ("remote add", &added),
        ] {
            assert_eq!(
                !usage(output),
                accepted,
                "{endpoint} by the {surface}: {}",
                stderr(output)
            );
        }
        assert_eq!(
            set.status.success(),
            accepted,
            "{endpoint} by config set: {}",
            stderr(&set)
        );
    }
}

/// `run`, with `vars` set in the environment.
fn run_with(workdir: &Path, vars: &[(&str, &str)], args: &[&str]) -> Output {
    let mut command = permguard();
    command
        .arg("-w")
        .arg(workdir)
        .args(args)
        .env("PERMGUARD_CONFIG", workdir.join("cli-config.yml"))
        .env_remove("PERMGUARD_TLS_CA_FILE")
        .env_remove("PERMGUARD_HOST_ENDPOINT")
        .env_remove("PERMGUARD_TLS_SKIP_VERIFY")
        .env_remove("PERMGUARD_TLS_SERVER_NAME")
        .env("NO_COLOR", "1");
    for (name, value) in vars {
        command.env(name, value);
    }
    command.output().expect("the binary runs")
}

/// BUG-0235, DEC-0006: a configuration file key no setting reads is refused, every one of them
/// named, before any plane is asked; a file of known keys reads as it did.
#[test]
fn a_configuration_key_no_setting_reads_is_refused_and_named() {
    let dir = scratch("config-unknown");
    std::fs::write(
        dir.join("cli-config.yml"),
        "controlPlane:\n  endpont: http://127.0.0.1:1\ndataplane:\n  endpoint: http://127.0.0.1:1\ntls:\n  caFIle: ca.pem\n",
    )
    .expect("written");
    for args in [&["zones", "list"][..], &["config", "show"][..]] {
        let output = run(&dir, args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&output)
        );
        let said = stderr(&output);
        for key in ["controlPlane.endpont", "dataplane", "tls.caFIle"] {
            assert!(said.contains(&format!("`{key}`")), "{args:?}: {said}");
        }
        assert!(!said.contains("connection refused"), "{said}");
    }
    std::fs::write(
        dir.join("cli-config.yml"),
        "controlPlane:\n  endpoint: http://127.0.0.1:1\ntls:\n  caFile: ca.pem\n  serverName: localhost\n",
    )
    .expect("written");
    let output = run(&dir, &["config", "show"]);
    assert!(output.status.success(), "{}", stderr(&output));
}

/// BUG-0240, DEC-0019: `PERMGUARD_TLS_SKIP_VERIFY` is read where TLS is: a command that uses no
/// TLS runs whatever it says, `1` and `0` read as on and off, and a malformed or empty value fails a
/// TLS command naming the variable, never a flag nobody typed.
#[test]
fn a_malformed_skip_verify_variable_fails_only_tls_commands_and_names_itself() {
    let dir = scratch("skip-verify-env");
    for value in ["", "yes", "1"] {
        for args in [
            &["version"][..],
            &["completion", "bash"][..],
            &["config", "show"][..],
        ] {
            let output = run_with(&dir, &[("PERMGUARD_TLS_SKIP_VERIFY", value)], args);
            assert!(
                output.status.success(),
                "{value:?} {args:?}: {}",
                stderr(&output)
            );
        }
    }
    for value in ["", "yes", "TRUE-ish"] {
        let output = run_with(
            &dir,
            &[("PERMGUARD_TLS_SKIP_VERIFY", value)],
            &["zones", "list", "--control-endpoint", "https://127.0.0.1:1"],
        );
        assert_eq!(
            output.status.code(),
            Some(64),
            "{value:?}: {}",
            stderr(&output)
        );
        let said = stderr(&output);
        assert!(said.contains("PERMGUARD_TLS_SKIP_VERIFY"), "{said}");
        assert!(!said.contains("--tls-skip-verify"), "{said}");
    }
    // `0` leaves verification on: the command reaches the network (nothing listens).
    let output = run_with(
        &dir,
        &[("PERMGUARD_TLS_SKIP_VERIFY", "0")],
        &["zones", "list", "--control-endpoint", "https://127.0.0.1:1"],
    );
    assert_eq!(output.status.code(), Some(69), "{}", stderr(&output));
}

/// BUG-0241: a `host` command with no Host endpoint configured says so, with the three ways to
/// give one, as usage.
#[test]
fn a_host_command_with_no_host_endpoint_names_how_to_give_one() {
    let dir = scratch("host-endpoint-unset");
    let output = run_with(&dir, &[], &["-o", "json", "host", "status"]);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    let failure: serde_json::Value = serde_json::from_str(&stderr(&output)).expect("JSON");
    let message = failure["message"].as_str().unwrap_or_default();
    assert!(message.contains("--host-endpoint"), "{message}");
    assert!(message.contains("PERMGUARD_HOST_ENDPOINT"), "{message}");
    assert!(message.contains("host.endpoint"), "{message}");
    assert!(!message.contains("`` is not"), "{message}");
    assert_eq!(failure["code"], "usage");
    let help = run(&dir, &["--help"]);
    assert!(
        !stdout(&help).contains("no command takes it"),
        "{}",
        stdout(&help)
    );
}

/// BUG-0293, DEC-0006: a TLS server name no certificate can carry is refused where it is given —
/// by `config set`, leaving the file as it was, and by a command, naming the flag or the variable —
/// as usage, never a retry; a valid one is still taken.
#[test]
fn an_invalid_tls_server_name_is_refused_where_it_is_given() {
    let dir = scratch("server-name");
    for value in ["bad name!", ""] {
        let output = run(&dir, &["config", "set", "tls.server_name", value]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{value:?}: {}",
            stderr(&output)
        );
        assert!(
            !dir.join("cli-config.yml").exists()
                || !std::fs::read_to_string(dir.join("cli-config.yml"))
                    .expect("read")
                    .contains("serverName"),
            "the file is unchanged"
        );
    }
    let host = ["host", "status", "--host-endpoint", "https://127.0.0.1:1"];
    let mut flagged = vec!["--tls-server-name", "bad name!"];
    flagged.extend(host);
    let output = run_with(&dir, &[], &flagged);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("--tls-server-name"),
        "{}",
        stderr(&output)
    );
    let output = run_with(&dir, &[("PERMGUARD_TLS_SERVER_NAME", "bad name!")], &host);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("PERMGUARD_TLS_SERVER_NAME"),
        "{}",
        stderr(&output)
    );
    for value in ["localhost", "127.0.0.1"] {
        let output = run(&dir, &["config", "set", "tls.server_name", value]);
        assert!(output.status.success(), "{value}: {}", stderr(&output));
    }
}

/// BUG-0371: `auth.client.platform_endpoint` is an endpoint, read by the parser every command
/// reads it with: `config set` refuses what a command would refuse, naming the key and leaving
/// the file as it was, and a bad value already stored is refused naming the key and the file.
#[test]
fn an_invalid_platform_endpoint_is_refused_where_it_is_given() {
    let dir = scratch("platform-endpoint");
    let key = "auth.client.platform_endpoint";
    for value in [
        "ftp://127.0.0.1:41403",
        "https://u:p@127.0.0.1:41403",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:1#frag",
        "https://127.0.0.1:1?x=1",
    ] {
        let output = run(&dir, &["config", "set", key, value]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{value}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(key),
            "{value}: {}",
            stderr(&output)
        );
        assert!(
            !dir.join("cli-config.yml").exists()
                || !std::fs::read_to_string(dir.join("cli-config.yml"))
                    .expect("read")
                    .contains("platformEndpoint"),
            "{value}: the file is unchanged"
        );
    }
    for value in ["https://127.0.0.1:41403", "https://platform.internal:11443"] {
        let output = run(&dir, &["config", "set", key, value]);
        assert!(output.status.success(), "{value}: {}", stderr(&output));
    }

    // A value written to the file by hand is refused by the command that reads it, naming the key
    // and the file, before anything is sent.
    std::fs::write(
        dir.join("cli-config.yml"),
        "auth:\n  client:\n    platformEndpoint: \"https://u:p@127.0.0.1:1\"\n",
    )
    .expect("written");
    let output = run(&dir, &["platform", "show"]);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    let said = stderr(&output);
    assert!(
        said.contains("`auth.client.platform_endpoint` in") && said.contains("cli-config.yml"),
        "{said}"
    );
}

/// BUG-0372: `config get` and `config show` report the value a command run with the same flags
/// would use: a global flag that maps to a key is reported as the flag's, marked `flag`, over the
/// environment and the file; without the flag the other layers are reported as before.
#[test]
fn config_reports_the_flags_of_its_invocation() {
    let dir = scratch("config-flags");
    let get = |vars: &[(&str, &str)], args: &[&str]| {
        let output = run_with(&dir, vars, args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        let report: serde_json::Value =
            serde_json::from_str(&stdout(&output)).expect("a JSON report");
        (
            report["value"].as_str().expect("a value").to_owned(),
            report["origin"].as_str().expect("an origin").to_owned(),
        )
    };
    let env_name = [("PERMGUARD_TLS_SERVER_NAME", "env.example")];
    assert_eq!(
        get(
            &env_name,
            &[
                "--tls-server-name",
                "flag.example",
                "-o",
                "json",
                "config",
                "get",
                "tls.server_name"
            ]
        ),
        ("flag.example".to_owned(), "flag".to_owned())
    );
    assert_eq!(
        get(
            &env_name,
            &["-o", "json", "config", "get", "tls.server_name"]
        ),
        ("env.example".to_owned(), "environment".to_owned())
    );
    assert_eq!(
        get(
            &[("PERMGUARD_PLATFORM_ENDPOINT", "https://127.0.0.1:41499")],
            &[
                "--platform-endpoint",
                "https://127.0.0.1:41498",
                "-o",
                "json",
                "config",
                "get",
                "auth.client.platform_endpoint"
            ]
        ),
        ("https://127.0.0.1:41498".to_owned(), "flag".to_owned())
    );
    assert_eq!(
        get(
            &[],
            &[
                "--platform",
                "permguard://acme.com/global/eu-west-1/platform/platform-plane",
                "-o",
                "json",
                "config",
                "get",
                "auth.client.platform"
            ]
        ),
        (
            "permguard://acme.com/global/eu-west-1/platform/platform-plane".to_owned(),
            "flag".to_owned()
        )
    );
    // A path clap also reads from its variable: the variable's value is the environment's.
    assert_eq!(
        get(
            &[("PERMGUARD_TLS_CA_FILE", "/env/ca.pem")],
            &["-o", "json", "config", "get", "tls.ca_file"]
        ),
        ("/env/ca.pem".to_owned(), "environment".to_owned())
    );
    assert_eq!(
        get(
            &[("PERMGUARD_TLS_CA_FILE", "/env/ca.pem")],
            &[
                "--tls-ca-file",
                "/flag/ca.pem",
                "-o",
                "json",
                "config",
                "get",
                "tls.ca_file"
            ]
        ),
        ("/flag/ca.pem".to_owned(), "flag".to_owned())
    );

    let output = run_with(
        &dir,
        &[],
        &[
            "--tls-ca-file",
            "/flag/ca.pem",
            "-o",
            "json",
            "config",
            "show",
        ],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("JSON");
    let ca = report["settings"]
        .as_array()
        .expect("settings")
        .iter()
        .find(|setting| setting["key"] == "tls.ca_file")
        .expect("tls.ca_file");
    assert_eq!(
        (&ca["value"], &ca["origin"]),
        (
            &serde_json::json!("/flag/ca.pem"),
            &serde_json::json!("flag")
        )
    );
}

/// BUG-0252, DEC-0006: `--timeout 0` is refused, naming the option, rather than waiting a second
/// nobody asked for.
#[test]
fn a_zero_timeout_is_refused() {
    let dir = scratch("timeout-zero");
    for args in [
        &["discover", "--timeout", "0", "http://127.0.0.1:1"][..],
        &["inspect", "--timeout", "0"][..],
    ] {
        let output = run(&dir, args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(stderr(&output).contains("--timeout"), "{}", stderr(&output));
        assert!(
            !stderr(&output).contains("within 1s"),
            "{}",
            stderr(&output)
        );
    }
}

/// BUG-0295, DEC-0031: every workspace file a Windows editor writes with a UTF-8 byte order mark
/// reads as the same file without it: the manifest and a policy validate, a case and its request
/// test, and `check -f` decides.
#[test]
fn a_byte_order_mark_is_read_as_a_windows_editor_writes_it() {
    let dir = scratch("bom");
    write_sources(&dir);
    assert!(run(&dir, &["init"]).status.success());
    let plain = run(&dir, &["-o", "json", "validate"]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    let before: serde_json::Value = serde_json::from_str(&stdout(&plain)).expect("JSON");
    let bom = |path: &str| {
        let file = dir.join(path);
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend(std::fs::read(&file).expect("read"));
        std::fs::write(&file, bytes).expect("written");
    };
    bom("manifest.yml");
    bom("app/rules.cedar");
    let marked = run(&dir, &["-o", "json", "validate"]);
    assert!(marked.status.success(), "{}", stderr(&marked));
    let after: serde_json::Value = serde_json::from_str(&stdout(&marked)).expect("JSON");
    assert_eq!(
        after["root"], before["root"],
        "the same policies, the same root"
    );

    write_one_case(&dir);
    bom("tests/cases.yml");
    bom("requests/read.json");
    let tested = run(&dir, &["test"]);
    assert!(tested.status.success(), "{}", stderr(&tested));
    assert!(stdout(&tested).contains("1 passed"), "{}", stdout(&tested));
    // `check` reads the request and goes to the plane: past the JSON, to the network.
    let checked = run(
        &dir,
        &[
            "check",
            "-f",
            "requests/read.json",
            "--zone",
            "acme",
            "--ledger",
            "main",
            "--data-endpoint",
            "http://127.0.0.1:1",
        ],
    );
    assert_eq!(checked.status.code(), Some(69), "{}", stderr(&checked));
    assert!(
        !stderr(&checked).contains("not valid JSON"),
        "{}",
        stderr(&checked)
    );
}

/// BUG-0296, DEC-0002: a `.permguardignore` pattern excludes what `.gitignore` would, so a
/// draft kept out with a wildcard is never compiled; a negation and a broken pattern are refused
/// by their line.
#[test]
fn an_ignore_pattern_keeps_a_draft_out_of_the_build() {
    let dir = scratch("ignore-pattern");
    write_sources(&dir);
    assert!(run(&dir, &["init"]).status.success());
    std::fs::create_dir_all(dir.join("app/drafts")).expect("created");
    std::fs::write(
        dir.join("app/drafts/wip-open-all.cedar"),
        "@alias(\"open-all\")\npermit(principal, action, resource);\n",
    )
    .expect("written");
    let policies = |dir: &Path| {
        let output = run(dir, &["-o", "json", "validate"]);
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_str::<serde_json::Value>(&stdout(&output)).expect("JSON")["policies"]
            .as_u64()
            .unwrap_or_default()
    };
    assert_eq!(
        policies(&dir),
        3,
        "the draft is compiled while nothing excludes it"
    );
    let ignores = std::fs::read_to_string(dir.join(".permguardignore")).expect("read");
    std::fs::write(
        dir.join(".permguardignore"),
        format!("{ignores}\napp/drafts/*.cedar\n"),
    )
    .expect("written");
    assert_eq!(policies(&dir), 2, "the pattern keeps the draft out");

    for (line, said) in [
        ("!app/drafts/keep.cedar", "negated"),
        ("app/[drafts", "not a pattern"),
    ] {
        std::fs::write(dir.join(".permguardignore"), format!("{ignores}\n{line}\n"))
            .expect("written");
        let output = run(&dir, &["validate"]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{line}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(said),
            "{line}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(line),
            "{line}: {}",
            stderr(&output)
        );
    }
}

/// BUG-0210, BUG-0234: `init` never reports a workspace its own `validate` refuses: any name is
/// written as itself, a language named twice is one partition, and a language it cannot write a
/// valid manifest for is refused, with nothing written.
#[test]
fn init_writes_only_a_workspace_validate_accepts() {
    for name in ["team: billing", "#c", "[x]", "*a"] {
        let dir = scratch(&format!("init-name-{}", name.len()));
        let init = run(&dir, &["init", name]);
        assert!(init.status.success(), "{name}: {}", stderr(&init));
        let validate = run(&dir, &["validate"]);
        assert!(validate.status.success(), "{name}: {}", stderr(&validate));
        let manifest = std::fs::read_to_string(dir.join("manifest.yml")).expect("read");
        let parsed: serde_json::Value = serde_norway::from_str(&manifest).expect("YAML");
        assert_eq!(parsed["metadata"]["name"], name, "{manifest}");
    }

    let dir = scratch("init-twice");
    let init = run(&dir, &["init", "dupe", "--language", "cedar,cedar"]);
    assert!(init.status.success(), "{}", stderr(&init));
    assert!(!stdout(&init).contains("cedar, cedar"), "{}", stdout(&init));
    assert!(run(&dir, &["validate"]).status.success());

    for languages in ["dogwood", "cedar,dogwood"] {
        let dir = scratch(&format!("init-{}", languages.len()));
        let init = run(&dir, &["init", "demo", "--language", languages]);
        assert_eq!(
            init.status.code(),
            Some(64),
            "{languages}: {}",
            stderr(&init)
        );
        assert!(!stdout(&init).contains("Initialized"), "{}", stdout(&init));
        assert!(!dir.join("manifest.yml").exists(), "nothing is written");
        assert!(!dir.join(".permguard").exists(), "nothing is written");
    }
}

/// BUG-0239: a case decided by a policy without an alias passes, the policy named by its id; an
/// identity the workspace does not hold is still drift.
#[test]
fn a_case_decided_by_a_policy_without_an_alias_passes() {
    let dir = scratch("test-no-alias");
    write_sources(&dir);
    std::fs::write(
        dir.join("app/rules.cedar"),
        "permit(principal, action == Action::\"read\", resource);\n",
    )
    .expect("written");
    assert!(run(&dir, &["init"]).status.success());
    write_one_case(&dir);
    std::fs::write(
        dir.join("tests/cases.yml"),
        "- name: alice reads\n  request: ../requests/read.json\n  expect: { decision: permit }\n",
    )
    .expect("written");
    let output = run(&dir, &["test", "-o", "json"]);
    assert!(
        output.status.success(),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("JSON");
    let decided = report["cases"][0]["policies"].clone();
    assert!(
        !stdout(&output).contains("no policy of this workspace"),
        "{report}"
    );
    // The policy is named by its id, and a case may say so.
    let id = decided[0].as_str().expect("an id").to_owned();
    std::fs::write(
        dir.join("tests/cases.yml"),
        format!("- name: alice reads\n  request: ../requests/read.json\n  expect: {{ decision: permit, policies: [{id}] }}\n"),
    )
    .expect("written");
    let output = run(&dir, &["test"]);
    assert!(
        output.status.success(),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
}

/// BUG-0249: a case file or folder named by an absolute path inside the workspace runs, with or
/// without `-w`; one outside is refused naming the workspace, never as a "store path".
#[test]
fn a_case_path_may_be_absolute_inside_the_workspace() {
    let dir = scratch("test-absolute");
    write_sources(&dir);
    assert!(run(&dir, &["init"]).status.success());
    write_one_case(&dir);
    for path in [
        dir.join("tests/cases.yml"),
        dir.join("tests"),
        std::path::PathBuf::from("tests/cases.yml"),
    ] {
        let output = run(&dir, &["test", path.to_str().expect("UTF-8")]);
        assert!(output.status.success(), "{path:?}: {}", stderr(&output));
        assert!(stdout(&output).contains("1 passed"), "{}", stdout(&output));
    }
    let outside = scratch("test-absolute-outside");
    std::fs::write(outside.join("cases.yml"), "[]\n").expect("written");
    for path in [
        outside
            .join("cases.yml")
            .to_str()
            .expect("UTF-8")
            .to_owned(),
        "../test-absolute-outside/cases.yml".to_owned(),
    ] {
        let output = run(&dir, &["test", &path]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{path}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("is outside the workspace"),
            "{}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("store path"),
            "{}",
            stderr(&output)
        );
    }
}

/// The Dogwood example, as a workspace of its own.
fn dogwood_example(tag: &str) -> PathBuf {
    let dir = scratch(tag);
    let example =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/dogwood-session-access");
    for entry in walk(&example) {
        let relative = entry.strip_prefix(&example).expect("inside");
        if relative.starts_with(".permguard") {
            continue;
        }
        let target = dir.join(relative);
        if entry.is_dir() {
            std::fs::create_dir_all(&target).expect("created");
        } else {
            std::fs::create_dir_all(target.parent().expect("a parent")).expect("created");
            std::fs::copy(&entry, &target).expect("copied");
        }
    }
    assert!(run(&dir, &["init"]).status.success());
    dir
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(root).expect("listed") {
        let path = entry.expect("an entry").path();
        found.push(path.clone());
        if path.is_dir() {
            found.extend(walk(&path));
        }
    }
    found
}

/// BUG-0231, DEC-0032 option B: `test --remote` refuses the temporal cases by name, before any
/// request, and a plane nobody reaches stops the run as unreachable rather than failing cases.
#[test]
fn test_remote_refuses_temporal_cases_and_stops_on_an_unreachable_plane() {
    let dir = dogwood_example("test-remote-temporal");
    let output = run(
        &dir,
        &[
            "--data-endpoint",
            "http://127.0.0.1:1",
            "test",
            "--remote",
            "--zone",
            "acme",
            "--ledger",
            "agent-governance",
        ],
    );
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("temporal profile"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("unknown field"),
        "{}",
        stderr(&output)
    );
    assert!(!stdout(&output).contains("asked"), "{}", stdout(&output));

    let dir = scratch("test-remote-down");
    write_sources(&dir);
    assert!(run(&dir, &["init"]).status.success());
    write_one_case(&dir);
    let output = run(
        &dir,
        &[
            "--data-endpoint",
            "http://127.0.0.1:1",
            "test",
            "--remote",
            "--zone",
            "acme",
            "--ledger",
            "main",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(69),
        "{}{}",
        stdout(&output),
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("did not answer"),
        "{}",
        stderr(&output)
    );
    assert!(
        !stdout(&output).contains("asked http"),
        "{}",
        stdout(&output)
    );
}

/// BUG-0232, DEC-0032 option A: a history event of another store is never used to decide the
/// request, as the plane never does; it is refused naming its file and what differs.
#[test]
fn a_history_event_of_another_store_is_refused_by_its_file() {
    let dir = dogwood_example("test-store-mismatch");
    let events = dir.join("events");
    let login = std::fs::read_to_string(events.join("1-login-request.json")).expect("read");
    std::fs::write(
        events.join("1-login-request.json"),
        login.replace(
            "\"ledger\": \"agent-governance\"",
            "\"ledger\": \"other-ledger\"",
        ),
    )
    .expect("written");
    let output = run(&dir, &["test", "-o", "json"]);
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("JSON");
    let said = report.to_string();
    assert!(said.contains("events/1-login-request.json"), "{said}");
    assert!(said.contains("ledger_not_served"), "{said}");
    // The refusal is the event's, never blamed on the request (BUG-0232, AC2).
    assert!(said.contains("a history event was refused"), "{said}");
    assert!(
        !said.contains("the request could not be evaluated"),
        "{said}"
    );
    assert_ne!(
        output.status.code(),
        Some(0),
        "a case built on that event does not pass"
    );

    // An event the partition refuses, an action it does not declare, is that event's refusal too.
    let dir = dogwood_example("test-event-refused");
    let events = dir.join("events");
    let response = std::fs::read_to_string(events.join("2-login-response.json")).expect("read");
    std::fs::write(
        events.join("2-login-response.json"),
        response.replace("Drupe::Action::Login", "Drupe::Action::Nosuch"),
    )
    .expect("written");
    let output = run(&dir, &["test", "-o", "json"]);
    let said = stdout(&output);
    assert!(said.contains("a history event was refused"), "{said}");
    assert!(said.contains("events/2-login-response.json"), "{said}");
    assert!(
        !said.contains("the request could not be evaluated"),
        "{said}"
    );
}

/// Rewrites one occurrence of the Dogwood example as version 2: its `logged` and
/// `request_context` folded into the one `fields` map.
fn as_version_2(path: &Path) {
    let mut document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("JSON");
    document["event"]["type"] = "permguard.dogwood.event.v2".into();
    let data = document["event"]["data"]
        .as_object_mut()
        .expect("an object");
    let mut fields = data
        .remove("logged")
        .and_then(|logged| logged.as_object().cloned())
        .unwrap_or_default();
    if let Some(context) = data
        .remove("request_context")
        .and_then(|context| context.as_object().cloned())
    {
        for (name, value) in context {
            fields.entry(name).or_insert(value);
        }
    }
    data.insert("fields".to_owned(), fields.into());
    std::fs::write(path, document.to_string()).expect("written");
}

/// The Dogwood example's partition made a version 2 one, with the projections its schemas need;
/// with `occurrences`, every event and request of it written as version 2 too.
fn dogwood_example_v2(tag: &str, occurrences: bool) -> PathBuf {
    let dir = dogwood_example(tag);
    let manifest = std::fs::read_to_string(dir.join("manifest.yml")).expect("read");
    let manifest = manifest
        .replace(
            "input: { type: permguard.dogwood.event.v1, required: true }",
            "input: { type: permguard.dogwood.event.v2, required: true }",
        )
        .replace(
            "      - { type: permguard.dogwood.event-schema.v1, required: false }\n",
            "      - { type: permguard.dogwood.event-schema.v1, required: false }\n      - { type: permguard.dogwood.projections.v1, required: false }\n",
        );
    assert!(manifest.contains("projections.v1"), "{manifest}");
    std::fs::write(dir.join("manifest.yml"), manifest).expect("written");
    std::fs::write(
        dir.join("governance/projections.json"),
        r#"{"history_only": ["requestId", "sessionId"], "request_only": ["system"]}"#,
    )
    .expect("written");
    if occurrences {
        for folder in ["events", "requests"] {
            for entry in std::fs::read_dir(dir.join(folder)).expect("listed") {
                as_version_2(&entry.expect("an entry").path());
            }
        }
    }
    dir
}

/// BUG-0367: `permguard test` reads `event.type` as the plane does. A type the plane does not
/// accept is refused `event_type_unsupported`, on the request and on a history event; a partition
/// accepts only the version its manifest declares, and a version 2 occurrence is decided on a
/// version 2 partition.
#[test]
fn test_reads_the_event_type_as_the_plane_does() {
    // A type the plane does not accept, as the request: refused, never a permit.
    let dir = dogwood_example("test-event-type-request");
    let read = dir.join("requests/2-read-inside-window.json");
    let text = std::fs::read_to_string(&read).expect("read");
    std::fs::write(
        &read,
        text.replace("permguard.dogwood.event.v1", "permguard.dogwood.event.v9"),
    )
    .expect("written");
    let output = run(&dir, &["test", "--name", "inside the window"]);
    let said = stdout(&output);
    assert!(
        said.contains("event_type_unsupported: `permguard.dogwood.event.v9` is not an event type"),
        "{said}"
    );
    assert!(said.contains("1 case(s), 0 passed, 1 failed"), "{said}");
    assert_ne!(output.status.code(), Some(0));

    // The same type on a history event: that event's refusal, named by its file.
    let dir = dogwood_example("test-event-type-history");
    let response = dir.join("events/2-login-response.json");
    let text = std::fs::read_to_string(&response).expect("read");
    std::fs::write(
        &response,
        text.replace("permguard.dogwood.event.v1", "permguard.dogwood.event.v9"),
    )
    .expect("written");
    let output = run(&dir, &["test", "--name", "inside the window"]);
    let said = stdout(&output);
    assert!(
        said.contains("the history event `")
            && said.contains("2-login-response.json`: event_type_unsupported"),
        "{said}"
    );
    assert_ne!(output.status.code(), Some(0));

    // A version 2 occurrence on a version 1 partition is refused.
    let dir = dogwood_example("test-event-type-v2-on-v1");
    as_version_2(&dir.join("requests/2-read-inside-window.json"));
    let output = run(&dir, &["test", "--name", "inside the window"]);
    let said = stdout(&output);
    assert!(
        said.contains(
            "event_type_unsupported: the partition `governance` accepts \
             `permguard.dogwood.event.v1`, and the occurrence is `permguard.dogwood.event.v2`"
        ),
        "{said}"
    );

    // A version 2 partition refuses the version 1 occurrences...
    let dir = dogwood_example_v2("test-event-type-v1-on-v2", false);
    let output = run(&dir, &["test"]);
    let said = stdout(&output);
    assert!(
        said.contains(
            "event_type_unsupported: the partition `governance` accepts \
             `permguard.dogwood.event.v2`, and the occurrence is `permguard.dogwood.event.v1`"
        ),
        "{said}"
    );
    assert!(said.contains("9 case(s), 0 passed, 9 failed"), "{said}");

    // ...and decides the same occurrences written as version 2 as the example's cases say. The
    // three left as version 1, the example's refusals, stay refused for their version.
    let dir = dogwood_example_v2("test-event-type-v2-on-v2", true);
    let output = run(&dir, &["test"]);
    let said = stdout(&output);
    assert!(said.contains("9 case(s), 6 passed, 3 failed"), "{said}");
    assert!(!said.contains("event_malformed"), "{said}");
}

/// BUG-0294, DEC-0008: under `-o json` or `-o yaml`, a command line clap refuses is the same
/// `{class, code, message}` document every other refusal is, wherever `-o` is written; without
/// `-o` it is clap's text, and help and version are unchanged.
#[test]
fn a_command_line_refusal_is_a_document_under_o_json() {
    let dir = scratch("clap-json");
    for args in [
        &["-o", "json", "zones", "list", "--page-size", "abc"][..],
        &["-o", "json", "history", "--limit", "0"][..],
        &["-o", "json", "zones", "list", "--bogus"][..],
        &["-o", "json", "zones"][..],
        &["zones", "list", "--page-size", "abc", "-o", "json"][..],
    ] {
        let output = run(&dir, args);
        assert_eq!(output.status.code(), Some(64), "{args:?}");
        let failure: serde_json::Value = serde_json::from_str(&stderr(&output))
            .unwrap_or_else(|_| panic!("{args:?}: {}", stderr(&output)));
        assert_eq!(failure["class"], "validation", "{args:?}");
        assert_eq!(failure["code"], "usage", "{args:?}");
        assert!(
            failure["message"]
                .as_str()
                .is_some_and(|said| !said.is_empty())
        );
    }
    let yaml = run(&dir, &["-o", "yaml", "zones", "list", "--page-size", "x"]);
    assert_eq!(yaml.status.code(), Some(64));
    assert!(
        stderr(&yaml).starts_with("class: validation\ncode: usage\n"),
        "{}",
        stderr(&yaml)
    );
    let plain = run(&dir, &["zones", "list", "--page-size", "abc"]);
    assert!(stderr(&plain).starts_with("error: "), "{}", stderr(&plain));
    assert!(run(&dir, &["-o", "json", "--help"]).status.success());
}

/// BUG-0247: what clap says on the diagnostics is coloured by the diagnostics: never when
/// `NO_COLOR` is set or the stream is not a terminal, and when `CLICOLOR_FORCE` asks.
#[test]
fn a_command_line_refusal_is_coloured_by_its_own_stream() {
    let dir = scratch("clap-colour");
    let plain = run_with(&dir, &[], &["nosuch"]);
    assert!(!stderr(&plain).contains('\u{1b}'), "{:?}", stderr(&plain));
    let forced = permguard()
        .args(["nosuch"])
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env_remove("NO_COLOR")
        .env("CLICOLOR_FORCE", "1")
        .output()
        .expect("runs");
    assert!(stderr(&forced).contains('\u{1b}'), "{:?}", stderr(&forced));
}

/// BUG-0248: a reader that closes the pipe early ends `completion` cleanly, for every shell, and
/// the whole script is still written to a file.
#[test]
fn completion_ends_cleanly_when_its_reader_stops_early() {
    use std::io::Read as _;

    let dir = scratch("completion-pipe");
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let mut child = permguard()
            .args(["completion", shell])
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("runs");
        // Read one byte, then close the pipe on the rest.
        let mut first = [0u8; 1];
        child
            .stdout
            .take()
            .expect("piped")
            .read_exact(&mut first)
            .expect("one byte");
        let output = child.wait_with_output().expect("ends");
        assert_ne!(
            output.status.code(),
            Some(101),
            "{shell}: {}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains("panicked"),
            "{shell}: {}",
            stderr(&output)
        );
    }
    let whole = run(&dir, &["completion", "bash"]);
    assert!(whole.status.success());
    assert!(stdout(&whole).contains("permguard"), "the whole script");
}

/// BUG-0243, DEC-0006: `decisions get` refuses the options of `list` it would not apply, naming
/// them, before anything is read; `decisions signers` takes none of them (BUG-0378).
#[test]
fn decisions_get_and_signers_refuse_what_they_do_not_apply() {
    let dir = scratch("decisions-get-options");
    for args in [
        &[
            "decisions",
            "get",
            "d-1",
            "--zone",
            "acme",
            "--ledger",
            "main",
            "--verify",
            "--keys",
            "./no-such-keys.json",
        ][..],
        &[
            "decisions",
            "get",
            "d-1",
            "--zone",
            "acme",
            "--ledger",
            "main",
            "--decision",
            "deny",
        ][..],
    ] {
        let output = run(&dir, args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("does not take"),
            "{}",
            stderr(&output)
        );
    }
}

/// BUG-0378: `decisions signers` names the keys of one producer run, so an offset, a page size, a
/// scope, a filter or a check it would not honour is refused, exit 64, naming it, rather than
/// answered as if it had been applied; its help lists only what it takes.
#[test]
fn decisions_signers_take_only_what_they_honour() {
    let dir = scratch("decisions-signers-options");
    for given in [
        &["--from", "not-an-offset"][..],
        &["--limit", "1"][..],
        &["--zone", "nozone"][..],
        &["--ledger", "noledger"][..],
        &["--since", "2026-08-01T00:00:00Z"][..],
        &["--decision", "deny"][..],
        &["--verify"][..],
        &["--keys", "k.json"][..],
        &["--ignore-workspace"][..],
    ] {
        let mut args = vec![
            "decisions",
            "signers",
            "--pdp",
            "p",
            "--instance",
            "i",
            "--control-endpoint",
            "http://127.0.0.1:1",
        ];
        args.extend_from_slice(given);
        let output = run(&dir, &args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{given:?}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(&format!("unexpected argument '{}'", given[0])),
            "{given:?}: {}",
            stderr(&output)
        );
    }
    let help = run(&dir, &["decisions", "signers", "--help"]);
    assert!(help.status.success(), "{}", stderr(&help));
    let help = stdout(&help);
    for taken in ["--pdp", "--instance", "--from-seq", "--until-seq"] {
        assert!(help.contains(taken), "{taken}: {help}");
    }
    for refused in [
        "--from ",
        "--limit",
        "--zone",
        "--ledger",
        "--since",
        "--decision",
        "--verify",
        "--keys",
        "--ignore-workspace",
    ] {
        assert!(!help.contains(refused), "{refused}: {help}");
    }
}

/// `req1-iam-community.md` Workspace remotes: today's clone URL is refused with the target form,
/// and a reference whose ledger carries a query or a fragment names no ledger; nothing is created
/// (BUG-0251, DEC-0017).
#[test]
fn a_ledger_url_with_a_query_or_fragment_is_refused() {
    let dir = scratch("clone-query");
    for written in [
        "http://127.0.0.1:1/shop/orders",
        "http://127.0.0.1:1/shop/orders?view=1",
        "permguard://cluster.local/global/local-region/platform/control-plane/default/tenants/platform/profile/native/zones/shop/ledgers/orders?view=1",
        "permguard://cluster.local/global/local-region/platform/control-plane/default/tenants/platform/profile/native/zones/shop/ledgers/orders#top",
    ] {
        let output = run(&dir, &["-o", "json", "clone", written]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{written}: {}",
            stderr(&output)
        );
        let refused: serde_json::Value =
            serde_json::from_str(stderr(&output).trim()).expect("a JSON refusal");
        assert_eq!(refused["code"], "invalid_argument", "{refused}");
        assert!(
            refused["message"]
                .as_str()
                .unwrap_or_default()
                .contains("profile/native/zones/<zone>/ledgers/<ledger>"),
            "the target form is named: {refused}"
        );
        assert!(!dir.join("orders?view=1").exists() && !dir.join("orders#top").exists());
        assert!(!dir.join("orders").exists());
    }
}

/// BUG-0244: an offline build needs no configuration file: with no home it runs on the default
/// or the variable, the variable still applies, and a broken file is not read when the variable
/// answers.
#[test]
fn an_offline_build_needs_no_configuration_file() {
    let dir = scratch("offline-no-home");
    write_sources(&dir);
    assert!(run(&dir, &["init"]).status.success());
    let bare = |vars: &[(&str, &str)], args: &[&str]| {
        let mut command = permguard();
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .arg("-w")
            .arg(&dir)
            .args(args);
        for (name, value) in vars {
            command.env(name, value);
        }
        command.output().expect("runs")
    };
    for vars in [
        &[][..],
        &[("PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE", "false")][..],
    ] {
        let output = bare(vars, &["validate"]);
        assert!(output.status.success(), "{vars:?}: {}", stderr(&output));
    }
    // The rule still applies from the variable: `app/rules.cedar` holds two policies.
    let output = bare(
        &[("PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE", "true")],
        &["validate"],
    );
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    // A broken file is not read when the variable answers.
    let elsewhere = scratch("offline-no-home-config");
    std::fs::write(elsewhere.join("broken.yml"), "controlPlane: [").expect("written");
    let output = bare(
        &[
            (
                "PERMGUARD_CONFIG",
                elsewhere.join("broken.yml").to_str().expect("UTF-8"),
            ),
            ("PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE", "false"),
        ],
        &["validate"],
    );
    assert!(output.status.success(), "{}", stderr(&output));
}

/// BUG-0144: a decision export archive is the whole snapshot of its scope, which
/// `decisions verify --file` checks as signed: `--since` and `--decision` are refused there,
/// exit 64, naming them, before anything is read; the terminal report still takes them.
#[test]
fn a_decision_export_archive_refuses_the_filters_it_would_ignore() {
    let dir = scratch("export-filters");
    for (format, filter) in [
        ("json", vec!["--decision", "deny"]),
        ("yaml", vec!["--since", "2030-01-01T00:00:00Z"]),
        (
            "json",
            vec!["--decision", "permit", "--since", "2030-01-01T00:00:00Z"],
        ),
    ] {
        let mut args = vec![
            "-o",
            format,
            "decisions",
            "export",
            "--zone",
            "z",
            "--ledger",
            "l",
            "--control-endpoint",
            "http://127.0.0.1:1",
        ];
        args.extend(filter.iter().copied());
        let output = run(&dir, &args);
        assert_eq!(output.status.code(), Some(64), "{format} {filter:?}");
        let said = stderr(&output);
        assert!(said.contains("whole snapshot"), "{said}");
        for flag in filter.iter().filter(|arg| arg.starts_with("--")) {
            assert!(said.contains(flag), "{flag}: {said}");
        }
    }

    // The terminal report applies the filter: not refused for it.
    let output = run(
        &dir,
        &[
            "decisions",
            "export",
            "--zone",
            "z",
            "--ledger",
            "l",
            "--control-endpoint",
            "http://127.0.0.1:1",
            "--decision",
            "deny",
        ],
    );
    assert!(
        !stderr(&output).contains("whole snapshot"),
        "{}",
        stderr(&output)
    );
}

/// BUG-0131: `decisions signers` reads one producer run's signers; asked without one, as for the
/// workspace's ledger, it says why a ledger is not offered and how to name a run, exit 64, before
/// anything is read.
#[test]
fn decision_signers_for_a_ledger_say_how_to_name_a_run() {
    let dir = scratch("decision-signers");
    let output = run(
        &dir,
        &[
            "decisions",
            "signers",
            "--control-endpoint",
            "http://127.0.0.1:1",
        ],
    );
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    let said = stderr(&output);
    assert!(
        said.contains("one producer run, not to a ledger") && said.contains("--pdp and --instance"),
        "{said}"
    );
}

/// BUG-0112: an event export as a coordinator serves it, Host batches (`host-batch-v1`) naming
/// their producer as UUID text over records naming it as 32 hex digits, verifies offline under the
/// data plane's keys: every record included, exit 0. The export is bound by the ledger's ids,
/// which its records carry; bound to another ledger, or with a record altered, it does not verify.
/// The fixture is a real export of `examples/dogwood-session-access` from an all-in-one.
#[test]
fn a_real_event_export_of_host_batches_verifies_offline() {
    let dir = scratch("event-export-host-batches");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let archive: serde_json::Value = serde_json::from_slice(
        &std::fs::read(fixtures.join("event-export-host-batches.json")).expect("the export"),
    )
    .expect("JSON");
    std::fs::copy(
        fixtures.join("event-export-host-batches.keys.json"),
        dir.join("keys.json"),
    )
    .expect("the keys");
    let verify = |archive: &serde_json::Value| {
        std::fs::write(
            dir.join("archive.json"),
            serde_json::to_vec(archive).expect("JSON"),
        )
        .expect("written");
        run(
            &dir,
            &[
                "-o",
                "json",
                "events",
                "verify",
                "--file",
                "archive.json",
                "--keys",
                "keys.json",
            ],
        )
    };

    let verified = verify(&archive);
    assert_eq!(verified.status.code(), Some(0), "{}", stderr(&verified));
    let report: serde_json::Value = serde_json::from_str(&stdout(&verified)).expect("JSON");
    let records = archive["records"].as_array().expect("records").len();
    assert!(records > 1, "{records}");
    let said = report.to_string();
    assert!(
        said.contains(&format!("\"included\":{records}")) && said.contains("\"not_included\":0"),
        "{said}"
    );

    let mut elsewhere = archive.clone();
    elsewhere["scope_binding"]["ledger"] =
        serde_json::json!("01a1fa06-278c-7e43-9e51-000000000000");
    assert_eq!(
        verify(&elsewhere).status.code(),
        Some(2),
        "bound to another ledger"
    );

    let mut altered = archive.clone();
    altered["records"][1]["observed_at"] = serde_json::json!("2001-01-01T00:00:00Z");
    assert_eq!(verify(&altered).status.code(), Some(2), "a record altered");
}

/// The configuration lives in the command line's own folder, `~/.permguard/cli/`, beside Permguard
/// Admin's `admin/` and Desktop's `desktop/`; nothing is written at the old place,
/// `~/.permguard/config.yml`, and nothing there is read or moved.
#[test]
fn the_default_configuration_is_in_the_command_lines_own_folder() {
    let home = scratch("home-config");
    std::fs::create_dir_all(home.join(".permguard")).expect("the old folder");
    std::fs::write(
        home.join(".permguard").join("config.yml"),
        "controlPlane:\n  endpoint: http://old-place:6443\n",
    )
    .expect("an old configuration");
    let permguard = |args: &[&str]| {
        permguard()
            .args(args)
            .current_dir(&home)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env_remove("PERMGUARD_CONFIG")
            .env_remove("PERMGUARD_CONTROL_ENDPOINT")
            .env_remove("PERMGUARD_TLS_CA_FILE")
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    };

    let set = permguard(&[
        "config",
        "set",
        "control-plane.endpoint",
        "http://127.0.0.1:7443",
    ]);
    assert!(set.status.success(), "{}", stderr(&set));

    let written = std::fs::read_to_string(home.join(".permguard").join("cli").join("config.yml"))
        .expect("the configuration is written under ~/.permguard/cli");
    assert!(written.contains("http://127.0.0.1:7443"), "{written}");
    assert_eq!(
        std::fs::read_to_string(home.join(".permguard").join("config.yml")).expect("left alone"),
        "controlPlane:\n  endpoint: http://old-place:6443\n",
        "the old file is neither rewritten nor moved"
    );

    let shown = permguard(&["config", "get", "control-plane.endpoint"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert!(
        stdout(&shown).contains("http://127.0.0.1:7443") && !stdout(&shown).contains("old-place"),
        "{}",
        stdout(&shown)
    );
}

/// BUG-0354: `--pdp` alone with no Operations API configured names the routes `decisions` reads
/// (it refuses --host-endpoint), and with one configured but unusable carries why.
#[test]
fn a_producer_named_alone_says_how_its_instances_are_listed() {
    let dir = scratch("decisions-pdp-alone");
    let args = [
        "decisions",
        "list",
        "--pdp",
        "p",
        "--control-endpoint",
        "http://127.0.0.1:1",
    ];
    let output = run_with(&dir, &[], &args);
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    let said = stderr(&output);
    assert!(said.contains("PERMGUARD_HOST_ENDPOINT"), "{said}");
    assert!(
        said.contains("permguard config set host.endpoint <URL>"),
        "{said}"
    );
    // `decisions` refuses --host-endpoint: the refusal never sends the operator there.
    assert!(!said.contains("--host-endpoint"), "{said}");

    let missing = dir.join("no-such-ca.pem");
    let output = run_with(
        &dir,
        &[
            ("PERMGUARD_HOST_ENDPOINT", "https://127.0.0.1:1"),
            (
                "PERMGUARD_TLS_CA_FILE",
                missing.to_str().expect("a UTF-8 path"),
            ),
        ],
        &args,
    );
    let said = stderr(&output);
    assert_ne!(output.status.code(), Some(0), "{said}");
    assert!(said.contains("cannot be used"), "{said}");
    assert!(said.contains("no-such-ca.pem"), "{said}");
}

/// BUG-0427: an alias Windows reads as a device, alone or with an extension, is refused by
/// `validate` on every platform, naming the alias, before any file is named after it.
#[test]
fn an_alias_windows_reads_as_a_device_is_refused_where_it_is_declared() {
    for alias in ["lpt9", "con.backup"] {
        let dir = scratch(&format!("device-alias-{alias}"));
        write_sources(&dir);
        std::fs::write(
            dir.join("app/device.cedar"),
            format!(
                "@alias(\"{alias}\")\npermit(principal, action == Action::\"list\", resource);\n"
            ),
        )
        .expect("the policy writes");
        assert!(run(&dir, &["init", "cli-test"]).status.success());
        let output = run(&dir, &["validate"]);
        let said = stderr(&output);
        assert_eq!(output.status.code(), Some(64), "{alias}: {said}");
        assert!(said.contains(&format!("`{alias}`")), "{alias}: {said}");
        assert!(said.contains("Windows"), "{alias}: {said}");
    }
}

/// BUG-0376: a required schema that is there and refused by its own check is reported with its
/// file and its refusal, beside the workspace's other problems, and "the sources hold none" is
/// said only when no such file is there.
#[test]
fn a_required_schema_that_does_not_parse_is_named_with_its_own_refusal() {
    let dir = scratch("required-schema-refused");
    write_sources(&dir);
    let manifest = std::fs::read_to_string(dir.join("manifest.yml")).expect("read");
    std::fs::write(
        dir.join("manifest.yml"),
        manifest.replace(
            "app: { runtime: cedar, schema: false }",
            "app: { runtime: cedar, schema: true }",
        ),
    )
    .expect("written");
    std::fs::write(dir.join("app/model.cedarschema"), "entity User {").expect("written");
    std::fs::write(dir.join("app/rules.cedr"), "not a policy").expect("written");
    assert!(run(&dir, &["init", "cli-test"]).status.success());

    let output = run(&dir, &["validate"]);
    assert_eq!(output.status.code(), Some(64), "{}", stdout(&output));
    let said = format!("{}{}", stdout(&output), stderr(&output));
    assert!(said.contains("app/model.cedarschema: "), "{said}");
    assert!(said.contains("error parsing schema"), "{said}");
    assert!(!said.contains("the sources hold none"), "{said}");
    assert!(
        said.contains("app/rules.cedr"),
        "the other problem is listed: {said}"
    );

    std::fs::remove_file(dir.join("app/model.cedarschema")).expect("removed");
    let output = run(&dir, &["validate"]);
    let said = format!("{}{}", stdout(&output), stderr(&output));
    assert_eq!(output.status.code(), Some(64), "{said}");
    assert!(said.contains("the sources hold none"), "{said}");
    assert!(
        said.contains("app/rules.cedr"),
        "the other problem is listed: {said}"
    );
}

/// A certificate's DER as PEM.
fn pem_of(der: &[u8]) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

/// `req1-iam-community.md` CLI: one credential per configuration, a certificate, an SVID, a JWT
/// or a token given with its key; two configured together are refused, `usage`, before anything
/// is sent.
#[test]
fn two_credentials_configured_together_are_refused() {
    let dir = scratch("two-credentials");
    let token = dir.join("token");
    std::fs::write(&token, "a-token\n").expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).expect("0600");
    }
    for credentials in [
        vec![
            "--token-file",
            "token",
            "--token-key-file",
            "token.key",
            "--credential-spiffe-socket",
            "unix:///run/spire/agent.sock",
        ],
        vec![
            "--token-file",
            "token",
            "--token-key-file",
            "token.key",
            "--credential-cert",
            "cert.pem",
            "--credential-key",
            "key.pem",
        ],
        vec![
            "--credential-jwt-file",
            "client.jwt",
            "--credential-cert",
            "cert.pem",
            "--credential-key",
            "key.pem",
        ],
        vec![
            "--credential-spiffe-socket",
            "unix:///run/spire/agent.sock",
            "--credential-cert",
            "cert.pem",
            "--credential-key",
            "key.pem",
        ],
    ] {
        let mut args = vec!["-o", "json", "--control-endpoint", "https://127.0.0.1:1"];
        args.extend(credentials.iter().copied());
        args.extend(["zones", "list"]);
        let output = run(&dir, &args);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{credentials:?}: {}",
            stderr(&output)
        );
        let failure: serde_json::Value =
            serde_json::from_str(stderr(&output).trim()).expect("a JSON refusal");
        assert_eq!(failure["code"], "usage", "{failure}");
        assert!(
            failure["message"]
                .as_str()
                .unwrap_or_default()
                .contains("one credential per configuration"),
            "{failure}"
        );
    }
}

/// `req1-iam-community.md` CLI: the SVID is used only when the configuration names its socket;
/// `SPIFFE_ENDPOINT_SOCKET` alone never changes the credential, here a token file sent as it is.
#[test]
fn spiffe_endpoint_socket_alone_never_changes_the_credential() {
    let dir = scratch("spiffe-alone");
    let output = permguard()
        .arg("-w")
        .arg(&dir)
        .args(["-o", "json", "config", "show"])
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env(
            "SPIFFE_ENDPOINT_SOCKET",
            "unix:///run/spire/sockets/agent.sock",
        )
        .output()
        .expect("the binary runs");
    assert!(output.status.success(), "{}", stderr(&output));
    let shown: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    let socket = shown["settings"]
        .as_array()
        .expect("settings")
        .iter()
        .find(|setting| setting["key"] == "credential.spiffe.socket")
        .expect("the setting")
        .clone();
    assert_eq!(socket["value"], "", "{socket}");
    assert_eq!(socket["origin"], "default", "{socket}");
    // Without a credential named, a Plane command asks no token, whatever the variable says: the
    // Plane named by identifier is reached, and nothing listens there.
    let reached = permguard()
        .arg("-w")
        .arg(&dir)
        .args([
            "-o",
            "json",
            "--control-endpoint",
            "http://127.0.0.1:1",
            "zones",
            "list",
        ])
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env(
            "SPIFFE_ENDPOINT_SOCKET",
            "unix:///run/spire/sockets/agent.sock",
        )
        .output()
        .expect("the binary runs");
    assert_eq!(reached.status.code(), Some(69), "{}", stderr(&reached));
    assert!(
        !stderr(&reached).contains("Workload API"),
        "{}",
        stderr(&reached)
    );
}

/// `req1-iam-community.md` Resolution, CL CLI (`config resolve add|list|remove`): an entry is an
/// identifier or a prefix ending with `/`, canonical, no `*`; `list` and `show` give them, longest
/// first; the longest that covers a Plane names its address, with the kind's port when the entry
/// names none; and a Plane command needs its identifier, with no default.
#[test]
fn config_resolve_names_where_a_plane_is_reached() {
    let dir = scratch("resolve");
    for (key, url) in [
        ("permguard://cluster.local/global/", "http://127.0.0.1"),
        (
            "permguard://cluster.local/global/local-region/platform/control-plane/default",
            "http://127.0.0.1:1",
        ),
    ] {
        let added = run(&dir, &["config", "resolve", "add", key, url]);
        assert!(added.status.success(), "{}", stderr(&added));
    }
    for refused in [
        "permguard://cluster.local/global/*",
        "permguard://CLUSTER.LOCAL/global/",
        "https://localhost",
    ] {
        let output = run(
            &dir,
            &["config", "resolve", "add", refused, "https://localhost"],
        );
        assert_eq!(
            output.status.code(),
            Some(64),
            "{refused}: {}",
            stderr(&output)
        );
    }
    let listed = run(&dir, &["-o", "json", "config", "resolve", "list"]);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    assert_eq!(
        listed["entries"][0]["key"],
        "permguard://cluster.local/global/local-region/platform/control-plane/default",
        "the longest first: {listed}"
    );
    let shown = run(&dir, &["-o", "json", "config", "show"]);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    assert_eq!(
        shown["resolve"].as_array().map(Vec::len),
        Some(2),
        "{shown}"
    );

    // The identifier's own entry: nothing listens at it, the world's to fix.
    let reached = run(&dir, &["-v", "zones", "list"]);
    assert_eq!(reached.status.code(), Some(69), "{}", stderr(&reached));
    assert!(
        stderr(&reached).contains("is reached at http://127.0.0.1:1 [entry permguard://cluster.local/global/local-region/platform/control-plane/default]"),
        "{}",
        stderr(&reached)
    );
    // The prefix's: its address with the kind's port.
    let removed = run(
        &dir,
        &[
            "config",
            "resolve",
            "remove",
            "permguard://cluster.local/global/local-region/platform/control-plane/default",
        ],
    );
    assert!(removed.status.success(), "{}", stderr(&removed));
    let reached = run(&dir, &["-v", "zones", "list"]);
    assert!(
        stderr(&reached).contains(
            "is reached at http://127.0.0.1:6443 [entry permguard://cluster.local/global/]"
        ),
        "{}",
        stderr(&reached)
    );

    // No identifier, no Plane: the setting is named.
    let unnamed = Command::new(env!("CARGO_BIN_EXE_permguard"))
        .arg("-w")
        .arg(&dir)
        .args(["zones", "list"])
        .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
        .env_remove("PERMGUARD_CONTROL_PLANE")
        .output()
        .expect("the binary runs");
    assert_eq!(unnamed.status.code(), Some(64), "{}", stderr(&unnamed));
    assert!(
        stderr(&unnamed).contains("control-plane.identifier"),
        "{}",
        stderr(&unnamed)
    );
}

/// `req1-iam-community.md` CLI (`status` "prints the tracked reference, its tenant included"):
/// offline, a workspace tracking a ledger of a zone created under another tenant than
/// `platform` prints the full reference under its remote's identifier, the tenant in it and
/// beside it, and where the next `apply` reaches the remote.
#[test]
fn status_prints_the_tracked_reference_with_its_tenant() {
    let dir = scratch("status-tenant");
    let init = run(&dir, &["init", "status-tenant"]);
    assert!(init.status.success(), "{init:?}");
    let tenant = "2000000000000170";
    let control = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    std::fs::write(
        dir.join(".permguard").join("config"),
        format!(
            "version = 3\n\n[remotes.origin]\nidentifier = \"{control}\"\n\
             url = \"https://localhost:6443\"\n\n[ledger]\nremote = \"origin\"\n\
             tenant = \"{tenant}\"\nzone = \"payroll\"\nledger = \"release\"\n"
        ),
    )
    .expect("the workspace tracks a ledger");

    let output = run(&dir, &["-o", "json", "status"]);
    assert!(output.status.success(), "{output:?}");
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(status["tenant"], tenant, "{status}");
    assert_eq!(
        status["reference"],
        format!("{control}/tenants/{tenant}/profile/native/zones/payroll/ledgers/release@main"),
        "{status}"
    );
    assert_eq!(status["remote_url"], "https://localhost:6443", "{status}");

    let printed = stdout(&run(&dir, &["status"]));
    assert!(
        printed.contains(&format!(
            "origin/tenants/{tenant}/profile/native/zones/payroll/ledgers/release"
        )),
        "{printed}"
    );
}

/// `req1-iam-community.md` CLI, SEC-058: the client's credential is `credential.*`; a
/// configuration file that names it under `tls` or `auth.client.spiffe` is refused, naming the
/// key, and so is a flag outside `--credential-*`.
#[test]
fn the_credential_is_named_only_as_the_credential() {
    let dir = scratch("credential-names");
    for (file, key) in [
        ("tls:\n  certFile: a.pem\n", "tls.certFile"),
        ("tls:\n  keyFile: a.pem\n", "tls.keyFile"),
        ("tls:\n  keyRef: env:A\n", "tls.keyRef"),
        (
            "auth:\n  client:\n    spiffe:\n      socket: unix:///run/agent.sock\n",
            "auth.client.spiffe",
        ),
        ("attestation:\n  cert: a.pem\n", "attestation"),
    ] {
        std::fs::write(dir.join("cli-config.yml"), file).expect("written");
        let output = run(&dir, &["config", "show"]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{file}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains("is not valid configuration")
                && stderr(&output).contains(&format!("no setting is named `{key}`")),
            "{file}: {}",
            stderr(&output)
        );
    }
    std::fs::remove_file(dir.join("cli-config.yml")).expect("removed");
    for flag in [
        "--tls-cert-file",
        "--tls-key-file",
        "--spiffe-socket",
        "--spiffe-id",
    ] {
        let output = run(&dir, &["config", "show", flag, "a"]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "{flag}: {}",
            stderr(&output)
        );
        assert!(
            stderr(&output).contains(&format!("unexpected argument '{flag}'")),
            "{flag}: {}",
            stderr(&output)
        );
    }
    // The credential's settings read and write under their names, the chain among them.
    for (key, value) in [
        ("credential.cert", "a.pem"),
        ("credential.key", "a.key"),
        ("credential.chain", "chain.pem"),
        ("credential.key_ref", "env:A_KEY"),
        ("credential.spiffe.socket", "unix:///run/agent.sock"),
        ("credential.spiffe.id", "spiffe://acme.com/cli"),
    ] {
        let output = run(&dir, &["config", "set", key, value]);
        assert_eq!(output.status.code(), Some(0), "{key}: {}", stderr(&output));
    }
    let written = std::fs::read_to_string(dir.join("cli-config.yml")).expect("read");
    for line in [
        "credential:",
        "cert: a.pem",
        "key: a.key",
        "chain: chain.pem",
        "keyRef: env:A_KEY",
        "spiffe:",
        "socket: unix:///run/agent.sock",
        "id: spiffe://acme.com/cli",
    ] {
        assert!(written.contains(line), "{line} in {written}");
    }
    assert!(!written.contains("tls:"), "{written}");
}

/// D-038: a chain configured without the certificate it follows is half a credential, refused
/// before anything is reached.
#[test]
fn a_chain_without_its_certificate_is_refused() {
    let dir = scratch("credential-chain-alone");
    let output = run(
        &dir,
        &[
            "zones",
            "list",
            "--control-endpoint",
            "https://127.0.0.1:1",
            "--credential-chain",
            "chain.pem",
        ],
    );
    assert_eq!(output.status.code(), Some(64), "{}", stderr(&output));
    assert!(
        stderr(&output).contains(
            "the credential's chain is configured without its certificate: credential.cert \
             (--credential-cert)"
        ),
        "{}",
        stderr(&output)
    );
}

/// An object that could be written in part, or only up to its flush, fails the command and says so
/// on the diagnostics (ISO-013); one written whole is, byte for byte, what it was. A pipe its reader
/// closed is no failure: it had what it wanted.
#[cfg(unix)]
#[test]
fn iso_013_an_object_written_in_part_or_never_flushed_fails_the_command() {
    use std::io::Read as _;
    use std::os::unix::net::UnixStream;

    let dir = scratch("objects-partial-output");
    write_sources(&dir);
    // Longer than a socket holds unread, so its first bytes are written before one is refused.
    let values: Vec<String> = (0..9_000)
        .map(|n| format!("  \"{n}-{}\"", "x".repeat(100)))
        .collect();
    let long = format!(
        "@alias(\"long\")\npermit(principal, action, resource)\nwhen {{ [\n{}\n].contains(context.a) }};",
        values.join(",\n")
    );
    std::fs::write(dir.join("app/long.cedar"), long).expect("the policy writes");
    // Shorter than what the output buffers, with no line end: only its flush writes it.
    let short = "@alias(\"short\") permit(principal, action == Action::\"s\", resource);";
    std::fs::write(dir.join("app/short.cedar"), short).expect("the policy writes");
    assert!(run(&dir, &["init", "cli-test"]).status.success());
    let refreshed = run(&dir, &["refresh"]);
    assert!(refreshed.status.success(), "{}", stderr(&refreshed));
    let list = run(&dir, &["-o", "json", "objects", "list"]);
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&list)).expect("list JSON");
    let labelled = |label: &str| {
        let objects = parsed["objects"].as_array().expect("objects");
        let object = objects.iter().find(|object| object["label"] == label);
        let digest = object.expect("the policy's blob")["digest"].as_str();
        digest.expect("a digest").to_owned()
    };
    let long_blob = labelled("app/long.cedar (long)");
    let short_blob = labelled("app/short.cedar (short)");
    assert_eq!(
        run(&dir, &["objects", "cat", &short_blob, "--content"]).stdout,
        short.as_bytes(),
        "written whole, byte for byte"
    );

    let cat = |blob: &str, view: &str, output: std::os::fd::OwnedFd| {
        permguard()
            .arg("-w")
            .arg(&dir)
            .args(["objects", "cat", blob, view])
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .env("NO_COLOR", "1")
            .stdout(std::process::Stdio::from(output))
            .output()
            .expect("runs")
    };
    // A socket nobody reads that never waits: it takes what it has room for, then refuses.
    let unread = || {
        let (reader, output) = UnixStream::pair().expect("a pair");
        output.set_nonblocking(true).expect("never waits");
        (reader, output)
    };
    let failed = |output: &Output, what: &str| {
        assert_eq!(output.status.code(), Some(70), "{what}: {}", stderr(output));
        assert!(
            stderr(output).contains("writing the output"),
            "{what}: {}",
            stderr(output)
        );
    };
    for view in ["--raw", "--content", "--human"] {
        let whole = run(&dir, &["objects", "cat", &long_blob, view]).stdout;
        let (mut reader, output) = unread();
        failed(&cat(&long_blob, view, output.into()), view);
        let mut taken = Vec::new();
        reader.read_to_end(&mut taken).expect("what it took");
        assert!(
            !taken.is_empty() && taken.len() < whole.len() && whole.starts_with(&taken),
            "{view}: {} bytes of {} were taken",
            taken.len(),
            whole.len()
        );

        let (reader, closed) = std::io::pipe().expect("a pipe");
        drop(reader);
        let output = cat(&long_blob, view, closed.into());
        assert!(output.status.success(), "{view}: {}", stderr(&output));
        assert_eq!(stderr(&output), "", "{view}: nothing to say");
    }

    // Full before the command starts, so the flush of what it buffered is refused.
    let (_reader, output) = unread();
    let mut filling = output.try_clone().expect("the same socket");
    while std::io::Write::write(&mut filling, &[0; 1024]).is_ok() {}
    while std::io::Write::write(&mut filling, &[0; 1]).is_ok() {}
    failed(&cat(&short_blob, "--content", output.into()), "the flush");
}
