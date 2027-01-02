// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The time the fuzz targets are given fits the time of the jobs that run them.
//!
//! | Rule                                                                                         |
//! | -------------------------------------------------------------------------------------------- |
//! | Each job that runs `scripts/fuzz.sh` has the time for its largest shard, and for the build   |
//! | The shards of a job together run every target of `fuzz/Cargo.toml`, each once                |
//! | The night's shards keep what crashed, also when their time is over, each under its own name  |
//!
//! The workflows are read as data, and the shards are what the script itself says and runs.

#![allow(clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use permguard_conformance::boundaries::fuzz_targets;
use serde_norway::Value;

/// What a shard has beyond the budget of its targets, in minutes: the build of the targets, which
/// takes about five on GitHub's runners with nothing cached, and a margin over it.
const MARGIN: u64 = 20;
/// What the job has beyond the step that fuzzes, in minutes: its tools, and keeping what crashed.
const AROUND: u64 = 15;
/// The limit of a job that states none, GitHub's own, in minutes.
const DEFAULT_LIMIT: u64 = 360;

/// A job that runs `scripts/fuzz.sh`, as its workflow states it.
#[derive(Clone, Debug)]
struct Fuzzing {
    name: String,
    seconds: u64,
    shards: u64,
    /// The limit of the step that fuzzes, when it states one.
    step: Option<u64>,
    job: u64,
}

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn targets() -> Vec<String> {
    let manifest =
        std::fs::read_to_string(repository().join("fuzz/Cargo.toml")).expect("fuzz/Cargo.toml");
    fuzz_targets(&manifest)
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

fn workflow(file: &str) -> Value {
    let path = repository().join(".github/workflows").join(file);
    serde_norway::from_str(&std::fs::read_to_string(path).expect("the workflow")).expect("YAML")
}

/// The jobs of `workflow` that run `scripts/fuzz.sh` for a time.
fn fuzzing(file: &str, workflow: &Value) -> Vec<Fuzzing> {
    let mut found = Vec::new();
    for (name, job) in workflow["jobs"].as_mapping().expect("jobs") {
        let name = format!("{file}: {}", name.as_str().expect("a name"));
        for step in job["steps"].as_sequence().into_iter().flatten() {
            for command in step["run"].as_str().unwrap_or_default().lines() {
                let Some((_, arguments)) = command.split_once("scripts/fuzz.sh ") else {
                    continue;
                };
                let arguments: Vec<&str> = arguments.split_whitespace().collect();
                if arguments[0] == "list" {
                    continue;
                }
                let shards = match &arguments[1..] {
                    [] => 1,
                    ["--shard", "\"${SHARD}/${SHARDS}\""] => {
                        let dealt: Vec<u64> = job["strategy"]["matrix"]["shard"]
                            .as_sequence()
                            .expect("a matrix of shards")
                            .iter()
                            .filter_map(Value::as_u64)
                            .collect();
                        let shards = job["env"]["SHARDS"].as_u64().expect("how many shards");
                        assert_eq!(dealt, (0..shards).collect::<Vec<_>>(), "{name}");
                        assert_eq!(job["env"]["SHARD"].as_str(), Some("${{ matrix.shard }}"));
                        assert_eq!(
                            job["strategy"]["fail-fast"].as_bool(),
                            Some(false),
                            "{name}"
                        );
                        shards
                    }
                    other => panic!("{name}: not read: {other:?}"),
                };
                found.push(Fuzzing {
                    name: name.clone(),
                    seconds: arguments[0].parse().expect("seconds for each target"),
                    shards,
                    step: step["timeout-minutes"].as_u64(),
                    job: job["timeout-minutes"].as_u64().unwrap_or(DEFAULT_LIMIT),
                });
            }
        }
    }
    found
}

/// Every job of the repository's workflows that fuzzes.
fn every_fuzzing() -> Vec<Fuzzing> {
    let mut files: Vec<String> = std::fs::read_dir(repository().join(".github/workflows"))
        .expect("the workflows")
        .map(|entry| {
            let name = entry.expect("a file").file_name();
            name.into_string().expect("UTF-8")
        })
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|file| fuzzing(file, &workflow(file)))
        .collect()
}

/// Why `job` has not the time for `targets` of them, when it has not.
fn short(job: &Fuzzing, targets: usize) -> Option<String> {
    let of_a_shard = u64::try_from(targets)
        .expect("a count")
        .div_ceil(job.shards);
    let needed = (of_a_shard * job.seconds).div_ceil(60) + MARGIN;
    let limit = job.step.unwrap_or(job.job);
    if needed > limit {
        return Some(format!(
            "{}: {targets} targets in {} shards take {needed} minutes each with the build, and \
             the limit is {limit}: add a shard",
            job.name, job.shards
        ));
    }
    if job.step.is_some_and(|step| step + AROUND > job.job) {
        return Some(format!(
            "{}: the job ends before the step that fuzzes may: {} minutes, and {AROUND} more \
             than the step's are needed",
            job.name, job.job
        ));
    }
    None
}

/// A target added is refused before it makes a shard run out of time, in every workflow.
#[test]
fn every_job_that_fuzzes_has_the_time_for_its_targets() {
    let jobs = every_fuzzing();
    let names: Vec<&str> = jobs.iter().map(|job| job.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "ci.yml: fuzz",
            "fuzz-nightly.yml: fuzz",
            "release-pipeline.yml: fuzz"
        ]
    );
    let targets = targets().len();
    let problems: Vec<String> = jobs.iter().filter_map(|job| short(job, targets)).collect();
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // The night and the release give each target ten minutes.
    assert!(jobs[1..].iter().all(|job| job.seconds == 600), "{jobs:?}");

    // What the night was until 2027-01-02: one job of four hours, cut before its last thirteen.
    let one = Fuzzing {
        shards: 1,
        step: None,
        job: 240,
        ..jobs[1].clone()
    };
    assert!(short(&one, 36).is_some_and(|why| why.contains("take 380 minutes")));
    // Six shards of a hundred minutes hold eight targets each, and no more.
    let night = Fuzzing {
        shards: 6,
        step: Some(100),
        job: 120,
        ..one.clone()
    };
    assert_eq!(short(&night, 48), None);
    assert!(short(&night, 49).is_some_and(|why| why.contains("add a shard")));
    let cut = Fuzzing { job: 110, ..night };
    assert!(short(&cut, 36).is_some_and(|why| why.contains("the job ends before")));
}

/// The shard that runs out of time fails, and what crashed in it is kept under its own name.
#[test]
fn a_shard_of_the_night_that_is_cut_keeps_what_crashed() {
    let night = workflow("fuzz-nightly.yml");
    let steps = night["jobs"]["fuzz"]["steps"].as_sequence().expect("steps");
    let position = |with: &dyn Fn(&Value) -> bool| steps.iter().position(with).expect("the step");
    let fuzzes = position(&|step| {
        step["run"]
            .as_str()
            .is_some_and(|run| run.contains("scripts/fuzz.sh"))
    });
    let keeps = position(&|step| step["with"]["path"].as_str() == Some("fuzz/artifacts/"));
    assert!(steps[fuzzes]["timeout-minutes"].is_u64());
    assert!(fuzzes < keeps);
    assert_eq!(steps[keeps]["if"].as_str(), Some("always()"));
    assert_eq!(
        steps[keeps]["with"]["name"].as_str(),
        Some("fuzz-artifacts-${{ matrix.shard }}")
    );
}

/// The shards of each job, as the script deals and runs them with a stand-in `cargo`: together
/// every target of `fuzz/Cargo.toml`, each once, whatever their number.
#[cfg(unix)]
#[test]
fn the_shards_together_run_every_target_once() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    let root = std::env::temp_dir().join(format!("pg-fuzz-budget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("the scratch directory");
    // `cargo +<toolchain> fuzz run <target> -- …`.
    let cargo = root.join("cargo");
    std::fs::write(&cargo, "#!/bin/sh\nshift\necho \"ran $3 $5\"\n").expect("the stand-in");
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).expect("executable");
    let run = |arguments: &[&str]| {
        let path = std::env::var("PATH").unwrap_or_default();
        let output = Command::new("bash")
            .arg(repository().join("scripts/fuzz.sh"))
            .args(arguments)
            .env("PATH", format!("{}:{path}", root.display()))
            .output()
            .expect("bash runs the script");
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let lines = |arguments: &[&str]| -> Vec<String> {
        let (status, said, error) = run(arguments);
        assert_eq!(status, Some(0), "{arguments:?}: {error}");
        said.lines().map(str::to_owned).collect()
    };
    let mut all = targets();
    assert_eq!(lines(&["list"]), all);
    all.sort();

    let mut counts: Vec<u64> = every_fuzzing().iter().map(|job| job.shards).collect();
    counts.extend([5, 7]);
    counts.sort_unstable();
    counts.dedup();
    for shards in counts {
        let mut dealt = Vec::new();
        for shard in 0..shards {
            let share = format!("{shard}/{shards}");
            let listed = lines(&["list", "--shard", &share]);
            let ran: Vec<String> = lines(&["600", "--shard", &share])
                .iter()
                .filter_map(|line| line.strip_prefix("ran "))
                .map(|ran| {
                    let (target, budget) = ran.split_once(' ').expect("a target and its time");
                    assert_eq!(budget, "-max_total_time=600");
                    target.to_owned()
                })
                .collect();
            assert_eq!(ran, listed, "{share}");
            assert!(
                listed.len()
                    <= all
                        .len()
                        .div_ceil(usize::try_from(shards).expect("a count")),
                "{share}: {listed:?}"
            );
            dealt.extend(listed);
        }
        dealt.sort();
        assert_eq!(dealt, all, "{shards} shards");
    }

    // A shard that is none fails, and is not read as every target or as no target that passed.
    for refused in [
        &["600", "--shard"][..],
        &["600", "--shard", "six"],
        &["600", "--shard", "1/0"],
        &["600", "--shard", "6/6"],
        &["600", "--shard", "0/6", "cbor_decode"],
    ] {
        let (status, said, error) = run(refused);
        assert_eq!(status, Some(2), "{refused:?}: {said}{error}");
        assert_eq!(said, "", "{refused:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}
