// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `migrate`: what an operator runs to see and move a Plane's schema (knowledge: 03-database § 5).
//!
//! ```text
//! <binary> migrate status <config.yml> [--plane <id>]
//! <binary> migrate plan   <config.yml> [--plane <id>]
//! <binary> migrate run    <config.yml> [--plane <id>] (--backup <name> | --no-backup)
//! ```
//!
//! It reads the Plane's section from the file and the same keys from the environment, the
//! environment winning, as the Plane does, and connects as the Plane's role. `run` names the
//! backup taken before it; `--no-backup` is the `development` profile's alone.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Result, bail};
use permguard_core::ConfigFile;
use permguard_core::assurance::AssuranceProfile;
use permguard_postgres::Database;

use crate::PlaneDatabase;
use crate::schema::{self, Origin, Status};
use crate::settings::{DatabaseSettings, section_settings};

/// The key the assurance profile is read from, in the file's settings and the environment.
const PROFILE: &str = "PERMGUARD_ASSURANCE_PROFILE";

/// The key the secret prefix is read from, as the kit reads it.
const SECRET_PREFIX: &str = "PERMGUARD_SECRETS_ENV_PREFIX";

/// The command in its own words, for the refusals of a program that has it.
pub const COMMAND: schema::Command = schema::Command {
    status: "migrate status",
    plan: "migrate plan",
    run: "migrate run --backup <name>",
};

/// Whether `args`, the process's arguments without the program, ask for `migrate`.
pub fn asked(args: &[String]) -> bool {
    args.first().is_some_and(|first| first == "migrate")
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Status,
    Plan,
    Run,
}

#[derive(Debug)]
struct Request {
    action: Action,
    config: String,
    plane: Option<String>,
    backup: Option<String>,
    no_backup: bool,
}

fn usage(binary: &str) -> String {
    format!(
        "usage: {binary} migrate status <config.yml> [--plane <id>]\n       \
         {binary} migrate plan   <config.yml> [--plane <id>]\n       \
         {binary} migrate run    <config.yml> [--plane <id>] (--backup <name> | --no-backup)"
    )
}

fn parse(args: &[String]) -> Result<Request> {
    let mut words = args.iter().skip(1);
    let action = match words.next().map(String::as_str) {
        Some("status") => Action::Status,
        Some("plan") => Action::Plan,
        Some("run") => Action::Run,
        Some(other) => bail!("`{other}` is no migrate action: status, plan or run"),
        None => bail!("migrate needs an action: status, plan or run"),
    };
    let mut config = None;
    let mut plane = None;
    let mut backup = None;
    let mut no_backup = false;
    while let Some(word) = words.next() {
        match word.as_str() {
            "--plane" => {
                plane = Some(
                    words
                        .next()
                        .context("`--plane` needs a Plane's id")?
                        .clone(),
                )
            }
            "--backup" => {
                backup = Some(
                    words
                        .next()
                        .context("`--backup` needs the backup's name")?
                        .clone(),
                );
            }
            "--no-backup" => no_backup = true,
            flag if flag.starts_with("--") => bail!("`{flag}` is no migrate option"),
            path if config.is_none() => config = Some(path.to_owned()),
            extra => bail!("`{extra}`: migrate takes one configuration file"),
        }
    }
    let config = config.context("migrate needs the configuration file the Plane runs with")?;
    if action == Action::Run && backup.is_none() && !no_backup {
        bail!("`migrate run` needs `--backup <name>`, the backup taken before it");
    }
    if backup.is_some() && no_backup {
        bail!("`--backup` and `--no-backup` say opposite things");
    }
    Ok(Request {
        action,
        config,
        plane,
        backup,
        no_backup,
    })
}

/// Runs `migrate` for `planes`, the ones this binary serves, and answers the exit status: 0 done
/// or nothing to do, 1 refused or failed, 2 a usage mistake.
pub fn run(binary: &str, args: &[String], planes: &[PlaneDatabase]) -> ExitCode {
    let request = match parse(args) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("error: {error:#}\n{}", usage(binary));
            return ExitCode::from(2);
        }
    };
    match crate::apart(|| execute(&request, planes)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// Every Plane `request` names: all of them, or the one `--plane` names.
fn selected<'a>(request: &Request, planes: &'a [PlaneDatabase]) -> Result<Vec<&'a PlaneDatabase>> {
    match &request.plane {
        None => Ok(planes.iter().collect()),
        Some(id) => match planes.iter().find(|plane| plane.plane == id) {
            Some(plane) => Ok(vec![plane]),
            None => bail!(
                "`{id}` is no Plane of this binary: {}",
                planes
                    .iter()
                    .map(|plane| plane.plane)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        },
    }
}

fn execute(request: &Request, planes: &[PlaneDatabase]) -> Result<bool> {
    let path = Path::new(&request.config);
    let file = ConfigFile::load(path)
        .with_context(|| format!("reading the configuration `{}`", path.display()))?;
    let file_settings: BTreeMap<String, String> = file.settings().into_iter().collect();
    let profile_text = std::env::var(PROFILE)
        .ok()
        .or_else(|| file_settings.get(PROFILE).cloned());
    let profile = match profile_text {
        Some(text) => text
            .parse::<AssuranceProfile>()
            .map_err(|error| anyhow::anyhow!("the assurance profile: {error}"))?,
        None => AssuranceProfile::Production,
    };
    // Where the kit's `environment` secrets live: the password is read there, as the Plane does.
    let secret_prefix = std::env::var(SECRET_PREFIX)
        .ok()
        .or_else(|| file_settings.get(SECRET_PREFIX).cloned())
        .unwrap_or_else(|| "PERMGUARD_SECRET".to_owned());
    if request.no_backup && profile != AssuranceProfile::Development {
        bail!("`--no-backup` is the `development` profile's alone; this one is `{profile}`");
    }
    let mut every_ok = true;
    for plane in selected(request, planes)? {
        let mut values: BTreeMap<String, String> = match file.section(plane.keys.section) {
            Some(section) => section_settings(section, &plane.keys)?
                .into_iter()
                .collect(),
            None => BTreeMap::new(),
        };
        for key in plane.keys.settings() {
            if let Ok(value) = std::env::var(key) {
                values.insert(key.to_owned(), value);
            }
        }
        let Some(settings) = DatabaseSettings::read(
            &plane.keys,
            |key| values.get(key).cloned(),
            // The command's own directory, as the kit's default working directory is: a mounted
            // secret or authority is named absolute.
            |relative: &str| std::path::PathBuf::from(relative),
            &secret_prefix,
            |variable| std::env::var(variable).ok(),
        )?
        else {
            println!(
                "{}: no database: the `{}` section names no host",
                plane.plane, plane.keys.section
            );
            continue;
        };
        let database =
            Database::connect(settings.connection(plane.schema.name)?).with_context(|| {
                format!(
                    "connecting the {} Plane, {}",
                    plane.title,
                    settings.target()
                )
            })?;
        let status = schema::status(&database, &plane.schema)
            .with_context(|| format!("reading the {} Plane's schema", plane.title))?;
        match request.action {
            Action::Status => every_ok &= report(plane, &settings, &status),
            Action::Plan => every_ok &= plan(&status),
            Action::Run => {
                let applied = schema::migrate(
                    &database,
                    &plane.schema,
                    Origin::Command {
                        backup: request.backup.as_deref(),
                    },
                )
                .with_context(|| format!("migrating the {} Plane's schema", plane.title))?;
                if applied.is_empty() {
                    println!(
                        "{}: nothing to do, at version {}",
                        plane.plane,
                        plane.schema.known()
                    );
                } else {
                    println!(
                        "{}: applied {}, now at version {}",
                        plane.plane,
                        applied
                            .iter()
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join(", "),
                        plane.schema.known()
                    );
                }
            }
        }
    }
    Ok(every_ok)
}

/// `status`: true when the schema is current with the build.
fn report(plane: &PlaneDatabase, settings: &DatabaseSettings, status: &Status) -> bool {
    println!("{}: {}, {}", plane.plane, status.label(), settings.target());
    schema::write_status(&mut std::io::stdout().lock(), status).unwrap_or(false)
}

/// `plan`: the SQL a run would execute; false when something blocks it.
fn plan(status: &Status) -> bool {
    schema::write_plan(&mut std::io::stdout().lock(), status, COMMAND).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn migrate_is_asked_by_its_first_word() {
        assert!(asked(&args("migrate status c.yml")));
        assert!(!asked(&args("c.yml")));
    }

    #[test]
    fn run_needs_a_backup_or_says_it_has_none() {
        assert!(parse(&args("migrate run c.yml")).is_err());
        let request = parse(&args("migrate run c.yml --backup snap-1")).unwrap();
        assert_eq!(request.backup.as_deref(), Some("snap-1"));
        assert!(
            parse(&args("migrate run c.yml --no-backup"))
                .unwrap()
                .no_backup
        );
        assert!(parse(&args("migrate run c.yml --backup x --no-backup")).is_err());
    }

    #[test]
    fn a_usage_mistake_is_named() {
        assert!(parse(&args("migrate")).is_err());
        assert!(parse(&args("migrate drop c.yml")).is_err());
        assert!(parse(&args("migrate status")).is_err());
        assert!(parse(&args("migrate status c.yml --force")).is_err());
        let request = parse(&args("migrate status c.yml --plane iam")).unwrap();
        assert_eq!(request.plane.as_deref(), Some("iam"));
    }
}
