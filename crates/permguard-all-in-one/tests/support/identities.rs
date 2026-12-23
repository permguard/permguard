// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Permissions attached to and detached from an identity through the CLI, as an administrator
//! gives them (`req1-iam-community.md` Manage identities and permissions): the identity of an
//! identifier is its own exact one, or its prefix's when the identifier ends with `/`, of the
//! tenant its identifier names, made first, proved by the development's `local` source, when the
//! Authority Plane holds none yet.

#![allow(dead_code)]

use serde_json::Value;

/// The source every development identity admits: the local CA, `administration`'s.
pub const LOCAL: &str = "administration/local";

/// The tenant an identity of `identifier` belongs to: the one its identifier names under
/// `…/authority-plane/tenants/<t>/` or `…/application/tenants/<t>/`, else `administration`.
pub fn tenant_of(identifier: &str) -> &str {
    ["/authority-plane/tenants/", "/application/tenants/"]
        .iter()
        .find_map(|branch| {
            let (_, rest) = identifier.split_once(branch)?;
            rest.split('/').next().filter(|tenant| !tenant.is_empty())
        })
        .unwrap_or("administration")
}

/// The name an identity of `identifier` is made under: its last name, the plural of it for a
/// prefix, `hosts` for `…/host/`, as the development and the bootstrap bundle name theirs.
fn name_of(identifier: &str) -> String {
    let trimmed = identifier.trim_end_matches('/');
    let last = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if identifier.ends_with('/') {
        format!("{last}s")
    } else {
        last.to_owned()
    }
}

/// The name of the identity whose identifier is `identifier` itself, made first, exact or a
/// prefix, admitting [`LOCAL`], when the Authority Plane holds none. `run` runs the CLI under
/// `-o json` and answers its report, failing the test on a refusal.
pub fn identity(run: &dyn Fn(&[&str]) -> Value, identifier: &str) -> String {
    let tenant = tenant_of(identifier);
    let listed = run(&[
        "authority",
        "identities",
        "list",
        "--tenant",
        tenant,
        "--identifier",
        identifier,
    ]);
    let held = listed
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|tenant| tenant["identities"].as_array().cloned().unwrap_or_default())
        .find(|identity| identity["identifier"] == identifier)
        .and_then(|identity| identity["name"].as_str().map(str::to_owned));
    if let Some(name) = held {
        return name;
    }
    let name = name_of(identifier);
    let form = if identifier.ends_with('/') {
        "--identifier"
    } else {
        "--subject"
    };
    run(&[
        "authority",
        "identities",
        "create",
        &name,
        "--tenant",
        tenant,
        "--source",
        LOCAL,
        form,
        identifier,
    ]);
    name
}

/// Attaches each of `permissions`, `<permission>@<selector>`, toward `resource` to the identity of
/// `identifier`, beside what it holds there.
pub fn attach(
    run: &dyn Fn(&[&str]) -> Value,
    identifier: &str,
    resource: &str,
    permissions: &[&str],
) -> Value {
    let name = identity(run, identifier);
    let mut line = vec![
        "authority",
        "identities",
        "permissions",
        "attach",
        &name,
        "--tenant",
        tenant_of(identifier),
        "--resource",
        resource,
    ];
    for permission in permissions {
        line.extend(["--permission", permission]);
    }
    run(&line)
}

/// Detaches every assignment toward `resource` of the identity of `identifier`; `extra` names
/// what else the line says, `--allow-widen` or a revision.
pub fn detach(
    run: &dyn Fn(&[&str]) -> Value,
    identifier: &str,
    resource: &str,
    extra: &[&str],
) -> Value {
    let name = identity(run, identifier);
    let mut line = vec![
        "authority",
        "identities",
        "permissions",
        "detach",
        &name,
        "--tenant",
        tenant_of(identifier),
        "--resource",
        resource,
    ];
    line.extend_from_slice(extra);
    run(&line)
}

/// Detaches the one assignment `assignment`, `<permission>@<selector>`, that the identity of
/// `identifier` holds toward `resource`, by its id, beside which every other stays.
pub fn detach_assignment(
    run: &dyn Fn(&[&str]) -> Value,
    identifier: &str,
    resource: &str,
    assignment: &str,
) -> Value {
    let name = identity(run, identifier);
    let tenant = tenant_of(identifier);
    let listed = run(&[
        "authority",
        "identities",
        "permissions",
        "list",
        &name,
        "--tenant",
        tenant,
    ]);
    let id = listed["permissions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|destination| destination["resource"] == resource)
        .flat_map(|destination| {
            destination["assignments"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .find(|held| held["assignment"] == assignment)
        .and_then(|held| held["id"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("{identifier} holds {assignment} toward {resource}: {listed}"));
    run(&[
        "authority",
        "identities",
        "permissions",
        "detach",
        &name,
        &id,
        "--tenant",
        tenant,
    ])
}
