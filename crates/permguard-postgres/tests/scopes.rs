// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A scope is one within the schema the tables live in, as the database resolves it and whatever the
//! configuration says of it, and another in every other schema of the database.

#![allow(clippy::expect_used)]

use std::convert::Infallible;
use std::time::Duration;

use permguard_postgres::testing::{config, scratch_with, server};
use permguard_postgres::{Database, DbError};

/// D-053: an instance that names no schema and one that names the schema the database gives the
/// first serve the same tables, so each waits for the scopes of the other, held for a session or by a
/// transaction; a deployment in a schema of its own waits for neither.
#[test]
fn a_scope_is_one_whoever_names_its_schema_on_postgresql() {
    let Some(server) = server("a_scope_is_one_whoever_names_its_schema_on_postgresql") else {
        return;
    };
    let connect = |schema: Option<&str>| {
        let mut config = config(&server, schema.map(str::to_owned), 2);
        config.scope_wait = Duration::from_millis(200);
        Database::connect(config).expect("connected")
    };
    let (unnamed, named) = (connect(None), connect(Some("public")));
    let apart = scratch_with(&server, 2);
    let scope = format!("scopes/{}", std::process::id());
    let works = |database: &Database| {
        let worked: Result<(), Infallible> = database.under_scope(&scope, |_| Ok(()))?;
        Ok::<_, DbError>(worked.is_ok())
    };

    for (holder, other) in [(&unnamed, &named), (&named, &unnamed)] {
        let held = holder.hold(&scope).expect("held");
        assert!(
            other
                .try_hold(&scope, Duration::ZERO)
                .expect("asked")
                .is_none(),
            "two hold one scope of one schema"
        );
        let refused = works(other).expect_err("held by the other");
        assert!(refused.to_string().contains("stayed held"), "{refused}");
        works(&apart.database).expect("another schema's scope is another");
        drop(held);
        works(other).expect("let go");
    }
}
