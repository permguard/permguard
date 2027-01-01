// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The hints of the watches, relayed between the instances of a Host.

use permguard_postgres::Database;

/// The channel the hints of the watches travel on between instances.
const HINTS: &str = "permguard_hints";

/// The hints of one instance to the others, over the database's notifications (iteration 03,
/// WP-28.4, decision E9): a hint published on one instance reaches a watch another holds. A
/// notification is sent when the unit of work it is made in commits, and not at all when it is
/// undone.
pub(crate) struct PostgresRelay {
    pub(crate) database: Database,
    /// This instance: what it sent itself is not delivered twice.
    pub(crate) origin: String,
}

impl permguard_host::membership::watch::Relay for PostgresRelay {
    fn send(
        &self,
        task_type: permguard_host_core::manifest::TaskType,
        resource: &permguard_core::authz::Resource,
        hint: &permguard_host::membership::record::WatchHint,
    ) {
        let payload = hint_payload(&self.origin, task_type, resource, hint);
        let sent = self.database.write(|unit| {
            unit.execute("SELECT pg_notify($1, $2)", &[&HINTS, &payload])
                .map(|_| ())
        });
        if let Err(error) = sent {
            tracing::warn!(
                event.name = "host.membership.hint_unrelayed",
                component = "host",
                error = %error,
                "a hint did not reach the other instances: their members run their ordinary round"
            );
        }
    }

    fn listen(
        &self,
        hub: std::sync::Weak<permguard_host::membership::watch::Hub>,
    ) -> Box<dyn std::any::Any + Send + Sync> {
        let origin = self.origin.clone();
        let heard = move |payload: &str| {
            if let Some((task_type, resource, hint)) = hint_of(payload, &origin)
                && let Some(hub) = hub.upgrade()
            {
                hub.deliver(task_type, &resource, &hint);
            }
        };
        let lost = |error: &permguard_postgres::DbError| {
            tracing::warn!(
                event.name = "host.membership.hints_unheard",
                component = "host",
                error = %error,
                "the other instances' hints are not heard: listening again"
            );
        };
        match self.database.listen(HINTS, Box::new(heard), Box::new(lost)) {
            Ok(listening) => Box::new(listening),
            Err(error) => {
                tracing::warn!(
                    event.name = "host.membership.hints_unheard",
                    component = "host",
                    error = %error,
                    "the other instances' hints are not heard: members run their ordinary round"
                );
                Box::new(())
            }
        }
    }
}

/// What a hint travels as between instances: JSON, with the instance that sent it.
fn hint_payload(
    origin: &str,
    task_type: permguard_host_core::manifest::TaskType,
    resource: &permguard_core::authz::Resource,
    hint: &permguard_host::membership::record::WatchHint,
) -> String {
    serde_json::json!({
        "origin": origin,
        "task": task_type.as_str(),
        "resource": resource.to_string(),
        "key": hint.key,
        "head": hint.head,
        "counter": hint.counter,
    })
    .to_string()
}

/// The hint `payload` carries, unless this instance, `origin`, sent it or it does not read.
fn hint_of(
    payload: &str,
    origin: &str,
) -> Option<(
    permguard_host_core::manifest::TaskType,
    permguard_core::authz::Resource,
    permguard_host::membership::record::WatchHint,
)> {
    use permguard_host::membership::record::WatchHint;
    use permguard_host_core::manifest::TaskType;

    let hint = serde_json::from_str::<serde_json::Value>(payload).ok()?;
    if hint["origin"].as_str() == Some(origin) {
        return None;
    }
    Some((
        // By the grammar of its name: a watch of a task no Plane here serves is held by nobody.
        hint["task"].as_str()?.parse::<TaskType>().ok()?,
        permguard_core::authz::Resource::parse(hint["resource"].as_str()?).ok()?,
        WatchHint {
            key: hint["key"].as_str()?.to_owned(),
            head: hint["head"].as_str()?.to_owned(),
            counter: hint["counter"].as_u64()?,
        },
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_host::membership::record::WatchHint;
    use permguard_host_core::manifest::TaskType;

    /// A hint read back as it was sent, by another instance; the one that sent it reads nothing.
    #[test]
    fn a_hint_travels_whole_to_the_other_instances() {
        let resource = permguard_core::authz::Resource::parse(
            "plane/control/tenant/platform/profile/native/zone/z1",
        )
        .expect("a resource");
        let hint = WatchHint {
            key: "ledger/l1".to_owned(),
            head: "sha256:ab".to_owned(),
            counter: 7,
        };
        let payload = hint_payload("one", TaskType::POLICY_MIRROR, &resource, &hint);
        assert_eq!(
            hint_of(&payload, "other"),
            Some((TaskType::POLICY_MIRROR, resource, hint))
        );
        assert_eq!(hint_of(&payload, "one"), None);
        assert_eq!(hint_of("not json", "other"), None);
    }
}
