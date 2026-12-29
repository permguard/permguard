// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The bucket's prefix, one deployment's.

use anyhow::{Context, Result, bail};

use permguard_s3::{Bucket, Put};

/// The object under the prefix that names the deployment the prefix is (iteration 05, WP-37.4).
pub const DEPLOYMENT_MARKER: &str = "deployment";
/// The keys of the probes a start publishes and removes: never a deployment's objects.
pub(crate) const PROBES: &str = "probes/";

/// Claims the bucket's prefix for the deployment `id` (iteration 05, decision C14): a prefix is
/// one deployment's, named by its `deployment` object.
///
/// | The prefix holds                     | The start                                  |
/// | ------------------------------------ | ------------------------------------------ |
/// | `deployment` naming `id`             | goes on                                    |
/// | `deployment` naming another id       | is refused: another deployment's prefix    |
/// | nothing                              | writes `deployment`                        |
/// | objects, a deployment that claimed   | writes `deployment`, adopting them         |
/// | objects, a new deployment            | is refused: another's, or a broken import  |
///
/// The objects a deployment that claimed its prefix before finds are its own, as are those of
/// one kept from a build before the `deployment` object; those a new deployment finds, one that
/// never claimed a prefix, are another's, or those of an import that did not complete.
/// Of the instances that write the object together, one is written and the others read it and
/// compare.
pub fn claim_prefix(bucket: &Bucket, id: &[u8; 16], new: bool) -> Result<()> {
    let ours = permguard_core::encoding::hex(id);
    if let Some(named) = deployment_named(bucket)? {
        return same_deployment(&named, &ours);
    }
    let holds_objects = bucket
        .list("")
        .context("listing the bucket's prefix")?
        .iter()
        .any(|object| object.key != DEPLOYMENT_MARKER && !object.key.starts_with(PROBES));
    if holds_objects && new {
        bail!(
            "the bucket's prefix holds objects and no `{DEPLOYMENT_MARKER}` object, and this \
             deployment is new: they are another deployment's, or an import's that did not \
             complete; empty the prefix or name another"
        );
    }
    match bucket
        .put_new(DEPLOYMENT_MARKER, ours.as_bytes())
        .context("writing the prefix's deployment object")?
    {
        Put::Written => {
            if holds_objects {
                tracing::warn!(
                    event.name = "storage.prefix_adopted",
                    component = "host",
                    deployment = %ours,
                    "the bucket's prefix held objects and no deployment object: the deployment \
                     that claimed it before, or kept from a build before, adopted them"
                );
            }
            Ok(())
        }
        Put::Exists => {
            let named = deployment_named(bucket)?
                .context("the prefix's deployment object was written and is gone")?;
            same_deployment(&named, &ours)
        }
    }
}

/// The deployment id the prefix's `deployment` object names, when it holds one.
fn deployment_named(bucket: &Bucket) -> Result<Option<String>> {
    let Some(bytes) = bucket
        .get(DEPLOYMENT_MARKER, 64)
        .context("reading the prefix's deployment object")?
    else {
        return Ok(None);
    };
    String::from_utf8(bytes)
        .map(|named| Some(named.trim().to_owned()))
        .map_err(|_| anyhow::anyhow!("the prefix's deployment object is not text"))
}

fn same_deployment(named: &str, ours: &str) -> Result<()> {
    if named == ours {
        Ok(())
    } else {
        bail!(
            "the bucket's prefix is the deployment {named}'s, not this one's ({ours}): two \
             deployments in one prefix would read and collect each other's objects; name another \
             prefix"
        )
    }
}

/// The deployment the database keeps, its bucket prefix claimed: a deployment that never
/// claimed one is new, and refused a prefix holding objects at every start, not only the first,
/// until the prefix is emptied or another is named (BUG-0483).
pub fn claim_home(database: &permguard_postgres::Database, bucket: &Bucket) -> Result<[u8; 16]> {
    let deployment = permguard_host_postgres::deployment::home(database)
        .context("reading the deployment's id")?;
    if deployment.importing {
        bail!(
            "the import of a volume began on this database and did not complete: no start serves \
             what it left; empty the database's schema and the bucket's prefix, then import again"
        );
    }
    claim_prefix(bucket, &deployment.id, !deployment.claimed)?;
    if !deployment.claimed {
        permguard_host_postgres::deployment::record_claim(database)
            .context("recording the deployment's claim")?;
    }
    Ok(deployment.id)
}
