// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A bucket's prefix is one deployment's (iteration 05, WP-37.4, decision C14): named by its
//! `deployment` object, claimed by the first start, adopted by a deployment kept from a build
//! before the object, refused to any other.
//!
//! The tests need an S3 server, as `permguard_s3::testing` says, and are skipped without one.

#![allow(clippy::expect_used)]

use std::sync::Barrier;

use permguard_s3::Put;
use permguard_s3::backend::{DEPLOYMENT_MARKER, claim_prefix};
use permguard_s3::testing::scratch;

/// C14: a prefix is one deployment's, named by its `deployment` object; another deployment is
/// refused, and of two writing it together one wins (iteration 05, WP-37.4).
#[test]
fn a_prefix_is_one_deployments() {
    let Some(bucket) = scratch("a_prefix_is_one_deployments") else {
        return;
    };
    // A probe another instance left on its way is no deployment's object.
    assert_eq!(
        bucket.put_new("probes/0a", b"probe").expect("answered"),
        Put::Written
    );
    claim_prefix(&bucket, &[1; 16], true).expect("an empty prefix is claimed");
    assert_eq!(
        bucket.get(DEPLOYMENT_MARKER, 64).expect("answered"),
        Some(b"01010101010101010101010101010101".to_vec())
    );
    claim_prefix(&bucket, &[1; 16], false).expect("its own prefix");
    let refused = claim_prefix(&bucket, &[2; 16], false).expect_err("another deployment's");
    assert!(
        format!("{refused:#}").contains("is the deployment 01010101010101010101010101010101's"),
        "{refused:#}"
    );

    // Two new deployments racing on one empty prefix: one is written, the other refused.
    let Some(raced) = scratch("a_prefix_is_one_deployments_raced") else {
        return;
    };
    let barrier = Barrier::new(2);
    let claimed: Vec<bool> = std::thread::scope(|scope| {
        let claims: Vec<_> = [[3_u8; 16], [4_u8; 16]]
            .iter()
            .map(|id| {
                let (raced, barrier) = (&raced, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    claim_prefix(raced, id, true).is_ok()
                })
            })
            .collect();
        claims
            .into_iter()
            .map(|claim| claim.join().expect("claimed"))
            .collect()
    });
    assert_eq!(claimed.iter().filter(|won| **won).count(), 1, "{claimed:?}");
}

/// C14: objects and no `deployment` object refuse a deployment minted now, and are adopted by one
/// the database kept from a build before the object (iteration 05, WP-37.4).
#[test]
fn a_prefix_holding_objects_is_adopted_only_by_the_deployment_kept() {
    let Some(bucket) = scratch("a_prefix_holding_objects_is_adopted_only_by_the_deployment_kept")
    else {
        return;
    };
    assert_eq!(
        bucket.put_new("objects/ab/cd", b"held").expect("answered"),
        Put::Written
    );
    let refused = claim_prefix(&bucket, &[5; 16], true).expect_err("a new deployment");
    assert!(
        format!("{refused:#}").contains("this deployment is new"),
        "{refused:#}"
    );
    assert_eq!(bucket.get(DEPLOYMENT_MARKER, 64).expect("answered"), None);
    claim_prefix(&bucket, &[6; 16], false).expect("the deployment kept adopts its objects");
    assert_eq!(
        bucket.get(DEPLOYMENT_MARKER, 64).expect("answered"),
        Some(b"06060606060606060606060606060606".to_vec())
    );
}

/// BUG-0483: a new deployment over a prefix that holds objects and no `deployment` object is
/// refused at every start, the prefix left as it was; one that claimed its prefix before adopts
/// the objects it finds there with the object gone.
#[test]
fn a_new_deployment_is_refused_a_populated_prefix_at_every_start() {
    let test = "a_new_deployment_is_refused_a_populated_prefix_at_every_start";
    let (Some(server), Some(bucket)) = (
        permguard_host_postgres::testing::server(test),
        scratch(test),
    ) else {
        return;
    };
    let scratch =
        permguard_host_postgres::testing::scratch_for(&server, 8, permguard_s3::backend::PLANES);
    assert_eq!(
        bucket
            .put_new("objects/ab/cd", b"another's")
            .expect("answered"),
        Put::Written
    );
    for start in 1..=2 {
        let refused = permguard_s3::backend::claim_home(&scratch.database, &bucket)
            .expect_err("a new deployment");
        assert!(
            format!("{refused:#}").contains("this deployment is new"),
            "start {start}: {refused:#}"
        );
        assert_eq!(bucket.get(DEPLOYMENT_MARKER, 64).expect("answered"), None);
    }

    // Emptied, the prefix is claimed; its object lost later, the deployment adopts its own.
    bucket.delete("objects/ab/cd").expect("removed");
    let home = permguard_s3::backend::claim_home(&scratch.database, &bucket).expect("claimed");
    assert_eq!(
        bucket
            .put_new("objects/ab/cd", b"its own")
            .expect("answered"),
        Put::Written
    );
    bucket.delete(DEPLOYMENT_MARKER).expect("lost");
    assert_eq!(
        permguard_s3::backend::claim_home(&scratch.database, &bucket).expect("adopted"),
        home
    );
    assert_eq!(
        bucket.get(DEPLOYMENT_MARKER, 64).expect("answered"),
        Some(permguard_core::encoding::hex(&home).into_bytes())
    );
}
