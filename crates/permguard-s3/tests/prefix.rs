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
