// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where a resource was created: the first three segments of its Permguard ID.

use crate::parts::{Org, Partition, Segment};

/// `{org}/{partition}/{region}`: the trust domain, the partition the Planes cooperate within, and
/// the region a resource was created in. Every Permguard ID starts with one; a scope alone names
/// nothing, so it has no text of its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Scope {
    org: Org,
    partition: Partition,
    region: Segment,
}

impl Scope {
    /// The scope of its three parts, each already read in its one spelling.
    pub fn new(org: Org, partition: Partition, region: Segment) -> Self {
        Self {
            org,
            partition,
            region,
        }
    }

    pub fn org(&self) -> &Org {
        &self.org
    }

    pub fn partition(&self) -> Partition {
        self.partition
    }

    pub fn region(&self) -> &Segment {
        &self.region
    }
}
