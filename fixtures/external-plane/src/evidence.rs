// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Plane signs and what it records: the two things it declares to the Host, and the
//! Host alone holds the keys and the audit trail for.
//!
//! The Plane never reaches a key. It names an artifact and the ring that signs it; the Host
//! opens and rotates the ring under the volume, writes the JWS header and hands back a signer
//! that signs that artifact and nothing else.

use permguard_host::audit::{ActionSchema, Class};
use permguard_host::composition::{Artifact, AuditSchema, PlaneJwsArtifact, RingId};

/// The Plane's own ring: named `<plane>.<purpose>`, so it never names another Plane's.
pub const RING: RingId = RingId::new("fixture.attest");

/// A receipt the Plane hands back for a ping: a JWS under [`RING`], typed `fixture.receipt.v1`.
pub struct ReceiptV1;

impl Artifact for ReceiptV1 {
    const TYPE: &'static str = "fixture.receipt.v1";
    const RING: RingId = RING;
    // The receipt carries the time it was issued: it is not signed while the clock is in anomaly.
    const TIME_SENSITIVE: bool = true;
}

impl PlaneJwsArtifact for ReceiptV1 {}

/// A receipt was signed and handed back.
pub const RECEIPT_ISSUED: &str = "fixture.receipt.issued";

/// The actions the Plane records on the Host's audit trail, and no other. The Plane registers
/// them itself: each named `fixture.<verb>` and rooted at `plane/fixture`, which the Host checks
/// when it registers the Plane.
pub struct FixtureAudit;

impl AuditSchema for FixtureAudit {
    const NAME: &'static str = "fixture";
    const ACTIONS: &'static [&'static str] = &[RECEIPT_ISSUED];
    const RECORDS: &'static [ActionSchema] = &[ActionSchema {
        action: RECEIPT_ISSUED,
        // A signature handed out is evidence: written at once, sealed with the security trail.
        class: Class::Security,
        root: "plane/fixture",
        // No fact: a record names the action and its subject. A fact a Plane adds is typed and
        // bounded, `("name", FactType::Text(64))`, and a secret, a token or a key is never one.
        facts: &[],
        max_bytes: 4 * 1024,
        phases: false,
    }];
}
