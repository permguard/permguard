// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Data Plane answers before it is ready.

use permguard_server::plane::OpenRoutes;

/// What a client needs to come back is answered in every phase, and no decision is.
#[test]
fn the_keys_and_the_configurations_are_open_in_every_phase() {
    let module = permguard_data_plane_server::module();
    let open = OpenRoutes::of(module.as_ref());
    for path in ["/health", "/data-plane/v1/keys"] {
        assert!(open.answers(path, false), "{path}");
    }
    for path in [
        "/v1/decide",
        // The Data Plane keeps no journal of its own, and serves no signers of one (S-001).
        "/temporal/v1alpha1/zones/z/ledgers/l/signers",
        // Another Plane's.
        "/control-plane/v1/keys",
    ] {
        assert!(!open.answers(path, false), "{path}");
    }
    for method in [
        "/permguard.data.v1.DataPlane/GetHealth",
        "/permguard.data.v1.PolicyDecisionPoint/GetConfiguration",
        "/permguard.data.v1.TemporalPolicyDecisionPoint/GetTemporalConfiguration",
    ] {
        assert!(open.answers(method, true), "{method}");
    }
    for method in [
        "/permguard.data.v1.PolicyDecisionPoint/Evaluate",
        "/permguard.data.v1.TemporalPolicyDecisionPoint/GetSigners",
    ] {
        assert!(!open.answers(method, true), "{method}");
    }
}
