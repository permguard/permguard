// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the runtime's tests share: the Platform Plane every Host reads its Planes from
//! (`req1-iam-community.md` Platform Plane, Configure), and the Hosts of a partition run as
//! processes of their own ([`hosts`]).

#![allow(dead_code)]

pub mod hosts;

/// The identifier of the Platform Plane the tests run.
pub const PLATFORM_PLANE: &str = "permguard://localhost/global/local/platform-plane";

/// The configuration's `platform` and `platformPlane` sections: the Platform Plane on `port`,
/// served by this process with its development attestation, naming the Authority Plane at
/// `authority`, and the Host reading it there under the volume's local authority. The process
/// runs it when `runtime.planes` names `platform`.
pub fn platform(port: u16, authority: &str) -> String {
    platform_naming(
        port,
        authority,
        ("audit-plane.localhost", 9443),
        ("localhost", 10443),
        5445,
    )
}

/// [`platform`], naming the Audit Plane and the Inventory Plane at the host names and ports
/// their listeners serve, and their Host's Peer API on `peer`.
pub fn platform_naming(
    port: u16,
    authority: &str,
    audit: (&str, u16),
    inventory: (&str, u16),
    peer: u16,
) -> String {
    let shared = |name: &str, (host, port): (&str, u16)| {
        format!(
            "  {name}:\n    identifier: permguard://localhost/global/local/{name}-plane\n    \
             peer: https://{name}-plane.localhost:{peer}\n    url: https://{host}:{port}\n    \
             history: []\n"
        )
    };
    format!(
        "platform:\n  url: https://localhost:{port}\n  identifier: {PLATFORM_PLANE}\n  \
         anchor: tls/ca.pem\n\
         platformPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{port} }}\n  \
         authority:\n    identifier: permguard://localhost/global/local/authority-plane\n    \
         url: {authority}\n{}{}",
        // The Audit Plane's listener serves its attestation, named by its own DNS name.
        shared("audit", audit),
        shared("inventory", inventory),
    )
}
