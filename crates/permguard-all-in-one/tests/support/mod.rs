// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the runtime's tests share: the Platform Plane every Host reads its Planes from
//! (`req1-iam-community.md` Platform Plane, Configure), and the Hosts of a partition run as
//! processes of their own ([`hosts`]).

pub mod hosts;
pub mod http;
pub mod identities;
pub mod ports;

/// The identifier of the Platform Plane the tests run.
pub const PLATFORM_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/platform-plane";

/// Where the Platform Plane names the Audit Plane and the Inventory Plane: the host name and port
/// each one's listener serves, and the Peer API of their Host.
pub struct Shared<'a> {
    pub audit: (&'a str, u16),
    pub inventory: (&'a str, u16),
    pub peer: u16,
}

/// The Audit and Inventory Planes at the ports their shipped templates name.
pub const SHARED: Shared<'static> = Shared {
    audit: ("audit-plane.localhost", 9443),
    inventory: ("localhost", 10443),
    peer: 5445,
};

/// The configuration's `platform` and `platformPlane` sections: the Platform Plane on `port`,
/// reached at `localhost`, served by this process with its development credential, naming the
/// Authority Plane at `authority` and the Audit and Inventory Planes where `shared` says, and the
/// Host reading it there under the volume's local authority. The process runs it when `runtime.planes` names
/// `platform`.
pub fn platform(port: u16, authority: &str, shared: &Shared<'_>) -> String {
    let peer = shared.peer;
    let plane = |name: &str, (host, port): (&str, u16)| {
        format!(
            "  {name}:\n    identifier: permguard://cluster.local/global/local-region/platform/{name}-plane/default\n    \
             peer: https://{name}-plane.localhost:{peer}\n    url: https://{host}:{port}\n    \
             history: []\n"
        )
    };
    format!(
        "platform:\n  url: https://localhost:{port}\n  identifier: {PLATFORM_PLANE}\n  \
         anchor: tls/ca.pem\n\
         platformPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{port}, public_url: \"https://localhost:{port}\" }}\n  \
         authority:\n    identifier: permguard://cluster.local/global/local-region/platform/authority-plane\n    \
         url: {authority}\n{}{}",
        // The Audit Plane's listener serves its credential, named by its own DNS name.
        plane("audit", shared.audit),
        plane("inventory", shared.inventory),
    )
}
