// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the runtime's tests share: the Platform Plane every Host reads its Planes from
//! (`req1-iam-community.md` Platform Plane, Configure).

/// The identifier of the Platform Plane the tests run.
pub const PLATFORM_PLANE: &str = "permguard://localhost/global/local/platform-plane";

/// The configuration's `platform` and `platformPlane` sections: the Platform Plane on `port`,
/// served by this process with its development attestation, naming the Authority Plane at
/// `authority`, and the Host reading it there under the volume's local authority. The process
/// runs it when `runtime.planes` names `platform`.
pub fn platform(port: u16, authority: &str) -> String {
    let shared = |name: &str, port: u16| {
        format!(
            "  {name}:\n    identifier: permguard://localhost/global/local/{name}-plane\n    \
             peer: https://localhost:5445\n    url: https://localhost:{port}\n    history: []\n"
        )
    };
    format!(
        "platform:\n  url: https://localhost:{port}\n  identifier: {PLATFORM_PLANE}\n  \
         anchor: tls/ca.pem\n\
         platformPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{port} }}\n  \
         authority:\n    identifier: permguard://localhost/global/local/authority-plane\n    \
         url: {authority}\n{}{}",
        shared("audit", 9443),
        shared("inventory", 10443),
    )
}
