// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Plane's credential in files, as a server's configuration names it.

use std::path::Path;

/// A credential of `identifier` in files below `dir`, as the lines of its Plane's section: what an
/// offline command that acts in a Plane's space reads the Plane's identifier from. Its authority's
/// certificate is beside it, in `ca.pem`.
pub fn section_of(identifier: &str, dir: &Path) -> String {
    use base64::Engine as _;

    let ca = permguard_host_core::x509::testing::Ca::new("the test's anchor", None);
    std::fs::write(dir.join("ca.pem"), ca.pem()).expect("the authority's certificate");
    let (certificate, key) = ca.issue_server(identifier, &["localhost"]);
    let body = base64::engine::general_purpose::STANDARD.encode(certificate);
    let (at, key_at) = (dir.join("plane.pem"), dir.join("plane-key.pem"));
    std::fs::write(
        &at,
        format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n"),
    )
    .expect("the certificate");
    std::fs::write(&key_at, key.serialize_pem()).expect("its key");
    format!(
        "  credential:\n    cert: {}\n    key: {}\n",
        at.display(),
        key_at.display()
    )
}
