// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Which transport a URL names, and the refusal of one this build does not carry.
//!
//! One URL, and the scheme decides the transport: `http` and `https` ride the REST surface, `grpc`
//! and `grpcs` the gRPC one. Each transport is a feature of this package, so a build may carry one
//! alone; a URL naming the other is refused here, by name, never answered over the one compiled in.

/// Whether the URL's scheme names the gRPC transport.
pub fn is_grpc(url: &str) -> bool {
    let scheme = url
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .unwrap_or_default();
    scheme == "grpc" || scheme == "grpcs"
}

/// The refusal of a gRPC URL by a build with no gRPC transport.
pub fn no_grpc(url: &str) -> String {
    format!(
        "`{url}` names the gRPC transport, and this build of the client carries the REST one \
         alone: use an `https://` address, or a build with the `grpc` feature"
    )
}

/// The refusal of a REST URL by a build with no REST transport.
pub fn no_http(url: &str) -> String {
    format!(
        "`{url}` names the REST transport, and this build of the client carries the gRPC one \
         alone: use a `grpcs://` address, or a build with the `http` feature"
    )
}
