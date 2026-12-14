#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane served (`req1-iam-community.md` Platform Plane): its module for the
//! composition, its one public listener, served with its attestation, and its routes, read only and
//! without a token, `GET /.well-known/permguard-platform` and `GET /platform/v1`, the same document
//! at both, beside the documents every Plane serves (`/`, `/version`, `/health`). No other route,
//! no gRPC service, no storage of its own. What it publishes is `permguard-platform-plane`'s.

mod module;

pub use module::{PlatformPlaneModule, module};
