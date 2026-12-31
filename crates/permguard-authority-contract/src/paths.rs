// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The runtime level's routes under an Authority Plane's URL (`req1-iam-community.md` The
//! contract of an Authority Plane): where every Plane, client and the external profile ask, and
//! where Permguard's Authority Plane serves them.

/// The OAuth authorization server metadata (RFC 8414).
pub const METADATA: &str = "/.well-known/oauth-authorization-server";
/// The token endpoint.
pub const TOKEN: &str = "/authority/v1/token";
/// The key sets every verifier fetches.
pub const KEYS: &str = "/authority/v1/keys";
/// The published Identity Sources, the document every Host and the CLI read.
pub const IDENTITY_SOURCES: &str = "/authority/v1/identity-sources";
/// The index of the status lists; each list is under it, by its id.
pub const STATUS_LISTS: &str = "/authority/v1/status-lists";
/// One status list, by its id, as the contract writes its path.
pub const STATUS_LIST: &str = "/authority/v1/status-lists/{id}";
/// The Hosts revoked and the keys denied, as the coordinating Planes read them.
pub const REVOCATIONS: &str = "/authority/v1/revocations";
/// Where a Host is revoked.
pub const REVOKED_HOSTS: &str = "/authority/v1/revocations/hosts";
/// Where a coordinating Plane reports a revoked Host's keys.
pub const REVOKED_KEYS: &str = "/authority/v1/revocations/keys";
