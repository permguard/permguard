// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The permission catalogue as the management API lists it, and who holds each permission.
//!
//! [`Permission`] is one as an answer carries it, its class read as text, so a class this build does
//! not know is shown and not refused; the catalogue itself, whose class is one of three, is
//! [`crate::permissions`].

use serde::{Deserialize, Serialize};

/// One permission of the catalogue: its class, `zone`, `member` or `platform`, its operations and
/// what it is for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permission {
    pub name: String,
    pub class: String,
    pub operations: Vec<String>,
    pub description: String,
}

/// One page of the catalogue, with its version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionList {
    pub version: String,
    pub permissions: Vec<Permission>,
    #[serde(default)]
    pub next_page_token: String,
}

/// One identity whose assignments name a permission, toward one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Holder {
    pub tenant: String,
    pub name: String,
    pub identifier: String,
    pub resource: String,
    pub assignment: String,
}

/// One page of a permission's holders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderList {
    pub permission: String,
    pub holders: Vec<Holder>,
    #[serde(default)]
    pub next_page_token: String,
}
