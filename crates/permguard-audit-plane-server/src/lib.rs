#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane served (`req1-iam-community.md` Audit reads): its reads over REST,
//! `/audit/v1/…`, and gRPC, `permguard.audit.v1.AuditService`, on its public listener (`9443`),
//! its module for the composition and the `permguard-audit-plane` binary; the coordinator it is to
//! the Host of its own process, and the pass that reports a revoked Host's keys to the Authority
//! Plane. What it serves, and the receiving side of `audit.ship` and of the registrations, is
//! `permguard-audit-plane`'s.

mod grpc;
mod http;
mod in_process;
mod module;
mod revocations;

use permguard_server::wire::Wire;

pub use module::{AuditPlaneModule, module};

/// How this Plane's refusals reach each wire.
const WIRE: Wire = Wire::new(permguard_audit_plane::COMPONENT);
