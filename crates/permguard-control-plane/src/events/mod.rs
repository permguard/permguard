// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The event store: the only supported remote source for reading events back.
//!
//! # Why the control plane and not the plane that wrote them
//!
//! A data plane's journal is a *shipping buffer*. It holds what the loaded policies still read and
//! what has not yet been acknowledged, and nothing more — so a read there would answer differently
//! depending on which plane it reached, and would answer nothing at all for a ledger whose events
//! have been shipped and evicted. The whole history is here, across every producer that
//! contributed to it, and that is the only place a question about the past has one answer.
//!
//! # One copy, by tenant
//!
//! The runs the Host's consumer received, under
//! `spaces/<plane_id>/streams/<type>/<version>/consumer/tenants/<tenant>/`, are the only copy of
//! the records, exactly as their producer signed them (`req1-iam-community.md`, Tenants on the
//! volume). What this plane adds is an index that names positions in those runs, never a copy:
//! `spaces/<plane_id>/data/tenants/<tenant>/zones/<zone>/events/`.
//!
//! # The files
//!
//! | File | Owns |
//! | --- | --- |
//! | [`index`] | the event-type index: each type's positions in the runs of a ledger |
//! | [`read`] | the bounded, filtered read, over the shared stream-window contract |
//! | `http` / `grpc`, in `permguard-control-plane-server` | the two transports, over one facade and one validation path |
//! | [`import`] | the `events.import` task: the required origins' history, served to a member's Host |
//! | [`measure`] | what it counts about itself |
//!
//! # What is not here
//!
//! No key material: the consumer keeps the ring statements each run's batches were verified
//! under, which a reader checks them against.

pub mod configuration;
pub mod facade;
pub mod import;
pub mod index;
pub mod measure;
pub mod read;

pub use index::EventIndex;
pub use read::Scope;
