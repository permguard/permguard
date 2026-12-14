// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The decision log, as specified in `docs/decision-logs.md`.
//!
//! ```text
//! Data Planes ── decisions.ship ──► the Host's consumer: the runs it received, by tenant
//!                                       │  read by position, never copied
//!                                       ▼
//!                        SIEM, data lake, an application, the CLI
//! ```
//!
//! The runs the Host's consumer received, under
//! `spaces/<plane_id>/streams/<type>/<version>/consumer/tenants/<tenant>/`, are the only copy of
//! the records (`req1-iam-community.md`, Tenants on the volume): a read names positions in them,
//! a run and a sequence, by the ledger's concrete ids, in its zone's tenant. A decision read
//! declares no filter, so it walks a ledger's runs in order and keeps no index of its own.
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`configuration`] | what this plane publishes about the decision log interface |
//! | `http`, in `permguard-control-plane-server` | the reading routes |
//! | `grpc`, in `permguard-control-plane-server` | the same contract, over the other transport |
//! | [`cursorkey`] | the secret read offsets are signed with |
//! | [`read`] | serving a page of records, and the proofs that go with them |
//! | [`measure`] | what the reads report |
//!
//! **One writer, many readers.** The consumer keeps no per-reader state, so any number of
//! readers coexist and none can back-pressure a producer. Exporters — OTLP, object storage, a
//! broker, a webhook — are *readers*, configured, never a branch in the write path.

pub mod configuration;
pub mod cursorkey;
pub mod facade;
pub mod measure;
pub mod read;

pub use read::Scope;
