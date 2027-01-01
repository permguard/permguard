// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's own modules.
//!
//! The Host is the process that owns one volume and runs the planes on it. What it shares with a
//! program that runs none is beneath it, in `permguard-host-core`.
//!
//! [`composition`] is the Host's composition core: every generic capability implemented once, and
//! the typed, least-privilege handles a Plane receives for what it declared.

#![forbid(unsafe_code)]

pub mod api;
pub mod audit;
pub mod authz;
pub mod backend;
pub mod blocking;
pub mod composition;
pub mod credential;
pub mod exports;
pub mod first_contact;
pub mod gc;
pub mod hardening;
pub mod holds;
pub mod identity;
pub mod inventory;
pub mod jitter;
pub mod jobs;
pub mod keys;
pub mod listed;
pub mod membership;
pub mod operations;
pub mod platform;
pub mod process;
pub mod refusal;
pub mod registration;
pub mod restore;
pub mod rules;
pub mod secrets;
pub mod session;
pub mod spaces;
pub mod standing;
pub mod streams;
pub mod tasks;
pub mod time;
