// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What is asked of the Operations API and what it answers, as both its transports and every client
//! read it: plain values, each field as the contract spells it (`host.json`, `membership.json`
//! and `streams.json` of `contracts/openapi`).
//!
//! | Module         | What it holds                                                      |
//! | -------------- | ------------------------------------------------------------------ |
//! | [`host`]       | the Host's own: status, identity, keys, audit, plans, backups      |
//! | [`membership`] | the memberships, their grants and sessions, the imported history   |
//! | [`streams`]    | the streams, by plane, type and resource                           |
//!
//! Who may ask, and what an answer is made from, is the Host's: nothing here decides or reads.

pub mod host;
pub mod membership;
pub mod streams;
