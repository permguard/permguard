// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tasks a membership grants, as everyone but the memberships themselves knows them: the
//! contract a task follows, the handler that answers it, the traits its member runs it through.
//!
//! | Module        | What it holds                                                                 |
//! | ------------- | ----------------------------------------------------------------------------- |
//! | [`contracts`] | a task's versioned contract, and the ones a Host speaks with the sides it takes |
//! | [`handler`]   | what answers a task's messages, on the coordinator's side                     |
//! | [`import`]    | a history imported from another Host: origins, checkpoint, state and gaps     |
//! | [`local`]     | the task a Host gives itself, under no membership                              |
//! | [`member`]    | a task as the member that runs it reaches it                                  |
//! | [`progress`]  | one resource of a member's progress report                                    |
//! | [`serving`]   | the members that serve a resource, as the Planes that coordinate them read it |
//! | [`shipping`]  | what shipping a stream over a task is held to                                 |
//! | [`watch`]     | the hints of a task, and where they reach its watches                         |
//!
//! How a membership is enrolled, leased and fenced is not here: a Plane and the stream engine name
//! a task with no membership at hand.

pub mod contracts;
pub mod handler;
pub mod import;
pub mod local;
pub mod member;
pub mod progress;
pub mod serving;
pub mod shipping;
#[cfg(test)]
pub(crate) mod testing;
pub mod watch;

/// The most bytes a task message's body takes: inside one peer frame
/// (`session::record::MAX_FRAME_BYTES`, 512 KiB) with room for the envelope.
pub const MAX_BODY_BYTES: usize = 448 * 1024;
