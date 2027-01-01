// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host asks of other servers.
//!
//! The Host opens no connection: it says what it needs, a trait or a trust to fill, and this crate
//! answers it over the network, by `permguard-peer-client`. A server and an application that embeds
//! a Data Plane link it, each with the calls its Host makes:
//!
//! | Module              | What it asks                                                              | Of                                   |
//! | ------------------- | ------------------------------------------------------------------------- | ------------------------------------ |
//! | `authority_refresh` | the platform record; the key set, the Identity Sources and the lists      | the Platform and the Authority Plane |
//! | `registration`      | the keys of the Host and of its spaces registered, each with its token    | the Control Plane a space follows    |
//! | `shared_planes`     | the same, with the trails shipped and the report sent                     | the Audit and the Inventory Plane    |
//! | `channel`           | the frames of a session and its limits, as its two halves speak them      | nobody: `peer` and a server use it   |
//! | `peer`              | the exchanges of a membership and its tasks, each on a session of its own | the Control Plane a space follows    |
//!
//! | Rule             | Here                                                                                   |
//! | ---------------- | -------------------------------------------------------------------------------------- |
//! | who answers      | proved by its credential, as the identifier the Host was told, before any byte is sent |
//! | never a decision | every call is a task's or a command's; one made on the decision path is refused (TS-4) |
//! | what it holds    | nothing: what a call answers goes to the Host, which keeps or refuses it               |
//!
//! What must not enter: a listener, or the coordinator's half of a session, which are the server's; a
//! verdict, or a state the Host keeps; a call a program makes for its user, which is
//! `permguard-client`'s.

#![forbid(unsafe_code)]
#![deny(clippy::all)]

#[cfg(feature = "authority-refresh")]
pub mod authority_refresh;
#[cfg(feature = "channel")]
pub mod channel;
#[cfg(feature = "peer")]
pub mod peer;
#[cfg(feature = "registration")]
pub mod registration;
#[cfg(feature = "shared-planes")]
pub mod shared_planes;
