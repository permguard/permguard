// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Key registration (`req1-iam-community.md` Key registration, One identifier one writer,
//! Revocation): what ties an identifier, a Host, a space and its keys together at a coordinator,
//! in two steps, each with its own credential on its own connection.
//!
//! | Step                   | Who                          | With                                                     | Registers |
//! | ---------------------- | ---------------------------- | -------------------------------------------------------- | --------- |
//! | 1. Host enrollment     | the Host, once a coordinator | its own token (`…/host/<host_id>`, `hosts.enroll`), a challenge its identity key signed | its identity key, bound to its `host_id` |
//! | 2. Space registration  | each space                   | the space's token, one body signed by the identity key, the attestation key and every key registered | the space's keys, bound to the Host, its plane id and its boot |
//!
//! | Module          | What                                                                     |
//! | --------------- | ------------------------------------------------------------------------ |
//! | [`record`]      | the two messages, deterministic CBOR, their envelopes                    |
//! | [`keys`]        | the algorithms, and the attestation key a call proves                    |
//! | [`registrar`]   | the coordinator's side: every check, the registry, the reports pending   |
//! | [`control`]     | a Control Plane's registrations, as its Host's Peer API serves them      |
//! | [`host`]        | the Host's side: enroll, register at every rotation, toward the Planes the platform record names and the Control Plane each space follows |
//! | [`report`]      | a revoked Host's keys, reported to the Authority Plane and checked there |
//! | [`revocations`] | what a coordinator learns of the Authority Plane's revocations, and how long it may go without |
//! | [`store`]       | both sides' state on a volume, and on a backend that is not one          |
//!
//! A boot id tells starts apart and is never ordered; the generation decides who may replace whom:
//! on a volume the claim generation, raised only after the old writer is fenced, on a shared Host
//! the lease generation, raised at every new holding. `previous` orders the registrations, so a
//! rotation needs no new generation; another boot beside a live session is a clone, refused.

pub mod control;
pub mod host;
pub mod keys;
pub mod record;
pub mod registrar;
pub mod report;
pub mod revocations;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

#[cfg(test)]
mod tests;
