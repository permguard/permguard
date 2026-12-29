// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's stores kept on PostgreSQL, and the Host's tables (`1-architecture/8` The schema, by
//! owner): what the Host keeps in a deployment's database, beside the tables of its Planes.
//!
//! | Module              | What it is                                                                           |
//! | ------------------- | ------------------------------------------------------------------------------------ |
//! | [`database`]        | the Host's tables, scope `host`, and their versions                                  |
//! | [`time`]            | the clock's high-water mark                                                          |
//! | [`mutations`]       | the mutation engine's journal, every operation applied in one unit of work           |
//! | [`audit`]           | the audit trails, their days and their checkpoints                                   |
//! | [`audit_cursors`]   | the root the cursors of the audit queries are issued under                           |
//! | [`host_state`]      | the Host's shared state: its spaces and its platform record, under the Host's lease  |
//! | [`registrations`]   | a coordinating space's registry of key registrations, and the Host's own side        |
//! | [`backups`]         | the backups' barrier every instance's mutation holds with, and the rows a manifest binds |
//! | [`identity`]        | the Host's identity and its bootstrap commitment                                     |
//! | [`ring`], [`slots`] | the key rings and their slots                                                        |
//! | [`space_secrets`]   | the sealed secrets of each space                                                     |
//!
//! The rest keep what their names say: the deployment, the gates of the subsystems, the holds and
//! what a host holds, the jobs, the memberships, the replay window, the task sessions and the
//! witnesses. Every store is built on `permguard-postgres`'s unit of work; the tables of the Planes
//! are their crates'.

pub mod audit;
pub mod audit_cursors;
pub mod backups;
pub mod bootstrap;
pub mod database;
pub mod deployment;
pub mod gate;
pub mod held;
pub mod holds;
pub mod host_state;
pub mod identity;
pub mod jobs;
pub mod members;
pub mod mutations;
pub mod registrations;
pub mod replay;
pub mod ring;
pub mod sessions;
pub mod slots;
pub mod space_secrets;
#[cfg(feature = "test-support")]
pub mod testing;
pub mod time;
pub mod witnesses;

pub use database::SCHEMA;
