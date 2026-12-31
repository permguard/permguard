// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Host shares with a program that runs none.
//!
//! The Host, `permguard-host`, is the process that owns one volume and runs the Planes on it. The
//! verified mirror of a policy ledger is kept by the command line too, which runs no Host: it
//! writes its files by the same rules, and verifies what a Host signed as another Host does. What
//! both need is here, beneath the Host:
//!
//! | Module        | What it holds                                                                    |
//! | ------------- | -------------------------------------------------------------------------------- |
//! | [`areas`]     | the names of the directories the storage library tells apart                     |
//! | [`ids`]       | the ids a Host mints                                                             |
//! | [`keys`]      | a public key                                                                     |
//! | [`published`] | a Host identity as another Host published it, and its verification               |
//! | [`records`]   | the records of a Host identity, and the reading of a labelled map                |
//! | [`rings`]     | the names of the key rings                                                       |
//! | [`statement`] | a key ring as its Host presents it, and its verification                         |
//! | [`storage`]   | the one library every subsystem writes its files through, on a volume or off one |
//!
//! What must not enter: anything that needs a running Host, its composition, its Operations API,
//! its audit, its open key rings; anything of one Plane; a network client or an asynchronous
//! runtime. A module belongs here only when the Host and a program with no Host both call it.

#![forbid(unsafe_code)]

pub mod areas;
pub mod ids;
pub mod keys;
pub mod published;
pub mod records;
pub mod rings;
pub mod statement;
pub mod storage;
