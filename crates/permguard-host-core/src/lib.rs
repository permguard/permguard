// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Host shares with a program that runs none.
//!
//! The Host, `permguard-host`, is the process that owns one volume and runs the Planes on it. The
//! verified mirror of a policy ledger is kept by the command line too, which runs no Host, and
//! must write its files by the same rules. What both need is here, beneath the Host:
//!
//! | Module      | What it holds                                                                    |
//! | ----------- | -------------------------------------------------------------------------------- |
//! | [`areas`]   | the names of the directories the storage library tells apart                     |
//! | [`storage`] | the one library every subsystem writes its files through, on a volume or off one |
//!
//! What must not enter: anything that needs a running Host, its composition, its Operations API,
//! its audit, its key rings; anything of one Plane; a network client or an asynchronous runtime. A
//! module belongs here only when the Host and a program with no Host both call it.

#![forbid(unsafe_code)]

pub mod areas;
pub mod storage;
