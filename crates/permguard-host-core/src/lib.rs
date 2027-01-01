// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Host shares with a program that runs none.
//!
//! The Host, `permguard-host`, is the process that owns one volume and runs the Planes on it. A
//! program that runs no Host does some of what it does: the command line keeps the verified mirror
//! of a policy ledger, whose files are written by the same rules, and a client shows a credential,
//! proves its key and checks a server's. What both need is here, beneath the Host:
//!
//! | Module        | What it holds                                                                      |
//! | ------------- | ---------------------------------------------------------------------------------- |
//! | [`areas`]     | the names of the directories the storage library tells apart                       |
//! | [`ids`]       | the ids a Host mints                                                               |
//! | [`keys`]      | a key as whoever signs with it holds it: its provider, and a credential's held key |
//! | [`manifest`]  | a membership's manifest as its coordinator signed it, and its parties and tasks     |
//! | [`published`] | a Host identity as another Host published it, and its verification                 |
//! | [`records`]   | the records of a Host identity, and the reading of a labelled map                  |
//! | [`rings`]     | the names of the key rings                                                         |
//! | [`spiffe`]    | a SPIFFE ID and a trust domain's bundle                                            |
//! | [`statement`] | a key ring as its Host presents it, and its verification                           |
//! | [`storage`]   | the one library every subsystem writes its files through, on a volume or off one   |
//! | [`token`]     | what an access token says of itself, unverified, and the digests a proof names     |
//! | [`x509`]      | a certificate chain checked against an anchor                                      |
//!
//! What must not enter: anything that needs a running Host, its composition, its Operations API,
//! its audit, its open key rings; anything of one Plane; a network client or an asynchronous
//! runtime. A module belongs here only when the Host and a program with no Host both call it.

#![forbid(unsafe_code)]

pub mod areas;
pub mod ids;
pub mod keys;
pub mod manifest;
pub mod published;
pub mod records;
pub mod rings;
pub mod spiffe;
pub mod statement;
pub mod storage;
pub mod token;
pub mod x509;
