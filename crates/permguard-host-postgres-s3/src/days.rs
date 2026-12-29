// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The bucket as the object store of the audit trails kept on PostgreSQL: where their sealed
//! days are settled (`1-architecture/5` Stores).

use permguard_host_postgres::audit::Objects;
use permguard_s3::{Bucket, Put};

/// The most bytes a settled day may hold: a day of records of at most 64 KiB each, far past
/// what a Host writes in a day.
const MAX_DAY_BYTES: usize = 256 * 1024 * 1024;

/// The settled days of the audit trails, in the bucket.
#[derive(Debug, Clone)]
pub(crate) struct SettledDays(pub(crate) Bucket);

impl Objects for SettledDays {
    fn put_new(&self, key: &str, bytes: &[u8]) -> Result<bool, String> {
        self.0
            .put_new(key, bytes)
            .map(|put| put == Put::Written)
            .map_err(|error| error.to_string())
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        self.0
            .get(key, MAX_DAY_BYTES)
            .map_err(|error| error.to_string())
    }

    fn get_from(&self, key: &str, from: u64, most: usize) -> Result<Option<Vec<u8>>, String> {
        self.0
            .get_from(key, from, most)
            .map_err(|error| error.to_string())
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        self.0.delete(key).map_err(|error| error.to_string())
    }
}
