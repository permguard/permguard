// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The offline check of a stream's directory, as `streams verify` asks the Planes of a build for
//! it: each names the streams it carries, and how one is checked is its engine's.

use std::path::Path;

/// What checking one directory found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The report, as text.
    pub report: String,
    /// The alterations it lists: any makes the check fail.
    pub findings: usize,
}

/// The offline check of the streams one Plane carries.
pub trait StreamVerifier: Send + Sync {
    /// Whether `directory` holds one of these streams, as its own files name it, nothing verified.
    /// False for a directory whose files name none.
    fn describes(&self, directory: &Path) -> bool;

    /// Checks `directory`, copied off a volume: its batches under the public keys in the file
    /// `keys`, and a producer's run statements under those in `run_keys`, the Host's
    /// `host.operations` ring, when it is given. An error is a file that cannot be read; an
    /// alteration is counted in the verdict.
    fn verify(
        &self,
        directory: &Path,
        keys: &Path,
        run_keys: Option<&Path>,
    ) -> anyhow::Result<Verdict>;
}
