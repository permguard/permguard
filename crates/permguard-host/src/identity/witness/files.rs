// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The file backend of [`VersionWitnesses`]: one text file, a line an entry, the label and the
//! witness parted by a tab, at `<working dir>/operations/state/audit-pseudonym-versions`.
//!
//! The file is `0600` in a directory `0700`, and replaced whole through the storage library, so
//! a crash never leaves a half-written witness that the next start would read as a key change.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use super::{Change, VersionWitnesses, VersionsError};

/// Where the witnesses are kept below the working directory.
const WITNESS_FILE: &str = "operations/state/audit-pseudonym-versions";

/// The versions' witnesses below one working directory.
#[derive(Debug)]
pub struct FileVersionWitnesses {
    working_dir: PathBuf,
    /// Held from the read of a file to the write that replaces it.
    updating: Mutex<()>,
}

impl FileVersionWitnesses {
    /// The witnesses kept below `working_dir`; nothing is created before the first is kept.
    pub fn new(working_dir: impl Into<PathBuf>) -> Self {
        Self {
            working_dir: working_dir.into(),
            updating: Mutex::new(()),
        }
    }

    /// The file of the witnesses.
    pub fn path(&self) -> PathBuf {
        Self::path_below(&self.working_dir)
    }

    /// The file of the witnesses below `working_dir`.
    pub fn path_below(working_dir: &Path) -> PathBuf {
        working_dir.join(WITNESS_FILE)
    }
}

impl FileVersionWitnesses {
    /// The entries kept, none without a file: what an import carries to another backend
    /// (iteration 03, WP-27.6).
    pub fn export(&self) -> Result<Vec<(String, String)>, VersionsError> {
        read(&self.path())
    }
}

fn failed(doing: &str, path: &Path, error: impl std::fmt::Display) -> VersionsError {
    VersionsError(format!("{doing} {}: {error}", path.display()))
}

fn read(path: &Path) -> Result<Vec<(String, String)>, VersionsError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(failed("reading", path, error)),
    };
    Ok(text
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(version, witness)| (version.to_owned(), witness.to_owned()))
        .collect())
}

fn write(path: &Path, entries: &[(String, String)]) -> Result<(), VersionsError> {
    let (parent, name) = path
        .parent()
        .zip(path.file_name().and_then(|name| name.to_str()))
        .ok_or_else(|| VersionsError(format!("{} names no file", path.display())))?;
    std::fs::create_dir_all(parent).map_err(|error| failed("creating", parent, error))?;
    restrict(parent, 0o700)?;
    let text: String = entries
        .iter()
        .map(|(version, witness)| format!("{version}\t{witness}\n"))
        .collect();
    let dir = permguard_host_core::storage::Dir::create_root(parent)
        .map_err(|error| failed("opening", parent, error))?;
    permguard_host_core::storage::write::replace_bytes(&dir, name, text.as_bytes())
        .map_err(|error| failed("writing", path, error))?;
    restrict(path, 0o600)
}

/// Narrows permissions where the platform has them.
#[cfg(unix)]
fn restrict(path: &Path, mode: u32) -> Result<(), VersionsError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| failed("restricting", path, error))
}

#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) -> Result<(), VersionsError> {
    Ok(())
}

impl VersionWitnesses for FileVersionWitnesses {
    fn update(&self, change: Change<'_>) -> Result<(), VersionsError> {
        let _updating = self.updating.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self.path();
        let mut entries = read(&path)?;
        if change(&mut entries) {
            write(&path, &entries)?;
        }
        Ok(())
    }

    fn place(&self) -> String {
        self.path().display().to_string()
    }
}
