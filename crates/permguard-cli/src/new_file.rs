// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The one writer of the files a command makes for `--out` (ISO-013, `req-005-plane-isolation.md`):
//! new, its owner's alone, and whole on the disk once the command says so.
//!
//! | What happened                     | What is under the name                                        |
//! | --------------------------------- | ------------------------------------------------------------- |
//! | the command succeeded             | the whole file, flushed with its directory                    |
//! | the command failed                | nothing, and no temporary beside it                           |
//! | the command's process was stopped | nothing, an empty file, or the whole one; a temporary may be  |
//! |                                   | beside it, named `.tmp-…`                                     |
//!
//! An empty file is refused by every command that reads one (`confirm`), so a stop is never read as
//! an answer. On Windows a directory is not flushed, as nowhere in the storage library: a power cut
//! there may take the name back.

use std::path::{Path, PathBuf};

use permguard_host_core::storage::{Dir, StorageError, write};

use crate::failure::Failure;

/// A new file, claimed before the command asks for what goes in it: an answer that cannot be asked
/// twice, a plan above all, always has its file, and a file that exists is refused before anything
/// changes. Dropped unfilled, it is removed.
pub(crate) struct NewFile {
    path: PathBuf,
    /// The directory it is in, and its name there.
    dir: Dir,
    name: String,
    filled: bool,
}

impl NewFile {
    /// Creates `path`, empty, for its owner alone; one that exists is never replaced.
    pub(crate) fn claim(path: &Path) -> Result<Self, Failure> {
        let refused = |why: &dyn std::fmt::Display| {
            Failure::usage(format!("--out {}: {why}", path.display()))
        };
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| refused(&"it names no file, or its name is not UTF-8"))?
            .to_owned();
        // `--out file` names one of the current directory.
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        let dir = Dir::open(parent).map_err(|error| refused(&reason(error)))?;
        drop(
            dir.create_exclusive(&name)
                .map_err(|error| refused(&reason(error)))?,
        );
        let claimed = Self {
            path: path.to_owned(),
            dir,
            name,
            filled: false,
        };
        crate::owner_only::restrict(path).map_err(Failure::unavailable)?;
        Ok(claimed)
    }

    /// Puts `bytes`, the whole file, in the place of the empty one.
    pub(crate) fn fill(mut self, bytes: &[u8]) -> Result<(), Failure> {
        write::replace_restricted(
            &self.dir,
            &self.name,
            bytes,
            &permguard_owner_only::restrict_to_owner,
        )
        .map_err(|error| {
            Failure::unavailable(format!(
                "writing {}: {}",
                self.path.display(),
                reason(error)
            ))
        })?;
        self.filled = true;
        Ok(())
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.filled {
            let _ = self.dir.unlink(&self.name);
        }
    }
}

/// What the system said, without the storage library's own step: the caller names the file.
fn reason(error: StorageError) -> String {
    match error {
        StorageError::Io { source, .. } | StorageError::Durability { source, .. } => {
            source.to_string()
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::fault::{Fault, inject};

    use super::*;

    /// A directory of this test's own, empty.
    fn directory(tag: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("permguard-cli-new-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("a directory");
        directory
    }

    /// What `directory` holds, by name.
    fn held(directory: &Path) -> Vec<String> {
        std::fs::read_dir(directory)
            .expect("the directory")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }

    fn claimed(path: &Path) -> NewFile {
        NewFile::claim(path).unwrap_or_else(|failure| panic!("claimed: {}", failure.message))
    }

    /// ISO-013: a file the disk refuses, in its bytes or in its flush, is the command's failure,
    /// by its path, and leaves neither the file nor a temporary.
    #[test]
    fn iso_013_a_new_file_the_disk_refuses_leaves_nothing() {
        for (tag, fault) in [
            ("write", Fault::WriteFails),
            ("full", Fault::DiskFull { remaining_bytes: 8 }),
            ("flush", Fault::Fsync),
        ] {
            let directory = directory(tag);
            let path = directory.join("plan.json");
            let claimed = claimed(&path);
            let refusing = inject(&directory, fault);
            let refused = claimed.fill(b"more than eight bytes").err();
            drop(refusing);
            let refused =
                refused.unwrap_or_else(|| panic!("{tag}: written, and the disk refused it"));
            assert_eq!(refused.status, crate::EXIT_UNAVAILABLE, "{tag}");
            let said = refused.message;
            assert!(said.contains(&path.display().to_string()), "{tag}: {said}");
            assert_eq!(held(&directory), Vec::<String>::new(), "{tag}");
            let _ = std::fs::remove_dir_all(&directory);
        }
    }

    /// Where the child of [`iso_013_a_file_cut_short_is_removed`] writes.
    #[cfg(unix)]
    const CHILD: &str = "PERMGUARD_TEST_NEW_FILE";

    /// ISO-013: a file the system cuts short, as a full disk or a quota does, is removed.
    ///
    /// The bytes are refused half way by the system itself, under a limit only a process of its
    /// own can have: this test starts itself again below it.
    #[cfg(unix)]
    #[test]
    fn iso_013_a_file_cut_short_is_removed() {
        if let Some(path) = std::env::var_os(CHILD) {
            let refused = claimed(Path::new(&path)).fill(&[b'x'; 64 * 1024]);
            assert!(refused.is_err(), "the limit refuses it");
            return;
        }
        let directory = directory("cut");
        // The signal ignored, the write answers an error in place of ending the process.
        let status = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 1; exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().expect("this test"))
            .args([
                "--exact",
                "new_file::tests::iso_013_a_file_cut_short_is_removed",
            ])
            .env(CHILD, directory.join("receipt"))
            .stdout(std::process::Stdio::null())
            .status()
            .expect("started again");
        assert!(status.success(), "{status}");
        assert_eq!(held(&directory), Vec::<String>::new());
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// ISO-013: a file that exists is refused before anything is asked, and is left as it is.
    #[test]
    fn iso_013_a_new_file_never_replaces_another() {
        let directory = directory("there");
        let path = directory.join("plan.json");
        std::fs::write(&path, b"another's").expect("written");
        let refused = NewFile::claim(&path)
            .err()
            .expect("an existing file is refused");
        assert_eq!(refused.status, crate::EXIT_USAGE);
        assert_eq!(std::fs::read(&path).expect("read"), b"another's");
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// TC-2, after the review: the file is claimed before the Host is asked, removed when nothing
    /// fills it, and its owner's alone when filled.
    #[test]
    fn a_new_file_is_claimed_first_and_removed_unfilled() {
        let directory = directory("claimed");
        let path = directory.join("plan.json");
        let unfilled = claimed(&path);
        assert!(path.exists(), "claimed before the Host is asked");
        drop(unfilled);
        assert!(!path.exists(), "an unfilled claim leaves nothing");
        assert!(claimed(&path).fill(b"{}").is_ok());
        assert_eq!(std::fs::read(&path).expect("read"), b"{}");
        assert_eq!(held(&directory), ["plan.json"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(crate::owner_only::open_to_others(&path), None);
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// `--out file`, with no directory, is one of the current directory; a name that is none is
    /// refused.
    #[test]
    fn a_bare_name_is_a_file_of_the_current_directory() {
        let name = format!(".permguard-cli-new-bare-{}", std::process::id());
        assert!(claimed(Path::new(&name)).fill(b"{}").is_ok());
        assert_eq!(std::fs::read(&name).expect("read"), b"{}");
        std::fs::remove_file(&name).expect("removed");
        for none in ["..", "/"] {
            assert!(NewFile::claim(Path::new(none)).is_err(), "{none}");
        }
    }
}
