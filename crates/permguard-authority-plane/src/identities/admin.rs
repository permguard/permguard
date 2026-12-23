// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The built-in `admin` (`req1-iam-community.md` Configure, Service accounts): `administration`'s
//! service account, made at the Authority Plane's first start with its assignment and a first
//! credential, whose secret is written once to the Authority Plane's directory, owner-only, and
//! never to the log. When every credential of `admin` is lost, [`recover`], offline, the server
//! stopped, gives it a new one, written to a new owner-only file; the next start records it in
//! the audit trail.
//!
//! | Step                | What it writes                                                           |
//! | ------------------- | ------------------------------------------------------------------------ |
//! | [`ensure`]          | `admin`, with its assignment and its first credential, once, on any backend |
//! | [`recover`]         | a new credential beside those it has, its oldest live one removed when it holds two |
//! | [`offline_mark`]    | the access key `recover` made, which the next start records               |

use std::io::Write as _;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use permguard_core::identifier::{Identifier, Tenant};

use super::credentials;
use super::{ADMIN, Credential, Identity, IdentityRef, MAX_LIVE_CREDENTIALS};
use crate::issuing::Issuing;
use crate::ports::{IdentitiesChange, IdentityDirectory};

/// The file the first credential of `admin` is written to, in the Authority Plane's directory.
pub const KEY_FILE: &str = "admin.key";
/// The mark `recover` leaves for the next start to record.
pub const OFFLINE_MARK: &str = "admin.recovered";

/// What a credential's file holds: the access key and its secret key, one per line.
pub fn key_file_text(access_key: &str, secret_key: &str) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "access_key: {access_key}\nsecret_key: {secret_key}\n"
    ))
}

/// A new file at `path`, readable and writable by its owner alone, by its mode on Unix and by a
/// protected access list on Windows, before anything is written to it (SEC-015); refused when the
/// file exists, so no key is ever overwritten.
fn create_owner_only(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    permguard_owner_only::restrict_to_owner(path)?;
    Ok(file)
}

/// Writes `text` into `file` and makes it durable.
fn fill(mut file: std::fs::File, text: &str) -> std::io::Result<()> {
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// Writes `text` to a new file at `path`, readable and writable by its owner alone; refused when
/// the file exists, so no key is ever overwritten.
pub fn write_owner_only(path: &Path, text: &str) -> std::io::Result<()> {
    fill(create_owner_only(path)?, text)
}

fn reference() -> IdentityRef {
    IdentityRef {
        tenant: Tenant::Administration,
        name: ADMIN.to_owned(),
    }
}

/// A new credential, its secret wiped from memory when dropped.
fn draw(now: u64) -> Result<(Credential, Zeroizing<String>), String> {
    let access_key = credentials::draw_access_key()?;
    let secret = credentials::draw_secret_key()?;
    let secret_hash = credentials::hash(&secret)?;
    Ok((
        Credential {
            access_key,
            secret_hash,
            created_at: now,
            expires_at: None,
        },
        secret,
    ))
}

/// `admin` holding `credential` beside the credentials it has, its oldest live ones removed first
/// while it holds [`MAX_LIVE_CREDENTIALS`] (Service accounts, Live).
fn with_credential(admin: &Identity, credential: Credential, now: u64) -> Identity {
    let mut credentials = admin.credentials.clone();
    while credentials.iter().filter(|held| held.is_live(now)).count() >= MAX_LIVE_CREDENTIALS {
        let oldest = credentials
            .iter()
            .enumerate()
            .filter(|(_, held)| held.is_live(now))
            .min_by_key(|(_, held)| held.created_at)
            .map(|(at, _)| at)
            .unwrap_or_default();
        credentials.remove(oldest);
    }
    credentials.push(credential);
    Identity {
        credentials,
        updated_at: now,
        ..admin.clone()
    }
}

/// Writes a new credential's file at `path` and `admin` with the credential, by `write`: the file
/// is claimed first, so a path that is taken changes nothing; then `admin` is written, so a crash
/// leaves a credential nobody holds rather than a file naming one that does not exist. Answers the
/// access key, or `None` when `write` wrote nothing.
fn written(
    path: &Path,
    now: u64,
    write: impl FnOnce(Credential) -> Result<bool, String>,
) -> Result<Option<String>, String> {
    let file = create_owner_only(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let made = draw(now).and_then(|(credential, secret)| {
        let access_key = credential.access_key.clone();
        Ok(write(credential)?.then_some((access_key, secret)))
    });
    let (access_key, secret) = match made {
        Ok(Some(made)) => made,
        other => {
            // Nothing was written to it: the claimed file goes, so the path is free again.
            let _ = std::fs::remove_file(path);
            return other.map(|_| None);
        }
    };
    fill(file, &key_file_text(&access_key, &secret))
        .map_err(|error| format!("writing {}: {error}", path.display()))?;
    Ok(Some(access_key))
}

/// Makes `admin` when the Authority Plane `own` holds none, with its assignment and a first
/// credential written to [`KEY_FILE`] in `plane_dir`. Answers the access key made, `None` when
/// `admin` was held. On a shared store the instances starting together race for it: each reads
/// `admin` again under the tokens' revision row, taken exclusively, so one makes it and writes its
/// credential, and the others find it made and write none.
pub fn ensure(
    directory: &dyn IdentityDirectory,
    issuing: &Issuing,
    own: &Identifier,
    plane_dir: &Path,
    now: u64,
) -> Result<Option<String>, String> {
    let held = || {
        directory
            .get(&reference())
            .map(|held| held.is_some())
            .map_err(|error| error.to_string())
    };
    if held()? {
        return Ok(None);
    }
    let path = plane_dir.join(KEY_FILE);
    // A file a crash left before `admin` was written names no credential: it goes.
    if std::fs::read_to_string(&path).is_ok_and(|text| access_key_of(&text).is_none()) {
        std::fs::remove_file(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    if path.exists() {
        return Err(format!(
            "{} exists and no `admin` is held: remove the file, which names no live credential, \
             and start again",
            path.display()
        ));
    }
    written(&path, now, |credential| {
        issuing
            .changing(|| {
                if held()? {
                    return Ok(false);
                }
                let admin = with_credential(&super::admin(own, now)?, credential.clone(), now);
                directory
                    .change(
                        None,
                        IdentitiesChange {
                            written: vec![admin],
                            removed: Vec::new(),
                        },
                        crate::COMPONENT,
                        now,
                    )
                    .map(|_| true)
                    .map_err(|error| error.to_string())
            })
            .and_then(|outcome| outcome)
    })
}

/// `permguard authority recover`: a new credential for `admin`, offline, the server stopped, on a
/// volume or on `postgresql-s3` alike, beside those it has, its oldest live one removed first when
/// it holds [`MAX_LIVE_CREDENTIALS`]. Its secret goes to `secret_out`, a new owner-only file;
/// nothing else changes, and the mark it leaves in `plane_dir` has the next start record it.
/// An Authority Plane that never started holds no `admin`, and is refused.
pub fn recover(
    directory: &dyn IdentityDirectory,
    plane_dir: &Path,
    secret_out: &Path,
    now: u64,
) -> Result<String, String> {
    let admin = directory
        .get(&reference())
        .map_err(|error| error.to_string())?
        .ok_or_else(|| {
            "the Authority Plane holds no `admin`: start it once, which makes it".to_owned()
        })?;
    let access_key = written(secret_out, now, |credential| {
        directory
            .change(
                None,
                IdentitiesChange {
                    written: vec![with_credential(&admin, credential, now)],
                    removed: Vec::new(),
                },
                "offline",
                now,
            )
            .map(|_| true)
            .map_err(|error| error.to_string())
    })?
    .ok_or_else(|| "`admin` was not written".to_owned())?;
    let mark = plane_dir.join(OFFLINE_MARK);
    std::fs::write(&mark, format!("{access_key}\n"))
        .map_err(|error| format!("writing {}: {error}", mark.display()))?;
    Ok(access_key)
}

/// The access key `recover` made since the last start: what the start records in the audit trail. The mark stays until [`clear_offline_mark`] removes it, once the record is written,
/// so a start that could not write it leaves it to the next (BUG-0348).
pub fn offline_mark(plane_dir: &Path) -> Option<String> {
    let mark: PathBuf = plane_dir.join(OFFLINE_MARK);
    let text = std::fs::read_to_string(&mark).ok()?;
    Some(text.trim().to_owned()).filter(|key| credentials::is_access_key(key))
}

/// Removes the mark [`offline_mark`] read, its record written.
pub fn clear_offline_mark(plane_dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(plane_dir.join(OFFLINE_MARK)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The secret key a file holds: the `secret_key:` line of a key file, or the whole file trimmed.
pub fn secret_of(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("secret_key:"))
        .map(|secret| secret.trim().to_owned())
        .or_else(|| Some(text.trim().to_owned()))
        .filter(|secret| credentials::is_secret_key(secret))
}

/// The access key a key file names.
pub fn access_key_of(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("access_key:"))
        .map(|key| key.trim().to_owned())
        .filter(|key| credentials::is_access_key(key))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use super::*;
    use crate::identities::local::LocalDirectory;
    use crate::ports::BackendError;
    use permguard_host::storage::dir::Dir;
    use permguard_host::storage::journal::Options;

    const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";

    fn scratch(tag: &str) -> (PathBuf, Arc<LocalDirectory>) {
        let root =
            std::env::temp_dir().join(format!("pg-authority-admin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let (table, _) = crate::state::files::FileTable::of_tenants(
            &Dir::open(&root).expect("a dir"),
            crate::identities::DIRECTORY,
            Options::default(),
        )
        .expect("opens");
        (root, Arc::new(LocalDirectory::new(table)))
    }

    fn own() -> Identifier {
        Identifier::parse(AP).expect("an identifier")
    }

    fn admin(directory: &dyn IdentityDirectory) -> Identity {
        directory.get(&reference()).expect("read").expect("admin")
    }

    #[test]
    fn the_first_start_makes_admin_once_and_writes_its_credential_owner_only() {
        let (root, directory) = scratch("first");
        let issuing = Issuing::volume();
        let key = ensure(&*directory, &issuing, &own(), &root, 10)
            .expect("made")
            .expect("a credential");
        let text = std::fs::read_to_string(root.join(KEY_FILE)).expect("written");
        assert_eq!(access_key_of(&text).as_deref(), Some(key.as_str()));
        let secret = secret_of(&text).expect("a secret");
        let held = admin(&*directory);
        assert!(held.is_admin() && held.is_service_account());
        assert!(credentials::verify(
            &secret,
            &held.credential(&key).expect("held").secret_hash
        ));
        assert!(
            !serde_json::to_string(&held)
                .expect("encodes")
                .contains(secret.as_str()),
            "the store holds the hash, never the secret"
        );
        assert_eq!(
            held.assignments.len(),
            6,
            "platform-admin on every selector"
        );
        assert!(
            held.assignments
                .iter()
                .all(|assignment| assignment.permission == "platform-admin"
                    && assignment.resource.to_string() == "permguard://acme.com/global/")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(root.join(KEY_FILE))
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(
            ensure(&*directory, &issuing, &own(), &root, 11).expect("held"),
            None,
            "once"
        );
    }

    /// `recover` gives `admin` a new credential beside the one it has, never overwrites a file,
    /// makes room by removing the oldest live one when it holds two, and leaves its mark for the
    /// next start; it changes nothing else of `admin`.
    #[test]
    fn recover_adds_a_credential_and_removes_the_oldest_when_admin_holds_two() {
        let (root, directory) = scratch("recover");
        let first = ensure(&*directory, &Issuing::volume(), &own(), &root, 10)
            .expect("made")
            .expect("a credential");
        let out = root.join("lost.key");
        let second = recover(&*directory, &root, &out, 20).expect("made");
        assert_eq!(offline_mark(&root).as_deref(), Some(second.as_str()));
        assert_eq!(
            offline_mark(&root).as_deref(),
            Some(second.as_str()),
            "kept until its record is written"
        );
        clear_offline_mark(&root).expect("cleared");
        assert_eq!(offline_mark(&root), None);
        assert!(
            recover(&*directory, &root, &out, 30).is_err(),
            "never overwrites"
        );
        let held = admin(&*directory);
        assert_eq!(held.credentials.len(), 2);
        let third = recover(&*directory, &root, &root.join("third.key"), 30).expect("made");
        let after = admin(&*directory);
        assert_eq!(after.credentials.len(), 2, "at most two live");
        assert!(after.credential(&first).is_none(), "the oldest went");
        assert!(after.credential(&second).is_some());
        assert!(after.credential(&third).is_some());
        assert_eq!(after.assignments, held.assignments, "nothing else changes");
        assert_eq!(secret_of("  pgsk_x  "), None);
    }

    #[test]
    fn recover_refuses_an_authority_plane_that_never_started() {
        let (root, directory) = scratch("never");
        let refused =
            recover(&*directory, &root, &root.join("admin.key"), 1).expect_err("no admin");
        assert!(refused.contains("start it once"), "{refused}");
        assert!(!root.join("admin.key").exists(), "the claimed file goes");
    }

    /// A directory whose first `misses` reads of `admin` are the ones an instance made before
    /// another instance on the same store made it: nothing held.
    struct ReadBefore {
        directory: Arc<LocalDirectory>,
        misses: std::sync::Mutex<usize>,
    }

    impl IdentityDirectory for ReadBefore {
        fn revision(&self) -> Result<u64, BackendError> {
            self.directory.revision()
        }
        fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError> {
            self.directory.tenant_revision(tenant)
        }
        fn all(&self) -> Result<Vec<Identity>, BackendError> {
            self.directory.all()
        }
        fn of_tenant(&self, tenant: Tenant) -> Result<Vec<Identity>, BackendError> {
            self.directory.of_tenant(tenant)
        }
        fn get(&self, identity: &IdentityRef) -> Result<Option<Identity>, BackendError> {
            let mut left = self.misses.lock().expect("held");
            if *left > 0 {
                *left -= 1;
                return Ok(None);
            }
            drop(left);
            self.directory.get(identity)
        }
        fn covering(&self, identifier: &Identifier) -> Result<Vec<Identity>, BackendError> {
            self.directory.covering(identifier)
        }
        fn holding(&self, access_key: &str) -> Result<Option<Identity>, BackendError> {
            self.directory.holding(access_key)
        }
        fn change(
            &self,
            applying: Option<&permguard_host::operations::mutation::Applying<'_>>,
            change: IdentitiesChange,
            by: &str,
            now: u64,
        ) -> Result<u64, BackendError> {
            self.directory.change(applying, change, by, now)
        }
        fn operation(
            &self,
            operation_id: &permguard_host::operations::journal::OperationId,
        ) -> Result<Option<(u64, String)>, BackendError> {
            self.directory.operation(operation_id)
        }
        fn remove_tenant(
            &self,
            tenant: permguard_core::identifier::Tenant,
        ) -> Result<(), BackendError> {
            self.directory.remove_tenant(tenant)
        }
    }

    /// Two instances on one store start together (WP-28.6): the one that made `admin` holds its
    /// first credential; the other, which read before it was made, reads it again under the row,
    /// starts as well, writes no file and adds no credential.
    #[test]
    fn an_instance_that_lost_the_race_for_admin_starts_and_writes_no_credential() {
        let (root, directory) = scratch("race");
        let first = root.join("first");
        let second = root.join("second");
        std::fs::create_dir_all(&first).expect("first");
        std::fs::create_dir_all(&second).expect("second");
        let issuing = Issuing::volume();
        let key = ensure(&*directory, &issuing, &own(), &first, 10)
            .expect("made")
            .expect("a credential");
        let late = ReadBefore {
            directory: Arc::clone(&directory),
            misses: std::sync::Mutex::new(1),
        };
        assert_eq!(
            ensure(&late, &issuing, &own(), &second, 10).expect("starts"),
            None
        );
        assert!(
            !second.join(KEY_FILE).exists(),
            "no credential file on the late instance"
        );
        let held = admin(&*directory);
        assert_eq!(held.credentials.len(), 1, "the first credential alone");
        assert!(held.credential(&key).is_some());
    }
}
