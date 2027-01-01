// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a volume keeps of registrations, on both sides.
//!
//! | Side            | What                                                        | On a volume                                       |
//! | --------------- | ----------------------------------------------------------- | ------------------------------------------------- |
//! | the coordinator | its [`Registry`]: Hosts enrolled, registrations held, keys | `spaces/<plane_id>/members/registrations`          |
//! | the Host        | its [`Registered`] state: enrollments and registrations made, by coordinator | `host/registered`         |
//!
//! Each is one view, replaced whole by one rename: a reader sees the state before a change or
//! after it, never between. On a backend that is not a volume both are handed to a Plane as
//! [`SharedRegistrations`]; on `postgresql-s3` they are rows of the database
//! (`permguard-postgres` `registrations`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::host::{Registered, RegisteredStore};
use super::registrar::{RegistrationStore, Registry};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::{Dir, format, write};

/// The registrations on a backend that is not a volume: what the composition hands a Plane
/// among the context's extensions.
pub struct SharedRegistrations {
    /// A coordinating space's registry, by its plane id.
    pub space: OpenRegistry,
    /// What the Host keeps of its own enrollments and registrations.
    pub host: Arc<dyn RegisteredStore>,
}

/// What opens a coordinating space's registry on the shared backend, by its plane id.
pub type OpenRegistry =
    Box<dyn Fn(PlaneId) -> Result<Arc<dyn RegistrationStore>, String> + Send + Sync>;

/// The directory of a space's membership side.
pub const MEMBERS: &str = "members";
/// The file of a coordinator's registry, below its space's `members/`.
pub const REGISTRY: &str = "registrations";
/// The file of the Host's own state, below `host/`.
pub const REGISTERED: &str = "registered";
/// The most bytes either file takes.
pub const MAX_BYTES: usize = 64 * 1024 * 1024;

fn read(dir: &Dir, name: &str) -> Result<Option<Vec<u8>>, String> {
    let body = write::read_view(dir, name, format::VIEW).map_err(|error| error.to_string())?;
    if body.as_ref().is_some_and(|body| body.len() > MAX_BYTES) {
        return Err(format!("`{name}` is out of its bound"));
    }
    Ok(body)
}

/// The registry of the coordinating space `plane_id` on the volume at `root`.
pub struct VolumeRegistrations {
    directory: PathBuf,
    /// Held from the read of the revision to the write: one process writes a volume.
    serial: Mutex<()>,
}

impl VolumeRegistrations {
    pub fn new(root: &std::path::Path, plane_id: PlaneId) -> Self {
        Self {
            directory: root
                .join(crate::spaces::DIRECTORY)
                .join(plane_id.to_string())
                .join(MEMBERS),
            serial: Mutex::new(()),
        }
    }

    fn dir(&self) -> Result<Dir, String> {
        Dir::create_root(&self.directory).map_err(|error| error.to_string())
    }
}

impl RegistrationStore for VolumeRegistrations {
    fn load(&self) -> Result<Registry, String> {
        read(&self.dir()?, REGISTRY)?.map_or_else(
            || Ok(Registry::default()),
            |body| {
                serde_json::from_slice(&body)
                    .map_err(|error| format!("the registrations held: {error}"))
            },
        )
    }

    fn store(&self, expected: u64, registry: &Registry) -> Result<(), String> {
        let _serial = self
            .serial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = self.load()?;
        if held.revision != expected {
            return Err(format!(
                "the registrations moved to revision {} since they were read at {expected}",
                held.revision
            ));
        }
        let body = serde_json::to_vec(registry).map_err(|error| error.to_string())?;
        if body.len() > MAX_BYTES {
            return Err("the registrations are out of their bound".to_owned());
        }
        write::replace_view(&self.dir()?, REGISTRY, format::VIEW, &body)
            .map_err(|error| format!("writing the registrations: {error}"))
    }
}

/// What the Host keeps of its enrollments and registrations on the volume at `root`:
/// `host/registered`.
pub struct VolumeRegistered {
    host: PathBuf,
}

impl VolumeRegistered {
    pub fn new(root: &std::path::Path) -> Self {
        Self {
            host: root.join(permguard_host_core::storage::volume::HOST),
        }
    }

    fn dir(&self) -> Result<Dir, String> {
        Dir::open(&self.host).map_err(|error| error.to_string())
    }
}

impl RegisteredStore for VolumeRegistered {
    fn load(&self) -> Result<Registered, String> {
        read(&self.dir()?, REGISTERED)?.map_or_else(
            || Ok(Registered::default()),
            |body| {
                serde_json::from_slice(&body).map_err(|error| format!("host/{REGISTERED}: {error}"))
            },
        )
    }

    fn store(&self, registered: &Registered) -> Result<(), String> {
        let body = serde_json::to_vec(registered).map_err(|error| error.to_string())?;
        if body.len() > MAX_BYTES {
            return Err(format!("host/{REGISTERED} is out of its bound"));
        }
        write::replace_view(&self.dir()?, REGISTERED, format::VIEW, &body)
            .map_err(|error| format!("writing host/{REGISTERED}: {error}"))
    }
}
