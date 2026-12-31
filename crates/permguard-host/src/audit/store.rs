// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trails of a Host, as the audit engine reaches them (iteration 03, decision E33).
//!
//! The engine is one: what a record is, who may write it, what is sealed, what retention
//! deletes and what a query answers are the same on every backend. What differs is where the
//! trails rest and how one of them is held while it changes, and that is [`Trails`]. A trail
//! handed to the engine is a [`Trail`], whose bytes rest in a
//! [`TrailStore`](super::trail::TrailStore).
//!
//! | Backend                  | Keeps the trails in                                   |
//! | ------------------------ | ----------------------------------------------------- |
//! | [`FileTrails`], default  | `host/audit/trails/` and each space's `spaces/<plane_id>/audit/trails/`, each named in its `index/` |

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::{Dir, StorageError};

use std::sync::Arc;

use crate::time::TimeGuard;

use super::pseudonym::ResourcePseudonyms;
use super::trail::{self, State, Trail, TrailStore};
use super::{
    ACCESS_QUEUE, ActionSchema, Class, DIRECTORY, Engine, REGISTRY, Refused, Stamp, TRAILS, index,
    record,
};

/// One trail a listing found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub class: Class,
    /// The digest it is kept under.
    pub digest: String,
    /// The space whose trails it is kept with, by its plane id; `None` for the Host's own.
    pub space: Option<[u8; 16]>,
    /// The resource it is of, or why it names none.
    pub resource: Result<String, String>,
}

impl Listed {
    /// The resource the trail is of, refused when it names none.
    pub(super) fn readable(self) -> Result<String, Refused> {
        self.resource.map_err(|error| {
            Refused::Storage(format!(
                "the {} trail {} cannot be read: {error}",
                self.class.as_str(),
                self.digest
            ))
        })
    }
}

/// The trails of a Host: the only way the audit engine reaches one.
pub trait Trails: Send + Sync {
    /// Runs `work` on the trail of `(class, resource)`, opened, or created with `retention`,
    /// and held: of everything that changes one trail, on any instance, one runs at a time,
    /// each on the trail as the one before left it. A trail is known to [`Trails::held`]
    /// before its first record. `work` answers whether the trail is still as it says: one that
    /// is not is read again before it is handed to anything else. `work` may be run again when
    /// the backend could not keep what it did.
    fn hold(
        &self,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
        work: &mut dyn FnMut(&mut Trail) -> bool,
    ) -> Result<(), String>;

    /// What the trail of `(class, resource)` is kept in, to read it; `None` when the Host holds
    /// no such trail.
    fn view(&self, class: Class, resource: &str) -> Result<Option<Box<dyn TrailStore>>, String>;

    /// Where the trail of `(class, resource)` continues now, as the last one that held it left it;
    /// `None` when the Host holds no such trail. `retention` is what a trail it opens is held with.
    fn state(
        &self,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
    ) -> Result<Option<State>, String> {
        // Reading a trail never creates it.
        if self.view(class, resource)?.is_none() {
            return Ok(None);
        }
        let mut state = None;
        self.hold(class, resource, retention, &mut |trail| {
            state = Some(trail.state());
            true
        })?;
        Ok(state)
    }

    /// Every trail the Host holds.
    fn held(&self) -> Result<Vec<Listed>, String>;

    /// The space whose trails keep a record of `resource`, by its plane id, which the record
    /// carries: `None` for the Host's own, and on a backend that keeps every space's trails
    /// together.
    fn space_of(&self, _resource: &str) -> Option<[u8; 16]> {
        None
    }

    /// The root of the Plane whose space is `plane_id`, `plane/<plane>`: where a record of an
    /// action rooted at the space that acts ([`super::SPACE`]) is kept. `None` for a space the
    /// Host does not run, and on a backend that runs no space.
    fn root_of(&self, _plane_id: &[u8; 16]) -> Option<String> {
        None
    }

    /// Moves what the trails no longer change to where the backend keeps it for good, outside
    /// every trail's hold and every mutation's transaction; answers how much it moved. The
    /// engine asks at each sweep. A backend that keeps everything in one place moves nothing.
    fn settle(&self) -> Result<usize, String> {
        Ok(0)
    }

    /// The trails of each space of a kind the Host runs several Planes of, by plane id, as the
    /// Host's space registry holds them when the engine opens (`req1-iam-community.md` Host Space
    /// Capabilities: two Planes never share trails, even two of the same kind): a record of such a
    /// space is kept in its own by the plane id it names, never by its resource, which names its
    /// kind only. These trails are the Host's and every other space's. None on a backend that runs
    /// no space.
    fn apart(&self) -> Result<BTreeMap<[u8; 16], Arc<dyn Trails>>, String> {
        Ok(BTreeMap::new())
    }
}

/// Copies every trail `trails` holds into the directory `into`, laid out as the file backend
/// lays out `host/audit/trails/`: what verifies the trails of a volume then verifies them,
/// whatever backend keeps them. Answers how many trails it copied.
pub fn export(trails: &dyn Trails, into: &Dir) -> Result<usize, String> {
    let mut copied = 0;
    for Listed {
        class,
        digest,
        resource,
        ..
    } in trails.held()?
    {
        let resource =
            resource.map_err(|error| format!("the {} trail {digest}: {error}", class.as_str()))?;
        let Some(held) = trails.view(class, &resource)? else {
            continue;
        };
        let meta = record::TrailMeta {
            class: class.as_str().to_owned(),
            resource: resource.clone(),
        }
        .encode()
        .map_err(|error| error.to_string())?;
        let dir =
            trail::directory(into, class, &resource, true).map_err(|error| error.to_string())?;
        trail::copy_into(held.as_ref(), &meta, &dir).map_err(|error| error.to_string())?;
        copied += 1;
    }
    Ok(copied)
}

/// The trails of one audit directory: the Host's own, `host/audit/`, or a space's,
/// `spaces/<plane_id>/audit/`.
#[derive(Debug)]
struct Root {
    trails: Dir,
    /// The trails the directory ever held (BUG-0156), each named before its first record.
    index: Dir,
    open: Mutex<BTreeMap<(Class, String), Trail>>,
}

impl Root {
    /// The trails below `audit`, the trails a Host starting on the day file `day` finds gone
    /// added to `lost`.
    fn open(audit: &Dir, day: &str, lost: &mut Vec<String>) -> Result<Self, StorageError> {
        let trails = audit.subdir(TRAILS, true)?;
        let index = audit.subdir(index::DIRECTORY, true)?;
        lost.extend(index::reconcile(&index, &trails, day)?);
        Ok(Self {
            trails,
            index,
            open: Mutex::new(BTreeMap::new()),
        })
    }
}

/// The trails of a volume, each in the space whose record it holds (`req1-iam-community.md` Host
/// Space Capabilities, Files on the volume): the Host's own under `host/audit/`, each Plane's under
/// `spaces/<plane_id>/audit/`, as the Host's space registry names the spaces. A record's resource
/// names the Plane that acted, `plane/<plane>/…`, and its trail is kept in that Plane's space; a
/// resource of no space the Host runs is the Host's own. The spaces of a kind the Host runs
/// several Planes of are kept apart, [`FileTrails::apart`]: a resource does not tell them from one
/// another, the plane id a record names does.
#[derive(Debug)]
pub struct FileTrails {
    host: Root,
    /// Each space's trails, by the Plane its resources name, with its plane id.
    spaces: BTreeMap<String, ([u8; 16], Root)>,
    /// The trails of each space of a kind the Host runs several Planes of, by plane id.
    apart: BTreeMap<[u8; 16], Arc<FileTrails>>,
    /// The Plane of each of those spaces, by plane id.
    apart_planes: BTreeMap<[u8; 16], String>,
}

fn absent(error: &StorageError) -> bool {
    matches!(error, StorageError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
}

/// The Plane a resource names, `plane/<plane>/…`.
fn plane_of(resource: &str) -> Option<&str> {
    resource.strip_prefix("plane/")?.split('/').next()
}

impl FileTrails {
    /// The trails of `volume`, as a Host starts on the day file `day`: answers them with the
    /// trails an index names that the volume lacks, by `<class>:<resource>`. A trail an index
    /// names and the volume lacks was deleted whole: it is said now, and kept said, rather than
    /// recreated at sequence 0 as if it never existed (BUG-0156). Every space of the Host's
    /// registry keeps its own trails: the one space of a kind reached by the resources its records
    /// name, each space of a kind the Host runs several Planes of by its plane id.
    pub fn open(volume: &Volume, day: &str) -> Result<(Self, Vec<String>), StorageError> {
        let mut lost = Vec::new();
        let host = Root::open(&volume.host().subdir(DIRECTORY, true)?, day, &mut lost)?;
        let registry = crate::spaces::VolumeSpaces::new(volume);
        let held = crate::spaces::SpaceStore::load(&registry).map_err(StorageError::Corruption)?;
        let held: Vec<&crate::spaces::Space> =
            held.iter().flat_map(crate::spaces::Spaces::iter).collect();
        let mut spaces = BTreeMap::new();
        let mut apart = BTreeMap::new();
        let mut apart_planes = BTreeMap::new();
        for space in &held {
            let kind = space.kind().to_string();
            let Some(plane) = kind.strip_suffix("-plane") else {
                continue;
            };
            let audit = Dir::open(volume.root())?
                .subdir(crate::spaces::DIRECTORY, true)?
                .subdir(&space.plane_id().to_string(), true)?
                .subdir(DIRECTORY, true)?;
            let root = Root::open(&audit, day, &mut lost)?;
            let plane_id = *space.plane_id().as_bytes();
            if held
                .iter()
                .filter(|other| other.kind() == space.kind())
                .count()
                > 1
            {
                apart.insert(
                    plane_id,
                    Arc::new(Self {
                        host: root,
                        spaces: BTreeMap::new(),
                        apart: BTreeMap::new(),
                        apart_planes: BTreeMap::new(),
                    }),
                );
                apart_planes.insert(plane_id, plane.to_owned());
            } else {
                spaces.insert(plane.to_owned(), (plane_id, root));
            }
        }
        Ok((
            Self {
                host,
                spaces,
                apart,
                apart_planes,
            },
            lost,
        ))
    }

    /// The trails a record of `resource` is kept with.
    fn root_of(&self, resource: &str) -> &Root {
        plane_of(resource)
            .and_then(|plane| self.spaces.get(plane))
            .map_or(&self.host, |(_, root)| root)
    }

    /// Holds the trails of `resource`'s space as the creation of one does: what a test takes to
    /// stand where a trail is being created.
    #[cfg(test)]
    pub(crate) fn creating(
        &self,
        resource: &str,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(Class, String), Trail>> {
        self.root_of(resource)
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The directory the trails of `resource` are below: the Host's, or its space's.
    pub fn root(&self, resource: &str) -> &Dir {
        &self.root_of(resource).trails
    }
}

impl Trails for FileTrails {
    fn hold(
        &self,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
        work: &mut dyn FnMut(&mut Trail) -> bool,
    ) -> Result<(), String> {
        let root = self.root_of(resource);
        let mut open = root.open.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (class, resource.to_owned());
        if !open.contains_key(&key) {
            // Its directory, then its name in the index, then, by the caller, its first record:
            // no moment holds a record in a trail the index does not know (BUG-0156), and a
            // start that stopped between the two steps leaves a directory without a record,
            // which the next start names, never a name without its directory, which would be
            // read as a trail deleted whole and stay recorded lost for good.
            let trail = Trail::open(&root.trails, class, resource, retention)
                .map_err(|error| error.to_string())?;
            permguard_host_core::storage::crash::point("audit.trail_created");
            index::record(&root.index, class, resource).map_err(|error| error.to_string())?;
            open.insert(key.clone(), trail);
        }
        let trail = open
            .get_mut(&key)
            .ok_or_else(|| "the trail vanished".to_owned())?;
        if !work(trail) {
            // Reopened at its next use: what a failed append left at the end of the day file
            // is a torn item there, which opening cuts, and the sequence continues from disk.
            open.remove(&key);
        }
        Ok(())
    }

    fn view(&self, class: Class, resource: &str) -> Result<Option<Box<dyn TrailStore>>, String> {
        match trail::directory(&self.root_of(resource).trails, class, resource, false) {
            Ok(dir) => Ok(Some(Box::new(dir))),
            Err(error) if absent(&error) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    fn held(&self) -> Result<Vec<Listed>, String> {
        let mut trails = held_in(None, &self.host)?;
        for (plane_id, root) in self.spaces.values() {
            trails.extend(held_in(Some(*plane_id), root)?);
        }
        Ok(trails)
    }

    fn space_of(&self, resource: &str) -> Option<[u8; 16]> {
        plane_of(resource)
            .and_then(|plane| self.spaces.get(plane))
            .map(|(plane_id, _)| *plane_id)
    }

    fn root_of(&self, plane_id: &[u8; 16]) -> Option<String> {
        self.spaces
            .iter()
            .find(|(_, (held, _))| held == plane_id)
            .map(|(plane, _)| plane.as_str())
            .or_else(|| self.apart_planes.get(plane_id).map(String::as_str))
            .map(|plane| format!("plane/{plane}"))
    }

    fn apart(&self) -> Result<BTreeMap<[u8; 16], Arc<dyn Trails>>, String> {
        Ok(self
            .apart
            .iter()
            .map(|(space, apart)| (*space, Arc::clone(apart) as Arc<dyn Trails>))
            .collect())
    }
}

/// Every trail `root` holds, the trails of the space `space`.
fn held_in(space: Option<[u8; 16]>, root: &Root) -> Result<Vec<Listed>, String> {
    // Listed with no trail being created: a listing never sees a directory before its name.
    let _creating = root.open.lock().unwrap_or_else(PoisonError::into_inner);
    let storage = |error: StorageError| error.to_string();
    let mut trails = Vec::new();
    for class_name in root.trails.subdirs().map_err(storage)? {
        let Some(class) = Class::parse(&class_name) else {
            continue;
        };
        let class_dir = root.trails.subdir(&class_name, false).map_err(storage)?;
        for digest in class_dir.subdirs().map_err(storage)? {
            let resource = class_dir
                .subdir(&digest, false)
                .and_then(|dir| dir.read(trail::META))
                .map_err(|error| error.to_string())
                .and_then(|meta| {
                    // A missing file is said to be missing, never decoded as an empty one
                    // and called corrupt (BUG-0078).
                    let meta = meta.ok_or_else(|| format!("its {} is missing", trail::META))?;
                    record::TrailMeta::decode(&meta).map_err(|error| error.to_string())
                })
                .and_then(|meta| {
                    // A `META.cbor` naming a resource kept elsewhere would open another trail.
                    if trail::resource_digest(&meta.resource) == digest {
                        Ok(meta.resource)
                    } else {
                        Err("its META.cbor names a resource kept under another digest".to_owned())
                    }
                });
            trails.push(Listed {
                class,
                digest,
                space,
                resource,
            });
        }
    }
    Ok(trails)
}

/// The audit engine on the file backend: the trails of a volume under it.
impl Engine {
    /// The engine of the volume `volume` holds, with the process's registry.
    pub fn open(
        volume: &Volume,
        stamp: Stamp,
        time: Arc<TimeGuard>,
        pseudonyms: Option<ResourcePseudonyms>,
    ) -> Result<Self, Refused> {
        Self::open_with(volume, REGISTRY, stamp, time, pseudonyms)
    }

    /// [`Engine::open`] with `registry`: the process's registry and the actions its Planes
    /// register ([`super::registry_with`]).
    pub fn open_with(
        volume: &Volume,
        registry: impl Into<Arc<[ActionSchema]>>,
        stamp: Stamp,
        time: Arc<TimeGuard>,
        pseudonyms: Option<ResourcePseudonyms>,
    ) -> Result<Self, Refused> {
        let engine = Self::with_registry(volume, registry, stamp, time, pseudonyms)?;
        // Every record names the Audit Plane of the platform record the volume holds, an offline
        // command's too (`req1-iam-community.md` Audit Plane, Bound): a trail that named one never
        // names none. None is named while the Host holds no record.
        if let Ok(Some(record)) = crate::platform::PlatformStore::load(
            &crate::platform::VolumePlatform::new(volume.root()),
        ) {
            engine.name_audit_plane(record.audit().identifier.to_string());
        }
        engine.record_lost();
        Ok(engine)
    }

    /// The engine over `registry`: the process's registry and the actions its Planes register
    /// ([`super::registry_with`]), or a test's own.
    pub fn with_registry(
        volume: &Volume,
        registry: impl Into<Arc<[ActionSchema]>>,
        stamp: Stamp,
        time: Arc<TimeGuard>,
        pseudonyms: Option<ResourcePseudonyms>,
    ) -> Result<Self, Refused> {
        Self::with_queue(volume, registry, stamp, time, pseudonyms, ACCESS_QUEUE)
    }

    pub(crate) fn with_queue(
        volume: &Volume,
        registry: impl Into<Arc<[ActionSchema]>>,
        stamp: Stamp,
        time: Arc<TimeGuard>,
        pseudonyms: Option<ResourcePseudonyms>,
        queue: usize,
    ) -> Result<Self, Refused> {
        let (trails, found_lost) = FileTrails::open(volume, &trail::day_name(time.now_secs()))
            .map_err(|error| Refused::Storage(error.to_string()))?;
        let trails = Arc::new(trails);
        let apart = Trails::apart(trails.as_ref()).map_err(Refused::Storage)?;
        #[cfg(test)]
        let files = Some(Arc::clone(&trails));
        #[allow(unused_mut)]
        let mut engine = Self::over_with_queue(
            trails, apart, found_lost, registry, stamp, time, pseudonyms, queue,
        )?;
        #[cfg(test)]
        {
            engine.files = files;
        }
        Ok(engine)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use permguard_core::assurance::AssuranceProfile;

    use super::*;

    /// The file backend passes the contract's suite, each case on a volume of its own.
    #[test]
    fn the_file_backend_keeps_the_contract() {
        let root = std::env::temp_dir().join(format!(
            "permguard-audit-trails-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let made = AtomicUsize::new(0);
        super::super::suite::run(&|| {
            let case = made.fetch_add(1, Ordering::Relaxed);
            let volume = Volume::claim(
                &root.join(format!("volume-{case}")),
                AssuranceProfile::Development,
            )
            .expect("claimed");
            let (trails, lost) = FileTrails::open(&volume, "2026-11-20.cborseq").expect("opens");
            assert!(lost.is_empty());
            Arc::new(trails)
        });
        let _ = std::fs::remove_dir_all(root);
    }
}
