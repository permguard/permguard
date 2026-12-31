// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The file backends of [`WitnessStore`] and [`SpaceSecrets`].
//!
//! ```text
//! host/state/witness/<reference>/<version>                                       a root's witness
//! host/state/witness/zone-use/<tenant>/<authority>/<zone>/<purpose>/<scope>/<v>  a delivered key's witness
//! spaces/<plane_id>/secrets/tenants/<tenant>/zone-root/<version>                 a tenant's zone root (0600)
//! spaces/<plane_id>/secrets/tenants/<tenant>/zone-use/<authority>/<zone>/<purpose>/<scope>/<version>
//!                                                                                a delivered key (0600)
//! ```
//!
//! Every file is published without replacement: of two that arrive together under one name the
//! filesystem keeps one, and the other reads it.

use std::sync::Arc;

use zeroize::Zeroizing;

use permguard_objects::crypto::kdf::KEY_LEN;

use permguard_core::identifier::{HostId, Tenant, Uuid, ZoneId};

use super::{
    KeyVersion, SecretsError, SpaceSecrets, WitnessStore, Witnesses, ZONE_ROOT, ZONE_USE, ZoneKeys,
    ZonePurpose, ZoneTuple,
};
use crate::spaces::{self, tenants::TENANTS};
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::dir::TEMP_PREFIX;
use permguard_host_core::storage::volume::Volume;
use permguard_host_core::storage::{Dir, StorageError, write};

/// A witness as an export carries it: its path below `host/state/witness/`, and itself.
pub type Witness = (Vec<String>, [u8; 32]);

/// A delivered key as an export carries it: its coordinates, and itself.
pub type Delivered = (ZoneTuple, Zeroizing<[u8; KEY_LEN]>);

/// A zone root as an export carries it: its tenant, its version, and itself.
pub type RootHeld = (Tenant, KeyVersion, Zeroizing<[u8; KEY_LEN]>);

/// The witnesses' directory below `host/state/`.
pub const WITNESS: &str = "witness";

/// The directory `path` names below `dir`, each part created when absent.
fn below(dir: &Dir, path: &[String]) -> Result<Option<Dir>, SecretsError> {
    let mut found: Option<Dir> = None;
    for part in path {
        found = Some(found.as_ref().unwrap_or(dir).subdir(part, true)?);
    }
    Ok(found)
}

/// The subdirectory `name` of `dir`, when it exists.
fn existing(dir: &Dir, name: &str) -> Result<Option<Dir>, SecretsError> {
    if dir.subdirs()?.iter().any(|held| held == name) {
        Ok(Some(dir.subdir(name, false)?))
    } else {
        Ok(None)
    }
}

/// The witnesses of one volume.
#[derive(Debug)]
pub struct FileWitnesses {
    dir: Dir,
}

impl FileWitnesses {
    /// `host/state/witness/` of `volume`, created `0700`.
    pub fn open(volume: &Volume) -> Result<Self, SecretsError> {
        let dir = volume.host().subdir("state", true)?.subdir(WITNESS, true)?;
        dir.sweep_temps()?;
        Ok(Self { dir })
    }
}

impl FileWitnesses {
    /// Every witness held, by its path below `host/state/witness/`: what an import carries to
    /// another backend (iteration 03, WP-27.6).
    ///
    /// A temporary file is an unfinished write and is not carried; any other file that is not a
    /// witness refuses, so nothing the volume holds is dropped unseen.
    pub fn export(&self) -> Result<Vec<Witness>, SecretsError> {
        let mut found = Vec::new();
        witnesses_below(&self.dir, &mut Vec::new(), &mut found)?;
        Ok(found)
    }
}

/// The witnesses below `dir`, whose path is `path`, added to `found`.
fn witnesses_below(
    dir: &Dir,
    path: &mut Vec<String>,
    found: &mut Vec<Witness>,
) -> Result<(), SecretsError> {
    for name in dir.names()? {
        if name.starts_with(TEMP_PREFIX) {
            continue;
        }
        let mut named = path.clone();
        named.push(name.clone());
        let held = dir
            .read(&name)?
            .ok_or_else(|| SecretsError::Storage(format!("the witness {name} vanished")))?;
        let witness: [u8; 32] = held
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::Storage(format!("{} is not a witness", named.join("/"))))?;
        found.push((named, witness));
    }
    for name in dir.subdirs()? {
        let below = dir.subdir(&name, false)?;
        path.push(name);
        witnesses_below(&below, path, found)?;
        path.pop();
    }
    Ok(())
}

impl WitnessStore for FileWitnesses {
    fn first(&self, name: &[String], witness: &[u8; 32]) -> Result<Vec<u8>, SecretsError> {
        let (file, parents) = name
            .split_last()
            .ok_or_else(|| SecretsError::Storage("an empty witness path".to_owned()))?;
        let dir = below(&self.dir, parents)?;
        let dir = dir.as_ref().unwrap_or(&self.dir);
        if let Some(held) = dir.read(file)? {
            return Ok(held);
        }
        // Whatever is there by now is the first: the caller compares.
        write::publish_immutable(dir, file, witness, &|_| true, &|_| true)?;
        dir.read(file)?
            .ok_or_else(|| SecretsError::Storage(format!("the witness {file} vanished")))
    }
}

impl Witnesses {
    /// The witnesses `volume` keeps: the file backend's.
    pub fn open(volume: &Volume) -> Result<Self, SecretsError> {
        Ok(Self::new(Arc::new(FileWitnesses::open(volume)?)))
    }
}

/// The secrets of one space on a volume, `spaces/<plane_id>/secrets/`.
#[derive(Debug)]
pub struct FileSpaceSecrets {
    dir: Dir,
}

impl FileSpaceSecrets {
    /// `spaces/<plane_id>/secrets/` of `volume`, created `0700`.
    pub fn open(volume: &Volume, plane_id: PlaneId) -> Result<Self, SecretsError> {
        let dir = Dir::open(volume.root())?
            .subdir(spaces::DIRECTORY, true)?
            .subdir(&plane_id.to_string(), true)?
            .subdir(spaces::SECRETS, true)?;
        Ok(Self { dir })
    }

    /// Whether the space `plane_id` of `volume` keeps any secret: what reads them, an import, asks
    /// before it opens them, so reading lays out nothing.
    pub fn held(volume: &Volume, plane_id: PlaneId) -> bool {
        volume
            .root()
            .join(spaces::DIRECTORY)
            .join(plane_id.to_string())
            .join(spaces::SECRETS)
            .is_dir()
    }

    /// The directory of `tenant`'s secrets, `tenants/<tenant>/`, when it exists.
    fn tenant(&self, tenant: Tenant) -> Result<Option<Dir>, SecretsError> {
        let Some(tenants) = existing(&self.dir, TENANTS)? else {
            return Ok(None);
        };
        existing(&tenants, &tenant.to_string())
    }

    /// The directory `path` names below `tenant`'s secrets, each part created when absent.
    fn below_tenant(&self, tenant: Tenant, path: &[String]) -> Result<Dir, SecretsError> {
        let mut full = vec![TENANTS.to_owned(), tenant.to_string()];
        full.extend_from_slice(path);
        below(&self.dir, &full)?
            .ok_or_else(|| SecretsError::Storage("a tenant's secrets directory".to_owned()))
    }

    /// The directory of `tuple`'s key, when it exists.
    fn directory(&self, tuple: &ZoneTuple) -> Result<Option<Dir>, SecretsError> {
        let Some(mut dir) = self.tenant(tuple.tenant)? else {
            return Ok(None);
        };
        let path = tuple.path();
        for part in
            std::iter::once(ZONE_USE).chain(path[..path.len() - 1].iter().map(String::as_str))
        {
            match existing(&dir, part)? {
                Some(next) => dir = next,
                None => return Ok(None),
            }
        }
        Ok(Some(dir))
    }

    /// The 256 bits held at `name` in `dir`; `None` when none are. What is there and is not 256
    /// bits is an error, never none.
    fn read(
        dir: &Dir,
        name: &str,
        what: &dyn Fn() -> String,
    ) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        let Some(held) = dir.read(name)? else {
            return Ok(None);
        };
        let held = Zeroizing::new(held);
        let key: [u8; KEY_LEN] = held
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::Storage(format!("{} is not 256 bits", what())))?;
        Ok(Some(Zeroizing::new(key)))
    }

    /// Publishes `secret` at `name` in `dir` unless something is there, and answers what is.
    fn keep_once(
        dir: &Dir,
        name: &str,
        secret: &[u8; KEY_LEN],
        what: &dyn Fn() -> String,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        if let Some(held) = Self::read(dir, name, what)? {
            return Ok(held);
        }
        // Whatever is there by now is the first: the caller compares.
        write::publish_immutable(dir, name, secret, &|_| true, &|_| true)?;
        Self::read(dir, name, what)?
            .ok_or_else(|| SecretsError::Storage(format!("{} vanished", what())))
    }

    /// Every delivered key held, with its coordinates: what an import carries to another backend
    /// (iteration 03, WP-27.6).
    ///
    /// A temporary file is an unfinished write and is not carried; a name that is not a
    /// coordinate refuses, so nothing the volume holds is dropped unseen.
    pub fn export_delivered(&self) -> Result<Vec<Delivered>, SecretsError> {
        let mut found = Vec::new();
        for tenant in self.tenants()? {
            let Some(tenant_dir) = self.tenant(tenant)? else {
                continue;
            };
            let Some(use_dir) = existing(&tenant_dir, ZONE_USE)? else {
                continue;
            };
            delivered_below(&use_dir, tenant, None, &mut found)?;
        }
        Ok(found)
    }

    /// Every zone root held, by its tenant and version: what an import carries to another
    /// backend. A name that is not a version refuses.
    pub fn export_roots(&self) -> Result<Vec<RootHeld>, SecretsError> {
        let mut found = Vec::new();
        for tenant in self.tenants()? {
            let Some(tenant_dir) = self.tenant(tenant)? else {
                continue;
            };
            let Some(roots) = existing(&tenant_dir, ZONE_ROOT)? else {
                continue;
            };
            for name in roots.names()? {
                if name.starts_with(TEMP_PREFIX) {
                    continue;
                }
                let version: KeyVersion = name.parse().map_err(|_| {
                    SecretsError::Storage(format!("{tenant}/{ZONE_ROOT}/{name} is not a root"))
                })?;
                let what = || format!("the zone root of {tenant} at {version}");
                let root = Self::read(&roots, &name, &what)?
                    .ok_or_else(|| SecretsError::Storage(format!("{} vanished", what())))?;
                found.push((tenant, version, root));
            }
        }
        Ok(found)
    }

    /// The tenants the space keeps secrets of; a directory whose name is not a tenant's refuses,
    /// so nothing is dropped unseen.
    fn tenants(&self) -> Result<Vec<Tenant>, SecretsError> {
        let Some(tenants) = existing(&self.dir, TENANTS)? else {
            return Ok(Vec::new());
        };
        tenants
            .subdirs()?
            .into_iter()
            .map(|name| {
                Tenant::parse(&name)
                    .filter(|tenant| tenant.to_string() == name)
                    .ok_or_else(|| {
                        SecretsError::Storage(format!("{TENANTS}/{name} is not a tenant's secrets"))
                    })
            })
            .collect()
    }
}

/// The delivered keys below `dir`, the tenant's `zone-use/`, held for `wanted` when it names an
/// authority, a purpose and a version, added to `found`; a name that is not a coordinate refuses.
fn delivered_below(
    dir: &Dir,
    tenant: Tenant,
    wanted: Option<(&HostId, ZonePurpose, KeyVersion)>,
    found: &mut Vec<Delivered>,
) -> Result<(), SecretsError> {
    let unexpected = |path: &[&str]| {
        SecretsError::Storage(format!(
            "{tenant}/{ZONE_USE}/{} is not a delivered key",
            path.join("/")
        ))
    };
    for authority_name in dir.subdirs()? {
        let authority = HostId::parse_hyphenated(&authority_name)
            .ok_or_else(|| unexpected(&[&authority_name]))?;
        if wanted.is_some_and(|(wanted, ..)| *wanted != authority) {
            continue;
        }
        let authority_dir = dir.subdir(&authority_name, false)?;
        for zone_name in authority_dir.subdirs()? {
            let zone = ZoneId::parse(&zone_name)
                .ok_or_else(|| unexpected(&[&authority_name, &zone_name]))?;
            let zone_dir = authority_dir.subdir(&zone_name, false)?;
            for purpose_name in zone_dir.subdirs()? {
                let purpose = ZonePurpose::parse(&purpose_name)
                    .ok_or_else(|| unexpected(&[&authority_name, &zone_name, &purpose_name]))?;
                if wanted.is_some_and(|(_, wanted, _)| wanted != purpose) {
                    continue;
                }
                let purpose_dir = zone_dir.subdir(&purpose_name, false)?;
                for scope_name in purpose_dir.subdirs()? {
                    let at = [
                        authority_name.as_str(),
                        &zone_name,
                        &purpose_name,
                        &scope_name,
                    ];
                    let scope = Uuid::parse(&scope_name).ok_or_else(|| unexpected(&at))?;
                    let scope_dir = purpose_dir.subdir(&scope_name, false)?;
                    for version_name in scope_dir.names()? {
                        if version_name.starts_with(TEMP_PREFIX) {
                            continue;
                        }
                        let version: KeyVersion = version_name
                            .parse()
                            .map_err(|_| unexpected(&[&at[..], &[&version_name]].concat()))?;
                        if wanted.is_some_and(|(.., wanted)| wanted != version) {
                            continue;
                        }
                        let tuple = ZoneTuple {
                            tenant,
                            authority,
                            zone,
                            purpose,
                            scope,
                            version,
                        };
                        let what = || format!("the delivered key {}", tuple.named());
                        let key = FileSpaceSecrets::read(&scope_dir, &version_name, &what)?
                            .ok_or_else(|| SecretsError::Storage(format!("{} vanished", what())))?;
                        found.push((tuple, key));
                    }
                }
            }
        }
    }
    Ok(())
}

impl SpaceSecrets for FileSpaceSecrets {
    fn root(
        &self,
        tenant: Tenant,
        version: KeyVersion,
    ) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        let Some(tenant_dir) = self.tenant(tenant)? else {
            return Ok(None);
        };
        let Some(roots) = existing(&tenant_dir, ZONE_ROOT)? else {
            return Ok(None);
        };
        Self::read(&roots, &version.to_string(), &|| {
            format!("the zone root of {tenant} at {version}")
        })
    }

    fn keep_root(
        &self,
        tenant: Tenant,
        version: KeyVersion,
        root: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        let roots = self.below_tenant(tenant, &[ZONE_ROOT.to_owned()])?;
        Self::keep_once(&roots, &version.to_string(), root, &|| {
            format!("the zone root of {tenant} at {version}")
        })
    }

    fn keep(
        &self,
        tuple: &ZoneTuple,
        key: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        let path = tuple.path();
        let mut parents = vec![ZONE_USE.to_owned()];
        parents.extend_from_slice(&path[..path.len() - 1]);
        let dir = self.below_tenant(tuple.tenant, &parents)?;
        Self::keep_once(&dir, &tuple.version.to_string(), key, &|| {
            format!("the delivered key {}", tuple.named())
        })
    }

    fn key(&self, tuple: &ZoneTuple) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        let Some(dir) = self.directory(tuple)? else {
            return Ok(None);
        };
        Self::read(&dir, &tuple.version.to_string(), &|| {
            format!("the delivered key {}", tuple.named())
        })
    }

    fn delivered(
        &self,
        authority: &HostId,
        purpose: ZonePurpose,
        version: KeyVersion,
    ) -> Result<Vec<ZoneTuple>, SecretsError> {
        let mut found = Vec::new();
        for tenant in self.tenants()? {
            let Some(tenant_dir) = self.tenant(tenant)? else {
                continue;
            };
            if let Some(use_dir) = existing(&tenant_dir, ZONE_USE)? {
                delivered_below(
                    &use_dir,
                    tenant,
                    Some((authority, purpose, version)),
                    &mut found,
                )?;
            }
        }
        Ok(found.into_iter().map(|(tuple, _)| tuple).collect())
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<bool, SecretsError> {
        let Some(tenants) = existing(&self.dir, TENANTS)? else {
            return Ok(false);
        };
        Ok(tenants.remove_tree(&tenant.to_string())?)
    }

    fn remove_every_tenant(&self) -> Result<bool, SecretsError> {
        Ok(self.dir.remove_tree(TENANTS)?)
    }
}

impl ZoneKeys {
    /// The zone keys delivered to the space `plane_id` of `volume`, with the volume's witnesses:
    /// the file backend's.
    pub fn open(volume: &Volume, plane_id: PlaneId) -> Result<Self, SecretsError> {
        Ok(Self::new(
            Arc::new(FileSpaceSecrets::open(volume, plane_id)?),
            Witnesses::new(Arc::new(FileWitnesses::open(volume)?)),
        ))
    }
}

impl From<StorageError> for SecretsError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error.to_string())
    }
}
