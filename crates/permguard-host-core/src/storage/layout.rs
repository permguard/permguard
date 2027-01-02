// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The layout version of each subsystem a volume lays out (WP-1.9).
//!
//! A subsystem laid out through the storage library keeps a manifest,
//! `host/layout/<subsystem>/MANIFEST`, naming the layout version it was laid out at. A build
//! declares the subsystems it knows and the version it reads of each; a volume laying out another
//! subsystem, or one at another version, is refused before anything is opened, so a build never
//! half-reads a layout it does not understand.
//!
//! Nothing converts a layout: this release is a first setup and reads nothing of before
//! (`req1-iam-community.md` A structural change). A release that changes a layout brings its own
//! migration with it.

use std::fmt;

use permguard_objects::cbor::{self, Value};

use super::dir::Dir;
use super::format::VIEW;
use super::volume::Volume;
use super::write::{read_view, replace_view};
use super::{Result, StorageError};

/// The directory below `host/` holding one subdirectory per subsystem.
pub const LAYOUT: &str = "layout";
/// The view naming a subsystem's layout version.
pub const MANIFEST: &str = "MANIFEST";
/// The most bytes a `MANIFEST` takes.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;

/// `host/layout/<subsystem>/MANIFEST`: the layout version a subsystem was laid out at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutManifest {
    pub subsystem: String,
    pub version: u16,
    /// Seconds since the epoch, when the subsystem was laid out.
    pub declared_at: u64,
}

/// A subsystem's layout on a held volume.
pub struct Layout {
    subsystem: String,
    dir: Dir,
}

impl Layout {
    /// Opens the layout of `subsystem` on `volume`, creating its directory.
    pub fn open(volume: &Volume, subsystem: &str) -> Result<Self> {
        Self::in_host(volume.host(), subsystem)
    }

    /// Opens the layout of `subsystem` on the volume at `root`, which this process claimed,
    /// creating its directory.
    pub fn at(root: &std::path::Path, subsystem: &str) -> Result<Self> {
        Self::in_host(
            &Dir::open(root)?.subdir(super::volume::HOST, false)?,
            subsystem,
        )
    }

    fn in_host(host: &Dir, subsystem: &str) -> Result<Self> {
        if subsystem.is_empty()
            || !subsystem
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'-')
        {
            return Err(StorageError::Name(subsystem.to_owned()));
        }
        let dir = host.subdir(LAYOUT, true)?.subdir(subsystem, true)?;
        // A temporary a crashed manifest replacement left is never a manifest.
        dir.sweep_temps()?;
        Ok(Self {
            subsystem: subsystem.to_owned(),
            dir,
        })
    }

    /// The manifest, or `None` when the subsystem was never laid out.
    pub fn manifest(&self) -> Result<Option<LayoutManifest>> {
        read_view(&self.dir, MANIFEST, VIEW)?
            .map(|body| {
                LayoutManifest::decode(&body).map_err(|e| {
                    StorageError::Corruption(format!(
                        "{} does not read as a layout manifest: {e}",
                        self.dir.child_path(MANIFEST).display()
                    ))
                })
            })
            .transpose()
    }

    /// Lays the subsystem out at `version`. A subsystem already laid out is left as it is: the
    /// start refuses it when this build does not read its version ([`check_servable`]).
    pub fn declare(&self, version: u16, now: u64) -> Result<LayoutManifest> {
        if let Some(manifest) = self.manifest()? {
            return Ok(manifest);
        }
        let manifest = LayoutManifest {
            subsystem: self.subsystem.clone(),
            version,
            declared_at: now,
        };
        replace_view(&self.dir, MANIFEST, VIEW, &manifest.encode()?)?;
        Ok(manifest)
    }
}

/// Every subsystem laid out on `volume`, by name.
pub fn manifests(volume: &Volume) -> Result<Vec<LayoutManifest>> {
    // Reading creates nothing: a volume that lays nothing out stays as it is.
    let layout = match volume.host().subdir(LAYOUT, false) {
        Ok(layout) => layout,
        Err(StorageError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let mut all = Vec::new();
    for name in layout.subdirs()? {
        if let Some(manifest) = Layout::open(volume, &name)?.manifest()? {
            all.push(manifest);
        }
    }
    all.sort_by(|a, b| a.subsystem.cmp(&b.subsystem));
    Ok(all)
}

/// Takes the layout of `subsystem` off the volume at `root`, which this process claimed: what
/// removing the last space that used it does, so the next start finds no layout of a Plane the Host
/// runs no more. Answers whether there was one.
pub fn retire(root: &std::path::Path, subsystem: &str) -> Result<bool> {
    let host = Dir::open(root)?.subdir(super::volume::HOST, false)?;
    match host.subdir(LAYOUT, false) {
        Ok(layout) => layout.remove_tree(subsystem),
        Err(StorageError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// Refuses a volume a server may not serve: a subsystem laid out at a version this build does not
/// read, or a subsystem this build does not know. `declared` names every subsystem the build lays
/// out and the one version it reads of each.
pub fn check_servable(volume: &Volume, declared: &[(&str, u16)]) -> Result<()> {
    for manifest in manifests(volume)? {
        let name = manifest.subsystem.as_str();
        let Some((_, reads)) = declared.iter().find(|(known, _)| *known == name) else {
            return Err(StorageError::Unsupported(format!(
                "the volume lays out {name}, which this build does not know: a build cannot serve \
                 a volume with a layout it does not understand"
            )));
        };
        if manifest.version != *reads {
            return Err(StorageError::Unsupported(format!(
                "{name} is laid out by version {}; this build reads version {reads}",
                manifest.version
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The manifest: deterministic CBOR with integer labels, registered in `contracts/cbor/layout.json`.

/// Why a manifest did not read or write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    /// The manifest's bytes, and the most it takes.
    TooLarge(usize, usize),
    Cbor(String),
    Malformed(String),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(bytes, limit) => {
                write!(f, "{bytes} bytes; a layout manifest takes up to {limit}")
            }
            Self::Cbor(detail) => write!(f, "not canonical CBOR: {detail}"),
            Self::Malformed(detail) => write!(f, "not a layout manifest: {detail}"),
        }
    }
}

impl std::error::Error for RecordError {}

impl From<RecordError> for StorageError {
    fn from(error: RecordError) -> Self {
        StorageError::Corruption(error.to_string())
    }
}

impl LayoutManifest {
    /// The canonical bytes.
    pub fn encode(&self) -> std::result::Result<Vec<u8>, RecordError> {
        let declared_at = i64::try_from(self.declared_at).map_err(|_| {
            RecordError::Malformed("an integer beyond the signed 64-bit range".to_owned())
        })?;
        let value = Value::Map(vec![
            (Value::Int(1), Value::Text(self.subsystem.clone())),
            (Value::Int(2), Value::Int(i64::from(self.version))),
            (Value::Int(3), Value::Int(declared_at)),
        ]);
        let bytes = cbor::encode(&value).map_err(|e| RecordError::Cbor(e.to_string()))?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(RecordError::TooLarge(bytes.len(), MAX_RECORD_BYTES));
        }
        Ok(bytes)
    }

    /// Reads the canonical bytes, refusing an unknown label, a missing one or a value of another
    /// type.
    pub fn decode(bytes: &[u8]) -> std::result::Result<Self, RecordError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(RecordError::TooLarge(bytes.len(), MAX_RECORD_BYTES));
        }
        let value = cbor::decode_canonical(bytes).map_err(|e| RecordError::Cbor(e.to_string()))?;
        let Value::Map(pairs) = value else {
            return Err(RecordError::Malformed("the root is a map".to_owned()));
        };
        let (mut subsystem, mut version, mut declared_at) = (None, None, None);
        for (key, value) in pairs {
            match (key, value) {
                (Value::Int(1), Value::Text(text)) => subsystem = Some(text),
                (Value::Int(2), Value::Int(number)) => {
                    version = Some(u16::try_from(number).map_err(|_| {
                        RecordError::Malformed("label 2 is a layout version".to_owned())
                    })?);
                }
                (Value::Int(3), Value::Int(number)) => {
                    declared_at = Some(u64::try_from(number).map_err(|_| {
                        RecordError::Malformed("label 3 is an unsigned integer".to_owned())
                    })?);
                }
                (Value::Int(label @ 1..=3), _) => {
                    return Err(RecordError::Malformed(format!(
                        "label {label} is of another type"
                    )));
                }
                (Value::Int(label), _) => {
                    return Err(RecordError::Malformed(format!("unknown label {label}")));
                }
                _ => return Err(RecordError::Malformed("labels are integers".to_owned())),
            }
        }
        let required = |label: i64| RecordError::Malformed(format!("label {label} is required"));
        Ok(Self {
            subsystem: subsystem.ok_or_else(|| required(1))?,
            version: version.ok_or_else(|| required(2))?,
            declared_at: declared_at.ok_or_else(|| required(3))?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::assurance::AssuranceProfile;

    const NOW: u64 = 1_800_000_000;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "permguard-host-layout-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    /// A subsystem is laid out once: declaring it again keeps the version it was laid out at.
    #[test]
    fn a_subsystem_is_laid_out_once_at_its_version() {
        let root = scratch("once");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let layout = Layout::open(&volume, "notes").expect("opens");
        assert_eq!(layout.manifest().expect("read"), None);
        let declared = layout.declare(1, NOW).expect("declared");
        assert_eq!(declared.version, 1);
        assert_eq!(layout.declare(2, NOW + 1).expect("kept"), declared);
        assert_eq!(
            Layout::open(&volume, "notes")
                .expect("opens")
                .manifest()
                .expect("read"),
            Some(declared.clone())
        );
        assert_eq!(manifests(&volume).expect("read"), vec![declared]);
        assert!(matches!(
            Layout::open(&volume, "Notes"),
            Err(StorageError::Name(_))
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    /// The start's check: a subsystem this build does not know, or one laid out at a version it
    /// does not read, is refused, saying which.
    #[test]
    fn a_server_is_refused_an_unknown_subsystem_and_an_unread_version() {
        let root = scratch("servable");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        Layout::open(&volume, "notes")
            .expect("opens")
            .declare(2, NOW)
            .expect("declared");
        check_servable(&volume, &[("notes", 2)]).expect("the version this build reads");
        let unknown = check_servable(&volume, &[]).expect_err("an unknown subsystem");
        assert!(
            matches!(&unknown, StorageError::Unsupported(said) if said.contains("does not know")),
            "{unknown}"
        );
        let unread = check_servable(&volume, &[("notes", 1)]).expect_err("an unread version");
        assert!(
            matches!(&unread, StorageError::Unsupported(said)
                if said.contains("laid out by version 2; this build reads version 1")),
            "{unread}"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    /// Reading the layouts of a volume that has none creates nothing on it.
    #[test]
    fn reading_the_layouts_of_a_volume_with_none_creates_nothing() {
        let root = scratch("untouched");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        assert!(manifests(&volume).expect("read").is_empty());
        check_servable(&volume, &[]).expect("nothing laid out serves");
        assert!(!root.join("host/layout").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn the_manifest_round_trips_and_refuses_an_unknown_label_or_a_missing_one() {
        let manifest = LayoutManifest {
            subsystem: "notes".to_owned(),
            version: 2,
            declared_at: NOW,
        };
        let bytes = manifest.encode().expect("encodes");
        assert_eq!(LayoutManifest::decode(&bytes).expect("decodes"), manifest);
        let Value::Map(pairs) = cbor::decode_canonical(&bytes).expect("cbor") else {
            unreachable!("a manifest is a map")
        };
        let mut extra = pairs.clone();
        extra.push((Value::Int(4), Value::Int(1)));
        let extra = cbor::encode(&Value::Map(extra)).expect("encodes");
        assert!(LayoutManifest::decode(&extra).is_err());
        let missing = cbor::encode(&Value::Map(pairs[..2].to_vec())).expect("encodes");
        assert!(LayoutManifest::decode(&missing).is_err());
        let beyond = LayoutManifest::decode(
            &cbor::encode(&Value::Map(vec![
                (Value::Int(1), Value::Text("notes".to_owned())),
                (Value::Int(2), Value::Int(65_536)),
                (Value::Int(3), Value::Int(1)),
            ]))
            .expect("encodes"),
        );
        assert!(beyond.is_err());
    }
}
