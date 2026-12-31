// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trails of a Host kept in memory, which count what is read of them: a test bounds the bytes a
//! reading takes, whatever the allocator does.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::audit::Class;
use crate::audit::store::{Listed, Trails};
use crate::audit::trail::{self, Place, State, Trail, TrailStore};
use permguard_host_core::storage::{Result as StorageResult, StorageError};

pub(super) fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One trail kept in memory.
#[derive(Default)]
pub(super) struct Files {
    pub(super) days: BTreeMap<String, Vec<u8>>,
    checkpoints: BTreeMap<String, Vec<u8>>,
    anchor: Option<Vec<u8>>,
}

/// What is read of the trails.
#[derive(Default)]
pub(super) struct Read {
    /// The bytes of the day files.
    pub(super) bytes: AtomicU64,
    /// The checkpoint envelopes.
    pub(super) envelopes: AtomicU64,
}

/// A handle on one trail kept in memory.
#[derive(Clone)]
pub(super) struct InMemory {
    pub(super) files: Arc<Mutex<Files>>,
    read: Arc<Read>,
}

impl InMemory {
    fn counted(&self, bytes: Vec<u8>) -> Vec<u8> {
        self.read
            .bytes
            .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        bytes
    }
}

impl TrailStore for InMemory {
    fn place(&self, name: &str) -> String {
        format!("memory/{name}")
    }

    fn prepare(&self, _meta: &[u8]) -> StorageResult<()> {
        Ok(())
    }

    fn days(&self) -> StorageResult<Vec<String>> {
        Ok(held(&self.files).days.keys().cloned().collect())
    }

    fn day(&self, name: &str) -> StorageResult<Vec<u8>> {
        let bytes = held(&self.files).days.get(name).cloned();
        Ok(self.counted(bytes.unwrap_or_default()))
    }

    fn day_from(&self, name: &str, from: Place, most: usize) -> StorageResult<Vec<u8>> {
        let files = held(&self.files);
        let day = files.days.get(name).map_or(&[][..], Vec::as_slice);
        let start = usize::try_from(from.offset).expect("a day in memory");
        let bytes = day
            .get(start..)
            .map(|rest| rest[..rest.len().min(most)].to_vec());
        Ok(self.counted(bytes.unwrap_or_default()))
    }

    fn append(&self, name: &str, _seq: u64, record: &[u8]) -> StorageResult<()> {
        held(&self.files)
            .days
            .entry(name.to_owned())
            .or_default()
            .extend_from_slice(record);
        Ok(())
    }

    fn cut(&self, name: &str, to: u64) -> StorageResult<()> {
        if let Some(day) = held(&self.files).days.get_mut(name) {
            day.truncate(usize::try_from(to).expect("a day in memory"));
        }
        Ok(())
    }

    fn remove_day(&self, name: &str) -> StorageResult<()> {
        held(&self.files).days.remove(name);
        Ok(())
    }

    fn checkpoint_names(&self) -> StorageResult<Vec<String>> {
        Ok(held(&self.files).checkpoints.keys().cloned().collect())
    }

    fn checkpoint(&self, name: &str) -> StorageResult<Option<Vec<u8>>> {
        self.read.envelopes.fetch_add(1, Ordering::SeqCst);
        Ok(held(&self.files).checkpoints.get(name).cloned())
    }

    fn publish_checkpoint(&self, name: &str, envelope: &[u8]) -> StorageResult<()> {
        let mut files = held(&self.files);
        let kept = files
            .checkpoints
            .entry(name.to_owned())
            .or_insert_with(|| envelope.to_vec());
        if kept == envelope {
            Ok(())
        } else {
            Err(StorageError::Corruption(format!(
                "{name} already holds another envelope"
            )))
        }
    }

    fn anchor(&self) -> StorageResult<Option<Vec<u8>>> {
        Ok(held(&self.files).anchor.clone())
    }

    fn replace_anchor(&self, anchor: &[u8]) -> StorageResult<()> {
        held(&self.files).anchor = Some(anchor.to_vec());
        Ok(())
    }
}

/// A trail kept in memory, and where it continues.
struct Kept {
    trail: InMemory,
    state: State,
}

/// The trails of a Host in memory, every one the Host's own.
#[derive(Default)]
pub(super) struct Memory {
    trails: Mutex<BTreeMap<(Class, String), Kept>>,
    pub(super) read: Arc<Read>,
}

impl Memory {
    pub(super) fn trail(&self, class: Class, resource: &str) -> InMemory {
        held(&self.trails)
            .get(&(class, resource.to_owned()))
            .expect("the trail is held")
            .trail
            .clone()
    }
}

impl Trails for Memory {
    fn hold(
        &self,
        class: Class,
        resource: &str,
        retention: Option<Duration>,
        work: &mut dyn FnMut(&mut Trail) -> bool,
    ) -> Result<(), String> {
        let mut trails = held(&self.trails);
        let kept = trails
            .entry((class, resource.to_owned()))
            .or_insert_with(|| Kept {
                trail: InMemory {
                    files: Arc::default(),
                    read: Arc::clone(&self.read),
                },
                state: State::new(),
            });
        let mut trail = Trail::resume(
            Box::new(kept.trail.clone()),
            class,
            resource,
            retention,
            kept.state.clone(),
        );
        if work(&mut trail) {
            kept.state = trail.state();
        }
        Ok(())
    }

    fn view(&self, class: Class, resource: &str) -> Result<Option<Box<dyn TrailStore>>, String> {
        Ok(held(&self.trails)
            .get(&(class, resource.to_owned()))
            .map(|kept| Box::new(kept.trail.clone()) as Box<dyn TrailStore>))
    }

    fn held(&self) -> Result<Vec<Listed>, String> {
        Ok(held(&self.trails)
            .keys()
            .map(|(class, resource)| Listed {
                class: *class,
                digest: trail::resource_digest(resource),
                space: None,
                resource: Ok(resource.clone()),
            })
            .collect())
    }
}
