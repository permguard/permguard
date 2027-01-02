// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The hints of a task and where they reach its watches: a hint says that what a resource holds
//! moved. It carries no policy and grants nothing, so the member runs its ordinary round.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use permguard_core::authz::{Resource, Selector};
use permguard_host_core::manifest::TaskType;

/// The most keys a watch tracks (WP-4.4, owner decision).
pub const MAX_WATCH_KEYS: usize = 1024;

/// One hint of a watch: a key advanced to `head` at `counter`; it grants nothing (WP-4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchHint {
    pub key: String,
    pub head: String,
    pub counter: u64,
}

#[derive(Debug, Default)]
struct Pending {
    /// The counter the member holds, or was last sent, per key.
    known: BTreeMap<String, u64>,
    /// What is queued, per key: the newest head and counter.
    queued: BTreeMap<String, (String, u64)>,
    overflowed: bool,
}

/// One watch's queue, as the hub delivers to it.
pub struct Queue {
    task_type: TaskType,
    selector: Selector,
    resource: Resource,
    pending: Mutex<Pending>,
    wake: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue")
            .field("task_type", &self.task_type)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

impl Queue {
    fn covers(&self, task_type: TaskType, resource: &Resource) -> bool {
        task_type == self.task_type
            && self.selector.contains(resource)
            && Selector::under(self.resource.clone()).contains(resource)
    }

    fn offer(&self, hint: &WatchHint) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending
            .known
            .get(&hint.key)
            .is_some_and(|known| *known >= hint.counter)
            || pending
                .queued
                .get(&hint.key)
                .is_some_and(|(_, queued)| *queued >= hint.counter)
        {
            return;
        }
        if !pending.queued.contains_key(&hint.key) && pending.queued.len() >= MAX_WATCH_KEYS {
            pending.overflowed = true;
        } else {
            pending
                .queued
                .insert(hint.key.clone(), (hint.head.clone(), hint.counter));
        }
        drop(pending);
        if let Some(wake) = self
            .wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            wake();
        }
    }

    /// Calls `wake` each time a hint is queued.
    pub(crate) fn on_hint(&self, wake: Box<dyn Fn() + Send + Sync>) {
        *self.wake.lock().unwrap_or_else(PoisonError::into_inner) = Some(wake);
    }

    /// Takes what is queued; `None` once the queue overflowed.
    #[doc(hidden)]
    pub fn take(&self) -> Option<Vec<WatchHint>> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.overflowed {
            return None;
        }
        let queued = std::mem::take(&mut pending.queued);
        let hints: Vec<WatchHint> = queued
            .into_iter()
            .map(|(key, (head, counter))| WatchHint { key, head, counter })
            .collect();
        for hint in &hints {
            pending.known.insert(hint.key.clone(), hint.counter);
        }
        // What the watch remembers is bounded as its queue is: past it, the member runs an
        // ordinary round.
        if pending.known.len() > MAX_WATCH_KEYS {
            pending.overflowed = true;
        }
        Some(hints)
    }
}

/// Where a hint published on one instance reaches the watches held on the others (iteration 03,
/// WP-28.4, decision E9): every instance that shares the memberships hears what every other
/// publishes. A hint carries no policy and grants nothing, so one heard twice, or not at all when
/// a connection drops, costs a member at most its ordinary round. A Host whose backend gives none
/// starts all the same: a hint then reaches the watches of its own instance alone.
pub trait Relay: Send + Sync {
    /// Tells the other instances of `hint`, about `resource`, for the watches of `task_type`.
    fn send(&self, task_type: TaskType, resource: &Resource, hint: &WatchHint);

    /// Delivers to `hub` what the other instances send, until the answer is dropped.
    fn listen(&self, hub: Weak<Hub>) -> Box<dyn std::any::Any + Send + Sync>;
}

/// The relay a composition hands the Host, as a backend's handle.
#[derive(Clone)]
pub struct Relayed(pub Arc<dyn Relay>);

impl std::fmt::Debug for Relayed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relayed").finish_non_exhaustive()
    }
}

/// Where handlers publish hints, and where watches are registered.
#[derive(Default)]
pub struct Hub {
    queues: Mutex<Vec<Weak<Queue>>>,
    /// The other instances, on a backend they share.
    relay: std::sync::RwLock<Option<Arc<dyn Relay>>>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub").finish_non_exhaustive()
    }
}

impl Hub {
    /// Publishes to the other instances too, through `relay`.
    pub fn relay_to(&self, relay: Arc<dyn Relay>) {
        *self.relay.write().unwrap_or_else(PoisonError::into_inner) = Some(relay);
    }

    /// Offers `hint`, about `resource`, to every live watch of `task_type` covering it, on this
    /// instance and, through the relay, on the others.
    pub fn publish(&self, task_type: TaskType, resource: &Resource, hint: &WatchHint) {
        self.deliver(task_type, resource, hint);
        if let Some(relay) = self
            .relay
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            relay.send(task_type, resource, hint);
        }
    }

    /// Offers `hint` to the watches of this instance alone: what another instance published.
    pub fn deliver(&self, task_type: TaskType, resource: &Resource, hint: &WatchHint) {
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        queues.retain(|queue| queue.strong_count() > 0);
        for queue in queues.iter().filter_map(Weak::upgrade) {
            if queue.covers(task_type, resource) {
                queue.offer(hint);
            }
        }
    }

    /// Registers a watch of `task_type` over `selector` and `resource`, from `positions`, the
    /// counter the member holds per key.
    #[doc(hidden)]
    pub fn subscribe(
        &self,
        task_type: TaskType,
        selector: Selector,
        resource: Resource,
        positions: &[(String, u64)],
    ) -> Arc<Queue> {
        let queue = Arc::new(Queue {
            task_type,
            selector,
            resource,
            pending: Mutex::new(Pending {
                known: positions.iter().cloned().collect(),
                ..Pending::default()
            }),
            wake: Mutex::new(None),
        });
        let mut queues = self.queues.lock().unwrap_or_else(PoisonError::into_inner);
        queues.retain(|held| held.strong_count() > 0);
        queues.push(Arc::downgrade(&queue));
        queue
    }

    /// How many watches are live, for the tests.
    pub fn live(&self) -> usize {
        self.queues
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|queue| queue.strong_count() > 0)
            .count()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::tasks::testing::PULL;

    /// What a relay was asked to send.
    #[derive(Default)]
    struct Recorded(Mutex<Vec<(TaskType, String, WatchHint)>>);

    impl Relay for Recorded {
        fn send(&self, task_type: TaskType, resource: &Resource, hint: &WatchHint) {
            self.0
                .lock()
                .expect("held")
                .push((task_type, resource.to_string(), hint.clone()));
        }

        fn listen(&self, _hub: Weak<Hub>) -> Box<dyn std::any::Any + Send + Sync> {
            Box::new(())
        }
    }

    /// A hint published here is sent to the other instances once; one another instance sent is
    /// delivered here alone, never sent back (WP-28.4).
    #[test]
    fn a_published_hint_is_relayed_and_a_delivered_one_is_not() {
        let hub = Hub::default();
        let relay = Arc::new(Recorded::default());
        hub.relay_to(Arc::clone(&relay) as Arc<dyn Relay>);
        let resource = Resource::parse("plane/control/tenant/platform/profile/native/zone/z1")
            .expect("a resource");
        let hint = WatchHint {
            key: "ledger/l1".to_owned(),
            head: "sha256:ab".to_owned(),
            counter: 3,
        };
        hub.publish(PULL.task_type, &resource, &hint);
        hub.deliver(PULL.task_type, &resource, &hint);
        let sent = relay.0.lock().expect("held");
        assert_eq!(*sent, vec![(PULL.task_type, resource.to_string(), hint)]);
    }
}
