// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A decision or an event a read holds at more than one place (BUG-0408).
//!
//! Releases 0.1.34 to 0.1.39 carried a run's records into the run a membership fenced without
//! naming the original: the copy differs from it only by its run, sequence and predecessor. That
//! is no proof of a copy — a decision's `id` is kept when a temporal occurrence is decided again,
//! and a record's times are to the second — so nothing is dropped: each record held at more than
//! one place, identical but for that place, is named with every place it is held at, and the
//! verification still holds, each record being proven by its own batch.

use std::collections::BTreeMap;

use serde_json::Value;

/// Where a record is held: its producer and run, as 32 lowercase hex digits, and its sequence.
type Place = (String, String, u64);

/// Each record of `records` named by `name` (a decision's `id`, an event's `event_id`) held at
/// more than one place, identical but for its run, sequence, predecessor and `carried_from`, the
/// members of the object at `stream` naming its producer and run: one line each, with every place
/// it is held at, in the order the records came. A record without `name`, a marker, is not
/// compared: two markers written in one second under the same keys are alike.
pub(crate) fn duplicated(
    records: &[Value],
    stream: &[&str],
    name: &str,
    noun: &str,
) -> Vec<String> {
    let place = |record: &Value| -> Option<Place> {
        let held = stream
            .iter()
            .try_fold(record, |value, member| value.get(member))?;
        Some((
            plain(held.get("id")?.as_str()?),
            plain(held.get("instance")?.as_str()?),
            record.get("seq")?.as_u64()?,
        ))
    };
    // Only a name held more than once is compared, so an archive costs what its repeats do.
    let mut named: BTreeMap<(String, &str), usize> = BTreeMap::new();
    for record in records {
        if let (Some((producer, _, _)), Some(id)) =
            (place(record), record.get(name).and_then(Value::as_str))
        {
            *named.entry((producer, id)).or_default() += 1;
        }
    }
    // By content without the place, which keeps the producer: the places each is held at, first
    // seen first.
    let mut held: Vec<(&str, Vec<Place>)> = Vec::new();
    let mut by_content: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    for record in records {
        let (Some((producer, run, seq)), Some(id)) =
            (place(record), record.get(name).and_then(Value::as_str))
        else {
            continue;
        };
        if named
            .get(&(producer.clone(), id))
            .is_none_or(|count| *count < 2)
        {
            continue;
        }
        let Some(content) = without_place(record, stream) else {
            continue;
        };
        let at = (producer, run, seq);
        match by_content.get(&content) {
            Some(&index) => {
                let places = &mut held[index].1;
                // The same place twice is the refusal of a record that appears twice, not this.
                if !places.contains(&at) {
                    places.push(at);
                }
            }
            None => {
                by_content.insert(content, held.len());
                held.push((id, vec![at]));
            }
        }
    }
    held.into_iter()
        .filter(|(_, places)| places.len() > 1)
        .map(|(id, places)| {
            let places: Vec<String> = places
                .iter()
                .map(|(producer, run, seq)| format!("`{producer}/{run}` seq {seq}"))
                .collect();
            format!(
                "{noun} `{id}` is held at {} places, identical but for its run, sequence and \
                 predecessor: {}; a carried copy or a second recording, each proven by its own \
                 batch",
                places.len(),
                places.join(", ")
            )
        })
        .collect()
}

/// The canonical bytes of `record` without its place: its run and `carried_from` under `stream`,
/// its sequence and its predecessor. `None` when it does not canonicalise.
fn without_place(record: &Value, stream: &[&str]) -> Option<Vec<u8>> {
    let mut content = record.clone();
    let object = content.as_object_mut()?;
    object.remove("seq");
    object.remove("prev");
    let held = stream
        .iter()
        .try_fold(&mut content, |value, member| value.get_mut(member))?
        .as_object_mut()?;
    held.remove("instance");
    held.remove("carried_from");
    permguard_stream::jcs::canonicalize(&content).ok()
}

/// An id as 32 lowercase hex digits, whichever spelling it came in.
fn plain(id: &str) -> String {
    id.replace('-', "").to_ascii_lowercase()
}
