// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A surface's refusals for want of room, said once when they start and once when they end
//! (req5 P9, [`permguard_core::shedding`]).
//!
//! | Record               | Level  | Says                                                     |
//! | -------------------- | ------ | -------------------------------------------------------- |
//! | `surface.shed`       | `warn` | the surface started refusing, the bound it reached       |
//! | `surface.shed_ended` | `info` | it stopped, with how many it refused and for how long    |

use std::sync::Arc;

use permguard_core::shedding::{Ended, Episode};

/// Counts one request `surface` refused for want of room under `bound`, saying `started` when it
/// opens an episode and the episode's end once the surface is quiet.
pub(crate) fn shed(
    episode: &Arc<Episode>,
    surface: &'static str,
    bound: &'static str,
    started: &'static str,
) {
    // The end is said on a thread of its own: to the subscriber the start was said to.
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    episode.shed(
        || {
            tracing::warn!(
                event.name = "surface.shed",
                component = "transport",
                surface = surface,
                bound = bound,
                "{started}; said again once the surface stops refusing"
            );
        },
        move |ended: Ended| {
            tracing::dispatcher::with_default(&dispatch, || {
                tracing::info!(
                    event.name = "surface.shed_ended",
                    component = "transport",
                    surface = surface,
                    bound = bound,
                    shed = ended.shed,
                    lasted_ms = u64::try_from(ended.lasted.as_millis()).unwrap_or(u64::MAX),
                    "the surface stopped refusing requests"
                );
            });
        },
    );
}
