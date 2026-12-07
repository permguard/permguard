// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The planes' setting keys, sections and TLS material, as `permguard_core::planes::settings`
//! declares them (the crate boundaries refactoring, RD-1: configuration is not the server's), and
//! the two questions only the server can answer, which settings and sections the planes it
//! composes declare.

use std::sync::Arc;

pub use permguard_core::planes::settings::*;

use super::{PlaneModule, PlaneService};

pub(crate) fn declared_settings_for(planes: &[PlaneService]) -> Vec<&'static str> {
    let mut settings = vec![SETTING_RUNTIME_PLANES, SETTING_RUNTIME_OPTIONAL_PLANES];
    settings.extend(AUTHORITY_SETTINGS);

    for (section, _) in sections_of(planes) {
        settings.extend(section.keys.settings());
    }

    settings
}

/// Every section the registered planes read, once each, beside the module that reads it: each
/// module names its own (HX-2), and the first plane to name a section owns it.
pub(crate) fn sections_of(planes: &[PlaneService]) -> Vec<(PlaneSection, Arc<dyn PlaneModule>)> {
    let mut sections: Vec<(PlaneSection, Arc<dyn PlaneModule>)> = Vec::new();

    for plane in planes {
        let module = plane.module();
        let Some(section) = module.section() else {
            continue;
        };
        if sections.iter().all(|(held, _)| held.name != section.name) {
            sections.push((section, module));
        }
    }

    sections
}
