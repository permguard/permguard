// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::str::FromStr as _;

use permguard_authority_contract::permissions::catalog;
use permguard_core::ErrorClass;
use permguard_core::trust::{HostTrust, parse_namespace};
use permguard_core::authz;
use permguard_core::catalog::Selector;
use permguard_core::identifier::{Identifier, Prefix, Reference, Tenant};
use permguard_objects::Digest;
use permguard_objects::manifest::HistoryScope;
use permguard_objects::semver::{Constraint, Version};
use permguard_stream::name::StreamPosition;

// Every short text token a request can carry: a digest, a version or a range, a history scope,
// a stream position, a zone or ledger selector, a resource, a selector or an assignment, a
// workload identifier, a prefix or a reference, a tenant, a fence's state and an exclusion's
// barrier, an identity's identifier or prefix, an Identity Source's state, an infrastructure
// source's kind, the error class an answer names, and a Host's trust and namespace.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = Digest::parse(text);
    let _ = Version::parse(text);
    let _ = Constraint::parse(text);
    let _ = HistoryScope::parse(text);
    let _ = StreamPosition::parse(text);
    let _ = Selector::parse(text);
    let _ = authz::Resource::parse(text);
    let _ = authz::Selector::parse(text);
    let _ = authz::Assignment::parse(text, &catalog().permissions);
    let _ = Identifier::parse(text);
    let _ = Prefix::parse(text);
    let _ = Reference::parse(text);
    let _ = Tenant::parse(text);
    let _ = permguard_core::identifier::AccountId::parse(text);
    let _ = permguard_core::fence::FenceState::parse(text);
    let _ = permguard_core::fence::Barrier::parse(text);
    let _ = permguard_authority_plane::key::Key::parse(text);
    let _ = permguard_authority_contract::published::SourceState::parse(text);
    let _ = permguard_authority_contract::published::SourceKind::parse(text);
    let _ = permguard_authority_contract::published::SourceType::parse(text);
    let _ = ErrorClass::from_str(text);
    let _ = HostTrust::from_str(text);
    let _ = parse_namespace(text);
});
