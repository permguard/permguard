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
use permguard_core::identifier::{
    self, AccountId, Expected, HostId, Kind, LedgerId, Name, ObjectKind, Org, Partition, PermguardId,
    PermguardIdPrefix, Reference, Segment, Tenant, Uuid, ZoneId,
};
use permguard_host_core::ids::PlaneId;
use permguard_objects::Digest;
use permguard_objects::manifest::HistoryScope;
use permguard_objects::semver::{Constraint, Version};
use permguard_stream::name::StreamPosition;

// Every short text token a request can carry: a digest, a version or a range, a history scope,
// a stream position, a zone or ledger selector, a resource, a selector or an assignment, a
// Permguard ID, its SPIFFE ID, a prefix, a reference, a name and each part of an identifier, a
// Host's id in its two spellings, a run's in hexadecimal, the id of a zone, a ledger or a space, a
// tenant, a fence's state and an exclusion's barrier, an identity's identifier or prefix, an
// Identity Source's state, an infrastructure source's kind, the error class an answer names, and a
// Host's trust and namespace.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = Digest::parse(text);
    let _ = Version::parse(text);
    let _ = Constraint::parse(text);
    let _ = HistoryScope::parse(text);
    let _ = StreamPosition::parse(text);
    let _: Selector<ZoneId> = Selector::parse(text);
    let _: Selector<LedgerId> = Selector::parse(text);
    let _ = authz::Resource::parse(text);
    let _ = authz::Selector::parse(text);
    let _ = authz::Assignment::parse(text, &catalog().permissions);
    let _ = PermguardId::parse(text);
    let _ = PermguardId::from_str(text);
    let _ = PermguardId::parse_leading(text, Expected::Reference);
    let _ = PermguardId::from_spiffe(text);
    let _ = PermguardIdPrefix::parse(text);
    let _ = PermguardIdPrefix::from_str(text);
    let _ = Reference::parse(text);
    let _ = Name::parse(text);
    let _ = Name::from_str(text);
    let _ = Tenant::parse(text);
    let _ = AccountId::parse(text);
    let _ = Kind::parse(text);
    let _ = ObjectKind::parse(text);
    let _ = Org::parse(text);
    let _ = Partition::parse(text);
    let _ = Segment::parse(text);
    let _ = Uuid::parse(text);
    let _ = HostId::parse_hyphenated(text);
    let _ = HostId::parse_hex(text);
    let _ = identifier::read_hex(text);
    let _ = ZoneId::parse(text);
    let _ = LedgerId::parse(text);
    let _ = PlaneId::parse(text);
    let _ = permguard_core::fence::FenceState::parse(text);
    let _ = permguard_core::fence::Barrier::parse(text);
    let _ = permguard_authority_plane::subject::Subject::parse(text);
    let _ = permguard_authority_contract::published::SourceState::parse(text);
    let _ = permguard_authority_contract::published::SourceKind::parse(text);
    let _ = permguard_authority_contract::published::SourceType::parse(text);
    let _ = ErrorClass::from_str(text);
    let _ = HostTrust::from_str(text);
    let _ = parse_namespace(text);
});
