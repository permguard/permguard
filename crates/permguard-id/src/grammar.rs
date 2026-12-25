// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The steps every form shares: the checks on the whole text, the org, the segments, and the
//! tenant and the kind at their fixed positions.

use crate::parts::{Kind, Org, Tenant};
use crate::{MAX_BYTES, Reason};

/// The kind of the form before Permguard IDs that is no kind any more: an application.
const KIND_BEFORE: &str = "application";

/// The org and the path after it, once the checks every form shares have passed: the length,
/// `scheme`, and no `%`, `*`, query or fragment anywhere. `wrong_scheme` is the refusal when the
/// text starts with another scheme.
pub(crate) fn split<'a>(
    text: &'a str,
    scheme: &str,
    wrong_scheme: Reason,
) -> Result<(Org, Option<&'a str>), Reason> {
    if text.len() > MAX_BYTES {
        return Err(Reason::TooLong);
    }
    let rest = text.strip_prefix(scheme).ok_or(wrong_scheme)?;
    if rest.contains('%') {
        return Err(Reason::Encoded);
    }
    if rest.contains('*') {
        return Err(Reason::Wildcard);
    }
    if rest.contains(['?', '#']) {
        return Err(Reason::QueryOrFragment);
    }
    let (org, path) = match rest.split_once('/') {
        Some((org, path)) => (org, Some(path)),
        None => (rest, None),
    };
    Ok((Org::parse(org).ok_or(Reason::Org)?, path))
}

/// The `/`-separated segments of `path`, none empty.
pub(crate) fn segments(path: &str) -> Result<Vec<&str>, Reason> {
    let segments: Vec<&str> = path.split('/').collect();
    if segments.iter().any(|segment| segment.is_empty()) {
        return Err(Reason::EmptySegment);
    }
    Ok(segments)
}

/// The fourth segment: a tenant. A kind there, or the kind `application` of before, is the form
/// before Permguard IDs, refused for that.
pub(crate) fn tenant_segment(text: &str) -> Result<Tenant, Reason> {
    Tenant::parse(text).ok_or(if Kind::parse(text).is_some() || text == KIND_BEFORE {
        Reason::NoTenant
    } else {
        Reason::Tenant
    })
}

/// The fifth segment: a kind, of `tenant` when the kind is only ever `platform`'s.
pub(crate) fn kind_of(text: &str, tenant: Tenant) -> Result<Kind, Reason> {
    let kind = Kind::parse(text).ok_or(Reason::Kind)?;
    if kind.platform_only() && tenant != Tenant::Platform {
        return Err(Reason::PlatformKind);
    }
    Ok(kind)
}
