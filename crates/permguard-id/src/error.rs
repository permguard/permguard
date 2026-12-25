// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Why a text is not the form it was read as: one error, always `invalid_argument`.

use std::fmt;

/// The stable code of every refusal, as the Permguard APIs name it.
pub const INVALID_ARGUMENT: &str = "invalid_argument";

/// What the refused text was read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expected {
    /// A Permguard ID.
    Identifier,
    /// A prefix of Permguard IDs.
    Prefix,
    /// A reference below a Plane's identifier, read by `permguard-core`.
    Reference,
    /// A name, a pool or an object's id alone.
    Name,
    /// The SPIFFE ID of a Permguard ID.
    SpiffeId,
}

impl Expected {
    fn noun(self) -> &'static str {
        match self {
            Self::Identifier => "an identifier",
            Self::Prefix => "a prefix",
            Self::Reference => "a reference",
            Self::Name => "a name",
            Self::SpiffeId => "the SPIFFE ID of a Permguard ID",
        }
    }
}

/// Why a text is not the canonical form it was read as. [`Reason::as_str`] is its stable token, the
/// one `contracts/vectors/identifiers.json` writes beside each refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    TooLong,
    Scheme,
    /// The scheme of a SPIFFE ID is not `spiffe://`.
    SpiffeScheme,
    Encoded,
    Wildcard,
    QueryOrFragment,
    Org,
    EmptySegment,
    TrailingSlash,
    MissingSlash,
    /// A region, or a segment of a prefix, is not a plain segment.
    Segment,
    Partition,
    /// The fourth segment is neither `platform` nor an Account ID.
    Tenant,
    /// The fourth segment is a kind: the form before Permguard IDs, which had no tenant there.
    NoTenant,
    Kind,
    /// A kind only ever `platform`'s, under another tenant.
    PlatformKind,
    /// `identity-pool` without its pool.
    PoolRequired,
    /// The seventh segment is not an object kind of the grammar.
    ObjectKind,
    /// An object kind without its id.
    ObjectIdRequired,
    /// An object kind below anything but `identity-pool/{pool}`.
    ObjectOutsidePool,
    /// A Host's name that is not a UUID v7, its `host_id`.
    HostName,
    /// An instance without its name.
    NameRequired,
    /// A singleton with a name.
    NameRefused,
    /// A name, a pool or an id that is neither a UUID v7 nor a chosen name.
    Name,
    /// A name shaped as a UUID that is not a UUID v7 in its one spelling.
    NameUuid,
    TenantsName,
    CoversNothing,
    NotAPlane,
    ProfileRequired,
    ProfileOther,
    ProfileNotHere,
    CatalogName,
    RefName,
    Shape,
}

impl Reason {
    /// The stable token of the reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooLong => "too_long",
            Self::Scheme => "scheme",
            Self::SpiffeScheme => "spiffe_scheme",
            Self::Encoded => "encoded",
            Self::Wildcard => "wildcard",
            Self::QueryOrFragment => "query_or_fragment",
            Self::Org => "org",
            Self::EmptySegment => "empty_segment",
            Self::TrailingSlash => "trailing_slash",
            Self::MissingSlash => "missing_slash",
            Self::Segment => "segment",
            Self::Partition => "partition",
            Self::Tenant => "tenant",
            Self::NoTenant => "no_tenant",
            Self::Kind => "kind",
            Self::PlatformKind => "platform_kind",
            Self::PoolRequired => "pool_required",
            Self::ObjectKind => "object_kind",
            Self::ObjectIdRequired => "object_id_required",
            Self::ObjectOutsidePool => "object_outside_pool",
            Self::HostName => "host_name",
            Self::NameRequired => "name_required",
            Self::NameRefused => "name_refused",
            Self::Name => "name",
            Self::NameUuid => "name_uuid",
            Self::TenantsName => "tenants_name",
            Self::CoversNothing => "covers_nothing",
            Self::NotAPlane => "not_a_plane",
            Self::ProfileRequired => "profile_required",
            Self::ProfileOther => "profile_other",
            Self::ProfileNotHere => "profile_not_here",
            Self::CatalogName => "catalog_name",
            Self::RefName => "ref_name",
            Self::Shape => "shape",
        }
    }

    fn sentence(self) -> &'static str {
        match self {
            Self::TooLong => "it is longer than 2048 bytes",
            Self::Scheme => "it starts with `permguard://`, in lower case",
            Self::SpiffeScheme => "it starts with `spiffe://`, in lower case",
            Self::Encoded => "percent-encoding is refused, never decoded",
            Self::Wildcard => "`*` is refused everywhere: nothing holds a wildcard",
            Self::QueryOrFragment => "a query or a fragment is refused",
            Self::Org => {
                "the org is a DNS name in lower-case ASCII, with no port, no user and no trailing dot"
            }
            Self::EmptySegment => "an empty segment is refused",
            Self::TrailingSlash => "it never ends with `/`: a prefix does",
            Self::MissingSlash => "a prefix ends with `/`: without it an entry is one identifier",
            Self::Segment => "a region is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`",
            Self::Partition => "the partition is `global` or a UUID in lower case with hyphens",
            Self::Tenant => {
                "a tenant, the fourth segment and the one after `tenants/`, is `platform` or an \
                 Account ID, exactly 16 decimal digits, the first not `0`"
            }
            Self::NoTenant => {
                "the fourth segment is the tenant, `platform` or an Account ID, and the kind the \
                 fifth: `…/{region}/{kind}` is the form before Permguard IDs, now \
                 `…/{region}/platform/{kind}`, and an application or a principal is an object of \
                 an identity pool, `…/{region}/platform/identity-pool/default/{object-kind}/{id}`"
            }
            Self::Kind => {
                "the fifth segment is a kind: platform-plane, authority-plane, audit-plane, \
                 inventory-plane, control-plane, data-plane, host, infrastructure-host, \
                 identity-pool or tenant-plane"
            }
            Self::PlatformKind => {
                "the Platform, Authority, Audit, Inventory and Tenant Plane and the Hosts are the \
                 tenant `platform`'s: only a Control Plane, a Data Plane and an identity pool are \
                 of an Account ID"
            }
            Self::PoolRequired => "an identity pool always has its pool, `default` in Community",
            Self::ObjectKind => {
                "an object kind is identity, workload, application, identity-source, group, role, \
                 permission, service-catalog, ai-gateway, model, mcp-gateway, mcp-server or tool"
            }
            Self::ObjectIdRequired => "an object kind is always followed by its id",
            Self::ObjectOutsidePool => "an object kind follows only `identity-pool/{pool}`",
            Self::HostName => "a Host's name is its host_id, a UUID v7 in lower case",
            Self::NameRequired => {
                "a Control, Data, Audit or Inventory Plane and a Host, federated or not, always \
                 have a name"
            }
            Self::NameRefused => {
                "the Platform, Authority and Tenant Plane are one per partition and take no name"
            }
            Self::Name => {
                "a name, a pool or an id is a UUID v7, or a chosen name: `[a-z0-9]`, then \
                 `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a digit"
            }
            Self::NameUuid => {
                "a name shaped as a UUID is a UUID v7 in lower case: version 7, the RFC variant"
            }
            Self::TenantsName => {
                "`tenants` is never a name: it opens what a Plane holds of a tenant"
            }
            Self::CoversNothing => "no identifier lies below it",
            Self::NotAPlane => {
                "a reference starts with the identifier of an Authority, Audit, Inventory, \
                 Control or Data Plane"
            }
            Self::ProfileRequired => "a zone follows the resource profile, `profile/native`",
            Self::ProfileOther => "the resource profile is `native`, and nothing else",
            Self::ProfileNotHere => "only a Control or Data Plane takes a resource profile",
            Self::CatalogName => {
                "a zone or a ledger is a catalog name or an id, a UUID in lower case with hyphens"
            }
            Self::RefName => {
                "a ref is `/`-separated segments of `a-z 0-9 - _`, each starting with a letter \
                 and ending with a letter or a digit"
            }
            Self::Shape => "its segments are not one of the forms it takes",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.sentence())
    }
}

/// A text refused as a Permguard ID, a prefix, a reference, a name or a SPIFFE ID: always
/// [`INVALID_ARGUMENT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    expected: Expected,
    text: String,
    reason: Reason,
}

impl ParseError {
    /// `text` refused as `expected`, for `reason`. Public for the readers of the forms written
    /// below a Permguard ID, such as `permguard-core`'s references, which refuse with these reasons.
    pub fn new(expected: Expected, text: &str, reason: Reason) -> Self {
        Self {
            expected,
            text: text.to_owned(),
            reason,
        }
    }

    pub fn expected(&self) -> Expected {
        self.expected
    }

    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The text refused.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The stable code of every refusal: [`INVALID_ARGUMENT`].
    pub fn code(&self) -> &'static str {
        INVALID_ARGUMENT
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let noun = self.expected.noun();
        let sentence = self.reason.sentence();
        match self.reason {
            // Never quoted back whole: the bound is what keeps a log line short.
            Reason::TooLong => write!(
                f,
                "{noun} of {} bytes is refused: {sentence}",
                self.text.len()
            ),
            _ => write!(f, "`{}` is not {noun}: {sentence}", self.text),
        }
    }
}

impl std::error::Error for ParseError {}
