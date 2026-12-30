// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A trail as the Audit Plane keeps it (`req1-iam-community.md` Audit Plane, One trail): as the
//! Host wrote it, one per class and resource, under the Host and the space that shipped it.
//!
//! | Here           | What                                                                      |
//! | -------------- | ------------------------------------------------------------------------- |
//! | [`TrailKey`]   | the Host, the space (none for the Host's own trail) and `<class>:<resource>` |
//! | its digest     | what names it in every read: `sha256:` over [`DIGEST_DOMAIN`] and the key  |
//! | [`Start`]      | how it starts here: its first record, its anchor, or a handover           |
//! | [`Trail`]      | the key, its tenant and zone, its start and its head                      |

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use permguard_core::authz::Resource;
use permguard_core::encoding::hex;
use permguard_core::identifier::{HostId, Tenant, Uuid, host_id};

/// What the digest naming a trail is taken over, before its key.
pub const DIGEST_DOMAIN: &str = permguard_core::domains::digest::AUDIT_PLANE_TRAIL;

/// The action of the record that starts a trail at this Audit Plane after a change of Audit
/// Plane (Changing the Audit Plane, the Host's step 2): its facts name the Audit Plane before
/// ([`HANDOVER_AUDIT_PLANE`]) and the digest of the last checkpoint it acknowledged
/// ([`HANDOVER_CHECKPOINT`]).
pub const HANDOVER_ACTION: &str = "audit.handover";
/// The fact of a handover naming the Audit Plane the trail was shipped to before.
pub const HANDOVER_AUDIT_PLANE: &str = "audit_plane";
/// The fact of a handover naming the last checkpoint that Audit Plane acknowledged.
pub const HANDOVER_CHECKPOINT: &str = "checkpoint";

/// The classes a trail is of.
pub const CLASSES: [&str; 3] = ["security", "operations", "access"];

/// Which trail: the Host that shipped it, the space that wrote it, and its name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TrailKey {
    #[serde(with = "host_id::bytes")]
    pub host_id: HostId,
    /// The space that wrote it; `None` for the Host's own trail.
    pub plane_id: Option<[u8; 16]>,
    /// `<class>:<resource>`, as every record and seal of it names it.
    pub name: String,
}

impl TrailKey {
    /// The trail `name` of the Host `host_id`, written by the space `plane_id`: its class one of
    /// [`CLASSES`] and its resource a resource's text. Answers the tenant it is filed under and
    /// the zone its resource names: the tenant is [`Resource::filed_under`], `platform` for `host`
    /// and `plane/<plane>`, which name none (D-007).
    pub fn parse(
        host_id: HostId,
        plane_id: Option<[u8; 16]>,
        name: &str,
    ) -> Result<(Self, Tenant, Option<String>), String> {
        let (class, resource) = name
            .split_once(':')
            .ok_or_else(|| format!("the trail `{name}` names no class"))?;
        if !CLASSES.contains(&class) {
            return Err(format!("the trail `{name}` is of no class"));
        }
        let parsed = Resource::parse(resource)
            .map_err(|error| format!("the trail's resource `{resource}`: {error}"))?;
        let tenant = parsed.filed_under();
        let zone = parsed.zone_id().map(ToOwned::to_owned);
        Ok((
            Self {
                host_id,
                plane_id,
                name: name.to_owned(),
            },
            tenant,
            zone,
        ))
    }

    /// The digest that names the trail: `sha256:` and the lowercase hex SHA-256 of
    /// [`DIGEST_DOMAIN`], the Host's id, the space's id or `host`, and the name, a line each.
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(DIGEST_DOMAIN.as_bytes());
        hasher.update(self.host_id.hyphenated().as_bytes());
        hasher.update(b"\n");
        match &self.plane_id {
            Some(plane_id) => hasher.update(Uuid::from_bytes(*plane_id).to_string().as_bytes()),
            None => hasher.update(b"host"),
        }
        hasher.update(b"\n");
        hasher.update(self.name.as_bytes());
        let raw: [u8; 32] = hasher.finalize().into();
        format!("sha256:{}", hex(&raw))
    }

    /// Its class.
    pub fn class(&self) -> &str {
        self.name.split_once(':').map_or("", |(class, _)| class)
    }

    /// Its resource.
    pub fn resource(&self) -> &str {
        self.name
            .split_once(':')
            .map_or("", |(_, resource)| resource)
    }

    /// Whether its resource names a tenant: false for `host` and `plane/<plane>`, filed under
    /// `platform` and read by no principal of type `application` (D-007), and for a resource
    /// that does not read, which [`TrailKey::parse`] never keeps: failing closed.
    pub fn names_tenant(&self) -> bool {
        Resource::parse(self.resource()).is_ok_and(|resource| resource.tenant().is_some())
    }
}

/// How a trail starts at this Audit Plane: what its first record kept continues.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Start {
    /// From its first record, sequence 0, chained to nothing.
    First,
    /// From the first sequence the Host still held, retention having deleted a prefix: the
    /// anchor's bytes, its first sequence and the seal of the last day deleted.
    Anchor {
        anchor: Vec<u8>,
        low_watermark: u64,
        checkpoint: String,
    },
    /// From a handover record: the Audit Plane before, and the last checkpoint it acknowledged.
    /// The records from the one after that checkpoint are bound here; `record` is the handover's
    /// own sequence and digest, which the trail holds when it reaches that sequence.
    Handover {
        /// The Audit Plane before, one the record's `history` names: checked where the trail
        /// starts, kept typed.
        audit_plane: permguard_core::identifier::PermguardId,
        checkpoint: String,
        #[serde(default)]
        record: Option<(u64, String)>,
    },
}

impl Start {
    /// The seal the trail's first seal kept here must chain to.
    pub fn previous_checkpoint(&self) -> String {
        match self {
            Self::First => permguard_host::audit::checkpoint::no_checkpoint().to_string(),
            Self::Anchor { checkpoint, .. } | Self::Handover { checkpoint, .. } => {
                checkpoint.clone()
            }
        }
    }
}

/// What the Audit Plane keeps of one trail beside its records and seals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trail {
    pub key: TrailKey,
    /// The tenant it is filed under: the one its resource names, `platform` for the Host's and a
    /// Plane's ([`Resource::filed_under`]).
    pub tenant: Tenant,
    /// The zone its resource names, when it names one.
    pub zone: Option<String>,
    pub start: Start,
    /// The first sequence kept.
    pub first_seq: u64,
    /// The last sequence kept.
    pub last_seq: u64,
    /// The digest of the record `last_seq`, which the next record's `previous` names.
    pub last_record: String,
    /// The digest of the last seal kept; `None` before the first.
    pub last_seal: Option<String>,
    /// How many seals are kept.
    pub seals: u64,
    /// Whether a record kept names its Audit Plane: every later one must too.
    #[serde(default)]
    pub bound: bool,
}

impl Trail {
    /// The digest that names it.
    pub fn digest(&self) -> String {
        self.key.digest()
    }
}

/// One record kept, as the Host wrote, chained and shipped it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptRecord {
    pub seq: u64,
    /// Seconds since the epoch, the record's own `at`.
    pub at: u64,
    /// Its digest, `sha256:…`, which the next record names as `previous`.
    pub digest: String,
    /// Its canonical CBOR.
    pub bytes: Vec<u8>,
    /// A security mutation's place in its space's order: `(epoch, number)`.
    pub security_seq: Option<(u64, u64)>,
    /// A handover record's Audit Plane before and checkpoint, as the record's facts state them:
    /// evidence shown as the Host signed it, so text and not a Permguard ID; the one a trail
    /// starts from is checked and typed in [`Start::Handover`].
    pub handover: Option<(String, String)>,
}

impl KeptRecord {
    /// Its bytes as every read carries them: base64url without padding.
    pub fn encoded(&self) -> String {
        B64.encode(&self.bytes)
    }
}

/// One seal kept: a checkpoint envelope, COSE_Sign1 `permguard.audit.checkpoint.v1` under the
/// Host's `host.operations` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptSeal {
    /// Its place among the trail's seals, from zero.
    pub ordinal: u64,
    pub envelope: Vec<u8>,
    /// Its digest, `sha256:…`, which the next seal names as `previous_checkpoint`.
    pub digest: String,
    /// The last sequence it covers.
    pub last_seq: u64,
}

impl KeptSeal {
    /// Its envelope as every read carries it: base64url without padding.
    pub fn encoded(&self) -> String {
        B64.encode(&self.envelope)
    }
}
