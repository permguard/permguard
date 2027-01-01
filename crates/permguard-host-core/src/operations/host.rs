// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's own: its status and identity, the credentials it presents, the reset of its
//! identity, its trust in the Authority Plane, its key rings, plans, configuration, audit trails,
//! backups and garbage collection.

use permguard_core::PeerSessionsReport;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, host_id};
use permguard_core::keys::Jwk;
use permguard_core::lifecycle::{ComponentReport, Degraded};
use serde::{Deserialize, Serialize};

use super::membership::SpaceView;

/// Where the audit trail recorded a mutation: the trail as the audit routes name it
/// (`<class>:<resource>`, `security:host` for every Operations API mutation) and the `seq` and
/// `digest` of the operation's intent record, which the records of its other phases follow under
/// the same operation id (BUG-0095). They are absent, never invented, only for an operation this
/// process did not record itself: one reconciled after a restart (owner decision, 2026-10-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReference {
    /// The trail that recorded the event.
    pub trail: String,
    /// The position of the operation's intent record in the trail.
    pub seq: Option<u64>,
    /// The digest of that record, as the audit routes answer it.
    pub digest: Option<String>,
}

/// What every mutation answers: the contract's `{operation_id, revision, audit}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// This process's name for the mutation as applied; minted once, replayed with the result.
    pub operation_id: String,
    /// The revision the mutation produced.
    pub revision: u64,
    /// Where the audit trail recorded it.
    pub audit: AuditReference,
}

/// What a plan answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planned {
    pub plan_id: String,
    /// What the plan changes, `sha256:<hex>`: what each approval names (WP-3.9).
    pub plan_digest: String,
    /// RFC 3339: when the plan can no longer be run.
    pub expires: String,
    /// The revision the plan was made against.
    pub revision: u64,
    /// The receipt the run presents, COSE_Sign1 `permguard.operation.plan.v1`, base64url.
    pub receipt: String,
    /// How many principals other than the planner must approve it before it runs.
    pub approvals_required: u64,
}

/// The assurance block (WP-2.8): the profile, how it is enforced, the higher controls added and
/// the relaxations in force; the same block the process discovery document publishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assurance {
    /// `development`, `production` or `regulated`.
    pub profile: String,
    /// Always `local`: the Host enforces its profile, it does not attest it.
    pub enforcement: String,
    /// Controls of a higher profile the deployment switched on.
    pub added_controls: Vec<String>,
    /// Relaxations the values in force amount to, each one the profile permits.
    pub relaxations: Vec<String>,
    /// `federated` or `unfederated` (`req1-iam-community.md` Trust: federated or unfederated);
    /// `federated` from a Host that predates the setting.
    #[serde(default = "federated")]
    pub trust: String,
    /// The controls asked for that are not in force on this trust: empty on a federated Host.
    #[serde(default)]
    pub not_in_force: Vec<String>,
}

impl Assurance {
    /// The block from the core's report.
    pub fn of(report: &permguard_core::assurance::AssuranceReport) -> Self {
        Self {
            profile: report.profile.to_owned(),
            enforcement: report.enforcement.to_owned(),
            added_controls: report
                .added_controls
                .iter()
                .map(|c| (*c).to_owned())
                .collect(),
            relaxations: report.relaxations.iter().map(|r| (*r).to_owned()).collect(),
            trust: report.trust.to_owned(),
            not_in_force: report
                .not_in_force
                .iter()
                .map(|c| (*c).to_owned())
                .collect(),
        }
    }
}

/// One capability served without its backing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedView {
    pub capability: String,
    pub reason: String,
}

impl From<Degraded> for DegradedView {
    fn from(degraded: Degraded) -> Self {
        Self {
            capability: degraded.capability,
            reason: degraded.reason,
        }
    }
}

/// One component of the process, as the health document reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentView {
    pub component: String,
    pub kind: String,
    pub state: String,
    pub required: bool,
    pub stalled_since: Option<String>,
    pub last_success: Option<String>,
    pub next_attempt: Option<String>,
    pub reason: Option<String>,
}

impl From<ComponentReport> for ComponentView {
    fn from(report: ComponentReport) -> Self {
        Self {
            component: report.component,
            kind: report.kind.to_owned(),
            state: report.state.to_owned(),
            required: report.required,
            stalled_since: report.stalled_since,
            last_success: report.last_success,
            next_attempt: report.next_attempt,
            reason: report.reason,
        }
    }
}

/// What the status route answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusView {
    pub live: bool,
    pub ready: bool,
    /// The Host's phase.
    pub state: String,
    pub degraded: Vec<DegradedView>,
    pub components: Vec<ComponentView>,
    pub assurance: Assurance,
    /// Whether the listener serves peer Host sessions (WP-2.3).
    pub peer_sessions: PeerSessionsView,
    /// Every listener of the process, sorted by name, and what it demands of its clients
    /// (WP-2.11).
    pub listeners: Vec<ListenerView>,
    /// Where the volume stands (TS-5): its qualification and evidence id, `null` before Bootstrap
    /// qualified it; the compatibility mode is published here, as the storage document requires.
    pub storage: Option<StorageView>,
}

/// The volume's qualification as `host status` publishes it (TS-5): nothing about the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageView {
    /// `qualified`, `compatibility_mode` or `unqualified`.
    pub qualification: String,
    /// The evidence id of a qualified volume; present even when null.
    pub evidence: Option<String>,
}

/// One listener of the process (WP-2.11): never its address, certificate or peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerView {
    pub name: String,
    /// `host`, `plane_public` or `telemetry`.
    pub class: String,
    /// `none`, `tls`, `mutual_tls`, `mutual_tls_optional` or `upstream_tls`.
    pub authentication: String,
    /// `1.2` or `1.3` when the process serves TLS on it; present even when null, as every member
    /// of the status document is.
    #[serde(default)]
    pub tls_min_version: Option<String>,
}

impl From<&permguard_core::ListenerReport> for ListenerView {
    fn from(report: &permguard_core::ListenerReport) -> Self {
        Self {
            name: report.name.clone(),
            class: report.class.as_str().to_owned(),
            authentication: report.authentication.as_str().to_owned(),
            tls_min_version: report.tls_min_version.map(ToOwned::to_owned),
        }
    }
}

/// Whether the listener serves peer sessions, as `GET /host/v1/status` answers it: `reason` is
/// always present, `null` when there is nothing to say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSessionsView {
    pub served: bool,
    pub reason: Option<String>,
}

impl From<PeerSessionsReport> for PeerSessionsView {
    fn from(report: PeerSessionsReport) -> Self {
        Self {
            served: report.served,
            reason: report.reason.map(str::to_owned),
        }
    }
}

/// `GET /host/v1/identity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityView {
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub epoch: u64,
    /// The current identity key's fingerprint.
    pub fingerprint: String,
    /// The epoch-1 key's fingerprint, the chain's pin: what `host identity verify --fingerprint`
    /// names, after a rotation as before it (BUG-0224).
    pub first_fingerprint: String,
    /// The signed identity document of the current epoch, COSE_Sign1.
    pub document: String,
    /// Every succession record, oldest first, COSE_Sign1 each.
    pub successions: Vec<String>,
    /// The epoch-1 public key, the suite's raw bytes: what the first fingerprint pins.
    pub first_public_key: String,
    /// The protocol versions this Host speaks.
    pub protocol_versions: Vec<String>,
}

/// One space's credential, as `GET /host/v1/credentials` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialView {
    /// `host` for the Host's own space, else the space's plane id.
    pub space: String,
    /// The identifier its one URI SAN names.
    pub identifier: String,
    /// `files`, a certificate and its key, or `svid`, from the SPIFFE Workload API.
    pub kind: String,
    /// Where its key is, for `files`: `file`, or the custody that holds it, `pkcs11` or `kms`.
    pub key: Option<String>,
    /// Its certificate's issuer: the issuer's common name, else its name whole.
    pub issuer: Option<String>,
    /// When its certificate stops being valid, RFC 3339.
    pub expires: Option<String>,
    /// The SHA-256 of its certificate, base64url: what a token bound to it names, `x5t#S256`.
    pub x5t_s256: Option<String>,
    /// The SPIFFE ID the space takes its SVID by, for `svid`.
    pub spiffe_id: Option<String>,
}

/// `GET /host/v1/credentials`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialsView {
    pub credentials: Vec<CredentialView>,
}

/// `POST /host/v1/identity/verify`: the Control Plane expected at a Peer API address, proved by
/// a `prove` session there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyIdentity {
    pub address: String,
    /// The Control Plane whose credential and first-contact proof must answer there.
    pub identifier: String,
}

/// The Control Plane proved on the connection that answered this request, and the Host identity
/// its proof bound to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityVerified {
    pub identifier: String,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub epoch: u64,
    /// The current identity key's fingerprint, as [`IdentityView`] names it (BUG-0224).
    pub fingerprint: String,
    /// The epoch-1 key's fingerprint.
    pub first_fingerprint: String,
    pub verified: bool,
}

/// `POST /host/v1/identity/rotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateIdentity {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The epoch the caller read; the rotation produces the next one.
    pub expected_epoch: u64,
}

/// What a rotation answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRotated {
    /// The receipt; its revision is the new epoch.
    pub receipt: Receipt,
    /// The succession record to the new epoch, COSE_Sign1.
    pub succession: String,
}

/// `POST /host/v1/identity/reset/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanIdentityReset {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// `normal` or `emergency`.
    pub mode: String,
    /// Why, printable: kept in the audit.
    pub reason: String,
}

/// One live membership, as a reset plan names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetMembership {
    pub membership_id: String,
    /// This Host's role in it.
    pub role: String,
    pub status: String,
    /// The other Host.
    pub peer: SpaceView,
    /// Where the coordinator is, for a membership this Host is a member of.
    pub address: Option<String>,
    /// `revoke_remote`, `revoke_local` or `reject_local`.
    pub step: String,
}

/// What a reset plan answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResetPlan {
    pub plan_id: String,
    /// What the plan changes, `sha256:<hex>`: what each approval names (WP-3.9).
    pub plan_digest: String,
    /// RFC 3339: when the plan can no longer be run.
    pub expires: String,
    /// The identity epoch the plan was made at.
    pub revision: u64,
    pub mode: String,
    pub memberships: Vec<ResetMembership>,
    /// The receipt the run presents, COSE_Sign1 `permguard.operation.plan.v1`, base64url.
    pub receipt: String,
    /// How many principals other than the planner must approve it before it runs.
    pub approvals_required: u64,
}

/// `POST /host/v1/identity/reset/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunIdentityReset {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The receipt the plan step answered.
    pub receipt: String,
}

/// A membership the reset ended, with its last manifest: a coordinator's revocation receipt, or
/// the manifest this Host issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetEnded {
    pub membership_id: String,
    pub role: String,
    pub status: String,
    pub epoch: u64,
    /// COSE_Sign1 `permguard.membership.manifest.v1`, base64url.
    pub manifest: Option<String>,
}

/// A membership the reset left `orphaned`: its coordinator revokes it out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResetOrphaned {
    pub membership_id: String,
    pub coordinator: SpaceView,
    pub address: Option<String>,
}

/// What a reset run answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResetDone {
    pub receipt: Receipt,
    #[serde(with = "host_id::hyphenated")]
    pub old_host_id: HostId,
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    /// The new identity's first fingerprint: what peers pin.
    pub fingerprint: String,
    /// The new identity's external witness, for `host.identity.witness`.
    pub witness: String,
    pub ended: Vec<ResetEnded>,
    pub orphaned: Vec<ResetOrphaned>,
    /// Always true: the process serves the new identity after a restart.
    pub restart_required: bool,
}

/// `POST /host/v1/authority/trust/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanAuthorityTrust {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The first fingerprint of the Authority Plane's Host identity to trust.
    pub identity: String,
    /// Why: printable text of 1 to 256 bytes, kept in the audit.
    pub reason: String,
}

/// `POST /host/v1/authority/trust/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAuthorityTrust {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The receipt the plan step answered.
    pub receipt: String,
}

/// What a run answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityTrusted {
    pub receipt: Receipt,
    /// The fingerprint the Host trusts from now on.
    pub identity: String,
    /// The one it trusted before, when it trusted one.
    pub previous: Option<String>,
}

/// One ring in the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingSummary {
    /// The ring id: `host.identity`, `host.operations`, or a space's set `<plane_id>.<kind>`.
    pub ring: String,
    /// How many public keys it publishes.
    pub keys: u32,
    /// The key-set digest of its published set, hex.
    pub digest: String,
    /// The ring epoch.
    pub epoch: u64,
}

/// `GET /host/v1/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rings {
    pub rings: Vec<RingSummary>,
}

/// One public key, as RFC 7517 spells it; the private half is never expressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyView {
    pub kid: String,
    pub kty: String,
    pub crv: Option<String>,
    pub x: String,
    pub y: Option<String>,
    pub alg: String,
    #[serde(rename = "use")]
    pub usage: String,
}

impl From<Jwk> for KeyView {
    fn from(jwk: Jwk) -> Self {
        Self {
            kid: jwk.kid,
            kty: jwk.kty,
            crv: jwk.crv,
            x: jwk.x,
            y: jwk.y,
            alg: jwk.alg,
            usage: jwk.usage,
        }
    }
}

/// `GET /host/v1/keys/{ring}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingView {
    pub ring: String,
    /// The ring epoch.
    pub epoch: Option<u64>,
    /// The key-set digest of the published set, hex: what a peer persists with the epoch.
    pub digest: String,
    /// The identity-signed binding of this epoch, COSE_Sign1 in base64url; `null` for
    /// `host.identity`, which its chain authenticates, and until the identity signed one.
    pub binding: Option<String>,
    /// How long a client may cache the set, in seconds.
    pub cache_max_age: u32,
    pub keys: Vec<KeyView>,
}

/// `GET /host/v1/keys/{ring}/states`: where each key of a ring stands, for an operator
/// (BUG-0439). Beside the published set, never in it: what a peer verifies and pins is
/// [`RingView`], and nothing here changes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingKeyStates {
    pub ring: String,
    /// The ring epoch.
    pub epoch: u64,
    /// Each key prepublished, active, retired-public or revoked, oldest first.
    pub keys: Vec<KeyStateView>,
    /// How many keys left the published set past their retention: counted, not listed.
    pub archived: u64,
}

/// One key of a ring and where it stands (BUG-0439).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyStateView {
    pub kid: String,
    /// `prepublished`, `active`, `retired-public` or `revoked`.
    pub state: String,
    /// When it was published, RFC 3339; `null` for `host.identity`, which its chain dates.
    #[serde(default)]
    pub prepublished_at: Option<String>,
    /// For a prepublished key, when its window ends and it falls due to take over, RFC 3339;
    /// `null` otherwise.
    #[serde(default)]
    pub due_at: Option<String>,
    #[serde(default)]
    pub activated_at: Option<String>,
    #[serde(default)]
    pub retired_at: Option<String>,
    #[serde(default)]
    pub revoked_at: Option<String>,
}

/// One ring binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingBinding {
    pub ring: String,
    pub epoch: u64,
    /// COSE_Sign1 `permguard.host.ring-binding.v1`, base64url without padding.
    pub binding: String,
}

/// `GET /host/v1/ring-bindings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingBindings {
    pub bindings: Vec<RingBinding>,
}

/// `GET /host/v1/keys/bundle`'s query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyBundleQuery {
    /// The resource the bundle covers, in the Operations API's grammar: `host`, `plane/<p>`, …
    pub resource: String,
    /// The manifest a first page answered, which fixes the frontier; absent on the first page.
    #[serde(default)]
    pub frontier: Option<String>,
    /// Where the page starts, as the page before answered it; requires `frontier`.
    #[serde(default)]
    pub cursor: Option<String>,
    /// How many items the page carries: 1 to 500, 100 when absent.
    #[serde(default)]
    pub limit: Option<u32>,
}

/// One page of the verification bundle (WP-3.4, owner decisions of 2026-10-09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBundlePage {
    pub resource: String,
    /// The signed manifest, COSE_Sign1 `permguard.keys.bundle.v1` in base64url, the same bytes on
    /// every page of one frontier: a later page names it as `frontier`.
    pub manifest: String,
    /// The bundle digest, hex.
    pub bundle_digest: String,
    /// How many items the whole bundle holds.
    pub total: u64,
    /// This page's items, canonical CBOR in base64url, in the bundle's digest order.
    pub items: Vec<String>,
    /// The cursor of the next page; absent on the last one.
    pub next_cursor: Option<String>,
}

/// `POST /host/v1/keys/{ring}/rotate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateRing {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The epoch the caller read; the rotation produces the next one.
    pub expected_epoch: u64,
}

/// What a rotation answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingRotated {
    /// The receipt; its revision is the new epoch.
    pub receipt: Receipt,
    /// The successor prepublished: it signs once `publish_ahead` has passed.
    pub kid: String,
}

/// `POST /host/v1/keys/{ring}/revoke/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanKeyRevoke {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The key to revoke.
    pub kid: String,
    /// Why: printable text of 1 to 256 bytes, kept in the journal and the audit.
    pub reason: String,
    /// RFC 3339: when the key is known or believed compromised.
    #[serde(default)]
    pub compromised_at: Option<String>,
    /// The ring epoch the caller read.
    #[serde(default)]
    pub expected_epoch: Option<u64>,
}

/// `POST /host/v1/keys/{ring}/revoke/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunKeyRevoke {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The receipt the plan step answered.
    pub receipt: String,
}

/// What a run answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRevoked {
    /// The receipt; its revision is the ring epoch once the key left the set.
    pub receipt: Receipt,
    pub kid: String,
}

/// One approval as the plans store shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalView {
    pub principal: String,
    /// RFC 3339.
    pub approved_at: String,
    /// COSE_Sign1 `permguard.operation.approval.v1`, base64url.
    pub approval: String,
    /// Whether the approval no longer stands, and so does not count (BUG-0099).
    #[serde(default)]
    pub lapsed: bool,
}

/// One plan as the plans store shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanView {
    pub plan_id: String,
    /// `grant.revoke`, `keys.revoke`, `membership.revoke`, `identity.reset` or `authority.trust`.
    pub operation: String,
    pub target: String,
    pub revision: u64,
    /// The planner.
    pub principal: String,
    pub plan_digest: String,
    /// RFC 3339.
    pub expires: String,
    pub approvals_required: u64,
    pub approvals: Vec<ApprovalView>,
    /// `pending`, `ready`, `consumed` or `expired`.
    pub status: String,
    /// The receipt, COSE_Sign1 `permguard.operation.plan.v1`, base64url.
    pub receipt: String,
}

/// What `GET /host/v1/plans` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanList {
    pub plans: Vec<PlanView>,
}

/// `POST /host/v1/plans/{id}/approve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovePlan {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// What an approval answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanApproved {
    pub receipt: Receipt,
    pub plan: PlanView,
}

/// One effective setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    /// The setting's key, as the environment spells it.
    pub key: String,
    /// Its value in force, or the mask when the key names a secret; `null` when unset with no
    /// default.
    pub value: Option<String>,
    /// Whether `value` is the mask.
    pub masked: bool,
    /// `default` (the image's), `file`, `environment` or `command_line`.
    pub origin: String,
    /// `startup` (varies per instance) or `static` (one file for every instance).
    pub class: String,
    /// What the setting does not do, where its name says more than it bounds (BUG-0215); absent
    /// for most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One `host.authz.public` grant in force: what anybody may do without a credential (BUG-0202).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicGrant {
    /// The operations granted, each a registered operation.
    pub operations: Vec<String>,
    /// The resources granted on, as the configuration spells the selector.
    pub selector: String,
    /// The resource types granted on; `*` for any.
    pub resource_types: Vec<String>,
}

/// The effective configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effective {
    /// `0`: the static configuration this process started with.
    pub revision: u64,
    pub settings: Vec<Setting>,
    /// The public grants in force, empty when every request needs a credential. A structured
    /// section of the file, with no variable of its own, so it is not among `settings`; the
    /// assurance block names the relaxations it amounts to. Absent from a Host older than
    /// it, which read as none.
    #[serde(default)]
    pub public_grants: Vec<PublicGrant>,
}

impl Effective {
    /// The document with the public grants in force beside the settings.
    pub fn with_public_grants(mut self, grants: impl IntoIterator<Item = PublicGrant>) -> Self {
        self.public_grants = grants.into_iter().collect();
        self
    }
}

/// `GET /host/v1/audit/{class}/records`'s query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQuery {
    /// The trail's resource, in the Operations API's grammar.
    pub resource: String,
    /// The earliest record time, seconds since the epoch, inclusive.
    #[serde(default)]
    pub from: Option<u64>,
    /// The latest record time, seconds since the epoch, inclusive.
    #[serde(default)]
    pub to: Option<u64>,
    /// Where the page starts, as the page before answered it.
    #[serde(default)]
    pub cursor: Option<String>,
    /// How many records the page carries: 1 to 1000, 100 when absent.
    #[serde(default)]
    pub limit: Option<u32>,
    /// A parameter the transport could not read, refused as `invalid_argument` once the resource
    /// is admitted, never before.
    #[serde(skip)]
    pub malformed: Option<String>,
}

/// `GET /host/v1/audit/{class}/export`'s query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportQuery {
    pub resource: String,
    /// The sequence the export stops before; the trail's next one when absent. A later page
    /// repeats the first page's or names none.
    #[serde(default)]
    pub frontier: Option<u64>,
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
    /// A parameter the transport could not read, refused as `invalid_argument` once the resource
    /// is admitted, never before.
    #[serde(skip)]
    pub malformed: Option<String>,
}

/// `GET /host/v1/audit/{class}/checkpoints`'s query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointQuery {
    pub resource: String,
    /// One UTC day, `YYYY-MM-DD`; every day when absent.
    #[serde(default)]
    pub period: Option<String>,
}

/// `POST /host/v1/audit/{class}/checkpoints`'s body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCheckpointRequest {
    /// The trail's resource, in the Operations API's grammar.
    pub resource: String,
}

/// What `POST /host/v1/audit/{class}/checkpoints` answers: the checkpoint that covers the trail
/// up to its last record, written now or already there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointTaken {
    pub class: String,
    pub resource: String,
    /// `None` when the trail holds no record.
    pub checkpoint: Option<AuditCheckpointView>,
    /// What `keys export` prints for `host.operations`, which `audit verify --keys` reads.
    pub verification_keys: Option<String>,
}

/// One record: its canonical bytes and what a reader looks for first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecordView {
    pub seq: u64,
    /// Seconds since the epoch.
    pub at: u64,
    pub action: String,
    pub outcome: String,
    /// `sha256:<hex>` over `permguard.audit.record.v1\n` and the bytes.
    pub digest: String,
    /// The canonical CBOR (`contracts/cbor/audit.json`), base64url without padding.
    pub record: String,
}

/// Something a page cannot show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditGapView {
    /// `retention`, `dropped` or `missing`.
    pub kind: String,
    /// The first sequence absent: `0` for retention, the first missing one.
    pub from_seq: Option<u64>,
    /// The last sequence absent; for `dropped`, the record that marks the drop.
    pub to_seq: Option<u64>,
    /// How many records an `access` queue dropped.
    pub count: Option<u64>,
    /// The last day retention deleted.
    pub through: Option<String>,
}

/// What retention deleted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditAnchorView {
    pub low_watermark: u64,
    pub through: String,
    /// The digest of the seal of `through`.
    pub checkpoint: String,
}

/// One checkpoint, with the witness's co-signature when one was kept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointView {
    /// Its file name: `YYYY-MM-DD.cose`, or `YYYY-MM-DD.<seq>.cose` on demand.
    pub name: String,
    /// COSE_Sign1 `permguard.audit.checkpoint.v1`, base64url without padding.
    pub envelope: String,
    pub witness: Option<String>,
}

/// What `GET /host/v1/audit/{class}/records` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecordPage {
    pub class: String,
    pub resource: String,
    pub records: Vec<AuditRecordView>,
    pub gaps: Vec<AuditGapView>,
    /// The trail's next sequence when the first page was read.
    pub frontier: u64,
    pub next_cursor: Option<String>,
    pub anchor: Option<AuditAnchorView>,
}

/// What `GET /host/v1/audit/{class}/checkpoints` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoints {
    pub class: String,
    pub resource: String,
    pub checkpoints: Vec<AuditCheckpointView>,
    /// How many older checkpoints the answer leaves out, beyond the newest 1000.
    pub omitted: u64,
    /// The `host.operations` set and its identity-signed binding, when the Host composes it.
    pub keys: Option<RingView>,
    /// What `keys export` prints for `host.operations`: the published and retained keys and the
    /// revocations, which `audit verify --keys` reads, so a checkpoint signed by a key since
    /// retired verifies too.
    pub verification_keys: Option<String>,
}

/// What `GET /host/v1/audit/{class}/export` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditExportPage {
    pub class: String,
    pub resource: String,
    pub records: Vec<AuditRecordView>,
    pub gaps: Vec<AuditGapView>,
    pub frontier: u64,
    pub next_cursor: Option<String>,
    pub anchor: Option<AuditAnchorView>,
    /// On the first page, the checkpoints of the trail below the frontier, the newest 1000;
    /// empty after it.
    pub checkpoints: Vec<AuditCheckpointView>,
    /// On the first page, how many older checkpoints below the frontier it leaves out.
    pub omitted: u64,
    /// On the first page, the `host.operations` set; absent after it.
    pub keys: Option<RingView>,
    /// On the first page, the `keys export` document of `host.operations`; absent after it.
    pub verification_keys: Option<String>,
}

/// `POST /host/v1/backup/prepare`: nothing but the call.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareBackup {}

/// What a prepare answers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPrepared {
    /// The backup: the prepare's operation.
    pub operation_id: String,
    /// The COSE_Sign1 `permguard.snapshot.manifest.v1`, base64url.
    pub manifest: String,
    /// The snapshot token, base64url: answered here once, presented to finalize or abort.
    pub token: String,
    /// When the barrier aborts by itself, RFC 3339.
    pub expires_at: String,
    pub receipt: Receipt,
}

/// `POST /host/v1/backup/finalize`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizeBackup {
    pub token: String,
    /// The storage driver's id of the snapshot it took.
    pub snapshot_id: String,
}

/// `POST /host/v1/backup/abort`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbortBackup {
    pub token: String,
}

// The token is a secret: none of these prints it in a `Debug`.
impl std::fmt::Debug for BackupPrepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupPrepared")
            .field("operation_id", &self.operation_id)
            .field("expires_at", &self.expires_at)
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for FinalizeBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FinalizeBackup")
            .field("snapshot_id", &self.snapshot_id)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AbortBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbortBackup").finish_non_exhaustive()
    }
}

/// What a finalize or an abort answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEnded {
    /// The backup it ended.
    pub backup: String,
    /// `finalized` or `aborted`.
    pub state: String,
    /// The snapshot it bound, when finalized.
    #[serde(default)]
    pub snapshot_id: Option<String>,
    pub receipt: Receipt,
}

/// One backup this Host knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupView {
    pub operation_id: String,
    /// When it was prepared, RFC 3339.
    pub at: String,
    /// `prepared`, `finalized` or `aborted`.
    pub state: String,
    #[serde(default)]
    pub snapshot_id: Option<String>,
    /// When it was finalized or aborted, RFC 3339.
    #[serde(default)]
    pub ended_at: Option<String>,
    /// Its signed manifest, COSE_Sign1 `permguard.snapshot.manifest.v1` in base64url.
    #[serde(default)]
    pub manifest: Option<String>,
}

/// `GET /host/v1/backups`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupList {
    /// Newest first.
    pub backups: Vec<BackupView>,
}

/// `POST /host/v1/gc/{job}/plan`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanGc {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The Plane's zone or ledger to sweep, as a grant names it; the whole Plane when absent.
    #[serde(default)]
    pub resource: Option<String>,
}

/// What a plan answers: its receipt, and what a run would remove and keep now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPlanned {
    pub job: String,
    /// The scope the plan names.
    pub resource: String,
    pub plan_id: String,
    /// What the plan changes, `sha256:<hex>`.
    pub plan_digest: String,
    /// RFC 3339: when the plan can no longer be run.
    pub expires: String,
    /// The receipt the run presents, COSE_Sign1 `permguard.operation.plan.v1`, base64url.
    pub receipt: String,
    pub approvals_required: u64,
    pub report: Report,
}

/// `POST /host/v1/gc/{job}/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunGc {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The receipt the plan step answered.
    pub receipt: String,
}

/// What a run answers: what it removed, what it kept and why, the plan it spent and its receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcRan {
    pub receipt: Receipt,
    pub job: String,
    pub resource: String,
    pub plan_id: String,
    pub report: Report,
}

/// Objects a sweep kept for one reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// `reachable`, `pinned`, `grace`, `held` or `bound`.
    pub reason: String,
    pub count: u64,
}

/// What a sweep would remove, or removed, in one resource, and what it kept.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The resource, as a grant names it.
    pub resource: String,
    /// What the sweep found removable.
    pub candidates: u64,
    pub candidate_bytes: u64,
    /// What it removed: zero for a plan.
    pub removed: u64,
    pub removed_bytes: u64,
    pub kept: Vec<Kept>,
}

/// What a job's plan or run answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub entries: Vec<Entry>,
    /// The resource a run stopped in at its bound: what a later run removes.
    #[serde(default)]
    pub resumes_at: Option<String>,
    /// The resources the job could not read, and why: nothing of them was removed.
    #[serde(default)]
    pub skipped: Vec<String>,
    /// Resources past the most it lists the report does not list, their counts still in the
    /// Plane's own record.
    #[serde(default)]
    pub omitted: u64,
}

fn federated() -> String {
    permguard_core::trust::HostTrust::Federated
        .as_str()
        .to_owned()
}
