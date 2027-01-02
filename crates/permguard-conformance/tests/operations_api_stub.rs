// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Operations API proto declares the services of the Operations API contract and the Authority
//! Plane's proto its own, and an Operations API message gets its fields only when the package that
//! serves its operation defines the shape.

use std::collections::BTreeSet;

use permguard_conformance::contracts::{
    authority_v1, descriptors, host_v1, membership_v1, stream_v1,
};

/// Naming a generated server proves the service exists; a missing or renamed one fails to compile.
fn served<T>() -> &'static str {
    std::any::type_name::<T>()
}

#[test]
fn test_the_operations_api_declares_the_four_services_of_every_host() {
    let services = [
        served::<host_v1::identity_service_server::IdentityServiceServer<()>>(),
        served::<host_v1::key_service_server::KeyServiceServer<()>>(),
        served::<host_v1::evidence_service_server::EvidenceServiceServer<()>>(),
        served::<host_v1::operations_service_server::OperationsServiceServer<()>>(),
    ];
    assert_eq!(services.len(), 4);
}

/// The services a Host has with its memberships and with its streams, each in the package of its
/// own.
#[test]
fn test_the_memberships_and_the_streams_declare_theirs() {
    let services = [
        served::<membership_v1::membership_service_server::MembershipServiceServer<()>>(),
        served::<membership_v1::grant_service_server::GrantServiceServer<()>>(),
        served::<membership_v1::peer_session_service_server::PeerSessionServiceServer<()>>(),
        served::<stream_v1::stream_service_server::StreamServiceServer<()>>(),
    ];
    assert_eq!(services.len(), 4);
}

/// D-044: what only a Host with memberships or with streams answers is in no contract every Host
/// serves: `permguard.host.v1` states neither, and no message that is theirs alone.
#[test]
fn the_hosts_contract_states_nothing_of_the_memberships_or_the_streams() {
    let methods: BTreeSet<String> = descriptors()
        .file
        .iter()
        .flat_map(|file| {
            file.service.iter().flat_map(move |service| {
                service.method.iter().map(move |method| {
                    format!("{}.{}/{}", file.package(), service.name(), method.name())
                })
            })
        })
        .collect();
    for theirs in [
        "permguard.membership.v1.PeerSessionService/PeerChannel",
        "permguard.membership.v1.MembershipService/ListMembers",
        "permguard.membership.v1.MembershipService/VerifyIdentity",
        "permguard.membership.v1.GrantService/ListGrants",
        "permguard.stream.v1.StreamService/ListStreams",
    ] {
        assert!(methods.contains(theirs), "{theirs}");
    }
    let left: Vec<&String> = methods
        .iter()
        .filter(|method| method.starts_with("permguard.host.v1."))
        .filter(|method| {
            ["PeerChannel", "Member", "Grant", "Stream", "VerifyIdentity"]
                .iter()
                .any(|word| method.contains(word))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

/// The Authority Plane's services in `permguard.authority.v1`: its clients, which a caller drives.
#[test]
fn test_the_authority_api_declares_its_services() {
    let services = [
        served::<authority_v1::authority_plane_client::AuthorityPlaneClient<()>>(),
        served::<authority_v1::token_service_client::TokenServiceClient<()>>(),
        // The Identity Sources, the identities with their assignments and the catalogue
        // (`req1-iam-community.md`, Register the CA as an Identity Source, Manage identities and
        // permissions).
        served::<authority_v1::identity_source_service_client::IdentitySourceServiceClient<()>>(),
        served::<authority_v1::identity_service_client::IdentityServiceClient<()>>(),
        served::<authority_v1::permission_service_client::PermissionServiceClient<()>>(),
        served::<authority_v1::plan_service_client::PlanServiceClient<()>>(),
        served::<authority_v1::revocation_service_client::RevocationServiceClient<()>>(),
    ];
    assert_eq!(services.len(), 7);
}

/// The messages whose operations the Operations API serves (WP-2.5): the only ones with fields.
/// A package that serves another operation adds its messages here with its OpenAPI mapping.
const SHAPED: &[&str] = &[
    "Receipt",
    "AuditReference",
    "ListKeyRingsResponse",
    "KeyRingSummary",
    "GetKeyRingRequest",
    "GetKeyRingResponse",
    // Where each key of a ring stands, for an operator (BUG-0439).
    "GetKeyRingStatesRequest",
    "GetKeyRingStatesResponse",
    "KeyState",
    "Jwk",
    "GetStatusResponse",
    "HostDegraded",
    "HostComponent",
    "Assurance",
    "GetEffectiveConfigResponse",
    "Setting",
    "EffectivePublicGrant",
    "GetIdentityResponse",
    "RotateIdentityRequest",
    "RotateIdentityResponse",
    "PeerFrame",
    "PeerRefusal",
    "PeerSessions",
    // The listener classes (WP-2.11).
    "HostListener",
    "ListRingBindingsResponse",
    "RingBinding",
    "ListCredentialsResponse",
    "SpaceCredential",
    "RotateKeyRingRequest",
    "RotateKeyRingResponse",
    "PlanKeyRevokeRequest",
    "PlanKeyRevokeResponse",
    "RunKeyRevokeRequest",
    "RunKeyRevokeResponse",
    // The verification bundle (WP-3.4).
    "GetKeyBundleRequest",
    "GetKeyBundleResponse",
    // The plans store (WP-3.9).
    "ListPlansRequest",
    "ListPlansResponse",
    "OperationPlan",
    "OperationPlanApproval",
    "ApprovePlanRequest",
    "ApprovePlanResponse",
    // The audit routes (WP-3.7).
    "ListAuditRecordsRequest",
    "ListAuditRecordsResponse",
    "AuditRecord",
    "AuditGap",
    "AuditAnchor",
    "AuditCheckpoint",
    "ListAuditCheckpointsRequest",
    "ListAuditCheckpointsResponse",
    "ExportAuditRequest",
    "ExportAuditResponse",
    // The memberships (WP-4.1).
    "MembershipTask",
    "TaskLimits",
    "ListMembersRequest",
    "ListMembersResponse",
    "GetMemberRequest",
    "GetMemberResponse",
    "Member",
    "MembershipSpace",
    "LeasePolicy",
    "MembershipScope",
    "ApproveMemberRequest",
    "ApproveMemberResponse",
    "RejectMemberRequest",
    "RejectMemberResponse",
    "SuspendMemberRequest",
    "SuspendMemberResponse",
    "ResumeMemberRequest",
    "ResumeMemberResponse",
    "FenceMemberRequest",
    "FenceMemberResponse",
    // Assurance appraisal (WP-4.2).
    "AppraiseMemberRequest",
    "AppraiseMemberResponse",
    "RevokeBinding",
    "AssuranceOffer",
    "OperatorApproval",
    "AttestationEvidence",
    "AssuranceBinding",
    "AssuranceClaim",
    "AppraisalState",
    "AssuranceRequirement",
    // Task sessions (WP-4.3).
    "ListMemberSessionsRequest",
    "ListMemberSessionsResponse",
    "MemberSession",
    // The task router's observations (WP-4.4).
    "TaskObserved",
    "MemberReported",
    "ProgressResource",
    // The `zone.secrets` receipts in the member view (WP-4.7).
    "ZoneReceipt",
    "ZoneKeyTuple",
    "PlanMemberRevokeRequest",
    "PlanMemberRevokeResponse",
    "RunMemberRevokeRequest",
    "RunMemberRevokeResponse",
    "SyncMembershipRequest",
    "SyncMembershipResponse",
    // The `control` coordinator replaced or released (iteration 05, decision C10).
    "ReplaceControlRequest",
    "ReplaceControlResponse",
    "ReleaseControlRequest",
    "ReleaseControlResponse",
    "ControlEnded",
    "StreamAbandoned",
    // The identity reset (WP-4.1).
    "PlanIdentityResetRequest",
    "PlanIdentityResetResponse",
    "ResetMembership",
    "RunIdentityResetRequest",
    "RunIdentityResetResponse",
    "ResetEnded",
    "ResetOrphaned",
    // The Authority Plane's Host identity an operator confirms (`host authority trust`, WP-13).
    "PlanAuthorityTrustRequest",
    "PlanAuthorityTrustResponse",
    "RunAuthorityTrustRequest",
    "RunAuthorityTrustResponse",
    // A peer's identity verified and a member's proof asked for (WP-4.8).
    "VerifyIdentityRequest",
    "VerifyIdentityResponse",
    "VerifyMemberRequest",
    "VerifyMemberResponse",
    // The stream reads (WP-5.7a).
    "ListStreamsResponse",
    "StreamDescriptor",
    "StreamResource",
    "GetStreamFrontierRequest",
    "GetStreamFrontierResponse",
    "StreamProducerRun",
    "StreamConsumerRun",
    "ListStreamRecordsRequest",
    "ListStreamRecordsResponse",
    "StreamRecord",
    "StreamGap",
    "ListStreamSignersRequest",
    "ListStreamSignersResponse",
    "StreamRunSigners",
    "StreamSpan",
    "ListStreamSubscriptionsRequest",
    "ListStreamSubscriptionsResponse",
    "StreamSubscription",
    "StreamRunAck",
    "ListStreamGapsRequest",
    "ListStreamGapsResponse",
    "StreamGapEntry",
    "ListStreamAnchorsRequest",
    "ListStreamAnchorsResponse",
    "StreamAnchor",
    // The application-consistent snapshot (WP-7.8).
    "PrepareBackupResponse",
    "FinalizeBackupRequest",
    "FinalizeBackupResponse",
    "AbortBackupRequest",
    "AbortBackupResponse",
    "ListBackupsResponse",
    "Backup",
    // An operator's garbage collection (WP-7.11b).
    "PlanGcRequest",
    "PlanGcResponse",
    "RunGcRequest",
    "RunGcResponse",
    "GcReport",
    "GcEntry",
    "GcKept",
    // Where the volume stands, in the status (TS-5).
    "HostStorage",
    // A member's name and groups (iteration 02, WP-10.1, WP-10.3).
    "MemberGroups",
    "ChangeMemberRecordRequest",
    "ChangeMemberRecordResponse",
    // An audit trail checkpointed on demand (BUG-0081).
    "CheckpointAuditRequest",
    "CheckpointAuditResponse",
    // A member's audit trail refused as a fork, in its member view (BUG-0154).
    // An operator's acceptance of a gap in imported history (BUG-0128).
    "AcceptImportGapsRequest",
    "AcceptImportGapsResponse",
    // The Authority Plane of a `control` relationship (iteration 05, WP-38.3).
    "MembershipAuthority",
    // Where a member said it is reached (iteration 05, WP-38.4).
    "MemberEndpoints",
    // Where a member's task stands by its lease and offline grace (BUG-0437).
    "TaskLease",
    // The grants (`req1-iam-community.md`, Grants and delegation): shaped from the specification
    // ahead of their handlers, listed unmapped in `membership.json` until WP-24 serves them.
    "Grant",
    "CreateGrantRequest",
    "ListGrantsRequest",
    "ListGrantsResponse",
    "GetGrantRequest",
    "GetGrantResponse",
    "GrantChangeRequest",
    "GrantResponse",
    "ManagementAnswer",
    // Key registration at a Control Plane of this Host, on the Peer API (`req1-iam-community.md`
    // Memberships, step 3; Key registration).
    "RegistrationChallengeResponse",
    "EnrollHostRequest",
    "EnrollHostResponse",
    "RegisterKeysRequest",
    "RegisterKeysResponse",
    // `audit.ship` and `inventory.report` to the Audit and Inventory Plane of this Host, on the
    // Peer API (`req1-iam-community.md` Audit Plane; Inventory Plane).
    "ShipRequest",
    "ReportRequest",
    "HeartbeatRequest",
    "DeliveryAck",
];

/// Every message outside [`SHAPED`] is empty: no field number is assigned ahead of the contract.
#[test]
fn test_no_unserved_operations_api_message_assigns_a_field_number_yet() {
    let source: String = [
        "host/v1/common.proto",
        "host/v1/host.proto",
        "membership/v1/membership.proto",
        "stream/v1/stream.proto",
    ]
    .map(|file| {
        let root = permguard_conformance::contracts::root().join("proto/permguard");
        std::fs::read_to_string(root.join(file)).expect("the proto is checked in")
    })
    .concat();
    let shaped: BTreeSet<&str> = SHAPED.iter().copied().collect();
    let mut current: Option<String> = None;
    let mut offences = Vec::new();
    let mut seen = BTreeSet::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("message ") {
            let name = rest.split([' ', '{']).next().unwrap_or_default().to_owned();
            if trimmed.ends_with("{}") {
                current = None;
            } else {
                current = Some(name.clone());
            }
            seen.insert(name);
            continue;
        }
        if trimmed == "}" {
            current = None;
            continue;
        }
        let field = !trimmed.starts_with("//")
            && trimmed.ends_with(';')
            && trimmed
                .rsplit_once(" = ")
                .is_some_and(|(_, number)| number.trim_end_matches(';').parse::<u32>().is_ok());
        if field
            && let Some(message) = &current
            && !shaped.contains(message.as_str())
        {
            offences.push(format!("{message}: `{trimmed}`"));
        }
    }
    assert!(
        offences.is_empty(),
        "field numbers assigned to messages no package serves: {offences:#?}"
    );
    for name in SHAPED {
        assert!(
            seen.contains(*name),
            "`{name}` is listed as shaped and is no message"
        );
    }
}
