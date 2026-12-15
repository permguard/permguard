// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The membership's golden vectors (`contracts/vectors/membership.json`, WP-4.1), computed by an
//! independent generator and reproduced here byte for byte by the Rust codecs.

#![allow(clippy::expect_used)]

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Selector;
use permguard_core::domains::protected;
use permguard_host::membership::record::{Capability, ContractRole, MessageKind};
use permguard_host::membership::record::{
    EnrollRequest, Entry, HostRef, Invitation, Kind, LeasePolicy, Limits, Manifest, Pending,
    RingPin, RingStatement, Role, Status, Task, TaskType, chain, manifest_digest, request_digest,
};
use permguard_host::membership::{token_proof, token_public};

/// The member's one contract: the provider of `decisions.ship`, version 1 (WP-4.4).
fn capability() -> Capability {
    Capability {
        task_type: TaskType::DecisionsShip,
        version: 1,
        role: ContractRole::Provider,
    }
}
use permguard_host::session::record::{Hello, Operation, Role as SessionRole, Transcript};
use permguard_objects::cose::Sign1;
use permguard_objects::crypto::suite::Suite;
use permguard_objects::digest::Digest;
use serde_json::Value;

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/vectors/membership.json"
    ))
    .expect("the vectors read");
    serde_json::from_str(&text).expect("the vectors parse")
}

fn hex(value: &Value) -> Vec<u8> {
    let text = value.as_str().expect("hex text");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn id(value: &Value) -> [u8; 16] {
    hex(value).try_into().expect("16 bytes")
}

fn text(value: &Value) -> String {
    value.as_str().expect("text").to_owned()
}

const AT: u64 = 1_800_000_000;

fn task() -> Task {
    Task {
        version: 1,
        task_id: "decisions".to_owned(),
        task_type: TaskType::DecisionsShip,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        resource_types: vec!["decision".to_owned()],
        required: true,
        limits: Limits {
            max_body_bytes: 1_048_576,
            max_concurrency: 4,
            max_rate_per_minute: 600,
            max_batch_records: 1000,
            retention_seconds: 2_592_000,
        },
        assurance_requirements: Vec::new(),
    }
}

#[test]
fn the_membership_records_are_the_bytes_the_independent_generator_computed() {
    let v = vectors();
    let coordinator = HostRef {
        host_id: id(&v["coordinator"]["host_id"]),
        epoch: 1,
        fingerprint: text(&v["coordinator"]["fingerprint"]),
    };
    let member = HostRef {
        host_id: id(&v["member"]["host_id"]),
        epoch: 1,
        fingerprint: text(&v["member"]["fingerprint"]),
    };
    let invite_id = id(&v["invite_id"]);
    let membership_id = id(&v["membership_id"]);
    let token = hex(&v["token"]);
    let token_key = token_public(&token);
    assert_eq!(token_key.to_vec(), hex(&v["token_key"]));

    let invitation = Invitation {
        invite_id,
        token_key,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task()],
        expires: AT + 86_400,
        expected_fingerprint: Some(member.fingerprint.clone()),
        min_assurance: None,
        max_uses: 1,
        created_at: AT,
        created_by: "spiffe://acme/operators/root".to_owned(),
        groups: None,
        name: None,
    };
    assert_eq!(invitation.encode().expect("encodes"), hex(&v["invitation"]));
    assert_eq!(
        Invitation::decode(&hex(&v["invitation"])).expect("decodes"),
        invitation
    );

    let exporter: [u8; 32] = hex(&v["exporter"]).try_into().expect("32 bytes");
    let proof = token_proof(&token, &coordinator.host_id, &member.host_id, &exporter);
    assert_eq!(proof.to_vec(), hex(&v["token_proof"]));

    let statement = RingStatement {
        ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
        epoch: 1,
        suite: Suite::Ed25519Sha256V1,
        keys: vec![text(&v["ring_statement"]["jwk"])],
        binding: hex(&v["ring_statement"]["binding"]),
    };
    let request = EnrollRequest {
        endpoints: None,
        capabilities: vec![capability()],
        invite_id,
        token_proof: proof,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task()],
        member: member.clone(),
        ring_statements: vec![statement.clone()],
        groups: Some(vec!["eu".to_owned()]),
        name: Some("dp-eu-1".to_owned()),
        authority: None,
    };
    let request_bytes = request.encode().expect("encodes");
    assert_eq!(request_bytes, hex(&v["request"]["bytes"]));
    assert_eq!(
        request_digest(&request_bytes).to_string(),
        text(&v["request"]["digest"])
    );
    assert_eq!(
        EnrollRequest::decode(&request_bytes).expect("decodes"),
        request
    );

    // The hello and transcript of an enrollment session carry the request's digest.
    let hello = Hello::decode(&hex(&v["hello"])).expect("the hello decodes");
    assert_eq!(hello.operation, Operation::Enroll);
    assert_eq!(hello.request_digest, Some(request_digest(&request_bytes)));
    assert_eq!(hello.encode().expect("encodes"), hex(&v["hello"]));
    let transcript =
        Transcript::decode(&hex(&v["transcript_initiator"])).expect("the transcript decodes");
    assert_eq!(
        transcript.request_digest,
        Some(request_digest(&request_bytes))
    );
    assert_eq!(transcript.signer, SessionRole::Initiator);
    assert_eq!(
        transcript.encode().expect("encodes"),
        hex(&v["transcript_initiator"])
    );

    let ring_digest: [u8; 32] = hex(&v["ring_statement"]["digest"])
        .try_into()
        .expect("32 bytes");
    let manifest = |epoch: u64, status: Status, previous: Option<Digest>| Manifest {
        membership_id,
        coordinator: coordinator.clone(),
        member: member.clone(),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task()],
        member_assurance: AssuranceProfile::Production,
        min_assurance: None,
        assurance_binding: None,
        ring_pins: vec![RingPin {
            retiring: false,
            owner: Role::Member,
            ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
            epoch: 1,
            key_set_digest: ring_digest,
            binding: statement.binding.clone(),
        }],
        epoch,
        lease_policy: LeasePolicy {
            max_session_seconds: 3600,
            offline_grace_seconds: 86_400,
            clock_skew_seconds: 30,
            dormant_after_seconds: 2_592_000,
            revoke_after_seconds: 7_776_000,
        },
        previous,
        issued_at: AT + epoch,
        not_after: AT + 365 * 86_400,
        status,
        restore: None,
        member_record: member_record(&v),
    };
    let genesis = manifest(1, Status::Active, None);
    assert_eq!(
        genesis.encode().expect("encodes"),
        hex(&v["manifest_genesis"]["payload"])
    );
    let envelope = hex(&v["manifest_genesis"]["cose_sign1"]);
    let digest = manifest_digest(&envelope);
    assert_eq!(digest.to_string(), text(&v["manifest_genesis"]["digest"]));
    let operations = hex(&v["operations"]["public_key"]);
    let signed = Sign1::decode(&envelope).expect("a COSE_Sign1");
    assert_eq!(
        signed.header().expect("a header").kid,
        text(&v["operations"]["kid"]).into_bytes()
    );
    let payload = signed
        .verify(
            Suite::Ed25519Sha256V1,
            &operations,
            protected::MEMBERSHIP_MANIFEST,
        )
        .expect("verifies under the operations key");
    assert_eq!(Manifest::decode(payload).expect("decodes"), genesis);
    let successor = manifest(2, Status::Suspended, Some(digest));
    assert_eq!(
        successor.encode().expect("encodes"),
        hex(&v["manifest_successor"]["payload"])
    );

    let pending = Pending {
        capabilities: vec![capability()],
        membership_id,
        invite_id,
        coordinator,
        member,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task()],
        member_assurance: AssuranceProfile::Production,
        ring_statements: vec![statement],
        requested_at: AT + 1,
        coordinator_address: None,
        identity: None,
        groups: Some(vec!["eu".to_owned()]),
        name: Some("dp-eu-1".to_owned()),
        authority: None,
    };
    assert_eq!(pending.encode().expect("encodes"), hex(&v["pending"]));

    let genesis_chain = chain(None);
    assert_eq!(
        genesis_chain.to_string(),
        text(&v["journal"]["genesis_chain"])
    );
    let first = Entry {
        seq: 1,
        kind: Kind::Invited,
        subject: invite_id,
        epoch: None,
        at: AT,
        operation_id: None,
        previous: genesis_chain,
        detail: Some(hex(&v["invitation"])),
        statements: Vec::new(),
    };
    let first_bytes = first.encode().expect("encodes");
    assert_eq!(first_bytes, hex(&v["journal"]["first"]));
    let second = Entry {
        seq: 2,
        kind: Kind::Enrolled,
        subject: membership_id,
        epoch: None,
        at: AT + 1,
        operation_id: None,
        previous: chain(Some(&first_bytes)),
        detail: Some(hex(&v["pending"])),
        statements: Vec::new(),
    };
    let second_bytes = second.encode().expect("encodes");
    assert_eq!(second_bytes, hex(&v["journal"]["second"]));
    let third = Entry {
        seq: 3,
        kind: Kind::Manifest,
        subject: membership_id,
        epoch: Some(1),
        at: AT + 1,
        operation_id: Some([0x55; 16]),
        previous: chain(Some(&second_bytes)),
        detail: Some(envelope),
        statements: Vec::new(),
    };
    assert_eq!(
        third.encode().expect("encodes"),
        hex(&v["journal"]["third"])
    );
    assert_eq!(
        Entry::decode(&hex(&v["journal"]["third"])).expect("decodes"),
        third
    );
}

/// WP-4.2: the policy revision, the operator approval, the evidence, the claims, the result, the
/// binding, the nonce and a manifest carrying the binding, byte for byte.
#[test]
fn the_assurance_records_are_the_bytes_the_independent_generator_computed() {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use permguard_core::assurance::{Control, EvidenceClass};
    use permguard_host::membership::appraisal::{Policy, nonce};
    use permguard_host::membership::record::{
        AssuranceBinding, Claim, OperatorApproval, Verdict, evidence_digest, result_digest,
    };

    let v = vectors();
    let a = &v["assurance"];
    let coordinator = HostRef {
        host_id: id(&v["coordinator"]["host_id"]),
        epoch: 1,
        fingerprint: text(&v["coordinator"]["fingerprint"]),
    };
    let member = HostRef {
        host_id: id(&v["member"]["host_id"]),
        epoch: 1,
        fingerprint: text(&v["member"]["fingerprint"]),
    };
    let membership_id = id(&v["membership_id"]);
    let operator = "spiffe://acme/operators/root";

    let policy = Policy::new(
        BTreeMap::from([
            (Control::CustodyEncrypted, EvidenceClass::Declared),
            (Control::CustodyHsm, EvidenceClass::Attested),
            (
                Control::OperationsDualControl,
                EvidenceClass::OperatorApproved,
            ),
        ]),
        Duration::from_secs(2_592_000),
    );
    assert_eq!(
        policy.revision().to_string(),
        text(&a["policy"]["revision"])
    );

    let approval = OperatorApproval {
        membership_id,
        control: Control::OperationsDualControl,
        principal: operator.to_owned(),
        task_ids: vec!["decisions".to_owned()],
        reason: "dual control witnessed under change ticket 42".to_owned(),
        expires_at: AT + 7 * 86_400,
        approved_at: AT + 10,
    };
    assert_eq!(
        approval.encode().expect("encodes"),
        hex(&a["approval"]["bytes"])
    );
    let approval_digest = approval.digest().expect("digested");
    assert_eq!(approval_digest.to_string(), text(&a["approval"]["digest"]));

    let evidence = evidence_digest(
        &text(&a["evidence"]["verifier"]),
        &hex(&a["evidence"]["bytes"]),
    )
    .expect("digested");
    assert_eq!(evidence.to_string(), text(&a["evidence"]["digest"]));

    let claims = vec![
        Claim {
            control: Control::CustodyEncrypted,
            class: EvidenceClass::Declared,
            by: "production".to_owned(),
            record: None,
        },
        Claim {
            control: Control::CustodyHsm,
            class: EvidenceClass::Attested,
            by: "tpm-quote".to_owned(),
            record: Some(evidence),
        },
        Claim {
            control: Control::OperationsDualControl,
            class: EvidenceClass::OperatorApproved,
            by: operator.to_owned(),
            record: Some(approval_digest),
        },
    ];
    let task_ids = vec!["decisions".to_owned()];
    let result = result_digest(&member, &task_ids, &policy.revision(), &claims).expect("digested");
    assert_eq!(result.to_string(), text(&a["result_digest"]));
    let binding = AssuranceBinding {
        member: member.clone(),
        task_ids,
        policy_revision: policy.revision(),
        claims,
        result_digest: result,
        appraised_by: operator.to_owned(),
        issued_at: AT + 10,
        expires_at: AT + 7 * 86_400,
        verdict: Verdict::Accepted,
    };
    assert_eq!(
        binding.encode().expect("encodes"),
        hex(&a["binding"]["bytes"])
    );
    assert_eq!(
        binding.digest().expect("digested").to_string(),
        text(&a["binding"]["digest"])
    );

    let genesis = Digest::parse(&text(&v["manifest_genesis"]["digest"])).expect("a digest");
    assert_eq!(
        nonce(&coordinator.host_id, &membership_id, &genesis).to_vec(),
        hex(&a["nonce"])
    );

    // While pending, the state is the plain digest of the pending record's bytes.
    let pending = Digest::compute(&hex(&v["pending"]));
    assert_eq!(
        nonce(&coordinator.host_id, &membership_id, &pending).to_vec(),
        hex(&a["nonce_pending"])
    );

    // The manifest carrying it at label 8 verifies under the operations key and reads back.
    let envelope = hex(&a["manifest"]["cose_sign1"]);
    let payload = Sign1::decode(&envelope)
        .expect("a COSE_Sign1")
        .verify(
            Suite::Ed25519Sha256V1,
            &hex(&v["operations"]["public_key"]),
            protected::MEMBERSHIP_MANIFEST,
        )
        .expect("verifies under the operations key")
        .to_vec();
    assert_eq!(payload, hex(&a["manifest"]["payload"]));
    let manifest = Manifest::decode(&payload).expect("decodes");
    assert_eq!(manifest.assurance_binding, Some(binding));
    assert_eq!(manifest.coordinator, coordinator);
    assert_eq!(manifest.encode().expect("encodes"), payload);
}

/// WP-4.3: the lease request, the lease and its signature under the operations key, the channel
/// binding, the answer, a task message and its answer, and the journal entry of a hold, byte for
/// byte.
#[test]
fn the_task_session_records_are_the_bytes_the_independent_generator_computed() {
    use permguard_host::membership::record::{
        Lease, LeaseAnswer, LeaseRequest, TaskAnswer, TaskMessage, channel_binding,
    };

    let v = vectors();
    let t = &v["task"];
    let membership_id = id(&v["membership_id"]);
    let member_boot: [u8; 16] = hex(&t["member_boot_id"]).try_into().expect("16 bytes");
    let coordinator_boot: [u8; 16] = hex(&t["coordinator_boot_id"]).try_into().expect("16 bytes");
    let resource = text(&t["resource"]);

    let request = LeaseRequest {
        membership_id,
        task_id: "decisions".to_owned(),
        epoch: 1,
        resource: resource.clone(),
        member_boot_id: member_boot,
        evidence: Vec::new(),
    };
    assert_eq!(request.encode().expect("encodes"), hex(&t["lease_request"]));
    assert_eq!(
        LeaseRequest::decode(&hex(&t["lease_request"])).expect("decodes"),
        request
    );

    let exporter: [u8; 32] = hex(&v["exporter"]).try_into().expect("32 bytes");
    assert_eq!(
        channel_binding(&exporter).to_vec(),
        hex(&t["channel_binding"])
    );
    let lease = Lease {
        membership_id,
        task_id: "decisions".to_owned(),
        epoch: 1,
        coordinator: id(&v["coordinator"]["host_id"]),
        member: id(&v["member"]["host_id"]),
        coordinator_boot_id: coordinator_boot,
        member_boot_id: member_boot,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        resource,
        limits: task().limits,
        issued_at: AT + 20,
        expires_at: AT + 3620,
        channel_binding: channel_binding(&exporter),
        binding_digest: None,
    };
    assert_eq!(
        lease.encode().expect("encodes"),
        hex(&t["lease"]["payload"])
    );
    let payload = Sign1::decode(&hex(&t["lease"]["cose_sign1"]))
        .expect("a COSE_Sign1")
        .verify(
            Suite::Ed25519Sha256V1,
            &hex(&v["operations"]["public_key"]),
            protected::MEMBERSHIP_LEASE,
        )
        .expect("verifies under the operations key")
        .to_vec();
    assert_eq!(Lease::decode(&payload).expect("decodes"), lease);

    let answer = LeaseAnswer {
        lease: hex(&t["lease"]["cose_sign1"]),
        manifest: None,
    };
    assert_eq!(answer.encode().expect("encodes"), hex(&t["lease_answer"]));
    let message = TaskMessage {
        kind: MessageKind::Handler,
        membership_id,
        task_id: "decisions".to_owned(),
        epoch: 1,
        request_id: "r-1".to_owned(),
        body: b"hello".to_vec(),
    };
    assert_eq!(message.encode().expect("encodes"), hex(&t["task_message"]));
    assert_eq!(
        TaskMessage::decode(&hex(&t["task_message"])).expect("decodes"),
        message
    );
    let reply = TaskAnswer {
        request_id: "r-1".to_owned(),
        body: b"echo:hello".to_vec(),
    };
    assert_eq!(reply.encode().expect("encodes"), hex(&t["task_answer"]));

    // Every optional label: evidence, the binding digest, the revised manifest.
    let a = &v["assurance"];
    let with_evidence = LeaseRequest {
        evidence: vec![(
            text(&a["evidence"]["verifier"]),
            hex(&a["evidence"]["bytes"]),
        )],
        ..request.clone()
    };
    assert_eq!(
        with_evidence.encode().expect("encodes"),
        hex(&t["lease_request_evidence"])
    );
    assert_eq!(
        LeaseRequest::decode(&hex(&t["lease_request_evidence"])).expect("decodes"),
        with_evidence
    );
    let bound = Lease {
        epoch: 2,
        binding_digest: Some(Digest::parse(&text(&a["binding"]["digest"])).expect("a digest")),
        ..lease.clone()
    };
    assert_eq!(
        bound.encode().expect("encodes"),
        hex(&t["lease_bound"]["payload"])
    );
    let revised = LeaseAnswer {
        lease: hex(&t["lease_bound"]["cose_sign1"]),
        manifest: Some(hex(&a["manifest"]["cose_sign1"])),
    };
    assert_eq!(
        revised.encode().expect("encodes"),
        hex(&t["lease_answer_revised"])
    );
    assert_eq!(
        LeaseAnswer::decode(&hex(&t["lease_answer_revised"])).expect("decodes"),
        revised
    );

    let held = Entry::decode(&hex(&t["held"])).expect("decodes");
    assert_eq!(held.kind, Kind::Held);
    assert_eq!(held.epoch, Some(7));
    assert_eq!(held.previous, chain(Some(&hex(&v["journal"]["third"]))));
    assert_eq!(held.encode().expect("encodes"), hex(&t["held"]));
}

/// The task router's records (WP-4.4): a progress report, its message and answer, the report as
/// the coordinator keeps it, the last session, a watch's request, event and heartbeat, and a
/// replay entry.
#[test]
fn the_task_router_records_are_the_bytes_the_independent_generator_computed() {
    use permguard_host::membership::record::{
        KeptProgress, LastSession, ProgressAnswer, ProgressResource, ReplayEntry, TaskAnswer,
        TaskMessage, TaskProgress, WatchEvent, WatchHint, WatchRequest,
    };

    let v = vectors();
    let r = &v["router"];
    let t = &v["task"];
    let membership_id = id(&v["membership_id"]);
    let member_boot_id = id(&t["member_boot_id"]);
    let checkpoint = Digest::parse(&text(&r["checkpoint"])).expect("a digest");
    let progress = TaskProgress {
        membership_id,
        task_id: "decisions".to_owned(),
        manifest_epoch: 1,
        member_boot_id,
        report_seq: 7,
        reported_at: AT + 40,
        resources: vec![
            ProgressResource {
                resource: text(&t["resource"]),
                state: "serving".to_owned(),
                frontier: Some("42".to_owned()),
                checkpoint_digest: Some(checkpoint.clone()),
                verified_at: Some(AT + 39),
                reason: Some("the last round verified".to_owned()),
            },
            ProgressResource {
                resource: "plane/data/tenant/application/profile/native/zone/z2".to_owned(),
                state: "stale".to_owned(),
                frontier: None,
                checkpoint_digest: None,
                verified_at: None,
                reason: None,
            },
        ],
    };
    let bytes = progress.encode().expect("encodes");
    assert_eq!(bytes, hex(&r["progress"]));
    assert_eq!(TaskProgress::decode(&bytes).expect("decodes"), progress);

    let message = TaskMessage {
        membership_id,
        task_id: "decisions".to_owned(),
        epoch: 1,
        request_id: "progress-7".to_owned(),
        body: bytes.clone(),
        kind: MessageKind::Progress,
    };
    assert_eq!(
        message.encode().expect("encodes"),
        hex(&r["progress_message"])
    );
    assert_eq!(
        TaskMessage::decode(&hex(&r["progress_message"])).expect("decodes"),
        message
    );
    let answer = ProgressAnswer {
        report_seq: 7,
        received_at: AT + 41,
    };
    assert_eq!(
        answer.encode().expect("encodes"),
        hex(&r["progress_answer"])
    );
    let kept = KeptProgress {
        report: bytes,
        received_at: AT + 41,
    };
    assert_eq!(kept.encode().expect("encodes"), hex(&r["kept_progress"]));
    assert_eq!(
        KeptProgress::decode(&hex(&r["kept_progress"])).expect("decodes"),
        kept
    );
    let last = LastSession {
        at: AT + 20,
        member_boot_id,
    };
    assert_eq!(last.encode().expect("encodes"), hex(&r["last_session"]));

    // Positions given out of order encode in order, as the generator wrote them.
    let watch = WatchRequest {
        positions: vec![
            ("zone/z1/ledger/l2".to_owned(), 9),
            ("zone/z1/ledger/l1".to_owned(), 3),
        ],
    };
    assert_eq!(watch.encode().expect("encodes"), hex(&r["watch_request"]));
    let event = WatchEvent {
        hints: vec![WatchHint {
            key: "zone/z1/ledger/l1".to_owned(),
            head: checkpoint.to_string(),
            counter: 4,
        }],
    };
    assert_eq!(event.encode().expect("encodes"), hex(&r["watch_event"]));
    assert_eq!(
        WatchEvent::decode(&hex(&r["watch_event"])).expect("decodes"),
        event
    );
    assert_eq!(
        WatchEvent { hints: Vec::new() }.encode().expect("encodes"),
        hex(&r["heartbeat"])
    );

    let message_bytes = hex(&t["task_message"]);
    let entry = ReplayEntry {
        task_id: "decisions".to_owned(),
        request_id: "r-1".to_owned(),
        message_digest: permguard_host::membership::replay::message_digest(
            &message_bytes,
            &text(&t["resource"]),
        ),
        answer: TaskAnswer {
            request_id: "r-1".to_owned(),
            body: b"echo:hello".to_vec(),
        }
        .encode()
        .expect("encodes"),
        seq: 1030,
    };
    assert_eq!(entry.encode().expect("encodes"), hex(&r["replay_entry"]));
    assert_eq!(
        ReplayEntry::decode(&hex(&r["replay_entry"])).expect("decodes"),
        entry
    );
}

/// The ring re-pin's records (WP-4.5): the member's statement at its ring's next epoch as a
/// `repin` message carries it, the manifest that pins it with the replaced set retiring, a cutover
/// and its message, an acknowledgement and a delivery.
#[test]
fn the_ring_repin_records_are_the_bytes_the_independent_generator_computed() {
    use permguard_host::membership::record::{Acknowledgement, Cutover, Delivered, TaskMessage};

    let v = vectors();
    let r = &v["repin"];
    let membership_id = id(&v["membership_id"]);
    let statement = RingStatement {
        ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
        epoch: 2,
        suite: Suite::Ed25519Sha256V1,
        keys: vec![text(&v["ring_statement"]["jwk"])],
        binding: hex(&r["binding"]),
    };
    let bytes = statement.encode().expect("encodes");
    assert_eq!(bytes, hex(&r["ring_statement"]));
    assert_eq!(RingStatement::decode(&bytes).expect("decodes"), statement);
    let message = TaskMessage {
        membership_id,
        task_id: "decisions".to_owned(),
        epoch: 1,
        request_id: format!(
            "repin-{}-2",
            permguard_host::keys::ring::testing::DATA_ATTEST
        ),
        body: bytes,
        kind: MessageKind::Repin,
    };
    assert_eq!(message.encode().expect("encodes"), hex(&r["repin_message"]));

    // The re-pinned manifest: the new set current, the one it replaced retiring.
    let envelope = hex(&r["manifest"]["cose_sign1"]);
    let payload = Sign1::decode(&envelope)
        .expect("a COSE_Sign1")
        .verify(
            Suite::Ed25519Sha256V1,
            &hex(&v["operations"]["public_key"]),
            protected::MEMBERSHIP_MANIFEST,
        )
        .expect("verifies under the operations key")
        .to_vec();
    assert_eq!(payload, hex(&r["manifest"]["payload"]));
    let manifest = Manifest::decode(&payload).expect("decodes");
    let genesis = hex(&v["manifest_genesis"]["cose_sign1"]);
    assert_eq!(manifest.previous, Some(manifest_digest(&genesis)));
    let ring_digest: [u8; 32] = hex(&r["ring_digest"]).try_into().expect("32 bytes");
    let old_digest: [u8; 32] = hex(&v["ring_statement"]["digest"])
        .try_into()
        .expect("32 bytes");
    assert_eq!(
        manifest.ring_pins,
        vec![
            RingPin {
                owner: Role::Member,
                ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
                epoch: 2,
                key_set_digest: ring_digest,
                binding: hex(&r["binding"]),
                retiring: false,
            },
            RingPin {
                owner: Role::Member,
                ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
                epoch: 1,
                key_set_digest: old_digest,
                binding: hex(&v["ring_statement"]["binding"]),
                retiring: true,
            },
        ]
    );
    assert_eq!(manifest.encode().expect("encodes"), payload);

    let cutover = Cutover {
        ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
        epoch: 2,
        streams: vec![
            ("permguard.events".to_owned(), 7),
            ("permguard.decisions".to_owned(), 41),
        ],
    };
    let bytes = cutover.encode().expect("encodes");
    assert_eq!(bytes, hex(&r["cutover"]));
    let message = TaskMessage {
        membership_id,
        task_id: "decisions".to_owned(),
        epoch: 2,
        request_id: format!(
            "cutover-{}-2",
            permguard_host::keys::ring::testing::DATA_ATTEST
        ),
        body: bytes,
        kind: MessageKind::Cutover,
    };
    assert_eq!(
        message.encode().expect("encodes"),
        hex(&r["cutover_message"])
    );
    let acknowledgement = Acknowledgement {
        ring: permguard_host::keys::ring::testing::DATA_ATTEST.to_owned(),
        epoch: 2,
        stream: "permguard.decisions".to_owned(),
        through_seq: 40,
    };
    assert_eq!(
        acknowledgement.encode().expect("encodes"),
        hex(&r["acknowledgement"])
    );
    assert_eq!(
        Delivered {
            epoch: 2,
            at: AT + 102,
        }
        .encode()
        .expect("encodes"),
        hex(&r["delivered"])
    );
}

/// WP-4.7: the `zone.secrets` records, a request, its task message, a delivery, a confirmation
/// and a receipt, are the bytes the independent generator computed.
#[test]
fn the_zone_secrets_records_are_the_bytes_the_independent_generator_computed() {
    use permguard_host::membership::record::TaskMessage;
    use permguard_host::membership::zone::{Confirmation, Delivery, Receipt, Request, Tuple};
    use permguard_host::secrets::ZonePurpose;

    let v = vectors();
    let z = &v["zone"];
    let (zone, ledger) = (id(&z["zone"]), id(&z["ledger"]));
    let pseudonym = Tuple {
        purpose: ZonePurpose::AuditPseudonym,
        zone,
        scope: zone,
        version: 1,
    };
    let tag = Tuple {
        purpose: ZonePurpose::DecisionCommitment,
        zone,
        scope: ledger,
        version: 1,
    };
    let request = Request::Deliver.encode().expect("encodes");
    assert_eq!(request, hex(&z["request"]));
    let message = TaskMessage {
        membership_id: id(&v["membership_id"]),
        task_id: "zone-keys".to_owned(),
        epoch: 3,
        request_id: "zone-deliver-3".to_owned(),
        body: request,
        kind: MessageKind::Handler,
    };
    assert_eq!(message.encode().expect("encodes"), hex(&z["message"]));
    let delivery = Delivery::of([(tag, [0x22; 32]), (pseudonym, [0x11; 32])]);
    let bytes = delivery.encode().expect("encodes");
    assert_eq!(
        bytes.to_vec(),
        hex(&z["delivery"]),
        "in order, whatever the input"
    );
    assert_eq!(Delivery::decode(&bytes).expect("decodes").keys.len(), 2);
    let confirm = Request::Confirm(vec![
        Confirmation {
            tuple: pseudonym,
            mac: [0x33; 32],
        },
        Confirmation {
            tuple: tag,
            mac: [0x44; 32],
        },
    ]);
    assert_eq!(confirm.encode().expect("encodes"), hex(&z["confirm"]));
    let receipt = Receipt {
        epoch: 3,
        confirmed_at: 1_800_000_100,
        transcript_digest: [0x55; 32],
        tuples: vec![pseudonym, tag],
        resource: text(&z["resource"]),
    };
    let bytes = receipt.encode().expect("encodes");
    assert_eq!(bytes, hex(&z["receipt"]));
    assert_eq!(Receipt::decode(&bytes).expect("decodes"), receipt);
}

/// The member record the vectors sign (WP-10.1).
fn member_record(v: &serde_json::Value) -> permguard_host::membership::record::MemberRecord {
    let id = hex(&v["member_record"]["member_id"]);
    permguard_host::membership::record::MemberRecord {
        member_id: id.try_into().expect("16 bytes"),
        name: "dp-eu-1".to_owned(),
        groups: vec!["eu".to_owned()],
    }
}
