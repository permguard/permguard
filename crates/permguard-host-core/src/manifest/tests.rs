// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_objects::cbor;

use super::*;

/// A space of the Host `byte` names.
fn host(byte: u8) -> SpaceRef {
    let mut host_id = [byte; 16];
    host_id[6] = (host_id[6] & 0x0F) | 0x70;
    host_id[8] = (host_id[8] & 0x3F) | 0x80;
    SpaceRef {
        identifier: PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/local",
        )
        .expect("an identifier"),
        plane_id: [0x24; 16],
        host_id: HostId::from_bytes(host_id),
        epoch: 1,
        fingerprint: format!("sha256:{}", "ab".repeat(32)),
    }
}

fn limits() -> Limits {
    Limits {
        max_body_bytes: 1024,
        max_concurrency: 2,
        max_rate_per_minute: 60,
        max_batch_records: 10,
        retention_seconds: 3600,
    }
}

/// A task its member provides, required, over `plane/data/*`.
fn task() -> Task {
    Task {
        task_id: "decisions".to_owned(),
        task_type: TaskType::DECISIONS_SHIP,
        provider: Role::Member,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        resource_types: Vec::new(),
        required: true,
        limits: limits(),
        assurance_requirements: Vec::new(),
        version: 1,
    }
}

fn policy() -> LeasePolicy {
    LeasePolicy {
        max_session_seconds: 3600,
        offline_grace_seconds: 600,
        clock_skew_seconds: 30,
        dormant_after_seconds: 86_400,
        revoke_after_seconds: 2 * 86_400,
    }
}

fn manifest(epoch: u64) -> Manifest {
    Manifest {
        membership_id: *host(0x44).host_id.as_bytes(),
        coordinator: host(0x11),
        member: host(0x22),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task()],
        member_assurance: AssuranceProfile::Production,
        min_assurance: Some(AssuranceProfile::Development),
        assurance_binding: None,
        epoch,
        lease_policy: policy(),
        previous: (epoch > 1).then(|| Digest::compute(b"previous")),
        issued_at: 10,
        not_after: 20,
        status: Status::Active,
        restore: None,
        member_record: MemberRecord::test(),
    }
}

#[test]
fn a_manifest_reads_back_and_refuses_a_foreign_label() {
    let manifest = manifest(2);
    let bytes = manifest.encode().expect("encodes");
    assert_eq!(Manifest::decode(&bytes).expect("reads back"), manifest);
    let mut value = cbor::decode_canonical(&bytes).expect("canonical");
    if let Value::Map(pairs) = &mut value {
        pairs.push((Value::Int(99), Value::Int(0)));
    }
    assert!(Manifest::decode(&cbor::encode(&value).expect("encodes")).is_err());
}

/// ISO-007: a task type is read by its grammar, so a record names a task this Host has no contract
/// of; what is no name is malformed.
#[test]
fn a_task_type_is_a_name_and_what_is_none_is_refused() {
    let longest = format!("fixture.{}", "r".repeat(MAX_TASK_TYPE_BYTES - 8));
    for name in [
        "policy.mirror",
        "fixture.report",
        "acme-billing.usage.v2",
        longest.as_str(),
    ] {
        assert_eq!(name.parse::<TaskType>().expect(name).as_str(), name);
    }
    for name in [
        "",
        "mirror",
        ".mirror",
        "policy.",
        "policy..mirror",
        "Policy.mirror",
        "policy.2mirror",
        "policy.-mirror",
        "policy.mirror ",
        "policy/mirror",
        "pol\u{ee}cy.mirror",
        format!("{longest}r").as_str(),
    ] {
        let refused = name.parse::<TaskType>().expect_err(name).to_string();
        assert!(
            refused.contains("is not the name of a task type"),
            "{refused}"
        );
    }
}

/// ISO-007: capabilities are signed in the order of their types, so Permguard's five keep the
/// order the records in force have, and any other sorts after them by its name.
#[test]
fn permguards_own_task_types_sort_first_in_the_order_the_records_have() {
    let ordered = [
        TaskType::POLICY_MIRROR,
        TaskType::DECISIONS_SHIP,
        TaskType::EVENTS_SHIP,
        TaskType::EVENTS_IMPORT,
        TaskType::ZONE_SECRETS,
        TaskType::named("acme.audit"),
        TaskType::named("fixture.report"),
    ];
    let mut sorted = ordered;
    sorted.reverse();
    sorted.sort_unstable();
    assert_eq!(sorted, ordered);
}

#[test]
fn a_task_names_a_provider_and_the_other_role_its_consumer() {
    let bytes = manifest(1).encode().expect("encodes");
    let mut value = cbor::decode_canonical(&bytes).expect("canonical");
    if let Value::Map(pairs) = &mut value
        && let Some((_, Value::Array(tasks))) =
            pairs.iter_mut().find(|(key, _)| *key == Value::Int(5))
        && let Value::Map(task) = &mut tasks[0]
        && let Some((_, role)) = task.iter_mut().find(|(key, _)| *key == Value::Int(3))
    {
        *role = Value::Text("coordinator".to_owned());
    }
    let swapped = cbor::encode(&value).expect("encodes");
    assert!(Manifest::decode(&swapped).is_err());
}

#[test]
fn only_the_transitions_of_the_table_are_allowed() {
    use Status::*;
    let all = [
        Pending, Active, Suspended, Revoked, Rejected, Expired, Orphaned,
    ];
    let allowed = [
        (Pending, Active),
        (Pending, Rejected),
        (Pending, Expired),
        (Active, Suspended),
        (Active, Expired),
        (Active, Revoked),
        (Active, Active),
        (Suspended, Active),
        (Suspended, Expired),
        (Suspended, Revoked),
        // A revision in place: the member renamed or regrouped (WP-10.3).
        (Suspended, Suspended),
        (Pending, Orphaned),
        (Active, Orphaned),
        (Suspended, Orphaned),
    ];
    for from in all {
        for to in all {
            assert_eq!(
                from.allows(to),
                allowed.contains(&(from, to)),
                "{from} → {to}"
            );
        }
    }
    for terminal in [Revoked, Rejected, Expired, Orphaned] {
        assert!(terminal.is_terminal());
    }
}

#[test]
fn a_manifest_names_its_predecessor_except_at_genesis_and_a_lease_policy_orders_its_clocks() {
    let mut genesis = manifest(1);
    genesis.previous = Some(Digest::compute(b"x"));
    assert!(Manifest::decode(&genesis.encode().expect("encodes")).is_err());
    let mut orphan = manifest(2);
    orphan.previous = None;
    assert!(Manifest::decode(&orphan.encode().expect("encodes")).is_err());

    let mut inverted = manifest(1);
    inverted.lease_policy.revoke_after_seconds = inverted.lease_policy.dormant_after_seconds;
    assert!(Manifest::decode(&inverted.encode().expect("encodes")).is_err());
}

#[test]
fn limits_narrow_field_by_field() {
    let wide = limits();
    let mut narrow = limits();
    narrow.max_concurrency = 1;
    assert!(narrow.within(&wide));
    narrow.retention_seconds = wide.retention_seconds + 1;
    assert!(!narrow.within(&wide));
}

/// A binding of `manifest(2)`'s member for its task: one declared claim, one approved.
fn binding() -> AssuranceBinding {
    let claims = vec![
        Claim {
            control: Control::CustodyEncrypted,
            class: EvidenceClass::Declared,
            by: "production".to_owned(),
            record: None,
        },
        Claim {
            control: Control::OperationsDualControl,
            class: EvidenceClass::OperatorApproved,
            by: "spiffe://acme/operators/root".to_owned(),
            record: Some(Digest::compute(b"approval")),
        },
    ];
    let task_ids = vec!["decisions".to_owned()];
    let policy_revision = Digest::compute(b"policy");
    AssuranceBinding {
        result_digest: result_digest(&host(0x22), &task_ids, &policy_revision, &claims)
            .expect("digested"),
        member: host(0x22),
        task_ids,
        policy_revision,
        claims,
        appraised_by: "spiffe://acme/operators/root".to_owned(),
        issued_at: 10,
        expires_at: 20,
        verdict: Verdict::Accepted,
    }
}

/// WP-4.2: a manifest's binding reads back, and what it does not name, or names wrongly, is
/// refused.
#[test]
fn a_binding_round_trips_and_refuses_what_it_does_not_name() {
    // The binding's task requires both controls it claims.
    let mut requiring = task();
    requiring.assurance_requirements = vec![
        Control::CustodyEncrypted.name().to_owned(),
        Control::OperationsDualControl.name().to_owned(),
    ];
    let with = |binding: AssuranceBinding| Manifest {
        assurance_binding: Some(binding),
        tasks: vec![requiring.clone()],
        ..manifest(2)
    };
    let held = with(binding());
    let bytes = held.encode().expect("encodes");
    assert_eq!(Manifest::decode(&bytes).expect("reads back"), held);
    let refused = |binding: AssuranceBinding, why: &str| {
        let bytes = with(binding).encode().expect("encodes");
        assert!(Manifest::decode(&bytes).is_err(), "{why}");
    };
    // Its digest is over what it says, recomputed.
    refused(
        AssuranceBinding {
            result_digest: Digest::compute(b"other"),
            ..binding()
        },
        "a result digest of something else",
    );
    // A binding names the manifest's own member and tasks it grants.
    let mut other = binding();
    other.member = host(0x33);
    other.result_digest = result_digest(
        &other.member,
        &other.task_ids,
        &other.policy_revision,
        &other.claims,
    )
    .expect("digested");
    refused(other, "another member");
    let mut ungranted = binding();
    ungranted.task_ids = vec!["events".to_owned()];
    ungranted.result_digest = result_digest(
        &ungranted.member,
        &ungranted.task_ids,
        &ungranted.policy_revision,
        &ungranted.claims,
    )
    .expect("digested");
    refused(ungranted, "a task the manifest does not grant");
    // A task that requires no control is never in a binding.
    let unrequiring = Manifest {
        assurance_binding: Some(binding()),
        ..manifest(2)
    };
    assert!(Manifest::decode(&unrequiring.encode().expect("encodes")).is_err());
    // Claims sorted by name, each once; a declaration has no record and nothing else lacks one.
    let resealed = |mut binding: AssuranceBinding| {
        binding.result_digest = result_digest(
            &binding.member,
            &binding.task_ids,
            &binding.policy_revision,
            &binding.claims,
        )
        .expect("digested");
        binding
    };
    let mut unsorted = binding();
    unsorted.claims.reverse();
    refused(resealed(unsorted), "claims out of order");
    let mut twice = binding();
    twice.claims[1] = twice.claims[0].clone();
    refused(resealed(twice), "a control claimed twice");
    let mut recorded = binding();
    recorded.claims[0].record = Some(Digest::compute(b"x"));
    refused(resealed(recorded), "a declaration with a record");
    let mut bare = binding();
    bare.claims[1].record = None;
    refused(resealed(bare), "an approval without its record");
    // A claim spells its control and class exactly: a record has one encoding.
    for (control, class) in [
        (" custody.encrypted", "declared"),
        (Control::CustodyEncrypted.name(), "declared "),
    ] {
        let bytes = with(binding()).encode().expect("encodes");
        let mut value = cbor::decode_canonical(&bytes).expect("canonical");
        if let Value::Map(pairs) = &mut value {
            for (key, inner) in pairs.iter_mut() {
                if *key == Value::Int(8)
                    && let Value::Map(fields) = inner
                {
                    for (label, claims) in fields.iter_mut() {
                        if *label == Value::Int(4)
                            && let Value::Array(claims) = claims
                            && let Value::Map(first) = &mut claims[0]
                        {
                            first[0].1 = Value::Text(control.to_owned());
                            first[1].1 = Value::Text(class.to_owned());
                        }
                    }
                }
            }
        }
        assert!(
            Manifest::decode(&cbor::encode(&value).expect("encodes")).is_err(),
            "{control:?} {class:?}"
        );
    }
    let mut vouched = binding();
    vouched.claims[0].by = "spiffe://acme/operators/root".to_owned();
    refused(
        resealed(vouched),
        "a declaration vouched for by other than a profile",
    );
    let mut empty = binding();
    empty.claims.clear();
    refused(resealed(empty), "no claim");
    refused(
        AssuranceBinding {
            issued_at: 21,
            ..binding()
        },
        "expires before it was issued",
    );
    // A label the binding does not name.
    let mut value = cbor::decode_canonical(&bytes).expect("canonical");
    if let Value::Map(pairs) = &mut value {
        for (key, inner) in pairs.iter_mut() {
            if *key == Value::Int(8)
                && let Value::Map(binding) = inner
            {
                binding.push((Value::Int(99), Value::Int(0)));
            }
        }
    }
    assert!(Manifest::decode(&cbor::encode(&value).expect("encodes")).is_err());
    // A revoked binding reads back as revoked.
    let revoked = with(AssuranceBinding {
        verdict: Verdict::Revoked,
        ..binding()
    });
    assert_eq!(
        Manifest::decode(&revoked.encode().expect("encodes")).expect("reads back"),
        revoked
    );
}

/// A bound by name, and the edit that sets it to zero.
type Zeroed<T> = (&'static str, fn(&mut T));

/// WP-4.4 (review): a task's concurrency and rate are enforced, so neither may be 0.
#[test]
fn a_task_refuses_a_zero_concurrency_or_rate() {
    let task = |edit: fn(&mut Limits)| {
        let mut limits = limits();
        edit(&mut limits);
        Task {
            version: 1,
            task_id: "decisions".to_owned(),
            task_type: TaskType::DECISIONS_SHIP,
            provider: Role::Member,
            selector: permguard_core::authz::Selector::parse("plane/data/*").expect("a selector"),
            resource_types: Vec::new(),
            required: true,
            limits,
            assurance_requirements: Vec::new(),
        }
    };
    assert!(task(|_| {}).check().is_ok());
    // BUG-0094: every limit, each named in its refusal.
    let zeroed: [Zeroed<Limits>; 5] = [
        ("max_body_bytes", |limits| limits.max_body_bytes = 0),
        ("max_concurrency", |limits| limits.max_concurrency = 0),
        ("max_rate_per_minute", |limits| {
            limits.max_rate_per_minute = 0
        }),
        ("max_batch_records", |limits| limits.max_batch_records = 0),
        ("retention_seconds", |limits| limits.retention_seconds = 0),
    ];
    for (limit, edit) in zeroed {
        let refused = task(edit).check().expect_err(limit).0;
        assert!(refused.contains(limit), "{limit}: {refused}");
    }
    // BUG-0361: every limit up to `MAX_BOUND`, which the record carries, and none above it.
    let widest = task(|limits| {
        *limits = Limits {
            max_body_bytes: MAX_BOUND,
            max_concurrency: MAX_BOUND,
            max_rate_per_minute: MAX_BOUND,
            max_batch_records: MAX_BOUND,
            retention_seconds: MAX_BOUND,
        }
    });
    widest.check().expect("the widest limits");
    widest.limits.value().expect("encodes");
    let beyond: [Zeroed<Limits>; 5] = [
        ("max_body_bytes", |limits| {
            limits.max_body_bytes = MAX_BOUND + 1
        }),
        ("max_concurrency", |limits| {
            limits.max_concurrency = MAX_BOUND + 1
        }),
        ("max_rate_per_minute", |limits| {
            limits.max_rate_per_minute = u64::MAX
        }),
        ("max_batch_records", |limits| {
            limits.max_batch_records = MAX_BOUND + 1
        }),
        ("retention_seconds", |limits| {
            limits.retention_seconds = MAX_BOUND + 1
        }),
    ];
    for (limit, edit) in beyond {
        let refused = task(edit).check().expect_err(limit).0;
        assert!(refused.contains(limit), "{limit}: {refused}");
    }
}

/// BUG-0093: no bound of a lease policy is zero, each named in its refusal, so a manifest read
/// back with one is refused too.
#[test]
fn a_lease_policy_refuses_every_zero_bound() {
    assert!(policy().check().is_ok());
    let zeroed: [Zeroed<LeasePolicy>; 5] = [
        ("max_session_seconds", |policy| {
            policy.max_session_seconds = 0
        }),
        ("offline_grace_seconds", |policy| {
            policy.offline_grace_seconds = 0
        }),
        ("clock_skew_seconds", |policy| policy.clock_skew_seconds = 0),
        ("dormant_after_seconds", |policy| {
            policy.dormant_after_seconds = 0
        }),
        ("revoke_after_seconds", |policy| {
            policy.revoke_after_seconds = 0
        }),
    ];
    for (bound, edit) in zeroed {
        let mut zero = policy();
        edit(&mut zero);
        let refused = zero.check().expect_err(bound).0;
        assert!(refused.contains(bound), "{bound}: {refused}");
        assert!(
            LeasePolicy::read(zero.value().expect("encodes")).is_err(),
            "{bound}: read back"
        );
        // BUG-0361: and none above what the manifest carries.
        let mut beyond = policy();
        let raised = match bound {
            "max_session_seconds" => &mut beyond.max_session_seconds,
            "offline_grace_seconds" => &mut beyond.offline_grace_seconds,
            "clock_skew_seconds" => &mut beyond.clock_skew_seconds,
            "dormant_after_seconds" => &mut beyond.dormant_after_seconds,
            _ => &mut beyond.revoke_after_seconds,
        };
        *raised = MAX_BOUND + 1;
        let refused = beyond.check().expect_err(bound).0;
        assert!(refused.contains(bound), "{bound}: {refused}");
    }
}

/// A manifest pins no ring (`req1-iam-community.md` Key registration): a member's keys are its
/// registration's, a coordinator's the ones its session's proof presents. Label 9, where a
/// manifest pinned rings, is no label of a manifest, refused as any unknown one.
#[test]
fn a_manifest_pins_no_ring() {
    let bytes = manifest(2).encode().expect("encodes");
    let Value::Map(mut pairs) = cbor::decode_canonical(&bytes).expect("canonical") else {
        panic!("a map")
    };
    assert!(pairs.iter().all(|(label, _)| *label != Value::Int(9)));
    pairs.push((Value::Int(9), Value::Array(Vec::new())));
    pairs.sort_by(|left, right| {
        cbor::encode(&left.0)
            .expect("a key")
            .cmp(&cbor::encode(&right.0).expect("a key"))
    });
    let pinned = cbor::encode(&Value::Map(pairs)).expect("encodes");
    assert!(Manifest::decode(&pinned).is_err(), "ring pins are refused");
}
