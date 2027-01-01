// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The CBOR label registries of `contracts/cbor/`, against the encoders and decoders that own them.
//!
//! Each registry names the labels, types and cardinalities of one artifact family. Here a realistic
//! value of every root is built through the owning crate's public API, encoded, decoded with the
//! canonical decoder and walked against the registry: a label the code writes and the registry
//! does not list, a required label the code leaves out, or a value of another type fails. Then
//! every closed map of every sample gains one unknown label, and the owning decoder must refuse
//! it; a tuple gains one trailing element, with the same expectation. A registry that drifts from
//! the code, or a decoder that starts skipping what it does not know, fails here.

use permguard_host::membership::contracts::DECISIONS_SHIP;
use permguard_host::tasks::contracts::{Capability, ContractRole};
use permguard_host::tasks::import::{
    CheckpointOrigin, CheckpointRun, Gap, Origin, RETENTION, UNVERIFIABLE,
};
use permguard_host_core::manifest::{MemberRecord, RestoreAnchor};
use std::collections::{BTreeMap, BTreeSet};

use permguard_core::identifier::{HostId, LedgerId, Uuid, ZoneId};
use permguard_host::membership::zone;
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, ExpectedRef, FetchObjectsRequest, FetchObjectsResponse,
    GetRefRequest, GetRefResponse, MirrorOperation, MirrorRequest, NegotiatePullRequest,
    NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse, ObjectClaim,
    UploadObjectsRequest, UploadObjectsResponse,
};
use permguard_objects::Digest;
use permguard_objects::cbor::{self, Value};
use permguard_objects::crypto::kdf;
use permguard_objects::crypto::seal::{self, Binding, LocalKeyWrap, SealedKey};
use permguard_objects::crypto::suite::{SigningKey, Suite};
use permguard_objects::crypto::thumbprint::{self, KeySet};
use permguard_objects::manifest::{
    ArtifactContract, HistoryScope, InputContract, KIND_POLICY, Manifest, PROFILE_PDP_NATIVE_V1,
    Partition, Profile, Requirement, Runtime,
};
use permguard_objects::object::{self, Blob, Commit, Kind, Tree, TreeEntry};
use permguard_objects::refstate::RefState;
use permguard_objects::semver::Constraint;
use permguard_objects::statement::{HeadStatement, SignedHead, StatementError};
use serde_json::Value as Json;

/// Every registry file. A new file under `contracts/cbor/` is listed here and given samples below,
/// or the wiring test fails: a registry nothing checks is a registry that drifts.
const REGISTRIES: [&str; 24] = [
    "audit.json",
    "authority.json",
    "drain-receipt.json",
    "head-statement.json",
    "identity.json",
    "inventory.json",
    "journal.json",
    "kdf.json",
    "key-set.json",
    "keys.json",
    "keys-bundle.json",
    "layout.json",
    "ledger-export.json",
    "manifest.json",
    "membership.json",
    "mutation.json",
    "notp.json",
    "objects.json",
    "operation-plan.json",
    "registration.json",
    "restore.json",
    "sealed-key.json",
    "session.json",
    "stream.json",
];

/// The one encoding every registry states.
const ENCODING: &str =
    "deterministic CBOR (RFC 8949 core deterministic), integers in the signed 64-bit range";

/// The labels the negative vectors add. No registry may use them, or the vector would be known.
const UNKNOWN_INT: i64 = 99;
const UNKNOWN_TEXT: &str = "unknown";

const HOST_ID: HostId = HostId::from_bytes([
    0x01, 0x98, 0xf2, 0xaa, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x01,
]);
const ZONE_ID: ZoneId = ZoneId::from_bytes([
    0x01, 0x98, 0xf3, 0xbb, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x02,
]);
const SCOPE_ID: [u8; 16] = [
    0x01, 0x98, 0xf4, 0xcc, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x03,
];
/// The RFC 8037 appendix A.3 thumbprint, and the thumbprint spelling of 32 zero bytes.
const THUMBPRINT_A: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";
const THUMBPRINT_B: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const HEAD_KID: &str = "control.attest:kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

/// Whether the owning decoder accepted the bytes, and why not when it did not.
type Decoder = Box<dyn Fn(&[u8]) -> Result<(), String>>;

/// One encoded value of a registry root.
struct Sample {
    root: &'static str,
    bytes: Vec<u8>,
    /// The optional fields this sample sets, as `map.field`; every other optional must be absent.
    optional: &'static [&'static str],
    /// The public decoder of the root, when one exists.
    decoder: Option<Decoder>,
}

/// The Audit Plane every `audit.ship` sample names.
fn audit_plane() -> permguard_core::identifier::PermguardId {
    permguard_core::identifier::PermguardId::parse(
        "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
    )
    .expect("an Audit Plane")
}

fn sample(
    root: &'static str,
    bytes: Vec<u8>,
    optional: &'static [&'static str],
    decoder: Option<Decoder>,
) -> Sample {
    Sample {
        root,
        bytes,
        optional,
        decoder,
    }
}

fn verdict<T, E: std::fmt::Debug>(result: Result<T, E>) -> Result<(), String> {
    result.map(|_| ()).map_err(|error| format!("{error:?}"))
}

fn registry(file: &str) -> Json {
    let path = permguard_conformance::contracts::root()
        .join("cbor")
        .join(file);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("{file}: not JSON: {error}"))
}

fn roots(registry: &Json) -> Vec<&str> {
    match &registry["root"] {
        Json::String(root) => vec![root.as_str()],
        Json::Array(roots) => roots
            .iter()
            .map(|root| root.as_str().expect("a root is a name"))
            .collect(),
        other => panic!("`root` is a name or a list of names, not {other}"),
    }
}

/// The type of a root: a registered map or a registered tuple of that name.
fn root_type(registry: &Json, root: &str) -> String {
    if registry["maps"].get(root).is_some() {
        format!("map:{root}")
    } else {
        format!("array:{root}")
    }
}

fn fields(map: &Json) -> &Vec<Json> {
    map["fields"].as_array().expect("`fields` is an array")
}

fn text_of<'a>(json: &'a Json, member: &str) -> &'a str {
    json[member]
        .as_str()
        .unwrap_or_else(|| panic!("`{member}` is text in {json}"))
}

/// Whether a decoded map key is this registered label.
fn is_label(key: &Value, label: &Json, keys: &str) -> bool {
    match (keys, key) {
        ("int", Value::Int(key)) => label.as_i64() == Some(*key),
        ("text", Value::Text(key)) => label.as_str() == Some(key.as_str()),
        _ => false,
    }
}

fn const_matches(expected: &Json, value: &Value) -> bool {
    match (expected, value) {
        (Json::Number(expected), Value::Int(value)) => expected.as_i64() == Some(*value),
        (Json::String(expected), Value::Text(value)) => expected == value,
        (Json::Bool(expected), Value::Bool(value)) => expected == value,
        _ => false,
    }
}

/// The inner type of `outer<inner>`, when `ty` has that shape.
fn generic<'a>(ty: &'a str, outer: &str) -> Option<&'a str> {
    ty.strip_prefix(outer)?.strip_suffix('>')
}

/// Walks decoded values against one registry and remembers what it saw.
struct Walk<'a> {
    file: &'a str,
    registry: &'a Json,
    maps: BTreeSet<String>,
    arrays: BTreeSet<String>,
    /// Optional fields set by the current sample.
    sample_optional: BTreeSet<String>,
    /// Optional fields seen set, and seen left out, across every sample.
    present: BTreeSet<String>,
    absent: BTreeSet<String>,
}

impl<'a> Walk<'a> {
    fn new(file: &'a str, registry: &'a Json) -> Self {
        Self {
            file,
            registry,
            maps: BTreeSet::new(),
            arrays: BTreeSet::new(),
            sample_optional: BTreeSet::new(),
            present: BTreeSet::new(),
            absent: BTreeSet::new(),
        }
    }

    fn check(&mut self, ty: &str, value: &Value, at: &str) {
        let file = self.file;
        let fits = match ty {
            "uint" => matches!(value, Value::Int(n) if *n >= 0),
            "int" => matches!(value, Value::Int(_)),
            "text" => matches!(value, Value::Text(_)),
            "bytes" => matches!(value, Value::Bytes(_)),
            "bool" => matches!(value, Value::Bool(_)),
            "scalar" => {
                matches!(value, Value::Text(_) | Value::Bool(_))
                    || matches!(value, Value::Int(n) if *n >= 0)
            }
            "digest" => matches!(value, Value::Text(t) if Digest::parse(t).is_ok()),
            _ => {
                if let Some(expected) = ty.strip_prefix("const:") {
                    let expected: Json = serde_json::from_str(expected)
                        .unwrap_or_else(|_| panic!("{file}: {at}: `{ty}` is not a JSON constant"));
                    const_matches(&expected, value)
                } else if let Some(name) = ty.strip_prefix("map:") {
                    self.check_map(name, value, at);
                    true
                } else if let Some(name) = ty.strip_prefix("array:") {
                    self.check_tuple(name, value, at);
                    true
                } else if let Some(inner) = ty.strip_prefix("cbor:") {
                    let Value::Bytes(bytes) = value else {
                        panic!(
                            "{file}: {at}: expected a byte string holding {inner}, got {value:?}"
                        );
                    };
                    let decoded = cbor::decode_canonical(bytes).unwrap_or_else(|error| {
                        panic!("{file}: {at}: the embedded bytes are not canonical CBOR: {error}")
                    });
                    self.check(inner, &decoded, at);
                    true
                } else if let Some(inner) = generic(ty, "array<") {
                    let Value::Array(items) = value else {
                        panic!("{file}: {at}: expected {ty}, got {value:?}");
                    };
                    for (index, item) in items.iter().enumerate() {
                        self.check(inner, item, &format!("{at}[{index}]"));
                    }
                    true
                } else if let Some(inner) = generic(ty, "map<text,") {
                    let Value::Map(pairs) = value else {
                        panic!("{file}: {at}: expected {ty}, got {value:?}");
                    };
                    for (key, item) in pairs {
                        let Value::Text(key) = key else {
                            panic!("{file}: {at}: expected text keys, got {key:?}");
                        };
                        self.check(inner, item, &format!("{at}[{key}]"));
                    }
                    true
                } else {
                    panic!("{file}: {at}: `{ty}` is not a registry type");
                }
            }
        };
        assert!(fits, "{file}: {at}: expected {ty}, got {value:?}");
    }

    fn check_map(&mut self, name: &str, value: &Value, at: &str) {
        let file = self.file;
        let registry = self.registry;
        let map = registry["maps"]
            .get(name)
            .unwrap_or_else(|| panic!("{file}: {at}: the map `{name}` is not registered"));
        self.maps.insert(name.to_owned());
        let keys = text_of(map, "keys");
        let Value::Map(pairs) = value else {
            panic!("{file}: {at}: `{name}` must be a map, got {value:?}");
        };
        for (key, item) in pairs {
            let field = fields(map)
                .iter()
                .find(|field| is_label(key, &field["label"], keys))
                .unwrap_or_else(|| {
                    panic!(
                        "{file}: {at}: the code writes {key:?}, which `{name}` does not register"
                    )
                });
            let field_name = text_of(field, "name");
            self.check(text_of(field, "type"), item, &format!("{at}.{field_name}"));
        }
        for field in fields(map) {
            let field_name = text_of(field, "name");
            let present = pairs
                .iter()
                .any(|(key, _)| is_label(key, &field["label"], keys));
            let id = format!("{name}.{field_name}");
            match text_of(field, "occurs") {
                "required" => assert!(present, "{file}: {at}: the required `{id}` is missing"),
                "optional" if present => {
                    self.sample_optional.insert(id.clone());
                    self.present.insert(id);
                }
                "optional" => {
                    self.absent.insert(id);
                }
                other => panic!("{file}: `{id}` occurs `{other}`"),
            }
        }
    }

    fn check_tuple(&mut self, name: &str, value: &Value, at: &str) {
        let file = self.file;
        let registry = self.registry;
        let positions = registry["arrays"][name]
            .as_array()
            .unwrap_or_else(|| panic!("{file}: {at}: the tuple `{name}` is not registered"));
        self.arrays.insert(name.to_owned());
        let Value::Array(items) = value else {
            panic!("{file}: {at}: `{name}` must be an array, got {value:?}");
        };
        assert_eq!(
            items.len(),
            positions.len(),
            "{file}: {at}: `{name}` has {} positions",
            positions.len()
        );
        for (item, position) in items.iter().zip(positions) {
            let position_name = text_of(position, "name");
            self.check(
                text_of(position, "type"),
                item,
                &format!("{at}.{position_name}"),
            );
        }
    }
}

/// Every value derived from `value` by adding one unknown label to one closed map, or one
/// trailing element to one tuple, with where the change was made.
fn mutations(registry: &Json, ty: &str, value: &Value, at: &str) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    if let Some(name) = ty.strip_prefix("map:") {
        let map = &registry["maps"][name];
        let keys = text_of(map, "keys");
        let Value::Map(pairs) = value else {
            return out;
        };
        let unknown = if keys == "int" {
            Value::Int(UNKNOWN_INT)
        } else {
            Value::Text(UNKNOWN_TEXT.to_owned())
        };
        let mut extended = pairs.clone();
        extended.push((unknown.clone(), Value::Int(0)));
        out.push((format!("{at} + {unknown:?}"), Value::Map(extended)));
        for (index, (key, item)) in pairs.iter().enumerate() {
            let Some(field) = fields(map)
                .iter()
                .find(|field| is_label(key, &field["label"], keys))
            else {
                continue;
            };
            let inner_at = format!("{at}.{}", text_of(field, "name"));
            for (path, mutated) in mutations(registry, text_of(field, "type"), item, &inner_at) {
                let mut copy = pairs.clone();
                copy[index].1 = mutated;
                out.push((path, Value::Map(copy)));
            }
        }
    } else if let Some(name) = ty.strip_prefix("array:") {
        let positions = registry["arrays"][name]
            .as_array()
            .expect("a registered tuple");
        let Value::Array(items) = value else {
            return out;
        };
        let mut extended = items.clone();
        extended.push(Value::Int(0));
        out.push((format!("{at} + trailing element"), Value::Array(extended)));
        for (index, (item, position)) in items.iter().zip(positions).enumerate() {
            let inner_at = format!("{at}.{}", text_of(position, "name"));
            for (path, mutated) in mutations(registry, text_of(position, "type"), item, &inner_at) {
                let mut copy = items.clone();
                copy[index] = mutated;
                out.push((path, Value::Array(copy)));
            }
        }
    } else if let Some(inner) = ty.strip_prefix("cbor:") {
        let Value::Bytes(bytes) = value else {
            return out;
        };
        let decoded = cbor::decode_canonical(bytes).expect("embedded canonical CBOR");
        for (path, mutated) in mutations(registry, inner, &decoded, at) {
            let bytes = cbor::encode(&mutated).expect("a mutated value encodes");
            out.push((path, Value::Bytes(bytes)));
        }
    } else if let Some(inner) = generic(ty, "array<") {
        let Value::Array(items) = value else {
            return out;
        };
        for (index, item) in items.iter().enumerate() {
            for (path, mutated) in mutations(registry, inner, item, &format!("{at}[{index}]")) {
                let mut copy = items.clone();
                copy[index] = mutated;
                out.push((path, Value::Array(copy)));
            }
        }
    } else if let Some(inner) = generic(ty, "map<text,") {
        let Value::Map(pairs) = value else {
            return out;
        };
        for (index, (key, item)) in pairs.iter().enumerate() {
            for (path, mutated) in mutations(registry, inner, item, &format!("{at}[{key:?}]")) {
                let mut copy = pairs.clone();
                copy[index].1 = mutated;
                out.push((path, Value::Map(copy)));
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Samples, built through the owning crates' public API.

fn ed25519() -> SigningKey {
    let pkcs8 = SigningKey::generate_pkcs8(Suite::Ed25519Sha256V1).expect("a key is minted");
    SigningKey::from_pkcs8(Suite::Ed25519Sha256V1, &pkcs8).expect("the key reads back")
}

fn head_statement() -> HeadStatement {
    HeadStatement {
        zone: "0198f2aa-0000-7000-8000-000000000001".into(),
        ledger: "0198f3bb-0000-7000-8000-000000000002".into(),
        r#ref: "main".into(),
        digest: Digest::compute(b"commit"),
        counter: 42,
        signed_at: 1_787_836_802,
        authority_host_id: HostId::from_bytes([0x01; 16]),
        ref_digest: Digest::compute(b"ref state"),
        ring_epoch: 3,
        key_set_digest: Digest::compute(b"key set"),
    }
}

fn signed_head(key: &SigningKey) -> Vec<u8> {
    SignedHead::sign_with(
        &head_statement(),
        Suite::Ed25519Sha256V1,
        HEAD_KID.as_bytes(),
        |bytes| {
            key.sign(bytes)
                .map(|signature| signature.to_vec())
                .map_err(|error| StatementError::Signer(error.to_string()))
        },
    )
    .expect("the statement signs")
    .encode()
    .expect("the envelope encodes")
}

/// Signs an envelope again over whatever protected header and payload it now carries, so a
/// mutated envelope is refused for what it says and never merely for a stale signature. The
/// structure is RFC 9052's `Sig_structure` for COSE_Sign1 with empty external data.
fn resign(envelope: &[u8], key: &SigningKey) -> Vec<u8> {
    let Ok(Value::Array(mut items)) = cbor::decode_canonical(envelope) else {
        return envelope.to_vec();
    };
    if let (Some(Value::Bytes(protected)), Some(Value::Bytes(payload))) =
        (items.first(), items.get(2))
        && items.len() > 3
    {
        let to_sign = cbor::encode(&Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.clone()),
            Value::Bytes(Vec::new()),
            Value::Bytes(payload.clone()),
        ]))
        .expect("the signature structure encodes");
        items[3] = Value::Bytes(key.sign(&to_sign).expect("it signs").to_vec());
    }
    cbor::encode(&Value::Array(items)).expect("the envelope encodes")
}

fn objects_samples() -> Vec<Sample> {
    let decoder =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(object::decode(bytes)))) };
    let blob = Blob {
        media_type: "application/vnd.permguard.policy.cedar".into(),
        data: b"permit(principal, action, resource);".to_vec(),
    }
    .encode()
    .expect("the blob encodes");
    let tree = Tree {
        entries: vec![
            TreeEntry {
                kind: Kind::Blob,
                digest: Digest::compute(&blob),
                name: "access.cedar".into(),
                annotations: BTreeMap::from([
                    (
                        "permguard.policy.id".to_owned(),
                        "0198f5dd-0000-8000-8000-000000000004".to_owned(),
                    ),
                    ("permguard.policy.kind".to_owned(), "policy".to_owned()),
                ]),
            },
            TreeEntry {
                kind: Kind::Tree,
                digest: Digest::compute(b"partition"),
                name: "app".into(),
                annotations: BTreeMap::new(),
            },
        ],
    }
    .encode()
    .expect("the tree encodes");
    let commit = Commit {
        tree: Digest::compute(&tree),
        manifest: Digest::compute(b"manifest"),
        predecessors: vec![Digest::compute(b"parent")],
        author: "alice@example.com".into(),
        author_at: 1_787_836_802,
        message: "add the access policy".into(),
    }
    .encode()
    .expect("the commit encodes");
    vec![
        sample("blob", blob, &[], decoder()),
        sample("tree", tree, &[], decoder()),
        sample("commit", commit, &[], decoder()),
    ]
}

fn requirement(name: &str, constraint: &str) -> Requirement {
    Requirement {
        name: name.into(),
        constraint: Constraint::parse(constraint).expect("a constraint of the grammar"),
    }
}

fn manifest(partitions: BTreeMap<String, Partition>) -> Manifest {
    let names = partitions.keys().cloned().collect();
    Manifest {
        kind: KIND_POLICY.into(),
        name: "acme-authz".into(),
        description: "Acme authorization".into(),
        author: "Acme".into(),
        license: "Apache-2.0".into(),
        runtimes: BTreeMap::from([(
            "cedar".to_owned(),
            Runtime {
                language: requirement("cedar", ">=4.0.0"),
                engine: requirement("permguard", ">=0.1.0 <0.2.0"),
            },
        )]),
        partitions,
        profiles: BTreeMap::from([(
            "pdp".to_owned(),
            Profile {
                r#type: PROFILE_PDP_NATIVE_V1.into(),
                partitions: names,
            },
        )]),
    }
}

fn manifest_samples() -> Vec<Sample> {
    let decoder =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(Manifest::decode(bytes)))) };
    let plain = Partition {
        interfaces: Vec::new(),
        runtime: "cedar".into(),
        media_types: vec!["application/vnd.permguard.policy.cedar".into()],
        schema: true,
        artifacts: Vec::new(),
        history: None,
        input: None,
    };
    let typed = Partition {
        interfaces: vec![PROFILE_PDP_NATIVE_V1.into()],
        runtime: "cedar".into(),
        media_types: vec!["application/vnd.permguard.policy.cedar".into()],
        schema: false,
        artifacts: vec![ArtifactContract {
            r#type: "permguard.cedar.schema.v1".into(),
            required: true,
        }],
        history: Some(HistoryScope::Global),
        input: Some(InputContract {
            r#type: "permguard.cedar.entities.v1".into(),
            required: true,
        }),
    };
    let minimal = manifest(BTreeMap::from([("app".to_owned(), plain.clone())]))
        .encode()
        .expect("the manifest encodes");
    let full = manifest(BTreeMap::from([
        ("app".to_owned(), plain),
        ("events".to_owned(), typed),
    ]))
    .encode()
    .expect("the manifest encodes");
    vec![
        sample("manifest", minimal, &[], decoder()),
        sample(
            "manifest",
            full,
            &[
                "partition.input",
                "partition.artifacts",
                "partition.history",
                "partition.interfaces",
            ],
            decoder(),
        ),
    ]
}

fn head_statement_samples() -> Vec<Sample> {
    let key = ed25519();
    let public = key.public_key().to_vec();
    let envelope = signed_head(&key);
    let decoder: Decoder = Box::new(move |bytes: &[u8]| {
        let envelope = resign(bytes, &key);
        let signed = SignedHead::decode(&envelope).map_err(|error| format!("{error:?}"))?;
        verdict(signed.verify(Suite::Ed25519Sha256V1, &public))
    });
    vec![sample("cose_sign1", envelope, &[], Some(decoder))]
}

fn authority_samples() -> Vec<Sample> {
    use permguard_authority_contract::published::RuleForm;
    use permguard_authority_plane::identity_sources::Subject;
    use permguard_authority_plane::state::files::{Change, Commit};
    use permguard_authority_plane::tokens::files::{Entry, TokenTransition, kinds};
    use permguard_core::authz::{AuthorizationDetail, Selector};
    use permguard_core::identifier::Tenant;
    use permguard_host_core::ids::OperationId;

    let detail = AuthorizationDetail {
        actions: ["decision.evaluate".to_owned()].into_iter().collect(),
        selector: Selector::parse("plane/data/*").expect("a selector"),
    };
    let at = |mut transition: TokenTransition, revision: u64| {
        transition.revision = revision;
        transition.at = 1_800_000_000;
        transition.by = "authority".to_owned();
        transition
    };
    let mut opened = at(TokenTransition::new(kinds::LIST_OPEN), 1);
    opened.list_id = Some(*ZONE_ID.as_bytes());
    let mut issued = at(TokenTransition::new(kinds::TOKEN_ISSUE), 2);
    issued.list_id = Some(*ZONE_ID.as_bytes());
    issued.index = Some(424_242);
    issued.jti = Some(SCOPE_ID);
    issued.subject = Some(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing"
            .to_owned(),
    );
    issued.details = Some(vec![detail.clone()]);
    issued.expires_at = Some(1_800_003_600);
    issued.audience =
        Some("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01".to_owned());
    let mut listed = at(TokenTransition::new(kinds::TOKEN_ISSUE), 3);
    listed.list_id = Some(*ZONE_ID.as_bytes());
    listed.index = Some(7);
    listed.jti = Some(*HOST_ID.as_bytes());
    listed.subject = Some(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders"
            .to_owned(),
    );
    listed.details = Some(vec![detail]);
    listed.expires_at = Some(1_800_000_600);
    listed.audience =
        Some("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01".to_owned());
    listed.identity_source = Some("administration/acme-ca".to_owned());
    listed.anchor = Some("4f1c".repeat(16));
    listed.certificate = Some(THUMBPRINT_A.to_owned());
    listed.key = Some(THUMBPRINT_B.to_owned());
    listed.serial = Some("0a1b2c3d".to_owned());
    listed.source_subject = Some(Subject {
        form: RuleForm::Spiffe,
        value: "spiffe://acme.com/ns/orders/sa/orders".to_owned(),
    });
    let mut revoked = at(TokenTransition::new(kinds::TOKEN_STATUS), 3);
    revoked.entries = Some(vec![Entry {
        list_id: *ZONE_ID.as_bytes(),
        index: 424_242,
        jti: SCOPE_ID,
    }]);
    revoked.status = Some(1);
    revoked.operation_id = Some(OperationId::from_bytes(*HOST_ID.as_bytes()));
    let mut retired = at(TokenTransition::new(kinds::LIST_RETIRE), 4);
    retired.list_id = Some(*ZONE_ID.as_bytes());
    let bare = at(TokenTransition::new(kinds::LIST_RETIRE), 5);
    let mut spent = at(TokenTransition::new(kinds::ASSERTION_SPEND), 6);
    spent.issuer = Some("https://idp.acme.com".to_owned());
    spent.assertion = Some("jti-0198f2aa".to_owned());
    spent.expires_at = Some(1_800_000_360);
    let mut seen = at(TokenTransition::new(kinds::CERTIFICATE_SEEN), 7);
    seen.identity_source = Some("platform/acme-ca".to_owned());
    seen.certificate = Some(THUMBPRINT_A.to_owned());
    seen.issuer = Some("9a2e".repeat(16));
    seen.serial = Some("0a1b2c3d".to_owned());
    seen.key = Some(THUMBPRINT_B.to_owned());
    seen.expires_at = Some(1_807_776_030);
    let token_decoder = || -> Option<Decoder> {
        Some(Box::new(|bytes: &[u8]| {
            verdict(TokenTransition::decode(bytes))
        }))
    };
    let encoded = |transition: &TokenTransition| transition.encode().expect("encodes");
    let state_decoder =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(Change::decode(bytes)))) };
    vec![
        sample(
            "token_transition",
            encoded(&opened),
            &["token_transition.list_id"],
            token_decoder(),
        ),
        sample(
            "token_transition",
            encoded(&issued),
            &[
                "token_transition.list_id",
                "token_transition.index",
                "token_transition.jti",
                "token_transition.subject",
                "token_transition.details",
                "token_transition.expires_at",
                "token_transition.audience",
            ],
            token_decoder(),
        ),
        sample(
            "token_transition",
            encoded(&listed),
            &[
                "token_transition.list_id",
                "token_transition.index",
                "token_transition.jti",
                "token_transition.subject",
                "token_transition.details",
                "token_transition.expires_at",
                "token_transition.audience",
                "token_transition.identity_source",
                "token_transition.anchor",
                "token_transition.certificate",
                "token_transition.key",
                "token_transition.serial",
                "token_transition.source_subject",
            ],
            token_decoder(),
        ),
        sample(
            "token_transition",
            encoded(&revoked),
            &[
                "token_transition.entries",
                "token_transition.status",
                "token_transition.operation_id",
            ],
            token_decoder(),
        ),
        sample(
            "token_transition",
            encoded(&retired),
            &["token_transition.list_id"],
            token_decoder(),
        ),
        sample("token_transition", encoded(&bare), &[], token_decoder()),
        sample(
            "token_transition",
            encoded(&spent),
            &[
                "token_transition.issuer",
                "token_transition.assertion",
                "token_transition.expires_at",
            ],
            token_decoder(),
        ),
        sample(
            "token_transition",
            encoded(&seen),
            &[
                "token_transition.identity_source",
                "token_transition.certificate",
                "token_transition.issuer",
                "token_transition.serial",
                "token_transition.key",
                "token_transition.expires_at",
            ],
            token_decoder(),
        ),
        sample(
            "state_change",
            Change {
                revision: 2,
                at: 1_800_000_000,
                by: "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario"
                    .to_owned(),
                operation_id: Some(OperationId::from_bytes(*HOST_ID.as_bytes())),
                items: vec![
                    (
                        "administration/acme-ca".to_owned(),
                        Some(br#"{"name":"acme-ca"}"#.to_vec()),
                    ),
                    ("administration/legacy-ca".to_owned(), None),
                ],
            }
            .encode()
            .expect("encodes"),
            &["state_change.operation_id", "state_item.value"],
            state_decoder(),
        ),
        sample(
            "state_change",
            Change {
                revision: 3,
                at: 1_800_000_100,
                by: "admin".to_owned(),
                operation_id: None,
                items: Vec::new(),
            }
            .encode()
            .expect("encodes"),
            &[],
            state_decoder(),
        ),
        sample(
            "state_commit",
            Commit {
                revision: 3,
                tenants: vec![
                    Tenant::Platform,
                    Tenant::parse("2000000000000170").expect("an Account ID"),
                ],
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Commit::decode(bytes)))),
        ),
    ]
}

fn ledger_export_samples() -> Vec<Sample> {
    use permguard_host::exports::{ExportedLedger, ExportedRef, Manifest, bundle_digest};

    let entry = |pairs: Vec<(Value, Value)>| {
        permguard_objects::cbor::encode(&Value::Map(pairs)).expect("encodes")
    };
    let object = entry(vec![
        (Value::Int(1), Value::Int(0)),
        (Value::Int(2), Value::Int(1)),
        (Value::Int(3), Value::Bytes(b"an object".to_vec())),
    ]);
    let statement = entry(vec![
        (Value::Int(1), Value::Int(0)),
        (Value::Int(2), Value::Int(2)),
        (Value::Int(3), Value::Bytes(b"a statement".to_vec())),
        (Value::Int(4), Value::Text("main".to_owned())),
    ]);
    let manifest = Manifest {
        host_id: HOST_ID,
        exported_at: 1_800_000_000,
        zone_id: ZoneId::from_bytes([0xad; 16]),
        zone_name: "delivery".to_owned(),
        ledgers: vec![ExportedLedger {
            id: LedgerId::from_bytes([0xbe; 16]),
            name: "release".to_owned(),
            default_ref: "main".to_owned(),
            refs: vec![ExportedRef {
                name: "main".to_owned(),
                counter: 2,
                head: Digest::compute(b"a head"),
            }],
            objects: 1,
            statements: 1,
        }],
        bundle_digest: bundle_digest(b"the bundle"),
        bundle_bytes: 10,
    };
    vec![
        sample(
            "export_archive",
            entry(vec![
                (Value::Int(1), Value::Bytes(b"a COSE_Sign1".to_vec())),
                (Value::Int(2), Value::Bytes(b"a bundle".to_vec())),
            ]),
            &[],
            None,
        ),
        sample("bundle_entry", object, &[], None),
        sample("bundle_entry", statement, &["bundle_entry.ref"], None),
        sample(
            "export_manifest",
            manifest.encode().expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Manifest::decode(bytes)))),
        ),
    ]
}

fn drain_receipt_samples() -> Vec<Sample> {
    use permguard_host::operations::drain::{DrainReceipt, DrainedStream};

    let stream = |run: &str, last_seq: u64| DrainedStream {
        plane: "data".to_owned(),
        stream_type: "decisions".to_owned(),
        resource: "plane/data/tenant/platform/profile/native/zone/acme/ledger/main".to_owned(),
        run: run.to_owned(),
        last_seq,
        acknowledged: last_seq,
    };
    [
        Vec::new(),
        vec![stream(&"0a".repeat(16), 12), stream(&"0c".repeat(16), 3)],
    ]
    .into_iter()
    .map(|streams| {
        sample(
            "drain_receipt",
            DrainReceipt {
                host_id: HOST_ID,
                volume_id: *ZONE_ID.as_bytes(),
                generation: 4,
                drained_at: 1_800_000_000,
                streams,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(DrainReceipt::decode(bytes))
            })),
        )
    })
    .collect()
}

fn registration_samples() -> Vec<Sample> {
    use permguard_core::identifier::PermguardId;
    use permguard_host::registration::record::{Body, EnrollmentBody, Generation, RegisteredKey};
    use permguard_objects::crypto::suite::Suite;
    use permguard_objects::digest::Digest;

    const CHALLENGE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let key = RegisteredKey {
        set: "attest".to_owned(),
        purpose: "data.attest".to_owned(),
        epoch: 3,
        suite: Suite::Ed25519Sha256V1,
        public: vec![7; 32],
    };
    let body = |generation: Generation, previous: Option<Digest>| Body {
        identifier: PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
        )
        .expect("an identifier"),
        host_id: HOST_ID,
        host_key: Digest::compute(b"identity").to_string(),
        plane_id: *ZONE_ID.as_bytes(),
        boot_id: SCOPE_ID,
        generation,
        credential_key: "pjWakjxuKS_si4pTXSzDOKRylCtUO0dAgEaNeVe55yw".to_owned(),
        keys: vec![key.clone()],
        previous,
        challenge: CHALLENGE.to_owned(),
        issued_at: 1_797_096_425,
        expires_at: 1_797_182_825,
        earlier: Vec::new(),
    };
    vec![
        sample(
            "key_registration_body",
            body(Generation::Claim(4), Some(Digest::compute(b"previous")))
                .encode()
                .expect("encodes"),
            &[
                "key_registration_body.claim_generation",
                "key_registration_body.previous",
            ],
            Some(Box::new(|bytes: &[u8]| verdict(Body::decode(bytes)))),
        ),
        sample(
            "key_registration_body",
            body(Generation::Lease(9), None).encode().expect("encodes"),
            &["key_registration_body.lease_generation"],
            Some(Box::new(|bytes: &[u8]| verdict(Body::decode(bytes)))),
        ),
        sample(
            "host_enrollment_body",
            EnrollmentBody {
                host_id: HOST_ID,
                document: vec![1, 2, 3],
                successions: vec![vec![4, 5]],
                first_public_key: vec![7; 32],
                challenge: CHALLENGE.to_owned(),
                issued_at: 1_797_096_425,
                expires_at: 1_797_182_825,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(EnrollmentBody::decode(bytes))
            })),
        ),
    ]
}

fn found() -> permguard_host::restore::reconcile::Found {
    use permguard_host::restore::reconcile::{Finding, Found};
    Found::new(
        Finding::NumberMissing,
        "the security_seq 0.10 is missing: the next record held is 0.11, a gap",
    )
}

fn restore_samples() -> Vec<Sample> {
    use permguard_core::security::SecuritySeq;
    use permguard_host::restore::reconcile::{Judged, Known};
    use permguard_host::restore::{Awaiting, Marker, Mode, Settled, Settlement};
    use permguard_host_core::ids::PlaneId;

    let shown = |seq: u64, record: &[u8]| Judged {
        place: (seq, Digest::compute(record)),
        audit_plane: "permguard://cluster.local/global/local-region/platform/audit-plane/default"
            .to_owned(),
    };
    // A `dr` marker names the spaces awaiting reconcile, one after a number and one after none.
    let awaiting = |mode: Mode| {
        if mode == Mode::Dr {
            vec![
                Awaiting {
                    plane_id: PlaneId::from_bytes(*ZONE_ID.as_bytes()),
                    last: SecuritySeq::new(0, 7),
                    trails: Some(vec![
                        Known {
                            name: "security:plane/authority/zones".to_owned(),
                            checkpoint: Some(Digest::compute(b"a checkpoint")),
                            acknowledged: Some(7),
                            last: Some((9, Digest::compute(b"a record"))),
                            judged: Some(shown(12, b"a judged record")),
                        },
                        Known {
                            name: "operations:plane/authority/tokens".to_owned(),
                            checkpoint: None,
                            acknowledged: None,
                            last: None,
                            judged: None,
                        },
                    ]),
                },
                Awaiting {
                    plane_id: PlaneId::from_bytes(SCOPE_ID),
                    last: None,
                    trails: None,
                },
            ]
        } else {
            Vec::new()
        }
    };
    let audit_plane = |mode: Mode| {
        let named = "permguard://cluster.local/global/local-region/platform/audit-plane/default";
        let named = permguard_core::identifier::PermguardId::parse(named);
        (mode == Mode::Dr).then(|| named.expect("an identifier"))
    };
    [Mode::Dr, Mode::Forensic, Mode::Clone]
        .into_iter()
        .map(|mode| {
            sample(
                "restore_marker",
                Marker {
                    mode,
                    at: 1_800_000_000,
                    generation: 3,
                    previous_boot_id: *ZONE_ID.as_bytes(),
                    plan_id: SCOPE_ID,
                    awaiting: awaiting(mode),
                    settled: Vec::new(),
                    plans: Vec::new(),
                    audit_plane: audit_plane(mode),
                }
                .encode()
                .expect("encodes"),
                if mode == Mode::Dr {
                    &[
                        "awaiting_space.trails",
                        "known_trail.checkpoint",
                        "known_trail.acknowledged",
                        "restore_marker.audit_plane",
                    ]
                } else {
                    &[]
                },
                Some(Box::new(|bytes: &[u8]| verdict(Marker::decode(bytes)))),
            )
        })
        .chain(std::iter::once({
            // `restore reconcile` settled both spaces: one reconciled, one risk accepted.
            let settled = |plane_id: PlaneId, settlement: Settlement| Settled {
                plane_id,
                settlement,
                watermark: SecuritySeq::new(0, 9),
                at: 1_800_000_100,
                by: "mario".to_owned(),
                judged: [
                    ("security:plane/authority/zones", 12),
                    ("security:zone/a", 3),
                ]
                .map(|(trail, seq)| (trail.to_owned(), shown(seq, b"judged")))
                .into(),
            };
            let marker = Marker {
                mode: Mode::Dr,
                at: 1_800_000_000,
                generation: 3,
                previous_boot_id: *ZONE_ID.as_bytes(),
                plan_id: SCOPE_ID,
                awaiting: awaiting(Mode::Dr),
                settled: Vec::new(),
                plans: Vec::new(),
                audit_plane: audit_plane(Mode::Dr),
            }
            .settle(settled(
                PlaneId::from_bytes(*ZONE_ID.as_bytes()),
                Settlement::Reconciled,
            ))
            .and_then(|marker| {
                marker.settle(settled(
                    PlaneId::from_bytes(SCOPE_ID),
                    Settlement::RiskAccepted {
                        reason: "the Audit Plane was lost".to_owned(),
                        found: Some(found()),
                    },
                ))
            })
            .expect("settled");
            sample(
                "restore_marker",
                marker.encode().expect("encodes"),
                &["settled_space.judged"],
                Some(Box::new(|bytes: &[u8]| verdict(Marker::decode(bytes)))),
            )
        }))
        .chain(std::iter::once({
            // Under dual control: a plan to accept a space's risk, awaiting its approval (D-890).
            let marker = Marker {
                mode: Mode::Dr,
                at: 1_800_000_000,
                generation: 3,
                previous_boot_id: *ZONE_ID.as_bytes(),
                plan_id: SCOPE_ID,
                awaiting: awaiting(Mode::Dr),
                settled: Vec::new(),
                plans: Vec::new(),
                audit_plane: audit_plane(Mode::Dr),
            }
            .plan(permguard_host::restore::RiskPlan {
                plan_id: SCOPE_ID,
                plane_id: PlaneId::from_bytes(*ZONE_ID.as_bytes()),
                last: SecuritySeq::new(0, 9),
                found: Some(found()),
                reason: "the Audit Plane was lost".to_owned(),
                operator: "mario".to_owned(),
                at: 1_800_000_100,
            })
            .expect("planned");
            sample(
                "restore_marker",
                marker.encode().expect("encodes"),
                &["restore_marker.plans"],
                Some(Box::new(|bytes: &[u8]| verdict(Marker::decode(bytes)))),
            )
        }))
        .collect()
}

fn identity_samples() -> Vec<Sample> {
    use permguard_host_core::records::{Boot, Document, Init, Succession, zero_digest};
    use permguard_objects::crypto::suite::Suite;

    let host_id = HOST_ID;
    let first = Document {
        host_id,
        subject: permguard_host_core::records::subject(&host_id),
        epoch: 1,
        suite: Suite::Ed25519Sha256V1,
        public_key: vec![7; 32],
        fingerprint: format!("sha256:{}", "ab".repeat(32)),
        last_succession: None,
        protocols: vec!["permguard.host.session.v1".to_owned()],
        revision: 1,
        issued_at: 1_800_000_000,
    };
    let later = Document {
        epoch: 2,
        last_succession: Some(zero_digest()),
        revision: 2,
        ..first.clone()
    };
    let documents =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(Document::decode(bytes)))) };
    vec![
        sample(
            "identity_document",
            first.encode().expect("encodes"),
            &[],
            documents(),
        ),
        sample(
            "identity_document",
            later.encode().expect("encodes"),
            &["identity_document.last_succession"],
            documents(),
        ),
        sample(
            "succession_record",
            Succession {
                host_id,
                from_epoch: 1,
                to_epoch: 2,
                fingerprint: format!("sha256:{}", "cd".repeat(32)),
                public_key: vec![8; 32],
                previous: zero_digest(),
                at: 1_800_000_100,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Succession::decode(bytes)))),
        ),
        sample(
            "init",
            Init {
                host_id,
                volume_id: *ZONE_ID.as_bytes(),
                fingerprint: format!("sha256:{}", "ab".repeat(32)),
                created_at: 1_800_000_000,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Init::decode(bytes)))),
        ),
        sample(
            "boot",
            Boot {
                boot_id: *ZONE_ID.as_bytes(),
                generation: 3,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Boot::decode(bytes)))),
        ),
    ]
}

fn keys_bundle_samples() -> Vec<Sample> {
    use permguard_host::keys::bundle::{
        Frontier, Item, Manifest, PeerFrontier, PeerSet, RingFrontier,
    };
    use permguard_host::keys::record::State;

    let kid = "data.attest:FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk";
    let items =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(Item::decode(bytes)))) };
    let frontier = Frontier {
        identity_epoch: 2,
        rings: vec![
            RingFrontier {
                ring: "data.attest".to_owned(),
                epoch: 3,
                seq: 7,
                key_set_digest: [9; 32],
            },
            RingFrontier {
                ring: "host.operations".to_owned(),
                epoch: 1,
                seq: 2,
                key_set_digest: [8; 32],
            },
        ],
        peers: None,
    };
    let with_peers = Frontier {
        peers: Some(PeerSet {
            seq: 4,
            count: 1,
            digest: [7; 32],
        }),
        ..frontier.clone()
    };
    let revocation = |compromised_at| Item::Revocation {
        ring: "data.attest".to_owned(),
        kid: kid.to_owned(),
        epoch: 3,
        at: 1_800_000_000,
        reason: "key-compromise".to_owned(),
        compromised_at,
    };
    vec![
        sample(
            "identity_item",
            Item::Identity {
                document: vec![0x80],
                successions: vec![vec![0x80], vec![0x81]],
                first_public_key: vec![1; 32],
            }
            .encode()
            .expect("encodes"),
            &[],
            items(),
        ),
        sample(
            "key_item",
            Item::Key {
                ring: "data.attest".to_owned(),
                kid: kid.to_owned(),
                jwk: "{}".to_owned(),
                epoch: 1,
                state: State::RetiredPublic,
            }
            .encode()
            .expect("encodes"),
            &[],
            items(),
        ),
        sample(
            "binding_item",
            Item::Binding {
                ring: "data.attest".to_owned(),
                epoch: 1,
                envelope: vec![0x84],
            }
            .encode()
            .expect("encodes"),
            &[],
            items(),
        ),
        sample(
            "revocation_item",
            revocation(Some(1_799_999_000)).encode().expect("encodes"),
            &["revocation_item.compromised_at"],
            items(),
        ),
        sample(
            "revocation_item",
            revocation(None).encode().expect("encodes"),
            &[],
            items(),
        ),
        sample(
            "peer_item",
            Item::Peer {
                manifest: vec![0x84],
                presentation: vec![0xA0],
                coordinator: vec![permguard_host_core::statement::RingStatement {
                    ring: "host.operations".to_owned(),
                    epoch: 1,
                    suite: permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
                    keys: vec!["{}".to_owned()],
                    binding: vec![0x84],
                }],
            }
            .encode()
            .expect("encodes"),
            &[],
            items(),
        ),
        sample(
            "peers_item",
            Item::Peers {
                entries: vec![PeerFrontier {
                    membership_id: *ZONE_ID.as_bytes(),
                    epoch: 2,
                    manifest_digest: [7; 32],
                }],
            }
            .encode()
            .expect("encodes"),
            &[],
            items(),
        ),
        sample(
            "frontier",
            frontier.encode().expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Frontier::decode(bytes)))),
        ),
        sample(
            "frontier",
            with_peers.encode().expect("encodes"),
            &["frontier.peers"],
            Some(Box::new(|bytes: &[u8]| verdict(Frontier::decode(bytes)))),
        ),
        sample(
            "manifest",
            Manifest {
                host_id: HOST_ID,
                resource: "host".to_owned(),
                frontier,
                items: 12,
                bundle_digest: [5; 32],
                issued_at: 1_800_000_000,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Manifest::decode(bytes)))),
        ),
    ]
}

/// A progress report naming every optional label of a resource (WP-4.4).
fn progress_sample() -> Vec<u8> {
    use permguard_host::membership::record::TaskProgress;
    use permguard_host::tasks::progress::ProgressResource;
    TaskProgress {
        membership_id: SCOPE_ID,
        task_id: "decisions".to_owned(),
        manifest_epoch: 1,
        member_boot_id: [0xB1; 16],
        report_seq: 7,
        reported_at: 1_800_000_040,
        resources: vec![ProgressResource {
            resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
            state: "serving".to_owned(),
            frontier: Some("42".to_owned()),
            checkpoint_digest: Some(permguard_objects::digest::Digest::compute(b"checkpoint")),
            verified_at: Some(1_800_000_039),
            reason: Some("verified".to_owned()),
        }],
    }
    .encode()
    .expect("encodes")
}

fn membership_samples() -> Vec<Sample> {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::assurance::{Control, EvidenceClass};
    use permguard_core::authz::Selector;
    use permguard_host::membership::appraisal::Policy;
    use permguard_host::membership::record::{
        Action, Admits, Approval, EnrollAnswer, EnrollRequest, Entry, Grant, Joined, Kind, Lease,
        LeaseAnswer, LeaseRequest, MembershipAnswer, MembershipRequest, OperatorApproval, Pending,
        TaskAnswer, TaskMessage, chain, evidence_bytes,
    };
    use permguard_host_core::manifest::{
        AssuranceBinding, Claim, LeasePolicy, Limits, Manifest, Role, SpaceRef, Status, Task,
        Verdict, result_bytes, result_digest,
    };
    use permguard_host_core::statement::RingStatement;
    use permguard_objects::crypto::suite::Suite;
    use permguard_objects::digest::Digest;

    let host = |id: [u8; 16]| SpaceRef {
        identifier: permguard_core::identifier::PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
        )
        .expect("an identifier"),
        host_id: HostId::from_bytes(id),
        plane_id: [0x24; 16],
        epoch: 1,
        fingerprint: format!("sha256:{}", "ab".repeat(32)),
    };
    let task = Task {
        version: 1,
        task_id: "decisions".to_owned(),
        task_type: DECISIONS_SHIP.task_type,
        provider: Role::Member,
        selector: Selector::parse("plane/data/*").expect("a selector"),
        resource_types: vec!["decision".to_owned()],
        required: true,
        limits: Limits {
            max_body_bytes: 1024,
            max_concurrency: 2,
            max_rate_per_minute: 60,
            max_batch_records: 10,
            retention_seconds: 3600,
        },
        assurance_requirements: Vec::new(),
    };
    let statement = RingStatement {
        ring: "data.attest".to_owned(),
        epoch: 1,
        suite: Suite::Ed25519Sha256V1,
        keys: vec!["{}".to_owned()],
        binding: vec![0x84],
    };
    // A binding with a declared claim (no record) and an approved one (a record): WP-4.2.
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
    let binding = AssuranceBinding {
        member: host(*ZONE_ID.as_bytes()),
        task_ids: task_ids.clone(),
        policy_revision: policy_revision.clone(),
        claims: claims.clone(),
        result_digest: result_digest(
            &host(*ZONE_ID.as_bytes()),
            &task_ids,
            &policy_revision,
            &claims,
        )
        .expect("digested"),
        appraised_by: "spiffe://acme/operators/root".to_owned(),
        issued_at: 1_800_000_000,
        expires_at: 1_800_086_400,
        verdict: Verdict::Accepted,
    };
    let manifest = |epoch: u64| Manifest {
        membership_id: SCOPE_ID,
        coordinator: host(*HOST_ID.as_bytes()),
        member: host(*ZONE_ID.as_bytes()),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        // Past genesis the task requires the two controls the binding claims.
        tasks: vec![if epoch > 1 {
            Task {
                assurance_requirements: vec![
                    Control::CustodyEncrypted.name().to_owned(),
                    Control::OperationsDualControl.name().to_owned(),
                ],
                ..task.clone()
            }
        } else {
            task.clone()
        }],
        member_assurance: AssuranceProfile::Production,
        min_assurance: (epoch > 1).then_some(AssuranceProfile::Development),
        assurance_binding: (epoch > 1).then(|| binding.clone()),
        epoch,
        lease_policy: LeasePolicy {
            max_session_seconds: 3600,
            offline_grace_seconds: 600,
            clock_skew_seconds: 30,
            dormant_after_seconds: 86_400,
            revoke_after_seconds: 172_800,
        },
        previous: (epoch > 1).then(|| Digest::compute(b"genesis")),
        issued_at: 1_800_000_000,
        not_after: 1_831_536_000,
        status: Status::Active,
        restore: (epoch > 1).then_some(RestoreAnchor {
            plan_id: [0xA1; 16],
            previous_boot_id: [0xB0; 16],
            at: 1_799_999_000,
        }),
        member_record: member_record(),
    };
    let lease = |optional: bool| Lease {
        membership_id: SCOPE_ID,
        task_id: "decisions".to_owned(),
        epoch: 1,
        coordinator: HOST_ID,
        member: HostId::from_bytes(*ZONE_ID.as_bytes()),
        coordinator_plane_id: [0xA0; 16],
        member_plane_id: [0xA1; 16],
        coordinator_boot_id: [0xB0; 16],
        member_boot_id: [0xB1; 16],
        selector: Selector::parse("plane/data/*").expect("a selector"),
        resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
        limits: task.limits,
        issued_at: 1_800_000_000,
        expires_at: 1_800_003_600,
        channel_binding: [0xC1; 32],
        binding_digest: optional.then(|| Digest::compute(b"binding")),
    };
    let grant = |optional: bool| Grant {
        grant_id: SCOPE_ID,
        parent: optional.then_some(*HOST_ID.as_bytes()),
        admits: Admits::parse("permguard://acme.com/global/eu-west-1/platform/data-plane/")
            .expect("a prefix"),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task.clone()],
        approval: if optional {
            Approval::Automatic
        } else {
            Approval::Manual
        },
        auto_approve_limit: optional.then_some(4),
        max_instances: optional.then_some(8),
        max_depth: 1,
        expires: optional.then_some(1_800_086_400),
        min_assurance: optional.then_some(AssuranceProfile::Production),
        created_at: 1_800_000_000,
        created_by:
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario"
                .to_owned(),
        issuer: optional
            .then(|| "permguard://acme.com/global/eu-west-1/platform/authority-plane".to_owned()),
    };
    let pending = |optional: bool| Pending {
        capabilities: vec![Capability {
            task_type: DECISIONS_SHIP.task_type,
            version: 1,
            role: ContractRole::Provider,
        }],
        membership_id: SCOPE_ID,
        grant_id: SCOPE_ID,
        coordinator: host(*HOST_ID.as_bytes()),
        member: host(*ZONE_ID.as_bytes()),
        selector: Selector::parse("plane/data/*").expect("a selector"),
        tasks: vec![task.clone()],
        member_assurance: AssuranceProfile::Production,
        requested_at: 1_800_000_000,
        coordinator_address: optional.then(|| "https://coordinator:7443".to_owned()),
        identity: optional.then(|| vec![0xA0]),
        name: optional.then(|| "dp-eu-1".to_owned()),
        groups: optional.then(|| vec!["eu".to_owned()]),
        authority: optional.then(|| {
            permguard_host::membership::record::Authority::new(Some("https://authority.acme"))
        }),
    };
    let entry = |optional: bool| Entry {
        seq: 2,
        kind: Kind::Manifest,
        subject: SCOPE_ID,
        epoch: optional.then_some(1),
        at: 1_800_000_000,
        operation_id: optional.then_some([5; 16]),
        previous: chain(None),
        detail: optional.then(|| vec![0x84]),
        statements: if optional {
            vec![statement.clone()]
        } else {
            Vec::new()
        },
    };
    let request = |held: Option<u64>| MembershipRequest {
        action: Action::Fetch,
        membership_id: SCOPE_ID,
        held_epoch: held,
        authority: held.map(|_| {
            permguard_host::membership::record::Authority::new(Some("https://authority.acme"))
        }),
        endpoints: held.map(|_| permguard_host::membership::record::Endpoints {
            admin: Some("https://dp-eu-1.acme:5443".to_owned()),
            telemetry: Some("https://dp-eu-1.acme:5444".to_owned()),
        }),
    };
    let decoder =
        |decode: fn(&[u8]) -> Result<(), String>| -> Option<Decoder> { Some(Box::new(decode)) };
    vec![
        sample(
            "manifest",
            manifest(1).encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(Manifest::decode(bytes))),
        ),
        sample(
            "manifest",
            manifest(2).encode().expect("encodes"),
            &[
                "manifest.min_assurance",
                "manifest.previous",
                "manifest.assurance_binding",
                "manifest.restore",
                "claim.record",
            ],
            decoder(|bytes| verdict(Manifest::decode(bytes))),
        ),
        sample(
            "ring_statement",
            statement.encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(RingStatement::decode(bytes))),
        ),
        sample(
            "zone_request",
            zone::Request::Deliver.encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(zone::Request::decode(bytes))),
        ),
        sample(
            "zone_request",
            zone::Request::Confirm(vec![zone::Confirmation {
                tuple: zone_tuple(),
                mac: [7; 32],
            }])
            .encode()
            .expect("encodes"),
            &["zone_request.confirmations"],
            decoder(|bytes| verdict(zone::Request::decode(bytes))),
        ),
        sample(
            "zone_delivery",
            zone::Delivery::of([(zone_tuple(), [9; 32])])
                .encode()
                .expect("encodes")
                .to_vec(),
            &[],
            decoder(|bytes| verdict(zone::Delivery::decode(bytes))),
        ),
        sample(
            "zone_receipt",
            zone::Receipt {
                epoch: 3,
                confirmed_at: 1_800_000_100,
                transcript_digest: [5; 32],
                tuples: vec![zone_tuple()],
                resource: "plane/data/tenant/platform/profile/native/zone/01a3185c-5000-7333-b333-333333333333".to_owned(),
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(zone::Receipt::decode(bytes))),
        ),
        sample(
            "import_request",
            permguard_host::membership::import::Request::Origins
                .encode()
                .expect("encodes"),
            &[],
            decoder(|bytes| verdict(permguard_host::membership::import::Request::decode(bytes))),
        ),
        sample(
            "import_request",
            permguard_host::membership::import::Request::Batch {
                host_id: HostId::from_bytes(SCOPE_ID),
                run: [4; 16],
                seq: 3,
            }
            .encode()
            .expect("encodes"),
            &[
                "import_request.host_id",
                "import_request.run",
                "import_request.seq",
            ],
            decoder(|bytes| verdict(permguard_host::membership::import::Request::decode(bytes))),
        ),
        sample(
            "import_origins",
            permguard_host::membership::import::Origins {
                checkpoint: vec![0xD2; 8],
                origins: vec![Origin {
                    host_id: HostId::from_bytes(SCOPE_ID),
                    membership_id: [6; 16],
                    manifest: vec![0xD2; 8],
                }],
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(permguard_host::membership::import::Origins::decode(bytes))),
        ),
        sample(
            "import_checkpoint",
            permguard_host::tasks::import::Checkpoint {
                coordinator: HostId::from_bytes([1; 16]),
                resource: "plane/data/tenant/platform/profile/native/zone/z/ledger/l".to_owned(),
                revision: [2; 32],
                origins: vec![CheckpointOrigin {
                    host_id: HostId::from_bytes(SCOPE_ID),
                    runs: vec![
                        CheckpointRun {
                            run: [4; 16],
                            acked: 9,
                            oldest_retained: 4,
                            admitted_at: Some(1_800_000_000),
                            anchor: Some(format!("sha256:{}", "c4".repeat(32))),
                        },
                        CheckpointRun {
                            run: [5; 16],
                            acked: 0,
                            oldest_retained: 1,
                            admitted_at: None,
                            anchor: None,
                        },
                    ],
                    keys: vec![vec![0xA2; 32]],
                }],
                issued_at: 1_800_000_100,
                channel_binding: [7; 32],
                ring_epoch: 1,
                key_set_digest: [8; 32],
            }
            .encode()
            .expect("encodes"),
            &["checkpoint_run.admitted_at", "checkpoint_run.anchor"],
            decoder(|bytes| {
                verdict(permguard_host::tasks::import::Checkpoint::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "import_state",
            permguard_host::tasks::import::State {
                membership_id: [3; 16],
                revision: [2; 32],
                checkpoint: vec![0xD2; 8],
                verified_at: 1_800_000_200,
                gaps: vec![
                    Gap {
                        origin: HostId::from_bytes(SCOPE_ID),
                        run: [4; 16],
                        from: 1,
                        through: Some(2),
                        reason: RETENTION.to_owned(),
                        detected_at: 1_800_000_300,
                        revision: [2; 32],
                        accepted_at: Some(1_800_000_400),
                        accepted_by: Some("sa:operator".to_owned()),
                    },
                    Gap {
                        origin: HostId::from_bytes(SCOPE_ID),
                        run: [5; 16],
                        from: 7,
                        through: None,
                        reason: UNVERIFIABLE.to_owned(),
                        detected_at: 1_800_000_300,
                        revision: [2; 32],
                        accepted_at: None,
                        accepted_by: None,
                    },
                ],
            }
            .encode()
            .expect("encodes"),
            &[
                "import_gap.through",
                "import_gap.accepted_at",
                "import_gap.accepted_by",
            ],
            decoder(|bytes| verdict(permguard_host::tasks::import::State::decode(bytes))),
        ),
        sample(
            "operator_approval",
            OperatorApproval {
                membership_id: SCOPE_ID,
                control: Control::OperationsDualControl,
                principal: "spiffe://acme/operators/root".to_owned(),
                task_ids: task_ids.clone(),
                reason: "ticket 42".to_owned(),
                expires_at: 1_800_086_400,
                approved_at: 1_800_000_000,
                issuer: Some("https://ap.acme.com:8443".to_owned()),
            }
            .encode()
            .expect("encodes"),
            &["operator_approval.issuer"],
            None,
        ),
        sample(
            "operator_approval",
            OperatorApproval {
                membership_id: SCOPE_ID,
                control: Control::OperationsDualControl,
                principal: "spiffe://acme/operators/root".to_owned(),
                task_ids: task_ids.clone(),
                reason: "ticket 42".to_owned(),
                expires_at: 1_800_086_400,
                approved_at: 1_800_000_000,
                issuer: None,
            }
            .encode()
            .expect("encodes"),
            &[],
            None,
        ),
        sample(
            "appraisal_policy",
            Policy::new(
                std::collections::BTreeMap::from([
                    (Control::CustodyHsm, EvidenceClass::Attested),
                    (Control::CustodyEncrypted, EvidenceClass::Declared),
                ]),
                std::time::Duration::from_secs(2_592_000),
            )
            .encode(),
            &[],
            None,
        ),
        sample(
            "assurance_result",
            result_bytes(&host(*ZONE_ID.as_bytes()), &task_ids, &policy_revision, &claims).expect("encodes"),
            &["claim.record"],
            None,
        ),
        sample(
            "assurance_evidence",
            evidence_bytes("tpm-quote", &[0xEE; 8]).expect("encodes"),
            &[],
            None,
        ),
        // Task sessions (WP-4.3).
        sample(
            "lease_request",
            LeaseRequest {
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                epoch: 1,
                resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
                member_boot_id: [0xB1; 16],
                evidence: vec![("tpm-quote".to_owned(), vec![0xEE; 8])],
            }
            .encode()
            .expect("encodes"),
            &["lease_request.evidence"],
            decoder(|bytes| verdict(LeaseRequest::decode(bytes))),
        ),
        sample(
            "lease_request",
            LeaseRequest {
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                epoch: 1,
                resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
                member_boot_id: [0xB1; 16],
                evidence: Vec::new(),
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(LeaseRequest::decode(bytes))),
        ),
        sample(
            "lease",
            lease(true).encode().expect("encodes"),
            &["lease.binding_digest"],
            decoder(|bytes| verdict(Lease::decode(bytes))),
        ),
        sample(
            "lease",
            lease(false).encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(Lease::decode(bytes))),
        ),
        sample(
            "lease_answer",
            LeaseAnswer {
                lease: vec![0x84],
                manifest: Some(vec![0x84]),
            }
            .encode()
            .expect("encodes"),
            &["lease_answer.manifest"],
            decoder(|bytes| verdict(LeaseAnswer::decode(bytes))),
        ),
        sample(
            "lease_answer",
            LeaseAnswer {
                lease: vec![0x84],
                manifest: None,
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(LeaseAnswer::decode(bytes))),
        ),
        sample(
            "task_message",
            TaskMessage {
                kind: permguard_host::membership::record::MessageKind::Progress,
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                epoch: 1,
                request_id: "r-1".to_owned(),
                body: b"hello".to_vec(),
            }
            .encode()
            .expect("encodes"),
            &["task_message.kind"],
            decoder(|bytes| verdict(TaskMessage::decode(bytes))),
        ),
        sample(
            "task_answer",
            TaskAnswer {
                request_id: "r-1".to_owned(),
                body: b"echo:hello".to_vec(),
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(TaskAnswer::decode(bytes))),
        ),
        sample(
            "task_progress",
            progress_sample(),
            &[
                "progress_resource.frontier",
                "progress_resource.checkpoint_digest",
                "progress_resource.verified_at",
                "progress_resource.reason",
            ],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::TaskProgress::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "task_progress",
            permguard_host::membership::record::TaskProgress {
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                manifest_epoch: 1,
                member_boot_id: [0xB1; 16],
                report_seq: 8,
                reported_at: 1_800_000_050,
                resources: vec![permguard_host::tasks::progress::ProgressResource {
                    resource: "plane/data/tenant/platform/profile/native/zone/z2".to_owned(),
                    state: "stale".to_owned(),
                    frontier: None,
                    checkpoint_digest: None,
                    verified_at: None,
                    reason: None,
                }],
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::TaskProgress::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "task_message",
            TaskMessage {
                kind: permguard_host::membership::record::MessageKind::Handler,
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                epoch: 1,
                request_id: "r-2".to_owned(),
                body: b"hello".to_vec(),
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(TaskMessage::decode(bytes))),
        ),
        sample(
            "progress_answer",
            permguard_host::membership::record::ProgressAnswer {
                report_seq: 7,
                received_at: 1_800_000_041,
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::ProgressAnswer::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "kept_progress",
            permguard_host::membership::record::KeptProgress {
                report: progress_sample(),
                received_at: 1_800_000_041,
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::KeptProgress::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "last_session",
            permguard_host::membership::record::LastSession {
                at: 1_800_000_020,
                member_boot_id: [0xB1; 16],
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::LastSession::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "watch_request",
            permguard_host::membership::record::WatchRequest {
                positions: vec![("zone/z1/ledger/l1".to_owned(), 3)],
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::WatchRequest::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "watch_event",
            permguard_host::membership::record::WatchEvent {
                hints: vec![permguard_host::tasks::watch::WatchHint {
                    key: "zone/z1/ledger/l1".to_owned(),
                    head: "sha256:00".to_owned(),
                    counter: 4,
                }],
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::WatchEvent::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "replay_entry",
            permguard_host::membership::record::ReplayEntry {
                task_id: "decisions".to_owned(),
                request_id: "r-1".to_owned(),
                message_digest: [0x5A; 32],
                answer: b"answer".to_vec(),
                seq: 1030,
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| {
                verdict(permguard_host::membership::record::ReplayEntry::decode(
                    bytes,
                ))
            }),
        ),
        sample(
            "grant",
            grant(true).encode().expect("encodes"),
            &[
                "grant.parent",
                "grant.auto_approve_limit",
                "grant.max_instances",
                "grant.expires",
                "grant.min_assurance",
                "grant.issuer",
            ],
            decoder(|bytes| verdict(Grant::decode(bytes))),
        ),
        sample(
            "grant",
            grant(false).encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(Grant::decode(bytes))),
        ),
        sample(
            "enroll_request",
            EnrollRequest {
                capabilities: vec![Capability {
                    task_type: DECISIONS_SHIP.task_type,
                    version: 1,
                    role: ContractRole::Provider,
                }],
                member: host(*ZONE_ID.as_bytes()),
                authority: Some(permguard_host::membership::record::Authority::new(
                    Some("https://authority.acme")
                )),
                endpoints: Some(permguard_host::membership::record::Endpoints {
                    admin: Some("https://dp-eu-1.acme:5443".to_owned()),
                    telemetry: Some("https://dp-eu-1.acme:5444".to_owned()),
                }),
            }
            .encode()
            .expect("encodes"),
            &[
                "enroll_request.authority",
                "authority.issuer",
                "enroll_request.endpoints",
                "endpoints.admin",
                "endpoints.telemetry",
            ],
            decoder(|bytes| verdict(EnrollRequest::decode(bytes))),
        ),
        sample(
            "enroll_request",
            EnrollRequest {
                capabilities: vec![Capability {
                    task_type: DECISIONS_SHIP.task_type,
                    version: 1,
                    role: ContractRole::Provider,
                }],
                member: host(*ZONE_ID.as_bytes()),
                authority: None,
                // Reported by a member bound on every interface: the map, with neither address.
                endpoints: Some(permguard_host::membership::record::Endpoints {
                    admin: None,
                    telemetry: None,
                }),
            }
            .encode()
            .expect("encodes"),
            &["enroll_request.endpoints"],
            decoder(|bytes| verdict(EnrollRequest::decode(bytes))),
        ),
        sample(
            "enroll_request",
            EnrollRequest {
                capabilities: vec![Capability {
                    task_type: DECISIONS_SHIP.task_type,
                    version: 1,
                    role: ContractRole::Provider,
                }],
                member: host(*ZONE_ID.as_bytes()),
                authority: None,
                endpoints: None,
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(EnrollRequest::decode(bytes))),
        ),
        sample(
            "pending",
            pending(true).encode().expect("encodes"),
            &[
                "pending.coordinator_address",
                "pending.identity",
                "pending.name",
                "pending.groups",
                "pending.authority",
                "authority.issuer",
            ],
            decoder(|bytes| verdict(Pending::decode(bytes))),
        ),
        sample(
            "pending",
            pending(false).encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(Pending::decode(bytes))),
        ),
        sample(
            "enroll_answer",
            EnrollAnswer {
                joined: vec![Joined {
                    membership_id: SCOPE_ID,
                    grant_id: *HOST_ID.as_bytes(),
                    status: Status::Pending,
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                    tasks: vec![task.clone()],
                }],
                coordinator: host(*HOST_ID.as_bytes()),
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(EnrollAnswer::decode(bytes))),
        ),
        sample(
            "membership_request",
            request(Some(1)).encode().expect("encodes"),
            &[
                "membership_request.held_epoch",
                "membership_request.authority",
                "membership_request.endpoints",
                "endpoints.admin",
                "endpoints.telemetry",
                "authority.issuer",
            ],
            decoder(|bytes| verdict(MembershipRequest::decode(bytes))),
        ),
        sample(
            "membership_request",
            request(None).encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(MembershipRequest::decode(bytes))),
        ),
        sample(
            "membership_answer",
            MembershipAnswer {
                status: Status::Active,
                manifests: vec![vec![0x84]],
                ring_statements: vec![statement.clone()],
                authority: None,
            }
            .encode()
            .expect("encodes"),
            &[],
            decoder(|bytes| verdict(MembershipAnswer::decode(bytes))),
        ),
        sample(
            "membership_answer",
            MembershipAnswer {
                status: Status::Active,
                manifests: vec![vec![0x84]],
                ring_statements: vec![statement.clone()],
                // A coordinator trusting no Authority Plane: the issuer left out.
                authority: Some(permguard_host::membership::record::Authority::new(
                    None
                )),
            }
            .encode()
            .expect("encodes"),
            &["membership_answer.authority"],
            decoder(|bytes| verdict(MembershipAnswer::decode(bytes))),
        ),
        sample(
            "journal_entry",
            entry(true).encode().expect("encodes"),
            &[
                "journal_entry.epoch",
                "journal_entry.operation_id",
                "journal_entry.detail",
                "journal_entry.statements",
            ],
            decoder(|bytes| verdict(Entry::decode(bytes))),
        ),
        sample(
            "journal_entry",
            entry(false).encode().expect("encodes"),
            &[],
            decoder(|bytes| verdict(Entry::decode(bytes))),
        ),
    ]
}

fn keys_samples() -> Vec<Sample> {
    use permguard_host::keys::record::{Entry, KeyView, Kind, State, View};
    use permguard_host_core::statement::Binding;
    use permguard_objects::crypto::suite::Suite;

    let kid = "data.attest:FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk";
    let entry = |kind: Kind| Entry {
        seq: 1,
        kind,
        kid: kid.to_owned(),
        epoch: 1,
        at: 1_800_000_000,
        operation_id: None,
        reason: None,
        jwk: None,
        compromised_at: None,
    };
    let entries = || -> Option<Decoder> {
        Some(Box::new(|bytes: &[u8]| {
            let value = cbor::decode_canonical(bytes).map_err(|error| format!("{error:?}"))?;
            verdict(Entry::decode(value))
        }))
    };
    vec![
        sample(
            "journal_entry",
            Entry {
                jwk: Some("{}".to_owned()),
                ..entry(Kind::Prepublished)
            }
            .encode()
            .expect("encodes"),
            &["journal_entry.jwk"],
            entries(),
        ),
        sample(
            "journal_entry",
            Entry {
                operation_id: Some([7; 16]),
                reason: Some("key-compromise".to_owned()),
                compromised_at: Some(1_799_999_000),
                ..entry(Kind::Revoked)
            }
            .encode()
            .expect("encodes"),
            &[
                "journal_entry.operation_id",
                "journal_entry.reason",
                "journal_entry.compromised_at",
            ],
            entries(),
        ),
        sample(
            "journal_entry",
            entry(Kind::Bound).encode().expect("encodes"),
            &[],
            entries(),
        ),
        sample(
            "ring_view",
            View {
                ring: "data.attest".to_owned(),
                suite: Suite::Ed25519Sha256V1,
                epoch: 2,
                key_set_digest: [9; 32],
                keys: vec![KeyView {
                    kid: kid.to_owned(),
                    state: State::Revoked,
                    jwk: "{}".to_owned(),
                    prepublished_at: 1,
                    activated_at: Some(2),
                    retired_at: Some(3),
                    revoked_at: Some(4),
                }],
            }
            .encode()
            .expect("encodes"),
            &[
                "ring_key.activated_at",
                "ring_key.retired_at",
                "ring_key.revoked_at",
            ],
            Some(Box::new(|bytes: &[u8]| verdict(View::decode(bytes)))),
        ),
        sample(
            "ring_view",
            View {
                ring: "data.attest".to_owned(),
                suite: Suite::Ed25519Sha256V1,
                epoch: 1,
                key_set_digest: [9; 32],
                keys: vec![KeyView {
                    kid: kid.to_owned(),
                    state: State::Prepublished,
                    jwk: "{}".to_owned(),
                    prepublished_at: 1,
                    activated_at: None,
                    retired_at: None,
                    revoked_at: None,
                }],
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(View::decode(bytes)))),
        ),
        sample(
            "ring_binding",
            Binding {
                host_id: HOST_ID,
                ring: "data.attest".to_owned(),
                epoch: 2,
                key_set_digest: [9; 32],
                suite: Suite::Ed25519Sha256V1,
                not_before: 1_800_000_000,
                not_after: 1_802_592_000,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Binding::decode(bytes)))),
        ),
    ]
}

/// The stream engine's records (WP-5.1): a genesis run and a successor naming every optional
/// label, a run end, a group of records, a STATE without and with its optional labels; a
/// stream's signer spans and its cutover (WP-5.2).
fn stream_samples() -> Vec<Sample> {
    use permguard_stream::engine::ingest::{Answer, Outcome, Ship};
    use permguard_stream::engine::{
        ConsumerState, Fence, ForkMark, RunEnd, RunStatement, Span, Spans, State, StreamKey,
        Subscription, SubscriptionState,
    };

    let key = StreamKey::new(
        "data",
        "decisions",
        1,
        "plane/data/tenant/platform/profile/native/zone/z/ledger/l",
        HOST_ID,
    )
    .expect("a key");
    let end = RunEnd {
        run_id: [3; 16],
        last_seq: 2,
        last_record_digest: [4; 32],
    };
    let genesis = RunStatement {
        key: key.clone(),
        run_id: [3; 16],
        producer_boot_id: [5; 16],
        opened_at: 1_800_000_000,
        predecessor: None,
        fence: None,
        approval: None,
        predecessor_sealed_seq: None,
    };
    let successor = RunStatement {
        run_id: [6; 16],
        predecessor: Some(end),
        fence: Some(Fence {
            membership_id: SCOPE_ID,
            task_id: "decisions".to_owned(),
            epoch: 4,
        }),
        approval: Some([7; 32]),
        predecessor_sealed_seq: Some(2),
        ..genesis.clone()
    };
    let state = State {
        run_id: [3; 16],
        run_statement_digest: [8; 32],
        next_seq: 3,
        durable_seq: 2,
        signed_seq: 1,
        acknowledged_seq: 1,
        oldest_retained_seq: 1,
        pending_successor: None,
        forked_at_seq: None,
        unshipped: None,
        base: None,
    };
    // WP-5.2: a stream's signer spans, two runs, the second with two keys, and its cutover.
    let span = |from_seq: u64, kid: &str| Span {
        from_seq,
        kid: kid.to_owned(),
        jwk: permguard_stream::engine::canonical_jwk(&permguard_core::keys::Jwk::okp(
            kid,
            "Ed25519",
            "EdDSA",
            "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        ))
        .expect("canonical"),
    };
    let signers = Spans {
        runs: vec![
            ([3; 16], vec![span(1, "data.attest:a")]),
            (
                [6; 16],
                vec![span(1, "data.attest:a"), span(9, "data.attest:b")],
            ),
        ],
    };
    let statement_decoder = || -> Option<Decoder> {
        Some(Box::new(|bytes: &[u8]| {
            verdict(RunStatement::decode(bytes))
        }))
    };
    let state_decoder =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(State::decode(bytes)))) };
    vec![
        sample(
            "run_statement",
            genesis.encode().expect("encodes"),
            &[],
            statement_decoder(),
        ),
        sample(
            "run_statement",
            successor.encode().expect("encodes"),
            &[
                "run_statement.predecessor",
                "run_statement.fence",
                "run_statement.approval",
            ],
            statement_decoder(),
        ),
        sample(
            "run_end",
            end.encode().expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(RunEnd::decode(bytes)))),
        ),
        sample(
            "records_group",
            permguard_stream::engine::encode_group(1, [b"a".as_slice(), b"b".as_slice()])
                .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(permguard_stream::engine::decode_group(bytes))
            })),
        ),
        sample(
            "stream_state",
            state.encode().expect("encodes"),
            &[],
            state_decoder(),
        ),
        sample(
            "stream_state",
            State {
                pending_successor: Some(vec![9; 40]),
                forked_at_seq: Some(2),
                // WP-5.8: what an incomplete drain left.
                unshipped: Some(permguard_stream::engine::state::Unshipped {
                    tail: 2,
                    truncate_safe: 1,
                    run: [3; 16],
                }),
                ..state.clone()
            }
            .encode()
            .expect("encodes"),
            &[
                "stream_state.pending_successor",
                "stream_state.forked_at_seq",
                "stream_state.unshipped",
            ],
            state_decoder(),
        ),
        sample(
            "stream_signers",
            signers.encode().expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Spans::decode(bytes)))),
        ),
        // WP-5.3: the ingest's message and answers, a consumer's STATE and fork mark.
        sample(
            "ship_message",
            Ship {
                batch: b"{}".to_vec(),
                statement: vec![0xa0],
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Ship::decode(bytes)))),
        ),
        sample(
            "ingest_answer",
            Answer::of(Outcome::Ok, 4).encode().expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Answer::decode(bytes)))),
        ),
        sample(
            "ingest_answer",
            Answer {
                outcome: Outcome::OutOfOrder,
                acked: 4,
                expected_seq: Some(5),
            }
            .encode()
            .expect("encodes"),
            &["ingest_answer.expected_seq"],
            Some(Box::new(|bytes: &[u8]| verdict(Answer::decode(bytes)))),
        ),
        sample(
            "consumer_state",
            ConsumerState {
                acked: 4,
                oldest_retained: 1,
                opened: Some(1_792_000_000_000_000),
            }
            .encode()
            .expect("encodes"),
            &["consumer_state.opened"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(ConsumerState::decode(bytes))
            })),
        ),
        sample(
            "fork_mark",
            ForkMark {
                run: [6; 16],
                at_seq: 3,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(ForkMark::decode(bytes)))),
        ),
        // WP-5.4: a producer's subscriptions, active, paused and stopped, and a pruned mark.
        sample(
            "subscription",
            Subscription {
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                required: true,
                runs: vec![([3; 16], 4), ([6; 16], 1)],
                boots: Vec::new(),
                points: Vec::new(),
                state: SubscriptionState::Active,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(Subscription::decode(bytes))
            })),
        ),
        sample(
            "subscription",
            Subscription {
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                required: true,
                runs: Vec::new(),
                boots: Vec::new(),
                points: Vec::new(),
                state: SubscriptionState::Stopped {
                    reason: "fork".to_owned(),
                },
            }
            .encode()
            .expect("encodes"),
            &["subscription.reason"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(Subscription::decode(bytes))
            })),
        ),
        // WP-7.9b: a run's acknowledgement with the coordinator boot id it was answered under.
        sample(
            "subscription",
            Subscription {
                membership_id: SCOPE_ID,
                task_id: "decisions".to_owned(),
                required: true,
                runs: vec![([3; 16], 4)],
                boots: vec![([3; 16], *HOST_ID.as_bytes())],
                points: vec![([3; 16], vec![(2, 1_800_000_000), (4, 1_800_000_600)])],
                state: SubscriptionState::Active,
            }
            .encode()
            .expect("encodes"),
            &[
                "subscription_run.coordinator_boot_id",
                "subscription_run.points",
            ],
            Some(Box::new(|bytes: &[u8]| {
                verdict(Subscription::decode(bytes))
            })),
        ),
        sample("pruned_mark", vec![0xa1, 0x01, 0x04], &[], None),
        // WP-5.6b: STATE's base once a prefix went, a run's anchor and a consumer's admission.
        sample(
            "stream_state",
            State {
                base: Some(permguard_stream::engine::state::Base {
                    first_index: 7,
                    statement: vec![8; 64],
                    last_seq: 2,
                    last_digest: [4; 32],
                    ended: false,
                }),
                ..state.clone()
            }
            .encode()
            .expect("encodes"),
            &["stream_state.base"],
            state_decoder(),
        ),
        sample(
            "stream_anchor",
            permguard_stream::engine::anchor::Anchor {
                resource: "plane/data/tenant/platform/profile/native/zone/z/ledger/l".to_owned(),
                run: [3; 16],
                low_watermark: 5,
                through: 4,
                terminal_head: format!("sha256:{}", "a".repeat(64)),
                covering: vec![
                    format!("sha256:{}", "b".repeat(64)),
                    format!("sha256:{}", "c".repeat(64)),
                ],
                signers: vec![Span {
                    from_seq: 1,
                    kid: "kid-1".to_owned(),
                    jwk: "{\"kty\":\"OKP\"}".to_owned(),
                }],
                checkpoint: vec![9; 32],
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(permguard_stream::engine::anchor::Anchor::decode(bytes))
            })),
        ),
        sample(
            "admitted",
            cbor::encode(&cbor::Value::Map(vec![
                (cbor::Value::Int(1), cbor::Value::Int(4)),
                (cbor::Value::Int(2), cbor::Value::Int(1_800_000_000)),
            ]))
            .expect("encodes"),
            &[],
            None,
        ),
    ]
}

fn session_samples() -> Vec<Sample> {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_host::session::record::{Open, Operation, Proved, VERSION};
    use permguard_host_core::published::Presentation;

    let challenge = permguard_host::first_contact::challenge().expect("a challenge");
    let open = Open {
        version: VERSION,
        operation: Operation::Prove,
        membership_id: None,
        task: None,
        challenge: challenge.clone(),
        declared_assurance: AssuranceProfile::Production,
    };
    let scoped = Open {
        operation: Operation::Task,
        membership_id: Some("m-1".to_owned()),
        task: Some("replicate".to_owned()),
        ..open.clone()
    };
    let opens =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(Open::decode(bytes)))) };
    vec![
        sample(
            "presentation",
            Presentation {
                document: vec![0x80],
                successions: vec![vec![0x80], vec![0x80]],
                first_public_key: vec![7; 32],
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(Presentation::decode(bytes))
            })),
        ),
        sample("open", open.encode().expect("encodes"), &[], opens()),
        sample(
            "open",
            scoped.encode().expect("encodes"),
            &["open.membership_id", "open.task"],
            opens(),
        ),
        sample(
            "proved",
            Proved {
                proof: "a.b.c".to_owned(),
                presentation: vec![0x80],
                statement: vec![0x80],
                attest: vec![0x80],
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Proved::decode(bytes)))),
        ),
    ]
}

fn mutation_samples() -> Vec<Sample> {
    use permguard_host::operations::journal::{
        Commit, Entry, Initiator, Intent, RequestKey, decode_snapshot, encode_snapshot,
    };
    use permguard_host_core::ids::OperationId;

    let id = OperationId::from_bytes(*ZONE_ID.as_bytes());
    let intent = Entry::Intent(Intent {
        operation_id: id,
        at: 1_800_000_000,
        domain: "grants".to_owned(),
        operation: "grants.revoke.run".to_owned(),
        action: "host.grant.revoked".to_owned(),
        initiator: Initiator::Principal {
            name: "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario".to_owned(),
            issuer: Some("permguard://acme.com/global/eu-west-1/platform/authority-plane".to_owned()),
        },
        request: Some(RequestKey {
            request_id: "r-1".to_owned(),
            digest: "ab".repeat(32),
        }),
        target: Some("0198f4cc".repeat(4)),
    });
    let system = Entry::Intent(Intent {
        operation_id: id,
        at: 1_800_000_000,
        domain: "grants".to_owned(),
        operation: "grants.expire".to_owned(),
        action: "host.grant.expired".to_owned(),
        initiator: Initiator::System("expiry".to_owned()),
        request: None,
        target: None,
    });
    let commit = Entry::Commit(Commit {
        operation_id: id,
        at: 1_800_000_001,
        revision: 7,
        target: Some("0198f4cc".repeat(4)),
        result: Some(b"{\"revision\":7}".to_vec()),
        reconciled: false,
    });
    let reconciled = Entry::Commit(Commit {
        operation_id: id,
        at: 1_800_000_002,
        revision: 7,
        target: None,
        result: None,
        reconciled: true,
    });
    let failed = Entry::Failed {
        operation_id: id,
        at: 1_800_000_003,
        reason: "refused by the domain".to_owned(),
    };
    let projected = Entry::Projected {
        operation_id: id,
        at: 1_800_000_004,
    };
    let number = permguard_core::security::SecuritySeq::new(2, 42).expect("a number");
    let numbered = Entry::Numbered {
        operation_id: id,
        at: 1_800_000_001,
        space: *ZONE_ID.as_bytes(),
        number,
    };
    let counter = Entry::Counter {
        at: 1_800_000_005,
        space: *ZONE_ID.as_bytes(),
        number,
    };
    let entries =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(Entry::decode(bytes)))) };
    vec![
        sample(
            "mutation_intent",
            intent.encode().expect("encodes"),
            &[
                "mutation_intent.request_id",
                "mutation_intent.request_digest",
                "mutation_intent.target",
                "mutation_intent.initiator_issuer",
            ],
            entries(),
        ),
        sample(
            "mutation_intent",
            system.encode().expect("encodes"),
            &[],
            entries(),
        ),
        sample(
            "mutation_commit",
            commit.encode().expect("encodes"),
            &["mutation_commit.target", "mutation_commit.result"],
            entries(),
        ),
        sample(
            "mutation_commit",
            reconciled.encode().expect("encodes"),
            &[],
            entries(),
        ),
        sample(
            "mutation_failed",
            failed.encode().expect("encodes"),
            &[],
            entries(),
        ),
        sample(
            "mutation_projected",
            projected.encode().expect("encodes"),
            &[],
            entries(),
        ),
        sample(
            "mutation_numbered",
            numbered.encode().expect("encodes"),
            &[],
            entries(),
        ),
        sample(
            "mutation_counter",
            counter.encode().expect("encodes"),
            &[],
            entries(),
        ),
        sample(
            "mutation_snapshot",
            encode_snapshot(
                1_800_000_005,
                &[counter, intent, numbered, commit, projected],
            )
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(decode_snapshot(bytes)))),
        ),
    ]
}

fn sealed_key_samples() -> Vec<Sample> {
    let nonce = [9u8; seal::NONCE_LEN];
    let kid = thumbprint::kid("host.identity", THUMBPRINT_A);
    let binding = Binding {
        host_id: HOST_ID,
        ring: "host.identity",
        kid: &kid,
        suite: Suite::Ed25519Sha256V1,
    };
    let sealed = SealedKey {
        kek_ref: "file:/etc/permguard/kek".into(),
        kek_version: 3,
        wrap_algorithm: LocalKeyWrap::ALGORITHM.into(),
        wrapped_dek: vec![7; seal::NONCE_LEN + seal::DEK_LEN + seal::TAG_LEN],
        content_algorithm: seal::CONTENT_ALGORITHM.into(),
        unique_nonce: nonce,
        ciphertext: vec![5; 83 + seal::TAG_LEN],
    }
    .encode()
    .expect("the sealed key encodes");
    let content = binding
        .content_context(seal::CONTENT_ALGORITHM, &nonce)
        .expect("the content context encodes");
    let wrap = binding
        .wrap_context(
            "file:/etc/permguard/kek",
            3,
            LocalKeyWrap::ALGORITHM,
            seal::CONTENT_ALGORITHM,
            &nonce,
        )
        .expect("the wrap context encodes");
    vec![
        sample(
            "sealed_key",
            sealed,
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(SealedKey::decode(bytes)))),
        ),
        // The contexts are associated data, recomputed by both sides and never decoded.
        sample("content_context", content, &[], None),
        sample("wrap_context", wrap, &[], None),
    ]
}

fn key_set_samples() -> Vec<Sample> {
    let set = KeySet::new(
        "control.attest",
        7,
        Suite::Ed25519Sha256V1,
        &[THUMBPRINT_A, THUMBPRINT_B],
    )
    .expect("a valid set")
    .encode()
    .expect("the set encodes");
    vec![sample(
        "key_set",
        set,
        &[],
        Some(Box::new(|bytes: &[u8]| verdict(KeySet::decode(bytes)))),
    )]
}

fn kdf_samples() -> Vec<Sample> {
    let decoder =
        || -> Option<Decoder> { Some(Box::new(|bytes: &[u8]| verdict(kdf::Info::decode(bytes)))) };
    vec![
        sample(
            "host_local_info",
            kdf::host_local_info("audit.pseudonym", &HOST_ID, "zones/acme", 2)
                .expect("the tuple encodes"),
            &[],
            decoder(),
        ),
        sample(
            "zone_root_info",
            kdf::zone_root_info(&ZONE_ID, 1).expect("the tuple encodes"),
            &[],
            decoder(),
        ),
        sample(
            "zone_use_info",
            kdf::zone_use_info("decisions.mac", &ZONE_ID, &Uuid::from_bytes(SCOPE_ID), 1)
                .expect("the tuple encodes"),
            &[],
            decoder(),
        ),
        sample(
            "zone_confirm_info",
            kdf::zone_confirm_info("audit.pseudonym", &ZONE_ID, &Uuid::from_bytes(SCOPE_ID), 1)
                .expect("the tuple encodes"),
            &[],
            decoder(),
        ),
    ]
}

fn notp_samples() -> Vec<Sample> {
    let statement = signed_head(&ed25519());
    let head = Digest::compute(b"head");
    let old = Digest::compute(b"old");
    let transfer_id = [0x7a; 16];
    let first = RefState::first(old.clone());
    let second = first.successor(head.clone()).expect("a successor");
    let ref_digest = second.ref_digest().expect("a ref digest");
    let expected = ExpectedRef {
        counter: 1,
        digest: first.ref_digest().expect("a ref digest"),
    };
    let object = Blob {
        media_type: "application/vnd.permguard.policy.cedar".into(),
        data: b"permit(principal, action, resource);".to_vec(),
    }
    .encode()
    .expect("the blob encodes");
    let missing = vec![Digest::compute(&object), Digest::compute(b"tree")];
    vec![
        sample(
            "ref_state",
            second.encode().expect("it encodes"),
            &["ref_state.previous_ref_digest"],
            Some(Box::new(|bytes: &[u8]| verdict(RefState::decode(bytes)))),
        ),
        sample(
            "ref_state",
            first.encode().expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(RefState::decode(bytes)))),
        ),
        sample(
            "ref_answer",
            GetRefResponse {
                head: head.clone(),
                counter: 2,
                statement: statement.clone(),
                ref_digest: ref_digest.clone(),
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(GetRefResponse::decode(bytes))
            })),
        ),
        sample(
            "get_ref_request",
            GetRefRequest {
                r#ref: "main".into(),
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(GetRefRequest::decode(bytes))
            })),
        ),
        sample(
            "mirror_request",
            MirrorRequest {
                operation: MirrorOperation::GetRef,
                zone: "0198f2aa-0000-7000-8000-000000000001".into(),
                ledger: "0198f3bb-0000-7000-8000-000000000002".into(),
                body: GetRefRequest {
                    r#ref: "main".into(),
                }
                .encode()
                .expect("it encodes"),
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(MirrorRequest::decode(bytes))
            })),
        ),
        sample(
            "list_ledgers_request",
            permguard_notp::ListLedgersRequest {
                round: Some(permguard_notp::Round {
                    follower:
                        "permguard://cluster.local/global/local-region/platform/data-plane/dp-01"
                            .into(),
                    plane_id: String::new(),
                    expire_after: Some(300),
                    fences: vec![permguard_notp::Acknowledged {
                        tenant: permguard_core::identifier::Tenant::Platform,
                        generation: 2,
                        cleaned: false,
                    }],
                }),
                held: vec![permguard_notp::LedgerIds {
                    zone_id: ZoneId::parse("0198f2aa-0000-7000-8000-000000000001")
                        .expect("a zone's id"),
                    ledger_id: LedgerId::parse("0198f3bb-0000-7000-8000-000000000002")
                        .expect("a ledger's id"),
                }],
                after: None,
            }
            .encode()
            .expect("it encodes"),
            &["list_ledgers_request.round", "mirror_round.expire_after"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(permguard_notp::ListLedgersRequest::decode(bytes))
            })),
        ),
        sample(
            "list_ledgers_request",
            permguard_notp::ListLedgersRequest {
                round: None,
                held: vec![permguard_notp::LedgerIds {
                    zone_id: ZoneId::parse("0198f2aa-0000-7000-8000-000000000001")
                        .expect("a zone's id"),
                    ledger_id: LedgerId::parse("0198f3bb-0000-7000-8000-000000000002")
                        .expect("a ledger's id"),
                }],
                after: None,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(permguard_notp::ListLedgersRequest::decode(bytes))
            })),
        ),
        sample(
            "list_ledgers_request",
            permguard_notp::ListLedgersRequest {
                round: Some(permguard_notp::Round {
                    follower:
                        "permguard://cluster.local/global/local-region/platform/data-plane/dp-01"
                            .into(),
                    plane_id: String::new(),
                    expire_after: None,
                    fences: vec![permguard_notp::Acknowledged {
                        tenant: permguard_core::identifier::Tenant::Platform,
                        generation: 2,
                        cleaned: false,
                    }],
                }),
                held: vec![permguard_notp::LedgerIds {
                    zone_id: ZoneId::parse("0198f2aa-0000-7000-8000-000000000001")
                        .expect("a zone's id"),
                    ledger_id: LedgerId::parse("0198f3bb-0000-7000-8000-000000000002")
                        .expect("a ledger's id"),
                }],
                after: None,
            }
            .encode()
            .expect("it encodes"),
            &["list_ledgers_request.round"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(permguard_notp::ListLedgersRequest::decode(bytes))
            })),
        ),
        sample(
            "list_ledgers_answer",
            permguard_notp::ListLedgersAnswer {
                fences: Some(vec![permguard_notp::MirroredFence {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    state: permguard_core::fence::FenceState::Suspended,
                    generation: 2,
                }]),
                ledgers: vec![permguard_notp::ListedLedger {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    zone_id: ZoneId::parse("0198f2aa-0000-7000-8000-000000000001")
                        .expect("a zone's id"),
                    zone_name: "acme".into(),
                    ledger_id: LedgerId::parse("0198f3bb-0000-7000-8000-000000000002")
                        .expect("a ledger's id"),
                    ledger_name: "main".into(),
                }],
                complete: true,
                deleted: Some(vec![permguard_notp::LedgerIds {
                    zone_id: ZoneId::parse("0198f2aa-0000-7000-8000-000000000001")
                        .expect("a zone's id"),
                    ledger_id: LedgerId::parse("0198f3bb-0000-7000-8000-000000000003")
                        .expect("a ledger's id"),
                }]),
            }
            .encode()
            .expect("it encodes"),
            &["list_ledgers_answer.deleted", "list_ledgers_answer.fences"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(permguard_notp::ListLedgersAnswer::decode(bytes))
            })),
        ),
        sample(
            "list_ledgers_answer",
            permguard_notp::ListLedgersAnswer {
                fences: None,
                ledgers: Vec::new(),
                complete: false,
                deleted: None,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(permguard_notp::ListLedgersAnswer::decode(bytes))
            })),
        ),
        sample(
            "negotiate_push_request",
            NegotiatePushRequest {
                r#ref: "main".into(),
                new_head: head.clone(),
                expected_ref: Some(expected.clone()),
                closure: vec![
                    ObjectClaim {
                        digest: Digest::compute(&object),
                        size: object.len() as u64,
                    },
                    ObjectClaim {
                        digest: Digest::compute(b"tree"),
                        size: 120,
                    },
                ],
                request_id: "push-1".into(),
            }
            .encode()
            .expect("it encodes"),
            &["negotiate_push_request.expected_ref"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePushRequest::decode(bytes))
            })),
        ),
        sample(
            "negotiate_push_request",
            NegotiatePushRequest {
                r#ref: "main".into(),
                new_head: head.clone(),
                expected_ref: None,
                closure: Vec::new(),
                request_id: "push-1".into(),
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePushRequest::decode(bytes))
            })),
        ),
        sample(
            "negotiate_push_response",
            NegotiatePushResponse {
                missing: missing.clone(),
                max_batch_bytes: 8 << 20,
                max_batch_objects: 512,
                compression: Some("deflate".into()),
                transfer_id,
                reservation: 4096,
                expiry: 1_791_195_000,
            }
            .encode()
            .expect("it encodes"),
            &["negotiate_push_response.compression"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePushResponse::decode(bytes))
            })),
        ),
        sample(
            "negotiate_push_response",
            NegotiatePushResponse {
                missing: Vec::new(),
                max_batch_bytes: 8 << 20,
                max_batch_objects: 512,
                compression: None,
                transfer_id,
                reservation: 0,
                expiry: 1_791_195_000,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePushResponse::decode(bytes))
            })),
        ),
        sample(
            "upload_objects_request",
            UploadObjectsRequest {
                objects: vec![object.clone()],
                compression: Some("deflate".into()),
                transfer_id,
            }
            .encode()
            .expect("it encodes"),
            &["upload_objects_request.compression"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(UploadObjectsRequest::decode(bytes))
            })),
        ),
        sample(
            "upload_objects_request",
            UploadObjectsRequest {
                objects: vec![object.clone()],
                compression: None,
                transfer_id,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(UploadObjectsRequest::decode(bytes))
            })),
        ),
        sample(
            "upload_objects_response",
            UploadObjectsResponse {
                received: missing.clone(),
                remaining: 1024,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(UploadObjectsResponse::decode(bytes))
            })),
        ),
        sample(
            "commit_push_request",
            CommitPushRequest {
                r#ref: "main".into(),
                new_head: head.clone(),
                expected_ref: Some(expected.clone()),
                transfer_id,
                request_id: "commit-1".into(),
            }
            .encode()
            .expect("it encodes"),
            &["commit_push_request.expected_ref"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(CommitPushRequest::decode(bytes))
            })),
        ),
        sample(
            "commit_push_request",
            CommitPushRequest {
                r#ref: "main".into(),
                new_head: head.clone(),
                expected_ref: None,
                transfer_id,
                request_id: "commit-1".into(),
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(CommitPushRequest::decode(bytes))
            })),
        ),
        sample(
            "commit_push_response",
            CommitPushResponse {
                head: head.clone(),
                counter: 2,
                statement: statement.clone(),
                ref_digest: ref_digest.clone(),
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(CommitPushResponse::decode(bytes))
            })),
        ),
        sample(
            "negotiate_pull_request",
            NegotiatePullRequest {
                r#ref: "main".into(),
                at: Some(head.clone()),
                have: vec![old.clone()],
                checkpoint: Some(expected),
            }
            .encode()
            .expect("it encodes"),
            &[
                "negotiate_pull_request.at",
                "negotiate_pull_request.checkpoint",
            ],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePullRequest::decode(bytes))
            })),
        ),
        sample(
            "negotiate_pull_request",
            NegotiatePullRequest {
                r#ref: "main".into(),
                at: None,
                have: Vec::new(),
                checkpoint: None,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePullRequest::decode(bytes))
            })),
        ),
        sample(
            "negotiate_pull_response",
            NegotiatePullResponse {
                head: head.clone(),
                counter: 2,
                statement: statement.clone(),
                missing: missing.clone(),
                max_batch_bytes: 8 << 20,
                max_batch_objects: 512,
                compression: Some("deflate".into()),
                transfer_id,
                ref_digest: ref_digest.clone(),
                expiry: 1_791_195_000,
            }
            .encode()
            .expect("it encodes"),
            &["negotiate_pull_response.compression"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePullResponse::decode(bytes))
            })),
        ),
        sample(
            "negotiate_pull_response",
            NegotiatePullResponse {
                head,
                counter: 2,
                statement,
                missing: Vec::new(),
                max_batch_bytes: 8 << 20,
                max_batch_objects: 512,
                compression: None,
                transfer_id,
                ref_digest,
                expiry: 1_791_195_000,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(NegotiatePullResponse::decode(bytes))
            })),
        ),
        sample(
            "fetch_objects_request",
            FetchObjectsRequest {
                digests: missing.clone(),
                accept_compression: Some("deflate".into()),
                transfer_id,
            }
            .encode()
            .expect("it encodes"),
            &["fetch_objects_request.accept_compression"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(FetchObjectsRequest::decode(bytes))
            })),
        ),
        sample(
            "fetch_objects_request",
            FetchObjectsRequest {
                digests: missing,
                accept_compression: None,
                transfer_id,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(FetchObjectsRequest::decode(bytes))
            })),
        ),
        sample(
            "fetch_objects_response",
            FetchObjectsResponse {
                objects: vec![object.clone()],
                compression: Some("deflate".into()),
                expiry: 1_791_195_000,
            }
            .encode()
            .expect("it encodes"),
            &["fetch_objects_response.compression"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(FetchObjectsResponse::decode(bytes))
            })),
        ),
        sample(
            "fetch_objects_response",
            FetchObjectsResponse {
                objects: vec![object],
                compression: None,
                expiry: 1_791_195_000,
            }
            .encode()
            .expect("it encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(FetchObjectsResponse::decode(bytes))
            })),
        ),
    ]
}

fn samples(file: &str) -> Vec<Sample> {
    match file {
        "head-statement.json" => head_statement_samples(),
        "kdf.json" => kdf_samples(),
        "key-set.json" => key_set_samples(),
        "manifest.json" => manifest_samples(),
        "notp.json" => notp_samples(),
        "objects.json" => objects_samples(),
        "sealed-key.json" => sealed_key_samples(),
        "authority.json" => authority_samples(),
        "layout.json" => layout_samples(),
        "journal.json" => journal_samples(),
        "audit.json" => audit_samples(),
        "operation-plan.json" => operation_plan_samples(),
        "mutation.json" => mutation_samples(),
        "identity.json" => identity_samples(),
        "restore.json" => restore_samples(),
        "registration.json" => registration_samples(),
        "drain-receipt.json" => drain_receipt_samples(),
        "ledger-export.json" => ledger_export_samples(),
        "session.json" => session_samples(),
        "stream.json" => stream_samples(),
        "keys.json" => keys_samples(),
        "keys-bundle.json" => keys_bundle_samples(),
        "membership.json" => membership_samples(),
        "inventory.json" => inventory_samples(),
        other => panic!("{other} has no samples: wire it into `samples`"),
    }
}

fn audit_samples() -> Vec<Sample> {
    use permguard_host::audit::checkpoint::{Anchor, Checkpoint};
    use permguard_host::audit::record::{AuditRecord, FactValue, TrailMeta, genesis};
    use permguard_host::audit::ship;
    use permguard_objects::digest::Digest;

    let full = AuditRecord {
        trail: "security:host".to_owned(),
        seq: 4,
        operation_id: Some([7; 16]),
        phase: Some("applied".to_owned()),
        host_id: HOST_ID,
        boot_id: *ZONE_ID.as_bytes(),
        plane_id: Some([0x0A; 16]),
        component: "host".to_owned(),
        action: "host.grant.issued".to_owned(),
        principal: "v1:2dbdd0064034d27f36f3e44f4e8466b2".to_owned(),
        issuer: Some("https://ap.acme.com:8443".to_owned()),
        resource: "host".to_owned(),
        target: Some("grant/0198f4cc".to_owned()),
        outcome: "ok".to_owned(),
        facts: std::collections::BTreeMap::from([
            ("count".to_owned(), FactValue::Uint(3)),
            ("forced".to_owned(), FactValue::Bool(false)),
            ("reason".to_owned(), FactValue::Text("quota".to_owned())),
        ]),
        build: "9.9.9".to_owned(),
        config_revision: Digest::compute(b"settings"),
        at: 1_800_000_000,
        monotonic_offset: 1_500,
        previous: genesis(),
        audit_plane: Some(
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default".to_owned(),
        ),
        key: Some(permguard_host::audit::record::RecordKey {
            purpose: "host.operations".to_owned(),
            epoch: 3,
        }),
    };
    let simple = AuditRecord {
        operation_id: None,
        phase: None,
        issuer: None,
        target: None,
        plane_id: None,
        audit_plane: None,
        key: None,
        facts: std::collections::BTreeMap::new(),
        ..full.clone()
    };
    let records = || -> Option<Decoder> {
        Some(Box::new(|bytes: &[u8]| verdict(AuditRecord::decode(bytes))))
    };
    vec![
        sample(
            "audit_record",
            full.encode().expect("encodes"),
            &[
                "audit_record.operation_id",
                "audit_record.phase",
                "audit_record.issuer",
                "audit_record.target",
                "audit_record.plane_id",
                "audit_record.audit_plane",
                "audit_record.key_purpose",
                "audit_record.key_epoch",
            ],
            records(),
        ),
        sample(
            "audit_record",
            simple.encode().expect("encodes"),
            &[],
            records(),
        ),
        sample(
            "trail_meta",
            TrailMeta {
                class: "security".to_owned(),
                resource: "plane/control/tenant/platform/profile/native/zone/z1".to_owned(),
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(TrailMeta::decode(bytes)))),
        ),
        sample(
            "checkpoint",
            Checkpoint {
                trail: "security:host".to_owned(),
                period: "2027-01-15".to_owned(),
                first_seq: 0,
                last_seq: 4,
                head_digest: Digest::compute(b"head"),
                previous_checkpoint: genesis(),
                host_id: HOST_ID,
                key_set_epoch: 1,
                created_at: 1_800_086_400,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Checkpoint::decode(bytes)))),
        ),
        sample(
            "anchor",
            Anchor {
                trail: "access:plane/data".to_owned(),
                low_watermark: 5,
                through: "2027-01-15".to_owned(),
                checkpoint: Digest::compute(b"seal"),
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Anchor::decode(bytes)))),
        ),
        // WP-19: `audit.ship`, the Host's side.
        sample(
            "audit_ship",
            ship::Batch {
                audit_plane: Some(audit_plane()),
                trail: "security:plane/control/tenant/platform/profile/native/zone/z1".to_owned(),
                host_id: HOST_ID,
                plane_id: Some([0x0A; 16]),
                tenant: "platform".to_owned(),
                zone: Some("z1".to_owned()),
                records: vec![full.encode().expect("encodes")],
                seals: vec![vec![0x84, 1]],
                anchor: Some(vec![0xa4, 3]),
                handover: Some(full.encode().expect("encodes")),
            }
            .encode()
            .expect("encodes"),
            &[
                "audit_ship.plane_id",
                "audit_ship.zone",
                "audit_ship.anchor",
                "audit_ship.handover",
            ],
            Some(Box::new(|bytes: &[u8]| verdict(ship::Batch::decode(bytes)))),
        ),
        sample(
            "audit_ship",
            ship::Batch {
                audit_plane: Some(audit_plane()),
                trail: "operations:host".to_owned(),
                host_id: HOST_ID,
                plane_id: None,
                tenant: "platform".to_owned(),
                zone: None,
                records: Vec::new(),
                seals: Vec::new(),
                anchor: None,
                handover: None,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(ship::Batch::decode(bytes)))),
        ),
        sample(
            "audit_ship_ack",
            ship::Ack {
                audit_plane: audit_plane(),
                trail: "operations:host".to_owned(),
                through: Some(4),
                seal: Some([7; 32]),
                received_at: 1_800_086_400,
            }
            .encode()
            .expect("encodes"),
            &["audit_ship_ack.through", "audit_ship_ack.seal"],
            Some(Box::new(|bytes: &[u8]| verdict(ship::Ack::decode(bytes)))),
        ),
        sample(
            "audit_ship_ack",
            ship::Ack {
                audit_plane: audit_plane(),
                trail: "operations:host".to_owned(),
                through: None,
                seal: None,
                received_at: 1_800_086_400,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(ship::Ack::decode(bytes)))),
        ),
        sample(
            "audit_ship_heartbeat",
            ship::Heartbeat {
                audit_plane: audit_plane(),
                host_id: HOST_ID,
                boot_id: [0xb1; 16],
                generation: permguard_host::registration::record::Generation::Claim(4),
                trails: vec![
                    ship::TrailHead {
                        trail: "operations:host".to_owned(),
                        plane_id: None,
                        last_seq: Some(4),
                        last_record: Some([8; 32]),
                        checkpoint: Some([7; 32]),
                        unreadable: false,
                    },
                    ship::TrailHead {
                        trail: "security:plane/data".to_owned(),
                        plane_id: Some([0x0A; 16]),
                        last_seq: None,
                        last_record: None,
                        checkpoint: None,
                        unreadable: true,
                    },
                ],
                audit_rollback: vec![
                    ship::RolledBack {
                        trail: "operations:host".to_owned(),
                        plane_id: None,
                        acknowledged: None,
                        kept: None,
                    },
                    ship::RolledBack {
                        trail: "security:plane/data".to_owned(),
                        plane_id: Some([0x0A; 16]),
                        acknowledged: Some(9),
                        kept: Some(3),
                    },
                ],
                stopping: true,
                restored_at: Some(1_800_000_000),
            }
            .encode()
            .expect("encodes"),
            &[
                "audit_ship_heartbeat.claim_generation",
                "audit_ship_heartbeat.audit_rollback",
                "audit_ship_heartbeat.stopping",
                "audit_ship_heartbeat.restored_at",
                "audit_ship_heartbeat_trail.plane_id",
                "audit_ship_heartbeat_trail.last_seq",
                "audit_ship_heartbeat_trail.last_record",
                "audit_ship_heartbeat_trail.checkpoint",
                "audit_ship_heartbeat_trail.unreadable",
                "audit_ship_rollback.plane_id",
                "audit_ship_rollback.acknowledged",
                "audit_ship_rollback.kept",
            ],
            Some(Box::new(|bytes: &[u8]| {
                verdict(ship::Heartbeat::decode(bytes))
            })),
        ),
        sample(
            "audit_ship_heartbeat",
            ship::Heartbeat {
                audit_plane: audit_plane(),
                host_id: HOST_ID,
                boot_id: [0xb1; 16],
                generation: permguard_host::registration::record::Generation::Lease(9),
                trails: Vec::new(),
                audit_rollback: Vec::new(),
                stopping: false,
                restored_at: None,
            }
            .encode()
            .expect("encodes"),
            &["audit_ship_heartbeat.lease_generation"],
            Some(Box::new(|bytes: &[u8]| {
                verdict(ship::Heartbeat::decode(bytes))
            })),
        ),
        sample(
            "audit_ship_heartbeat_ack",
            ship::HeartbeatAck {
                audit_plane: audit_plane(),
                host_id: HOST_ID,
                received_at: 1_800_086_400,
                kept: Vec::new(),
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| {
                verdict(ship::HeartbeatAck::decode(bytes))
            })),
        ),
        sample(
            "audit_ship_heartbeat_ack",
            ship::HeartbeatAck {
                audit_plane: audit_plane(),
                host_id: HOST_ID,
                received_at: 1_800_086_400,
                kept: vec![
                    ship::TrailKept {
                        trail: "operations:host".to_owned(),
                        plane_id: None,
                        through: Some(4),
                    },
                    ship::TrailKept {
                        trail: "security:plane/data".to_owned(),
                        plane_id: Some([0x0A; 16]),
                        through: None,
                    },
                ],
            }
            .encode()
            .expect("encodes"),
            &[
                "audit_ship_heartbeat_ack.kept",
                "audit_ship_heartbeat_kept.plane_id",
                "audit_ship_heartbeat_kept.through",
            ],
            Some(Box::new(|bytes: &[u8]| {
                verdict(ship::HeartbeatAck::decode(bytes))
            })),
        ),
        sample(
            "audit_shipped",
            ship::Shipped(std::collections::BTreeMap::from([
                (
                    (ship::Shipper::Host, "operations:host".to_owned()),
                    ship::Acked {
                        audit_plane: audit_plane(),
                        through: Some(4),
                        seal: Some(("2027-01-15.4.cose".to_owned(), [8; 32])),
                    },
                ),
                (
                    (
                        ship::Shipper::Space([0x0A; 16]),
                        "security:plane/control".to_owned(),
                    ),
                    ship::Acked {
                        audit_plane: audit_plane(),
                        through: None,
                        seal: None,
                    },
                ),
            ]))
            .encode()
            .expect("encodes"),
            &[
                "audit_shipped_trail.plane_id",
                "audit_shipped_trail.through",
                "audit_shipped_trail.seal",
                "audit_shipped_trail.seal_digest",
            ],
            Some(Box::new(|bytes: &[u8]| {
                verdict(ship::Shipped::decode(bytes))
            })),
        ),
    ]
}

fn operation_plan_samples() -> Vec<Sample> {
    use permguard_host::operations::plan::{
        Approval, KEYS_REVOKE, PlanReceipt, plan_body, plan_digest,
    };

    let parameters = [("reason", "drill"), ("compromised_at", "1800000000")];
    let digest = plan_digest(KEYS_REVOKE, "host.operations:kid", 3, &parameters);
    vec![
        sample(
            "plan_receipt",
            PlanReceipt {
                plan_id: SCOPE_ID,
                operation: KEYS_REVOKE.to_owned(),
                target: "host.operations:kid".to_owned(),
                revision: 3,
                principal: "spiffe://acme/operators/root".to_owned(),
                plan_digest: digest.clone(),
                expires: 1_800_086_400,
                nonce: *ZONE_ID.as_bytes(),
                approvals_required: 1,
                host_id: HOST_ID,
                created_at: 1_800_000_000,
                issuer: Some("https://ap.acme.com:8443".to_owned()),
            }
            .encode()
            .expect("encodes"),
            &["plan_receipt.issuer"],
            Some(Box::new(|bytes: &[u8]| verdict(PlanReceipt::decode(bytes)))),
        ),
        sample(
            "plan_receipt",
            PlanReceipt {
                plan_id: SCOPE_ID,
                operation: KEYS_REVOKE.to_owned(),
                target: "host.operations:kid".to_owned(),
                revision: 3,
                principal: "spiffe://acme/operators/root".to_owned(),
                plan_digest: digest.clone(),
                expires: 1_800_086_400,
                nonce: *ZONE_ID.as_bytes(),
                approvals_required: 1,
                host_id: HOST_ID,
                created_at: 1_800_000_000,
                issuer: None,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(PlanReceipt::decode(bytes)))),
        ),
        sample(
            "plan_approval",
            Approval {
                plan_digest: digest.clone(),
                principal: "spiffe://acme/operators/second".to_owned(),
                approved_at: 1_800_000_100,
                host_id: HOST_ID,
                issuer: Some("https://ap.acme.com:8443".to_owned()),
            }
            .encode()
            .expect("encodes"),
            &["plan_approval.issuer"],
            Some(Box::new(|bytes: &[u8]| verdict(Approval::decode(bytes)))),
        ),
        sample(
            "plan_approval",
            Approval {
                plan_digest: digest,
                principal: "spiffe://acme/operators/second".to_owned(),
                approved_at: 1_800_000_100,
                host_id: HOST_ID,
                issuer: None,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Approval::decode(bytes)))),
        ),
        sample(
            "plan_body",
            plan_body(KEYS_REVOKE, "host.operations:kid", 3, &parameters),
            &[],
            None,
        ),
    ]
}

fn journal_samples() -> Vec<Sample> {
    use permguard_host_core::storage::journal::{decode_base, encode_base};

    vec![sample(
        "base",
        encode_base(4, 2).expect("BASE encodes"),
        &[],
        Some(Box::new(|bytes: &[u8]| verdict(decode_base(bytes)))),
    )]
}

fn layout_samples() -> Vec<Sample> {
    use permguard_host_core::storage::layout::LayoutManifest;

    let manifest = LayoutManifest {
        subsystem: "keys-host-operations".to_owned(),
        version: 2,
        declared_at: 1_800_000_000,
    };
    vec![sample(
        "layout_manifest",
        manifest.encode().expect("encodes"),
        &[],
        Some(Box::new(|bytes: &[u8]| {
            verdict(LayoutManifest::decode(bytes))
        })),
    )]
}

// ---------------------------------------------------------------------------------------------
// The checks.

/// Every sample of `file` decodes to exactly the registered labels and types, every map and tuple
/// of the registry is exercised, and every optional field is seen both set and left out.
fn assert_samples_match(file: &str) {
    let registry = registry(file);
    let roots = roots(&registry);
    let mut walk = Walk::new(file, &registry);
    for sample in samples(file) {
        assert!(
            roots.contains(&sample.root),
            "{file}: `{}` is not a root",
            sample.root
        );
        let value = cbor::decode_canonical(&sample.bytes)
            .unwrap_or_else(|error| panic!("{file}: `{}` is not canonical: {error}", sample.root));
        walk.sample_optional.clear();
        walk.check(&root_type(&registry, sample.root), &value, sample.root);
        let expected: BTreeSet<String> = sample.optional.iter().map(|&id| id.to_owned()).collect();
        assert_eq!(
            walk.sample_optional, expected,
            "{file}: `{}` sets exactly the optional fields it was built with",
            sample.root
        );
    }

    let registered_maps: BTreeSet<String> = registry["maps"]
        .as_object()
        .expect("`maps` is an object")
        .keys()
        .cloned()
        .collect();
    let registered_arrays: BTreeSet<String> = registry["arrays"]
        .as_object()
        .expect("`arrays` is an object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(walk.maps, registered_maps, "{file}: every map is exercised");
    assert_eq!(
        walk.arrays, registered_arrays,
        "{file}: every tuple is exercised"
    );
    let optional: BTreeSet<String> = registry["maps"]
        .as_object()
        .expect("`maps` is an object")
        .iter()
        .flat_map(|(name, map)| {
            fields(map)
                .iter()
                .filter(|field| field["occurs"] == "optional")
                .map(move |field| format!("{name}.{}", text_of(field, "name")))
        })
        .collect();
    assert_eq!(
        walk.present, optional,
        "{file}: every optional field is set by some sample"
    );
    assert_eq!(
        walk.absent, optional,
        "{file}: every optional field is left out by some sample"
    );
}

/// Every closed map of every sample with a public decoder, given one unknown label, is refused;
/// so is every tuple given one trailing element.
fn assert_unknown_labels_refused(file: &str) {
    let registry = registry(file);
    let mut accepted = Vec::new();
    let mut misattributed = Vec::new();
    let mut checked = 0usize;
    for sample in samples(file) {
        let Some(decoder) = &sample.decoder else {
            continue;
        };
        if let Err(error) = decoder(&sample.bytes) {
            panic!(
                "{file}: the unaltered `{}` must decode first: {error}",
                sample.root
            );
        }
        let value = cbor::decode_canonical(&sample.bytes).expect("a sample is canonical");
        for (path, mutated) in mutations(
            &registry,
            &root_type(&registry, sample.root),
            &value,
            sample.root,
        ) {
            let bytes = cbor::encode(&mutated).expect("a mutated value encodes");
            checked += 1;
            match decoder(&bytes) {
                Ok(()) => accepted.push(path),
                // The mutation is re-encoded canonically and a signed envelope is re-signed, so a
                // refusal for canonicality or a signature would be a refusal for the wrong reason:
                // the test would pass without the decoder ever looking at the label.
                Err(error) => {
                    let lowered = error.to_lowercase();
                    if lowered.contains("canonical") || lowered.contains("signature") {
                        misattributed.push(format!("{path}: {error}"));
                    }
                }
            }
        }
    }
    assert!(checked > 0, "{file}: no negative vector was checked");
    assert!(
        misattributed.is_empty(),
        "{file}: refused for another reason than the unknown label: {misattributed:#?}"
    );
    assert!(
        accepted.is_empty(),
        "{file}: the decoder accepted an unknown label at: {accepted:#?}"
    );
}

#[test]
fn test_every_registry_file_is_wired_into_this_test() {
    let directory = permguard_conformance::contracts::root().join("cbor");
    let on_disk: BTreeSet<String> = std::fs::read_dir(&directory)
        .unwrap_or_else(|error| panic!("{}: {error}", directory.display()))
        .map(|entry| {
            entry
                .expect("a directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".json"))
        .collect();
    let wired: BTreeSet<String> = REGISTRIES.iter().map(|&name| name.to_owned()).collect();
    assert_eq!(
        on_disk, wired,
        "every registry under contracts/cbor/ is listed in REGISTRIES"
    );
}

/// The registry's own shape: known members, the one encoding, unique labels of the declared key
/// type, consecutive tuple positions, types that resolve, and nothing unreachable from a root.
#[test]
fn test_every_registry_is_well_formed() {
    for file in REGISTRIES {
        let registry = registry(file);
        let members: BTreeSet<&str> = registry
            .as_object()
            .expect("a registry is an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            BTreeSet::from([
                "artifact",
                "authority",
                "encoding",
                "maps",
                "arrays",
                "root"
            ]),
            "{file}: exactly the registry members"
        );
        assert!(!text_of(&registry, "artifact").is_empty(), "{file}");
        assert!(!text_of(&registry, "authority").is_empty(), "{file}");
        assert_eq!(text_of(&registry, "encoding"), ENCODING, "{file}");

        let maps = registry["maps"].as_object().expect("`maps` is an object");
        let arrays = registry["arrays"]
            .as_object()
            .expect("`arrays` is an object");
        let mut types = Vec::new();
        for (name, map) in maps {
            let keys = text_of(map, "keys");
            assert!(
                keys == "int" || keys == "text",
                "{file}: `{name}` keys are int or text"
            );
            let mut labels = BTreeSet::new();
            let mut names = BTreeSet::new();
            for field in fields(map) {
                let field_members: BTreeSet<&str> = field
                    .as_object()
                    .expect("a field is an object")
                    .keys()
                    .map(String::as_str)
                    .collect();
                assert!(
                    field_members.is_subset(&BTreeSet::from([
                        "label",
                        "name",
                        "type",
                        "occurs",
                        "note",
                        "grpc_field",
                        "grpc_note",
                    ])) && ["label", "name", "type", "occurs"]
                        .iter()
                        .all(|member| field_members.contains(member)),
                    "{file}: `{name}` field members: {field}"
                );
                let label = &field["label"];
                match keys {
                    "int" => assert!(
                        label.as_i64().is_some_and(|label| label != UNKNOWN_INT),
                        "{file}: `{name}` labels are integers other than {UNKNOWN_INT}"
                    ),
                    _ => assert!(
                        label.as_str().is_some_and(|label| label != UNKNOWN_TEXT),
                        "{file}: `{name}` labels are text other than `{UNKNOWN_TEXT}`"
                    ),
                }
                assert!(
                    labels.insert(label.to_string()),
                    "{file}: `{name}` repeats {label}"
                );
                assert!(
                    names.insert(text_of(field, "name")),
                    "{file}: `{name}` repeats a field name"
                );
                assert!(
                    matches!(text_of(field, "occurs"), "required" | "optional"),
                    "{file}: `{name}` occurs is required or optional"
                );
                types.push(text_of(field, "type").to_owned());
            }
        }
        for (name, positions) in arrays {
            let positions = positions.as_array().expect("a tuple is an array");
            assert!(!positions.is_empty(), "{file}: `{name}` has positions");
            for (index, position) in positions.iter().enumerate() {
                assert_eq!(
                    position["position"].as_u64(),
                    Some(index as u64),
                    "{file}: `{name}` positions are consecutive from 0"
                );
                types.push(text_of(position, "type").to_owned());
            }
        }

        // Every type resolves, and every map and tuple is reached from a root.
        let mut reached = BTreeSet::new();
        let mut pending: Vec<String> = roots(&registry)
            .into_iter()
            .map(|root| root_type(&registry, root))
            .collect();
        for ty in &types {
            assert_type_resolves(file, &registry, ty);
        }
        while let Some(ty) = pending.pop() {
            assert_type_resolves(file, &registry, &ty);
            let mut inner = ty.as_str();
            loop {
                if let Some(rest) = inner.strip_prefix("cbor:") {
                    inner = rest;
                } else if let Some(rest) = generic(inner, "array<") {
                    inner = rest;
                } else if let Some(rest) = generic(inner, "map<text,") {
                    inner = rest;
                } else {
                    break;
                }
            }
            if let Some(name) = inner.strip_prefix("map:")
                && reached.insert(format!("map:{name}"))
            {
                pending.extend(
                    fields(&maps[name])
                        .iter()
                        .map(|f| text_of(f, "type").to_owned()),
                );
            } else if let Some(name) = inner.strip_prefix("array:")
                && reached.insert(format!("array:{name}"))
            {
                pending.extend(
                    arrays[name]
                        .as_array()
                        .expect("a tuple")
                        .iter()
                        .map(|p| text_of(p, "type").to_owned()),
                );
            }
        }
        let registered: BTreeSet<String> = maps
            .keys()
            .map(|name| format!("map:{name}"))
            .chain(arrays.keys().map(|name| format!("array:{name}")))
            .collect();
        assert_eq!(
            reached, registered,
            "{file}: every map and tuple is reached from a root"
        );
    }
}

fn assert_type_resolves(file: &str, registry: &Json, ty: &str) {
    match ty {
        "uint" | "int" | "text" | "bytes" | "bool" | "digest" | "scalar" => {}
        _ => {
            if let Some(constant) = ty.strip_prefix("const:") {
                let constant: Json = serde_json::from_str(constant)
                    .unwrap_or_else(|_| panic!("{file}: `{ty}` is not a JSON constant"));
                assert!(
                    constant.is_string() || constant.is_i64() || constant.is_boolean(),
                    "{file}: `{ty}` is a text, integer or boolean constant"
                );
            } else if let Some(name) = ty.strip_prefix("map:") {
                assert!(
                    registry["maps"].get(name).is_some(),
                    "{file}: `{ty}` names no map"
                );
            } else if let Some(name) = ty.strip_prefix("array:") {
                assert!(
                    registry["arrays"].get(name).is_some(),
                    "{file}: `{ty}` names no tuple"
                );
            } else if let Some(inner) = ty
                .strip_prefix("cbor:")
                .or_else(|| generic(ty, "array<"))
                .or_else(|| generic(ty, "map<text,"))
            {
                assert_type_resolves(file, registry, inner);
            } else {
                panic!("{file}: `{ty}` is not a registry type");
            }
        }
    }
}

#[test]
fn test_authority_records_match_their_registry() {
    assert_samples_match("authority.json");
}

#[test]
fn test_authority_records_refuse_unknown_labels() {
    assert_unknown_labels_refused("authority.json");
}

#[test]
fn test_identity_records_match_their_registry() {
    assert_samples_match("identity.json");
}

#[test]
fn test_identity_records_refuse_unknown_labels() {
    assert_unknown_labels_refused("identity.json");
}

#[test]
fn test_key_ring_records_match_their_registry() {
    assert_samples_match("keys.json");
}

#[test]
fn test_key_ring_records_refuse_unknown_labels() {
    assert_unknown_labels_refused("keys.json");
}

#[test]
fn test_membership_records_match_their_registry() {
    assert_samples_match("membership.json");
}

#[test]
fn test_membership_records_refuse_unknown_labels() {
    assert_unknown_labels_refused("membership.json");
}

#[test]
fn test_session_messages_match_their_registry() {
    assert_samples_match("session.json");
}

#[test]
fn test_session_messages_refuse_unknown_labels() {
    assert_unknown_labels_refused("session.json");
}

#[test]
fn test_mutation_entries_match_their_registry() {
    assert_samples_match("mutation.json");
}

#[test]
fn test_mutation_entries_refuse_unknown_labels() {
    assert_unknown_labels_refused("mutation.json");
}

#[test]
fn test_audit_records_match_their_registry() {
    assert_samples_match("audit.json");
}

#[test]
fn test_audit_records_refuse_unknown_labels() {
    assert_unknown_labels_refused("audit.json");
}

#[test]
fn test_operation_plan_records_match_their_registry() {
    assert_samples_match("operation-plan.json");
}

#[test]
fn test_operation_plan_records_refuse_unknown_labels() {
    assert_unknown_labels_refused("operation-plan.json");
}

#[test]
fn test_journal_base_matches_its_registry() {
    assert_samples_match("journal.json");
}

#[test]
fn test_journal_base_refuses_unknown_labels() {
    assert_unknown_labels_refused("journal.json");
}

#[test]
fn test_layout_records_match_their_registry() {
    assert_samples_match("layout.json");
}

#[test]
fn test_layout_records_refuse_unknown_labels() {
    assert_unknown_labels_refused("layout.json");
}

#[test]
fn test_head_statement_matches_its_registry() {
    assert_samples_match("head-statement.json");
}

#[test]
fn test_head_statement_refuses_unknown_labels() {
    assert_unknown_labels_refused("head-statement.json");
}

#[test]
fn test_kdf_tuples_match_their_registry() {
    assert_samples_match("kdf.json");
}

#[test]
fn test_kdf_tuples_refuse_a_trailing_element() {
    assert_unknown_labels_refused("kdf.json");
}

#[test]
fn test_key_set_matches_its_registry() {
    assert_samples_match("key-set.json");
}

#[test]
fn test_key_set_refuses_unknown_labels() {
    assert_unknown_labels_refused("key-set.json");
}

#[test]
fn test_manifest_matches_its_registry() {
    assert_samples_match("manifest.json");
}

#[test]
fn test_manifest_refuses_unknown_labels() {
    assert_unknown_labels_refused("manifest.json");
}

#[test]
fn test_notp_messages_match_their_registry() {
    assert_samples_match("notp.json");
}

#[test]
fn test_notp_messages_refuse_unknown_labels() {
    assert_unknown_labels_refused("notp.json");
}

#[test]
fn test_objects_match_their_registry() {
    assert_samples_match("objects.json");
}

#[test]
fn test_objects_refuse_unknown_labels() {
    assert_unknown_labels_refused("objects.json");
}

#[test]
fn test_sealed_key_matches_its_registry() {
    assert_samples_match("sealed-key.json");
}

#[test]
fn test_sealed_key_refuses_unknown_labels() {
    assert_unknown_labels_refused("sealed-key.json");
}

/// A `zone.secrets` tuple: the zone's shared pseudonym key (WP-4.7).
fn zone_tuple() -> zone::Tuple {
    zone::Tuple {
        purpose: permguard_host::secrets::ZonePurpose::AuditPseudonym,
        zone: ZONE_ID,
        scope: ZONE_ID.uuid(),
        version: 1,
    }
}

/// A member record (iteration 02, WP-10.1).
fn member_record() -> MemberRecord {
    MemberRecord {
        member_id: HostId::from_bytes([
            0x01, 0x9a, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x6d,
        ]),
        name: "dp-eu-1".to_owned(),
        groups: vec!["eu".to_owned()],
    }
}

/// WP-23: the `inventory.report` a Host sends, its heartbeat and the Inventory Plane's answer.
fn inventory_samples() -> Vec<Sample> {
    use permguard_host::inventory::{
        Ack, Generation, Heartbeat, Membership, Report, SpaceReport, TenantServed, Usage,
    };

    let report = |generation: Generation, full: bool| {
        Report {
        host: "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
            .to_owned(),
        host_id: HOST_ID,
        boot_id: [0xb1; 16],
        generation,
        sequence: 118,
        issued_at: 1_797_096_425,
        peer: full.then(|| "https://h-01a26437.acme.internal:5445".to_owned()),
        spaces: vec![SpaceReport {
            plane_id: [0x02; 16],
            identifier: "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01".to_owned(),
            endpoint: full.then(|| "https://dp01.billing.acme.internal:7443".to_owned()),
            state: "ready".to_owned(),
            tenants: vec![TenantServed {
                tenant: "platform".to_owned(),
                zones: if full {
                    vec![ZoneId::parse("0198f2aa-0000-7000-8000-000000000010").expect("a zone's id")]
                } else {
                    Vec::new()
                },
                usage: Usage {
                    bytes: 18_874_368,
                    decisions: 41_250,
                    events: 3_120,
                },
            }],
            memberships: vec![Membership {
                with: "permguard://acme.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
                state: "active".to_owned(),
            }],
        }],
        platform: permguard_host::inventory::PlatformStanding {
            digest: "sha256:5b7e".to_owned(),
            changed: full.then(|| "a new Authority Plane is never followed".to_owned()),
            unreachable: full.then(|| "connection refused".to_owned()),
        },
    }
    };
    let heartbeat = |generation: Generation| Heartbeat {
        host_id: HOST_ID,
        boot_id: [0xb1; 16],
        generation,
        sequence: 119,
        digest: [7; 32],
    };
    vec![
        sample(
            "inventory_report",
            report(Generation::Claim(4), true)
                .encode()
                .expect("encodes"),
            &[
                "inventory_report.claim_generation",
                "inventory_report.peer",
                "inventory_space.endpoint",
                "inventory_tenant.zones",
                "inventory_platform.changed",
                "inventory_platform.unreachable",
            ],
            Some(Box::new(|bytes: &[u8]| verdict(Report::decode(bytes)))),
        ),
        sample(
            "inventory_report",
            report(Generation::Lease(9), false)
                .encode()
                .expect("encodes"),
            &["inventory_report.lease_generation"],
            Some(Box::new(|bytes: &[u8]| verdict(Report::decode(bytes)))),
        ),
        sample(
            "inventory_heartbeat",
            heartbeat(Generation::Claim(4)).encode().expect("encodes"),
            &["inventory_heartbeat.claim_generation"],
            Some(Box::new(|bytes: &[u8]| verdict(Heartbeat::decode(bytes)))),
        ),
        sample(
            "inventory_heartbeat",
            heartbeat(Generation::Lease(9)).encode().expect("encodes"),
            &["inventory_heartbeat.lease_generation"],
            Some(Box::new(|bytes: &[u8]| verdict(Heartbeat::decode(bytes)))),
        ),
        sample(
            "inventory_ack",
            Ack {
                inventory_plane:
                    "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default"
                        .to_owned(),
                host_id: HOST_ID,
                sequence: 119,
                digest: [7; 32],
                received_at: 1_797_096_426,
            }
            .encode()
            .expect("encodes"),
            &[],
            Some(Box::new(|bytes: &[u8]| verdict(Ack::decode(bytes)))),
        ),
    ]
}
