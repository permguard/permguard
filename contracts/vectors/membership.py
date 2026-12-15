# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/membership.json (WP-4.1).

Computes the membership records from the owner decisions of 2026-10-09, 2026-10-10 and
2026-10-11 (the label tables in status.md) with Python's standard library and `cryptography`, never by calling the Rust codecs, so
the Rust tests compare two implementations. The coordinator's `host.operations` key is the RFC 8032
section 7.1 test 2 key, its identity the test 1 key; the member's identity is the test 3 key and
its data.attest key the test 1024 key.
Ed25519 is deterministic, so every byte is fixed.
"""
import base64, hashlib, json, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def key(seed_hex):
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

SEED_COORDINATOR = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
SEED_OPERATIONS = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
SEED_MEMBER = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
SEED_MEMBER_RING = "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5"
_, COORDINATOR_PUB = key(SEED_COORDINATOR)
_, MEMBER_RING_PUB = key(SEED_MEMBER_RING)
OPERATIONS, OPERATIONS_PUB = key(SEED_OPERATIONS)
_, MEMBER_PUB = key(SEED_MEMBER)

def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 2 ** 32: return bytes([major << 5 | 26]) + struct.pack(">I", n)
    return bytes([major << 5 | 27]) + struct.pack(">Q", n)

def cbor(v):
    # RFC 8949 core deterministic encoding, for the types these records use.
    if isinstance(v, bool): return b"\xf5" if v else b"\xf4"
    if isinstance(v, int): return head(0, v) if v >= 0 else head(1, -1 - v)
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, str): b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((cbor(k), cbor(x)) for k, x in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(v)

def b64url(data): return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def digest(domain, data): return "sha256:" + hashlib.sha256(domain + data).hexdigest()

def fingerprint(pub): return "sha256:" + hashlib.sha256(pub).hexdigest()

def sign1(signer, content_type, kid, payload):
    # COSE_Sign1, protected {1 alg EdDSA, 3 content type, 4 kid}, empty unprotected, no AAD.
    protected = cbor({1: -8, 3: content_type, 4: kid})
    signature = signer.sign(cbor(["Signature1", protected, b"", payload]))
    return cbor([protected, {}, payload, signature])

def uuid_v7(byte):
    # A UUIDv7 (RFC 9562): 48 bits of Unix milliseconds, version 7, the variant, ten equal bytes.
    h = bytearray((1_800_000_000_000).to_bytes(8, "big")[2:] + bytes([byte]) * 10)
    h[6] = (h[6] & 0x0F) | 0x70
    h[8] = (h[8] & 0x3F) | 0x80
    return bytes(h)

COORDINATOR, MEMBER = uuid_v7(0x11), uuid_v7(0x22)
INVITE_ID, MEMBERSHIP_ID = uuid_v7(0x33), uuid_v7(0x44)
AT = 1_800_000_000
TOKEN = bytes(range(32))
# The invitation's key pair, derived from its token: the coordinator keeps only the public key.
TOKEN_KEY, TOKEN_PUB = key(hashlib.sha256(b"permguard.membership.token-key.v1\n" + TOKEN).hexdigest())
EXPORTER = bytes([0xE1]) * 32

# The membership's parties: a space each, by its identifier and plane id, on its Host.
CONTROL_PLANE = "permguard://acme.com/global/eu-west-1/control-plane/billing"
DATA_PLANE = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
COORDINATOR_PLANE, MEMBER_PLANE = uuid_v7(0x55), uuid_v7(0x66)
coordinator_ref = {1: COORDINATOR, 2: 1, 3: fingerprint(COORDINATOR_PUB), 4: CONTROL_PLANE,
                   5: COORDINATOR_PLANE}
member_ref = {1: MEMBER, 2: 1, 3: fingerprint(MEMBER_PUB), 4: DATA_PLANE, 5: MEMBER_PLANE}
limits = {1: 1_048_576, 2: 4, 3: 600, 4: 1000, 5: 2_592_000}
task = {1: "decisions", 2: "decisions.ship", 3: "member", 4: "coordinator", 5: "plane/data/*",
        6: ["decision"], 7: True, 8: limits, 9: [], 10: 1}
# The member's registered contracts (WP-4.4): the provider of decisions.ship, version 1.
capabilities = [{1: "decisions.ship", 2: 1, 3: "provider"}]
lease_policy = {1: 3600, 2: 86_400, 3: 30, 4: 2_592_000, 5: 7_776_000}

invitation = cbor({1: INVITE_ID, 2: TOKEN_PUB, 3: "plane/data/*", 4: [task], 5: AT + 86_400,
                   6: fingerprint(MEMBER_PUB), 8: 1, 9: AT, 10: "spiffe://acme/operators/root"})

# The token proof: the token key's Ed25519 signature over the domain, both Host ids and the
# connection's exporter.
token_proof = TOKEN_KEY.sign(b"permguard.membership.enroll.v1\n" + COORDINATOR + MEMBER + EXPORTER)

# The ring statement the member presents: its data.attest set, one key, and the binding its
# identity signs (keys.py's shape).
RING = "0198f2aa-0000-7000-8000-000000000002.data.attest"
SUITE = "pg-ed25519-sha256-v1"
def thumbprint(pub):
    return b64url(hashlib.sha256(
        ('{"crv":"Ed25519","kty":"OKP","x":"%s"}' % b64url(pub)).encode()).digest())
ring_thumbprint = thumbprint(MEMBER_RING_PUB)
ring_kid = RING + ":" + ring_thumbprint
ring_jwk = json.dumps({"kid": ring_kid, "kty": "OKP", "crv": "Ed25519", "x": b64url(MEMBER_RING_PUB),
                       "alg": "EdDSA", "use": "sig"}, separators=(",", ":"))
ring_digest = hashlib.sha256(b"permguard.key-set.v1\n" + cbor(
    {"ring": RING, "epoch": 1, "algorithm": SUITE, "keys_by_thumbprint": [ring_thumbprint]})).digest()
_MEMBER_KEY, _ = key(SEED_MEMBER)
ring_binding = sign1(_MEMBER_KEY, "permguard.host.ring-binding.v1", b"1",
                     cbor({1: MEMBER, 2: RING, 3: 1, 4: ring_digest, 5: SUITE, 6: AT,
                           7: AT + 30 * 86400}))
ring_statement = {1: RING, 2: 1, 3: SUITE, 4: [ring_jwk], 5: ring_binding}

request = cbor({1: INVITE_ID, 2: token_proof, 3: "plane/data/*", 4: [task], 5: member_ref,
                6: [ring_statement], 7: capabilities, 8: "dp-eu-1", 9: ["eu"]})
# What the coordinator answers the enrollment: the pending membership and the party it records
# for itself, its Control Plane's space on the Host the session proved.
enroll_answer = cbor({1: MEMBERSHIP_ID, 2: "pending", 3: coordinator_ref})

# The genesis manifest and its successor, under the coordinator's operations key.
operations_kid = ("host.operations:" + thumbprint(OPERATIONS_PUB)).encode()
pin = {1: "member", 2: RING, 3: 1, 4: ring_digest, 5: ring_binding}
# The member record (iteration 02, WP-10.1): one per member Host, carried by each of its manifests.
MEMBER_ID = uuid_v7(0x6D)
member_record = {1: MEMBER_ID, 2: "dp-eu-1", 3: ["eu"]}

def manifest(epoch, status, previous):
    payload = {1: MEMBERSHIP_ID, 2: coordinator_ref, 3: member_ref, 4: "plane/data/*", 5: [task],
               6: "production", 9: [pin], 10: epoch, 11: lease_policy, 13: AT + epoch,
               14: AT + 365 * 86_400, 15: status, 16: member_record}
    if previous is not None:
        payload[12] = previous
    return cbor(payload)

genesis_payload = manifest(1, "active", None)
genesis = sign1(OPERATIONS, "permguard.membership.manifest.v1", operations_kid, genesis_payload)
genesis_digest = digest(b"permguard.membership.manifest.v1\n", genesis)
successor_payload = manifest(2, "suspended", genesis_digest)
successor = sign1(OPERATIONS, "permguard.membership.manifest.v1", operations_kid, successor_payload)

# The pending membership an enrollment creates.
pending = cbor({1: MEMBERSHIP_ID, 2: INVITE_ID, 3: coordinator_ref, 4: member_ref,
                5: "plane/data/*", 6: [task], 7: "production", 8: [ring_statement], 9: AT + 1,
                12: capabilities, 13: "dp-eu-1", 14: ["eu"]})

# Three journal entries, each carrying the record it concerns and chained to the one before; the
# first to the digest of an empty journal.
GENESIS_CHAIN = digest(b"permguard.membership.journal.v1\n", b"")
first = cbor({1: 1, 2: "invited", 3: INVITE_ID, 5: AT, 7: GENESIS_CHAIN, 8: invitation})
second = cbor({1: 2, 2: "enrolled", 3: MEMBERSHIP_ID, 5: AT + 1,
               7: digest(b"permguard.membership.journal.v1\n", first), 8: pending})
third = cbor({1: 3, 2: "manifest", 3: MEMBERSHIP_ID, 4: 1, 5: AT + 1, 6: bytes([0x55]) * 16,
              7: digest(b"permguard.membership.journal.v1\n", second), 8: genesis})

# Assurance appraisal (WP-4.2): the policy and its revision, an operator approval record, one
# piece of evidence, the claims, the result, the binding, the nonce, and a manifest carrying the
# binding at label 8.
POLICY = cbor({1: [["custody.encrypted", "declared"], ["custody.hsm", "attested"],
                   ["operations.dual_control", "operator-approved"]], 2: 2_592_000})
POLICY_REVISION = digest(b"permguard.membership.appraisal-policy.v1\n", POLICY)
OPERATOR = "spiffe://acme/operators/root"
assured_task = dict(task)
assured_task[9] = ["custody.encrypted", "custody.hsm", "operations.dual_control"]
APPROVED_AT, APPROVAL_EXPIRES = AT + 10, AT + 7 * 86_400
approval = cbor({1: MEMBERSHIP_ID, 2: "operations.dual_control", 3: OPERATOR, 4: ["decisions"],
                 5: "dual control witnessed under change ticket 42", 6: APPROVAL_EXPIRES,
                 7: APPROVED_AT})
approval_digest = digest(b"permguard.membership.operator-approval.v1\n", approval)
VERIFIER, EVIDENCE = "tpm-quote", bytes([0xEE]) * 64
evidence_digest = digest(b"permguard.membership.assurance-evidence.v1\n", cbor([VERIFIER, EVIDENCE]))
claims = [{1: "custody.encrypted", 2: "declared", 3: "production"},
          {1: "custody.hsm", 2: "attested", 3: VERIFIER, 4: evidence_digest},
          {1: "operations.dual_control", 2: "operator-approved", 3: OPERATOR, 4: approval_digest}]
result_digest = digest(b"permguard.membership.assurance-result.v1\n",
                       cbor({1: member_ref, 2: ["decisions"], 3: POLICY_REVISION, 4: claims}))
binding = {1: member_ref, 2: ["decisions"], 3: POLICY_REVISION, 4: claims, 5: result_digest,
           6: OPERATOR, 7: APPROVED_AT, 8: APPROVAL_EXPIRES, 9: "accepted"}
binding_bytes = cbor(binding)
binding_digest = digest(b"permguard.membership.assurance-binding.v1\n", binding_bytes)
# The nonce evidence is bound to: the coordinator, the membership and the state appraised (here
# the genesis manifest's digest).
assurance_nonce = hashlib.sha256(b"permguard.membership.assurance-nonce.v1\n" + COORDINATOR +
                                 MEMBERSHIP_ID + genesis_digest.encode()).digest()
# While pending, the state is plain SHA-256 of the pending record's bytes, as `sha256:` text.
pending_nonce = hashlib.sha256(b"permguard.membership.assurance-nonce.v1\n" + COORDINATOR +
                               MEMBERSHIP_ID +
                               ("sha256:" + hashlib.sha256(pending).hexdigest()).encode()).digest()
assured_payload = {1: MEMBERSHIP_ID, 2: coordinator_ref, 3: member_ref, 4: "plane/data/*",
                   5: [assured_task], 6: "production", 8: binding, 9: [pin], 10: 2,
                   11: lease_policy, 12: genesis_digest, 13: APPROVED_AT, 14: AT + 365 * 86_400,
                   15: "active", 16: member_record}
assured_payload = cbor(assured_payload)
assured = sign1(OPERATIONS, "permguard.membership.manifest.v1", operations_kid, assured_payload)

# Task sessions (WP-4.3): a lease request, the lease the coordinator signs under its operations
# key, bound to the connection by the digest of its exporter, the answer, one task message and its
# answer, and a journal entry holding the membership for review.
COORDINATOR_BOOT, MEMBER_BOOT = bytes([0xB0]) * 16, bytes([0xB1]) * 16
RESOURCE = "plane/data/tenant/application/profile/native/zone/z1"
lease_request = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 1, 4: RESOURCE, 5: MEMBER_BOOT})
channel = hashlib.sha256(b"permguard.membership.lease-channel.v1\n" + EXPORTER).digest()
lease_payload = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 1, 4: COORDINATOR, 5: MEMBER,
                      6: COORDINATOR_BOOT, 7: MEMBER_BOOT, 8: "plane/data/*", 9: RESOURCE,
                      10: limits, 11: AT + 20, 12: AT + 3620, 13: channel,
                      15: COORDINATOR_PLANE, 16: MEMBER_PLANE})
lease = sign1(OPERATIONS, "permguard.membership.lease.v1", operations_kid, lease_payload)
lease_answer = cbor({1: lease})
task_message = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 1, 4: "r-1", 5: b"hello"})
task_answer = cbor({1: "r-1", 2: b"echo:hello"})
# The same with every optional label: evidence in the request, the binding digest in the lease,
# the revised manifest beside it in the answer.
lease_request_evidence = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 1, 4: RESOURCE, 5: MEMBER_BOOT,
                               6: [[VERIFIER, EVIDENCE]]})
lease_bound_payload = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 2, 4: COORDINATOR, 5: MEMBER,
                            6: COORDINATOR_BOOT, 7: MEMBER_BOOT, 8: "plane/data/*", 9: RESOURCE,
                            10: limits, 11: AT + 20, 12: AT + 3620, 13: channel,
                            14: binding_digest, 15: COORDINATOR_PLANE, 16: MEMBER_PLANE})
lease_bound = sign1(OPERATIONS, "permguard.membership.lease.v1", operations_kid, lease_bound_payload)
lease_answer_revised = cbor({1: lease_bound, 2: assured})
held = cbor({1: 4, 2: "held", 3: MEMBERSHIP_ID, 4: 7, 5: AT + 30,
             7: digest(b"permguard.membership.journal.v1\n", third)})

# The task router (WP-4.4): a progress report with every optional label of a resource and one
# without, its message, the answer, the report as the coordinator keeps it, the last session, a
# watch request and an event with hints, and a replay entry.
CHECKPOINT = "sha256:" + hashlib.sha256(b"checkpoint 42").hexdigest()
progress = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 1, 4: MEMBER_BOOT, 5: 7, 6: AT + 40,
                 7: [{1: RESOURCE, 2: "serving", 3: "42", 4: CHECKPOINT, 5: AT + 39,
                      6: "the last round verified"},
                     {1: "plane/data/tenant/application/profile/native/zone/z2", 2: "stale"}]})
progress_message = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 1, 4: "progress-7", 5: progress,
                         6: "progress"})
progress_answer = cbor({1: 7, 2: AT + 41})
kept_progress = cbor({1: progress, 2: AT + 41})
last_session = cbor({1: AT + 20, 2: MEMBER_BOOT})
watch_request = cbor({1: [{1: "zone/z1/ledger/l1", 2: 3}, {1: "zone/z1/ledger/l2", 2: 9}]})
watch_event = cbor({1: [{1: "zone/z1/ledger/l1", 2: CHECKPOINT, 3: 4}]})
heartbeat = cbor({1: []})
# The message's digest is taken with the session's resource, so an answer over one resource is
# never served over another.
replay_entry = cbor({1: "decisions", 2: "r-1",
                     3: hashlib.sha256(task_message + RESOURCE.encode()).digest(),
                     4: task_answer, 5: 1030})

# The ring re-pin (WP-4.5): the member's data.attest moved to epoch 2 (the same key, a new set),
# its statement the body of a `repin` message; the manifest at epoch 2 pins it and keeps the set
# it replaced retiring; a cutover, an acknowledgement and a delivery.
ring_digest2 = hashlib.sha256(b"permguard.key-set.v1\n" + cbor(
    {"ring": RING, "epoch": 2, "algorithm": SUITE, "keys_by_thumbprint": [ring_thumbprint]})).digest()
ring_binding2 = sign1(_MEMBER_KEY, "permguard.host.ring-binding.v1", b"1",
                      cbor({1: MEMBER, 2: RING, 3: 2, 4: ring_digest2, 5: SUITE, 6: AT + 100,
                            7: AT + 100 + 30 * 86400}))
ring_statement2 = cbor({1: RING, 2: 2, 3: SUITE, 4: [ring_jwk], 5: ring_binding2})
repin_message = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 1, 4: f"repin-{RING}-2",
                      5: ring_statement2, 6: "repin"})
pin2 = {1: "member", 2: RING, 3: 2, 4: ring_digest2, 5: ring_binding2}
retiring_pin = dict(pin); retiring_pin[6] = True
repinned_payload = cbor({1: MEMBERSHIP_ID, 2: coordinator_ref, 3: member_ref, 4: "plane/data/*",
                         5: [task], 6: "production", 9: [pin2, retiring_pin], 10: 2,
                         11: lease_policy, 12: genesis_digest, 13: AT + 101,
                         14: AT + 101 + 365 * 86_400, 15: "active", 16: member_record})
repinned = sign1(OPERATIONS, "permguard.membership.manifest.v1", operations_kid, repinned_payload)
cutover = cbor({1: RING, 2: 2, 3: [{1: "permguard.decisions", 2: 41}, {1: "permguard.events", 2: 7}]})
cutover_message = cbor({1: MEMBERSHIP_ID, 2: "decisions", 3: 2, 4: f"cutover-{RING}-2",
                        5: cutover, 6: "cutover"})
acknowledgement = cbor({1: RING, 2: 2, 3: "permguard.decisions", 4: 40})
delivered = cbor({1: 2, 2: AT + 102})

out = {"comment": "Membership records (WP-4.1), assurance appraisal (WP-4.2), task sessions (WP-4.3), the task router (WP-4.4) and the ring re-pin (WP-4.5); see README.md and membership.py",
       "coordinator": {"host_id": COORDINATOR.hex(), "seed": SEED_COORDINATOR,
                       "public_key": COORDINATOR_PUB.hex(), "fingerprint": fingerprint(COORDINATOR_PUB)},
       "member": {"host_id": MEMBER.hex(), "seed": SEED_MEMBER, "public_key": MEMBER_PUB.hex(),
                  "fingerprint": fingerprint(MEMBER_PUB)},
       "operations": {"seed": SEED_OPERATIONS, "public_key": OPERATIONS_PUB.hex(),
                      "kid": operations_kid.decode()},
       "invite_id": INVITE_ID.hex(), "membership_id": MEMBERSHIP_ID.hex(),
       "token": TOKEN.hex(), "token_key": TOKEN_PUB.hex(), "exporter": EXPORTER.hex(),
       "invitation": invitation.hex(),
       "member_record": {"bytes": cbor(member_record).hex(), "member_id": MEMBER_ID.hex()},
       "token_proof": token_proof.hex(),
       "ring_statement": {"jwk": ring_jwk, "binding": ring_binding.hex(), "digest": ring_digest.hex()},
       "parties": {"control_plane": CONTROL_PLANE, "coordinator_plane_id": COORDINATOR_PLANE.hex(),
                   "data_plane": DATA_PLANE, "member_plane_id": MEMBER_PLANE.hex()},
       "request": {"bytes": request.hex()},
       "enroll_answer": enroll_answer.hex(),
       "manifest_genesis": {"payload": genesis_payload.hex(), "cose_sign1": genesis.hex(),
                            "digest": genesis_digest},
       "manifest_successor": {"payload": successor_payload.hex(), "cose_sign1": successor.hex()},
       "pending": pending.hex(),
       "journal": {"genesis_chain": GENESIS_CHAIN, "first": first.hex(), "second": second.hex(),
                   "third": third.hex()},
       "assurance": {"policy": {"bytes": POLICY.hex(), "revision": POLICY_REVISION},
                     "approval": {"bytes": approval.hex(), "digest": approval_digest},
                     "evidence": {"verifier": VERIFIER, "bytes": EVIDENCE.hex(),
                                  "digest": evidence_digest},
                     "result_digest": result_digest,
                     "binding": {"bytes": binding_bytes.hex(), "digest": binding_digest},
                     "nonce": assurance_nonce.hex(),
                     "nonce_pending": pending_nonce.hex(),
                     "manifest": {"payload": assured_payload.hex(), "cose_sign1": assured.hex()}},
       "task": {"coordinator_boot_id": COORDINATOR_BOOT.hex(), "member_boot_id": MEMBER_BOOT.hex(),
                "resource": RESOURCE, "lease_request": lease_request.hex(),
                "channel_binding": channel.hex(),
                "lease": {"payload": lease_payload.hex(), "cose_sign1": lease.hex()},
                "lease_answer": lease_answer.hex(), "task_message": task_message.hex(),
                "task_answer": task_answer.hex(), "held": held.hex(),
                "lease_request_evidence": lease_request_evidence.hex(),
                "lease_bound": {"payload": lease_bound_payload.hex(), "cose_sign1": lease_bound.hex()},
                "lease_answer_revised": lease_answer_revised.hex()},
       "router": {"capabilities_member": "decisions.ship provider 1",
                  "progress": progress.hex(), "progress_message": progress_message.hex(),
                  "progress_answer": progress_answer.hex(), "kept_progress": kept_progress.hex(),
                  "last_session": last_session.hex(), "watch_request": watch_request.hex(),
                  "watch_event": watch_event.hex(), "heartbeat": heartbeat.hex(),
                  "replay_entry": replay_entry.hex(), "checkpoint": CHECKPOINT},
       "repin": {"ring_digest": ring_digest2.hex(), "binding": ring_binding2.hex(),
                 "ring_statement": ring_statement2.hex(), "repin_message": repin_message.hex(),
                 "manifest": {"payload": repinned_payload.hex(), "cose_sign1": repinned.hex()},
                 "cutover": cutover.hex(), "cutover_message": cutover_message.hex(),
                 "acknowledgement": acknowledgement.hex(), "delivered": delivered.hex()}}

# The `zone.secrets` contract, version 1 (WP-4.7, owner decisions of 2026-10-12): the member's
# request, the coordinator's delivery of the tuples its task grants for the session's resource,
# the member's confirmation with one MAC per tuple, and the receipt the coordinator answers and
# keeps; the delivery request travels as a task message with no kind.
ZONE = bytes.fromhex("01a3185c50007333b333333333333333")
LEDGER = bytes.fromhex("01a3185c50007444c444444444444444")

def zone_tuple(purpose, scope, extra=None):
    fields = {1: purpose, 2: ZONE, 3: scope, 4: 1}
    if extra is not None:
        fields[5] = extra
    return fields

zone_request = cbor({1: "deliver"})
zone_message = cbor({1: MEMBERSHIP_ID, 2: "zone-keys", 3: 3, 4: "zone-deliver-3", 5: zone_request})
zone_delivery = cbor({1: [zone_tuple("audit.pseudonym", ZONE, bytes([0x11] * 32)),
                          zone_tuple("decision.commitment", LEDGER, bytes([0x22] * 32))]})
zone_confirm = cbor({1: "confirm", 2: [zone_tuple("audit.pseudonym", ZONE, bytes([0x33] * 32)),
                                       zone_tuple("decision.commitment", LEDGER, bytes([0x44] * 32))]})
ZONE_RESOURCE = "plane/data/tenant/application/profile/native/zone/01a3185c-5000-7333-b333-333333333333"
zone_receipt = cbor({1: 3, 2: 1_800_000_100, 3: bytes([0x55] * 32),
                     4: [zone_tuple("audit.pseudonym", ZONE),
                         zone_tuple("decision.commitment", LEDGER)],
                     5: ZONE_RESOURCE})
out["zone"] = {"zone": ZONE.hex(), "ledger": LEDGER.hex(), "request": zone_request.hex(),
               "message": zone_message.hex(), "delivery": zone_delivery.hex(),
               "confirm": zone_confirm.hex(), "receipt": zone_receipt.hex(),
               "resource": ZONE_RESOURCE}

json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
