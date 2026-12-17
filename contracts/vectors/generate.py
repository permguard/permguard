# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/evidence.json (WP-0.7).

Computes every value from the published rules with Python's standard library and `cryptography`,
never by calling the Rust codecs, so the Rust tests compare two implementations.
"""
import base64, hashlib, hmac, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

# RFC 8032 section 7.1 test 1.
SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
KEY = Ed25519PrivateKey.from_private_bytes(SEED)
PUB = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
assert PUB.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

def b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def jwk_thumbprint(pub):
    # RFC 7638 for an OKP key: members crv, kty, x in lexicographic order.
    doc = '{"crv":"Ed25519","kty":"OKP","x":"%s"}' % b64(pub)
    return b64(hashlib.sha256(doc.encode()).digest())

THUMBPRINT = jwk_thumbprint(PUB)
assert THUMBPRINT == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", THUMBPRINT  # RFC 8037 appendix A.3
# A Data Plane seals its evidence under its `data.attest` ring: the kid is `<ring>:<thumbprint>`,
# the one form a published key is selected by.
KID = "data.attest:" + THUMBPRINT

def jcs(value):
    # RFC 8785 for the values used here: ASCII strings, non-negative integers, objects, arrays,
    # booleans and null; ASCII keys sort the same by code unit as by UTF-16 code unit.
    def walk(v):
        if isinstance(v, bool) or v is None or isinstance(v, int) or isinstance(v, str):
            return v
        if isinstance(v, list): return [walk(x) for x in v]
        if isinstance(v, dict): return {k: walk(v[k]) for k in sorted(v)}
        raise TypeError(v)
    for s in json.dumps(value, ensure_ascii=False):
        assert ord(s) < 128
    return json.dumps(walk(value), separators=(",", ":"), ensure_ascii=False, sort_keys=True).encode()

def domain_digest(domain, value):
    return "sha256:" + hashlib.sha256(domain.encode() + jcs(value)).hexdigest()

def merkle_root(leaves):
    level = [hashlib.sha256(b"\x00" + leaf.encode()).digest() for leaf in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest())
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
    return "sha256:" + level[0].hex()

out = {
    "comment": [
        "Golden vectors of today's evidence and stream formats (WP-0.7); the head statement's are in notp.json (WP-7.1). Computed independently of the Rust codecs, from the published rules; every codec crate reproduces them.",
        "A vector changes only with a protocol version. Target formats are frozen by the packages that design them (status.md, Deferred format freezes).",
        "Signing key: RFC 8032 section 7.1 test 1 (`seed`), Ed25519, deterministic; `kid` is `data.attest:` and its RFC 7638 thumbprint (RFC 8037 appendix A.3), the ring that seals a Data Plane's evidence.",
    ],
    "key": {"seed": SEED.hex(), "public": PUB.hex(), "kid": KID},
}

# ---- decisions ---------------------------------------------------------------------------------
DEC_DOMAIN = "permguard.decision.v1\n"
GENESIS = "sha256:" + "0" * 64
dec_stream = {"id": "data-plane-7f3a", "instance": "01931f2c"}
# Records the codec accepts (`permguard_decisions::record::Record`), in the evidence contract's
# shape: a marker opening the stream, then a decision. The decision carries a member this version
# does not know: the digest covers it verbatim.
dec_records = [
    {"v": 1, "stream": dec_stream, "seq": 1, "prev": GENESIS, "kind": "marker",
     "at": "2026-10-05T10:00:00Z", "pdp": {"version": "0.1.0", "engines": {"cedar": "4.11.0"}},
     "sampling": {"permits": "1.0"}, "commitments": {"alg": "HMAC-SHA256", "key_version": "v1"}},
    {"v": 1, "stream": dec_stream, "seq": 2, "prev": None, "kind": "decision",
     "id": "decision-0001", "at": "2026-10-05T10:00:01Z", "pdp": {"version": "0.1.0"},
     "store": {"zone": "zone-a", "ledger": "ledger-1", "profile": "default", "counter": 3,
               "commit": "sha256:" + hashlib.sha256(b"commit").hexdigest()},
     "subject": {"type": "User", "id": "v1:5c2e"}, "resource": {"type": "Document", "id": "budget"},
     "action": {"name": "read"}, "inputs": {"context": "hmac-sha256:v1:" + "ab" * 32, "external": []},
     "decision": True, "policies": ["policy-1"], "reason": {"code": "permit"}, "latency_us": 321,
     "retained_by_newer_producer": "unknown to this version, digested verbatim"},
]
dec_records[1]["prev"] = domain_digest(DEC_DOMAIN, dec_records[0])
dec_digests = [domain_digest(DEC_DOMAIN, r) for r in dec_records]
dec_envelope = {
    "stream": dec_stream, "first_seq": 1, "last_seq": 2, "count": 2,
    "previous_head": GENESIS, "head": dec_digests[-1], "merkle_root": merkle_root(dec_digests),
    "sampling": {"permits": "1"}, "at": "2026-10-05T10:00:02Z",
}
dec_protected = ('{"alg":"EdDSA","kid":"%s"}' % KID).encode()  # field order of the struct, no typ
dec_payload = jcs(dec_envelope)
dec_input = b64(dec_protected) + "." + b64(dec_payload)
dec_sig = KEY.sign(dec_input.encode())
out["decision_record"] = [
    {"name": f"record {i + 1}", "record": r, "digest": d} for i, (r, d) in enumerate(zip(dec_records, dec_digests))
]
out["decision_batch"] = {
    "name": "today's batch: flattened JWS, protected {alg, kid} without typ",
    "records": dec_records,
    "envelope": dec_envelope,
    "envelope_jcs": dec_payload.decode(),
    "protected": b64(dec_protected),
    "payload": b64(dec_payload),
    "signature": b64(dec_sig),
}

# ---- input tag ---------------------------------------------------------------------------------
INPUT_DOMAIN = "permguard.input.v1\n"
tag_key = bytes(range(32))
tag_value = {"principal": {"id": "alice", "type": "user"}, "resource": {"id": "budget", "type": "document"}}
tag = hmac.new(tag_key, INPUT_DOMAIN.encode() + jcs(tag_value), hashlib.sha256).hexdigest()
out["input_tag"] = {"key": tag_key.hex(), "version": "v7", "value": tag_value,
                    "tag": f"hmac-sha256:v7:{tag}"}

# ---- key fingerprint (BUG-0344) -----------------------------------------------------------------
# What a decision stream's marker names a key by: the first 16 bytes of HMAC-SHA256 under the key
# of the label alone.
FINGERPRINT_DOMAIN = "permguard.key-fingerprint.v1\n"
out["key_fingerprint"] = {"key": tag_key.hex(),
                          "fingerprint": hmac.new(tag_key, FINGERPRINT_DOMAIN.encode(),
                                                  hashlib.sha256).hexdigest()[:32]}

# ---- events ------------------------------------------------------------------------------------
EV_REC = "permguard.event.record.v1\n"
EV_OCC = "permguard.event.occurrence.v1\n"
EV_HIS = "permguard.event.history.v1\n"
occurrence = {"id": "evt-0001", "kind": "request", "subject": {"id": "alice", "type": "User"},
              "occurred_at": "2026-10-05T09:59:00Z"}
# The history key as the codec digests it: pin names and their canonical typed values.
history = {"pins": ["subject.id"], "values": ["\"alice\""]}
ev_stream = {"producer": {"class": "permguard.event.producer.data-plane.v1", "id": "data-plane-7f3a",
                          "instance": "01931f2c"}, "zone": "zone-a", "ledger": "ledger-1"}
# A record `permguard_events::record::validate` accepts.
ev_records = [
    {"v": 1, "record_type": "permguard.event.record.v1", "stream": ev_stream, "seq": 1,
     "prev": GENESIS, "event_type": "permguard.dogwood.event.v1", "event_id": "evt-0001",
     "occurrence_digest": domain_digest(EV_OCC, occurrence), "kind": "request",
     "profile": "default", "policy_partitions": ["main"],
     "commit": "sha256:" + hashlib.sha256(b"commit").hexdigest(),
     "history_key": {"pins": history["pins"], "values": history["values"],
                     "digest": domain_digest(EV_HIS, history)},
     "occurred_at": "2026-10-05T09:59:00Z", "observed_at": "2026-10-05T10:00:00Z",
     "event": occurrence},
]
ev_digests = [domain_digest(EV_REC, r) for r in ev_records]
ev_envelope = {
    "stream": ev_stream, "first_seq": 1, "last_seq": 1, "count": 1, "previous_head": GENESIS,
    "head": ev_digests[-1], "merkle_root": merkle_root(ev_digests),
    "event_types": ["permguard.dogwood.event.v1"],
    "record_version": 1, "at": "2026-10-05T10:00:01Z",
}
ev_protected = ('{"alg":"EdDSA","typ":"permguard.event.batch.v1","kid":"%s"}' % KID).encode()
ev_payload = jcs(ev_envelope)
ev_input = b64(ev_protected) + "." + b64(ev_payload)
ev_sig = KEY.sign(ev_input.encode())
out["event_digests"] = {
    "occurrence": occurrence, "occurrence_digest": domain_digest(EV_OCC, occurrence),
    "history": history, "history_digest": domain_digest(EV_HIS, history),
    "record": ev_records[0], "record_digest": ev_digests[0],
}
out["event_batch"] = {
    "name": "today's batch: compact JWS, protected {alg, typ, kid} in field order",
    "records": ev_records, "envelope": ev_envelope, "envelope_jcs": ev_payload.decode(),
    "protected": b64(ev_protected), "payload": b64(ev_payload), "signature": b64(ev_sig),
    "compact": f"{b64(ev_protected)}.{b64(ev_payload)}.{b64(ev_sig)}",
}

# ---- merkle ------------------------------------------------------------------------------------
leaves = ["sha256:" + hashlib.sha256(bytes([i])).hexdigest() for i in range(5)]
out["merkle"] = [{"name": f"{n} leaves", "leaves": leaves[:n], "root": merkle_root(leaves[:n])} for n in (1, 2, 3, 5)]

# ---- pseudonym (today) ---------------------------------------------------------------------------
ps_key = bytes(range(32, 64))
ps_value = "alice@example.com"
out["pseudonym"] = {"name": "today's pseudonym: no domain, undivided key", "key": ps_key.hex(),
                    "key_version": "v3", "identifier": ps_value,
                    "pseudonym": "v3:" + hmac.new(ps_key, ps_value.encode(), hashlib.sha256).digest()[:16].hex()}

# ---- cursor v1 (today) ---------------------------------------------------------------------------
FILTERS = "permguard.stream.filters.v1\n"
filters = {"event_types": ["login"], "subject": "alice"}
filter_digest = "sha256:" + hashlib.sha256(FILTERS.encode() + jcs(filters)).hexdigest()
cursor = {"v": 1, "api": "events", "scope": "zone-a/ledger-1", "filters": filter_digest,
          "positions": {"data-plane-7f3a": {"segment": 1, "offset": 2}},
          "frontier": {"v": 1, "covered": {"data-plane-7f3a": 3}}}
# serde field order of `Cursor`: v, api, scope, filters, [until], positions, frontier
cursor_json = json.dumps(cursor, separators=(",", ":")).encode()
cur_key = bytes(range(64, 96))
c = b64(cursor_json)
m = b64(hmac.new(cur_key, c.encode(), hashlib.sha256).digest())
sealed = json.dumps({"c": c, "m": m}, separators=(",", ":")).encode()
out["cursor_v1"] = {"name": "today's cursor: HMAC over the encoded body, no prefix",
                    "key": cur_key.hex(), "filters": filters, "filter_digest": filter_digest,
                    "cursor": cursor, "body": cursor_json.decode(), "token": b64(sealed)}

# ---- cursor v2 (WP-5.5, owner exception of 2026-10-16) ---------------------------------------------
CURSOR_V2 = "permguard.stream.cursor.v2\n"
def cursor_key_id(key):
    return hmac.new(key, CURSOR_V2.encode(), hashlib.sha256).digest()[:8].hex()
issued_at = 1800000000
payload_v2 = {"version": 2, "api": "events", "concrete_resource": "zone-a/ledger-1",
              "filter_digest": filter_digest,
              "positions": {"data-plane-7f3a": {"segment": 1, "offset": 2}},
              "frontier": {"v": 1, "covered": {"data-plane-7f3a": 3}},
              "issued_key_id": cursor_key_id(cur_key), "expires_at": issued_at + 24 * 3600}
p2 = jcs(payload_v2)
mac2 = hmac.new(cur_key, CURSOR_V2.encode() + p2, hashlib.sha256).digest()
out["cursor_v2"] = {"name": "the version 2 cursor: the payload's RFC 8785 form, HMAC under the v2 domain, `v2.` prefixed",
                    "key": cur_key.hex(), "issued_at": issued_at, "lifetime_secs": 24 * 3600,
                    "payload": payload_v2, "canonical": p2.decode(),
                    "token": "v2." + b64(p2) + "." + b64(mac2)}

# ---- token status (iteration 02, WP-12.5) ----------------------------------------------------------
# A caller that acted by an access token: the record names the status list version the token was
# found VALID in, never the token. A member of version 1, digested like any other.
token_status = {"uri": "https://iam.example/iam/v1/status-lists/0198f2aa-0000-7000-8000-000000000003",
                "iat": 1800000000, "digest": "sha256:" + hashlib.sha256(b"status list token").hexdigest()}
ts_decision = {k: v for k, v in dec_records[1].items() if k != "retained_by_newer_producer"}
ts_decision.update({"seq": 3, "prev": dec_digests[1], "id": "decision-0002",
                    "actor": {"type": "Actor", "id": "v1:9a1f"}, "token_status": token_status})
out["decision_record_token_status"] = {
    "name": "a decision whose caller acted by an access token",
    "record": ts_decision, "digest": domain_digest(DEC_DOMAIN, ts_decision),
}
ts_event = dict(ev_records[0])
ts_event.update({"source": "sa:billing", "token_status": token_status})
out["event_record_token_status"] = {
    "name": "an occurrence whose submitter acted by an access token",
    "record": ts_event, "digest": domain_digest(EV_REC, ts_event),
}

# ---- head statement -------------------------------------------------------------------------------
# The target statement and its vectors are notp.py's (WP-7.1); today's six-field statement is retired.

out["key_set_digest"] = {
    "name": "frozen by WP-0.4; the vectors live with the rest of the cryptographic profile",
    "file": "crates/permguard-objects/tests/vectors/crypto.json",
    "section": "key_set_digest",
}

json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
