# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/ring-statement.json (iteration 06, D9).

Computes what NOTP's `GetRingStatement` answers with Python's standard library and `cryptography`,
never by calling the Rust codecs, so the Rust tests compare two implementations: the Host's
presentation, the statement of its Control Plane space's `attest` set, the REST document carrying both and the
gRPC response's protobuf bytes. The identity is identity.py's, rotated once: the RFC 8032 section
7.1 test 1 key at epoch 1, the test 2 key at epoch 2, which signs the ring binding; the ring holds
the test 3 key. A caller pins the epoch-1 fingerprint and follows the rotation through the chain.
"""
import base64, hashlib, json, struct, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def key(seed_hex):
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

SEED_1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
SEED_2 = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
SEED_RING = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
KEY_1, PUB_1 = key(SEED_1)
KEY_2, PUB_2 = key(SEED_2)
_, RING_PUB = key(SEED_RING)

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

def fingerprint(pub): return "sha256:" + hashlib.sha256(pub).hexdigest()

def sign1(signer, content_type, kid, payload):
    # COSE_Sign1, protected {1 alg EdDSA, 3 content type, 4 kid}, empty unprotected, no AAD.
    protected = cbor({1: -8, 3: content_type, 4: kid})
    signature = signer.sign(cbor(["Signature1", protected, b"", payload]))
    return cbor([protected, {}, payload, signature])

def varint(n):
    out = b""
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out += bytes([byte | 0x80])
        else:
            return out + bytes([byte])

def proto_bytes(field, value):
    # A length-delimited field: the key (field << 3 | wire type 2), the length, the bytes.
    return varint(field << 3 | 2) + varint(len(value)) + value

# The Host of identity.py: a UUIDv7 of 1_800_000_000_000 ms and ten bytes of 0x11.
MILLIS = 1_800_000_000_000
host_id = bytearray(MILLIS.to_bytes(8, "big")[2:] + bytes([0x11]) * 10)
host_id[6] = (host_id[6] & 0x0F) | 0x70
host_id[8] = (host_id[8] & 0x3F) | 0x80
host_id = bytes(host_id)
h = host_id.hex()
subject = f"urn:permguard:host:v1:{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
PROTOCOLS = ["permguard.host.session.v1"]
SUITE = "pg-ed25519-sha256-v1"
ZERO = "sha256:" + "0" * 64
AT = 1_800_000_000

# The identity, rotated once: identity.py's succession and epoch-2 document.
succession = cbor({1: host_id, 2: 1, 3: 2, 4: fingerprint(PUB_2), 5: PUB_2, 6: ZERO, 7: AT + 100})
succession_envelope = sign1(KEY_1, "permguard.host.succession.v1", b"1", succession)
succession_digest = "sha256:" + hashlib.sha256(
    b"permguard.host.succession.v1\n" + succession_envelope).hexdigest()
document = cbor({1: host_id, 2: subject, 3: 2, 4: SUITE, 5: PUB_2, 6: fingerprint(PUB_2),
                 7: succession_digest, 8: PROTOCOLS, 9: 2, 10: AT + 100})
document_envelope = sign1(KEY_2, "permguard.host.identity.v1", b"2", document)
presentation = cbor({1: document_envelope, 2: [succession_envelope], 3: PUB_1})

# The `attest` set of a Control Plane's space at epoch 1, one key, bound by the epoch-2 identity key.
RING = "0198f2aa-0000-7000-8000-000000000001.control.attest"
thumbprint = b64url(hashlib.sha256(
    ('{"crv":"Ed25519","kty":"OKP","x":"%s"}' % b64url(RING_PUB)).encode()).digest())
kid = RING + ":" + thumbprint
# The JWK as the ring publishes it: kid, kty, crv, x, alg, use.
jwk = json.dumps({"kid": kid, "kty": "OKP", "crv": "Ed25519", "x": b64url(RING_PUB),
                  "alg": "EdDSA", "use": "sig"}, separators=(",", ":"))
key_set = cbor({"ring": RING, "epoch": 1, "algorithm": SUITE, "keys_by_thumbprint": [thumbprint]})
key_set_digest = hashlib.sha256(b"permguard.key-set.v1\n" + key_set).digest()
NOT_AFTER = AT + 30 * 86400
binding = cbor({1: host_id, 2: RING, 3: 1, 4: key_set_digest, 5: SUITE, 6: AT + 200, 7: NOT_AFTER})
binding_envelope = sign1(KEY_2, "permguard.host.ring-binding.v1", b"2", binding)
statement = cbor({1: RING, 2: 1, 3: SUITE, 4: [jwk], 5: binding_envelope})

rest = json.dumps({"presentation": b64url(presentation), "statement": b64url(statement)},
                  separators=(",", ":"))
grpc = proto_bytes(1, presentation) + proto_bytes(2, statement)

out = {"comment": "GetRingStatement (iteration 06, D9); see README.md and ring_statement.py",
       "host_id": h,
       "pin": fingerprint(PUB_1),
       "fingerprint": fingerprint(PUB_2),
       "identity": {"epoch_1": {"seed": SEED_1, "public_key": PUB_1.hex()},
                    "epoch_2": {"seed": SEED_2, "public_key": PUB_2.hex()}},
       "ring_key": {"seed": SEED_RING, "public_key": RING_PUB.hex()},
       "ring": RING, "kid": kid, "jwk": jwk,
       "key_set_digest": key_set_digest.hex(),
       "binding": {"payload": binding.hex(), "cose_sign1": binding_envelope.hex(),
                   "not_before": AT + 200, "not_after": NOT_AFTER},
       "presentation": presentation.hex(),
       "statement": statement.hex(),
       "verify_at": AT + 300,
       "rest": rest,
       "grpc": grpc.hex()}

json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
