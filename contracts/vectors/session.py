# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/session.json (the membership session, version 2).

Computes the member's `open` frames and the coordinator's `proved` answer from
contracts/cbor/session.json with Python's standard library, never by calling the Rust codecs, so
the Rust tests compare two implementations. The `proof` is carried as the text it is: what signs
it and what a member checks of it are the first-contact proof's, tested where it is made. The
`refused` cases are `open` frames a coordinator must refuse before it admits anything.
"""
import base64, hashlib, json, struct, sys

def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + struct.pack(">H", n)
    if n < 2 ** 32: return bytes([major << 5 | 26]) + struct.pack(">I", n)
    return bytes([major << 5 | 27]) + struct.pack(">Q", n)

def cbor(v):
    # RFC 8949 core deterministic encoding, for the types these messages use.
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

CHALLENGE = b64url(bytes([0xC1]) * 32)
SHORT_CHALLENGE = b64url(bytes([0xC1]) * 8)

open_prove = cbor({1: 2, 2: "prove", 5: CHALLENGE, 6: "production"})
open_enroll = cbor({1: 2, 2: "enroll", 5: CHALLENGE, 6: "development"})
open_membership = cbor({1: 2, 2: "membership", 3: "0198f2aa-0000-7000-8000-0000000000aa",
                        5: CHALLENGE, 6: "production"})
open_task = cbor({1: 2, 2: "task", 3: "0198f2aa-0000-7000-8000-0000000000aa", 4: "policy-mirror",
                  5: CHALLENGE, 6: "regulated"})

presentation = cbor({1: bytes([0xD0]) * 48, 2: [bytes([0xD1]) * 24], 3: bytes([0xD2]) * 32})
statement = cbor({1: "host.operations", 2: 1, 3: "ed25519-sha256-v1", 4: [], 5: bytes([0xD3]) * 16})
attest = cbor({1: "0198f2aa-0000-7000-8000-000000000001.control.attest", 2: 1,
               3: "ed25519-sha256-v1", 4: [], 5: bytes([0xD4]) * 16})
PROOF = "eyJ0eXAiOiJwZXJtZ3VhcmQtZmlyc3QtY29udGFjdCtqd3QifQ.e30.c2lnbmF0dXJl"
proved = cbor({1: PROOF, 2: presentation, 3: statement, 4: attest})

refused = [
    {"case": "version_1", "bytes": cbor({1: 1, 2: "prove", 5: CHALLENGE, 6: "production"}).hex()},
    {"case": "unknown_operation", "bytes": cbor({1: 2, 2: "hello", 5: CHALLENGE,
                                                 6: "production"}).hex()},
    {"case": "prove_names_a_membership", "bytes": cbor({1: 2, 2: "prove", 3: "m",
                                                        5: CHALLENGE, 6: "production"}).hex()},
    {"case": "task_without_its_task", "bytes": cbor({1: 2, 2: "task", 3: "m", 5: CHALLENGE,
                                                     6: "production"}).hex()},
    {"case": "membership_names_a_task", "bytes": cbor({1: 2, 2: "membership", 3: "m", 4: "t",
                                                       5: CHALLENGE, 6: "production"}).hex()},
    {"case": "short_challenge", "bytes": cbor({1: 2, 2: "prove", 5: SHORT_CHALLENGE,
                                               6: "production"}).hex()},
    {"case": "unknown_profile", "bytes": cbor({1: 2, 2: "prove", 5: CHALLENGE,
                                               6: "relaxed"}).hex()},
    {"case": "unknown_label", "bytes": cbor({1: 2, 2: "prove", 5: CHALLENGE, 6: "production",
                                             7: 0}).hex()},
]

out = {"comment": "Membership session messages, version 2; see README.md and session.py",
       "challenge": CHALLENGE,
       "open_prove": open_prove.hex(), "open_enroll": open_enroll.hex(),
       "open_membership": open_membership.hex(), "open_task": open_task.hex(),
       "presentation": presentation.hex(), "statement": statement.hex(), "attest": attest.hex(),
       "key_ring": "sha256:" + hashlib.sha256(statement).hexdigest(),
       "proof": PROOF, "proved": proved.hex(),
       "refused": refused}

json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
