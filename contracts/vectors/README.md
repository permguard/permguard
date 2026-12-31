<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Golden vectors

`evidence.json` freezes the evidence, stream and statement formats: the bytes a deployed Permguard writes and reads.

| Section                        | Artifact                                                           | Reproduced by                    |
| ------------------------------ | ------------------------------------------------------------------ | -------------------------------- |
| `decision_record`              | decision record digest under `permguard.decision.v1\n`             | `permguard-decisions`            |
| `decision_batch`               | the decision batch: flattened JWS, protected `{alg, kid}`          | `permguard-decisions`            |
| `input_tag`                    | keyed input tag under `permguard.input.v1\n`                       | `permguard-decisions`            |
| `key_fingerprint`              | a key's fingerprint under `permguard.key-fingerprint.v1\n`         | `permguard-decisions`            |
| `event_digests`                | event record, occurrence and history digests                       | `permguard-events`               |
| `event_batch`                  | the event batch: compact JWS, protected `{alg, typ, kid}`          | `permguard-events`               |
| `decision_record_token_status` | a decision record naming its token's status list version (WP-12.5) | `permguard-decisions`            |
| `event_record_token_status`    | an event record naming its token's status list version (WP-12.5)   | `permguard-events`               |
| `merkle`                       | RFC 6962 batch roots                                               | `permguard-decisions`, `-stream` |
| `cursor_v1`                    | the version 1 cursor and its filter digest                         | `permguard-stream`               |
| `cursor_v2`                    | the version 2 cursor: prefix, payload, MAC, key id and expiry      | `permguard-stream`               |
| `pseudonym`                    | the audit pseudonym                                                | `permguard-std`                  |
| `key_set_digest`               | a pointer to the WP-0.4 vectors in `permguard-objects`             | `permguard-objects`              |

`identity.json` freezes the Host identity's records (WP-2.2): the identity document at epochs 1 and 2, the succession between them, `INIT`, its external witness and `BOOT`.
`identity.py` computes them under the owner decisions of 2026-10-08, with the RFC 8032 section 7.1 test 1 and test 2 keys for the two epochs; `crates/permguard-host-core/tests/identity_vectors.rs` reproduces them.
Each envelope's `kid` is its signing epoch in decimal ASCII.

`session.json` freezes the membership session, version 2: the member's `open` frames, one per operation, the coordinator's `proved` answer with the presentation, the `host.operations` and `control.attest` ring statements it carries, and the `key_ring` digest the first-contact proof names for that statement.
`session.py` computes them from `contracts/cbor/session.json` with the standard library alone; the proof is carried as text, since what signs it and what a member checks of it are the first-contact proof's.
Its `refused` cases are `open` frames a coordinator must refuse before it admits anything; `crates/permguard-host/tests/session_vectors.rs` reproduces the bytes and refuses each case.

`secrets.json` freezes the secrets and zone derivations (WP-3.3): a root's witness, a Host-local key and audit pseudonym, a cursor key, a zone root, the distributed keys of a zone, and the shared pseudonym and input tag under them.
Its `coordinator_root` is one tenant's zone root, which a Control Plane's space mints for that tenant: the tenant enters the derivation through its root alone, so no tuple carries it.
`secrets.py` computes them with the standard library alone, HKDF-SHA256 over the closed CBOR tuples of the keys architecture; `crates/permguard-host/tests/secrets_vectors.rs` reproduces them.
Since WP-4.7 it also freezes a `zone.secrets` confirmation: the `zone-confirm` key derived from each delivered key, the MAC over the session's tuple and nonce, and the transcript digest, reproduced by `the_zone_confirmation_and_its_transcript_are_the_generators`.

`keys.json` freezes a key ring's records (WP-3.1): a ring key's RFC 7638 thumbprint, its `<ring>:<thumbprint>` kid and published JWK, the key-set statement and digest, the `prepublished` and `activated` journal entries, `ring.cbor`, and the identity-signed ring binding.
`keys.py` computes them under the owner decisions of 2026-10-08, the identity signing with the RFC 8032 section 7.1 test 1 key at epoch 1 and the ring holding the test 2 key; `crates/permguard-host/tests/keys_vectors.rs` reproduces them and verifies the binding.

`membership.json` freezes the membership records (WP-4.1): a grant on the prefix `permguard://acme.com/global/eu-west-1/platform/data-plane/`, a ring statement, a joining space's request and the coordinator's answer, the pending membership made under the grant, the genesis manifest and its successor under the coordinator's `host.operations` key, and three chained journal entries.
`membership.py` computes them under the owner decisions of 2026-10-09, the coordinator's identity and operations keys the RFC 8032 section 7.1 test 1 and test 2 keys, the member's identity the test 3 key and its ring the test 1024 key; `crates/permguard-host/tests/membership_vectors.rs` reproduces them.
Since WP-4.4 it also freezes the task router's records: a task's contract version, the member's declared capabilities, a progress report with its message, answer and kept form, the last session, a watch's request, event and heartbeat, and a replay entry, all reproduced by `the_task_router_records_are_the_bytes_the_independent_generator_computed`.
Since WP-4.7 it also freezes the `zone.secrets` records, a request and its task message, a delivery, a confirmation and a receipt, reproduced by `the_zone_secrets_records_are_the_bytes_the_independent_generator_computed`.

`audit.json` freezes the audit's checkpoint records (WP-3.7): an audit record and its digest, the checkpoint sealing its day and an on-demand checkpoint of the next day chained to it, both COSE_Sign1 `permguard.audit.checkpoint.v1` under a `host.operations` key with their envelope digests, and the anchor naming the first.
`audit.py` computes them under the owner decisions of 2026-10-07 and 2026-10-11, the `host.operations` key the RFC 8032 section 7.1 test 2 key; `crates/permguard-host/tests/audit_vectors.rs` reproduces them and verifies both envelopes with the published key.

`notp.json` freezes the NOTP records (WP-7.1): two ref states and their `ref_digest`, the head statement binding the authority, the ref digest and the ring's epoch and key set, its COSE_Sign1, the messages carrying them, and a manifest whose partition promises its interfaces.
Beside them: the manifests a reader refuses, unsorted, duplicated, empty, not promising a profile's interface or carrying an unknown key, and `expected_old`, the retired label 3, which the reader refuses.
`notp.py` computes them under the owner decisions of 2026-10-14, the signing key the RFC 8032 section 7.1 test 1 key; `crates/permguard-notp/tests/notp_vectors.rs` reproduces them, verifies the statement and checks the freshness verdicts over the ref digest.
The head statement is frozen here, not in `evidence.json`.

`ring-statement.json` freezes what NOTP's `GetRingStatement` answers (iteration 06, D9): the Host's presentation, the statement of its `control.attest` ring, the REST document carrying both base64url, and the gRPC response's protobuf bytes.
`ring_statement.py` computes them with the identity of `identity.py` rotated once, the RFC 8032 section 7.1 test 1 key at epoch 1 and the test 2 key at epoch 2, which binds a ring holding the test 3 key.
`crates/permguard-client/tests/ring_statement_vectors.rs` reproduces the records and verifies them under the epoch-1 pin; `crates/permguard-control-plane-server/src/notp/http.rs` checks that both transports answer these bytes.

`plan.json` freezes a destructive operation's plan records (WP-3.9): a key revocation's plan body and digest, the plan receipt naming it, COSE_Sign1 `permguard.operation.plan.v1`, and a second operator's approval, COSE_Sign1 `permguard.operation.approval.v1`, both under a `host.operations` key.
`plan.py` computes them under the owner decisions of 2026-10-11, the `host.operations` key the RFC 8032 section 7.1 test 2 key; `crates/permguard-host/tests/plan_vectors.rs` reproduces them, verifies both envelopes with the published key and refuses each in the other's place.

`signed-response.json` freezes signed native decision responses (WP-6.6): a single answer and a batch, each with the request sent, the response received with its `attestation`, and the payload the attestation decodes to, under a `data.attest` key, the RFC 8032 section 7.1 test 1 key.
Beside them: the audience, the clock, the advertised validity and skew, and the exact policy state a PEP expects.
`signed_response.py` computes them under the decisions of 2026-10-22; `crates/permguard-client/src/attestation/tests.rs` reproduces each payload and signature and verifies both responses with the verifier a PEP uses.

`host-cli.json` freezes the private JSON shapes the `host` commands read (WP-4.8): the coordinator's addresses, a membership's task file, a narrowing of its selector and tasks, an assurance result, and the unknown nested fields each of them refuses.
`host_cli.py` prints it with the standard library alone; `host-cli-tasks.json`, `host-cli-narrow.json` and `host-cli-assurance-result.json` are the same shapes as the files a command reads.
`crates/permguard-cli/src/commands/host.rs` checks them against the closed shapes, and `crates/permguard-cli/tests/host_membership_lifecycle.rs` hands the three files to the commands.

`status-list.json` holds the four test vectors of `draft-ietf-oauth-status-list-21` appendix C, 1, 2, 4 and 8 bits over `2^20` entries, as the draft prints them (iteration 02, WP-11.5).
`status_list.py` checks each with the standard library: its `lst` decodes to exactly the statuses listed, every other entry 0, and ZLIB at level 9 encodes those bytes back to the same `lst`.
`crates/permguard-objects/tests/status_list_vectors.rs` decodes them with the token status list codec and round-trips its own encoding; its bytes differ from the draft's, since its DEFLATE backend is not zlib, and the draft asks only that a list decode to its entries.

`identifiers.json` freezes the canonical form of Permguard IDs, `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`, their names, their prefixes, their SPIFFE IDs, their construction from parts and the references below a Plane (iteration 3, WP-02, WP-06b).
Each accepted text carries the parts it reads as, its tenant, kind, name, pool, object kind, object id, parent and SPIFFE ID among them, a name whether it is a UUID v7, and a prefix the identifiers it covers and does not cover.
Each refused text carries its code, `invalid_argument`, its reason in prose, `why`, and the token of the reason, `reason`, written by hand: the one the Rust crate `permguard-id` names it by; every form before Permguard IDs is among them, the unnamed first Control, Audit and Inventory Plane included.
Beside them: every kind with its naming, `never` for a singleton or `always` for an instance, the port it owns for resolution and whether it is only ever `platform`'s, every object kind of the grammar and the four Community serves, and the bound of 2048 bytes.
`identifiers.py` reads every input with a parser of its own, written from the specification with Python's standard library alone, and stops when it disagrees with the outcome written by hand beside the input; it checks a refusal, never its token.
It also checks that a text accepted as one form is refused as the other two, and that every accepted identifier's SPIFFE ID reads back as it.
`prefix_construction` holds what the prefix constructors, `for_scope`, `for_tenant`, `for_instances`, `for_pool` and `for_pool_objects`, make of their parts, and what `for_instances` refuses (WP-11).
`uuid_v7` holds the name `Name::generate_v7` makes of a time in milliseconds and ten random bytes, written in hexadecimal: its low 48 bits, the bytes, the version 7 and the RFC variant laid over them, so every generator, the SDKs', the portal's and the chart's, is held to the same text.
`crates/permguard-id/tests/vectors.rs` reads the names, identifiers, prefixes, SPIFFE IDs, constructions, prefix constructions and generated names with `permguard-id`, and `crates/permguard-conformance/tests/identifier_vectors.rs` the references with `permguard_core::identifier`; each writes every accepted text back unchanged and checks every refusal's token; the SDKs read the same file.

`selectors.json` freezes the resources and selectors of the Planes in the native form (iteration 1, SEC-048): every row of the selector table of Partitions and tenants, and every rule of Resource profile.
Each accepted resource carries its type and parts, and each accepted selector its form, `exactly`, `under`, `native` or `every_tenant`, its parts, and the resources it covers and does not cover, compared segment by segment, so `…/zone/app/*` never covers `…/zone/application2`.
Each refused text carries its code, `invalid_argument` for a resource and `invalid_selector` for a selector, and the reason in prose: another profile, none where a zone follows, `profile/*`, a profile or a zone below the Authority, Audit or Inventory Plane, `plane/authority/tenant/<tenant>/*`, a wildcard before the end, and a zone without the tenant and the profile, `plane/<plane>/zone/…`.
A tenant is `platform` or an Account ID, 16 decimal digits, the first not `0` (iteration 3); the tenants of before, `administration`, `application` and a UUID, are refused, as an Account ID of another length, with a leading `0` or a letter is.
A selector of every tenant, `plane/<plane>/tenant/*`, reads here and covers `platform` too (D-009); which assignment may hold one is the Authority Plane's check, not the grammar's.
`selectors.py` reads every input with a parser of its own, written from the specification with Python's standard library alone, and stops when it disagrees with the outcome written by hand beside the input.
`crates/permguard-conformance/tests/selector_vectors.rs` reads them with `permguard_core::authz::Resource` and `Selector` and writes every accepted text back unchanged; the SDKs read the same file.

`dpop.json` freezes the DPoP profile of the Planes (iteration 1, WP-78; D-781, D-1167): RFC 9449 on HTTP, and its gRPC profile, a proof as `dpop` metadata whose `htu` is `https://<host>:<port>/<service>/<method>`.

| Section       | Holds                                                                                                                                            |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `keys`        | the test keys, ES256, ES384, EdDSA and RSA (RS256, PS256), each with its private JWK, public JWK and thumbprint                                  |
| `thumbprints` | RFC 7638 thumbprints: each key type a proof may carry, RFC 7638's own example, and none for a symmetric key                                      |
| `ath`         | the SHA-256 of given access tokens, unpadded base64url                                                                                           |
| `htu.url_of`  | the URL a listener expects: its public URL joined to the operation's path                                                                        |
| `htu.compare` | a proof's `htu` against that URL: the query, the fragment and a default port left out, scheme and host in any case, the path exact               |
| `proofs`      | signed proofs at `now`, the replica's nonce `nonce`, each with the request, token and `cnf.jkt` it goes with and the answer of each presentation |

Each proof names its Plane: `data-plane`, a request of a Data Plane with its access token and that token's `cnf.jkt`, or `authority-plane`, a token request at the Authority Plane's token endpoint, with neither.
Its `outcomes` hold one answer a presentation to one replica: accepted, with the thumbprint of the key it proved, or refused with its code, `invalid_dpop_proof`, `use_dpop_nonce` or `dpop_proof_replayed`, and the check that refused it.
Each proof shows its decoded `header` and `claims`, so an SDK compares the proof it builds for the same key, request and claims with them, and verifies its signature with the public JWK: its own ECDSA and RSASSA-PSS signatures may differ from these bytes, while Ed25519 and RSASSA-PKCS1-v1_5 give the same.
The private keys are test keys, derived in `dpop.py` from fixed labels or, for Ed25519, the RFC 8032 section 7.1 test 1 key: they sign these vectors and nothing else.
`dpop.py` computes every value with the standard library and the `cryptography` package (version 43 or later, for deterministic ECDSA), and judges every proof with a verifier of its own, written from the specification's table, stopping when it disagrees with the outcome written by hand.
`crates/permguard-conformance/tests/dpop_vectors.rs` runs every vector through the Planes' verifier, `permguard_host::authz::dpop`, as the Data Plane judges a request and the Authority Plane's token endpoint a token request; the SDKs read the same file.

## How the values were computed

`generate.py` computes every value with Python's standard library and the `cryptography` package, from the published rules, without calling the Rust codecs.
Each codec crate's `tests/evidence_vectors.rs` reproduces the same bytes, so a passing test means two implementations agree.
Signatures use the RFC 8032 section 7.1 test 1 key, so they are deterministic, and its `kid` is the RFC 7638 thumbprint of RFC 8037 appendix A.3.

## Rules

A vector changes only with a protocol version: a codec that stops reproducing one is a codec that changed a format.
Running a generator again must print its file unchanged, and no file is ever edited to make a test pass: `task check:vectors` (or `make check-vectors`) compares each file with its generator, from `generate.py` and `evidence.json` to `status_list.py` and `status-list.json`.
The generator needs Python 3 and the `cryptography` package (`pip install cryptography`, in a virtual environment; the vectors were computed with version 50, and version 51 prints them unchanged).
A format joins this directory with the package that designs it, in the same change, never before.

`stream.json` freezes the Host stream engine's records (WP-5.1).
They are a genesis run statement carrying a fence and a successor after a fork naming its predecessor and the approved plan, both COSE_Sign1 `permguard.stream.run.v1` under a `host.operations` key.
Under `rollover` it also freezes an ordinary rollover's successor naming how far its predecessor was sealed, `predecessor_sealed_seq` (BUG-0116), signed the same way.
Beside them: the genesis statement's digest, a run end, a group of records with the last record's digest, and two STATEs.
`stream.py` computes them under the owner decisions of 2026-10-13, the operations key the RFC 8032 section 7.1 test 2 key; `crates/permguard-stream/tests/stream_vectors.rs` reproduces them and verifies both envelopes.
Under `batches` it also freezes two chained sealed batches of the genesis run (WP-5.2), signed under a `data.attest` key, the RFC 8032 section 7.1 test 1 key.
Beside them: their envelopes and the signer spans naming that key; the Rust test builds both batches from the stream key, the fence and the records and requires the generator's bytes.
Under `ingest` it freezes the ingest's records (WP-5.3): the ship message carrying the first batch, the answers `ok` and `out_of_order`, a consumer's STATE and a fork mark.
Under `fanout` it freezes a producer's subscriptions, active and stopped, and a pruned mark (WP-5.4).
