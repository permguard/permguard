<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# CBOR label registries

Every signed or canonical CBOR artifact whose labels the code and the normative documents already fix has a registry here, one JSON file per artifact family.
A registry names each map's labels with their types and cardinalities, and each tuple's positions.
Another implementation reads these files instead of the Rust source to produce the same bytes.

`crates/permguard-conformance/tests/cbor_registries.rs` keeps them true.
It builds a value of every root through the owning crate's public API, decodes the bytes and checks them against the registry.
An unregistered label, a missing required label or a value of another type fails.
The test then adds one unknown label to every closed map, and one trailing element to every tuple, and requires the owning decoder to refuse the result.
A new file in this directory must be wired into that test, or the test fails.

## Format

```json
{
  "artifact": "human name",
  "authority": "the normative document anchor and the code that fix the labels",
  "encoding": "deterministic CBOR (RFC 8949 core deterministic), integers in the signed 64-bit range",
  "maps": {
    "<map name>": {
      "keys": "int",
      "fields": [{ "label": 1, "name": "kind", "type": "uint", "occurs": "required", "note": "optional prose" }]
    }
  },
  "arrays": { "<tuple name>": [{ "position": 0, "name": "label", "type": "text" }] },
  "root": "<map or tuple name, or a list of them>"
}
```

`keys` is `int` for integer labels and `text` for text keys; a text-keyed map lists the key itself as its `label`.
`occurs` is `required` when the writer always emits the field and `optional` when it emits the field only when it has a value.
`root` is a list when one file holds several top-level artifacts, such as the three object kinds or the NOTP messages.

| Type           | Meaning                                                      |
| -------------- | ------------------------------------------------------------ |
| `uint`         | an integer from 0 to 2^63-1                                  |
| `int`          | an integer in the signed 64-bit range                        |
| `text`         | a UTF-8 text string                                          |
| `bytes`        | a byte string                                                |
| `bool`         | `true` or `false`                                            |
| `digest`       | text `sha256:` followed by 64 lowercase hex characters       |
| `array<T>`     | an array whose every element is a `T`                        |
| `map<text,T>`  | a map with text keys chosen by the author, every value a `T` |
| `map:<name>`   | the registered map `<name>` of the same file                 |
| `array:<name>` | the registered tuple `<name>` of the same file               |
| `cbor:<T>`     | a byte string holding the canonical encoding of a `T`        |
| `const:<json>` | exactly this JSON value: a text, an integer or a boolean     |
| `scalar`       | a text, an unsigned integer or a boolean                     |

## Compatibility rule

A label, once registered, keeps its name, its type and its meaning for as long as the artifact's version exists.
A new field is a new label, never a reinterpretation of an existing label.
A removed field retires its label, and a retired label is never reused.
A change that cannot follow these rules is a new artifact version, with a new media type, format string or KDF label.

## Unknown-field policy

Every registered map that a reader decodes is closed: it refuses a label it does not know, at any depth, rather than skipping it.
The sealing contexts are associated data that the code builds and never parses: they are closed on the writing side only.
A field a later writer adds may change what is enforced, so a reader that cannot honour it must not act on the rest.
A tuple is closed the same way: another length is refused.
Forward compatibility is carried by versions, never by silently ignored fields.

## Frozen registries

| File                  | Artifact                                                              | Roots                                                                                                                                                                                                     |
| --------------------- | --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `objects.json`        | blob, tree and commit                                                 | `blob`, `tree`, `commit`                                                                                                                                                                                  |
| `manifest.json`       | ledger manifest blob payload                                          | `manifest`                                                                                                                                                                                                |
| `head-statement.json` | the signed head statement (WP-7.1)                                    | `cose_sign1`                                                                                                                                                                                              |
| `notp.json`           | NOTP bodies, the `GET ref` answer, the ref state, the ledger list     | `ref_state`, `ref_answer`, one per message, `get_ref_request`, `mirror_request`, `list_ledgers_request`, `list_ledgers_answer`                                                                            |
| `sealed-key.json`     | sealed private key and its two sealing contexts                       | `sealed_key`, `content_context`, `wrap_context`                                                                                                                                                           |
| `key-set.json`        | key-set digest input                                                  | `key_set`                                                                                                                                                                                                 |
| `kdf.json`            | HKDF `info` tuples                                                    | `host_local_info`, `zone_root_info`, `zone_use_info`, `zone_confirm_info`                                                                                                                                 |
| `layout.json`         | a subsystem's layout manifest                                         | `layout_manifest`                                                                                                                                                                                         |
| `journal.json`        | a journal's `BASE`, once a prefix was deleted                         | `base`                                                                                                                                                                                                    |
| `audit.json`          | audit record, trail metadata, checkpoint, anchor, and `audit.ship`    | `audit_record`, `trail_meta`, `checkpoint`, `anchor`, `audit_ship`, `audit_ship_ack`, `audit_ship_heartbeat`, `audit_ship_heartbeat_ack`, `audit_shipped`                                                 |
| `mutation.json`       | security mutation journal entries and snapshot                        | `mutation_intent`, `mutation_commit`, `mutation_failed`, `mutation_projected`, `mutation_numbered`, `mutation_counter`, `mutation_snapshot`                                                               |
| `identity.json`       | Host identity document, succession, `INIT`, `BOOT`                    | `identity_document`, `succession_record`, `init`, `boot`                                                                                                                                                  |
| `keys.json`           | key ring journal entry, view and binding payload                      | `journal_entry`, `ring_view`, `ring_binding`                                                                                                                                                              |
| `keys-bundle.json`    | a verification bundle: its items, frontier and manifest               | `identity_item`, `key_item`, `binding_item`, `revocation_item`, `peer_item`, `peers_item`, `frontier`, `manifest`                                                                                         |
| `operation-plan.json` | plan receipt, approval and the plan body                              | `plan_receipt`, `plan_approval`, `plan_body`                                                                                                                                                              |
| `ledger-export.json`  | a ledger or zone export's archive, bundle entries and manifest        | `export_archive`, `bundle_entry`, `export_manifest`                                                                                                                                                       |
| `registration.json`   | a Host's enrollment and a space's key registration (WP-21)            | `host_enrollment_body`, `key_registration_body`                                                                                                                                                           |
| `restore.json`        | the restore marker `host/RESTORE`                                     | `restore_marker`                                                                                                                                                                                          |
| `inventory.json`      | the `inventory.report`, its heartbeat and its acknowledgement         | `inventory_report`, `inventory_heartbeat`, `inventory_ack`                                                                                                                                                |
| `authority.json`      | the Authority Plane's journals: its tokens and its state's tables     | `token_transition`, `state_change`, `state_commit`                                                                                                                                                        |
| `membership.json`     | grants, memberships, leases, task sessions and the task router        | `manifest`, `grant`, `pending`, `lease`, `task_message` and the 26 others its `root` lists                                                                                                                |
| `session.json`        | the membership session, version 2                                     | `presentation`, `open`, `proved`                                                                                                                                                                          |
| `stream.json`         | the Host stream engine's records                                      | `run_statement`, `run_end`, `records_group`, `stream_state`, `stream_signers`, `ship_message`, `ingest_answer`, `consumer_state`, `fork_mark`, `subscription`, `pruned_mark`, `stream_anchor`, `admitted` |
| `drain-receipt.json`  | the receipt a completed drain issues                                  | `drain_receipt`                                                                                                                                                                                           |

`notp.json` also registers `ref_answer`, the `GET …/refs/{name}` body, and `ref_state`, the bytes a `ref_digest` is taken over, which never travel.
It registers `get_ref_request` and `mirror_request` too, the messages of the `policy.mirror` task that carry a pull over the Host task transport.
In a mirror round, `list_ledgers_request` carries the replica's `mirror_round`, with a `fence_acknowledgement` for each tenant whose fence it holds, `cleaned` under `deleting`, and `list_ledgers_answer` carries the coordinator's fences, `mirrored_fence`.
Label 3 of `negotiate_push_request` and `commit_push_request` is retired and never reused; `expected_ref` carries the ref a push expects.
The `statement` members of the NOTP bodies are the COSE_Sign1 bytes that `head-statement.json` registers.

## Not frozen: blocked

This artifact has no normative byte shape yet, so no labels can be frozen for it.
It is owned by the phase that designs it, and no golden vector is written for it until then.

| Artifact          | Open question |
| ----------------- | ------------- |
| snapshot manifest | no byte shape |

## Admitting a registry

A registry is only admitted with samples built through the owning crate's public API, every map exercised and every optional label set by a sample, so no label is frozen before the code that writes it.
`audit.json` holds what an Audit Plane receives: `audit_ship` carries one trail's records and seals, its tenant, a zone only when it has one, and the trail's `handover` record when it starts there after another Audit Plane; `audit_ship_heartbeat` carries the Host's `boot_id`, its generation and each trail's last sequence and checkpoint.
`registration.json` and `membership.json` hold what a Control Plane receives: a Host's enrollment, a space's key registration, and the grants, memberships and task sessions under them.
