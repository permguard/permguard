<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Legacy volume fixtures

Each directory under `v1/` is a volume fragment, read back by `tests/legacy_fixtures.rs`:

| Fragment     | Written by                                                | Read by                                                                                                            |
| ------------ | --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `v1/catalog` | the current catalog: a zone and a ledger of `application` | `FileCatalog`, which must list the same zone and ledger under `tenants/application/`                               |
| `v1/keys`    | the current key manager                                   | `DirectoryKeyManager`, which must sign with the captured key; the migration into the Host's `host.operations` ring |
| `v1/audit`   | the JSON-lines audit sink, which no build carries: frozen | the Host's legacy reader, which verifies the trail and its seal under the captured sealing key                     |

`PERMGUARD_CAPTURE_LEGACY_FIXTURES=1` rewrites the catalog and key ring fragments from the current code, once per layout version and reviewed, never to make a failing test pass; the audit fragment has no writer left to capture it again.
`permguard-runtime` (`src/checkpoints.rs`) and `permguard-server` (`tests/audit_verify.rs`) read the audit fragment too.

The private keys under `v1/keys/` and `v1/audit/keys/` are throwaway test keys.
The test minted them at capture time, nothing outside this fixture trusts them, and they sign nothing but the fixture itself.

Git does not keep file modes, so a checkout holds these keys world-readable while the key manager writes them with mode `0600`.
A later change that refuses world-readable keys has to account for this fixture.
