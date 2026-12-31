<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Legacy volume fixtures

Each directory under `v1/` is a volume fragment.
`v1/data`, a Control Plane's whole data, is read back by `tests/legacy_fixtures.rs`; the catalog alone by `tests/legacy_catalog.rs`:

| Fragment     | Written by                                             | Read by                                                                           |
| ------------ | ------------------------------------------------------ | --------------------------------------------------------------------------------- |
| `v1/catalog` | the current catalog: a zone and a ledger of `platform` | `FileCatalog`, which must list the same zone and ledger under `tenants/platform/` |

`PERMGUARD_CAPTURE_LEGACY_FIXTURES=1` rewrites the catalog fragment from the current code, once per layout version and reviewed, never to make a failing test pass.
It was last rewritten for Permguard IDs (iteration 3), whose clean break left no tenant `application` to read.
