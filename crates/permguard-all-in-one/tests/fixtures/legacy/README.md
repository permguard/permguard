<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Volumes an earlier release left

Never written by hand: each was left by the release it is named after, and its tests copy it before they use it.

## v0.4.4-space-removal

Three volumes as `permguard host spaces remove` of v0.4.4 left them, built from the tag with the `crash-points` feature and killed in the removal of an Authority Plane's space that held one file, `data/held`.
Each `<name>.plane_id` is the space it was removing.
The volumes hold no Host identity and no key.

| Volume       | `PERMGUARD_CRASH_AT`            | What is left                                         |
| ------------ | ------------------------------- | ---------------------------------------------------- |
| `unrecorded` | `mutation.numbered`             | the space whole, the removal open and not recorded   |
| `named`      | `view.temp_written`, third pass | the space's directory gone, the registry not written |
| `unnamed`    | `mutation.applied`              | the registry written, the removal not committed      |
