<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The baseline volume

`baseline-8390f612/volume` is the whole working directory an all-in-one of commit `8390f612` left behind, captured once by `scripts/capture-baseline-volume.sh`.
`baseline-8390f612/capture.json` records what that server answered and when the capture was taken.

`tests/baseline_volume.rs` starts this build's `permguard-all-in-one` on a copy of the volume, and reads only two of the baseline's stores: its legacy audit chain and the Host's own operations ring.
The start is refused until the pseudonym key version the chain was sealed under is raised; the server then migrates both (`audit-legacy`, `keys-host-operations`), `migrate finalize` removes their old generations, and `volume verify` and `audit verify` pass.
Nothing else of the baseline is read: its catalog, its mirrors, its Control and Data Plane rings, the Data Plane's decision spool and event journals stay on the volume as the baseline left them, and none of its ledgers is served.

The private keys under `volume/operations/keys/` and the secrets under `volume/operations/secrets/` are throwaway development material.
The baseline's `autogenerate: true` minted them seconds before the capture, nothing outside this fixture trusts them, and they sign and protect nothing but the fixture itself.
A secret scanner that reports them reports this fixture, not a credential.

The volume is kept byte for byte as the baseline wrote it, apart from every `LOCK` emptied and empty directories removed: change nothing inside it by hand.
Capture it again only with the script, and the test's expectations with it.
