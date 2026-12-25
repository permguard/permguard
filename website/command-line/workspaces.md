---
pageClass: pg-page-concepts
title: Workspaces & Policies
description: Create a workspace, prove its policies offline, publish them to a ledger and keep it in sync with the permguard CLI.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero pgx-cli-hero">
  <div class="pgx-kicker">Command Line</div>
  <h1>Author, prove, publish, pull.</h1>
  <p>A workspace is a folder of policy files on your machine, bound to one ledger on a Control Plane.</p>
</div>

You write policies as files in a workspace, check and test them offline, and publish them as one signed commit to a ledger.
The workspace keeps its own state and a local copy of the ledger's objects in `.permguard/`, so most commands here run without a server.
Only `clone`, `checkout`, `pull`, `apply`, `verify` and `test --remote` reach a Plane.

## A typical workflow

<div class="pgx-cli-steps" role="img" aria-label="The workspace workflow: init creates the workspace, validate and test prove it offline, checkout binds it to a ledger, plan shows the change, and apply publishes it as a signed commit.">
  <article><b>01</b><strong>Create</strong><span><code>init</code></span></article>
  <article><b>02</b><strong>Prove offline</strong><span><code>validate</code> · <code>test</code></span></article>
  <article><b>03</b><strong>Bind</strong><span><code>checkout</code></span></article>
  <article><b>04</b><strong>Review</strong><span><code>plan</code></span></article>
  <article class="pgx-cli-steps__accent"><b>05</b><strong>Publish</strong><span><code>apply</code></span></article>
</div>

```sh
permguard -w ./policies init quickstart --language cedar
permguard -w ./policies validate
permguard -w ./policies test

permguard zones create quickstart
permguard ledgers create policies --zone quickstart
permguard -w ./policies remote add origin permguard://acme.com/global/eu-west-1/platform/control-plane/billing
permguard -w ./policies checkout origin/tenants/platform/profile/native/zones/quickstart/ledgers/policies
permguard -w ./policies plan
permguard -w ./policies apply -m "first policy"
```

The commands that reach a Plane need the Platform Plane, its anchor and a credential configured, and `zones` and `ledgers` the Control Plane's identifier: see [Configuration](./configuration).
The steps nest: `validate` runs `refresh` first, `plan` runs `validate`, and `apply` runs `plan` before it pushes.
[Getting Started](../how-it-works/getting-started) runs this flow end to end with a policy, a request and a test case.

## init

Initializes a workspace in the working directory.

```sh
permguard init [OPTIONS] [NAME]
```

| Argument or flag        | Meaning                                                             |
| ----------------------- | ------------------------------------------------------------------- |
| `[NAME]`                | the workspace name written into the manifest; `permguard-workspace` |
| `--language <LANGUAGE>` | the languages to author in, comma separated; `cedar` by default     |

```sh
permguard init release-pipeline --language cedar,rego
```

`init` also writes `.permguardignore`, the list of files and folders no build reads, read as `.gitignore` reads its patterns.
It starts with `requests/` and `tests/` among them, and a workspace starts on the ref `main`.

## remote

Manages the named Control Planes a workspace knows, each by its identifier.

```sh
permguard remote add [OPTIONS] <NAME> <IDENTIFIER>
permguard remote list [OPTIONS]
permguard remote remove [OPTIONS] <NAME>
permguard remote trust [OPTIONS] --identity <FINGERPRINT> <NAME>
```

| Command         | What it does                                                                                   |
| --------------- | ---------------------------------------------------------------------------------------------- |
| `remote add`    | adds, or replaces, a remote: a Control Plane, by its identifier, proved before it is kept      |
| `remote list`   | lists the remotes, each with its identifier, its `--url` and the Host identity it is pinned to |
| `remote remove` | removes a remote by name                                                                       |
| `remote trust`  | pins a remote again to its Host identity, after its operator reset that identity               |

| Argument or flag           | Meaning                                                                                            |
| -------------------------- | -------------------------------------------------------------------------------------------------- |
| `<IDENTIFIER>`             | `add`: the Control Plane, `permguard://<org>/<partition>/<region>/<tenant>/control-plane[/<name>]` |
| `--url <URL>`              | `add`: where it is reached, `https://host[:port][/prefix]`, instead of resolving the identifier    |
| `--identity <FINGERPRINT>` | `add`, `trust`: the Host identity to pin, as `permguard host identity provision` printed it        |

```sh
permguard remote add origin permguard://acme.com/global/eu-west-1/platform/control-plane/billing
permguard remote add origin permguard://acme.com/global/eu-west-1/platform/control-plane/billing \
  --url https://gw.acme.com/billing-cp --identity sha256:21fe…
permguard remote list -o json | jq '.remotes[].name'
```

The remote is reached at its `--url`, else where its identifier resolves (see [Configuration](./configuration#where-a-plane-is-reached)), and `add` reaches it once to check its proof before keeping it.
What it prints, from a run against an all-in-one whose Control Plane listens on port 26443:

```text
Remote added. `origin` -> permguard://cluster.local/global/local-region/platform/control-plane at https://localhost:26443 (its proof verified)
  pinned to sha256:5b594ec2e7feacba3095bd642fb1fd3cbe4888391161da15edbdab2ac48255e6
```

### The Host identity a remote is pinned to

A remote is trusted twice: as the identifier it names, and through the Host identity that signs for its Control Plane.

At every new connection the Control Plane gives a first-contact proof: its credential, and a signature by its key over a challenge of this run's, the identifier, its Host identity's fingerprint and the digest of its key ring.
The CLI checks that the credential chains to an authority the Authority Plane publishes for that identifier, under `auth.client.platform_anchor`, and that the identifier proved is the one the remote names.
The proof is checked on a connection that carries no credential: no token is asked or sent before it holds.
Without `auth.client.platform_anchor` no proof can be checked, so every workspace remote is refused; a gateway that routes the remote to another Control Plane is refused too, since its proof names another identifier.

`--identity` pins the Host identity: the fingerprint `permguard host identity provision` printed, which the Host's operator reads with `permguard host identity show`.
Every `clone`, `checkout`, `pull`, `apply` and `verify` then checks what the remote presents against the pin, and verifies the ledger's signed heads only with the keys that identity vouches for.
A remote serving keys of its own is refused before anything is fetched.

The first contact with a remote that has no pin shows its fingerprint and asks, at a terminal.
A script names the fingerprint with the global `--accept-identity`, and a run with neither is refused `identity_unpinned`.
The Host rotating its keys, or its identity, needs no question.
An identity reset starts a new chain: the remote is refused `identity_mismatch` until `remote trust` pins the fingerprint its operator gives.

```sh
permguard --accept-identity sha256:21fe… clone permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline
permguard remote trust origin --identity sha256:9c04…
```

`pull`, `apply` and `verify` go to the remote the tracked ledger names, ask their token for its identifier, and refuse `--control-plane` and `--control-endpoint`, which name another Control Plane.
When the workspace no longer knows that remote, they are refused until a remote of that name is added again, and `remote remove` warns of it.

## clone and checkout

A ledger is named by a reference: the identifier of the Control Plane that holds it, then its tenant, the resource profile `native`, its zone and its name.
`clone` copies a remote ledger into a new workspace directory; `checkout` binds the current workspace to a ledger and materializes it.

```sh
permguard clone [OPTIONS] <REFERENCE> [DIRECTORY]
permguard checkout [OPTIONS] <REFERENCE>
```

| Argument or flag | Meaning                                                                                                                        |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `<REFERENCE>`    | `clone`: `permguard://…/<tenant>/control-plane[/<name>]/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>[@<ref>]` |
| `<REFERENCE>`    | `checkout`: `<remote>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>[@<ref>]`, or the full reference            |
| `[DIRECTORY]`    | `clone`: where to clone; the ledger name by default                                                                            |
| `--url <URL>`    | `clone`: where the Control Plane is reached, instead of resolving its identifier; kept as `origin`'s                           |

| Part               | Meaning                                                                                | Example                                                                |
| ------------------ | -------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Control Plane      | the identifier of the Control Plane that holds the ledger, or a remote's name          | `permguard://acme.com/global/eu-west-1/platform/control-plane/billing` |
| `tenants/<tenant>` | the tenant the zone belongs to: `platform` unless created under another, an Account ID | `tenants/platform`                                                     |
| `profile/native`   | the resource profile, always `native`                                                  | `profile/native`                                                       |
| `zones/<zone>`     | the zone, by name or id                                                                | `zones/delivery`                                                       |
| `ledgers/<ledger>` | the ledger, by name or id                                                              | `ledgers/release-pipeline`                                             |
| `@<ref>`           | the ref, optional                                                                      | `@main`                                                                |

```sh
permguard clone permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline ./release-pipeline
permguard checkout origin/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main
```

A reference is not an identifier: the token's `resource` is its identifier part alone, the Control Plane's, and `clone` and `checkout` refuse a reference to any other kind of Plane.
`origin/…` stands for the identifier `origin` was added with, so the full reference and `origin/tenants/platform/…` name the same ledger.
`clone` refuses a destination that exists and is not empty.
A clone stopped before it finished, by Ctrl-C or a signal, leaves its destination marked: the next clone into it says so, and the way out is to remove the folder and clone again.

## refresh and validate

`refresh` scans the sources and builds the local snapshot; `validate` is `refresh` plus every local check: the manifest, the identities and duplicates.

```sh
permguard refresh [OPTIONS]
permguard validate [OPTIONS]
```

```sh
permguard validate
permguard refresh -o json | jq '.root'
```

With `workspace.one_policy_per_file` set to `true`, the build refuses a policy file that holds more than one policy; see [Configuration](./configuration#the-configuration-file).

## test

Checks that the policies decide what the test cases say they decide, offline, with the same engines a Data Plane runs.

```sh
permguard test [OPTIONS] [PATH]...
```

| Argument or flag      | Meaning                                                                     |
| --------------------- | --------------------------------------------------------------------------- |
| `[PATH]...`           | the case files or folders to run; the workspace's `tests` folder by default |
| `--name <PATTERN>`    | only the cases whose name contains this text                                |
| `--profile <PROFILE>` | asks every case under this profile, whatever its request names              |
| `--list`              | lists the cases and what they expect, and decides nothing                   |
| `--remote`            | asks the tracked Data Plane instead of deciding here                        |
| `--tenant <TENANT>`   | the tenant of the zone `--zone` names: `platform` when left out             |
| `--zone <ZONE>`       | the zone to ask, overriding the workspace                                   |
| `--ledger <LEDGER>`   | the ledger to ask, overriding the workspace                                 |

```sh
permguard test
permguard test tests/release.yml
permguard test --name separation -v
permguard test --remote --tenant 1048293746102938 --zone delivery --ledger release-pipeline
permguard test -o json | jq '.failed'
```

With `--remote`, the Data Plane asked is `data-plane.identifier`, and each case names the ledger's tenant beside its zone: the workspace's, or `--tenant` beside `--zone`.

A run with a failing case exits 2, so a pipeline stops on it.
Each occurrence's `event.type` is read as the plane reads it: a type the plane does not accept, or a version the partition's manifest does not declare as its input, is refused `event_type_unsupported`, and a version 2 occurrence is decided on a version 2 partition.

## plan and apply

`plan` shows what `apply` would change, the working tree against the tracked head, offline.
`apply` plans, then pushes the change to the remote ledger as one commit.

```sh
permguard plan [OPTIONS]
permguard apply [OPTIONS]
```

| Flag                      | Meaning                                                      |
| ------------------------- | ------------------------------------------------------------ |
| `-m, --message <MESSAGE>` | `apply`: the commit message, never empty; `apply` by default |

```sh
permguard plan
permguard apply -m "require a signed artifact before approval"
```

## pull

Fetches the latest changes of the tracked ledger, verifies them, and lands them in the working tree.

```sh
permguard pull [OPTIONS]
```

| Flag         | Meaning                                                                                                        |
| ------------ | -------------------------------------------------------------------------------------------------------------- |
| `--resolved` | accepts the working tree as already reconciled with the incoming head: use it after merging a conflict by hand |

```sh
permguard pull -v
permguard pull --resolved
```

Without `--resolved`, a file changed both locally and in the incoming head is refused rather than overwritten.
A file deleted locally and changed in the incoming head is refused too, and so is an un-aliased policy deleted locally when the incoming head removed it and added an un-aliased policy beside it, since an edit of an un-aliased policy gives it a new name; `--resolved` keeps the deletion.
A file the incoming head holds at a path the workspace's `.permguardignore` hides is refused, `--resolved` or not, naming the path and the entry: the build would never read it, and the next `apply` would delete it from the ledger.

## status and history

`status` shows what the workspace tracks, its reference with the tenant, and where it stands, offline; `history` shows the commit history of the tracked ref, newest first.

```sh
permguard status [OPTIONS]
permguard history [OPTIONS]
```

| Flag          | Meaning                                                          |
| ------------- | ---------------------------------------------------------------- |
| `--limit <N>` | `history`: at most this many commits; the whole chain by default |

```sh
permguard status
permguard history --limit 5
permguard history -o json | jq '.commits[].commit'
```

## verify

Verifies the remote head statement and the local closure: the objects the head reaches.

```sh
permguard verify [OPTIONS]
```

```sh
permguard verify -o json
```

A head or closure that does not verify exits 2.

## objects

Inspects the local object store, where every object is named by its digest.

```sh
permguard objects list [OPTIONS]
permguard objects prune [OPTIONS]
permguard objects cat [OPTIONS] <DIGEST>
```

| Command         | What it does                                                                                      |
| --------------- | ------------------------------------------------------------------------------------------------- |
| `objects list`  | lists every object, its kind, and who reaches it                                                  |
| `objects prune` | removes objects nothing reaches: an interrupted pull, a snapshot nobody applied, a passed version |
| `objects cat`   | prints one object; by default a blob's content                                                    |

| Flag        | Meaning                                                             |
| ----------- | ------------------------------------------------------------------- |
| `--tracked` | `list`: only objects reachable from the tracked remote head         |
| `--staged`  | `list`: only objects reachable from the staged snapshot             |
| `--dry-run` | `prune`: reports what would go, and removes nothing                 |
| `--raw`     | `cat`: the exact stored bytes, canonical CBOR, for piping           |
| `--content` | `cat`: a blob's payload, nothing else                               |
| `--inspect` | `cat`: every field, as a structured report                          |
| `--human`   | `cat`: a reading for people: commits like a log, trees as a listing |

```sh
permguard objects list --tracked -o json | jq '.objects[].digest'
permguard objects prune --dry-run
permguard objects cat sha256:0d757bf6828225c716b7b49cda3bde7f5087ca49ed582b85d7ae38ad38e9ee26 --human
```

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./configuration"><span>Previous</span><strong><b aria-hidden="true">←</b> Configuration</strong></a>
  <a class="pgx-pager__next" href="./zones-and-ledgers"><span>Next</span><strong>Zones &amp; Ledgers <b aria-hidden="true">→</b></strong></a>
</nav>
