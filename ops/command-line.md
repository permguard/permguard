<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The command inventory

Every command the `permguard` command line answers, and every command its specification names that it does not answer yet, one row each.
The test `test_the_command_tree_is_the_inventory` of `crates/permguard-cli/src/args.rs` reads these tables and walks the command tree against them: a command added, removed or renamed on either side fails it, so this page is the inventory rather than a count.

The **Command** cell is the command's path, without its arguments.
The **Grant** cell is the operation the Host checks for it, as the Host names its operations (`keys.admin` where the specification says `keys.manage`, for instance), or that it needs none of the Host's: `public`, `local` (the command line's own state), `transport` (the connection's proof alone), `offline` (a stopped server's volume), `—` (a workspace command whose plane checks its own grants).
`host holds` works offline on a stopped server's volume (WP-7.3c); the catalog's online `holds` commands wait for a catalog route.
The **State** cell is one of:

- `present`: the command line answers it;
- `server`: an offline tool of each server binary, not of this command line;
- `absent`: a later package adds it, named in **Why**;
- `blocked`: no package can add it yet, for the reason in **Why**.

## Workspace

| Command         | Grant               | State   | Why |
| --------------- | ------------------- | ------- | --- |
| `init`          | —                   | present |     |
| `remote add`    | —                   | present |     |
| `remote list`   | —                   | present |     |
| `remote remove` | —                   | present |     |
| `remote trust`  | —                   | present |     |
| `clone`         | —                   | present |     |
| `checkout`      | —                   | present |     |
| `pull`          | —                   | present |     |
| `refresh`       | —                   | present |     |
| `validate`      | —                   | present |     |
| `plan`          | —                   | present |     |
| `apply`         | —                   | present |     |
| `test`          | —                   | present |     |
| `history`       | —                   | present |     |
| `status`        | —                   | present |     |
| `verify`        | —                   | present |     |
| `objects list`  | —                   | present |     |
| `objects cat`   | —                   | present |     |
| `objects prune` | —                   | present |     |
| `check`         | `decision.evaluate` | present |     |

## Catalog

`zones` and `ledgers` take `--tenant`, the tenant of the zones they name: `application` when left out, or a UUID; a zone is never created under `administration`.
`tenants fence <tenant> --state open|suspended|deleting` fences a tenant on the Control Plane, `status` lists its participant replicas and what each acknowledged, and `exclude` takes a replica out of a deletion on its own barrier.
Under `operations.dual_control` a `stopped` barrier takes a second principal: `exclude` without `--plan` plans it and is refused `plan_approvals_missing` naming the plan, another principal holding `tenants.fence` runs `tenants fence approve <tenant> <plan>`, and the planner runs `exclude` again with `--plan`.

| Command                 | Grant           | State   | Why                                                                                                  |
| ----------------------- | --------------- | ------- | ---------------------------------------------------------------------------------------------------- |
| `zones create`          | `zones.write`   | present |                                                                                                      |
| `zones list`            | `catalog.read`  | present |                                                                                                      |
| `zones get`             | `catalog.read`  | present |                                                                                                      |
| `zones update`          | `zones.write`   | present |                                                                                                      |
| `zones delete`          | `zones.write`   | present |                                                                                                      |
| `ledgers create`        | `catalog.write` | present |                                                                                                      |
| `ledgers list`          | `catalog.read`  | present |                                                                                                      |
| `ledgers get`           | `catalog.read`  | present |                                                                                                      |
| `ledgers update`        | `catalog.write` | present |                                                                                                      |
| `ledgers delete`        | `catalog.write` | present |                                                                                                      |
| `ledgers archive`       | `catalog.write` | present |                                                                                                      |
| `ledgers restore`       | `catalog.write` | present |                                                                                                      |
| `tenants fence`         | `tenants.fence` | present |                                                                                                      |
| `tenants fence status`  | `tenants.fence` | present |                                                                                                      |
| `tenants fence exclude` | `tenants.fence` | present |                                                                                                      |
| `tenants fence approve` | `tenants.fence` | present |                                                                                                      |
| `holds add`             | `catalog.hold`  | blocked | the catalog serves no holds route and `catalog.hold` is no operation yet; `host holds` works offline |
| `holds list`            | `catalog.hold`  | blocked | the catalog serves no holds route and `catalog.hold` is no operation yet; `host holds` works offline |
| `holds release`         | `catalog.hold`  | blocked | the catalog serves no holds route and `catalog.hold` is no operation yet; `host holds` works offline |
| `tombstones list`       | `catalog.read`  | blocked | the catalog serves no tombstones route yet                                                           |
| `host holds add`        | offline         | present |                                                                                                      |
| `host holds list`       | offline         | present |                                                                                                      |
| `host holds release`    | offline         | present |                                                                                                      |
| `host holds verify`     | offline         | present |                                                                                                      |

## Evidence

`check`, `test --remote`, `decisions` and `events` take `--tenant` beside `--zone`, `application` when left out, or the workspace's tenant when the workspace names the zone; `decisions` takes it beside `--pdp` too.
Only that tenant's data is read or decided: a zone of another tenant is one the Plane does not hold.

| Command                       | Grant           | State   | Why |
| ----------------------------- | --------------- | ------- | --- |
| `decisions list`              | `evidence.read` | present |     |
| `decisions tail`              | `evidence.read` | present |     |
| `decisions get`               | `evidence.read` | present |     |
| `decisions signers`           | `evidence.read` | present |     |
| `decisions export`            | `evidence.read` | present |     |
| `decisions verify`            | offline         | present |     |
| `events list`                 | `evidence.read` | present |     |
| `events tail`                 | `evidence.read` | present |     |
| `events get`                  | `evidence.read` | present |     |
| `events signers`              | `evidence.read` | present |     |
| `events export`               | `evidence.read` | present |     |
| `events verify`               | offline         | present |     |
| `evidence anchors`            | `streams.read`  | present |     |
| `evidence rotate-cursor-root` | offline         | present |     |

## Host identity

| Command                         | Grant            | State   | Why |
| ------------------------------- | ---------------- | ------- | --- |
| `host identity provision`       | offline          | present |     |
| `host identity show`            | transport        | present |     |
| `host identity verify`          | transport        | present |     |
| `host identity rotate`          | `identity.admin` | present |     |
| `host identity reset plan`      | `identity.admin` | present |     |
| `host identity reset run`       | `identity.admin` | present |     |
| `host authority trust`          | `identity.admin` | present |     |
| `host attestation show`         | `identity.read`  | present |     |
| `host spaces remove`            | offline          | present |     |

## Membership

| Command                        | Grant              | State   | Why |
| ------------------------------ | ------------------ | ------- | --- |
| `host members grants create`   | `members.grant`    | present |     |
| `host members grants list`     | `membership.read`  | present |     |
| `host members grants get`      | `membership.read`  | present |     |
| `host members grants suspend`  | `members.revoke`   | present |     |
| `host members grants resume`   | `members.revoke`   | present |     |
| `host members grants revoke`   | `members.revoke`   | present |     |
| `host members pending`         | `membership.read`  | present |     |
| `host members approve`         | `members.approve`  | present |     |
| `host members reject`          | `members.approve`  | present |     |
| `host members list`            | `membership.read`  | present |     |
| `host members get`             | `membership.read`  | present |     |
| `host members sync`            | `membership.admin` | present |     |
| `host members suspend`         | `members.revoke`   | present |     |
| `host members resume`          | `members.revoke`   | present |     |
| `host members fence`           | `members.revoke`   | present |     |
| `host members record`          | `membership.admin` | present |     |
| `host members revoke plan`     | `members.revoke`   | present |     |
| `host members revoke run`      | `members.revoke`   | present |     |
| `host members control replace` | `membership.admin` | present |     |
| `host members control release` | `membership.admin` | present |     |
| `host members sessions`        | `membership.read`  | present |     |
| `host members verify`          | `membership.read`  | present |     |

## Keys and secrets

| Command                       | Grant            | State   | Why                                                                                           |
| ----------------------------- | ---------------- | ------- | --------------------------------------------------------------------------------------------- |
| `host keys list`              | `keys.read`      | present |                                                                                               |
| `host keys show`              | public           | present |                                                                                               |
| `host keys rotate`            | `keys.admin`     | present |                                                                                               |
| `host keys revoke plan`       | `keys.admin`     | present |                                                                                               |
| `host keys revoke run`        | `keys.admin`     | present |                                                                                               |
| `host keys bundle export`     | `keys.read`      | present |                                                                                               |
| `keys export`                 | offline          | server  |                                                                                               |
| `host secrets list`           | `secrets.read`   | blocked | the Host API serves no secrets route: its request and answer are not fixed by any package yet |
| `host secrets witness verify` | `secrets.read`   | blocked | the Host API serves no secrets route: its request and answer are not fixed by any package yet |
| `host secrets rotate`         | `secrets.manage` | blocked | the Host API serves no secrets route: its request and answer are not fixed by any package yet |

## Service accounts and access tokens (`authority`)

The Authority Plane's service accounts of each tenant and their access keys, the tokens it issued, the authorities it trusts, its rights table and its built-in roles, at the address the Platform Plane publishes for it (`--platform-endpoint`, `--platform`); the client a command line acts as obtains its tokens as `2-security/7` says.
A secret key is written once to a new file only its owner reads, and never printed.

| Command                              | Grant                       | State   | Why |
| ------------------------------------ | --------------------------- | ------- | --- |
| `authority service-accounts list`    | `accounts.read`             | present |     |
| `authority service-accounts get`     | `accounts.read`             | present |     |
| `authority service-accounts create`  | `accounts.write`            | present |     |
| `authority service-accounts update`  | `accounts.write`            | present |     |
| `authority service-accounts suspend` | `accounts.write`            | present |     |
| `authority service-accounts resume`  | `accounts.write`            | present |     |
| `authority service-accounts delete`  | `accounts.write`            | present |     |
| `authority keys list`                | `accounts.read`             | present |     |
| `authority keys create`              | `accounts.write`            | present |     |
| `authority keys delete`              | `accounts.write`            | present |     |
| `authority tokens list`              | `tokens.read`               | present |     |
| `authority tokens revoke`            | `tokens.revoke`, or its own | present |     |
| `authority token`                    | the access key              | present |     |
| `authority token forget`             | none                        | present |     |
| `authority token revoke`             | its own token               | present |     |
| `authority whoami`                   | none                        | present |     |
| `authority attestations list`        | `attestations.read`         | present |     |
| `authority attestations get`         | `attestations.read`         | present |     |
| `authority attestations set`         | `attestations.write`        | present |     |
| `authority attestations disable`     | `attestations.write`        | present |     |
| `authority attestations enable`      | `attestations.write`        | present |     |
| `authority attestations retire`      | `attestations.write`        | present |     |
| `authority attestations export`      | `attestations.read`         | present |     |
| `authority attestations apply`       | `attestations.write`        | present |     |
| `authority rights list`              | `rights.read`               | present |     |
| `authority rights get`               | `rights.read`, or its own   | present |     |
| `authority rights set`               | `rights.write`              | present |     |
| `authority rights delete`            | `rights.write`              | present |     |
| `authority rights explain`           | `rights.read`, or its own   | present |     |
| `authority rights export`            | `rights.read`               | present |     |
| `authority rights apply`             | `rights.write`              | present |     |
| `authority rights bootstrap`         | offline                     | present |     |
| `authority roles list`               | `rights.read`               | present |     |
| `authority roles get`                | `rights.read`               | present |     |
| `authority plans get`                | the planner, or an approver | present |     |
| `authority plans approve`            | the change's operation      | present |     |
| `authority admin-key`                | offline                     | present |     |

## Offline provisioning

| Command                 | Grant   | State   | Why |
| ----------------------- | ------- | ------- | --- |
| `host grants bootstrap` | offline | present |     |

## Audit

| Command                  | Grant              | State   | Why |
| ------------------------ | ------------------ | ------- | --- |
| `host audit query`       | `audit.read`       | present |     |
| `host audit checkpoints` | `audit.read`       | present |     |
| `host audit checkpoint`  | `audit.checkpoint` | present |     |
| `host audit export`      | `audit.read`       | present |     |
| `host audit copy`        | offline            | present |     |
| `audit verify`           | offline            | server  |     |

## Inventory

What every Host of the partition reports it runs, read at the Inventory Plane the Platform Plane names, with a token toward it.

| Command          | Grant            | State   | Why |
| ---------------- | ---------------- | ------- | --- |
| `inventory show` | `inventory.read` | present |     |
| `inventory host` | `inventory.read` | present |     |

## Streams

| Command                      | Grant              | State   | Why                                                           |
| ---------------------------- | ------------------ | ------- | ------------------------------------------------------------- |
| `host streams list`          | `streams.read`     | present |                                                               |
| `host streams frontier`      | `streams.read`     | present |                                                               |
| `host streams signers`       | `streams.read`     | present |                                                               |
| `host streams runs`          | `streams.read`     | present |                                                               |
| `host streams subscriptions` | `streams.read`     | present |                                                               |
| `host streams gaps`          | `streams.read`     | present |                                                               |
| `host streams anchors`       | `streams.read`     | present |                                                               |
| `host imports gaps accept`   | `membership.admin` | present |                                                               |
| `streams verify`             | offline            | blocked | no package of this plan schedules the offline stream verifier |

## Audit Plane

| Command          | Grant        | State   | Why |
| ---------------- | ------------ | ------- | --- |
| `audit trails`   | `audit.read` | present |     |
| `audit records`  | `audit.read` | present |     |
| `audit export`   | `audit.read` | present |     |
| `audit query`    | `audit.read` | present |     |
| `audit hosts`    | `audit.read` | present |     |

## Configuration and discovery

| Command                 | Grant         | State   | Why |
| ----------------------- | ------------- | ------- | --- |
| `inspect`               | transport     | present |     |
| `discover`              | transport     | present |     |
| `platform show`         | transport     | present |     |
| `host config show`      | `config.read` | present |     |
| `config show`           | local         | present |     |
| `config get`            | local         | present |     |
| `config set`            | local         | present |     |
| `config reset`          | local         | present |     |
| `config resolve add`    | local         | present |     |
| `config resolve list`   | local         | present |     |
| `config resolve remove` | local         | present |     |
| `version`               | local         | present |     |
| `completion`            | local         | present |     |

## Lifecycle

| Command                  | Grant                                                                                                     | State   | Why                                                                                               |
| ------------------------ | --------------------------------------------------------------------------------------------------------- | ------- | ------------------------------------------------------------------------------------------------- |
| `host status`            | `lifecycle.read`                                                                                          | present |                                                                                                   |
| `host drain`             | `lifecycle.manage`                                                                                        | blocked | the Host API serves no drain route: its request and answer are not fixed by any package yet       |
| `host maintenance enter` | `lifecycle.manage`                                                                                        | blocked | the Host API serves no maintenance route: its request and answer are not fixed by any package yet |
| `host maintenance exit`  | `lifecycle.manage`                                                                                        | blocked | the Host API serves no maintenance route: its request and answer are not fixed by any package yet |
| `host plans list`        | grant of the planned operation                                                                            | present |                                                                                                   |
| `host plans approve`     | grant of the planned operation                                                                            | present |                                                                                                   |
| `reclaim run`            | `membership.read`, `streams.read` on the coordinator's space (`--space`); the namespace's Kubernetes Role | present |                                                                                                   |

## Backup, restore and migration

| Command                     | Grant             | State   | Why |
| --------------------------- | ----------------- | ------- | --- |
| `host backup prepare`       | `backup.manage`   | present |     |
| `host backup finalize`      | `backup.manage`   | present |     |
| `host backup abort`         | `backup.manage`   | present |     |
| `host backup list`          | `backup.read`     | present |     |
| `backup verify`             | offline           | present |     |
| `restore plan`              | recovery operator | present |     |
| `restore run`               | recovery operator | present |     |
| `restore reconcile`         | recovery operator | present |     |
| `restore reconcile approve` | recovery operator | present |     |
| `migrate plan`              | recovery operator | present |     |
| `migrate run`               | recovery operator | present |     |
| `migrate status`            | recovery operator | present |     |
| `migrate rollback`          | recovery operator | present |     |
| `migrate import`            | recovery operator | present |     |
| `ledgers export`            | `catalog.read`    | present |     |
| `ledgers import`            | `policy.push`     | present |     |
| `zones export`              | `catalog.read`    | present |     |
| `zones import`              | `policy.push`     | present |     |

## Garbage collection and pressure

| Command              | Grant          | State   | Why                                                                                           |
| -------------------- | -------------- | ------- | --------------------------------------------------------------------------------------------- |
| `gc objects plan`    | `gc.manage`    | present |                                                                                               |
| `gc objects run`     | `gc.manage`    | present |                                                                                               |
| `gc tenant plan`     | `gc.manage`    | present |                                                                                               |
| `gc tenant run`      | `gc.manage`    | present |                                                                                               |
| `gc mirrors plan`    | `gc.manage`    | blocked | the Host serves no such gc job: its sweep runs in the background only                         |
| `gc mirrors run`     | `gc.manage`    | blocked | the Host serves no such gc job: its sweep runs in the background only                         |
| `gc imports plan`    | `gc.manage`    | blocked | the Host serves no such gc job: its sweep runs in the background only                         |
| `gc imports run`     | `gc.manage`    | blocked | the Host serves no such gc job: its sweep runs in the background only                         |
| `gc streams plan`    | `gc.manage`    | blocked | the Host serves no such gc job: its sweep runs in the background only                         |
| `gc streams run`     | `gc.manage`    | blocked | the Host serves no such gc job: its sweep runs in the background only                         |
| `storage quota show` | `storage.read` | blocked | the Host API serves no storage route: its request and answer are not fixed by any package yet |
| `storage probe`      | `storage.read` | blocked | the Host API serves no storage route: its request and answer are not fixed by any package yet |
