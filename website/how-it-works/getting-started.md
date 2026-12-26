---
pageClass: pg-page-concepts
title: Getting Started
description: Create, test, publish and evaluate a Permguard policy in a few minutes.
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero">
  <div class="pgx-kicker">Getting started</div>
  <h1>Policy to decision.</h1>
  <p>Create one Cedar policy, prove it locally, publish it and ask the Data Plane.</p>
</div>

<div class="pgx-runline" aria-label="The quickstart moves through create, test, publish and decide.">
  <span>Create</span><i></i><span>Test</span><i></i><span>Publish</span><i></i><span>Decide</span>
</div>

You need the [Permguard CLI](./install), Docker and `jq`.

## 1. Start Permguard

Run the all-in-one image from GHCR with the TLS development configuration of the same release, the release your CLI reports.

```sh
VERSION="$(permguard version -o json | jq -r .version)"
curl -fsSLo permguard.yml \
  "https://raw.githubusercontent.com/permguard/permguard/v${VERSION}/crates/permguard-all-in-one/config.docker-tls.yml"

docker run -d --name permguard \
  -p 5443:5443 -p 6443:6443 -p 7443:7443 -p 8443:8443 -p 11443:11443 \
  -v "$PWD/permguard.yml:/etc/permguard/config.yml:ro" \
  ghcr.io/permguard/permguard/all-in-one:${VERSION}
```

One process runs all six Planes: the Platform Plane on `:11443`, the Authority Plane on `:8443`, the Control Plane on `:6443`, the Data Plane on `:7443`, and the Audit and Inventory Planes inside it.
At its first start it writes a local certificate authority, a certificate for each Plane, and the certificates of two people its Authority Plane trusts: an administrator of type `administration` and a developer of type `application`, both of the tenant `platform`.
The configuration runs under the `development` profile: never expose it.
The same image is on Docker Hub as `permguard/all-in-one`; see [Containers](./container-images).

## 2. Sign in as the administrator

Copy the local authority and the administrator's certificate out of the container:

```sh
mkdir -p /tmp/permguard-tls
for f in ca.pem administrator.pem administrator.key; do
  docker cp "permguard:/var/lib/permguard/all-in-one/tls/$f" /tmp/permguard-tls/
done
chmod 600 /tmp/permguard-tls/administrator.key
```

Point the CLI at the Platform Plane, under that authority, and name the Control and Data Plane it talks to:

```sh
L=permguard://cluster.local/global/local-region/platform
T=/tmp/permguard-tls

permguard config set auth.client.platform "$L/platform-plane"
permguard config set auth.client.platform_endpoint https://localhost:11443
permguard config set auth.client.platform_anchor "$T/ca.pem"
permguard config set tls.ca_file "$T/ca.pem"
permguard config set credential.cert "$T/administrator.pem"
permguard config set credential.key "$T/administrator.key"
permguard config set control-plane.identifier "$L/control-plane/default"
permguard config set data-plane.identifier "$L/data-plane/default"
permguard config resolve add "$L/control-plane/default" https://localhost:6443
permguard config resolve add "$L/data-plane/default" https://localhost:7443
```

Every Plane is named by its [identifier](./glossary#identifier), and the CLI checks that the server it reaches proves it before it sends anything.
`cluster.local` resolves nowhere on a laptop, so the two `resolve add` lines say where the Control and Data Plane listen.

```sh
permguard inspect
permguard authority whoami
```

`inspect` lists the Platform, Control and Data Planes, each ready and proving its identifier.
`whoami` shows the administrator, an identity of the tenant `platform` and of type `administration`, proved by the volume's CA, the Identity Source `local`, with the permission the first start gave it: `authority-admin@plane/authority`, toward the Authority Plane only.
Attach the [permissions](./glossary#permission) this quickstart needs, on the Control and Data Plane:

```sh
permguard authority identities permissions attach administrator \
  --resource "$L/control-plane/default" \
  --permission "zone-manager@plane/control/*" \
  --permission "ledger-manager@plane/control/tenant/platform/profile/native/*" \
  --permission "ledger-pusher@plane/control/tenant/platform/profile/native/*" \
  --permission "evidence-reader@plane/control/tenant/platform/profile/native/*"

permguard authority identities permissions attach administrator \
  --resource "$L/data-plane/default" \
  --permission "evaluator@plane/data/tenant/platform/profile/native/*"
```

## 3. Create a workspace

```sh
mkdir -p /tmp/permguard-quickstart
permguard -w /tmp/permguard-quickstart init quickstart --language cedar
mkdir -p /tmp/permguard-quickstart/requests /tmp/permguard-quickstart/tests
```

Create the policy:

```sh
cat > /tmp/permguard-quickstart/cedar/documents.cedar <<'CEDAR'
@alias("alice-can-read")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource == Document::"budget"
);
CEDAR
```

Create a request:

```sh
cat > /tmp/permguard-quickstart/requests/permit.json <<'JSON'
{
  "subject": { "type": "User", "id": "alice" },
  "action": { "name": "read" },
  "resource": { "type": "Document", "id": "budget" },
  "context": {}
}
JSON
```

Create the expectation and keep support files outside the policy tree:

```sh
cat > /tmp/permguard-quickstart/tests/quickstart.yml <<'YAML'
- name: Alice can read the budget
  request: ../requests/permit.json
  expect: { decision: permit, policies: [alice-can-read] }
YAML

printf '/requests/\n/tests/\n' >> /tmp/permguard-quickstart/.permguardignore
```

## 4. Prove it locally

```sh
permguard -w /tmp/permguard-quickstart validate
permguard -w /tmp/permguard-quickstart test
```

The test uses the same Cedar engine and decision algebra as the Data Plane. No server is involved yet.

## 5. Publish it

Create a zone of the tenant `platform`, a ledger in it, and bind the workspace to that ledger:

```sh
permguard zones create quickstart
permguard ledgers create policies --zone quickstart

permguard -w /tmp/permguard-quickstart remote add origin "$L/control-plane/default"
permguard -w /tmp/permguard-quickstart checkout \
  origin/tenants/platform/profile/native/zones/quickstart/ledgers/policies
permguard -w /tmp/permguard-quickstart plan
permguard -w /tmp/permguard-quickstart apply -m "first policy"
```

`remote add` checks the Control Plane's proof under the platform anchor.
The first `checkout` shows the Host identity the Control Plane presents and asks you to pin it; a script names it with `--accept-identity`, as the refusal prints it.
`apply` uploads missing content-addressed objects and advances the signed ledger head.

## 6. Ask the Data Plane

With the CLI, which takes the tenant, the zone and the ledger from the workspace:

```sh
permguard -w /tmp/permguard-quickstart check \
  -f /tmp/permguard-quickstart/requests/permit.json
```

Or call the HTTP endpoint directly, naming the tenant beside the zone:

```sh
jq '. + {tenant: "platform", zone: "quickstart", ledger: "policies"}' \
  /tmp/permguard-quickstart/requests/permit.json |
curl -sS --cacert /tmp/permguard-tls/ca.pem \
  -X POST https://localhost:7443/access/v1/evaluation \
  -H 'content-type: application/json' \
  -H 'x-request-id: quickstart-1' \
  --data-binary @- | jq
```

The development configuration lets anyone ask for a decision without a token; a production Data Plane asks every caller for one.

<div class="pgx-outcome"><span>permit</span><p>The answer names the policy version and carries a decision identity that can be joined to its evidence.</p></div>

The Data Plane mirrors the new head within seconds: if `check` answers before the ledger has arrived, run it again.

When you are done, `docker rm -f -v permguard` removes the server and its data, and `permguard config reset` takes the settings above out of the CLI's configuration.

This quickstart uses the remote HTTP PDP to make the wire contract visible. Production placement is not constrained to a network service: the same decision capability can run embedded, as a sidecar or behind a remote API.

<nav class="pgx-pager" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./container-images"><span>Previous</span><strong><b aria-hidden="true">←</b> Containers</strong></a>
  <a class="pgx-pager__next" href="./policy-languages"><span>Next</span><strong>Policy as Code <b aria-hidden="true">→</b></strong></a>
</nav>
