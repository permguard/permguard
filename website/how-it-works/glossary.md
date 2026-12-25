---
pageClass: pg-page-concepts
title: Glossary
description: Every Permguard term in one line, with the page that explains it.
outline: [2, 3]
---

<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<div class="pgx-doc-hero">
  <div class="pgx-kicker">Glossary</div>
  <h1>Every term, in one line.</h1>
  <p>The words these pages use, each with the page that goes deeper.</p>
</div>

## The question

Every authorization question has the same four parts, and one answer.

### Subject {#subject}

Who asks to act: a user, a service or an AI agent, as `User alice`.
Your Identity Provider says who it is; Permguard decides what it may do.
Cedar calls it the principal.

### Action {#action}

What the subject wants to do, as `read`.

### Resource {#resource}

What the action is done on, as `Document budget`.

### Context {#context}

Any other fact the policy reads: the time, the network, a risk score.
When a threat changes, the context changes and the policy stays the same.

### Decision {#decision}

The answer: permit or deny.
Nothing is permitted unless a policy permits it, and the answer names the policy that decided.
See [Decision Path](./decision-lifecycle).

## The roles

### PEP · Policy Enforcement Point {#pep}

The place in your code that guards an action: it asks before acting, and obeys the answer.
In practice, a call to a Permguard SDK.
When no answer comes, it treats that as a no: fail closed.

### PDP · Policy Decision Point {#pdp}

What answers the question.
In Permguard, the Data Plane: a sidecar beside the application, a remote service, or a library inside the process.

### SDK {#sdk}

The client library your PEP calls, for Go, Java, .NET, Node.js, Python and Rust.

## The server

### Server and Host {#host}

A Permguard Server is one process: one Host and the Planes you deploy.
The Host gives every Plane the same base functions, identity, keys, signing, audit, streams and storage, and keeps them apart for each Plane in a space of its own.
See [Server, Host & Planes](./architecture).

### Space {#space}

A Plane's own room on its Host: its keys, its audit trail and its streams, named by a plane id.
Two Planes on one Host never share a key or a trail; the space `host` is the Host's own.
See [Server, Host & Planes](./architecture#spaces).

### Identifier {#identifier}

The name every Permguard workload and principal proves, a Permguard ID, as `permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01`: organization, partition, region, tenant, kind and name.
A Plane of which a partition has one, the Platform or the Authority Plane, has no name, `…/platform/authority-plane`.
Every other Plane, and every Host, always has one: a UUID v7 or a name you choose, such as `…/platform/control-plane/billing`; the shipped configurations name each Plane `default`.
A person, a workload or an application is an object of an identity pool, `…/platform/identity-pool/default/identity/lucia`.
It is the URI in its certificate, and it never changes.

### Partition {#partition}

Who owns the infrastructure, the second part of every identifier.
Community runs one, `global`, whatever the regions.

### Cluster {#cluster}

A Control Plane and the Data Planes that follow it.
A Data Plane follows one Control Plane, named in its configuration.

### Platform Plane {#platform-plane}

Where every Host and every client starts: it names the partition's Authority, Audit and Inventory Plane, and publishes that read-only, without a token.
It is never asked during a decision.
Port `11443`.
See [Platform Plane](../platform-plane).

### Platform record {#platform-record}

The Platform Plane's document as a Host last read it, kept in the Host's own state.
With it, a Host keeps working while the Platform Plane is unreachable.

### Authority Plane {#authority-plane}

Turns a credential, a certificate, an SVID or a JWT of an issuer, into a short token for one Plane, signed with its own keys.
It keeps the Identity Sources, the identities and the permissions attached to them.
Port `8443`.
See [Authority Plane](../authority-plane).

### Audit Plane {#audit-plane}

Where every Host ships the sealed audit trails of its spaces and its own, one per partition.
Readers read a tenant's trails there, whole, so they verify.
Port `9443`.
See [Audit Plane](../audit-plane).

### Inventory Plane {#inventory-plane}

Where every Host reports what it runs: the partition by region, cluster, Host and space, read by administrators.
It is advisory: nothing reads it to decide who may do what.
Port `10443`.
See [Inventory Plane](../inventory-plane).

### Control Plane {#control-plane}

The center of Permguard: policies, versioned and signed in ledgers, the memberships of its Data Planes, and the decision logs and events they send back.
Port `6443`.
See [Control Plane](../control-plane).

### Data Plane {#data-plane}

The PDP.
It mirrors and verifies the signed policy before any request, then decides locally and records every decision.
Port `7443`.
See [Data Plane](../data-plane).

### Operations API {#operations-api}

The Host's API for operators, on a private network: configuration, keys, memberships, backups.
The listener `admin`, port `5444`.

### Peer API {#peer-api}

The Host's API for other Hosts: joins, key registrations, task sessions, audit shipping and inventory reports.
The listener `peer`, port `5445`.

## Who calls Permguard

### Credential {#credential}

What proves who a Host, a Plane, a workload or a person is: a certificate with its key and chain, a SPIFFE SVID, or a JWT of an issuer, which an Identity Source of the Authority Plane verifies.
It says who, never what it may do.
Permguard keeps no secret of any identity: every credential is its source's.

### Identity Source {#identity-source}

What vouches for a caller: a certificate authority (`x509`), a SPIFFE trust domain (`spiffe`) or an issuer of JWTs (`oidc`), of one tenant, with the rules that map what it proves to a Permguard ID.
A source of `platform` has a type too: one of type `administration` vouches for any identity, one of type `application` only for an identity of type `application`.
Identity Sources change at runtime, with `permguard authority identity-sources`.

### Identity {#identity}

Who a caller is at the Authority Plane: a Permguard ID, or a prefix of them ending with `/`, the Identity Sources it admits and the permissions attached to it.
The identity with the longest matching identifier applies, alone.
Identities change at runtime, with `permguard authority identities`, never in a file.

### Identity pool {#identity-pool}

Where a tenant's people, workloads and applications live, as objects: `…/<tenant>/identity-pool/default/<object kind>/<name>`.
Community has one pool per tenant, `default`.

### Principal type {#principal-type}

What a person, a workload or an application of a pool is, kept on its identity's record: `administration`, whoever runs the platform, or `application`, who works only inside the tenant's zones.
It is given when the identity is created, `--type`, and never changes; a Host's or a Plane's identity has none.

### Workload {#workload}

A tenant's automation run by no person, such as a pipeline: `…/<tenant>/identity-pool/default/workload/<name>`, beside the tenant's people, `…/identity/<name>`.
Its token carries its tenant and its type.

### Permission {#permission}

A named set of operations of Permguard's read-only catalogue, as `ledger-pusher`: `catalog.read` and `policy.push`.
An identity holds a permission on a selector, for one destination: an assignment.
Permissions stay at the Authority Plane: a token carries the operations, never a permission.
See [Authority Plane](../authority-plane#permissions).

### Selector {#selector}

What a permission reaches: a Plane, a tenant, the resource profile, then a zone, as `plane/control/tenant/platform/profile/native/zone/<zone id>/*`.

### Destination {#destination}

The one Plane or Host a token is asked for, its `resource`.
The token names it in `aud`, and every other Plane refuses that token.

### Access token {#access-token}

A short-lived token the Authority Plane signs: who the caller is, its tenant, and what it may do, for one destination.
A workload's token is bound to its key, so a stolen token is useless on its own.

### DPoP {#dpop}

Demonstrating Proof of Possession (RFC 9449): with each call over TLS, the caller signs a proof with its key, and the token names that key.
Over mutual TLS the certificate proves the key instead.

## Tenants

### Tenant {#tenant}

Who uses the infrastructure, the fourth part of every identifier.
Community has one, `platform`: it runs the Planes and Hosts, holds the zones and the policies, and every command takes it when `--tenant` is left out.
Another tenant is named by an Account ID, 16 digits.
See [Zones & Ledgers](./zones-and-ledgers#tenants).

### Resource profile {#resource-profile}

How a Control or Data Plane resource is addressed, between the tenant and the zone.
Community has one, `native`, written in every selector and reference: `plane/data/tenant/platform/profile/native/zone/<zone id>/*`.
See [Zones & Ledgers](./zones-and-ledgers#tenants).

### Fence {#fence}

The state of a tenant on a Control Plane and its Data Planes: `open`, `suspended` or `deleting`.
Set with `permguard tenants fence`.
See [Zones & Ledgers](./zones-and-ledgers#fences).

## Memberships

### Enrollment {#enrollment}

A Host's first step at a Control, Audit or Inventory Plane: with its own token, it registers its identity key there.

### Key registration {#key-registration}

A space registering its keys at a Control or Audit Plane, with its own token and signed by its Host's enrolled identity key, so that whatever it signs can be checked.

### Grant {#grant}

Leave given on a Control Plane's space to the Planes under an identifier prefix to join it, inside a selector and for named tasks, approved automatically or by hand.

### Membership {#membership}

The link between a Data Plane and its Control Plane, made under a grant when the Data Plane joins at start with its token.
Its tasks pull the policies and ship the decision logs back.
See [Server, Host & Planes](./architecture#how-a-host-takes-part).

## Policies

### Policy {#policy}

A rule in a file, as code, that an execution follows.
Today, application policies: who may do what, on what, under which facts.
See [Policy Delivery](./policy-lifecycle).

### Policy language {#policy-language}

Cedar and Rego, side by side in the same ledger; Dogwood, for decisions that depend on history, is experimental.
See [Policy as Code](./policy-languages).

### Zone {#zone}

The security boundary: everything inside a zone is governed together, and nothing crosses it unless it is allowed to.
A zone belongs to one tenant, and holds one or more ledgers.
See [Zones & Ledgers](./zones-and-ledgers).

### Ledger {#ledger}

The versioned history of a set of policies, inside exactly one zone.
Every change is a commit.
See [Git-like Versioning](./policy-storage).

### NOTP {#notp}

The protocol that moves policy versions between the CLI, the Control Plane and the Data Planes: only what is missing travels, and everything is checked on arrival.

### Signed head {#signed-head}

The signed statement that names which commit of a ledger is the accepted version.
A version never changes once published.

## Records

### Decision id {#decision-id}

The identity of one decision, returned in the answer and carried by its record.

### Evidence {#evidence}

The record of every decision: who, what, on which resource, under which policy, permit or deny.
Records are signed and chained, so a change to any of them is detected.
See [Verifiable Evidence](./evidence).

## Around Permguard

### Identity Provider {#identity-provider}

Your existing system for who people and services are, as an OpenID Connect provider.
Permguard does not replace it.

### SIEM and CTI {#siem}

Your own security tools: your security information and event management system, and your cyber threat intelligence.
Export the decision records as JSON Lines or CSV, analyse them beside your other logs and cross them with the threats you track.

<nav class="pgx-pager pgx-pager--previous-only" aria-label="Documentation pages">
  <a class="pgx-pager__previous" href="./bring-your-own-data-plane"><span>Previous</span><strong><b aria-hidden="true">←</b> Bring Your Own Data Plane</strong></a>
</nav>
