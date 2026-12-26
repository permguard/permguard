# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/identifiers.json (iteration 3, Permguard IDs, WP-02, WP-06b).

Reads every identifier, prefix, reference, name and SPIFFE ID below with its own parser, written
from the specification's Permguard IDs grammar and Names (`req2-permguard-ids.md`) and req1's
Workload identifiers, Canonical form, Kinds, Resource profile and Workspace remotes, never by
calling the Rust one, so the Rust tests and every SDK compare their parser with a second
implementation. Each input carries the outcome written by hand, accepted or refused, and the
generator stops when its parser disagrees, so a vector is never what a parser happened to say.

A refusal carries, beside its prose `why`, the `reason` written by hand: the token the Rust crate
`permguard-id` names it by (`Reason::as_str`). This generator checks the refusal, never the token;
the crate's tests check the token.
"""
import json, re, sys

SCHEME = "permguard://"
SPIFFE_SCHEME = "spiffe://"
MAX_BYTES = 2048
CODE = "invalid_argument"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
UUID_V7 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
SEGMENT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
CHOSEN_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
LABEL = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
ACCOUNT_ID = re.compile(r"[1-9][0-9]{15}")
CATALOG_NAME = re.compile(r"[a-z][a-z0-9_-]{1,61}[a-z0-9]")
REF_SEGMENT = re.compile(r"[a-z]([a-z0-9_-]{0,61}[a-z0-9])?")

# kind: (naming, port, platform_only). naming "never", a singleton, one per partition, or "always",
# an instance, always named (D-019). platform_only: the tenant is always `platform`.
KINDS = {
    "platform-plane": ("never", 11443, True),
    "authority-plane": ("never", 8443, True),
    "audit-plane": ("always", 9443, True),
    "inventory-plane": ("always", 10443, True),
    "control-plane": ("always", 6443, False),
    "data-plane": ("always", 7443, False),
    "host": ("always", None, True),
    "identity-pool": ("always", None, False),
    "tenant-plane": ("never", None, True),
    "infrastructure-host": ("always", None, True),
}
# Every object kind req2 names, Community's first; the grammar is shared, Community serves its four
# (D-021).
OBJECT_KINDS = ("identity", "workload", "application", "identity-source", "group", "role", "permission",
                "service-catalog", "ai-gateway", "model", "mcp-gateway", "mcp-server", "tool")
COMMUNITY_OBJECT_KINDS = ("identity", "workload", "application", "identity-source")


class Refused(Exception):
    pass


def check(condition):
    if not condition:
        raise Refused()


def full(pattern, text):
    return pattern.fullmatch(text) is not None


def is_org(text):
    labels = text.split(".")
    return len(text) <= 253 and all(full(LABEL, label) for label in labels) and not labels[-1].isdigit()


def is_partition(text):
    return text == "global" or full(UUID, text)


def is_tenant(text):
    # `platform`, or an Account ID: exactly 16 ASCII decimal digits, the first not `0`.
    return text == "platform" or (text.isascii() and full(ACCOUNT_ID, text))


def uuid_shaped(text):
    return len(text) == 36 and all(text[at] == "-" for at in (8, 13, 18, 23))


def is_name(text):
    """A name (req2 Names): a UUID v7 in its one spelling, or a chosen name never shaped as a UUID;
    never `tenants`."""
    if text == "tenants" or len(text.encode()) > MAX_BYTES:
        return False
    if uuid_shaped(text):
        return full(UUID_V7, text)
    return full(CHOSEN_NAME, text)


def parse_name(text):
    check(is_name(text))
    return {"uuid": uuid_shaped(text)}


def front(text, scheme=SCHEME):
    """The org and the path after it, or Refused: the checks every form shares."""
    check(len(text.encode()) <= MAX_BYTES and text.startswith(scheme))
    rest = text[len(scheme):]
    check(not any(c in rest for c in "%*?#"))
    org, slash, path = rest.partition("/")
    check(is_org(org))
    return org, (path if slash else None)


def tenant_and_kind(tenant, kind):
    check(is_tenant(tenant) and kind in KINDS)
    check(tenant == "platform" or not KINDS[kind][2])


def tail_of(kind, tail):
    """(name, object_kind, object_id) of an identifier of `kind` whose segments after it are `tail`."""
    if kind == "identity-pool":
        check(len(tail) in (1, 3) and is_name(tail[0]))
        if len(tail) == 3:
            check(tail[1] in OBJECT_KINDS and is_name(tail[2]))
            return tail[0], tail[1], tail[2]
        return tail[0], None, None
    if KINDS[kind][0] == "never":
        check(len(tail) == 0)
        return None, None, None
    check(len(tail) == 1 and is_name(tail[0]))
    if kind in ("host", "infrastructure-host"):
        # A Host's name is its host_id, a UUID v7.
        check(full(UUID_V7, tail[0]))
    return tail[0], None, None


def identifier_of(org, segments):
    check(len(segments) >= 4 and "" not in segments)
    partition, region, tenant, kind, tail = segments[0], segments[1], segments[2], segments[3], segments[4:]
    check(is_partition(partition) and full(SEGMENT, region))
    tenant_and_kind(tenant, kind)
    name, object_kind, object_id = tail_of(kind, tail)
    pool = name if kind == "identity-pool" else None
    text = SCHEME + org + "/" + "/".join(segments)
    return {"org": org, "partition": partition, "region": region, "tenant": tenant, "kind": kind,
            "name": name, "pool": pool, "object_kind": object_kind, "object_id": object_id,
            "parent": SCHEME + org + "/" + "/".join(segments[:5]) if object_kind else None,
            "spiffe": SPIFFE_SCHEME + text[len(SCHEME):]}


def parse_identifier(text):
    org, path = front(text)
    check(path is not None and not path.endswith("/"))
    return identifier_of(org, path.split("/"))


def parse_spiffe(text):
    """The Permguard ID a SPIFFE ID maps to: its path under the trust domain `{org}`."""
    check(len(text.encode()) <= MAX_BYTES and text.startswith(SPIFFE_SCHEME))
    return {"permguard": SCHEME + text[len(SPIFFE_SCHEME):],
            **parse_identifier(SCHEME + text[len(SPIFFE_SCHEME):])}


def parse_prefix(text):
    org, path = front(text)
    check(path is not None and path.endswith("/") and path != "/" and path != "")
    segments = path[:-1].split("/")
    check("" not in segments and is_partition(segments[0]))
    # [partition, region, tenant, kind, tail...]: some identifier has more segments, starting with
    # these ones.
    if len(segments) >= 2:
        check(full(SEGMENT, segments[1]))
    if len(segments) >= 3:
        check(is_tenant(segments[2]))
    if len(segments) >= 4:
        kind, tail = segments[3], segments[4:]
        tenant_and_kind(segments[2], kind)
        if not tail:
            check(KINDS[kind][0] != "never")
        else:
            # Below an instance nothing lies; below a pool its objects, of one kind.
            check(kind == "identity-pool" and len(tail) <= 2 and is_name(tail[0]))
            if len(tail) == 2:
                check(tail[1] in OBJECT_KINDS)
    return {"org": org, "partition": segments[0], "segments": segments[1:]}


def path_of(identifier):
    path = [identifier["region"], identifier["tenant"], identifier["kind"]]
    path += [part for part in (identifier["name"], identifier["object_kind"], identifier["object_id"])
             if part is not None]
    return path


def covers(prefix, identifier):
    path = path_of(identifier)
    return (prefix["org"] == identifier["org"] and prefix["partition"] == identifier["partition"]
            and len(path) > len(prefix["segments"]) and path[:len(prefix["segments"])] == prefix["segments"])


def catalog(text):
    # An id is a UUID in lower case; a name is one the catalog accepts, which no UUID is.
    check(full(UUID, text) or full(CATALOG_NAME, text))
    return text


def parse_reference(text):
    org, path = front(text)
    check(path is not None)
    path, at, ref = path.partition("@")
    check(not path.endswith("/"))
    segments = path.split("/")
    check(len(segments) >= 4 and segments[3] in ("authority-plane", "audit-plane", "inventory-plane",
                                                 "control-plane", "data-plane"))
    # The Plane's identifier ends where its kind says: the Authority Plane is a singleton, every
    # other Plane an instance, named (D-019).
    named = 0 if KINDS[segments[3]][0] == "never" else 1
    plane, below = segments[:4 + named], segments[4 + named:]
    identifier_of(org, plane)
    kind = segments[3]
    check(len(below) >= 2 and below[0] == "tenants" and is_tenant(below[1]))
    after = below[2:]
    zone = ledger = None
    if after:
        # Only a Control or Data Plane holds zones, each under `profile/native`, and only a
        # Control Plane a zone's ledgers.
        check(kind in ("control-plane", "data-plane") and after[:2] == ["profile", "native"]
              and len(after) in (4, 6) and after[2] == "zones")
        zone = catalog(after[3])
        if len(after) == 6:
            check(kind == "control-plane" and after[4] == "ledgers")
            ledger = catalog(after[5])
    if at:
        segments_of_ref = ref.split("/")
        check(ledger is not None and 0 < len(ref) <= 255 and all(full(REF_SEGMENT, s) for s in segments_of_ref))
    return {"identifier": SCHEME + org + "/" + "/".join(plane), "tenant": below[1], "zone": zone,
            "ledger": ledger, "ref": ref if at else None}


def outcome(parser, text):
    try:
        return parser(text)
    except Refused:
        return None


H = "01a26437-4af8-7cdf-a862-9ef8d58f9abf"
U = "0198f2aa-0000-7000-8000-000000000010"
# UUIDs that are no name: another version, another variant, upper case.
U4 = "0198f2aa-0000-4000-8000-000000000010"
U1 = "0198f2aa-0000-1000-8000-000000000010"
U7_NCS = "0198f2aa-0000-7000-0000-000000000010"
A = "1048293746102938"
POOL = "019b0001-7a12-7e34-b567-89abcdef0001"
OBJECT = "019a695a-cda9-7e60-8988-cb07a0e0ae04"
R = "permguard://acme.com/global/eu-west-1"
P = R + "/platform"
T = R + "/" + A
CP = P + "/control-plane/billing"
CPD = P + "/control-plane/default"
DP = P + "/data-plane/billing-dp-01"
POOL_P = P + "/identity-pool/default"
CL = "permguard://cluster.local/global/local-region/platform"

NAMES_ACCEPTED = ["default", "a", "0", "lab-a", "eu-orders-2", "2027", "n" * 63, H, U, POOL, OBJECT,
                  # 37 characters with hyphens: not a UUID's shape, a chosen name.
                  "abcdefgh-ijkl-mnop-qrst-uvwxyzabcdefg"]

NAMES_REFUSED = [
    ("", "name", "empty"),
    ("-lab", "name", "a name starting with `-`"),
    ("lab-", "name", "a name ending with `-`"),
    ("Lab", "name", "upper case"),
    ("lab_a", "name", "`_` in a name"),
    ("lab.a", "name", "`.` in a name"),
    ("làb", "name", "a name outside ASCII"),
    ("n" * 64, "name", "64 characters"),
    ("*", "name", "`*` is never a name"),
    ("tenants", "tenants_name", "`tenants` is never a name"),
    (U4, "name_uuid", "a UUID v4 is no name: a name that is a UUID is a UUID v7"),
    (U1, "name_uuid", "a UUID v1 is no name"),
    (U7_NCS, "name_uuid", "version 7 with another variant than RFC 9562's"),
    (U.upper(), "name_uuid", "a UUID v7 in upper case: shaped as a UUID, so never a chosen name"),
    ("abcdefgh-ijkl-mnop-qrst-uvwxyzabcdef", "name_uuid", "shaped as a UUID, and no UUID"),
    ("00000000-0000-0000-0000-000000000000", "name_uuid", "the nil UUID"),
    ("n" * 2049, "too_long", "longer than 2048 bytes"),
]

IDENTIFIERS_ACCEPTED = [
    P + "/platform-plane",
    P + "/authority-plane",
    P + "/tenant-plane",
    P + "/audit-plane/default",
    P + "/audit-plane/2027",
    P + "/inventory-plane/default",
    P + "/inventory-plane/2027",
    CPD,
    CP,
    P + "/control-plane/" + U,
    DP,
    P + "/data-plane/default",
    P + "/data-plane/billing-dp-02",
    P + "/data-plane/" + U,
    P + "/host/" + H,
    P + "/infrastructure-host/" + H,
    POOL_P,
    POOL_P + "/identity/mario",
    POOL_P + "/identity/lucia",
    POOL_P + "/identity/" + OBJECT,
    POOL_P + "/workload/billing",
    POOL_P + "/application/orders",
    POOL_P + "/application/application",
    POOL_P + "/identity-source/acme-ca",
    # Enterprise's object kinds: the grammar is shared, the features are not (D-021).
    POOL_P + "/group/admins",
    POOL_P + "/role/reader",
    POOL_P + "/permission/read",
    POOL_P + "/service-catalog/" + OBJECT,
    POOL_P + "/ai-gateway/gateway",
    POOL_P + "/model/model-1",
    POOL_P + "/mcp-gateway/mcp",
    POOL_P + "/mcp-server/files",
    POOL_P + "/tool/read-file",
    T + "/control-plane/orders",
    T + "/control-plane/" + U,
    T + "/data-plane/orders-dp-01",
    T + "/identity-pool/default/application/invoices",
    T + "/identity-pool/" + POOL,
    T + "/identity-pool/" + POOL + "/identity/" + OBJECT,
    T + "/identity-pool/" + POOL + "/group/" + OBJECT,
    "permguard://acme.com/" + U + "/eu-west-1/platform/control-plane/billing",
    "permguard://acme.com/global/aws-eu-west-1/platform/data-plane/payments-dp-01",
    "permguard://eu.acme.com/global/onprem-milan/platform/control-plane/payments",
    # Community's defaults (req2 Naming defaults): every instance named, `default` in the shipped
    # configurations.
    CL + "/platform-plane",
    CL + "/authority-plane",
    CL + "/audit-plane/default",
    CL + "/inventory-plane/default",
    CL + "/control-plane/default",
    CL + "/data-plane/default",
    CL + "/identity-pool/default/identity/administrator",
]

IDENTIFIERS_REFUSED = [
    ("permguard://ACME.com/global/eu-west-1/platform/control-plane/billing", "org", "upper case"),
    ("permguard://acme.com/%67lobal/eu-west-1/platform/control-plane/billing", "encoded", "percent-encoding"),
    ("permguard://acme.com/*/eu-west-1/platform/control-plane/billing", "wildcard", "`*` is not a partition"),
    ("permguard://acme.com/global/eu-west-1//platform/control-plane/billing", "empty_segment", "an empty segment"),
    ("permguard://acme.com:443/global/eu-west-1/platform/control-plane/billing", "org", "a port"),
    (CP + "/", "trailing_slash", "a trailing `/` on an identifier"),
    (R + "/control-plane/billing", "no_tenant", "no tenant: the fourth segment always is one, and `control-plane` is none"),
    (R + "/acme/control-plane/billing", "tenant", "`acme` is not a tenant: a tenant is `platform` or an Account ID"),
    (R + "/Platform/control-plane/default", "tenant", "`Platform`, not `platform`"),
    (R + "/104829374610293/control-plane/default", "tenant", "an Account ID of 15 digits"),
    (R + "/10482937461029381/control-plane/default", "tenant", "an Account ID of 17 digits"),
    (R + "/0104829374610293/control-plane/default", "tenant", "an Account ID never starts with `0`"),
    (R + "/104829374610293a/control-plane/default", "tenant", "a letter in an Account ID"),
    (R + "/１048293746102938/control-plane/default", "tenant", "a digit outside ASCII in an Account ID"),
    (R + "/" + U + "/control-plane/default", "tenant", "a UUID is a partition, never a tenant"),
    # Every instance is named (D-019): the first Control, Audit and Inventory Plane too.
    (P + "/control-plane", "name_required", "no name: a Control Plane always has one, `default` the first"),
    (P + "/audit-plane", "name_required", "no name: an Audit Plane always has one"),
    (P + "/inventory-plane", "name_required", "no name: an Inventory Plane always has one"),
    (T + "/control-plane", "name_required", "no name: an Account ID's Control Plane always has one"),
    (CL + "/control-plane", "name_required", "Community's first Control Plane of before, unnamed"),
    (P + "/control-plane/tenants", "tenants_name", "`tenants` is never a name: it opens what a Plane holds of a tenant"),
    (P + "/data-plane", "name_required", "no name: a Data Plane always has one"),
    (P + "/authority-plane/billing", "name_refused", "a name: the Authority Plane is one per partition"),
    (P + "/identity-pool", "pool_required", "no pool: an identity pool always has a name"),
    (POOL_P + "/identity", "object_id_required", "an object kind without its id"),
    (POOL_P + "/workload", "object_id_required", "an object kind without its id"),
    (POOL_P + "/role", "object_id_required", "Enterprise's object kind without its id"),
    (POOL_P + "/client/ci", "object_kind", "`client` is not an object kind"),
    (POOL_P + "/person/lucia", "object_kind", "`person` is not an object kind"),
    (POOL_P + "/service-account/billing", "object_kind", "`service-account` is not an object kind"),
    (POOL_P + "/Identity/mario", "object_kind", "`Identity`, not `identity`"),
    (POOL_P + "/identity/mario/more", "shape", "a segment after the object's id"),
    (POOL_P + "/identity/tenants", "tenants_name", "`tenants` is never an id"),
    (POOL_P + "/identity/Mario", "name", "upper case in an id"),
    (POOL_P + "/identity/" + U4, "name_uuid", "an id shaped as a UUID is a UUID v7"),
    (P + "/identity-pool/tenants", "tenants_name", "`tenants` is never a pool"),
    (P + "/identity-pool/" + U1, "name_uuid", "a pool shaped as a UUID is a UUID v7"),
    (DP + "/identity/mario", "object_outside_pool", "an object kind only under `identity-pool`"),
    (P + "/authority-plane/identity/mario", "name_refused", "nothing below the Authority Plane: its pools are the tenant's"),
    (P + "/database/orders", "kind", "`database` is not a kind"),
    (P + "/application/orders", "kind", "`application` is no kind: an application is an object of an identity pool"),
    (T + "/platform-plane", "platform_kind", "the Platform Plane is `platform`'s, never an Account ID's"),
    (T + "/authority-plane", "platform_kind", "the Authority Plane is `platform`'s, never an Account ID's"),
    (T + "/audit-plane/default", "platform_kind", "the Audit Plane is `platform`'s, never an Account ID's"),
    (T + "/inventory-plane/2027", "platform_kind", "the Inventory Plane is `platform`'s, never an Account ID's"),
    (T + "/tenant-plane", "platform_kind", "the Tenant Plane is `platform`'s, never an Account ID's"),
    (T + "/host/" + H, "platform_kind", "a Host is `platform`'s, never an Account ID's"),
    (T + "/infrastructure-host/" + H, "platform_kind", "an unfederated Host is `platform`'s, never an Account ID's"),
    (CP + "/" + "b" * 2000, "too_long", "longer than 2048 bytes"),
    ("PERMGUARD://acme.com/global/eu-west-1/platform/control-plane/billing", "scheme", "the scheme in upper case"),
    ("https://acme.com/global/eu-west-1/platform/control-plane/billing", "scheme", "another scheme"),
    ("spiffe://acme.com/global/eu-west-1/platform/control-plane/billing", "scheme", "a SPIFFE ID, not a Permguard ID"),
    ("permguard://mario@acme.com/global/eu-west-1/platform/control-plane/billing", "org", "a user"),
    ("permguard://acme.com./global/eu-west-1/platform/control-plane/billing", "org", "a trailing dot on the org"),
    ("permguard://10.0.0.1/global/eu-west-1/platform/control-plane/billing", "org", "an address, not a DNS name"),
    ("permguard://acme_corp.com/global/eu-west-1/platform/control-plane/billing", "org", "`_` in the org"),
    ("permguard://-acme.com/global/eu-west-1/platform/control-plane/billing", "org", "a label starting with `-`"),
    ("permguard://acme.com", "shape", "the trust domain, never a workload"),
    ("permguard://acme.com/global", "shape", "no region, no tenant and no kind"),
    ("permguard://acme.com/global/eu-west-1", "shape", "no tenant and no kind"),
    (P, "shape", "no kind"),
    ("permguard://acme.com/Global/eu-west-1/platform/control-plane/billing", "partition", "`Global`, not `global`"),
    ("permguard://acme.com/dedicated/eu-west-1/platform/control-plane/billing", "partition", "a partition neither `global` nor a UUID"),
    ("permguard://acme.com/" + U.upper() + "/eu-west-1/platform/control-plane/billing", "partition", "a UUID in upper case"),
    ("permguard://acme.com/global/-eu-west-1/platform/control-plane/billing", "segment", "a region starting with `-`"),
    ("permguard://acme.com/global/eu_west_1/platform/control-plane/billing", "segment", "`_` in a region"),
    ("permguard://acme.com/global/" + "r" * 64 + "/platform/control-plane/billing", "segment", "a region of 64 characters"),
    ("permguard://acme.com/global/./platform/control-plane/billing", "segment", "a `.` segment"),
    (P + "/control-plane/..", "name", "a `..` segment"),
    (P + "/control-plane/Billing", "name", "upper case in a name"),
    (P + "/control-plane/bïlling", "name", "a name outside ASCII"),
    (P + "/control-plane/billing-", "name", "a name ending with `-`"),
    (P + "/control-plane/-billing", "name", "a name starting with `-`"),
    (P + "/control-plane/" + "n" * 64, "name", "a name of 64 characters"),
    (P + "/control-plane/" + U4, "name_uuid", "a UUID v4 is no name"),
    (P + "/data-plane/" + U.upper(), "name_uuid", "a UUID in upper case is no name"),
    (P + "/data-plane/" + U7_NCS, "name_uuid", "a UUID of another variant is no name"),
    (P + "/control-plane/billing?view=1", "query_or_fragment", "a query"),
    (P + "/control-plane/billing#top", "query_or_fragment", "a fragment"),
    (P + "/control-plane/billing/extra", "shape", "a segment after the name"),
    (P + "/platform-plane/main", "name_refused", "a name: the Platform Plane is one per partition"),
    (P + "/tenant-plane/main", "name_refused", "a name: the Tenant Plane is one per partition"),
    (P + "/audit-plane/2027/more", "shape", "a segment after an instance's name"),
    (P + "/audit-plane/tenants", "tenants_name", "`tenants` is never an Audit Plane's name"),
    (P + "/host", "name_required", "no name: a Host always has one"),
    (P + "/host/host-01", "host_name", "a Host's name is its host_id, a UUID v7"),
    (P + "/host/" + H.upper(), "host_name", "a host_id in upper case"),
    (P + "/host/" + U4, "host_name", "a host_id is a UUID v7"),
    (P + "/infrastructure-host/infra-01", "host_name", "an unfederated Host's name is its host_id, a UUID v7"),
    (P + "/infrastructure-host", "name_required", "an unfederated Host always takes its host_id"),
    (P + "/data-plane/*", "wildcard", "`*` is never a name"),
    (CP + "/profile/native", "shape", "an identifier carries no profile"),
    (POOL_P + "/profile/native/identity/lucia", "shape", "an identifier carries no profile"),
    (CP + "/tenants/platform/profile/native/zones/delivery", "shape", "a reference, not an identifier"),
    # Every form before Permguard IDs: the kind was the fourth segment, and the principals and
    # applications were below the Authority Plane and the kind `application`.
    (R + "/platform-plane", "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/authority-plane", "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/audit-plane/2027", "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/inventory-plane", "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/tenant-plane", "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/data-plane/billing-dp-01", "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/host/" + H, "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/infrastructure-host/" + H, "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/application/orders", "no_tenant", "before Permguard IDs: a platform application, now an object of `platform`'s pool"),
    (R + "/application/tenants/application/invoices", "no_tenant", "before Permguard IDs: a tenant's application"),
    (R + "/application/tenants/" + U + "/invoices", "no_tenant", "before Permguard IDs: an application of a UUID tenant"),
    (R + "/authority-plane/tenants/administration/identity/mario", "no_tenant", "before Permguard IDs: a principal of `administration`"),
    (R + "/authority-plane/tenants/administration/workload/admin", "no_tenant", "before Permguard IDs: a principal of `administration`"),
    (R + "/authority-plane/tenants/application/identity/lucia", "no_tenant", "before Permguard IDs: a principal of `application`"),
    (R + "/authority-plane/tenants/application/workload/billing", "no_tenant", "before Permguard IDs: a principal of `application`"),
    (R + "/authority-plane/tenants/" + U + "/identity/anna", "no_tenant", "before Permguard IDs: a principal of a UUID tenant"),
    ("permguard://cluster.local/global/default/control-plane/local", "no_tenant", "before Permguard IDs: Community's default Control Plane"),
    (R + "/administration/control-plane/default", "tenant", "`administration` is a type, never a tenant"),
    (R + "/application/control-plane/default", "no_tenant", "`application` was a kind before Permguard IDs, never a tenant"),
    (P + "/authority-plane/tenants/administration/identity/mario", "name_refused", "nothing below the Authority Plane"),
]

PREFIXES_ACCEPTED = [
    ("permguard://acme.com/global/", [P + "/authority-plane", CP, P + "/host/" + H, T + "/control-plane/orders"],
     ["permguard://acme.org/global/eu-west-1/platform/control-plane/billing",
      "permguard://acme.com/" + U + "/eu-west-1/platform/control-plane/billing"]),
    (R + "/", [CP, POOL_P + "/identity/lucia", T + "/control-plane/orders"],
     ["permguard://acme.com/global/us-east-1/platform/control-plane/billing"]),
    (P + "/", [CP, CPD, POOL_P + "/identity/lucia"], [T + "/control-plane/orders", T + "/identity-pool/default"]),
    (T + "/", [T + "/control-plane/orders", T + "/identity-pool/default/application/invoices"], [CPD, POOL_P]),
    (P + "/data-plane/", [DP, P + "/data-plane/billing-dp-02", P + "/data-plane/" + U],
     [CP, "permguard://acme.com/global/us-east-1/platform/data-plane/billing-dp-01", T + "/data-plane/orders-dp-01"]),
    # One prefix covers every Control Plane, the first named `default` included (D-019).
    (P + "/control-plane/", [CP, CPD, P + "/control-plane/payments", P + "/control-plane/" + U],
     [DP, T + "/control-plane/orders"]),
    (P + "/host/", [P + "/host/" + H], [P + "/infrastructure-host/" + H]),
    (P + "/identity-pool/", [POOL_P, POOL_P + "/identity/mario"], [CPD]),
    (POOL_P + "/", [POOL_P + "/identity/mario", POOL_P + "/workload/billing", POOL_P + "/application/orders",
                    POOL_P + "/identity-source/acme-ca", POOL_P + "/group/admins"],
     [POOL_P, T + "/identity-pool/default/application/invoices",
      P + "/identity-pool/defaults/identity/mario"]),
    (POOL_P + "/identity/", [POOL_P + "/identity/mario", POOL_P + "/identity/lucia"],
     [POOL_P + "/workload/billing", POOL_P + "/identity-source/acme-ca"]),
    (POOL_P + "/workload/", [POOL_P + "/workload/billing"], [POOL_P + "/identity/mario"]),
    (POOL_P + "/application/", [POOL_P + "/application/orders"], [POOL_P + "/identity/mario"]),
    (POOL_P + "/group/", [POOL_P + "/group/admins"], [POOL_P + "/role/reader"]),
    (T + "/identity-pool/" + POOL + "/identity/", [T + "/identity-pool/" + POOL + "/identity/" + OBJECT],
     [T + "/identity-pool/" + POOL]),
    (P + "/audit-plane/", [P + "/audit-plane/2027", P + "/audit-plane/default"], [P + "/inventory-plane/default"]),
    (P + "/inventory-plane/", [P + "/inventory-plane/2027", P + "/inventory-plane/default"], [P + "/audit-plane/default"]),
    ("permguard://acme.com/" + U + "/", ["permguard://acme.com/" + U + "/eu-west-1/platform/control-plane/billing"], [CP]),
]

PREFIXES_REFUSED = [
    (P + "/data-plane", "missing_slash", "no trailing `/`: an identifier, not a prefix"),
    ("permguard://acme.com", "missing_slash", "the trust domain"),
    ("permguard://acme.com/", "shape", "a prefix reaches at least the partition"),
    (P + "/data-plane/*", "wildcard", "`*` is refused everywhere"),
    (R + "//", "empty_segment", "an empty segment"),
    (DP + "/", "covers_nothing", "nothing lies below a Data Plane's identifier"),
    (CP + "/", "covers_nothing", "nothing lies below a Control Plane's identifier"),
    (CPD + "/", "covers_nothing", "nothing lies below the first Control Plane's identifier either"),
    (P + "/platform-plane/", "covers_nothing", "the Platform Plane is one per partition: nothing below it"),
    (P + "/authority-plane/", "covers_nothing", "the Authority Plane is one per partition: nothing below it"),
    (P + "/tenant-plane/", "covers_nothing", "the Tenant Plane is one per partition: nothing below it"),
    (P + "/authority-plane/billing/", "covers_nothing", "the Authority Plane takes no name"),
    (P + "/control-plane/tenants/", "covers_nothing", "`tenants` is never a name"),
    (P + "/audit-plane/2027/", "covers_nothing", "nothing lies below an Audit Plane's identifier"),
    (P + "/database/", "kind", "`database` is not a kind"),
    (P + "/Data-plane/", "kind", "upper case"),
    ("permguard://acme.com/Global/", "partition", "`Global`, not `global`"),
    ("permguard://acme.com/global/Eu-west-1/", "segment", "upper case in a region"),
    (R + "/acme/", "tenant", "`acme` is not a tenant"),
    (R + "/0104829374610293/", "tenant", "an Account ID never starts with `0`"),
    (R + "/data-plane/", "no_tenant", "before Permguard IDs: no tenant"),
    (R + "/application/", "no_tenant", "before Permguard IDs: the kind `application`"),
    (R + "/authority-plane/tenants/application/", "no_tenant", "before Permguard IDs: a tenant's principals"),
    (T + "/host/", "platform_kind", "a Host is never an Account ID's"),
    (P + "/identity-pool/tenants/", "tenants_name", "`tenants` is never a pool"),
    (P + "/identity-pool/Default/", "name", "upper case in a pool"),
    (P + "/identity-pool/" + U4 + "/", "name_uuid", "a pool shaped as a UUID is a UUID v7"),
    (POOL_P + "/client/", "object_kind", "`client` is not an object kind"),
    (POOL_P + "/identity/mario/", "covers_nothing", "nothing lies below an object"),
    (P + "/host/" + H + "/", "covers_nothing", "nothing lies below a Host's identifier"),
    ("permguard://acme.com:443/global/", "org", "a port"),
]

REFERENCES_ACCEPTED = [
    CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline",
    CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main",
    CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release_pipeline@feature/login",
    CP + "/tenants/platform/profile/native/zones/delivery",
    CP + "/tenants/platform/profile/native/zones/" + U + "/ledgers/" + U,
    CP + "/tenants/" + A + "/profile/native/zones/delivery",
    CP + "/tenants/platform",
    CP + "/tenants/" + A,
    CPD + "/tenants/platform",
    CPD + "/tenants/platform/profile/native/zones/invoices",
    CPD + "/tenants/platform/profile/native/zones/invoices/ledgers/main@main",
    P + "/control-plane/" + U + "/tenants/platform/profile/native/zones/invoices",
    T + "/control-plane/orders/tenants/" + A + "/profile/native/zones/invoices",
    DP + "/tenants/platform/profile/native/zones/invoices",
    DP + "/tenants/" + A + "/profile/native/zones/" + U,
    P + "/authority-plane/tenants/platform",
    P + "/audit-plane/default/tenants/platform",
    P + "/audit-plane/2027/tenants/platform",
    P + "/inventory-plane/default/tenants/platform",
    P + "/inventory-plane/2027/tenants/" + A,
]

REFERENCES_REFUSED = [
    (CP + "/tenants/platform/profile/iam/zones/delivery", "profile_other", "another profile than `native`"),
    (CPD + "/tenants/platform/profile/iam/zones/delivery", "profile_other", "another profile than `native`"),
    (CP + "/tenants/platform/profile/Native/zones/delivery", "profile_other", "`Native` is not `native`"),
    (CP + "/tenants/platform/profile/*/zones/delivery", "wildcard", "`profile/*`: a profile is named, never matched"),
    (CP + "/tenants/platform/profile/*", "wildcard", "`profile/*`"),
    (CP + "/tenants/platform/zones/delivery", "profile_required", "no profile where a zone follows"),
    (CPD + "/tenants/platform/zones/delivery", "profile_required", "no profile where a zone follows"),
    (CP + "/tenants/platform/zones/delivery/ledgers/release-pipeline", "profile_required", "no profile where a zone follows"),
    (DP + "/tenants/platform/zones/invoices", "profile_required", "no profile where a zone follows"),
    (CP + "/tenants/platform/profile/native", "shape", "a profile without its zone"),
    (CP + "/tenants/platform/profile/native/zones", "shape", "`zones` without a zone"),
    (CP + "/tenants/platform/profile/native/zones/*", "wildcard", "`*` is never a zone"),
    (P + "/authority-plane/tenants/platform/profile/native/zones/delivery", "profile_not_here", "only a Control or Data Plane takes a profile"),
    (P + "/audit-plane/default/tenants/platform/profile/native/zones/delivery", "profile_not_here", "the Audit Plane stops at the tenant"),
    (P + "/inventory-plane/default/tenants/platform/profile/native", "profile_not_here", "the Inventory Plane stops at the tenant"),
    (DP + "/tenants/platform/profile/native/zones/invoices/ledgers/main", "shape", "ledgers only below a Control Plane"),
    (CP + "/tenants/platform/profile/native/zones/delivery@main", "shape", "a ref without a ledger"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@", "ref_name", "an empty ref"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@Main", "ref_name", "a ref in upper case"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@feature//login", "ref_name", "a ref with an empty segment"),
    (CP + "/tenants/platform/profile/native/zones/Delivery", "catalog_name", "a zone name in upper case"),
    (CP + "/tenants/platform/profile/native/zones/" + U.upper(), "catalog_name", "a zone id in upper case"),
    (CP + "/tenants/platform/profile/native/zones/de", "catalog_name", "a zone name shorter than 3 characters"),
    (CP + "/tenants/platform/profile/native/zones/1zone", "catalog_name", "a zone name starting with a digit"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/a.b", "catalog_name", "a `.` in a ledger name"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline/more", "shape", "a segment after the ledger"),
    (CP + "/tenants/platform/profile/native/zones/delivery%2Fx", "encoded", "percent-encoding"),
    (CP + "/tenants/platform/profile/native/zones/delivery/", "trailing_slash", "a trailing `/`"),
    (CP + "/tenants//profile/native/zones/delivery", "empty_segment", "an empty segment"),
    (CP, "shape", "an identifier: a reference names a tenant"),
    (CPD, "shape", "an identifier: a reference names a tenant"),
    (P + "/control-plane", "name_required", "a Control Plane without its name"),
    # Every Plane but the Authority Plane is named (D-019): `tenants` is never its name.
    (P + "/control-plane/tenants/platform", "tenants_name", "the first Control Plane of before, unnamed"),
    (P + "/audit-plane/tenants/platform", "tenants_name", "an Audit Plane without its name"),
    (P + "/inventory-plane/tenants/" + A, "tenants_name", "an Inventory Plane without its name"),
    (CP + "/tenants", "shape", "no tenant"),
    (CP + "/tenants/billing", "tenant", "`billing` is not a tenant"),
    (CP + "/tenants/application", "tenant", "`application` is no tenant any more: `platform`"),
    (CP + "/tenants/administration", "tenant", "`administration` is a type, never a tenant"),
    (CP + "/tenants/" + U, "tenant", "a UUID is no tenant: an Account ID"),
    (CP + "/tenants/0104829374610293", "tenant", "an Account ID never starts with `0`"),
    (CP + "/zones/delivery", "shape", "no tenant before the zone"),
    (P + "/data-plane/tenants/platform", "tenants_name", "a Data Plane always has a name, and `tenants` is never one"),
    (P + "/platform-plane/tenants/platform", "not_a_plane", "the Platform Plane holds no tenant"),
    (P + "/tenant-plane/tenants/platform", "not_a_plane", "the Tenant Plane is not a Plane that holds tenants"),
    (P + "/host/" + H + "/tenants/platform", "not_a_plane", "a Host is not a Plane"),
    (POOL_P + "/tenants/platform", "not_a_plane", "an identity pool is not a Plane"),
    (POOL_P + "/identity/lucia", "not_a_plane", "an object's identifier, not a reference"),
    (T + "/audit-plane/default/tenants/" + A, "platform_kind", "the Audit Plane is `platform`'s, never an Account ID's"),
    ("permguard://ACME.com/global/eu-west-1/platform/control-plane/billing/tenants/platform", "org", "upper case in the org"),
    (R + "/control-plane/billing/tenants/application/profile/native/zones/delivery", "no_tenant", "before Permguard IDs: the Control Plane without its tenant"),
    (R + "/control-plane/billing/tenants/application", "no_tenant", "before Permguard IDs: the Control Plane without its tenant"),
    (R + "/authority-plane/tenants/application", "no_tenant", "before Permguard IDs: the Authority Plane without its tenant"),
    (R + "/audit-plane/tenants/administration", "no_tenant", "before Permguard IDs: the Audit Plane without its tenant"),
    (R + "/inventory-plane/2027/tenants/" + U, "no_tenant", "before Permguard IDs: the Inventory Plane without its tenant"),
    (R + "/data-plane/billing-dp-01/tenants/application/profile/native/zones/invoices", "no_tenant", "before Permguard IDs: the Data Plane without its tenant"),
]

# The SPIFFE ID of a Permguard ID is its path under the trust domain `{org}` (D-026): every accepted
# identifier carries its own, read back here. These are refused, as SPIFFE IDs of no Permguard ID.
SPIFFE_REFUSED = [
    (CPD, "spiffe_scheme", "a Permguard ID, not a SPIFFE ID"),
    ("SPIFFE://acme.com/global/eu-west-1/platform/control-plane/default", "spiffe_scheme", "the scheme in upper case"),
    ("spiffe://acme.com/ns/checkout/sa/checkout", "partition", "a SPIFFE ID of its own path: an Identity Source's rules map it"),
    ("spiffe://acme.com/global/eu-west-1/platform/control-plane", "name_required", "a Control Plane without its name"),
    ("spiffe://acme.com/global/eu-west-1/control-plane/default", "no_tenant", "before Permguard IDs: no tenant"),
    ("spiffe://acme.com/global/eu-west-1/platform/identity-pool/default/client/ci", "object_kind", "`client` is not an object kind"),
    ("spiffe://acme.com/global/eu-west-1/platform/data-plane/default/", "trailing_slash", "a trailing `/`"),
    ("spiffe://acme.com:443/global/eu-west-1/platform/data-plane/default", "org", "a port"),
    ("spiffe://acme.com/global/eu-west-1/platform/data-plane/" + "d" * 2030, "too_long", "longer than 2048 bytes"),
]

# Construction from parts (`PermguardId::singleton`, `instance`, `identity_pool`, `pool_object`):
# what a constructor makes is what the parser reads, and it refuses what the parser refuses.
SCOPE = {"org": "acme.com", "partition": "global", "region": "eu-west-1"}
CONSTRUCTED = [
    ({"constructor": "singleton", "kind": "authority-plane"}, P + "/authority-plane"),
    ({"constructor": "singleton", "kind": "platform-plane"}, P + "/platform-plane"),
    ({"constructor": "instance", "tenant": "platform", "kind": "control-plane", "name": "default"}, CPD),
    ({"constructor": "instance", "tenant": "platform", "kind": "audit-plane", "name": "default"}, P + "/audit-plane/default"),
    ({"constructor": "instance", "tenant": A, "kind": "data-plane", "name": U}, T + "/data-plane/" + U),
    ({"constructor": "instance", "tenant": "platform", "kind": "host", "name": H}, P + "/host/" + H),
    ({"constructor": "identity_pool", "tenant": "platform", "pool": "default"}, POOL_P),
    ({"constructor": "identity_pool", "tenant": A, "pool": POOL}, T + "/identity-pool/" + POOL),
    ({"constructor": "pool_object", "tenant": "platform", "pool": "default", "object_kind": "identity", "id": "mario"},
     POOL_P + "/identity/mario"),
    ({"constructor": "pool_object", "tenant": A, "pool": POOL, "object_kind": "role", "id": OBJECT},
     T + "/identity-pool/" + POOL + "/role/" + OBJECT),
]
CONSTRUCTED_REFUSED = [
    ({"constructor": "singleton", "kind": "control-plane"}, "name_required", "an instance is always named"),
    ({"constructor": "singleton", "kind": "identity-pool"}, "pool_required", "a pool is always named"),
    ({"constructor": "instance", "tenant": "platform", "kind": "authority-plane", "name": "main"}, "name_refused",
     "a singleton is never named"),
    ({"constructor": "instance", "tenant": A, "kind": "audit-plane", "name": "default"}, "platform_kind",
     "the Audit Plane is `platform`'s, never an Account ID's"),
    ({"constructor": "instance", "tenant": "platform", "kind": "host", "name": "host-01"}, "host_name",
     "a Host's name is its host_id, a UUID v7"),
]

# Construction of prefixes (`PermguardIdPrefix::for_scope`, `for_tenant`, `for_instances`,
# `for_pool`, `for_pool_objects`): what a constructor makes is what the parser reads as a prefix,
# and `for_instances` refuses what no prefix of instances can be (WP-11).
PREFIXES_CONSTRUCTED = [
    ({"constructor": "for_scope"}, R + "/"),
    ({"constructor": "for_tenant", "tenant": "platform"}, P + "/"),
    ({"constructor": "for_tenant", "tenant": A}, T + "/"),
    ({"constructor": "for_instances", "tenant": "platform", "kind": "control-plane"}, P + "/control-plane/"),
    ({"constructor": "for_instances", "tenant": "platform", "kind": "host"}, P + "/host/"),
    ({"constructor": "for_instances", "tenant": "platform", "kind": "infrastructure-host"},
     P + "/infrastructure-host/"),
    ({"constructor": "for_instances", "tenant": A, "kind": "data-plane"}, T + "/data-plane/"),
    ({"constructor": "for_pool", "tenant": "platform", "pool": "default"}, POOL_P + "/"),
    ({"constructor": "for_pool", "tenant": A, "pool": POOL}, T + "/identity-pool/" + POOL + "/"),
    ({"constructor": "for_pool_objects", "tenant": "platform", "pool": "default", "object_kind": "workload"},
     POOL_P + "/workload/"),
    ({"constructor": "for_pool_objects", "tenant": A, "pool": POOL, "object_kind": "role"},
     T + "/identity-pool/" + POOL + "/role/"),
]
PREFIXES_CONSTRUCTED_REFUSED = [
    ({"constructor": "for_instances", "tenant": "platform", "kind": "authority-plane"}, "covers_nothing",
     "nothing lies below a singleton"),
    ({"constructor": "for_instances", "tenant": A, "kind": "audit-plane"}, "platform_kind",
     "the Audit Plane is `platform`'s, never an Account ID's"),
    ({"constructor": "for_instances", "tenant": A, "kind": "host"}, "platform_kind",
     "a Host is `platform`'s, never an Account ID's"),
]

# The UUID v7 `Name::generate_v7` makes of a time in milliseconds and ten random bytes (RFC 9562):
# the time's low 48 bits big-endian, then the random bytes, the version nibble 7 over the high
# nibble of the first and the variant `10` over the two high bits of the third (WP-11).
GENERATED_V7 = [
    (0, "00000000000000000000"),
    (1_767_225_600_000, "07070707070707070707"),
    (1_700_000_000_123, "0123456789abcdef0123"),
    (0xFFFFFFFFFFFF, "ffffffffffffffffffff"),
    ((1 << 48) + 5, "a5a5a5a5a5a5a5a5a5a5"),
]


def uuid_v7(unix_millis, random_hex):
    """The text of the UUID v7 of `unix_millis` and `random_hex`, ten bytes."""
    random = bytes.fromhex(random_hex)
    check(len(random) == 10)
    raw = bytearray((unix_millis & 0xFFFFFFFFFFFF).to_bytes(6, "big") + random)
    raw[6] = (raw[6] & 0x0F) | 0x70
    raw[8] = (raw[8] & 0x3F) | 0x80
    hexed = raw.hex()
    return "-".join((hexed[0:8], hexed[8:12], hexed[12:16], hexed[16:20], hexed[20:32]))


def constructed_prefix(parts):
    """The canonical text a prefix constructor writes of `parts`, before the parser checks it."""
    tenant = parts.get("tenant", "platform")
    head = R + "/" + tenant
    match parts["constructor"]:
        case "for_scope":
            return R + "/"
        case "for_tenant":
            return head + "/"
        case "for_instances":
            return head + "/" + parts["kind"] + "/"
        case "for_pool":
            return head + "/identity-pool/" + parts["pool"] + "/"
        case "for_pool_objects":
            return head + "/identity-pool/" + parts["pool"] + "/" + parts["object_kind"] + "/"


def constructed_text(parts):
    """The canonical text a constructor writes of `parts`, before the parser checks it."""
    tenant = parts.get("tenant", "platform")
    head = R + "/" + tenant
    match parts["constructor"]:
        case "singleton":
            return head + "/" + parts["kind"]
        case "instance":
            return head + "/" + parts["kind"] + "/" + parts["name"]
        case "identity_pool":
            return head + "/identity-pool/" + parts["pool"]
        case "pool_object":
            return head + "/identity-pool/" + parts["pool"] + "/" + parts["object_kind"] + "/" + parts["id"]


def accepted(parser, text):
    parsed = outcome(parser, text)
    if parsed is None:
        raise SystemExit(f"the generator refuses what the specification accepts: {text}")
    return parsed


def refused(parser, text, reason, why):
    if outcome(parser, text) is not None:
        raise SystemExit(f"the generator accepts what the specification refuses: {text}")
    return {"text": text, "code": CODE, "reason": reason, "why": why}


out = {
    "comment": "Identifiers, prefixes, references, names and SPIFFE IDs of Permguard IDs (iteration 3, WP-02, "
               "WP-06b); see README.md and identifiers.py. Every accepted text writes back unchanged, every "
               "refusal is `code` with the `reason` the Rust crate `permguard-id` names it by, and every text "
               "accepted in one section is refused by the other two parsers.",
    "max_bytes": MAX_BYTES,
    "kinds": [{"kind": kind, "naming": naming, "port": port, "platform_only": platform_only}
              for kind, (naming, port, platform_only) in KINDS.items()],
    "object_kinds": list(OBJECT_KINDS),
    "community_object_kinds": list(COMMUNITY_OBJECT_KINDS),
    "names": {
        "accepted": [dict(text=text, **accepted(parse_name, text)) for text in NAMES_ACCEPTED],
        "refused": [refused(parse_name, text, reason, why) for text, reason, why in NAMES_REFUSED],
    },
    "identifiers": {
        "accepted": [dict(text=text, **accepted(parse_identifier, text)) for text in IDENTIFIERS_ACCEPTED],
        "refused": [refused(parse_identifier, text, reason, why) for text, reason, why in IDENTIFIERS_REFUSED],
    },
    "prefixes": {"accepted": [],
                 "refused": [refused(parse_prefix, text, reason, why) for text, reason, why in PREFIXES_REFUSED]},
    "references": {
        "accepted": [dict(text=text, **accepted(parse_reference, text)) for text in REFERENCES_ACCEPTED],
        "refused": [refused(parse_reference, text, reason, why) for text, reason, why in REFERENCES_REFUSED],
    },
    "spiffe": {"refused": [refused(parse_spiffe, text, reason, why) for text, reason, why in SPIFFE_REFUSED]},
    "construction": {"scope": SCOPE, "accepted": [], "refused": []},
    "prefix_construction": {"scope": SCOPE, "accepted": [], "refused": []},
    "uuid_v7": [],
}

for text, covered, not_covered in PREFIXES_ACCEPTED:
    prefix = accepted(parse_prefix, text)
    for identifier in covered + not_covered:
        if covers(prefix, accepted(parse_identifier, identifier)) != (identifier in covered):
            raise SystemExit(f"{text} and {identifier}: the generator disagrees with the specification")
    out["prefixes"]["accepted"].append(dict(text=text, **prefix, covers=covered, covers_not=not_covered))

# The SPIFFE ID of every accepted identifier reads back as it.
for entry in out["identifiers"]["accepted"]:
    if accepted(parse_spiffe, entry["spiffe"])["permguard"] != entry["text"]:
        raise SystemExit(f"{entry['spiffe']} does not read back as {entry['text']}")

for parts, text in CONSTRUCTED:
    written = constructed_text(parts)
    if written != text or outcome(parse_identifier, written) is None:
        raise SystemExit(f"{parts} is not constructed as {text}")
    out["construction"]["accepted"].append(dict(parts, text=text))
for parts, reason, why in CONSTRUCTED_REFUSED:
    if outcome(parse_identifier, constructed_text(parts)) is not None:
        raise SystemExit(f"the generator accepts what the specification refuses: {parts}")
    out["construction"]["refused"].append(dict(parts, code=CODE, reason=reason, why=why))

for parts, text in PREFIXES_CONSTRUCTED:
    written = constructed_prefix(parts)
    if written != text or outcome(parse_prefix, written) is None:
        raise SystemExit(f"{parts} is not constructed as {text}")
    out["prefix_construction"]["accepted"].append(dict(parts, text=text))
for parts, reason, why in PREFIXES_CONSTRUCTED_REFUSED:
    if outcome(parse_prefix, constructed_prefix(parts)) is not None:
        raise SystemExit(f"the generator accepts what the specification refuses: {parts}")
    out["prefix_construction"]["refused"].append(dict(parts, code=CODE, reason=reason, why=why))
for unix_millis, random_hex in GENERATED_V7:
    text = uuid_v7(unix_millis, random_hex)
    if parse_name(text) is None:
        raise SystemExit(f"{text}, the UUID v7 of {unix_millis} and {random_hex}, is no name")
    out["uuid_v7"].append({"unix_millis": unix_millis, "random": random_hex, "text": text})

# Each form is its own: an accepted text of one section is never another's.
parsers = {"identifiers": parse_identifier, "prefixes": parse_prefix, "references": parse_reference}
for section, parser in parsers.items():
    for other, other_parser in parsers.items():
        if other != section:
            for entry in out[section]["accepted"]:
                if outcome(other_parser, entry["text"]) is not None:
                    raise SystemExit(f"{entry['text']} reads as one of {section} and of {other}")

json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
