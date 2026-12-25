# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/identifiers.json (iteration 3, Permguard IDs, WP-02).

Reads every identifier, prefix and reference below with its own parser, written from the
specification's Permguard IDs grammar (`req2-permguard-ids.md`) and req1's Workload identifiers,
Canonical form, Kinds, Resource profile and Workspace remotes, never by calling the Rust one, so the
Rust tests and every SDK compare their parser with a second implementation. Each input carries the
outcome written by hand, accepted or refused, and the generator stops when its parser disagrees, so
a vector is never what a parser happened to say.
"""
import json, re, sys

SCHEME = "permguard://"
MAX_BYTES = 2048
CODE = "invalid_argument"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SEGMENT = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
ACCOUNT_ID = re.compile(r"^[1-9][0-9]{15}$")
CATALOG_NAME = re.compile(r"^[a-z][a-z0-9_-]{1,61}[a-z0-9]$")
REF_SEGMENT = re.compile(r"^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?$")

# kind: (naming, port, platform_only). naming "always", "never", or "successor": the first without
# a name, each one after it named. platform_only: the tenant is always `platform`.
KINDS = {
    "platform-plane": ("never", 11443, True),
    "authority-plane": ("never", 8443, True),
    "audit-plane": ("successor", 9443, True),
    "inventory-plane": ("successor", 10443, True),
    "control-plane": ("successor", 6443, False),
    "data-plane": ("always", 7443, False),
    "host": ("always", None, True),
    "identity-pool": ("always", None, False),
    "tenant-plane": ("never", None, True),
    "infrastructure-host": ("always", None, True),
}
OBJECT_KINDS = ("identity", "workload", "application", "identity-source")


class Refused(Exception):
    pass


def check(condition):
    if not condition:
        raise Refused()


def is_org(text):
    labels = text.split(".")
    return len(text) <= 253 and all(LABEL.match(label) for label in labels) and not labels[-1].isdigit()


def is_partition(text):
    return text == "global" or bool(UUID.match(text))


def is_tenant(text):
    # `platform`, or an Account ID: exactly 16 ASCII decimal digits, the first not `0`.
    return text == "platform" or (text.isascii() and bool(ACCOUNT_ID.match(text)))


def is_name(text):
    return text != "tenants" and bool(SEGMENT.match(text))


def front(text):
    """The org and the path after it, or Refused: the checks every form shares."""
    check(len(text.encode()) <= MAX_BYTES and text.startswith(SCHEME))
    rest = text[len(SCHEME):]
    check(not any(c in rest for c in "%*?#"))
    org, slash, path = rest.partition("/")
    check(is_org(org))
    return org, (path if slash else None)


def tenant_and_kind(tenant, kind):
    check(is_tenant(tenant) and kind in KINDS)
    check(tenant == "platform" or not KINDS[kind][2])


def tail_of(kind, tail):
    """(name, object_kind, object_id) of an identifier of `kind` whose segments after it are `tail`."""
    naming = KINDS[kind][0]
    if kind == "identity-pool":
        check(len(tail) in (1, 3) and is_name(tail[0]))
        if len(tail) == 3:
            check(tail[1] in OBJECT_KINDS and is_name(tail[2]))
            return tail[0], tail[1], tail[2]
        return tail[0], None, None
    if len(tail) == 0:
        check(naming != "always")
        return None, None, None
    check(len(tail) == 1 and naming != "never" and is_name(tail[0]))
    if kind in ("host", "infrastructure-host"):
        check(UUID.match(tail[0]))
    return tail[0], None, None


def identifier_of(org, segments):
    check(len(segments) >= 4 and "" not in segments)
    partition, region, tenant, kind, tail = segments[0], segments[1], segments[2], segments[3], segments[4:]
    check(is_partition(partition) and SEGMENT.match(region))
    tenant_and_kind(tenant, kind)
    name, object_kind, object_id = tail_of(kind, tail)
    return {"org": org, "partition": partition, "region": region, "tenant": tenant, "kind": kind,
            "name": name, "pool": name if kind == "identity-pool" else None,
            "object_kind": object_kind, "object_id": object_id}


def parse_identifier(text):
    org, path = front(text)
    check(path is not None and not path.endswith("/"))
    return identifier_of(org, path.split("/"))


def parse_prefix(text):
    org, path = front(text)
    check(path is not None and path.endswith("/") and path != "/" and path != "")
    segments = path[:-1].split("/")
    check("" not in segments and is_partition(segments[0]) and all(SEGMENT.match(s) for s in segments[1:]))
    # [partition, region, tenant, kind, tail...]: some identifier has more segments, starting with
    # these ones.
    if len(segments) >= 3:
        check(is_tenant(segments[2]))
    if len(segments) >= 4:
        kind, tail = segments[3], segments[4:]
        tenant_and_kind(segments[2], kind)
        if not tail:
            check(KINDS[kind][0] != "never")
        else:
            # Below a named Plane or Host nothing lies; below a pool its objects, of one kind.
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
    check(bool(UUID.match(text) or CATALOG_NAME.match(text)))
    return text


def parse_reference(text):
    org, path = front(text)
    check(path is not None)
    path, at, ref = path.partition("@")
    check(not path.endswith("/"))
    segments = path.split("/")
    check(len(segments) >= 4 and segments[3] in ("authority-plane", "audit-plane", "inventory-plane",
                                                 "control-plane", "data-plane"))
    kind = segments[3]
    if kind == "data-plane":
        named = 1
    elif kind == "authority-plane":
        named = 0
    else:
        # A tenant's first Control Plane, the active Audit or Inventory Plane: no name, so
        # `tenants`, never a name, follows the kind.
        named = 1 if len(segments) > 4 and segments[4] != "tenants" else 0
    plane, below = segments[:4 + named], segments[4 + named:]
    identifier = identifier_of(org, plane)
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
        check(ledger is not None and 0 < len(ref) <= 255 and all(REF_SEGMENT.match(s) for s in segments_of_ref))
    return {"identifier": SCHEME + org + "/" + "/".join(plane), "tenant": below[1], "zone": zone,
            "ledger": ledger, "ref": ref if at else None}


def outcome(parser, text):
    try:
        return parser(text)
    except Refused:
        return None


H = "01a26437-4af8-7cdf-a862-9ef8d58f9abf"
U = "0198f2aa-0000-7000-8000-000000000010"
A = "1048293746102938"
POOL = "019b0001-7a12-7e34-b567-89abcdef0001"
OBJECT = "019a695a-cda9-7e60-8988-cb07a0e0ae04"
R = "permguard://acme.com/global/eu-west-1"
P = R + "/platform"
T = R + "/" + A
CP = P + "/control-plane/billing"
CP1 = P + "/control-plane"
DP = P + "/data-plane/billing-dp-01"
POOL_P = P + "/identity-pool/default"

IDENTIFIERS_ACCEPTED = [
    P + "/platform-plane",
    P + "/authority-plane",
    P + "/audit-plane",
    P + "/audit-plane/2027",
    P + "/inventory-plane",
    P + "/inventory-plane/2027",
    P + "/tenant-plane",
    CP1,
    CP,
    DP,
    P + "/data-plane/default",
    P + "/data-plane/billing-dp-02",
    P + "/host/" + H,
    P + "/infrastructure-host/" + H,
    POOL_P,
    POOL_P + "/identity/mario",
    POOL_P + "/identity/lucia",
    POOL_P + "/workload/billing",
    POOL_P + "/application/orders",
    POOL_P + "/application/application",
    POOL_P + "/identity-source/acme-ca",
    T + "/control-plane",
    T + "/control-plane/orders",
    T + "/data-plane/orders-dp-01",
    T + "/identity-pool/default/application/invoices",
    T + "/identity-pool/" + POOL,
    T + "/identity-pool/" + POOL + "/identity/" + OBJECT,
    "permguard://acme.com/" + U + "/eu-west-1/platform/control-plane/billing",
    "permguard://acme.com/global/aws-eu-west-1/platform/data-plane/payments-dp-01",
    "permguard://eu.acme.com/global/onprem-milan/platform/control-plane/payments",
    "permguard://cluster.local/global/local-region/platform/control-plane",
    "permguard://cluster.local/global/local-region/platform/data-plane/default",
]

IDENTIFIERS_REFUSED = [
    ("permguard://ACME.com/global/eu-west-1/platform/control-plane/billing", "upper case"),
    ("permguard://acme.com/%67lobal/eu-west-1/platform/control-plane/billing", "percent-encoding"),
    ("permguard://acme.com/*/eu-west-1/platform/control-plane/billing", "`*` is not a partition"),
    ("permguard://acme.com/global/eu-west-1//platform/control-plane/billing", "an empty segment"),
    ("permguard://acme.com:443/global/eu-west-1/platform/control-plane/billing", "a port"),
    (CP + "/", "a trailing `/` on an identifier"),
    (R + "/control-plane/billing", "no tenant: the fourth segment always is one, and `control-plane` is none"),
    (R + "/acme/control-plane/billing", "`acme` is not a tenant: a tenant is `platform` or an Account ID"),
    (R + "/Platform/control-plane", "`Platform`, not `platform`"),
    (R + "/104829374610293/control-plane", "an Account ID of 15 digits"),
    (R + "/10482937461029381/control-plane", "an Account ID of 17 digits"),
    (R + "/0104829374610293/control-plane", "an Account ID never starts with `0`"),
    (R + "/104829374610293a/control-plane", "a letter in an Account ID"),
    (R + "/１048293746102938/control-plane", "a digit outside ASCII in an Account ID"),
    (R + "/" + U + "/control-plane", "a UUID is a partition, never a tenant"),
    (CP1 + "/tenants", "`tenants` is never a name: it opens what a Plane holds of a tenant"),
    (P + "/data-plane", "no name: a Data Plane always has one"),
    (P + "/authority-plane/billing", "a name: the Authority Plane is one per partition"),
    (P + "/identity-pool", "no pool: an identity pool always has a name"),
    (POOL_P + "/identity", "an object kind without its id"),
    (POOL_P + "/workload", "an object kind without its id"),
    (POOL_P + "/client/ci", "`client` is not an object kind"),
    (POOL_P + "/person/lucia", "`person` is not an object kind"),
    (POOL_P + "/service-account/billing", "`service-account` is not an object kind"),
    (POOL_P + "/group/admins", "`group` is Enterprise's object kind, not Community's"),
    (POOL_P + "/role/reader", "`role` is Enterprise's object kind, not Community's"),
    (POOL_P + "/permission/read", "`permission` is Enterprise's object kind, not Community's"),
    (POOL_P + "/Identity/mario", "`Identity`, not `identity`"),
    (POOL_P + "/identity/mario/more", "a segment after the object's id"),
    (POOL_P + "/identity/tenants", "`tenants` is never an id"),
    (POOL_P + "/identity/Mario", "upper case in an id"),
    (P + "/identity-pool/tenants", "`tenants` is never a pool"),
    (DP + "/identity/mario", "an object kind only under `identity-pool`"),
    (P + "/authority-plane/identity/mario", "nothing below the Authority Plane: its pools are the tenant's"),
    (P + "/database/orders", "`database` is not a kind"),
    (P + "/application/orders", "`application` is no kind: an application is an object of an identity pool"),
    (T + "/platform-plane", "the Platform Plane is `platform`'s, never an Account ID's"),
    (T + "/authority-plane", "the Authority Plane is `platform`'s, never an Account ID's"),
    (T + "/audit-plane", "the Audit Plane is `platform`'s, never an Account ID's"),
    (T + "/inventory-plane/2027", "the Inventory Plane is `platform`'s, never an Account ID's"),
    (T + "/tenant-plane", "the Tenant Plane is `platform`'s, never an Account ID's"),
    (T + "/host/" + H, "a Host is `platform`'s, never an Account ID's"),
    (T + "/infrastructure-host/" + H, "an unfederated Host is `platform`'s, never an Account ID's"),
    (CP + "/" + "b" * 2000, "longer than 2048 bytes"),
    ("PERMGUARD://acme.com/global/eu-west-1/platform/control-plane/billing", "the scheme in upper case"),
    ("https://acme.com/global/eu-west-1/platform/control-plane/billing", "another scheme"),
    ("permguard://mario@acme.com/global/eu-west-1/platform/control-plane/billing", "a user"),
    ("permguard://acme.com./global/eu-west-1/platform/control-plane/billing", "a trailing dot on the org"),
    ("permguard://10.0.0.1/global/eu-west-1/platform/control-plane/billing", "an address, not a DNS name"),
    ("permguard://acme_corp.com/global/eu-west-1/platform/control-plane/billing", "`_` in the org"),
    ("permguard://-acme.com/global/eu-west-1/platform/control-plane/billing", "a label starting with `-`"),
    ("permguard://acme.com", "the trust domain, never a workload"),
    ("permguard://acme.com/global", "no region, no tenant and no kind"),
    ("permguard://acme.com/global/eu-west-1", "no tenant and no kind"),
    (P, "no kind"),
    ("permguard://acme.com/Global/eu-west-1/platform/control-plane/billing", "`Global`, not `global`"),
    ("permguard://acme.com/dedicated/eu-west-1/platform/control-plane/billing", "a partition neither `global` nor a UUID"),
    ("permguard://acme.com/" + U.upper() + "/eu-west-1/platform/control-plane/billing", "a UUID in upper case"),
    ("permguard://acme.com/global/-eu-west-1/platform/control-plane/billing", "a region starting with `-`"),
    ("permguard://acme.com/global/eu_west_1/platform/control-plane/billing", "`_` in a region"),
    ("permguard://acme.com/global/" + "r" * 64 + "/platform/control-plane/billing", "a region of 64 characters"),
    ("permguard://acme.com/global/./platform/control-plane/billing", "a `.` segment"),
    (P + "/control-plane/..", "a `..` segment"),
    (P + "/control-plane/Billing", "upper case in a name"),
    (P + "/control-plane/bïgling", "a name outside ASCII"),
    (P + "/control-plane/billing?view=1", "a query"),
    (P + "/control-plane/billing#top", "a fragment"),
    (P + "/control-plane/billing/extra", "a segment after the name"),
    (P + "/platform-plane/main", "a name: the Platform Plane is one per partition"),
    (P + "/tenant-plane/main", "a name: the Tenant Plane is one per partition"),
    (P + "/audit-plane/2027/more", "a segment after a successor's name"),
    (P + "/audit-plane/tenants", "`tenants` is never a successor's name"),
    (P + "/host", "no name: a Host always has one"),
    (P + "/host/host-01", "a Host's name is its host_id, a UUID"),
    (P + "/host/" + H.upper(), "a host_id in upper case"),
    (P + "/infrastructure-host/infra-01", "an unfederated Host's name is its host_id, a UUID"),
    (P + "/infrastructure-host", "an unfederated Host always takes its host_id"),
    (P + "/data-plane/*", "`*` is never a name"),
    (CP + "/profile/native", "an identifier carries no profile"),
    (POOL_P + "/profile/native/identity/lucia", "an identifier carries no profile"),
    (CP + "/tenants/platform/profile/native/zones/delivery", "a reference, not an identifier"),
    # Every form before Permguard IDs: the kind was the fourth segment, and the principals and
    # applications were below the Authority Plane and the kind `application`.
    (R + "/platform-plane", "before Permguard IDs: no tenant"),
    (R + "/authority-plane", "before Permguard IDs: no tenant"),
    (R + "/audit-plane/2027", "before Permguard IDs: no tenant"),
    (R + "/inventory-plane", "before Permguard IDs: no tenant"),
    (R + "/tenant-plane", "before Permguard IDs: no tenant"),
    (R + "/data-plane/billing-dp-01", "before Permguard IDs: no tenant"),
    (R + "/host/" + H, "before Permguard IDs: no tenant"),
    (R + "/infrastructure-host/" + H, "before Permguard IDs: no tenant"),
    (R + "/application/orders", "before Permguard IDs: a platform application, now an object of `platform`'s pool"),
    (R + "/application/tenants/application/invoices", "before Permguard IDs: a tenant's application"),
    (R + "/application/tenants/" + U + "/invoices", "before Permguard IDs: an application of a UUID tenant"),
    (R + "/authority-plane/tenants/administration/identity/mario", "before Permguard IDs: a principal of `administration`"),
    (R + "/authority-plane/tenants/administration/workload/admin", "before Permguard IDs: a principal of `administration`"),
    (R + "/authority-plane/tenants/application/identity/lucia", "before Permguard IDs: a principal of `application`"),
    (R + "/authority-plane/tenants/application/workload/billing", "before Permguard IDs: a principal of `application`"),
    (R + "/authority-plane/tenants/" + U + "/identity/anna", "before Permguard IDs: a principal of a UUID tenant"),
    ("permguard://cluster.local/global/default/control-plane/local", "before Permguard IDs: Community's default Control Plane"),
    (R + "/administration/control-plane", "`administration` is a type, never a tenant"),
    (R + "/application/control-plane", "`application` was a kind before Permguard IDs, never a tenant"),
    (P + "/authority-plane/tenants/administration/identity/mario", "nothing below the Authority Plane"),
]

PREFIXES_ACCEPTED = [
    ("permguard://acme.com/global/", [P + "/authority-plane", CP, P + "/host/" + H, T + "/control-plane"],
     ["permguard://acme.org/global/eu-west-1/platform/control-plane/billing",
      "permguard://acme.com/" + U + "/eu-west-1/platform/control-plane/billing"]),
    (R + "/", [CP, POOL_P + "/identity/lucia", T + "/control-plane"],
     ["permguard://acme.com/global/us-east-1/platform/control-plane/billing"]),
    (P + "/", [CP, CP1, POOL_P + "/identity/lucia"], [T + "/control-plane", T + "/identity-pool/default"]),
    (T + "/", [T + "/control-plane", T + "/identity-pool/default/application/invoices"], [CP1, POOL_P]),
    (P + "/data-plane/", [DP, P + "/data-plane/billing-dp-02"],
     [CP, "permguard://acme.com/global/us-east-1/platform/data-plane/billing-dp-01", T + "/data-plane/orders-dp-01"]),
    (P + "/control-plane/", [CP, P + "/control-plane/payments"], [CP1, DP]),
    (P + "/host/", [P + "/host/" + H], [P + "/infrastructure-host/" + H]),
    (P + "/identity-pool/", [POOL_P, POOL_P + "/identity/mario"], [CP1]),
    (POOL_P + "/", [POOL_P + "/identity/mario", POOL_P + "/workload/billing", POOL_P + "/application/orders",
                    POOL_P + "/identity-source/acme-ca"],
     [POOL_P, T + "/identity-pool/default/application/invoices"]),
    (POOL_P + "/identity/", [POOL_P + "/identity/mario", POOL_P + "/identity/lucia"],
     [POOL_P + "/workload/billing", POOL_P + "/identity-source/acme-ca"]),
    (POOL_P + "/workload/", [POOL_P + "/workload/billing"], [POOL_P + "/identity/mario"]),
    (POOL_P + "/application/", [POOL_P + "/application/orders"], [POOL_P + "/identity/mario"]),
    (T + "/identity-pool/" + POOL + "/identity/", [T + "/identity-pool/" + POOL + "/identity/" + OBJECT],
     [T + "/identity-pool/" + POOL]),
    (P + "/audit-plane/", [P + "/audit-plane/2027"], [P + "/audit-plane"]),
    (P + "/inventory-plane/", [P + "/inventory-plane/2027"], [P + "/inventory-plane"]),
    ("permguard://acme.com/" + U + "/", ["permguard://acme.com/" + U + "/eu-west-1/platform/control-plane/billing"], [CP]),
]

PREFIXES_REFUSED = [
    (P + "/data-plane", "no trailing `/`: an identifier, not a prefix"),
    ("permguard://acme.com", "the trust domain"),
    ("permguard://acme.com/", "a prefix reaches at least the partition"),
    (P + "/data-plane/*", "`*` is refused everywhere"),
    (R + "//", "an empty segment"),
    (DP + "/", "nothing lies below a Data Plane's identifier"),
    (CP + "/", "nothing lies below a further Control Plane's identifier"),
    (P + "/platform-plane/", "the Platform Plane is one per partition: nothing below it"),
    (P + "/authority-plane/", "the Authority Plane is one per partition: nothing below it"),
    (P + "/tenant-plane/", "the Tenant Plane is one per partition: nothing below it"),
    (P + "/authority-plane/billing/", "the Authority Plane takes no name"),
    (P + "/control-plane/tenants/", "`tenants` is never a name"),
    (P + "/audit-plane/2027/", "nothing lies below a successor's identifier"),
    (P + "/database/", "`database` is not a kind"),
    (P + "/Data-plane/", "upper case"),
    ("permguard://acme.com/Global/", "`Global`, not `global`"),
    (R + "/acme/", "`acme` is not a tenant"),
    (R + "/0104829374610293/", "an Account ID never starts with `0`"),
    (R + "/data-plane/", "before Permguard IDs: no tenant"),
    (R + "/application/", "before Permguard IDs: the kind `application`"),
    (R + "/authority-plane/tenants/application/", "before Permguard IDs: a tenant's principals"),
    (T + "/host/", "a Host is never an Account ID's"),
    (P + "/identity-pool/tenants/", "`tenants` is never a pool"),
    (POOL_P + "/client/", "`client` is not an object kind"),
    (POOL_P + "/identity/mario/", "nothing lies below an object"),
    (P + "/host/" + H + "/", "nothing lies below a Host's identifier"),
    ("permguard://acme.com:443/global/", "a port"),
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
    CP1 + "/tenants/platform",
    CP1 + "/tenants/platform/profile/native/zones/invoices",
    CP1 + "/tenants/platform/profile/native/zones/invoices/ledgers/main@main",
    T + "/control-plane/tenants/" + A + "/profile/native/zones/invoices",
    DP + "/tenants/platform/profile/native/zones/invoices",
    DP + "/tenants/" + A + "/profile/native/zones/" + U,
    P + "/authority-plane/tenants/platform",
    P + "/audit-plane/tenants/platform",
    P + "/audit-plane/2027/tenants/platform",
    P + "/inventory-plane/tenants/platform",
    P + "/inventory-plane/2027/tenants/" + A,
]

REFERENCES_REFUSED = [
    (CP + "/tenants/platform/profile/iam/zones/delivery", "another profile than `native`"),
    (CP1 + "/tenants/platform/profile/iam/zones/delivery", "another profile than `native`"),
    (CP + "/tenants/platform/profile/Native/zones/delivery", "`Native` is not `native`"),
    (CP + "/tenants/platform/profile/*/zones/delivery", "`profile/*`: a profile is named, never matched"),
    (CP + "/tenants/platform/profile/*", "`profile/*`"),
    (CP + "/tenants/platform/zones/delivery", "no profile where a zone follows"),
    (CP1 + "/tenants/platform/zones/delivery", "no profile where a zone follows"),
    (CP + "/tenants/platform/zones/delivery/ledgers/release-pipeline", "no profile where a zone follows"),
    (DP + "/tenants/platform/zones/invoices", "no profile where a zone follows"),
    (CP + "/tenants/platform/profile/native", "a profile without its zone"),
    (CP + "/tenants/platform/profile/native/zones", "`zones` without a zone"),
    (CP + "/tenants/platform/profile/native/zones/*", "`*` is never a zone"),
    (P + "/authority-plane/tenants/platform/profile/native/zones/delivery", "only a Control or Data Plane takes a profile"),
    (P + "/audit-plane/tenants/platform/profile/native/zones/delivery", "the Audit Plane stops at the tenant"),
    (P + "/inventory-plane/tenants/platform/profile/native", "the Inventory Plane stops at the tenant"),
    (DP + "/tenants/platform/profile/native/zones/invoices/ledgers/main", "ledgers only below a Control Plane"),
    (CP + "/tenants/platform/profile/native/zones/delivery@main", "a ref without a ledger"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@", "an empty ref"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@Main", "a ref in upper case"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@feature//login", "a ref with an empty segment"),
    (CP + "/tenants/platform/profile/native/zones/Delivery", "a zone name in upper case"),
    (CP + "/tenants/platform/profile/native/zones/" + U.upper(), "a zone id in upper case"),
    (CP + "/tenants/platform/profile/native/zones/de", "a zone name shorter than 3 characters"),
    (CP + "/tenants/platform/profile/native/zones/1zone", "a zone name starting with a digit"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/a.b", "a `.` in a ledger name"),
    (CP + "/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline/more", "a segment after the ledger"),
    (CP + "/tenants/platform/profile/native/zones/delivery%2Fx", "percent-encoding"),
    (CP + "/tenants/platform/profile/native/zones/delivery/", "a trailing `/`"),
    (CP + "/tenants//profile/native/zones/delivery", "an empty segment"),
    (CP, "an identifier: a reference names a tenant"),
    (CP1, "an identifier: a reference names a tenant"),
    (CP + "/tenants", "no tenant"),
    (CP + "/tenants/billing", "`billing` is not a tenant"),
    (CP + "/tenants/application", "`application` is no tenant any more: `platform`"),
    (CP + "/tenants/administration", "`administration` is a type, never a tenant"),
    (CP + "/tenants/" + U, "a UUID is no tenant: an Account ID"),
    (CP + "/tenants/0104829374610293", "an Account ID never starts with `0`"),
    (CP + "/zones/delivery", "no tenant before the zone"),
    (P + "/data-plane/tenants/platform", "a Data Plane always has a name, and `tenants` is never one"),
    (P + "/platform-plane/tenants/platform", "the Platform Plane holds no tenant"),
    (P + "/tenant-plane/tenants/platform", "the Tenant Plane is not a Plane that holds tenants"),
    (P + "/host/" + H + "/tenants/platform", "a Host is not a Plane"),
    (POOL_P + "/tenants/platform", "an identity pool is not a Plane"),
    (POOL_P + "/identity/lucia", "an object's identifier, not a reference"),
    (T + "/audit-plane/tenants/" + A, "the Audit Plane is `platform`'s, never an Account ID's"),
    ("permguard://ACME.com/global/eu-west-1/platform/control-plane/billing/tenants/platform", "upper case in the org"),
    (R + "/control-plane/billing/tenants/application/profile/native/zones/delivery", "before Permguard IDs: the Control Plane without its tenant"),
    (R + "/control-plane/billing/tenants/application", "before Permguard IDs: the Control Plane without its tenant"),
    (R + "/authority-plane/tenants/application", "before Permguard IDs: the Authority Plane without its tenant"),
    (R + "/audit-plane/tenants/administration", "before Permguard IDs: the Audit Plane without its tenant"),
    (R + "/inventory-plane/2027/tenants/" + U, "before Permguard IDs: the Inventory Plane without its tenant"),
    (R + "/data-plane/billing-dp-01/tenants/application/profile/native/zones/invoices", "before Permguard IDs: the Data Plane without its tenant"),
]


def accepted(parser, text):
    parsed = outcome(parser, text)
    if parsed is None:
        raise SystemExit(f"the generator refuses what the specification accepts: {text}")
    return parsed


def refused(parser, text, why):
    if outcome(parser, text) is not None:
        raise SystemExit(f"the generator accepts what the specification refuses: {text}")
    return {"text": text, "code": CODE, "why": why}


out = {
    "comment": "Identifiers, prefixes and references of Permguard IDs (iteration 3, WP-02); see README.md and identifiers.py. "
               "Every accepted text writes back unchanged, every refusal is `code`, and every text "
               "accepted in one section is refused by the other two parsers.",
    "max_bytes": MAX_BYTES,
    "kinds": [{"kind": kind, "naming": naming, "port": port, "platform_only": platform_only}
              for kind, (naming, port, platform_only) in KINDS.items()],
    "object_kinds": list(OBJECT_KINDS),
    "identifiers": {
        "accepted": [dict(text=text, **accepted(parse_identifier, text)) for text in IDENTIFIERS_ACCEPTED],
        "refused": [refused(parse_identifier, text, why) for text, why in IDENTIFIERS_REFUSED],
    },
    "prefixes": {"accepted": [], "refused": [refused(parse_prefix, text, why) for text, why in PREFIXES_REFUSED]},
    "references": {
        "accepted": [dict(text=text, **accepted(parse_reference, text)) for text in REFERENCES_ACCEPTED],
        "refused": [refused(parse_reference, text, why) for text, why in REFERENCES_REFUSED],
    },
}

for text, covered, not_covered in PREFIXES_ACCEPTED:
    prefix = accepted(parse_prefix, text)
    for identifier in covered + not_covered:
        if covers(prefix, accepted(parse_identifier, identifier)) != (identifier in covered):
            raise SystemExit(f"{text} and {identifier}: the generator disagrees with the specification")
    out["prefixes"]["accepted"].append(dict(text=text, **prefix, covers=covered, covers_not=not_covered))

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
