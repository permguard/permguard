# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/identifiers.json (iteration 1, WP-01).

Reads every identifier, prefix and reference below with its own parser, written from the
specification's Workload identifiers, Canonical form, Kinds, Resource profile and Workspace
remotes, never by calling the Rust one, so the Rust tests and every SDK compare their parser with
a second implementation. Each input carries the outcome written by hand, accepted or refused, and
the generator stops when its parser disagrees, so a vector is never what a parser happened to say.
"""
import json, re, sys

SCHEME = "permguard://"
MAX_BYTES = 2048
CODE = "invalid_argument"
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
SEGMENT = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
CATALOG_NAME = re.compile(r"^[a-z][a-z0-9_-]{1,61}[a-z0-9]$")
REF_SEGMENT = re.compile(r"^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?$")

# kind: (naming, port); naming "always", "never", or "successor": a name only for a successor.
KINDS = {
    "platform-plane": ("never", 11443),
    "authority-plane": ("never", 8443),
    "audit-plane": ("successor", 9443),
    "inventory-plane": ("successor", 10443),
    "control-plane": ("always", 6443),
    "data-plane": ("always", 7443),
    "host": ("always", None),
    "application": ("always", None),
    "tenant-plane": ("never", None),
    "infrastructure-host": ("always", None),
}
PRINCIPALS = ("identity", "workload")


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
    return text in ("administration", "application") or bool(UUID.match(text))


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


def tail_of(kind, tail):
    """(tenant, principal, name) of an identifier of `kind` whose segments after it are `tail`."""
    naming = KINDS[kind][0]
    if kind == "authority-plane" and len(tail) == 4:
        check(tail[0] == "tenants" and is_tenant(tail[1]) and tail[2] in PRINCIPALS and is_name(tail[3]))
        return tail[1], tail[2], tail[3]
    if kind == "application" and len(tail) == 3:
        check(tail[0] == "tenants" and is_tenant(tail[1]) and tail[1] != "administration" and is_name(tail[2]))
        return tail[1], None, tail[2]
    if len(tail) == 0:
        check(naming != "always")
        return None, None, None
    check(len(tail) == 1 and naming != "never" and is_name(tail[0]))
    if kind in ("host", "infrastructure-host"):
        check(UUID.match(tail[0]))
    return None, None, tail[0]


def identifier_of(org, segments):
    check(len(segments) >= 3 and "" not in segments)
    partition, region, kind, tail = segments[0], segments[1], segments[2], segments[3:]
    check(is_partition(partition) and SEGMENT.match(region) and kind in KINDS)
    tenant, principal, name = tail_of(kind, tail)
    return {"org": org, "partition": partition, "region": region, "kind": kind,
            "tenant": tenant, "principal": principal, "name": name}


def parse_identifier(text):
    org, path = front(text)
    check(path is not None and not path.endswith("/"))
    return identifier_of(org, path.split("/"))


def parse_prefix(text):
    org, path = front(text)
    check(path is not None and path.endswith("/") and path != "/" and path != "")
    segments = path[:-1].split("/")
    check("" not in segments and is_partition(segments[0]) and all(SEGMENT.match(s) for s in segments[1:]))
    if len(segments) >= 3:
        kind, tail = segments[2], segments[3:]
        check(kind in KINDS)
        # Some identifier of the kind has more segments than the prefix, starting with them.
        if kind in ("platform-plane", "tenant-plane"):
            raise Refused()
        if tail:
            check(kind in ("application", "authority-plane") and tail[0] == "tenants")
            if len(tail) >= 2:
                check(is_tenant(tail[1]))
                if kind == "application":
                    check(len(tail) == 2 and tail[1] != "administration")
                else:
                    check(len(tail) == 2 or (len(tail) == 3 and tail[2] in PRINCIPALS))
    return {"org": org, "partition": segments[0], "segments": segments[1:]}


def path_of(identifier):
    path = [identifier["region"], identifier["kind"]]
    if identifier["tenant"] is not None:
        path += ["tenants", identifier["tenant"]]
    path += [part for part in (identifier["principal"], identifier["name"]) if part is not None]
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
    check(len(segments) >= 3 and segments[2] in ("authority-plane", "audit-plane", "inventory-plane",
                                                 "control-plane", "data-plane"))
    kind = segments[2]
    if kind in ("control-plane", "data-plane"):
        named = 1
    elif kind == "authority-plane":
        named = 0
    else:
        named = 1 if len(segments) > 3 and segments[3] != "tenants" else 0
    plane, below = segments[:3 + named], segments[3 + named:]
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
P = "permguard://acme.com/global/eu-west-1"
CP = P + "/control-plane/billing"
DP = P + "/data-plane/billing-dp-01"

IDENTIFIERS_ACCEPTED = [
    P + "/platform-plane",
    P + "/authority-plane",
    P + "/audit-plane",
    P + "/audit-plane/2027",
    P + "/inventory-plane",
    P + "/inventory-plane/2027",
    P + "/tenant-plane",
    CP,
    DP,
    P + "/data-plane/billing-dp-02",
    P + "/host/" + H,
    P + "/infrastructure-host/" + H,
    P + "/application/orders",
    P + "/application/application",
    P + "/application/tenants/application/invoices",
    P + "/application/tenants/" + U + "/invoices",
    P + "/authority-plane/tenants/administration/identity/mario",
    P + "/authority-plane/tenants/administration/workload/admin",
    P + "/authority-plane/tenants/application/identity/lucia",
    P + "/authority-plane/tenants/application/workload/billing",
    P + "/authority-plane/tenants/" + U + "/identity/anna",
    "permguard://acme.com/" + U + "/eu-west-1/control-plane/billing",
    "permguard://acme.com/global/aws-eu-west-1/data-plane/payments-dp-01",
    "permguard://eu.acme.com/global/onprem-milan/control-plane/payments",
    "permguard://cluster.local/global/dev/control-plane/local",
]

IDENTIFIERS_REFUSED = [
    ("permguard://ACME.com/global/eu-west-1/control-plane/billing", "upper case"),
    ("permguard://acme.com/%67lobal/eu-west-1/control-plane/billing", "percent-encoding"),
    ("permguard://acme.com/*/eu-west-1/control-plane/billing", "`*` is not a partition"),
    ("permguard://acme.com/global/eu-west-1//control-plane/billing", "an empty segment"),
    ("permguard://acme.com:443/global/eu-west-1/control-plane/billing", "a port"),
    (CP + "/", "a trailing `/` on an identifier"),
    (P + "/application/tenants", "`tenants` is never a name: it opens a tenant's applications"),
    (P + "/application/tenants/administration/orders", "`administration` has no applications"),
    (P + "/data-plane", "no name: a Data Plane always has one"),
    (P + "/authority-plane/billing", "a name: the Authority Plane is one per partition"),
    (P + "/database/orders", "`database` is not a kind"),
    (CP + "/" + "b" * 2000, "longer than 2048 bytes"),
    ("PERMGUARD://acme.com/global/eu-west-1/control-plane/billing", "the scheme in upper case"),
    ("https://acme.com/global/eu-west-1/control-plane/billing", "another scheme"),
    ("permguard://mario@acme.com/global/eu-west-1/control-plane/billing", "a user"),
    ("permguard://acme.com./global/eu-west-1/control-plane/billing", "a trailing dot on the org"),
    ("permguard://10.0.0.1/global/eu-west-1/control-plane/billing", "an address, not a DNS name"),
    ("permguard://acme_corp.com/global/eu-west-1/control-plane/billing", "`_` in the org"),
    ("permguard://-acme.com/global/eu-west-1/control-plane/billing", "a label starting with `-`"),
    ("permguard://acme.com", "the trust domain, never a workload"),
    ("permguard://acme.com/global", "no region and no kind"),
    ("permguard://acme.com/global/eu-west-1", "no kind"),
    ("permguard://acme.com/Global/eu-west-1/control-plane/billing", "`Global`, not `global`"),
    ("permguard://acme.com/dedicated/eu-west-1/control-plane/billing", "a partition neither `global` nor a UUID"),
    ("permguard://acme.com/" + U.upper() + "/eu-west-1/control-plane/billing", "a UUID in upper case"),
    ("permguard://acme.com/global/-eu-west-1/control-plane/billing", "a region starting with `-`"),
    ("permguard://acme.com/global/eu_west_1/control-plane/billing", "`_` in a region"),
    ("permguard://acme.com/global/" + "r" * 64 + "/control-plane/billing", "a region of 64 characters"),
    ("permguard://acme.com/global/./control-plane/billing", "a `.` segment"),
    (P + "/control-plane/..", "a `..` segment"),
    (P + "/control-plane/Billing", "upper case in a name"),
    (P + "/control-plane/bïgling", "a name outside ASCII"),
    (P + "/control-plane/billing?view=1", "a query"),
    (P + "/control-plane/billing#top", "a fragment"),
    (P + "/control-plane/tenants", "`tenants` is never a name"),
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
    (P + "/application", "no name: an application always has one"),
    (P + "/application/tenants/application", "no name after the tenant"),
    (P + "/application/tenants/Application/invoices", "`Application`, not a tenant"),
    (P + "/application/tenants/application/tenants", "`tenants` is never an application's name"),
    (P + "/authority-plane/tenants/application", "a tenant, no principal: a reference, not an identifier"),
    (P + "/authority-plane/tenants/billing/identity/mario", "`billing` is not a tenant"),
    (P + "/authority-plane/tenants/application/person/lucia", "`person` is not a principal"),
    (P + "/authority-plane/tenants/application/client/ci", "`client` is not a principal: a principal is `identity` or `workload`"),
    (P + "/authority-plane/tenants/application/service-account/billing", "`service-account` is not a principal: a principal is `identity` or `workload`"),
    (P + "/authority-plane/tenants/application/identity", "a principal without a name"),
    (P + "/authority-plane/tenants/application/identity/tenants", "`tenants` is never a principal's name"),
    (P + "/data-plane/*", "`*` is never a name"),
    (CP + "/profile/native", "an identifier carries no profile"),
    (CP + "/tenants/application/profile/native/zones/delivery", "a reference, not an identifier"),
]

PREFIXES_ACCEPTED = [
    ("permguard://acme.com/global/", [P + "/authority-plane", CP, P + "/host/" + H],
     ["permguard://acme.org/global/eu-west-1/control-plane/billing",
      "permguard://acme.com/" + U + "/eu-west-1/control-plane/billing"]),
    (P + "/", [CP, P + "/authority-plane/tenants/application/identity/lucia"],
     ["permguard://acme.com/global/us-east-1/control-plane/billing"]),
    (P + "/data-plane/", [DP, P + "/data-plane/billing-dp-02"],
     [CP, "permguard://acme.com/global/us-east-1/data-plane/billing-dp-01"]),
    (P + "/control-plane/", [CP], [DP]),
    (P + "/host/", [P + "/host/" + H], [P + "/application/orders"]),
    (P + "/application/", [P + "/application/orders", P + "/application/tenants/application/invoices"], [CP]),
    (P + "/application/tenants/", [P + "/application/tenants/application/invoices"], [P + "/application/orders"]),
    (P + "/application/tenants/application/", [P + "/application/tenants/application/invoices"],
     [P + "/application/tenants/" + U + "/invoices", P + "/application/orders"]),
    (P + "/authority-plane/", [P + "/authority-plane/tenants/administration/identity/mario"],
     [P + "/authority-plane"]),
    (P + "/authority-plane/tenants/", [P + "/authority-plane/tenants/application/identity/lucia"],
     [P + "/authority-plane"]),
    (P + "/authority-plane/tenants/administration/", [P + "/authority-plane/tenants/administration/identity/mario"],
     [P + "/authority-plane/tenants/application/identity/lucia"]),
    (P + "/authority-plane/tenants/application/identity/", [P + "/authority-plane/tenants/application/identity/lucia"],
     [P + "/authority-plane/tenants/application/workload/billing"]),
    (P + "/authority-plane/tenants/application/workload/",
     [P + "/authority-plane/tenants/application/workload/billing"],
     [P + "/authority-plane/tenants/administration/workload/admin"]),
    (P + "/audit-plane/", [P + "/audit-plane/2027"], [P + "/audit-plane"]),
    (P + "/inventory-plane/", [P + "/inventory-plane/2027"], [P + "/inventory-plane"]),
    ("permguard://acme.com/" + U + "/", ["permguard://acme.com/" + U + "/eu-west-1/control-plane/billing"], [CP]),
]

PREFIXES_REFUSED = [
    (P + "/data-plane", "no trailing `/`: an identifier, not a prefix"),
    ("permguard://acme.com", "the trust domain"),
    ("permguard://acme.com/", "a prefix reaches at least the partition"),
    (P + "/data-plane/*", "`*` is refused everywhere"),
    (P + "//", "an empty segment"),
    (DP + "/", "nothing lies below a Data Plane's identifier"),
    (P + "/platform-plane/", "the Platform Plane is one per partition: nothing below it"),
    (P + "/tenant-plane/", "the Tenant Plane is one per partition: nothing below it"),
    (P + "/authority-plane/billing/", "the Authority Plane takes no name"),
    (P + "/control-plane/tenants/", "`tenants` is never a name"),
    (P + "/audit-plane/2027/", "nothing lies below a successor's identifier"),
    (P + "/database/", "`database` is not a kind"),
    (P + "/Data-plane/", "upper case"),
    ("permguard://acme.com/Global/", "`Global`, not `global`"),
    (P + "/application/tenants/administration/", "`administration` has no applications"),
    (P + "/authority-plane/tenants/billing/", "`billing` is not a tenant"),
    (P + "/authority-plane/tenants/application/person/", "`person` is not a principal"),
    (P + "/authority-plane/tenants/application/identity/lucia/", "nothing lies below a principal"),
    (P + "/host/" + H + "/", "nothing lies below a Host's identifier"),
    ("permguard://acme.com:443/global/", "a port"),
]

REFERENCES_ACCEPTED = [
    CP + "/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline",
    CP + "/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@main",
    CP + "/tenants/application/profile/native/zones/delivery/ledgers/release_pipeline@feature/login",
    CP + "/tenants/application/profile/native/zones/delivery",
    CP + "/tenants/application/profile/native/zones/" + U + "/ledgers/" + U,
    CP + "/tenants/" + U + "/profile/native/zones/delivery",
    CP + "/tenants/administration",
    CP + "/tenants/application",
    DP + "/tenants/application/profile/native/zones/invoices",
    DP + "/tenants/application/profile/native/zones/" + U,
    P + "/authority-plane/tenants/application",
    P + "/audit-plane/tenants/administration",
    P + "/audit-plane/2027/tenants/application",
    P + "/inventory-plane/tenants/application",
    P + "/inventory-plane/2027/tenants/" + U,
]

REFERENCES_REFUSED = [
    (CP + "/tenants/application/profile/iam/zones/delivery", "another profile than `native`"),
    (CP + "/tenants/application/profile/Native/zones/delivery", "`Native` is not `native`"),
    (CP + "/tenants/application/profile/*/zones/delivery", "`profile/*`: a profile is named, never matched"),
    (CP + "/tenants/application/profile/*", "`profile/*`"),
    (CP + "/tenants/application/zones/delivery", "no profile where a zone follows"),
    (CP + "/tenants/application/zones/delivery/ledgers/release-pipeline", "no profile where a zone follows"),
    (DP + "/tenants/application/zones/invoices", "no profile where a zone follows"),
    (CP + "/tenants/application/profile/native", "a profile without its zone"),
    (CP + "/tenants/application/profile/native/zones", "`zones` without a zone"),
    (CP + "/tenants/application/profile/native/zones/*", "`*` is never a zone"),
    (P + "/authority-plane/tenants/application/profile/native/zones/delivery", "only a Control or Data Plane takes a profile"),
    (P + "/audit-plane/tenants/application/profile/native/zones/delivery", "the Audit Plane stops at the tenant"),
    (P + "/inventory-plane/tenants/application/profile/native", "the Inventory Plane stops at the tenant"),
    (DP + "/tenants/application/profile/native/zones/invoices/ledgers/main", "ledgers only below a Control Plane"),
    (CP + "/tenants/application/profile/native/zones/delivery@main", "a ref without a ledger"),
    (CP + "/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@", "an empty ref"),
    (CP + "/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@Main", "a ref in upper case"),
    (CP + "/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@feature//login", "a ref with an empty segment"),
    (CP + "/tenants/application/profile/native/zones/Delivery", "a zone name in upper case"),
    (CP + "/tenants/application/profile/native/zones/" + U.upper(), "a zone id in upper case"),
    (CP + "/tenants/application/profile/native/zones/de", "a zone name shorter than 3 characters"),
    (CP + "/tenants/application/profile/native/zones/1zone", "a zone name starting with a digit"),
    (CP + "/tenants/application/profile/native/zones/delivery/ledgers/a.b", "a `.` in a ledger name"),
    (CP + "/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline/more", "a segment after the ledger"),
    (CP + "/tenants/application/profile/native/zones/delivery%2Fx", "percent-encoding"),
    (CP + "/tenants/application/profile/native/zones/delivery/", "a trailing `/`"),
    (CP + "/tenants//profile/native/zones/delivery", "an empty segment"),
    (CP, "an identifier: a reference names a tenant"),
    (CP + "/tenants", "no tenant"),
    (CP + "/tenants/billing", "`billing` is not a tenant"),
    (CP + "/zones/delivery", "no tenant before the zone"),
    (P + "/control-plane/tenants/application", "`tenants` is never a Control Plane's name"),
    (P + "/control-plane/tenants/application/profile/native/zones/delivery", "a Control Plane without a name"),
    (P + "/platform-plane/tenants/application", "the Platform Plane holds no tenant"),
    (P + "/tenant-plane/tenants/application", "the Tenant Plane is not a Plane that holds tenants"),
    (P + "/host/" + H + "/tenants/application", "a Host is not a Plane"),
    (P + "/application/orders/tenants/application", "an application is not a Plane"),
    (P + "/authority-plane/tenants/application/identity/lucia", "a principal's identifier, not a reference"),
    ("permguard://ACME.com/global/eu-west-1/control-plane/billing/tenants/application", "upper case in the org"),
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
    "comment": "Identifiers, prefixes and references (iteration 1, WP-01); see README.md and identifiers.py. "
               "Every accepted text writes back unchanged, every refusal is `code`, and every text "
               "accepted in one section is refused by the other two parsers.",
    "max_bytes": MAX_BYTES,
    "kinds": [{"kind": kind, "naming": naming, "port": port} for kind, (naming, port) in KINDS.items()],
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
