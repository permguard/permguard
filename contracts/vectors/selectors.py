# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/selectors.json (iteration 1, SEC-048; tenants of
iteration 3, Permguard IDs).

Reads every resource and selector below with its own parser, written from the specification's
Partitions and tenants (the selector table) and Resource profile, never by calling the Rust one,
so the Rust tests and every SDK compare their parser with a second implementation. Each input
carries the outcome written by hand, accepted or refused, and each accepted selector the resources
it covers and does not cover, decided again here segment by segment; the generator stops when its
parser disagrees, so a vector is never what a parser happened to say.

A component is 1 to 128 characters of `A-Z a-z 0-9 - _ . :`, as selectors name zones and ledgers
by id today; the vectors use only the five Planes the specification names. A tenant is `platform`
or an Account ID, exactly 16 decimal digits, the first not `0` (Tenants).
"""
import json, re, sys

RESOURCE_CODE = "invalid_argument"
SELECTOR_CODE = "invalid_selector"
PLANES = ("authority", "control", "data", "audit", "inventory")
ZONE_PLANES = ("control", "data")
COMPONENT = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
ACCOUNT_ID = re.compile(r"^[1-9][0-9]{15}$")


class Refused(Exception):
    pass


def check(condition):
    if not condition:
        raise Refused()


def is_tenant(text):
    return text == "platform" or bool(ACCOUNT_ID.match(text))


def parse_resource(text):
    """A resource as a tuple, the Plane first: ("host",), (plane,), (plane, tenant),
    (plane, tenant, zone) or (plane, tenant, zone, ledger). The profile is checked and kept in
    none: `native` is the only one, between the tenant and the zone of a Control or Data Plane."""
    parts = text.split("/")
    check(all(COMPONENT.match(part) for part in parts))
    if parts == ["host"]:
        return ("host",)
    check(len(parts) >= 2 and parts[0] == "plane")
    plane, rest = parts[1], parts[2:]
    if not rest:
        return (plane,)
    check(rest[0] == "tenant" and len(rest) >= 2 and is_tenant(rest[1]))
    tenant, below = rest[1], rest[2:]
    if not below:
        return (plane, tenant)
    # Below the tenant: the profile, `native`, then a zone and maybe its ledger, on a Control or
    # Data Plane only; no zone without the profile first, no profile without a zone after it.
    check(plane in ZONE_PLANES and below[0] == "profile" and len(below) in (4, 6))
    check(below[1] == "native" and below[2] == "zone")
    if len(below) == 4:
        return (plane, tenant, below[3])
    check(below[4] == "ledger")
    return (plane, tenant, below[3], below[5])


def parse_selector(text):
    """(form, resource or (plane, tenant)): `exactly` a resource, `under` a resource and all below
    it (`/*`), `native`, a tenant's native resources (`…/profile/native/*`), or `every_tenant`
    of a Plane, `platform` included (`…/tenant/*`)."""
    if not text.endswith("/*"):
        return "exactly", parse_resource(text)
    parts = text[:-2].split("/")
    check(all(COMPONENT.match(part) for part in parts))
    if len(parts) == 3 and parts[0] == "plane" and parts[2] == "tenant":
        return "every_tenant", (parts[1],)
    if len(parts) == 6 and parts[0] == "plane" and parts[2] == "tenant" and parts[4] == "profile":
        check(parts[1] in ZONE_PLANES and parts[5] == "native" and is_tenant(parts[3]))
        return "native", (parts[1], parts[3])
    resource = parse_resource("/".join(parts))
    # `plane/authority/tenant/<tenant>` never takes `/*`: `plane/authority` covers it.
    check(not (len(resource) == 2 and resource[0] == "authority"))
    return "under", resource


def at_or_above(upper, lower):
    """Whether `upper` is `lower` or lies above it, compared segment by segment."""
    if upper == ("host",) or lower == ("host",):
        return upper == lower
    return len(upper) <= len(lower) and lower[:len(upper)] == upper


def contains(selector, resource):
    form, at = selector
    if form == "exactly":
        # `plane/authority` alone is the whole Authority Plane, its tenants included.
        return at_or_above(at, resource) if at == ("authority",) else at == resource
    if form == "under":
        return at_or_above(at, resource)
    if form == "native":
        return len(resource) >= 3 and resource[:2] == at
    # every_tenant: every tenant on that Plane, `platform` included, never the Plane itself.
    return resource != ("host",) and resource[0] == at[0] and len(resource) >= 2


def text_of(resource):
    if resource == ("host",):
        return "host"
    names = ("plane/{}", "tenant/{}", "profile/native/zone/{}", "ledger/{}")
    return "/".join(name.format(part) for name, part in zip(names, resource))


def parts_of(selector):
    form, at = selector
    if form == "every_tenant":
        return {"form": form, "plane": at[0], "tenant": None, "zone": None, "ledger": None}
    if form == "native":
        return {"form": form, "plane": at[0], "tenant": at[1], "zone": None, "ledger": None}
    parts = resource_parts(at)
    del parts["type"]
    return dict(form=form, **parts)


def resource_parts(resource):
    kinds = ("plane", "tenant", "zone", "ledger")
    if resource == ("host",):
        return {"type": "host", "plane": None, "tenant": None, "zone": None, "ledger": None}
    parts = dict(zip(kinds, resource))
    return {"type": kinds[len(resource) - 1], **{kind: parts.get(kind) for kind in kinds}}


def outcome(parser, text):
    try:
        return parser(text)
    except Refused:
        return None


U = "0198f2aa-0000-7000-8000-000000000010"
L = "0198f2aa-0000-7000-8000-000000000020"
# Two Account ID tenants; `U` and `L` stay the ids of a zone and a ledger.
A = "2000000000000010"
B = "1048293746102938"
CT = "plane/control/tenant/platform"
DT = "plane/data/tenant/platform"
NATIVE_CT = CT + "/profile/native"

RESOURCES_ACCEPTED = [
    "host",
    "plane/authority",
    "plane/control",
    "plane/data",
    "plane/audit",
    "plane/inventory",
    "plane/authority/tenant/platform",
    "plane/authority/tenant/" + A,
    CT,
    "plane/control/tenant/" + A,
    "plane/audit/tenant/platform",
    "plane/inventory/tenant/" + B,
    NATIVE_CT + "/zone/" + U,
    NATIVE_CT + "/zone/" + U + "/ledger/" + L,
    DT + "/profile/native/zone/" + U,
    DT + "/profile/native/zone/" + U + "/ledger/" + L,
    "plane/control/tenant/" + B + "/profile/native/zone/delivery",
    "plane/control/tenant/" + A + "/profile/native/zone/delivery/ledger/main",
]

RESOURCES_REFUSED = [
    (NATIVE_CT, "the profile alone names no resource: a zone follows it"),
    (CT + "/profile/iam/zone/" + U, "another profile than `native`"),
    (CT + "/profile/Native/zone/" + U, "`Native` is not `native`"),
    (CT + "/profile/*/zone/" + U, "`profile/*`: a profile is named, never matched"),
    (CT + "/profile", "a profile without its name"),
    (CT + "/zone/" + U, "no profile where a zone follows"),
    (CT + "/zone/" + U + "/ledger/" + L, "no profile where a zone follows"),
    ("plane/control/zone/" + U, "today's form: a zone names its tenant and the profile first"),
    ("plane/data/zone/" + U + "/ledger/" + L, "today's form: a zone names its tenant and the profile first"),
    ("plane/authority/tenant/platform/profile/native/zone/" + U, "only a Control or Data Plane takes a profile"),
    ("plane/audit/tenant/platform/profile/native/zone/" + U, "the Audit Plane stops at the tenant"),
    ("plane/inventory/tenant/platform/profile/native/zone/" + U, "the Inventory Plane stops at the tenant"),
    (NATIVE_CT + "/zone/" + U + "/ledger", "a ledger without its id"),
    (NATIVE_CT + "/zone/" + U + "/ledger/" + L + "/more", "a segment after the ledger"),
    (NATIVE_CT + "/zone/" + U + "/table/x", "`table` is no level of the tree"),
    ("plane/control/tenant/billing", "`billing` is not a tenant"),
    ("plane/control/tenant/Platform", "`Platform`, not a tenant: `platform` is written in lower case"),
    ("plane/control/tenant/administration", "`administration`, a tenant of before: a tenant is `platform` or an Account ID"),
    ("plane/control/tenant/application", "`application`, a tenant of before: a tenant is `platform` or an Account ID"),
    ("plane/control/tenant/" + U, "a UUID, a tenant of before: an Account ID is 16 decimal digits"),
    ("plane/control/tenant/" + A[:-1], "an Account ID of 15 digits"),
    ("plane/control/tenant/" + A + "1", "an Account ID of 17 digits"),
    ("plane/control/tenant/0" + A[1:], "an Account ID whose first digit is `0`"),
    ("plane/control/tenant/" + A[:-1] + "a", "an Account ID with a letter"),
    ("plane/control/tenant", "a tenant without its name"),
    ("plane/control/*", "a resource takes no wildcard: a selector does"),
    (CT + "/*", "a resource takes no wildcard"),
    ("plane/control/", "an empty segment"),
    ("plane//tenant/platform", "an empty segment"),
    ("plane", "a Plane without its name"),
    ("", "nothing"),
    ("plane/con%74rol", "percent-encoding"),
    ("plane/control/tenant/platform/profile/native/zone/" + "z" * 129, "a component longer than 128 characters"),
]

# (selector, resources it covers, resources it does not cover)
SELECTORS_ACCEPTED = [
    ("plane/authority", ["plane/authority", "plane/authority/tenant/platform", "plane/authority/tenant/" + A],
     ["plane/control", CT, "plane/audit/tenant/platform"]),
    ("plane/authority/tenant/platform", ["plane/authority/tenant/platform"],
     ["plane/authority", "plane/authority/tenant/" + A, CT]),
    ("plane/authority/tenant/*", ["plane/authority/tenant/platform", "plane/authority/tenant/" + A],
     ["plane/authority", CT]),
    ("plane/control/*", ["plane/control", "plane/control/tenant/" + B, CT, NATIVE_CT + "/zone/" + U,
                         NATIVE_CT + "/zone/" + U + "/ledger/" + L],
     ["plane/data", DT, "host", "plane/authority"]),
    ("plane/data/*", ["plane/data", DT + "/profile/native/zone/" + U], ["plane/control", CT]),
    ("plane/audit/*", ["plane/audit", "plane/audit/tenant/platform"], ["plane/inventory", CT]),
    ("plane/inventory/*", ["plane/inventory", "plane/inventory/tenant/" + A], ["plane/audit"]),
    (CT + "/*", [CT, NATIVE_CT + "/zone/" + U, NATIVE_CT + "/zone/" + U + "/ledger/" + L],
     ["plane/control", "plane/control/tenant/" + B, "plane/control/tenant/" + A, DT,
      "plane/authority/tenant/platform"]),
    ("plane/audit/tenant/platform/*", ["plane/audit/tenant/platform"],
     ["plane/audit", "plane/audit/tenant/" + A, "plane/inventory/tenant/platform"]),
    (NATIVE_CT + "/*", [NATIVE_CT + "/zone/" + U, NATIVE_CT + "/zone/" + U + "/ledger/" + L],
     [CT, "plane/control", "plane/control/tenant/" + B + "/profile/native/zone/" + U,
      DT + "/profile/native/zone/" + U]),
    ("plane/data/tenant/" + A + "/profile/native/*", ["plane/data/tenant/" + A + "/profile/native/zone/delivery"],
     ["plane/data/tenant/" + A, DT + "/profile/native/zone/delivery"]),
    ("plane/control/tenant/*", [CT, "plane/control/tenant/" + A, NATIVE_CT + "/zone/" + U,
                                "plane/control/tenant/" + B + "/profile/native/zone/" + U],
     ["plane/control", DT]),
    ("plane/data/tenant/*", [DT, "plane/data/tenant/" + A, DT + "/profile/native/zone/" + U + "/ledger/" + L],
     ["plane/data", CT]),
    (NATIVE_CT + "/zone/app/*", [NATIVE_CT + "/zone/app", NATIVE_CT + "/zone/app/ledger/main"],
     [NATIVE_CT + "/zone/application2", NATIVE_CT + "/zone/app2", CT, DT + "/profile/native/zone/app"]),
    (NATIVE_CT + "/zone/z1/*", [NATIVE_CT + "/zone/z1"], [NATIVE_CT + "/zone/z10", NATIVE_CT + "/zone/z1-b"]),
    (NATIVE_CT + "/zone/" + U, [NATIVE_CT + "/zone/" + U], [NATIVE_CT + "/zone/" + U + "/ledger/" + L, CT]),
    (DT + "/profile/native/zone/" + U + "/ledger/" + L, [DT + "/profile/native/zone/" + U + "/ledger/" + L],
     [DT + "/profile/native/zone/" + U, DT + "/profile/native/zone/" + U + "/ledger/main"]),
    ("plane/control/tenant/" + B + "/*", ["plane/control/tenant/" + B,
                                          "plane/control/tenant/" + B + "/profile/native/zone/" + U],
     [CT, "plane/control", "plane/control/tenant/" + A]),
    ("plane/control", ["plane/control"], [CT, "plane/data"]),
]

SELECTORS_REFUSED = [
    (CT + "/profile/iam/*", "another profile than `native`"),
    (CT + "/profile/iam/zone/" + U + "/*", "another profile than `native`"),
    (CT + "/profile/Native/*", "`Native` is not `native`"),
    (CT + "/profile/*", "`profile/*`: a profile is named, never matched"),
    (CT + "/profile/*/zone/" + U + "/*", "`profile/*` before a zone"),
    (CT + "/zone/" + U + "/*", "no profile where a zone follows: never read as covering the zone"),
    (CT + "/zone/" + U + "/ledger/" + L, "no profile where a zone follows"),
    ("plane/control/zone/" + U + "/*", "today's `plane/<plane>/zone/…`"),
    ("plane/data/zone/" + U + "/ledger/" + L, "today's `plane/<plane>/zone/…`"),
    (NATIVE_CT, "the profile alone, without a zone or `/*`"),
    ("plane/authority/tenant/platform/*", "`plane/authority/tenant/<tenant>` never takes `/*`"),
    ("plane/authority/tenant/" + A + "/*", "`plane/authority/tenant/<tenant>` never takes `/*`"),
    ("plane/authority/tenant/platform/profile/native/*", "only a Control or Data Plane takes a profile"),
    ("plane/audit/tenant/platform/profile/native/*", "the Audit Plane stops at the tenant"),
    ("plane/inventory/tenant/platform/profile/native/zone/" + U + "/*", "the Inventory Plane stops at the tenant"),
    (NATIVE_CT + "/zone/*", "`zone/*`: a zone is named, never matched"),
    ("plane/control/tenant/billing/*", "`billing` is not a tenant"),
    ("plane/control/tenant/Platform/*", "`Platform`, not a tenant: `platform` is written in lower case"),
    ("plane/control/tenant/administration/*", "`administration`, a tenant of before"),
    ("plane/control/tenant/application/profile/native/*", "`application`, a tenant of before"),
    ("plane/audit/tenant/application", "`application`, a tenant of before"),
    ("plane/control/tenant/" + U + "/profile/native/*", "a UUID, a tenant of before: an Account ID is 16 decimal digits"),
    ("plane/control/tenant/" + A[:-1] + "/*", "an Account ID of 15 digits"),
    ("plane/*/tenant/platform/*", "`*` only ends a selector"),
    ("plane/control/*/zone/" + U, "`*` only ends a selector"),
    ("plane/control/tenant/*/profile/native/*", "`*` only ends a selector"),
    ("plane/control/", "an empty segment"),
    ("plane/control//*", "an empty segment"),
    ("*", "a wildcard alone names no Plane"),
    ("", "nothing"),
]


def accepted(parser, text):
    parsed = outcome(parser, text)
    if parsed is None:
        raise SystemExit(f"the generator refuses what the specification accepts: {text}")
    return parsed


def refused(parser, text, why, code):
    if outcome(parser, text) is not None:
        raise SystemExit(f"the generator accepts what the specification refuses: {text}")
    return {"text": text, "code": code, "why": why}


out = {
    "comment": "Resources and selectors of the Control, Data, Authority, Audit and Inventory Planes in the "
               "native form (iteration 1, SEC-048), their tenants `platform` or an Account ID (iteration 3); see README.md and selectors.py. Every accepted text "
               "writes back unchanged, every refusal is `code`, and a selector covers exactly the "
               "resources of `covers`, never those of `covers_not`.",
    "resources": {
        "accepted": [], "refused": [refused(parse_resource, text, why, RESOURCE_CODE)
                                    for text, why in RESOURCES_REFUSED],
    },
    "selectors": {
        "accepted": [], "refused": [refused(parse_selector, text, why, SELECTOR_CODE)
                                    for text, why in SELECTORS_REFUSED],
    },
}

for text in RESOURCES_ACCEPTED:
    resource = accepted(parse_resource, text)
    if text_of(resource) != text:
        raise SystemExit(f"{text} writes back as {text_of(resource)}")
    out["resources"]["accepted"].append(dict(text=text, **resource_parts(resource)))

for text, covered, not_covered in SELECTORS_ACCEPTED:
    selector = accepted(parse_selector, text)
    for resource in covered + not_covered:
        if contains(selector, accepted(parse_resource, resource)) != (resource in covered):
            raise SystemExit(f"{text} and {resource}: the generator disagrees with the specification")
    out["selectors"]["accepted"].append(dict(text=text, **parts_of(selector), covers=covered,
                                             covers_not=not_covered))

json.dump(out, sys.stdout, indent=2, ensure_ascii=False)
sys.stdout.write("\n")
