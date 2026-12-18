# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""Independent generator for contracts/vectors/dpop.json (iteration 1, WP-78; D-781, D-1167).

The DPoP profile of the Planes (`req1-iam-community.md` Transport, What a Plane checks; RFC 9449,
RFC 7638): the thumbprints of the key types a proof may carry, the `ath` of given access tokens,
the `htu` a Plane computes and how it compares one, and proofs signed with fixed test keys at a
fixed time, each with the answer of the Planes' verifier, accepted or refused with its code.

Every value is computed here with Python's standard library and the `cryptography` package, never
by calling the Rust code. Each proof carries the outcome written by hand, and a verifier of this
file, written from the specification's table, judges it: the generator stops when the two
disagree, so a vector is never what a verifier happened to say. Every signature is deterministic:
Ed25519, ECDSA with RFC 6979 nonces, RSASSA-PKCS1-v1_5, and RSASSA-PSS with a salt derived here.

The private keys are test keys, derived from fixed labels or published in RFC 8032, and named so:
they sign these vectors and nothing else.
"""
import base64, copy, hashlib, json, sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

# The time every proof is judged at, and the replica's nonce in force then.
NOW = 1797096500
NONCE = "dpop-vectors-replica-nonce"
IAT_WINDOW = 60
ALGORITHMS = ("ES256", "ES384", "EdDSA", "RS256", "PS256")
PRIVATE_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "k")
CODES = {
    "invalid": "invalid_dpop_proof",
    "nonce": "use_dpop_nonce",
    "replayed": "dpop_proof_replayed",
}

# The listeners the proofs are sent to, and the paths of the operations they call.
DATA_PLANE = "https://dp-01.billing.acme.internal:7443"
AUTHORITY_PLANE = "https://authority.acme.internal:8443"
EVALUATE_GRPC = "/permguard.data.v1.PolicyDecisionPoint/Evaluate"
EVALUATE_REST = "/access/v1/evaluation"
TOKEN_REST = "/authority/v1/token"
TOKEN_GRPC = "/permguard.authority.v1.TokenService/IssueToken"

# An access token as a Plane receives it: only its bytes matter to `ath`.
ACCESS_TOKEN = (
    "eyJhbGciOiJFZERTQSIsImtpZCI6InRva2VucyIsInR5cCI6ImF0K2p3dCJ9."
    "eyJzdWIiOiJwZXJtZ3VhcmQ6Ly9hY21lLmNvbS9nbG9iYWwvZXUtd2VzdC0xL2FwcGxpY2F0aW9uL2NoZWNrb3V0In0."
    "c2lnbmF0dXJlLW9mLXRoZS10b2tlbi1ub3QtY2hlY2tlZC1ieS1kcG9w"
)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def uint(value, length):
    return value.to_bytes(length, "big")


def compact(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=False).encode()


# --- test keys -------------------------------------------------------------------------------


def scalar(label, order):
    """A private scalar derived from `label`: SHA-512 of it, reduced into [1, order)."""
    digest = hashlib.sha512(f"permguard dpop vectors test key {label}".encode()).digest()
    return int.from_bytes(digest, "big") % (order - 1) + 1


P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P384_ORDER = int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
    16,
)


def ec_key(label, curve, order, size):
    private = ec.derive_private_key(scalar(label, order), curve)
    numbers = private.public_key().public_numbers()
    public = {
        "kty": "EC",
        "crv": {32: "P-256", 48: "P-384"}[size],
        "x": b64(uint(numbers.x, size)),
        "y": b64(uint(numbers.y, size)),
    }
    secret = dict(public, d=b64(uint(private.private_numbers().private_value, size)))
    return private, public, secret


def is_probable_prime(n, witnesses):
    if n < 2 or n % 2 == 0:
        return n == 2
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in witnesses:
        x = pow(a % (n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def derived_prime(label, bits):
    """The first prime of a SHAKE-256 stream of `label`, its two top bits set: deterministic."""
    counter = 0
    while True:
        stream = hashlib.shake_256(f"permguard dpop vectors {label} {counter}".encode())
        candidate = int.from_bytes(stream.digest(bits // 8), "big")
        candidate |= (3 << (bits - 2)) | 1
        witnesses = [
            int.from_bytes(stream.digest(bits // 8 + 8 * (i + 1))[-8:], "big") for i in range(40)
        ]
        if candidate % 65537 != 1 and is_probable_prime(candidate, witnesses):
            return candidate
        counter += 1


def rsa_key(label):
    e = 65537
    p, q = derived_prime(f"{label} p", 1024), derived_prime(f"{label} q", 1024)
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    numbers = rsa.RSAPrivateNumbers(
        p=p,
        q=q,
        d=d,
        dmp1=d % (p - 1),
        dmq1=d % (q - 1),
        iqmp=pow(q, -1, p),
        public_numbers=rsa.RSAPublicNumbers(e, n),
    )
    private = numbers.private_key()
    length = (n.bit_length() + 7) // 8
    public = {"kty": "RSA", "n": b64(uint(n, length)), "e": b64(uint(e, 3))}
    secret = dict(
        public,
        d=b64(uint(d, length)),
        p=b64(uint(p, length // 2)),
        q=b64(uint(q, length // 2)),
        dp=b64(uint(numbers.dmp1, length // 2)),
        dq=b64(uint(numbers.dmq1, length // 2)),
        qi=b64(uint(numbers.iqmp, length // 2)),
    )
    return private, public, secret


def ed25519_key():
    # RFC 8032, section 7.1, test 1: the key the other vectors of this directory use.
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    private = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    raw = private.public_key().public_bytes_raw()
    public = {"kty": "OKP", "crv": "Ed25519", "x": b64(raw)}
    return private, public, dict(public, d=b64(seed))


def thumbprint(jwk):
    """RFC 7638: the SHA-256 of the required members, in lexicographic order, no whitespace."""
    required = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x"), "RSA": ("e", "kty", "n")}
    members = required.get(jwk.get("kty"))
    if members is None or any(not isinstance(jwk.get(name), str) for name in members):
        return None
    canonical = json.dumps({name: jwk[name] for name in members}, separators=(",", ":"), sort_keys=True)
    return b64(hashlib.sha256(canonical.encode()).digest())


def emsa_pss(message, em_bits, salt):
    """RFC 8017, section 9.1.1, with SHA-256 and MGF1-SHA-256, the salt given."""
    m_hash = hashlib.sha256(message).digest()
    h = hashlib.sha256(b"\0" * 8 + m_hash + salt).digest()
    em_len = (em_bits + 7) // 8
    db = b"\0" * (em_len - len(salt) - 32 - 2) + b"\x01" + salt
    mask, counter = b"", 0
    while len(mask) < len(db):
        mask += hashlib.sha256(h + counter.to_bytes(4, "big")).digest()
        counter += 1
    masked = bytes(a ^ b for a, b in zip(db, mask[: len(db)]))
    masked = bytes([masked[0] & (0xFF >> (8 * em_len - em_bits))]) + masked[1:]
    return masked + h + b"\xbc"


def sign(alg, private, signing_input):
    if alg == "EdDSA":
        return private.sign(signing_input)
    if alg in ("ES256", "ES384"):
        algorithm = hashes.SHA256() if alg == "ES256" else hashes.SHA384()
        der = private.sign(signing_input, ec.ECDSA(algorithm, deterministic_signing=True))
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

        r, s = decode_dss_signature(der)
        size = 32 if alg == "ES256" else 48
        return uint(r, size) + uint(s, size)
    if alg == "RS256":
        return private.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    if alg == "PS256":
        numbers = private.private_numbers()
        n = numbers.public_numbers.n
        salt = hashlib.sha256(b"permguard dpop vectors pss salt " + signing_input).digest()
        em = emsa_pss(signing_input, n.bit_length() - 1, salt)
        return uint(pow(int.from_bytes(em, "big"), numbers.d, n), (n.bit_length() + 7) // 8)
    raise ValueError(alg)


def verify_signature(alg, jwk, signing_input, signature):
    """Whether `signature` verifies under `jwk` with `alg`: the key's type and curve the alg's."""
    try:
        if alg in ("ES256", "ES384"):
            curve, size = {"ES256": (ec.SECP256R1(), 32), "ES384": (ec.SECP384R1(), 48)}[alg]
            if jwk.get("kty") != "EC" or jwk.get("crv") != {32: "P-256", 48: "P-384"}[size]:
                return False
            x, y = unb64(jwk["x"]), unb64(jwk["y"])
            if len(x) != size or len(y) != size or len(signature) != 2 * size:
                return False
            key = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve
            ).public_key()
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

            der = encode_dss_signature(
                int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
            )
            key.verify(der, signing_input, ec.ECDSA(hashes.SHA256() if size == 32 else hashes.SHA384()))
            return True
        if alg == "EdDSA":
            if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
                return False
            ed25519.Ed25519PublicKey.from_public_bytes(unb64(jwk["x"])).verify(signature, signing_input)
            return True
        if alg in ("RS256", "PS256"):
            if jwk.get("kty") != "RSA":
                return False
            key = rsa.RSAPublicNumbers(
                int.from_bytes(unb64(jwk["e"]), "big"), int.from_bytes(unb64(jwk["n"]), "big")
            ).public_key()
            if key.key_size < 2048:
                return False
            pad = (
                padding.PKCS1v15()
                if alg == "RS256"
                else padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            )
            key.verify(signature, signing_input, pad, hashes.SHA256())
            return True
    except (InvalidSignature, ValueError, KeyError):
        return False
    return False


def normalized(url):
    """RFC 9449, section 4.3, as the Planes compare an `htu`: no query or fragment, scheme and
    host in lower case, the default port left out; None for anything but http(s) with a host."""
    if not isinstance(url, str):
        return None
    url = url.split("?")[0].split("#")[0]
    scheme, sep, rest = url.partition("://")
    if not sep:
        return None
    scheme = scheme.lower()
    slash = rest.find("/")
    authority, path = (rest, "/") if slash < 0 else (rest[:slash], rest[slash:])
    if not authority or "@" in authority:
        return None
    authority = authority.lower()
    if scheme == "https":
        authority = authority[:-4] if authority.endswith(":443") else authority
    elif scheme == "http":
        authority = authority[:-3] if authority.endswith(":80") else authority
    else:
        return None
    return f"{scheme}://{authority}{path}"


def url_of(public_url, path):
    """The `htu` a Plane expects for `path` on a listener reached at `public_url`."""
    return public_url.rstrip("/") + path


def ath(token):
    return b64(hashlib.sha256(token.encode()).digest())


def judge(proof, request, token, jkt, now, nonce, seen):
    """What the Planes answer `proof`, in the order of the specification's table: (code, check)
    for a refusal, ("accepted", thumbprint) otherwise; `seen` is the replica's `jti` cache."""
    parts = proof.split(".")
    if len(proof.encode()) > 8192 or len(parts) != 3:
        return CODES["invalid"], "compact"
    try:
        header, claims = json.loads(unb64(parts[0])), json.loads(unb64(parts[1]))
    except ValueError:
        return CODES["invalid"], "compact"
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return CODES["invalid"], "compact"
    if header.get("typ") != "dpop+jwt":
        return CODES["invalid"], "typ"
    alg, jwk = header.get("alg"), header.get("jwk")
    if not isinstance(alg, str):
        return CODES["invalid"], "alg"
    if not isinstance(jwk, dict):
        return CODES["invalid"], "jwk"
    if any(name in jwk for name in PRIVATE_MEMBERS):
        return CODES["invalid"], "private_key"
    if alg not in ALGORITHMS:
        return CODES["invalid"], "alg"
    if not verify_signature(alg, jwk, f"{parts[0]}.{parts[1]}".encode(), unb64(parts[2])):
        return CODES["invalid"], "signature"
    if claims.get("htm") != request["method"]:
        return CODES["invalid"], "htm"
    named, called = normalized(claims.get("htu")), normalized(request["url"])
    if named is None or named != called:
        return CODES["invalid"], "htu"
    iat = claims.get("iat")
    if not isinstance(iat, int) or isinstance(iat, bool) or iat < 0 or abs(iat - now) > IAT_WINDOW:
        return CODES["invalid"], "iat"
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        return CODES["invalid"], "jti"
    if token is not None and claims.get("ath") != ath(token):
        return CODES["invalid"], "ath"
    if "nonce" in claims and not isinstance(claims["nonce"], str):
        return CODES["invalid"], "nonce_type"
    proved = thumbprint(jwk)
    if proved is None:
        return CODES["invalid"], "key_type"
    if jkt is not None and jkt != proved:
        return CODES["invalid"], "jkt"
    if claims.get("nonce") != nonce:
        return CODES["nonce"], "nonce"
    if jti in seen:
        return CODES["replayed"], "jti_replayed"
    seen.add(jti)
    return "accepted", proved


# --- the vectors -------------------------------------------------------------------------------


def main():
    keys = {
        "es256": ("ES256",) + ec_key("p-256", ec.SECP256R1(), P256_ORDER, 32),
        "es384": ("ES384",) + ec_key("p-384", ec.SECP384R1(), P384_ORDER, 48),
        "eddsa": ("EdDSA",) + ed25519_key(),
        "rsa": ("PS256",) + rsa_key("rsa-2048"),
    }
    for name, (_, private, public, secret) in keys.items():
        for member in ("x", "y", "n", "e"):
            if member in public:
                assert secret[member] == public[member], name

    def proof(key, header=None, claims=None, alg=None, tamper=False):
        algorithm, private, public, _ = keys[key]
        alg = alg or algorithm
        protected = {"typ": "dpop+jwt", "alg": alg, "jwk": public}
        protected.update(header or {})
        protected = {name: value for name, value in protected.items() if value is not None}
        body = {name: value for name, value in (claims or {}).items() if value is not None}
        signing_input = f"{b64(compact(protected))}.{b64(compact(body))}"
        # Signed as the key signs: a header naming another alg does not change the signature.
        signing = alg if key == "rsa" and alg in ("RS256", "PS256") else algorithm
        signature = sign(signing, private, signing_input.encode())
        if tamper:
            body = dict(body, jti=body["jti"] + "-altered")
            signing_input = f"{b64(compact(protected))}.{b64(compact(body))}"
        return protected, body, f"{signing_input}.{b64(signature)}"

    def claims_for(request, token, drawn, changed):
        claims = {
            "jti": drawn,
            "htm": request["method"],
            "htu": request["url"],
            "iat": NOW,
            "nonce": NONCE,
        }
        if token is not None:
            claims["ath"] = ath(token)
        claims.update(changed)
        return claims

    grpc = {"method": "POST", "url": url_of(DATA_PLANE, EVALUATE_GRPC)}
    rest = {"method": "POST", "url": url_of(DATA_PLANE, EVALUATE_REST)}
    token_rest = {"method": "POST", "url": url_of(AUTHORITY_PLANE, TOKEN_REST)}
    token_grpc = {"method": "POST", "url": url_of(AUTHORITY_PLANE, TOKEN_GRPC)}
    accepted = ("accepted",)

    def jkt_of(key):
        return thumbprint(keys[key][2])

    # name, plane, key, request, path, token sent, outcomes per presentation, how the proof differs
    cases = [
        ("es256_grpc_accepted", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [accepted], {}),
        ("es384_rest_accepted", "data-plane", "es384", rest, EVALUATE_REST, True, [accepted], {}),
        ("eddsa_grpc_accepted", "data-plane", "eddsa", grpc, EVALUATE_GRPC, True, [accepted], {}),
        ("ps256_rest_accepted", "data-plane", "rsa", rest, EVALUATE_REST, True, [accepted], {}),
        ("rs256_grpc_accepted", "data-plane", "rsa", grpc, EVALUATE_GRPC, True, [accepted], {"alg": "RS256"}),
        ("token_endpoint_rest_accepted", "authority-plane", "es256", token_rest, TOKEN_REST, False, [accepted], {}),
        ("token_endpoint_grpc_accepted", "authority-plane", "eddsa", token_grpc, TOKEN_GRPC, False, [accepted], {}),
        ("htu_with_query_and_default_port_accepted", "data-plane", "es256", rest, EVALUATE_REST, True, [accepted],
         {"claims": {"htu": "HTTPS://DP-01.billing.ACME.internal:7443/access/v1/evaluation?trace=1#x"}}),
        ("iat_a_minute_old_accepted", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [accepted],
         {"claims": {"iat": NOW - IAT_WINDOW}}),
        ("iat_a_minute_ahead_accepted", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [accepted],
         {"claims": {"iat": NOW + IAT_WINDOW}}),
        ("replayed_jti", "data-plane", "es256", grpc, EVALUATE_GRPC, True,
         [accepted, ("dpop_proof_replayed", "jti_replayed")], {}),
        ("wrong_htm", "data-plane", "es256", rest, EVALUATE_REST, True, [("invalid_dpop_proof", "htm")],
         {"claims": {"htm": "GET"}}),
        ("htm_in_lower_case", "data-plane", "es256", rest, EVALUATE_REST, True, [("invalid_dpop_proof", "htm")],
         {"claims": {"htm": "post"}}),
        ("htu_of_another_operation", "data-plane", "es256", grpc, EVALUATE_GRPC, True,
         [("invalid_dpop_proof", "htu")],
         {"claims": {"htu": url_of(DATA_PLANE, "/permguard.data.v1.PolicyDecisionPoint/EvaluateBatch")}}),
        ("htu_of_another_host", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "htu")],
         {"claims": {"htu": url_of("https://dp-02.billing.acme.internal:7443", EVALUATE_GRPC)}}),
        ("htu_over_http", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "htu")],
         {"claims": {"htu": url_of("http://dp-01.billing.acme.internal:7443", EVALUATE_GRPC)}}),
        ("htu_with_a_trailing_slash", "data-plane", "es256", rest, EVALUATE_REST, True,
         [("invalid_dpop_proof", "htu")], {"claims": {"htu": url_of(DATA_PLANE, EVALUATE_REST + "/")}}),
        ("token_endpoint_htu_of_another_path", "authority-plane", "es256", token_rest, TOKEN_REST, False,
         [("invalid_dpop_proof", "htu")], {"claims": {"htu": url_of(AUTHORITY_PLANE, "/authority/v1/tokens")}}),
        ("wrong_ath", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "ath")],
         {"claims": {"ath": ath(ACCESS_TOKEN + "x")}}),
        ("no_ath", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "ath")],
         {"claims": {"ath": None}}),
        ("jkt_of_another_key", "data-plane", "es384", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "jkt")],
         {"jkt": "es256"}),
        ("iat_too_old", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "iat")],
         {"claims": {"iat": NOW - IAT_WINDOW - 1}}),
        ("iat_too_far_ahead", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "iat")],
         {"claims": {"iat": NOW + IAT_WINDOW + 1}}),
        ("iat_not_a_number", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "iat")],
         {"claims": {"iat": str(NOW)}}),
        ("typ_jwt", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "typ")],
         {"header": {"typ": "JWT"}}),
        ("no_typ", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "typ")],
         {"header": {"typ": None}}),
        ("alg_none", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "alg")],
         {"alg": "none"}),
        ("alg_symmetric", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "alg")],
         {"alg": "HS256"}),
        ("alg_of_another_key_type", "data-plane", "eddsa", grpc, EVALUATE_GRPC, True,
         [("invalid_dpop_proof", "signature")], {"alg": "ES256"}),
        ("signature_does_not_verify", "data-plane", "es256", grpc, EVALUATE_GRPC, True,
         [("invalid_dpop_proof", "signature")], {"tamper": True}),
        ("jwk_with_its_private_key", "data-plane", "es256", grpc, EVALUATE_GRPC, True,
         [("invalid_dpop_proof", "private_key")], {"header": {"jwk": "private"}}),
        ("no_jwk", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "jwk")],
         {"header": {"jwk": None}}),
        ("no_jti", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "jti")],
         {"claims": {"jti": None}}),
        ("no_htu", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "htu")],
         {"claims": {"htu": None}}),
        ("no_nonce", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("use_dpop_nonce", "nonce")],
         {"claims": {"nonce": None}}),
        ("another_nonce", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("use_dpop_nonce", "nonce")],
         {"claims": {"nonce": "a-nonce-of-another-replica"}}),
        ("nonce_not_text", "data-plane", "es256", grpc, EVALUATE_GRPC, True, [("invalid_dpop_proof", "nonce_type")],
         {"claims": {"nonce": 7}}),
        ("token_endpoint_no_nonce", "authority-plane", "eddsa", token_rest, TOKEN_REST, False,
         [("use_dpop_nonce", "nonce")], {"claims": {"nonce": None}}),
    ]
    proofs = []
    for index, (name, plane, key, request, path, with_token, outcomes, change) in enumerate(cases):
        token = ACCESS_TOKEN if with_token else None
        changed_claims = copy.deepcopy(change.get("claims", {}))
        claims = claims_for(request, token, f"0198f2aa-0000-7000-8000-{index:012x}", changed_claims)
        header = copy.deepcopy(change.get("header", {}))
        if header.get("jwk") == "private":
            header["jwk"] = keys[key][3]
        protected, body, text = proof(key, header, claims, change.get("alg"), change.get("tamper", False))
        jkt = jkt_of(change.get("jkt", key)) if plane == "data-plane" else None
        seen = set()
        answers = []
        for expected in outcomes:
            answer = judge(text, request, token, jkt, NOW, NONCE, seen)
            if expected == accepted:
                if answer != ("accepted", jkt_of(key)):
                    sys.exit(f"{name}: the verifier answers {answer}, the vector says accepted")
                answers.append({"accepted": True, "jkt": answer[1]})
            else:
                if answer != expected:
                    sys.exit(f"{name}: the verifier answers {answer}, the vector says {expected}")
                answers.append({"accepted": False, "code": expected[0], "check": expected[1]})
        proofs.append(
            {
                "name": name,
                "plane": plane,
                "key": key,
                "public_url": DATA_PLANE if plane == "data-plane" else AUTHORITY_PLANE,
                "path": path,
                "request": request,
                "access_token": token,
                "jkt": jkt,
                "header": protected,
                "claims": body,
                "proof": text,
                "outcomes": answers,
            }
        )

    # RFC 7638, section 3.1: the example RSA key and its thumbprint.
    rfc7638 = {
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECP"
        "ebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368"
        "QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2"
        "NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    }
    if thumbprint(rfc7638) != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs":
        sys.exit("the RFC 7638 example does not give its thumbprint")
    thumbprints = [{"name": "rfc7638_example", "jwk": rfc7638, "thumbprint": thumbprint(rfc7638)}]
    for name, (_, _, public, _) in keys.items():
        thumbprints.append({"name": name, "jwk": public, "thumbprint": thumbprint(public)})
    # Members beyond the required ones change nothing; a key of no type a proof may carry has none.
    thumbprints.append(
        {
            "name": "es256_with_more_members",
            "jwk": dict(keys["es256"][2], use="sig", kid="ignored"),
            "thumbprint": thumbprint(keys["es256"][2]),
        }
    )
    thumbprints.append({"name": "symmetric_key", "jwk": {"kty": "oct", "k": b64(b"a shared secret")}, "thumbprint": None})

    tokens = [ACCESS_TOKEN, "a.b.c", "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"]
    aths = [{"access_token": token, "ath": ath(token)} for token in tokens]

    composed = [
        (DATA_PLANE, EVALUATE_GRPC),
        (DATA_PLANE + "/", EVALUATE_REST),
        (AUTHORITY_PLANE, TOKEN_REST),
        (AUTHORITY_PLANE, TOKEN_GRPC),
        ("https://gateway.acme.example/billing", EVALUATE_REST),
    ]
    url_vectors = [{"public_url": base, "path": path, "htu": url_of(base, path)} for base, path in composed]
    expected = url_of(DATA_PLANE, EVALUATE_REST)
    compared = [
        (expected, True, "the same URL"),
        (expected + "?trace=1", True, "the query is not compared"),
        (expected + "#part", True, "the fragment is not compared"),
        ("HTTPS://DP-01.Billing.Acme.Internal:7443/access/v1/evaluation", True, "scheme and host in any case"),
        ("https://dp-01.billing.acme.internal:7443/ACCESS/v1/evaluation", False, "the path is compared as it is"),
        (expected + "/", False, "a trailing slash is another path"),
        ("https://dp-01.billing.acme.internal/access/v1/evaluation", False, "another port"),
        ("http://dp-01.billing.acme.internal:7443/access/v1/evaluation", False, "another scheme"),
        ("https://user@dp-01.billing.acme.internal:7443/access/v1/evaluation", False, "userinfo is refused"),
        ("wss://dp-01.billing.acme.internal:7443/access/v1/evaluation", False, "only http and https"),
        ("dp-01.billing.acme.internal:7443/access/v1/evaluation", False, "no scheme"),
    ]
    default_port = [
        ("https://authority.acme.internal:443/authority/v1/token", "https://authority.acme.internal/authority/v1/token", True,
         "the default port of https is left out"),
        ("http://localhost:80/authority/v1/token", "http://localhost/authority/v1/token", True,
         "the default port of http is left out"),
        ("https://authority.acme.internal", "https://authority.acme.internal/", True, "no path is the root"),
    ]
    comparisons = []
    for named, matches, why in compared:
        if (normalized(named) is not None and normalized(named) == normalized(expected)) != matches:
            sys.exit(f"htu {named}: the comparison disagrees with the vector")
        comparisons.append({"htu": named, "expected": expected, "matches": matches, "why": why})
    for named, called, matches, why in default_port:
        if (normalized(named) is not None and normalized(named) == normalized(called)) != matches:
            sys.exit(f"htu {named}: the comparison disagrees with the vector")
        comparisons.append({"htu": named, "expected": called, "matches": matches, "why": why})

    out = {
        "comment": "DPoP of the Planes (iteration 1, WP-78; D-781, D-1167); see README.md and dpop.py. "
        "Every private key here is a test key and signs nothing else.",
        "version": 1,
        "now": NOW,
        "nonce": NONCE,
        "iat_window": IAT_WINDOW,
        "algorithms": list(ALGORITHMS),
        "codes": sorted(set(CODES.values())),
        "keys": [
            {
                "name": name,
                "alg": alg,
                "test_key": True,
                "private_jwk": secret,
                "public_jwk": public,
                "thumbprint": thumbprint(public),
            }
            for name, (alg, _, public, secret) in keys.items()
        ],
        "thumbprints": thumbprints,
        "ath": aths,
        "htu": {"url_of": url_vectors, "compare": comparisons},
        "proofs": proofs,
    }
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
