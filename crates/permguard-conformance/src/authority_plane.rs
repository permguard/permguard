// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The external Authority Plane profile (`req1-iam-community.md` The contract of an Authority
//! Plane, An Authority Plane of another product; D22, ARCH-014): the runtime contract checked
//! against an Authority Plane by its URL, with the DPoP vectors, as `permguard-conformance
//! authority-plane --url <url>` runs it from outside Permguard.
//!
//! It is given a credential the Authority Plane admits, a certificate and its key, and the
//! destination of the one assignment of the identity that credential proves; it reads only what
//! every Plane and client reads, the runtime level, never the management level. The Permguard ID
//! the credential proves is given, or named by the certificate's `permguard://` URI SAN, never
//! taken from the Authority Plane's answer: a certificate an external PKI names by its own names
//! is given it (5. Exchange it for a token, step 4; An external PKI).
//!
//! | Check                      | What it asks, and what the answer must be                                                                  |
//! | -------------------------- | ---------------------------------------------------------------------------------------------------------- |
//! | discovery                  | `/.well-known/server-configuration`: an `authority-plane` of the contract's major version, `runtime` served, every source kind with its JSON Schema |
//! | metadata                   | `/.well-known/oauth-authorization-server`: the same issuer and token endpoint, `client_credentials`, `tls_client_auth` and `private_key_jwt`, the vectors' DPoP algorithms |
//! | keys                       | `/authority/v1/keys`: the `tokens` and `trust` key sets, each bound by the Host identity it presents, as a Plane verifies them |
//! | token, the nonce           | a proof without a nonce refused `use_dpop_nonce`, the nonce given in `DPoP-Nonce`                         |
//! | token, bound to a proof    | a `DPoP` token for the destination: its `aud`, `authorization_details` of the scope type, `cnf.jkt` the proof key's, a status, the source that proved it, signed by a key of `/keys` |
//! | token, bound to a certificate | without a proof, a `Bearer` token whose `cnf.x5t#S256` is the certificate's                            |
//! | token, without a `client_id` | the certificate alone names the caller: a `DPoP` token whose `sub` is the Permguard ID it proves       |
//! | token, another `client_id` | `invalid_client` for a prefix that covers the Permguard ID and an identifier it covers: a `client_id` sent is that Permguard ID |
//! | status list                | the token's status list, as a Plane verifies it under `tokens`: its `uri` the token's, the token's entry valid, among `/status-lists` |
//! | published sources          | `/authority/v1/identity-sources`, as a Host verifies it under `trust`, in force                            |
//! | revocations                | `/authority/v1/revocations`, `…/hosts` and `…/keys` served, refusing a caller with no token `401`         |
//! | admission                  | `invalid_client` for no certificate, another identity's name, a client secret and an `Authorization` header |
//! | DPoP vector `<name>`       | each vector a token request can carry, sent to `/token` now: the vector's answer                           |
//!
//! A vector is sent as the token endpoint receives a proof: `POST`, the endpoint's URL, no access
//! token, so no `ath`, and no `cnf.jkt` to match; a vector that judges either is a Plane's, not the
//! token endpoint's, and is not sent. The URL the vector's `htu` named is the endpoint's, changed
//! as the vector changes it; `iat` is now, off by the vector's offset; the nonce is the Authority
//! Plane's where the vector used its replica's; `jti` is new. A refused vector is signed with its
//! own test key: no credential is ever needed to refuse a proof. An accepted one is signed with
//! the credential's key, the key a certificate's proof must be signed with, and its token must be
//! bound to it. The Authority Plane's signed documents are judged by the Planes' own verifiers,
//! `permguard_host::authz`: what every Plane of a partition does with them. An offset at the edge of the `iat` window is moved [`MARGIN`] seconds toward its
//! side, so a clock off the Authority Plane's by less judges the vector the same.

mod jose;
mod wire;

use std::path::PathBuf;

use permguard_authority_contract::claims::{AuthorizationDetail, IdentitySourceClaim, SCOPE_TYPE};
use permguard_authority_contract::discovery::{Discovery, JSON_SCHEMA_DIALECT};
use permguard_authority_contract::dpop::{BEARER, DPOP, PROOF_TYPE};
use permguard_authority_contract::metadata::AuthorizationServerMetadata;
use permguard_authority_contract::published;
use permguard_authority_contract::status::{BITS, StatusListIds};
use permguard_authority_contract::token::{CLIENT_CREDENTIALS, PRIVATE_KEY_JWT, TokenAnswer};
use permguard_core::codes;
use permguard_host::authz::published::{KeySets, verify_document, verify_key_sets};
use permguard_host::authz::status_lists::verify_list;
use serde_json::{Value, json};

use jose::Key;
use wire::{Answer, Request, Wire};

/// The DPoP vectors, `contracts/vectors/dpop.json`, built into the command: it runs where the
/// repository is not.
pub const DPOP_VECTORS: &str = include_str!("../../../contracts/vectors/dpop.json");

/// The seconds an offset at the edge of the vectors' `iat` window is moved toward its side.
pub const MARGIN: i64 = 15;

const DISCOVERY: &str = "/.well-known/server-configuration";
const METADATA: &str = "/.well-known/oauth-authorization-server";
const TOKEN: &str = "/authority/v1/token";
const KEYS: &str = "/authority/v1/keys";
const STATUS_LISTS: &str = "/authority/v1/status-lists";
const REVOCATIONS: &str = "/authority/v1/revocations";

/// What the profile is run with.
#[derive(Debug, Clone)]
pub struct Options {
    /// The Authority Plane's origin, `https://host[:port]`.
    pub url: String,
    /// The CA its certificate is checked under; the platform's roots when `None`.
    pub ca: Option<PathBuf>,
    /// The name its certificate is checked against, in place of the URL's host.
    pub server_name: Option<String>,
    /// The credential: a certificate an Identity Source of the Authority Plane vouches for.
    pub certificate: PathBuf,
    /// The intermediates sent after it.
    pub chain: Option<PathBuf>,
    /// Its private key, PEM.
    pub key: PathBuf,
    /// The Permguard ID the credential proves, the `client_id`; when `None`, the one the
    /// certificate's `permguard://` URI SAN names, as every client of the library sends it.
    pub client_id: Option<String>,
    /// The destination of that identity's assignment: a token is asked for it.
    pub resource: String,
}

/// One check and its outcome: what it found, or why it failed.
#[derive(Debug)]
pub struct Checked {
    pub name: String,
    pub outcome: Result<String, String>,
}

/// What the checks learn, for the ones after them.
#[derive(Default)]
struct Learned {
    discovery: Option<Discovery>,
    metadata: Option<AuthorizationServerMetadata>,
    keys: Vec<Value>,
    sets: Option<KeySets>,
    nonce: Option<String>,
    token: Option<Value>,
}

struct Profile {
    wire: Wire,
    key: Key,
    client_id: String,
    resource: String,
    x5t: String,
    vectors: Value,
    learned: Learned,
}

/// Runs the profile against `options.url`: every check, each answering for itself, in the order
/// of the table. An error is a profile that could not start: a file that does not read.
pub fn run(options: &Options) -> Result<Vec<Checked>, String> {
    let wire = Wire::new(
        &options.url,
        options.ca.as_deref(),
        options.server_name.as_deref(),
        &options.certificate,
        options.chain.as_deref(),
        &options.key,
    )?;
    let der = {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject as _;
        CertificateDer::from_pem_file(&options.certificate)
            .map_err(|error| format!("{}: {error}", options.certificate.display()))?
    };
    let key = Key::of_pem(
        &std::fs::read(&options.key)
            .map_err(|error| format!("{}: {error}", options.key.display()))?,
    )?;
    let client_id = match &options.client_id {
        Some(client_id) => client_id.clone(),
        None => {
            use permguard_client::credentials::Certificate;
            let named = Certificate::read(&options.certificate, &options.key)?.client_id;
            named.ok_or_else(|| {
                format!(
                    "{}: the certificate names no Permguard ID as a `permguard://` URI SAN: give \
                     the one it proves as `--client-id`",
                    options.certificate.display()
                )
            })?
        }
    };
    let mut profile = Profile {
        wire,
        key,
        client_id,
        resource: options.resource.clone(),
        x5t: jose::sha256(&der),
        vectors: serde_json::from_str(DPOP_VECTORS)
            .map_err(|error| format!("the DPoP vectors: {error}"))?,
        learned: Learned::default(),
    };
    let mut checked = Vec::new();
    let mut check = |name: &str, outcome: Result<String, String>| {
        checked.push(Checked {
            name: name.to_owned(),
            outcome,
        });
    };
    check("discovery", profile.discovery());
    check("metadata", profile.metadata());
    check("keys", profile.keys());
    check("token, the nonce", profile.nonce());
    check("token, bound to a proof", profile.bound_to_a_proof());
    check(
        "token, bound to a certificate",
        profile.bound_to_a_certificate(),
    );
    check("token, without a `client_id`", profile.without_client_id());
    check("token, another `client_id`", profile.another_client_id());
    check("status list", profile.status_list());
    check("published sources", profile.published_sources());
    check("revocations", profile.revocations());
    check("admission", profile.admission());
    for (name, outcome) in profile.vectors() {
        check(&format!("DPoP vector {name}"), outcome);
    }
    Ok(checked)
}

/// `Err(why)` unless `holds`.
fn ensure(holds: bool, why: impl FnOnce() -> String) -> Result<(), String> {
    if holds { Ok(()) } else { Err(why()) }
}

fn status(answer: &Answer, expected: u16) -> Result<(), String> {
    ensure(answer.status == expected, || {
        format!(
            "answered {}, not {expected}: {}",
            answer.status,
            String::from_utf8_lossy(&answer.body)
        )
    })
}

/// The OAuth refusal `code` with `status`.
fn refused(answer: &Answer, status: u16, code: &str) -> Result<(), String> {
    ensure(
        answer.status == status && answer.error().as_deref() == Some(code),
        || {
            format!(
                "answered {} {}, not {status} `{code}`",
                answer.status,
                String::from_utf8_lossy(&answer.body)
            )
        },
    )
}

/// Now, as the Planes' verifiers read it.
fn now_unsigned() -> u64 {
    u64::try_from(now()).unwrap_or_default()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// 128 random bits, base64url: a proof's `jti`.
fn random() -> String {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    let _ = ring::rand::SystemRandom::new().fill(&mut bytes);
    jose::b64(bytes)
}

/// `application/x-www-form-urlencoded`.
fn form(pairs: &[(&str, &str)]) -> String {
    let encode = |text: &str| {
        text.bytes()
            .map(|byte| match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    char::from(byte).to_string()
                }
                other => format!("%{other:02X}"),
            })
            .collect::<String>()
    };
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", encode(name), encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The prefix that covers `identifier`, its path without the last segment and ended with `/`;
/// `None` for one with a single segment.
fn covering(identifier: &str) -> Option<String> {
    let (scheme, after) = identifier.split_once("://")?;
    let (located, _) = after.rsplit_once('/')?;
    located
        .contains('/')
        .then(|| format!("{scheme}://{located}/"))
}

/// A URL in its parts: scheme, authority, path, and the query and fragment after it.
struct Parts<'a> {
    scheme: &'a str,
    authority: &'a str,
    path: &'a str,
    rest: &'a str,
}

fn parts(url: &str) -> Option<Parts<'_>> {
    let (scheme, after) = url.split_once("://")?;
    let end = after.find(['?', '#']).unwrap_or(after.len());
    let (located, rest) = after.split_at(end);
    let slash = located.find('/').unwrap_or(located.len());
    let (authority, path) = located.split_at(slash);
    Some(Parts {
        scheme,
        authority,
        path,
        rest,
    })
}

/// The `htu` a vector names, `named`, for a request it made to `asked`, as the token endpoint
/// `endpoint` receives it: each part the vector kept is the endpoint's, one it wrote in another
/// case is the endpoint's in capitals, a path it ended with `/` is the endpoint's so ended, and
/// any other part is the vector's own.
fn rebased(named: &str, asked: &str, endpoint: &str) -> String {
    let (Some(named), Some(asked), Some(endpoint)) = (parts(named), parts(asked), parts(endpoint))
    else {
        return named.to_owned();
    };
    let part = |named: &str, asked: &str, endpoint: &str| {
        if named == asked {
            endpoint.to_owned()
        } else if named.eq_ignore_ascii_case(asked) {
            endpoint.to_ascii_uppercase()
        } else {
            named.to_owned()
        }
    };
    let path = if named.path == asked.path {
        endpoint.path.to_owned()
    } else if named.path.strip_suffix('/') == Some(asked.path) {
        format!("{}/", endpoint.path)
    } else {
        named.path.to_owned()
    };
    format!(
        "{}://{}{path}{}",
        part(named.scheme, asked.scheme, endpoint.scheme),
        part(named.authority, asked.authority, endpoint.authority),
        named.rest
    )
}

impl Profile {
    fn get(&self, path: &str) -> Result<Answer, String> {
        self.wire.send(&Request::get(path))
    }

    fn discovery_of(&self) -> Result<&Discovery, String> {
        self.learned
            .discovery
            .as_ref()
            .ok_or_else(|| "needs discovery, which failed".to_owned())
    }

    fn issuer(&self) -> Result<String, String> {
        Ok(self.discovery_of()?.issuer.clone())
    }

    fn token_endpoint(&self) -> Result<String, String> {
        Ok(self.discovery_of()?.token_endpoint.clone())
    }

    fn discovery(&mut self) -> Result<String, String> {
        let answer = self.get(DISCOVERY)?;
        status(&answer, 200)?;
        let document: Discovery = serde_json::from_slice(&answer.body)
            .map_err(|error| format!("not the contract's discovery document: {error}"))?;
        ensure(document.plane == "authority-plane", || {
            format!("its `plane` is `{}`", document.plane)
        })?;
        document
            .contract
            .check()
            .map_err(|error| error.to_string())?;
        ensure(!document.identity_source_kinds.is_empty(), || {
            "it declares no Identity Source kind".to_owned()
        })?;
        for kind in &document.identity_source_kinds {
            ensure(
                kind.settings_schema["$schema"] == JSON_SCHEMA_DIALECT,
                || format!("the kind `{}` has no JSON Schema 2020-12", kind.kind),
            )?;
        }
        let issuer = document.issuer.trim_end_matches('/');
        ensure(issuer.starts_with("https://"), || {
            format!("its issuer `{issuer}` is not https://")
        })?;
        ensure(
            document.token_endpoint == format!("{issuer}{TOKEN}"),
            || format!("its token endpoint is `{}`", document.token_endpoint),
        )?;
        ensure(
            document.authorization_server_metadata == format!("{issuer}{METADATA}"),
            || {
                format!(
                    "its metadata is `{}`",
                    document.authorization_server_metadata
                )
            },
        )?;
        let found = format!(
            "contract {}, levels {}, kinds {}",
            document.contract.version,
            document.contract.levels.join(", "),
            document
                .identity_source_kinds
                .iter()
                .map(|kind| kind.kind.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        self.learned.discovery = Some(document);
        Ok(found)
    }

    fn metadata(&mut self) -> Result<String, String> {
        let discovery = self.discovery_of()?.clone();
        let answer = self.get(METADATA)?;
        status(&answer, 200)?;
        let metadata: AuthorizationServerMetadata = serde_json::from_slice(&answer.body)
            .map_err(|error| format!("not the contract's metadata: {error}"))?;
        ensure(metadata.issuer == discovery.issuer, || {
            format!(
                "its issuer `{}` is not discovery's `{}`",
                metadata.issuer, discovery.issuer
            )
        })?;
        ensure(metadata.token_endpoint == discovery.token_endpoint, || {
            format!("its token endpoint is `{}`", metadata.token_endpoint)
        })?;
        ensure(
            metadata
                .grant_types_supported
                .iter()
                .any(|grant| grant == CLIENT_CREDENTIALS),
            || format!("no `{CLIENT_CREDENTIALS}` grant"),
        )?;
        for method in ["tls_client_auth", PRIVATE_KEY_JWT] {
            ensure(
                metadata
                    .token_endpoint_auth_methods_supported
                    .iter()
                    .any(|served| served == method),
                || format!("no client authentication `{method}`"),
            )?;
        }
        let mut served = metadata.dpop_signing_alg_values_supported.clone();
        served.sort();
        let mut expected: Vec<String> = self.vectors["algorithms"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        expected.sort();
        ensure(served == expected, || {
            format!("its DPoP algorithms are {served:?}, the vectors' {expected:?}")
        })?;
        ensure(
            metadata
                .authorization_details_types_supported
                .iter()
                .any(|kind| kind == SCOPE_TYPE),
            || format!("no `authorization_details` of `{SCOPE_TYPE}`"),
        )?;
        ensure(metadata.tls_client_certificate_bound_access_tokens, || {
            "it binds no token to a certificate".to_owned()
        })?;
        self.learned.metadata = Some(metadata);
        Ok(format!("issuer {}", discovery.issuer))
    }

    fn keys(&mut self) -> Result<String, String> {
        let answer = self.get(KEYS)?;
        status(&answer, 200)?;
        let document = answer.json()?;
        let sets = verify_key_sets(&document, now_unsigned())?;
        let keys = document["keys"].as_array().cloned().unwrap_or_default();
        ensure(keys.iter().all(|key| key["kid"].is_string()), || {
            "a key of the `tokens` set without its `kid`".to_owned()
        })?;
        let found = format!(
            "`tokens` at epoch {} with {} key(s), `trust` at epoch {}, bound by `{}`",
            sets.tokens.epoch,
            sets.tokens.keys.len(),
            sets.trust.epoch,
            sets.identity
        );
        self.learned.keys = keys;
        self.learned.sets = Some(sets);
        Ok(found)
    }

    /// A proof of the credential's key, for `htu`, with `nonce`.
    fn proof(&self, htu: &str, nonce: Option<&str>) -> Result<String, String> {
        let header = json!({ "typ": PROOF_TYPE, "alg": self.key.alg(), "jwk": self.key.jwk() });
        let mut claims = json!({ "jti": random(), "htm": "POST", "htu": htu, "iat": now() });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        self.key.sign(&header, &claims, None)
    }

    /// A token request for the destination, as `client_id` when one is sent, beside `extra`,
    /// with `proof` and `headers`, on a connection that shows the credential when `credential`;
    /// the nonce an answer gives is kept.
    fn ask(
        &mut self,
        client_id: Option<&str>,
        extra: &[(&str, &str)],
        proof: Option<String>,
        headers: Vec<(&'static str, String)>,
        credential: bool,
    ) -> Result<Answer, String> {
        let mut pairs = vec![("grant_type", CLIENT_CREDENTIALS)];
        if let Some(client_id) = client_id {
            pairs.push(("client_id", client_id));
        }
        pairs.push(("resource", self.resource.as_str()));
        pairs.extend_from_slice(extra);
        let mut request = Request {
            method: "POST",
            path: TOKEN,
            headers,
            form: Some(form(&pairs)),
            credential,
        };
        if let Some(proof) = proof {
            request.headers.push(("DPoP", proof));
        }
        let answer = self.wire.send(&request)?;
        if let Some(nonce) = answer.header("dpop-nonce") {
            self.learned.nonce = Some(nonce.to_owned());
        }
        Ok(answer)
    }

    fn nonce(&mut self) -> Result<String, String> {
        let proof = self.proof(&self.token_endpoint()?, None)?;
        let client_id = self.client_id.clone();
        self.learned.nonce = None;
        let answer = self.ask(Some(&client_id), &[], Some(proof), Vec::new(), true)?;
        refused(&answer, 400, codes::iam::USE_DPOP_NONCE)?;
        ensure(self.learned.nonce.is_some(), || {
            "the refusal gives no `DPoP-Nonce`".to_owned()
        })?;
        Ok("refused `use_dpop_nonce`, a nonce given".to_owned())
    }

    /// The claims of the token `answer` gives, its signature checked under `/keys`, and what
    /// every token must be: the identity's, for the destination, of the scope type, with a
    /// status and the source that proved it.
    fn token_of(&self, answer: &Answer, token_type: &str) -> Result<Value, String> {
        status(answer, 200)?;
        let issued: TokenAnswer = serde_json::from_slice(&answer.body)
            .map_err(|error| format!("not the contract's token answer: {error}"))?;
        ensure(issued.token_type == token_type, || {
            format!("a token of type `{}`", issued.token_type)
        })?;
        let (header, claims) = jose::verify(&issued.access_token, &self.learned.keys)
            .map_err(|why| format!("the token: {why}"))?;
        ensure(
            header["typ"] == permguard_core::domains::jwt::ACCESS_TOKEN,
            || format!("the token's `typ` is {}", header["typ"]),
        )?;
        let issuer = self.issuer()?;
        ensure(claims["iss"] == issuer.as_str(), || {
            format!("its `iss` is {}", claims["iss"])
        })?;
        ensure(claims["sub"] == self.client_id.as_str(), || {
            format!("its `sub` is {}", claims["sub"])
        })?;
        ensure(claims["aud"] == self.resource.as_str(), || {
            format!("its `aud` is {}, not the destination", claims["aud"])
        })?;
        ensure(
            claims["jti"].is_string()
                && claims["exp"].as_u64() > claims["iat"].as_u64()
                && claims["iat"].is_u64(),
            || "it has no `jti`, or no `exp` after its `iat`".to_owned(),
        )?;
        let details: Vec<AuthorizationDetail> =
            serde_json::from_value(claims["authorization_details"].clone())
                .map_err(|error| format!("its `authorization_details`: {error}"))?;
        ensure(!details.is_empty(), || {
            "it carries no `authorization_details`: the identity has no assignment toward the \
             destination"
                .to_owned()
        })?;
        ensure(
            details.iter().all(|detail| {
                detail.detail_type == SCOPE_TYPE
                    && !detail.selector.is_empty()
                    && !detail.actions.is_empty()
            }),
            || "an element that is not a scope of a selector and its actions".to_owned(),
        )?;
        ensure(issued.authorization_details == details, || {
            "the answer's `authorization_details` are not the token's".to_owned()
        })?;
        let uri = claims["status"]["status_list"]["uri"]
            .as_str()
            .unwrap_or_default();
        ensure(
            uri.starts_with(&format!("{issuer}{STATUS_LISTS}/"))
                && claims["status"]["status_list"]["idx"].is_u64(),
            || format!("its status is {}", claims["status"]),
        )?;
        serde_json::from_value::<IdentitySourceClaim>(claims["permguard_identity_source"].clone())
            .map_err(|error| format!("its `permguard_identity_source`: {error}"))?;
        Ok(claims)
    }

    fn bound_to_a_proof(&mut self) -> Result<String, String> {
        let nonce = self.learned.nonce.clone();
        let proof = self.proof(&self.token_endpoint()?, nonce.as_deref())?;
        let client_id = self.client_id.clone();
        let answer = self.ask(Some(&client_id), &[], Some(proof), Vec::new(), true)?;
        let claims = self.token_of(&answer, DPOP)?;
        let jkt = permguard_host::authz::dpop::thumbprint(self.key.jwk())
            .ok_or("the credential's key has no thumbprint")?;
        ensure(claims["cnf"] == json!({ "jkt": jkt }), || {
            format!("its `cnf` is {}, not the proof key's `jkt`", claims["cnf"])
        })?;
        let found = format!(
            "{} element(s) toward {}",
            claims["authorization_details"]
                .as_array()
                .map_or(0, Vec::len),
            self.resource
        );
        self.learned.token = Some(claims);
        Ok(found)
    }

    fn bound_to_a_certificate(&mut self) -> Result<String, String> {
        let client_id = self.client_id.clone();
        let answer = self.ask(Some(&client_id), &[], None, Vec::new(), true)?;
        let claims = self.token_of(&answer, BEARER)?;
        ensure(claims["cnf"] == json!({ "x5t#S256": self.x5t }), || {
            format!(
                "its `cnf` is {}, not the certificate's `x5t#S256`",
                claims["cnf"]
            )
        })?;
        Ok("bound to the certificate".to_owned())
    }

    /// Step 4: no `client_id`, the certificate's source's rules name the caller, and the token is
    /// the Permguard ID's, bound to the proof's key.
    fn without_client_id(&mut self) -> Result<String, String> {
        let nonce = self.learned.nonce.clone();
        let proof = self.proof(&self.token_endpoint()?, nonce.as_deref())?;
        let answer = self.ask(None, &[], Some(proof), Vec::new(), true)?;
        let claims = self.token_of(&answer, DPOP)?;
        let jkt = permguard_host::authz::dpop::thumbprint(self.key.jwk())
            .ok_or("the credential's key has no thumbprint")?;
        ensure(claims["cnf"] == json!({ "jkt": jkt }), || {
            format!("its `cnf` is {}, not the proof key's `jkt`", claims["cnf"])
        })?;
        Ok(format!("a `DPoP` token, `sub` {}", self.client_id))
    }

    /// Step 4: a `client_id` sent is the Permguard ID the certificate proves, never one that
    /// covers it or one it covers, as the longest match would read them.
    fn another_client_id(&mut self) -> Result<String, String> {
        let endpoint = self.token_endpoint()?;
        let covering = covering(&self.client_id)
            .ok_or_else(|| format!("`{}` has no prefix that covers it", self.client_id))?;
        let covered = format!("{}/another", self.client_id);
        let mut asked = Vec::new();
        for (case, client_id) in [
            ("a prefix that covers it", covering.as_str()),
            ("an identifier it covers", covered.as_str()),
        ] {
            let nonce = self.learned.nonce.clone();
            let proof = self.proof(&endpoint, nonce.as_deref())?;
            let answer = self.ask(Some(client_id), &[], Some(proof), Vec::new(), true)?;
            refused(&answer, 401, codes::iam::INVALID_CLIENT)
                .map_err(|why| format!("{case}, `{client_id}`: {why}"))?;
            asked.push(case);
        }
        Ok(format!("`invalid_client` for {}", asked.join(", ")))
    }

    fn sets(&self) -> Result<&KeySets, String> {
        self.learned
            .sets
            .as_ref()
            .ok_or_else(|| "needs the key sets, which failed".to_owned())
    }

    fn status_list(&mut self) -> Result<String, String> {
        let token = self
            .learned
            .token
            .clone()
            .ok_or("needs the token bound to a proof, which failed")?;
        let issuer = self.issuer()?;
        let reference = &token["status"]["status_list"];
        let uri = reference["uri"].as_str().unwrap_or_default().to_owned();
        let path = uri.strip_prefix(&issuer).unwrap_or_default();
        let answer = self.get(path)?;
        status(&answer, 200)?;
        let compact = String::from_utf8(answer.body).map_err(|_| "the list is not text")?;
        let held = verify_list(
            compact.trim(),
            &self.sets()?.tokens.keys,
            &issuer,
            None,
            now_unsigned(),
        )
        .map_err(|refusal| format!("the list: {refusal}"))?;
        ensure(held.uri == uri, || {
            format!("the list is `{}`, not the token's `{uri}`", held.uri)
        })?;
        ensure(held.list.bits() == BITS, || {
            format!("{} bits an entry", held.list.bits())
        })?;
        let index = reference["idx"].as_u64().unwrap_or_default();
        let entry = usize::try_from(index)
            .ok()
            .and_then(|index| held.list.get(index).ok());
        ensure(entry == Some(0), || {
            format!("the token's entry {index} is {entry:?}, not valid")
        })?;
        let listing = self.get(STATUS_LISTS)?;
        status(&listing, 200)?;
        let ids: StatusListIds = serde_json::from_slice(&listing.body)
            .map_err(|error| format!("not the contract's list of lists: {error}"))?;
        let id = uri.rsplit('/').next().unwrap_or_default();
        ensure(ids.lists.iter().any(|listed| listed == id), || {
            format!("`{id}` is not among {:?}", ids.lists)
        })?;
        Ok(format!("entry {index} valid, {} list(s)", ids.lists.len()))
    }

    fn published_sources(&mut self) -> Result<String, String> {
        let answer = self.get(published::PATH)?;
        status(&answer, 200)?;
        let compact = String::from_utf8(answer.body).map_err(|_| "the document is not text")?;
        let document = verify_document(compact.trim(), &self.sets()?.trust.keys, now_unsigned())
            .map_err(|refusal| format!("the document: {refusal}"))?;
        ensure(document.in_force(now_unsigned()), || {
            "the document has expired".to_owned()
        })?;
        Ok(format!(
            "revision {}, {} source(s)",
            document.claims.revision,
            document.claims.identity_sources.len()
        ))
    }

    fn revocations(&mut self) -> Result<String, String> {
        let hosts = format!("{REVOCATIONS}/hosts");
        let keys = format!("{REVOCATIONS}/keys");
        for (method, path) in [
            ("GET", REVOCATIONS),
            ("POST", hosts.as_str()),
            ("POST", keys.as_str()),
        ] {
            let answer = self.wire.send(&Request {
                method,
                path,
                headers: Vec::new(),
                form: None,
                credential: false,
            })?;
            ensure(answer.status == 401, || {
                format!("{method} {path} answered {}, not 401", answer.status)
            })?;
        }
        Ok("served, each refusing a caller with no token".to_owned())
    }

    fn admission(&mut self) -> Result<String, String> {
        let endpoint = self.token_endpoint()?;
        let client_id = self.client_id.clone();
        let other = format!("{client_id}-another");
        let mut asked = Vec::new();
        for (case, client, extra, headers, credential) in [
            (
                "no certificate",
                client_id.as_str(),
                None,
                Vec::new(),
                false,
            ),
            (
                "another identity's name",
                other.as_str(),
                None,
                Vec::new(),
                true,
            ),
            (
                "a client secret",
                client_id.as_str(),
                Some(("client_secret", "a-secret")),
                Vec::new(),
                true,
            ),
            (
                "an `Authorization` header",
                client_id.as_str(),
                None,
                vec![("Authorization", format!("Basic {}", jose::b64("a:b")))],
                true,
            ),
        ] {
            let nonce = self.learned.nonce.clone();
            let proof = self.proof(&endpoint, nonce.as_deref())?;
            let extra: Vec<(&str, &str)> = extra.into_iter().collect();
            let answer = self.ask(Some(client), &extra, Some(proof), headers, credential)?;
            refused(&answer, 401, codes::iam::INVALID_CLIENT)
                .map_err(|why| format!("{case}: {why}"))?;
            asked.push(case);
        }
        Ok(format!("`invalid_client` for {}", asked.join(", ")))
    }

    /// Every vector a token request can carry, sent now; each answers for itself.
    fn vectors(&mut self) -> Vec<(String, Result<String, String>)> {
        let vectors = self.vectors.clone();
        let proofs = vectors["proofs"].as_array().cloned().unwrap_or_default();
        let mut answered = Vec::new();
        for vector in proofs {
            let name = vector["name"].as_str().unwrap_or_default().to_owned();
            let outcomes = vector["outcomes"].as_array().cloned().unwrap_or_default();
            // `ath` and `cnf.jkt` are a Plane's: the token endpoint receives neither.
            if outcomes
                .iter()
                .any(|outcome| matches!(outcome["check"].as_str(), Some("ath" | "jkt")))
            {
                continue;
            }
            let outcome = self.vector(&vectors, &vector, &outcomes);
            answered.push((name, outcome));
        }
        answered
    }

    fn vector(
        &mut self,
        vectors: &Value,
        vector: &Value,
        outcomes: &[Value],
    ) -> Result<String, String> {
        let endpoint = self.token_endpoint()?;
        let accepted = outcomes
            .first()
            .is_some_and(|first| first["accepted"] == true);
        let mut claims = vector["claims"].clone();
        let claims_of = claims
            .as_object_mut()
            .ok_or("a vector without its claims")?;
        claims_of.remove("ath");
        if let Some(htu) = claims_of.get("htu").and_then(Value::as_str) {
            let asked = vector["request"]["url"].as_str().unwrap_or_default();
            let live = rebased(htu, asked, &endpoint);
            claims_of.insert("htu".to_owned(), json!(live));
        }
        let window = vectors["iat_window"].as_i64().unwrap_or_default();
        let then = vectors["now"].as_i64().unwrap_or_default();
        match claims_of.get("iat") {
            Some(Value::Number(iat)) => {
                let offset = iat.as_i64().unwrap_or_default() - then;
                let moved = if offset.abs() == window {
                    offset.signum() * (window - MARGIN)
                } else if offset.abs() > window {
                    offset.signum() * (window + MARGIN)
                } else {
                    offset
                };
                claims_of.insert("iat".to_owned(), json!(now() + moved));
            }
            Some(Value::String(_)) => {
                claims_of.insert("iat".to_owned(), json!(now().to_string()));
            }
            _ => {}
        }
        if claims_of.get("nonce") == Some(&vectors["nonce"]) {
            let nonce = self
                .learned
                .nonce
                .clone()
                .ok_or("needs the Authority Plane's nonce, which it gave none")?;
            claims_of.insert("nonce".to_owned(), json!(nonce));
        }
        let fresh = random();
        let altered = claims_of
            .get("jti")
            .and_then(Value::as_str)
            .and_then(|jti| jti.strip_suffix("-altered"))
            .is_some();
        if claims_of.get("jti").is_some_and(Value::is_string) {
            claims_of.insert("jti".to_owned(), json!(fresh));
        }
        let proof = if accepted {
            let header = json!({ "typ": PROOF_TYPE, "alg": self.key.alg(), "jwk": self.key.jwk() });
            self.key.sign(&header, &claims, None)?
        } else {
            let key_name = vector["key"].as_str().unwrap_or_default();
            let private = vectors["keys"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|key| key["name"] == key_name)
                .map(|key| key["private_jwk"].clone())
                .ok_or_else(|| format!("the vectors have no key `{key_name}`"))?;
            let key = Key::of_jwk(&private)?;
            // A tampered vector's claims are altered after they are signed.
            let sent = altered.then(|| {
                let mut sent = claims.clone();
                sent["jti"] = json!(format!("{fresh}-altered"));
                sent
            });
            key.sign(&vector["header"], &claims, sent.as_ref())?
        };
        let client_id = self.client_id.clone();
        let mut found = Vec::new();
        for outcome in outcomes {
            let answer = self.ask(Some(&client_id), &[], Some(proof.clone()), Vec::new(), true)?;
            if outcome["accepted"] == true {
                let claims = self.token_of(&answer, DPOP)?;
                let jkt = permguard_host::authz::dpop::thumbprint(self.key.jwk())
                    .ok_or("the credential's key has no thumbprint")?;
                ensure(claims["cnf"]["jkt"] == jkt.as_str(), || {
                    format!("bound to {}, not the proof's key", claims["cnf"])
                })?;
                found.push("accepted".to_owned());
            } else {
                let code = outcome["code"].as_str().unwrap_or_default();
                refused(&answer, 400, code)?;
                found.push(format!("`{code}`"));
            }
        }
        Ok(found.join(", then "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vector's `htu` names the token endpoint with the change the vector made: the same URL,
    /// its scheme and host in capitals, another path, a path ended with `/`, another host, `http`.
    #[test]
    fn an_htu_is_the_token_endpoint_changed_as_the_vector_changed_it() {
        let endpoint = "https://ap.example:8443/authority/v1/token";
        let asked = "https://dp-01.billing.acme.internal:7443/access/v1/evaluation";
        for (named, live) in [
            (asked, endpoint),
            (
                "HTTPS://DP-01.billing.ACME.internal:7443/access/v1/evaluation?trace=1#x",
                "HTTPS://AP.EXAMPLE:8443/authority/v1/token?trace=1#x",
            ),
            (
                "https://dp-01.billing.acme.internal:7443/access/v1/evaluation/",
                "https://ap.example:8443/authority/v1/token/",
            ),
            (
                "https://dp-01.billing.acme.internal:7443/access/v1/other",
                "https://ap.example:8443/access/v1/other",
            ),
            (
                "https://dp-02.billing.acme.internal:7443/access/v1/evaluation",
                "https://dp-02.billing.acme.internal:7443/authority/v1/token",
            ),
            (
                "http://dp-01.billing.acme.internal:7443/access/v1/evaluation",
                "http://ap.example:8443/authority/v1/token",
            ),
        ] {
            assert_eq!(rebased(named, asked, endpoint), live, "{named}");
        }
    }

    /// The prefix that covers an identifier is its parent, ended with `/`; an identifier of one
    /// segment has none.
    #[test]
    fn the_prefix_that_covers_an_identifier_is_its_parent() {
        assert_eq!(
            covering("permguard://localhost/global/local/authority-plane").as_deref(),
            Some("permguard://localhost/global/local/")
        );
        assert_eq!(covering("permguard://localhost/global").as_deref(), None);
        assert_eq!(covering("permguard://localhost").as_deref(), None);
    }

    #[test]
    fn a_form_encodes_what_is_not_unreserved() {
        assert_eq!(
            form(&[("client_id", "permguard://a.b/c d")]),
            "client_id=permguard%3A%2F%2Fa.b%2Fc%20d"
        );
    }
}
