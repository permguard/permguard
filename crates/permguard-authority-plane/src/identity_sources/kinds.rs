// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Community's kinds of Identity Source (`req1-iam-community.md` Exchange a credential for a token,
//! Register the CA as an Identity Source, An external PKI, Authority Plane and SPIFFE, Authority
//! Plane and OIDC): each verifies a credential against one source into the subjects it proves,
//! and the Authority Plane maps them by the source's rules.
//!
//! | Kind          | Reads                                       | Method                                      | Subjects                           |
//! | ------------- | ------------------------------------------- | ------------------------------------------- | ---------------------------------- |
//! | [`X509Kind`]      | a certificate chain, `client_id` none or a Permguard ID | `tls_client_auth`               | its SAN URIs and DNS names         |
//! | [`SpiffeKind`]    | an X.509-SVID chain, `client_id` its SPIFFE ID | `tls_client_auth`                        | its SPIFFE ID                      |
//! | [`OidcKind`]      | a client assertion, an issuer's JWT         | `private_key_jwt`                           | the value of its claim             |
//!
//! A kind verifies in the token's transaction, under the source read there: a source that is not
//! `active` proves nothing, an `x509` source's CRLs, a `spiffe` source's bundle and an `oidc`
//! source's JWKS must be in force, and the handshake or the DPoP proof proves the key, never that
//! the credential is still trusted.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use permguard_authority_contract::published::RuleForm;
use permguard_core::extension::{CertificateProof, Presented, Unproved};
use permguard_host_core::spiffe::SpiffeId;
use permguard_host_core::x509;

use super::settings::{
    self, Anchor, Crl, MAX_ANCHORS, MAX_CRLS, Material, OidcSettings, Profile, SpiffeSettings,
    X509Settings,
};
use super::{
    ClientId, IdentitySource, IdentitySourceKind, OIDC, SPIFFE, Settings, SourceState, Subject,
    Verified, X509, oidc,
};

/// The client authentications Community proves a caller by: a certificate on the connection (RFC
/// 8705), or a JWT of an `oidc` source as a client assertion (RFC 7523).
pub const TLS_CLIENT_AUTH: &str = "tls_client_auth";
pub const PRIVATE_KEY_JWT: &str = permguard_authority_contract::token::PRIVATE_KEY_JWT;

/// Reads a kind's schema, fixed when the crate is built.
fn schema(kind: &str, text: &str) -> serde_json::Value {
    match serde_json::from_str(text) {
        Ok(schema) => schema,
        // The bytes are fixed when the crate is built, and its tests read them: unreachable in a
        // build that passed them, and never a kind served without its schema.
        Err(error) => panic!("the settings schema of the kind `{kind}` does not read: {error}"),
    }
}

static X509_SCHEMA: LazyLock<serde_json::Value> =
    LazyLock::new(|| schema(X509, include_str!("../identity_source_kinds/x509.json")));
static SPIFFE_SCHEMA: LazyLock<serde_json::Value> =
    LazyLock::new(|| schema(SPIFFE, include_str!("../identity_source_kinds/spiffe.json")));
static OIDC_SCHEMA: LazyLock<serde_json::Value> =
    LazyLock::new(|| schema(OIDC, include_str!("../identity_source_kinds/oidc.json")));

/// Community's kinds, in the order discovery lists them: the one list of them.
pub fn community() -> Vec<Arc<dyn IdentitySourceKind>> {
    vec![Arc::new(X509Kind), Arc::new(SpiffeKind), Arc::new(OidcKind)]
}

/// Community's kinds, then each of `added` a composition serves beside them: refused when a kind
/// is served twice, Community's included, or is not named `[a-z0-9-]`, since a source's `kind`
/// names one kind and discovery declares each once.
pub fn served(
    added: &[Arc<dyn IdentitySourceKind>],
) -> Result<Vec<Arc<dyn IdentitySourceKind>>, String> {
    let mut served = community();
    for kind in added {
        let name = kind.kind();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(format!(
                "the Identity Source kind `{name}` is not named `[a-z0-9-]`: a source names its \
                 kind so"
            ));
        }
        if served.iter().any(|held| held.kind() == name) {
            return Err(format!(
                "the Identity Source kind `{name}` is served twice: a composition serves each \
                 kind once"
            ));
        }
        served.push(Arc::clone(kind));
    }
    Ok(served)
}

/// Says in the log why a credential was refused, and answers `invalid_client`, which names no
/// source.
pub(crate) fn refused(why: &str) -> Unproved {
    tracing::info!(
        event.name = "authority.credential_refused",
        component = crate::COMPONENT,
        reason = why,
        "a credential was refused at the token endpoint"
    );
    Unproved::InvalidClient
}

fn unavailable(error: impl std::fmt::Display) -> Unproved {
    Unproved::Unavailable(error.to_string())
}

/// What a chain proved of its holder, as a token issued on it keeps it; refused when its serial
/// number is longer than RFC 5280 (4.1.2.2) allows a CA to make it, 20 octets and the sign octet
/// DER may put before them: a key revoked by that certificate is listed with its serial, and a
/// page of revocations is bounded by how long each may be (req5 P3). It names no issuer: a kind
/// whose sources hold CRLs adds it.
fn certificate(proof: &x509::Proof) -> Result<CertificateProof, Unproved> {
    if proof.serial.len() > permguard_authority_contract::revocations::SERIAL_LONGEST {
        return Err(refused(
            "its serial number is longer than the 20 octets RFC 5280 allows",
        ));
    }
    Ok(CertificateProof {
        thumbprint: proof.certificate.clone(),
        key: proof.key.clone(),
        anchor: proof.anchor.clone(),
        issuer: None,
        serial: proof.serial.clone(),
    })
}

/// The SHA-256 of each certificate of `der`, hex: how a token records the root it chained to.
fn digests(der: &[Vec<u8>]) -> BTreeSet<String> {
    der.iter().map(|der| x509::sha256_hex(der)).collect()
}

/// Checks the address of trust material the fetcher reads: `https://`, or `http://`, which it
/// reads in `development` only, with a host.
fn check_fetched_url(url: &str, what: &str) -> Result<(), String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| format!("the {what} `{url}` is not https"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.contains('@') || url.contains('#') {
        return Err(format!(
            "the {what} `{url}` names no host, or names a user or a fragment"
        ));
    }
    Ok(())
}

/// Checks an anchor: 1 to [`MAX_ANCHORS`] CA certificates, none constraining URI names. The one
/// check of an `x509` source's anchor, a `spiffe` source's fixed root and an `oidc` source's
/// `tls.anchor`.
pub(super) fn check_anchor(anchor: &Anchor) -> Result<(), String> {
    let anchors = anchor.der()?;
    if anchors.is_empty() || anchors.len() > MAX_ANCHORS {
        return Err(format!(
            "an anchor holds 1 to {MAX_ANCHORS} CA certificates"
        ));
    }
    for der in &anchors {
        x509::check_anchor(der)?;
    }
    Ok(())
}

/// A CA, private or of an external PKI: a certificate chained to its anchors through at most four
/// intermediates the client sends, checked against every CRL the source holds.
pub struct X509Kind;

impl X509Kind {
    /// The CRLs `settings` names, as the source holds them: given, or read by the fetcher from
    /// their `url`; `None` without any. One still to read refuses every chain under the source.
    fn crls(settings: &X509Settings, material: &Material) -> Result<Option<Vec<Vec<u8>>>, String> {
        if settings.crl.is_empty() {
            return Ok(None);
        }
        let mut crls = Vec::with_capacity(settings.crl.len());
        for crl in &settings.crl {
            let pem = match (&crl.pem, &crl.url) {
                (Some(pem), _) => pem.as_str(),
                (None, Some(url)) => material
                    .crls
                    .get(url)
                    .ok_or_else(|| format!("the CRL at `{url}` has not been read"))?,
                (None, None) => return Err("a CRL is a `url` or a `pem`".to_owned()),
            };
            crls.push(x509::pem_crl(pem)?);
        }
        Ok(Some(crls))
    }
}

impl IdentitySourceKind for X509Kind {
    fn kind(&self) -> &'static str {
        X509
    }

    fn settings_schema(&self) -> &serde_json::Value {
        &X509_SCHEMA
    }

    fn methods(&self) -> &'static [&'static str] {
        &[TLS_CLIENT_AUTH]
    }

    /// A SAN URI or a SAN DNS name.
    fn rule_forms(&self) -> &'static [RuleForm] {
        &[RuleForm::Uri, RuleForm::Dns]
    }

    fn client_id(&self) -> ClientId {
        ClientId::PermguardId
    }

    /// Its anchor's CA certificates, by their SHA-256.
    fn roots(&self, source: &IdentitySource) -> Option<BTreeSet<String>> {
        Some(digests(&self.anchors(source)))
    }

    /// None: its CA certificates are its [`Self::anchors`].
    fn terms(&self, _source: &IdentitySource) -> Vec<String> {
        Vec::new()
    }

    /// Its anchor's CA certificates.
    fn anchors(&self, source: &IdentitySource) -> Vec<Vec<u8>> {
        settings::read::<X509Settings>(&source.settings)
            .ok()
            .and_then(|held| held.anchor.der().ok())
            .unwrap_or_default()
    }

    /// Its anchor, 1 to 16 CA certificates none of which constrains URI names; at most
    /// [`MAX_CRLS`] CRLs, each a `url` the fetcher reads, or one given that is signed by an anchor
    /// or by the intermediate its `issuer` names; its rules, 64 at most, checked by the Authority
    /// Plane with the rest of its `map`.
    fn check(&self, settings: &Settings) -> Result<(), String> {
        let settings: X509Settings = settings::read(settings)?;
        check_anchor(&settings.anchor)?;
        if settings.crl.len() > MAX_CRLS {
            return Err(format!(
                "a source holds at most {MAX_CRLS} CRLs, one a CA of its chains"
            ));
        }
        let anchors = settings.anchor.der()?;
        for crl in &settings.crl {
            check_crl(crl, &anchors)?;
        }
        Ok(())
    }

    /// A certificate that names no `client_id`, its source's rules mapping it to its Permguard ID,
    /// or names that Permguard ID (step 4); any other `client_id` is left to the other kinds.
    fn reads(&self, credential: &Presented<'_>) -> bool {
        !credential.chain.is_empty()
            && (credential.client_id.is_empty()
                || permguard_core::identifier::has_scheme(credential.client_id))
    }

    fn precheck(&self, _credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
        Ok(())
    }

    fn verify(
        &self,
        source: &IdentitySource,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Verified, Unproved> {
        if source.state != SourceState::Active {
            return Err(refused("the source is not active"));
        }
        let settings: X509Settings = settings::read(&source.settings).map_err(unavailable)?;
        let material = Material::of(source).map_err(unavailable)?;
        let anchors = settings.anchor.der().map_err(unavailable)?;
        let crls = Self::crls(&settings, &material).map_err(|why| refused(&why))?;
        let named = x509::verify_named(credential.chain, &anchors, crls.as_deref(), now)
            .map_err(|refusal| refused(&refusal.0))?;
        let proof = named.proof();
        let subjects = named
            .uris
            .into_iter()
            .map(|value| Subject {
                form: RuleForm::Uri,
                value,
            })
            .chain(named.dns.into_iter().map(|value| Subject {
                form: RuleForm::Dns,
                value,
            }))
            .collect();
        Ok(Verified {
            method: TLS_CLIENT_AUTH,
            subjects,
            // With a CRL or without: one read later denies the key of a certificate used before.
            certificate: Some(CertificateProof {
                issuer: Some(proof.issuer.clone()),
                ..certificate(&proof)?
            }),
            not_after: Some(proof.not_after),
            asserted: None,
        })
    }
}

/// Checks one CRL of a source, under its `anchors`: a `url` the fetcher reads, its `issuer`
/// chaining to an anchor, or a `pem` signed by an anchor or by its `issuer`, one of the two.
fn check_crl(crl: &Crl, anchors: &[Vec<u8>]) -> Result<(), String> {
    match (&crl.url, &crl.pem) {
        (Some(url), None) => {
            if let Some(issuer) = &crl.issuer {
                x509::check_issuer_chain(&x509::pem_certificates(&issuer.pem)?, anchors)?;
            }
            check_fetched_url(url, "CRL's `url`")
        }
        (None, Some(pem)) => crl.check(&x509::pem_crl(pem)?, anchors),
        _ => Err("a CRL is a `url` or a `pem`, one of the two".to_owned()),
    }
}

/// A SPIFFE trust domain: an X.509-SVID chained to the roots of the bundle held within
/// `bundle.max_age`, or to its fixed root, and of the trust domain in its SAN only.
pub struct SpiffeKind;

impl SpiffeKind {
    /// The roots in force at `now`: the fixed root, or the bundle read within its `max_age`.
    fn roots_at(
        settings: &SpiffeSettings,
        material: &Material,
        now: u64,
    ) -> Result<Vec<Vec<u8>>, String> {
        match (&settings.bundle, &settings.anchor) {
            (Some(bundle), _) => {
                let fresh = material
                    .bundle_at
                    .is_some_and(|at| now < at.saturating_add(bundle.max_age()));
                if !fresh || material.roots.is_empty() {
                    return Err(
                        "the bundle of its trust domain is past its max_age, or not read yet"
                            .to_owned(),
                    );
                }
                material.roots_der()
            }
            (None, Some(anchor)) => anchor.der(),
            (None, None) => Err("the source holds no bundle and no fixed root".to_owned()),
        }
    }
}

impl IdentitySourceKind for SpiffeKind {
    fn kind(&self) -> &'static str {
        SPIFFE
    }

    fn settings_schema(&self) -> &serde_json::Value {
        &SPIFFE_SCHEMA
    }

    fn methods(&self) -> &'static [&'static str] {
        &[TLS_CLIENT_AUTH]
    }

    /// An SVID's SPIFFE ID.
    fn rule_forms(&self) -> &'static [RuleForm] {
        &[RuleForm::Spiffe]
    }

    /// The SVID's SPIFFE ID, which [`Self::verify`] holds its URI SAN to.
    fn client_id(&self) -> ClientId {
        ClientId::Verified
    }

    /// The roots of the bundle it holds, whatever its age, or its fixed root, by their SHA-256.
    fn roots(&self, source: &IdentitySource) -> Option<BTreeSet<String>> {
        Some(digests(&self.anchors(source)))
    }

    /// Its trust domain.
    fn terms(&self, source: &IdentitySource) -> Vec<String> {
        settings::read::<SpiffeSettings>(&source.settings)
            .map(|held| vec![format!("trust_domain:{}", held.trust_domain)])
            .unwrap_or_default()
    }

    /// The roots of the bundle it holds, whatever its age, or its fixed root.
    fn anchors(&self, source: &IdentitySource) -> Vec<Vec<u8>> {
        settings::read::<SpiffeSettings>(&source.settings)
            .ok()
            .and_then(|held| match (held.bundle, held.anchor) {
                (Some(_), _) => Material::of(source).ok()?.roots_der().ok(),
                (None, Some(anchor)) => anchor.der().ok(),
                (None, None) => None,
            })
            .unwrap_or_default()
    }

    /// Its trust domain; its bundle endpoint, `https`, trusted by a public certificate or by an
    /// SVID of its trust domain, or a fixed root, one of the two; 1 to 64 rules, checked by the
    /// Authority Plane with the rest of its `map`.
    fn check(&self, settings: &Settings) -> Result<(), String> {
        let settings: SpiffeSettings = settings::read(settings)?;
        permguard_host_core::spiffe::check_trust_domain(&settings.trust_domain)?;
        match (&settings.bundle, &settings.anchor) {
            (Some(bundle), None) => {
                check_fetched_url(&bundle.url, "bundle endpoint")?;
                match (bundle.profile, &bundle.endpoint_spiffe_id) {
                    (Profile::HttpsWeb, None) => {}
                    (Profile::HttpsSpiffe, Some(id)) => {
                        let id = SpiffeId::parse(id)?;
                        if id.trust_domain() != settings.trust_domain {
                            return Err(format!(
                                "the endpoint's SPIFFE ID `{id}` is not of the trust domain `{}`",
                                settings.trust_domain
                            ));
                        }
                    }
                    (Profile::HttpsWeb, Some(_)) => {
                        return Err(
                            "`endpoint_spiffe_id` goes with the profile `https_spiffe`".to_owned()
                        );
                    }
                    (Profile::HttpsSpiffe, None) => {
                        return Err(
                            "the profile `https_spiffe` names the endpoint's `endpoint_spiffe_id`"
                                .to_owned(),
                        );
                    }
                }
                if bundle.max_age == Some(0) {
                    return Err("`bundle.max_age` is at least one second".to_owned());
                }
            }
            (None, Some(anchor)) => check_anchor(anchor)?,
            _ => {
                return Err(
                    "a `spiffe` source reads its bundle from an endpoint (`bundle`) or holds a \
                     fixed root (`anchor`), one of the two"
                        .to_owned(),
                );
            }
        }
        if settings.map.is_empty() {
            return Err(format!(
                "a `spiffe` source maps by 1 to {} rules",
                permguard_host::rules::MAX_RULES
            ));
        }
        Ok(())
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        !credential.chain.is_empty()
            && credential
                .client_id
                .starts_with(permguard_host_core::spiffe::SCHEME)
    }

    fn precheck(&self, _credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
        Ok(())
    }

    /// `client_id` its SPIFFE ID, which the SVID's one URI SAN must be; the chain verified only
    /// with the roots of the source's trust domain, which must be the SVID's.
    fn verify(
        &self,
        source: &IdentitySource,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Verified, Unproved> {
        if source.state != SourceState::Active {
            return Err(refused("the source is not active"));
        }
        let asked = SpiffeId::parse(credential.client_id)
            .map_err(|_| refused("client_id is no SPIFFE ID"))?;
        let settings: SpiffeSettings = settings::read(&source.settings).map_err(unavailable)?;
        if asked.trust_domain() != settings.trust_domain {
            return Err(refused("an SVID of another trust domain"));
        }
        let material = Material::of(source).map_err(unavailable)?;
        let roots = Self::roots_at(&settings, &material, now).map_err(|why| refused(&why))?;
        let svid = x509::verify_svid(credential.chain, &roots, now)
            .map_err(|_| refused("it chains to no root of the bundle of its trust domain"))?;
        if svid.spiffe_id != asked {
            return Err(refused("the URI SAN is not client_id"));
        }
        let proof = svid.proof();
        Ok(Verified {
            method: TLS_CLIENT_AUTH,
            subjects: vec![Subject {
                form: RuleForm::Spiffe,
                value: asked.to_string(),
            }],
            certificate: Some(certificate(&proof)?),
            not_after: Some(proof.not_after),
            asserted: None,
        })
    }
}

/// An issuer of JWTs: a client assertion verified by a key of the JWKS its source holds within
/// `jwks.max_age`, its `aud` and its times checked, its claim's value the subject; steps 2 and 4
/// to 7 of Present the JWT at `/token`, through [`oidc::Checked`], each refusal by its reason. Its
/// `jti` and its rules are the Authority Plane's, as for any kind whose credential is a JWT.
pub struct OidcKind;

/// `refusal`, said in the log by why, refused by its code; with `read_again` when the JWKS in
/// force lacks the key it names.
fn assertion_refused(refusal: &oidc::Refused, read_again: bool) -> Unproved {
    tracing::info!(
        event.name = "authority.credential_refused",
        component = crate::COMPONENT,
        reason = refusal.code,
        detail = refusal.why,
        "a client assertion was refused at the token endpoint"
    );
    Unproved::Refused {
        reason: refusal.code,
        read_again,
    }
}

impl IdentitySourceKind for OidcKind {
    fn kind(&self) -> &'static str {
        OIDC
    }

    fn settings_schema(&self) -> &serde_json::Value {
        &OIDC_SCHEMA
    }

    fn methods(&self) -> &'static [&'static str] {
        &[PRIVATE_KEY_JWT]
    }

    /// The value of its claim.
    fn rule_forms(&self) -> &'static [RuleForm] {
        &[RuleForm::Subject]
    }

    fn client_id(&self) -> ClientId {
        ClientId::PermguardId
    }

    /// The keys of the JWKS it holds.
    fn roots(&self, source: &IdentitySource) -> Option<BTreeSet<String>> {
        Some(
            Material::of(source)
                .map(|material| {
                    material
                        .keys
                        .iter()
                        .filter_map(permguard_host_core::token::thumbprint)
                        .collect()
                })
                .unwrap_or_default(),
        )
    }

    /// Its issuer with its audience: two tenants may hold one issuer, each for its own audience.
    fn terms(&self, source: &IdentitySource) -> Vec<String> {
        settings::read::<OidcSettings>(&source.settings)
            .map(|held| vec![format!("issuer:{} audience:{}", held.issuer, held.audience)])
            .unwrap_or_default()
    }

    /// None: a JWT chains to no CA, its keys are the JWKS's.
    fn anchors(&self, _source: &IdentitySource) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// Its issuer and JWKS URL `https`, its algorithms, durations and 1 to 64 rules, checked by
    /// the Authority Plane with the rest of its `map`.
    fn check(&self, settings: &Settings) -> Result<(), String> {
        oidc::check(settings).map(drop)
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        !credential.assertion.is_empty() && credential.chain.is_empty()
    }

    /// The source whose issuer is the JWT's `iss`, byte for byte (step 3).
    fn names(&self, source: &IdentitySource, credential: &Presented<'_>) -> bool {
        let Ok(assertion) = oidc::Assertion::read(credential.assertion) else {
            return false;
        };
        settings::read::<settings::OidcSettings>(&source.settings)
            .is_ok_and(|held| held.issuer == assertion.iss)
    }

    /// Step 2 once a request: the JWT a compact JWS of the claims it needs.
    fn precheck(&self, credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
        oidc::Assertion::read(credential.assertion)
            .map(drop)
            .map_err(|refusal| assertion_refused(&refusal, false))
    }

    /// The JWT against `source`: its issuer the source's, then steps 2 and 4 to 7, each refusal
    /// said in the log by its reason; a `kid` the JWKS in force lacks asks it to be read again.
    fn verify(
        &self,
        source: &IdentitySource,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Verified, Unproved> {
        let assertion = oidc::Assertion::read(credential.assertion)
            .map_err(|refusal| assertion_refused(&refusal, false))?;
        if !self.names(source, credential) {
            return Err(Unproved::InvalidClient);
        }
        let checked = oidc::Checked::of(source, &assertion, now)
            .map_err(|(refusal, unknown_kid)| assertion_refused(&refusal, unknown_kid.is_some()))?;
        Ok(Verified {
            method: PRIVATE_KEY_JWT,
            subjects: vec![Subject {
                form: RuleForm::Subject,
                value: checked.subject,
            }],
            certificate: None,
            not_after: None,
            asserted: Some(super::Asserted {
                key: checked.key,
                issuer: assertion.iss.clone(),
                jti: assertion.jti.clone(),
                spent_until: assertion.spent_until(),
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    struct Named(&'static str);

    impl IdentitySourceKind for Named {
        fn kind(&self) -> &'static str {
            self.0
        }

        fn settings_schema(&self) -> &serde_json::Value {
            &X509_SCHEMA
        }

        fn methods(&self) -> &'static [&'static str] {
            &[TLS_CLIENT_AUTH]
        }

        fn rule_forms(&self) -> &'static [RuleForm] {
            &[RuleForm::Uri]
        }

        fn client_id(&self) -> ClientId {
            ClientId::PermguardId
        }

        fn roots(&self, _source: &IdentitySource) -> Option<BTreeSet<String>> {
            None
        }

        fn terms(&self, _source: &IdentitySource) -> Vec<String> {
            Vec::new()
        }

        fn anchors(&self, _source: &IdentitySource) -> Vec<Vec<u8>> {
            Vec::new()
        }

        fn check(&self, _settings: &Settings) -> Result<(), String> {
            Ok(())
        }

        fn reads(&self, _credential: &Presented<'_>) -> bool {
            false
        }

        fn precheck(&self, _credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
            Ok(())
        }

        fn verify(
            &self,
            _source: &IdentitySource,
            _credential: &Presented<'_>,
            _now: u64,
        ) -> Result<Verified, Unproved> {
            Err(Unproved::InvalidClient)
        }
    }

    /// WP-16 fresh eyes, F9; `req1-iam-community.md` An Authority Plane of another product: one
    /// list of Community's kinds, `x509`, `spiffe` and `oidc`, and one check that each kind is
    /// served once, Community's included, named `[a-z0-9-]`.
    #[test]
    fn each_kind_is_served_once_beside_community_s_three() {
        let names = |kinds: &[Arc<dyn IdentitySourceKind>]| {
            kinds.iter().map(|kind| kind.kind()).collect::<Vec<_>>()
        };
        assert_eq!(names(&community()), [X509, SPIFFE, OIDC]);
        let added: Arc<dyn IdentitySourceKind> = Arc::new(Named("federated"));
        assert_eq!(
            names(&served(&[added]).expect("served")),
            [X509, SPIFFE, OIDC, "federated"]
        );
        for (twice, why) in [
            (OIDC, "served twice"),
            (X509, "served twice"),
            ("Fed", "not named"),
        ] {
            let added: Arc<dyn IdentitySourceKind> = Arc::new(Named(twice));
            let refused = served(&[added]).map(|_| ()).expect_err(twice);
            assert!(refused.contains(why), "{refused}");
        }
    }
}
