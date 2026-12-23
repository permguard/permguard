// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Community's three kinds of Identity Source (`req1-iam-community.md` Exchange a credential for
//! a token, Register the CA as an Identity Source, An external PKI, Authority Plane and SPIFFE):
//! each verifies a credential against one source into the subjects it proves, and the Authority
//! Plane maps them by the source's rules.
//!
//! | Kind          | Reads                                       | Method                                      | Subjects                           |
//! | ------------- | ------------------------------------------- | ------------------------------------------- | ---------------------------------- |
//! | [`PermguardKind`] | an access key and its secret                | `client_secret_basic`, `client_secret_post` | the access key                     |
//! | [`X509Kind`]      | a certificate chain, `client_id` no SVID's  | `tls_client_auth`                           | its SAN URIs and DNS names         |
//! | [`SpiffeKind`]    | an X.509-SVID chain, `client_id` its SPIFFE ID | `tls_client_auth`                        | its SPIFFE ID                      |
//!
//! A kind verifies in the token's transaction, under the source read there: a source that is not
//! `active` proves nothing, an `x509` source's CRLs and a `spiffe` source's bundle must be in force,
//! and the handshake proves the key, never that the credential is still trusted.

use std::sync::{Arc, LazyLock};

use permguard_core::extension::{CertificateProof, Presented, Unproved};
use permguard_host::spiffe::SpiffeId;
use permguard_host::x509;

use super::settings::{
    self, Anchor, Crl, MAX_ANCHORS, Material, Profile, SpiffeSettings, X509Settings,
};
use super::{
    IdentitySource, IdentitySourceKind, PERMGUARD, SPIFFE, Settings, SourceState, Subject,
    SubjectForm, Verified, X509,
};
use crate::identities::{IdentityState, credentials};
use crate::ports::IdentityDirectory;

/// The client authentications Community proves a caller by (RFC 6749, RFC 8705).
pub const CLIENT_SECRET_BASIC: &str = "client_secret_basic";
pub const CLIENT_SECRET_POST: &str = "client_secret_post";
pub const TLS_CLIENT_AUTH: &str = "tls_client_auth";

/// Reads a kind's schema, fixed when the crate is built.
fn schema(kind: &str, text: &str) -> serde_json::Value {
    match serde_json::from_str(text) {
        Ok(schema) => schema,
        // The bytes are fixed when the crate is built, and its tests read them: unreachable in a
        // build that passed them, and never a kind served without its schema.
        Err(error) => panic!("the settings schema of the kind `{kind}` does not read: {error}"),
    }
}

static PERMGUARD_SCHEMA: LazyLock<serde_json::Value> = LazyLock::new(|| {
    schema(
        PERMGUARD,
        include_str!("../identity_source_kinds/permguard.json"),
    )
});
static X509_SCHEMA: LazyLock<serde_json::Value> =
    LazyLock::new(|| schema(X509, include_str!("../identity_source_kinds/x509.json")));
static SPIFFE_SCHEMA: LazyLock<serde_json::Value> =
    LazyLock::new(|| schema(SPIFFE, include_str!("../identity_source_kinds/spiffe.json")));

/// Community's kinds' names and their settings' schemas, in the order discovery lists them.
pub fn schemas() -> [(&'static str, &'static serde_json::Value); 3] {
    [
        (PERMGUARD, &PERMGUARD_SCHEMA),
        (X509, &X509_SCHEMA),
        (SPIFFE, &SPIFFE_SCHEMA),
    ]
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

/// What a chain proved of its holder, as a token issued on it keeps it.
fn certificate(proof: &x509::Proof) -> CertificateProof {
    CertificateProof {
        thumbprint: proof.certificate.clone(),
        key: proof.key.clone(),
        anchor: proof.anchor.clone(),
        serial: proof.serial.clone(),
    }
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

/// Checks an anchor: 1 to [`MAX_ANCHORS`] CA certificates, none constraining URI names.
fn check_anchor(anchor: &Anchor) -> Result<(), String> {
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

/// The built-in kind of every tenant's `permguard` source: a service account's access key and
/// its secret, which Permguard gave it and keeps only as a hash.
pub struct PermguardKind {
    identities: Arc<dyn IdentityDirectory>,
}

impl PermguardKind {
    /// The kind, over the identities that hold the service accounts' credentials.
    pub fn new(identities: Arc<dyn IdentityDirectory>) -> Self {
        Self { identities }
    }
}

impl IdentitySourceKind for PermguardKind {
    fn kind(&self) -> &'static str {
        PERMGUARD
    }

    fn settings_schema(&self) -> &serde_json::Value {
        &PERMGUARD_SCHEMA
    }

    fn methods(&self) -> &'static [&'static str] {
        &[CLIENT_SECRET_BASIC, CLIENT_SECRET_POST]
    }

    /// A `permguard` source states nothing: it is the Authority Plane itself.
    fn check(&self, settings: &Settings) -> Result<(), String> {
        if settings.is_empty() {
            Ok(())
        } else {
            Err("a source of the kind `permguard` states no settings".to_owned())
        }
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        !credential.secret.is_empty() && credentials::is_access_key(credential.client_id)
    }

    /// The secret against the key's hash, before the token's transaction: the hash is the slow
    /// part, and only a caller naming a held key makes the endpoint spend it.
    fn precheck(&self, credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
        if !credentials::is_secret_key(credential.secret) {
            return Err(Unproved::InvalidClient);
        }
        let identity = self
            .identities
            .holding(credential.client_id)
            .map_err(unavailable)?
            .ok_or(Unproved::InvalidClient)?;
        let held = identity
            .credential(credential.client_id)
            .ok_or(Unproved::InvalidClient)?;
        if !credentials::verify(credential.secret, &held.secret_hash) {
            return Err(Unproved::InvalidClient);
        }
        Ok(())
    }

    /// The service account holding the key, read again in the token's transaction: only the
    /// `permguard` source of its own tenant proves it, `active`, and only while the key is live.
    fn verify(
        &self,
        source: &IdentitySource,
        credential: &Presented<'_>,
        now: u64,
    ) -> Result<Verified, Unproved> {
        if source.state != SourceState::Active {
            return Err(refused("the source is not active"));
        }
        let identity = self
            .identities
            .holding(credential.client_id)
            .map_err(unavailable)?
            .ok_or(Unproved::InvalidClient)?;
        if identity.tenant != source.tenant {
            return Err(refused("an access key of another tenant's service account"));
        }
        let key = identity
            .credential(credential.client_id)
            .filter(|key| key.is_live(now))
            .cloned();
        let Some(key) = key
            .filter(|_| identity.state == IdentityState::Active && identity.is_service_account())
        else {
            return Err(refused("the service account or its credential is not live"));
        };
        Ok(Verified {
            method: if credential.basic {
                CLIENT_SECRET_BASIC
            } else {
                CLIENT_SECRET_POST
            },
            subjects: vec![Subject {
                form: SubjectForm::AccessKey,
                value: key.access_key,
            }],
            certificate: None,
            not_after: key.expires_at,
        })
    }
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

    /// Its anchor, 1 to 16 CA certificates none of which constrains URI names; each CRL a `url`
    /// the fetcher reads, or one that reads; its rules, 64 at most, checked by the Authority Plane
    /// with the rest of its `map`.
    fn check(&self, settings: &Settings) -> Result<(), String> {
        let settings: X509Settings = settings::read(settings)?;
        check_anchor(&settings.anchor)?;
        for crl in &settings.crl {
            check_crl(crl)?;
        }
        Ok(())
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        credential.secret.is_empty()
            && !credential.chain.is_empty()
            && !credential
                .client_id
                .starts_with(permguard_host::spiffe::SCHEME)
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
                form: SubjectForm::Uri,
                value,
            })
            .chain(named.dns.into_iter().map(|value| Subject {
                form: SubjectForm::Dns,
                value,
            }))
            .collect();
        Ok(Verified {
            method: TLS_CLIENT_AUTH,
            subjects,
            certificate: Some(certificate(&proof)),
            not_after: Some(proof.not_after),
        })
    }
}

/// Checks one CRL of a source: a `url` the fetcher reads, or a `pem` that reads, one of the two.
fn check_crl(crl: &Crl) -> Result<(), String> {
    match (&crl.url, &crl.pem) {
        (Some(url), None) => check_fetched_url(url, "CRL's `url`"),
        (None, Some(pem)) => x509::pem_crl(pem).map(|_| ()),
        _ => Err("a CRL is a `url` or a `pem`, one of the two".to_owned()),
    }
}

/// A SPIFFE trust domain: an X.509-SVID chained to the roots of the bundle held within
/// `bundle.max_age`, or to its fixed root, and of the trust domain in its SAN only.
pub struct SpiffeKind;

impl SpiffeKind {
    /// The roots in force at `now`: the fixed root, or the bundle read within its `max_age`.
    fn roots(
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

    /// Its trust domain; its bundle endpoint, `https`, trusted by a public certificate or by an
    /// SVID of its trust domain, or a fixed root, one of the two; 1 to 64 rules, checked by the
    /// Authority Plane with the rest of its `map`.
    fn check(&self, settings: &Settings) -> Result<(), String> {
        let settings: SpiffeSettings = settings::read(settings)?;
        permguard_host::spiffe::check_trust_domain(&settings.trust_domain)?;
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
        credential.secret.is_empty()
            && !credential.chain.is_empty()
            && credential
                .client_id
                .starts_with(permguard_host::spiffe::SCHEME)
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
        let roots = Self::roots(&settings, &material, now).map_err(|why| refused(&why))?;
        let svid = x509::verify_svid(credential.chain, &roots, now)
            .map_err(|_| refused("it chains to no root of the bundle of its trust domain"))?;
        if svid.spiffe_id != asked {
            return Err(refused("the URI SAN is not client_id"));
        }
        let proof = svid.proof();
        Ok(Verified {
            method: TLS_CLIENT_AUTH,
            subjects: vec![Subject {
                form: SubjectForm::Spiffe,
                value: asked.to_string(),
            }],
            certificate: Some(certificate(&proof)),
            not_after: Some(proof.not_after),
        })
    }
}
