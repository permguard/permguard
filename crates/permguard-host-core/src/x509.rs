// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An X.509 credential checked against the anchors of an Identity Source (`req1-iam-community.md`
//! Credential, Exchange it for a token, Who the server is): the certificate chains to an anchor,
//! within every validity, its name constraints holding, not revoked by the source's CRLs, and its
//! one URI SAN the workload's identifier, or its names mapped by the source's rules. The Authority
//! Plane checks a client's at `/token` ([`verify`], [`verify_named`]); a Host checks a server's,
//! the Platform Plane's and the Authority Plane's under `platform.anchor` ([`verify_server`]) and
//! a peer's under the Identity Sources the Authority Plane publishes ([`verify_server_named`]).
//!
//! | Check                     | Rule                                                              |
//! | ------------------------- | ----------------------------------------------------------------- |
//! | the end entity            | not a CA; `digitalSignature` when it states a key usage; `clientAuth`, or `serverAuth` for a server, when it states an extended key usage |
//! | the path                  | each issuer a CA, within its dates and `pathlen`, its signature verified, ending at an anchor |
//! | name constraints          | URI and DNS subtrees, as RFC 5280 4.2.1.10 reads them; any other form refuses the chain |
//! | critical extensions       | one this verifier does not read refuses the chain                 |
//! | the CRL                   | signed by the anchor, its `nextUpdate` not passed, the serial not in it |
//! | the identity              | exactly one URI SAN, an identifier in its canonical form; for an X.509-SVID ([`verify_svid`]), a SPIFFE ID, which its source's rules map to the identifier |
//!
//! The verifier is Permguard's own, not `webpki`'s: it reads the chain a client presents at `/token`
//! and the credential a server shows, and names the identifier it proves. A CA configured as an
//! anchor states no URI subtree ([`check_anchor`]): `rustls-webpki`, which every TLS client built on
//! rustls verifies a server with, implements none and refuses every certificate with a URI SAN
//! under one, so a listener serving a credential under such a CA could be reached by no such
//! client (`req1-iam-community.md` Credentials, 1. Create the CA). The domain's CA is limited to
//! the organisation's domain by a DNS subtree, and the identifiers it proves by the identities
//! that admit its source.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::extension::IssuedCertificate;
use permguard_core::identifier::PermguardId;
use permguard_objects::crypto::thumbprint::JwkMembers;
use sha2::Digest as _;

use crate::spiffe::SpiffeId;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::FromDer as _;
use x509_parser::public_key::PublicKey;
use x509_parser::revocation_list::CertificateRevocationList;

/// The most intermediates between an end entity and its anchor.
const MAX_INTERMEDIATES: usize = 4;
/// Ed25519's OID, 1.3.101.112.
const ED25519: &str = "1.3.101.112";
/// The named curves a key thumbprint is computed for.
const P256: &str = "1.2.840.10045.3.1.7";
const P384: &str = "1.3.132.0.34";

/// What a chain proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proved {
    /// The end entity's one URI SAN.
    pub identifier: PermguardId,
    /// `x5t#S256`: the SHA-256 of the end entity's DER, unpadded base64url (RFC 8705).
    pub certificate: String,
    /// The RFC 7638 thumbprint of its public key, unpadded base64url: what `cnf.jkt` names for
    /// the same key.
    pub key: Option<String>,
    /// The SHA-256 of the anchor the chain ends at, lower-case hex.
    pub anchor: String,
    /// The end entity's serial number, lower-case hex: what the anchor's CRL names it by.
    pub serial: String,
    /// The end entity's `notAfter`, seconds since the epoch.
    pub not_after: u64,
}

/// Why a chain was refused: said in the log, never to the caller, who is told `invalid_client`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn refused(why: impl Into<String>) -> Refused {
    Refused(why.into())
}

// conformance: boundary
/// The CRL `bytes` hold, as the trust fetcher reads it from a source's `url`: DER, or one
/// `X509 CRL` PEM block, which reads as a CRL; answered as DER.
pub fn crl_of(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.starts_with(b"-----BEGIN ") {
        let text = std::str::from_utf8(bytes).map_err(|_| "the CRL is not UTF-8 PEM".to_owned())?;
        return pem_crl(text);
    }
    CertificateRevocationList::from_der(bytes)
        .map_err(|error| format!("the CRL does not read: {error}"))?;
    Ok(bytes.to_vec())
}

/// When the CRL `der` was issued, and its `nextUpdate`, seconds since the epoch: what tells a CRL
/// from an older one, and when it is read again.
pub fn crl_times(der: &[u8]) -> Option<(u64, Option<u64>)> {
    let (_, list) = CertificateRevocationList::from_der(der).ok()?;
    let seconds = |time: x509_parser::time::ASN1Time| u64::try_from(time.timestamp()).ok();
    Some((
        seconds(list.last_update())?,
        list.next_update().and_then(seconds),
    ))
}

/// The certificates of a PEM text, as DER, in their order.
pub fn pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut found = Vec::new();
    for block in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let block = block.map_err(|error| format!("the PEM does not read: {error}"))?;
        if block.label != "CERTIFICATE" {
            return Err(format!(
                "a `{}` block where a certificate is expected",
                block.label
            ));
        }
        X509Certificate::from_der(&block.contents)
            .map_err(|error| format!("a certificate does not read: {error}"))?;
        found.push(block.contents);
    }
    if found.is_empty() {
        return Err("the PEM holds no certificate".to_owned());
    }
    Ok(found)
}

/// The DER of the one CRL a PEM text holds.
pub fn pem_crl(pem: &str) -> Result<Vec<u8>, String> {
    let mut blocks = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes());
    let block = blocks
        .next()
        .ok_or_else(|| "the PEM holds no CRL".to_owned())?
        .map_err(|error| format!("the PEM does not read: {error}"))?;
    if block.label != "X509 CRL" || blocks.next().is_some() {
        return Err("a CRL is one `X509 CRL` block".to_owned());
    }
    CertificateRevocationList::from_der(&block.contents)
        .map_err(|error| format!("the CRL does not read: {error}"))?;
    Ok(block.contents)
}

/// Checks that `der` is a CA certificate an Identity Source may hold as its anchor: a CA, constraining
/// no URI names ([`check_no_uri_subtree`]).
pub fn check_anchor(der: &[u8]) -> Result<(), String> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| format!("an anchor does not read: {error}"))?;
    if !is_ca(&certificate) {
        return Err(format!(
            "`{}` is not a CA certificate: an anchor is the certificate of the CA that \
             signs the credentials",
            certificate.subject()
        ));
    }
    check_no_uri_subtree(der)
}

/// Checks that `der` is a CA certificate: an X.509 certificate its basic constraints name a CA, as
/// a CA file of the configuration holds (`req4-egress-proxy-otlp-tls.md` Part 1, Trust).
pub fn check_ca(der: &[u8]) -> Result<(), String> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| format!("a certificate does not read: {error}"))?;
    if !is_ca(&certificate) {
        return Err(format!(
            "`{}` is not a CA certificate",
            certificate.subject()
        ));
    }
    Ok(())
}

/// Checks that the certificate `der` is within its validity at `now`, seconds since the epoch:
/// neither before its `notBefore` nor past its `notAfter`.
pub fn check_valid_at(der: &[u8], now: u64) -> Result<(), String> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| format!("a certificate does not read: {error}"))?;
    within_dates(&certificate, now).map_err(|_| {
        let validity = certificate.validity();
        format!(
            "`{}` is outside its validity, {} to {}",
            certificate.subject(),
            validity.not_before,
            validity.not_after
        )
    })
}

/// Checks that the certificate `der` states no URI subtree in its name constraints, permitted or
/// excluded (`req1-iam-community.md` Credentials, 1. Create the CA): every TLS client that verifies
/// a server with `rustls-webpki`, the CLI among them, refuses each certificate with a URI SAN under
/// one (`NameConstraintViolation`), so no listener serving a credential under that CA could be
/// reached. Refused where a CA is configured, naming the DNS form to use; never stripped.
pub fn check_no_uri_subtree(der: &[u8]) -> Result<(), String> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| format!("a certificate does not read: {error}"))?;
    let constraints = certificate.name_constraints().map_err(|error| {
        format!(
            "`{}`: its name constraints do not read: {error}",
            certificate.subject()
        )
    })?;
    let names_a_uri = constraints.is_some_and(|constraints| {
        constraints
            .value
            .permitted_subtrees
            .iter()
            .chain(&constraints.value.excluded_subtrees)
            .flatten()
            .any(|subtree| matches!(subtree.base, GeneralName::URI(_)))
    });
    if names_a_uri {
        return Err(format!(
            "`{}` constrains URI names: TLS clients that verify with rustls-webpki, the CLI \
             among them, refuse every certificate with a URI SAN under it \
             (NameConstraintViolation), so no listener serving a credential could be reached; \
             limit the CA to the organisation's domain with a DNS subtree, \
             `nameConstraints=critical,permitted;DNS:<domain>`, and the identifiers it proves \
             with the identities that admit its source",
            certificate.subject()
        ));
    }
    Ok(())
}

/// The lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    permguard_core::encoding::hex(&sha2::Sha256::digest(bytes))
}

// conformance: boundary
/// The RFC 7638 thumbprint of the key of the certificate `der`, when it reads and its key is of a
/// type a thumbprint is computed for: what a DPoP proof by the same key names. Read from the end
/// entity a client's handshake presented, before its chain is verified.
pub fn key_of(der: &[u8]) -> Option<String> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    key_thumbprint(&certificate)
}

/// The certificates a CRL revokes: those of the CA that signed it, each by its serial number
/// (RFC 5280, 5.1.2.6), as an [`IssuedCertificate`] names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// The SHA-256 of the public key that signed the CRL, as [`IssuedCertificate::issuer_key`].
    pub issuer_key: String,
    /// The serials, lower-case hex, as [`IssuedCertificate::serial`].
    pub serials: std::collections::BTreeSet<String>,
}

/// The SHA-256 of the DER of the public key of `certificate`, lower-case hex: which CA it is,
/// whatever name it bears and however often its certificate is renewed.
fn public_key_sha256(certificate: &X509Certificate<'_>) -> String {
    sha256_hex(certificate.public_key().raw)
}

/// Which CA the certificate `der` is of ([`IssuedCertificate::issuer_key`] of what it signed), when
/// it reads.
pub fn ca_key(der: &[u8]) -> Option<String> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    Some(public_key_sha256(&certificate))
}

/// What the CRL `crl` revokes, in the hands of a source that holds `anchors`, and `intermediate`
/// when it says which CA below them signs it: what refuses a certificate at `/token`, marks the
/// tokens given on it and denies its key (`req1-iam-community.md` Revocation). `None` for a CRL
/// none of these signed, and for one that does not read.
pub fn listing(crl: &[u8], anchors: &[Vec<u8>], intermediate: Option<&[u8]>) -> Option<Listing> {
    let (_, list) = CertificateRevocationList::from_der(crl).ok()?;
    let issuer_key = anchors
        .iter()
        .map(Vec::as_slice)
        .chain(intermediate)
        .filter_map(|der| X509Certificate::from_der(der).ok())
        .find(|(_, ca)| signed_by(&list, ca))
        .map(|(_, ca)| public_key_sha256(&ca))?;
    Some(Listing {
        issuer_key,
        serials: list
            .iter_revoked_certificates()
            .map(|revoked| permguard_core::encoding::hex(revoked.raw_serial()))
            .collect(),
    })
}

/// Whether the CA certificate `ca` signed the CRL `crl`, which names it.
pub fn signed_crl(ca: &[u8], crl: &[u8]) -> bool {
    let (Ok((_, list)), Ok((_, ca))) = (
        CertificateRevocationList::from_der(crl),
        X509Certificate::from_der(ca),
    ) else {
        return false;
    };
    signed_by(&list, &ca)
}

/// Whether `ca` signed `list`, which names it.
fn signed_by(list: &CertificateRevocationList<'_>, ca: &X509Certificate<'_>) -> bool {
    list.issuer().as_raw() == ca.subject().as_raw()
        && list.verify_signature(ca.public_key()).is_ok()
}

/// The URI SAN a certificate names, when it names exactly one: what the Authority Plane's own
/// credential says it is.
pub fn uri_of(der: &[u8]) -> Result<String, String> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| format!("the certificate does not read: {error}"))?;
    let uris = uris(&certificate).map_err(|refusal| refusal.0)?;
    match uris.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(format!(
            "the certificate holds {} URI SANs: a credential holds exactly one, the workload's \
             identifier",
            uris.len()
        )),
    }
}

/// Which end of a connection a chain authenticates: what the end entity's extended key usage
/// must allow when it states one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Client,
    Server,
}

/// Verifies `chain`, the end entity first and the intermediates the client sent after it,
/// against `anchors`, at `now`; `crl`, when the source holds one, revokes by serial.
pub fn verify(
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    crl: Option<&[u8]>,
    now: u64,
) -> Result<Proved, Refused> {
    verify_end(End::Client, chain, anchors, Revocation::of(crl), now)?.identified()
}

// conformance: boundary
/// Verifies `chain`, a server's, as [`verify`] does a client's: its end entity's extended key
/// usage, when it states one, allows server authentication (`req1-iam-community.md` Who the
/// server is: a Peer API listener serves the space's credential with `serverAuth`).
pub fn verify_server(
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    crl: Option<&[u8]>,
    now: u64,
) -> Result<Proved, Refused> {
    verify_end(End::Server, chain, anchors, Revocation::of(crl), now)?.identified()
}

/// What an X.509-SVID's chain proved: its SPIFFE ID, and what a [`Proved`] keeps beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Svid {
    /// The end entity's one URI SAN.
    pub spiffe_id: SpiffeId,
    chain: Chained,
}

impl Svid {
    /// What the chain proved, for the identifier the SPIFFE ID's source maps it to.
    pub fn proved(&self, identifier: PermguardId) -> Proved {
        self.chain.clone().proved(identifier)
    }

    /// What the chain proved of its holder, whatever its SPIFFE ID maps to.
    pub fn proof(&self) -> Proof {
        self.chain.proof()
    }
}

// conformance: boundary
/// Verifies `chain`, an X.509-SVID the end entity first, against `roots`, the bundle of the trust
/// domain the source holds, at `now` (`req1-iam-community.md` Authority Plane and SPIFFE): the
/// path and dates as [`verify`] checks them, no CRL, the one URI SAN a SPIFFE ID of that trust
/// domain. The rules that map it to an identifier are its source's.
pub fn verify_svid(chain: &[Vec<u8>], roots: &[Vec<u8>], now: u64) -> Result<Svid, Refused> {
    svid_of(verify_end(
        End::Client,
        chain,
        roots,
        Revocation::None,
        now,
    )?)
}

// conformance: boundary
/// Verifies `chain`, a server's X.509-SVID, as [`verify_svid`] does a client's: its end entity's
/// extended key usage, when it states one, allows server authentication.
pub fn verify_svid_server(chain: &[Vec<u8>], roots: &[Vec<u8>], now: u64) -> Result<Svid, Refused> {
    svid_of(verify_end(
        End::Server,
        chain,
        roots,
        Revocation::None,
        now,
    )?)
}

fn svid_of(chain: Chained) -> Result<Svid, Refused> {
    let spiffe_id = SpiffeId::parse(chain.one_uri()?)
        .map_err(|error| refused(format!("its URI SAN is not a SPIFFE ID: {error}")))?;
    Ok(Svid { spiffe_id, chain })
}

// conformance: boundary
/// Verifies `chain`, a client's, the end entity first and the intermediates it sent after it,
/// against `anchors`, at `now`, its SAN names answered unread (`req1-iam-community.md` An external
/// PKI): what an `x509` Identity Source maps by its rules. With `crls`, every certificate of the
/// chain is checked against the CRL of the CA that issued it, a full CRL signed by that CA, fresh,
/// neither a delta nor an indirect one; a chain through a CA of which `crls` holds no CRL is
/// refused.
pub fn verify_named(
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    crls: Option<&[Vec<u8>]>,
    now: u64,
) -> Result<Named, Refused> {
    let revocation = match crls {
        None => Revocation::None,
        Some(crls) => Revocation::Chain(crls),
    };
    let chained = verify_end(End::Client, chain, anchors, revocation, now)?;
    Ok(Named {
        uris: chained.uris.clone(),
        dns: chained.dns.clone(),
        chain: chained,
    })
}

// conformance: boundary
/// Verifies `chain`, a server's, as [`verify_named`] does a client's: its end entity's extended
/// key usage, when it states one, allows server authentication; its SAN names answered unread,
/// for an `x509` Identity Source whose rules map a peer's SAN URI or DNS name (`req1-iam-community.md`
/// Who the server is).
pub fn verify_server_named(
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    crls: Option<&[Vec<u8>]>,
    now: u64,
) -> Result<Named, Refused> {
    let revocation = match crls {
        None => Revocation::None,
        Some(crls) => Revocation::Chain(crls),
    };
    let chained = verify_end(End::Server, chain, anchors, revocation, now)?;
    Ok(Named {
        uris: chained.uris.clone(),
        dns: chained.dns.clone(),
        chain: chained,
    })
}

/// What a client's chain proved with its SAN names unread: the URIs and the DNS names its end
/// entity holds, and what a [`Proved`] keeps beside them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub uris: Vec<String>,
    pub dns: Vec<String>,
    chain: Chained,
}

impl Named {
    /// What the chain proved of its holder, whatever its names map to.
    pub fn proof(&self) -> Proof {
        self.chain.proof()
    }

    /// What the chain proved, for the identifier its source maps one of its names to.
    pub fn proved(&self, identifier: PermguardId) -> Proved {
        self.chain.clone().proved(identifier)
    }
}

/// What a verified chain proves of its holder, as a token issued on it keeps it: the certificate,
/// its key, the anchor it ends at, its serial and when it ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    /// `x5t#S256`: the SHA-256 of the end entity's DER, unpadded base64url (RFC 8705).
    pub certificate: String,
    /// The RFC 7638 thumbprint of its public key, unpadded base64url.
    pub key: Option<String>,
    /// The SHA-256 of the anchor the chain ends at, lower-case hex.
    pub anchor: String,
    /// The end entity's serial number, lower-case hex.
    pub serial: String,
    /// Each certificate of the chain below the anchor, the end entity first, as a CRL names it.
    pub path: Vec<IssuedCertificate>,
    /// The end entity's `notAfter`, seconds since the epoch.
    pub not_after: u64,
}

/// How a chain's certificates are checked for revocation.
#[derive(Debug, Clone, Copy)]
enum Revocation<'a> {
    /// Not checked: a bundle drops a root, never lists certificates.
    None,
    /// The end entity against one CRL, signed by the anchor the chain ends at.
    Anchor(&'a [u8]),
    /// Every certificate of the chain against the CRL of the CA that issued it, among these.
    Chain(&'a [Vec<u8>]),
}

impl<'a> Revocation<'a> {
    fn of(crl: Option<&'a [u8]>) -> Self {
        crl.map_or(Self::None, Self::Anchor)
    }
}

/// A chain verified up to its anchor, its one URI SAN not yet read as anything.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Chained {
    uris: Vec<String>,
    dns: Vec<String>,
    certificate: String,
    key: Option<String>,
    anchor: String,
    serial: String,
    path: Vec<IssuedCertificate>,
    not_after: u64,
}

impl Chained {
    fn proof(&self) -> Proof {
        Proof {
            certificate: self.certificate.clone(),
            key: self.key.clone(),
            anchor: self.anchor.clone(),
            serial: self.serial.clone(),
            path: self.path.clone(),
            not_after: self.not_after,
        }
    }

    fn proved(self, identifier: PermguardId) -> Proved {
        Proved {
            identifier,
            certificate: self.certificate,
            key: self.key,
            anchor: self.anchor,
            serial: self.serial,
            not_after: self.not_after,
        }
    }

    /// Its one URI SAN: a credential that names a workload by URI holds exactly one.
    fn one_uri(&self) -> Result<&str, Refused> {
        match self.uris.as_slice() {
            [uri] => Ok(uri),
            uris => Err(refused(format!(
                "{} URI SANs: a credential holds exactly one",
                uris.len()
            ))),
        }
    }

    /// What it proved, its one URI SAN an identifier.
    fn identified(self) -> Result<Proved, Refused> {
        let identifier = PermguardId::parse(self.one_uri()?)
            .map_err(|error| refused(format!("its URI SAN is not an identifier: {error}")))?;
        Ok(self.proved(identifier))
    }
}

fn verify_end(
    end: End,
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    revocation: Revocation<'_>,
    now: u64,
) -> Result<Chained, Refused> {
    let (leaf_der, rest) = chain
        .split_first()
        .ok_or_else(|| refused("no certificate"))?;
    let leaf = parse_issued(leaf_der)?;
    within_dates(&leaf, now)?;
    known_critical(&leaf)?;
    if is_ca(&leaf) {
        return Err(refused("the end entity is a CA"));
    }
    if let Some(usage) = leaf
        .key_usage()
        .map_err(|error| refused(format!("its key usage does not read: {error}")))?
        && !usage.value.digital_signature()
    {
        return Err(refused("its key usage does not allow a signature"));
    }
    if let Some(usage) = leaf
        .extended_key_usage()
        .map_err(|error| refused(format!("its extended key usage does not read: {error}")))?
    {
        let allowed = usage.value.any
            || match end {
                End::Client => usage.value.client_auth,
                End::Server => usage.value.server_auth,
            };
        if !allowed {
            return Err(refused(match end {
                End::Client => "its extended key usage does not allow client authentication",
                End::Server => "its extended key usage does not allow server authentication",
            }));
        }
    }
    let uris = uris(&leaf)?;
    let dns = dns_names(&leaf)?;
    let intermediates = rest
        .iter()
        .map(|der| parse_issued(der))
        .collect::<Result<Vec<_>, _>>()?;
    let anchors = anchors
        .iter()
        .map(|der| parse(der).map(|certificate| (der, certificate)))
        .collect::<Result<Vec<_>, _>>()?;

    // The path, from the end entity up: every certificate below a CA in it is subject to that
    // CA's constraints.
    let mut below: Vec<&X509Certificate<'_>> = vec![&leaf];
    let mut path = Vec::new();
    let issued =
        |certificate: &X509Certificate<'_>, issuer: &X509Certificate<'_>| IssuedCertificate {
            issuer_key: public_key_sha256(issuer),
            serial: permguard_core::encoding::hex(certificate.raw_serial()),
        };
    let mut current = &leaf;
    for depth in 0..=MAX_INTERMEDIATES {
        if let Some((anchor_der, anchor)) = anchors.iter().find(|(_, anchor)| {
            anchor.subject().as_raw() == current.issuer().as_raw()
                && current.verify_signature(Some(anchor.public_key())).is_ok()
        }) {
            issuer_holds(anchor, depth, &below, now)?;
            match revocation {
                Revocation::None => {}
                Revocation::Anchor(crl) => not_revoked(crl, anchor, &leaf, now)?,
                Revocation::Chain(crls) => issuer_not_revoked(crls, anchor, current, now)?,
            }
            path.push(issued(current, anchor));
            return Ok(Chained {
                uris,
                dns,
                certificate: URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(leaf_der)),
                key: key_thumbprint(&leaf),
                anchor: sha256_hex(anchor_der),
                serial: permguard_core::encoding::hex(leaf.raw_serial()),
                path,
                not_after: u64::try_from(leaf.validity().not_after.timestamp()).unwrap_or(0),
            });
        }
        let Some(issuer) = intermediates.iter().find(|issuer| {
            issuer.subject().as_raw() == current.issuer().as_raw()
                && current.verify_signature(Some(issuer.public_key())).is_ok()
        }) else {
            return Err(refused("it chains to no anchor of the source"));
        };
        issuer_holds(issuer, depth, &below, now)?;
        if let Revocation::Chain(crls) = revocation {
            issuer_not_revoked(crls, issuer, current, now)?;
        }
        path.push(issued(current, issuer));
        below.push(issuer);
        current = issuer;
    }
    Err(refused("more intermediates than a chain may hold"))
}

/// The most octets a certificate's serial number takes: the 20 that RFC 5280 (4.1.2.2) allows, and
/// the sign octet of a CA that draws 20 random ones.
pub const MAX_SERIAL_BYTES: usize = 21;

/// A certificate of a chain, below its anchor: a CRL names it by its serial number, compared octet
/// by octet, so one not in its shortest form is refused, and one past [`MAX_SERIAL_BYTES`].
fn parse_issued(der: &[u8]) -> Result<X509Certificate<'_>, Refused> {
    let certificate = parse(der)?;
    if !is_shortest(certificate.raw_serial()) {
        return Err(refused(
            "the serial number of a certificate is not in its shortest form",
        ));
    }
    if certificate.raw_serial().len() > MAX_SERIAL_BYTES {
        return Err(refused(format!(
            "the serial number of a certificate takes {} octets, past {MAX_SERIAL_BYTES}",
            certificate.raw_serial().len()
        )));
    }
    Ok(certificate)
}

/// Whether `integer`, the octets of a DER INTEGER, is written in the one form DER allows: no first
/// octet that says nothing but the sign the next one says already (X.690, 8.3.2).
fn is_shortest(integer: &[u8]) -> bool {
    match integer {
        [] => false,
        [0x00, next, ..] => *next >= 0x80,
        [0xff, next, ..] => *next < 0x80,
        _ => true,
    }
}

fn parse(der: &[u8]) -> Result<X509Certificate<'_>, Refused> {
    X509Certificate::from_der(der)
        .map(|(_, certificate)| certificate)
        .map_err(|error| refused(format!("a certificate does not read: {error}")))
}

/// The constraint `base` states for a name of the URI form when `uri`, of the DNS form otherwise.
fn constraint_of<'a>(base: &'a GeneralName<'_>, uri: bool) -> Option<&'a str> {
    match base {
        GeneralName::URI(constraint) if uri => Some(constraint),
        GeneralName::DNSName(constraint) if !uri => Some(constraint),
        _ => None,
    }
}

/// What an issuer in the path must be: a CA, within its dates, allowing `depth` intermediates
/// below it, its name constraints holding for every certificate below it.
fn issuer_holds(
    issuer: &X509Certificate<'_>,
    depth: usize,
    below: &[&X509Certificate<'_>],
    now: u64,
) -> Result<(), Refused> {
    within_dates(issuer, now)?;
    known_critical(issuer)?;
    let constraints = issuer
        .basic_constraints()
        .map_err(|error| {
            refused(format!(
                "an issuer's basic constraints do not read: {error}"
            ))
        })?
        .filter(|constraints| constraints.value.ca)
        .ok_or_else(|| refused("an issuer is not a CA"))?;
    if let Some(limit) = constraints.value.path_len_constraint
        && depth > limit as usize
    {
        return Err(refused("an issuer's path length is exceeded"));
    }
    if let Some(usage) = issuer
        .key_usage()
        .map_err(|error| refused(format!("an issuer's key usage does not read: {error}")))?
        && !usage.value.key_cert_sign()
    {
        return Err(refused(
            "an issuer's key usage does not allow signing certificates",
        ));
    }
    if let Some(constraints) = issuer
        .name_constraints()
        .map_err(|error| refused(format!("an issuer's name constraints do not read: {error}")))?
    {
        let permitted = constraints
            .value
            .permitted_subtrees
            .as_deref()
            .unwrap_or(&[]);
        let excluded = constraints
            .value
            .excluded_subtrees
            .as_deref()
            .unwrap_or(&[]);
        for subtree in permitted.iter().chain(excluded) {
            if !matches!(subtree.base, GeneralName::URI(_) | GeneralName::DNSName(_)) {
                return Err(refused(
                    "an issuer constrains a name form this verifier does not read",
                ));
            }
        }
        for certificate in below {
            for name in names(certificate)? {
                let (form_uri, host) = match &name {
                    Name::Uri(host) => (true, host.as_str()),
                    Name::Dns(host) => (false, host.as_str()),
                };
                if excluded
                    .iter()
                    .filter_map(|subtree| constraint_of(&subtree.base, form_uri))
                    .any(|constraint| host_within(host, constraint, form_uri))
                {
                    return Err(refused("a name is in an excluded subtree"));
                }
                let mut constraining = permitted
                    .iter()
                    .filter_map(|subtree| constraint_of(&subtree.base, form_uri))
                    .peekable();
                if constraining.peek().is_some()
                    && !constraining.any(|constraint| host_within(host, constraint, form_uri))
                {
                    return Err(refused("a name is outside the permitted subtrees"));
                }
            }
        }
    }
    Ok(())
}

/// RFC 5280 4.2.1.10: a URI constraint names a host, or with a leading `.` every host below it
/// and not the host itself; a DNS constraint names the host and every host below it.
fn host_within(host: &str, constraint: &str, uri: bool) -> bool {
    let host = host.to_ascii_lowercase();
    let constraint = constraint.to_ascii_lowercase();
    if constraint.is_empty() {
        return true;
    }
    match constraint.strip_prefix('.') {
        Some(below) => host.ends_with(&format!(".{below}")),
        None if uri => host == constraint,
        None => host == constraint || host.ends_with(&format!(".{constraint}")),
    }
}

enum Name {
    /// The host of a URI SAN.
    Uri(String),
    Dns(String),
}

fn san_names<'a>(
    certificate: &'a X509Certificate<'_>,
) -> Result<Vec<&'a GeneralName<'a>>, Refused> {
    Ok(certificate
        .subject_alternative_name()
        .map_err(|error| {
            refused(format!(
                "the subject alternative names do not read: {error}"
            ))
        })?
        .map(|extension| extension.value.general_names.iter().collect())
        .unwrap_or_default())
}

fn uris(certificate: &X509Certificate<'_>) -> Result<Vec<String>, Refused> {
    Ok(san_names(certificate)?
        .into_iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some((*uri).to_owned()),
            _ => None,
        })
        .collect())
}

fn dns_names(certificate: &X509Certificate<'_>) -> Result<Vec<String>, Refused> {
    Ok(san_names(certificate)?
        .into_iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some((*dns).to_owned()),
            _ => None,
        })
        .collect())
}

fn names(certificate: &X509Certificate<'_>) -> Result<Vec<Name>, Refused> {
    san_names(certificate)?
        .into_iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(uri_host(uri).map(Name::Uri)),
            GeneralName::DNSName(dns) => Some(Ok(Name::Dns((*dns).to_owned()))),
            _ => None,
        })
        .collect()
}

/// The host of `uri`, `scheme://host[:port]/…`: what a URI name constraint is compared with.
fn uri_host(uri: &str) -> Result<String, Refused> {
    let (_, rest) = uri
        .split_once("://")
        .ok_or_else(|| refused("a URI SAN without an authority"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = host.split(':').next().unwrap_or_default();
    if host.is_empty() {
        return Err(refused("a URI SAN without a host"));
    }
    Ok(host.to_owned())
}

fn within_dates(certificate: &X509Certificate<'_>, now: u64) -> Result<(), Refused> {
    let now = i64::try_from(now).unwrap_or(i64::MAX);
    let validity = certificate.validity();
    if now < validity.not_before.timestamp() || now > validity.not_after.timestamp() {
        return Err(refused("a certificate is outside its validity"));
    }
    Ok(())
}

fn is_ca(certificate: &X509Certificate<'_>) -> bool {
    certificate
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|constraints| constraints.value.ca)
}

/// Refuses a certificate with a critical extension the verifier does not read.
fn known_critical(certificate: &X509Certificate<'_>) -> Result<(), Refused> {
    for extension in certificate.extensions() {
        if extension.critical
            && matches!(
                extension.parsed_extension(),
                ParsedExtension::UnsupportedExtension { .. } | ParsedExtension::ParseError { .. }
            )
        {
            return Err(refused(format!(
                "a critical extension this verifier does not read: {}",
                extension.oid
            )));
        }
    }
    Ok(())
}

/// The OID of a delta CRL's indicator (RFC 5280, 5.2.4).
const DELTA_CRL_INDICATOR: &str = "2.5.29.27";
/// The OID of a CRL entry's certificate issuer, which only an indirect CRL names (RFC 5280, 5.3.3).
const CERTIFICATE_ISSUER: &str = "2.5.29.29";

/// Whether `list` is a delta CRL, or an indirect one, which names certificates of other issuers.
fn delta_or_indirect(list: &CertificateRevocationList<'_>) -> bool {
    list.extensions().iter().any(|extension| {
        extension.oid.to_id_string() == DELTA_CRL_INDICATOR
            || matches!(
                extension.parsed_extension(),
                ParsedExtension::IssuingDistributionPoint(point) if point.indirect_crl
            )
    }) || list.iter_revoked_certificates().any(|revoked| {
        revoked
            .extensions()
            .iter()
            .any(|extension| extension.oid.to_id_string() == CERTIFICATE_ISSUER)
    })
}

// conformance: boundary
/// Checks the CRL `der` as an `x509` Identity Source holds it (`req1-iam-community.md` An external
/// PKI, The CRLs): it reads, it is a full CRL of its one issuer, neither a delta nor an
/// indirect one, and it lists each serial number in its shortest form, as certificates are
/// compared with it.
pub fn check_full_crl(der: &[u8]) -> Result<(), String> {
    let (_, list) = CertificateRevocationList::from_der(der)
        .map_err(|error| format!("the CRL does not read: {error}"))?;
    if delta_or_indirect(&list) {
        return Err(
            "a delta or an indirect CRL: a source reads the full CRL of each CA".to_owned(),
        );
    }
    if !list
        .iter_revoked_certificates()
        .all(|revoked| is_shortest(revoked.raw_serial()))
    {
        return Err(
            "the CRL lists a serial number that is not in its shortest form: no certificate would \
             be found by it"
                .to_owned(),
        );
    }
    Ok(())
}

// conformance: boundary
/// Checks that `chain`, CA certificates, each signed by the next and the last by one of
/// `anchors`, through at most four, chains to an anchor of an Identity Source: the intermediate
/// whose CRL the source verifies when it reads it (`req1-iam-community.md` An external PKI, The
/// CRLs).
pub fn check_issuer_chain(chain: &[Vec<u8>], anchors: &[Vec<u8>]) -> Result<(), String> {
    if chain.is_empty() || chain.len() > MAX_INTERMEDIATES {
        return Err(format!(
            "a CRL's issuer is 1 to {MAX_INTERMEDIATES} CA certificates, the issuing CA first"
        ));
    }
    fn parsed(der: &[u8]) -> Result<X509Certificate<'_>, String> {
        X509Certificate::from_der(der)
            .map(|(_, certificate)| certificate)
            .map_err(|error| format!("a CRL's issuer does not read: {error}"))
    }
    let chain = chain
        .iter()
        .map(|der| parsed(der))
        .collect::<Result<Vec<_>, _>>()?;
    let anchors = anchors
        .iter()
        .map(|der| parsed(der))
        .collect::<Result<Vec<_>, _>>()?;
    let signs = |issuer: &X509Certificate<'_>, below: &X509Certificate<'_>| {
        issuer.subject().as_raw() == below.issuer().as_raw()
            && below.verify_signature(Some(issuer.public_key())).is_ok()
    };
    for (at, certificate) in chain.iter().enumerate() {
        if !is_ca(certificate) {
            return Err(format!(
                "`{}`, in a CRL's issuer, is not a CA certificate",
                certificate.subject()
            ));
        }
        let signed = match chain.get(at + 1) {
            Some(above) => signs(above, certificate),
            None => anchors.iter().any(|anchor| signs(anchor, certificate)),
        };
        if !signed {
            return Err(format!(
                "`{}`, in a CRL's issuer, chains to no anchor of the source",
                certificate.subject()
            ));
        }
    }
    Ok(())
}

/// The subject and the issuer of the certificate `der`, each its name's raw DER: what [`chained`]
/// compares first, so many certificates are paired by name before a signature is verified. `None`
/// for one that does not read.
pub fn subject_and_issuer(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    Some((
        certificate.subject().as_raw().to_vec(),
        certificate.issuer().as_raw().to_vec(),
    ))
}

/// Whether a CA certificate of `one` issued a certificate of `other`, or one of `other` a
/// certificate of `one`, each DER: what two Identity Sources share when one is anchored at a CA and
/// the other at a CA it issued, a certificate under the lower verifying under both
/// (`req1-iam-community.md` Register the CA as an Identity Source, One CA, one source). One issued
/// another when its issuer is the other's subject, its authority key identifier the other's
/// subject key identifier when both state one, and its signature verifies by the other's key. A
/// certificate that does not read issues nothing, and is issued by nothing.
pub fn chained(one: &[Vec<u8>], other: &[Vec<u8>]) -> bool {
    fn read(der: &[Vec<u8>]) -> Vec<(&[u8], X509Certificate<'_>)> {
        der.iter()
            .filter_map(|der| {
                X509Certificate::from_der(der)
                    .ok()
                    .map(|(_, certificate)| (der.as_slice(), certificate))
            })
            .collect()
    }
    fn key_identifiers<'a>(
        certificate: &'a X509Certificate<'_>,
    ) -> (Option<&'a [u8]>, Option<&'a [u8]>) {
        let mut subject = None;
        let mut authority = None;
        for extension in certificate.extensions() {
            match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => subject = Some(id.0),
                ParsedExtension::AuthorityKeyIdentifier(id) => {
                    authority = id.key_identifier.as_ref().map(|id| id.0);
                }
                _ => {}
            }
        }
        (subject, authority)
    }
    fn issued(issuer: &X509Certificate<'_>, below: &X509Certificate<'_>) -> bool {
        let named = issuer.subject().as_raw() == below.issuer().as_raw();
        let identified = match (key_identifiers(issuer).0, key_identifiers(below).1) {
            (Some(subject), Some(authority)) => subject == authority,
            _ => true,
        };
        named && identified && below.verify_signature(Some(issuer.public_key())).is_ok()
    }
    let (one, other) = (read(one), read(other));
    one.iter().any(|(a_der, a)| {
        other
            .iter()
            .any(|(b_der, b)| a_der != b_der && (issued(a, b) || issued(b, a)))
    })
}

/// Checks `subject`, a certificate of a chain, against the CRL of `issuer`, the CA that signed it,
/// among `crls`: the one whose issuer is that CA and whose signature its key verifies, a full and
/// direct CRL, its `nextUpdate` not passed, the serial not in it.
fn issuer_not_revoked(
    crls: &[Vec<u8>],
    issuer: &X509Certificate<'_>,
    subject: &X509Certificate<'_>,
    now: u64,
) -> Result<(), Refused> {
    let list = crls
        .iter()
        .filter_map(|der| CertificateRevocationList::from_der(der).ok())
        .map(|(_, list)| list)
        .find(|list| {
            list.issuer().as_raw() == issuer.subject().as_raw()
                && list.verify_signature(issuer.public_key()).is_ok()
        })
        .ok_or_else(|| {
            refused(format!(
                "no CRL of the CA `{}` is held: a chain through it is refused",
                issuer.subject()
            ))
        })?;
    if delta_or_indirect(&list) {
        return Err(refused(format!(
            "the CRL of `{}` is a delta or an indirect CRL: only a full CRL of the CA is read",
            issuer.subject()
        )));
    }
    let fresh = list
        .next_update()
        .is_some_and(|next| i64::try_from(now).unwrap_or(i64::MAX) < next.timestamp());
    if !fresh {
        return Err(refused(format!(
            "the CRL of `{}` is past its nextUpdate",
            issuer.subject()
        )));
    }
    if list
        .iter_revoked_certificates()
        .any(|revoked| revoked.raw_serial() == subject.raw_serial())
    {
        return Err(refused(format!(
            "a certificate of the chain is revoked by the CRL of `{}`",
            issuer.subject()
        )));
    }
    Ok(())
}

fn not_revoked(
    crl: &[u8],
    anchor: &X509Certificate<'_>,
    leaf: &X509Certificate<'_>,
    now: u64,
) -> Result<(), Refused> {
    let (_, list) = CertificateRevocationList::from_der(crl)
        .map_err(|error| refused(format!("the source's CRL does not read: {error}")))?;
    list.verify_signature(anchor.public_key())
        .map_err(|_| refused("the source's CRL is not signed by the anchor the chain ends at"))?;
    let fresh = list
        .next_update()
        .is_some_and(|next| i64::try_from(now).unwrap_or(i64::MAX) < next.timestamp());
    if !fresh {
        return Err(refused("the source's CRL is past its nextUpdate"));
    }
    if list
        .iter_revoked_certificates()
        .any(|revoked| revoked.raw_serial() == leaf.raw_serial())
    {
        return Err(refused("the certificate is revoked by the source's CRL"));
    }
    Ok(())
}

// conformance: boundary
/// The public key of the certificate `der` as a JWK of its required members alone (RFC 7638):
/// P-256, P-384, Ed25519 and RSA; `None` for a certificate that does not read, or a key of
/// another type. What a coordinator reports of a key a call proved by its certificate.
pub fn key_jwk(der: &[u8]) -> Option<serde_json::Value> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    serde_json::from_str(&jwk_members(&certificate)?.canonical()).ok()
}

/// The RFC 7638 thumbprint of `certificate`'s public key: P-256, P-384, Ed25519 and RSA.
fn key_thumbprint(certificate: &X509Certificate<'_>) -> Option<String> {
    jwk_members(certificate).map(|members| members.thumbprint())
}

/// The required members of `certificate`'s public key as a JWK.
fn jwk_members(certificate: &X509Certificate<'_>) -> Option<JwkMembers> {
    let spki = certificate.public_key();
    let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    if spki.algorithm.algorithm.to_id_string() == ED25519 {
        Some(JwkMembers::Okp {
            crv: "Ed25519".to_owned(),
            x: encode(&spki.subject_public_key.data),
        })
    } else {
        match spki.parsed().ok()? {
            PublicKey::EC(point) => {
                let curve = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|parameters| parameters.as_oid().ok())?
                    .to_id_string();
                let (name, size) = match curve.as_str() {
                    P256 => ("P-256", 32),
                    P384 => ("P-384", 48),
                    _ => return None,
                };
                let data = point.data();
                if data.len() != 1 + 2 * size || data[0] != 4 {
                    return None;
                }
                Some(JwkMembers::Ec {
                    crv: name.to_owned(),
                    x: encode(&data[1..=size]),
                    y: encode(&data[1 + size..]),
                })
            }
            PublicKey::RSA(rsa) => {
                let trim = |bytes: &[u8]| {
                    let start = bytes
                        .iter()
                        .position(|byte| *byte != 0)
                        .unwrap_or(bytes.len());
                    bytes[start..].to_vec()
                };
                Some(JwkMembers::Rsa {
                    e: encode(&trim(rsa.exponent)),
                    n: encode(&trim(rsa.modulus)),
                })
            }
            _ => None,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    //! Certificates made for the tests: a CA, and credentials it signs.
    #![allow(clippy::expect_used)]

    /// `pem` with `\n` line ends on every system: `rcgen` writes `\r\n` on Windows, and the product
    /// keeps PEM with `\n`, so a test comparing the two would read differently there.
    fn unix_lines(pem: &str) -> String {
        pem.replace("\r\n", "\n")
    }

    /// A CA, its key and its certificate.
    pub struct Ca {
        pub key: rcgen::KeyPair,
        pub certificate: rcgen::Certificate,
        pub params: rcgen::CertificateParams,
    }

    impl Ca {
        /// A CA named `name`, constrained to the DNS subtree `permitted` when given: the domain's
        /// CA of `req1-iam-community.md` Credentials, 1. Create the CA.
        pub fn new(name: &str, permitted: Option<&str>) -> Self {
            let mut params = Self::params(name);
            if let Some(host) = permitted {
                params.name_constraints = Some(rcgen::NameConstraints {
                    permitted_subtrees: vec![rcgen::GeneralSubtree::DnsName(host.to_owned())],
                    excluded_subtrees: Vec::new(),
                });
            }
            Self::signed(params)
        }

        /// A CA named `name`, constrained to the URI subtree `host`, critical, as
        /// `nameConstraints=critical,permitted;URI:<host>` writes it: what rcgen cannot state, so
        /// the extension is written whole.
        pub fn uri_constrained(name: &str, host: &str) -> Self {
            // DER, every length below 128: NameConstraints { permittedSubtrees [0] {
            // GeneralSubtree { uniformResourceIdentifier [6] host } } }.
            let tlv = |tag: u8, content: &[u8]| -> Vec<u8> {
                let length = u8::try_from(content.len()).expect("a short value");
                assert!(length < 0x80, "a short value");
                [&[tag, length][..], content].concat()
            };
            let constraints = tlv(0x30, &tlv(0xa0, &tlv(0x30, &tlv(0x86, host.as_bytes()))));
            let mut extension =
                rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 30], constraints);
            extension.set_criticality(true);
            let mut params = Self::params(name);
            params.custom_extensions.push(extension);
            Self::signed(params)
        }

        /// A CA named `name` valid in 2000 only, so expired now; what it signs keeps rcgen's
        /// default validity.
        pub fn expired(name: &str) -> Self {
            let mut params = Self::params(name);
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2000, 12, 31);
            Self::signed(params)
        }

        /// A root that issues through intermediates: its path length unconstrained.
        pub fn root(name: &str) -> Self {
            let mut params = Self::params(name);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            Self::signed(params)
        }

        /// An issuing CA below this one, which signs workload certificates and none of its own.
        pub fn intermediate(&self, name: &str) -> Self {
            let params = Self::params(name);
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let certificate = params.signed_by(&key, &issuer).expect("an intermediate");
            Self {
                key,
                certificate,
                params,
            }
        }

        /// A client certificate that names the workload by `dns` names alone, as an external PKI
        /// does.
        pub fn issue_dns(&self, dns: &[&str]) -> (Vec<u8>, rcgen::KeyPair) {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            let certificate = self.certify_names(
                &[],
                dns,
                &[rcgen::ExtendedKeyUsagePurpose::ClientAuth],
                &key,
            );
            (certificate, key)
        }

        fn params(name: &str) -> rcgen::CertificateParams {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            params
        }

        fn signed(params: rcgen::CertificateParams) -> Self {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            let certificate = params.self_signed(&key).expect("a CA");
            Self {
                key,
                certificate,
                params,
            }
        }

        /// This CA renewed: a new certificate of the same name and the same key.
        pub fn renewed(&self) -> Self {
            let key = rcgen::KeyPair::try_from(self.key.serialize_der()).expect("its key");
            let mut params = self.params.clone();
            params.not_after = rcgen::date_time_ymd(4095, 1, 1);
            let certificate = params.self_signed(&key).expect("a CA");
            assert_ne!(certificate.der(), self.certificate.der());
            Self {
                key,
                certificate,
                params,
            }
        }

        /// `signed`, a certificate or a CRL of this CA, with the `octets` it holds once replaced by
        /// as many others, and signed again: what an encoder that is not this one would write.
        pub fn rewritten(&self, signed: &[u8], octets: &[u8], others: &[u8]) -> Vec<u8> {
            use rcgen::SigningKey as _;
            use x509_parser::asn1_rs::{FromDer as _, Sequence, ToDer as _};
            assert_eq!(octets.len(), others.len(), "no length changes");
            let (_, outer) = Sequence::from_der(signed).expect("DER");
            let (rest, body) = Sequence::from_der(&outer.content).expect("what is signed");
            let (signature, _) = Sequence::from_der(rest).expect("the algorithm");
            let algorithm = &rest[..rest.len() - signature.len()];
            let body = body.to_der_vec().expect("DER");
            let at: Vec<usize> = (0..body.len())
                .filter(|at| body[*at..].starts_with(octets))
                .collect();
            let [at] = at[..] else {
                panic!("{} places hold {octets:?}", at.len());
            };
            let mut body = body;
            body[at..at + others.len()].copy_from_slice(others);
            let signature =
                x509_parser::asn1_rs::BitString::new(0, &self.key.sign(&body).expect("signed"))
                    .to_der_vec()
                    .expect("DER");
            Sequence::new([&body, algorithm, &signature].concat().into())
                .to_der_vec()
                .expect("DER")
        }

        pub fn pem(&self) -> String {
            unix_lines(&self.certificate.pem())
        }

        pub fn der(&self) -> Vec<u8> {
            self.certificate.der().to_vec()
        }

        /// A CRL of this CA revoking `revoked`, each a certificate it signed, as DER, in PEM.
        pub fn crl_pem(&self, revoked: &[&[u8]]) -> String {
            self.crl_pem_until(revoked, 9999)
        }

        /// A CRL of this CA listing `count` serials of its own making, in PEM: one as large as a
        /// test needs.
        pub fn crl_pem_listing(&self, count: u64) -> String {
            let params = rcgen::CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(2020, 1, 1),
                next_update: rcgen::date_time_ymd(9999, 1, 1),
                crl_number: rcgen::SerialNumber::from(1_u64),
                issuing_distribution_point: None,
                revoked_certs: (1..=count)
                    .map(|serial| rcgen::RevokedCertParams {
                        serial_number: rcgen::SerialNumber::from(serial),
                        revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                        reason_code: None,
                        invalidity_date: None,
                    })
                    .collect(),
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            };
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let crl = params.signed_by(&issuer).expect("signed");
            unix_lines(&crl.pem().expect("PEM"))
        }

        /// [`Ca::crl_pem`], its `nextUpdate` the first day of `year`.
        pub fn crl_pem_until(&self, revoked: &[&[u8]], year: i32) -> String {
            self.crl_pem_between(revoked, 2020, year)
        }

        /// [`Ca::crl_pem`], issued the first day of `issued` and its `nextUpdate` the first day of
        /// `next`.
        pub fn crl_pem_between(&self, revoked: &[&[u8]], issued: i32, next: i32) -> String {
            use x509_parser::prelude::FromDer as _;
            let revoked_certs = revoked
                .iter()
                .map(|der| {
                    let (_, certificate) = x509_parser::certificate::X509Certificate::from_der(der)
                        .expect("a certificate");
                    rcgen::RevokedCertParams {
                        serial_number: rcgen::SerialNumber::from_slice(certificate.raw_serial()),
                        revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                        reason_code: None,
                        invalidity_date: None,
                    }
                })
                .collect();
            let params = rcgen::CertificateRevocationListParams {
                this_update: rcgen::date_time_ymd(issued, 1, 1),
                next_update: rcgen::date_time_ymd(next, 1, 1),
                crl_number: rcgen::SerialNumber::from(1_u64),
                issuing_distribution_point: None,
                revoked_certs,
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            };
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let crl = params.signed_by(&issuer).expect("signed");
            unix_lines(&crl.pem().expect("PEM"))
        }

        /// A credential for `uri`, signed by this CA, for client authentication.
        pub fn issue(&self, uri: &str) -> (Vec<u8>, rcgen::KeyPair) {
            self.issue_for(uri, &[], &[rcgen::ExtendedKeyUsagePurpose::ClientAuth])
        }

        /// A credential for `uri` of `key`, signed by this CA, for client authentication: a new
        /// certificate for a key.
        pub fn issue_key(&self, uri: &str, key: &rcgen::KeyPair) -> Vec<u8> {
            self.certify(uri, &[], &[rcgen::ExtendedKeyUsagePurpose::ClientAuth], key)
        }

        /// A credential a server shows: `uri` and the DNS names `dns`, for client and server
        /// authentication, as a space that serves with it holds.
        /// A server's certificate holding only DNS names, as an external PKI issues it.
        pub fn issue_server_dns(&self, dns: &[&str]) -> (Vec<u8>, rcgen::KeyPair) {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            let certificate = self.certify_names(
                &[],
                dns,
                &[rcgen::ExtendedKeyUsagePurpose::ServerAuth],
                &key,
            );
            (certificate, key)
        }
        /// A credential an external PKI issues a workload, named by its own names alone, the URIs
        /// `uris` and the DNS names `dns`, for client and server authentication, as a space that
        /// serves with it holds.
        pub fn issue_named(&self, uris: &[&str], dns: &[&str]) -> (Vec<u8>, rcgen::KeyPair) {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            let certificate = self.certify_names(
                uris,
                dns,
                &[
                    rcgen::ExtendedKeyUsagePurpose::ClientAuth,
                    rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                ],
                &key,
            );
            (certificate, key)
        }

        pub fn issue_server(&self, uri: &str, dns: &[&str]) -> (Vec<u8>, rcgen::KeyPair) {
            self.issue_for(
                uri,
                dns,
                &[
                    rcgen::ExtendedKeyUsagePurpose::ClientAuth,
                    rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                ],
            )
        }

        /// A credential for `uri` and `dns` of a new key, signed by this CA, its extended key
        /// usage `usage`.
        pub fn issue_for(
            &self,
            uri: &str,
            dns: &[&str],
            usage: &[rcgen::ExtendedKeyUsagePurpose],
        ) -> (Vec<u8>, rcgen::KeyPair) {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            (self.certify(uri, dns, usage, &key), key)
        }

        /// A certificate for `uri` and `dns` of `key`, signed by this CA, its extended key usage
        /// `usage`.
        fn certify(
            &self,
            uri: &str,
            dns: &[&str],
            usage: &[rcgen::ExtendedKeyUsagePurpose],
            key: &rcgen::KeyPair,
        ) -> Vec<u8> {
            self.certify_names(&[uri], dns, usage, key)
        }

        /// A credential for `uri`, signed by this CA, for client authentication, its serial
        /// number the big-endian `serial`.
        pub fn issue_serial(&self, uri: &str, serial: &[u8]) -> (Vec<u8>, rcgen::KeyPair) {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            let certificate = self.certify_serial(
                &[uri],
                &[],
                &[rcgen::ExtendedKeyUsagePurpose::ClientAuth],
                &key,
                Some(rcgen::SerialNumber::from_slice(serial)),
            );
            (certificate, key)
        }

        fn certify_names(
            &self,
            uris: &[&str],
            dns: &[&str],
            usage: &[rcgen::ExtendedKeyUsagePurpose],
            key: &rcgen::KeyPair,
        ) -> Vec<u8> {
            self.certify_serial(uris, dns, usage, key, None)
        }

        fn certify_serial(
            &self,
            uris: &[&str],
            dns: &[&str],
            usage: &[rcgen::ExtendedKeyUsagePurpose],
            key: &rcgen::KeyPair,
            serial: Option<rcgen::SerialNumber>,
        ) -> Vec<u8> {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
            params.serial_number = serial;
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "workload");
            params.subject_alt_names = uris
                .iter()
                .map(|uri| {
                    rcgen::SanType::URI(rcgen::string::Ia5String::try_from(*uri).expect("a URI"))
                })
                .chain(dns.iter().map(|name| {
                    rcgen::SanType::DnsName(
                        rcgen::string::Ia5String::try_from(*name).expect("a name"),
                    )
                }))
                .collect();
            params.extended_key_usages = usage.to_vec();
            params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let certificate = params.signed_by(key, &issuer).expect("signed");
            certificate.der().to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::testing::Ca;
    use super::*;

    fn now() -> u64 {
        permguard_core::time::unix_now()
    }

    const DP: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";

    #[test]
    fn a_chain_to_an_anchor_proves_its_one_uri_san() {
        let ca = Ca::new("acme CA", None);
        let (leaf, _) = ca.issue(DP);
        let proved = verify(std::slice::from_ref(&leaf), &[ca.der()], None, now()).expect("proved");
        assert_eq!(proved.identifier.to_string(), DP);
        assert_eq!(
            proved.certificate,
            URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&leaf))
        );
        assert_eq!(proved.anchor, sha256_hex(&ca.der()));
        assert!(proved.key.is_some(), "a P-256 key has a thumbprint");
        assert!(proved.not_after > now());
    }

    /// A server's chain proves its identifier as a client's does, and its extended key usage
    /// allows server authentication: a client-only credential serves nobody.
    #[test]
    fn a_server_s_chain_allows_server_authentication() {
        let ca = Ca::new("acme CA", None);
        let (server, _) = ca.issue_server(DP, &["dp-01.billing.acme.internal"]);
        let proved =
            verify_server(std::slice::from_ref(&server), &[ca.der()], None, now()).expect("proved");
        assert_eq!(proved.identifier.to_string(), DP);
        let (client_only, _) = ca.issue(DP);
        assert_eq!(
            verify_server(&[client_only], &[ca.der()], None, now()),
            Err(Refused(
                "its extended key usage does not allow server authentication".to_owned()
            ))
        );
    }

    /// `req1-iam-community.md` An external PKI (The chain, The CRLs): a certificate named by DNS
    /// alone chains to the offline root through the issuing CA it sends, its names answered
    /// unread; with CRLs, every certificate of the chain is checked against its issuer's, a chain
    /// through a CA whose CRL is not held is refused, and a CRL past its `nextUpdate` closes the
    /// chain through the CA that signed it.
    #[test]
    fn an_external_pkis_chain_is_checked_against_the_crl_of_each_of_its_cas() {
        let root = Ca::root("corp root");
        let issuing = root.intermediate("corp issuing 1");
        let (leaf, _) = issuing.issue_dns(&["billing-dp-01.dp.eu-west-1.acme.internal"]);
        let chain = [leaf.clone(), issuing.der()];
        let named = verify_named(&chain, &[root.der()], None, now()).expect("chained");
        assert_eq!(named.dns, ["billing-dp-01.dp.eu-west-1.acme.internal"]);
        assert!(named.uris.is_empty(), "no URI SAN, and none required");
        assert_eq!(named.proof().anchor, sha256_hex(&root.der()));
        let serial = |der: &[u8]| {
            let (_, certificate) = X509Certificate::from_der(der).expect("a certificate");
            permguard_core::encoding::hex(certificate.raw_serial())
        };
        assert_eq!(
            named.proof().path,
            [(&issuing, &leaf), (&root, &issuing.der())].map(|(ca, issued)| IssuedCertificate {
                issuer_key: sha256_hex(&rcgen::PublicKeyData::subject_public_key_info(&ca.key)),
                serial: serial(issued),
            }),
            "each by the key that signed it, the end entity first"
        );
        assert!(
            verify_named(std::slice::from_ref(&leaf), &[root.der()], None, now()).is_err(),
            "the issuing CA comes in the chain, or it chains to nothing"
        );
        let crl = |ca: &Ca, revoked: &[&[u8]]| pem_crl(&ca.crl_pem(revoked)).expect("a CRL");
        let both = [crl(&root, &[]), crl(&issuing, &[])];
        verify_named(&chain, &[root.der()], Some(&both), now()).expect("neither CRL revokes it");
        assert!(
            verify_named(&chain, &[root.der()], Some(&both[..1]), now())
                .expect_err("no CRL of the issuing CA")
                .0
                .contains("no CRL of the CA"),
        );
        let revoking = [crl(&root, &[]), crl(&issuing, &[&leaf])];
        assert!(
            verify_named(&chain, &[root.der()], Some(&revoking), now())
                .expect_err("its issuer's CRL revokes it")
                .0
                .contains("revoked"),
        );
        let issuing_revoked = [crl(&root, &[&issuing.der()]), crl(&issuing, &[])];
        assert!(
            verify_named(&chain, &[root.der()], Some(&issuing_revoked), now())
                .expect_err("the root's CRL revokes the issuing CA")
                .0
                .contains("revoked"),
        );
        let stale = [
            crl(&root, &[]),
            pem_crl(&issuing.crl_pem_until(&[], 2021)).expect("a CRL"),
        ];
        assert!(
            verify_named(&chain, &[root.der()], Some(&stale), now())
                .expect_err("past its nextUpdate")
                .0
                .contains("nextUpdate"),
        );
    }

    /// A serial number is compared octet by octet with what a CRL lists, so one written with an
    /// octet DER does not allow would escape the CRL that lists it: a certificate and a CRL that
    /// hold one are refused, whatever signed them.
    #[test]
    fn a_serial_number_not_in_its_shortest_form_is_refused() {
        // An INTEGER of two octets, as the certificate and the CRL write it: 05, one octet too
        // long, and -5, the same.
        const SERIAL: [u8; 4] = [0x02, 0x02, 0x12, 0x34];
        const LONGER: [[u8; 4]; 2] = [[0x02, 0x02, 0x00, 0x05], [0x02, 0x02, 0xff, 0xfb]];

        let ca = Ca::new("the CA", None);
        let uri = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
        let (certificate, _) = ca.issue_serial(uri, &SERIAL[2..]);
        let crl = pem_crl(&ca.crl_pem(&[&certificate])).expect("a CRL");
        verify_named(std::slice::from_ref(&certificate), &[ca.der()], None, now())
            .expect("as it was issued");
        check_full_crl(&crl).expect("as it was issued");
        // 0080 is 128, its first octet the sign: the shortest form of it.
        let same = [0x02, 0x02, 0x00, 0x80];
        let signed = ca.rewritten(&certificate, &SERIAL, &same);
        verify_named(&[signed], &[ca.der()], None, now()).expect("the shortest form");
        check_full_crl(&ca.rewritten(&crl, &SERIAL, &same)).expect("the shortest form");

        for longer in LONGER {
            let signed = ca.rewritten(&certificate, &SERIAL, &longer);
            let refused = verify_named(&[signed], &[ca.der()], None, now()).expect_err("refused");
            assert!(refused.0.contains("its shortest form"), "{refused:?}");
            let refused =
                check_full_crl(&ca.rewritten(&crl, &SERIAL, &longer)).expect_err("refused");
            assert!(refused.contains("its shortest form"), "{refused}");
        }
    }

    /// A serial number is as long as RFC 5280 allows, a sign octet beside: what the trail records of
    /// the certificates a CRL revokes is then bounded.
    #[test]
    fn a_serial_number_longer_than_a_ca_may_give_is_refused() {
        let ca = Ca::new("the CA", None);
        let uri = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
        let of = |octets: usize| {
            let (certificate, _) = ca.issue_serial(uri, &vec![0x7f; octets]);
            verify_named(&[certificate], &[ca.der()], None, now())
        };
        of(20).expect("20 octets");
        of(21).expect("a sign octet beside them");
        let refused = of(22).expect_err("refused");
        assert!(refused.0.contains("22 octets, past 21"), "{refused:?}");
    }

    /// A CRL names certificates by the public key that signed it and by their serials: it counts for
    /// the source that holds that key, and is none for one that holds a CA of the same name alone;
    /// the CA renewed with its key is the same one.
    #[test]
    fn a_crl_lists_what_the_key_that_signed_it_revokes() {
        let (held, renewed) = (Ca::new("acme CA", None), Ca::new("acme CA", None));
        let other = Ca::new("another CA", None);
        let (certificate, _) = renewed.issue_serial("permguard://acme.com/x", &[5]);
        let crl = pem_crl(&renewed.crl_pem(&[&certificate])).expect("a CRL");
        let listed = Some(Listing {
            issuer_key: verify_named(&[certificate], &[renewed.der()], None, now())
                .expect("chained")
                .proof()
                .path[0]
                .issuer_key
                .clone(),
            serials: ["05".to_owned()].into(),
        });
        for (anchors, intermediate, found) in [
            (vec![held.der()], None, None),
            (vec![held.der()], Some(other.der()), None),
            (vec![held.der()], Some(renewed.der()), listed.clone()),
            (vec![held.der(), renewed.der()], None, listed.clone()),
            (vec![other.der()], None, None),
            (vec![renewed.renewed().der()], None, listed),
        ] {
            assert_eq!(listing(&crl, &anchors, intermediate.as_deref()), found);
        }
        assert!(signed_crl(&renewed.der(), &crl));
        assert!(!signed_crl(&held.der(), &crl), "another key");
        assert!(!signed_crl(&other.der(), &crl), "another name");
        assert_eq!(listing(b"none", &[held.der()], None), None);
    }

    #[test]
    fn a_chain_to_another_ca_is_refused() {
        let ca = Ca::new("acme CA", None);
        let other = Ca::new("other CA", None);
        let (leaf, _) = other.issue(DP);
        assert!(verify(&[leaf], &[ca.der()], None, now()).is_err());
    }

    #[test]
    fn a_name_constraint_holds_for_the_uri_san_host() {
        let ca = Ca::new("acme CA", Some("acme.com"));
        let (inside, _) = ca.issue(DP);
        // rcgen writes a DNS constraint: it constrains DNS names, never the URI.
        verify(&[inside], &[ca.der()], None, now()).expect("a DNS constraint leaves URIs alone");
        assert!(host_within("acme.com", "acme.com", true));
        assert!(!host_within("pluto.com", "acme.com", true));
        assert!(!host_within("acme.com", ".acme.com", true));
        assert!(host_within("a.acme.com", ".acme.com", true));
        assert!(host_within("a.acme.com", "acme.com", false));
        assert_eq!(uri_host(DP).expect("a host"), "acme.com");
    }

    /// Permguard's own verifier honours a URI subtree as RFC 5280 reads it, the host of each URI
    /// SAN inside it, whatever anchor it is handed: what `/token` and a Host's peer check keep.
    #[test]
    fn a_uri_name_constraint_holds_for_the_uri_san_host_in_permguard_s_verifier() {
        let ca = Ca::uri_constrained("acme CA", "acme.com");
        let (inside, _) = ca.issue(DP);
        let proved = verify(&[inside], &[ca.der()], None, now()).expect("inside the subtree");
        assert_eq!(proved.identifier.to_string(), DP);
        let (outside, _) =
            ca.issue("permguard://pluto.com/global/eu-west-1/platform/data-plane/dp-01");
        assert_eq!(
            verify(&[outside], &[ca.der()], None, now()),
            Err(Refused(
                "a name is outside the permitted subtrees".to_owned()
            ))
        );
    }

    /// A certificate is within its validity from its `notBefore` to its `notAfter`, both
    /// included, and outside it before and after, naming its subject and its dates.
    #[test]
    fn a_certificate_is_valid_between_its_dates_only() {
        let expired = Ca::expired("old CA").der();
        let start = 946_684_800; // 2000-01-01T00:00:00Z
        let end = 978_220_800; // 2000-12-31T00:00:00Z
        check_valid_at(&expired, start).expect("its first second");
        check_valid_at(&expired, end).expect("its last second");
        for outside in [start - 1, end + 1, now()] {
            let refused = check_valid_at(&expired, outside).expect_err("outside");
            assert!(
                refused.contains("old CA") && refused.contains("outside its validity"),
                "{refused}"
            );
        }
        check_valid_at(&Ca::new("acme CA", None).der(), now()).expect("in force");
        assert!(check_valid_at(b"not a certificate", now()).is_err());
    }

    /// A CA file holds CA certificates: a workload's certificate, or bytes that are not a
    /// certificate, is refused, named by its subject when it reads.
    #[test]
    fn a_ca_certificate_is_one_its_basic_constraints_name_a_ca() {
        let ca = Ca::new("collector CA", None);
        check_ca(&ca.der()).expect("a CA");
        let (workload, _) = ca.issue_server_dns(&["collector.example"]);
        let refused = check_ca(&workload).expect_err("a workload's certificate");
        assert!(refused.contains("is not a CA certificate"), "{refused}");
        assert!(refused.contains("CN=workload"), "{refused}");
        assert!(check_ca(b"not a certificate").is_err());
    }

    /// An anchor that constrains URI names is refused where it is configured, naming why and the
    /// DNS form to use; a CA limited to its domain by a DNS subtree is an anchor.
    #[test]
    fn an_anchor_that_constrains_uri_names_is_refused_naming_the_dns_form() {
        let refused = check_anchor(&Ca::uri_constrained("acme CA", "acme.com").der())
            .expect_err("a URI subtree");
        assert!(refused.contains("constrains URI names"), "{refused}");
        assert!(refused.contains("NameConstraintViolation"), "{refused}");
        assert!(
            refused.contains("nameConstraints=critical,permitted;DNS:<domain>"),
            "{refused}"
        );
        check_anchor(&Ca::new("acme CA", Some("acme.com")).der()).expect("a DNS subtree");
        check_anchor(&Ca::new("acme CA", None).der()).expect("no constraint");
    }

    #[test]
    fn the_end_entity_proves_exactly_one_identifier() {
        let ca = Ca::new("acme CA", None);
        let (leaf, _) = ca.issue("spiffe://acme.com/ns/x/sa/y");
        assert!(
            verify(&[leaf], &[ca.der()], None, now()).is_err(),
            "a URI SAN that is no identifier"
        );
        assert!(
            verify(&[ca.der()], &[ca.der()], None, now()).is_err(),
            "a CA is no end entity"
        );
        assert!(verify(&[], &[ca.der()], None, now()).is_err());
    }

    #[test]
    fn a_certificate_outside_its_dates_is_refused() {
        let ca = Ca::new("acme CA", None);
        let (leaf, _) = ca.issue(DP);
        let after = verify(std::slice::from_ref(&leaf), &[ca.der()], None, now())
            .expect("proved")
            .not_after;
        assert!(verify(&[leaf], &[ca.der()], None, after + 1).is_err());
    }

    #[test]
    fn anchors_and_crls_read_from_pem() {
        let ca = Ca::new("acme CA", None);
        let anchors = pem_certificates(&ca.pem()).expect("read");
        assert_eq!(anchors, vec![ca.der()]);
        check_anchor(&anchors[0]).expect("a CA");
        let (leaf, _) = ca.issue(DP);
        assert!(check_anchor(&leaf).is_err(), "a credential is no anchor");
        assert!(pem_certificates("nothing").is_err());
        assert_eq!(uri_of(&leaf).expect("one URI"), DP);
    }

    /// `req1-iam-community.md` One CA, one source: a root and the intermediate it issued are
    /// chained, whichever side holds which; a root of the same name and another key, a CA of
    /// another chain and the same certificate on both sides are not.
    #[test]
    fn a_ca_and_the_ca_it_issued_are_chained() {
        let root = Ca::root("corp root");
        let issuing = root.intermediate("corp issuing");
        let below = issuing.intermediate("corp team");
        assert!(chained(&[root.der()], &[issuing.der()]));
        assert!(chained(&[issuing.der()], &[root.der()]));
        assert!(chained(
            &[Ca::new("other", None).der(), below.der()],
            &[issuing.der()]
        ));
        assert!(
            !chained(&[root.der()], &[below.der()]),
            "two levels apart, with nothing between them held"
        );
        assert!(!chained(&[Ca::root("corp root").der()], &[issuing.der()]));
        assert!(!chained(&[root.der()], &[Ca::root("another root").der()]));
        assert!(!chained(&[root.der()], &[root.der()]));
        assert!(!chained(&[b"not a certificate".to_vec()], &[issuing.der()]));
    }

    #[test]
    fn a_certificate_names_its_subject_and_its_issuer() {
        let root = Ca::root("corp root");
        let issuing = root.intermediate("corp issuing");
        let (root_subject, root_issuer) = subject_and_issuer(&root.der()).expect("the root reads");
        let (issuing_subject, issuing_issuer) =
            subject_and_issuer(&issuing.der()).expect("it reads");
        assert_eq!(root_subject, root_issuer, "a root issued itself");
        assert_eq!(issuing_issuer, root_subject, "the root issued it");
        assert_ne!(issuing_subject, root_subject);
        assert_eq!(subject_and_issuer(b"not a certificate"), None);
    }
}
