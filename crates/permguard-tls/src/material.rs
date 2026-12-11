// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Reading TLS material off the disk: one reader for a listener, a peer client and a test that
//! acts as either, since two readers of the same format eventually disagree.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use x509_parser::prelude::{FromDer, X509Certificate};
use x509_parser::revocation_list::CertificateRevocationList;

/// Reads a PEM file of certificates.
///
/// Public because a build that verifies a peer, or a test that acts as a client, needs the same
/// reader the listener uses — and two readers of the same format eventually disagree.
pub fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let certificates: Vec<_> = CertificateDer::pem_file_iter(path)
        .with_context(|| format!("opening {}", path.display()))?
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("reading certificates from {}", path.display()))?;

    if certificates.is_empty() {
        bail!("{} contains no certificate", path.display());
    }

    Ok(certificates)
}

/// Reads a PEM private key, in whichever of the three encodings it was written.
pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path)
        .with_context(|| format!("reading a private key from {}", path.display()))
}

/// Reads a PEM file of certificate revocation lists.
///
/// A file with no list in it is refused rather than treated as "nothing is revoked". The two look
/// identical to a listener and mean opposite things to an operator, and the one that silently
/// accepts every revoked certificate is not the one to guess.
pub fn load_revocations(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>> {
    let revocations: Vec<_> = CertificateRevocationListDer::pem_file_iter(path)
        .with_context(|| format!("opening {}", path.display()))?
        .collect::<std::result::Result<_, _>>()
        .with_context(|| format!("reading revocation lists from {}", path.display()))?;

    if revocations.is_empty() {
        bail!(
            "{} contains no revocation list: an empty file and a file that revokes nothing are \
             indistinguishable here, and only one of them is safe to assume",
            path.display()
        );
    }

    Ok(revocations)
}

/// Reads a PEM file of certificate revocation lists, each of which one of `authorities` issued and
/// signed.
///
/// A list is only about the certificates its issuer signed. One from another authority (another
/// environment's, a rotated authority's) covers none of the certificates `authorities` issue, and a
/// verifier that enforces revocation then refuses every one of them at the handshake (BUG-0419).
/// Refused here, a start says which file is wrong, and a reload keeps the material it had.
pub fn load_revocations_signed_by(
    path: &Path,
    authorities: &[CertificateDer<'_>],
) -> Result<Vec<CertificateRevocationListDer<'static>>> {
    let revocations = load_revocations(path)?;
    let authorities = authorities
        .iter()
        .map(|der| {
            X509Certificate::from_der(der.as_ref())
                .map(|(_, certificate)| certificate)
                .map_err(|error| anyhow!("reading an authority certificate: {error}"))
        })
        .collect::<Result<Vec<_>>>()?;

    for (index, der) in revocations.iter().enumerate() {
        let (_, list) = CertificateRevocationList::from_der(der.as_ref()).map_err(|error| {
            anyhow!(
                "reading revocation list {} in {}: {error}",
                index + 1,
                path.display()
            )
        })?;
        let signed = authorities.iter().any(|authority| {
            authority.subject() == list.issuer()
                && list.verify_signature(authority.public_key()).is_ok()
        });
        if !signed {
            bail!(
                "revocation list {} in {} is issued by `{}`, and no authority it is checked against \
                 issued and signed it: it revokes nothing those authorities issue, and every \
                 certificate they issue would be refused",
                index + 1,
                path.display(),
                list.issuer()
            );
        }
    }

    Ok(revocations)
}
