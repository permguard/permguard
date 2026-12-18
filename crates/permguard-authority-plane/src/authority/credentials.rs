// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Community's credential verifiers (`req1-iam-community.md` Extension points for Enterprise,
//! Credentials and principals): the token endpoint proves a caller through them alone, and
//! Enterprise adds its own beside them.
//!
//! | Verifier         | Reads                                               | Method                                       |
//! | ---------------- | --------------------------------------------------- | -------------------------------------------- |
//! | [`AccessKeys`]   | an access key and its secret                        | `client_secret_basic`, `client_secret_post`  |
//! | [`Certificates`] | a certificate chain, `client_id` an identifier      | `tls_client_auth`                            |
//! | [`Svids`]        | an X.509-SVID chain, `client_id` its SPIFFE ID      | `tls_client_auth`                            |
//!
//! Each reads the accounts and the authorities in the token's transaction, so a credential a
//! change has taken away gives no token, whatever connection carried it.

use std::sync::Arc;

use permguard_core::extension::{
    Attested, CertificateProof, CredentialVerifier, Owner, Presented, Unproved,
};
use permguard_core::identifier::{Identifier, Kind, Principal};
use permguard_host::x509;

use crate::access_keys;
use crate::accounts::{self, AccountStore, Status};
use crate::authorities::{self, State, Trusted};
use crate::state::Table;

/// The methods Community proves a caller by, as `permguard_attestation.method` names them (RFC 6749,
/// RFC 8705).
const CLIENT_SECRET_BASIC: &str = "client_secret_basic";
const CLIENT_SECRET_POST: &str = "client_secret_post";
const TLS_CLIENT_AUTH: &str = "tls_client_auth";

/// Community's verifiers, in the order the token endpoint asks them.
pub(crate) fn community(
    own: &Identifier,
    accounts: &Arc<dyn AccountStore>,
    authorities: &Arc<dyn Table<Trusted>>,
) -> Vec<Arc<dyn CredentialVerifier>> {
    vec![
        Arc::new(AccessKeys {
            own: own.clone(),
            accounts: Arc::clone(accounts),
        }),
        Arc::new(Certificates {
            own: own.clone(),
            accounts: Arc::clone(accounts),
            authorities: Arc::clone(authorities),
        }),
        Arc::new(Svids {
            own: own.clone(),
            accounts: Arc::clone(accounts),
            authorities: Arc::clone(authorities),
        }),
    ]
}

/// Says in the log why an attestation was refused, and answers `invalid_client`, which names no
/// authority.
fn refused(why: &str) -> Unproved {
    tracing::info!(
        event.name = "authority.attestation_refused",
        component = crate::COMPONENT,
        reason = why,
        "an attestation was refused at the token endpoint"
    );
    Unproved::InvalidClient
}

fn unavailable(error: impl std::fmt::Display) -> Unproved {
    Unproved::Unavailable(error.to_string())
}

/// What `chain` proved, as a token issued on it keeps it.
fn certificate(chain: &x509::Proved) -> CertificateProof {
    CertificateProof {
        thumbprint: chain.certificate.clone(),
        key: chain.key.clone(),
        anchor: chain.anchor.clone(),
        serial: chain.serial.clone(),
    }
}

/// Whether `identifier`, when it is a service account, is one of its tenant held `active`: an
/// automated operator proves itself with a certificate or an SVID (D-962), and a suspended or
/// deleted account gets no token whatever proves it, as with its access keys.
fn account_stands(
    accounts: &dyn AccountStore,
    identifier: &Identifier,
) -> Result<(), &'static str> {
    if identifier.principal() != Some(Principal::ServiceAccount) {
        return Ok(());
    }
    let (Some(tenant), Some(name)) = (identifier.tenant(), identifier.name()) else {
        return Err("a service account names its tenant and its name");
    };
    match accounts.get(tenant, name.as_str()) {
        Ok(Some(account)) if account.status == Status::Active => Ok(()),
        Ok(Some(_)) => Err("the service account is not active"),
        Ok(None) => Err("no such service account in its tenant"),
        Err(_) => Err("the service accounts could not be read"),
    }
}

/// An access key and its secret: the Authority Plane vouches for the service account itself.
struct AccessKeys {
    own: Identifier,
    accounts: Arc<dyn AccountStore>,
}

impl CredentialVerifier for AccessKeys {
    fn methods(&self) -> &'static [&'static str] {
        &[CLIENT_SECRET_BASIC, CLIENT_SECRET_POST]
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        !credential.secret.is_empty() && access_keys::is_access_key(credential.client_id)
    }

    /// The secret against the key's hash, before the token's transaction: the hash is the slow
    /// part, and only a caller naming a held key makes the endpoint spend it.
    fn precheck(&self, credential: &Presented<'_>, _now: u64) -> Result<(), Unproved> {
        if !access_keys::is_secret_key(credential.secret) {
            return Err(Unproved::InvalidClient);
        }
        let (_, key) = self
            .accounts
            .by_access_key(credential.client_id)
            .map_err(unavailable)?
            .ok_or(Unproved::InvalidClient)?;
        if !access_keys::verify(credential.secret, &key.secret_hash) {
            return Err(Unproved::InvalidClient);
        }
        Ok(())
    }

    /// The account holding the key, read again in the token's transaction: no token for an
    /// account, a key or a tenant a change that has ended its tokens took away.
    fn verify(&self, credential: &Presented<'_>, now: u64) -> Result<Attested, Unproved> {
        let (account, key) = self
            .accounts
            .by_access_key(credential.client_id)
            .map_err(unavailable)?
            .ok_or(Unproved::InvalidClient)?;
        if account.status != Status::Active || !key.is_live(now) {
            return Err(Unproved::InvalidClient);
        }
        let identifier = accounts::identifier_of(&self.own, account.tenant, &account.name)
            .map_err(Unproved::Unavailable)?;
        let method = if credential.basic {
            CLIENT_SECRET_BASIC
        } else {
            CLIENT_SECRET_POST
        };
        Ok(Attested {
            identifier,
            method,
            authority: None,
            subject: None,
            access_key: Some(key.access_key),
            certificate: None,
            not_after: key.expires_at,
        })
    }
}

/// A certificate the handshake proved, chaining to the one `active` authority whose prefix is the
/// longest for the identifier `client_id` names, its anchors and CRL in force.
struct Certificates {
    own: Identifier,
    accounts: Arc<dyn AccountStore>,
    authorities: Arc<dyn Table<Trusted>>,
}

impl CredentialVerifier for Certificates {
    fn methods(&self) -> &'static [&'static str] {
        &[TLS_CLIENT_AUTH]
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        credential.secret.is_empty()
            && !credential.chain.is_empty()
            && !credential
                .client_id
                .starts_with(permguard_host::spiffe::SCHEME)
    }

    fn verify(&self, credential: &Presented<'_>, now: u64) -> Result<Attested, Unproved> {
        if credential.client_id.trim().is_empty() {
            return Err(Unproved::InvalidRequest(
                "`client_id` names the identifier the certificate attests (RFC 8705)".to_owned(),
            ));
        }
        let identifier = Identifier::parse(credential.client_id)
            .map_err(|_| refused("client_id is no identifier"))?;
        if identifier.org() != self.own.org() || identifier.partition() != self.own.partition() {
            return Err(refused(
                "an identifier of another trust domain or partition",
            ));
        }
        if identifier.kind() == Kind::AuthorityPlane
            && identifier.principal().is_some()
            && identifier.region() != self.own.region()
        {
            return Err(refused("a principal of another Authority Plane"));
        }
        let held = self
            .authorities
            .matching(&authorities::terms_of(&identifier))
            .map_err(unavailable)?;
        let (authority, _) =
            authorities::attesting(&held, &identifier).ok_or_else(|| refused("no authority"))?;
        if authority.state != State::Active {
            return Err(refused("the authority for its prefix is not active"));
        }
        if authority.format != authorities::X509 {
            return Err(refused(
                "the authority for its prefix is a SPIFFE trust domain's: it attests SVIDs only",
            ));
        }
        if let Owner::Tenant(tenant) = authority.owner_ref()
            && !crate::key::Key::Identifier(identifier.clone()).within_tenant(&self.own, tenant)
        {
            return Err(refused("a tenant's authority outside its tenant"));
        }
        let anchors = authority.roots_der().map_err(Unproved::Unavailable)?;
        let crl = match (&authority.crl, authority.crl_pem()) {
            (None, _) => None,
            (Some(_), Some(pem)) => Some(x509::pem_crl(pem).map_err(Unproved::Unavailable)?),
            // A CRL to fetch, which the fetcher has not read: no token under it.
            (Some(_), None) => return Err(refused("the authority's CRL has not been read")),
        };
        let proved = x509::verify(credential.chain, &anchors, crl.as_deref(), now)
            .map_err(|refusal| refused(&refusal.0))?;
        if proved.identifier != identifier {
            return Err(refused("the URI SAN is not client_id"));
        }
        account_stands(&*self.accounts, &identifier).map_err(refused)?;
        Ok(Attested {
            identifier,
            method: TLS_CLIENT_AUTH,
            authority: Some(authority.reference()),
            subject: None,
            access_key: None,
            certificate: Some(certificate(&proved)),
            not_after: Some(proved.not_after),
        })
    }
}

/// An X.509-SVID the handshake proved (`req1-iam-community.md` Authority Plane and SPIFFE):
/// `client_id` its SPIFFE ID; the chain verified only with the bundle of the trust domain in its
/// SAN, held within `bundle.max_age`, or its fixed root; the SPIFFE ID mapped by exactly one rule
/// of that authority to an identifier of this partition, a workload's, whose longest prefix is
/// that authority's, `active`. Of the authorities of that trust domain, one owner's each, exactly
/// one attests it; `invalid_client` otherwise, naming no authority and no owner.
struct Svids {
    own: Identifier,
    accounts: Arc<dyn AccountStore>,
    authorities: Arc<dyn Table<Trusted>>,
}

impl CredentialVerifier for Svids {
    fn methods(&self) -> &'static [&'static str] {
        &[TLS_CLIENT_AUTH]
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        credential.secret.is_empty()
            && !credential.chain.is_empty()
            && credential
                .client_id
                .starts_with(permguard_host::spiffe::SCHEME)
    }

    fn verify(&self, credential: &Presented<'_>, now: u64) -> Result<Attested, Unproved> {
        let asked = permguard_host::spiffe::SpiffeId::parse(credential.client_id)
            .map_err(|_| refused("client_id is no SPIFFE ID"))?;
        let held = self.authorities.all().map_err(unavailable)?;
        let mut attested = Vec::new();
        let mut last = "no authority of its trust domain";
        for authority in held.iter().filter(|authority| {
            authority.state == State::Active
                && authority
                    .spiffe
                    .as_ref()
                    .is_some_and(|spiffe| spiffe.trust_domain == asked.trust_domain())
        }) {
            let Some(spiffe) = &authority.spiffe else {
                continue;
            };
            if !authority.material_in_force(now) {
                last = "the bundle of its trust domain is past its max_age, or not read yet";
                continue;
            }
            let roots = authority.roots_der().map_err(Unproved::Unavailable)?;
            let svid = match x509::verify_svid(credential.chain, &roots, now) {
                Ok(svid) => svid,
                Err(_) => {
                    last = "it chains to no root of the bundle of its trust domain";
                    continue;
                }
            };
            if svid.spiffe_id != asked {
                return Err(refused("the URI SAN is not client_id"));
            }
            let Ok(identifier) = permguard_host::spiffe::map(&spiffe.map, &asked) else {
                last = "no rule, or two, map its SPIFFE ID";
                continue;
            };
            if identifier.org() != self.own.org() || identifier.partition() != self.own.partition()
            {
                last = "it maps to an identifier of another trust domain or partition";
                continue;
            }
            // A workload, or the service account an automated operator is (D-962): never a person.
            if identifier
                .principal()
                .is_some_and(|principal| principal != Principal::ServiceAccount)
            {
                last = "SPIFFE attests workloads and service accounts, never a person";
                continue;
            }
            if let Err(why) = account_stands(&*self.accounts, &identifier) {
                last = why;
                continue;
            }
            let longest = authorities::attesting(&held, &identifier).is_some_and(|(by, _)| {
                crate::state::Item::key(by) == crate::state::Item::key(authority)
            });
            if !longest {
                last = "the identifier it maps to is not under that authority's longest prefix";
                continue;
            }
            if let Owner::Tenant(tenant) = authority.owner_ref()
                && !crate::key::Key::Identifier(identifier.clone()).within_tenant(&self.own, tenant)
            {
                last = "a tenant's authority outside its tenant";
                continue;
            }
            let proved = svid.proved(identifier.clone());
            attested.push((authority, identifier, proved));
        }
        let mut attested = attested.into_iter();
        let (Some((authority, identifier, proved)), None) = (attested.next(), attested.next())
        else {
            return Err(refused(last));
        };
        Ok(Attested {
            identifier,
            method: TLS_CLIENT_AUTH,
            authority: Some(authority.reference()),
            subject: Some(asked.to_string()),
            access_key: None,
            certificate: Some(certificate(&proved)),
            not_after: Some(proved.not_after),
        })
    }
}
