// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of membership sessions over the wire share (`req1-iam-community.md`
//! Memberships, Transport, Who the server is, Key registration): a test Authority Plane with the
//! CA it publishes and the tokens it signs, the credentials of a Host's spaces, a Control Plane's
//! coordinating space with its registrations, the Peer API listener that serves it, the member's
//! connector, and the registration a member space makes before any session.
//!
//! | Piece          | Here                                                                       |
//! | -------------- | -------------------------------------------------------------------------- |
//! | who answers    | a Control Plane's credential, `…/control-plane/<stem>`, under the CA the test Authority Plane publishes |
//! | who calls      | a Data Plane's credential, `…/data-plane/<stem>`, its token toward the Control Plane bound to it |
//! | the listener   | mutual TLS 1.3, the credential shown, the token verified as every listener verifies it |

#![allow(clippy::expect_used, dead_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::Disclosure;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::operations;
use permguard_core::identifier::{Kind, PermguardId, Uuid};
use permguard_host::api::members::MembershipsApi;
use permguard_host::authz::testing::{TestAuthority, identity_source};
use permguard_host::authz::{AuthorityTrust, Authorization, PrincipalMapper};
use permguard_host::first_contact::SigningCredential;
use permguard_host::identity::Identity;
use permguard_host::keys::ring::Ring;
use permguard_host::membership::registrations::ControlRegistrations;
use permguard_host::registration::keys::CredentialKey;
use permguard_host::registration::record::Generation;
use permguard_host::registration::registrar::{Registrar, Sessions};
use permguard_host::session::CoordinatingSpace;
use permguard_host::spaces::Space;
use permguard_host::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::storage::volume::Volume;
use permguard_membership::dial::PeerConnector;
use permguard_peer_client::credentials::{Certificate, CertificateCredential};
use permguard_peer_client::tls::{Secret, TlsOptions};
use permguard_peer_client::token_source::{
    self, AuthorityPlane, Issued, Profile, Renewal, TokenSource,
};
use permguard_transport::{Served, ServedCredential, ServedKey, Surface};

/// The partition every test workload is named under.
pub const PARTITION: &str = "permguard://cluster.local/global/local-region/platform";
/// How long a token the test Authority Plane gives stands: past any lease a test signs.
pub const TOKEN_LIFETIME: u64 = 24 * 3600;
/// How long a test coordinator goes without reading the Authority Plane's revocations before it
/// degrades: longer than any test runs.
const UNREAD_FOR: Duration = Duration::from_secs(10 * 365 * 86_400);

/// The Control Plane `stem`.
pub fn control_plane(stem: &str) -> PermguardId {
    PermguardId::parse(&format!("{PARTITION}/control-plane/{stem}")).expect("an identifier")
}

/// The Data Plane `stem`.
pub fn data_plane(stem: &str) -> PermguardId {
    PermguardId::parse(&format!("{PARTITION}/data-plane/{stem}")).expect("an identifier")
}

/// The Host of `identity`.
pub fn host_identifier(identity: &Identity) -> PermguardId {
    PermguardId::parse(&format!(
        "{PARTITION}/host/{}",
        identity.host_id().hyphenated()
    ))
    .expect("an identifier")
}

/// A workload's credential, as its files hold it.
#[derive(Debug, Clone)]
pub struct WorkloadCredential {
    pub identifier: PermguardId,
    pub certificate: PathBuf,
    pub key: PathBuf,
}

impl WorkloadCredential {
    /// The certificate, DER.
    pub fn der(&self) -> Vec<u8> {
        let pem = std::fs::read_to_string(&self.certificate).expect("the certificate reads");
        permguard_host_core::x509::pem_certificates(&pem)
            .expect("PEM")
            .remove(0)
    }

    /// The key its certificate proves, as a registration names it.
    pub fn key(&self) -> CredentialKey {
        CredentialKey::of_certificate(&self.der()).expect("its key")
    }

    /// What signs with it: a registration's countersignature, a first-contact proof.
    pub fn signing(&self) -> SigningCredential {
        SigningCredential::at(self.certificate.clone(), self.key.clone())
    }

    /// The SHA-256 of its certificate in DER, unpadded base64url: what `cnf.x5t#S256` names. Read
    /// from the certificate alone, as the Authority Plane binds a token to what the handshake
    /// showed: a test that spoils the key still gets the token the certificate is owed.
    pub fn x5t(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(ring::digest::digest(&ring::digest::SHA256, &self.der()))
    }
}

/// The test Authority Plane: the tokens it signs, the CA whose prefix it publishes, and the
/// Control Planes its workloads ask tokens toward.
pub struct Trusted {
    pub authority: TestAuthority,
    pub ca: permguard_host_core::x509::testing::Ca,
    coordinators: Mutex<Vec<PermguardId>>,
}

impl Trusted {
    /// An Authority Plane publishing one authority, its CA attesting the whole test partition.
    pub fn new() -> Arc<Self> {
        let trusted = Self {
            authority: TestAuthority::new(),
            ca: permguard_host_core::x509::testing::Ca::new("acme-ca", None),
            coordinators: Mutex::new(Vec::new()),
        };
        let mut published = identity_source("acme-ca", &format!("{PARTITION}/"));
        published.anchors = vec![trusted.ca.pem()];
        trusted.authority.publish_identity_sources(
            2,
            permguard_core::time::unix_now(),
            vec![published],
        );
        Arc::new(trusted)
    }

    /// The published Identity Sources and keys a Host verifies tokens and peer servers with.
    pub fn trust(&self) -> Arc<AuthorityTrust> {
        self.authority.trust()
    }

    /// What a listener verifies a token with, as every listener does.
    pub fn authenticator(&self) -> Arc<dyn permguard_core::authz::Authenticator> {
        Arc::new(
            self.authority
                .authenticator(Arc::new(PrincipalMapper::empty())),
        )
    }

    /// Writes the credential of `identifier` at `dir/stem.{pem,key}`: a server's, naming
    /// `localhost`, when `serves`.
    pub fn attest(
        &self,
        dir: &Path,
        stem: &str,
        identifier: &PermguardId,
        serves: bool,
    ) -> WorkloadCredential {
        std::fs::create_dir_all(dir).expect("the directory");
        let (der, key) = if serves {
            self.ca
                .issue_server(&identifier.to_string(), &["localhost"])
        } else {
            self.ca.issue(&identifier.to_string())
        };
        let certificate = dir.join(format!("{stem}.pem"));
        let key_path = dir.join(format!("{stem}.key"));
        std::fs::write(
            &certificate,
            permguard_host::registration::testing::pem(&der),
        )
        .expect("written");
        std::fs::write(&key_path, key.serialize_pem()).expect("written");
        WorkloadCredential {
            identifier: identifier.clone(),
            certificate,
            key: key_path,
        }
    }

    /// Names the Control Plane `identifier`, which the workloads' sources hold a token toward.
    pub fn coordinates(&self, identifier: &PermguardId) {
        let mut coordinators = self
            .coordinators
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !coordinators.contains(identifier) {
            coordinators.push(identifier.clone());
        }
    }

    /// The token the Authority Plane issues `credential`'s workload toward `audience`, bound to
    /// its certificate, living `lifetime` seconds: a Host's holds `hosts.enroll`, a Plane's
    /// `members.join` and every task's operation, as their permissions give them.
    pub fn token(
        &self,
        credential: &WorkloadCredential,
        audience: &PermguardId,
        lifetime: u64,
    ) -> String {
        let host = [operations::HOSTS_ENROLL];
        let member = [
            operations::MEMBERS_JOIN,
            "policy.mirror",
            "events.import",
            "zone.secrets",
            "decisions.ship",
            "events.ship",
        ];
        let actions: &[&str] = if credential.identifier.kind() == Kind::Host {
            &host
        } else {
            &member
        };
        self.authority.workload_token(
            &credential.identifier.to_string(),
            &audience.to_string(),
            serde_json::json!({ "x5t#S256": credential.x5t() }),
            &[(actions, "plane/control/*"), (actions, "plane/data/*")],
            lifetime,
        )
    }

    /// The tokens of `credential`, one toward every Control Plane named, held as obtained
    /// before: the session takes them as it would from `/token`.
    pub fn source(&self, credential: &WorkloadCredential) -> Arc<TokenSource> {
        let source = TokenSource::new(
            AuthorityPlane::at(permguard_host::authz::testing::ISSUER),
            token_source::Credential::Certificate(CertificateCredential::new(
                credential.certificate.clone(),
                credential.key.clone(),
            )),
            None,
            Renewal::Workload,
            TlsOptions::default(),
        )
        .expect("a token source");
        let coordinators = self
            .coordinators
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // A credential that does not read was never shown at `/token`: it holds no token, and
        // the session says so itself, before any connection.
        let Ok(certificate) = Certificate::read(&credential.certificate, &credential.key) else {
            return Arc::new(source);
        };
        // As `/token` issues it: never past the certificate's `notAfter`.
        let ends = certificate
            .not_after
            .min(permguard_core::time::unix_now() + TOKEN_LIFETIME);
        for coordinator in coordinators {
            source
                .hold(
                    Some(&coordinator.to_string()),
                    Issued {
                        token: Secret::new(
                            self.token(credential, &coordinator, TOKEN_LIFETIME)
                                .into_bytes(),
                        ),
                        profile: Profile::Certificate,
                        expires_at: ends,
                        ahead: 0,
                    },
                )
                .expect("held");
        }
        Arc::new(source)
    }

    /// How the Host attested by `host`, running the Data Plane attested by `data`, reaches the
    /// Control Planes named: each session with the Data Plane's token, or the Host's own for
    /// `prove`.
    pub fn connector(
        self: &Arc<Self>,
        host: &WorkloadCredential,
        data: &WorkloadCredential,
    ) -> PeerConnector {
        let (trusted, host, data) = (Arc::clone(self), host.clone(), data.clone());
        PeerConnector::new(
            Arc::new(move |space: Option<PlaneId>| {
                Ok(trusted.source(if space.is_some() { &data } else { &host }))
            }),
            self.trust(),
            AssuranceProfile::Production,
        )
    }
}

/// What a Control Plane's space coordinates with.
pub struct Coordinator<'a> {
    pub volume: &'a Volume,
    pub space: &'a Space,
    pub credential: &'a WorkloadCredential,
    pub service: Arc<dyn permguard_host::session::Service>,
    pub sessions: Arc<dyn Sessions>,
    pub mutations: Arc<permguard_host::operations::mutation::Mutations>,
    pub time: Arc<TimeGuard>,
}

/// The coordinating space of `coordinator`, as the Peer API routes a session to it by the
/// token's `aud`: its registrations, under a registrar of its own on the volume, read with the
/// token's standing at `trusted`.
pub fn coordinating(
    trusted: &Trusted,
    coordinator: Coordinator<'_>,
) -> (CoordinatingSpace, Arc<ControlRegistrations>) {
    let plane_id = coordinator.space.plane_id();
    let handle = permguard_host::composition::MutationHandle::new(
        Arc::clone(&coordinator.mutations),
        permguard_host::registration::registrar::DOMAIN,
    )
    .numbered_by(permguard_host::spaces::SecurityCounter::new(
        Arc::clone(&coordinator.mutations) as Arc<dyn permguard_host::operations::mutation::Engine>,
        plane_id,
    ));
    let registrar = Registrar::open(
        plane_id,
        Arc::new(
            permguard_host::registration::store::VolumeRegistrations::new(
                coordinator.volume.root(),
                plane_id,
            ),
        ),
        handle,
    )
    .expect("the registrar opens");
    let registrations = Arc::new(ControlRegistrations::new(
        coordinator.space.identifier().clone(),
        registrar,
        coordinator.sessions,
        Arc::new(Authorization::closed().with_standing(
            trusted.trust() as Arc<dyn permguard_host::authz::access_tokens::TokenStanding>,
            Arc::clone(&coordinator.time),
        )),
        coordinator.time,
        UNREAD_FOR,
    ));
    // A coordinator takes nothing before its first read of the Authority Plane's revocations:
    // the test Authority Plane revoked nothing.
    registrations
        .learn(
            &permguard_host::registration::revocations::Revoked::default(),
            &permguard_core::authz::Principal::identified(
                permguard_host::authz::testing::ISSUER.to_owned(),
                coordinator.space.identifier().clone(),
            ),
        )
        .expect("the revocations read");
    let slot = Arc::new(permguard_host::membership::registrations::RegistrationSlot::default());
    slot.fill(Arc::clone(&registrations)).expect("filled once");
    trusted.coordinates(coordinator.space.identifier());
    (
        CoordinatingSpace {
            identifier: coordinator.space.identifier().clone(),
            plane_id,
            registrations: slot,
            service: coordinator.service,
            credential: coordinator.credential.signing(),
        },
        registrations,
    )
}

/// The Peer API of `api` at `address`, showing `credential`, its tokens verified at `trusted`.
pub async fn peer_api(
    api: Arc<MembershipsApi>,
    trusted: &Trusted,
    credential: &WorkloadCredential,
    address: &str,
) -> Surface {
    peer_api_in(
        api,
        trusted,
        credential,
        address,
        permguard_host::blocking::for_tests(permguard_host::blocking::Store::PeerApi),
    )
    .await
}

/// [`peer_api`], its sessions' frames handled in `pool`.
#[allow(dead_code)]
pub async fn peer_api_in(
    api: Arc<MembershipsApi>,
    trusted: &Trusted,
    credential: &WorkloadCredential,
    address: &str,
    pool: permguard_host::blocking::Blocking,
) -> Surface {
    let served =
        permguard_server::host_api::Served::new(Arc::clone(api.host()), Disclosure::Full, pool);
    peer_listener(
        permguard_server::host_api::peer_routes(&served)
            .beside(permguard_membership_server::peer_routes(&served, api)),
        trusted,
        credential,
        address,
    )
    .await
}

/// A Peer API at `address` that answers `routes` and nothing else, showing `credential`, its
/// tokens verified at `trusted`.
pub async fn peer_listener(
    routes: permguard_server::plane::Routes,
    trusted: &Trusted,
    credential: &WorkloadCredential,
    address: &str,
) -> Surface {
    let credentials = Arc::new(
        permguard_transport::Credentials::new(vec![ServedCredential {
            identifier: credential.identifier.clone(),
            source: Served::Files {
                certificate: credential.certificate.clone(),
                chain: None,
                key: ServedKey::File(credential.key.clone()),
            },
        }])
        .expect("the credential is served"),
    );
    Surface::listener("peer-api", address, routes.into_router())
        .credentials(credentials)
        .authenticator(Some(trusted.authenticator()))
        .streaming([permguard_membership::channel::CHANNEL_PATH.to_owned()])
        .start()
        .await
        .expect("the Peer API binds")
}

/// Enrolls the Host of `identity` at `registrations`, again once its identity rotated, and
/// registers its Data Plane `space` there, attested by `credential`, its `data.attest` set
/// `ring`: what a member space does before any session, once per boot. A boot already registered
/// is left as it is.
pub fn register(
    registrations: &ControlRegistrations,
    identity: &Identity,
    space: &Space,
    credential: &WorkloadCredential,
    ring: &Arc<Ring>,
) -> Result<(), permguard_core::Refusal> {
    let now = permguard_core::time::unix_now();
    // The Host enrolls first, and again once its identity rotated past the epoch enrolled, as
    // its registering pass does.
    let enrolled = registrations
        .registrar()
        .registry()
        .expect("the registry reads")
        .hosts
        .get(&identity.host_id())
        .map(|host| host.epoch);
    if enrolled.is_none_or(|epoch| epoch < identity.epoch()) {
        permguard_host::session::testing::enroll(registrations, identity, now);
    }
    let held = registrations
        .registrar()
        .registry()
        .expect("the registry reads")
        .spaces
        .get(&space.plane_id().to_string())
        .cloned();
    if held
        .as_ref()
        .is_some_and(|held| held.boot_id == Uuid::from_bytes(identity.boot_id()).to_string())
    {
        return Ok(());
    }
    let data = permguard_host::registration::host::RingKey(
        Arc::clone(ring),
        permguard_host::composition::DATA_ATTEST.as_str(),
    );
    permguard_host::session::testing::register(
        registrations,
        identity,
        space,
        &credential.signing(),
        &credential.key(),
        &[&data],
        Generation::Claim(held.as_ref().map_or(0, |held| held.generation + 1)),
        held.as_ref()
            .map(|held| permguard_objects::digest::Digest::parse(&held.digest).expect("a digest")),
        now,
    )
    .map(|_| ())
}
