// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identifiers of the spaces whose credential names none of Permguard's: what the published
//! Identity Sources map them to, asked for until the Plane that publishes them answers.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::Config;
use permguard_host::composition::Backend;

use super::super::{Published, SvidClient};
use super::spaces::is_trust_root;
use crate::credential::off_the_runtime;

/// How long a Host asks again, at start, for the documents that map the identifiers of its spaces
/// while they fail (`req1-iam-community.md` Authority Plane and SPIFFE; An external PKI): with the
/// first SVID's 30 s, a start stays within the 120 s a lab waits for its Host to answer.
pub(super) const PUBLISHED_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The first pause before those documents are asked again, doubled each time up to
/// [`PUBLISHED_AGAIN_AT_MOST`]: the rule the first SVID is waited for by.
const PUBLISHED_AGAIN_FIRST: std::time::Duration = std::time::Duration::from_millis(100);

/// The longest pause between two asks for those documents.
const PUBLISHED_AGAIN_AT_MOST: std::time::Duration = std::time::Duration::from_secs(2);

/// The identifiers of this Host's spaces proved by an X.509-SVID or by a certificate an external
/// PKI names by its own names (`req1-iam-community.md` Authority Plane and SPIFFE, One SVID per
/// space; An external PKI; Who the server is): what the published rules give each SPIFFE ID or
/// certificate's names, read from the published Identity Sources the Host holds in force, else
/// from the Authority Plane its platform record names, or, with none held, the Platform Plane's
/// document names, each server proved under `platform.anchor`. That read is asked again while it
/// fails, for [`Self::wait`] at most, and what it gave, or why it gave nothing, is kept for every
/// space.
pub(super) struct MappedIdentifiers<'a> {
    pub(super) client: Option<&'a dyn SvidClient>,
    pub(super) config: &'a Config,
    pub(super) backend: Backend<'a>,
    /// The time, seconds since the epoch, each document is checked against: taken again at each
    /// ask, so a document read late is checked against the time it is read at.
    pub(super) now: &'a (dyn Fn() -> u64 + Sync),
    /// How long the documents are asked again while they fail: [`PUBLISHED_WAIT`], but in a test.
    pub(super) wait: std::time::Duration,
    /// The documents read and the time they were read at, or why none were.
    pub(super) read: std::sync::OnceLock<Result<(Published, u64), String>>,
}

impl MappedIdentifiers<'_> {
    /// The identifier of `space`, proved by the SVID `id` the Workload API at `socket` gives.
    pub(super) fn svid(
        &self,
        space: &permguard_host::credential::Space,
        socket: &str,
        id: &str,
    ) -> Result<permguard_core::identifier::PermguardId> {
        // The Platform Plane and the Authority Plane are proved under `platform.anchor` by a URI
        // SAN of their own identifier, before any mapping can be read (Who the server is).
        if is_trust_root(space.kind) {
            bail!(
                "{}'s credential is an SVID: every Host and client proves it under \
                 `platform.anchor` by the identifier its certificate names, before any SPIFFE \
                 mapping is read; give it a certificate ({}.cert and .key)",
                space.what,
                space.section
            );
        }
        // An SVID where the platform record the Host holds names no `spiffe` source is refused by
        // its setting before any mapping is read (`req1-iam-community.md` The infrastructure's
        // sources, At the Host; SEC-054).
        if let Some(record) = self.record().map_err(anyhow::Error::msg)? {
            permguard_host::platform::check_credentials(
                &record,
                &[permguard_host::platform::HeldCredential {
                    setting: space.section,
                    kind: permguard_core::platform::SourceKind::Spiffe,
                }],
            )
            .map_err(anyhow::Error::msg)?;
        }
        let client = self.client.context(
            "this build reads no SVID from the Workload API: give the space a certificate",
        )?;
        let chain = off_the_runtime(|| client.svid(socket, id))
            .map_err(|why| anyhow::anyhow!("reading {}'s SVID {id}: {why}", space.what))?;
        let (read, at) = self
            .read
            .get_or_init(|| self.published())
            .as_ref()
            .map_err(|why| anyhow::anyhow!("{why}"))
            .with_context(|| {
                format!(
                    "{}'s identifier is what the published Identity Sources map the SVID {id} to",
                    space.what
                )
            })?;
        permguard_host::authz::server::mapped_space(
            &read.document,
            read.record.infrastructure(),
            &chain,
            space.kind,
            permguard_core::platform::SourceKind::Spiffe,
            *at,
        )
        .map_err(|why| anyhow::anyhow!("{why}"))
        .with_context(|| {
            format!(
                "`{}` is an SVID, {id}, which maps to no identifier of {}: the \
                     infrastructure's identities admit only the sources the platform's \
                     `infrastructure.sources` names",
                space.section, space.what
            )
        })
    }

    /// The identifier of `space`, proved by `chain`, its certificate and intermediates, DER, a
    /// certificate an external PKI names by its own names alone.
    pub(super) fn certificate(
        &self,
        space: &permguard_host::credential::Space,
        chain: &[Vec<u8>],
    ) -> Result<permguard_core::identifier::PermguardId> {
        // A certificate where the platform record the Host holds names no `x509` source is
        // refused by its setting before any mapping is read (SEC-054).
        if let Some(record) = self.record().map_err(anyhow::Error::msg)? {
            permguard_host::platform::check_credentials(
                &record,
                &[permguard_host::platform::HeldCredential {
                    setting: space.section,
                    kind: permguard_core::platform::SourceKind::X509,
                }],
            )
            .map_err(anyhow::Error::msg)?;
        }
        let (read, at) = self
            .read
            .get_or_init(|| self.published())
            .as_ref()
            .map_err(|why| anyhow::anyhow!("{why}"))
            .with_context(|| {
                format!(
                    "{}'s identifier is what the published Identity Sources map the names of its \
                     certificate to",
                    space.what
                )
            })?;
        permguard_host::authz::server::mapped_space(
            &read.document,
            read.record.infrastructure(),
            chain,
            space.kind,
            permguard_core::platform::SourceKind::X509,
            *at,
        )
        .map_err(|why| anyhow::anyhow!("{why}"))
        .with_context(|| {
            format!(
                "`{}` is a certificate that names no Permguard ID, whose names map to no \
                     identifier of {}: the infrastructure's identities admit only the sources the \
                     platform's `infrastructure.sources` names",
                space.section, space.what
            )
        })
    }

    /// The platform record the Host holds, none before its first start read one.
    fn record(&self) -> Result<Option<permguard_core::platform::PlatformRecord>, String> {
        use permguard_host::platform::PlatformStore as _;
        match self.backend {
            Backend::Volume(volume) => {
                permguard_host::platform::VolumePlatform::new(volume.root()).load()
            }
            Backend::Shared(shared) => shared.platform.load(),
        }
    }

    /// The published Identity Sources in force and the platform record that names the
    /// infrastructure's sources among them, with the time they are checked against: the ones the
    /// Host holds, else read now, asked again while the read fails, for [`Self::wait`] at most;
    /// past it, why the last ask failed.
    fn published(&self) -> Result<(Published, u64), String> {
        let store: Arc<dyn permguard_host::authz::held::HeldStore> = match self.backend {
            Backend::Volume(volume) => Arc::new(
                permguard_host::authz::held::files::FileHeld::open(volume)
                    .map_err(|error| error.to_string())?,
            ),
            Backend::Shared(shared) => Arc::clone(&shared.held),
        };
        let now = (self.now)();
        let held =
            permguard_host::authz::AuthorityTrust::kept_in(store, None, now).identity_sources(now);
        let record = self.record()?;
        if let (Some(document), Some(record)) = (held, &record) {
            return Ok((
                Published {
                    document,
                    record: record.clone(),
                },
                now,
            ));
        }
        let named = self
            .config
            .platform()
            .ok_or("`platform` names no Platform Plane")?;
        let anchor = Arc::new(permguard_host::authz::server::PlatformAnchor::read(
            &self.config.resolve(named.anchor()),
        )?);
        let client = self
            .client
            .ok_or("this build reads no published Identity Sources")?;
        asked_again(self.wait, || {
            let (anchor, now) = (Arc::clone(&anchor), (self.now)());
            off_the_runtime(|| {
                client.published(
                    named.url(),
                    named.identifier(),
                    anchor,
                    record.as_ref(),
                    now,
                )
            })
            .map(|published| (published, now))
        })
        .map_err(|why| {
            format!(
                "the published Identity Sources were not read within {}s, asked again while the \
                 read failed; its last answer: {why}",
                self.wait.as_secs()
            )
        })
    }
}

/// What `read` answers, asked again while it fails, after a pause that doubles from
/// [`PUBLISHED_AGAIN_FIRST`] to [`PUBLISHED_AGAIN_AT_MOST`], for `bound` at most: past it, why its
/// last ask failed. The first failure is logged, once, so a start that waits says why.
fn asked_again<T>(
    bound: std::time::Duration,
    mut read: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    let until = std::time::Instant::now() + bound;
    let mut pauses = published_pauses();
    let mut first = true;
    loop {
        let why = match read() {
            Ok(read) => return Ok(read),
            Err(why) => why,
        };
        let pause = pauses.next().unwrap_or(PUBLISHED_AGAIN_AT_MOST);
        if std::time::Instant::now() + pause >= until {
            return Err(why);
        }
        if first {
            first = false;
            tracing::warn!(
                event.name = "host.identity_sources_unread",
                component = "host",
                error = %why,
                wait_secs = bound.as_secs(),
                "the published Identity Sources that map this Host's identifiers were not read: \
                 asked again while the read fails"
            );
        }
        std::thread::sleep(pause);
    }
}

/// The pauses between two asks for the documents that map a space's identifier, in turn: from
/// [`PUBLISHED_AGAIN_FIRST`], doubled each time up to [`PUBLISHED_AGAIN_AT_MOST`].
fn published_pauses() -> impl Iterator<Item = std::time::Duration> {
    std::iter::successors(Some(PUBLISHED_AGAIN_FIRST), |pause| {
        Some((*pause * 2).min(PUBLISHED_AGAIN_AT_MOST))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::super::super::testing::space_of;
    use super::*;
    use permguard_core::Layers;

    /// SEC-054, D29 (`req1-iam-community.md` The infrastructure's sources, At the Host): on a Host
    /// that holds a platform record naming no `spiffe` source, a space configured with an SVID is
    /// refused by its setting before its SVID is read or mapped.
    #[test]
    fn sec_054_an_svid_the_platform_record_names_no_source_of_is_refused_by_its_setting() {
        use permguard_host::platform::PlatformStore as _;
        let root = std::env::temp_dir().join(format!("pg-svid-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a folder");
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let record = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("the development record, its source `local` of kind x509");
        permguard_host::platform::VolumePlatform::new(volume.root())
            .store(&record)
            .expect("held");
        let (_, space, config) = space_of(
            "data",
            Some("spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01"),
        );
        let mapped = MappedIdentifiers {
            client: None,
            config: &config,
            backend: Backend::Volume(&volume),
            now: &permguard_core::time::unix_now,
            wait: PUBLISHED_WAIT,
            read: std::sync::OnceLock::new(),
        };
        let said = mapped
            .svid(
                &space,
                "unix:///run/spire/sockets/agent.sock",
                "spiffe://acme.com/global/eu-west-1/platform/data-plane/dp-01",
            )
            .expect_err("no `spiffe` source in the record")
            .to_string();
        assert!(
            said.starts_with("`dataPlane.credential` is an SVID, of kind `spiffe`"),
            "{said}"
        );
        assert!(said.contains("only local (x509)"), "{said}");
        drop(volume);
        let _ = std::fs::remove_dir_all(root);
    }

    /// The Workload API of a test: the one SVID it gives.
    struct OneSvid(Vec<u8>);

    impl permguard_host::first_contact::SvidKeys for OneSvid {
        fn read(
            &self,
            _socket: &str,
            _id: &str,
        ) -> Result<(Vec<u8>, permguard_host::first_contact::Zeroizing<Vec<u8>>), String> {
            Err("no key is read here".to_owned())
        }
    }

    impl SvidClient for OneSvid {
        fn svid(&self, _socket: &str, _id: &str) -> Result<Vec<Vec<u8>>, String> {
            Ok(vec![self.0.clone()])
        }

        fn published(
            &self,
            _url: &str,
            _platform: &permguard_core::identifier::PermguardId,
            _anchor: Arc<permguard_host::authz::server::PlatformAnchor>,
            _record: Option<&permguard_core::platform::PlatformRecord>,
            _now: u64,
        ) -> Result<Published, String> {
            Err("the Identity Sources the Host holds are in force: nothing is read".to_owned())
        }
    }

    /// `req1-iam-community.md` Authority Plane and SPIFFE (One SVID per space), D29: a space proved
    /// by an SVID takes, at start, the identifier its source's rules give its SPIFFE ID, read from
    /// the published Identity Sources the Host holds on its volume, when the identity that covers
    /// it admits that source beside a CA; one the identity does not admit maps to nothing.
    #[test]
    fn an_svid_space_takes_its_identifier_from_the_identity_sources_the_host_holds() {
        use permguard_authority_contract::published::{
            IdentityState, MapRule, PublishedIdentity, PublishedIdentitySource, SourceKind,
        };
        use permguard_host::authz::authority::Contact;
        use permguard_host::authz::testing::{ISSUER, TestAuthority, identity_source};
        use permguard_host_core::x509::testing::Ca;

        let root = std::env::temp_dir().join(format!(
            "permguard-runtime-svid-held-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a folder");
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let now = permguard_core::time::unix_now();
        let publisher = TestAuthority::new();
        let trust = permguard_host::authz::AuthorityTrust::kept_in(
            Arc::new(
                permguard_host::authz::held::files::FileHeld::open(&volume).expect("the store"),
            ),
            Some(ISSUER),
            now,
        );
        trust
            .accept_keys(&publisher.key_set(), now, Contact::Attested)
            .expect("the key sets");
        let planes = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
        let spire = Ca::new("acme SPIRE", None);
        let spiffe = |name: &str, identities: &[&str]| PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            name: name.to_owned(),
            kind: SourceKind::Spiffe,
            anchors: vec![spire.pem()],
            trust_domain: Some("acme.com".to_owned()),
            map: vec![MapRule {
                spiffe: Some("spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned()),
                uri: None,
                dns: None,
                subject: None,
                permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
            }],
            identities: identities
                .iter()
                .map(|identity| PublishedIdentity {
                    identifier: (*identity).to_owned(),
                    subject: None,
                    state: IdentityState::Active,
                })
                .collect(),
            ..identity_source(name, planes)
        };
        // The platform record the Host holds names both among the infrastructure's sources.
        let development =
            permguard_host::platform::testing::record("https://localhost:8443").expect("a record");
        let held = permguard_host::platform::document::sealed(
            development.platform().clone(),
            vec![
                permguard_core::platform::InfrastructureSource {
                    name: "acme-ca".to_owned(),
                    kind: SourceKind::X509,
                },
                permguard_core::platform::InfrastructureSource {
                    name: "acme-spire".to_owned(),
                    kind: SourceKind::Spiffe,
                },
            ],
            development.authority().clone(),
            development.audit().clone(),
            development.inventory().clone(),
        )
        .expect("the record");
        {
            use permguard_host::platform::PlatformStore as _;
            permguard_host::platform::VolumePlatform::new(volume.root())
                .store(&held)
                .expect("held");
        }
        let id = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";
        let (svid, _) = spire.issue_server(id, &[]);
        let (_, space, config) = space_of("control", Some(id));
        let identifier = |sources: Vec<PublishedIdentitySource>, revision: u64| {
            trust
                .accept_identity_sources(&publisher.identity_sources(revision, now, sources), now)
                .expect("held");
            let client = OneSvid(svid.clone());
            MappedIdentifiers {
                client: Some(&client),
                config: &config,
                backend: Backend::Volume(&volume),
                now: &|| now,
                wait: PUBLISHED_WAIT,
                read: std::sync::OnceLock::new(),
            }
            .svid(&space, "unix:///run/spire/sockets/agent.sock", id)
        };
        assert_eq!(
            identifier(
                vec![
                    identity_source("acme-ca", planes),
                    spiffe("acme-spire", &[planes])
                ],
                1
            )
            .expect("mapped")
            .to_string(),
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
        );
        // The identity of `billing` admits the CA alone: the trust domain proves nothing for it.
        let carved = PublishedIdentitySource {
            r#type: permguard_authority_contract::published::SourceType::Administration,
            identities: vec![
                PublishedIdentity {
                    identifier: planes.to_owned(),
                    subject: None,
                    state: IdentityState::Active,
                },
                PublishedIdentity {
                    identifier:
                        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
                            .to_owned(),
                    subject: Some(
                        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
                            .to_owned(),
                    ),
                    state: IdentityState::Active,
                },
            ],
            ..identity_source("acme-ca", planes)
        };
        let refused =
            identifier(vec![carved, spiffe("acme-spire", &[planes])], 2).expect_err("not admitted");
        assert!(
            format!("{refused:#}").contains("does not admit"),
            "{refused:#}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The Platform Plane and the Authority Plane of a test: each ask of the published Identity
    /// Sources refused `refusals` times, then answered with what `answer` makes; every ask kept,
    /// whether it held a platform record and the time it was asked at.
    struct Answering {
        svid: Vec<u8>,
        refusals: usize,
        answer: Box<dyn Fn() -> Published + Send + Sync>,
        asked: std::sync::Mutex<Vec<(bool, u64)>>,
    }

    impl Answering {
        fn asked(&self) -> Vec<(bool, u64)> {
            self.asked.lock().expect("the asks").clone()
        }
    }

    impl permguard_host::first_contact::SvidKeys for Answering {
        fn read(
            &self,
            _socket: &str,
            _id: &str,
        ) -> Result<(Vec<u8>, permguard_host::first_contact::Zeroizing<Vec<u8>>), String> {
            Err("no key is read here".to_owned())
        }
    }

    impl SvidClient for Answering {
        fn svid(&self, _socket: &str, _id: &str) -> Result<Vec<Vec<u8>>, String> {
            Ok(vec![self.svid.clone()])
        }

        fn published(
            &self,
            _url: &str,
            _platform: &permguard_core::identifier::PermguardId,
            _anchor: Arc<permguard_host::authz::server::PlatformAnchor>,
            record: Option<&permguard_core::platform::PlatformRecord>,
            now: u64,
        ) -> Result<Published, String> {
            let mut asked = self.asked.lock().expect("the asks");
            asked.push((record.is_some(), now));
            if asked.len() <= self.refusals {
                return Err(format!(
                    "ask {}: the {} at https://localhost:8443 refused the connection",
                    asked.len(),
                    if record.is_some() {
                        "Authority Plane"
                    } else {
                        "Platform Plane"
                    }
                ));
            }
            Ok((self.answer)())
        }
    }

    /// What the F5 tests share: a Host's volume, holding the platform record or not, a Control
    /// Plane space configured with the SVID [`F5_SVID`] or a certificate of the external PKI
    /// `pki`, the Platform Plane named with its anchor, and the published Identity Sources the
    /// Planes answer with: `acme-spire`, which maps SPIFFE IDs, and `corp-pki`, which maps DNS
    /// names.
    struct F5Host {
        root: std::path::PathBuf,
        volume: permguard_host_core::storage::volume::Volume,
        space: permguard_host::credential::Space,
        config: Arc<Config>,
        svid: Vec<u8>,
        certificate: Vec<u8>,
        answer: Arc<dyn Fn() -> Published + Send + Sync>,
    }

    const F5_SVID: &str = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";
    const F5_BILLING: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

    impl F5Host {
        fn new(tag: &str, record_held: bool) -> Self {
            use permguard_authority_contract::published::{
                MapRule, PublishedIdentitySource, SourceKind,
            };
            use permguard_host::authz::authority::Contact;
            use permguard_host::authz::testing::{ISSUER, TestAuthority, identity_source};
            use permguard_host_core::x509::testing::Ca;

            let root = std::env::temp_dir().join(format!("pg-f5-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("a folder");
            let volume = permguard_host_core::storage::volume::Volume::claim(
                &root,
                permguard_core::assurance::AssuranceProfile::Development,
            )
            .expect("claimed");
            let planes = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
            let (spire, pki) = (Ca::new("acme SPIRE", None), Ca::new("corp PKI", None));
            let mapped =
                |name: &str, kind: SourceKind, ca: &Ca, rule: MapRule| PublishedIdentitySource {
                    r#type: permguard_authority_contract::published::SourceType::Administration,
                    kind,
                    anchors: vec![ca.pem()],
                    trust_domain: (kind == SourceKind::Spiffe).then(|| "acme.com".to_owned()),
                    map: vec![rule],
                    ..identity_source(name, planes)
                };
            let sources = vec![
                mapped(
                    "acme-spire",
                    SourceKind::Spiffe,
                    &spire,
                    MapRule {
                        spiffe: Some(
                            "spiffe://acme.com/global/{region}/platform/{kind}/{name}".to_owned(),
                        ),
                        uri: None,
                        dns: None,
                        subject: None,
                        permguard: "permguard://acme.com/global/{region}/platform/{kind}/{name}"
                            .to_owned(),
                    },
                ),
                mapped(
                    "corp-pki",
                    SourceKind::X509,
                    &pki,
                    MapRule {
                        spiffe: None,
                        uri: None,
                        dns: Some("{name}.cp.acme.internal".to_owned()),
                        subject: None,
                        permguard:
                            "permguard://acme.com/global/eu-west-1/platform/control-plane/{name}"
                                .to_owned(),
                    },
                ),
            ];
            // What the Authority Plane publishes, read by a trust of its own: never the Host's.
            let now = permguard_core::time::unix_now();
            let publisher = TestAuthority::new();
            let published = permguard_host::authz::AuthorityTrust::in_memory(Some(ISSUER));
            published
                .accept_keys(&publisher.key_set(), now, Contact::Attested)
                .expect("the key sets");
            published
                .accept_identity_sources(&publisher.identity_sources(1, now, sources), now)
                .expect("the Identity Sources");
            let document = published
                .identity_sources(now)
                .expect("the Identity Sources in force");
            let development = permguard_host::platform::testing::record("https://localhost:8443")
                .expect("a record");
            let record = permguard_host::platform::document::sealed(
                development.platform().clone(),
                vec![
                    permguard_core::platform::InfrastructureSource {
                        name: "acme-spire".to_owned(),
                        kind: SourceKind::Spiffe,
                    },
                    permguard_core::platform::InfrastructureSource {
                        name: "corp-pki".to_owned(),
                        kind: SourceKind::X509,
                    },
                ],
                development.authority().clone(),
                development.audit().clone(),
                development.inventory().clone(),
            )
            .expect("the record");
            if record_held {
                use permguard_host::platform::PlatformStore as _;
                permguard_host::platform::VolumePlatform::new(volume.root())
                    .store(&record)
                    .expect("held");
            }
            let anchor = root.join("platform-anchor.pem");
            std::fs::write(&anchor, Ca::new("platform anchor", None).pem()).expect("the anchor");
            let space =
                permguard_host::credential::Space::of_plane("control").expect("a Plane's space");
            let config = Config::from_layers(
                permguard_core::BuildSettings::new("9.9.9", "2026", "Test Holder"),
                space.keys.settings().map(str::to_owned).to_vec(),
                Layers::new().with_environment(vec![
                    (
                        space.keys.spiffe_socket.to_owned(),
                        "unix:///run/spire/sockets/agent.sock".to_owned(),
                    ),
                    (space.keys.spiffe_id.to_owned(), F5_SVID.to_owned()),
                    (
                        permguard_core::config::SETTING_PLATFORM_URL.to_owned(),
                        "https://localhost:8443".to_owned(),
                    ),
                    (
                        permguard_core::config::SETTING_PLATFORM_IDENTIFIER.to_owned(),
                        record.platform().to_string(),
                    ),
                    (
                        permguard_core::config::SETTING_PLATFORM_ANCHOR.to_owned(),
                        anchor.display().to_string(),
                    ),
                ]),
            )
            .expect("the layers build a config");
            let (svid, _) = spire.issue_server(F5_SVID, &[]);
            let (certificate, _) = pki.issue_named(&[], &["billing.cp.acme.internal"]);
            Self {
                root,
                volume,
                space,
                config: Arc::new(config),
                svid,
                certificate,
                answer: Arc::new(move || Published {
                    document: document.clone(),
                    record: record.clone(),
                }),
            }
        }

        /// The Planes of this Host, refusing `refusals` asks.
        fn planes(&self, refusals: usize) -> Answering {
            let answer = Arc::clone(&self.answer);
            Answering {
                svid: self.svid.clone(),
                refusals,
                answer: Box::new(move || answer()),
                asked: std::sync::Mutex::new(Vec::new()),
            }
        }

        /// The identifier of the Control Plane space, mapped through `planes` at `now`, asked
        /// again for `wait` at most: by its SVID, or by its certificate.
        fn identifier(
            &self,
            planes: &Answering,
            now: &(dyn Fn() -> u64 + Sync),
            wait: std::time::Duration,
            by_svid: bool,
        ) -> Result<permguard_core::identifier::PermguardId> {
            let mapped = MappedIdentifiers {
                client: Some(planes),
                config: &self.config,
                backend: Backend::Volume(&self.volume),
                now,
                wait,
                read: std::sync::OnceLock::new(),
            };
            let first = self.mapped(&mapped, by_svid);
            // A second space shares what the first read: the Planes are not asked again.
            let asked = planes.asked().len();
            let second = self.mapped(&mapped, !by_svid);
            assert_eq!(planes.asked().len(), asked, "read once for every space");
            assert_eq!(
                first.as_ref().ok().map(ToString::to_string),
                second.as_ref().ok().map(ToString::to_string),
                "the same documents for every space"
            );
            first
        }

        fn mapped(
            &self,
            mapped: &MappedIdentifiers<'_>,
            by_svid: bool,
        ) -> Result<permguard_core::identifier::PermguardId> {
            if by_svid {
                mapped.svid(&self.space, "unix:///run/spire/sockets/agent.sock", F5_SVID)
            } else {
                mapped.certificate(&self.space, std::slice::from_ref(&self.certificate))
            }
        }
    }

    impl Drop for F5Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    /// F5 (`req5-startup-and-lab-robustness.md`; `req1-iam-community.md` Authority Plane and
    /// SPIFFE, An external PKI): a Host whose Authority Plane, or whose Platform Plane when it holds
    /// no platform record, refuses the first asks for the published Identity Sources asks again
    /// until they answer, and its space takes the identifier they map, by an SVID and by an
    /// external PKI's certificate alike; each ask takes the time again, and the identifier is
    /// checked against the time the answer was read at.
    #[test]
    fn f5_a_space_s_identifier_is_mapped_once_its_planes_answer_after_refusals() {
        for (record_held, by_svid) in [(true, true), (true, false), (false, true), (false, false)] {
            let shown = format!(
                "{} by {}",
                if record_held {
                    "the Authority Plane"
                } else {
                    "the Platform Plane"
                },
                if by_svid { "an SVID" } else { "a certificate" }
            );
            let host = F5Host::new(&format!("answer-{record_held}-{by_svid}"), record_held);
            let planes = host.planes(3);
            let base = permguard_core::time::unix_now();
            let ticks = std::sync::atomic::AtomicU64::new(0);
            let now = || base + ticks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let identifier = host
                .identifier(&planes, &now, PUBLISHED_WAIT, by_svid)
                .unwrap_or_else(|why| panic!("{shown}: {why:#}"));
            assert_eq!(identifier.to_string(), F5_BILLING, "{shown}");
            let asked = planes.asked();
            assert_eq!(asked.len(), 4, "{shown}: three refusals, then the answer");
            assert!(
                asked.iter().all(|(held, _)| *held == record_held),
                "{shown}: {asked:?}"
            );
            assert!(
                asked.windows(2).all(|pair| pair[0].1 < pair[1].1),
                "{shown}: each ask takes the time again: {asked:?}"
            );
        }
    }

    /// F5: Planes that never answer stop the start within the bound, by an SVID and by an external
    /// PKI's certificate alike, the refusal naming the last answer; the bound a Host starts with is
    /// 60 seconds, and the pauses double from 100 ms up to 2 s.
    #[test]
    fn f5_planes_that_never_answer_stop_the_start_within_the_bound_naming_the_last_answer() {
        assert_eq!(PUBLISHED_WAIT, std::time::Duration::from_secs(60));
        assert_eq!(
            published_pauses()
                .take(8)
                .map(|pause| pause.as_millis())
                .collect::<Vec<_>>(),
            [100, 200, 400, 800, 1_600, 2_000, 2_000, 2_000]
        );
        let wait = std::time::Duration::from_secs(1);
        for by_svid in [true, false] {
            let host = F5Host::new(&format!("never-{by_svid}"), false);
            let planes = host.planes(usize::MAX);
            let started = std::time::Instant::now();
            let refused = host
                .identifier(&planes, &permguard_core::time::unix_now, wait, by_svid)
                .expect_err("never answered");
            let took = started.elapsed();
            let asked = planes.asked().len();
            assert!(asked > 1, "asked again: {asked}");
            assert!(
                took < wait + std::time::Duration::from_millis(500),
                "refused within the bound: {took:?}"
            );
            let said = format!("{refused:#}");
            assert!(
                said.contains("the published Identity Sources were not read within 1s"),
                "{said}"
            );
            assert!(
                said.ends_with(&format!(
                    "its last answer: ask {asked}: the Platform Plane at https://localhost:8443 \
                     refused the connection"
                )),
                "{said}"
            );
        }
    }
}
