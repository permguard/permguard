// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An Authority Plane of another product (`req1-iam-community.md` An Authority Plane of another
//! product; ARCH-012): this crate, apart from the Authority Plane's, brings backends of its own for
//! the three ports and an Identity Source kind of its own, and composes them with
//! `module_with(Backends)` in a server of the Permguard Host, as such a product does.
//!
//! | Here               | What it is                                                              |
//! | ------------------ | ----------------------------------------------------------------------- |
//! | [`Memory`]         | the identities and the sources, in memory, at one revision each         |
//! | [`Catalog`]        | Permguard's permission catalogue, and one permission of its own         |
//! | [`Example`]        | a kind of source of this crate: `example`, its settings an `issuer`, its |
//! |                    | certificates the issuer's CA signs                                      |
//!
//! The composition serves, declares its kind in discovery with the schema of its settings, and
//! issues at `/token` a token to an identity of its own directory proved by a source of its own
//! kind, refusing one whose identity does not admit that source; a kind it names twice,
//! Community's included, refuses the start.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_authority_contract::permissions::{Class, Permission, catalog};
use permguard_authority_contract::published::RuleForm;
use permguard_authority_plane::identities::{Assignment, Identity, IdentityRef, IdentityState};
use permguard_authority_plane::identity_sources::{
    ClientId, IdentitySource, IdentitySourceKind, Settings, SourceRef, SourceState, Subject,
    Verified,
};
use permguard_authority_plane::ports::{
    BackendError, Backends, IdentitiesChange, IdentityDirectory, IdentitySourceRegistry,
    IdentitySourcesChange, PermissionCatalog,
};
use permguard_authority_plane::subject;
use permguard_conformance::authority_plane::wire::{Request, Wire};
use permguard_core::extension::{CertificateProof, Presented, Unproved};
use permguard_core::identifier::{PermguardId, Tenant, TenantType};
use permguard_core::{ProductIdentity, brand, build};
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

/// What one backend holds: its items by key, its revision, each tenant's, and the revision each
/// operation produced.
struct Held<T> {
    items: BTreeMap<(Tenant, String), T>,
    revision: u64,
    tenants: BTreeMap<Tenant, u64>,
    operations: BTreeMap<OperationId, (u64, String)>,
}

impl<T> Default for Held<T> {
    fn default() -> Self {
        Self {
            items: BTreeMap::new(),
            revision: 0,
            tenants: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }
}

impl<T: Clone> Held<T> {
    /// Writes `written` and removes `removed` in one change, raising the revision and each
    /// tenant's it touches.
    fn change(
        &mut self,
        applying: Option<&Applying<'_>>,
        written: Vec<((Tenant, String), T)>,
        removed: Vec<(Tenant, String)>,
    ) -> u64 {
        let mut touched: Vec<Tenant> = written
            .iter()
            .map(|((tenant, _), _)| *tenant)
            .chain(removed.iter().map(|(tenant, _)| *tenant))
            .collect();
        touched.sort();
        touched.dedup();
        let named = written
            .first()
            .map(|((tenant, name), _)| format!("{tenant}/{name}"))
            .or_else(|| {
                removed
                    .first()
                    .map(|(tenant, name)| format!("{tenant}/{name}"))
            })
            .unwrap_or_default();
        for (key, item) in written {
            self.items.insert(key, item);
        }
        for key in removed {
            self.items.remove(&key);
        }
        self.revision += 1;
        for tenant in touched {
            *self.tenants.entry(tenant).or_default() += 1;
        }
        if let Some(applying) = applying {
            self.operations
                .insert(applying.operation_id(), (self.revision, named));
        }
        self.revision
    }
}

/// The identities and the sources of a product of its own, in memory; each read of the identities
/// answered after `slow`, milliseconds, a backend past its bound, when a test sets it.
#[derive(Default)]
struct Memory {
    identities: Mutex<Held<Identity>>,
    sources: Mutex<Held<IdentitySource>>,
    slow: std::sync::atomic::AtomicU64,
}

impl Memory {
    fn identities(&self) -> std::sync::MutexGuard<'_, Held<Identity>> {
        let slow = self.slow.load(std::sync::atomic::Ordering::SeqCst);
        if slow > 0 {
            std::thread::sleep(std::time::Duration::from_millis(slow));
        }
        self.identities
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn sources(&self) -> std::sync::MutexGuard<'_, Held<IdentitySource>> {
        self.sources.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl IdentityDirectory for Memory {
    fn revision(&self) -> Result<u64, BackendError> {
        Ok(self.identities().revision)
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError> {
        Ok(self.identities().tenants.get(&tenant).copied().unwrap_or(0))
    }

    fn all(&self) -> Result<Vec<Identity>, BackendError> {
        Ok(self.identities().items.values().cloned().collect())
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<Identity>, BackendError> {
        Ok(self
            .identities()
            .items
            .iter()
            .filter(|((of, _), _)| *of == tenant)
            .map(|(_, identity)| identity.clone())
            .collect())
    }

    fn get(&self, identity: &IdentityRef) -> Result<Option<Identity>, BackendError> {
        Ok(self
            .identities()
            .items
            .get(&(identity.tenant, identity.name.clone()))
            .cloned())
    }

    fn covering(&self, identifier: &PermguardId) -> Result<Vec<Identity>, BackendError> {
        Ok(self
            .identities()
            .items
            .values()
            .filter(|identity| identity.identifier.covers(identifier))
            .cloned()
            .collect())
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitiesChange,
        _by: &str,
        _now: u64,
    ) -> Result<u64, BackendError> {
        Ok(self.identities().change(
            applying,
            change
                .written
                .into_iter()
                .map(|identity| ((identity.tenant, identity.name.clone()), identity))
                .collect(),
            change
                .removed
                .into_iter()
                .map(|identity| (identity.tenant, identity.name))
                .collect(),
        ))
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, BackendError> {
        Ok(self.identities().operations.get(operation_id).cloned())
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<(), BackendError> {
        self.identities().items.retain(|(of, _), _| *of != tenant);
        Ok(())
    }
}

impl IdentitySourceRegistry for Memory {
    fn revision(&self) -> Result<u64, BackendError> {
        Ok(self.sources().revision)
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError> {
        Ok(self.sources().tenants.get(&tenant).copied().unwrap_or(0))
    }

    fn all(&self) -> Result<Vec<IdentitySource>, BackendError> {
        Ok(self.sources().items.values().cloned().collect())
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<IdentitySource>, BackendError> {
        Ok(self
            .sources()
            .items
            .iter()
            .filter(|((of, _), _)| *of == tenant)
            .map(|(_, source)| source.clone())
            .collect())
    }

    fn get(&self, source: &SourceRef) -> Result<Option<IdentitySource>, BackendError> {
        Ok(self
            .sources()
            .items
            .get(&(source.tenant, source.name.clone()))
            .cloned())
    }

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitySourcesChange,
        _by: &str,
        _now: u64,
    ) -> Result<u64, BackendError> {
        Ok(self.sources().change(
            applying,
            change
                .written
                .into_iter()
                .map(|source| ((source.tenant, source.name.clone()), source))
                .collect(),
            change
                .removed
                .into_iter()
                .map(|source| (source.tenant, source.name))
                .collect(),
        ))
    }

    fn operation(&self, operation_id: &OperationId) -> Result<Option<(u64, String)>, BackendError> {
        Ok(self.sources().operations.get(operation_id).cloned())
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<(), BackendError> {
        self.sources().items.retain(|(of, _), _| *of != tenant);
        Ok(())
    }
}

/// The permission this crate's catalogue adds to Permguard's: what an assignment naming it gives
/// is read from the catalogue the composition serves.
const LEDGER_BROWSER: &str = "ledger-browser";
/// The Control Plane lucia's assignment of [`LEDGER_BROWSER`] is toward.
const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";

/// Permguard's permission catalogue, read-only, as the contract's document holds it, and
/// [`LEDGER_BROWSER`], a set of registered operations of its own.
struct Catalog;

impl PermissionCatalog for Catalog {
    fn version(&self) -> Result<String, BackendError> {
        Ok(catalog().version.clone())
    }

    fn permissions(&self) -> Result<Vec<Permission>, BackendError> {
        let mut permissions = catalog().permissions.clone();
        permissions.push(Permission {
            name: LEDGER_BROWSER.to_owned(),
            class: Class::Zone,
            operations: vec!["catalog.read".to_owned()],
            description: "Browses the ledgers of a tenant's zones.".to_owned(),
        });
        Ok(permissions)
    }

    fn permission(&self, name: &str) -> Result<Option<Permission>, BackendError> {
        Ok(self
            .permissions()?
            .into_iter()
            .find(|permission| permission.name == name))
    }
}

/// A kind of Identity Source of this crate: its sources name the `issuer` they trust, and map the
/// subjects it proves by their rules. It reads a client `example:<name>` presenting a certificate
/// its issuer's CA, [`Example::anchor`], signed for `example://idp/<name>`, the subject it proves;
/// the token is bound to that certificate, which the handshake proved the key of.
struct Example {
    name: &'static str,
    schema: serde_json::Value,
    /// The issuer's CA certificate, DER.
    anchor: Vec<u8>,
}

impl Example {
    fn named(name: &'static str, anchor: Vec<u8>) -> Self {
        Self {
            name,
            schema: serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {
                    "issuer": { "type": "string", "format": "uri" },
                    "map": { "type": "array" }
                },
                "required": ["issuer"],
                "additionalProperties": false
            }),
            anchor,
        }
    }
}

impl IdentitySourceKind for Example {
    fn kind(&self) -> &'static str {
        self.name
    }

    fn settings_schema(&self) -> &serde_json::Value {
        &self.schema
    }

    fn methods(&self) -> &'static [&'static str] {
        &["tls_client_auth"]
    }

    /// The URI its provider names a client by, `example://idp/<name>`.
    fn rule_forms(&self) -> &'static [RuleForm] {
        &[RuleForm::Uri]
    }

    /// `example:<name>`, the provider's own name of the client, which `verify` holds the
    /// certificate to.
    fn client_id(&self) -> ClientId {
        ClientId::Verified
    }

    /// The issuer's CA, by its SHA-256: the root every token it proves records.
    fn roots(&self, _source: &IdentitySource) -> Option<BTreeSet<String>> {
        Some(BTreeSet::from([permguard_host::x509::sha256_hex(
            &self.anchor,
        )]))
    }

    /// None: its sources hold nothing but their issuer and rules.
    fn terms(&self, _source: &IdentitySource) -> Vec<String> {
        Vec::new()
    }

    /// None: its CA is the kind's, not a source's.
    fn anchors(&self, _source: &IdentitySource) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn check(&self, settings: &Settings) -> Result<(), String> {
        match settings.get("issuer") {
            Some(serde_json::Value::String(issuer)) if issuer.starts_with("https://") => Ok(()),
            _ => Err("an `example` source names its `issuer`, an https URL".to_owned()),
        }
    }

    fn reads(&self, credential: &Presented<'_>) -> bool {
        credential.client_id.starts_with("example:") && !credential.chain.is_empty()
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
            return Err(Unproved::InvalidClient);
        }
        let name = credential
            .client_id
            .strip_prefix("example:")
            .ok_or(Unproved::InvalidClient)?;
        let subject = format!("example://idp/{name}");
        let named = permguard_host::x509::verify_named(
            credential.chain,
            std::slice::from_ref(&self.anchor),
            None,
            now,
        )
        .map_err(|_| Unproved::InvalidClient)?;
        if !named.uris.contains(&subject) {
            return Err(Unproved::InvalidClient);
        }
        let proof = named.proof();
        Ok(Verified {
            method: "tls_client_auth",
            subjects: vec![Subject {
                form: RuleForm::Uri,
                value: subject,
            }],
            certificate: Some(CertificateProof {
                thumbprint: proof.certificate,
                key: proof.key,
                anchor: proof.anchor,
                serial: proof.serial,
            }),
            not_after: Some(proof.not_after),
            asserted: None,
        })
    }
}

/// The development Authority Plane the composition runs as.
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";

/// The identity pool `default` of `platform`, the people's and the workloads'.
const POOL: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default";

/// The source of this crate's kind its backend holds, of `platform`, of type `administration`: its
/// rule maps `example://idp/<name>` to a person of `platform`'s pool.
fn example_source() -> IdentitySource {
    let serde_json::Value::Object(settings) = serde_json::json!({
        "issuer": "https://idp.example",
        "map": [{
            "uri": "example://idp/{name}",
            "permguard": format!("{POOL}/identity/{{name}}"),
        }],
    }) else {
        unreachable!("an object")
    };
    IdentitySource {
        tenant: Tenant::Platform,
        name: "example-idp".to_owned(),
        r#type: Some(TenantType::Administration),
        kind: "example".to_owned(),
        state: SourceState::Active,
        settings,
        material: None,
    }
}

/// A person of `platform`, of type `application`, exact, its subject `example://idp/<name>`,
/// admitting `source`.
fn person(name: &str, source: &str) -> Identity {
    Identity {
        tenant: Tenant::Platform,
        name: name.to_owned(),
        r#type: Some(TenantType::Application),
        identifier: subject::Subject::parse(&format!("{POOL}/identity/{name}")).expect("a key"),
        subject: Some(format!("example://idp/{name}")),
        sources: vec![SourceRef {
            tenant: Tenant::Platform,
            name: source.to_owned(),
        }],
        state: IdentityState::Active,
        description: String::new(),
        assignments: Vec::new(),
        created_at: 1,
        updated_at: 1,
    }
}

/// The backends of this crate, with `kinds` beside Community's: the source of this crate's kind,
/// lucia admitting it, and mario admitting another; and an `x509` source of the issuer's CA
/// `anchor`, so the Authority Plane's listener takes the certificates it signs.
fn backends(kinds: Vec<Arc<dyn IdentitySourceKind>>, anchor: &str) -> Backends {
    backends_of(kinds, anchor).0
}

/// [`backends`], and the memory they keep the identities in.
fn backends_of(kinds: Vec<Arc<dyn IdentitySourceKind>>, anchor: &str) -> (Backends, Arc<Memory>) {
    let memory = Arc::new(Memory::default());
    let source = example_source();
    let serde_json::Value::Object(settings) = serde_json::json!({ "anchor": { "pem": anchor } })
    else {
        unreachable!("an object")
    };
    let certificates = IdentitySource {
        tenant: Tenant::Platform,
        name: "example-ca".to_owned(),
        r#type: Some(TenantType::Administration),
        kind: "x509".to_owned(),
        state: SourceState::Active,
        settings,
        material: None,
    };
    memory.sources().change(
        None,
        [source, certificates]
            .into_iter()
            .map(|source| ((source.tenant, source.name.clone()), source))
            .collect(),
        Vec::new(),
    );
    memory.identities().change(
        None,
        ["lucia", "mario"]
            .into_iter()
            .map(|name| {
                let mut identity = person(
                    name,
                    if name == "lucia" {
                        "example-idp"
                    } else {
                        "other-idp"
                    },
                );
                identity.assignments = vec![Assignment {
                    id: "0198f2aa-0000-7000-8000-0000000000a1".to_owned(),
                    resource: subject::Subject::parse(CONTROL_PLANE).expect("a key"),
                    permission: LEDGER_BROWSER.to_owned(),
                    selector: "plane/control/tenant/platform/profile/native/*".to_owned(),
                }];
                ((identity.tenant, identity.name.clone()), identity)
            })
            .collect(),
        Vec::new(),
    );
    (
        Backends {
            identities: memory.clone(),
            identity_sources: memory.clone(),
            permissions: Arc::new(Catalog),
            kinds,
        },
        memory,
    )
}

/// A loopback port reserved for this test ([`permguard_conformance::ports`]).
fn free_port() -> u16 {
    permguard_conformance::ports::free_port().expect("a free loopback port")
}

/// A development Authority Plane alone in `dir`, its listener on `port`, as the binary's tests
/// configure it.
fn configure(dir: &std::path::Path, port: u16) -> std::path::PathBuf {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("the scratch directory is created");
    permguard_host::platform::testing::record(&format!("https://localhost:{port}"))
        .and_then(|record| permguard_host::platform::testing::keep(dir, &record))
        .expect("the platform record");
    let path = dir.join("config.yml");
    std::fs::write(
        &path,
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             working_dir: {}\n\
             host:\n  addr: 127.0.0.1:{}\n\
             runtime:\n  planes: [authority]\n\
             platform:\n  url: https://localhost:{}\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: tls/ca.pem\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{port}, \
             public_url: \"https://localhost:{port}\", \
             tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n",
            dir.display(),
            free_port(),
            free_port(),
        ),
    )
    .expect("the config writes");
    path
}

/// Serves the Authority Plane composed over `backends` until `stop` is sent, in a server of the
/// Permguard Host as a product's own binary composes it.
async fn serve(
    path: &std::path::Path,
    backends: Backends,
    stop: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    let app = PlaneServer::new(
        ProductIdentity::new(
            "example-authority-plane",
            "Example Authority Plane",
            brand::PERMGUARD_TAGLINE,
            "An Authority Plane composed of backends of its own",
            brand::PERMGUARD_ART,
        ),
        build_settings(build::VERSION),
    )
    .with_plane(
        permguard_authority_plane_server::module_with(backends),
        addresses_for_plane("authority").expect("authority plane addresses are known"),
    )
    .compose()
    // Every Host reads the Platform Plane's document, and the Authority Plane's keys, with it.
    .with_authority_client();
    let config = app.config(path)?;
    app.serve_until(&config, path, async move {
        let _ = stop.await;
    })
    .await
}

/// The discovery document of the listener on `port`, read under the authority `ca` as a client
/// reads it; `None` when it does not answer one yet.
fn discovered(ca: std::path::PathBuf, port: u16) -> Option<serde_json::Value> {
    let client = permguard_client::http::Client::new(
        std::time::Duration::from_secs(5),
        permguard_client::tls::TlsOptions {
            ca_file: Some(ca),
            ..permguard_client::tls::TlsOptions::default()
        },
        true,
    )
    .ok()?;
    let endpoint =
        permguard_client::endpoint::Endpoint::parse(&format!("https://localhost:{port}")).ok()?;
    let answer = client
        .get(&endpoint, "/.well-known/server-configuration")
        .ok()?;
    serde_json::from_str(&answer.body).ok()
}

/// The discovery document the listener on `port` answers, over the TLS of the volume in `dir`.
async fn discovery(dir: &std::path::Path, port: u16) -> Option<serde_json::Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        let ca = dir.join("tls").join("ca.pem");
        let answered = tokio::task::spawn_blocking(move || discovered(ca, port))
            .await
            .expect("the discovery read's task");
        if let Some(document) = answered
            && document["state"] == "serving"
        {
            return Some(document);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    None
}

/// The issuer's certificate for `example://idp/<name>` and its key, written as PEM files in `dir`.
fn issued(issuer: &permguard_host::x509::testing::Ca, dir: &std::path::Path, name: &str) {
    use base64::Engine as _;
    let (der, key) = issuer.issue(&format!("example://idp/{name}"));
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64"))
        .collect();
    std::fs::write(
        dir.join(format!("{name}.pem")),
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        ),
    )
    .expect("the certificate writes");
    std::fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).expect("the key writes");
}

/// What `/token` on `port` answers the client `example:<name>` presenting the certificate `shown`
/// wrote in `dir`, toward `resource` when it names one: its status and body.
async fn token(
    dir: &std::path::Path,
    port: u16,
    name: &str,
    shown: &str,
    resource: Option<&str>,
) -> (u16, serde_json::Value) {
    let ca = dir.join("tls").join("ca.pem");
    let mut form = format!("grant_type=client_credentials&client_id=example:{name}");
    if let Some(resource) = resource {
        form.push_str(&format!("&resource={resource}"));
    }
    let (certificate, key) = (
        dir.join(format!("{shown}.pem")),
        dir.join(format!("{shown}.key")),
    );
    let answered = tokio::task::spawn_blocking(move || {
        let wire = Wire::new(
            &format!("https://localhost:{port}"),
            Some(&ca),
            None,
            &certificate,
            None,
            &key,
        )?;
        wire.send(&Request {
            method: "POST",
            path: "/authority/v1/token",
            headers: Vec::new(),
            form: Some(form),
            credential: true,
        })
    })
    .await
    .expect("the request's task")
    .expect("/token answers");
    (answered.status, answered.json().expect("a JSON body"))
}

/// The claims of a JWT, its payload decoded.
fn claims(jwt: &str) -> serde_json::Value {
    use base64::Engine as _;
    let payload = jwt.split('.').nth(1).expect("a payload");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON claims")
}

/// ARCH-012: an Authority Plane composed with `module_with(Backends)`, backends of this crate for
/// the three ports and a kind of source of this crate, serves; its discovery document declares
/// Community's kinds and this crate's, with the schema of its settings; `/token` issues a token to
/// lucia, an identity of this crate's directory proved by a source of this crate's kind, bound to
/// the certificate she showed, carrying what the permission this crate's catalogue adds gives
/// her, and refuses mario, whose identity does not admit that source
/// (SEC-053), and lucia's name on mario's certificate, both `invalid_client`.
#[tokio::test(flavor = "multi_thread")]
async fn arch_012_a_composition_of_backends_and_a_kind_of_its_own_serves() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-composition-{}",
        std::process::id()
    ));
    let port = free_port();
    let path = configure(&dir, port);
    let issuer = permguard_host::x509::testing::Ca::new("example issuer", None);
    for name in ["lucia", "mario"] {
        issued(&issuer, &dir, name);
    }
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (ended, (document, lucia, browsing, mario, wrong)) = tokio::join!(
        serve(
            &path,
            backends(
                vec![Arc::new(Example::named("example", issuer.der()))],
                &issuer.pem(),
            ),
            stopped,
        ),
        async {
            let document = discovery(&dir, port).await;
            let lucia = token(&dir, port, "lucia", "lucia", None).await;
            let browsing = token(&dir, port, "lucia", "lucia", Some(CONTROL_PLANE)).await;
            let mario = token(&dir, port, "mario", "mario", None).await;
            let wrong = token(&dir, port, "lucia", "mario", None).await;
            let _ = stop.send(());
            (document, lucia, browsing, mario, wrong)
        }
    );
    let _ = std::fs::remove_dir_all(&dir);
    let document = document.expect("the composition serves its discovery document");
    ended.expect("the composition stops cleanly");
    let (status, answer) = lucia;
    assert_eq!(status, 200, "{answer}");
    let issued = claims(answer["access_token"].as_str().expect("a token"));
    assert_eq!(issued["sub"], format!("{POOL}/identity/lucia"));
    assert_eq!(issued["aud"], AUTHORITY_PLANE);
    assert_eq!(
        issued["permguard_identity_source"],
        serde_json::json!({
            "name": "example-idp",
            "tenant": "platform",
            "method": "tls_client_auth",
            "subject": "example://idp/lucia",
        })
    );
    assert!(
        issued["cnf"]["x5t#S256"].is_string(),
        "bound to the certificate shown: {issued}"
    );
    assert_eq!(
        issued["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "application"})
    );
    let (status, answer) = browsing;
    assert_eq!(status, 200, "{answer}");
    let browsing = claims(answer["access_token"].as_str().expect("a token"));
    assert_eq!(browsing["aud"], CONTROL_PLANE);
    assert_eq!(
        browsing["authorization_details"],
        serde_json::json!([{
            "type": "https://permguard.com/authorization-details/scope",
            "selector": "plane/control/tenant/platform/profile/native/*",
            "actions": ["catalog.read"],
        }]),
        "the permission this crate's catalogue adds resolves into its operations"
    );
    for (status, answer) in [mario, wrong] {
        assert_eq!(status, 401, "{answer}");
        assert_eq!(answer["error"], "invalid_client", "{answer}");
    }
    let kinds: Vec<&str> = document["identity_source_kinds"]
        .as_array()
        .expect("kinds")
        .iter()
        .map(|kind| kind["kind"].as_str().expect("a name"))
        .collect();
    assert_eq!(kinds, ["x509", "spiffe", "oidc", "example"]);
    assert_eq!(
        document["identity_source_kinds"][3]["settings_schema"]["required"],
        serde_json::json!(["issuer"])
    );
}

/// A composition that serves a kind twice, here one named as Community's `x509`, refuses the
/// start and names the kind.
#[tokio::test(flavor = "multi_thread")]
async fn a_kind_served_twice_refuses_the_start() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-composition-twice-{}",
        std::process::id()
    ));
    let port = free_port();
    let path = configure(&dir, port);
    let (_stop, stopped) = tokio::sync::oneshot::channel();
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        serve(
            &path,
            backends(vec![Arc::new(Example::named("x509", Vec::new()))], ""),
            stopped,
        ),
    )
    .await
    .expect("the start ends")
    .expect_err("refused");
    let _ = std::fs::remove_dir_all(&dir);
    let said = format!("{refused:#}");
    assert!(
        said.contains("the Identity Source kind `x509` is served twice"),
        "{said}"
    );
}

/// A local issuer of JWTs: one ES256 key, its JWK, and the JWTs it signs.
struct Issuer(ring::signature::EcdsaKeyPair);

impl Issuer {
    fn new() -> Self {
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        let random = ring::rand::SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).expect("a key");
        Self(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("a key"),
        )
    }

    fn jwk(&self) -> serde_json::Value {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        let point = self.0.public_key().as_ref();
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        serde_json::json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "kid": "k-1",
            "x": encode(&point[1..33]), "y": encode(&point[33..]),
        })
    }

    /// A JWT of `subject` with `jti`, for five minutes.
    fn jwt(&self, subject: &str, jti: &str) -> String {
        use base64::Engine as _;
        let encode = |text: String| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        let now = permguard_core::time::unix_now();
        let signing = format!(
            "{}.{}",
            encode(serde_json::json!({ "alg": "ES256", "kid": "k-1" }).to_string()),
            encode(
                serde_json::json!({
                    "iss": "https://idp.acme.com", "aud": "permguard-token-endpoint",
                    "sub": subject, "jti": jti, "iat": now, "exp": now + 300,
                })
                .to_string()
            )
        );
        let signature = self
            .0
            .sign(&ring::rand::SystemRandom::new(), signing.as_bytes())
            .expect("signed");
        format!(
            "{signing}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.as_ref())
        )
    }
}

/// `req1-iam-community.md` Present the JWT at `/token`, CLI (`credential.jwt.file`): a client
/// whose credential is a JWT of an `oidc` source in a file, read again for every token, gets over
/// HTTPS a token bound by DPoP to the key it holds, the JWT a client assertion; the same JWT again
/// is refused as spent, which the client reports as a JWT to replace; a new JWT in the file gets
/// the next token.
#[tokio::test(flavor = "multi_thread")]
async fn a_jwt_in_a_file_gets_a_dpop_bound_token_end_to_end() {
    use permguard_client::credentials::Listener;
    use permguard_client::dpop::ProofKey;
    use permguard_client::tls::TlsOptions;
    use permguard_client::token_source::{
        AuthorityPlane, Credential, Jwt, Profile, Renewal, TokenSource,
    };

    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-composition-jwt-{}",
        std::process::id()
    ));
    let port = free_port();
    let path = configure(&dir, port);
    let issuer = Issuer::new();
    let backends = backends(Vec::new(), "");
    let serde_json::Value::Object(settings) = serde_json::json!({
        "issuer": "https://idp.acme.com",
        "audience": "permguard-token-endpoint",
        "algorithms": ["ES256"],
        "map": [{
            "subject": "pipeline/{name}",
            "permguard": format!("{POOL}/workload/{{name}}"),
        }],
    }) else {
        unreachable!("an object")
    };
    let corp_idp = IdentitySource {
        tenant: Tenant::Platform,
        name: "corp-idp".to_owned(),
        r#type: Some(TenantType::Administration),
        kind: "oidc".to_owned(),
        state: SourceState::Active,
        settings,
        material: Some(serde_json::json!({
            "jwks_at": permguard_core::time::unix_now(),
            "keys": [issuer.jwk()],
        })),
    };
    backends
        .identity_sources
        .change(
            None,
            IdentitySourcesChange {
                written: vec![corp_idp],
                removed: Vec::new(),
            },
            "test",
            1,
        )
        .expect("corp-idp");
    // billing, a pipeline of `platform`, of type `application`: a workload, its credential the JWT its
    // issuer's agent writes (`req1-iam-community.md` A tenant's workloads).
    let billing = Identity {
        name: "billing".to_owned(),
        identifier: subject::Subject::parse(&format!("{POOL}/workload/billing")).expect("a key"),
        subject: Some("pipeline/billing".to_owned()),
        ..person("billing", "corp-idp")
    };
    backends
        .identities
        .change(
            None,
            IdentitiesChange {
                written: vec![billing],
                removed: Vec::new(),
            },
            "test",
            1,
        )
        .expect("billing");
    let jwt_file = dir.join("billing.jwt");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let tls = TlsOptions {
        ca_file: Some(dir.join("tls").join("ca.pem")),
        ..TlsOptions::default()
    };
    let key = ProofKey::new_p256().expect("a key");
    let (ended, outcome) = tokio::join!(serve(&path, backends, stopped), async {
        discovery(&dir, port)
            .await
            .expect("the Authority Plane serves");
        std::fs::write(&jwt_file, issuer.jwt("pipeline/billing", "jti-1")).expect("the JWT file");
        let read_from = jwt_file.clone();
        let source = TokenSource::new(
            AuthorityPlane::at(&format!("https://localhost:{port}")),
            Credential::Jwt(Jwt::provider(move || {
                std::fs::read_to_string(&read_from)
                    .map(zeroize::Zeroizing::new)
                    .map_err(|error| error.to_string())
            })),
            None,
            Renewal::Cli,
            tls,
        )
        .expect("a source")
        .bound_to(ProofKey::p256(&key).expect("the key"))
        .expect("bound");
        let jkt = ProofKey::p256(&key).expect("the key").jkt().to_owned();
        let outcome = tokio::task::spawn_blocking(move || {
            let first = source.issue(None, Listener::Tls, None);
            let replayed = source.issue(None, Listener::Tls, None);
            std::fs::write(&jwt_file, issuer.jwt("pipeline/billing", "jti-2")).expect("a new JWT");
            let renewed = source.issue(None, Listener::Tls, None);
            let mtls = source.profile(Listener::Mtls).map(drop);
            (first, replayed, renewed, mtls, jkt)
        })
        .await
        .expect("the client's task");
        let _ = stop.send(());
        outcome
    });
    let _ = std::fs::remove_dir_all(&dir);
    ended.expect("the composition stops cleanly");
    let (first, replayed, renewed, mtls, jkt) = outcome;
    let first = first.expect("a token for the JWT");
    assert_eq!(first.profile, Profile::Dpop);
    let token = claims(std::str::from_utf8(first.token.expose()).expect("text"));
    assert_eq!(token["sub"], format!("{POOL}/workload/billing"));
    assert_eq!(token["cnf"], serde_json::json!({ "jkt": jkt }));
    assert_eq!(
        token["permguard_identity_source"]["method"],
        "private_key_jwt"
    );
    // A workload's token carries its tenant and lives ten minutes (SEC-066).
    assert_eq!(token["permguard_tenant"]["id"], "platform", "{token}");
    assert!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat") <= 600,
        "{token}"
    );
    let replayed = replayed.expect_err("a JWT is spent at /token");
    assert_eq!(replayed.reason, "invalid_client");
    assert!(
        replayed.detail.contains("replace it with a new one"),
        "{}",
        replayed.detail
    );
    renewed.expect("a new JWT in the file gets the next token");
    assert!(mtls.is_err(), "a JWT reaches TLS listeners only");
}

/// req5 P8: behind an identity directory that answers each read after a second and a half, token
/// requests at `/token`, as many at once as the Authority Plane's store pool holds and more than
/// the runtime's workers, hold threads of the pool and never a worker; one more is refused at once,
/// `overloaded` (503). The pool is the process's, made here first with two slots, as the plane's
/// composition then takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_identity_directory_holds_the_pool_and_never_the_workers() {
    // Longer than the other planes' 1.5 s: each request here is a whole token request over TLS,
    // which on a loaded runner may take longer than the 375 ms a quarter of 1.5 s gives the second
    // one to reach the pool while the first still holds it.
    const SLOW: std::time::Duration = std::time::Duration::from_millis(5000);
    let pool = permguard_host::blocking::store(
        permguard_host::blocking::Store::AuthorityPlane,
        &permguard_core::Config::from_layers(
            permguard_core::config::BuildSettings::new(
                "0.0.0-test",
                "2022",
                "Nitro Agility S.r.l.",
            ),
            Vec::<String>::new(),
            permguard_core::config::Layers::new().with_environment([(
                permguard_core::config::SETTING_MAX_BLOCKING.to_owned(),
                "2".to_owned(),
            )]),
        )
        .expect("a configuration"),
        &permguard_core::Metrics::none(),
    );
    assert_eq!(pool.capacity(), 2, "the process's pool, made here first");
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-slow-directory-{}",
        std::process::id()
    ));
    let port = free_port();
    let path = configure(&dir, port);
    let issuer = permguard_host::x509::testing::Ca::new("example issuer", None);
    issued(&issuer, &dir, "lucia");
    let (backends, memory) = backends_of(
        vec![Arc::new(Example::named("example", issuer.der()))],
        &issuer.pem(),
    );
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (ended, ()) = tokio::join!(serve(&path, backends, stopped), async {
        discovery(&dir, port)
            .await
            .expect("the composition serves its discovery document");
        let (status, answer) = token(&dir, port, "lucia", "lucia", None).await;
        assert_eq!(status, 200, "served before the directory is slow: {answer}");
        memory.slow.store(
            u64::try_from(SLOW.as_millis()).expect("milliseconds"),
            std::sync::atomic::Ordering::SeqCst,
        );
        let dir = Arc::new(dir.clone());
        permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
            &pool,
            SLOW,
            "temporarily_unavailable",
            || {
                let dir = Arc::clone(&dir);
                async move {
                    let (status, answer) = token(&dir, port, "lucia", "lucia", None).await;
                    (status, answer.to_string().into_bytes())
                }
            },
        )
        .await;
        memory.slow.store(0, std::sync::atomic::Ordering::SeqCst);
        let _ = stop.send(());
    });
    let _ = std::fs::remove_dir_all(&dir);
    ended.expect("the composition stops cleanly");
}
