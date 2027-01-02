// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the composition's tests share: backends of this crate for the three ports and an Identity
//! Source kind of its own, and an Authority Plane composed over them with `module_with(Backends)`,
//! served and asked at `/token`.
//!
//! | Here               | What it is                                                              |
//! | ------------------ | ----------------------------------------------------------------------- |
//! | [`Memory`]         | the identities and the sources, in memory, at one revision each         |
//! | [`Catalog`]        | Permguard's permission catalogue, and one permission of its own         |
//! | [`Example`]        | a kind of source of this crate: `example`, its settings an `issuer`, its |
//! |                    | certificates the issuer's CA signs                                      |
//!
//! Each test target compiles this module and uses part of it.

#![allow(clippy::expect_used, dead_code)]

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
    BackendError, Backends, Heavy, IdentitiesChange, IdentityDirectory, IdentitySourceRegistry,
    IdentitySourcesChange, PermissionCatalog,
};
use permguard_authority_plane::subject;
use permguard_conformance::authority_plane::wire::{Request, Wire};
use permguard_core::extension::{CertificateProof, Presented, Unproved};
use permguard_core::identifier::{PermguardId, Tenant, TenantType};
use permguard_core::{ProductIdentity, brand, build};
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;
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
pub struct Memory {
    identities: Mutex<Held<Identity>>,
    sources: Mutex<Held<IdentitySource>>,
    pub slow: std::sync::atomic::AtomicU64,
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

    fn past_one_change(&self, _change: &IdentitiesChange) -> Result<Option<Heavy>, BackendError> {
        Ok(None)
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

    fn past_one_change(
        &self,
        _change: &IdentitySourcesChange,
    ) -> Result<Option<Heavy>, BackendError> {
        Ok(None)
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
pub const CONTROL_PLANE: &str =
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
pub struct Example {
    name: &'static str,
    schema: serde_json::Value,
    /// The issuer's CA certificate, DER.
    anchor: Vec<u8>,
}

impl Example {
    pub fn named(name: &'static str, anchor: Vec<u8>) -> Self {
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
        Some(BTreeSet::from([permguard_host_core::x509::sha256_hex(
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
        let named = permguard_host_core::x509::verify_named(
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
                path: proof.path,
            }),
            not_after: Some(proof.not_after),
            asserted: None,
        })
    }
}

/// The development Authority Plane the composition runs as.
pub const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";

/// The identity pool `default` of `platform`, the people's and the workloads'.
pub const POOL: &str =
    "permguard://cluster.local/global/local-region/platform/identity-pool/default";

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
pub fn person(name: &str, source: &str) -> Identity {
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
pub fn backends(kinds: Vec<Arc<dyn IdentitySourceKind>>, anchor: &str) -> Backends {
    backends_of(kinds, anchor).0
}

/// [`backends`], and the memory they keep the identities in.
pub fn backends_of(
    kinds: Vec<Arc<dyn IdentitySourceKind>>,
    anchor: &str,
) -> (Backends, Arc<Memory>) {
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
pub fn free_port() -> u16 {
    permguard_conformance::ports::free_port().expect("a free loopback port")
}

/// A development Authority Plane alone in `dir`, its listener on `port`, as the binary's tests
/// configure it.
pub fn configure(dir: &std::path::Path, port: u16) -> std::path::PathBuf {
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
pub async fn serve(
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
    let client = permguard_peer_client::http::Client::new(
        std::time::Duration::from_secs(5),
        permguard_peer_client::tls::TlsOptions {
            ca_file: Some(ca),
            ..permguard_peer_client::tls::TlsOptions::default()
        },
        true,
    )
    .ok()?;
    let endpoint =
        permguard_peer_client::endpoint::Endpoint::parse(&format!("https://localhost:{port}"))
            .ok()?;
    let answer = client
        .get(&endpoint, "/.well-known/server-configuration")
        .ok()?;
    serde_json::from_str(&answer.body).ok()
}

/// The discovery document the listener on `port` answers, over the TLS of the volume in `dir`.
pub async fn discovery(dir: &std::path::Path, port: u16) -> Option<serde_json::Value> {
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
pub fn issued(issuer: &permguard_host_core::x509::testing::Ca, dir: &std::path::Path, name: &str) {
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
pub async fn token(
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
        // The address the Plane listens on, its certificate checked for `localhost`: on Windows
        // `localhost` resolves to `::1` first, which nothing listens on and which Windows refuses
        // only after its SYN retries, about 2 s, longer than a slow store's test gives a request.
        let wire = Wire::new(
            &format!("https://127.0.0.1:{port}"),
            Some(&ca),
            Some("localhost"),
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
pub fn claims(jwt: &str) -> serde_json::Value {
    use base64::Engine as _;
    let payload = jwt.split('.').nth(1).expect("a payload");
    serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .expect("base64url"),
    )
    .expect("JSON claims")
}
