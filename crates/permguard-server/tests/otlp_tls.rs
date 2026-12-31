// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SEC-071 (`req4-egress-proxy-otlp-tls.md` Part 1): the OTLP exporter verifies its collector.
//!
//! Each test builds the span pipeline a server installs, [`logging::span_pipeline`], against an
//! OTLP collector served in the test on a loopback port, over TLS under a CA made for the test or
//! in the clear, and reads what the collector received. Every record the process logs, at every
//! level, is kept, so a test can show that a header or a key never reached one.

#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use opentelemetry::trace::{Tracer as _, TracerProvider as _};
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::{
    TraceService, TraceServiceServer,
};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use permguard_core::config::{
    SETTING_ASSURANCE_PROFILE, SETTING_OTEL_ENABLED, SETTING_OTEL_ENDPOINT,
    SETTING_OTEL_HEADERS_REF, SETTING_OTEL_TLS_CA, SETTING_OTEL_TLS_CERT, SETTING_OTEL_TLS_KEY,
};
use permguard_core::{BuildSettings, Config, Layers, SecretStore};
use permguard_host_core::x509::testing::Ca;
use permguard_server::logging;
use permguard_std::secrets::DirectorySecretStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Every record logged in this process, by any thread, at any level, `log` records included.
fn logged() -> &'static Mutex<Vec<u8>> {
    static LOGGED: OnceLock<&'static Mutex<Vec<u8>>> = OnceLock::new();
    LOGGED.get_or_init(|| {
        let logged: &'static Mutex<Vec<u8>> = Box::leak(Box::new(Mutex::new(Vec::new())));
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Kept(logged))
            .try_init()
            .expect("the only subscriber of this test binary");
        logged
    })
}

/// A writer into the kept records.
struct Kept(&'static Mutex<Vec<u8>>);

impl std::io::Write for Kept {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("not poisoned")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether `secret` reached a record logged so far: as text, or as the bytes a `Debug` of it
/// prints.
fn reached_a_log(secret: &[u8]) -> bool {
    let logged = String::from_utf8_lossy(&logged().lock().expect("not poisoned")).into_owned();
    let text = String::from_utf8_lossy(secret);
    let debug = format!("{:?}", &secret[..secret.len().min(24)]);
    logged.contains(text.as_ref()) || logged.contains(debug.trim_end_matches(']'))
}

/// What a collector received: the name of every span and every header of every export.
#[derive(Default)]
struct Received {
    spans: Mutex<Vec<String>>,
    headers: Mutex<Vec<(String, String)>>,
}

impl Received {
    fn spans(&self) -> Vec<String> {
        self.spans.lock().expect("not poisoned").clone()
    }

    fn header(&self, name: &str) -> Vec<String> {
        self.headers
            .lock()
            .expect("not poisoned")
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }
}

struct Sink(Arc<Received>);

#[tonic::async_trait]
impl TraceService for Sink {
    async fn export(
        &self,
        request: tonic::Request<ExportTraceServiceRequest>,
    ) -> Result<tonic::Response<ExportTraceServiceResponse>, tonic::Status> {
        let headers = request.metadata().clone().into_headers();
        self.0
            .headers
            .lock()
            .expect("not poisoned")
            .extend(headers.iter().map(|(key, value)| {
                (
                    key.to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            }));
        self.0.spans.lock().expect("not poisoned").extend(
            request
                .into_inner()
                .resource_spans
                .into_iter()
                .flat_map(|resource| resource.scope_spans)
                .flat_map(|scope| scope.spans)
                .map(|span| span.name),
        );
        Ok(tonic::Response::new(ExportTraceServiceResponse {
            partial_success: None,
        }))
    }
}

/// An OTLP collector on a loopback port, over TLS with `tls`, in the clear without: its address and
/// what it receives. A connection whose handshake either side refuses is served nothing.
async fn collector(tls: Option<rustls::ServerConfig>) -> (SocketAddr, Arc<Received>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port");
    let address = listener.local_addr().expect("bound");
    let received = Arc::new(Received::default());
    let service = TraceServiceServer::new(Sink(Arc::clone(&received)));
    let server = tonic::transport::Server::builder().add_service(service);
    match tls {
        Some(mut config) => {
            config.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let incoming = async_stream::stream! {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        continue;
                    };
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        yield Ok::<_, std::io::Error>(tls);
                    }
                }
            };
            tokio::spawn(server.serve_with_incoming(incoming));
        }
        None => {
            let incoming = tonic::transport::server::TcpIncoming::from(listener);
            tokio::spawn(server.serve_with_incoming(incoming));
        }
    }
    (address, received)
}

/// A certificate `ca` signs for `names`, with the extended key usage `usage`: its PEM and its key's.
fn issued(
    ca: &Ca,
    names: &[rcgen::SanType],
    usage: rcgen::ExtendedKeyUsagePurpose,
) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "otlp");
    params.subject_alt_names = names.to_vec();
    params.extended_key_usages = vec![usage];
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let certificate = params.signed_by(&key, &issuer).expect("signed");
    (certificate.pem(), key.serialize_pem())
}

/// The collector's certificate, for the address the exporter dials.
fn loopback(ca: &Ca) -> (String, String) {
    issued(
        ca,
        &[rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))],
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    )
}

/// A collector's TLS serving `served`, asking for a client certificate under `clients` when given.
fn serving(served: &(String, String), clients: Option<&Ca>) -> rustls::ServerConfig {
    let provider = permguard_tls::provider();
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("the versions");
    let builder = match clients {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(ca.der())).expect("a root");
            builder.with_client_cert_verifier(
                rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .expect("a verifier"),
            )
        }
        None => builder.with_no_client_auth(),
    };
    builder
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(served.0.as_bytes()).expect("a certificate")],
            PrivateKeyDer::from_pem_slice(served.1.as_bytes()).expect("a key"),
        )
        .expect("a TLS configuration")
}

/// A directory of the test's files, emptied.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("permguard-otlp-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("a directory");
        Self(path)
    }

    /// Writes `content` to `name`, readable by its owner alone where the platform says so (a
    /// directory secret store refuses a file others may write).
    fn write(&self, name: &str, content: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, content).expect("written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("owner only");
        }
        path.display().to_string()
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The configuration of an exporter that is on, `settings` beside it.
fn config(settings: &[(&str, &str)]) -> Config {
    let mut all = vec![(SETTING_OTEL_ENABLED, "true")];
    all.extend_from_slice(settings);
    Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(
            all.iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>(),
        ),
    )
    .expect("the layers build a config")
}

/// Builds the pipeline of `config`, ends one span named `name` and flushes it: what the flush
/// answered, the export's failure when it failed.
async fn export(
    config: &Config,
    secrets: Option<&dyn SecretStore>,
    name: &'static str,
) -> Result<(), String> {
    let _ = logged();
    let provider = logging::span_pipeline(config, secrets).expect("the pipeline builds");
    provider.tracer("sec-071").in_span(name, |_| {});
    tokio::task::spawn_blocking(move || {
        let flushed = provider.force_flush();
        let _ = provider.shutdown();
        flushed.map_err(|error| error.to_string())
    })
    .await
    .expect("the flush returns")
}

/// The refusal building the pipeline of `config` gives, in full.
async fn refused(config: &Config, secrets: Option<&dyn SecretStore>) -> String {
    let _ = logged();
    format!(
        "{:#}",
        logging::span_pipeline(config, secrets).expect_err("refused at the start")
    )
}

/// SEC-071: a collector under `otel.tls.ca` receives spans; one whose certificate another CA
/// signed receives none, and its spans are dropped and counted.
#[tokio::test(flavor = "multi_thread")]
async fn sec_071_a_collector_under_the_named_ca_receives_spans_and_one_under_another_none() {
    let scratch = Scratch::new("ca");
    let named = Ca::new("collector CA", None);
    let another = Ca::new("another CA", None);
    let ca = scratch.write("collector-ca.pem", &named.pem());

    let (address, received) = collector(Some(serving(&loopback(&named), None))).await;
    let endpoint = format!("https://{address}");
    let trusted = config(&[
        (SETTING_OTEL_ENDPOINT, &endpoint),
        (SETTING_OTEL_TLS_CA, &ca),
    ]);
    export(&trusted, None, "under-the-named-ca")
        .await
        .expect("the collector receives the span");
    assert_eq!(received.spans(), ["under-the-named-ca"]);

    let (address, received) = collector(Some(serving(&loopback(&another), None))).await;
    let endpoint = format!("https://{address}");
    let elsewhere = config(&[
        (SETTING_OTEL_ENDPOINT, &endpoint),
        (SETTING_OTEL_TLS_CA, &ca),
    ]);
    let dropped = logging::dropped_spans();
    export(&elsewhere, None, "under-another-ca")
        .await
        .expect_err("the collector is not verified");
    assert!(received.spans().is_empty(), "{:?}", received.spans());
    assert!(logging::dropped_spans() > dropped, "the span is counted");
}

/// SEC-071: the collector's certificate is checked against the endpoint's host; a certificate of
/// the named CA for another name receives nothing.
#[tokio::test(flavor = "multi_thread")]
async fn sec_071_a_collector_with_the_wrong_name_receives_none() {
    let scratch = Scratch::new("name");
    let named = Ca::new("collector CA", None);
    let ca = scratch.write("collector-ca.pem", &named.pem());
    let other_name = issued(
        &named,
        &[
            rcgen::SanType::DnsName(
                rcgen::string::Ia5String::try_from("otel-collector.example").expect("a name"),
            ),
            rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2))),
        ],
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    );

    let (address, received) = collector(Some(serving(&other_name, None))).await;
    let endpoint = format!("https://{address}");
    let config = config(&[
        (SETTING_OTEL_ENDPOINT, &endpoint),
        (SETTING_OTEL_TLS_CA, &ca),
    ]);
    export(&config, None, "for-another-name")
        .await
        .expect_err("the name is not the collector's");
    assert!(received.spans().is_empty(), "{:?}", received.spans());
}

/// SEC-071: a collector that asks for a client certificate receives spans from an exporter that
/// shows `otel.tls.cert` and `otel.tls.key`, and none from one that shows nothing.
#[tokio::test(flavor = "multi_thread")]
async fn sec_071_a_collector_asking_for_a_client_certificate_receives_spans_with_it_alone() {
    let scratch = Scratch::new("client");
    let named = Ca::new("collector CA", None);
    let clients = Ca::new("clients CA", None);
    let ca = scratch.write("collector-ca.pem", &named.pem());
    let (certificate, key) = issued(
        &clients,
        &[rcgen::SanType::DnsName(
            rcgen::string::Ia5String::try_from("permguard-host.example").expect("a name"),
        )],
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    let certificate = scratch.write("collector-client.pem", &certificate);
    let key = scratch.write("collector-client.key", &key);

    let (address, received) = collector(Some(serving(&loopback(&named), Some(&clients)))).await;
    let endpoint = format!("https://{address}");
    let showing = config(&[
        (SETTING_OTEL_ENDPOINT, &endpoint),
        (SETTING_OTEL_TLS_CA, &ca),
        (SETTING_OTEL_TLS_CERT, &certificate),
        (SETTING_OTEL_TLS_KEY, &key),
    ]);
    export(&showing, None, "showing-a-certificate")
        .await
        .expect("the collector receives the span");
    assert_eq!(received.spans(), ["showing-a-certificate"]);

    let showing_nothing = config(&[
        (SETTING_OTEL_ENDPOINT, &endpoint),
        (SETTING_OTEL_TLS_CA, &ca),
    ]);
    export(&showing_nothing, None, "showing-nothing")
        .await
        .expect_err("the collector refuses the handshake");
    assert_eq!(received.spans(), ["showing-a-certificate"]);
}

/// SEC-071: the headers `otel.headers_ref` names reach the collector, decoded as the exporter's
/// own variable writes them, and neither they nor the client key reach any log.
#[tokio::test(flavor = "multi_thread")]
async fn sec_071_the_headers_of_headers_ref_reach_the_collector_and_no_log() {
    const TOKEN: &str = "otlp-h3ad3r-s3cr3t-5c1f8e";
    let scratch = Scratch::new("headers");
    let named = Ca::new("collector CA", None);
    let ca = scratch.write("collector-ca.pem", &named.pem());
    let (certificate, key_pem) = issued(
        &named,
        &[rcgen::SanType::DnsName(
            rcgen::string::Ia5String::try_from("permguard-host.example").expect("a name"),
        )],
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    let certificate = scratch.write("collector-client.pem", &certificate);
    let key = scratch.write("collector-client.key", &key_pem);
    let secrets = Scratch::new("headers-secrets");
    secrets.write(
        "otel-collector-headers",
        &format!("authorization=Bearer%20{TOKEN}, x-scope-orgid=acme\n"),
    );
    let store = DirectorySecretStore::new(secrets.path());

    let (address, received) = collector(Some(serving(&loopback(&named), Some(&named)))).await;
    let endpoint = format!("https://{address}");
    let config = config(&[
        (SETTING_OTEL_ENDPOINT, &endpoint),
        (SETTING_OTEL_TLS_CA, &ca),
        (SETTING_OTEL_TLS_CERT, &certificate),
        (SETTING_OTEL_TLS_KEY, &key),
        (SETTING_OTEL_HEADERS_REF, "otel-collector-headers"),
    ]);
    export(&config, Some(&store), "with-headers")
        .await
        .expect("the collector receives the span");
    assert_eq!(received.spans(), ["with-headers"]);
    assert_eq!(
        received.header("authorization"),
        [format!("Bearer {TOKEN}")]
    );
    assert_eq!(received.header("x-scope-orgid"), ["acme"]);

    assert!(
        !logged().lock().expect("not poisoned").is_empty(),
        "the records are kept"
    );
    assert!(!reached_a_log(TOKEN.as_bytes()), "the header reached a log");
    let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("a key");
    assert!(
        !reached_a_log(key_der.secret_der()),
        "the client key reached a log"
    );
    assert!(
        !reached_a_log(key_pem.as_bytes()),
        "the client key reached a log"
    );
}

/// SEC-071 and O5: `regulated` refuses an `http://` collector off loopback at the start, before a
/// span can leave; `production` accepts it; and `regulated` exports to an `http://` collector on
/// loopback.
#[tokio::test(flavor = "multi_thread")]
async fn sec_071_regulated_refuses_an_http_collector_off_loopback_and_production_accepts_it() {
    const OFF_LOOPBACK: &str = "http://otel-collector.observability.svc:4317";
    let why = refused(
        &config(&[
            (SETTING_ASSURANCE_PROFILE, "regulated"),
            (SETTING_OTEL_ENDPOINT, OFF_LOOPBACK),
        ]),
        None,
    )
    .await;
    assert!(why.contains("otel.tls_beyond_loopback"), "{why}");
    assert!(
        why.contains(
            "is `http://` on `otel-collector.observability.svc:4317`, which is not loopback"
        ),
        "{why}"
    );
    for profile in ["production", "development"] {
        let provider = logging::span_pipeline(
            &config(&[
                (SETTING_ASSURANCE_PROFILE, profile),
                (SETTING_OTEL_ENDPOINT, OFF_LOOPBACK),
            ]),
            None,
        )
        .expect(profile);
        let _ = tokio::task::spawn_blocking(move || provider.shutdown()).await;
    }

    let (address, received) = collector(None).await;
    let endpoint = format!("http://{address}");
    export(
        &config(&[
            (SETTING_ASSURANCE_PROFILE, "regulated"),
            (SETTING_OTEL_ENDPOINT, &endpoint),
        ]),
        None,
        "on-loopback",
    )
    .await
    .expect("a loopback collector in the clear");
    assert_eq!(received.spans(), ["on-loopback"]);
}

/// `req4-egress-proxy-otlp-tls.md` Part 1, Refusals: each setting the exporter cannot use is
/// refused when the pipeline is built, at the start, with its own message, and no message carries
/// a header's value.
#[tokio::test(flavor = "multi_thread")]
async fn each_refusal_of_the_collectors_settings_is_made_at_the_start_with_its_message() {
    const HTTPS: &str = "https://127.0.0.1:4317";
    let scratch = Scratch::new("refusals");
    let named = Ca::new("collector CA", None);
    let ca = scratch.write("collector-ca.pem", &named.pem());
    let (leaf, leaf_key) = loopback(&named);
    let leaf_only = scratch.write("leaf.pem", &leaf);
    let empty = scratch.write("empty.pem", "");
    let seventeen = scratch.write(
        "seventeen.pem",
        &(0..17)
            .map(|at| Ca::new(&format!("CA {at}"), None).pem())
            .collect::<String>(),
    );
    let missing = scratch.path().join("missing.pem").display().to_string();
    let (client, _) = issued(
        &named,
        &[rcgen::SanType::DnsName(
            rcgen::string::Ia5String::try_from("permguard-host.example").expect("a name"),
        )],
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    );
    let client = scratch.write("client.pem", &client);
    let not_its_key = scratch.write("not-its.key", &leaf_key);
    let secrets = Scratch::new("refusals-secrets");
    secrets.write("unreadable-headers", "authorization Bearer h3ad3r-v4lu3");
    let store = DirectorySecretStore::new(secrets.path());

    for (settings, secrets, message) in [
        (
            vec![(SETTING_OTEL_ENDPOINT, "grpcs://127.0.0.1:4317")],
            None,
            "has the scheme `grpcs`",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, "http://127.0.0.1:4317"),
                (SETTING_OTEL_TLS_CA, ca.as_str()),
            ],
            None,
            "`otel.tls` (PERMGUARD_OTEL_TLS_CA) is set and the collector `otel.endpoint` \
             (PERMGUARD_OTEL_ENDPOINT) is `http://`",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_TLS_CA, missing.as_str()),
            ],
            None,
            "reading the collector's CA certificates `otel.tls.ca` (PERMGUARD_OTEL_TLS_CA)",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_TLS_CA, empty.as_str()),
            ],
            None,
            "contains no certificate",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_TLS_CA, leaf_only.as_str()),
            ],
            None,
            "`CN=otlp` is not a CA certificate",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_TLS_CA, seventeen.as_str()),
            ],
            None,
            "it holds 17 certificates, and a collector is verified under 1 to 16 CA certificates",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_TLS_CERT, client.as_str()),
            ],
            None,
            "names a client certificate and `otel.tls.key` (PERMGUARD_OTEL_TLS_KEY) no key",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_TLS_KEY, not_its_key.as_str()),
            ],
            None,
            "names a client key and `otel.tls.cert` (PERMGUARD_OTEL_TLS_CERT) no certificate",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_TLS_CERT, client.as_str()),
                (SETTING_OTEL_TLS_KEY, not_its_key.as_str()),
            ],
            None,
            "the key is not the certificate's: it does not match its public key",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_HEADERS_REF, "absent-headers"),
            ],
            Some(&store as &dyn SecretStore),
            "resolving the collector's headers `absent-headers`",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_HEADERS_REF, "unreadable-headers"),
            ],
            Some(&store as &dyn SecretStore),
            "the collector's headers `unreadable-headers`, named by `otel.headers_ref` \
             (PERMGUARD_OTEL_HEADERS_REF), do not read: pair 1 has no `=`",
        ),
        (
            vec![
                (SETTING_OTEL_ENDPOINT, HTTPS),
                (SETTING_OTEL_HEADERS_REF, "unreadable-headers"),
            ],
            None,
            "this build resolved none: set `operations.secrets.provider`",
        ),
        (
            vec![
                (SETTING_ASSURANCE_PROFILE, "regulated"),
                (SETTING_OTEL_ENDPOINT, "http://10.20.0.7:4317"),
            ],
            None,
            "`otel.tls_beyond_loopback` is in force",
        ),
    ] {
        let why = refused(&config(&settings), secrets).await;
        assert!(why.contains(message), "{message}: {why}");
        assert!(!why.contains("h3ad3r-v4lu3"), "{why}");
    }
}
