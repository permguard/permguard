// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The collector the OTLP exporter speaks to (`req4-egress-proxy-otlp-tls.md` Part 1): the roots
//! an `https://` collector is verified under, the certificate shown to it and the headers sent to
//! it, each read once, at the start, and refused there with its own message.
//!
//! | Setting                        | Read as                                                                    |
//! | ------------------------------ | -------------------------------------------------------------------------- |
//! | `otel.tls.ca`                  | 1 to [`MAX_CA_CERTIFICATES`] CA certificates, the collector's only roots   |
//! | none                           | the platform's roots, as the trust fetcher's `https_web`                   |
//! | `otel.tls.cert`, `otel.tls.key` | as the Host's own TLS certificate and key, the key the certificate's      |
//! | `otel.headers_ref`             | a secret: `key=value` pairs, as `OTEL_EXPORTER_OTLP_HEADERS` writes them   |
//!
//! The collector's name is the endpoint's host, checked by the TLS client against its certificate;
//! nothing here turns that check off. The headers and the client key never reach a log, an error
//! or a `Debug` output: a refusal names the setting, the file or the pair's position, never a value.

use std::ffi::OsString;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use tonic::metadata::MetadataMap;
use tonic::transport::{ClientTlsConfig, Identity};
use zeroize::Zeroizing;

use permguard_core::config::{
    SETTING_OTEL_HEADERS_REF, SETTING_OTEL_TLS_CA, SETTING_OTEL_TLS_CERT, SETTING_OTEL_TLS_KEY,
};
use permguard_core::{Config, SecretRef, SecretStore};

/// The most CA certificates `otel.tls.ca` holds, as an Identity Source's anchor.
pub const MAX_CA_CERTIFICATES: usize = 16;

/// The variables the exporter itself reads its headers from; beside `otel.headers_ref`, which one
/// wins would be a guess, so either is refused with it (`req4-egress-proxy-otlp-tls.md` Part 1,
/// Headers).
const HEADERS_VARIABLES: [&str; 2] = [
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_TRACES_HEADERS",
];

/// What the exporter is built with to reach the collector.
pub(super) struct Collector {
    /// The TLS an `https://` collector is spoken to with; `None` for an `http://` one.
    pub(super) tls: Option<ClientTlsConfig>,
    /// The headers of `otel.headers_ref`; empty without it.
    pub(super) headers: MetadataMap,
}

impl std::fmt::Debug for Collector {
    /// Names what is set, never a value: the headers are a secret and the TLS holds the client key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Collector")
            .field("tls", &self.tls.is_some())
            .field("headers", &self.headers.len())
            .finish()
    }
}

/// Reads the collector's settings of `config`, its headers resolved from `secrets`, the exporter's
/// own variables read from `environment`. `config` has passed [`Config::validate_otel`].
pub(super) fn read(
    config: &Config,
    secrets: Option<&dyn SecretStore>,
    environment: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Collector> {
    let tls = if config.otel_endpoint().starts_with("https://") {
        Some(tls(config)?)
    } else {
        None
    };
    let headers = match config.otel_headers_ref() {
        Some(reference) => {
            if let Some(variable) = HEADERS_VARIABLES
                .into_iter()
                .find(|variable| environment(variable).is_some())
            {
                bail!(
                    "`otel.headers_ref` ({SETTING_OTEL_HEADERS_REF}) names the collector's \
                     headers and the environment sets {variable} too: which one would win is a \
                     guess, so unset {variable} or remove `otel.headers_ref`"
                );
            }
            headers(secrets, reference)?
        }
        None => MetadataMap::new(),
    };
    Ok(Collector { tls, headers })
}

/// The TLS of an `https://` collector: verified under `otel.tls.ca` alone, or the platform's roots
/// without it; showing `otel.tls.cert` and its key when given.
fn tls(config: &Config) -> Result<ClientTlsConfig> {
    let roots = match config.otel_tls_ca() {
        Some(path) => collector_roots(&path).with_context(|| {
            format!(
                "reading the collector's CA certificates `otel.tls.ca` ({SETTING_OTEL_TLS_CA}), {}",
                path.display()
            )
        })?,
        None => platform_roots(),
    };
    let tls = ClientTlsConfig::new().trust_anchors(roots.roots);
    Ok(match (config.otel_tls_cert(), config.otel_tls_key()) {
        (Some(certificate), Some(key)) => tls.identity(client_identity(&certificate, &key)?),
        _ => tls,
    })
}

/// The roots the CA file at `path` holds: 1 to [`MAX_CA_CERTIFICATES`] certificates, each a CA.
fn collector_roots(path: &Path) -> Result<rustls::RootCertStore> {
    let certificates = permguard_transport::load_certificates(path)?;
    if certificates.len() > MAX_CA_CERTIFICATES {
        bail!(
            "it holds {} certificates, and a collector is verified under 1 to \
             {MAX_CA_CERTIFICATES} CA certificates",
            certificates.len()
        );
    }
    let mut roots = rustls::RootCertStore::empty();
    for certificate in certificates {
        permguard_host_core::x509::check_ca(certificate.as_ref()).map_err(|why| anyhow!(why))?;
        roots
            .add(certificate)
            .map_err(|error| anyhow!("a CA certificate is not a trust anchor: {error}"))?;
    }
    Ok(roots)
}

/// The platform's roots, as the trust fetcher's `https_web` reads them: a platform that holds none
/// verifies no collector, so every span is dropped and counted, and the start says so.
fn platform_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(certificate);
    }
    if roots.is_empty() {
        tracing::warn!(
            event.name = "otel.no_platform_roots",
            component = "server",
            "the platform holds no root certificate, so no `https://` collector is verified and \
             every span is dropped: name the collector's CA with `otel.tls.ca`"
        );
    }
    roots
}

/// The client certificate chain at `certificate` and its key at `key`, read as the Host's own TLS
/// certificate and key are (`permguard_transport::load_certificates`, `load_key`), the key refused
/// when it is not the certificate's. The TLS client is handed the very certificates and key checked,
/// written back as PEM: the files are read once, so a file changed between the check and the use
/// cannot slip in a key that was never checked.
fn client_identity(certificate: &Path, key: &Path) -> Result<Identity> {
    let what = || {
        format!(
            "the collector's client certificate `otel.tls.cert` ({SETTING_OTEL_TLS_CERT}), {}, \
             and key `otel.tls.key` ({SETTING_OTEL_TLS_KEY}), {}",
            certificate.display(),
            key.display()
        )
    };
    let chain = permguard_transport::load_certificates(certificate).with_context(what)?;
    let private = permguard_transport::load_key(key).with_context(what)?;
    let mut certificates = String::new();
    for certificate in &chain {
        certificates.push_str(&pem("CERTIFICATE", certificate.as_ref()));
    }
    let label = match &private {
        rustls::pki_types::PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
        rustls::pki_types::PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
        _ => "PRIVATE KEY",
    };
    let private_pem = Zeroizing::new(pem(label, private.secret_der()));
    rustls::sign::CertifiedKey::from_der(chain, private, &permguard_transport::provider())
        .map_err(|error| match error {
            rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
                anyhow!("the key is not the certificate's: it does not match its public key")
            }
            other => anyhow!("the key does not read: {other}"),
        })
        .with_context(what)?;
    Ok(Identity::from_pem(certificates, private_pem.as_bytes()))
}

/// `der` written as one PEM block labelled `label`, its base64 in lines of 64 characters.
fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der));
    let mut block = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        // The engine writes ASCII alone, so each chunk is whole characters.
        block.push_str(std::str::from_utf8(line).unwrap_or_default());
        block.push('\n');
    }
    block.push_str(&format!("-----END {label}-----\n"));
    block
}

/// The headers `reference` holds, resolved from `secrets` as a storage password is: text, trimmed,
/// read once. A refusal names the reference, never its value.
fn headers(secrets: Option<&dyn SecretStore>, reference: &SecretRef) -> Result<MetadataMap> {
    let name = reference.name();
    let secrets = secrets.with_context(|| {
        format!(
            "the collector's headers `otel.headers_ref` ({SETTING_OTEL_HEADERS_REF}) are resolved \
             from the secret store, and this build resolved none: set \
             `operations.secrets.provider`"
        )
    })?;
    let secret = secrets.resolve(reference).with_context(|| {
        format!(
            "resolving the collector's headers `{name}`, named by `otel.headers_ref` \
             ({SETTING_OTEL_HEADERS_REF})"
        )
    })?;
    let text = Zeroizing::new(
        std::str::from_utf8(secret.expose())
            .map_err(|_| anyhow!("the collector's headers `{name}` are not UTF-8 text"))?
            .trim()
            .to_owned(),
    );
    parse_headers(&text).map_err(|why| {
        anyhow!(
            "the collector's headers `{name}`, named by `otel.headers_ref` \
             ({SETTING_OTEL_HEADERS_REF}), do not read: {why}; they are `key=value` pairs \
             separated by commas, as OTEL_EXPORTER_OTLP_HEADERS writes them"
        )
    })
}

/// Reads `key=value` pairs separated by commas, as `OTEL_EXPORTER_OTLP_HEADERS` writes them: each
/// key a header name, each value percent-decoded into a header value, neither empty. Every pair
/// must read, none is skipped; the reason names the pair by its position, never its text.
fn parse_headers(text: &str) -> Result<MetadataMap, String> {
    if text.is_empty() {
        return Err("they hold no pair".to_owned());
    }
    let mut headers = http::HeaderMap::new();
    for (index, pair) in text.split(',').map(str::trim).enumerate() {
        let position = index + 1;
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("pair {position} has no `=`"))?;
        let (key, value) = (key.trim(), value.trim());
        let name = http::HeaderName::from_bytes(key.as_bytes())
            .map_err(|_| format!("the key of pair {position} is not a header name"))?;
        let decoded =
            Zeroizing::new(percent_decoded(value).ok_or_else(|| {
                format!("the value of pair {position} is not percent-encoded UTF-8")
            })?);
        if decoded.is_empty() {
            return Err(format!("pair {position} has no value"));
        }
        let mut header = http::HeaderValue::from_str(&decoded)
            .map_err(|_| format!("the value of pair {position} is not a header value"))?;
        header.set_sensitive(true);
        headers.append(name, header);
    }
    Ok(MetadataMap::from_headers(headers))
}

/// `text` with each `%XX` replaced by the byte it encodes, as UTF-8; `None` when an escape is not
/// two hexadecimal digits or the bytes are not UTF-8.
fn percent_decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let digits = bytes.get(at + 1..at + 3)?;
            if !digits.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            decoded.push(u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?);
            at += 3;
        } else {
            decoded.push(byte);
            at += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::BuildSettings;
    use permguard_core::config::{Layers, SETTING_OTEL_ENABLED, SETTING_OTEL_ENDPOINT};

    /// A store holding one secret, `headers`, whatever the reference names.
    struct Holding(&'static str);

    impl SecretStore for Holding {
        fn name(&self) -> &'static str {
            "holding"
        }

        fn resolve(
            &self,
            _reference: &SecretRef,
        ) -> permguard_core::secrets::Result<permguard_core::secrets::Secret> {
            Ok(permguard_core::secrets::Secret::new(
                self.0.as_bytes().to_vec(),
            ))
        }
    }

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

    fn unset(_: &str) -> Option<OsString> {
        None
    }

    #[test]
    fn the_pairs_read_as_the_exporters_variable_writes_them_and_every_value_is_sensitive() {
        let headers = parse_headers(
            "authorization=Bearer%20s3cr3t , X-Tenant=acme,x-tenant=two,api-key=a%3Db",
        )
        .expect("they read");
        let headers = headers.into_headers();
        let text = |value: &http::HeaderValue| value.to_str().expect("text").to_owned();
        assert_eq!(text(&headers["authorization"]), "Bearer s3cr3t");
        assert_eq!(
            headers
                .get_all("x-tenant")
                .iter()
                .map(text)
                .collect::<Vec<_>>(),
            ["acme", "two"]
        );
        assert_eq!(text(&headers["api-key"]), "a=b");
        assert!(headers.values().all(http::HeaderValue::is_sensitive));
    }

    /// Every pair reads or the whole value is refused: none is skipped, as the exporter's own
    /// reader skips it, and no refusal carries the value.
    #[test]
    fn a_pair_that_does_not_read_is_refused_by_its_position_and_never_its_text() {
        for (text, why) in [
            ("", "they hold no pair"),
            ("a=s3cr3t,s3cr3t", "pair 2 has no `=`"),
            ("a=s3cr3t,,b=c", "pair 2 has no `=`"),
            ("a=s3cr3t,", "pair 2 has no `=`"),
            ("bad key=s3cr3t", "the key of pair 1 is not a header name"),
            ("=s3cr3t", "the key of pair 1 is not a header name"),
            (
                "a=s3cr3t%2",
                "the value of pair 1 is not percent-encoded UTF-8",
            ),
            (
                "a=s3cr3t%zz",
                "the value of pair 1 is not percent-encoded UTF-8",
            ),
            (
                "a=s3cr3t%+1",
                "the value of pair 1 is not percent-encoded UTF-8",
            ),
            (
                "a=s3cr3t%ff",
                "the value of pair 1 is not percent-encoded UTF-8",
            ),
            ("a=", "pair 1 has no value"),
            ("a=s3cr3t%0A", "the value of pair 1 is not a header value"),
        ] {
            let refused = parse_headers(text).expect_err(text);
            assert_eq!(refused, why, "{text:?}");
            assert!(!refused.contains("s3cr3t"), "{refused}");
        }
    }

    #[test]
    fn the_headers_are_resolved_from_the_store_and_a_value_that_does_not_read_names_no_secret() {
        let config = config(&[(SETTING_OTEL_HEADERS_REF, "collector-headers")]);
        let collector =
            read(&config, Some(&Holding("authorization=s3cr3t\n")), &unset).expect("read");
        assert_eq!(
            collector
                .headers
                .get("authorization")
                .expect("sent")
                .to_str()
                .expect("text"),
            "s3cr3t"
        );
        assert_eq!(
            format!("{collector:?}"),
            "Collector { tls: false, headers: 1 }"
        );

        let refused = format!(
            "{:#}",
            read(&config, Some(&Holding("authorization s3cr3t")), &unset).expect_err("no `=`")
        );
        assert!(refused.contains("`collector-headers`"), "{refused}");
        assert!(refused.contains(SETTING_OTEL_HEADERS_REF), "{refused}");
        assert!(refused.contains("pair 1 has no `=`"), "{refused}");
        assert!(!refused.contains("s3cr3t"), "{refused}");

        let refused = format!("{:#}", read(&config, None, &unset).expect_err("no store"));
        assert!(refused.contains("operations.secrets.provider"), "{refused}");
    }

    /// `otel.headers_ref` beside either variable the exporter reads its headers from is refused,
    /// naming the variable and never its value; without the reference, the variables are the
    /// exporter's, as before.
    #[test]
    fn the_reference_beside_the_exporters_headers_variable_is_refused() {
        let config_with = config(&[(SETTING_OTEL_HEADERS_REF, "collector-headers")]);
        for variable in HEADERS_VARIABLES {
            let environment = |name: &str| (name == variable).then(|| OsString::from("a=s3cr3t"));
            let refused = format!(
                "{:#}",
                read(&config_with, Some(&Holding("a=b")), &environment).expect_err(variable)
            );
            assert!(refused.contains(variable), "{refused}");
            assert!(refused.contains("guess"), "{refused}");
            assert!(!refused.contains("s3cr3t"), "{refused}");

            let without = config(&[(SETTING_OTEL_ENDPOINT, "http://127.0.0.1:4317")]);
            let collector = read(&without, None, &environment).expect("the exporter's variable");
            assert!(collector.headers.is_empty());
        }
    }

    #[test]
    fn the_checked_certificate_and_key_are_written_back_as_the_pem_they_were_read_from() {
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        // 200 bytes: more than one 64-character line, and a last line that is not full.
        let der: Vec<u8> = (0..200u8).collect();
        let written = pem("CERTIFICATE", &der);
        assert!(written.lines().all(|line| line.len() <= 64));
        let back: Vec<_> = CertificateDer::pem_slice_iter(written.as_bytes())
            .collect::<Result<_, _>>()
            .expect("the PEM written reads back");
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].as_ref(), der.as_slice());

        for (label, expected) in [
            ("PRIVATE KEY", "pkcs8"),
            ("RSA PRIVATE KEY", "pkcs1"),
            ("EC PRIVATE KEY", "sec1"),
        ] {
            let key = PrivateKeyDer::from_pem_slice(pem(label, &der).as_bytes())
                .expect("the key written reads back");
            let kind = match &key {
                PrivateKeyDer::Pkcs8(_) => "pkcs8",
                PrivateKeyDer::Pkcs1(_) => "pkcs1",
                PrivateKeyDer::Sec1(_) => "sec1",
                _ => "other",
            };
            assert_eq!(kind, expected, "{label}");
            assert_eq!(key.secret_der(), der.as_slice());
        }
    }
}
