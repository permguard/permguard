// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SEC-070 (`req4-egress-proxy-otlp-tls.md` Part 2, iteration 5 WP-04): the trust fetcher through
//! a forward proxy written here, a TCP server on 127.0.0.1 that answers `CONNECT`, against TLS
//! endpoints under test CAs. No name a test fetches is resolved by the system: a test's resolver
//! answers them, and records every host it was asked for.

use std::sync::Mutex;

use permguard_core::planes::settings::{
    EgressProxy, EgressProxyPassword, PlaneSettingKeys, SETTING_AUTHORITY_EGRESS_PROXY_BYPASS,
    SETTING_AUTHORITY_EGRESS_PROXY_CA, SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF,
    SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, SETTING_AUTHORITY_EGRESS_PROXY_URL,
    SETTING_AUTHORITY_EGRESS_PROXY_USER, authority_egress_proxy,
};

use super::*;
// The fetcher's kind of a proxy's failure, named apart from this module's proxy, `Proxied`.
use permguard_authority_plane::fetcher::Proxied as ProxyFailure;

/// What the test's proxy does with each `CONNECT`.
#[derive(Clone)]
enum Behaviour {
    /// Joins the destination `CONNECT` names, an address, or a name of its own table, answers
    /// 200 and relays the bytes both ways: a proxy as an operator runs one.
    Tunnel,
    /// Answers 200, then speaks TLS itself under its own certificate for the destination: a
    /// proxy that intercepts TLS.
    Intercept(Arc<rustls::ServerConfig>),
    /// Answers this status line.
    Status(&'static str),
    /// Answers its status line to a `CONNECT` of its target, as [`Behaviour::Tunnel`] otherwise.
    Answering(Vec<(String, &'static str)>),
    /// Answers 200 with headers past any bound, then holds the connection.
    Oversized,
    /// Takes `CONNECT` and never answers.
    Silent,
    /// Answers one byte of its status line every 200 milliseconds, forever.
    Trickle,
}

/// What the test's proxy saw: its connections, and the head of each `CONNECT`.
#[derive(Default)]
struct Proxied {
    connections: AtomicUsize,
    heads: Mutex<Vec<String>>,
}

impl Proxied {
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    fn heads(&self) -> Vec<String> {
        self.heads.lock().expect("held").clone()
    }
}

/// A stream the proxy reads and writes, in the clear or under TLS.
trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

/// A forward proxy on 127.0.0.1 doing `behaviour`, joining a name of `names` at its address, spoken
/// to over TLS under `tls` when given: its address, and what it saw.
async fn forward_proxy(
    behaviour: Behaviour,
    names: Vec<(String, SocketAddr)>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> (SocketAddr, Arc<Proxied>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bound");
    let address = listener.local_addr().expect("an address");
    let seen = Arc::new(Proxied::default());
    let kept = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            kept.connections.fetch_add(1, Ordering::SeqCst);
            let (behaviour, names, tls, kept) = (
                behaviour.clone(),
                names.clone(),
                tls.clone(),
                Arc::clone(&kept),
            );
            tokio::spawn(async move {
                let mut client: Box<dyn Io> = match tls {
                    Some(config) => match tokio_rustls::TlsAcceptor::from(config).accept(tcp).await
                    {
                        Ok(stream) => Box::new(stream),
                        Err(_) => return,
                    },
                    None => Box::new(tcp),
                };
                // The head, a byte at a time: nothing of the tunnel is read past it.
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0_u8; 1];
                    match client.read(&mut byte).await {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let target = head
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                kept.heads.lock().expect("held").push(head);
                answer(client, behaviour, &target, &names).await;
            });
        }
    });
    (address, seen)
}

/// What the proxy answers `CONNECT target`, as `behaviour` says.
async fn answer(
    mut client: Box<dyn Io>,
    behaviour: Behaviour,
    target: &str,
    names: &[(String, SocketAddr)],
) {
    const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n";
    let behaviour = match behaviour {
        Behaviour::Answering(answers) => answers
            .iter()
            .find(|(answered, _)| answered == target)
            .map_or(Behaviour::Tunnel, |(_, line)| Behaviour::Status(line)),
        other => other,
    };
    match behaviour {
        Behaviour::Tunnel => {
            let upstream = target.parse::<SocketAddr>().ok().or_else(|| {
                names
                    .iter()
                    .find(|(name, address)| format!("{name}:{}", address.port()) == target)
                    .map(|(_, address)| *address)
            });
            let Some(upstream) = upstream else {
                let _ = client.write_all(BAD_GATEWAY).await;
                return;
            };
            let Ok(mut upstream) = tokio::net::TcpStream::connect(upstream).await else {
                let _ = client.write_all(BAD_GATEWAY).await;
                return;
            };
            let _ = client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Behaviour::Intercept(config) => {
            let _ = client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await;
            let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(config).accept(client).await
            else {
                return;
            };
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
                .await;
        }
        Behaviour::Status(line) => {
            let _ = client
                .write_all(format!("HTTP/1.1 {line}\r\ncontent-length: 0\r\n\r\n").as_bytes())
                .await;
            let _ = client.shutdown().await;
        }
        Behaviour::Oversized => {
            let _ = client
                .write_all(b"HTTP/1.1 200 Connection established\r\n")
                .await;
            let filler = format!("x-filler: {}\r\n", "a".repeat(100));
            for _ in 0..1_000 {
                if client.write_all(filler.as_bytes()).await.is_err() {
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
        Behaviour::Answering(_) => unreachable!("resolved above"),
        Behaviour::Silent => tokio::time::sleep(std::time::Duration::from_secs(60)).await,
        Behaviour::Trickle => {
            for byte in b"HTTP/1.1 200 Connection established\r\nx-filler: "
                .iter()
                .chain(std::iter::repeat(&b'a'))
            {
                if client.write_all(&[*byte]).await.is_err() {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

/// A TLS server configuration showing `certificate`, its key `key`.
fn tls_server(certificate: Vec<u8>, key: &rcgen::KeyPair) -> Arc<rustls::ServerConfig> {
    Arc::new(
        rustls::ServerConfig::builder_with_provider(permguard_tls::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(certificate)],
                rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("a key"),
            )
            .expect("a server"),
    )
}

/// The hosts a test's resolver was asked for.
type Asked = Arc<Mutex<Vec<String>>>;

/// A resolver answering each of `names` with its addresses and any other host as the system does
/// (an address, here), recording every host it is asked for.
fn resolver(names: Vec<(&'static str, Vec<SocketAddr>)>) -> (Resolver, Asked) {
    let asked: Asked = Arc::default();
    let recorded = Arc::clone(&asked);
    let resolver: Resolver = Arc::new(move |host: &str, port: u16| {
        recorded.lock().expect("held").push(host.to_owned());
        match names.iter().find(|(name, _)| *name == host) {
            Some((_, addresses)) => Ok(addresses.clone()),
            None => permguard_core::resolve::addresses(host, port),
        }
    });
    (resolver, asked)
}

/// The proxy the environment `pairs` state, read and checked as at the start.
fn settings(pairs: &[(&str, &str)]) -> EgressProxy {
    let config = permguard_core::Config::from_layers(
        permguard_core::BuildSettings::new("1.2.3", "2026", "Build Holder"),
        PlaneSettingKeys::AUTHORITY.settings(),
        permguard_core::Layers::new().with_environment(
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        ),
    )
    .expect("the layers build a config");
    permguard_core::planes::settings::check_plane_settings(&config, PlaneSettingKeys::AUTHORITY)
        .expect("accepted at the start");
    authority_egress_proxy(&config)
        .expect("read")
        .expect("a proxy")
}

/// A fetcher under `egress`, trusting `ca` as the platform's roots, through the proxy at `proxy`
/// with the settings `more` adds, its hosts resolved by `resolver`.
fn through(
    egress: Egress,
    ca: &Ca,
    proxy: SocketAddr,
    more: &[(&str, &str)],
    resolver: Resolver,
) -> HttpFetch {
    let url = format!("http://{proxy}");
    let mut pairs = vec![(SETTING_AUTHORITY_EGRESS_PROXY_URL, url.as_str())];
    pairs.extend_from_slice(more);
    HttpFetch::new(egress, web_roots(ca))
        .with_resolver(resolver)
        .through(settings(&pairs), None)
        .expect("the fetcher through its proxy")
}

/// SEC-070, Tunnel and Trust: a fetch sends `CONNECT` naming the first address the Host resolved
/// and checked, with `Host`, and once the proxy answers 200 verifies the destination inside the
/// tunnel exactly as without a proxy: under the platform's roots, an `oidc` source's anchor, or a
/// `spiffe` bundle and its SPIFFE ID, the destination's name verified.
#[tokio::test]
async fn sec_070_a_fetch_through_connect_verifies_its_destination_end_to_end() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (proxy, proxied) = forward_proxy(Behaviour::Tunnel, Vec::new(), None).await;
    let (resolve, asked) = resolver(vec![("idp.test", vec![idp])]);
    let fetcher = through(loopback(), &ca, proxy, &[], resolve);
    let url = format!("https://idp.test:{}/bundle", idp.port());
    let fetched = fetcher
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect("through the proxy");
    assert_eq!(fetched.body, b"{}");
    assert_eq!(
        (proxied.connections(), reached.load(Ordering::SeqCst)),
        (1, 1)
    );
    let head = proxied.heads()[0].to_ascii_lowercase();
    assert!(
        head.starts_with(&format!("connect {idp} http/1.1\r\n")),
        "{head}"
    );
    assert!(head.contains(&format!("\r\nhost: {idp}\r\n")), "{head}");
    assert!(
        !head.contains("proxy-authorization"),
        "no credentials stated: {head}"
    );
    assert!(
        asked.lock().expect("held").contains(&"idp.test".to_owned()),
        "the Host resolved the destination"
    );

    // Under an `oidc` source's anchor: its CA alone, through the same tunnel.
    let private = Ca::new("corp private CA", None);
    let (certificate, key) = server_certificate(&private, "idp.test");
    let (corp, _) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (resolve, _) = resolver(vec![("idp.test", vec![corp])]);
    let fetcher = through(loopback(), &ca, proxy, &[], resolve);
    let url = format!("https://idp.test:{}/keys", corp.port());
    fetcher
        .fetch(
            &url,
            "application/json",
            &Endpoint::Anchored {
                roots: vec![private.der()],
            },
        )
        .await
        .expect("under its anchor");
    fetcher
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect_err("not under the platform's roots");

    // A wrong name is refused inside the tunnel as it is outside.
    let (other, other_key) = server_certificate(&ca, "other.test");
    let (misnamed, _) = serve(other, &other_key, Answer::Ok(b"{}".to_vec())).await;
    let (resolve, _) = resolver(vec![("idp.test", vec![misnamed])]);
    let refused = through(loopback(), &ca, proxy, &[], resolve)
        .fetch(
            &format!("https://idp.test:{}/bundle", misnamed.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect_err("a certificate for another name");
    assert!(
        refused_text(&refused).contains("the TLS handshake"),
        "{refused}"
    );

    // A `spiffe` bundle endpoint: its SVID, of the SPIFFE ID the source names.
    let spire = Ca::new("acme SPIRE", None);
    let (svid, svid_key) = spire.issue_server("spiffe://acme.com/spire/server", &["localhost"]);
    let (endpoint, _) = serve(svid, &svid_key, Answer::Ok(b"{}".to_vec())).await;
    let (resolve, _) = resolver(Vec::new());
    let fetcher = through(loopback(), &ca, proxy, &[], resolve);
    let named = |id: &str| Endpoint::Spiffe {
        id: SpiffeId::parse(id).expect("a SPIFFE ID"),
        roots: vec![spire.der()],
    };
    let url = format!("https://{endpoint}/");
    fetcher
        .fetch(
            &url,
            "application/json",
            &named("spiffe://acme.com/spire/server"),
        )
        .await
        .expect("its SVID");
    fetcher
        .fetch(
            &url,
            "application/json",
            &named("spiffe://acme.com/spire/other"),
        )
        .await
        .expect_err("another SPIFFE ID");
}

/// SEC-070, Trust never moves to the proxy: a proxy that answers 200 and presents its own
/// certificate for the destination fails the fetch, under the platform's roots and under an
/// anchor, even when the platform's roots hold the proxy's CA.
#[tokio::test]
async fn sec_070_a_proxy_presenting_its_own_certificate_for_the_destination_fails_the_fetch() {
    let public = Ca::new("public CA", None);
    let corporate = Ca::new("corporate interception CA", None);
    let (certificate, key) = server_certificate(&public, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (forged, forged_key) = server_certificate(&corporate, "idp.test");
    let (proxy, proxied) = forward_proxy(
        Behaviour::Intercept(tls_server(forged, &forged_key)),
        Vec::new(),
        None,
    )
    .await;
    let url = format!("https://idp.test:{}/bundle", idp.port());
    let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
    let refused = through(loopback(), &public, proxy, &[], resolve)
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect_err("a certificate the platform's roots do not hold");
    assert!(
        matches!(refused.failure(), Failure::Tls(text) if text.starts_with("the TLS handshake")),
        "{refused}"
    );
    // The platform trusting the interception CA does not move an anchored source's trust.
    let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
    let refused = through(loopback(), &corporate, proxy, &[], resolve)
        .fetch(
            &url,
            "application/json",
            &Endpoint::Anchored {
                roots: vec![public.der()],
            },
        )
        .await
        .expect_err("a certificate the anchor does not root");
    assert!(
        refused_text(&refused).contains("the TLS handshake"),
        "{refused}"
    );
    assert_eq!(proxied.connections(), 2);
    assert_eq!(
        reached.load(Ordering::SeqCst),
        0,
        "the destination never reached"
    );
}

/// SEC-070, SSRF unchanged: with `resolve: local`, a destination one of whose addresses the egress
/// rules refuse is refused before `CONNECT`, and so is one named by such an address: the proxy
/// sees nothing. `https` only, as without a proxy.
#[tokio::test]
async fn sec_070_a_destination_address_the_egress_rules_refuse_is_refused_before_connect() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (proxy, proxied) = forward_proxy(Behaviour::Tunnel, Vec::new(), None).await;
    let private: SocketAddr = format!("10.0.0.1:{}", idp.port())
        .parse()
        .expect("an address");
    for (egress, addresses) in [
        (loopback(), vec![idp, private]),
        (loopback(), vec![private, idp]),
        (Egress::default(), vec![idp]),
    ] {
        let (resolve, _) = resolver(vec![("idp.test", addresses)]);
        let refused = through(egress, &ca, proxy, &[], resolve)
            .fetch(
                &format!("https://idp.test:{}/bundle", idp.port()),
                "application/json",
                &Endpoint::Web,
            )
            .await
            .expect_err("an address the rules refuse");
        assert!(
            matches!(refused.failure(), Failure::Egress(_)),
            "{refused:?}"
        );
    }
    for url in [
        "https://10.0.0.1/bundle".to_owned(),
        "https://169.254.169.254/latest/meta-data".to_owned(),
        format!("http://{idp}/bundle"),
    ] {
        let (resolve, _) = resolver(Vec::new());
        let refused = through(loopback(), &ca, proxy, &[], resolve)
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .expect_err("refused by the egress rules");
        assert!(
            matches!(refused.failure(), Failure::Egress(_)),
            "{url}: {refused:?}"
        );
    }
    assert_eq!(proxied.connections(), 0, "the proxy saw nothing");
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

/// SEC-070, No credential leaks: `Proxy-Authorization: Basic` from `user` and the resolved
/// password goes on `CONNECT`, and nothing inside the tunnel carries it: the destination sees no
/// credential of any kind. No `Debug` of the fetcher, and no failure, shows it.
#[tokio::test]
async fn sec_070_proxy_authorization_is_sent_on_connect_and_on_nothing_inside_the_tunnel() {
    use base64::Engine as _;

    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, seen) = asking(&ca, certificate, &key, false).await;
    let (proxy, proxied) = forward_proxy(Behaviour::Tunnel, Vec::new(), None).await;
    let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
    let password = "s3cr3t:with colon";
    let proxy_url = format!("http://{proxy}");
    let proxied_settings = settings(&[
        (SETTING_AUTHORITY_EGRESS_PROXY_URL, proxy_url.as_str()),
        (SETTING_AUTHORITY_EGRESS_PROXY_USER, "permguard"),
        (
            SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF,
            "egress-proxy-password",
        ),
    ]);
    let fetcher = HttpFetch::new(loopback(), web_roots(&ca))
        .with_resolver(resolve)
        .through(
            proxied_settings.clone(),
            Some(&EgressProxyPassword::new(zeroize::Zeroizing::new(
                password.to_owned(),
            ))),
        )
        .expect("the fetcher through its proxy");
    let read = fetcher
        .fetch(
            &format!("https://idp.test:{}/bundle", idp.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect("answered");
    assert_eq!(read.body, b"{}");

    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("permguard:{password}"));
    let connect = proxied.heads()[0].clone();
    assert!(
        connect.to_ascii_lowercase().contains(&format!(
            "\r\nproxy-authorization: basic {}\r\n",
            encoded.to_ascii_lowercase()
        )),
        "{connect}"
    );
    let inside = seen.head.lock().expect("held").to_ascii_lowercase();
    assert!(inside.starts_with("get /bundle "), "{inside}");
    for header in ["proxy-authorization:", "authorization:", "cookie:", "dpop:"] {
        assert!(
            !inside.contains(header),
            "{header} inside the tunnel: {inside}"
        );
    }
    assert_eq!(
        *seen.certificate.lock().expect("held"),
        Some(false),
        "no client certificate to the destination"
    );

    let shown = format!("{fetcher:?}");
    assert!(shown.contains(&proxy_url), "{shown}");
    for secret in [password, "s3cr3t", encoded.as_str()] {
        assert!(!shown.contains(secret), "{shown}");
    }
    // A proxy that refuses the credentials: its status, never them.
    let (refusing, _) = forward_proxy(
        Behaviour::Status("407 Proxy Authentication Required"),
        Vec::new(),
        None,
    )
    .await;
    let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
    let refused = HttpFetch::new(loopback(), web_roots(&ca))
        .with_resolver(resolve)
        .through(
            EgressProxy {
                url: format!("http://{refusing}"),
                host: refusing.ip().to_string(),
                port: refusing.port(),
                ..proxied_settings
            },
            Some(&EgressProxyPassword::new(zeroize::Zeroizing::new(
                password.to_owned(),
            ))),
        )
        .expect("the fetcher through its proxy")
        .fetch(
            &format!("https://idp.test:{}/bundle", idp.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect_err("refused by the proxy");
    let text = format!("{refused} {refused:?}");
    assert!(text.contains("407"), "{text}");
    for secret in [password, "s3cr3t", encoded.as_str()] {
        assert!(!text.contains(secret), "{text}");
    }

    // A user without the password the composition resolves is refused at the start.
    let missing = HttpFetch::new(loopback(), web_roots(&ca))
        .through(
            settings(&[
                (SETTING_AUTHORITY_EGRESS_PROXY_URL, proxy_url.as_str()),
                (SETTING_AUTHORITY_EGRESS_PROXY_USER, "permguard"),
                (
                    SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF,
                    "egress-proxy-password",
                ),
            ]),
            None,
        )
        .expect_err("no password resolved");
    assert!(
        format!("{missing:#}").contains("PERMGUARD_AUTHORITY_EGRESS_PROXY_PASSWORD_REF"),
        "{missing:#}"
    );
}

/// SEC-070, Bypass: a destination matched by a name, a `.suffix` or a range is reached directly,
/// the proxy never seeing it, and still refused when the egress rules refuse it; a name resolving
/// partly inside a range goes through the proxy, never partly direct.
#[tokio::test]
async fn sec_070_bypass_reaches_its_destinations_directly_still_under_the_egress_rules() {
    let ca = Ca::new("public CA", None);
    let (proxy, proxied) = forward_proxy(Behaviour::Tunnel, Vec::new(), None).await;
    for (name, bypass) in [
        ("keycloak.internal", "keycloak.internal"),
        ("spire.svc.cluster.local", ".svc.cluster.local"),
        ("ranged.test", "127.0.0.0/8"),
    ] {
        let (certificate, key) = server_certificate(&ca, name);
        let (destination, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
        let url = format!("https://{name}:{}/bundle", destination.port());
        let (resolve, _) = resolver(vec![(name, vec![destination])]);
        let more = [(SETTING_AUTHORITY_EGRESS_PROXY_BYPASS, bypass)];
        through(loopback(), &ca, proxy, &more, resolve)
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .expect("reached directly");
        assert_eq!(reached.load(Ordering::SeqCst), 1, "{bypass}");
        let (resolve, _) = resolver(vec![(name, vec![destination])]);
        let refused = through(Egress::default(), &ca, proxy, &more, resolve)
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .expect_err("loopback, not allowed");
        assert!(
            matches!(refused.failure(), Failure::Egress(_)),
            "{bypass}: {refused:?}"
        );
        assert_eq!(
            reached.load(Ordering::SeqCst),
            1,
            "{bypass}: refused, not reached"
        );
    }
    assert_eq!(proxied.connections(), 0, "the proxy saw none of them");

    // Partly inside the range: through the proxy, to the first address the Host checked.
    let (certificate, key) = server_certificate(&ca, "split.test");
    let (destination, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let outside: SocketAddr = format!("127.0.0.2:{}", destination.port())
        .parse()
        .expect("an address");
    let (resolve, _) = resolver(vec![("split.test", vec![destination, outside])]);
    let egress = Egress::new(vec!["127.0.0.0/8".parse().expect("a network")], false);
    let more = [(SETTING_AUTHORITY_EGRESS_PROXY_BYPASS, "127.0.0.1/32")];
    through(egress, &ca, proxy, &more, resolve)
        .fetch(
            &format!("https://split.test:{}/bundle", destination.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect("through the proxy");
    assert_eq!(
        (proxied.connections(), reached.load(Ordering::SeqCst)),
        (1, 1)
    );
    assert!(
        proxied.heads()[0].starts_with(&format!("CONNECT {destination} HTTP/1.1\r\n")),
        "{:?}",
        proxied.heads()
    );
}

/// SEC-070, Resolve: with `resolve: proxy`, `CONNECT` carries the destination's name, which the
/// Host never resolved, and the proxy joins it; a destination named by an address is still
/// checked by the egress rules before `CONNECT`; a `bypass` name is still reached directly.
#[tokio::test]
async fn sec_070_with_resolve_proxy_connect_carries_the_name_the_host_never_resolved() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (proxy, proxied) =
        forward_proxy(Behaviour::Tunnel, vec![("idp.test".to_owned(), idp)], None).await;
    let delegated = [
        (SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, "proxy"),
        (SETTING_AUTHORITY_EGRESS_PROXY_BYPASS, "keycloak.internal"),
    ];
    // The Host may resolve nothing the proxy is asked for: `idp.test` is no name it knows.
    let (resolve, asked) = resolver(Vec::new());
    // A Host that refuses every private address: the proxy, not its rules, judges a name.
    let fetched = through(Egress::default(), &ca, proxy, &delegated, resolve)
        .fetch(
            &format!("https://idp.test:{}/bundle", idp.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect("the proxy resolved it");
    assert_eq!(fetched.body, b"{}");
    assert_eq!(reached.load(Ordering::SeqCst), 1);
    assert!(
        proxied.heads()[0].starts_with(&format!("CONNECT idp.test:{} HTTP/1.1\r\n", idp.port())),
        "{:?}",
        proxied.heads()
    );
    assert_eq!(
        *asked.lock().expect("held"),
        vec![proxy.ip().to_string()],
        "the Host resolved its proxy alone, never the destination"
    );

    // An address is still the egress rules' to judge, before `CONNECT`.
    for url in [
        "https://10.0.0.1/bundle".to_owned(),
        format!("https://{idp}/bundle"),
        format!("https://[::1]:{}/bundle", idp.port()),
    ] {
        let (resolve, _) = resolver(Vec::new());
        let refused = through(Egress::default(), &ca, proxy, &delegated, resolve)
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .expect_err("an address the rules refuse");
        assert!(
            matches!(refused.failure(), Failure::Egress(_)),
            "{url}: {refused:?}"
        );
    }
    assert_eq!(proxied.connections(), 1, "nothing more reached the proxy");

    // A `bypass` name: resolved by the Host and reached directly, still under the rules.
    let (certificate, key) = server_certificate(&ca, "keycloak.internal");
    let (keycloak, direct) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (resolve, asked) = resolver(vec![("keycloak.internal", vec![keycloak])]);
    through(loopback(), &ca, proxy, &delegated, resolve)
        .fetch(
            &format!("https://keycloak.internal:{}/bundle", keycloak.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect("reached directly");
    assert_eq!(direct.load(Ordering::SeqCst), 1);
    assert_eq!(
        *asked.lock().expect("held"),
        vec!["keycloak.internal".to_owned()]
    );
    assert_eq!(proxied.connections(), 1);
}

/// SEC-070, Tunnel: any answer to `CONNECT` but 2xx fails the fetch with the proxy's status, and
/// the destination is never reached.
#[tokio::test]
async fn sec_070_a_proxy_answering_other_than_2xx_fails_the_fetch_with_its_status() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    for status in [
        "407 Proxy Authentication Required",
        "403 Forbidden",
        "502 Bad Gateway",
        "301 Moved Permanently",
        "101 Switching Protocols",
    ] {
        let (proxy, proxied) = forward_proxy(Behaviour::Status(status), Vec::new(), None).await;
        let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
        let url = format!("https://idp.test:{}/bundle", idp.port());
        let refused = through(loopback(), &ca, proxy, &[], resolve)
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .expect_err("refused by the proxy");
        let text = refused.detail();
        assert!(
            text.starts_with(&format!(
                "{url}: the egress proxy http://{proxy}: CONNECT {idp}: "
            )),
            "{text}"
        );
        // SEC-072: the tenant reads the platform's egress, never the proxy, its answer or the
        // address `CONNECT` named.
        let (how, said) = match &status[..3] {
            "403" => (ProxyFailure::Refused, "refused by the platform's egress"),
            "502" => (
                ProxyFailure::NoAddress,
                "the platform's egress reached no address of its host",
            ),
            _ => (
                ProxyFailure::Failed,
                "not read: the platform's egress failed",
            ),
        };
        assert_eq!(refused.failure(), &Failure::Proxy(how), "{status}");
        assert_eq!(refused.to_string(), format!("{url}: {said}"));
        if !status.starts_with("101") {
            assert!(text.ends_with(&format!("answered {status}")), "{text}");
        }
        assert_eq!(proxied.connections(), 1);
    }
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

/// SEC-070, Tunnel: a 502, 503 or 504, the proxy unable to reach the checked address `CONNECT`
/// named, moves to the next checked address, in the resolver's order, as a refused connection
/// moves to the next without a proxy: a name resolving to an IPv6 address first, behind a proxy
/// without IPv6, is still fetched. Any other answer fails at the first address, and so does a
/// failure inside an opened tunnel: the destination is never sent one request twice.
#[tokio::test]
async fn sec_070_a_proxy_unable_to_reach_one_checked_address_moves_to_the_next() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let url = format!("https://idp.test:{}/bundle", idp.port());
    // An address nothing listens on: the proxy cannot join it and answers 502 itself.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        listener.local_addr().expect("an address")
    };
    let (proxy, proxied) = forward_proxy(Behaviour::Tunnel, Vec::new(), None).await;
    let (resolve, _) = resolver(vec![("idp.test", vec![closed, idp])]);
    let fetched = through(loopback(), &ca, proxy, &[], resolve)
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect("the next checked address");
    assert_eq!(fetched.body, b"{}");
    let heads = proxied.heads();
    assert_eq!(heads.len(), 2, "{heads:?}");
    assert!(
        heads[0].starts_with(&format!("CONNECT {closed} ")),
        "{heads:?}"
    );
    assert!(
        heads[1].starts_with(&format!("CONNECT {idp} ")),
        "{heads:?}"
    );
    assert_eq!(reached.load(Ordering::SeqCst), 1);

    // The three answers that say the proxy could not reach it, and an IPv6 address first.
    let unreached: SocketAddr = format!("[::1]:{}", idp.port()).parse().expect("an address");
    for status in [
        "502 Bad Gateway",
        "503 Service Unavailable",
        "504 Gateway Timeout",
    ] {
        let answers = vec![(unreached.to_string(), status)];
        let (proxy, proxied) = forward_proxy(Behaviour::Answering(answers), Vec::new(), None).await;
        let (resolve, _) = resolver(vec![("idp.test", vec![unreached, idp])]);
        through(loopback(), &ca, proxy, &[], resolve)
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .unwrap_or_else(|refused| panic!("{status}: {refused}"));
        assert_eq!(proxied.connections(), 2, "{status}");
    }
    assert_eq!(reached.load(Ordering::SeqCst), 4);

    // Any other answer is the proxy's refusal: the next address is never tried.
    for status in ["403 Forbidden", "407 Proxy Authentication Required"] {
        let answers = vec![(closed.to_string(), status)];
        let (proxy, proxied) = forward_proxy(Behaviour::Answering(answers), Vec::new(), None).await;
        let (resolve, _) = resolver(vec![("idp.test", vec![closed, idp])]);
        let refused = through(loopback(), &ca, proxy, &[], resolve)
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .expect_err("refused by the proxy");
        assert!(
            refused_text(&refused).ends_with(&format!("CONNECT {closed}: answered {status}")),
            "{refused}"
        );
        assert_eq!(proxied.connections(), 1, "{status}");
    }

    // Every address unreachable: the fetch fails naming each answer.
    let other: SocketAddr = format!("[::1]:{}", closed.port())
        .parse()
        .expect("an address");
    let answers = vec![
        (closed.to_string(), "502 Bad Gateway"),
        (other.to_string(), "504 Gateway Timeout"),
    ];
    let (proxy, proxied) = forward_proxy(Behaviour::Answering(answers), Vec::new(), None).await;
    let (resolve, _) = resolver(vec![("idp.test", vec![closed, other])]);
    let refused = through(loopback(), &ca, proxy, &[], resolve)
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect_err("no address reached");
    assert!(
        refused_text(&refused).ends_with(&format!(
            "the egress proxy http://{proxy}: CONNECT {closed}: answered 502 Bad Gateway; \
             CONNECT {other}: answered 504 Gateway Timeout"
        )),
        "{refused}"
    );
    assert_eq!(proxied.connections(), 2);

    // Once a tunnel is open, a failure inside it is the fetch's own: here the first address
    // presents a certificate for another name, and the second is never asked for.
    let (misnamed_certificate, misnamed_key) = server_certificate(&ca, "other.test");
    let (misnamed, _) = serve(
        misnamed_certificate,
        &misnamed_key,
        Answer::Ok(b"{}".to_vec()),
    )
    .await;
    let (proxy, proxied) = forward_proxy(Behaviour::Tunnel, Vec::new(), None).await;
    let (resolve, _) = resolver(vec![("idp.test", vec![misnamed, idp])]);
    let refused = through(loopback(), &ca, proxy, &[], resolve)
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect_err("a certificate for another name");
    assert!(
        refused_text(&refused).contains("the TLS handshake"),
        "{refused}"
    );
    assert_eq!(proxied.connections(), 1);

    // With `resolve: proxy` the proxy has the name alone, and resolves it itself: its 502 is the
    // fetch's failure, with no other address to try.
    let name = format!("idp.test:{}", idp.port());
    let answers = vec![(name.clone(), "502 Bad Gateway")];
    let (proxy, proxied) = forward_proxy(Behaviour::Answering(answers), Vec::new(), None).await;
    let (resolve, _) = resolver(Vec::new());
    let refused = through(
        loopback(),
        &ca,
        proxy,
        &[(SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, "proxy")],
        resolve,
    )
    .fetch(&url, "application/json", &Endpoint::Web)
    .await
    .expect_err("the proxy could not reach the name");
    assert!(
        refused_text(&refused).ends_with(&format!("CONNECT {name}: answered 502 Bad Gateway")),
        "{refused}"
    );
    assert_eq!(proxied.connections(), 1);
    assert_eq!(
        reached.load(Ordering::SeqCst),
        4,
        "nothing reached the destination"
    );
}

/// SEC-070, Resolve: a fetcher built with `resolve: proxy` says at `warn`, once, that the proxy
/// it names resolves the destinations and its allow list is the control; one with `resolve: local`
/// says nothing.
#[test]
fn sec_070_resolve_proxy_is_said_at_warn_when_the_fetcher_is_built() {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("held").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let said = |resolve: &str| {
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let url = "http://proxy.corp.example:3128";
        tracing::subscriber::with_default(subscriber, || {
            HttpFetch::new(loopback(), rustls::RootCertStore::empty())
                .through(
                    settings(&[
                        (SETTING_AUTHORITY_EGRESS_PROXY_URL, url),
                        (SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, resolve),
                    ]),
                    None,
                )
                .expect("the fetcher through its proxy");
        });
        String::from_utf8(lines.0.lock().expect("held").clone()).expect("UTF-8")
    };
    let delegated = said("proxy");
    assert_eq!(delegated.lines().count(), 1, "{delegated}");
    assert!(delegated.contains(" WARN "), "{delegated}");
    assert!(
        delegated.contains("event.name=\"authority.egress_proxy_resolves\""),
        "{delegated}"
    );
    assert!(
        delegated.contains("resolved by the egress proxy http://proxy.corp.example:3128"),
        "{delegated}"
    );
    assert!(
        delegated.contains("the proxy's own allow list is the control"),
        "{delegated}"
    );
    let local = said("local");
    assert!(
        local.is_empty(),
        "nothing said with `resolve: local`: {local}"
    );
}

/// SEC-070, the proxy's answer bounded: an answer to `CONNECT` past [`MAX_PROXY_ANSWER_BYTES`]
/// fails at once, and one that never completes, held or trickled, fails at
/// [`PROXY_ANSWER_TIMEOUT`], well within [`FETCH_TIMEOUT`].
#[tokio::test]
async fn sec_070_an_oversized_or_slow_connect_answer_fails_within_its_bound() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let url = format!("https://idp.test:{}/bundle", idp.port());
    let fetch = |behaviour: Behaviour| {
        let (ca, url) = (&ca, url.clone());
        async move {
            let (proxy, _) = forward_proxy(behaviour, Vec::new(), None).await;
            let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
            let started = std::time::Instant::now();
            let refused = through(loopback(), ca, proxy, &[], resolve)
                .fetch(&url, "application/json", &Endpoint::Web)
                .await
                .expect_err("no usable answer");
            (refused_text(&refused), started.elapsed())
        }
    };
    let (oversized, took) = fetch(Behaviour::Oversized).await;
    assert!(oversized.contains("CONNECT"), "{oversized}");
    assert!(
        took < std::time::Duration::from_secs(2),
        "past {MAX_PROXY_ANSWER_BYTES} bytes, at once: {took:?}"
    );
    assert_eq!(PROXY_ANSWER_TIMEOUT, std::time::Duration::from_secs(5));
    let (silent, trickled) = tokio::join!(fetch(Behaviour::Silent), fetch(Behaviour::Trickle));
    for (text, took) in [silent, trickled] {
        assert!(text.contains("no complete answer within 5s"), "{text}");
        assert!(
            took >= PROXY_ANSWER_TIMEOUT
                && took < PROXY_ANSWER_TIMEOUT + std::time::Duration::from_secs(2),
            "{took:?}"
        );
    }
    assert_eq!(reached.load(Ordering::SeqCst), 0);
}

/// SEC-070, Unchanged: a fetch through the proxy ends within [`FETCH_TIMEOUT`], the proxy's time
/// included, when the destination takes the request and never answers.
#[tokio::test]
async fn sec_070_a_fetch_through_the_proxy_ends_within_ten_seconds() {
    let ca = Ca::new("public CA", None);
    let (certificate, key) = server_certificate(&ca, "idp.test");
    let (idp, seen) = asking(&ca, certificate, &key, true).await;
    let (proxy, _) = forward_proxy(Behaviour::Tunnel, Vec::new(), None).await;
    let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
    let started = std::time::Instant::now();
    let refused = through(loopback(), &ca, proxy, &[], resolve)
        .fetch(
            &format!("https://idp.test:{}/bundle", idp.port()),
            "application/json",
            &Endpoint::Web,
        )
        .await
        .expect_err("no answer");
    let took = started.elapsed();
    assert!(
        took >= FETCH_TIMEOUT && took < FETCH_TIMEOUT + std::time::Duration::from_secs(3),
        "{took:?}"
    );
    assert!(refused_text(&refused).contains("within 10s"), "{refused}");
    assert!(
        seen.head.lock().expect("held").starts_with("GET /bundle "),
        "the request reached the destination through the tunnel"
    );
}

/// A file of this test, `name`, holding `text`, written with the line endings Windows writes.
fn written(name: &str, text: &str) -> std::path::PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let directory = std::env::temp_dir().join(format!(
        "permguard-egress-proxy-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&directory).expect("a directory");
    let path = directory.join(name);
    std::fs::write(&path, text.replace("\r\n", "\n").replace('\n', "\r\n")).expect("written");
    path
}

/// `der`, one certificate, as a PEM file writes it.
fn pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut text = "-----BEGIN CERTIFICATE-----\n".to_owned();
    for line in encoded.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        text.push('\n');
    }
    text.push_str("-----END CERTIFICATE-----\n");
    text
}

/// SEC-070, Proxy TLS: an `https://` proxy is spoken to over TLS, verified under `ca` alone when
/// given, its CA file read even with Windows line endings, and the destination's TLS spoken inside
/// that TLS; under another CA, or under the platform's roots that do not hold it, the fetch fails
/// before `CONNECT`. A `ca` that holds no CA certificate refuses the start.
#[tokio::test]
async fn sec_070_an_https_proxy_is_verified_under_its_ca() {
    let public = Ca::new("public CA", None);
    let proxies = Ca::new("proxy CA", None);
    let (certificate, key) = server_certificate(&public, "idp.test");
    let (idp, reached) = serve(certificate, &key, Answer::Ok(b"{}".to_vec())).await;
    let (shown, shown_key) = server_certificate(&proxies, "127.0.0.1");
    let (proxy, proxied) = forward_proxy(
        Behaviour::Tunnel,
        Vec::new(),
        Some(tls_server(shown, &shown_key)),
    )
    .await;
    let url = format!("https://idp.test:{}/bundle", idp.port());
    let proxy_url = format!("https://{proxy}");
    let fetcher = |ca: Option<&std::path::Path>| {
        let (resolve, _) = resolver(vec![("idp.test", vec![idp])]);
        let ca = ca.map(|path| path.display().to_string());
        let mut pairs = vec![(SETTING_AUTHORITY_EGRESS_PROXY_URL, proxy_url.as_str())];
        if let Some(ca) = &ca {
            pairs.push((SETTING_AUTHORITY_EGRESS_PROXY_CA, ca.as_str()));
        }
        HttpFetch::new(loopback(), web_roots(&public))
            .with_resolver(resolve)
            .through(settings(&pairs), None)
    };

    let trusted = written("proxy-ca.pem", &proxies.certificate.pem());
    let fetched = fetcher(Some(&trusted))
        .expect("the proxy's CA reads")
        .fetch(&url, "application/json", &Endpoint::Web)
        .await
        .expect("TLS to the proxy, TLS inside it");
    assert_eq!(fetched.body, b"{}");
    assert_eq!(
        (proxied.heads().len(), reached.load(Ordering::SeqCst)),
        (1, 1)
    );

    let other = written(
        "other-ca.pem",
        &Ca::new("another CA", None).certificate.pem(),
    );
    for fetcher in [
        fetcher(Some(&other)).expect("another CA reads"),
        fetcher(None).expect("the platform's roots"),
    ] {
        let refused = fetcher
            .fetch(&url, "application/json", &Endpoint::Web)
            .await
            .expect_err("a proxy its roots do not hold");
        assert!(
            refused
                .detail()
                .contains(&format!("the egress proxy {proxy_url}: the TLS handshake")),
            "{refused:?}"
        );
        assert_eq!(
            refused.failure(),
            &Failure::Proxy(ProxyFailure::Failed),
            "the proxy's TLS is the platform's egress, never the destination's"
        );
    }
    assert_eq!(
        proxied.heads().len(),
        1,
        "no CONNECT to an unverified proxy"
    );
    assert_eq!(reached.load(Ordering::SeqCst), 1);

    let (leaf, _) = server_certificate(&proxies, "127.0.0.1");
    let leaf = written("leaf.pem", &pem(&leaf));
    let refused = fetcher(Some(&leaf)).expect_err("not a CA");
    assert!(
        format!("{refused:#}").contains("PERMGUARD_AUTHORITY_EGRESS_PROXY_CA"),
        "{refused:#}"
    );
    let empty = written("empty.pem", "");
    fetcher(Some(&empty)).expect_err("no certificate");
    fetcher(Some(&trusted.with_file_name("absent.pem"))).expect_err("no file");
}

/// SEC-072 through a real proxy (`req1-iam-community.md` A reason a tenant reads): a fetch that
/// fails on the operator's side, the destination's name resolving to a private address the egress
/// rules refuse, directly or with a proxy, the proxy refusing (403), unreachable or answering 407,
/// or answering 502 for every checked address, gives its tenant, the reason `fetch_failed` keeps
/// and a create's `jwks.not_fetched` answers, the address its source names and what failed by
/// its kind: never the proxy's URL, host or port, an address the name resolved to or a
/// credential. The warning `authority.fetch_failed` says them all to the operator, the proxy's
/// credentials excepted.
#[test]
fn sec_072_a_reason_names_neither_the_proxy_nor_an_address_resolved() {
    use base64::Engine as _;
    use permguard_authority_plane::fetcher::{Due, read_once};
    use permguard_authority_plane::identity_sources::{IdentitySource, OIDC, SourceState};

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("held").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    const KEYS: &str = "https://idp.test/keys";
    const PASSWORD: &str = "s3cr3t-of-the-proxy";
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("permguard:{PASSWORD}"));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let serde_json::Value::Object(settings_of_source) = serde_json::json!({
        "issuer": "https://idp.test",
        "audience": "https://ap.acme.com:8443/authority/v1/token",
        "jwks": { "url": KEYS },
        "algorithms": ["EdDSA"],
        "map": [],
    }) else {
        unreachable!("an object")
    };
    let due = Due::of(&IdentitySource {
        tenant: permguard_core::identifier::Tenant::Platform,
        name: "corp-idp".to_owned(),
        r#type: Some(permguard_core::identifier::TenantType::Administration),
        kind: OIDC.to_owned(),
        state: SourceState::Active,
        settings: settings_of_source,
        material: None,
    })
    .expect("its fetches")
    .remove(0);
    assert_eq!(due.url, KEYS);
    let private: SocketAddr = "10.20.0.7:443".parse().expect("an address");
    let public: Vec<SocketAddr> = ["1.1.1.1:443", "[2606:4700::1111]:443"]
        .iter()
        .map(|address| address.parse().expect("an address"))
        .collect();
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        listener.local_addr().expect("an address")
    };
    // A fetcher through the proxy `proxy.corp.test` at `at`, with credentials, `idp.test` resolving
    // to `addresses`; or directly, without a proxy.
    let fetcher = |at: Option<SocketAddr>, addresses: Vec<SocketAddr>| {
        let mut names = vec![("idp.test", addresses)];
        let fetcher = HttpFetch::new(Egress::default(), rustls::RootCertStore::empty());
        let Some(at) = at else {
            return fetcher.with_resolver(resolver(names).0);
        };
        names.push(("proxy.corp.test", vec![at]));
        let url = format!("http://proxy.corp.test:{}", at.port());
        fetcher
            .with_resolver(resolver(names).0)
            .through(
                settings(&[
                    (SETTING_AUTHORITY_EGRESS_PROXY_URL, url.as_str()),
                    (SETTING_AUTHORITY_EGRESS_PROXY_USER, "permguard"),
                    (
                        SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF,
                        "egress-proxy-password",
                    ),
                ]),
                Some(&EgressProxyPassword::new(zeroize::Zeroizing::new(
                    PASSWORD.to_owned(),
                ))),
            )
            .expect("the fetcher through its proxy")
    };
    let proxy = |status: &'static str| {
        runtime
            .block_on(forward_proxy(Behaviour::Status(status), Vec::new(), None))
            .0
    };
    let cases = [
        (
            "a private address, directly",
            None,
            vec![private],
            "refused by the egress rules: an address of its host is not one they admit",
            vec!["10.20.0.7 is private"],
        ),
        (
            "a private address, with a proxy",
            Some(proxy("200 Connection established")),
            vec![public[0], private],
            "refused by the egress rules: an address of its host is not one they admit",
            vec!["10.20.0.7 is private"],
        ),
        (
            "a proxy refusing",
            Some(proxy("403 Forbidden")),
            vec![public[0]],
            "refused by the platform's egress",
            vec!["CONNECT 1.1.1.1:443: answered 403 Forbidden"],
        ),
        (
            "a proxy unreachable",
            Some(closed),
            vec![public[0]],
            "not read: the platform's egress failed",
            vec!["connecting: no address accepted a connection: 127.0.0.1:"],
        ),
        (
            "a proxy answering 407",
            Some(proxy("407 Proxy Authentication Required")),
            vec![public[0]],
            "not read: the platform's egress failed",
            vec!["CONNECT 1.1.1.1:443: answered 407 Proxy Authentication Required"],
        ),
        (
            "a proxy answering 502 for every checked address",
            Some(proxy("502 Bad Gateway")),
            public.clone(),
            "the platform's egress reached no address of its host",
            vec![
                "CONNECT 1.1.1.1:443: answered 502 Bad Gateway",
                "CONNECT [2606:4700::1111]:443: answered 502 Bad Gateway",
            ],
        ),
    ];
    for (case, at, addresses, what, detail) in cases {
        let fetcher = fetcher(at, addresses.clone());
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        // The fetcher's loop keeps the `Display` of what `read` refused in `fetch_failed`; a create
        // answers what `read_once` gives in `jwks.not_fetched`, and says the detail at `warn`.
        let (kept, answered) = tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                let kept = due.read(&fetcher).await.expect_err(case);
                let answered = read_once(&due, &fetcher).await.expect_err(case);
                (kept, answered)
            })
        });
        let log = String::from_utf8(lines.0.lock().expect("held").clone()).expect("UTF-8");
        let reason = format!("{KEYS}: {what}");
        assert_eq!(kept.to_string(), reason, "{case}: fetch_failed");
        assert_eq!(answered, reason, "{case}: the create's not_fetched");
        let mut unsaid = vec![
            "proxy".to_owned(),
            "127.0.0.1".to_owned(),
            closed.port().to_string(),
            PASSWORD.to_owned(),
            encoded.clone(),
        ];
        unsaid.extend(at.map(|at| at.port().to_string()));
        unsaid.extend(addresses.iter().map(|address| address.ip().to_string()));
        for unsaid in &unsaid {
            assert!(!reason.contains(unsaid), "{case}: {unsaid} in {reason}");
        }
        // The operator reads it all in the log: the proxy and the addresses, never its password.
        assert_eq!(log.lines().count(), 1, "{case}: {log}");
        assert!(log.contains(" WARN "), "{case}: {log}");
        assert!(
            log.contains("event.name=\"authority.fetch_failed\""),
            "{case}: {log}"
        );
        assert!(log.contains(&reason), "{case}: {log}");
        assert!(log.contains(kept.detail()), "{case}: {log}");
        for detail in detail {
            assert!(log.contains(detail), "{case}: {detail} not in {log}");
        }
        if let Some(at) = at
            && !case.starts_with("a private address")
        {
            assert!(
                log.contains(&format!(
                    "the egress proxy http://proxy.corp.test:{}: ",
                    at.port()
                )),
                "{case}: {log}"
            );
        }
        for secret in [PASSWORD, encoded.as_str()] {
            assert!(!log.contains(secret), "{case}: {log}");
        }
    }
}
