// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `authorityPlane.egress.proxy` (`req4-egress-proxy-otlp-tls.md` Part 2, iteration 5 WP-03): every
//! setting accepted and refused, in the file and in the environment, and `HTTPS_PROXY`,
//! `HTTP_PROXY` and `NO_PROXY` changing nothing.

#![allow(clippy::expect_used, clippy::panic)]

use super::*;
use crate::error::SecretError;
use crate::planes::settings::{PlaneSettingKeys, check_plane_settings, plane_settings};
use crate::secrets::Secret;
use crate::{BuildSettings, Layers, Value};

fn value(text: &str) -> Value {
    serde_norway::from_str(text).expect("the YAML parses")
}

/// A configuration of the Authority Plane's settings, `file` the file's layer and `environment`
/// the environment's, which every variable of the process reaches as it would at the start.
fn config(file: &[(String, String)], environment: &[(&str, &str)]) -> Config {
    Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        PlaneSettingKeys::AUTHORITY.settings(),
        Layers::new().with_file(file.to_vec()).with_environment(
            environment
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        ),
    )
    .expect("the layers build a config")
}

/// The settings `authorityPlane:` writes, `block` its `egress.proxy` block, one member a line.
fn file(block: &[(&str, &str)]) -> anyhow::Result<Vec<(String, String)>> {
    let mut text = "egress:\n  proxy:\n".to_owned();
    for (member, written) in block {
        text.push_str(&format!("    {member}: {written}\n"));
    }
    plane_settings(&value(&text), PlaneSettingKeys::AUTHORITY)
}

/// The proxy the environment `pairs` state, read and checked at the start.
fn from_environment(pairs: &[(&str, &str)]) -> anyhow::Result<Option<EgressProxy>> {
    let config = config(&[], pairs);
    check_plane_settings(&config, PlaneSettingKeys::AUTHORITY)?;
    authority_egress_proxy(&config)
}

/// What `req4` writes in its example, the proxy a deployment behind a corporate proxy states.
fn expected() -> EgressProxy {
    EgressProxy {
        url: "https://proxy.corp.internal:3128".to_owned(),
        secure: true,
        host: "proxy.corp.internal".to_owned(),
        port: 3128,
        ca: Some(PathBuf::from("/etc/permguard/trust/proxy-ca.pem")),
        user: Some("permguard".to_owned()),
        password_ref: Some(SecretRef::new("egress-proxy-password")),
        bypass: vec![
            Bypass::Suffix(".svc.cluster.local".to_owned()),
            Bypass::Name("keycloak.internal".to_owned()),
            Bypass::Range("10.20.0.0/16".parse().expect("a network")),
        ],
        resolve: Resolve::Local,
    }
}

/// WP-03: the whole block, in the file and in the environment, reads as one proxy; `url` alone is
/// a proxy too, resolving locally and bypassing nothing; a relative `ca` is resolved against the
/// working directory; no block, no proxy.
#[test]
fn every_accepted_setting_reads_from_the_file_and_from_the_environment() {
    let settings = file(&[
        ("url", "https://proxy.corp.internal:3128"),
        ("ca", "/etc/permguard/trust/proxy-ca.pem"),
        ("user", "permguard"),
        ("password_ref", "egress-proxy-password"),
        (
            "bypass",
            "[.svc.cluster.local, Keycloak.Internal, 10.20.0.0/16]",
        ),
        ("resolve", "local"),
    ])
    .expect("the block reads");
    assert_eq!(
        settings
            .iter()
            .find(|(key, _)| key == SETTING_AUTHORITY_EGRESS_PROXY_BYPASS)
            .map(|(_, value)| value.as_str()),
        Some(".svc.cluster.local\nKeycloak.Internal\n10.20.0.0/16")
    );
    let read = config(&settings, &[]);
    check_plane_settings(&read, PlaneSettingKeys::AUTHORITY).expect("accepted at the start");
    assert_eq!(
        authority_egress_proxy(&read).expect("read"),
        Some(expected())
    );

    let environment = from_environment(&[
        (
            SETTING_AUTHORITY_EGRESS_PROXY_URL,
            "https://proxy.corp.internal:3128",
        ),
        (
            SETTING_AUTHORITY_EGRESS_PROXY_CA,
            "/etc/permguard/trust/proxy-ca.pem",
        ),
        (SETTING_AUTHORITY_EGRESS_PROXY_USER, "permguard"),
        (
            SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF,
            "egress-proxy-password",
        ),
        (
            SETTING_AUTHORITY_EGRESS_PROXY_BYPASS,
            ".svc.cluster.local, keycloak.internal 10.20.0.0/16",
        ),
        (SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, "local"),
    ])
    .expect("accepted at the start");
    assert_eq!(environment, Some(expected()));

    // `url` alone: `http://`, its port the scheme's, the Host resolving, nothing bypassed.
    for (url, secure, host, port) in [
        (
            "http://proxy.corp.internal",
            false,
            "proxy.corp.internal",
            80,
        ),
        (
            "https://proxy.corp.internal/",
            true,
            "proxy.corp.internal",
            443,
        ),
        ("http://10.0.0.8:3128", false, "10.0.0.8", 3128),
        ("http://[fd00::8]:3128", false, "fd00::8", 3128),
    ] {
        let proxy = from_environment(&[(SETTING_AUTHORITY_EGRESS_PROXY_URL, url)])
            .expect("accepted")
            .expect("a proxy");
        assert_eq!(
            (proxy.secure, proxy.host.as_str(), proxy.port),
            (secure, host, port),
            "{url}"
        );
        assert_eq!(proxy.resolve, Resolve::Local);
        assert!(proxy.bypass.is_empty() && proxy.user.is_none() && proxy.ca.is_none());
    }
    let delegated = file(&[
        ("url", "http://proxy.corp.internal:3128"),
        ("bypass", "[.svc.cluster.local, keycloak]"),
        ("resolve", "proxy"),
    ])
    .expect("names and suffixes alone");
    assert_eq!(
        authority_egress_proxy(&config(&delegated, &[]))
            .expect("read")
            .expect("a proxy")
            .resolve,
        Resolve::Proxy
    );

    let relative = from_environment(&[
        (
            SETTING_AUTHORITY_EGRESS_PROXY_URL,
            "https://proxy.corp.internal:3128",
        ),
        (SETTING_AUTHORITY_EGRESS_PROXY_CA, "trust/proxy-ca.pem"),
    ])
    .expect("accepted")
    .expect("a proxy");
    assert_eq!(
        relative.ca,
        Some(config(&[], &[]).working_dir().join("trust/proxy-ca.pem"))
    );

    assert_eq!(from_environment(&[]).expect("nothing stated"), None);
    // Blank is not stated, as a credential's settings are.
    assert_eq!(
        from_environment(&[(SETTING_AUTHORITY_EGRESS_PROXY_URL, "  ")]).expect("blank"),
        None
    );
}

/// WP-03, the refusals: each setting the fetcher cannot use is refused at the start with its own
/// message, in the file and in the environment alike.
#[test]
fn every_refused_setting_is_refused_at_the_start_by_name_in_the_file_and_the_environment() {
    const URL: &str = "http://proxy.corp.internal:3128";
    const SECURE: &str = "https://proxy.corp.internal:3128";
    // Each case: the members as the file writes them, and what the refusal says.
    let cases: &[(&[(&str, &str)], &str)] = &[
        (&[("url", "socks5://proxy:1080")], "a `socks5` URL"),
        (&[("url", "proxy.corp.internal:3128")], "not a URL"),
        (&[("url", "http://proxy:3128/route")], "never a path"),
        (&[("url", "http://proxy:3128?x=1")], "never a path"),
        (&[("url", "http://proxy:99999")], "no valid port"),
        (&[("url", "http://proxy:0")], "no valid port"),
        (&[("url", "http://-proxy-:3128")], "no name or address"),
        (&[("url", "http://[proxy]:3128")], "no IPv6 address"),
        (
            &[("url", URL), ("ca", "/trust/proxy-ca.pem")],
            "in the clear",
        ),
        (&[("url", URL), ("user", "permguard")], "both or neither"),
        (
            &[("url", URL), ("password_ref", "egress-proxy-password")],
            "both or neither",
        ),
        (
            &[
                ("url", URL),
                ("user", "perm:guard"),
                ("password_ref", "egress-proxy-password"),
            ],
            "a `:`",
        ),
        (
            &[("url", URL), ("bypass", "[\"*.acme.com\"]")],
            "none of a name",
        ),
        (
            &[("url", URL), ("bypass", "[10.20.0.0/33]")],
            "none of a name",
        ),
        (&[("url", URL), ("bypass", "[0.0.0.0/0]")], "none of a name"),
        (
            &[("url", URL), ("bypass", "[\"acme..com\"]")],
            "none of a name",
        ),
        (&[("url", URL), ("bypass", "[\".\"]")], "none of a name"),
        (
            &[("url", URL), ("bypass", "[10.20.30.400]")],
            "none of a name",
        ),
        (
            &[
                ("url", URL),
                ("bypass", "[10.20.0.0/16]"),
                ("resolve", "proxy"),
            ],
            "with `resolve: proxy`",
        ),
        (
            &[
                ("url", URL),
                ("bypass", "[\"10.20.0.7\"]"),
                ("resolve", "proxy"),
            ],
            "with `resolve: proxy`",
        ),
        (&[("url", URL), ("resolve", "dns")], "is `dns`"),
        (&[("url", URL), ("resolve", "Proxy")], "is `Proxy`"),
        (&[("resolve", "proxy")], "says who resolves"),
        (&[("resolve", "local")], "no proxy is named"),
        (&[("bypass", "[.svc.cluster.local]")], "no proxy is named"),
        (&[("ca", "/trust/proxy-ca.pem")], "no proxy is named"),
        (
            &[
                ("user", "permguard"),
                ("password_ref", "egress-proxy-password"),
            ],
            "no proxy is named",
        ),
        (&[("url", SECURE), ("user", "permguard")], "both or neither"),
    ];
    for (block, says) in cases {
        let from_file = format!("{:#}", file(block).expect_err("refused in the file"));
        assert!(from_file.contains(says), "{block:?}: {from_file}");
        let pairs: Vec<(&str, String)> = block
            .iter()
            .map(|(member, written)| {
                let key = SETTINGS
                    .iter()
                    .find(|(_, name)| name == member)
                    .map(|(key, _)| *key)
                    .expect("a member");
                (key, written.trim_matches(['[', ']', '"']).to_owned())
            })
            .collect();
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        let from_environment = format!(
            "{:#}",
            from_environment(&pairs).expect_err("refused in the environment")
        );
        assert!(
            from_environment.contains(says),
            "{block:?}: {from_environment}"
        );
        // The refusal names the setting by its place in the file and by its variable.
        assert!(
            from_environment.contains("`authorityPlane.egress.proxy.")
                && from_environment.contains("PERMGUARD_AUTHORITY_EGRESS_PROXY_"),
            "{from_environment}"
        );
    }

    // A URL with credentials in it is refused without being repeated: it may hold a password.
    for refused in [
        format!(
            "{:#}",
            file(&[("url", "http://permguard:hunter2@proxy:3128")]).expect_err("a user")
        ),
        format!(
            "{:#}",
            from_environment(&[(
                SETTING_AUTHORITY_EGRESS_PROXY_URL,
                "http://permguard:hunter2@proxy:3128"
            )])
            .expect_err("a user")
        ),
    ] {
        assert!(refused.contains("names a user"), "{refused}");
        assert!(!refused.contains("hunter2"), "{refused}");
    }

    // Another Plane fetches no trust material, and the block takes no other member.
    let other = format!(
        "{:#}",
        plane_settings(
            &value("egress:\n  proxy:\n    url: http://proxy:3128\n"),
            PlaneSettingKeys::DATA
        )
        .expect_err("a Data Plane has no fetcher")
    );
    assert!(other.contains("belongs to the Authority Plane"), "{other}");
    let unknown = format!(
        "{:#}",
        file(&[("url", "http://proxy:3128"), ("no_proxy", "\"*\"")]).expect_err("unknown")
    );
    assert!(unknown.contains("unknown field `no_proxy`"), "{unknown}");
}

/// WP-03, Environment: `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, set for another program, choose
/// no proxy and bypass nothing; only Permguard's own settings do.
#[test]
fn https_proxy_and_no_proxy_change_nothing() {
    let foreign = [
        ("HTTPS_PROXY", "http://elsewhere.example:3128"),
        ("https_proxy", "http://elsewhere.example:3128"),
        ("HTTP_PROXY", "http://elsewhere.example:3128"),
        ("ALL_PROXY", "http://elsewhere.example:3128"),
        ("NO_PROXY", "*"),
        ("no_proxy", ".svc.cluster.local"),
    ];
    assert_eq!(from_environment(&foreign).expect("accepted"), None);
    let mut stated = foreign.to_vec();
    stated.push((
        SETTING_AUTHORITY_EGRESS_PROXY_URL,
        "http://proxy.corp.internal:3128",
    ));
    let proxy = from_environment(&stated)
        .expect("accepted")
        .expect("Permguard's own proxy");
    assert_eq!(proxy.url, "http://proxy.corp.internal:3128");
    assert!(proxy.bypass.is_empty(), "NO_PROXY bypasses nothing");
    assert!(!proxy.bypasses_name("keycloak.svc.cluster.local"));
}

/// `bypass`: a name equal to the URL's host, without regard to case; a `.suffix` matching every
/// name that ends with it, never the bare name; a range matching when every address lies in it,
/// one range alone, so a name never goes partly direct.
#[test]
fn bypass_matches_names_suffixes_and_whole_ranges() {
    let proxy = expected();
    assert!(proxy.bypasses_name("keycloak.internal"));
    assert!(proxy.bypasses_name("KeyCloak.Internal"));
    assert!(!proxy.bypasses_name("keycloak.internal.evil.example"));
    assert!(!proxy.bypasses_name("ns.keycloak.internal"));
    assert!(proxy.bypasses_name("spire.svc.cluster.local"));
    assert!(proxy.bypasses_name("a.b.SVC.cluster.local"));
    assert!(!proxy.bypasses_name("svc.cluster.local"));
    assert!(!proxy.bypasses_name("evilsvc.cluster.local"));
    assert!(
        !proxy.bypasses_name("10.20.0.7"),
        "a range matches addresses"
    );

    let address = |text: &str| text.parse::<IpAddr>().expect("an address");
    assert!(proxy.bypasses_addresses(&[address("10.20.0.7")]));
    assert!(proxy.bypasses_addresses(&[address("10.20.0.7"), address("10.20.9.9")]));
    assert!(proxy.bypasses_addresses(&[address("::ffff:10.20.0.7")]));
    assert!(
        !proxy.bypasses_addresses(&[address("10.20.0.7"), address("203.0.113.9")]),
        "partly inside: through the proxy"
    );
    assert!(!proxy.bypasses_addresses(&[]));
    let two = EgressProxy {
        bypass: vec![
            Bypass::Range("10.20.0.0/16".parse().expect("a network")),
            Bypass::Range("10.30.0.0/16".parse().expect("a network")),
        ],
        ..expected()
    };
    assert!(
        !two.bypasses_addresses(&[address("10.20.0.7"), address("10.30.0.7")]),
        "each range is judged alone"
    );
}

/// A store holding one secret, `egress-proxy-password`.
struct Holding;

impl SecretStore for Holding {
    fn name(&self) -> &'static str {
        "holding"
    }

    fn resolve(&self, reference: &SecretRef) -> crate::secrets::Result<Secret> {
        match reference.name() {
            "egress-proxy-password" => Ok(Secret::new(b"  s3cr3t:with colon\n".to_vec())),
            other => Err(SecretError::NotFound {
                reference: other.to_owned(),
            }),
        }
    }
}

/// WP-03, the secret reference: `password_ref` resolves from the store once, its text trimmed;
/// without a store, or one that does not hold it, the start is refused naming the reference and
/// never a value; the password's `Debug` shows nothing of it.
#[test]
fn the_password_resolves_from_the_secret_store_or_refuses_the_start() {
    let with = |reference: &str| {
        config(
            &[],
            &[
                (SETTING_AUTHORITY_EGRESS_PROXY_URL, "http://proxy:3128"),
                (SETTING_AUTHORITY_EGRESS_PROXY_USER, "permguard"),
                (SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF, reference),
            ],
        )
    };
    let password = authority_egress_proxy_password(&with("egress-proxy-password"), Some(&Holding))
        .expect("resolved")
        .expect("a password");
    assert_eq!(password.expose(), "s3cr3t:with colon");
    assert_eq!(format!("{password:?}"), "EgressProxyPassword(..)");
    assert!(
        authority_egress_proxy_password(&config(&[], &[]), None)
            .expect("nothing stated")
            .is_none()
    );

    let unresolved = format!(
        "{:#}",
        authority_egress_proxy_password(&with("missing"), Some(&Holding)).expect_err("not held")
    );
    assert!(unresolved.contains("`missing`"), "{unresolved}");
    assert!(
        unresolved.contains("PERMGUARD_AUTHORITY_EGRESS_PROXY_PASSWORD_REF"),
        "{unresolved}"
    );
    let storeless = format!(
        "{:#}",
        authority_egress_proxy_password(&with("egress-proxy-password"), None)
            .expect_err("no store")
    );
    assert!(
        storeless.contains("operations.secrets.provider"),
        "{storeless}"
    );
    for refused in [unresolved, storeless] {
        assert!(!refused.contains("s3cr3t"), "{refused}");
    }
}
