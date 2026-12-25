// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0
//! `host.trust` (`req1-iam-community.md` Trust: federated or unfederated; SEC-049, ARCH-011): one
//! setting decides what a Host may name, and what an unfederated Host must not name is refused at
//! start, never ignored.

use permguard_core::config::*;
use permguard_core::trust::HostTrust;
use permguard_core::{BuildSettings, Config, ConfigFile};

const NAMESPACE: &str = "permguard://acme.com/global/eu-west-1/";

const PLATFORM_BLOCK: &str = "platform:
  url: https://platform.acme.com:11443
  identifier: permguard://acme.com/global/eu-west-1/platform/platform-plane
  anchor: /etc/permguard/credentials/chain.pem
";

fn layers(file: &str, environment: &[(&str, &str)]) -> Result<Config, String> {
    let file = ConfigFile::parse(file).map_err(|error| format!("{error:#}"))?;
    Config::from_layers(
        BuildSettings::new("1.2.3", "2026", "Build Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(file.settings()).with_environment(
            environment
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        ),
    )
    .map_err(|error| format!("{error:#}"))
}

fn read(file: &str) -> Config {
    layers(file, &[]).unwrap_or_else(|error| panic!("{error}"))
}

fn refused(file: &str) -> String {
    layers(file, &[]).expect_err("refused at start")
}

fn unfederated(rest: &str) -> String {
    format!("host:\n  trust: unfederated\n  namespace: {NAMESPACE}\n{rest}")
}

#[test]
fn a_host_is_federated_unless_it_says_otherwise() {
    let config = read(PLATFORM_BLOCK);
    assert_eq!(config.host_trust(), HostTrust::Federated);
    assert_eq!(config.host_namespace(), None);
    assert!(config.platform().is_some());
}

#[test]
fn an_unfederated_host_states_its_namespace_and_nothing_of_a_partition() {
    let config = read(&unfederated(""));
    assert_eq!(config.host_trust(), HostTrust::Unfederated);
    assert_eq!(
        config.host_namespace().map(ToString::to_string).as_deref(),
        Some(NAMESPACE)
    );
    assert_eq!(config.platform(), None);
    assert_eq!(config.credential(), None);
    assert_eq!(config.admin_addr(), None);
}

#[test]
fn sec_049_an_unfederated_host_naming_a_partition_or_an_api_is_refused_naming_it() {
    for (rest, named) in [
        (PLATFORM_BLOCK, "`platform`"),
        (
            "credential:\n  cert: host.pem\n  key: host.key\n",
            "`credential`",
        ),
        ("admin:\n  addr: 127.0.0.1:5444\n", "`admin`"),
        ("peer:\n  addr: 0.0.0.0:5445\n", "`peer`"),
    ] {
        let said = refused(&unfederated(rest));
        assert!(said.contains("unfederated"), "{said}");
        assert!(said.contains(named), "{named}: {said}");
    }
}

#[test]
fn sec_049_an_unfederated_host_without_a_namespace_is_refused() {
    let said = refused("host:\n  trust: unfederated\n");
    assert!(said.contains(SETTING_HOST_NAMESPACE), "{said}");
}

#[test]
fn sec_049_a_federated_host_never_states_a_namespace() {
    let said = refused(&format!(
        "{PLATFORM_BLOCK}host:\n  trust: federated\n  namespace: {NAMESPACE}\n"
    ));
    assert!(said.contains(SETTING_HOST_NAMESPACE), "{said}");
    assert!(said.contains("credential"), "{said}");
}

/// The three refusals of `host.trust` read as written, one space between each word: no line of
/// their text carries the indentation of the source it was written in.
#[test]
fn the_refusals_of_the_trust_read_whole() {
    let federated = refused(&format!(
        "{PLATFORM_BLOCK}host:\n  trust: federated\n  namespace: {NAMESPACE}\n"
    ));
    let naming = refused(&unfederated(PLATFORM_BLOCK));
    let nameless = refused("host:\n  trust: unfederated\n");
    for (said, sentence) in [
        (
            &federated,
            "is set on a federated Host: its org, partition and region come from its credential; \
             only `host.trust: unfederated` states a namespace",
        ),
        (
            &naming,
            "names `platform`: it reads no Platform Plane, holds no credential and serves neither \
             the Operations API nor the Peer API; remove them, or make the Host federated",
        ),
        (
            &nameless,
            "(`host.namespace`): the org, partition and region it runs in, \
             `permguard://<org>/<partition>/<region>/`",
        ),
    ] {
        assert!(said.contains(sentence), "{said}");
        assert!(!said.contains("  "), "{said}");
    }
}

#[test]
fn a_trust_or_a_namespace_that_cannot_be_read_is_refused_by_its_setting() {
    let said = refused("host:\n  trust: sovereign\n");
    assert!(said.contains(SETTING_HOST_TRUST), "{said}");
    for namespace in [
        "permguard://acme.com/global/",
        "permguard://acme.com/global/eu-west-1/platform/host/",
        "permguard://acme.com/main/eu-west-1/",
    ] {
        let said = refused(&format!(
            "host:\n  trust: unfederated\n  namespace: {namespace}\n"
        ));
        assert!(said.contains(SETTING_HOST_NAMESPACE), "{namespace}: {said}");
    }
}

#[test]
fn arch_011_the_trust_is_listed_in_force_as_a_startup_setting() {
    let config = read(&unfederated(""));
    let settings = config.effective_settings();
    let find = |key: &str| {
        settings
            .iter()
            .find(|setting| setting.key == key)
            .unwrap_or_else(|| panic!("{key} is listed"))
    };
    let trust = find(SETTING_HOST_TRUST);
    assert_eq!(trust.value.as_deref(), Some("unfederated"));
    assert_eq!(trust.class, SettingClass::Startup);
    let namespace = find(SETTING_HOST_NAMESPACE);
    assert_eq!(namespace.value.as_deref(), Some(NAMESPACE));
    assert_eq!(namespace.class, SettingClass::Startup);
    let config = read(PLATFORM_BLOCK);
    let settings = config.effective_settings();
    let trust = settings
        .iter()
        .find(|setting| setting.key == SETTING_HOST_TRUST)
        .expect("listed");
    assert_eq!(trust.value.as_deref(), Some("federated"), "the default");
}

#[test]
fn the_environment_states_the_trust_as_the_file_does() {
    let config = layers(
        "",
        &[
            ("PERMGUARD_HOST_TRUST", "unfederated"),
            ("PERMGUARD_HOST_NAMESPACE", NAMESPACE),
        ],
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(config.host_trust(), HostTrust::Unfederated);
}
