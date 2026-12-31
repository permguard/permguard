// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A certificate pair caught mid-rotation (`req1-iam-community.md` Run a Plane with its
//! credential, Replacement half done and Certificate expired; `req5-startup-and-lab-robustness.md`
//! F10): a file missing or cut short, or a certificate and a key that do not match, keeps the pair
//! held while it is valid, from files and with a key the Host's custody holds, said once in the
//! log; the new pair is taken at the first use once both agree; a pair held past its `not_after`
//! is never used.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use std::time::Duration;

use permguard_objects::crypto::suite::SigningKey;
use permguard_objects::crypto::suite::Suite;
use permguard_peer_client::credentials::CertificateCredential;

const ORDERS: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";

/// A directory of the test's own, with the log every test here shares in place: installed before
/// any credential is read, whichever test is first.
fn scratch(tag: &str) -> PathBuf {
    install_log();
    let dir = std::env::temp_dir().join(format!(
        "permguard-client-rotation-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// A certificate of `key` naming [`ORDERS`], self-signed, valid from a minute ago for `seconds`
/// from now, PEM.
fn certificate_of(key: &rcgen::KeyPair, seconds: u64) -> String {
    let now = permguard_core::time::unix_now();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(ORDERS).expect("a URI"),
    ));
    params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now - 60);
    params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now + seconds);
    params.self_signed(key).expect("signed").pem()
}

/// A new key and its certificate, valid for `seconds`, both PEM.
fn pair(seconds: u64) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    (certificate_of(&key, seconds), key.serialize_pem())
}

/// The first half of `text`: a file caught mid-write.
fn cut(text: &str) -> &str {
    &text[..text.len() / 2]
}

/// The event a pair kept past a rotation half done is said with.
const NOT_RELOADED: &str = "client.credential_not_reloaded";

thread_local! {
    /// How many [`NOT_RELOADED`] this thread has logged: each test reads on its own.
    static SAID: Cell<usize> = const { Cell::new(0) };
}

/// The one log of this process, which counts [`NOT_RELOADED`] for the thread that says it.
///
/// One for the process, and not one a thread is given while a test counts: whether an event is
/// recorded is kept once for the process, and is asked of the log of the first thread to reach it.
/// A test with no log, in another thread, then turned the event off for all.
struct Counted;

fn install_log() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        tracing::subscriber::set_global_default(Counted).expect("the only log of the process");
    });
}

struct EventName(Option<String>);

impl tracing::field::Visit for EventName {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "event.name" {
            self.0 = Some(value.to_owned());
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "event.name" {
            self.0 = Some(format!("{value:?}").trim_matches('"').to_owned());
        }
    }
}

impl tracing::Subscriber for Counted {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut name = EventName(None);
        event.record(&mut name);
        if name.0.as_deref() == Some(NOT_RELOADED) {
            SAID.with(|said| said.set(said.get() + 1));
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Runs `body`: what it answers, and how many [`NOT_RELOADED`] it logged.
fn counting_kept<T>(body: impl FnOnce() -> T) -> (T, usize) {
    let before = SAID.get();
    let answer = body();
    (answer, SAID.get() - before)
}

fn write(path: &Path, text: &str) {
    std::fs::write(path, text).expect("written");
}

/// Replacement half done, from files: the certificate missing, cut short, its key missing or cut
/// short, and a certificate written before its key each keep the pair held, said once in the log;
/// the new pair is taken at the first use once both agree.
#[test]
fn a_pair_of_files_mid_rotation_keeps_the_pair_held_until_both_agree() {
    let dir = scratch("files");
    let (cert, key) = (dir.join("orders.pem"), dir.join("orders.key"));
    let (held_cert, held_key) = pair(3600);
    write(&cert, &held_cert);
    write(&key, &held_key);
    let credential = CertificateCredential::new(cert.clone(), key.clone());
    let held = credential.current().expect("the pair").x5t.clone();
    let (new_cert, new_key) = pair(3600);

    let ((), said) = counting_kept(|| {
        let kept = |what: &str| {
            for _ in 0..3 {
                assert_eq!(
                    credential.current().expect(what).x5t,
                    held,
                    "{what}: the pair held"
                );
            }
        };
        std::fs::remove_file(&cert).expect("removed");
        kept("the certificate missing");
        write(&cert, cut(&new_cert));
        kept("the certificate cut short");
        write(&cert, &held_cert);
        std::fs::remove_file(&key).expect("removed");
        kept("the key missing");
        write(&key, cut(&new_key));
        kept("the key cut short");
        // The rotation writes the certificate before its key.
        write(&key, &held_key);
        write(&cert, &new_cert);
        kept("the certificate not of the key");
    });
    assert_eq!(said, 1, "said once while the new pair does not load");

    write(&key, &new_key);
    let taken = credential.current().expect("the new pair");
    assert_ne!(taken.x5t, held, "the new pair taken at the first use");
    assert!(taken.not_after > permguard_core::time::unix_now());

    // A second rotation half done is a new episode, said again.
    let ((), said) = counting_kept(|| {
        std::fs::remove_file(&cert).expect("removed");
        assert_eq!(credential.current().expect("kept").x5t, taken.x5t);
        assert_eq!(credential.current().expect("kept").x5t, taken.x5t);
    });
    assert_eq!(said, 1, "a new episode said once");
    let _ = std::fs::remove_dir_all(dir);
}

/// Certificate expired: a pair held past its `not_after` is never used, whatever the new pair's
/// state; the read fails as it would with nothing held.
#[test]
fn a_pair_held_past_its_end_is_never_used() {
    let dir = scratch("expired");
    let (cert, key) = (dir.join("orders.pem"), dir.join("orders.key"));
    let (held_cert, held_key) = pair(2);
    write(&cert, &held_cert);
    write(&key, &held_key);
    let credential = CertificateCredential::new(cert.clone(), key.clone());
    let held = credential.current().expect("the pair");
    std::fs::remove_file(&cert).expect("removed");
    assert_eq!(
        credential.current().expect("kept while valid").x5t,
        held.x5t
    );
    std::thread::sleep(Duration::from_secs(3));
    let refused = credential.current().expect_err("past its end");
    assert!(
        refused.starts_with("reading "),
        "the read's own error: {refused}"
    );
    let (new_cert, _) = pair(3600);
    write(&cert, &new_cert);
    let refused = credential
        .current()
        .expect_err("not of the key, the pair held past its end");
    assert!(
        refused.contains("is not the key of its certificate"),
        "{refused}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// A token, as a PKCS#11 custody: it holds one key and signs with it, its bytes never read out.
struct Token {
    pkcs8: Vec<u8>,
}

impl permguard_host_core::keys::KeyProvider for Token {
    fn name(&self) -> &'static str {
        "pkcs11"
    }

    fn custody(&self) -> permguard_host_core::keys::Custody {
        permguard_host_core::keys::Custody::Hsm
    }

    fn generate(
        &self,
        _: &str,
        _: Suite,
    ) -> Result<permguard_host_core::keys::PublicKey, permguard_host_core::keys::KeyError> {
        unreachable!("a credential's key is never generated by the Host")
    }

    fn generate_addressed(
        &self,
        _: Suite,
    ) -> Result<(String, permguard_host_core::keys::PublicKey), permguard_host_core::keys::KeyError>
    {
        unreachable!("a credential's key is never generated by the Host")
    }

    fn slots(&self) -> Result<Vec<String>, permguard_host_core::keys::KeyError> {
        Ok(Vec::new())
    }

    fn public(
        &self,
        _: &str,
        suite: Suite,
    ) -> Result<permguard_host_core::keys::PublicKey, permguard_host_core::keys::KeyError> {
        let key = SigningKey::from_pkcs8(suite, &self.pkcs8).expect("the token's key");
        Ok(permguard_host_core::keys::PublicKey {
            suite,
            bytes: key.public_key().to_vec(),
        })
    }

    fn sign(
        &self,
        _: &str,
        suite: Suite,
        message: &[u8],
    ) -> Result<Vec<u8>, permguard_host_core::keys::KeyError> {
        let key = SigningKey::from_pkcs8(suite, &self.pkcs8).expect("the token's key");
        Ok(key.sign(message).expect("signed").to_vec())
    }

    fn destroy(&self, _: &str) -> Result<(), permguard_host_core::keys::KeyError> {
        unreachable!("a credential's key is never removed by the Host")
    }
}

struct Hsm(Vec<u8>);

impl permguard_host::keys::custody::Remote for Hsm {
    fn provider(
        &self,
        _: &'static str,
        _: Arc<dyn permguard_host::keys::slots::SlotStore>,
    ) -> Result<Arc<dyn permguard_host_core::keys::KeyProvider>, permguard_host_core::keys::KeyError>
    {
        Ok(Arc::new(Token {
            pkcs8: self.0.clone(),
        }))
    }
}

/// Replacement half done, with a key the custody holds: the certificate missing, cut short, or of
/// another key keeps the pair held, said once; a new certificate of the key the custody holds is
/// taken at the first use; past its `not_after` the pair held is never used.
#[test]
fn a_certificate_of_a_held_key_mid_rotation_keeps_the_pair_held() {
    use permguard_core::credential::KeyCustodian;

    let dir = scratch("held");
    let pkcs8 = SigningKey::generate_pkcs8(Suite::P256Sha256V1).expect("the workload's key");
    let key = rcgen::KeyPair::try_from(pkcs8.as_slice()).expect("the key reads");
    let cert = dir.join("orders.pem");
    let held_cert = certificate_of(&key, 3600);
    write(&cert, &held_cert);
    let custodian = permguard_host::keys::custody::Custodian::development()
        .with_hsm(Arc::new(Hsm(pkcs8.to_vec())));
    let reference = format!("{}:orders", permguard_host_core::keys::HELD);
    let held_key = Arc::new(
        permguard_host::credential::held_in_custody(
            &custodian,
            KeyCustodian::Pkcs11,
            &reference,
            &cert,
        )
        .expect("the custody holds the certificate's key"),
    );
    let credential = CertificateCredential::held(cert.clone(), Arc::clone(&held_key));
    let held = credential.current().expect("the pair").x5t.clone();

    let ((), said) = counting_kept(|| {
        let kept = |what: &str| {
            for _ in 0..3 {
                assert_eq!(
                    credential.current().expect(what).x5t,
                    held,
                    "{what}: the pair held"
                );
            }
        };
        std::fs::remove_file(&cert).expect("removed");
        kept("the certificate missing");
        let (other_cert, _) = pair(3600);
        write(&cert, cut(&other_cert));
        kept("the certificate cut short");
        write(&cert, &other_cert);
        kept("a certificate of another key");
    });
    assert_eq!(said, 1, "said once while the new certificate does not load");

    let renewed = certificate_of(&key, 2);
    write(&cert, &renewed);
    let taken = credential
        .current()
        .expect("the new certificate of the held key");
    assert_ne!(taken.x5t, held, "taken at the first use");

    std::fs::remove_file(&cert).expect("removed");
    assert_eq!(
        credential.current().expect("kept while valid").x5t,
        taken.x5t
    );
    std::thread::sleep(Duration::from_secs(3));
    credential
        .current()
        .expect_err("the pair held past its end is never used");
    let _ = std::fs::remove_dir_all(dir);
}
