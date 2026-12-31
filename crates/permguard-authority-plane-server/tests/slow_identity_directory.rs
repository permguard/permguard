// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An Authority Plane composed with `module_with(Backends)` behind a slow identity directory
//! (`req5-startup-and-lab-robustness.md` P8): its token requests hold the process's store pool,
//! never its async workers.
//!
//! A test target of its own, so a process of its own: the Authority Plane's store pool is the
//! process's, made by the first composition that asks, and this test makes it with two slots and
//! fills them. Beside the composition's other tests, in one process as `cargo test` runs a target,
//! their token requests would take the slots it counts and be shed by the ones it holds.

#![allow(clippy::expect_used)]

mod support;

use std::sync::Arc;

use support::{Example, backends_of, configure, discovery, free_port, issued, serve, token};

/// req5 P8: behind an identity directory that answers each read after a second and a half, token
/// requests at `/token`, as many at once as the Authority Plane's store pool holds and more than
/// the runtime's workers, hold threads of the pool and never a worker; one more is refused at once,
/// `overloaded` (503). The pool is the process's, made here first with two slots, as the plane's
/// composition then takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_identity_directory_holds_the_pool_and_never_the_workers() {
    const SLOW: std::time::Duration = std::time::Duration::from_millis(1500);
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
    let issuer = permguard_host_core::x509::testing::Ca::new("example issuer", None);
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
