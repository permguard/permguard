// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A whole Authority in a test: its stores on a scratch volume, the mutation engine, a ring
//! that signs, and an actor every operation admits (iteration 03, decision E30).
//!
//! What it proves is what no store proves alone: that an account's change and the tokens it
//! ends are one step for every token being issued (decision E26).

#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{
    Actor, ActorContext, AuthorizationDetail, Credential, Principal, Selector,
};
use permguard_core::keys::PublicSet;
use permguard_host::authz::Authorization;
use permguard_host::composition::MutationHandle;
use permguard_host::composition::{AUTHORITY_TOKENS, AccessTokenV1, Declaration, Host};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Applying, Begin, Failure, Mutations};
use permguard_host::storage::Dir;
use permguard_host::storage::journal::Options;
use permguard_host::storage::volume::Volume;
use permguard_host::time::TimeGuard;
use zeroize::Zeroizing;

use crate::accounts::files::FileAccounts;
use crate::accounts::{self, AccessKey, Account, AccountStore, Status};
use crate::authority::{Authority, CLIENT_CREDENTIALS, Change, Parts, TokenRefusal, TokenRequest};
use crate::completion::complete_tokens;
use crate::tokens::files::FileTokens;
use crate::tokens::{self, TokenStore, status};
use crate::{PLANE, access_keys};

type Ring = Arc<dyn permguard_core::KeyManager>;

/// The operations a Plane `edge` beside the bench's Authority declares (HX-6).
const EDGE_READ: &str = "edge.rules.read";
const EDGE_WRITE: &str = "edge.rules.write";

/// A ring at its first epoch: what a signer reads of a key set.
struct EpochOne(Ring);

impl permguard_core::keys::Sign for EpochOne {
    fn active_key_id(&self) -> permguard_core::keys::Result<permguard_core::KeyId> {
        self.0.active_key_id()
    }
    fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<permguard_core::Signature> {
        self.0.sign(payload)
    }
}

impl PublicSet for EpochOne {
    fn public_keys(&self) -> permguard_core::keys::Result<Vec<permguard_core::Jwk>> {
        self.0.public_keys()
    }
    fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
        let keys = self.0.public_keys()?;
        let published = serde_json::to_vec(&permguard_core::JwkSet::new(keys))
            .map_err(|error| permguard_core::KeyError::backend(error.to_string()))?;
        Ok(permguard_core::keys::KeySetView {
            epoch: 1,
            digest: *permguard_objects::Digest::compute(&published).raw(),
            algorithm: "EdDSA",
        })
    }
}

impl permguard_core::KeyManager for EpochOne {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn maintain(&self) -> permguard_core::keys::Result<permguard_core::Maintenance> {
        self.0.maintain()
    }
}

/// The accounts as the Authority reads them, with one read a test may hold: the read a token's
/// issue makes of its account, so a test places a change of the account exactly between that
/// read and the token written from it.
#[derive(Debug)]
struct Pausing {
    inner: Arc<FileAccounts>,
    /// Whether the next read of an account is held.
    armed: AtomicBool,
    /// Set once the held read was made.
    reached: (Mutex<bool>, Condvar),
    /// Set to let the held read go on.
    released: (Mutex<bool>, Condvar),
}

impl Pausing {
    /// How long a held read waits to be let go before it goes on by itself: under the gate the
    /// change that would let it go waits for the issue, so the issue goes on alone.
    const HELD_FOR: std::time::Duration = std::time::Duration::from_millis(400);

    fn new(inner: Arc<FileAccounts>) -> Self {
        Self {
            inner,
            armed: AtomicBool::new(false),
            reached: (Mutex::new(false), Condvar::new()),
            released: (Mutex::new(false), Condvar::new()),
        }
    }

    /// Holds the next read of an account.
    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    /// Waits until the held read was made.
    fn wait_reached(&self) {
        let (lock, signal) = &self.reached;
        let mut reached = lock.lock().expect("lock");
        while !*reached {
            reached = signal.wait(reached).expect("lock");
        }
    }

    /// Lets the held read go on.
    fn release(&self) {
        let (lock, signal) = &self.released;
        *lock.lock().expect("lock") = true;
        signal.notify_all();
    }
}

impl AccountStore for Pausing {
    fn revision(&self) -> Result<u64, accounts::AccountsError> {
        self.inner.revision()
    }

    fn get(&self, name: &str) -> Result<Option<Account>, accounts::AccountsError> {
        let read = self.inner.get(name);
        if self.armed.swap(false, Ordering::SeqCst) {
            {
                let (lock, signal) = &self.reached;
                *lock.lock().expect("lock") = true;
                signal.notify_all();
            }
            let (lock, signal) = &self.released;
            let released = lock.lock().expect("lock");
            let _ = signal
                .wait_timeout_while(released, Self::HELD_FOR, |released| !*released)
                .expect("lock");
        }
        read
    }

    fn list(&self) -> Result<Vec<Account>, accounts::AccountsError> {
        self.inner.list()
    }

    fn count(&self) -> Result<usize, accounts::AccountsError> {
        self.inner.count()
    }

    fn by_access_key(
        &self,
        access_key: &str,
    ) -> Result<Option<(Account, AccessKey)>, accounts::AccountsError> {
        self.inner.by_access_key(access_key)
    }

    fn operation(
        &self,
        operation_id: &permguard_host::operations::journal::OperationId,
    ) -> Result<Option<(u64, String)>, accounts::AccountsError> {
        self.inner.operation(operation_id)
    }

    fn create(
        &self,
        applying: Option<&permguard_host::operations::mutation::Applying<'_>>,
        account: Account,
        by: &str,
        now: u64,
    ) -> Result<Account, accounts::AccountsError> {
        self.inner.create(applying, account, by, now)
    }

    fn update(
        &self,
        applying: Option<&permguard_host::operations::mutation::Applying<'_>>,
        name: &str,
        change: &dyn Fn(&Account) -> Result<Account, accounts::AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<Account, accounts::AccountsError> {
        self.inner.update(applying, name, change, by, now)
    }

    fn delete(
        &self,
        applying: Option<&permguard_host::operations::mutation::Applying<'_>>,
        name: &str,
        allow: &dyn Fn(&Account) -> Result<(), accounts::AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<(), accounts::AccountsError> {
        self.inner.delete(applying, name, allow, by, now)
    }
}

/// One operation of a real mutation engine on a scratch volume, for a suite: each call runs
/// what it is given inside an operation of its own, with the token the engine builds. A suite
/// proves with it what a store does of an operation, without a token made outside the engine.
pub(crate) struct Operating {
    engine: Arc<Mutations>,
    root: std::path::PathBuf,
    next: AtomicUsize,
}

impl Operating {
    pub(crate) fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-operating-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let volume =
            Volume::claim(&root, AssuranceProfile::Development).expect("the volume is claimed");
        Self {
            engine: Arc::new(Mutations::open_offline(&volume, "suite").expect("the engine opens")),
            root,
            next: AtomicUsize::new(0),
        }
    }

    /// Runs `work` inside one operation of `domain`, which the engine commits.
    pub(crate) fn run(&self, domain: &'static str, work: &mut dyn FnMut(&Applying<'_>)) {
        let at = self.next.fetch_add(1, Ordering::Relaxed);
        self.engine
            .run(
                Begin {
                    domain,
                    operation: "suite.operation",
                    action: crate::authority::actions::UPDATED,
                    initiator: Initiator::System("suite".to_owned()),
                    request: None,
                    target: Some(format!("suite-{at}")),
                },
                |applying| {
                    work(applying);
                    Ok::<_, Failure<String>>(Applied {
                        revision: at as u64,
                        target: None,
                        value: (),
                    })
                },
            )
            .expect("the operation runs");
    }
}

impl Drop for Operating {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The Authority and what a test reads behind it.
struct Bench {
    authority: Authority,
    accounts: Arc<Pausing>,
    tokens: Arc<FileTokens>,
    /// Held while the backend does not answer, as the composition holds it (BUG-0383).
    outage: permguard_host::backend::Outage,
    root: std::path::PathBuf,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn bench(tag: &str) -> Bench {
    bench_under(tag, AssuranceProfile::Development)
}

/// A bench whose Authority Plane runs under `profile`.
fn bench_under(tag: &str, profile: AssuranceProfile) -> Bench {
    let root =
        std::env::temp_dir().join(format!("pg-authority-bench-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    let volume = Volume::claim(&root.join("volume"), AssuranceProfile::Development)
        .expect("the volume is claimed");
    let engine = Arc::new(Mutations::open_offline(&volume, "bench").expect("the engine opens"));
    let plane = root.join("plane");
    std::fs::create_dir_all(&plane).expect("the plane's directory");
    let dir = Dir::open(&plane).expect("a directory");
    let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("accounts open");
    let accounts = Arc::new(Pausing::new(accounts));
    let (tokens, _) = FileTokens::open(&dir, Options::default()).expect("tokens open");

    let keys: Ring = Arc::new(permguard_std::keys::DirectoryKeyManager::new(
        root.join("keys"),
        permguard_std::keys::KeyPolicy {
            publish_ahead: std::time::Duration::ZERO,
            rotate_every: std::time::Duration::from_secs(3600),
            retain: std::time::Duration::from_secs(3600),
            verify_retain: std::time::Duration::from_secs(3600),
        },
    ));
    keys.maintain().expect("the ring publishes");
    keys.maintain().expect("the ring activates");
    let keys: Ring = Arc::new(EpochOne(keys));
    let signer = Host::builder()
        .ring(AUTHORITY_TOKENS, keys)
        .build()
        .register(Declaration::new(PLANE).signs::<AccessTokenV1>())
        .expect("the declaration registers")
        .signer::<AccessTokenV1>()
        .expect("a signer")
        .expect("the ring is composed");

    let authority = Authority::new(Parts {
        accounts: Arc::clone(&accounts) as Arc<dyn AccountStore>,
        registry: Arc::clone(&tokens) as Arc<dyn TokenStore>,
        tokens: Some(signer),
        lists: None,
        issuer: "https://authority.example:8443".to_owned(),
        audience: "permguard".to_owned(),
        profile,
        authorization: Arc::new(Authorization::permissive()),
        // As the plane composes it: both domains in one subsystem.
        mutations: Some(MutationHandle::new(engine, accounts::DOMAIN).in_subsystem(PLANE)),
        audit: None,
        trust: None,
        time: Arc::new(TimeGuard::system(std::time::Duration::from_secs(30))),
        marks: None,
        // As a Plane `edge` beside it declares them (HX-6).
        plane_operations: [EDGE_READ, EDGE_WRITE].map(str::to_owned).into(),
    })
    .expect("the Authority is made");
    let outage = permguard_host::backend::Outage::default();
    Bench {
        authority: authority.with_outage(outage.clone()),
        accounts,
        tokens,
        outage,
        root,
    }
}

fn operator() -> Actor {
    Actor::Authenticated(ActorContext::new(
        Principal::bootstrap(&"ab".repeat(32)).expect("a principal"),
        Credential::Certificate,
        None,
    ))
}

/// An account with one key, and the key's secret.
fn account_with_key(bench: &Bench, name: &str, now: u64) -> (String, Zeroizing<String>) {
    let access_key = access_keys::draw_access_key().expect("an access key");
    let secret = access_keys::draw_secret_key().expect("a secret");
    let mut account = Account::new(
        name,
        "",
        vec![AuthorizationDetail {
            actions: std::iter::once("decision.evaluate".to_owned()).collect(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        }],
        now,
    );
    account.keys = vec![AccessKey {
        access_key: access_key.clone(),
        secret_hash: access_keys::hash(&secret).expect("hashed"),
        created_at: now,
        expires_at: None,
    }];
    bench
        .accounts
        .create(None, account, "bench", now)
        .expect("the account is written");
    (access_key, secret)
}

fn request(access_key: &str, secret: &Zeroizing<String>) -> TokenRequest {
    TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: access_key.to_owned(),
        client_secret: secret.clone(),
        scope: None,
        requested_lifetime: None,
        certificate: None,
    }
}

fn change(at: usize) -> Change {
    Change {
        request_id: format!("bench-{at}"),
        expected_revision: None,
    }
}

/// The tokens of `account` that are neither expired nor ended, by status.
fn valid_tokens(bench: &Bench, account: &str) -> usize {
    bench
        .tokens
        .live_tokens(0)
        .expect("the tokens read")
        .iter()
        .filter(|token| token.account == account && token.status == status::VALID)
        .count()
}

/// HX-6: an account's scopes name the operations of a Plane the Authority knows, under that
/// Plane alone, and a token issued from them carries them; an operation of a Plane it does not
/// know is refused, at creation and at a change of the scopes alike.
#[test]
fn a_scope_names_the_operations_of_a_plane_the_authority_knows_under_that_plane() {
    use crate::authority::{CreateAccount, ScopeView, SetScopes};

    let bench = bench("plane-operations");
    let scope = |operations: &[&str], selector: &str| ScopeView {
        operations: operations
            .iter()
            .map(|operation| (*operation).to_owned())
            .collect(),
        selector: selector.to_owned(),
    };
    let create = |name: &str, scopes: Vec<ScopeView>| CreateAccount {
        request_id: format!("create-{name}"),
        name: name.to_owned(),
        description: String::new(),
        scopes,
    };
    bench
        .authority
        .create_account(
            &operator(),
            create("edge-writer", vec![scope(&[EDGE_WRITE], "plane/edge/*")]),
        )
        .expect("an operation the Authority knows, under its Plane");
    let refused = bench
        .authority
        .create_account(
            &operator(),
            create(
                "stranger",
                vec![scope(&["reme.rules.write"], "plane/reme/*")],
            ),
        )
        .expect_err("a Plane the Authority does not know");
    assert!(
        format!("{refused:?}").contains("authority.operations"),
        "{refused:?}"
    );
    let asked = AtomicUsize::new(0);
    let set = |scopes: Vec<ScopeView>| SetScopes {
        request_id: format!("scopes-{}", asked.fetch_add(1, Ordering::SeqCst)),
        scopes,
        expected_revision: None,
        revoke_tokens: false,
    };
    assert!(
        bench
            .authority
            .set_scopes(
                &operator(),
                "edge-writer",
                set(vec![scope(&[EDGE_WRITE], "plane/data/*")])
            )
            .is_err(),
        "never under another Plane"
    );
    assert!(
        bench
            .authority
            .set_scopes(
                &operator(),
                "edge-writer",
                set(vec![scope(&[EDGE_WRITE], "host")])
            )
            .is_err(),
        "never on the Host"
    );
    bench
        .authority
        .set_scopes(
            &operator(),
            "edge-writer",
            set(vec![scope(&[EDGE_READ, EDGE_WRITE], "plane/edge/*")]),
        )
        .expect("a widening under its Plane");

    let (access_key, secret) = account_with_key(&bench, "edge-caller", 1);
    bench
        .authority
        .set_scopes(
            &operator(),
            "edge-caller",
            set(vec![scope(&[EDGE_READ], "plane/edge")]),
        )
        .expect("its own Plane");
    bench
        .authority
        .issue_token(&request(&access_key, &secret), "192.0.2.1")
        .expect("issued");
    let issued = bench.tokens.live_tokens(0).expect("the tokens read");
    let carried = issued
        .iter()
        .find(|token| token.account == "edge-caller")
        .expect("the token is recorded");
    assert!(
        carried
            .scopes
            .iter()
            .any(|scope| scope.actions.contains(EDGE_READ)),
        "{:?}",
        carried.scopes
    );
    let supported = bench.authority.metadata()["scopes_supported"].clone();
    assert!(
        supported
            .as_array()
            .expect("a list")
            .iter()
            .any(|operation| operation == EDGE_WRITE),
        "{supported}"
    );
}

/// The bench works: a token is issued, and a suspension ends it.
#[test]
fn the_bench_issues_a_token_and_a_suspension_suspends_it() {
    let bench = bench("works");
    let (access_key, secret) = account_with_key(&bench, "billing", 1);
    let issued = bench
        .authority
        .issue_token(&request(&access_key, &secret), "192.0.2.1")
        .expect("issued");
    assert_eq!(issued.account, "billing");
    assert_eq!(valid_tokens(&bench, "billing"), 1);

    let view = bench
        .authority
        .set_account_status(&operator(), "billing", true, change(0))
        .expect("suspended");
    assert_eq!(view.status, "suspended");
    assert_eq!(valid_tokens(&bench, "billing"), 0);
    assert!(matches!(
        bench
            .authority
            .issue_token(&request(&access_key, &secret), "192.0.2.1"),
        Err(TokenRefusal::InvalidClient)
    ));
    let held = bench.accounts.get("billing").expect("read").expect("held");
    assert_eq!(held.status, Status::Suspended);
    assert_eq!(tokens::DOMAIN, "authority.tokens");
}

/// BUG-0383: while the database or the bucket does not answer, no token is issued, refused
/// `unavailable` before the client is even authenticated; once both answer, it is issued.
#[test]
fn no_token_is_issued_while_the_backend_does_not_answer() {
    let bench = bench("outage");
    let (access_key, secret) = account_with_key(&bench, "billing", 1);
    bench.outage.hold("S3: connection refused".to_owned());
    let refused = bench
        .authority
        .issue_token(&request(&access_key, &secret), "192.0.2.1");
    let Err(TokenRefusal::Unavailable(detail)) = refused else {
        panic!("refused as unavailable, not {refused:?}");
    };
    assert!(detail.contains("S3: connection refused"), "{detail}");
    assert_eq!(valid_tokens(&bench, "billing"), 0);

    bench.outage.release();
    bench
        .authority
        .issue_token(&request(&access_key, &secret), "192.0.2.1")
        .expect("issued once the backend answers");
    assert_eq!(valid_tokens(&bench, "billing"), 1);
}

/// Iteration 06, D16 and D17: a token asked over a connection presenting a client certificate is
/// bound to it, `cnf.x5t#S256`; one asked without is unbound under `development` and
/// `production`, and refused `invalid_client` under `regulated`, which binds every token.
#[test]
fn a_token_is_bound_to_the_certificate_it_was_asked_with() {
    let cnf = |issued: &crate::authority::Issued| {
        permguard_host::authz::access_tokens::claims_of(&issued.answer.access_token)
            .expect("the claims read")
            .get("cnf")
            .cloned()
    };
    for profile in [
        AssuranceProfile::Development,
        AssuranceProfile::Production,
        AssuranceProfile::Regulated,
    ] {
        let bench = bench_under(&format!("bound-{}", profile.as_str()), profile);
        let (access_key, secret) = account_with_key(&bench, "billing", 1);
        let mut asked = request(&access_key, &secret);
        let unbound = bench.authority.issue_token(&asked, "192.0.2.1");
        if profile == AssuranceProfile::Regulated {
            assert!(
                matches!(unbound, Err(TokenRefusal::InvalidClient)),
                "regulated refuses a request without a certificate"
            );
        } else {
            let issued = unbound.expect("an unbound token");
            assert_eq!(cnf(&issued), None, "{profile:?}");
        }
        asked.certificate = Some("q83vEjRWeJA".to_owned());
        let issued = bench
            .authority
            .issue_token(&asked, "192.0.2.1")
            .expect("a bound token");
        assert_eq!(
            cnf(&issued),
            Some(serde_json::json!({"x5t#S256": "q83vEjRWeJA"})),
            "{profile:?}"
        );
    }
}

/// Iteration 06, D15: the longest lifetime a token is issued for is one hour under `production`
/// as under `regulated`, and 24 hours under `development`; an hour is issued under each.
#[test]
fn a_token_longer_than_an_hour_is_refused_from_production_up() {
    for (profile, admitted) in [
        (AssuranceProfile::Development, true),
        (AssuranceProfile::Production, false),
        (AssuranceProfile::Regulated, false),
    ] {
        let bench = bench_under(&format!("lifetime-{}", profile.as_str()), profile);
        let (access_key, secret) = account_with_key(&bench, "billing", 1);
        let mut asked = request(&access_key, &secret);
        // `regulated` binds every token: the request presents a certificate (D17).
        asked.certificate = Some("q83vEjRWeJA".to_owned());
        asked.requested_lifetime = Some(3_601);
        let answer = bench.authority.issue_token(&asked, "192.0.2.1");
        if admitted {
            answer.expect("24 hours are the bound under development");
        } else {
            let Err(TokenRefusal::InvalidRequest(detail)) = answer else {
                panic!("{profile:?}: a 3601-second token is refused");
            };
            assert!(detail.contains("at most 3600 seconds"), "{detail}");
        }
        asked.requested_lifetime = Some(3_600);
        bench
            .authority
            .issue_token(&asked, "192.0.2.1")
            .expect("an hour is issued under every profile");
    }
}

/// `2-security/8` Token endpoint: an access key the Authority Plane does not hold is refused
/// before any hashing, so a caller without a held key cannot make the endpoint spend Argon2id
/// work. Both refusals read `invalid_client`; the unknown key's costs no hash, which shows as a
/// refusal at least ten times quicker than a held key's with a wrong secret, each timed at its
/// quickest of three.
#[test]
fn an_unknown_access_key_is_refused_without_hashing() {
    let bench = bench("unknown-key");
    let (access_key, _) = account_with_key(&bench, "billing", 1);
    let wrong = access_keys::draw_secret_key().expect("a secret");
    let stranger = access_keys::draw_access_key().expect("an access key");
    let quickest = |access_key: &str| {
        (0..3)
            .map(|_| {
                let started = std::time::Instant::now();
                let refused = bench
                    .authority
                    .issue_token(&request(access_key, &wrong), "192.0.2.1");
                assert!(
                    matches!(refused, Err(TokenRefusal::InvalidClient)),
                    "{refused:?}"
                );
                started.elapsed()
            })
            .min()
            .expect("three refusals")
    };
    let unknown = quickest(&stranger);
    let held = quickest(&access_key);
    assert!(
        unknown * 10 < held,
        "an unknown key took {unknown:?}, a held key with a wrong secret {held:?}"
    );
}

/// The log lines written while `work` runs, at `INFO` and above, as text.
fn logged(work: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, work);
    let bytes = lines.0.lock().expect("lock").clone();
    String::from_utf8(bytes).expect("text")
}

/// `2-security/8` Token endpoint: every refusal is logged as `authority.token_refused` with its
/// reason class, the access key it names and the source address, so a refusing source can be
/// found and blocked at the network; never the secret it was sent with.
#[test]
fn a_refused_token_request_is_logged_with_its_source() {
    let bench = bench("refused-log");
    let (access_key, _) = account_with_key(&bench, "billing", 1);
    let wrong = access_keys::draw_secret_key().expect("a secret");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let said = logged(|| {
        let refusal = bench
            .authority
            .issue_token(&request(&access_key, &wrong), "198.51.100.7")
            .expect_err("a wrong secret");
        runtime.block_on(
            bench
                .authority
                .record_refused(&access_key, "198.51.100.7", &refusal),
        );
        runtime.block_on(bench.authority.record_refused(
            "not-a-key",
            "2001:db8::1",
            &TokenRefusal::InvalidClient,
        ));
    });
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("authority.token_refused"))
        .collect();
    assert_eq!(lines.len(), 2, "{said}");
    for (line, (client, source)) in lines.iter().zip([
        (access_key.as_str(), "198.51.100.7"),
        ("unknown", "2001:db8::1"),
    ]) {
        assert!(line.contains("reason=\"invalid_client\""), "{line}");
        assert!(line.contains(&format!("client_id=\"{client}\"")), "{line}");
        assert!(line.contains(&format!("source=\"{source}\"")), "{line}");
    }
    assert!(!said.contains(wrong.as_str()), "{said}");
    assert!(!said.contains("not-a-key"), "{said}");
}

/// A token's issue reads its account, and before the token is written the account is
/// suspended: the read is held, and the suspension is asked for while it is. Under the gate the
/// suspension waits for the issue, then suspends the token it wrote; without it the suspension
/// would answer first, find no token to suspend, and the issue would then write a valid token
/// of a suspended account from the account it read before. Either way the test ends the same
/// way when the Authority is right: the account suspended, no token of it valid, and nothing
/// for a start to complete.
#[test]
fn a_token_issued_across_a_suspension_does_not_stay_valid() {
    let bench = bench("gate");
    let (access_key, secret) = account_with_key(&bench, "billing", 1);

    std::thread::scope(|scope| {
        bench.accounts.arm();
        let issuing = scope.spawn(|| {
            bench
                .authority
                .issue_token(&request(&access_key, &secret), "192.0.2.1")
        });
        // The issue has read the account, active, and holds there.
        bench.accounts.wait_reached();
        bench
            .authority
            .set_account_status(&operator(), "billing", true, change(0))
            .expect("suspended");
        // Whatever the order was, the held read may go on now.
        bench.accounts.release();
        // The issue answers a token, or a refusal: both are right, what is checked is the state.
        let _ = issuing.join().expect("the issue ended");
    });

    let held = bench.accounts.get("billing").expect("read").expect("held");
    assert_eq!(held.status, Status::Suspended);
    assert_eq!(
        valid_tokens(&bench, "billing"),
        0,
        "a token issued from a read made before the suspension stayed valid"
    );
    let completed = complete_tokens(&*bench.accounts, &*bench.tokens, 2).expect("completed");
    assert!(
        completed.is_empty(),
        "left for a start to complete: {completed:?}"
    );
}
