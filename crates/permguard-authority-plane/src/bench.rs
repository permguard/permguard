// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A whole Authority in a test: its stores on a scratch volume, the mutation engine, its two
//! rings bound to a Host identity that presents them, a CA whose credentials it may trust, and
//! its rights table seeded through the store, as bootstrap seeds it (iteration 03, decision E30).
//!
//! What it proves is what no store proves alone: the token endpoint end to end, from the
//! credential to the claims, and that a change of what `/token` issues and the tokens it ends are
//! one step for every token being issued.

#![allow(clippy::expect_used, clippy::panic)]

#[cfg(test)]
mod committed;
#[cfg(test)]
mod revocations;
#[cfg(test)]
mod rights_api;
#[cfg(test)]
mod spiffe;
#[cfg(test)]
mod witnessed;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use permguard_authority_contract::token::CLIENT_CREDENTIALS;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{
    Actor, ActorContext, AuthorizationDetail, Confirmation, Credential, Principal, Scope, Selector,
    TokenGrant,
};
use permguard_core::codes;
use permguard_core::identifier::{Identifier, Tenant};
use permguard_host::authz::Authorization;
use permguard_host::authz::testing::AuthorityRings;
use permguard_host::composition::MutationHandle;
use permguard_host::composition::{
    AUTHORITY_TOKENS, AUTHORITY_TRUST, AccessTokenV1, AuthoritiesV1, Declaration, Host, Presenter,
    StatusListTokenV1,
};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Applying, Begin, Failure, Mutations};
use permguard_host::storage::Dir;
use permguard_host::storage::journal::Options;
use permguard_host::storage::volume::Volume;
use permguard_host::time::TimeGuard;
use zeroize::Zeroizing;

use crate::accounts::files::FileAccounts;
use crate::accounts::{self, AccessKey, Account, AccountStore, Status};
use crate::authorities::{self, State, Trusted};
use crate::authority::{
    AnchorBody, ApplyAuthorities, AuthoritiesDocument, Authority, AuthorityBody, Change, Parts,
    Publishing, Refusal, RetireAuthority, SetAuthority, StateChange, TokenRefusal, TokenRequest,
};
use crate::completion::complete_tokens;
use crate::issuing::Issuing;
use crate::key::Key;
use crate::rights::{self, Entry, Grant, Written};
use crate::state::files::FileTable;
use crate::state::{self, Table};
use crate::tokens::files::FileTokens;
use crate::tokens::{TokenStore, status};
use crate::{PLANE, access_keys};
use permguard_host::x509::testing::Ca;

type Ring = Arc<dyn permguard_core::KeyManager>;

/// The operations a Plane `edge` beside the bench's Authority declares (HX-6).
const EDGE_READ: &str = "edge.rules.read";

const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";
const DP: &str = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
const CP: &str = "permguard://acme.com/global/eu-west-1/control-plane/billing";
const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
const LUCIA: &str =
    "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia";
const MARIO: &str =
    "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/mario";
const BILLING: &str = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing";

/// The accounts as the Authority reads them, with one read a test may hold: the read a token's
/// issue makes of its account under the tokens' revision row, so a test places a change of the
/// account exactly between that read and the token written from it.
#[derive(Debug)]
struct Pausing {
    inner: Arc<dyn AccountStore>,
    /// How many reads by access key go on before the one held; none held at zero.
    armed: AtomicUsize,
    /// Set once the held read was made.
    reached: (Mutex<bool>, Condvar),
    /// Set to let the held read go on.
    released: (Mutex<bool>, Condvar),
}

impl Pausing {
    /// How long a held read waits to be let go before it goes on by itself: under the row the
    /// change that would let it go waits for the issue, so the issue goes on alone.
    const HELD_FOR: std::time::Duration = std::time::Duration::from_millis(400);

    fn new(inner: Arc<dyn AccountStore>) -> Self {
        Self {
            inner,
            armed: AtomicUsize::new(0),
            reached: (Mutex::new(false), Condvar::new()),
            released: (Mutex::new(false), Condvar::new()),
        }
    }

    /// Holds the second read by access key: the first proves the secret, before the row; the
    /// second is the issue's, under it.
    fn arm(&self) {
        self.armed.store(2, Ordering::SeqCst);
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

    fn get(&self, tenant: Tenant, name: &str) -> Result<Option<Account>, accounts::AccountsError> {
        self.inner.get(tenant, name)
    }

    fn tenants(&self) -> Result<Vec<Tenant>, accounts::AccountsError> {
        self.inner.tenants()
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<usize, accounts::AccountsError> {
        self.inner.remove_tenant(tenant)
    }

    fn list(&self, tenant: Tenant) -> Result<Vec<Account>, accounts::AccountsError> {
        self.inner.list(tenant)
    }

    fn count(&self) -> Result<usize, accounts::AccountsError> {
        self.inner.count()
    }

    fn by_access_key(
        &self,
        access_key: &str,
    ) -> Result<Option<(Account, AccessKey)>, accounts::AccountsError> {
        let read = self.inner.by_access_key(access_key);
        let held = self
            .armed
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok_and(|left| left == 1);
        if held {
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
        tenant: Tenant,
        name: &str,
        change: &dyn Fn(&Account) -> Result<Account, accounts::AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<Account, accounts::AccountsError> {
        self.inner.update(applying, tenant, name, change, by, now)
    }

    fn delete(
        &self,
        applying: Option<&permguard_host::operations::mutation::Applying<'_>>,
        tenant: Tenant,
        name: &str,
        allow: &dyn Fn(&Account) -> Result<(), accounts::AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<(), accounts::AccountsError> {
        self.inner.delete(applying, tenant, name, allow, by, now)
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
pub(crate) struct Bench {
    authority: Authority,
    accounts: Arc<Pausing>,
    tokens: Arc<dyn TokenStore>,
    /// The token store the Authority Plane writes through: its changes fail to commit while told
    /// so (SEC-006).
    commits: Arc<crate::tokens::uncommitted::Uncommitted>,
    /// The Host's audit engine: the trails every record of the Authority Plane lands in.
    trail: Arc<permguard_host::audit::Engine>,
    /// The CA the platform's authority `acme-ca` holds.
    ca: Ca,
    /// Held while the backend does not answer, as the composition holds it (BUG-0383).
    outage: permguard_host::backend::Outage,
    /// The Authority Plane's two rings and the Host identity that binds them.
    rings: Arc<AuthorityRings>,
    root: std::path::PathBuf,
    profile: AssuranceProfile,
    /// The schema its state is kept in on `postgresql-s3`, inside [`on_postgresql`]; none on a
    /// volume.
    backend: Option<Arc<permguard_host_postgres::testing::Scratch>>,
}

thread_local! {
    /// The server the benches of a test run on `postgresql-s3` keep their state on, inside
    /// [`on_postgresql`]: each bench a schema of its own; none on a volume.
    static ON_POSTGRESQL: std::cell::RefCell<Option<permguard_host_postgres::testing::Server>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs the test `body` with every bench it opens on PostgreSQL (SEC-042: every security test on
/// a volume and on `postgresql-s3` alike): its accounts, tokens, lists, tables, the tokens'
/// revision row, the space's `security_seq`, the mutation engine and the trails a test reads back
/// are that backend's, each bench in a schema of its own, reopened on the same one. Nothing, with a
/// line saying so, when the run names no server.
pub(crate) fn on_postgresql(test: &str, body: fn()) {
    let Some(server) = permguard_host_postgres::testing::server(test) else {
        return;
    };
    ON_POSTGRESQL.with(|held| *held.borrow_mut() = Some(server));
    body();
    ON_POSTGRESQL.with(|held| *held.borrow_mut() = None);
}

impl Drop for Bench {
    fn drop(&mut self) {
        if !self.root.as_os_str().is_empty() {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

fn bench(tag: &str) -> Bench {
    bench_with(
        tag,
        AssuranceProfile::Development,
        Authorization::permissive(),
    )
}

/// A bench whose Authority Plane runs under `profile`, authorizing as `authorization` does.
fn bench_with(tag: &str, profile: AssuranceProfile, authorization: Authorization) -> Bench {
    bench_at(
        tag,
        profile,
        authorization,
        Arc::new(TimeGuard::system(std::time::Duration::from_secs(30))),
    )
}

/// [`bench_with`], its Authority Plane reading `time`.
fn bench_at(
    tag: &str,
    profile: AssuranceProfile,
    authorization: Authorization,
    time: Arc<TimeGuard>,
) -> Bench {
    let root =
        std::env::temp_dir().join(format!("pg-authority-bench-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    let rings = Arc::new(AuthorityRings::new(&root.join("rings")));
    let backend = ON_POSTGRESQL.with(|held| {
        held.borrow().as_ref().map(|server| {
            Arc::new(permguard_host_postgres::testing::scratch_for(
                server,
                8,
                &[crate::database::SCHEMA],
            ))
        })
    });
    let bench = open_bench(
        root,
        profile,
        authorization,
        Extensions::community(),
        Ca::new("acme CA", None),
        rings,
        time,
        backend,
    );
    bench.trust(&trusted(
        "platform",
        "acme-ca",
        &bench.ca,
        &["permguard://acme.com/global/eu-west-1/"],
    ));
    bench
}

/// The extension points a bench composes: Community's, or another composition's.
pub(crate) struct Extensions {
    pub directory: Arc<dyn permguard_core::extension::TenantDirectory>,
    pub policy: Arc<dyn permguard_core::extension::PermissionPolicy>,
    pub admission: Arc<dyn permguard_core::extension::Admission>,
    pub credentials: Vec<Arc<dyn permguard_core::extension::CredentialVerifier>>,
}

impl Extensions {
    fn community() -> Self {
        Self {
            directory: Arc::new(permguard_core::extension::FixedTenants),
            policy: Arc::new(permguard_core::extension::TenantBound),
            admission: Arc::new(permguard_core::extension::AdmitAll),
            credentials: Vec::new(),
        }
    }
}

/// The stores a bench's Authority Plane keeps its state in, on a volume or on PostgreSQL.
struct Stores {
    trail: Arc<permguard_host::audit::Engine>,
    mutations: MutationHandle,
    security: crate::security::Counter,
    accounts: Arc<dyn AccountStore>,
    tokens: Arc<dyn TokenStore>,
    rights: Arc<dyn Table<Entry>>,
    authorities: Arc<dyn Table<Trusted>>,
    moves: Arc<dyn Table<rights::Move>>,
    plans: Arc<dyn Table<crate::authority::HeldPlan>>,
    revocations: Arc<dyn Table<crate::revocations::Revoked>>,
    successions: Arc<dyn Table<crate::successions::Held>>,
    published: Arc<dyn Table<crate::authority::Published>>,
    issuing: Issuing,
    marks: Option<Arc<dyn crate::marks::MarkStore>>,
}

/// The stores of the Authority Plane's space in `database`, as a shared Host composes them.
fn postgres_stores(database: &permguard_postgres::Database) -> Stores {
    use crate::state::postgres::PostgresTable;

    let space = crate::state::postgres::space(database);
    let engine: Arc<dyn permguard_host::operations::mutation::Engine> =
        Arc::new(permguard_host_postgres::testing::engine(database.clone()));
    Stores {
        trail: permguard_host_postgres::testing::audit(database),
        mutations: MutationHandle::over(Arc::clone(&engine), accounts::DOMAIN).in_subsystem(PLANE),
        security: crate::security::Counter(permguard_host::spaces::SecurityCounter::new(
            engine, space,
        )),
        accounts: Arc::new(crate::accounts::postgres::PostgresAccounts::new(
            database.clone(),
            space,
        )),
        tokens: Arc::new(crate::tokens::postgres::PostgresTokens::new(
            database.clone(),
            space,
        )),
        rights: Arc::new(PostgresTable::new(database.clone(), space, rights::STORE)),
        authorities: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            authorities::STORE,
        )),
        moves: Arc::new(PostgresTable::new(database.clone(), space, rights::MOVES)),
        plans: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::authority::PLANS_STORE,
        )),
        revocations: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::revocations::STORE,
        )),
        successions: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::successions::STORE,
        )),
        published: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::authority::PUBLISHED_STORE,
        )),
        issuing: Issuing::Database(database.clone(), space),
        marks: Some(Arc::new(crate::tokens::postgres::PostgresMarks::new(
            database.clone(),
            space,
        ))),
    }
}

/// The Authority over the state under `root`, as it stands: a new one, or one a bench left.
/// `rings` are the Authority Plane's own, kept across a reopen; `time` is what it reads; its
/// state in `backend`'s schema when one is given.
#[allow(clippy::too_many_arguments)]
fn open_bench(
    root: std::path::PathBuf,
    profile: AssuranceProfile,
    authorization: Authorization,
    extensions: Extensions,
    ca: Ca,
    rings: Arc<AuthorityRings>,
    time: Arc<TimeGuard>,
    backend: Option<Arc<permguard_host_postgres::testing::Scratch>>,
) -> Bench {
    let stores = match &backend {
        Some(scratch) => postgres_stores(&scratch.database),
        None => file_stores(&root, &time),
    };
    build_bench(
        root,
        profile,
        authorization,
        extensions,
        ca,
        rings,
        time,
        backend,
        stores,
    )
}

/// The stores of a bench on the volume under `root`, its trails the Host audit engine's there.
fn file_stores(root: &std::path::Path, time: &Arc<TimeGuard>) -> Stores {
    let volume = Volume::claim(&root.join("volume"), AssuranceProfile::Development)
        .expect("the volume is claimed");
    // The Host's audit engine, read back by a test: where every security record lands.
    let stamp = permguard_host::audit::Stamp::draw(
        volume.id(),
        "bench",
        permguard_host::audit::config_revision(std::iter::empty()),
    )
    .expect("a stamp");
    let trail = Arc::new(
        permguard_host::audit::Engine::open(&volume, stamp, Arc::clone(time), None)
            .expect("the audit engine opens"),
    );
    let engine = Arc::new(
        Mutations::open(
            &volume,
            Arc::clone(&trail) as Arc<dyn permguard_host::operations::mutation::Projection>,
            Arc::clone(time),
        )
        .expect("the engine opens"),
    );
    let plane = root.join("plane");
    std::fs::create_dir_all(&plane).expect("the plane's directory");
    let dir = Dir::open(&plane).expect("a directory");
    let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("accounts open");
    let (tokens, _) = FileTokens::open(&dir, Options::default()).expect("tokens open");
    let (rights, _) =
        FileTable::<Entry>::open(&dir, rights::DIRECTORY, Options::default()).expect("rights");
    let (authorities, _) =
        FileTable::<Trusted>::open(&dir, authorities::DIRECTORY, Options::default())
            .expect("authorities");
    let (moves, _) =
        FileTable::<rights::Move>::open(&dir, rights::MOVES_DIRECTORY, Options::default())
            .expect("moves");
    let (plans, _) = FileTable::<crate::authority::HeldPlan>::open(
        &dir,
        crate::authority::PLANS_DIRECTORY,
        Options::default(),
    )
    .expect("plans");
    let (revocations, _) = FileTable::<crate::revocations::Revoked>::open(
        &dir,
        crate::revocations::DIRECTORY,
        Options::default(),
    )
    .expect("revocations");
    let (successions, _) = FileTable::<crate::successions::Held>::open(
        &dir,
        crate::successions::DIRECTORY,
        Options::default(),
    )
    .expect("successions");
    let (published, _) = FileTable::<crate::authority::Published>::open(
        &dir,
        crate::authority::PUBLISHED_DIRECTORY,
        Options::default(),
    )
    .expect("published");
    Stores {
        trail,
        mutations: MutationHandle::new(Arc::clone(&engine), accounts::DOMAIN).in_subsystem(PLANE),
        // The space's `security_seq`: the Host's row, raised by the engine in each operation.
        security: crate::security::Counter(permguard_host::spaces::SecurityCounter::new(
            engine as Arc<dyn permguard_host::operations::mutation::Engine>,
            permguard_host::spaces::PlaneId::from_bytes([4; 16]),
        )),
        accounts,
        tokens,
        rights,
        authorities,
        moves,
        plans,
        revocations,
        successions,
        published,
        issuing: Issuing::volume(),
        marks: None,
    }
}

/// The bench over `stores`.
#[allow(clippy::too_many_arguments)]
fn build_bench(
    root: std::path::PathBuf,
    profile: AssuranceProfile,
    authorization: Authorization,
    extensions: Extensions,
    ca: Ca,
    rings: Arc<AuthorityRings>,
    time: Arc<TimeGuard>,
    backend: Option<Arc<permguard_host_postgres::testing::Scratch>>,
    stores: Stores,
) -> Bench {
    let trail = stores.trail;
    let accounts = Arc::new(Pausing::new(stores.accounts));
    let tokens = stores.tokens;

    // The Authority Plane runs in the space whose sets the rings are.
    let space = permguard_host::authz::testing::AUTHORITY_SPACE;
    let registration = Host::builder()
        .space(
            PLANE,
            permguard_host::spaces::Space::new(
                space,
                permguard_core::identifier::Identifier::parse(
                    "permguard://localhost/global/local/authority-plane",
                )
                .expect("an identifier"),
            )
            .expect("a space"),
        )
        .space_ring(space, AUTHORITY_TOKENS, Arc::clone(&rings.tokens) as Ring)
        .space_ring(space, AUTHORITY_TRUST, Arc::clone(&rings.trust) as Ring)
        .presenter(Arc::clone(&rings.presenter) as Arc<dyn Presenter>)
        .audit(permguard_core::AuditRecorder::new(Arc::new(
            permguard_host::audit::HostAuditSink::new(Arc::clone(&trail), None),
        )))
        .build()
        .register(
            Declaration::new(PLANE)
                .signs::<AccessTokenV1>()
                .signs::<StatusListTokenV1>()
                .signs::<AuthoritiesV1>()
                .presents_ring(AUTHORITY_TOKENS)
                .presents_ring(AUTHORITY_TRUST)
                .audits::<crate::authority::AuthorityAudit>(),
        )
        .expect("the declaration registers");
    let signer = registration
        .signer::<AccessTokenV1>()
        .expect("a signer")
        .expect("the ring is composed");
    let lists = registration
        .signer::<StatusListTokenV1>()
        .expect("a signer")
        .expect("the ring is composed");
    let commits = Arc::new(crate::tokens::uncommitted::Uncommitted::new(
        Arc::clone(&tokens) as Arc<dyn TokenStore>,
    ));
    let audit = registration
        .audit::<crate::authority::AuthorityAudit>()
        .expect("declared")
        .expect("composed");
    let publishing = Publishing {
        published: stores.published,
        signer: registration
            .signer::<AuthoritiesV1>()
            .expect("a signer")
            .expect("the trust ring is composed"),
        tokens: registration
            .ring_presentation(AUTHORITY_TOKENS)
            .expect("declared")
            .expect("presented"),
        trust: registration
            .ring_presentation(AUTHORITY_TRUST)
            .expect("declared")
            .expect("presented"),
    };

    let authority = Authority::new(Parts {
        own: identifier(AP),
        accounts: Arc::clone(&accounts) as Arc<dyn AccountStore>,
        registry: Arc::clone(&commits) as Arc<dyn TokenStore>,
        rights: stores.rights,
        moves: stores.moves,
        authorities: stores.authorities,
        security: stores.security,
        plans: stores.plans,
        revocations: stores.revocations,
        dpop: Arc::new(permguard_host::authz::dpop::Replica::new(
            permguard_host::authz::dpop::Settings::default(),
            permguard_core::Metrics::none(),
            time.now_secs(),
        )),
        issuing: stores.issuing,
        tokens: Some(signer),
        lists: Some(lists),
        publishing: Some(publishing),
        issuer: "https://authority.example:8443".to_owned(),
        profile,
        authorization: Arc::new(authorization),
        mutations: Some(stores.mutations),
        audit: Some(audit),
        trust: None,
        time,
        marks: stores.marks,
        plane_operations: [EDGE_READ].map(str::to_owned).into(),
        directory: extensions.directory,
        policy: extensions.policy,
        admission: extensions.admission,
        credentials: extensions.credentials,
        platform: None,
        successions: Some(stores.successions),
        restored: None,
        max_staleness: 300,
        max_clock_skew: 30,
        dual_control: profile == AssuranceProfile::Regulated,
    })
    .expect("the Authority is made");
    let outage = permguard_host::backend::Outage::default();
    Bench {
        authority: authority.with_outage(outage.clone()),
        accounts,
        tokens,
        commits,
        trail,
        ca,
        outage,
        rings,
        root,
        profile,
        backend,
    }
}

fn identifier(text: &str) -> Identifier {
    Identifier::parse(text).expect("an identifier")
}

fn now() -> u64 {
    permguard_core::time::unix_now()
}

/// An authority of `owner` holding `ca`, with `prefixes`.
fn trusted(owner: &str, id: &str, ca: &Ca, prefixes: &[&str]) -> Trusted {
    Trusted {
        owner: owner.to_owned(),
        id: id.to_owned(),
        state: State::Active,
        format: authorities::X509.to_owned(),
        anchors: vec![ca.pem()],
        crl: None,
        prefixes: prefixes
            .iter()
            .map(|prefix| Key::parse(prefix).expect("a prefix"))
            .collect(),
        spiffe: None,
        fetched: None,
    }
}

/// An entry of the rights table, `(destination, scopes)` each.
fn entry(key: &str, grants: &[(&str, &[&str])]) -> Entry {
    Entry {
        identifier: Key::parse(key).expect("a key"),
        grants: grants
            .iter()
            .map(|(resource, scopes)| Grant {
                resource: Key::parse(resource).expect("a destination"),
                scopes: scopes
                    .iter()
                    .map(|scope| Written(Scope::parse(scope).expect("a scope")))
                    .collect(),
            })
            .collect(),
    }
}

impl Bench {
    /// The same state reopened by another process, composed with `extensions`: what replacing
    /// the Authority Plane on the state it left does (ARCH-003).
    fn reopen(mut self, authorization: Authorization, extensions: Extensions) -> Bench {
        let root = std::mem::take(&mut self.root);
        let ca = std::mem::replace(&mut self.ca, Ca::new("spent", None));
        let profile = self.profile;
        let rings = Arc::clone(&self.rings);
        let backend = self.backend.take();
        drop(self);
        open_bench(
            root,
            profile,
            authorization,
            extensions,
            ca,
            rings,
            Arc::new(TimeGuard::system(std::time::Duration::from_secs(30))),
            backend,
        )
    }

    /// Seeds `entry` in the rights table, as bootstrap does.
    fn seed(&self, entry: Entry) {
        self.authority
            .rights()
            .seed(entry, "bench", now())
            .expect("seeded");
    }

    /// Writes `authority` in the state, as bootstrap does.
    fn trust(&self, authority: &Trusted) {
        self.authority
            .authorities()
            .change(
                None,
                vec![state::Written::put(authority.clone())],
                "bench",
                now(),
            )
            .expect("trusted");
    }

    /// A token request with a credential `ca` signed for `uri`, toward `resource`.
    fn attested(ca: &Ca, uri: &str, resource: Option<&str>) -> TokenRequest {
        let (certificate, _) = ca.attest(uri);
        TokenRequest {
            grant_type: CLIENT_CREDENTIALS.to_owned(),
            client_id: uri.to_owned(),
            resource: resource.map(str::to_owned),
            chain: vec![certificate],
            ..TokenRequest::default()
        }
    }

    /// The `security` records of `action` in the trail of `resource`.
    fn recorded(
        &self,
        resource: &str,
        action: &str,
    ) -> Vec<permguard_host::audit::record::AuditRecord> {
        self.trail
            .read(
                permguard_host::audit::Class::Security,
                resource,
                &permguard_host::audit::query::Query::default(),
            )
            .map(|page| page.records)
            .unwrap_or_default()
            .into_iter()
            .filter(|record| record.action == action)
            .collect()
    }

    fn issue(&self, request: &TokenRequest) -> Result<serde_json::Value, TokenRefusal> {
        self.authority
            .issue_token(request, "192.0.2.1")
            .map(|issued| claims(&issued.answer.access_token))
    }
}

fn claims(token: &str) -> serde_json::Value {
    permguard_host::authz::access_tokens::claims_of(token).expect("the claims read")
}

fn operator() -> Actor {
    Actor::Authenticated(ActorContext::new(
        Principal::bootstrap(&"ab".repeat(32)).expect("a principal"),
        Credential::Certificate,
        None,
    ))
}

/// A caller whose token holds `details`, as a Plane verified it.
pub(crate) fn bearer(subject: &str, details: &[(&[&str], &str)]) -> Actor {
    Actor::Authenticated(ActorContext::of_token(
        Principal::of_subject("https://authority.example:8443", subject).expect("a principal"),
        TokenGrant {
            tenant: None,
            expires_at: u64::MAX,
            degraded: false,
            audience: AP.to_owned(),
            confirmation: Confirmation::Bearer,
            details: details
                .iter()
                .map(|(actions, selector)| AuthorizationDetail {
                    actions: actions.iter().map(|action| (*action).to_owned()).collect(),
                    selector: Selector::parse(selector).expect("a selector"),
                })
                .collect(),
            jti: "0198f2aa-0000-7000-8000-000000000001".to_owned(),
            list_uri: String::new(),
            list_iat: 0,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

/// An account of `tenant` with one key, and the key's secret.
fn account_with_key(
    bench: &Bench,
    tenant: Tenant,
    name: &str,
    now: u64,
) -> (String, Zeroizing<String>) {
    let access_key = access_keys::draw_access_key().expect("an access key");
    let secret = access_keys::draw_secret_key().expect("a secret");
    let mut account = Account::new(tenant, name, "", now);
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
        ..TokenRequest::default()
    }
}

fn change(at: usize) -> Change {
    Change {
        idempotency: permguard_core::idempotency::Idempotency::keyed(format!("bench-{at}")),
        expected_revision: None,
    }
}

/// The tokens issued to `subject` that are neither expired nor ended.
fn valid_tokens(bench: &Bench, subject: &str) -> usize {
    bench
        .tokens
        .live_tokens(0)
        .expect("the tokens read")
        .iter()
        .filter(|token| token.subject == subject && token.status == status::VALID)
        .count()
}

/// The billing account's entry: `evaluator` on one zone, toward every Data Plane.
fn billing_entry() -> Entry {
    entry(
        BILLING,
        &[(
            "permguard://acme.com/global/eu-west-1/data-plane/",
            &[&format!(
                "evaluator@plane/data/tenant/application/profile/native/zone/{ZONE}/*"
            )],
        )],
    )
}

/// A service account's token: its identifier as `sub`, its tenant in `permguard_tenant`, the
/// elements of the destination asked and no role, unbound, an hour.
#[test]
fn a_service_account_gets_a_token_of_its_identifier_for_one_destination() {
    let bench = bench("account");
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut asked = request(&access_key, &secret);
    asked.resource = Some(DP.to_owned());
    let issued = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    let token = claims(&issued.answer.access_token);
    assert_eq!(token["sub"], BILLING);
    assert_eq!(token["aud"], DP);
    assert_eq!(token["client_id"], access_key.as_str());
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "application", "type": "application"})
    );
    assert_eq!(
        token["permguard_attestation"],
        serde_json::json!({"method": "client_secret_post"})
    );
    assert_eq!(
        token["authorization_details"],
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": format!("plane/data/tenant/application/profile/native/zone/{ZONE}/*"),
            "actions": ["decision.evaluate"],
        }])
    );
    assert_eq!(token["scope"], "decision.evaluate");
    assert!(
        token.get("cnf").is_none(),
        "an access key's token is a bearer"
    );
    assert!(token.get("permguard_scopes").is_none());
    assert_eq!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat"),
        3_600
    );
    assert_eq!(
        serde_json::to_value(&issued.answer.authorization_details).expect("JSON"),
        token["authorization_details"],
        "the response returns the elements the token carries (RFC 9396 §7)"
    );
    // Toward a destination its entry does not name.
    asked.resource = Some(CP.to_owned());
    assert!(matches!(
        bench.authority.issue_token(&asked, "192.0.2.1"),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    // The Authority Plane itself, when no resource is named: not among its destinations, so the
    // token reads only the account's own entry (Rights, Its own entry).
    asked.resource = None;
    let own = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("the token that reads its own entry");
    assert_eq!(
        claims(&own.answer.access_token)["authorization_details"],
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": "plane/authority/tenant/application",
            "actions": [permguard_core::authz::WHOAMI],
        }])
    );
}

/// The built-in `admin`: `platform-admin` toward the Authority Plane when it names none, no zone
/// role anywhere.
#[test]
fn admin_gets_platform_admin_toward_the_plane_it_asks() {
    let bench = bench("admin");
    let mut admin = Account::new(Tenant::Administration, accounts::ADMIN, "", 1);
    let secret = access_keys::draw_secret_key().expect("a secret");
    let access_key = access_keys::draw_access_key().expect("an access key");
    admin.keys = vec![AccessKey {
        access_key: access_key.clone(),
        secret_hash: access_keys::hash(&secret).expect("hashed"),
        created_at: 1,
        expires_at: None,
    }];
    bench
        .accounts
        .create(None, admin, "bench", 1)
        .expect("written");
    let token = bench.issue(&request(&access_key, &secret)).expect("issued");
    assert_eq!(token["aud"], AP);
    assert_eq!(
        token["authorization_details"][0]["selector"],
        "plane/authority"
    );
    let actions = token["authorization_details"][0]["actions"].to_string();
    assert!(actions.contains("identities.write") && actions.contains("identity-sources.write"));
    let mut toward = request(&access_key, &secret);
    toward.resource = Some(CP.to_owned());
    let token = bench.issue(&toward).expect("issued");
    assert_eq!(token["aud"], CP);
    let actions = token["authorization_details"][0]["actions"].to_string();
    assert!(actions.contains("zones.write"), "{actions}");
    assert!(
        !actions.contains("catalog.write"),
        "no zone role: {actions}"
    );
}

/// A workload's credential at `/token` (RFC 8705): its URI SAN its `sub`, ten minutes, bound to
/// its certificate, the authority that attested it named by owner and `id`, no tenant.
#[test]
fn a_workload_gets_a_token_bound_to_its_certificate() {
    let bench = bench("workload");
    bench.seed(entry(
        DP,
        &[(
            CP,
            &[&format!(
                "data-plane-member@plane/control/tenant/application/profile/native/zone/{ZONE}/*"
            )],
        )],
    ));
    let asked = Bench::attested(&bench.ca, DP, Some(CP));
    let token = bench.issue(&asked).expect("issued");
    assert_eq!(token["sub"], DP);
    assert_eq!(token["client_id"], DP);
    assert_eq!(token["aud"], CP);
    assert!(
        token.get("permguard_tenant").is_none(),
        "a workload's carries none"
    );
    assert_eq!(
        token["permguard_attestation"],
        serde_json::json!({"authority": "acme-ca", "owner": "platform", "method": "tls_client_auth"})
    );
    let x5t = {
        use base64::Engine as _;
        use sha2::Digest as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sha2::Sha256::digest(&asked.chain[0]))
    };
    assert_eq!(token["cnf"], serde_json::json!({"x5t#S256": x5t}));
    assert_eq!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat"),
        600
    );
    let recorded = bench.tokens.live_tokens(0).expect("read");
    let recorded = recorded.first().expect("recorded");
    assert_eq!(recorded.authority.as_deref(), Some("platform/acme-ca"));
    assert_eq!(
        recorded.anchor.as_deref(),
        Some(permguard_host::x509::sha256_hex(&bench.ca.der()).as_str())
    );
    assert!(recorded.key.is_some(), "the key's thumbprint is kept");
    // The URI SAN is not `client_id`: no token.
    let mut other = asked.clone();
    other.client_id = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02".to_owned();
    assert!(matches!(
        bench.issue(&other),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// SEC-030: an identifier is attested only by the authority whose prefix is the longest that
/// covers it, never a shorter one when it is disabled; a service account, an automated operator
/// proved by its certificate (D-962, which amends SEC-030's "never a service account"), only while
/// its tenant holds it active.
#[test]
fn sec_030_only_the_longest_prefix_attests_and_a_service_account_only_while_it_is_held() {
    let bench = bench("sec-030");
    let spire_ca = Ca::new("acme spire", None);
    let payments = "permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01";
    bench.trust(&trusted("platform", "acme-spire", &spire_ca, &[payments]));
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/data-plane/",
        &[(
            "permguard://acme.com/global/eu-west-1/control-plane/",
            &["data-plane-member@plane/control/*"],
        )],
    ));
    let asked = |ca: &Ca, uri: &str| Bench::attested(ca, uri, Some(CP));
    bench
        .issue(&asked(&spire_ca, payments))
        .expect("its longest prefix's authority");
    assert!(
        matches!(
            bench.issue(&asked(&bench.ca, payments)),
            Err(TokenRefusal::InvalidClient)
        ),
        "a certificate of the shorter authority is refused"
    );
    bench
        .issue(&asked(&bench.ca, DP))
        .expect("the shorter one attests the rest");
    let mut disabled = trusted("platform", "acme-spire", &spire_ca, &[payments]);
    disabled.state = State::Disabled;
    bench.trust(&disabled);
    for ca in [&spire_ca, &bench.ca] {
        assert!(
            matches!(
                bench.issue(&asked(ca, payments)),
                Err(TokenRefusal::InvalidClient)
            ),
            "a disabled authority's prefix attests nothing, and passes nothing to a shorter one"
        );
    }
    bench.seed(entry(
        BILLING,
        &[(AP, &["identities.read@plane/authority/tenant/application"])],
    ));
    assert!(
        matches!(
            bench.issue(&Bench::attested(&bench.ca, BILLING, None)),
            Err(TokenRefusal::InvalidClient)
        ),
        "no certificate attests a service account its tenant does not hold"
    );
    account_with_key(&bench, Tenant::Application, "billing", now());
    bench.seed(entry(
        BILLING,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/application/profile/native/*"],
        )],
    ));
    let token = bench
        .issue(&Bench::attested(&bench.ca, BILLING, Some(CP)))
        .expect("an automated operator, by its certificate");
    assert_eq!(token["sub"], BILLING);
    assert_eq!(
        token["permguard_attestation"]["method"], "tls_client_auth",
        "{token}"
    );
}

/// SEC-032: the credential is verified again in the token's transaction, against the
/// authorities in force there: an anchor taken out, or a CRL that revokes it, refuses it,
/// whatever connection carried it.
#[test]
fn sec_032_no_token_on_a_credential_the_authorities_in_force_refuse() {
    let bench = bench("sec-032");
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/data-plane/",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asked = Bench::attested(&bench.ca, DP, Some(CP));
    bench.issue(&asked).expect("issued under acme-ca");
    let rotated = Ca::new("acme CA, next", None);
    bench.trust(&trusted(
        "platform",
        "acme-ca",
        &rotated,
        &["permguard://acme.com/global/eu-west-1/"],
    ));
    assert!(
        matches!(bench.issue(&asked), Err(TokenRefusal::InvalidClient)),
        "an anchor taken out attests nothing"
    );
    // A CRL to fetch that no fetcher has read: nothing under it.
    let mut fetched = trusted(
        "platform",
        "acme-ca",
        &bench.ca,
        &["permguard://acme.com/global/eu-west-1/"],
    );
    fetched.crl = Some(authorities::Crl {
        url: Some("https://pki.acme.com/acme-ca.crl".to_owned()),
        pem: None,
    });
    bench.trust(&fetched);
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// SEC-033 and SEC-030: disabling, retiring or narrowing an authority never lets a shorter one
/// attest what it covered without `allow_widen`, by a caller who may manage the shorter one.
#[test]
fn sec_033_taking_a_prefix_away_never_widens_without_allow_widen() {
    let bench = bench("sec-033");
    let narrow = Ca::new("payments CA", None);
    let payments = "permguard://acme.com/global/eu-west-1/data-plane/payments-dp-01";
    let set = |prefixes: &[&str], allow_widen: bool| SetAuthority {
        authority: AuthorityBody {
            id: "payments".to_owned(),
            owner: None,
            state: None,
            format: "x509".to_owned(),
            anchor: Some(AnchorBody { pem: narrow.pem() }),
            crl: None,
            prefixes: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
            trust_domain: None,
            bundle: None,
            map: Vec::new(),
        },
        tenant: None,
        expected_revision: None,
        allow_widen,
        idempotency: permguard_core::idempotency::Idempotency::none(),
        plan: None,
    };
    bench
        .authority
        .set_authority(
            &operator(),
            "payments",
            set(
                &[payments, "permguard://acme.com/global/eu-west-1/host/"],
                false,
            ),
        )
        .expect("set");
    let refused = bench
        .authority
        .set_authority(&operator(), "payments", set(&[payments], false))
        .expect_err("narrowing passes a prefix to acme-ca");
    assert!(
        format!("{refused:?}").contains(codes::iam::TRUST_WIDENING),
        "{refused:?}"
    );
    let answer = bench
        .authority
        .set_authority(&operator(), "payments", set(&[payments], true))
        .expect("allowed");
    assert_eq!(answer.prefixes.len(), 1);
    assert_eq!(answer.prefixes[0].after, "platform/acme-ca");
    // Disabling widens nothing: its prefixes stay and refuse.
    bench
        .authority
        .set_authority_state(&operator(), "payments", false, StateChange::default())
        .expect("disabled");
    let refused = bench
        .authority
        .retire_authority(
            &operator(),
            "payments",
            RetireAuthority {
                release: true,
                ..RetireAuthority::default()
            },
        )
        .expect_err("releasing passes its prefixes on");
    assert!(
        format!("{refused:?}").contains(codes::iam::TRUST_WIDENING),
        "{refused:?}"
    );
    bench
        .authority
        .retire_authority(&operator(), "payments", RetireAuthority::default())
        .expect("retired, its prefixes kept");
    assert!(
        bench
            .authority
            .set_authority_state(&operator(), "payments", true, StateChange::default())
            .is_err(),
        "a retired authority is never enabled again"
    );
    assert!(
        bench
            .authority
            .set_authority(&operator(), "payments", set(&[payments], true))
            .is_err(),
        "nor its id used again"
    );
}

/// SEC-031 and SEC-037: a tenant manages only its own authorities, each inside its tenant; it
/// never reads, changes, replaces or removes the platform's.
#[test]
fn sec_031_and_sec_037_a_tenant_manages_only_its_own_authorities_inside_its_tenant() {
    let bench = bench_with(
        "sec-031",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let tenant_admin = bearer(
        LUCIA,
        &[(
            &["identity-sources.read", "identity-sources.write"],
            "plane/authority/tenant/application",
        )],
    );
    let corporate = Ca::new("corporate CA", None);
    let body = |prefixes: &[&str]| AuthorityBody {
        id: "corporate-ca".to_owned(),
        owner: None,
        state: None,
        format: "x509".to_owned(),
        anchor: Some(AnchorBody {
            pem: corporate.pem(),
        }),
        crl: None,
        prefixes: prefixes.iter().map(|prefix| (*prefix).to_owned()).collect(),
        trust_domain: None,
        bundle: None,
        map: Vec::new(),
    };
    let set = |tenant: Option<&str>, prefixes: &[&str]| SetAuthority {
        authority: body(prefixes),
        tenant: tenant.map(str::to_owned),
        expected_revision: None,
        allow_widen: false,
        idempotency: permguard_core::idempotency::Idempotency::none(),
        plan: None,
    };
    let inside =
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/";
    bench
        .authority
        .set_authority(
            &tenant_admin,
            "corporate-ca",
            set(Some("application"), &[inside]),
        )
        .expect("its own, inside its tenant");
    for outside in [
        "permguard://acme.com/global/eu-west-1/data-plane/",
        "permguard://acme.com/global/eu-west-1/host/",
        "permguard://acme.com/global/eu-west-1/application/orders",
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/",
    ] {
        let refused = bench
            .authority
            .set_authority(
                &tenant_admin,
                "corporate-ca",
                set(Some("application"), &[inside, outside]),
            )
            .expect_err("outside its tenant");
        let Refusal::Denied(denial) = refused else {
            panic!("{outside}: denied, not {refused:?}");
        };
        assert_eq!(
            denial.code(),
            codes::iam::IDENTITY_SOURCE_FORBIDDEN,
            "{outside}"
        );
    }
    for refused in [
        bench
            .authority
            .get_authority(&tenant_admin, "acme-ca", None)
            .map(|_| ()),
        bench
            .authority
            .list_authorities(&tenant_admin, None, None, None)
            .map(|_| ()),
        bench
            .authority
            .export_authorities(&tenant_admin, None)
            .map(|_| ()),
        bench
            .authority
            .set_authority_state(&tenant_admin, "acme-ca", false, StateChange::default())
            .map(|_| ()),
        bench
            .authority
            .retire_authority(&tenant_admin, "acme-ca", RetireAuthority::default())
            .map(|_| ()),
        bench
            .authority
            .set_authority(&tenant_admin, "corporate-ca", set(None, &[inside]))
            .map(|_| ()),
    ] {
        assert!(matches!(refused, Err(Refusal::Denied(_))), "{refused:?}");
    }
    let listed = bench
        .authority
        .list_authorities(&tenant_admin, Some("application"), None, None)
        .expect("its own");
    assert_eq!(listed.authorities.len(), 1);
    assert_eq!(listed.authorities[0].owner.as_deref(), Some("application"));
    // A person of the tenant, attested by its own authority.
    bench.seed(entry(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/application/profile/native/*"],
        )],
    ));
    let token = bench
        .issue(&Bench::attested(&corporate, LUCIA, Some(CP)))
        .expect("issued");
    assert_eq!(
        token["permguard_attestation"],
        serde_json::json!({"authority": "corporate-ca", "owner": "application", "method": "tls_client_auth"})
    );
    assert_eq!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat"),
        3_600,
        "a person's token: an hour"
    );
}

/// SEC-046: an element outside the caller's tenant refuses the token, never narrows it, and the
/// tenant directory holds the tenant or the token is refused `tenant_unknown`.
#[test]
fn sec_046_an_element_outside_the_tenant_refuses_the_token() {
    let bench = bench("sec-046");
    bench.seed(entry(
        LUCIA,
        &[(
            CP,
            &[
                "ledger-reader@plane/control/tenant/application/profile/native/*",
                "zone-manager@plane/control/*",
            ],
        )],
    ));
    let refused = bench.issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)));
    assert!(
        matches!(refused, Err(TokenRefusal::TenantForbidden(_))),
        "{refused:?}"
    );
    bench.seed(entry(
        LUCIA,
        &[(CP, &["ledger-reader@plane/control/tenant/00000000-0000-7000-8000-000000000001/profile/native/*"])],
    ));
    let refused = bench.issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)));
    assert!(
        matches!(refused, Err(TokenRefusal::TenantForbidden(_))),
        "another tenant: {refused:?}"
    );
    bench.seed(entry(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/application/profile/native/*"],
        )],
    ));
    let token = bench
        .issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)))
        .expect("inside");
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "application", "type": "application"})
    );
    // The administration's people reach every tenant.
    bench.seed(entry(MARIO, &[(CP, &["zone-manager@plane/control/*"])]));
    let token = bench
        .issue(&Bench::attested(&bench.ca, MARIO, Some(CP)))
        .expect("administration");
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "administration", "type": "administration"})
    );
    // A tenant the directory does not hold.
    let stranger = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/00000000-0000-7000-8000-000000000001/identity/x";
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, stranger, Some(CP))),
        Err(TokenRefusal::TenantUnknown(_))
    ));
    // A tenant's application takes its rights only from an entry under its tenant's branch.
    let invoices = "permguard://acme.com/global/eu-west-1/application/tenants/application/invoices";
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/application/",
        &[(
            "permguard://acme.com/global/eu-west-1/data-plane/",
            &["evaluator@plane/data/*"],
        )],
    ));
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, invoices, Some(DP))),
        Err(TokenRefusal::TenantForbidden(_))
    ));
}

/// SEC-047: no token toward an Audit or Inventory Plane the platform record does not name; the
/// Authority Plane holds none yet, so none at all.
#[test]
fn sec_047_no_token_toward_a_shared_plane_without_the_platform_record() {
    let bench = bench("sec-047");
    let audit = "permguard://acme.com/global/eu-west-1/audit-plane";
    bench.seed(entry(DP, &[(audit, &["audit-member@plane/audit/*"])]));
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, DP, Some(audit))),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    assert!(matches!(
        bench.issue(&Bench::attested(
            &bench.ca,
            DP,
            Some("permguard://pluto.com/global/eu-west-1/control-plane/x")
        )),
        Err(TokenRefusal::InvalidTarget(_))
    ));
}

/// SEC-047: the first record read names the active Audit Plane; a succession is recorded once,
/// from the Plane the state holds, as one security mutation in the platform's trail, read again
/// with nothing new; from then no write token toward the Plane before it, and none toward the new
/// one before its cutover barrier. A record whose history does not list the held one records
/// nothing.
#[test]
fn sec_047_a_succession_is_recorded_once_and_its_barrier_holds_writes() {
    use permguard_core::platform::{AuthorityPlane, PlatformRecord, Predecessor, SharedPlane};

    let bench = bench("sec-047-succession");
    let planes = "permguard://acme.com/global/eu-west-1";
    let audit = format!("{planes}/audit-plane");
    let successor = format!("{planes}/audit-plane/2027");
    let shipping: &[&str] = &["audit-member@plane/audit/*"];
    bench.seed(entry(DP, &[(&audit, shipping), (&successor, shipping)]));
    let record = |active: &str, history: &[&str]| -> PlatformRecord {
        let id = |text: &str| identifier(text);
        let shared = |active: &str, history: &[&str]| SharedPlane {
            identifier: id(active),
            peer: "https://peer.acme.internal:5445".to_owned(),
            url: "https://audit.acme.com".to_owned(),
            history: history
                .iter()
                .map(|before| Predecessor {
                    identifier: id(before),
                    url: "https://audit-old.acme.com".to_owned(),
                })
                .collect(),
        };
        permguard_host::platform::document::sealed(
            id(&format!("{planes}/platform-plane")),
            AuthorityPlane {
                identifier: id(AP),
                url: "https://authority.example:8443".to_owned(),
                issuer: "https://authority.example:8443".to_owned(),
            },
            shared(active, history),
            shared(&format!("{planes}/inventory-plane"), &[]),
        )
        .expect("a record")
    };
    let toward = |plane: &str| bench.issue(&Bench::attested(&bench.ca, DP, Some(plane)));
    let successions = || {
        bench.recorded(
            "plane/authority/tenant/administration",
            crate::authority::actions::SUCCESSION_RECORDED,
        )
    };

    let first = record(&audit, &[]);
    bench
        .authority
        .follow_platform(&first, true)
        .expect("the first record");
    toward(&audit).expect("the active Audit Plane, no barrier at the first record");
    assert_eq!(successions().len(), 2, "its Audit and its Inventory Plane");

    let second = record(&successor, &[&audit]);
    bench
        .authority
        .follow_platform(&second, true)
        .expect("the succession");
    bench
        .authority
        .follow_platform(&second, true)
        .expect("read again");
    let recorded = successions();
    assert_eq!(recorded.len(), 3, "one row, recorded once");
    let number = |at: usize| format!("{:?}", recorded[at].facts.get("security_number"));
    assert_ne!(number(2), number(0), "a security mutation of its own");
    assert!(
        matches!(toward(&successor), Err(TokenRefusal::InvalidTarget(why)) if why.contains("cutover barrier")),
        "no write token toward the new Plane before its barrier"
    );
    assert!(
        matches!(toward(&audit), Err(TokenRefusal::InvalidTarget(why)) if why.contains("read only")),
        "the Plane before it is read only from T"
    );

    // A successor of the first that skips the one the state holds.
    let unlisted = record(&format!("{planes}/audit-plane/2028"), &[&audit]);
    assert!(bench.authority.follow_platform(&unlisted, true).is_err());
    assert_eq!(successions().len(), 3, "nothing recorded");
}

/// SEC-047, the cutover barrier's length (D-367): a token toward an Audit or Inventory Plane that
/// carries a write lives no longer than a workload's, 10 minutes, a person's included, so the
/// barrier, T plus a workload token's life, covers every write token; one that only reads keeps a
/// person's hour.
#[test]
fn sec_047_a_write_token_toward_a_shared_plane_lives_ten_minutes_at_most() {
    use permguard_core::platform::{AuthorityPlane, SharedPlane};

    let bench = bench("sec-047-cap");
    let planes = "permguard://acme.com/global/eu-west-1";
    let audit = format!("{planes}/audit-plane");
    let shared = |active: &str| SharedPlane {
        identifier: identifier(active),
        peer: "https://peer.acme.internal:5445".to_owned(),
        url: "https://audit.acme.com".to_owned(),
        history: Vec::new(),
    };
    let record = permguard_host::platform::document::sealed(
        identifier(&format!("{planes}/platform-plane")),
        AuthorityPlane {
            identifier: identifier(AP),
            url: "https://authority.example:8443".to_owned(),
            issuer: "https://authority.example:8443".to_owned(),
        },
        shared(&audit),
        shared(&format!("{planes}/inventory-plane")),
    )
    .expect("a record");
    bench
        .authority
        .follow_platform(&record, true)
        .expect("the first record");
    let life = |token: &serde_json::Value| {
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat")
    };
    bench.seed(entry(MARIO, &[(&audit, &["auditor@plane/audit/*"])]));
    let read = bench
        .issue(&Bench::attested(&bench.ca, MARIO, Some(&audit)))
        .expect("a read token");
    assert_eq!(life(&read), 3600, "a person's read token keeps its hour");
    bench.seed(entry(
        MARIO,
        &[(
            &audit,
            &["auditor@plane/audit/*", "audit.ship@plane/audit/*"],
        )],
    ));
    let write = bench
        .issue(&Bench::attested(&bench.ca, MARIO, Some(&audit)))
        .expect("a write token");
    assert_eq!(
        life(&write),
        600,
        "a write toward the Audit Plane: 10 minutes at most"
    );
}

/// ARCH-008 and SEC-048: no token carries a role; its elements are native selectors, and a
/// request asking another profile is refused `invalid_authorization_details`.
#[test]
fn arch_008_and_sec_048_no_role_travels_and_elements_are_native() {
    let bench = bench("arch-008");
    bench.seed(entry(
        DP,
        &[(
            CP,
            &[
                &format!("data-plane-member@plane/control/tenant/application/profile/native/zone/{ZONE}/*"),
                &format!("data-plane-member@plane/data/tenant/application/profile/native/zone/{ZONE}/*"),
            ],
        )],
    ));
    let token = bench
        .issue(&Bench::attested(&bench.ca, DP, Some(CP)))
        .expect("issued");
    let elements = token["authorization_details"].as_array().expect("elements");
    assert_eq!(elements.len(), 2, "one element per selector");
    for element in elements {
        let fields: std::collections::BTreeSet<&str> = element
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(fields, ["actions", "selector", "type"].into());
        assert!(
            !element.to_string().contains("data-plane-member"),
            "no role: {element}"
        );
        assert!(
            element["selector"]
                .as_str()
                .expect("text")
                .contains("/profile/native/")
        );
    }
    let mut asked = Bench::attested(&bench.ca, DP, Some(CP));
    asked.authorization_details = Some(
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": format!("plane/control/tenant/application/profile/iam/zone/{ZONE}/*"),
            "actions": ["policy.mirror"],
        }])
        .to_string(),
    );
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidAuthorizationDetails(_))
    ));
    asked.authorization_details = Some(
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": format!("plane/control/tenant/application/profile/native/zone/{ZONE}/*"),
            "actions": ["policy.mirror"],
        }])
        .to_string(),
    );
    let token = bench.issue(&asked).expect("narrowed");
    assert_eq!(
        token["authorization_details"]
            .as_array()
            .expect("elements")
            .len(),
        1
    );
    assert_eq!(token["scope"], "policy.mirror");
}

/// ARCH-005 and SEC-011: an authority changes through the API and takes effect at once, with no
/// file and no restart; its tokens are revoked, and a restart over the same state gives nothing
/// back.
#[test]
fn arch_005_and_sec_011_an_authority_changes_at_runtime_and_stays_changed() {
    let bench = bench("arch-005");
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    bench
        .issue(&Bench::attested(&bench.ca, DP, Some(CP)))
        .expect("issued");
    assert_eq!(valid_tokens(&bench, DP), 1);
    let answer = bench
        .authority
        .set_authority_state(&operator(), "acme-ca", false, StateChange::default())
        .expect("disabled");
    assert_eq!(answer.answer.tokens_revoked, 1, "its tokens revoked");
    assert_eq!(answer.answer.propagation, "bounded");
    assert!(answer.answer.bounded_at.is_some());
    assert_eq!(valid_tokens(&bench, DP), 0);
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, DP, Some(CP))),
        Err(TokenRefusal::InvalidClient)
    ));
    let revision = bench.authority.authorities().revision().expect("read");
    // The state again, as a restart reads it: the authority stays disabled.
    let dir = Dir::open(&bench.root.join("plane")).expect("the plane's directory");
    let (reopened, _) =
        FileTable::<Trusted>::open(&dir, authorities::DIRECTORY, Options::default())
            .expect("reopened");
    assert_eq!(reopened.revision().expect("read"), revision);
    assert_eq!(
        reopened
            .get("platform/acme-ca")
            .expect("read")
            .expect("held")
            .state,
        State::Disabled
    );
}

/// SEC-013 for the authorities: their revision only rises, and an apply exported at an older
/// revision of its owner is refused; export and apply round trip.
#[test]
fn sec_013_authorities_never_go_back_to_an_older_revision() {
    let bench = bench("sec-013");
    let exported = bench
        .authority
        .export_authorities(&operator(), None)
        .expect("exported");
    assert_eq!(exported.version, 1);
    assert_eq!(exported.owner, "platform");
    let before = bench.authority.authorities().revision().expect("read");
    let answer = bench
        .authority
        .apply_authorities(
            &operator(),
            ApplyAuthorities {
                document: exported.clone(),
                tenant: None,
                prune: false,
                dry_run: false,
                allow_widen: false,
                idempotency: permguard_core::idempotency::Idempotency::none(),
                plan: None,
            },
        )
        .expect("the same document changes nothing");
    assert!(answer.changes.is_empty());
    let mut changed = exported.clone();
    changed.authorities[0].state = Some("disabled".to_owned());
    bench
        .authority
        .apply_authorities(
            &operator(),
            ApplyAuthorities {
                document: changed.clone(),
                tenant: None,
                prune: false,
                dry_run: false,
                allow_widen: false,
                idempotency: permguard_core::idempotency::Idempotency::none(),
                plan: None,
            },
        )
        .expect("applied");
    assert!(bench.authority.authorities().revision().expect("read") > before);
    let stale = bench.authority.apply_authorities(
        &operator(),
        ApplyAuthorities {
            document: exported,
            tenant: None,
            prune: false,
            dry_run: false,
            allow_widen: false,
            idempotency: permguard_core::idempotency::Idempotency::none(),
            plan: None,
        },
    );
    assert!(
        format!("{stale:?}").contains(codes::catalog::REVISION_CONFLICT),
        "{stale:?}"
    );
    let other_owner = AuthoritiesDocument {
        owner: "application".to_owned(),
        ..changed
    };
    assert!(
        bench
            .authority
            .apply_authorities(
                &operator(),
                ApplyAuthorities {
                    document: other_owner,
                    tenant: None,
                    prune: true,
                    dry_run: false,
                    allow_widen: false,
                    idempotency: permguard_core::idempotency::Idempotency::none(),
                    plan: None,
                },
            )
            .is_err(),
        "a file of another owner is never applied"
    );
}

/// Never locked out: a change of the authorities that would leave no administrator identity with
/// `identities.write` attested is refused `admin_lockout`.
#[test]
fn a_change_that_leaves_no_attested_administrator_is_refused() {
    let bench = bench("lockout");
    bench.seed(entry(MARIO, &[(AP, &["authority-admin@plane/authority"])]));
    let refused = bench
        .authority
        .set_authority_state(&operator(), "acme-ca", false, StateChange::default())
        .expect_err("mario would no longer be attested");
    assert!(
        format!("{refused:?}").contains(codes::iam::ADMIN_LOCKOUT),
        "{refused:?}"
    );
    let other = Ca::new("mario's CA", None);
    bench
        .authority
        .set_authority(
            &operator(),
            "people",
            SetAuthority {
                authority: AuthorityBody {
                    id: "people".to_owned(),
                    owner: None,
                    state: None,
                    format: "x509".to_owned(),
                    anchor: Some(AnchorBody { pem: other.pem() }),
                    crl: None,
                    prefixes: vec![MARIO.to_owned()],
                    trust_domain: None,
                    bundle: None,
                    map: Vec::new(),
                },
                tenant: None,
                expected_revision: None,
                allow_widen: false,
                idempotency: permguard_core::idempotency::Idempotency::none(),
                plan: None,
            },
        )
        .expect("another authority attests mario");
    bench
        .authority
        .set_authority_state(&operator(), "acme-ca", false, StateChange::default())
        .expect("mario stays attested");
}

/// SEC-044, and an account's change and its tokens as one step: a token's issue reads its
/// account under the tokens' revision row, and before the token is written the account is
/// suspended. The suspension takes the row exclusively, so it waits for the issue, then suspends
/// the token it wrote: no token of a suspended account is left valid.
#[test]
fn sec_044_a_token_issued_across_a_suspension_does_not_stay_valid() {
    let bench = bench("gate");
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut asked = request(&access_key, &secret);
    asked.resource = Some(DP.to_owned());

    std::thread::scope(|scope| {
        bench.accounts.arm();
        let issuing = scope.spawn(|| bench.authority.issue_token(&asked, "192.0.2.1"));
        // The issue has read the account, active, under the row, and holds there.
        bench.accounts.wait_reached();
        let suspending = scope.spawn(|| {
            bench.authority.set_account_status(
                &operator(),
                Tenant::Application,
                "billing",
                true,
                change(0),
            )
        });
        bench.accounts.release();
        let _ = issuing.join().expect("the issue ended");
        suspending
            .join()
            .expect("the suspension ended")
            .expect("suspended");
    });

    let held = bench
        .accounts
        .get(Tenant::Application, "billing")
        .expect("read")
        .expect("held");
    assert_eq!(held.status, Status::Suspended);
    assert_eq!(
        valid_tokens(&bench, BILLING),
        0,
        "a token issued from a read made before the suspension stayed valid"
    );
    let completed = complete_tokens(&*bench.accounts, &*bench.tokens, 2).expect("completed");
    assert!(
        completed.is_empty(),
        "left for a start to complete: {completed:?}"
    );
}

/// SEC-044: tokens are issued side by side, each drawing its list entry from a counter of one of
/// several open lists, never by raising the tokens' revision.
#[test]
fn sec_044_tokens_are_issued_side_by_side() {
    let bench = bench("side-by-side");
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/data-plane/",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    std::thread::scope(|scope| {
        let issues: Vec<_> = (0..8)
            .map(|at| {
                let bench = &bench;
                scope.spawn(move || {
                    bench.issue(&Bench::attested(
                        &bench.ca,
                        &format!("permguard://acme.com/global/eu-west-1/data-plane/dp-{at}"),
                        Some(CP),
                    ))
                })
            })
            .collect();
        for issue in issues {
            issue.join().expect("an issue ends").expect("issued");
        }
    });
    let issued = bench.tokens.live_tokens(0).expect("read");
    assert_eq!(issued.len(), 8);
    let lists: std::collections::BTreeSet<_> = issued.iter().map(|token| token.list_id).collect();
    assert!(lists.len() > 1, "several lists open at once");
    let mut entries: Vec<_> = issued
        .iter()
        .map(|token| (token.list_id, token.index))
        .collect();
    entries.sort();
    entries.dedup();
    assert_eq!(entries.len(), 8, "no entry drawn twice");
}

/// BUG-0383: while the database or the bucket does not answer, no token is issued, refused
/// `unavailable` before the client is even authenticated; once both answer, it is issued.
#[test]
fn no_token_is_issued_while_the_backend_does_not_answer() {
    let bench = bench("outage");
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut asked = request(&access_key, &secret);
    asked.resource = Some(DP.to_owned());
    bench.outage.hold("S3: connection refused".to_owned());
    let refused = bench.authority.issue_token(&asked, "192.0.2.1");
    let Err(TokenRefusal::Unavailable(detail)) = refused else {
        panic!("refused as unavailable, not {refused:?}");
    };
    assert!(detail.contains("S3: connection refused"), "{detail}");
    assert_eq!(valid_tokens(&bench, BILLING), 0);
    bench.outage.release();
    bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued once the backend answers");
    assert_eq!(valid_tokens(&bench, BILLING), 1);
}

/// Iteration 06, D15 and D17: an access key's token is at most an hour from `production` up, 24
/// hours under `development`; under `regulated`, which binds every token, an access key gets none.
#[test]
fn an_access_keys_token_is_bounded_by_the_profile() {
    for (profile, admitted) in [
        (AssuranceProfile::Development, Some(true)),
        (AssuranceProfile::Production, Some(false)),
        (AssuranceProfile::Regulated, None),
    ] {
        let bench = bench_with(
            &format!("lifetime-{}", profile.as_str()),
            profile,
            Authorization::permissive(),
        );
        let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
        bench.seed(billing_entry());
        let mut asked = request(&access_key, &secret);
        asked.resource = Some(DP.to_owned());
        asked.requested_lifetime = Some(3_601);
        let answer = bench.authority.issue_token(&asked, "192.0.2.1");
        match admitted {
            // Under `regulated` a bearer is refused for the DPoP proof it lacks (D-WP12-3).
            None => {
                assert!(matches!(answer, Err(TokenRefusal::Dpop(_))), "{profile:?}");
                continue;
            }
            Some(true) => {
                answer.expect("24 hours are the bound under development");
            }
            Some(false) => {
                let Err(TokenRefusal::InvalidRequest(detail)) = answer else {
                    panic!("{profile:?}: a 3601-second token is refused");
                };
                assert!(detail.contains("at most 3600 seconds"), "{detail}");
            }
        }
        asked.requested_lifetime = Some(3_600);
        bench
            .authority
            .issue_token(&asked, "192.0.2.1")
            .expect("an hour is issued");
    }
}

/// An access key the Authority Plane does not hold is refused before any hashing.
#[test]
fn an_unknown_access_key_is_refused_without_hashing() {
    let bench = bench("unknown-key");
    let (access_key, _) = account_with_key(&bench, Tenant::Application, "billing", 1);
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

/// Every refusal is logged as `authority.token_refused` with its reason, the client it names and
/// the source address; never the secret it was sent with. A tenant containment refusal is
/// recorded the same way.
#[test]
fn a_refused_token_request_is_logged_with_its_source() {
    let bench = bench("refused-log");
    let (access_key, _) = account_with_key(&bench, Tenant::Application, "billing", 1);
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
        runtime.block_on(bench.authority.record_refused(
            LUCIA,
            "2001:db8::2",
            &TokenRefusal::TenantForbidden("outside".to_owned()),
        ));
    });
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("authority.token_refused"))
        .collect();
    assert_eq!(lines.len(), 3, "{said}");
    for (line, (reason, client, source)) in lines.iter().zip([
        (
            codes::iam::INVALID_CLIENT,
            access_key.as_str(),
            "198.51.100.7",
        ),
        (codes::iam::INVALID_CLIENT, "unknown", "2001:db8::1"),
        (codes::iam::TENANT_FORBIDDEN, LUCIA, "2001:db8::2"),
    ]) {
        assert!(line.contains(&format!("reason=\"{reason}\"")), "{line}");
        assert!(line.contains(&format!("client_id=\"{client}\"")), "{line}");
        assert!(line.contains(&format!("source=\"{source}\"")), "{line}");
    }
    assert!(!said.contains(wrong.as_str()), "{said}");
    assert!(!said.contains("not-a-key"), "{said}");
}

/// CL Contracts: `/token` answers the registry's codes, `invalid_client` `401` for a credential it
/// cannot prove and `invalid_scope` `400` for an operation the rights do not give.
#[test]
fn the_token_endpoint_answers_the_registered_oauth_codes() {
    let bench = bench("oauth-codes");
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    let mut asked = request(&access_key, &Zeroizing::new("pgsk_wrong".to_owned()));
    asked.resource = Some(DP.to_owned());
    let refused = bench.issue(&asked).expect_err("no such secret");
    assert_eq!(
        (refused.error(), refused.status()),
        (codes::iam::INVALID_CLIENT, 401)
    );
    let mut asked = request(&access_key, &secret);
    asked.resource = Some(DP.to_owned());
    asked.scope = Some("policy.push".to_owned());
    let refused = bench.issue(&asked).expect_err("beyond the rights");
    assert_eq!(
        (refused.error(), refused.status()),
        (codes::iam::INVALID_SCOPE, 400)
    );
}

/// The metadata names the methods, the element type and the operations a token may carry.
#[test]
fn the_metadata_publishes_the_authorization_details_type() {
    let bench = bench("metadata");
    let metadata = serde_json::to_value(bench.authority.metadata()).expect("JSON");
    assert_eq!(
        metadata["authorization_details_types_supported"],
        serde_json::json!([permguard_authority_contract::claims::SCOPE_TYPE])
    );
    assert!(
        metadata["token_endpoint_auth_methods_supported"]
            .to_string()
            .contains("tls_client_auth")
    );
    assert!(metadata["scopes_supported"].to_string().contains(EDGE_READ));
}

/// A credential verifier Enterprise adds: a federated provider's client, `idp:<provider>/<name>`,
/// proved by the secret it shares with the provider, resolved to a person of the tenant
/// `application` by the pair (provider, subject).
struct Federated;

impl permguard_core::extension::CredentialVerifier for Federated {
    fn methods(&self) -> &'static [&'static str] {
        &["private_key_jwt"]
    }

    fn reads(&self, credential: &permguard_core::extension::Presented<'_>) -> bool {
        credential.client_id.starts_with("idp:") && !credential.secret.is_empty()
    }

    fn precheck(
        &self,
        credential: &permguard_core::extension::Presented<'_>,
        _now: u64,
    ) -> Result<(), permguard_core::extension::Unproved> {
        (credential.secret == "the-provider's")
            .then_some(())
            .ok_or(permguard_core::extension::Unproved::InvalidClient)
    }

    fn verify(
        &self,
        credential: &permguard_core::extension::Presented<'_>,
        _now: u64,
    ) -> Result<permguard_core::extension::Attested, permguard_core::extension::Unproved> {
        let tenant = match credential.client_id {
            "idp:corporate/lucia" => "application",
            "idp:corporate/stranger" => "0198f2aa-0000-7000-8000-0000000000aa",
            _ => return Err(permguard_core::extension::Unproved::InvalidClient),
        };
        let name = credential.client_id.rsplit('/').next().unwrap_or_default();
        Ok(permguard_core::extension::Attested {
            identifier: identifier(&format!(
                "permguard://acme.com/global/eu-west-1/authority-plane/tenants/{tenant}/identity/{name}"
            )),
            method: "private_key_jwt",
            authority: Some(permguard_core::extension::AuthorityRef {
                owner: permguard_core::extension::Owner::Platform,
                id: "corporate-idp".to_owned(),
            }),
            subject: Some(credential.client_id.to_owned()),
            access_key: None,
            certificate: None,
            not_after: None,
        })
    }
}

/// ARCH-002, the credential verifiers: Community's access keys, certificates and SVIDs are
/// verifiers of the extension point, and one Enterprise composes beside them proves its own
/// callers with no change to the token endpoint, its `Attested` going through steps 5 to 8 as
/// Community's does: the rights of the identifier it resolves, the tenant directory, the tenant
/// claim; every other credential still meets the verifier that reads it, and one no verifier reads
/// is `invalid_client`.
#[test]
fn arch_002_an_enterprise_credential_verifier_composes_beside_community_s() {
    let bench = bench("federated");
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    bench.seed(entry(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/application/profile/native/*"],
        )],
    ));
    assert_eq!(
        bench
            .authority
            .metadata()
            .token_endpoint_auth_methods_supported,
        [
            "client_secret_basic",
            "client_secret_post",
            "tls_client_auth"
        ]
    );
    let bench = bench.reopen(
        Authorization::permissive(),
        Extensions {
            credentials: vec![Arc::new(Federated)],
            ..Extensions::community()
        },
    );
    assert_eq!(
        bench
            .authority
            .metadata()
            .token_endpoint_auth_methods_supported,
        [
            "client_secret_basic",
            "client_secret_post",
            "tls_client_auth",
            "private_key_jwt"
        ]
    );
    let federated = |client_id: &str, secret: &str| TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: client_id.to_owned(),
        client_secret: Zeroizing::new(secret.to_owned()),
        resource: Some(CP.to_owned()),
        ..TokenRequest::default()
    };
    let token = bench
        .issue(&federated("idp:corporate/lucia", "the-provider's"))
        .expect("issued");
    assert_eq!(token["sub"], LUCIA);
    assert_eq!(token["aud"], CP);
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "application", "type": "application"})
    );
    assert_eq!(
        token["permguard_attestation"],
        serde_json::json!({
            "method": "private_key_jwt",
            "authority": "corporate-idp",
            "owner": "platform",
            "subject": "idp:corporate/lucia",
        })
    );
    assert_eq!(
        token["authorization_details"],
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": "plane/control/tenant/application/profile/native/*",
            "actions": ["catalog.read"],
        }])
    );
    // Step 8 unchanged: a tenant the directory does not hold.
    assert!(matches!(
        bench.issue(&federated("idp:corporate/stranger", "the-provider's")),
        Err(TokenRefusal::TenantUnknown(_))
    ));
    // Its own refusal, and a credential no verifier reads, are `invalid_client`.
    assert!(matches!(
        bench.issue(&federated("idp:corporate/lucia", "another")),
        Err(TokenRefusal::InvalidClient)
    ));
    assert!(matches!(
        bench.issue(&federated("other:corporate/lucia", "the-provider's")),
        Err(TokenRefusal::InvalidClient)
    ));
    // Community's own still prove their callers, each through its verifier.
    let mut by_key = request(&access_key, &secret);
    by_key.resource = Some(DP.to_owned());
    assert_eq!(bench.issue(&by_key).expect("an access key")["sub"], BILLING);
    assert_eq!(
        bench
            .issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)))
            .expect("a certificate")["permguard_attestation"],
        serde_json::json!({"method": "tls_client_auth", "authority": "acme-ca", "owner": "platform"})
    );
}

/// The key sets `/authority/v1/keys` publishes: `tokens` and `trust`, each bound to the Authority
/// Plane's Host identity with its purpose and epoch, `keys` the `tokens` set alone, what verifies
/// the tokens it issues (`req1-iam-community.md` Who the server is).
#[test]
fn the_key_sets_are_published_bound_to_the_host_identity_with_purpose_and_epoch() {
    use permguard_host::authz::published;

    let bench = bench("published-keys");
    let document = bench.authority.keys_document().expect("the key sets");
    let sets = published::verify_key_sets(&document, now()).expect("bound");
    assert!(sets.identity.starts_with("sha256:"), "{}", sets.identity);
    assert_eq!((sets.tokens.epoch, sets.trust.epoch), (1, 1));
    assert!(
        sets.tokens
            .keys
            .iter()
            .all(|key| key.kid.starts_with(&format!(
                "{}:",
                permguard_host::keys::ring::testing::AUTHORITY_TOKENS
            )))
    );
    assert!(
        sets.trust
            .keys
            .iter()
            .all(|key| key.kid.starts_with(&format!(
                "{}:",
                permguard_host::keys::ring::testing::AUTHORITY_TRUST
            )))
    );
    assert_ne!(
        sets.tokens.digest, sets.trust.digest,
        "two sets, two purposes"
    );
    let listed: Vec<&str> = document["keys"]
        .as_array()
        .expect("a JWK set")
        .iter()
        .filter_map(|key| key["kid"].as_str())
        .collect();
    assert_eq!(
        listed,
        sets.tokens
            .keys
            .iter()
            .map(|key| key.kid.as_str())
            .collect::<Vec<_>>(),
        "an OAuth client reads the tokens set alone"
    );
}

/// SEC-013: the authorities are published as one document signed with `trust`, never `tokens`:
/// the Authority Plane's identifier, the authorities' revision, `issued_at` and `expires_at` an
/// hour later, every authority by owner and `id` with its prefixes, and the digest of the
/// canonical authorities; the same while nothing moves, a later revision on a change, and a
/// refresh of the same revision once 15 minutes have passed.
#[test]
fn sec_013_the_authorities_are_published_signed_with_trust_and_never_go_back() {
    use permguard_core::time::ManualClock;
    use permguard_host::authz::published::{self, DocumentRefusal, Order};
    use permguard_host::time::ManualMonotonic;

    let start = now();
    let (wall, monotonic) = (
        Arc::new(ManualClock::at(i64::try_from(start).expect("a time"))),
        Arc::new(ManualMonotonic::default()),
    );
    let bench = bench_at(
        "published-authorities",
        AssuranceProfile::Development,
        Authorization::permissive(),
        Arc::new(TimeGuard::new(
            Arc::clone(&wall) as Arc<dyn permguard_core::time::Clock>,
            Arc::clone(&monotonic) as Arc<dyn permguard_host::time::Monotonic>,
            std::time::Duration::from_secs(30),
        )),
    );
    let advance = |seconds: u64| {
        wall.jump(i64::try_from(seconds).expect("a time"));
        monotonic.advance(std::time::Duration::from_secs(seconds));
    };
    let sets = published::verify_key_sets(
        &bench.authority.keys_document().expect("the key sets"),
        now(),
    )
    .expect("bound");
    let first = bench
        .authority
        .authorities_document()
        .expect("the authorities");
    let held = published::verify_document(&first, &sets.trust.keys, start).expect("signed");
    let claims = &held.authorities;
    assert_eq!(claims.authority_plane, AP);
    assert_eq!(
        claims.revision,
        bench
            .authority
            .authorities()
            .revision()
            .expect("a revision")
    );
    assert_eq!(claims.issued_at, start);
    assert_eq!(claims.expires_at, start + published::LIFETIME);
    assert_eq!(claims.authorities.len(), 1);
    let acme = &claims.authorities[0];
    assert_eq!(
        (acme.owner.as_str(), acme.id.as_str(), acme.state.as_str()),
        ("platform", "acme-ca", "active")
    );
    assert_eq!(acme.prefixes, ["permguard://acme.com/global/eu-west-1/"]);
    assert_eq!(
        claims.digest,
        published::digest_of(&serde_json::to_value(&claims.authorities).expect("JSON"))
            .expect("a digest")
    );
    // Never under `tokens`.
    assert!(matches!(
        published::verify_document(&first, &sets.tokens.keys, start),
        Err(DocumentRefusal::Signature(_))
    ));

    // Nothing moved: the same document, until 15 minutes have passed.
    advance(published::REPUBLISH_EVERY - 1);
    assert_eq!(
        bench.authority.authorities_document().expect("again"),
        first
    );
    advance(1);
    let refreshed = bench.authority.authorities_document().expect("again");
    let later = start + published::REPUBLISH_EVERY;
    let refreshed =
        published::verify_document(&refreshed, &sets.trust.keys, later).expect("signed");
    assert_eq!(refreshed.authorities.revision, claims.revision);
    assert_eq!(
        published::order(Some(claims), &refreshed.authorities),
        Ok(Order::Refresh),
        "the same revision and digest, issued later"
    );

    // A change of the authorities: a later revision, published at once.
    bench.trust(&trusted(
        "platform",
        "spare-ca",
        &Ca::new("spare CA", None),
        &["permguard://acme.com/global/eu-central-1/"],
    ));
    let changed = bench.authority.authorities_document().expect("published");
    let changed = published::verify_document(&changed, &sets.trust.keys, later).expect("signed");
    assert!(changed.authorities.revision > claims.revision);
    assert_eq!(changed.authorities.authorities.len(), 2);
    assert_eq!(
        published::order(Some(&refreshed.authorities), &changed.authorities),
        Ok(Order::Newer)
    );
    assert!(matches!(
        published::order(Some(&changed.authorities), claims),
        Err(DocumentRefusal::Rollback { .. })
    ));
}

/// SEC-039, D-885: a deleted tenant's credentials never outlive it. While an entry of the rights
/// table names the tenant its deletion is blocked; once none does, every account's deletion is
/// recorded, a security mutation with its `security_seq`, every token of the tenant is revoked in
/// its status list and then forgotten, and the tenant's accounts and tokens are removed whole,
/// another tenant's kept. The fixed tenants are never deleted.
#[test]
fn sec_039_a_deleted_tenants_tokens_are_revoked_and_its_accounts_removed() {
    let bench = bench("sec-039-tenant");
    let gone = Tenant::parse("0198f2aa-0000-7000-8000-0000000000d1").expect("a tenant");
    let payroll = format!(
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/{gone}/service-account/payroll"
    );
    bench
        .authority
        .accounts()
        .create(
            None,
            Account::new(gone, "payroll", "", now()),
            "bench",
            now(),
        )
        .expect("an account of the tenant");
    let draft = |subject: &str| crate::tokens::TokenDraft {
        subject: subject.to_owned(),
        access_key: String::new(),
        audience: CP.to_owned(),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("catalog.read".to_owned()).collect(),
            selector: Selector::parse(&format!(
                "plane/control/tenant/{}/profile/native/*",
                tokens::tenant_of(subject)
            ))
            .expect("a selector"),
        }],
        authority: None,
        anchor: None,
        certificate: None,
        key: None,
        serial: None,
        spiffe_id: None,
        expires_at: now() + 600,
    };
    use crate::tokens;
    let registry = bench.authority.registry();
    let theirs = registry
        .issue(draft(&payroll), now())
        .expect("a token of the tenant");
    let kept = registry
        .issue(draft(BILLING), now())
        .expect("a token of `application`");
    assert_eq!(bench.authority.tenant_holds(gone).expect("read"), (1, 1));
    let theirs_dir = bench.root.join("plane/tenants").join(gone.to_string());
    assert!(
        theirs_dir.join("accounts").is_dir() && theirs_dir.join("tokens").is_dir(),
        "the tenant's accounts and tokens, under its directory"
    );

    // A member scope of a Data Plane's entry still names the tenant: step 5 comes first.
    let member = |tenant: &str| {
        entry(
            DP,
            &[(
                CP,
                &[
                    format!("data-plane-member@plane/control/tenant/{tenant}/profile/native/*")
                        .as_str(),
                ],
            )],
        )
    };
    bench.seed(member(&gone.to_string()));
    let blocked = bench
        .authority
        .tenant_deletion_blocked(gone)
        .expect("read")
        .expect("blocked");
    assert!(blocked.contains(DP), "{blocked}");
    bench.seed(member("application"));
    // The deletion's own right names the tenant and blocks nothing.
    bench.seed(entry(
        MARIO,
        &[(
            AP,
            &[
                "authority-admin@plane/authority",
                format!("gc.manage@plane/authority/tenant/{gone}").as_str(),
            ],
        )],
    ));
    assert_eq!(
        bench.authority.tenant_deletion_blocked(gone).expect("read"),
        None
    );

    for fixed in [Tenant::Administration, Tenant::Application] {
        bench
            .authority
            .delete_tenant(fixed, "bench")
            .expect_err("a fixed tenant is never deleted");
    }
    let removed = bench
        .authority
        .delete_tenant(gone, "bench")
        .expect("deleted");
    assert_eq!(removed.accounts, 1);
    assert_eq!(removed.tokens_revoked, 1);
    assert_eq!(
        removed.tokens_forgotten, 0,
        "a revoked token is kept until it expires"
    );
    assert!(
        bench
            .authority
            .accounts()
            .list(gone)
            .expect("read")
            .is_empty()
    );
    assert_eq!(
        registry
            .token(&theirs.jti)
            .expect("read")
            .expect("held")
            .status,
        status::INVALID
    );
    let list = registry
        .list(&theirs.list_id)
        .expect("read")
        .expect("the list stays the space's");
    assert_eq!(
        list.list
            .get(usize::try_from(theirs.index).expect("an index"))
            .expect("in range"),
        status::INVALID,
        "every Plane refuses the revoked token"
    );
    assert_eq!(
        registry
            .token(&kept.jti)
            .expect("read")
            .expect("held")
            .status,
        status::VALID
    );
    let recorded = bench.recorded(
        &format!("plane/authority/tenant/{gone}"),
        crate::authority::actions::ACCOUNT_RECORDED,
    );
    assert_eq!(recorded.len(), 1, "the account's deletion, recorded whole");
    assert!(recorded[0].facts.contains_key("security_number"));
    assert!(
        !theirs_dir.join("accounts").exists(),
        "the tenant's accounts are gone"
    );
    // Past the token's expiry, its tokens are forgotten and the tenant's directory removed.
    assert_eq!(
        registry
            .remove_tenant(gone, theirs.expires_at)
            .expect("forgotten"),
        1
    );
    assert!(registry.token(&theirs.jti).expect("read").is_none());
    assert!(!theirs_dir.exists(), "the tenant's directories are gone");
    // Run again, nothing more is removed.
    let again = bench.authority.delete_tenant(gone, "bench").expect("again");
    assert_eq!(again, crate::authority::TenantRemoved::default());
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): these security tests again,
/// unchanged, with the bench's state on `postgresql-s3`; not the two that read the volume's
/// directories (`arch_005_and_sec_011_…`, `sec_039_…`).
mod sec_042_on_postgresql {
    #[test]
    fn sec_030_only_the_longest_prefix_attests_and_a_service_account_only_while_it_is_held_on_postgresql()
     {
        crate::bench::on_postgresql("sec_030_only_the_longest_prefix_attests_and_a_service_account_only_while_it_is_held_on_postgresql", super::sec_030_only_the_longest_prefix_attests_and_a_service_account_only_while_it_is_held);
    }

    #[test]
    fn sec_032_no_token_on_a_credential_the_authorities_in_force_refuse_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_032_no_token_on_a_credential_the_authorities_in_force_refuse_on_postgresql",
            super::sec_032_no_token_on_a_credential_the_authorities_in_force_refuse,
        );
    }

    #[test]
    fn sec_033_taking_a_prefix_away_never_widens_without_allow_widen_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_033_taking_a_prefix_away_never_widens_without_allow_widen_on_postgresql",
            super::sec_033_taking_a_prefix_away_never_widens_without_allow_widen,
        );
    }

    #[test]
    fn sec_031_and_sec_037_a_tenant_manages_only_its_own_authorities_inside_its_tenant_on_postgresql()
     {
        crate::bench::on_postgresql(
            "sec_031_and_sec_037_a_tenant_manages_only_its_own_authorities_inside_its_tenant_on_postgresql",
            super::sec_031_and_sec_037_a_tenant_manages_only_its_own_authorities_inside_its_tenant,
        );
    }

    #[test]
    fn sec_046_an_element_outside_the_tenant_refuses_the_token_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_046_an_element_outside_the_tenant_refuses_the_token_on_postgresql",
            super::sec_046_an_element_outside_the_tenant_refuses_the_token,
        );
    }

    #[test]
    fn sec_047_no_token_toward_a_shared_plane_without_the_platform_record_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_047_no_token_toward_a_shared_plane_without_the_platform_record_on_postgresql",
            super::sec_047_no_token_toward_a_shared_plane_without_the_platform_record,
        );
    }

    #[test]
    fn sec_047_a_succession_is_recorded_once_and_its_barrier_holds_writes_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_047_a_succession_is_recorded_once_and_its_barrier_holds_writes_on_postgresql",
            super::sec_047_a_succession_is_recorded_once_and_its_barrier_holds_writes,
        );
    }

    #[test]
    fn sec_047_a_write_token_toward_a_shared_plane_lives_ten_minutes_at_most_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_047_a_write_token_toward_a_shared_plane_lives_ten_minutes_at_most_on_postgresql",
            super::sec_047_a_write_token_toward_a_shared_plane_lives_ten_minutes_at_most,
        );
    }

    #[test]
    fn arch_008_and_sec_048_no_role_travels_and_elements_are_native_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_008_and_sec_048_no_role_travels_and_elements_are_native_on_postgresql",
            super::arch_008_and_sec_048_no_role_travels_and_elements_are_native,
        );
    }

    #[test]
    fn sec_013_authorities_never_go_back_to_an_older_revision_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_013_authorities_never_go_back_to_an_older_revision_on_postgresql",
            super::sec_013_authorities_never_go_back_to_an_older_revision,
        );
    }

    #[test]
    fn sec_044_a_token_issued_across_a_suspension_does_not_stay_valid_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_044_a_token_issued_across_a_suspension_does_not_stay_valid_on_postgresql",
            super::sec_044_a_token_issued_across_a_suspension_does_not_stay_valid,
        );
    }

    #[test]
    fn sec_044_tokens_are_issued_side_by_side_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_044_tokens_are_issued_side_by_side_on_postgresql",
            super::sec_044_tokens_are_issued_side_by_side,
        );
    }

    #[test]
    fn arch_002_an_enterprise_credential_verifier_composes_beside_community_s_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_002_an_enterprise_credential_verifier_composes_beside_community_s_on_postgresql",
            super::arch_002_an_enterprise_credential_verifier_composes_beside_community_s,
        );
    }

    #[test]
    fn sec_013_the_authorities_are_published_signed_with_trust_and_never_go_back_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_013_the_authorities_are_published_signed_with_trust_and_never_go_back_on_postgresql",
            super::sec_013_the_authorities_are_published_signed_with_trust_and_never_go_back,
        );
    }
}
