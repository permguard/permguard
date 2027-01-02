// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A whole Authority in a test: its stores on a scratch volume, the mutation engine, its two
//! rings bound to a Host identity that presents them, a CA whose credentials it may trust, and
//! its identities seeded through the store, as bootstrap seeds them (iteration 03, decision E30).
//!
//! What it proves is what no store proves alone: the token endpoint end to end, from the
//! credential to the claims, and that a change of what `/token` issues and the tokens it ends are
//! one step for every token being issued.

#![allow(clippy::expect_used, clippy::panic)]

#[cfg(test)]
mod certificates;
#[cfg(test)]
mod committed;
#[cfg(test)]
mod fetch_failed;
#[cfg(test)]
mod identities_api;
#[cfg(test)]
mod names;
#[cfg(test)]
mod oidc;
#[cfg(test)]
pub(crate) mod revocations;
#[cfg(test)]
mod spiffe;
#[cfg(test)]
mod weights;
#[cfg(test)]
mod witnessed;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use permguard_authority_contract::management;
use permguard_authority_contract::token::CLIENT_CREDENTIALS;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{
    Actor, ActorContext, Authentication, AuthorizationDetail, Confirmation, Principal, Selector,
    TokenGrant,
};
use permguard_core::identifier::{HostId, PermguardId, Tenant};
use permguard_core::{Refusal, codes};
use permguard_host::authz::Authorization;
use permguard_host::authz::testing::AuthorityRings;
use permguard_host::composition::MutationHandle;
use permguard_host::composition::{
    AUTHORITY_TOKENS, AUTHORITY_TRUST, AccessTokenV1, Declaration, Host, IdentitySourcesV1,
    Presenter, RingCustody, StatusListTokenV1,
};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Applying, Begin, Failure, Mutations};
use permguard_host::time::TimeGuard;
use permguard_host_core::storage::Dir;
use permguard_host_core::storage::journal::Options;
use permguard_host_core::storage::volume::Volume;

use crate::PLANE;
use crate::authority::{
    ApplyIdentitySources, Authority, ChangeIdentity, IdentitySourceAction, IdentitySourcesDocument,
    Parts, Publishing, TokenRefusal, TokenRequest, WriteIdentitySource,
};
use crate::completion::complete_tokens;
use crate::identities::local::LocalDirectory;
use crate::identities::{self, Assignment, Identity, IdentityRef, IdentityState};
use crate::identity_sources::local::LocalSources;
use crate::identity_sources::{IdentitySource, Settings, SourceRef, SourceState};
use crate::issuing::Issuing;
use crate::ports::{
    BackendError, Heavy, IdentitiesChange, IdentityDirectory, IdentitySourceRegistry,
    IdentitySourcesChange,
};
use crate::state::files::FileTable;
use crate::state::{self, Table};
use crate::subject::Subject;
use crate::tokens::files::FileTokens;
use crate::tokens::{TokenStore, status};
use permguard_host_core::x509::testing::Ca;

type Ring = Arc<dyn permguard_core::KeyManager>;

/// The operations a Plane `edge` beside the bench's Authority declares (HX-6).
const EDGE_READ: &str = "edge.rules.read";

const AP: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
/// The pool `default` of `platform`, where its people, workloads and applications live.
const POOL: &str = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default";
const DP: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
const CP: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
const LUCIA: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia";
const MARIO: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario";
const BILLING: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";

/// The identities as the Authority reads them, with one read a test may hold: the read a token's
/// issue makes of the identities covering what its credential proved, under the tokens' revision
/// row, so a test places a change of the identity exactly between that read and the token written
/// from it.
struct Pausing {
    inner: Arc<dyn IdentityDirectory>,
    /// How many covering reads go on before the one held; none held at zero.
    armed: AtomicUsize,
    /// Set once the held read was made.
    reached: (Mutex<bool>, Condvar),
    /// Set to let the held read go on.
    released: (Mutex<bool>, Condvar),
    /// Told once when a tenant's identities are about to be removed, which then waits
    /// [`Self::HELD_FOR`].
    removing: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl Pausing {
    /// How long a held read waits to be let go before it goes on by itself: in its turn the
    /// change that would let it go waits for the issue, so the issue goes on alone.
    const HELD_FOR: std::time::Duration = std::time::Duration::from_millis(400);

    fn new(inner: Arc<dyn IdentityDirectory>) -> Self {
        Self {
            inner,
            armed: AtomicUsize::new(0),
            reached: (Mutex::new(false), Condvar::new()),
            released: (Mutex::new(false), Condvar::new()),
            removing: Mutex::new(None),
        }
    }

    /// Holds the next covering read: the issue's admission, in its turn.
    fn arm(&self) {
        self.armed.store(1, Ordering::SeqCst);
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

impl IdentityDirectory for Pausing {
    fn revision(&self) -> Result<u64, BackendError> {
        self.inner.revision()
    }

    fn tenant_revision(&self, tenant: Tenant) -> Result<u64, BackendError> {
        self.inner.tenant_revision(tenant)
    }

    fn all(&self) -> Result<Vec<Identity>, BackendError> {
        self.inner.all()
    }

    fn of_tenant(&self, tenant: Tenant) -> Result<Vec<Identity>, BackendError> {
        self.inner.of_tenant(tenant)
    }

    fn get(&self, identity: &IdentityRef) -> Result<Option<Identity>, BackendError> {
        self.inner.get(identity)
    }

    fn covering(&self, identifier: &PermguardId) -> Result<Vec<Identity>, BackendError> {
        let read = self.inner.covering(identifier);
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

    fn change(
        &self,
        applying: Option<&Applying<'_>>,
        change: IdentitiesChange,
        by: &str,
        now: u64,
    ) -> Result<u64, BackendError> {
        self.inner.change(applying, change, by, now)
    }

    fn past_one_change(&self, change: &IdentitiesChange) -> Result<Option<Heavy>, BackendError> {
        self.inner.past_one_change(change)
    }

    fn operation(
        &self,
        operation_id: &permguard_host_core::ids::OperationId,
    ) -> Result<Option<(u64, String)>, BackendError> {
        self.inner.operation(operation_id)
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<(), BackendError> {
        if let Some(removing) = self.removing.lock().expect("lock").take() {
            removing.send(()).expect("who waits for it");
            std::thread::sleep(Self::HELD_FOR);
        }
        self.inner.remove_tenant(tenant)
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
            engine: Arc::new(
                Mutations::open_offline(&volume, permguard_host::audit::REGISTRY, "suite")
                    .expect("the engine opens"),
            ),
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
                    action: crate::identities::actions::UPDATED,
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
    identities: Arc<Pausing>,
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
/// a volume and on `postgresql-s3` alike): its identities, tokens, lists, tables, the tokens'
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
    let mut bench = open_bench(
        root,
        profile,
        authorization,
        Extensions::community(),
        Ca::new("acme CA", None),
        rings,
        time,
        backend,
    );
    bench.trust(&x509_source(Tenant::Platform, "acme-ca", &bench.ca));
    bench.authority.read_platform(record_naming(INFRASTRUCTURE));
    bench
}

/// The infrastructure's sources of the record a bench's Host holds: the sources of
/// `administration` its tests prove Hosts and Planes by.
pub(crate) const INFRASTRUCTURE: &[(&str, permguard_core::platform::SourceKind)] = {
    use permguard_core::platform::SourceKind::{Spiffe, X509};
    &[
        ("acme-ca", X509),
        ("acme-pki", X509),
        ("acme-spire", Spiffe),
        ("corp-pki", X509),
        ("corporate-ca", X509),
        ("legacy", X509),
        ("partner-spire", Spiffe),
        ("payments-ca", X509),
        ("root", X509),
        ("wrapped-ca", X509),
    ]
};

/// The platform record of a partition whose infrastructure is `sources`, as the Authority
/// Plane's Host holds it.
pub(crate) fn record_naming(
    sources: &[(&str, permguard_core::platform::SourceKind)],
) -> Arc<permguard_host::platform::HeldPlatform> {
    use permguard_core::platform::{AuthorityPlane, InfrastructureSource, SharedPlane};
    let planes = "permguard://acme.com/global/eu-west-1/platform";
    let shared = |path: &str| SharedPlane {
        identifier: identifier(&format!("{planes}/{path}")),
        peer: "https://peer.acme.internal:5445".to_owned(),
        url: "https://shared.acme.com".to_owned(),
        history: Vec::new(),
    };
    let platform = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
        identifier(&format!("{planes}/platform-plane")),
    ));
    platform.offer(
        permguard_host::platform::document::sealed(
            identifier(&format!("{planes}/platform-plane")),
            sources
                .iter()
                .map(|(name, kind)| InfrastructureSource {
                    name: (*name).to_owned(),
                    kind: *kind,
                })
                .collect(),
            AuthorityPlane {
                identifier: identifier(AP),
                url: "https://authority.example:8443".to_owned(),
                issuer: "https://authority.example:8443".to_owned(),
            },
            shared("audit-plane/default"),
            shared("inventory-plane/default"),
        )
        .expect("a record"),
    );
    platform
}

/// The extension points a bench composes: Community's, or another composition's.
pub(crate) struct Extensions {
    pub directory: Arc<dyn permguard_core::extension::TenantDirectory>,
    pub policy: Arc<dyn permguard_core::extension::PermissionPolicy>,
    pub admission: Arc<dyn permguard_core::extension::Admission>,
    pub kinds: Vec<Arc<dyn crate::identity_sources::IdentitySourceKind>>,
}

impl Extensions {
    fn community() -> Self {
        Self {
            directory: Arc::new(permguard_core::extension::FixedTenants),
            policy: Arc::new(permguard_core::extension::TenantBound),
            admission: Arc::new(permguard_core::extension::AdmitAll),
            kinds: Vec::new(),
        }
    }
}

/// The stores a bench's Authority Plane keeps its state in, on a volume or on PostgreSQL.
struct Stores {
    trail: Arc<permguard_host::audit::Engine>,
    mutations: MutationHandle,
    security: crate::security::Counter,
    tokens: Arc<dyn TokenStore>,
    identities: Arc<dyn Table<Identity>>,
    identity_sources: Arc<dyn Table<IdentitySource>>,
    moves: Arc<dyn Table<identities::Move>>,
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
        mutations: MutationHandle::over(Arc::clone(&engine), identities::DOMAIN)
            .in_subsystem(PLANE),
        security: crate::security::Counter(permguard_host::spaces::SecurityCounter::new(
            engine, space,
        )),
        tokens: Arc::new(crate::tokens::postgres::PostgresTokens::new(
            database.clone(),
            space,
        )),
        identities: Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                space,
                identities::STORE,
                crate::layout::tables::IDENTITIES,
            )
            .expect("a table of the tenants' data"),
        ),
        identity_sources: Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                space,
                crate::identity_sources::STORE,
                crate::layout::tables::IDENTITY_SOURCES,
            )
            .expect("a table of the tenants' data"),
        ),
        moves: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            identities::MOVES,
        )),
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
        HostId::from_bytes(volume.id()),
        "bench",
        permguard_host::audit::config_revision(std::iter::empty()),
    )
    .expect("a stamp");
    let trail = Arc::new(
        permguard_host::audit::Engine::open(
            &volume,
            permguard_host::audit::REGISTRY,
            stamp,
            Arc::clone(time),
            None,
        )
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
    let (tokens, _) = FileTokens::open(&dir, Options::default()).expect("tokens open");
    let (identities, _) =
        FileTable::<Identity>::of_tenants(&dir, identities::STORE, Options::default())
            .expect("identities");
    let (identity_sources, _) = FileTable::<IdentitySource>::of_tenants(
        &dir,
        crate::identity_sources::STORE,
        Options::default(),
    )
    .expect("identity sources");
    let (moves, _) =
        FileTable::<identities::Move>::open(&dir, identities::MOVES_DIRECTORY, Options::default())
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
        mutations: MutationHandle::new(Arc::clone(&engine), identities::DOMAIN).in_subsystem(PLANE),
        // The space's `security_seq`: the Host's row, raised by the engine in each operation.
        security: crate::security::Counter(permguard_host::spaces::SecurityCounter::new(
            engine as Arc<dyn permguard_host::operations::mutation::Engine>,
            permguard_host_core::ids::PlaneId::from_bytes([4; 16]),
        )),
        tokens,
        identities,
        identity_sources,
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
    let directory = Arc::new(Pausing::new(Arc::new(LocalDirectory::new(
        stores.identities,
    ))));
    let tokens = stores.tokens;

    // The Authority Plane runs in the space whose sets the rings are.
    let space = permguard_host::authz::testing::AUTHORITY_SPACE;
    let registration = Host::builder()
        .space(
            PLANE,
            permguard_host::spaces::Space::new(
                space,
                permguard_core::identifier::PermguardId::parse(
                    "permguard://cluster.local/global/local-region/platform/authority-plane",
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
                .keeps_ring(AUTHORITY_TOKENS, RingCustody::Default)
                .signs::<AccessTokenV1>()
                .signs::<StatusListTokenV1>()
                .keeps_ring(AUTHORITY_TRUST, RingCustody::Default)
                .signs::<IdentitySourcesV1>()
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
        above: 0,
        published: stores.published,
        signer: registration
            .signer::<IdentitySourcesV1>()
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
        registry: Arc::clone(&commits) as Arc<dyn TokenStore>,
        identities: Arc::clone(&directory) as Arc<dyn IdentityDirectory>,
        identity_sources: Arc::new(LocalSources::new(stores.identity_sources)),
        permissions: Arc::new(crate::permissions::LocalCatalog),
        moves: stores.moves,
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
        kinds: extensions.kinds,
        platform: None,
        successions: Some(stores.successions),
        restored: None,
        max_staleness: 300,
        max_clock_skew: 30,
        dual_control: profile == AssuranceProfile::Regulated,
        platform_anchor: Some(vec![ca.der()]),
    })
    .expect("the Authority is made");
    let outage = permguard_host::backend::Outage::default();
    Bench {
        authority: authority.with_outage(outage.clone()),
        identities: directory,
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

fn identifier(text: &str) -> PermguardId {
    PermguardId::parse(text).expect("an identifier")
}

fn now() -> u64 {
    permguard_core::time::unix_now()
}

/// The settings `json` writes, an object.
fn settings(json: serde_json::Value) -> Settings {
    match json {
        serde_json::Value::Object(settings) => settings,
        _ => panic!("settings are an object"),
    }
}

/// An `x509` source of `tenant` holding `ca`, mapping by no rule: its certificates' one SAN URI is
/// the Permguard ID.
pub(crate) fn x509_source(tenant: Tenant, name: &str, ca: &Ca) -> IdentitySource {
    IdentitySource {
        tenant,
        r#type: crate::identity_sources::test_type(tenant),
        name: name.to_owned(),
        kind: crate::identity_sources::X509.to_owned(),
        state: SourceState::Active,
        settings: settings(serde_json::json!({ "anchor": { "pem": ca.pem() } })),
        material: None,
    }
}

/// A `spiffe` source of `tenant` holding `ca` as its fixed root, of the trust domain `acme.com`,
/// mapping `spiffe://acme.com/ns/application/{name}` to the workload `{name}` of `application`.
pub(crate) fn spiffe_source(tenant: Tenant, name: &str, ca: &Ca) -> IdentitySource {
    IdentitySource {
        tenant,
        r#type: crate::identity_sources::test_type(tenant),
        name: name.to_owned(),
        kind: crate::identity_sources::SPIFFE.to_owned(),
        state: SourceState::Active,
        settings: settings(serde_json::json!({
            "trust_domain": "acme.com",
            "anchor": { "pem": ca.pem() },
            "map": [{
                "spiffe": "spiffe://acme.com/ns/application/{name}",
                "permguard": format!("{POOL}/workload/{{name}}"),
            }],
        })),
        material: None,
    }
}

/// The name the bench gives the identity of `key`: a tenant's workload's the last segment of its
/// identifier, any other's every segment after the partition.
pub(crate) fn name_of(key: &Subject) -> String {
    let text = key.to_string();
    let path: Vec<&str> = text
        .trim_end_matches('/')
        .splitn(5, '/')
        .nth(4)
        .unwrap_or("partition")
        .split('/')
        .collect();
    if key.reaches_workloads() && matches!(key, Subject::Exact(_)) {
        return path.last().copied().unwrap_or_default().to_owned();
    }
    let joined = path.join("-");
    joined[joined.len().saturating_sub(63)..]
        .trim_start_matches('-')
        .to_owned()
}

/// The identity of `key` the bench seeds, its assignments `(destination, written)` each, every
/// written one `<permission>@<selector>`, one permission each, admitting the platform's `acme-ca`,
/// an exact one's subject its own identifier, as the CA writes it.
pub(crate) fn identity(key: &str, assignments: &[(&str, &[&str])]) -> Identity {
    identity_admitting(key, "acme-ca", assignments)
}

/// [`identity`], admitting the platform's `source`.
pub(crate) fn identity_admitting(
    key: &str,
    source: &str,
    assignments: &[(&str, &[&str])],
) -> Identity {
    let identifier = Subject::parse(key).expect("a key");
    let tenant = identities::owner_of(&identifier);
    let mut at = 0;
    let assignments = assignments
        .iter()
        .flat_map(|(resource, written)| {
            written.iter().map(move |text| {
                let (permission, selector) = text.split_once('@').expect("an assignment");
                (*resource, permission.to_owned(), selector.to_owned())
            })
        })
        .map(|(resource, permission, selector)| {
            at += 1;
            Assignment {
                id: format!("0198f2b1-0000-7000-8000-{at:012}"),
                resource: Subject::parse(resource).expect("a destination"),
                permission,
                selector,
            }
        })
        .collect();
    Identity {
        tenant,
        name: name_of(&identifier),
        r#type: identities::test_type(&identifier),
        subject: match &identifier {
            Subject::Exact(exact) => Some(exact.to_string()),
            Subject::Prefix(_) => None,
        },
        sources: vec![SourceRef {
            tenant: Tenant::Platform,
            name: source.to_owned(),
        }],
        identifier,
        state: IdentityState::Active,
        description: String::new(),
        assignments,
        created_at: 1,
        updated_at: 1,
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

    /// Runs `during` while a change that writes nothing holds the turn: no token is issued until it
    /// answers.
    fn beside_a_change<T>(&self, during: impl FnOnce() -> T) -> T {
        match self.authority.issuing() {
            held @ Issuing::Volume(_) => {
                let _turn = held.exclusive();
                during()
            }
            Issuing::Database(database, _) => {
                let during = std::cell::Cell::new(Some(during));
                database
                    .transaction_in_turn(crate::issuing::CHANGE, |_| {
                        let during = during.take().expect("a change is made once");
                        Ok::<_, permguard_postgres::Failure<()>>(during())
                    })
                    .expect("the turn is given")
                    .expect("nothing is refused")
            }
        }
    }

    /// Seeds `identity` in the identities, as bootstrap does: an identity of its identifier held
    /// already keeps its name and its sources, and takes its assignments.
    fn seed(&self, identity: Identity) {
        let held = self
            .identities
            .all()
            .expect("read")
            .into_iter()
            .find(|held| held.identifier == identity.identifier);
        let written = match held {
            Some(held) => Identity {
                assignments: identity.assignments,
                ..held
            },
            None => identity,
        };
        self.identities
            .change(
                None,
                IdentitiesChange {
                    written: vec![written],
                    removed: Vec::new(),
                },
                "bench",
                now(),
            )
            .expect("seeded");
    }

    /// The platform's root, a person of `administration` proved by `acme-ca` holding
    /// `platform-admin` toward every Plane and Host of the partition, as a caller with
    /// `identities.read`, `identities.write` and `permissions.read` on `plane/authority`, its
    /// identity seeded: whatever it gives.
    fn administrator(&self) -> Actor {
        let root = root();
        let subject = root.identifier.to_string();
        if self
            .identities
            .get(&root.reference())
            .expect("read")
            .is_none()
        {
            self.seed(root);
        }
        bearer(
            &subject,
            &[(
                &[
                    permguard_core::authz::operations::IDENTITIES_READ,
                    permguard_core::authz::operations::IDENTITIES_WRITE,
                    permguard_core::authz::operations::PERMISSIONS_READ,
                ],
                "plane/authority",
            )],
        )
    }

    /// Writes `source` in the state, as bootstrap does.
    fn trust(&self, source: &IdentitySource) {
        self.authority
            .identity_sources()
            .change(
                None,
                IdentitySourcesChange {
                    written: vec![source.clone()],
                    removed: Vec::new(),
                },
                "bench",
                now(),
            )
            .expect("written");
    }

    /// A token request with a credential `ca` signed for `uri`, toward `resource`.
    fn certified(ca: &Ca, uri: &str, resource: Option<&str>) -> TokenRequest {
        let (certificate, _) = ca.issue(uri);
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

    /// Writes the identity of every Host of the deployment, which `sources` of `platform` prove: a
    /// Host reads each of them in the published document.
    fn admits_hosts(&self, sources: &[&str]) {
        let mut hosts = administrator(
            "permguard://acme.com/global/eu-west-1/platform/host/",
            sources,
        );
        hosts.name = "hosts".to_owned();
        hosts.subject = None;
        hosts.assignments.clear();
        self.authority
            .identities()
            .change(
                None,
                crate::ports::IdentitiesChange {
                    written: vec![hosts],
                    removed: Vec::new(),
                },
                "bench",
                now(),
            )
            .expect("the hosts' identity");
    }

    fn issue(&self, request: &TokenRequest) -> Result<serde_json::Value, TokenRefusal> {
        self.authority
            .issue_token(request, "192.0.2.1")
            .map(|issued| claims(&issued.answer.access_token))
    }
}

fn claims(token: &str) -> serde_json::Value {
    permguard_host_core::token::claims_of(token).expect("the claims read")
}

pub(crate) fn operator() -> Actor {
    Actor::Authenticated(ActorContext::new(
        Principal::bootstrap(&"ab".repeat(32)).expect("a principal"),
        Authentication::Certificate,
        None,
    ))
}

/// A caller whose token holds `details`, as a Plane verified it: of a `sub` in a pool, its
/// `permguard_tenant` the tenant its identifier names, of the type its test identity carries.
pub(crate) fn bearer(subject: &str, details: &[(&[&str], &str)]) -> Actor {
    let tenant = Subject::parse(subject)
        .ok()
        .filter(Subject::in_pool)
        .and_then(|key| {
            Some(permguard_core::authz::TenantClaim {
                id: key.tenant()?,
                r#type: identities::test_type(&key)?,
            })
        });
    Actor::Authenticated(ActorContext::of_token(
        Principal::of_subject("https://authority.example:8443", subject).expect("a principal"),
        TokenGrant {
            tenant,
            expires_at: u64::MAX,
            degraded: false,
            audience: AP.to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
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

/// The platform's root: `…/tenants/platform/identity/root`, a person proved by the
/// platform's `acme-ca`, `platform-admin` on every selector of the Plane or Host a token is for,
/// toward every Plane and Host of the partition.
pub(crate) fn root() -> Identity {
    let selectors = [
        "host",
        "plane/authority",
        "plane/control/*",
        "plane/data/*",
        "plane/audit/*",
        "plane/inventory/*",
    ];
    let written: Vec<String> = selectors
        .iter()
        .map(|selector| format!("platform-admin@{selector}"))
        .collect();
    let written: Vec<&str> = written.iter().map(String::as_str).collect();
    Identity {
        name: "root".to_owned(),
        ..identity(
            &format!("{POOL}/identity/root"),
            &[("permguard://acme.com/global/", &written)],
        )
    }
}

fn change(at: usize) -> ChangeIdentity {
    ChangeIdentity {
        idempotency: permguard_core::idempotency::Idempotency::keyed(format!("bench-{at}")),
        expected_revision: None,
        allow_widen: false,
    }
}

/// The tokens issued to `subject` that are neither expired nor ended.
fn valid_tokens(bench: &Bench, subject: &str) -> usize {
    bench
        .tokens
        .live_tokens(0)
        .expect("the tokens read")
        .iter()
        .filter(|token| token.subject.to_string() == subject && token.status == status::VALID)
        .count()
}

/// The billing workload's identity: `evaluator` on one zone, toward every Data Plane.
fn billing_entry() -> Identity {
    identity(
        BILLING,
        &[(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/",
            &[&format!(
                "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
            )],
        )],
    )
}

/// SEC-066 and D35: a tenant's workload, `…/tenants/platform/workload/billing`, proved by a
/// certificate: its identifier as `sub`, its tenant in `permguard_tenant`, the elements of the
/// destination asked and no permission, bound to its certificate, ten minutes as every workload's.
#[test]
fn sec_066_a_tenant_s_workload_gets_a_token_of_its_identifier_carrying_its_tenant() {
    let bench = bench("workload");
    bench.seed(billing_entry());
    let mut asked = Bench::certified(&bench.ca, BILLING, Some(DP));
    let issued = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued");
    let token = claims(&issued.answer.access_token);
    assert_eq!(token["sub"], BILLING);
    assert_eq!(token["aud"], DP);
    assert_eq!(token["client_id"], BILLING);
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "application"})
    );
    assert_eq!(
        token["permguard_identity_source"],
        serde_json::json!({"name": "acme-ca", "tenant": "platform", "method": "tls_client_auth"}),
        "the platform's source, no subject: the one it mapped is `sub`"
    );
    assert_eq!(
        token["authorization_details"],
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": format!("plane/data/tenant/platform/profile/native/zone/{ZONE}/*"),
            "actions": ["decision.evaluate"],
        }])
    );
    assert_eq!(token["scope"], "decision.evaluate");
    assert!(
        token["cnf"]["x5t#S256"].is_string(),
        "bound to its certificate: {token}"
    );
    assert!(token.get("permguard_scopes").is_none());
    assert_eq!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat"),
        600,
        "a workload's token lives ten minutes"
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
    // token reads only the workload's own identity (Identities and permissions, Its own identity).
    asked.resource = None;
    let own = bench
        .authority
        .issue_token(&asked, "192.0.2.1")
        .expect("the token that reads its own entry");
    assert_eq!(
        claims(&own.answer.access_token)["authorization_details"],
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": "plane/authority/tenant/platform",
            "actions": [permguard_core::authz::WHOAMI],
        }])
    );
}

/// A directory Enterprise composes, holding `platform` active and the tests' Account ID tenant
/// in `state`.
struct AccountIn(permguard_core::extension::TenantState);

impl permguard_core::extension::TenantDirectory for AccountIn {
    fn tenant(&self, tenant: Tenant) -> Option<permguard_core::extension::TenantEntry> {
        let mut entry =
            permguard_core::extension::TenantDirectory::tenant(&crate::TestTenants, tenant)?;
        if tenant == crate::test_account() {
            entry.state = self.0;
        }
        Some(entry)
    }
}

impl Bench {
    /// This bench reopened on a directory holding the tests' Account ID tenant active beside
    /// `platform`.
    pub(crate) fn with_account(self) -> Self {
        let mut bench = self.reopen(
            Authorization::permissive(),
            Extensions {
                directory: Arc::new(AccountIn(permguard_core::extension::TenantState::Active)),
                ..Extensions::community()
            },
        );
        bench.authority.read_platform(record_naming(INFRASTRUCTURE));
        bench
    }
}

/// SEC-066: a tenant suspended or being deleted stops its workload's tokens as it stops its
/// people's, `tenant_fenced`, while the platform's administrators keep theirs; active again,
/// both get one.
#[test]
fn sec_066_a_suspended_tenant_s_workload_gets_no_token_as_its_people_get_none() {
    use permguard_core::extension::TenantState;
    const BILLING: &str = "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/workload/billing";
    const LUCIA: &str = "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity/lucia";
    let mut bench = bench("workload-suspended");
    bench = bench.reopen(
        Authorization::permissive(),
        Extensions {
            directory: Arc::new(AccountIn(TenantState::Active)),
            ..Extensions::community()
        },
    );
    // The tenant's workload and person, each admitting the platform's `acme-ca`.
    bench.seed(identity(
        BILLING,
        &[(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/",
            &[&format!(
                "evaluator@plane/data/tenant/1048293746102938/profile/native/zone/{ZONE}/*"
            )],
        )],
    ));
    bench.seed(identity(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/1048293746102938/profile/native/*"],
        )],
    ));
    bench.seed(identity(MARIO, &[(CP, &["zone-manager@plane/control/*"])]));
    for state in [TenantState::Suspended, TenantState::Deleting] {
        bench = bench.reopen(
            Authorization::permissive(),
            Extensions {
                directory: Arc::new(AccountIn(state)),
                ..Extensions::community()
            },
        );
        for (who, toward) in [(BILLING, DP), (LUCIA, CP)] {
            let refused = bench.issue(&Bench::certified(&bench.ca, who, Some(toward)));
            assert!(
                matches!(refused, Err(TokenRefusal::TenantFenced)),
                "{state:?} {who}: {refused:?}"
            );
        }
        bench
            .issue(&Bench::certified(&bench.ca, MARIO, Some(CP)))
            .expect("the platform's administrators are not the tenant's");
    }
    let bench = bench.reopen(
        Authorization::permissive(),
        Extensions {
            directory: Arc::new(AccountIn(TenantState::Active)),
            ..Extensions::community()
        },
    );
    for (who, toward) in [(BILLING, DP), (LUCIA, CP)] {
        bench
            .issue(&Bench::certified(&bench.ca, who, Some(toward)))
            .expect("active again");
    }
}

/// The platform's root, a person proved by a certificate: `platform-admin` toward the Authority
/// Plane when it names none, toward the Plane it asks otherwise, no zone permission anywhere.
#[test]
fn an_administrator_gets_platform_admin_toward_the_plane_it_asks() {
    let bench = bench("admin");
    let root = root();
    let subject = root.identifier.to_string();
    bench.seed(root);
    let token = bench
        .issue(&Bench::certified(&bench.ca, &subject, None))
        .expect("issued");
    assert_eq!(token["aud"], AP);
    assert_eq!(
        token["authorization_details"][0]["selector"],
        "plane/authority"
    );
    let actions = token["authorization_details"][0]["actions"].to_string();
    assert!(actions.contains("identities.write") && actions.contains("identity-sources.write"));
    let token = bench
        .issue(&Bench::certified(&bench.ca, &subject, Some(CP)))
        .expect("issued");
    assert_eq!(token["aud"], CP);
    let actions = token["authorization_details"][0]["actions"].to_string();
    assert!(actions.contains("zones.write"), "{actions}");
    assert!(
        !actions.contains("catalog.write"),
        "no zone permission: {actions}"
    );
}

/// A workload's credential at `/token` (RFC 8705): its URI SAN its `sub`, ten minutes, bound to
/// its certificate, the source that proved it named by tenant and name, no tenant claim.
#[test]
fn a_workload_gets_a_token_bound_to_its_certificate() {
    let bench = bench("workload");
    bench.seed(identity(
        DP,
        &[(
            CP,
            &[&format!(
                "data-plane-member@plane/control/tenant/platform/profile/native/zone/{ZONE}/*"
            )],
        )],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    let token = bench.issue(&asked).expect("issued");
    assert_eq!(token["sub"], DP);
    assert_eq!(token["client_id"], DP);
    assert_eq!(token["aud"], CP);
    assert!(
        token.get("permguard_tenant").is_none(),
        "a workload's carries none"
    );
    assert_eq!(
        token["permguard_identity_source"],
        serde_json::json!({"name": "acme-ca", "tenant": "platform", "method": "tls_client_auth"}),
        "no subject: the one the source mapped is `sub`"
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
    assert_eq!(
        recorded.identity_source.as_deref(),
        Some("platform/acme-ca")
    );
    assert_eq!(
        recorded.anchor.as_deref(),
        Some(permguard_host_core::x509::sha256_hex(&bench.ca.der()).as_str())
    );
    assert!(recorded.key.is_some(), "the key's thumbprint is kept");
    // The URI SAN is not `client_id`: no token.
    let mut other = asked.clone();
    other.client_id =
        "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02".to_owned();
    assert!(matches!(
        bench.issue(&other),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// req5 P3: a certificate whose serial number is longer than RFC 5280 allows a CA to make it, 20
/// octets and DER's sign octet, gets no token, so no key a revocation lists names a serial longer
/// than a page of revocations is bounded by; one of 20 octets with its sign octet gets one.
#[test]
fn a_certificate_whose_serial_is_longer_than_rfc_5280_allows_gets_no_token() {
    let bench = bench("serial");
    bench.seed(identity(
        DP,
        &[(
            CP,
            &[&format!(
                "data-plane-member@plane/control/tenant/platform/profile/native/zone/{ZONE}/*"
            )],
        )],
    ));
    let asked = |serial: &[u8]| {
        let (certificate, _) = bench.ca.issue_serial(DP, serial);
        TokenRequest {
            grant_type: CLIENT_CREDENTIALS.to_owned(),
            client_id: DP.to_owned(),
            resource: Some(CP.to_owned()),
            chain: vec![certificate],
            ..TokenRequest::default()
        }
    };
    // Twenty octets, the first with its high bit set: DER writes a sign octet before them.
    let token = bench.issue(&asked(&[0xff; 20])).expect("issued");
    assert_eq!(token["sub"], DP);
    let recorded = bench.tokens.live_tokens(0).expect("read");
    let serial = recorded
        .first()
        .and_then(|token| token.serial.clone())
        .expect("the serial is kept");
    assert_eq!(serial, format!("00{}", "ff".repeat(20)));
    assert_eq!(
        serial.len(),
        permguard_authority_contract::revocations::SERIAL_LONGEST
    );
    // Twenty-one octets and the sign octet: refused.
    assert!(matches!(
        bench.issue(&asked(&[0xff; 21])),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// `req1-iam-community.md` Register the CA as an Identity Source (States, Checked at `/token`): a
/// certificate is proved by an `active` source of its kind whose anchor it chains to; a disabled
/// source proves nothing and no other source stands in for it; a tenant's workload, an automated
/// operator among them, proved by its certificate, only while its tenant holds it.
#[test]
fn a_certificate_is_proved_by_an_active_source_and_a_workload_only_while_it_is_held() {
    let bench = bench("source-states");
    let payments_ca = Ca::new("payments CA", None);
    let payments = "permguard://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01";
    bench.trust(&x509_source(Tenant::Platform, "payments-ca", &payments_ca));
    let mut data_planes = identity(
        "permguard://acme.com/global/eu-west-1/platform/data-plane/",
        &[(
            "permguard://acme.com/global/eu-west-1/platform/control-plane/",
            &["data-plane-member@plane/control/*"],
        )],
    );
    data_planes.sources.push(SourceRef {
        tenant: Tenant::Platform,
        name: "payments-ca".to_owned(),
    });
    bench.seed(data_planes);
    let asked = |ca: &Ca, uri: &str| Bench::certified(ca, uri, Some(CP));
    let token = bench
        .issue(&asked(&payments_ca, payments))
        .expect("proved by the source whose anchor it chains to");
    assert_eq!(token["permguard_identity_source"]["name"], "payments-ca");
    bench
        .issue(&asked(&bench.ca, DP))
        .expect("the other source proves its own certificates");
    let mut disabled = x509_source(Tenant::Platform, "payments-ca", &payments_ca);
    disabled.state = SourceState::Disabled;
    bench.trust(&disabled);
    assert!(
        matches!(
            bench.issue(&asked(&payments_ca, payments)),
            Err(TokenRefusal::InvalidClient)
        ),
        "a disabled source proves nothing, and no other stands in for it"
    );
    assert!(
        matches!(
            bench.issue(&Bench::certified(&bench.ca, BILLING, None)),
            Err(TokenRefusal::InvalidClient)
        ),
        "no certificate proves a workload its tenant does not hold"
    );
    bench.seed(identity(
        BILLING,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/platform/profile/native/*"],
        )],
    ));
    let token = bench
        .issue(&Bench::certified(&bench.ca, BILLING, Some(CP)))
        .expect("a workload its tenant holds, by its certificate");
    assert_eq!(token["sub"], BILLING);
    // An automated operator is a tenant's workload of a certificate source: its certificate
    // proves it (D-280, D-284).
    let reclaim = BILLING.replace("/billing", "/reclaim");
    let mut operator = identity(
        &reclaim,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/platform/profile/native/*"],
        )],
    );
    operator.sources = vec![SourceRef {
        tenant: Tenant::Platform,
        name: "acme-ca".to_owned(),
    }];
    operator.subject = Some(reclaim.clone());
    bench.seed(operator);
    let token = bench
        .issue(&Bench::certified(&bench.ca, &reclaim, Some(CP)))
        .expect("an automated operator, by its certificate");
    assert_eq!(token["sub"], reclaim);
    assert_eq!(
        token["permguard_identity_source"]["method"], "tls_client_auth",
        "{token}"
    );
}

/// SEC-032, `req1-iam-community.md` Register the CA as an Identity Source (Checked at `/token`):
/// the credential is verified again in the token's transaction, against the sources in force
/// there: an anchor taken out, or a CRL still to read, refuses it, whatever connection carried it.
#[test]
fn sec_032_no_token_on_a_credential_the_sources_in_force_refuse() {
    let bench = bench("sec-032");
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/data-plane/",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    bench.issue(&asked).expect("issued under acme-ca");
    let rotated = Ca::new("acme CA, next", None);
    bench.trust(&x509_source(Tenant::Platform, "acme-ca", &rotated));
    assert!(
        matches!(bench.issue(&asked), Err(TokenRefusal::InvalidClient)),
        "an anchor taken out proves nothing"
    );
    // A CRL to fetch that no fetcher has read: nothing under it.
    let mut fetched = x509_source(Tenant::Platform, "acme-ca", &bench.ca);
    fetched.settings.insert(
        "crl".to_owned(),
        serde_json::json!([{ "url": "https://pki.acme.com/acme-ca.crl" }]),
    );
    bench.trust(&fetched);
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// A body of the source `name` of `platform`, of type `application`, of `kind`, with
/// `settings`.
fn app_body(name: &str, kind: &str, settings: serde_json::Value) -> management::IdentitySource {
    management::IdentitySource {
        r#type: Some("application".to_owned()),
        ..source_body(name, kind, settings)
    }
}

/// A body of the source `name` of a tenant named by an Account ID, which has no type, of `kind`,
/// with `settings`.
fn account_body(name: &str, kind: &str, settings: serde_json::Value) -> management::IdentitySource {
    management::IdentitySource {
        r#type: None,
        ..source_body(name, kind, settings)
    }
}

/// A body of the source `name` of `platform`, of type `administration`, of `kind`, with
/// `settings`.
pub(crate) fn source_body(
    name: &str,
    kind: &str,
    settings: serde_json::Value,
) -> management::IdentitySource {
    management::IdentitySource {
        name: name.to_owned(),
        kind: kind.to_owned(),
        r#type: Some("administration".to_owned()),
        state: None,
        settings: self::settings(settings),
    }
}

/// A write of `body`.
fn write(body: management::IdentitySource) -> WriteIdentitySource {
    WriteIdentitySource {
        identity_source: body,
        expected_revision: None,
        plan: None,
        idempotency: permguard_core::idempotency::Idempotency::none(),
    }
}

/// WP-16 security, finding 8; `req1-iam-community.md` The infrastructure's sources (The trust
/// root): `anchor`, the trust root's source, holds the CA certificates of `platform.anchor` and no
/// other, so no other CA proves the Platform or the Authority Plane.
#[test]
fn the_trust_root_s_source_holds_platform_anchor_alone() {
    let bench = bench("anchor-is-platform-anchor");
    let anchor = |pem: String| {
        write(source_body(
            crate::identity_sources::ANCHOR,
            "x509",
            serde_json::json!({ "anchor": { "pem": pem } }),
        ))
    };
    let refused = bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            anchor(Ca::new("another CA", None).pem()),
        )
        .expect_err("another CA");
    assert!(
        format!("{refused:?}").contains(codes::iam::INFRASTRUCTURE_MISMATCH)
            && format!("{refused:?}").contains("other CA certificates than `platform.anchor`"),
        "{refused:?}"
    );
    // The CA of `platform.anchor` passes; here it is `acme-ca`'s too, one CA one source.
    let held = bench
        .authority
        .create_identity_source(&operator(), "platform", anchor(bench.ca.pem()))
        .expect_err("the CA of platform.anchor, which acme-ca holds already");
    let Refusal::Api(error) = held else {
        panic!("a conflict, not {held:?}");
    };
    assert_eq!(error.code(), codes::common::CONFLICT);
    assert_eq!(
        error.message(),
        "`anchor`: the source `acme-ca` of its tenant already holds its `anchor`: a CA \
         certificate, a trust domain and an issuer with its audience each belong to one source of \
         one tenant"
    );
}

/// WP-16 security, finding 1: a tenant holds at most [`MAX_SOURCES_PER_TENANT`] sources, so no
/// tenant fills the Authority Plane's sources; the one past it is refused when it is written.
///
/// [`MAX_SOURCES_PER_TENANT`]: crate::identity_sources::settings::MAX_SOURCES_PER_TENANT
#[test]
fn a_tenant_holds_a_bounded_number_of_sources() {
    use crate::identity_sources::settings::MAX_SOURCES_PER_TENANT;
    let bench = bench("sources-per-tenant").with_account();
    let create = |at: usize| {
        let ca = Ca::new(&format!("corporate CA {at}"), None);
        bench.authority.create_identity_source(
            &operator(),
            "1048293746102938",
            write(account_body(
                &format!("corporate-{at}"),
                "x509",
                serde_json::json!({ "anchor": { "pem": ca.pem() } }),
            )),
        )
    };
    for at in 0..MAX_SOURCES_PER_TENANT {
        create(at).expect("within the bound");
    }
    let refused = create(MAX_SOURCES_PER_TENANT).expect_err("past the bound");
    assert!(
        format!("{refused:?}").contains(codes::common::INVALID_ARGUMENT)
            && format!("{refused:?}").contains("past 64"),
        "{refused:?}"
    );
}

/// WP-16 security, finding 1: a change that would take the published document past what a Host
/// reads is refused when it is written, never the publication after it commits, which keeps
/// serving the document before it.
#[test]
fn a_change_that_would_publish_past_the_document_s_limit_is_refused_at_write() {
    let bench = bench("published-bound");
    bench.admits_hosts(&["acme-ca"]);
    let before = bench
        .authority
        .identity_sources_document()
        .expect("published");
    // Five CRLs of about 220 KB each: each within its bound, together past 1 MiB.
    let heavy = |name: &str, ca: &Ca| {
        let crl = serde_json::json!({ "pem": ca.crl_pem_listing(11_000) });
        write(source_body(
            name,
            "x509",
            serde_json::json!({ "anchor": { "pem": ca.pem() }, "crl": vec![crl; 5] }),
        ))
    };
    let refused = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "acme-ca",
            heavy("acme-ca", &bench.ca),
        )
        .expect_err("past the published document's limit");
    let refused = format!("{refused:?}");
    // It names the limit, what counts towards it, and what to do.
    for told in [
        "past what a Host reads",
        "1048576 bytes",
        "every source that an identity of Hosts or of Planes admits",
        "give the Hosts and the Planes a CA of their own",
    ] {
        assert!(refused.contains(told), "{told}: {refused}");
    }
    assert_eq!(
        bench
            .authority
            .identity_sources_document()
            .expect("still published"),
        before,
        "nothing moved"
    );

    // What the refusal says to do: the same CRLs on a CA no Host and no Plane proves itself with.
    let workloads = Ca::new("workloads CA", None);
    bench
        .authority
        .create_identity_source(&operator(), "platform", heavy("workloads", &workloads))
        .expect("no identity of a Host or a Plane admits it");
}

/// WP-16 merge, `req1-iam-community.md` Register the CA as an Identity Source (Audit), Restore and
/// clone: a source holding a CRL near [`MAX_CRL_BYTES`](crate::identity_sources::settings::MAX_CRL_BYTES)
/// is written and recorded, its record naming the CRL by the SHA-256 of its DER, never its bytes,
/// so it fits a record of the trail; a replay takes the bytes back from the source the restored
/// state holds, and without them writes the source `disabled`, never one with a CRL it lacks.
#[test]
fn a_source_holding_a_crl_near_its_bound_is_written_and_recorded() {
    use crate::identity_sources::settings::MAX_CRL_BYTES;
    use permguard_host_core::x509;

    let bench = bench("crl-near-its-bound");
    let crl = bench.ca.crl_pem_listing(12_400);
    let der = x509::pem_crl(&crl).expect("a CRL");
    assert!(
        der.len() > 240 * 1024 && der.len() <= MAX_CRL_BYTES,
        "{} bytes",
        der.len()
    );
    bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "acme-ca",
            write(source_body(
                "acme-ca",
                "x509",
                serde_json::json!({ "anchor": { "pem": bench.ca.pem() }, "crl": [{ "pem": crl }] }),
            )),
        )
        .expect("written");
    let reference = SourceRef {
        tenant: Tenant::Platform,
        name: "acme-ca".to_owned(),
    };
    let held = bench
        .authority
        .identity_sources()
        .get(&reference)
        .expect("read")
        .expect("held");
    assert_eq!(
        held.settings["crl"][0]["pem"],
        crate::identity_sources::settings::crl_pem(&der),
        "held whole, written again from its DER"
    );

    let records = bench.recorded(
        "plane/authority",
        crate::identity_sources::actions::RECORDED,
    );
    let record = records.last().expect("the change is recorded");
    let after = permguard_host::restore::reconcile::replay_bytes(record);
    let text = String::from_utf8_lossy(&after);
    assert!(
        text.contains(&format!("crl-sha256:{}", x509::sha256_hex(&der))),
        "the CRL by its digest: {}",
        &text[..text.len().min(512)]
    );
    assert!(after.len() < 64 * 1024, "the record holds no CRL's bytes");

    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    let crate::security::Mutation::IdentitySource(recorded) = registry
        .decode(crate::security::IDENTITY_SOURCES, 1, &after)
        .expect("replayed")
    else {
        panic!("an Identity Source");
    };
    assert_eq!(
        crate::identity_sources::rebuilt(recorded.clone(), Some(&held)).expect("rebuilt"),
        (held.clone(), 0),
        "the CRL taken back from the restored state"
    );
    let (lacking, lost) = crate::identity_sources::rebuilt(recorded, None).expect("rebuilt");
    assert_eq!(lost, 1);
    assert_eq!(lacking.state, SourceState::Disabled);
    assert_eq!(lacking.settings["crl"], serde_json::json!([]));
    assert_eq!(lacking.settings["anchor"], held.settings["anchor"]);
}

/// SEC-046 and `req1-iam-community.md` Register the CA as an Identity Source (What a tenant's
/// source proves, Who): a manager of type `application` manages only `platform`'s sources of that
/// type, each inside its tenant: a rule that maps outside it is refused
/// `identity_source_forbidden`, a certificate its source maps outside it proves nothing; it never
/// reads, changes or retires a source of type `administration`, which it is answered does not
/// exist.
#[test]
fn sec_046_a_tenant_manages_only_its_own_sources_inside_its_tenant() {
    let bench = bench_with(
        "sec-046-sources",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let tenant_admin = bearer(
        LUCIA,
        &[(
            &["identity-sources.read", "identity-sources.write"],
            "plane/authority/tenant/platform",
        )],
    );
    let corporate = Ca::new("corporate CA", None);
    let anchor = serde_json::json!({ "pem": corporate.pem() });
    bench
        .authority
        .create_identity_source(
            &tenant_admin,
            "platform",
            write(app_body(
                "corporate-ca",
                "x509",
                serde_json::json!({ "anchor": anchor }),
            )),
        )
        .expect("its own, mapping no rule");
    for outside in [
        "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}",
        "permguard://acme.com/global/eu-west-1/platform/host/{name}",
        "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity/{name}",
        "permguard://acme.com/global/eu-west-1/{name}/identity-pool/default/identity/x",
    ] {
        let refused = bench
            .authority
            .create_identity_source(
                &tenant_admin,
                "platform",
                write(app_body(
                    "corporate-pki",
                    "x509",
                    serde_json::json!({
                        "anchor": { "pem": Ca::new("pki", None).pem() },
                        "map": [{ "dns": "{name}.corp.acme.internal", "permguard": outside }],
                    }),
                )),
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
    // A source of type `administration` is none it may name: answered as one that does not exist.
    for unseen in [
        bench
            .authority
            .get_identity_source(&tenant_admin, "platform", "acme-ca")
            .map(|_| ()),
        bench
            .authority
            .set_identity_source_state(
                &tenant_admin,
                "platform",
                "acme-ca",
                false,
                IdentitySourceAction::default(),
            )
            .map(|_| ()),
        bench
            .authority
            .retire_identity_source(
                &tenant_admin,
                "platform",
                "acme-ca",
                IdentitySourceAction::default(),
            )
            .map(|_| ()),
    ] {
        assert!(
            matches!(&unseen, Err(Refusal::Api(error)) if error.code() == codes::common::NOT_FOUND),
            "{unseen:?}"
        );
    }
    for refused in [
        bench
            .authority
            .list_identity_sources(&tenant_admin, None, None, None, None)
            .map(|_| ()),
        bench
            .authority
            .export_identity_sources(&tenant_admin, "platform", Some("administration"))
            .map(|_| ()),
        bench
            .authority
            .create_identity_source(
                &tenant_admin,
                "platform",
                write(source_body(
                    "an-administrator-s",
                    "x509",
                    serde_json::json!({ "anchor": anchor }),
                )),
            )
            .map(|_| ()),
    ] {
        assert!(matches!(refused, Err(Refusal::Denied(_))), "{refused:?}");
    }
    let listed = bench
        .authority
        .list_identity_sources(&tenant_admin, Some("platform"), None, None, None)
        .expect("its own type's");
    let names: Vec<&str> = listed
        .identity_sources
        .iter()
        .map(|source| source.identity_source.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["corporate-ca"],
        "no source is built in for a tenant"
    );
    assert!(
        listed
            .identity_sources
            .iter()
            .all(|source| source.tenant == "platform")
    );
    // A person of the tenant, proved by its own source; a Data Plane its source maps outside the
    // tenant, never.
    bench.seed(Identity {
        sources: vec![SourceRef {
            tenant: Tenant::Platform,
            name: "corporate-ca".to_owned(),
        }],
        ..identity(
            LUCIA,
            &[(
                CP,
                &["ledger-reader@plane/control/tenant/platform/profile/native/*"],
            )],
        )
    });
    let token = bench
        .issue(&Bench::certified(&corporate, LUCIA, Some(CP)))
        .expect("issued");
    assert_eq!(
        token["permguard_identity_source"],
        serde_json::json!({"name": "corporate-ca", "tenant": "platform", "method": "tls_client_auth"})
    );
    assert_eq!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat"),
        3_600,
        "a person's token: an hour"
    );
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/data-plane/",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    assert!(matches!(
        bench.issue(&Bench::certified(&corporate, DP, Some(CP))),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// WP-20 final security review 2, `req1-iam-community.md` One CA, one source: the terms of
/// `platform`'s sources of type `administration` take precedence. A manager of type `application`
/// that registers a CA first makes a source of type `administration` of it refused `conflict`, the
/// refusal naming the source of type `application` to a platform administrator who may read it and
/// to no other; the platform administrator disables it, never the write of type `administration`,
/// and then writes the CA; the manager of type `application` may not enable its source again.
#[test]
fn administration_s_terms_take_precedence_over_what_a_tenant_registered_first() {
    let bench = bench_with(
        "precedence",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let tenant_admin = bearer(
        LUCIA,
        &[(
            &["identity-sources.read", "identity-sources.write"],
            "plane/authority/tenant/platform",
        )],
    );
    let writer = bearer(MARIO, &[(&["identity-sources.write"], "plane/authority")]);
    let platform_admin = bearer(
        MARIO,
        &[(
            &["identity-sources.read", "identity-sources.write"],
            "plane/authority",
        )],
    );
    let rotated = Ca::new("corp root, next", None);
    let anchor = serde_json::json!({ "anchor": { "pem": rotated.pem() } });
    bench
        .authority
        .create_identity_source(
            &tenant_admin,
            "platform",
            write(app_body("corp-next", "x509", anchor.clone())),
        )
        .expect("first");
    let refused = |actor: &Actor| match bench.authority.create_identity_source(
        actor,
        "platform",
        write(source_body("corp-pki-next", "x509", anchor.clone())),
    ) {
        Err(Refusal::Api(error)) => {
            assert_eq!(error.code(), codes::common::CONFLICT);
            error.message().to_owned()
        }
        other => panic!("a conflict, not {other:?}"),
    };
    assert_eq!(
        refused(&platform_admin),
        "`corp-pki-next`: the source `corp-next` of its tenant, of type `application`, already \
         holds its `anchor`: a CA certificate, a trust domain and an issuer with its audience each \
         belong to one source of one tenant"
    );
    assert_eq!(
        refused(&writer),
        "`corp-pki-next`: another source already holds its `anchor`: a CA certificate, a trust \
         domain and an issuer with its audience each belong to one source of one tenant"
    );
    let held = |tenant: &str, name: &str| {
        bench
            .authority
            .get_identity_source(&platform_admin, tenant, name)
            .expect("held")
            .identity_source
            .state
    };
    assert_eq!(
        held("platform", "corp-next").as_deref(),
        Some("active"),
        "never changed by administration's write"
    );
    bench
        .authority
        .set_identity_source_state(
            &platform_admin,
            "platform",
            "corp-next",
            false,
            IdentitySourceAction::default(),
        )
        .expect("disabled by the platform administrator");
    bench
        .authority
        .create_identity_source(
            &platform_admin,
            "platform",
            write(source_body("corp-pki-next", "x509", anchor)),
        )
        .expect("administration's, once the tenant's is disabled");
    let enabled = bench
        .authority
        .set_identity_source_state(
            &tenant_admin,
            "platform",
            "corp-next",
            true,
            IdentitySourceAction::default(),
        )
        .expect_err("administration's holds it");
    let Refusal::Api(error) = enabled else {
        panic!("a conflict, not {enabled:?}");
    };
    assert_eq!(error.code(), codes::common::CONFLICT);
    assert_eq!(
        error.message(),
        "`corp-next`: another source already holds its `anchor`: a CA certificate, a trust domain \
         and an issuer with its audience each belong to one source of one tenant"
    );
    assert_eq!(held("platform", "corp-next").as_deref(), Some("disabled"));
}

/// SEC-046: an element outside the caller's tenant refuses the token, never narrows it, and the
/// tenant directory holds the tenant or the token is refused `tenant_unknown`.
#[test]
fn sec_046_an_element_outside_the_tenant_refuses_the_token() {
    let bench = bench("sec-046");
    bench.seed(identity(
        LUCIA,
        &[(
            CP,
            &[
                "ledger-reader@plane/control/tenant/platform/profile/native/*",
                "zone-manager@plane/control/*",
            ],
        )],
    ));
    let refused = bench.issue(&Bench::certified(&bench.ca, LUCIA, Some(CP)));
    assert!(
        matches!(refused, Err(TokenRefusal::TenantForbidden(_))),
        "{refused:?}"
    );
    bench.seed(identity(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/2048293746102938/profile/native/*"],
        )],
    ));
    let refused = bench.issue(&Bench::certified(&bench.ca, LUCIA, Some(CP)));
    assert!(
        matches!(refused, Err(TokenRefusal::TenantForbidden(_))),
        "another tenant: {refused:?}"
    );
    bench.seed(identity(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/platform/profile/native/*"],
        )],
    ));
    let token = bench
        .issue(&Bench::certified(&bench.ca, LUCIA, Some(CP)))
        .expect("inside");
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "application"})
    );
    // The administration's people reach every tenant.
    bench.seed(identity(MARIO, &[(CP, &["zone-manager@plane/control/*"])]));
    let token = bench
        .issue(&Bench::certified(&bench.ca, MARIO, Some(CP)))
        .expect("platform");
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "administration"})
    );
    // A tenant the directory does not hold: a credential no identity admits learns nothing of
    // it, `invalid_client` as any other (WP-16 security, finding 6); one an identity admits is
    // told its tenant is unknown.
    let stranger =
        "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity/x";
    assert!(matches!(
        bench.issue(&Bench::certified(&bench.ca, stranger, Some(CP))),
        Err(TokenRefusal::InvalidClient)
    ));
    bench.seed(identity(
        stranger,
        &[(CP, &["zone-manager@plane/control/*"])],
    ));
    assert!(matches!(
        bench.issue(&Bench::certified(&bench.ca, stranger, Some(CP))),
        Err(TokenRefusal::TenantUnknown(_))
    ));
    // A tenant's application takes its permissions only from an identity of its tenant's pool,
    // never from a key above it, which no write leaves.
    let invoices =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices";
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/",
        &[(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/",
            &["evaluator@plane/data/*"],
        )],
    ));
    assert!(matches!(
        bench.issue(&Bench::certified(&bench.ca, invoices, Some(DP))),
        Err(TokenRefusal::TenantForbidden(_))
    ));
}

/// SEC-047: no token toward an Audit or Inventory Plane the platform record does not name; the
/// Authority Plane has followed none yet, so none at all.
#[test]
fn sec_047_no_token_toward_a_shared_plane_without_the_platform_record() {
    let bench = bench("sec-047");
    let audit = "permguard://acme.com/global/eu-west-1/platform/audit-plane/default";
    bench.seed(identity(DP, &[(audit, &["audit-member@plane/audit/*"])]));
    assert!(matches!(
        bench.issue(&Bench::certified(&bench.ca, DP, Some(audit))),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    assert!(matches!(
        bench.issue(&Bench::certified(
            &bench.ca,
            DP,
            Some("permguard://pluto.com/global/eu-west-1/platform/control-plane/x")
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

    let mut bench = bench("sec-047-succession");
    let planes = "permguard://acme.com/global/eu-west-1/platform";
    // The record the Host holds is the one the Authority Plane follows.
    let held = Arc::new(permguard_host::platform::HeldPlatform::in_memory(
        identifier(&format!("{planes}/platform-plane")),
    ));
    bench.authority.read_platform(Arc::clone(&held));
    let audit = format!("{planes}/audit-plane/default");
    let successor = format!("{planes}/audit-plane/2027");
    let shipping: &[&str] = &["audit-member@plane/audit/*"];
    bench.seed(identity(DP, &[(&audit, shipping), (&successor, shipping)]));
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
            INFRASTRUCTURE
                .iter()
                .map(
                    |(name, kind)| permguard_core::platform::InfrastructureSource {
                        name: (*name).to_owned(),
                        kind: *kind,
                    },
                )
                .collect(),
            AuthorityPlane {
                identifier: id(AP),
                url: "https://authority.example:8443".to_owned(),
                issuer: "https://authority.example:8443".to_owned(),
            },
            shared(active, history),
            shared(&format!("{planes}/inventory-plane/default"), &[]),
        )
        .expect("a record")
    };
    let toward = |plane: &str| bench.issue(&Bench::certified(&bench.ca, DP, Some(plane)));
    let successions = || {
        bench.recorded(
            "plane/authority",
            crate::authority::actions::SUCCESSION_RECORDED,
        )
    };

    let first = record(&audit, &[]);
    held.offer(first.clone());
    bench
        .authority
        .follow_platform(&first, true)
        .expect("the first record");
    toward(&audit).expect("the active Audit Plane, no barrier at the first record");
    assert_eq!(successions().len(), 2, "its Audit and its Inventory Plane");

    let second = record(&successor, &[&audit]);
    held.offer(second.clone());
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
    let planes = "permguard://acme.com/global/eu-west-1/platform";
    let audit = format!("{planes}/audit-plane/default");
    let shared = |active: &str| SharedPlane {
        identifier: identifier(active),
        peer: "https://peer.acme.internal:5445".to_owned(),
        url: "https://audit.acme.com".to_owned(),
        history: Vec::new(),
    };
    let record = permguard_host::platform::document::sealed(
        identifier(&format!("{planes}/platform-plane")),
        permguard_core::platform::development_infrastructure(),
        AuthorityPlane {
            identifier: identifier(AP),
            url: "https://authority.example:8443".to_owned(),
            issuer: "https://authority.example:8443".to_owned(),
        },
        shared(&audit),
        shared(&format!("{planes}/inventory-plane/default")),
    )
    .expect("a record");
    bench
        .authority
        .follow_platform(&record, true)
        .expect("the first record");
    let life = |token: &serde_json::Value| {
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat")
    };
    bench.seed(identity(MARIO, &[(&audit, &["auditor@plane/audit/*"])]));
    let read = bench
        .issue(&Bench::certified(&bench.ca, MARIO, Some(&audit)))
        .expect("a read token");
    assert_eq!(life(&read), 3600, "a person's read token keeps its hour");
    bench.seed(identity(
        MARIO,
        &[(
            &audit,
            &["auditor@plane/audit/*", "audit.ship@plane/audit/*"],
        )],
    ));
    let write = bench
        .issue(&Bench::certified(&bench.ca, MARIO, Some(&audit)))
        .expect("a write token");
    assert_eq!(
        life(&write),
        600,
        "a write toward the Audit Plane: 10 minutes at most"
    );
}

/// ARCH-008 and SEC-048: no token carries a permission; its elements are native selectors, and a
/// request asking another profile is refused `invalid_authorization_details`.
#[test]
fn arch_008_and_sec_048_no_permission_travels_and_elements_are_native() {
    let bench = bench("arch-008");
    bench.seed(identity(
        DP,
        &[(
            CP,
            &[
                &format!(
                    "data-plane-member@plane/control/tenant/platform/profile/native/zone/{ZONE}/*"
                ),
                &format!(
                    "data-plane-member@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                ),
            ],
        )],
    ));
    let token = bench
        .issue(&Bench::certified(&bench.ca, DP, Some(CP)))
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
            "no permission: {element}"
        );
        assert!(
            element["selector"]
                .as_str()
                .expect("text")
                .contains("/profile/native/")
        );
    }
    let mut asked = Bench::certified(&bench.ca, DP, Some(CP));
    asked.authorization_details = Some(
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": format!("plane/control/tenant/platform/profile/iam/zone/{ZONE}/*"),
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
            "selector": format!("plane/control/tenant/platform/profile/native/zone/{ZONE}/*"),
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

/// ARCH-005 and SEC-011, `req1-iam-community.md` Register the CA as an Identity Source (States,
/// Revocation): a source changes through the API and takes effect at once, with no file and no
/// restart; its tokens are revoked, and a restart over the same state gives nothing back.
#[test]
fn arch_005_and_sec_011_a_source_changes_at_runtime_and_stays_changed() {
    let bench = bench("arch-005");
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    bench
        .issue(&Bench::certified(&bench.ca, DP, Some(CP)))
        .expect("issued");
    assert_eq!(valid_tokens(&bench, DP), 1);
    let answer = bench
        .authority
        .set_identity_source_state(
            &operator(),
            "platform",
            "acme-ca",
            false,
            IdentitySourceAction::default(),
        )
        .expect("disabled");
    assert_eq!(answer.answer.tokens_revoked, 1, "its tokens revoked");
    assert_eq!(answer.answer.propagation, "bounded");
    assert!(answer.answer.bounded_at.is_some());
    assert_eq!(answer.identity_source.state.as_deref(), Some("disabled"));
    assert_eq!(valid_tokens(&bench, DP), 0);
    assert!(matches!(
        bench.issue(&Bench::certified(&bench.ca, DP, Some(CP))),
        Err(TokenRefusal::InvalidClient)
    ));
    let revision = bench.authority.identity_sources().revision().expect("read");
    // The state again, as a restart reads it: the source stays disabled.
    let dir = Dir::open(&bench.root.join("plane")).expect("the plane's directory");
    let (reopened, _) = FileTable::<IdentitySource>::of_tenants(
        &dir,
        crate::identity_sources::STORE,
        Options::default(),
    )
    .expect("reopened");
    let reopened = LocalSources::new(reopened);
    assert_eq!(reopened.revision().expect("read"), revision);
    assert_eq!(
        reopened
            .get(&crate::identity_sources::SourceRef {
                tenant: Tenant::Platform,
                name: "acme-ca".to_owned(),
            })
            .expect("read")
            .expect("held")
            .state,
        SourceState::Disabled
    );
    // Its record carries it whole, as `restore reconcile` replays it.
    let records = bench.recorded(
        "plane/authority",
        crate::identity_sources::actions::RECORDED,
    );
    assert!(!records.is_empty(), "the change is a security mutation");
}

/// An apply of `document`.
fn apply(document: IdentitySourcesDocument, prune: bool) -> ApplyIdentitySources {
    ApplyIdentitySources {
        document,
        prune,
        dry_run: false,
        idempotency: permguard_core::idempotency::Idempotency::none(),
        plan: None,
    }
}

/// SEC-013 for the sources, `req1-iam-community.md` Register the CA as an Identity Source
/// (Revision, Tenant's scope): their revision only rises, and an apply exported at an older
/// revision of its tenant is refused; export writes every source of the tenant; export and apply
/// round trip; a file of another tenant is never applied, nor a source of a kind not served.
#[test]
fn sec_013_sources_never_go_back_to_an_older_revision() {
    let bench = bench("sec-013");
    let exported = bench
        .authority
        .export_identity_sources(&operator(), "platform", Some("administration"))
        .expect("exported");
    assert_eq!(exported.version, 1);
    assert_eq!(exported.tenant, "platform");
    let names: Vec<&str> = exported
        .identity_sources
        .iter()
        .map(|source| source.name.as_str())
        .collect();
    assert_eq!(names, ["acme-ca"]);
    let before = bench.authority.identity_sources().revision().expect("read");
    let answer = bench
        .authority
        .apply_identity_sources(&operator(), "platform", apply(exported.clone(), false))
        .expect("the same document changes nothing");
    assert!(answer.changes.is_empty());
    let mut changed = exported.clone();
    changed.identity_sources[0].state = Some("disabled".to_owned());
    bench
        .authority
        .apply_identity_sources(&operator(), "platform", apply(changed.clone(), false))
        .expect("applied");
    assert!(bench.authority.identity_sources().revision().expect("read") > before);
    let stale = bench.authority.apply_identity_sources(
        &operator(),
        "platform",
        apply(exported.clone(), false),
    );
    assert!(
        format!("{stale:?}").contains(codes::catalog::REVISION_CONFLICT),
        "{stale:?}"
    );
    let other_tenant = IdentitySourcesDocument {
        tenant: "1048293746102938".to_owned(),
        ..changed.clone()
    };
    assert!(
        bench
            .authority
            .apply_identity_sources(&operator(), "platform", apply(other_tenant, true))
            .is_err(),
        "a file of another tenant is never applied"
    );
    // A file of the type `application` holding a source of the type `administration` is never
    // applied either: each source is of the file's type (D-012).
    let other_type = IdentitySourcesDocument {
        r#type: Some("application".to_owned()),
        ..changed.clone()
    };
    let refused = bench
        .authority
        .apply_identity_sources(&operator(), "platform", apply(other_type, true))
        .expect_err("a source of another type than its file's");
    assert!(
        format!("{refused:?}").contains(codes::common::INVALID_ARGUMENT),
        "{refused:?}"
    );
    // SEC-059: no kind verifies a secret Permguard would hold: a source of the kind `permguard`
    // is a kind this Authority Plane does not serve.
    let mut secret = changed;
    secret.revision = None;
    secret
        .identity_sources
        .push(source_body("permguard", "permguard", serde_json::json!({})));
    assert!(
        format!(
            "{:?}",
            bench
                .authority
                .apply_identity_sources(&operator(), "platform", apply(secret, false))
        )
        .contains(codes::common::INVALID_ARGUMENT),
        "no source of a kind not served"
    );
}

/// `pem` written with `\r\n` line ends and its base64 in lines of 76 characters, as another
/// platform or another tool writes the same certificates.
fn rewrapped(pem: &str) -> String {
    let base64: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let lines: Vec<&str> = base64
        .as_bytes()
        .chunks(76)
        .map(|chunk| std::str::from_utf8(chunk).expect("base64 is ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\r\n{}\r\n-----END CERTIFICATE-----\r\n",
        lines.join("\r\n")
    )
}

/// A source's certificates are compared in the one form a source holds them (D-WP16.gh-3,
/// D-WP16.gh2): the same certificates with other line ends and wrapping, sent by an apply or held
/// as a writer before that form sent them, are the same source, so an export applied back, or the
/// same file written on another platform, changes nothing and raises no revision; another
/// certificate still changes it.
#[test]
fn the_same_certificates_in_another_armour_are_the_same_source() {
    let bench = bench("same-armour");
    let ca = Ca::new("wrapped CA", None);
    let mut held = x509_source(Tenant::Platform, "wrapped-ca", &ca);
    held.settings = settings(serde_json::json!({ "anchor": { "pem": rewrapped(&ca.pem()) } }));
    assert_ne!(held.settings["anchor"]["pem"], ca.pem().as_str());
    bench.trust(&held);
    let before = bench.authority.identity_sources().revision().expect("read");
    let exported = bench
        .authority
        .export_identity_sources(&operator(), "platform", Some("administration"))
        .expect("exported");
    for dry_run in [true, false] {
        let answer = bench
            .authority
            .apply_identity_sources(
                &operator(),
                "platform",
                ApplyIdentitySources {
                    dry_run,
                    ..apply(exported.clone(), false)
                },
            )
            .expect("applied");
        assert!(answer.changes.is_empty(), "{:?}", answer.changes);
    }
    // The canonical form sent against the one held in another armour, and the other way round.
    let mut sent = exported.clone();
    let wrapped = sent
        .identity_sources
        .iter_mut()
        .find(|body| body.name == "wrapped-ca")
        .expect("exported");
    wrapped.settings = settings(serde_json::json!({ "anchor": { "pem": ca.pem() } }));
    let answer = bench
        .authority
        .apply_identity_sources(&operator(), "platform", apply(sent.clone(), false))
        .expect("applied");
    assert!(answer.changes.is_empty(), "{:?}", answer.changes);
    for body in &mut sent.identity_sources {
        if let Some(pem) = body.settings["anchor"]["pem"].as_str().map(rewrapped) {
            body.settings["anchor"]["pem"] = serde_json::Value::String(pem);
        }
    }
    let answer = bench
        .authority
        .apply_identity_sources(&operator(), "platform", apply(sent.clone(), false))
        .expect("applied");
    assert!(answer.changes.is_empty(), "{:?}", answer.changes);
    assert_eq!(
        bench.authority.identity_sources().revision().expect("read"),
        before,
        "nothing changed, no revision raised"
    );
    // Another certificate is another source.
    let other = Ca::new("another CA", None);
    let mut changed = exported;
    changed
        .identity_sources
        .iter_mut()
        .find(|body| body.name == "wrapped-ca")
        .expect("exported")
        .settings = settings(serde_json::json!({ "anchor": { "pem": rewrapped(&other.pem()) } }));
    let answer = bench
        .authority
        .apply_identity_sources(&operator(), "platform", apply(changed, false))
        .expect("applied");
    assert_eq!(
        answer
            .changes
            .iter()
            .map(|change| (change.name.as_str(), change.action.as_str()))
            .collect::<Vec<_>>(),
        [("wrapped-ca", "changed")]
    );
}

/// An identity of `platform` of type `administration`, admitting `sources`, given
/// `authority-admin` on `plane/authority` toward the bench's Authority Plane.
fn administrator(identifier: &str, sources: &[&str]) -> Identity {
    Identity {
        tenant: Tenant::Platform,
        name: identifier.rsplit('/').next().unwrap_or_default().to_owned(),
        r#type: Some(permguard_core::identifier::TenantType::Administration),
        identifier: Subject::parse(identifier).expect("a key"),
        subject: Some(identifier.to_owned()),
        sources: sources
            .iter()
            .map(|name| crate::identity_sources::SourceRef {
                tenant: Tenant::Platform,
                name: (*name).to_owned(),
            })
            .collect(),
        state: crate::identities::IdentityState::Active,
        description: String::new(),
        assignments: vec![crate::identities::Assignment {
            id: "0198f2aa-0000-7000-8000-000000000101".to_owned(),
            resource: Subject::parse(AP).expect("a destination"),
            permission: "authority-admin".to_owned(),
            selector: "plane/authority".to_owned(),
        }],
        created_at: 1,
        updated_at: 1,
    }
}

/// `req1-iam-community.md` Register the CA as an Identity Source, Never locked out: a change of
/// the sources that would leave no person of `administration` with `identities.write` on
/// `plane/authority` proved by an `active` source it admits is refused `admin_lockout`, whatever
/// the change: disable, retire, apply.
#[test]
fn a_change_that_leaves_no_proved_administrator_is_refused() {
    let bench = bench("lockout");
    bench
        .authority
        .identities()
        .change(
            None,
            crate::ports::IdentitiesChange {
                written: vec![administrator(MARIO, &["acme-ca"])],
                removed: Vec::new(),
            },
            "bench",
            now(),
        )
        .expect("mario");
    let refused = bench
        .authority
        .set_identity_source_state(
            &operator(),
            "platform",
            "acme-ca",
            false,
            IdentitySourceAction::default(),
        )
        .expect_err("mario would no longer be proved");
    assert!(
        format!("{refused:?}").contains(codes::iam::ADMIN_LOCKOUT),
        "{refused:?}"
    );
    let refused = bench
        .authority
        .retire_identity_source(
            &operator(),
            "platform",
            "acme-ca",
            IdentitySourceAction::default(),
        )
        .expect_err("retired, the same");
    assert!(
        format!("{refused:?}").contains(codes::iam::ADMIN_LOCKOUT),
        "{refused:?}"
    );
    let other = Ca::new("mario's CA", None);
    bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            write(source_body(
                "people",
                "x509",
                serde_json::json!({ "anchor": { "pem": other.pem() } }),
            )),
        )
        .expect("another source");
    bench
        .authority
        .identities()
        .change(
            None,
            crate::ports::IdentitiesChange {
                written: vec![administrator(
                    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/luigi",
                    &["people"],
                )],
                removed: Vec::new(),
            },
            "bench",
            now(),
        )
        .expect("luigi, proved by `people`");
    bench
        .authority
        .set_identity_source_state(
            &operator(),
            "platform",
            "acme-ca",
            false,
            IdentitySourceAction::default(),
        )
        .expect("luigi is still proved");
}

/// SEC-044, and an identity's change and its tokens as one step: a token's issue reads its
/// identity in its turn, and before the token is written the identity is suspended. The suspension
/// is made in a turn alone, so it waits for the issue, then revokes the token it wrote: no token of a suspended identity is left valid.
#[test]
fn sec_044_a_token_issued_across_a_suspension_does_not_stay_valid() {
    let bench = bench("gate");
    bench.seed(billing_entry());
    let asked = Bench::certified(&bench.ca, BILLING, Some(DP));

    let administrator = bench.administrator();
    std::thread::scope(|scope| {
        bench.identities.arm();
        let issuing = scope.spawn(|| bench.authority.issue_token(&asked, "192.0.2.1"));
        // The issue has read the identity, active, in its turn, and holds there.
        bench.identities.wait_reached();
        let suspending = scope.spawn(|| {
            bench.authority.set_identity_state(
                &administrator,
                Tenant::Platform,
                "billing",
                IdentityState::Suspended,
                change(0),
            )
        });
        bench.identities.release();
        let _ = issuing.join().expect("the issue ended");
        suspending
            .join()
            .expect("the suspension ended")
            .expect("suspended");
    });

    let held = bench
        .identities
        .get(&IdentityRef {
            tenant: Tenant::Platform,
            name: "billing".to_owned(),
        })
        .expect("read")
        .expect("held");
    assert_eq!(held.state, IdentityState::Suspended);
    assert_eq!(
        valid_tokens(&bench, BILLING),
        0,
        "a token issued from a read made before the suspension stayed valid"
    );
    let completed = complete_tokens(
        &*bench.identities,
        &crate::permissions::LocalCatalog,
        &*bench.tokens,
        2,
    )
    .expect("completed");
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
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/data-plane/",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    std::thread::scope(|scope| {
        let issues: Vec<_> = (0..8)
            .map(|at| {
                let bench = &bench;
                scope.spawn(move || {
                    bench.issue(&Bench::certified(
                        &bench.ca,
                        &format!(
                            "permguard://acme.com/global/eu-west-1/platform/data-plane/dp-{at}"
                        ),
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
    bench.seed(billing_entry());
    let asked = Bench::certified(&bench.ca, BILLING, Some(DP));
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

/// Iteration 06, D15: a token is asked at most an hour from `production` up, 24 hours under
/// `development`; under `regulated` a certificate's token is bound to it as under any profile.
#[test]
fn a_token_s_requested_lifetime_is_bounded_by_the_profile() {
    for (profile, admitted) in [
        (AssuranceProfile::Development, true),
        (AssuranceProfile::Production, false),
        (AssuranceProfile::Regulated, false),
    ] {
        let bench = bench_with(
            &format!("lifetime-{}", profile.as_str()),
            profile,
            Authorization::permissive(),
        );
        bench.seed(billing_entry());
        let mut asked = Bench::certified(&bench.ca, BILLING, Some(DP));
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
        let token = bench.issue(&asked).expect("an hour is asked");
        assert!(token["cnf"]["x5t#S256"].is_string(), "{profile:?}: bound");
    }
}

/// SEC-059: Permguard holds no secret of any identity, so `/token` proves no caller by one: a
/// request that shows no certificate is `invalid_client`, naming no source, before anything of
/// the request is read; a certificate no source vouches for is `invalid_client` too.
#[test]
fn sec_059_a_request_without_a_certificate_is_refused_invalid_client() {
    let bench = bench("no-secret");
    bench.seed(billing_entry());
    let mut asked = Bench::certified(&bench.ca, BILLING, Some(DP));
    asked.chain.clear();
    let refused = bench.issue(&asked).expect_err("no credential");
    assert_eq!(
        (refused.error(), refused.status()),
        (codes::iam::INVALID_CLIENT, 401)
    );
    let stranger = Ca::new("a stranger's CA", None);
    assert!(matches!(
        bench.issue(&Bench::certified(&stranger, BILLING, Some(DP))),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .issue(&Bench::certified(&bench.ca, BILLING, Some(DP)))
        .expect("its certificate");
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
/// the source address. A tenant containment refusal is recorded the same way.
#[test]
fn a_refused_token_request_is_logged_with_its_source() {
    let bench = bench("refused-log");
    bench.seed(billing_entry());
    let stranger = Ca::new("a stranger's CA", None);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let said = logged(|| {
        let refusal = bench
            .authority
            .issue_token(
                &Bench::certified(&stranger, BILLING, Some(DP)),
                "198.51.100.7",
            )
            .expect_err("a certificate no source vouches for");
        runtime.block_on(
            bench
                .authority
                .record_refused(BILLING, "198.51.100.7", &refusal),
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
        (codes::iam::INVALID_CLIENT, BILLING, "198.51.100.7"),
        (codes::iam::INVALID_CLIENT, "unknown", "2001:db8::1"),
        (codes::iam::TENANT_FORBIDDEN, LUCIA, "2001:db8::2"),
    ]) {
        assert!(line.contains(&format!("reason=\"{reason}\"")), "{line}");
        assert!(line.contains(&format!("client_id=\"{client}\"")), "{line}");
        assert!(line.contains(&format!("source=\"{source}\"")), "{line}");
    }
    assert!(!said.contains("not-a-key"), "{said}");
}

/// CL Contracts: `/token` answers the registry's codes, `invalid_client` `401` for a credential it
/// cannot prove and `invalid_scope` `400` for an operation the assignments do not give.
#[test]
fn the_token_endpoint_answers_the_registered_oauth_codes() {
    let bench = bench("oauth-codes");
    bench.seed(billing_entry());
    let stranger = Ca::new("a stranger's CA", None);
    let refused = bench
        .issue(&Bench::certified(&stranger, BILLING, Some(DP)))
        .expect_err("no source vouches for it");
    assert_eq!(
        (refused.error(), refused.status()),
        (codes::iam::INVALID_CLIENT, 401)
    );
    let mut asked = Bench::certified(&bench.ca, BILLING, Some(DP));
    asked.scope = Some("policy.push".to_owned());
    let refused = bench.issue(&asked).expect_err("beyond the assignments");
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

/// A kind of Identity Source composed outside Community: a federated provider's client,
/// `idp:<provider>/<tenant>/<name>`, proved by a certificate its provider's CA signed, verified
/// into the subject `idp://<provider>/<tenant>/<name>`, which the source's rules map to a person.
/// It binds no key itself: the token is bound to the key a DPoP proof proves.
struct Federated {
    /// The provider's CA certificate, DER.
    anchor: Vec<u8>,
}

static FEDERATED_SCHEMA: std::sync::LazyLock<serde_json::Value> = std::sync::LazyLock::new(|| {
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "federated",
        "type": "object",
        "properties": { "map": { "type": "array" } },
        "additionalProperties": false,
    })
});

impl crate::identity_sources::IdentitySourceKind for Federated {
    fn kind(&self) -> &'static str {
        "federated"
    }

    fn settings_schema(&self) -> &serde_json::Value {
        &FEDERATED_SCHEMA
    }

    fn methods(&self) -> &'static [&'static str] {
        &["private_key_jwt"]
    }

    fn rule_forms(&self) -> &'static [permguard_authority_contract::published::RuleForm] {
        &[permguard_authority_contract::published::RuleForm::Uri]
    }

    fn client_id(&self) -> crate::identity_sources::ClientId {
        crate::identity_sources::ClientId::Verified
    }

    /// Its credentials chain to the provider's CA, which no source holds: its tokens record no
    /// root.
    fn roots(&self, _source: &IdentitySource) -> Option<std::collections::BTreeSet<String>> {
        None
    }

    /// Its sources hold nothing a credential is found by: each is its rules alone.
    fn terms(&self, _source: &IdentitySource) -> Vec<String> {
        Vec::new()
    }

    /// None: the provider's CA is no source's.
    fn anchors(&self, _source: &IdentitySource) -> Vec<Vec<u8>> {
        Vec::new()
    }

    fn check(&self, settings: &Settings) -> Result<(), String> {
        if settings.keys().all(|member| member == "map") {
            Ok(())
        } else {
            Err("a federated source states its `map` alone".to_owned())
        }
    }

    fn reads(&self, credential: &permguard_core::extension::Presented<'_>) -> bool {
        credential.client_id.starts_with("idp:") && !credential.chain.is_empty()
    }

    fn precheck(
        &self,
        _credential: &permguard_core::extension::Presented<'_>,
        _now: u64,
    ) -> Result<(), permguard_core::extension::Unproved> {
        Ok(())
    }

    fn verify(
        &self,
        source: &IdentitySource,
        credential: &permguard_core::extension::Presented<'_>,
        now: u64,
    ) -> Result<crate::identity_sources::Verified, permguard_core::extension::Unproved> {
        if source.state != SourceState::Active {
            return Err(permguard_core::extension::Unproved::InvalidClient);
        }
        permguard_host_core::x509::verify_named(
            credential.chain,
            std::slice::from_ref(&self.anchor),
            None,
            now,
        )
        .map_err(|_| permguard_core::extension::Unproved::InvalidClient)?;
        let subject = credential
            .client_id
            .strip_prefix("idp:")
            .ok_or(permguard_core::extension::Unproved::InvalidClient)?;
        Ok(crate::identity_sources::Verified {
            method: "private_key_jwt",
            subjects: vec![crate::identity_sources::Subject {
                form: permguard_authority_contract::published::RuleForm::Uri,
                value: format!("idp://{subject}"),
            }],
            certificate: None,
            not_after: None,
            asserted: None,
        })
    }
}

/// The source of the provider `corporate`, of the kind [`Federated`].
fn corporate() -> WriteIdentitySource {
    write(source_body(
        "corporate-idp",
        "federated",
        serde_json::json!({ "map": [{
            "uri": "idp://corporate/{tenant}/{name}",
            "permguard": "permguard://acme.com/global/eu-west-1/{tenant}/identity-pool/default/identity/{name}",
        }] }),
    ))
}

/// A request of the provider's client `client` with the certificate the provider's CA signed it,
/// toward `resource`, and the key of that certificate.
fn federated(provider: &Ca, client: &str, resource: &str) -> (TokenRequest, rcgen::KeyPair) {
    let (certificate, key) = provider.issue(&client.replacen("idp:", "idp://", 1));
    (
        TokenRequest {
            grant_type: CLIENT_CREDENTIALS.to_owned(),
            client_id: client.to_owned(),
            resource: Some(resource.to_owned()),
            chain: vec![certificate],
            ..TokenRequest::default()
        },
        key,
    )
}

/// ARCH-012 and `req1-iam-community.md` An Authority Plane of another product (A kind of source):
/// a kind of Identity Source composed beside Community's proves its own callers with no change to
/// the token endpoint: it verifies a credential into a subject, the source's rules map it, and the
/// steps after it run as for any kind: the identity that admits the source, its assignments, the
/// tenant directory, the tenant claim, and the token bound to a key, never issued without one. A
/// kind not served is refused at `create`; every other credential still meets the kind that reads
/// it, and one no kind reads is `invalid_client`.
#[test]
fn arch_012_a_kind_of_source_composes_beside_community_s() {
    let bench = bench("federated");
    let provider = Ca::new("corporate CA", None);
    bench.seed(billing_entry());
    // The provider's source, made below once its kind is composed in, is the one lucia admits, her
    // subject the provider's client; mario is proved by a certificate of the platform's CA.
    bench.seed(Identity {
        subject: Some("idp://corporate/platform/lucia".to_owned()),
        ..identity_admitting(
            LUCIA,
            "corporate-idp",
            &[(
                CP,
                &["ledger-reader@plane/control/tenant/platform/profile/native/*"],
            )],
        )
    });
    bench.seed(identity(MARIO, &[(CP, &["zone-manager@plane/control/*"])]));
    assert_eq!(
        bench
            .authority
            .metadata()
            .token_endpoint_auth_methods_supported,
        ["tls_client_auth", "private_key_jwt"]
    );
    let refused = bench
        .authority
        .create_identity_source(&operator(), "platform", corporate())
        .expect_err("a kind this Authority Plane does not serve");
    assert!(
        format!("{refused:?}").contains(codes::common::INVALID_ARGUMENT),
        "{refused:?}"
    );
    let bench = bench.reopen(
        Authorization::permissive(),
        Extensions {
            kinds: vec![Arc::new(Federated {
                anchor: provider.der(),
            })],
            ..Extensions::community()
        },
    );
    assert_eq!(
        bench
            .authority
            .metadata()
            .token_endpoint_auth_methods_supported,
        ["tls_client_auth", "private_key_jwt"]
    );
    bench
        .authority
        .create_identity_source(&operator(), "platform", corporate())
        .expect("a kind composed in");
    let (asked, key) = federated(&provider, "idp:corporate/platform/lucia", CP);
    // The kind binds no key: without a DPoP proof, no token, since none is issued without `cnf`.
    let refused = bench.issue(&asked).expect_err("no key bound");
    assert_eq!(refused.error(), codes::iam::INVALID_DPOP_PROOF);
    let prover = revocations::Prover::of(&key);
    let issued = bench
        .authority
        .issue_token(&prover.proving(&bench, &asked), "192.0.2.1")
        .expect("issued");
    assert_eq!(issued.answer.token_type, "DPoP");
    let token = claims(&issued.answer.access_token);
    assert_eq!(token["cnf"], serde_json::json!({ "jkt": prover.jkt() }));
    assert_eq!(token["sub"], LUCIA);
    assert_eq!(token["aud"], CP);
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "application"})
    );
    assert_eq!(
        token["permguard_identity_source"],
        serde_json::json!({
            "name": "corporate-idp",
            "tenant": "platform",
            "method": "private_key_jwt",
            "subject": "idp://corporate/platform/lucia",
        })
    );
    assert_eq!(
        token["authorization_details"],
        serde_json::json!([{
            "type": permguard_authority_contract::claims::SCOPE_TYPE,
            "selector": "plane/control/tenant/platform/profile/native/*",
            "actions": ["catalog.read"],
        }])
    );
    // Admission unchanged: a tenant the directory does not hold, which no identity admits, is
    // `invalid_client`, telling nothing of the tenant.
    let (stranger, key) = federated(
        &provider,
        "idp:corporate/0198f2aa-0000-7000-8000-0000000000aa/stranger",
        CP,
    );
    assert!(matches!(
        bench.issue(&revocations::Prover::of(&key).proving(&bench, &stranger)),
        Err(TokenRefusal::InvalidClient)
    ));
    // Its own refusal, and a credential no kind reads, are `invalid_client`.
    let (forged, key) = federated(&bench.ca, "idp:corporate/platform/lucia", CP);
    assert!(matches!(
        bench.issue(&revocations::Prover::of(&key).proving(&bench, &forged)),
        Err(TokenRefusal::InvalidClient)
    ));
    let (unread, key) = federated(&provider, "idp:corporate/platform/lucia", CP);
    let unread = TokenRequest {
        client_id: "other:corporate/platform/lucia".to_owned(),
        ..unread
    };
    assert!(matches!(
        bench.issue(&revocations::Prover::of(&key).proving(&bench, &unread)),
        Err(TokenRefusal::InvalidClient)
    ));
    // Community's own still prove their callers, each through its kind.
    assert_eq!(
        bench
            .issue(&Bench::certified(&bench.ca, BILLING, Some(DP)))
            .expect("a workload's certificate")["sub"],
        BILLING
    );
    assert_eq!(
        bench
            .issue(&Bench::certified(&bench.ca, MARIO, Some(CP)))
            .expect("a certificate")["permguard_identity_source"],
        serde_json::json!({"name": "acme-ca", "tenant": "platform", "method": "tls_client_auth"})
    );
    // Its token stands past a start, which completes the revocations as every start does, and
    // past a change of another source, which revokes what the change ends: its kind holds no
    // root, so none of its tokens is judged by one (WP-20 fresh eyes N1).
    let jti = crate::tokens::parse_id(token["jti"].as_str().expect("a jti")).expect("a uuid");
    let status_of = |bench: &Bench| {
        bench
            .tokens
            .token(&jti)
            .expect("read")
            .expect("held")
            .status
    };
    let bench = bench.reopen(
        Authorization::permissive(),
        Extensions {
            kinds: vec![Arc::new(Federated {
                anchor: provider.der(),
            })],
            ..Extensions::community()
        },
    );
    assert_eq!(
        crate::completion::complete_revocations(
            &*bench.tokens,
            &**bench.authority.identity_sources(),
            &**bench.authority.revocations(),
            bench.authority.kinds(),
            now(),
        )
        .expect("completed"),
        0,
        "a start revokes none of its tokens"
    );
    assert_eq!(status_of(&bench), status::VALID);
    bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            write(source_body(
                "partner-ca",
                "x509",
                serde_json::json!({ "anchor": { "pem": Ca::new("partner CA", None).pem() } }),
            )),
        )
        .expect("another source");
    assert_eq!(
        status_of(&bench),
        status::VALID,
        "another source's change revokes none of its tokens"
    );
}

/// `req1-iam-community.md` Configure: in `production` the privileged operations are held through a
/// certificate or an SVID only. A token of a credential the handshake did not prove, here of a
/// kind composed in that binds no key, carries what is left of its identity's assignments; the
/// same identity proved by a certificate holds them. The rule SEC-062 states for a JWT of an
/// `oidc` source, whose test is part B's (WP-21.B).
#[test]
fn in_production_a_credential_no_handshake_proved_holds_no_privileged_operation() {
    let provider = Ca::new("corporate CA", None);
    let bench = bench_with(
        "unproved-key",
        AssuranceProfile::Production,
        Authorization::permissive(),
    )
    .reopen(
        Authorization::permissive(),
        Extensions {
            kinds: vec![Arc::new(Federated {
                anchor: provider.der(),
            })],
            ..Extensions::community()
        },
    );
    bench
        .authority
        .create_identity_source(&operator(), "platform", corporate())
        .expect("a kind composed in");
    let mut people = identity(
        &format!("{POOL}/identity/"),
        &[(
            CP,
            &[
                "members.grant@plane/control/*",
                "membership.read@plane/control/*",
            ],
        )],
    );
    people.sources.push(SourceRef {
        tenant: Tenant::Platform,
        name: "corporate-idp".to_owned(),
    });
    bench.seed(people);
    let actions = |token: &serde_json::Value| token["authorization_details"][0]["actions"].clone();
    let (asked, key) = federated(&provider, "idp:corporate/platform/mario", CP);
    let unproved = bench
        .issue(&revocations::Prover::of(&key).proving(&bench, &asked))
        .expect("issued, narrowed");
    assert_eq!(unproved["sub"], MARIO);
    assert_eq!(actions(&unproved), serde_json::json!(["membership.read"]));
    let certified = bench
        .issue(&Bench::certified(&bench.ca, MARIO, Some(CP)))
        .expect("issued");
    assert_eq!(
        actions(&certified),
        serde_json::json!(["members.grant", "membership.read"])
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

/// SEC-013, `req1-iam-community.md` Register the CA as an Identity Source (`GetPublished`): the
/// sources are published as one `identity-sources+jwt` signed with `trust`, never `tokens`: the
/// Authority Plane's identifier, the revision of the sources and the identities together,
/// `issued_at` and `expires_at` an hour later,
/// every source a peer shows by tenant and name with the identities of Hosts and Planes that admit
/// it, and the digest of the canonical sources; the same while nothing moves, a later revision on
/// a change, and a refresh of the same revision once 15 minutes have passed.
#[test]
fn sec_013_the_identity_sources_are_published_signed_with_trust_and_never_go_back() {
    use permguard_core::time::ManualClock;
    use permguard_host::authz::published::{self, DocumentRefusal, Order};
    use permguard_host::time::ManualMonotonic;

    let start = now();
    let (wall, monotonic) = (
        Arc::new(ManualClock::at(i64::try_from(start).expect("a time"))),
        Arc::new(ManualMonotonic::default()),
    );
    let bench = bench_at(
        "published-sources",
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
    // The infrastructure's identity that admits acme-ca: what a peer is checked by.
    let mut hosts = administrator(
        "permguard://acme.com/global/eu-west-1/platform/host/",
        &["acme-ca"],
    );
    hosts.name = "hosts".to_owned();
    hosts.subject = None;
    hosts.assignments.clear();
    bench
        .authority
        .identities()
        .change(
            None,
            crate::ports::IdentitiesChange {
                written: vec![hosts],
                removed: Vec::new(),
            },
            "bench",
            start,
        )
        .expect("the hosts' identity");
    let first = bench
        .authority
        .identity_sources_document()
        .expect("the sources");
    let held = published::verify_document(&first, &sets.trust.keys, start).expect("signed");
    let claims = &held.claims;
    assert_eq!(claims.authority_plane, AP);
    assert_eq!(
        claims.revision,
        bench
            .authority
            .identity_sources()
            .revision()
            .expect("a revision")
            + bench.authority.identities().revision().expect("a revision")
    );
    assert_eq!(claims.issued_at, start);
    assert_eq!(claims.expires_at, start + published::LIFETIME);
    assert_eq!(
        claims.identity_sources.len(),
        1,
        "only the source an identity of a Host or a Plane admits"
    );
    let acme = &claims.identity_sources[0];
    assert_eq!(
        (
            acme.tenant.as_str(),
            acme.name.as_str(),
            acme.kind,
            acme.state
        ),
        (
            "platform",
            "acme-ca",
            permguard_authority_contract::published::SourceKind::X509,
            permguard_authority_contract::published::SourceState::Active
        )
    );
    assert_eq!(
        acme.anchors,
        [crate::identity_sources::settings::pem_of(&bench.ca.der())]
    );
    assert_eq!(
        acme.identities,
        [permguard_authority_contract::published::PublishedIdentity {
            identifier: "permguard://acme.com/global/eu-west-1/platform/host/".to_owned(),
            subject: None,
            state: permguard_authority_contract::published::IdentityState::Active,
        }]
    );
    assert_eq!(
        claims.digest,
        published::digest_of(&serde_json::to_value(&claims.identity_sources).expect("JSON"))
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
        bench.authority.identity_sources_document().expect("again"),
        first
    );
    advance(1);
    let refreshed = bench.authority.identity_sources_document().expect("again");
    let later = start + published::REPUBLISH_EVERY;
    let refreshed =
        published::verify_document(&refreshed, &sets.trust.keys, later).expect("signed");
    assert_eq!(refreshed.claims.revision, claims.revision);
    assert_eq!(
        published::order(Some(claims), &refreshed.claims),
        Ok(Order::Refresh),
        "the same revision and digest, issued later"
    );

    // A change of the sources: a later revision, published at once; a source no identity of a
    // Host or a Plane admits is not published.
    bench.trust(&x509_source(
        Tenant::Platform,
        "spare-ca",
        &Ca::new("spare CA", None),
    ));
    let changed = bench
        .authority
        .identity_sources_document()
        .expect("published");
    let changed = published::verify_document(&changed, &sets.trust.keys, later).expect("signed");
    assert!(changed.claims.revision > claims.revision);
    assert_eq!(changed.claims.identity_sources.len(), 1);
    assert_eq!(
        published::order(Some(&refreshed.claims), &changed.claims),
        Ok(Order::Newer)
    );
    assert!(matches!(
        published::order(Some(&changed.claims), claims),
        Err(DocumentRefusal::Rollback { .. })
    ));
}

/// D-208, `req1-iam-community.md` Who the server is: the published document names, beside each
/// source, the identities of Hosts and Planes that admit it, so an identity created, changed or
/// deleted after its source is in the next document at once, under a later revision, never at the
/// next refresh: a Host maps an SVID and proves a peer by it as soon as the identity exists.
#[test]
fn an_identity_that_admits_a_published_source_is_named_in_the_next_document_at_once() {
    use crate::authority::{CreateIdentity, UpdateIdentity};
    use permguard_core::idempotency::Idempotency;
    use permguard_host::authz::published::{self, Order};

    let bench = bench("published-identities");
    let administrator = bench.administrator();
    let sets = published::verify_key_sets(
        &bench.authority.keys_document().expect("the key sets"),
        now(),
    )
    .expect("bound");
    let read = || {
        let document = bench
            .authority
            .identity_sources_document()
            .expect("the sources");
        published::verify_document(&document, &sets.trust.keys, now())
            .expect("signed")
            .claims
    };
    let admitting = |claims: &permguard_authority_contract::published::IdentitySources| {
        claims
            .identity_sources
            .iter()
            .find(|source| source.name == "acme-ca")
            .map(|source| {
                source
                    .identities
                    .iter()
                    .map(|identity| identity.identifier.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
    };
    let before = read();
    assert!(
        admitting(&before).is_empty(),
        "no identity of a Host or a Plane admits it yet: it is not published"
    );

    // Created: named at once, under a later revision.
    let control_planes = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
    bench
        .authority
        .create_identity(
            &administrator,
            Tenant::Platform,
            CreateIdentity {
                idempotency: Idempotency::keyed("published-1"),
                name: "control-planes".to_owned(),
                description: String::new(),
                sources: vec!["acme-ca".to_owned()],
                r#type: None,
                subject: None,
                identifier: Some(control_planes.to_owned()),
            },
        )
        .expect("created");
    let created = read();
    assert_eq!(admitting(&created), [control_planes]);
    assert!(created.revision > before.revision);
    assert_eq!(
        published::order(Some(&before), &created),
        Ok(Order::Newer),
        "a Host takes it in place of the one it holds"
    );

    // Changed: a change that leaves what is published as it was is still a later revision, never
    // the same revision with another digest.
    bench
        .authority
        .update_identity(
            &administrator,
            Tenant::Platform,
            "control-planes",
            UpdateIdentity {
                idempotency: Idempotency::keyed("published-2"),
                description: Some("every Control Plane".to_owned()),
                sources: None,
                expected_revision: None,
            },
        )
        .expect("updated");
    let changed = read();
    assert_eq!(admitting(&changed), [control_planes]);
    assert_eq!(published::order(Some(&created), &changed), Ok(Order::Newer));

    // Deleted: gone from the next document at once.
    bench
        .authority
        .delete_identity(
            &administrator,
            Tenant::Platform,
            "control-planes",
            ChangeIdentity {
                idempotency: Idempotency::keyed("published-3"),
                expected_revision: None,
                allow_widen: true,
            },
        )
        .expect("deleted");
    let deleted = read();
    assert!(admitting(&deleted).is_empty());
    assert_eq!(published::order(Some(&changed), &deleted), Ok(Order::Newer));
}

/// `req1-iam-community.md` Register the CA as an Identity Source (`identity-sources list` and
/// `get`, IDENTITIES): a source listed or read carries the number of identities, of every tenant,
/// that admit it, counted as they stand: one more once an identity admits it, one fewer once that
/// identity is deleted.
#[test]
fn a_source_listed_or_read_counts_the_identities_that_admit_it() {
    use crate::authority::CreateIdentity;
    use permguard_core::idempotency::Idempotency;

    let bench = bench("sources-admitted");
    let administrator = bench.administrator();
    let reader = operator();
    let counted = || {
        let listed = bench
            .authority
            .list_identity_sources(&reader, Some("platform"), None, None, None)
            .expect("listed");
        let listed = listed
            .identity_sources
            .iter()
            .find(|source| source.identity_source.name == "acme-ca")
            .expect("acme-ca is listed")
            .identities;
        let got = bench
            .authority
            .get_identity_source(&reader, "platform", "acme-ca")
            .expect("read")
            .identities;
        assert_eq!(listed, got, "the list and the read count alike");
        got
    };
    // The administrator, proved by it.
    let before = counted();
    assert_eq!(before, 1, "the administrator admits it");
    bench
        .authority
        .create_identity(
            &administrator,
            Tenant::Platform,
            CreateIdentity {
                idempotency: Idempotency::keyed("admitted-1"),
                name: "control-planes".to_owned(),
                description: String::new(),
                sources: vec!["acme-ca".to_owned()],
                r#type: None,
                subject: None,
                identifier: Some(
                    "permguard://acme.com/global/eu-west-1/platform/control-plane/".to_owned(),
                ),
            },
        )
        .expect("created");
    assert_eq!(counted(), before + 1);
    let every = bench
        .authority
        .list_identity_sources(&reader, None, None, None, None)
        .expect("every tenant's");
    assert!(
        every
            .identity_sources
            .iter()
            .any(|source| source.identity_source.name == "acme-ca"
                && source.identities == before + 1),
        "every tenant's listing counts the same"
    );
    bench
        .authority
        .delete_identity(
            &administrator,
            Tenant::Platform,
            "control-planes",
            ChangeIdentity {
                idempotency: Idempotency::keyed("admitted-2"),
                expected_revision: None,
                allow_widen: true,
            },
        )
        .expect("deleted");
    assert_eq!(counted(), before);
}

/// SEC-039, D-885, D-089: a deleted tenant's credentials never outlive it. While an assignment
/// names the tenant, or a source of it is not retired, its deletion is blocked; once neither holds,
/// every identity's deletion is recorded, a security mutation with its `security_seq`, every token
/// of the tenant is revoked in its status list and then forgotten, and the tenant's identities,
/// retired sources and tokens are removed whole, its directories with them, another tenant's kept.
/// The fixed tenants are never deleted.
#[test]
fn sec_039_a_deleted_tenants_tokens_are_revoked_and_its_identities_removed() {
    let bench = bench("sec-039-tenant");
    let gone = Tenant::parse("5048293746102938").expect("a tenant");
    let payroll = format!(
        "permguard://acme.com/global/eu-west-1/{gone}/identity-pool/default/workload/payroll"
    );
    bench.seed(identity(&payroll, &[]));
    let draft = |subject: &str| crate::tokens::TokenDraft {
        subject: crate::tokens::test_id(subject),
        audience: crate::tokens::test_id(CP),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("catalog.read".to_owned()).collect(),
            selector: Selector::parse(&format!(
                "plane/control/tenant/{}/profile/native/*",
                tokens::test_id(subject).tenant()
            ))
            .expect("a selector"),
        }],
        identity_source: None,
        anchor: None,
        certificate: None,
        key: None,
        serial: None,
        source_subject: None,
        expires_at: now() + 600,
        spent: None,
        seen: None,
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
        theirs_dir.join("tokens").is_dir(),
        "the tenant's tokens, under its directory"
    );
    assert!(
        theirs_dir.join(crate::layout::IDENTITIES).is_dir(),
        "the tenant's identities, under its directory"
    );

    // A member assignment of a Data Plane's identity still names the tenant: step 5 comes first.
    let member = |tenant: &str| {
        identity(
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
    assert!(blocked.contains("billing-dp-01"), "{blocked}");
    // A source of the tenant not retired blocks it too (D-089).
    bench.trust(&x509_source(gone, "payroll-ca", &bench.ca));
    bench.seed(member("platform"));
    // The deletion's own right names the tenant and blocks nothing.
    bench.seed(identity(
        MARIO,
        &[(
            AP,
            &[
                "authority-admin@plane/authority",
                format!("gc.manage@plane/authority/tenant/{gone}").as_str(),
            ],
        )],
    ));
    let blocked = bench
        .authority
        .tenant_deletion_blocked(gone)
        .expect("read")
        .expect("blocked by its source");
    assert!(
        blocked.contains("payroll-ca") && !blocked.contains("billing-dp-01"),
        "{blocked}"
    );
    bench.trust(&IdentitySource {
        state: SourceState::Retired,
        ..x509_source(gone, "payroll-ca", &bench.ca)
    });
    assert_eq!(
        bench.authority.tenant_deletion_blocked(gone).expect("read"),
        None
    );

    for fixed in [Tenant::Platform, Tenant::Platform] {
        bench
            .authority
            .delete_tenant(fixed, "bench")
            .expect_err("a fixed tenant is never deleted");
    }
    let removed = bench
        .authority
        .delete_tenant(gone, "bench")
        .expect("deleted");
    assert_eq!(removed.identities, 1);
    assert_eq!(removed.tokens_revoked, 1);
    assert_eq!(
        removed.tokens_forgotten, 0,
        "a revoked token is kept until it expires"
    );
    assert!(
        bench
            .authority
            .identities()
            .of_tenant(gone)
            .expect("read")
            .is_empty()
    );
    assert!(
        bench
            .authority
            .identity_sources()
            .of_tenant(gone)
            .expect("read")
            .is_empty(),
        "its retired sources go with it"
    );
    for removed in [crate::layout::IDENTITIES, crate::layout::IDENTITY_SOURCES] {
        assert!(
            !theirs_dir.join(removed).exists(),
            "the tenant's {removed} are gone from its directory"
        );
    }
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
        crate::identities::actions::RECORDED,
    );
    assert_eq!(recorded.len(), 1, "the identity's deletion, recorded whole");
    assert!(recorded[0].facts.contains_key("security_number"));
    assert!(recorded[0].facts.contains_key("before") && !recorded[0].facts.contains_key("after"));
    // Past the token's expiry, its tokens are forgotten and the tenant's directory removed.
    assert_eq!(
        registry
            .remove_tenant(
                gone,
                theirs.expires_at + 2 * permguard_host::authz::access_tokens::CLOCK_SKEW
            )
            .expect("forgotten"),
        1
    );
    assert!(registry.token(&theirs.jti).expect("read").is_none());
    assert!(!theirs_dir.exists(), "the tenant's directories are gone");
    // Run again, nothing more is removed.
    let again = bench.authority.delete_tenant(gone, "bench").expect("again");
    assert_eq!(again, crate::authority::TenantRemoved::default());
}

/// A token of `subject`, as the tokens' store is asked for it.
fn token_of(subject: &str) -> crate::tokens::TokenDraft {
    crate::tokens::TokenDraft {
        subject: crate::tokens::test_id(subject),
        audience: crate::tokens::test_id(CP),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("catalog.read".to_owned()).collect(),
            selector: Selector::parse("plane/control/*").expect("a selector"),
        }],
        expires_at: now() + 600,
        ..crate::tokens::TokenDraft::default()
    }
}

/// SEC-039: what is created while a tenant is deleted is deleted with it or outlives the deletion
/// whole. An identity of the tenant written, and given a token, as the tenant's rows are about to
/// go, is held afterwards, since the rows go in the turn of the deletion and the identity's comes
/// after it: no identity goes without its record, and no token stays valid without its identity.
fn sec_039_an_identity_written_beside_its_tenants_deletion_is_never_half_deleted() {
    let bench = bench("sec-039-beside");
    let gone = Tenant::parse("5048293746102938").expect("a tenant");
    let named = |name: &str| {
        format!(
            "permguard://acme.com/global/eu-west-1/{gone}/identity-pool/default/workload/{name}"
        )
    };
    let (first, late) = (named("payroll"), named("late"));
    bench.seed(identity(&first, &[]));
    let registry = bench.authority.registry();
    let theirs = registry.issue(token_of(&first), now()).expect("a token");

    let (removing, removed) = std::sync::mpsc::channel();
    *bench.identities.removing.lock().expect("lock") = Some(removing);
    let given = std::thread::scope(|scope| {
        let deleting = scope.spawn(|| bench.authority.delete_tenant(gone, "bench"));
        removed.recv().expect("the rows are about to go");
        bench.beside_a_change(|| bench.seed(identity(&late, &[])));
        let given = registry.issue(token_of(&late), now()).expect("a token");
        let deleted = deleting.join().expect("joined").expect("deleted");
        assert_eq!((deleted.identities, deleted.tokens_revoked), (1, 1));
        given
    });
    let status_of = |jti: &[u8; 16]| {
        let token = registry.token(jti).expect("read").expect("held");
        token.status
    };
    assert_eq!(status_of(&theirs.jti), crate::tokens::status::INVALID);
    assert_eq!(status_of(&given.jti), crate::tokens::status::VALID);
    let held: Vec<String> = bench
        .authority
        .identities()
        .of_tenant(gone)
        .expect("read")
        .into_iter()
        .map(|identity| identity.identifier.to_string())
        .collect();
    assert_eq!(held, [late], "the identity whose token is valid");
}

#[test]
fn sec_039_an_identity_written_beside_its_tenants_deletion_is_never_half_deleted_on_a_volume() {
    sec_039_an_identity_written_beside_its_tenants_deletion_is_never_half_deleted();
}

/// SEC-039, D-089: what blocks a tenant's deletion is judged again in the deletion's turn. A source
/// of the tenant made active once the deletion was asked refuses it, `deletion_incomplete`, and
/// nothing is removed: neither the source, which nobody retired, nor the identities.
fn sec_039_what_blocks_a_tenants_deletion_is_judged_in_its_turn() {
    let bench = bench("sec-039-judged");
    let gone = Tenant::parse("5048293746102938").expect("a tenant");
    let payroll = format!(
        "permguard://acme.com/global/eu-west-1/{gone}/identity-pool/default/workload/payroll"
    );
    bench.seed(identity(&payroll, &[]));
    let registry = bench.authority.registry();
    let theirs = registry.issue(token_of(&payroll), now()).expect("a token");
    assert_eq!(
        bench.authority.tenant_deletion_blocked(gone).expect("read"),
        None
    );
    bench.trust(&x509_source(gone, "payroll-ca", &bench.ca));
    let refused = bench
        .authority
        .delete_tenant(gone, "bench")
        .expect_err("a source of it is active");
    let Refusal::Api(refused) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refused.code(), codes::iam::DELETION_INCOMPLETE);
    assert!(refused.message().contains("payroll-ca"), "{refused:?}");
    let sources = bench.authority.identity_sources().of_tenant(gone);
    assert_eq!(sources.expect("read").len(), 1);
    let identities = bench.authority.identities().of_tenant(gone);
    assert_eq!(identities.expect("read").len(), 1);
    let token = registry.token(&theirs.jti).expect("read").expect("held");
    assert_eq!(token.status, crate::tokens::status::VALID);
}

#[test]
fn sec_039_what_blocks_a_tenants_deletion_is_judged_in_its_turn_on_a_volume() {
    sec_039_what_blocks_a_tenants_deletion_is_judged_in_its_turn();
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): these security tests again,
/// unchanged, with the bench's state on `postgresql-s3`; not the two that read the volume's
/// directories (`arch_005_and_sec_011_…`, `sec_039_…`).
mod sec_042_on_postgresql {
    #[test]
    fn sec_039_an_identity_written_beside_its_tenants_deletion_is_never_half_deleted_on_postgresql()
    {
        crate::bench::on_postgresql(
            "sec_039_an_identity_written_beside_its_tenants_deletion_is_never_half_deleted_on_postgresql",
            super::sec_039_an_identity_written_beside_its_tenants_deletion_is_never_half_deleted,
        );
    }

    #[test]
    fn sec_039_what_blocks_a_tenants_deletion_is_judged_in_its_turn_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_039_what_blocks_a_tenants_deletion_is_judged_in_its_turn_on_postgresql",
            super::sec_039_what_blocks_a_tenants_deletion_is_judged_in_its_turn,
        );
    }

    #[test]
    fn a_certificate_is_proved_by_an_active_source_and_a_workload_only_while_it_is_held_on_postgresql()
     {
        crate::bench::on_postgresql(
            "a_certificate_is_proved_by_an_active_source_and_a_workload_only_while_it_is_held_on_postgresql",
            super::a_certificate_is_proved_by_an_active_source_and_a_workload_only_while_it_is_held,
        );
    }

    #[test]
    fn sec_032_no_token_on_a_credential_the_sources_in_force_refuse_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_032_no_token_on_a_credential_the_sources_in_force_refuse_on_postgresql",
            super::sec_032_no_token_on_a_credential_the_sources_in_force_refuse,
        );
    }

    #[test]
    fn sec_046_a_tenant_manages_only_its_own_sources_inside_its_tenant_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_046_a_tenant_manages_only_its_own_sources_inside_its_tenant_on_postgresql",
            super::sec_046_a_tenant_manages_only_its_own_sources_inside_its_tenant,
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
    fn arch_008_and_sec_048_no_permission_travels_and_elements_are_native_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_008_and_sec_048_no_permission_travels_and_elements_are_native_on_postgresql",
            super::arch_008_and_sec_048_no_permission_travels_and_elements_are_native,
        );
    }

    #[test]
    fn sec_013_sources_never_go_back_to_an_older_revision_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_013_sources_never_go_back_to_an_older_revision_on_postgresql",
            super::sec_013_sources_never_go_back_to_an_older_revision,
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
    fn arch_012_a_kind_of_source_composes_beside_community_s_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_012_a_kind_of_source_composes_beside_community_s_on_postgresql",
            super::arch_012_a_kind_of_source_composes_beside_community_s,
        );
    }

    #[test]
    fn sec_013_the_identity_sources_are_published_signed_with_trust_and_never_go_back_on_postgresql()
     {
        crate::bench::on_postgresql(
            "sec_013_the_identity_sources_are_published_signed_with_trust_and_never_go_back_on_postgresql",
            super::sec_013_the_identity_sources_are_published_signed_with_trust_and_never_go_back,
        );
    }
}
