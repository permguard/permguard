// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane as a Plane of the Host: what it declares, how it composes its facade from
//! the handles the Host registered, and the pass that keeps its lists signed. Its routes, on both
//! transports, are `permguard-authority-plane-server`'s.
//!
//! | Declared                           | Handle                           | Used by                     |
//! | ---------------------------------- | -------------------------------- | --------------------------- |
//! | signs `AccessTokenV1`              | `Signer<AccessTokenV1>`          | the token endpoint, the keys |
//! | signs `StatusListTokenV1`          | `Signer<StatusListTokenV1>`      | the status lists            |
//! | signs `IdentitySourcesV1`              | `Signer<IdentitySourcesV1>`          | the published Identity Sources |
//! | presents `authority.tokens`, `authority.trust` | `RingPresentation`   | the key sets it publishes   |
//! | audit schema [`AuthorityAudit`]    | `AuditHandle<AuthorityAudit>`    | tokens issued and refused   |
//! | mutates `authority.identities`, `authority.tokens`, `authority.identity-sources` | `MutationHandle` | every change |
//! | feeds the token trust              | `AuthorityTrust`                 | this Host's verification    |
//!
//! The Authority Plane knows who it is from its own credential, `authorityPlane.credential`:
//! the one URI SAN of its certificate is its identifier, whose trust domain and partition are
//! everything it governs. In development, with `autogenerate`, provisioning makes it one when none
//! is configured.

use std::sync::{Arc, Mutex, OnceLock};

use anyhow::Result;
use permguard_core::identifier::Identifier;
use permguard_core::planes::discovery::{PlaneId, plane_http_base};
use permguard_core::planes::settings::SETTING_AUTHORITY_GRPC_ADDR;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::composition::{
    AUTHORITY_TOKENS, AUTHORITY_TRUST, AccessTokenV1, Declaration, IdentitySourcesV1,
    StatusListTokenV1,
};

use crate::authority::{Authority, AuthorityAudit, Parts};
use crate::identities::local::LocalDirectory;
use crate::identities::{self, Identity, admin};
use crate::identity_sources::{self, IdentitySource, IdentitySourceKind, local::LocalSources};
use crate::issuing::Issuing;
use crate::ports::{Backends, IdentityDirectory};
use crate::state::{self, Table};
use crate::tokens;

/// The Authority Plane's own identifier: the one URI SAN of its credential's certificate, of the
/// kind `authority-plane` (`permguard_host::credential`). Refused, naming the setting, when there
/// is none, or it says something else.
pub fn own_identifier(config: &permguard_core::Config) -> Result<Identifier, String> {
    permguard_host::credential::own_identifier(config, &permguard_host::credential::AUTHORITY_PLANE)
}

/// How often the lists are signed again and handed to this Host: well within their `ttl`.
const FEED_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
/// How often a token's want of a list or a key is looked for between two feeds (BUG-0336).
const WANTED_POLL: std::time::Duration = std::time::Duration::from_millis(250);
/// How often the lists whose tokens all expired are retired.
const RETIRE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);
/// The single job the retirement of expired lists is (WP-28.2).
const RETIRE_JOB: &str = "authority/retire-lists";

/// The facade, composed once from the Host's handles and shared by whatever serves it and by the
/// plane's pass: `None` when the plane is dormant or could not compose, as the log says why.
#[derive(Default)]
pub struct Composition {
    authority: OnceLock<Option<Arc<Authority>>>,
    /// Why the composition is refused, which fails the start with it: a store of another layout
    /// (SEC-055), or an Identity Source kind served twice.
    refused: OnceLock<String>,
    /// What `module_with` composes the Authority Plane over (`req1-iam-community.md` An Authority
    /// Plane of another product); `None` for Permguard's own, over its local store.
    backends: Option<Backends>,
}

impl Composition {
    /// The Authority Plane over `backends`: the three ports' backends a build gives, and the
    /// Identity Source kinds it serves beside Community's.
    pub fn with(backends: Backends) -> Self {
        Self {
            backends: Some(backends),
            ..Self::default()
        }
    }

    /// The facade under `context`, composed at the first call.
    pub fn authority(&self, context: &PlaneContext<'_>) -> Option<Arc<Authority>> {
        self.authority
            .get_or_init(|| match served_kinds(self.kinds()) {
                Ok(()) => compose(context, &self.refused, self.backends.as_ref()),
                Err(refusal) => {
                    tracing::error!(
                        event.name = "authority.unserved",
                        component = crate::COMPONENT,
                        error = %refusal,
                        "the Authority Plane serves nothing: its composition is refused"
                    );
                    let _ = self.refused.set(refusal);
                    None
                }
            })
            .clone()
    }

    /// Why the composition was refused, when it was: the start fails with it.
    pub fn refused(&self) -> Option<&str> {
        self.refused.get().map(String::as_str)
    }

    /// The Identity Source kinds this composition serves beside Community's: what discovery
    /// declares with their settings' schemas.
    pub fn kinds(&self) -> &[Arc<dyn IdentitySourceKind>] {
        self.backends
            .as_ref()
            .map_or(&[], |backends| backends.kinds.as_slice())
    }
}

/// Refuses a composition that serves a kind twice, Community's three included, or a kind whose
/// name is not `[a-z0-9-]`: a source's `kind` names one kind, and discovery declares each once.
fn served_kinds(added: &[Arc<dyn IdentitySourceKind>]) -> Result<(), String> {
    let mut served: Vec<&str> = vec![
        crate::identity_sources::PERMGUARD,
        crate::identity_sources::X509,
        crate::identity_sources::SPIFFE,
    ];
    for kind in added {
        let name = kind.kind();
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(format!(
                "the Identity Source kind `{name}` is not named `[a-z0-9-]`: a source names its \
                 kind so"
            ));
        }
        if served.contains(&name) {
            return Err(format!(
                "the Identity Source kind `{name}` is served twice: a composition serves each \
                 kind once"
            ));
        }
        served.push(name);
    }
    Ok(())
}

/// The issuer the Authority Plane signs as: where its HTTP listener is reached, its `public_url`,
/// the `url` the Platform Plane publishes for it (`req1-iam-community.md` Every caller has an
/// identifier: `iss` stays the Authority Plane's issuer URL).
pub fn issuer_of(config: &permguard_core::Config) -> Option<String> {
    plane_http_base(config, PlaneId::AUTHORITY)
        .map(|url| permguard_host::authz::authority::normalized(&url))
}

/// Whether the Authority Plane has a listener of its own: without one it is dormant, as every
/// Plane is that is given no address, and serves and signs nothing.
fn listening(config: &permguard_core::Config) -> bool {
    plane_http_base(config, PlaneId::AUTHORITY).is_some()
        || config
            .setting(SETTING_AUTHORITY_GRPC_ADDR)
            .is_some_and(|address| !address.trim().is_empty())
}

/// What opens a space's stores on the shared backend, by its plane id: built by the composition
/// root, which names the concrete stores, and which serves them only at this build's layout
/// ([`crate::layout`]).
pub type OpenSpace = Box<
    dyn Fn(permguard_host::spaces::PlaneId) -> Result<SpaceStores, crate::layout::Unserved>
        + Send
        + Sync,
>;

/// The Authority Plane's state on a backend that is not a volume (iteration 03, WP-28.1): what
/// the composition hands it among the context's extensions, each store opened for the space the
/// Plane runs in, by its plane id, as a volume keeps them under `spaces/<plane_id>/data/`
/// (`req1-iam-community.md` Tenants on the volume).
pub struct AuthorityStores {
    /// Opens the stores of a space, its layout manifest read first and its revision rows made
    /// where it has none yet.
    pub space: OpenSpace,
    /// The database the stores are kept in: what a start completes of the tokens reads the
    /// identities and writes the tokens in one of its units, so an instance that changes them
    /// meanwhile has the unit run again rather than its change read as gone (WP-28.2).
    pub database: permguard_postgres::Database,
    /// Whether the backend does not answer: no token is issued while it does not (BUG-0383).
    pub outage: permguard_host::backend::Outage,
}

/// The stores of one Authority Plane's space.
pub struct SpaceStores {
    pub tokens: Arc<dyn tokens::TokenStore>,
    pub marks: Arc<dyn crate::marks::MarkStore>,
    /// The identities, each with its credentials and its assignments.
    pub identities: Arc<dyn Table<Identity>>,
    pub identity_sources: Arc<dyn Table<IdentitySource>>,
    pub moves: Arc<dyn Table<identities::Move>>,
    /// The Identity Sources' document every replica serves.
    pub published: Arc<dyn Table<crate::authority::Published>>,
    /// The plans of the changes under `operations.dual_control`.
    pub plans: Arc<dyn Table<crate::authority::HeldPlan>>,
    pub revocations: Arc<dyn Table<crate::revocations::Revoked>>,
    /// The partition's Audit and Inventory Planes as this Authority Plane recorded them.
    pub successions: Arc<dyn Table<crate::successions::Held>>,
}

/// The facade under `context`: over `backends` when a build gives them, else over the Authority
/// Plane's own store, the identities and the Identity Sources each a table of it.
fn compose(
    context: &PlaneContext<'_>,
    refused: &OnceLock<String>,
    backends: Option<&Backends>,
) -> Option<Arc<Authority>> {
    let config = context.config();
    if !listening(config) {
        tracing::info!(
            event.name = "authority.dormant",
            component = crate::COMPONENT,
            "the Authority Plane has no listener: it issues nothing in this process"
        );
        return None;
    }
    let fail = |what: &str, error: &dyn std::fmt::Display| {
        tracing::error!(
            event.name = "authority.unserved",
            component = crate::COMPONENT,
            error = %error,
            "the Authority Plane serves nothing: {what}"
        );
    };
    let Some(registration) = crate::handles::registration(context) else {
        fail("no Host registered it", &"no registration");
        return None;
    };
    let Some(issuer) = issuer_of(config) else {
        fail(
            "it has no issuer",
            &"give the Authority Plane an HTTP listener (authorityPlane.public.http)",
        );
        return None;
    };
    let own = match own_identifier(config) {
        Ok(own) => own,
        Err(error) => {
            fail("it does not know its identifier", &error);
            return None;
        }
    };
    // On a shared backend the composition hands the stores over; on files they are this Plane's
    // directory of the volume. Either way the administrator's first secret and an offline mark
    // are files of this instance, beside its configuration (decision X105).
    let backend = context.extension::<AuthorityStores>();
    // On the shared backend every store is the space's, by the plane id the Host registered it
    // with: a Plane the Host gives no space keeps nothing there.
    let space = registration
        .space()
        .map(permguard_host::spaces::Space::plane_id);
    let shared = match &backend {
        None => None,
        Some(stores) => match space {
            None => {
                fail("the Host gives it no space", &"no space");
                return None;
            }
            Some(space) => match (stores.space)(space) {
                Ok(opened) => Some(opened),
                Err(crate::layout::Unserved::Refused) => {
                    let _ = refused.set(crate::layout::REFUSED.to_owned());
                    fail("its store is of another layout", &crate::layout::REFUSED);
                    return None;
                }
                Err(error) => {
                    fail("its state does not open", &error);
                    return None;
                }
            },
        },
    };
    let (dir, options) = match (&shared, registration.state_dir()) {
        (None, Ok(Some(found))) => found,
        (Some(_), _) => match permguard_host::storage::Dir::create_root(
            &config.working_dir().join("planes").join(crate::PLANE),
        ) {
            Ok(dir) => (dir, permguard_host::storage::journal::Options::default()),
            Err(error) => {
                fail("its directory does not open", &error);
                return None;
            }
        },
        (None, Ok(None)) => {
            fail("the Host composes no volume", &"no volume");
            return None;
        }
        (None, Err(error)) => {
            fail("its directory does not open", &error);
            return None;
        }
    };
    // On a volume the manifest is read before anything of the store, and written first into an
    // empty one: a store of another layout is never opened (SEC-055).
    if shared.is_none() {
        let served = registration
            .layout(crate::layout::SUBSYSTEM)
            .map_err(crate::layout::Unserved::from)
            .and_then(|layout| match layout {
                Some(layout) => {
                    crate::layout::on_volume(&layout, &dir, permguard_core::time::unix_now())
                }
                None => Err(crate::layout::Unserved::Unavailable(
                    "the Host composes no volume".to_owned(),
                )),
            });
        match served {
            Ok(()) => {}
            Err(crate::layout::Unserved::Refused) => {
                let _ = refused.set(crate::layout::REFUSED.to_owned());
                fail("its store is of another layout", &crate::layout::REFUSED);
                return None;
            }
            Err(error) => {
                fail("its layout does not read", &error);
                return None;
            }
        }
    }
    // One subsystem: an identity's change and the tokens it ends are one step (decision E26).
    let identities_mutations = registration
        .mutations(identities::DOMAIN)
        .ok()
        .flatten()
        .map(|handle| handle.in_subsystem(crate::PLANE));
    let token_mutations = registration
        .mutations(tokens::DOMAIN)
        .ok()
        .flatten()
        .map(|handle| handle.in_subsystem(crate::PLANE));
    let source_mutations = registration
        .mutations(identity_sources::DOMAIN)
        .ok()
        .flatten()
        .map(|handle| handle.in_subsystem(crate::PLANE));
    let plans_mutations = registration
        .mutations(crate::authority::PLANS_DOMAIN)
        .ok()
        .flatten()
        .map(|handle| handle.in_subsystem(crate::PLANE));
    let revocation_mutations = registration
        .mutations(crate::revocations::DOMAIN)
        .ok()
        .flatten()
        .map(|handle| handle.in_subsystem(crate::PLANE));
    let succession_mutations = registration
        .mutations(crate::successions::DOMAIN)
        .ok()
        .flatten()
        .map(|handle| handle.in_subsystem(crate::PLANE));
    type Stores = (
        Arc<dyn tokens::TokenStore>,
        Arc<dyn Table<Identity>>,
        Arc<dyn Table<IdentitySource>>,
        Arc<dyn Table<identities::Move>>,
        crate::security::Counter,
        Arc<dyn Table<crate::authority::Published>>,
        Arc<dyn Table<crate::authority::HeldPlan>>,
        Arc<dyn Table<crate::revocations::Revoked>>,
        Arc<dyn Table<crate::successions::Held>>,
    );
    // The space's `security_seq` is the Host's row of the space, on either backend.
    let Some(security) = registration.security_seq().map(crate::security::Counter) else {
        fail(
            "its state does not open",
            &"its space keeps no security_seq",
        );
        return None;
    };
    let (
        registry,
        identities_table,
        sources,
        moves,
        security,
        published,
        plans,
        revocations,
        successions,
    ): Stores = match &shared {
        Some(stores) => (
            Arc::clone(&stores.tokens),
            Arc::clone(&stores.identities),
            Arc::clone(&stores.identity_sources),
            Arc::clone(&stores.moves),
            security.clone(),
            Arc::clone(&stores.published),
            Arc::clone(&stores.plans),
            Arc::clone(&stores.revocations),
            Arc::clone(&stores.successions),
        ),
        None => {
            let opened = (|| {
                let registry = tokens::files::FileTokens::open(&dir, options)
                    .map_err(|error| format!("its tokens do not open: {error}"))?
                    .0;
                let identities = state::files::FileTable::<Identity>::of_tenants(
                    &dir,
                    identities::DIRECTORY,
                    options,
                )
                .map_err(|error| format!("its identities do not open: {error}"))?
                .0;
                let sources = state::files::FileTable::<IdentitySource>::of_tenants(
                    &dir,
                    identity_sources::STORE,
                    options,
                )
                .map_err(|error| format!("its Identity Sources do not open: {error}"))?
                .0;
                let moves = state::files::FileTable::<identities::Move>::open(
                    &dir,
                    identities::MOVES_DIRECTORY,
                    options,
                )
                .map_err(|error| format!("its moves do not open: {error}"))?
                .0;
                let published = state::files::FileTable::<crate::authority::Published>::open(
                    &dir,
                    crate::authority::PUBLISHED_DIRECTORY,
                    options,
                )
                .map_err(|error| format!("its published Identity Sources do not open: {error}"))?
                .0;
                let plans = state::files::FileTable::<crate::authority::HeldPlan>::open(
                    &dir,
                    crate::authority::PLANS_DIRECTORY,
                    options,
                )
                .map_err(|error| format!("its plans do not open: {error}"))?
                .0;
                let revocations = state::files::FileTable::<crate::revocations::Revoked>::open(
                    &dir,
                    crate::revocations::DIRECTORY,
                    options,
                )
                .map_err(|error| format!("its revocations do not open: {error}"))?
                .0;
                let successions = state::files::FileTable::<crate::successions::Held>::open(
                    &dir,
                    crate::successions::DIRECTORY,
                    options,
                )
                .map_err(|error| format!("its successions do not open: {error}"))?
                .0;
                Ok::<Stores, String>((
                    registry as _,
                    identities as _,
                    sources as _,
                    moves as _,
                    security.clone(),
                    published as _,
                    plans as _,
                    revocations as _,
                    successions as _,
                ))
            })();
            match opened {
                Ok(opened) => opened,
                Err(error) => {
                    fail("its state does not open", &error);
                    return None;
                }
            }
        }
    };
    // The three ports: a build's own backends, or the local store's.
    let backends = match backends {
        Some(backends) => backends.clone(),
        None => Backends {
            identities: Arc::new(LocalDirectory::new(identities_table)),
            identity_sources: Arc::new(LocalSources::new(sources)),
            permissions: Arc::new(crate::permissions::Catalogue),
            kinds: Vec::new(),
        },
    };
    let directory = Arc::clone(&backends.identities);
    let sources = Arc::clone(&backends.identity_sources);
    // A change a crash left open is committed or failed before anything reads the state.
    if let Some(handle) = &identities_mutations
        && let Err(error) = handle.recover(&identities::Recovering(&*directory))
    {
        fail(
            "the identities' changes a crash left open do not resolve",
            &error,
        );
        return None;
    }
    if let Some(handle) = &token_mutations
        && let Err(error) = handle.recover(&tokens::Recovering(&*registry))
    {
        fail(
            "the token revocations a crash left open do not resolve",
            &error,
        );
        return None;
    }
    if let Some(handle) = &source_mutations
        && let Err(error) = handle.recover(&identity_sources::Recovering(&*sources))
    {
        fail(
            "the Identity Sources' changes a crash left open do not resolve",
            &error,
        );
        return None;
    }
    if let Some(handle) = &plans_mutations
        && let Err(error) = handle.recover(&state::Recovering {
            domain: crate::authority::PLANS_DOMAIN,
            table: &*plans,
        })
    {
        fail("the plans a crash left open do not resolve", &error);
        return None;
    }
    if let Some(handle) = &revocation_mutations
        && let Err(error) = handle.recover(&state::Recovering {
            domain: crate::revocations::DOMAIN,
            table: &*revocations,
        })
    {
        fail("the revocations a crash left open do not resolve", &error);
        return None;
    }
    if let Some(handle) = &succession_mutations
        && let Err(error) = handle.recover(&state::Recovering {
            domain: crate::successions::DOMAIN,
            table: &*successions,
        })
    {
        fail("the successions a crash left open do not resolve", &error);
        return None;
    }
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        config.time_max_clock_skew(),
    ));
    // A development Authority Plane, proved by the local CA provisioning made, registers that CA
    // as the source `local` at its first start and makes the identities it proves.
    if let Err(error) = seed_development(config, &own, &directory, &*sources, time.now_secs()) {
        fail("its development identities are not seeded", &error);
        return None;
    }
    // What a change of an identity, of the Identity Sources or a revocation left to do of its tokens
    // is done before anything is served.
    let now = time.now_secs();
    let completing = || {
        let mut completed = crate::completion::complete_tokens(&*directory, &*registry, now)?;
        completed.invalidated +=
            crate::completion::complete_revocations(&*registry, &*sources, &*revocations, now)?;
        Ok::<_, String>(completed)
    };
    let completion = match &backend {
        Some(stores) => stores
            .database
            // A statement the database failed, one it could not serialize among them, is the
            // unit's failure, so the unit is run again; only the completion's own refusal is one.
            .transaction(|unit| {
                completing().map_err(|refusal| match unit.failure() {
                    Some(failed) => permguard_postgres::Failure::Db(failed),
                    None => permguard_postgres::Failure::Refused(refusal),
                })
            })
            .map_err(|error| error.to_string())
            .and_then(|completed| completed),
        None => completing(),
    };
    let completed = match completion {
        Ok(completed) if completed.is_empty() => None,
        Ok(completed) => {
            tracing::warn!(
                event.name = "authority.tokens_completed",
                component = crate::COMPONENT,
                invalidated = completed.invalidated,
                "tokens a change of their identity had left as they were now are as it says"
            );
            Some(completed)
        }
        Err(error) => {
            fail(
                "the tokens a change of their identity left to revoke are not completed",
                &error,
            );
            return None;
        }
    };
    // The space's row of the issuing revision on the shared backend.
    let issuing = match (&backend, space) {
        (Some(stores), Some(space)) => Issuing::Database(stores.database.clone(), space),
        _ => Issuing::volume(),
    };
    match admin::ensure(&*directory, &issuing, &own, dir.path(), time.now_secs()) {
        Ok(Some(access_key)) => tracing::warn!(
            event.name = "authority.admin_created",
            component = crate::COMPONENT,
            access_key = %access_key,
            file = %dir.path().join(admin::KEY_FILE).display(),
            "the administrator `admin` is made: its first credential's secret is in the file \
             named, readable by its owner alone; move it somewhere safe and delete the file"
        ),
        Ok(None) => {}
        Err(error) => {
            fail("the administrator could not be made", &error);
            return None;
        }
    }
    let offline = admin::offline_mark(dir.path());
    let signer = |what: &str| {
        tracing::warn!(
            event.name = "authority.unsigned",
            component = crate::COMPONENT,
            "no authority.tokens ring is composed: the Authority Plane issues no {what}"
        );
    };
    // The operations of Planes' own a scope may name: those the Planes beside it declared, and
    // those `authorityPlane.operations` lists for Planes elsewhere (HX-6).
    let mut plane_operations: std::collections::BTreeSet<String> = context
        .extension::<permguard_core::authz::operations::Known>()
        .map(|known| {
            known
                .planes()
                .iter()
                .map(|operation| operation.name.to_owned())
                .collect()
        })
        .unwrap_or_default();
    match permguard_core::planes::settings::authority_operations(config) {
        Ok(listed) => plane_operations.extend(listed),
        Err(error) => {
            fail("authorityPlane.operations does not read", &error);
            return None;
        }
    }
    let token_signer = registration.signer::<AccessTokenV1>().ok().flatten();
    if token_signer.is_none() {
        signer("token");
    }
    let list_signer = registration.signer::<StatusListTokenV1>().ok().flatten();
    // The key sets and the Identity Sources are published with the `trust` ring and the Host's
    // presentation of both sets: without either, nothing is published, and no Plane elsewhere
    // takes a key set.
    let publishing = match (
        registration.signer::<IdentitySourcesV1>().ok().flatten(),
        registration
            .ring_presentation(AUTHORITY_TOKENS)
            .ok()
            .flatten(),
        registration
            .ring_presentation(AUTHORITY_TRUST)
            .ok()
            .flatten(),
    ) {
        (Some(signer), Some(tokens), Some(trust)) => Some(crate::authority::Publishing {
            signer,
            tokens,
            trust,
            published,
        }),
        _ => {
            tracing::warn!(
                event.name = "authority.unpublished",
                component = crate::COMPONENT,
                "no authority.trust ring, or no Host identity presenting the key sets, is \
                 composed: the Authority Plane publishes neither its key sets nor its Identity Sources"
            );
            None
        }
    };
    let audit = registration.audit::<AuthorityAudit>().ok().flatten();

    let authority = match Authority::new(Parts {
        own,
        registry,
        identities: directory,
        identity_sources: sources,
        permissions: backends.permissions,
        moves,
        security,
        plans,
        revocations,
        // The token endpoint's DPoP nonce and `jti` cache, new at every start: a proof made
        // before a restart is void.
        dpop: Arc::new(permguard_host::authz::dpop::Replica::new(
            permguard_host::authz::dpop::Settings::of(config),
            context.metrics().clone(),
            time.now_secs(),
        )),
        issuing,
        tokens: token_signer,
        lists: list_signer,
        publishing,
        issuer: issuer.clone(),
        profile: config.assurance().profile(),
        authorization: registration.authorization(),
        mutations: identities_mutations,
        audit: audit.clone(),
        trust: registration.authority_trust(),
        time,
        marks: match &shared {
            Some(stores) => Some(Arc::clone(&stores.marks)),
            // Beside the lists they mark, at the space's root (Files on the volume).
            None => permguard_host::storage::Dir::open(dir.path())
                .and_then(|dir| dir.subdir(crate::tokens::files::LISTS, true))
                .ok()
                .map(|dir| {
                    Arc::new(crate::marks::files::FileMarks::new(dir))
                        as Arc<dyn crate::marks::MarkStore>
                }),
        },
        plane_operations,
        directory: Arc::new(permguard_core::extension::FixedTenants),
        policy: Arc::new(permguard_core::extension::TenantBound),
        admission: Arc::new(permguard_core::extension::AdmitAll),
        kinds: backends.kinds,
        // The platform record its Host holds, and the restore its volume records.
        platform: context.extension::<permguard_host::platform::HeldPlatform>(),
        successions: Some(successions),
        restored: context
            .extension::<permguard_host::restore::Restored>()
            .map(|restored| restored.0),
        max_staleness: config.revocation_max_staleness().as_secs(),
        max_clock_skew: config.time_max_clock_skew().as_secs(),
        dual_control: config
            .assurance()
            .requires(permguard_core::assurance::Control::OperationsDualControl),
    }) {
        Ok(authority) => {
            let mut authority = match &backend {
                Some(stores) => authority.with_outage(stores.outage.clone()),
                None => authority,
            };
            if let Some(witness) =
                permguard_host::audit::witness::SpaceWitness::of_plane(context, &registration)
            {
                authority.witness_with(witness);
            }
            Arc::new(authority)
        }
        Err(error) => {
            fail("its status lists do not read", &error);
            return None;
        }
    };
    authority.feed_trust();
    // Its token listener asks a client certificate under the sources it holds from the start.
    authority.follow_identity_sources();
    // A deleted tenant's credentials, revoked and removed under `gc.manage` on
    // `plane/authority/tenant/<tenant>` (Tenants on the volume, deleting a tenant; D-885).
    if let Err(error) = registration.provide_gc_job(
        permguard_host::gc::TENANT,
        Arc::new(crate::deletion::TenantJob {
            authority: Arc::clone(&authority),
        }),
    ) {
        tracing::error!(
            event.name = "gc.job_unprovided",
            component = crate::COMPONENT,
            error = %error,
            "the deletion of a tenant's credentials is not served by this plane"
        );
    }
    // Each platform record its Host holds, recorded as the succession it declares (Changing the
    // Audit Plane, step 4): at once from the record held, then at every document read.
    if let Some(platform) = context.extension::<permguard_host::platform::HeldPlatform>() {
        let following = Arc::downgrade(&authority);
        let reading = Arc::downgrade(&platform);
        platform.follow(Box::new(move |record| {
            let (Some(authority), Some(platform)) = (following.upgrade(), reading.upgrade()) else {
                return;
            };
            if let Err(error) = authority.follow_platform(record, platform.fetched()) {
                tracing::warn!(
                    event.name = "authority.platform_unrecorded",
                    component = crate::COMPONENT,
                    error = ?error,
                    "what the platform record declares is not recorded: no token toward a new \
                     Audit or Inventory Plane until it is"
                );
            }
        }));
    }
    // What the start changed of the tokens is in the trail, beside the log line.
    if let (Some(completed), Some(audit)) = (completed, audit.clone()) {
        tokio::spawn(async move {
            let facts = [(
                "invalidated",
                permguard_core::Fact::Uint(completed.invalidated as u64),
            )];
            let event = permguard_core::AuditEvent::new(
                permguard_host::audit::AUDIT_TOKENS_COMPLETED,
                permguard_core::Subject::System(crate::completion::BY),
            )
            .on("tokens")
            .with_facts(&facts);
            let _ = audit.record_event(&event).await;
        });
    }
    if let (Some(access_key), Some(audit)) = (offline, audit) {
        let plane_dir = dir.path().to_path_buf();
        tokio::spawn(async move {
            let facts = [("access_key_id", permguard_core::Fact::Text(&access_key))];
            let event = permguard_core::AuditEvent::new(
                identities::actions::RECOVERED,
                permguard_core::Subject::System("offline"),
            )
            .on("administration/admin")
            .with_facts(&facts);
            // The mark goes once its record is in the trail; a record not written is said, and
            // the next start writes it (BUG-0348).
            match audit.record_event(&event).await {
                Ok(()) => {
                    if let Err(error) = admin::clear_offline_mark(&plane_dir) {
                        tracing::warn!(
                            event.name = "authority.admin.recovered_mark_kept",
                            component = crate::COMPONENT,
                            error = %error,
                            "the credential `recover` made is recorded and its mark could not be \
                             removed: the next start records it again"
                        );
                    }
                }
                Err(refused) => tracing::warn!(
                    event.name = "authority.admin.recovered_unrecorded",
                    component = crate::COMPONENT,
                    access_key = %access_key,
                    error = %refused,
                    "the credential `recover` made for `admin` could not be recorded in the audit \
                     trail: the next start tries again"
                ),
            }
        });
    }
    tracing::info!(
        event.name = "authority.serving",
        component = crate::COMPONENT,
        issuer = %issuer,
        identities = authority.identities().all().map(|held| held.len()).unwrap_or_default(),
        "the Authority Plane issues tokens"
    );
    Some(authority)
}

/// Seeds the local source and the two development identities (`req1-iam-community.md` What goes
/// away), when this Authority Plane is development's: `autogenerate` under the `development`
/// profile, its credential the one provisioning made, naming the development identifier the two
/// people are under, the local CA on the volume. Any other Authority Plane seeds nothing: its
/// sources and identities come from its API and `authority bootstrap`.
fn seed_development(
    config: &permguard_core::Config,
    own: &Identifier,
    directory: &Arc<dyn IdentityDirectory>,
    sources: &dyn crate::ports::IdentitySourceRegistry,
    now: u64,
) -> Result<(), String> {
    use permguard_core::planes::settings::{PlaneSettingKeys, plane_credential};

    let development = config.autogenerate()
        && config.assurance().profile() == permguard_core::assurance::AssuranceProfile::Development
        && plane_credential(config, PlaneSettingKeys::AUTHORITY)
            .map_err(|error| format!("{error:#}"))?
            .is_none()
        && permguard_host::credential::AUTHORITY_PLANE.development_identifier
            == Some(own.to_string().as_str());
    let (anchor, crl) = (
        config.working_dir().join(crate::development::LOCAL_CA.0),
        config.working_dir().join(crate::development::LOCAL_CA.1),
    );
    if !development || !anchor.is_file() {
        return Ok(());
    }
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path)
            .map_err(|error| format!("reading {}: {error}", path.display()))
    };
    let seeded =
        crate::development::seed(own, directory, sources, &read(&anchor)?, &read(&crl)?, now)
            .map_err(|error| error.to_string())?;
    if seeded == crate::development::Seeded::Now {
        let [administrator, developer] = crate::development::identities();
        tracing::warn!(
            event.name = "authority.development_seeded",
            component = crate::COMPONENT,
            identity_source = crate::development::LOCAL,
            administrator = %administrator,
            developer = %developer,
            "the local CA is the Identity Source `local`, proving the development administrator \
             and developer: a development volume only"
        );
    }
    Ok(())
}

/// What the Authority Plane declares to the Host: the three artifacts it signs, the two key sets
/// it publishes with the Host's presentation, its audit schema, the domains it mutates, and the
/// token trust it feeds.
pub fn declaration(_config: &permguard_core::Config) -> Declaration {
    Declaration::new(crate::PLANE)
        .signs::<AccessTokenV1>()
        .signs::<StatusListTokenV1>()
        .signs::<IdentitySourcesV1>()
        .presents_ring(AUTHORITY_TOKENS)
        .presents_ring(AUTHORITY_TRUST)
        .audits::<AuthorityAudit>()
        .mutates(identities::DOMAIN)
        .mutates(tokens::DOMAIN)
        .mutates(identity_sources::DOMAIN)
        .mutates(crate::authority::PLANS_DOMAIN)
        .mutates(crate::revocations::DOMAIN)
        .mutates(crate::successions::DOMAIN)
        .provides_gc_job(permguard_host::gc::TENANT)
        .feeds_token_trust()
        .lays_out(crate::layout::SUBSYSTEM, crate::layout::VERSION)
}

/// Whether the Authority Plane, though selected, has nothing to serve under `config`.
pub fn dormant(config: &permguard_core::Config) -> bool {
    !listening(config)
}

/// What the Authority Plane requires of a configuration before the process starts: an issuer, its
/// own credential, and TLS for every secret key outside `development`.
pub fn startup_check(config: &permguard_core::Config) -> anyhow::Result<()> {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::planes::settings::{
        SETTING_AUTHORITY_HTTP_TLS_CERT, SETTING_AUTHORITY_HTTP_TLS_TERMINATED_UPSTREAM,
    };

    if issuer_of(config).is_none() {
        anyhow::bail!(
            "the Authority Plane has no issuer: give it an HTTP listener \
             (authorityPlane.public.http), reached at the `url` the Platform Plane publishes"
        );
    }
    // Who it is, from its credential: provisioning writes it after this check in development.
    if !config.autogenerate()
        && let Err(error) = own_identifier(config)
    {
        anyhow::bail!(error);
    }
    // A list naming what no Plane may declare is a typo, refused before anything binds (HX-6).
    permguard_core::planes::settings::authority_operations(config)?;
    // A secret key crosses only TLS outside `development` (`2-security/8` Profiles).
    let profile = config.assurance().profile();
    let tls = config.setting(SETTING_AUTHORITY_HTTP_TLS_CERT).is_some()
        || config.public_tls().is_some()
        || config
            .setting(SETTING_AUTHORITY_HTTP_TLS_TERMINATED_UPSTREAM)
            .is_some_and(|value| value.trim() == "true")
        || config.public_tls_terminated_upstream();
    if profile != AssuranceProfile::Development && !tls {
        anyhow::bail!(
            "the `{}` profile sends a secret key over TLS only: give the Authority Plane TLS \
             material (authorityPlane.public.http.tls or public.tls)",
            profile.as_str()
        );
    }
    asks_without_requiring(config)
}

/// The Authority Plane's own listener asks for a client certificate without requiring one
/// (`req1-iam-community.md` Who can use mTLS): certificates and SVIDs come with one, access keys
/// without, and a Host verifying its tokens in another process fetches its key set and status
/// lists with none (BUG-0487). `client_auth: credential` would close all three to them, so it is
/// refused before anything binds, naming the setting.
fn asks_without_requiring(config: &permguard_core::Config) -> anyhow::Result<()> {
    use permguard_core::planes::settings::{PlaneEndpointKeys, PlaneSettingKeys, tls_for};

    let endpoints: [(&str, PlaneEndpointKeys); 2] = [
        (
            "authorityPlane.public.http",
            PlaneSettingKeys::AUTHORITY.http(),
        ),
        (
            "authorityPlane.public.grpc",
            PlaneSettingKeys::AUTHORITY.grpc(),
        ),
    ];
    for (section, keys) in endpoints {
        let Some(address) = permguard_core::planes::PlaneAddress::setting(keys.enabled, keys.addr)
            .resolve(config)?
        else {
            continue;
        };
        if let Some(tls) = tls_for(config, keys.tls)?
            && tls.is_mutual()
        {
            anyhow::bail!(
                "the Authority Plane listener {section} ({address}) is `client_auth: \
                 credential`: its own listener asks for a client certificate without requiring \
                 one, so access keys reach the token endpoint and a Host verifying its tokens \
                 elsewhere fetches its key set and status lists; remove {} (or \
                 public.tls.client_auth for a listener that takes public.tls)",
                keys.tls.client_auth
            );
        }
    }
    Ok(())
}

/// How the server package gives the trust fetcher its network, under the egress rules of a
/// configuration: the domain opens no connection.
pub type FetchOf = fn(crate::fetcher::Egress) -> anyhow::Result<Arc<dyn crate::fetcher::Fetch>>;

/// The Authority Plane's background work: the pass that keeps its lists signed, and the trust
/// fetcher, reading through the network `fetch` gives.
pub fn services(composition: &Arc<Composition>, fetch: FetchOf) -> Vec<Box<dyn PlaneTask>> {
    vec![
        Box::new(ListsService {
            composition: Arc::clone(composition),
            task: Mutex::new(None),
        }),
        Box::new(FetcherService {
            composition: Arc::clone(composition),
            fetch,
            task: Mutex::new(None),
        }),
    ]
}

/// The trust fetcher (`req1-iam-community.md` The bundle: an endpoint or a fixed root): reads the
/// bundles and CRLs of the Identity Sources from their addresses, under `authorityPlane.egress.allow`.
struct FetcherService {
    composition: Arc<Composition>,
    fetch: FetchOf,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PlaneTask for FetcherService {
    fn name(&self) -> &'static str {
        "authority-trust-fetcher"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let Some(authority) = self.composition.authority(context) else {
                return Ok(());
            };
            let fetcher = (self.fetch)(crate::fetcher::Egress::of(context.config())?)?;
            let task = tokio::spawn(crate::fetcher::run(authority, fetcher));
            *self
                .task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if let Some(task) = self
                .task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                task.abort();
            }
            Ok(())
        })
    }
}

/// The pass that keeps the lists signed within their `ttl`, hands them to this Host, and retires
/// the lists whose tokens all expired.
struct ListsService {
    composition: Arc<Composition>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PlaneTask for ListsService {
    fn name(&self) -> &'static str {
        "authority-lists"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let Some(authority) = self.composition.authority(context) else {
                // A store of another layout, or a kind served twice, is refused at start.
                if let Some(refused) = self.composition.refused() {
                    anyhow::bail!("{refused}");
                }
                return Ok(());
            };
            // The retirement of expired lists is one instance's at a time (WP-28.2); what every
            // instance verifies with is fed by each.
            let jobs = context
                .extension::<permguard_host::jobs::Jobs>()
                .map_or_else(permguard_host::jobs::Jobs::on_volume, |jobs| {
                    permguard_host::jobs::Jobs::clone(&jobs)
                });
            let task = tokio::spawn(async move {
                let mut retired_at = std::time::Instant::now();
                loop {
                    // At the latest every FEED_EVERY; at once when a token named a list or a key
                    // this Host does not hold, as one another instance issued does (WP-28.7).
                    let due = std::time::Instant::now() + FEED_EVERY;
                    while std::time::Instant::now() < due {
                        tokio::time::sleep(WANTED_POLL).await;
                        if authority.trust_wanted() {
                            break;
                        }
                    }
                    let (feeding, jobs) = (Arc::clone(&authority), jobs.clone());
                    let retire = retired_at.elapsed() >= RETIRE_EVERY;
                    if retire {
                        retired_at = std::time::Instant::now();
                    }
                    let _ = tokio::task::spawn_blocking(move || {
                        if retire {
                            jobs.run(RETIRE_JOB, RETIRE_EVERY, &mut || {
                                let retired = feeding.retire_expired();
                                if let Err(refusal) = &retired {
                                    tracing::warn!(
                                        event.name = "authority.retire_failed",
                                        component = crate::COMPONENT,
                                        refusal = ?refusal,
                                        "the expired status lists could not be retired"
                                    );
                                }
                                retired.is_ok()
                            });
                        }
                        feeding.feed_trust();
                        // A change another replica made reaches this one's token listener too.
                        feeding.follow_identity_sources();
                    })
                    .await;
                }
            });
            *self
                .task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if let Some(task) = self
                .task
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                task.abort();
            }
            Ok(())
        })
    }
}

/// When the Authority Plane of this process serves.
#[cfg(test)]
mod dormancy_tests {
    #![allow(clippy::expect_used)]

    use permguard_core::planes::settings::{PlaneSettingKeys, SETTING_AUTHORITY_HTTP_ADDR};
    use permguard_core::{BuildSettings, Config};

    use super::dormant;

    pub(super) fn config_with(pairs: &[(&str, &str)]) -> Config {
        let declared = PlaneSettingKeys::AUTHORITY.settings();
        Config::from_layers(
            BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
            declared,
            permguard_core::config::Layers {
                file: pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    }

    #[test]
    fn an_authority_plane_with_a_listener_serves() {
        assert!(!dormant(&config_with(&[(
            SETTING_AUTHORITY_HTTP_ADDR,
            "127.0.0.1:8443"
        )])));
    }

    #[test]
    fn an_authority_plane_with_no_listener_is_dormant() {
        assert!(dormant(&config_with(&[])));
    }
}

/// BUG-0487: a Host verifying the tokens elsewhere fetches the key set and the lists with no
/// certificate, so a listener that requires one is refused before anything binds.
#[cfg(test)]
mod verifier_tests {
    #![allow(clippy::expect_used)]

    use permguard_core::planes::settings::{
        SETTING_AUTHORITY_GRPC_ADDR, SETTING_AUTHORITY_GRPC_TLS_CERT,
        SETTING_AUTHORITY_GRPC_TLS_CLIENT_AUTH, SETTING_AUTHORITY_GRPC_TLS_KEY,
        SETTING_AUTHORITY_HTTP_ADDR, SETTING_AUTHORITY_HTTP_TLS_CERT,
        SETTING_AUTHORITY_HTTP_TLS_KEY,
    };

    use super::dormancy_tests::config_with;
    use super::{own_identifier, startup_check};

    /// A credential of `uri` on disk, signed by a CA of the tests: the certificate's path and
    /// its key's, as settings.
    fn credential(tag: &str, uri: &str) -> [(&'static str, String); 2] {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-credential-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let ca = permguard_host::x509::testing::Ca::new("acme CA", None);
        let (der, key) = ca.attest(uri);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(&der)
            }
        );
        std::fs::write(root.join("ap.pem"), pem).expect("written");
        std::fs::write(root.join("ap.key"), key.serialize_pem()).expect("written");
        let keys = permguard_core::planes::settings::AUTHORITY_CREDENTIAL;
        [
            (keys.cert, root.join("ap.pem").display().to_string()),
            (keys.key, root.join("ap.key").display().to_string()),
        ]
    }

    /// The Authority Plane's identifier is the one URI SAN of its credential, of its kind; with
    /// none, or another kind's, it does not start.
    #[test]
    fn the_authority_plane_knows_its_identifier_from_its_credential() {
        const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";
        let own = credential("own", AP);
        let pairs: Vec<(&str, &str)> = own
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        assert_eq!(
            own_identifier(&config_with(&pairs))
                .expect("an identifier")
                .to_string(),
            AP
        );
        assert!(own_identifier(&config_with(&[])).is_err(), "no credential");
        let other = credential(
            "other",
            "permguard://acme.com/global/eu-west-1/control-plane/billing",
        );
        let pairs: Vec<(&str, &str)> = other
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        assert!(
            own_identifier(&config_with(&pairs)).is_err(),
            "another kind's"
        );
    }

    const LISTENERS: [(&str, &str); 6] = [
        (SETTING_AUTHORITY_HTTP_ADDR, "127.0.0.1:8443"),
        (SETTING_AUTHORITY_HTTP_TLS_CERT, "tls/server.pem"),
        (SETTING_AUTHORITY_HTTP_TLS_KEY, "tls/server.key"),
        (SETTING_AUTHORITY_GRPC_ADDR, "127.0.0.1:8444"),
        (SETTING_AUTHORITY_GRPC_TLS_CERT, "tls/server.pem"),
        (SETTING_AUTHORITY_GRPC_TLS_KEY, "tls/server.key"),
    ];

    /// `req1-iam-community.md` Who can use mTLS: the Authority Plane's own listener asks for a
    /// certificate without requiring one, so `client_auth: credential` on it is refused naming
    /// the setting; `none` or nothing starts.
    #[test]
    fn a_listener_requiring_a_client_certificate_is_refused_naming_its_setting() {
        let own = credential(
            "listener",
            "permguard://acme.com/global/eu-west-1/authority-plane",
        );
        let mut listeners = LISTENERS.to_vec();
        listeners.extend(own.iter().map(|(key, value)| (*key, value.as_str())));
        let mut pairs = listeners.clone();
        pairs.push((SETTING_AUTHORITY_GRPC_TLS_CLIENT_AUTH, "credential"));
        let refused = startup_check(&config_with(&pairs)).expect_err("credential refused");
        let message = format!("{refused:#}");
        assert!(message.contains("authorityPlane.public.grpc"), "{message}");
        assert!(
            message.contains(SETTING_AUTHORITY_GRPC_TLS_CLIENT_AUTH),
            "{message}"
        );

        let mut none = listeners.clone();
        none.push((SETTING_AUTHORITY_GRPC_TLS_CLIENT_AUTH, "none"));
        startup_check(&config_with(&none)).expect("TLS: the listener asks by itself");
        startup_check(&config_with(&listeners)).expect("nothing stated, nothing required");
    }
}
