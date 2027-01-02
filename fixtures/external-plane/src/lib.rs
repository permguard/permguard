// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A server assembled outside the Permguard workspace, and the template a new Nitro host starts
//! from: a Plane of its own, registered beside the open-source Data Plane in a server built from
//! the kit, `permguard-server` with no feature.
//!
//! The Plane writes its business and declares what it needs; the kit gives it the rest.
//!
//! | The Plane writes                         | The kit gives it                                   |
//! | ---------------------------------------- | -------------------------------------------------- |
//! | its id, its routes, its background tasks | listeners, TLS, ordered start and stop             |
//! | the OpenAPI document of its routes       | admission: a route no document states never starts |
//! | its section's keys ([`settings::KEYS`])  | layered configuration: file, environment, flags    |
//! | a typed business section                 | parsing and validation before anything starts      |
//! | a ring of its own and its custody rule   | the ring opened, rotated and published             |
//! | an artifact signed under that ring       | the protected header and the signature             |
//! | what it keeps of its own                 | opened in its space, handed back to it alone       |
//! | a stream of its own under that ring      | run, shown and verified as Permguard's are         |
//! | an audit schema                          | the Host's audit trail, refusing undeclared actions |
//! | the operations its routes authorize      | tokens and public grants decided by the Host       |
//! | the contract of a task of its own        | granted, approved and leased as Permguard's are    |
//! | nothing                                  | discovery, health, metrics, the volume             |
//!
//! Everything it touches is public: [`PlaneModule`] for what a Plane serves, declares and runs,
//! [`PlaneServer`] to register Planes and compose the server, and `App::serve_until` to run it on
//! a runtime the program owns, until the program says stop. No source of the workspace is
//! changed, copied or reached around.

#![forbid(unsafe_code)]

pub mod evidence;
pub mod journal;
pub mod receipts;
pub mod reports;
pub mod routes;
pub mod settings;
#[cfg(feature = "postgresql-s3")]
pub mod table;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use permguard_core::authz::operations::{Class, PlaneOperation};
use permguard_core::planes::settings::PlaneSection;
use permguard_core::{BoxFuture, PlaneContext, PlaneTask, ProductIdentity};
use permguard_host::composition::{Declaration, HostPart, Opened, Opening, Registration, RingCustody};
use permguard_host::tasks::contracts::ContractRole;
use permguard_host::streams::StreamVerifier;
use permguard_server::{App, HostSurface};
use permguard_server::plane::{PlaneModule, PlaneServer, Routes, build_settings};

use crate::evidence::{FixtureAudit, RING, ReceiptV1};
use crate::receipts::Receipts;
use crate::reports::REPORT;
use crate::settings::FixtureSettings;

/// The Plane's id, as `runtime.planes` would name it.
pub const PLANE: &str = "fixture";

/// The Plane's name in documents and logs.
pub const COMPONENT: &str = "fixture-plane";

/// What `POST /fixture/v1/receipts` requires on `plane/fixture`: a write, so a public grant names
/// it only under the `development` profile, and a token's scope anywhere.
pub const ISSUE_RECEIPT: PlaneOperation =
    PlaneOperation::new("fixture.receipt.issue", Class::Write);

/// A Plane the workspace does not know: its routes, one background task, one declaration.
pub struct FixturePlane {
    /// Set once the Plane's background task has started, cleared when it stops.
    pub working: Arc<AtomicBool>,
}

/// The memberships of the Host, as a Plane brings them.
struct Memberships;

impl HostSurface for Memberships {
    fn part(&self) -> Arc<dyn HostPart> {
        permguard_membership::part()
    }
}

impl PlaneModule for FixturePlane {
    fn id(&self) -> &'static str {
        PLANE
    }

    fn component(&self) -> &'static str {
        COMPONENT
    }

    fn description(&self) -> &'static str {
        "fixture Plane"
    }

    /// The memberships its own task is granted in, and the reads of its stream.
    fn host_surfaces(&self) -> Vec<Arc<dyn HostSurface>> {
        vec![
            permguard_server::plane::stream_reads(),
            Arc::new(Memberships),
        ]
    }

    /// The section its listeners are read from, `fixturePlane:` in the file.
    fn section(&self) -> Option<PlaneSection> {
        Some(settings::SECTION)
    }

    fn http_routes(&self, context: &PlaneContext<'_>) -> Routes {
        routes::routes(context)
    }

    fn grpc_routes(&self, _: &PlaneContext<'_>) -> Routes {
        Routes::new()
    }

    /// Who may ask each route, which the server holds the routes to before a listener binds.
    fn contracts(&self) -> Vec<&'static str> {
        vec![include_str!("../contracts/fixture.json")]
    }

    /// What it keeps, opened before it serves: the routes read it back with `PlaneContext::state`.
    fn open(&self, opening: &Opening<'_>) -> anyhow::Result<Opened> {
        Ok(Opened::with_state(Receipts::open(opening)?).with_streams(journal::open(opening)?))
    }

    /// What `streams verify` checks a copy of its stream with, in a binary with a command line.
    fn stream_verifier(&self) -> Option<Box<dyn StreamVerifier>> {
        journal::verifier()
    }

    fn services(&self) -> Vec<Box<dyn PlaneTask>> {
        vec![Box::new(Working(Arc::clone(&self.working)))]
    }

    /// What the Plane asks of the Host, which the Host registers and answers handles for: a ring
    /// of its own, kept as the open-source Planes' are, a signer for its receipts under it, the ring's
    /// public keys, its audit schema, the operation its receipts route authorizes, the
    /// coordinator's side of its own task, and the stream it writes.
    fn declaration(&self, config: &permguard_core::Config) -> Declaration {
        let declared = Declaration::new(PLANE)
            .keeps_ring(RING, RingCustody::Credential)
            .signs::<ReceiptV1>()
            .reads_public_keys(RING)
            .audits::<FixtureAudit>()
            .authorizes(&[ISSUE_RECEIPT])
            .task(&REPORT, ContractRole::Consumer);
        journal::declared(config)
            .into_iter()
            .fold(declared, Declaration::stream)
    }
}

/// The Plane's background work: started with the server, stopped with it.
struct Working(Arc<AtomicBool>);

impl PlaneTask for Working {
    fn name(&self) -> &'static str {
        "fixture-work"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            if let Some(registration) = context.handles::<Registration>() {
                reports::serve(&registration)?;
            }
            self.0.store(true, Ordering::SeqCst);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        self.0.store(false, Ordering::SeqCst);
        Box::pin(std::future::ready(Ok(())))
    }
}

/// What the binary calls itself.
fn identity() -> ProductIdentity {
    ProductIdentity::new(
        "external-edition",
        "External Edition",
        "",
        "a server assembled outside the workspace",
        "",
    )
}

/// The edition: the fixture's Plane at the addresses its own section names, beside the
/// open-source Data Plane at the addresses its section names, with the fixture's business
/// section registered.
pub fn edition(working: Arc<AtomicBool>) -> App {
    PlaneServer::new(identity(), build_settings("9.9.9"))
        .with_plane(
            Box::new(FixturePlane { working }),
            settings::KEYS.addresses(),
        )
        .with_plane(
            permguard_data_plane_server::module(),
            permguard_core::planes::settings::PlaneSettingKeys::DATA.addresses(),
        )
        .compose()
        .with_config_section::<FixtureSettings>()
        // The Platform Plane's client every Host reads its document with.
        .with_authority_client()
}

/// The fixture's Plane alone, in a server that keeps its state on `postgresql-s3`, the Plane's in
/// its own [`table`]. The open-source Data Plane keeps its state on files alone, so it is not here.
#[cfg(feature = "postgresql-s3")]
pub fn shared_edition(working: Arc<AtomicBool>) -> App {
    PlaneServer::new(identity(), build_settings("9.9.9"))
        .with_plane(
            Box::new(FixturePlane { working }),
            settings::KEYS.addresses(),
        )
        .with_shared_backend(permguard_host_postgres_s3::open_with(&[table::BACKEND]))
        .compose()
        .with_config_section::<FixtureSettings>()
        .with_authority_client()
}
