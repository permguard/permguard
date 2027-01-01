// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The fifth phase of a start: what every Plane and service of this Host reads, its parts served,
//! and what runs beside the server.
//!
//! | Part          | What it does                                                                 |
//! | ------------- | ---------------------------------------------------------------------------- |
//! | `authority`   | opens what the Host decides with, and the platform record it follows         |
//! | `exchange`    | hands the Planes where they meet the Host's own work                         |
//! | `operations`  | makes the facade the Host is operated through                                |
//! | `registering` | registers, ships and reports at the Planes the platform record names         |
//! | `watches`     | runs the watches over the Host's clock, credentials, trails and storage      |

use std::any::Any;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::{AuditRecorder, Config, KeyManager, ProductIdentity, ServerContext};
use permguard_host::api::HostApi;
use permguard_host::composition::{Backend, Declaration, Handover, PartDriving, PartServing};

use super::Composition;
use super::capabilities::Capabilities;
use super::identity::Identified;
use super::storage::OpenedStorage;
use crate::drain::DrivenParts;
use crate::registering::Driven;
use crate::tasks::{Tasks, say_left};
use crate::time::HostClockObserver;
use authority::Authority;
use exchange::Exchange;

mod authority;
mod exchange;
mod operations;
mod registering;
mod watches;

/// A Host ready for its Planes, with what runs beside the server from here on. Its fields go in the
/// reverse of the order they were acquired in, but what runs, which ends first.
pub(super) struct Prepared<'a> {
    /// What runs beside the server, ended on every way out of this start.
    pub(super) tasks: Tasks,
    /// The Host's work at the Planes its platform record names, when it has any.
    pub(super) registering: Option<Driven>,
    /// What hands the Planes their own share of each part.
    pub(super) handovers: Vec<Handover>,
    /// What reads the Platform Plane's document; `None` on an unfederated Host.
    _platform_client: Option<Box<dyn Any + Send>>,
    /// The facade the Host is operated through; `None` on a Host nobody operates.
    pub(super) api: Option<Arc<HostApi>>,
    /// What tells readiness and the trail of the clock's anomalies.
    _clock_observer: Arc<HostClockObserver>,
    pub(super) context: HostContext<'a>,
}

impl Prepared<'_> {
    /// Ends what runs beside the server of a start that failed for `error`, and gives `error` back:
    /// whoever starts next in this process finds nothing of this one still at work.
    pub(super) async fn released(self, error: anyhow::Error) -> anyhow::Error {
        drop(self.registering);
        say_left(&self.tasks.release().await);
        error
    }
}

/// What every Plane and service of this Host reads, and what it was made of.
pub(super) struct HostContext<'a> {
    pub(super) server: ServerContext<'a>,
    /// The recovery principal committed on this Host.
    pub(super) recovery: Option<permguard_core::authz::Principal>,
    pub(super) exchange: Exchange,
    /// What the Host was restored from, when it was.
    pub(super) restored: Option<permguard_host::restore::Marker>,
    pub(super) authority: Authority,
    pub(super) recorder: AuditRecorder,
}

impl Composition {
    /// Makes this Host ready for the Planes `declared`.
    pub(super) async fn prepare<'a>(
        &'a self,
        config_file: &Path,
        declared: &[Declaration],
        storage: &OpenedStorage,
        identified: &'a Identified,
        capabilities: &Capabilities,
    ) -> Result<Prepared<'a>> {
        record_build(&self.identity, &identified.config, self.server.name());

        // What runs beside the server from here on, ended on every way out of this start.
        let mut tasks = Tasks::default();
        let prepared = self
            .made_ready(
                config_file,
                declared,
                storage,
                identified,
                capabilities,
                &mut tasks,
            )
            .await;
        if prepared.is_err() {
            say_left(&tasks.release().await);
        }
        prepared
    }

    /// [`Composition::prepare`], with every task it starts in `tasks` until it answers.
    async fn made_ready<'a>(
        &'a self,
        config_file: &Path,
        declared: &[Declaration],
        storage: &OpenedStorage,
        identified: &'a Identified,
        capabilities: &Capabilities,
        tasks: &mut Tasks,
    ) -> Result<Prepared<'a>> {
        // Registered for exactly as long as the server runs. An app may serve more than once in a
        // process — a test certainly does — and a handler left behind by the previous run would be
        // a second listener for the same signal.
        if let (Some(handler), Some(listen)) = (&self.reload_handler, &self.hangup_listener) {
            tasks.hold("the reload listener", listen(Arc::clone(handler)));
        }

        let mut context =
            self.host_context(config_file, declared, storage, identified, capabilities)?;
        let config = &identified.config;
        let host = capabilities.host_state(declared, storage, identified);
        let calls_out = capabilities.parts.calls_out(&host)?;
        // Nobody serves the facade yet, and nothing runs over it, until every part answers it.
        let part_api = (config.admin_addr().is_some() || config.peer_addr().is_some() || calls_out)
            .then(|| self.operations_api(&context, storage, identified, capabilities))
            .transpose()?;
        let served = capabilities.parts.serve(
            &host,
            &PartServing {
                server: &context.server,
                api: part_api.as_ref(),
                trust: &context.authority.trust,
                peer_planes: &context.exchange.peer_planes,
                svid_keys: context.exchange.svid_keys.as_ref(),
            },
        )?;
        let api = part_api.as_deref().cloned();
        // What the Host's services serve and stop with, which no Plane reaches: a part authorizes
        // what it is asked through the Host's API, and hands each Plane its own share by its
        // registration.
        if let Some(api) = &api {
            context.server = context.server.with_host_handles(Arc::clone(api) as _);
        }
        let mut driven = Vec::new();
        for (name, part) in served {
            for handle in part.handles {
                context.server = context.server.with_host_handles(handle);
            }
            driven.extend(part.driven.map(|part| (name, part)));
        }
        // What they run, which ships what each owes as the Host stops.
        let driven = Arc::new(DrivenParts::new(driven));
        context.server = context.server.with_host_handles(Arc::clone(&driven) as _);
        let clock_observer = self.watch_the_host(&context, storage, identified, tasks)?;
        let (registering, registered) = self
            .registering(
                &context,
                storage,
                identified,
                capabilities,
                calls_out,
                tasks,
            )?
            .unzip();
        watches::watch_the_storage(
            &context,
            declared,
            storage,
            identified,
            capabilities,
            api.as_ref(),
            tasks,
        );
        let platform_client = self.read_the_platform(&context, storage, identified)?;
        let mut handovers = Vec::new();
        for part in driven.iter() {
            let driving = PartDriving {
                server: &context.server,
                registered: registered.clone(),
                evidence_freshness: storage.objectives.evidence_freshness,
                run: &mut |name, pass| {
                    tasks.spawn(name, pass);
                },
            };
            handovers.push(part.drive(&host, driving).await?);
        }
        Ok(Prepared {
            tasks: std::mem::take(tasks),
            registering,
            handovers,
            _platform_client: platform_client,
            api,
            _clock_observer: clock_observer,
            context,
        })
    }

    /// The context of this Host, in Load: its own state is open, and no Plane is composed yet.
    fn host_context<'a>(
        &'a self,
        config_file: &Path,
        declared: &[Declaration],
        storage: &OpenedStorage,
        identified: &'a Identified,
        capabilities: &Capabilities,
    ) -> Result<HostContext<'a>> {
        let config = &identified.config;
        let authority_host = declared.iter().any(Declaration::is_feeding_token_trust);
        let recorder = self.recorder(&identified.audit, identified.pseudonymizer.as_ref());
        let keys = capabilities
            .rings
            .operations
            .clone()
            .map(|ring| ring as Arc<dyn KeyManager>);
        let mut server = self
            .context(config, identified.pseudonymizer.as_deref(), keys)
            .with_audit(identified.audit.as_ref())
            .with_recorder(recorder.clone())
            // The operations the Planes declared of their own, which the Authority Plane in this
            // process lets a scope name (HX-6).
            .with_extension(Arc::new(self.plane_operations(config)));
        if let Some(password) = &storage.egress_proxy_password {
            server =
                server.with_extension(Arc::clone(password) as Arc<dyn std::any::Any + Send + Sync>);
        }
        // On a shared backend, what the Planes compose their own stores over: the one
        // database and the one bucket of the process.
        if let Backend::Shared(shared) = storage.backend.open() {
            for handle in &shared.handles {
                server = server.with_extension(Arc::clone(handle));
            }
            // What seals the secrets the Planes keep there, their cursor roots: the `file`
            // custody's key-encryption key, bound to this Host.
            server = server.with_extension(Arc::new(
                identified
                    .custodian
                    .sealer(identified.identity.host_id())
                    .map_err(anyhow::Error::msg)
                    .context("sealing the Planes' secrets")?,
            ));
        }
        // An `operations` record the engine could not write degrades the Host's readiness.
        identified.trails.observe(server.health().clone());
        // The process document names the Host by its id (WP-7.4a).
        server
            .health()
            .lifecycle()
            .set_host_id(identified.identity.host_id());
        // `host status` publishes where the volume stands, the compatibility mode included (TS-5).
        if let Some(report) = config.storage_report() {
            server.health().lifecycle().set_storage(report.clone());
        }
        if let Some(engine) = &identified.file_mutations {
            engine.observe(server.health().clone());
        }
        // `production` admits the ring in files on this volume, and the Host says so until it
        // moves to a PKCS#11 token or a KMS: whoever holds the volume signs every token.
        if let Some(advice) = authority_host
            .then(|| permguard_offline::factories::authority_tokens_custody_advice(config))
            .flatten()
        {
            tracing::warn!(
                event.name = "keys.token_custody",
                component = "server",
                "{advice}"
            );
            server.health().lifecycle().degrade(
                permguard_core::lifecycle::HOST,
                permguard_offline::factories::TOKEN_CUSTODY,
                advice,
            );
        }

        // Bootstrap is behind us: the volume is claimed and the configuration validated, and the
        // Host's own state is opening. No listener is bound yet, so nothing earlier is observable.
        server.health().lifecycle().advance(
            permguard_core::lifecycle::HOST,
            permguard_core::lifecycle::Phase::Load,
        );

        let authority = self.open_authority(config_file, authority_host, storage, identified)?;
        server = server.with_authenticator(Arc::clone(&authority.authenticator));
        if let Some(platform) = &authority.platform {
            server =
                server.with_extension(Arc::clone(platform) as Arc<dyn std::any::Any + Send + Sync>);
        }
        // A restored Host: its Authority Plane issues no token toward an Audit or Inventory Plane
        // until it has read the Platform Plane's document again (Changing the Audit Plane), and
        // the Planes a `dr` restore left awaiting `restore reconcile` start not ready (Restore and
        // clone): the marker `host/RESTORE` on a volume, a row of the Host's shared state on
        // `postgresql-s3`.
        let restored = match storage.backend.open() {
            Backend::Volume(volume) => {
                use permguard_host::restore::RestoreStore as _;
                permguard_host::restore::VolumeRestore(volume)
                    .load()
                    .map_err(|error| anyhow::anyhow!("{error}"))
                    .with_context(|| {
                        format!("reading the restore of {}", config.working_dir().display())
                    })?
            }
            Backend::Shared(shared) => shared
                .restore
                .load()
                .map_err(anyhow::Error::msg)
                .context("reading the restore of the shared backend")?,
        };
        if let Some(restored) = &restored {
            server = server.with_extension(Arc::new(permguard_host::restore::Restored(
                restored.generation,
            )));
        }
        // Who this Host and each Plane it runs are, from their credentials: what a token's `aud`
        // must name for their listeners to admit it (One audience a Plane).
        server = server.with_identifier(
            permguard_core::server::HOST_IDENTIFIER,
            identified.host.identifier.clone(),
        );
        for placed in &identified.placed {
            server = server.with_identifier(placed.key, placed.served.identifier.clone());
        }
        // What the Audit Plane acknowledged of the Host's trails, and how far they stand behind
        // it: the one store and the one measure the shipper and the audit watch share.
        server = server.with_extension(Arc::new(permguard_host::audit::ship::ShippedState(
            Arc::clone(&capabilities.shipped.store),
        )));
        server = server.with_extension(
            Arc::clone(&capabilities.shipped.lag) as Arc<dyn std::any::Any + Send + Sync>
        );
        let (server, exchange) =
            exchange::published(self, server, &authority, identified, capabilities)?;
        let recovery = authority
            .bootstrap
            .bootstrap()
            .context("reading the bootstrap commitment")?
            .map(|held| held.principal);
        Ok(HostContext {
            server,
            recovery,
            exchange,
            restored,
            authority,
            recorder,
        })
    }
}

/// Records which build is running, as the first record of the stream.
///
/// In `json` there is no banner, so this record is the only thing that says which build produced
/// everything after it — and a stream nobody can attribute to a build is a stream nobody can act on.
/// In `terminal` the banner says the same thing to a human; the record is emitted either way so the
/// two formats carry the same information.
pub fn record_build(identity: &ProductIdentity, config: &Config, host: &str) {
    tracing::info!(
        event.name = "server.build",
        service.name = identity.binary_name(),
        service.version = config.version(),
        server.host = host,
        log.level = config.log_level().as_str(),
        log.format = config.log_format().as_str(),
        otel.enabled = config.otel_enabled(),
        process.pid = std::process::id(),
        "build"
    );
    // Development mode turns refusals into acceptances, and it is allowed only under the
    // `development` profile: said once, at the head of the stream, by its setting's name
    // (BUG-0488).
    if config.development_mode() {
        tracing::warn!(
            event.name = "server.development_mode",
            setting = "development_mode",
            assurance = config.assurance().profile().as_str(),
            "development mode is on: configurations a production profile refuses are accepted"
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::OnceLock;

    use anyhow::bail;
    use permguard_host::api::Answers;
    use permguard_host::api::members::MembershipsApi;
    use permguard_host::composition::{HostPart, HostState, OpenedPart, ServedPart};
    use permguard_host::time::CAPABILITY;

    use super::super::MembershipsPart;
    use super::super::memberships::testing::Followed;
    use super::super::testing::TestHost;
    use super::*;

    /// A Host with an Operations API and a Data Plane, on its volume.
    fn host(name: &str) -> TestHost {
        let host = TestHost::new(name);
        host.administered();
        host
    }

    /// What starts it, listening for a reload too.
    fn composition(host: &TestHost) -> Composition {
        host.with_data_plane(Declaration::receives_imports)
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_reload_handler(|| {})
            .with_hangup_listener(|_| tokio::spawn(std::future::pending()))
    }

    /// ISO-014: dropped before any Plane is composed, a prepared Host leaves nothing running and
    /// nothing held, and the same process prepares it again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn iso_014_a_prepared_host_dropped_leaves_nothing_running() {
        let host = host("context-drop");
        let memberships = Followed::default();
        let composition = composition(&host).with_its_part_replaced(Arc::new(memberships.clone()));
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let running = tokio::runtime::Handle::current().metrics();
        let (tasks, files) = (running.num_alive_tasks(), host.open_files());

        for turn in ["once", "and once more"] {
            let capabilities = composition
                .open_capabilities(&declared, &storage, &identified)
                .expect("the capabilities");
            let prepared = composition
                .prepare(
                    &host.file(),
                    &declared,
                    &storage,
                    &identified,
                    &capabilities,
                )
                .await
                .expect(turn);

            assert!(running.num_alive_tasks() > tasks);
            assert!(prepared.registering.is_some());
            let space = identified.placed[0].space.plane_id();
            assert!(memberships.receive_zone_keys_of(&space, storage.backend.open()));
            assert_eq!(prepared.handovers.len(), 1);
            assert!(prepared.context.server.authenticator().is_some());
            let served = prepared.context.server.host_handles::<MembershipsApi>();
            let held = (
                Arc::downgrade(prepared.api.as_ref().expect("its API")),
                Arc::downgrade(&served.expect("the memberships' API")),
                Arc::downgrade(&prepared.context.authority.authorization),
                Arc::downgrade(prepared.context.authority.platform.as_ref().expect("held")),
            );
            drop((prepared, capabilities));
            host.left_nothing(tasks, &files, turn).await;
            assert!(held.0.upgrade().is_none(), "the API is still held");
            assert!(
                held.1.upgrade().is_none(),
                "the memberships' API is still held"
            );
            assert!(memberships.are_gone(), "the memberships are still held");
            assert!(
                held.2.upgrade().is_none(),
                "the authorization is still held"
            );
            assert!(held.3.upgrade().is_none(), "the record is still held");
        }

        drop((identified, storage));
        host.left_nothing(tasks, &[], "no part of it kept").await;
    }

    /// A part that looks at the Host as it is asked to serve.
    struct Looking(Arc<OnceLock<Seen>>);

    /// What it saw.
    #[derive(Debug, PartialEq)]
    struct Seen {
        /// Whether the facade is made.
        facade: bool,
        /// Whether anybody reaches the facade to serve it.
        reached: bool,
        phase: Option<permguard_core::lifecycle::Phase>,
        running: usize,
    }

    impl HostPart for Looking {
        fn name(&self) -> &'static str {
            "looking"
        }

        fn open(&self, _: &HostState<'_>) -> Result<Box<dyn OpenedPart>> {
            Ok(Box::new(Self(Arc::clone(&self.0))))
        }
    }

    impl OpenedPart for Looking {
        fn serve(&self, _: &HostState<'_>, serving: &PartServing<'_>) -> Result<ServedPart> {
            let seen = Seen {
                facade: serving.api.is_some(),
                reached: serving.server.host_handles::<HostApi>().is_some(),
                phase: serving
                    .server
                    .health()
                    .lifecycle()
                    .phase(permguard_core::lifecycle::HOST),
                running: tokio::runtime::Handle::current()
                    .metrics()
                    .num_alive_tasks(),
            };
            self.0.set(seen).expect("asked once");
            Ok(ServedPart {
                answers: Answers::default(),
                handles: Vec::new(),
                driven: None,
            })
        }
    }

    /// Between the making of the facade and what its parts answer it nothing runs, no listener and
    /// no timer, and nobody is handed the facade to serve it: a call would find a Host that holds
    /// no membership and no stream.
    #[tokio::test]
    async fn nothing_runs_over_the_facade_before_its_parts_answer_it() {
        let host = host("context-parts");
        let seen = Arc::new(OnceLock::new());
        let composition = host
            .with_data_plane(Declaration::receives_imports)
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_host_part(Arc::new(Looking(Arc::clone(&seen))));
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let running = tokio::runtime::Handle::current().metrics();
        let before = running.num_alive_tasks();
        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");

        let prepared = composition
            .prepare(
                &host.file(),
                &declared,
                &storage,
                &identified,
                &capabilities,
            )
            .await
            .expect("the Host");

        assert_eq!(
            seen.get(),
            Some(&Seen {
                facade: true,
                reached: false,
                phase: Some(permguard_core::lifecycle::Phase::Load),
                running: before,
            })
        );
        let server = &prepared.context.server;
        assert!(server.host_handles::<HostApi>().is_some());
        assert!(running.num_alive_tasks() > before, "its passes run now");
    }

    /// A prepared Host hears of its clock for as long as it is held: an anomaly found at its start
    /// degrades it, and the end of that anomaly, which its own pass notices, restores it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_prepared_host_hears_of_its_clock_while_it_is_held() {
        let host = host("context-clock");
        let composition = composition(&host);
        let (wall, storage, identified) = host.identified_at_will(&composition, &[]);
        wall.jump(-120);
        let declared = [Declaration::new("data")];
        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");
        let prepared = composition
            .prepare(
                &host.file(),
                &declared,
                &storage,
                &identified,
                &capabilities,
            )
            .await
            .expect("the Host");
        let health = prepared.context.server.health();
        // Long enough for a machine under load: what is waited for comes at the pass's next turn.
        let until = |degraded: bool, why: &'static str| async move {
            tokio::time::timeout(std::time::Duration::from_secs(60), async {
                loop {
                    let report = health.lifecycle().report(permguard_core::lifecycle::HOST);
                    let named =
                        |held: &permguard_core::lifecycle::Degraded| held.capability == CAPABILITY;
                    if report.degraded.iter().any(named) == degraded {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .expect(why);
        };

        until(true, "the clock is behind where it was").await;
        wall.jump(120);
        until(false, "the clock is back").await;
    }

    /// ISO-014: refused at its start, by its memberships and once its watches run, the phase leaves
    /// nothing running and nothing of the volume open, and the same process prepares the Host next.
    /// On one thread, so a task that was only asked to end has not when the refusal comes back.
    #[tokio::test]
    async fn iso_014_a_host_that_is_not_made_ready_leaves_nothing_running() {
        let host = host("context-refuse");
        let composition = composition(&host);
        let (storage, identified) = host.identified(&composition);
        let declared = [Declaration::new("data")];
        let running = tokio::runtime::Handle::current().metrics();
        let (tasks, files) = (running.num_alive_tasks(), host.open_files());

        for (why, refusing, file) in [
            (
                "absent.yml",
                self::composition(&host),
                host.file().with_file_name("absent.yml"),
            ),
            (
                "no way to the Control Planes",
                self::composition(&host).with_its_part_replaced(Arc::new(
                    MembershipsPart::reaching(|_, _| bail!("no way to the Control Planes")),
                )),
                host.file(),
            ),
            (
                "no way to the Platform Plane",
                self::composition(&host)
                    .with_authority_refresh(|_, _, _| bail!("no way to the Platform Plane")),
                host.file(),
            ),
        ] {
            let capabilities = refusing
                .open_capabilities(&declared, &storage, &identified)
                .expect("the capabilities");
            let refused = refusing
                .prepare(&file, &declared, &storage, &identified, &capabilities)
                .await
                .err()
                .expect(why);
            assert!(format!("{refused:#}").contains(why), "{refused:#}");
            assert_eq!(running.num_alive_tasks(), tasks, "{why}");
            drop(capabilities);
            host.left_nothing(tasks, &files, why).await;
        }

        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");
        composition
            .prepare(
                &host.file(),
                &declared,
                &storage,
                &identified,
                &capabilities,
            )
            .await
            .expect("the next start");
    }
}
