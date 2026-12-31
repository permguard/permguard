// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST binding of the Audit Plane's reads (`contracts/openapi/audit.json`), each route one
//! call into the facade, under the caller's token; a restored Authority Plane's export under the
//! recovery principal's certificate alone (D-892).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, RawQuery, State};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use permguard_audit_plane::AuditPlane;
use permguard_audit_plane::reads::{QueryArgs, RecordsArgs};
use permguard_core::{ApiError, Disclosure, ErrorClass, PeerIdentity, Refusal, codes};
use permguard_host::blocking::Blocking;
use permguard_server::plane::routes::{Routes, get};
use permguard_transport::ActorOf;

use crate::WIRE;

/// The tenant's trails.
pub const TRAILS_PATH: &str = "/audit/v1/tenants/{tenant}/trails";
/// One page of a trail.
pub const TRAIL_RECORDS_PATH: &str = "/audit/v1/tenants/{tenant}/trails/{trail}/records";
/// A whole trail.
pub const TRAIL_EXPORT_PATH: &str = "/audit/v1/tenants/{tenant}/trails/{trail}/export";
/// The query across a tenant's trails.
pub const RECORDS_PATH: &str = "/audit/v1/tenants/{tenant}/records";
/// The Hosts that ship here.
pub const HOSTS_PATH: &str = "/audit/v1/hosts";
/// One Host.
pub const HOST_PATH: &str = "/audit/v1/hosts/{host_id}";
/// A restored Authority Plane's export, read by the recovery principal's certificate (D-892).
pub const RECOVERY_PATH: &str = "/audit/v1/recovery/hosts/{host_id}";

#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) plane: Arc<AuditPlane>,
    pub(crate) disclosure: Disclosure,
    /// The Audit Plane's store pool, its reads run in (req5 P8).
    pub(crate) pool: Blocking,
}

/// The routes of the Audit Plane's reads.
pub(crate) fn routes(served: Served) -> Routes {
    Routes::new()
        .route(TRAILS_PATH, get(trails))
        .route(TRAIL_RECORDS_PATH, get(trail_records))
        .route(TRAIL_EXPORT_PATH, get(export))
        .route(RECORDS_PATH, get(query))
        .route(HOSTS_PATH, get(hosts))
        .route(HOST_PATH, get(host))
        .route(RECOVERY_PATH, get(recovery))
        .with_state(served)
}

/// Runs `call` off the async workers, in the plane's store pool: a store may wait on its
/// database. A full pool sheds it, `overloaded` (503).
async fn read<T: Send + 'static>(
    served: &Served,
    call: impl FnOnce(&AuditPlane) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    served
        .pool
        .call(permguard_audit_plane::COMPONENT, &served.plane, call)
        .await
}

/// [`read`], answered as JSON.
async fn answer<T: Serialize + Send + 'static>(
    served: &Served,
    call: impl FnOnce(&AuditPlane) -> Result<T, Refusal> + Send + 'static,
) -> Response {
    let answered = read(served, call).await;
    match answered {
        Ok(body) => Json(body).into_response(),
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' if at + 2 < bytes.len() => {
                match u8::from_str_radix(text.get(at + 1..at + 3).unwrap_or(""), 16) {
                    Ok(byte) => {
                        out.push(byte);
                        at += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            byte => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The query's members, each of `names` at most once: another member, or one given twice, is
/// refused.
struct Members(Vec<Option<String>>);

impl Members {
    fn read(query: Option<&str>, names: &[&str]) -> Result<Self, Refusal> {
        let invalid = |why: String| {
            Refusal::Api(ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                why,
            ))
        };
        let mut found = vec![None; names.len()];
        for pair in query
            .unwrap_or_default()
            .split('&')
            .filter(|pair| !pair.is_empty())
        {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let Some(position) = names.iter().position(|wanted| *wanted == name) else {
                return Err(invalid(format!("`{name}` is not a parameter of this read")));
            };
            if found[position].is_some() {
                return Err(invalid(format!("`{name}` is given twice")));
            }
            found[position] = Some(percent_decode(value));
        }
        Ok(Self(found))
    }

    fn text(&self, at: usize) -> Option<String> {
        self.0[at].clone()
    }

    fn number<T: std::str::FromStr>(&self, at: usize, name: &str) -> Result<Option<T>, Refusal> {
        self.0[at]
            .as_deref()
            .map(|value| {
                value.parse().map_err(|_| {
                    Refusal::Api(ApiError::new(
                        ErrorClass::Validation,
                        codes::common::INVALID_ARGUMENT,
                        format!("`{name}` is a number, not `{value}`"),
                    ))
                })
            })
            .transpose()
    }
}

async fn trails(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(query.as_deref(), &["page_size", "page_token"])?;
        plane.trails(
            &actor,
            &tenant,
            found.number(0, "page_size")?,
            found.text(1).as_deref(),
        )
    })
    .await
}

async fn trail_records(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, trail)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(query.as_deref(), &["zone", "from", "to", "cursor", "limit"])?;
        let args = RecordsArgs {
            zone: found.text(0),
            from: found.number(1, "from")?,
            to: found.number(2, "to")?,
            cursor: found.text(3),
            limit: found.number(4, "limit")?,
        };
        plane.trail_records(&actor, &tenant, &trail, &args)
    })
    .await
}

async fn export(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, trail)): Path<(String, String)>,
) -> Response {
    answer(&served, move |plane| plane.export(&actor, &tenant, &trail)).await
}

async fn query(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(
            query.as_deref(),
            &[
                "host_id", "space", "zone", "class", "from", "to", "cursor", "limit",
            ],
        )?;
        let args = QueryArgs {
            host_id: found.text(0),
            space: found.text(1),
            zone: found.text(2),
            class: found.text(3),
            from: found.number(4, "from")?,
            to: found.number(5, "to")?,
            cursor: found.text(6),
            limit: found.number(7, "limit")?,
        };
        plane.query(&actor, &tenant, &args)
    })
    .await
}

async fn hosts(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    answer(&served, move |plane| {
        let found = Members::read(query.as_deref(), &["page_size", "page_token"])?;
        plane.hosts(
            &actor,
            found.number(0, "page_size")?,
            found.text(1).as_deref(),
        )
    })
    .await
}

/// The export of the Authority Plane's space of `host_id`, to the recovery principal whose
/// certificate the connection proved, with no token; recorded before it is answered.
async fn recovery(
    State(served): State<Served>,
    shown: Option<Extension<Arc<PeerIdentity>>>,
    Path(host_id): Path<String>,
) -> Response {
    let fingerprint = shown.map(|Extension(peer)| peer.fingerprint().to_owned());
    let read = read(&served, move |plane| {
        let recovering = plane.recovering(fingerprint.as_deref(), &host_id)?;
        let export = plane.recovery_export(&recovering)?;
        Ok((recovering, export))
    })
    .await;
    let answered = match read {
        Ok((recovering, export)) => {
            // The record is a store write: in the plane's store pool (req5 P8).
            served
                .pool
                .call_to_end(
                    permguard_audit_plane::COMPONENT,
                    &served.plane,
                    move |plane| async move {
                        plane
                            .record_recovery(&recovering, &export)
                            .await
                            .map(|()| export)
                    },
                )
                .await
        }
        Err(refusal) => Err(refusal),
    };
    match answered {
        Ok(export) => Json(export).into_response(),
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
    }
}

async fn host(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(host_id): Path<String>,
) -> Response {
    answer(&served, move |plane| plane.host(&actor, &host_id)).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::time::Duration;

    use http_body_util::BodyExt as _;
    use permguard_audit_plane::store::{
        Keep, Position, Quarantined, Query, Quota, Reach, Registered, Session, Stated, Store,
        StoreError,
    };
    use permguard_audit_plane::trail::{KeptRecord, KeptSeal, Trail};
    use permguard_audit_plane::{AuditPlane, Settings};
    use permguard_core::Refusal;
    use permguard_core::authz::{Resource, Selector};
    use permguard_core::identifier::{HostId, Tenant};
    use permguard_host::authz::{Authorization, PublicGrant};
    use permguard_host::blocking::{Blocking, Store as Pool};
    use permguard_host::membership::registration::testing::registrar_on;
    use permguard_host::platform::HeldPlatform;
    use permguard_host::time::TimeGuard;
    use permguard_host_core::ids::PlaneId;
    use tower::ServiceExt as _;

    use super::{HOSTS_PATH, Served, routes};

    /// A store whose list of the Hosts that ship here answers after its delay, none of them; it
    /// is asked nothing else.
    struct SlowContacts(Duration);

    fn not_asked<T>() -> Result<T, StoreError> {
        Err(StoreError::Unavailable(
            "not asked of this store".to_owned(),
        ))
    }

    impl Store for SlowContacts {
        fn trail(&self, _digest: &str) -> Result<Option<Trail>, StoreError> {
            not_asked()
        }

        fn trails(
            &self,
            _tenant: &Tenant,
            _reach: Reach,
            _after: Option<&str>,
            _limit: usize,
        ) -> Result<Vec<Trail>, StoreError> {
            not_asked()
        }

        fn host_trails(&self, _host_id: &HostId) -> Result<Vec<Trail>, StoreError> {
            not_asked()
        }

        fn record(&self, _digest: &str, _seq: u64) -> Result<Option<KeptRecord>, StoreError> {
            not_asked()
        }

        fn records(
            &self,
            _digest: &str,
            _from_seq: u64,
            _limit: usize,
        ) -> Result<Vec<KeptRecord>, StoreError> {
            not_asked()
        }

        fn seals(&self, _digest: &str) -> Result<Vec<KeptSeal>, StoreError> {
            not_asked()
        }

        fn query(
            &self,
            _tenant: &Tenant,
            _reach: Reach,
            _query: &Query,
            _after: Option<&Position>,
            _limit: usize,
        ) -> Result<Vec<(Trail, KeptRecord)>, StoreError> {
            not_asked()
        }

        fn keep(
            &self,
            _keep: &Keep,
            _commit: &dyn Fn() -> Result<(), Refusal>,
        ) -> Result<Result<(), Refusal>, StoreError> {
            not_asked()
        }

        fn quarantine(&self, _entry: &Quarantined, _quota: Quota) -> Result<bool, StoreError> {
            not_asked()
        }

        fn quarantine_usage(&self, _host_id: &HostId) -> Result<(u64, u64), StoreError> {
            not_asked()
        }

        fn quarantined(&self, _host_id: &HostId) -> Result<Vec<Quarantined>, StoreError> {
            not_asked()
        }

        fn expire_quarantine(
            &self,
            _before: u64,
            _held: &dyn Fn(&HostId, &str) -> bool,
        ) -> Result<u64, StoreError> {
            not_asked()
        }

        fn contact(&self, _host_id: &HostId, _at: u64) -> Result<(), StoreError> {
            not_asked()
        }

        fn contacts(
            &self,
            _after: Option<&HostId>,
            _limit: usize,
        ) -> Result<Vec<(HostId, u64)>, StoreError> {
            std::thread::sleep(self.0);
            Ok(Vec::new())
        }

        fn contact_of(&self, _host_id: &HostId) -> Result<Option<u64>, StoreError> {
            not_asked()
        }

        fn registered(
            &self,
            _host_id: &HostId,
            _plane_id: Option<&[u8; 16]>,
        ) -> Result<Option<Registered>, StoreError> {
            not_asked()
        }

        fn registered_plane(&self, _plane_id: &[u8; 16]) -> Result<Option<Registered>, StoreError> {
            not_asked()
        }

        fn register(
            &self,
            _registered: &Registered,
            _commit: &dyn Fn() -> Result<(), Refusal>,
        ) -> Result<Result<(), Refusal>, StoreError> {
            not_asked()
        }

        fn open_session(&self, _session: &Session, _now: u64) -> Result<(), StoreError> {
            not_asked()
        }

        fn session(
            &self,
            _space: &[u8; 16],
            _boot_id: &[u8; 16],
        ) -> Result<Option<u64>, StoreError> {
            not_asked()
        }

        fn close_sessions(
            &self,
            _host_id: &HostId,
            _boot_id: &[u8; 16],
        ) -> Result<usize, StoreError> {
            not_asked()
        }

        fn heard(
            &self,
            _stated: &Stated,
            _commit: &dyn Fn() -> Result<(), Refusal>,
        ) -> Result<Result<(), Refusal>, StoreError> {
            not_asked()
        }

        fn stated(&self, _host_id: &HostId) -> Result<Option<Stated>, StoreError> {
            not_asked()
        }
    }

    /// req5 P8: behind a store that lists the Hosts that ship here after a second and a half,
    /// reads of that list, as many at once as the Audit Plane's store pool holds and more than
    /// the runtime's workers, hold threads of the pool, never a worker; one more is refused at
    /// once, `overloaded` (503).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_store_holds_the_pool_and_never_the_workers() {
        const SLOW: Duration = Duration::from_millis(1500);
        let record = permguard_host::platform::testing::record("https://localhost:8443")
            .expect("a platform record");
        let platform = HeldPlatform::in_memory(record.platform().clone());
        let own = record.audit().identifier.clone();
        platform.offer(record);
        let registrations =
            std::env::temp_dir().join(format!("pg-audit-slow-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&registrations);
        let plane = AuditPlane::new(
            own,
            None,
            std::sync::Arc::new(SlowContacts(SLOW)),
            std::sync::Arc::new(platform),
            // `audit.read` public on the Audit Plane: this test is about the pool.
            std::sync::Arc::new(Authorization::public_only(&[PublicGrant::new(
                &[permguard_audit_plane::plane::READ],
                Selector::under(Resource::plane(permguard_audit_plane::PLANE)),
            )])),
            std::sync::Arc::new(TimeGuard::system(Duration::from_secs(5))),
            Settings {
                ship_interval: 60,
                host_dead_after: 900,
                quarantine_retention: 30 * 86_400,
                quota: Quota {
                    host: 1 << 30,
                    total: 20 << 30,
                },
                regulated: false,
                revocation_max_staleness: 300,
            },
            registrar_on(&registrations, PlaneId::from_bytes([0x20; 16])),
        );
        let pool = Blocking::store(
            Pool::AuditPlane,
            3,
            permguard_core::metrics::Metrics::none(),
        );
        let router = routes(Served {
            plane: std::sync::Arc::new(plane),
            disclosure: permguard_core::Disclosure::default(),
            pool: pool.clone(),
        })
        .into_router()
        // A caller with no credential, the public grants alone: every one, here.
        .layer(axum::Extension(std::sync::Arc::new(
            permguard_core::authz::Actor::Anonymous,
        )));
        let ask = || {
            let router = router.clone();
            async move {
                let answer = router
                    .oneshot(
                        axum::http::Request::builder()
                            .uri(HOSTS_PATH)
                            .body(axum::body::Body::empty())
                            .expect("a request"),
                    )
                    .await
                    .expect("answered");
                let status = answer.status().as_u16();
                let body = answer
                    .into_body()
                    .collect()
                    .await
                    .expect("reads")
                    .to_bytes()
                    .to_vec();
                (status, body)
            }
        };
        // Answered, slowly, when the pool has room: what the slow store serves is a read.
        let (status, body) = ask().await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
            &pool,
            SLOW,
            permguard_core::limits::OVERLOADED,
            ask,
        )
        .await;
        let _ = std::fs::remove_dir_all(&registrations);
    }
}
