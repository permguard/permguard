// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog answers the same over REST and gRPC: one script of operations, run once per
//! transport through the production client, with the same outcome at every step.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use permguard_client::catalog::{Catalog, client};
    use permguard_conformance::parity::{
        Outcome, Served, assert_parity, assert_statuses, outcome, serve,
    };
    use permguard_core::Disclosure;
    use permguard_core::metrics::Metrics;
    use permguard_std::catalog::FileCatalog;

    use crate::catalog::CatalogFacade;

    /// Identifiers and timestamps a mutation mints: two planes cannot share them.
    const MINTED: &[&str] = &["id", "zone_id", "created_at", "updated_at"];

    /// The routes behind the boundary every served surface has (WP-2.4): anonymous requests,
    /// admitted by the permissive authorization.
    fn routed(facade: CatalogFacade) -> axum::Router {
        crate::catalog::http::routes(facade, permguard_core::Limits::new().body_bytes()).layer(
            permguard_transport::ActorLayer::new(Arc::new(permguard_core::NoRules)),
        )
    }

    /// The interceptor a served surface's boundary stands in for: every request anonymous.
    fn anonymous_interceptor(
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        request
            .extensions_mut()
            .insert(Arc::new(permguard_core::authz::Actor::Anonymous));
        Ok(request)
    }

    /// A gRPC request as the boundary would hand it on: anonymous.
    fn anonymous_request<T>(inner: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(inner);
        request
            .extensions_mut()
            .insert(Arc::new(permguard_core::authz::Actor::Anonymous));
        request
    }

    fn facade(name: &str) -> CatalogFacade {
        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-parity-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("the catalog volume exists");
        CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: std::sync::Arc::new(
                permguard_host::composition::Authorization::permissive(),
            ),
            catalog: Arc::new(FileCatalog::new(&root)),
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            recorder: None,
            disclosure: Disclosure::Full,
            audit_refusals: false,
            metrics: Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        }
    }

    fn plane(name: &str) -> Served {
        let facade = facade(name);

        serve(
            routed(facade.clone()),
            tonic::service::Routes::new(
                crate::v1::zone_catalog_server::ZoneCatalogServer::with_interceptor(
                    crate::served::Served(facade),
                    anonymous_interceptor,
                ),
            ),
        )
    }

    fn connect(url: &str) -> Box<dyn Catalog> {
        client(
            url,
            &permguard_client::tls::TlsOptions::default(),
            Box::new(permguard_client::narrate::Silent),
            None,
        )
        .expect("the endpoint parses")
    }

    /// Every step of the script, named, with what this transport answered.
    fn script(catalog: &dyn Catalog) -> Vec<(&'static str, Outcome)> {
        vec![
            ("create a zone", outcome(catalog.create_zone("billing"))),
            (
                "create a taken name",
                outcome(catalog.create_zone("billing")),
            ),
            (
                "create an invalid name",
                outcome(catalog.create_zone("Not A Name!")),
            ),
            ("get a zone by name", outcome(catalog.get_zone("billing"))),
            ("get an unknown zone", outcome(catalog.get_zone("missing"))),
            (
                "create a ledger",
                outcome(catalog.create_ledger("billing", "invoices")),
            ),
            (
                "create a second ledger",
                outcome(catalog.create_ledger("billing", "refunds")),
            ),
            (
                "create a ledger in an unknown zone",
                outcome(catalog.create_ledger("missing", "x")),
            ),
            (
                "create a taken ledger name",
                outcome(catalog.create_ledger("billing", "invoices")),
            ),
            ("list the zones", outcome(catalog.list_zones(None, None))),
            (
                "list the second page of one",
                outcome(catalog.list_ledgers("billing", Some(1), Some(1))),
            ),
            (
                "list the ledgers",
                outcome(catalog.list_ledgers("billing", None, None)),
            ),
            (
                "list the ledgers of an unknown zone",
                outcome(catalog.list_ledgers("missing", None, None)),
            ),
            (
                "get an unknown ledger",
                outcome(catalog.get_ledger("billing", "missing")),
            ),
            (
                "rename a zone",
                outcome(catalog.rename_zone("billing", "finance", 1)),
            ),
            (
                "rename with a stale revision",
                outcome(catalog.rename_zone("finance", "other", 1)),
            ),
            (
                "rename to an invalid name",
                outcome(catalog.rename_zone("finance", "Bad Name", 2)),
            ),
            (
                "delete a zone that holds ledgers",
                outcome(catalog.delete_zone("finance", 2)),
            ),
            (
                "rename a ledger",
                outcome(catalog.rename_ledger("finance", "refunds", "returns", 1)),
            ),
            (
                "archive a ledger",
                outcome(catalog.archive_ledger("finance", "returns", 2)),
            ),
            (
                "archive with a stale revision",
                outcome(catalog.archive_ledger("finance", "returns", 2)),
            ),
            (
                "restore a ledger",
                outcome(catalog.restore_ledger("finance", "returns", 3)),
            ),
            (
                "delete a ledger with a stale revision",
                outcome(catalog.delete_ledger("finance", "returns", 1)),
            ),
            (
                "delete a ledger",
                outcome(catalog.delete_ledger("finance", "invoices", 1)),
            ),
            (
                "delete an unknown ledger",
                outcome(catalog.delete_ledger("finance", "invoices", 1)),
            ),
            (
                "delete the last ledger",
                outcome(catalog.delete_ledger("finance", "returns", 4)),
            ),
            (
                "delete the empty zone",
                outcome(catalog.delete_zone("finance", 2)),
            ),
            ("get the deleted zone", outcome(catalog.get_zone("finance"))),
        ]
    }

    #[test]
    fn test_one_script_gets_the_same_outcome_at_every_step_over_rest_and_grpc() {
        let over_http = script(connect(&plane("rest").http).as_ref());
        let over_grpc = script(connect(&plane("grpc").grpc).as_ref());

        assert_eq!(over_http.len(), over_grpc.len());
        let mut refusals = 0;
        for ((case, http), (_, grpc)) in over_http.into_iter().zip(over_grpc) {
            if matches!(http, Outcome::Refused { .. }) {
                refusals += 1;
            }
            assert_parity(case, http.masked(MINTED), grpc.masked(MINTED));
        }
        assert!(
            refusals >= 8,
            "the script exercises the refusals, not only the happy path ({refusals})"
        );
    }

    #[test]
    fn test_both_transports_read_the_same_state_identically() {
        let served = plane("shared");
        let over_http = connect(&served.http);
        let over_grpc = connect(&served.grpc);
        over_http
            .create_zone("billing")
            .expect("the zone is created");
        over_grpc
            .create_ledger("billing", "invoices")
            .expect("the ledger is created");

        for (case, http, grpc) in [
            (
                "the zone",
                outcome(over_http.get_zone("billing")),
                outcome(over_grpc.get_zone("billing")),
            ),
            (
                "the zones",
                outcome(over_http.list_zones(None, None)),
                outcome(over_grpc.list_zones(None, None)),
            ),
            (
                "the ledger",
                outcome(over_http.get_ledger("billing", "invoices")),
                outcome(over_grpc.get_ledger("billing", "invoices")),
            ),
        ] {
            assert!(matches!(http, Outcome::Answered(_)), "{case}: {http:?}");
            assert_parity(case, http, grpc);
        }
    }

    /// The raw answers, below any client: the HTTP status and body, the gRPC code and metadata.
    mod raw {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;

        use super::{anonymous_request, routed};
        use crate::catalog::CatalogFacade;
        use crate::v1;
        use crate::v1::zone_catalog_server::ZoneCatalog as _;
        use permguard_core::{GRPC_ERROR_CLASS, GRPC_ERROR_CODE};

        /// An idempotency key no other call of the run uses (WP-7.3a).
        pub(super) fn fresh() -> String {
            use std::sync::atomic::{AtomicUsize, Ordering};

            static NEXT: AtomicUsize = AtomicUsize::new(0);
            format!("raw-{}", NEXT.fetch_add(1, Ordering::SeqCst))
        }

        /// A create body naming `name`; its key, when it has one, travels as a header.
        pub(super) fn named(name: &str) -> String {
            serde_json::json!({ "name": name }).to_string()
        }

        /// `(status, class, code)` of one REST call.
        pub(super) async fn rest(
            facade: &CatalogFacade,
            method: &str,
            uri: &str,
            body: Option<&str>,
        ) -> (u16, String, String) {
            let request = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
                .expect("the request builds");
            let answer = routed(facade.clone())
                .oneshot(request)
                .await
                .expect("the router answers");
            let status = answer.status().as_u16();
            let bytes = answer
                .into_body()
                .collect()
                .await
                .expect("the body reads")
                .to_bytes();
            let body: serde_json::Value =
                serde_json::from_slice(&bytes).expect("a refusal body is JSON");
            let field = |name: &str| body[name].as_str().unwrap_or_default().to_owned();

            (status, field("class"), field("code"))
        }

        /// `(code, class, code)` of one gRPC refusal.
        pub(super) fn grpc(status: tonic::Status) -> (i32, String, String) {
            let metadata = |key: &str| {
                status
                    .metadata()
                    .get(key)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned()
            };

            (
                status.code() as i32,
                metadata(GRPC_ERROR_CLASS),
                metadata(GRPC_ERROR_CODE),
            )
        }

        pub(super) async fn create_zone(facade: &CatalogFacade, name: &str) -> tonic::Status {
            crate::served::Served(facade.clone())
                .create_zone(anonymous_request(v1::CreateZoneRequest {
                    tenant: String::new(),
                    name: name.to_owned(),
                    idempotency_key: fresh(),
                }))
                .await
                .expect_err("the case is a refusal")
        }

        pub(super) async fn get_zone(facade: &CatalogFacade, zone: &str) -> tonic::Status {
            crate::served::Served(facade.clone())
                .get_zone(anonymous_request(v1::GetZoneRequest {
                    tenant: String::new(),
                    zone: zone.to_owned(),
                }))
                .await
                .expect_err("the case is a refusal")
        }

        pub(super) async fn delete_zone(facade: &CatalogFacade, zone: &str) -> tonic::Status {
            crate::served::Served(facade.clone())
                .delete_zone(anonymous_request(v1::DeleteZoneRequest {
                    tenant: String::new(),
                    zone: zone.to_owned(),
                    idempotency_key: fresh(),
                    expected_revision: 1,
                }))
                .await
                .expect_err("the case is a refusal")
        }

        pub(super) async fn create_ledger(
            facade: &CatalogFacade,
            zone: &str,
            name: &str,
        ) -> tonic::Status {
            crate::served::Served(facade.clone())
                .create_ledger(anonymous_request(v1::CreateLedgerRequest {
                    tenant: String::new(),
                    zone: zone.to_owned(),
                    name: name.to_owned(),
                    idempotency_key: fresh(),
                }))
                .await
                .expect_err("the case is a refusal")
        }
    }

    #[tokio::test]
    async fn test_every_refusal_answers_the_status_its_class_maps_to_on_both_transports() {
        let facade = facade("raw");
        raw::rest(
            &facade,
            "POST",
            "/catalog/v1/zones",
            Some(&raw::named("billing")),
        )
        .await;
        raw::rest(
            &facade,
            "POST",
            "/catalog/v1/zones/billing/ledgers",
            Some(&raw::named("invoices")),
        )
        .await;

        let cases = [
            (
                "a taken name",
                raw::rest(
                    &facade,
                    "POST",
                    "/catalog/v1/zones",
                    Some(&raw::named("billing")),
                )
                .await,
                raw::grpc(raw::create_zone(&facade, "billing").await),
            ),
            (
                "an invalid name",
                raw::rest(
                    &facade,
                    "POST",
                    "/catalog/v1/zones",
                    Some(&raw::named("Bad Name")),
                )
                .await,
                raw::grpc(raw::create_zone(&facade, "Bad Name").await),
            ),
            (
                "an unknown zone",
                raw::rest(&facade, "GET", "/catalog/v1/zones/missing", None).await,
                raw::grpc(raw::get_zone(&facade, "missing").await),
            ),
            (
                "a zone that holds ledgers",
                raw::rest(
                    &facade,
                    "DELETE",
                    "/catalog/v1/zones/billing?expected_revision=1",
                    None,
                )
                .await,
                raw::grpc(raw::delete_zone(&facade, "billing").await),
            ),
            (
                "a ledger in an unknown zone",
                raw::rest(
                    &facade,
                    "POST",
                    "/catalog/v1/zones/missing/ledgers",
                    Some(&raw::named("x")),
                )
                .await,
                raw::grpc(raw::create_ledger(&facade, "missing", "x").await),
            ),
        ];
        for (case, (http_status, http_class, http_code), (grpc_code, grpc_class, grpc_code_name)) in
            cases
        {
            assert_eq!(
                (&http_class, &http_code),
                (&grpc_class, &grpc_code_name),
                "`{case}`: the body and the metadata name the same refusal"
            );
            assert_statuses(case, &http_class, &http_code, http_status, grpc_code);
            // The catalog/discovery contract's own numbers, independent of the mapping above.
            match http_code.as_str() {
                "name_taken" => assert_eq!((http_status, grpc_code), (409, 6), "{case}"),
                "zone_not_empty" => assert_eq!((http_status, grpc_code), (409, 9), "{case}"),
                _ => {}
            }
        }
    }

    /// The idempotency key of a change is passed through the same way on both transports, the
    /// `Idempotency-Key` header over REST and `idempotency_key` over gRPC: the same key with the
    /// same request learns the first answer, the same key with another request is refused
    /// `idempotency_conflict` with the same class, whichever transport carried it.
    #[tokio::test]
    async fn test_a_retry_key_is_passed_through_the_same_way_on_both_transports() {
        use axum::body::Body;
        use axum::http::Request;
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;

        use crate::v1;
        use crate::v1::zone_catalog_server::ZoneCatalog as _;

        let facade = facade("retry-key");
        let rest = |name: &str, key: &str| {
            let request = Request::builder()
                .method("POST")
                .uri("/catalog/v1/zones")
                .header("content-type", "application/json")
                .header("idempotency-key", key)
                .body(Body::from(serde_json::json!({ "name": name }).to_string()))
                .expect("the request builds");
            let routed = routed(facade.clone());
            async move {
                let answer = routed.oneshot(request).await.expect("the router answers");
                let status = answer.status().as_u16();
                let bytes = answer
                    .into_body()
                    .collect()
                    .await
                    .expect("the body reads")
                    .to_bytes();
                let body: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
                (status, body)
            }
        };
        let grpc = |name: &str, key: &str| {
            let request = anonymous_request(v1::CreateZoneRequest {
                tenant: String::new(),
                name: name.to_owned(),
                idempotency_key: key.to_owned(),
            });
            let served = crate::served::Served(facade.clone());
            async move { served.create_zone(request).await }
        };

        let (status, first) = rest("billing", "retry-rest").await;
        assert!((200..300).contains(&status), "{first}");
        let (status, again) = rest("billing", "retry-rest").await;
        assert!((200..300).contains(&status), "{again}");
        assert_eq!(again["id"], first["id"], "the first answer, once applied");

        let first = grpc("payments", "retry-grpc")
            .await
            .expect("created")
            .into_inner();
        let again = grpc("payments", "retry-grpc")
            .await
            .expect("the first answer")
            .into_inner();
        assert_eq!(
            again.zone.as_ref().map(|zone| &zone.id),
            first.zone.as_ref().map(|zone| &zone.id),
            "the first answer, once applied"
        );

        let (status, body) = rest("other", "retry-rest").await;
        let http = (
            status,
            body["class"].as_str().unwrap_or_default().to_owned(),
            body["code"].as_str().unwrap_or_default().to_owned(),
        );
        let refused = grpc("other", "retry-grpc")
            .await
            .expect_err("another request under the key");
        let (grpc_code, grpc_class, grpc_code_name) = raw::grpc(refused);
        assert_eq!(http.2, "idempotency_conflict", "{body}");
        assert_eq!((&http.1, &http.2), (&grpc_class, &grpc_code_name));
        assert_statuses("a key reused", &http.1, &http.2, http.0, grpc_code);
    }
}
