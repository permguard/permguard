// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who may ask a route at all, decided before the request is read.
//!
//! The [`ActorLayer`](crate::ActorLayer) settles who the caller is; the handler settles whether
//! it may do what it asks, on the resource it resolves. Between the two, every closed route of a
//! surface had its body decoded and its names looked up for a caller that holds nothing: nobody
//! was told `400` or `404` where `401` was the only answer owed, and a parser ran on input of
//! someone the surface does not know. This layer closes that gap with the routes as the
//! contracts state them: each named route carries the operation it requires and the scope it
//! applies to, and a caller holding that operation nowhere under the scope is refused here, in
//! the caller's own protocol, before anything else runs. The handler still decides precisely:
//! this is the first stage of the same authorization, not another one.
//!
//! A route the contracts open, to any caller or to one its handler tells by another credential,
//! passes through. One no contract states is refused as not served, `404` over HTTP and
//! `UNIMPLEMENTED` over gRPC, whoever asks it: nothing says who may, and a surface answers nothing
//! by leaving a statement out. A path stated with other methods is `405`, and one stated with a
//! custom method alone, asked without it or with another, `400`.
//!
//! The route is the one the router matched, not a second reading of the path: a `{*name}` that
//! takes several segments, a verb the client percent-encoded and a `HEAD` answered by the handler
//! of a `GET` are all asked under what the contract states of that route.
//!
//! A custom method is told by the contract's own words, not by the colon: an identifier may hold
//! one, `urn:book:1`. Where a contract states the parameter alone with the same method, a verb the
//! handler reads and no contract states is asked as that parameter, by whoever may ask it.

use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::MatchedPath;
use http::{Method, Request, Response};
use tower_service::Service;

use permguard_core::authz::{Admission, Resource};

/// What asking a route requires of a caller's operations, each held anywhere under one of the
/// route's scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requirement {
    /// Every one of these operations: `catalog.write + policy.push`.
    All(Vec<String>),
    /// Any one of these operations: `keys.admin | membership.admin`.
    Any(Vec<String>),
}

impl Requirement {
    /// The requirement a contract's `operation` states: operations joined by `+` are all
    /// required, by `|` any one.
    pub fn of(text: &str) -> Self {
        let names = |separator: char| -> Vec<String> {
            text.split(separator)
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect()
        };
        if text.contains('|') {
            Self::Any(names('|'))
        } else {
            Self::All(names('+'))
        }
    }

    /// The operations named, for the log.
    fn describe(&self) -> String {
        match self {
            Self::All(names) => names.join(" + "),
            Self::Any(names) => names.join(" | "),
        }
    }
}

/// One route of a surface and what asking it requires: its operations, and the scopes they may
/// be held under, any one of them enough to be asked at all.
#[derive(Debug, Clone)]
pub struct AdmittedRoute {
    /// The HTTP method, or `None` for a gRPC method, whose path is the whole route.
    pub method: Option<Method>,
    /// The path template, `{name}` standing for one segment and `{name}:verb` for one segment
    /// ending in `:verb`, a custom method (AIP-136); for gRPC, `/package.Service/Method`.
    pub path: String,
    pub requires: Requirement,
    pub scopes: Vec<Resource>,
    /// Whether the bearer of an access token may ask this route whatever it holds, because the
    /// route may name the bearer's own token or its own identity (`own_token` in the contract):
    /// revoking one's own token or reading one's own identity widens nothing. The handler decides
    /// which token or identity is named; any other stays under [`requires`](Self::requires)
    /// there (BUG-0333).
    pub own_token: bool,
}

/// A route of a surface no token's standing is asked for: any caller reaches its handler, which
/// tells its caller, where it has to, by the credential the contract names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedRoute {
    /// An HTTP method on a path, its template as [`AdmittedRoute::path`] writes one.
    Http(Method, String),
    /// One gRPC method, `/package.Service/Method`.
    Rpc(String),
    /// Every method of a gRPC service, `package.Service`.
    Service(String),
}

/// Whether the route the router serves on `template` answers the path a contract writes as
/// `stated`. The names of the parameters are each side's own; a custom method (AIP-136),
/// `{name}:verb`, is answered by the route of its parameter, whose handler reads the verb, and a
/// `{*name}`, which takes every segment left, answers for a parameter the contract ends in.
pub fn covers(template: &str, stated: &str) -> bool {
    let mut held = template.split('/');
    let mut wanted = stated.split('/');
    loop {
        match (held.next(), wanted.next()) {
            (None, None) => return true,
            (Some(segment), Some(stated)) if segment == stated => {}
            (Some(segment), Some(stated))
                if segment.starts_with('{')
                    && segment.ends_with('}')
                    && stated.starts_with('{')
                    && (!segment.starts_with("{*") || wanted.clone().next().is_none()) => {}
            _ => return false,
        }
    }
}

/// Whether `path`, which the router matched to `template`, is the one a contract writes as
/// `stated`, `template` [covering](covers) it: with the custom method, `Some(true)`, when `stated`
/// names one, and `Some(false)` when it names none.
fn asked(template: &str, stated: &str, path: &str) -> Option<bool> {
    let named = stated.split('/').enumerate().find_map(|(at, segment)| {
        let (_, verb) = segment.strip_prefix('{')?.split_once("}:")?;
        Some((at, verb))
    });
    let Some((at, verb)) = named else {
        return Some(false);
    };
    let last = template.split('/').count() == at + 1;
    let segment = if last {
        path.splitn(at + 1, '/').nth(at)?
    } else {
        path.split('/').nth(at)?
    };
    // With no name before it, `:verb`, it is the verb all the same: its handler refuses the name.
    decoded(segment)
        .strip_suffix(verb)?
        .ends_with(':')
        .then_some(true)
}

/// `segment` as its handler reads it, percent-decoded: `t1%3Arevoke` asks what `t1:revoke` does.
fn decoded(segment: &str) -> String {
    let mut bytes = Vec::with_capacity(segment.len());
    let mut rest = segment.as_bytes();
    while let [first, after @ ..] = rest {
        let hex = |at: usize| char::from(*after.get(at)?).to_digit(16);
        match (first, hex(0), hex(1)) {
            (b'%', Some(high), Some(low)) => {
                bytes.extend(u8::try_from(high * 16 + low));
                rest = &after[2..];
            }
            _ => {
                bytes.push(*first);
                rest = after;
            }
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// What the contracts state of every route of a surface.
#[derive(Debug, Default)]
struct Table {
    admitted: Vec<AdmittedRoute>,
    opened: Vec<OpenedRoute>,
}

/// What a request asks, as the contracts state it.
enum Asked<'t> {
    ByStanding(&'t AdmittedRoute),
    ByAnyone,
    /// The path is stated, and not with this method.
    NoMethod,
    /// The path and the method are stated with these custom methods alone, `{name}:verb`.
    NoCustomMethod(Vec<&'t str>),
    /// Nothing states it.
    Unstated,
}

impl Table {
    /// The route `request` asks, by what the router matched it to.
    fn find(&self, request: &Request<Body>) -> Asked<'_> {
        let path = request.uri().path();
        if let Some(rpc) = self
            .admitted
            .iter()
            .find(|route| route.method.is_none() && route.path == path)
        {
            return Asked::ByStanding(rpc);
        }
        let service = path.strip_prefix('/').and_then(|path| path.split_once('/'));
        if self.opened.iter().any(|route| match route {
            OpenedRoute::Http(..) => false,
            OpenedRoute::Rpc(rpc) => rpc == path,
            OpenedRoute::Service(name) => service.is_some_and(|(of, _)| of == name),
        }) {
            return Asked::ByAnyone;
        }

        let Some(template) = request.extensions().get::<MatchedPath>() else {
            return Asked::Unstated;
        };
        // The router answers a `HEAD` with the handler of the `GET`.
        let method = match *request.method() {
            Method::HEAD => &Method::GET,
            ref method => method,
        };
        let template = template.as_str();
        // One route answers every custom method of its parameter: the one asked wins over the
        // parameter alone.
        for by_verb in [true, false] {
            let answers = |stated: &str| {
                covers(template, stated) && asked(template, stated, path) == Some(by_verb)
            };
            if let Some(route) = self
                .admitted
                .iter()
                .find(|route| route.method.as_ref() == Some(method) && answers(&route.path))
            {
                return Asked::ByStanding(route);
            }
            if self.opened.iter().any(
                |route| matches!(route, OpenedRoute::Http(of, stated) if of == method && answers(stated)),
            ) {
                return Asked::ByAnyone;
            }
        }

        let stated = self.admitted.iter().filter_map(|route| {
            let of = route.method.as_ref()?;
            Some((of, route.path.as_str()))
        });
        let stated = stated.chain(self.opened.iter().filter_map(|route| match route {
            OpenedRoute::Http(of, path) => Some((of, path.as_str())),
            OpenedRoute::Rpc(_) | OpenedRoute::Service(_) => None,
        }));
        let on_path: Vec<_> = stated.filter(|(_, path)| covers(template, path)).collect();
        if on_path.is_empty() {
            return Asked::Unstated;
        }
        let custom: Vec<&str> = on_path
            .into_iter()
            .filter(|(of, _)| *of == method)
            .map(|(_, path)| &path[path.rfind('/').map_or(0, |at| at + 1)..])
            .collect();
        if custom.is_empty() {
            return Asked::NoMethod;
        }
        Asked::NoCustomMethod(custom)
    }
}

/// Refuses, before the handler, a caller that holds a route's operation nowhere under its scope,
/// and every caller of a route no contract states. Laid over the routes of a router
/// (`Router::route_layer`), which says which of them it matched.
#[derive(Clone)]
pub struct AdmissionLayer {
    admission: Arc<dyn Admission>,
    table: Arc<Table>,
}

impl AdmissionLayer {
    /// A layer deciding with `admission` who asks the `admitted` routes, and letting anyone ask
    /// the `opened` ones.
    pub fn new(
        admission: Arc<dyn Admission>,
        admitted: Vec<AdmittedRoute>,
        opened: Vec<OpenedRoute>,
    ) -> Self {
        Self {
            admission,
            table: Arc::new(Table { admitted, opened }),
        }
    }
}

impl<S> tower_layer::Layer<S> for AdmissionLayer {
    type Service = Admitted<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Admitted {
            inner,
            admission: Arc::clone(&self.admission),
            table: Arc::clone(&self.table),
        }
    }
}

/// A service whose closed routes are asked only by a caller with standing under them.
#[derive(Clone)]
pub struct Admitted<S> {
    inner: S,
    admission: Arc<dyn Admission>,
    table: Arc<Table>,
}

impl<S> Service<Request<Body>> for Admitted<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let grpc = crate::gate::speaks_grpc(&request);
        let route = match self.table.find(&request) {
            Asked::ByStanding(route) => route,
            Asked::ByAnyone => return Box::pin(self.inner.call(request)),
            Asked::NoMethod => return refuse(request, crate::gate::method_unserved(), grpc),
            Asked::NoCustomMethod(custom) => {
                let refused = crate::gate::custom_method_unserved(&custom, grpc);
                return refuse(request, refused, grpc);
            }
            Asked::Unstated => {
                tracing::info!(
                    event.name = "transport.route_unstated",
                    component = "transport",
                    "refused what no contract states, as not served"
                );
                return refuse(request, crate::gate::unserved(grpc), grpc);
            }
        };
        let actor = crate::actor::actor_of(request.extensions());
        let bearer = matches!(
            actor.as_ref(),
            permguard_core::authz::Actor::Authenticated(context) if context.token().is_some()
        );
        if route.own_token && bearer {
            return Box::pin(self.inner.call(request));
        }
        // An operation is held when it is held anywhere under any one of the scopes.
        let held = |operation: &str| -> Result<(), permguard_core::AccessDenial> {
            let mut refused = None;
            for scope in &route.scopes {
                match self.admission.may_act_under(&actor, operation, scope) {
                    Ok(()) => return Ok(()),
                    Err(denial) => refused = Some(denial),
                }
            }
            Err(refused.unwrap_or_else(|| {
                permguard_core::AccessDenial::forbidden("the route names no scope")
            }))
        };
        let decided = match &route.requires {
            Requirement::All(names) => names.iter().try_for_each(|name| held(name)),
            Requirement::Any(names) => names
                .iter()
                .map(|name| held(name))
                .reduce(|first, next| first.or(next))
                .unwrap_or_else(|| {
                    Err(permguard_core::AccessDenial::forbidden(
                        "the route names no operation",
                    ))
                }),
        };
        if let Err(denial) = decided {
            tracing::info!(
                event.name = "transport.route_refused",
                component = "transport",
                operation = route.requires.describe(),
                error.code = denial.code(),
                "refused a route to a caller holding nothing under its scope"
            );
            return refuse(request, crate::gate::refused(denial, grpc), grpc);
        }
        Box::pin(self.inner.call(request))
    }
}

/// `refused`, in place of what `request` asked.
fn refuse<E: 'static>(
    request: Request<Body>,
    refused: Response<Body>,
    grpc: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response<Body>, E>> + Send>> {
    let body = request.into_body();
    Box::pin(async move { Ok(crate::gate::answered(body, refused, grpc).await) })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use axum::Router;
    use axum::routing::{get, post};
    use permguard_core::AccessDenial;
    use permguard_core::authz::{Actor, ActorContext, Authentication, Principal, TokenGrant};
    use tower::ServiceExt as _;

    /// Admits a token bearing the operation under the scope's plane, nobody else.
    struct ByToken;

    impl Admission for ByToken {
        fn may_act_under(
            &self,
            actor: &Actor,
            operation: &str,
            scope: &Resource,
        ) -> Result<(), AccessDenial> {
            let Actor::Authenticated(context) = actor else {
                return Err(AccessDenial::unauthenticated("nobody"));
            };
            let Some(grant) = context.token() else {
                return Err(AccessDenial::forbidden("no token"));
            };
            if grant.permits_anywhere_under(operation, scope) {
                Ok(())
            } else {
                Err(AccessDenial::forbidden("not there"))
            }
        }
    }

    fn bearer(operation: &str, selector: &str) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: Some(permguard_core::authz::TenantClaim {
                    id: permguard_core::identifier::Tenant::Platform,
                    r#type: permguard_core::identifier::TenantType::Administration,
                }),
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                details: vec![permguard_core::authz::AuthorizationDetail {
                    actions: [operation.to_owned()].into_iter().collect(),
                    selector: permguard_core::authz::Selector::parse(selector).expect("a selector"),
                }],
                jti: "j".to_owned(),
                list_uri: String::new(),
                list_iat: 0,
                list_digest: [0; 32],
                list_index: 0,
            },
        ))
    }

    fn router(routes: Vec<AdmittedRoute>) -> Router {
        Router::new()
            .route("/catalog/v1/zones/{zone}", get(|| async { "read" }))
            .route("/catalog/v1/zones", post(|| async { "made" }))
            .route("/health", get(|| async { "fine" }))
            .route(
                "/permguard.control.v1.Catalog/CreateZone",
                post(|| async { "made" }),
            )
            .route_layer(AdmissionLayer::new(
                Arc::new(ByToken),
                routes,
                vec![OpenedRoute::Http(Method::GET, "/health".to_owned())],
            ))
    }

    fn routes() -> Vec<AdmittedRoute> {
        vec![
            AdmittedRoute {
                method: Some(Method::GET),
                path: "/catalog/v1/zones/{zone}".to_owned(),
                requires: Requirement::of("catalog.read"),
                scopes: vec![Resource::plane("control")],
                own_token: false,
            },
            AdmittedRoute {
                method: Some(Method::POST),
                path: "/catalog/v1/zones".to_owned(),
                requires: Requirement::of("catalog.write + policy.push"),
                scopes: vec![Resource::host(), Resource::plane("control")],
                own_token: false,
            },
            AdmittedRoute {
                method: None,
                path: "/permguard.control.v1.Catalog/CreateZone".to_owned(),
                requires: Requirement::of("catalog.write | keys.admin"),
                scopes: vec![Resource::plane("control")],
                own_token: false,
            },
        ]
    }

    async fn ask(
        router: &Router,
        method: Method,
        path: &str,
        actor: Option<Actor>,
        grpc: bool,
    ) -> u16 {
        let mut request = Request::builder().method(method).uri(path);
        if grpc {
            request = request.header("content-type", "application/grpc");
        }
        let mut request = request.body(Body::from("{")).expect("a request");
        if let Some(actor) = actor {
            request.extensions_mut().insert(Arc::new(actor));
        }
        router
            .clone()
            .oneshot(request)
            .await
            .expect("an answer")
            .status()
            .as_u16()
    }

    /// Nobody is refused `401` and a token holding the operation elsewhere `403`, before the
    /// handler and whatever the body holds; a token holding it anywhere under the scope passes
    /// to the handler, as does anyone who asks a route the contracts open.
    #[tokio::test]
    async fn a_closed_route_is_asked_only_with_standing_under_its_scope() {
        let router = router(routes());
        assert_eq!(
            ask(&router, Method::GET, "/catalog/v1/zones/z?x=1", None, false).await,
            401
        );
        assert_eq!(
            ask(
                &router,
                Method::GET,
                "/catalog/v1/zones/z",
                Some(bearer("catalog.read", "plane/data/*")),
                false
            )
            .await,
            403
        );
        assert_eq!(
            ask(
                &router,
                Method::GET,
                "/catalog/v1/zones/z",
                Some(bearer(
                    "catalog.read",
                    "plane/control/tenant/platform/profile/native/zone/other"
                )),
                false
            )
            .await,
            200,
            "held somewhere under the plane: the handler decides which zone"
        );
        assert_eq!(
            ask(&router, Method::GET, "/catalog/v1/zones", None, false).await,
            405,
            "a method the route does not take is the router's answer"
        );
        assert_eq!(ask(&router, Method::GET, "/health", None, false).await, 200);
        assert_eq!(
            ask(
                &router,
                Method::POST,
                "/permguard.control.v1.Catalog/CreateZone",
                None,
                true
            )
            .await,
            200,
            "a gRPC refusal is a 200 with a grpc-status"
        );
    }

    /// A literal route beside a templated one that also matches its path is admitted under its own
    /// requirement, whichever the table lists first, as the router routes it.
    #[tokio::test]
    async fn a_literal_route_is_admitted_under_its_own_requirement_beside_a_template() {
        let route = |path: &str, operation: &str, plane: &str| AdmittedRoute {
            method: Some(Method::GET),
            path: path.to_owned(),
            requires: Requirement::of(operation),
            scopes: vec![Resource::plane(plane)],
            own_token: false,
        };
        let router = Router::new()
            .route("/catalog/v1/zones/{zone}", get(|| async { "read" }))
            .route("/catalog/v1/zones/mine", get(|| async { "mine" }))
            .route_layer(AdmissionLayer::new(
                Arc::new(ByToken),
                vec![
                    route("/catalog/v1/zones/{zone}", "catalog.read", "control"),
                    route("/catalog/v1/zones/mine", "decision.evaluate", "data"),
                ],
                Vec::new(),
            ));
        let evaluator = || Some(bearer("decision.evaluate", "plane/data/*"));
        assert_eq!(
            ask(
                &router,
                Method::GET,
                "/catalog/v1/zones/mine",
                evaluator(),
                false
            )
            .await,
            200
        );
        assert_eq!(
            ask(
                &router,
                Method::GET,
                "/catalog/v1/zones/z",
                evaluator(),
                false
            )
            .await,
            403
        );
    }

    /// A route that may name the bearer's own token admits any bearer of a token, whatever it
    /// holds, and the handler decides which token is named; nobody, and a caller with no token,
    /// is still refused by the requirement (BUG-0333).
    #[tokio::test]
    async fn a_route_naming_the_own_token_admits_any_bearer_and_nobody_else() {
        let revoke = |own_token| AdmittedRoute {
            method: Some(Method::POST),
            path: "/authority/v1/tokens/{jti}:revoke".to_owned(),
            requires: Requirement::of("tokens.revoke"),
            scopes: vec![Resource::plane("authority")],
            own_token,
        };
        let router = |own_token| {
            Router::new()
                .route("/authority/v1/tokens/{jti}", post(|| async { "revoked" }))
                .route_layer(AdmissionLayer::new(
                    Arc::new(ByToken),
                    vec![revoke(own_token)],
                    Vec::new(),
                ))
        };
        let path = "/authority/v1/tokens/0198f2aa-0000-7000-8000-000000000001:revoke";
        let evaluator = || Some(bearer("decision.evaluate", "plane/data/*"));
        assert_eq!(
            ask(&router(true), Method::POST, path, evaluator(), false).await,
            200,
            "a bearer reaches the handler, which decides whose token it is"
        );
        assert_eq!(
            ask(&router(false), Method::POST, path, evaluator(), false).await,
            403,
            "without the flag the route stays the operation's"
        );
        assert_eq!(
            ask(&router(true), Method::POST, path, None, false).await,
            401
        );
        let certificate = Actor::Authenticated(ActorContext::new(
            Principal::bootstrap(&"ab".repeat(32)).expect("a principal"),
            Authentication::Certificate,
            None,
        ));
        assert_eq!(
            ask(&router(true), Method::POST, path, Some(certificate), false).await,
            403,
            "a caller with no token has no own token to name"
        );
    }

    /// A gRPC refusal carries its status in the trailers' place, as the transport answers every
    /// denial on gRPC.
    #[tokio::test]
    async fn a_grpc_route_is_refused_in_grpc() {
        let router = router(routes());
        let request = Request::builder()
            .method(Method::POST)
            .uri("/permguard.control.v1.Catalog/CreateZone")
            .header("content-type", "application/grpc")
            .body(Body::empty())
            .expect("a request");
        let response = router.oneshot(request).await.expect("an answer");
        assert_eq!(
            response
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok()),
            Some("16"),
            "UNAUTHENTICATED"
        );
    }

    /// `+` requires every operation named, `|` any one of them.
    #[tokio::test]
    async fn a_requirement_is_all_of_or_any_of_its_operations() {
        let router = router(routes());
        let both = Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/ops",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: Some(permguard_core::authz::TenantClaim {
                    id: permguard_core::identifier::Tenant::Platform,
                    r#type: permguard_core::identifier::TenantType::Administration,
                }),
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                details: vec![permguard_core::authz::AuthorizationDetail {
                    actions: ["catalog.write".to_owned(), "policy.push".to_owned()]
                        .into_iter()
                        .collect(),
                    selector: permguard_core::authz::Selector::parse("plane/control/*")
                        .expect("a selector"),
                }],
                jti: "j".to_owned(),
                list_uri: String::new(),
                list_iat: 0,
                list_digest: [0; 32],
                list_index: 0,
            },
        ));
        assert_eq!(
            ask(
                &router,
                Method::POST,
                "/catalog/v1/zones",
                Some(both),
                false
            )
            .await,
            200
        );
        assert_eq!(
            ask(
                &router,
                Method::POST,
                "/catalog/v1/zones",
                Some(bearer("catalog.write", "plane/control/*")),
                false
            )
            .await,
            403,
            "one of two required operations"
        );
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/permguard.control.v1.Catalog/CreateZone")
            .header("content-type", "application/grpc")
            .body(Body::empty())
            .expect("a request");
        request
            .extensions_mut()
            .insert(Arc::new(bearer("keys.admin", "plane/control/*")));
        let response = router.clone().oneshot(request).await.expect("an answer");
        assert!(
            response.headers().get("grpc-status").is_none(),
            "one of two alternatives: the handler answered"
        );
        assert_eq!(
            Requirement::of("a + b"),
            Requirement::All(vec!["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            Requirement::of("a | b"),
            Requirement::Any(vec!["a".to_owned(), "b".to_owned()])
        );
    }

    /// The rows of `POST /books/{id}:lend`, asked by a token, and of `GET` and `POST` on
    /// `/books/{id}`, the first asked by a token and the second by anyone.
    fn books(route: &str) -> Router {
        let asked = |method, path: &str| AdmittedRoute {
            method: Some(method),
            path: path.to_owned(),
            requires: Requirement::of("books.read"),
            scopes: vec![Resource::plane("library")],
            own_token: false,
        };
        let answer = || async { "served" };
        Router::new()
            .route(route, get(answer).post(answer).delete(answer))
            .route_layer(AdmissionLayer::new(
                Arc::new(ByToken),
                vec![
                    asked(Method::GET, "/books/{id}"),
                    asked(Method::POST, "/books/{id}:lend"),
                ],
                vec![OpenedRoute::Http(Method::POST, "/books/{id}".to_owned())],
            ))
    }

    /// Every path a route takes is asked under what the contract states of the route: the
    /// segments of a `{*id}`, a verb percent-encoded, the `HEAD` of a `GET`.
    #[tokio::test]
    async fn iso_007_no_spelling_of_a_path_passes_its_admission() {
        for route in ["/books/{book}", "/books/{*book}"] {
            let router = books(route);
            for (method, path) in [
                (Method::GET, "/books/b1"),
                (Method::HEAD, "/books/b1"),
                (Method::POST, "/books/b1:lend"),
                (Method::POST, "/books/b1%3Alend"),
                (Method::POST, "/books/b1:l%65nd"),
                (Method::POST, "/books/:lend"),
                (Method::POST, "/books/%3Alend"),
            ] {
                assert_eq!(
                    ask(&router, method.clone(), path, None, false).await,
                    401,
                    "{method} {path} on {route}"
                );
            }
            for path in ["/books/b1", "/books/urn:book:1", "/books/b1lend"] {
                assert_eq!(
                    ask(&router, Method::POST, path, None, false).await,
                    200,
                    "POST {path} on {route} is the open one"
                );
            }
        }
        let router = books("/books/{*book}");
        for (method, path) in [
            (Method::GET, "/books/b1/pages/2"),
            (Method::POST, "/books/b1/pages/2:lend"),
        ] {
            assert_eq!(ask(&router, method, path, None, false).await, 401, "{path}");
        }
    }

    /// What no contract states is answered as not served, to a caller that holds everything too.
    #[tokio::test]
    async fn iso_007_a_route_no_contract_states_is_not_served() {
        let router = books("/books/{book}");
        let librarian = || Some(bearer("books.read", "plane/library/*"));
        assert_eq!(
            ask(&router, Method::GET, "/books/b1", librarian(), false).await,
            200
        );
        assert_eq!(
            ask(&router, Method::DELETE, "/books/b1", librarian(), false).await,
            405,
            "its path is stated, and not with this method"
        );
        // The verb is what the contract says who may ask: without one of them nobody is said.
        let lent = Router::new()
            .route("/books/{book}", post(|| async { "served" }))
            .route("/shelves/{shelf}", post(|| async { "served" }))
            .route_layer(AdmissionLayer::new(
                Arc::new(ByToken),
                vec![AdmittedRoute {
                    method: Some(Method::POST),
                    path: "/books/{id}:lend".to_owned(),
                    requires: Requirement::of("books.read"),
                    scopes: vec![Resource::plane("library")],
                    own_token: false,
                }],
                Vec::new(),
            ));
        for (path, status) in [
            ("/books/b1:lend", 200),
            ("/books/b1:burn", 400),
            ("/books/b1", 400),
            ("/shelves/s1", 404),
        ] {
            assert_eq!(
                ask(&lent, Method::POST, path, librarian(), false).await,
                status,
                "{path}"
            );
        }

        let service = Router::new()
            .route("/library.v1.Books/{*method}", post(|| async { "served" }))
            .route("/library.v1.Health/{*method}", post(|| async { "served" }))
            .route_layer(AdmissionLayer::new(
                Arc::new(ByToken),
                Vec::new(),
                vec![
                    OpenedRoute::Rpc("/library.v1.Books/List".to_owned()),
                    OpenedRoute::Service("library.v1.Health".to_owned()),
                ],
            ));
        let status = async |path: &str| {
            let request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("content-type", "application/grpc")
                .body(Body::empty())
                .expect("a request");
            let response = service.clone().oneshot(request).await.expect("an answer");
            let status = response.headers().get("grpc-status");
            status.and_then(|status| status.to_str().ok().map(str::to_owned))
        };
        assert_eq!(status("/library.v1.Books/List").await, None);
        assert_eq!(status("/library.v1.Health/Check").await, None);
        for path in ["/library.v1.Books/Burn", "/library.v1.Books/List/All"] {
            assert_eq!(status(path).await.as_deref(), Some("12"), "{path}");
        }
    }

    /// A gRPC method is asked under its own requirement whatever the caller says it speaks.
    #[tokio::test]
    async fn iso_007_a_grpc_method_asked_as_http_is_admitted_all_the_same() {
        let router = router(routes());
        let path = "/permguard.control.v1.Catalog/CreateZone";
        assert_eq!(ask(&router, Method::POST, path, None, false).await, 401);
        assert_eq!(
            ask(&router, Method::GET, "/catalog/v1/zones/z", None, true).await,
            200,
            "a gRPC refusal is a 200 with a grpc-status"
        );
        let request = Request::builder()
            .uri("/catalog/v1/zones/z")
            .header("content-type", "application/grpc")
            .body(Body::empty())
            .expect("a request");
        let response = router.oneshot(request).await.expect("an answer");
        assert!(response.headers().get("grpc-status").is_some(), "refused");
    }

    /// A template covers the contract's path segment by segment, and the whole of it.
    #[test]
    fn a_route_covers_what_its_contract_writes_segment_by_segment() {
        let sources = "/authority/v1/tenants/{tenant}/identity-sources";
        for (template, stated, covered) in [
            ("/zones/{zone}", "/zones/{name}", true),
            ("/zones/{zone}", "/zones/{name}:close", true),
            ("/zones/{zone}", "/zones/mine", false),
            ("/zones/{zone}", "/zones/{name}/ledgers", false),
            ("/zones/mine", "/zones/{name}", false),
            ("/zones/{*rest}", "/zones/{name}", true),
            ("/zones/{*rest}", "/zones/{name}:close", true),
            ("/zones/{*rest}", "/zones/{name}/ledgers", false),
            ("/zones/{*rest}", "/zones/mine", false),
            ("/{*rest}", "/zones/{name}", false),
        ] {
            assert_eq!(covers(template, stated), covered, "{template} {stated}");
        }
        let template = format!("{sources}/{{source}}");
        let stated = format!("{sources}/{{name}}:disable");
        let platform = "/authority/v1/tenants/platform/identity-sources";
        for (path, named) in [
            ("acme-ca:disable", Some(true)),
            ("acme%2Dca%3adisable", Some(true)),
            (":disable", Some(true)),
            ("%3Adisable", Some(true)),
            ("acme-ca:enable", None),
            ("acme-ca", None),
            ("acme-ca%3", None),
        ] {
            let path = format!("{platform}/{path}");
            assert_eq!(asked(&template, &stated, &path), named, "{path}");
        }
        assert_eq!(
            asked("/zones/{zone}", "/zones/{name}", "/zones/z:x"),
            Some(false)
        );
    }
}
