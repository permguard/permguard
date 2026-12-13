// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who a request acts as, decided once at the boundary and carried as an extension.
//!
//! The acceptor attached the peer's certificate identity to the connection; this layer asks the
//! Host's [`Authenticator`] what that identity, or the bearer token the request carries, maps to,
//! and attaches the [`Actor`] to the request. Nothing after it can change the answer: a handler
//! reads the actor, it does not build one. A credential that fails verification is answered here,
//! before any handler runs, in the caller's own protocol.
//!
//! A router without this layer has no actor on its requests, and [`actor_of`] reads that as a
//! credential nobody mapped: refused, never anonymous. Only this layer produces
//! [`Actor::Anonymous`], so a surface composed without an authentication boundary is closed, not
//! open to whatever the configuration declares public.

use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use http::{Request, Response};
use tower_service::Service;

use permguard_core::PeerIdentity;
use permguard_core::authz::{Actor, Authenticator, ListenerProfile, Presented};
use permguard_core::identifier::Identifier;

/// Attaches the actor to every request, or refuses the request when its credential fails.
#[derive(Clone)]
pub struct ActorLayer {
    authenticator: Arc<dyn Authenticator>,
    clear_bearer_refused: bool,
    client_authentication: Arc<[String]>,
    anonymous_refused: Option<Arc<[String]>>,
    serving: Arc<[Identifier]>,
}

impl ActorLayer {
    /// Builds the layer over the Host's authenticator.
    pub fn new(authenticator: Arc<dyn Authenticator>) -> Self {
        Self {
            authenticator,
            clear_bearer_refused: false,
            client_authentication: Arc::from(Vec::new()),
            anonymous_refused: None,
            serving: Arc::from(Vec::new()),
        }
    }

    /// The identifiers the listener answers as: a token's `aud` must be one of them.
    pub fn serving(mut self, identifiers: impl IntoIterator<Item = Identifier>) -> Self {
        self.serving = identifiers.into_iter().collect::<Vec<_>>().into();
        self
    }

    /// Refuses a request that presents neither a certificate nor a bearer token, `401` with the
    /// `Mutual-TLS` and `Bearer` challenges, on every path but `open`: what a listener that asks
    /// for a certificate without requiring one promises, the Authority Plane's own, a connection
    /// admitted without a certificate whose requests a token authenticates or are refused, never
    /// served under the public grants (BUG-0263). `open` names what answers nobody in particular:
    /// the probes and the discovery documents.
    pub fn refusing_anonymous(mut self, open: impl IntoIterator<Item = String>) -> Self {
        self.anonymous_refused = Some(open.into_iter().collect::<Vec<_>>().into());
        self
    }

    /// Paths where `Authorization: Basic` is a client's credential the route reads itself, an
    /// OAuth token endpoint's `client_secret_basic` (RFC 6749 §2.3.1), not a claim to be somebody
    /// this boundary decides: there the header passes unread, and the route reads the credential,
    /// a secret or the certificate the connection proved. Every other path still refuses the
    /// scheme.
    pub fn client_authentication(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.client_authentication = paths.into_iter().collect::<Vec<_>>().into();
        self
    }

    /// Refuses every bearer token, unread: the listener is in the clear, neither on a loopback
    /// address nor behind a declared TLS terminator, where a token would cross the network as
    /// plainly as a password (WP-8.1).
    pub fn refusing_clear_bearer(mut self, refused: bool) -> Self {
        self.clear_bearer_refused = refused;
        self
    }
}

impl<S> tower_layer::Layer<S> for ActorLayer {
    type Service = Actored<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Actored {
            inner,
            authenticator: Arc::clone(&self.authenticator),
            clear_bearer_refused: self.clear_bearer_refused,
            client_authentication: Arc::clone(&self.client_authentication),
            anonymous_refused: self.anonymous_refused.clone(),
            serving: Arc::clone(&self.serving),
        }
    }
}

/// A service whose requests carry their actor.
#[derive(Clone)]
pub struct Actored<S> {
    inner: S,
    authenticator: Arc<dyn Authenticator>,
    clear_bearer_refused: bool,
    client_authentication: Arc<[String]>,
    anonymous_refused: Option<Arc<[String]>>,
    serving: Arc<[Identifier]>,
}

/// How long a request whose credential names something being fetched waits for it, at most, and
/// how often it asks again (BUG-0336).
const PENDING_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
const PENDING_POLL: std::time::Duration = std::time::Duration::from_millis(100);

impl<S> Service<Request<Body>> for Actored<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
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

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        let peer = request
            .extensions()
            .get::<Arc<PeerIdentity>>()
            .map(Arc::clone);
        let grpc = crate::gate::speaks_grpc(&request);
        // Credentials the server does not understand are refused, not ignored (RFC 7235): an
        // `Authorization` header is a claim to be somebody, and only `Bearer` is a claim this
        // boundary can read.
        let client_authenticates = self
            .client_authentication
            .iter()
            .any(|path| path == request.uri().path());
        let bearer = match bearer_of(&request, client_authenticates, self.clear_bearer_refused) {
            Ok(bearer) => bearer,
            Err((denial, challenged)) => {
                let body = request.into_body();
                return Box::pin(async move {
                    let refusal = if challenged {
                        bearer_refused(denial, grpc)
                    } else {
                        crate::gate::refused(denial, grpc)
                    };
                    Ok(crate::gate::drained(body, refusal).await)
                });
            }
        };
        // How the listener proves a caller's key, attached by the transport outside this layer;
        // a request that carries none is on TLS, the default `client_auth: none`.
        let profile = request
            .extensions()
            .get::<ListenerProfile>()
            .copied()
            .unwrap_or_default();
        let serving = Arc::clone(&self.serving);
        match self
            .authenticator
            .authenticate(&Presented::new(peer.as_deref(), bearer.as_deref()).on(profile, &serving))
        {
            Ok(Actor::Anonymous)
                if !client_authenticates
                    && self.anonymous_refused.as_ref().is_some_and(|open| {
                        let path = request.uri().path();
                        !open.iter().any(|exempt| {
                            path == exempt
                                || (exempt.ends_with('/') && path.starts_with(exempt.as_str()))
                        })
                    }) =>
            {
                let body = request.into_body();
                Box::pin(async move {
                    let denial = permguard_core::AccessDenial::unauthenticated(
                        "this listener admits a connection without a certificate only for a \
                         bearer token to authenticate its requests: present a certificate or a \
                         token",
                    );
                    let mut refusal = crate::gate::refused(denial, grpc);
                    if !grpc {
                        refusal.headers_mut().append(
                            http::header::WWW_AUTHENTICATE,
                            http::HeaderValue::from_static(
                                permguard_core::api::BEARER_REQUIRED_CHALLENGE,
                            ),
                        );
                    }
                    Ok(crate::gate::drained(body, refusal).await)
                })
            }
            Ok(actor) => {
                let by_token =
                    matches!(&actor, Actor::Authenticated(context) if context.token().is_some());
                request.extensions_mut().insert(Arc::new(actor));
                let answer = self.inner.call(request);
                if !by_token || grpc {
                    return Box::pin(answer);
                }
                // A token caller refused for what it asked is told the token's scope or target is
                // what fell short (RFC 6750 `insufficient_scope`).
                Box::pin(async move {
                    let mut response = answer.await?;
                    if response.status() == http::StatusCode::FORBIDDEN {
                        response.headers_mut().append(
                            http::header::WWW_AUTHENTICATE,
                            http::HeaderValue::from_static(permguard_core::api::SCOPE_CHALLENGE),
                        );
                    }
                    Ok(response)
                })
            }
            // A credential naming what is being fetched, a status list the Host does not hold yet:
            // asked again for a moment, never refused as invalid (BUG-0336). Still pending after
            // the wait, `503` with `Retry-After`.
            Err(denial) if denial.is_pending() => {
                let clone = self.inner.clone();
                let mut inner = std::mem::replace(&mut self.inner, clone);
                let authenticator = Arc::clone(&self.authenticator);
                Box::pin(async move {
                    let mut settled = Err(denial);
                    let mut waited = std::time::Duration::ZERO;
                    while waited < PENDING_WAIT
                        && settled
                            .as_ref()
                            .is_err_and(permguard_core::AccessDenial::is_pending)
                    {
                        tokio::time::sleep(PENDING_POLL).await;
                        waited += PENDING_POLL;
                        settled = authenticator.authenticate(
                            &Presented::new(peer.as_deref(), bearer.as_deref())
                                .on(profile, &serving),
                        );
                    }
                    match settled {
                        Ok(actor) => {
                            request.extensions_mut().insert(Arc::new(actor));
                            inner.call(request).await
                        }
                        Err(denial) => {
                            let pending = denial.is_pending();
                            let body = request.into_body();
                            let mut refusal = if pending {
                                crate::gate::refused(denial, grpc)
                            } else {
                                bearer_refused(denial, grpc)
                            };
                            if pending && !grpc {
                                refusal.headers_mut().insert(
                                    http::header::RETRY_AFTER,
                                    http::HeaderValue::from_static("1"),
                                );
                            }
                            Ok(crate::gate::drained(body, refusal).await)
                        }
                    }
                })
            }
            Err(denial) => {
                tracing::warn!(
                    event.name = "transport.credential_refused",
                    component = "transport",
                    error.code = denial.code(),
                    "refused a credential that did not verify"
                );
                let challenged = bearer.is_some();
                let body = request.into_body();
                Box::pin(async move {
                    let refusal = if challenged {
                        bearer_refused(denial, grpc)
                    } else {
                        crate::gate::refused(denial, grpc)
                    };
                    Ok(crate::gate::drained(body, refusal).await)
                })
            }
        }
    }
}

/// The bearer token a request carries, read as RFC 7235 has it, or why it is refused unread and
/// whether the refusal challenges for a bearer. Credentials the server does not understand are
/// refused, not ignored: an `Authorization` header is a claim to be somebody, and only `Bearer`
/// is a claim this boundary can read; on a path where a client proves itself with `Basic`, the
/// token endpoint's, the header passes unread to the route. Nothing secret crosses a listener in
/// the clear: a bearer or a client secret on one is refused before it is read.
fn bearer_of(
    request: &Request<Body>,
    client_authenticates: bool,
    clear_bearer_refused: bool,
) -> Result<Option<String>, (permguard_core::AccessDenial, bool)> {
    let Some(value) = request.headers().get(http::header::AUTHORIZATION) else {
        return Ok(None);
    };
    let scheme_and_rest = value.to_str().ok().and_then(|value| value.split_once(' '));
    if client_authenticates
        && scheme_and_rest.is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
    {
        // A client's secret travels only over TLS, as a bearer token does.
        if clear_bearer_refused {
            return Err((
                permguard_core::AccessDenial::unauthenticated(
                    "a client secret travels only over TLS: this listener is in the clear",
                ),
                true,
            ));
        }
        return Ok(None);
    }
    let Some((_, token)) =
        scheme_and_rest.filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
    else {
        return Err((
            permguard_core::AccessDenial::unauthenticated(
                "the Authorization header carries a scheme this surface does not read; use Bearer",
            ),
            false,
        ));
    };
    if clear_bearer_refused {
        return Err((
            permguard_core::AccessDenial::unauthenticated(
                "a bearer token travels only over TLS: this listener is in the clear, not on a \
                 loopback address and behind no declared TLS terminator",
            ),
            true,
        ));
    }
    Ok(Some(token.trim().to_owned()))
}

/// A refused bearer token, answered like any denial plus, on an HTTP `401`, the RFC 6750 `Bearer`
/// challenge, so a client knows the token is what to replace.
fn bearer_refused(denial: permguard_core::AccessDenial, grpc: bool) -> Response<Body> {
    let challenged = !grpc && denial.http_status() == 401;
    let mut response = crate::gate::refused(denial, grpc);
    if challenged {
        response.headers_mut().append(
            http::header::WWW_AUTHENTICATE,
            http::HeaderValue::from_static(permguard_core::api::BEARER_CHALLENGE),
        );
    }

    response
}

/// The actor a request carries: what the layer attached. A request no layer decided is refused
/// as unmapped: without an authentication boundary nobody is anonymous, so a surface composed
/// without the layer is closed rather than open to the public grants.
pub fn actor_of(extensions: &http::Extensions) -> Arc<Actor> {
    extensions.get::<Arc<Actor>>().map_or_else(
        || {
            Arc::new(Actor::Unmapped {
                reason: "no authentication boundary decided this request".to_owned(),
            })
        },
        Arc::clone,
    )
}

/// The axum extractor of the request's actor: never fails, so a handler cannot forget to ask.
#[derive(Debug, Clone)]
pub struct ActorOf(pub Arc<Actor>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for ActorOf {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self(actor_of(&parts.extensions)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use axum::Router;
    use axum::routing::get;
    use permguard_core::AccessDenial;
    use permguard_core::authz::{ActorContext, Credential, Principal};
    use tower::ServiceExt as _;

    struct Rules;

    impl Authenticator for Rules {
        fn authenticate(
            &self,
            presented: &permguard_core::authz::Presented<'_>,
        ) -> Result<Actor, AccessDenial> {
            let peer = presented.peer;
            let bearer = presented.bearer;
            match (peer, bearer) {
                (Some(peer), _) if peer.fingerprint() == "aa" => {
                    Ok(Actor::Authenticated(ActorContext::new(
                        Principal::bootstrap(&"aa".repeat(32)).expect("p"),
                        Credential::Certificate,
                        None,
                    )))
                }
                (Some(_), _) => Ok(Actor::Unmapped {
                    reason: "stranger".to_owned(),
                }),
                // A caller that is not a token's: what a 403 without a challenge is answered to.
                (None, Some("good")) => Ok(Actor::Authenticated(ActorContext::new(
                    Principal::bootstrap(&"bb".repeat(32)).expect("p"),
                    Credential::Certificate,
                    None,
                ))),
                (None, Some("scoped")) => Ok(Actor::Authenticated(ActorContext::of_token(
                    Principal::of_subject(
                        "https://authority.test",
                        "permguard://localhost/global/local/authority-plane/tenants/administration/service-account/billing",
                    )
                    .expect("p"),
                    permguard_core::authz::TokenGrant {
                        tenant: None,
                        expires_at: u64::MAX,
                        degraded: false,
                        audience: "permguard".to_owned(),
                        confirmation: permguard_core::authz::Confirmation::Bearer,
                        details: Vec::new(),
                        jti: "j".to_owned(),
                        list_uri: "u".to_owned(),
                        list_iat: 1,
                        list_digest: [0; 32],
                        list_index: 0,
                    },
                ))),
                (None, Some(_)) => Err(AccessDenial::unauthenticated("bad token")),
                (None, None) => Ok(Actor::Anonymous),
            }
        }
    }

    fn router() -> Router {
        clear_router(false)
    }

    fn clear_router(clear_bearer_refused: bool) -> Router {
        Router::new()
            .route(
                "/who",
                get(|ActorOf(actor): ActorOf| async move { actor.label() }),
            )
            .route("/forbidden", get(|| async { http::StatusCode::FORBIDDEN }))
            .layer(ActorLayer::new(Arc::new(Rules)).refusing_clear_bearer(clear_bearer_refused))
    }

    async fn ask(peer: Option<&str>, bearer: Option<&str>) -> (http::StatusCode, String) {
        let mut request = Request::get("/who");
        if let Some(bearer) = bearer {
            request = request.header(http::header::AUTHORIZATION, format!("Bearer {bearer}"));
        }
        let mut request = request.body(Body::empty()).expect("a request");
        if let Some(fingerprint) = peer {
            request.extensions_mut().insert(Arc::new(PeerIdentity::new(
                "CN=x",
                None,
                fingerprint,
                "01",
            )));
        }
        let response = router().oneshot(request).await.expect("answered");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("the body reads");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn the_actor_is_decided_once_and_a_failing_credential_is_answered_before_the_handler() {
        assert_eq!(
            ask(None, None).await,
            (http::StatusCode::OK, "anonymous".to_owned())
        );
        assert_eq!(
            ask(Some("aa"), None).await,
            (
                http::StatusCode::OK,
                format!("cert:sha256:{}", "aa".repeat(32))
            )
        );
        assert_eq!(
            ask(Some("bb"), None).await,
            (http::StatusCode::OK, "unmapped: stranger".to_owned())
        );
        assert_eq!(
            ask(None, Some("good")).await,
            (
                http::StatusCode::OK,
                format!("cert:sha256:{}", "bb".repeat(32))
            )
        );
        let (status, body) = ask(None, Some("bad")).await;
        assert_eq!(status, http::StatusCode::UNAUTHORIZED);
        assert!(body.contains("unauthenticated"), "{body}");
    }

    /// BUG-0263: on a listener that admits a connection without a certificate for a token to
    /// authenticate it, nobody is served as anonymous: a request with neither a certificate nor a
    /// token is `401` with the `Mutual-TLS` and `Bearer` challenges, on every path but the open
    /// ones (the probes, the discovery documents) and a client-authenticating one; a token or a
    /// certificate is served as before.
    #[tokio::test]
    async fn an_optional_listener_serves_nobody_as_anonymous() {
        let router = Router::new()
            .route(
                "/v1/zones",
                get(|ActorOf(actor): ActorOf| async move { actor.label() }),
            )
            .route("/readyz", get(|| async { "ready" }))
            .route("/.well-known/configuration", get(|| async { "{}" }))
            .route(
                "/token",
                get(|ActorOf(actor): ActorOf| async move { actor.label() }),
            )
            .layer(
                ActorLayer::new(Arc::new(Rules))
                    .client_authentication(["/token".to_owned()])
                    .refusing_anonymous(["/readyz".to_owned(), "/.well-known/".to_owned()]),
            );
        let get = |path: &str, bearer: Option<&str>, peer: Option<&str>| {
            let mut request = Request::get(path);
            if let Some(bearer) = bearer {
                request = request.header(http::header::AUTHORIZATION, format!("Bearer {bearer}"));
            }
            let mut request = request.body(Body::empty()).expect("a request");
            if let Some(fingerprint) = peer {
                request.extensions_mut().insert(Arc::new(PeerIdentity::new(
                    "CN=x",
                    None,
                    fingerprint,
                    "01",
                )));
            }
            request
        };

        let refused = router
            .clone()
            .oneshot(get("/v1/zones", None, None))
            .await
            .expect("answered");
        assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
        let challenges: Vec<&str> = refused
            .headers()
            .get_all(http::header::WWW_AUTHENTICATE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert!(
            challenges
                .iter()
                .any(|value| value.starts_with("Mutual-TLS"))
                && challenges.iter().any(|value| value.starts_with("Bearer")),
            "{challenges:?}"
        );
        for (path, bearer, peer) in [
            ("/v1/zones", Some("good"), None),
            ("/v1/zones", None, Some("aa")),
            ("/readyz", None, None),
            ("/.well-known/configuration", None, None),
            ("/token", None, None),
        ] {
            let answered = router
                .clone()
                .oneshot(get(path, bearer, peer))
                .await
                .expect("answered");
            assert_eq!(
                answered.status(),
                http::StatusCode::OK,
                "{path} {bearer:?} {peer:?}"
            );
        }
        // Without the refusal, the same listener serves nobody as anonymous, as a plain one does.
        assert_eq!(
            ask(None, None).await,
            (http::StatusCode::OK, "anonymous".to_owned())
        );
    }

    /// BUG-0336: a credential naming what is being fetched is asked again for a moment and the
    /// request served once it settles; still pending after the wait it is `503` with
    /// `Retry-After`, never `401`.
    #[tokio::test(start_paused = true)]
    async fn a_pending_credential_waits_for_its_fetch_and_is_never_refused_as_invalid() {
        struct Settling(std::sync::atomic::AtomicU32, u32);

        impl Authenticator for Settling {
            fn authenticate(
                &self,
                _presented: &permguard_core::authz::Presented<'_>,
            ) -> Result<Actor, AccessDenial> {
                let asked = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if asked < self.1 {
                    return Err(AccessDenial::pending("a list is being fetched"));
                }
                Ok(Actor::Authenticated(ActorContext::new(
                    Principal::of_subject(
                        "https://authority.test",
                        "permguard://localhost/global/local/authority-plane/tenants/administration/service-account/billing",
                    )
                    .expect("p"),
                    Credential::Certificate,
                    None,
                )))
            }
        }

        let ask = |settles_after: u32| async move {
            let router = Router::new()
                .route(
                    "/who",
                    get(|ActorOf(actor): ActorOf| async move { actor.label() }),
                )
                .layer(ActorLayer::new(Arc::new(Settling(
                    std::sync::atomic::AtomicU32::new(0),
                    settles_after,
                ))));
            router
                .oneshot(
                    Request::get("/who")
                        .header(http::header::AUTHORIZATION, "Bearer t")
                        .body(Body::empty())
                        .expect("a request"),
                )
                .await
                .expect("answered")
        };

        let settled = ask(5).await;
        assert_eq!(settled.status(), http::StatusCode::OK);
        let refused = ask(u32::MAX).await;
        assert_eq!(refused.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            refused
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("1")
        );
        assert!(
            refused
                .headers()
                .get(http::header::WWW_AUTHENTICATE)
                .is_none(),
            "never a challenge to drop the token"
        );
    }

    /// An OAuth token endpoint reads `client_secret_basic` itself (`2-security/8` Token endpoint): on the
    /// paths a listener declares, `Basic` passes unread and the request acts as its peer or as
    /// nobody; on every other path it is still refused.
    #[tokio::test]
    async fn basic_passes_unread_only_where_a_route_authenticates_its_clients() {
        let router = Router::new()
            .route(
                "/token",
                get(|ActorOf(actor): ActorOf| async move { actor.label() }),
            )
            .route(
                "/who",
                get(|ActorOf(actor): ActorOf| async move { actor.label() }),
            )
            .layer(ActorLayer::new(Arc::new(Rules)).client_authentication(["/token".to_owned()]));
        let basic = |path: &str| {
            Request::get(path)
                .header(http::header::AUTHORIZATION, "Basic YWxpY2U6c2VjcmV0")
                .body(Body::empty())
                .expect("a request")
        };
        let answered = router
            .clone()
            .oneshot(basic("/token"))
            .await
            .expect("answered");
        assert_eq!(answered.status(), http::StatusCode::OK);
        let bytes = axum::body::to_bytes(answered.into_body(), 1 << 16)
            .await
            .expect("the body reads");
        assert_eq!(String::from_utf8_lossy(&bytes), "anonymous");
        let refused = router.oneshot(basic("/who")).await.expect("answered");
        assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
        // In the clear, a client's secret is refused unread there too, as a bearer token is.
        let clear = Router::new()
            .route(
                "/token",
                get(|ActorOf(actor): ActorOf| async move { actor.label() }),
            )
            .layer(
                ActorLayer::new(Arc::new(Rules))
                    .refusing_clear_bearer(true)
                    .client_authentication(["/token".to_owned()]),
            );
        let refused = clear.oneshot(basic("/token")).await.expect("answered");
        assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_credential_scheme_the_boundary_does_not_read_is_refused_not_ignored() {
        let request = Request::get("/who")
            .header(http::header::AUTHORIZATION, "Basic YWxpY2U6c2VjcmV0")
            .body(Body::empty())
            .expect("a request");
        let response = router().oneshot(request).await.expect("answered");
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_refused_bearer_is_challenged_with_the_bearer_scheme() {
        let request = Request::get("/who")
            .header(http::header::AUTHORIZATION, "Bearer bad")
            .body(Body::empty())
            .expect("a request");
        let response = router().oneshot(request).await.expect("answered");
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        let challenges: Vec<_> = response
            .headers()
            .get_all(http::header::WWW_AUTHENTICATE)
            .iter()
            .map(|value| value.to_str().expect("ascii").to_owned())
            .collect();
        assert!(
            challenges.contains(&permguard_core::api::BEARER_CHALLENGE.to_owned()),
            "{challenges:?}"
        );
    }

    #[tokio::test]
    async fn a_bearer_on_a_clear_listener_is_refused_unread_and_certificates_still_pass() {
        let request = Request::get("/who")
            .header(http::header::AUTHORIZATION, "Bearer good")
            .body(Body::empty())
            .expect("a request");
        let response = clear_router(true).oneshot(request).await.expect("answered");
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .expect("the body reads");
        assert!(
            String::from_utf8_lossy(&bytes).contains("only over TLS"),
            "the refusal says why"
        );

        let request = Request::get("/who").body(Body::empty()).expect("a request");
        let response = clear_router(true).oneshot(request).await.expect("answered");
        assert_eq!(
            response.status(),
            http::StatusCode::OK,
            "no bearer, no refusal"
        );
    }

    #[test]
    fn a_request_without_the_layer_is_refused_never_anonymous() {
        assert!(matches!(
            *actor_of(&http::Extensions::new()),
            Actor::Unmapped { .. }
        ));
    }

    /// Step 7 of `2-security/8` Verifying a token: a token caller refused for what it asked is told
    /// `insufficient_scope`; any other caller's `403` carries no challenge.
    #[tokio::test]
    async fn a_token_callers_refusal_names_insufficient_scope() {
        let challenges = |response: &Response<Body>| -> Vec<String> {
            response
                .headers()
                .get_all(http::header::WWW_AUTHENTICATE)
                .iter()
                .map(|value| value.to_str().expect("ascii").to_owned())
                .collect()
        };
        for (bearer, expected) in [
            (
                "scoped",
                vec![permguard_core::api::SCOPE_CHALLENGE.to_owned()],
            ),
            ("good", Vec::new()),
        ] {
            let request = Request::get("/forbidden")
                .header(http::header::AUTHORIZATION, format!("Bearer {bearer}"))
                .body(Body::empty())
                .expect("a request");
            let response = router().oneshot(request).await.expect("answered");
            assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
            assert_eq!(challenges(&response), expected, "{bearer}");
        }
        // A token caller answered `200` is not challenged.
        let request = Request::get("/who")
            .header(http::header::AUTHORIZATION, "Bearer scoped")
            .body(Body::empty())
            .expect("a request");
        let response = router().oneshot(request).await.expect("answered");
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(challenges(&response).is_empty());
    }
}
