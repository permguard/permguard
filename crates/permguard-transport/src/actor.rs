// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who a request acts as, decided once at the boundary and carried as an extension.
//!
//! The acceptor attached the peer's certificate identity to the connection; this layer asks the
//! Host's [`Authenticator`] what that identity, or the access token the request carries, maps to,
//! and attaches the [`Actor`] to the request. A token comes as `Bearer` or as `DPoP` (RFC 9449)
//! with its proof, the `DPoP` header on HTTP and the `dpop` metadata on gRPC, the same field of an
//! HTTP/2 request: the layer hands the authenticator the scheme, the proof, the request's method
//! and path and the listener's public URL, which the proof's `htu` names; every answer to a `DPoP`
//! request carries the replica's `DPoP-Nonce` (`dpop-nonce` metadata on gRPC). Nothing after it can change the answer: a handler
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
use permguard_core::authz::{
    Actor, Authenticator, ListenerProfile, Presented, RequestLine, TokenScheme,
};
use permguard_core::identifier::PermguardId;

/// The request header of a DPoP proof (RFC 9449, section 4.1); the `dpop` metadata on gRPC.
const DPOP: &str = "dpop";

/// Attaches the actor to every request, or refuses the request when its credential fails.
#[derive(Clone)]
pub struct ActorLayer {
    authenticator: Arc<dyn Authenticator>,
    clear_bearer_refused: bool,
    client_authentication: Arc<[String]>,
    own_tokens: Arc<[String]>,
    anonymous_refused: Option<Arc<[String]>>,
    serving: Arc<[PermguardId]>,
    public_url: Option<Arc<str>>,
}

impl ActorLayer {
    /// Builds the layer over the Host's authenticator.
    pub fn new(authenticator: Arc<dyn Authenticator>) -> Self {
        Self {
            authenticator,
            clear_bearer_refused: false,
            client_authentication: Arc::from(Vec::new()),
            own_tokens: Arc::from(Vec::new()),
            anonymous_refused: None,
            serving: Arc::from(Vec::new()),
            public_url: None,
        }
    }

    /// The URL callers reach this listener at, its `public_url`: what a DPoP proof's `htu` names,
    /// joined to the request's path, never what the request says its host was. A listener
    /// without one checks no DPoP proof, and admits no `DPoP` token.
    pub fn public_url(mut self, public_url: Option<String>) -> Self {
        self.public_url = public_url.map(Arc::from);
        self
    }

    /// The identifiers the listener answers as: a token's `aud` must be one of them.
    pub fn serving(mut self, identifiers: impl IntoIterator<Item = PermguardId>) -> Self {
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

    /// Paths where `Authorization: Basic` is answered by the route itself, an OAuth token
    /// endpoint's (RFC 6749 §2.3.1), not a claim to be somebody this boundary decides: there the
    /// header passes unread, and the route answers it with the OAuth error a client reads, the
    /// Authority Plane's `invalid_client`, since it holds no client secret. Every other path still
    /// refuses the scheme.
    pub fn client_authentication(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.client_authentication = paths.into_iter().collect::<Vec<_>>().into();
        self
    }

    /// Paths where the token a caller presents is one the route issued or trusts itself, not the
    /// Authority Plane's, a security token service's own API: there `Authorization` and the
    /// `DPoP` proof pass unread, the actor is anonymous to this boundary, and the route verifies
    /// the token and its proof, refusing what it cannot verify. A path, or a prefix ending in
    /// `/`. A token still never travels in the clear: [`ActorLayer::refusing_clear_bearer`]
    /// refuses it there as on every other path.
    pub fn own_tokens(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.own_tokens = paths.into_iter().collect::<Vec<_>>().into();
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
            own_tokens: Arc::clone(&self.own_tokens),
            anonymous_refused: self.anonymous_refused.clone(),
            serving: Arc::clone(&self.serving),
            public_url: self.public_url.clone(),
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
    own_tokens: Arc<[String]>,
    anonymous_refused: Option<Arc<[String]>>,
    serving: Arc<[PermguardId]>,
    public_url: Option<Arc<str>>,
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
        let own_token = names(&self.own_tokens, request.uri().path());
        let (scheme, bearer) = match token_of(
            &request,
            client_authenticates,
            own_token,
            self.clear_bearer_refused,
        ) {
            Ok(Some((scheme, token))) => (scheme, Some(token)),
            Ok(None) => (TokenScheme::Bearer, None),
            Err((denial, challenged)) => {
                let refusal = if challenged {
                    token_refused(denial, grpc, TokenScheme::Bearer)
                } else {
                    crate::gate::refused(denial, grpc)
                };
                return refuse(request, refusal, grpc);
            }
        };
        // The proof that goes with a token, read only beside one: on the token endpoint's own
        // paths a proof travels without a token and is the route's to read.
        let proof = match bearer.as_ref().map(|_| proof_of(&request)).transpose() {
            Ok(proof) => proof.flatten(),
            Err(denial) => {
                let mut refusal = crate::gate::refused(denial, grpc);
                give_nonce(&mut refusal, self.authenticator.dpop_nonce().as_deref());
                return refuse(request, refusal, grpc);
            }
        };
        // How the listener proves a caller's key, attached by the transport outside this layer;
        // a request that carries none is on TLS, the default `client_auth: none`.
        let profile = request
            .extensions()
            .get::<ListenerProfile>()
            .copied()
            .unwrap_or_default();
        // A `DPoP` request is told the replica's nonce in every answer (RFC 9449, section 8).
        let dpop = scheme == TokenScheme::Dpop || proof.is_some();
        let presenting = Presenting {
            peer,
            bearer,
            scheme,
            proof,
            // What a DPoP proof signs: the method and the path of this request, on gRPC `POST`
            // and `/<service>/<method>`, joined to the listener's public URL by the authenticator.
            method: request.method().as_str().to_owned(),
            path: request.uri().path().to_owned(),
            profile,
            // On a listener that serves several spaces, a token's `aud` must be the space whose
            // credential the connection showed, and nothing else: refused here, before any
            // space reads the request (`req1-iam-community.md` APIs).
            serving: match request
                .extensions()
                .get::<Arc<crate::credentials::ShownSpace>>()
            {
                Some(shown) => Arc::from([shown.0.clone()]),
                None => Arc::clone(&self.serving),
            },
            public_url: self.public_url.clone(),
        };
        match self.authenticator.authenticate(&presenting.presented()) {
            Ok(Actor::Anonymous)
                if !client_authenticates
                    && !own_token
                    && self
                        .anonymous_refused
                        .as_ref()
                        .is_some_and(|open| !names(open, request.uri().path())) =>
            {
                let denial = permguard_core::AccessDenial::unauthenticated(
                    "this listener admits a connection without a certificate only for a bearer \
                     token to authenticate its requests: present a certificate or a token",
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
                refuse(request, refusal, grpc)
            }
            Ok(actor) if !has_room(&actor, &request) => {
                let nonce = dpop.then(|| self.authenticator.dpop_nonce()).flatten();
                refuse(request, no_room(nonce.as_deref(), grpc), grpc)
            }
            Ok(actor) => {
                let by_token =
                    matches!(&actor, Actor::Authenticated(context) if context.token().is_some());
                let called = crate::idempotency::Called::of(&request);
                request.extensions_mut().insert(called);
                request.extensions_mut().insert(Arc::new(actor));
                let answer = self.inner.call(request);
                if !(by_token || dpop) {
                    return Box::pin(answer);
                }
                let authenticator = Arc::clone(&self.authenticator);
                // A token caller refused for what it asked is told the token's scope or target is
                // what fell short (RFC 6750 `insufficient_scope`, RFC 9449 section 7.1).
                Box::pin(async move {
                    let mut response = answer.await?;
                    if by_token && !grpc && response.status() == http::StatusCode::FORBIDDEN {
                        response.headers_mut().append(
                            http::header::WWW_AUTHENTICATE,
                            http::HeaderValue::from_static(match scheme {
                                TokenScheme::Bearer => permguard_core::api::SCOPE_CHALLENGE,
                                TokenScheme::Dpop => permguard_core::api::DPOP_SCOPE_CHALLENGE,
                            }),
                        );
                    }
                    if dpop {
                        give_nonce(&mut response, authenticator.dpop_nonce().as_deref());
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
                        settled = authenticator.authenticate(&presenting.presented());
                    }
                    match settled {
                        Ok(actor) if !has_room(&actor, &request) => {
                            let nonce = dpop.then(|| authenticator.dpop_nonce()).flatten();
                            let refusal = no_room(nonce.as_deref(), grpc);
                            Ok(crate::gate::answered(request, refusal, grpc))
                        }
                        Ok(actor) => {
                            let called = crate::idempotency::Called::of(&request);
                            request.extensions_mut().insert(called);
                            request.extensions_mut().insert(Arc::new(actor));
                            let mut response = inner.call(request).await?;
                            if dpop {
                                give_nonce(&mut response, authenticator.dpop_nonce().as_deref());
                            }
                            Ok(response)
                        }
                        Err(denial) => {
                            let pending = denial.is_pending();
                            let mut refusal = if pending {
                                crate::gate::refused(denial, grpc)
                            } else {
                                token_refused(denial, grpc, scheme)
                            };
                            if pending && !grpc {
                                refusal.headers_mut().insert(
                                    http::header::RETRY_AFTER,
                                    http::HeaderValue::from_static("1"),
                                );
                            }
                            if dpop {
                                give_nonce(&mut refusal, authenticator.dpop_nonce().as_deref());
                            }
                            Ok(crate::gate::answered(request, refusal, grpc))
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
                let challenged = presenting.bearer.is_some();
                let nonce = dpop.then(|| self.authenticator.dpop_nonce()).flatten();
                let mut refusal = if challenged {
                    token_refused(denial, grpc, scheme)
                } else {
                    crate::gate::refused(denial, grpc)
                };
                give_nonce(&mut refusal, nonce.as_deref());
                refuse(request, refusal, grpc)
            }
        }
    }
}

/// `refusal` to `request`, before any handler.
fn refuse<E: 'static>(
    request: Request<Body>,
    refusal: Response<Body>,
    grpc: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Response<Body>, E>> + Send>> {
    let answered = crate::gate::answered(request, refusal, grpc);
    Box::pin(async move { Ok(answered) })
}

/// What a caller the surface knows is answered when its body has no room among theirs.
fn no_room(nonce: Option<&str>, grpc: bool) -> Response<Body> {
    let mut refusal = crate::gate::unavailable(crate::inflight::OVERLOADED_BODIES, grpc);
    give_nonce(&mut refusal, nonce);
    refusal
}

/// Whether the body of `request` has room: an authenticated caller's is charged here to those the
/// surface knows, and any other's stays on the share of those it does not (D-052).
fn has_room(actor: &Actor, request: &Request<Body>) -> bool {
    !matches!(actor, Actor::Authenticated(_)) || crate::inflight::Reservation::known(request)
}

/// What a request presented, kept for as long as its authentication may be asked again.
struct Presenting {
    peer: Option<Arc<PeerIdentity>>,
    bearer: Option<String>,
    scheme: TokenScheme,
    proof: Option<String>,
    method: String,
    path: String,
    profile: ListenerProfile,
    serving: Arc<[PermguardId]>,
    public_url: Option<Arc<str>>,
}

impl Presenting {
    fn presented(&self) -> Presented<'_> {
        Presented::new(self.peer.as_deref(), self.bearer.as_deref())
            .on(self.profile, &self.serving)
            .proving(
                self.scheme,
                self.proof.as_deref(),
                Some(RequestLine {
                    method: &self.method,
                    path: &self.path,
                }),
            )
            .at(self.public_url.as_deref())
    }
}

/// The access token a request carries and the scheme it came under, read as RFC 7235 has it, or
/// why it is refused unread and whether the refusal challenges for a token. Credentials the server
/// does not understand are refused, not ignored: an `Authorization` header is a claim to be
/// somebody, and only `Bearer` (RFC 6750) and `DPoP` (RFC 9449) are claims this boundary can read;
/// on a path where a client proves itself with `Basic`, the token endpoint's, the header passes
/// unread to the route. Nothing secret crosses a listener in the clear: a token or a client
/// secret on one is refused before it is read.
/// Whether `paths` names `path`: the path itself, or a prefix of it ending in `/`.
fn names(paths: &[String], path: &str) -> bool {
    paths
        .iter()
        .any(|named| path == named || (named.ends_with('/') && path.starts_with(named.as_str())))
}

/// The token a request presents to this boundary: none on a path whose route reads its own,
/// `Basic` on a client-authenticating path or any scheme on a path of its own tokens, though a
/// credential in the clear is refused on those as anywhere.
fn token_of(
    request: &Request<Body>,
    client_authenticates: bool,
    own_token: bool,
    clear_bearer_refused: bool,
) -> Result<Option<(TokenScheme, String)>, (permguard_core::AccessDenial, bool)> {
    let Some(value) = request.headers().get(http::header::AUTHORIZATION) else {
        return Ok(None);
    };
    if own_token {
        if clear_bearer_refused {
            return Err((
                permguard_core::AccessDenial::unauthenticated(
                    "an access token travels only over TLS: this listener is in the clear, not \
                     on a loopback address and behind no declared TLS terminator",
                ),
                true,
            ));
        }
        return Ok(None);
    }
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
    let scheme = match scheme_and_rest {
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("bearer") => TokenScheme::Bearer,
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("dpop") => TokenScheme::Dpop,
        _ => {
            return Err((
                permguard_core::AccessDenial::unauthenticated(
                    "the Authorization header carries a scheme this surface does not read; use \
                     Bearer or DPoP",
                ),
                false,
            ));
        }
    };
    if clear_bearer_refused {
        return Err((
            permguard_core::AccessDenial::unauthenticated(
                "an access token travels only over TLS: this listener is in the clear, not on a \
                 loopback address and behind no declared TLS terminator",
            ),
            true,
        ));
    }
    let token = scheme_and_rest.map_or("", |(_, token)| token);
    Ok(Some((scheme, token.trim().to_owned())))
}

/// The DPoP proof a request carries: the one `DPoP` header (RFC 9449, section 4.1), the `dpop`
/// metadata on gRPC. Two of them, or one that is not text, refuse the request as an invalid proof.
fn proof_of(request: &Request<Body>) -> Result<Option<String>, permguard_core::AccessDenial> {
    let mut proofs = request.headers().get_all(DPOP).iter();
    let Some(proof) = proofs.next() else {
        return Ok(None);
    };
    let invalid = |message: &str| {
        permguard_core::AccessDenial::dpop(permguard_core::codes::iam::INVALID_DPOP_PROOF, message)
    };
    if proofs.next().is_some() {
        return Err(invalid("a request carries one DPoP proof, not several"));
    }
    proof
        .to_str()
        .map(|proof| Some(proof.trim().to_owned()))
        .map_err(|_| invalid("the DPoP proof is not text"))
}

/// Gives `response` this replica's DPoP nonce: the `DPoP-Nonce` header, the `dpop-nonce` metadata
/// on gRPC, the same field of an HTTP/2 answer.
fn give_nonce(response: &mut Response<Body>, nonce: Option<&str>) {
    if let Some(nonce) = nonce.and_then(|nonce| http::HeaderValue::from_str(nonce).ok()) {
        response
            .headers_mut()
            .insert(permguard_core::api::DPOP_NONCE_HEADER, nonce);
    }
}

/// A refused access token, answered like any denial plus, on an HTTP `401`, the challenge of the
/// scheme it came under, RFC 6750's `Bearer` or RFC 9449's `DPoP`, so a client knows the token is
/// what to replace; a refused DPoP proof carries its own challenge already.
fn token_refused(
    denial: permguard_core::AccessDenial,
    grpc: bool,
    scheme: TokenScheme,
) -> Response<Body> {
    let proof = denial
        .challenge()
        .is_some_and(|challenge| challenge.starts_with("DPoP"));
    let challenged = !grpc && denial.http_status() == 401 && !proof;
    let mut response = crate::gate::refused(denial, grpc);
    if challenged {
        response.headers_mut().append(
            http::header::WWW_AUTHENTICATE,
            http::HeaderValue::from_static(match scheme {
                TokenScheme::Bearer => permguard_core::api::BEARER_CHALLENGE,
                TokenScheme::Dpop => permguard_core::api::DPOP_TOKEN_CHALLENGE,
            }),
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
    use permguard_core::authz::{ActorContext, Authentication, Principal};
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
                        Authentication::Certificate,
                        None,
                    )))
                }
                (Some(_), _) => Ok(Actor::Unmapped {
                    reason: "stranger".to_owned(),
                }),
                // A caller that is not a token's: what a 403 without a challenge is answered to.
                (None, Some("good")) => Ok(Actor::Authenticated(ActorContext::new(
                    Principal::bootstrap(&"bb".repeat(32)).expect("p"),
                    Authentication::Certificate,
                    None,
                ))),
                (None, Some("scoped")) => Ok(Actor::Authenticated(ActorContext::of_token(
                    Principal::of_subject(
                        "https://authority.test",
                        "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
                    )
                    .expect("p"),
                    permguard_core::authz::TokenGrant {
                        tenant: Some(permguard_core::authz::TenantClaim {
                            id: permguard_core::identifier::Tenant::Platform,
                            r#type: permguard_core::identifier::TenantType::Administration,
                        }),
                        expires_at: u64::MAX,
                        degraded: false,
                        audience: "permguard".to_owned(),
                        confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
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

    /// A security token service's API verifies the tokens it issued: on the paths of its own
    /// tokens `Authorization` and `DPoP` reach the route unread and the actor is anonymous to the
    /// boundary, even where anonymous callers are refused; on every other path the same token is
    /// judged as before, and in the clear it is refused on both.
    #[tokio::test]
    async fn a_routes_own_token_reaches_it_unread_and_only_on_its_paths() {
        let seen = |ActorOf(actor): ActorOf, headers: http::HeaderMap| async move {
            let header = |name: &str| {
                headers
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("-")
                    .to_owned()
            };
            format!(
                "{}|{}|{}",
                actor.label(),
                header("authorization"),
                header("dpop")
            )
        };
        let router = |clear: bool| {
            Router::new()
                .route("/sts/v1/whoami", get(seen))
                .route("/v1/zones", get(seen))
                .layer(
                    ActorLayer::new(Arc::new(Rules))
                        .own_tokens(["/sts/v1/".to_owned()])
                        .refusing_anonymous(["/readyz".to_owned()])
                        .refusing_clear_bearer(clear),
                )
        };
        let ask = |path: &str, clear: bool, dpop: bool| {
            let mut request = Request::get(path).header(
                http::header::AUTHORIZATION,
                if dpop {
                    "DPoP its-own"
                } else {
                    "Bearer its-own"
                },
            );
            if dpop {
                request = request.header("dpop", "a.proof.of-its-own");
            }
            let request = request.body(Body::empty()).expect("a request");
            async move {
                let answered = router(clear).oneshot(request).await.expect("answered");
                let status = answered.status();
                let body = axum::body::to_bytes(answered.into_body(), usize::MAX)
                    .await
                    .expect("a body");
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };

        assert_eq!(
            ask("/sts/v1/whoami", false, true).await,
            (
                http::StatusCode::OK,
                "anonymous|DPoP its-own|a.proof.of-its-own".to_owned()
            )
        );
        assert_eq!(
            ask("/sts/v1/whoami", false, false).await,
            (
                http::StatusCode::OK,
                "anonymous|Bearer its-own|-".to_owned()
            )
        );
        for dpop in [false, true] {
            let (status, body) = ask("/v1/zones", false, dpop).await;
            assert_ne!(status, http::StatusCode::OK, "judged elsewhere: {body}");
            assert!(!body.contains("its-own"), "{body}");
        }
        for path in ["/sts/v1/whoami", "/v1/zones"] {
            let (status, body) = ask(path, true, true).await;
            assert_eq!(status, http::StatusCode::UNAUTHORIZED, "{path}: {body}");
            assert!(body.contains("only over TLS"), "{path}: {body}");
        }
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
                        "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
                    )
                    .expect("p"),
                    Authentication::Certificate,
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

    /// An OAuth token endpoint answers `Authorization: Basic` itself (`2-security/8` Token endpoint): on the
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

    /// What a `DPoP` request hands the authentication boundary, and what comes back: the scheme,
    /// the one proof, the method and path it signs and the listener's public URL go in; a proof's
    /// refusal is answered with its own challenge and the replica's nonce, over HTTP as
    /// `WWW-Authenticate` and `DPoP-Nonce`, over gRPC as `permguard-error-code` and `dpop-nonce`;
    /// an accepted `DPoP` request's answer carries the nonce too.
    #[tokio::test]
    async fn a_dpop_request_hands_its_proof_and_is_given_the_nonce() {
        use permguard_core::authz::TokenScheme;
        const NONCE: &str = "n-1";
        #[derive(Default)]
        struct Proving(std::sync::Mutex<Vec<String>>);
        impl Authenticator for Proving {
            fn authenticate(
                &self,
                presented: &permguard_core::authz::Presented<'_>,
            ) -> Result<Actor, AccessDenial> {
                let request = presented.request.expect("the request line");
                self.0.lock().expect("the record").push(format!(
                    "{:?} {:?} {} {} {:?}",
                    presented.scheme,
                    presented.dpop,
                    request.method,
                    request.path,
                    presented.public_url
                ));
                match (presented.scheme, presented.dpop) {
                    (TokenScheme::Dpop, Some("with-nonce")) => {
                        Ok(Actor::Authenticated(ActorContext::new(
                            Principal::bootstrap(&"cc".repeat(32)).expect("p"),
                            Authentication::AccessToken,
                            None,
                        )))
                    }
                    (TokenScheme::Dpop, _) => Err(AccessDenial::dpop(
                        permguard_core::codes::iam::USE_DPOP_NONCE,
                        "sign again with the nonce",
                    )),
                    _ => Err(AccessDenial::unauthenticated("bad token")),
                }
            }

            fn dpop_nonce(&self) -> Option<String> {
                Some(NONCE.to_owned())
            }
        }
        let proving = Arc::new(Proving::default());
        let router = Router::new()
            .route(
                "/catalog/v1/zones",
                axum::routing::post(|ActorOf(actor): ActorOf| async move { actor.label() }),
            )
            .layer(
                ActorLayer::new(Arc::clone(&proving) as Arc<dyn Authenticator>)
                    .public_url(Some("https://cp.acme.internal:6443".to_owned())),
            );
        let ask = |proof: Option<&str>, grpc: bool| {
            let mut request = Request::post("/catalog/v1/zones")
                .header(http::header::AUTHORIZATION, "DPoP the-token");
            if let Some(proof) = proof {
                request = request.header("DPoP", proof);
            }
            if grpc {
                request = request.header(http::header::CONTENT_TYPE, "application/grpc");
            }
            request.body(Body::empty()).expect("a request")
        };
        let header = |response: &Response<Body>, name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        // Without the nonce, over HTTP: `401`, the `DPoP` challenge naming the error, the nonce.
        let refused = router
            .clone()
            .oneshot(ask(Some("no-nonce"), false))
            .await
            .expect("answered");
        assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            header(&refused, "www-authenticate").as_deref(),
            Some(permguard_core::api::DPOP_NONCE_CHALLENGE)
        );
        assert_eq!(header(&refused, "dpop-nonce").as_deref(), Some(NONCE));
        // Over gRPC: the code and the nonce as metadata.
        let refused = router
            .clone()
            .oneshot(ask(Some("no-nonce"), true))
            .await
            .expect("answered");
        assert_eq!(
            header(&refused, permguard_core::GRPC_ERROR_CODE).as_deref(),
            Some(permguard_core::codes::iam::USE_DPOP_NONCE)
        );
        assert_eq!(header(&refused, "grpc-status").as_deref(), Some("16"));
        assert_eq!(header(&refused, "dpop-nonce").as_deref(), Some(NONCE));
        // With it: served, and told the nonce again.
        let served = router
            .clone()
            .oneshot(ask(Some("with-nonce"), false))
            .await
            .expect("answered");
        assert_eq!(served.status(), http::StatusCode::OK);
        assert_eq!(header(&served, "dpop-nonce").as_deref(), Some(NONCE));
        assert_eq!(
            proving.0.lock().expect("the record")[2],
            "Dpop Some(\"with-nonce\") POST /catalog/v1/zones Some(\"https://cp.acme.internal:6443\")"
        );
        // Two proofs: refused before the boundary, as an invalid proof.
        let mut twice = ask(Some("one"), false);
        twice
            .headers_mut()
            .append("dpop", http::HeaderValue::from_static("two"));
        let refused = router.clone().oneshot(twice).await.expect("answered");
        assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            header(&refused, "www-authenticate").as_deref(),
            Some(permguard_core::api::DPOP_PROOF_CHALLENGE)
        );
        // A `DPoP` token refused for itself: the `DPoP` scheme's `invalid_token`.
        let refused = router
            .oneshot(
                Request::post("/catalog/v1/zones")
                    .header(http::header::AUTHORIZATION, "Bearer the-token")
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("answered");
        assert_eq!(refused.status(), http::StatusCode::UNAUTHORIZED);
        assert!(
            header(&refused, "dpop-nonce").is_none(),
            "no DPoP, no nonce"
        );
    }
}
