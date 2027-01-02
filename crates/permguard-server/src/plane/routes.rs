// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The routes of a surface, each remembered as it is added.
//!
//! An axum router cannot say what it serves, so a start that was handed one could not tell a route
//! whose contract states who may ask it from one nobody stated anything about. [`Routes`] and
//! [`GrpcServices`] keep both: the router, and the method and path, or the gRPC service, of
//! everything on it. [`super::admission`] compares the second with the contracts before a listener
//! binds.
//!
//! [`get`], [`post`] and the rest are axum's, kept with the method they answer. A gRPC service is
//! remembered whole, by its name: the generated code lists no methods, so the start cannot tell one
//! no contract states, and the transport refuses it when it is asked.
//!
//! What answers a path nothing serves is the server's alone to write: a Plane's would be a route
//! no one is told of, asked by anybody.
//!
//! ```compile_fail,E0624
//! use permguard_server::plane::Routes;
//!
//! let _: Routes = Routes::new().fallback(|| async { "served to anybody" });
//! ```

use std::convert::Infallible;

use axum::Router;
use axum::extract::Request;
use axum::handler::Handler;
use axum::response::IntoResponse;
use axum::routing::{MethodRouter, Route};
use http::Method;
use tonic::server::NamedService;
use tonic::service::RoutesBuilder;
use tower::{Layer, Service};

/// One thing a surface serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Served {
    /// An HTTP method on a path template, `{name}` standing for a segment.
    Route(Method, String),
    /// A gRPC service, by its full name: `package.Service`.
    Service(&'static str),
}

impl std::fmt::Display for Served {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Route(method, path) => write!(formatter, "{method} {path}"),
            Self::Service(name) => write!(formatter, "gRPC {name}"),
        }
    }
}

/// The handlers of one path, by method.
#[derive(Debug, Clone)]
pub struct Methods<S = ()> {
    handlers: MethodRouter<S>,
    names: Vec<Method>,
}

macro_rules! methods {
    ($($function:ident $method:ident)*) => {
        $(
            #[doc = concat!("Answers `", stringify!($method), "` with `handler`.")]
            pub fn $function<H, T, S>(handler: H) -> Methods<S>
            where
                H: Handler<T, S>,
                T: 'static,
                S: Clone + Send + Sync + 'static,
            {
                Methods {
                    handlers: axum::routing::$function(handler),
                    names: vec![Method::$method],
                }
            }
        )*

        impl<S: Clone + Send + Sync + 'static> Methods<S> {
            $(
                #[doc = concat!("Answers `", stringify!($method), "` too, with `handler`.")]
                #[must_use]
                pub fn $function<H, T>(mut self, handler: H) -> Self
                where
                    H: Handler<T, S>,
                    T: 'static,
                {
                    self.handlers = self.handlers.$function(handler);
                    self.names.push(Method::$method);

                    self
                }
            )*
        }
    };
}

methods! {
    get GET
    post POST
    put PUT
    patch PATCH
    delete DELETE
}

/// The routes of one surface, and what each is.
#[derive(Debug, Clone)]
pub struct Routes<S = ()> {
    router: Router<S>,
    served: Vec<Served>,
}

impl<S: Clone + Send + Sync + 'static> Default for Routes<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Clone + Send + Sync + 'static> Routes<S> {
    /// No route yet.
    pub fn new() -> Self {
        Self {
            router: Router::new(),
            served: Vec::new(),
        }
    }

    /// Answers `path` with `methods`.
    #[must_use]
    pub fn route(mut self, path: &str, methods: Methods<S>) -> Self {
        self.router = self.router.route(path, methods.handlers);
        self.served.extend(
            methods
                .names
                .into_iter()
                .map(|method| Served::Route(method, path.to_owned())),
        );

        self
    }

    /// Adds every route of `other`.
    #[must_use]
    pub fn merge(mut self, other: Self) -> Self {
        self.router = self.router.merge(other.router);
        self.served.extend(other.served);

        self
    }

    /// Adds every route of `other`, REST and gRPC: a path neither serves is answered as these routes
    /// answer it, whatever `other` would.
    #[must_use]
    pub fn beside(mut self, other: Self) -> Self {
        self.router = self.router.merge(other.router.reset_fallback());
        self.served.extend(other.served);

        self
    }

    /// Gives the handlers the state they read.
    pub fn with_state<T: Clone + Send + Sync + 'static>(self, state: S) -> Routes<T> {
        Routes {
            router: self.router.with_state(state),
            served: self.served,
        }
    }

    /// Wraps every route, and what answers a path none serves, in `layer`.
    #[must_use]
    pub(crate) fn layer<L>(mut self, layer: L) -> Self
    where
        L: Layer<Route> + Clone + Send + Sync + 'static,
        L::Service: Service<Request> + Clone + Send + Sync + 'static,
        <L::Service as Service<Request>>::Response: IntoResponse + 'static,
        <L::Service as Service<Request>>::Error: Into<Infallible> + 'static,
        <L::Service as Service<Request>>::Future: Send + 'static,
    {
        self.router = self.router.layer(layer);

        self
    }

    /// Wraps every route in `layer`, and leaves a path none serves out of it.
    #[must_use]
    pub fn route_layer<L>(mut self, layer: L) -> Self
    where
        L: Layer<Route> + Clone + Send + Sync + 'static,
        L::Service: Service<Request> + Clone + Send + Sync + 'static,
        <L::Service as Service<Request>>::Response: IntoResponse + 'static,
        <L::Service as Service<Request>>::Error: Into<Infallible> + 'static,
        <L::Service as Service<Request>>::Future: Send + 'static,
    {
        self.router = self.router.route_layer(layer);

        self
    }

    /// Answers a path no route serves with `handler`.
    #[must_use]
    pub(crate) fn fallback<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
        T: 'static,
    {
        self.router = self.router.fallback(handler);

        self
    }

    /// What these routes are, in the order they were added.
    pub fn served(&self) -> &[Served] {
        &self.served
    }

    /// The router alone, to serve.
    pub fn into_router(self) -> Router<S> {
        self.router
    }
}

impl Routes {
    /// Bounds the bodies of these routes at `limit`, below the bound of the surface that serves
    /// them ([`permguard_transport::bound_body`]).
    #[must_use]
    pub fn bound_body(mut self, limit: usize) -> Self {
        self.router = permguard_transport::bound_body(self.router, limit);

        self
    }
}

/// The gRPC services of one surface.
#[derive(Debug, Clone, Default)]
pub struct GrpcServices {
    services: RoutesBuilder,
    names: Vec<&'static str>,
}

impl GrpcServices {
    /// Serves `service`.
    pub fn add_service<G>(&mut self, service: G) -> &mut Self
    where
        G: Service<http::Request<tonic::body::Body>, Error = Infallible>
            + NamedService
            + Clone
            + Send
            + Sync
            + 'static,
        G::Response: IntoResponse,
        G::Future: Send + 'static,
    {
        self.services.add_service(service);
        self.names.push(G::NAME);

        self
    }

    /// The services as routes: a method none of them serves is answered `UNIMPLEMENTED`.
    pub fn routes(self) -> Routes {
        Routes {
            router: self.services.routes().into_axum_router(),
            served: self.names.into_iter().map(Served::Service).collect(),
        }
    }
}
