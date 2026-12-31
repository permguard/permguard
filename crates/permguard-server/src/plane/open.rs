// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The routes answered in every phase of a Plane: how a client finds out when to come back. The
//! server answers its own for every Plane, its health, version and discovery among them; what a
//! Plane adds, its public keys say, it declares with [`PlaneModule::open_routes`].

use std::sync::Arc;

use super::PlaneModule;
use super::routes::Served;

/// A route a Plane answers in every phase, before it is ready too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenRoute {
    /// An HTTP path as its contract writes it, `{name}` standing for one segment and never for
    /// more: a suffix would let a ledger or an event named `keys` or `signers` past the gate
    /// (WP-13.1).
    Path(&'static str),
    /// Every method of a gRPC service, by its full name.
    Service(&'static str),
    /// One gRPC method: its service, then its name. A method is open by both together, never by
    /// its name alone.
    Method(&'static str, &'static str),
}

/// What the server answers for every Plane.
const SERVED_FOR_EVERY_PLANE: [OpenRoute; 6] = [
    OpenRoute::Path("/"),
    OpenRoute::Path("/health"),
    OpenRoute::Path("/version"),
    OpenRoute::Path("/streams/v1"),
    OpenRoute::Path("/server-host/v1/keys"),
    OpenRoute::Service(permguard_core::domains::grpc::HEALTH),
];

/// Where the discovery documents are, whichever a Plane serves.
const WELL_KNOWN: &str = "/.well-known/";

/// The routes one surface answers in every phase.
#[derive(Debug, Clone)]
pub struct OpenRoutes(Arc<[OpenRoute]>);

impl OpenRoutes {
    /// Those of `module`: what the server answers for every Plane, and what it declares.
    pub fn of(module: &dyn PlaneModule) -> Self {
        Self::with(module.open_routes())
    }

    /// Those of the Host's own two APIs.
    pub(crate) fn of_the_host() -> Self {
        Self::with(Vec::new())
    }

    pub(crate) fn with(declared: Vec<OpenRoute>) -> Self {
        Self(SERVED_FOR_EVERY_PLANE.into_iter().chain(declared).collect())
    }

    /// Whether a request for `path` is answered in every phase: over gRPC, the path is
    /// `/package.Service/Method`.
    pub fn answers(&self, path: &str, grpc: bool) -> bool {
        if !grpc {
            return path.starts_with(WELL_KNOWN)
                || self.0.iter().any(
                    |open| matches!(open, OpenRoute::Path(template) if is_of(template, path)),
                );
        }
        let Some((service, method)) = path.trim_start_matches('/').split_once('/') else {
            return false;
        };
        self.0.iter().any(|open| match open {
            OpenRoute::Path(_) => false,
            OpenRoute::Service(name) => *name == service,
            OpenRoute::Method(of, name) => *of == service && *name == method,
        })
    }

    /// Whether `served` is a gRPC service answered whole in every phase: it answers nobody in
    /// particular, and needs no contract to say who may ask it.
    pub(crate) fn hold(&self, served: &Served) -> bool {
        matches!(served, Served::Service(name) if self.0.contains(&OpenRoute::Service(name)))
    }
}

/// Whether `path` is one of the template's, `{name}` standing for one segment.
fn is_of(template: &str, path: &str) -> bool {
    let mut held = path.split('/');
    let mut wanted = template.split('/');
    loop {
        match (held.next(), wanted.next()) {
            (None, None) => return true,
            (Some(segment), Some(parameter))
                if parameter.starts_with('{') && parameter.ends_with('}') =>
            {
                if segment.is_empty() {
                    return false;
                }
            }
            (Some(segment), Some(literal)) if segment == literal => {}
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn external() -> OpenRoutes {
        OpenRoutes::with(vec![
            OpenRoute::Path("/external/v1/keys"),
            OpenRoute::Path("/external/v1/books/{book}/signers"),
            OpenRoute::Service("external.v1.External"),
            OpenRoute::Method("external.v1.Ledger", "GetKeys"),
        ])
    }

    #[test]
    fn what_a_client_needs_to_come_back_is_open_in_every_phase() {
        for path in [
            "/",
            "/health",
            "/version",
            "/streams/v1",
            "/.well-known/server-configuration",
            "/server-host/v1/keys",
        ] {
            assert!(OpenRoutes::of_the_host().answers(path, false), "{path}");
            assert!(external().answers(path, false), "{path}");
        }
        let health = "/grpc.health.v1.Health/Check";
        assert!(OpenRoutes::of_the_host().answers(health, true));
        assert!(!OpenRoutes::of_the_host().answers("/external/v1/keys", false));
    }

    #[test]
    fn a_plane_opens_what_it_declares_and_nothing_near_it() {
        let open = external();
        for path in ["/external/v1/keys", "/external/v1/books/b1/signers"] {
            assert!(open.answers(path, false), "{path}");
            assert!(!open.answers(path, true), "{path} is no gRPC method");
        }
        for path in [
            "/external/v1/entries",
            // A closed route whose last segment happens to read `keys` or `signers`.
            "/external/v1/entries/keys",
            "/external/v1/books/b1/pages/signers",
            "/external/v1/books/signers",
            "/external/v1/books//signers",
            "/external/v1/keys/k1",
        ] {
            assert!(!open.answers(path, false), "{path}");
        }
        for method in [
            "/external.v1.External/GetServerConfiguration",
            "/external.v1.Ledger/GetKeys",
        ] {
            assert!(open.answers(method, true), "{method}");
            assert!(!open.answers(method, false), "{method} is no path");
        }
        for method in [
            "/external.v1.Ledger/Append",
            "/external.v1.Vault/GetKeys",
            "/malformed",
        ] {
            assert!(!open.answers(method, true), "{method}");
        }
    }
}
