// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a capability of the Host answers on the Host's two APIs, beside what the Host alone does.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use permguard_core::{Config, ServerContext};
use permguard_host::composition::HostPart;

use super::Served;
use crate::plane::Routes;
use crate::plane::discovery::plane_enabled;

/// A capability of the whole Host as a server selects it: the part the Host runs, and the routes
/// that ask it, each on the API that serves it. A Plane brings those it needs
/// ([`PlaneModule::host_surfaces`](crate::PlaneModule::host_surfaces)); one that only works, and is
/// asked nothing, says its part alone.
///
/// It is trusted as its part is ([`HostPart`]): its routes reach what the Host holds.
pub trait HostSurface: Send + Sync {
    /// The part of the Host these routes ask: the same instance at every call.
    fn part(&self) -> Arc<dyn HostPart>;

    /// The OpenAPI documents of the routes, each stated of the plane `host`: what says who may ask
    /// them. A route none of them states refuses the start.
    fn contracts(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// Its routes on the Operations API, REST and gRPC, over what `context` holds of its part.
    ///
    /// # Errors
    ///
    /// Refuses the start of the listener when its part gave the Host nothing to ask.
    fn operations(&self, served: &Served, context: &ServerContext<'_>) -> Result<Routes> {
        let _ = (served, context);

        Ok(Routes::new())
    }

    /// Its routes on the Peer API, REST and gRPC: none, the default.
    ///
    /// # Errors
    ///
    /// Those of [`Self::operations`].
    fn peer(&self, served: &Served, context: &ServerContext<'_>) -> Result<Routes> {
        let _ = (served, context);

        Ok(Routes::new())
    }

    /// The paths of its calls that last as long as their caller, a channel between two Hosts say:
    /// bounded per message and not in total, and proved by the call itself, so a caller without a
    /// certificate reaches them.
    fn streaming(&self) -> Vec<&'static str> {
        Vec::new()
    }
}

/// What the Planes of a server bring to the Host's two APIs, each with the Plane that brings it.
#[derive(Clone, Default)]
pub struct HostSurfaces(Vec<(&'static str, Arc<dyn HostSurface>)>);

impl HostSurfaces {
    /// Adds `surface`, which the Plane `plane` brings.
    pub fn bring(&mut self, plane: &'static str, surface: Arc<dyn HostSurface>) {
        self.0.push((plane, surface));
    }

    /// Each, with the Plane that brings it.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&'static str, &Arc<dyn HostSurface>)> {
        self.0.iter().map(|(plane, surface)| (*plane, surface))
    }

    /// Those of the Planes `config` runs, the first of each part's name: the Host runs one part of
    /// a name, whichever Planes bring it, and what asks it is served once.
    pub(crate) fn of(&self, config: &Config) -> Selected<'_> {
        let mut names = BTreeSet::new();

        Selected(
            self.0
                .iter()
                .filter(|(plane, _)| plane_enabled(config, plane))
                .map(|(_, surface)| surface.as_ref())
                .filter(|surface| names.insert(surface.part().name()))
                .collect(),
        )
    }
}

/// The surfaces of one Host.
pub(crate) struct Selected<'a>(Vec<&'a dyn HostSurface>);

impl Selected<'_> {
    pub(crate) fn contracts(&self) -> Vec<&'static str> {
        self.0
            .iter()
            .flat_map(|surface| surface.contracts())
            .collect()
    }

    pub(crate) fn streaming(&self) -> Vec<&'static str> {
        self.0
            .iter()
            .flat_map(|surface| surface.streaming())
            .collect()
    }

    /// `routes`, and beside them what each answers on the Operations API.
    pub(crate) fn beside_operations(
        &self,
        routes: Routes,
        served: &Served,
        context: &ServerContext<'_>,
    ) -> Result<Routes> {
        self.beside(routes, |surface| surface.operations(served, context))
    }

    /// `routes`, and beside them what each answers on the Peer API.
    pub(crate) fn beside_peer(
        &self,
        routes: Routes,
        served: &Served,
        context: &ServerContext<'_>,
    ) -> Result<Routes> {
        self.beside(routes, |surface| surface.peer(served, context))
    }

    fn beside(
        &self,
        routes: Routes,
        of: impl Fn(&dyn HostSurface) -> Result<Routes>,
    ) -> Result<Routes> {
        self.0.iter().try_fold(routes, |routes, surface| {
            let brought = of(*surface)
                .with_context(|| format!("the routes of the part `{}`", surface.part().name()))?;

            Ok(routes.beside(brought))
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use axum::body::Body;
    use axum::extract::Request;
    use http::StatusCode;
    use permguard_host::composition::{HostState, OpenedPart};
    use tower::ServiceExt as _;

    use super::*;
    use crate::plane::admission::{Stated, admitted};
    use crate::plane::routes::get;
    use crate::plane::shared_port;

    /// A surface of a part of this name, which answers one route and states another.
    struct Named {
        part: &'static str,
        contract: &'static str,
    }

    struct Nothing(&'static str);

    impl HostPart for Nothing {
        fn name(&self) -> &'static str {
            self.0
        }

        fn open(&self, _: &HostState<'_>) -> Result<Box<dyn OpenedPart>> {
            anyhow::bail!("never opened here")
        }
    }

    impl HostSurface for Named {
        fn part(&self) -> Arc<dyn HostPart> {
            Arc::new(Nothing(self.part))
        }

        fn contracts(&self) -> Vec<&'static str> {
            vec![self.contract]
        }
    }

    const ECHO: &str = r#"{"info": {"title": "Echo"}, "paths": {"/host/v1/echo": {"get": {
        "x-permguard-endpoint": {"plane": "host", "credential": "no"}}}}}"#;

    fn config(planes: &str) -> Config {
        Config::from_layers(
            permguard_core::BuildSettings::new("9.9.9", "2027", "Test Holder"),
            [permguard_core::config::SETTING_RUNTIME_PLANES],
            permguard_core::config::Layers::new().with_file([(
                permguard_core::config::SETTING_RUNTIME_PLANES.to_owned(),
                planes.to_owned(),
            )]),
        )
        .expect("the configuration")
    }

    /// What a Plane brings is served while that Plane runs, and once for a part two Planes bring.
    #[test]
    fn a_surface_is_served_once_and_only_while_a_plane_that_brings_it_runs() {
        let mut surfaces = HostSurfaces::default();
        for (plane, part, contract) in [
            ("edge", "shared", "edge's"),
            ("forge", "shared", "forge's"),
            ("forge", "own", "own"),
        ] {
            surfaces.bring(plane, Arc::new(Named { part, contract }));
        }

        for (planes, served) in [
            ("edge", vec!["edge's"]),
            ("forge", vec!["forge's", "own"]),
            ("edge, forge", vec!["edge's", "own"]),
        ] {
            assert_eq!(surfaces.of(&config(planes)).contracts(), served, "{planes}");
        }
    }

    /// Routes put beside the Host's are answered there, a path neither serves as the Host answers
    /// it, and a listener starts with them only where a contract states them.
    #[tokio::test]
    async fn what_a_surface_answers_is_served_beside_the_hosts_own_and_stated() {
        let host = || {
            shared_port(
                Routes::new().route("/health", get(|| async { "well" })),
                crate::plane::GrpcServices::default().routes(),
            )
        };
        let brought = || {
            Routes::new()
                .route("/host/v1/echo", get(|| async { "echoed" }))
                .merge(crate::plane::GrpcServices::default().routes())
        };
        let closed: Arc<dyn permguard_core::authz::Admission> =
            Arc::new(permguard_host::composition::Authorization::closed());
        let unstated = Stated::of_the_host(Vec::new()).expect("the contracts read");
        let refused = admitted(
            host().beside(brought()),
            "Operations API",
            &unstated,
            Arc::clone(&closed),
        )
        .expect_err("no contract states it")
        .to_string();
        assert!(refused.contains("/host/v1/echo"), "{refused}");

        let stated = Stated::of_the_host(vec![ECHO]).expect("the contracts read");
        let router = admitted(host().beside(brought()), "Operations API", &stated, closed)
            .expect("each is stated");
        for (path, expected) in [
            ("/health", StatusCode::OK),
            ("/host/v1/echo", StatusCode::OK),
            ("/host/v1/nothing", StatusCode::NOT_FOUND),
        ] {
            let asked = Request::builder()
                .uri(path)
                .body(Body::empty())
                .expect("a request");
            let answered = router.clone().oneshot(asked).await.expect("answered");
            assert_eq!(answered.status(), expected, "{path}");
        }
    }
}
