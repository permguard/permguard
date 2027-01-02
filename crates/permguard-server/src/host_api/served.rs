// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What every route of the Host's two APIs reaches, over REST and over gRPC alike: the kit's own and
//! those a Plane brings.

use std::future::Future;
use std::sync::Arc;

use axum::response::Response;
use permguard_core::{Disclosure, Refusal};
use permguard_host::api::HostApi;
use permguard_host::blocking::Blocking;
use tonic::Status;

use crate::wire::Wire;

/// The Host's facade, how much a refusal says, and the store pool the blocking calls of the listener
/// run in (req5 P8, P10).
#[derive(Clone)]
pub struct Served {
    api: Arc<HostApi>,
    disclosure: Disclosure,
    /// The listener these routes answer on, as its records name it.
    component: &'static str,
    pool: Blocking,
}

impl Served {
    /// What the routes of the Operations API reach: `api`, refusing as `disclosure` allows, their
    /// blocking calls in `pool`.
    pub fn new(api: Arc<HostApi>, disclosure: Disclosure, pool: Blocking) -> Self {
        Self {
            api,
            disclosure,
            component: super::COMPONENT,
            pool,
        }
    }

    /// The same, on the Peer API.
    #[must_use]
    pub fn on_the_peer_api(mut self) -> Self {
        self.component = super::PEER_COMPONENT;
        self
    }

    /// Whether these routes are the Peer API's.
    pub fn is_the_peer_api(&self) -> bool {
        self.component == super::PEER_COMPONENT
    }

    /// The Host's facade.
    pub fn api(&self) -> &Arc<HostApi> {
        &self.api
    }

    /// The store pool of the listener.
    pub fn pool(&self) -> &Blocking {
        &self.pool
    }

    /// `refusal` as REST carries it.
    pub fn refuse(&self, refusal: &Refusal) -> Response {
        Wire::new(self.component).http_refusal(refusal, self.disclosure)
    }

    /// `refusal` as gRPC carries it.
    pub fn refuse_rpc(&self, refusal: &Refusal) -> Status {
        Wire::new(self.component).grpc_refusal(refusal, self.disclosure)
    }

    /// Runs `call` on `state`, a facade, off the async workers, in the listener's store pool
    /// (WP-7.8, req5 P8): a full pool sheds it, `overloaded` (503); a call that panicked is
    /// `internal`, with the class and code every refusal carries.
    pub(super) async fn call<A, T>(
        &self,
        state: &Arc<A>,
        call: impl FnOnce(&A) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Refusal>
    where
        A: Send + Sync + 'static,
        T: Send + 'static,
    {
        self.pool.call(self.component, state, call).await
    }

    /// [`Served::call`] for a call that awaits between its store calls: it runs to its end on a
    /// thread of the listener's store pool, so none of its store calls runs on an async worker.
    pub(super) async fn call_to_end<A, T, F, Fut>(
        &self,
        state: &Arc<A>,
        call: F,
    ) -> Result<T, Refusal>
    where
        A: Send + Sync + 'static,
        T: Send + 'static,
        F: FnOnce(Arc<A>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<T, Refusal>>,
    {
        self.pool.call_to_end(self.component, state, call).await
    }
}
