// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority bootstrap` (`req1-iam-community.md` Manage identities and permissions,
//! `bootstrap`; The contract of an Authority Plane): offline, every replica stopped, the bootstrap
//! bundle in one change: the Identity Sources and the identities a cluster needs itself, the
//! first administrator and the source that proves them among them; run again with only an
//! administrator and its source, the way back when every administrator is lost. The change is one security mutation of the identities, through the mutation engine of
//! the stopped server's state, recorded in its trail.

use std::sync::Arc;

use permguard_authority_contract::management::IdentitySource;
use permguard_core::Refusal;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::identifier::PermguardId;
use permguard_host::authz::Authorization;
use permguard_host::composition::MutationHandle;
use permguard_host::time::TimeGuard;
use serde::{Deserialize, Serialize};

use crate::authority::{Authority, Bootstrapped, IdentityDocument, Parts};
use crate::identities::Move;
use crate::issuing::Issuing;
use crate::ports::{IdentityDirectory, IdentitySourceRegistry};
use crate::revocations::Revoked;
use crate::security::Counter;
use crate::state::Table;
use crate::tokens::TokenStore;

/// The bootstrap bundle (`req1-iam-community.md` The contract of an Authority Plane), one YAML or
/// JSON file in the format `identity-sources apply` and `identities apply` read, without
/// `revision`: `version: 1`, the tenant `platform`, its Identity Sources, each of type
/// `administration`, and its identities with their assignments, each in a pool of type
/// `administration`; every Control Plane, each named, by the one prefix
/// `…/platform/control-plane/` (D-019 of iteration 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub version: u32,
    pub tenant: String,
    /// Each in the form `identity-sources apply` reads.
    #[serde(default)]
    pub identity_sources: Vec<IdentitySource>,
    pub identities: Vec<IdentityDocument>,
}

/// The stopped Authority Plane's state, as a volume or the shared backend holds it.
pub struct Stores {
    pub tokens: Arc<dyn TokenStore>,
    pub identities: Arc<dyn IdentityDirectory>,
    pub identity_sources: Arc<dyn IdentitySourceRegistry>,
    pub moves: Arc<dyn Table<Move>>,
    pub security: Counter,
    pub plans: Arc<dyn Table<crate::authority::HeldPlan>>,
    pub revocations: Arc<dyn Table<Revoked>>,
    pub issuing: Issuing,
}

/// Applies `bundle` to the Authority Plane `own`, in one mutation run by `mutations`;
/// `platform_anchor`, the CA certificates of `platform.anchor` its configuration names, DER, is
/// what the trust root's source `anchor` must hold, and none writes no `anchor`.
pub fn run(
    stores: Stores,
    mutations: MutationHandle,
    own: PermguardId,
    bundle: Bundle,
    platform_anchor: Option<Vec<Vec<u8>>>,
) -> Result<Bootstrapped, Refusal> {
    let facade = Authority::new(Parts {
        own,
        registry: stores.tokens,
        identities: stores.identities,
        identity_sources: stores.identity_sources,
        permissions: Arc::new(crate::permissions::LocalCatalog),
        moves: stores.moves,
        security: stores.security,
        plans: stores.plans,
        revocations: stores.revocations,
        // Offline: no `/token` is served, so no proof is checked.
        dpop: Arc::new(permguard_host::authz::dpop::Replica::new(
            permguard_host::authz::dpop::Settings::default(),
            permguard_core::Metrics::none(),
            permguard_core::time::unix_now(),
        )),
        issuing: stores.issuing,
        tokens: None,
        lists: None,
        // Offline: the runtime publishes the Identity Sources once it starts on this state.
        publishing: None,
        issuer: String::new(),
        // Bootstrap gives an identity, never a token: no profile narrows it.
        profile: AssuranceProfile::Development,
        authorization: Arc::new(Authorization::closed()),
        mutations: Some(mutations),
        audit: None,
        trust: None,
        time: Arc::new(TimeGuard::system(std::time::Duration::from_secs(30))),
        marks: None,
        plane_operations: std::collections::BTreeSet::new(),
        directory: Arc::new(permguard_core::extension::FixedTenants),
        policy: Arc::new(permguard_core::extension::TenantBound),
        admission: Arc::new(permguard_core::extension::AdmitAll),
        kinds: Vec::new(),
        platform: None,
        successions: None,
        restored: None,
        max_staleness: 0,
        max_clock_skew: 0,
        dual_control: false,
        platform_anchor,
    })
    .map_err(|error| crate::authority::unavailable_refusal(error.to_string()))?;
    facade.bootstrap(bundle)
}
