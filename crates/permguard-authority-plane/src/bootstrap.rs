// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority rights bootstrap` (`req1-iam-community.md` Manage the rights, `bootstrap`):
//! offline, every replica stopped, as `authority admin-key` is: the first administrator, or the
//! way back when every administrator is lost, given `authority-admin@plane/authority` toward the
//! Authority Plane, and with `--authority` the platform's authority that attests it. The change
//! is one security mutation of the rights, through the mutation engine of the stopped server's
//! state, recorded in its trail.

use std::sync::Arc;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::identifier::{Identifier, Kind, SCHEME};
use permguard_host::authz::Authorization;
use permguard_host::composition::MutationHandle;
use permguard_host::time::TimeGuard;

use crate::accounts::AccountStore;
use crate::authorities::Trusted;
use crate::authority::{Authority, Bootstrapped, Parts, Refusal};
use crate::issuing::Issuing;
use crate::revocations::Revoked;
use crate::rights::{Entry, Move};
use crate::security::Counter;
use crate::state::Table;
use crate::tokens::TokenStore;

/// The stopped Authority Plane's state, as a volume or the shared backend holds it.
pub struct Stores {
    pub accounts: Arc<dyn AccountStore>,
    pub tokens: Arc<dyn TokenStore>,
    pub rights: Arc<dyn Table<Entry>>,
    pub moves: Arc<dyn Table<Move>>,
    pub authorities: Arc<dyn Table<Trusted>>,
    pub security: Counter,
    pub plans: Arc<dyn Table<crate::authority::HeldPlan>>,
    pub revocations: Arc<dyn Table<Revoked>>,
    pub issuing: Issuing,
}

/// The Authority Plane whose principal `identifier` names: the identifier up to its kind.
pub fn authority_plane_of(identifier: &Identifier) -> Result<Identifier, String> {
    if identifier.kind() != Kind::AuthorityPlane || identifier.principal().is_none() {
        return Err(format!(
            "{identifier} is not a principal of an Authority Plane: bootstrap gives the rights of \
             the Authority Plane to an identity of `administration`"
        ));
    }
    Identifier::parse(&format!(
        "{SCHEME}{}/{}/{}/{}",
        identifier.org(),
        identifier.partition(),
        identifier.region(),
        Kind::AuthorityPlane.as_str()
    ))
    .map_err(|error| error.to_string())
}

/// Gives `identifier` the rights of the Authority Plane `own`, with `authority` set beside them
/// when given, in one mutation run by `mutations`.
pub fn run(
    stores: Stores,
    mutations: MutationHandle,
    own: Identifier,
    identifier: &str,
    authority: Option<Trusted>,
) -> Result<Bootstrapped, Refusal> {
    let facade = Authority::new(Parts {
        own,
        accounts: stores.accounts,
        registry: stores.tokens,
        rights: stores.rights,
        moves: stores.moves,
        authorities: stores.authorities,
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
        // Offline: the runtime publishes the authorities once it starts on this state.
        publishing: None,
        issuer: String::new(),
        // Bootstrap gives an identity, never an access key: no profile narrows it.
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
        credentials: Vec::new(),
        platform: None,
        successions: None,
        restored: None,
        max_staleness: 0,
        max_clock_skew: 0,
        dual_control: false,
    })
    .map_err(|error| crate::authority::unavailable_refusal(error.to_string()))?;
    facade.bootstrap(identifier, authority)
}
