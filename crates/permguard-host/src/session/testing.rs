// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of membership sessions share: the tokens a session carries, a server trust under
//! a test CA, the Control Plane space a test's coordinator runs, and the enrollment and
//! registration a member makes there before it opens any session. Tests only, never a release
//! build.

#![allow(clippy::expect_used)]

use std::sync::LazyLock;

use permguard_authority_contract::permissions::catalog;
use permguard_core::authz::{
    Actor, ActorContext, AuthorizationDetail, Confirmation, Principal, Selector, TokenGrant,
};
use permguard_core::identifier::PermguardId;
use permguard_core::tls::ServerTrust;

use crate::first_contact::SigningCredential;
use crate::identity::Identity;
use crate::membership::registration::control::{ControlRegistrations, ENROLL};
use crate::membership::registration::host::RegisteringKey;
use crate::membership::registration::keys::CredentialKey;
use crate::membership::registration::record::{
    Body, Countersigner, Enrollment, Generation, LIFETIME, Registration,
};
use crate::membership::registration::registrar::Registered;
use crate::membership::registration::testing::Countersigning;
use crate::spaces::Space;
use permguard_host_core::ids::PlaneId;

/// The Authority Plane every test token names as its issuer.
pub const ISSUER: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";
/// The Control Plane a test's coordinating side runs.
pub const CONTROL_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/local";
/// Its space's plane id: the space of the test rings' `control.attest`.
pub const CONTROL_SPACE: PlaneId = crate::keys::ring::testing::CONTROL_SPACE;
/// A zone of the tenant `platform`, as `data-plane-member` is given on it.
pub const ZONE: &str =
    "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";

/// The Control Plane space a test's coordinator runs.
pub fn control_space() -> Space {
    Space::new(
        CONTROL_SPACE,
        PermguardId::parse(CONTROL_PLANE).expect("an identifier"),
    )
    .expect("a space")
}

/// The Host identifier `identity` takes a token as, under the tests' partition.
pub fn host_identifier(identity: &Identity) -> PermguardId {
    PermguardId::parse(&format!(
        "permguard://cluster.local/global/local-region/platform/host/{}",
        identity.host_id().hyphenated()
    ))
    .expect("a Host identifier")
}

/// A token of `subject` toward `audience`, holding `operations` on `selector`, until
/// `expires_at`, as the transport verified it.
pub fn token(
    subject: &PermguardId,
    audience: &PermguardId,
    operations: &[&str],
    selector: &str,
    expires_at: u64,
) -> Actor {
    token_of(subject, audience, &[(operations, selector)], expires_at)
}

/// A token of `subject` toward `audience`, one element for each pair of operations and selector,
/// until `expires_at`, as the transport verified it.
pub fn token_of(
    subject: &PermguardId,
    audience: &PermguardId,
    elements: &[(&[&str], &str)],
    expires_at: u64,
) -> Actor {
    Actor::Authenticated(ActorContext::of_token(
        Principal::Identifier {
            issuer: ISSUER.to_owned(),
            identifier: subject.clone(),
        },
        TokenGrant {
            details: elements
                .iter()
                .map(|(operations, selector)| AuthorizationDetail {
                    selector: Selector::parse(selector).expect("a selector"),
                    actions: operations.iter().map(|op| (*op).to_owned()).collect(),
                })
                .collect(),
            tenant: None,
            audience: audience.to_string(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            expires_at,
            degraded: false,
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

/// The token `actor` carries, as the transport verified it.
pub fn grant_of(actor: &Actor) -> TokenGrant {
    match actor {
        Actor::Authenticated(context) => context.token().cloned().expect("a token"),
        _ => panic!("an actor with a token"),
    }
}

/// The operations `data-plane-member` gives: `members.join` and every task's.
pub fn member_operations() -> &'static [&'static str] {
    static OPERATIONS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
        catalog()
            .find("data-plane-member")
            .expect("a built-in role")
            .operations
            .iter()
            .map(String::as_str)
            .collect()
    });
    &OPERATIONS
}

/// A space's token toward the Control Plane `audience`: `data-plane-member` under both Plane
/// trees, every task of a test's memberships selecting under one of them.
pub fn space_token(space: &PermguardId, audience: &PermguardId, expires_at: u64) -> Actor {
    token_of(
        space,
        audience,
        &[
            (member_operations(), "plane/control/*"),
            (member_operations(), "plane/data/*"),
        ],
        expires_at,
    )
}

/// A Host's own token toward the Control Plane `audience`: `hosts.enroll@plane/control/*`.
pub fn host_token(identity: &Identity, audience: &PermguardId, expires_at: u64) -> Actor {
    token(
        &host_identifier(identity),
        audience,
        &[ENROLL],
        "plane/control/*",
        expires_at,
    )
}

/// A server trust of the tests: the chain to `anchor`, a test CA's certificate, its one URI SAN
/// the identifier expected.
pub struct UnderCa {
    pub anchor: Vec<u8>,
    pub expected: PermguardId,
}

impl ServerTrust for UnderCa {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        let proved = permguard_host_core::x509::verify_server(
            chain,
            std::slice::from_ref(&self.anchor),
            None,
            now,
        )
        .map_err(|refused| refused.to_string())?;
        if proved.identifier != self.expected {
            return Err(format!(
                "the server proves `{}`, not `{}`",
                proved.identifier, self.expected
            ));
        }
        Ok(())
    }
}

/// Enrolls `identity`'s Host at `registrations` with the Host's own token, at `now`.
pub fn enroll(registrations: &ControlRegistrations, identity: &Identity, now: u64) {
    let actor = host_token(identity, registrations.identifier(), now + LIFETIME);
    let challenge = registrations.challenge(&actor).expect("a challenge");
    let enrollment = Enrollment::sign(identity, &challenge, now).expect("signed");
    registrations
        .enroll(&actor, enrollment.bytes())
        .expect("enrolled");
}

/// Registers `space` of `identity`'s Host at `registrations`, with the space's token, on a
/// connection proving `key`, the key `credential` signs with: `keys` bound to its boot under
/// `generation`, continuing `previous`. The Host enrolls first.
#[allow(clippy::too_many_arguments)]
pub fn register(
    registrations: &ControlRegistrations,
    identity: &Identity,
    space: &Space,
    credential: &SigningCredential,
    key: &CredentialKey,
    keys: &[&dyn RegisteringKey],
    generation: Generation,
    previous: Option<permguard_objects::digest::Digest>,
    now: u64,
) -> Result<Registered, permguard_core::Refusal> {
    let actor = space_token(
        space.identifier(),
        registrations.identifier(),
        now + LIFETIME,
    );
    let challenge = registrations.challenge(&actor)?;
    let (keys, signers): (Vec<_>, Vec<_>) = keys
        .iter()
        .map(|key| key.prepare().expect("prepared"))
        .unzip();
    let body = Body {
        identifier: space.identifier().clone(),
        host_id: identity.host_id(),
        host_key: identity.first_fingerprint().to_owned(),
        plane_id: *space.plane_id().as_bytes(),
        boot_id: identity.boot_id(),
        generation,
        credential_key: key.thumbprint().to_owned(),
        keys,
        previous,
        challenge,
        issued_at: now,
        expires_at: now + LIFETIME,
        earlier: Vec::new(),
    };
    let signers: Vec<&dyn Countersigner> = signers.iter().map(AsRef::as_ref).collect();
    let registration = Registration::sign(
        body,
        identity,
        &Countersigning(credential, key.thumbprint().to_owned()),
        &signers,
    )
    .expect("signed");
    registrations.register(&actor, Some(key), registration.bytes())
}
