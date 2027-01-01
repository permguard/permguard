// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How the memberships prove who a Host about to be joined is, before anything is sent to it.

use super::*;
use crate::identity::prover::ProvedPeer;
use crate::membership::member::{Exchange, Exchanged, Target, TaskOpen, TaskOpened};
use permguard_core::identifier::HostId;
use permguard_host_core::operations::host::VerifyIdentity;

struct Proof(ProvedPeer);

impl Connector for Proof {
    fn prove(
        &self,
        _target: Target,
    ) -> permguard_core::BoxFuture<'_, Result<ProvedPeer, crate::refusal::Refusal>> {
        Box::pin(std::future::ready(Ok(self.0.clone())))
    }

    fn exchange(
        &self,
        _target: Target,
        _exchange: Exchange,
    ) -> permguard_core::BoxFuture<'_, Result<Exchanged, crate::refusal::Refusal>> {
        panic!("identity verification must not send a membership or Task request")
    }

    fn open_task(
        &self,
        _target: Target,
        _open: TaskOpen,
    ) -> permguard_core::BoxFuture<'_, Result<TaskOpened, crate::refusal::Refusal>> {
        panic!("identity verification must not open a task session")
    }
}

const CONTROL_PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

/// Who the server is: the Control Plane named is the one the `prove` session's proof names, and
/// the answer is the Host identity that proof bound to it; a proof of another identifier is
/// refused, and no membership moves.
#[tokio::test]
async fn identity_verification_answers_the_host_the_proof_bound_to_the_identifier() {
    const CURRENT: &str = "sha256:4444444444444444444444444444444444444444444444444444444444444444";
    const FIRST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut api = super::super::testing::facade("identity-live-proof-binding");
    let request = VerifyIdentity {
        address: "https://peer.example:9443".to_owned(),
        identifier: CONTROL_PLANE.to_owned(),
    };
    let before = api
        .members(&admin(), None, None, None)
        .expect("members before proof");

    let install = |api: &mut MembershipsApi, peer| {
        change_side(api, 0, |side| {
            side.connector = Some(std::sync::Arc::new(Proof(peer)))
        });
    };
    let proved_as = |identifier: &str| ProvedPeer {
        identifier: permguard_core::identifier::PermguardId::parse(identifier)
            .expect("an identifier"),
        host_id: HostId::from_bytes([7; 16]),
        epoch: 4,
        fingerprint: CURRENT.to_owned(),
        first_fingerprint: FIRST.to_owned(),
    };
    install(
        &mut api,
        proved_as("permguard://acme.com/global/eu-west-1/platform/control-plane/payments"),
    );
    let another = api
        .host
        .verify_identity(&admin(), request.clone())
        .await
        .expect_err("another proved Control Plane is refused");
    assert_eq!(
        another.error().expect("API refusal").code(),
        codes::host::SESSION_REFUSED
    );

    install(&mut api, proved_as(CONTROL_PLANE));
    let proved = api
        .host
        .verify_identity(&admin(), request)
        .await
        .expect("the Control Plane named proves the live channel");
    assert_eq!(proved.identifier, CONTROL_PLANE);
    assert_eq!(proved.host_id, HostId::from_bytes([7; 16]));
    assert_eq!(proved.epoch, 4);
    // BUG-0224: `fingerprint` is the current key's, as the identity view names it.
    assert_eq!(proved.fingerprint, CURRENT);
    assert_eq!(proved.first_fingerprint, FIRST);
    assert!(proved.verified);
    assert_eq!(
        api.members(&admin(), None, None, None)
            .expect("members after proof"),
        before,
        "identity proof neither enrolls nor updates a membership"
    );
    // An identifier that does not read is refused before anything is sent.
    let malformed = api
        .host
        .verify_identity(
            &admin(),
            VerifyIdentity {
                address: "https://peer.example:9443".to_owned(),
                identifier: "not an identifier".to_owned(),
            },
        )
        .await
        .expect_err("malformed");
    assert_eq!(
        malformed.error().expect("API refusal").code(),
        codes::common::INVALID_ARGUMENT
    );
}
