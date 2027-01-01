// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority revocations …` (`req1-iam-community.md` Revocation): the Hosts revoked and
//! the keys denied, and a compromised Host revoked. Neither asks a confirmation: the help of
//! `revoke-host` says that nothing undoes it.

use std::process::ExitCode;

use permguard_core::codes;

use super::{authority, every_page, failed, shown};
use crate::args::{Globals, RevocationsAction};
use crate::authority_out::{AlreadyRevoked, HostRevokedView, RevocationTable};
use crate::commands::host::idempotency_key;
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

pub(super) fn run(
    globals: &Globals,
    action: RevocationsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    let authority = authority(globals, trace)?;
    match action {
        RevocationsAction::List => {
            let revocations = every_page(|page| {
                let listed = authority.revocations(page)?;
                Ok((listed.revocations, listed.next_page_token))
            })?;
            shown(
                &revocations,
                RevocationTable(revocations.clone()),
                globals,
                trace,
            )?;
        }
        RevocationsAction::RevokeHost { identifier } => {
            match authority.revoke_host(&idempotency_key(), &identifier) {
                Ok(revoked) => {
                    shown(&revoked, HostRevokedView(revoked.clone()), globals, trace)?;
                }
                // The one conflict this call meets: the Host is revoked. Whoever runs it again
                // after a lost answer has what was asked.
                Err(refused) if refused.reason == codes::common::CONFLICT => {
                    let already = AlreadyRevoked::host(identifier);
                    shown(&already, already.clone(), globals, trace)?;
                }
                Err(refused) => return Err(failed(refused)),
            }
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}
