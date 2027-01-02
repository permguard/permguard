// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard authority revocations …` (`req1-iam-community.md` Revocation): the Hosts revoked and
//! the keys denied, a compromised Host revoked, and the revoked Hosts carried to another Authority
//! Plane. None asks a confirmation: the help of `revoke-host` and `apply` says that nothing undoes
//! them.

use std::process::ExitCode;

use permguard_core::codes;

use super::revoked_hosts::{self, RevokedHosts};
use super::{authority, authority_named, every_page, exported, failed, shown};
use crate::args::{Globals, RevocationsAction};
use crate::authority_out::{AlreadyRevoked, HostRevokedView, RevocationTable};
use crate::commands::host::{idempotency_key, rooted_file};
use crate::failure::{EXIT_READY, Failure};
use crate::trace::Trace;

pub(super) fn run(
    globals: &Globals,
    action: RevocationsAction,
    trace: &Trace,
) -> Result<ExitCode, Failure> {
    match action {
        RevocationsAction::List => {
            let authority = authority(globals, trace)?;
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
            let authority = authority(globals, trace)?;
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
        RevocationsAction::Export { out } => {
            let mut keys = None;
            exported(
                globals,
                &out,
                || {
                    let (own, authority) = authority_named(globals, trace)?;
                    revoked_hosts::read(authority.as_ref(), &own)
                },
                |file| {
                    keys = file.keys.warning();
                    serde_json::json!({
                        "trust_domain": file.trust_domain,
                        "partition": file.partition,
                        "authority_plane": file.authority_plane,
                        "revision": file.revision,
                        "hosts": file.hosts.len(),
                        "keys_not_exported": file.keys,
                    })
                },
                trace,
            )?;
            if let Some(keys) = keys {
                crate::trace::warn(keys);
            }
        }
        RevocationsAction::Apply { file, dry_run } => {
            let path = rooted_file(globals, &file);
            let hosts = RevokedHosts::of_file(&path)?;
            let (own, authority) = authority_named(globals, trace)?;
            hosts.meant_for(&own, &path)?;
            let (mut applied, failure) =
                revoked_hosts::apply(authority.as_ref(), hosts.identifiers(), dry_run)?;
            applied.file = file.display().to_string();
            applied.authority_plane = own.to_string();
            shown(&applied, applied.clone(), globals, trace)?;
            if let Some(failure) = failure {
                return Err(failure);
            }
        }
    }
    Ok(ExitCode::from(EXIT_READY))
}
