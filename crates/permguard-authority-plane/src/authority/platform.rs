// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The platform record at the Authority Plane (`req1-iam-community.md` Changing the Audit Plane,
//! step 4): each record its Host holds, read here and recorded as the succession it declares.
//!
//! | Part           | Rule                                                                         |
//! | -------------- | ---------------------------------------------------------------------------- |
//! | when           | at every document the Host reads, by every replica: the first that reads a new one records it, the others find it recorded |
//! | the row        | written in one transaction that takes the tokens' revision row exclusively, so no token issued beside it reads the state before, from the active Plane its state holds ([`crate::successions::plan`]) |
//! | a restore      | the document read by this process after the volume's restore recorded, which lets tokens toward an Audit or Inventory Plane be issued again |
//! | audit          | every row a security mutation: the space's next `security_seq`, its record whole in the platform's trail |

use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Tenant;
use permguard_core::platform::PlatformRecord;
use permguard_core::{Fact, security::SecuritySeq};
use permguard_host::operations::mutation::{Applied, Applying, Failure};

use super::attestations::state_failure;
use super::{Authority, Refusal, actions, unavailable};
use crate::accounts::AccountsError;
use crate::state::Written;
use crate::successions::{self, Held};

impl Authority {
    /// Records what `record`, the document the Host holds, declares beyond this state: the
    /// active Audit and Inventory Plane at the first record read, then each succession, one row
    /// from the Plane the state holds; and, when `fetched` by this process after the volume's
    /// restore, that the document was read again. Nothing when the state holds it already.
    pub fn follow_platform(&self, record: &PlatformRecord, fetched: bool) -> Result<(), Refusal> {
        let Some(table) = &self.successions else {
            return Ok(());
        };
        let now = self.now();
        let held = table.all().map_err(unavailable)?;
        let mut rows = successions::plan(&held, record, now).map_err(|why| {
            tracing::error!(
                event.name = "authority.succession_refused",
                component = crate::COMPONENT,
                digest = record.digest(),
                reason = %why,
                "the platform record is no succession of this Authority Plane's state"
            );
            unavailable(why)
        })?;
        if let Some(generation) = self.restored.filter(|_| fetched) {
            let read = held.iter().any(
                |item| matches!(item, Held::Read { generation: read, .. } if *read >= generation),
            );
            if !read {
                rows.push(Held::Read {
                    generation,
                    digest: record.digest().to_owned(),
                    at: now,
                });
            }
        }
        if rows.is_empty() {
            return Ok(());
        }
        let principal = self.own.to_string();
        let target = format!("platform/{}", record.digest());
        self.transact(
            &principal,
            successions::DOMAIN,
            "authority.platform.follow",
            actions::PLATFORM_FOLLOWED,
            &Idempotency::default(),
            &(record.digest(), &rows),
            &target,
            || Ok(()),
            |applying| {
                // Recorded by another replica meanwhile: nothing more to write.
                let held = table.all().map_err(state_failure)?;
                let fresh: Vec<&Held> = rows
                    .iter()
                    .filter(|row| match row {
                        Held::Succession(row) => !held
                            .iter()
                            .filter_map(Held::succession)
                            .any(|was| was.kind == row.kind && was.to == row.to),
                        Held::Read { generation, .. } => !held.iter().any(|item| {
                            matches!(item, Held::Read { generation: read, .. } if read >= generation)
                        }),
                    })
                    .collect();
                if fresh.is_empty() {
                    return Ok(Applied {
                        revision: table.revision().map_err(state_failure)?,
                        target: Some(target.clone()),
                        value: (),
                    });
                }
                let taken = self.counter.next(applying).map_err(state_failure)?;
                for (part, row) in fresh.iter().enumerate() {
                    self.record_succession(
                        applying,
                        &principal,
                        row,
                        taken,
                        part as u64 + 1,
                        fresh.len() as u64,
                    )?;
                }
                let revised = table
                    .change(
                        Some(applying),
                        fresh.iter().map(|row| Written::put((*row).clone())).collect(),
                        &principal,
                        now,
                    )
                    .map_err(state_failure)?;
                self.counter
                    .keep(Some(applying), taken, &principal, now)
                    .map_err(state_failure)?;
                Ok(Applied {
                    revision: revised.revision,
                    target: Some(target.clone()),
                    value: (),
                })
            },
            |_| Ok(()),
        )?;
        tracing::info!(
            event.name = "authority.platform_followed",
            component = crate::COMPONENT,
            digest = record.digest(),
            "the Authority Plane records what the platform record declares"
        );
        Ok(())
    }

    /// Projects the record of one row, whole, into the platform's trail.
    fn record_succession(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        row: &Held,
        taken: SecuritySeq,
        part: u64,
        parts: u64,
    ) -> Result<(), Failure<AccountsError>> {
        let after = serde_json::to_string(row).map_err(|error| {
            Failure::Refused(AccountsError::Invalid(format!(
                "the succession did not encode: {error}"
            )))
        })?;
        let kind = match row {
            Held::Succession(succession) => succession.kind.as_str(),
            Held::Read { .. } => "read",
        };
        let facts = [
            ("succession", Fact::Text(kind)),
            ("after", Fact::Text(&after)),
            ("security_epoch", Fact::Uint(taken.epoch())),
            ("security_number", Fact::Uint(taken.number())),
            ("part", Fact::Uint(part)),
            ("parts", Fact::Uint(parts)),
        ];
        self.record_security(
            applying,
            actions::SUCCESSION_RECORDED,
            principal,
            Tenant::Administration,
            kind,
            &facts,
        )
    }
}
