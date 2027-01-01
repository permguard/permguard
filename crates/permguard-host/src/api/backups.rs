// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The application-consistent snapshot on the Operations API (WP-7.8,
//! `7-contracts/8-contract-operations-peer-apis.md` lifecycle, configuration and operations).
//!
//! | Route                               | Grant           | Request                  | Answer                                   |
//! | ----------------------------------- | --------------- | ------------------------ | ---------------------------------------- |
//! | `POST /host/v1/backup/prepare`      | `backup.manage` | `{}`                     | the signed manifest, the token, receipt  |
//! | `POST /host/v1/backup/finalize`     | `backup.manage` | `{token, snapshot_id}`   | its receipt and the snapshot id          |
//! | `POST /host/v1/backup/abort`        | `backup.manage` | `{token}`                | its receipt                              |
//! | `GET /host/v1/backups`              | `backup.read`   |                          | the backups this Host knows              |
//!
//! The Host owns only the barrier: the storage driver takes the snapshot between the prepare and
//! the finalize, bound to the token. A prepare nobody ends aborts when its barrier expires. The
//! same on a volume and on `postgresql-s3`, whose database and bucket the snapshot is
//! (`req1-iam-community.md` One semantics on both backends).

use permguard_host_core::operations::host::{
    AbortBackup, BackupEnded, BackupList, BackupPrepared, BackupView, FinalizeBackup, PrepareBackup,
};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use permguard_core::authz::{Actor, operations};
use permguard_core::{ErrorClass, codes};

use super::rfc3339;
use super::{HostApi, Refusal};
use crate::operations::backup::{self, BackupStore, Refused, Signing};
use crate::operations::journal::Initiator;
use permguard_host_core::rings::HOST_OPERATIONS;

fn unavailable(detail: impl Into<String>) -> Refusal {
    Refusal::new(ErrorClass::Unavailable, codes::common::UNAVAILABLE, detail)
}

fn refusal_of(refused: Refused) -> Refusal {
    match refused {
        Refused::Busy | Refused::Spoiled => Refusal::new(
            ErrorClass::Conflict,
            codes::common::CONFLICT,
            refused.to_string(),
        ),
        Refused::Unknown => Refusal::new(
            ErrorClass::NotFound,
            codes::common::NOT_FOUND,
            refused.to_string(),
        ),
        Refused::InvalidSnapshotId(_) => Refusal::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            refused.to_string(),
        ),
        Refused::Unavailable(detail) => unavailable(detail),
    }
}

impl HostApi {
    /// The Host's backups, or `unavailable` when the server composed none.
    fn backups(&self) -> Result<&Arc<dyn BackupStore>, Refusal> {
        self.backups
            .as_ref()
            .ok_or_else(|| unavailable("this Host keeps no backups"))
    }

    /// `POST /host/v1/backup/prepare` under `backup.manage` (WP-7.8): raises the barrier, signs
    /// the manifest and answers the token once. A timer aborts the backup when its barrier
    /// expires.
    pub fn prepare_backup(
        &self,
        actor: &Actor,
        _request: PrepareBackup,
    ) -> Result<BackupPrepared, Refusal> {
        let admitted = self.admit_host(actor, operations::BACKUP_MANAGE)?;
        let backups = self.backups()?;
        let now = self.time.now_secs();
        backups.expire(now);
        let ring = self.keys.ring(HOST_OPERATIONS).ok_or_else(|| {
            unavailable(format!(
                "a snapshot manifest is signed under `{HOST_OPERATIONS}`, which this Host does \
                 not keep"
            ))
        })?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| unavailable("no Host identity is open on this process"))?;
        let prepared = backups
            .prepare(
                Initiator::of(&admitted.principal),
                &Signing {
                    ring,
                    host_id: identity.host_id(),
                    recovery_key_id: self.backup_labels.0.clone(),
                    encryption_profile: self.backup_labels.1.clone(),
                },
                now,
            )
            .map_err(refusal_of)?;
        // The barrier ends by itself: an operator who never finalizes holds nothing for long.
        let time = Arc::clone(&self.time);
        if let Err(error) = backups.watch(Arc::new(move || time.now_secs())) {
            // Every later backup call and every mutation past the deadline still sees it expire.
            tracing::warn!(
                event.name = "host.backup_timer_failed",
                component = "host",
                error = %error,
                "the barrier's timer did not start: it expires at the next backup call"
            );
        }
        Ok(BackupPrepared {
            operation_id: prepared.operation_id.to_string(),
            manifest: URL_SAFE_NO_PAD.encode(&prepared.manifest),
            token: prepared.token,
            expires_at: rfc3339(prepared.expires_at),
            receipt: self.receipt(prepared.operation_id, prepared.revision),
        })
    }

    /// `POST /host/v1/backup/finalize` under `backup.manage` (WP-7.8): binds the snapshot id to
    /// the backup the token names, records it and lowers the barrier.
    pub fn finalize_backup(
        &self,
        actor: &Actor,
        request: FinalizeBackup,
    ) -> Result<BackupEnded, Refusal> {
        let admitted = self.admit_host(actor, operations::BACKUP_MANAGE)?;
        let backups = self.backups()?;
        let now = self.time.now_secs();
        backups.expire(now);
        let backup = backups
            .finalize(
                Initiator::of(&admitted.principal),
                &request.token,
                &request.snapshot_id,
                now,
            )
            .map_err(refusal_of)?;
        Ok(BackupEnded {
            backup: backup.backup.to_string(),
            state: backup::FINALIZED.to_owned(),
            snapshot_id: Some(request.snapshot_id),
            receipt: self.receipt(backup.operation_id, backup.revision),
        })
    }

    /// `POST /host/v1/backup/abort` under `backup.manage` (WP-7.8): ends the backup the token
    /// names and lowers the barrier.
    pub fn abort_backup(
        &self,
        actor: &Actor,
        request: AbortBackup,
    ) -> Result<BackupEnded, Refusal> {
        let admitted = self.admit_host(actor, operations::BACKUP_MANAGE)?;
        let backups = self.backups()?;
        let now = self.time.now_secs();
        backups.expire(now);
        let backup = backups
            .abort(Initiator::of(&admitted.principal), &request.token, now)
            .map_err(refusal_of)?;
        Ok(BackupEnded {
            backup: backup.backup.to_string(),
            state: backup::ABORTED.to_owned(),
            snapshot_id: None,
            receipt: self.receipt(backup.operation_id, backup.revision),
        })
    }

    /// `GET /host/v1/backups` under `backup.read` (WP-7.8): every backup this Host knows, newest
    /// first.
    pub fn list_backups(&self, actor: &Actor) -> Result<BackupList, Refusal> {
        let _admitted = self.admit_host(actor, operations::BACKUP_READ)?;
        let backups = self.backups()?;
        backups.expire(self.time.now_secs());
        Ok(BackupList {
            backups: backups
                .list()
                .map_err(unavailable)?
                .into_iter()
                .map(|listed| BackupView {
                    operation_id: listed.operation_id,
                    at: rfc3339(listed.at),
                    state: listed.state,
                    snapshot_id: listed.snapshot_id,
                    ended_at: listed.ended_at.map(rfc3339),
                    manifest: listed
                        .manifest
                        .map(|manifest| URL_SAFE_NO_PAD.encode(manifest)),
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests;
