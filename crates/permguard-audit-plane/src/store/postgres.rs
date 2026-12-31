// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The store on PostgreSQL (`req1-iam-community.md` Audit Plane, Storage; Tenants on the volume,
//! Every backend): a row a trail, a row a record and a row a seal, each keyed by the Audit Plane's
//! space and the tenant; the quarantine, the contacts and the registrations rows of the space.
//! Several instances answer behind one address: every write is one `SERIALIZABLE` transaction,
//! which refuses a trail another instance moved since it was read.
//!
//! | Table                                | Key                                       |
//! | ------------------------------------ | ----------------------------------------- |
//! | `permguard_audit_plane_trails`       | `plane_id`, `tenant`, `digest`            |
//! | `permguard_audit_plane_records`      | `plane_id`, `tenant`, `trail`, `seq`      |
//! | `permguard_audit_plane_seals`        | `plane_id`, `tenant`, `trail`, `ordinal`  |
//! | `permguard_audit_plane_quarantine`   | `plane_id`, `host_id`, `arrived_at`, `digest` |
//! | `permguard_audit_plane_contacts`     | `plane_id`, `host_id`                     |
//! | `permguard_audit_plane_registrations`| `plane_id`, `host_id`, `space`            |
//! | `permguard_audit_plane_sessions`     | `plane_id`, `host_id`, `space`, `boot_id` |
//! | `permguard_audit_plane_stated`       | `plane_id`, `host_id`                     |
//!
//! A record's bytes are kept in its row, committed with the trail's head it moves: no object of
//! the bucket is named, so no row ever names bytes the bucket lacks.

use permguard_core::Refusal;
use permguard_core::identifier::{HostId, Tenant};
use permguard_host_core::ids::PlaneId;
use permguard_postgres::{Database, Failure, Row, ToSql, Unit};

use super::{
    Keep, Position, Quarantined, Query, Quota, Reach, Registered, Session, Stated, Store,
    StoreError,
};
use crate::trail::{KeptRecord, KeptSeal, Trail};

/// The `space` of the Host's own registration: no space.
const NO_SPACE: [u8; 16] = [0; 16];

/// What ends a write without its result.
enum Halt {
    Refused(Refusal),
    Moved,
    /// What the write reads first does not read.
    Unread(StoreError),
}

fn signed(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::Unavailable(format!("{value} is out of range")))
}

fn unsigned(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}

fn host_of(bytes: &[u8]) -> Result<HostId, StoreError> {
    HostId::from_slice(bytes)
        .ok_or_else(|| StoreError::Unavailable("an id is not 16 bytes".to_owned()))
}

fn json<T: serde::Serialize>(value: &T) -> Result<String, StoreError> {
    serde_json::to_string(value).map_err(|error| StoreError::Unavailable(error.to_string()))
}

fn from_json<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, StoreError> {
    serde_json::from_str(text)
        .map_err(|error| StoreError::Unavailable(format!("a row does not read: {error}")))
}

/// The Audit Plane's store of the space `plane` in one database.
#[derive(Debug, Clone)]
pub struct PostgresStore {
    database: Database,
    plane: PlaneId,
}

impl PostgresStore {
    /// The store of the space `plane` of `database`, whose schema is this build's.
    pub fn new(database: Database, plane: PlaneId) -> Self {
        Self { database, plane }
    }

    fn plane(&self) -> &[u8] {
        self.plane.as_bytes()
    }

    fn read<T>(
        &self,
        work: impl Fn(&Unit) -> Result<T, Failure<StoreError>>,
    ) -> Result<T, StoreError> {
        self.database.transaction(work)?
    }

    fn trails_where(
        &self,
        condition: &str,
        parameters: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Trail>, StoreError> {
        let rows = self.read(|unit| {
            Ok(unit.query(
                &format!(
                    "SELECT trail FROM permguard_audit_plane_trails WHERE plane_id = $1 AND \
                     {condition} ORDER BY digest"
                ),
                parameters,
            )?)
        })?;
        rows.iter()
            .map(|row| from_json(&row.get::<_, String>(0)))
            .collect()
    }

    fn tenant_of(&self, digest: &str) -> Result<Option<String>, StoreError> {
        Ok(self.trail(digest)?.map(|trail| trail.tenant.to_string()))
    }
}

fn record_of(row: &Row, column: usize) -> Result<KeptRecord, StoreError> {
    super::files::kept_record(row.get::<_, Vec<u8>>(column))
}

impl Store for PostgresStore {
    fn trail(&self, digest: &str) -> Result<Option<Trail>, StoreError> {
        Ok(self
            .trails_where("digest = $2", &[&self.plane(), &digest])?
            .into_iter()
            .next())
    }

    fn trails(
        &self,
        tenant: &Tenant,
        reach: Reach,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Trail>, StoreError> {
        let tenant = tenant.to_string();
        let named = reach == Reach::Named;
        let after = after.unwrap_or("");
        let limit = signed(limit as u64)?;
        let rows = self.read(|unit| {
            Ok(unit.query(
                "SELECT trail FROM permguard_audit_plane_trails WHERE plane_id = $1 AND tenant = $2 \
                 AND (NOT $3 OR names_tenant) AND digest > $4 ORDER BY digest LIMIT $5",
                &[&self.plane(), &tenant, &named, &after, &limit],
            )?)
        })?;
        rows.iter()
            .map(|row| from_json(&row.get::<_, String>(0)))
            .collect()
    }

    fn host_trails(&self, host_id: &HostId) -> Result<Vec<Trail>, StoreError> {
        self.trails_where(
            "host_id = $2",
            &[&self.plane(), &host_id.as_bytes().as_slice()],
        )
    }

    fn record(&self, digest: &str, seq: u64) -> Result<Option<KeptRecord>, StoreError> {
        Ok(self
            .records(digest, seq, 1)?
            .into_iter()
            .find(|record| record.seq == seq))
    }

    fn records(
        &self,
        digest: &str,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<KeptRecord>, StoreError> {
        let Some(tenant) = self.tenant_of(digest)? else {
            return Ok(Vec::new());
        };
        let from = signed(from_seq)?;
        let limit = signed(limit.min(i64::MAX as usize) as u64)?;
        let rows = self.read(|unit| {
            Ok(unit.query(
                "SELECT record FROM permguard_audit_plane_records WHERE plane_id = $1 AND tenant = $2 \
                 AND trail = $3 AND seq >= $4 ORDER BY seq LIMIT $5",
                &[&self.plane(), &tenant, &digest, &from, &limit],
            )?)
        })?;
        rows.iter().map(|row| record_of(row, 0)).collect()
    }

    fn seals(&self, digest: &str) -> Result<Vec<KeptSeal>, StoreError> {
        let Some(tenant) = self.tenant_of(digest)? else {
            return Ok(Vec::new());
        };
        let rows = self.read(|unit| {
            Ok(unit.query(
                "SELECT ordinal, envelope FROM permguard_audit_plane_seals \
                 WHERE plane_id = $1 AND tenant = $2 AND trail = $3 ORDER BY ordinal",
                &[&self.plane(), &tenant, &digest],
            )?)
        })?;
        Ok(rows
            .iter()
            .map(|row| {
                let envelope: Vec<u8> = row.get(1);
                KeptSeal {
                    ordinal: unsigned(row.get(0)),
                    digest: permguard_host::audit::checkpoint::envelope_digest(&envelope)
                        .to_string(),
                    last_seq: crate::ingest::seal_last_seq(&envelope).unwrap_or_default(),
                    envelope,
                }
            })
            .collect())
    }

    fn query(
        &self,
        tenant: &Tenant,
        reach: Reach,
        query: &Query,
        after: Option<&Position>,
        limit: usize,
    ) -> Result<Vec<(Trail, KeptRecord)>, StoreError> {
        let tenant = tenant.to_string();
        let named = reach == Reach::Named;
        let host = query.host_id.map(|id| id.as_bytes().to_vec());
        let space = query.plane_id.map(|id| id.to_vec());
        let from = query.from.map(signed).transpose()?;
        let to = query.to.map(signed).transpose()?;
        let (after_at, after_trail, after_seq) = match after {
            Some(position) => (
                signed(position.at)?,
                position.trail.clone(),
                signed(position.seq)?,
            ),
            None => (-1, String::new(), -1),
        };
        let limit = signed(limit as u64)?;
        let rows = self.read(|unit| {
            Ok(unit.query(
                "SELECT t.trail, r.record FROM permguard_audit_plane_records r \
                 JOIN permguard_audit_plane_trails t ON t.plane_id = r.plane_id \
                   AND t.tenant = r.tenant AND t.digest = r.trail \
                 WHERE r.plane_id = $1 AND r.tenant = $2 \
                   AND ($3::bytea IS NULL OR t.host_id = $3) \
                   AND ($4::bytea IS NULL OR t.space = $4) \
                   AND ($5::text IS NULL OR t.zone = $5) \
                   AND ($6::text IS NULL OR t.class = $6) \
                   AND ($7::bigint IS NULL OR r.at >= $7) \
                   AND ($8::bigint IS NULL OR r.at <= $8) \
                   AND (r.at, r.trail, r.seq) > ($9, $10, $11) \
                   AND (NOT $13 OR t.names_tenant) \
                 ORDER BY r.at, r.trail, r.seq LIMIT $12",
                &[
                    &self.plane(),
                    &tenant,
                    &host,
                    &space,
                    &query.zone,
                    &query.class,
                    &from,
                    &to,
                    &after_at,
                    &after_trail,
                    &after_seq,
                    &limit,
                    &named,
                ],
            )?)
        })?;
        rows.iter()
            .map(|row| Ok((from_json(&row.get::<_, String>(0))?, record_of(row, 1)?)))
            .collect()
    }

    fn keep(
        &self,
        keep: &Keep,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError> {
        let trail = &keep.trail;
        let digest = trail.digest();
        let tenant = trail.tenant.to_string();
        let text = json(trail)?;
        let space = trail.key.plane_id.map(|id| id.to_vec());
        let last_seq = signed(trail.last_seq)?;
        let seals = signed(trail.seals)?;
        let names_tenant = trail.key.names_tenant();
        let mut records = Vec::with_capacity(keep.records.len());
        for record in &keep.records {
            records.push((signed(record.seq)?, signed(record.at)?, &record.bytes));
        }
        let mut sealed = Vec::with_capacity(keep.seals.len());
        for seal in &keep.seals {
            sealed.push((signed(seal.ordinal)?, &seal.envelope));
        }
        let expected = keep
            .expected
            .map(|(seq, seals)| Ok::<_, StoreError>((signed(seq)?, signed(seals)?)))
            .transpose()?;
        let answer = self.database.transaction(|unit| {
            let held = unit.query_opt(
                "SELECT last_seq, seals FROM permguard_audit_plane_trails \
                 WHERE plane_id = $1 AND tenant = $2 AND digest = $3",
                &[&self.plane(), &tenant, &digest],
            )?;
            let found = held.map(|row| (row.get::<_, i64>(0), row.get::<_, i64>(1)));
            if found != expected {
                return Err(Failure::Refused(Halt::Moved));
            }
            commit().map_err(|refusal| Failure::Refused(Halt::Refused(refusal)))?;
            for (seq, at, bytes) in &records {
                unit.execute(
                    "INSERT INTO permguard_audit_plane_records (plane_id, tenant, trail, seq, at, \
                     record) VALUES ($1, $2, $3, $4, $5, $6)",
                    &[&self.plane(), &tenant, &digest, seq, at, bytes],
                )?;
            }
            for (ordinal, envelope) in &sealed {
                unit.execute(
                    "INSERT INTO permguard_audit_plane_seals (plane_id, tenant, trail, ordinal, \
                     envelope) VALUES ($1, $2, $3, $4, $5)",
                    &[&self.plane(), &tenant, &digest, ordinal, envelope],
                )?;
            }
            unit.execute(
                "INSERT INTO permguard_audit_plane_trails (plane_id, tenant, digest, host_id, \
                 space, class, zone, last_seq, seals, trail, names_tenant) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                 ON CONFLICT (plane_id, tenant, digest) DO UPDATE SET last_seq = $8, seals = $9, \
                 trail = $10",
                &[
                    &self.plane(),
                    &tenant,
                    &digest,
                    &trail.key.host_id.as_bytes().as_slice(),
                    &space,
                    &trail.key.class(),
                    &trail.zone,
                    &last_seq,
                    &seals,
                    &text,
                    &names_tenant,
                ],
            )?;
            Ok(())
        })?;
        match answer {
            Ok(()) => Ok(Ok(())),
            Err(Halt::Refused(refusal)) => Ok(Err(refusal)),
            Err(Halt::Moved) => Err(StoreError::Moved),
            Err(Halt::Unread(error)) => Err(error),
        }
    }

    fn quarantine(&self, entry: &Quarantined, quota: Quota) -> Result<bool, StoreError> {
        let size = signed(entry.size)?;
        let arrived = signed(entry.arrived_at)?;
        let host_quota = signed(quota.host)?;
        let total_quota = signed(quota.total)?;
        let reason = json(&entry.reason)?;
        let answer = self.database.transaction(|unit| {
            for row in unit.query(
                "SELECT arrived_at, digest, reason FROM permguard_audit_plane_quarantine \
                 WHERE plane_id = $1 AND host_id = $2 ORDER BY arrived_at, digest FOR UPDATE",
                &[&self.plane(), &entry.host_id.as_bytes().as_slice()],
            )? {
                let unread = |error| Failure::Refused(Halt::Unread(error));
                let kept: super::Reason = from_json(&row.get::<_, String>(2)).map_err(unread)?;
                let Some(reason) = kept.standing_for(entry) else {
                    continue;
                };
                if kept != reason {
                    unit.execute(
                        "UPDATE permguard_audit_plane_quarantine SET reason = $5 WHERE \
                         plane_id = $1 AND host_id = $2 AND arrived_at = $3 AND digest = $4",
                        &[
                            &self.plane(),
                            &entry.host_id.as_bytes().as_slice(),
                            &row.get::<_, i64>(0),
                            &row.get::<_, String>(1),
                            &json(&reason).map_err(unread)?,
                        ],
                    )?;
                }
                return Ok(true);
            }
            let row = unit.query_one(
                "SELECT COALESCE(SUM(size) FILTER (WHERE host_id = $2), 0)::bigint, \
                 COALESCE(SUM(size), 0)::bigint FROM permguard_audit_plane_quarantine \
                 WHERE plane_id = $1 AND bytes IS NOT NULL",
                &[&self.plane(), &entry.host_id.as_bytes().as_slice()],
            )?;
            let (host, total): (i64, i64) = (row.get(0), row.get(1));
            if host.saturating_add(size) > host_quota || total.saturating_add(size) > total_quota {
                return Ok(false);
            }
            unit.execute(
                "INSERT INTO permguard_audit_plane_quarantine (plane_id, host_id, arrived_at, \
                 digest, size, reason, bytes) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT DO NOTHING",
                &[
                    &self.plane(),
                    &entry.host_id.as_bytes().as_slice(),
                    &arrived,
                    &entry.digest,
                    &size,
                    &reason,
                    &entry.bytes,
                ],
            )?;
            Ok::<_, Failure<Halt>>(true)
        })?;
        answer.map_err(|halt| match halt {
            Halt::Unread(error) => error,
            _ => StoreError::Unavailable("the quarantine refused".to_owned()),
        })
    }

    fn quarantine_usage(&self, host_id: &HostId) -> Result<(u64, u64), StoreError> {
        let row = self.read(|unit| {
            Ok(unit.query_one(
                "SELECT COALESCE(SUM(size) FILTER (WHERE host_id = $2), 0)::bigint, \
                 COALESCE(SUM(size), 0)::bigint FROM permguard_audit_plane_quarantine \
                 WHERE plane_id = $1 AND bytes IS NOT NULL",
                &[&self.plane(), &host_id.as_bytes().as_slice()],
            )?)
        })?;
        Ok((unsigned(row.get(0)), unsigned(row.get(1))))
    }

    fn quarantined(&self, host_id: &HostId) -> Result<Vec<Quarantined>, StoreError> {
        let rows = self.read(|unit| {
            Ok(unit.query(
                "SELECT arrived_at, digest, size, reason FROM permguard_audit_plane_quarantine \
                 WHERE plane_id = $1 AND host_id = $2 ORDER BY arrived_at, digest",
                &[&self.plane(), &host_id.as_bytes().as_slice()],
            )?)
        })?;
        rows.iter()
            .map(|row| {
                Ok(Quarantined {
                    host_id: *host_id,
                    arrived_at: unsigned(row.get(0)),
                    digest: row.get(1),
                    size: unsigned(row.get(2)),
                    reason: from_json(&row.get::<_, String>(3))?,
                    bytes: None,
                })
            })
            .collect()
    }

    fn expire_quarantine(
        &self,
        before: u64,
        held: &dyn Fn(&HostId, &str) -> bool,
    ) -> Result<u64, StoreError> {
        let before = signed(before)?;
        Ok(self.database.write(|unit| {
            let due = unit.query(
                "SELECT host_id, arrived_at, digest FROM permguard_audit_plane_quarantine WHERE \
                 plane_id = $1 AND arrived_at < $2 AND bytes IS NOT NULL",
                &[&self.plane(), &before],
            )?;
            let mut expired = 0;
            for row in &due {
                let (host_id, arrived_at, digest): (Vec<u8>, i64, String) =
                    (row.get(0), row.get(1), row.get(2));
                // A row's Host id is 16 bytes by the table's check; one that were not is kept.
                if HostId::from_slice(&host_id).is_none_or(|host| held(&host, &digest)) {
                    continue;
                }
                expired += unit.execute(
                    "UPDATE permguard_audit_plane_quarantine SET bytes = NULL WHERE plane_id = $1 \
                     AND host_id = $2 AND arrived_at = $3 AND digest = $4",
                    &[&self.plane(), &host_id, &arrived_at, &digest],
                )?;
            }
            Ok(expired)
        })?)
    }

    fn contact(&self, host_id: &HostId, at: u64) -> Result<(), StoreError> {
        let at = signed(at)?;
        self.database.write(|unit| {
            unit.execute(
                "INSERT INTO permguard_audit_plane_contacts (plane_id, host_id, last_contact) \
                 VALUES ($1, $2, $3) ON CONFLICT (plane_id, host_id) DO UPDATE SET \
                 last_contact = GREATEST(permguard_audit_plane_contacts.last_contact, $3)",
                &[&self.plane(), &host_id.as_bytes().as_slice(), &at],
            )
            .map(|_| ())
        })?;
        Ok(())
    }

    fn contacts(
        &self,
        after: Option<&HostId>,
        limit: usize,
    ) -> Result<Vec<(HostId, u64)>, StoreError> {
        let after = after.map_or_else(Vec::new, |id| id.as_bytes().to_vec());
        let limit = signed(limit.min(i64::MAX as usize) as u64)?;
        let rows = self.read(|unit| {
            Ok(unit.query(
                "SELECT host_id, last_contact FROM permguard_audit_plane_contacts WHERE \
                 plane_id = $1 AND host_id > $2 ORDER BY host_id LIMIT $3",
                &[&self.plane(), &after, &limit],
            )?)
        })?;
        rows.iter()
            .map(|row| Ok((host_of(&row.get::<_, Vec<u8>>(0))?, unsigned(row.get(1)))))
            .collect()
    }

    fn contact_of(&self, host_id: &HostId) -> Result<Option<u64>, StoreError> {
        let row = self.read(|unit| {
            Ok(unit.query_opt(
                "SELECT last_contact FROM permguard_audit_plane_contacts WHERE plane_id = $1 AND \
                 host_id = $2",
                &[&self.plane(), &host_id.as_bytes().as_slice()],
            )?)
        })?;
        Ok(row.map(|row| unsigned(row.get(0))))
    }

    fn registered(
        &self,
        host_id: &HostId,
        plane_id: Option<&[u8; 16]>,
    ) -> Result<Option<Registered>, StoreError> {
        let space = plane_id.copied().unwrap_or(NO_SPACE);
        let row =
            self.read(|unit| {
                Ok(unit.query_opt(
                "SELECT registered FROM permguard_audit_plane_registrations WHERE plane_id = $1 \
                 AND host_id = $2 AND space = $3",
                &[&self.plane(), &host_id.as_bytes().as_slice(), &space.as_slice()],
            )?)
            })?;
        row.map(|row| from_json(&row.get::<_, String>(0)))
            .transpose()
    }

    fn registered_plane(&self, plane_id: &[u8; 16]) -> Result<Option<Registered>, StoreError> {
        let row = self.read(|unit| {
            Ok(unit.query_opt(
                "SELECT registered FROM permguard_audit_plane_registrations WHERE plane_id = $1 \
                 AND space = $2 LIMIT 1",
                &[&self.plane(), &plane_id.as_slice()],
            )?)
        })?;
        row.map(|row| from_json(&row.get::<_, String>(0)))
            .transpose()
    }

    fn register(
        &self,
        registered: &Registered,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError> {
        let space = registered.plane_id.unwrap_or(NO_SPACE);
        let text = json(registered)?;
        let answer = self.database.transaction(|unit| {
            commit().map_err(|refusal| Failure::Refused(Halt::Refused(refusal)))?;
            unit.execute(
                "INSERT INTO permguard_audit_plane_registrations (plane_id, host_id, space, \
                 registered) VALUES ($1, $2, $3, $4) ON CONFLICT (plane_id, host_id, space) DO \
                 UPDATE SET registered = $4",
                &[
                    &self.plane(),
                    &registered.host_id.as_bytes().as_slice(),
                    &space.as_slice(),
                    &text,
                ],
            )?;
            Ok(())
        })?;
        match answer {
            Ok(()) => Ok(Ok(())),
            Err(Halt::Refused(refusal)) => Ok(Err(refusal)),
            Err(Halt::Moved) => Err(StoreError::Moved),
            Err(Halt::Unread(error)) => Err(error),
        }
    }

    fn open_session(&self, session: &Session, now: u64) -> Result<(), StoreError> {
        // A token's `exp` past the column's range stands as long as the column can say, as it
        // stands on a volume: no session is refused for the size of its token's `exp` (SEC-042).
        let expires_at = i64::try_from(session.expires_at).unwrap_or(i64::MAX);
        // A token stands until `exp` and the tolerance every Plane gives it: a session is
        // forgotten only past both.
        let expired_by =
            signed(now.saturating_sub(permguard_host::authz::access_tokens::CLOCK_SKEW))?;
        self.database.write(|unit| {
            unit.execute(
                "DELETE FROM permguard_audit_plane_sessions WHERE plane_id = $1 AND host_id = $2 \
                 AND space = $3 AND boot_id <> $4 AND expires_at <= $5",
                &[
                    &self.plane(),
                    &session.host_id.as_bytes().as_slice(),
                    &session.space.as_slice(),
                    &session.boot_id.as_slice(),
                    &expired_by,
                ],
            )?;
            unit.execute(
                "INSERT INTO permguard_audit_plane_sessions (plane_id, host_id, space, boot_id, \
                 expires_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (plane_id, host_id, space, \
                 boot_id) DO UPDATE SET expires_at = \
                 GREATEST(permguard_audit_plane_sessions.expires_at, $5)",
                &[
                    &self.plane(),
                    &session.host_id.as_bytes().as_slice(),
                    &session.space.as_slice(),
                    &session.boot_id.as_slice(),
                    &expires_at,
                ],
            )
            .map(|_| ())
        })?;
        Ok(())
    }

    fn session(&self, space: &[u8; 16], boot_id: &[u8; 16]) -> Result<Option<u64>, StoreError> {
        let row = self.read(|unit| {
            Ok(unit.query_one(
                "SELECT MAX(expires_at) FROM permguard_audit_plane_sessions WHERE plane_id = $1 \
                 AND space = $2 AND boot_id = $3",
                &[&self.plane(), &space.as_slice(), &boot_id.as_slice()],
            )?)
        })?;
        Ok(row.get::<_, Option<i64>>(0).map(unsigned))
    }

    fn close_sessions(&self, host_id: &HostId, boot_id: &[u8; 16]) -> Result<usize, StoreError> {
        let ended =
            self.database.write(|unit| {
                unit.execute(
                "DELETE FROM permguard_audit_plane_sessions WHERE plane_id = $1 AND host_id = $2 \
                 AND boot_id = $3",
                &[&self.plane(), &host_id.as_bytes().as_slice(), &boot_id.as_slice()],
            )
            })?;
        Ok(usize::try_from(ended).unwrap_or(usize::MAX))
    }

    fn heard(
        &self,
        stated: &Stated,
        commit: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Result<(), Refusal>, StoreError> {
        let answer = self.database.transaction(|unit| {
            commit().map_err(|refusal| Failure::Refused(Halt::Refused(refusal)))?;
            let before = unit
                .query_opt(
                    "SELECT stated FROM permguard_audit_plane_stated WHERE plane_id = $1 AND \
                     host_id = $2 FOR UPDATE",
                    &[&self.plane(), &stated.host_id.as_bytes().as_slice()],
                )?
                .map(|row| from_json(&row.get::<_, String>(0)))
                .transpose()
                .map_err(|error| Failure::Refused(Halt::Unread(error)))?;
            let text = json(&stated.clone().after(before))
                .map_err(|error| Failure::Refused(Halt::Unread(error)))?;
            unit.execute(
                "INSERT INTO permguard_audit_plane_stated (plane_id, host_id, stated) VALUES ($1, \
                 $2, $3) ON CONFLICT (plane_id, host_id) DO UPDATE SET stated = $3",
                &[&self.plane(), &stated.host_id.as_bytes().as_slice(), &text],
            )?;
            Ok(())
        })?;
        match answer {
            Ok(()) => Ok(Ok(())),
            Err(Halt::Refused(refusal)) => Ok(Err(refusal)),
            Err(Halt::Moved) => Err(StoreError::Moved),
            Err(Halt::Unread(error)) => Err(error),
        }
    }

    fn stated(&self, host_id: &HostId) -> Result<Option<Stated>, StoreError> {
        let row = self.read(|unit| {
            Ok(unit.query_opt(
                "SELECT stated FROM permguard_audit_plane_stated WHERE plane_id = $1 AND \
                 host_id = $2",
                &[&self.plane(), &host_id.as_bytes().as_slice()],
            )?)
        })?;
        row.map(|row| from_json(&row.get::<_, String>(0)))
            .transpose()
    }
}
