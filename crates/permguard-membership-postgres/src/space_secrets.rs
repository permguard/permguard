// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`SpaceSecrets`]: one space's secrets, by tenant, each sealed
//! (iteration 03, WP-27.5; `req1-iam-community.md` Files on the volume, Secrets; Tenants on the
//! volume, Every backend).
//!
//! | Table                       | Key                                                                | Holds                     |
//! | --------------------------- | ------------------------------------------------------------------ | ------------------------- |
//! | `permguard_zone_roots`      | `plane_id`, `tenant`, `version`                                    | a tenant's zone root      |
//! | `permguard_delivered_keys`  | `plane_id`, `tenant`, `authority`, `zone`, `purpose`, `scope`, `version` | a delivered zone key |
//!
//! A secret is a row sealed by the key-encryption key of the `file` custody, held outside the
//! database, bound to this Host and to the secret's space, tenant and coordinates, so a row copied
//! under another space, tenant or coordinates, or edited, does not open. A secret sealed under the
//! key-encryption key a rotation left behind is opened and sealed again under the current one.
//! Every query names the space and the tenant: one tenant's read never reads another's rows.

use std::sync::Arc;

use zeroize::Zeroizing;

use permguard_core::identifier::{HostId, Tenant, Uuid, ZoneId};
use permguard_host::secrets::sealed::{Sealed, Sealer};
use permguard_host::secrets::{KeyVersion, SecretsError, SpaceSecrets, ZonePurpose, ZoneTuple};
use permguard_host_core::ids::PlaneId;
use permguard_objects::crypto::kdf::KEY_LEN;

use permguard_postgres::database::{Database, Failure, Unit};

/// What the seal of a zone root names it for.
const ROOT: &str = permguard_core::domains::kdf::ZONE_ROOT;
/// What the seal of a delivered key names it for.
const DELIVERED: &str = permguard_core::domains::kdf::ZONE_USE;

/// The secrets of one space of the Host of one database.
#[derive(Debug, Clone)]
pub struct PostgresSpaceSecrets {
    database: Database,
    sealer: Arc<Sealer>,
    plane_id: PlaneId,
}

fn storage(error: impl std::fmt::Display) -> SecretsError {
    SecretsError::Storage(error.to_string())
}

type Step<T> = Result<T, Failure<SecretsError>>;

fn version(value: u64) -> Step<i64> {
    i64::try_from(value).map_err(|_| Failure::Refused(storage("a version past its range")))
}

/// The seal a row holds.
fn sealed(row: &permguard_postgres::Row) -> Step<Sealed> {
    Ok(Sealed {
        kek_ref: row.get(0),
        kek_version: u64::try_from(row.get::<_, i64>(1))
            .map_err(|_| Failure::Refused(storage("a key-encryption key version held is none")))?,
        wrap_algorithm: row.get(2),
        wrapped: row.get(3),
    })
}

impl PostgresSpaceSecrets {
    /// The secrets of the space `plane_id` kept in `database`, whose schema is this build's,
    /// sealed by `sealer`.
    pub fn new(database: Database, sealer: Arc<Sealer>, plane_id: PlaneId) -> Self {
        Self {
            database,
            sealer,
            plane_id,
        }
    }

    fn plane(&self) -> &[u8] {
        self.plane_id.as_bytes().as_slice()
    }

    /// The name a zone root's seal binds it to: its space, its tenant and its version.
    fn root_name(&self, tenant: Tenant, version: KeyVersion) -> String {
        format!("{}/{tenant}/{version}", self.plane_id)
    }

    /// The name a delivered key's seal binds it to: its space, its tenant and its coordinates.
    fn key_name(&self, tuple: &ZoneTuple) -> String {
        let hex = permguard_core::encoding::hex;
        format!(
            "{}/{}/{}/{}/{}/{}/v{}",
            self.plane_id,
            tuple.tenant,
            tuple.authority.hex(),
            hex(tuple.zone.as_bytes()),
            tuple.purpose.as_str(),
            hex(tuple.scope.as_bytes()),
            tuple.version.get()
        )
    }

    /// Opens the secret `row` seals as `purpose` names `name`, sealing it again in `unit` through
    /// `again` when its key-encryption key is the one a rotation left behind.
    fn open(
        &self,
        row: &permguard_postgres::Row,
        purpose: &str,
        name: &str,
        again: impl FnOnce(&[u8; KEY_LEN]) -> Step<u64>,
    ) -> Step<Zeroizing<[u8; KEY_LEN]>> {
        let opened = self
            .sealer
            .open(purpose, name, &sealed(row)?)
            .map_err(|error| Failure::Refused(storage(error)))?;
        if opened.stale {
            again(&opened.secret)?;
        }
        Ok(opened.secret)
    }

    fn seal(&self, purpose: &str, name: &str, secret: &[u8; KEY_LEN]) -> Step<Sealed> {
        self.sealer
            .seal(purpose, name, secret)
            .map_err(|error| Failure::Refused(storage(error)))
    }

    /// The zone root held for `tenant` at `at`, opened.
    fn held_root(
        &self,
        unit: &Unit,
        tenant: Tenant,
        at: KeyVersion,
    ) -> Step<Option<Zeroizing<[u8; KEY_LEN]>>> {
        let Some(row) = unit.query_opt(
            "SELECT kek_ref, kek_version, wrap_algorithm, wrapped FROM permguard_zone_roots
             WHERE plane_id = $1 AND tenant = $2 AND version = $3",
            &[&self.plane(), &tenant.to_string(), &version(at.get())?],
        )?
        else {
            return Ok(None);
        };
        let name = self.root_name(tenant, at);
        self.open(&row, ROOT, &name, |root| {
            self.write_root(unit, tenant, at, root, true)
        })
        .map(Some)
    }

    /// Seals `root` and writes it for `tenant` at `at`: in place of the row held when `replace`,
    /// only where none is held otherwise.
    fn write_root(
        &self,
        unit: &Unit,
        tenant: Tenant,
        at: KeyVersion,
        root: &[u8; KEY_LEN],
        replace: bool,
    ) -> Step<u64> {
        let sealed = self.seal(ROOT, &self.root_name(tenant, at), root)?;
        let conflict = if replace {
            "DO UPDATE SET kek_ref = EXCLUDED.kek_ref, kek_version = EXCLUDED.kek_version,
                 wrap_algorithm = EXCLUDED.wrap_algorithm, wrapped = EXCLUDED.wrapped"
        } else {
            "DO NOTHING"
        };
        Ok(unit.execute(
            &format!(
                "INSERT INTO permguard_zone_roots
                     (plane_id, tenant, version, kek_ref, kek_version, wrap_algorithm, wrapped)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (plane_id, tenant, version) {conflict}"
            ),
            &[
                &self.plane(),
                &tenant.to_string(),
                &version(at.get())?,
                &sealed.kek_ref,
                &version(sealed.kek_version)?,
                &sealed.wrap_algorithm,
                &sealed.wrapped,
            ],
        )?)
    }

    /// The key held under `tuple`, opened.
    fn held_key(&self, unit: &Unit, tuple: &ZoneTuple) -> Step<Option<Zeroizing<[u8; KEY_LEN]>>> {
        let Some(row) = unit.query_opt(
            "SELECT kek_ref, kek_version, wrap_algorithm, wrapped FROM permguard_delivered_keys
             WHERE plane_id = $1 AND tenant = $2 AND authority = $3 AND zone = $4
               AND purpose = $5 AND scope = $6 AND version = $7",
            &[
                &self.plane(),
                &tuple.tenant.to_string(),
                &tuple.authority.as_bytes().as_slice(),
                &tuple.zone.as_bytes().as_slice(),
                &tuple.purpose.as_str(),
                &tuple.scope.as_bytes().as_slice(),
                &version(tuple.version.get())?,
            ],
        )?
        else {
            return Ok(None);
        };
        let name = self.key_name(tuple);
        self.open(&row, DELIVERED, &name, |key| {
            self.write_key(unit, tuple, key, true)
        })
        .map(Some)
    }

    /// Seals `key` and writes it under `tuple`: in place of the row held when `replace`, only
    /// where none is held otherwise.
    fn write_key(
        &self,
        unit: &Unit,
        tuple: &ZoneTuple,
        key: &[u8; KEY_LEN],
        replace: bool,
    ) -> Step<u64> {
        let sealed = self.seal(DELIVERED, &self.key_name(tuple), key)?;
        let conflict = if replace {
            "DO UPDATE SET kek_ref = EXCLUDED.kek_ref, kek_version = EXCLUDED.kek_version,
                 wrap_algorithm = EXCLUDED.wrap_algorithm, wrapped = EXCLUDED.wrapped"
        } else {
            "DO NOTHING"
        };
        Ok(unit.execute(
            &format!(
                "INSERT INTO permguard_delivered_keys
                     (plane_id, tenant, authority, zone, purpose, scope, version, kek_ref,
                      kek_version, wrap_algorithm, wrapped)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (plane_id, tenant, authority, zone, purpose, scope, version)
                 {conflict}"
            ),
            &[
                &self.plane(),
                &tuple.tenant.to_string(),
                &tuple.authority.as_bytes().as_slice(),
                &tuple.zone.as_bytes().as_slice(),
                &tuple.purpose.as_str(),
                &tuple.scope.as_bytes().as_slice(),
                &version(tuple.version.get())?,
                &sealed.kek_ref,
                &version(sealed.kek_version)?,
                &sealed.wrap_algorithm,
                &sealed.wrapped,
            ],
        )?)
    }
}

impl SpaceSecrets for PostgresSpaceSecrets {
    fn root(
        &self,
        tenant: Tenant,
        at: KeyVersion,
    ) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        self.database
            .transaction(|unit| self.held_root(unit, tenant, at))
            .map_err(storage)?
    }

    fn keep_root(
        &self,
        tenant: Tenant,
        at: KeyVersion,
        root: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        self.database
            .transaction(|unit| {
                // Kept once: of the roots minted together, on any instance, the key of the table
                // keeps one, and every caller is answered that one.
                self.write_root(unit, tenant, at, root, false)?;
                self.held_root(unit, tenant, at)?
                    .ok_or_else(|| Failure::Refused(storage("a root kept vanished")))
            })
            .map_err(storage)?
    }

    fn keep(
        &self,
        tuple: &ZoneTuple,
        key: &[u8; KEY_LEN],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, SecretsError> {
        self.database
            .transaction(|unit| {
                // Kept once: of the keys that arrive together under one tuple, on any instance,
                // the key of the table keeps one, and every caller is answered that one.
                self.write_key(unit, tuple, key, false)?;
                self.held_key(unit, tuple)?
                    .ok_or_else(|| Failure::Refused(storage("a key kept vanished")))
            })
            .map_err(storage)?
    }

    fn key(&self, tuple: &ZoneTuple) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, SecretsError> {
        self.database
            .transaction(|unit| self.held_key(unit, tuple))
            .map_err(storage)?
    }

    fn delivered(
        &self,
        authority: &HostId,
        purpose: ZonePurpose,
        at: KeyVersion,
    ) -> Result<Vec<ZoneTuple>, SecretsError> {
        let rows = self
            .database
            .write(|unit| {
                unit.query(
                    "SELECT tenant, zone, scope FROM permguard_delivered_keys
                     WHERE plane_id = $1 AND authority = $2 AND purpose = $3 AND version = $4
                     ORDER BY tenant, zone, scope",
                    &[
                        &self.plane(),
                        &authority.as_bytes().as_slice(),
                        &purpose.as_str(),
                        &i64::try_from(at.get()).unwrap_or(i64::MAX),
                    ],
                )
            })
            .map_err(storage)?;
        rows.into_iter()
            .map(|row| {
                let id = |column: usize| {
                    <[u8; 16]>::try_from(row.get::<_, Vec<u8>>(column))
                        .map_err(|_| storage("an id held is not 16 bytes"))
                };
                let tenant: String = row.get(0);
                Ok(ZoneTuple {
                    tenant: Tenant::parse(&tenant)
                        .ok_or_else(|| storage(format!("`{tenant}` held is no tenant")))?,
                    authority: *authority,
                    zone: ZoneId::from_bytes(id(1)?),
                    purpose,
                    scope: Uuid::from_bytes(id(2)?),
                    version: at,
                })
            })
            .collect()
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<bool, SecretsError> {
        self.database
            .transaction(|unit| {
                let tenant = tenant.to_string();
                let roots = unit.execute(
                    "DELETE FROM permguard_zone_roots WHERE plane_id = $1 AND tenant = $2",
                    &[&self.plane(), &tenant],
                )?;
                let keys = unit.execute(
                    "DELETE FROM permguard_delivered_keys WHERE plane_id = $1 AND tenant = $2",
                    &[&self.plane(), &tenant],
                )?;
                Ok(roots + keys > 0)
            })
            .map_err(storage)?
    }

    fn remove_every_tenant(&self) -> Result<bool, SecretsError> {
        self.database
            .transaction(|unit| {
                let roots = unit.execute(
                    "DELETE FROM permguard_zone_roots WHERE plane_id = $1",
                    &[&self.plane()],
                )?;
                let keys = unit.execute(
                    "DELETE FROM permguard_delivered_keys WHERE plane_id = $1",
                    &[&self.plane()],
                )?;
                Ok(roots + keys > 0)
            })
            .map_err(storage)?
    }
}
