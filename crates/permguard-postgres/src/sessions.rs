// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The open task sessions of every instance (iteration 03, WP-28.4): a row a session, so a member
//! connected to one instance and another incarnation of it arriving at another meet in the clone
//! alarm, and a task's signed concurrency counts the sessions of every instance.
//!
//! The rows of one membership are changed under a scope of their own, at `READ COMMITTED`: an
//! open reads the sessions the ones before it committed, and of two incarnations that open
//! together one is opened and the other meets it. A row closes with its session.
//!
//! An instance holds a scope named by its boot id for as long as it runs, its presence, which the
//! database lets go when the instance's connection ends, a process killed included. A row whose
//! instance no longer holds its presence is the session of an instance that is gone: it meets no
//! incarnation, counts against no concurrency and is not listed, and the next open of its
//! membership removes it, as it removes a row past its lease (BUG-0405, BUG-0406).

use std::sync::{Arc, Mutex, PoisonError};

use permguard_host::membership::task::{Live, SessionStore, Unopened};
use permguard_host::spaces::PlaneId;

use crate::database::{Database, DbError, Failure, Hold, Unit};

/// The presence an instance holds, and the boot id it is held for.
type Presence = Arc<Mutex<Option<([u8; 16], Hold)>>>;

/// The scope an instance holds while it runs, its boot id in hex after it.
const PRESENCE: &str = "task-sessions/instance/";

/// Whether the instance of a row, `coordinator_boot_id`, still holds its presence, `$3` naming
/// the presence's key up to the boot id, as `Database::scope_key` makes it.
const PRESENT: &str = "EXISTS (SELECT 1 FROM pg_locks l
     WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
       AND ((l.classid::bigint << 32) | l.objid::bigint)
           = hashtextextended($3 || encode(coordinator_boot_id, 'hex'), 0))";

fn number(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn boot(bytes: &[u8]) -> [u8; 16] {
    <[u8; 16]>::try_from(bytes).unwrap_or([0; 16])
}

/// The open sessions of one coordinating space, kept in one database: every row names the space.
#[derive(Debug, Clone)]
pub struct PostgresSessions {
    database: Database,
    /// The coordinating space whose sessions these are.
    plane_id: PlaneId,
    /// This instance's presence: the boot id it is held for, and the scope held.
    presence: Presence,
}

impl PostgresSessions {
    /// The sessions of the coordinating space `plane_id` kept in `database`, whose schema is this
    /// build's.
    pub fn new(database: Database, plane_id: PlaneId) -> Self {
        Self {
            database,
            plane_id,
            presence: Arc::new(Mutex::new(None)),
        }
    }

    fn space(&self) -> &[u8] {
        self.plane_id.as_bytes().as_slice()
    }

    /// Holds the presence of the instance whose boot id is `boot`, taken again when the
    /// connection that held it was lost.
    fn present(&self, boot: &[u8; 16]) -> Result<(), DbError> {
        let mut presence = self.presence.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((held, hold)) = presence.as_ref()
            && held == boot
            && hold.held()
        {
            return Ok(());
        }
        // A presence lost or another boot's is let go before the one held now is taken. One
        // held elsewhere is another store's of this same instance, a boot id being one boot's.
        *presence = None;
        let scope = format!("{PRESENCE}{}", permguard_core::encoding::hex(boot));
        *presence = self
            .database
            .try_hold(&scope, std::time::Duration::ZERO)?
            .map(|hold| (*boot, hold));
        Ok(())
    }

    /// The key of a presence up to the boot id, as the database holds it.
    fn presences(&self) -> String {
        self.database.scope_key(PRESENCE)
    }

    fn scope(&self, membership_id: &[u8; 16]) -> String {
        let hex: String = membership_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("task-sessions/{}/{hex}", self.plane_id)
    }
}

/// The sessions of `membership_id` of the space `space` open at `now` on instances that still
/// run.
fn held(
    unit: &Unit,
    space: &[u8],
    membership_id: &[u8; 16],
    now: u64,
    presences: &str,
) -> Result<Vec<Live>, crate::SqlError> {
    Ok(unit
        .query(
            &format!(
                "SELECT task_id, epoch, member_plane_id, member_boot_id, coordinator_boot_id,
                        opened_at, expires_at
                 FROM permguard_task_sessions
                 WHERE plane_id = $4 AND membership = $1 AND expires_at > $2 AND {PRESENT}"
            ),
            &[&membership_id.as_slice(), &number(now), &presences, &space],
        )?
        .into_iter()
        .map(|row| Live {
            task_id: row.get(0),
            epoch: u64::try_from(row.get::<_, i64>(1)).unwrap_or(0),
            member_plane_id: boot(&row.get::<_, Vec<u8>>(2)),
            member_boot_id: boot(&row.get::<_, Vec<u8>>(3)),
            coordinator_boot_id: boot(&row.get::<_, Vec<u8>>(4)),
            opened_at: u64::try_from(row.get::<_, i64>(5)).unwrap_or(0),
            expires_at: u64::try_from(row.get::<_, i64>(6)).unwrap_or(0),
        })
        .collect())
}

impl SessionStore for PostgresSessions {
    fn open(
        &self,
        membership_id: &[u8; 16],
        live: &Live,
        now: u64,
        max_concurrency: u64,
    ) -> Result<String, Unopened> {
        self.present(&live.coordinator_boot_id)
            .map_err(|error| Unopened::Unavailable(error.to_string()))?;
        let presences = self.presences();
        let space = self.space();
        self.database
            .under_scope(&self.scope(membership_id), |unit| {
                unit.execute(
                    &format!(
                        "DELETE FROM permguard_task_sessions
                         WHERE plane_id = $4 AND membership = $1
                           AND (expires_at <= $2 OR NOT {PRESENT})"
                    ),
                    &[&membership_id.as_slice(), &number(now), &presences, &space],
                )?;
                let open = held(unit, space, membership_id, now, &presences)?;
                if let Some(other) = open
                    .iter()
                    .find(|other| other.member_boot_id != live.member_boot_id)
                {
                    return Err(Failure::Refused(Unopened::Clone(other.clone())));
                }
                let running = open
                    .iter()
                    .filter(|other| other.task_id == live.task_id)
                    .count();
                if u64::try_from(running).unwrap_or(u64::MAX) >= max_concurrency {
                    return Err(Failure::Refused(Unopened::Busy));
                }
                let key: String = unit
                    .query_one(
                        "INSERT INTO permguard_task_sessions
                             (plane_id, membership, session, task_id, epoch, member_boot_id,
                              coordinator_boot_id, opened_at, expires_at, member_plane_id)
                         VALUES ($8, $1, gen_random_uuid()::text, $2, $3, $4, $5, $6, $7, $9)
                         RETURNING session",
                        &[
                            &membership_id.as_slice(),
                            &live.task_id,
                            &number(live.epoch),
                            &live.member_boot_id.as_slice(),
                            &live.coordinator_boot_id.as_slice(),
                            &number(live.opened_at),
                            &number(live.expires_at),
                            &space,
                            &live.member_plane_id.as_slice(),
                        ],
                    )?
                    .get(0);
                Ok(key)
            })
            .map_err(|error| Unopened::Unavailable(error.to_string()))?
    }

    fn close(&self, membership_id: &[u8; 16], key: &str) {
        // A row that could not be removed goes past its lease, and the next open removes it.
        let space = self.space();
        let _ = self.database.write(|unit| {
            unit.execute(
                "DELETE FROM permguard_task_sessions
                 WHERE plane_id = $3 AND membership = $1 AND session = $2",
                &[&membership_id.as_slice(), &key, &space],
            )
            .map(|_| ())
        });
    }

    fn set_epoch(&self, membership_id: &[u8; 16], key: &str, epoch: u64) {
        let space = self.space();
        let _ = self.database.write(|unit| {
            unit.execute(
                "UPDATE permguard_task_sessions SET epoch = $3
                 WHERE plane_id = $4 AND membership = $1 AND session = $2",
                &[&membership_id.as_slice(), &key, &number(epoch), &space],
            )
            .map(|_| ())
        });
    }

    fn of(&self, membership_id: &[u8; 16], now: u64) -> Vec<Live> {
        self.database
            .write(|unit| held(unit, self.space(), membership_id, now, &self.presences()))
            .unwrap_or_default()
    }

    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16], now: u64) -> bool {
        let space = self.space();
        let presences = self.presences();
        self.database
            .write(|unit| {
                unit.query_one(
                    &format!(
                        "SELECT EXISTS (SELECT 1 FROM permguard_task_sessions
                         WHERE plane_id = $4 AND member_plane_id = $1 AND member_boot_id = $5
                           AND expires_at > $2 AND {PRESENT})"
                    ),
                    &[
                        &plane_id.as_slice(),
                        &number(now),
                        &presences,
                        &space,
                        &boot_id.as_slice(),
                    ],
                )
                .map(|row| row.get::<_, bool>(0))
            })
            // A store that cannot say is a session that may be live: no other boot replaces it.
            .unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::testing::{Cases, server};

    /// The coordinating space the sessions of a test are of.
    const SPACE: PlaneId = PlaneId::from_bytes([0x51; 16]);
    /// The member's space its sessions name.
    const MEMBER: [u8; 16] = [0x24; 16];

    fn live(task: &str, boot: u8) -> Live {
        Live {
            task_id: task.to_owned(),
            epoch: 1,
            member_plane_id: MEMBER,
            member_boot_id: [boot; 16],
            coordinator_boot_id: [9; 16],
            opened_at: 100,
            expires_at: 200,
        }
    }

    /// Two instances over one database: a session one opens is seen by the other, another
    /// incarnation of its member meets it on either, a task's concurrency counts both, and a
    /// session closed, or past its lease, is gone for both.
    #[test]
    fn the_open_sessions_are_every_instances_on_postgresql() {
        let Some(server) = server("the_open_sessions_are_every_instances_on_postgresql") else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        let (one, other) = (
            PostgresSessions::new(database.clone(), SPACE),
            PostgresSessions::new(database.clone(), SPACE),
        );
        let membership = [1_u8; 16];
        let first = one
            .open(&membership, &live("decisions", 1), 100, 2)
            .expect("opened");
        assert_eq!(other.of(&membership, 100), vec![live("decisions", 1)]);
        // The member space's boot is live at both instances, another boot of it at neither, and
        // past the lease neither is (SEC-007: what the coordinating space's registrations read).
        assert!(other.live(&MEMBER, &[1; 16], 100));
        assert!(!other.live(&MEMBER, &[2; 16], 100));
        assert!(!one.live(&[0x25; 16], &[1; 16], 100));
        assert!(!one.live(&MEMBER, &[1; 16], 200));
        // Another incarnation, at the other instance: the clone alarm's case.
        assert_eq!(
            other.open(&membership, &live("decisions", 2), 100, 2),
            Err(Unopened::Clone(live("decisions", 1)))
        );
        // The same incarnation: a second session, then the task's concurrency.
        let second = other
            .open(&membership, &live("decisions", 1), 100, 2)
            .expect("opened");
        assert_eq!(
            one.open(&membership, &live("decisions", 1), 100, 2),
            Err(Unopened::Busy)
        );
        other.set_epoch(&membership, &second, 2);
        assert!(
            one.of(&membership, 100)
                .iter()
                .any(|session| session.epoch == 2)
        );
        one.close(&membership, &first);
        other.close(&membership, &second);
        assert!(one.of(&membership, 100).is_empty());
        // A session a stopped instance left goes past its lease.
        one.open(&membership, &live("decisions", 1), 100, 2)
            .expect("opened");
        assert!(other.of(&membership, 200).is_empty());
        other
            .open(&membership, &live("decisions", 2), 200, 2)
            .expect("the incarnation before is gone past its lease");
    }

    /// `req1-iam-community.md` Instances, Host Space Capabilities (Membership sides): two
    /// coordinating spaces of one Host keep their task sessions apart on `postgresql-s3`, so a
    /// membership's sessions at one never meet, count against or list at the other's.
    #[test]
    fn sec_018_each_space_keeps_its_own_task_sessions_on_postgresql() {
        let Some(server) = server("sec_018_each_space_keeps_its_own_task_sessions_on_postgresql")
        else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        let billing = PostgresSessions::new(database.clone(), SPACE);
        let payments = PostgresSessions::new(database.clone(), PlaneId::from_bytes([0x52; 16]));
        let membership = [1_u8; 16];
        let opened = billing
            .open(&membership, &live("decisions", 1), 100, 1)
            .expect("opened");
        assert_eq!(billing.of(&membership, 100), vec![live("decisions", 1)]);
        assert!(payments.of(&membership, 100).is_empty());
        // Another incarnation of the same membership id at the other space meets nothing there,
        // and the task's concurrency there counts none of this space's sessions.
        payments
            .open(&membership, &live("decisions", 2), 100, 1)
            .expect("the other space holds no session of it");
        billing.close(&membership, &opened);
        assert!(billing.of(&membership, 100).is_empty());
        assert_eq!(payments.of(&membership, 100), vec![live("decisions", 2)]);
    }

    /// BUG-0405, BUG-0406: the sessions of an instance that is gone, its connections closed as a
    /// process killed has them closed, meet no incarnation, count against no concurrency and are
    /// not listed; those of an instance that runs still do, on every instance.
    #[test]
    fn the_sessions_of_an_instance_that_is_gone_hold_nothing_on_postgresql() {
        let Some(server) =
            server("the_sessions_of_an_instance_that_is_gone_hold_nothing_on_postgresql")
        else {
            return;
        };
        let scratch = crate::testing::scratch(&server);
        let instance = || {
            Database::connect(crate::testing::config(
                &server,
                Some(scratch.schema.clone()),
                2,
            ))
            .expect("an instance connects")
        };
        let on = |coordinator: u8, member: u8| Live {
            coordinator_boot_id: [coordinator; 16],
            ..live("decisions", member)
        };
        let membership = [1_u8; 16];
        let (gone, running) = (
            PostgresSessions::new(instance(), SPACE),
            PostgresSessions::new(instance(), SPACE),
        );
        gone.open(&membership, &on(7, 1), 100, 1).expect("opened");
        // While its instance runs, the session meets another incarnation, counts against the
        // task's concurrency, and is listed, on the other instance.
        assert_eq!(
            running.open(&membership, &on(8, 2), 100, 1),
            Err(Unopened::Clone(on(7, 1)))
        );
        assert_eq!(
            running.open(&membership, &on(8, 1), 100, 1),
            Err(Unopened::Busy)
        );
        assert_eq!(running.of(&membership, 100), vec![on(7, 1)]);

        drop(gone);
        assert!(running.of(&membership, 100).is_empty());
        // The member restarted: its new incarnation opens on the instance that runs, within the
        // task's concurrency of one.
        let opened = running
            .open(&membership, &on(8, 2), 100, 1)
            .expect("the incarnation on the instance gone is gone with it");
        assert_eq!(
            running.open(&membership, &on(8, 2), 100, 1),
            Err(Unopened::Busy)
        );
        running.close(&membership, &opened);
    }
}
