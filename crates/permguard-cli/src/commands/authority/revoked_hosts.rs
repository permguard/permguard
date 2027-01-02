// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The revoked Hosts carried from one Authority Plane to another (`req1-iam-community.md` Carry
//! the revoked Hosts to another Authority Plane): what an Authority Plane that starts with new
//! state needs before it gives a token.
//!
//! ```text
//! export:  ListRevocations, page after page ──▶ the revoked Hosts ──▶ a new file
//! apply:   the file, checked whole ──▶ ListRevocations ──▶ RevokeHost, each Host not listed
//!          ──▶ ListRevocations, and every Host sent is in it
//! ```
//!
//! Nothing is kept here: half way is a state of the Authority Plane, some Hosts revoked, and the
//! same command completes it.

use std::collections::BTreeSet;
use std::path::Path;

use permguard_authority_contract::revocations::{HOST, KEY, RevocationList};
use permguard_client::authority::Management;
use permguard_core::codes;
use permguard_core::identifier::{Kind, PermguardId};
use serde::{Deserialize, Serialize};

use super::{MOST_DOCUMENT, every_page, failed};
use crate::authority_out::{HostsApplied, RefusedHost};
use crate::commands::host::idempotency_key;
use crate::failure::{EXIT_USAGE, Failure};

/// The version of the file this build writes, and the one it reads.
const VERSION: u32 = 1;

/// How many times a list that changed while it was read is read again.
const READ_AGAIN: usize = 3;

/// The two calls the Hosts are carried with.
pub(super) trait Revocations {
    /// One page of the Hosts revoked and the keys denied.
    fn listed(&self, page: Option<&str>) -> Result<RevocationList, permguard_client::Failure>;
    /// Revokes the Host `identifier`.
    fn revoke(&self, identifier: &str) -> Result<(), permguard_client::Failure>;
}

impl<T: Management + ?Sized> Revocations for T {
    fn listed(&self, page: Option<&str>) -> Result<RevocationList, permguard_client::Failure> {
        self.revocations(page)
    }

    fn revoke(&self, identifier: &str) -> Result<(), permguard_client::Failure> {
        self.revoke_host(&idempotency_key(), identifier).map(|_| ())
    }
}

/// The file `export` writes and `apply` reads.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevokedHosts {
    version: u32,
    /// The trust domain and the partition of every Host in it.
    pub(super) trust_domain: String,
    pub(super) partition: String,
    /// Where the Hosts were read, and at which revision: for whoever reads the file.
    pub(super) authority_plane: PermguardId,
    pub(super) revision: u64,
    /// How many Hosts follow, so a file cut short by a copy is not read as a whole one.
    count: usize,
    pub(super) hosts: Vec<RevokedHost>,
    /// The keys denied there, which the file does not have.
    #[serde(skip)]
    pub(super) keys: KeysLeft,
}

/// A Host revoked, and when the Authority Plane that revoked it did: another records its own time.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevokedHost {
    identifier: PermguardId,
    revoked_at: String,
}

/// How many denied keys an export leaves: an Authority Plane takes a key only with the proof of
/// the registration it comes from, or from a CRL it reads itself.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub(super) struct KeysLeft {
    /// Reported by a Plane that held the registrations of a revoked Host.
    pub(super) reported: usize,
    /// Of a certificate the CRL of an Identity Source revoked.
    pub(super) crl: usize,
}

impl KeysLeft {
    /// What `export` warns of when the Authority Plane denies keys; nothing when it denies none.
    pub(super) fn warning(self) -> Option<String> {
        (self != Self::default()).then(|| {
            format!(
                "the file does not have the keys denied there: {} reported by Planes, {} denied by \
                 a CRL. See what denies them again at the other Authority Plane in `permguard \
                 authority revocations export --help`",
                self.reported, self.crl
            )
        })
    }
}

/// Reads every revocation of the Authority Plane `own`, all at one revision: a list that changes
/// while it is read is read again, and never taken in part.
pub(super) fn read<C: Revocations + ?Sized>(
    calls: &C,
    own: &PermguardId,
) -> Result<RevokedHosts, Failure> {
    for _ in 0..=READ_AGAIN {
        let mut revision = None;
        let mut changed = false;
        let listed = every_page(|page| {
            let listed = calls.listed(page)?;
            if *revision.get_or_insert(listed.revision) != listed.revision {
                changed = true;
                return Ok((Vec::new(), String::new()));
            }
            Ok((listed.revocations, listed.next_page_token))
        })?;
        if changed {
            continue;
        }
        let mut hosts = Vec::new();
        let mut keys = KeysLeft::default();
        for revocation in listed {
            match (revocation.revoked.as_str(), revocation.identifier) {
                (HOST, Some(identifier)) => hosts.push(RevokedHost {
                    identifier: PermguardId::parse(&identifier).map_err(|why| {
                        Failure::internal(format!(
                            "the Authority Plane lists a revoked Host by what is no identifier: \
                             {why}"
                        ))
                    })?,
                    revoked_at: revocation.revoked_at,
                }),
                (KEY, _) if revocation.identity_source.is_some() => keys.crl += 1,
                (KEY, _) => keys.reported += 1,
                // Left out in silence, it would be revoked there and not at the other.
                (revoked, _) => {
                    return Err(Failure::internal(format!(
                        "the Authority Plane lists a revocation this build does not know, \
                         `{revoked}`: no file is written"
                    )));
                }
            }
        }
        let read = RevokedHosts {
            version: VERSION,
            trust_domain: own.org().to_string(),
            partition: own.partition().to_string(),
            authority_plane: own.clone(),
            revision: revision.unwrap_or_default(),
            count: hosts.len(),
            hosts,
            keys,
        };
        // What `apply` would refuse is never written.
        read.check().map_err(|why| {
            Failure::internal(format!("what the Authority Plane lists is refused: {why}"))
        })?;
        return Ok(read);
    }
    Err(Failure::unavailable(
        "the revocations change while they are read: run it again",
    ))
}

impl RevokedHosts {
    /// Reads the file `path`, whole or not at all: a field or a version this build does not know,
    /// a count that is not the number of Hosts, a Host twice, what is no Host, or one of another
    /// trust domain or partition than the file's refuses it.
    pub(super) fn of_file(path: &Path) -> Result<Self, Failure> {
        /// The version alone: a file of another one is refused by it, not by a field it added.
        #[derive(Deserialize)]
        struct Versioned {
            version: u32,
        }

        let refused =
            |why: &dyn std::fmt::Display| Failure::usage(format!("{}: {why}", path.display()));
        let bytes = crate::confirm::read_named(path, "--file", "revoked Hosts", MOST_DOCUMENT)?;
        if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
            return Err(refused(&"it is UTF-16: save it as UTF-8"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| refused(&"not UTF-8"))?;
        // The mark an editor of Windows starts a UTF-8 file with, which the reader of YAML takes
        // for a document of its own.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let Versioned { version } =
            serde_norway::from_str(text).map_err(|error| refused(&error))?;
        if version != VERSION {
            return Err(refused(&format!(
                "it is of version {version}, and this build reads {VERSION}"
            )));
        }
        let file: Self = serde_norway::from_str(text).map_err(|error| refused(&error))?;
        file.check().map_err(|why| refused(&why))?;
        Ok(file)
    }

    /// Whether what the file says of itself holds.
    fn check(&self) -> Result<(), String> {
        if self.count != self.hosts.len() {
            return Err(format!(
                "it says it has {} Hosts and has {}: it is not the whole file",
                self.count,
                self.hosts.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for RevokedHost { identifier, .. } in &self.hosts {
            if identifier.kind() != Kind::Host
                || identifier.org().as_str() != self.trust_domain
                || identifier.partition().to_string() != self.partition
            {
                return Err(format!(
                    "`{identifier}` is not a Host of the trust domain `{}` and the partition `{}`",
                    self.trust_domain, self.partition
                ));
            }
            if !seen.insert(identifier) {
                return Err(format!("`{identifier}` is in it twice"));
            }
        }
        Ok(())
    }

    /// Refuses a file whose Hosts the Authority Plane `own` cannot revoke: those of another trust
    /// domain or partition. Its region is not compared, as the Authority Plane compares none.
    pub(super) fn meant_for(&self, own: &PermguardId, path: &Path) -> Result<(), Failure> {
        if own.org().as_str() == self.trust_domain && own.partition().to_string() == self.partition
        {
            return Ok(());
        }
        Err(Failure::usage(format!(
            "{} holds Hosts of the trust domain `{}` and the partition `{}`, and `{own}` is not of \
             them: nothing is revoked",
            path.display(),
            self.trust_domain,
            self.partition
        )))
    }

    /// The Hosts, in the file's order.
    pub(super) fn identifiers(&self) -> Vec<String> {
        self.hosts
            .iter()
            .map(|host| host.identifier.to_string())
            .collect()
    }
}

/// The Hosts the Authority Plane lists as revoked.
fn revoked<C: Revocations + ?Sized>(calls: &C) -> Result<BTreeSet<String>, Failure> {
    let listed = every_page(|page| {
        let listed = calls.listed(page)?;
        Ok((listed.revocations, listed.next_page_token))
    })?;
    Ok(listed
        .into_iter()
        .filter(|revocation| revocation.revoked == HOST)
        .filter_map(|revocation| revocation.identifier)
        .collect())
}

/// Revokes each of `hosts` the Authority Plane does not list, one at a time, and reads the list
/// again: what was done, and the failure the command ends with when it did not do it all. An `Err`
/// is a run that sent nothing.
///
/// | Answer to one Host                                | The Host is                    | The run               |
/// | ------------------------------------------------- | ------------------------------ | --------------------- |
/// | revoked                                           | revoked                        | goes on               |
/// | `conflict`, and the list has it                   | revoked already, by another    | goes on               |
/// | `conflict`, and the list has it not               | refused                        | goes on, ends `2`     |
/// | `invalid_argument`                                | refused                        | goes on, ends `2`     |
/// | any other: the caller's, the world's, the Plane's | named by the failure           | stops: `64`, `69`, `70` |
pub(super) fn apply<C: Revocations + ?Sized>(
    calls: &C,
    hosts: Vec<String>,
    dry_run: bool,
) -> Result<(HostsApplied, Option<Failure>), Failure> {
    let held = revoked(calls)?;
    let (already_revoked, left): (Vec<_>, Vec<_>) =
        hosts.into_iter().partition(|host| held.contains(host));
    let mut applied = HostsApplied {
        dry_run,
        already_revoked,
        ..HostsApplied::default()
    };
    if dry_run {
        applied.revoked = left;
        return Ok((applied, None));
    }

    // Answered as revoked already, which the list read at the end confirms.
    let mut conflicts = Vec::new();
    let mut left = left.into_iter();
    while let Some(host) = left.next() {
        let Err(answer) = calls.revoke(&host) else {
            applied.revoked.push(host);
            continue;
        };
        match answer.reason.as_str() {
            codes::common::CONFLICT => conflicts.push(RefusedHost::of(host, answer)),
            codes::common::INVALID_ARGUMENT => applied.refused.push(RefusedHost::of(host, answer)),
            _ => {
                applied.not_sent = left.collect();
                applied.revoked_by_another(conflicts);
                let mut stopped = failed(answer);
                stopped.message = format!("revoking {host}: {}", stopped.message);
                return Ok((applied, Some(run_again(stopped))));
            }
        }
    }

    if !applied.revoked.is_empty() || !conflicts.is_empty() {
        let held = match revoked(calls) {
            Ok(held) => held,
            Err(mut unread) => {
                applied.revoked_by_another(conflicts);
                unread.message = format!(
                    "every Host was sent, and the list that confirms them was not read: {}",
                    unread.message
                );
                return Ok((applied, Some(run_again(unread))));
            }
        };
        let (confirmed, refused) = conflicts
            .into_iter()
            .partition(|conflict: &RefusedHost| held.contains(&conflict.identifier));
        applied.revoked_by_another(confirmed);
        applied.refused.extend::<Vec<_>>(refused);
        let missing = applied
            .revoked
            .iter()
            .filter(|host| !held.contains(*host))
            .count();
        if missing > 0 {
            return Ok((
                applied,
                Some(Failure::internal(format!(
                    "the Authority Plane answered {missing} Hosts as revoked and does not list them"
                ))),
            ));
        }
    }
    let refused = (!applied.refused.is_empty()).then(|| {
        Failure::not_passed(
            format!(
                "{} Hosts of the file are refused, and are not revoked there",
                applied.refused.len()
            ),
            codes::client::REVOCATIONS_REFUSED,
        )
    });
    Ok((applied, refused))
}

/// `stopped`, saying what completes the run, unless the operator has something to correct first.
fn run_again(mut stopped: Failure) -> Failure {
    if stopped.status != EXIT_USAGE {
        stopped
            .message
            .push_str(". Run it again: it revokes only the Hosts that are left");
    }
    stopped
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use permguard_authority_contract::revocations::RevocationView;

    use super::*;

    const ROOT: &str = "permguard://acme.com/global/eu-west-1/platform";

    fn host(at: u8) -> String {
        format!("{ROOT}/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab{at}")
    }

    fn own() -> PermguardId {
        PermguardId::parse(&format!("{ROOT}/authority-plane")).expect("an identifier")
    }

    fn answer(class: &str, reason: &str) -> permguard_client::Failure {
        permguard_client::Failure {
            class: class.to_owned(),
            reason: reason.to_owned(),
            detail: format!("the answer {reason}"),
            usage: matches!(class, "validation" | "unauthenticated" | "forbidden"),
        }
    }

    fn of_host(identifier: &str) -> RevocationView {
        RevocationView {
            revoked: HOST.to_owned(),
            identifier: Some(identifier.to_owned()),
            thumbprint: None,
            identity_source: None,
            serial: None,
            revoked_at: "2026-11-03T09:12:44Z".to_owned(),
        }
    }

    /// An Authority Plane that lists what is revoked one Host a page, and answers as it is told.
    #[derive(Default)]
    struct Plane {
        revoked: RefCell<Vec<String>>,
        keys: Vec<RevocationView>,
        /// What the next calls that revoke a Host answer, in its place.
        answers: RefCell<BTreeMap<String, Vec<permguard_client::Failure>>>,
        /// The Hosts sent, in the order they were.
        sent: RefCell<Vec<String>>,
        /// How many lists, read from their first page, change before their last.
        changing: Cell<usize>,
        revision: Cell<u64>,
        lists: Cell<usize>,
        /// Answers a page it answered already, for ever.
        endless: bool,
        /// Fails the list of this number.
        unread: Option<usize>,
        /// Answers a Host as revoked and lists it not.
        forgets: bool,
    }

    impl Plane {
        fn of(revoked: &[String]) -> Self {
            Self {
                revoked: RefCell::new(revoked.to_vec()),
                revision: Cell::new(7),
                ..Self::default()
            }
        }

        fn answering(self, host: &str, answers: Vec<permguard_client::Failure>) -> Self {
            self.answers.borrow_mut().insert(host.to_owned(), answers);
            self
        }

        fn sent(&self) -> Vec<String> {
            self.sent.take()
        }
    }

    impl Revocations for Plane {
        fn listed(&self, page: Option<&str>) -> Result<RevocationList, permguard_client::Failure> {
            let at = match page {
                None => {
                    self.lists.set(self.lists.get() + 1);
                    0
                }
                Some(page) => page.parse().expect("a page of this test's"),
            };
            if self.unread == Some(self.lists.get()) {
                return Err(answer("unavailable", "unavailable"));
            }
            let every: Vec<RevocationView> = self
                .revoked
                .borrow()
                .iter()
                .map(|host| of_host(host))
                .chain(self.keys.iter().cloned())
                .collect();
            let last = at + 1 >= every.len();
            if at > 0 && last && self.changing.get() > 0 {
                self.changing.set(self.changing.get() - 1);
                self.revision.set(self.revision.get() + 1);
            }
            Ok(RevocationList {
                revision: self.revision.get(),
                revocations: every.get(at).cloned().into_iter().collect(),
                next_page_token: if self.endless {
                    "1".to_owned()
                } else if last {
                    String::new()
                } else {
                    (at + 1).to_string()
                },
            })
        }

        fn revoke(&self, identifier: &str) -> Result<(), permguard_client::Failure> {
            self.sent.borrow_mut().push(identifier.to_owned());
            if let Some(answers) = self.answers.borrow_mut().get_mut(identifier)
                && !answers.is_empty()
            {
                return Err(answers.remove(0));
            }
            if !self.forgets {
                self.revoked.borrow_mut().push(identifier.to_owned());
            }
            Ok(())
        }
    }

    fn applied(plane: &Plane, hosts: &[String]) -> (HostsApplied, Option<Failure>) {
        apply(plane, hosts.to_vec(), false)
            .unwrap_or_else(|failure| panic!("nothing applied: {}", failure.message))
    }

    /// A run that stopped says what it did not send and how it ends, by what the Authority Plane
    /// answered; the same command sends only what is left.
    #[test]
    fn iso_017_an_apply_that_stopped_is_completed_by_the_next() {
        let hosts = [host(1), host(2), host(3)];
        for (class, reason, status) in [
            ("unauthenticated", "unauthenticated", 64),
            ("forbidden", "forbidden", 64),
            ("unavailable", "unavailable", 69),
            ("unavailable", codes::host::REQUEST_IN_FLIGHT, 69),
            ("internal", "internal", 70),
            ("internal", codes::host::MUTATION_UNRECORDED, 70),
        ] {
            let plane = Plane::of(&[]).answering(&hosts[1], vec![answer(class, reason)]);
            let (stopped, failure) = applied(&plane, &hosts);
            let failure = failure.unwrap_or_else(|| panic!("{reason}: a success"));
            assert_eq!(failure.status, status, "{reason}");
            assert_eq!(failure.code, reason);
            assert!(failure.message.contains(&hosts[1]), "{}", failure.message);
            assert_eq!(
                failure.message.contains("Run it again"),
                status != 64,
                "{}",
                failure.message
            );
            assert_eq!(stopped.revoked, hosts[..1], "{reason}");
            assert_eq!(stopped.not_sent, hosts[2..], "{reason}");
            assert_eq!(plane.sent(), hosts[..2], "{reason}");

            let (done, failure) = applied(&plane, &hosts);
            assert!(failure.is_none(), "{reason}");
            assert_eq!(done.already_revoked, hosts[..1], "{reason}");
            assert_eq!(done.revoked, hosts[1..], "{reason}");
            assert_eq!(plane.sent(), hosts[1..], "{reason}: only what is left");
        }
    }

    /// A Host refused fails the command and not the others: all of them are sent, and the exit is
    /// that of a command whose subject did not pass.
    #[test]
    fn iso_017_a_refused_host_fails_the_command_and_not_the_others() {
        let hosts = [host(1), host(2), host(3)];
        let plane = Plane::of(&[]).answering(
            &hosts[1],
            vec![answer("validation", codes::common::INVALID_ARGUMENT)],
        );
        let (done, failure) = applied(&plane, &hosts);
        let failure = failure.expect("a failure");
        assert_eq!(failure.status, crate::EXIT_NOT_READY);
        assert_eq!(failure.code, codes::client::REVOCATIONS_REFUSED);
        assert_eq!(done.revoked, [hosts[0].clone(), hosts[2].clone()]);
        assert_eq!(done.refused.len(), 1);
        assert_eq!(done.refused[0].identifier, hosts[1]);
        assert_eq!(done.not_sent, Vec::<String>::new());
    }

    /// A Host another operator revoked meanwhile is counted as revoked already when the list has
    /// it, and is refused when it has not.
    #[test]
    fn iso_017_a_host_revoked_meanwhile_is_no_failure() {
        let conflict = || vec![answer("conflict", codes::common::CONFLICT)];
        for (stopped, listed) in [(false, true), (false, false), (true, true)] {
            let mut plane = Plane::of(&[]).answering(&host(1), conflict());
            if stopped {
                plane = plane.answering(&host(2), vec![answer("unavailable", "unavailable")]);
            }
            // It is in the list from the second time the list is read.
            struct Faster(Plane, bool);
            impl Revocations for Faster {
                fn listed(
                    &self,
                    page: Option<&str>,
                ) -> Result<RevocationList, permguard_client::Failure> {
                    self.0.listed(page)
                }
                fn revoke(&self, identifier: &str) -> Result<(), permguard_client::Failure> {
                    let answered = self.0.revoke(identifier);
                    if answered.is_err() && identifier == host(1) && self.1 {
                        self.0.revoked.borrow_mut().push(identifier.to_owned());
                    }
                    answered
                }
            }
            let plane = Faster(plane, listed);
            let (done, failure) = apply(&plane, vec![host(1), host(2)], false)
                .unwrap_or_else(|failure| panic!("{}", failure.message));
            let status = failure.map(|failure| failure.status);
            if listed {
                assert_eq!(done.already_revoked, [host(1)]);
                assert!(done.refused.is_empty());
                assert_eq!(status, stopped.then_some(69));
            } else {
                assert!(done.already_revoked.is_empty());
                assert_eq!(done.refused[0].identifier, host(1));
                assert_eq!(status, Some(2));
            }
        }
    }

    /// The list is read again at the end: a Host answered as revoked that it has not is a failure
    /// of the Authority Plane's, and a list that is not answered is never taken for one that is.
    #[test]
    fn iso_017_what_was_revoked_is_confirmed_by_the_list() {
        let mut plane = Plane::of(&[]);
        plane.forgets = true;
        let (done, failure) = applied(&plane, &[host(1)]);
        assert_eq!(failure.expect("a failure").status, 70);
        assert_eq!(done.revoked, [host(1)]);

        let mut plane = Plane::of(&[]);
        plane.unread = Some(2);
        let (done, failure) = applied(&plane, &[host(1)]);
        let failure = failure.expect("a failure");
        assert_eq!(failure.status, 69);
        assert!(
            failure.message.contains("was not read"),
            "{}",
            failure.message
        );
        assert_eq!(done.revoked, [host(1)]);

        // Before anything is sent, it is the whole command's failure.
        let mut plane = Plane::of(&[]);
        plane.unread = Some(1);
        let refused = apply(&plane, vec![host(1)], false).err();
        assert_eq!(refused.expect("a failure").status, 69);
        assert_eq!(plane.sent(), Vec::<String>::new());
    }

    /// A dry run sends nothing and says what it would.
    #[test]
    fn iso_017_a_dry_run_revokes_nothing() {
        let plane = Plane::of(&[host(1)]);
        let (said, failure) = apply(&plane, vec![host(1), host(2)], true)
            .unwrap_or_else(|failure| panic!("{}", failure.message));
        assert!(failure.is_none());
        assert_eq!(said.already_revoked, [host(1)]);
        assert_eq!(said.revoked, [host(2)]);
        assert_eq!(plane.sent(), Vec::<String>::new());
    }

    /// A list that changes while it is read is read again, three times at most, and a file is
    /// never written of two revisions.
    #[test]
    fn iso_017_a_list_that_changes_is_read_again() {
        for changing in 0..=READ_AGAIN {
            let plane = Plane::of(&[host(1), host(2)]);
            plane.changing.set(changing);
            let read = read(&plane, &own())
                .unwrap_or_else(|failure| panic!("{changing}: {}", failure.message));
            assert_eq!(read.revision, 7 + changing as u64, "{changing}");
            assert_eq!(read.identifiers(), [host(1), host(2)], "{changing}");
            assert_eq!(plane.lists.get(), changing + 1, "{changing}");
        }
        let plane = Plane::of(&[host(1), host(2)]);
        plane.changing.set(usize::MAX);
        let refused = read(&plane, &own()).expect_err("it never stands still");
        assert_eq!(refused.status, 69);
        assert!(
            refused.message.contains("change while"),
            "{}",
            refused.message
        );
        assert_eq!(plane.lists.get(), READ_AGAIN + 1);

        let mut plane = Plane::of(&[host(1), host(2)]);
        plane.endless = true;
        let refused = read(&plane, &own()).expect_err("it has no end");
        assert_eq!(refused.status, 69);
        assert_eq!(plane.lists.get(), 1);
    }

    /// The keys are counted by what denied them and left out; a kind of revocation this build does
    /// not know stops the export.
    #[test]
    fn iso_017_an_export_counts_the_keys_it_leaves_and_knows_every_revocation() {
        let key = |source: Option<&str>| RevocationView {
            revoked: KEY.to_owned(),
            thumbprint: Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs".to_owned()),
            identity_source: source.map(str::to_owned),
            ..of_host(&host(1))
        };
        let mut plane = Plane::of(&[host(1)]);
        plane.keys = vec![key(None), key(Some("platform/acme-ca")), key(None)];
        let read_of = read(&plane, &own()).unwrap_or_else(|failure| panic!("{}", failure.message));
        assert_eq!(read_of.identifiers(), [host(1)]);
        assert_eq!(
            read_of.keys,
            KeysLeft {
                reported: 2,
                crl: 1
            }
        );
        let warning = read_of.keys.warning().expect("a warning");
        assert!(
            warning.starts_with(
                "the file does not have the keys denied there: 2 reported by Planes, 1"
            ),
            "{warning}"
        );
        assert_eq!(KeysLeft::default().warning(), None);

        plane.keys = vec![RevocationView {
            revoked: "plane".to_owned(),
            ..of_host(&host(2))
        }];
        let refused = read(&plane, &own()).expect_err("an unknown revocation");
        assert_eq!(refused.status, 70);
        assert!(refused.message.contains("`plane`"), "{}", refused.message);
    }

    /// Writes `bytes` to a file of this test's own.
    fn written(tag: &str, bytes: &[u8]) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("permguard-revoked-{tag}-{}", std::process::id()));
        std::fs::write(&path, bytes).expect("written");
        path
    }

    /// What `export` writes is what `apply` reads, as an editor of Windows may have saved it too:
    /// with a UTF-8 mark and CRLF line ends. A list with no Host is a good file.
    #[test]
    fn iso_017_an_exported_file_is_read_back() {
        for hosts in [vec![host(1), host(2)], Vec::new()] {
            let exported = read(&Plane::of(&hosts), &own())
                .unwrap_or_else(|failure| panic!("{}", failure.message));
            let text = serde_norway::to_string(&exported).expect("YAML");
            let windows = format!("\u{feff}{}", text.replace('\n', "\r\n"));
            for text in [text, windows] {
                let path = written("good", text.as_bytes());
                let read = RevokedHosts::of_file(&path)
                    .unwrap_or_else(|failure| panic!("{text}: {}", failure.message));
                assert_eq!(read, exported, "{text}");
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// A file that is not whole, not of this version, or that names what is no Host of its trust
    /// domain and partition is refused, saying why.
    #[test]
    fn iso_017_a_file_that_is_not_whole_is_refused() {
        let exported = read(&Plane::of(&[host(1), host(2)]), &own())
            .unwrap_or_else(|failure| panic!("{}", failure.message));
        let good = serde_norway::to_string(&exported).expect("YAML");
        let cut = good
            .rsplit_once("- identifier")
            .map(|(whole, _)| whole.to_owned())
            .expect("two Hosts");
        let utf_16: Vec<u8> = "\u{feff}version: 1"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        for (text, why) in [
            (cut.into_bytes(), "it says it has 2 Hosts and has 1"),
            (
                good.replace("version: 1", "version: 2\nsigned_by: x")
                    .into_bytes(),
                "it is of version 2, and this build reads 1",
            ),
            (
                format!("{good}note: x\n").into_bytes(),
                "unknown field `note`",
            ),
            (
                good.replace(&host(2), &host(1)).into_bytes(),
                "is in it twice",
            ),
            (
                good.replace(&host(2), &host(2).replace("acme.com", "elsewhere.com"))
                    .into_bytes(),
                "is not a Host of the trust domain `acme.com`",
            ),
            (
                good.replace(&host(2), &format!("{ROOT}/data-plane/billing-dp-01"))
                    .into_bytes(),
                "is not a Host of the trust domain",
            ),
            (
                good.replace(&host(2), "the second host").into_bytes(),
                "hosts[1]: `the second host` is not an identifier",
            ),
            (utf_16, "it is UTF-16: save it as UTF-8"),
            (b"version: 1\nname: \xE0\n".to_vec(), "not UTF-8"),
            (b"\n".to_vec(), "version"),
        ] {
            let path = written("bad", &text);
            let refused = RevokedHosts::of_file(&path).expect_err(why);
            assert_eq!(refused.status, 64, "{why}");
            assert!(refused.message.contains(why), "{}", refused.message);
            let _ = std::fs::remove_file(path);
        }
    }

    /// A file is for an Authority Plane of its trust domain and partition, whatever its region.
    #[test]
    fn iso_017_a_file_is_for_its_trust_domain_and_partition() {
        let mut file =
            read(&Plane::of(&[]), &own()).unwrap_or_else(|failure| panic!("{}", failure.message));
        let meant = |file: &RevokedHosts, org: &str, region: &str| {
            let own = format!("permguard://{org}/global/{region}/platform/authority-plane");
            file.meant_for(
                &PermguardId::parse(&own).expect("an identifier"),
                Path::new("hosts.yaml"),
            )
            .map_err(|refused| refused.status)
        };
        assert_eq!(meant(&file, "acme.com", "eu-west-1"), Ok(()));
        assert_eq!(meant(&file, "acme.com", "us-east-1"), Ok(()));
        assert_eq!(meant(&file, "elsewhere.com", "eu-west-1"), Err(64));
        // `global` is the one partition today: another is a file's alone.
        file.partition = "china".to_owned();
        assert_eq!(meant(&file, "acme.com", "eu-west-1"), Err(64));
    }
}
