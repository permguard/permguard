// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a listing by id answers when a name it meets is no id: the rest, and that name.
//!
//! A store keeps what it holds under ids, so a name that is none was written by something else: a
//! copy made by hand, a rename, a damaged row. What is below it cannot be told, and it is one place
//! among many. The listing answers both, and each caller decides which it needs:
//!
//! | The caller                                                         | Calls                         |
//! | ------------------------------------------------------------------ | ----------------------------- |
//! | works on each entry, or shows them: retention, an operator's list   | [`Listed::warn_and_go_on`]    |
//! | is only right about everything: an export, a receipt, a removal     | [`Listed::whole`]             |

/// The entries a listing read, and the names it met that are no id. It never holds one silently: a
/// caller takes the entries through a method that refuses the names or says them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Listed<T> {
    held: Vec<T>,
    misnamed: Vec<String>,
}

impl<T> Default for Listed<T> {
    fn default() -> Self {
        Self {
            held: Vec::new(),
            misnamed: Vec::new(),
        }
    }
}

impl<T> From<Vec<T>> for Listed<T> {
    /// A listing that met no such name.
    fn from(held: Vec<T>) -> Self {
        Self {
            held,
            misnamed: Vec::new(),
        }
    }
}

impl<T> Listed<T> {
    /// Reads `names` below `place`, each by `id`: one it answers `None` to is misnamed, and is
    /// named by its whole path, `<place>/<name>`.
    pub fn read(
        place: &str,
        names: impl IntoIterator<Item = String>,
        id: impl Fn(&str) -> Option<T>,
    ) -> Self {
        let mut listed = Self::default();
        for name in names {
            match id(&name) {
                Some(entry) => listed.push(entry),
                None => listed.misname(format!("{place}/{name}")),
            }
        }
        listed
    }

    pub fn push(&mut self, entry: T) {
        self.held.push(entry);
    }

    /// Records a name that is no id, by its path or its key.
    pub fn misname(&mut self, path: String) {
        self.misnamed.push(path);
    }

    /// Takes the names `other` met, and answers its entries: a listing made of others keeps what
    /// each of them could not name.
    pub fn absorb<U>(&mut self, other: Listed<U>) -> Vec<U> {
        self.misnamed.extend(other.misnamed);
        other.held
    }

    /// The names that are no id, by their paths or keys.
    pub fn misnamed(&self) -> &[String] {
        &self.misnamed
    }

    /// Every entry, or a refusal naming the first name that is no id: for a caller that is wrong
    /// when one is missing.
    pub fn whole(self) -> Result<Vec<T>, String> {
        match self.misnamed.first() {
            None => Ok(self.held),
            Some(path) => Err(format!(
                "`{path}` is named by no id this build writes: what it holds cannot be told, and \
                 it is left as it is"
            )),
        }
    }

    /// The entries, each name that is no id said in the log as `keeper`'s: for a caller that is
    /// right about the entries it has. What is below such a name is neither read nor deleted.
    pub fn warn_and_go_on(self, keeper: &str) -> Vec<T> {
        for path in &self.misnamed {
            tracing::warn!(
                event.name = "host.storage.misnamed",
                component = "host",
                keeper = keeper,
                path = %path,
                "a stored name is no id this build writes: what is below it is passed over and \
                 left as it is, and the rest goes on"
            );
        }
        self.held
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::io::Write;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    /// What the subscriber of a test wrote.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    impl Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn numbers(names: &[&str]) -> Listed<u8> {
        Listed::read(
            "tenants/platform",
            names.iter().map(|name| (*name).to_owned()),
            |name| name.parse().ok(),
        )
    }

    /// A caller that needs everything is refused by one name that is no id, and told which; one
    /// that does not goes on with the rest, each such name said by its path.
    #[test]
    fn a_name_that_is_no_id_is_refused_or_said_never_passed_over() {
        let sound = numbers(&["1", "2"]);
        assert!(sound.misnamed().is_empty());
        assert_eq!(sound.whole(), Ok(vec![1, 2]));

        let partial = numbers(&["1", "a-host", "2", "lost+found"]);
        assert_eq!(
            partial.misnamed(),
            ["tenants/platform/a-host", "tenants/platform/lost+found"]
        );
        let refused = partial.clone().whole().expect_err("a name that is no id");
        assert!(refused.contains("`tenants/platform/a-host`"), "{refused}");

        let logs = Logs::default();
        let writer = logs.clone();
        let held = tracing::subscriber::with_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
            || partial.warn_and_go_on("a keeper"),
        );
        assert_eq!(held, [1, 2]);
        let said = String::from_utf8(
            logs.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        )
        .expect("text");
        for path in ["tenants/platform/a-host", "tenants/platform/lost+found"] {
            assert!(
                said.lines().any(|line| line.contains("WARN")
                    && line.contains("host.storage.misnamed")
                    && line.contains("a keeper")
                    && line.contains(path)),
                "{path}: {said}"
            );
        }
    }

    /// A listing made of others keeps the names each of them met.
    #[test]
    fn a_listing_of_listings_keeps_what_each_could_not_name() {
        let mut every: Listed<u8> = Listed::default();
        for names in [&["1", "x"][..], &["2"][..], &["y"][..]] {
            for number in every.absorb(numbers(names)) {
                every.push(number);
            }
        }
        assert_eq!(
            every.misnamed(),
            ["tenants/platform/x", "tenants/platform/y"]
        );
        assert_eq!(every.warn_and_go_on("a keeper"), [1, 2]);
    }
}
