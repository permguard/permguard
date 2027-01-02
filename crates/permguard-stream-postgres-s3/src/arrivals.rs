// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The batches a stream consumer acknowledged, relayed between the instances of a Host.

use permguard_postgres::Database;

/// The channel a consumer's acknowledged batches are announced on between instances.
const ARRIVALS: &str = "permguard_arrivals";

/// A consumer's acknowledged batches, told by one instance to the others over the database's
/// notifications (iteration 04, WP-33.2): a tail waiting on another instance reads again.
///
/// The ingest that acknowledged a batch only queues its stream: a thread of the relay sends the
/// notifications, the streams queued while one is in flight sent once each after it, so the
/// acknowledgement of a member never waits on the database.
pub(crate) struct PostgresArrivals {
    database: Database,
    /// This instance: what it sent itself is not heard back.
    origin: String,
    /// The relay's thread, started with it, ended when the relay is dropped.
    queued: std::sync::mpsc::Sender<String>,
}

impl PostgresArrivals {
    pub(crate) fn new(database: Database, origin: String) -> Self {
        let (queue, queued) = std::sync::mpsc::channel::<String>();
        let (sending, from) = (database.clone(), origin.clone());
        let started = std::thread::Builder::new()
            .name("permguard-arrivals".to_owned())
            .spawn(move || {
                while let Ok(first) = queued.recv() {
                    let mut streams = std::collections::BTreeSet::from([first]);
                    while let Ok(next) = queued.try_recv() {
                        streams.insert(next);
                    }
                    for stream in streams {
                        notify(&sending, &from, &stream);
                    }
                }
            });
        if let Err(error) = started {
            tracing::warn!(
                event.name = "host.stream.arrival_unrelayed",
                component = "host",
                error = %error,
                "the arrivals relay did not start: waiting reads on the other instances answer at \
                 their deadline"
            );
        }
        Self {
            database,
            origin,
            queued: queue,
        }
    }
}

/// One stream's arrival announced on [`ARRIVALS`].
fn notify(database: &Database, origin: &str, stream: &str) {
    let payload = serde_json::json!({"origin": origin, "stream": stream}).to_string();
    let sent = database.write(|unit| {
        unit.execute("SELECT pg_notify($1, $2)", &[&ARRIVALS, &payload])
            .map(|_| ())
    });
    if let Err(error) = sent {
        tracing::warn!(
            event.name = "host.stream.arrival_unrelayed",
            component = "host",
            error = %error,
            "an acknowledged batch was not announced to the other instances: their waiting \
             reads answer at their deadline"
        );
    }
}

impl permguard_host::composition::ArrivalRelay for PostgresArrivals {
    /// Queues the stream and returns: the relay's thread sends it.
    fn send(&self, stream: &str) {
        // A relay whose thread did not start announces nothing; its waiting reads end at their
        // deadline, as the warning said.
        let _ = self.queued.send(stream.to_owned());
    }

    fn listen(
        &self,
        heard: Box<dyn Fn(&str) + Send + Sync>,
    ) -> Box<dyn std::any::Any + Send + Sync> {
        let origin = self.origin.clone();
        let hear = move |payload: &str| {
            let Ok(arrival) = serde_json::from_str::<serde_json::Value>(payload) else {
                return;
            };
            if arrival["origin"].as_str() != Some(origin.as_str())
                && let Some(stream) = arrival["stream"].as_str()
            {
                heard(stream);
            }
        };
        let lost = |error: &permguard_postgres::DbError| {
            tracing::warn!(
                event.name = "host.stream.arrivals_unheard",
                component = "host",
                error = %error,
                "the other instances' arrivals are not heard: listening again"
            );
        };
        match self
            .database
            .listen(ARRIVALS, Box::new(hear), Box::new(lost))
        {
            Ok(listening) => Box::new(listening),
            Err(error) => {
                tracing::warn!(
                    event.name = "host.stream.arrivals_unheard",
                    component = "host",
                    error = %error,
                    "the other instances' arrivals are not heard: waiting reads answer at their \
                     deadline"
                );
                Box::new(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::time::Duration;

    use super::*;

    /// An arrival one instance acknowledged reaches the others, sent by the relay's thread and not
    /// by the ingest that queued it; the instance that sent it hears nothing back (iteration 04,
    /// WP-33.2).
    #[test]
    fn an_arrival_reaches_the_other_instances_and_not_its_own_on_postgresql() {
        use permguard_host::composition::ArrivalRelay as _;

        let Some(server) = permguard_host_postgres::testing::server(
            "an_arrival_reaches_the_other_instances_and_not_its_own_on_postgresql",
        ) else {
            return;
        };
        let connect = || {
            Database::connect(permguard_host_postgres::testing::config(&server, None, 2))
                .expect("connects")
        };
        let one = PostgresArrivals::new(connect(), "one".to_owned());
        let other = PostgresArrivals::new(connect(), "other".to_owned());
        let hearing = |who: &PostgresArrivals| {
            let (sender, heard) = std::sync::mpsc::channel::<String>();
            let sender = std::sync::Mutex::new(sender);
            let listening = who.listen(Box::new(move |stream| {
                let _ = sender.lock().expect("held").send(stream.to_owned());
            }));
            (listening, heard)
        };
        let (_one_listening, one_heard) = hearing(&one);
        let (_other_listening, other_heard) = hearing(&other);
        // The listeners need a moment to be listening.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let started = std::time::Instant::now();
            one.send("data/decisions/ready");
            assert!(
                started.elapsed() < Duration::from_millis(50),
                "the send only queues: {:?}",
                started.elapsed()
            );
            if let Ok(stream) = other_heard.recv_timeout(Duration::from_millis(200)) {
                assert_eq!(stream, "data/decisions/ready");
                break;
            }
            assert!(std::time::Instant::now() < deadline, "never heard");
        }
        while other_heard.try_recv().is_ok() {}
        for stream in ["s1", "s2", "s1", "s3"] {
            one.send(stream);
        }
        let mut heard = std::collections::BTreeSet::new();
        while heard.len() < 3 {
            heard.insert(
                other_heard
                    .recv_timeout(Duration::from_secs(10))
                    .expect("every stream heard"),
            );
        }
        assert_eq!(
            heard,
            ["s1", "s2", "s3"].map(str::to_owned).into_iter().collect()
        );
        assert!(
            one_heard.recv_timeout(Duration::from_millis(300)).is_err(),
            "an instance does not hear itself"
        );
    }
}
