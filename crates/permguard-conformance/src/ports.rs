// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The loopback ports of the servers a test or the release benchmark starts as processes of their
//! own, never handed to two processes at once.
//!
//! A port the kernel hands out for `127.0.0.1:0` is an ephemeral one, which it also gives the client
//! side of every connection. A test chooses its ports before the servers that bind them start, stop
//! and start again, sometimes minutes later, and a connection made in between took one: "Address
//! already in use". So these come from below every platform's ephemeral range (Linux from 32768,
//! macOS and Windows from 49152), from a place of the range each process picks for itself.
//!
//! The test runner runs every test as a process of its own, many side by side, so a port one process
//! checked free could be handed out by another before the first one's server binds it. A port is
//! therefore reserved for every process of the machine's user: a lock on its file in one directory
//! they all share, `<temp>/permguard-ports/<port>.lock`, taken before the port is checked free and
//! held until the process ends, when the operating system releases it however the process ends, a
//! crash included. A process that finds the lock held moves on to the next port. The files are never
//! removed: one removed while another process holds its lock would let a third lock a new file of
//! the same name, and take the same port.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

/// The first port handed out, and how many there are: 10000 through 31999.
const FIRST: u32 = 10_000;
const SPAN: u32 = 22_000;
/// The step between two candidates: a prime that divides no factor of [`SPAN`], so the walk visits
/// every port of the span once.
const STRIDE: u32 = 7_919;

/// The ports this process reserved, each with the file whose lock reserves it, held until it ends.
static RESERVED: Mutex<BTreeMap<u16, File>> = Mutex::new(BTreeMap::new());

/// The directory every process keeps its reservations in.
fn directory() -> PathBuf {
    std::env::temp_dir().join("permguard-ports")
}

/// A loopback port outside the ephemeral range that nothing listens on now and that no other process
/// was handed and still runs: reserved for this process until it ends.
pub fn free_port() -> std::io::Result<u16> {
    let directory = directory();
    std::fs::create_dir_all(&directory).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!("the port reservations, {}: {error}", directory.display()),
        )
    })?;
    let mut reserved = RESERVED.lock().unwrap_or_else(PoisonError::into_inner);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    let start = std::process::id().wrapping_mul(2_654_435_761) ^ nanos;
    for step in 0..SPAN {
        let offset = start.wrapping_add(step.wrapping_mul(STRIDE)) % SPAN;
        let Ok(port) = u16::try_from(FIRST + offset) else {
            continue;
        };
        if reserved.contains_key(&port) {
            continue;
        }
        let path = directory.join(format!("{port}.lock"));
        let lock = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|error| {
                std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
            })?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => continue,
            Err(TryLockError::Error(error)) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!("locking {}: {error}", path.display()),
                ));
            }
        }
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            reserved.insert(port, lock);
            return Ok(port);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        format!(
            "no free loopback port from {FIRST} through {}",
            FIRST + SPAN - 1
        ),
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Read};
    use std::process::{Command, Stdio};

    use super::*;

    /// How many ports [`a_process_holding_its_ports`] takes, when it runs as a process of
    /// [`processes_running_side_by_side_are_never_handed_the_same_port`].
    const HOLDING: &str = "PORTS_TEST_HOLDING";

    /// A port handed out is reserved: no other handle takes its lock while this process runs, and
    /// this process is never handed it again.
    /// One process of [`processes_running_side_by_side_are_never_handed_the_same_port`]: it takes
    /// its ports, prints them and holds them until its standard input closes. Run by the test
    /// runner, without [`HOLDING`], it does nothing.
    #[test]
    fn a_process_holding_its_ports() {
        let Ok(count) = std::env::var(HOLDING) else {
            return;
        };
        let count: usize = count.parse().expect("a count of ports");
        let ports: Vec<String> = (0..count)
            .map(|_| free_port().expect("a free port").to_string())
            .collect();
        println!("ports: {}", ports.join(" "));
        let mut rest = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut rest);
    }

    /// Processes running side by side, as the test runner runs tests, each taking its ports before
    /// any server binds them and holding them: no port is handed to two of them, which a port
    /// checked free by one process could be while no server has bound it yet.
    #[test]
    fn processes_running_side_by_side_are_never_handed_the_same_port() {
        const PROCESSES: usize = 16;
        const PORTS: usize = 32;
        let binary = std::env::current_exe().expect("this test binary");
        let mut children: Vec<_> = (0..PROCESSES)
            .map(|_| {
                Command::new(&binary)
                    .args([
                        "ports::tests::a_process_holding_its_ports",
                        "--exact",
                        "--nocapture",
                    ])
                    .env(HOLDING, PORTS.to_string())
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("a process of this test binary starts")
            })
            .collect();
        let mut handed = Vec::new();
        // Each output kept open until its process ends: the test runner's own lines come after.
        let mut outputs = Vec::new();
        for child in &mut children {
            let mut output = BufReader::new(child.stdout.take().expect("its output is piped"));
            let mut line = String::new();
            while !line.starts_with("ports: ") {
                line.clear();
                let read = output.read_line(&mut line).expect("its output reads");
                assert!(read > 0, "every process prints the ports it holds");
            }
            handed.extend(
                line["ports: ".len()..]
                    .split_whitespace()
                    .map(|port| port.parse::<u16>().expect("a port")),
            );
            outputs.push(output);
        }
        let distinct: BTreeSet<_> = handed.iter().collect();
        assert_eq!(
            handed.len(),
            PROCESSES * PORTS,
            "every process took its ports"
        );
        assert_eq!(
            distinct.len(),
            handed.len(),
            "a port was handed to two processes: {handed:?}"
        );
        for (mut child, mut output) in children.into_iter().zip(outputs) {
            drop(child.stdin.take());
            let mut rest = String::new();
            output
                .read_to_string(&mut rest)
                .expect("its output reads to the end");
            assert!(
                child.wait().expect("the process ends").success(),
                "a process of the test failed: {rest}"
            );
        }
    }

    #[test]
    fn a_port_handed_out_is_reserved_until_the_process_ends() {
        let ports: Vec<u16> = (0..64).map(|_| free_port().expect("a free port")).collect();
        let distinct: BTreeSet<_> = ports.iter().collect();
        assert_eq!(distinct.len(), ports.len(), "never handed out twice");
        for port in ports {
            assert!(
                (FIRST..FIRST + SPAN).contains(&u32::from(port)),
                "{port} is below the ephemeral range"
            );
            let other = OpenOptions::new()
                .write(true)
                .open(directory().join(format!("{port}.lock")))
                .expect("the reservation's file");
            assert!(
                matches!(other.try_lock(), Err(TryLockError::WouldBlock)),
                "{port}: another process could take it"
            );
        }
    }
}
