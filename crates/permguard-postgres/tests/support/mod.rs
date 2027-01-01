// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A PostgreSQL that stops answering where a test says: it accepts every connection, answers so
//! much of the protocol, and then reads on and writes nothing, as one whose process is stopped or
//! whose proxy is up before it does.

#![allow(clippy::expect_used, clippy::panic, dead_code)]

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use permguard_postgres::{Config, Tls};

/// What one connection is answered before it is answered nothing more.
#[derive(Debug, Clone, Copy)]
pub enum Answers {
    /// Not a byte.
    Nothing,
    /// That it speaks TLS, and nothing of the handshake that follows.
    TlsAccepted,
    /// That it speaks no TLS, and the startup as [`Answers::Statements`] of none.
    TlsRefused,
    /// The startup, and so many requests.
    Statements(usize),
}

/// The request for TLS a client sends before its startup.
const TLS_REQUEST: u32 = 80_877_103;

pub struct Server {
    pub address: SocketAddr,
    /// The connections accepted, and those of them the client has not closed.
    accepted: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    /// Whether a startup, which names the user, came in the clear.
    startups: Arc<AtomicUsize>,
}

impl Server {
    /// A server whose connections are answered as `answers` says, in their order; the last of
    /// `answers` is every later connection's too.
    pub fn new(answers: &[Answers]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("its address");
        let server = Self {
            address,
            accepted: Arc::default(),
            open: Arc::default(),
            startups: Arc::default(),
        };
        let (accepted, open) = (Arc::clone(&server.accepted), Arc::clone(&server.open));
        let (startups, answers) = (Arc::clone(&server.startups), answers.to_vec());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let at = accepted.fetch_add(1, Ordering::SeqCst);
                open.fetch_add(1, Ordering::SeqCst);
                let answer = answers[at.min(answers.len() - 1)];
                let (open, startups) = (Arc::clone(&open), Arc::clone(&startups));
                std::thread::spawn(move || {
                    let _ = serve(stream, answer, &startups);
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        server
    }

    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    pub fn startups(&self) -> usize {
        self.startups.load(Ordering::SeqCst)
    }

    /// The connections still open, once those the client closed were seen to end.
    pub fn left_open(&self) -> usize {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.open.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.open.load(Ordering::SeqCst)
    }

    /// The configuration of a client of this server, its connection waited for `wait`.
    pub fn config(&self, tls: Tls, wait: Duration) -> Config {
        Config {
            host: self.address.ip().to_string(),
            port: self.address.port(),
            database: "permguard".to_owned(),
            user: "permguard".to_owned(),
            password: Some(PASSWORD.to_owned()),
            schema: None,
            tls,
            pool: 2,
            wait,
            scope_wait: wait,
        }
    }
}

/// What no message may hold.
pub const PASSWORD: &str = "a-password-no-message-holds";

/// Answers one connection, then reads until the client closes it.
fn serve(mut stream: TcpStream, answers: Answers, startups: &AtomicUsize) -> std::io::Result<()> {
    let mut left = match answers {
        Answers::Nothing => return drain(stream),
        Answers::TlsAccepted | Answers::TlsRefused => 0,
        Answers::Statements(statements) => statements,
    };
    loop {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length)?;
        let mut body = vec![0u8; u32::from_be_bytes(length) as usize - 4];
        stream.read_exact(&mut body)?;
        if body[..4] != TLS_REQUEST.to_be_bytes() {
            break;
        }
        if matches!(answers, Answers::TlsAccepted) {
            stream.write_all(b"S")?;
            return drain(stream);
        }
        stream.write_all(b"N")?;
    }
    startups.fetch_add(1, Ordering::SeqCst);
    // Authenticated, and ready for a statement.
    stream.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I")?;
    loop {
        let mut head = [0u8; 5];
        stream.read_exact(&mut head)?;
        let length = u32::from_be_bytes(head[1..].try_into().expect("four bytes")) as usize;
        stream.read_exact(&mut vec![0u8; length - 4])?;
        // A plain query is answered as one that gives no row; the other messages only read.
        if head[0] == b'Q' && left > 0 {
            left -= 1;
            stream.write_all(b"C\0\0\0\x08SET\0Z\0\0\0\x05I")?;
        } else if head[0] == b'Q' {
            return drain(stream);
        }
    }
}

fn drain(mut stream: TcpStream) -> std::io::Result<()> {
    let mut read = [0u8; 1024];
    while stream.read(&mut read)? > 0 {}
    Ok(())
}

/// What `work` answers and how long it took; a test whose work waits without end fails here,
/// rather than waiting with it.
pub fn within<T: Send + 'static>(
    bound: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> (T, Duration) {
    let (told, answer) = channel();
    let asked = Instant::now();
    std::thread::spawn(move || {
        let _ = told.send(work());
    });
    match answer.recv_timeout(bound) {
        Ok(answer) => (answer, asked.elapsed()),
        Err(RecvTimeoutError::Timeout) => panic!("still waiting after {bound:?}"),
        Err(RecvTimeoutError::Disconnected) => panic!("the work panicked"),
    }
}
