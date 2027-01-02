// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A PostgreSQL that stops answering where a test says: it accepts every connection, answers so
//! much of the protocol, and then reads on and writes nothing, as one whose process is stopped or
//! whose proxy is up before it does, or ends the connection there.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A parameter's type, as a [`Reply`] names it.
pub use tokio_postgres::types::Type;

use crate::{Config, Tls};

/// What one connection is answered before it is answered nothing more.
#[derive(Debug, Clone, Copy)]
pub enum Answers {
    /// Not a byte.
    Nothing,
    /// That it speaks TLS, and nothing of the handshake that follows.
    TlsAccepted,
    /// That it speaks no TLS, and the startup as [`Answers::Statements`] of none.
    TlsRefused,
    /// The startup, and not what the server is asked of the connection, the end of its opening.
    Startup,
    /// The whole opening, and so many statements, sent as they are or prepared first.
    Statements(usize),
    /// The same, and the connection is ended at the next one.
    Cut(usize),
    /// The same, and the next one is refused with an error of its own; the session goes on.
    Refused(usize),
    /// The same, and the server says first that an administrator ends it.
    Ended(usize),
    /// The same as [`Answers::Statements`], each statement answered after a notice.
    Noticed(usize),
    /// The same word, and the connection's end is still to come.
    Ending(usize),
}

/// What a prepared statement is answered: what its parameters are, and the one value of its one
/// row, when it answers one.
#[derive(Debug, Clone)]
pub struct Reply {
    pub parameters: Vec<Type>,
    pub value: Option<Value>,
}

#[derive(Debug, Clone, Copy)]
pub enum Value {
    Int4(i32),
    Bool(bool),
}

/// What every statement is answered unless a test says: a text parameter, when it has one, and a
/// number.
fn number(statement: &str) -> Reply {
    Reply {
        parameters: vec![Type::TEXT; usize::from(statement.contains('$'))],
        value: Some(Value::Int4(1)),
    }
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
    /// The connections open, each under its place among those accepted.
    connections: Arc<Mutex<HashMap<usize, TcpStream>>>,
    /// Every statement asked past an opening, each with the place of its connection among those
    /// accepted.
    asked: Asked,
}

type Asked = Arc<Mutex<Vec<(usize, String)>>>;

impl Server {
    /// A server whose connections are answered as `answers` says, in their order; the last of
    /// `answers` is every later connection's too.
    pub fn new(answers: &[Answers]) -> Self {
        Self::replying(answers, number)
    }

    /// The same, each prepared statement answered what `reply` says of its text.
    pub fn replying(answers: &[Answers], reply: fn(&str) -> Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let address = listener.local_addr().expect("its address");
        let server = Self {
            address,
            accepted: Arc::default(),
            open: Arc::default(),
            startups: Arc::default(),
            connections: Arc::default(),
            asked: Arc::default(),
        };
        let (accepted, open) = (Arc::clone(&server.accepted), Arc::clone(&server.open));
        let (startups, answers) = (Arc::clone(&server.startups), answers.to_vec());
        let (connections, asked) = (Arc::clone(&server.connections), Arc::clone(&server.asked));
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let at = accepted.fetch_add(1, Ordering::SeqCst);
                if let Ok(stream) = stream.try_clone() {
                    locked(&connections).insert(at, stream);
                }
                open.fetch_add(1, Ordering::SeqCst);
                let answer = answers[at.min(answers.len() - 1)];
                let (open, startups) = (Arc::clone(&open), Arc::clone(&startups));
                let (asked, connections) = (Arc::clone(&asked), Arc::clone(&connections));
                std::thread::spawn(move || {
                    let _ = serve(stream, answer, &startups, reply, |statement| {
                        locked(&asked).push((at, statement));
                    });
                    locked(&connections).remove(&at);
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

    /// The statements asked on the connection accepted at `connection` once it was open, in their
    /// order.
    pub fn asked(&self, connection: usize) -> Vec<String> {
        locked(&self.asked)
            .iter()
            .filter(|(at, _)| *at == connection)
            .map(|(_, statement)| statement.clone())
            .collect()
    }

    /// Ends the connection accepted at `connection`.
    pub fn cut(&self, connection: usize) {
        locked(&self.connections)
            .get(&connection)
            .expect("a connection still open")
            .shutdown(Shutdown::Both)
            .expect("its end");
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
fn serve(
    mut stream: TcpStream,
    answers: Answers,
    startups: &AtomicUsize,
    reply: fn(&str) -> Reply,
    asked: impl Fn(String),
) -> std::io::Result<()> {
    let mut left = match answers {
        Answers::Nothing => return drain(stream),
        Answers::TlsAccepted | Answers::TlsRefused | Answers::Startup => 0,
        Answers::Statements(statements)
        | Answers::Noticed(statements)
        | Answers::Cut(statements)
        | Answers::Refused(statements)
        | Answers::Ended(statements)
        | Answers::Ending(statements) => statements,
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
    stream.write_all(b"R\0\0\0\x08\0\0\0\0")?;
    stream.write_all(READY)?;
    // What a prepared statement is answered so far, sent when the client asks for it.
    let mut prepared = Vec::new();
    // What the last one prepared is answered when it is run.
    let mut row = Vec::new();
    // Whether the connection is still opening: what is asked first is asked of the connection.
    let mut opening = true;
    loop {
        let mut head = [0u8; 5];
        stream.read_exact(&mut head)?;
        let length = u32::from_be_bytes(head[1..].try_into().expect("four bytes")) as usize;
        let mut body = vec![0u8; length - 4];
        stream.read_exact(&mut body)?;
        if std::mem::take(&mut opening) {
            if matches!(answers, Answers::Startup) {
                return drain(stream);
            }
            stream.write_all(SET)?;
            stream.write_all(READY)?;
            continue;
        }
        if matches!(head[0], b'Q' | b'P') {
            // A prepared statement has a name first.
            let mut text = body.split(|byte| *byte == 0);
            let text = text.nth(usize::from(head[0] == b'P'));
            let text = String::from_utf8_lossy(text.unwrap_or_default()).into_owned();
            asked(text.clone());
            if left == 0 {
                match answers {
                    Answers::Cut(_) => return stream.shutdown(Shutdown::Both),
                    Answers::Refused(_) => {
                        left = usize::MAX;
                        stream.write_all(REFUSED)?;
                        stream.write_all(READY)?;
                        continue;
                    }
                    Answers::Ended(_) => {
                        stream.write_all(ENDED)?;
                        return stream.shutdown(Shutdown::Both);
                    }
                    Answers::Ending(_) => {
                        stream.write_all(ENDED)?;
                        return drain(stream);
                    }
                    _ => return drain(stream),
                }
            }
            left -= 1;
            if matches!(answers, Answers::Noticed(_)) {
                stream.write_all(NOTICE)?;
            }
            if head[0] == b'P' {
                let reply = reply(&text);
                prepared.extend_from_slice(b"1\0\0\0\x04");
                prepared.extend(described(&reply));
                row = answered(&reply);
            }
        }
        match head[0] {
            b'Q' => {
                stream.write_all(SET)?;
                stream.write_all(READY)?;
            }
            b'B' => prepared.extend_from_slice(b"2\0\0\0\x04"),
            b'E' => prepared.extend_from_slice(&row),
            b'C' => prepared.extend_from_slice(b"3\0\0\0\x04"),
            b'S' => {
                stream.write_all(&std::mem::take(&mut prepared))?;
                stream.write_all(READY)?;
            }
            _ => {}
        }
    }
}

/// That a statement sent as it is was done.
const SET: &[u8] = b"C\0\0\0\x08SET\0";

/// What the server tells beside an answer.
const NOTICE: &[u8] = b"N\0\0\0\x2eSWARNING\0VWARNING\0C01000\0\
    Mmind the table\0\0";

/// What a server says of a statement it refuses.
const REFUSED: &[u8] = b"E\0\0\0\x30SERROR\0VERROR\0C23514\0\
    Mthe rule is not kept\0\0";

/// What a server shut down says to the statement it is at.
const ENDED: &[u8] = b"E\0\0\0\x47SFATAL\0VFATAL\0C57P01\0\
    Mterminating connection due to administrator\0\0";

/// That the server is ready for a statement.
const READY: &[u8] = b"Z\0\0\0\x05I";

/// A message of the protocol: its kind, its length and its body.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len() + 4).expect("a short message");
    [&[kind], length.to_be_bytes().as_slice(), body].concat()
}

/// The description of a prepared statement answered `reply`: its parameters, then its row.
fn described(reply: &Reply) -> Vec<u8> {
    let count = u16::try_from(reply.parameters.len()).expect("few parameters");
    let mut parameters = count.to_be_bytes().to_vec();
    for parameter in &reply.parameters {
        parameters.extend_from_slice(&parameter.oid().to_be_bytes());
    }
    let row = match reply.value {
        None => message(b'n', &[]),
        Some(value) => {
            let (of, size) = match value {
                Value::Int4(_) => (Type::INT4, 4_u16),
                Value::Bool(_) => (Type::BOOL, 1),
            };
            // One column `a` of no table, its type and size, no modifier, in text.
            let mut row = b"\0\x01a\0\0\0\0\0\0\0".to_vec();
            row.extend_from_slice(&of.oid().to_be_bytes());
            row.extend_from_slice(&size.to_be_bytes());
            row.extend_from_slice(&(-1_i32).to_be_bytes());
            row.extend_from_slice(b"\0\0");
            message(b'T', &row)
        }
    };
    [message(b't', &parameters), row].concat()
}

/// What a prepared statement answered `reply` gives when it is run.
fn answered(reply: &Reply) -> Vec<u8> {
    let Some(value) = reply.value else {
        return message(b'C', b"UPDATE 1\0");
    };
    let value = match value {
        Value::Int4(value) => value.to_be_bytes().to_vec(),
        Value::Bool(value) => vec![u8::from(value)],
    };
    let mut row = b"\0\x01".to_vec();
    row.extend_from_slice(
        &u32::try_from(value.len())
            .expect("a short value")
            .to_be_bytes(),
    );
    row.extend(value);
    [message(b'D', &row), message(b'C', b"SELECT 1\0")].concat()
}

fn locked<T>(shared: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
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
