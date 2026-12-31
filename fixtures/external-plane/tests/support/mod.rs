// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of the served edition share: an address of their own, and a request to it.

use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A loopback address nothing listens on yet.
pub fn free_address() -> &'static str {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let address = listener.local_addr().expect("its address").to_string();
    Box::leak(address.into_boxed_str())
}

/// `method path` over plain HTTP/1.1: the status line and the body.
pub async fn call(address: &str, method: &str, path: &str) -> (String, String) {
    let mut last = String::new();
    for _ in 0..100 {
        match tokio::net::TcpStream::connect(address).await {
            Ok(mut stream) => {
                let request = format!(
                    "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(request.as_bytes()).await.expect("sent");
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).await.expect("answered");
                let answer = String::from_utf8_lossy(&answer).into_owned();
                let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
                let status = head.lines().next().unwrap_or_default().to_owned();
                return (status, body.to_owned());
            }
            Err(error) => last = error.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{address} never listened: {last}");
}
