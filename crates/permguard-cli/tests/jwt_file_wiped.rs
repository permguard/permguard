// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard_cli::token::read_jwt` leaves no copy of the JWT unwiped in memory: every block of
//! memory freed while it reads the file, and the text it answers once dropped, holds none of the
//! JWT.
//!
//! The allocator of this binary looks into each block before it is freed, while a read is
//! watched; a block still holding the JWT's signature is counted. One test, alone in its binary,
//! because the allocator is the process's.

#![cfg(unix)]
#![allow(clippy::expect_used, unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The JWT's signature: text no other block of this process holds.
const SIGNATURE: &[u8] = b"c2lnbmVkLWJ5LXRoZS1pc3N1ZXItYW5kLW5ldmVyLWxlZnQtdW53aXBlZA";

static WATCHING: AtomicBool = AtomicBool::new(false);
static UNWIPED: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, counting the blocks freed while watched that still hold [`SIGNATURE`].
/// `realloc` is the trait's own, so a block moved is freed here too.
struct Looking;

// SAFETY: every block is allocated and freed by `System` with the caller's layout; a block is
// only read, as plain bytes, while the caller still owns it, before it is freed.
unsafe impl GlobalAlloc for Looking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded with the caller's layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::SeqCst) && layout.size() >= SIGNATURE.len() {
            // SAFETY: the block is `layout.size()` bytes the caller allocated and still owns; a
            // byte it never wrote reads as whatever the block held, which is what is looked for.
            let held = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            if held
                .windows(SIGNATURE.len())
                .any(|window| window == SIGNATURE)
            {
                UNWIPED.fetch_add(1, Ordering::SeqCst);
            }
        }
        // SAFETY: forwarded with the pointer and layout the caller allocated with.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Looking = Looking;

#[test]
fn reading_a_jwt_file_leaves_no_unwiped_copy_of_it() {
    let dir = std::env::temp_dir().join(format!("permguard-jwt-wiped-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("a directory");
    let path = dir.join("client.jwt");
    let mut written =
        b"eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC5hY21lLmNvbSJ9.".to_vec();
    written.extend_from_slice(SIGNATURE);
    written.push(b'\n');
    std::fs::write(&path, &written).expect("written");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("owner only");
    let expected = String::from_utf8(written[..written.len() - 1].to_vec()).expect("text");

    WATCHING.store(true, Ordering::SeqCst);
    let read = permguard_cli::token::read_jwt(&path);
    let matched = read
        .as_ref()
        .map(|jwt| jwt.as_str() == expected)
        .map_err(|why| why.clone());
    drop(read);
    WATCHING.store(false, Ordering::SeqCst);

    assert_eq!(matched, Ok(true), "the JWT, trimmed");
    assert_eq!(
        UNWIPED.load(Ordering::SeqCst),
        0,
        "blocks freed still holding the JWT"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
