// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Canonical names shared by stream stores, configuration and cursors.

/// Whether `name` is one exact, portable filesystem segment.
///
/// Leading or trailing whitespace is refused rather than normalized: normalizing turns two wire
/// identities into one directory. The stricter ASCII alphabet keeps decision producer names
/// portable across every filesystem Permguard supports.
pub fn is_portable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name == name.trim()
        && !name.starts_with('.')
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
}

/// The longest ref name: `/`-separated segments, at most this many bytes in all.
const REF_NAME_LONGEST: usize = 255;

/// The longest segment of a ref name.
const REF_SEGMENT_LONGEST: usize = 63;

/// Whether `name` is a ref name: `/`-separated segments of `a-z 0-9 - _`, each 1 to 63 bytes,
/// starting with a letter and ending with a letter or a digit, at most 255 bytes in all.
///
/// The one grammar of a ledger's refs: the object store keeps them by it, and a reference
/// (`identifier::Reference`) names one after its `@`.
pub fn is_ref_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= REF_NAME_LONGEST
        && name.split('/').all(|segment| {
            let bytes = segment.as_bytes();
            let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else {
                return false;
            };
            bytes.len() <= REF_SEGMENT_LONGEST
                && first.is_ascii_lowercase()
                && (last.is_ascii_lowercase() || last.is_ascii_digit())
                && bytes
                    .iter()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        })
}
