// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The views `objects cat` offers: a typed inspection, and a reading for
//! people. The raw and content views are byte passthroughs and live at the
//! call site; these two are renderings, so they live together here.

use crate::style;
use crate::workspace_out;

/// The typed view of one object, for `objects cat --inspect`.
pub fn inspect_report(
    digest: &permguard_objects::digest::Digest,
    bytes: &[u8],
    decoded: &permguard_objects::object::Object,
) -> workspace_out::InspectObjectReport {
    use permguard_objects::object::{Kind, Object};
    use workspace_out::{InspectCommit, InspectEntry, InspectObjectReport};

    let kind_name = |kind: &Kind| match kind {
        Kind::Blob => "blob",
        Kind::Tree => "tree",
        Kind::Commit => "commit",
    };
    let mut report = InspectObjectReport {
        digest: digest.to_string(),
        kind: "blob",
        stored_size: bytes.len(),
        media_type: None,
        content_size: None,
        entries: Vec::new(),
        commit: None,
    };
    match decoded {
        Object::Blob(blob) => {
            report.media_type = Some(blob.media_type.clone());
            report.content_size = Some(blob.data.len());
        }
        Object::Tree(tree) => {
            report.kind = "tree";
            report.entries = tree
                .entries
                .iter()
                .map(|entry| InspectEntry {
                    name: entry.name.clone(),
                    kind: kind_name(&entry.kind),
                    digest: entry.digest.to_string(),
                    annotations: entry.annotations.clone(),
                })
                .collect();
        }
        Object::Commit(commit) => {
            report.kind = "commit";
            report.commit = Some(InspectCommit {
                tree: commit.tree.to_string(),
                manifest: commit.manifest.to_string(),
                predecessors: commit.predecessors.iter().map(|p| p.to_string()).collect(),
                author: commit.author.clone(),
                author_at: permguard_core::time::to_rfc3339(commit.author_at),
                message: commit.message.clone(),
            });
        }
    }
    report
}

/// Decodes a CBOR blob into human-readable text when its media type is `+cbor`:
/// the ledger manifest renders as its canonical YAML (via `manifest_file::to_yaml`),
/// and any other canonical CBOR blob renders as pretty JSON.
fn decode_cbor_blob_for_human(blob: &permguard_objects::object::Blob) -> Option<String> {
    if blob.media_type == permguard_objects::manifest::MEDIA_TYPE {
        if let Ok(manifest) = permguard_objects::manifest::Manifest::decode(&blob.data)
            && let Ok(yaml) = crate::engine::workspace::manifest_file::to_yaml(&manifest)
        {
            return Some(yaml);
        }
    }
    if blob.media_type.ends_with("+cbor")
        && let Ok(value) = permguard_objects::cbor::decode_canonical(&blob.data)
        && let Ok(pretty) = serde_json::to_string_pretty(&cbor_to_json(&value))
    {
        return Some(pretty);
    }
    None
}

fn cbor_to_json(value: &permguard_objects::cbor::Value) -> serde_json::Value {
    use permguard_objects::cbor::Value;
    match value {
        Value::Int(n) => serde_json::Value::from(*n),
        Value::Bool(b) => serde_json::Value::from(*b),
        Value::Bytes(bytes) => {
            use base64::Engine as _;
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(bytes))
        }
        Value::Text(s) => serde_json::Value::String(s.clone()),
        Value::Array(items) => serde_json::Value::Array(items.iter().map(cbor_to_json).collect()),
        Value::Map(pairs) => {
            let mut map = serde_json::Map::with_capacity(pairs.len());
            for (k, v) in pairs {
                let key = match k {
                    Value::Text(s) => s.clone(),
                    Value::Int(n) => n.to_string(),
                    other => format!("{other:?}"),
                };
                map.insert(key, cbor_to_json(v));
            }
            serde_json::Value::Object(map)
        }
    }
}

/// The reading for people, for `objects cat --human`: a commit like a log
/// entry, a tree as a listing, a blob as its text (or decoded YAML/JSON for
/// `+cbor` blobs such as the manifest).
pub fn write_human(
    out: &mut dyn std::io::Write,
    digest: &permguard_objects::digest::Digest,
    decoded: &permguard_objects::object::Object,
) -> std::io::Result<()> {
    use permguard_objects::object::{Kind, Object};
    match decoded {
        Object::Blob(blob) => {
            writeln!(
                out,
                "{} {} ({}, {} bytes)",
                style::bold("blob"),
                style::id(&digest.to_string()),
                blob.media_type,
                blob.data.len()
            )?;
            writeln!(out)?;
            if let Some(rendered) = decode_cbor_blob_for_human(blob) {
                out.write_all(rendered.as_bytes())?;
                if !rendered.ends_with('\n') {
                    writeln!(out)?;
                }
            } else {
                out.write_all(&blob.data)?;
                if !blob.data.ends_with(b"\n") {
                    writeln!(out)?;
                }
            }
        }
        Object::Tree(tree) => {
            writeln!(
                out,
                "{} {} ({} entries)",
                style::bold("tree"),
                style::id(&digest.to_string()),
                tree.entries.len()
            )?;
            for entry in &tree.entries {
                let kind = match entry.kind {
                    Kind::Blob => "blob",
                    Kind::Tree => "tree",
                    Kind::Commit => "commit",
                };
                writeln!(
                    out,
                    "  {:6} {}  {}",
                    kind,
                    style::id(&entry.digest.to_string()),
                    style::bold(&entry.name)
                )?;
                for (key, value) in &entry.annotations {
                    writeln!(out, "         {}", style::dim(&format!("{key} = {value}")))?;
                }
            }
        }
        Object::Commit(commit) => {
            writeln!(
                out,
                "{} {}",
                style::bold("commit"),
                style::id(&digest.to_string())
            )?;
            writeln!(out, "tree     {}", style::id(&commit.tree.to_string()))?;
            writeln!(out, "manifest {}", style::id(&commit.manifest.to_string()))?;
            for predecessor in &commit.predecessors {
                writeln!(out, "parent   {}", style::id(&predecessor.to_string()))?;
            }
            writeln!(
                out,
                "author   {} at {}",
                crate::workspace_out::printable(&commit.author),
                permguard_core::time::to_rfc3339(commit.author_at)
            )?;
            writeln!(out)?;
            writeln!(
                out,
                "{}",
                crate::workspace_out::message_body(&commit.message)
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use permguard_objects::cbor::{self, Value};
    use permguard_objects::digest::Digest;
    use permguard_objects::object::{Blob, Object};

    #[test]
    fn write_human_decodes_cbor_blob_to_pretty_json() {
        let payload = cbor::encode(&Value::Map(vec![(
            Value::Text("kind".to_owned()),
            Value::Text("policy".to_owned()),
        )]))
        .expect("cbor encodes");
        let blob = Object::Blob(Blob {
            media_type: "application/vnd.permguard.custom.v1+cbor".to_owned(),
            data: payload,
        });
        let digest = Digest::compute(b"cbor-test");
        let mut buf = Vec::new();
        write_human(&mut buf, &digest, &blob).expect("write_human succeeds");
        let text = String::from_utf8(buf).expect("decoded output is valid utf-8");
        assert!(text.contains("\"kind\": \"policy\""), "got:\n{text}");
    }

    #[test]
    fn write_human_preserves_plain_text_blob() {
        let blob = Object::Blob(Blob {
            media_type: "application/vnd.permguard.policy.cedar".to_owned(),
            data: b"permit(principal, action, resource);\n".to_vec(),
        });
        let digest = Digest::compute(b"cedar-test");
        let mut buf = Vec::new();
        write_human(&mut buf, &digest, &blob).expect("write_human succeeds");
        let text = String::from_utf8(buf).expect("valid utf-8");
        assert!(text.contains("permit(principal, action, resource);"));
    }
}
