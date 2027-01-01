// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a producer and a consumer handle answer the Operations API with (WP-5.7a): an anchor, a page
//! of records and a signer's span, as it shows them. The handles are read through the Host's
//! [`permguard_host::streams::Inspect`].

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::encoding::hex;
use permguard_core::identifier::HostId;
use permguard_host_core::operations::streams::{AnchorView, RecordPage, RecordView, SpanView};

use super::StreamError;
use super::anchor::{Anchor, Page};

/// The view of a run's anchor.
pub(crate) fn anchor_view(
    role: &str,
    producer: &HostId,
    anchor: &Anchor,
) -> Result<AnchorView, StreamError> {
    Ok(AnchorView {
        role: role.to_owned(),
        producer: *producer,
        run: hex(&anchor.run),
        through: anchor.through,
        low_watermark: anchor.low_watermark,
        terminal_head: anchor.terminal_head.clone(),
        covering: anchor.covering.len() as u64,
        anchor: URL_SAFE_NO_PAD.encode(anchor.encode()?),
    })
}

/// The page view of `page` of `run`, its records digested under `domain`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn page_view(
    role: &str,
    producer: &HostId,
    resource: &str,
    run: &[u8; 16],
    page: Page<Vec<u8>>,
    limit: usize,
    held_through: u64,
    domain: &str,
) -> Result<RecordPage, StreamError> {
    let next = page
        .records
        .last()
        .map(|(seq, _)| seq + 1)
        .filter(|next| page.records.len() == limit && *next <= held_through);
    Ok(RecordPage {
        resource: resource.to_owned(),
        run: hex(run),
        records: page
            .records
            .iter()
            .map(|(seq, bytes)| RecordView {
                seq: *seq,
                record: URL_SAFE_NO_PAD.encode(bytes),
                digest: super::batch::digest_string(domain, bytes),
            })
            .collect(),
        next,
        gap: page
            .gap
            .map(|gap| {
                Ok::<_, StreamError>(permguard_host_core::operations::streams::GapView {
                    low_watermark: gap.low_watermark,
                    anchor: anchor_view(role, producer, &gap.anchor)?,
                })
            })
            .transpose()?,
    })
}

/// `span` as the Operations API shows it.
pub(crate) fn span_view(span: &super::producer::Span) -> SpanView {
    SpanView {
        from_seq: span.from_seq,
        kid: span.kid.clone(),
        jwk: span.jwk.clone(),
    }
}
