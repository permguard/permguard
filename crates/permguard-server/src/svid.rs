// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host reads for a space proved by an X.509-SVID (`req1-iam-community.md` Authority Plane
//! and SPIFFE, One SVID per space): the SVID its Workload API gives, and the Authority Plane's
//! published Identity Sources, whose rules map its SPIFFE ID to the space's identifier.
//!
//! | Read                      | From                                                                  |
//! | ------------------------- | --------------------------------------------------------------------- |
//! | the SVID                  | the Workload API at the space's socket, the SPIFFE ID the space names, the reader this process shares with the handshake and the outbound connections, renewed in the background |
//! | the published Identity Sources | the Authority Plane the platform record names, or, with none held, the one the Platform Plane's document names, each proved under `platform.anchor` |

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_core::identifier::PermguardId;
use permguard_core::platform::PlatformRecord;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_peer_client::workload_api::WorkloadApi;
use permguard_runtime::composition::Published;

/// The client library's reads of SVIDs and published Identity Sources: each Workload API the one
/// this process shares for its socket and SPIFFE ID ([`WorkloadApi::shared`]), kept for the life of
/// this reader so its renewal runs between two reads.
#[derive(Default)]
pub struct SvidReader {
    apis: Mutex<HashMap<(String, String), Arc<WorkloadApi>>>,
}

impl SvidReader {
    fn api(&self, socket: &str, id: &str) -> Result<Arc<WorkloadApi>, String> {
        let mut apis = self.apis.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(api) = apis.get(&(socket.to_owned(), id.to_owned())) {
            return Ok(Arc::clone(api));
        }
        let api = WorkloadApi::shared(socket, Some(id))?;
        apis.insert((socket.to_owned(), id.to_owned()), Arc::clone(&api));
        Ok(api)
    }
}

impl permguard_host::first_contact::SvidKeys for SvidReader {
    fn read(
        &self,
        socket: &str,
        id: &str,
    ) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>), String> {
        self.api(socket, id)?.fetch()
    }
}

impl permguard_runtime::composition::SvidClient for SvidReader {
    fn svid(&self, socket: &str, id: &str) -> Result<Vec<Vec<u8>>, String> {
        let (chain, _) = self.api(socket, id)?.fetch()?;
        let chain = std::str::from_utf8(&chain)
            .map_err(|_| format!("the SVID {id}: its chain is not PEM"))?;
        permguard_host_core::x509::pem_certificates(chain)
    }

    fn published(
        &self,
        url: &str,
        platform: &PermguardId,
        anchor: Arc<PlatformAnchor>,
        record: Option<&PlatformRecord>,
        now: u64,
    ) -> Result<Published, String> {
        let record = match record {
            Some(record) => record.clone(),
            None => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| format!("starting the runtime: {error}"))?
                .block_on(permguard_client::authority_refresh::fetch_platform(
                    url,
                    platform,
                    Arc::clone(&anchor),
                ))?,
        };
        let authority = record.authority();
        let document = permguard_client::authority_refresh::published(
            &authority.url,
            Arc::new(UnderAnchor::new(anchor, authority.identifier.clone())),
            now,
        )?;
        Ok(Published { document, record })
    }
}
