// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host reads for a space attested by an X.509-SVID (`req1-iam-community.md` Authority Plane
//! and SPIFFE, One SVID per space): the SVID its Workload API gives, and the Authority Plane's
//! published authorities, whose mapping turns its SPIFFE ID into the space's identifier.
//!
//! | Read                      | From                                                                  |
//! | ------------------------- | --------------------------------------------------------------------- |
//! | the SVID                  | the Workload API at the space's socket, the SPIFFE ID the space names, held until half its validity |
//! | the published authorities | the Authority Plane the platform record names, or, with none held, the one the Platform Plane's document names, each proved under `platform.anchor` |

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use permguard_client::workload_api::WorkloadApi;
use permguard_core::identifier::Identifier;
use permguard_core::platform::PlatformRecord;
use permguard_host::authz::published::PublishedDocument;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};

/// The client library's reads of SVIDs and published authorities, each Workload API kept once per
/// socket and SPIFFE ID, so an SVID is read again only when it is due.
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
        let api = Arc::new(WorkloadApi::new(socket, Some(id))?);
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
        permguard_host::x509::pem_certificates(chain)
    }

    fn svid_and_key(
        &self,
        socket: &str,
        id: &str,
    ) -> Result<(Vec<u8>, zeroize::Zeroizing<Vec<u8>>), String> {
        self.api(socket, id)?.fetch()
    }

    fn published(
        &self,
        url: &str,
        platform: &Identifier,
        anchor: Arc<PlatformAnchor>,
        record: Option<&PlatformRecord>,
        now: u64,
    ) -> Result<PublishedDocument, String> {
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
        permguard_client::authority_refresh::published(
            &authority.url,
            Arc::new(UnderAnchor::new(anchor, authority.identifier.clone())),
            now,
        )
    }
}
