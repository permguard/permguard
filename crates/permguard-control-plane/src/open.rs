// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Control Plane opens of its own when its Host starts, once for each space it runs in:
//! the catalog of zones and ledgers, on a volume and on a shared backend alike.

use std::path::Path;
use std::sync::Arc;

use anyhow::Context as _;
use permguard_core::catalog::Catalog;
use permguard_core::identifier::Kind;
use permguard_host::backend::Shared;
use permguard_host::composition::{Backend, Opened, Opening};
use permguard_host_core::ids::PlaneId;
use permguard_std::catalog::FileCatalog;

/// What a Control Plane keeps open: `PlaneContext::state` hands it to this Plane alone.
pub struct ControlState {
    /// The catalog of zones and ledgers of this Plane's space.
    pub catalog: Arc<dyn Catalog>,
}

/// The catalogs of a backend, each made for the Control Plane's space it is of: every row it keeps
/// names that space's plane id. A handle the Control Plane adds to the backend, and what a Host that
/// serves none of them goes without.
pub struct SharedCatalogs(pub Box<dyn Fn(PlaneId) -> Arc<dyn Catalog> + Send + Sync>);

/// Opens the catalog of the space the Control Plane runs in. A Plane in no space keeps none.
pub fn open(opening: &Opening<'_>) -> anyhow::Result<Opened> {
    let Some(space) = opening.space else {
        return Ok(Opened::default());
    };
    let catalog = match (opening.backend, opening.data()) {
        (Backend::Shared(shared), _) => shared_catalog(shared, space.plane_id())
            .map_err(anyhow::Error::msg)
            .context("opening the Control Plane's catalog")?,
        (Backend::Volume(_), Some(data)) => catalog_in(&data),
        (Backend::Volume(_), None) => anyhow::bail!("a volume names where a space keeps its data"),
    };
    Ok(Opened::with_state(ControlState { catalog }))
}

/// The catalog of zones and ledgers kept in `data`, a Control Plane's data in its space,
/// `spaces/<plane_id>/data/`, each tenant's zones under `tenants/<tenant>/`.
pub fn catalog_in(data: &Path) -> Arc<dyn Catalog> {
    Arc::new(FileCatalog::new(data))
}

/// The catalog of the stopped server whose volume is `volume`, for an offline command to read:
/// the Control Plane's, in the space the Host's registry holds for it; `None` when the Host never
/// ran a Control Plane.
pub fn catalog_on(volume: &Path) -> anyhow::Result<Option<Arc<dyn Catalog>>> {
    let data = permguard_host::spaces::state_at(volume, Kind::ControlPlane)
        .map_err(|error| anyhow::anyhow!("the Host's space registry: {error}"))?;
    Ok(data.map(|data| catalog_in(&data)))
}

/// The catalog of zones and ledgers the Control Plane of the space `space` serves on `shared`.
/// Refused when the build composed no Control Plane into the backend: its space is never served
/// without the catalog the backend holds for it.
pub fn shared_catalog(shared: &Shared, space: PlaneId) -> Result<Arc<dyn Catalog>, String> {
    let catalogs = shared.handle::<SharedCatalogs>().ok_or_else(|| {
        format!(
            "the `{}` backend of this build keeps no Control Plane's stores, and the space \
             {space} is a Control Plane's",
            shared.backend
        )
    })?;
    Ok((catalogs.0)(space))
}
