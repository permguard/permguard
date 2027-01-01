// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Ledger and zone import (WP-7.10, `1-architecture/8-architecture-storage-operations.md`
//! migration and upgrade): an archive another Host exported, into an existing zone of this one.
//!
//! | Mode       | What lands                                                     | Served                   |
//! | ---------- | -------------------------------------------------------------- | ------------------------ |
//! | `archive`  | the archive verbatim, in the zone's archives ([`super::archives`])              | never: foreign evidence |
//! | `re-home`  | a new ledger per source ledger, its provenance in its catalog record, the objects | once an operator pushes a head |
//!
//! Before anything is written the archive is verified whole: the manifest from the source Host's
//! keys bundle and identity pin ([`permguard_host::exports::verify`]); the bundle against the
//! manifest's digest and size; every object canonical and named by its digest; the objects of
//! each ledger exactly the closure of its refs' heads; every head statement on a ref the manifest
//! names; the counts the manifest's. Nothing an import writes replaces anything.
//!
//! Head statements are the source's evidence: counted and kept with an archive, never landed by
//! a re-home and never decoded as this Host's authority; the signed bundle digest is what makes
//! their bytes the source's.
//!
//! A re-home of several ledgers checks every name free first, then creates and fills them one by
//! one: a crash, or a ledger of the same name created meanwhile through the catalog, stops it
//! after some, never replacing anything. The same idempotency key resumes it within its 24
//! hours, each ledger's create replayed and its objects landed write-once. An import of the same
//! archive resumes it too, whatever its key: a ledger whose provenance names this
//! archive and its source ledger, and a head of which is not yet a root, was created and not
//! filled, and its objects and roots are landed (BUG-0390). A ledger it filled keeps its name
//! taken.

use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, LedgerId, ZoneId, host_id};
use std::collections::{BTreeMap, BTreeSet};

use permguard_core::authz::{Actor, operations};
use permguard_core::catalog::Selector;
use permguard_core::{ApiError, ErrorClass, Ledger, Provenance, Refusal, Zone, codes};
use permguard_host::exports::{self, Manifest};
use permguard_objects::Digest;
use permguard_objects::cbor::{self, Value};
use permguard_objects::object::{self, Object};
use serde::{Deserialize, Serialize};

use super::archives::{ArchiveStore, Keeping, Requested};
use super::exports::{Exports, OBJECT, STATEMENT};
use super::{CatalogFacade, zone_resource};

/// How an archive is imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Kept verbatim as immutable foreign evidence, never served.
    Archive,
    /// New ledgers under this Host's authority, their provenance recorded.
    ReHome,
}

impl Mode {
    /// The mode `text` names, as the wire spells it.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "archive" => Some(Self::Archive),
            "re-home" => Some(Self::ReHome),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::ReHome => "re-home",
        }
    }
}

/// What an import is handed.
pub struct Request<'a> {
    pub mode: Mode,
    /// The archive's name, or the one ledger's of a one-ledger archive re-homed.
    pub name: Option<&'a str>,
    /// The import's idempotency key, `Idempotency-Key` over REST, `idempotency_key` over gRPC:
    /// required, the name a retry resumes it by and its archive's provenance keeps (BUG-0187).
    pub idempotency: &'a Idempotency,
    pub archive: &'a [u8],
    /// The source Host's keys bundle: its manifest and items.
    pub bundle_manifest: &'a [u8],
    pub bundle_items: &'a [Vec<u8>],
    /// The source Host's identity pin.
    pub pin: &'a str,
}

impl Request<'_> {
    /// The import's key, as its archive's provenance keeps it.
    fn request_id(&self) -> &str {
        self.idempotency.given()
    }
}

/// An archive verified whole: its manifest, what its bundle carries per ledger, and the digest an
/// import records of it.
#[derive(Debug)]
struct Verified {
    manifest: Manifest,
    manifest_digest: String,
    /// Per ledger, in the manifest's order: its objects by digest.
    objects: Vec<BTreeMap<Digest, Vec<u8>>>,
}

/// What an archive kept as evidence records of itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveRecord {
    pub id: String,
    pub name: String,
    /// When it was imported, seconds since the Unix epoch.
    pub imported_at: u64,
    pub manifest_digest: String,
    /// In hex, as the manifest's provenance names it everywhere.
    #[serde(with = "host_id::hex")]
    pub source_host_id: HostId,
    pub source_zone_id: ZoneId,
    pub source_zone_name: String,
    pub ledgers: Vec<ArchivedLedger>,
}

/// One ledger an archive kept as evidence holds, by its source identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivedLedger {
    pub id: LedgerId,
    pub name: String,
    pub refs: u64,
    pub objects: u64,
    pub statements: u64,
}

/// An import as both transports answer it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Imported {
    pub mode: &'static str,
    pub manifest_digest: String,
    #[serde(with = "host_id::hex")]
    pub source_host_id: HostId,
    pub source_zone_id: ZoneId,
    /// The archive kept, for an `archive` import.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive: Option<ArchiveRecord>,
    /// The ledgers created, for a `re-home` import.
    pub ledgers: Vec<Ledger>,
}

fn invalid(detail: impl Into<String>) -> ApiError {
    ApiError::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        detail,
    )
}

fn conflict(detail: impl Into<String>) -> ApiError {
    ApiError::new(ErrorClass::Conflict, codes::catalog::NAME_TAKEN, detail)
}

fn internal(detail: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        ErrorClass::Internal,
        codes::common::INTERNAL,
        detail.to_string(),
    )
}

/// What verifies an archive's manifest envelope: [`permguard_host::exports::verify`] from the
/// source Host's keys bundle and pin, or a test's own key.
pub type Check<'a> = &'a (dyn Fn(&[u8]) -> Result<exports::Verified, String> + Sync);

/// Imports an archive into `zone` under `zones.write` and `policy.push` on it (WP-7.10): a zone
/// operation of the platform, which writes policy heads too, so `policy.push` is kept beside it.
#[tracing::instrument(name = "zone.import", skip_all)]
pub async fn import<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<super::ZoneRef<'z>>,
    request: Request<'_>,
) -> Result<Imported, Refusal> {
    let zone = zone.into();
    let check = |envelope: &[u8]| {
        exports::verify(
            envelope,
            request.bundle_manifest,
            request.bundle_items,
            request.pin,
        )
    };
    import_with(facade, actor, zone, &request, &check).await
}

/// [`import`], the manifest verified by `check`.
pub(crate) async fn import_with<'z>(
    facade: &CatalogFacade,
    actor: &Actor,
    zone: impl Into<super::ZoneRef<'z>>,
    request: &Request<'_>,
    check: Check<'_>,
) -> Result<Imported, Refusal> {
    let zone = zone.into();
    let zone = facade.resolve_zone(actor, operations::ZONES_WRITE, zone)?;
    facade.authorize(
        actor,
        operations::POLICY_PUSH,
        &zone_resource(zone.tenant, zone.id),
    )?;
    // Refused under a backup barrier like every catalog change, archive or re-home, before
    // anything is written (BUG-0208).
    if facade
        .mutations
        .as_ref()
        .is_some_and(|mutations| mutations.engine().quiesced())
    {
        return Err(ApiError::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            "a backup is being prepared: imports resume when it is finalized or aborted; \
             nothing was imported",
        )
        .into());
    }
    // Named, as every catalog change names it, and bounded as the Operations API bounds it: a retry
    // repeats it, and both modes answer a retry by it (BUG-0187).
    if request.idempotency.key()?.is_none() {
        return Err(invalid(
            "an import names its `Idempotency-Key`, which a retry repeats and its archive keeps",
        )
        .into());
    }
    let exports = facade.exports.as_deref().ok_or_else(|| {
        ApiError::new(
            ErrorClass::Unavailable,
            codes::common::UNAVAILABLE,
            "imports are not served: this plane composes no transfer of ledgers",
        )
    })?;
    let verified = verify(request, check)?;
    let _importing = exports.importing.lock().await;
    let imported = match request.mode {
        Mode::Archive => {
            // One request id names one import, whichever mode used it first and in whichever
            // zone (BUG-0187).
            refuse_if_rehomed(facade, actor, zone.tenant, request).await?;
            refuse_if_kept_elsewhere(exports.archives.as_ref(), &zone, request)?;
            let (record, replayed) = keep(exports.archives.as_ref(), &zone, request, &verified)?;
            // A retry answered with the archive it kept records nothing again.
            if !replayed {
                facade
                    .record(
                        "zone.archive_imported",
                        &super::target::zone(zone.tenant, zone.id),
                    )
                    .await?;
            }
            Imported {
                mode: Mode::Archive.as_str(),
                manifest_digest: verified.manifest_digest.clone(),
                source_host_id: verified.manifest.host_id,
                source_zone_id: verified.manifest.zone_id,
                archive: Some(record),
                ledgers: Vec::new(),
            }
        }
        Mode::ReHome => {
            let ledgers = rehome(facade, actor, exports, &zone, request, &verified).await?;
            Imported {
                mode: Mode::ReHome.as_str(),
                manifest_digest: verified.manifest_digest.clone(),
                source_host_id: verified.manifest.host_id,
                source_zone_id: verified.manifest.zone_id,
                archive: None,
                ledgers,
            }
        }
    };
    Ok(imported)
}

/// The archive `request` hands, verified whole before anything is written.
fn verify(request: &Request<'_>, check: Check<'_>) -> Result<Verified, ApiError> {
    let Ok(Value::Map(pairs)) = cbor::decode_canonical(request.archive) else {
        return Err(invalid("the archive is not a canonical CBOR map"));
    };
    let (envelope, bundle) = match pairs.as_slice() {
        [
            (Value::Int(1), Value::Bytes(envelope)),
            (Value::Int(2), Value::Bytes(bundle)),
        ] => (envelope, bundle),
        _ => return Err(invalid("the archive is not `{1 manifest, 2 bundle}`")),
    };
    let verified = check(envelope)
        .map_err(|error| invalid(format!("the archive does not verify: {error}")))?;
    let manifest = verified.manifest;
    if manifest.ledgers.is_empty() {
        return Err(invalid(
            "the archive holds no ledger: there is nothing to import",
        ));
    }
    if exports::bundle_digest(bundle) != manifest.bundle_digest
        || bundle.len() as u64 != manifest.bundle_bytes
    {
        return Err(invalid("the bundle is not the one the manifest binds"));
    }
    let Ok(Value::Array(entries)) = cbor::decode_canonical(bundle) else {
        return Err(invalid("the bundle is not a canonical CBOR array"));
    };
    let mut objects: Vec<BTreeMap<Digest, Vec<u8>>> = vec![BTreeMap::new(); manifest.ledgers.len()];
    let mut statements: Vec<BTreeSet<String>> = vec![BTreeSet::new(); manifest.ledgers.len()];
    for entry in entries {
        let Value::Map(fields) = entry else {
            return Err(invalid("a bundle entry is not a map"));
        };
        let mut index = None;
        let mut kind = None;
        let mut bytes = None;
        let mut named = None;
        for (key, value) in fields {
            match (key, value) {
                (Value::Int(1), Value::Int(at)) if index.is_none() => index = Some(at),
                (Value::Int(2), Value::Int(at)) if kind.is_none() => kind = Some(at),
                (Value::Int(3), Value::Bytes(at)) if bytes.is_none() => bytes = Some(at),
                (Value::Int(4), Value::Text(at)) if named.is_none() => named = Some(at),
                _ => {
                    return Err(invalid(
                        "a bundle entry holds an unknown or malformed label",
                    ));
                }
            }
        }
        let (Some(index), Some(kind), Some(bytes)) = (index, kind, bytes) else {
            return Err(invalid("a bundle entry misses a label"));
        };
        let index = usize::try_from(index)
            .ok()
            .filter(|index| *index < manifest.ledgers.len())
            .ok_or_else(|| invalid("a bundle entry names no ledger of the manifest"))?;
        match (kind, named) {
            (OBJECT, None) => {
                // Canonical or refused: the decoder takes no other encoding.
                object::decode(&bytes)
                    .map_err(|error| invalid(format!("a bundle object: {error}")))?;
                let digest = Digest::compute(&bytes);
                if objects[index].insert(digest.clone(), bytes).is_some() {
                    return Err(invalid(format!("the bundle carries {digest} twice")));
                }
            }
            (STATEMENT, Some(name)) => {
                if !manifest.ledgers[index]
                    .refs
                    .iter()
                    .any(|held| held.name == name)
                {
                    return Err(invalid(format!(
                        "a head statement attests `{name}`, which the manifest does not name"
                    )));
                }
                if !statements[index].insert(name.clone()) {
                    return Err(invalid(format!("the bundle attests `{name}` twice")));
                }
            }
            _ => return Err(invalid("a bundle entry is of no known kind")),
        }
    }
    for (index, ledger) in manifest.ledgers.iter().enumerate() {
        for held in &ledger.refs {
            permguard_objects::grammar::validate_ref_name(&held.name)
                .map_err(|error| invalid(format!("the ref `{}`: {error}", held.name)))?;
        }
        let reached = closure(&objects[index], ledger.refs.iter().map(|held| &held.head)).map_err(
            |missing| {
                invalid(format!(
                    "the ledger `{}` reaches {missing}, which the bundle does not carry",
                    ledger.name
                ))
            },
        )?;
        if reached.len() != objects[index].len() {
            return Err(invalid(format!(
                "the bundle carries objects no ref of `{}` reaches",
                ledger.name
            )));
        }
        if ledger.objects != objects[index].len() as u64
            || ledger.statements != statements[index].len() as u64
        {
            return Err(invalid(format!(
                "the bundle's counts of `{}` are not the manifest's",
                ledger.name
            )));
        }
    }
    Ok(Verified {
        manifest_digest: Digest::compute(envelope).to_string(),
        manifest,
        objects,
    })
}

/// Every object `heads` reach through `objects`, or the first digest they reach and it lacks.
fn closure<'a>(
    objects: &BTreeMap<Digest, Vec<u8>>,
    heads: impl Iterator<Item = &'a Digest>,
) -> Result<BTreeSet<Digest>, Digest> {
    let mut reached = BTreeSet::new();
    let mut queue: Vec<Digest> = heads.cloned().collect();
    while let Some(digest) = queue.pop() {
        if !reached.insert(digest.clone()) {
            continue;
        }
        let bytes = objects.get(&digest).ok_or_else(|| digest.clone())?;
        // Decoded once already: an object here is canonical.
        match object::decode(bytes) {
            Ok(Object::Commit(commit)) => {
                queue.push(commit.tree);
                queue.push(commit.manifest);
                queue.extend(commit.predecessors);
            }
            Ok(Object::Tree(tree)) => queue.extend(tree.entries.into_iter().map(|e| e.digest)),
            Ok(Object::Blob(_)) | Err(_) => {}
        }
    }
    Ok(reached)
}

/// Keeps the archive verbatim as foreign evidence: never a ledger, never served. Answers the
/// record, and whether it was kept by an earlier request this one retries.
fn keep(
    archives: &dyn ArchiveStore,
    zone: &Zone,
    request: &Request<'_>,
    verified: &Verified,
) -> Result<(ArchiveRecord, bool), Refusal> {
    let manifest = &verified.manifest;
    let name = match (request.name, manifest.ledgers.as_slice()) {
        (Some(name), _) => name.to_owned(),
        (None, [only]) => only.name.clone(),
        (None, _) => manifest.zone_name.clone(),
    };
    crate::catalog::validate_name(&name).map_err(super::catalog_refusal)?;
    let asked = Requested {
        request_id: request.request_id().to_owned(),
        name: name.clone(),
        manifest_digest: verified.manifest_digest.clone(),
    };
    let id = permguard_host::api::replay::mint_id().map_err(|_| internal("no archive id"))?;
    let record = ArchiveRecord {
        id: id.clone(),
        name,
        imported_at: permguard_core::time::unix_now(),
        manifest_digest: verified.manifest_digest.clone(),
        source_host_id: manifest.host_id,
        source_zone_id: manifest.zone_id,
        source_zone_name: manifest.zone_name.clone(),
        ledgers: manifest
            .ledgers
            .iter()
            .map(|ledger| ArchivedLedger {
                id: ledger.id,
                name: ledger.name.clone(),
                refs: ledger.refs.len() as u64,
                objects: ledger.objects,
                statements: ledger.statements,
            })
            .collect(),
    };
    match archives
        .keep(zone.tenant, zone.id, request.archive, &asked, &record)
        .map_err(internal)?
    {
        Keeping::Kept => Ok((record, false)),
        // A retry is answered with what the first request kept; the id asking anything else is
        // another request under a reused id (BUG-0187).
        Keeping::Requested(kept, held) if held == asked => Ok((*kept, true)),
        Keeping::Requested(kept, _) => Err(ApiError::new(
            ErrorClass::Conflict,
            codes::iam::IDEMPOTENCY_CONFLICT,
            format!(
                "the request `{}` already kept the archive `{}` of another import: a new import \
                 names a new idempotency key",
                request.request_id(),
                kept.name
            ),
        )
        .into()),
        Keeping::Named => Err(conflict(format!(
            "the zone `{}` keeps an archive named `{}`: name the import otherwise",
            zone.name, record.name
        ))
        .into()),
    }
}

/// The refusal of an `archive` import whose key a re-home already used: a re-home journals
/// its id per ledger, as the parts of its request, and the journal refuses a part asked for
/// anything else, so asking it for the first part with this archive's request finds the re-home
/// (BUG-0187). A part is a key no caller's can be, so what a plain change journalled,
/// `{id}#0` included, is never taken for a re-home (BUG-0349).
async fn refuse_if_rehomed(
    facade: &CatalogFacade,
    actor: &Actor,
    tenant: permguard_core::identifier::Tenant,
    request: &Request<'_>,
) -> Result<(), Refusal> {
    let probe = super::Change {
        idempotency: request.idempotency,
        tenant,
        request: serde_json::json!({ "archive": request.request_id() }),
        name: None,
        part: Some(0),
    };
    match facade
        .replayed::<Ledger>(actor, super::REHOME_LEDGER, &probe)
        .await
    {
        Ok(None) => Ok(()),
        Ok(Some(ledger)) => Err(reused_by_rehome(request.request_id(), &ledger.name)),
        Err(Refusal::Api(error)) if error.code() == codes::iam::IDEMPOTENCY_CONFLICT => {
            Err(reused_by_rehome(request.request_id(), "another ledger"))
        }
        Err(other) => Err(other),
    }
}

/// The refusal of an import whose key an archive kept in another zone: the store keeps one
/// archive a request id in each zone, and an import asks them all, so one id names one import
/// across the zones (BUG-0187). The archive is another zone's, and is not named.
fn refuse_if_kept_elsewhere(
    archives: &dyn ArchiveStore,
    zone: &Zone,
    request: &Request<'_>,
) -> Result<(), Refusal> {
    let elsewhere = archives
        .zones_keeping(zone.tenant, request.request_id())
        .map_err(internal)?
        .iter()
        .any(|held| *held != zone.id);
    if elsewhere {
        return Err(ApiError::new(
            ErrorClass::Conflict,
            codes::iam::IDEMPOTENCY_CONFLICT,
            format!(
                "the request `{}` already kept an archive of another import: a new import names \
                 a new idempotency key",
                request.request_id()
            ),
        )
        .into());
    }
    Ok(())
}

/// `409 idempotency_conflict`: the key already named a re-home.
fn reused_by_rehome(request_id: &str, what: &str) -> Refusal {
    ApiError::new(
        ErrorClass::Conflict,
        codes::iam::IDEMPOTENCY_CONFLICT,
        format!(
            "the request `{request_id}` already re-homed `{what}`: a new import names a new \
             idempotency key"
        ),
    )
    .into()
}

/// Whether `ledger` is one a re-home of this archive's `source` created and did not fill: its
/// provenance this archive's and that ledger's, and a head of the source not yet kept as a root,
/// which a re-home does last, once the head's closure landed (BUG-0390).
fn unfilled(
    exports: &Exports,
    zone: &Zone,
    ledger: &Ledger,
    verified: &Verified,
    source: &exports::ExportedLedger,
) -> Result<bool, Refusal> {
    let Some(provenance) = &ledger.provenance else {
        return Ok(false);
    };
    if provenance.manifest_digest != verified.manifest_digest
        || provenance.source_ledger_id != source.id
    {
        return Ok(false);
    }
    let roots = exports
        .ledgers
        .ledger(zone.tenant, zone.id, ledger.id)
        .roots()
        .map_err(internal)?;
    Ok(source.refs.iter().any(|named| !roots.contains(&named.head)))
}

/// Whether `ledger` is a re-homed one its re-home has not filled yet (BUG-0390): a head its
/// catalog provenance names is not kept as a root in `store`, which a re-home keeps last, once the
/// head's closure landed. One read of the roots, never a walk of the objects; a ledger created
/// here, or one re-homed before its provenance recorded its heads, is never incomplete.
pub(crate) fn incomplete(
    store: &dyn crate::store::LedgerStore,
    ledger: &Ledger,
) -> Result<bool, crate::store::StoreError> {
    let Some(provenance) = ledger
        .provenance
        .as_ref()
        .filter(|provenance| !provenance.heads.is_empty())
    else {
        return Ok(false);
    };
    let roots: BTreeSet<String> = store.roots()?.iter().map(ToString::to_string).collect();
    Ok(provenance
        .heads
        .iter()
        .any(|named| !roots.contains(&named.head)))
}

/// Creates a ledger per source ledger, its provenance recorded, and lands its objects.
async fn rehome(
    facade: &CatalogFacade,
    actor: &Actor,
    exports: &Exports,
    zone: &Zone,
    request: &Request<'_>,
    verified: &Verified,
) -> Result<Vec<Ledger>, Refusal> {
    let manifest = &verified.manifest;
    // One request id names one import, whichever mode used it first and in whichever zone
    // (BUG-0187).
    if let Some((record, _)) = exports
        .archives
        .kept_by(zone.tenant, zone.id, request.request_id())
        .map_err(internal)?
    {
        return Err(ApiError::new(
            ErrorClass::Conflict,
            codes::iam::IDEMPOTENCY_CONFLICT,
            format!(
                "the request `{}` already kept the archive `{}`: a new import names a new \
                 idempotency key",
                request.request_id(),
                record.name
            ),
        )
        .into());
    }
    refuse_if_kept_elsewhere(exports.archives.as_ref(), zone, request)?;
    if request.name.is_some() && manifest.ledgers.len() != 1 {
        return Err(invalid(
            "a name re-homes a one-ledger archive: the ledgers of a zone keep their names",
        )
        .into());
    }
    let names: Vec<String> = manifest
        .ledgers
        .iter()
        .map(|ledger| {
            request
                .name
                .map_or_else(|| ledger.name.clone(), str::to_owned)
        })
        .collect();
    // Each ledger is a part of the request, journalled apart from every id a caller names
    // (BUG-0349).
    let change = |index: usize| super::Change {
        idempotency: request.idempotency,
        tenant: zone.tenant,
        request: serde_json::json!({
            "zone": zone.id,
            "name": names[index],
            "imported": verified.manifest_digest,
            "ledger": manifest.ledgers[index].id,
        }),
        name: Some(&names[index]),
        part: Some(index),
    };
    // What this request already created, a retry's to resume rather than to refuse.
    let mut replayed = Vec::new();
    for index in 0..names.len() {
        replayed.push(
            facade
                .replayed(actor, super::REHOME_LEDGER, &change(index))
                .await?,
        );
    }
    // Every other name free before anything is written; what the catalog creates meanwhile, or a
    // crash, can still stop the loop below after some (see the module's note).
    let held = facade
        .catalog
        .list_ledgers(zone.tenant, &Selector::Id(zone.id))
        .map_err(super::catalog_refusal)?;
    for (index, replayed) in replayed.iter_mut().enumerate() {
        if replayed.is_some() {
            continue;
        }
        let Some(ledger) = held.iter().find(|ledger| ledger.name == names[index]) else {
            continue;
        };
        // A ledger a re-home of this archive created and did not fill (BUG-0390): resumed, as
        // the request that created it would be, whatever request id names this one.
        if unfilled(exports, zone, ledger, verified, &manifest.ledgers[index])? {
            tracing::warn!(
                event.name = "zone.import_resumed",
                component = "control-plane",
                zone = %zone.id,
                ledger = %ledger.id,
                "a re-home of this archive created the ledger and did not fill it: resumed"
            );
            *replayed = Some(ledger.clone());
            continue;
        }
        return Err(conflict(format!(
            "the zone `{}` holds a ledger named `{}`: an import never replaces one",
            zone.name, names[index]
        ))
        .into());
    }
    let mut created: Vec<Ledger> = Vec::new();
    let stopped = |created: &[Ledger]| {
        if !created.is_empty() {
            tracing::warn!(
                event.name = "zone.import_stopped",
                component = "control-plane",
                zone = %zone.id,
                created = %created.iter().map(|ledger| ledger.name.as_str()).collect::<Vec<_>>().join(","),
                "a re-home stopped after creating some ledgers: an import of the same archive \
                 resumes it"
            );
        }
    };
    for (index, (source, done)) in manifest.ledgers.iter().zip(replayed).enumerate() {
        let provenance = Provenance {
            manifest_digest: verified.manifest_digest.clone(),
            source_host_id: manifest.host_id,
            source_zone_id: manifest.zone_id,
            source_ledger_id: source.id,
            exported_at: manifest.exported_at,
            heads: source
                .refs
                .iter()
                .map(|named| permguard_core::ImportedHead {
                    r#ref: named.name.clone(),
                    head: named.head.to_string(),
                })
                .collect(),
        };
        let outcome = match done {
            Some(done) => Ok(done),
            None => {
                super::ledgers::create_rehomed(
                    facade,
                    actor,
                    zone,
                    &names[index],
                    &provenance,
                    change(index),
                )
                .await
            }
        };
        let ledger = match outcome {
            Ok(ledger) => ledger,
            Err(refused) => {
                stopped(&created);
                return Err(refused);
            }
        };
        // The objects, write-once: a retry after a crash lands what the first did not.
        let store = exports.ledgers.ledger(zone.tenant, zone.id, ledger.id);
        for bytes in verified.objects[index].values() {
            if let Err(error) = store.publish_object(bytes) {
                stopped(&created);
                return Err(internal(error).into());
            }
        }
        // The source's heads kept as roots once their closure landed (BUG-0185): the imported
        // history stays while the ledger exists, whatever an operator pushes, never swept as
        // unreachable.
        let heads: Vec<_> = source.refs.iter().map(|named| named.head.clone()).collect();
        if let Err(error) = store.keep_roots(&heads) {
            stopped(&created);
            return Err(internal(error).into());
        }
        created.push(Ledger::public(ledger));
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use crate::catalog::Catalog as _;
    use crate::catalog::files::FileCatalog;
    use permguard_core::Disclosure;
    use permguard_core::authz::{ActorContext, Authentication, Principal};
    use permguard_core::domains::protected;
    use permguard_objects::cose::Sign1;

    use super::super::archives::FileArchives;
    use super::super::archives::files::{ARCHIVE, ARCHIVES};
    use super::super::exports::{self as exporting, Exports};
    use super::*;
    use crate::store::LedgerStore as _;
    use permguard_core::identifier::{LedgerId, ZoneId};

    /// A source with one ledger exported, and a target zone to import it into.
    struct Fixture {
        archive: Vec<u8>,
        ring: crate::handles::TestRing,
        source_ledger: Ledger,
        target: CatalogFacade,
        zone: Zone,
        root: std::path::PathBuf,
    }

    fn actor() -> Actor {
        Actor::Authenticated(ActorContext::new(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/operator",
            )
            .expect("a principal"),
            Authentication::Certificate,
            None,
        ))
    }

    fn fixture(tag: &str) -> Fixture {
        let source = exporting::tests::fixture(&format!("{tag}-source"), 1 << 20);
        let exported = source
            .exports
            .archive(&source.zone, std::slice::from_ref(&source.ledger))
            .expect("exported");
        let root = std::env::temp_dir().join(format!(
            "permguard-import-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let catalog = Arc::new(FileCatalog::new(root.join("zones")));
        let zone = catalog
            .create_zone("target", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        let ring = crate::handles::ring_for_tests();
        let ledgers: Arc<dyn crate::store::Ledgers> =
            Arc::new(crate::store::FileLedgers::new(root.join("zones")));
        let target = CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: crate::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: Some(crate::handles::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            catalog,
            recorder: None,
            disclosure: Disclosure::Full,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            ledgers: Some(Arc::clone(&ledgers)),
            exports: Some(Arc::new(Exports::new(
                ledgers,
                Arc::new(FileArchives::new(root.join("zones"))),
                crate::handles::export_signer_for_tests(ring),
                HostId::from_bytes([9; 16]),
                1 << 20,
            ))),
            witness: None,
        };
        Fixture {
            archive: exported.archive,
            ring: Arc::clone(&source.ring),
            source_ledger: source.ledger,
            target,
            zone,
            root,
        }
    }

    /// Verifies a manifest under the source's own ring: what the keys bundle and pin do in a
    /// deployment, which `exports::verify` is tested for in the Host.
    fn under(
        ring: &crate::handles::TestRing,
    ) -> impl Fn(&[u8]) -> Result<exports::Verified, String> + Sync + '_ {
        move |envelope: &[u8]| {
            let jwk = ring
                .public_keys()
                .map_err(|error| error.to_string())?
                .into_iter()
                .next()
                .ok_or("no key")?;
            let (suite, public) =
                permguard_host::keys::bundle::public_of(&jwk).ok_or("no public key")?;
            let payload = Sign1::decode(envelope)
                .map_err(|error| error.to_string())?
                .verify(suite, &public, protected::LEDGER_EXPORT)
                .map_err(|error| error.to_string())?
                .to_vec();
            let manifest = Manifest::decode(&payload)?;
            Ok(exports::Verified {
                host_id: manifest.host_id,
                manifest,
            })
        }
    }

    fn request<'a>(
        fixture: &'a Fixture,
        mode: Mode,
        name: Option<&'a str>,
        id: &'a str,
    ) -> Request<'a> {
        Request {
            mode,
            name,
            // A test's request lives as long as the test: its key with it.
            idempotency: Box::leak(Box::new(Idempotency::keyed(id))),
            archive: &fixture.archive,
            bundle_manifest: &[],
            bundle_items: &[],
            pin: "",
        }
    }

    fn status(refused: Refusal) -> u16 {
        match refused {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => error.http_status(),
            Refusal::Denied(denial) => denial.http_status(),
        }
    }

    /// WP-7.10: an `archive` import keeps the archive verbatim as foreign evidence under a name:
    /// no ledger is created, nothing is served, and a name the zone keeps is refused while
    /// another is a second archive.
    #[tokio::test]
    async fn an_archive_import_under_a_backup_barrier_is_refused_and_writes_nothing() {
        let mut fixture = fixture("archive-barrier");
        let check = under(&fixture.ring);
        // The file engine itself, which raises the barrier, behind the handle the facade runs on.
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &fixture.root.join("barrier-host"),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a volume");
        let engine = Arc::new(
            permguard_host::operations::mutation::Mutations::open_offline(
                &volume,
                permguard_host::audit::REGISTRY,
                "test",
            )
            .expect("the engine opens"),
        );
        fixture.target.mutations = Some(permguard_host::composition::MutationHandle::new(
            Arc::clone(&engine),
            crate::catalog::CATALOG_DOMAIN,
        ));
        engine
            .quiesce(
                std::time::Instant::now() + std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(1),
            )
            .expect("the barrier");
        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, None, "r-1"),
            &check,
        )
        .await
        .expect_err("held by the barrier (BUG-0208)");
        assert!(format!("{refused:?}").contains("backup"), "{refused:?}");
        assert!(
            !fixture
                .root
                .join("zones")
                .join("tenants")
                .join("platform")
                .join("zones")
                .join(fixture.zone.id.to_string())
                .join(ARCHIVES)
                .exists(),
            "nothing written"
        );
        engine.release();
        import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, None, "r-1"),
            &check,
        )
        .await
        .expect("imported once the barrier lowers");
    }

    #[tokio::test]
    async fn an_archive_import_keeps_the_archive_and_creates_no_ledger() {
        let fixture = fixture("archive");
        let check = under(&fixture.ring);
        let imported = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, None, "r-1"),
            &check,
        )
        .await
        .expect("imported");
        let record = imported.archive.expect("an archive");
        assert_eq!(record.name, fixture.source_ledger.name);
        assert_eq!(record.ledgers[0].id, fixture.source_ledger.id);
        assert_eq!(record.source_host_id, HostId::from_bytes([7; 16]));
        assert!(imported.ledgers.is_empty());
        let kept = std::fs::read(
            fixture
                .root
                .join("zones")
                .join("tenants")
                .join("platform")
                .join("zones")
                .join(fixture.zone.id.to_string())
                .join(ARCHIVES)
                .join(&record.id)
                .join(ARCHIVE),
        )
        .expect("kept");
        assert_eq!(kept, fixture.archive, "verbatim");
        assert!(
            fixture
                .target
                .catalog
                .list_ledgers(
                    permguard_core::identifier::Tenant::Platform,
                    &Selector::Id(fixture.zone.id)
                )
                .expect("listed")
                .is_empty(),
            "never a ledger of the target"
        );

        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, None, "r-2"),
            &check,
        )
        .await
        .expect_err("the name is kept");
        assert_eq!(status(refused), 409);
        import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, Some("evidence-2"), "r-3"),
            &check,
        )
        .await
        .expect("another name");
        let held = FileArchives::new(fixture.root.join("zones"))
            .archived(
                permguard_core::identifier::Tenant::Platform,
                fixture.zone.id,
            )
            .expect("listed");
        assert_eq!(held.len(), 2);
    }

    /// BUG-0187: an archive import answers a retry by its idempotency key: the same request is
    /// answered with the archive it kept, and keeps no second one; the same key asking another
    /// name is `409 idempotency_conflict`; no key, or one out of bounds, is `400` in both modes,
    /// nothing kept.
    #[tokio::test]
    async fn an_archive_import_is_answered_by_its_request_id() {
        let fixture = fixture("archive-retry");
        let check = under(&fixture.ring);
        let first = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, None, "rid-1"),
            &check,
        )
        .await
        .expect("imported")
        .archive
        .expect("an archive");
        let retried = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, None, "rid-1"),
            &check,
        )
        .await
        .expect("the retry is answered")
        .archive
        .expect("an archive");
        assert_eq!(retried, first, "the same archive, by the same id");

        let reused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, Some("evidence-two"), "rid-1"),
            &check,
        )
        .await
        .expect_err("another import under the same id");
        assert_eq!(status(reused), 409);

        for mode in [Mode::Archive, Mode::ReHome] {
            for id in ["", "a\u{7}b"] {
                let refused = import_with(
                    &fixture.target,
                    &actor(),
                    &fixture.zone.id.to_string(),
                    &request(&fixture, mode, Some("evidence-three"), id),
                    &check,
                )
                .await
                .expect_err("no usable idempotency key");
                assert_eq!(status(refused), 400, "{mode:?} {id:?}");
            }
        }
        let held = FileArchives::new(fixture.root.join("zones"))
            .archived(
                permguard_core::identifier::Tenant::Platform,
                fixture.zone.id,
            )
            .expect("listed");
        assert_eq!(held.len(), 1, "one archive kept: {held:?}");
    }

    /// BUG-0187: one idempotency key names one import, whichever mode used it first: an id a re-home
    /// used is `409 idempotency_conflict` to an archive import, keeping nothing, and an id an archive
    /// used is the same to a re-home, creating no ledger.
    #[tokio::test]
    async fn an_import_id_is_never_reused_across_modes() {
        let fixture = fixture("import-id-across-modes");
        let check = under(&fixture.ring);
        import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::ReHome, Some("rehomed"), "shared-1"),
            &check,
        )
        .await
        .expect("re-homed");
        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, Some("kept"), "shared-1"),
            &check,
        )
        .await
        .expect_err("the id named a re-home");
        assert_eq!(status(refused), 409);
        assert!(
            FileArchives::new(fixture.root.join("zones"))
                .archived(
                    permguard_core::identifier::Tenant::Platform,
                    fixture.zone.id
                )
                .expect("listed")
                .is_empty(),
            "no archive kept"
        );

        import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, Some("kept"), "shared-2"),
            &check,
        )
        .await
        .expect("kept");
        let ledgers_before = fixture
            .target
            .catalog
            .list_ledgers(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(fixture.zone.id),
            )
            .expect("listed")
            .len();
        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::ReHome, Some("rehomed-two"), "shared-2"),
            &check,
        )
        .await
        .expect_err("the id named an archive");
        assert_eq!(status(refused), 409);
        assert_eq!(
            fixture
                .target
                .catalog
                .list_ledgers(
                    permguard_core::identifier::Tenant::Platform,
                    &Selector::Id(fixture.zone.id)
                )
                .expect("listed")
                .len(),
            ledgers_before,
            "no ledger created"
        );
    }

    /// The code a refusal answers.
    fn code(refused: &Refusal) -> &'static str {
        match refused {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => error.code(),
            Refusal::Denied(_) => "denied",
        }
    }

    /// BUG-0187: one idempotency key names one import across the zones: an id an archive kept in one
    /// zone is `409 idempotency_conflict` to an archive import or a re-home in another, keeping and
    /// creating nothing there, and an id a re-home used in one zone is the same to an archive in
    /// another; the first import is still answered to its retry.
    #[tokio::test]
    async fn an_import_id_is_never_reused_across_zones() {
        let fixture = fixture("import-id-across-zones");
        let check = under(&fixture.ring);
        let other = fixture
            .target
            .catalog
            .create_zone("another", permguard_core::identifier::Tenant::Platform)
            .expect("another zone");
        let import = |zone: &str, mode: Mode, name: &'static str, id: &'static str| {
            let (fixture, check, zone) = (&fixture, &check, zone.to_owned());
            async move {
                import_with(
                    &fixture.target,
                    &actor(),
                    &zone,
                    &request(fixture, mode, Some(name), id),
                    check,
                )
                .await
            }
        };
        let archives = FileArchives::new(fixture.root.join("zones"));
        let ledgers_of = |zone: ZoneId| {
            fixture
                .target
                .catalog
                .list_ledgers(
                    permguard_core::identifier::Tenant::Platform,
                    &Selector::Id(zone),
                )
                .expect("listed")
                .len()
        };

        let first = import(
            &fixture.zone.id.to_string(),
            Mode::Archive,
            "evidence",
            "rid-a",
        )
        .await
        .expect("kept")
        .archive
        .expect("an archive");
        for (mode, name) in [
            (Mode::Archive, "evidence"),
            (Mode::Archive, "evidence-two"),
            (Mode::ReHome, "rehomed"),
        ] {
            let refused = import(&other.id.to_string(), mode, name, "rid-a")
                .await
                .expect_err("the id kept an archive in another zone");
            assert_eq!(status(refused.clone()), 409, "{mode:?} {name}");
            assert_eq!(
                code(&refused),
                codes::iam::IDEMPOTENCY_CONFLICT,
                "{refused:?}"
            );
            assert!(
                !format!("{refused:?}").contains(&first.name),
                "another zone's archive is not named: {refused:?}"
            );
        }
        assert!(
            archives
                .archived(permguard_core::identifier::Tenant::Platform, other.id)
                .expect("listed")
                .is_empty(),
            "no archive kept in the other zone"
        );
        assert_eq!(
            ledgers_of(other.id),
            0,
            "no ledger created in the other zone"
        );
        let retried = import(
            &fixture.zone.id.to_string(),
            Mode::Archive,
            "evidence",
            "rid-a",
        )
        .await
        .expect("the first import is answered to its retry")
        .archive
        .expect("an archive");
        assert_eq!(retried, first);

        import(
            &fixture.zone.id.to_string(),
            Mode::ReHome,
            "rehomed",
            "rid-b",
        )
        .await
        .expect("re-homed");
        let refused = import(
            &other.id.to_string(),
            Mode::Archive,
            "evidence-three",
            "rid-b",
        )
        .await
        .expect_err("the id re-homed a ledger in another zone");
        assert_eq!(
            code(&refused),
            codes::iam::IDEMPOTENCY_CONFLICT,
            "{refused:?}"
        );
        assert!(
            archives
                .archived(permguard_core::identifier::Tenant::Platform, other.id)
                .expect("listed")
                .is_empty()
        );
    }

    /// BUG-0349: an id and the same id followed by `#0` are two requests. A plain ledger create
    /// under `cc#0` refuses neither an archive import nor a re-home under `cc`; the refusal that
    /// names a re-home is given when a re-home used the id.
    #[tokio::test]
    async fn a_plain_create_id_with_a_part_suffix_is_not_an_import() {
        let fixture = fixture("import-id-part-suffix");
        let check = under(&fixture.ring);
        for (id, name) in [("cc#0", "plain-cc"), ("dd#0", "plain-dd")] {
            super::super::ledgers::create(
                &fixture.target,
                &actor(),
                &fixture.zone.id.to_string(),
                name,
                &permguard_core::idempotency::Idempotency::keyed(id),
            )
            .await
            .expect("a plain create");
        }
        let kept = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, Some("evidence-cc"), "cc"),
            &check,
        )
        .await
        .expect("kept: no import used `cc`");
        assert_eq!(kept.archive.expect("an archive").name, "evidence-cc");
        let rehomed = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::ReHome, Some("rehomed-dd"), "dd"),
            &check,
        )
        .await
        .expect("re-homed: no import used `dd`");
        assert_eq!(rehomed.ledgers.len(), 1);

        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::Archive, Some("evidence-dd"), "dd"),
            &check,
        )
        .await
        .expect_err("a re-home used `dd`");
        assert_eq!(code(&refused), codes::iam::IDEMPOTENCY_CONFLICT);
        assert!(
            format!("{refused:?}").contains("the request `dd` already re-homed"),
            "{refused:?}"
        );
        // The plain create under `dd#0` is still its own change: its retry learns its answer.
        let again = super::super::ledgers::create(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            "plain-dd",
            &permguard_core::idempotency::Idempotency::keyed("dd#0"),
        )
        .await
        .expect("the plain create learns its own first answer");
        assert_eq!(again.name, "plain-dd");
    }

    /// WP-7.10: a `re-home` import creates a new ledger under this Host, its provenance in its
    /// catalog record, its objects landed and no ref, so it serves only once an operator pushes;
    /// a name the zone holds is refused before anything is written.
    #[tokio::test]
    async fn a_rehome_import_creates_a_new_ledger_with_its_provenance_and_no_ref() {
        let fixture = fixture("rehome");
        let check = under(&fixture.ring);
        let imported = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::ReHome, None, "r-1"),
            &check,
        )
        .await
        .expect("imported");
        let ledger = &imported.ledgers[0];
        assert_ne!(ledger.id, fixture.source_ledger.id, "a new identifier");
        assert_eq!(ledger.name, fixture.source_ledger.name);
        let provenance = ledger.provenance.as_ref().expect("its provenance");
        assert_eq!(provenance.source_ledger_id, fixture.source_ledger.id);
        assert_eq!(provenance.manifest_digest, imported.manifest_digest);
        assert_eq!(provenance.source_host_id, HostId::from_bytes([7; 16]));
        assert_eq!(imported.mode, "re-home");
        assert!(provenance.exported_at > 1_700_000_000);
        assert_eq!(provenance.source_zone_id, imported.source_zone_id);
        // A retry of the same request resumes, never refuses: the same ledger, its objects whole.
        let again = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::ReHome, None, "r-1"),
            &check,
        )
        .await
        .expect("a retry");
        assert_eq!(again.ledgers[0].id, ledger.id);
        let read = fixture
            .target
            .catalog
            .get_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(fixture.zone.id),
                &Selector::Id(ledger.id),
            )
            .expect("in the catalog");
        assert_eq!(read.provenance.as_ref(), Some(provenance));
        let store = crate::store::FileObjectStore::new(
            fixture
                .root
                .join("zones")
                .join("tenants")
                .join("platform")
                .join("zones")
                .join(fixture.zone.id.to_string())
                .join("ledgers")
                .join(ledger.id.to_string()),
        );
        assert_eq!(store.list_objects().expect("listed").len(), 4);
        assert!(
            store.list_refs().expect("listed").is_empty(),
            "no ref until a push"
        );
        // BUG-0185: the source's heads are kept as roots, so the sweep keeps what they reach.
        let roots = store.roots().expect("read");
        assert!(!roots.is_empty(), "the source's heads are roots");
        assert_eq!(
            crate::gc::reachable(&store).expect("walked").len(),
            4,
            "every imported object is reached from the roots"
        );

        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::ReHome, None, "r-2"),
            &check,
        )
        .await
        .expect_err("the name is taken");
        assert_eq!(status(refused), 409);
        let again = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &request(&fixture, Mode::ReHome, Some("release-copy"), "r-3"),
            &check,
        )
        .await
        .expect("another name");
        assert_ne!(again.ledgers[0].id, ledger.id);
    }

    /// BUG-0390: a re-home stopped after creating its ledger, before its objects and roots landed,
    /// is resumed by an import of the same archive under a new request id; a ledger it filled, or
    /// one of the same name it did not create, keeps the name taken.
    #[tokio::test]
    async fn an_import_of_the_same_archive_resumes_a_rehome_stopped_before_its_objects() {
        let fixture = fixture("rehome-stopped");
        let check = under(&fixture.ring);
        let (held, check) = (&fixture, &check);
        let import = move |name: Option<&'static str>, id: &'static str| async move {
            import_with(
                &held.target,
                &actor(),
                &held.zone.id.to_string(),
                &request(held, Mode::ReHome, name, id),
                check,
            )
            .await
        };
        let imported = import(None, "r-1").await.expect("imported");
        let ledger = imported.ledgers[0].clone();
        let directory = fixture
            .root
            .join("zones")
            .join("tenants")
            .join("platform")
            .join("zones")
            .join(fixture.zone.id.to_string())
            .join("ledgers")
            .join(ledger.id.to_string());
        // What a crash right after the ledger's create leaves: the record, no object, no root.
        for kept in ["objects", "roots"] {
            std::fs::remove_dir_all(directory.join(kept)).expect("removed");
        }
        let store = crate::store::FileObjectStore::new(&directory);
        assert!(store.roots().expect("read").is_empty());

        let resumed = import(None, "r-2").await.expect("resumed");
        assert_eq!(resumed.ledgers.len(), 1);
        assert_eq!(resumed.ledgers[0].id, ledger.id, "the ledger it created");
        assert_eq!(store.list_objects().expect("listed").len(), 4);
        assert!(!store.roots().expect("read").is_empty(), "its heads kept");
        assert_eq!(
            crate::gc::reachable(&store).expect("walked").len(),
            4,
            "the imported history whole"
        );

        let refused = import(None, "r-3")
            .await
            .expect_err("filled: the name is taken");
        assert_eq!(status(refused), 409);
        fixture
            .target
            .catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(fixture.zone.id),
                "plain",
            )
            .expect("a ledger of the catalog");
        let refused = import(Some("plain"), "r-4")
            .await
            .expect_err("not this archive's: the name is taken");
        assert_eq!(status(refused), 409);
    }

    /// BUG-0390: a ledger a re-home created and did not fill is answered `import_incomplete` by
    /// `GetLedger` and `ListLedgers`, beside an ordinary ledger that is not; the same import run
    /// again fills it, and it is answered as any other ledger.
    #[tokio::test]
    async fn a_ledger_its_rehome_did_not_fill_is_answered_incomplete_until_it_is_filled() {
        let fixture = fixture("rehome-incomplete");
        let check = under(&fixture.ring);
        let (held, check) = (&fixture, &check);
        let import = move |id: &'static str| async move {
            import_with(
                &held.target,
                &actor(),
                &held.zone.id.to_string(),
                &request(held, Mode::ReHome, None, id),
                check,
            )
            .await
        };
        let told = |name: String| {
            let facade = &fixture.target;
            let zone = fixture.zone.id;
            move || {
                let got =
                    super::super::ledgers::get_served(facade, &actor(), &zone.to_string(), &name)
                        .expect("got")
                        .ledger
                        .import_incomplete;
                let listed = super::super::ledgers::list(
                    facade,
                    &actor(),
                    &zone.to_string(),
                    super::super::ListWindow::of(None, None),
                )
                .expect("listed")
                .into_iter()
                .find(|ledger| ledger.name == name)
                .expect("listed")
                .import_incomplete;
                assert_eq!(got, listed, "get and list agree");
                got
            }
        };
        let ledger = import("r-1").await.expect("imported").ledgers[0].clone();
        fixture
            .target
            .catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(fixture.zone.id),
                "plain",
            )
            .expect("a ledger of the catalog");
        let imported = told(ledger.name.clone());
        let plain = told("plain".to_owned());
        assert!(!imported(), "a filled ledger is an ordinary one");
        assert!(!plain());

        // What a crash right after the ledger's create leaves: the record, no object, no root.
        let directory = fixture
            .root
            .join("zones")
            .join("tenants")
            .join("platform")
            .join("zones")
            .join(fixture.zone.id.to_string())
            .join("ledgers")
            .join(ledger.id.to_string());
        for kept in ["objects", "roots"] {
            std::fs::remove_dir_all(directory.join(kept)).expect("removed");
        }
        assert!(imported(), "not filled: answered incomplete");
        assert!(!plain(), "the other ledger stays ordinary");
        let wire = serde_json::to_value(
            super::super::ledgers::get_served(
                &fixture.target,
                &actor(),
                &fixture.zone.id.to_string(),
                &ledger.name,
            )
            .expect("got"),
        )
        .expect("serializes");
        assert_eq!(wire["import_incomplete"], true, "{wire}");
        assert_eq!(wire["state"], "active", "{wire}");

        import("r-2").await.expect("resumed");
        assert!(!imported(), "filled by the same import run again");
        let wire = serde_json::to_value(
            super::super::ledgers::get_served(
                &fixture.target,
                &actor(),
                &fixture.zone.id.to_string(),
                &ledger.name,
            )
            .expect("got"),
        )
        .expect("serializes");
        assert!(wire.get("import_incomplete").is_none(), "{wire}");
    }

    /// BUG-0390: a re-homed ledger is incomplete while any head its provenance names is not a
    /// root, one of two included; a ledger with no provenance, or one whose provenance recorded
    /// no head, never is.
    #[test]
    fn a_rehomed_ledger_is_incomplete_while_a_head_it_names_is_not_a_root() {
        let root = std::env::temp_dir().join(format!(
            "permguard-import-incomplete-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let store = crate::store::FileObjectStore::new(&root);
        let (one, two) = (Digest::compute(b"one"), Digest::compute(b"two"));
        let ledger = |heads: &[&Digest]| Ledger {
            id: LedgerId::from_bytes([0xb4; 16]),
            zone_id: ZoneId::from_bytes([0xa5; 16]),
            name: "imported".to_owned(),
            default_ref: "main".to_owned(),
            created_at: 1,
            updated_at: 1,
            revision: 1,
            operation: None,
            state: permguard_core::LedgerState::Active,
            provenance: Some(Provenance {
                manifest_digest: "sha256:00".to_owned(),
                source_host_id: HostId::from_bytes([7; 16]),
                source_zone_id: ZoneId::from_bytes([0xa6; 16]),
                source_ledger_id: LedgerId::from_bytes([0xb5; 16]),
                exported_at: 1,
                heads: heads
                    .iter()
                    .enumerate()
                    .map(|(index, head)| permguard_core::ImportedHead {
                        r#ref: format!("r{index}"),
                        head: head.to_string(),
                    })
                    .collect(),
            }),
            import_incomplete: false,
        };
        let both = ledger(&[&one, &two]);
        assert!(incomplete(&store, &both).expect("read"), "no root kept");
        store.keep_roots(std::slice::from_ref(&one)).expect("kept");
        assert!(incomplete(&store, &both).expect("read"), "one of two");
        store.keep_roots(std::slice::from_ref(&two)).expect("kept");
        assert!(!incomplete(&store, &both).expect("read"), "both kept");

        assert!(
            !incomplete(&store, &ledger(&[])).expect("read"),
            "no head recorded"
        );
        let plain = Ledger {
            provenance: None,
            ..ledger(&[&Digest::compute(b"never kept")])
        };
        assert!(!incomplete(&store, &plain).expect("read"), "created here");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// WP-7.10: an import needs `zones.write` and `policy.push` on the zone; either alone, and
    /// today's `catalog.write` in place of `zones.write`, is refused before the archive is read.
    #[tokio::test]
    async fn an_import_needs_zones_write_and_policy_push() {
        use permguard_core::authz::Selector as Granted;
        use permguard_host::authz::PublicGrant;

        let mut fixture = fixture("authz");
        let check = under(&fixture.ring);
        for held in [
            &[operations::ZONES_WRITE][..],
            &[operations::POLICY_PUSH],
            &[operations::CATALOG_WRITE, operations::POLICY_PUSH],
        ] {
            fixture.target.authorization =
                Arc::new(permguard_host::composition::Authorization::public_only(&[
                    PublicGrant::new(held, Granted::parse("plane/control/*").expect("a selector")),
                ]));
            let refused = import_with(
                &fixture.target,
                &actor(),
                &fixture.zone.id.to_string(),
                &request(&fixture, Mode::ReHome, None, "r-1"),
                &check,
            )
            .await
            .expect_err("one grant alone");
            assert_eq!(status(refused), 403, "{held:?}");
        }
    }

    /// An archive whose manifest is `manifest`'s bytes unsigned, over `bundle`: what the checks
    /// after the signature are tested with.
    fn unsigned(manifest: &Manifest, bundle: &[u8]) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (
                Value::Int(1),
                Value::Bytes(manifest.encode().expect("encodes")),
            ),
            (Value::Int(2), Value::Bytes(bundle.to_vec())),
        ]))
        .expect("encodes")
    }

    fn unsigned_check(envelope: &[u8]) -> Result<exports::Verified, String> {
        let manifest = Manifest::decode(envelope)?;
        Ok(exports::Verified {
            host_id: manifest.host_id,
            manifest,
        })
    }

    /// WP-7.10: everything an archive carries is checked before anything is written: a bundle
    /// another than the manifest's, an object reached and missing, one no ref reaches, a count
    /// the bundle does not hold, a statement on an unknown ref, an object carried twice, a
    /// signature that does not verify.
    #[test]
    fn an_archive_that_does_not_hold_together_is_refused() {
        let fixture = fixture("tampered");
        let Value::Map(pairs) = cbor::decode_canonical(&fixture.archive).expect("cbor") else {
            panic!("a map");
        };
        let (Value::Bytes(envelope), Value::Bytes(bundle)) = (&pairs[0].1, &pairs[1].1) else {
            panic!("bytes");
        };
        let payload = Sign1::decode(envelope)
            .expect("COSE")
            .payload_unverified()
            .to_vec();
        let manifest = Manifest::decode(&payload).expect("a manifest");
        let Value::Array(entries) = cbor::decode_canonical(bundle).expect("cbor") else {
            panic!("an array");
        };
        let rebundled =
            |entries: Vec<Value>| cbor::encode(&Value::Array(entries)).expect("encodes");
        let refused = |manifest: &Manifest, bundle: &[u8]| {
            let archive = unsigned(manifest, bundle);
            let request = Request {
                mode: Mode::Archive,
                name: None,
                idempotency: &permguard_core::idempotency::Idempotency::keyed("r"),
                archive: &archive,
                bundle_manifest: &[],
                bundle_items: &[],
                pin: "",
            };
            verify(&request, &unsigned_check).expect_err("refused")
        };
        let bound = |bundle: &[u8]| Manifest {
            bundle_digest: exports::bundle_digest(bundle),
            bundle_bytes: bundle.len() as u64,
            ..manifest.clone()
        };
        // The signed archive verifies; the same under another check does not.
        let signed = Request {
            mode: Mode::Archive,
            name: None,
            idempotency: &permguard_core::idempotency::Idempotency::keyed("r"),
            archive: &fixture.archive,
            bundle_manifest: &[],
            bundle_items: &[],
            pin: "",
        };
        verify(&signed, &under(&fixture.ring)).expect("verifies");
        let other = crate::handles::ring_for_tests();
        assert!(verify(&signed, &under(&other)).is_err(), "another key");
        // A bundle the manifest does not bind.
        refused(&manifest, &rebundled(entries[1..].to_vec()));
        // An object reached and missing: the commit's tree dropped.
        let objects: Vec<&Value> = entries.iter().collect();
        let without_one: Vec<Value> = entries
            .iter()
            .filter(|entry| **entry != *objects[0])
            .cloned()
            .collect();
        let short = rebundled(without_one);
        refused(&bound(&short), &short);
        // An object no ref reaches.
        let mut extra = entries.clone();
        extra.push(Value::Map(vec![
            (Value::Int(1), Value::Int(0)),
            (Value::Int(2), Value::Int(OBJECT)),
            (
                Value::Int(3),
                Value::Bytes(
                    permguard_objects::object::Blob {
                        media_type: "application/vnd.permguard.policy.cedar".to_owned(),
                        data: b"unreached".to_vec(),
                    }
                    .encode()
                    .expect("a blob"),
                ),
            ),
        ]));
        let extra = rebundled(extra);
        refused(&bound(&extra), &extra);
        // A count the bundle does not hold.
        let mut counted = bound(bundle);
        counted.ledgers[0].objects += 1;
        refused(&counted, bundle);
        // A statement on a ref the manifest does not name.
        let mut stray = entries.clone();
        stray.push(Value::Map(vec![
            (Value::Int(1), Value::Int(0)),
            (Value::Int(2), Value::Int(STATEMENT)),
            (Value::Int(3), Value::Bytes(b"a statement".to_vec())),
            (Value::Int(4), Value::Text("stray".to_owned())),
        ]));
        let stray = rebundled(stray);
        refused(&bound(&stray), &stray);
        // An object carried twice.
        let mut twice = entries.clone();
        twice.push(entries[0].clone());
        let twice = rebundled(twice);
        refused(&bound(&twice), &twice);
        // A ledger index the manifest does not have.
        let mut nowhere = entries.clone();
        nowhere.push(Value::Map(vec![
            (Value::Int(1), Value::Int(1)),
            (Value::Int(2), Value::Int(OBJECT)),
            (Value::Int(3), Value::Bytes(Vec::new())),
        ]));
        let nowhere = rebundled(nowhere);
        refused(&bound(&nowhere), &nowhere);
    }

    /// The archive `manifest` names unsigned over `entries`, the counts and digest bound.
    fn crafted(manifest: &Manifest, entries: Vec<Value>) -> (Manifest, Vec<u8>) {
        let bundle = cbor::encode(&Value::Array(entries)).expect("encodes");
        let manifest = Manifest {
            bundle_digest: exports::bundle_digest(&bundle),
            bundle_bytes: bundle.len() as u64,
            ..manifest.clone()
        };
        let archive = unsigned(&manifest, &bundle);
        (manifest, archive)
    }

    /// The signed fixture's manifest and bundle entries.
    fn parts_of(fixture: &Fixture) -> (Manifest, Vec<Value>) {
        let Value::Map(pairs) = cbor::decode_canonical(&fixture.archive).expect("cbor") else {
            panic!("a map");
        };
        let (Value::Bytes(envelope), Value::Bytes(bundle)) = (&pairs[0].1, &pairs[1].1) else {
            panic!("bytes");
        };
        let payload = Sign1::decode(envelope)
            .expect("COSE")
            .payload_unverified()
            .to_vec();
        let Value::Array(entries) = cbor::decode_canonical(bundle).expect("cbor") else {
            panic!("an array");
        };
        (Manifest::decode(&payload).expect("a manifest"), entries)
    }

    fn archive_request<'a>(
        archive: &'a [u8],
        mode: Mode,
        name: Option<&'a str>,
        id: &'a str,
    ) -> Request<'a> {
        Request {
            mode,
            name,
            // A test's request lives as long as the test: its key with it.
            idempotency: Box::leak(Box::new(Idempotency::keyed(id))),
            archive,
            bundle_manifest: &[],
            bundle_items: &[],
            pin: "",
        }
    }

    /// WP-7.10, after the review: a two-ledger archive keeps the zone's name as an archive,
    /// re-homes both ledgers under their names, and refuses a name given for one.
    #[tokio::test]
    async fn a_zone_archive_is_kept_under_its_zone_and_rehomed_ledger_by_ledger() {
        let fixture = fixture("zone");
        let (manifest, entries) = parts_of(&fixture);
        let mut second = manifest.ledgers[0].clone();
        second.id = LedgerId::from_bytes([0xb6; 16]);
        second.name = "rules".to_owned();
        let mut doubled = entries.clone();
        for entry in &entries {
            let Value::Map(mut pairs) = entry.clone() else {
                panic!("a map");
            };
            pairs[0].1 = Value::Int(1);
            doubled.push(Value::Map(pairs));
        }
        let two = Manifest {
            ledgers: vec![manifest.ledgers[0].clone(), second],
            ..manifest.clone()
        };
        let (_, archive) = crafted(&two, doubled);

        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &archive_request(&archive, Mode::ReHome, Some("one-name"), "r-1"),
            &unsigned_check,
        )
        .await
        .expect_err("a name for two ledgers");
        assert_eq!(status(refused), 400);
        // The second name taken: refused before the first ledger is created.
        let taken = fixture
            .target
            .catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(fixture.zone.id),
                "rules",
            )
            .expect("a ledger of the second name");
        let refused = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &archive_request(&archive, Mode::ReHome, None, "r-0"),
            &unsigned_check,
        )
        .await
        .expect_err("the second name is taken");
        assert_eq!(status(refused), 409);
        let held = fixture
            .target
            .catalog
            .list_ledgers(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(fixture.zone.id),
            )
            .expect("listed");
        assert_eq!(held.len(), 1, "nothing created: {held:?}");
        fixture
            .target
            .catalog
            .delete_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(fixture.zone.id),
                &Selector::Id(taken.id),
            )
            .expect("deleted");
        let kept = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &archive_request(&archive, Mode::Archive, None, "r-2"),
            &unsigned_check,
        )
        .await
        .expect("kept");
        assert_eq!(kept.mode, "archive");
        assert_eq!(kept.archive.expect("an archive").name, manifest.zone_name);
        let rehomed = import_with(
            &fixture.target,
            &actor(),
            &fixture.zone.id.to_string(),
            &archive_request(&archive, Mode::ReHome, None, "r-3"),
            &unsigned_check,
        )
        .await
        .expect("re-homed");
        let names: Vec<&str> = rehomed
            .ledgers
            .iter()
            .map(|ledger| ledger.name.as_str())
            .collect();
        assert_eq!(names, vec![manifest.ledgers[0].name.as_str(), "rules"]);
    }

    /// WP-7.10, after the review: the size the manifest binds, the statement count, a ref name
    /// outside the grammar and an archive of no ledger are each refused on their own.
    #[test]
    fn each_count_and_name_an_archive_binds_is_checked() {
        let fixture = fixture("counts");
        let (manifest, entries) = parts_of(&fixture);
        let refused = |manifest: &Manifest, archive: &[u8]| {
            let _ = manifest;
            verify(
                &archive_request(archive, Mode::Archive, None, "r"),
                &unsigned_check,
            )
            .expect_err("refused")
        };
        let (bound, archive) = crafted(&manifest, entries.clone());
        verify(
            &archive_request(&archive, Mode::Archive, None, "r"),
            &unsigned_check,
        )
        .expect("the crafted archive holds together");
        // The size alone.
        let mut sized = bound.clone();
        sized.bundle_bytes += 1;
        let bundle = cbor::encode(&Value::Array(entries.clone())).expect("encodes");
        refused(&sized, &unsigned(&sized, &bundle));
        // The statement count alone.
        let mut stated = bound.clone();
        stated.ledgers[0].statements += 1;
        refused(&stated, &unsigned(&stated, &bundle));
        // A ref name outside the grammar.
        let mut named = bound.clone();
        named.ledgers[0].refs[0].name = "bad name".to_owned();
        let without_statement: Vec<Value> = entries
            .iter()
            .filter(|entry| !matches!(entry, Value::Map(pairs) if pairs.len() == 4))
            .cloned()
            .collect();
        let mut unnamed = named.clone();
        unnamed.ledgers[0].statements = 0;
        let (unnamed, archive) = crafted(&unnamed, without_statement);
        let error = refused(&unnamed, &archive);
        assert!(
            error
                .disclosed_message(Disclosure::Full)
                .contains("bad name"),
            "{error:?}"
        );
        // The same entries in another order: the size the manifest binds, not its digest.
        let mut reordered = entries.clone();
        reordered.swap(0, 1);
        let bundle = cbor::encode(&Value::Array(reordered)).expect("encodes");
        assert_eq!(bundle.len() as u64, bound.bundle_bytes);
        refused(&bound, &unsigned(&bound, &bundle));
        // An object no ref reaches, though counted.
        let mut extra = entries.clone();
        extra.push(Value::Map(vec![
            (Value::Int(1), Value::Int(0)),
            (Value::Int(2), Value::Int(OBJECT)),
            (
                Value::Int(3),
                Value::Bytes(
                    permguard_objects::object::Blob {
                        media_type: "application/vnd.permguard.policy.cedar".to_owned(),
                        data: b"unreached".to_vec(),
                    }
                    .encode()
                    .expect("a blob"),
                ),
            ),
        ]));
        let mut counted = bound.clone();
        counted.ledgers[0].objects += 1;
        let (counted, archive) = crafted(&counted, extra);
        let error = refused(&counted, &archive);
        assert!(
            error.disclosed_message(Disclosure::Full).contains("no ref"),
            "{error:?}"
        );
        // A statement on a ref the manifest does not name, though counted.
        let mut stray = entries.clone();
        stray.push(Value::Map(vec![
            (Value::Int(1), Value::Int(0)),
            (Value::Int(2), Value::Int(STATEMENT)),
            (Value::Int(3), Value::Bytes(b"a statement".to_vec())),
            (Value::Int(4), Value::Text("stray".to_owned())),
        ]));
        let mut stated = bound.clone();
        stated.ledgers[0].statements += 1;
        let (stated, archive) = crafted(&stated, stray);
        let error = refused(&stated, &archive);
        assert!(
            error.disclosed_message(Disclosure::Full).contains("stray"),
            "{error:?}"
        );
        // No ledger at all.
        let empty = Manifest {
            ledgers: Vec::new(),
            ..manifest
        };
        let (empty, archive) = crafted(&empty, Vec::new());
        let error = refused(&empty, &archive);
        assert!(
            error
                .disclosed_message(Disclosure::Full)
                .contains("no ledger"),
            "{error:?}"
        );
    }
}
