// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Every contract the Permguard crates agree on, and nothing else.
//!
//! This crate holds traits and the types they exchange: layered configuration, the configuration-file
//! format, the product identity a binary supplies, and the interfaces a build implements — storage,
//! secrets, audit, services, and the server host itself.
//!
//! It contains no implementation, opens no socket, starts no runtime, and constructs no collaborator.
//! That is the point: a crate that implements one of these contracts depends only on this one, so
//! implementing something never means linking the implementation you meant to replace.
//!
//! The dependency list is part of the contract too — `scripts/check-core-dependencies.sh` keeps it to
//! the three crates needed to describe configuration.

#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::unwrap_used, clippy::expect_used)]

pub mod api;
pub mod assurance;
pub mod attestation;
pub mod audit;
pub mod authz;
pub mod brand;
pub mod build;
pub mod catalog;
pub mod codes;
pub mod config;
pub mod config_file;
pub mod config_section;
pub mod correlation;
pub mod decisions;
pub mod domains;
pub mod egress;
pub mod encoding;
pub mod error;
pub mod extension;
pub mod fault;
pub mod fence;
pub mod frontier;
pub mod future;
pub mod idempotency;
pub mod identifier;
pub mod identity;
pub mod keys;
pub mod lifecycle;
pub mod limits;
pub mod listener;
pub mod logging;
pub mod metrics;
pub mod mirrors;
pub mod names;
pub mod network;
pub mod objectives;
pub mod peer;
pub mod plane;
pub mod planes;
pub mod platform;
pub mod proxies;
pub mod pseudonym;
pub mod realm;
pub mod redact;
pub mod secrets;
pub mod security;
pub mod server;
pub mod stages;
pub mod storage;
pub mod time;
pub mod tls;
pub mod volume;

pub use api::{
    AccessDenial, ApiError, Disclosure, ErrorClass, GRPC_ERROR_CLASS, GRPC_ERROR_CODE, GrpcCode,
    MUTUAL_TLS_CHALLENGE, StatusTable, WireDenial, WireError,
};
pub use audit::{
    AuditDestination, AuditEvent, AuditOutcome, AuditPhase, AuditSink, Fact, Sensitivity, Subject,
};
pub use authz::NoRules;
pub use catalog::{
    Catalog, CatalogError, ImportedHead, Ledger, LedgerState, Provenance, Selector, Tombstone, Zone,
};
pub use config::{BuildSettings, Config, Layers};
pub use config_file::ConfigFile;
pub use config_section::{AnyConfigSection, ConfigSection};
pub use error::{AuditError, KeyError, SecretError, ServiceError, StorageError};
pub use future::{BoxFuture, ready};
pub use identity::ProductIdentity;
pub use keys::{
    Jwk, JwkSet, KEY_SET_MAX_AGE, KeyId, KeyManager, KeyState, Maintenance, PublicSet, Sign,
    Signature, SigningRing,
};
pub use limits::{Limits, PeerBlock};
pub use listener::{ListenerAuthentication, ListenerClass, ListenerReport};
pub use logging::{LogFormat, LogLevel};
pub use metrics::{Aggregate, Kind, Label, Metric, Metrics, Reading, Recorder, Sample};
pub use peer::{ChannelBinding, PeerIdentity, PeerSessions, PeerSessionsReport, PinnedPeer};
pub use plane::{PlaneContext, PlaneHealth, PlaneTask};
pub use pseudonym::Pseudonymizer;
pub use realm::{
    ClaimMapping, EXCHANGE_ON_UNMATCHED_SCOPE_REJECT, EXCHANGE_SOURCE_FORMAT_JWT,
    EXCHANGE_SOURCE_OAUTH_ACCESS_TOKEN, ExchangeProfileClaims, ExchangeProfileConfig,
    ExchangeProfilePrivileges, ExchangeProfileSource, ExchangeTokenValidation,
    OAUTH_ACCESS_TOKEN_TYPE, PIC_PROFILE, PrivilegeEmit, PrivilegeRule, Realm, RealmConfig,
    RealmInput, Realms, TokenInitialExpiryPolicy, TrustedAttesterConfig,
};
pub use redact::Masked;
pub use secrets::{Secret, SecretProvider, SecretRef, SecretStore};
pub use server::{
    AuditRecorder, Drained, EXIT_DRAIN_INCOMPLETE, Health, IncompleteDrain, PlaneInstance,
    ServerContext, ServerHost, Service,
};
pub use storage::Storage;
pub use time::Date;
pub use tls::{ClientAuth, TlsSettings, TlsVersion, retired_listener_setting};

/// The parsed form of a configuration-file section this crate does not itself understand.
///
/// Re-exported so a crate that reads an extra section does not have to depend on the YAML
/// implementation this one happens to use.
pub use serde_norway::Value;
