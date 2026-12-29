// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One shape for every refusal, whatever the wire and whatever the domain.
//!
//! Every API this product exposes answers a failure with the same three fields:
//!
//! * a **class** — which *kind* of thing went wrong, from a closed set a client can switch on;
//! * a **code** — the stable, machine-readable name of the exact condition (`name_taken`,
//!   `not_found`); the contract scripts and SDKs branch on. Every code is registered in
//!   [`crate::codes`];
//! * a **message** — one sentence for a person, free to be reworded between releases.
//!
//! HTTP carries them as a JSON body, gRPC as a status plus metadata, and both derive their status
//! code *from the class*, here and nowhere else — so adding an error never means choosing an HTTP
//! code and a gRPC code in six adapters and hoping they agree. An adapter asks [`ApiError::http_status`]
//! and [`ApiError::grpc_code`] and renders the answer.
//!
//! # Authentication and authorization are not classes
//!
//! A caller that presented no credentials, or invalid ones, and a caller that is known but holds no
//! grant for what it named are told apart on every wire: `401` against `403`, `UNAUTHENTICATED`
//! against `PERMISSION_DENIED`. Neither is a domain refusal, so neither carries a class; they are an
//! [`AccessDenial`], with a code and a sentence, and never reveal whether the thing named exists.
//!
//! # What leaves the building, and what stays
//!
//! An error may also carry an **internal detail** — a path, an io error, a line of context. That
//! detail is for the operator, not the caller: it always goes to the log at full fidelity, and it
//! reaches the wire only when the deployment's [`Disclosure`] says so. The two audiences are the
//! whole design: the person debugging the server reads everything, the client on the other side of
//! the wire learns exactly what it needs to act and nothing that maps the inside.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::codes;

/// The gRPC metadata key carrying a refusal's class.
///
/// gRPC's status line has one message string; the class and the code — the fields a client switches
/// on — ride as metadata so no client ever parses them out of a sentence. One key pair for every
/// surface and every client, so a refusal reads the same whichever service answered it.
pub const GRPC_ERROR_CLASS: &str = "permguard-error-class";
/// The gRPC metadata key carrying a refusal's stable code.
pub const GRPC_ERROR_CODE: &str = "permguard-error-code";

/// Which kind of thing went wrong: the closed set every API shares.
///
/// The class decides the transport status on every wire, so the mapping lives here, once:
///
/// | class | HTTP | gRPC |
/// | --- | --- | --- |
/// | `validation` | 400 | `INVALID_ARGUMENT` |
/// | `conflict` | 409 | `FAILED_PRECONDITION`, `ALREADY_EXISTS` for `name_taken`, `ABORTED` on the temporal PDP¹ |
/// | `not_found` | 404 | `NOT_FOUND` |
/// | `unavailable` | 503 | `UNAVAILABLE` |
/// | `internal` | 500 | `INTERNAL` |
///
/// ¹ gRPC distinguishes conflicts HTTP folds into one 409; [`ApiError::grpc_code_under`] reads the
/// code and the contract's [`StatusTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// The request itself is malformed: a name that breaks the rules, a missing field.
    Validation,
    /// The request is well-formed and the world disagrees: a taken name, a zone that is not empty.
    Conflict,
    /// Nothing answers to what was named.
    NotFound,
    /// The service cannot answer right now, and retrying is reasonable.
    Unavailable,
    /// The service failed. The caller did nothing wrong and can fix nothing.
    Internal,
}

impl ErrorClass {
    /// Every class, in the order the contract lists them.
    pub const ALL: [ErrorClass; 5] = [
        Self::Validation,
        Self::Conflict,
        Self::NotFound,
        Self::Unavailable,
        Self::Internal,
    ];

    /// The class as it is written on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Conflict => "conflict",
            Self::NotFound => "not_found",
            Self::Unavailable => "unavailable",
            Self::Internal => "internal",
        }
    }

    /// The HTTP status this class answers with.
    pub fn http_status(self) -> u16 {
        match self {
            Self::Validation => 400,
            Self::Conflict => 409,
            Self::NotFound => 404,
            Self::Unavailable => 503,
            Self::Internal => 500,
        }
    }

    /// The gRPC status this class answers with, before the code refines it.
    pub fn grpc_code(self) -> GrpcCode {
        match self {
            Self::Validation => GrpcCode::InvalidArgument,
            Self::Conflict => GrpcCode::FailedPrecondition,
            Self::NotFound => GrpcCode::NotFound,
            Self::Unavailable => GrpcCode::Unavailable,
            Self::Internal => GrpcCode::Internal,
        }
    }
}

impl std::str::FromStr for ErrorClass {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|class| class.as_str() == value)
            .ok_or_else(|| format!("`{value}` is not an error class"))
    }
}

/// A gRPC status code, named without depending on any gRPC implementation.
///
/// The numbers are the ones every gRPC runtime uses, so an adapter converts by number or by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcCode {
    InvalidArgument,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    FailedPrecondition,
    Aborted,
    Internal,
    Unavailable,
    Unauthenticated,
}

impl GrpcCode {
    /// The numeric status code.
    pub fn number(self) -> i32 {
        match self {
            Self::InvalidArgument => 3,
            Self::NotFound => 5,
            Self::AlreadyExists => 6,
            Self::PermissionDenied => 7,
            Self::FailedPrecondition => 9,
            Self::Aborted => 10,
            Self::Internal => 13,
            Self::Unavailable => 14,
            Self::Unauthenticated => 16,
        }
    }

    /// The status name as gRPC spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::NotFound => "NOT_FOUND",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::FailedPrecondition => "FAILED_PRECONDITION",
            Self::Aborted => "ABORTED",
            Self::Internal => "INTERNAL",
            Self::Unavailable => "UNAVAILABLE",
            Self::Unauthenticated => "UNAUTHENTICATED",
        }
    }
}

/// How much a refusal on the wire says about the inside of the server.
///
/// This is a property of the *deployment*, not of the error: the same failure answers differently
/// on a workstation and on an exposed endpoint. The default is [`Disclosure::Minimal`], because the
/// safe posture has to be the one a deployment gets by saying nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Disclosure {
    /// Internal details travel in the response. For a surface only its developers can reach.
    Full,
    /// Internal details go to the log and the wire gets the class, the code and a safe sentence.
    #[default]
    Minimal,
}

impl Disclosure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Minimal => "minimal",
        }
    }
}

impl std::str::FromStr for Disclosure {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "full" => Ok(Self::Full),
            "minimal" => Ok(Self::Minimal),
            other => Err(format!(
                "`{other}` is not an error-detail level: expected `full` or `minimal`"
            )),
        }
    }
}

/// One refusal, before any wire has shaped it.
#[derive(Debug, Clone)]
pub struct ApiError {
    class: ErrorClass,
    code: &'static str,
    message: String,
    /// What the operator needs and the caller must not get uninvited: paths, io errors, context.
    internal: Option<String>,
}

impl ApiError {
    /// Builds a refusal whose message is safe for any wire.
    ///
    /// `code` is one of [`crate::codes`]; the registration test fails the build on any other literal.
    pub fn new(class: ErrorClass, code: &'static str, message: impl Into<String>) -> Self {
        // The lint reads literals; this catches a code that arrives through a variable or a
        // constant of another module, the moment any test builds the refusal.
        debug_assert!(
            crate::codes::is_registered(code),
            "`{code}` is not a registered stable code"
        );
        Self {
            class,
            code,
            message: message.into(),
            internal: None,
        }
    }

    /// Attaches the detail that goes to the log always, and to the wire only under
    /// [`Disclosure::Full`].
    pub fn with_internal(mut self, detail: impl Into<String>) -> Self {
        self.internal = Some(detail.into());

        self
    }

    pub fn class(&self) -> ErrorClass {
        self.class
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The sentence safe for any wire, without the internal detail.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The HTTP status of this refusal.
    pub fn http_status(&self) -> u16 {
        self.class.http_status()
    }

    /// The gRPC status of this refusal under the common table.
    ///
    /// gRPC tells apart the two conflicts HTTP folds into 409: a name that exists already, and a
    /// precondition — an occupied zone, a closed stream — that the caller has to clear first.
    pub fn grpc_code(&self) -> GrpcCode {
        self.grpc_code_under(StatusTable::Common)
    }

    /// The gRPC status of this refusal under the table of the contract that answers it.
    ///
    /// The one mapping every adapter goes through: an adapter names its contract and never chooses a
    /// status itself.
    pub fn grpc_code_under(&self, table: StatusTable) -> GrpcCode {
        match (table, self.class, self.code) {
            (StatusTable::TemporalPdp, ErrorClass::Conflict, _) => GrpcCode::Aborted,
            (StatusTable::Common, ErrorClass::Conflict, codes::catalog::NAME_TAKEN) => {
                GrpcCode::AlreadyExists
            }
            (_, class, _) => class.grpc_code(),
        }
    }

    /// The message as `disclosure` allows it to leave: the safe sentence, with the internal detail
    /// appended only where the deployment asked for it.
    pub fn disclosed_message(&self, disclosure: Disclosure) -> String {
        match (disclosure, &self.internal) {
            (Disclosure::Full, Some(internal)) => format!("{}: {internal}", self.message),
            _ => self.message.clone(),
        }
    }

    /// The detail that stays inside, for the record the server writes about itself.
    pub fn internal_detail(&self) -> Option<&str> {
        self.internal.as_deref()
    }

    /// What the wire carries, in the one shape every API answers.
    pub fn on_the_wire(&self, disclosure: Disclosure) -> WireError {
        WireError {
            class: self.class,
            code: self.code.to_owned(),
            message: self.disclosed_message(disclosure),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} ({}/{})",
            self.message,
            self.class.as_str(),
            self.code
        )
    }
}

impl std::error::Error for ApiError {}

/// The refusal as it is serialised: the same three fields on every wire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireError {
    /// Which kind of thing went wrong.
    pub class: ErrorClass,
    /// The stable name of the exact condition.
    pub code: String,
    /// One sentence for a person.
    pub message: String,
}

/// Which contract's status table a refusal is answered under.
///
/// The catalog/discovery contract gives the common table: `conflict` is `ALREADY_EXISTS` for a
/// taken name and `FAILED_PRECONDITION` otherwise. An interface contract may assign its own
/// conflicts another status; the temporal PDP answers every conflict `ABORTED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusTable {
    /// The catalog/discovery table, for every surface without a table of its own.
    Common,
    /// The temporal PDP's table.
    TemporalPdp,
}

/// The challenge a `401` carries on a surface that authenticates callers by TLS client
/// certificate: the catalog/discovery contract's `Mutual-TLS` scheme.
pub const MUTUAL_TLS_CHALLENGE: &str = "Mutual-TLS realm=\"permguard\"";

/// The challenge a `401` adds when the caller presented a bearer token that was refused: the
/// RFC 6750 `Bearer` scheme with `error="invalid_token"`, so a client knows to fetch a new one.
pub const BEARER_CHALLENGE: &str = "Bearer realm=\"permguard\", error=\"invalid_token\"";

/// The `Bearer` challenge of a request that presented no credential where one is required: no
/// error code, since nothing was presented to be wrong (RFC 6750 §3.1).
pub const BEARER_REQUIRED_CHALLENGE: &str = "Bearer realm=\"permguard\"";

/// The challenge a `403` adds when the caller acted by an access token: RFC 6750's
/// `error="insufficient_scope"`, so a client knows a token of wider scope or target is needed
/// rather than a fresh one (`2-security/8` On a member, step 9).
pub const SCOPE_CHALLENGE: &str = "Bearer realm=\"permguard\", error=\"insufficient_scope\"";

/// The challenge of a DPoP proof without the replica's current nonce (RFC 9449, section 8): the
/// client signs again with the nonce `DPoP-Nonce` gives, once.
pub const DPOP_NONCE_CHALLENGE: &str = "DPoP error=\"use_dpop_nonce\"";

/// The challenge of a DPoP proof that does not verify, or was replayed (RFC 9449, section 7.1).
pub const DPOP_PROOF_CHALLENGE: &str = "DPoP error=\"invalid_dpop_proof\"";

/// The challenge a `401` adds when a token presented under the `DPoP` scheme was refused: RFC
/// 9449's `DPoP` scheme with `error="invalid_token"`, as the `Bearer` one is for a bearer.
pub const DPOP_TOKEN_CHALLENGE: &str = "DPoP error=\"invalid_token\"";

/// The challenge a `403` adds when the caller acted by a `DPoP` token: `insufficient_scope` under
/// RFC 9449's scheme, as [`SCOPE_CHALLENGE`] is under the `Bearer` one.
pub const DPOP_SCOPE_CHALLENGE: &str = "DPoP error=\"insufficient_scope\"";

/// The response header that gives a replica's DPoP nonce (RFC 9449, section 8); `dpop-nonce`
/// metadata on gRPC.
pub const DPOP_NONCE_HEADER: &str = "dpop-nonce";

/// A caller turned away before any domain question was asked.
///
/// Not an [`ApiError`]: it has no class, because the five classes describe a request the service
/// considered, and this request was never considered. The two variants are never interchangeable —
/// answering `403` to a caller that showed nothing would tell it that something exists behind the
/// door, and answering `401` to a caller the service knows would send it to fix a certificate that
/// is not the problem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessDenial {
    /// Required credentials are absent or invalid: `401`, `UNAUTHENTICATED`.
    Unauthenticated { code: &'static str, message: String },
    /// The principal is known and holds no grant covering what it named: `403`, `PERMISSION_DENIED`.
    Forbidden { code: &'static str, message: String },
    /// The credential cannot be judged yet: what it names is being fetched (BUG-0336). `503`,
    /// `UNAVAILABLE`, with `Retry-After`: never `401`, which would tell a client to drop a
    /// credential that may be valid.
    Unavailable { code: &'static str, message: String },
}

impl AccessDenial {
    /// A caller that presented no usable credentials.
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::Unauthenticated {
            code: codes::common::UNAUTHENTICATED,
            message: message.into(),
        }
    }

    /// A known caller without standing for what it named.
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden {
            code: codes::common::FORBIDDEN,
            message: message.into(),
        }
    }

    /// A credential that cannot be judged until what it names is fetched.
    pub fn pending(message: impl Into<String>) -> Self {
        Self::Unavailable {
            code: codes::common::UNAVAILABLE,
            message: message.into(),
        }
    }

    /// Whether this denial is a credential not yet judged, which a moment may settle.
    pub fn is_pending(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Unauthenticated { code, .. }
            | Self::Forbidden { code, .. }
            | Self::Unavailable { code, .. } => code,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Unauthenticated { message, .. }
            | Self::Forbidden { message, .. }
            | Self::Unavailable { message, .. } => message,
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            Self::Unauthenticated { .. } => 401,
            Self::Forbidden { .. } => 403,
            Self::Unavailable { .. } => 503,
        }
    }

    pub fn grpc_code(&self) -> GrpcCode {
        match self {
            Self::Unauthenticated { .. } => GrpcCode::Unauthenticated,
            Self::Forbidden { .. } => GrpcCode::PermissionDenied,
            Self::Unavailable { .. } => GrpcCode::Unavailable,
        }
    }

    /// A DPoP proof refused with `code`, one of `use_dpop_nonce`, `invalid_dpop_proof` and
    /// `dpop_proof_replayed`: `401`, with the `DPoP` challenge that names it.
    pub fn dpop(code: &'static str, message: impl Into<String>) -> Self {
        Self::Unauthenticated {
            code,
            message: message.into(),
        }
    }

    /// The `WWW-Authenticate` challenge this denial carries over HTTP: the `DPoP` scheme with its
    /// error for a DPoP proof refused, the `Mutual-TLS` scheme for any other caller that showed no
    /// certificate, none for a known caller without standing.
    pub fn challenge(&self) -> Option<&'static str> {
        match self {
            Self::Unauthenticated { code, .. } if *code == codes::iam::USE_DPOP_NONCE => {
                Some(DPOP_NONCE_CHALLENGE)
            }
            Self::Unauthenticated { code, .. }
                if *code == codes::iam::INVALID_DPOP_PROOF
                    || *code == codes::iam::DPOP_PROOF_REPLAYED =>
            {
                Some(DPOP_PROOF_CHALLENGE)
            }
            Self::Unauthenticated { .. } => Some(MUTUAL_TLS_CHALLENGE),
            Self::Forbidden { .. } | Self::Unavailable { .. } => None,
        }
    }

    /// What the wire carries: the code and the sentence, nothing about what exists.
    pub fn on_the_wire(&self) -> WireDenial {
        WireDenial {
            code: self.code().to_owned(),
            message: self.message().to_owned(),
        }
    }
}

impl fmt::Display for AccessDenial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message(), self.code())
    }
}

impl std::error::Error for AccessDenial {}

/// What a facade answers in place of its payload, before any wire has shaped it: one error path
/// for a refusal of the domain, a lost race, and a caller turned away.
///
/// Every Plane and the Host's own APIs answer this one type, and `permguard-server` renders it the
/// one way on each transport. A refusal only one Plane makes is that Plane's own function.
#[derive(Debug, Clone)]
pub enum Refusal {
    /// A domain refusal: the taxonomy's class and a stable code.
    Api(ApiError),
    /// A lost race: the revision the mutation expected is not the current one, which travels
    /// beside the refusal so the caller can read, decide and retry.
    Conflict { error: ApiError, revision: u64 },
    /// No usable credential, or a principal without the grant.
    Denied(AccessDenial),
}

impl Refusal {
    /// A domain refusal of class `class` with the stable `code`.
    pub fn new(class: ErrorClass, code: &'static str, message: impl Into<String>) -> Self {
        Self::Api(ApiError::new(class, code, message))
    }

    /// A mutation that expected `expected` while the current revision is `current`.
    pub fn revision_mismatch(expected: u64, current: u64) -> Self {
        Self::Conflict {
            error: ApiError::new(
                ErrorClass::Conflict,
                codes::host::REVISION_MISMATCH,
                format!("the mutation expected revision {expected}, the current one is {current}"),
            ),
            revision: current,
        }
    }

    /// The stable code it is answered with.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Api(error) | Self::Conflict { error, .. } => error.code(),
            Self::Denied(denial) => denial.code(),
        }
    }

    /// The sentence safe for any wire, without the internal detail.
    pub fn message(&self) -> &str {
        match self {
            Self::Api(error) | Self::Conflict { error, .. } => error.message(),
            Self::Denied(denial) => denial.message(),
        }
    }

    /// The error of this refusal; a denial has none.
    pub fn error(&self) -> Option<&ApiError> {
        match self {
            Self::Api(error) | Self::Conflict { error, .. } => Some(error),
            Self::Denied(_) => None,
        }
    }
}

impl From<ApiError> for Refusal {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

impl From<AccessDenial> for Refusal {
    fn from(denial: AccessDenial) -> Self {
        Self::Denied(denial)
    }
}

/// The code and the sentence safe for any wire, never the internal detail.
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for Refusal {}

/// An access denial as it is serialised.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireDenial {
    /// `unauthenticated` or `forbidden`.
    pub code: String,
    /// One sentence for a person.
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_internal_detail_leaves_only_when_asked() {
        let error = ApiError::new(
            ErrorClass::Internal,
            codes::catalog::CATALOG_FAILED,
            "the catalog store failed",
        )
        .with_internal("replacing /var/lib/permguard/data/zones/zones.json: permission denied");

        let guarded = error.on_the_wire(Disclosure::Minimal);
        assert_eq!(guarded.message, "the catalog store failed");
        assert!(!guarded.message.contains("/var/lib"), "a path escaped");

        let open = error.on_the_wire(Disclosure::Full);
        assert!(open.message.contains("permission denied"));

        // Whatever the wire got, the log gets everything.
        assert!(error.internal_detail().is_some());
    }

    #[test]
    fn test_the_default_posture_is_the_safe_one() {
        assert_eq!(Disclosure::default(), Disclosure::Minimal);
    }

    #[test]
    fn test_the_class_decides_both_statuses_once() {
        let expected = [
            (ErrorClass::Validation, 400, GrpcCode::InvalidArgument),
            (ErrorClass::Conflict, 409, GrpcCode::FailedPrecondition),
            (ErrorClass::NotFound, 404, GrpcCode::NotFound),
            (ErrorClass::Unavailable, 503, GrpcCode::Unavailable),
            (ErrorClass::Internal, 500, GrpcCode::Internal),
        ];
        for (class, http, grpc) in expected {
            assert_eq!(class.http_status(), http, "{}", class.as_str());
            assert_eq!(class.grpc_code(), grpc, "{}", class.as_str());
            assert_eq!(class.as_str().parse::<ErrorClass>(), Ok(class));
        }
    }

    #[test]
    fn test_a_taken_name_is_the_one_conflict_grpc_calls_already_exists() {
        let taken = ApiError::new(
            ErrorClass::Conflict,
            codes::catalog::NAME_TAKEN,
            "the name is taken",
        );
        let occupied = ApiError::new(
            ErrorClass::Conflict,
            codes::catalog::ZONE_NOT_EMPTY,
            "the zone is not empty",
        );

        assert_eq!(taken.grpc_code(), GrpcCode::AlreadyExists);
        assert_eq!(occupied.grpc_code(), GrpcCode::FailedPrecondition);
        assert_eq!(taken.http_status(), occupied.http_status());
    }

    /// The status tables as the contracts write them, in literal numbers rather than through the
    /// mapping under test: catalog/discovery for the common table, the temporal PDP for its own.
    #[test]
    fn test_every_class_answers_the_statuses_its_contract_assigns() {
        let rows: [(StatusTable, ErrorClass, &'static str, u16, i32); 9] = [
            (
                StatusTable::Common,
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                400,
                3,
            ),
            (
                StatusTable::Common,
                ErrorClass::Conflict,
                codes::catalog::NAME_TAKEN,
                409,
                6,
            ),
            (
                StatusTable::Common,
                ErrorClass::Conflict,
                codes::catalog::ZONE_NOT_EMPTY,
                409,
                9,
            ),
            (
                StatusTable::Common,
                ErrorClass::Conflict,
                codes::common::CONFLICT,
                409,
                9,
            ),
            (
                StatusTable::Common,
                ErrorClass::NotFound,
                codes::common::NOT_FOUND,
                404,
                5,
            ),
            (
                StatusTable::Common,
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                503,
                14,
            ),
            (
                StatusTable::Common,
                ErrorClass::Internal,
                codes::common::INTERNAL,
                500,
                13,
            ),
            (
                StatusTable::TemporalPdp,
                ErrorClass::Conflict,
                codes::pdp_temporal::EVENT_ID_CONFLICT,
                409,
                10,
            ),
            (
                StatusTable::TemporalPdp,
                ErrorClass::Conflict,
                codes::common::CONFLICT,
                409,
                10,
            ),
        ];
        for (table, class, code, http, grpc) in rows {
            let refusal = ApiError::new(class, code, "");
            assert_eq!(
                (
                    refusal.http_status(),
                    refusal.grpc_code_under(table).number()
                ),
                (http, grpc),
                "{table:?} {class:?}/{code}"
            );
        }
        assert_eq!(GrpcCode::Aborted.as_str(), "ABORTED");
    }

    #[test]
    fn test_a_refusal_says_the_same_whichever_way_it_was_refused() {
        let error = ApiError::new(ErrorClass::NotFound, codes::common::NOT_FOUND, "no zone")
            .with_internal("row 7 of zones");
        let refusal = Refusal::from(error);
        assert_eq!(refusal.code(), codes::common::NOT_FOUND);
        assert_eq!(
            refusal.error().map(ApiError::class),
            Some(ErrorClass::NotFound)
        );
        // What only an operator may read stays out of the text.
        assert_eq!(refusal.to_string(), "not_found: no zone");

        let raced = Refusal::revision_mismatch(3, 5);
        assert!(matches!(raced, Refusal::Conflict { revision: 5, .. }));
        assert_eq!(raced.code(), codes::host::REVISION_MISMATCH);
        assert_eq!(
            raced.error().map(ApiError::class),
            Some(ErrorClass::Conflict)
        );

        let denied = Refusal::from(AccessDenial::forbidden("not for you"));
        assert!(denied.error().is_none());
        assert_eq!(denied.to_string(), "forbidden: not for you");
    }

    #[test]
    fn test_only_a_missing_credential_is_challenged() {
        assert_eq!(
            AccessDenial::unauthenticated("show a certificate").challenge(),
            Some("Mutual-TLS realm=\"permguard\"")
        );
        assert_eq!(AccessDenial::forbidden("not for you").challenge(), None);
    }

    #[test]
    fn test_a_denial_tells_missing_credentials_from_missing_standing() {
        let missing = AccessDenial::unauthenticated("present a client certificate");
        let known = AccessDenial::forbidden("this surface does not answer this peer");

        assert_eq!(missing.http_status(), 401);
        assert_eq!(missing.grpc_code(), GrpcCode::Unauthenticated);
        assert_eq!(known.http_status(), 403);
        assert_eq!(known.grpc_code(), GrpcCode::PermissionDenied);
        assert_eq!(missing.on_the_wire().code, "unauthenticated");
        assert_eq!(known.on_the_wire().code, "forbidden");
    }
}
