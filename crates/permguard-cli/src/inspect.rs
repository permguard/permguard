// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the planes are, and whether they are willing to be sent work.
//!
//! # Why a plane that answers is not therefore healthy
//!
//! A plane reports two states, and they mean different things: `live` answers "is this process
//! wedged", and a `false` means *restart me*; `ready` answers "should I be sent work", and it goes
//! false at the very first instant of shutdown, before anything is closed, so a load balancer stops
//! routing while the process finishes what it already has.
//!
//! So the three-way distinction is not decoration. A plane that is draining, a plane still warming
//! up and a plane that is wedged all answer their socket, and each sends an operator somewhere
//! different: wait, wait, and restart. Collapsing them into "ok" — reporting readiness by whether a
//! TCP connection succeeded — states the one thing that was never in question.

use std::io::{self, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use permguard_core::time;
use serde::{Deserialize, Serialize};

use crate::output::{Report, printable};
use crate::trace::Trace;
use permguard_client::Endpoint;
use permguard_client::http::Client;

/// What a plane reports itself to be.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Answers, and is willing to be sent work.
    Ready,
    /// Answers, and is not willing to be sent work: starting up, draining, or unable to say.
    Degraded,
    /// Answers, and reports itself wedged. It has to be restarted.
    Unhealthy,
    /// Answers, and refuses this client: its credential at the gate, its certificate at the
    /// handshake, or the scheme it was asked with (BUG-0086). The operator's to fix.
    Refused,
    /// Did not answer.
    Unreachable,
}

impl Status {
    /// The status as it is written in a report.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
            Self::Refused => "refused",
            Self::Unreachable => "unreachable",
        }
    }

    /// Whether the plane answered at all.
    pub fn is_reachable(self) -> bool {
        self != Self::Unreachable
    }
}

/// What one plane answered.
#[derive(Debug, Serialize)]
pub struct PlaneInspection {
    /// The plane that was asked about.
    pub plane: &'static str,
    /// Where it was asked.
    pub endpoint: Endpoint,
    /// What it reports itself to be.
    pub status: Status,
    /// The stable code for a status that is not [`Status::Ready`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The same thing, in a sentence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// How long the whole probe took, in milliseconds.
    pub latency_ms: u64,
    /// Whether the plane reports itself live, when it said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<bool>,
    /// Whether the plane reports itself ready, when it said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready: Option<bool>,
    /// Its lifecycle phase, when it said (WP-7.4b).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// What it serves without, when it said so: a plane that is ready may still refuse part of
    /// its work (BUG-0426).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub degraded: Vec<DegradedCapability>,
    /// The interfaces its plane document lists, each with its stage (WP-7.4b).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<InterfaceStage>,
    /// The plane the endpoint says it is, which is not always the one that was asked for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported_plane: Option<String>,
    /// The product the endpoint says it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// The version it was built as.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The commit it was built from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// The identifier the plane was asked for (`req1-iam-community.md` CL CLI, `inspect`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// The identifier its first-contact proof proved, when it proved one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proves: Option<String>,
    /// Why it proved none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unproved: Option<String>,
}

/// One capability a plane serves without, and why (BUG-0426).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedCapability {
    pub capability: String,
    pub reason: String,
}

/// One interface a plane lists, and where it stands (WP-7.4b).
#[derive(Debug, Serialize)]
pub struct InterfaceStage {
    pub id: String,
    /// The stage its link names; absent when the link names none (after the review).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sunset: Option<String>,
}

/// Everything the planes answered, and when they were asked.
#[derive(Debug, Serialize)]
pub struct InspectReport {
    /// When the planes were probed, in UTC.
    pub checked_at: String,
    /// How many planes were probed.
    pub total: usize,
    /// How many answered, a refusal included.
    pub reachable: usize,
    /// How many answered with a refusal of this client (BUG-0086).
    pub refused: usize,
    /// How many are willing to be sent work.
    pub ready: usize,
    /// One entry per plane, in the order they were asked.
    pub planes: Vec<PlaneInspection>,
}

/// How a probe reaches a plane: the HTTP client, and what a gRPC endpoint needs (TC-1).
pub struct Prober<'a> {
    pub client: &'a Client,
    pub tls: &'a permguard_client::TlsOptions,
    pub timeout: std::time::Duration,
}

/// Probes every plane and reports what each one is.
pub fn inspect(
    prober: &Prober<'_>,
    asked: &[(&'static str, Endpoint)],
    trace: &Trace,
) -> InspectReport {
    let planes: Vec<PlaneInspection> = asked
        .iter()
        .map(|(plane, endpoint)| probe(prober, plane, endpoint, trace))
        .collect();
    let reachable = planes
        .iter()
        .filter(|plane| plane.status.is_reachable())
        .count();
    let ready = planes
        .iter()
        .filter(|plane| plane.status == Status::Ready)
        .count();
    let refused = planes
        .iter()
        .filter(|plane| plane.status == Status::Refused)
        .count();

    InspectReport {
        checked_at: time::to_rfc3339(now()),
        total: planes.len(),
        reachable,
        refused,
        ready,
        planes,
    }
}

/// A report of no plane yet, which [`InspectReport::add`] fills one plane at a time.
pub fn inspect_none() -> InspectReport {
    InspectReport {
        checked_at: time::to_rfc3339(now()),
        total: 0,
        reachable: 0,
        refused: 0,
        ready: 0,
        planes: Vec::new(),
    }
}

impl InspectReport {
    /// Adds `plane` to the report, and to its counts.
    pub fn add(&mut self, plane: PlaneInspection) {
        self.total += 1;
        self.reachable += usize::from(plane.status.is_reachable());
        self.ready += usize::from(plane.status == Status::Ready);
        self.refused += usize::from(plane.status == Status::Refused);
        self.planes.push(plane);
    }
}

/// Asks one endpoint what it is and how it is, and turns whatever happens into a line of the report.
fn probe(
    prober: &Prober<'_>,
    plane: &'static str,
    endpoint: &Endpoint,
    trace: &Trace,
) -> PlaneInspection {
    trace.say(format!(
        "probing the {plane} plane at {endpoint}{}",
        if endpoint.is_tls() { " over TLS" } else { "" }
    ));

    let started = Instant::now();
    let outcome = if endpoint.is_grpc() {
        read_plane_grpc(prober, plane, endpoint, trace)
    } else {
        read_plane(prober.client, endpoint, trace)
    };
    let latency_ms = elapsed_ms(started);
    // The plane document is read after the latency is taken, so the latency stays the two
    // questions every plane answers (after the review); gRPC lists no interfaces.
    let interfaces = if outcome.is_ok() && !endpoint.is_grpc() {
        read_interfaces(prober.client, endpoint, trace)
    } else {
        Vec::new()
    };

    match outcome {
        Err(unreachable) => PlaneInspection {
            plane,
            endpoint: endpoint.clone(),
            // A plane that refused this client answered: it is reached, and denied.
            status: if unreachable.refused {
                Status::Refused
            } else {
                Status::Unreachable
            },
            reason: Some(unreachable.reason),
            detail: Some(unreachable.detail),
            latency_ms,
            live: None,
            ready: None,
            state: None,
            degraded: Vec::new(),
            interfaces: Vec::new(),
            reported_plane: None,
            product: None,
            version: None,
            commit: None,
            identifier: None,
            proves: None,
            unproved: None,
        },
        Ok(answered) => {
            let (status, reason, detail) = classify(&answered.health);

            PlaneInspection {
                plane,
                endpoint: endpoint.clone(),
                status,
                reason: reason.map(ToOwned::to_owned),
                detail,
                latency_ms,
                live: answered.health.live(),
                ready: answered.health.ready(),
                state: answered.health.state(),
                degraded: answered.health.degraded(),
                interfaces,
                reported_plane: Some(answered.info.plane),
                product: Some(answered.info.product),
                version: Some(answered.info.version),
                commit: Some(answered.info.commit),
                identifier: None,
                proves: None,
                unproved: None,
            }
        }
    }
}

/// Turns what a plane said about itself into a status an operator can act on.
fn classify(health: &HealthAnswer) -> (Status, Option<&'static str>, Option<String>) {
    match health {
        // Unable to say. Reported as not willing to be sent work, because an unverified plane is
        // not a plane that has said it is ready — claiming otherwise is the one mistake that
        // matters here.
        HealthAnswer::Unknown { reason, detail } => (
            Status::Degraded,
            Some(reason),
            Some(format!("its identity is known, but {detail}")),
        ),
        HealthAnswer::Known {
            live, ready, held, ..
        } => match (live, ready) {
            (false, _) => (
                Status::Unhealthy,
                Some(permguard_core::codes::client::NOT_LIVE),
                Some("it reports itself wedged and has to be restarted".to_owned()),
            ),
            (true, false) => (
                Status::Degraded,
                Some(permguard_core::codes::client::NOT_READY),
                Some(match held {
                    Some(held) => format!("it is live and its readiness is held by {held}"),
                    None => "it is live but not willing to be sent work: starting up, or draining"
                        .to_owned(),
                }),
            ),
            (true, true) => (Status::Ready, None, None),
        },
    }
}

/// One plane's answers: what it is, and how it is.
struct PlaneAnswer {
    info: PlaneInfo,
    health: HealthAnswer,
}

/// Why a plane gave no answer this probe could use.
struct Unreachable {
    reason: String,
    detail: String,
    /// It answered, refusing this client: a gate denial, or a certificate or scheme refused.
    refused: bool,
}

/// What a plane said about its health, including that it did not say.
enum HealthAnswer {
    Known {
        live: bool,
        ready: bool,
        /// The phase, when the plane says one.
        state: Option<String>,
        /// What holds readiness, when something does.
        held: Option<String>,
        /// What it serves without.
        degraded: Vec<DegradedCapability>,
    },
    Unknown {
        reason: &'static str,
        detail: String,
    },
}

impl HealthAnswer {
    fn live(&self) -> Option<bool> {
        match self {
            Self::Known { live, .. } => Some(*live),
            Self::Unknown { .. } => None,
        }
    }

    fn ready(&self) -> Option<bool> {
        match self {
            Self::Known { ready, .. } => Some(*ready),
            Self::Unknown { .. } => None,
        }
    }

    fn state(&self) -> Option<String> {
        match self {
            Self::Known { state, .. } => state.clone(),
            Self::Unknown { .. } => None,
        }
    }

    fn degraded(&self) -> Vec<DegradedCapability> {
        match self {
            Self::Known { degraded, .. } => degraded.clone(),
            Self::Unknown { .. } => Vec::new(),
        }
    }
}

/// Asks a plane what it is, and then how it is.
///
/// Identity first: an endpoint that cannot say what it is has not been reached, and there is nothing
/// to report a health for. Health second, and a failure there is not fatal — a plane that named
/// itself and then would not answer `/health` is a real state, and one worth seeing.
fn read_plane(
    client: &Client,
    endpoint: &Endpoint,
    trace: &Trace,
) -> Result<PlaneAnswer, Unreachable> {
    let info: PlaneInfo =
        fetch(client, endpoint, "/version", trace).map_err(|failure| Unreachable {
            reason: failure.reason,
            detail: failure.detail,
            refused: failure.refused,
        })?;
    let health = match fetch::<HealthBody>(client, endpoint, "/health", trace) {
        Ok(body) => HealthAnswer::Known {
            live: body.live,
            ready: body.ready,
            held: body.held(),
            state: body.state,
            degraded: body.degraded,
        },
        Err(failure) => HealthAnswer::Unknown {
            reason: permguard_core::codes::client::HEALTH_UNREADABLE,
            detail: failure.detail,
        },
    };
    Ok(PlaneAnswer { info, health })
}

/// The interfaces a plane's document lists, with their stage; a document it does not answer lists
/// none, which is not a failure of the probe.
fn read_interfaces(client: &Client, endpoint: &Endpoint, trace: &Trace) -> Vec<InterfaceStage> {
    fetch::<PlaneDocument>(client, endpoint, "/.well-known/server-configuration", trace)
        .map(|document| {
            document
                .interfaces
                .into_iter()
                .map(|(id, link)| InterfaceStage {
                    id,
                    stage: link.stage,
                    sunset: link.sunset,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The same two questions over gRPC: `GetInfo`, then `GetHealth` (TC-1).
fn read_plane_grpc(
    prober: &Prober<'_>,
    plane: &'static str,
    endpoint: &Endpoint,
    trace: &Trace,
) -> Result<PlaneAnswer, Unreachable> {
    trace.say(format!("GetInfo {endpoint}"));
    let channel = permguard_client::grpc::GrpcChannel::connect(
        &endpoint.to_string(),
        prober.tls,
        Box::new(permguard_peer_client::narrate::Silent),
    )
    .map_err(|detail| Unreachable {
        reason: permguard_core::codes::client::CONNECT_FAILED.to_owned(),
        detail,
        refused: false,
    })?;
    let answered = if plane == "data" {
        permguard_client::grpc::probe_data_plane(&channel, prober.timeout)
    } else {
        permguard_client::grpc::probe_control_plane(&channel, prober.timeout)
    };
    let (info, health) = answered.map_err(|status| {
        // A denial at the gate, or a refusal the channel diagnosed as the operator's (a
        // certificate, a scheme), carries its code: the plane answered and refused.
        let denied = permguard_peer_client::grpc::refusal_of(&status);
        match denied {
            Some(code) => Unreachable {
                reason: code,
                detail: format!("`{endpoint}` refused GetInfo: {}", status.message()),
                refused: true,
            },
            None => Unreachable {
                reason: permguard_peer_client::grpc::reason_of(&status).to_owned(),
                detail: format!("`{endpoint}` did not answer GetInfo: {}", status.message()),
                refused: false,
            },
        }
    })?;
    let health = match health {
        Ok(body) => HealthAnswer::Known {
            live: body.live,
            ready: body.ready,
            held: body
                .host_reason
                .as_deref()
                .and_then(|reason| reason.split_once("readiness held by "))
                .map(|(_, held)| held.to_owned()),
            state: Some(body.state).filter(|state| !state.is_empty()),
            degraded: body
                .degraded
                .into_iter()
                .map(|degraded| DegradedCapability {
                    capability: degraded.capability,
                    reason: degraded.reason,
                })
                .collect(),
        },
        Err(status) => HealthAnswer::Unknown {
            reason: permguard_core::codes::client::HEALTH_UNREADABLE,
            detail: format!(
                "`{endpoint}` did not answer GetHealth: {}",
                status.message()
            ),
        },
    };
    Ok(PlaneAnswer {
        info: PlaneInfo {
            plane: info.plane,
            product: info.product,
            version: info.version,
            commit: info.commit,
        },
        health,
    })
}

/// A request that did not produce a body this CLI could read.
struct Failure {
    reason: String,
    detail: String,
    /// The plane refused this client rather than failing to answer (BUG-0086).
    refused: bool,
}

/// Asks for one path and decodes what came back.
fn fetch<T: for<'de> Deserialize<'de>>(
    client: &Client,
    endpoint: &Endpoint,
    path: &str,
    trace: &Trace,
) -> Result<T, Failure> {
    trace.say(format!("GET {endpoint}{path}"));

    let response = client.get(endpoint, path).map_err(|error| {
        trace.say(format!("GET {endpoint}{path} failed: {error}"));

        Failure {
            reason: error.reason().to_owned(),
            detail: error.to_string(),
            refused: error.usage(),
        }
    })?;

    trace.say(format!("GET {endpoint}{path} answered {}", response.status));

    // A denial at the gate is the plane answering, with its code and sentence (BUG-0086).
    if matches!(response.status, 401 | 403) {
        let denial: Option<serde_json::Value> = serde_json::from_str(&response.body).ok();
        let said = |key: &str| {
            denial
                .as_ref()
                .and_then(|denial| denial.get(key))
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned)
        };
        let fallback = if response.status == 401 {
            permguard_core::codes::common::UNAUTHENTICATED
        } else {
            permguard_core::codes::common::FORBIDDEN
        };
        return Err(Failure {
            reason: said("code").unwrap_or_else(|| fallback.to_owned()),
            detail: format!(
                "`{endpoint}{path}` refused this client: {}",
                said("message").unwrap_or_else(|| format!("answered {}", response.status))
            ),
            refused: true,
        });
    }
    if response.status != 200 {
        return Err(Failure {
            reason: permguard_core::codes::client::HTTP_STATUS.to_owned(),
            detail: format!("`{endpoint}{path}` answered {}", response.status),
            refused: false,
        });
    }

    serde_json::from_str(&response.body).map_err(|error| Failure {
        refused: false,
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: format!("`{endpoint}{path}` answered something unreadable: {error}"),
    })
}

/// Seconds since the Unix epoch. A clock set before 1970 reports the epoch rather than failing.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| i64::try_from(since.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

/// Milliseconds since an instant, saturating rather than wrapping.
fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// What `/version` answers.
#[derive(Debug, Deserialize)]
struct PlaneInfo {
    plane: String,
    product: String,
    version: String,
    commit: String,
}

/// What `/health` answers.
#[derive(Debug, Deserialize)]
struct HealthBody {
    live: bool,
    ready: bool,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    degraded: Vec<DegradedCapability>,
    #[serde(default)]
    components: Vec<ComponentBody>,
}

/// One component of a `/health` body, as far as `inspect` reads it.
#[derive(Debug, Deserialize)]
struct ComponentBody {
    component: String,
    #[serde(default)]
    reason: Option<String>,
}

impl HealthBody {
    /// What holds the process's readiness, as the Host's line says it (BUG-0195).
    fn held(&self) -> Option<String> {
        self.components
            .iter()
            .find(|component| component.component == permguard_core::lifecycle::HOST)
            .and_then(|host| host.reason.as_deref())
            .and_then(|reason| reason.split_once("readiness held by "))
            .map(|(_, held)| held.to_owned())
    }
}

/// What a plane document lists of its interfaces (WP-7.4b).
#[derive(Debug, Default, Deserialize)]
struct PlaneDocument {
    #[serde(default)]
    interfaces: std::collections::BTreeMap<String, InterfaceLink>,
}

#[derive(Debug, Deserialize)]
struct InterfaceLink {
    #[serde(default)]
    stage: Option<String>,
    #[serde(default)]
    sunset: Option<String>,
}

impl Report for InspectReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "Permguard server inspect")?;
        writeln!(out, "  checked at: {}", self.checked_at)?;
        writeln!(out)?;

        for plane in &self.planes {
            writeln!(out, "{} plane", plane.plane)?;
            if let Some(identifier) = plane.identifier.as_deref() {
                writeln!(out, "  identifier: {identifier}")?;
            }
            match (plane.proves.as_deref(), plane.unproved.as_deref()) {
                (Some(proved), _) => writeln!(out, "  proves:   {proved}")?,
                (None, Some(why)) => writeln!(out, "  proves:   nothing: {}", printable(why))?,
                (None, None) => {}
            }
            writeln!(out, "  endpoint: {}", plane.endpoint)?;
            writeln!(out, "  status:   {}", plane.status.as_str())?;

            if let Some(reason) = plane.reason.as_deref() {
                writeln!(out, "  reason:   {reason}")?;
            }

            if let Some(detail) = plane.detail.as_deref() {
                writeln!(out, "  detail:   {}", printable(detail))?;
            }

            if let Some(product) = plane.product.as_deref() {
                writeln!(out, "  product:  {}", printable(product))?;
            }

            if let Some(version) = plane.version.as_deref() {
                writeln!(out, "  version:  {}", printable(version))?;
            }

            if let Some(commit) = plane.commit.as_deref() {
                writeln!(out, "  commit:   {}", printable(commit))?;
            }

            if let (Some(live), Some(ready)) = (plane.live, plane.ready) {
                writeln!(out, "  health:   live={live} ready={ready}")?;
            }

            if let Some(state) = plane.state.as_deref() {
                writeln!(out, "  state:    {}", printable(state))?;
            }

            for degraded in &plane.degraded {
                writeln!(
                    out,
                    "  degraded: {}: {}",
                    printable(&degraded.capability),
                    printable(&degraded.reason)
                )?;
            }

            // Every string a server sent is printed escaped: a document cannot write control
            // sequences to the operator's terminal (after the review).
            for interface in &plane.interfaces {
                writeln!(
                    out,
                    "  interface {} ({})",
                    printable(&interface.id),
                    printable(interface.stage.as_deref().unwrap_or("no stage"))
                )?;
                if interface.stage.as_deref() == Some("deprecated") {
                    match interface.sunset.as_deref() {
                        Some(sunset) => writeln!(
                            out,
                            "  warning:  {} is deprecated, served until {}",
                            printable(&interface.id),
                            printable(sunset)
                        )?,
                        None => writeln!(
                            out,
                            "  warning:  {} is deprecated",
                            printable(&interface.id)
                        )?,
                    }
                }
            }

            writeln!(out, "  latency:  {}ms", plane.latency_ms)?;

            if let Some(reported) = plane.reported_plane.as_deref()
                && reported != plane.plane
            {
                writeln!(
                    out,
                    "  warning:  this endpoint reports itself as the {} plane",
                    printable(reported)
                )?;
            }

            writeln!(out)?;
        }

        writeln!(
            out,
            "{} of {} planes ready, {} reachable{}",
            self.ready,
            self.total,
            self.reachable,
            if self.refused > 0 {
                format!(", {} refused this client", self.refused)
            } else {
                String::new()
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BUG-0195: what holds readiness is read off the Host's line and reported, never blamed on
    /// a start or a drain.
    #[test]
    fn a_held_readiness_is_reported_by_what_holds_it() {
        let body: HealthBody = serde_json::from_str(
            r#"{"live": true, "ready": false, "state": "serving", "components": [
                {"component": "host", "kind": "host", "state": "serving", "required": true,
                 "reason": "readiness held by mirror_staleness: now 260s"},
                {"component": "data", "kind": "plane", "state": "serving", "required": true}
            ]}"#,
        )
        .unwrap_or_else(|error| panic!("a health body: {error}"));
        let held = body.held();
        assert_eq!(held.as_deref(), Some("mirror_staleness: now 260s"));
        let (status, _, detail) = classify(&HealthAnswer::Known {
            live: true,
            ready: false,
            state: Some("serving".to_owned()),
            held,
            degraded: Vec::new(),
        });
        assert!(matches!(status, Status::Degraded));
        let detail = detail.unwrap_or_default();
        assert!(detail.contains("mirror_staleness"), "{detail}");
        assert!(!detail.contains("starting up"), "{detail}");
    }
    /// BUG-0426: a plane that is ready and serves without a capability says so, in its report
    /// and on the terminal, and stays ready.
    #[test]
    fn a_ready_plane_names_what_it_serves_without() {
        let body: HealthBody = serde_json::from_str(
            r#"{"live": true, "ready": true, "state": "serving", "degraded": [
                {"capability": "mirrors:host:01a2", "reason": "past `mirrors.expire_after`"}
            ], "components": []}"#,
        )
        .unwrap_or_else(|error| panic!("a health body: {error}"));
        let health = HealthAnswer::Known {
            live: body.live,
            ready: body.ready,
            state: body.state,
            held: None,
            degraded: body.degraded,
        };
        assert!(matches!(classify(&health).0, Status::Ready));
        let report = InspectReport {
            checked_at: "2026-12-12T00:00:00Z".to_owned(),
            total: 1,
            reachable: 1,
            refused: 0,
            ready: 1,
            planes: vec![PlaneInspection {
                plane: "data",
                endpoint: Endpoint::parse("https://127.0.0.1:9094")
                    .unwrap_or_else(|error| panic!("an endpoint: {error:?}")),
                status: Status::Ready,
                reason: None,
                detail: None,
                latency_ms: 1,
                live: health.live(),
                ready: health.ready(),
                state: health.state(),
                degraded: health.degraded(),
                interfaces: Vec::new(),
                reported_plane: None,
                product: None,
                version: None,
                commit: None,
                identifier: None,
                proves: None,
                unproved: None,
            }],
        };
        let mut out = Vec::new();
        report
            .render_terminal(&mut out)
            .unwrap_or_else(|error| panic!("renders: {error}"));
        let out = String::from_utf8_lossy(&out);
        assert!(
            out.contains("  degraded: mirrors:host:01a2: past `mirrors.expire_after`"),
            "{out}"
        );
        let json = serde_json::to_value(&report).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            json["planes"][0]["degraded"][0]["capability"],
            "mirrors:host:01a2"
        );
    }
}
