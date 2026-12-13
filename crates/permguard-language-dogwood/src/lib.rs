// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Dogwood, through Amazon's `dogwood-language` crate.
//!
//! # What Dogwood adds, and what Permguard adds around it
//!
//! Dogwood is Cedar plus *history*: a policy may ask what has happened recently — `formerly`,
//! `since`, aggregations over a window — as well as what is being asked now. Upstream supplies the
//! language, its lowering to Cedar, validation and the per-request authorizer. Permguard supplies
//! everything a production deployment needs around that: the policy lifecycle, multi-tenancy,
//! durable event history, provenance, replication, APIs, limits and operational safety.
//!
//! Upstream is explicit that its included interpreter is a **reference** implementation and not
//! for production. That is not a caveat to repeat and move past — it is the list of things this
//! integration has to close, and each one is answered somewhere in this crate or in the planes:
//! timestamps validated rather than trusted, the caller's identity bound server-side, the event
//! history durable and bounded rather than in-memory and unbounded, and diagnostics sanitized
//! before they reach a tenant.
//!
//! # The provider sandbox is upstream's, and this build's job is not to weaken it
//!
//! Provider scripts run in upstream's Rhai engine, and the limits are enforced there rather than
//! here — said plainly, because claiming Permguard sandboxes them would take credit for somebody
//! else's guarantee and imply a second set of limits that does not exist. Upstream builds a bare
//! `Engine::new_raw()` carrying only deterministic packages, and bounds operations, call depth,
//! module loading (none) and the size of any string, array or map a script may build.
//!
//! What this build contributes is not weakening it: the dependency is taken with
//! `default-features = false, features = []`, so the optional `net` feature — which registers a
//! networked `http_get` and makes provider evaluation non-deterministic — is off. A provider here
//! cannot reach the network, read a clock, or load another module.
//!
//! What neither side enforces is a **wall-clock timeout**. The operation bound limits work rather
//! than elapsed time, and the temporal interface does not currently propagate a cooperative
//! deadline into Dogwood's provider API. Transport timeouts may stop waiting for a response, but
//! they cannot cancel provider code already executing. Stated rather than papered over, because
//! "sandboxed" reads as "and it cannot take too long", while this build can currently promise only
//! a finite operation budget, not a wall-clock deadline.
//!
//! # A partition is a bundle, not a file
//!
//! Cedar and Rego partitions are "policies, and at most one schema". A Dogwood partition is a set
//! of *typed artifacts*: a required Cedar action schema, an optional event schema, an optional
//! macro library, optional provider declarations and the provider programs those name. Two of them
//! are `.dw` — the same extension as a policy — so the walk asks
//! [`permguard_language_core::artifact`] rather than guessing from a name.

pub(crate) mod analysis;
pub mod annotations;
pub mod artifacts;
#[cfg(feature = "evaluate")]
pub(crate) mod compiled;
#[cfg(feature = "evaluate")]
pub(crate) mod event;
pub use permguard_language_core::occurrence;
pub mod projection;
pub use permguard_language_core::value;

pub use analysis::DEFAULT_MAX_WINDOW_SECONDS;

use permguard_language_core::artifact::ArtifactType;
use permguard_language_core::role::{Authoring, ExtractedPolicy, Language};

/// This language's name, as a manifest's `runtimes.<key>.language.name` spells it.
pub const NAME: &str = permguard_language_core::names::DOGWOOD;

/// The registered media type of a Dogwood policy.
pub const POLICY_MEDIA_TYPE: &str = permguard_core::domains::media::POLICY_DOGWOOD;

/// `dogwood-language`, as `Cargo.lock` pins it: read by the build script, never written by hand.
pub const LOCKED: permguard_language_core::descriptor::Locked =
    permguard_language_core::descriptor::Locked {
        name: "dogwood-language",
        version: env!("PERMGUARD_LOCKED_VERSION"),
        build: env!("PERMGUARD_LOCKED_BUILD"),
    };

/// The Cargo features `dogwood-language` is compiled with: none; `corpus`, `net` and
/// `experimental-arithmetic` stay off.
///
/// Part of what the descriptor promises: an engine evaluates what its features let it. The list
/// equals the dependency declaration exactly, and what Cargo resolves for the whole workspace is
/// exactly what it turns on — `permguard-languages`' `tests/engine_features.rs` fails otherwise.
pub const ENGINE_FEATURES: &[&str] = &[];

/// The language, every engine entry of which is inside the panic boundary: the only way out of
/// this package, so no caller reaches the engine without it.
pub fn language() -> &'static dyn Language {
    &GUARDED
}

/// The evaluating half, every compile of which is inside the same panic boundary.
///
/// Compiled only with this package's `evaluate` feature: a build that validates, as the Control
/// Plane's ingest does, carries no evaluator. Validation reads the same analysis the evaluating
/// half builds its runtime over.
#[cfg(feature = "evaluate")]
pub fn evaluating() -> &'static dyn permguard_language_core::evaluating::Evaluating {
    &GUARDED
}

/// Both halves as one engine: what an application that links this package itself registers with
/// the Data Plane it embeds.
#[cfg(feature = "evaluate")]
pub fn engine() -> permguard_language_core::Engine {
    permguard_language_core::Engine::new(language(), evaluating())
}

/// The language, guarded: the one value both halves hand out.
static GUARDED: permguard_language_core::guard::Guarded<Dogwood> =
    permguard_language_core::guard::Guarded(Dogwood);

/// The Dogwood plugin.
struct Dogwood;

impl Language for Dogwood {
    fn name(&self) -> &'static str {
        NAME
    }

    fn language_version(&self) -> &'static str {
        // The reviewed upstream revision publishes `1.0.0`.
        "1.0.0"
    }

    fn engine(&self) -> permguard_language_core::descriptor::Engine {
        use permguard_language_core::descriptor::{Capabilities, Engine, Isolation, IsolationMode};

        Engine {
            locked: crate::LOCKED,
            capabilities: Capabilities {
                features: crate::ENGINE_FEATURES,
                // Policies are lowered to Cedar with every Cedar extension available, so they reach
                // `datetime`, `decimal` and `ipaddr` (pure: none reads the clock). Information
                // providers are Rhai scripts on an engine upstream builds without its time package,
                // with no random source, pure regex helpers and — `net` off — no network function.
                extensions: &["datetime", "decimal", "ipaddr", "rhai_providers"],
                clock: false,
                randomness: false,
                io: false,
            },
            limits: &[
                "provider_call_levels",
                "provider_data_size",
                "provider_operations",
            ],
            isolation: Isolation {
                mode: IsolationMode::InProcess,
                reason: "provider work is bounded by operation and data-size limits but not by \
                         wall clock, and upstream offers no cancellation (LANG-08): from \
                         production upward a partition carrying providers is refused at load, and \
                         one without them runs in-process",
            },
        }
    }

    /// From `production` upward, the provider declarations and programs (DOGWOOD-01).
    ///
    /// A provider is Rhai code upstream bounds by operations and data size but not by wall clock,
    /// and upstream exposes no cooperative cancellation. Of the blueprint's two answers — refuse
    /// the bundle, or run the whole evaluation in a supervised worker — this build takes the first
    /// (owner decision of 2026-10-21): under `development` providers run in-process.
    fn refused_artifacts(
        &self,
        profile: permguard_core::assurance::AssuranceProfile,
    ) -> &'static [&'static str] {
        if profile.at_least(permguard_core::assurance::AssuranceProfile::Production) {
            &[artifacts::PROVIDERS, artifacts::RHAI_PROVIDER]
        } else {
            &[]
        }
    }

    /// Dogwood's wire and replication contracts are `v1alpha1`.
    fn experimental(&self) -> bool {
        true
    }

    fn policy_media_type(&self) -> &'static str {
        POLICY_MEDIA_TYPE
    }

    /// None: a Dogwood partition has *several* schemas, and which one is meant is a question
    /// `schema: bool` cannot answer. They are declared as typed artifacts instead.
    fn schema_media_type(&self) -> Option<&'static str> {
        None
    }

    fn artifacts(&self) -> &'static [&'static dyn ArtifactType] {
        artifacts::all()
    }

    fn validate_policy(&self, bytes: &[u8]) -> Result<(), String> {
        let source = source_of(bytes, "a Dogwood policy")?;
        // Parsed against the *default* service schema, which is all a single blob can be checked
        // against: whether it parses at all, and whether its macros resolve. Whether it lowers and
        // type-checks against this partition's own schemas is a question about the set, and
        // `validate_set` is where the set is asked.
        let service = dogwood_language::ServiceSchema::defaults();

        // The bound first, then the parser on a segment sized for it (BUG-0237).
        check_nesting(source).map_err(|error| format!("dogwood: {error}"))?;
        permguard_language_core::headroom::ample(|| {
            dogwood_language::ParsedPolicySet::parse(source, &service)
                .map(|_| ())
                .map_err(|error| format!("dogwood: {error}"))
        })
    }

    /// The alias a Dogwood policy file declares — Cedar's own `@id("…")` annotation, which Dogwood
    /// inherits and which its own examples use as the policy's handle — read as upstream's grammar
    /// reads it, decoded and held to the identity grammar (DOGWOOD-07).
    fn declared_alias(&self, source: &[u8]) -> Result<Option<String>, String> {
        annotations::alias(source_of(source, "a Dogwood policy")?)
    }

    fn authoring(&self) -> Option<&dyn Authoring> {
        Some(self)
    }

    /// Validates the partition as Dogwood itself will: lowered as one set, against every artifact.
    ///
    /// Not `validate_set`, which asks about "the schema": a Dogwood partition has an action schema
    /// *and* an event schema *and* possibly macros and providers, and lowering against a subset
    /// would accept a set the plane then refuses at load — the error belonging to whoever pushed
    /// it, discovered by whoever met it.
    fn validate_bundle(
        &self,
        partition: &str,
        policies: &[(&str, &[u8])],
        artifacts: &std::collections::BTreeMap<String, Vec<u8>>,
        declared: &permguard_objects::manifest::Partition,
    ) -> Result<(), String> {
        let (stored, bundle) = analysed(policies, artifacts);

        // The analysis *is* the check: it parses, lowers and validates exactly as a plane's load
        // does, which builds its runtime over this same result, so a set that passes here is a set
        // that loads there.
        let analyzed = analysis::analyze(&stored, &bundle)?;

        // And the manifest's own claim about this partition's history, against what the schemas
        // turned out to say. Run here, where the author can still fix it, as well as at load.
        permguard_language_core::temporal::check_history_scope(
            partition,
            declared.history,
            &analyzed.contract,
        )?;
        // And its input: a version 2 partition declares its one-sided fields (TL-5c).
        analysis::check_input(
            &analyzed.contract,
            &analyzed.context,
            analyzed.projections.as_ref(),
            declared.input.as_ref().map(|input| input.r#type.as_str()),
        )
    }

    /// The validator's warnings of the whole partition, from the same analysis `validate_bundle`
    /// runs: a Dogwood partition is lowered to Cedar and validated by Cedar's strict validator,
    /// whose warnings it reports under the codes a Cedar partition does (BUG-0381). A partition
    /// that does not validate has none here, `validate_bundle` refusing it.
    fn bundle_warnings(
        &self,
        policies: &[(&str, &[u8])],
        artifacts: &std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Vec<permguard_language_core::role::Warning> {
        let (stored, bundle) = analysed(policies, artifacts);

        analysis::analyze(&stored, &bundle)
            .map(|analyzed| analyzed.warnings)
            .unwrap_or_default()
    }

    /// Yes: a Dogwood policy decides against what has already happened.
    fn is_temporal(&self) -> bool {
        true
    }
}

/// What the analysis reads, from what a set-level check is handed: each policy under the name the
/// caller gave it, and every artifact this runtime registers, by type.
fn analysed(
    policies: &[(&str, &[u8])],
    artifacts: &std::collections::BTreeMap<String, Vec<u8>>,
) -> (
    Vec<permguard_language_core::evaluate::StoredPolicy>,
    permguard_language_core::artifact::Artifacts,
) {
    let mut bundle = permguard_language_core::artifact::Artifacts::default();
    for held in artifacts::all().iter().copied() {
        let Some(bytes) = artifacts.get(held.name()) else {
            continue;
        };
        bundle.insert(
            held,
            permguard_language_core::artifact::ArtifactBlob {
                name: held.canonical_filename().unwrap_or(held.name()).to_owned(),
                media_type: held.media_type().to_owned(),
                data: bytes.clone(),
            },
        );
    }
    let stored = policies
        .iter()
        .map(
            |(name, bytes)| permguard_language_core::evaluate::StoredPolicy {
                id: (*name).to_owned(),
                alias: None,
                source: bytes.to_vec(),
            },
        )
        .collect();

    (stored, bundle)
}

/// The bytes as Dogwood source, or the refusal.
pub(crate) fn source_of<'a>(bytes: &'a [u8], what: &str) -> Result<&'a str, String> {
    std::str::from_utf8(bytes).map_err(|_| format!("dogwood: {what} must be valid UTF-8"))
}

impl Authoring for Dogwood {
    fn file_extensions(&self) -> &'static [&'static str] {
        &["dw"]
    }

    fn schema_file_extensions(&self) -> &'static [&'static str] {
        &["cedarschema", "dwschema"]
    }

    fn extract(&self, source: &[u8]) -> Result<Vec<ExtractedPolicy>, String> {
        self.validate_policy(source)?;
        let text = source_of(source, "a Dogwood policy")?;

        // One file is one policy set, and Permguard stores it whole. Dogwood lowers a file as a
        // unit — a macro or an `@id` applies within it — so splitting it would change what the
        // partition means.
        Ok(vec![ExtractedPolicy {
            bytes: source.to_vec(),
            alias: annotations::alias(text)?,
        }])
    }
}

/// How deep a Dogwood policy may nest: Cedar's bound, since Dogwood is Cedar's grammar with
/// temporal operators and its parser and lowering recurse on nesting the same way (BUG-0237). A
/// text nested deeper would overflow the stack of the process that reads it — the Control Plane
/// accepting a push, the Data Plane loading it — so it is refused before any parser runs. Real
/// policies nest a handful of levels.
pub const MAX_NESTING: usize = 32;

/// Refuses a Dogwood text that nests deeper than [`MAX_NESTING`].
pub(crate) fn check_nesting(text: &str) -> Result<(), String> {
    check_nesting_of(
        text,
        permguard_language_core::nesting::Grammar::Policy,
        "a Dogwood policy",
    )
}

/// Refuses a text of `grammar` that nests deeper than [`MAX_NESTING`], naming it `what`: the
/// partition's artifacts are read by the same recursive parsers as its policies, so they are held
/// to the same bound before any of them runs (BUG-0237).
pub(crate) fn check_nesting_of(
    text: &str,
    grammar: permguard_language_core::nesting::Grammar,
    what: &str,
) -> Result<(), String> {
    let deepest = permguard_language_core::nesting::depth(text, grammar);
    if deepest > MAX_NESTING {
        return Err(format!(
            "nests {deepest} levels deep, beyond the {MAX_NESTING} {what} may"
        ));
    }
    Ok(())
}

/// Holds each artifact a partition carries to the nesting bound, as its policies are (BUG-0237).
pub(crate) fn check_artifact_nesting(
    artifacts: &permguard_language_core::artifact::Artifacts,
) -> Result<(), String> {
    use permguard_language_core::nesting::Grammar;
    for (name, grammar, what) in [
        (
            artifacts::ACTION_SCHEMA,
            Grammar::Schema,
            "an action schema",
        ),
        (artifacts::EVENT_SCHEMA, Grammar::Schema, "an event schema"),
        (artifacts::MACROS, Grammar::Policy, "a macro library"),
    ] {
        if let Some(bytes) = artifacts.bytes(name) {
            check_nesting_of(source_of(bytes, what)?, grammar, what)
                .map_err(|error| format!("dogwood: {error}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"// A comment mentioning @id("not-the-alias").
@id("read_login_not_logout")
permit (
    principal,
    action == Drupe::Action::"Read",
    resource
)
when temporal {
    formerly within 1h Drupe::Action::"Login"::response{ input.user: context.input.user }
};
"#;

    #[test]
    fn a_policy_parses_and_carries_the_alias_its_author_wrote() {
        let extracted = Dogwood.extract(POLICY.as_bytes()).expect("it parses");

        assert_eq!(extracted.len(), 1, "a file is one policy set");
        assert_eq!(extracted[0].alias.as_deref(), Some("read_login_not_logout"));
        assert_eq!(extracted[0].bytes, POLICY.as_bytes(), "stored verbatim");
    }

    #[test]
    fn an_id_inside_a_comment_is_not_the_alias() {
        // The comment above the annotation names something else on purpose.
        assert_eq!(
            Dogwood
                .declared_alias(POLICY.as_bytes())
                .expect("one alias")
                .as_deref(),
            Some("read_login_not_logout")
        );

        let unannotated = "permit (principal, action, resource) when { true };\n";
        assert_eq!(
            Dogwood
                .declared_alias(unannotated.as_bytes())
                .expect("none"),
            None
        );
        assert!(
            Dogwood
                .extract(b"@id(\"a\")\n@id(\"b\")\npermit (principal, action, resource);\n")
                .is_err(),
            "two aliases refuse the file at authoring too"
        );
    }

    /// BUG-0237: a policy nested past the bound is refused at once, naming the bound, never
    /// parsed; one nested within it, deep but real, still validates, on a thread with a small
    /// stack too.
    #[test]
    fn a_policy_nested_past_the_bound_is_refused_at_once_and_one_within_it_validates() {
        let nested = |levels: usize| {
            format!(
                "permit (principal, action, resource) when {{ {}true{} }};\n",
                "(".repeat(levels),
                ")".repeat(levels)
            )
        };
        let started = std::time::Instant::now();
        let refused = Dogwood
            .validate_policy(nested(1000).as_bytes())
            .expect_err("past the bound");
        assert!(
            refused.contains("beyond the 32 a Dogwood policy may"),
            "{refused}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        let within = nested(super::MAX_NESTING - 2);
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || Dogwood.validate_policy(within.as_bytes()))
            .expect("a thread")
            .join()
            .expect("no overflow")
            .expect("within the bound");
    }

    /// BUG-0237: a partition's artifacts are read by the same recursive parsers as its policies,
    /// so a macro library, an action schema or an event schema nested past the bound is refused at
    /// once by its own check, naming the bound, never parsed, on a thread with a small stack too.
    #[test]
    fn an_artifact_nested_past_the_bound_is_refused_at_once() {
        let deep_macros = format!(
            "macro deep() = {}true{};\n",
            "(".repeat(5000),
            ")".repeat(5000)
        );
        let deep_schema = format!(
            "namespace N {{ type T = {}String{}; }}\n",
            "Set<".repeat(5000),
            ">".repeat(5000)
        );
        for (name, bytes, what) in [
            (artifacts::MACROS, deep_macros, "a macro library"),
            (
                artifacts::ACTION_SCHEMA,
                deep_schema.clone(),
                "an action schema",
            ),
            (artifacts::EVENT_SCHEMA, deep_schema, "an event schema"),
        ] {
            let held = artifacts::all()
                .iter()
                .copied()
                .find(|artifact| artifact.name() == name)
                .expect("registered");
            let refused = std::thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || held.validate(bytes.as_bytes()))
                .expect("a thread")
                .join()
                .expect("no overflow")
                .expect_err("past the bound");
            assert!(
                refused.contains(&format!("beyond the 32 {what} may")),
                "{name}: {refused}"
            );
        }
    }

    #[test]
    fn a_source_dogwood_cannot_parse_is_refused() {
        assert!(Dogwood.validate_policy(b"permit (principal").is_err());
        assert!(Dogwood.validate_policy(&[0xff, 0xfe]).is_err());
    }

    /// DOGWOOD-01: from `production` upward the providers are refused, whichever of the two a
    /// partition carries; below it, and for a partition without them, nothing is.
    #[test]
    fn providers_are_refused_from_production_and_nothing_else_is() {
        use crate::artifact_type;
        use permguard_core::assurance::AssuranceProfile;
        use permguard_language_core::artifact::{ArtifactBlob, Artifacts};

        let carrying = |names: &[&str]| {
            let mut bundle = Artifacts::default();
            for name in names {
                bundle.insert(
                    artifact_type(name).expect("a registered artifact"),
                    ArtifactBlob {
                        name: (*name).to_owned(),
                        media_type: String::new(),
                        data: b"x".to_vec(),
                    },
                );
            }
            bundle
        };
        let floor = |profile, bundle: &Artifacts| {
            permguard_language_core::registry::check_artifact_floor_of(
                &permguard_language_core::guard::Guarded(crate::Dogwood),
                profile,
                bundle,
            )
        };

        for profile in [AssuranceProfile::Production, AssuranceProfile::Regulated] {
            for refused in [artifacts::PROVIDERS, artifacts::RHAI_PROVIDER] {
                let why = floor(profile, &carrying(&[artifacts::ACTION_SCHEMA, refused]))
                    .expect_err("a provider is refused");
                assert!(why.contains(refused), "{why}");
                assert!(why.contains(profile.as_str()), "{why}");
            }
            floor(
                profile,
                &carrying(&[artifacts::ACTION_SCHEMA, artifacts::EVENT_SCHEMA]),
            )
            .expect("a partition without providers serves");
        }
        floor(
            AssuranceProfile::Development,
            &carrying(&[artifacts::PROVIDERS, artifacts::RHAI_PROVIDER]),
        )
        .expect("below production providers run in-process");
        assert!(
            Dogwood
                .engine()
                .isolation
                .reason
                .contains("from production upward"),
            "the descriptor says why"
        );
    }

    /// BUG-0381: a Dogwood partition is validated by Cedar's strict validator, and its warnings
    /// are said under the codes a Cedar partition's are, each naming the policy that drew it,
    /// and refused where warnings are errors; a partition that does not validate has none here,
    /// its errors being `validate_bundle`'s.
    #[test]
    fn the_validators_warnings_carry_the_codes_a_cedar_partition_reports() {
        let bundle: std::collections::BTreeMap<String, Vec<u8>> = [
            (
                artifacts::ACTION_SCHEMA,
                include_str!(
                    "../../permguard-languages/tests/fixtures/dogwood/read-login-not-logout.cedarschema"
                ),
            ),
            (
                artifacts::EVENT_SCHEMA,
                include_str!("../../permguard-languages/tests/fixtures/dogwood/pinned.dwschema"),
            ),
        ]
        .into_iter()
        .map(|(name, text)| (name.to_owned(), text.as_bytes().to_vec()))
        .collect();
        let guarded = permguard_language_core::guard::Guarded(Dogwood);
        let warned = |policy: &str| {
            guarded.bundle_warnings(&[("governance/never.dw", policy.as_bytes())], &bundle)
        };

        // `Read` applies to no `Gateway` principal: a policy that can never apply.
        let never = "@id(\"never_applies\")\npermit (principal, action == Drupe::Action::\"Read\", \
                     resource) when { principal is Drupe::Gateway };\n";
        let found = warned(never);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].code, "cedar.impossible_policy");
        assert_eq!(found[0].policy.as_deref(), Some("governance/never.dw"));
        let refused = permguard_language_core::registry::check_warnings_of(
            &guarded,
            true,
            &[("governance/never.dw", never.as_bytes())],
            &bundle,
        )
        .expect_err("regulated refuses a warning");
        assert!(
            refused.contains("[cedar.impossible_policy] policy governance/never.dw"),
            "{refused}"
        );

        // A right-to-left override inside a string: Trojan-source text.
        let bidi = "@id(\"bidi\")\npermit (principal, action == Drupe::Action::\"Read\", resource) \
                    when { context.input.document == \"doc\u{202e}1\" };\n";
        let codes: Vec<&str> = warned(bidi).iter().map(|warning| warning.code).collect();
        assert!(codes.contains(&"cedar.bidi_chars_in_string"), "{codes:?}");

        assert!(warned(POLICY).is_empty(), "a valid set warns of nothing");
        let typed = "@id(\"typed\")\npermit (principal, action == Drupe::Action::\"Read\", \
                     resource) when { context.input.document == 1 };\n";
        assert!(
            warned(typed).is_empty(),
            "an invalid set is refused, not warned of"
        );
    }

    #[test]
    fn the_language_declares_no_single_schema_and_several_artifacts_instead() {
        assert_eq!(Dogwood.schema_media_type(), None);
        assert!(
            Dogwood.artifacts().len() >= 2,
            "a Dogwood partition is a bundle"
        );
    }
}

/// The registered artifact types of this language, by name, for the tests.
#[cfg(test)]
mod testing {
    use permguard_language_core::artifact::ArtifactType;
    use permguard_language_core::role::Language as _;

    /// The artifact type of that name this language registers.
    pub(crate) fn artifact_type(name: &str) -> Option<&'static dyn ArtifactType> {
        super::Dogwood
            .artifacts()
            .iter()
            .copied()
            .find(|held| held.name() == name)
    }
}

#[cfg(test)]
use testing::artifact_type;
