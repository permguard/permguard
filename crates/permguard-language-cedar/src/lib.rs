// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Cedar, through the official `cedar-policy` crate.
//!
//! A Cedar file may hold many policies; each is versioned on its own. The
//! splitter walks the source once — string- and comment-aware — and cuts at
//! the `;` that closes each policy at nesting depth zero, so every policy's
//! bytes are the **verbatim authored slice**, annotations included, never a
//! re-rendering. Each slice is then parsed by Cedar itself: the splitter
//! decides *where* a policy ends, the official parser decides *whether* it
//! is one.

#[cfg(feature = "evaluate")]
mod evaluate;

use std::str::FromStr as _;

use permguard_language_core::role::{Authoring, ExtractedPolicy, Language};

/// This language's name, as a manifest's `runtime.language.name` spells it.
pub const NAME: &str = permguard_language_core::names::CEDAR;
/// The registered media type of a Cedar policy.
pub const POLICY_MEDIA_TYPE: &str = permguard_core::domains::media::POLICY_CEDAR;
/// The registered media type of a Cedar schema.
pub const SCHEMA_MEDIA_TYPE: &str = permguard_core::domains::media::SCHEMA_CEDAR;

/// `cedar-policy`, as `Cargo.lock` pins it: read by the build script, never written by hand.
pub const LOCKED: permguard_language_core::descriptor::Locked =
    permguard_language_core::descriptor::Locked {
        name: "cedar-policy",
        version: env!("PERMGUARD_LOCKED_VERSION"),
        build: env!("PERMGUARD_LOCKED_BUILD"),
    };

/// The Cargo features `cedar-policy` is compiled with, sorted: its upstream default set.
///
/// Part of what the descriptor promises: an engine evaluates what its features let it, so a feature
/// added in the workspace manifest is a capability added to every Cedar policy. The list equals the
/// dependency declaration exactly, and what Cargo resolves for the whole workspace is exactly what
/// it turns on — `permguard-languages`' `tests/engine_features.rs` fails otherwise.
pub const ENGINE_FEATURES: &[&str] = &["datetime", "decimal", "ipaddr"];

/// The language, every engine entry of which is inside the panic boundary: the only way out of
/// this package, so no caller reaches the engine without it.
pub fn language() -> &'static dyn Language {
    &GUARDED
}

/// The evaluating half, every compile of which is inside the same panic boundary.
///
/// Compiled only with this package's `evaluate` feature: a build that validates, as the Control
/// Plane's ingest does, carries no evaluator.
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
static GUARDED: permguard_language_core::guard::Guarded<Cedar> =
    permguard_language_core::guard::Guarded(Cedar);

/// The Cedar plugin.
struct Cedar;

impl Language for Cedar {
    fn name(&self) -> &'static str {
        NAME
    }

    fn language_version(&self) -> &'static str {
        // Cedar's language is versioned by its engine's releases: the version is the locked
        // `cedar-policy`'s, read from `Cargo.lock` at build time and never written by hand.
        crate::LOCKED.version
    }

    fn engine(&self) -> permguard_language_core::descriptor::Engine {
        use permguard_language_core::descriptor::{Capabilities, Engine, Isolation, IsolationMode};

        Engine {
            locked: crate::LOCKED,
            capabilities: Capabilities {
                features: crate::ENGINE_FEATURES,
                // The extension types those features add; none reads the clock or draws a value.
                extensions: &["datetime", "decimal", "ipaddr"],
                clock: false,
                randomness: false,
                io: false,
            },
            limits: &[],
            isolation: Isolation {
                mode: IsolationMode::InProcess,
                reason: "Cedar evaluation terminates by construction and holds no state between \
                         requests",
            },
        }
    }

    fn policy_media_type(&self) -> &'static str {
        POLICY_MEDIA_TYPE
    }

    fn schema_media_type(&self) -> Option<&'static str> {
        Some(SCHEMA_MEDIA_TYPE)
    }

    fn artifacts(&self) -> &'static [&'static dyn permguard_language_core::artifact::ArtifactType] {
        const SCHEMA: &SchemaArtifact = &SchemaArtifact;

        &[SCHEMA]
    }

    fn validate_policy(&self, bytes: &[u8]) -> Result<(), String> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "a Cedar policy must be valid UTF-8".to_owned())?;
        parse_policy(text).map(|_| ())
    }

    fn validate_schema(&self, bytes: &[u8]) -> Result<(), String> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| "a Cedar schema must be valid UTF-8".to_owned())?;
        check_nesting(text, Grammar::Schema).map_err(|error| format!("cedar schema: {error}"))?;
        permguard_language_core::headroom::ample(|| {
            cedar_policy::Schema::from_cedarschema_str(text)
                .map(|_| ())
                .map_err(|error| format!("cedar schema: {error}"))
        })
    }
    /// Cedar's marker is the `@alias("…")` annotation of the first policy, read from the parsed
    /// policy: text inside a comment or a string is never an alias.
    fn declared_alias(&self, source: &[u8]) -> Result<Option<String>, String> {
        let text = std::str::from_utf8(source)
            .map_err(|_| "a Cedar policy must be valid UTF-8".to_owned())?;
        match split_policies(text).first() {
            Some(first) => alias_of(first),
            None => Ok(None),
        }
    }

    /// The set-level check the data plane's load gate runs, run early: parse
    /// every policy, and — when the partition has a schema — validate the
    /// whole set against it in **strict** mode. One implementation for
    /// authoring, commit acceptance and load, so the three can never disagree
    /// about what satisfies a schema.
    fn validate_set(
        &self,
        policies: &[(&str, &[u8])],
        schema: Option<&[u8]>,
    ) -> Result<(), String> {
        let mut set = cedar_policy::PolicySet::new();
        for (name, bytes) in policies {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| format!("cedar: policy {name} is not valid UTF-8"))?;
            let policy = parse_policy(text)
                .map_err(|error| format!("cedar: policy {name} does not parse: {error}"))?;
            let id = cedar_policy::PolicyId::from_str(name)
                .map_err(|error| format!("cedar: policy id {name}: {error}"))?;
            set.add(policy.new_id(id))
                .map_err(|error| format!("cedar: policy {name}: {error}"))?;
        }
        if let Some(bytes) = schema {
            let schema = parse_schema(bytes)?;
            check_against_schema(&set, &schema)?;
        }

        Ok(())
    }

    /// The schema's warnings and the strict validator's, each with its stable code: the half of
    /// the compile gate `validate_set` does not refuse. A set that does not parse, or a schema
    /// that does not, has none here, since `validate_set` already refuses it.
    fn set_warnings(
        &self,
        policies: &[(&str, &[u8])],
        schema: Option<&[u8]>,
    ) -> Vec<permguard_language_core::role::Warning> {
        warnings_of(policies, schema).unwrap_or_default()
    }

    /// From `production` upward a Cedar partition carries a schema (CEDAR-05): untyped Cedar
    /// evaluates whatever the request says an entity is, and a policy reads differently than it
    /// runs. Schema-less Cedar remains a development compatibility mode.
    fn required_schemas(
        &self,
        profile: permguard_core::assurance::AssuranceProfile,
    ) -> &'static [&'static str] {
        if profile.at_least(permguard_core::assurance::AssuranceProfile::Production) {
            &[SCHEMA_ARTIFACT]
        } else {
            &[]
        }
    }

    fn authoring(&self) -> Option<&dyn Authoring> {
        Some(self)
    }
}

/// Parses a Cedar schema from its authored text.
pub(crate) fn parse_schema(bytes: &[u8]) -> Result<cedar_policy::Schema, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "cedar: the schema is not valid UTF-8".to_owned())?;
    check_nesting(text, Grammar::Schema)
        .map_err(|error| format!("cedar: the schema does not parse: {error}"))?;
    let (schema, _warnings) = permguard_language_core::headroom::ample(|| {
        cedar_policy::Schema::from_cedarschema_str(text)
            .map_err(|error| format!("cedar: the schema does not parse: {error}"))
    })?;

    Ok(schema)
}

/// The warnings of a policy set and its schema, or `None` when either does not parse.
fn warnings_of(
    policies: &[(&str, &[u8])],
    schema: Option<&[u8]>,
) -> Option<Vec<permguard_language_core::role::Warning>> {
    use cedar_policy::{ValidationMode, Validator};
    use permguard_language_core::role::Warning;

    let mut set = cedar_policy::PolicySet::new();
    for (name, bytes) in policies {
        let policy = parse_policy(std::str::from_utf8(bytes).ok()?).ok()?;
        let id = cedar_policy::PolicyId::from_str(name).ok()?;
        set.add(policy.new_id(id)).ok()?;
    }
    let Some(bytes) = schema else {
        // No schema, no validator: only a schema's declarations and the typechecker warn.
        return Some(Vec::new());
    };
    let text = std::str::from_utf8(bytes).ok()?;
    check_nesting(text, Grammar::Schema).ok()?;
    let (schema, schema_warnings) = permguard_language_core::headroom::ample(|| {
        cedar_policy::Schema::from_cedarschema_str(text)
            .ok()
            .map(|(schema, warnings)| (schema, warnings.collect::<Vec<_>>()))
    })?;
    let mut warnings: Vec<Warning> = schema_warnings
        .iter()
        .map(|warning| Warning {
            code: schema_warning_code(warning),
            policy: None,
            message: warning.to_string(),
        })
        .collect();
    let result = permguard_language_core::headroom::ample(|| {
        Validator::new(schema.clone()).validate(&set, ValidationMode::Strict)
    });
    warnings.extend(result.validation_warnings().map(|warning| Warning {
        code: validation_warning_code(warning),
        policy: Some(warning.policy_id().to_string()),
        message: warning.to_string(),
    }));

    Some(warnings)
}

/// The stable code of a validator warning. Cedar marks the enum non-exhaustive: one this build
/// does not know by name is `cedar.warning`, reported all the same.
fn validation_warning_code(warning: &cedar_policy::ValidationWarning) -> &'static str {
    use cedar_policy::ValidationWarning as W;

    match warning {
        W::MixedScriptString(_) => "cedar.mixed_script_string",
        W::BidiCharsInString(_) => "cedar.bidi_chars_in_string",
        W::BidiCharsInIdentifier(_) => "cedar.bidi_chars_in_identifier",
        W::MixedScriptIdentifier(_) => "cedar.mixed_script_identifier",
        W::ConfusableIdentifier(_) => "cedar.confusable_identifier",
        W::ImpossiblePolicy(_) => "cedar.impossible_policy",
        _ => "cedar.warning",
    }
}

/// The stable code of a schema warning, `cedar.schema_warning` for one this build does not know.
fn schema_warning_code(warning: &cedar_policy::SchemaWarning) -> &'static str {
    use cedar_policy::SchemaWarning as W;

    match warning {
        W::ShadowsBuiltin(_) => "cedar.schema_shadows_builtin",
        W::ShadowsEntity(_) => "cedar.schema_shadows_entity",
        _ => "cedar.schema_warning",
    }
}

/// Validates a policy set against its schema, strict mode.
///
/// The one definition of "satisfies the schema" — authoring, commit
/// acceptance and the data plane's load all call this, which is what makes
/// the promise "what validates is what serves" a fact rather than a hope.
pub(crate) fn check_against_schema(
    set: &cedar_policy::PolicySet,
    schema: &cedar_policy::Schema,
) -> Result<(), String> {
    use cedar_policy::{ValidationMode, Validator};

    // The strict validator recurses on each policy's tree: on a stack segment sized for the bound,
    // whichever thread — a Control Plane accepting a push included — asked.
    let result = permguard_language_core::headroom::ample(|| {
        Validator::new(schema.clone()).validate(set, ValidationMode::Strict)
    });
    if !result.validation_passed() {
        let refused: Vec<String> = result
            .validation_errors()
            .map(|error| error.to_string())
            .collect();

        return Err(format!(
            "cedar: the policies do not satisfy the partition's schema: {}",
            refused.join("; ")
        ));
    }

    Ok(())
}

/// The declared alias of one policy: its `@alias("…")` annotation, as the official parser decoded
/// it (CEDAR-03).
///
/// Never a search over the source: an `@alias(` inside a comment or a string literal is text, and
/// text must not become audit identity. Cedar's parser decodes the escapes and refuses a policy
/// that repeats an annotation, so the value here is the one canonical value; it is then held to
/// the common identity grammar.
fn alias_of(policy: &str) -> Result<Option<String>, String> {
    let parsed = parse_policy(policy)?;
    let Some(alias) = parsed.annotation(ALIAS_ANNOTATION) else {
        return Ok(None);
    };
    permguard_language_core::role::identity_alias(alias)
        .map_err(|error| format!("cedar: {error}"))?;

    Ok(Some(alias.to_owned()))
}

/// How deep a policy or a schema may nest: brackets (parentheses, square brackets, braces), and
/// the constructs Cedar nests without them — an `if` in a policy, a `Set<…>` in a schema.
///
/// Cedar's parser recurses on nesting, so the depth of the text is the depth of the stack it
/// needs: about 40 levels overflow a 2 MiB stack in a debug build, about 200 an 8 MiB one. The
/// bound is checked before the parser ever runs, wherever a Cedar text is parsed — authoring, the
/// Control Plane's acceptance of a push, the Data Plane's load — so one pushed policy cannot take
/// down the process that reads it. Real policies nest a handful of levels.
pub const MAX_NESTING: usize = 32;

/// How many binary operators a policy may chain along one path (BUG-0393, BUG-0394).
///
/// `a || b || c` nests one node per operator without a bracket, and Cedar's evaluator recurses once
/// per node: with the megabyte of stack every evaluation is guaranteed
/// (`permguard_language_core::headroom`), about 230 chained operators evaluate and about 260 are
/// declined as "recursion limit reached", on debug and release builds alike, while the parser
/// overflows its segment and aborts the process at some tens of thousands. Half of what evaluates,
/// so a policy the push accepts answers the same on every thread, the [`MAX_NESTING`] levels
/// around the chain included. A long list of alternatives is a set: `[User::"a", User::"b"]`.
pub const MAX_OPERATORS: usize = 128;

pub(crate) use permguard_language_core::nesting::Grammar;

/// Refuses a text that nests deeper than [`MAX_NESTING`], or a policy that chains more than
/// [`MAX_OPERATORS`] operators (see [`permguard_language_core::nesting`]).
pub(crate) fn check_nesting(text: &str, grammar: Grammar) -> Result<(), String> {
    let deepest = permguard_language_core::nesting::depth(text, grammar);
    if deepest > MAX_NESTING {
        return Err(format!(
            "nests {deepest} levels deep, beyond the {MAX_NESTING} a Cedar text may"
        ));
    }
    if grammar == Grammar::Policy {
        let chained = permguard_language_core::nesting::operators(text);
        if chained > MAX_OPERATORS {
            return Err(format!(
                "chains {chained} operators, beyond the {MAX_OPERATORS} a Cedar expression may: \
                 write a long list of alternatives as a set"
            ));
        }
    }

    Ok(())
}

/// Parses one Cedar policy: the nesting bound first, then the official parser on a stack segment
/// sized for that bound.
pub(crate) fn parse_policy(text: &str) -> Result<cedar_policy::Policy, String> {
    check_nesting(text, Grammar::Policy).map_err(|error| format!("cedar: {error}"))?;
    permguard_language_core::headroom::ample(|| {
        cedar_policy::Policy::from_str(text).map_err(|error| format!("cedar: {error}"))
    })
}

/// The annotation that carries a Cedar policy's alias.
const ALIAS_ANNOTATION: &str = "alias";

/// Cuts a Cedar source at every policy-terminating `;`: nesting depth zero,
/// outside strings and line comments. Returns the trimmed verbatim slices.
///
/// What the author wrote stays with the policy it was written for (BUG-0298, DEC-0031): a
/// comment on the line of a policy's `;` (`permit(…); // TEMP: remove after the audit`) is that
/// policy's, not the next one's, and the comments after the last policy are the last policy's,
/// never dropped. Comment lines between two policies lead the second, as before.
fn split_policies(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    // The byte ranges of the slices, untrimmed: a trailing comment extends the range it ends.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut start = 0usize;
    let mut depth: i64 = 0;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_comment = false;
    let mut at = 0usize;

    while at < bytes.len() {
        let c = bytes[at];
        if in_comment {
            if c == b'\n' {
                in_comment = false;
            }
        } else if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
        } else {
            match c {
                b'"' => in_string = true,
                b'/' if at + 1 < bytes.len() && bytes[at + 1] == b'/' => in_comment = true,
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' => depth -= 1,
                b';' if depth == 0 => {
                    let mut end = at + 1;
                    // The rest of the line, when it holds only blanks and a line comment.
                    let line_end = text[end..].find('\n').map_or(text.len(), |at| end + at);
                    if text[end..line_end].trim_start().starts_with("//") {
                        end = line_end;
                        at = line_end.saturating_sub(1);
                    }
                    if !is_blank(&text[start..end]) {
                        ranges.push((start, end));
                    }
                    start = end;
                }
                _ => {}
            }
        }
        at += 1;
    }
    // Whatever trails without a `;` is left for the parser to refuse — a
    // truncated policy must be an error, not silently dropped. Comments alone
    // after the last policy are that policy's.
    let tail = text[start..].trim();
    if !is_blank(tail) {
        ranges.push((start, text.len()));
    } else if !tail.is_empty()
        && let Some(last) = ranges.last_mut()
    {
        last.1 = text.len();
    }
    ranges
        .into_iter()
        .map(|(from, to)| text[from..to].trim())
        .collect()
}

/// Whether a slice holds nothing but whitespace and line comments.
fn is_blank(slice: &str) -> bool {
    slice
        .lines()
        .all(|line| line.trim().is_empty() || line.trim().starts_with("//"))
}

impl Authoring for Cedar {
    fn schema_file_extensions(&self) -> &'static [&'static str] {
        &[SCHEMA_EXTENSION]
    }

    fn file_extensions(&self) -> &'static [&'static str] {
        &["cedar"]
    }

    fn extract(&self, source: &[u8]) -> Result<Vec<ExtractedPolicy>, String> {
        let text = std::str::from_utf8(source)
            .map_err(|_| "a Cedar source must be valid UTF-8".to_owned())?;
        let mut policies = Vec::new();
        for slice in split_policies(text) {
            // `alias_of` parses the statement, so it is validated there, once.
            policies.push(ExtractedPolicy {
                bytes: slice.as_bytes().to_vec(),
                alias: alias_of(slice)?,
            });
        }
        Ok(policies)
    }
}

/// The registered type of a Cedar partition's schema.
///
/// Cedar's one schema, described the same way every other artifact is. It exists so nothing
/// downstream has to keep a second, older idea of what a partition holds beside the registry: the
/// legacy manifest flag `schema: true` names *this* type, and the walk that reads a Cedar
/// partition is the walk that reads a Dogwood one.
pub const SCHEMA_ARTIFACT: &str = permguard_core::domains::artifact::CEDAR_SCHEMA_V1;
/// The file extension a Cedar schema is authored in.
pub const SCHEMA_EXTENSION: &str = "cedarschema";

/// The Cedar schema artifact.
pub struct SchemaArtifact;

impl permguard_language_core::artifact::ArtifactType for SchemaArtifact {
    fn name(&self) -> &'static str {
        SCHEMA_ARTIFACT
    }

    fn media_type(&self) -> &'static str {
        SCHEMA_MEDIA_TYPE
    }

    fn runtime(&self) -> &'static str {
        NAME
    }

    fn role(&self) -> permguard_language_core::artifact::ArtifactRole {
        permguard_language_core::artifact::ArtifactRole::Schema
    }

    fn semantic_role(&self) -> &'static str {
        "schema"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[SCHEMA_EXTENSION]
    }

    fn cardinality(&self) -> permguard_language_core::artifact::Cardinality {
        permguard_language_core::artifact::Cardinality::ZeroOrOne
    }

    fn validate(&self, bytes: &[u8]) -> Result<(), String> {
        permguard_language_core::role::Language::validate_schema(&Cedar, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CEDAR-03: the alias is the parsed annotation. `@alias(` in a comment or inside a string
    /// literal is text, an escaped value decodes to its one canonical form, and a policy that
    /// repeats the annotation or declares an alias outside the identity grammar is refused.
    #[test]
    fn the_alias_is_the_parsed_annotation_and_nothing_that_looks_like_one() {
        let alias = |source: &str| Cedar.declared_alias(source.as_bytes());

        assert_eq!(
            alias("// @alias(\"in-a-comment\")\npermit (principal, action, resource);"),
            Ok(None)
        );
        assert_eq!(
            alias(
                "@id(\"note\")\npermit (principal, action, resource) when { \"@alias(\\\"in-a-string\\\")\" == \"x\" };"
            ),
            Ok(None)
        );
        assert_eq!(
            alias("@alias(\"billing\\u{2d}ro\")\npermit (principal, action, resource);"),
            Ok(Some("billing-ro".to_owned())),
            "an escaped value decodes canonically"
        );
        assert!(
            alias("@alias(\"one\")\n@alias(\"two\")\npermit (principal, action, resource);")
                .is_err(),
            "two aliases are ambiguous"
        );
        for outside in [
            "Billing",
            "billing ro",
            ".billing",
            "billing-",
            "",
            &"a".repeat(129),
        ] {
            let source = format!("@alias(\"{outside}\")\npermit (principal, action, resource);");
            assert!(
                alias(&source).is_err(),
                "`{outside}` is outside the grammar"
            );
        }
        let extracted = Cedar
            .extract(b"// @alias(\"decoy\")\n@alias(\"real-one\")\npermit (principal, action, resource);")
            .expect("extracts");
        assert_eq!(extracted[0].alias.as_deref(), Some("real-one"));
        assert!(
            Cedar
                .extract(b"@alias(\"Not Valid\")\npermit (principal, action, resource);")
                .is_err(),
            "authoring refuses an alias outside the grammar"
        );
    }

    const TWO: &str = r#"// billing policies
@alias("billing-ro")
permit (
    principal in Group::"finance",
    action == Action::"read",
    resource
);

permit (principal, action == Action::"list", resource);
"#;

    #[test]
    fn splits_two_policies_verbatim() {
        let policies = Cedar.extract(TWO.as_bytes()).unwrap();
        assert_eq!(policies.len(), 2);
        // Verbatim means the leading comment travels with its policy.
        assert!(policies[0].bytes.starts_with(b"// billing policies"));
        assert_eq!(policies[0].alias.as_deref(), Some("billing-ro"));
        assert_eq!(policies[1].alias, None);
        // Verbatim: the slice ends exactly at its `;`.
        assert!(policies[0].bytes.ends_with(b";"));
    }

    /// BUG-0298, DEC-0031: a comment on the line of a policy's `;` is that policy's, the
    /// comments after the last policy are the last policy's, and comment lines between two
    /// policies lead the second; a policy with no comment after it keeps exactly its bytes.
    #[test]
    fn a_comment_stays_with_the_policy_it_was_written_for() {
        let source = "permit (principal, action == Action::\"read\", resource); // TEMP: remove after 2026-12 audit\n\
                      // why bob is denied\n\
                      forbid (principal == User::\"bob\", action, resource);\n\
                      // end of file: reviewed by security\n";
        let policies = Cedar.extract(source.as_bytes()).unwrap();
        assert_eq!(policies.len(), 2);
        let first = String::from_utf8(policies[0].bytes.clone()).unwrap();
        let second = String::from_utf8(policies[1].bytes.clone()).unwrap();
        assert!(
            first.ends_with("; // TEMP: remove after 2026-12 audit"),
            "{first}"
        );
        assert!(second.starts_with("// why bob is denied"), "{second}");
        assert!(!second.contains("TEMP"), "{second}");
        assert!(
            second.ends_with("// end of file: reviewed by security"),
            "{second}"
        );

        let plain = "permit (principal, action, resource);\n";
        let policies = Cedar.extract(plain.as_bytes()).unwrap();
        assert_eq!(policies[0].bytes, b"permit (principal, action, resource);");
        // A `;` inside the trailing comment does not split.
        let semicolon = "permit (principal, action, resource); // a; b\npermit (principal, action == Action::\"x\", resource);\n";
        let policies = Cedar.extract(semicolon.as_bytes()).unwrap();
        assert_eq!(policies.len(), 2);
        assert!(policies[0].bytes.ends_with(b"// a; b"));
    }

    #[test]
    fn semicolons_inside_strings_do_not_split() {
        let source = r#"permit (principal, action, resource) when { resource.tag == "a;b" };"#;
        let policies = Cedar.extract(source.as_bytes()).unwrap();
        assert_eq!(policies.len(), 1);
    }

    #[test]
    fn broken_cedar_is_refused() {
        assert!(Cedar.extract(b"permit (principal").is_err());
        assert!(Cedar.validate_policy(b"not cedar at all;").is_err());
    }

    /// BUG-0257: the validator's and the schema's warnings are reported with stable codes, each
    /// naming its policy; a set that only warns still validates; the profile check refuses it
    /// only when told warnings are errors.
    #[test]
    fn warnings_are_reported_with_stable_codes_and_refused_only_where_asked() {
        let schema = "entity User;\nentity Document;\naction read appliesTo { principal: [User], resource: [Document] };\n";
        let never: &[u8] =
            br#"permit (principal, action == Action::"read", resource) when { false };"#;
        let read: &[u8] = br#"permit (principal, action == Action::"read", resource);"#;
        let policies = [("p-read", read), ("p-never", never)];

        assert!(
            Cedar
                .validate_set(&policies, Some(schema.as_bytes()))
                .is_ok()
        );
        let warnings = Cedar.set_warnings(&policies, Some(schema.as_bytes()));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].code, "cedar.impossible_policy");
        assert_eq!(warnings[0].policy.as_deref(), Some("p-never"));
        assert!(
            warnings[0]
                .to_string()
                .starts_with("[cedar.impossible_policy] policy p-never: "),
            "{}",
            warnings[0]
        );

        // An entity named after an extension type shadows a builtin: a schema warning.
        let shadowing = "entity decimal;\nentity User;\nentity Document;\naction read appliesTo { principal: [User], resource: [Document] };\n";
        let warnings = Cedar.set_warnings(&[("p-read", read)], Some(shadowing.as_bytes()));
        assert!(
            warnings
                .iter()
                .any(|warning| warning.code == "cedar.schema_shadows_builtin"
                    && warning.policy.is_none()),
            "{warnings:?}"
        );

        // Clean, unparseable or schema-less sets draw none here.
        assert!(
            Cedar
                .set_warnings(&[("p-read", read)], Some(schema.as_bytes()))
                .is_empty()
        );
        assert!(
            Cedar
                .set_warnings(&[("p-bad", b"permit (")], Some(schema.as_bytes()))
                .is_empty()
        );
        assert!(Cedar.set_warnings(&policies, None).is_empty());

        // Asked of the partition's bundle, the schema found in it by its role (BUG-0381).
        let bundle = std::collections::BTreeMap::from([(
            SCHEMA_ARTIFACT.to_owned(),
            schema.as_bytes().to_vec(),
        )]);
        let check = |refused| {
            permguard_language_core::registry::check_warnings_of(
                &Cedar, refused, &policies, &bundle,
            )
        };
        assert_eq!(check(false).expect("reported, not refused").len(), 1);
        let why = check(true).expect_err("refused where warnings are errors");
        assert!(
            why.contains("[cedar.impossible_policy] policy p-never"),
            "{why}"
        );
        assert!(why.contains("`regulated`"), "{why}");
    }

    #[test]
    fn schema_validation() {
        let schema = r#"
entity User;
entity Document;
action read appliesTo { principal: [User], resource: [Document] };
"#;
        assert!(Cedar.validate_schema(schema.as_bytes()).is_ok());
        assert!(Cedar.validate_schema(b"entity ;;;").is_err());
    }
}
