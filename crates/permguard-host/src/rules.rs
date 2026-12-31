// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The rules of an Identity Source (`req1-iam-community.md` Why a mapping, An external PKI,
//! Register an `oidc` issuer as an Identity Source): what maps a subject a source vouches for, a
//! SPIFFE ID, a SAN URI, a SAN DNS name or the value of an `oidc` source's claim, to the Permguard
//! ID every Plane uses. The Authority Plane maps by them at `/token`, a Host by the published
//! document's when it verifies a peer.
//!
//! | Rule       | Pattern                                                                                   |
//! | ---------- | ----------------------------------------------------------------------------------------- |
//! | `spiffe:`  | `spiffe://<trust domain>/<path>`, each segment a literal or a `{name}`; of the source's trust domain |
//! | `uri:`     | `scheme://host/path`, each path segment a literal or a `{name}`, as a SPIFFE rule is     |
//! | `dns:`     | labels, each a literal or a `{name}` standing for one whole label; the `{name}` labels first, at least two literal labels last; compared in lower case |
//! | `subject:` | literal text and at most [`MAX_SUBJECT_NAMES`] `{name}`, never two side by side; the text compared exactly, case included, each `{name}` standing for 1 to 63 of `[a-z0-9-]`; a value it matches two ways is mapped by none |
//!
//! Every rule's `permguard` is an identifier of the Authority Plane's trust domain and partition,
//! written literally, using only names its pattern names, each a whole segment; `*` is refused.
//! Of a credential's subjects exactly one is mapped, by exactly one rule: none, or two, and the
//! credential is refused.

use std::collections::BTreeMap;

use permguard_authority_contract::published::{MapRule, RuleForm};
use permguard_core::identifier::{ObjectKind, PermguardId, PermguardIdPrefix, community_serves};

use permguard_host_core::spiffe::{SCHEME as SPIFFE_SCHEME, SpiffeId};

/// The most rules a source maps by.
pub const MAX_RULES: usize = 64;
/// The most `{name}` a `subject:` rule holds.
pub const MAX_SUBJECT_NAMES: usize = 4;
/// The most characters a `{name}` of a `subject:` rule stands for: one segment of a Permguard ID.
const MAX_SUBJECT_NAME_CHARS: usize = 63;

/// One part of a pattern: a literal, or a `{name}` standing for one whole segment or label.
#[derive(Debug, PartialEq, Eq)]
enum Part<'a> {
    Literal(&'a str),
    Name(&'a str),
}

/// A pattern read: what it must equal before its parts, and its parts.
struct Pattern<'a> {
    /// A SPIFFE rule's trust domain, a URI rule's scheme and host; nothing for a DNS rule.
    origin: String,
    parts: Vec<Part<'a>>,
}

/// The name `{name}` stands for, when it is one.
fn name_of(text: &str) -> Option<&str> {
    text.strip_prefix('{')?.strip_suffix('}')
}

fn valid_name(name: &str) -> bool {
    name.bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// A DNS label as a rule writes it, or a certificate names it: letters, digits and `-`, never at
/// either end, at most 63 octets, in lower case once compared.
fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn parts<'a>(segments: impl Iterator<Item = &'a str>) -> Vec<Part<'a>> {
    segments
        .map(|segment| match name_of(segment) {
            Some(name) => Part::Name(name),
            None => Part::Literal(segment),
        })
        .collect()
}

/// `scheme://host` and the path of `uri`, the host in lower case; `None` when it is no such URI
/// or holds a query or a fragment.
fn split_uri(uri: &str) -> Option<(String, &str)> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme.is_empty() || rest.contains(['?', '#']) {
        return None;
    }
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    if host.is_empty() || host.contains('@') {
        return None;
    }
    Some((
        format!(
            "{}://{}",
            scheme.to_ascii_lowercase(),
            host.to_ascii_lowercase()
        ),
        path,
    ))
}

fn pattern_of(form: RuleForm, text: &str) -> Option<Pattern<'_>> {
    match form {
        RuleForm::Spiffe => {
            let rest = text.strip_prefix(SPIFFE_SCHEME)?;
            let (trust_domain, path) = rest.split_once('/')?;
            Some(Pattern {
                origin: trust_domain.to_owned(),
                parts: parts(path.split('/')),
            })
        }
        RuleForm::Uri => {
            let (origin, path) = split_uri(text)?;
            Some(Pattern {
                origin,
                parts: parts(path.split('/')),
            })
        }
        RuleForm::Dns => Some(Pattern {
            origin: String::new(),
            parts: parts(text.split('.')),
        }),
        RuleForm::Subject => Some(Pattern {
            origin: String::new(),
            parts: subject_parts(text)?,
        }),
    }
}

/// The parts of a `subject:` pattern: literal text, and each `{name}` between braces; `None` when
/// a brace is left open or closed alone.
fn subject_parts(text: &str) -> Option<Vec<Part<'_>>> {
    let mut parts = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match rest.find(['{', '}']) {
            None => {
                parts.push(Part::Literal(rest));
                rest = "";
            }
            Some(at) if rest[at..].starts_with('}') => return None,
            Some(at) => {
                if at > 0 {
                    parts.push(Part::Literal(&rest[..at]));
                }
                let close = rest[at..].find('}')? + at;
                let name = &rest[at + 1..close];
                if name.contains('{') {
                    return None;
                }
                parts.push(Part::Name(name));
                rest = &rest[close + 1..];
            }
        }
    }
    Some(parts)
}

/// What `parts`, a `subject:` pattern's, bind of `value`: every way it matches, each `{name}` 1 to
/// 63 of `[a-z0-9-]`, each literal exactly.
fn subject_bindings<'a>(parts: &[Part<'a>], value: &'a str) -> Vec<Vec<(&'a str, &'a str)>> {
    let Some((first, rest)) = parts.split_first() else {
        return if value.is_empty() {
            vec![Vec::new()]
        } else {
            Vec::new()
        };
    };
    match first {
        Part::Literal(literal) => value
            .strip_prefix(literal)
            .map(|after| subject_bindings(rest, after))
            .unwrap_or_default(),
        Part::Name(name) => {
            let taken = value
                .bytes()
                .take(MAX_SUBJECT_NAME_CHARS)
                .take_while(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-'
                })
                .count();
            (1..=taken)
                .flat_map(|length| {
                    subject_bindings(rest, &value[length..])
                        .into_iter()
                        .map(move |mut bound| {
                            bound.insert(0, (*name, &value[..length]));
                            bound
                        })
                })
                .collect()
        }
    }
}

/// Checks `rule` as a source holds it at the Authority Plane `own`: one pattern, of the forms
/// `forms` admits, a `spiffe:` one of `trust_domain`; each name valid and named once; its
/// `permguard` an identifier of `own`'s trust domain and partition, written literally, every name
/// it uses a whole segment its pattern names. Answers the rule's form.
pub fn check(
    rule: &MapRule,
    forms: &[RuleForm],
    trust_domain: Option<&str>,
    own: &PermguardId,
) -> Result<RuleForm, String> {
    let (form, text) = rule.pattern().ok_or_else(|| {
        "a rule states exactly one pattern, `spiffe`, `uri`, `dns` or `subject`, and its \
         `permguard`"
            .to_owned()
    })?;
    if !forms.contains(&form) {
        return Err(format!(
            "the rule `{text}` is of a form this kind of source does not map"
        ));
    }
    if text.contains('*') || rule.permguard.contains('*') {
        return Err(format!(
            "the rule `{text}` holds `*`: a rule names its parts, never a wildcard"
        ));
    }
    let pattern = pattern_of(form, text).ok_or_else(|| match form {
        RuleForm::Spiffe => format!("the rule `{text}` is not `spiffe://<trust domain>/<path>`"),
        RuleForm::Uri => format!("the rule `{text}` is not `scheme://host/path`"),
        RuleForm::Dns => format!("the rule `{text}` is not a DNS name of labels"),
        RuleForm::Subject => format!("the rule `{text}` opens or closes a brace alone"),
    })?;
    if form == RuleForm::Spiffe && Some(pattern.origin.as_str()) != trust_domain {
        return Err(format!(
            "the rule `{text}` maps another trust domain than the source's"
        ));
    }
    let mut names = Vec::new();
    for part in &pattern.parts {
        match part {
            Part::Name(name) => {
                if !valid_name(name) || names.contains(name) {
                    return Err(format!(
                        "the rule `{text}` names `{{{name}}}` badly: a name is lower-case \
                         letters, digits and `_`, named once"
                    ));
                }
                names.push(*name);
            }
            Part::Literal(literal) => {
                let valid = match form {
                    RuleForm::Spiffe => permguard_core::credential::check_spiffe_id(&format!(
                        "{SPIFFE_SCHEME}{}/{literal}",
                        pattern.origin
                    ))
                    .is_ok(),
                    RuleForm::Uri => !literal.is_empty() && !literal.contains(['{', '}']),
                    RuleForm::Dns => valid_label(literal),
                    RuleForm::Subject => !literal.chars().any(char::is_control),
                };
                if !valid {
                    return Err(format!(
                        "the rule `{text}` holds a part that is no segment of its form: \
                         `{literal}`"
                    ));
                }
            }
        }
    }
    if form == RuleForm::Dns {
        let first_literal = pattern
            .parts
            .iter()
            .position(|part| matches!(part, Part::Literal(_)))
            .unwrap_or(pattern.parts.len());
        let literals_last = pattern.parts[first_literal..]
            .iter()
            .all(|part| matches!(part, Part::Literal(_)));
        if !literals_last || pattern.parts.len() - first_literal < 2 {
            return Err(format!(
                "the rule `{text}` is not `{{name}}` labels first and at least two literal \
                 labels last: a DNS rule names a domain of the PKI"
            ));
        }
    }
    if form == RuleForm::Subject {
        if names.len() > MAX_SUBJECT_NAMES {
            return Err(format!(
                "the rule `{text}` holds more than {MAX_SUBJECT_NAMES} names"
            ));
        }
        if pattern
            .parts
            .windows(2)
            .any(|pair| matches!(pair, [Part::Name(_), Part::Name(_)]))
        {
            return Err(format!(
                "the rule `{text}` holds two names side by side: literal text stands between \
                 them"
            ));
        }
    }
    check_target(rule, &names, own)?;
    Ok(form)
}

/// A mapping rule's `permguard`, a template of a Permguard ID, read once: the one reader of its
/// grammar, which the Host and the Authority Plane share. After `permguard://` come whole segments,
/// each a literal or a `{name}` its pattern binds; the text it writes for a subject is read by
/// [`PermguardId::parse`].
#[derive(Debug, PartialEq, Eq)]
pub struct Template<'a> {
    segments: Vec<Part<'a>>,
}

/// Where an object kind stands in a pool object's identifier, after
/// `{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/`.
const OBJECT_KIND_AT: usize = 6;
/// How many segments a pool object's identifier has after `permguard://`.
const POOL_OBJECT_SEGMENTS: usize = 8;

impl<'a> Template<'a> {
    /// Reads `text`: `permguard://`, then segments, each a literal or a whole `{name}`.
    pub fn read(text: &'a str) -> Result<Self, String> {
        let Some(target) = text.strip_prefix(permguard_core::identifier::SCHEME) else {
            return Err(format!(
                "the rule's identifier `{text}` is not `permguard://…`"
            ));
        };
        let segments = target
            .split('/')
            .map(|segment| match name_of(segment) {
                Some(name) => Ok(Part::Name(name)),
                None if segment.contains(['{', '}']) => Err(format!(
                    "the rule's identifier `{text}` holds a name that is not a whole segment"
                )),
                None => Ok(Part::Literal(segment)),
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Self { segments })
    }

    /// The names it uses, in their order.
    pub fn names(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.segments.iter().filter_map(|part| match part {
            Part::Name(name) => Some(*name),
            Part::Literal(_) => None,
        })
    }

    /// Whether `literal` is one of its literal segments.
    pub fn holds_literal(&self, literal: &str) -> bool {
        self.segments
            .iter()
            .any(|part| matches!(part, Part::Literal(text) if *text == literal))
    }

    /// The literal segment at `at`, when it is one.
    fn literal(&self, at: usize) -> Option<&'a str> {
        match self.segments.get(at) {
            Some(Part::Literal(text)) => Some(text),
            _ => None,
        }
    }

    /// The text it writes, each name replaced by what `bound` binds it to, left as `{name}` when
    /// unbound.
    pub fn write<'b>(&self, bound: impl Fn(&str) -> Option<&'b str>) -> String {
        let mut text = permguard_core::identifier::SCHEME.to_owned();
        for (at, part) in self.segments.iter().enumerate() {
            if at > 0 {
                text.push('/');
            }
            match part {
                Part::Literal(literal) => text.push_str(literal),
                Part::Name(name) => match bound(name) {
                    Some(value) => text.push_str(value),
                    None => {
                        text.push('{');
                        text.push_str(name);
                        text.push('}');
                    }
                },
            }
        }
        text
    }
}

/// Checks a rule's `permguard`: an identifier of `own`'s trust domain and partition, written
/// literally, each name a whole segment among `names`; a pool object's of an object kind Community
/// serves, written literally, and never an Identity Source, which is no caller (D-021).
fn check_target(rule: &MapRule, names: &[&str], own: &PermguardId) -> Result<(), String> {
    let template = Template::read(&rule.permguard)?;
    if template.literal(0) != Some(own.org().as_str())
        || template.literal(1) != Some(own.partition().to_string().as_str())
    {
        return Err(format!(
            "the rule's identifier `{}` is outside this Authority Plane's trust domain and \
             partition, `{}`",
            rule.permguard,
            PermguardIdPrefix::for_partition(own.org(), own.partition())
        ));
    }
    if let Some(name) = template.names().find(|name| !names.contains(name)) {
        return Err(format!(
            "the rule's identifier `{}` uses `{{{name}}}`, which its pattern does not name",
            rule.permguard
        ));
    }
    if template.segments.len() == POOL_OBJECT_SEGMENTS {
        let Some(text) = template.literal(OBJECT_KIND_AT) else {
            return Err(format!(
                "the rule's identifier `{}` names a pool object's kind by a name: an object kind \
                 is written literally",
                rule.permguard
            ));
        };
        let object_kind = ObjectKind::parse(text).ok_or_else(|| {
            format!(
                "the rule's identifier `{}` names `{text}`, which is no object kind",
                rule.permguard
            )
        })?;
        community_serves(Some(object_kind)).map_err(|error| {
            format!(
                "the rule's identifier `{}`: {}",
                rule.permguard,
                error.message()
            )
        })?;
        if object_kind == ObjectKind::IdentitySource {
            return Err(format!(
                "the rule's identifier `{}` names an Identity Source, which is never a caller",
                rule.permguard
            ));
        }
    }
    Ok(())
}

/// The parts of `subject`, of `form`, that a pattern's parts are matched against, with what they
/// must equal before them; `None` when it is not of that form.
fn subject_of(form: RuleForm, subject: &str) -> Option<(String, Vec<String>)> {
    match form {
        RuleForm::Spiffe => {
            let id = SpiffeId::parse(subject).ok()?;
            Some((
                id.trust_domain().to_owned(),
                id.segments().map(str::to_owned).collect(),
            ))
        }
        RuleForm::Uri => {
            let (origin, path) = split_uri(subject)?;
            Some((origin, path.split('/').map(str::to_owned).collect()))
        }
        RuleForm::Dns => {
            if !subject.is_ascii() {
                return None;
            }
            let labels: Vec<String> = subject
                .trim_end_matches('.')
                .split('.')
                .map(str::to_ascii_lowercase)
                .collect();
            labels
                .iter()
                .all(|label| valid_label(label))
                .then_some((String::new(), labels))
        }
        // Matched whole, not by segments: `subject_bindings`.
        RuleForm::Subject => None,
    }
}

/// The identifier `rule` gives `subject`, of `form`, as text, when its pattern matches it.
fn apply(rule: &MapRule, form: RuleForm, subject: &str) -> Option<String> {
    let (rule_form, text) = rule.pattern()?;
    if rule_form != form {
        return None;
    }
    let pattern = pattern_of(form, text)?;
    if form == RuleForm::Subject {
        // A value the pattern matches two ways names no one identifier: no rule maps it.
        let [bound] = subject_bindings(&pattern.parts, subject).try_into().ok()?;
        return written(rule, &bound.into_iter().collect());
    }
    let (origin, segments) = subject_of(form, subject)?;
    if origin != pattern.origin || segments.len() != pattern.parts.len() {
        return None;
    }
    let mut bound = BTreeMap::new();
    for (segment, wanted) in segments.iter().zip(&pattern.parts) {
        match wanted {
            Part::Literal(literal) if form == RuleForm::Dns => {
                if !literal.eq_ignore_ascii_case(segment) {
                    return None;
                }
            }
            Part::Literal(literal) if literal == segment => {}
            Part::Literal(_) => return None,
            Part::Name(_) if segment.is_empty() => return None,
            Part::Name(name) => {
                bound.insert(*name, segment.as_str());
            }
        }
    }
    written(rule, &bound)
}

/// `rule`'s Permguard ID, each of its names replaced by what `bound` binds it to; nothing when its
/// `permguard` is no template, which [`check`] refuses before any rule maps.
fn written(rule: &MapRule, bound: &BTreeMap<&str, &str>) -> Option<String> {
    Template::read(&rule.permguard)
        .ok()
        .map(|template| template.write(|name| bound.get(name).copied()))
}

/// What `rules` map of `subjects`: the one subject exactly one rule maps, by its index, and the
/// Permguard ID it maps to, in canonical form. No subject mapped, a subject two rules map, or two
/// subjects mapped, is refused; so is a subject a rule maps to no identifier.
pub fn map(
    rules: &[MapRule],
    subjects: &[(RuleForm, &str)],
) -> Result<(usize, PermguardId), String> {
    let mut mapped = subjects
        .iter()
        .enumerate()
        .flat_map(|(at, (form, subject))| {
            rules
                .iter()
                .filter_map(move |rule| apply(rule, *form, subject).map(|text| (at, text)))
        });
    match (mapped.next(), mapped.next()) {
        (Some((at, text)), None) => {
            let identifier = PermguardId::parse(&text).map_err(|error| {
                format!(
                    "`{}` maps to `{text}`, which is no identifier: {error}",
                    subjects[at].1
                )
            })?;
            Ok((at, identifier))
        }
        (None, _) => Err(match subjects {
            [(_, one)] => format!("no rule maps `{one}`"),
            _ => "no rule maps any name of the credential".to_owned(),
        }),
        (Some(_), Some(_)) => Err(match subjects {
            [(_, one)] => format!("two rules map `{one}`"),
            _ => "two rules, or two names of the credential, are mapped: exactly one is".to_owned(),
        }),
    }
}

/// The identifier `rules` give the SPIFFE ID `id`: what a Host maps an SVID's by.
pub fn map_spiffe(rules: &[MapRule], id: &SpiffeId) -> Result<PermguardId, String> {
    map(rules, &[(RuleForm::Spiffe, id.as_str())]).map(|(_, identifier)| identifier)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const AP: &str = "permguard://acme.com/global/eu-west-1/platform/authority-plane";
    const ALL: &[RuleForm] = &[RuleForm::Spiffe, RuleForm::Uri, RuleForm::Dns];

    fn own() -> PermguardId {
        PermguardId::parse(AP).expect("an identifier")
    }

    fn rule(form: RuleForm, pattern: &str, permguard: &str) -> MapRule {
        let text = Some(pattern.to_owned());
        MapRule {
            spiffe: (form == RuleForm::Spiffe).then(|| text.clone()).flatten(),
            uri: (form == RuleForm::Uri).then(|| text.clone()).flatten(),
            dns: (form == RuleForm::Dns).then(|| text.clone()).flatten(),
            subject: (form == RuleForm::Subject).then_some(text).flatten(),
            permguard: permguard.to_owned(),
        }
    }

    /// The specification's three rules and four SPIFFE IDs (Why a mapping).
    fn spiffe_rules() -> Vec<MapRule> {
        vec![
            rule(
                RuleForm::Spiffe,
                "spiffe://acme.com/global/{region}/platform/{kind}/{name}",
                "permguard://acme.com/global/{region}/platform/{kind}/{name}",
            ),
            rule(
                RuleForm::Spiffe,
                "spiffe://acme.com/ns/payments/sa/{name}",
                "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}",
            ),
            rule(
                RuleForm::Spiffe,
                "spiffe://acme.com/ns/checkout/sa/{name}",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
            ),
        ]
    }

    /// The rules of the specification's `corp-pki.yml` (An external PKI).
    fn pki_rules() -> Vec<MapRule> {
        vec![
            rule(
                RuleForm::Dns,
                "{name}.dp.eu-west-1.acme.internal",
                "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}",
            ),
            rule(
                RuleForm::Dns,
                "{host_id}.hosts.eu-west-1.acme.internal",
                "permguard://acme.com/global/eu-west-1/platform/host/{host_id}",
            ),
            rule(
                RuleForm::Uri,
                "https://id.acme.internal/eu-west-1/app/{name}",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
            ),
        ]
    }

    /// `req1-iam-community.md` Register an `oidc` issuer as an Identity Source (A pattern, One rule
    /// a subject, The Permguard ID): a `subject:` rule is literal text and at most four names,
    /// never two side by side; its text is compared exactly, case included, and a name stands for
    /// 1 to 63 of `[a-z0-9-]`, so a value that could not name a segment is mapped by no rule.
    #[test]
    fn an_oidc_rule_maps_a_claim_value_by_literal_text_and_names() {
        const USERS: &str =
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}";
        let users = rule(RuleForm::Subject, "user/{name}", USERS);
        let builds = rule(
            RuleForm::Subject,
            "repo:{org}/{name}:ref:main",
            "permguard://acme.com/global/eu-west-1/{org}/identity-pool/default/application/{name}",
        );
        for held in [&users, &builds] {
            assert_eq!(
                check(held, &[RuleForm::Subject], None, &own()).expect("a rule"),
                RuleForm::Subject
            );
        }
        let subject = |rules: &[MapRule], value: &str| {
            map(rules, &[(RuleForm::Subject, value)]).map(|(_, found)| found.to_string())
        };
        let rules = [users.clone(), builds.clone()];
        assert_eq!(
            subject(&rules, "user/mario").as_deref(),
            Ok(
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario"
            )
        );
        assert_eq!(
            subject(&rules, "repo:platform/billing:ref:main").as_deref(),
            Ok(
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/billing"
            )
        );
        for unmapped in [
            "User/mario",
            "user/Mario",
            "user/",
            "user/ma.rio",
            "user/mario/x",
            "xuser/mario",
            &format!("user/{}", "a".repeat(64)),
        ] {
            assert_eq!(
                subject(&rules, unmapped),
                Err(format!("no rule maps `{unmapped}`")),
                "{unmapped}"
            );
        }
        // A value one pattern matches two ways names no one identifier: no rule maps it.
        let twice = rule(
            RuleForm::Subject,
            "{name}-{zone}",
            "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}",
        );
        check(&twice, &[RuleForm::Subject], None, &own()).expect("a rule");
        assert!(subject(std::slice::from_ref(&twice), "a-b-c").is_err());
        assert!(subject(std::slice::from_ref(&twice), "a-b").is_ok());
        // Two rules mapping one value: refused.
        let again = rule(
            RuleForm::Subject,
            "user/{who}",
            &USERS.replace("{name}", "{who}"),
        );
        assert_eq!(
            subject(&[users.clone(), again], "user/mario"),
            Err("two rules map `user/mario`".to_owned())
        );
        for (pattern, why) in [
            ("{a}{b}", "side by side"),
            ("{a}/{b}/{c}/{d}/{e}", "more than 4 names"),
            ("user/{name", "brace alone"),
            ("user/name}", "brace alone"),
            ("user/*", "`*`"),
            ("user/{Name}", "badly"),
        ] {
            let message = check(
                &rule(RuleForm::Subject, pattern, USERS),
                &[RuleForm::Subject],
                None,
                &own(),
            )
            .expect_err(pattern);
            assert!(message.contains(why), "{pattern}: {message}");
        }
        assert!(
            check(&users, ALL, None, &own()).is_err(),
            "a kind that maps no claim"
        );
    }

    fn spiffe(id: &str) -> Result<String, String> {
        map_spiffe(&spiffe_rules(), &SpiffeId::parse(id).expect("a SPIFFE ID"))
            .map(|found| found.to_string())
    }

    #[test]
    fn the_specifications_spiffe_mapping_gives_its_identifiers() {
        for rule in spiffe_rules() {
            check(&rule, ALL, Some("acme.com"), &own()).expect("a rule");
        }
        assert_eq!(
            spiffe("spiffe://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01")
                .as_deref(),
            Ok("permguard://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01")
        );
        assert_eq!(
            spiffe("spiffe://acme.com/ns/payments/sa/payments-dp-01").as_deref(),
            Ok("permguard://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01")
        );
        assert_eq!(
            spiffe("spiffe://acme.com/ns/checkout/sa/checkout").as_deref(),
            Ok(
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/checkout"
            )
        );
        // A name no identifier takes is refused, never normalised.
        assert!(spiffe("spiffe://acme.com/global/eu-west-1/platform/data-plane/Payments").is_err());
        assert!(spiffe("spiffe://acme.com/a/b/c/d/e").is_err(), "no rule");
        assert!(spiffe("spiffe://evil.com/global/eu-west-1/platform/data-plane/x").is_err());
        let both = [
            rule(
                RuleForm::Spiffe,
                "spiffe://acme.com/ns/{ns}/sa/{name}",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
            ),
            rule(
                RuleForm::Spiffe,
                "spiffe://acme.com/ns/checkout/sa/{name}",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
            ),
        ];
        let refused = map_spiffe(
            &both,
            &SpiffeId::parse("spiffe://acme.com/ns/checkout/sa/checkout").expect("an id"),
        )
        .expect_err("two rules");
        assert_eq!(
            refused,
            "two rules map `spiffe://acme.com/ns/checkout/sa/checkout`"
        );
    }

    /// `req1-iam-community.md` An external PKI: a certificate the PKI issues for
    /// `billing-dp-01.dp.eu-west-1.acme.internal` proves `…/data-plane/billing-dp-01`; names are
    /// compared in lower case; exactly one of a certificate's names is mapped.
    #[test]
    fn an_external_pkis_names_map_by_its_dns_and_uri_rules() {
        let rules = pki_rules();
        for rule in &rules {
            check(rule, &[RuleForm::Uri, RuleForm::Dns], None, &own()).expect("a rule");
        }
        let mapped = |subjects: &[(RuleForm, &str)]| {
            map(&rules, subjects).map(|(at, identifier)| (at, identifier.to_string()))
        };
        assert_eq!(
            mapped(&[(RuleForm::Dns, "Billing-DP-01.dp.eu-west-1.acme.internal")]),
            Ok((
                0,
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"
                    .to_owned()
            ))
        );
        assert_eq!(
            mapped(&[
                (RuleForm::Dns, "billing.acme.com"),
                (
                    RuleForm::Uri,
                    "https://id.acme.internal/eu-west-1/app/orders"
                ),
            ]),
            Ok((
                1,
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders".to_owned()
            ))
        );
        assert_eq!(
            mapped(&[(RuleForm::Dns, "x.y.dp.eu-west-1.acme.internal")]),
            Err("no rule maps `x.y.dp.eu-west-1.acme.internal`".to_owned()),
            "a `{{name}}` is one whole label"
        );
        assert_eq!(
            mapped(&[
                (RuleForm::Dns, "a.dp.eu-west-1.acme.internal"),
                (RuleForm::Dns, "b.hosts.eu-west-1.acme.internal"),
            ]),
            Err("two rules, or two names of the credential, are mapped: exactly one is".to_owned()),
            "two names mapped refuse the certificate"
        );
        assert!(
            mapped(&[(
                RuleForm::Uri,
                "https://id.acme.internal/eu-west-1/app/orders?x=1"
            )])
            .is_err(),
            "a query is no path"
        );
    }

    #[test]
    fn a_rule_stays_in_its_form_its_trust_domain_and_its_partition() {
        let refused = |rule: MapRule, forms: &[RuleForm]| {
            check(&rule, forms, Some("acme.com"), &own()).expect_err("refused")
        };
        let app = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}";
        for (form, pattern, permguard) in [
            (RuleForm::Spiffe, "spiffe://evil.com/{name}", app),
            (
                RuleForm::Spiffe,
                "spiffe://acme.com/{name}",
                "permguard://pluto.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
            ),
            (
                RuleForm::Spiffe,
                "spiffe://acme.com/{name}",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{other}",
            ),
            (RuleForm::Spiffe, "spiffe://acme.com/{name}/{name}", app),
            (RuleForm::Dns, "{name}.internal", app),
            (RuleForm::Dns, "dp.{name}.acme.internal", app),
            (RuleForm::Dns, "*.dp.acme.internal", app),
            (RuleForm::Uri, "https://id.acme.internal/{name}*", app),
            (RuleForm::Uri, "id.acme.internal/{name}", app),
        ] {
            refused(rule(form, pattern, permguard), ALL);
        }
        let message = refused(
            rule(RuleForm::Dns, "{name}.dp.acme.internal", app),
            &[RuleForm::Spiffe],
        );
        assert_eq!(
            message,
            "the rule `{name}.dp.acme.internal` is of a form this kind of source does not map"
        );
        let none = MapRule {
            spiffe: None,
            uri: None,
            dns: None,
            subject: None,
            permguard: app.to_owned(),
        };
        assert!(check(&none, ALL, None, &own()).is_err(), "no pattern");
    }

    /// D-021 where a rule is written (WP-11 F-4): a rule's `permguard` that names a pool object
    /// names one of an object kind Community serves, written literally, never a `{name}`; the
    /// others are refused when the source is written, not first at `/token`.
    #[test]
    fn a_rule_maps_only_to_an_object_kind_community_serves() {
        let pool = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default";
        for served in ["identity", "workload", "application"] {
            check(
                &rule(
                    RuleForm::Spiffe,
                    "spiffe://acme.com/ns/{name}",
                    &format!("{pool}/{served}/{{name}}"),
                ),
                ALL,
                Some("acme.com"),
                &own(),
            )
            .unwrap_or_else(|refused| panic!("{served}: {refused}"));
        }
        for (object_kind, why) in [
            (
                "group",
                "`group` is an object kind Community does not serve",
            ),
            ("role", "`role` is an object kind Community does not serve"),
            (
                "mcp-server",
                "`mcp-server` is an object kind Community does not serve",
            ),
            ("{kind}", "an object kind is written literally"),
            ("people", "is no object kind"),
        ] {
            let refused = check(
                &rule(
                    RuleForm::Spiffe,
                    "spiffe://acme.com/ns/{kind}/{name}",
                    &format!("{pool}/{object_kind}/{{name}}"),
                ),
                ALL,
                Some("acme.com"),
                &own(),
            )
            .expect_err(object_kind);
            assert!(refused.contains(why), "{object_kind}: {refused}");
        }
    }
}
