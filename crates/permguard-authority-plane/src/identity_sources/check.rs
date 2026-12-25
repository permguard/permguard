// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an Identity Source must be to be written, and what its rules map
//! (`req1-iam-community.md` Register the CA as an Identity Source, An external PKI, Why a mapping,
//! Register an `oidc` issuer as an Identity Source).
//!
//! | Rule                          | Here                                                                                   |
//! | ----------------------------- | -------------------------------------------------------------------------------------- |
//! | Name                          | [`check`]: `[a-z0-9-]`, 1 to 63 characters; `anchor` the trust root's `x509` source of `administration` alone |
//! | Kinds                         | [`check`]: a kind the Authority Plane serves, its settings checked by it               |
//! | Rules                         | [`check`]: 1 to 64, each of a form its kind maps, every Permguard ID in the namespace  |
//! | What a tenant's source proves | [`check`]: its rules inside its tenant's identifiers (`identity_source_forbidden`)     |
//! | One CA, one source            | [`one_source_each`]: a CA certificate, the CAs it issued, a trust domain and an issuer with its audience each one source of one tenant, `administration`'s first; [`fetched_roots`]: a bundle's roots the fetcher read, judged the same way; [`overlaps`]: two sources stored holding together what one alone may |
//! | Subject                       | [`mapped`], [`subject_mapped`]: exactly one subject mapped by exactly one rule; without rules, the one SAN URI |

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use permguard_authority_contract::published::{MapRule, RuleForm};
use permguard_core::identifier::{Identifier, Tenant};
use serde::{Deserialize, Serialize};

use super::settings::{self, SpiffeSettings};
use super::{ANCHOR, IdentitySource, IdentitySourceKind, MAP, SPIFFE, SourceState, Subject, X509};
use crate::key::Key;
use permguard_host::x509;

/// Why a source cannot be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// Not well formed, or of a kind not served: `invalid_argument`.
    Argument(String),
    /// A tenant's source reaching outside its tenant: `identity_source_forbidden`.
    Forbidden(String),
    /// Another source, of any tenant, holds the same CA certificate, trust domain, or issuer with
    /// its audience: `conflict`.
    Taken(String),
}

/// Checks a name of a source: `[a-z0-9-]`, 1 to 63 characters, not starting with `-`.
pub fn check_name(name: &str) -> Result<(), String> {
    let valid = !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if valid {
        Ok(())
    } else {
        Err(format!(
            "`{name}` is not a source's name: 1 to 63 of a-z, 0-9 and `-`, not starting with `-`"
        ))
    }
}

/// The rules of `source`, its `map`; none when it states none.
pub fn rules(source: &IdentitySource) -> Result<Vec<MapRule>, String> {
    source
        .settings
        .get(MAP)
        .map(|map| {
            serde_json::from_value(map.clone())
                .map_err(|error| format!("its `map` does not read: {error}"))
        })
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Checks `source` as the Authority Plane `own` would hold it, of a kind among `kinds`: its name,
/// its kind's settings, and its rules, each of a form its kind maps, every Permguard ID they write
/// in `own`'s namespace and, for a source of a tenant other than `administration`, inside that
/// tenant's identifiers.
pub fn check(
    source: &IdentitySource,
    own: &Identifier,
    kinds: &[Arc<dyn IdentitySourceKind>],
) -> Result<(), Invalid> {
    let argument = |why: String| Invalid::Argument(why);
    check_name(&source.name).map_err(argument)?;
    if source.name == ANCHOR && (source.tenant != Tenant::Administration || source.kind != X509) {
        return Err(argument(format!(
            "`{ANCHOR}` is the trust root's `x509` source of `administration`, made from \
             `platform.anchor`: no other source takes the name"
        )));
    }
    let kind = kinds
        .iter()
        .find(|kind| kind.kind() == source.kind)
        .ok_or_else(|| {
            argument(format!(
                "`{}` is not a kind of source this Authority Plane serves",
                source.kind
            ))
        })?;
    kind.check(&source.settings).map_err(argument)?;
    let rules = rules(source).map_err(argument)?;
    if rules.len() > permguard_host::rules::MAX_RULES {
        return Err(argument(format!(
            "a source maps by at most {} rules",
            permguard_host::rules::MAX_RULES
        )));
    }
    let trust_domain = (source.kind == SPIFFE)
        .then(|| settings::read::<SpiffeSettings>(&source.settings))
        .transpose()
        .map_err(argument)?
        .map(|settings| settings.trust_domain);
    for rule in &rules {
        permguard_host::rules::check(rule, kind.rule_forms(), trust_domain.as_deref(), own)
            .map_err(argument)?;
        if source.tenant != Tenant::Administration && !maps_inside(rule, own, source.tenant) {
            return Err(Invalid::Forbidden(format!(
                "the rule to `{}` maps outside the tenant `{}`: a tenant's source proves only its \
                 principals, `{own}/tenants/{}/`, and its applications, \
                 `…/application/tenants/{}/`",
                rule.permguard, source.tenant, source.tenant, source.tenant
            )));
        }
    }
    Ok(())
}

/// Whether every Permguard ID `rule` writes lies inside `tenant`'s identifiers: its literal
/// segments place it there whatever its names stand for.
fn maps_inside(rule: &MapRule, own: &Identifier, tenant: Tenant) -> bool {
    let written = rule
        .permguard
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') && segment.ends_with('}') {
                "x"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    let named_tenant_literally = rule
        .permguard
        .split('/')
        .any(|segment| segment == tenant.to_string());
    named_tenant_literally
        && Identifier::parse(&written)
            .is_ok_and(|identifier| Key::Identifier(identifier).within_tenant(own, tenant))
}

/// Why a source is refused for what another holds (One CA, one source).
const ONE_SOURCE: &str = "a CA certificate, a trust domain and an issuer with its audience each belong to one source \
     of one tenant";

/// What of a source no other source may hold: its terms, and the CA certificates its credentials
/// chain to.
#[derive(Default)]
struct Held {
    terms: Vec<String>,
    anchors: Vec<Vec<u8>>,
}

impl Held {
    /// What `source` holds, as its kind among `kinds` says; nothing for a kind not served.
    fn of(source: &IdentitySource, kinds: &[Arc<dyn IdentitySourceKind>]) -> Self {
        kinds
            .iter()
            .find(|kind| kind.kind() == source.kind)
            .map(|kind| Self {
                terms: kind.terms(source),
                anchors: kind.anchors(source),
            })
            .unwrap_or_default()
    }
}

/// What two sources may not both hold (One CA, one source).
enum Shared {
    /// A term of their kinds' ([`IdentitySourceKind::terms`]), `<setting>:<value>`.
    Term(String),
    /// A CA certificate ([`IdentitySourceKind::anchors`]).
    Certificate,
    /// A CA certificate of one that issued, or was issued by, a CA certificate of the other.
    Chain,
}

impl Shared {
    /// What an [`Overlap`] says two sources share: the setting of a term, `certificate` or
    /// `chain`.
    fn label(&self) -> String {
        match self {
            Self::Term(term) => term
                .split_once(':')
                .map_or(term.as_str(), |(setting, _)| setting)
                .to_owned(),
            Self::Certificate => "certificate".to_owned(),
            Self::Chain => "chain".to_owned(),
        }
    }
}

/// Whether the rule judges `one` against `other`: two sources, neither retired, and not
/// `administration`'s against a tenant's `disabled` one ([`administration_precedes`]).
fn judged(one: &IdentitySource, other: &IdentitySource) -> bool {
    one.reference() != other.reference()
        && one.state != SourceState::Retired
        && other.state != SourceState::Retired
        && !administration_precedes(one, other)
}

/// A CA certificate `one` and `other` both hold, or, between two tenants, a CA of one that issued,
/// or was issued by, a CA of the other.
fn shared_certificates(
    one: &IdentitySource,
    mine: &Held,
    other: &IdentitySource,
    theirs: &Held,
) -> Option<Shared> {
    if theirs.anchors.iter().any(|der| mine.anchors.contains(der)) {
        Some(Shared::Certificate)
    } else if other.tenant != one.tenant && x509::chained(&mine.anchors, &theirs.anchors) {
        Some(Shared::Chain)
    } else {
        None
    }
}

/// What `one` and `other` share that one source alone may hold, when the rule judges them.
fn shared(
    one: &IdentitySource,
    mine: &Held,
    other: &IdentitySource,
    theirs: &Held,
) -> Option<Shared> {
    if !judged(one, other) {
        return None;
    }
    theirs
        .terms
        .iter()
        .find(|term| mine.terms.contains(term))
        .map(|term| Shared::Term(term.clone()))
        .or_else(|| shared_certificates(one, mine, other, theirs))
}

/// Why `source` is refused for what `other` holds: the holder named by its name within `source`'s
/// tenant, by its tenant and name to a write of `administration`'s source by a caller `readable`
/// says may read that tenant's sources, and else as another source, what it holds unsaid.
fn refusal(
    source: &IdentitySource,
    other: &IdentitySource,
    shared: Shared,
    readable: &dyn Fn(Tenant) -> bool,
) -> String {
    let holder = if other.tenant == source.tenant {
        format!("the source `{}` of its tenant", other.name)
    } else if source.tenant == Tenant::Administration && readable(other.tenant) {
        format!(
            "the source `{}` of the tenant `{}`",
            other.name, other.tenant
        )
    } else {
        "another source".to_owned()
    };
    let (certificates, a_certificate) = if source.settings.contains_key("bundle") {
        ("a root of its `bundle`", "a root of its `bundle`")
    } else {
        ("its `anchor`", "a CA of its `anchor`")
    };
    let why = match shared {
        Shared::Term(term) => {
            let setting = match term.split_once(':').map(|(setting, _)| setting) {
                Some("issuer") => "its `issuer` with its `audience`".to_owned(),
                Some(setting) => format!("its `{setting}`"),
                None => "one of its settings".to_owned(),
            };
            format!("{holder} already holds {setting}: {ONE_SOURCE}")
        }
        Shared::Certificate => {
            format!("{holder} already holds {certificates}: {ONE_SOURCE}")
        }
        Shared::Chain => format!(
            "{holder} holds a CA that issued, or was issued by, {a_certificate}: the CAs of one \
             chain belong to the sources of one tenant"
        ),
    };
    format!("`{}`: {why}", source.name)
}

/// Checks that each of `written`, among `after`, the sources of every tenant once a change
/// applies, is the one source that holds each of its CA certificates ([`IdentitySourceKind::anchors`]),
/// its trust domain and its issuer with its audience ([`IdentitySourceKind::terms`]), and that no
/// source of another tenant holds a CA that issued one of its CA certificates or that one of them
/// issued (One CA, one source). `administration`'s take precedence: a tenant's source `disabled`
/// holds nothing against one of `administration`, so the operator who disables it may write the
/// term, and the tenant may not make it `active` again while `administration`'s holds it. A holder
/// of another tenant is named, by its tenant and name, only to a write of `administration`'s
/// source by a caller `readable` says may read that tenant's sources, so the operator finds the
/// source to disable; else neither it nor what it holds is.
pub fn one_source_each(
    written: &[IdentitySource],
    after: &[IdentitySource],
    kinds: &[Arc<dyn IdentitySourceKind>],
    readable: &dyn Fn(Tenant) -> bool,
) -> Result<(), Invalid> {
    let others: Vec<(&IdentitySource, Held)> = after
        .iter()
        .filter(|other| other.state != SourceState::Retired)
        .map(|other| (other, Held::of(other, kinds)))
        .collect();
    for source in written
        .iter()
        .filter(|source| source.state != SourceState::Retired)
    {
        let mine = Held::of(source, kinds);
        for (other, theirs) in &others {
            if let Some(shared) = shared(source, &mine, other, theirs) {
                return Err(Invalid::Taken(refusal(source, other, shared, readable)));
            }
        }
    }
    Ok(())
}

/// Checks the CA certificates `source` holds once a bundle the fetcher read is kept, its roots,
/// against `after`, the sources of every tenant then: no other source holds one, and no source of
/// another tenant a CA of their chain (One CA, one source), as when they are written. Its trust
/// domain was judged when it was written, and is not judged again. The refusal is kept on the
/// source for whoever reads it, so it names no source of another tenant.
pub fn fetched_roots(
    source: &IdentitySource,
    after: &[IdentitySource],
    kinds: &[Arc<dyn IdentitySourceKind>],
) -> Result<(), String> {
    let mine = Held::of(source, kinds);
    for other in after.iter().filter(|other| judged(source, other)) {
        if let Some(shared) = shared_certificates(source, &mine, other, &Held::of(other, kinds)) {
            return Err(refusal(source, other, shared, &|_| false));
        }
    }
    Ok(())
}

/// Two sources that hold together what one source alone may (One CA, one source): written before
/// the rule judged them as it does now, or read by the fetcher before it judged what it read.
/// Nothing changes either of them on its own: the operator disables or changes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overlap {
    /// The two sources, each `<tenant>/<name>`, in that order.
    pub sources: Vec<String>,
    /// What they share: a term's setting, `trust_domain` or `issuer` (with its audience), a CA
    /// `certificate`, or the CAs of one `chain`.
    pub shared: String,
}

/// Every two of `sources` that hold together what one source alone may, each pair once, ordered
/// by their keys (One CA, one source). Sources are paired first by what they hold, a term, a CA
/// certificate, or a CA's subject that another's CA names as its issuer, so only those pairs are
/// judged, and a signature is verified only between CAs that name each other.
pub fn overlaps(sources: &[IdentitySource], kinds: &[Arc<dyn IdentitySourceKind>]) -> Vec<Overlap> {
    let mut sources: Vec<&IdentitySource> = sources
        .iter()
        .filter(|source| source.state != SourceState::Retired)
        .collect();
    sources.sort_by_key(|source| source.reference().key());
    let held: Vec<Held> = sources
        .iter()
        .map(|source| Held::of(source, kinds))
        .collect();
    let mut by_term: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    let mut by_certificate: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    let mut by_subject: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    let mut issuers: Vec<(usize, Vec<u8>)> = Vec::new();
    for (index, held) in held.iter().enumerate() {
        for term in &held.terms {
            by_term.entry(term).or_default().push(index);
        }
        for der in &held.anchors {
            by_certificate.entry(der).or_default().push(index);
            if let Some((subject, issuer)) = x509::subject_and_issuer(der) {
                by_subject.entry(subject).or_default().push(index);
                issuers.push((index, issuer));
            }
        }
    }
    let mut paired = BTreeSet::new();
    let mut pair = |one: usize, other: usize| {
        if one != other {
            paired.insert((one.min(other), one.max(other)));
        }
    };
    for holders in by_term.values().chain(by_certificate.values()) {
        for (at, one) in holders.iter().enumerate() {
            for other in &holders[at + 1..] {
                pair(*one, *other);
            }
        }
    }
    for (below, issuer) in &issuers {
        for above in by_subject.get(issuer).into_iter().flatten() {
            pair(*below, *above);
        }
    }
    paired
        .into_iter()
        .filter_map(|(one, other)| {
            shared(sources[one], &held[one], sources[other], &held[other]).map(|shared| Overlap {
                sources: vec![
                    sources[one].reference().key(),
                    sources[other].reference().key(),
                ],
                shared: shared.label(),
            })
        })
        .collect()
}

/// Whether `administration`'s terms take precedence between `one` and `other`: one is
/// `administration`'s and the other a tenant's source that is `disabled`, which proves nothing and
/// holds nothing against it.
fn administration_precedes(one: &IdentitySource, other: &IdentitySource) -> bool {
    let tenant_s_disabled = |source: &IdentitySource| {
        source.tenant != Tenant::Administration && source.state == SourceState::Disabled
    };
    (one.tenant == Tenant::Administration && tenant_s_disabled(other))
        || (other.tenant == Tenant::Administration && tenant_s_disabled(one))
}

/// What `subjects`, those a credential verified against `source` proves, or the one a token was
/// issued for, map to by its rules: the subject mapped, by exactly one rule, and its Permguard ID;
/// without rules, the one SAN URI among them is the Permguard ID. An `oidc` source's claim is
/// mapped by its `subject` rules.
pub fn mapped(
    source: &IdentitySource,
    subjects: &[Subject],
) -> Result<(Subject, Identifier), String> {
    let subjects: Vec<(RuleForm, &str)> = subjects
        .iter()
        .map(|subject| (subject.form, subject.value.as_str()))
        .collect();
    mapped_subjects(source, &subjects)
}

/// What the one `subject` an exact identity names maps to by `source`, of a kind among `kinds`,
/// as a credential of it carrying that subject alone would (`req1-iam-community.md` Identities and
/// permissions, Subject): a subject of a form its kind proves, a SPIFFE ID of a `spiffe` source's
/// trust domain, mapped by exactly one rule; without rules, a SAN URI that is the Permguard ID
/// itself.
pub fn subject_mapped(
    source: &IdentitySource,
    kinds: &[Arc<dyn IdentitySourceKind>],
    subject: &str,
) -> Result<Identifier, String> {
    let kind = kinds
        .iter()
        .find(|kind| kind.kind() == source.kind)
        .ok_or_else(|| format!("`{}` is not a kind of source served", source.kind))?;
    let form = form_of(kind.rule_forms(), subject).ok_or_else(|| {
        format!(
            "a source of the kind `{}` proves no subject of this form",
            source.kind
        )
    })?;
    if source.kind == SPIFFE {
        let trust_domain = settings::read::<SpiffeSettings>(&source.settings)?.trust_domain;
        let id = permguard_host::spiffe::SpiffeId::parse(subject)
            .map_err(|error| format!("not a SPIFFE ID: {error}"))?;
        if id.trust_domain() != trust_domain {
            return Err(format!("not of the trust domain `{trust_domain}`"));
        }
    }
    mapped_subjects(source, &[(form, subject)]).map(|(_, identifier)| identifier)
}

/// The form `subject` takes among `forms`, the forms a kind proves: a claim's value when that is
/// its one form, which any text may be; else a SPIFFE ID by its scheme, a SAN URI by its `:`,
/// which no DNS name holds, and a DNS name otherwise.
fn form_of(forms: &[RuleForm], subject: &str) -> Option<RuleForm> {
    let form = if forms == [RuleForm::Subject] {
        RuleForm::Subject
    } else if subject.starts_with(permguard_host::spiffe::SCHEME) {
        RuleForm::Spiffe
    } else if subject.contains(':') {
        RuleForm::Uri
    } else {
        RuleForm::Dns
    };
    forms.contains(&form).then_some(form)
}

/// What `rules` of `source` map of `subjects`, and the subject mapped; without rules, the one SAN
/// URI among them.
fn mapped_subjects(
    source: &IdentitySource,
    subjects: &[(RuleForm, &str)],
) -> Result<(Subject, Identifier), String> {
    let rules = rules(source)?;
    if rules.is_empty() {
        let uris: Vec<&str> = subjects
            .iter()
            .filter(|(form, _)| *form == RuleForm::Uri)
            .map(|(_, value)| *value)
            .collect();
        let [uri] = uris.as_slice() else {
            return Err(format!(
                "{} SAN URIs and no rule: a credential of a source without rules holds exactly \
                 one, its Permguard ID",
                uris.len()
            ));
        };
        let identifier = Identifier::parse(uri)
            .map_err(|error| format!("its SAN URI is not a Permguard ID: {error}"))?;
        let subject = Subject {
            form: RuleForm::Uri,
            value: (*uri).to_owned(),
        };
        return Ok((subject, identifier));
    }
    let (at, identifier) = permguard_host::rules::map(&rules, subjects)?;
    let (form, value) = subjects[at];
    let subject = Subject {
        form,
        value: value.to_owned(),
    };
    Ok((subject, identifier))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::identity_sources::Settings;
    use crate::identity_sources::kinds::{SpiffeKind, X509Kind};
    use permguard_host::x509::testing::Ca;

    const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";

    fn own() -> Identifier {
        Identifier::parse(AP).expect("an identifier")
    }

    fn kinds() -> Vec<Arc<dyn IdentitySourceKind>> {
        vec![Arc::new(X509Kind), Arc::new(SpiffeKind)]
    }

    fn source(
        tenant: Tenant,
        name: &str,
        kind: &str,
        settings: serde_json::Value,
    ) -> IdentitySource {
        let serde_json::Value::Object(settings) = settings else {
            panic!("an object")
        };
        IdentitySource {
            tenant,
            name: name.to_owned(),
            kind: kind.to_owned(),
            state: SourceState::Active,
            settings: Settings::from_iter(settings),
            material: None,
        }
    }

    fn corp_pki(tenant: Tenant, permguard: &str) -> IdentitySource {
        source(
            tenant,
            "corp-pki",
            X509,
            serde_json::json!({
                "anchor": { "pem": Ca::root("corp root").pem() },
                "crl": [
                    { "url": "https://pki.acme.internal/crl/root.crl" },
                    { "url": "https://pki.acme.internal/crl/issuing-1.crl" },
                ],
                "map": [{ "dns": "{name}.dp.eu-west-1.acme.internal", "permguard": permguard }],
            }),
        )
    }

    /// `req1-iam-community.md` An external PKI, Register the CA as an Identity Source (Kinds,
    /// Rules, What a tenant's source proves): the specification's `corp-pki.yml` is a source; a
    /// kind not served, a rule of a form its kind does not map, a rule outside the namespace, and a
    /// tenant's rule outside its tenant are refused, the last `identity_source_forbidden`; the name
    /// `anchor` is the trust root's alone.
    #[test]
    fn a_source_is_checked_as_the_specification_writes_it() {
        let dp = "permguard://acme.com/global/eu-west-1/data-plane/{name}";
        check(&corp_pki(Tenant::Administration, dp), &own(), &kinds()).expect("corp-pki");
        assert!(matches!(
            check(&corp_pki(Tenant::Application, dp), &own(), &kinds()),
            Err(Invalid::Forbidden(_))
        ));
        check(
            &corp_pki(
                Tenant::Application,
                "permguard://acme.com/global/eu-west-1/application/tenants/application/{name}",
            ),
            &own(),
            &kinds(),
        )
        .expect("inside its tenant");
        assert!(matches!(
            check(
                &corp_pki(
                    Tenant::Administration,
                    "permguard://pluto.com/global/eu-west-1/data-plane/{name}"
                ),
                &own(),
                &kinds()
            ),
            Err(Invalid::Argument(_))
        ));
        let mut spiffe_rule = corp_pki(Tenant::Administration, dp);
        spiffe_rule.settings.insert(
            "map".to_owned(),
            serde_json::json!([{ "spiffe": "spiffe://acme.com/{name}", "permguard": dp }]),
        );
        assert!(matches!(
            check(&spiffe_rule, &own(), &kinds()),
            Err(Invalid::Argument(_))
        ));
        let mut oidc = corp_pki(Tenant::Administration, dp);
        oidc.kind = "oidc".to_owned();
        assert!(matches!(
            check(&oidc, &own(), &kinds()),
            Err(Invalid::Argument(why)) if why.contains("is not a kind of source this Authority Plane serves")
        ));
        let mut anchor = corp_pki(Tenant::Application, dp);
        anchor.name = ANCHOR.to_owned();
        assert!(matches!(
            check(&anchor, &own(), &kinds()),
            Err(Invalid::Argument(why)) if why.contains("trust root")
        ));
    }

    /// `req1-iam-community.md` An external PKI (One subject): of a certificate's SAN URIs and DNS
    /// names exactly one is mapped, by exactly one rule; an `x509` source without rules takes its
    /// one SAN URI as the Permguard ID.
    #[test]
    fn exactly_one_subject_is_mapped() {
        let verified = |subjects: &[(RuleForm, &str)]| -> Vec<Subject> {
            subjects
                .iter()
                .map(|(form, value)| Subject {
                    form: *form,
                    value: (*value).to_owned(),
                })
                .collect()
        };
        let pki = corp_pki(
            Tenant::Administration,
            "permguard://acme.com/global/eu-west-1/data-plane/{name}",
        );
        let (subject, identifier) = mapped(
            &pki,
            &verified(&[
                (RuleForm::Uri, "https://elsewhere.example/x"),
                (RuleForm::Dns, "billing-dp-01.dp.eu-west-1.acme.internal"),
            ]),
        )
        .expect("one name mapped");
        assert_eq!(
            subject,
            Subject {
                form: RuleForm::Dns,
                value: "billing-dp-01.dp.eu-west-1.acme.internal".to_owned(),
            }
        );
        assert_eq!(
            identifier.to_string(),
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
        );
        assert!(
            mapped(
                &pki,
                &verified(&[
                    (RuleForm::Dns, "a.dp.eu-west-1.acme.internal"),
                    (RuleForm::Dns, "b.dp.eu-west-1.acme.internal"),
                ])
            )
            .is_err(),
            "two names mapped"
        );
        let plain = source(
            Tenant::Administration,
            "acme-ca",
            X509,
            serde_json::json!({ "anchor": { "pem": Ca::new("acme CA", None).pem() } }),
        );
        let dp = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
        let (subject, identifier) = mapped(
            &plain,
            &verified(&[(RuleForm::Uri, dp), (RuleForm::Dns, "dp.acme.com")]),
        )
        .expect("its one SAN URI");
        assert_eq!(
            subject,
            Subject {
                form: RuleForm::Uri,
                value: dp.to_owned(),
            }
        );
        assert_eq!(identifier.to_string(), dp);
        assert!(
            mapped(&plain, &verified(&[(RuleForm::Dns, "dp.acme.com")])).is_err(),
            "no SAN URI and no rule"
        );
    }

    fn pki(tenant: Tenant, name: &str, pem: &str) -> IdentitySource {
        source(
            tenant,
            name,
            X509,
            serde_json::json!({ "anchor": { "pem": pem } }),
        )
    }

    /// Whether the caller may read a tenant's sources: none, `administration`'s, or every one.
    fn reads_none(_: Tenant) -> bool {
        false
    }

    fn reads_every(_: Tenant) -> bool {
        true
    }

    /// What refuses `written` beside `held`, the caller reading as `readable` says.
    fn taken_as(
        written: &IdentitySource,
        held: IdentitySource,
        readable: &dyn Fn(Tenant) -> bool,
    ) -> String {
        match one_source_each(
            std::slice::from_ref(written),
            &[held, written.clone()],
            &crate::identity_sources::kinds::community(),
            readable,
        ) {
            Err(Invalid::Taken(why)) => why,
            other => panic!("`{}`: conflict, not {other:?}", written.name),
        }
    }

    fn taken(written: IdentitySource, held: IdentitySource) -> String {
        taken_as(&written, held, &reads_none)
    }

    fn admitted(written: &IdentitySource, held: IdentitySource) -> Result<(), Invalid> {
        one_source_each(
            std::slice::from_ref(written),
            &[held, written.clone()],
            &crate::identity_sources::kinds::community(),
            &reads_every,
        )
    }

    /// WP-20 security review 1; the owner's decision of 2026-12-24, `req1-iam-community.md` One
    /// CA, one source: a CA certificate, compared by its DER, a trust domain, and an issuer with
    /// its audience belong to one source of one tenant, `administration` included. A second is
    /// refused `conflict`, naming the setting and, of another tenant, neither its name nor its
    /// source; two tenants still hold one issuer for two audiences, and a retired source holds
    /// nothing.
    #[test]
    fn a_ca_a_trust_domain_and_an_issuer_with_its_audience_belong_to_one_source() {
        let ca = Ca::new("corp root", None);
        let rewrapped = ca.pem().replace('\n', "\r\n");
        let spire = |tenant: Tenant, name: &str| {
            source(
                tenant,
                name,
                SPIFFE,
                serde_json::json!({
                    "trust_domain": "acme.com",
                    "bundle": { "url": "https://spire.acme.com:8443" },
                    "map": [{ "spiffe": "spiffe://acme.com/{name}", "permguard": format!("{AP}/tenants/application/workload/{{name}}") }],
                }),
            )
        };
        let idp = |tenant: Tenant, name: &str, audience: &str| {
            source(
                tenant,
                name,
                crate::identity_sources::OIDC,
                serde_json::json!({
                    "issuer": "https://idp.acme.com",
                    "audience": audience,
                    "algorithms": ["ES256"],
                    "map": [{ "subject": "{name}", "permguard": format!("{AP}/tenants/application/workload/{{name}}") }],
                }),
            )
        };
        assert_eq!(
            taken(
                pki(Tenant::Application, "corp-ca", &rewrapped),
                pki(Tenant::Administration, "corp-pki", &ca.pem()),
            ),
            format!("`corp-ca`: another source already holds its `anchor`: {ONE_SOURCE}")
        );
        assert_eq!(
            taken(
                spire(Tenant::Application, "their-spire"),
                spire(Tenant::Administration, "acme-spire"),
            ),
            format!("`their-spire`: another source already holds its `trust_domain`: {ONE_SOURCE}")
        );
        let why = taken(
            idp(Tenant::Application, "copied-idp", "https://ap.acme.com"),
            idp(Tenant::Administration, "corp-idp", "https://ap.acme.com"),
        );
        assert!(
            why.starts_with(
                "`copied-idp`: another source already holds its `issuer` with its `audience`"
            ),
            "{why}"
        );
        assert!(
            !why.contains("corp-idp")
                && !why.contains("administration")
                && !why.contains("idp.acme.com"),
            "nothing of the other tenant's source: {why}"
        );
        assert!(
            taken(
                pki(Tenant::Application, "corp-ca", &ca.pem()),
                pki(Tenant::Application, "corp-pki", &ca.pem()),
            )
            .starts_with(
                "`corp-ca`: the source `corp-pki` of its tenant already holds its `anchor`"
            )
        );
        let theirs = idp(
            Tenant::Application,
            "partner-idp",
            "https://partner.example",
        );
        admitted(
            &theirs,
            idp(Tenant::Administration, "corp-idp", "https://ap.acme.com"),
        )
        .expect("one issuer, two audiences");
        let mut retired = pki(Tenant::Administration, "corp-pki", &ca.pem());
        retired.state = SourceState::Retired;
        admitted(&pki(Tenant::Application, "corp-ca", &ca.pem()), retired)
            .expect("a retired source holds nothing");
    }

    /// WP-20 final security review 1, `req1-iam-community.md` One CA, one source: a tenant's
    /// source anchored at an intermediate `administration`'s root issued, or at the root above an
    /// intermediate `administration` anchors, is refused, as is one anchored at a root of a
    /// `spiffe` source's bundle, and a bundle holding an `x509` source's anchor; one tenant may
    /// anchor a root in one source and its intermediate in another.
    #[test]
    fn the_cas_of_one_chain_belong_to_the_sources_of_one_tenant() {
        let root = Ca::root("corp root");
        let issuing = root.intermediate("corp issuing");
        assert_eq!(
            taken(
                pki(Tenant::Application, "team-ca", &issuing.pem()),
                pki(Tenant::Administration, "corp-pki", &root.pem()),
            ),
            "`team-ca`: another source holds a CA that issued, or was issued by, a CA of its \
             `anchor`: the CAs of one chain belong to the sources of one tenant"
        );
        assert!(
            taken(
                pki(Tenant::Application, "corp-root", &root.pem()),
                pki(Tenant::Administration, "corp-issuing", &issuing.pem()),
            )
            .starts_with("`corp-root`: another source holds a CA that issued, or was issued by")
        );
        admitted(
            &pki(Tenant::Application, "team-ca", &issuing.pem()),
            pki(Tenant::Application, "corp-pki", &root.pem()),
        )
        .expect("one tenant's chain in two of its sources");
        admitted(
            &pki(Tenant::Application, "team-ca", &Ca::root("corp root").pem()),
            pki(Tenant::Administration, "corp-pki", &root.pem()),
        )
        .expect("a root of the same name and another key issues nothing");

        let spire_root = Ca::root("spire root");
        let mut spire = source(
            Tenant::Administration,
            "local-spire",
            SPIFFE,
            serde_json::json!({
                "trust_domain": "acme.com",
                "bundle": { "url": "https://spire.acme.com:8443" },
                "map": [{ "spiffe": "spiffe://acme.com/{name}", "permguard": "permguard://acme.com/global/eu-west-1/data-plane/{name}" }],
            }),
        );
        spire.material = Some(serde_json::json!({ "bundle_at": 1, "roots": [spire_root.pem()] }));
        assert_eq!(
            taken(
                pki(Tenant::Application, "copied-root", &spire_root.pem()),
                spire.clone(),
            ),
            format!("`copied-root`: another source already holds its `anchor`: {ONE_SOURCE}")
        );
        let mut tenant_s_spire = spire.clone();
        tenant_s_spire.tenant = Tenant::Application;
        tenant_s_spire.settings.insert(
            "trust_domain".to_owned(),
            serde_json::json!("apps.acme.com"),
        );
        assert_eq!(
            taken(
                tenant_s_spire,
                pki(Tenant::Administration, "spire-upstream", &spire_root.pem()),
            ),
            format!(
                "`local-spire`: another source already holds a root of its `bundle`: {ONE_SOURCE}"
            )
        );
    }

    /// WP-20 final security review 2, `req1-iam-community.md` One CA, one source:
    /// `administration`'s terms take precedence. Its write of a term a tenant's `active` source
    /// holds is refused, naming that source by its tenant and name to a caller that may read the
    /// tenant's sources and to no other; once the operator disables it, `administration` writes
    /// the term, and the tenant's source holding it is never `active` again while
    /// `administration`'s does.
    #[test]
    fn administration_s_terms_take_precedence_over_a_tenant_s() {
        let ca = Ca::new("corp root", None);
        let squatted = pki(Tenant::Application, "corp-ca", &ca.pem());
        let platform_s = pki(Tenant::Administration, "corp-pki", &ca.pem());
        assert_eq!(
            taken_as(&platform_s, squatted.clone(), &|tenant| tenant
                == Tenant::Application),
            format!(
                "`corp-pki`: the source `corp-ca` of the tenant `application` already holds its \
                 `anchor`: {ONE_SOURCE}"
            )
        );
        assert_eq!(
            taken_as(&platform_s, squatted.clone(), &|tenant| tenant
                == Tenant::Administration),
            format!("`corp-pki`: another source already holds its `anchor`: {ONE_SOURCE}")
        );
        let disabled = IdentitySource {
            state: SourceState::Disabled,
            ..squatted.clone()
        };
        admitted(&platform_s, disabled.clone())
            .expect("a tenant's disabled source holds nothing against administration's");
        assert_eq!(
            taken_as(&squatted, platform_s.clone(), &reads_none),
            format!("`corp-ca`: another source already holds its `anchor`: {ONE_SOURCE}"),
            "enabled again while administration's holds it"
        );
        admitted(&disabled, platform_s).expect("kept disabled");
        let other_tenant = IdentitySource {
            tenant: Tenant::parse("0198f2aa-0000-7000-8000-00000000000a").expect("a tenant"),
            ..disabled
        };
        assert!(
            taken(squatted, other_tenant)
                .starts_with("`corp-ca`: another source already holds its `anchor`"),
            "between two tenants a disabled source still holds"
        );
    }
    /// A `spiffe` source of `tenant` reading its bundle from an endpoint, holding `roots`, as the
    /// fetcher keeps them.
    fn fetching(tenant: Tenant, name: &str, trust_domain: &str, roots: &[&Ca]) -> IdentitySource {
        let mut fetching = source(
            tenant,
            name,
            SPIFFE,
            serde_json::json!({
                "trust_domain": trust_domain,
                "bundle": { "url": format!("https://spire.{trust_domain}:8443") },
                "map": [{ "spiffe": format!("spiffe://{trust_domain}/{{name}}"), "permguard": "permguard://acme.com/global/eu-west-1/application/tenants/application/{name}" }],
            }),
        );
        fetching.material = Some(serde_json::json!({
            "bundle_at": 1,
            "roots": roots.iter().map(|ca| ca.pem()).collect::<Vec<_>>(),
        }));
        fetching
    }

    /// WP-20 final verification N2, `req1-iam-community.md` One CA, one source: the roots of a
    /// bundle the fetcher read are judged as a write of them is, a root another source holds and a
    /// CA of one chain with another tenant's refused, naming no source of another tenant whoever
    /// reads the refusal later; its trust domain is not judged again.
    #[test]
    fn a_fetched_bundle_s_roots_keep_one_chain_with_one_tenant() {
        let kinds = crate::identity_sources::kinds::community();
        let root = Ca::root("corp root");
        let issuing = root.intermediate("corp issuing");
        let corp_pki = pki(Tenant::Administration, "corp-pki", &root.pem());
        let partner = fetching(
            Tenant::Application,
            "partner-spire",
            "partner.example",
            &[&root],
        );
        assert_eq!(
            fetched_roots(&partner, &[corp_pki.clone(), partner.clone()], &kinds),
            Err(format!(
                "`partner-spire`: another source already holds a root of its `bundle`: \
                 {ONE_SOURCE}"
            ))
        );
        let below = fetching(
            Tenant::Application,
            "partner-spire",
            "partner.example",
            &[&issuing],
        );
        assert_eq!(
            fetched_roots(&below, &[corp_pki.clone(), below.clone()], &kinds),
            Err(
                "`partner-spire`: another source holds a CA that issued, or was issued by, a \
                 root of its `bundle`: the CAs of one chain belong to the sources of one tenant"
                    .to_owned()
            )
        );
        let platform_s = fetching(Tenant::Administration, "local-spire", "acme.com", &[&root]);
        let squatted = pki(Tenant::Application, "corp-ca", &root.pem());
        assert_eq!(
            fetched_roots(&platform_s, &[squatted.clone(), platform_s.clone()], &kinds),
            Err(format!(
                "`local-spire`: another source already holds a root of its `bundle`: {ONE_SOURCE}"
            )),
            "kept on administration's source, the tenant's holder is not named"
        );
        let own = pki(Tenant::Application, "partner-root", &root.pem());
        assert_eq!(
            fetched_roots(&below, &[own, below.clone()], &kinds),
            Ok(()),
            "one tenant's chain in two of its sources"
        );
        let same_domain = fetching(
            Tenant::Administration,
            "acme-spire",
            "partner.example",
            &[&Ca::root("acme spire")],
        );
        let fresh = fetching(
            Tenant::Application,
            "partner-spire",
            "partner.example",
            &[&Ca::root("partner spire")],
        );
        assert_eq!(
            fetched_roots(&fresh, &[same_domain, fresh.clone()], &kinds),
            Ok(()),
            "the trust domain was judged when the source was written"
        );
        let disabled = IdentitySource {
            state: SourceState::Disabled,
            ..squatted
        };
        assert_eq!(
            fetched_roots(&platform_s, &[disabled, platform_s.clone()], &kinds),
            Ok(()),
            "a tenant's disabled source holds nothing against administration's"
        );
    }

    /// WP-20 final verification N3, `req1-iam-community.md` One CA, one source: two sources the
    /// state holds that hold together what one source alone may, written on a release that did
    /// not judge them so, are found, each pair once, naming both and what they share; a retired
    /// source, a tenant's disabled one against `administration`'s, and one tenant's chain in two
    /// of its sources are none.
    #[test]
    fn two_sources_stored_holding_what_one_alone_may_are_found_once() {
        let kinds = crate::identity_sources::kinds::community();
        let other_tenant = Tenant::parse("0198f2aa-0000-7000-8000-00000000000a").expect("a tenant");
        let root = Ca::root("corp root");
        let issuing = root.intermediate("corp issuing");
        let copied = Ca::root("copied root");
        let app_root = Ca::root("app root");
        let app_issuing = app_root.intermediate("app issuing");
        let spire = |tenant: Tenant, name: &str, ca: &Ca| {
            source(
                tenant,
                name,
                SPIFFE,
                serde_json::json!({
                    "trust_domain": "acme.com",
                    "anchor": { "pem": ca.pem() },
                    "map": [{ "spiffe": "spiffe://acme.com/{name}", "permguard": "permguard://acme.com/global/eu-west-1/data-plane/{name}" }],
                }),
            )
        };
        let held = vec![
            pki(Tenant::Application, "team-ca", &issuing.pem()),
            pki(Tenant::Administration, "corp-pki", &root.pem()),
            spire(
                Tenant::Administration,
                "local-spire",
                &Ca::root("spire root"),
            ),
            spire(Tenant::Application, "apps-spire", &Ca::root("apps root")),
            pki(Tenant::Application, "copy", &copied.pem()),
            pki(other_tenant, "copied", &copied.pem()),
            IdentitySource {
                state: SourceState::Retired,
                ..pki(Tenant::Application, "old", &root.pem())
            },
            IdentitySource {
                state: SourceState::Disabled,
                ..pki(Tenant::Application, "parked", &root.pem())
            },
            pki(Tenant::Application, "app-root", &app_root.pem()),
            pki(Tenant::Application, "app-issuing", &app_issuing.pem()),
        ];
        let found = |sources: [&str; 2], shared: &str| Overlap {
            sources: sources.map(str::to_owned).to_vec(),
            shared: shared.to_owned(),
        };
        assert_eq!(
            overlaps(&held, &kinds),
            [
                found(
                    [
                        "0198f2aa-0000-7000-8000-00000000000a/copied",
                        "application/copy"
                    ],
                    "certificate"
                ),
                found(["administration/corp-pki", "application/team-ca"], "chain"),
                found(
                    ["administration/local-spire", "application/apps-spire"],
                    "trust_domain"
                ),
            ]
        );
        assert_eq!(
            overlaps(
                &[
                    held[1].clone(),
                    held[6].clone(),
                    held[7].clone(),
                    held[8].clone(),
                    held[9].clone()
                ],
                &kinds
            ),
            Vec::<Overlap>::new(),
            "retired, disabled against administration's, and one tenant's chain"
        );
    }
}
