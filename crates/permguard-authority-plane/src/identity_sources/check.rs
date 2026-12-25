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
//! | One CA, one source            | [`one_source_each`]: a CA certificate, the CAs it issued, a trust domain and an issuer with its audience each one source of one tenant, `administration`'s first |
//! | Subject                       | [`mapped`], [`subject_mapped`]: exactly one subject mapped by exactly one rule; without rules, the one SAN URI |

use std::sync::Arc;

use permguard_authority_contract::published::{MapRule, RuleForm};
use permguard_core::identifier::{Identifier, Tenant};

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

/// What two sources may not both hold (One CA, one source).
enum Shared {
    /// A term of their kinds' ([`IdentitySourceKind::terms`]), `<setting>:<value>`.
    Term(String),
    /// A CA certificate ([`IdentitySourceKind::anchors`]).
    Certificate,
    /// A CA certificate of one that issued, or was issued by, a CA certificate of the other.
    Chain,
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
    let held = |source: &IdentitySource| {
        kinds
            .iter()
            .find(|kind| kind.kind() == source.kind)
            .map(|kind| Held {
                terms: kind.terms(source),
                anchors: kind.anchors(source),
            })
            .unwrap_or_default()
    };
    let others: Vec<(&IdentitySource, Held)> = after
        .iter()
        .filter(|other| other.state != SourceState::Retired)
        .map(|other| (other, held(other)))
        .collect();
    for source in written
        .iter()
        .filter(|source| source.state != SourceState::Retired)
    {
        let Held { terms, anchors } = held(source);
        for (other, theirs) in &others {
            if other.reference() == source.reference() || administration_precedes(source, other) {
                continue;
            }
            let shared = if let Some(term) = theirs.terms.iter().find(|term| terms.contains(term)) {
                Shared::Term(term.clone())
            } else if theirs.anchors.iter().any(|der| anchors.contains(der)) {
                Shared::Certificate
            } else if other.tenant != source.tenant && x509::chained(&anchors, &theirs.anchors) {
                Shared::Chain
            } else {
                continue;
            };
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
                    "{holder} holds a CA that issued, or was issued by, {a_certificate}: the CAs \
                     of one chain belong to the sources of one tenant"
                ),
            };
            return Err(Invalid::Taken(format!("`{}`: {why}", source.name)));
        }
    }
    Ok(())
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
}
