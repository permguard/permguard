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
//! | One CA, one source            | [`one_per_tenant`]: an anchor, a trust domain and an issuer each one source of a tenant at most |
//! | Subject                       | [`mapped`], [`subject_mapped`]: exactly one subject mapped by exactly one rule; without rules, the one SAN URI |

use std::sync::Arc;

use permguard_authority_contract::published::{MapRule, RuleForm};
use permguard_core::identifier::{Identifier, Tenant};
use permguard_host::x509;

use super::settings::{self, OidcSettings, SpiffeSettings, X509Settings};
use super::{
    ANCHOR, IdentitySource, IdentitySourceKind, MAP, OIDC, SPIFFE, SourceState, Subject, Verified,
    X509,
};
use crate::key::Key;

/// Why a source cannot be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// Not well formed, or of a kind not served: `invalid_argument`.
    Argument(String),
    /// A tenant's source reaching outside its tenant: `identity_source_forbidden`.
    Forbidden(String),
    /// Another source of its tenant holds the same anchor or trust domain: `conflict`.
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

/// The terms a source is found by: its kind, and what one source of a tenant holds alone, each
/// anchor's fingerprint, its trust domain and its issuer.
pub fn terms(source: &IdentitySource) -> Vec<String> {
    let mut terms = vec![format!("kind:{}", source.kind)];
    if source.kind == OIDC
        && let Ok(settings) = settings::read::<OidcSettings>(&source.settings)
    {
        terms.push(format!("issuer:{}", settings.issuer));
    }
    let anchor = match source.kind.as_str() {
        X509 => settings::read::<X509Settings>(&source.settings)
            .ok()
            .map(|settings| settings.anchor),
        SPIFFE => settings::read::<SpiffeSettings>(&source.settings)
            .ok()
            .and_then(|settings| {
                terms.push(format!("trust_domain:{}", settings.trust_domain));
                settings.anchor
            }),
        _ => None,
    };
    if let Some(anchor) = anchor {
        for der in anchor.der().unwrap_or_default() {
            terms.push(format!("anchor:{}", x509::sha256_hex(&der)));
        }
    }
    terms
}

/// Checks that each of `written`, among `after`, the sources once a change applies, is the one
/// source of its tenant that holds each of its anchors, its trust domain and its issuer: two would
/// claim the same certificates or JWTs (One CA, one source).
pub fn one_per_tenant(written: &[IdentitySource], after: &[IdentitySource]) -> Result<(), Invalid> {
    for source in written
        .iter()
        .filter(|source| source.state != SourceState::Retired)
    {
        let held: Vec<String> = terms(source)
            .into_iter()
            .filter(|term| !term.starts_with("kind:"))
            .collect();
        let other = after.iter().find(|other| {
            other.tenant == source.tenant
                && other.name != source.name
                && other.state != SourceState::Retired
                && terms(other).iter().any(|term| held.contains(term))
        });
        if let Some(other) = other {
            return Err(Invalid::Taken(format!(
                "`{}` holds a CA certificate, a trust domain or an issuer the source `{}` of its \
                 tenant holds: one CA, one trust domain or one issuer is one source of a tenant",
                source.name, other.name
            )));
        }
    }
    Ok(())
}

/// What `verified`, a credential verified against `source`, proves: the subject its rules map, by
/// exactly one rule, and the Permguard ID it maps to; without rules, the credential's one SAN URI
/// is the Permguard ID. An `oidc` source's claim is mapped by its `subject` rules.
pub fn mapped(
    source: &IdentitySource,
    verified: &Verified,
) -> Result<(Subject, Identifier), String> {
    let subjects: Vec<(RuleForm, &str)> = verified
        .subjects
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
        let verified = |subjects: &[(RuleForm, &str)]| Verified {
            method: crate::identity_sources::kinds::TLS_CLIENT_AUTH,
            subjects: subjects
                .iter()
                .map(|(form, value)| Subject {
                    form: *form,
                    value: (*value).to_owned(),
                })
                .collect(),
            certificate: None,
            not_after: None,
            asserted: None,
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
}
