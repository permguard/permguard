// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard_crit` (`req1-iam-community.md` Tenants): a claim that constrains what a token allows
//! is named there, as `crit` names the header parameters a JWS must understand (RFC 7515, section
//! 4.1.11). A Plane ignores a claim it does not know, but refuses a token that names one in
//! `permguard_crit`: so Enterprise may add a claim a Plane must enforce only once the Planes it
//! reaches enforce it. Community names none.

use std::fmt;

/// The claim that names the claims a Plane must enforce.
pub const CRIT: &str = "permguard_crit";

/// The claims a Community Plane verifies and enforces today, and so the only ones `permguard_crit`
/// may name: the issuer, the subject and the audience, the times, the status, the confirmation,
/// and the operations and selectors of `permguard_scopes`. An informational claim, `scope`,
/// `jti`, `client_id`, `permguard_attestation`, is never named there.
pub const ENFORCED_CLAIMS: &[&str] = &[
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "status",
    "cnf",
    "permguard_scopes",
];

/// Why a token's `permguard_crit` refuses it: always `invalid_token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CritError {
    /// Not an array of strings.
    Form,
    /// An empty array: a list of what must be understood names something (RFC 7515, 4.1.11).
    Empty,
    /// A name of a claim the token does not hold.
    NotHeld(String),
    /// A name of a claim this Plane does not enforce.
    Unknown(String),
}

impl CritError {
    /// Why, for the refusal's log line: the claim it names is not quoted, since it is the caller's.
    pub fn sentence(&self) -> &'static str {
        match self {
            Self::Form => "its permguard_crit is not an array of claim names",
            Self::Empty => "its permguard_crit is empty",
            Self::NotHeld(_) => "its permguard_crit names a claim it does not hold",
            Self::Unknown(_) => "its permguard_crit names a claim this Plane does not enforce",
        }
    }
}

impl fmt::Display for CritError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.sentence())
    }
}

impl std::error::Error for CritError {}

/// Checks the names a token's `permguard_crit` holds, read as an array of strings: none empty,
/// each the name of a claim the token holds, as `holds` answers, and one this Plane enforces.
pub fn check_crit(names: &[&str], holds: impl Fn(&str) -> bool) -> Result<(), CritError> {
    if names.is_empty() {
        return Err(CritError::Empty);
    }
    for name in names {
        if !holds(name) {
            return Err(CritError::NotHeld((*name).to_owned()));
        }
        if !ENFORCED_CLAIMS.contains(name) {
            return Err(CritError::Unknown((*name).to_owned()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permguard_crit_names_only_claims_the_token_holds_and_the_plane_enforces() {
        let held = [
            "iss",
            "sub",
            "aud",
            "exp",
            "permguard_scopes",
            "permguard_plan",
        ];
        let holds = |name: &str| held.contains(&name);
        assert_eq!(check_crit(&["aud", "permguard_scopes"], holds), Ok(()));
        assert_eq!(
            check_crit(&["permguard_plan"], holds),
            Err(CritError::Unknown("permguard_plan".to_owned()))
        );
        assert_eq!(
            check_crit(&["nbf"], holds),
            Err(CritError::NotHeld("nbf".to_owned()))
        );
        assert_eq!(check_crit(&[], holds), Err(CritError::Empty));
        for informational in ["scope", "jti", "client_id", "permguard_attestation"] {
            assert!(!ENFORCED_CLAIMS.contains(&informational), "{informational}");
        }
    }
}
