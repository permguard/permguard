// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How the values of a request and of a configuration cross gRPC, on both interfaces of a decision.

/// The common header a gRPC configuration answer carries, as the HTTP document spells it
/// (WP-7.4a): `sunset` only when there is one, `limits` by name.
pub(crate) fn header_json(
    document: &mut serde_json::Value,
    version: String,
    component: String,
    state: String,
    stage: String,
    sunset: Option<String>,
    limits: std::collections::HashMap<String, u64>,
) {
    let Some(object) = document.as_object_mut() else {
        return;
    };
    object.insert("version".to_owned(), version.into());
    object.insert("component".to_owned(), component.into());
    object.insert("state".to_owned(), state.into());
    object.insert("stage".to_owned(), stage.into());
    if let Some(sunset) = sunset {
        object.insert("sunset".to_owned(), sunset.into());
    }
    object.insert(
        "limits".to_owned(),
        limits
            .into_iter()
            .map(|(name, value)| (name, serde_json::Value::from(value)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
    );
}

/// One JSON value, as proto carries values.
///
/// proto has one number type, an IEEE-754 double. Past 2^53 a double no longer counts one at a
/// time, so an integer beyond it cannot cross and come back as itself — refused rather than
/// rounded, because a number a policy compares against is not a number to approximate.
pub(super) fn proto_value(value: &serde_json::Value) -> Result<prost_types::Value, String> {
    use prost_types::value::Kind;

    let kind = match value {
        serde_json::Value::Null => Kind::NullValue(0),
        serde_json::Value::Bool(held) => Kind::BoolValue(*held),
        serde_json::Value::Number(held) => {
            // Checked on the integer, not on the double: converting first is what loses the
            // information the check is for — 2^53+1 becomes 2^53 on the way, and a test of the
            // result would say it fits.
            const EXACT: u64 = 9_007_199_254_740_992; // 2^53
            let beyond = match (held.as_i64(), held.as_u64()) {
                (Some(value), _) => value.unsigned_abs() > EXACT,
                (None, Some(value)) => value > EXACT,
                // Not an integer at all: a double either way, and it crosses as itself.
                (None, None) => false,
            };
            if beyond {
                return Err(format!(
                    "`{held}` is beyond the largest integer this transport represents exactly \
                     (2^53): it would arrive as a different number"
                ));
            }

            Kind::NumberValue(
                held.as_f64()
                    .ok_or_else(|| format!("`{held}` is not a number this transport carries"))?,
            )
        }
        serde_json::Value::String(held) => Kind::StringValue(held.clone()),
        serde_json::Value::Array(items) => Kind::ListValue(prost_types::ListValue {
            values: items
                .iter()
                .map(proto_value)
                .collect::<Result<Vec<prost_types::Value>, String>>()?,
        }),
        serde_json::Value::Object(held) => Kind::StructValue(prost_types::Struct {
            fields: held
                .iter()
                .map(|(key, value)| Ok((key.clone(), proto_value(value)?)))
                .collect::<Result<_, String>>()?,
        }),
    };

    Ok(prost_types::Value { kind: Some(kind) })
}

pub(crate) fn structure(
    map: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<Option<prost_types::Struct>, String> {
    let Some(map) = map else {
        return Ok(None);
    };

    Ok(Some(prost_types::Struct {
        fields: map
            .iter()
            .map(|(key, value)| Ok((key.clone(), proto_value(value)?)))
            .collect::<Result<_, String>>()?,
    }))
}
