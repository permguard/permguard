// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a document carries a [`HostId`](crate::HostId): the field names the spelling its contract
//! has, `#[serde(with = "host_id::hex")]` or `#[serde(with = "host_id::hyphenated")]`, since the
//! type alone does not say which. A field that may name no Host takes the spelling's `optional`, a
//! list of Hosts its `list`, a map by Host its `keys`. A record that keeps the sixteen bytes
//! themselves says so with `#[serde(with = "host_id::bytes")]`.

macro_rules! spelling {
    ($(#[$about:meta])* $name:ident, $write:ident, $read:ident, $form:literal) => {
        $(#[$about])*
        pub mod $name {
            use serde::de::Error as _;
            use serde::{Deserialize, Deserializer, Serializer};

            use crate::HostId;

            pub fn serialize<S: Serializer>(id: &HostId, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&id.$write())
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<HostId, D::Error> {
                let text = String::deserialize(deserializer)?;
                HostId::$read(&text).ok_or_else(|| D::Error::custom(refused(&text)))
            }

            fn refused(text: &str) -> String {
                format!(concat!("`{}` is not a Host's id: ", $form), text)
            }

            /// The same spelling, or `null` where the document names no Host.
            pub mod optional {
                use serde::{Deserialize, Deserializer, Serializer};

                use crate::HostId;

                pub fn serialize<S: Serializer>(
                    id: &Option<HostId>,
                    serializer: S,
                ) -> Result<S::Ok, S::Error> {
                    match id {
                        Some(id) => super::serialize(id, serializer),
                        None => serializer.serialize_none(),
                    }
                }

                pub fn deserialize<'de, D: Deserializer<'de>>(
                    deserializer: D,
                ) -> Result<Option<HostId>, D::Error> {
                    #[derive(Deserialize)]
                    #[serde(transparent)]
                    struct Named(#[serde(with = "super")] HostId);

                    Ok(Option::<Named>::deserialize(deserializer)?.map(|Named(id)| id))
                }
            }

            /// Hosts one after another, each in the same spelling.
            pub mod list {
                use serde::de::Error as _;
                use serde::{Deserialize, Deserializer, Serializer};

                use crate::HostId;

                pub fn serialize<S: Serializer>(
                    ids: &[HostId],
                    serializer: S,
                ) -> Result<S::Ok, S::Error> {
                    serializer.collect_seq(ids.iter().map(|id| id.$write()))
                }

                pub fn deserialize<'de, D: Deserializer<'de>>(
                    deserializer: D,
                ) -> Result<Vec<HostId>, D::Error> {
                    Vec::<String>::deserialize(deserializer)?
                        .iter()
                        .map(|text| {
                            HostId::$read(text)
                                .ok_or_else(|| D::Error::custom(super::refused(text)))
                        })
                        .collect()
                }
            }

            /// A map by Host, each key in the same spelling.
            pub mod keys {
                use std::collections::BTreeMap;

                use serde::de::Error as _;
                use serde::{Deserialize, Deserializer, Serialize, Serializer};

                use crate::HostId;

                pub fn serialize<S: Serializer, V: Serialize>(
                    map: &BTreeMap<HostId, V>,
                    serializer: S,
                ) -> Result<S::Ok, S::Error> {
                    serializer.collect_map(map.iter().map(|(id, value)| (id.$write(), value)))
                }

                pub fn deserialize<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
                    deserializer: D,
                ) -> Result<BTreeMap<HostId, V>, D::Error> {
                    BTreeMap::<String, V>::deserialize(deserializer)?
                        .into_iter()
                        .map(|(text, value)| match HostId::$read(&text) {
                            Some(id) => Ok((id, value)),
                            None => Err(D::Error::custom(super::refused(&text))),
                        })
                        .collect()
                }
            }
        }
    };
}

spelling!(
    /// 32 hexadecimal digits, [`HostId::hex`](crate::HostId::hex).
    hex,
    hex,
    parse_hex,
    "32 hexadecimal digits in lower case"
);

/// The sixteen bytes as they are, the form a Plane's own records keep a Host in: in JSON, an array
/// of sixteen numbers. A document of a contract spells the id instead.
pub mod bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::HostId;

    pub fn serialize<S: Serializer>(id: &HostId, serializer: S) -> Result<S::Ok, S::Error> {
        id.as_bytes().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<HostId, D::Error> {
        <[u8; 16]>::deserialize(deserializer).map(HostId::from_bytes)
    }
}

spelling!(
    /// A UUID's text, [`HostId::hyphenated`](crate::HostId::hyphenated).
    hyphenated,
    hyphenated,
    parse_hyphenated,
    "a UUID in lower case, with hyphens"
);
