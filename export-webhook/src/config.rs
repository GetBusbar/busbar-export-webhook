// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `settings:` grammar of an `export.<name>.module: request-log-webhook` instance, in every shape `open` and
//! `check` accept: today's (`url`, `auth_header`) and 1.x's (the same plus `delivery_timeout_secs` and
//! `max_inflight_deliveries`, which core owns now as `limits`, and the `[name, value]` header pair).
//!
//! Nothing here echoes the text it refused: a refusal names the field, never the value (the url and the header's
//! value are credentials most often).

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureVec;
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// UTF-8 settings text in custody. Only immutable views leave the wrapper.
#[derive(Debug)]
pub struct SecretText(SecureVec);

impl SecretText {
    pub fn from_utf8(bytes: SecureVec) -> Result<Self, std::str::Utf8Error> {
        std::str::from_utf8(&bytes)?;
        Ok(Self(bytes))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("SecretText holds UTF-8")
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl From<String> for SecretText {
    fn from(text: String) -> Self {
        Self(SecureVec::from(text.into_bytes()))
    }
}

impl From<&str> for SecretText {
    fn from(text: &str) -> Self {
        Self(SecureVec::from(text.as_bytes()))
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TextVisitor;
        impl Visitor<'_> for TextVisitor {
            type Value = SecretText;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<SecretText, E> {
                Ok(text.into())
            }

            fn visit_string<E: serde::de::Error>(self, text: String) -> Result<SecretText, E> {
                Ok(text.into())
            }
        }
        deserializer.deserialize_string(TextVisitor)
    }
}

/// `{"$secret": n}`: the handle core writes where the operator's secret reference stood (IF §12.7).
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Handle {
    #[serde(rename = "$secret")]
    pub n: std::num::NonZeroU16,
}

/// The header's value: a handle (the canonical shape) or, on an unstamped boot only, the 1.x literal string that
/// `open` answers `CORE_CFG(LIFT)` for.
#[derive(Serialize)]
#[serde(untagged)]
pub enum Value {
    Secret(Handle),
    Literal(SecretText),
}

// Read by hand, not through `#[serde(untagged)]`: untagged buffers the input, and the handle's number reaches the
// buffer as a `json::NUMBER_TOKEN` map that cannot then be read as an integer.
impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a secret handle or a string")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Value, E> {
                Ok(Value::Literal(s.into()))
            }
            fn visit_string<E: serde::de::Error>(self, s: String) -> Result<Value, E> {
                Ok(Value::Literal(s.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<Value, A::Error> {
                Handle::deserialize(MapAccessDeserializer::new(m)).map(Value::Secret)
            }
        }
        d.deserialize_any(V)
    }
}

/// `{ name, value }`: the canonical `auth_header`.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub name: String,
    pub value: Value,
}

/// The header as written: the object, or 1.x's `[name, value]` pair.
enum HeaderIn {
    Object(Header),
    Pair(String, Value),
}

impl<'de> Deserialize<'de> for HeaderIn {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HeaderIn;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a { name, value } object or a [name, value] pair")
            }
            fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<HeaderIn, A::Error> {
                Header::deserialize(MapAccessDeserializer::new(m)).map(HeaderIn::Object)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<HeaderIn, A::Error> {
                use serde::de::Error;
                let name = s
                    .next_element::<String>()?
                    .ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let value = s
                    .next_element::<Value>()?
                    .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                if s.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(3, &self));
                }
                Ok(HeaderIn::Pair(name, value))
            }
        }
        d.deserialize_any(V)
    }
}

/// The bag as written, every accepted shape.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bag {
    url: SecretText,
    #[serde(default)]
    auth_header: Option<HeaderIn>,
    #[serde(default, deserialize_with = "present_limit")]
    max_inflight_deliveries: Option<Option<u64>>,
    #[serde(default, deserialize_with = "present_limit")]
    delivery_timeout_secs: Option<Option<u64>>,
}

/// Preserve a present null as `Some(None)`. A missing key takes the field's default.
fn present_limit<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<u64>>, D::Error> {
    Option::<u64>::deserialize(d).map(Some)
}

/// The bag parsed: what the instance runs on, and what an older shape needs converted.
pub struct Parsed {
    pub url: SecretText,
    pub header: Option<Header>,
    /// 1.x's `delivery_timeout_secs`, as written.
    pub timeout_secs: Option<u64>,
    /// 1.x's `max_inflight_deliveries`, as written.
    pub max_inflight: Option<u64>,
    /// The bag uses a legacy key or header shape and needs a canonical rewrite.
    pub rewrite: bool,
    /// The bag has a numeric legacy limit, a header pair, or a literal header value.
    pub omit_unbuildable_header: bool,
}

/// What a bag that does not parse says (never the text it refused).
const NOT_SETTINGS: &str = "settings: not a request-log-webhook settings object (`url` is required; the only other keys are `auth_header`, `delivery_timeout_secs` and `max_inflight_deliveries`; `auth_header` is `{ name, value }`)";

pub fn parse(bytes: &[u8]) -> Result<Parsed, &'static str> {
    if json::exceeds_max_depth(bytes, json::MAX_JSON_DEPTH) {
        return Err(NOT_SETTINGS);
    }
    let mut decoded = SecureVec::zeroed(bytes.len());
    let bag: Bag = json::from_slice_borrowed(bytes, &mut decoded).map_err(|_| NOT_SETTINGS)?;
    let pair = matches!(bag.auth_header, Some(HeaderIn::Pair(..)));
    let header = bag.auth_header.map(|h| match h {
        HeaderIn::Object(h) => h,
        HeaderIn::Pair(name, value) => Header { name, value },
    });
    let timeout_secs = bag.delivery_timeout_secs.flatten();
    let max_inflight = bag.max_inflight_deliveries.flatten();
    let literal = header
        .as_ref()
        .is_some_and(|h| matches!(h.value, Value::Literal(_)));
    let omit_unbuildable_header =
        timeout_secs.is_some() || max_inflight.is_some() || pair || literal;
    Ok(Parsed {
        url: bag.url,
        header,
        timeout_secs,
        max_inflight,
        rewrite: omit_unbuildable_header
            || bag.delivery_timeout_secs.is_some()
            || bag.max_inflight_deliveries.is_some(),
        omit_unbuildable_header,
    })
}

/// The canonical bag: `url` and, when there is one, `auth_header`.
#[derive(Serialize)]
struct Canonical<'a> {
    url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_header: Option<&'a Header>,
}

/// In custody: an older bag's URL userinfo and its 1.x literal header value are credentials.
pub fn canonical(url: &str, header: Option<&Header>) -> Result<SecureVec, json::Error> {
    let bag = Canonical {
        url,
        auth_header: header,
    };
    let mut out = SecureVec::new();
    json::to_writer(&mut out, &bag)?;
    Ok(out)
}

/// Framing and connection fields that the connector owns or prohibits.
const FRAMING: [&str; 9] = [
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "te",
    "upgrade",
    "trailer",
    "keep-alive",
    "proxy-connection",
];

/// Why an auth header cannot be sent: its name is a framing or connection field.
pub const FRAMING_NAME: &str = "settings.auth_header.name is a framing or connection field the connector owns or prohibits (content-length, transfer-encoding, host, connection, te, upgrade, trailer, keep-alive, proxy-connection); remove the header";
/// Why an auth header cannot be sent: its name is not an RFC 9110 token, or its value holds a control byte other
/// than tab.
pub const NOT_HTTP: &str = "settings.auth_header cannot be sent as an HTTP header (the name must be a non-empty RFC 9110 token and the value may hold no control byte other than tab); fix or remove the header";
/// Why a plugin-generated field name is refused in both current and legacy settings.
const CONFLICTING_NAME: &str = "settings.auth_header.name conflicts with a webhook request field (content-type, idempotency-key, or authorization when the URL supplies Basic authentication); rename or remove the header";

/// Why core's sealed-value metadata cannot be configured as an auth header.
const CORE_RESERVED_NAME: &str = "settings.auth_header.name is reserved for core's sealed-value metadata (busbar-sealed-fields, busbar-sealed-query); rename or remove the header";

/// HTTP header names emitted or inspected by the webhook exporter.
pub const HDR_AUTHORIZATION: &str = "authorization";
/// Content-Type header emitted on webhook POST requests.
pub const HDR_CONTENT_TYPE: &str = "content-type";
/// Idempotency-Key header emitted on webhook POST requests.
pub const HDR_IDEMPOTENCY_KEY: &str = "idempotency-key";
/// Retry-After header inspected on upstream retryable responses.
pub const HDR_RETRY_AFTER: &str = "retry-after";

pub fn reserved_name(name: &str, basic: bool) -> Option<&'static str> {
    if name.eq_ignore_ascii_case("busbar-sealed-fields")
        || name.eq_ignore_ascii_case("busbar-sealed-query")
    {
        Some(CORE_RESERVED_NAME)
    } else if name.eq_ignore_ascii_case(HDR_CONTENT_TYPE)
        || name.eq_ignore_ascii_case(HDR_IDEMPOTENCY_KEY)
        || (basic && name.eq_ignore_ascii_case(HDR_AUTHORIZATION))
    {
        Some(CONFLICTING_NAME)
    } else {
        None
    }
}

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Whether a header value's bytes can be sent: tab, space, visible ASCII and non-ASCII, no other control byte.
pub fn value_builds(value: &[u8]) -> bool {
    value
        .iter()
        .all(|b| *b == b'\t' || (*b >= 0x20 && *b != 0x7f))
}

/// What is wrong with a header's name or literal value before resolving any handle.
pub fn unbuildable(header: &Header) -> Option<&'static str> {
    let name = header.name.as_bytes();
    if FRAMING.iter().any(|n| header.name.eq_ignore_ascii_case(n)) {
        return Some(FRAMING_NAME);
    }
    if name.is_empty() || name.len() > usize::from(u16::MAX) || !name.iter().all(|b| token(*b)) {
        return Some(NOT_HTTP);
    }
    match &header.value {
        Value::Literal(text) if !value_builds(text.as_bytes()) => Some(NOT_HTTP),
        _ => None,
    }
}
