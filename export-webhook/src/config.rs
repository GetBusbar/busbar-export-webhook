// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `settings:` grammar of an `export.<name>.module: request-log-webhook` instance, in every shape `open` and
//! `check` accept: today's (`url`, `auth_header`) and 1.x's (the same plus `delivery_timeout_secs` and
//! `max_inflight_deliveries`, which core owns now as `limits`, and the `[name, value]` header pair).
//!
//! Nothing here echoes the text it refused: a refusal names the field, never the value (the url and the header's
//! value are credentials most often).

use std::cell::Cell;

use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureVec;
use serde::de::value::MapAccessDeserializer;
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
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
                wrap_diag(
                    BAD_SECRET_HANDLE,
                    Handle::deserialize(MapAccessDeserializer::new(m)).map(Value::Secret),
                )
            }
        }
        wrap_diag(BAD_SECRET_HANDLE, d.deserialize_any(V))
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
                wrap_diag(
                    BAD_AUTH_HEADER,
                    Header::deserialize(MapAccessDeserializer::new(m)).map(HeaderIn::Object),
                )
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<HeaderIn, A::Error> {
                use serde::de::Error;
                let name = wrap_diag(BAD_AUTH_HEADER, s.next_element::<String>())?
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
        wrap_diag(BAD_AUTH_HEADER, d.deserialize_any(V))
    }
}

/// The bag as written, every accepted shape.
struct Bag {
    url: SecretText,
    auth_header: Option<HeaderIn>,
    max_inflight_deliveries: Option<Option<u64>>,
    delivery_timeout_secs: Option<Option<u64>>,
}

enum BagField {
    Url,
    AuthHeader,
    MaxInflight,
    DeliveryTimeout,
}

impl<'de> Deserialize<'de> for BagField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct FieldVisitor;
        impl Visitor<'_> for FieldVisitor {
            type Value = BagField;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a settings key")
            }
            fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<BagField, E> {
                match key {
                    "url" => Ok(BagField::Url),
                    "auth_header" => Ok(BagField::AuthHeader),
                    "max_inflight_deliveries" => Ok(BagField::MaxInflight),
                    "delivery_timeout_secs" => Ok(BagField::DeliveryTimeout),
                    other => {
                        set_diag_if_unset(UNKNOWN_KEY);
                        Err(E::unknown_field(
                            other,
                            &[
                                "url",
                                "auth_header",
                                "max_inflight_deliveries",
                                "delivery_timeout_secs",
                            ],
                        ))
                    }
                }
            }
        }
        d.deserialize_identifier(FieldVisitor)
    }
}

impl<'de> Deserialize<'de> for Bag {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct BagVisitor;
        impl<'de> Visitor<'de> for BagVisitor {
            type Value = Bag;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a request-log-webhook settings object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Bag, A::Error> {
                use serde::de::Error;
                let mut url: Option<SecretText> = None;
                let mut auth_header: Option<Option<HeaderIn>> = None;
                let mut max_inflight_deliveries: Option<Option<u64>> = None;
                let mut delivery_timeout_secs: Option<Option<u64>> = None;

                while let Some(key) = map.next_key::<BagField>()? {
                    match key {
                        BagField::Url => {
                            if url.is_some() {
                                set_diag_if_unset(DUPLICATE_KEY);
                                return Err(A::Error::duplicate_field("url"));
                            }
                            url = Some(wrap_diag(BAD_URL, map.next_value())?);
                        }
                        BagField::AuthHeader => {
                            if auth_header.is_some() {
                                set_diag_if_unset(DUPLICATE_KEY);
                                return Err(A::Error::duplicate_field("auth_header"));
                            }
                            auth_header = Some(wrap_diag(BAD_AUTH_HEADER, map.next_value())?);
                        }
                        BagField::MaxInflight => {
                            if max_inflight_deliveries.is_some() {
                                set_diag_if_unset(DUPLICATE_KEY);
                                return Err(A::Error::duplicate_field("max_inflight_deliveries"));
                            }
                            max_inflight_deliveries =
                                Some(wrap_diag(BAD_MAX_INFLIGHT, map.next_value())?);
                        }
                        BagField::DeliveryTimeout => {
                            if delivery_timeout_secs.is_some() {
                                set_diag_if_unset(DUPLICATE_KEY);
                                return Err(A::Error::duplicate_field("delivery_timeout_secs"));
                            }
                            delivery_timeout_secs =
                                Some(wrap_diag(BAD_DELIVERY_TIMEOUT, map.next_value())?);
                        }
                    }
                }

                let url = url.ok_or_else(|| {
                    set_diag_if_unset(MISSING_URL);
                    A::Error::missing_field("url")
                })?;

                Ok(Bag {
                    url,
                    auth_header: auth_header.flatten(),
                    max_inflight_deliveries,
                    delivery_timeout_secs,
                })
            }
        }
        d.deserialize_map(BagVisitor)
    }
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

/// What a malformed or non-object bag says (never the text it refused).
const NOT_SETTINGS: &str = "settings: not a request-log-webhook settings object (`url` is required; the only other keys are `auth_header`, `delivery_timeout_secs` and `max_inflight_deliveries`; `auth_header` is `{ name, value }`)";
const MISSING_URL: &str = "settings: missing required `url` field";
const BAD_URL: &str = "settings: `url` must be a string";
const BAD_AUTH_HEADER: &str =
    "settings: invalid `auth_header` (must be null, `{ name, value }`, or `[name, value]`)";
const BAD_SECRET_HANDLE: &str =
    "settings: invalid `auth_header` value (must be `{\"$secret\": n}` with n in 1..=65535, or a string)";
const BAD_DELIVERY_TIMEOUT: &str =
    "settings: `delivery_timeout_secs` must be a non-negative integer or null";
const BAD_MAX_INFLIGHT: &str =
    "settings: `max_inflight_deliveries` must be a non-negative integer or null";
const UNKNOWN_KEY: &str = "settings: unexpected key (accepted keys are `url`, `auth_header`, `delivery_timeout_secs`, `max_inflight_deliveries`)";
const DUPLICATE_KEY: &str = "settings: duplicate key (accepted keys are `url`, `auth_header`, `delivery_timeout_secs`, `max_inflight_deliveries`)";

std::thread_local! {
    static PARSE_DIAG: Cell<Option<&'static str>> = const { Cell::new(None) };
}

fn set_diag_if_unset(msg: &'static str) {
    PARSE_DIAG.with(|d| {
        if d.get().is_none() {
            d.set(Some(msg));
        }
    });
}

fn wrap_diag<T, E>(msg: &'static str, res: Result<T, E>) -> Result<T, E> {
    if res.is_err() {
        set_diag_if_unset(msg);
    }
    res
}

struct DiagGuard;

impl Drop for DiagGuard {
    fn drop(&mut self) {
        PARSE_DIAG.with(|d| d.set(None));
    }
}

pub fn parse(bytes: &[u8]) -> Result<Parsed, &'static str> {
    if json::exceeds_max_depth(bytes, json::MAX_JSON_DEPTH) {
        return Err(NOT_SETTINGS);
    }
    PARSE_DIAG.with(|d| d.set(None));
    let _reset = DiagGuard;
    let mut decoded = SecureVec::zeroed(bytes.len());
    let bag: Bag = match json::from_slice_borrowed(bytes, &mut decoded) {
        Ok(bag) => bag,
        Err(e) => {
            let diag = PARSE_DIAG.with(|d| d.replace(None));
            let syntax = matches!(e.classify(), json::Category::Syntax | json::Category::Eof);
            if syntax && json::from_slice_borrowed::<IgnoredAny>(bytes, &mut decoded).is_err() {
                return Err(NOT_SETTINGS);
            }
            return Err(diag.unwrap_or(NOT_SETTINGS));
        }
    };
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
