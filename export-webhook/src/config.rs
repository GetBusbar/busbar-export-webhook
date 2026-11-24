// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `settings:` grammar of an `export.<name>.module: request-log-webhook` instance, in every shape `open` and
//! `check` accept: today's (`url`, `auth_header`) and 1.x's (the same plus `delivery_timeout_secs` and
//! `max_inflight_deliveries`, which core owns now as `limits`, and the `[name, value]` header pair).
//!
//! Nothing here echoes the text it refused: a refusal names the field, never the value (the url and the header's
//! value are credentials most often).

use busbar_plugin_abi::secure::SecureVec;
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// `{"$secret": n}`: the handle core writes where the operator's secret reference stood (IF §12.7).
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Handle {
    #[serde(rename = "$secret")]
    pub n: u32,
}

/// The header's value: a handle (the canonical shape) or, on an unstamped boot only, the 1.x literal string that
/// `open` answers `CORE_CFG(LIFT)` for.
#[derive(Serialize)]
#[serde(untagged)]
pub enum Value {
    Secret(Handle),
    Literal(String),
}

// Read by hand, not through `#[serde(untagged)]`: untagged buffers the input, and the handle's number reaches the
// buffer as a `sonic_rs::NUMBER_TOKEN` map that `u32` cannot then be read from.
impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a secret handle or a string")
            }
            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Value, E> {
                Ok(Value::Literal(s.to_owned()))
            }
            fn visit_string<E: serde::de::Error>(self, s: String) -> Result<Value, E> {
                Ok(Value::Literal(s))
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
    url: String,
    #[serde(default)]
    auth_header: Option<HeaderIn>,
    #[serde(default)]
    max_inflight_deliveries: Option<u64>,
    #[serde(default)]
    delivery_timeout_secs: Option<u64>,
}

/// The bag parsed: what the instance runs on, and what an older shape needs converted.
pub struct Parsed {
    pub url: String,
    pub header: Option<Header>,
    /// 1.x's `delivery_timeout_secs`, as written.
    pub timeout_secs: Option<u64>,
    /// 1.x's `max_inflight_deliveries`, as written.
    pub max_inflight: Option<u64>,
    /// The bag holds a 1.x marker: a limits key, a literal header value or the pair header. Only then is an unbuildable header dropped
    /// (as 1.5.5 left it out) instead of refused.
    pub older: bool,
}

/// What a bag that does not parse says (never the text it refused).
const NOT_SETTINGS: &str = "settings: not a request-log-webhook settings object (`url` is required; the only other keys are `auth_header`, `delivery_timeout_secs` and `max_inflight_deliveries`; `auth_header` is `{ name, value }`)";

pub fn parse(bytes: &[u8]) -> Result<Parsed, &'static str> {
    let bag: Bag = sonic_rs::from_slice(bytes).map_err(|_| NOT_SETTINGS)?;
    let pair = matches!(bag.auth_header, Some(HeaderIn::Pair(..)));
    let header = bag.auth_header.map(|h| match h {
        HeaderIn::Object(h) => h,
        HeaderIn::Pair(name, value) => Header { name, value },
    });
    let literal = match header.as_ref().map(|h| &h.value) {
        Some(Value::Secret(handle)) if !(1..=65_535).contains(&handle.n) => {
            return Err(
                "settings.auth_header.value must hold a secret handle between 1 and 65,535",
            );
        }
        Some(Value::Literal(_)) => true,
        _ => false,
    };
    let limits = bag.max_inflight_deliveries.is_some() || bag.delivery_timeout_secs.is_some();
    Ok(Parsed {
        url: bag.url,
        header,
        timeout_secs: bag.delivery_timeout_secs,
        max_inflight: bag.max_inflight_deliveries,
        older: limits || pair || literal,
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
pub fn canonical(url: &str, header: Option<&Header>) -> SecureVec {
    let bag = Canonical {
        url,
        auth_header: header,
    };
    SecureVec::from(sonic_rs::to_vec(&bag).unwrap_or_default())
}

/// Header names the sink's request states itself (framing and connection fields): a configured one could desync
/// the exchange, so it is never sent.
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
pub const FRAMING_NAME: &str = "settings.auth_header.name is a framing or connection field the sink's own request states itself (content-length, transfer-encoding, host, connection, te, upgrade, trailer, keep-alive, proxy-connection); remove the header";
/// A configured header must not duplicate a field generated for the same request.
const OWNED_NAME: &str = "settings.auth_header.name duplicates the webhook's Content-Type, Idempotency-Key or URL-derived Authorization header";

/// Why an auth header cannot be sent: its name is not an RFC 9110 token, or its value holds a control byte other
/// than tab.
pub const NOT_HTTP: &str = "settings.auth_header cannot be sent as an HTTP header (the name must be a non-empty RFC 9110 token and the value may hold no control byte other than tab); fix or remove the header";

fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Whether a header value's bytes can be sent: tab, space, visible ASCII and non-ASCII, no other control byte.
fn value_builds(value: &[u8]) -> bool {
    value
        .iter()
        .all(|b| *b == b'\t' || (*b >= 0x20 && *b != 0x7f))
}

/// What is wrong with the header, `value` being the bytes when they are known (a literal, or a secret `open`
/// fetched); a handle `check` cannot resolve is judged by its name alone.
pub fn unbuildable(header: &Header, value: Option<&[u8]>, has_basic: bool) -> Option<&'static str> {
    let name = header.name.as_bytes();
    if FRAMING.iter().any(|n| header.name.eq_ignore_ascii_case(n)) {
        return Some(FRAMING_NAME);
    }
    if header.name.eq_ignore_ascii_case("content-type")
        || header.name.eq_ignore_ascii_case("idempotency-key")
        || (has_basic && header.name.eq_ignore_ascii_case("authorization"))
    {
        return Some(OWNED_NAME);
    }
    if name.is_empty() || name.len() > usize::from(u16::MAX) || !name.iter().all(|b| token(*b)) {
        return Some(NOT_HTTP);
    }
    let known = match (&header.value, value) {
        (_, Some(v)) => Some(v),
        (Value::Literal(s), None) => Some(s.as_bytes()),
        (Value::Secret(_), None) => None,
    };
    known.filter(|v| !value_builds(v)).map(|_| NOT_HTTP)
}
