// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `settings:` grammar of an `export.<name>.module: request-log-webhook` instance, in every shape `open` and
//! `check` accept: today's (`url`, `auth_header`) and 1.x's (the same plus `delivery_timeout_secs` and
//! `max_inflight_deliveries`, which core owns now as `limits`, and the `[name, value]` header pair).
//!
//! Nothing here echoes the text it refused: a refusal names the field, never the value (the url and the header's
//! value are credentials most often).

use serde::{Deserialize, Serialize};

/// `{"$secret": n}`: the handle core writes where the operator's secret reference stood (IF §12.7).
#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Handle {
    #[serde(rename = "$secret")]
    pub n: u32,
}

/// The header's value: a handle (the canonical shape) or, on an unstamped boot only, the 1.x literal string that
/// `open` answers `CORE_CFG(LIFT)` for.
#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum Value {
    Secret(Handle),
    Literal(String),
}

/// `{ name, value }`: the canonical `auth_header`.
#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub name: String,
    pub value: Value,
}

/// The header as written: the object, or 1.x's `[name, value]` pair.
#[derive(Deserialize)]
#[serde(untagged)]
enum HeaderIn {
    Object(Header),
    Pair(String, Value),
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
    /// The bag holds a 1.x marker: a limits key or the pair header. Only then is an unbuildable header dropped
    /// (as 1.5.5 left it out) instead of refused.
    pub older: bool,
}

/// What a bag that does not parse says (never the text it refused).
pub const NOT_SETTINGS: &str = "settings: not a request-log-webhook settings object (`url` is required; the only other keys are `auth_header`, `delivery_timeout_secs` and `max_inflight_deliveries`; `auth_header` is `{ name, value }`)";

pub fn parse(bytes: &[u8]) -> Result<Parsed, &'static str> {
    let _ = bytes;
    todo!("W1-P-EXPORT-WEBHOOK: the settings grammar")
}

/// The canonical bag: `url` and, when there is one, `auth_header`.
#[derive(Serialize)]
struct Canonical<'a> {
    url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_header: Option<&'a Header>,
}

pub fn canonical(url: &str, header: Option<&Header>) -> Vec<u8> {
    let _ = (url, header);
    todo!("canonical bag")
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

/// Why an auth header cannot be sent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unbuildable {
    /// The name is a framing or connection field.
    Framing,
    /// The name is not an RFC 9110 token, or the value holds a control byte other than tab.
    NotHttp,
}

impl Unbuildable {
    pub fn words(self) -> &'static str {
        match self {
            Unbuildable::Framing => "settings.auth_header.name is a framing or connection field the sink's own request states itself (content-length, transfer-encoding, host, connection, te, upgrade, trailer, keep-alive, proxy-connection); remove the header",
            Unbuildable::NotHttp => "settings.auth_header cannot be sent as an HTTP header (the name must be a non-empty RFC 9110 token and the value may hold no control byte other than tab); fix or remove the header",
        }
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

/// What is wrong with the header, `value` being the bytes when they are known (a literal, or a secret `open`
/// fetched); a handle `check` cannot resolve is judged by its name alone.
pub fn unbuildable(header: &Header, value: Option<&[u8]>) -> Option<Unbuildable> {
    let _ = (header, value);
    todo!("header check")
}
