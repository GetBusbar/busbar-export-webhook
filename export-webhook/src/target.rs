// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Target URL parsing, `Authorization: Basic` extraction, ambiguity checks, and log masking.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::secure::SecureVec;
use std::fmt::Write as _;
use url::{Position, Url};

use crate::config::SecretText;

pub struct Target {
    /// Normalized URL stripped of userinfo and fragment.
    pub url: SecretText,
    /// `Basic <base64>` derived from URL userinfo, if present.
    pub basic: Option<SecureVec>,
    /// Masked URL safe for logs (no userinfo, path, or query text).
    pub log: String,
}

pub const NOT_URL: &str = "settings.url is not a valid http:// or https:// URL";
pub const AMBIGUOUS: &str = "settings.url is ambiguous: a literal `@` must be in an http:// or https:// authority; percent-encode the credential";
pub const CREDENTIAL: &str = "settings.url userinfo cannot be sent as an Authorization: Basic credential as written (RFC 7617: no ':' in the user name, no control characters, UTF-8); percent-encode it correctly or remove it";

fn masked(u: &Url, userinfo: bool) -> String {
    let mut out = format!("{}://", u.scheme());
    if userinfo {
        out.push_str("***@");
    }
    out.push_str(u.host_str().unwrap_or_default());
    if let Some(p) = u.port() {
        let _ = write!(out, ":{p}");
    }
    if !matches!(u.path(), "" | "/") {
        out.push_str("/***");
    }
    if u.query().is_some() {
        out.push_str("?***");
    }
    out
}

/// Converts as-written URL userinfo to `Basic <base64>`, failing closed on RFC 7617 violations and on an explicit
/// empty userinfo (`https://@host/`, `https://:@host/`), which would post unauthenticated.
fn basic(userinfo: &str) -> Result<SecureVec, &'static str> {
    if matches!(userinfo, "" | ":") {
        return Err(CREDENTIAL);
    }
    let (username, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    // Percent-encoded lengths bound the decoded bytes; keep the pair in one allocation.
    let capacity = userinfo.len().checked_add(1).ok_or(CREDENTIAL)?;
    let mut pair = SecureVec::with_capacity(capacity).map_err(|_| CREDENTIAL)?;
    append_decoded(&mut pair, username, true)?;
    pair.extend_from_slice(b":");
    append_decoded(&mut pair, password, false)?;
    let encoded_len = base64::encoded_len(pair.len(), true).ok_or(CREDENTIAL)?;
    let total = encoded_len.checked_add(6).ok_or(CREDENTIAL)?;
    let mut value = SecureVec::zeroed(total);
    value[..6].copy_from_slice(b"Basic ");
    STANDARD
        .encode_slice(&pair, &mut value[6..])
        .map_err(|_| CREDENTIAL)?;
    Ok(value)
}

/// Percent-decodes `text` into wiping custody via the SDK decoder.
///
/// Refuses non-UTF-8 bytes, ASCII controls, and `:` in usernames per RFC 7617.
fn append_decoded(pair: &mut SecureVec, text: &str, username: bool) -> Result<(), &'static str> {
    let decoded = codec::percent_decode_lossy(text.as_bytes(), false);
    if std::str::from_utf8(&decoded).is_err()
        || decoded.iter().any(u8::is_ascii_control)
        || (username && decoded.contains(&b':'))
    {
        return Err(CREDENTIAL);
    }
    pair.extend_from_slice(&decoded);
    Ok(())
}

/// Rejects raw tab/CR/LF in userinfo before WHATWG parsing silently drops them.
fn dropped_control_in_userinfo(text: &str) -> bool {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    authority.contains('@') && authority.contains(['\t', '\r', '\n'])
}

/// Check literal `@` against the original authority boundary, before URL normalization.
fn ambiguous_as_written(text: &str) -> bool {
    if !text.contains('@') {
        return false;
    }
    let Some((scheme, rest)) = text.split_once("://") else {
        return true;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    let (authority, suffix) = rest.split_once(['/', '\\', '?', '#']).unwrap_or((rest, ""));
    suffix.contains('@') || authority.matches('@').count() > 1
}

/// Splits a URL that passed `ambiguous_as_written` around its userinfo (`None`: no literal `@`).
fn split_userinfo(text: &str) -> Result<(&str, Option<&str>, &str), &'static str> {
    let Some((left, after)) = text.split_once('@') else {
        return Ok((text, None, ""));
    };
    let (scheme, userinfo) = left.split_once("://").ok_or(AMBIGUOUS)?;
    // With the userinfo cut, the parser would skip an empty host and take the path as the host.
    if after.is_empty() || after.starts_with(['/', '\\', '?', '#']) {
        return Err(NOT_URL);
    }
    Ok((&left[..scheme.len() + "://".len()], Some(userinfo), after))
}

/// The text the URL parser reads: the URL without its userinfo, padded with spaces.
///
/// The parser trims the padding but sizes its own, unwiped buffer by the whole input. Normalizing writes at most
/// three bytes per byte read, plus a root path, so that buffer never reallocates and strands an unwiped copy.
pub fn parser_input(before: &str, after: &str) -> SecureVec {
    let used = before.len() + after.len();
    let mut input = SecureVec::zeroed(used.saturating_mul(3).saturating_add(16));
    let (head, rest) = input.split_at_mut(before.len());
    let (tail, padding) = rest.split_at_mut(after.len());
    head.copy_from_slice(before.as_bytes());
    tail.copy_from_slice(after.as_bytes());
    padding.fill(b' ');
    input
}

pub fn parse(text: &str) -> Result<Target, &'static str> {
    // Match WHATWG's leading/trailing C0/space trim before running as-written checks.
    let text = text.trim_matches(|c: char| c <= ' ');
    if ambiguous_as_written(text) {
        return Err(AMBIGUOUS);
    }
    if dropped_control_in_userinfo(text) {
        return Err(CREDENTIAL);
    }
    let (before, userinfo, after) = split_userinfo(text)?;
    let input = parser_input(before, after);
    let u = std::str::from_utf8(&input)
        .ok()
        .and_then(|input| Url::parse(input).ok())
        .ok_or(NOT_URL)?;
    let parts = if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        Err(NOT_URL)
    } else {
        let end = u[..Position::AfterQuery].len();
        Ok((end, masked(&u, userinfo.is_some())))
    };
    // Move the serialized URL into wiping custody before any refusal below.
    let mut url = SecureVec::from(String::from(u).into_bytes());
    let (end, log) = parts?;
    let basic = userinfo.map(basic).transpose()?;
    // Cut the fragment.
    url.truncate(end);
    Ok(Target {
        url: SecretText::from_utf8(url).map_err(|_| NOT_URL)?,
        basic,
        log,
    })
}
