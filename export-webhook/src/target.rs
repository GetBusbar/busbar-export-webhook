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

fn masked(u: &Url) -> String {
    let mut out = format!("{}://", u.scheme());
    if !u.username().is_empty() || u.password().is_some() {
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

/// Converts URL userinfo to `Basic <base64>`, failing closed on RFC 7617 violations.
fn basic(u: &Url) -> Result<Option<SecureVec>, &'static str> {
    if u.username().is_empty() && u.password().is_none() {
        return Ok(None);
    }
    // Percent-encoded lengths bound the decoded bytes; keep the pair in one allocation.
    let password = u.password().unwrap_or_default();
    let capacity = u
        .username()
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(password.len()))
        .ok_or(CREDENTIAL)?;
    let mut pair = SecureVec::with_capacity(capacity).map_err(|_| CREDENTIAL)?;
    append_decoded(&mut pair, u.username(), true)?;
    pair.extend_from_slice(b":");
    append_decoded(&mut pair, password, false)?;
    let encoded_len = base64::encoded_len(pair.len(), true).ok_or(CREDENTIAL)?;
    let total = encoded_len.checked_add(6).ok_or(CREDENTIAL)?;
    let mut value = SecureVec::zeroed(total);
    value[..6].copy_from_slice(b"Basic ");
    STANDARD
        .encode_slice(&pair, &mut value[6..])
        .map_err(|_| CREDENTIAL)?;
    Ok(Some(value))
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

/// Rejects empty userinfo (`https://@host/` or `https://:@host/`) before WHATWG strips it.
fn empty_userinfo_in_authority(text: &str) -> bool {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    let Some((userinfo, _)) = authority.split_once('@') else {
        return false;
    };
    userinfo.is_empty() || userinfo == ":"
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

pub fn parse(text: &str) -> Result<Target, &'static str> {
    // Match WHATWG's leading/trailing C0/space trim before running as-written checks.
    let text = text.trim_matches(|c: char| c <= ' ');
    if ambiguous_as_written(text) {
        return Err(AMBIGUOUS);
    }
    if dropped_control_in_userinfo(text) {
        return Err(CREDENTIAL);
    }
    let u = Url::parse(text).map_err(|_| NOT_URL)?;
    if empty_userinfo_in_authority(text) {
        return Err(CREDENTIAL);
    }
    let parts = if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        Err(NOT_URL)
    } else if u[Position::BeforePath..].contains('@') {
        Err(AMBIGUOUS)
    } else {
        Ok((
            u[..Position::BeforeUsername].len(),
            u[..Position::BeforeHost].len(),
            u[..Position::AfterQuery].len(),
            basic(&u),
            masked(&u),
        ))
    };
    // Move serialized URL into wiping custody even on refusal; shrink if userinfo/fragment stripped.
    let url = SecureVec::from(String::from(u).into_bytes());
    let (userinfo, host, end, basic, log) = parts?;
    let basic = basic?;
    let url = if userinfo == host && end == url.len() {
        url
    } else {
        let mut destination = SecureVec::zeroed(userinfo + (end - host));
        let (prefix, authority_through_query) = destination.split_at_mut(userinfo);
        prefix.copy_from_slice(&url[..userinfo]);
        authority_through_query.copy_from_slice(&url[host..end]);
        destination
    };
    Ok(Target {
        url: SecretText::from_utf8(url).map_err(|_| NOT_URL)?,
        basic,
        log,
    })
}
