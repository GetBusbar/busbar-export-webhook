// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The target URL, read by the WHATWG parser: where each line is POSTed, the `Authorization: Basic` a userinfo
//! becomes (the userinfo never rides in the URL), the ambiguous-URL refusal, and the masked name the sink's own
//! log lines give it.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::secure::SecureVec;
use std::fmt::Write as _;
use url::{Position, Url};

use crate::config::SecretText;

/// A target that is usable.
pub struct Target {
    /// The URL without userinfo or a fragment: what the FETCH names.
    pub url: SecretText,
    /// `Basic <base64>` from the userinfo, when it carries one.
    pub basic: Option<SecureVec>,
    /// The target as log lines name it: no userinfo, path or query text.
    pub log: String,
}

/// Why a URL is refused (the words never carry the URL's text): not a URL, or not `http`/`https`.
pub const NOT_URL: &str = "settings.url is not a valid http:// or https:// URL";
/// Why a URL with a literal `@` is refused.
pub const AMBIGUOUS: &str = "settings.url is ambiguous: a literal `@` must be in an http:// or https:// authority; percent-encode the credential";
/// Why a userinfo is refused: it cannot be an `Authorization: Basic` credential as written (the words never carry it).
pub const CREDENTIAL: &str = "settings.url userinfo cannot be sent as an Authorization: Basic credential as written (RFC 7617: no ':' in the user name, no control characters, UTF-8); percent-encode it correctly or remove it";

/// A usable target as a log line names it: scheme, a masked userinfo, host and port; a path other than `/` is
/// `/***`, a query `?***`, a fragment is dropped.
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

/// The `authorization` value a userinfo becomes: `Basic ` and the padded standard base64 of `user:password`, each
/// percent-decoded. `Ok(None)` when the URL carries no userinfo. A userinfo that cannot be sent as written (a half
/// that is not UTF-8, a `:` in the decoded username, any ASCII control) is refused, never dropped or shortened
/// (RFC 7617).
fn basic(u: &Url) -> Result<Option<SecureVec>, &'static str> {
    if u.username().is_empty() && u.password().is_none() {
        return Ok(None);
    }
    // The percent-encoded lengths bound the decoded bytes. Keep the pair in one allocation.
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

/// Append the percent-decoded `text` into custody (the sdk's decoder returns wiped buffers). The appended bytes
/// must be UTF-8 and free of ASCII controls (and, for the username, of `:`); otherwise they are wiped and the
/// credential is refused.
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

/// Raw tab, CR or LF in an authority holding userinfo: the URL parser would silently drop them.
fn dropped_control_in_userinfo(text: &str) -> bool {
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    authority.contains('@') && authority.contains(['\t', '\r', '\n'])
}

/// Explicit empty userinfo (`https://@host/` or `https://:@host/`): WHATWG URL parsing strips it,
/// which would silently downgrade a credentialed webhook URL to an unauthenticated request.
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
    // The WHATWG parser strips leading and trailing C0 controls and spaces first. Do the same before the
    // as-written checks, so that such a byte is not read as part of the scheme or the userinfo.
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
    // Adopt the serialization even on refusal so the buffer is wiped. If anything is removed,
    // retain only a destination-sized buffer and let the original allocation drop.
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
