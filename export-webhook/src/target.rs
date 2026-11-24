// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The target URL, read by the WHATWG parser: where each line is POSTed, the `Authorization: Basic` a userinfo
//! becomes (the userinfo never rides in the URL), the ambiguous-URL refusal, and the masked name the sink's own
//! log lines give it.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use busbar_plugin_abi::secure::SecureVec;
use percent_encoding::percent_decode_str;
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
/// percent-decoded and kept only when UTF-8 (a username that is not leaves no field; a password that is not is
/// left out). `None` when the URL carries no userinfo.
fn basic(u: &Url) -> Option<SecureVec> {
    if u.username().is_empty() && u.password().is_none() {
        return None;
    }
    // The percent-encoded lengths bound the decoded bytes. Keep the pair in one allocation.
    let password = u.password().unwrap_or_default();
    let mut pair = SecureVec::with_capacity(u.username().len() + 1 + password.len())
        .expect("Basic credential length");
    if !append_decoded_utf8(&mut pair, u.username()) {
        return None;
    }
    pair.extend_from_slice(b":");
    append_decoded_utf8(&mut pair, password);
    let encoded_len = base64::encoded_len(pair.len(), true).expect("Basic length");
    let mut value = SecureVec::zeroed(encoded_len.checked_add(6).expect("Basic length"));
    value[..6].copy_from_slice(b"Basic ");
    STANDARD
        .encode_slice(&pair, &mut value[6..])
        .expect("exact Basic buffer");
    Some(value)
}

/// Append directly into custody, wiping the appended bytes if they fail the historical UTF-8 check.
fn append_decoded_utf8(pair: &mut SecureVec, text: &str) -> bool {
    let start = pair.len();
    for byte in percent_decode_str(text) {
        pair.extend_from_slice(&[byte]);
    }
    if std::str::from_utf8(&pair[start..]).is_err() {
        pair.truncate(start);
        return false;
    }
    true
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
    rest.split_once(['/', '\\', '?', '#'])
        .is_some_and(|(_, suffix)| suffix.contains('@'))
}

pub fn parse(text: &str) -> Result<Target, &'static str> {
    if ambiguous_as_written(text) {
        return Err(AMBIGUOUS);
    }
    let u = Url::parse(text).map_err(|_| NOT_URL)?;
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
