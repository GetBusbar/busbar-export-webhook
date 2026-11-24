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

/// A target that is usable.
pub struct Target {
    /// The URL without its userinfo: what the FETCH names.
    pub url: String,
    /// `Basic <base64>` from the userinfo, when it carries one.
    pub basic: Option<SecureVec>,
    /// The target as log lines name it: no userinfo, path or query text.
    pub log: String,
}

/// Why a URL is refused (the words never carry the URL's text): not a URL, or not `http`/`https`.
pub const NOT_URL: &str = "settings.url is not a valid http:// or https:// URL";
/// Why a URL is refused: an `@` after the host. A credential holding an unescaped `/`, `?` or `#` would be dialled
/// as a host and written into the lines.
pub const AMBIGUOUS: &str = "settings.url is ambiguous: an `@` follows the host, so a credential holding an unescaped `/`, `?` or `#` would be read as the host; percent-encode the credential";

/// A usable target as a log line names it: scheme, a masked userinfo, host and port; a path other than `/` is
/// `/***`, a query `?***`, a fragment is dropped.
fn masked(u: &url::Url) -> String {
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

const BASIC_PREFIX: &[u8] = b"Basic ";

/// The `authorization` value a userinfo becomes: `Basic ` and the padded standard base64 of `user:password`, each
/// percent-decoded and kept only when UTF-8 (a username that is not leaves no field; a password that is not is
/// left out). `None` when the URL carries no userinfo.
fn basic(u: &url::Url) -> Option<SecureVec> {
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
    let mut value = SecureVec::zeroed(
        encoded_len
            .checked_add(BASIC_PREFIX.len())
            .expect("Basic length"),
    );
    value[..BASIC_PREFIX.len()].copy_from_slice(BASIC_PREFIX);
    STANDARD
        .encode_slice(&pair, &mut value[BASIC_PREFIX.len()..])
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

pub fn parse(text: &str) -> Result<Target, &'static str> {
    let mut u = match url::Url::parse(text) {
        Ok(u) => u,
        Err(_) if text.contains('@') => return Err(AMBIGUOUS),
        Err(_) => return Err(NOT_URL),
    };
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(NOT_URL);
    }
    if u[url::Position::BeforePath..].contains('@') {
        return Err(AMBIGUOUS);
    }
    let (basic, log) = (basic(&u), masked(&u));
    // `set_*` fail only for a URL that cannot carry a userinfo, which a host-bearing http(s) URL is not.
    let _ = u.set_username("");
    let _ = u.set_password(None);
    // Fragments are client-side identifiers and are never part of the HTTP request target.
    u.set_fragment(None);
    Ok(Target {
        url: String::from(u),
        basic,
        log,
    })
}
