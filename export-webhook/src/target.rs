// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The target URL, read by the WHATWG parser: where each line is POSTed, the `Authorization: Basic` a userinfo
//! becomes (the userinfo never rides in the URL), the ambiguous-URL refusal, and the masked name the sink's own
//! log lines give it.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use percent_encoding::percent_decode_str;
use zeroize::Zeroizing;

/// A target that is usable.
pub struct Target {
    /// The URL without its userinfo: what the FETCH names.
    pub url: String,
    /// `Basic <base64>` from the userinfo, when it carries one.
    pub basic: Option<Zeroizing<String>>,
    /// The target as log lines name it ([`masked`]).
    pub log: String,
}

/// Why a URL is refused. The words never carry the URL's text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Not a URL, or not `http`/`https`.
    NotUrl,
    /// An `@` after the host: a credential holding an unescaped `/`, `?` or `#` would be dialled as a host and
    /// written into the lines.
    Ambiguous,
}

impl Refusal {
    pub fn words(self) -> &'static str {
        match self {
            Refusal::NotUrl => "settings.url is not a valid http:// or https:// URL",
            Refusal::Ambiguous => "settings.url is ambiguous: an `@` follows the host, so a credential holding an unescaped `/`, `?` or `#` would be read as the host; percent-encode the credential",
        }
    }
}

/// What a line shows of url text that does not parse: `<scheme>:***` for `http`/`https`, else `***`.
fn unparsed(url: &str) -> String {
    match url.split_once(':') {
        Some((s, _)) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => {
            format!("{s}:***")
        }
        _ => "***".to_owned(),
    }
}

/// `url` as a log line names it: scheme, a masked userinfo, host and port; a path other than `/` is `/***`, a
/// query `?***`, a fragment is dropped. Text that does not parse keeps only its scheme.
pub fn masked(url: &str) -> String {
    let Ok(u) = url::Url::parse(url) else {
        return unparsed(url);
    };
    if u[url::Position::BeforePath..].contains('@') {
        return unparsed(url);
    }
    let Some(host) = u.host_str() else {
        return unparsed(url);
    };
    let mut out = format!("{}://", u.scheme());
    if !u.username().is_empty() || u.password().is_some() {
        out.push_str("***@");
    }
    out.push_str(host);
    if let Some(p) = u.port() {
        out.push(':');
        out.push_str(&p.to_string());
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
fn basic(u: &url::Url) -> Option<Zeroizing<String>> {
    if u.username().is_empty() && u.password().is_none() {
        return None;
    }
    let user = percent_decode_str(u.username()).decode_utf8().ok()?;
    let pass = u
        .password()
        .and_then(|p| percent_decode_str(p).decode_utf8().ok());
    let mut pair = Zeroizing::new(String::with_capacity(
        user.len() + 1 + pass.as_ref().map_or(0, |p| p.len()),
    ));
    pair.push_str(&user);
    pair.push(':');
    if let Some(p) = &pass {
        pair.push_str(p);
    }
    let mut value = Zeroizing::new(String::from("Basic "));
    value.push_str(&STANDARD.encode(pair.as_bytes()));
    Some(value)
}

pub fn parse(text: &str) -> Result<Target, Refusal> {
    let mut u = match url::Url::parse(text) {
        Ok(u) => u,
        Err(_) if text.contains('@') => return Err(Refusal::Ambiguous),
        Err(_) => return Err(Refusal::NotUrl),
    };
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err(Refusal::NotUrl);
    }
    if u[url::Position::BeforePath..].contains('@') {
        return Err(Refusal::Ambiguous);
    }
    let basic = basic(&u);
    // `set_*` fail only for a URL that cannot carry a userinfo, which a host-bearing http(s) URL is not.
    let _ = u.set_username("");
    let _ = u.set_password(None);
    Ok(Target {
        url: String::from(u),
        basic,
        log: masked(text),
    })
}
