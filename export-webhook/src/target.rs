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
    let _ = url;
    todo!("masked")
}

pub fn parse(text: &str) -> Result<Target, Refusal> {
    let _ = text;
    todo!("target")
}
