// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Keeping credentials out of the sink's own words.

use std::fmt::{self, Write as _};
use std::ops::Deref;

use busbar_contract::abi::sdk::url as sdk_url;
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "tests/cuts_equivalence.rs"]
mod cuts_equivalence;

/// What a redacted part becomes.
const REDACTED: &str = "***";

/// `url` as a delivery log line names it: scheme, a masked userinfo, host and port. A path other
/// than `/` becomes `/***` and a query `?***`; a fragment is dropped. A string that is not a URL
/// keeps only its scheme ([`unparsed_target`]). It renders straight into the log line's own writer
/// (`Display`, and `Debug` as the quoted, escaped text a `String` would show), so it allocates
/// nothing; it parses the URL each time it renders.
pub fn log_target(url: &str) -> LogTarget<'_> {
    LogTarget(url)
}

/// [`log_target`]'s rendering of one url.
pub struct LogTarget<'a>(&'a str);

impl LogTarget<'_> {
    fn render<W: fmt::Write>(&self, out: &mut W) -> fmt::Result {
        let url = self.0;
        let Ok(u) = crate::parsed_url(url) else {
            return out.write_str(&unparsed_target(url));
        };

        if u[url::Position::BeforePath..].contains('@') {
            return out.write_str(&unparsed_target(url));
        }
        let Some(host) = u.host_str() else {
            return out.write_str(&unparsed_target(url));
        };
        out.write_str(u.scheme())?;
        out.write_str("://")?;
        if !u.username().is_empty() || u.password().is_some() {
            out.write_str("***@")?;
        }
        out.write_str(host)?;
        if let Some(p) = u.port() {
            write!(out, ":{p}")?;
        }
        if !matches!(u.path(), "" | "/") {
            out.write_str("/***")?;
        }
        if u.query().is_some() {
            out.write_str("?***")?;
        }
        Ok(())
    }
}

impl fmt::Display for LogTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.render(f)
    }
}

/// Escapes what it writes the way `str`'s `Debug` does (a single quote stays as is).
struct DebugEscape<'a, W>(&'a mut W);

impl<W: fmt::Write> fmt::Write for DebugEscape<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if c == '\'' {
                self.0.write_char(c)?;
            } else {
                write!(self.0, "{}", c.escape_debug())?;
            }
        }
        Ok(())
    }
}

impl fmt::Debug for LogTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        self.render(&mut DebugEscape(f))?;
        f.write_char('"')
    }
}

/// What a line shows of url text that does not parse ([`unparsed_target`]): at most `https:***`,
/// held inline.
pub(crate) struct UnparsedTarget {
    buf: [u8; 9],
    len: usize,
}

impl Deref for UnparsedTarget {
    type Target = str;
    fn deref(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or(REDACTED)
    }
}

impl fmt::Display for UnparsedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}

/// What a line shows of url text that does not parse: `<scheme>:***` when it opens with `http` or
/// `https`, else `***` (any other word before a `:` may be a credential). Nothing after the
/// scheme is shown: without a parse there is no telling credential from host.
pub(crate) fn unparsed_target(url: &str) -> UnparsedTarget {
    let scheme = url
        .split_once(':')
        .map(|(s, _)| s)
        .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
        .map_or(&b""[..], str::as_bytes);
    let mut target = UnparsedTarget {
        buf: [0; 9],
        len: 0,
    };
    let head = scheme.len();
    if head > 0 {
        target.buf[..head].copy_from_slice(scheme);
        target.buf[head] = b':';
        target.len = head + 1;
    }
    target.buf[target.len..target.len + REDACTED.len()].copy_from_slice(REDACTED.as_bytes());
    target.len += REDACTED.len();
    target
}

/// An owned copy of one part of what `scrub` cuts: the SDK's `scrub` takes its parts as owned
/// `String`s, which it wipes.
fn owned(part: &str) -> String {
    // TODO(cold): the SDK's scrub takes each part as an owned String it wipes; this copy runs only
    // when a delivery failed and moves to the central `cold` module once it lands on dev.
    part.to_owned()
}

/// `text` (a host's failure words, say) with every part of `url` that can carry a credential
/// replaced by `***`: the URL itself (as written and masked, `mask_url`), its path, query, userinfo,
/// each also percent-decoded; the decoding and the cut (as written and as serde quotes it, longest
/// first) are the SDK's (`sdk::url::and_decoded`, `sdk::url::scrub`). The request's own credentials
/// are cut too, for a receiver may echo its request back: the `Authorization: Basic` value the
/// userinfo became, its base64 token, and the `auth_header` value (`header_value`).
pub fn scrub(text: &str, url: &str, header_value: Option<&str>) -> String {
    let mut parts = Zeroizing::new(Vec::with_capacity(10));
    parts.push(owned(url));
    parts.push(crate::mask_url(url));
    if let Ok(u) = crate::parsed_url(url) {
        if !matches!(u.path(), "" | "/") {
            parts.push(owned(u.path()));
        }
        if let Some(q) = u.query().filter(|q| !q.is_empty()) {
            parts.push(owned(q));
        }
        if let Some(p) = u.password().filter(|p| !p.is_empty()) {
            parts.push(owned(p));
        }
        if !u.username().is_empty() {
            parts.push(owned(u.username()));
        }
    }
    if let Some(basic) = crate::basic_authorization(url) {
        parts.extend(basic.strip_prefix("Basic ").map(owned));
        parts.push(basic);
    }
    parts.extend(header_value.filter(|v| !v.is_empty()).map(owned));
    if let Some(value) = header_value {
        let value = value.trim_ascii_start();
        if let Some((scheme, credential)) = value.split_once(|c: char| c.is_ascii_whitespace()) {
            if scheme.eq_ignore_ascii_case("Bearer") || scheme.eq_ignore_ascii_case("Basic") {
                let credential = credential.trim_ascii();
                parts.extend((!credential.is_empty()).then(|| owned(credential)));
            }
        }
    }
    for part in parts.iter() {
        crate::wipe_probe::watch("redaction part", part.as_bytes());
    }
    sdk_url::and_decoded(std::mem::take(&mut *parts))
}
