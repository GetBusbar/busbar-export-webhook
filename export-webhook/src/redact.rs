// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Keeping credentials out of the sink's own words.

use busbar_contract::abi::sdk::url as sdk_url;
use zeroize::Zeroizing;

/// What a redacted part becomes.
const REDACTED: &str = "***";

/// `url` as a delivery log line names it: scheme, a masked userinfo, host and port. A path other
/// than `/` becomes `/***` and a query `?***`; a fragment is dropped. A string that is not a URL
/// keeps only its scheme ([`unparsed_target`]).
pub fn log_target(url: &str) -> String {
    let Ok(u) = crate::parsed_url(url) else {
        return unparsed_target(url);
    };

    if u[url::Position::BeforePath..].contains('@') {
        return unparsed_target(url);
    }
    let Some(host) = u.host_str() else {
        return unparsed_target(url);
    };
    let mut out = format!("{}://", u.scheme());
    if !u.username().is_empty() || u.password().is_some() {
        out.push_str("***@");
    }
    out.push_str(host);
    if let Some(p) = u.port() {
        out.push_str(&format!(":{p}"));
    }
    if !matches!(u.path(), "" | "/") {
        out.push_str("/***");
    }
    if u.query().is_some() {
        out.push_str("?***");
    }
    out
}

/// What a line shows of url text that does not parse: `<scheme>:***` when it opens with `http` or
/// `https`, else `***` (any other word before a `:` may be a credential). Nothing after the
/// scheme is shown: without a parse there is no telling credential from host.
pub(crate) fn unparsed_target(url: &str) -> String {
    let scheme = url
        .split_once(':')
        .map(|(s, _)| s)
        .filter(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"));
    scheme.map_or_else(|| REDACTED.to_string(), |s| format!("{s}:{REDACTED}"))
}

/// `text` (a host's failure words, say) with every part of `url` that can carry a credential
/// replaced by `***`: the URL itself (as written and masked, `mask_url`), its path, query, userinfo,
/// each also percent-decoded; the decoding and the cut (as written and as serde quotes it, longest
/// first) are the SDK's (`sdk::url::and_decoded`, `sdk::url::scrub`). The request's own credentials
/// are cut too, for a receiver may echo its request back: the `Authorization: Basic` value the
/// userinfo became, its base64 token, and the `auth_header` value (`header_value`).
pub fn scrub(text: &str, url: &str, header_value: Option<&str>) -> String {
    let mut parts = Zeroizing::new(vec![url.to_string(), crate::mask_url(url)]);
    if let Ok(u) = crate::parsed_url(url) {
        if !matches!(u.path(), "" | "/") {
            busbar_contract::secure::push(&mut parts, u.path().to_string());
        }
        if let Some(q) = u.query().filter(|q| !q.is_empty()) {
            busbar_contract::secure::push(&mut parts, q.to_string());
        }
        if let Some(p) = u.password().filter(|p| !p.is_empty()) {
            busbar_contract::secure::push(&mut parts, p.to_string());
        }
        if !u.username().is_empty() {
            busbar_contract::secure::push(&mut parts, u.username().to_string());
        }
    }
    if let Some(basic) = crate::basic_authorization(url) {
        if let Some(part) = basic.strip_prefix("Basic ").map(str::to_owned) {
            busbar_contract::secure::push(&mut parts, part);
        }
        busbar_contract::secure::push(&mut parts, basic);
    }
    if let Some(part) = header_value.filter(|v| !v.is_empty()).map(str::to_owned) {
        busbar_contract::secure::push(&mut parts, part);
    }
    if let Some(value) = header_value {
        let value = value.trim_ascii_start();
        if let Some((scheme, credential)) = value.split_once(|c: char| c.is_ascii_whitespace()) {
            if scheme.eq_ignore_ascii_case("Bearer") || scheme.eq_ignore_ascii_case("Basic") {
                let credential = credential.trim_ascii();
                if let Some(part) = (!credential.is_empty()).then(|| credential.to_owned()) {
                    busbar_contract::secure::push(&mut parts, part);
                }
            }
        }
    }
    for part in parts.iter() {
        crate::wipe_probe::watch("redaction part", part.as_bytes());
    }
    sdk_url::scrub(
        text,
        sdk_url::and_decoded(std::mem::take(&mut *parts)),
        true,
    )
}

/// Every credential-bearing scalar the settings JSON holds: every string, number (as serde names
/// it) and map key under `auth_header` except the header's `name`, or the whole of settings that
/// are not a section. These are what serde may quote back in a shape refusal.
pub fn settings_credentials(settings: &serde_json::Value) -> Vec<String> {
    fn walk(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Number(n) => {
                let ryu = n.to_string();
                // serde's error messages format floats with std's Display (`12345678901234568000000`)
                // rather than ryu's (`1.2345678901234568e22`), so collect both representations when
                // they differ, ensuring the scrub covers the text serde would produce.
                if let Some(f) = n.as_f64() {
                    let display = format!("{f}");
                    if display != ryu {
                        out.push(display);
                    }
                }
                out.push(ryu);
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            serde_json::Value::Object(o) => {
                for (k, v) in o {
                    if k == "name" && v.is_string() {
                        continue;
                    }
                    if k != "name" && k != "value" {
                        out.push(k.clone());
                    }
                    walk(v, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    if !settings.is_object() {
        walk(settings, &mut out);
    } else if let Some(h) = settings.get("auth_header") {
        walk(h, &mut out);
    }
    for credential in &out {
        crate::wipe_probe::watch("settings credential copy", credential.as_bytes());
    }
    out
}
