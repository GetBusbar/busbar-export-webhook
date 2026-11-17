// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sink's own logic, judged without a host: the settings grammar and its refusals, the target, the lines, the
//! verdict table and the answer. What needs a host (describe, `open`, `check`, `deliver` over FETCH, the migrate
//! answer) runs through the SDK's safe test host in `tests/`.

use crate::config::{self, Header, Unbuildable, Value};
use crate::migrate;
use crate::post::{self, Verdict};
use crate::target::{self, Refusal};
use busbar_plugin_abi::secure::SecureVec;
use busbar_plugin_abi::secure::SecureVec;

fn parsed(bag: &str) -> config::Parsed {
    config::parse(bag.as_bytes()).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_current_bag_is_not_older() {
    let p = parsed(
        r#"{"url":"https://h.example/x","auth_header":{"name":"Authorization","value":{"$secret":1}}}"#,
    );
    assert!(!p.older);
    assert_eq!(p.url, "https://h.example/x");
    assert!(matches!(p.header, Some(Header { value: Value::Secret(h), .. }) if h.n == 1));
}

#[test]
fn a_1x_bag_is_older_and_its_pair_reads_as_the_object() {
    let p = parsed(
        r#"{"url":"https://h.example","auth_header":["X-Key","tok"],"delivery_timeout_secs":2,"max_inflight_deliveries":64}"#,
    );
    assert!(p.older);
    assert_eq!((p.timeout_secs, p.max_inflight), (Some(2), Some(64)));
    let h = p.header.expect("the pair");
    assert_eq!(h.name, "X-Key");
    assert!(matches!(h.value, Value::Literal(ref s) if s == "tok"));
}

#[test]
fn a_refusal_names_the_field_and_never_the_value() {
    for bad in [
        r#"{"url":"https://h.example","unknown":"sekrit-value"}"#,
        r#"{"url":"https://h.example","auth_header":"sekrit-value"}"#,
        r#"{"auth_header":{"name":"a","value":"sekrit-value"}}"#,
    ] {
        let words = match config::parse(bad.as_bytes()) {
            Err(e) => e,
            Ok(_) => panic!("{bad} must be refused"),
        };
        assert!(!words.contains("sekrit-value"), "{words}");
        assert!(words.contains("`url`"));
    }
}

#[test]
fn canonical_keeps_url_and_header_and_drops_the_rest() {
    let p = parsed(
        r#"{"url":"https://h.example","auth_header":["X-Key",{"$secret":3}],"max_inflight_deliveries":4}"#,
    );
    let bag = config::canonical(&p.url, p.header.as_ref());
    assert_eq!(
        String::from_utf8(bag).expect("utf8"),
        r#"{"url":"https://h.example","auth_header":{"name":"X-Key","value":{"$secret":3}}}"#
    );
    assert_eq!(
        config::canonical("https://h.example", None),
        br#"{"url":"https://h.example"}"#
    );
}

fn header(name: &str, value: Value) -> Header {
    Header {
        name: name.to_owned(),
        value,
    }
}

#[test]
fn headers_that_cannot_be_sent_are_named() {
    let lit = |s: &str| Value::Literal(s.to_owned());
    for framing in [
        "Content-Length",
        "HOST",
        "transfer-encoding",
        "Proxy-Connection",
    ] {
        assert_eq!(
            config::unbuildable(&header(framing, lit("v")), None),
            Some(Unbuildable::Framing)
        );
    }
    for name in ["", "Bad Name", "Authorization: Bearer x", "na\tme"] {
        assert_eq!(
            config::unbuildable(&header(name, lit("v")), None),
            Some(Unbuildable::NotHttp),
            "{name:?}"
        );
    }
    assert_eq!(
        config::unbuildable(&header("X-Key", lit("a\nb")), None),
        Some(Unbuildable::NotHttp)
    );
    assert_eq!(
        config::unbuildable(&header("X-Key", lit("a\tb c")), None),
        None
    );
    // A handle's bytes are judged only once known.
    let handle = Value::Secret(config::Handle { n: 1 });
    assert_eq!(
        config::unbuildable(&header("X-Key", handle.clone()), None),
        None
    );
    assert_eq!(
        config::unbuildable(&header("X-Key", handle), Some(b"a\x7fb")),
        Some(Unbuildable::NotHttp)
    );
}

#[test]
fn a_userinfo_becomes_basic_and_leaves_the_url() {
    let t = target::parse("https://user:p%40ss@hooks.example:8443/a/b?q=1").expect("target");
    assert_eq!(t.url, "https://hooks.example:8443/a/b?q=1");
    // base64("user:p@ss")
    assert_eq!(
        t.basic.as_deref().map(String::as_str),
        Some("Basic dXNlcjpwQHNz")
    );
    assert_eq!(t.log, "https://***@hooks.example:8443/***?***");
    assert!(target::parse("https://hooks.example/")
        .expect("t")
        .basic
        .is_none());
    // An empty username with a password still sends `:password`.
    let t = target::parse("https://:pw@h.example/").expect("target");
    assert_eq!(t.basic.as_deref().map(String::as_str), Some("Basic OnB3"));
}

#[test]
fn basic_credentials_keep_webhook_utf8_and_percent_decoding_rules() {
    use base64::Engine as _;
    for (url, expected) in [
        ("https://%FF:pw@h.example/", None),
        ("https://user:%FF@h.example/", Some(&b"user:"[..])),
        (
            "https://u%3Aser:p%3Ass@h.example/",
            Some(&b"u:ser:p:ss"[..]),
        ),
        ("https://u+ser:p%25ss@h.example/", Some(&b"u+ser:p%ss"[..])),
        (
            "https://%C3%A9:%E2%82%AC@h.example/",
            Some("é:€".as_bytes()),
        ),
        ("https://user@h.example/", Some(&b"user:"[..])),
    ] {
        let target = target::parse(url).expect("target");
        assert_eq!(target.url, "https://h.example/");
        let value: Option<SecureVec> = target.basic;
        let decoded = value.as_ref().map(|value| {
            let encoded = value.strip_prefix(b"Basic ").expect("Basic prefix");
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .expect("standard base64")
        });
        assert_eq!(decoded.as_deref(), expected);
    }
}

#[test]
fn basic_credentials_keep_webhook_utf8_and_percent_decoding_rules() {
    use base64::Engine as _;
    for (url, expected) in [
        ("https://%FF:pw@h.example/", None),
        ("https://user:%FF@h.example/", Some(&b"user:"[..])),
        (
            "https://u%3Aser:p%3Ass@h.example/",
            Some(&b"u:ser:p:ss"[..]),
        ),
        ("https://u+ser:p%25ss@h.example/", Some(&b"u+ser:p%ss"[..])),
        (
            "https://%C3%A9:%E2%82%AC@h.example/",
            Some("é:€".as_bytes()),
        ),
        ("https://user@h.example/", Some(&b"user:"[..])),
    ] {
        let target = target::parse(url).expect("target");
        assert_eq!(target.url, "https://h.example/");
        let value: Option<SecureVec> = target.basic;
        let decoded = value.as_ref().map(|value| {
            let encoded = value.strip_prefix(b"Basic ").expect("Basic prefix");
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .expect("standard base64")
        });
        assert_eq!(decoded.as_deref(), expected);
    }
}

#[test]
fn an_ambiguous_or_foreign_url_is_refused_without_its_text() {
    assert_eq!(
        target::parse("https://tok/en@siem.example/x").err(),
        Some(Refusal::Ambiguous)
    );
    assert_eq!(
        target::parse("https:svc:pa/ss@siem/x").err(),
        Some(Refusal::Ambiguous)
    );
    assert_eq!(target::parse("not a url").err(), Some(Refusal::NotUrl));
    assert_eq!(
        target::parse("ftp://h.example/").err(),
        Some(Refusal::NotUrl)
    );
    assert!(!Refusal::Ambiguous.words().contains("siem"));
}

#[test]
fn log_names_hide_the_path_query_and_userinfo() {
    assert_eq!(target::masked("https://h.example/"), "https://h.example");
    assert_eq!(
        target::masked("https://h.example/secret/token"),
        "https://h.example/***"
    );
    assert_eq!(
        target::masked("http://u@h.example:81?k=v#f"),
        "http://***@h.example:81?***"
    );
    assert_eq!(target::masked("https:svc:pa/ss@x"), "https:***");
    assert_eq!(target::masked("jdbc:secret"), "***");
}

#[test]
fn lines_skip_blanks_and_keep_order() {
    let all: Vec<&[u8]> = post::lines(b"a\n\nbb\nccc").collect();
    assert_eq!(all, [&b"a"[..], b"bb", b"ccc"]);
    assert_eq!(post::lines(b"").count(), 0);
    assert_eq!(post::lines(b"\n\n").count(), 0);
}

#[test]
fn the_idempotency_key_is_delivery_and_line() {
    assert_eq!(post::idempotency_key(41, 0), "41-0");
    assert_eq!(post::idempotency_key(u64::MAX, 7), "18446744073709551615-7");
}

#[test]
fn the_verdict_table() {
    let none: [(String, Vec<u8>); 0] = [];
    assert_eq!(post::verdict(200, &none), Verdict::Sent);
    assert_eq!(post::verdict(204, &none), Verdict::Sent);
    for dropped in [301, 400, 401, 403, 404, 410, 413, 422] {
        assert_eq!(post::verdict(dropped, &none), Verdict::Dropped(dropped));
    }
    for stops in [408, 425, 429, 500, 502, 503, 504] {
        assert_eq!(
            post::verdict(stops, &none),
            Verdict::Retry {
                status: stops,
                retry_after_s: None
            }
        );
    }
    let after = [("Retry-After".to_owned(), b"30".to_vec())];
    assert_eq!(
        post::verdict(429, &after),
        Verdict::Retry {
            status: 429,
            retry_after_s: Some(30)
        }
    );
    let date = [(
        "retry-after".to_owned(),
        b"Wed, 21 Oct 2026 07:28:00 GMT".to_vec(),
    )];
    assert_eq!(
        post::verdict(503, &date),
        Verdict::Retry {
            status: 503,
            retry_after_s: None
        }
    );
}

#[test]
fn a_stopped_batch_answers_its_prefix_or_its_fail() {
    use busbar_plugin_abi::fail::{fact, failed};
    let stop = || post::upstream_fail("https://h.example", 429, Some(30));
    // Nothing taken: the stop's Fail, with the receiver's facts and the declared number.
    let Err(fail) = post::answer(0, Some(stop())) else {
        panic!("a stop before the first line is the stop's Fail");
    };
    assert_eq!(
        (fail.code(), fail.error()),
        (failed::F_UPSTREAM, post::NON_2XX)
    );
    let facts: Vec<(u32, u64)> = fail.facts().collect();
    assert_eq!(
        facts,
        [
            (fact::FACT_RETRY_AFTER_S, 30),
            (fact::FACT_BACKEND_STATUS, 429)
        ]
    );
    // A prefix taken: ACK{n}, the stop is core's to meet on the resend.
    assert!(post::answer(3, Some(stop())).is_ok());
    assert!(post::answer(0, None).is_ok());
}

#[test]
fn every_step_failure_carries_a_declared_number_or_none() {
    use busbar_plugin_abi::need::need::NeedErr;
    for e in [
        NeedErr::Denied,
        NeedErr::Unavailable,
        NeedErr::Timeout,
        NeedErr::Absent,
        NeedErr::Taken,
        NeedErr::Limit,
        NeedErr::Tls,
        NeedErr::Closed,
        NeedErr::Skipped,
        NeedErr::Invalid,
    ] {
        let fail = post::step_fail("https://h.example", e);
        assert!(
            fail.error() == 0 || post::ERRORS.contains(&fail.error()),
            "{e:?}"
        );
        assert!(!fail.text().contains("sekrit"));
    }
}

#[test]
fn the_declared_numbers_ascend() {
    assert!(post::ERRORS.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn limits_map_the_1x_keys_into_core_words() {
    let l = |bag| migrate::limits(&parsed(bag));
    assert_eq!(
        l(r#"{"url":"https://h","delivery_timeout_secs":2,"max_inflight_deliveries":64}"#),
        Ok(Some(r#"{"timeout_ms":2000,"max_inflight":64}"#.to_owned()))
    );
    assert_eq!(
        l(r#"{"url":"https://h","max_inflight_deliveries":0}"#),
        Ok(Some(r#"{"max_inflight":1}"#.to_owned()))
    );
    assert_eq!(
        l(r#"{"url":"https://h","delivery_timeout_secs":600}"#),
        Ok(Some(r#"{"timeout_ms":600000}"#.to_owned()))
    );
    assert_eq!(l(r#"{"url":"https://h"}"#), Ok(None));
    assert!(l(r#"{"url":"https://h","delivery_timeout_secs":0}"#).is_err());
    assert!(l(r#"{"url":"https://h","delivery_timeout_secs":601}"#).is_err());
    assert!(l(r#"{"url":"https://h","delivery_timeout_secs":946080000}"#).is_err());
    assert!(l(r#"{"url":"https://h","max_inflight_deliveries":65536}"#).is_err());
}
