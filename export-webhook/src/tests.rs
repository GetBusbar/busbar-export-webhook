// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The sink's own logic, judged without a host: the settings grammar and its refusals, the target, the lines, the
//! verdict table and the answer. What needs a host (describe, `open`, `check`, `deliver` over FETCH, the migrate
//! answer) runs through the SDK's safe test host in `tests/`.

use crate::config::{self, Header, Value};
use crate::migrate;
use crate::post::{self, Verdict};
use crate::target;
use busbar_plugin_abi::fail::Fail;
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
        std::str::from_utf8(&bag).expect("utf8"),
        r#"{"url":"https://h.example","auth_header":{"name":"X-Key","value":{"$secret":3}}}"#
    );
    assert_eq!(
        config::canonical("https://h.example", None).as_slice(),
        &br#"{"url":"https://h.example"}"#[..]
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
            config::unbuildable(&header(framing, lit("v")), None, false),
            Some(config::FRAMING_NAME)
        );
    }
    for name in ["", "Bad Name", "Authorization: Bearer x", "na\tme"] {
        assert_eq!(
            config::unbuildable(&header(name, lit("v")), None, false),
            Some(config::NOT_HTTP),
            "{name:?}"
        );
    }
    assert_eq!(
        config::unbuildable(&header("X-Key", lit("a\nb")), None, false),
        Some(config::NOT_HTTP)
    );
    assert_eq!(
        config::unbuildable(&header("X-Key", lit("a\tb c")), None, false),
        None
    );
    // A handle's bytes are judged only once known.
    let handle = || header("X-Key", Value::Secret(config::Handle { n: 1 }));
    assert_eq!(config::unbuildable(&handle(), None, false), None);
    assert_eq!(
        config::unbuildable(&handle(), Some(b"a\x7fb"), false),
        Some(config::NOT_HTTP)
    );
}

#[test]
fn a_userinfo_becomes_basic_and_leaves_the_url() {
    let t = target::parse("https://user:p%40ss@hooks.example:8443/a/b?q=1").expect("target");
    assert_eq!(t.url, "https://hooks.example:8443/a/b?q=1");
    // base64("user:p@ss")
    assert_eq!(t.basic.as_deref(), Some(&b"Basic dXNlcjpwQHNz"[..]));
    assert_eq!(t.log, "https://***@hooks.example:8443/***?***");
    assert!(target::parse("https://hooks.example/")
        .expect("t")
        .basic
        .is_none());
    // An empty username with a password still sends `:password`.
    let t = target::parse("https://:pw@h.example/").expect("target");
    assert_eq!(t.basic.as_deref(), Some(&b"Basic OnB3"[..]));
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
        Some(target::AMBIGUOUS)
    );
    assert_eq!(
        target::parse("https:svc:pa/ss@siem/x").err(),
        Some(target::AMBIGUOUS)
    );
    assert_eq!(target::parse("not a url").err(), Some(target::NOT_URL));
    assert_eq!(
        target::parse("ftp://h.example/").err(),
        Some(target::NOT_URL)
    );
    assert!(!target::AMBIGUOUS.contains("siem"));
}

#[test]
fn log_names_hide_the_path_query_and_userinfo() {
    let log = |url| target::parse(url).expect("target").log;
    assert_eq!(log("https://h.example/"), "https://h.example");
    assert_eq!(
        log("https://h.example/secret/token"),
        "https://h.example/***"
    );
    assert_eq!(
        log("http://u@h.example:81?k=v#f"),
        "http://***@h.example:81?***"
    );
}

/// A delivered batch as the host writes it: one generic `TEXT` record per line, the body exactly the line.
fn records(lines: &[&[u8]]) -> Vec<u8> {
    let mut batch = Vec::new();
    for line in lines {
        batch.extend_from_slice(&1u16.to_le_bytes());
        batch.extend_from_slice(&[0, 0]);
        batch.extend_from_slice(&(line.len() as u32).to_le_bytes());
        batch.extend_from_slice(line);
        batch.resize(batch.len().next_multiple_of(8), 0);
    }
    batch
}

/// Every record's body, read in place.
fn read_lines(batch: &[u8]) -> Result<Vec<&[u8]>, Fail> {
    let (mut at, mut all) = (0, Vec::new());
    while let Some((body, next)) = post::line_at(batch, at)? {
        all.push(body);
        at = next;
    }
    Ok(all)
}

/// The `Idempotency-Key` of line `i`, as `deliver` builds it: the delivery's stem, then the index.
fn key(prefix: &[u8; 16], delivery: u64, i: u32) -> String {
    let mut key = post::DeliveryKey::new(&post::hex_prefix(prefix), delivery);
    std::str::from_utf8(key.line(i)).unwrap().to_owned()
}

#[test]
fn records_keep_order_and_an_empty_batch_has_none() {
    let batch = records(&[b"a", b"", b"bb", b"ccc"]);
    let all = read_lines(&batch).expect("records");
    assert_eq!(all, [&b"a"[..], b"", b"bb", b"ccc"]);
    assert!(read_lines(b"").expect("empty").is_empty());
}

/// A newline byte in a value does not end the line: the record is the line.
#[test]
fn a_newline_inside_a_record_is_not_a_line_break() {
    let lines: [&[u8]; 2] = [b"{\"m\":\"a\nb\"}", b"\n\n"];
    assert_eq!(read_lines(&records(&lines)).expect("records"), lines);
}

#[test]
fn a_record_that_is_not_text_or_does_not_frame_is_refused_whole() {
    use busbar_plugin_abi::fail::refused;
    let refusal = |batch: &[u8]| {
        let fail = post::check(batch, 2).expect_err("refused");
        assert_eq!(fail.code(), refused::R_INVALID);
        fail.text().to_owned()
    };
    let mut other = records(&[b"x"]);
    other[0] = 2; // generic FAIL, not TEXT
    assert!(refusal(&other).ends_with("found record tag 0x0002"));
    let mut batch = records(&[b"one", b"two"]);
    batch.truncate(batch.len() - 1);
    assert!(refusal(&batch).ends_with("its records do not frame"));
    assert!(post::check(&records(&[b"one", b"two"]), 2).is_ok());
}

/// export 4.0: `deliver` states its line count, and a batch that holds another number is refused whole.
#[test]
fn a_batch_that_disagrees_with_its_stated_line_count_is_refused_whole() {
    use busbar_plugin_abi::fail::refused;
    let batch = records(&[b"one", b"two"]);
    for stated in [0, 1, 3, u32::MAX] {
        let fail = post::check(&batch, stated).expect_err("refused");
        assert_eq!(fail.code(), refused::R_INVALID, "{stated}");
        assert_eq!(
            fail.text(),
            format!("core stated {stated} lines for a delivered batch that holds 2")
        );
    }
    assert!(post::check(&[], 0).is_ok());
    assert!(post::check(&[], 1).is_err());
}

/// PIN: the lines of a batch of three records with no newline in a value, and the `Idempotency-Key` each line is
/// posted under.
const PINNED_LINES: [&[u8]; 3] = [br#"{"a":1}"#, br#"{"b":"two"}"#, br#"{"c":[3]}"#];

#[test]
fn pinned_lines_and_keys_of_a_clean_batch() {
    let batch = records(&PINNED_LINES);
    let prefix = post::prefix_for(Some(DEPLOYMENT_A), mac, URL_1).expect("a stamped deployment");
    let posted: Vec<(String, &[u8])> = read_lines(&batch)
        .expect("records")
        .into_iter()
        .enumerate()
        .map(|(i, line)| (key(&prefix, 0x29, i as u32), line))
        .collect();
    let want: Vec<(String, &[u8])> = PINNED_LINES
        .iter()
        .enumerate()
        .map(|(i, line)| (format!("{}-0000000000000029-{i}", hex(&prefix)), *line))
        .collect();
    assert_eq!(posted, want);
}

/// A stand-in keyed MAC for unit tests (the host's HMAC-SHA256 serves `deliver`): every output byte
/// depends on every key and data byte, so distinct inputs give distinct prefixes here.
fn mac(key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut state = [0x9e37_79b9_7f4a_7c15u64; 4];
    for (n, byte) in key.iter().chain([0xffu8].iter()).chain(data).enumerate() {
        let lane = n % 4;
        state[lane] = (state[lane] ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        state[(lane + 1) % 4] ^= state[lane].rotate_left(29);
    }
    Some(state.iter().flat_map(|s| s.to_be_bytes()).collect())
}

const DEPLOYMENT_A: [u8; 16] = *b"deployment-id-aa";
const DEPLOYMENT_B: [u8; 16] = *b"deployment-id-bb";
const URL_1: &str = "https://siem.example/ingest";
const URL_2: &str = "https://backup.example/ingest";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// DES-347 r3 §2 with PM amendment B (2026-11-17): `Idempotency-Key` is
/// `hex(trunc16(HMAC-SHA256(deployment_id, "busbar.export.idempotency.v1" 0x00 url)))-hex(delivery)-line`.
#[test]
fn the_idempotency_key_is_the_scoped_prefix_delivery_and_line() {
    let prefix = post::prefix_for(Some(DEPLOYMENT_A), mac, URL_1).expect("a stamped deployment");
    let mut scope = b"busbar.export.idempotency.v1\0".to_vec();
    scope.extend_from_slice(URL_1.as_bytes());
    let expected = mac(&DEPLOYMENT_A, &scope).unwrap();
    assert_eq!(
        prefix[..],
        expected[..16],
        "the prefix is the MAC's first 16 bytes"
    );
    assert_eq!(
        key(&prefix, 0x29, 0),
        format!("{}-0000000000000029-0", hex(&prefix))
    );
    let mut delivery = post::DeliveryKey::new(&post::hex_prefix(&prefix), u64::MAX);
    for index in [0, 9, 10, 99, 100, u32::MAX, 7] {
        assert_eq!(
            delivery.line(index),
            format!("{}-ffffffffffffffff-{index}", hex(&prefix)).as_bytes()
        );
    }
}

/// The same forced delivery id under two deployments, or two destinations, gives distinct keys.
#[test]
fn keys_are_scoped_by_deployment_and_destination() {
    let scoped = |deployment, url| {
        let prefix = post::prefix_for(Some(deployment), mac, url).unwrap();
        key(&prefix, 41, 0)
    };
    let a1 = scoped(DEPLOYMENT_A, URL_1);
    assert_ne!(a1, scoped(DEPLOYMENT_B, URL_1), "two deployments");
    assert_ne!(a1, scoped(DEPLOYMENT_A, URL_2), "two destinations");
    assert_eq!(a1, scoped(DEPLOYMENT_A, URL_1), "stable for one instance");
}

/// The key never reveals the deployment id, as bytes or as hex.
#[test]
fn the_key_does_not_carry_the_deployment_id() {
    let prefix = post::prefix_for(Some(DEPLOYMENT_A), mac, URL_1).unwrap();
    let key = key(&prefix, 41, 0);
    assert!(!key.contains(&hex(&DEPLOYMENT_A)));
    assert!(!key.as_bytes().windows(16).any(|w| w == DEPLOYMENT_A));
    assert!(!key.contains(std::str::from_utf8(&DEPLOYMENT_A).unwrap()));
}

/// §2.1: while the deployment id is unreadable, `deliver` answers F_BUSY with Retry-After 1 s and
/// sends nothing; it never falls back to the bare delivery.
#[test]
fn an_unstamped_deployment_answers_busy_and_sends_nothing() {
    use busbar_plugin_abi::fail::{fact, failed};
    let Err(fail) = post::prefix_for(None, |_, _| panic!("no MAC without an id"), URL_1) else {
        panic!("no prefix without a deployment id");
    };
    assert_eq!(fail.code(), failed::F_BUSY);
    assert_eq!(
        fail.facts().collect::<Vec<_>>(),
        [(fact::FACT_RETRY_AFTER_S, 1)]
    );
    assert!(!fail.text().contains("deployment-id"));
}

/// A failing host MAC refuses the delivery; it never sends an unscoped key.
#[test]
fn a_failed_mac_never_sends_an_unscoped_key() {
    assert!(post::prefix_for(Some(DEPLOYMENT_A), |_, _| None, URL_1).is_err());
}

#[test]
fn the_verdict_table() {
    let none: [(String, SecureVec); 0] = [];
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
    let after = [("Retry-After".to_owned(), SecureVec::from(&b"30"[..]))];
    assert_eq!(
        post::verdict(429, &after),
        Verdict::Retry {
            status: 429,
            retry_after_s: Some(30)
        }
    );
    let date = [(
        "retry-after".to_owned(),
        SecureVec::from(&b"Wed, 21 Oct 2026 07:28:00 GMT"[..]),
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
    // Nothing taken: the stop's Fail, with the receiver's facts and no dropped-line diagnostic.
    let Err(fail) = post::answer(0, Some(stop())) else {
        panic!("a stop before the first line is the stop's Fail");
    };
    assert_eq!((fail.code(), fail.error()), (failed::F_UPSTREAM, 0));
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

#[test]
fn current_and_legacy_headers_enforce_the_declared_handle_range() {
    for value in [0, 65_536] {
        for header in [
            format!(r#"{{"name":"X-Key","value":{{"$secret":{value}}}}}"#),
            format!(r#"["X-Key",{{"$secret":{value}}}]"#),
        ] {
            let bag = format!(r#"{{"url":"https://h","auth_header":{header}}}"#);
            assert!(config::parse(bag.as_bytes()).is_err());
        }
    }
    assert!(
        config::parse(br#"{"url":"https://h","auth_header":["X-Key",{"$secret":65535}]}"#).is_ok()
    );
}

#[test]
fn fragments_do_not_change_the_http_target_or_the_key_scope() {
    let first = target::parse("https://h.example/logs?key=1").expect("target");
    let second = target::parse("https://h.example/logs?key=1#section").expect("target");
    assert_eq!(first.url, second.url);
}

#[test]
fn retry_after_accepts_only_decimal_seconds_with_http_whitespace() {
    for (value, seconds) in [
        (" 123\t", Some(123)),
        ("+3", None),
        ("\u{a0}8", None),
        ("", None),
    ] {
        let headers = [("retry-after".to_owned(), SecureVec::from(value.as_bytes()))];
        assert_eq!(
            post::verdict(503, &headers),
            Verdict::Retry {
                status: 503,
                retry_after_s: seconds
            }
        );
    }
}

#[test]
fn generated_http_fields_appear_only_once() {
    for name in ["CONTENT-TYPE", "Idempotency-Key"] {
        let hd = header(name, Value::Literal("value".into()));
        assert!(config::unbuildable(&hd, None, false).is_some());
    }
    let auth = header("Authorization", Value::Literal("value".into()));
    assert!(config::unbuildable(&auth, None, true).is_some());
    assert!(config::unbuildable(&auth, None, false).is_none());
}
