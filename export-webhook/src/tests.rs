// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::config::{self, Header, Value};
use crate::migrate;
use crate::post::{self, Verdict};
use crate::target;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::export::Lines;

fn parsed(bag: &str) -> config::Parsed {
    config::parse(bag.as_bytes()).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_current_bag_is_not_older() {
    let p = parsed(
        r#"{"url":"https://h.example/x","auth_header":{"name":"Authorization","value":{"$secret":1}}}"#,
    );
    assert!(!p.rewrite);
    assert!(!p.omit_unbuildable_header);
    assert_eq!(p.url.as_str(), "https://h.example/x");
    assert!(matches!(p.header, Some(Header { value: Value::Secret(h), .. }) if h.n.get() == 1));
}

#[test]
fn both_header_shapes_enforce_the_secret_handle_range() {
    for (n, valid) in [(0, false), (1, true), (65535, true), (65536, false)] {
        let handle = format!(r#"{{"$secret":{n}}}"#);
        for header in [
            format!(r#"{{"name":"X-Key","value":{handle}}}"#),
            format!(r#"["X-Key",{handle}]"#),
        ] {
            let bag = format!(r#"{{"url":"https://h.example","auth_header":{header}}}"#);
            assert_eq!(config::parse(bag.as_bytes()).is_ok(), valid, "{header}");
        }
    }
}

#[test]
fn a_1x_bag_is_older_and_its_pair_reads_as_the_object() {
    let p = parsed(
        r#"{"url":"https://h.example","auth_header":["X-Key","tok"],"delivery_timeout_secs":2,"max_inflight_deliveries":64}"#,
    );
    assert!(p.rewrite);
    assert!(p.omit_unbuildable_header);
    assert_eq!((p.timeout_secs, p.max_inflight), (Some(2), Some(64)));
    let h = p.header.expect("the pair");
    assert_eq!(h.name, "X-Key");
    assert!(matches!(h.value, Value::Literal(ref s) if s.as_str() == "tok"));
}

#[test]
fn a_refusal_names_the_field_and_never_the_value() {
    for (bad, expected_fragment) in [
        (
            r#"{"url":"https://h.example","unknown":"sekrit-value"}"#,
            "unexpected key",
        ),
        (
            r#"{"url":"https://h.example","auth_header":"sekrit-value"}"#,
            "`auth_header`",
        ),
        (
            r#"{"auth_header":{"name":"a","value":"sekrit-value"}}"#,
            "missing required `url`",
        ),
        (
            r#"{"url":123,"auth_header":{"name":"a","value":"sekrit-value"}}"#,
            "`url` must be a string",
        ),
        (
            r#"{"url":"https://h.example","auth_header":{"name":"a","value":{"$secret":0}}}"#,
            r#"`{"$secret": n}`"#,
        ),
        (
            r#"{"url":"https://h.example","delivery_timeout_secs":"sekrit-value"}"#,
            "`delivery_timeout_secs`",
        ),
        (
            r#"{"url":"https://h.example","max_inflight_deliveries":-1}"#,
            "`max_inflight_deliveries`",
        ),
        (
            r#"{"url":"https://h.example","url":"https://sekrit-value.example"}"#,
            "duplicate key",
        ),
        (
            r#"{"url":"https://h.example","auth_header":null,"auth_header":["a","sekrit-value"]}"#,
            "duplicate key",
        ),
        (
            r#"{"url":"https://h.example","max_inflight_deliveries":1,"max_inflight_deliveries":2}"#,
            "duplicate key",
        ),
        (
            r#"{"url":"https://h.example","delivery_timeout_secs":1,"delivery_timeout_secs":2}"#,
            "duplicate key",
        ),
    ] {
        let words = match config::parse(bad.as_bytes()) {
            Err(e) => e,
            Ok(_) => panic!("{bad} must be refused"),
        };
        assert!(!words.contains("sekrit-value"), "{words}");
        assert!(words.contains(expected_fragment), "{words}");
    }
}

#[test]
fn explicit_null_auth_header_is_omitted_without_rewrite() {
    let p = parsed(r#"{"url":"https://h.example","auth_header":null}"#);
    assert!(p.header.is_none());
    assert!(!p.rewrite);
    assert!(!p.omit_unbuildable_header);
    assert_eq!(p.url.as_str(), "https://h.example");
    assert_eq!(
        config::canonical(p.url.as_str(), p.header.as_ref())
            .expect("canonical JSON")
            .as_slice(),
        &br#"{"url":"https://h.example"}"#[..]
    );
}

#[test]
fn wrong_length_header_pairs_are_refused_without_echoing_values() {
    for bad in [
        r#"{"url":"https://h.example","auth_header":[]}"#,
        r#"{"url":"https://h.example","auth_header":["X-Key"]}"#,
        r#"{"url":"https://h.example","auth_header":["X-Key","tok","sekrit-extra"]}"#,
    ] {
        let words = match config::parse(bad.as_bytes()) {
            Err(e) => e,
            Ok(_) => panic!("{bad} must be refused"),
        };
        assert!(!words.contains("sekrit-extra"), "{words}");
        assert!(words.contains("`auth_header`"), "{words}");
    }
}

#[test]
fn canonical_keeps_url_and_header_and_drops_the_rest() {
    let p = parsed(
        r#"{"url":"https://h.example","auth_header":["X-Key",{"$secret":3}],"max_inflight_deliveries":4}"#,
    );
    let bag = config::canonical(p.url.as_str(), p.header.as_ref()).expect("canonical JSON");
    assert_eq!(
        std::str::from_utf8(&bag).expect("utf8"),
        r#"{"url":"https://h.example","auth_header":{"name":"X-Key","value":{"$secret":3}}}"#
    );
    assert_eq!(
        config::canonical("https://h.example", None)
            .expect("canonical JSON")
            .as_slice(),
        &br#"{"url":"https://h.example"}"#[..]
    );
}

#[test]
fn canonical_preserves_original_url_and_decoded_literal_text() {
    let p = parsed(
        r#"{"url":"HTTPS://h.example/path#notes","auth_header":{"name":"X-Key","value":"caf\u00e9 \"ok\""},"max_inflight_deliveries":null,"delivery_timeout_secs":null}"#,
    );
    assert!(p.rewrite, "an object literal denotes unstamped settings");
    assert!(p.omit_unbuildable_header);
    let bag = config::canonical(p.url.as_str(), p.header.as_ref()).expect("canonical JSON");
    let again = config::parse(&bag).expect("canonical settings");
    assert_eq!(again.url.as_str(), "HTTPS://h.example/path#notes");
    assert!(
        matches!(again.header, Some(Header { value: Value::Literal(text), .. }) if text.as_str() == "café \"ok\"")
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
    let lit = |s: &str| Value::Literal(s.into());
    for framing in [
        "Content-Length",
        "HOST",
        "transfer-encoding",
        "Connection",
        "TE",
        "upgrade",
        "Trailer",
        "keep-alive",
        "Proxy-Connection",
    ] {
        assert_eq!(
            config::unbuildable(&header(framing, lit("v"))),
            Some(config::FRAMING_NAME)
        );
    }
    for name in ["", "Bad Name", "Authorization: Bearer x", "na\tme"] {
        assert_eq!(
            config::unbuildable(&header(name, lit("v"))),
            Some(config::NOT_HTTP),
            "{name:?}"
        );
    }
    let max_name = "a".repeat(usize::from(u16::MAX));
    assert_eq!(config::unbuildable(&header(&max_name, lit("v"))), None);
    let over_max_name = "a".repeat(usize::from(u16::MAX) + 1);
    assert_eq!(
        config::unbuildable(&header(&over_max_name, lit("v"))),
        Some(config::NOT_HTTP)
    );
    assert_eq!(
        config::unbuildable(&header("X-Key", lit("a\nb"))),
        Some(config::NOT_HTTP)
    );
    assert_eq!(config::unbuildable(&header("X-Key", lit("a\tb c"))), None);
    // Handles are validated only after secret resolution.
    let handle = || {
        header(
            "X-Key",
            Value::Secret(config::Handle {
                n: std::num::NonZeroU16::MIN,
            }),
        )
    };
    assert_eq!(config::unbuildable(&handle()), None);
    assert!(config::value_builds(b"hello\tworld"));
    assert!(!config::value_builds(b"a\x7fb"));
}

#[test]
fn reserved_header_names_are_case_insensitive_and_conditional_on_basic() {
    for core_reserved in [
        "busbar-sealed-fields",
        "Busbar-Sealed-Fields",
        "BUSBAR-SEALED-QUERY",
    ] {
        for basic in [false, true] {
            let why = config::reserved_name(core_reserved, basic)
                .expect("core metadata name must be refused");
            assert!(why.contains("reserved"), "{core_reserved}: {why}");
        }
    }
    for always_conflicting in ["content-type", "Content-Type", "IDEMPOTENCY-KEY"] {
        for basic in [false, true] {
            let why = config::reserved_name(always_conflicting, basic)
                .expect("generated header name must be refused");
            assert!(why.contains("conflicts"), "{always_conflicting}: {why}");
        }
    }
    for auth in ["authorization", "Authorization", "AUTHORIZATION"] {
        assert_eq!(config::reserved_name(auth, false), None);
        let why = config::reserved_name(auth, true)
            .expect("authorization conflicts when URL supplies Basic");
        assert!(why.contains("conflicts"), "{auth}: {why}");
    }
    for allowed in ["X-Key", "X-Api-Key"] {
        assert_eq!(config::reserved_name(allowed, false), None);
        assert_eq!(config::reserved_name(allowed, true), None);
    }
}

#[test]
fn a_userinfo_becomes_basic_and_leaves_the_url() {
    let t = target::parse("HTTPS://user:p%40ss@hooks.example:8443/a/b?q=1#readme").expect("target");
    assert_eq!(t.url.as_str(), "https://hooks.example:8443/a/b?q=1");
    assert_eq!(t.basic.as_deref(), Some(&b"Basic dXNlcjpwQHNz"[..]));
    assert_eq!(t.log, "https://***@hooks.example:8443/***?***");
    assert!(target::parse("https://hooks.example/")
        .expect("t")
        .basic
        .is_none());
    let t = target::parse("https://:pw@h.example/").expect("target");
    assert_eq!(t.basic.as_deref(), Some(&b"Basic OnB3"[..]));
}

#[test]
fn a_fragment_leaves_the_normalized_path_and_query_intact() {
    let destination = "https://hooks.example/path?q=1";
    for url in [destination, "HTTPS://hooks.example:443/path?q=1#notes"] {
        let target = target::parse(url).expect("target");
        assert_eq!(target.url.as_str(), destination);
        assert_eq!(target.log, "https://hooks.example/***?***");
        assert!(target.basic.is_none());
    }
}

#[test]
fn basic_credentials_are_sent_as_decoded_or_refused() {
    use base64::Engine as _;
    for url in [
        "https://%FF:pw@h.example/",
        "https://user:%FF@h.example/",
        "https://u%3Aser:p%3Ass@h.example/",
        "https://us%00er:pw@h.example/",
        "https://user:p%0Ass@h.example/",
        "https://user:p%7Fss@h.example/",
        "https://us\ter:pw@h.example/",
        "https://us\ner:pw@h.example/",
        "https://user:p\rw@h.example/",
        "https://@h.example/",
        "https://:@h.example/",
    ] {
        assert_eq!(target::parse(url).err(), Some(target::CREDENTIAL), "{url}");
    }
    assert!(!target::CREDENTIAL.contains("h.example"));
    for url in [
        " https://user:pw@h.example",
        "https://user:pw@h.example\n",
        "\t https://user:pw@h.example/\r\n",
    ] {
        let target = target::parse(url).expect("target");
        assert_eq!(target.url.as_str(), "https://h.example/", "{url:?}");
        assert_eq!(
            target.basic.as_deref(),
            Some(&b"Basic dXNlcjpwdw=="[..]),
            "{url:?}"
        );
    }
    for (url, expected) in [
        ("https://u+ser:p%25ss@h.example/", &b"u+ser:p%ss"[..]),
        ("https://%C3%A9:%E2%82%AC@h.example/", "é:€".as_bytes()),
        ("https://user@h.example/", &b"user:"[..]),
        ("https://user:p%3Ass@h.example/", &b"user:p:ss"[..]),
    ] {
        let target = target::parse(url).expect("target");
        assert_eq!(target.url.as_str(), "https://h.example/");
        let value: SecureVec = target.basic.expect("basic");
        let encoded = value.strip_prefix(b"Basic ").expect("Basic prefix");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("standard base64");
        assert_eq!(decoded, expected);
    }
}

#[test]
fn cutting_the_userinfo_never_promotes_the_path_to_a_host() {
    for url in [
        "https://user:pw@/h.example",
        "https://user:pw@\\h.example",
        "https://user:pw@?h.example",
        "https://user:pw@#h.example",
        "https://user:pw@",
    ] {
        assert_eq!(target::parse(url).err(), Some(target::NOT_URL), "{url}");
    }
}

/// `Url` sizes its unwiped buffer by its input, so a URL that outgrew the input would leave a copy in freed memory.
#[test]
fn a_normalized_url_fits_the_buffer_the_parser_allocates() {
    for (before, after) in [
        ("https://", "h.example?token=x"),
        ("https://1", ""),
        (
            "https://ü/",
            "\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"\"",
        ),
        ("https://h.example/?", "éééééééééééééééééééééééééééé"),
    ] {
        let input = target::parser_input(before, after);
        let text = std::str::from_utf8(&input).expect("utf8");
        assert_eq!(text.trim_end(), format!("{before}{after}"));
        let normalized = url::Url::parse(text).expect("a url");
        assert!(normalized.as_str().len() <= input.len(), "{normalized}");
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
fn a_literal_at_sign_is_allowed_only_in_a_conventional_authority() {
    for url in [
        "https://hooks.example/teams/@design",
        "https://hooks.example/?team=@design",
        "https://hooks.example/#@design",
    ] {
        assert_eq!(target::parse(url).err(), Some(target::AMBIGUOUS));
    }
    assert_eq!(
        target::parse("https://user@hooks.example:invalid/").err(),
        Some(target::NOT_URL)
    );
    let target = target::parse("https://hooks.example/teams/%40design").expect("target");
    assert_eq!(target.url.as_str(), "https://hooks.example/teams/%40design");
}

#[test]
fn multiple_at_signs_in_authority_are_refused_as_ambiguous() {
    for url in [
        "https://user@evil.example@good.example/hook",
        "https://a@b@h.example",
        "http://user@evil.example@good.example:8080/hook?q=1",
    ] {
        assert_eq!(target::parse(url).err(), Some(target::AMBIGUOUS), "{url}");
    }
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

fn read_lines(batch: &[u8]) -> Result<Vec<&[u8]>, Fail> {
    Lines::new(batch)
        .map(|line| line.map_err(post::bad_line))
        .collect()
}

fn key(deployment: [u8; 16], url: &str, delivery: u64, i: u32, line: &[u8]) -> String {
    let mut key = post::DeliveryKey::new(deployment, delivery);
    let key = key.line(mac_prefix, url, i, line).expect("a key");
    std::str::from_utf8(key).expect("ascii").to_owned()
}

/// The documented key: the MAC of every scoped part, then the delivery and the index.
fn documented_key(deployment: [u8; 16], url: &str, delivery: u64, i: u32, line: &[u8]) -> String {
    let mut scope = b"busbar.export.idempotency.v2\0".to_vec();
    scope.extend_from_slice(url.as_bytes());
    scope.push(0);
    scope.extend_from_slice(&delivery.to_be_bytes());
    scope.extend_from_slice(&i.to_be_bytes());
    scope.extend_from_slice(line);
    let digest = mac(&deployment, scope);
    format!("{}-{delivery:016x}-{i}", hex(&digest[..16]))
}

#[test]
fn records_keep_order_and_an_empty_batch_has_none() {
    let batch = records(&[b"a", b"", b"bb", b"ccc"]);
    let all = read_lines(&batch).expect("records");
    assert_eq!(all, [&b"a"[..], b"", b"bb", b"ccc"]);
    assert!(read_lines(b"").expect("empty").is_empty());
}

#[test]
fn a_newline_inside_a_record_is_not_a_line_break() {
    let lines: [&[u8]; 2] = [b"{\"m\":\"a\nb\"}", b"\n\n"];
    assert_eq!(read_lines(&records(&lines)).expect("records"), lines);
}

#[test]
fn a_record_that_is_not_text_or_does_not_frame_is_refused_whole() {
    use busbar_plugin_sdk::fail::refused;
    let refusal = |batch: &[u8]| {
        let fail = post::check(Lines::new(batch), 2).expect_err("refused");
        assert_eq!(fail.code(), refused::R_INVALID);
        fail.text().to_owned()
    };
    let mut other = records(&[b"x"]);
    other[0] = 2; // generic FAIL, not TEXT
    assert!(refusal(&other).ends_with("found record tag 0x0002"));
    let mut batch = records(&[b"one", b"two"]);
    batch.truncate(batch.len() - 1);
    assert!(refusal(&batch).ends_with("its records do not frame"));
    assert!(post::check(Lines::new(&records(&[b"one", b"two"])), 2).is_ok());
}

#[test]
fn a_batch_that_disagrees_with_its_stated_line_count_is_refused_whole() {
    use busbar_plugin_sdk::fail::refused;
    let batch = records(&[b"one", b"two"]);
    for stated in [0, 1, 3, u32::MAX] {
        let fail = post::check(Lines::new(&batch), stated).expect_err("refused");
        assert_eq!(fail.code(), refused::R_INVALID, "{stated}");
        assert_eq!(
            fail.text(),
            format!("core stated {stated} lines for a delivered batch that holds 2")
        );
    }
    assert!(post::check(Lines::new(&[]), 0).is_ok());
    assert!(post::check(Lines::new(&[]), 1).is_err());
}

const PINNED_LINES: [&[u8]; 3] = [br#"{"a":1}"#, br#"{"b":"two"}"#, br#"{"c":[3]}"#];

#[test]
fn pinned_lines_and_keys_of_a_clean_batch() {
    let batch = records(&PINNED_LINES);
    let mut keys = post::DeliveryKey::new(DEPLOYMENT_A, 0x29);
    let all = read_lines(&batch).expect("records");
    assert_eq!(all, PINNED_LINES);
    for (i, line) in (0u32..).zip(all) {
        let key = keys.line(mac_prefix, URL_1, i, line).expect("a key");
        let want = documented_key(DEPLOYMENT_A, URL_1, 0x29, i, line);
        assert_eq!(key, want.as_bytes(), "line {i}");
    }
}

fn mac(key: &[u8], data: impl IntoIterator<Item = u8>) -> [u8; 32] {
    let mut state = [0x9e37_79b9_7f4a_7c15u64; 4];
    for (n, byte) in key.iter().copied().chain([0xff]).chain(data).enumerate() {
        let lane = n % 4;
        state[lane] = (state[lane] ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        state[(lane + 1) % 4] ^= state[lane].rotate_left(29);
    }
    let mut digest = [0; 32];
    for (chunk, word) in digest.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    digest
}

fn mac_prefix(key: &[u8], parts: &[&[u8]]) -> Option<[u8; 16]> {
    mac(key, parts.iter().flat_map(|part| part.iter().copied()))
        .first_chunk::<16>()
        .copied()
}

const DEPLOYMENT_A: [u8; 16] = *b"deployment-id-aa";
const DEPLOYMENT_B: [u8; 16] = *b"deployment-id-bb";
const URL_1: &str = "https://siem.example/ingest";
const URL_2: &str = "https://backup.example/ingest";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_reused_key_buffer_holds_only_the_current_key() {
    let mut keys = post::DeliveryKey::new(DEPLOYMENT_A, u64::MAX);
    for index in [0, 9, 10, 99, 100, u32::MAX, 7] {
        let key = keys.line(mac_prefix, URL_1, index, b"line").expect("a key");
        let want = documented_key(DEPLOYMENT_A, URL_1, u64::MAX, index, b"line");
        assert_eq!(key, want.as_bytes());
    }
}

#[test]
fn a_key_is_scoped_by_deployment_destination_delivery_index_and_line() {
    let base = key(DEPLOYMENT_A, URL_1, 41, 0, b"line");
    assert_eq!(base, key(DEPLOYMENT_A, URL_1, 41, 0, b"line"), "a resend");
    let mac = |key: String| key[..32].to_owned();
    for (other, changed) in [
        (key(DEPLOYMENT_B, URL_1, 41, 0, b"line"), "the deployment"),
        (key(DEPLOYMENT_A, URL_2, 41, 0, b"line"), "the destination"),
        (key(DEPLOYMENT_A, URL_1, 42, 0, b"line"), "the delivery"),
        (key(DEPLOYMENT_A, URL_1, 41, 1, b"line"), "the index"),
        (key(DEPLOYMENT_A, URL_1, 41, 0, b"other"), "the line"),
    ] {
        assert_ne!(mac(base.clone()), mac(other), "{changed}");
    }
}

#[test]
fn the_key_does_not_carry_the_deployment_id() {
    let key = key(DEPLOYMENT_A, URL_1, 41, 0, b"line");
    assert!(!key.contains(&hex(&DEPLOYMENT_A)));
}

#[test]
fn an_unstamped_deployment_answers_busy() {
    use busbar_plugin_sdk::fail::{fact, failed};
    let fail = post::stamped(None).expect_err("no key without a deployment id");
    assert_eq!(fail.code(), failed::F_BUSY);
    assert_eq!(
        fail.facts().collect::<Vec<_>>(),
        [(fact::FACT_RETRY_AFTER_S, 1)]
    );
    assert_eq!(post::stamped(Some(DEPLOYMENT_A)).ok(), Some(DEPLOYMENT_A));
}

#[test]
fn a_failed_mac_never_sends_an_unscoped_key() {
    let mut keys = post::DeliveryKey::new(DEPLOYMENT_A, 41);
    let fail = keys
        .line(|_, _| None, URL_1, 0, b"line")
        .expect_err("no key without a MAC");
    assert_eq!(fail.code(), busbar_plugin_sdk::fail::failed::F_INTERNAL);
}

#[test]
fn the_verdict_table() {
    assert_eq!(post::verdict(200), Verdict::Sent);
    assert_eq!(post::verdict(204), Verdict::Sent);
    assert_eq!(post::verdict(299), Verdict::Sent);
    for refused in [
        0,
        100,
        199,
        300,
        301,
        400,
        401,
        403,
        404,
        410,
        413,
        422,
        600,
        u16::MAX,
    ] {
        assert_eq!(post::verdict(refused), Verdict::Refused);
    }
    for stops in [408, 425, 429, 500, 502, 503, 504, 599] {
        assert_eq!(post::verdict(stops), Verdict::Retry);
    }
}

#[test]
fn retry_after_accepts_delta_seconds_with_optional_http_whitespace() {
    let cases: &[(&[u8], Option<u64>)] = &[
        (b"0", Some(0)),
        (b" \t0030\t ", Some(30)),
        (b"18446744073709551615", Some(u64::MAX)),
        (b"18446744073709551616", None),
        (b"", None),
        (b" \t", None),
        (b"+30", None),
        (b"-30", None),
        (b"3 0", None),
        (b"30, 60", None),
        (b"30\r\n", None),
        (b"30\xc2\xa0", None),
        (b"\xd9\xa3", None),
        (b"\xff", None),
        (b"Wed, 21 Oct 2026 07:28:00 GMT", None),
    ];
    for &(value, expected) in cases {
        let headers = [("Retry-After".to_owned(), SecureVec::from(value))];
        let fail = post::upstream_fail("https://h.example", 429, &headers);
        let seconds = fail
            .facts()
            .find(|(key, _)| *key == busbar_plugin_sdk::fail::fact::FACT_RETRY_AFTER_S)
            .map(|(_, seconds)| seconds);
        assert_eq!(seconds, expected, "{value:?}");
    }
}

#[test]
fn retry_after_matches_case_insensitively_after_preceding_headers() {
    type HeaderCase<'a> = (&'a str, &'a [(&'a str, &'a [u8])], Option<u64>);
    let cases: &[HeaderCase<'_>] = &[
        ("retry-after", &[("retry-after", b"12")], Some(12)),
        ("RETRY-AFTER", &[("RETRY-AFTER", b" 45\t")], Some(45)),
        (
            "multiple preceding headers",
            &[
                ("date", b"Wed, 21 Oct 2026 07:28:00 GMT"),
                ("x-request-id", b"req-123"),
                ("ReTrY-aFtEr", b"90"),
            ],
            Some(90),
        ),
        (
            "preceding headers without retry-after",
            &[
                ("date", b"Wed, 21 Oct 2026 07:28:00 GMT"),
                ("server", b"gw"),
            ],
            None,
        ),
    ];
    for &(label, raw_headers, expected) in cases {
        let headers: Vec<(String, SecureVec)> = raw_headers
            .iter()
            .map(|&(name, value)| (name.to_owned(), SecureVec::from(value)))
            .collect();
        let fail = post::upstream_fail("https://h.example", 503, &headers);
        let seconds = fail
            .facts()
            .find(|(key, _)| *key == busbar_plugin_sdk::fail::fact::FACT_RETRY_AFTER_S)
            .map(|(_, seconds)| seconds);
        assert_eq!(seconds, expected, "{label}");
    }
}

#[test]
fn a_stopped_batch_answers_its_prefix_or_its_fail() {
    use busbar_plugin_sdk::fail::{fact, failed};
    let after = [("Retry-After".to_owned(), SecureVec::from(&b"30"[..]))];
    let stop = || post::upstream_fail("https://h.example", 429, &after);
    let Err(fail) = post::stopped(0, stop()) else {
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
    assert_eq!(post::stopped(3, stop()).expect("a taken prefix"), 3);
}

#[test]
fn every_step_failure_maps_to_its_status_code_and_diagnostic() {
    use busbar_plugin_sdk::fail::{failed, refused};
    use busbar_plugin_sdk::need::need::NeedErr;
    use busbar_plugin_sdk::types::Status;
    for (e, status, code, diagnostic) in [
        (NeedErr::Denied, Status::REFUSED, refused::R_DENIED, 7070),
        (
            NeedErr::Unavailable,
            Status::FAILED,
            failed::F_UNAVAILABLE,
            7072,
        ),
        (NeedErr::Timeout, Status::FAILED, failed::F_TIMEOUT, 7072),
        (NeedErr::Absent, Status::FAILED, failed::F_INTERNAL, 0),
        (NeedErr::Taken, Status::FAILED, failed::F_INTERNAL, 0),
        (NeedErr::Limit, Status::FAILED, failed::F_LIMIT, 7072),
        (NeedErr::Tls, Status::FAILED, failed::F_UNAVAILABLE, 7072),
        (NeedErr::Closed, Status::FAILED, failed::F_UNAVAILABLE, 7072),
        (NeedErr::Skipped, Status::FAILED, failed::F_INTERNAL, 0),
        (NeedErr::Invalid, Status::FAILED, failed::F_INTERNAL, 0),
    ] {
        let fail = post::step_fail("https://h.example", e);
        assert_eq!(
            (fail.status(), fail.code(), fail.error()),
            (status, code, diagnostic),
            "{e:?}"
        );
        assert!(!fail.text().contains("sekrit"));
    }
}

#[test]
fn refused_fail_carries_refused_status_and_diagnostic_7071() {
    use busbar_plugin_sdk::fail::refused;
    use busbar_plugin_sdk::types::Status;

    let fail = post::refused_fail("https://***@h.example/***", 404);
    assert_eq!(fail.status(), Status::REFUSED);
    assert_eq!(fail.code(), refused::R_DENIED);
    assert_eq!(fail.error(), post::NON_2XX);
    assert_eq!(fail.error(), 7071);
    assert_eq!(
        fail.text(),
        "request-log webhook https://***@h.example/*** refused the batch with status 404"
    );
}

#[test]
fn an_open_auth_lookup_failure_preserves_the_sdk_classification() {
    use busbar_plugin_sdk::need::need::NeedErr;

    for error in [NeedErr::Absent, NeedErr::Timeout] {
        let sdk = Fail::from(error);
        let fail = crate::webhook::auth_lookup_fail(error);
        assert_eq!((fail.status(), fail.code()), (sdk.status(), sdk.code()));
        assert_eq!(
            fail.text(),
            format!(
                "could not resolve settings.auth_header.value ({})",
                sdk.text()
            )
        );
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
    assert_eq!(
        l(r#"{"url":"https://h","max_inflight_deliveries":65535}"#),
        Ok(Some(r#"{"max_inflight":65535}"#.to_owned()))
    );
    assert!(l(r#"{"url":"https://h","max_inflight_deliveries":65536}"#).is_err());
}

#[test]
fn diagnostics_json_matches_the_declared_error_numbers() {
    use busbar_plugin_sdk::json;
    let file =
        json::parse_typed(include_bytes!("../../docs/diagnostics.json")).expect("the file is JSON");
    let mut live = Vec::new();
    for entry in file.as_array().expect("the file is an array").iter() {
        let number = entry
            .get("number")
            .and_then(|n| n.as_u64())
            .expect("a number");
        let plugin = entry.get("plugin").and_then(|p| p.as_str());
        assert_eq!(plugin, Some(env!("CARGO_PKG_NAME")));
        let code = format!("BUSBAR-{}-{number}", env!("CARGO_PKG_NAME"));
        assert_eq!(
            entry.get("code").and_then(|c| c.as_str()),
            Some(code.as_str())
        );
        if entry.get("retired").and_then(|r| r.as_bool()) != Some(true) {
            live.push(u16::try_from(number).expect("a u16"));
        }
    }
    assert_eq!(live, post::ERRORS);
}

#[test]
fn escaped_credentials_and_depth_limit_work_with_borrowed_settings_parse() {
    let p = parsed(
        r#"{"url":"https://u:p\u0061ss@hooks.example/in","auth_header":["X-Key","tok\u002d1"]}"#,
    );
    assert_eq!(p.url.as_str(), "https://u:pass@hooks.example/in");
    assert!(
        matches!(p.header, Some(Header { ref name, value: Value::Literal(ref s) }) if name == "X-Key" && s.as_str() == "tok-1")
    );

    let depth = busbar_plugin_sdk::json::MAX_JSON_DEPTH + 2;
    let deep = format!(
        r#"{{"url":"https://h.example","auth_header":{}0{}}}"#,
        "[".repeat(depth),
        "]".repeat(depth)
    );
    let words = config::parse(deep.as_bytes()).err().expect("too deep");
    assert!(
        words.starts_with("settings: not a request-log-webhook settings object"),
        "the depth guard answers, not the auth_header reader: {words}"
    );
}

#[test]
fn delivery_key_encodes_mac_and_delivery_id_in_lowercase_hex() {
    let mac = |_: &[u8], _: &[&[u8]]| {
        Some([
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ])
    };
    let mut key = post::DeliveryKey::new(DEPLOYMENT_A, 0x0123_4567_89ab_cdef);
    assert_eq!(
        key.line(mac, URL_1, 0, b"line").expect("a key"),
        b"00112233445566778899aabbccddeeff-0123456789abcdef-0"
    );
    assert_eq!(
        key.line(mac, URL_1, u32::MAX, b"line").expect("a key"),
        b"00112233445566778899aabbccddeeff-0123456789abcdef-4294967295"
    );
}
