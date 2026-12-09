// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open with its secret NEED, every deliver, every refusal) was recorded from the image
//! before its port to the typed interface, and the image must answer exactly it. A changed byte fails here with the
//! transcript.

mod golden;

use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::need::op;
use golden::{need_res, Deliver};

/// Answers every crypto call "unsupported": a transcript never depends on keys or randomness.
struct NoCrypto;

impl HostCrypto for NoCrypto {
    fn crypto(_: &Req<'_>) -> CryptoOut {
        CryptoOut::written(0, |_| Err(1))
    }
    fn random(_: &mut [u8]) -> Result<(), u32> {
        Err(1)
    }
    fn hmac_sha256_parts(_: &[u8], _: &[&[u8]]) -> Result<[u8; 32], u32> {
        Err(1)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(1)
    }
}

static HOST: Host = host::<NoCrypto>();

/// The NEED steps each recorded call follows at most.
const GOLDEN_STEPS: usize = 16;

/// Settings: current, legacy-shaped and invalid.
const SETTINGS: [&str; 30] = [
    r#"{"url":"https://h.example/x"}"#,
    r#"{"url":"https://user:pw@h.example/x?q=1"}"#,
    r#"{"url":"http://h.example:8080"}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"X-Key","value":{"$secret":1}}}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"Authorization","value":{"$secret":2}}}"#,
    r#"{"url":"https://u:p@h.example/x","auth_header":{"name":"Authorization","value":{"$secret":2}}}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"Content-Type","value":{"$secret":1}}}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"Idempotency-Key","value":{"$secret":1}}}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"busbar-sealed-fields","value":{"$secret":1}}}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"Content-Length","value":{"$secret":1}}}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"bad name","value":{"$secret":1}}}"#,
    r#"{"url":"https://h.example/x","auth_header":{"name":"","value":{"$secret":1}}}"#,
    r#"{"url":"https://h.example","auth_header":["X-Key","tok"],"delivery_timeout_secs":2,"max_inflight_deliveries":64}"#,
    r#"{"url":"https://h.example","auth_header":["X-Key",{"$secret":3}],"max_inflight_deliveries":4}"#,
    r#"{"url":"https://h.example","auth_header":{"name":"X-Key","value":"lit"}}"#,
    r#"{"url":"https://h.example","auth_header":{"name":"X-Key","value":"bad\u0001lit"}}"#,
    r#"{"url":"https://h.example","auth_header":["X-Key","bad\u0001lit"],"max_inflight_deliveries":0}"#,
    r#"{"url":"HTTPS://h.example/path#notes","auth_header":{"name":"X-Key","value":"café"},"max_inflight_deliveries":null,"delivery_timeout_secs":null}"#,
    r#"{"url":"https://h.example","delivery_timeout_secs":0}"#,
    r#"{"url":"https://h.example","delivery_timeout_secs":601}"#,
    r#"{"url":"https://h.example","delivery_timeout_secs":600,"max_inflight_deliveries":65535}"#,
    r#"{"url":"https://h.example","max_inflight_deliveries":65536}"#,
    r#"{"url":"ftp://h.example"}"#,
    r#"{"url":"not a url"}"#,
    r#"{"url":"https://a@b@h.example"}"#,
    r#"{"url":"https://h.example","unknown":"sekrit-value"}"#,
    r#"{"url":"https://h.example","auth_header":"sekrit-value"}"#,
    r#"{"auth_header":{"name":"X","value":{"$secret":1}}}"#,
    r#"{}"#,
    r#"[1]"#,
];

/// One answer per NEED step, from `steps` in order (then a 200).
fn scripted(steps: Vec<Vec<u8>>) -> impl FnMut(&[u8]) -> Vec<u8> {
    let mut steps = steps.into_iter();
    move |_| {
        steps
            .next()
            .unwrap_or_else(|| need_res(op::FETCH, 0, 200, b"", &[]))
    }
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_export_webhook_plugin::PLUGIN;
    let lines: [&[u8]; 3] = [br#"{"a":1}"#, b"", br#"{"b":"two"}"#];
    let delivers = [
        Deliver {
            stream: 1,
            delivery: 7,
            attempt: 1,
            lines: &lines,
        },
        Deliver {
            stream: 1,
            delivery: 8,
            attempt: 2,
            lines: &[],
        },
        Deliver {
            stream: 1,
            delivery: 9,
            attempt: 1,
            lines: &[&b"x"[..]],
        },
        Deliver {
            stream: 2,
            delivery: 10,
            attempt: 1,
            lines: &[&b"x"[..]],
        },
        Deliver {
            stream: 0,
            delivery: 11,
            attempt: 1,
            lines: &[],
        },
    ];
    let mut wire = String::new();
    // Every settings bag, its secret (if any) resolving to a good value.
    for settings in SETTINGS {
        wire += &golden::export(
            &HOST,
            GOLDEN_STEPS,
            plugin,
            settings.as_bytes(),
            &delivers,
            &[(1, b""), (0, b"x")],
            &[7],
            |_| need_res(op::SECRET, 0, 0, b"s3cret-token", &[]),
        );
    }
    // The secret at open: a value that cannot be a header, each way the lookup fails, an empty value.
    let header =
        br#"{"url":"https://h.example/x","auth_header":{"name":"X-Key","value":{"$secret":1}}}"#;
    let legacy_omit = br#"{"url":"https://h.example","auth_header":["X-Key",{"$secret":3}],"max_inflight_deliveries":4}"#;
    for settings in [&header[..], legacy_omit] {
        for answer in [
            need_res(op::SECRET, 0, 0, b"bad\nvalue", &[]),
            need_res(op::SECRET, 0, 0, b"", &[]),
            need_res(op::SECRET, 0, 0, b"tab\tok", &[]),
            need_res(op::SECRET, 1, 0, b"", &[]),
            need_res(op::SECRET, 2, 0, b"", &[]),
            need_res(op::SECRET, 3, 0, b"", &[]),
            need_res(op::SECRET, 4, 0, b"", &[]),
            need_res(op::SECRET, 5, 0, b"", &[]),
            need_res(op::SECRET, 6, 0, b"", &[]),
            need_res(op::SECRET, 7, 0, b"", &[]),
            need_res(op::SECRET, 8, 0, b"", &[]),
            need_res(op::SECRET, 9, 0, b"", &[]),
        ] {
            wire += &golden::export(
                &HOST,
                GOLDEN_STEPS,
                plugin,
                settings,
                &delivers[..2],
                &[],
                &[],
                scripted(vec![answer.clone(), answer.clone(), answer]),
            );
        }
    }
    // Deliveries whose FETCH answers every way: 2xx, retryable, refused, errors.
    let fetches: Vec<Vec<u8>> = vec![
        need_res(op::FETCH, 0, 200, b"", &[]),
        need_res(op::FETCH, 0, 204, b"", &[]),
        need_res(op::FETCH, 0, 404, b"", &[]),
        need_res(op::FETCH, 0, 429, b"", &[("Retry-After", b"30")]),
        need_res(op::FETCH, 0, 503, b"", &[("retry-after", b" 7 ")]),
        need_res(op::FETCH, 0, 500, b"", &[("Retry-After", b"soon")]),
        need_res(op::FETCH, 1, 0, b"", &[]),
        need_res(op::FETCH, 2, 0, b"", &[]),
        need_res(op::FETCH, 3, 0, b"", &[]),
        need_res(op::FETCH, 4, 0, b"", &[]),
        need_res(op::FETCH, 5, 0, b"", &[]),
        need_res(op::FETCH, 6, 0, b"", &[]),
        need_res(op::FETCH, 7, 0, b"", &[]),
    ];
    for first in &fetches {
        for second in &fetches[..4] {
            wire += &golden::export(
                &HOST,
                GOLDEN_STEPS,
                plugin,
                br#"{"url":"https://u:p@h.example/x","auth_header":{"name":"X-Key","value":{"$secret":1}}}"#,
                &delivers[..3],
                &[],
                &[],
                scripted(vec![
                    need_res(op::SECRET, 0, 0, b"tok", &[]),
                    need_res(op::SECRET, 0, 0, b"tok", &[]),
                    first.clone(),
                    second.clone(),
                    need_res(op::FETCH, 0, 200, b"", &[]),
                ]),
            );
        }
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
