// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end stamped-deployment delivery tests and FETCH golden verification.
//! Kept separate from `wire_golden` because the process-wide deployment ID is set-once.

mod golden;

use busbar_plugin_sdk::host::{level, Host};
use busbar_plugin_sdk::host_side::driver::{decode_need, Need};
use busbar_plugin_sdk::host_side::host_vt::{
    host, set_deployment, set_log_sink, CryptoOut, HostCrypto, Req, StreamDigest,
};
use busbar_plugin_sdk::need::op;
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
use busbar_plugin_sdk::typed::egress;
use golden::{need_res, Deliver};
use std::cell::RefCell;

/// Deterministic stand-in keyed MAC over concatenated parts.
fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut state = [0x9e37_79b9_7f4a_7c15u64; 4];
    let message = parts.iter().flat_map(|part| part.iter().copied());
    for (n, byte) in key.iter().copied().chain([0xff]).chain(message).enumerate() {
        let lane = n % 4;
        state[lane] = (state[lane] ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        state[(lane + 1) % 4] ^= state[lane].rotate_left(29);
    }
    let mut out = [0; 32];
    for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

struct MacOnly;

impl HostCrypto for MacOnly {
    fn crypto(_: &Req<'_>) -> CryptoOut {
        CryptoOut::written(0, |_| Err(1))
    }
    fn random(_: &mut [u8]) -> Result<(), u32> {
        Err(1)
    }
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        Ok(mac(key, parts))
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(1)
    }
}

static HOST: Host = host::<MacOnly>();

const DEPLOYMENT: [u8; 16] = *b"receiver-test-id";
const URL: &str = "https://receiver.example/ingest";
const SETTINGS: &str = r#"{"url":"https://receiver.example/ingest","auth_header":{"name":"X-Receiver-Key","value":{"$secret":1}}}"#;
const AUTH_NAME: &str = "x-receiver-key";
const AUTH_VALUE: &[u8] = b"receiver-token-7f3a";
const LOGS: u32 = 1;

struct Posted {
    method: String,
    url: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Posted {
    fn header(&self, name: &str) -> Vec<&[u8]> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
            .collect()
    }
}

fn request_line(k: usize) -> Vec<u8> {
    format!(
        r#"{{"request_id":"req-{k:04}","method":"GET","path":"/v1/items/{k}","status":200,"duration_ms":{}}}"#,
        k % 17
    )
    .into_bytes()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn delivery_result(log: &str, n: usize) -> &str {
    let label = format!("deliver.{n}");
    let step = format!("deliver.{n}.");
    let last = log
        .lines()
        .rfind(|line| {
            let l = line.split(' ').next().unwrap_or("");
            l == label || l.starts_with(&step)
        })
        .expect("the delivery crossed");
    last.split_once(' ').expect("a labelled crossing").1
}

fn delivered(log: &str, n: usize) -> (u32, Option<u64>) {
    let mut fields = delivery_result(log, n).split(' ');
    let status = fields.next().expect("a status").parse().expect("a number");
    let answer = unhex(fields.next().unwrap_or(""));
    let ack = Records::new(&answer)
        .map(|rec| rec.expect("framed records"))
        .find(|rec| rec.tag == 0x0100)
        .map(|rec| u64::from_ne_bytes(rec.body[..8].try_into().expect("an ACK body")));
    (status, ack)
}

/// The key README documents: a MAC over the destination, the delivery, the index and the line, then the delivery and index.
fn line_key(delivery: u64, index: u32, line: &[u8]) -> String {
    let mac = mac(
        &DEPLOYMENT,
        &[
            b"busbar.export.idempotency.v2\0",
            URL.as_bytes(),
            b"\0",
            &delivery.to_be_bytes(),
            &index.to_be_bytes(),
            line,
        ],
    );
    format!("{}-{delivery:016x}-{index}", hex(&mac[..16]))
}

thread_local! {
    static LOGGED: RefCell<Vec<(u32, u32, String)>> = const { RefCell::new(Vec::new()) };
}

fn record_log(_slot: Option<u32>, level: u32, error: u32, msg: &str) {
    LOGGED.with_borrow_mut(|lines| lines.push((level, error, msg.to_owned())));
}

/// Opens a sink with no auth header, delivers `lines` as `delivery` and answers the POSTs from `replies` in order.
/// Returns the transcript and each POST's `Idempotency-Key`.
fn post_lines(delivery: u64, lines: &[&[u8]], replies: &[Vec<u8>]) -> (String, Vec<Vec<u8>>) {
    let mut replies = replies.iter();
    let mut keys = Vec::new();
    let log = golden::export(
        &HOST,
        16,
        &busbar_export_webhook_plugin::PLUGIN,
        br#"{"url":"https://receiver.example/ingest"}"#,
        &[Deliver {
            stream: LOGS,
            delivery,
            attempt: 1,
            lines,
        }],
        &[],
        &[],
        |answer| {
            let mut results = Vec::new();
            for rec in Records::new(answer) {
                let rec = rec.expect("framed records");
                if rec.tag != tag::NEED {
                    continue;
                }
                let Need::Fetch(fetch) = decode_need(rec.body).expect("a valid NEED") else {
                    panic!("a sink with no auth header asks only for its FETCH");
                };
                let key = fetch
                    .headers
                    .map(|h| h.expect("a header record").pair().expect("a pair"))
                    .find(|(name, _)| *name == "idempotency-key")
                    .expect("an idempotency key");
                keys.push(key.1.to_vec());
                results.extend_from_slice(replies.next().expect("unexpected FETCH"));
            }
            results
        },
    );
    assert!(replies.next().is_none(), "unused FETCH reply:\n{log}");
    (log, keys)
}

#[test]
fn a_receiver_gets_every_request_line_posted_with_the_auth_header() {
    set_deployment(DEPLOYMENT);
    let lines: Vec<Vec<u8>> = (0..44).map(request_line).collect();
    let batches: [(u64, &[Vec<u8>]); 3] = [
        (0x29, &lines[..3]),
        (0x2a, &lines[3..4]),
        (0x2b, &lines[4..]),
    ];
    let views: Vec<Vec<&[u8]>> = batches
        .iter()
        .map(|(_, batch)| batch.iter().map(Vec::as_slice).collect())
        .collect();
    let delivers: Vec<Deliver<'_>> = batches
        .iter()
        .zip(&views)
        .map(|(&(delivery, _), view)| Deliver {
            stream: LOGS,
            delivery,
            attempt: 1,
            lines: view,
        })
        .collect();

    let mut posted: Vec<Posted> = Vec::new();
    let mut secrets = 0;
    let log = golden::export(
        &HOST,
        256,
        &busbar_export_webhook_plugin::PLUGIN,
        SETTINGS.as_bytes(),
        &delivers,
        &[],
        &[],
        |answer| {
            let mut results = Vec::new();
            for rec in Records::new(answer) {
                let rec = rec.expect("framed records");
                if rec.tag != tag::NEED {
                    continue;
                }
                match decode_need(rec.body).expect("a NEED core's router decodes") {
                    Need::Secret { handle } => {
                        assert_eq!(handle, 1, "the auth header's secret reference");
                        secrets += 1;
                        results.extend(need_res(op::SECRET, 0, 0, AUTH_VALUE, &[]));
                    }
                    Need::Fetch(fetch) => {
                        assert!(fetch.status_only, "every POST is a status-only FETCH");
                        assert_eq!(fetch.egress, egress::OPEN_WEB);
                        posted.push(Posted {
                            method: fetch.method.to_owned(),
                            url: fetch.url.to_owned(),
                            headers: fetch
                                .headers
                                .map(|h| {
                                    let (name, value) =
                                        h.expect("a header record").pair().expect("a pair");
                                    (name.to_owned(), value.to_vec())
                                })
                                .collect(),
                            body: fetch.body.to_vec(),
                        });
                        results.extend(need_res(op::FETCH, 0, 200, b"", &[]));
                    }
                    _ => panic!("the sink asks only for its secret and its FETCH"),
                }
            }
            assert!(!results.is_empty(), "a NEED step names at least one NEED");
            results
        },
    );

    for (n, (_, batch)) in batches.iter().enumerate() {
        assert_eq!(
            delivered(&log, n),
            (0, Some(batch.len() as u64)),
            "deliver.{n} answers OK and ACKs all its lines:\n{log}"
        );
    }
    // Open and each delivery re-resolve the secret; it is never cached.
    assert_eq!(secrets, 1 + batches.len());

    assert_eq!(posted.len(), lines.len(), "one POST per request line");
    let bodies: Vec<&[u8]> = posted.iter().map(|p| p.body.as_slice()).collect();
    let want: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
    assert_eq!(bodies, want, "the receiver holds every line, in order");
    let mut distinct = bodies.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), lines.len(), "no line twice");

    let keys: Vec<String> = batches
        .iter()
        .flat_map(|&(delivery, batch)| {
            (0u32..)
                .zip(batch)
                .map(move |(i, line)| line_key(delivery, i, line))
        })
        .collect();
    for (k, (post, key)) in posted.iter().zip(&keys).enumerate() {
        assert_eq!(post.method, "POST", "line {k}");
        assert_eq!(post.url, URL, "line {k}");
        assert_eq!(
            post.header(AUTH_NAME),
            [AUTH_VALUE],
            "line {k}: the auth header"
        );
        assert_eq!(
            post.header("content-type"),
            [&b"application/json"[..]],
            "line {k}"
        );
        assert_eq!(
            post.header("idempotency-key"),
            [key.as_bytes()],
            "line {k}: its scoped key"
        );
        assert_eq!(post.headers.len(), 3, "line {k}: no other header");
    }
}

#[test]
fn an_empty_batch_acknowledges_zero_without_resolving_the_secret() {
    set_deployment(DEPLOYMENT);
    let mut secrets = 0;
    let log = golden::export(
        &HOST,
        16,
        &busbar_export_webhook_plugin::PLUGIN,
        SETTINGS.as_bytes(),
        &[Deliver {
            stream: LOGS,
            delivery: 0x30,
            attempt: 1,
            lines: &[],
        }],
        &[],
        &[],
        |answer| {
            let mut results = Vec::new();
            for rec in Records::new(answer) {
                let rec = rec.expect("framed records");
                if rec.tag != tag::NEED {
                    continue;
                }
                match decode_need(rec.body).expect("a NEED core's router decodes") {
                    Need::Secret { handle } => {
                        assert_eq!(handle, 1, "the auth header's secret reference");
                        secrets += 1;
                        results.extend(need_res(op::SECRET, 0, 0, AUTH_VALUE, &[]));
                    }
                    _ => panic!("an empty batch asks for nothing"),
                }
            }
            assert!(!results.is_empty(), "a NEED step names at least one NEED");
            results
        },
    );
    assert_eq!(
        delivered(&log, 0),
        (0, Some(0)),
        "empty batch acknowledges 0:\n{log}"
    );
    assert_eq!(
        secrets, 1,
        "only open resolves the secret; empty deliver does not"
    );
}

#[test]
fn rotated_bad_secret_and_lookup_error_at_deliver_refuse_before_fetch() {
    set_deployment(DEPLOYMENT);
    let line = request_line(1);
    let batch = [line.as_slice()];
    let mut secrets = 0usize;
    let log = golden::export(
        &HOST,
        16,
        &busbar_export_webhook_plugin::PLUGIN,
        SETTINGS.as_bytes(),
        &[
            Deliver {
                stream: LOGS,
                delivery: 0x40,
                attempt: 1,
                lines: &batch,
            },
            Deliver {
                stream: LOGS,
                delivery: 0x41,
                attempt: 1,
                lines: &batch,
            },
        ],
        &[],
        &[],
        |answer| {
            let mut results = Vec::new();
            for rec in Records::new(answer) {
                let rec = rec.expect("framed records");
                if rec.tag != tag::NEED {
                    continue;
                }
                match decode_need(rec.body).expect("a NEED core's router decodes") {
                    Need::Secret { handle } => {
                        assert_eq!(handle, 1, "the auth header's secret reference");
                        secrets += 1;
                        let reply = match secrets {
                            1 => need_res(op::SECRET, 0, 0, AUTH_VALUE, &[]),
                            2 => need_res(op::SECRET, 0, 0, b"bad\r\nX-Injected: 1", &[]),
                            _ => need_res(op::SECRET, 2, 0, b"", &[]),
                        };
                        results.extend(reply);
                    }
                    Need::Fetch(_) => panic!("bad or missing secret must never issue a FETCH"),
                    _ => panic!("unexpected NEED kind"),
                }
            }
            assert!(!results.is_empty(), "a NEED step names at least one NEED");
            results
        },
    );
    assert_eq!(secrets, 3, "open + two deliveries each resolved the secret");
    let (status_bad, ack_bad) = delivered(&log, 0);
    assert_eq!(
        (status_bad, ack_bad),
        (busbar_plugin_sdk::types::Status::REFUSED.0, None),
        "rotated header-injection secret must be REFUSED:\n{log}"
    );
    let (status_err, ack_err) = delivered(&log, 1);
    assert_eq!(
        (status_err, ack_err),
        (busbar_plugin_sdk::types::Status::FAILED.0, None),
        "secret lookup error must answer retryable FAILED without ACK:\n{log}"
    );
}

#[test]
fn fetch_outcomes_match_the_wire_golden() {
    set_deployment(DEPLOYMENT);
    let lines: [&[u8]; 3] = [br#"{"a":1}"#, b"", br#"{"b":"two"}"#];
    let last: &[u8] = b"x";
    let deliveries = [
        Deliver {
            stream: LOGS,
            delivery: 7,
            attempt: 1,
            lines: &lines,
        },
        Deliver {
            stream: LOGS,
            delivery: 8,
            attempt: 2,
            lines: &[],
        },
        Deliver {
            stream: LOGS,
            delivery: 9,
            attempt: 1,
            lines: &[last],
        },
    ];
    let fetches = [
        ("ack1", need_res(op::FETCH, 0, 200, b"", &[])),
        ("ack1", need_res(op::FETCH, 0, 204, b"", &[])),
        ("refused", need_res(op::FETCH, 0, 404, b"", &[])),
        (
            "429",
            need_res(op::FETCH, 0, 429, b"", &[("Retry-After", b"30")]),
        ),
        (
            "503",
            need_res(op::FETCH, 0, 503, b"", &[("retry-after", b" 7 ")]),
        ),
        (
            "500",
            need_res(op::FETCH, 0, 500, b"", &[("Retry-After", b"soon")]),
        ),
        ("denied", need_res(op::FETCH, 1, 0, b"", &[])),
        ("unavailable", need_res(op::FETCH, 2, 0, b"", &[])),
        ("timeout", need_res(op::FETCH, 3, 0, b"", &[])),
        ("internal", need_res(op::FETCH, 4, 0, b"", &[])),
        ("internal", need_res(op::FETCH, 5, 0, b"", &[])),
        ("limit", need_res(op::FETCH, 6, 0, b"", &[])),
        ("unavailable", need_res(op::FETCH, 7, 0, b"", &[])),
    ];
    for (first_result, first) in &fetches {
        for (second_result, second) in &fetches[..4] {
            let mut script = vec![(lines[0], first)];
            let expected = if *first_result == "ack1" {
                // Empty middle record counts toward the ACK prefix without a POST.
                script.push((lines[2], second));
                script.push((last, &fetches[0].1));
                let prefix = if *second_result == "ack1" {
                    "ack3"
                } else {
                    "ack2"
                };
                [prefix, "ack0", "ack1"]
            } else {
                script.push((last, second));
                [*first_result, "ack0", *second_result]
            };
            let mut script = script.into_iter();
            let log = golden::export(
                &HOST,
                16,
                &busbar_export_webhook_plugin::PLUGIN,
                br#"{"url":"https://u:p@h.example/x","auth_header":{"name":"X-Key","value":{"$secret":1}}}"#,
                &deliveries,
                &[],
                &[],
                |answer| {
                    let mut results = Vec::new();
                    for rec in Records::new(answer) {
                        let rec = rec.expect("framed records");
                        if rec.tag != tag::NEED {
                            continue;
                        }
                        match decode_need(rec.body).expect("a valid NEED") {
                            Need::Secret { handle: 1 } => {
                                results.extend(need_res(op::SECRET, 0, 0, b"tok", &[]));
                            }
                            Need::Fetch(fetch) => {
                                let (body, reply) = script.next().expect("unexpected FETCH");
                                assert_eq!(fetch.body, body);
                                results.extend_from_slice(reply);
                            }
                            _ => panic!("unexpected NEED"),
                        }
                    }
                    results
                },
            );
            assert!(
                script.next().is_none(),
                "unused FETCH reply for {first_result}/{second_result}"
            );
            for (n, label) in expected.into_iter().enumerate() {
                let golden = include_str!("fetch_golden.txt")
                    .lines()
                    .filter_map(|line| line.split_once(' '))
                    .find(|(name, _)| *name == label)
                    .expect("a golden for each outcome")
                    .1;
                assert_eq!(
                    delivery_result(&log, n),
                    golden,
                    "{first_result}/{second_result} delivery {n}"
                );
            }
        }
    }
}

/// Every process numbers deliveries from 1, so a restart or a second node repeats a delivery ID and index.
#[test]
fn a_repeated_delivery_id_and_index_repeats_a_key_only_for_the_same_line() {
    set_deployment(DEPLOYMENT);
    let sent = need_res(op::FETCH, 0, 200, b"", &[]);
    let key = |line: &[u8]| {
        let (log, keys) = post_lines(1, &[line], std::slice::from_ref(&sent));
        assert_eq!(delivered(&log, 0), (0, Some(1)), "{log}");
        keys
    };
    let before = key(br#"{"request_id":"before-restart"}"#);
    let after = key(br#"{"request_id":"after-restart"}"#);
    assert_ne!(before, after, "a new line is not a duplicate of an old one");
    assert_eq!(
        before,
        key(br#"{"request_id":"before-restart"}"#),
        "a resend of the same line keeps its key"
    );
}

/// Core keeps no cause from a partial ACK and only the status of a failed answer, so the sink must log it.
#[test]
fn a_stopped_delivery_warns_once_with_its_cause_target_and_line() {
    set_deployment(DEPLOYMENT);
    set_log_sink(record_log);
    let lines: [&[u8]; 4] = [b"a", b"b", b"c", b"d"];
    for (reply, number, cause) in [
        (
            need_res(op::FETCH, 0, 401, b"", &[]),
            7071,
            "answered status 401",
        ),
        (
            need_res(op::FETCH, 0, 503, b"", &[]),
            0,
            "answered status 503",
        ),
        (
            need_res(op::FETCH, 1, 0, b"", &[]),
            7070,
            "fix settings.url",
        ),
        (
            need_res(op::FETCH, 3, 0, b"", &[]),
            7072,
            "did not answer in time",
        ),
    ] {
        for taken in [0usize, 2] {
            let mut replies = vec![need_res(op::FETCH, 0, 200, b"", &[]); taken];
            replies.push(reply.clone());
            LOGGED.take();
            let (log, _) = post_lines(5, &lines, &replies);
            let logged = LOGGED.take();
            let [(at, error, text)] = logged.as_slice() else {
                panic!("one warning for {cause} after {taken} lines: {logged:?}\n{log}");
            };
            assert_eq!((*at, *error), (level::WARN, number), "{text}");
            for part in [
                cause,
                "https://receiver.example/***",
                format!("(line {taken})").as_str(),
            ] {
                assert!(text.contains(part), "{part:?} in {text:?}");
            }
            assert!(!text.contains("ingest"), "the path stays masked: {text}");
            let ack = (taken > 0).then_some(taken as u64);
            assert_eq!(delivered(&log, 0).1, ack, "{log}");
        }
    }
}

#[test]
fn a_malformed_batch_is_refused_whole_before_any_post() {
    use busbar_plugin_sdk::fail::refused;
    set_deployment(DEPLOYMENT);
    let batch = |second: u16| {
        let mut batch = Reply::new();
        batch.put(tag::TEXT, b"one").expect("a record");
        batch.put(second, b"two").expect("a record");
        batch
    };
    for (second, stated, text) in [
        (tag::TEXT, 3, "core stated 3 lines"),
        (tag::PAIR, 2, "found record tag"),
    ] {
        let mut answer = |_: &[u8]| -> Vec<u8> { panic!("{text}: nothing may be posted") };
        let mut rec = golden::Recorder::new();
        let inst = golden::admit::<busbar_plugin_sdk::export::Marker>(
            &mut rec,
            &HOST,
            &busbar_export_webhook_plugin::PLUGIN,
            br#"{"url":"https://receiver.example/ingest"}"#,
            &mut answer,
        )
        .expect("the sink opens");
        let deliver = Deliver {
            stream: LOGS,
            delivery: 1,
            attempt: 1,
            lines: &[],
        };
        golden::deliver(
            &mut rec,
            &inst,
            0,
            &deliver,
            batch(second).as_bytes(),
            stated,
            16,
            &mut answer,
        );
        let log = rec.log;
        assert_eq!(
            delivered(&log, 0),
            (busbar_plugin_sdk::types::Status::REFUSED.0, None),
            "{log}"
        );
        let answer = delivery_result(&log, 0).split_once(' ').expect("bytes").1;
        let answer = unhex(answer);
        let fail = Records::new(&answer)
            .map(|rec| rec.expect("framed records"))
            .find(|rec| rec.tag == tag::FAIL)
            .expect("a FAIL record")
            .body;
        let code = u32::from_ne_bytes(fail[4..8].try_into().expect("a code"));
        assert_eq!(code, refused::R_INVALID, "{log}");
        assert!(String::from_utf8_lossy(fail).contains(text), "{log}");
    }
}

/// An upgraded deployment that loses its auth header would otherwise post without it unannounced.
#[test]
fn a_dropped_1x_auth_header_is_warned_about() {
    set_log_sink(record_log);
    LOGGED.take();
    golden::export(
        &HOST,
        16,
        &busbar_export_webhook_plugin::PLUGIN,
        br#"{"url":"https://receiver.example/ingest","auth_header":{"name":"Host","value":{"$secret":1}},"max_inflight_deliveries":8}"#,
        &[],
        &[],
        &[],
        |_| panic!("a header with an unusable name needs no secret"),
    );
    let logged = LOGGED.take();
    let [(at, 0, text)] = logged.as_slice() else {
        panic!("one warning: {logged:?}");
    };
    assert_eq!(*at, level::WARN);
    assert!(text.starts_with("removed settings.auth_header:"), "{text}");
}
