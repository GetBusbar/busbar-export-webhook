// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! "POST every request line to a URL you run": the linked image, driven through its real entries on a stamped
//! deployment with a host whose HMAC answers, is handed N request-log lines over several deliveries. Every FETCH
//! NEED it makes is decoded as core's need router decodes it and answered 200 by a recording receiver. The receiver
//! must hold exactly the N lines, in order, none dropped and none repeated, each one a POST to the configured URL
//! carrying the configured auth header (its secret value as resolved) and its own scoped `Idempotency-Key`; and
//! each delivery is acknowledged whole.
//!
//! The FETCH golden also runs here. The deployment id is process-wide and keep-once, so this
//! stamped binary stays separate from the unstamped wire golden.

mod golden;

use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::driver::{decode_need, Need};
use busbar_plugin_sdk::host_side::host_vt::{
    host, set_deployment, CryptoOut, HostCrypto, Req, StreamDigest,
};
use busbar_plugin_sdk::need::op;
use busbar_plugin_sdk::records::{tag, Records};
use busbar_plugin_sdk::typed::egress;
use golden::{need_res, Deliver};

/// A stand-in keyed MAC (not HMAC-SHA256; the sink only needs the host's answer): a function of the key and the
/// concatenated parts, so any cut of the message gives one tag.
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

/// The host's crypto: HMAC answers (the stand-in above); nothing else is served.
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
/// The `logs` stream.
const LOGS: u32 = 1;

/// One request the receiver got.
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

/// One request-log line per served request.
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

/// The final status and unmodified answer bytes (hex) after all NEEDs of `deliver.{n}`.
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

#[test]
fn a_receiver_gets_every_request_line_posted_with_the_auth_header() {
    set_deployment(DEPLOYMENT);
    // N = 44 request lines over three deliveries (one of a single line, one longer than any golden chain).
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

    // The receiver: every FETCH answered 200 and recorded; the secret answered with the operator's value.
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

    // Every delivery is acknowledged whole.
    for (n, (_, batch)) in batches.iter().enumerate() {
        assert_eq!(
            delivered(&log, n),
            (0, Some(batch.len() as u64)),
            "deliver.{n} answers OK and ACKs all its lines:\n{log}"
        );
    }
    // The open and each delivery resolved the secret (it is never held).
    assert_eq!(secrets, 1 + batches.len());

    // Exactly N POSTs, carrying exactly the N lines in order: none dropped, none repeated.
    assert_eq!(posted.len(), lines.len(), "one POST per request line");
    let bodies: Vec<&[u8]> = posted.iter().map(|p| p.body.as_slice()).collect();
    let want: Vec<&[u8]> = lines.iter().map(Vec::as_slice).collect();
    assert_eq!(bodies, want, "the receiver holds every line, in order");
    let mut distinct = bodies.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), lines.len(), "no line twice");

    // Each one a POST to the configured URL with the configured auth header and its own scoped key.
    let prefix = hex(&mac(
        &DEPLOYMENT,
        &[&b"busbar.export.idempotency.v1\0"[..], URL.as_bytes()],
    )[..16]);
    let keys: Vec<String> = batches
        .iter()
        .flat_map(|&(delivery, batch)| {
            let prefix = prefix.clone();
            (0..batch.len()).map(move |i| format!("{prefix}-{delivery:016x}-{i}"))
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
    // Each label names the final wire answer when this FETCH is the first record.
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
                // The empty middle record counts toward the prefix without a POST.
                script.push((lines[2], second));
                script.push((last, &fetches[0].1));
                let prefix = if *second_result == "ack1" {
                    "ack3"
                } else {
                    "ack2"
                };
                [prefix, "ack0", "ack1"]
            } else {
                // The first delivery stopped. The next FETCH belongs to the independent last delivery.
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
