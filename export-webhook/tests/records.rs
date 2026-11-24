// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the sink POSTs for a delivered batch, through the SDK's safe test host. The host hands a batch as one
//! generic TEXT record per line (busbar-ports `codec::export::encode_batch`; ruling p3-1), so these tests give
//! `deliver` its lines the way the pump does and read each outgoing request off the scripted FETCH.
//!
//! The expected requests are constants: the bytes a line makes on the wire, whatever carries it in.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_export_webhook::PLUGIN;
use busbar_plugin_abi::export::CUSTODY_ACCEPTED;
use busbar_plugin_abi::fail::{failed, refused};
use busbar_plugin_abi::need::{egress, need_flag, op};
use busbar_plugin_test::fake_needs::{FakeNeeds, FetchNeed};
use busbar_plugin_test::suites::harness::{Harness, OpenedPort};
use busbar_plugin_test::{CallCx, PortError};

/// The operator's URL, including userinfo for Basic authentication and a receiver-side fragment.
const OPERATOR_URL: &str = "https://user:p%40ss@hooks.example/ingest?k=1#receiver-notes";
/// What the sink POSTs to.
const POSTED_URL: &str = "https://hooks.example/ingest?k=1";
const DEPLOYMENT: [u8; 16] = *b"export-webhook-1";
/// `hex(HMAC-SHA256(DEPLOYMENT, "busbar.export.idempotency.v1" 0x00 POSTED_URL)[..16])`, computed with openssl.
const PREFIX: &str = "b2bd7dc5201450c9ae1bcb8a11e942f2";
const DELIVERY: u64 = 0x29;
const STREAM_LOGS: u32 = 1;

/// One request as the host saw it.
#[derive(Debug, PartialEq, Eq)]
struct Posted {
    method: String,
    url: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

fn read(request: FetchNeed<'_>) -> Posted {
    Posted {
        method: request.method.to_owned(),
        url: request.url.to_owned(),
        headers: request
            .headers
            .map(|rec| {
                let (name, value) = rec.expect("a header record").pair().expect("a pair");
                (name.to_owned(), value.to_vec())
            })
            .collect(),
        body: request.body.to_vec(),
    }
}

/// The request line `i` of the delivery makes: what is constant about every request, and its own key and body.
fn expected(i: usize, body: &[u8]) -> Posted {
    let h = |name: &str, value: &[u8]| (name.to_owned(), value.to_vec());
    Posted {
        method: "POST".to_owned(),
        url: POSTED_URL.to_owned(),
        headers: vec![
            h("authorization", b"Basic dXNlcjpwQHNz"),
            h("content-type", b"application/json"),
            h("x-api-key", b"tok-123"),
            h(
                "idempotency-key",
                format!("{PREFIX}-0000000000000029-{i}").as_bytes(),
            ),
        ],
        body: body.to_vec(),
    }
}

fn operator() -> Vec<u8> {
    format!(
        r#"{{"url":"{OPERATOR_URL}","auth_header":{{"name":"X-Api-Key","value":{{"env":"WEBHOOK_KEY"}}}}}}"#
    )
    .into_bytes()
}

fn cx() -> CallCx {
    CallCx {
        request_id: DELIVERY,
        deadline: Instant::now() + Duration::from_secs(30),
        stack: Default::default(),
        mono_ns: 0,
    }
}

// The pinned SDK facade does not re-export the port's Delivered type.
fn assert_acked(answer: impl std::fmt::Debug, accepted: u64) {
    assert_eq!(
        format!("{answer:?}"),
        format!("Acked {{ accepted: {accepted}, custody: Custody {{ level: {CUSTODY_ACCEPTED}, recheck_s: 0 }} }}")
    );
}

/// Answer the preceding POSTs with 200, then inspect the next POST at its FETCH.
fn request_after(lines: &[&[u8]], preceding_posts: usize) -> Posted {
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    for _ in 0..preceding_posts {
        needs.fetch("POST", POSTED_URL, 200, &[], b"");
    }
    let seen = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&seen);
    let parked = needs.park_fetch("POST", POSTED_URL, move |request| {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(read(request));
    });
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    h.cancel_at_fetch(&parked, port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, lines));
    let got = seen.lock().unwrap_or_else(PoisonError::into_inner).take();
    got.expect("the FETCH was reached")
}

#[test]
fn check_declares_the_canonical_fetch_endpoint() {
    let h = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("the image is admitted");
    h.check("records", &operator()).expect("check accepts");
    let endpoints = h.declared();
    let [endpoint] = endpoints.as_slice() else {
        panic!("expected one CHECK endpoint, got {endpoints:?}");
    };
    assert_eq!(endpoint.op, op::FETCH);
    assert_eq!(endpoint.dest.as_ref(), POSTED_URL);
    assert_eq!(
        endpoint.flags,
        need_flag::TLS_REQUIRED | (egress::OPEN_WEB << need_flag::EGRESS_SHIFT)
    );
}

/// PIN: a batch of several records with no newline in a value makes exactly these requests, one per record, in
/// order, each under its own `Idempotency-Key`.
#[test]
fn records_without_a_newline_post_these_exact_requests() {
    let lines: [&[u8]; 3] = [br#"{"a":1}"#, br#"{"b":"two"}"#, br#"{"c":[3]}"#];
    for (at, line) in lines.iter().enumerate() {
        assert_eq!(request_after(&lines, at), expected(at, line), "record {at}");
    }
}

/// A newline byte inside a record's value is part of that one record: it is POSTed whole, as one request, and
/// the record after it keeps its own index.
#[test]
fn a_newline_inside_a_value_does_not_split_the_record() {
    let lines: [&[u8]; 3] = [
        b"{\"msg\":\"first\nsecond\"}",
        b"{\"msg\":\"\n\n\"}",
        br#"{"n":3}"#,
    ];
    for (at, line) in lines.iter().enumerate() {
        assert_eq!(request_after(&lines, at), expected(at, line), "record {at}");
    }
}

#[test]
fn records_with_newlines_are_accepted_even_with_a_large_receiver_body() {
    let lines: [&[u8]; 3] = [b"{\"m\":\"a\nb\"}", b"{\"m\":\"c\nd\ne\"}", br#"{"n":3}"#];
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    needs.fetch("POST", POSTED_URL, 200, &[], &[b'x'; 8 * 1024]);
    for _ in 1..lines.len() {
        needs.fetch("POST", POSTED_URL, 200, &[], b"");
    }
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    let answer = h.block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines));
    assert_acked(answer.expect("delivered"), 3);
    assert_eq!(h.seen().len(), 3, "one FETCH per record");
    assert_eq!(h.needs().status_only_fetches(), [POSTED_URL; 3]);
}

#[test]
fn an_empty_record_counts_without_a_post_and_the_next_record_keeps_its_index() {
    let lines: [&[u8]; 3] = [br#"{"n":1}"#, b"", br#"{"n":3}"#];
    assert_eq!(request_after(&lines, 1), expected(2, lines[2]));

    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    needs.fetch("POST", POSTED_URL, 200, &[], b"");
    needs.fetch("POST", POSTED_URL, 200, &[], b"");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    let answer = h.block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines));
    assert_acked(answer.expect("the whole batch is acknowledged"), 3);
    assert_eq!(h.seen().len(), 2, "only the nonempty records are posted");
}

#[test]
fn a_retryable_first_response_carries_its_status_and_wait_to_core() {
    let lines: [&[u8]; 2] = [br#"{"n":1}"#, br#"{"n":2}"#];
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    needs.fetch(
        "POST",
        POSTED_URL,
        429,
        &[
            ("date", b"Wed, 21 Oct 2026 07:28:00 GMT"),
            ("retry-after", b"30"),
        ],
        b"",
    );
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    let failure = h
        .block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines))
        .expect_err("no record was acknowledged");
    assert!(
        matches!(
            failure,
            PortError::Failed {
                code: failed::F_UPSTREAM,
                retry_after_s: Some(30),
                backend_status: Some(429),
                ..
            }
        ),
        "expected upstream status 429 and a 30-second retry delay, got {failure:?}"
    );
    assert_eq!(h.seen().len(), 1, "delivery stops at the first record");
}

#[test]
fn an_unavailable_first_fetch_returns_a_transport_failure() {
    let lines: [&[u8]; 2] = [br#"{"n":1}"#, br#"{"n":2}"#];
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    let failure = h
        .block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines))
        .expect_err("the first FETCH has no scripted response");
    let PortError::Failed {
        code: failed::F_UNAVAILABLE,
        error: Some(diagnostic),
        ..
    } = failure
    else {
        panic!("expected an unavailable transport with a diagnostic, got {failure:?}");
    };
    assert_eq!(diagnostic.number, 7072);
    let calls = h.seen();
    let [call] = calls.as_slice() else {
        panic!("expected one FETCH before stopping, got {calls:?}");
    };
    assert_eq!((call.op, call.dest.as_str()), ("fetch", POSTED_URL));
}

#[test]
fn an_unavailable_fetch_after_success_acknowledges_only_the_prefix() {
    let lines: [&[u8]; 3] = [br#"{"n":1}"#, br#"{"n":2}"#, br#"{"n":3}"#];
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    needs.fetch("POST", POSTED_URL, 200, &[], b"");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    let answer = h.block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines));
    assert_acked(answer.expect("the first record is acknowledged"), 1);
    let calls = h.seen();
    assert_eq!(calls.len(), 2, "delivery stops at the unmatched FETCH");
    for call in calls {
        assert_eq!((call.op, call.dest.as_str()), ("fetch", POSTED_URL));
    }
}

/// A permanent refusal is not acceptance: a receiver answering 400 or 403 to the first line gets the batch
/// reported to core as REFUSED (core drops it as `refused` and counts it in `busbar_export_dropped_total`),
/// never as an ACK, and no later line is POSTed.
#[test]
fn a_permanent_refusal_of_the_first_line_is_refused_to_core_not_acknowledged() {
    for status in [400, 403] {
        let lines: [&[u8]; 2] = [br#"{"n":1}"#, br#"{"n":2}"#];
        let mut needs = FakeNeeds::new();
        needs.secret("/auth_header/value", b"tok-123");
        needs.fetch("POST", POSTED_URL, status, &[], b"");
        needs.fetch("POST", POSTED_URL, 200, &[], b"");
        let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
        h.set_deployment(DEPLOYMENT);
        let port = h.open_export("records", &operator()).expect("opens");
        let failure = h
            .block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines))
            .expect_err("a refused batch is not reported delivered");
        let PortError::Refused {
            code: refused::R_DENIED,
            error: Some(diagnostic),
            ..
        } = failure
        else {
            panic!("expected status {status} refused to core with a diagnostic, got {failure:?}");
        };
        assert_eq!(diagnostic.number, 7071, "status {status}");
        assert_eq!(
            h.seen().len(),
            1,
            "status {status}: no line after the refused one is posted"
        );
    }
}

/// A refusal after delivered lines acknowledges only the delivered prefix: the refused line is not counted as
/// consumed, so core offers it (and the rest) again under a fresh delivery id, where it is refused to core.
#[test]
fn a_permanent_refusal_after_a_prefix_acknowledges_only_the_prefix() {
    let lines: [&[u8]; 4] = [br#"{"n":1}"#, br#"{"n":2}"#, br#"{"n":3}"#, br#"{"n":4}"#];
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    for status in [200, 401, 200, 200] {
        needs.fetch("POST", POSTED_URL, status, &[], b"");
    }
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    let answer = h.block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines));
    assert_acked(answer.expect("the delivered prefix is acknowledged"), 1);
    assert_eq!(h.seen().len(), 2, "no line after the refused one is posted");
}

#[test]
fn resending_the_same_set_keeps_the_first_line_key() {
    let lines: [&[u8]; 2] = [br#"{"n":1}"#, br#"{"n":2}"#];
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    let inspect = |request: FetchNeed<'_>| {
        assert_idempotency_key(
            request,
            b"b2bd7dc5201450c9ae1bcb8a11e942f2-0000000000000029-0",
        );
    };
    // Cancel the first attempt before any record is acknowledged, then resend the same line set and id.
    let first = needs.park_fetch("POST", POSTED_URL, inspect);
    let retry = needs.park_fetch("POST", POSTED_URL, inspect);
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    h.cancel_at_fetch(&first, port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines));
    h.cancel_at_fetch(&retry, port.deliver(cx(), STREAM_LOGS, DELIVERY, 2, &lines));
}

#[test]
fn the_suffix_after_a_partial_ack_uses_its_new_delivery_id() {
    const SUFFIX_DELIVERY: u64 = 0x2a;
    const SUFFIX: &[u8] = br#"{"n":2}"#;
    let lines: [&[u8]; 2] = [br#"{"n":1}"#, SUFFIX];
    let mut needs = FakeNeeds::new();
    needs.secret("/auth_header/value", b"tok-123");
    needs.fetch("POST", POSTED_URL, 200, &[], b"");
    needs.fetch("POST", POSTED_URL, 429, &[], b"");
    let suffix = needs.park_fetch("POST", POSTED_URL, |request| {
        assert_eq!(request.body, SUFFIX);
        let key = format!("{PREFIX}-000000000000002a-0");
        assert_idempotency_key(request, key.as_bytes());
    });
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let port = h.open_export("records", &operator()).expect("opens");
    let answer = h.block_on(port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &lines));
    assert_acked(answer.expect("the completed prefix is acknowledged"), 1);

    let suffix_cx = CallCx {
        request_id: SUFFIX_DELIVERY,
        ..cx()
    };
    h.cancel_at_fetch(
        &suffix,
        port.deliver(suffix_cx, STREAM_LOGS, SUFFIX_DELIVERY, 2, &lines[1..]),
    );
}

/// An unstamped 1.x bag whose header is a `[name, literal]` pair delivers with that literal until core lifts it:
/// the request is the one the secret-handle bag makes.
#[test]
fn a_1x_literal_header_is_sent_as_written() {
    let line: &[u8] = br#"{"n":1}"#;
    let bag = format!(r#"{{"url":"{OPERATOR_URL}","auth_header":["X-Api-Key","tok-123"]}}"#);
    let mut needs = FakeNeeds::new();
    let seen = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&seen);
    let parked = needs.park_fetch("POST", POSTED_URL, move |request| {
        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(read(request));
    });
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(DEPLOYMENT);
    let Ok(OpenedPort::Export(port)) = h.open_converting("records", bag.as_bytes()) else {
        panic!("the 1.x bag opens as an export");
    };
    h.cancel_at_fetch(
        &parked,
        port.deliver(cx(), STREAM_LOGS, DELIVERY, 1, &[line]),
    );
    let got = seen.lock().unwrap_or_else(PoisonError::into_inner).take();
    assert_eq!(got.expect("the FETCH was reached"), expected(0, line));
}

fn assert_idempotency_key(request: FetchNeed<'_>, expected: &[u8]) {
    let mut keys = request.headers.filter_map(|record| {
        let (name, value) = record.expect("a header record").pair().expect("a pair");
        (name == "idempotency-key").then_some(value)
    });
    assert!(
        keys.next() == Some(expected),
        "the record uses its full delivery key"
    );
    assert!(keys.next().is_none(), "one idempotency key per request");
}
