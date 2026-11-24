// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Keep one test in this binary because the SDK deployment stamp is process-wide and set once.

use std::time::Duration;

use busbar_export_webhook::PLUGIN;
use busbar_plugin_abi::export::{CUSTODY_ACCEPTED, STREAM_LOGS};
use busbar_plugin_abi::fail::failed;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::{call_cx, FakeNeeds, PortError};

#[test]
fn an_open_instance_can_deliver_after_the_host_stamps_the_deployment() {
    const URL: &str = "https://hooks.example/ingest";
    let mut needs = FakeNeeds::new();
    needs.fetch("POST", URL, 200, &[], b"");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    let port = h
        .open_export("deployment", br#"{"url":"https://hooks.example/ingest"}"#)
        .expect("opens before the stamp");
    let lines: [&[u8]; 1] = [br#"{"n":1}"#];
    let cx = || call_cx(Duration::from_secs(30));

    let failure = h
        .block_on(port.deliver(cx(), STREAM_LOGS, 1, 1, &lines))
        .expect_err("delivery waits for the stamp");
    assert!(
        matches!(
            failure,
            PortError::Failed {
                code: failed::F_BUSY,
                retry_after_s: Some(1),
                ..
            }
        ),
        "expected busy with a one-second retry delay, got {failure:?}"
    );
    assert!(h.seen().is_empty(), "no FETCH before the stamp");

    h.set_deployment(*b"export-webhook-1");
    let answer = h
        .block_on(port.deliver(cx(), STREAM_LOGS, 1, 2, &lines))
        .expect("the same port can deliver after the stamp");
    // The pinned SDK facade does not re-export the port's Delivered type.
    assert_eq!(
        format!("{answer:?}"),
        format!("Acked {{ accepted: 1, custody: Custody {{ level: {CUSTODY_ACCEPTED}, recheck_s: 0 }} }}")
    );
    let calls = h.seen();
    let [call] = calls.as_slice() else {
        panic!("expected one FETCH after the stamp, got {calls:?}");
    };
    assert_eq!((call.op, call.dest.as_str()), ("fetch", URL));
}
