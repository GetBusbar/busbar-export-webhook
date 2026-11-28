// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-ERRORS through the admitted image and the host log sink. Keep one test in this binary because the
//! SDK initializes the sink and its log level once per process.

use std::time::Duration;

use busbar_export_webhook::PLUGIN;
use busbar_plugin_sdk::export::STREAM_LOGS;
use busbar_plugin_sdk::host::level;
use busbar_plugin_sdk::records::tag;
use busbar_plugin_test::errors::{diagnostics, same_numbers};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::{call_cx, FakeNeeds};

#[test]
fn a_permanent_drop_warns_with_a_declared_code_and_masked_target() {
    const PLUGIN_NAME: &str = "busbar-export-webhook";
    let file = include_bytes!("../../docs/diagnostics.json");
    let live = diagnostics(file, PLUGIN_NAME).expect("docs/diagnostics.json");
    let mut needs = FakeNeeds::new();
    needs.fetch("POST", "https://hooks.example/ingest?k=1", 401, &[], b"");
    let h = Harness::admit(&PLUGIN, needs).expect("the image is admitted");
    h.set_deployment(*b"export-webhook-1");
    let described = h
        .registry()
        .described(PLUGIN_NAME)
        .expect("the plugin is described");
    let (_, body) = described
        .items
        .iter()
        .find(|(kind, _)| *kind == tag::D_ERRORS)
        .expect("describe declares D_ERRORS");
    let (pairs, rest) = body.as_chunks::<2>();
    assert!(rest.is_empty(), "D_ERRORS holds 16-bit numbers");
    let declared: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();

    let bag = br#"{"url":"https://user:fixture@hooks.example/ingest?k=1#receiver-notes"}"#;
    let port = h.open_export("diagnostics", bag).expect("opens");
    h.block_on(port.deliver(
        call_cx(Duration::from_secs(30)),
        STREAM_LOGS,
        1,
        1,
        &[br#"{"n":1}"#],
    ))
    .expect_err("a permanent rejection is refused to core, never acknowledged");
    assert!(h.undeclared().is_empty(), "the warning number is declared");

    let logs = h.logs();
    let [warning] = logs.as_slice() else {
        panic!("expected one warning, got {logs:?}");
    };
    assert_eq!(warning.level, level::WARN);
    assert_eq!(warning.instance, "diagnostics");
    assert_eq!(
        warning.message,
        "request-log webhook https://***@hooks.example/***?*** answered status 401; this log was dropped"
    );
    let prefix = format!("BUSBAR-{PLUGIN_NAME}-");
    let number = warning
        .code
        .strip_prefix(&prefix)
        .expect("the host resolves the warning to a plugin code")
        .parse()
        .expect("the plugin code ends in its diagnostic number");
    assert_eq!(number, 7071);
    same_numbers(&live, &declared, &[number]).expect("C-ERRORS");
}
